package connectorgateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Routes takes an ingress role's in-zone target from a Kubernetes networking.k8s.io/v1 Ingress
// instead of from the configuration file. The ingress follows the one Ingress of its class in its
// namespace: created, changed and deleted, the target follows within one interval, and the streams
// of a replaced target are cut. The supported shape is a single Service backend:
//
//	spec: {ingressClassName: <IngressClass>, defaultBackend: {service: {name: <Service>, port: {number: <port>}}}}
//
// Anything else (rules, tls, a resource backend, a named port) is rejected, as is a Service of
// another namespace, an ExternalName Service, a port not in Ports, one whose selector does not carry LaneLabel=<IngressClass> (the label the
// chart's network lane from the ingress admits), and a port that is not TCP, is mapped to another
// target port, or is not opaque to the mesh sidecar (tcp…, tls…, https…, by appProtocol when set and
// by name otherwise). Two Ingresses of the class are
// ambiguous and both rejected. A rejected or absent route leaves the ingress without a target: an
// attested peer's stream is then recorded as refused (no_route) and goes nowhere.
type Routes struct {
	IngressClass string `json:"ingressClass"`
	Namespace    string `json:"namespace"`
	// IntervalSeconds is the resync period; 0 means 2 seconds.
	IntervalSeconds int `json:"intervalSeconds,omitempty"`
	// Ports are the Service ports a route may name: the ports of the chart's lane to the members.
	Ports []int `json:"ports"`
}

// LaneLabel marks the member Services an ingress may route to: their pods carry it, so the chart's
// network lane from the ingress (a pod selector on this label) reaches them and nothing else.
const LaneLabel = "ztd.facis.io/attested-route"

// RouteRecord names the route resource of a route decision.
type RouteRecord struct {
	Name       string `json:"name,omitempty"`
	Namespace  string `json:"namespace"`
	Generation int64  `json:"generation,omitempty"`
	Target     string `json:"target,omitempty"`
}

var dnsLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func (r *Routes) Validate() error {
	if !dnsLabel.MatchString(r.IngressClass) || !dnsLabel.MatchString(r.Namespace) {
		return errors.New("routes: ingressClass and namespace must be DNS labels")
	}
	if r.IntervalSeconds < 0 {
		return errors.New("routes: intervalSeconds must not be negative")
	}
	if len(r.Ports) == 0 {
		return errors.New("routes: ports must list at least one port")
	}
	for _, p := range r.Ports {
		if p < 1 || p > 65535 {
			return errors.New("routes: ports must be TCP ports, 1-65535")
		}
	}
	return nil
}

// kubeAPI is the Kubernetes API, read with the pod's service account.
type kubeAPI struct {
	base   string
	client *http.Client
	token  func() (string, error)
}

const saDir = "/var/run/secrets/kubernetes.io/serviceaccount"

// inCluster is the API server of the pod's cluster, trusted by the service account's CA. The token
// is read at every request: a projected token is rotated in place.
func inCluster() (*kubeAPI, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, errors.New("not in a cluster: KUBERNETES_SERVICE_HOST and _PORT are unset")
	}
	pem, err := os.ReadFile(saDir + "/ca.crt")
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("service account CA holds no certificate")
	}
	return &kubeAPI{
		base:   "https://" + net.JoinHostPort(host, port),
		client: &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}},
		token: func() (string, error) {
			b, err := os.ReadFile(saDir + "/token")
			return strings.TrimSpace(string(b)), err
		},
	}, nil
}

// get decodes the object at path; found is false on 404.
func (k *kubeAPI) get(ctx context.Context, path string, v any) (found bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.base+path, nil)
	if err != nil {
		return false, err
	}
	tok, err := k.token()
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", "application/json")
	resp, err := k.client.Do(req)
	if err != nil {
		return false, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("GET %s: %s", path, resp.Status)
	}
	return true, json.NewDecoder(resp.Body).Decode(v)
}

type ingressObject struct {
	Metadata struct {
		Name       string `json:"name"`
		Generation int64  `json:"generation"`
	} `json:"metadata"`
	Spec struct {
		IngressClassName *string          `json:"ingressClassName"`
		DefaultBackend   *json.RawMessage `json:"defaultBackend"`
		Rules            []any            `json:"rules"`
		TLS              []any            `json:"tls"`
	} `json:"spec"`
}

type serviceBackend struct {
	Service *struct {
		Name string `json:"name"`
		Port struct {
			Number int    `json:"number"`
			Name   string `json:"name"`
		} `json:"port"`
	} `json:"service"`
	Resource any `json:"resource"`
}

type serviceObject struct {
	Spec struct {
		Type     string            `json:"type"`
		Selector map[string]string `json:"selector"`
		Ports    []struct {
			Name        string  `json:"name"`
			Port        int     `json:"port"`
			Protocol    string  `json:"protocol"`
			AppProtocol *string `json:"appProtocol"`
			TargetPort  any     `json:"targetPort"`
		} `json:"ports"`
	} `json:"spec"`
}

// decision is the outcome of one reconcile: the target ("" for none) and the record of why.
type decision struct {
	target string
	event  Event
}

// reconcile reads the Ingresses of the class and returns the target they declare.
func (r *Routes) reconcile(ctx context.Context, api *kubeAPI) (decision, error) {
	var list struct {
		Items []ingressObject `json:"items"`
	}
	ns := url.PathEscape(r.Namespace)
	if _, err := api.get(ctx, "/apis/networking.k8s.io/v1/namespaces/"+ns+"/ingresses", &list); err != nil {
		return decision{}, err
	}
	var mine []ingressObject
	for _, it := range list.Items {
		if it.Spec.IngressClassName != nil && *it.Spec.IngressClassName == r.IngressClass {
			mine = append(mine, it)
		}
	}
	reject := func(it ingressObject, reason string) decision {
		return decision{event: Event{Role: "ingress", Decision: "route_rejected", Reason: reason,
			Route: &RouteRecord{Name: it.Metadata.Name, Namespace: r.Namespace, Generation: it.Metadata.Generation}}}
	}
	switch len(mine) {
	case 0:
		return decision{event: Event{Role: "ingress", Decision: "route_removed", Reason: "no_route", Route: &RouteRecord{Namespace: r.Namespace}}}, nil
	case 1:
	default:
		names := make([]string, len(mine))
		for i, it := range mine {
			names[i] = it.Metadata.Name
		}
		d := reject(ingressObject{}, "ambiguous_routes")
		d.event.Route.Name = strings.Join(names, ",")
		return d, nil
	}
	it := mine[0]
	if len(it.Spec.Rules) != 0 || len(it.Spec.TLS) != 0 || it.Spec.DefaultBackend == nil {
		return reject(it, "unsupported_route"), nil
	}
	var b serviceBackend
	if err := json.Unmarshal(*it.Spec.DefaultBackend, &b); err != nil || b.Service == nil || b.Resource != nil ||
		b.Service.Port.Number < 1 || b.Service.Port.Number > 65535 || b.Service.Port.Name != "" || !dnsLabel.MatchString(b.Service.Name) {
		return reject(it, "unsupported_route"), nil
	}
	var svc serviceObject
	found, err := api.get(ctx, "/api/v1/namespaces/"+ns+"/services/"+url.PathEscape(b.Service.Name), &svc)
	if err != nil {
		return decision{}, err
	}
	// An ExternalName Service ignores its selector: its name leads out of the namespace's pods.
	if !found || svc.Spec.Type == "ExternalName" || svc.Spec.Selector[LaneLabel] != r.IngressClass || !slices.Contains(r.Ports, b.Service.Port.Number) {
		return reject(it, "invalid_destination"), nil
	}
	opaque := false
	for _, p := range svc.Spec.Ports {
		// The lane admits the pods' port: the Service must not map it elsewhere (a number equal to
		// the port, or absent, which Kubernetes defaults to the port).
		samePort := p.TargetPort == nil || p.TargetPort == float64(p.Port)
		if p.Port == b.Service.Port.Number && samePort && (p.Protocol == "" || p.Protocol == "TCP") {
			proto := p.Name
			if p.AppProtocol != nil {
				proto = *p.AppProtocol
			}
			opaque = isOpaque(proto)
		}
	}
	if !opaque {
		return reject(it, "invalid_destination"), nil
	}
	target := net.JoinHostPort(serviceHost(b.Service.Name, r.Namespace), strconv.Itoa(b.Service.Port.Number))
	return decision{target: target, event: Event{Role: "ingress", Decision: "route_applied", Reason: "ingress_resource",
		Route: &RouteRecord{Name: it.Metadata.Name, Namespace: r.Namespace, Generation: it.Metadata.Generation, Target: target}}}, nil
}

// isOpaque: a port the sidecar carries as bytes, read as Istio reads it (appProtocol, else the name;
// the part before the first "-"): tcp, tls or https, never HTTP.
func isOpaque(proto string) bool {
	switch strings.SplitN(strings.ToLower(proto), "-", 2)[0] {
	case "tcp", "tls", "https":
		return true
	}
	return false
}

// serviceHost is the validated Service's name in the cluster's DNS, fully qualified so that no search
// domain or host entry can make it another destination; tests replace it.
var serviceHost = func(name, namespace string) string { return name + "." + namespace + ".svc.cluster.local" }

// watch reconciles every interval until ctx ends and records each change of decision. An API error
// fails closed: the ingress has no target (its streams are cut) until a read succeeds again, so a
// route the gateway cannot read never keeps authorising traffic; the error is recorded once.
// ponytail: polls a list; a watch stream is the upgrade if the interval's latency matters.
func (r *Routes) watch(ctx context.Context, api *kubeAPI, g *Gateway, record Record) {
	interval := time.Duration(r.IntervalSeconds) * time.Second
	if interval == 0 {
		interval = 2 * time.Second
	}
	var last string
	for {
		d, err := r.reconcile(ctx, api)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if last != "error" {
				if g.route.Load().target != "" {
					g.setTarget("")
				}
				record(Event{Role: "ingress", Decision: "route_sync_failed", Reason: "api_unavailable", Detail: err.Error()})
				last = "error"
			}
		} else {
			key, _ := json.Marshal(d.event)
			if string(key) != last {
				if g.route.Load().target != d.target {
					g.setTarget(d.target)
				}
				record(d.event)
				last = string(key)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}

// routesAPI is the API the route watch reads; tests replace it with a fake API server.
var routesAPI = inCluster

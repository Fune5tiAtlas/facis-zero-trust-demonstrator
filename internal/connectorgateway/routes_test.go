package connectorgateway

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeAPI is a Kubernetes API holding Ingresses and Services of namespace "ztd" as JSON objects.
type fakeAPI struct {
	mu        sync.Mutex
	ingresses map[string]string
	services  map[string]string
	down      bool
}

func newFakeAPI(t *testing.T) (*fakeAPI, *kubeAPI) {
	f := &fakeAPI{ingresses: map[string]string{}, services: map[string]string{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.down || r.Header.Get("Authorization") != "Bearer test-token" {
			http.Error(w, "no", http.StatusServiceUnavailable)
			return
		}
		switch {
		case r.URL.Path == "/apis/networking.k8s.io/v1/namespaces/ztd/ingresses":
			items := []json.RawMessage{}
			for _, v := range f.ingresses {
				items = append(items, json.RawMessage(v))
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"items": items})
		case strings.HasPrefix(r.URL.Path, "/api/v1/namespaces/ztd/services/"):
			if v, ok := f.services[strings.TrimPrefix(r.URL.Path, "/api/v1/namespaces/ztd/services/")]; ok {
				_, _ = io.WriteString(w, v)
				return
			}
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return f, &kubeAPI{base: srv.URL, client: srv.Client(), token: func() (string, error) { return "test-token", nil }}
}

func (f *fakeAPI) set(m map[string]string, name, v string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if v == "" {
		delete(m, name)
	} else {
		m[name] = v
	}
}

func ingress(name string, gen int, class, backend string) string {
	return `{"metadata":{"name":"` + name + `","generation":` + strconv.Itoa(gen) + `},"spec":{"ingressClassName":"` + class + `",` + backend + `}}`
}
func svcBackend(name string, port int) string {
	return `"defaultBackend":{"service":{"name":"` + name + `","port":{"number":` + strconv.Itoa(port) + `}}}`
}

const laned = `{"spec":{"selector":{"app.kubernetes.io/name":"echo","ztd.facis.io/attested-route":"atls"},"ports":[{"name":"tcp-echo","port":8080},{"name":"http","port":8081},{"name":"x","port":8082,"appProtocol":"tls"},{"name":"tcp-y","port":8083,"appProtocol":"http"},{"name":"tcp-z","port":8084,"targetPort":9090},{"name":"tcp-u","port":8085,"protocol":"UDP"},{"name":"TCP-v","port":8086,"targetPort":8086}]}}`

func TestReconcileRoutes(t *testing.T) {
	f, api := newFakeAPI(t)
	r := &Routes{IngressClass: "atls", Namespace: "ztd", Ports: []int{8080, 8081, 8082, 8083, 8084, 8085, 8086, 9999}}
	f.set(f.services, "echo", laned)
	f.set(f.services, "unlisted", `{"spec":{"selector":{"ztd.facis.io/attested-route":"atls"},"ports":[{"name":"tcp","port":7070}]}}`)
	f.set(f.services, "external", `{"spec":{"type":"ExternalName","externalName":"example.org","selector":{"ztd.facis.io/attested-route":"atls"},"ports":[{"name":"tcp","port":8080}]}}`)
	f.set(f.services, "nolane", `{"spec":{"selector":{"app.kubernetes.io/name":"x"},"ports":[{"name":"tcp","port":8080}]}}`)
	cases := []struct {
		name, ingress, decision, reason, target string
	}{
		{"none", "", "route_removed", "no_route", ""},
		{"other class", ingress("r", 1, "nginx", svcBackend("echo", 8080)), "route_removed", "no_route", ""},
		{"applied", ingress("r", 3, "atls", svcBackend("echo", 8080)), "route_applied", "ingress_resource", "echo.ztd.svc.cluster.local.:8080"},
		{"tls appProtocol", ingress("r", 1, "atls", svcBackend("echo", 8082)), "route_applied", "ingress_resource", "echo.ztd.svc.cluster.local.:8082"},
		{"http port", ingress("r", 1, "atls", svcBackend("echo", 8081)), "route_rejected", "invalid_destination", ""},
		{"http appProtocol wins", ingress("r", 1, "atls", svcBackend("echo", 8083)), "route_rejected", "invalid_destination", ""},
		{"remapped port", ingress("r", 1, "atls", svcBackend("echo", 8084)), "route_rejected", "invalid_destination", ""},
		{"udp port", ingress("r", 1, "atls", svcBackend("echo", 8085)), "route_rejected", "invalid_destination", ""},
		{"same target port", ingress("r", 1, "atls", svcBackend("echo", 8086)), "route_applied", "ingress_resource", "echo.ztd.svc.cluster.local.:8086"},
		{"port off the lane", ingress("r", 1, "atls", svcBackend("unlisted", 7070)), "route_rejected", "invalid_destination", ""},
		{"external name", ingress("r", 1, "atls", svcBackend("external", 8080)), "route_rejected", "invalid_destination", ""},
		{"absent port", ingress("r", 1, "atls", svcBackend("echo", 9999)), "route_rejected", "invalid_destination", ""},
		{"absent service", ingress("r", 1, "atls", svcBackend("gone", 8080)), "route_rejected", "invalid_destination", ""},
		{"service off the lane", ingress("r", 1, "atls", svcBackend("nolane", 8080)), "route_rejected", "invalid_destination", ""},
		{"rules", `{"metadata":{"name":"r"},"spec":{"ingressClassName":"atls",` + svcBackend("echo", 8080) + `,"rules":[{"host":"x"}]}}`, "route_rejected", "unsupported_route", ""},
		{"tls", `{"metadata":{"name":"r"},"spec":{"ingressClassName":"atls",` + svcBackend("echo", 8080) + `,"tls":[{}]}}`, "route_rejected", "unsupported_route", ""},
		{"named port", ingress("r", 1, "atls", `"defaultBackend":{"service":{"name":"echo","port":{"name":"tcp-echo"}}}`), "route_rejected", "unsupported_route", ""},
		{"resource backend", ingress("r", 1, "atls", `"defaultBackend":{"resource":{"kind":"X","name":"y"}}`), "route_rejected", "unsupported_route", ""},
		{"no backend", `{"metadata":{"name":"r"},"spec":{"ingressClassName":"atls"}}`, "route_rejected", "unsupported_route", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f.set(f.ingresses, "r", c.ingress)
			d, err := r.reconcile(t.Context(), api)
			if err != nil {
				t.Fatal(err)
			}
			if d.event.Decision != c.decision || d.event.Reason != c.reason || d.target != c.target {
				t.Fatalf("got %+v target %q", d.event, d.target)
			}
		})
	}
	t.Run("ambiguous", func(t *testing.T) {
		f.set(f.ingresses, "r", ingress("r", 1, "atls", svcBackend("echo", 8080)))
		f.set(f.ingresses, "s", ingress("s", 1, "atls", svcBackend("echo", 8080)))
		d, err := r.reconcile(t.Context(), api)
		if err != nil || d.target != "" || d.event.Reason != "ambiguous_routes" {
			t.Fatalf("got %+v %v", d, err)
		}
	})
	t.Run("api away", func(t *testing.T) {
		f.mu.Lock()
		f.down = true
		f.mu.Unlock()
		defer func() { f.mu.Lock(); f.down = false; f.mu.Unlock() }()
		if _, err := r.reconcile(t.Context(), api); err == nil {
			t.Fatal("an unavailable API must be an error, not a removal")
		}
	})
}

func TestRoutesConfiguration(t *testing.T) {
	a, _ := configs(t)
	for _, c := range []Config{
		{Role: "egress", Target: "", Routes: &Routes{IngressClass: "atls", Namespace: "ztd"}},
		{Role: "ingress", Target: "127.0.0.1:1", Routes: &Routes{IngressClass: "atls", Namespace: "ztd"}},
		{Role: "ingress", Routes: &Routes{IngressClass: "Bad_Class", Namespace: "ztd", Ports: []int{8080}}},
		{Role: "ingress", Routes: &Routes{IngressClass: "atls", Namespace: "ztd"}},
		{Role: "ingress", Routes: &Routes{IngressClass: "atls", Namespace: "ztd", Ports: []int{0}}},
	} {
		if g, err := Start(t.Context(), c, a, func(Event) {}); err == nil {
			_ = g.Close()
			t.Fatalf("accepted %+v", c)
		}
	}
}

// backend is a TCP listener that counts the streams it receives and echoes a greeting.
type backend struct {
	ln    net.Listener
	count atomic.Int64
}

func newBackend(t *testing.T, name string) *backend {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b := &backend{ln: ln}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			b.count.Add(1)
			go func() {
				defer func() { _ = c.Close() }()
				_, _ = io.WriteString(c, name+"\n")
				_, _ = io.Copy(io.Discard, c)
			}()
		}
	}()
	return b
}

func (b *backend) port() int { return b.ln.Addr().(*net.TCPAddr).Port }

// TestRoutedIngress: the ingress takes its target from the Ingress resource of its class: none,
// then backend A, retargeted to B (A's open stream cut, B alone receiving), then deleted (nothing
// delivered); an unattested client never reaches a backend.
func TestRoutedIngress(t *testing.T) {
	a, b := configs(t)
	f, api := newFakeAPI(t)
	orig := routesAPI
	routesAPI = func() (*kubeAPI, error) { return api, nil }
	origHost := serviceHost
	serviceHost = func(string, string) string { return "127.0.0.1" }
	t.Cleanup(func() { routesAPI, serviceHost = orig, origHost })
	A, B := newBackend(t, "A"), newBackend(t, "B")
	f.set(f.services, "members", `{"spec":{"selector":{"ztd.facis.io/attested-route":"atls"},"ports":[{"name":"tcp-a","port":`+strconv.Itoa(A.port())+`},{"name":"tcp-b","port":`+strconv.Itoa(B.port())+`}]}}`)

	ev := &events{}
	ingressGW, err := Start(t.Context(), Config{Role: "ingress", Listen: "127.0.0.1:0", Routes: &Routes{IngressClass: "atls", Namespace: "ztd", IntervalSeconds: 1, Ports: []int{A.port(), B.port()}}}, b, ev.record)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ingressGW.Close() })
	egress, err := Start(t.Context(), Config{Role: "egress", Listen: "127.0.0.1:0", Target: ingressGW.Addr().String()}, a, ev.record)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = egress.Close() })

	call := func() (string, net.Conn) {
		c, err := net.Dial("tcp", egress.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetReadDeadline(time.Now().Add(6 * time.Second))
		buf := make([]byte, 2)
		n, _ := io.ReadFull(c, buf)
		return string(buf[:n]), c
	}
	waitRoute := func(decision, target string) {
		t.Helper()
		deadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) {
			if r := ingressGW.route.Load(); r.target == target {
				for _, e := range ev.snapshot() {
					if e.Decision == decision && e.Route != nil && e.Route.Target == target {
						return
					}
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("no %s to %q: %+v", decision, target, ev.snapshot())
	}

	waitRoute("route_removed", "")
	if got, c := call(); got != "" {
		t.Fatalf("delivered without a route: %q", got)
	} else {
		_ = c.Close()
	}
	ev.wait(t, "ingress", "refused")

	f.set(f.ingresses, "r", ingress("r", 1, "atls", svcBackend("members", A.port())))
	targetA := net.JoinHostPort("127.0.0.1", strconv.Itoa(A.port()))
	waitRoute("route_applied", targetA)
	got, open := call()
	if got != "A\n" {
		t.Fatalf("route to A: got %q", got)
	}

	f.set(f.ingresses, "r", ingress("r", 2, "atls", svcBackend("members", B.port())))
	waitRoute("route_applied", net.JoinHostPort("127.0.0.1", strconv.Itoa(B.port())))
	// The stream opened on A is cut with A's route.
	_ = open.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := open.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("the stream to A survived the retarget")
	}
	_ = open.Close()
	aBefore := A.count.Load()
	if got, c := call(); got != "B\n" {
		t.Fatalf("route to B: got %q", got)
	} else {
		_ = c.Close()
	}
	if A.count.Load() != aBefore {
		t.Fatal("A received a stream after the retarget")
	}

	f.set(f.ingresses, "r", "")
	waitRoute("route_removed", "")
	aN, bN := A.count.Load(), B.count.Load()
	if got, c := call(); got != "" {
		t.Fatalf("delivered after deletion: %q", got)
	} else {
		_ = c.Close()
	}
	time.Sleep(200 * time.Millisecond)
	if A.count.Load() != aN || B.count.Load() != bN {
		t.Fatal("a backend received a stream after the route was deleted")
	}

	// A peer that cannot be attested (plain TCP, no attested TLS) never reaches the backend even
	// with a route in place.
	f.set(f.ingresses, "r", ingress("r", 3, "atls", svcBackend("members", B.port())))
	waitRoute("route_applied", net.JoinHostPort("127.0.0.1", strconv.Itoa(B.port())))
	bN = B.count.Load()
	raw, err := net.Dial("tcp", ingressGW.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(raw, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	_ = raw.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.ReadAll(raw)
	_ = raw.Close()
	if B.count.Load() != bN {
		t.Fatal("an unattested peer reached the backend")
	}

	// The API away: the gateway fails closed, cutting the open stream, and recovers with the API.
	got, open = call()
	if got != "B\n" {
		t.Fatalf("route to B: got %q", got)
	}
	f.mu.Lock()
	f.down = true
	f.mu.Unlock()
	waitDecision := func(decision string) {
		t.Helper()
		deadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) {
			for _, e := range ev.snapshot() {
				if e.Decision == decision && ingressGW.route.Load().target == "" {
					return
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("no %s: %+v", decision, ev.snapshot())
	}
	waitDecision("route_sync_failed")
	_ = open.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := open.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("a stream survived the API failure")
	}
	_ = open.Close()
	bN = B.count.Load()
	if got, c := call(); got != "" {
		t.Fatalf("delivered while the API was away: %q", got)
	} else {
		_ = c.Close()
	}
	if B.count.Load() != bN {
		t.Fatal("B received a stream while the API was away")
	}
	f.mu.Lock()
	f.down = false
	f.mu.Unlock()
	waitRoute("route_applied", net.JoinHostPort("127.0.0.1", strconv.Itoa(B.port())))
}

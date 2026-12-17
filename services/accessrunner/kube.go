package accessrunner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

// Kube calls the Kubernetes API as the runner's ServiceAccount, read from its token file on every
// call (the kubelet rotates it).
type Kube struct {
	API       string // https://kubernetes.default.svc
	TokenFile string
	HTTP      *http.Client
	Namespace string // the runner's own namespace, where its revocation list is
}

// dnsLabel is a Kubernetes namespace, deployment, pod or container name.
var dnsLabel = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$`)

func (k *Kube) do(ctx context.Context, method, path, contentType string, body []byte) (int, []byte, error) {
	token, err := os.ReadFile(k.TokenFile)
	if err != nil {
		return 0, nil, errors.New("runner credential unavailable")
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(k.API, "/")+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := k.HTTP.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, raw, err
}

// Revoked reports whether id is on the revocation list, the ConfigMap ztd-access-revocations
// (key "revoked", one grant id per line), read now through the API.
func (k *Kube) Revoked(ctx context.Context, id string) (bool, error) {
	status, raw, err := k.do(ctx, http.MethodGet, "/api/v1/namespaces/"+url.PathEscape(k.Namespace)+"/configmaps/ztd-access-revocations", "", nil)
	if err != nil || status != http.StatusOK {
		return false, errors.New("revocation list unavailable")
	}
	var cm struct {
		Data map[string]string `json:"data"`
	}
	if json.Unmarshal(raw, &cm) != nil {
		return false, errors.New("revocation list unreadable")
	}
	list, ok := cm.Data["revoked"]
	if !ok {
		return false, errors.New("revocation list has no revoked key")
	}
	revoked := false
	for _, line := range strings.Split(list, "\n") {
		switch {
		case line == "":
		case !GrantID.MatchString(line):
			return false, errors.New("revocation list holds a line that is not a grant id")
		case line == id:
			revoked = true
		}
	}
	return revoked, nil
}

// Restart sets the restart annotation of the deployment's pod template and nothing else.
func (k *Kube) Restart(ctx context.Context, namespace, deployment string, at time.Time) error {
	patch, _ := json.Marshal(map[string]any{"spec": map[string]any{"template": map[string]any{"metadata": map[string]any{
		"annotations": map[string]string{RestartAnnotation: at.UTC().Format(time.RFC3339)}}}}})
	status, _, err := k.do(ctx, http.MethodPatch, fmt.Sprintf("/apis/apps/v1/namespaces/%s/deployments/%s", namespace, deployment),
		"application/strategic-merge-patch+json", patch)
	if err != nil || status != http.StatusOK {
		return fmt.Errorf("restart: status %d", status)
	}
	return nil
}

// Logs returns the last lines of a container's log.
func (k *Kube) Logs(ctx context.Context, namespace, pod, container string, lines int) (string, error) {
	q := url.Values{"tailLines": {fmt.Sprint(lines)}}
	if container != "" {
		q.Set("container", container)
	}
	status, raw, err := k.do(ctx, http.MethodGet, fmt.Sprintf("/api/v1/namespaces/%s/pods/%s/log?%s", namespace, pod, q.Encode()), "", nil)
	if err != nil || status != http.StatusOK {
		return "", fmt.Errorf("logs: status %d", status)
	}
	return string(raw), nil
}

// Cluster administration has no standing holder: for each approved grant the runner creates a
// ServiceAccount of its own namespace, binds it to cluster-admin and issues a token for it; Sweep
// deletes the binding and the ServiceAccount once the grant ends or is revoked, which invalidates
// every token issued for it. Kubernetes issues no token shorter than ten minutes, so the token's own
// expiry is the grant's end or ten minutes, whichever is later: the sweep is what ends it on time.
const (
	adminLabel       = "ztd.facis.io/admin-grant"
	adminGrantID     = "ztd.facis.io/grant-id"
	adminNotAfter    = "ztd.facis.io/not-after"
	minTokenSeconds  = 600
	SweepEverySecond = 5
)

// AdminCredential is what cluster-admin-credential returns: a bearer token for the API server.
type AdminCredential struct {
	ServiceAccount string `json:"service_account"`
	Token          string `json:"token"`
	NotAfter       int64  `json:"not_after"`
}

func adminName(grantID string) string {
	sum := sha256.Sum256([]byte(grantID))
	return "ztd-admin-" + hex.EncodeToString(sum[:10])
}

func (k *Kube) create(ctx context.Context, path string, obj any) ([]byte, error) {
	body, _ := json.Marshal(obj)
	status, raw, err := k.do(ctx, http.MethodPost, path, "application/json", body)
	if err != nil || (status != http.StatusCreated && status != http.StatusOK && status != http.StatusConflict) {
		return nil, fmt.Errorf("create %s: status %d", path, status)
	}
	return raw, nil
}

// IssueAdmin creates (or reuses) the grant's ServiceAccount and cluster-admin binding and returns a
// token for it.
func (k *Kube) IssueAdmin(ctx context.Context, grantID string, notAfter, now time.Time) (AdminCredential, error) {
	name := adminName(grantID)
	ns := url.PathEscape(k.Namespace)
	meta := map[string]any{"name": name, "labels": map[string]string{adminLabel: "true"},
		"annotations": map[string]string{adminGrantID: grantID, adminNotAfter: fmt.Sprint(notAfter.Unix())}}
	if _, err := k.create(ctx, "/api/v1/namespaces/"+ns+"/serviceaccounts", map[string]any{"metadata": meta}); err != nil {
		return AdminCredential{}, err
	}
	if _, err := k.create(ctx, "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", map[string]any{"metadata": meta,
		"roleRef":  map[string]string{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cluster-admin"},
		"subjects": []map[string]string{{"kind": "ServiceAccount", "name": name, "namespace": k.Namespace}}}); err != nil {
		return AdminCredential{}, err
	}
	seconds := max(int64(notAfter.Sub(now).Seconds())+1, minTokenSeconds)
	raw, err := k.create(ctx, "/api/v1/namespaces/"+ns+"/serviceaccounts/"+name+"/token",
		map[string]any{"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest", "spec": map[string]any{"expirationSeconds": seconds}})
	var tr struct {
		Status struct {
			Token string `json:"token"`
		} `json:"status"`
	}
	if err != nil || json.Unmarshal(raw, &tr) != nil || tr.Status.Token == "" {
		return AdminCredential{}, errors.New("token request failed")
	}
	return AdminCredential{ServiceAccount: k.Namespace + "/" + name, Token: tr.Status.Token, NotAfter: notAfter.Unix()}, nil
}

// Sweep deletes the binding and ServiceAccount of every cluster-admin grant that has ended or is
// revoked, and of every one whose state it cannot read: it fails closed. It returns the grant ids
// it ended.
func (k *Kube) Sweep(ctx context.Context, now time.Time) ([]string, error) {
	ns := url.PathEscape(k.Namespace)
	status, raw, err := k.do(ctx, http.MethodGet, "/api/v1/namespaces/"+ns+"/serviceaccounts?labelSelector="+url.QueryEscape(adminLabel+"=true"), "", nil)
	if err != nil || status != http.StatusOK {
		return nil, fmt.Errorf("sweep: status %d", status)
	}
	var list struct {
		Items []struct {
			Metadata struct {
				Name        string            `json:"name"`
				Annotations map[string]string `json:"annotations"`
			} `json:"metadata"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	var ended []string
	for _, sa := range list.Items {
		id := sa.Metadata.Annotations[adminGrantID]
		var notAfter int64
		_, scanErr := fmt.Sscan(sa.Metadata.Annotations[adminNotAfter], &notAfter)
		revoked, revErr := k.Revoked(ctx, id)
		if scanErr == nil && revErr == nil && !revoked && now.Unix() < notAfter && sa.Metadata.Name == adminName(id) {
			continue
		}
		for _, path := range []string{"/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/" + sa.Metadata.Name,
			"/api/v1/namespaces/" + ns + "/serviceaccounts/" + sa.Metadata.Name} {
			if status, _, err := k.do(ctx, http.MethodDelete, path, "", nil); err != nil || (status != http.StatusOK && status != http.StatusNotFound) {
				return ended, fmt.Errorf("sweep delete: status %d", status)
			}
		}
		ended = append(ended, id)
	}
	return ended, nil
}

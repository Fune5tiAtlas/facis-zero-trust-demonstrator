package accessrunner

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// The sweep ends a cluster-admin grant's binding and ServiceAccount once the grant has ended, is
// revoked, or its state cannot be read, and keeps the others.
func TestSweepEndsAdminGrants(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	sa := func(id, notAfter string) string {
		return fmt.Sprintf(`{"metadata":{"name":%q,"annotations":{%q:%q,%q:%q}}}`, adminName(id), adminGrantID, id, adminNotAfter, notAfter)
	}
	items := strings.Join([]string{
		sa("live", fmt.Sprint(now.Unix()+60)),
		sa("ended", fmt.Sprint(now.Unix())),
		sa("revoked", fmt.Sprint(now.Unix()+60)),
		sa("garbled", "soon"),
	}, ",")
	var mu sync.Mutex
	var deleted []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/configmaps/ztd-access-revocations"):
			_, _ = io.WriteString(w, `{"data":{"revoked":"revoked"}}`)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/serviceaccounts"):
			if r.URL.Query().Get("labelSelector") != adminLabel+"=true" {
				t.Errorf("selector %q", r.URL.Query().Get("labelSelector"))
			}
			_, _ = io.WriteString(w, `{"items":[`+items+`]}`)
		case r.Method == http.MethodDelete:
			mu.Lock()
			deleted = append(deleted, r.URL.Path)
			mu.Unlock()
			_, _ = io.WriteString(w, "{}")
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	file := filepath.Join(t.TempDir(), "token")
	_ = os.WriteFile(file, []byte("sa-token"), 0o600)
	k := &Kube{API: server.URL, TokenFile: file, HTTP: server.Client(), Namespace: "ztd-access"}

	ended, err := k.Sweep(t.Context(), now)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(ended)
	if !slices.Equal(ended, []string{"ended", "garbled", "revoked"}) {
		t.Errorf("ended %v", ended)
	}
	if len(deleted) != 6 {
		t.Errorf("deleted %v", deleted)
	}
	for _, path := range deleted {
		if strings.HasSuffix(path, adminName("live")) {
			t.Errorf("deleted a live grant's %s", path)
		}
	}
}

// cluster-admin-credential takes no parameters and only the cluster-admin role grants it.
func TestClusterAdminIsItsOwnRole(t *testing.T) {
	s := &Server{Plane: []string{"ztd-data"}}
	if s.check(OpClusterAdmin, params{}) != nil || s.check(OpClusterAdmin, params{Namespace: "ztd-data"}) == nil {
		t.Error("parameters of cluster-admin-credential")
	}
	for role, ops := range Roles {
		if slices.Contains(ops, OpClusterAdmin) != (role == "cluster-admin") {
			t.Errorf("role %s and cluster-admin-credential", role)
		}
	}
}

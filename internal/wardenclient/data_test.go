package wardenclient_test

import (
	"errors"
	"fmt"
	"net/http"
	"sort"
	"sync"
	"testing"

	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
)

// connected runs Connect against a fake Warden for a session of namespace
// sessionNS, with the provider in namespace providerNS.
func connected(t *testing.T, sessionNS, providerNS string) (*fakeWarden, *wardenclient.Data) {
	t.Helper()
	f, signIn, expires := signedIn(t, sessionNS, "warden-admin")
	f.answer(selfPath, http.StatusOK, self(sessionNS+"/", granted("warden-admin"), expires))
	f.answer("/v1/sys/roles", http.StatusOK, map[string]any{"data": map[string]any{}})
	d, _, err := connect(t, f.URL(), providerNS, signIn, "")
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	return f, d
}

// Twenty calls at once, each with its own namespace, as Terraform's parallel
// calls do: each request carries its own namespace, the role, and a proof the
// fake accepts. Run under -race.
func TestData_ClientParallel(t *testing.T) {
	f, d := connected(t, "team-a", "team-a")
	before := len(f.seen())

	const n = 20
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := range n {
		wg.Go(func() {
			c, err := d.Client(fmt.Sprintf("dev-%02d", i))
			if err != nil {
				errs <- err
				return
			}
			resp, err := c.RawRequestWithContext(t.Context(), c.NewRequest(http.MethodGet, "/v1/sys/roles"))
			if resp != nil {
				_ = resp.Body.Close()
			}
			if err != nil {
				errs <- err
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("request: %v", err)
	}

	seen := f.seen()[before:]
	var namespaces []string
	for _, r := range seen {
		if r.role != "warden-admin" {
			t.Errorf("a request carried role %q", r.role)
		}
		namespaces = append(namespaces, r.namespace)
	}
	sort.Strings(namespaces)
	if len(namespaces) != n {
		t.Fatalf("%d requests reached the server, want %d", len(namespaces), n)
	}
	for i, ns := range namespaces {
		if want := fmt.Sprintf("team-a/dev-%02d", i); ns != want {
			t.Errorf("namespace %d = %q, want %q", i, ns, want)
		}
	}
}

func TestData_ClientNamespace(t *testing.T) {
	tests := []struct {
		provider, relative, want string
	}{
		{provider: "team-a", relative: "", want: "team-a"},
		{provider: "team-a", relative: "dev", want: "team-a/dev"},
		{provider: "team-a", relative: "dev/eu", want: "team-a/dev/eu"},
		{provider: "", relative: "", want: ""},
		{provider: "", relative: "team-b", want: "team-b"},
	}
	for _, tt := range tests {
		t.Run(tt.provider+"+"+tt.relative, func(t *testing.T) {
			_, d := connected(t, tt.provider, tt.provider)
			c, err := d.Client(tt.relative)
			if err != nil {
				t.Fatalf("Client: %v", err)
			}
			if got := c.Namespace(); got != tt.want {
				t.Errorf("namespace = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestData_ClientRefuses(t *testing.T) {
	_, d := connected(t, "team-a", "team-a")
	for _, ns := range []string{"..", "../team-b", "/team-b", "dev/", "dev//eu", "./dev"} {
		t.Run(ns, func(t *testing.T) {
			_, err := d.Client(ns)
			var nsErr *wardenclient.RelativeNamespaceError
			if !errors.As(err, &nsErr) {
				t.Fatalf("err = %v, want a *RelativeNamespaceError", err)
			}
			if nsErr.Provider != "team-a" {
				t.Errorf("Provider = %q, want the provider's namespace", nsErr.Provider)
			}
		})
	}
}

// Calls get copies: changing one changes neither Data nor the next copy.
func TestData_CallerIsACopy(t *testing.T) {
	_, d := connected(t, "team-a", "team-a")
	c := d.Caller()
	c.Entity.Name = "mallory"
	if got := d.Caller().Entity.Name; got != "ada" {
		t.Errorf("Entity.Name = %q after changing a copy", got)
	}
}

func TestData_ServerAtLeast(t *testing.T) {
	tests := []struct {
		version, minimum string
		want             bool
	}{
		{version: "0.23.0", minimum: "0.23.0", want: true},
		{version: "0.23.0", minimum: "0.24.0", want: false},
		{version: "0.24.1", minimum: "0.24.0", want: true},
		{version: "0.24.0-rc.1", minimum: "0.24.0", want: true},
		{version: "1.0.0", minimum: "0.24.0", want: true},
		{version: "dev", minimum: "9.0.0", want: true},
		{version: "v0.23.0", minimum: "9.0.0", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.version+">="+tt.minimum, func(t *testing.T) {
			f, signIn, expires := signedIn(t, "team-a", "warden-admin")
			f.answer(healthPath, http.StatusOK, health(tt.version))
			f.answer(selfPath, http.StatusOK, self("team-a/", granted("warden-admin"), expires))
			d, _, err := connect(t, f.URL(), "team-a", signIn, "")
			if err != nil {
				t.Fatalf("Connect: %v", err)
			}
			if got := d.ServerAtLeast(tt.minimum); got != tt.want {
				t.Errorf("ServerAtLeast(%q) = %v, want %v", tt.minimum, got, tt.want)
			}
			if got := d.ServerVersion(); got != tt.version {
				t.Errorf("ServerVersion() = %q, want %q as reported", got, tt.version)
			}
		})
	}
}

package wardenapi_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/WardenGateway/terraform-provider-warden/internal/diags"
	"github.com/WardenGateway/terraform-provider-warden/internal/wardenapi"
	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
	"github.com/stephnangue/warden/api"
)

// noSignIn presents no credential: the fake checks none.
type noSignIn struct{}

func (noSignIn) Method() string        { return "test" }
func (noSignIn) TLS(*api.Config) error { return nil }
func (noSignIn) Attach(context.Context, *api.Client, string, string) (*wardenclient.Credential, error) {
	return &wardenclient.Credential{}, nil
}

// seen is a request the fake received.
type seen struct {
	method, path string
	body         map[string]any
}

// fake answers every request with status and body, and records it.
func fake(t *testing.T, status int, body string) (*api.Client, *seen) {
	t.Helper()
	got := &seen{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.method, got.path = r.Method, r.URL.Path
		if b, _ := io.ReadAll(r.Body); len(b) > 0 {
			if err := json.Unmarshal(b, &got.body); err != nil {
				t.Errorf("the request's body is not JSON: %s", b)
			}
		}
		if body != "" {
			w.Header().Set("Content-Type", "application/json")
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	base, err := wardenclient.New(wardenclient.Settings{Address: srv.URL}, noSignIn{})
	if err != nil {
		t.Fatal(err)
	}
	return base.Client, got
}

func TestReadPath(t *testing.T) {
	c, got := fake(t, http.StatusOK, `{"data":{"user_claim":"sub"},"warnings":["a warning"]}`)
	res, err := wardenapi.ReadPath(t.Context(), c, "auth/ci/config")
	if err != nil {
		t.Fatal(err)
	}
	if got.method != http.MethodGet || got.path != "/v1/auth/ci/config" {
		t.Errorf("request = %s %s, want GET /v1/auth/ci/config", got.method, got.path)
	}
	if res.Data["user_claim"] != "sub" || len(res.Warnings) != 1 || res.Warnings[0] != "a warning" {
		t.Errorf("resource = %+v", res)
	}
}

func TestWritePath(t *testing.T) {
	c, got := fake(t, http.StatusNoContent, "")
	res, err := wardenapi.WritePath(t.Context(), c, "auth/ci/config", map[string]any{"user_claim": "email"})
	if err != nil {
		t.Fatal(err)
	}
	if got.method != http.MethodPut || got.path != "/v1/auth/ci/config" || got.body["user_claim"] != "email" {
		t.Errorf("request = %s %s %v, want PUT /v1/auth/ci/config with user_claim", got.method, got.path, got.body)
	}
	if res == nil || len(res.Data) != 0 {
		t.Errorf("a 204 gave %+v, want an empty resource", res)
	}
}

func TestDeletePath(t *testing.T) {
	c, got := fake(t, http.StatusOK, `{"data":{"status":"done"}}`)
	res, err := wardenapi.DeletePath(t.Context(), c, "auth/ci/trust-domain/prod.example.org")
	if err != nil {
		t.Fatal(err)
	}
	if got.method != http.MethodDelete || got.path != "/v1/auth/ci/trust-domain/prod.example.org" {
		t.Errorf("request = %s %s", got.method, got.path)
	}
	if res.Data["status"] != "done" {
		t.Errorf("resource = %+v", res)
	}
}

// Every call keeps a 404, Warden's or not, as an error; diags.NotFound tells
// Warden's own apart.
func TestNotFoundStays(t *testing.T) {
	type call func(context.Context, *api.Client) error
	calls := map[string]call{
		"read": func(ctx context.Context, c *api.Client) error {
			_, err := wardenapi.ReadPath(ctx, c, "auth/ci/config")
			return err
		},
		"write": func(ctx context.Context, c *api.Client) error {
			_, err := wardenapi.WritePath(ctx, c, "auth/ci/config", nil)
			return err
		},
		"delete": func(ctx context.Context, c *api.Client) error {
			_, err := wardenapi.DeletePath(ctx, c, "auth/ci/config")
			return err
		},
	}
	bodies := []struct {
		name    string
		body    string
		wardens bool
	}{
		{name: "Warden's 404", body: `{"errors":["no handler for route \"auth/ci/config\""]}`, wardens: true},
		// The api's Operator returns nothing for this one: the 404 would be
		// lost. It isn't Warden's answer, which always has a body, so it is
		// an error, and not a "gone".
		{name: "a 404 with no body", body: "", wardens: false},
		{name: "a proxy's page", body: "<html>Not Found</html>", wardens: false},
	}
	for name, do := range calls {
		for _, b := range bodies {
			t.Run(name+", "+b.name, func(t *testing.T) {
				c, _ := fake(t, http.StatusNotFound, b.body)
				err := do(t.Context(), c)
				if err == nil {
					t.Fatal("a 404 gave no error")
				}
				if got := diags.NotFound(err); got != b.wardens {
					t.Errorf("NotFound = %v, want %v: %v", got, b.wardens, err)
				}
			})
		}
	}
}

package wardenclient_test

import (
	"context"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
	"github.com/stephnangue/warden/api"
)

// These tests set WARDEN_* variables with t.Setenv, so none of them runs in
// parallel.

// noSignIn is a sign-in that adds nothing, as the session does at TLS.
type noSignIn struct{}

func (noSignIn) Method() string          { return "test" }
func (noSignIn) TLS(_ *api.Config) error { return nil }
func (noSignIn) Attach(_ context.Context, _ *api.Client, _, _ string) (*wardenclient.Credential, error) {
	return &wardenclient.Credential{}, nil
}

// failingTLS is a sign-in whose TLS step fails.
type failingTLS struct{ noSignIn }

func (failingTLS) TLS(_ *api.Config) error { return errors.New("no certificate") }

// cleanEnv blanks every WARDEN_* variable, so the developer's shell can't
// change a result. The api reads an empty variable as unset.
func cleanEnv(t *testing.T) {
	t.Helper()
	for _, kv := range os.Environ() {
		if name, _, _ := strings.Cut(kv, "="); strings.HasPrefix(name, "WARDEN_") {
			t.Setenv(name, "")
		}
	}
}

func ptr(s string) *string { return &s }

func newBase(t *testing.T, s wardenclient.Settings) *wardenclient.Base {
	t.Helper()
	b, err := wardenclient.New(s, noSignIn{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return b
}

func TestNew_NoAddress(t *testing.T) {
	cleanEnv(t)

	_, err := wardenclient.New(wardenclient.Settings{}, noSignIn{})
	if !errors.Is(err, wardenclient.ErrNoAddress) {
		t.Fatalf("err = %v, want ErrNoAddress", err)
	}
}

func TestNew_AddressAttributeBeatsEnvironment(t *testing.T) {
	cleanEnv(t)
	t.Setenv(api.EnvWardenAddress, "https://env.example.com")

	if got := newBase(t, wardenclient.Settings{}).Client.Address(); got != "https://env.example.com" {
		t.Errorf("with WARDEN_ADDR only: address = %q", got)
	}
	b := newBase(t, wardenclient.Settings{Address: "https://attr.example.com"})
	if got := b.Client.Address(); got != "https://attr.example.com" {
		t.Errorf("with both: address = %q, want the attribute's", got)
	}
	if b.Address != "https://attr.example.com" {
		t.Errorf("Base.Address = %q", b.Address)
	}
}

func TestNew_Namespace(t *testing.T) {
	tests := []struct {
		name string
		attr *string
		env  string
		want string // "" is the root: no namespace header
	}{
		{name: "nothing set is the root", want: ""},
		{name: "environment", env: "team-b", want: "team-b"},
		{name: "attribute beats environment", attr: ptr("team-a"), env: "team-b", want: "team-a"},
		{name: "empty attribute is the root", attr: ptr(""), env: "team-b", want: ""},
		{name: "slash attribute is the root", attr: ptr("/"), env: "team-b", want: ""},
		{name: "slashes are dropped", attr: ptr("/team-a/dev/"), want: "team-a/dev"},
		{name: "environment slashes are dropped", env: "team-b/", want: "team-b"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cleanEnv(t)
			t.Setenv(api.EnvWardenNamespace, tt.env)

			b := newBase(t, wardenclient.Settings{Address: "https://warden.example.com", Namespace: tt.attr})
			if b.Namespace != tt.want {
				t.Errorf("Base.Namespace = %q, want %q", b.Namespace, tt.want)
			}
			if got := b.Client.Namespace(); got != tt.want {
				t.Errorf("namespace header = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestNew_RefusesNamespace(t *testing.T) {
	for _, ns := range []string{"team-a//dev", "team-a/../team-b", "./team-a"} {
		t.Run(ns, func(t *testing.T) {
			cleanEnv(t)

			_, err := wardenclient.New(wardenclient.Settings{Address: "https://warden.example.com", Namespace: ptr(ns)}, noSignIn{})
			var nsErr *wardenclient.NamespaceError
			if !errors.As(err, &nsErr) {
				t.Fatalf("err = %v, want a *NamespaceError", err)
			}
		})
	}
}

func TestNew_RefusesAddress(t *testing.T) {
	tests := []struct {
		addr       string
		reason     string
		mustNotSay string
	}{
		{addr: "https://ada:s3cret@warden.example.com", reason: "user and password", mustNotSay: "s3cret"},
		{addr: "https://ada:s3cret@warden.example.com:bad", reason: "not a URL", mustNotSay: "s3cret"},
		{addr: "unix:///run/warden.sock", reason: "only http and https"},
		{addr: "ftp://warden.example.com", reason: "only http and https"},
		{addr: "https://", reason: "no host"},
	}
	for _, tt := range tests {
		t.Run(tt.addr, func(t *testing.T) {
			cleanEnv(t)

			_, err := wardenclient.New(wardenclient.Settings{Address: tt.addr}, noSignIn{})
			var addrErr *wardenclient.AddressError
			if !errors.As(err, &addrErr) {
				t.Fatalf("err = %v, want an *AddressError", err)
			}
			if !strings.Contains(err.Error(), tt.reason) {
				t.Errorf("err = %q, want it to say %q", err, tt.reason)
			}
			if tt.mustNotSay != "" && strings.Contains(err.Error(), tt.mustNotSay) {
				t.Errorf("err = %q prints the password", err)
			}
		})
	}
}

func TestNew_SRVLookupOff(t *testing.T) {
	cleanEnv(t)
	t.Setenv(api.EnvWardenSRVLookup, "true")

	b := newBase(t, wardenclient.Settings{Address: "https://warden.example.com"})
	if b.Client.SRVLookup() {
		t.Error("SRV lookup is on")
	}
	if !hasWarning(b, api.EnvWardenSRVLookup) {
		t.Errorf("no warning naming %s: %+v", api.EnvWardenSRVLookup, b.Warnings)
	}
}

func TestNew_InsecureTransportWarnings(t *testing.T) {
	tests := []struct {
		name       string
		addr       string
		skipVerify string
		want       string // a warning summary's start; "" for no warning
	}{
		{name: "https", addr: "https://warden.example.com"},
		{name: "http to loopback", addr: "http://127.0.0.1:8400"},
		{name: "http to localhost", addr: "http://localhost:8400"},
		{name: "http to IPv6 loopback", addr: "http://[::1]:8400"},
		{name: "http to another host", addr: "http://warden.example.com", want: "The connection to Warden is not encrypted"},
		{name: "skip verify", addr: "https://warden.example.com", skipVerify: "true", want: "TLS verification is off"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cleanEnv(t)
			t.Setenv(api.EnvWardenSkipVerify, tt.skipVerify)

			b := newBase(t, wardenclient.Settings{Address: tt.addr})
			if tt.want == "" {
				if len(b.Warnings) != 0 {
					t.Errorf("warnings = %+v, want none", b.Warnings)
				}
				return
			}
			if !hasWarning(b, tt.want) {
				t.Errorf("warnings = %+v, want %q", b.Warnings, tt.want)
			}
		})
	}
}

// New's two transport warnings name what a reader of the traffic would get:
// a bearer JWT works for whoever reads it, unlike a key-bound ticket.
func TestNew_WarningsNameTheCredential(t *testing.T) {
	tests := []struct {
		name   string
		signIn wardenclient.SignIn
		want   []string
	}{
		{
			name:   "session",
			signIn: wardenclient.NewSessionSignIn(),
			want: []string{
				"the host that receives the session's ticket,",
				"The session's ticket travels unencrypted to http://warden.example.com. Use an https address.",
			},
		},
		{
			name:   "jwt",
			signIn: wardenclient.NewJWTSignIn(wardenclient.JWTConfig{}),
			want: []string{
				"the host that receives the JWT,",
				"The JWT travels unencrypted to http://warden.example.com. Whoever reads it can use it until it expires. Use an https address.",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cleanEnv(t)
			t.Setenv(api.EnvWardenSRVLookup, "true")

			b, err := wardenclient.New(wardenclient.Settings{Address: "http://warden.example.com"}, tt.signIn)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			if len(b.Warnings) != len(tt.want) {
				t.Fatalf("warnings = %+v, want %d", b.Warnings, len(tt.want))
			}
			for i, want := range tt.want {
				if !strings.Contains(b.Warnings[i].Detail, want) {
					t.Errorf("warning %d = %q, want it to hold %q", i, b.Warnings[i].Detail, want)
				}
			}
		})
	}
}

// Warden refuses X-Warden-Auth-Namespace beside a ticket: the session names
// its own namespace.
func TestNew_SessionSendsNoAuthNamespace(t *testing.T) {
	f, signIn, expires := signedIn(t, "team-a", "deployer")
	f.answer(selfPath, http.StatusOK, self("team-a", granted("deployer"), expires))
	cleanEnv(t)
	t.Setenv(api.EnvWardenAuthNamespace, "team-a")

	if _, _, err := connectKeepEnv(t, f, "team-a", signIn, ""); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	seen := f.seen()
	if len(seen) == 0 {
		t.Fatal("no request sent")
	}
	for _, r := range seen {
		if r.authNamespace != "" || r.bearer != "" {
			t.Errorf("%s: auth namespace %q, bearer %q, want neither", r.path, r.authNamespace, r.bearer)
		}
	}
}

func TestNew_EnvironmentErrorNamesTheVariable(t *testing.T) {
	cleanEnv(t)
	t.Setenv(api.EnvWardenSkipVerify, "maybe")

	_, err := wardenclient.New(wardenclient.Settings{Address: "https://warden.example.com"}, noSignIn{})
	var envErr *wardenclient.EnvironmentError
	if !errors.As(err, &envErr) {
		t.Fatalf("err = %v, want an *EnvironmentError", err)
	}
	if !strings.Contains(err.Error(), api.EnvWardenSkipVerify) {
		t.Errorf("err = %q, want it to name %s", err, api.EnvWardenSkipVerify)
	}
}

func TestNew_SignInTLSError(t *testing.T) {
	cleanEnv(t)

	_, err := wardenclient.New(wardenclient.Settings{Address: "https://warden.example.com"}, failingTLS{})
	var tlsErr *wardenclient.SignInTLSError
	if !errors.As(err, &tlsErr) || tlsErr.Method != "test" {
		t.Fatalf("err = %v, want a *SignInTLSError for method test", err)
	}
}

// What the environment may and may not do, seen from the server: WARDEN_CACERT
// is honoured, while a broken WARDEN_CLIENT_CERT changes nothing and
// WARDEN_TOKEN, WARDEN_AUTH_NAMESPACE and WARDEN_ROLE never reach a request.
func TestNew_EnvironmentSeenFromTheServer(t *testing.T) {
	var (
		mu  sync.Mutex
		got http.Header
	)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = r.Header.Clone()
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"initialized":true,"sealed":false,"standby":false,"version":"0.23.0"}`))
	}))
	// The no-CA case makes the server log a handshake error it expects.
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)

	caFile := filepath.Join(t.TempDir(), "ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	send := func(t *testing.T) error {
		t.Helper()
		b := newBase(t, wardenclient.Settings{
			Address:   srv.URL,
			Namespace: ptr("team-a"),
			UserAgent: "terraform-provider-warden/test",
		})
		resp, err := b.Client.RawRequestWithContext(t.Context(), b.Client.NewRequest(http.MethodGet, "/v1/sys/health"))
		if resp != nil {
			_ = resp.Body.Close()
		}
		return err
	}

	t.Run("without WARDEN_CACERT the server is not trusted", func(t *testing.T) {
		cleanEnv(t)
		t.Setenv(api.EnvWardenMaxRetries, "0")
		if err := send(t); err == nil {
			t.Fatal("request succeeded without the CA: the test server is trusted some other way")
		}
	})

	t.Run("WARDEN_CACERT honoured, credentials ignored", func(t *testing.T) {
		cleanEnv(t)
		t.Setenv(api.EnvWardenCACert, caFile)
		t.Setenv(api.EnvWardenClientCert, filepath.Join(t.TempDir(), "missing.crt"))
		t.Setenv(api.EnvWardenClientKey, filepath.Join(t.TempDir(), "missing.key"))
		t.Setenv(api.EnvWardenToken, "TOKEN-CANARY")
		t.Setenv(api.EnvWardenAuthNamespace, "parent")
		t.Setenv(api.EnvWardenRole, "role-canary")

		if err := send(t); err != nil {
			t.Fatalf("request: %v", err)
		}

		mu.Lock()
		defer mu.Unlock()
		for _, h := range []string{api.TokenHeaderName, api.AuthNamespaceHeaderName, api.RoleHeaderName, "Authorization"} {
			if v := got.Get(h); v != "" {
				t.Errorf("%s reached the server: %q", h, v)
			}
		}
		if v := got.Get(api.NamespaceHeaderName); v != "team-a" {
			t.Errorf("%s = %q, want team-a", api.NamespaceHeaderName, v)
		}
		if v := got.Get("User-Agent"); v != "terraform-provider-warden/test" {
			t.Errorf("User-Agent = %q", v)
		}
	})
}

func hasWarning(b *wardenclient.Base, start string) bool {
	for _, w := range b.Warnings {
		if strings.HasPrefix(w.Summary, start) {
			return true
		}
	}
	return false
}

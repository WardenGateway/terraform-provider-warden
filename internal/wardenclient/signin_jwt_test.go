package wardenclient_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
	"github.com/stephnangue/warden/api"
)

// The tests of the jwt sign-in, through New and Connect, against the fake
// Warden. They set WARDEN_* variables, so none runs in parallel.

const (
	pipelineRole    = "infra-pipeline"
	pipelineSubject = "repo:acme/infra:environment:production"
	tfcVariable     = "TFC_WORKLOAD_IDENTITY_TOKEN"
	readPathJWT     = "/v1/team-a/dev/read"
)

// testClock is the sign-in's clock, moved by hand.
type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestClock() *testClock {
	return &testClock{now: time.Now().Truncate(time.Second)}
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// newJWT makes a GitHub-like ID token for sub that expires at exp, or never
// when exp is zero. The signature is made up: the provider never verifies
// one, and the fake accepts a token by its value.
func newJWT(t *testing.T, sub string, exp time.Time) string {
	t.Helper()
	claims := map[string]any{
		"iss": "https://token.actions.githubusercontent.com",
		"sub": sub,
		"aud": "warden",
		"iat": time.Now().Unix(),
	}
	if !exp.IsZero() {
		claims["exp"] = exp.Unix()
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding
	return enc.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." +
		enc.EncodeToString(payload) + "." + enc.EncodeToString([]byte("signature-"+sub))
}

// writeToken writes tok to path, as a platform writes its token file.
func writeToken(t *testing.T, path, tok string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(tok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// tokenFile writes tok to a new file and returns its path.
func tokenFile(t *testing.T, tok string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "warden-token")
	writeToken(t, path, tok)
	return path
}

// jwtSelf is sys/introspect/self's answer for a JWT checked in namespace ns,
// with role's grant. Warden gives no expiry for a JWT.
func jwtSelf(ns string, role map[string]any) map[string]any {
	return map[string]any{"data": map[string]any{
		"credential": "jwt",
		"namespace":  ns,
		"principal":  pipelineSubject,
		"kind":       "agent",
		"entity":     map[string]any{"name": "terraform-runner", "id": "ent-2", "state": "active", "governed": true},
		"role":       role,
		"key_bound":  false,
	}}
}

// jwtWarden starts a fake Warden that accepts tokens as bearers and grants
// the pipeline's role in namespace ns.
func jwtWarden(t *testing.T, ns string, tokens ...string) *fakeWarden {
	t.Helper()
	f := newFakeWarden(t)
	f.acceptBearer(tokens...)
	f.answer(selfPath, http.StatusOK, jwtSelf(ns, granted(pipelineRole)))
	return f
}

// connectKeepEnv is connect without cleanEnv: the test sets the environment
// it wants after its own cleanEnv.
func connectKeepEnv(t *testing.T, f *fakeWarden, ns string, signIn wardenclient.SignIn, roleAttr string) (*wardenclient.Data, []wardenclient.Warning, error) {
	t.Helper()
	b, err := wardenclient.New(wardenclient.Settings{Address: f.URL(), Namespace: &ns}, signIn,
		wardenclient.WithRetryWaits(time.Millisecond, 2*time.Millisecond))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return wardenclient.Connect(t.Context(), b, signIn, roleAttr)
}

// read sends a GET of readPathJWT with c.
func read(t *testing.T, c *api.Client) error {
	t.Helper()
	resp, err := c.RawRequestWithContext(t.Context(), c.NewRequest(http.MethodGet, readPathJWT))
	if resp != nil {
		_ = resp.Body.Close()
	}
	return err
}

func TestJWTSignIn_Connect(t *testing.T) {
	cleanEnv(t)
	clock := newTestClock()
	tok := newJWT(t, pipelineSubject, clock.Now().Add(5*time.Minute))
	f := jwtWarden(t, "team-a", tok)
	f.answer(readPathJWT, http.StatusOK, map[string]any{"data": map[string]any{}})
	signIn := wardenclient.NewJWTSignIn(wardenclient.JWTConfig{TokenFile: tokenFile(t, tok)}, wardenclient.WithClock(clock.Now))

	data, warnings, err := connectKeepEnv(t, f, "team-a", signIn, pipelineRole)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if len(warnings) != 0 {
		t.Errorf("warnings = %+v, want none", warnings)
	}

	cred := data.SignIn().Credential
	if data.SignIn().Method != "jwt" || cred.Type != "jwt" || cred.Namespace != "team-a" || !cred.SkipFloor {
		t.Errorf("sign-in = %+v", data.SignIn())
	}
	if !cred.ExpiresAt.IsZero() || cred.KeyBound || cred.DefaultRole != "" || cred.Mount != "" {
		t.Errorf("credential = %+v: a JWT has no expiry, key, role or mount of its own", cred)
	}
	if cred.Claims.Subject != pipelineSubject || !cred.Claims.ExpiresAt.Equal(clock.Now().Add(5*time.Minute)) {
		t.Errorf("claims = %+v", cred.Claims)
	}
	if c := data.Caller(); c.Credential != "jwt" || c.Principal != pipelineSubject || c.KeyBound || !c.ExpiresAt.IsZero() {
		t.Errorf("caller = %+v", c)
	}

	// Every request, Connect's and a resource's, on the base client and on
	// a copy, presents the token and the auth namespace, and no ticket: the
	// fake fails the test on a ticket beside a bearer.
	dev, err := data.Client("dev")
	if err != nil {
		t.Fatal(err)
	}
	if err := read(t, dev); err != nil {
		t.Fatalf("read: %v", err)
	}
	if err := read(t, dev.WithRole("")); err != nil {
		t.Fatalf("read without a role: %v", err)
	}
	seen := f.seen()
	if want := []string{healthPath, selfPath, readPathJWT, readPathJWT}; fmt.Sprint(f.paths()) != fmt.Sprint(want) {
		t.Fatalf("paths = %q, want %q", f.paths(), want)
	}
	for _, r := range seen {
		if r.bearer != tok {
			t.Errorf("%s presents bearer %q, want the token", r.path, r.bearer)
		}
		if r.authNamespace != "team-a" {
			t.Errorf("%s: auth namespace = %q, want team-a", r.path, r.authNamespace)
		}
	}
	if seen[2].namespace != "team-a/dev" || seen[2].role != pipelineRole {
		t.Errorf("the copy's request = %+v", seen[2])
	}
}

// Warden answers no expiry for a JWT today; were it to answer one, the
// session's floor must not refuse a token the source replaces.
func TestJWTSignIn_NoFloor(t *testing.T) {
	cleanEnv(t)
	clock := newTestClock()
	tok := newJWT(t, pipelineSubject, clock.Now().Add(time.Minute))
	f := jwtWarden(t, "team-a", tok)
	f.answer(selfPath, http.StatusOK, map[string]any{"data": map[string]any{
		"credential": "jwt",
		"namespace":  "team-a",
		"role":       granted(pipelineRole),
		"expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339),
	}})
	signIn := wardenclient.NewJWTSignIn(wardenclient.JWTConfig{TokenFile: tokenFile(t, tok)}, wardenclient.WithClock(clock.Now))

	if _, _, err := connectKeepEnv(t, f, "team-a", signIn, pipelineRole); err != nil {
		t.Fatalf("Connect: %v", err)
	}
}

func TestJWTSignIn_SourceErrors(t *testing.T) {
	clock := newTestClock()
	valid := newJWT(t, pipelineSubject, clock.Now().Add(time.Hour))
	expired := newJWT(t, pipelineSubject, clock.Now().Add(-time.Minute))
	const wardenToken = "wds.c2VjcmV0LXdhcmRlbi10b2tlbg"

	tests := []struct {
		name   string
		setup  func(t *testing.T) wardenclient.JWTConfig
		kind   wardenclient.JWTErrorKind
		source wardenclient.TokenSource
		is     error
	}{
		{
			name: "a missing file",
			setup: func(t *testing.T) wardenclient.JWTConfig {
				return wardenclient.JWTConfig{TokenFile: filepath.Join(t.TempDir(), "missing")}
			},
			kind: wardenclient.JWTFileUnreadable,
			is:   fs.ErrNotExist,
		},
		{
			name: "a file with no permission",
			setup: func(t *testing.T) wardenclient.JWTConfig {
				if os.Geteuid() == 0 {
					t.Skip("root reads a file whatever its mode")
				}
				path := tokenFile(t, valid)
				if err := os.Chmod(path, 0); err != nil {
					t.Fatal(err)
				}
				return wardenclient.JWTConfig{TokenFile: path}
			},
			kind: wardenclient.JWTFileUnreadable,
			is:   fs.ErrPermission,
		},
		{
			name:  "a directory",
			setup: func(t *testing.T) wardenclient.JWTConfig { return wardenclient.JWTConfig{TokenFile: t.TempDir()} },
			kind:  wardenclient.JWTFileUnreadable,
		},
		{
			name:  "an empty file",
			setup: func(t *testing.T) wardenclient.JWTConfig { return wardenclient.JWTConfig{TokenFile: tokenFile(t, " ")} },
			kind:  wardenclient.JWTFileEmpty,
		},
		{
			name:   "token_env names a variable that is unset",
			setup:  func(*testing.T) wardenclient.JWTConfig { return wardenclient.JWTConfig{TokenEnv: tfcVariable} },
			kind:   wardenclient.JWTVariableUnset,
			source: wardenclient.TokenSource{Kind: wardenclient.TokenVariable, Name: tfcVariable, Attr: "jwt.token_env"},
		},
		{
			name:   "jwt = {} with WARDEN_TOKEN unset",
			setup:  func(*testing.T) wardenclient.JWTConfig { return wardenclient.JWTConfig{} },
			kind:   wardenclient.JWTVariableUnset,
			source: wardenclient.TokenSource{Kind: wardenclient.TokenVariable, Name: api.EnvWardenToken},
		},
		{
			name: "a Warden token in WARDEN_TOKEN",
			setup: func(t *testing.T) wardenclient.JWTConfig {
				t.Setenv(api.EnvWardenToken, wardenToken)
				return wardenclient.JWTConfig{}
			},
			kind:   wardenclient.JWTMalformed,
			source: wardenclient.TokenSource{Kind: wardenclient.TokenVariable, Name: api.EnvWardenToken},
		},
		{
			name: "expired at Configure",
			setup: func(t *testing.T) wardenclient.JWTConfig {
				return wardenclient.JWTConfig{TokenFile: tokenFile(t, expired)}
			},
			kind: wardenclient.JWTExpired,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cleanEnv(t)
			t.Setenv(tfcVariable, "")
			cfg := tt.setup(t)
			f := jwtWarden(t, "team-a", valid)
			signIn := wardenclient.NewJWTSignIn(cfg, wardenclient.WithClock(clock.Now))

			_, _, err := connectKeepEnv(t, f, "team-a", signIn, pipelineRole)
			var jwtErr *wardenclient.JWTError
			if !errors.As(err, &jwtErr) || jwtErr.Kind != tt.kind {
				t.Fatalf("err = %v, want a *JWTError of kind %d", err, tt.kind)
			}
			if tt.is != nil && !errors.Is(err, tt.is) {
				t.Errorf("err = %v, want it to wrap %v", err, tt.is)
			}
			want := tt.source
			if cfg.TokenFile != "" {
				want = wardenclient.TokenSource{Kind: wardenclient.TokenFile, Name: cfg.TokenFile, Attr: "jwt.token_file"}
			}
			if jwtErr.Source != want {
				t.Errorf("Source = %+v, want %+v", jwtErr.Source, want)
			}
			for _, secret := range []string{valid, expired, wardenToken, strings.Split(valid, ".")[1]} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("the error prints a token: %v", err)
				}
			}
			if paths := f.paths(); len(paths) != 0 {
				t.Errorf("requests sent: %q", paths)
			}
		})
	}
}

// A JWT in WARDEN_TOKEN, there for warden commands, never reaches a request
// when the provider block names another source: the fake fails the test on
// a bearer it was not told to accept.
func TestJWTSignIn_WardenTokenNotSent(t *testing.T) {
	clock := newTestClock()
	tok := newJWT(t, pipelineSubject, clock.Now().Add(time.Hour))
	for name, cfg := range map[string]wardenclient.JWTConfig{
		"token_file": {TokenFile: tokenFile(t, tok)},
		"token_env":  {TokenEnv: tfcVariable},
	} {
		t.Run(name, func(t *testing.T) {
			cleanEnv(t)
			t.Setenv(tfcVariable, tok)
			t.Setenv(api.EnvWardenToken, newJWT(t, "someone-else", clock.Now().Add(time.Hour)))
			f := jwtWarden(t, "team-a", tok)
			signIn := wardenclient.NewJWTSignIn(cfg, wardenclient.WithClock(clock.Now))

			if _, _, err := connectKeepEnv(t, f, "team-a", signIn, pipelineRole); err != nil {
				t.Fatalf("Connect: %v", err)
			}
			seen := f.seen()
			if len(seen) == 0 {
				t.Fatal("no request sent")
			}
			for _, r := range seen {
				if r.bearer != tok {
					t.Errorf("%s presents another bearer", r.path)
				}
			}
		})
	}
}

func TestJWTSignIn_WardenToken(t *testing.T) {
	cleanEnv(t)
	clock := newTestClock()
	tok := newJWT(t, pipelineSubject, clock.Now().Add(time.Hour))
	t.Setenv(api.EnvWardenToken, "  "+tok+"\n")
	f := jwtWarden(t, "team-a", tok)
	signIn := wardenclient.NewJWTSignIn(wardenclient.JWTConfig{}, wardenclient.WithClock(clock.Now))

	if _, _, err := connectKeepEnv(t, f, "team-a", signIn, pipelineRole); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if seen := f.seen(); len(seen) == 0 || seen[0].bearer != tok {
		t.Errorf("requests = %+v, want the token without its white space", seen)
	}
}

func TestJWTSignIn_RoleRequired(t *testing.T) {
	cleanEnv(t)
	clock := newTestClock()
	tok := newJWT(t, pipelineSubject, clock.Now().Add(time.Hour))
	f := jwtWarden(t, "team-a", tok)
	signIn := wardenclient.NewJWTSignIn(wardenclient.JWTConfig{TokenFile: tokenFile(t, tok)}, wardenclient.WithClock(clock.Now))

	_, _, err := connectKeepEnv(t, f, "team-a", signIn, "")
	var noRole *wardenclient.NoRoleError
	if !errors.As(err, &noRole) || noRole.Method != "jwt" {
		t.Fatalf("err = %v, want a *NoRoleError for jwt", err)
	}
	if paths := f.paths(); len(paths) != 0 {
		t.Errorf("requests sent: %q", paths)
	}
}

// A GET answered 503 is signed again at each attempt, and an attempt after
// the platform rewrote the file presents the new token.
func TestJWTSignIn_EachAttemptSigned(t *testing.T) {
	cleanEnv(t)
	clock := newTestClock()
	first := newJWT(t, pipelineSubject, clock.Now().Add(10*time.Minute))
	second := newJWT(t, pipelineSubject, clock.Now().Add(20*time.Minute))
	path := tokenFile(t, first)
	f := jwtWarden(t, "team-a", first, second)
	signIn := wardenclient.NewJWTSignIn(wardenclient.JWTConfig{TokenFile: path}, wardenclient.WithClock(clock.Now))
	data, _, err := connectKeepEnv(t, f, "team-a", signIn, pipelineRole)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}

	f.script(readPathJWT, func(n int) answer {
		switch n {
		case 1:
			writeToken(t, path, second)
			clock.Advance(time.Second)
			return answer{status: http.StatusServiceUnavailable, body: errorsBody("standby")}
		case 2:
			return answer{status: http.StatusServiceUnavailable, body: errorsBody("standby")}
		default:
			return answer{status: http.StatusOK, body: map[string]any{"data": map[string]any{}}}
		}
	})
	dev, err := data.Client("dev")
	if err != nil {
		t.Fatal(err)
	}
	if err := read(t, dev); err != nil {
		t.Fatalf("read: %v", err)
	}

	var bearers []string
	for _, r := range f.seen() {
		if r.path == readPathJWT {
			bearers = append(bearers, r.bearer)
		}
	}
	if want := []string{first, second, second}; fmt.Sprint(bearers) != fmt.Sprint(want) {
		t.Errorf("attempts presented %d tokens; want the first, then the new one twice", len(bearers))
		for i, b := range bearers {
			t.Logf("attempt %d: first=%t second=%t", i+1, b == first, b == second)
		}
	}
}

// A token that expired during the run, with no newer one, is never sent.
func TestJWTSignIn_ExpiredNotSent(t *testing.T) {
	cleanEnv(t)
	clock := newTestClock()
	exp := clock.Now().Add(10 * time.Minute)
	tok := newJWT(t, pipelineSubject, exp)
	t.Setenv(api.EnvWardenToken, tok)
	f := jwtWarden(t, "team-a", tok)
	f.answer(readPathJWT, http.StatusOK, map[string]any{"data": map[string]any{}})
	signIn := wardenclient.NewJWTSignIn(wardenclient.JWTConfig{}, wardenclient.WithClock(clock.Now))
	data, _, err := connectKeepEnv(t, f, "team-a", signIn, pipelineRole)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}

	clock.Advance(11 * time.Minute)
	dev, err := data.Client("dev")
	if err != nil {
		t.Fatal(err)
	}
	err = read(t, dev)
	var proofErr *api.ProofError
	var jwtErr *wardenclient.JWTError
	if !errors.As(err, &proofErr) || !errors.As(err, &jwtErr) || jwtErr.Kind != wardenclient.JWTExpiredDuringRun {
		t.Fatalf("err = %v, want an *api.ProofError holding a JWTExpiredDuringRun", err)
	}
	if !jwtErr.ExpiresAt.Equal(exp) || !jwtErr.Now.Equal(clock.Now()) {
		t.Errorf("ExpiresAt = %v, Now = %v", jwtErr.ExpiresAt, jwtErr.Now)
	}
	for _, p := range f.paths() {
		if p == readPathJWT {
			t.Error("the expired token was sent")
		}
	}
}

func TestJWTSignIn_ExpiresSoon(t *testing.T) {
	t.Run("from a variable: a warning", func(t *testing.T) {
		cleanEnv(t)
		clock := newTestClock()
		tok := newJWT(t, pipelineSubject, clock.Now().Add(3*time.Minute+10*time.Second))
		t.Setenv(api.EnvWardenToken, tok)
		f := jwtWarden(t, "team-a", tok)
		signIn := wardenclient.NewJWTSignIn(wardenclient.JWTConfig{}, wardenclient.WithClock(clock.Now))

		_, warnings, err := connectKeepEnv(t, f, "team-a", signIn, pipelineRole)
		if err != nil {
			t.Fatalf("Connect: %v", err)
		}
		if len(warnings) != 1 || warnings[0].Summary != "The JWT expires soon" ||
			!strings.Contains(warnings[0].Detail, "The JWT in WARDEN_TOKEN expires in 3m10s, at ") ||
			!strings.HasSuffix(warnings[0].Detail, wardenclient.AdviceActions) {
			t.Errorf("warnings = %+v", warnings)
		}
	})

	t.Run("from a file: none, the file may be rewritten", func(t *testing.T) {
		cleanEnv(t)
		clock := newTestClock()
		tok := newJWT(t, pipelineSubject, clock.Now().Add(time.Minute))
		f := jwtWarden(t, "team-a", tok)
		signIn := wardenclient.NewJWTSignIn(wardenclient.JWTConfig{TokenFile: tokenFile(t, tok)}, wardenclient.WithClock(clock.Now))

		_, warnings, err := connectKeepEnv(t, f, "team-a", signIn, pipelineRole)
		if err != nil {
			t.Fatalf("Connect: %v", err)
		}
		if len(warnings) != 0 {
			t.Errorf("warnings = %+v, want none", warnings)
		}
	})
}

func TestJWTSignIn_AuthNamespace(t *testing.T) {
	tests := []struct {
		name       string
		provider   string
		attr       *string
		env        string
		wantHeader string
		wantNS     string
	}{
		{name: "the provider's namespace", provider: "team-a/dev", wantHeader: "team-a/dev", wantNS: "team-a/dev"},
		{name: "the variable", provider: "team-a/dev", env: "team-a", wantHeader: "team-a", wantNS: "team-a"},
		{name: "the attribute beats the variable", provider: "team-a/dev", attr: ptr("/team-a/"), env: "team-a/dev", wantHeader: "team-a", wantNS: "team-a"},
		{name: `"" names the root`, provider: "team-a", attr: ptr(""), env: "team-a", wantHeader: "/", wantNS: ""},
		{name: `"/" names the root`, provider: "team-a", attr: ptr("/"), wantHeader: "/", wantNS: ""},
		{name: "a variable of /", provider: "team-a", env: "/", wantHeader: "/", wantNS: ""},
		{name: "the root provider", provider: "", wantHeader: "/", wantNS: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cleanEnv(t)
			t.Setenv(api.EnvWardenAuthNamespace, tt.env)
			clock := newTestClock()
			tok := newJWT(t, pipelineSubject, clock.Now().Add(time.Hour))
			f := jwtWarden(t, tt.wantNS, tok)
			signIn := wardenclient.NewJWTSignIn(wardenclient.JWTConfig{TokenFile: tokenFile(t, tok), AuthNamespace: tt.attr},
				wardenclient.WithClock(clock.Now))

			data, _, err := connectKeepEnv(t, f, tt.provider, signIn, pipelineRole)
			if err != nil {
				t.Fatalf("Connect: %v", err)
			}
			if ns := data.SignIn().Credential.Namespace; ns != tt.wantNS {
				t.Errorf("credential namespace = %q, want %q", ns, tt.wantNS)
			}
			for _, r := range f.seen() {
				if r.authNamespace != tt.wantHeader {
					t.Errorf("%s: auth namespace = %q, want %q", r.path, r.authNamespace, tt.wantHeader)
				}
			}
		})
	}
}

func TestJWTSignIn_AuthNamespaceRefused(t *testing.T) {
	tests := []struct {
		name     string
		provider string
		attr     *string
		env      string
		from     string
		notANS   bool
	}{
		{name: "a sibling", provider: "team-a", attr: ptr("team-b"), from: "auth_namespace"},
		{name: "a child", provider: "team-a", attr: ptr("team-a/dev"), from: "auth_namespace"},
		{name: "a name that starts the same", provider: "team-ab", attr: ptr("team-a"), from: "auth_namespace"},
		{name: "from the variable", provider: "team-a", env: "team-b", from: api.EnvWardenAuthNamespace},
		{name: "not a namespace", provider: "team-a", attr: ptr("team-a//x"), from: "auth_namespace", notANS: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cleanEnv(t)
			t.Setenv(api.EnvWardenAuthNamespace, tt.env)
			// No token: the namespace is refused before the token is read.
			f := newFakeWarden(t)
			signIn := wardenclient.NewJWTSignIn(wardenclient.JWTConfig{TokenFile: filepath.Join(t.TempDir(), "missing"), AuthNamespace: tt.attr})

			_, _, err := connectKeepEnv(t, f, tt.provider, signIn, pipelineRole)
			var authErr *wardenclient.AuthNamespaceError
			if !errors.As(err, &authErr) {
				t.Fatalf("err = %v, want an *AuthNamespaceError", err)
			}
			if authErr.From != tt.from || authErr.Namespace != tt.provider {
				t.Errorf("err = %+v", authErr)
			}
			var nsErr *wardenclient.NamespaceError
			if got := errors.As(err, &nsErr); got != tt.notANS {
				t.Errorf("err = %v: it wraps a *NamespaceError: %t, want %t", err, got, tt.notANS)
			}
			if paths := f.paths(); len(paths) != 0 {
				t.Errorf("requests sent: %q", paths)
			}
		})
	}

	t.Run("the text", func(t *testing.T) {
		err := &wardenclient.AuthNamespaceError{AuthNamespace: "team-b", From: "auth_namespace", Namespace: "team-a"}
		if want := `auth_namespace "team-b" is neither the provider's namespace, team-a, nor one of its parents`; err.Error() != want {
			t.Errorf("Error() = %q, want %q", err, want)
		}
	})
}

// Ten requests at once, on copies of the client, while the platform
// rewrites the file: each attempt presents a token the fake accepts.
func TestJWTSignIn_ParallelRequestsAcrossARotation(t *testing.T) {
	cleanEnv(t)
	clock := newTestClock()
	tokens := []string{
		newJWT(t, pipelineSubject, clock.Now().Add(10*time.Minute)),
		newJWT(t, pipelineSubject, clock.Now().Add(20*time.Minute)),
		newJWT(t, pipelineSubject, clock.Now().Add(30*time.Minute)),
	}
	path := tokenFile(t, tokens[0])
	f := jwtWarden(t, "team-a", tokens...)
	f.answer(readPathJWT, http.StatusOK, map[string]any{"data": map[string]any{}})
	signIn := wardenclient.NewJWTSignIn(wardenclient.JWTConfig{TokenFile: path}, wardenclient.WithClock(clock.Now))
	data, _, err := connectKeepEnv(t, f, "team-a", signIn, pipelineRole)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}

	var wg sync.WaitGroup
	for i := range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dev, err := data.Client("dev")
			if err != nil {
				t.Error(err)
				return
			}
			for j := range 5 {
				if i == 0 && j > 0 {
					writeToken(t, path, tokens[j%len(tokens)])
					clock.Advance(time.Second)
				}
				resp, err := dev.RawRequestWithContext(context.Background(), dev.NewRequest(http.MethodGet, readPathJWT))
				if resp != nil {
					_ = resp.Body.Close()
				}
				if err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
}

func TestIgnoredVariables(t *testing.T) {
	session := wardenclient.NewSessionSignIn()
	jwtFile := wardenclient.NewJWTSignIn(wardenclient.JWTConfig{TokenFile: "/run/ci/warden-token"})
	jwtTFC := wardenclient.NewJWTSignIn(wardenclient.JWTConfig{TokenEnv: tfcVariable})
	jwtWardenToken := wardenclient.NewJWTSignIn(wardenclient.JWTConfig{TokenEnv: api.EnvWardenToken})
	jwtEnv := wardenclient.NewJWTSignIn(wardenclient.JWTConfig{})
	allSet := map[string]string{
		api.EnvWardenToken:         "x",
		api.EnvWardenClientKey:     "/run/secrets/tls.key",
		api.EnvWardenAuthNamespace: "parent",
	}

	tests := []struct {
		name   string
		signIn wardenclient.SignIn
		env    map[string]string
		want   map[string]string // a summary's variable, and a phrase its detail holds
	}{
		{name: "session, nothing set", signIn: session},
		{
			name:   "session",
			signIn: session,
			env:    allSet,
			want: map[string]string{
				api.EnvWardenToken:         "To sign in with the JWT it holds, add jwt = {} to the provider block.",
				api.EnvWardenClientCert:    "WARDEN_CLIENT_CERT and WARDEN_CLIENT_KEY are ignored.",
				api.EnvWardenAuthNamespace: "the warden login session, which names its own namespace.",
			},
		},
		{
			name:   "session, in a job that forgot jwt = {}",
			signIn: session,
			env:    map[string]string{wardenclient.EnvActionsAudience: "warden"},
			want:   map[string]string{wardenclient.EnvActionsAudience: "To sign in with the job's ID token, add jwt = {} to the provider block."},
		},
		{
			name:   "jwt = {} reads the audience",
			signIn: jwtEnv,
			env:    map[string]string{wardenclient.EnvActionsAudience: "warden"},
		},
		{
			name:   "jwt = {} reads WARDEN_TOKEN and WARDEN_AUTH_NAMESPACE",
			signIn: jwtEnv,
			env:    allSet,
			want:   map[string]string{api.EnvWardenClientCert: "presents no client certificate"},
		},
		{
			name:   "token_file",
			signIn: jwtFile,
			env:    map[string]string{api.EnvWardenToken: "x", api.EnvWardenAuthNamespace: "parent"},
			want:   map[string]string{api.EnvWardenToken: "the JWT that jwt.token_file names. WARDEN_TOKEN is ignored."},
		},
		{
			name:   "token_env names another variable",
			signIn: jwtTFC,
			env:    map[string]string{api.EnvWardenToken: "x"},
			want:   map[string]string{api.EnvWardenToken: "the JWT in TFC_WORKLOAD_IDENTITY_TOKEN, which jwt.token_env names."},
		},
		{
			name:   "token_env names WARDEN_TOKEN",
			signIn: jwtWardenToken,
			env:    map[string]string{api.EnvWardenToken: "x"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cleanEnv(t)
			for k, v := range tt.env {
				t.Setenv(k, v)
			}
			got := wardenclient.IgnoredVariables(tt.signIn)
			if len(got) != len(tt.want) {
				t.Fatalf("warnings = %+v, want one for each of %v", got, tt.want)
			}
			for _, w := range got {
				name, ok := strings.CutSuffix(w.Summary, " is set and not used")
				phrase, wanted := tt.want[name]
				if !ok || !wanted {
					t.Errorf("unexpected warning %q", w.Summary)
					continue
				}
				if !strings.Contains(w.Detail, phrase) {
					t.Errorf("%s: detail %q lacks %q", name, w.Detail, phrase)
				}
			}
		})
	}
}

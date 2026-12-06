package wardenclient_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
	"github.com/hashicorp/terraform-plugin-log/tflogtest"
	"github.com/stephnangue/warden/api"
)

// fakeRunner is the Actions runner's token service. It gives its tokens in
// order, the last one again and again, and 503 once they are nil.
type fakeRunner struct {
	mu        sync.Mutex
	tokens    []string
	audiences []string
}

const runnerRequestToken = "RUNNER-REQUEST-TOKEN"

// newFakeRunner starts one and sets the runner's own two variables to it, as
// in any job that may request an ID token.
func newFakeRunner(t *testing.T, tokens ...string) *fakeRunner {
	t.Helper()
	r := &fakeRunner{tokens: tokens}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.audiences = append(r.audiences, req.URL.Query().Get("audience"))
		if len(r.tokens) == 0 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"value": r.tokens[0]})
		if len(r.tokens) > 1 {
			r.tokens = r.tokens[1:]
		}
	}))
	t.Cleanup(srv.Close)
	t.Setenv(wardenclient.EnvActionsRequestURL, srv.URL+"/?api-version=2.0")
	t.Setenv(wardenclient.EnvActionsRequestToken, runnerRequestToken)
	return r
}

func (r *fakeRunner) asked() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.audiences)
}

// Where the JWT comes from, with the runner's own variables always set:
// alone, they never make the provider ask the runner.
func TestJWTSignIn_ActionsChosen(t *testing.T) {
	clock := newTestClock()
	fromRunner := newJWT(t, "runner", clock.Now().Add(5*time.Minute))
	given := newJWT(t, "given", clock.Now().Add(time.Hour))
	const audience = "https://warden.example.com"

	tests := []struct {
		name string
		cfg  func(*testing.T) wardenclient.JWTConfig
		env  map[string]string
		kind wardenclient.JWTErrorKind // 0: signs in
		asks bool
	}{
		{name: "the audience", env: map[string]string{wardenclient.EnvActionsAudience: " " + audience + "\n"}, asks: true},
		{name: "WARDEN_TOKEN", env: map[string]string{api.EnvWardenToken: given}},
		{
			name: "WARDEN_TOKEN, and a blank audience",
			env:  map[string]string{api.EnvWardenToken: given, wardenclient.EnvActionsAudience: " "},
		},
		{name: "neither", kind: wardenclient.JWTVariableUnset},
		{
			name: "both",
			env:  map[string]string{api.EnvWardenToken: given, wardenclient.EnvActionsAudience: audience},
			kind: wardenclient.JWTTwoSources,
		},
		{
			name: "token_file",
			cfg: func(t *testing.T) wardenclient.JWTConfig {
				return wardenclient.JWTConfig{TokenFile: tokenFile(t, given)}
			},
		},
		{
			name: "token_file and the audience",
			cfg: func(t *testing.T) wardenclient.JWTConfig {
				return wardenclient.JWTConfig{TokenFile: tokenFile(t, given)}
			},
			env:  map[string]string{wardenclient.EnvActionsAudience: audience},
			kind: wardenclient.JWTTwoSources,
		},
		{
			name: "token_env and the audience",
			cfg:  func(*testing.T) wardenclient.JWTConfig { return wardenclient.JWTConfig{TokenEnv: tfcVariable} },
			env:  map[string]string{tfcVariable: given, wardenclient.EnvActionsAudience: audience},
			kind: wardenclient.JWTTwoSources,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cleanEnv(t)
			for k, v := range tt.env {
				t.Setenv(k, v)
			}
			var cfg wardenclient.JWTConfig
			if tt.cfg != nil {
				cfg = tt.cfg(t)
			}
			runner := newFakeRunner(t, fromRunner)
			want := given
			if tt.asks {
				want = fromRunner
			}
			f := jwtWarden(t, "team-a", want)
			signIn := wardenclient.NewJWTSignIn(cfg, wardenclient.WithClock(clock.Now))
			_, warnings, err := connectKeepEnv(t, f, "team-a", signIn, pipelineRole)

			var jwtErr *wardenclient.JWTError
			switch {
			case tt.kind == 0 && err != nil:
				t.Fatalf("Connect: %v", err)
			case tt.kind != 0 && (!errors.As(err, &jwtErr) || jwtErr.Kind != tt.kind):
				t.Fatalf("err = %v, want a *JWTError of kind %d", err, tt.kind)
			case tt.kind != 0 && len(f.paths()) != 0:
				t.Errorf("requests sent to Warden: %q", f.paths())
			}
			if len(warnings) != 0 {
				t.Errorf("warnings = %+v, want none: the runner gives a new token", warnings)
			}
			var asked []string
			if tt.asks {
				asked = []string{audience}
			}
			if got := runner.asked(); !slices.Equal(got, asked) {
				t.Errorf("the runner was asked for %q, want %q", got, asked)
			}
		})
	}
}

// A token is renewed inside its last minute, once for ten requests. A
// failure keeps the valid copy, and the request after its expiry is not
// sent. Nothing secret reaches the log.
func TestJWTSignIn_ActionsRenewed(t *testing.T) {
	cleanEnv(t)
	t.Setenv(wardenclient.EnvActionsAudience, "warden")
	clock := newTestClock()
	first := newJWT(t, "FIRST-CANARY", clock.Now().Add(5*time.Minute))
	second := newJWT(t, "SECOND-CANARY", clock.Now().Add(9*time.Minute))
	runner := newFakeRunner(t, first, second)
	f := jwtWarden(t, "team-a", first, second)
	f.answer(readPathJWT, http.StatusOK, map[string]any{"data": map[string]any{}})

	var out bytes.Buffer
	ctx := tflogtest.RootLogger(t.Context(), &out)
	ns := "team-a"
	signIn := wardenclient.NewJWTSignIn(wardenclient.JWTConfig{}, wardenclient.WithClock(clock.Now))
	b, err := wardenclient.New(wardenclient.Settings{Address: f.URL(), Namespace: &ns}, signIn)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, _, err := wardenclient.Connect(ctx, b, signIn, pipelineRole); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	get := func() error {
		resp, err := b.Client.RawRequestWithContext(ctx, b.Client.NewRequest(http.MethodGet, readPathJWT))
		if resp != nil {
			_ = resp.Body.Close()
		}
		return err
	}

	clock.Advance(4*time.Minute + time.Second)
	f.acceptBearer(second) // the first is refused from here on
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			if err := get(); err != nil {
				t.Errorf("a request across the renewal: %v", err)
			}
		})
	}
	wg.Wait()
	if n := len(runner.asked()); n != 2 {
		t.Errorf("the runner was asked %d times, want 2: Configure, and one for the ten requests", n)
	}

	runner.mu.Lock()
	runner.tokens = nil
	runner.mu.Unlock()
	clock.Advance(4*time.Minute + 30*time.Second)
	if err := get(); err != nil {
		t.Errorf("a failed renewal dropped a token with 29 seconds left: %v", err)
	}
	clock.Advance(30 * time.Second)
	sent := len(f.paths())
	var jwtErr *wardenclient.JWTError
	if err := get(); !errors.As(err, &jwtErr) || jwtErr.Kind != wardenclient.JWTExpiredDuringRun {
		t.Errorf("err = %v, want a JWTExpiredDuringRun", err)
	} else if last := new(wardenclient.JWTError); !errors.As(jwtErr.Err, &last) || last.Status != http.StatusServiceUnavailable {
		t.Errorf("err = %v, want it to hold the runner's 503", err)
	}
	if len(f.paths()) != sent {
		t.Errorf("an expired token was sent")
	}

	logs := out.String()
	for _, want := range []string{`"ID token request"`, `"audience":"warden"`, `"status":503`, `"source":"the token service at 127.0.0.1:`} {
		if !strings.Contains(logs, want) {
			t.Errorf("the log lacks %s:\n%s", want, logs)
		}
	}
	secrets := []string{runnerRequestToken, "api-version"}
	for _, tok := range []string{first, second} {
		secrets = append(secrets, strings.Split(tok, ".")[1:]...)
	}
	for _, secret := range secrets {
		if strings.Contains(logs, secret) {
			t.Errorf("the log holds %q:\n%s", secret, logs)
		}
	}
}

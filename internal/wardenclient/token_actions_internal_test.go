package wardenclient

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The tests of the request to the Actions runner's token service, against a
// fake one. They set the runner's variables, so none runs in parallel.

const requestTokenCanary = "REQUEST-TOKEN-CANARY"

// tokenService starts a fake token service that answers with handler, and
// sets the runner's variables to it. It counts the requests.
func tokenService(t *testing.T, handler http.HandlerFunc) (*actionsSource, *atomic.Int32) {
	t.Helper()
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		handler(w, r)
	}))
	t.Cleanup(srv.Close)
	t.Setenv(EnvActionsRequestURL, srv.URL+"/token?api-version=2.0&q=QUERY-CANARY")
	t.Setenv(EnvActionsRequestToken, requestTokenCanary)
	src := newActionsSource("https://warden.example.com/a b&c", "terraform-provider-warden/test")
	src.backoff = time.Millisecond
	return src, &requests
}

func TestActionsSource_Request(t *testing.T) {
	src, _ := tokenService(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/token" {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		// The runner's own query is kept as it is.
		if want := "api-version=2.0&q=QUERY-CANARY&audience=" + url.QueryEscape("https://warden.example.com/a b&c"); r.URL.RawQuery != want {
			t.Errorf("query = %q, want %q", r.URL.RawQuery, want)
		}
		for header, want := range map[string]string{
			"Authorization": "Bearer " + requestTokenCanary,
			"Accept":        "application/json",
			"User-Agent":    "terraform-provider-warden/test",
		} {
			if got := r.Header.Get(header); got != want {
				t.Errorf("%s = %q, want %q", header, got, want)
			}
		}
		_, _ = w.Write([]byte(`{"count":1,"value":"the.id.token"}`))
	})
	got, err := src.read(t.Context())
	if err != nil || got != "the.id.token" {
		t.Errorf("read = %q, %v", got, err)
	}
}

func TestActionsSource_Failures(t *testing.T) {
	status := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "/elsewhere?q=BODY-CANARY")
			w.WriteHeader(code)
			_, _ = w.Write([]byte(`{"value":"BODY-CANARY"}`))
		}
	}
	body := func(s string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(s)) }
	}
	tests := []struct {
		name     string
		handler  http.HandlerFunc
		kind     JWTErrorKind
		status   int
		requests int32
	}{
		{"401", status(401), JWTActionsFailed, 401, 1},
		{"403", status(403), JWTActionsFailed, 403, 1},
		{"a redirect is not followed", status(302), JWTActionsFailed, 302, 1},
		{"429", status(429), JWTActionsFailed, 429, 3},
		{"500", status(500), JWTActionsFailed, 500, 3},
		{"the connection drops", func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }, JWTActionsFailed, 0, 3},
		{"not JSON", body("<html>BODY-CANARY</html>"), JWTMalformed, 0, 1},
		{"no value", body(`{"token":"BODY-CANARY"}`), JWTMalformed, 0, 1},
		{"a value of another type", body(`{"value":["BODY-CANARY"]}`), JWTMalformed, 0, 1},
		{"an endless answer", body(`{"value":"` + strings.Repeat("BODY-CANARY", MaxTokenSize) + `"}`), JWTMalformed, 0, 1},
		{"a value that is no JWT", body(`{"value":"BODY-CANARY"}`), JWTMalformed, 0, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src, requests := tokenService(t, tt.handler)
			_, _, err := readToken(t.Context(), src, time.Now)
			var jwtErr *JWTError
			if !errors.As(err, &jwtErr) || jwtErr.Kind != tt.kind || jwtErr.Status != tt.status {
				t.Fatalf("err = %#v, want kind %d and status %d", err, tt.kind, tt.status)
			}
			if n := requests.Load(); n != tt.requests {
				t.Errorf("requests = %d, want %d", n, tt.requests)
			}
			if tt.kind == JWTActionsFailed && jwtErr.Attempts != int(tt.requests) {
				t.Errorf("Attempts = %d, want %d", jwtErr.Attempts, tt.requests)
			}
			if jwtErr.Source.Kind != TokenActions || !strings.HasPrefix(jwtErr.Source.Name, "127.0.0.1:") {
				t.Errorf("Source = %+v, want the token service's host", jwtErr.Source)
			}
			if text := fmt.Sprintf("%v %+v", err, *jwtErr); strings.Contains(text, "CANARY") {
				t.Errorf("the error prints the request token, the query or the body: %s", text)
			}
		})
	}
}

func TestActionsSource_AnswersAfterAFailure(t *testing.T) {
	var n atomic.Int32
	src, _ := tokenService(t, func(w http.ResponseWriter, _ *http.Request) {
		if n.Add(1) < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"value":"a.b.c"}`))
	})
	if got, err := src.read(t.Context()); err != nil || got != "a.b.c" {
		t.Errorf("read = %q, %v", got, err)
	}
}

func TestActionsSource_Timeout(t *testing.T) {
	release := make(chan struct{})
	src, requests := tokenService(t, func(http.ResponseWriter, *http.Request) { <-release })
	t.Cleanup(func() { close(release) })
	src.client.Timeout = 20 * time.Millisecond
	_, err := src.read(t.Context())
	if err == nil || !strings.HasSuffix(err.Error(), ": no answer in 5 seconds") || requests.Load() != 3 {
		t.Errorf("err = %v after %d requests", err, requests.Load())
	}
}

func TestActionsSource_Variables(t *testing.T) {
	tests := []struct {
		name, url, token string
		kind             JWTErrorKind
		variable         string
	}{
		{"no address", "", "x", JWTActionsUnset, EnvActionsRequestURL},
		{"no request token", "https://runner.example.com/CANARY", " ", JWTActionsUnset, EnvActionsRequestToken},
		{"http to another machine", "http://runner.example.com/CANARY", "x", JWTActionsAddress, ""},
		{"another scheme", "ftp://127.0.0.1/CANARY", "x", JWTActionsAddress, ""},
		{"no host", "https:///CANARY", "x", JWTActionsAddress, ""},
		{"not a URL", "https://CANARY\x7f", "x", JWTActionsAddress, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(EnvActionsRequestURL, tt.url)
			t.Setenv(EnvActionsRequestToken, tt.token)
			_, err := newActionsSource("warden", "").read(t.Context())
			var jwtErr *JWTError
			if !errors.As(err, &jwtErr) || jwtErr.Kind != tt.kind || jwtErr.Variable != tt.variable {
				t.Fatalf("err = %v, want kind %d for %q", err, tt.kind, tt.variable)
			}
			if strings.Contains(err.Error(), "CANARY") {
				t.Errorf("the error prints the address: %v", err)
			}
		})
	}
}

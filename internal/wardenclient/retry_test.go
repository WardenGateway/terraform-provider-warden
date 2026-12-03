package wardenclient_test

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
	"github.com/hashicorp/terraform-plugin-log/tflogtest"
	"github.com/stephnangue/warden/api"
)

// A path the api's own policy treats like any other; it never retries
// sys/health's operational answers.
const readPath = "/v1/sys/introspect/self"

// newFastBase builds a client whose retries wait milliseconds.
func newFastBase(t *testing.T, addr string) *wardenclient.Base {
	t.Helper()
	cleanEnv(t)
	b, err := wardenclient.New(wardenclient.Settings{Address: addr}, noSignIn{},
		wardenclient.WithRetryWaits(time.Millisecond, 2*time.Millisecond))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return b
}

// countingServer answers every request with status, and counts them.
func countingServer(t *testing.T, status int, header http.Header) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n.Add(1)
		for k, v := range header {
			w.Header()[k] = v
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"errors":["try later"]}`))
	}))
	t.Cleanup(srv.Close)
	return srv, &n
}

// droppingServer closes every connection without answering: a transport
// error, after the server saw the request. It counts the requests.
func droppingServer(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n.Add(1)
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Errorf("hijack: %v", err)
			return
		}
		_ = conn.Close()
	}))
	t.Cleanup(srv.Close)
	return srv, &n
}

// closedPort returns an address where nothing listens.
func closedPort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := "http://" + l.Addr().String()
	_ = l.Close()
	return addr
}

func send(ctx context.Context, t *testing.T, b *wardenclient.Base, method, path string) error {
	t.Helper()
	req := b.Client.NewRequest(method, path)
	if method == http.MethodPost {
		if err := req.SetJSONBody(map[string]string{"name": "x"}); err != nil {
			t.Fatal(err)
		}
	}
	resp, err := b.Client.RawRequestWithContext(ctx, req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	return err
}

func wantStatus(t *testing.T, err error, status int) {
	t.Helper()
	var respErr *api.ResponseError
	if !errors.As(err, &respErr) || respErr.StatusCode != status {
		t.Fatalf("err = %v, want a *api.ResponseError with status %d", err, status)
	}
}

func TestRetry_ReadAnswered503IsRetried(t *testing.T) {
	srv, n := countingServer(t, http.StatusServiceUnavailable, nil)
	b := newFastBase(t, srv.URL)

	wantStatus(t, send(t.Context(), t, b, http.MethodGet, readPath), http.StatusServiceUnavailable)
	if got := n.Load(); got != 3 {
		t.Errorf("attempts = %d, want 3", got)
	}
}

func TestRetry_WriteAnswered503IsSentOnce(t *testing.T) {
	srv, n := countingServer(t, http.StatusServiceUnavailable, nil)
	b := newFastBase(t, srv.URL)

	wantStatus(t, send(t.Context(), t, b, http.MethodPost, "/v1/sys/policies/acl/x"), http.StatusServiceUnavailable)
	if got := n.Load(); got != 1 {
		t.Errorf("attempts = %d, want 1", got)
	}
}

func TestRetry_ReadDroppedIsRetried(t *testing.T) {
	srv, n := droppingServer(t)
	b := newFastBase(t, srv.URL)

	if err := send(t.Context(), t, b, http.MethodGet, readPath); err == nil {
		t.Fatal("no error")
	}
	if got := n.Load(); got != 3 {
		t.Errorf("attempts = %d, want 3", got)
	}
}

// The server saw the write before the connection dropped, so sending it
// again could apply it twice.
func TestRetry_WriteDroppedIsSentOnce(t *testing.T) {
	srv, n := droppingServer(t)
	b := newFastBase(t, srv.URL)

	if err := send(t.Context(), t, b, http.MethodPost, "/v1/sys/policies/acl/x"); err == nil {
		t.Fatal("no error")
	}
	if got := n.Load(); got != 1 {
		t.Errorf("attempts = %d, want 1", got)
	}
}

// Nothing listens, so no server can count: the attempts are counted from the
// log, one "Warden request failed" line each.
func TestRetry_ClosedPort(t *testing.T) {
	addr := closedPort(t)
	for _, tt := range []struct {
		method string
		want   int
	}{
		{method: http.MethodGet, want: 3},
		{method: http.MethodPost, want: 1},
	} {
		t.Run(tt.method, func(t *testing.T) {
			var out bytes.Buffer
			ctx := tflogtest.RootLogger(t.Context(), &out)
			b := newFastBase(t, addr)

			if err := send(ctx, t, b, tt.method, readPath); err == nil {
				t.Fatal("no error")
			}
			if got := strings.Count(out.String(), `"Warden request failed"`); got != tt.want {
				t.Errorf("attempts = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestRetry_RedirectIsNotRetried(t *testing.T) {
	srv, n := countingServer(t, http.StatusTemporaryRedirect, http.Header{"Location": {"https://warden-1.example.com:8400" + readPath}})
	b := newFastBase(t, srv.URL)

	err := send(t.Context(), t, b, http.MethodGet, readPath)
	var redirErr *api.RedirectError
	if !errors.As(err, &redirErr) {
		t.Fatalf("err = %v, want a *api.RedirectError", err)
	}
	if got := n.Load(); got != 1 {
		t.Errorf("attempts = %d, want 1", got)
	}
}

func TestRetry_NoRetry(t *testing.T) {
	srv, n := countingServer(t, http.StatusServiceUnavailable, nil)
	b := newFastBase(t, srv.URL)

	wantStatus(t, send(wardenclient.NoRetry(t.Context()), t, b, http.MethodGet, readPath), http.StatusServiceUnavailable)
	if got := n.Load(); got != 1 {
		t.Errorf("attempts = %d, want 1", got)
	}
}

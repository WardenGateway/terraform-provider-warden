package wardenclient_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
	"github.com/stephnangue/warden/api"
	"github.com/stephnangue/warden/api/dpop"
)

// fakeWarden answers Connect's requests as Warden does, and checks every
// request that presents a ticket as Warden does: the ticket, then its proof,
// with api/dpop's Verify. A refused proof fails the test.
type fakeWarden struct {
	t   *testing.T
	srv *httptest.Server

	mu       sync.Mutex
	ticket   string
	jkt      string // the key the ticket is bound to; "" for a bearer ticket
	answers  map[string]answer
	requests []seenRequest
	hang     chan struct{} // when set, requests wait for it to close
}

// answer is a response: a status, its JSON body, and headers.
type answer struct {
	status int
	body   any
	header http.Header
}

// seenRequest is a request the fake received, past its checks.
type seenRequest struct {
	method, path, namespace, role string
}

const (
	healthPath = "/v1/sys/health"
	selfPath   = "/v1/sys/introspect/self"
	rolesPath  = "/v1/sys/introspect/roles"
)

func newFakeWarden(t *testing.T) *fakeWarden {
	t.Helper()
	f := &fakeWarden{t: t, answers: map[string]answer{}}
	f.answer(healthPath, http.StatusOK, health("0.23.0"))
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeWarden) URL() string { return f.srv.URL }

// bindTicket makes the fake accept ticket, proved by k when k is not nil.
func (f *fakeWarden) bindTicket(ticket string, k *dpop.Key) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ticket = ticket
	if k != nil {
		f.jkt = k.Thumbprint()
	}
}

// answer sets what path answers.
func (f *fakeWarden) answer(path string, status int, body any, header ...http.Header) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a := answer{status: status, body: body}
	if len(header) > 0 {
		a.header = header[0]
	}
	f.answers[path] = a
}

// hangUntil makes every request wait until release closes.
func (f *fakeWarden) hangUntil(release chan struct{}) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hang = release
}

// seen returns the requests received so far.
func (f *fakeWarden) seen() []seenRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]seenRequest(nil), f.requests...)
}

// paths returns the paths of the requests received so far.
func (f *fakeWarden) paths() []string {
	var out []string
	for _, r := range f.seen() {
		out = append(out, r.path)
	}
	return out
}

func (f *fakeWarden) serve(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		f.t.Errorf("reading the body: %v", err)
		return
	}

	f.mu.Lock()
	ticket, jkt, hang := f.ticket, f.jkt, f.hang
	f.mu.Unlock()
	if hang != nil {
		<-hang
		return
	}

	if got := r.Header.Get(api.TokenHeaderName); got != "" {
		if got != ticket {
			f.t.Errorf("%s %s presents an unknown ticket", r.Method, r.URL.Path)
			writeJSON(w, http.StatusUnauthorized, errorsBody(api.TicketRefusedMessage), nil)
			return
		}
		if jkt != "" {
			if err := f.verify(r, body, ticket, jkt); err != nil {
				f.t.Errorf("%s %s: proof refused: %v", r.Method, r.URL.Path, err)
				writeJSON(w, http.StatusUnauthorized, errorsBody("invalid proof"),
					http.Header{"WWW-Authenticate": {`DPoP error="invalid_dpop_proof"`}})
				return
			}
		}
	}

	f.mu.Lock()
	f.requests = append(f.requests, seenRequest{
		method:    r.Method,
		path:      r.URL.Path,
		namespace: r.Header.Get(api.NamespaceHeaderName),
		role:      r.Header.Get(api.RoleHeaderName),
	})
	a, ok := f.answers[r.URL.Path]
	f.mu.Unlock()

	if !ok {
		writeJSON(w, http.StatusNotFound, errorsBody("unsupported path"), nil)
		return
	}
	writeJSON(w, a.status, a.body, a.header)
}

// verify checks a request's proof as the server does.
func (f *fakeWarden) verify(r *http.Request, body []byte, ticket, jkt string) error {
	path, ok := dpop.RequestPath(r)
	if !ok {
		f.t.Errorf("%s: the request line does not parse", r.URL.Path)
	}
	h := r.Header
	_, err := dpop.Verify(h.Values(dpop.HeaderName), &dpop.Want{
		JKT:    jkt,
		Method: r.Method,
		Path:   path,
		Now:    time.Now(),
		ATH:    dpop.Hash([]byte(ticket)),
		Context: &dpop.Context{
			Role:        h.Get(api.RoleHeaderName),
			Namespace:   h.Get(api.NamespaceHeaderName),
			Provider:    h.Get(api.ProviderHeaderName),
			Request:     h.Get(api.RequestHeaderName),
			ContentType: h.Get("Content-Type"),
			Query:       dpop.Hash([]byte(r.URL.RawQuery)),
			Body:        dpop.Hash(body),
		},
		Body: true,
	})
	return err
}

func writeJSON(w http.ResponseWriter, status int, body any, header http.Header) {
	for k, v := range header {
		w.Header()[k] = v
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if body != nil {
		_ = json.NewEncoder(w).Encode(body)
	}
}

func errorsBody(msgs ...string) map[string]any { return map[string]any{"errors": msgs} }

// health is an active node's sys/health answer.
func health(version string) map[string]any {
	return map[string]any{"initialized": true, "sealed": false, "standby": false, "version": version}
}

// self is sys/introspect/self's answer for a ticket of namespace ns, with
// role's grant.
func self(ns string, role map[string]any, expiresAt time.Time) map[string]any {
	return map[string]any{"data": map[string]any{
		"credential": "ticket",
		"namespace":  ns,
		"principal":  "ada@example.com",
		"kind":       "human",
		"entity":     map[string]any{"name": "ada", "id": "ent-1", "state": "active", "governed": true},
		"role":       role,
		"expires_at": expiresAt.UTC().Format(time.RFC3339),
		"key_bound":  true,
	}}
}

func granted(name string) map[string]any { return map[string]any{"name": name, "granted": true} }

// rolesList is sys/introspect/roles's answer.
func rolesList(names ...string) map[string]any {
	roles := make([]any, 0, len(names))
	for _, n := range names {
		roles = append(roles, map[string]any{"name": n, "description": "", "provider_path": ""})
	}
	return map[string]any{"data": map[string]any{"roles": roles}}
}

// signedIn starts a fake Warden and saves a warden login session for it in
// namespace ns, whose role is role, expiring in an hour.
func signedIn(t *testing.T, ns, role string) (*fakeWarden, wardenclient.SignIn, time.Time) {
	t.Helper()
	f := newFakeWarden(t)
	st := fileStore(t)
	s, k := saveSessionKey(t, st, sessionSpec{addr: f.URL(), ns: ns, role: role, left: time.Hour})
	f.bindTicket(s.Token, k)
	return f, wardenclient.NewSessionSignIn(wardenclient.WithStore(st)), s.ExpiresAt
}

// connect builds the provider's client for addr in namespace ns and runs
// Connect, with retries that wait milliseconds.
func connect(t *testing.T, addr, ns string, signIn wardenclient.SignIn, roleAttr string, opts ...wardenclient.Option) (*wardenclient.Data, []wardenclient.Warning, error) {
	t.Helper()
	cleanEnv(t)
	opts = append([]wardenclient.Option{wardenclient.WithRetryWaits(time.Millisecond, 2*time.Millisecond)}, opts...)
	b, err := wardenclient.New(wardenclient.Settings{Address: addr, Namespace: &ns}, signIn, opts...)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return wardenclient.Connect(t.Context(), b, signIn, roleAttr)
}

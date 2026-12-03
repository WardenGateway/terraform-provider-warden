package wardenclient_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
	"github.com/stephnangue/warden/api"
	"github.com/stephnangue/warden/api/dpop"
	"github.com/stephnangue/warden/api/session"
)

const testAddr = "https://warden.example.com"

// fakeKeystore keeps keys in memory and counts reads; fail makes Get fail as
// a locked keychain does.
type fakeKeystore struct {
	mu    sync.Mutex
	items map[string]string
	gets  int
	fail  bool
}

func (k *fakeKeystore) Get(item string) (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.gets++
	if k.fail {
		return "", errors.New("the keychain is locked")
	}
	v, ok := k.items[item]
	if !ok {
		return "", session.ErrKeyNotFound
	}
	return v, nil
}

func (k *fakeKeystore) Set(item, value string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.items == nil {
		k.items = map[string]string{}
	}
	k.items[item] = value
	return nil
}

func (k *fakeKeystore) Delete(item string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.items, item)
	return nil
}

// fileStore is a store in a temporary directory that keeps keys in its files.
func fileStore(t *testing.T) *session.Store {
	t.Helper()
	return &session.Store{Dir: t.TempDir(), KeysInFiles: true}
}

type sessionSpec struct {
	addr, ns, role string
	left           time.Duration // until it expires; negative: expired
	bearer         bool          // a ticket bound to no key
}

// saveSession writes a session as warden login does: the key first, then
// the file.
func saveSession(t *testing.T, st *session.Store, spec sessionSpec) *session.Session {
	t.Helper()
	s, _ := saveSessionKey(t, st, spec)
	return s
}

// saveSessionKey is saveSession, and returns the session's key too: nil for
// a bearer ticket.
func saveSessionKey(t *testing.T, st *session.Store, spec sessionSpec) (*session.Session, *dpop.Key) {
	t.Helper()
	addr, err := session.NormalizeAddr(spec.addr)
	if err != nil {
		t.Fatal(err)
	}
	s := &session.Session{
		Addr:      addr,
		Namespace: spec.ns,
		Mount:     "auth/oidc/",
		Token:     "ticket-for-" + spec.ns,
		Role:      spec.role,
		ExpiresAt: time.Now().Add(spec.left).Truncate(time.Second),
	}
	var k *dpop.Key
	if !spec.bearer {
		k, err = dpop.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.StoreKey(s, k); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Save(s); err != nil {
		t.Fatal(err)
	}
	return s, k
}

// attach builds a client for addr in namespace ns and attaches the session
// sign-in to it.
func attach(t *testing.T, signIn wardenclient.SignIn, addr, ns string) (*wardenclient.Base, *wardenclient.Credential, error) {
	t.Helper()
	cleanEnv(t)
	b, err := wardenclient.New(wardenclient.Settings{Address: addr, Namespace: &ns}, signIn)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	cred, err := signIn.Attach(t.Context(), b.Client, b.Address, b.Namespace)
	return b, cred, err
}

// wantSessionError checks that err is a *SessionError of kind.
func wantSessionError(t *testing.T, err error, kind wardenclient.SessionErrorKind) {
	t.Helper()
	_ = sessionError(t, err, kind)
}

// sessionError checks that err is a *SessionError of kind, and returns it.
func sessionError(t *testing.T, err error, kind wardenclient.SessionErrorKind) *wardenclient.SessionError {
	t.Helper()
	var sErr *wardenclient.SessionError
	if !errors.As(err, &sErr) {
		t.Fatalf("err = %v, want a *SessionError", err)
	}
	if sErr.Kind != kind {
		t.Fatalf("Kind = %d, want %d (err: %v)", sErr.Kind, kind, err)
	}
	return sErr
}

func TestSession_Attached(t *testing.T) {
	var (
		mu  sync.Mutex
		got http.Header
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = r.Header.Clone()
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)

	st := fileStore(t)
	saved := saveSession(t, st, sessionSpec{addr: srv.URL, ns: "team-a", role: "warden-admin", left: time.Hour})

	b, cred, err := attach(t, wardenclient.NewSessionSignIn(wardenclient.WithStore(st)), srv.URL, "team-a")
	if err != nil {
		t.Fatalf("Attach: %v", err)
	}
	want := wardenclient.Credential{
		Type:        "ticket",
		Namespace:   "team-a",
		DefaultRole: "warden-admin",
		ExpiresAt:   saved.ExpiresAt,
		KeyBound:    true,
		Mount:       "auth/oidc/",
	}
	if !cred.ExpiresAt.Equal(want.ExpiresAt) {
		t.Errorf("ExpiresAt = %v, want %v", cred.ExpiresAt, want.ExpiresAt)
	}
	gotCred := *cred
	gotCred.ExpiresAt = want.ExpiresAt
	if gotCred != want {
		t.Errorf("Credential = %+v, want %+v", gotCred, want)
	}

	resp, err := b.Client.RawRequestWithContext(t.Context(), b.Client.NewRequest(http.MethodGet, "/v1/sys/introspect/self"))
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	_ = resp.Body.Close()
	mu.Lock()
	defer mu.Unlock()
	if v := got.Get(api.TokenHeaderName); v != "ticket-for-team-a" {
		t.Errorf("%s = %q, want the session's ticket", api.TokenHeaderName, v)
	}
	if got.Get("DPoP") == "" {
		t.Error("no DPoP proof on a request with a key-bound ticket")
	}
}

func TestSession_Bearer(t *testing.T) {
	st := fileStore(t)
	saveSession(t, st, sessionSpec{addr: testAddr, ns: "", left: time.Hour, bearer: true})

	_, cred, err := attach(t, wardenclient.NewSessionSignIn(wardenclient.WithStore(st)), testAddr, "")
	if err != nil {
		t.Fatalf("Attach: %v", err)
	}
	if cred.KeyBound {
		t.Error("KeyBound = true for a bearer ticket")
	}
}

func TestSession_Missing(t *testing.T) {
	st := fileStore(t)
	saveSession(t, st, sessionSpec{addr: "https://other.example.com", ns: "team-a", left: time.Hour})

	_, _, err := attach(t, wardenclient.NewSessionSignIn(wardenclient.WithStore(st)), testAddr, "team-a")
	sErr := sessionError(t, err, wardenclient.SessionMissing)
	if sErr.Session.Dir != st.Dir || sErr.Session.Namespace != "team-a" {
		t.Errorf("Session = %+v, want the store's directory and namespace team-a", sErr.Session)
	}
}

func TestSession_Expired(t *testing.T) {
	st := fileStore(t)
	saveSession(t, st, sessionSpec{addr: testAddr, ns: "team-a", left: -time.Hour})

	_, _, err := attach(t, wardenclient.NewSessionSignIn(wardenclient.WithStore(st)), testAddr, "team-a")
	sErr := sessionError(t, err, wardenclient.SessionExpired)
	if sErr.Session.Mount != "auth/oidc/" {
		t.Errorf("Mount = %q, want the session's", sErr.Session.Mount)
	}
}

// The floor is checked before the key is loaded: a session refused anyway
// costs no keystore read, and no keychain prompt.
func TestSession_UnderTheFloor(t *testing.T) {
	keys := &fakeKeystore{}
	st := &session.Store{Dir: t.TempDir(), Keystore: keys}
	saveSession(t, st, sessionSpec{addr: testAddr, ns: "team-a", left: 2 * time.Minute})
	keys.gets = 0

	_, _, err := attach(t, wardenclient.NewSessionSignIn(wardenclient.WithStore(st)), testAddr, "team-a")
	sErr := sessionError(t, err, wardenclient.SessionUnderFloor)
	if sErr.Left <= 0 || sErr.Left > 2*time.Minute {
		t.Errorf("Left = %s, want about 2m", sErr.Left)
	}
	if keys.gets != 0 {
		t.Errorf("the keystore was read %d times", keys.gets)
	}
}

func TestSession_KeyUnavailable(t *testing.T) {
	keys := &fakeKeystore{}
	st := &session.Store{Dir: t.TempDir(), Keystore: keys}
	saveSession(t, st, sessionSpec{addr: testAddr, ns: "team-a", left: time.Hour})
	keys.fail = true

	_, _, err := attach(t, wardenclient.NewSessionSignIn(wardenclient.WithStore(st)), testAddr, "team-a")
	wantSessionError(t, err, wardenclient.SessionKeyUnavailable)
	if !errors.Is(err, session.ErrKeyUnavailable) {
		t.Errorf("err = %v, want it to wrap session.ErrKeyUnavailable", err)
	}
}

func TestSession_ParentUsedSiblingNot(t *testing.T) {
	st := fileStore(t)
	saveSession(t, st, sessionSpec{addr: testAddr, ns: "team-a", role: "auditor", left: time.Hour})
	signIn := wardenclient.NewSessionSignIn(wardenclient.WithStore(st))

	_, cred, err := attach(t, signIn, testAddr, "team-a/dev")
	if err != nil {
		t.Fatalf("a child namespace: %v", err)
	}
	if cred.Namespace != "team-a" {
		t.Errorf("Credential.Namespace = %q, want the parent's", cred.Namespace)
	}

	_, _, err = attach(t, signIn, testAddr, "team-b")
	wantSessionError(t, err, wardenclient.SessionMissing)
}

// sessionFile is the path of the file the store keeps the session for addr
// and ns in: the first 16 hex characters of SHA-256(addr|ns).
func sessionFile(t *testing.T, st *session.Store, addr, ns string) string {
	t.Helper()
	norm, err := session.NormalizeAddr(addr)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(norm + "|" + ns))
	return filepath.Join(st.Dir, hex.EncodeToString(sum[:])[:16]+".json")
}

func TestSession_NewerFormat(t *testing.T) {
	st := fileStore(t)
	file := sessionFile(t, st, testAddr, "team-a")
	if err := os.WriteFile(file, []byte(`{"version":2,"addr":"https://warden.example.com:443","namespace":"team-a"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	_, _, err := attach(t, wardenclient.NewSessionSignIn(wardenclient.WithStore(st)), testAddr, "team-a")
	wantSessionError(t, err, wardenclient.SessionNewerFormat)
}

// A file for another address, under this address's name (a hand edit), is
// refused rather than sent: its ticket is another server's.
func TestSession_FileForAnotherAddress(t *testing.T) {
	st := fileStore(t)
	saveSession(t, st, sessionSpec{addr: "https://other.example.com", ns: "team-a", left: time.Hour})
	from := sessionFile(t, st, "https://other.example.com", "team-a")
	if err := os.Rename(from, sessionFile(t, st, testAddr, "team-a")); err != nil {
		t.Fatal(err)
	}

	_, _, err := attach(t, wardenclient.NewSessionSignIn(wardenclient.WithStore(st)), testAddr, "team-a")
	wantSessionError(t, err, wardenclient.SessionStoreUnreadable)
}

func TestSession_StoreUnreadable(t *testing.T) {
	cleanEnv(t)
	b, err := wardenclient.New(wardenclient.Settings{Address: testAddr}, noSignIn{})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(session.EnvDir, "relative/sessions")

	_, err = wardenclient.NewSessionSignIn().Attach(t.Context(), b.Client, testAddr, "")
	wantSessionError(t, err, wardenclient.SessionStoreUnreadable)
}

func TestResolveRole(t *testing.T) {
	fromSession := &wardenclient.Credential{DefaultRole: "from-session"}
	tests := []struct {
		name string
		attr string
		env  string
		cred *wardenclient.Credential
		want string
	}{
		{name: "the session's", cred: fromSession, want: "from-session"},
		{name: "WARDEN_ROLE beats the session's", env: "from-env", cred: fromSession, want: "from-env"},
		{name: "the attribute beats WARDEN_ROLE", attr: "from-attr", env: "from-env", cred: fromSession, want: "from-attr"},
		{name: "an empty attribute is unset", attr: "", env: "from-env", cred: fromSession, want: "from-env"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cleanEnv(t)
			t.Setenv(api.EnvWardenRole, tt.env)

			got, err := wardenclient.ResolveRole(tt.attr, "session", tt.cred)
			if err != nil || got != tt.want {
				t.Errorf("ResolveRole = %q, %v; want %q", got, err, tt.want)
			}
		})
	}

	t.Run("none is an error", func(t *testing.T) {
		cleanEnv(t)
		_, err := wardenclient.ResolveRole("", "jwt", &wardenclient.Credential{})
		var noRole *wardenclient.NoRoleError
		if !errors.As(err, &noRole) || noRole.Method != "jwt" {
			t.Errorf("err = %v, want a *NoRoleError for jwt", err)
		}
	})
}

func TestIgnoredVariables(t *testing.T) {
	cleanEnv(t)
	if w := wardenclient.IgnoredVariables(); len(w) != 0 {
		t.Fatalf("with nothing set: %+v", w)
	}

	t.Setenv(api.EnvWardenToken, "x")
	t.Setenv(api.EnvWardenClientKey, "/run/secrets/tls.key")
	t.Setenv(api.EnvWardenAuthNamespace, "parent")
	var got []string
	for _, w := range wardenclient.IgnoredVariables() {
		got = append(got, w.Summary)
	}
	want := []string{
		"WARDEN_TOKEN is set and not used",
		"WARDEN_CLIENT_CERT is set and not used",
		"WARDEN_AUTH_NAMESPACE is set and not used",
	}
	if len(got) != len(want) {
		t.Fatalf("warnings = %q, want %q", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("warning %d = %q, want %q", i, got[i], want[i])
		}
	}
}

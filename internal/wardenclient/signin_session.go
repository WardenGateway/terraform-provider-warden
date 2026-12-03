package wardenclient

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-log/tflog"
	"github.com/stephnangue/warden/api"
	"github.com/stephnangue/warden/api/session"
)

// ExpiryFloor is how long a session must still be valid for the provider to
// use it. It is warden login's own margin: login keeps a session only with
// more than 5 minutes left, so when the provider says "sign in again", a
// plain warden login always issues a new ticket. A higher floor would loop.
const ExpiryFloor = 5 * time.Minute

// SessionSignIn signs in with the session warden login saved. It is the only
// sign-in today.
type SessionSignIn struct {
	store func() (*session.Store, error)
}

var _ SignIn = (*SessionSignIn)(nil)

// SessionOption changes where a SessionSignIn finds sessions. Tests use it;
// production passes none.
type SessionOption func(*SessionSignIn)

// WithStore makes the sign-in read st instead of warden login's store.
func WithStore(st *session.Store) SessionOption {
	return func(s *SessionSignIn) {
		s.store = func() (*session.Store, error) { return st, nil }
	}
}

// NewSessionSignIn returns the sign-in that uses warden login's session. The
// store is read from the environment at each Attach (WARDEN_SESSION_DIR, then
// ~/.warden/sessions), so a warden login between plan and apply is picked up.
func NewSessionSignIn(opts ...SessionOption) *SessionSignIn {
	s := &SessionSignIn{store: session.DefaultStore}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

func (*SessionSignIn) Method() string { return "session" }

// TLS adds nothing: a session presents a ticket, not a client certificate.
func (*SessionSignIn) TLS(*api.Config) error { return nil }

// Attach finds the session for addr and namespace, or the nearest parent's,
// checks it has at least ExpiryFloor left, and makes c present its ticket
// with a proof of its key. The floor comes first, so a session refused
// anyway costs no keystore read.
func (s *SessionSignIn) Attach(ctx context.Context, c *api.Client, addr, namespace string) (*Credential, error) {
	info := SessionInfo{Addr: addr, Namespace: namespace}

	st, err := s.store()
	if err != nil {
		return nil, &SessionError{Kind: SessionStoreUnreadable, Session: info, Err: err}
	}
	info.Dir = st.Dir

	found, err := st.Find(addr, namespace)
	if err != nil {
		kind := SessionStoreUnreadable
		if errors.Is(err, session.ErrNewer) {
			kind = SessionNewerFormat
		}
		return nil, &SessionError{Kind: kind, Session: info, Err: err}
	}
	if found == nil {
		return nil, &SessionError{Kind: SessionMissing, Session: info}
	}
	info.SessionNamespace = session.NormalizeNamespace(found.Namespace)
	info.Mount = found.Mount
	info.ExpiresAt = found.ExpiresAt

	// The same clock Store.Attach judges expiry by.
	left := time.Until(found.ExpiresAt)
	if left <= 0 {
		return nil, &SessionError{Kind: SessionExpired, Session: info}
	}
	if left < ExpiryFloor {
		return nil, &SessionError{Kind: SessionUnderFloor, Session: info, Left: left}
	}

	if err := st.Attach(c, found); err != nil {
		kind := SessionUnusable
		switch {
		case errors.Is(err, session.ErrExpired):
			kind = SessionExpired
		case errors.Is(err, session.ErrKeyUnavailable):
			kind = SessionKeyUnavailable
		}
		return nil, &SessionError{Kind: kind, Session: info, Err: err}
	}

	if info.SessionNamespace != namespace {
		tflog.Info(ctx, "Using the warden login session of a parent namespace", map[string]any{
			"session_namespace":  displayNamespace(info.SessionNamespace),
			"provider_namespace": displayNamespace(namespace),
		})
	}
	return &Credential{
		Type:        "ticket",
		Namespace:   info.SessionNamespace,
		DefaultRole: found.Role,
		ExpiresAt:   found.ExpiresAt,
		KeyBound:    found.Bound(),
		Mount:       found.Mount,
	}, nil
}

// IgnoredVariables warns about each credential variable that is set: the
// session sign-in ignores them, and says so, so that nobody is surprised
// when a later version reads them only on request.
func IgnoredVariables() []Warning {
	var warnings []Warning
	ignored := func(name string) {
		warnings = append(warnings, Warning{
			Summary: name + " is set and not used",
			Detail:  "This provider signs in with the warden login session only. " + name + " is ignored.",
		})
	}
	if os.Getenv(api.EnvWardenToken) != "" {
		ignored(api.EnvWardenToken)
	}
	if os.Getenv(api.EnvWardenClientCert) != "" || os.Getenv(api.EnvWardenClientKey) != "" {
		ignored(api.EnvWardenClientCert)
	}
	if os.Getenv(api.EnvWardenAuthNamespace) != "" {
		ignored(api.EnvWardenAuthNamespace)
	}
	return warnings
}

// SessionInfo is what a message about a session needs.
type SessionInfo struct {
	// Dir is the store's directory.
	Dir string
	// Addr and Namespace are the provider's: what the session was looked up
	// by.
	Addr      string
	Namespace string
	// SessionNamespace, Mount and ExpiresAt are the session's, when one was
	// found. Its namespace may be a parent of the provider's.
	SessionNamespace string
	Mount            string
	ExpiresAt        time.Time
}

// SessionErrorKind says why the session can't be used.
type SessionErrorKind int

const (
	// SessionStoreUnreadable: the store or a session file can't be read (a
	// relative WARDEN_SESSION_DIR, a directory that is not the user's alone,
	// a symbolic link, unreadable JSON, no home directory).
	SessionStoreUnreadable SessionErrorKind = iota + 1
	// SessionNewerFormat: a newer warden wrote the session file.
	SessionNewerFormat
	// SessionMissing: no session for the address and namespace, nor a parent.
	SessionMissing
	// SessionExpired: the session's ticket has expired.
	SessionExpired
	// SessionUnderFloor: the session expires in less than ExpiryFloor.
	SessionUnderFloor
	// SessionKeyUnavailable: the ticket is bound to a key that can't be
	// loaded.
	SessionKeyUnavailable
	// SessionUnusable: the session can't be sent (another address, header
	// bytes a hand edit left).
	SessionUnusable
)

// SessionError is a session the provider can't use. diags turns it into the
// message, with the sign-in command built from Session.
type SessionError struct {
	Kind    SessionErrorKind
	Session SessionInfo
	// Left is the time the session has left, for SessionUnderFloor.
	Left time.Duration
	// Err is the session package's error, when there is one.
	Err error
}

func (e *SessionError) Error() string {
	where := e.Session.Addr + ", namespace " + displayNamespace(e.Session.Namespace)
	var msg string
	switch e.Kind {
	case SessionMissing:
		msg = fmt.Sprintf("no warden login session for %s or a parent namespace, in %s", where, e.Session.Dir)
	case SessionExpired:
		msg = fmt.Sprintf("the warden login session of namespace %s expired at %s",
			displayNamespace(e.Session.SessionNamespace), e.Session.ExpiresAt.Format(time.RFC3339))
	case SessionUnderFloor:
		msg = fmt.Sprintf("the warden login session of namespace %s expires in %s; the provider needs %s",
			displayNamespace(e.Session.SessionNamespace), e.Left.Round(time.Second), ExpiryFloor)
	default:
		msg = "the warden login session for " + where + " can't be used"
	}
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

func (e *SessionError) Unwrap() error { return e.Err }

// displayNamespace names a normalized namespace in a message: "root" for "".
func displayNamespace(ns string) string {
	if strings.TrimSpace(ns) == "" {
		return "root"
	}
	return ns
}

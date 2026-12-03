package wardenclient

import (
	"context"
	"time"

	"github.com/stephnangue/warden/api"
)

// SignIn makes a client present one credential. The warden login session is
// the one sign-in today; a client certificate and a workload JWT come later,
// each a SignIn of its own, chosen by the provider's configuration and never
// guessed from the environment.
type SignIn interface {
	// Method names the sign-in in messages and logs: "session"; later
	// "certificate", "jwt".
	Method() string

	// TLS may add a client certificate to cfg, through cfg.ConfigureTLS. New
	// calls it before the transport is wrapped and before any request is
	// sent. The session adds nothing.
	TLS(cfg *api.Config) error

	// Attach makes c present the credential, and returns what is known
	// without asking the server.
	Attach(ctx context.Context, c *api.Client, addr, namespace string) (*Credential, error)
}

// Credential is what a sign-in knows without asking the server.
type Credential struct {
	// Type is the credential as sys/introspect/self names it: "ticket"; later
	// "certificate", "jwt".
	Type string
	// Namespace is the namespace the credential belongs to: "" for the root,
	// and "" when unknown.
	Namespace string
	// DefaultRole is the session's role; "" for a machine, which has none.
	DefaultRole string
	// ExpiresAt is when the credential stops being accepted; zero when
	// unknown.
	ExpiresAt time.Time
	// KeyBound is whether each request must prove a key.
	KeyBound bool
	// Mount is the auth mount that issued it, "auth/oidc/"; "" when unknown.
	// A message's sign-in command names it.
	Mount string
}

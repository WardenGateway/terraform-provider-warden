package wardenclient

import (
	"context"
	"os"
	"time"

	"github.com/stephnangue/warden/api"
)

// SignIn makes a client present one credential: the warden login session,
// or a workload's JWT; a client certificate later. Each is a SignIn of its
// own, chosen by the provider's configuration and never guessed from the
// environment.
type SignIn interface {
	// Method names the sign-in in messages and logs: "session" or "jwt";
	// later "certificate".
	Method() string

	// TLS may add a client certificate to cfg, through cfg.ConfigureTLS. New
	// calls it before the transport is wrapped and before any request is
	// sent. The session and the JWT add nothing.
	TLS(cfg *api.Config) error

	// Attach makes c present the credential, and returns what is known
	// without asking the server.
	Attach(ctx context.Context, c *api.Client, addr, namespace string) (*Credential, error)
}

// Credential is what a sign-in knows without asking the server.
type Credential struct {
	// Type is the credential as sys/introspect/self names it: "ticket" or
	// "jwt"; later "certificate".
	Type string
	// Namespace is the namespace the credential belongs to: "" for the root,
	// and "" when unknown. For a JWT, the auth namespace: where it is
	// checked, and where its roles are granted.
	Namespace string
	// DefaultRole is the session's role; "" for a machine, which has none.
	DefaultRole string
	// ExpiresAt is when the credential stops being accepted; zero when
	// unknown, and for a JWT, which the provider replaces during a run.
	ExpiresAt time.Time
	// KeyBound is whether each request must prove a key.
	KeyBound bool
	// Mount is the auth mount that issued it, "auth/oidc/"; "" when unknown.
	// A message's sign-in command names it.
	Mount string
	// SkipFloor is true for a credential that is replaced during the run: a
	// short life left is no reason to refuse it, so Connect applies no
	// ExpiryFloor to the server's expiry.
	SkipFloor bool
	// Claims are the JWT's, as first read and unverified; zero for any other
	// credential. Configure's messages name the caller with them.
	Claims Claims
	// Warnings are the sign-in's, for the person running Terraform. Connect
	// returns them with its own.
	Warnings []Warning
}

// IgnoredVariables warns about each credential variable that is set and
// that signIn does not read. The session reads none of them: it names its
// own namespace, and a variable that holds a JWT means jwt was forgotten in
// the provider block. A JWT sign-in reads WARDEN_AUTH_NAMESPACE, and
// WARDEN_TOKEN when the block names no other source. No sign-in reads a
// client certificate yet.
func IgnoredVariables(signIn SignIn) []Warning {
	var warnings []Warning
	ignored := func(name, detail string) {
		warnings = append(warnings, Warning{Summary: name + " is set and not used", Detail: detail})
	}
	const viaSession = "The provider block names no jwt, so the provider signs in with the warden login session"
	jwt, isJWT := signIn.(*JWTSignIn)

	if os.Getenv(api.EnvWardenToken) != "" {
		switch {
		case !isJWT:
			ignored(api.EnvWardenToken, viaSession+". "+api.EnvWardenToken+" is ignored. "+
				"To sign in with the JWT it holds, add jwt = {} to the provider block.")
		case jwt.cfg.TokenFile != "":
			ignored(api.EnvWardenToken, "The provider signs in with the JWT that jwt.token_file names. "+
				api.EnvWardenToken+" is ignored.")
		case jwt.cfg.TokenEnv != "" && jwt.cfg.TokenEnv != api.EnvWardenToken:
			ignored(api.EnvWardenToken, "The provider signs in with the JWT in "+jwt.cfg.TokenEnv+
				", which jwt.token_env names. "+api.EnvWardenToken+" is ignored.")
		}
	}
	if actionsAudience() != "" && !isJWT {
		ignored(EnvActionsAudience, viaSession+". "+EnvActionsAudience+" is ignored. "+
			"To sign in with the job's ID token, add jwt = {} to the provider block.")
	}
	if os.Getenv(api.EnvWardenClientCert) != "" || os.Getenv(api.EnvWardenClientKey) != "" {
		ignored(api.EnvWardenClientCert, "This version of the provider signs in with a warden login session "+
			"or a JWT, and presents no client certificate. "+api.EnvWardenClientCert+" and "+
			api.EnvWardenClientKey+" are ignored.")
	}
	if os.Getenv(api.EnvWardenAuthNamespace) != "" && !isJWT {
		ignored(api.EnvWardenAuthNamespace, viaSession+", which names its own namespace. "+
			api.EnvWardenAuthNamespace+" is ignored.")
	}
	return warnings
}

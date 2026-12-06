package wardenclient

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-log/tflog"
	"github.com/stephnangue/warden/api"
)

// JWTConfig is what the provider block says about a JWT sign-in: its jwt
// object and its auth_namespace.
type JWTConfig struct {
	// TokenFile is jwt.token_file: a file that holds the JWT. "" when unset.
	TokenFile string
	// TokenEnv is jwt.token_env: the name of the variable that holds the
	// JWT. "" when unset. With neither set (jwt = {}), the JWT is
	// WARDEN_TOKEN's, or the Actions runner's when EnvActionsAudience is set.
	TokenEnv string
	// AuthNamespace is the auth_namespace attribute; nil (null) leaves it to
	// WARDEN_AUTH_NAMESPACE, then the provider's namespace. "" and "/" name
	// the root.
	AuthNamespace *string
}

// JWTSignIn signs in with a workload's JWT: a pipeline's ID token, a
// Kubernetes service account's token. There is no login: every attempt of
// every request presents the token as a bearer, checked in the auth
// namespace. A token from a file is read again during the run, so a platform
// that rewrites it is followed.
type JWTSignIn struct {
	cfg JWTConfig
	now func() time.Time
}

var _ SignIn = (*JWTSignIn)(nil)

// JWTOption changes how a JWTSignIn reads time. Tests use it; production
// passes none.
type JWTOption func(*JWTSignIn)

// WithClock makes the sign-in judge a token's expiry by now instead of
// time.Now.
func WithClock(now func() time.Time) JWTOption {
	return func(s *JWTSignIn) { s.now = now }
}

// NewJWTSignIn returns the sign-in that presents the JWT cfg names. Nothing
// is read until Attach.
func NewJWTSignIn(cfg JWTConfig, opts ...JWTOption) *JWTSignIn {
	s := &JWTSignIn{cfg: cfg, now: time.Now}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

func (*JWTSignIn) Method() string { return "jwt" }

// TLS adds nothing: a JWT travels in a header.
func (*JWTSignIn) TLS(*api.Config) error { return nil }

// Attach resolves the auth namespace, reads the first token, and makes c
// present the freshest token on every attempt, with the auth namespace's
// header. Nothing is sent to Warden: a token that can't be read, is not a JWT
// or has expired is an error before any request. Only the Actions runner is
// asked for its token here.
//
// A token is never refused for having little time left: one from a file or
// the runner is replaced during the run, and one from a variable gets a
// warning.
func (s *JWTSignIn) Attach(ctx context.Context, c *api.Client, _, namespace string) (*Credential, error) {
	authNS, err := s.authNamespace(namespace)
	if err != nil {
		return nil, err
	}
	src, err := s.source(c.Headers().Get("User-Agent"))
	if err != nil {
		return nil, err
	}
	cache, err := newTokenCache(ctx, src, s.now)
	if err != nil {
		return nil, err
	}
	claims := cache.first().Claims()

	fields := map[string]any{"source": src.source().String(), "auth_namespace": displayNamespace(authNS)}
	var warnings []Warning
	if exp := claims.ExpiresAt; !exp.IsZero() {
		fields["expires_at"] = exp.Format(time.RFC3339)
		if left := exp.Sub(s.now()); left < ExpiryFloor {
			if src.rule() == (refreshRule{}) {
				warnings = append(warnings, expiresSoon(src.source(), exp, left))
			} else {
				tflog.Info(ctx, "The JWT expires soon; the provider reads a newer one when the source has it", fields)
			}
		}
	}
	tflog.Debug(ctx, "Signing in with a JWT", fields)

	// The header first: no request is ever signed without it. A copy made
	// by WithNamespace or WithRole keeps both, since it clones the headers
	// and shares the signer.
	header := authNS
	if header == "" {
		header = "/"
	}
	c.SetAuthNamespace(header)
	c.SetRequestSigner(func(req *http.Request) error {
		token, err := cache.current(req.Context())
		if err != nil {
			// The api wraps it in an *api.ProofError: the attempt is not sent.
			return err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		return nil
	})

	return &Credential{
		Type:      "jwt",
		Namespace: authNS,
		SkipFloor: true,
		Claims:    claims,
		Warnings:  warnings,
	}, nil
}

// authNamespace applies the auth namespace's precedence: the attribute, then
// WARDEN_AUTH_NAMESPACE, then the provider's namespace, which is returned
// as it is. Warden checks a JWT in the request's namespace or one above it,
// so any other is refused before a request is sent.
func (s *JWTSignIn) authNamespace(namespace string) (string, error) {
	raw, from := os.Getenv(api.EnvWardenAuthNamespace), api.EnvWardenAuthNamespace
	switch {
	case s.cfg.AuthNamespace != nil:
		raw, from = *s.cfg.AuthNamespace, "auth_namespace"
	case strings.TrimSpace(raw) == "":
		return namespace, nil
	}
	ns, err := normalizeNamespace(raw)
	if err != nil {
		return "", &AuthNamespaceError{AuthNamespace: raw, From: from, Namespace: namespace, Err: err}
	}
	if !isAncestor(ns, namespace) {
		return "", &AuthNamespaceError{AuthNamespace: raw, From: from, Namespace: namespace}
	}
	return ns, nil
}

// isAncestor reports whether parent is ns or one of its parents. Both are
// normalized: "" is the root, the parent of every namespace.
func isAncestor(parent, ns string) bool {
	return parent == "" || parent == ns || strings.HasPrefix(ns, parent+"/")
}

// source is where the token comes from: the file or the variable jwt names,
// or for jwt = {}, the Actions runner when EnvActionsAudience is set, else
// WARDEN_TOKEN. EnvActionsAudience beside another source is an error: to
// choose one would sign in as whoever that one says.
func (s *JWTSignIn) source(userAgent string) (tokenSource, error) {
	var src tokenSource
	named := true
	switch {
	case s.cfg.TokenFile != "" && s.cfg.TokenEnv != "":
		// The provider's schema refuses it first.
		return nil, errors.New("jwt.token_file and jwt.token_env are both set: set one")
	case s.cfg.TokenFile != "":
		src = newFileSource(s.cfg.TokenFile)
	case s.cfg.TokenEnv != "":
		src = newEnvSource(s.cfg.TokenEnv)
	default:
		src = newWardenTokenSource()
		named = strings.TrimSpace(os.Getenv(api.EnvWardenToken)) != ""
	}
	audience := actionsAudience()
	switch {
	case audience == "":
		return src, nil
	case named:
		return nil, &JWTError{Kind: JWTTwoSources, Source: src.source()}
	}
	return newActionsSource(audience, userAgent), nil
}

// AdviceActions is what to do about a token that a run outlasts, on a platform
// whose tokens live for minutes.
const AdviceActions = "In GitHub or Forgejo Actions, the provider can request the tokens itself: write jwt = {} and set " +
	EnvActionsAudience + " in the workflow, in place of the token."

// expiresSoon warns that a token no source can replace has less than
// ExpiryFloor left. Configure goes on: the run may be short enough.
func expiresSoon(src TokenSource, exp time.Time, left time.Duration) Warning {
	return Warning{
		Summary: "The JWT expires soon",
		Detail: fmt.Sprintf("The JWT in %s expires in %s, at %s, and a token from the environment can't be "+
			"replaced during a run. A run that lasts longer fails half-way. "+AdviceActions,
			src, shortDuration(left), exp.Local().Format("15:04")),
	}
}

// shortDuration writes d, under an hour, to the second: 3m10s, 4m, 45s.
func shortDuration(d time.Duration) string {
	s := d.Round(time.Second).String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	return s
}

// AuthNamespaceError is an auth namespace the provider refuses: not a
// namespace, or neither the provider's namespace nor one of its parents.
type AuthNamespaceError struct {
	// AuthNamespace is the value as given.
	AuthNamespace string
	// From is what gave it: "auth_namespace" or WARDEN_AUTH_NAMESPACE.
	From string
	// Namespace is the provider's, normalized: "" for the root.
	Namespace string
	// Err is the *NamespaceError when the value is not a namespace; nil
	// when it is one, and not above the provider's.
	Err error
}

func (e *AuthNamespaceError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("%s %q: %v", e.From, e.AuthNamespace, e.Err)
	}
	return fmt.Sprintf("%s %q is neither the provider's namespace, %s, nor one of its parents",
		e.From, e.AuthNamespace, displayNamespace(e.Namespace))
}

func (e *AuthNamespaceError) Unwrap() error { return e.Err }

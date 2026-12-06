package wardenclient

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-log/tflog"
	"github.com/stephnangue/warden/api"
	"github.com/stephnangue/warden/api/session"
)

// ConnectTimeout bounds Connect's requests together: health, the caller and
// the fallback. WARDEN_CLIENT_TIMEOUT shortens it. It starts after Attach,
// so a keychain prompt doesn't use it up; without it, an address that drops
// packets could hold Configure for three calls of 60 seconds each.
const ConnectTimeout = 30 * time.Second

// The requests Connect sends, named as a ConnectError's Step.
const (
	StepHealth = "sys/health"
	StepSelf   = "sys/introspect/self"
	StepRoles  = "sys/introspect/roles"
	// StepIdentityConfig is sent only when the steps before it refused a JWT.
	StepIdentityConfig = "sys/identity/config"
)

// SignInInfo is how the provider signed in: what a message needs to name the
// credential and the way to sign in again.
type SignInInfo struct {
	// Method is the sign-in's: "session" or "jwt".
	Method string
	// Address and Namespace are the provider's. Namespace is normalized, ""
	// for the root.
	Address   string
	Namespace string
	// Credential is what the sign-in knew without asking the server. Its
	// namespace may be a parent of the provider's.
	Credential Credential
}

// Connect signs the provider's client in and checks it with the server: all
// of Configure after New. It attaches signIn's credential, resolves the role
// (roleAttr, then WARDEN_ROLE, then the credential's), then asks the server
// whether it is ready and new enough, who the credential is, and whether the
// role is granted. A JWT that is refused there is confirmed on a management
// path. Those requests share one deadline (ConnectTimeout).
//
// Connect takes b over: it sets the role on b.Client, which nothing changes
// after. The warnings are for the person running Terraform. Its errors are
// typed (*SessionError, *NoRoleError, *ConnectError, or the sign-in's own),
// and diags owns their text.
func Connect(ctx context.Context, b *Base, signIn SignIn, roleAttr string) (*Data, []Warning, error) {
	cred, err := signIn.Attach(ctx, b.Client, b.Address, b.Namespace)
	if err != nil {
		return nil, nil, err
	}
	info := SignInInfo{
		Method:     signIn.Method(),
		Address:    b.Address,
		Namespace:  b.Namespace,
		Credential: *cred,
	}
	role, err := ResolveRole(roleAttr, signIn.Method(), cred)
	if err != nil {
		var noRole *NoRoleError
		if errors.As(err, &noRole) {
			noRole.SignIn = info
		}
		return nil, nil, err
	}
	b.Client.SetRole(role)

	c := &connect{client: b.Client, role: role, info: info}
	ctx, cancel := context.WithTimeout(ctx, b.connectTimeout)
	defer cancel()

	version, healthWarnings, err := c.health(ctx)
	if err != nil {
		return nil, nil, err
	}
	warnings := append(slices.Clip(cred.Warnings), healthWarnings...)
	caller, err := c.caller(ctx)
	var refused *ConnectError
	if info.Method == "jwt" && errors.As(err, &refused) {
		caller, err = c.confirm(ctx, caller, refused)
	}
	if err != nil {
		return nil, nil, err
	}
	return &Data{
		base:    b.Client,
		info:    c.info,
		role:    role,
		caller:  caller,
		version: version,
	}, warnings, nil
}

// connect is one run of Connect's server checks.
type connect struct {
	client *api.Client
	role   string
	info   SignInInfo
}

// health checks the server can answer, and its version: step 6. The api
// decodes sys/health's 429, 501 and 503 as answers, not errors, and the
// provider decides on the body's sealed, not on the status alone.
func (c *connect) health(ctx context.Context) (string, []Warning, error) {
	h, err := c.client.Sys().HealthWithContext(ctx)
	if err != nil {
		return "", nil, c.requestError(StepHealth, err)
	}
	switch {
	case h.StatusCode == http.StatusNotImplemented:
		return "", nil, c.fail(ConnectNotInitialized, StepHealth, nil)
	case h.Sealed:
		return "", nil, c.fail(ConnectSealed, StepHealth, nil)
	case h.StatusCode == http.StatusServiceUnavailable:
		// A dev server answers so while it starts.
		return "", nil, c.fail(ConnectNotReady, StepHealth, nil)
	}
	// 200 is the active node; 429 a standby, which forwards requests.

	var warnings []Warning
	switch checkVersion(h.Version) {
	case versionTooOld:
		e := c.fail(ConnectTooOld, StepHealth, nil)
		e.Version = h.Version
		return "", nil, e
	case versionDev:
		tflog.Info(ctx, "Warden is an unreleased build; taken as the newest", map[string]any{"version": h.Version})
	case versionCustom:
		warnings = append(warnings, Warning{
			Summary: "Warden's version can't be compared",
			Detail: fmt.Sprintf("%s reports version %q, which is not a release's. The provider needs Warden %s "+
				"or later, and goes on: a request this build can't serve fails with its own error.",
				c.info.Address, h.Version, MinServer),
		})
	}
	return h.Version, warnings, nil
}

// caller asks who the credential is and whether the role is granted (step
// 7), and falls back to the role list when the namespace's policy refuses
// that (step 8). Beside an error, the Caller is what is known of it all the
// same, for confirm.
func (c *connect) caller(ctx context.Context) (Caller, error) {
	self, err := c.client.Sys().IntrospectSelfWithContext(ctx)
	if err != nil {
		if isForbidden(err) {
			return c.fallback(ctx)
		}
		return c.signInCaller(), c.requestError(StepSelf, err)
	}

	caller := Caller{
		Credential:     self.Credential,
		Namespace:      session.NormalizeNamespace(self.Namespace),
		Principal:      self.Principal,
		NativeIdentity: self.NativeIdentity,
		Kind:           self.Kind,
		ExpiresAt:      self.ExpiresAt,
		KeyBound:       self.KeyBound,
		Introspected:   true,
	}
	if self.Entity != nil {
		caller.Entity = &Entity{
			Name:     self.Entity.Name,
			ID:       self.Entity.ID,
			State:    self.Entity.State,
			Governed: self.Entity.Governed,
		}
	}

	switch {
	case self.Role == nil:
		// A build that doesn't answer for the role: each request under it is
		// still checked when it is sent.
		tflog.Warn(ctx, "Warden did not say whether the role is granted", map[string]any{"role": c.role})
	case !self.Role.Granted:
		kind := ConnectRoleNotGranted
		if self.Role.Undecided {
			kind = ConnectRoleUndecided
		}
		e := c.fail(kind, StepSelf, nil)
		e.Role = c.role
		e.Principal = caller.Principal
		e.CredentialNamespace = caller.Namespace
		return caller, e
	}

	// The server's expiry wins when it is the earlier one. A credential
	// replaced during the run has no floor.
	cred := c.info.Credential
	if !cred.SkipFloor && !self.ExpiresAt.IsZero() && (cred.ExpiresAt.IsZero() || self.ExpiresAt.Before(cred.ExpiresAt)) {
		if left := time.Until(self.ExpiresAt); left < ExpiryFloor {
			e := c.fail(ConnectUnderFloor, StepSelf, nil)
			e.ExpiresAt = self.ExpiresAt
			e.Left = left
			return caller, e
		}
	}
	return caller, nil
}

// signInCaller is the caller as the sign-in knows it, when the server did
// not say who it is.
func (c *connect) signInCaller() Caller {
	return Caller{
		Credential: c.info.Credential.Type,
		Namespace:  c.info.Credential.Namespace,
		ExpiresAt:  c.info.Credential.ExpiresAt,
		KeyBound:   c.info.Credential.KeyBound,
	}
}

// fallback checks the role in the list of the roles the credential can use,
// for a namespace whose default-cbp policy lacks the read on
// sys/introspect/self: one created before Warden 0.23, or one whose operator
// emptied the policy to turn discovery off. The list takes no role, so it is
// read on a copy without one; the shared client keeps its role. The caller is
// then known only from the sign-in.
func (c *connect) fallback(ctx context.Context) (Caller, error) {
	caller := c.signInCaller()
	tflog.Info(ctx, "sys/introspect/self was refused (403): checking the role in the role list", map[string]any{"role": c.role})

	roles, err := c.roles(ctx)
	switch {
	case isForbidden(err):
		// A deny in the built-in policies refuses the list to everyone; the
		// role is kept, as the CLI keeps it.
		tflog.Warn(ctx, "The role can't be checked: listing the roles was refused (403); "+
			"each request under it is checked when it is sent", map[string]any{"role": c.role})
		return caller, nil
	case err != nil:
		return caller, c.requestError(StepRoles, err)
	case !slices.Contains(roles, c.role):
		e := c.fail(ConnectRoleNotListed, StepRoles, nil)
		e.Role = c.role
		e.Roles = roles
		return caller, e
	}
	return caller, nil
}

// roles reads the names of the roles the credential can use. It sends the
// request itself: the api's Operator reads take a 404 for "no data", and
// this one must tell a missing namespace apart.
func (c *connect) roles(ctx context.Context) ([]string, error) {
	// The request is built on the copy: a request takes its headers from the
	// client that builds it.
	roleless := c.client.WithRole("")
	resp, err := roleless.RawRequestWithContext(ctx, roleless.NewRequest(http.MethodGet, "/v1/"+StepRoles))
	if resp != nil {
		defer func() { _ = resp.Body.Close() }()
	}
	if err != nil {
		return nil, err
	}
	res, err := api.ParseResource(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading the answer of %s: %w", StepRoles, err)
	}
	var names []string
	if res != nil && res.Data != nil {
		list, _ := res.Data["roles"].([]any)
		for _, item := range list {
			m, _ := item.(map[string]any)
			if name, _ := m["name"].(string); name != "" {
				names = append(names, name)
			}
		}
	}
	return names, nil
}

func (c *connect) fail(kind ConnectErrorKind, step string, err error) *ConnectError {
	return &ConnectError{Kind: kind, Step: step, SignIn: c.info, Err: err}
}

// requestError says what a failed request means. A refused ticket comes
// first, whatever the status: on this path the server refuses one with a
// 401, elsewhere with a 403.
func (c *connect) requestError(step string, err error) *ConnectError {
	if session.TicketRefused(err) {
		return c.fail(ConnectTicketRefused, step, err)
	}
	var respErr *api.ResponseError
	if errors.As(err, &respErr) {
		switch respErr.StatusCode {
		case http.StatusUnauthorized:
			if skew, ok := session.ProofClockSkew(err); ok {
				e := c.fail(ConnectClockSkew, step, err)
				e.Skew = skew
				return e
			}
			if session.ProofChallenge(err) == "invalid_dpop_proof" {
				return c.fail(ConnectKeyRefused, step, err)
			}
			return c.fail(ConnectNotAccepted, step, err)
		case http.StatusNotFound:
			// The server resolves the namespace before anything else.
			if namespaceNotFound(respErr) {
				return c.fail(ConnectNamespaceNotFound, step, err)
			}
			if step == StepSelf {
				return c.fail(ConnectNoIntrospection, step, err)
			}
		case http.StatusServiceUnavailable:
			return c.fail(ConnectUnavailable, step, err)
		}
		return c.fail(ConnectFailed, step, err)
	}
	var redirectErr *api.RedirectError
	var proofErr *api.ProofError
	if errors.As(err, &redirectErr) || errors.As(err, &proofErr) {
		return c.fail(ConnectFailed, step, err)
	}
	if unreachable(err) {
		return c.fail(ConnectUnreachable, step, err)
	}
	return c.fail(ConnectFailed, step, err)
}

// isForbidden reports a 403 that is not a refused ticket.
func isForbidden(err error) bool {
	var respErr *api.ResponseError
	return errors.As(err, &respErr) && respErr.StatusCode == http.StatusForbidden && !session.TicketRefused(err)
}

func namespaceNotFound(e *api.ResponseError) bool {
	if e.RawError {
		return false
	}
	for _, msg := range e.Errors {
		if strings.Contains(strings.ToLower(msg), "namespace not found") {
			return true
		}
	}
	return false
}

// unreachable reports an error that got no answer from Warden: a network
// error, or the deadline.
func unreachable(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return true
	}
	var urlErr *url.Error
	var netErr net.Error
	return errors.As(err, &urlErr) || errors.As(err, &netErr)
}

// ConnectErrorKind says what stopped Connect after the sign-in.
type ConnectErrorKind int

const (
	// ConnectUnreachable: no answer from Warden: a network error, a TLS
	// error, or the deadline.
	ConnectUnreachable ConnectErrorKind = iota + 1
	// ConnectNotInitialized: Warden is not initialized.
	ConnectNotInitialized
	// ConnectSealed: Warden is sealed.
	ConnectSealed
	// ConnectNotReady: sys/health answered 503 and Warden is not sealed, as a
	// dev server does while it starts.
	ConnectNotReady
	// ConnectTooOld: Warden is older than MinServer, or reports no version.
	ConnectTooOld
	// ConnectTicketRefused: the server no longer accepts the ticket.
	ConnectTicketRefused
	// ConnectClockSkew: a proof was refused, and this machine's clock is off
	// the server's by Skew.
	ConnectClockSkew
	// ConnectKeyRefused: a proof was refused, and the clock is not to blame.
	ConnectKeyRefused
	// ConnectNotAccepted: any other 401.
	ConnectNotAccepted
	// ConnectNamespaceNotFound: the provider's namespace does not exist.
	ConnectNamespaceNotFound
	// ConnectNoIntrospection: sys/introspect/self was not found, though the
	// namespace was: a build from before the endpoint.
	ConnectNoIntrospection
	// ConnectUnavailable: Warden answered 503, after the retries.
	ConnectUnavailable
	// ConnectRoleNotGranted: Role is not granted to Principal, in
	// CredentialNamespace.
	ConnectRoleNotGranted
	// ConnectRoleUndecided: Role is not granted, and an auth mount could not
	// decide on the credential: that mount may grant it.
	ConnectRoleUndecided
	// ConnectRoleNotListed: in the fallback, Role is not among Roles.
	ConnectRoleNotListed
	// ConnectUnderFloor: the server says the credential expires at ExpiresAt,
	// earlier than the sign-in knew, and within ExpiryFloor.
	ConnectUnderFloor
	// ConnectFailed: any other error; Err says what.
	ConnectFailed

	// The rest are a JWT's. Each is about the namespace that checks it,
	// SignIn.Credential.Namespace.

	// ConnectNoAutoAuthPath: the namespace sets no auto_auth_path, so no auth
	// mount checks the JWT.
	ConnectNoAutoAuthPath
	// ConnectAuthMountGone: the mount its auto_auth_path named is gone, or was
	// enabled again as another.
	ConnectAuthMountGone
	// ConnectHumanMount: the mount its auto_auth_path names admits people.
	ConnectHumanMount
	// ConnectOtherCredential: the mount its auto_auth_path names takes another
	// credential, such as a certificate.
	ConnectOtherCredential
	// ConnectNoDecision: no auth mount could decide on the JWT: one is not
	// configured, or can't reach what verifies tokens. Warden answered 503,
	// after the retries.
	ConnectNoDecision
)

// ConnectError is what stopped Connect after the sign-in. diags turns it into
// the message.
type ConnectError struct {
	Kind ConnectErrorKind
	// Step is the request that answered: StepHealth, StepSelf, StepRoles or
	// StepIdentityConfig.
	Step string
	// SignIn is how the provider signed in, for the way to sign in again.
	SignIn SignInInfo

	// Version is what the server reported, for ConnectTooOld.
	Version string
	// Role is the role checked. Principal and CredentialNamespace say whose,
	// for ConnectRoleNotGranted and ConnectRoleUndecided: the credential's
	// namespace is where its roles are granted. Roles are the roles the
	// credential can use, for ConnectRoleNotListed.
	Role                string
	Principal           string
	CredentialNamespace string
	Roles               []string
	// Skew is how far this machine's clock is ahead of the server's, for
	// ConnectClockSkew.
	Skew time.Duration
	// ExpiresAt and Left are the server's expiry and the time to it, for
	// ConnectUnderFloor.
	ExpiresAt time.Time
	Left      time.Duration

	// Err is the api's error, when there is one. When Step is
	// StepIdentityConfig it holds Warden's reason, for a role not granted too.
	Err error
}

func (e *ConnectError) Error() string {
	where := e.SignIn.Address
	var msg string
	switch e.Kind {
	case ConnectUnreachable:
		msg = "can't reach Warden at " + where
	case ConnectNotInitialized:
		msg = where + " is not initialized"
	case ConnectSealed:
		msg = where + " is sealed"
	case ConnectNotReady:
		msg = where + " is not ready"
	case ConnectTooOld:
		msg = fmt.Sprintf("%s runs Warden %q; the provider needs %s or later", where, e.Version, MinServer)
	case ConnectTicketRefused:
		msg = "the server no longer accepts the session's ticket"
	case ConnectClockSkew:
		msg = fmt.Sprintf("this machine's clock is %s off the server's", e.Skew.Round(time.Second))
	case ConnectKeyRefused:
		msg = "the server refused the proof of the session's key"
	case ConnectNotAccepted:
		msg = "the server did not accept the credential"
	case ConnectNamespaceNotFound:
		msg = fmt.Sprintf("namespace %s does not exist at %s", displayNamespace(e.SignIn.Namespace), where)
	case ConnectNoIntrospection:
		msg = where + " has no " + StepSelf
	case ConnectUnavailable:
		msg = where + " can't answer now"
	case ConnectRoleNotGranted:
		msg = fmt.Sprintf("role %q isn't granted to %s in namespace %s", e.Role, e.Principal, displayNamespace(e.CredentialNamespace))
	case ConnectRoleUndecided:
		msg = fmt.Sprintf("role %q isn't granted to %s in namespace %s, and an auth mount could not decide",
			e.Role, e.Principal, displayNamespace(e.CredentialNamespace))
	case ConnectRoleNotListed:
		msg = fmt.Sprintf("role %q isn't one this credential can use (it can use: %s)", e.Role, strings.Join(e.Roles, ", "))
	case ConnectUnderFloor:
		msg = fmt.Sprintf("the credential expires in %s, at %s; the provider needs %s",
			e.Left.Round(time.Second), e.ExpiresAt.Format(time.RFC3339), ExpiryFloor)
	case ConnectNoDecision:
		msg = fmt.Sprintf("no auth mount of namespace %s could check the JWT", displayNamespace(e.SignIn.Credential.Namespace))
	case ConnectNoAutoAuthPath, ConnectAuthMountGone, ConnectHumanMount, ConnectOtherCredential:
		msg = fmt.Sprintf("namespace %s does not admit the JWT", displayNamespace(e.SignIn.Credential.Namespace))
	default:
		msg = "checking Warden at " + where + " failed"
	}
	msg = e.Step + ": " + msg
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

func (e *ConnectError) Unwrap() error { return e.Err }

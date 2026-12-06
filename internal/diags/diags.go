// Package diags turns Warden's errors and warnings into Terraform
// diagnostics. It owns every message the provider shows about Warden: no
// resource formats an API error itself.
package diags

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/stephnangue/warden/api"
	"github.com/stephnangue/warden/api/session"
)

// AddError maps err from Configure or from a Warden call to one error
// diagnostic. action is what was being done, "Reading warden_caller": the
// lead of the detail, and the summary when nothing better says what failed.
// d is the provider's Data, nil only inside Configure.
func AddError(out *diag.Diagnostics, d *wardenclient.Data, action string, err error) {
	if err == nil {
		return
	}
	var c *call
	if d != nil {
		c = &call{role: d.Role(), signIn: d.SignIn(), expiresAt: d.Caller().ExpiresAt}
	}
	summary, detail := describe(c, action, err, time.Now())
	out.AddError(summary, detail)
}

// NotFound reports Warden's own 404, which Read takes for a resource that is
// gone. A 404 whose body is not Warden's (a proxy's HTML page) is not one:
// Read would drop every resource from state.
func NotFound(err error) bool {
	var respErr *api.ResponseError
	return errors.As(err, &respErr) && respErr.StatusCode == 404 && !respErr.RawError
}

// Conflict reports Warden's own 409. It doesn't say which refusal: a request
// inside a namespace being created or deleted, a create that found the object,
// a change since the plan. The caller reads what tells them apart, never the
// message.
func Conflict(err error) bool {
	var respErr *api.ResponseError
	return errors.As(err, &respErr) && respErr.StatusCode == 409 && !respErr.RawError
}

// The warnings that mean what was sent is not what was stored
// (framework/backend.go). Left alone, each is a diff that never goes away.
const (
	ignoredPrefix  = "Endpoint ignored these unrecognized parameters:"
	replacedPrefix = "Endpoint replaced the value of these parameters"
)

// AddWarnings maps the warnings of a write's response. A parameter the
// server ignored or replaced is an error; any other warning is the server's
// own advice, and stays a warning.
func AddWarnings(out *diag.Diagnostics, action string, warnings []string) {
	for _, w := range warnings {
		switch {
		case strings.HasPrefix(w, ignoredPrefix):
			list := strings.TrimSpace(strings.TrimPrefix(w, ignoredPrefix))
			out.AddError("Warden ignored part of this change",
				lead(action)+"the server ignored "+list+". It is older than this provider expects, or this "+
					"is a provider bug. Nothing else was lost: the other attributes were written.")
		case strings.HasPrefix(w, replacedPrefix):
			list := w
			if i := strings.LastIndex(w, ": "); i >= 0 {
				list = w[i+2:]
			}
			out.AddError("Warden replaced part of this change",
				lead(action)+"the server replaced "+list+" with the values in the request's path, so what "+
					"was sent is not what was stored. This is a provider bug.")
		default:
			out.AddWarning("Warning from Warden", lead(action)+w)
		}
	}
}

// AddSettingsWarnings maps the warnings of a write of settings the
// configuration passes through, such as a provider mount's config: a key the
// server ignored is the configuration's mistake, not the provider's. of names
// what was written: "a rest mount's config".
func AddSettingsWarnings(out *diag.Diagnostics, action, of string, warnings []string) {
	var others []string
	for _, w := range warnings {
		list, ok := strings.CutPrefix(w, ignoredPrefix)
		if !ok {
			others = append(others, w)
			continue
		}
		keys := strings.Fields(strings.Trim(strings.TrimSpace(list), "[]"))
		such, them := "such key", "it"
		if len(keys) > 1 {
			such, them = "such keys", "them"
		}
		out.AddError("Unknown key in config",
			fmt.Sprintf("%sWarden ignored %s: %s has no %s. The other keys were written. Correct %s, or remove %s.",
				lead(action), andList(keys), of, such, them, them))
	}
	AddWarnings(out, action, others)
}

// andList joins vs with commas and a final "and".
func andList(vs []string) string {
	if len(vs) < 2 {
		return strings.Join(vs, "")
	}
	return strings.Join(vs[:len(vs)-1], ", ") + " and " + vs[len(vs)-1]
}

// call is what a message about a Warden call needs from the provider's Data.
type call struct {
	role   string
	signIn wardenclient.SignInInfo
	// expiresAt is the credential's expiry, as the server said when it did.
	expiresAt time.Time
}

// describe returns err's summary and detail. now is when it happened.
// Configure's typed errors come first, then the api's.
func describe(c *call, action string, err error, now time.Time) (string, string) {
	var (
		sessErr   *wardenclient.SessionError
		noRole    *wardenclient.NoRoleError
		connErr   *wardenclient.ConnectError
		addrErr   *wardenclient.AddressError
		nsErr     *wardenclient.NamespaceError
		relErr    *wardenclient.RelativeNamespaceError
		authNSErr *wardenclient.AuthNamespaceError
		jwtErr    *wardenclient.JWTError
		envErr    *wardenclient.EnvironmentError
		tlsErr    *wardenclient.SignInTLSError
		proofErr  *api.ProofError
		redirErr  *api.RedirectError
		respErr   *api.ResponseError
		signInCmd string
	)
	if c != nil {
		signInCmd = sessionCommand(c.signIn)
	}

	switch {
	case errors.As(err, &sessErr):
		return describeSession(sessErr, now)
	// Before the api's *ProofError and Connect's error, which wrap it when an
	// attempt was not sent.
	case errors.As(err, &jwtErr):
		return describeJWT(jwtErr, action, now)
	// Before the *NamespaceError it may wrap.
	case errors.As(err, &authNSErr):
		return describeAuthNamespace(authNSErr)
	case errors.As(err, &noRole):
		return describeNoRole(noRole)
	case errors.As(err, &connErr):
		return describeConnect(connErr, action, now)
	case errors.Is(err, wardenclient.ErrNoAddress):
		return "No Warden address", "Set address in the provider block, or WARDEN_ADDR."
	case errors.As(err, &addrErr):
		return "Invalid Warden address", fmt.Sprintf("The address %s can't be used: %s.", addrErr.Address, addrErr.Reason)
	case errors.As(err, &nsErr):
		return "Invalid namespace", fmt.Sprintf("The namespace %q can't be used: %s. A namespace is a path such as team-a/dev.",
			nsErr.Namespace, nsErr.Reason)
	case errors.As(err, &relErr):
		return "Invalid namespace", fmt.Sprintf("%sthe namespace %q can't be used: %s. A resource's namespace is relative "+
			"to the provider's, %s: write \"dev\", not %q.", lead(action), relErr.Namespace, relErr.Reason,
			displayNamespace(relErr.Provider), absoluteExample(relErr.Provider))
	case errors.As(err, &envErr):
		return "A Warden variable can't be read", sentence(envErr.Err.Error())
	case errors.As(err, &tlsErr):
		return "TLS can't be set up", fmt.Sprintf("The %s sign-in could not set up TLS: %v.", tlsErr.Method, tlsErr.Err)

	case errors.As(err, &proofErr):
		return "Request not sent", lead(action) + "the request could not be signed, so it was not sent: " + proofErr.Err.Error() + "."
	case session.TicketRefused(err):
		if c != nil && !c.expiresAt.IsZero() && !now.Before(c.expiresAt) {
			return "Session no longer accepted", fmt.Sprintf("%sthe session expired at %s, during this run. Sign in, "+
				"then apply again:\n\n    %s", lead(action), clock(c.expiresAt, now), signInCmd)
		}
		return "Session no longer accepted", withLead(action, ticketRefused(signInCmd))
	}
	if skew, ok := session.ProofClockSkew(err); ok {
		return "This machine's clock is off", withLead(action, clockSkew(skew))
	}
	if session.ProofChallenge(err) != "" {
		return "The session's key was not accepted", withLead(action, keyRefused(signInCmd))
	}
	if errors.As(err, &redirErr) {
		return "Warden redirected the request", lead(action) + redirected(redirErr, c != nil && isJWT(c.signIn))
	}
	if errors.As(err, &respErr) {
		method, path := respErr.HTTPMethod, requestPath(respErr.URL)
		msgs := serverMessages(respErr)
		if c != nil && isJWT(c.signIn) {
			if summary, detail, ok := describeResponseJWT(c, action, respErr); ok {
				return summary, detail
			}
		}
		switch respErr.StatusCode {
		case 401:
			detail := lead(action) + "Warden did not accept the session: " + msgs + "."
			if signInCmd != "" {
				detail += " Sign in again:\n\n    " + signInCmd
			}
			return "Not signed in", detail
		case 403:
			refused := "the request was refused"
			if c != nil && c.role != "" {
				refused = fmt.Sprintf("role %q may not %s %s", c.role, method, path)
				if !respErr.RawError && roleRefused(c.role, msgs) {
					return "Role not granted", fmt.Sprintf("%s%s.\n\n%s", lead(action), refused, msgs)
				}
			}
			return "Refused", fmt.Sprintf("%s%s. Check the role's policy.\n\n%s", lead(action), refused, msgs)
		case 404:
			return "Not found", fmt.Sprintf("%s%s\n\n%s %s → 404", lead(action), msgs, method, path)
		}
		return failed(action), fmt.Sprintf("%s\n\n%s %s → %d", msgs, method, path, respErr.StatusCode)
	}
	if unreachable(err) {
		addr := "Warden"
		if c != nil {
			addr = c.signIn.Address
		}
		return "Cannot reach Warden", fmt.Sprintf("%s%s did not answer: %v.", lead(action), addr, err)
	}
	return failed(action), sentence(err.Error())
}

func describeSession(e *wardenclient.SessionError, now time.Time) (string, string) {
	s := e.Session
	where := s.Addr + ", namespace " + displayNamespace(s.SessionNamespace)
	cmd := wardenclient.SignInInfo{
		Method:     "session",
		Address:    s.Addr,
		Credential: wardenclient.Credential{Namespace: s.SessionNamespace, Mount: s.Mount},
	}
	signIn := sessionCommand(cmd)

	switch e.Kind {
	case wardenclient.SessionMissing:
		return "No warden login session", fmt.Sprintf("No session for %s, namespace %s or a parent namespace, in %s. "+
			"Sign in, then run Terraform again (add -path=… if your auth mount is not %s):\n\n    %s\n\n"+
			"A pipeline signs in with a JWT instead: set jwt in the provider block.",
			s.Addr, displayNamespace(s.Namespace), s.Dir, defaultMount, SignInCommand(s.Addr, s.Namespace, ""))
	case wardenclient.SessionExpired:
		return "The warden login session has expired", fmt.Sprintf("The session for %s expired at %s (%s ago). "+
			"Sign in again:\n\n    %s", where, clock(s.ExpiresAt, now), humanDuration(now.Sub(s.ExpiresAt)), signIn)
	case wardenclient.SessionUnderFloor:
		return underFloor("The session for "+where, e.Left, s.ExpiresAt, now, signIn)
	case wardenclient.SessionKeyUnavailable:
		return "The session's key can't be loaded", fmt.Sprintf("%s\n\nOn a machine with no usable keystore (an SSH "+
			"session, a container), keep the key in the session file:\n\n    %s", sentence(errText(e)),
			SignInCommand(s.Addr, s.SessionNamespace, s.Mount, "WARDEN_SESSION_KEYSTORE=file"))
	case wardenclient.SessionNewerFormat:
		return "The session was written by a newer warden", sentence(errText(e)) + " Upgrade the Warden provider."
	case wardenclient.SessionUnusable:
		return "The session can't be used", fmt.Sprintf("The session for %s can't be used: %s. Sign in again:\n\n    %s",
			where, errText(e), signIn)
	}
	return "The session store can't be read", sentence(errText(e))
}

func describeNoRole(e *wardenclient.NoRoleError) (string, string) {
	if e.Method == "jwt" {
		return "No Warden role", "No role is set: not in the provider block, nor in WARDEN_ROLE. A JWT carries no role " +
			"of its own. Set the one a group grants this pipeline:\n\n    provider \"warden\" { role = \"infra-pipeline\" }"
	}
	nowhere := "not in the provider block, nor in WARDEN_ROLE"
	if e.Method == "session" {
		nowhere = "not in the provider block, not in WARDEN_ROLE, and the session has none"
	}
	detail := "No role is set: " + nowhere + ". Set one:\n\n    provider \"warden\" { role = \"warden-admin\" }"
	if e.Method == "session" && e.SignIn.Address != "" {
		detail += "\n\nor choose the session's:\n\n    " + RoleUseCommand(e.SignIn.Address, e.SignIn.Credential.Namespace)
	}
	return "No Warden role", detail
}

func describeConnect(e *wardenclient.ConnectError, action string, now time.Time) (string, string) {
	addr := e.SignIn.Address
	signIn := sessionCommand(e.SignIn)
	roleUse := RoleUseCommand(addr, e.SignIn.Credential.Namespace)
	credential := "session"
	if isJWT(e.SignIn) {
		credential = "JWT"
		if summary, detail, ok := describeConnectJWT(e, now); ok {
			return summary, detail
		}
	}

	switch e.Kind {
	case wardenclient.ConnectUnreachable:
		return "Cannot reach Warden", fmt.Sprintf("%s did not answer: %v. Check the address, and that Warden runs there.",
			addr, e.Err)
	case wardenclient.ConnectNotInitialized:
		return "Warden is not initialized", addr + " is not initialized. An operator initializes it: warden operator init."
	case wardenclient.ConnectSealed:
		return "Warden is sealed", addr + " is sealed. An operator unseals it."
	case wardenclient.ConnectNotReady:
		return "Warden is not ready", addr + " answered sys/health with 503, and is not sealed: it is starting, or " +
			"can't serve requests yet. Try again in a moment."
	case wardenclient.ConnectTooOld:
		if e.Version == "" {
			return "This Warden is too old for the provider", fmt.Sprintf("%s reports no version: it is older than "+
				"Warden %s, which this provider needs.", addr, wardenclient.MinServer)
		}
		return "This Warden is too old for the provider", fmt.Sprintf("%s runs Warden %s. This provider needs %s or later.",
			addr, e.Version, wardenclient.MinServer)
	case wardenclient.ConnectTicketRefused:
		return "Session no longer accepted", withLead("", ticketRefused(signIn))
	case wardenclient.ConnectClockSkew:
		return "This machine's clock is off", withLead("", clockSkew(e.Skew))
	case wardenclient.ConnectKeyRefused:
		return "The session's key was not accepted", withLead("", keyRefused(signIn))
	case wardenclient.ConnectNotAccepted:
		return "Not signed in", fmt.Sprintf("%s did not accept the session: %s. Sign in again:\n\n    %s",
			addr, serverMessagesOf(e.Err), signIn)
	case wardenclient.ConnectNamespaceNotFound:
		return "Namespace not found", fmt.Sprintf("Namespace %s does not exist at %s. If this configuration creates it, "+
			"set namespace on the resources in it rather than on a provider: a provider is configured before any "+
			"resource exists.", displayNamespace(e.SignIn.Namespace), addr)
	case wardenclient.ConnectNoIntrospection:
		return "This Warden is too old for the provider", fmt.Sprintf("%s has no %s: it is a build from before Warden "+
			"%s, which this provider needs.", addr, wardenclient.StepSelf, wardenclient.MinServer)
	case wardenclient.ConnectUnavailable:
		return "Warden can't answer now", fmt.Sprintf("%s answered %s with 503, and again when asked again: %s.",
			addr, e.Step, serverMessagesOf(e.Err))
	case wardenclient.ConnectRoleNotGranted:
		return "Role not granted", fmt.Sprintf("Role %q isn't granted to %s in namespace %s. See the roles you can "+
			"use:\n\n    %s", e.Role, principal(e.SignIn, e.Principal), displayNamespace(e.CredentialNamespace), roleUse)
	case wardenclient.ConnectRoleUndecided:
		return "Warden could not decide on the role", fmt.Sprintf("Role %q isn't granted to %s in namespace %s, but "+
			"an auth mount could not decide on this %s and may grant it. Try again; if it lasts, an operator "+
			"checks that namespace's auth mounts.", e.Role, principal(e.SignIn, e.Principal),
			displayNamespace(e.CredentialNamespace), credential)
	case wardenclient.ConnectRoleNotListed:
		can := "no role is granted to it here"
		if len(e.Roles) > 0 {
			can = "you can use: " + strings.Join(e.Roles, ", ")
		}
		return "Role not granted", fmt.Sprintf("Role %q isn't granted to this session (%s). See the roles you can "+
			"use:\n\n    %s", e.Role, can, roleUse)
	case wardenclient.ConnectUnderFloor:
		where := addr + ", namespace " + displayNamespace(e.SignIn.Credential.Namespace)
		return underFloor("The server says the session for "+where, e.Left, e.ExpiresAt, now, signIn)
	}
	if e.Err == nil {
		return failed(action), sentence(e.Error())
	}
	c := &call{signIn: e.SignIn, expiresAt: e.SignIn.Credential.ExpiresAt}
	return describe(c, action, e.Err, now)
}

func underFloor(subject string, left time.Duration, at, now time.Time, signIn string) (string, string) {
	return "The warden login session is about to expire", fmt.Sprintf("%s expires in %s, at %s. The provider needs %d "+
		"minutes, so a run doesn't lose its ticket half-way. Sign in again:\n\n    %s\n\nIf this repeats right after "+
		"signing in, the auth mount's session_ttl is %d minutes or less; an operator raises it.",
		subject, humanDuration(left), clock(at, now), int(wardenclient.ExpiryFloor.Minutes()), signIn,
		int(wardenclient.ExpiryFloor.Minutes()))
}

func ticketRefused(signIn string) string {
	return "the server no longer accepts this session: its mount's requirements changed, or the mount is gone. " +
		"Sign in again:\n\n    " + signIn
}

func clockSkew(skew time.Duration) string {
	return fmt.Sprintf("this machine's clock is %s off the server's; correct it. Signing in again would not help: "+
		"the next session's proofs would be refused alike.", humanDuration(skew.Abs()))
}

func keyRefused(signIn string) string {
	return "the server did not accept the proof of the session's key. Sign in again, with a new key:\n\n    " +
		signIn + " -force"
}

func redirected(e *api.RedirectError, jwt bool) string {
	credential := "your ticket"
	if jwt {
		credential = "the JWT"
	}
	from := e.URL
	if u, err := url.Parse(e.URL); err == nil {
		from = u.Scheme + "://" + u.Host
	}
	to := "no address"
	if e.Location != "" {
		to = e.Location
		if u, err := url.Parse(e.Location); err == nil && u.Host != "" {
			to = u.Scheme + "://" + u.Host
		}
	}
	return fmt.Sprintf("%s answered %d, pointing to %s. It is a standby that could not forward the request, or a "+
		"proxy in front of Warden. The provider never follows a redirect: it would carry %s to another "+
		"address. Set address to the active node, or to the load balancer in front of the cluster.",
		from, e.StatusCode, to, credential)
}

// sessionCommand is the command that signs in again with info's session;
// "" for another sign-in.
func sessionCommand(info wardenclient.SignInInfo) string {
	if info.Method != "session" || info.Address == "" {
		return ""
	}
	return SignInCommand(info.Address, info.Credential.Namespace, info.Credential.Mount)
}

// serverMessages joins the server's messages, as the CLI does. A body that
// is not Warden's is cut short.
func serverMessages(e *api.ResponseError) string {
	if len(e.Errors) == 0 {
		return "no message"
	}
	msg := strings.TrimSuffix(strings.TrimSpace(strings.Join(e.Errors, "; ")), ".")
	if e.RawError {
		const most = 200
		if r := []rune(msg); len(r) > most {
			msg = string(r[:most]) + "…"
		}
		return "an answer that is not Warden's: " + msg
	}
	return msg
}

func serverMessagesOf(err error) string {
	var respErr *api.ResponseError
	if errors.As(err, &respErr) {
		return serverMessages(respErr)
	}
	if err == nil {
		return "no message"
	}
	return err.Error()
}

// requestPath is a request's path as the CLI names it: sys/roles/x.
func requestPath(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	return strings.TrimPrefix(u.Path, "/v1/")
}

func unreachable(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return true
	}
	var urlErr *url.Error
	var netErr net.Error
	return errors.As(err, &urlErr) || errors.As(err, &netErr)
}

func errText(e *wardenclient.SessionError) string {
	if e.Err != nil {
		return e.Err.Error()
	}
	return e.Error()
}

// withLead puts action before text, or makes text a sentence's start when
// there is no action.
func withLead(action, text string) string {
	if action == "" {
		return capitalize(text)
	}
	return action + ": " + text
}

func lead(action string) string {
	if action == "" {
		return ""
	}
	return action + ": "
}

func failed(action string) string {
	if action == "" {
		return "Warden request failed"
	}
	return action + " failed"
}

// principal names whose role is refused: p, or the credential when Warden
// did not say.
func principal(info wardenclient.SignInInfo, p string) string {
	switch {
	case p != "":
		return p
	case isJWT(info):
		return "this JWT"
	}
	return "this session"
}

// displayNamespace names a namespace in a message: "root" for "".
func displayNamespace(ns string) string {
	if ns == "" {
		return "root"
	}
	return ns
}

// absoluteExample is what a resource's namespace "dev" is not written as.
func absoluteExample(provider string) string {
	if provider == "" {
		return "/dev"
	}
	return "/" + provider + "/dev"
}

// clock is t's time of day where now is: 10:42.
func clock(t, now time.Time) string {
	return t.In(now.Location()).Format("15:04")
}

// humanDuration writes d as a person reads it: 3m20s, 17m, 1h5m, 45s.
func humanDuration(d time.Duration) string {
	d = d.Round(time.Second)
	if d >= 10*time.Minute {
		d = d.Round(time.Minute)
	}
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

// sentence makes an error's text a sentence: a capital first letter and a
// final period.
func sentence(s string) string {
	s = capitalize(strings.TrimSpace(s))
	if s != "" && !strings.HasSuffix(s, ".") {
		s += "."
	}
	return s
}

func capitalize(s string) string {
	if s != "" && s[0] >= 'a' && s[0] <= 'z' {
		s = string(s[0]-'a'+'A') + s[1:]
	}
	return s
}

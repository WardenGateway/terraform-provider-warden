package diags

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/stephnangue/warden/api"
)

const addr = "https://warden.example.com"

// now is when every golden error happens, in UTC so the times read the same
// on every machine.
var now = time.Date(2026, 12, 3, 10, 59, 0, 0, time.UTC)

func sessionInfo() wardenclient.SessionInfo {
	return wardenclient.SessionInfo{
		Dir:              "/home/ada/.warden/sessions",
		Addr:             addr,
		Namespace:        "team-a/dev",
		SessionNamespace: "team-a",
		Mount:            "auth/oidc/",
		ExpiresAt:        time.Date(2026, 12, 3, 10, 42, 0, 0, time.UTC),
	}
}

func signIn() wardenclient.SignInInfo {
	return wardenclient.SignInInfo{
		Method:    "session",
		Address:   addr,
		Namespace: "team-a/dev",
		Credential: wardenclient.Credential{
			Type:      "ticket",
			Namespace: "team-a",
			ExpiresAt: time.Date(2026, 12, 3, 11, 30, 0, 0, time.UTC),
			KeyBound:  true,
			Mount:     "auth/oidc/",
		},
	}
}

func connectErr(kind wardenclient.ConnectErrorKind, edit func(*wardenclient.ConnectError)) *wardenclient.ConnectError {
	e := &wardenclient.ConnectError{Kind: kind, Step: wardenclient.StepSelf, SignIn: signIn()}
	if edit != nil {
		edit(e)
	}
	return e
}

func respErr(method, path string, status int, header http.Header, msgs ...string) *api.ResponseError {
	return &api.ResponseError{
		HTTPMethod: method,
		URL:        addr + "/v1/" + path,
		StatusCode: status,
		Header:     header,
		Errors:     msgs,
	}
}

// runtime is the call of a resource after Configure.
func runtime() *call {
	return &call{role: "warden-admin", signIn: signIn(), expiresAt: signIn().Credential.ExpiresAt}
}

const (
	signInCmd = "WARDEN_ADDR=https://warden.example.com warden login -namespace=team-a"
	roleUse   = "WARDEN_ADDR=https://warden.example.com warden role use -namespace=team-a"
)

func TestDescribe(t *testing.T) {
	tests := []struct {
		name    string
		c       *call
		action  string
		err     error
		summary string
		detail  string
	}{
		// Configure: the session.
		{
			name:    "no session",
			err:     &wardenclient.SessionError{Kind: wardenclient.SessionMissing, Session: wardenclient.SessionInfo{Dir: "/home/ada/.warden/sessions", Addr: addr, Namespace: "team-a/dev"}},
			summary: "No warden login session",
			detail: "No session for https://warden.example.com, namespace team-a/dev or a parent namespace, in " +
				"/home/ada/.warden/sessions. Sign in, then run Terraform again (add -path=… if your auth mount is not " +
				"auth/oidc/):\n\n    WARDEN_ADDR=https://warden.example.com warden login -namespace=team-a/dev\n\n" +
				"A pipeline signs in with a JWT instead: set jwt in the provider block.",
		},
		{
			name:    "expired",
			err:     &wardenclient.SessionError{Kind: wardenclient.SessionExpired, Session: sessionInfo()},
			summary: "The warden login session has expired",
			detail: "The session for https://warden.example.com, namespace team-a expired at 10:42 (17m ago). Sign in " +
				"again:\n\n    " + signInCmd,
		},
		{
			name: "under the floor",
			err: &wardenclient.SessionError{Kind: wardenclient.SessionUnderFloor, Left: 3*time.Minute + 20*time.Second,
				Session: func() wardenclient.SessionInfo {
					s := sessionInfo()
					s.ExpiresAt = now.Add(3*time.Minute + 20*time.Second)
					return s
				}()},
			summary: "The warden login session is about to expire",
			detail: "The session for https://warden.example.com, namespace team-a expires in 3m20s, at 11:02. The " +
				"provider needs 5 minutes, so a run doesn't lose its ticket half-way. Sign in again:\n\n    " + signInCmd +
				"\n\nIf this repeats right after signing in, the auth mount's session_ttl is 5 minutes or less; an " +
				"operator raises it.",
		},
		{
			name: "key unavailable, another mount",
			err: &wardenclient.SessionError{Kind: wardenclient.SessionKeyUnavailable,
				Session: func() wardenclient.SessionInfo {
					s := sessionInfo()
					s.Mount = "auth/oidc-prod/"
					return s
				}(),
				Err: errors.New("the session's key could not be read from the OS keystore: no D-Bus session; run warden login")},
			summary: "The session's key can't be loaded",
			detail: "The session's key could not be read from the OS keystore: no D-Bus session; run warden login.\n\n" +
				"On a machine with no usable keystore (an SSH session, a container), keep the key in the session " +
				"file:\n\n    WARDEN_ADDR=https://warden.example.com WARDEN_SESSION_KEYSTORE=file warden login " +
				"-namespace=team-a -path=oidc-prod",
		},
		{
			name: "newer format",
			err: &wardenclient.SessionError{Kind: wardenclient.SessionNewerFormat, Session: sessionInfo(),
				Err: errors.New("session file /home/ada/.warden/sessions/abc.json has format 3; this warden reads up to 2")},
			summary: "The session was written by a newer warden",
			detail:  "Session file /home/ada/.warden/sessions/abc.json has format 3; this warden reads up to 2. Upgrade the Warden provider.",
		},
		{
			name: "unusable",
			err: &wardenclient.SessionError{Kind: wardenclient.SessionUnusable, Session: sessionInfo(),
				Err: errors.New("the ticket holds a byte a header can't carry")},
			summary: "The session can't be used",
			detail: "The session for https://warden.example.com, namespace team-a can't be used: the ticket holds a " +
				"byte a header can't carry. Sign in again:\n\n    " + signInCmd,
		},
		{
			name: "store unreadable",
			err: &wardenclient.SessionError{Kind: wardenclient.SessionStoreUnreadable, Session: sessionInfo(),
				Err: errors.New("WARDEN_SESSION_DIR must be an absolute path")},
			summary: "The session store can't be read",
			detail:  "WARDEN_SESSION_DIR must be an absolute path.",
		},
		{
			name:    "no role",
			err:     &wardenclient.NoRoleError{Method: "session", SignIn: signIn()},
			summary: "No Warden role",
			detail: "No role is set: not in the provider block, not in WARDEN_ROLE, and the session has none. Set " +
				"one:\n\n    provider \"warden\" { role = \"warden-admin\" }\n\nor choose the session's:\n\n    " + roleUse,
		},

		// Configure: the server.
		{
			name: "unreachable",
			err: connectErr(wardenclient.ConnectUnreachable, func(e *wardenclient.ConnectError) {
				e.Err = &url.Error{Op: "Get", URL: addr + "/v1/sys/health", Err: errors.New("connection refused")}
			}),
			summary: "Cannot reach Warden",
			detail: "https://warden.example.com did not answer: Get \"https://warden.example.com/v1/sys/health\": " +
				"connection refused. Check the address, and that Warden runs there.",
		},
		{
			name:    "not initialized",
			err:     connectErr(wardenclient.ConnectNotInitialized, nil),
			summary: "Warden is not initialized",
			detail:  "https://warden.example.com is not initialized. An operator initializes it: warden operator init.",
		},
		{
			name:    "sealed",
			err:     connectErr(wardenclient.ConnectSealed, nil),
			summary: "Warden is sealed",
			detail:  "https://warden.example.com is sealed. An operator unseals it.",
		},
		{
			name:    "not ready",
			err:     connectErr(wardenclient.ConnectNotReady, nil),
			summary: "Warden is not ready",
			detail: "https://warden.example.com answered sys/health with 503, and is not sealed: it is starting, or " +
				"can't serve requests yet. Try again in a moment.",
		},
		{
			name:    "too old",
			err:     connectErr(wardenclient.ConnectTooOld, func(e *wardenclient.ConnectError) { e.Version = "0.22.0" }),
			summary: "This Warden is too old for the provider",
			detail:  "https://warden.example.com runs Warden 0.22.0. This provider needs 0.23.0 or later.",
		},
		{
			name:    "no version",
			err:     connectErr(wardenclient.ConnectTooOld, nil),
			summary: "This Warden is too old for the provider",
			detail:  "https://warden.example.com reports no version: it is older than Warden 0.23.0, which this provider needs.",
		},
		{
			name:    "ticket refused",
			err:     connectErr(wardenclient.ConnectTicketRefused, nil),
			summary: "Session no longer accepted",
			detail: "The server no longer accepts this session: its mount's requirements changed, or the mount is " +
				"gone. Sign in again:\n\n    " + signInCmd,
		},
		{
			name:    "clock skew",
			err:     connectErr(wardenclient.ConnectClockSkew, func(e *wardenclient.ConnectError) { e.Skew = 3*time.Minute + 12*time.Second }),
			summary: "This machine's clock is off",
			detail: "This machine's clock is 3m12s off the server's; correct it. Signing in again would not help: the " +
				"next session's proofs would be refused alike.",
		},
		{
			name:    "key refused",
			err:     connectErr(wardenclient.ConnectKeyRefused, nil),
			summary: "The session's key was not accepted",
			detail: "The server did not accept the proof of the session's key. Sign in again, with a new key:\n\n    " +
				signInCmd + " -force",
		},
		{
			name: "not accepted",
			err: connectErr(wardenclient.ConnectNotAccepted, func(e *wardenclient.ConnectError) {
				e.Err = respErr("GET", "sys/introspect/self", 401, nil, "authentication required")
			}),
			summary: "Not signed in",
			detail: "https://warden.example.com did not accept the session: authentication required. Sign in " +
				"again:\n\n    " + signInCmd,
		},
		{
			name:    "namespace not found",
			err:     connectErr(wardenclient.ConnectNamespaceNotFound, nil),
			summary: "Namespace not found",
			detail: "Namespace team-a/dev does not exist at https://warden.example.com. If this configuration creates " +
				"it, set namespace on the resources in it rather than on a provider: a provider is configured before " +
				"any resource exists.",
		},
		{
			name:    "no introspection",
			err:     connectErr(wardenclient.ConnectNoIntrospection, nil),
			summary: "This Warden is too old for the provider",
			detail: "https://warden.example.com has no sys/introspect/self: it is a build from before Warden 0.23.0, " +
				"which this provider needs.",
		},
		{
			name: "unavailable",
			err: connectErr(wardenclient.ConnectUnavailable, func(e *wardenclient.ConnectError) {
				e.Err = respErr("GET", "sys/introspect/self", 503, nil, "no auth mount could decide on the credential")
			}),
			summary: "Warden can't answer now",
			detail: "https://warden.example.com answered sys/introspect/self with 503, and again when asked again: no " +
				"auth mount could decide on the credential.",
		},
		{
			name: "role not granted",
			err: connectErr(wardenclient.ConnectRoleNotGranted, func(e *wardenclient.ConnectError) {
				e.Role, e.Principal, e.CredentialNamespace = "warden-admin", "ada@example.com", "team-a"
			}),
			summary: "Role not granted",
			detail: "Role \"warden-admin\" isn't granted to ada@example.com in namespace team-a. See the roles you can " +
				"use:\n\n    " + roleUse,
		},
		{
			name: "role undecided",
			err: connectErr(wardenclient.ConnectRoleUndecided, func(e *wardenclient.ConnectError) {
				e.Role, e.Principal, e.CredentialNamespace = "warden-admin", "ada@example.com", "team-a"
			}),
			summary: "Warden could not decide on the role",
			detail: "Role \"warden-admin\" isn't granted to ada@example.com in namespace team-a, but an auth mount " +
				"could not decide on this session and may grant it. Try again; if it lasts, an operator checks that " +
				"namespace's auth mounts.",
		},
		{
			name: "role not listed",
			err: connectErr(wardenclient.ConnectRoleNotListed, func(e *wardenclient.ConnectError) {
				e.Step, e.Role, e.Roles = wardenclient.StepRoles, "warden-admin", []string{"auditor", "warden-viewer"}
			}),
			summary: "Role not granted",
			detail: "Role \"warden-admin\" isn't granted to this session (you can use: auditor, warden-viewer). See " +
				"the roles you can use:\n\n    " + roleUse,
		},
		{
			name: "server expiry under the floor",
			err: connectErr(wardenclient.ConnectUnderFloor, func(e *wardenclient.ConnectError) {
				e.Left, e.ExpiresAt = 2*time.Minute, now.Add(2*time.Minute)
			}),
			summary: "The warden login session is about to expire",
			detail: "The server says the session for https://warden.example.com, namespace team-a expires in 2m, at " +
				"11:01. The provider needs 5 minutes, so a run doesn't lose its ticket half-way. Sign in again:\n\n    " +
				signInCmd + "\n\nIf this repeats right after signing in, the auth mount's session_ttl is 5 minutes or " +
				"less; an operator raises it.",
		},
		{
			name:   "redirect in Configure",
			action: "Configuring the Warden provider",
			err: connectErr(wardenclient.ConnectFailed, func(e *wardenclient.ConnectError) {
				e.Err = &api.RedirectError{HTTPMethod: "GET", URL: "https://warden-2.example.com/v1/sys/introspect/self",
					StatusCode: 307, Location: "https://warden-1.example.com:8400/v1/sys/introspect/self"}
			}),
			summary: "Warden redirected the request",
			detail: "Configuring the Warden provider: https://warden-2.example.com answered 307, pointing to " +
				"https://warden-1.example.com:8400. It is a standby that could not forward the request, or a proxy in " +
				"front of Warden. The provider never follows a redirect: it would carry your ticket to another " +
				"address. Set address to the active node, or to the load balancer in front of the cluster.",
		},

		// Configure: building the client.
		{
			name:    "no address",
			err:     wardenclient.ErrNoAddress,
			summary: "No Warden address",
			detail:  "Set address in the provider block, or WARDEN_ADDR.",
		},
		{
			name:    "address",
			err:     &wardenclient.AddressError{Address: "unix:///run/warden.sock", Reason: "only http and https addresses are supported"},
			summary: "Invalid Warden address",
			detail:  "The address unix:///run/warden.sock can't be used: only http and https addresses are supported.",
		},
		{
			name:    "namespace",
			err:     &wardenclient.NamespaceError{Namespace: "team-a//dev", Reason: "it has an empty segment"},
			summary: "Invalid namespace",
			detail:  "The namespace \"team-a//dev\" can't be used: it has an empty segment. A namespace is a path such as team-a/dev.",
		},
		{
			name:    "environment",
			err:     &wardenclient.EnvironmentError{Err: errors.New("could not parse WARDEN_SKIP_VERIFY")},
			summary: "A Warden variable can't be read",
			detail:  "Could not parse WARDEN_SKIP_VERIFY.",
		},

		// A resource's calls.
		{
			name:    "relative namespace",
			c:       runtime(),
			action:  "Creating warden_role.deployer",
			err:     &wardenclient.RelativeNamespaceError{Namespace: "/team-a/dev", Provider: "team-a", Reason: "it starts or ends with a slash"},
			summary: "Invalid namespace",
			detail: "Creating warden_role.deployer: the namespace \"/team-a/dev\" can't be used: it starts or ends " +
				"with a slash. A resource's namespace is relative to the provider's, team-a: write \"dev\", not \"/team-a/dev\".",
		},
		{
			name:    "proof",
			c:       runtime(),
			action:  "Reading warden_role.deployer",
			err:     &api.ProofError{Err: errors.New("the body can't be read")},
			summary: "Request not sent",
			detail:  "Reading warden_role.deployer: the request could not be signed, so it was not sent: the body can't be read.",
		},
		{
			name:    "ticket refused",
			c:       runtime(),
			action:  "Updating warden_role.deployer",
			err:     respErr("PUT", "sys/roles/deployer", 403, nil, api.TicketRefusedMessage),
			summary: "Session no longer accepted",
			detail: "Updating warden_role.deployer: the server no longer accepts this session: its mount's " +
				"requirements changed, or the mount is gone. Sign in again:\n\n    " + signInCmd,
		},
		{
			name: "ticket expired during the run",
			c: func() *call {
				c := runtime()
				c.expiresAt = now.Add(-time.Minute)
				return c
			}(),
			action:  "Updating warden_role.deployer",
			err:     respErr("PUT", "sys/roles/deployer", 403, nil, api.TicketRefusedMessage),
			summary: "Session no longer accepted",
			detail: "Updating warden_role.deployer: the session expired at 10:58, during this run. Sign in, then " +
				"apply again:\n\n    " + signInCmd,
		},
		{
			name:    "key refused",
			c:       runtime(),
			action:  "Reading warden_role.deployer",
			err:     respErr("GET", "sys/roles/deployer", 401, http.Header{"Www-Authenticate": {`DPoP error="invalid_token"`}}, "invalid token"),
			summary: "The session's key was not accepted",
			detail: "Reading warden_role.deployer: the server did not accept the proof of the session's key. Sign in " +
				"again, with a new key:\n\n    " + signInCmd + " -force",
		},
		{
			name:    "401",
			c:       runtime(),
			action:  "Reading warden_role.deployer",
			err:     respErr("GET", "sys/roles/deployer", 401, nil, "authentication required"),
			summary: "Not signed in",
			detail: "Reading warden_role.deployer: Warden did not accept the session: authentication required. Sign " +
				"in again:\n\n    " + signInCmd,
		},
		{
			name:    "403",
			c:       runtime(),
			action:  "Deleting warden_role.deployer",
			err:     respErr("DELETE", "sys/roles/deployer", 403, nil, "permission denied"),
			summary: "Refused",
			detail:  "Deleting warden_role.deployer: role \"warden-admin\" may not DELETE sys/roles/deployer. Check the role's policy.\n\npermission denied",
		},
		{
			name:    "404",
			c:       runtime(),
			action:  "Reading warden_role.deployer",
			err:     respErr("GET", "sys/roles/deployer", 404, nil, "role not found"),
			summary: "Not found",
			detail:  "Reading warden_role.deployer: role not found\n\nGET sys/roles/deployer → 404",
		},
		{
			name:    "409",
			c:       runtime(),
			action:  "Creating warden_role.deployer",
			err:     respErr("POST", "sys/roles/deployer", 409, nil, "role already exists", "choose another name"),
			summary: "Creating warden_role.deployer failed",
			detail:  "role already exists; choose another name\n\nPOST sys/roles/deployer → 409",
		},
		{
			name:   "a proxy's 502",
			c:      runtime(),
			action: "Creating warden_role.deployer",
			err: &api.ResponseError{HTTPMethod: "POST", URL: addr + "/v1/sys/roles/deployer", StatusCode: 502,
				RawError: true, Errors: []string{"<html><body>Bad Gateway</body></html>"}},
			summary: "Creating warden_role.deployer failed",
			detail:  "an answer that is not Warden's: <html><body>Bad Gateway</body></html>\n\nPOST sys/roles/deployer → 502",
		},
		{
			name:    "network",
			c:       runtime(),
			action:  "Reading warden_role.deployer",
			err:     &url.Error{Op: "Get", URL: addr + "/v1/sys/roles/deployer", Err: errors.New("i/o timeout")},
			summary: "Cannot reach Warden",
			detail:  "Reading warden_role.deployer: https://warden.example.com did not answer: Get \"https://warden.example.com/v1/sys/roles/deployer\": i/o timeout.",
		},
		{
			name:    "anything else",
			c:       runtime(),
			action:  "Reading warden_role.deployer",
			err:     fmt.Errorf("decoding the role: %w", errors.New("unexpected end of JSON input")),
			summary: "Reading warden_role.deployer failed",
			detail:  "Decoding the role: unexpected end of JSON input.",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			summary, detail := describe(tt.c, tt.action, tt.err, now)
			if summary != tt.summary {
				t.Errorf("summary:\n got: %s\nwant: %s", summary, tt.summary)
			}
			if detail != tt.detail {
				t.Errorf("detail:\n got: %s\nwant: %s", detail, tt.detail)
			}
		})
	}
}

// The clock row reads the real clock (the server's Date against now), so
// only its shape is checked.
func TestDescribe_ClockSkewAtRuntime(t *testing.T) {
	err := respErr("GET", "sys/roles/deployer", 401, http.Header{
		"Www-Authenticate": {`DPoP error="invalid_dpop_proof"`},
		"Date":             {time.Now().Add(-3 * time.Minute).UTC().Format(http.TimeFormat)},
	}, "invalid proof")
	summary, detail := describe(runtime(), "Reading warden_role.deployer", err, now)
	if summary != "This machine's clock is off" || !strings.Contains(detail, "off the server's; correct it.") {
		t.Errorf("summary %q, detail %q", summary, detail)
	}
}

func TestSignInCommand(t *testing.T) {
	tests := []struct {
		ns, mount string
		env       []string
		want      string
	}{
		{ns: "team-a", mount: "auth/oidc/", want: "WARDEN_ADDR=https://warden.example.com warden login -namespace=team-a"},
		{ns: "", mount: "auth/oidc/", want: "WARDEN_ADDR=https://warden.example.com warden login"},
		{ns: "team-a", mount: "auth/oidc-prod/", want: "WARDEN_ADDR=https://warden.example.com warden login -namespace=team-a -path=oidc-prod"},
		{ns: "team-a", mount: "", want: "WARDEN_ADDR=https://warden.example.com warden login -namespace=team-a"},
		{
			ns: "", mount: "auth/oidc/", env: []string{"WARDEN_SESSION_KEYSTORE=file"},
			want: "WARDEN_ADDR=https://warden.example.com WARDEN_SESSION_KEYSTORE=file warden login",
		},
	}
	for _, tt := range tests {
		if got := SignInCommand(addr, tt.ns, tt.mount, tt.env...); got != tt.want {
			t.Errorf("SignInCommand(%q, %q, %v) = %q, want %q", tt.ns, tt.mount, tt.env, got, tt.want)
		}
	}
	if got := RoleUseCommand(addr, ""); got != "WARDEN_ADDR=https://warden.example.com warden role use" {
		t.Errorf("RoleUseCommand at the root = %q", got)
	}
}

func TestAddWarnings(t *testing.T) {
	var out diag.Diagnostics
	AddWarnings(&out, "Updating warden_group.g", []string{
		"Endpoint ignored these unrecognized parameters: [max_age]",
		"Endpoint replaced the value of these parameters with the values captured from the endpoint's path: [name]",
		"The policy names a path no mount serves",
	})
	if len(out) != 3 {
		t.Fatalf("diagnostics = %d, want 3", len(out))
	}
	want := []struct {
		severity diag.Severity
		summary  string
		detail   string
	}{
		{diag.SeverityError, "Warden ignored part of this change",
			"Updating warden_group.g: the server ignored [max_age]. It is older than this provider expects, or this is " +
				"a provider bug. Nothing else was lost: the other attributes were written."},
		{diag.SeverityError, "Warden replaced part of this change",
			"Updating warden_group.g: the server replaced [name] with the values in the request's path, so what was " +
				"sent is not what was stored. This is a provider bug."},
		{diag.SeverityWarning, "Warning from Warden", "Updating warden_group.g: The policy names a path no mount serves"},
	}
	for i, w := range want {
		d := out[i]
		if d.Severity() != w.severity || d.Summary() != w.summary || d.Detail() != w.detail {
			t.Errorf("diagnostic %d = %v %q %q, want %v %q %q", i, d.Severity(), d.Summary(), d.Detail(), w.severity, w.summary, w.detail)
		}
	}
}

// A key the server ignored in settings the configuration passes through is
// the configuration's: named, with no word of a provider bug. The other
// warnings are AddWarnings'.
func TestAddSettingsWarnings(t *testing.T) {
	var out diag.Diagnostics
	AddSettingsWarnings(&out, "Configuring provider mount billing/", "a rest mount's config", []string{
		"Endpoint ignored these unrecognized parameters: [tiemout]",
		"Endpoint ignored these unrecognized parameters: [base_ulr tiemout]",
		"The mount's skill was not seeded",
	})
	want := []struct {
		severity diag.Severity
		summary  string
		detail   string
	}{
		{diag.SeverityError, "Unknown key in config",
			"Configuring provider mount billing/: Warden ignored tiemout: a rest mount's config has no such key. " +
				"The other keys were written. Correct it, or remove it."},
		{diag.SeverityError, "Unknown key in config",
			"Configuring provider mount billing/: Warden ignored base_ulr and tiemout: a rest mount's config has no " +
				"such keys. The other keys were written. Correct them, or remove them."},
		{diag.SeverityWarning, "Warning from Warden", "Configuring provider mount billing/: The mount's skill was not seeded"},
	}
	if len(out) != len(want) {
		t.Fatalf("diagnostics = %d, want %d: %v", len(out), len(want), out)
	}
	for i, w := range want {
		d := out[i]
		if d.Severity() != w.severity || d.Summary() != w.summary || d.Detail() != w.detail {
			t.Errorf("diagnostic %d = %v %q %q, want %v %q %q", i, d.Severity(), d.Summary(), d.Detail(), w.severity, w.summary, w.detail)
		}
	}
}

func TestNotFound(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "Warden's 404", err: respErr("GET", "sys/roles/x", 404, nil, "role not found"), want: true},
		{name: "wrapped", err: fmt.Errorf("reading: %w", respErr("GET", "sys/roles/x", 404, nil, "role not found")), want: true},
		{name: "a proxy's 404", err: &api.ResponseError{StatusCode: 404, RawError: true, Errors: []string{"<html>Not Found</html>"}}},
		{name: "403", err: respErr("GET", "sys/roles/x", 403, nil, "permission denied")},
		{name: "network", err: &url.Error{Op: "Get", URL: addr, Err: errors.New("refused")}},
		{name: "nil"},
	}
	for _, tt := range tests {
		if got := NotFound(tt.err); got != tt.want {
			t.Errorf("%s: NotFound = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestConflict(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "Warden's 409", err: respErr("GET", "sys/auth/ci", 409, nil, `namespace "team-a/" is being created or deleted`), want: true},
		{name: "wrapped", err: fmt.Errorf("reading: %w", respErr("GET", "sys/auth/ci", 409, nil, "conflict")), want: true},
		{name: "a proxy's 409", err: &api.ResponseError{StatusCode: 409, RawError: true, Errors: []string{"<html>Conflict</html>"}}},
		{name: "404", err: respErr("GET", "sys/auth/ci", 404, nil, "no handler for path")},
		{name: "nil"},
	}
	for _, tt := range tests {
		if got := Conflict(tt.err); got != tt.want {
			t.Errorf("%s: Conflict = %v, want %v", tt.name, got, tt.want)
		}
	}
}

// noSignIn presents no credential: the test server checks none.
type noSignIn struct{}

func (noSignIn) Method() string        { return "test" }
func (noSignIn) TLS(*api.Config) error { return nil }
func (noSignIn) Attach(context.Context, *api.Client, string, string) (*wardenclient.Credential, error) {
	return &wardenclient.Credential{}, nil
}

// The api reads Warden's refusal of a request inside a namespace being
// deleted, the body a dev server answered, as Warden's own 409.
func TestConflictFromTheServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(w, `{"errors":["namespace \"team-a/\" is being created or deleted"]}`)
	}))
	defer srv.Close()
	base, err := wardenclient.New(wardenclient.Settings{Address: srv.URL}, noSignIn{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = base.Client.Sys().AuthInfoWithContext(context.Background(), "ci")
	if !Conflict(err) {
		t.Fatalf("Conflict(%v) = false, want true", err)
	}
}

func TestAddError(t *testing.T) {
	var out diag.Diagnostics
	AddError(&out, nil, "Configuring the Warden provider", nil)
	if len(out) != 0 {
		t.Fatalf("a nil error added %d diagnostics", len(out))
	}
	AddError(&out, nil, "Configuring the Warden provider", wardenclient.ErrNoAddress)
	if len(out) != 1 || out[0].Severity() != diag.SeverityError || out[0].Summary() != "No Warden address" {
		t.Errorf("diagnostics = %v", out)
	}
}

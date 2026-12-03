package wardenclient_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
	"github.com/stephnangue/warden/api"
)

// connectError checks that err is a *ConnectError of kind, and returns it.
func connectError(t *testing.T, err error, kind wardenclient.ConnectErrorKind) *wardenclient.ConnectError {
	t.Helper()
	var cErr *wardenclient.ConnectError
	if !errors.As(err, &cErr) {
		t.Fatalf("err = %v, want a *ConnectError", err)
	}
	if cErr.Kind != kind {
		t.Fatalf("Kind = %d, want %d (err: %v)", cErr.Kind, kind, err)
	}
	return cErr
}

func wantConnectError(t *testing.T, err error, kind wardenclient.ConnectErrorKind) {
	t.Helper()
	_ = connectError(t, err, kind)
}

func TestConnect_Granted(t *testing.T) {
	f, signIn, expires := signedIn(t, "team-a", "warden-admin")
	f.answer(selfPath, http.StatusOK, self("team-a/", granted("warden-admin"), expires))

	d, warnings, err := connect(t, f.URL(), "team-a/dev", signIn, "")
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if len(warnings) != 0 {
		t.Errorf("warnings = %+v", warnings)
	}
	if d.Role() != "warden-admin" {
		t.Errorf("Role = %q, want the session's", d.Role())
	}

	c := d.Caller()
	if !c.Introspected || c.Principal != "ada@example.com" || c.Kind != "human" || c.Credential != "ticket" || !c.KeyBound {
		t.Errorf("Caller = %+v", c)
	}
	if c.Namespace != "team-a" {
		t.Errorf("Caller.Namespace = %q, want team-a, normalized", c.Namespace)
	}
	if !c.ExpiresAt.Equal(expires) {
		t.Errorf("Caller.ExpiresAt = %v, want %v", c.ExpiresAt, expires)
	}
	if c.Entity == nil || c.Entity.Name != "ada" || !c.Entity.Governed {
		t.Errorf("Caller.Entity = %+v", c.Entity)
	}

	info := d.SignIn()
	if info.Method != "session" || info.Namespace != "team-a/dev" || info.Credential.Namespace != "team-a" || info.Credential.Mount != "auth/oidc/" {
		t.Errorf("SignIn = %+v", info)
	}

	seen := f.seen()
	if got := f.paths(); !slices.Equal(got, []string{healthPath, selfPath}) {
		t.Fatalf("requests = %v, want health then self", got)
	}
	if seen[1].role != "warden-admin" || seen[1].namespace != "team-a/dev" {
		t.Errorf("self was asked with role %q in namespace %q", seen[1].role, seen[1].namespace)
	}
}

func TestConnect_RoleAttributeWins(t *testing.T) {
	f, signIn, expires := signedIn(t, "team-a", "warden-admin")
	f.answer(selfPath, http.StatusOK, self("team-a/", granted("auditor"), expires))

	d, _, err := connect(t, f.URL(), "team-a", signIn, "auditor")
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if d.Role() != "auditor" {
		t.Errorf("Role = %q, want the attribute's", d.Role())
	}
}

// With no role anywhere, Connect stops before any request.
func TestConnect_NoRole(t *testing.T) {
	f, signIn, _ := signedIn(t, "team-a", "")

	_, _, err := connect(t, f.URL(), "team-a", signIn, "")
	var noRole *wardenclient.NoRoleError
	if !errors.As(err, &noRole) {
		t.Fatalf("err = %v, want a *NoRoleError", err)
	}
	if noRole.SignIn.Address != f.URL() || noRole.SignIn.Credential.Namespace != "team-a" {
		t.Errorf("SignIn = %+v, want the address and the session's namespace", noRole.SignIn)
	}
	if got := f.paths(); len(got) != 0 {
		t.Errorf("requests = %v, want none", got)
	}
}

func TestConnect_RoleRefused(t *testing.T) {
	tests := []struct {
		name string
		role map[string]any
		want wardenclient.ConnectErrorKind
	}{
		{name: "not granted", role: map[string]any{"name": "warden-admin", "granted": false}, want: wardenclient.ConnectRoleNotGranted},
		{name: "undecided", role: map[string]any{"name": "warden-admin", "granted": false, "undecided": true}, want: wardenclient.ConnectRoleUndecided},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, signIn, expires := signedIn(t, "team-a", "warden-admin")
			f.answer(selfPath, http.StatusOK, self("team-a/", tt.role, expires))

			_, _, err := connect(t, f.URL(), "team-a/dev", signIn, "")
			e := connectError(t, err, tt.want)
			if e.Role != "warden-admin" || e.Principal != "ada@example.com" || e.CredentialNamespace != "team-a" {
				t.Errorf("Role, Principal, CredentialNamespace = %q, %q, %q", e.Role, e.Principal, e.CredentialNamespace)
			}
		})
	}
}

// A namespace whose policy lacks the read on sys/introspect/self: the role is
// checked in the role list, read without a role.
func TestConnect_Fallback(t *testing.T) {
	forbidden := errorsBody("permission denied")

	t.Run("role listed", func(t *testing.T) {
		f, signIn, expires := signedIn(t, "team-a", "warden-admin")
		f.answer(selfPath, http.StatusForbidden, forbidden)
		f.answer(rolesPath, http.StatusOK, rolesList("auditor", "warden-admin"))

		d, _, err := connect(t, f.URL(), "team-a", signIn, "")
		if err != nil {
			t.Fatalf("Connect: %v", err)
		}
		c := d.Caller()
		if c.Introspected || c.Principal != "" || c.Kind != "" || c.Entity != nil {
			t.Errorf("Caller = %+v, want only what the session knows", c)
		}
		if c.Credential != "ticket" || c.Namespace != "team-a" || !c.ExpiresAt.Equal(expires) || !c.KeyBound {
			t.Errorf("Caller = %+v, want the session's credential, namespace, expiry and key", c)
		}
		if d.Role() != "warden-admin" {
			t.Errorf("Role = %q", d.Role())
		}

		seen := f.seen()
		if got := f.paths(); !slices.Equal(got, []string{healthPath, selfPath, rolesPath}) {
			t.Fatalf("requests = %v", got)
		}
		if seen[2].role != "" {
			t.Errorf("the role list was asked with role %q, want none", seen[2].role)
		}
	})

	t.Run("role not listed", func(t *testing.T) {
		f, signIn, _ := signedIn(t, "team-a", "warden-admin")
		f.answer(selfPath, http.StatusForbidden, forbidden)
		f.answer(rolesPath, http.StatusOK, rolesList("auditor", "warden-viewer"))

		_, _, err := connect(t, f.URL(), "team-a", signIn, "")
		e := connectError(t, err, wardenclient.ConnectRoleNotListed)
		if !slices.Equal(e.Roles, []string{"auditor", "warden-viewer"}) {
			t.Errorf("Roles = %v", e.Roles)
		}
	})

	t.Run("list refused keeps the role", func(t *testing.T) {
		f, signIn, _ := signedIn(t, "team-a", "warden-admin")
		f.answer(selfPath, http.StatusForbidden, forbidden)
		f.answer(rolesPath, http.StatusForbidden, forbidden)

		d, _, err := connect(t, f.URL(), "team-a", signIn, "")
		if err != nil {
			t.Fatalf("Connect: %v", err)
		}
		if d.Role() != "warden-admin" || d.Caller().Introspected {
			t.Errorf("Role = %q, Caller = %+v", d.Role(), d.Caller())
		}
	})

	t.Run("list not accepted", func(t *testing.T) {
		f, signIn, _ := signedIn(t, "team-a", "warden-admin")
		f.answer(selfPath, http.StatusForbidden, forbidden)
		f.answer(rolesPath, http.StatusUnauthorized, errorsBody("not signed in"))

		_, _, err := connect(t, f.URL(), "team-a", signIn, "")
		e := connectError(t, err, wardenclient.ConnectNotAccepted)
		if e.Step != wardenclient.StepRoles {
			t.Errorf("Step = %q", e.Step)
		}
	})
}

func TestConnect_SelfRefused(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   any
		header http.Header
		want   wardenclient.ConnectErrorKind
	}{
		{
			// On this path a refused ticket is a 401; elsewhere a 403.
			name: "ticket refused, 401", status: http.StatusUnauthorized,
			body:   errorsBody(api.TicketRefusedMessage),
			header: http.Header{"WWW-Authenticate": {`Bearer realm="warden"`}},
			want:   wardenclient.ConnectTicketRefused,
		},
		{
			name: "ticket refused, 403", status: http.StatusForbidden,
			body: errorsBody(api.TicketRefusedMessage),
			want: wardenclient.ConnectTicketRefused,
		},
		{
			name: "clock skew", status: http.StatusUnauthorized,
			body: errorsBody("invalid proof"),
			header: http.Header{
				"WWW-Authenticate": {`DPoP error="invalid_dpop_proof"`},
				"Date":             {time.Now().Add(-3 * time.Minute).UTC().Format(http.TimeFormat)},
			},
			want: wardenclient.ConnectClockSkew,
		},
		{
			name: "key refused", status: http.StatusUnauthorized,
			body:   errorsBody("invalid proof"),
			header: http.Header{"WWW-Authenticate": {`DPoP error="invalid_dpop_proof"`}},
			want:   wardenclient.ConnectKeyRefused,
		},
		{
			name: "other 401", status: http.StatusUnauthorized,
			body: errorsBody("not signed in"),
			want: wardenclient.ConnectNotAccepted,
		},
		{
			name: "namespace not found", status: http.StatusNotFound,
			body: errorsBody("namespace not found"),
			want: wardenclient.ConnectNamespaceNotFound,
		},
		{
			name: "no introspection", status: http.StatusNotFound,
			body: errorsBody("unsupported path"),
			want: wardenclient.ConnectNoIntrospection,
		},
		{
			name: "unavailable", status: http.StatusServiceUnavailable,
			body: errorsBody("no auth mount could decide"),
			want: wardenclient.ConnectUnavailable,
		},
		{
			name: "server error", status: http.StatusInternalServerError,
			body: errorsBody("boom"),
			want: wardenclient.ConnectFailed,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, signIn, _ := signedIn(t, "team-a", "warden-admin")
			f.answer(selfPath, tt.status, tt.body, tt.header)

			_, _, err := connect(t, f.URL(), "team-a", signIn, "")
			e := connectError(t, err, tt.want)
			if e.Step != wardenclient.StepSelf {
				t.Errorf("Step = %q", e.Step)
			}
			if e.SignIn.Address != f.URL() || e.SignIn.Credential.Mount != "auth/oidc/" {
				t.Errorf("SignIn = %+v", e.SignIn)
			}
		})
	}
}

func TestConnect_ClockSkewSaysHowFar(t *testing.T) {
	f, signIn, _ := signedIn(t, "team-a", "warden-admin")
	f.answer(selfPath, http.StatusUnauthorized, errorsBody("invalid proof"), http.Header{
		"WWW-Authenticate": {`DPoP error="invalid_dpop_proof"`},
		"Date":             {time.Now().Add(-3 * time.Minute).UTC().Format(http.TimeFormat)},
	})

	_, _, err := connect(t, f.URL(), "team-a", signIn, "")
	e := connectError(t, err, wardenclient.ConnectClockSkew)
	if e.Skew < 2*time.Minute || e.Skew > 4*time.Minute {
		t.Errorf("Skew = %v, want about 3m", e.Skew)
	}
}

func TestConnect_Unavailable503IsRetried(t *testing.T) {
	f, signIn, _ := signedIn(t, "team-a", "warden-admin")
	f.answer(selfPath, http.StatusServiceUnavailable, errorsBody("try later"))

	_, _, err := connect(t, f.URL(), "team-a", signIn, "")
	wantConnectError(t, err, wardenclient.ConnectUnavailable)
	if got := f.paths(); !slices.Equal(got, []string{healthPath, selfPath, selfPath, selfPath}) {
		t.Errorf("requests = %v, want health then three attempts at self", got)
	}
}

func TestConnect_Redirect(t *testing.T) {
	f, signIn, _ := signedIn(t, "team-a", "warden-admin")
	f.answer(selfPath, http.StatusTemporaryRedirect, nil, http.Header{"Location": {"https://warden-1.example.com:8400" + selfPath}})

	_, _, err := connect(t, f.URL(), "team-a", signIn, "")
	wantConnectError(t, err, wardenclient.ConnectFailed)
	var redirErr *api.RedirectError
	if !errors.As(err, &redirErr) || redirErr.Location != "https://warden-1.example.com:8400"+selfPath {
		t.Fatalf("err = %v, want an *api.RedirectError naming the active node", err)
	}
}

func TestConnect_Health(t *testing.T) {
	tests := []struct {
		name    string
		status  int
		body    any
		want    wardenclient.ConnectErrorKind // 0: Connect succeeds
		warning string                        // a warning summary's start
	}{
		{name: "active", status: http.StatusOK, body: health("0.23.0")},
		{name: "newer", status: http.StatusOK, body: health("0.24.1")},
		{name: "release candidate of the floor", status: http.StatusOK, body: health("0.23.0-rc.1")},
		{name: "standby", status: http.StatusTooManyRequests, body: map[string]any{"initialized": true, "standby": true, "version": "0.23.0"}},
		{name: "dev build", status: http.StatusOK, body: health("dev")},
		{name: "custom build", status: http.StatusOK, body: health("v0.22.0-41-g8fb6013"), warning: "Warden's version can't be compared"},
		{name: "too old", status: http.StatusOK, body: health("0.22.0"), want: wardenclient.ConnectTooOld},
		{name: "no version", status: http.StatusOK, body: health(""), want: wardenclient.ConnectTooOld},
		{name: "sealed", status: http.StatusServiceUnavailable, body: map[string]any{"initialized": true, "sealed": true, "version": "0.23.0"}, want: wardenclient.ConnectSealed},
		{name: "not ready", status: http.StatusServiceUnavailable, body: errorsBody("Warden is starting"), want: wardenclient.ConnectNotReady},
		{name: "not initialized", status: http.StatusNotImplemented, body: map[string]any{"initialized": false, "sealed": true}, want: wardenclient.ConnectNotInitialized},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, signIn, expires := signedIn(t, "team-a", "warden-admin")
			f.answer(healthPath, tt.status, tt.body)
			f.answer(selfPath, http.StatusOK, self("team-a/", granted("warden-admin"), expires))

			_, warnings, err := connect(t, f.URL(), "team-a", signIn, "")
			if tt.want != 0 {
				wantConnectError(t, err, tt.want)
				if got := f.paths(); !slices.Equal(got, []string{healthPath}) {
					t.Errorf("requests = %v, want health only", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("Connect: %v", err)
			}
			switch {
			case tt.warning == "" && len(warnings) != 0:
				t.Errorf("warnings = %+v, want none", warnings)
			case tt.warning != "" && (len(warnings) != 1 || !strings.HasPrefix(warnings[0].Summary, tt.warning)):
				t.Errorf("warnings = %+v, want %q", warnings, tt.warning)
			}
		})
	}
}

func TestConnect_TooOldSaysTheVersion(t *testing.T) {
	f, signIn, _ := signedIn(t, "team-a", "warden-admin")
	f.answer(healthPath, http.StatusOK, health("0.22.0"))

	_, _, err := connect(t, f.URL(), "team-a", signIn, "")
	if e := connectError(t, err, wardenclient.ConnectTooOld); e.Version != "0.22.0" {
		t.Errorf("Version = %q", e.Version)
	}
}

// The server's expiry wins when it is the earlier one.
func TestConnect_ServerExpiryUnderTheFloor(t *testing.T) {
	f, signIn, _ := signedIn(t, "team-a", "warden-admin")
	soon := time.Now().Add(2 * time.Minute).Truncate(time.Second)
	f.answer(selfPath, http.StatusOK, self("team-a/", granted("warden-admin"), soon))

	_, _, err := connect(t, f.URL(), "team-a", signIn, "")
	e := connectError(t, err, wardenclient.ConnectUnderFloor)
	if !e.ExpiresAt.Equal(soon) {
		t.Errorf("ExpiresAt = %v, want %v", e.ExpiresAt, soon)
	}
}

func TestConnect_Unreachable(t *testing.T) {
	addr := closedPort(t)
	st := fileStore(t)
	saveSession(t, st, sessionSpec{addr: addr, ns: "team-a", role: "warden-admin", left: time.Hour})

	_, _, err := connect(t, addr, "team-a", wardenclient.NewSessionSignIn(wardenclient.WithStore(st)), "")
	if e := connectError(t, err, wardenclient.ConnectUnreachable); e.Step != wardenclient.StepHealth {
		t.Errorf("Step = %q", e.Step)
	}
}

// A server that never answers holds Connect for its deadline, not for the
// client's 60 seconds a call.
func TestConnect_Deadline(t *testing.T) {
	f, signIn, _ := signedIn(t, "team-a", "warden-admin")
	release := make(chan struct{})
	f.hangUntil(release)
	// Registered after the server's Close, so it runs first: Close waits for
	// the hanging handlers.
	t.Cleanup(func() { close(release) })

	start := time.Now()
	_, _, err := connect(t, f.URL(), "team-a", signIn, "", wardenclient.WithConnectTimeout(200*time.Millisecond))
	wantConnectError(t, err, wardenclient.ConnectUnreachable)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want the deadline", err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("Connect took %v", took)
	}
}

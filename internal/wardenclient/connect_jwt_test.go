package wardenclient_test

import (
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
)

const configPath = "/v1/sys/identity/config"

// Warden's answers, as a dev server at the pinned commit gave them.
const (
	notAdmitted   = "the presented credential is not admitted in this namespace"
	noDecision    = `no auth mount could decide on the presented credential (mount "ci/": not configured)`
	noAutoAuth    = `X-Warden-Auth-Namespace names namespace "team-a", which sets no auto_auth_path`
	mountGone     = "the namespace's auto_auth_path names no auth mount now (disabled, or enabled again as another mount); set it again"
	humanMount    = "agent leg cannot admit through a human mount"
	certMount     = `auth method "cert" at "auth/builders/" requires a TLS client certificate`
	authFailed    = "authentication failed"
	notAssumable  = `role "infra-pipeline" is not assumable through auth/ci/: no group grants it to this caller`
	unclaimed     = "native identity (auth/ci/, repo:acme/infra) is unclaimed; unknown_aliases=deny"
	policyRefused = "permission denied"
)

// connectWithJWT starts a fake Warden that answers as answers say, and
// connects to it with a JWT, in namespace team-a/dev with team-a's auth.
func connectWithJWT(t *testing.T, answers map[string]answer) (*fakeWarden, *wardenclient.Data, error) {
	t.Helper()
	cleanEnv(t)
	tok := newJWT(t, pipelineSubject, time.Now().Add(time.Hour))
	f := newFakeWarden(t)
	f.acceptBearer(tok)
	for path, a := range answers {
		f.answer(path, a.status, a.body, a.header)
	}
	signIn := wardenclient.NewJWTSignIn(wardenclient.JWTConfig{TokenFile: tokenFile(t, tok), AuthNamespace: ptr("team-a")})
	data, _, err := connectKeepEnv(t, f, "team-a/dev", signIn, pipelineRole)
	return f, data, err
}

func refusal(status int, msg string) answer { return answer{status: status, body: errorsBody(msg)} }

func selfSays(role map[string]any) answer {
	return answer{status: http.StatusOK, body: jwtSelf("team-a/", role)}
}

var (
	notGranted = map[string]any{"name": pipelineRole, "granted": false}
	undecided  = map[string]any{"name": pipelineRole, "granted": false, "undecided": true}
)

// What a management path answers decides, when introspection refused the
// JWT or its role: it says why, and it may take what introspection refused.
func TestConnectJWT_Refused(t *testing.T) {
	const self, config = wardenclient.StepSelf, wardenclient.StepIdentityConfig
	tests := []struct {
		name   string
		self   answer
		config answer
		want   wardenclient.ConnectErrorKind
		step   string
	}{
		{"no auto_auth_path", refusal(401, notAdmitted), refusal(400, noAutoAuth), wardenclient.ConnectNoAutoAuthPath, config},
		{"the mount is gone", refusal(401, notAdmitted), refusal(401, mountGone), wardenclient.ConnectAuthMountGone, config},
		{"the mount admits people", refusal(401, notAdmitted), refusal(401, humanMount), wardenclient.ConnectHumanMount, config},
		{"the mount takes certificates", refusal(401, notAdmitted), refusal(401, certMount), wardenclient.ConnectOtherCredential, config},
		{"the mount refused the token", refusal(401, notAdmitted), refusal(401, authFailed), wardenclient.ConnectNotAccepted, config},
		{"admitted after all, the role not granted", refusal(401, notAdmitted), refusal(403, notAssumable), wardenclient.ConnectRoleNotGranted, config},

		{"not granted: no group", selfSays(notGranted), refusal(403, notAssumable), wardenclient.ConnectRoleNotGranted, config},
		{"not granted: an identity refused", selfSays(notGranted), refusal(403, unclaimed), wardenclient.ConnectRoleNotGranted, config},
		{"not granted: admitted by a provider's mount only", selfSays(notGranted), refusal(401, authFailed), wardenclient.ConnectNotAccepted, config},
		{"not granted: no auto_auth_path", selfSays(notGranted), refusal(400, noAutoAuth), wardenclient.ConnectNoAutoAuthPath, config},

		{"undecided, then decided", selfSays(undecided), refusal(403, notAssumable), wardenclient.ConnectRoleNotGranted, config},
		{"undecided, and a 401 that may be an outage", selfSays(undecided), refusal(401, authFailed), wardenclient.ConnectRoleUndecided, self},
		{"no mount could decide", refusal(503, noDecision), refusal(401, "JWT auth backend not configured"), wardenclient.ConnectNoDecision, self},

		// Nothing more is known: introspection's refusal stands.
		{"another 400", refusal(401, notAdmitted), refusal(400, "bad request"), wardenclient.ConnectNotAccepted, self},
		{"a server error", selfSays(notGranted), refusal(500, "boom"), wardenclient.ConnectRoleNotGranted, self},
		{"a proxy's 403", selfSays(notGranted), answer{status: 403, body: policyRefused}, wardenclient.ConnectRoleNotGranted, self},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, _, err := connectWithJWT(t, map[string]answer{selfPath: tt.self, configPath: tt.config})
			e := connectError(t, err, tt.want)
			if e.Step != tt.step {
				t.Errorf("Step = %q, want %q", e.Step, tt.step)
			}
			if tt.want == wardenclient.ConnectRoleNotGranted && (e.Role != pipelineRole || e.CredentialNamespace != "team-a") {
				t.Errorf("Role, CredentialNamespace = %q, %q", e.Role, e.CredentialNamespace)
			}
			// It asks as a resource would: the same role, namespaces and token.
			seen := f.seen()
			last := seen[len(seen)-1]
			if last.path != configPath || last.method != http.MethodGet || last.role != pipelineRole ||
				last.namespace != "team-a/dev" || last.authNamespace != "team-a" || last.bearer == "" {
				t.Errorf("last request = %+v", last)
			}
		})
	}
}

// Introspection judges a role with a provider_path at that provider's auth
// mount, where the JWT may not be admitted. The management paths use the
// auto_auth_path alone: when they take the JWT, so does the provider.
func TestConnectJWT_TakenByTheManagementPaths(t *testing.T) {
	answers := map[string]answer{
		"the role may read it":   {status: http.StatusOK, body: map[string]any{"data": map[string]any{}}},
		"the policies refuse it": refusal(http.StatusForbidden, policyRefused),
	}
	tests := []struct {
		name         string
		answers      map[string]answer
		introspected bool
	}{
		{"role not granted", map[string]answer{selfPath: selfSays(notGranted)}, true},
		{"role undecided", map[string]answer{selfPath: selfSays(undecided)}, true},
		{"not admitted", map[string]answer{selfPath: refusal(401, notAdmitted)}, false},
		{"no mount could decide", map[string]answer{selfPath: refusal(503, noDecision)}, false},
		{"role not listed", map[string]answer{
			selfPath:  refusal(403, policyRefused),
			rolesPath: {status: http.StatusOK, body: rolesList()},
		}, false},
	}
	for _, tt := range tests {
		for name, config := range answers {
			t.Run(tt.name+", "+name, func(t *testing.T) {
				tt.answers[configPath] = config
				_, data, err := connectWithJWT(t, tt.answers)
				if err != nil {
					t.Fatalf("Connect: %v", err)
				}
				c := data.Caller()
				if c.Credential != "jwt" || c.Namespace != "team-a" || c.Introspected != tt.introspected {
					t.Errorf("caller = %+v", c)
				}
				if (c.Principal == pipelineSubject) != tt.introspected {
					t.Errorf("principal = %q", c.Principal)
				}
				if data.Role() != pipelineRole {
					t.Errorf("role = %q", data.Role())
				}
			})
		}
	}
}

func TestConnectJWT_RoleNotListedKeepsTheList(t *testing.T) {
	_, _, err := connectWithJWT(t, map[string]answer{
		selfPath:   refusal(403, policyRefused),
		rolesPath:  {status: http.StatusOK, body: rolesList("auditor")},
		configPath: refusal(403, notAssumable),
	})
	e := connectError(t, err, wardenclient.ConnectRoleNotListed)
	if !slices.Equal(e.Roles, []string{"auditor"}) || e.Step != wardenclient.StepIdentityConfig {
		t.Errorf("Roles, Step = %q, %q", e.Roles, e.Step)
	}
}

// A run that works never sends the request, nor does a failure it can't
// explain, nor a session.
func TestConnectJWT_AskedOnlyAfterARefusal(t *testing.T) {
	wantNotAsked := func(t *testing.T, f *fakeWarden) {
		t.Helper()
		if slices.Contains(f.paths(), configPath) {
			t.Errorf("requests = %q, want none to %s", f.paths(), configPath)
		}
	}
	t.Run("granted", func(t *testing.T) {
		f, _, err := connectWithJWT(t, map[string]answer{selfPath: selfSays(granted(pipelineRole))})
		if err != nil {
			t.Fatalf("Connect: %v", err)
		}
		wantNotAsked(t, f)
	})
	t.Run("namespace not found", func(t *testing.T) {
		f, _, err := connectWithJWT(t, map[string]answer{selfPath: refusal(404, "namespace not found")})
		wantConnectError(t, err, wardenclient.ConnectNamespaceNotFound)
		wantNotAsked(t, f)
	})
	t.Run("another 503", func(t *testing.T) {
		f, _, err := connectWithJWT(t, map[string]answer{selfPath: refusal(503, "try later")})
		wantConnectError(t, err, wardenclient.ConnectUnavailable)
		wantNotAsked(t, f)
	})
	t.Run("a session", func(t *testing.T) {
		f, signIn, expires := signedIn(t, "team-a", "deployer")
		f.answer(selfPath, http.StatusOK, self("team-a/", map[string]any{"name": "deployer", "granted": false}, expires))
		f.answer(configPath, http.StatusOK, map[string]any{"data": map[string]any{}})
		_, _, err := connect(t, f.URL(), "team-a", signIn, "")
		wantConnectError(t, err, wardenclient.ConnectRoleNotGranted)
		wantNotAsked(t, f)
	})
}

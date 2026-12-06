package provider_test

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WardenGateway/terraform-provider-warden/internal/acctest"
	"github.com/WardenGateway/terraform-provider-warden/internal/wardenapi"
	"github.com/hashicorp/terraform-plugin-testing/config"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
	"github.com/stephnangue/warden/api"
)

// The acceptance tests of a pipeline's sign-in. A test's session sets the
// namespace up; the provider then has the JWT only.

// asPipeline is the provider block's attributes for the JWT in a file.
func asPipeline(tokenFile string) string {
	return fmt.Sprintf("role = %q\n  jwt = { token_file = %q }", acctest.JWTRole, tokenFile)
}

// runJWT runs steps with no session in reach, and env set.
func runJWT(t *testing.T, env map[string]string, steps ...resource.TestStep) {
	t.Helper()
	t.Setenv("WARDEN_SESSION_DIR", acctest.EmptySessionDir(t))
	t.Setenv("WARDEN_TOKEN", "")
	t.Setenv("WARDEN_ROLE", "")
	t.Setenv("WARDEN_AUTH_NAMESPACE", "")
	t.Setenv(actionsAudience, "")
	for k, v := range env {
		t.Setenv(k, v)
	}
	resource.Test(t, resource.TestCase{ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories, Steps: steps})
}

func jwtCaller(namespace string) []statecheck.StateCheck {
	return []statecheck.StateCheck{
		expect("credential", knownvalue.StringExact("jwt")),
		expect("namespace", knownvalue.StringExact(namespace)),
		expect("principal", knownvalue.StringExact(acctest.JWTSubject)),
		expect("kind", knownvalue.StringExact("agent")),
		expect("role", knownvalue.StringExact(acctest.JWTRole)),
		expect("expires_at", knownvalue.Null()),
		expect("key_bound", knownvalue.Bool(false)),
	}
}

const policyByPipeline = `
resource "warden_policy" "by_pipeline" {
  name   = "by-pipeline"
  policy = "path \"sys/roles\" { capabilities = [\"list\"] }"
}
`

func TestAccProviderJWT_File(t *testing.T) {
	acctest.SkipUnlessAcc(t)
	issuer := acctest.NewJWTIssuer(t)
	ns := acctest.JWTNamespace(t, issuer)
	runJWT(t, nil, resource.TestStep{
		Config:            acctest.ConfigJWT(ns, asPipeline(acctest.TokenFile(t, issuer.Sign(t, nil))), callerOnly+policyByPipeline),
		ConfigStateChecks: jwtCaller(ns),
	})
}

func TestAccProviderJWT_Environment(t *testing.T) {
	acctest.SkipUnlessAcc(t)
	issuer := acctest.NewJWTIssuer(t)
	ns := acctest.JWTNamespace(t, issuer)
	tests := []struct {
		name, variable, jwt string
	}{
		{"jwt = {}", "WARDEN_TOKEN", "{}"},
		{"token_env", "TFC_WORKLOAD_IDENTITY_TOKEN", `{ token_env = "TFC_WORKLOAD_IDENTITY_TOKEN" }`},
		// One configuration for CI and a laptop.
		{"a conditional", "WARDEN_TOKEN", `var.token_file == null ? {} : { token_file = var.token_file }`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runJWT(t, map[string]string{tt.variable: issuer.Sign(t, nil), "WARDEN_ROLE": acctest.JWTRole}, resource.TestStep{
				Config: acctest.ConfigJWT(ns, "jwt = "+tt.jwt, callerOnly+`
variable "token_file" {
  type    = string
  default = null
}
`),
				ConfigStateChecks: jwtCaller(ns),
			})
		})
	}
}

// The environment never chooses the sign-in: with a JWT that works in
// WARDEN_TOKEN, a runner that gives one, and jwt null, the session is used.
func TestAccProviderJWT_NullIsTheSession(t *testing.T) {
	acctest.SkipUnlessAcc(t)
	issuer := acctest.NewJWTIssuer(t)
	ns := acctest.JWTNamespace(t, issuer)
	runner := acctest.NewActionsRunner(t, issuer, time.Hour)
	for k, v := range runner.Env {
		t.Setenv(k, v)
	}
	t.Setenv(actionsAudience, "warden")
	t.Setenv("WARDEN_TOKEN", issuer.Sign(t, nil))
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{{
			Config: acctest.ConfigJWT(ns, `jwt = var.token_file == null ? null : { token_file = var.token_file }
  auth_namespace = "/"`, callerOnly+`
variable "token_file" {
  type    = string
  default = null
}
`),
			ConfigStateChecks: []statecheck.StateCheck{expect("credential", knownvalue.StringExact("ticket"))},
		}},
	})
}

// The other way round: a session that works never stands in for the JWT.
func TestAccProviderJWT_NeverTheSession(t *testing.T) {
	acctest.SkipUnlessAcc(t)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{{
			Config:      acctest.ConfigJWT("", asPipeline(filepath.Join(t.TempDir(), "missing")), callerOnly),
			ExpectError: wrapped("The JWT can't be read"),
		}},
	})
}

// A provider in a namespace with no auth mount of its own is checked in the
// parent that auth_namespace names.
func TestAccProviderJWT_AuthNamespace(t *testing.T) {
	acctest.SkipUnlessAcc(t)
	issuer := acctest.NewJWTIssuer(t)
	parent := acctest.JWTNamespace(t, issuer)
	if _, err := acctest.ClientIn(t, parent).Sys().CreateNamespaceWithContext(t.Context(), "dev", nil); err != nil {
		t.Fatal(err)
	}
	attrs := asPipeline(acctest.TokenFile(t, issuer.Sign(t, nil)))
	runJWT(t, nil,
		resource.TestStep{
			Config:      acctest.ConfigJWT(parent+"/dev", attrs, callerOnly),
			ExpectError: wrapped("Namespace " + parent + "/dev sets no auto_auth_path"),
		},
		resource.TestStep{
			Config:            acctest.ConfigJWT(parent+"/dev", attrs+fmt.Sprintf("\n  auth_namespace = %q", parent), callerOnly),
			ConfigStateChecks: jwtCaller(parent),
		},
	)
}

// Each way Configure refuses a JWT, by the text that says it. The provider
// tells Warden's refusals apart by their wording: one that changes fails
// here.
func TestAccProviderJWT_Refused(t *testing.T) {
	acctest.SkipUnlessAcc(t)
	issuer := acctest.NewJWTIssuer(t)
	autoAuth := func(t *testing.T, c *api.Client, p string) {
		t.Helper()
		if _, err := c.Sys().WriteIdentityConfigWithContext(t.Context(), &api.IdentityConfigInput{AutoAuthPath: &p}); err != nil {
			t.Fatal(err)
		}
	}
	role := func(t *testing.T, c *api.Client, in *api.RoleInput) {
		t.Helper()
		if _, err := c.Sys().UpdateRoleWithContext(t.Context(), acctest.JWTRole, in); err != nil {
			t.Fatal(err)
		}
	}
	yes := true

	tests := []struct {
		name   string
		claims map[string]any
		setup  func(t *testing.T, c *api.Client)
		want   string // with NS for the namespace
	}{
		{
			name:   "expired",
			claims: map[string]any{"exp": time.Now().Add(-time.Minute).Unix()},
			want:   "The JWT has expired",
		},
		{
			name:   "another audience",
			claims: map[string]any{"aud": "someone-else"},
			want:   "(authentication failed). Warden does not say which check failed; its log does. The token says, unverified: iss https://ci.example.com aud someone-else",
		},
		{
			name:  "no auto_auth_path",
			setup: func(t *testing.T, c *api.Client) { autoAuth(t, c, "") },
			want:  "NS sets no auto_auth_path",
		},
		{
			name: "the mount is gone",
			setup: func(t *testing.T, c *api.Client) {
				if err := c.Sys().DisableAuthWithContext(t.Context(), "ci"); err != nil {
					t.Fatal(err)
				}
			},
			want: "The auth mount that NS's auto_auth_path names is gone",
		},
		{
			name: "the mount admits people",
			setup: func(t *testing.T, c *api.Client) {
				if _, err := wardenapi.WritePath(t.Context(), c, "auth/ci/config", map[string]any{"entity_kind": "human"}); err != nil {
					t.Fatal(err)
				}
			},
			want: "NS's auto_auth_path names admits people",
		},
		{
			name: "the mount takes certificates",
			setup: func(t *testing.T, c *api.Client) {
				if err := c.Sys().EnableAuthWithContext(t.Context(), "builders", &api.AuthMountInput{Type: "cert"}); err != nil {
					t.Fatal(err)
				}
				autoAuth(t, c, "auth/builders/")
			},
			want: "NS's auth mount does not take a JWT",
		},
		{
			name: "the mount is not configured",
			setup: func(t *testing.T, c *api.Client) {
				if err := c.Sys().EnableAuthWithContext(t.Context(), "blank", &api.AuthMountInput{Type: "jwt"}); err != nil {
					t.Fatal(err)
				}
				autoAuth(t, c, "auth/blank/")
			},
			want: "No auth mount could check the JWT",
		},
		{
			name:   "no group grants the role",
			claims: map[string]any{"generation": "9"},
			want:   `Warden says: role "tf-acc" is not assumable through auth/ci/: no group grants it to this caller. A group of namespace NS grants`,
		},
		{
			name:  "the role needs a key",
			setup: func(t *testing.T, c *api.Client) { role(t, c, &api.RoleInput{KeyProofOnly: &yes}) },
			want:  `Warden says: role "tf-acc" requires proof of key possession`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ns := acctest.JWTNamespace(t, issuer)
			if tt.setup != nil {
				tt.setup(t, acctest.ClientIn(t, ns))
			}
			runJWT(t, nil, resource.TestStep{
				Config:      acctest.ConfigJWT(ns, asPipeline(acctest.TokenFile(t, issuer.Sign(t, tt.claims))), callerOnly),
				ExpectError: wrapped(strings.ReplaceAll(tt.want, "NS", ns)),
			})
		})
	}

	t.Run("no role", func(t *testing.T) {
		runJWT(t, map[string]string{"WARDEN_TOKEN": issuer.Sign(t, nil)}, resource.TestStep{
			Config:      acctest.ConfigJWT("", "jwt = {}", callerOnly),
			ExpectError: wrapped("A JWT carries no role of its own"),
		})
	})
	t.Run("a whole JSON answer in the file", func(t *testing.T) {
		runJWT(t, nil, resource.TestStep{
			Config:      acctest.ConfigJWT("", asPipeline(acctest.TokenFile(t, `{"value":"x"}`)), callerOnly),
			ExpectError: wrapped("does not hold a JWT"),
		})
	})
}

// Introspection judges a role that has a provider_path at that provider's
// auth mount, which does not admit this JWT. The paths resources use take
// it, so the provider goes on.
func TestAccProviderJWT_RoleWithAProviderPath(t *testing.T) {
	acctest.SkipUnlessAcc(t)
	issuer := acctest.NewJWTIssuer(t)
	ns := acctest.JWTNamespace(t, issuer)
	c := acctest.ClientIn(t, ns)
	acctest.JWTMount(t, c, acctest.NewJWTIssuer(t), "other", nil)
	if _, err := wardenapi.WritePath(t.Context(), c, "sys/providers/aws", map[string]any{"type": "aws"}); err != nil {
		t.Fatal(err)
	}
	if _, err := wardenapi.WritePath(t.Context(), c, "aws/config", map[string]any{"auto_auth_path": "auth/other/"}); err != nil {
		t.Fatal(err)
	}
	providerPath := "aws/"
	if _, err := c.Sys().UpdateRoleWithContext(t.Context(), acctest.JWTRole, &api.RoleInput{ProviderPath: &providerPath}); err != nil {
		t.Fatal(err)
	}
	runJWT(t, nil, resource.TestStep{
		Config: acctest.ConfigJWT(ns, asPipeline(acctest.TokenFile(t, issuer.Sign(t, nil))), callerOnly+policyByPipeline),
		ConfigStateChecks: []statecheck.StateCheck{
			expect("credential", knownvalue.StringExact("jwt")),
			expect("role", knownvalue.StringExact(acctest.JWTRole)),
			// Introspection did refuse: it is what says who the caller is.
			expect("principal", knownvalue.Null()),
		},
	})
}

// A token the platform replaces in the middle of an apply is followed.
func TestAccProviderJWT_ReplacedDuringTheApply(t *testing.T) {
	acctest.SkipUnlessAcc(t)
	issuer := acctest.NewJWTIssuer(t)
	ns := acctest.JWTNamespace(t, issuer)
	file := acctest.TokenFile(t, issuer.Sign(t, nil))
	second := issuer.Sign(t, map[string]any{"generation": "2"})
	runJWT(t, nil, duringTheApply(t, issuer, ns, asPipeline(file), func() {
		if err := os.WriteFile(file, []byte(second), 0o600); err != nil {
			t.Error(err)
		}
		// The provider reads the file again once its copy is a second old.
		time.Sleep(1200 * time.Millisecond)
	}))
}

// duringTheApply is a step whose apply needs a second token. While Warden
// fetches the new mount's keys, inside the apply, replace makes the next
// token a generation 2 one, and the role is taken from generation 1: the
// policy that comes after succeeds only with the new token.
func duringTheApply(t *testing.T, issuer *acctest.JWTIssuer, ns, attrs string, replace func()) resource.TestStep {
	t.Helper()
	c := acctest.ClientIn(t, ns)
	var once sync.Once
	var replaced atomic.Bool
	keys := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		once.Do(func() {
			if err := acctest.GrantGeneration(t, c, "2"); err != nil {
				t.Error(err)
			}
			replace()
			replaced.Store(true)
		})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(issuer.KeySet(t))
	}))
	t.Cleanup(keys.Close)
	return resource.TestStep{
		Config: acctest.ConfigJWT(ns, attrs, fmt.Sprintf(`
resource "warden_auth_jwt" "other" {
  path            = "other"
  jwks_url        = %q
  bound_audiences = ["warden"]
}

resource "warden_policy" "after" {
  name       = "after"
  policy     = "path \"sys/roles\" { capabilities = [\"list\"] }"
  depends_on = [warden_auth_jwt.other]
}
`, keys.URL)),
		Check: func(*terraform.State) error {
			if !replaced.Load() {
				return errors.New("Warden did not fetch the keys during the apply: the token was never replaced")
			}
			return nil
		},
	}
}

// actionsAudience turns the request to the Actions runner on.
const actionsAudience = "WARDEN_ACTIONS_ID_TOKEN_AUDIENCE"

// In an Actions job, the provider requests the job's ID token and renews it
// during the apply.
func TestAccProviderJWT_Actions(t *testing.T) {
	acctest.SkipUnlessAcc(t)
	issuer := acctest.NewJWTIssuer(t)
	ns := acctest.JWTNamespace(t, issuer)
	runner := acctest.NewActionsRunner(t, issuer, 9*time.Second)
	env := maps.Clone(runner.Env)
	env[actionsAudience] = "warden"
	env["WARDEN_ROLE"] = acctest.JWTRole
	step := duringTheApply(t, issuer, ns, "jwt = {}", func() {
		given := runner.SetClaims(map[string]any{"generation": "2"})
		// A token of 9 seconds is renewed with a third of its life left. The
		// wait stays under the 10 seconds Warden gives the keys.
		time.Sleep(time.Until(given.Add(6500 * time.Millisecond)))
	})
	runJWT(t, env, step)
}

// The runner's own variables turn nothing on, and two sources are an error:
// the runner is never asked.
func TestAccProviderJWT_ActionsNotAsked(t *testing.T) {
	acctest.SkipUnlessAcc(t)
	issuer := acctest.NewJWTIssuer(t)
	token := issuer.Sign(t, nil)
	tests := []struct {
		name, attrs string
		env         map[string]string
		want        string
	}{
		{"no source", "jwt = {}", nil, "No JWT in the environment"},
		{"two variables", "jwt = {}", map[string]string{"WARDEN_TOKEN": token, actionsAudience: "warden"}, "Two sources for the JWT"},
		{"a file and a variable", asPipeline(acctest.TokenFile(t, token)), map[string]string{actionsAudience: "warden"}, "Two sources for the JWT"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runner := acctest.NewActionsRunner(t, issuer, time.Hour)
			env := maps.Clone(runner.Env)
			maps.Copy(env, tt.env)
			runJWT(t, env, resource.TestStep{
				Config:      acctest.ConfigJWT("", tt.attrs, callerOnly),
				ExpectError: wrapped(tt.want),
			})
			if n := runner.Requests(); n != 0 {
				t.Errorf("the runner was asked %d times", n)
			}
		})
	}
}

// signInExample is examples/<path> for the test's Warden and namespace, as
// the role the test's group grants.
func signInExample(t *testing.T, path, ns string) string {
	t.Helper()
	s := acctest.Example(t, path)
	s = replaceOnce(t, s, `address   = "https://warden.example.com"`, "")
	s = replaceOnce(t, s, `namespace = "team-a"`, fmt.Sprintf("namespace = %q", ns))
	return strings.Replace(s, `role      = "infra-pipeline"`, fmt.Sprintf("role = %q", acctest.JWTRole), 1)
}

// The provider blocks the docs show, each with its token where the example
// takes it from.
func TestAccProviderJWT_Examples(t *testing.T) {
	acctest.SkipUnlessAcc(t)
	issuer := acctest.NewJWTIssuer(t)
	ns := acctest.JWTNamespace(t, issuer)
	token := issuer.Sign(t, nil)
	inEnv := func(name string) map[string]string {
		return map[string]string{name: token, "WARDEN_ROLE": acctest.JWTRole}
	}
	tests := []struct {
		path string
		env  map[string]string
		vars config.Variables
	}{
		{path: "sign-in/kubernetes/provider.tf"},
		{path: "sign-in/gitlab/provider.tf", env: inEnv("WARDEN_TOKEN")},
		{path: "sign-in/hcp-terraform/provider.tf", env: inEnv("TFC_WORKLOAD_IDENTITY_TOKEN")},
		{
			path: "sign-in/ci-and-laptop/provider.tf", env: inEnv("WARDEN_TOKEN"),
			vars: config.Variables{"in_pipeline": config.BoolVariable(true)},
		},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			example := signInExample(t, tt.path, ns)
			if tt.env == nil {
				example = replaceOnce(t, example, "/var/run/secrets/tokens/warden", acctest.TokenFile(t, token))
			}
			runJWT(t, tt.env, resource.TestStep{
				Config:            example + callerOnly,
				ConfigVariables:   tt.vars,
				ConfigStateChecks: jwtCaller(ns),
			})
		})
	}

	// A person's, with their session.
	for _, path := range []string{"provider/provider.tf", "sign-in/ci-and-laptop/provider.tf"} {
		t.Run("a person, "+path, func(t *testing.T) {
			resource.Test(t, resource.TestCase{
				PreCheck:                 func() { acctest.PreCheckSession(t) },
				ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
				Steps: []resource.TestStep{{
					Config:            signInExample(t, path, ns) + callerOnly,
					ConfigStateChecks: []statecheck.StateCheck{expect("credential", knownvalue.StringExact("ticket"))},
				}},
			})
		})
	}
}

// withEnv is a step's PreConfig that sets env, for that step and the next ones.
func withEnv(t *testing.T, env map[string]string) func() {
	return func() {
		for k, v := range env {
			t.Setenv(k, v)
		}
	}
}

// The guide's GitHub Actions example, as the guide says to run it: a person
// runs the first apply, and the pipeline the next one, on the same state. The
// copy's mount takes the test's key, and its sponsor is the dev server's own
// group, which the test's session is a member of.
func TestAccProviderJWT_GitHubActionsExample(t *testing.T) {
	acctest.SkipUnlessAcc(t)
	issuer := acctest.NewJWTIssuer(t)
	ns := acctest.Namespace(t)
	key := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(key, []byte(issuer.PublicKey(t)), 0o600); err != nil {
		t.Fatal(err)
	}
	example := signInExample(t, "sign-in/github-actions/main.tf", ns)
	example = replaceOnce(t, example, `jwks_url        = "https://token.actions.githubusercontent.com/.well-known/jwks"`,
		fmt.Sprintf("jwt_validation_pubkeys = [file(%q)]", key))
	example = replaceOnce(t, example, `{ group = "platform-team" }`, `{ group = "dev-admins", namespace = "/" }`)
	example += callerOnly

	runner := acctest.NewActionsRunner(t, issuer, 5*time.Minute)
	runner.SetClaims(map[string]any{"iss": "https://token.actions.githubusercontent.com", "repository": "acme/infra"})
	person := acctest.Env("WARDEN_SESSION_DIR", "WARDEN_ROLE", actionsAudience)
	job := maps.Clone(runner.Env)
	maps.Copy(job, map[string]string{
		"WARDEN_SESSION_DIR": acctest.EmptySessionDir(t), "WARDEN_ROLE": "infra-pipeline", actionsAudience: "warden",
	})
	inPipeline := config.Variables{"in_pipeline": config.BoolVariable(true)}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config:            example,
				ConfigStateChecks: []statecheck.StateCheck{expect("credential", knownvalue.StringExact("ticket"))},
			},
			{
				PreConfig:       withEnv(t, job),
				Config:          example + policyByPipeline,
				ConfigVariables: inPipeline,
				// The pipeline adds its policy, and changes nothing of what
				// admits it.
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("warden_policy.by_pipeline", plancheck.ResourceActionCreate),
					plancheck.ExpectResourceAction("warden_entity.pipeline", plancheck.ResourceActionNoop),
					plancheck.ExpectResourceAction("warden_group.pipelines", plancheck.ResourceActionNoop),
					plancheck.ExpectResourceAction("warden_auth_jwt.github", plancheck.ResourceActionNoop),
				}},
				ConfigStateChecks: []statecheck.StateCheck{
					expect("credential", knownvalue.StringExact("jwt")),
					expect("role", knownvalue.StringExact("infra-pipeline")),
					statecheck.ExpectKnownValue(caller, tfjsonpath.New("entity").AtMapKey("governed"), knownvalue.Bool(true)),
				},
			},
			// A person again, who destroys it: the pipeline would cut its own
			// access half-way.
			{PreConfig: withEnv(t, person), Config: example},
		},
	})
}

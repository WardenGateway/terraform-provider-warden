package provider_test

import (
	"fmt"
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
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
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
// WARDEN_TOKEN and jwt null, the session is used.
func TestAccProviderJWT_NullIsTheSession(t *testing.T) {
	acctest.SkipUnlessAcc(t)
	issuer := acctest.NewJWTIssuer(t)
	ns := acctest.JWTNamespace(t, issuer)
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

// A token the platform replaces in the middle of an apply is followed. While
// Warden fetches the new mount's keys, inside the apply, the test replaces
// the file's token and takes the role from the first one: what comes after
// succeeds only with the second.
func TestAccProviderJWT_ReplacedDuringTheApply(t *testing.T) {
	acctest.SkipUnlessAcc(t)
	issuer := acctest.NewJWTIssuer(t)
	ns := acctest.JWTNamespace(t, issuer)
	c := acctest.ClientIn(t, ns)
	file := acctest.TokenFile(t, issuer.Sign(t, nil))
	second := issuer.Sign(t, map[string]any{"generation": "2"})

	var once sync.Once
	var replaced atomic.Bool
	keys := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		once.Do(func() {
			if err := os.WriteFile(file, []byte(second), 0o600); err != nil {
				t.Error(err)
			}
			if err := acctest.GrantGeneration(t, c, "2"); err != nil {
				t.Error(err)
			}
			// The provider reads the file again once its copy is a second old.
			time.Sleep(1200 * time.Millisecond)
			replaced.Store(true)
		})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(issuer.KeySet(t))
	}))
	t.Cleanup(keys.Close)

	runJWT(t, nil, resource.TestStep{
		Config: acctest.ConfigJWT(ns, asPipeline(file), fmt.Sprintf(`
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
		Check: resource.TestCheckResourceAttr("warden_policy.after", "name", "after"),
	})
	if !replaced.Load() {
		t.Error("Warden did not fetch the keys during the apply: the token was never replaced")
	}
}

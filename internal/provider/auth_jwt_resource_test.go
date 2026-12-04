package provider_test

import (
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/WardenGateway/terraform-provider-warden/internal/acctest"
	"github.com/WardenGateway/terraform-provider-warden/internal/wardenapi"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
	"github.com/stephnangue/warden/api"
)

const jwtCI = "warden_auth_jwt.ci"

// The test's own first configuration: the example reaches GitHub, so it is
// only planned. The key is read from a file that ends with a newline.
const jwtStatic = `
resource "warden_auth_jwt" "ci" {
  path                   = "ci"
  description            = "CI"
  jwt_validation_pubkeys = [file(%q)]
  bound_issuer           = "https://ci.example.com"
  bound_audiences        = ["warden"]
  bound_claims           = jsonencode({ repository = "acme/api", run_attempt = 1, protected = true })
  token_ttl              = "15m"
  max_age                = "10m"
  facts                  = { repository = "repo" }
  alias_name_source      = "repo"
}
`

// The update: the description changed, bound_subject set, bound_claims and
// max_age removed.
const jwtUpdated = `
resource "warden_auth_jwt" "ci" {
  path                   = "ci"
  description            = "CI, renamed"
  jwt_validation_pubkeys = [file(%q)]
  bound_issuer           = "https://ci.example.com"
  bound_subject          = "repo:acme/api:ref:refs/heads/main"
  bound_audiences        = ["warden"]
  token_ttl              = "15m"
  facts                  = { repository = "repo" }
  alias_name_source      = "repo"
}
`

func jwtKeyFile(t *testing.T) string {
	p, err := filepath.Abs("testdata/jwt-key.pem")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAccAuthJWT(t *testing.T) {
	ns := acctest.Namespace(t)
	ctx := context.Background()
	sys := func() *api.Sys { return acctest.ClientIn(t, ns).Sys() }
	key := jwtKeyFile(t)
	static := acctest.ConfigIn(ns, fmt.Sprintf(jwtStatic, key))
	updated := acctest.ConfigIn(ns, fmt.Sprintf(jwtUpdated, key))

	var accessor string
	sameAccessor := func(*terraform.State) error {
		got, err := sys().AuthInfoWithContext(ctx, "ci")
		if err != nil {
			return err
		}
		if got.Accessor != accessor {
			return fmt.Errorf("the accessor is %s, was %s: the mount was replaced", got.Accessor, accessor)
		}
		return nil
	}

	created := []statecheck.StateCheck{
		statecheck.ExpectKnownValue(jwtCI, tfjsonpath.New("mount_path"), knownvalue.StringExact("auth/ci/")),
		statecheck.ExpectKnownValue(jwtCI, tfjsonpath.New("max_age"), knownvalue.StringExact("10m")),
		statecheck.ExpectKnownValue(jwtCI, tfjsonpath.New("user_claim"), knownvalue.StringExact("sub")),
		// The configuration's spelling: the key keeps its last newline.
		statecheck.ExpectKnownValue(jwtCI, tfjsonpath.New("jwt_validation_pubkeys").AtSliceIndex(0),
			knownvalue.StringRegexp(regexp.MustCompile(`-----END PUBLIC KEY-----\n$`))),
	}
	if acctest.CLISupportsIdentity(t) {
		created = append(created, statecheck.ExpectIdentity(jwtCI, map[string]knownvalue.Check{
			"namespace": knownvalue.StringExact(""),
			"path":      knownvalue.StringExact("ci"),
		}))
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			_, err := sys().AuthInfoWithContext(ctx, "ci")
			return acctest.Gone("auth mount auth/ci/", err)
		},
		Steps: []resource.TestStep{
			// 0. The example reaches GitHub at every config write: it is
			// planned, not applied.
			{
				Config:             acctest.ExampleIn(t, ns, "resources/warden_auth_jwt/resource.tf"),
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			// 1. Static keys, from a file: no diff after the apply, its last
			// newline included.
			{
				Config:            static,
				ConfigStateChecks: created,
				Check: resource.ComposeTestCheckFunc(
					expectConfig(t, ns, "ci", map[string]any{
						"bound_issuer":      "https://ci.example.com",
						"bound_audiences":   []any{"warden"},
						"bound_claims":      map[string]any{"repository": "acme/api", "run_attempt": float64(1), "protected": true},
						"token_ttl":         "15m0s",
						"max_age":           "10m0s",
						"alias_name_source": "repo",
						"jwks_url":          "",
					}),
					func(s *terraform.State) error {
						accessor = s.RootModule().Resources[jwtCI].Primary.Attributes["accessor"]
						return nil
					},
				),
			},
			// 2. The description changed, one attribute set, two removed:
			// in place.
			{
				Config: updated,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(jwtCI, plancheck.ResourceActionUpdate),
				}},
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(jwtCI, tfjsonpath.New("bound_claims"), knownvalue.Null()),
				},
				Check: resource.ComposeTestCheckFunc(sameAccessor, expectConfig(t, ns, "ci", map[string]any{
					"bound_subject": "repo:acme/api:ref:refs/heads/main",
					"bound_claims":  map[string]any{}, // cleared: Warden reads it back as {}
					"max_age":       "0s",
				})),
			},
			// 3a. terraform import. Warden stores the key trimmed, so the
			// imported one has no last newline.
			{
				ResourceName:                         jwtCI,
				ImportState:                          true,
				ImportStateId:                        "ci",
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "path",
				ImportStateVerifyIgnore:              []string{"jwt_validation_pubkeys.0"},
			},
			// 3b. An import block with the ID: the plan adds the key's newline
			// back, which writes the same config.
			{
				ResourceName:       jwtCI,
				ImportState:        true,
				ImportStateKind:    resource.ImportBlockWithID,
				ImportStateId:      "ci",
				ExpectNonEmptyPlan: true,
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(jwtCI, plancheck.ResourceActionUpdate),
				}},
			},
			// 3c. An import block with the identity: Terraform and OpenTofu
			// 1.12 and later.
			{
				ResourceName:       jwtCI,
				ImportState:        true,
				ImportStateKind:    resource.ImportBlockWithResourceIdentity,
				SkipFunc:           acctest.CLIBelow("1.12.0"),
				ExpectNonEmptyPlan: true,
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(jwtCI, plancheck.ResourceActionUpdate),
				}},
			},
			// 4. Drift: claims and an issuer written behind Terraform's back
			// are put back.
			{
				PreConfig: func() {
					if _, err := wardenapi.WritePath(ctx, acctest.ClientIn(t, ns), "auth/ci/config", map[string]any{
						"bound_issuer": "https://elsewhere.example.com",
						"bound_claims": map[string]any{"repository": "acme/other"},
					}); err != nil {
						t.Fatal(err)
					}
				},
				Config: updated,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(jwtCI, plancheck.ResourceActionUpdate),
				}},
				Check: resource.ComposeTestCheckFunc(sameAccessor, expectConfig(t, ns, "ci", map[string]any{
					"bound_issuer": "https://ci.example.com",
					"bound_claims": map[string]any{},
				})),
			},
		},
	})
}

// A mount that admits humans needs no audience; its claims, written with
// another spelling than Warden's, read back as written.
func TestAccAuthJWT_Human(t *testing.T) {
	ns := acctest.Namespace(t)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{{
			Config: acctest.ConfigIn(ns, fmt.Sprintf(`
resource "warden_auth_jwt" "people" {
  path                   = "people"
  entity_kind            = "human"
  jwt_validation_pubkeys = [file(%q)]
  bound_claims           = "{ \"email_verified\" : true }"
}
`, jwtKeyFile(t))),
			ConfigStateChecks: []statecheck.StateCheck{
				statecheck.ExpectKnownValue("warden_auth_jwt.people", tfjsonpath.New("bound_claims"),
					knownvalue.StringExact(`{ "email_verified" : true }`)),
			},
		}},
	})
}

// A key URL Warden can't reach fails the config write: the mount is saved,
// tainted, and the apply fails with the server's message.
func TestAccAuthJWT_KeysUnreachable(t *testing.T) {
	ns := acctest.Namespace(t)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{{
			Config: acctest.ConfigIn(ns, `
resource "warden_auth_jwt" "ci" {
  path            = "ci"
  jwks_url        = "http://127.0.0.1:1/keys"
  bound_audiences = ["warden"]
}
`),
			ExpectError: regexp.MustCompile(`jwks_url is not reachable`),
		}},
	})
}

// What ties the attributes together is checked at plan time.
func TestAccAuthJWT_Validation(t *testing.T) {
	const keys = `jwt_validation_pubkeys = ["k"]`
	tests := []struct{ lines, want string }{
		{`bound_audiences = ["warden"]`, `Set exactly one of oidc_discovery_url, jwks_url and\s+jwt_validation_pubkeys`},
		{`bound_audiences = ["warden"]
  jwks_url = "https://a.example.com/keys"
  ` + keys, `jwks_url and jwt_validation_pubkeys are both set`},
		{keys, `needs\s+bound_audiences`},
		{keys + `
  entity_kind = "agent"
  bound_audiences = []`, `needs\s+bound_audiences`},
		{keys + `
  bound_audiences = ["warden"]
  alias_name_source = "email"`, `"email" is not a fact this mount publishes: aud, iss, sub`},
		{keys + `
  bound_audiences = ["warden"]
  facts = { repository = "repo" }
  alias_name_source = "repository"`, `"repository" is not a fact this mount publishes: aud, iss, repo, sub`},
		{keys + `
  bound_audiences = ["warden"]
  bound_claims = jsonencode({ groups = ["admins"] })`, `the value of "groups" is a list`},
		{keys + `
  bound_audiences = [" warden"]`, `Warden trims the spaces around it`},
		{keys + `
  bound_audiences = ["warden"]
  max_age = "1.5s"`, `Warden keeps it in whole seconds`},
		{keys + `
  bound_audiences = ["warden"]
  user_claim = ""`, `string length must be at least 1`},
	}
	steps := make([]resource.TestStep, len(tests))
	for i, tt := range tests {
		steps[i] = resource.TestStep{
			Config: acctest.Config(strings.Replace(`
resource "warden_auth_jwt" "m" {
  path = "ci"
  LINES
}
`, "LINES", tt.lines, 1)),
			PlanOnly:    true,
			ExpectError: regexp.MustCompile(tt.want),
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps:                    steps,
	})
}

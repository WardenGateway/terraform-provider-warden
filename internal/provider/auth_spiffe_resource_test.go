package provider_test

import (
	"context"
	"fmt"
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

const spiffeMesh = "warden_auth_spiffe.mesh"

// The example's mount, turned to humans: no audiences, a max_age.
const spiffeHuman = `
resource "warden_auth_spiffe" "mesh" {
  path        = "spiffe"
  entity_kind = "human"
  token_ttl   = "15m"
  max_age     = "10m"
  facts       = { path = "workload" }
}
`

func TestAccAuthSPIFFE(t *testing.T) {
	ns := acctest.Namespace(t)
	ctx := context.Background()
	sys := func() *api.Sys { return acctest.ClientIn(t, ns).Sys() }
	human := acctest.ConfigIn(ns, spiffeHuman)

	var accessor string
	sameAccessor := func(*terraform.State) error {
		got, err := sys().AuthInfoWithContext(ctx, "spiffe")
		if err != nil {
			return err
		}
		if got.Accessor != accessor {
			return fmt.Errorf("the accessor is %s, was %s: the mount was replaced", got.Accessor, accessor)
		}
		return nil
	}
	update := resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
		plancheck.ExpectResourceAction(spiffeMesh, plancheck.ResourceActionUpdate),
	}}

	created := []statecheck.StateCheck{
		statecheck.ExpectKnownValue(spiffeMesh, tfjsonpath.New("mount_path"), knownvalue.StringExact("auth/spiffe/")),
		statecheck.ExpectKnownValue(spiffeMesh, tfjsonpath.New("entity_kind"), knownvalue.StringExact("agent")),
		statecheck.ExpectKnownValue(spiffeMesh, tfjsonpath.New("max_age"), knownvalue.StringExact("0s")),
	}
	if acctest.CLISupportsIdentity(t) {
		created = append(created, statecheck.ExpectIdentity(spiffeMesh, map[string]knownvalue.Check{
			"namespace": knownvalue.StringExact(""),
			"path":      knownvalue.StringExact("spiffe"),
		}))
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			_, err := sys().AuthInfoWithContext(ctx, "spiffe")
			return acctest.Gone("auth mount auth/spiffe/", err)
		},
		Steps: []resource.TestStep{
			// 1. The example. alias_name_source is never sent: Warden refuses
			// it on a spiffe mount.
			{
				Config:            acctest.ExampleIn(t, ns, "resources/warden_auth_spiffe/resource.tf"),
				ConfigStateChecks: created,
				Check: resource.ComposeTestCheckFunc(
					expectConfig(t, ns, "spiffe", map[string]any{
						"entity_kind":       "agent",
						"bound_audiences":   []any{"warden"},
						"token_ttl":         "15m0s",
						"max_age":           "0s",
						"facts":             map[string]any{"path": "workload"},
						"alias_name_source": "",
					}),
					func(s *terraform.State) error {
						accessor = s.RootModule().Resources[spiffeMesh].Primary.Attributes["accessor"]
						return nil
					},
				),
			},
			// 2. Humans, with no audiences: in place.
			{
				Config:           human,
				ConfigPlanChecks: update,
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(spiffeMesh, tfjsonpath.New("bound_audiences"), knownvalue.ListSizeExact(0)),
				},
				Check: resource.ComposeTestCheckFunc(sameAccessor, expectConfig(t, ns, "spiffe", map[string]any{
					"entity_kind": "human",
					"max_age":     "10m0s",
				})),
			},
			// 3a. terraform import.
			{
				ResourceName:                         spiffeMesh,
				ImportState:                          true,
				ImportStateId:                        "spiffe",
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "path",
			},
			// 3b. An import block with the ID: nothing to change.
			{
				ResourceName:    spiffeMesh,
				ImportState:     true,
				ImportStateKind: resource.ImportBlockWithID,
				ImportStateId:   "spiffe",
			},
			// 3c. An import block with the identity: Terraform and OpenTofu
			// 1.12 and later.
			{
				ResourceName:    spiffeMesh,
				ImportState:     true,
				ImportStateKind: resource.ImportBlockWithResourceIdentity,
				SkipFunc:        acctest.CLIBelow("1.12.0"),
			},
			// 4. Drift: a token_ttl and a max_age written behind Terraform's
			// back are put back.
			{
				PreConfig: func() {
					if _, err := wardenapi.WritePath(ctx, acctest.ClientIn(t, ns), "auth/spiffe/config", map[string]any{
						"token_ttl": "2h",
						"max_age":   "0s",
					}); err != nil {
						t.Fatal(err)
					}
				},
				Config:           human,
				ConfigPlanChecks: update,
				Check: resource.ComposeTestCheckFunc(sameAccessor, expectConfig(t, ns, "spiffe", map[string]any{
					"token_ttl": "15m0s",
					"max_age":   "10m0s",
				})),
			},
		},
	})
}

// What ties the attributes together is checked at plan time.
func TestAccAuthSPIFFE_Validation(t *testing.T) {
	tests := []struct{ lines, want string }{
		{``, `needs\s+bound_audiences`},
		{`entity_kind = "agent"
  bound_audiences = []`, `needs\s+bound_audiences`},
		{`bound_audiences = ["warden"]
  alias_name_source = "spiffe_id"`, `An argument named "alias_name_source" is not expected here`},
		{`bound_audiences = ["warden"]
  max_age = "1.5s"`, `Warden keeps it in whole seconds`},
		{`bound_audiences = [""]`, `an empty or blank value can never match`},
	}
	steps := make([]resource.TestStep, 0, len(tests))
	for _, tt := range tests {
		steps = append(steps, resource.TestStep{
			Config: acctest.Config(strings.Replace(`
resource "warden_auth_spiffe" "m" {
  path = "spiffe"
  LINES
}
`, "LINES", tt.lines, 1)),
			PlanOnly:    true,
			ExpectError: regexp.MustCompile(tt.want),
		})
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps:                    steps,
	})
}

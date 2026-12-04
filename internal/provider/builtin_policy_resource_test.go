package provider_test

import (
	"context"
	"fmt"
	"regexp"
	"testing"

	"github.com/WardenGateway/terraform-provider-warden/internal/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
	"github.com/stephnangue/warden/api"
)

const builtinCBP = "warden_builtin_policy.cbp"

// The update step's built-in: self-introspection back on, the rest of
// discovery still off.
const builtinUpdated = `
resource "warden_namespace" "team" {
  path = "team-a"
}

resource "warden_builtin_policy" "cbp" {
  namespace = warden_namespace.team.path
  name      = "default-cbp"
  policy    = <<-EOT
    path "sys/introspect/self" {
      capabilities = ["read"]
    }
  EOT
}
`

func TestAccBuiltinPolicy(t *testing.T) {
	ns := acctest.Namespace(t)
	read := func() (*api.PolicyOutput, error) {
		return acctest.ClientIn(t, ns+"/team-a").Sys().GetPolicyOfTypeWithContext(context.Background(), "cbp", "default-cbp")
	}
	created := []statecheck.StateCheck{
		statecheck.ExpectKnownValue(builtinCBP, tfjsonpath.New("namespace"), knownvalue.StringExact("team-a")),
		statecheck.ExpectKnownValue(builtinCBP, tfjsonpath.New("policy"), knownvalue.StringExact("# Discovery is off here.\n")),
		statecheck.ExpectKnownValue(builtinCBP, tfjsonpath.New("cas_required"), knownvalue.Bool(false)),
	}
	if acctest.CLISupportsIdentity(t) {
		created = append(created, statecheck.ExpectIdentity(builtinCBP, map[string]knownvalue.Check{
			"namespace": knownvalue.StringExact("team-a"),
			"name":      knownvalue.StringExact("default-cbp"),
		}))
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			// 1. The example: the built-in of a namespace made in the same
			// apply, taken over and emptied.
			{
				Config:            acctest.ExampleIn(t, ns, "resources/warden_builtin_policy/resource.tf"),
				ConfigStateChecks: created,
				Check: func(*terraform.State) error {
					if got, err := read(); err != nil || got.Policy != "# Discovery is off here.\n" {
						return fmt.Errorf("Warden has %+v, %v", got, err)
					}
					return nil
				},
			},
			// 2. Edited: an update.
			{
				Config: acctest.ConfigIn(ns, builtinUpdated),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(builtinCBP, plancheck.ResourceActionUpdate),
				}},
				Check: func(*terraform.State) error {
					if got, err := read(); err != nil || got.Policy != "path \"sys/introspect/self\" {\n  capabilities = [\"read\"]\n}\n" {
						return fmt.Errorf("Warden has %+v, %v", got, err)
					}
					return nil
				},
			},
			// 3a. terraform import.
			{
				ResourceName:                         builtinCBP,
				ImportState:                          true,
				ImportStateId:                        "team-a//default-cbp",
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "name",
			},
			// 3b. An import block with the ID.
			{
				ResourceName:    builtinCBP,
				ImportState:     true,
				ImportStateKind: resource.ImportBlockWithID,
				ImportStateId:   "team-a//default-cbp",
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(builtinCBP, plancheck.ResourceActionNoop),
				}},
			},
			// 3c. An import block with the identity: Terraform and OpenTofu
			// 1.12 and later.
			{
				ResourceName:    builtinCBP,
				ImportState:     true,
				ImportStateKind: resource.ImportBlockWithResourceIdentity,
				SkipFunc:        acctest.CLIBelow("1.12.0"),
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(builtinCBP, plancheck.ResourceActionNoop),
				}},
			},
		},
	})
}

// Destroy sends nothing: the built-in keeps what was last applied.
func TestAccBuiltinPolicy_DestroyLeavesTheContent(t *testing.T) {
	ns := acctest.Namespace(t)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			got, err := acctest.ClientIn(t, ns).Sys().GetPolicyOfTypeWithContext(context.Background(), "cbp", "default-sponsor")
			if err != nil {
				return err
			}
			if got.Policy != "# Sponsors are off here.\n" {
				return fmt.Errorf("default-sponsor is %q after destroy, want what was applied", got.Policy)
			}
			return nil
		},
		Steps: []resource.TestStep{{
			Config: acctest.ConfigIn(ns, `
resource "warden_builtin_policy" "sponsor" {
  name   = "default-sponsor"
  policy = "# Sponsors are off here.\n"
}
`),
		}},
	})
}

// Only the three built-ins can be imported.
func TestAccBuiltinPolicy_ImportRefusesAnotherPolicy(t *testing.T) {
	ns := acctest.Namespace(t)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{{
			Config: acctest.ConfigIn(ns, `
resource "warden_builtin_policy" "p" {
  name   = "default-cbp"
  policy = ""
}
`),
			ResourceName:  "warden_builtin_policy.p",
			ImportState:   true,
			ImportStateId: "github-ro",
			ExpectError:   regexp.MustCompile(`"github-ro" is not a built-in policy`),
		}},
	})
}

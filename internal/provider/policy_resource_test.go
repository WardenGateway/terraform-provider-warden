package provider_test

import (
	"context"
	"fmt"
	"regexp"
	"strings"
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

const (
	policyGitHub = "warden_policy.github_ro"
	policyTools  = "warden_policy.tools"
)

// The update step's github_ro: the document changed, and check-and-set
// required. tools reads the example's file.
const policyUpdated = `
resource "warden_policy" "github_ro" {
  name         = "github-ro"
  cas_required = true
  policy       = <<-EOT
    path "github/gateway/*" {
      capabilities = ["read", "list"]
    }
  EOT
}

resource "warden_policy" "tools" {
  name   = "mcp-readonly"
  type   = "mcp"
  policy = file(%q)
}
`

// The document the drift steps write with the client.
const policyByHand = "path \"github/gateway/*\" {\n  capabilities = [\"deny\"]\n}\n"

func TestAccPolicy(t *testing.T) {
	ns := acctest.Namespace(t)
	sys := func() *api.Sys { return acctest.ClientIn(t, ns).Sys() }
	read := func(policyType, name string) (*api.PolicyOutput, error) {
		return sys().GetPolicyOfTypeWithContext(context.Background(), policyType, name)
	}
	// byHand writes github-ro with the client, over whatever version is
	// there, as someone outside Terraform would.
	byHand := func() error {
		got, err := read("cbp", "github-ro")
		if err != nil {
			return err
		}
		_, err = sys().WritePolicy(context.Background(), "cbp", "github-ro",
			&api.PolicyInput{Policy: policyByHand, CAS: &got.DataVersion, CASRequired: true})
		return err
	}
	updated := acctest.ConfigIn(ns, fmt.Sprintf(policyUpdated,
		acctest.ExamplePath(t, "resources/warden_policy/mcp-readonly.hcl")))
	// The same, with the document changed again: an update to apply after
	// a change made with the client.
	again := strings.Replace(updated, `["read", "list"]`, `["read"]`, 1)

	created := []statecheck.StateCheck{
		statecheck.ExpectKnownValue(policyGitHub, tfjsonpath.New("namespace"), knownvalue.Null()),
		statecheck.ExpectKnownValue(policyGitHub, tfjsonpath.New("type"), knownvalue.StringExact("cbp")),
		statecheck.ExpectKnownValue(policyGitHub, tfjsonpath.New("cas_required"), knownvalue.Bool(false)),
		statecheck.ExpectKnownValue(policyTools, tfjsonpath.New("type"), knownvalue.StringExact("mcp")),
	}
	if acctest.CLISupportsIdentity(t) {
		created = append(created, statecheck.ExpectIdentity(policyTools, map[string]knownvalue.Check{
			"namespace": knownvalue.StringExact(""),
			"name":      knownvalue.StringExact("mcp-readonly"),
		}))
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			for _, p := range [][2]string{{"cbp", "github-ro"}, {"mcp", "mcp-readonly"}} {
				_, err := read(p[0], p[1])
				if err := acctest.Gone(p[0]+" policy "+p[1], err); err != nil {
					return err
				}
			}
			return nil
		},
		Steps: []resource.TestStep{
			// 1. The example: a capability-based policy and an MCP policy
			// from a file.
			{
				Config:            acctest.ExampleIn(t, ns, "resources/warden_policy/resource.tf"),
				ConfigStateChecks: created,
				Check: func(*terraform.State) error {
					if got, err := read("cbp", "github-ro"); err != nil || !strings.Contains(got.Policy, `"github/gateway/*"`) {
						return fmt.Errorf("Warden has %+v, %v", got, err)
					}
					if got, err := read("mcp", "mcp-readonly"); err != nil || !strings.Contains(got.Policy, `"get_*"`) {
						return fmt.Errorf("Warden has %+v, %v", got, err)
					}
					return nil
				},
			},
			// 2. The document changed and check-and-set required: an update,
			// not a replacement.
			{
				Config: updated,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(policyGitHub, plancheck.ResourceActionUpdate),
					plancheck.ExpectResourceAction(policyTools, plancheck.ResourceActionNoop),
				}},
				Check: func(*terraform.State) error {
					got, err := read("cbp", "github-ro")
					if err != nil || !got.CASRequired || !strings.Contains(got.Policy, `"list"`) {
						return fmt.Errorf("Warden has %+v, %v", got, err)
					}
					return nil
				},
			},
			// 3a. terraform import, by the name alone in the provider's
			// namespace; the type is found, here mcp.
			{
				ResourceName:                         policyTools,
				ImportState:                          true,
				ImportStateId:                        "mcp-readonly",
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "name",
			},
			{
				ResourceName:                         policyGitHub,
				ImportState:                          true,
				ImportStateId:                        "//github-ro",
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "name",
			},
			// 3b. An import block with the ID.
			{
				ResourceName:    policyGitHub,
				ImportState:     true,
				ImportStateKind: resource.ImportBlockWithID,
				ImportStateId:   "github-ro",
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(policyGitHub, plancheck.ResourceActionNoop),
				}},
			},
			// 3c. An import block with the identity: Terraform and OpenTofu
			// 1.12 and later.
			{
				ResourceName:    policyTools,
				ImportState:     true,
				ImportStateKind: resource.ImportBlockWithResourceIdentity,
				SkipFunc:        acctest.CLIBelow("1.12.0"),
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(policyTools, plancheck.ResourceActionNoop),
				}},
			},
			// 4. Drift: a document written behind Terraform's back is put
			// back...
			{
				PreConfig: func() {
					if err := byHand(); err != nil {
						t.Fatal(err)
					}
				},
				Config: updated,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(policyGitHub, plancheck.ResourceActionUpdate),
				}},
			},
			// ...and a policy deleted behind its back is created again.
			{
				PreConfig: func() {
					if err := sys().DeletePolicyOfTypeWithContext(context.Background(), "mcp", "mcp-readonly"); err != nil {
						t.Fatal(err)
					}
				},
				Config: updated,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(policyTools, plancheck.ResourceActionCreate),
				}},
			},
			// 5. A write between the plan and the apply: the apply refuses to
			// write over what its plan didn't show...
			{
				Config: again,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(policyGitHub, plancheck.ResourceActionUpdate),
					beforeApply(byHand),
				}},
				ExpectError: regexp.MustCompile(`Policy github-ro changed since Terraform read it`),
			},
			// ...and the next apply, planned over it, writes.
			{
				Config: again,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(policyGitHub, plancheck.ResourceActionUpdate),
				}},
				Check: func(*terraform.State) error {
					got, err := read("cbp", "github-ro")
					if err != nil || !strings.Contains(got.Policy, `["read"]`) {
						return fmt.Errorf("Warden has %+v, %v", got, err)
					}
					return nil
				},
			},
		},
	})
}

// Create never takes over a policy it didn't make, of either type: names
// are unique across both.
func TestAccPolicy_AlreadyExists(t *testing.T) {
	ns := acctest.Namespace(t)
	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			acctest.PreCheckSession(t)
			sys := acctest.ClientIn(t, ns).Sys()
			for _, p := range [][2]string{{"cbp", "taken"}, {"mcp", "taken-mcp"}} {
				if err := sys.PutPolicyOfTypeWithContext(context.Background(), p[0], p[1], ""); err != nil {
					t.Fatal(err)
				}
			}
		},
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: acctest.ConfigIn(ns, `
resource "warden_policy" "p" {
  name   = "taken"
  policy = ""
}
`),
				ExpectError: regexp.MustCompile(`Policy taken already exists`),
			},
			{
				Config: acctest.ConfigIn(ns, `
resource "warden_policy" "p" {
  name   = "taken-mcp"
  policy = ""
}
`),
				ExpectError: regexp.MustCompile(`MCP policy taken-mcp already exists`),
			},
		},
	})
}

// A document Warden can't parse is Warden's message, with where it fails.
func TestAccPolicy_ParseError(t *testing.T) {
	ns := acctest.Namespace(t)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{{
			Config: acctest.ConfigIn(ns, `
resource "warden_policy" "p" {
  name   = "broken"
  type   = "mcp"
  policy = "path \"x\" { tool { allowed = [\"a\"] } }"
}
`),
			ExpectError: regexp.MustCompile(`failed to parse policy`),
		}},
	})
}

// A built-in is a warden_builtin_policy: warden_policy refuses to import
// one.
func TestAccPolicy_ImportRefusesABuiltin(t *testing.T) {
	ns := acctest.Namespace(t)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{{
			Config: acctest.ConfigIn(ns, `
resource "warden_policy" "p" {
  name   = "p"
  policy = ""
}
`),
			ResourceName:  "warden_policy.p",
			ImportState:   true,
			ImportStateId: "default-cbp",
			ExpectError:   regexp.MustCompile(`manage one with\s+warden_builtin_policy`),
		}},
	})
}

// beforeApply is a plan check that runs f after the plan and before the
// apply: a change made with the client that the plan can't show.
type beforeApply func() error

func (f beforeApply) CheckPlan(_ context.Context, _ plancheck.CheckPlanRequest, resp *plancheck.CheckPlanResponse) {
	resp.Error = f()
}

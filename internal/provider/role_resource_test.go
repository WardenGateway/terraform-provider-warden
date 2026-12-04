package provider_test

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/WardenGateway/terraform-provider-warden/internal/acctest"
	"github.com/hashicorp/terraform-plugin-testing/config"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
	"github.com/stephnangue/warden/api"
)

const (
	roleSupport = "warden_role.support"
	// anthropicKey is the example's API key: never in the state.
	anthropicKey = "anthropic-api-key-3c1f"
)

// roleBlock is the example's warden_role block.
var roleBlock = regexp.MustCompile(`(?ms)^resource "warden_role" "support" \{\n.*?^\}\n`)

// withRole is the example with its role replaced by block, for the steps
// after the first: they change the role alone.
func withRole(t *testing.T, example, block string) string {
	t.Helper()
	if n := len(roleBlock.FindAllString(example, -1)); n != 1 {
		t.Fatalf("the example has %d warden_role.support blocks, want 1", n)
	}
	return roleBlock.ReplaceAllLiteralString(example, block)
}

// The update step's role: description changed, a policy that doesn't exist
// yet added, skill and governed_only set; key_proof_only and metadata
// removed, so cleared.
const roleUpdated = `resource "warden_role" "support" {
  name           = "support-agent"
  description    = "Answers customers' questions and drafts replies with Claude."
  policies       = [warden_policy.claude_messages.name, "audit-read"]
  cred_spec_name = warden_credential_spec.anthropic.name
  provider_path  = warden_provider_mount.anthropic.mount_path
  skill          = "support-runbook"
  governed_only  = true
}
`

func TestAccRole(t *testing.T) {
	ns := acctest.Namespace(t)
	sys := func() *api.Sys { return acctest.ClientIn(t, ns).Sys() }
	read := func() (*api.Role, error) { return sys().ReadRoleWithContext(context.Background(), "support-agent") }
	// byHand changes the description with the client, as someone outside
	// Terraform would.
	byHand := func() error {
		_, err := sys().UpdateRoleWithContext(context.Background(), "support-agent",
			&api.RoleInput{Description: new("Changed by hand.")})
		return err
	}
	vars := config.Variables{"anthropic_api_key": config.StringVariable(anthropicKey)}
	example := acctest.ExampleIn(t, ns, "resources/warden_role/resource.tf")
	updated := withRole(t, example, roleUpdated)
	// The same, with the description changed again: an update to apply
	// after a change made with the client.
	again := strings.Replace(updated, "and drafts replies ", "", 1)

	created := []statecheck.StateCheck{
		statecheck.ExpectKnownValue(roleSupport, tfjsonpath.New("namespace"), knownvalue.Null()),
		statecheck.ExpectKnownValue(roleSupport, tfjsonpath.New("policies"),
			knownvalue.SetExact([]knownvalue.Check{knownvalue.StringExact("claude-messages")})),
		statecheck.ExpectKnownValue(roleSupport, tfjsonpath.New("provider_path"), knownvalue.StringExact("anthropic/")),
		statecheck.ExpectKnownValue(roleSupport, tfjsonpath.New("skill"), knownvalue.StringExact("")),
		statecheck.ExpectKnownValue(roleSupport, tfjsonpath.New("key_proof_only"), knownvalue.Bool(true)),
		statecheck.ExpectKnownValue(roleSupport, tfjsonpath.New("metadata"),
			knownvalue.MapExact(map[string]knownvalue.Check{"team": knownvalue.StringExact("support")})),
	}
	if acctest.CLISupportsIdentity(t) {
		created = append(created, statecheck.ExpectIdentity(roleSupport, map[string]knownvalue.Check{
			"namespace": knownvalue.StringExact(""),
			"name":      knownvalue.StringExact("support-agent"),
		}))
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			_, err := read()
			return acctest.Gone("role support-agent", err)
		},
		Steps: []resource.TestStep{
			// 1. The example: the role, with the mount, the spec and the policy
			// it names.
			{
				Config:            example,
				ConfigVariables:   vars,
				ConfigStateChecks: created,
				Check: func(*terraform.State) error {
					got, err := read()
					if err != nil || got.CredSpecName != "anthropic-support" || got.ProviderPath != "anthropic/" ||
						!got.KeyProofOnly || got.Metadata["team"] != "support" ||
						!slices.Equal(got.Policies, []string{"claude-messages"}) {
						return fmt.Errorf("Warden has %+v, %v", got, err)
					}
					return nil
				},
			},
			// 2. Changed and cleared: an update, not a replacement.
			{
				Config:          updated,
				ConfigVariables: vars,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(roleSupport, plancheck.ResourceActionUpdate),
				}},
				Check: func(*terraform.State) error {
					got, err := read()
					if err != nil || !strings.Contains(got.Description, "drafts replies") || got.Skill != "support-runbook" ||
						!got.GovernedOnly || got.KeyProofOnly || len(got.Metadata) != 0 ||
						!slices.Equal(got.Policies, []string{"audit-read", "claude-messages"}) {
						return fmt.Errorf("Warden has %+v, %v", got, err)
					}
					return nil
				},
			},
			// 3a. terraform import, by the name alone in the provider's
			// namespace, and with the empty namespace written out.
			{
				ResourceName:                         roleSupport,
				Config:                               updated,
				ConfigVariables:                      vars,
				ImportState:                          true,
				ImportStateId:                        "support-agent",
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "name",
			},
			{
				ResourceName:                         roleSupport,
				Config:                               updated,
				ConfigVariables:                      vars,
				ImportState:                          true,
				ImportStateId:                        "//support-agent",
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "name",
			},
			// 3b. An import block with the ID.
			{
				ResourceName:    roleSupport,
				Config:          updated,
				ConfigVariables: vars,
				ImportState:     true,
				ImportStateKind: resource.ImportBlockWithID,
				ImportStateId:   "support-agent",
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(roleSupport, plancheck.ResourceActionNoop),
				}},
			},
			// 3c. An import block with the identity: Terraform and OpenTofu
			// 1.12 and later.
			{
				ResourceName:    roleSupport,
				Config:          updated,
				ConfigVariables: vars,
				ImportState:     true,
				ImportStateKind: resource.ImportBlockWithResourceIdentity,
				SkipFunc:        acctest.CLIBelow("1.12.0"),
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(roleSupport, plancheck.ResourceActionNoop),
				}},
			},
			// 4. Drift: a description changed behind Terraform's back is put
			// back...
			{
				PreConfig: func() {
					if err := byHand(); err != nil {
						t.Fatal(err)
					}
				},
				Config:          updated,
				ConfigVariables: vars,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(roleSupport, plancheck.ResourceActionUpdate),
				}},
			},
			// ...and a role deleted behind its back is created again.
			{
				PreConfig: func() {
					if _, err := sys().DeleteRoleWithContext(context.Background(), "support-agent", ""); err != nil {
						t.Fatal(err)
					}
				},
				Config:          updated,
				ConfigVariables: vars,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(roleSupport, plancheck.ResourceActionCreate),
				}},
			},
			// 5. A change between the plan and the apply: the apply refuses to
			// write over what its plan didn't show...
			{
				Config:          again,
				ConfigVariables: vars,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(roleSupport, plancheck.ResourceActionUpdate),
					beforeApply(byHand),
				}},
				ExpectError: regexp.MustCompile(`Role support-agent changed since Terraform read it`),
			},
			// ...and the next apply, planned over it, writes.
			{
				Config:          again,
				ConfigVariables: vars,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(roleSupport, plancheck.ResourceActionUpdate),
				}},
				Check: func(*terraform.State) error {
					got, err := read()
					if err != nil || got.Description != "Answers customers' questions with Claude." {
						return fmt.Errorf("Warden has %+v, %v", got, err)
					}
					return nil
				},
			},
		},
	})
}

// Create never takes over a role it didn't make.
func TestAccRole_AlreadyExists(t *testing.T) {
	ns := acctest.Namespace(t)
	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			acctest.PreCheckSession(t)
			if _, err := acctest.ClientIn(t, ns).Sys().CreateRoleWithContext(context.Background(), "taken",
				&api.RoleInput{}); err != nil {
				t.Fatal(err)
			}
		},
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{{
			Config: acctest.ConfigIn(ns, `
resource "warden_role" "r" {
  name = "taken"
}
`),
			ExpectError: regexp.MustCompile(`Role taken already exists`),
		}},
	})
}

// What Warden would refuse, or store otherwise than sent, fails the plan. The
// wants are text, not patterns.
func TestAccRole_Validation(t *testing.T) {
	tests := []struct{ lines, want string }{
		{`name = "Warden-Ops"`, `the built-in roles'`},
		{`name = "-ops"`, `a name is letters`},
		{`name     = "ops"
  policies = ["Read-Only"]`, `Warden stores policy names in lower case; write "read-only"`},
		{`name     = "ops"
  policies = ["default-cbp"]`, `reserved for the built-in policies`},
		{`name     = "ops"
  policies = ["root"]`, `refuses to grant "root"`},
		{`name           = "ops"
  cred_spec_name = "-spec"`, `a name is letters`},
		{`name  = "ops"
  skill = "Support_Runbook"`, `a skill name is lower-case`},
		{`name          = "ops"
  provider_path = "anthropic"`, `Warden names a mount with a trailing slash: write "anthropic/"`},
		{`name        = "ops"
  description = "` + strings.Repeat("x", 1025) + `"`, `at most 1024`},
		{`name     = "ops"
  metadata = { "" = "x" }`, `between 1 and 128`},
	}
	steps := make([]resource.TestStep, 0, len(tests))
	for _, tt := range tests {
		steps = append(steps, resource.TestStep{
			Config: acctest.Config(strings.Replace(`
resource "warden_role" "r" {
  LINES
}
`, "LINES", tt.lines, 1)),
			PlanOnly: true,
			// Terraform wraps the message: a space matches any.
			ExpectError: regexp.MustCompile(strings.ReplaceAll(regexp.QuoteMeta(tt.want), " ", `\s+`)),
		})
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps:                    steps,
	})
}

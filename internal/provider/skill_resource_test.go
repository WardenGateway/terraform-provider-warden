package provider_test

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/WardenGateway/terraform-provider-warden/internal/acctest"
	"github.com/WardenGateway/terraform-provider-warden/internal/diags"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
	"github.com/stephnangue/warden/api"
)

const skill = "warden_skill.runbook"

// ownSkills claims names for the test's own skills. They are in the root,
// which no test owns, so a run that couldn't clean up leaves them there for
// the next one: ownSkills deletes them now, and again when the test ends,
// however it ends.
func ownSkills(t *testing.T, names ...string) {
	t.Helper()
	acctest.SkipUnlessAcc(t)
	// Signed in now: the test's context is canceled before cleanup runs.
	sys := acctest.Client(t).Sys()
	deleteAll := func(ctx context.Context) {
		for _, name := range names {
			if _, err := sys.DeleteSkillWithContext(ctx, name); err != nil && !diags.NotFound(err) {
				t.Errorf("deleting skill %s: %v", name, err)
			}
		}
	}
	deleteAll(t.Context())
	t.Cleanup(func() { deleteAll(context.WithoutCancel(t.Context())) })
}

// skillIs checks Warden's skill name against want, but for its times and
// version.
func skillIs(t *testing.T, name string, want api.Skill) resource.TestCheckFunc {
	return func(*terraform.State) error {
		got, err := acctest.Client(t).Sys().ReadSkillWithContext(context.Background(), name)
		if err != nil {
			return err
		}
		if got.Description != want.Description || got.Category != want.Category || got.Body != want.Body ||
			strings.Join(got.Requires, ",") != strings.Join(want.Requires, ",") || got.Upstream != want.Upstream ||
			got.Provider != want.Provider || got.Origin != "user" {
			return fmt.Errorf("Warden has %+v, want %+v", got, want)
		}
		return nil
	}
}

func TestAccSkill(t *testing.T) {
	ctx := context.Background()
	ownSkills(t, "deploy-runbook", "release-runbook")
	sys := func() *api.Sys { return acctest.Client(t).Sys() }
	runbook, err := os.ReadFile(acctest.ExamplePath(t, "resources/warden_skill/deploy-runbook.md"))
	if err != nil {
		t.Fatal(err)
	}
	example := acctest.Example(t, "resources/warden_skill/resource.tf")
	guide := acctest.Config(`
resource "warden_skill" "runbook" {
  name          = "deploy-runbook"
  description   = "Deploy to AWS through Warden."
  category      = "provider-guide"
  provider_type = "aws"
  upstream      = "AWS"
  requires      = ["troubleshooting", "aws"]
  body          = <<-EOT
    # Deploy to AWS

    Call AWS through Warden's aws provider, as the role deployer.
  EOT
}
`)
	// The optional fields left out: cleared.
	cleared := acctest.Config(`
resource "warden_skill" "runbook" {
  name        = "deploy-runbook"
  description = "Deploy through Warden."
  category    = "custom"
  body        = "# Deploy\n"
}
`)
	renamed := strings.Replace(cleared, `"deploy-runbook"`, `"release-runbook"`, 1)

	created := []statecheck.StateCheck{
		statecheck.ExpectKnownValue(skill, tfjsonpath.New("name"), knownvalue.StringExact("deploy-runbook")),
		statecheck.ExpectKnownValue(skill, tfjsonpath.New("category"), knownvalue.StringExact("custom")),
		statecheck.ExpectKnownValue(skill, tfjsonpath.New("body"), knownvalue.StringExact(string(runbook))),
		statecheck.ExpectKnownValue(skill, tfjsonpath.New("requires"),
			knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("troubleshooting")})),
		statecheck.ExpectKnownValue(skill, tfjsonpath.New("upstream"), knownvalue.StringExact("")),
		statecheck.ExpectKnownValue(skill, tfjsonpath.New("provider_type"), knownvalue.StringExact("")),
		statecheck.ExpectKnownValue(skill, tfjsonpath.New("origin"), knownvalue.StringExact("user")),
	}
	if acctest.CLISupportsIdentity(t) {
		created = append(created, statecheck.ExpectIdentity(skill, map[string]knownvalue.Check{
			"name": knownvalue.StringExact("deploy-runbook"),
		}))
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			for _, name := range []string{"deploy-runbook", "release-runbook"} {
				_, err := sys().ReadSkillWithContext(ctx, name)
				if err := acctest.Gone("skill "+name, err); err != nil {
					return err
				}
			}
			return nil
		},
		Steps: []resource.TestStep{
			// 1. The example.
			{
				Config:            example,
				ConfigStateChecks: created,
				Check: skillIs(t, "deploy-runbook", api.Skill{
					Description: "Ship a release of a service through Warden, as the role deployer.",
					Category:    "custom", Body: string(runbook), Requires: []string{"troubleshooting"},
				}),
			},
			// 2. Import by ID, import block, identity.
			{
				ResourceName:                         skill,
				Config:                               example,
				ImportState:                          true,
				ImportStateId:                        "deploy-runbook",
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "name",
			},
			{
				ResourceName:    skill,
				Config:          example,
				ImportState:     true,
				ImportStateKind: resource.ImportBlockWithID,
				ImportStateId:   "deploy-runbook",
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(skill, plancheck.ResourceActionNoop),
				}},
			},
			{
				ResourceName:    skill,
				Config:          example,
				ImportState:     true,
				ImportStateKind: resource.ImportBlockWithResourceIdentity,
				SkipFunc:        acctest.CLIBelow("1.12.0"),
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(skill, plancheck.ResourceActionNoop),
				}},
			},
			// 3. Every field changed, in place.
			{
				Config: guide,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(skill, plancheck.ResourceActionUpdate),
				}},
				Check: skillIs(t, "deploy-runbook", api.Skill{
					Description: "Deploy to AWS through Warden.", Category: "provider-guide",
					Body:     "# Deploy to AWS\n\nCall AWS through Warden's aws provider, as the role deployer.\n",
					Requires: []string{"troubleshooting", "aws"}, Upstream: "AWS", Provider: "aws",
				}),
			},
			// 4. What the configuration leaves out is cleared.
			{
				Config: cleared,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(skill, plancheck.ResourceActionUpdate),
				}},
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(skill, tfjsonpath.New("requires"), knownvalue.ListExact(nil)),
				},
				Check: skillIs(t, "deploy-runbook", api.Skill{
					Description: "Deploy through Warden.", Category: "custom", Body: "# Deploy\n",
				}),
			},
			// 5. Drift: a body written with the client is put back.
			{
				PreConfig: func() {
					if _, err := sys().UpdateSkillWithContext(ctx, "deploy-runbook",
						&api.SkillInput{Body: new("# Edited by hand\n")}); err != nil {
						t.Fatal(err)
					}
				},
				Config: cleared,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(skill, plancheck.ResourceActionUpdate),
				}},
				Check: skillIs(t, "deploy-runbook", api.Skill{
					Description: "Deploy through Warden.", Category: "custom", Body: "# Deploy\n",
				}),
			},
			// 6. Deleted with the client: made again.
			{
				PreConfig: func() {
					if _, err := sys().DeleteSkillWithContext(ctx, "deploy-runbook"); err != nil {
						t.Fatal(err)
					}
				},
				Config: cleared,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(skill, plancheck.ResourceActionCreate),
				}},
			},
			// 7. A new name replaces the skill.
			{
				Config: renamed,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(skill, plancheck.ResourceActionDestroyBeforeCreate),
				}},
				Check: func(s *terraform.State) error {
					_, err := sys().ReadSkillWithContext(ctx, "deploy-runbook")
					if err := acctest.Gone("skill deploy-runbook", err); err != nil {
						return err
					}
					return skillIs(t, "release-runbook", api.Skill{
						Description: "Deploy through Warden.", Category: "custom", Body: "# Deploy\n",
					})(s)
				},
			},
			// 8. Deleted with the client at the end: the destroy that ends
			// the test doesn't refresh, so its delete finds nothing, which
			// is what destroying asks.
			{
				Config: renamed,
				Check: func(*terraform.State) error {
					_, err := sys().DeleteSkillWithContext(ctx, "release-runbook")
					return err
				},
				ExpectNonEmptyPlan: true,
			},
		},
	})
}

// Creating a skill that exists, such as one Warden seeded, fails: Terraform
// doesn't take over what it didn't make.
func TestAccSkill_AlreadyExists(t *testing.T) {
	ownSkills(t, "acc-taken")
	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			acctest.PreCheckSession(t)
			if _, err := acctest.Client(t).Sys().CreateSkillWithContext(context.Background(), "acc-taken",
				&api.SkillInput{Description: new("Made by hand."), Category: new("custom"), Body: new("# Hand\n")}); err != nil {
				t.Fatal(err)
			}
		},
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{{
			Config: acctest.Config(`
resource "warden_skill" "runbook" {
  name        = "acc-taken"
  description = "Made by Terraform."
  category    = "custom"
  body        = "# Terraform\n"
}
`),
			ExpectError: regexp.MustCompile(`Skill acc-taken already exists(.|\n)*exists in Warden(.|\n)*` +
				`terraform import warden_skill.<name> acc-taken`),
		}},
	})
}

// From a provider in a child namespace, a skill is refused before any
// request, with what to do: the plan, an import and a destroy.
func TestAccSkill_RootOnly(t *testing.T) {
	ns := acctest.Namespace(t)
	ownSkills(t, "acc-root-only")
	hcl := `
resource "warden_skill" "runbook" {
  name        = "acc-root-only"
  description = "Managed from the root."
  category    = "custom"
  body        = "# Root\n"
}
`
	inRoot, inChild := acctest.Config(hcl), acctest.ConfigIn(ns, hcl)
	refused := regexp.MustCompile(`warden_skill is managed from the root namespace(.|\n)*This provider's\s+namespace\s+is\s+` +
		regexp.QuoteMeta(ns))
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			// The plan, before anything exists.
			{Config: inChild, PlanOnly: true, ExpectError: refused},
			// An import.
			{
				ResourceName:  skill,
				Config:        inChild,
				ImportState:   true,
				ImportStateId: "acc-root-only",
				ExpectError:   refused,
			},
			{Config: inRoot},
			// A plan, the skill in the state.
			{Config: inChild, ExpectError: refused},
			// A destroy.
			{Config: inChild, Destroy: true, ExpectError: refused},
			// Nothing changed.
			{Config: inRoot, PlanOnly: true},
		},
	})
}

// A destroy that doesn't refresh first comes to the delete, which refuses
// too.
func TestAccSkill_RootOnlyNoRefresh(t *testing.T) {
	ns := acctest.Namespace(t)
	ownSkills(t, "acc-root-only-no-refresh")
	hcl := `
resource "warden_skill" "runbook" {
  name        = "acc-root-only-no-refresh"
  description = "Managed from the root."
  category    = "custom"
  body        = "# Root\n"
}
`
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		AdditionalCLIOptions:     &resource.AdditionalCLIOptions{Plan: resource.PlanOptions{NoRefresh: true}},
		Steps: []resource.TestStep{
			{Config: acctest.Config(hcl)},
			{
				Config:      acctest.ConfigIn(ns, hcl),
				Destroy:     true,
				ExpectError: regexp.MustCompile(`warden_skill is managed from the root namespace`),
			},
			{Config: acctest.Config(hcl), PlanOnly: true},
		},
	})
}

// What Warden would refuse fails the plan. The wants are text, not
// patterns.
func TestAccSkill_Validation(t *testing.T) {
	long := func(n int) string { return strings.Repeat("a", n) }
	requires33 := make([]string, 33)
	for i := range requires33 {
		requires33[i] = fmt.Sprintf("%q", fmt.Sprintf("skill-%d", i))
	}
	tests := []struct{ lines, want string }{
		{`name = "Deploy"`, `a skill name is lower-case letters and digits, joined by single hyphens`},
		{`name = "deploy--runbook"`, `a skill name is lower-case letters and digits, joined by single hyphens`},
		{fmt.Sprintf(`name = %q`, long(65)), `at most 64 characters`},
		{`description = ""`, `string length must be between 1 and 1024, got: 0`},
		{fmt.Sprintf(`description = %q`, long(1025)), `string length must be between 1 and 1024, got: 1025`},
		{`category = "runbook"`, `value must be one of: ["agent-flow" "shared" "provider-guide" "troubleshooting" "custom"]`},
		{`body = ""`, `string length must be between 1 and 262144, got: 0`},
		{fmt.Sprintf(`body = %q`, long(256*1024+1)), `string length must be between 1 and 262144, got: 262145`},
		{`requires = [` + strings.Join(requires33, ", ") + `]`, `list must contain at most 32 elements, got: 33`},
		{`requires = ["Troubleshooting"]`, `a skill name is lower-case letters and digits, joined by single hyphens`},
		{fmt.Sprintf(`upstream = %q`, long(257)), `string length must be at most 256, got: 257`},
		{fmt.Sprintf(`provider_type = %q`, long(65)), `string length must be at most 64, got: 65`},
		{`category = "provider-guide"`, `A provider-guide skill guides a provider type: set provider_type to it`},
		{"category = \"provider-guide\"\n  provider_type = \"\"", `A provider-guide skill guides a provider type`},
	}
	steps := make([]resource.TestStep, 0, len(tests))
	for _, tt := range tests {
		// Each row's lines win over the valid skill's: HCL refuses an
		// attribute set twice.
		attrs := map[string]string{
			"name": `"acc-validation"`, "description": `"Valid."`, "category": `"custom"`, "body": `"# Valid\n"`,
		}
		for _, line := range strings.Split(tt.lines, "\n") {
			delete(attrs, strings.TrimSpace(strings.SplitN(line, "=", 2)[0]))
		}
		var b strings.Builder
		for _, k := range []string{"name", "description", "category", "body"} {
			if v, ok := attrs[k]; ok {
				fmt.Fprintf(&b, "  %s = %s\n", k, v)
			}
		}
		steps = append(steps, resource.TestStep{
			Config:   acctest.Config("resource \"warden_skill\" \"runbook\" {\n" + b.String() + "  " + tt.lines + "\n}\n"),
			PlanOnly: true,
			// Terraform wraps the message: a space matches any.
			ExpectError: regexp.MustCompile(strings.ReplaceAll(regexp.QuoteMeta(tt.want), " ", `\s+`)),
		})
	}
	// An import ID that names no skill fails before any request.
	for id, want := range map[string]string{
		"Deploy":                 `warden_skill imports a skill by its name, such as deploy-runbook. "Deploy" can't be used: a skill name is`,
		"team-a//deploy-runbook": `it names namespace "team-a", and this object is global, in no namespace.`,
	} {
		steps = append(steps, resource.TestStep{
			ResourceName:  skill,
			Config:        acctest.Config("resource \"warden_skill\" \"runbook\" {\n  name = \"acc-validation\"\n  description = \"Valid.\"\n  category = \"custom\"\n  body = \"# Valid\\n\"\n}\n"),
			ImportState:   true,
			ImportStateId: id,
			ExpectError:   regexp.MustCompile(strings.ReplaceAll(regexp.QuoteMeta(want), " ", `\s+`)),
		})
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps:                    steps,
	})
}

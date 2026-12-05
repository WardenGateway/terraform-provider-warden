package provider_test

import (
	"context"
	"fmt"
	"maps"
	"regexp"
	"slices"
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
	groupSupport  = "warden_group.support_agents"
	groupPilot    = "warden_group.sales_pilot"
	groupOfRecord = "warden_group.support_of_record"
)

// pilotBlock is the example's sales pilot.
var pilotBlock = regexp.MustCompile(`(?ms)^resource "warden_group" "sales_pilot" \{\n.*?^\}\n`)

// withPilot is the example with its sales pilot replaced by block, for the
// steps after the first: they change the pilot alone.
func withPilot(t *testing.T, example, block string) string {
	t.Helper()
	if n := len(pilotBlock.FindAllString(example, -1)); n != 1 {
		t.Fatalf("the example has %d warden_group.sales_pilot blocks, want 1", n)
	}
	return pilotBlock.ReplaceAllLiteralString(example, block)
}

// The update step's pilot: a description, one rule of two values, another
// end, to a fraction of a second; metadata removed, so cleared.
const pilotUpdated = `resource "warden_group" "sales_pilot" {
  name        = "sales-pilot"
  type        = "virtual"
  description = "The sales assistants, trying the support role."
  roles       = [warden_role.support.name]
  valid_until = "2027-09-30T23:59:59.5Z"
  rules = [
    {
      mount    = [warden_auth_spiffe.mesh.mount_path]
      workload = ["/sales/assistant", "/sales/*"]
    },
  ]
}
`

// The last step's pilot: a static group, which replaces the virtual one.
const pilotStatic = `resource "warden_group" "sales_pilot" {
  name  = "sales-pilot"
  type  = "static"
  roles = [warden_role.support.name]
}
`

func TestAccGroup(t *testing.T) {
	ns := acctest.Namespace(t)
	ctx := context.Background()
	sys := func() *api.Sys { return acctest.ClientIn(t, ns).Sys() }
	read := func(name string) (*api.Group, error) { return sys().ReadGroupWithContext(ctx, name, "") }
	// byHand changes the pilot's description with the client, as someone
	// outside Terraform would.
	byHand := func() error {
		_, err := sys().UpdateGroupWithContext(ctx, "sales-pilot",
			&api.GroupInput{Type: "virtual", Description: new("Changed by hand.")})
		return err
	}
	example := acctest.ExampleIn(t, ns, "resources/warden_group/resource.tf")
	updated := withPilot(t, example, pilotUpdated)
	// The same, with the description changed again and the end removed, so
	// cleared: an update to apply after a change made with the client.
	again := strings.Replace(strings.Replace(updated, ", trying the support role", "", 1),
		"  valid_until = \"2027-09-30T23:59:59.5Z\"\n", "", 1)
	static := withPilot(t, example, pilotStatic)

	rule := func(selectors map[string]string) knownvalue.Check {
		checks := map[string]knownvalue.Check{}
		for k, v := range selectors {
			checks[k] = knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact(v)})
		}
		return knownvalue.MapExact(checks)
	}
	created := []statecheck.StateCheck{
		statecheck.ExpectKnownValue(groupSupport, tfjsonpath.New("namespace"), knownvalue.Null()),
		statecheck.ExpectKnownValue(groupSupport, tfjsonpath.New("namespace_path"), knownvalue.StringExact(ns)),
		statecheck.ExpectKnownValue(groupSupport, tfjsonpath.New("id"), knownvalue.NotNull()),
		statecheck.ExpectKnownValue(groupSupport, tfjsonpath.New("roles"),
			knownvalue.SetExact([]knownvalue.Check{knownvalue.StringExact("support-agent")})),
		statecheck.ExpectKnownValue(groupSupport, tfjsonpath.New("members"), knownvalue.SetExact(nil)),
		statecheck.ExpectKnownValue(groupSupport, tfjsonpath.New("valid_until"), knownvalue.Null()),
		statecheck.ExpectKnownValue(groupSupport, tfjsonpath.New("metadata"), knownvalue.MapExact(nil)),
		statecheck.ExpectKnownValue(groupPilot, tfjsonpath.New("valid_until"),
			knownvalue.StringExact("2027-06-30T23:59:59Z")),
		statecheck.ExpectKnownValue(groupPilot, tfjsonpath.New("rules"), knownvalue.ListExact([]knownvalue.Check{
			rule(map[string]string{"mount": "auth/spiffe/", "trust_domain": "prod.acme.com", "workload": "/sales/assistant"}),
			rule(map[string]string{"mount": "auth/spiffe/", "trust_domain": "staging.acme.com", "workload": "/sales/*"}),
		})),
		statecheck.ExpectKnownValue(groupOfRecord, tfjsonpath.New("rules"), knownvalue.Null()),
		statecheck.ExpectKnownValue(groupOfRecord, tfjsonpath.New("members"), knownvalue.SetExact([]knownvalue.Check{
			knownvalue.ObjectExact(map[string]knownvalue.Check{
				"entity": knownvalue.StringExact("triage-agent"),
				"until":  knownvalue.Null(),
			}),
			knownvalue.ObjectExact(map[string]knownvalue.Check{
				"entity": knownvalue.StringExact("translator-agent"),
				"until":  knownvalue.StringExact("2028-12-31T23:59:59Z"),
			}),
		})),
	}
	if acctest.CLISupportsIdentity(t) {
		created = append(created, statecheck.ExpectIdentity(groupPilot, map[string]knownvalue.Check{
			"namespace": knownvalue.StringExact(""),
			"name":      knownvalue.StringExact("sales-pilot"),
		}))
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			for _, name := range []string{"support-agents", "sales-pilot", "support-agents-of-record"} {
				if _, err := read(name); acctest.Gone("group "+name, err) != nil {
					return acctest.Gone("group "+name, err)
				}
			}
			return nil
		},
		Steps: []resource.TestStep{
			// 1. The example: two virtual groups and a static one, with the
			// mount, the role and the entities they name.
			{
				Config: example,
				// Known at plan, so an entity's sponsor can name it.
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectKnownValue(groupSupport, tfjsonpath.New("namespace_path"), knownvalue.StringExact(ns)),
				}},
				ConfigStateChecks: created,
				Check: func(*terraform.State) error {
					got, err := read("sales-pilot")
					if err != nil || got.Type != "virtual" || got.ValidUntil != "2027-06-30T23:59:59Z" ||
						got.Metadata["ticket"] != "OPS-1234" || !slices.Equal(got.Roles, []string{"support-agent"}) ||
						len(got.Rules) != 2 || !slices.Equal(got.Rules[1]["workload"], []string{"/sales/*"}) {
						return fmt.Errorf("Warden has %+v, %v", got, err)
					}
					got, err = read("support-agents-of-record")
					if err != nil || got.Type != "static" || len(got.Rules) != 0 || len(got.Members) != 2 {
						return fmt.Errorf("Warden has %+v, %v", got, err)
					}
					until := map[string]string{}
					for _, m := range got.Members {
						until[m.Name] = m.Until
					}
					if want := map[string]string{"triage-agent": "", "translator-agent": "2028-12-31T23:59:59Z"}; !maps.Equal(until, want) {
						return fmt.Errorf("Warden has members %v, want %v", until, want)
					}
					return nil
				},
			},
			// 2. Changed and cleared: an update, not a replacement.
			{
				Config: updated,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(groupPilot, plancheck.ResourceActionUpdate),
				}},
				Check: func(*terraform.State) error {
					want := map[string][]string{"mount": {"auth/spiffe/"}, "workload": {"/sales/assistant", "/sales/*"}}
					got, err := read("sales-pilot")
					if err != nil || !strings.Contains(got.Description, "trying") || len(got.Metadata) != 0 ||
						got.ValidUntil != "2027-09-30T23:59:59.5Z" || len(got.Rules) != 1 ||
						!maps.EqualFunc(got.Rules[0], want, slices.Equal) {
						return fmt.Errorf("Warden has %+v, %v", got, err)
					}
					return nil
				},
			},
			// 3a. terraform import, by the name alone in the provider's
			// namespace, and with the empty namespace written out.
			{
				ResourceName:                         groupPilot,
				Config:                               updated,
				ImportState:                          true,
				ImportStateId:                        "sales-pilot",
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "name",
			},
			{
				ResourceName:                         groupSupport,
				Config:                               updated,
				ImportState:                          true,
				ImportStateId:                        "//support-agents",
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "name",
			},
			// 3b. An import block with the ID.
			{
				ResourceName:    groupPilot,
				Config:          updated,
				ImportState:     true,
				ImportStateKind: resource.ImportBlockWithID,
				ImportStateId:   "sales-pilot",
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(groupPilot, plancheck.ResourceActionNoop),
				}},
			},
			// 3c. An import block with the identity: Terraform and OpenTofu
			// 1.12 and later.
			{
				ResourceName:    groupPilot,
				Config:          updated,
				ImportState:     true,
				ImportStateKind: resource.ImportBlockWithResourceIdentity,
				SkipFunc:        acctest.CLIBelow("1.12.0"),
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(groupPilot, plancheck.ResourceActionNoop),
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
				Config: updated,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(groupPilot, plancheck.ResourceActionUpdate),
				}},
			},
			// ...and a group deleted behind its back is created again.
			{
				PreConfig: func() {
					if _, err := sys().DeleteGroupWithContext(ctx, "sales-pilot", "virtual", "", false); err != nil {
						t.Fatal(err)
					}
				},
				Config: updated,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(groupPilot, plancheck.ResourceActionCreate),
				}},
			},
			// 5. A change between the plan and the apply: the apply refuses to
			// write over what its plan didn't show...
			{
				Config: again,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(groupPilot, plancheck.ResourceActionUpdate),
					beforeApply(byHand),
				}},
				ExpectError: regexp.MustCompile(`Group sales-pilot changed since Terraform read it`),
			},
			// ...and the next apply, planned over it, writes.
			{
				Config: again,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(groupPilot, plancheck.ResourceActionUpdate),
				}},
				Check: func(*terraform.State) error {
					got, err := read("sales-pilot")
					if err != nil || got.Description != "The sales assistants." || got.ValidUntil != "" {
						return fmt.Errorf("Warden has %+v, %v", got, err)
					}
					return nil
				},
			},
			// 6. Another type replaces the group: the delete names the old
			// type, as Warden requires.
			{
				Config: static,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(groupPilot, plancheck.ResourceActionReplace),
				}},
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(groupPilot, tfjsonpath.New("rules"), knownvalue.Null()),
					statecheck.ExpectKnownValue(groupPilot, tfjsonpath.New("members"), knownvalue.SetExact(nil)),
				},
				Check: func(*terraform.State) error {
					got, err := read("sales-pilot")
					if err != nil || got.Type != "static" || len(got.Rules) != 0 || got.ValidUntil != "" {
						return fmt.Errorf("Warden has %+v, %v", got, err)
					}
					return nil
				},
			},
		},
	})
}

// A namespace known only at apply: namespace_path is unknown at plan, and
// the apply gives it.
func TestAccGroup_NamespaceKnownAtApply(t *testing.T) {
	ns := acctest.Namespace(t)
	const team = "warden_group.team"
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{{
			Config: acctest.Config(fmt.Sprintf(`
resource "terraform_data" "ns" {
  input = %q
}

resource "warden_group" "team" {
  namespace = terraform_data.ns.output
  name      = "platform-team"
  type      = "static"
}
`, ns)),
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectUnknownValue(team, tfjsonpath.New("namespace_path")),
			}},
			ConfigStateChecks: []statecheck.StateCheck{
				statecheck.ExpectKnownValue(team, tfjsonpath.New("namespace_path"), knownvalue.StringExact(ns)),
			},
		}},
	})
}

// Create never takes over a group it didn't make, whatever its type.
func TestAccGroup_AlreadyExists(t *testing.T) {
	ns := acctest.Namespace(t)
	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			acctest.PreCheckSession(t)
			if _, err := acctest.ClientIn(t, ns).Sys().CreateGroupWithContext(context.Background(), "taken",
				&api.GroupInput{Type: "static"}); err != nil {
				t.Fatal(err)
			}
		},
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{{
			Config: acctest.ConfigIn(ns, `
resource "warden_group" "g" {
  name  = "taken"
  type  = "virtual"
  rules = [{ mount = ["auth/spiffe/"] }]
}
`),
			ExpectError: regexp.MustCompile(`Group taken already exists`),
		}},
	})
}

// What Warden would refuse, or store otherwise than sent, fails the plan. The
// wants are text, not patterns.
func TestAccGroup_Validation(t *testing.T) {
	virtual := `name = "g"
  type = "virtual"
`
	static := `name = "g"
  type = "static"
`
	tests := []struct{ lines, want string }{
		{`name = "-g"
  type = "virtual"`, `a name is letters`},
		{`name = "g"
  type = "dynamic"`, `value must be one of`},
		{virtual, `A virtual group's members are the callers its rules match`},
		{virtual + `rules = []`, `list must contain at least 1 elements`},
		{virtual + `rules = [` + strings.Repeat(`{ mount = ["auth/ci/"] },`, 17) + `]`,
			`list must contain at least 1 elements and at most 16 elements, got: 17`},
		{virtual + `rules = [{ team = ["x"] }]`, `Warden refuses a rule without one`},
		{virtual + `rules = [{ mount = ["auth/ci"] }]`, `write "auth/ci/"`},
		{virtual + `rules = [{ mount = ["ci/"] }]`, `Warden names an auth mount auth/<path>/, such as "auth/ci/"`},
		{virtual + `rules = [{ mount = ["auth/ci/"], Team = ["x"] }]`, `a fact name is 1 to 64 lower-case letters`},
		{virtual + `rules = [{ mount = ["auth/ci/"], team = [] }]`, `list must contain at least 1 elements`},
		{virtual + `rules = [{ mount = ["auth/ci/"], team = [""] }]`, `string length must be between 1 and 1024`},
		{virtual + `rules   = [{ mount = ["auth/ci/"] }]
  members = []`, `A virtual group lists no members`},
		{virtual + `rules = [{ mount = ["auth/ci/"] }]
  roles = ["warden-root"]`, `only a group the server's bootstrap block declares grants "warden-root"`},
		{virtual + `rules       = [{ mount = ["auth/ci/"] }]
  valid_until = "2027-06-30T23:59:59+02:00"`, `Warden stores times in UTC; write "2027-06-30T21:59:59Z"`},
		{virtual + `rules       = [{ mount = ["auth/ci/"] }]
  valid_until = "2027-06-30T23:59:59.500Z"`, `Warden writes this time "2027-06-30T23:59:59.5Z"`},
		{static + `rules = [{ mount = ["auth/ci/"] }]`, `A static group has no rules`},
		{static + `members = [{ entity = "billing-agent" }, { entity = "billing-agent", until = "2027-01-31T00:00:00Z" }]`,
			`Entity billing-agent is listed twice`},
		{static + `members = [{ entity = "billing-agent", until = "2027-01-31" }]`,
			`a time is written in RFC 3339`},
		{static + `members = [{ entity = "billing-agent", until = "2020-01-31T00:00:00Z" }]`,
			`ended on 2020-01-31T00:00:00Z, and Warden drops it at the group's next write, which this plan makes`},
		{static + `description = "` + strings.Repeat("x", 1025) + `"`, `at most 1024`},
	}
	steps := make([]resource.TestStep, 0, len(tests))
	for _, tt := range tests {
		steps = append(steps, resource.TestStep{
			Config: acctest.Config(strings.Replace(`
resource "warden_group" "g" {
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

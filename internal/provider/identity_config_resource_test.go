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

const identityConfig = "warden_identity_config.this"

// configBlock is the example's identity config.
var configBlock = regexp.MustCompile(`(?ms)^resource "warden_identity_config" "this" \{\n.*?^\}\n`)

// withConfig is the example with its identity config replaced by block, ""
// to remove it.
func withConfig(t *testing.T, example, block string) string {
	t.Helper()
	if n := len(configBlock.FindAllString(example, -1)); n != 1 {
		t.Fatalf("the example has %d warden_identity_config.this blocks, want 1", n)
	}
	return configBlock.ReplaceAllLiteralString(example, block)
}

func TestAccIdentityConfig(t *testing.T) {
	ns := acctest.Namespace(t)
	ctx := context.Background()
	// The example's settings are in its own namespace, team-a.
	sys := func() *api.Sys { return acctest.ClientIn(t, ns+"/team-a").Sys() }
	read := func() (*api.IdentityConfig, error) { return sys().ReadIdentityConfigWithContext(ctx) }
	accessor := func(path string) (string, error) {
		got, err := sys().AuthInfoWithContext(ctx, path)
		if err != nil {
			return "", err
		}
		return got.Accessor, nil
	}
	example := acctest.ExampleIn(t, ns, "resources/warden_identity_config/resource.tf")
	// Deny kept, the exempt mount and auto_auth_path left out: cleared.
	cleared := withConfig(t, example, `resource "warden_identity_config" "this" {
  namespace       = warden_namespace.team.path
  unknown_aliases = "deny"
}
`)
	removed := withConfig(t, example, "")

	created := []statecheck.StateCheck{
		statecheck.ExpectKnownValue(identityConfig, tfjsonpath.New("namespace"), knownvalue.StringExact("team-a")),
		statecheck.ExpectKnownValue(identityConfig, tfjsonpath.New("unknown_aliases"), knownvalue.StringExact("deny")),
		statecheck.ExpectKnownValue(identityConfig, tfjsonpath.New("exempt_mounts"),
			knownvalue.SetExact([]knownvalue.Check{knownvalue.StringExact("auth/builders/")})),
		statecheck.ExpectKnownValue(identityConfig, tfjsonpath.New("auto_auth_path"), knownvalue.StringExact("auth/spiffe/")),
	}
	if acctest.CLISupportsIdentity(t) {
		created = append(created, statecheck.ExpectIdentity(identityConfig, map[string]knownvalue.Check{
			"namespace": knownvalue.StringExact("team-a"),
		}))
	}
	// names checks that Warden's settings name the mounts now at their paths.
	names := func(*terraform.State) error {
		got, err := read()
		if err != nil {
			return err
		}
		builders, err := accessor("builders")
		if err != nil {
			return err
		}
		spiffe, err := accessor("spiffe")
		if err != nil {
			return err
		}
		if len(got.ExemptMounts) != 1 || got.ExemptMounts[0].MountAccessor != builders ||
			got.ExemptMounts[0].Mount != "auth/builders/" || got.AutoAuthMountAccessor != spiffe {
			return fmt.Errorf("Warden has %+v; the mounts are %s and %s", got, builders, spiffe)
		}
		return nil
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			// 1. The example: deny, an exempt mount and auto_auth_path, in
			// the namespace it makes.
			{
				Config:            example,
				ConfigStateChecks: created,
				Check: func(s *terraform.State) error {
					got, err := read()
					if err != nil || got.UnknownAliases != "deny" || got.AutoAuthPath != "auth/spiffe/" {
						return fmt.Errorf("Warden has %+v, %v", got, err)
					}
					return names(s)
				},
			},
			// 2a. terraform import, by the namespace.
			{
				ResourceName:                         identityConfig,
				Config:                               example,
				ImportState:                          true,
				ImportStateId:                        "team-a//",
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "namespace",
			},
			// 2b. An import block with the ID.
			{
				ResourceName:    identityConfig,
				Config:          example,
				ImportState:     true,
				ImportStateKind: resource.ImportBlockWithID,
				ImportStateId:   "team-a//",
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(identityConfig, plancheck.ResourceActionNoop),
				}},
			},
			// 2c. An import block with the identity: Terraform and OpenTofu
			// 1.12 and later.
			{
				ResourceName:    identityConfig,
				Config:          example,
				ImportState:     true,
				ImportStateKind: resource.ImportBlockWithResourceIdentity,
				SkipFunc:        acctest.CLIBelow("1.12.0"),
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(identityConfig, plancheck.ResourceActionNoop),
				}},
			},
			// 3. Drift: a setting changed with the client is put back.
			{
				PreConfig: func() {
					if _, err := sys().WriteIdentityConfigWithContext(ctx,
						&api.IdentityConfigInput{UnknownAliases: "observe"}); err != nil {
						t.Fatal(err)
					}
				},
				Config: example,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(identityConfig, plancheck.ResourceActionUpdate),
				}},
			},
			// 4. The namespace deleted with the client takes the settings
			// with it: they are made again, in the namespace made again.
			{
				PreConfig: func() { deleteAndWait(t, acctest.ClientIn(t, ns).Sys(), "team-a") },
				Config:    example,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(identityConfig, plancheck.ResourceActionCreate),
				}},
				Check: names,
			},
			// 5. A mount replaced at the same path: the plan can't see that
			// the setting will name nothing, so the next one is a diff, whose
			// apply names the new mount. The auto_auth_path mount first...
			{
				Config:             example,
				Taint:              []string{"warden_auth_spiffe.mesh"},
				ExpectNonEmptyPlan: true,
			},
			{
				Config: example,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(identityConfig, plancheck.ResourceActionUpdate),
				}},
				Check: names,
			},
			// ...then the exempt one.
			{
				Config:             example,
				Taint:              []string{"warden_auth_cert.builders"},
				ExpectNonEmptyPlan: true,
			},
			{
				Config: example,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(identityConfig, plancheck.ResourceActionUpdate),
				}},
				Check: names,
			},
			// 6. What the configuration leaves out is cleared.
			{
				Config: cleared,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(identityConfig, plancheck.ResourceActionUpdate),
				}},
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(identityConfig, tfjsonpath.New("exempt_mounts"), knownvalue.SetExact(nil)),
					statecheck.ExpectKnownValue(identityConfig, tfjsonpath.New("auto_auth_path"), knownvalue.StringExact("")),
				},
				Check: func(*terraform.State) error {
					got, err := read()
					if err != nil || got.UnknownAliases != "deny" || len(got.ExemptMounts) != 0 || got.AutoAuthPath != "" {
						return fmt.Errorf("Warden has %+v, %v", got, err)
					}
					return nil
				},
			},
			// 7. Destroyed: the defaults again.
			{
				Config: removed,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(identityConfig, plancheck.ResourceActionDestroy),
				}},
				Check: func(*terraform.State) error {
					got, err := read()
					if err != nil || got.UnknownAliases != "observe" || len(got.ExemptMounts) != 0 || got.AutoAuthPath != "" {
						return fmt.Errorf("Warden has %+v, %v; want the defaults", got, err)
					}
					return nil
				},
			},
		},
	})
}

// The provider's own namespace, with every setting left out: the defaults,
// imported by //, or by an identity that leaves the namespace out.
func TestAccIdentityConfig_ProviderNamespace(t *testing.T) {
	ns := acctest.Namespace(t)
	sys := func() *api.Sys { return acctest.ClientIn(t, ns).Sys() }
	config := acctest.ConfigIn(ns, `
resource "warden_identity_config" "this" {}
`)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			got, err := sys().ReadIdentityConfigWithContext(context.Background())
			if err != nil || got.UnknownAliases != "observe" {
				return fmt.Errorf("Warden has %+v, %v; want the defaults", got, err)
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: config,
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(identityConfig, tfjsonpath.New("namespace"), knownvalue.Null()),
					statecheck.ExpectKnownValue(identityConfig, tfjsonpath.New("unknown_aliases"), knownvalue.StringExact("observe")),
					statecheck.ExpectKnownValue(identityConfig, tfjsonpath.New("exempt_mounts"), knownvalue.SetExact(nil)),
					statecheck.ExpectKnownValue(identityConfig, tfjsonpath.New("auto_auth_path"), knownvalue.StringExact("")),
				},
			},
			{
				ResourceName:    identityConfig,
				Config:          config,
				ImportState:     true,
				ImportStateKind: resource.ImportBlockWithID,
				ImportStateId:   "//",
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(identityConfig, plancheck.ResourceActionNoop),
				}},
			},
			{
				ResourceName:    identityConfig,
				Config:          config,
				ImportState:     true,
				ImportStateKind: resource.ImportBlockWithResourceIdentity,
				SkipFunc:        acctest.CLIBelow("1.12.0"),
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(identityConfig, plancheck.ResourceActionNoop),
				}},
			},
			// An ID with something after the namespace names no config.
			{
				ResourceName:  identityConfig,
				Config:        config,
				ImportState:   true,
				ImportStateId: "team-a",
				ExpectError:   regexp.MustCompile(`this object is the namespace's only one`),
			},
			// deny, for CheckDestroy to see the defaults restored.
			{
				Config: acctest.ConfigIn(ns, `
resource "warden_identity_config" "this" {
  unknown_aliases = "deny"
}
`),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(identityConfig, plancheck.ResourceActionUpdate),
				}},
			},
		},
	})
}

// Destroyed after its namespace went: there is nothing to reset, which is
// what destroying asks. The destroy that ends a test doesn't refresh first,
// so it comes to the reset.
func TestAccIdentityConfig_NamespaceGone(t *testing.T) {
	ns := acctest.Namespace(t)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{{
			Config: acctest.ConfigIn(ns, `
resource "warden_namespace" "short_lived" {
  path = "short-lived"
}

resource "warden_identity_config" "this" {
  namespace       = warden_namespace.short_lived.path
  unknown_aliases = "deny"
}
`),
			// Deleted with the client, so the plan after it makes both again.
			Check: func(*terraform.State) error {
				deleteAndWait(t, acctest.ClientIn(t, ns).Sys(), "short-lived")
				return nil
			},
			ExpectNonEmptyPlan: true,
		}},
	})
}

// What Warden would refuse, or store otherwise than sent, fails the plan. The
// wants are text, not patterns.
func TestAccIdentityConfig_Validation(t *testing.T) {
	tests := []struct{ lines, want string }{
		{`unknown_aliases = "allow"`, `value must be one of: ["observe" "deny"]`},
		{`exempt_mounts = ["auth/ci"]`, `write "auth/ci/"`},
		{`exempt_mounts = ["ci/"]`, `Warden names an auth mount auth/<path>/, such as "auth/ci/"`},
		{`auto_auth_path = "auth/ci"`, `write "auth/ci/"`},
		{`auto_auth_path = "ci/"`, `Warden names an auth mount auth/<path>/, such as "auth/ci/"`},
	}
	steps := make([]resource.TestStep, 0, len(tests)+1)
	for _, tt := range tests {
		steps = append(steps, resource.TestStep{
			Config: acctest.Config(strings.Replace(`
resource "warden_identity_config" "this" {
  LINES
}
`, "LINES", tt.lines, 1)),
			PlanOnly: true,
			// Terraform wraps the message: a space matches any.
			ExpectError: regexp.MustCompile(strings.ReplaceAll(regexp.QuoteMeta(tt.want), " ", `\s+`)),
		})
	}
	// "" is no mount, which the default says too.
	steps = append(steps, resource.TestStep{
		Config: acctest.Config(`
resource "warden_identity_config" "this" {
  auto_auth_path = ""
}
`),
		PlanOnly:           true,
		ExpectNonEmptyPlan: true,
	})
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps:                    steps,
	})
}

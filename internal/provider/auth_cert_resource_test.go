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

const certWorkloads = "warden_auth_cert.workloads"

// The example's mount, its description changed.
const certRenamed = `
resource "warden_auth_cert" "workloads" {
  path              = "workloads"
  description       = "Workloads, renamed"
  trusted_ca_pem    = file(%q)
  principal_claim   = "uri_san"
  alias_name_source = "uri_san"
  token_ttl         = "15m"
  revocation_mode   = "best_effort"
  facts             = { ou = "team" }
}
`

// The example's mount with every line but its CA removed: each setting is
// reset to its default.
const certDefaults = `
resource "warden_auth_cert" "workloads" {
  path           = "workloads"
  trusted_ca_pem = file(%q)
}
`

// certConfig reads the config of the cert mount at p in namespace ns.
func certConfig(t *testing.T, ns, p string) (map[string]any, error) {
	res, err := wardenapi.ReadPath(context.Background(), acctest.ClientIn(t, ns), "auth/"+p+"/config")
	if err != nil {
		return nil, err
	}
	return res.Data, nil
}

// expectConfig checks that the config of the mount at p has want's values.
func expectConfig(t *testing.T, ns, p string, want map[string]any) resource.TestCheckFunc {
	return func(*terraform.State) error {
		got, err := certConfig(t, ns, p)
		if err != nil {
			return err
		}
		for k, v := range want {
			if fmt.Sprint(got[k]) != fmt.Sprint(v) {
				return fmt.Errorf("Warden has %s = %v, want %v", k, got[k], v)
			}
		}
		return nil
	}
}

func TestAccAuthCert(t *testing.T) {
	ns := acctest.Namespace(t)
	ctx := context.Background()
	sys := func() *api.Sys { return acctest.ClientIn(t, ns).Sys() }
	ca := acctest.ExamplePath(t, "resources/warden_auth_cert/internal-ca.pem")
	renamed := acctest.ConfigIn(ns, fmt.Sprintf(certRenamed, ca))
	defaults := acctest.ConfigIn(ns, fmt.Sprintf(certDefaults, ca))

	// accessor is the mount's, as step 1 made it.
	var accessor string
	sameAccessor := func(*terraform.State) error {
		got, err := sys().AuthInfoWithContext(ctx, "workloads")
		if err != nil {
			return err
		}
		if got.Accessor != accessor {
			return fmt.Errorf("the accessor is %s, was %s: the mount was replaced", got.Accessor, accessor)
		}
		return nil
	}

	created := []statecheck.StateCheck{
		statecheck.ExpectKnownValue(certWorkloads, tfjsonpath.New("namespace"), knownvalue.Null()),
		statecheck.ExpectKnownValue(certWorkloads, tfjsonpath.New("mount_path"), knownvalue.StringExact("auth/workloads/")),
		statecheck.ExpectKnownValue(certWorkloads, tfjsonpath.New("accessor"), knownvalue.StringRegexp(regexp.MustCompile(`^auth_cert_`))),
		statecheck.ExpectKnownValue(certWorkloads, tfjsonpath.New("token_ttl"), knownvalue.StringExact("15m")),
		statecheck.ExpectKnownValue(certWorkloads, tfjsonpath.New("entity_kind"), knownvalue.StringExact("agent")),
		statecheck.ExpectKnownValue(certWorkloads, tfjsonpath.New("facts"), knownvalue.MapExact(map[string]knownvalue.Check{
			"ou": knownvalue.StringExact("team"),
		})),
	}
	if acctest.CLISupportsIdentity(t) {
		created = append(created, statecheck.ExpectIdentity(certWorkloads, map[string]knownvalue.Check{
			"namespace": knownvalue.StringExact(""),
			"path":      knownvalue.StringExact("workloads"),
		}))
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			_, err := sys().AuthInfoWithContext(ctx, "workloads")
			return acctest.Gone("auth mount auth/workloads/", err)
		},
		Steps: []resource.TestStep{
			// 1. The example: the mount, then its config.
			{
				Config: acctest.ExampleIn(t, ns, "resources/warden_auth_cert/resource.tf"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					// Known at plan time, for whatever refers to it.
					plancheck.ExpectKnownValue(certWorkloads, tfjsonpath.New("mount_path"), knownvalue.StringExact("auth/workloads/")),
				}},
				ConfigStateChecks: created,
				Check: resource.ComposeTestCheckFunc(
					expectConfig(t, ns, "workloads", map[string]any{
						"principal_claim":   "uri_san",
						"alias_name_source": "uri_san",
						"token_ttl":         "15m0s",
						"revocation_mode":   "best_effort",
						"crl_cache_ttl":     "",
						"entity_kind":       "agent",
						"facts":             map[string]any{"ou": "team"},
						"trusted_ca_count":  1,
					}),
					func(s *terraform.State) error {
						accessor = s.RootModule().Resources[certWorkloads].Primary.Attributes["accessor"]
						return nil
					},
				),
			},
			// 2. The description changed: tuned in place, the accessor kept.
			{
				Config: renamed,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(certWorkloads, plancheck.ResourceActionUpdate),
				}},
				Check: resource.ComposeTestCheckFunc(sameAccessor, func(*terraform.State) error {
					got, err := sys().AuthInfoWithContext(ctx, "workloads")
					if err != nil || got.Description != "Workloads, renamed" {
						return fmt.Errorf("Warden has %+v, %v", got, err)
					}
					return nil
				}),
			},
			// 3. Lines removed: each setting is written as its default, in
			// place.
			{
				Config: defaults,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(certWorkloads, plancheck.ResourceActionUpdate),
				}},
				Check: resource.ComposeTestCheckFunc(sameAccessor, expectConfig(t, ns, "workloads", map[string]any{
					"principal_claim":   "cn",
					"alias_name_source": "",
					"token_ttl":         "1h0m0s",
					"revocation_mode":   "",
					"facts":             nil,
				})),
			},
			// 4a. terraform import, by the path alone in the provider's
			// namespace, and with the //.
			{
				ResourceName:                         certWorkloads,
				ImportState:                          true,
				ImportStateId:                        "workloads",
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "path",
			},
			{
				ResourceName:                         certWorkloads,
				ImportState:                          true,
				ImportStateId:                        "//workloads",
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "path",
			},
			// 4b. An import block with the ID.
			{
				ResourceName:    certWorkloads,
				ImportState:     true,
				ImportStateKind: resource.ImportBlockWithID,
				ImportStateId:   "workloads",
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(certWorkloads, plancheck.ResourceActionNoop),
				}},
			},
			// 4c. An import block with the identity: Terraform and OpenTofu
			// 1.12 and later.
			{
				ResourceName:    certWorkloads,
				ImportState:     true,
				ImportStateKind: resource.ImportBlockWithResourceIdentity,
				SkipFunc:        acctest.CLIBelow("1.12.0"),
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(certWorkloads, plancheck.ResourceActionNoop),
				}},
			},
			// 5. Drift: a config and a description written behind
			// Terraform's back are put back.
			{
				PreConfig: func() {
					if _, err := wardenapi.WritePath(ctx, acctest.ClientIn(t, ns), "auth/workloads/config",
						map[string]any{"principal_claim": "serial", "token_ttl": "30m"}); err != nil {
						t.Fatal(err)
					}
					if err := sys().TuneAuthWithContext(ctx, "workloads", map[string]any{"description": "by hand"}); err != nil {
						t.Fatal(err)
					}
				},
				Config: defaults,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(certWorkloads, plancheck.ResourceActionUpdate),
				}},
				Check: resource.ComposeTestCheckFunc(sameAccessor, expectConfig(t, ns, "workloads", map[string]any{
					"principal_claim": "cn",
					"token_ttl":       "1h0m0s",
				})),
			},
			// 6. A mount disabled behind Terraform's back is enabled again.
			{
				PreConfig: func() {
					if err := sys().DisableAuthWithContext(ctx, "workloads"); err != nil {
						t.Fatal(err)
					}
				},
				Config: defaults,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(certWorkloads, plancheck.ResourceActionCreate),
				}},
			},
			// 7. A mount enabled at the path by someone else, after ours was
			// disabled: ours is gone, and Create doesn't adopt theirs...
			{
				PreConfig: func() {
					if err := sys().DisableAuthWithContext(ctx, "workloads"); err != nil {
						t.Fatal(err)
					}
					if err := sys().EnableAuthWithContext(ctx, "workloads", &api.AuthMountInput{Type: "cert"}); err != nil {
						t.Fatal(err)
					}
				},
				Config:      defaults,
				ExpectError: regexp.MustCompile(`Auth mount auth/workloads/ already exists`),
			},
			// ...and once theirs is gone too, it is created.
			{
				PreConfig: func() {
					if err := sys().DisableAuthWithContext(ctx, "workloads"); err != nil {
						t.Fatal(err)
					}
				},
				Config: defaults,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(certWorkloads, plancheck.ResourceActionCreate),
				}},
			},
		},
	})
}

// Create never adopts a mount it didn't make. A 409 for a path that only
// overlaps another mount is the server's message.
func TestAccAuthCert_AlreadyExists(t *testing.T) {
	ns := acctest.Namespace(t)
	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			acctest.PreCheckSession(t)
			sys := acctest.ClientIn(t, ns).Sys()
			for _, p := range []string{"taken", "a/b"} {
				if err := sys.EnableAuthWithContext(context.Background(), p, &api.AuthMountInput{Type: "cert"}); err != nil {
					t.Fatal(err)
				}
			}
		},
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: acctest.ConfigIn(ns, `
resource "warden_auth_cert" "m" {
  path = "taken"
}
`),
				ExpectError: regexp.MustCompile(`Auth mount auth/taken/ already exists`),
			},
			{
				Config: acctest.ConfigIn(ns, `
resource "warden_auth_cert" "m" {
  path = "a"
}
`),
				ExpectError: regexp.MustCompile(`path is already in use at a/b/`),
			},
		},
	})
}

// A config Warden refuses fails the create after the mount exists: the mount
// is saved, tainted, and the next apply replaces it.
func TestAccAuthCert_ConfigRefused(t *testing.T) {
	ns := acctest.Namespace(t)
	ca := acctest.ExamplePath(t, "resources/warden_auth_cert/internal-ca.pem")
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: acctest.ConfigIn(ns, `
resource "warden_auth_cert" "m" {
  path           = "m"
  trusted_ca_pem = "not a certificate"
}
`),
				ExpectError: regexp.MustCompile(`trusted_ca_pem contains no valid certificates`),
			},
			{
				Config: acctest.ConfigIn(ns, fmt.Sprintf(`
resource "warden_auth_cert" "m" {
  path           = "m"
  trusted_ca_pem = file(%q)
}
`, ca)),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("warden_auth_cert.m", plancheck.ResourceActionDestroyBeforeCreate),
				}},
			},
		},
	})
}

// A mount of another type can't be imported.
func TestAccAuthCert_ImportRefusesAnotherType(t *testing.T) {
	ns := acctest.Namespace(t)
	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			acctest.PreCheckSession(t)
			if err := acctest.ClientIn(t, ns).Sys().EnableAuthWithContext(context.Background(), "ci",
				&api.AuthMountInput{Type: "jwt"}); err != nil {
				t.Fatal(err)
			}
		},
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{{
			Config: acctest.ConfigIn(ns, `
resource "warden_auth_cert" "m" {
  path = "ci"
}
`),
			ResourceName:  "warden_auth_cert.m",
			ImportState:   true,
			ImportStateId: "ci",
			ExpectError:   regexp.MustCompile(`Auth mount auth/ci/ is of type jwt`),
		}},
	})
}

// Values Warden would store as another are refused at plan time.
func TestAccAuthCert_Validation(t *testing.T) {
	tests := []struct{ line, want string }{
		{`token_ttl = "0s"`, `Warden replaces a zero with its default`},
		{`token_ttl = "90.5s"`, `Warden keeps it in whole seconds`},
		{`principal_claim = ""`, `value must be one of`},
		{`crl_cache_ttl = "1d"`, `no days, no plain number`},
		{`alias_name_source = "ou"`, `value must be one of`},
		{`entity_kind = "robot"`, `value must be one of`},
		{`path = "auth/ci"`, `Warden refuses a mount path starting with "auth"`},
	}
	steps := make([]resource.TestStep, len(tests))
	for i, tt := range tests {
		steps[i] = resource.TestStep{
			Config: acctest.Config(strings.Replace(`
resource "warden_auth_cert" "m" {
  path = "ci"
  LINE
}
`, "LINE", tt.line, 1)),
			PlanOnly:    true,
			ExpectError: regexp.MustCompile(tt.want),
		}
		if strings.HasPrefix(tt.line, "path") {
			steps[i].Config = acctest.Config(`
resource "warden_auth_cert" "m" {
  ` + tt.line + `
}
`)
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps:                    steps,
	})
}

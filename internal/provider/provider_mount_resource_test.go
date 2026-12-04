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

const providerBilling = "warden_provider_mount.billing"

// billingMount is the example's mount with config, the spiffe mount before
// it.
const billingMount = `
resource "warden_auth_spiffe" "mesh" {
  path            = "spiffe"
  bound_audiences = ["warden"]
}

resource "warden_provider_mount" "billing" {
  path        = "PATH"
  type        = "rest"
  description = "DESCRIPTION"
  config = {
    CONFIG
  }
}
`

func billing(p, description, config string) string {
	return strings.NewReplacer("PATH", p, "DESCRIPTION", description, "CONFIG", config).Replace(billingMount)
}

// expectProviderConfig checks Warden's values of keys of the config of the
// mount at p, in ns. A nil value checks the key holds the type's default.
func expectProviderConfig(t *testing.T, ns, p string, want map[string]any) resource.TestCheckFunc {
	return func(*terraform.State) error {
		res, err := wardenapi.ReadPath(context.Background(), acctest.ClientIn(t, ns), p+"/config")
		if err != nil {
			return err
		}
		for k, v := range want {
			if got := fmt.Sprint(res.Data[k]); got != fmt.Sprint(v) {
				return fmt.Errorf("Warden has %s = %s, want %v", k, got, v)
			}
		}
		return nil
	}
}

func TestAccProviderMount(t *testing.T) {
	ns := acctest.Namespace(t)
	ctx := context.Background()
	sys := func() *api.Sys { return acctest.ClientIn(t, ns).Sys() }

	// The same values in other spellings, a header more, an empty prefix.
	const respelled = `auto_auth_path = warden_auth_spiffe.mesh.mount_path
    base_url       = "https://billing.internal.example.com/v2/"
    timeout        = "120"
    max_body_size  = "1048576"
    headers        = jsonencode({ "X-Team" = "platform", "X-Env" = "prod" })
    token_prefix   = ""`
	inPlace := acctest.ConfigIn(ns, billing("billing", "Billing, version 2.", respelled))
	// max_body_size removed: Warden keeps it.
	removed := acctest.ConfigIn(ns, billing("billing", "Billing, version 2.",
		strings.Replace(respelled, `max_body_size  = "1048576"`, "", 1)))

	var accessor string
	saveAccessor := func(s *terraform.State) error {
		accessor = s.RootModule().Resources[providerBilling].Primary.Attributes["accessor"]
		return nil
	}
	sameAccessor := func(*terraform.State) error {
		got, err := sys().MountInfoWithContext(ctx, "billing")
		if err != nil {
			return err
		}
		if got.Accessor != accessor {
			return fmt.Errorf("the accessor is %s, was %s: the mount was replaced", got.Accessor, accessor)
		}
		return nil
	}
	action := func(a plancheck.ResourceActionType) resource.ConfigPlanChecks {
		return resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction(providerBilling, a)}}
	}

	created := []statecheck.StateCheck{
		statecheck.ExpectKnownValue(providerBilling, tfjsonpath.New("mount_path"), knownvalue.StringExact("billing/")),
		statecheck.ExpectKnownValue(providerBilling, tfjsonpath.New("mount_url"), knownvalue.StringExact("/v1/"+ns+"/billing/")),
		statecheck.ExpectKnownValue(providerBilling, tfjsonpath.New("accessor"), knownvalue.StringRegexp(regexp.MustCompile(`^rest_`))),
		statecheck.ExpectKnownValue(providerBilling, tfjsonpath.New("config"), knownvalue.MapSizeExact(5)),
	}
	if acctest.CLISupportsIdentity(t) {
		created = append(created, statecheck.ExpectIdentity(providerBilling, map[string]knownvalue.Check{
			"namespace": knownvalue.StringExact(""),
			"path":      knownvalue.StringExact("billing"),
		}))
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			for _, p := range []string{"github-mcp", "anthropic", "billing", "aws", "payments"} {
				_, err := sys().MountInfoWithContext(ctx, p)
				if err := acctest.Gone("provider mount "+p+"/", err); err != nil {
					return err
				}
			}
			return nil
		},
		Steps: []resource.TestStep{
			// 1. The example, a mount of each family: each value a string, a
			// list or a map JSON.
			{
				Config:            acctest.ExampleIn(t, ns, "resources/warden_provider_mount/resource.tf"),
				ConfigStateChecks: created,
				Check: resource.ComposeTestCheckFunc(
					expectProviderConfig(t, ns, "github-mcp", map[string]any{
						"auto_auth_path": "auth/spiffe/",
						"mcp_url":        "https://api.githubcopilot.com/mcp",
						"timeout":        "2m0s",
						"listen_timeout": "30m0s",
					}),
					expectProviderConfig(t, ns, "anthropic", map[string]any{
						"auto_auth_path":    "auth/spiffe/",
						"timeout":           "5m0s",
						"beta_allowlist":    "files-api-2025-04-14,interleaved-thinking-2025-05-14",
						"anthropic_version": "2023-06-01",
					}),
					expectProviderConfig(t, ns, "billing", map[string]any{
						"auto_auth_path": "auth/spiffe/",
						"base_url":       "https://billing.internal.example.com",
						"timeout":        "30s",
						"max_body_size":  1048576,
						"headers":        map[string]any{"X-Team": "platform"},
						"token_prefix":   "Bearer ",
					}),
					expectProviderConfig(t, ns, "aws", map[string]any{
						"auto_auth_path": "auth/spiffe/",
						"timeout":        "1m0s",
						"proxy_domains":  []any{"warden.example.com"},
					}),
					saveAccessor,
				),
			},
			// 2. Other spellings of Warden's values, in place: the state keeps
			// them, and the next plan is empty.
			{
				Config:           inPlace,
				ConfigPlanChecks: action(plancheck.ResourceActionUpdate),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(providerBilling, tfjsonpath.New("config").AtMapKey("timeout"),
						knownvalue.StringExact("120")),
				},
				Check: resource.ComposeTestCheckFunc(sameAccessor, expectProviderConfig(t, ns, "billing", map[string]any{
					"base_url":     "https://billing.internal.example.com/v2",
					"timeout":      "2m0s",
					"headers":      map[string]any{"X-Team": "platform", "X-Env": "prod"},
					"token_prefix": "",
				})),
			},
			// 3a. terraform import: config is not imported.
			{
				ResourceName:                         providerBilling,
				ImportState:                          true,
				ImportStateId:                        "billing",
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "path",
				ImportStateVerifyIgnore:              []string{"config"},
			},
			// 3b. An import block with the ID: the plan writes the config.
			{
				ResourceName:       providerBilling,
				ImportState:        true,
				ImportStateKind:    resource.ImportBlockWithID,
				ImportStateId:      "billing",
				ExpectNonEmptyPlan: true,
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(providerBilling, plancheck.ResourceActionUpdate),
				}},
			},
			// 3c. An import block with the identity: Terraform and OpenTofu
			// 1.12 and later.
			{
				ResourceName:       providerBilling,
				ImportState:        true,
				ImportStateKind:    resource.ImportBlockWithResourceIdentity,
				SkipFunc:           acctest.CLIBelow("1.12.0"),
				ExpectNonEmptyPlan: true,
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(providerBilling, plancheck.ResourceActionUpdate),
				}},
			},
			// 4. Drift: a timeout, headers and the description changed behind
			// Terraform's back are put back. A key it doesn't manage stays.
			{
				PreConfig: func() {
					if _, err := wardenapi.WritePath(ctx, acctest.ClientIn(t, ns), "billing/config", map[string]any{
						"timeout":      "45s",
						"headers":      map[string]any{"X-Team": "ops"},
						"token_header": "X-Token",
					}); err != nil {
						t.Fatal(err)
					}
					if err := sys().TuneMountWithContext(ctx, "billing", map[string]any{"description": "by hand"}); err != nil {
						t.Fatal(err)
					}
				},
				Config:           inPlace,
				ConfigPlanChecks: action(plancheck.ResourceActionUpdate),
				Check: resource.ComposeTestCheckFunc(sameAccessor, expectProviderConfig(t, ns, "billing", map[string]any{
					"timeout":      "2m0s",
					"headers":      map[string]any{"X-Team": "platform", "X-Env": "prod"},
					"token_header": "X-Token",
				}), resource.TestCheckResourceAttr(providerBilling, "description", "Billing, version 2.")),
			},
			// 5. A key removed from config: Warden keeps its value.
			{
				Config:           removed,
				ConfigPlanChecks: action(plancheck.ResourceActionUpdate),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(providerBilling, tfjsonpath.New("config"), knownvalue.MapSizeExact(5)),
				},
				Check: expectProviderConfig(t, ns, "billing", map[string]any{"max_body_size": 1048576}),
			},
			// 6. Disabled behind Terraform's back: created again, config and all.
			{
				PreConfig: func() {
					if err := sys().UnmountWithContext(ctx, "billing"); err != nil {
						t.Fatal(err)
					}
				},
				Config:           removed,
				ConfigPlanChecks: action(plancheck.ResourceActionCreate),
				Check: expectProviderConfig(t, ns, "billing", map[string]any{
					"timeout":       "2m0s",
					"max_body_size": 10485760,
				}),
			},
			// 7. Another path: replaced.
			{
				Config: acctest.ConfigIn(ns, billing("payments", "Billing, version 2.", respelled)),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(providerBilling, plancheck.ResourceActionReplace),
				}},
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(providerBilling, tfjsonpath.New("mount_url"),
						knownvalue.StringExact("/v1/"+ns+"/payments/")),
				},
				Check: func(*terraform.State) error {
					_, err := sys().MountInfoWithContext(ctx, "billing")
					return acctest.Gone("provider mount billing/", err)
				},
			},
		},
	})
}

// A mount with no config: Terraform writes none, and reads none.
func TestAccProviderMount_NoConfig(t *testing.T) {
	ns := acctest.Namespace(t)
	const db = "warden_provider_mount.db"
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: acctest.ConfigIn(ns, `
resource "warden_provider_mount" "db" {
  path = "db"
  type = "rds"
}
`),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(db, tfjsonpath.New("config"), knownvalue.Null()),
					statecheck.ExpectKnownValue(db, tfjsonpath.New("mount_url"), knownvalue.StringExact("/v1/"+ns+"/db/")),
				},
			},
			{
				ResourceName:                         db,
				ImportState:                          true,
				ImportStateId:                        "db",
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "path",
			},
		},
	})
}

// What Warden refuses: a mount at a path already taken, which Terraform
// doesn't take over, and a key the type doesn't have, after the others are
// written.
func TestAccProviderMount_Refused(t *testing.T) {
	ns := acctest.Namespace(t)
	ctx := context.Background()
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				PreConfig: func() {
					if err := acctest.ClientIn(t, ns).Sys().MountWithContext(ctx, "taken", &api.MountInput{Type: "rest"}); err != nil {
						t.Fatal(err)
					}
				},
				Config: acctest.ConfigIn(ns, `
resource "warden_provider_mount" "taken" {
  path = "taken"
  type = "rest"
}
`),
				ExpectError: regexp.MustCompile(`Provider mount taken/ already exists`),
			},
			{
				Config: acctest.ConfigIn(ns, `
resource "warden_provider_mount" "typo" {
  path = "typo"
  type = "rest"
  config = {
    auto_auth_path = "auth/spiffe/"
    base_url       = "https://billing.internal.example.com"
    tiemout        = "30s"
  }
}
`),
				ExpectError: regexp.MustCompile(`Warden ignored tiemout: a rest\s+mount's\s+config\s+has\s+no\s+such\s+key\.\s+The\s+other\s+keys\s+were\s+written`),
			},
			// The other keys were written, and the mount, tainted, is replaced
			// once the key is corrected.
			{
				PreConfig: func() {
					if err := expectProviderConfig(t, ns, "typo", map[string]any{
						"base_url": "https://billing.internal.example.com",
					})(nil); err != nil {
						t.Fatal(err)
					}
				},
				Config: acctest.ConfigIn(ns, `
resource "warden_provider_mount" "typo" {
  path = "typo"
  type = "rest"
  config = {
    auto_auth_path = "auth/spiffe/"
    base_url       = "https://billing.internal.example.com"
    timeout        = "30s"
  }
}
`),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("warden_provider_mount.typo", plancheck.ResourceActionReplace),
				}},
			},
		},
	})
}

// What Warden would refuse is refused at plan time.
func TestAccProviderMount_Validation(t *testing.T) {
	tests := []struct{ lines, want string }{
		{`path = "/billing"
  type = "rest"`, `no slash at either end`},
		{`path = "sys-billing"
  type = "rest"`, `Warden refuses a mount path starting with "sys"`},
		{`path = "billing"
  type = "REST"`, `a provider type, in lower case`},
	}
	steps := make([]resource.TestStep, 0, len(tests))
	for _, tt := range tests {
		steps = append(steps, resource.TestStep{
			Config: acctest.Config(strings.Replace(`
resource "warden_provider_mount" "m" {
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

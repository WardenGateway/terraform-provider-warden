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

const entityBilling = "warden_entity.billing"

// billingBlock is the example's entity.
var billingBlock = regexp.MustCompile(`(?ms)^resource "warden_entity" "billing" \{\n.*?^\}\n`)

// withBilling is the example with its entity replaced by block, for the steps
// after the first: they change the entity alone.
func withBilling(t *testing.T, example, block string) string {
	t.Helper()
	if n := len(billingBlock.FindAllString(example, -1)); n != 1 {
		t.Fatalf("the example has %d warden_entity.billing blocks, want 1", n)
	}
	return billingBlock.ReplaceAllLiteralString(example, block)
}

// ssoBlock is the example's mount for people.
var ssoBlock = regexp.MustCompile(`(?ms)^resource "warden_auth_oidc" "sso" \{\n.*?^\}\n`)

// withDevSSO is the example with its mount for people on the dev server's
// identity provider: the example's is made up, and discovery there would
// fail the apply.
func withDevSSO(t *testing.T, example string) string {
	t.Helper()
	if n := len(ssoBlock.FindAllString(example, -1)); n != 1 {
		t.Fatalf("the example has %d warden_auth_oidc.sso blocks, want 1", n)
	}
	return ssoBlock.ReplaceAllLiteralString(example, fmt.Sprintf(`resource "warden_auth_oidc" "sso" {
  path                  = "sso"
  oidc_discovery_url    = %q
  client_id             = "warden-acc"
  client_auth           = "none"
  supported_algs        = ["ES256"]
  allowed_redirect_uris = ["http://localhost/oidc/callback"]
  facts                 = { groups = "teams" }
}
`, devIssuer(t)))
}

// The SVIDs the steps claim.
const (
	prodSVID    = "spiffe://prod.acme.com/billing/reconciler"
	stagingSVID = "spiffe://staging.acme.com/billing/reconciler"
)

// The second step's entity: renamed, its description changed, its profile
// removed, so cleared, labels, a second SVID, and suspended.
const billingRenamed = `resource "warden_entity" "billing" {
  name        = "invoice-reconciler"
  description = "Reconciles invoices hourly."
  metadata    = { ticket = "OPS-1234" }
  state       = "suspended"
  aliases = [
    { mount = warden_auth_spiffe.mesh.mount_path, name = "` + prodSVID + `" },
    { mount = warden_auth_spiffe.mesh.mount_path, name = "` + stagingSVID + `" },
  ]
  sponsor = { group = warden_group.platform_team.name }
}
`

// The third step's entity: the first SVID released, active again, and
// sponsored by the dev server's root group, of which the test's session is
// a human member: Warden accepts it at once, and the entity is governed.
const billingGoverned = `resource "warden_entity" "billing" {
  name        = "invoice-reconciler"
  description = "Reconciles invoices hourly."
  aliases = [
    { mount = warden_auth_spiffe.mesh.mount_path, name = "` + stagingSVID + `" },
  ]
  sponsor = { group = "dev-admins", namespace = "/" }
}
`

func TestAccEntity(t *testing.T) {
	ns := acctest.Namespace(t)
	ctx := context.Background()
	sys := func() *api.Sys { return acctest.ClientIn(t, ns).Sys() }
	read := func(name string) (*api.Entity, error) { return sys().ReadEntityWithContext(ctx, name) }
	// byHand changes the description with the client, as someone outside
	// Terraform would.
	byHand := func() error {
		_, err := sys().UpdateEntityWithContext(ctx, "invoice-reconciler",
			&api.EntityInput{Description: new("Changed by hand.")})
		return err
	}
	asWritten := acctest.ExampleIn(t, ns, "resources/warden_entity/resource.tf")
	example := withDevSSO(t, asWritten)
	renamed := withBilling(t, example, billingRenamed)
	governed := withBilling(t, example, billingGoverned)
	// The same, with another description: an update to apply after a change
	// made with the client.
	again := strings.Replace(governed, "hourly", "every hour", 1)
	// Retired, then changed while retired: a replacement.
	retired := strings.Replace(again, "  sponsor", "  state       = \"retired\"\n  sponsor", 1)
	retiredChanged := strings.Replace(retired, "every hour", "no more", 1)

	// id is the entity's, as step 1 made it: a rename keeps it.
	var id string
	sameID := func(*terraform.State) error {
		got, err := read("invoice-reconciler")
		if err != nil || got.ID != id {
			return fmt.Errorf("Warden has %+v, %v; want ID %s", got, err, id)
		}
		return nil
	}

	created := []statecheck.StateCheck{
		statecheck.ExpectKnownValue(entityBilling, tfjsonpath.New("namespace"), knownvalue.Null()),
		statecheck.ExpectKnownValue(entityBilling, tfjsonpath.New("id"), knownvalue.NotNull()),
		statecheck.ExpectKnownValue(entityBilling, tfjsonpath.New("kind"), knownvalue.StringExact("agent")),
		statecheck.ExpectKnownValue(entityBilling, tfjsonpath.New("profile"), knownvalue.ObjectExact(map[string]knownvalue.Check{
			"purpose":   knownvalue.StringExact("billing"),
			"runtime":   knownvalue.StringExact("kubernetes"),
			"publisher": knownvalue.Null(),
		})),
		statecheck.ExpectKnownValue(entityBilling, tfjsonpath.New("metadata"), knownvalue.MapExact(nil)),
		statecheck.ExpectKnownValue(entityBilling, tfjsonpath.New("aliases"), knownvalue.SetExact([]knownvalue.Check{
			knownvalue.ObjectExact(map[string]knownvalue.Check{
				"mount": knownvalue.StringExact("auth/spiffe/"),
				"name":  knownvalue.StringExact(prodSVID),
			}),
		})),
		statecheck.ExpectKnownValue(entityBilling, tfjsonpath.New("state"), knownvalue.StringExact("active")),
		// The provider signed in to the root, as no member of the group:
		// the sponsor is a handover, pending.
		statecheck.ExpectKnownValue(entityBilling, tfjsonpath.New("sponsor"), knownvalue.ObjectExact(map[string]knownvalue.Check{
			"group":     knownvalue.StringExact("platform-team"),
			"namespace": knownvalue.Null(),
		})),
		statecheck.ExpectKnownValue(entityBilling, tfjsonpath.New("sponsor_status"), knownvalue.StringExact("pending")),
		statecheck.ExpectKnownValue(entityBilling, tfjsonpath.New("governed_by"), knownvalue.Null()),
		statecheck.ExpectKnownValue(entityBilling, tfjsonpath.New("ungoverned_reason"),
			knownvalue.StringRegexp(regexp.MustCompile(`handover to group "platform-team" pending`))),
	}
	renamedChecks := []statecheck.StateCheck{
		statecheck.ExpectKnownValue(entityBilling, tfjsonpath.New("profile"), knownvalue.Null()),
		statecheck.ExpectKnownValue(entityBilling, tfjsonpath.New("sponsor_status"), knownvalue.StringExact("pending")),
	}
	if acctest.CLISupportsIdentity(t) {
		created = append(created, statecheck.ExpectIdentity(entityBilling, map[string]knownvalue.Check{
			"namespace": knownvalue.StringExact(""),
			"name":      knownvalue.StringExact("billing-agent"),
		}))
		// The rename changes the identity.
		renamedChecks = append(renamedChecks, statecheck.ExpectIdentity(entityBilling, map[string]knownvalue.Check{
			"namespace": knownvalue.StringExact(""),
			"name":      knownvalue.StringExact("invoice-reconciler"),
		}))
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			for _, name := range []string{"billing-agent", "invoice-reconciler"} {
				if _, err := read(name); acctest.Gone("entity "+name, err) != nil {
					return acctest.Gone("entity "+name, err)
				}
			}
			return nil
		},
		Steps: []resource.TestStep{
			// 0. The example as written plans: its identity provider is made
			// up.
			{
				Config:             asWritten,
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			// 1. The example, its mount for people on the dev server's
			// identity provider: an entity with a profile and an SVID, and a
			// sponsor that stays pending.
			{
				Config:            example,
				ConfigStateChecks: created,
				Check: func(*terraform.State) error {
					got, err := read("billing-agent")
					if err != nil || got.Sponsor != nil || got.PendingSponsor == nil ||
						got.PendingSponsor.Group != "platform-team" || got.Profile["purpose"] != "billing" ||
						len(got.Aliases) != 1 || got.Aliases[0].Name != prodSVID {
						return fmt.Errorf("Warden has %+v, %v", got, err)
					}
					id = got.ID
					return nil
				},
			},
			// 2. Renamed in place, changed and cleared, an SVID claimed, and
			// suspended: an update, not a replacement.
			{
				Config: renamed,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(entityBilling, plancheck.ResourceActionUpdate),
				}},
				ConfigStateChecks: renamedChecks,
				Check: resource.ComposeTestCheckFunc(sameID, func(*terraform.State) error {
					got, err := read("invoice-reconciler")
					if err != nil || got.State != "suspended" || len(got.Profile) != 0 ||
						got.Metadata["ticket"] != "OPS-1234" || len(got.Aliases) != 2 {
						return fmt.Errorf("Warden has %+v, %v", got, err)
					}
					if _, err := read("billing-agent"); acctest.Gone("entity billing-agent", err) != nil {
						return acctest.Gone("entity billing-agent", err)
					}
					return nil
				}),
			},
			// 3. An SVID released, active again, and a sponsor accepted at
			// once: the entity is governed.
			{
				Config: governed,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(entityBilling, plancheck.ResourceActionUpdate),
				}},
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(entityBilling, tfjsonpath.New("metadata"), knownvalue.MapExact(nil)),
					statecheck.ExpectKnownValue(entityBilling, tfjsonpath.New("sponsor_status"), knownvalue.StringExact("accepted")),
					statecheck.ExpectKnownValue(entityBilling, tfjsonpath.New("governed_by"), knownvalue.StringExact("warden")),
					statecheck.ExpectKnownValue(entityBilling, tfjsonpath.New("ungoverned_reason"), knownvalue.Null()),
				},
				Check: resource.ComposeTestCheckFunc(sameID, func(*terraform.State) error {
					got, err := read("invoice-reconciler")
					if err != nil || got.State != "active" || got.Sponsor == nil || got.Sponsor.Group != "dev-admins" ||
						got.PendingSponsor != nil || len(got.Metadata) != 0 || len(got.Aliases) != 1 ||
						got.Aliases[0].Name != stagingSVID {
						return fmt.Errorf("Warden has %+v, %v", got, err)
					}
					return nil
				}),
			},
			// 4a. terraform import, by the name alone in the provider's
			// namespace, and with the empty namespace written out.
			{
				ResourceName:                         entityBilling,
				Config:                               governed,
				ImportState:                          true,
				ImportStateId:                        "invoice-reconciler",
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "name",
			},
			{
				ResourceName:                         entityBilling,
				Config:                               governed,
				ImportState:                          true,
				ImportStateId:                        "//invoice-reconciler",
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "name",
			},
			// 4b. An import block with the ID.
			{
				ResourceName:    entityBilling,
				Config:          governed,
				ImportState:     true,
				ImportStateKind: resource.ImportBlockWithID,
				ImportStateId:   "invoice-reconciler",
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(entityBilling, plancheck.ResourceActionNoop),
				}},
			},
			// 4c. An import block with the identity: Terraform and OpenTofu
			// 1.12 and later.
			{
				ResourceName:    entityBilling,
				Config:          governed,
				ImportState:     true,
				ImportStateKind: resource.ImportBlockWithResourceIdentity,
				SkipFunc:        acctest.CLIBelow("1.12.0"),
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(entityBilling, plancheck.ResourceActionNoop),
				}},
			},
			// 5. Drift: a rename made with the client is put back, since
			// Terraform reads the entity by its ID...
			{
				PreConfig: func() {
					if _, err := sys().UpdateEntityWithContext(ctx, "invoice-reconciler",
						&api.EntityInput{NewName: "renamed-by-hand"}); err != nil {
						t.Fatal(err)
					}
				},
				Config: governed,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(entityBilling, plancheck.ResourceActionUpdate),
				}},
				Check: sameID,
			},
			// ...and an entity deleted behind its back is created again.
			{
				PreConfig: func() {
					if _, err := sys().DeleteEntityWithContext(ctx, "invoice-reconciler", "", false); err != nil {
						t.Fatal(err)
					}
				},
				Config: governed,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(entityBilling, plancheck.ResourceActionCreate),
				}},
			},
			// 6. A change between the plan and the apply: the apply refuses
			// to write over what its plan didn't show...
			{
				Config: again,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(entityBilling, plancheck.ResourceActionUpdate),
					beforeApply(byHand),
				}},
				ExpectError: regexp.MustCompile(`Entity invoice-reconciler changed since Terraform read it`),
			},
			// ...and the next apply, planned over it, writes.
			{
				Config: again,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(entityBilling, plancheck.ResourceActionUpdate),
				}},
				Check: func(*terraform.State) error {
					got, err := read("invoice-reconciler")
					if err != nil || got.Description != "Reconciles invoices every hour." {
						return fmt.Errorf("Warden has %+v, %v", got, err)
					}
					return nil
				},
			},
			// 7. Retired: an update...
			{
				Config: retired,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(entityBilling, plancheck.ResourceActionUpdate),
				}},
				Check: func(*terraform.State) error {
					got, err := read("invoice-reconciler")
					if err != nil || got.State != "retired" {
						return fmt.Errorf("Warden has %+v, %v", got, err)
					}
					id = got.ID
					return nil
				},
			},
			// ...after which any change is a replacement, which deletes the
			// retired entity with force. The new one is retired too, so the
			// destroy that ends the test deletes a retired entity.
			{
				Config: retiredChanged,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(entityBilling, plancheck.ResourceActionReplace),
				}},
				Check: func(*terraform.State) error {
					got, err := read("invoice-reconciler")
					if err != nil || got.ID == id || got.State != "retired" || got.Description != "Reconciles invoices no more." ||
						len(got.Aliases) != 1 {
						return fmt.Errorf("Warden has %+v, %v; want a new entity, not %s", got, err, id)
					}
					return nil
				},
			},
		},
	})
}

// Create never takes over an entity it didn't make. A native identity
// another entity claims is Warden's refusal, which names the entity.
func TestAccEntity_AlreadyExists(t *testing.T) {
	ns := acctest.Namespace(t)
	// claims is two entities, the second claiming svid, if any, after the
	// first claims the prod SVID.
	claims := func(svid string) string {
		aliases := ""
		if svid != "" {
			aliases = fmt.Sprintf("  aliases    = [{ mount = warden_auth_spiffe.mesh.mount_path, name = %q }]\n", svid)
		}
		return acctest.ConfigIn(ns, `
resource "warden_auth_spiffe" "mesh" {
  path            = "spiffe"
  bound_audiences = ["warden"]
}

resource "warden_entity" "first" {
  name    = "first-agent"
  aliases = [{ mount = warden_auth_spiffe.mesh.mount_path, name = "`+prodSVID+`" }]
}

resource "warden_entity" "second" {
  name       = "second-agent"
`+aliases+`  depends_on = [warden_entity.first]
}
`)
	}
	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			acctest.PreCheckSession(t)
			if _, err := acctest.ClientIn(t, ns).Sys().CreateEntityWithContext(context.Background(), "taken",
				&api.EntityInput{}); err != nil {
				t.Fatal(err)
			}
		},
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: acctest.ConfigIn(ns, `
resource "warden_entity" "e" {
  name = "taken"
}
`),
				ExpectError: regexp.MustCompile(`Entity taken already exists`),
			},
			// Created with an SVID another entity claims...
			{
				Config:      claims(prodSVID),
				ExpectError: regexp.MustCompile(`already claimed by entity "first-agent"`),
			},
			// ...or updated to claim it: never moved from that entity.
			{
				Config: claims(""),
			},
			{
				Config:      claims(prodSVID),
				ExpectError: regexp.MustCompile(`already claimed by entity "first-agent"`),
			},
		},
	})
}

// What Warden would refuse, or store otherwise than sent, fails the plan. The
// wants are text, not patterns.
func TestAccEntity_Validation(t *testing.T) {
	alias := func(mount, name string) string {
		return fmt.Sprintf(`aliases = [{ mount = %q, name = %q }]`, mount, name)
	}
	var aliases33 string
	for i := range 33 {
		aliases33 += fmt.Sprintf(`{ mount = "auth/spiffe/", name = "agent-%d" },`, i)
	}
	tests := []struct{ lines, want string }{
		{`name = "id"`, `"id" is reserved`},
		{`name = "-e"`, `a name is letters`},
		{`name = "e"
  kind = "human"`, `value must be one of: ["agent"]`},
		{`name = "e"
  description = "` + strings.Repeat("x", 1025) + `"`, `at most 1024`},
		{`name = "e"
  profile = {}`, `Warden stores a profile with no field as none`},
		{`name = "e"
  profile = { purpose = "" }`, `string length must be between 1 and 256`},
		{`name = "e"
  state = "deleted"`, `value must be one of`},
		{`name = "e"
  ` + alias("auth/spiffe", prodSVID), `write "auth/spiffe/"`},
		{`name = "e"
  ` + alias("auth/spiffe/", ""), `a native identity is not empty`},
		{`name = "e"
  ` + alias("auth/spiffe/", strings.Repeat("x", 513)), `a native identity is at most 512 bytes`},
		{`name = "e"
  ` + alias("auth/spiffe/", "a\tb"), `a native identity has no control character`},
		{`name = "e"
  aliases = [` + aliases33 + `]`, `set must contain at most 32 elements`},
		{`name = "e"
  sponsor = { group = "-g" }`, `a name is letters`},
		{`name = "e"
  sponsor = { group = "g", namespace = "" }`, `leave it out for the object's own namespace; "/" is the root`},
		{`name = "e"
  sponsor = { group = "g", namespace = "/team-a/" }`, `write "team-a", or "/" for the root`},
	}
	steps := make([]resource.TestStep, 0, len(tests))
	for _, tt := range tests {
		steps = append(steps, resource.TestStep{
			Config: acctest.Config(strings.Replace(`
resource "warden_entity" "e" {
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

package provider_test

import (
	"context"
	"fmt"
	"regexp"
	"testing"
	"time"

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

const (
	nsTeam = "warden_namespace.team"
	nsDev  = "warden_namespace.dev"
)

// The update step's configuration: dev's metadata changed, and its
// enable_builtin_roles left out, so set back to false.
const namespaceUpdated = `
resource "warden_namespace" "team" {
  path = "team-a"
}

resource "warden_namespace" "dev" {
  path            = "${warden_namespace.team.path}/dev"
  custom_metadata = { owner = "security" }
}
`

func TestAccNamespace(t *testing.T) {
	ns := acctest.Namespace(t)
	sys := func() *api.Sys { return acctest.ClientIn(t, ns).Sys() }
	read := func(p string) (*api.GetNamespaceOutput, error) {
		return sys().GetNamespaceWithContext(context.Background(), p)
	}
	updated := acctest.ConfigIn(ns, namespaceUpdated)

	created := []statecheck.StateCheck{
		statecheck.ExpectKnownValue(nsTeam, tfjsonpath.New("path"), knownvalue.StringExact("team-a")),
		statecheck.ExpectKnownValue(nsTeam, tfjsonpath.New("custom_metadata"), knownvalue.MapExact(map[string]knownvalue.Check{})),
		statecheck.ExpectKnownValue(nsTeam, tfjsonpath.New("enable_builtin_roles"), knownvalue.Bool(false)),
		statecheck.ExpectKnownValue(nsDev, tfjsonpath.New("path"), knownvalue.StringExact("team-a/dev")),
		statecheck.ExpectKnownValue(nsDev, tfjsonpath.New("enable_builtin_roles"), knownvalue.Bool(true)),
		statecheck.ExpectKnownValue(nsDev, tfjsonpath.New("custom_metadata"), knownvalue.MapExact(map[string]knownvalue.Check{
			"owner": knownvalue.StringExact("platform"),
		})),
		statecheck.ExpectKnownValue(nsDev, tfjsonpath.New("id"), knownvalue.NotNull()),
		statecheck.ExpectKnownValue(nsDev, tfjsonpath.New("uuid"), knownvalue.NotNull()),
	}
	// Terraform and OpenTofu 1.11 keep no identity; the provider sets one
	// anyway, or the framework would fail the apply.
	if acctest.CLISupportsIdentity(t) {
		created = append(created, statecheck.ExpectIdentity(nsDev, map[string]knownvalue.Check{
			"path": knownvalue.StringExact("team-a/dev"),
		}))
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			for _, p := range []string{"team-a/dev", "team-a"} {
				_, err := read(p)
				if err := acctest.Gone("namespace "+p, err); err != nil {
					return err
				}
			}
			return nil
		},
		Steps: []resource.TestStep{
			// 1. The example: a namespace, and one inside it, in one apply.
			{
				Config:            acctest.ExampleIn(t, ns, "resources/warden_namespace/resource.tf"),
				ConfigStateChecks: created,
				Check: func(*terraform.State) error {
					got, err := read("team-a/dev")
					if err != nil {
						return err
					}
					if got.CustomMetadata["owner"] != "platform" || !got.EnableBuiltinRoles {
						return fmt.Errorf("Warden has %+v", got)
					}
					return nil
				},
			},
			// 2. One attribute changed, one cleared: an update, not a
			// replacement.
			{
				Config: updated,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(nsDev, plancheck.ResourceActionUpdate),
					plancheck.ExpectResourceAction(nsTeam, plancheck.ResourceActionNoop),
				}},
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(nsDev, tfjsonpath.New("enable_builtin_roles"), knownvalue.Bool(false)),
					statecheck.ExpectKnownValue(nsDev, tfjsonpath.New("custom_metadata"), knownvalue.MapExact(map[string]knownvalue.Check{
						"owner": knownvalue.StringExact("security"),
					})),
				},
				Check: func(*terraform.State) error {
					got, err := read("team-a/dev")
					if err != nil {
						return err
					}
					if got.CustomMetadata["owner"] != "security" || got.EnableBuiltinRoles {
						return fmt.Errorf("Warden has %+v", got)
					}
					return nil
				},
			},
			// 3a. terraform import, by the path.
			{
				ResourceName:                         nsDev,
				ImportState:                          true,
				ImportStateId:                        "team-a/dev",
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "path",
				ImportStateVerifyIgnore:              []string{"timeouts"},
			},
			// 3b. An import block with the path.
			{
				ResourceName:    nsDev,
				ImportState:     true,
				ImportStateKind: resource.ImportBlockWithID,
				ImportStateId:   "team-a/dev",
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(nsDev, plancheck.ResourceActionNoop),
				}},
			},
			// 3c. An import block with the identity: Terraform and OpenTofu
			// 1.12 and later.
			{
				ResourceName:    nsDev,
				ImportState:     true,
				ImportStateKind: resource.ImportBlockWithResourceIdentity,
				SkipFunc:        acctest.CLIBelow("1.12.0"),
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(nsDev, plancheck.ResourceActionNoop),
				}},
			},
			// 4. Drift: an edit made behind Terraform's back is put back...
			{
				PreConfig: func() {
					if _, err := sys().UpdateNamespaceWithContext(context.Background(), "team-a/dev",
						&api.UpdateNamespaceInput{CustomMetadata: map[string]string{"owner": "someone"}}); err != nil {
						t.Fatal(err)
					}
				},
				Config: updated,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(nsDev, plancheck.ResourceActionUpdate),
				}},
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(nsDev, tfjsonpath.New("custom_metadata"), knownvalue.MapExact(map[string]knownvalue.Check{
						"owner": knownvalue.StringExact("security"),
					})),
				},
			},
			// ...and a namespace deleted behind its back is created again.
			{
				PreConfig: func() {
					deleteAndWait(t, sys(), "team-a/dev")
				},
				Config: updated,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(nsDev, plancheck.ResourceActionCreate),
				}},
			},
			// 5. Destroy: CheckDestroy finds both gone at once, because the
			// destroy waited for the deletion.
		},
	})
}

// Create never takes over a namespace it didn't make.
func TestAccNamespace_AlreadyExists(t *testing.T) {
	ns := acctest.Namespace(t)
	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			acctest.PreCheckSession(t)
			if _, err := acctest.ClientIn(t, ns).Sys().CreateNamespaceWithContext(context.Background(), "taken", nil); err != nil {
				t.Fatal(err)
			}
		},
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{{
			Config:      acctest.ConfigIn(ns, `resource "warden_namespace" "taken" { path = "taken" }`),
			ExpectError: regexp.MustCompile(`Namespace taken already exists`),
		}},
	})
}

// Warden refuses to delete a namespace with a child, and the destroy says
// so; once the child is gone, it goes.
func TestAccNamespace_WithChild(t *testing.T) {
	ns := acctest.Namespace(t)
	sys := func() *api.Sys { return acctest.ClientIn(t, ns).Sys() }
	config := acctest.ConfigIn(ns, `resource "warden_namespace" "parent" { path = "parent" }`)

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{Config: config},
			{
				PreConfig: func() {
					if _, err := sys().CreateNamespaceWithContext(context.Background(), "parent/kid", nil); err != nil {
						t.Fatal(err)
					}
				},
				Config:      config,
				Destroy:     true,
				ExpectError: regexp.MustCompile(`(?i)child`),
			},
			{
				PreConfig: func() { deleteAndWait(t, sys(), "parent/kid") },
				Config:    config,
			},
		},
	})
}

// The import ID is the path, relative to the provider's namespace, and
// checked as one.
func TestAccNamespace_ImportRefusesAnAbsolutePath(t *testing.T) {
	ns := acctest.Namespace(t)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{{
			Config:        acctest.ConfigIn(ns, `resource "warden_namespace" "x" { path = "x" }`),
			ResourceName:  "warden_namespace.x",
			ImportState:   true,
			ImportStateId: "/" + ns + "/x",
			ExpectError:   regexp.MustCompile(`A namespace is imported by its path, relative to the provider's namespace`),
		}},
	})
}

// deleteAndWait deletes namespace p with the client, as someone outside
// Terraform would, and waits until it is gone, so the next plan reads a 404
// and not a namespace still being deleted.
func deleteAndWait(t *testing.T, sys *api.Sys, p string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if _, err := sys.DeleteNamespaceWithWarnings(ctx, p); err != nil {
		t.Fatal(err)
	}
	for {
		_, err := sys.GetNamespaceWithContext(ctx, p)
		if diags.NotFound(err) {
			return
		}
		if ctx.Err() != nil {
			t.Fatalf("namespace %s is still there: %v", p, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

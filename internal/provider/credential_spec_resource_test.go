package provider_test

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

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
	specPartner = "warden_credential_spec.partner"
	// partnerKey is the partner's API key: never in the state.
	partnerKey = "partner-api-key-8e2d"
)

// partnerSpec is an api_key spec on an apikey source that carries key_id and
// organization_id beside the key, named name, with config's lines and lines
// added. Neither reaches outside Warden. The key is an ephemeral variable.
func partnerSpec(name, config, lines string) string {
	return fmt.Sprintf(`
variable "api_key" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "warden_credential_source" "partner" {
  name   = "partner-keys"
  type   = "apikey"
  config = { credential_fields = "key_id,organization_id" }
}

resource "warden_credential_spec" "partner" {
  name   = %q
  source = warden_credential_source.partner.name
  type   = "api_key"
  config = {
%s  }
  config_wo         = { api_key = var.api_key }
  config_wo_version = 1
%s}
`, name, config, lines)
}

const partnerSpecConfig = `    key_id          = "key-1"
    organization_id = "org-7"
`

// expectSpec checks Warden's values of keys of the config of spec name, in
// ns: "" checks the key is empty or missing.
func expectSpec(t *testing.T, ns, name string, want map[string]string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		got, err := acctest.ClientIn(t, ns).Sys().GetCredentialSpecWithContext(context.Background(), name)
		if err != nil {
			return err
		}
		for k, v := range want {
			if got.Config[k] != v {
				return fmt.Errorf("Warden has %s = %q, want %q", k, got.Config[k], v)
			}
		}
		return nil
	}
}

func specPlan(a plancheck.ResourceActionType) resource.ConfigPlanChecks {
	return resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction(specPartner, a)}}
}

func TestAccCredentialSpec(t *testing.T) {
	ns := acctest.Namespace(t)
	ctx := context.Background()
	sys := func() *api.Sys { return acctest.ClientIn(t, ns).Sys() }
	vars := config.Variables{"api_key": config.StringVariable(partnerKey)}

	// key_id changed, organization_id removed, TTLs set, max_ttl spelled as
	// Warden doesn't.
	changed := acctest.ConfigIn(ns, partnerSpec("partner-api", `    key_id = "key-2"
`, "  min_ttl = \"10m\"\n  max_ttl = \"120m\"\n"))

	created := []statecheck.StateCheck{
		statecheck.ExpectKnownValue(specPartner, tfjsonpath.New("config_wo"), knownvalue.Null()),
		statecheck.ExpectKnownValue(specPartner, tfjsonpath.New("type"), knownvalue.StringExact("api_key")),
		statecheck.ExpectKnownValue(specPartner, tfjsonpath.New("source"), knownvalue.StringExact("partner-keys")),
		statecheck.ExpectKnownValue(specPartner, tfjsonpath.New("min_ttl"), knownvalue.StringExact("0s")),
		statecheck.ExpectKnownValue(specPartner, tfjsonpath.New("max_ttl"), knownvalue.StringExact("0s")),
		statecheck.ExpectKnownValue(specPartner, tfjsonpath.New("connected"), knownvalue.Bool(false)),
		statecheck.ExpectKnownValue(specPartner, tfjsonpath.New("stored_secrets"),
			knownvalue.SetExact([]knownvalue.Check{knownvalue.StringExact("api_key")})),
		statecheck.ExpectKnownValue(specPartner, tfjsonpath.New("rotation_managed"), knownvalue.SetSizeExact(0)),
	}
	if acctest.CLISupportsIdentity(t) {
		created = append(created, statecheck.ExpectIdentity(specPartner, map[string]knownvalue.Check{
			"namespace": knownvalue.StringExact(""),
			"name":      knownvalue.StringExact("partner-api"),
		}))
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			for _, name := range []string{"partner-api", "partner-key"} {
				_, err := sys().GetCredentialSpecWithContext(ctx, name)
				if err := acctest.Gone("credential spec "+name, err); err != nil {
					return err
				}
			}
			return nil
		},
		Steps: []resource.TestStep{
			// 1. An api_key spec, its key write-only.
			{
				Config:            acctest.ConfigIn(ns, partnerSpec("partner-api", partnerSpecConfig, "")),
				ConfigVariables:   vars,
				ConfigStateChecks: created,
				Check: resource.ComposeTestCheckFunc(notInState(partnerKey),
					expectSpec(t, ns, "partner-api", map[string]string{
						"key_id":          "key-1",
						"organization_id": "org-7",
						"api_key":         sourceMask,
					})),
			},
			// 2. In place: only what changed is sent, a key removed is cleared,
			// and the key, its version unchanged, is kept.
			{
				Config:           changed,
				ConfigVariables:  vars,
				ConfigPlanChecks: specPlan(plancheck.ResourceActionUpdate),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(specPartner, tfjsonpath.New("max_ttl"), knownvalue.StringExact("120m")),
				},
				Check: resource.ComposeTestCheckFunc(notInState(partnerKey),
					expectSpec(t, ns, "partner-api", map[string]string{
						"key_id":          "key-2",
						"organization_id": "",
						"api_key":         sourceMask,
					}),
					func(*terraform.State) error {
						got, err := sys().GetCredentialSpecWithContext(ctx, "partner-api")
						if err != nil {
							return err
						}
						if got.MinTTL != 10*time.Minute || got.MaxTTL != 2*time.Hour {
							return fmt.Errorf("Warden has min_ttl %s and max_ttl %s, want 10m and 2h", got.MinTTL, got.MaxTTL)
						}
						return nil
					}),
			},
			// 3a. terraform import: neither config nor the version is imported,
			// and max_ttl is Warden's spelling, 2h.
			{
				ResourceName:                         specPartner,
				ImportState:                          true,
				ImportStateId:                        "partner-api",
				ConfigVariables:                      vars,
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "name",
				ImportStateVerifyIgnore:              []string{"config", "config_wo_version", "max_ttl"},
			},
			// 3b. An import block with the ID: the plan writes config, and
			// config_wo, which has a version.
			{
				ResourceName:       specPartner,
				ImportState:        true,
				ImportStateKind:    resource.ImportBlockWithID,
				ImportStateId:      "partner-api",
				ConfigVariables:    vars,
				ExpectNonEmptyPlan: true,
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(specPartner, plancheck.ResourceActionUpdate),
				}},
			},
			// 3c. An import block with the identity: Terraform and OpenTofu
			// 1.12 and later.
			{
				ResourceName:       specPartner,
				ImportState:        true,
				ImportStateKind:    resource.ImportBlockWithResourceIdentity,
				SkipFunc:           acctest.CLIBelow("1.12.0"),
				ConfigVariables:    vars,
				ExpectNonEmptyPlan: true,
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(specPartner, plancheck.ResourceActionUpdate),
				}},
			},
			// 4. Drift: a declared key changed behind Terraform's back is put
			// back. A key it doesn't manage stays.
			{
				PreConfig: func() {
					if _, err := sys().UpdateCredentialSpecWithContext(ctx, "partner-api", &api.UpdateCredentialSpecInput{
						Config: map[string]string{"key_id": "key-9", "organization_id": "org-9"},
					}); err != nil {
						t.Fatal(err)
					}
				},
				Config:           changed,
				ConfigVariables:  vars,
				ConfigPlanChecks: specPlan(plancheck.ResourceActionUpdate),
				Check: expectSpec(t, ns, "partner-api", map[string]string{
					"key_id":          "key-2",
					"organization_id": "org-9",
				}),
			},
			// 5. Deleted behind Terraform's back: created again, key and all.
			{
				PreConfig: func() {
					if err := sys().DeleteCredentialSpecWithContext(ctx, "partner-api"); err != nil {
						t.Fatal(err)
					}
				},
				Config:           changed,
				ConfigVariables:  vars,
				ConfigPlanChecks: specPlan(plancheck.ResourceActionCreate),
				Check:            expectSpec(t, ns, "partner-api", map[string]string{"key_id": "key-2", "api_key": sourceMask}),
			},
			// 6. Another name: replaced.
			{
				Config:           acctest.ConfigIn(ns, partnerSpec("partner-key", partnerSpecConfig, "")),
				ConfigVariables:  vars,
				ConfigPlanChecks: specPlan(plancheck.ResourceActionReplace),
				Check: func(*terraform.State) error {
					_, err := sys().GetCredentialSpecWithContext(ctx, "partner-api")
					return acctest.Gone("credential spec partner-api", err)
				},
			},
		},
	})
}

// The example, applied whole: Warden reaches neither AWS nor Vault when a
// spec or a source is written. Each keyless spec names whose identity it
// federates, and the ID-JAG source reads its client from Vault, so it holds
// neither the private key nor the client ID.
func TestAccCredentialSpec_Example(t *testing.T) {
	ns := acctest.Namespace(t)
	ctx := context.Background()
	sys := func() *api.Sys { return acctest.ClientIn(t, ns).Sys() }
	const crossapp = "warden_credential_source.crossapp"
	specs := []string{"data-reader", "partner-api", "billing-key-in-vault", "billing",
		"gitlab-pat-per-engineer", "gitlab-ro", "crossapp-client-in-vault", "files-read"}
	sources := []string{"aws-data", "vault-keyless", "billing-api", "gitlab", "files-crossapp"}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			for _, name := range specs {
				_, err := sys().GetCredentialSpecWithContext(ctx, name)
				if err := acctest.Gone("credential spec "+name, err); err != nil {
					return err
				}
			}
			for _, name := range sources {
				_, err := sys().GetCredentialSourceWithContext(ctx, name)
				if err := acctest.Gone("credential source "+name, err); err != nil {
					return err
				}
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config:          acctest.ExampleIn(t, ns, "resources/warden_credential_spec/resource.tf"),
				ConfigVariables: config.Variables{"partner_api_key": config.StringVariable(partnerKey)},
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(crossapp, tfjsonpath.New("stored_secrets"), knownvalue.SetSizeExact(0)),
				},
				Check: resource.ComposeTestCheckFunc(notInState(partnerKey),
					expectSpec(t, ns, "data-reader", map[string]string{"subject_token_source": "warden_entity"}),
					expectSpec(t, ns, "partner-api", map[string]string{"api_key": sourceMask}),
					expectSource(t, ns, "files-crossapp", map[string]string{
						"secret_spec": "crossapp-client-in-vault",
						"client_id":   "",
						"private_key": "",
					})),
			},
		},
	})
}

// A spec whose type is left out: Warden infers it, and writing the same
// type, taking it away again, or changing something else keeps it.
func TestAccCredentialSpec_InferredType(t *testing.T) {
	ns := acctest.Namespace(t)
	spec := func(typeLine string) string {
		return acctest.ConfigIn(ns, `
resource "warden_credential_source" "keys" {
  name = "keys"
  type = "apikey"
}

resource "warden_credential_spec" "inferred" {
  name      = "inferred"
  source    = warden_credential_source.keys.name
`+typeLine+`  config_wo = { api_key = "k" }
}
`)
	}
	const inferred = "warden_credential_spec.inferred"
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: spec(""),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(inferred, tfjsonpath.New("type"), knownvalue.StringExact("api_key")),
				},
			},
			{Config: spec("  type      = \"api_key\"\n"), PlanOnly: true},
			{Config: spec(""), PlanOnly: true},
			// Another change, the type still left out: in place, the type kept.
			{
				Config: spec("  max_ttl   = \"1h\"\n"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(inferred, plancheck.ResourceActionUpdate),
					plancheck.ExpectKnownValue(inferred, tfjsonpath.New("type"), knownvalue.StringExact("api_key")),
				}},
			},
		},
	})
}

// A secret in config: the plan fails when the type says it masks the key,
// with what to do about a key the type doesn't declare, and the read after
// the write when the type is left out for Warden to infer.
func TestAccCredentialSpec_SecretInConfig(t *testing.T) {
	ns := acctest.Namespace(t)
	spec := func(lines string) string {
		return acctest.ConfigIn(ns, `
resource "warden_credential_spec" "leak" {
  name   = "leak"
  source = "local"
`+lines+`}
`)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config:      spec("  type   = \"api_key\"\n  config = { api_key = \"in-clear\" }\n"),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`(?s)api_key is a secret.*the state would hold its value in clear`),
			},
			{
				Config:      spec("  type   = \"api_key\"\n  config = { api_ky = \"in-clear\" }\n"),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`(?s)api_ky is not a key of the api_key type.*If it is misspelled`),
			},
			// The type inferred: only the read after the write can tell.
			{
				Config: acctest.ConfigIn(ns, `
resource "warden_credential_source" "keys" {
  name = "keys"
  type = "apikey"
}

resource "warden_credential_spec" "leak" {
  name   = "leak"
  source = warden_credential_source.keys.name
  config = { api_key = "in-clear" }
}
`),
				ExpectError: regexp.MustCompile(`(?s)api_key is a secret.*its value is now in the state in clear`),
			},
		},
	})
}

// What Warden refuses: a spec by a name already taken, which Terraform
// doesn't take over, and deleting a source a spec names.
func TestAccCredentialSpec_Refused(t *testing.T) {
	ns := acctest.Namespace(t)
	// The spec names the source by name, not by reference, so Terraform
	// can delete the source first.
	const named = `
resource "warden_credential_source" "keys" {
  name = "keys"
  type = "apikey"
}
`
	const spec = `
resource "warden_credential_spec" "named" {
  name       = "named"
  source     = "keys"
  type       = "api_key"
  config_wo  = { api_key = "k" }
  depends_on = [warden_credential_source.keys]
}
`
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				PreConfig: func() {
					if _, err := acctest.ClientIn(t, ns).Sys().CreateCredentialSpecWithContext(context.Background(), "taken",
						&api.CreateCredentialSpecInput{Source: "local", Type: "api_key", Config: map[string]string{"api_key": "k"}}); err != nil {
						t.Fatal(err)
					}
				},
				Config: acctest.ConfigIn(ns, `
resource "warden_credential_spec" "taken" {
  name      = "taken"
  source    = "local"
  type      = "api_key"
  config_wo = { api_key = "k" }
}
`),
				ExpectError: regexp.MustCompile(`Credential spec taken already exists`),
			},
			{Config: acctest.ConfigIn(ns, named+spec)},
			{
				Config:      acctest.ConfigIn(ns, strings.Replace(spec, "  depends_on = [warden_credential_source.keys]\n", "", 1)),
				ExpectError: regexp.MustCompile(`still\s+referenced\s+by\s+1\s+credential\s+spec`),
			},
			// The source back in the configuration, so the spec is destroyed
			// first.
			{Config: acctest.ConfigIn(ns, named+spec)},
		},
	})
}

// What Warden would refuse, or read back otherwise, is refused at plan time.
func TestAccCredentialSpec_Validation(t *testing.T) {
	tests := []struct{ lines, want string }{
		{`name   = "-partner"
  source = "local"`, `a name is letters`},
		{`name   = "partner"
  source = "local"
  type   = "API_KEY"`, `a credential type, in lower case`},
		{`name   = "partner"
  source = "local"
  config = { key_id = "" }`, `an empty value reads back as no value`},
		{`name              = "partner"
  source            = "local"
  config_wo_version = 1`, `"config_wo" must be specified`},
		{`name    = "partner"
  source  = "local"
  min_ttl = "2h"
  max_ttl = "1h"`, `min_ttl, 2h, is longer than max_ttl, 1h`},
		{`name    = "partner"
  source  = "local"
  type    = "api_key"
  max_ttl = "90.5s"`, `whole seconds`},
		{`name   = "partner"
  source = "local"`, `Warden can't infer the type of a spec on the local source`},
		{`name      = "partner"
  source    = "local"
  config    = { api_key = "a" }
  config_wo = { api_key = "b" }`, `api_key is in config and in config_wo`},
	}
	steps := make([]resource.TestStep, 0, len(tests))
	for _, tt := range tests {
		steps = append(steps, resource.TestStep{
			Config: acctest.Config(strings.Replace(`
resource "warden_credential_spec" "s" {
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

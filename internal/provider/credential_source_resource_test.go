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
	sourcePartner = "warden_credential_source.partner"
	sourceKeys    = "warden_credential_source.keys"
	// sourceMask is what a read shows in place of a secret.
	sourceMask = "***********"
	// partnerCanary is the partner's client secret: never in the state.
	partnerCanary = "partner-client-secret-4c1e"
)

// partnerSource is an oauth2 source that holds its client secret, named
// name, with config's lines and lines added. Warden doesn't reach its token
// endpoint when it is written. Its client secret is an ephemeral variable.
func partnerSource(name, config, lines string) string {
	return fmt.Sprintf(`
variable "client_secret" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "warden_credential_source" "partner" {
  name = %q
  type = "oauth2"
  config = {
%s  }
  config_wo         = { client_secret = var.client_secret }
  config_wo_version = 1
%s}
`, name, config, lines)
}

const partnerConfig = `    token_url      = "https://auth.partner.example.com/oauth/token"
    client_id      = "warden-gateway"
    client_auth    = "client_secret_basic"
    default_scopes = "invoices:read"
`

// expectSource checks Warden's values of keys of the config of source name,
// in ns: "" checks the key is empty or missing.
func expectSource(t *testing.T, ns, name string, want map[string]string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		got, err := acctest.ClientIn(t, ns).Sys().GetCredentialSourceWithContext(context.Background(), name)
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

func sourcePlan(a plancheck.ResourceActionType) resource.ConfigPlanChecks {
	return resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction(sourcePartner, a)}}
}

func TestAccCredentialSource(t *testing.T) {
	ns := acctest.Namespace(t)
	ctx := context.Background()
	sys := func() *api.Sys { return acctest.ClientIn(t, ns).Sys() }
	vars := config.Variables{"client_secret": config.StringVariable(partnerCanary)}

	// Scopes changed, a key added, a key removed, a rotation period of a
	// day, spelled as Warden doesn't.
	changed := acctest.ConfigIn(ns, partnerSource("partner-oauth", `    token_url      = "https://auth.partner.example.com/oauth/token"
    client_id      = "warden-gateway"
    default_scopes = "invoices:read invoices:write"
    display_name   = "Partner"
`, "  rotation_period = \"1d\"\n"))

	created := []statecheck.StateCheck{
		statecheck.ExpectKnownValue(sourcePartner, tfjsonpath.New("config_wo"), knownvalue.Null()),
		statecheck.ExpectKnownValue(sourcePartner, tfjsonpath.New("config"), knownvalue.MapSizeExact(4)),
		statecheck.ExpectKnownValue(sourcePartner, tfjsonpath.New("rotation_period"), knownvalue.StringExact("0s")),
		statecheck.ExpectKnownValue(sourcePartner, tfjsonpath.New("stored_secrets"),
			knownvalue.SetExact([]knownvalue.Check{knownvalue.StringExact("client_secret")})),
		statecheck.ExpectKnownValue(sourcePartner, tfjsonpath.New("rotation_managed"), knownvalue.SetSizeExact(0)),
	}
	if acctest.CLISupportsIdentity(t) {
		created = append(created, statecheck.ExpectIdentity(sourcePartner, map[string]knownvalue.Check{
			"namespace": knownvalue.StringExact(""),
			"name":      knownvalue.StringExact("partner-oauth"),
		}))
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			for _, name := range []string{"partner-oauth", "partner-api"} {
				_, err := sys().GetCredentialSourceWithContext(ctx, name)
				if err := acctest.Gone("credential source "+name, err); err != nil {
					return err
				}
			}
			return nil
		},
		Steps: []resource.TestStep{
			// 1. An oauth2 source that holds its client secret, write-only.
			{
				Config:            acctest.ConfigIn(ns, partnerSource("partner-oauth", partnerConfig, "")),
				ConfigVariables:   vars,
				ConfigStateChecks: created,
				Check: resource.ComposeTestCheckFunc(notInState(partnerCanary),
					expectSource(t, ns, "partner-oauth", map[string]string{
						"token_url":      "https://auth.partner.example.com/oauth/token",
						"client_id":      "warden-gateway",
						"client_auth":    "client_secret_basic",
						"default_scopes": "invoices:read",
						"client_secret":  sourceMask,
					})),
			},
			// 2. In place: only what changed is sent, a key removed is cleared,
			// and the secret, its version unchanged, is kept.
			{
				Config:           changed,
				ConfigVariables:  vars,
				ConfigPlanChecks: sourcePlan(plancheck.ResourceActionUpdate),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(sourcePartner, tfjsonpath.New("rotation_period"), knownvalue.StringExact("1d")),
				},
				Check: resource.ComposeTestCheckFunc(notInState(partnerCanary),
					expectSource(t, ns, "partner-oauth", map[string]string{
						"default_scopes": "invoices:read invoices:write",
						"display_name":   "Partner",
						"client_auth":    "",
						"client_secret":  sourceMask,
					}),
					func(*terraform.State) error {
						got, err := sys().GetCredentialSourceWithContext(ctx, "partner-oauth")
						if err != nil {
							return err
						}
						if got.RotationPeriod != 24*time.Hour {
							return fmt.Errorf("Warden has rotation_period %s, want 24h", got.RotationPeriod)
						}
						return nil
					}),
			},
			// 3a. terraform import: neither config nor the version is imported,
			// and rotation_period is Warden's spelling, 24h.
			{
				ResourceName:                         sourcePartner,
				ImportState:                          true,
				ImportStateId:                        "partner-oauth",
				ConfigVariables:                      vars,
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "name",
				ImportStateVerifyIgnore:              []string{"config", "config_wo_version", "rotation_period"},
			},
			// 3b. An import block with the ID: the plan writes config, and
			// config_wo, which has a version.
			{
				ResourceName:       sourcePartner,
				ImportState:        true,
				ImportStateKind:    resource.ImportBlockWithID,
				ImportStateId:      "partner-oauth",
				ConfigVariables:    vars,
				ExpectNonEmptyPlan: true,
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(sourcePartner, plancheck.ResourceActionUpdate),
				}},
			},
			// 3c. An import block with the identity: Terraform and OpenTofu
			// 1.12 and later.
			{
				ResourceName:       sourcePartner,
				ImportState:        true,
				ImportStateKind:    resource.ImportBlockWithResourceIdentity,
				SkipFunc:           acctest.CLIBelow("1.12.0"),
				ConfigVariables:    vars,
				ExpectNonEmptyPlan: true,
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(sourcePartner, plancheck.ResourceActionUpdate),
				}},
			},
			// 4. Drift: a declared key changed behind Terraform's back is put
			// back. A key it doesn't manage stays.
			{
				PreConfig: func() {
					if _, err := sys().UpdateCredentialSourceWithContext(ctx, "partner-oauth", &api.UpdateCredentialSourceInput{
						Config: map[string]string{"default_scopes": "admin", "verify_url": "https://api.partner.example.com/me"},
					}); err != nil {
						t.Fatal(err)
					}
				},
				Config:           changed,
				ConfigVariables:  vars,
				ConfigPlanChecks: sourcePlan(plancheck.ResourceActionUpdate),
				Check: expectSource(t, ns, "partner-oauth", map[string]string{
					"default_scopes": "invoices:read invoices:write",
					"verify_url":     "https://api.partner.example.com/me",
				}),
			},
			// 5. Deleted behind Terraform's back: created again, secret and all.
			{
				PreConfig: func() {
					if err := sys().DeleteCredentialSourceWithContext(ctx, "partner-oauth"); err != nil {
						t.Fatal(err)
					}
				},
				Config:           changed,
				ConfigVariables:  vars,
				ConfigPlanChecks: sourcePlan(plancheck.ResourceActionCreate),
				Check: expectSource(t, ns, "partner-oauth", map[string]string{
					"default_scopes": "invoices:read invoices:write",
					"client_secret":  sourceMask,
				}),
			},
			// 6. Another name: replaced.
			{
				Config:           acctest.ConfigIn(ns, partnerSource("partner-api", partnerConfig, "")),
				ConfigVariables:  vars,
				ConfigPlanChecks: sourcePlan(plancheck.ResourceActionReplace),
				Check: func(*terraform.State) error {
					_, err := sys().GetCredentialSourceWithContext(ctx, "partner-oauth")
					return acctest.Gone("credential source partner-oauth", err)
				},
			},
		},
	})
}

// keysSource is an apikey source, which masks no key: a read shows what
// config_wo sent. lines are its config_wo and config_wo_version.
func keysSource(header, lines string) string {
	return fmt.Sprintf(`
resource "warden_credential_source" "keys" {
  name   = "keys"
  type   = "apikey"
  config = { header = %q }
%s}
`, header, lines)
}

// When config_wo is sent: on create, then only when its version changes.
func TestAccCredentialSource_ConfigWO(t *testing.T) {
	ns := acctest.Namespace(t)
	keys := func(want map[string]string) resource.TestCheckFunc { return expectSource(t, ns, "keys", want) }
	update := resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
		plancheck.ExpectResourceAction(sourceKeys, plancheck.ResourceActionUpdate),
	}}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			// Without a version: sent on create only.
			{
				Config: acctest.ConfigIn(ns, keysSource("X-Api-Key", `  config_wo = { token = "t1" }
`)),
				Check: keys(map[string]string{"header": "X-Api-Key", "token": "t1"}),
			},
			{
				Config: acctest.ConfigIn(ns, keysSource("X-Api-Key", `  config_wo = { token = "t2" }
`)),
				PlanOnly: true,
			},
			// A version added: sent.
			{
				Config: acctest.ConfigIn(ns, keysSource("X-Api-Key", `  config_wo         = { token = "t2" }
  config_wo_version = 1
`)),
				ConfigPlanChecks: update,
				Check:            keys(map[string]string{"token": "t2"}),
			},
			// Another change, the version unchanged: config_wo is not sent.
			{
				Config: acctest.ConfigIn(ns, keysSource("Authorization", `  config_wo         = { token = "t3" }
  config_wo_version = 1
`)),
				ConfigPlanChecks: update,
				Check:            keys(map[string]string{"header": "Authorization", "token": "t2"}),
			},
			// "" clears a key, when the version changes.
			{
				Config: acctest.ConfigIn(ns, keysSource("Authorization", `  config_wo         = { token = "", other = "o1" }
  config_wo_version = 2
`)),
				ConfigPlanChecks: update,
				Check:            keys(map[string]string{"token": "", "other": "o1"}),
			},
			// Both arguments taken away: nothing is sent, nothing cleared.
			{
				Config:           acctest.ConfigIn(ns, keysSource("Authorization", "")),
				ConfigPlanChecks: update,
				Check:            keys(map[string]string{"header": "Authorization", "other": "o1"}),
			},
		},
	})
}

// The example. Its Vault is made up, and Warden signs in to Vault when an
// AppRole source is written, so the whole example plans and all of it but
// the AppRole source applies. The plan asks each type which keys it masks:
// none of the example's config. No source holds a secret: Vault and AWS
// trust Warden's identity, and the partner's source reads its client from
// Vault, as the agent that asks.
func TestAccCredentialSource_Example(t *testing.T) {
	ns := acctest.Namespace(t)
	ctx := context.Background()
	sys := func() *api.Sys { return acctest.ClientIn(t, ns).Sys() }
	example := acctest.ExampleIn(t, ns, "resources/warden_credential_source/resource.tf")
	vars := config.Variables{"vault_secret_id": config.StringVariable("example-secret-id")}
	none := func(name string) statecheck.StateCheck {
		return statecheck.ExpectKnownValue("warden_credential_source."+name, tfjsonpath.New("stored_secrets"), knownvalue.SetSizeExact(0))
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			for _, name := range []string{"vault-prod", "aws-data", "partner-oauth", "vault-approle"} {
				_, err := sys().GetCredentialSourceWithContext(ctx, name)
				if err := acctest.Gone("credential source "+name, err); err != nil {
					return err
				}
			}
			_, err := sys().GetCredentialSpecWithContext(ctx, "partner-client-in-vault")
			return acctest.Gone("credential spec partner-client-in-vault", err)
		},
		Steps: []resource.TestStep{
			{Config: example, ConfigVariables: vars, PlanOnly: true, ExpectNonEmptyPlan: true},
			{
				Config:            replaceBlock(t, example, "warden_credential_source", "vault_approle", ""),
				ConfigVariables:   vars,
				ConfigStateChecks: []statecheck.StateCheck{none("vault"), none("aws"), none("partner")},
				Check: resource.ComposeTestCheckFunc(
					expectSource(t, ns, "vault-prod", map[string]string{"auth_method": "oidc_federation", "jwt_role": "warden"}),
					expectSource(t, ns, "partner-oauth", map[string]string{
						"secret_spec":   "partner-client-in-vault",
						"client_id":     "",
						"client_secret": "",
					}),
					expectSpec(t, ns, "partner-client-in-vault", map[string]string{"subject_token_source": "warden_entity"})),
			},
		},
	})
}

// A source that holds no secret: keyless AWS, as in the example.
func TestAccCredentialSource_Keyless(t *testing.T) {
	ns := acctest.Namespace(t)
	const aws = "warden_credential_source.aws"
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: acctest.ConfigIn(ns, `
resource "warden_credential_source" "aws" {
  name = "aws-data"
  type = "aws"
  config = {
    auth_method = "oidc_federation"
    region      = "eu-west-1"
  }
}
`),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(aws, tfjsonpath.New("stored_secrets"), knownvalue.SetSizeExact(0)),
					statecheck.ExpectKnownValue(aws, tfjsonpath.New("config_wo_version"), knownvalue.Null()),
				},
				Check: expectSource(t, ns, "aws-data", map[string]string{"auth_method": "oidc_federation", "region": "eu-west-1"}),
			},
			{
				ResourceName:                         aws,
				ImportState:                          true,
				ImportStateId:                        "aws-data",
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "name",
				ImportStateVerifyIgnore:              []string{"config"},
			},
		},
	})
}

// A secret in config fails the plan, before anything is written, when the
// type says it masks the key.
func TestAccCredentialSource_SecretInConfig(t *testing.T) {
	ns := acctest.Namespace(t)
	const leak = `
resource "warden_credential_source" "leak" {
  name = "leak"
  type = TYPE
  config = {
    token_url     = "https://auth.partner.example.com/oauth/token"
    client_id     = "warden-gateway"
    client_secret = "in-clear"
  }
}
`
	const typeData = `
resource "terraform_data" "type" {
  input = "oauth2"
}
`
	wantErr := regexp.MustCompile(`(?s)client_secret is a secret.*the state would hold its value in clear`)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config:      acctest.ConfigIn(ns, strings.Replace(leak, "TYPE", `"oauth2"`, 1)),
				ExpectError: wantErr,
			},
			// The type unknown at plan: the apply plans the source again, the
			// type known, before writing it.
			{
				Config:      acctest.ConfigIn(ns, typeData+strings.Replace(leak, "TYPE", "terraform_data.type.output", 1)),
				ExpectError: wantErr,
			},
			{
				PreConfig: func() {
					_, err := acctest.ClientIn(t, ns).Sys().GetCredentialSourceWithContext(context.Background(), "leak")
					if err := acctest.Gone("credential source leak", err); err != nil {
						t.Fatal(err)
					}
				},
				Config: acctest.ConfigIn(ns, typeData),
			},
		},
	})
}

// What Warden refuses: a source by a name already taken, which Terraform
// doesn't take over.
func TestAccCredentialSource_Refused(t *testing.T) {
	ns := acctest.Namespace(t)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				PreConfig: func() {
					if _, err := acctest.ClientIn(t, ns).Sys().CreateCredentialSourceWithContext(context.Background(), "taken",
						&api.CreateCredentialSourceInput{Type: "apikey"}); err != nil {
						t.Fatal(err)
					}
				},
				Config: acctest.ConfigIn(ns, `
resource "warden_credential_source" "taken" {
  name = "taken"
  type = "apikey"
}
`),
				ExpectError: regexp.MustCompile(`Credential source taken already exists`),
			},
		},
	})
}

// What Warden would refuse, or read back otherwise, is refused at plan time.
func TestAccCredentialSource_Validation(t *testing.T) {
	tests := []struct{ lines, want string }{
		{`name = "local"
  type = "apikey"`, `every namespace has a built-in source named "local"`},
		{`name = "keys"
  type = "APIKey"`, `a source type, in lower case`},
		{`name   = "keys"
  type   = "apikey"
  config = { header = "" }`, `an empty value reads back as no value`},
		{`name              = "keys"
  type              = "apikey"
  config_wo_version = 1`, `"config_wo" must be specified`},
		{`name            = "keys"
  type            = "apikey"
  rotation_period = "1.5s"`, `whole seconds`},
		{`name      = "keys"
  type      = "apikey"
  config    = { token = "a" }
  config_wo = { token = "b" }`, `token is in config and in config_wo`},
	}
	steps := make([]resource.TestStep, 0, len(tests))
	for _, tt := range tests {
		steps = append(steps, resource.TestStep{
			Config: acctest.Config(strings.Replace(`
resource "warden_credential_source" "s" {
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

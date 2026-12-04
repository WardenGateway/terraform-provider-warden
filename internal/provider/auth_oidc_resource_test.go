package provider_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/WardenGateway/terraform-provider-warden/internal/acctest"
	"github.com/WardenGateway/terraform-provider-warden/internal/wardenapi"
	"github.com/hashicorp/terraform-plugin-testing/config"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
	"github.com/stephnangue/warden/api"
)

const oidcSSO = "warden_auth_oidc.sso"

// oidcCanary is the client secret the tests send: no state, plan or log may
// hold it.
const oidcCanary = "oidc-canary-3f9c1e7a5b2d"

// devIssuer is the issuer of the dev server's own identity provider, as the
// dev server's oidc mount has it: discovery there succeeds, so a mount on it
// can be written.
func devIssuer(t *testing.T) string {
	t.Helper()
	res, err := wardenapi.ReadPath(context.Background(), acctest.Client(t), "auth/oidc/config")
	if err != nil {
		t.Fatalf("reading the dev server's oidc mount: %v", err)
	}
	issuer, _ := res.Data["oidc_discovery_url"].(string)
	if issuer == "" {
		t.Fatalf("the dev server's oidc mount has no oidc_discovery_url: %v", res.Data)
	}
	return issuer
}

// clientKey is an RSA key, as PKCS#1 PEM, and a self-signed certificate of
// it.
func clientKey(t *testing.T) (keyPEM, certPEM string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "warden"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})),
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// notInState fails when an attribute in the state holds s.
func notInState(s string) resource.TestCheckFunc {
	return func(st *terraform.State) error {
		for name, r := range st.RootModule().Resources {
			for k, v := range r.Primary.Attributes {
				if strings.Contains(v, s) {
					return fmt.Errorf("%s.%s holds %q", name, k, s)
				}
			}
		}
		return nil
	}
}

// oidcConfig is a mount on the identity provider at issuer, with lines added,
// and the client secret and private key as ephemeral variables.
func oidcConfig(issuer, lines string) string {
	return fmt.Sprintf(`
variable "client_secret" {
  type      = string
  sensitive = true
  ephemeral = true
}

variable "private_key" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "warden_auth_oidc" "sso" {
  path                  = "sso"
  oidc_discovery_url    = %q
  client_id             = "warden-acc"
  supported_algs        = ["ES256"]
  allowed_redirect_uris = ["http://localhost/oidc/callback"]
  facts                 = { preferred_username = "username" }
  alias_name_source     = "username"
%s}
`, issuer, lines)
}

func TestAccAuthOIDC(t *testing.T) {
	ns := acctest.Namespace(t)
	ctx := context.Background()
	sys := func() *api.Sys { return acctest.ClientIn(t, ns).Sys() }
	issuer := devIssuer(t)
	keyPEM, certPEM := clientKey(t)
	vars := config.Variables{
		"client_secret": config.StringVariable(oidcCanary),
		"private_key":   config.StringVariable(keyPEM),
	}

	var accessor string
	sameAccessor := func(*terraform.State) error {
		got, err := sys().AuthInfoWithContext(ctx, "sso")
		if err != nil {
			return err
		}
		if got.Accessor != accessor {
			return fmt.Errorf("the accessor is %s, was %s: the mount was replaced", got.Accessor, accessor)
		}
		return nil
	}
	update := resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
		plancheck.ExpectResourceAction(oidcSSO, plancheck.ResourceActionUpdate),
	}}
	// Neither secret is ever in the state, nor any attribute holding one.
	noSecrets := resource.ComposeTestCheckFunc(notInState(oidcCanary), notInState("PRIVATE KEY"))
	writeOnlyNull := func(more ...statecheck.StateCheck) []statecheck.StateCheck {
		return append([]statecheck.StateCheck{
			statecheck.ExpectKnownValue(oidcSSO, tfjsonpath.New("client_secret_wo"), knownvalue.Null()),
			statecheck.ExpectKnownValue(oidcSSO, tfjsonpath.New("private_key_wo"), knownvalue.Null()),
		}, more...)
	}

	const (
		secret     = "  client_secret_wo = var.client_secret\n"
		session    = "  session_ttl = \"8h\"\n  mfa_options = { reauthenticate_after = \"1h\" }\n"
		keyJWT     = "  client_auth = \"private_key_jwt\"\n  private_key_wo = var.private_key\n  private_key_wo_version = 1\n"
		assertion  = "  client_assertion_kid = \"warden-1\"\n"
		moreScopes = "  description = \"People, through SSO\"\n  scopes = [\"openid\", \"profile\", \"email\"]\n"
	)
	withKey := oidcConfig(issuer, keyJWT+fmt.Sprintf("  client_certificate = %q\n", certPEM)+assertion+session)

	created := writeOnlyNull(
		statecheck.ExpectKnownValue(oidcSSO, tfjsonpath.New("mount_path"), knownvalue.StringExact("auth/sso/")),
		statecheck.ExpectKnownValue(oidcSSO, tfjsonpath.New("client_auth"), knownvalue.StringExact("client_secret")),
		statecheck.ExpectKnownValue(oidcSSO, tfjsonpath.New("client_secret_wo_version"), knownvalue.Null()),
		statecheck.ExpectKnownValue(oidcSSO, tfjsonpath.New("session_ttl"), knownvalue.StringExact("8h")),
		statecheck.ExpectKnownValue(oidcSSO, tfjsonpath.New("scopes"), knownvalue.ListExact([]knownvalue.Check{
			knownvalue.StringExact("openid"), knownvalue.StringExact("profile"),
		})),
		statecheck.ExpectKnownValue(oidcSSO, tfjsonpath.New("dpop_enabled"), knownvalue.Bool(true)),
		statecheck.ExpectKnownValue(oidcSSO, tfjsonpath.New("mfa_options"), knownvalue.ObjectExact(map[string]knownvalue.Check{
			"require":              knownvalue.Null(),
			"reauthenticate_after": knownvalue.StringExact("1h"),
		})),
	)
	if acctest.CLISupportsIdentity(t) {
		created = append(created, statecheck.ExpectIdentity(oidcSSO, map[string]knownvalue.Check{
			"namespace": knownvalue.StringExact(""),
			"path":      knownvalue.StringExact("sso"),
		}))
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			_, err := sys().AuthInfoWithContext(ctx, "sso")
			return acctest.Gone("auth mount auth/sso/", err)
		},
		Steps: []resource.TestStep{
			// 0. The example plans: its identity provider is made up, and
			// discovery there would fail the apply.
			{
				Config: acctest.ExampleIn(t, ns, "resources/warden_auth_oidc/resource.tf"),
				ConfigVariables: config.Variables{
					"oidc_client_secret": config.StringVariable(oidcCanary),
				},
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			// 1. A mount on the dev server's identity provider, its client
			// secret an ephemeral variable, sent on create.
			{
				Config:            acctest.ConfigIn(ns, oidcConfig(issuer, secret+session)),
				ConfigVariables:   vars,
				ConfigStateChecks: created,
				Check: resource.ComposeTestCheckFunc(noSecrets,
					expectConfig(t, ns, "sso", map[string]any{
						"oidc_discovery_url": issuer,
						"client_id":          "warden-acc",
						"client_auth":        "client_secret",
						"client_secret":      nil,
						"supported_algs":     []any{"ES256"},
						"session_ttl":        "8h0m0s",
						"mfa_options":        map[string]any{"reauthenticate_after": "1h0m0s"},
						"facts":              map[string]any{"preferred_username": "username"},
						"alias_name_source":  "username",
						"entity_kind":        "human",
					}),
					func(s *terraform.State) error {
						accessor = s.RootModule().Resources[oidcSSO].Primary.Attributes["accessor"]
						return nil
					},
				),
			},
			// 2. Another description and scope: the secret is not sent, and
			// Warden keeps it, without which it would refuse the write.
			{
				Config:           acctest.ConfigIn(ns, oidcConfig(issuer, secret+session+moreScopes)),
				ConfigVariables:  vars,
				ConfigPlanChecks: update,
				ConfigStateChecks: writeOnlyNull(
					statecheck.ExpectKnownValue(oidcSSO, tfjsonpath.New("description"), knownvalue.StringExact("People, through SSO"))),
				Check: resource.ComposeTestCheckFunc(sameAccessor, noSecrets,
					expectConfig(t, ns, "sso", map[string]any{"scopes": []any{"openid", "profile", "email"}})),
			},
			// 3. A public client: Warden drops the secret.
			{
				Config:           acctest.ConfigIn(ns, oidcConfig(issuer, "  client_auth = \"none\"\n"+session)),
				ConfigVariables:  vars,
				ConfigPlanChecks: update,
				Check: resource.ComposeTestCheckFunc(sameAccessor,
					expectConfig(t, ns, "sso", map[string]any{"client_auth": "none", "scopes": []any{"openid", "profile"}})),
			},
			// 4. Back to the secret, unversioned: client_auth changed, so it
			// is sent again, without which Warden would refuse the write.
			{
				Config:            acctest.ConfigIn(ns, oidcConfig(issuer, secret+session)),
				ConfigVariables:   vars,
				ConfigPlanChecks:  update,
				ConfigStateChecks: writeOnlyNull(),
				Check: resource.ComposeTestCheckFunc(sameAccessor, noSecrets,
					expectConfig(t, ns, "sso", map[string]any{"client_auth": "client_secret"})),
			},
			// 5. A private key and its certificate: the key is sent, and the
			// secret, left out, is dropped.
			{
				Config:           acctest.ConfigIn(ns, withKey),
				ConfigVariables:  vars,
				ConfigPlanChecks: update,
				ConfigStateChecks: writeOnlyNull(
					statecheck.ExpectKnownValue(oidcSSO, tfjsonpath.New("private_key_wo_version"), knownvalue.Int64Exact(1)),
					statecheck.ExpectKnownValue(oidcSSO, tfjsonpath.New("client_certificate"), knownvalue.StringExact(certPEM))),
				Check: resource.ComposeTestCheckFunc(sameAccessor, noSecrets,
					expectConfig(t, ns, "sso", map[string]any{
						"client_auth":          "private_key_jwt",
						"client_certificate":   certPEM,
						"client_assertion_kid": "warden-1",
						"private_key":          nil,
					})),
			},
			// 6a. terraform import: the version is not imported, the key
			// can't be.
			{
				ResourceName:                         oidcSSO,
				ImportState:                          true,
				ImportStateId:                        "sso",
				ConfigVariables:                      vars,
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "path",
				ImportStateVerifyIgnore:              []string{"private_key_wo_version"},
			},
			// 6b. An import block with the ID: the plan sets the version, so
			// its apply would send the key.
			{
				ResourceName:       oidcSSO,
				ImportState:        true,
				ImportStateKind:    resource.ImportBlockWithID,
				ImportStateId:      "sso",
				ConfigVariables:    vars,
				ExpectNonEmptyPlan: true,
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(oidcSSO, plancheck.ResourceActionUpdate),
					plancheck.ExpectKnownValue(oidcSSO, tfjsonpath.New("private_key_wo_version"), knownvalue.Int64Exact(1)),
				}},
			},
			// 6c. An import block with the identity: Terraform and OpenTofu
			// 1.12 and later.
			{
				ResourceName:       oidcSSO,
				ImportState:        true,
				ImportStateKind:    resource.ImportBlockWithResourceIdentity,
				ConfigVariables:    vars,
				SkipFunc:           acctest.CLIBelow("1.12.0"),
				ExpectNonEmptyPlan: true,
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(oidcSSO, plancheck.ResourceActionUpdate),
				}},
			},
			// 7. Drift: a public client, a session time and a requirement
			// written behind Terraform's back are put back. client_auth
			// changed, so the key is sent again: Warden dropped it.
			{
				PreConfig: func() {
					if _, err := wardenapi.WritePath(ctx, acctest.ClientIn(t, ns), "auth/sso/config", map[string]any{
						"client_auth": "none",
						"session_ttl": "2h",
						"mfa_options": map[string]any{"require": map[string]any{"username": []any{"admin"}}},
					}); err != nil {
						t.Fatal(err)
					}
				},
				Config:           acctest.ConfigIn(ns, withKey),
				ConfigVariables:  vars,
				ConfigPlanChecks: update,
				Check: resource.ComposeTestCheckFunc(sameAccessor, noSecrets,
					expectConfig(t, ns, "sso", map[string]any{
						"client_auth":        "private_key_jwt",
						"client_certificate": certPEM,
						"session_ttl":        "8h0m0s",
						"mfa_options":        map[string]any{"reauthenticate_after": "1h0m0s"},
					})),
			},
			// 8. session_ttl and mfa_options removed: each back to its
			// default.
			{
				Config:           acctest.ConfigIn(ns, oidcConfig(issuer, keyJWT+fmt.Sprintf("  client_certificate = %q\n", certPEM))),
				ConfigVariables:  vars,
				ConfigPlanChecks: update,
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(oidcSSO, tfjsonpath.New("session_ttl"), knownvalue.StringExact("1h")),
					statecheck.ExpectKnownValue(oidcSSO, tfjsonpath.New("client_assertion_kid"), knownvalue.StringExact("")),
					statecheck.ExpectKnownValue(oidcSSO, tfjsonpath.New("mfa_options"), knownvalue.ObjectExact(map[string]knownvalue.Check{
						"require":              knownvalue.Null(),
						"reauthenticate_after": knownvalue.Null(),
					})),
				},
				Check: resource.ComposeTestCheckFunc(sameAccessor,
					expectConfig(t, ns, "sso", map[string]any{
						"session_ttl":          "1h0m0s",
						"client_assertion_kid": "",
						"mfa_options":          map[string]any{},
					})),
			},
		},
	})
}

// What Warden refuses fails the create after the mount exists: the mount is
// saved, tainted, and the next apply replaces it.
func TestAccAuthOIDC_Refused(t *testing.T) {
	ns := acctest.Namespace(t)
	issuer := devIssuer(t)
	keyPEM, _ := clientKey(t)
	_, otherCert := clientKey(t)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			_, err := acctest.ClientIn(t, ns).Sys().AuthInfoWithContext(context.Background(), "sso")
			return acctest.Gone("auth mount auth/sso/", err)
		},
		Steps: []resource.TestStep{
			// An identity provider Warden can't reach: discovery fails.
			{
				Config: acctest.ConfigIn(ns, oidcConfig("http://127.0.0.1:1", "  client_auth = \"none\"\n")),
				ConfigVariables: config.Variables{
					"client_secret": config.StringVariable(oidcCanary),
					"private_key":   config.StringVariable(keyPEM),
				},
				ExpectError: wrapped(`discovery at http://127.0.0.1:1`),
			},
			// A certificate of another key.
			{
				Config: acctest.ConfigIn(ns, oidcConfig(issuer, fmt.Sprintf(`  client_auth = "private_key_jwt"
  private_key_wo = var.private_key
  client_certificate = %q
`, otherCert))),
				ConfigVariables: config.Variables{
					"client_secret": config.StringVariable(oidcCanary),
					"private_key":   config.StringVariable(keyPEM),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(oidcSSO, plancheck.ResourceActionDestroyBeforeCreate),
				}},
				ExpectError: wrapped(`client_certificate: does not certify private_key`),
			},
		},
	})
}

// The dev server's own oidc mount, which its bootstrap block owns, imports
// as it is; Warden refuses any change to it.
func TestAccAuthOIDC_Bootstrap(t *testing.T) {
	acctest.SkipUnlessAcc(t)
	login := fmt.Sprintf(`
resource "warden_auth_oidc" "login" {
  path                  = "oidc"
  DESCRIPTION
  oidc_discovery_url    = %q
  client_id             = "warden-login"
  client_auth           = "none"
  supported_algs        = ["ES256"]
  allowed_redirect_uris = ["http://localhost/oidc/callback"]
}
`, devIssuer(t))
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			// Its settings are the dev server's: the import plans nothing
			// else.
			{
				ResourceName:    "warden_auth_oidc.login",
				ImportState:     true,
				ImportStateKind: resource.ImportBlockWithID,
				ImportStateId:   "oidc",
				Config:          acctest.Config(strings.Replace(login, "DESCRIPTION", "", 1)),
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("warden_auth_oidc.login", plancheck.ResourceActionNoop),
					plancheck.ExpectKnownValue("warden_auth_oidc.login", tfjsonpath.New("session_ttl"),
						knownvalue.StringExact("1h")),
					plancheck.ExpectKnownValue("warden_auth_oidc.login", tfjsonpath.New("mfa_options"),
						knownvalue.ObjectExact(map[string]knownvalue.Check{
							"require":              knownvalue.Null(),
							"reauthenticate_after": knownvalue.Null(),
						})),
				}},
			},
			// A change fails with Warden's refusal.
			{
				Config: acctest.Config(`
import {
  to = warden_auth_oidc.login
  id = "oidc"
}
` + strings.Replace(login, "DESCRIPTION", `description = "Changed"`, 1)),
				ExpectError: wrapped(`auth mount "auth/oidc/" is owned by the server's bootstrap block; edit the server config and restart instead`),
			},
			// Out of the state, never destroyed.
			{
				Config: acctest.Config(`
removed {
  from = warden_auth_oidc.login
  lifecycle {
    destroy = false
  }
}
`),
			},
		},
	})
}

// What ties the attributes together is checked at plan time.
func TestAccAuthOIDC_Validation(t *testing.T) {
	const none = `client_auth = "none"`
	tests := []struct{ lines, want string }{
		{``, `client_auth "client_secret" needs client_secret_wo`},
		{`client_auth = "private_key_jwt"`, `client_auth "private_key_jwt" needs private_key_wo`},
		{none + `
  client_secret_wo = "s"`, `client_secret_wo is not used with client_auth "none"`},
		{none + `
  client_certificate = "c"`, `client_certificate is not used with client_auth "none"`},
		{none + `
  client_secret_wo_version = 1`, `"client_secret_wo" must be specified when "client_secret_wo_version" is specified`},
		{none + `
  alias_name_source = "email"`, `"email" is not a fact this mount publishes: aud, iss, sub`},
		{none + `
  mfa_options = { require = { amr = ["mfa"] } }`, `"amr" is not a fact this mount publishes: aud, iss, sub`},
		{none + `
  facts = { amr = "auth_methods" }
  mfa_options = { require = { amr = ["mfa"] } }`, `"amr" is not a fact this mount publishes: aud, auth_methods, iss, sub`},
		{none + `
  mfa_options = { require = {} }`, `map must contain at least 1 elements`},
		{none + `
  mfa_options = { require = { sub = [""] } }`, `string length must be at least 1`},
		{none + `
  mfa_options = { reauthenticate_after = "1m" }`, `Warden takes a duration from 5m to 8h`},
		{none + `
  scopes = ["profile"]`, `scopes must include "openid"`},
		{none + `
  session_ttl = "9h"`, `Warden takes a duration of at most 8h`},
		{none + `
  session_ttl = "0s"`, `Warden replaces a zero with its default`},
		{none + `
  supported_algs = ["HS256"]`, `value must be one of`},
		{none + `
  allowed_redirect_uris = ["http://localhost/cb#x"]`, `Warden takes an absolute http:// or https:// URL, with no fragment`},
		{none + `
  oidc_discovery_url = "login.example.com"`, `Warden takes an absolute http:// or https:// URL, with no fragment`},
	}
	steps := make([]resource.TestStep, 0, len(tests)+1)
	for _, tt := range tests {
		lines := tt.lines
		if !strings.Contains(lines, "oidc_discovery_url") {
			lines += "\n  oidc_discovery_url = \"https://login.example.com\""
		}
		if !strings.Contains(lines, "allowed_redirect_uris") {
			lines += "\n  allowed_redirect_uris = [\"http://localhost/oidc/callback\"]"
		}
		steps = append(steps, resource.TestStep{
			Config: acctest.Config(strings.Replace(`
resource "warden_auth_oidc" "m" {
  path      = "sso"
  client_id = "warden"
  LINES
}
`, "LINES", lines, 1)),
			PlanOnly:    true,
			ExpectError: wrapped(tt.want),
		})
	}
	// A fact mfa_options requires is published with facts, under the name
	// it requires.
	steps = append(steps, resource.TestStep{
		Config: acctest.Config(`
resource "warden_auth_oidc" "m" {
  path                  = "sso"
  oidc_discovery_url    = "https://login.example.com"
  client_id             = "warden"
  client_auth           = "none"
  allowed_redirect_uris = ["http://localhost/oidc/callback"]
  facts                 = { amr = "auth_methods" }
  mfa_options           = { require = { auth_methods = ["mfa"] } }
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

package provider_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"regexp"
	"strings"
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

const protectedResource = "warden_protected_resource.this"

// ownProtectedResource takes the server's one protected resource for the
// test: it clears the settings now, and again when the test ends, however it
// ends.
func ownProtectedResource(t *testing.T) {
	t.Helper()
	acctest.SkipUnlessAcc(t)
	// Signed in now: the test's context is canceled before cleanup runs.
	sys := acctest.Client(t).Sys()
	reset := func(ctx context.Context) {
		_, err := sys.WriteProtectedResourceConfigWithContext(ctx, &api.ProtectedResourceConfigInput{
			ResourceURL: new(""), AuthorizationServers: []string{}, ResourceDocumentation: new(""),
			CacheTTL: new(time.Duration(0)),
		})
		if err != nil {
			t.Errorf("resetting the protected resource: %v", err)
		}
	}
	reset(t.Context())
	t.Cleanup(func() { reset(context.WithoutCancel(t.Context())) })
}

// freeRootMounts removes the root mounts a test creates, now and when the
// test ends: a root mount a failed run leaves behind would make the next
// run's create fail. Provider mounts go first, as they name the auth mounts.
func freeRootMounts(t *testing.T, providers, auths []string) {
	t.Helper()
	sys := acctest.Client(t).Sys()
	free := func(ctx context.Context) {
		for _, p := range providers {
			if err := sys.UnmountWithContext(ctx, p); err != nil && !diags.NotFound(err) {
				t.Errorf("removing provider mount %s: %v", p, err)
			}
		}
		for _, p := range auths {
			if err := sys.DisableAuthWithContext(ctx, p); err != nil && !diags.NotFound(err) {
				t.Errorf("removing auth mount %s: %v", p, err)
			}
		}
	}
	free(t.Context())
	t.Cleanup(func() { free(context.WithoutCancel(t.Context())) })
}

// prmSettings are the protected resource's settings Warden reads back.
type prmSettings struct {
	Enabled               bool
	ResourceURL           string
	AuthorizationServers  []string
	ResourceDocumentation string
	CacheTTL              time.Duration
}

// prmCleared are the settings a destroy leaves: Warden's defaults.
var prmCleared = prmSettings{CacheTTL: time.Hour}

func protectedResourceIs(t *testing.T, want prmSettings) resource.TestCheckFunc {
	return func(*terraform.State) error {
		got, err := acctest.Client(t).Sys().ReadProtectedResourceConfigWithContext(context.Background())
		if err != nil {
			return err
		}
		have := prmSettings{
			Enabled: got.Enabled, ResourceURL: got.ResourceURL, AuthorizationServers: got.AuthorizationServers,
			ResourceDocumentation: got.ResourceDocumentation, CacheTTL: got.CacheTTL,
		}
		if len(have.AuthorizationServers) == 0 {
			have.AuthorizationServers = nil
		}
		if !reflect.DeepEqual(have, want) {
			return fmt.Errorf("Warden holds the protected resource settings %+v, want %+v", have, want)
		}
		return nil
	}
}

// prmDocument is a protected resource metadata document.
type prmDocument struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers"`
	BearerMethodsSupported []string `json:"bearer_methods_supported"`
	ResourceName           string   `json:"resource_name"`
	ResourceDocumentation  string   `json:"resource_documentation"`
}

// servesDocument checks the document Warden serves for the mount at
// suffix, /v1/<namespace>/<mount>, and its Cache-Control max-age; a nil
// want checks that Warden serves none.
func servesDocument(t *testing.T, suffix string, want *prmDocument, maxAge int) resource.TestCheckFunc {
	return func(*terraform.State) error {
		resp, err := http.Get(acctest.Client(t).Address() + "/.well-known/oauth-protected-resource" + suffix)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			return err
		}
		if want == nil {
			if resp.StatusCode != http.StatusNotFound {
				return fmt.Errorf("Warden answered %s for %s, want 404: %s", resp.Status, suffix, b)
			}
			return nil
		}
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("Warden answered %s for %s: %s", resp.Status, suffix, b)
		}
		var got prmDocument
		if err := json.Unmarshal(b, &got); err != nil {
			return fmt.Errorf("document %q: %w", b, err)
		}
		if !reflect.DeepEqual(got, *want) {
			return fmt.Errorf("Warden serves %+v for %s, want %+v", got, suffix, *want)
		}
		if cc, want := resp.Header.Get("Cache-Control"), fmt.Sprintf("public, max-age=%d", maxAge); cc != want {
			return fmt.Errorf("the document's Cache-Control is %q, want %q", cc, want)
		}
		return nil
	}
}

// prmMounts are a human JWT mount whose issuer is https://idp.example.com,
// an agent JWT mount, both with the key in the file the first verb fills,
// and a rest mount that takes their users and agents. The second verb is
// the body of the protected resource, which "" leaves out. They are in the
// root namespace: two provider configurations in one test share their
// namespace.
const prmMounts = `
resource "warden_auth_jwt" "people" {
  path                   = "prm-people"
  entity_kind            = "human"
  jwt_validation_pubkeys = [file(%[1]q)]
  bound_issuer           = "https://idp.example.com"
}

resource "warden_auth_jwt" "agents" {
  path                   = "prm-agents"
  jwt_validation_pubkeys = [file(%[1]q)]
  bound_issuer           = "https://ci.example.com"
  bound_audiences        = ["warden"]
}

resource "warden_provider_mount" "api" {
  path        = "prm-api"
  type        = "rest"
  description = "The team's API"

  config = {
    auto_auth_path = warden_auth_jwt.agents.mount_path
    user_auth_path = warden_auth_jwt.people.mount_path
    base_url       = "https://api.example.com"
  }
}
%[2]s`

func TestAccProtectedResource(t *testing.T) {
	ownProtectedResource(t)
	freeRootMounts(t, []string{"prm-api"}, []string{"prm-people", "prm-agents"})
	key := jwtKeyFile(t)
	withResource := func(body string) string {
		return acctest.Config(fmt.Sprintf(prmMounts, key,
			"\nresource \"warden_protected_resource\" \"this\" {\n"+body+"\n}\n"))
	}
	minimal := withResource(`  resource_url = "https://warden.example.com"`)
	tuned := withResource(`  resource_url           = "https://warden.example.com/"
  authorization_servers  = ["https://login.example.com/oauth2/default", "http://127.0.0.1:8443/idp"]
  resource_documentation = "https://docs.example.com/warden"
  cache_ttl              = "1d"`)
	moved := withResource(`  resource_url           = "https://prm.example.com"
  resource_documentation = ""`)
	without := acctest.Config(fmt.Sprintf(prmMounts, key, ""))

	const suffix = "/v1/prm-api"
	derived := func(base string) *prmDocument {
		return &prmDocument{
			Resource: base + suffix, AuthorizationServers: []string{"https://idp.example.com"},
			BearerMethodsSupported: []string{"header"}, ResourceName: "The team's API",
		}
	}
	movedSettings := prmSettings{Enabled: true, ResourceURL: "https://prm.example.com", CacheTTL: time.Hour}
	sys := acctest.Client(t).Sys()
	write := func(in *api.ProtectedResourceConfigInput) func() {
		return func() {
			if _, err := sys.WriteProtectedResourceConfigWithContext(context.Background(), in); err != nil {
				t.Fatal(err)
			}
		}
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		CheckDestroy:             protectedResourceIs(t, prmCleared),
		Steps: []resource.TestStep{
			// 0. The URL alone: Warden's defaults, and the document names the
			// issuer of the mount's user auth mount.
			{
				Config: minimal,
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(protectedResource, tfjsonpath.New("authorization_servers"),
						knownvalue.ListExact([]knownvalue.Check{})),
					statecheck.ExpectKnownValue(protectedResource, tfjsonpath.New("resource_documentation"),
						knownvalue.StringExact("")),
					statecheck.ExpectKnownValue(protectedResource, tfjsonpath.New("cache_ttl"),
						knownvalue.StringExact("1h")),
				},
				Check: resource.ComposeTestCheckFunc(
					protectedResourceIs(t, prmSettings{
						Enabled: true, ResourceURL: "https://warden.example.com", CacheTTL: time.Hour,
					}),
					servesDocument(t, suffix, derived("https://warden.example.com"), 3600),
				),
			},
			// 1. Tuned in place. The identifier drops the URL's trailing
			// slash; the state keeps the configuration's spelling of the
			// cache lifetime.
			{
				Config: tuned,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(protectedResource, plancheck.ResourceActionUpdate),
				}},
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(protectedResource, tfjsonpath.New("cache_ttl"),
						knownvalue.StringExact("1d")),
				},
				Check: resource.ComposeTestCheckFunc(
					protectedResourceIs(t, prmSettings{
						Enabled: true, ResourceURL: "https://warden.example.com/",
						AuthorizationServers: []string{
							"https://login.example.com/oauth2/default", "http://127.0.0.1:8443/idp",
						},
						ResourceDocumentation: "https://docs.example.com/warden", CacheTTL: 24 * time.Hour,
					}),
					servesDocument(t, suffix, &prmDocument{
						Resource: "https://warden.example.com" + suffix,
						AuthorizationServers: []string{
							"https://login.example.com/oauth2/default", "http://127.0.0.1:8443/idp",
						},
						BearerMethodsSupported: []string{"header"}, ResourceName: "The team's API",
						ResourceDocumentation: "https://docs.example.com/warden",
					}, 86400),
				),
			},
			// 2. Imported by //. The cache lifetime reads as 24h, which equals
			// the configuration's 1d.
			{
				ResourceName:                         protectedResource,
				Config:                               tuned,
				ImportState:                          true,
				ImportStateId:                        "//",
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "resource_url",
				ImportStateVerifyIgnore:              []string{"cache_ttl"},
			},
			// 3. The optional settings removed, the documentation set
			// empty: Warden clears them, and the document names the mount's
			// issuer again.
			{
				Config: moved,
				Check: resource.ComposeTestCheckFunc(
					protectedResourceIs(t, movedSettings),
					servesDocument(t, suffix, derived("https://prm.example.com"), 3600),
				),
			},
			// 4. Changed outside Terraform: put back.
			{
				PreConfig: write(&api.ProtectedResourceConfigInput{
					AuthorizationServers: []string{"https://other.example.com"}, CacheTTL: new(5 * time.Minute),
				}),
				Config: moved,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(protectedResource, plancheck.ResourceActionUpdate),
				}},
				Check: protectedResourceIs(t, movedSettings),
			},
			// 5. Turned off outside Terraform: created again.
			{
				PreConfig: write(&api.ProtectedResourceConfigInput{ResourceURL: new("")}),
				Config:    moved,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(protectedResource, plancheck.ResourceActionCreate),
				}},
				Check: resource.ComposeTestCheckFunc(
					protectedResourceIs(t, movedSettings),
					servesDocument(t, suffix, derived("https://prm.example.com"), 3600),
				),
			},
			// 6. Destroyed, the mount kept: no document, and the settings
			// cleared.
			{
				Config: without,
				Check: resource.ComposeTestCheckFunc(
					protectedResourceIs(t, prmCleared),
					servesDocument(t, suffix, nil, 0),
				),
			},
		},
	})
}

// The example, its mounts in the root namespace. Its Okta mount fetches
// Okta's discovery document at each config write: it is planned as
// written, and applied with a key and Okta's issuer in its place.
func TestAccProtectedResource_Example(t *testing.T) {
	ownProtectedResource(t)
	freeRootMounts(t, []string{"github-mcp"}, []string{"okta", "spiffe"})
	example := acctest.Example(t, "resources/warden_protected_resource/resource.tf")
	const discovery = `  oidc_discovery_url = "https://acme.okta.com/oauth2/default"` + "\n"
	if !strings.Contains(example, discovery) {
		t.Fatal("the example's Okta mount has no oidc_discovery_url")
	}
	local := strings.Replace(example, discovery, fmt.Sprintf("  jwt_validation_pubkeys = [file(%q)]\n"+
		"  bound_issuer = \"https://acme.okta.com/oauth2/default\"\n", jwtKeyFile(t)), 1)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		CheckDestroy:             protectedResourceIs(t, prmCleared),
		Steps: []resource.TestStep{
			{Config: example, PlanOnly: true, ExpectNonEmptyPlan: true},
			{
				Config: local,
				Check: resource.ComposeTestCheckFunc(
					protectedResourceIs(t, prmSettings{
						Enabled: true, ResourceURL: "https://warden.example.com", CacheTTL: time.Hour,
					}),
					servesDocument(t, "/v1/github-mcp", &prmDocument{
						Resource:               "https://warden.example.com/v1/github-mcp",
						AuthorizationServers:   []string{"https://acme.okta.com/oauth2/default"},
						BearerMethodsSupported: []string{"header"},
						ResourceName:           "GitHub's MCP server, for an employee",
					}, 3600),
				),
			},
		},
	})
}

func TestAccProtectedResource_ExampleAuthorizationServers(t *testing.T) {
	ownProtectedResource(t)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		CheckDestroy:             protectedResourceIs(t, prmCleared),
		Steps: []resource.TestStep{
			{
				Config: acctest.Example(t, "resources/warden_protected_resource/resource_authorization_servers.tf"),
				Check: protectedResourceIs(t, prmSettings{
					Enabled: true, ResourceURL: "https://warden.example.com",
					AuthorizationServers:  []string{"https://login.example.com/oauth2/default"},
					ResourceDocumentation: "https://docs.example.com/warden/mcp", CacheTTL: 15 * time.Minute,
				}),
			},
		},
	})
}

func TestAccProtectedResource_RootOnly(t *testing.T) {
	ns := acctest.Namespace(t)
	ownProtectedResource(t)
	const hcl = `
resource "warden_protected_resource" "this" {
  resource_url = "https://warden.example.com"
}
`
	inRoot, inChild := acctest.Config(hcl), acctest.ConfigIn(ns, hcl)
	refused := regexp.MustCompile(`warden_protected_resource is managed from the root namespace(.|\n)*This ` +
		`provider's\s+namespace\s+is\s+` + regexp.QuoteMeta(ns))
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			// The plan, before anything exists.
			{Config: inChild, PlanOnly: true, ExpectError: refused},
			// An import.
			{
				ResourceName:  protectedResource,
				Config:        inChild,
				ImportState:   true,
				ImportStateId: "//",
				ExpectError:   refused,
			},
			{Config: inRoot},
			// A plan, the protected resource in the state.
			{Config: inChild, ExpectError: refused},
			// A destroy.
			{Config: inChild, Destroy: true, ExpectError: refused},
			// Nothing changed.
			{Config: inRoot, PlanOnly: true},
		},
	})
}

// A destroy with -refresh=false reaches Delete without a Read: it refuses
// too.
func TestAccProtectedResource_RootOnlyNoRefresh(t *testing.T) {
	ns := acctest.Namespace(t)
	ownProtectedResource(t)
	const hcl = `
resource "warden_protected_resource" "this" {
  resource_url = "https://warden.example.com"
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
				ExpectError: regexp.MustCompile(`warden_protected_resource is managed from the root namespace`),
			},
			{Config: acctest.Config(hcl), PlanOnly: true},
		},
	})
}

// A protected resource that Warden serves no documents for can't be
// imported.
func TestAccProtectedResource_ImportOff(t *testing.T) {
	ownProtectedResource(t)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				ResourceName: protectedResource,
				Config: acctest.Config("resource \"warden_protected_resource\" \"this\" {\n" +
					"  resource_url = \"https://warden.example.com\"\n}\n"),
				ImportState:   true,
				ImportStateId: "//",
				ExpectError:   regexp.MustCompile(`Cannot import non-existent remote object`),
			},
		},
	})
}

// What Warden would refuse fails the plan. The lines are the protected
// resource's body; the wants are text, not patterns.
func TestAccProtectedResource_Validation(t *testing.T) {
	const url = `resource_url = "https://warden.example.com"` + "\n"
	tests := []struct{ lines, want string }{
		{`resource_url = "http://warden.example.com"`, `Warden takes http:// on a loopback host only, for a ` +
			`test: clients reach Warden at this address over the internet`},
		{`resource_url = "warden.example.com"`, `write an absolute https:// URL, such as https://warden.example.com`},
		{`resource_url = ""`, `write an absolute https:// URL, such as https://warden.example.com`},
		{`resource_url = "https://warden.example.com?v=1"`, `a resource URL has no query or fragment`},
		{`resource_url = "https://warden.example.com/ "`, `write it with no space around it`},
		{url + `authorization_servers = ["https://login.example.com", "https://login.example.com"]`,
			`This attribute contains duplicate values of: "https://login.example.com"`},
		{url + `authorization_servers = ["http://login.example.com"]`,
			`Warden takes http:// on a loopback host only, for a test: a client sends its user's browser there`},
		{url + `authorization_servers = ["https://login.example.com#idp"]`, `an authorization server has no query or fragment`},
		{url + `authorization_servers = [""]`, `write an absolute https:// URL`},
		{url + `resource_documentation = "http://docs.example.com"`,
			`Warden takes http:// on a loopback host only, for a test: Warden publishes it to clients`},
		{url + `resource_documentation = "docs"`, `write an absolute https:// URL`},
		{url + `cache_ttl = "0s"`, `Warden replaces a zero with its default; leave the attribute out for the default`},
		{url + `cache_ttl = "1.5s"`, `Warden keeps it in whole seconds and would cut the fraction`},
		{url + `cache_ttl = "-1h"`, `a duration can't be negative`},
	}
	var steps []resource.TestStep
	for _, tt := range tests {
		words := strings.Fields(regexp.QuoteMeta(tt.want))
		steps = append(steps, resource.TestStep{
			Config: acctest.Config(fmt.Sprintf("resource \"warden_protected_resource\" \"this\" {\n%s\n}\n",
				tt.lines)),
			PlanOnly:    true,
			ExpectError: regexp.MustCompile(strings.Join(words, `\s+`)),
		})
	}
	for _, id := range []string{"prm", "team-a//"} {
		steps = append(steps, resource.TestStep{
			ResourceName:  protectedResource,
			Config:        acctest.Config("resource \"warden_protected_resource\" \"this\" {\n" + url + "}\n"),
			ImportState:   true,
			ImportStateId: id,
			ExpectError: regexp.MustCompile(`there\s+is\s+one\s+protected\s+resource,\s+in\s+no\s+namespace.\s+` +
				`Expected\s+//`),
		})
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps:                    steps,
	})
}

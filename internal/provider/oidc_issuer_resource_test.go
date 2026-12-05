package provider_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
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

const oidcIssuer = "warden_oidc_issuer.this"

// issuerURL is the tests' issuer URL.
const issuerURL = "https://oidc.example.com"

// masked is a secret as Warden reads it back.
const masked = "***********"

// ownOIDCIssuer takes the server's one issuer for the test: it disables it
// and removes its publisher now, and again when the test ends, however it
// ends, so that no publisher points at a test's closed server.
func ownOIDCIssuer(t *testing.T) {
	t.Helper()
	acctest.SkipUnlessAcc(t)
	// Signed in now: the test's context is canceled before cleanup runs.
	sys := acctest.Client(t).Sys()
	reset := func(ctx context.Context) {
		disabled := false
		_, err := sys.WriteOIDCIssuerConfigWithContext(ctx, &api.OIDCIssuerConfigInput{
			Enabled: &disabled, Publisher: map[string]string{"type": "none"},
		})
		if err != nil {
			t.Errorf("resetting the OIDC issuer: %v", err)
		}
	}
	reset(t.Context())
	t.Cleanup(func() { reset(context.WithoutCancel(t.Context())) })
}

// issuerSettings are the issuer's settings Warden reads back.
type issuerSettings struct {
	Enabled                                                        bool
	IssuerURL                                                      string
	AssertionTTL, KeyRotationPeriod, JWKSCacheTTL, RetiredKeyGrace time.Duration
	Publisher                                                      map[string]string
}

// issuerDefaults are the settings of an issuer at issuerURL with Warden's
// defaults, and publisher.
func issuerDefaults(publisher map[string]string) issuerSettings {
	return issuerSettings{
		Enabled: true, IssuerURL: issuerURL, AssertionTTL: 5 * time.Minute, JWKSCacheTTL: time.Minute,
		RetiredKeyGrace: time.Hour, Publisher: publisher,
	}
}

// oidcIssuerIs checks Warden's issuer has want.
func oidcIssuerIs(t *testing.T, want issuerSettings) resource.TestCheckFunc {
	return func(*terraform.State) error {
		c, err := acctest.Client(t).Sys().ReadOIDCIssuerConfigWithContext(context.Background())
		if err != nil {
			return err
		}
		got := issuerSettings{
			Enabled: c.Enabled, IssuerURL: c.IssuerURL, AssertionTTL: c.AssertionTTL,
			KeyRotationPeriod: c.KeyRotationPeriod, JWKSCacheTTL: c.JWKSCacheTTL, RetiredKeyGrace: c.RetiredKeyGrace,
			Publisher: c.Publisher,
		}
		if !reflect.DeepEqual(got, want) {
			return fmt.Errorf("Warden's issuer is\n%+v\nwant\n%+v", got, want)
		}
		return nil
	}
}

// discovery is the part of a discovery document the tests check.
type discovery struct {
	Issuer  string `json:"issuer"`
	JWKSURI string `json:"jwks_uri"`
}

// checkDiscovery checks body is the discovery document of an issuer at url.
func checkDiscovery(body []byte, url string) error {
	var d discovery
	if err := json.Unmarshal(body, &d); err != nil {
		return fmt.Errorf("discovery document %q: %w", body, err)
	}
	if d.Issuer != url || d.JWKSURI != url+"/oidc/jwks" {
		return fmt.Errorf("discovery document names %+v, want the issuer %s", d, url)
	}
	return nil
}

// keyIDs are the IDs of the keys in a JWKS.
func keyIDs(body []byte) ([]string, error) {
	var jwks struct {
		Keys []struct {
			KID string `json:"kid"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(body, &jwks); err != nil {
		return nil, fmt.Errorf("JWKS %q: %w", body, err)
	}
	var ids []string
	for _, k := range jwks.Keys {
		ids = append(ids, k.KID)
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("JWKS %s has no key", body)
	}
	slices.Sort(ids)
	return ids, nil
}

// publishedTo checks dir holds the documents of an issuer at url, and
// keeps the IDs of its keys in *kids, or checks they are still *kids.
func publishedTo(dir, url string, kids *[]string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		b, err := os.ReadFile(filepath.Join(dir, ".well-known", "openid-configuration"))
		if err != nil {
			return err
		}
		if err := checkDiscovery(b, url); err != nil {
			return err
		}
		if b, err = os.ReadFile(filepath.Join(dir, "oidc", "jwks")); err != nil {
			return err
		}
		ids, err := keyIDs(b)
		switch {
		case err != nil:
			return err
		case *kids != nil && !slices.Equal(ids, *kids):
			return fmt.Errorf("the issuer signs with %v, want %v still", ids, *kids)
		}
		*kids = ids
		return nil
	}
}

// fakeStore is an HTTP server that takes the issuer's documents as an
// http_put target or an S3 endpoint: it keeps each PUT, and refuses them
// while failing is set.
type fakeStore struct {
	*httptest.Server
	failing atomic.Bool
	mu      sync.Mutex
	puts    []storedPut
}

type storedPut struct {
	path   string
	header http.Header
	body   string
}

func newFakeStore(t *testing.T) *fakeStore {
	t.Helper()
	s := &fakeStore{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		switch {
		case err != nil:
			http.Error(w, err.Error(), http.StatusBadRequest)
		case r.Method != http.MethodPut:
			http.Error(w, "PUT only", http.StatusMethodNotAllowed)
		case s.failing.Load():
			http.Error(w, "the store refuses writes", http.StatusForbidden)
		default:
			s.mu.Lock()
			s.puts = append(s.puts, storedPut{path: r.URL.Path, header: r.Header.Clone(), body: string(b)})
			s.mu.Unlock()
		}
	}))
	t.Cleanup(s.Close)
	return s
}

// forget forgets the PUTs so far, so that a check sees the next ones only.
func (s *fakeStore) forget() resource.TestCheckFunc {
	return func(*terraform.State) error {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.puts = nil
		return nil
	}
}

// stored checks the store took the documents of the issuer at issuerURL
// since it last forgot, at prefix, each PUT passing check. Warden may publish twice
// in a write: once as it sets the issuer up, once after.
func (s *fakeStore) stored(prefix string, check func(http.Header) error) resource.TestCheckFunc {
	return func(*terraform.State) error {
		s.mu.Lock()
		defer s.mu.Unlock()
		var paths []string
		for _, p := range s.puts {
			paths = append(paths, p.path)
			if err := check(p.header); err != nil {
				return fmt.Errorf("PUT %s: %w", p.path, err)
			}
			if strings.HasSuffix(p.path, "/openid-configuration") && !strings.Contains(p.body, `"issuer":"`+issuerURL+`"`) {
				return fmt.Errorf("PUT %s sent %q, want the discovery document of %s", p.path, p.body, issuerURL)
			}
		}
		slices.Sort(paths)
		want := []string{prefix + "/.well-known/openid-configuration", prefix + "/oidc/jwks"}
		if !slices.Equal(slices.Compact(paths), want) {
			return fmt.Errorf("the store took %v, want %v", paths, want)
		}
		return nil
	}
}

// header checks a PUT's header name is want, "" for none.
func header(name, want string) func(http.Header) error {
	return func(h http.Header) error {
		if got := h.Get(name); got != want {
			return fmt.Errorf("%s is %q, want %q", name, got, want)
		}
		return nil
	}
}

// signedWith checks a PUT is signed with the AWS access key id.
func signedWith(id string) func(http.Header) error {
	return func(h http.Header) error {
		if got := h.Get("Authorization"); !strings.Contains(got, "Credential="+id+"/") {
			return fmt.Errorf("Authorization is %q, want a signature with %s", got, id)
		}
		return nil
	}
}

func TestAccOIDCIssuer(t *testing.T) {
	ownOIDCIssuer(t)
	dir := t.TempDir()
	const url, moved = issuerURL, "https://issuer.example.com"
	published := map[string]string{"type": "local_file", "dir": dir}
	first := acctest.Config(fmt.Sprintf(`
resource "warden_oidc_issuer" "this" {
  issuer_url = %q

  publisher = {
    type = "local_file"
    dir  = %q
  }
}
`, url, dir))
	tuned := acctest.Config(fmt.Sprintf(`
resource "warden_oidc_issuer" "this" {
  issuer_url          = %q
  assertion_ttl       = "10m"
  key_rotation_period = "48h"
  jwks_cache_ttl      = "5m"
  retired_key_grace   = "2h"

  publisher = {
    type = "local_file"
    dir  = %q
  }
}
`, moved, dir))
	tunedSettings := issuerSettings{
		Enabled: true, IssuerURL: moved, AssertionTTL: 10 * time.Minute, KeyRotationPeriod: 48 * time.Hour,
		JWKSCacheTTL: 5 * time.Minute, RetiredKeyGrace: 2 * time.Hour, Publisher: published,
	}
	disabled := strings.Replace(tuned, `assertion_ttl`, "enabled             = false\n  assertion_ttl", 1)
	unpublished := acctest.Config(fmt.Sprintf(`
resource "warden_oidc_issuer" "this" {
  issuer_url = %q
}
`, url))
	var kids []string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		// Destroy disables the issuer and removes its publisher; the rest
		// stays.
		CheckDestroy: oidcIssuerIs(t, issuerSettings{
			IssuerURL: url, AssertionTTL: 5 * time.Minute, JWKSCacheTTL: time.Minute, RetiredKeyGrace: time.Hour,
			Publisher: map[string]string{"type": "none"},
		}),
		Steps: []resource.TestStep{
			{
				Config: first,
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(oidcIssuer, tfjsonpath.New("ready"), knownvalue.Bool(true)),
					statecheck.ExpectKnownValue(oidcIssuer, tfjsonpath.New("assertion_ttl"), knownvalue.StringExact("5m")),
				},
				Check: resource.ComposeTestCheckFunc(
					oidcIssuerIs(t, issuerDefaults(published)),
					publishedTo(dir, url, &kids),
				),
			},
			// Destroyed: disabled, its publisher removed, the rest kept.
			// Created again, it signs with the same keys.
			{
				Config:  first,
				Destroy: true,
				Check: oidcIssuerIs(t, issuerSettings{
					IssuerURL: url, AssertionTTL: 5 * time.Minute, JWKSCacheTTL: time.Minute, RetiredKeyGrace: time.Hour,
					Publisher: map[string]string{"type": "none"},
				}),
			},
			{Config: first, Check: resource.ComposeTestCheckFunc(
				oidcIssuerIs(t, issuerDefaults(published)),
				publishedTo(dir, url, &kids),
			)},
			// Each setting changes in place, and the documents are
			// published again.
			{
				Config: tuned,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction(oidcIssuer, plancheck.ResourceActionUpdate)},
				},
				// A rotation period publishes the next key too: the keys
				// are not compared.
				Check: resource.ComposeTestCheckFunc(oidcIssuerIs(t, tunedSettings), publishedTo(dir, moved, new([]string))),
			},
			{
				ResourceName:                         oidcIssuer,
				Config:                               tuned,
				ImportState:                          true,
				ImportStateId:                        "//",
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "issuer_url",
			},
			// A change by hand shows in the plan, and is undone.
			{
				PreConfig: func() {
					ttl := 7 * time.Minute
					_, err := acctest.Client(t).Sys().WriteOIDCIssuerConfigWithContext(context.Background(),
						&api.OIDCIssuerConfigInput{AssertionTTL: &ttl})
					if err != nil {
						t.Fatal(err)
					}
				},
				Config: tuned,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(oidcIssuer, plancheck.ResourceActionUpdate),
						plancheck.ExpectKnownValue(oidcIssuer, tfjsonpath.New("assertion_ttl"), knownvalue.StringExact("10m")),
					},
				},
				Check: oidcIssuerIs(t, tunedSettings),
			},
			{
				Config: disabled,
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(oidcIssuer, tfjsonpath.New("ready"), knownvalue.Bool(false)),
				},
				Check: oidcIssuerIs(t, issuerSettings{
					IssuerURL: moved, AssertionTTL: 10 * time.Minute, KeyRotationPeriod: 48 * time.Hour,
					JWKSCacheTTL: 5 * time.Minute, RetiredKeyGrace: 2 * time.Hour, Publisher: published,
				}),
			},
			// The publisher removed, and the settings left out back to
			// their defaults.
			{
				Config: unpublished,
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(oidcIssuer, tfjsonpath.New("publisher"), knownvalue.Null()),
				},
				Check: oidcIssuerIs(t, issuerDefaults(map[string]string{"type": "none"})),
			},
		},
	})
}

// The header's value is sent on create and when its version changes; left
// out, the header is no longer sent, whether a version came with it or
// not. A failed publish is retried by the next apply.
func TestAccOIDCIssuer_HTTPPut(t *testing.T) {
	ownOIDCIssuer(t)
	store := newFakeStore(t)
	const url = issuerURL
	// hcl is the configuration with the header, its version left out for 0.
	hcl := func(version int, ttl string) string {
		versioned := ""
		if version > 0 {
			versioned = fmt.Sprintf("  publisher_secret_wo_version = %d\n", version)
		}
		return acctest.Config(fmt.Sprintf(`
variable "upload_token" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "warden_oidc_issuer" "this" {
  issuer_url    = %q
  assertion_ttl = %q

  publisher = {
    type        = "http_put"
    base_url    = "%s/issuer"
    auth_header = "X-Upload-Token"
  }

  publisher_secret_wo = var.upload_token
%s}
`, url, ttl, store.URL, versioned))
	}
	unauthenticated := func(ttl string) string {
		return acctest.Config(fmt.Sprintf(`
resource "warden_oidc_issuer" "this" {
  issuer_url    = %q
  assertion_ttl = %q

  publisher = {
    type     = "http_put"
    base_url = "%s/issuer"
  }
}
`, url, ttl, store.URL))
	}
	token := func(v string) config.Variables { return config.Variables{"upload_token": config.StringVariable(v)} }
	noToken := func(h http.Header) error {
		if err := header("X-Upload-Token", "")(h); err != nil {
			return err
		}
		return header("Authorization", "")(h)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config:          hcl(0, "5m"),
				ConfigVariables: token("t0k3n-1"),
				Check: resource.ComposeTestCheckFunc(
					store.stored("/issuer", func(h http.Header) error {
						if err := header("Cache-Control", "public, max-age=60")(h); err != nil {
							return err
						}
						return header("X-Upload-Token", "t0k3n-1")(h)
					}),
					oidcIssuerIs(t, issuerDefaults(map[string]string{
						"type": "http_put", "base_url": store.URL + "/issuer", "auth_header": "X-Upload-Token",
						"auth_value": masked,
					})),
					notInState("t0k3n-1"),
					store.forget(),
				),
			},
			// A new value alone is not sent: Terraform can't see it change.
			{
				Config:          hcl(0, "6m"),
				ConfigVariables: token("t0k3n-2"),
				Check:           resource.ComposeTestCheckFunc(store.stored("/issuer", header("X-Upload-Token", "t0k3n-1")), store.forget()),
			},
			// Left out, the value Warden holds is removed, though nothing
			// Terraform sees changed with it.
			{
				Config: unauthenticated("6m"),
				Check: resource.ComposeTestCheckFunc(
					store.stored("/issuer", noToken),
					oidcIssuerIs(t, issuerSettings{
						Enabled: true, IssuerURL: url, AssertionTTL: 6 * time.Minute, JWKSCacheTTL: time.Minute,
						RetiredKeyGrace: time.Hour,
						Publisher:       map[string]string{"type": "http_put", "base_url": store.URL + "/issuer"},
					}),
					store.forget(),
				),
			},
			{
				Config:          hcl(1, "6m"),
				ConfigVariables: token("t0k3n-2"),
				Check:           resource.ComposeTestCheckFunc(store.stored("/issuer", header("X-Upload-Token", "t0k3n-2")), store.forget()),
			},
			{
				Config:          hcl(2, "6m"),
				ConfigVariables: token("t0k3n-3"),
				Check:           resource.ComposeTestCheckFunc(store.stored("/issuer", header("X-Upload-Token", "t0k3n-3")), store.forget()),
			},
			// Left out with its version, too.
			{
				Config: unauthenticated("6m"),
				Check:  resource.ComposeTestCheckFunc(store.stored("/issuer", noToken), store.forget()),
			},
			// Warden saves the settings, then fails to publish them.
			{
				PreConfig:   func() { store.failing.Store(true) },
				Config:      unauthenticated("7m"),
				ExpectError: regexp.MustCompile(`publishing failed(.|\n)*returned status 403`),
			},
			// The next plan writes them again.
			{
				PreConfig: func() { store.failing.Store(false) },
				Config:    unauthenticated("7m"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction(oidcIssuer, plancheck.ResourceActionUpdate)},
				},
				Check: store.stored("/issuer", noToken),
			},
		},
	})
}

// The access key's secret is sent with it: a new key, and its secret.
func TestAccOIDCIssuer_S3(t *testing.T) {
	ownOIDCIssuer(t)
	store := newFakeStore(t)
	const url = issuerURL
	hcl := func(id string) string {
		return acctest.Config(fmt.Sprintf(`
variable "secret_access_key" {
  type      = string
  sensitive = true
  ephemeral = true
  default   = null
}

resource "warden_oidc_issuer" "this" {
  issuer_url = %q

  publisher = {
    type          = "s3"
    bucket        = "acc-issuer"
    region        = "eu-west-1"
    prefix        = "warden"
    endpoint      = %q
    access_key_id = %q
  }

  publisher_secret_wo = var.secret_access_key
}
`, url, store.URL, id))
	}
	secret := func(v string) config.Variables {
		return config.Variables{"secret_access_key": config.StringVariable(v)}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config:          hcl("AKIAACCTEST000000001"),
				ConfigVariables: secret("secret-1"),
				Check: resource.ComposeTestCheckFunc(
					store.stored("/acc-issuer/warden", signedWith("AKIAACCTEST000000001")),
					oidcIssuerIs(t, issuerDefaults(map[string]string{
						"type": "s3", "bucket": "acc-issuer", "region": "eu-west-1", "prefix": "warden",
						"endpoint": store.URL, "access_key_id": "AKIAACCTEST000000001",
						"secret_access_key": masked,
					})),
					store.forget(),
				),
			},
			// A new key without its secret fails the plan.
			{
				Config:      hcl("AKIAACCTEST000000002"),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`A new access_key_id is sent with its secret access key: set\s+publisher_secret_wo`),
			},
			{
				Config:          hcl("AKIAACCTEST000000002"),
				ConfigVariables: secret("secret-2"),
				Check:           store.stored("/acc-issuer/warden", signedWith("AKIAACCTEST000000002")),
			},
		},
	})
}

func TestAccOIDCIssuer_Example(t *testing.T) {
	ownOIDCIssuer(t)
	store := newFakeStore(t)
	vars := config.Variables{"publisher_secret_access_key": config.StringVariable("acc-secret-access-key")}
	example := acctest.Example(t, "resources/warden_oidc_issuer/resource.tf")
	// The example's bucket, at the fake store.
	const region = `    region        = "eu-west-1"` + "\n"
	if !strings.Contains(example, region) {
		t.Fatal("the example's publisher has no region")
	}
	local := strings.Replace(example, region, region+fmt.Sprintf("    endpoint      = %q\n", store.URL), 1)
	const url = issuerURL
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{Config: example, ConfigVariables: vars, PlanOnly: true, ExpectNonEmptyPlan: true},
			{
				Config:          local,
				ConfigVariables: vars,
				Check: resource.ComposeTestCheckFunc(
					oidcIssuerIs(t, issuerSettings{
						Enabled: true, IssuerURL: url, AssertionTTL: 5 * time.Minute,
						KeyRotationPeriod: 720 * time.Hour, JWKSCacheTTL: time.Minute, RetiredKeyGrace: time.Hour,
						Publisher: map[string]string{
							"type": "s3", "bucket": "example-oidc-issuer", "region": "eu-west-1",
							"endpoint": store.URL, "access_key_id": "AKIAIOSFODNN7EXAMPLE",
							"secret_access_key": masked,
						},
					}),
					store.stored("/example-oidc-issuer", signedWith("AKIAIOSFODNN7EXAMPLE")),
					notInState("acc-secret-access-key"),
				),
			},
			// Imported: all but the secret's version, which Warden doesn't
			// keep.
			{
				ResourceName:                         oidcIssuer,
				Config:                               local,
				ConfigVariables:                      vars,
				ImportState:                          true,
				ImportStateId:                        "//",
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "issuer_url",
				ImportStateVerifyIgnore:              []string{"publisher_secret_wo_version"},
			},
		},
	})
}

// The issuer is refused from a provider in a namespace, by the plan, an
// import and a destroy, before any request: Warden's refusal would read as
// a missing grant.
func TestAccOIDCIssuer_RootOnly(t *testing.T) {
	ns := acctest.Namespace(t)
	ownOIDCIssuer(t)
	const hcl = `
resource "warden_oidc_issuer" "this" {
  issuer_url = "https://oidc.example.com"
}
`
	inRoot, inChild := acctest.Config(hcl), acctest.ConfigIn(ns, hcl)
	refused := regexp.MustCompile(`warden_oidc_issuer is managed from the root namespace(.|\n)*This provider's\s+` +
		`namespace\s+is\s+` + regexp.QuoteMeta(ns))
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			// The plan, before anything exists.
			{Config: inChild, PlanOnly: true, ExpectError: refused},
			// An import.
			{
				ResourceName:  oidcIssuer,
				Config:        inChild,
				ImportState:   true,
				ImportStateId: "//",
				ExpectError:   refused,
			},
			{Config: inRoot},
			// A plan, the issuer in the state.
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
func TestAccOIDCIssuer_RootOnlyNoRefresh(t *testing.T) {
	ns := acctest.Namespace(t)
	ownOIDCIssuer(t)
	const hcl = `
resource "warden_oidc_issuer" "this" {
  issuer_url = "https://oidc.example.com"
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
				ExpectError: regexp.MustCompile(`warden_oidc_issuer is managed from the root namespace`),
			},
			{Config: acctest.Config(hcl), PlanOnly: true},
		},
	})
}

// What Warden would refuse fails the plan. The lines replace the issuer's
// URL; the wants are text, not patterns.
func TestAccOIDCIssuer_Validation(t *testing.T) {
	tests := []struct{ lines, want string }{
		{`issuer_url = "https://oidc.example.com/"`,
			`write it with no trailing slash, "https://oidc.example.com": the tokens' iss keeps it`},
		{`issuer_url = "http://oidc.example.com"`, `Warden takes http:// on a loopback host only, for a test`},
		{`issuer_url = "oidc.example.com"`, `write an absolute https:// URL, such as https://warden.example.com`},
		{`issuer_url = "https://oidc.example.com?v=1"`, `an issuer URL has no query or fragment`},
		{`issuer_url = " https://oidc.example.com"`,
			`Warden trims the spaces around it and would store "https://oidc.example.com"; write that`},
		{"issuer_url = \"https://oidc.example.com\"\nassertion_ttl = \"30s\"", `Warden takes a duration of at least 1m`},
		{"issuer_url = \"https://oidc.example.com\"\njwks_cache_ttl = \"0s\"",
			`Warden replaces a zero with its default; leave the attribute out for the default`},
		{"issuer_url = \"https://oidc.example.com\"\nretired_key_grace = \"1.5s\"",
			`Warden keeps it in whole seconds and would cut the fraction`},
		{"issuer_url = \"https://oidc.example.com\"\nkey_rotation_period = \"1m\"",
			`Warden takes a key_rotation_period longer than jwks_cache_ttl, 1m`},
		{"issuer_url = \"https://oidc.example.com\"\nkey_rotation_period = \"1h\"\njwks_cache_ttl = \"2h\"",
			`Warden takes a key_rotation_period longer than jwks_cache_ttl, 2h`},
		{"issuer_url = \"https://oidc.example.com\"\npublisher = { type = \"ftp\" }", `value must be one of:`},
		{"issuer_url = \"https://oidc.example.com\"\npublisher = { type = \"local_file\" }",
			`A local_file publisher needs dir.`},
		{"issuer_url = \"https://oidc.example.com\"\npublisher = { type = \"local_file\", dir = \"/srv\", bucket = \"b\" }",
			`bucket is not a key of a local_file publisher, which takes dir.`},
		{"issuer_url = \"https://oidc.example.com\"\npublisher = { type = \"gcs\", bucket = \"b\", region = \"r\" }",
			`region is not a key of a gcs publisher, which takes bucket, prefix, endpoint and rotation_period.`},
		{"issuer_url = \"https://oidc.example.com\"\npublisher = { type = \"local_file\", dir = \"/srv\" }\npublisher_secret_wo = \"s\"",
			`A local_file publisher takes no secret: leave publisher_secret_wo out.`},
		{"issuer_url = \"https://oidc.example.com\"\npublisher_secret_wo = \"s\"",
			`publisher_secret_wo is the publisher's secret, and there is no publisher`},
		{"issuer_url = \"https://oidc.example.com\"\npublisher = { type = \"http_put\", base_url = \"https://store.example.com\", auth_header = \"X-Token\" }",
			`auth_header names the header Warden sends publisher_secret_wo in, and there is no secret`},
		{"issuer_url = \"https://oidc.example.com\"\npublisher = { type = \"http_put\", base_url = \"ftp://store.example.com\" }",
			`Warden takes an absolute http:// or https:// URL, with no fragment`},
		{"issuer_url = \"https://oidc.example.com\"\npublisher = { type = \"local_file\", dir = \" /srv\" }",
			`Warden trims the spaces around it and would store "/srv"; write that`},
		{"issuer_url = \"https://oidc.example.com\"\npublisher = { type = \"s3\", bucket = \"b\", region = \"r\", access_key_id = \"AKIAEXAMPLE\" }",
			`An s3 publisher needs its secret access key: set publisher_secret_wo.`},
		{"issuer_url = \"https://oidc.example.com\"\npublisher = { type = \"gcs\", bucket = \"b\", rotation_period = \"12h\" }\npublisher_secret_wo = \"{}\"",
			`Warden takes a duration of at least 24h`},
		{"issuer_url = \"https://oidc.example.com\"\npublisher = { type = \"gcs\", bucket = \"b\", rotation_period = \"30d\" }\npublisher_secret_wo = \"{}\"",
			`write it as a Go duration, with its unit, such as 30s, 15m or 1h30m`},
		{"issuer_url = \"https://oidc.example.com\"\npublisher = { type = \"s3\", bucket = \"b\", region = \"r\", access_key_id = \"ASIAEXAMPLE\", rotation_period = \"720h\" }\npublisher_secret_wo = \"s\"",
			`Warden rotates an IAM user's access key only, whose ID starts with AKIA`},
		{"issuer_url = \"https://oidc.example.com\"\npublisher_secret_wo_version = 1",
			`Attribute "publisher_secret_wo" must be specified when "publisher_secret_wo_version" is specified`},
	}
	var steps []resource.TestStep
	for _, tt := range tests {
		words := strings.Fields(regexp.QuoteMeta(tt.want))
		steps = append(steps, resource.TestStep{
			Config: acctest.Config(fmt.Sprintf("resource \"warden_oidc_issuer\" \"this\" {\n%s\n}\n",
				tt.lines)),
			PlanOnly:    true,
			ExpectError: regexp.MustCompile(strings.Join(words, `\s+`)),
		})
	}
	for _, id := range []string{"oidc", "team-a//"} {
		steps = append(steps, resource.TestStep{
			ResourceName:  oidcIssuer,
			Config:        acctest.Config("resource \"warden_oidc_issuer\" \"this\" {\n  issuer_url = \"https://oidc.example.com\"\n}\n"),
			ImportState:   true,
			ImportStateId: id,
			ExpectError:   regexp.MustCompile(`there\s+is\s+one\s+OIDC\s+issuer,\s+in\s+no\s+namespace.\s+Expected\s+//`),
		})
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps:                    steps,
	})
}

// exampleWith is the example in file with each of the replacements made,
// the test failing when the example lacks one.
func exampleWith(t *testing.T, file string, replacements ...string) string {
	t.Helper()
	example := acctest.Example(t, "resources/warden_oidc_issuer/"+file)
	for i := 0; i < len(replacements); i += 2 {
		if !strings.Contains(example, replacements[i]) {
			t.Fatalf("%s has no %s", file, replacements[i])
		}
		example = strings.Replace(example, replacements[i], replacements[i+1], 1)
	}
	return example
}

// The examples that publish to Azure and Cloud Storage are planned as
// written: publishing needs the cloud.
func TestAccOIDCIssuer_CloudExamples(t *testing.T) {
	ownOIDCIssuer(t)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config:             exampleWith(t, "resource_azure_blob.tf"),
				ConfigVariables:    config.Variables{"publisher_client_secret": config.StringVariable("acc-client-secret")},
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			{
				Config:             exampleWith(t, "resource_gcs.tf"),
				ConfigVariables:    config.Variables{"publisher_service_account_key": config.StringVariable(`{"type":"service_account"}`)},
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
		},
	})
}

// The http_put example, its upload service at the fake store: the token
// goes in the Authorization header, after Bearer.
func TestAccOIDCIssuer_ExampleHTTPPut(t *testing.T) {
	ownOIDCIssuer(t)
	store := newFakeStore(t)
	const token = "acc-upload-token"
	vars := config.Variables{"upload_token": config.StringVariable(token)}
	const uploads = `"https://uploads.internal.example.com/oidc"`
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{Config: exampleWith(t, "resource_http_put.tf"), ConfigVariables: vars, PlanOnly: true, ExpectNonEmptyPlan: true},
			{
				Config:          exampleWith(t, "resource_http_put.tf", uploads, fmt.Sprintf("%q", store.URL+"/oidc")),
				ConfigVariables: vars,
				Check: resource.ComposeTestCheckFunc(
					oidcIssuerIs(t, issuerSettings{
						Enabled: true, IssuerURL: issuerURL, AssertionTTL: 2 * time.Minute,
						KeyRotationPeriod: 24 * time.Hour, JWKSCacheTTL: 5 * time.Minute, RetiredKeyGrace: 30 * time.Minute,
						Publisher: map[string]string{"type": "http_put", "base_url": store.URL + "/oidc", "auth_value": masked},
					}),
					store.stored("/oidc", func(h http.Header) error {
						if err := header("Cache-Control", "public, max-age=300")(h); err != nil {
							return err
						}
						return header("Authorization", "Bearer "+token)(h)
					}),
					notInState(token),
				),
			},
		},
	})
}

// The local_file example, its directory a temporary one.
func TestAccOIDCIssuer_ExampleLocalFile(t *testing.T) {
	ownOIDCIssuer(t)
	dir := t.TempDir()
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{Config: exampleWith(t, "resource_local_file.tf"), PlanOnly: true, ExpectNonEmptyPlan: true},
			{
				Config: exampleWith(t, "resource_local_file.tf", `"/var/lib/warden/oidc"`, fmt.Sprintf("%q", dir)),
				Check: resource.ComposeTestCheckFunc(
					oidcIssuerIs(t, issuerDefaults(map[string]string{"type": "local_file", "dir": dir})),
					publishedTo(dir, issuerURL, new([]string)),
				),
			},
		},
	})
}

// The example with no publisher, applied as written: Warden serves the
// documents at its own address.
func TestAccOIDCIssuer_ExampleNoPublisher(t *testing.T) {
	ownOIDCIssuer(t)
	const url = "https://warden.example.com"
	served := func(*terraform.State) error {
		resp, err := http.Get(acctest.Client(t).Address() + "/.well-known/openid-configuration")
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			return err
		}
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("Warden served the discovery document with %s: %s", resp.Status, b)
		}
		return checkDiscovery(b, url)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: exampleWith(t, "resource_no_publisher.tf"),
				Check: resource.ComposeTestCheckFunc(
					oidcIssuerIs(t, issuerSettings{
						Enabled: true, IssuerURL: url, AssertionTTL: 5 * time.Minute, JWKSCacheTTL: time.Minute,
						RetiredKeyGrace: time.Hour, Publisher: map[string]string{"type": "none"},
					}),
					served,
				),
			},
		},
	})
}

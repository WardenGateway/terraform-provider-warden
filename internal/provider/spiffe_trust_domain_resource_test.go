package provider_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/WardenGateway/terraform-provider-warden/internal/acctest"
	"github.com/WardenGateway/terraform-provider-warden/internal/wardenapi"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
)

const trustDomainProd = "warden_spiffe_trust_domain.prod"

// spiffeBundle is a trust domain's authorities in the two forms a trust
// domain takes them: a CA certificate, in PEM, and a SPIFFE bundle (JWKS)
// with that CA and one JWT key.
type spiffeBundle struct{ pem, json string }

func newSPIFFEBundle(t *testing.T, td string) spiffeBundle {
	t.Helper()
	newKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	ca := newKey()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: td + " root"},
		URIs:                  []*url.URL{{Scheme: "spiffe", Host: td}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &ca.PublicKey, ca)
	if err != nil {
		t.Fatal(err)
	}
	jwk := func(k *ecdsa.PrivateKey, use string) map[string]any {
		pub, err := k.PublicKey.ECDH()
		if err != nil {
			t.Fatal(err)
		}
		point := pub.Bytes() // 0x04, then X and Y
		return map[string]any{"kty": "EC", "crv": "P-256", "use": use,
			"x": base64.RawURLEncoding.EncodeToString(point[1:33]),
			"y": base64.RawURLEncoding.EncodeToString(point[33:])}
	}
	x509Key := jwk(ca, "x509-svid")
	x509Key["x5c"] = []string{base64.StdEncoding.EncodeToString(der)}
	jwtKey := jwk(newKey(), "jwt-svid")
	jwtKey["kid"] = "jwt-1"
	doc, err := json.Marshal(map[string]any{"keys": []any{x509Key, jwtKey}, "spiffe_refresh_hint": 300})
	if err != nil {
		t.Fatal(err)
	}
	return spiffeBundle{pem: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), json: string(doc)}
}

// fakeBundleEndpoint serves bundle at /bundle, over TLS with its own CA
// (tlsCAPEM): a federated trust domain's endpoint for the https_web profile.
func fakeBundleEndpoint(t *testing.T, bundle string) *httptest.Server {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/bundle" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, bundle)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// trustDomainConfig is a spiffe mount and the trust domain name, its
// resource labelled label, with lines.
func trustDomainConfig(ns, label, name, lines string) string {
	return acctest.ConfigIn(ns, fmt.Sprintf(`
resource "warden_auth_spiffe" "mesh" {
  path            = "spiffe"
  bound_audiences = ["warden"]
}

resource "warden_spiffe_trust_domain" %q {
  mount = warden_auth_spiffe.mesh.path
  name  = %q
%s
}
`, label, name, lines))
}

// expectTrustDomain checks that Warden's read of the trust domain name of
// auth/spiffe/ has want's values; nil is a key the read lacks.
func expectTrustDomain(t *testing.T, ns, name string, want map[string]any) resource.TestCheckFunc {
	return func(*terraform.State) error {
		res, err := wardenapi.ReadPath(context.Background(), acctest.ClientIn(t, ns), "auth/spiffe/trust-domain/"+name)
		if err != nil {
			return err
		}
		for k, v := range want {
			if fmt.Sprint(res.Data[k]) != fmt.Sprint(v) {
				return fmt.Errorf("Warden has %s = %v, want %v", k, res.Data[k], v)
			}
		}
		return nil
	}
}

// writeTrustDomain writes the trust domain name of auth/spiffe/ behind
// Terraform's back.
func writeTrustDomain(t *testing.T, ns, name string, body map[string]any) {
	if _, err := wardenapi.WritePath(context.Background(), acctest.ClientIn(t, ns),
		"auth/spiffe/trust-domain/"+name, body); err != nil {
		t.Fatal(err)
	}
}

// expectPrior checks the value an attribute had before a planned change:
// what Read gave it.
type expectPrior struct {
	address, attribute string
	want               *regexp.Regexp
}

func (e expectPrior) CheckPlan(_ context.Context, req plancheck.CheckPlanRequest, resp *plancheck.CheckPlanResponse) {
	for _, rc := range req.Plan.ResourceChanges {
		if rc.Address != e.address {
			continue
		}
		before, _ := rc.Change.Before.(map[string]any)
		if got := fmt.Sprint(before[e.attribute]); !e.want.MatchString(got) {
			resp.Error = fmt.Errorf("%s.%s was %q before the change, want it to match %s", e.address, e.attribute,
				got, e.want)
		}
		return
	}
	resp.Error = fmt.Errorf("%s is not in the plan", e.address)
}

// aDigest is what Read gives a bundle Terraform didn't write.
var aDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

func TestAccSPIFFETrustDomain(t *testing.T) {
	ns := acctest.Namespace(t)
	examplePEM, err := os.ReadFile(acctest.ExamplePath(t, "resources/warden_spiffe_trust_domain/prod-bundle.pem"))
	if err != nil {
		t.Fatal(err)
	}
	b := newSPIFFEBundle(t, "prod.example.org")
	withJSON := trustDomainConfig(ns, "prod", "prod.example.org", fmt.Sprintf("  bundle_json = %q", b.json))
	update := func(checks ...plancheck.PlanCheck) []plancheck.PlanCheck {
		return append([]plancheck.PlanCheck{plancheck.ExpectResourceAction(trustDomainProd, plancheck.ResourceActionUpdate)},
			checks...)
	}
	counts := func(x509, jwt int64) []statecheck.StateCheck {
		return []statecheck.StateCheck{
			statecheck.ExpectKnownValue(trustDomainProd, tfjsonpath.New("x509_authority_count"), knownvalue.Int64Exact(x509)),
			statecheck.ExpectKnownValue(trustDomainProd, tfjsonpath.New("jwt_authority_count"), knownvalue.Int64Exact(jwt)),
		}
	}

	created := append(counts(1, 0),
		statecheck.ExpectKnownValue(trustDomainProd, tfjsonpath.New("federated"), knownvalue.Bool(false)),
		statecheck.ExpectKnownValue(trustDomainProd, tfjsonpath.New("bundle_pem"), knownvalue.StringExact(string(examplePEM))),
		statecheck.ExpectKnownValue(trustDomainProd, tfjsonpath.New("bundle_json"), knownvalue.StringExact("")),
	)
	if acctest.CLISupportsIdentity(t) {
		created = append(created, statecheck.ExpectIdentity(trustDomainProd, map[string]knownvalue.Check{
			"namespace": knownvalue.StringExact(""),
			"mount":     knownvalue.StringExact("spiffe"),
			"name":      knownvalue.StringExact("prod.example.org"),
		}))
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			_, err := wardenapi.ReadPath(context.Background(), acctest.ClientIn(t, ns),
				"auth/spiffe/trust-domain/prod.example.org")
			return acctest.Gone("trust domain prod.example.org", err)
		},
		Steps: []resource.TestStep{
			// 1. The example: Warden holds the digest of the file as written,
			// its last newline included.
			{
				Config:            acctest.ExampleIn(t, ns, "resources/warden_spiffe_trust_domain/resource.tf"),
				ConfigStateChecks: created,
				Check: expectTrustDomain(t, ns, "prod.example.org", map[string]any{
					"bundle_pem_sha256":  sha256Hex(string(examplePEM)),
					"bundle_json_sha256": nil,
					"bundle_source":      "bundle_pem",
				}),
			},
			// 2. A JWKS bundle in place of the PEM: the write replaces the
			// trust domain, so the PEM is gone.
			{
				Config:            withJSON,
				ConfigPlanChecks:  resource.ConfigPlanChecks{PreApply: update()},
				ConfigStateChecks: append(counts(1, 1), statecheck.ExpectKnownValue(trustDomainProd, tfjsonpath.New("bundle_pem"), knownvalue.StringExact(""))),
				Check: expectTrustDomain(t, ns, "prod.example.org", map[string]any{
					"bundle_json_sha256": sha256Hex(b.json),
					"bundle_pem_sha256":  nil,
				}),
			},
			// 3a. terraform import: the bundle is not imported, Read gives
			// its digest.
			{
				ResourceName:                         trustDomainProd,
				ImportState:                          true,
				ImportStateId:                        "spiffe/prod.example.org",
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "name",
				ImportStateVerifyIgnore:              []string{"bundle_json"},
			},
			// 3b. An import block with the ID: the plan writes the bundle.
			{
				ResourceName:       trustDomainProd,
				ImportState:        true,
				ImportStateKind:    resource.ImportBlockWithID,
				ImportStateId:      "spiffe/prod.example.org",
				ExpectNonEmptyPlan: true,
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: update(
					expectPrior{trustDomainProd, "bundle_json", aDigest})},
			},
			// 3c. An import block with the identity: Terraform and OpenTofu
			// 1.12 and later.
			{
				ResourceName:       trustDomainProd,
				ImportState:        true,
				ImportStateKind:    resource.ImportBlockWithResourceIdentity,
				SkipFunc:           acctest.CLIBelow("1.12.0"),
				ExpectNonEmptyPlan: true,
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: update(
					expectPrior{trustDomainProd, "bundle_json", aDigest})},
			},
			// 4. Drift: a PEM written behind Terraform's back, which drops the
			// JWKS, shows as its digest, and the JWKS is written back.
			{
				PreConfig: func() {
					writeTrustDomain(t, ns, "prod.example.org", map[string]any{"bundle_pem": string(examplePEM)})
				},
				Config: withJSON,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: update(
					expectPrior{trustDomainProd, "bundle_pem", aDigest},
					expectPrior{trustDomainProd, "bundle_json", regexp.MustCompile(`^$`)},
				)},
				ConfigStateChecks: counts(1, 1),
				Check: expectTrustDomain(t, ns, "prod.example.org", map[string]any{
					"bundle_json_sha256": sha256Hex(b.json),
					"bundle_pem_sha256":  nil,
				}),
			},
			// 5. Deleted behind Terraform's back: created again.
			{
				PreConfig: func() {
					if _, err := wardenapi.DeletePath(context.Background(), acctest.ClientIn(t, ns),
						"auth/spiffe/trust-domain/prod.example.org"); err != nil {
						t.Fatal(err)
					}
				},
				Config: withJSON,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(trustDomainProd, plancheck.ResourceActionCreate),
				}},
				Check: expectTrustDomain(t, ns, "prod.example.org", map[string]any{
					"bundle_json_sha256": sha256Hex(b.json),
				}),
			},
		},
	})
}

// A federated trust domain: its bundle, fetched from the endpoint, never
// shows in the plan; a profile changed replaces the settings of the other.
func TestAccSPIFFETrustDomain_Federated(t *testing.T) {
	ns := acctest.Namespace(t)
	const partner = "warden_spiffe_trust_domain.partner"
	b := newSPIFFEBundle(t, "partner.example.org")
	endpoint := fakeBundleEndpoint(t, b.json)
	web := trustDomainConfig(ns, "partner", "partner.example.org", fmt.Sprintf(`
  bundle_endpoint_url     = "%s/bundle"
  bundle_endpoint_profile = "https_web"
  web_pki_ca_pem          = %q`, endpoint.URL, tlsCAPEM(endpoint)))
	counts := func(x509, jwt int64) []statecheck.StateCheck {
		return []statecheck.StateCheck{
			statecheck.ExpectKnownValue(partner, tfjsonpath.New("x509_authority_count"), knownvalue.Int64Exact(x509)),
			statecheck.ExpectKnownValue(partner, tfjsonpath.New("jwt_authority_count"), knownvalue.Int64Exact(jwt)),
		}
	}
	update := resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
		plancheck.ExpectResourceAction(partner, plancheck.ResourceActionUpdate),
	}}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			// 1. Nothing fetched yet: no authorities. Then a fetch, which
			// the plan after the apply must not show.
			{
				Config: web,
				ConfigStateChecks: append(counts(0, 0),
					statecheck.ExpectKnownValue(partner, tfjsonpath.New("federated"), knownvalue.Bool(true))),
				Check: resource.ComposeTestCheckFunc(
					expectTrustDomain(t, ns, "partner.example.org", map[string]any{
						"bundle_endpoint_profile": "https_web",
						"web_pki_ca_pem_sha256":   sha256Hex(tlsCAPEM(endpoint)),
					}),
					func(*terraform.State) error {
						_, err := wardenapi.WritePath(context.Background(), acctest.ClientIn(t, ns),
							"auth/spiffe/trust-domain/partner.example.org/refresh", nil)
						return err
					},
				),
			},
			// 2. The fetched bundle's authorities, and no change.
			{
				Config:            web,
				ConfigStateChecks: counts(1, 1),
			},
			// 3. Drift: another endpoint written behind Terraform's back is
			// put back.
			{
				PreConfig: func() {
					writeTrustDomain(t, ns, "partner.example.org", map[string]any{
						"bundle_endpoint_url":     endpoint.URL + "/other",
						"bundle_endpoint_profile": "https_web",
						"web_pki_ca_pem":          tlsCAPEM(endpoint),
					})
				},
				Config:           web,
				ConfigPlanChecks: update,
				Check: expectTrustDomain(t, ns, "partner.example.org", map[string]any{
					"bundle_endpoint_url": endpoint.URL + "/bundle",
				}),
			},
			// 4. https_spiffe, with a bootstrap bundle: web_pki_ca_pem is
			// cleared.
			{
				Config: trustDomainConfig(ns, "partner", "partner.example.org", fmt.Sprintf(`
  bundle_endpoint_url     = "%s/bundle"
  bundle_endpoint_profile = "https_spiffe"
  endpoint_spiffe_id      = "spiffe://partner.example.org/spire/server"
  bundle_pem              = %q`, endpoint.URL, b.pem)),
				ConfigPlanChecks: update,
				ConfigStateChecks: append(counts(1, 0),
					statecheck.ExpectKnownValue(partner, tfjsonpath.New("web_pki_ca_pem"), knownvalue.StringExact(""))),
				Check: expectTrustDomain(t, ns, "partner.example.org", map[string]any{
					"endpoint_spiffe_id":    "spiffe://partner.example.org/spire/server",
					"web_pki_ca_pem_sha256": nil,
				}),
			},
		},
	})
}

// Create never takes over a trust domain someone else wrote; a bundle
// Warden can't parse is refused with Warden's message, and nothing is saved.
func TestAccSPIFFETrustDomain_Refused(t *testing.T) {
	ns := acctest.Namespace(t)
	b := newSPIFFEBundle(t, "prod.example.org")
	mountOnly := acctest.ConfigIn(ns, `
resource "warden_auth_spiffe" "mesh" {
  path            = "spiffe"
  bound_audiences = ["warden"]
}
`)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{Config: mountOnly},
			{
				PreConfig: func() {
					writeTrustDomain(t, ns, "prod.example.org", map[string]any{"bundle_pem": b.pem})
				},
				Config:      trustDomainConfig(ns, "prod", "prod.example.org", fmt.Sprintf("  bundle_pem = %q", b.pem)),
				ExpectError: wrapped("terraform import warden_spiffe_trust_domain.<name> spiffe/prod.example.org"),
			},
			{
				Config:      trustDomainConfig(ns, "bad", "bad.example.org", `  bundle_pem = "not a certificate"`),
				ExpectError: wrapped("bundle_pem contains no valid certificates"),
			},
			{
				Config: mountOnly,
				Check: func(*terraform.State) error {
					_, err := wardenapi.ReadPath(context.Background(), acctest.ClientIn(t, ns),
						"auth/spiffe/trust-domain/bad.example.org")
					return acctest.Gone("trust domain bad.example.org", err)
				},
			},
		},
	})
}

// wrapped matches s in Terraform's output, which wraps long lines.
func wrapped(s string) *regexp.Regexp {
	words := strings.Fields(s)
	for i, w := range words {
		words[i] = regexp.QuoteMeta(w)
	}
	return regexp.MustCompile(strings.Join(words, `\s+`))
}

// What ties the attributes together is checked at plan time.
func TestAccSPIFFETrustDomain_Validation(t *testing.T) {
	const (
		url    = `bundle_endpoint_url = "https://partner.example.org/bundle"`
		spiffe = `bundle_endpoint_profile = "https_spiffe"`
		web    = `bundle_endpoint_profile = "https_web"`
		pem    = `bundle_pem = "x"`
		id     = `endpoint_spiffe_id = "spiffe://x.example.org/server"`
	)
	lines := func(l ...string) string { return strings.Join(l, "\n  ") }
	tests := []struct{ mount, name, lines, want string }{
		{"spiffe", "x.example.org", ``, "A static trust domain needs its authorities"},
		{"spiffe", "x.example.org", lines(pem, `bundle_json = "{}"`), "Set bundle_pem or bundle_json, not both"},
		{"spiffe", "x.example.org", lines(pem, url), "bundle_endpoint_url is a federated trust domain's"},
		{"spiffe", "x.example.org", web, "A federated trust domain needs bundle_endpoint_url"},
		{"spiffe", "x.example.org", lines(web, url, id), "endpoint_spiffe_id is https_spiffe's"},
		{"spiffe", "x.example.org", lines(spiffe, url, pem), "https_spiffe needs endpoint_spiffe_id"},
		{"spiffe", "x.example.org", lines(spiffe, url, id), "https_spiffe needs a bundle"},
		{"spiffe", "x.example.org", lines(spiffe, url, id, pem, `web_pki_ca_pem = "x"`), "web_pki_ca_pem is https_web's"},
		{"spiffe", "y.example.org", lines(spiffe, url, id, pem), "is not in the trust domain y.example.org"},
		{"spiffe", "x.example.org", lines(web, `bundle_endpoint_url = "http://x.example.org/bundle"`), "Warden takes an https:// URL with a host only"},
		{"spiffe", "x.example.org", `bundle_endpoint_profile = "http"`, "value must be one of"},
		{"spiffe", "spiffe://x.example.org", pem, `write "x.example.org"`},
		{"spiffe/", "x.example.org", pem, `write "spiffe"`},
	}
	steps := make([]resource.TestStep, 0, len(tests))
	for _, tt := range tests {
		steps = append(steps, resource.TestStep{
			Config: acctest.Config(fmt.Sprintf(`
resource "warden_spiffe_trust_domain" "td" {
  mount = %q
  name  = %q
  %s
}
`, tt.mount, tt.name, tt.lines)),
			PlanOnly:    true,
			ExpectError: wrapped(tt.want),
		})
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps:                    steps,
	})
}

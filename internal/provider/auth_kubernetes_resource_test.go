package provider_test

import (
	"context"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"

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

const k8sProd = "warden_auth_kubernetes.prod"

// What a config read shows for a stored reviewer token.
const k8sMask = "*************"

// fakeKube is a kube-apiserver that answers every TokenReview "not
// authenticated" and keeps the bearer the review carried: the reviewer
// token Warden holds, which a config read never shows.
type fakeKube struct {
	*httptest.Server
	mu     sync.Mutex
	bearer string
}

func newFakeKube(t *testing.T) *fakeKube {
	k := &fakeKube{}
	k.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/apis/authentication.k8s.io/v1/tokenreviews" {
			http.NotFound(w, r)
			return
		}
		k.mu.Lock()
		k.bearer = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		k.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"apiVersion":"authentication.k8s.io/v1","kind":"TokenReview",`+
			`"status":{"authenticated":false,"error":"a fake API server"}}`)
	}))
	t.Cleanup(k.Close)
	return k
}

// caPEM is the server's CA.
func (k *fakeKube) caPEM() string { return tlsCAPEM(k.Server) }

// tlsCAPEM is the certificate of a test server's TLS, which is its own CA.
func tlsCAPEM(srv *httptest.Server) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
}

// reviewedWith signs a workload in at the mount k8s of namespace ns and
// checks the bearer of the TokenReview Warden made. The sign-in itself
// fails: the review says the token is not authenticated.
func (k *fakeKube) reviewedWith(t *testing.T, ns, want string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		k.mu.Lock()
		k.bearer = ""
		k.mu.Unlock()
		_, _ = wardenapi.WritePath(context.Background(), acctest.ClientIn(t, ns), "auth/k8s/login",
			map[string]any{"jwt": "workload-token"})
		k.mu.Lock()
		defer k.mu.Unlock()
		if k.bearer != want {
			return fmt.Errorf("the TokenReview carried %q, want %q", k.bearer, want)
		}
		return nil
	}
}

// k8sConfig is the example's mount on the fake API server, with the reviewer
// token and its version; an empty token leaves both out.
func k8sConfig(k *fakeKube, token string, version int) string {
	reviewer := ""
	if token != "" {
		reviewer = fmt.Sprintf("  token_reviewer_jwt_wo         = %q\n  token_reviewer_jwt_wo_version = %d\n",
			token, version)
	}
	return fmt.Sprintf(`
resource "warden_auth_kubernetes" "prod" {
  path                          = "k8s"
  kubernetes_host               = %q
  kubernetes_ca_cert            = %q
%s  bound_audiences               = ["warden"]
  token_ttl                     = "15m"
  facts                         = { service_account_namespace = "team" }
}
`, k.URL, k.caPEM(), reviewer)
}

func TestAccAuthKubernetes(t *testing.T) {
	ns := acctest.Namespace(t)
	ctx := context.Background()
	sys := func() *api.Sys { return acctest.ClientIn(t, ns).Sys() }
	kube := newFakeKube(t)

	var accessor string
	sameAccessor := func(*terraform.State) error {
		got, err := sys().AuthInfoWithContext(ctx, "k8s")
		if err != nil {
			return err
		}
		if got.Accessor != accessor {
			return fmt.Errorf("the accessor is %s, was %s: the mount was replaced", got.Accessor, accessor)
		}
		return nil
	}
	update := resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
		plancheck.ExpectResourceAction(k8sProd, plancheck.ResourceActionUpdate),
	}}
	// The token is never in the state; its version is.
	tokenVersion := func(v knownvalue.Check) []statecheck.StateCheck {
		return []statecheck.StateCheck{
			statecheck.ExpectKnownValue(k8sProd, tfjsonpath.New("token_reviewer_jwt_wo"), knownvalue.Null()),
			statecheck.ExpectKnownValue(k8sProd, tfjsonpath.New("token_reviewer_jwt_wo_version"), v),
		}
	}

	created := append(tokenVersion(knownvalue.Int64Exact(2)),
		statecheck.ExpectKnownValue(k8sProd, tfjsonpath.New("mount_path"), knownvalue.StringExact("auth/k8s/")),
		statecheck.ExpectKnownValue(k8sProd, tfjsonpath.New("tls_skip_verify"), knownvalue.Bool(false)),
		statecheck.ExpectKnownValue(k8sProd, tfjsonpath.New("alias_name_source"), knownvalue.StringExact("")),
	)
	if acctest.CLISupportsIdentity(t) {
		created = append(created, statecheck.ExpectIdentity(k8sProd, map[string]knownvalue.Check{
			"namespace": knownvalue.StringExact(""),
			"path":      knownvalue.StringExact("k8s"),
		}))
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			_, err := sys().AuthInfoWithContext(ctx, "k8s")
			return acctest.Gone("auth mount auth/k8s/", err)
		},
		Steps: []resource.TestStep{
			// 1. The example, its token an ephemeral variable: writing the
			// config makes no call to the cluster, so it is applied.
			{
				Config: acctest.ExampleIn(t, ns, "resources/warden_auth_kubernetes/resource.tf"),
				ConfigVariables: config.Variables{
					"reviewer_jwt": config.StringVariable("example-token"),
				},
				ConfigStateChecks: created,
				Check: resource.ComposeTestCheckFunc(
					expectConfig(t, ns, "k8s", map[string]any{
						"kubernetes_host":    "https://10.0.0.1:6443",
						"token_reviewer_jwt": k8sMask,
						"bound_audiences":    []any{"warden"},
						"token_ttl":          "15m0s",
					}),
					func(s *terraform.State) error {
						accessor = s.RootModule().Resources[k8sProd].Primary.Attributes["accessor"]
						return nil
					},
				),
			},
			// 2. Another API server, and another token under the same
			// version: Terraform can't see the token change, so it is not
			// sent: the reviews still carry the example's.
			{
				Config:            acctest.ConfigIn(ns, k8sConfig(kube, "reviewer-1", 2)),
				ConfigPlanChecks:  update,
				ConfigStateChecks: tokenVersion(knownvalue.Int64Exact(2)),
				Check: resource.ComposeTestCheckFunc(sameAccessor,
					expectConfig(t, ns, "k8s", map[string]any{"kubernetes_host": kube.URL, "token_reviewer_jwt": k8sMask}),
					kube.reviewedWith(t, ns, "example-token")),
			},
			// 3. A new version sends the token again.
			{
				Config:            acctest.ConfigIn(ns, k8sConfig(kube, "reviewer-2", 3)),
				ConfigPlanChecks:  update,
				ConfigStateChecks: tokenVersion(knownvalue.Int64Exact(3)),
				Check: resource.ComposeTestCheckFunc(sameAccessor,
					expectConfig(t, ns, "k8s", map[string]any{"token_reviewer_jwt": k8sMask}),
					kube.reviewedWith(t, ns, "reviewer-2")),
			},
			// 4a. terraform import: the version is not imported, the token
			// can't be.
			{
				ResourceName:                         k8sProd,
				ImportState:                          true,
				ImportStateId:                        "k8s",
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "path",
				ImportStateVerifyIgnore:              []string{"token_reviewer_jwt_wo_version"},
			},
			// 4b. An import block with the ID: the plan sets the version, so
			// its apply would send the token (TestAccAuthKubernetes_Import).
			{
				ResourceName:       k8sProd,
				ImportState:        true,
				ImportStateKind:    resource.ImportBlockWithID,
				ImportStateId:      "k8s",
				ExpectNonEmptyPlan: true,
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(k8sProd, plancheck.ResourceActionUpdate),
					plancheck.ExpectKnownValue(k8sProd, tfjsonpath.New("token_reviewer_jwt_wo_version"),
						knownvalue.Int64Exact(3)),
				}},
			},
			// 4c. An import block with the identity: Terraform and OpenTofu
			// 1.12 and later.
			{
				ResourceName:       k8sProd,
				ImportState:        true,
				ImportStateKind:    resource.ImportBlockWithResourceIdentity,
				SkipFunc:           acctest.CLIBelow("1.12.0"),
				ExpectNonEmptyPlan: true,
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(k8sProd, plancheck.ResourceActionUpdate),
				}},
			},
			// 5. Drift: an issuer and skipped TLS checks written behind
			// Terraform's back are put back.
			{
				PreConfig: func() {
					if _, err := wardenapi.WritePath(ctx, acctest.ClientIn(t, ns), "auth/k8s/config", map[string]any{
						"issuer":          "https://elsewhere.example.com",
						"tls_skip_verify": true,
					}); err != nil {
						t.Fatal(err)
					}
				},
				Config:           acctest.ConfigIn(ns, k8sConfig(kube, "reviewer-2", 3)),
				ConfigPlanChecks: update,
				Check: resource.ComposeTestCheckFunc(sameAccessor, expectConfig(t, ns, "k8s", map[string]any{
					"issuer":          "",
					"tls_skip_verify": false,
				})),
			},
			// 6. Both arguments removed: the token is removed, and each
			// workload's token reviews itself.
			{
				Config:            acctest.ConfigIn(ns, k8sConfig(kube, "", 0)),
				ConfigPlanChecks:  update,
				ConfigStateChecks: tokenVersion(knownvalue.Null()),
				Check: resource.ComposeTestCheckFunc(sameAccessor,
					expectConfig(t, ns, "k8s", map[string]any{"token_reviewer_jwt": ""}),
					kube.reviewedWith(t, ns, "workload-token")),
			},
		},
	})
}

// A mount imported by an import block, with a token in its configuration:
// the import can't read the token, so the apply sends it.
func TestAccAuthKubernetes_Import(t *testing.T) {
	ns := acctest.Namespace(t)
	ctx := context.Background()
	kube := newFakeKube(t)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{{
			PreConfig: func() {
				c := acctest.ClientIn(t, ns)
				if err := c.Sys().EnableAuthWithContext(ctx, "k8s", &api.AuthMountInput{Type: "kubernetes"}); err != nil {
					t.Fatal(err)
				}
				if _, err := wardenapi.WritePath(ctx, c, "auth/k8s/config", map[string]any{
					"kubernetes_host":    kube.URL,
					"kubernetes_ca_cert": kube.caPEM(),
					"token_reviewer_jwt": "made-outside",
				}); err != nil {
					t.Fatal(err)
				}
			},
			Config: acctest.ConfigIn(ns, `
import {
  to = warden_auth_kubernetes.prod
  id = "k8s"
}
`+k8sConfig(kube, "reviewer-1", 1)),
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectResourceAction(k8sProd, plancheck.ResourceActionUpdate),
			}},
			Check: kube.reviewedWith(t, ns, "reviewer-1"),
		}},
	})
}

// What ties the attributes together is checked at plan time.
func TestAccAuthKubernetes_Validation(t *testing.T) {
	const host = `kubernetes_host = "https://10.0.0.1:6443"`
	tests := []struct{ lines, want string }{
		{host, `Set kubernetes_ca_cert to the CA certificates`},
		{host + `
  tls_skip_verify = false
  kubernetes_ca_cert = ""`, `Set kubernetes_ca_cert to the CA certificates`},
		{host + `
  tls_skip_verify = true
  token_reviewer_jwt_wo_version = 1`, `"token_reviewer_jwt_wo" must be specified when\s+"token_reviewer_jwt_wo_version" is specified`},
		{`kubernetes_host = ""
  tls_skip_verify = true`, `string length must be at least 1`},
		{host + `
  tls_skip_verify = true
  alias_name_source = "uid"`, `value must be one of`},
		{host + `
  tls_skip_verify = true
  bound_audiences = ["warden "]`, `Warden trims the spaces around it`},
	}
	steps := make([]resource.TestStep, 0, len(tests)+1)
	for _, tt := range tests {
		steps = append(steps, resource.TestStep{
			Config: acctest.Config(strings.Replace(`
resource "warden_auth_kubernetes" "m" {
  path = "k8s"
  LINES
}
`, "LINES", tt.lines, 1)),
			PlanOnly:    true,
			ExpectError: regexp.MustCompile(tt.want),
		})
	}
	// A test cluster's mount needs no CA.
	steps = append(steps, resource.TestStep{
		Config: acctest.Config(`
resource "warden_auth_kubernetes" "m" {
  path            = "k8s"
  kubernetes_host = "https://10.0.0.1:6443"
  tls_skip_verify = true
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

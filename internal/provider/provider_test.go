// Copyright IBM Corp. 2021, 2026
// SPDX-License-Identifier: MPL-2.0

package provider_test

import (
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/WardenGateway/terraform-provider-warden/internal/acctest"
	"github.com/WardenGateway/terraform-provider-warden/internal/provider"
	fwprovider "github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

func TestMain(m *testing.M) {
	acctest.Main(m)
}

// The provider's schema is valid and served under protocol 6, with no
// Terraform CLI, no server and no session.
func TestProvider_Schema(t *testing.T) {
	server, err := providerserver.NewProtocol6WithError(provider.New("test")())()
	if err != nil {
		t.Fatalf("building the provider server: %v", err)
	}

	resp, err := server.GetProviderSchema(t.Context(), &tfprotov6.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatalf("GetProviderSchema: %v", err)
	}
	for _, d := range resp.Diagnostics {
		t.Errorf("diagnostic: %s: %s", d.Summary, d.Detail)
	}
	if resp.Provider == nil {
		t.Fatal("no provider schema")
	}
	var names []string
	for _, a := range resp.Provider.Block.Attributes {
		names = append(names, a.Name)
		if !a.Optional || a.Required || a.Sensitive {
			t.Errorf("attribute %s: optional %v, required %v, sensitive %v", a.Name, a.Optional, a.Required, a.Sensitive)
		}
	}
	slices.Sort(names)
	if want := []string{"address", "auth_namespace", "jwt", "namespace", "role"}; !slices.Equal(names, want) {
		t.Errorf("attributes = %v, want %v", names, want)
	}
}

// block is a provider block's attributes: each a string, or a block for jwt;
// tftypes.UnknownValue, or nothing for null.
type block map[string]any

var jwtType = tftypes.Object{AttributeTypes: map[string]tftypes.Type{
	"token_file": tftypes.String, "token_env": tftypes.String,
}}

func (b block) value(typ tftypes.Object) tftypes.Value {
	values := map[string]tftypes.Value{}
	for name, t := range typ.AttributeTypes {
		if nested, ok := b[name].(block); ok {
			values[name] = nested.value(jwtType)
			continue
		}
		values[name] = tftypes.NewValue(t, b[name])
	}
	return tftypes.NewValue(typ, values)
}

// providerConfig is b as Terraform sends it.
func providerConfig(t *testing.T, b block) *tfprotov6.DynamicValue {
	t.Helper()
	typ := tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"address": tftypes.String, "namespace": tftypes.String, "role": tftypes.String,
		"jwt": jwtType, "auth_namespace": tftypes.String,
	}}
	dv, err := tfprotov6.NewDynamicValue(typ, b.value(typ))
	if err != nil {
		t.Fatal(err)
	}
	return &dv
}

func newServer(t *testing.T) tfprotov6.ProviderServer {
	t.Helper()
	server, err := providerserver.NewProtocol6WithError(provider.New("test")())()
	if err != nil {
		t.Fatalf("building the provider server: %v", err)
	}
	return server
}

// offline leaves the provider no server and no session: no WARDEN_ADDR, and
// an empty session directory.
func offline(t *testing.T) {
	t.Helper()
	t.Setenv("WARDEN_ADDR", "")
	t.Setenv("WARDEN_SESSION_DIR", acctest.EmptySessionDir(t))
}

// terraform validate needs no session and no server: the provider does
// nothing outside Configure.
func TestProvider_ValidateNeedsNoSession(t *testing.T) {
	offline(t)

	resp, err := newServer(t).ValidateProviderConfig(t.Context(), &tfprotov6.ValidateProviderConfigRequest{
		Config: providerConfig(t, block{"address": "https://warden.example.com", "namespace": "team-a"}),
	})
	if err != nil {
		t.Fatalf("ValidateProviderConfig: %v", err)
	}
	for _, d := range resp.Diagnostics {
		t.Errorf("diagnostic: %s: %s", d.Summary, d.Detail)
	}
}

func TestProvider_ConfigureRefusesUnknownValues(t *testing.T) {
	unknown := tftypes.UnknownValue
	tests := []struct {
		name  string
		block block
		want  []string
	}{
		{"address and role", block{"address": unknown, "role": unknown}, []string{"address", "role"}},
		{"jwt", block{"jwt": unknown}, []string{"jwt"}},
		{"in jwt", block{"jwt": block{"token_file": unknown, "token_env": unknown}}, []string{"jwt.token_file", "jwt.token_env"}},
		{"auth_namespace", block{"auth_namespace": unknown}, []string{"auth_namespace"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			offline(t)
			var want []string
			for _, name := range tt.want {
				want = append(want, "Unknown provider "+name)
			}
			if got := summaries(configure(t, tt.block), tfprotov6.DiagnosticSeverityError); !slices.Equal(got, want) {
				t.Errorf("errors = %q, want %q", got, want)
			}
		})
	}
}

func configure(t *testing.T, b block) []*tfprotov6.Diagnostic {
	t.Helper()
	resp, err := newServer(t).ConfigureProvider(t.Context(), &tfprotov6.ConfigureProviderRequest{Config: providerConfig(t, b)})
	if err != nil {
		t.Fatalf("ConfigureProvider: %v", err)
	}
	return resp.Diagnostics
}

func summaries(diags []*tfprotov6.Diagnostic, severity tfprotov6.DiagnosticSeverity) []string {
	var out []string
	for _, d := range diags {
		if d.Severity == severity {
			out = append(out, d.Summary)
		}
	}
	return out
}

// The provider block alone chooses the sign-in. Both fail here, before any
// request, and the error says which was tried.
func TestProvider_ChoosesTheSignIn(t *testing.T) {
	const noSession, noToken = "No warden login session", "The JWT can't be read"
	missing := filepath.Join(t.TempDir(), "missing")
	tests := []struct {
		name     string
		block    block
		audience string // WARDEN_ACTIONS_ID_TOKEN_AUDIENCE
		err      string
		warnings []string
	}{
		{"no jwt, with what looks like a pipeline's environment", block{}, "", noSession, []string{
			"WARDEN_TOKEN is set and not used", "WARDEN_AUTH_NAMESPACE is set and not used",
		}},
		{"no jwt, in a job set up to request its token", block{}, "warden", noSession, []string{
			"WARDEN_TOKEN is set and not used", "WARDEN_ACTIONS_ID_TOKEN_AUDIENCE is set and not used",
			"WARDEN_AUTH_NAMESPACE is set and not used",
		}},
		{"auth_namespace without jwt is no error", block{"auth_namespace": "/"}, "", noSession, []string{
			"WARDEN_TOKEN is set and not used", "WARDEN_AUTH_NAMESPACE is set and not used",
		}},
		{"token_file", block{"jwt": block{"token_file": missing}}, "", noToken, []string{"WARDEN_TOKEN is set and not used"}},
		{"jwt = {}", block{"jwt": block{}}, "", "WARDEN_TOKEN is not a JWT", nil},
		{"jwt = {} and two variables", block{"jwt": block{}}, "warden", "Two sources for the JWT", nil},
		{"token_env", block{"jwt": block{"token_env": "TF_TEST_UNSET"}}, "", "No JWT in TF_TEST_UNSET", []string{"WARDEN_TOKEN is set and not used"}},
		{"auth_namespace", block{"jwt": block{}, "auth_namespace": "team-b"}, "", "Invalid auth_namespace", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			offline(t)
			for k, v := range map[string]string{
				"WARDEN_ACTIONS_ID_TOKEN_AUDIENCE": tt.audience,
				"WARDEN_TOKEN":                     "x", "WARDEN_AUTH_NAMESPACE": "/", "WARDEN_CLIENT_CERT": "", "WARDEN_CLIENT_KEY": "",
				"CI": "true", "GITHUB_ACTIONS": "true", "ACTIONS_ID_TOKEN_REQUEST_URL": "https://127.0.0.1:1", "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "x",
			} {
				t.Setenv(k, v)
			}
			b := block{"address": "http://127.0.0.1:1", "namespace": "team-a", "role": "infra-pipeline"}
			maps.Copy(b, tt.block)
			diags := configure(t, b)
			if got := summaries(diags, tfprotov6.DiagnosticSeverityError); !slices.Equal(got, []string{tt.err}) {
				t.Errorf("errors = %q, want %q", got, tt.err)
			}
			if got := summaries(diags, tfprotov6.DiagnosticSeverityWarning); !slices.Equal(got, tt.warnings) {
				t.Errorf("warnings = %q, want %q", got, tt.warnings)
			}
		})
	}
}

// What jwt names is checked offline. No message prints the value, which may
// be the token itself.
func TestProvider_ValidateJWT(t *testing.T) {
	const token = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJyZXBvOmFjbWUvaW5mcmEifQ.c2lnbmF0dXJl"
	tests := []struct {
		name string
		jwt  any
		want []string
	}{
		{"null", nil, nil},
		{"empty object", block{}, nil},
		{"token_file", block{"token_file": "/run/ci/warden-token"}, nil},
		{"token_env", block{"token_env": "TFC_WORKLOAD_IDENTITY_TOKEN"}, nil},
		{"unknown", block{"token_file": tftypes.UnknownValue}, nil},
		{"both", block{"token_file": "/run/ci/warden-token", "token_env": "CI_TOKEN"}, []string{"Invalid Attribute Combination"}},
		{"empty token_file", block{"token_file": ""}, []string{"Empty jwt.token_file"}},
		{"empty token_env", block{"token_env": ""}, []string{"Empty jwt.token_env"}},
		{"the token in token_file", block{"token_file": token}, []string{"A JWT in jwt.token_file"}},
		{"the token in token_env", block{"token_env": token}, []string{"A JWT in jwt.token_env"}},
		{"a Warden token in token_env", block{"token_env": "wds.c2VjcmV0"}, []string{"Invalid jwt.token_env"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			offline(t)
			resp, err := newServer(t).ValidateProviderConfig(t.Context(), &tfprotov6.ValidateProviderConfigRequest{
				Config: providerConfig(t, block{"jwt": tt.jwt}),
			})
			if err != nil {
				t.Fatalf("ValidateProviderConfig: %v", err)
			}
			if got := summaries(resp.Diagnostics, tfprotov6.DiagnosticSeverityError); !slices.Equal(got, tt.want) {
				t.Errorf("errors = %q, want %q", got, tt.want)
			}
			for _, d := range resp.Diagnostics {
				if strings.Contains(d.Detail, "eyJ") || strings.Contains(d.Detail, "c2VjcmV0") {
					t.Errorf("the message prints the value: %s", d.Detail)
				}
			}
		})
	}
}

func TestProvider_ConfigureWithNoAddress(t *testing.T) {
	offline(t)

	resp, err := newServer(t).ConfigureProvider(t.Context(), &tfprotov6.ConfigureProviderRequest{
		Config: providerConfig(t, block{}),
	})
	if err != nil {
		t.Fatalf("ConfigureProvider: %v", err)
	}
	if len(resp.Diagnostics) != 1 || resp.Diagnostics[0].Summary != "No Warden address" {
		t.Errorf("diagnostics = %+v, want one: No Warden address", resp.Diagnostics)
	}
}

// Metadata names the provider "warden", the name in its registry address,
// and reports the version it was built with.
func TestProvider_Metadata(t *testing.T) {
	var resp fwprovider.MetadataResponse
	provider.New("1.2.3")().Metadata(t.Context(), fwprovider.MetadataRequest{}, &resp)

	if resp.TypeName != "warden" {
		t.Errorf("TypeName = %q, want %q", resp.TypeName, "warden")
	}
	if resp.Version != "1.2.3" {
		t.Errorf("Version = %q, want %q", resp.Version, "1.2.3")
	}
}

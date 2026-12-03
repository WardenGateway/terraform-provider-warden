// Copyright IBM Corp. 2021, 2026
// SPDX-License-Identifier: MPL-2.0

package provider_test

import (
	"slices"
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
	if want := []string{"address", "namespace", "role"}; !slices.Equal(names, want) {
		t.Errorf("attributes = %v, want %v", names, want)
	}
}

// providerConfig is a provider block as Terraform sends it: each value a
// string, nil (null) or tftypes.UnknownValue.
func providerConfig(t *testing.T, address, namespace, role any) *tfprotov6.DynamicValue {
	t.Helper()
	typ := tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"address": tftypes.String, "namespace": tftypes.String, "role": tftypes.String,
	}}
	dv, err := tfprotov6.NewDynamicValue(typ, tftypes.NewValue(typ, map[string]tftypes.Value{
		"address":   tftypes.NewValue(tftypes.String, address),
		"namespace": tftypes.NewValue(tftypes.String, namespace),
		"role":      tftypes.NewValue(tftypes.String, role),
	}))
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
		Config: providerConfig(t, "https://warden.example.com", "team-a", nil),
	})
	if err != nil {
		t.Fatalf("ValidateProviderConfig: %v", err)
	}
	for _, d := range resp.Diagnostics {
		t.Errorf("diagnostic: %s: %s", d.Summary, d.Detail)
	}
}

func TestProvider_ConfigureRefusesUnknownValues(t *testing.T) {
	offline(t)

	resp, err := newServer(t).ConfigureProvider(t.Context(), &tfprotov6.ConfigureProviderRequest{
		Config: providerConfig(t, tftypes.UnknownValue, nil, tftypes.UnknownValue),
	})
	if err != nil {
		t.Fatalf("ConfigureProvider: %v", err)
	}
	var got []string
	for _, d := range resp.Diagnostics {
		if d.Severity == tfprotov6.DiagnosticSeverityError {
			got = append(got, d.Summary)
		}
	}
	slices.Sort(got)
	if want := []string{"Unknown provider address", "Unknown provider role"}; !slices.Equal(got, want) {
		t.Errorf("errors = %v, want %v", got, want)
	}
}

func TestProvider_ConfigureWithNoAddress(t *testing.T) {
	offline(t)

	resp, err := newServer(t).ConfigureProvider(t.Context(), &tfprotov6.ConfigureProviderRequest{
		Config: providerConfig(t, nil, nil, nil),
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

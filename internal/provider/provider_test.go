// Copyright IBM Corp. 2021, 2026
// SPDX-License-Identifier: MPL-2.0

package provider_test

import (
	"testing"

	"github.com/WardenGateway/terraform-provider-warden/internal/provider"
	fwprovider "github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
)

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

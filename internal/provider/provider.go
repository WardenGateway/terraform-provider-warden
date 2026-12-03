// Copyright IBM Corp. 2021, 2026
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
)

var _ provider.Provider = &WardenProvider{}

// WardenProvider is the Warden provider. It holds no mutable state: parallel
// tests call Configure on one instance at once.
type WardenProvider struct {
	// version is the release's version, "dev" for a local build, and "test"
	// in acceptance tests.
	version string
}

// New returns a function that builds the provider, as providerserver wants.
func New(version string) func() provider.Provider {
	return func() provider.Provider {
		return &WardenProvider{version: version}
	}
}

func (p *WardenProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "warden"
	resp.Version = p.version
}

func (p *WardenProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manage [Warden](https://github.com/stephnangue/warden).",
	}
}

func (p *WardenProvider) Configure(_ context.Context, _ provider.ConfigureRequest, _ *provider.ConfigureResponse) {
}

func (p *WardenProvider) Resources(_ context.Context) []func() resource.Resource {
	return nil
}

func (p *WardenProvider) DataSources(_ context.Context) []func() datasource.DataSource {
	return nil
}

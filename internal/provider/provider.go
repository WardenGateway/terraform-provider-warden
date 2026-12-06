// Copyright IBM Corp. 2021, 2026
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/WardenGateway/terraform-provider-warden/internal/diags"
	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var _ provider.Provider = &WardenProvider{}

// configuring leads the messages of Configure's errors.
const configuring = "Configuring the Warden provider"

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

// providerModel is the provider block.
type providerModel struct {
	Address   types.String `tfsdk:"address"`
	Namespace types.String `tfsdk:"namespace"`
	Role      types.String `tfsdk:"role"`
}

func (p *WardenProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "warden"
	resp.Version = p.version
}

func (p *WardenProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manage [Warden](https://github.com/stephnangue/warden).\n\n" +
			"The provider signs in with your `warden login` session: run `warden login` for the address and " +
			"namespace below, then run Terraform. It reads the session again each time Terraform configures it, " +
			"and needs it to have at least 5 minutes left.\n\n" +
			"`WARDEN_TOKEN`, `WARDEN_CLIENT_CERT` and `WARDEN_AUTH_NAMESPACE` are not used: the provider warns " +
			"when they are set. `WARDEN_CACERT`, `WARDEN_CAPATH`, `WARDEN_TLS_SERVER_NAME`, `WARDEN_SKIP_VERIFY`, " +
			"`WARDEN_MAX_RETRIES` and `WARDEN_CLIENT_TIMEOUT` are, as the `warden` CLI reads them.",
		Attributes: map[string]schema.Attribute{
			"address": schema.StringAttribute{
				MarkdownDescription: "Warden's address, such as `https://warden.example.com`. Defaults to " +
					"`WARDEN_ADDR`. There is no default address.",
				Optional: true,
			},
			"namespace": schema.StringAttribute{
				MarkdownDescription: "The namespace the provider works in, such as `team-a`. A resource's " +
					"`namespace` is relative to it. Defaults to `WARDEN_NAMESPACE`, then the root; `\"\"` and " +
					"`\"/\"` name the root. A session of a parent namespace is used when this namespace has none.",
				Optional: true,
			},
			"role": schema.StringAttribute{
				MarkdownDescription: "The role every request is sent under. Defaults to `WARDEN_ROLE`, then the " +
					"role of your `warden login` session. The provider stops when it is not granted.",
				Optional: true,
			},
		},
	}
}

// Configure signs in and checks the server, the caller and the role, then
// gives every resource and data source the result. Each phase of a run
// configures the provider again, in a new process, and reads the session
// again: a warden login between plan and apply is used.
func (p *WardenProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var cfg providerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	for name, v := range map[string]types.String{"address": cfg.Address, "namespace": cfg.Namespace, "role": cfg.Role} {
		if v.IsUnknown() {
			resp.Diagnostics.AddAttributeError(path.Root(name), "Unknown provider "+name,
				"The provider's "+name+" depends on a value known only after apply, and the provider signs in "+
					"before any resource exists. Set it to a value known now: a literal, a variable, or a data "+
					"source's attribute.")
		}
	}
	if resp.Diagnostics.HasError() {
		return
	}

	settings := wardenclient.Settings{
		Address:   cfg.Address.ValueString(),
		UserAgent: "terraform-provider-warden/" + p.version,
	}
	if !cfg.Namespace.IsNull() {
		ns := cfg.Namespace.ValueString()
		settings.Namespace = &ns
	}
	signIn := wardenclient.NewSessionSignIn()

	base, err := wardenclient.New(settings, signIn)
	if err != nil {
		diags.AddError(&resp.Diagnostics, nil, configuring, err)
		return
	}
	addWarnings(&resp.Diagnostics, base.Warnings)
	addWarnings(&resp.Diagnostics, wardenclient.IgnoredVariables(signIn))

	data, warnings, err := wardenclient.Connect(ctx, base, signIn, cfg.Role.ValueString())
	if err != nil {
		diags.AddError(&resp.Diagnostics, nil, configuring, err)
		return
	}
	addWarnings(&resp.Diagnostics, warnings)

	resp.DataSourceData = data
	resp.ResourceData = data
	resp.EphemeralResourceData = data
	resp.ActionData = data
	resp.ListResourceData = data
}

// addWarnings adds the client's warnings, plain text, as diagnostics.
func addWarnings(out *diag.Diagnostics, warnings []wardenclient.Warning) {
	for _, w := range warnings {
		out.AddWarning(w.Summary, w.Detail)
	}
}

func (p *WardenProvider) Resources(_ context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		NewAuthCertResource,
		NewAuthJWTResource,
		NewAuthKubernetesResource,
		NewAuthOIDCResource,
		NewAuthSPIFFEResource,
		NewBuiltinPolicyResource,
		NewCredentialSourceResource,
		NewCredentialSpecResource,
		NewEntityResource,
		NewGroupResource,
		NewIdentityConfigResource,
		NewSkillResource,
		NewAuditDeviceResource,
		NewOIDCIssuerResource,
		NewProtectedResourceResource,
		NewNamespaceResource,
		NewPolicyResource,
		NewProviderMountResource,
		NewRoleResource,
		NewSPIFFETrustDomainResource,
	}
}

func (p *WardenProvider) DataSources(_ context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{
		NewCallerDataSource,
	}
}

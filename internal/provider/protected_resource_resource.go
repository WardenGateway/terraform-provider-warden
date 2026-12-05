package provider

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/WardenGateway/terraform-provider-warden/internal/diags"
	"github.com/WardenGateway/terraform-provider-warden/internal/tfutil"
	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/stephnangue/warden/api"
)

var (
	_ resource.ResourceWithConfigure   = &protectedResourceResource{}
	_ resource.ResourceWithImportState = &protectedResourceResource{}
	_ resource.ResourceWithModifyPlan  = &protectedResourceResource{}
)

// protectedResourceGlobal says why the protected resource is managed from
// the root namespace.
const protectedResourceGlobal = "The protected resource is global: one per server, it describes the mounts " +
	"of every namespace, and it is managed from the root."

// protectedResourceImportID is the import ID: the configuration is the one
// in no namespace.
const protectedResourceImportID = "//"

// What the URL validators tell a user who writes http:// for a host that
// isn't a loopback one.
const (
	resourceURLHTTPS = "clients reach Warden at this address over the internet"
	serverURLHTTPS   = "a client sends its user's browser there"
	docURLHTTPS      = "Warden publishes it to clients"
)

// NewProtectedResourceResource is the warden_protected_resource resource.
func NewProtectedResourceResource() resource.Resource {
	return &protectedResourceResource{}
}

type protectedResourceResource struct {
	data *wardenclient.Data
}

type protectedResourceModel struct {
	ResourceURL           types.String    `tfsdk:"resource_url"`
	AuthorizationServers  types.List      `tfsdk:"authorization_servers"`
	ResourceDocumentation types.String    `tfsdk:"resource_documentation"`
	CacheTTL              tfutil.Duration `tfsdk:"cache_ttl"`
}

func (r *protectedResourceResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_protected_resource"
}

func (r *protectedResourceResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Warden's protected resource metadata ([RFC 9728](https://www.rfc-editor.org/rfc/rfc9728)), " +
			"which tells a client where to sign in the user an agent acts for. A provider mount takes such a " +
			"user when its `config` sets `user_auth_path`, the path of the auth mount that admits users. " +
			"For each of those mounts, Warden serves a document at " +
			"`<resource_url>/.well-known/oauth-protected-resource/v1/<namespace>/<mount>`, and a request " +
			"that needs a user and has none gets a `WWW-Authenticate` challenge that points there. The " +
			"document names the mount's identifier, `<resource_url>/v1/<namespace>/<mount>`, and its " +
			"authorization server: the issuer of the auth mount at `user_auth_path` (its " +
			"`oidc_discovery_url`, else its `bound_issuer`), unless `authorization_servers` is set. " +
			protectedResourceGlobal + " This resource needs a provider configuration with no namespace.\n\n" +
			"Where the auth mount at `user_auth_path` sets no `bound_audiences`, a user token must carry the " +
			"mount's identifier as its `aud`. With no protected resource, Warden refuses each such token. " +
			"Changing `resource_url` changes the identifiers: Warden then refuses the tokens issued for the " +
			"old ones. Other Warden nodes can take 30 seconds to see that change.\n\n" +
			"There is one configuration: create writes over the settings Warden holds, so import them first " +
			"to see what a plan changes. Destroy turns the documents off and clears the settings.",
		Attributes: map[string]schema.Attribute{
			"resource_url": schema.StringAttribute{
				MarkdownDescription: "The address clients reach Warden at, such as " +
					"`https://warden.example.com`: an `https://` URL, or `http://` on a loopback host for a " +
					"test, with no query or fragment. Clients compare the identifiers built on it with the " +
					"URL they call, so it must be the one they use. A trailing slash is ignored.",
				Required:   true,
				Validators: []validator.String{tfutil.ExternalURL(resourceURLHTTPS, "a resource URL")},
			},
			"authorization_servers": schema.ListAttribute{
				MarkdownDescription: "The authorization servers every document names, in place of the issuer " +
					"of each mount's user auth mount: for an identity provider that clients reach at another " +
					"address than Warden does, such as behind a proxy. Each one is an `https://` URL, or " +
					"`http://` on a loopback host for a test, with no query or fragment. Defaults to `[]`, " +
					"each mount's own issuer.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     listdefault.StaticValue(types.ListValueMust(types.StringType, []attr.Value{})),
				Validators: []validator.List{
					listvalidator.UniqueValues(),
					listvalidator.ValueStringsAre(tfutil.ExternalURL(serverURLHTTPS, "an authorization server")),
				},
			},
			"resource_documentation": schema.StringAttribute{
				MarkdownDescription: "A page for the people who set up a client, which every document links " +
					"to: an `https://` URL, or `http://` on a loopback host for a test. Defaults to `\"\"`, " +
					"none.",
				Optional:   true,
				Computed:   true,
				Default:    stringdefault.StaticString(""),
				Validators: []validator.String{emptyOr{tfutil.ExternalURL(docURLHTTPS, "")}},
			},
			"cache_ttl": schema.StringAttribute{
				MarkdownDescription: "How long a client may cache a document, sent as its `Cache-Control` " +
					"max-age, in whole seconds. A client may use the old document that long after a change. " +
					"Defaults to `1h`.",
				CustomType: tfutil.DurationType{},
				Optional:   true,
				Computed:   true,
				Default:    stringdefault.StaticString("1h"),
				Validators: []validator.String{tfutil.NotZeroSeconds()},
			},
		},
	}
}

func (r *protectedResourceResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.data = providerData(req.ProviderData, &resp.Diagnostics)
}

// ModifyPlan refuses the protected resource from a provider whose namespace
// isn't the root, and warns when the mounts' identifiers change.
func (r *protectedResourceResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return // a destroy: Delete checks
	}
	if !requireRootNamespace(r.data, &resp.Diagnostics, "warden_protected_resource", protectedResourceGlobal) {
		return
	}
	if req.State.Raw.IsNull() {
		return
	}
	var plan, state types.String
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("resource_url"), &plan)...)
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("resource_url"), &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(identifiersChange(state, plan)...)
}

// identifiersChange warns when the mounts' identifiers change from prior to
// planned: Warden builds them on resource_url, its trailing slash dropped.
func identifiersChange(prior, planned types.String) diag.Diagnostics {
	var d diag.Diagnostics
	if planned.IsUnknown() {
		d.AddAttributeWarning(path.Root("resource_url"), "The mounts' identifiers may change",
			"resource_url is known only at apply. "+identifiersText)
		return d
	}
	base := strings.TrimSuffix(planned.ValueString(), "/")
	if base == strings.TrimSuffix(prior.ValueString(), "/") {
		return d
	}
	d.AddAttributeWarning(path.Root("resource_url"), "The mounts' identifiers change",
		fmt.Sprintf("Each mount with a user_auth_path is identified as %s/v1/<namespace>/<mount> from this "+
			"apply. %s", base, identifiersText))
	return d
}

const identifiersText = "Where the auth mount at user_auth_path sets no bound_audiences, Warden accepts only " +
	"the user tokens whose aud is the mount's new identifier, and clients may use the cached documents " +
	"until cache_ttl runs out."

// input is the write of every setting m holds. An empty list of
// authorization servers is an empty slice, which is sent: Warden clears the
// ones it holds.
func (m protectedResourceModel) input(ctx context.Context) (*api.ProtectedResourceConfigInput, diag.Diagnostics) {
	var servers []string
	d := m.AuthorizationServers.ElementsAs(ctx, &servers, false)
	ttl, err := tfutil.ParseDuration(m.CacheTTL.ValueString())
	if err != nil {
		d.AddAttributeError(path.Root("cache_ttl"), "Invalid duration", err.Error())
	}
	return &api.ProtectedResourceConfigInput{
		ResourceURL:           new(m.ResourceURL.ValueString()),
		AuthorizationServers:  servers,
		ResourceDocumentation: new(m.ResourceDocumentation.ValueString()),
		CacheTTL:              &ttl,
	}, d
}

// fromConfig fills m from the settings as read.
func (m *protectedResourceModel) fromConfig(ctx context.Context, got *api.ProtectedResourceConfig) diag.Diagnostics {
	var d diag.Diagnostics
	m.ResourceURL = types.StringValue(got.ResourceURL)
	m.AuthorizationServers, d = tfutil.StringList(ctx, m.AuthorizationServers, got.AuthorizationServers)
	m.ResourceDocumentation = types.StringValue(got.ResourceDocumentation)
	m.CacheTTL = tfutil.DurationValue(tfutil.FormatDuration(got.CacheTTL))
	return d
}

func (r *protectedResourceResource) write(ctx context.Context, plan protectedResourceModel) diag.Diagnostics {
	const action = "Configuring the protected resource"
	in, d := plan.input(ctx)
	if d.HasError() {
		return d
	}
	c, err := r.data.Client("")
	if err != nil {
		diags.AddError(&d, r.data, action, err)
		return d
	}
	out, err := c.Sys().WriteProtectedResourceConfigWithContext(ctx, in)
	if err != nil {
		diags.AddError(&d, r.data, action, err)
		return d
	}
	diags.AddWarnings(&d, action, out.Warnings)
	return d
}

func (r *protectedResourceResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Configuring the protected resource")
		return
	}
	var plan protectedResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(r.write(ctx, plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

// Read removes the resource when Warden serves no documents: one turned off
// outside Terraform is created again.
func (r *protectedResourceResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Reading the protected resource")
		return
	}
	var state protectedResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !requireRootNamespace(r.data, &resp.Diagnostics, "warden_protected_resource", protectedResourceGlobal) {
		return
	}
	const action = "Reading the protected resource"
	c, err := r.data.Client("")
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	got, err := c.Sys().ReadProtectedResourceConfigWithContext(ctx)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	if !got.Enabled {
		resp.State.RemoveResource(ctx)
		return
	}
	resp.Diagnostics.Append(state.fromConfig(ctx, got)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

func (r *protectedResourceResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Configuring the protected resource")
		return
	}
	var plan protectedResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(r.write(ctx, plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

// Delete turns the documents off and clears the settings: an empty
// resource_url turns them off.
func (r *protectedResourceResource) Delete(ctx context.Context, _ resource.DeleteRequest, resp *resource.DeleteResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Turning off the protected resource")
		return
	}
	// A destroy with -refresh=false comes here without a Read: from a child
	// namespace, Warden's refusal would read as a missing grant.
	if !requireRootNamespace(r.data, &resp.Diagnostics, "warden_protected_resource", protectedResourceGlobal) {
		return
	}
	const action = "Turning off the protected resource"
	c, err := r.data.Client("")
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	// A zero cache lifetime is Warden's default.
	in := &api.ProtectedResourceConfigInput{
		ResourceURL: new(""), AuthorizationServers: []string{}, ResourceDocumentation: new(""),
		CacheTTL: new(time.Duration(0)),
	}
	if _, err := c.Sys().WriteProtectedResourceConfigWithContext(ctx, in); err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
	}
}

// ImportState takes //: the configuration is the server's one, in no
// namespace. Read fills the state.
func (r *protectedResourceResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if !requireRootNamespace(r.data, &resp.Diagnostics, "warden_protected_resource", protectedResourceGlobal) {
		return
	}
	if req.ID != protectedResourceImportID {
		resp.Diagnostics.AddError("Invalid import ID",
			fmt.Sprintf("The import ID %q can't be used: there is one protected resource, in no namespace. "+
				"Expected %s.", req.ID, protectedResourceImportID))
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("resource_url"), types.StringValue(""))...)
}

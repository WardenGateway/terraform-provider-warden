package provider

import (
	"context"
	"strings"

	"github.com/WardenGateway/terraform-provider-warden/internal/diags"
	"github.com/WardenGateway/terraform-provider-warden/internal/tfutil"
	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/stephnangue/warden/api"
)

var (
	_ resource.ResourceWithConfigure   = &identityConfigResource{}
	_ resource.ResourceWithIdentity    = &identityConfigResource{}
	_ resource.ResourceWithImportState = &identityConfigResource{}
)

// identityConfigImport is warden_identity_config's import ID: the namespace
// alone.
var identityConfigImport = tfutil.ImportFormat{Example: "team-a//"}

// How Warden treats an agent no entity claims.
const (
	unknownAliasesObserve = "observe"
	unknownAliasesDeny    = "deny"
)

// NewIdentityConfigResource returns warden_identity_config.
func NewIdentityConfigResource() resource.Resource {
	return &identityConfigResource{}
}

// identityConfigResource is warden_identity_config: a namespace's identity
// settings, one per namespace.
type identityConfigResource struct {
	data *wardenclient.Data
}

type identityConfigModel struct {
	Namespace      types.String `tfsdk:"namespace"`
	UnknownAliases types.String `tfsdk:"unknown_aliases"`
	ExemptMounts   types.Set    `tfsdk:"exempt_mounts"`
	AutoAuthPath   types.String `tfsdk:"auto_auth_path"`
}

type identityConfigIdentityModel struct {
	Namespace types.String `tfsdk:"namespace"`
}

func (m identityConfigModel) identity() identityConfigIdentityModel {
	return identityConfigIdentityModel{Namespace: tfutil.IdentityNamespace(m.Namespace)}
}

func (m identityConfigModel) object() diags.Object {
	ns := m.Namespace.ValueString()
	return diags.Object{Type: "warden_identity_config", Kind: "identity config", Namespace: ns,
		ImportID: tfutil.FormatImportID(ns, "")}
}

// action is what a call does, for its messages: "Writing the identity
// config", of the namespace when it isn't the provider's.
func (m identityConfigModel) action(verb string) string {
	a := verb + " the identity config"
	if ns := m.Namespace.ValueString(); ns != "" {
		a += " of namespace " + ns
	}
	return a
}

func (r *identityConfigResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_identity_config"
}

func (r *identityConfigResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "A namespace's identity settings: whether Warden admits an agent that no entity of " +
			"record claims, the auth mounts that rule spares, and the auth mount through which a raw credential " +
			"is admitted on the namespace's paths. Every namespace has them, with defaults, so a namespace has " +
			"one of this resource at most.\n\n" +
			"**Creating it writes over the namespace's settings**, whatever they are. **Destroying it restores " +
			"the defaults.** Changing `namespace` replaces it.\n\n" +
			"Warden refuses settings that would refuse the requests of whoever writes them, such as an agent " +
			"signed in through the mount `auto_auth_path` names; a person signed in with `warden login` never " +
			"is. In the root, when the server's bootstrap block declares `auto_auth_path`, Warden refuses any " +
			"other value of it, and refuses to restore the defaults: there, destroying this resource fails.",
		Attributes: map[string]schema.Attribute{
			"namespace": tfutil.NamespaceAttribute(),
			"unknown_aliases": schema.StringAttribute{
				MarkdownDescription: "How Warden treats an agent whose native identity no entity claims, or " +
					"that presents none: `observe` admits it; `deny` refuses it, and an agent whose entity isn't " +
					"governed too. An agent signed in through a mount of `exempt_mounts` is never refused for " +
					"either, and a person never is. An agent whose entity is suspended or retired is refused " +
					"whatever the setting. Defaults to `observe`.",
				Optional:   true,
				Computed:   true,
				Default:    stringdefault.StaticString(unknownAliasesObserve),
				Validators: []validator.String{stringvalidator.OneOf(unknownAliasesObserve, unknownAliasesDeny)},
			},
			"exempt_mounts": schema.SetAttribute{
				MarkdownDescription: "The namespace's auth mounts, by path, whose agents `deny` never refuses: a " +
					"`warden_auth_<method>`'s `mount_path`, such as `auth/builders/`. Warden keeps each mount, " +
					"not its path: one disabled or replaced since names nothing, which is a diff, and the apply " +
					"names the mount now at the path. Defaults to none.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(types.SetValueMust(types.StringType, []attr.Value{})),
				Validators:  []validator.Set{setvalidator.ValueStringsAre(tfutil.AuthMountRef())},
			},
			"auto_auth_path": schema.StringAttribute{
				MarkdownDescription: "The namespace's auth mount, by path, through which a raw credential (a " +
					"JWT, a service account token, a certificate, an SVID) is admitted on the namespace's paths " +
					"outside its providers', as when operating Warden: a request there that presents no Warden " +
					"token signs in through it, as the role it names. A provider's paths sign in through the " +
					"`auto_auth_path` of the provider's `config` instead. A `jwt`, " +
					"`kubernetes`, `cert` or `spiffe` mount that admits agents. Warden keeps the mount, not its " +
					"path: when the mount is replaced at the same path, the setting names nothing, which is a " +
					"diff, and the apply names the new one. Defaults to `\"\"`, none.",
				Optional:   true,
				Computed:   true,
				Default:    stringdefault.StaticString(""),
				Validators: []validator.String{emptyOr{tfutil.AuthMountRef()}},
			},
		},
	}
}

func (r *identityConfigResource) IdentitySchema(_ context.Context, _ resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = tfutil.IdentitySchema(true, nil)
}

func (r *identityConfigResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.data = providerData(req.ProviderData, &resp.Diagnostics)
}

// emptyOr lets "" through, the value that sets nothing, and checks any
// other with its validator.
type emptyOr struct{ validator.String }

func (v emptyOr) ValidateString(ctx context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if !req.ConfigValue.IsNull() && !req.ConfigValue.IsUnknown() && req.ConfigValue.ValueString() == "" {
		return
	}
	v.String.ValidateString(ctx, req, resp)
}

// input is the body of a write: every setting, the empty ones included, so a
// write clears what the configuration leaves out.
func (m identityConfigModel) input(ctx context.Context) (api.IdentityConfigInput, diag.Diagnostics) {
	exempt := []string{}
	var d diag.Diagnostics
	if !m.ExemptMounts.IsNull() && !m.ExemptMounts.IsUnknown() {
		d = m.ExemptMounts.ElementsAs(ctx, &exempt, false)
	}
	return api.IdentityConfigInput{
		UnknownAliases: m.UnknownAliases.ValueString(),
		ExemptMounts:   exempt,
		AutoAuthPath:   new(m.AutoAuthPath.ValueString()),
	}, d
}

// authInfoReader reads an auth mount: *api.Sys.
type authInfoReader interface {
	AuthInfoWithContext(ctx context.Context, path string) (*api.AuthMountOutput, error)
}

// autoAuthPath is the auto_auth_path to keep for what Warden read: its path
// when the mount there is the one the setting names. Warden keeps the path
// as written beside the mount's accessor, so a mount replaced at the same
// path reads the same path, yet the setting names nothing: then, and when no
// mount is there, it is "", and the plan writes the path again.
func autoAuthPath(ctx context.Context, sys authInfoReader, got *api.IdentityConfig) (string, error) {
	if got.AutoAuthPath == "" {
		return "", nil
	}
	info, err := sys.AuthInfoWithContext(ctx, strings.TrimSuffix(strings.TrimPrefix(got.AutoAuthPath, "auth/"), "/"))
	switch {
	case diags.NotFound(err):
		return "", nil
	case err != nil:
		return "", err
	case info.Accessor != got.AutoAuthMountAccessor:
		return "", nil
	}
	return got.AutoAuthPath, nil
}

// fromConfig sets m from the settings Warden returned, with auto, the
// auto_auth_path autoAuthPath kept. An exempt mount disabled since reads as
// "".
func (m *identityConfigModel) fromConfig(ctx context.Context, got *api.IdentityConfig, auto string) diag.Diagnostics {
	exempt := make([]string, 0, len(got.ExemptMounts))
	for _, e := range got.ExemptMounts {
		exempt = append(exempt, e.Mount)
	}
	set, d := types.SetValueFrom(ctx, types.StringType, exempt)
	m.UnknownAliases = types.StringValue(got.UnknownAliases)
	m.ExemptMounts = set
	m.AutoAuthPath = types.StringValue(auto)
	return d
}

// write writes plan's settings over the namespace's, and returns the
// settings Warden stored, as the state keeps them.
func (r *identityConfigResource) write(ctx context.Context, out *diag.Diagnostics, plan identityConfigModel, action string) (identityConfigModel, bool) {
	in, d := plan.input(ctx)
	out.Append(d...)
	if out.HasError() {
		return plan, false
	}
	c, err := r.data.Client(plan.Namespace.ValueString())
	if err != nil {
		diags.AddError(out, r.data, action, err)
		return plan, false
	}
	got, err := c.Sys().WriteIdentityConfigWithContext(ctx, &in)
	if err != nil {
		diags.AddError(out, r.data, action, err)
		return plan, false
	}
	diags.AddWarnings(out, action, got.Warnings)
	// The mount Warden just resolved the path to is the one at it.
	out.Append(plan.fromConfig(ctx, got, got.AutoAuthPath)...)
	return plan, !out.HasError()
}

// Create writes over the namespace's settings: every namespace has them.
func (r *identityConfigResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Writing an identity config")
		return
	}
	var plan identityConfigModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	got, ok := r.write(ctx, &resp.Diagnostics, plan, plan.action("Writing"))
	if !ok {
		return
	}
	resp.Diagnostics.Append(tfutil.SaveCreated(ctx, &resp.State, got, resp.Identity, got.identity())...)
}

func (r *identityConfigResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Reading an identity config")
		return
	}
	var state identityConfigModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := state.object()
	action := state.action("Reading")
	// First: a Read that removes the resource returns the identity too.
	resp.Diagnostics.Append(resp.Identity.Set(ctx, state.identity())...)

	c, err := r.data.Client(o.Namespace)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	// A namespace gone takes its settings with it.
	got, err := c.Sys().ReadIdentityConfigWithContext(ctx)
	if diags.NotFound(err) || inNamespaceBeingDeleted(ctx, r.data, &resp.Diagnostics, o, err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	logReadWarnings(ctx, action, got.Warnings)
	auto, err := autoAuthPath(ctx, c.Sys(), got)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	resp.Diagnostics.Append(state.fromConfig(ctx, got, auto)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

func (r *identityConfigResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Writing an identity config")
		return
	}
	var plan identityConfigModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	got, ok := r.write(ctx, &resp.Diagnostics, plan, plan.action("Writing"))
	if !ok {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, got)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, got.identity())...)
}

// Delete restores the defaults. A namespace gone has none to restore.
func (r *identityConfigResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Resetting an identity config")
		return
	}
	var state identityConfigModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	action := state.action("Resetting")
	c, err := r.data.Client(state.Namespace.ValueString())
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	got, err := c.Sys().ResetIdentityConfigWithContext(ctx)
	switch {
	case diags.NotFound(err):
	case err != nil:
		diags.AddError(&resp.Diagnostics, r.data, action, err)
	default:
		diags.AddWarnings(&resp.Diagnostics, action, got.Warnings)
	}
}

// ImportState takes <namespace>//, or the identity's namespace.
func (r *identityConfigResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	var id identityConfigIdentityModel
	if req.ID != "" {
		ns, _, d := identityConfigImport.Parse(req.ID)
		resp.Diagnostics.Append(d...)
		if d.HasError() {
			return
		}
		id = identityConfigIdentityModel{Namespace: types.StringValue(ns)}
	} else {
		resp.Diagnostics.Append(req.Identity.Get(ctx, &id)...)
		if resp.Diagnostics.HasError() {
			return
		}
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("namespace"), tfutil.StateNamespace(id.Namespace))...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, identityConfigIdentityModel{
		Namespace: tfutil.IdentityNamespace(id.Namespace),
	})...)
}

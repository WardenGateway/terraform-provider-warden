package provider

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/WardenGateway/terraform-provider-warden/internal/diags"
	"github.com/WardenGateway/terraform-provider-warden/internal/tfutil"
	"github.com/WardenGateway/terraform-provider-warden/internal/wardenapi"
	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/stephnangue/warden/api"
)

var (
	_ resource.ResourceWithConfigure   = &providerMountResource{}
	_ resource.ResourceWithIdentity    = &providerMountResource{}
	_ resource.ResourceWithImportState = &providerMountResource{}
	_ resource.ResourceWithModifyPlan  = &providerMountResource{}
)

// providerMountImport is a provider mount's import ID.
var providerMountImport = tfutil.ImportFormat{Object: "path", Example: "team-a//billing"}

// providerTypeRegex is the shape of a provider type's name: aws, mcp_aws.
var providerTypeRegex = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// NewProviderMountResource returns warden_provider_mount.
func NewProviderMountResource() resource.Resource {
	return &providerMountResource{}
}

// providerMountResource is warden_provider_mount: the mount, enabled with its
// type and description only, and the keys of its config the configuration
// declares, written once the mount exists. The config is passed through: its
// keys are the type's, 38 types of them.
type providerMountResource struct {
	data *wardenclient.Data
}

type providerMountModel struct {
	Namespace   types.String `tfsdk:"namespace"`
	Path        types.String `tfsdk:"path"`
	Type        types.String `tfsdk:"type"`
	Description types.String `tfsdk:"description"`
	Config      types.Map    `tfsdk:"config"`
	Accessor    types.String `tfsdk:"accessor"`
	MountPath   types.String `tfsdk:"mount_path"`
	MountURL    types.String `tfsdk:"mount_url"`
}

type providerMountIdentityModel struct {
	Namespace types.String `tfsdk:"namespace"`
	Path      types.String `tfsdk:"path"`
}

func (m providerMountModel) identity() providerMountIdentityModel {
	return providerMountIdentityModel{Namespace: tfutil.IdentityNamespace(m.Namespace), Path: m.Path}
}

func (m providerMountModel) object() diags.Object {
	ns, p := m.Namespace.ValueString(), m.Path.ValueString()
	return diags.Object{Type: "warden_provider_mount", Kind: "provider mount", Name: p + "/", Namespace: ns,
		ImportID: tfutil.FormatImportID(ns, p)}
}

// configOf names the mount's config in messages: "a rest mount's config".
func (m providerMountModel) configOf() string {
	return "a " + m.Type.ValueString() + " mount's config"
}

func (r *providerMountResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_provider_mount"
}

func (r *providerMountResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "A provider mount: Warden's gateway to the API of one provider type, such as `aws`, " +
			"`github`, `openai`, `mcp` or `rest`. Agents reach the API through the mount, at `mount_url`, and a " +
			"role names it by `mount_path`.\n\n" +
			"Terraform enables the mount, then writes `config` to it. **`config` is passed through:** its keys are " +
			"the type's, as the type's documentation lists them. Each value is a string, which Warden parses by " +
			"the key's type: `\"true\"`, `\"10485760\"`, `\"30s\"`. Write a list or a map with `jsonencode`: a value " +
			"that starts with `[` or `{` and is JSON is sent as JSON. A key the type doesn't have fails the apply, " +
			"after the other keys are written; on a create, the next apply then replaces the mount.\n\n" +
			"**Only the keys you declare are managed.** Terraform compares each with Warden's value by meaning: " +
			"`\"120\"` and `\"2m\"` are the same timeout, and a URL is the same with or without its trailing " +
			"slash. A key you don't declare keeps the type's default, and is not in the state. A key removed from " +
			"`config` keeps its last value in Warden, since a mount's config can't unset a key: to reset one, " +
			"declare its default.\n\n" +
			"Most types refuse a config without `auto_auth_path`, the auth mount whose credentials the gateway " +
			"takes: declare it whenever you set `config`.\n\n" +
			"**Replacing a provider mount is never harmless.** Changing `path`, `type` or `namespace` disables the " +
			"mount and enables a new one, with a new accessor and the type's default config, until Terraform " +
			"writes `config` to it. A new path or namespace also moves `mount_url`, which agents must then use, and " +
			"a role whose `provider_path` named the old path names nothing until it is written again. Guard a " +
			"mount that matters:\n\n" +
			"```terraform\nlifecycle {\n  prevent_destroy = true\n}\n```\n\n" +
			"The first mount of a type adds the type's skill to the skill registry, where `warden_skill` can " +
			"manage it.",
		Attributes: map[string]schema.Attribute{
			"namespace": tfutil.NamespaceAttribute(),
			"path": schema.StringAttribute{
				MarkdownDescription: "The mount's path, with no slash at either end: `billing`, or `apis/billing`. " +
					"Changing it replaces the mount.",
				Required:      true,
				Validators:    []validator.String{tfutil.MountPath()},
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"type": schema.StringAttribute{
				MarkdownDescription: "The provider type: `aws`, `github`, `rest`, `mcp`, `rds`, or another the " +
					"server has. Changing it replaces the mount.",
				Required: true,
				Validators: []validator.String{stringvalidator.RegexMatches(providerTypeRegex,
					"a provider type, in lower case, such as aws, rest or mcp_aws")},
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"description": schema.StringAttribute{
				MarkdownDescription: "A description of the mount. Changed in place: the mount keeps its accessor.",
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString(""),
			},
			"config": schema.MapAttribute{
				MarkdownDescription: "The keys of the mount's config this configuration manages, each a string: " +
					"`{ base_url = \"https://api.example.com\", timeout = \"30s\" }`. A list or a map is " +
					"`jsonencode(...)`. Left out, Terraform writes no config.",
				ElementType: types.StringType,
				Optional:    true,
			},
			"accessor": schema.StringAttribute{
				MarkdownDescription: "Warden's accessor of the mount, such as `rest_39efba33`. A mount enabled again " +
					"at the same path has another one.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"mount_path": schema.StringAttribute{
				MarkdownDescription: "`<path>/`, the name the rest of Warden gives the mount: a role's " +
					"`provider_path`. Refer to it rather than typing the path, so the mount is created first and " +
					"destroyed last.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{tfutil.MountPathFrom("")},
			},
			"mount_url": schema.StringAttribute{
				MarkdownDescription: "The URL path agents reach the mount at, after Warden's address: " +
					"`/v1/<namespace>/<path>/`, with the absolute namespace, or `/v1/<path>/` in the root.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
		},
	}
}

func (r *providerMountResource) IdentitySchema(_ context.Context, _ resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = tfutil.IdentitySchema(true, map[string]string{
		"path": "The mount's path, with no slash at either end: `billing`.",
	})
}

func (r *providerMountResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.data = providerData(req.ProviderData, &resp.Diagnostics)
}

// ModifyPlan warns of the keys an update removes from config: Warden keeps
// their values. A replacement removes none: the new mount never had them.
func (r *providerMountResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() {
		return
	}
	var plan, state providerMountModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() || !plan.Namespace.Equal(state.Namespace) || !plan.Path.Equal(state.Path) ||
		!plan.Type.Equal(state.Type) {
		return
	}
	prior, d := tfutil.Settings(ctx, state.Config)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	removed := tfutil.RemovedSettings(plan.Config, prior)
	if len(removed) == 0 {
		return
	}
	kept := make([]string, len(removed))
	for i, k := range removed {
		kept[i] = fmt.Sprintf("%s = %q", k, prior[k])
	}
	resp.Diagnostics.AddAttributeWarning(path.Root("config"), "Warden keeps the keys removed from config",
		"Terraform stops managing these keys, and Warden keeps their last values, since a mount's config can't "+
			"unset a key:\n\n    "+strings.Join(kept, "\n    ")+"\n\nTo reset a key, declare its default instead.")
}

func (r *providerMountResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Creating a provider mount")
		return
	}
	var plan providerMountModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := plan.object()
	p := plan.Path.ValueString()
	action := "Creating provider mount " + o.Name
	settings, d := tfutil.Settings(ctx, plan.Config)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	c, err := r.data.Client(o.Namespace)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	out, err := c.Sys().MountWithWarnings(ctx, p, &api.MountInput{
		Type:        plan.Type.ValueString(),
		Description: plan.Description.ValueString(),
	})
	if err != nil {
		// A 409 is also a path that overlaps another mount's: only a mount
		// at this very path already exists.
		if diags.Conflict(err) {
			if _, rerr := c.Sys().MountInfoWithContext(ctx, p); rerr == nil {
				diags.AlreadyExists(&resp.Diagnostics, o)
				return
			}
		}
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}

	// The mount exists: save it before anything else can fail.
	if out.Accessor != "" {
		plan.Accessor = types.StringValue(out.Accessor)
	}
	plan.MountPath = types.StringValue(p + "/")
	resp.Diagnostics.Append(tfutil.SaveCreated(ctx, &resp.State, plan, resp.Identity, plan.identity())...)
	diags.AddWarnings(&resp.Diagnostics, action, out.Warnings)
	if resp.Diagnostics.HasError() {
		return
	}
	// The URL is the server's: it has the absolute namespace.
	info, err := c.Sys().MountInfoWithContext(ctx, p)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	plan.Accessor = types.StringValue(info.Accessor)
	plan.MountURL = types.StringValue(info.MountURL)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
	if len(settings) > 0 {
		r.writeConfig(ctx, c, &resp.Diagnostics, "Configuring provider mount "+o.Name, plan, settings)
	}
}

// writeConfig writes settings to the config of m's mount.
func (r *providerMountResource) writeConfig(ctx context.Context, c *api.Client, out *diag.Diagnostics, action string, m providerMountModel, settings map[string]string) {
	body := make(map[string]any, len(settings))
	for k, v := range settings {
		body[k] = tfutil.SettingValue(v)
	}
	res, err := wardenapi.WritePath(ctx, c, m.Path.ValueString()+"/config", body)
	if err != nil {
		diags.AddError(out, r.data, action, err)
		return
	}
	diags.AddSettingsWarnings(out, action, m.configOf(), res.Warnings)
}

func (r *providerMountResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Reading a provider mount")
		return
	}
	var state providerMountModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := state.object()
	p := state.Path.ValueString()
	action := "Reading provider mount " + o.Name
	// First: a Read that removes the resource returns the identity too.
	resp.Diagnostics.Append(resp.Identity.Set(ctx, state.identity())...)

	c, err := r.data.Client(o.Namespace)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	info, err := c.Sys().MountInfoWithContext(ctx, p)
	if diags.NotFound(err) || inNamespaceBeingDeleted(ctx, r.data, &resp.Diagnostics, o, err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	logReadWarnings(ctx, action, info.Warnings)
	// Another mount at the path: ours was disabled, and another enabled there
	// since. Create will refuse to adopt it. An import knows no accessor yet.
	if acc := state.Accessor.ValueString(); acc != "" && info.Accessor != acc {
		resp.State.RemoveResource(ctx)
		return
	}
	state.Type = types.StringValue(info.Type)
	state.Description = types.StringValue(info.Description)
	state.Accessor = types.StringValue(info.Accessor)
	state.MountPath = types.StringValue(p + "/")
	state.MountURL = types.StringValue(info.MountURL)

	// The config is read only for the keys the state manages: an imported
	// mount, or one whose configuration sets no config, manages none.
	if len(state.Config.Elements()) > 0 {
		res, err := wardenapi.ReadPath(ctx, c, p+"/config")
		if diags.NotFound(err) || inNamespaceBeingDeleted(ctx, r.data, &resp.Diagnostics, o, err) {
			// Disabled between the two reads, or its namespace being deleted.
			resp.State.RemoveResource(ctx)
			return
		}
		if err != nil {
			diags.AddError(&resp.Diagnostics, r.data, action, err)
			return
		}
		logReadWarnings(ctx, action, res.Warnings)
		cfg, d := tfutil.ReadSettings(ctx, state.Config, res.Data)
		resp.Diagnostics.Append(d...)
		state.Config = cfg
	}
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

func (r *providerMountResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Updating a provider mount")
		return
	}
	var plan, state providerMountModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := plan.object()
	p := plan.Path.ValueString()
	action := "Updating provider mount " + o.Name
	planned, d := tfutil.Settings(ctx, plan.Config)
	resp.Diagnostics.Append(d...)
	prior, d := tfutil.Settings(ctx, state.Config)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	c, err := r.data.Client(o.Namespace)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	if !plan.Description.Equal(state.Description) {
		warnings, err := c.Sys().TuneMountWithWarnings(ctx, p, map[string]any{"description": plan.Description.ValueString()})
		if err != nil {
			diags.AddError(&resp.Diagnostics, r.data, action, err)
			return
		}
		diags.AddWarnings(&resp.Diagnostics, action, warnings)
	}
	// Only what changed: a key removed keeps its value in Warden.
	if changed := tfutil.ChangedSettings(planned, prior); len(changed) > 0 {
		r.writeConfig(ctx, c, &resp.Diagnostics, action, plan, changed)
	}
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, plan.identity())...)
}

func (r *providerMountResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Disabling a provider mount")
		return
	}
	var state providerMountModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := state.object()
	p := state.Path.ValueString()
	action := "Disabling provider mount " + o.Name

	c, err := r.data.Client(o.Namespace)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	// The disable names a path, not a mount: a mount enabled there since
	// ours was disabled is someone else's, and stays.
	info, err := c.Sys().MountInfoWithContext(ctx, p)
	if diags.NotFound(err) {
		return
	}
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	if acc := state.Accessor.ValueString(); acc != "" && info.Accessor != acc {
		return
	}
	if err := c.Sys().UnmountWithContext(ctx, p); err != nil && !diags.NotFound(err) {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
	}
}

// ImportState takes <namespace>//<path>, or the identity's two. config is
// not imported: it is what the configuration declares, and the first apply
// writes it.
func (r *providerMountResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	var id providerMountIdentityModel
	if req.ID != "" {
		ns, p, d := providerMountImport.Parse(req.ID)
		resp.Diagnostics.Append(d...)
		if d.HasError() {
			return
		}
		id = providerMountIdentityModel{Namespace: types.StringValue(ns), Path: types.StringValue(p)}
	} else {
		resp.Diagnostics.Append(req.Identity.Get(ctx, &id)...)
		if resp.Diagnostics.HasError() {
			return
		}
	}
	if why := checkString(ctx, tfutil.MountPath(), id.Path); why != "" {
		resp.Diagnostics.AddError("Invalid import ID",
			fmt.Sprintf("warden_provider_mount imports a provider mount by <namespace>//<path>, such as %s. %s",
				providerMountImport.Example, why))
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("namespace"), tfutil.StateNamespace(id.Namespace))...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("path"), id.Path)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, providerMountIdentityModel{
		Namespace: tfutil.IdentityNamespace(id.Namespace), Path: id.Path,
	})...)
}

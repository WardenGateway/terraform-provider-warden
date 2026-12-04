package provider

import (
	"context"
	"fmt"
	"time"

	"github.com/WardenGateway/terraform-provider-warden/internal/diags"
	"github.com/WardenGateway/terraform-provider-warden/internal/tfutil"
	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/mapdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/stephnangue/warden/api"
)

var (
	_ resource.ResourceWithConfigure   = &namespaceResource{}
	_ resource.ResourceWithIdentity    = &namespaceResource{}
	_ resource.ResourceWithImportState = &namespaceResource{}
	_ resource.ResourceWithModifyPlan  = &namespaceResource{}
)

// The waits of a namespace's create and delete: both 10 minutes by default,
// a read every 5 seconds.
const namespaceTimeout = 10 * time.Minute

var namespacePoll = 5 * time.Second

// beingDeletedKey is the private-state key Read sets when it finds the
// namespace being deleted, for ModifyPlan to plan its replacement.
const beingDeletedKey = "being_deleted"

// NewNamespaceResource returns warden_namespace.
func NewNamespaceResource() resource.Resource {
	return &namespaceResource{}
}

type namespaceResource struct {
	data *wardenclient.Data
}

type namespaceModel struct {
	Path               types.String   `tfsdk:"path"`
	CustomMetadata     types.Map      `tfsdk:"custom_metadata"`
	EnableBuiltinRoles types.Bool     `tfsdk:"enable_builtin_roles"`
	ID                 types.String   `tfsdk:"id"`
	UUID               types.String   `tfsdk:"uuid"`
	Timeouts           timeouts.Value `tfsdk:"timeouts"`
}

type namespaceIdentityModel struct {
	Path types.String `tfsdk:"path"`
}

func (r *namespaceResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_namespace"
}

func (r *namespaceResource) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "A Warden namespace: a tenant with its own mounts, policies, roles, groups, entities " +
			"and credentials.\n\n" +
			"**Destroying a namespace destroys everything in it**, what Terraform doesn't manage included: Warden " +
			"deletes the namespace's contents in the background, and the destroy waits until the namespace is gone. " +
			"Guard one that matters with `lifecycle { prevent_destroy = true }`. Warden refuses to delete a namespace " +
			"that has child namespaces.\n\n" +
			"Changing `path` replaces the namespace. A namespace being deleted outside Terraform is replaced: the " +
			"destroy waits for the deletion, then the create makes it again.",
		Attributes: map[string]schema.Attribute{
			"path": schema.StringAttribute{
				MarkdownDescription: "The namespace's path, relative to the provider's namespace: `team-a`, or " +
					"`team-a/dev` for a namespace inside `team-a`, which must exist. Changing it replaces the namespace.",
				Required:      true,
				Validators:    []validator.String{tfutil.NamespacePath()},
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"custom_metadata": schema.MapAttribute{
				MarkdownDescription: "Free-form metadata, as strings. Left out, the namespace has none: removing " +
					"the attribute clears what is there. `auto_auth_path` is not a metadata key: set it with " +
					"`warden_identity_config` in the namespace.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     mapdefault.StaticValue(types.MapValueMust(types.StringType, map[string]attr.Value{})),
				Validators:  []validator.Map{noAutoAuthPathKey{}},
			},
			"enable_builtin_roles": schema.BoolAttribute{
				MarkdownDescription: "Whether `warden-admin` and the other built-in roles can be used in the " +
					"namespace. Warden refuses to turn it off while a group there grants one.",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
			"id": schema.StringAttribute{
				MarkdownDescription: "Warden's short accessor of the namespace, such as `fDyafa`.",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"uuid": schema.StringAttribute{
				MarkdownDescription: "The namespace's UUID. A namespace deleted and made again at the same path " +
					"has another one.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
		},
		Blocks: map[string]schema.Block{
			"timeouts": timeouts.Block(ctx, timeouts.Opts{Create: true, Delete: true}),
		},
	}
}

func (r *namespaceResource) IdentitySchema(_ context.Context, _ resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = tfutil.IdentitySchema(false, map[string]string{
		"path": "The namespace's path, relative to the provider's namespace: `team-a/dev`.",
	})
}

func (r *namespaceResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.data = providerData(req.ProviderData, &resp.Diagnostics)
}

// ModifyPlan plans the replacement of a namespace Read found being deleted.
// Terraform keeps a RequiresReplace path only where the value changes, so
// uuid is set unknown too.
func (r *namespaceResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() || req.State.Raw.IsNull() {
		return
	}
	flag, d := req.Private.GetKey(ctx, beingDeletedKey)
	resp.Diagnostics.Append(d...)
	if len(flag) == 0 {
		return
	}
	resp.RequiresReplace = append(resp.RequiresReplace, path.Root("uuid"))
	resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("uuid"), types.StringUnknown())...)
	resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("id"), types.StringUnknown())...)
}

func (r *namespaceResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Creating a namespace")
		return
	}
	var plan namespaceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	p := plan.Path.ValueString()
	action := "Creating namespace " + p

	timeout, d := plan.Timeouts.Create(ctx, namespaceTimeout)
	resp.Diagnostics.Append(d...)
	metadata, d := stringMap(ctx, plan.CustomMetadata)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	c, err := r.data.Client("")
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	enable := plan.EnableBuiltinRoles.ValueBool()

	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := createNamespace(waitCtx, sysNamespaces{c.Sys()}, p, &api.CreateNamespaceInput{
		CustomMetadata:     metadata,
		EnableBuiltinRoles: &enable,
	})
	switch {
	case err == errNamespaceExists:
		diags.AlreadyExists(&resp.Diagnostics, namespaceObject(p))
		return
	case err == errStillDeleting:
		resp.Diagnostics.AddError("Namespace "+p+" is still being deleted",
			fmt.Sprintf("Namespace %s is still being deleted, or a create of it stopped, after %s. If it lasts, "+
				"this deletes it:\n\n    %s", p, timeout, r.deleteCommand(p)))
		return
	case err != nil:
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}

	// The namespace exists: save it before anything else can fail. The
	// create's answer has no uuid; the read below fills it.
	plan.ID = types.StringValue(out.ID)
	resp.Diagnostics.Append(tfutil.SaveCreated(ctx, &resp.State, plan, resp.Identity, namespaceIdentityModel{Path: plan.Path})...)
	diags.AddWarnings(&resp.Diagnostics, action, out.Warnings)
	if resp.Diagnostics.HasError() {
		return
	}

	got, err := c.Sys().GetNamespaceWithContext(ctx, p)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	resp.Diagnostics.Append(r.fromRead(ctx, &plan, got)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *namespaceResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Reading a namespace")
		return
	}
	var state namespaceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	p := state.Path.ValueString()
	resp.Diagnostics.Append(resp.Identity.Set(ctx, namespaceIdentityModel{Path: state.Path})...)

	c, err := r.data.Client("")
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, "Reading namespace "+p, err)
		return
	}
	got, err := c.Sys().GetNamespaceWithContext(ctx, p)
	if diags.NotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, "Reading namespace "+p, err)
		return
	}
	// Another namespace at the path: ours was deleted, and someone made one
	// since. Ours is gone; Create will refuse to adopt the other.
	if !ours(state.UUID.ValueString(), got.Uuid) {
		resp.State.RemoveResource(ctx)
		return
	}

	flag := []byte(nil)
	if got.Tainted {
		flag = []byte("true")
		resp.Diagnostics.AddWarning("Namespace "+p+" is being deleted",
			"Terraform plans to replace it: the destroy waits for the deletion, then the create makes it again.")
	}
	resp.Diagnostics.Append(resp.Private.SetKey(ctx, beingDeletedKey, flag)...)

	resp.Diagnostics.Append(r.fromRead(ctx, &state, got)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

func (r *namespaceResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Updating a namespace")
		return
	}
	var plan, state namespaceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	p := plan.Path.ValueString()
	action := "Updating namespace " + p

	// A change to timeouts alone makes no call.
	if !plan.CustomMetadata.Equal(state.CustomMetadata) || !plan.EnableBuiltinRoles.Equal(state.EnableBuiltinRoles) {
		metadata, d := stringMap(ctx, plan.CustomMetadata)
		resp.Diagnostics.Append(d...)
		if resp.Diagnostics.HasError() {
			return
		}
		if metadata == nil {
			// Sent empty, not left out: left out, Warden keeps what is there.
			metadata = map[string]string{}
		}
		enable := plan.EnableBuiltinRoles.ValueBool()
		c, err := r.data.Client("")
		if err != nil {
			diags.AddError(&resp.Diagnostics, r.data, action, err)
			return
		}
		out, err := c.Sys().UpdateNamespaceWithContext(ctx, p, &api.UpdateNamespaceInput{
			CustomMetadata:     metadata,
			EnableBuiltinRoles: &enable,
		})
		if err != nil {
			diags.AddError(&resp.Diagnostics, r.data, action, err)
			return
		}
		diags.AddWarnings(&resp.Diagnostics, action, out.Warnings)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, namespaceIdentityModel{Path: plan.Path})...)
}

func (r *namespaceResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Deleting a namespace")
		return
	}
	var state namespaceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	p := state.Path.ValueString()
	action := "Deleting namespace " + p

	timeout, d := state.Timeouts.Delete(ctx, namespaceTimeout)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	c, err := r.data.Client("")
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	warnings, err := deleteNamespace(waitCtx, sysNamespaces{c.Sys()}, p, state.UUID.ValueString())
	diags.AddWarnings(&resp.Diagnostics, action, warnings)
	switch {
	case err == errStillDeleting:
		resp.Diagnostics.AddError("Namespace "+p+" is still being deleted",
			fmt.Sprintf("Namespace %s is still being deleted after %s. Warden goes on in the background; run "+
				"apply again to wait for it.", p, timeout))
	case err != nil:
		diags.AddError(&resp.Diagnostics, r.data, action, err)
	}
}

// ImportState takes the namespace's path, relative to the provider's: the
// ID, or the identity's path.
func (r *namespaceResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	p := types.StringValue(req.ID)
	if req.ID == "" {
		var id namespaceIdentityModel
		resp.Diagnostics.Append(req.Identity.Get(ctx, &id)...)
		if resp.Diagnostics.HasError() {
			return
		}
		p = id.Path
	}
	// A namespace stored under a segment reserved since still loads, so it
	// is checked as a namespace attribute is, not as a new path.
	var v validator.StringResponse
	tfutil.RelativeNamespace().ValidateString(ctx, validator.StringRequest{Path: path.Root("path"), ConfigValue: p}, &v)
	if v.Diagnostics.HasError() {
		resp.Diagnostics.AddError("Invalid import ID", fmt.Sprintf("A namespace is imported by its path, relative "+
			"to the provider's namespace, such as team-a/dev. %s", v.Diagnostics[0].Detail()))
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("path"), p)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, namespaceIdentityModel{Path: p})...)
}

// fromRead sets m from a read of the namespace. path keeps its relative
// form: the read's is absolute, with a trailing slash.
func (r *namespaceResource) fromRead(ctx context.Context, m *namespaceModel, got *api.GetNamespaceOutput) diag.Diagnostics {
	m.ID = types.StringValue(got.ID)
	m.UUID = types.StringValue(got.Uuid)
	m.EnableBuiltinRoles = types.BoolValue(got.EnableBuiltinRoles)
	metadata, d := tfutil.StringMap(ctx, m.CustomMetadata, got.CustomMetadata)
	m.CustomMetadata = metadata
	return d
}

// deleteCommand is the warden command that deletes p, relative to the
// provider's namespace.
func (r *namespaceResource) deleteCommand(p string) string {
	cmd := "WARDEN_ADDR=" + r.data.SignIn().Address + " warden namespace delete"
	if ns := r.data.SignIn().Namespace; ns != "" {
		cmd += " -namespace=" + ns
	}
	return cmd + " " + p
}

func namespaceObject(p string) diags.Object {
	return diags.Object{Type: "warden_namespace", Kind: "namespace", Name: p, ImportID: p}
}

// stringMap is m's elements; nil for a null or empty map.
func stringMap(ctx context.Context, m types.Map) (map[string]string, diag.Diagnostics) {
	if m.IsNull() || m.IsUnknown() || len(m.Elements()) == 0 {
		return nil, nil
	}
	var out map[string]string
	d := m.ElementsAs(ctx, &out, false)
	return out, d
}

// noAutoAuthPathKey refuses the metadata key Warden refuses:
// auto_auth_path moved to the namespace's identity config.
type noAutoAuthPathKey struct{}

func (noAutoAuthPathKey) Description(context.Context) string {
	return "no auto_auth_path key"
}

func (v noAutoAuthPathKey) MarkdownDescription(ctx context.Context) string { return v.Description(ctx) }

func (noAutoAuthPathKey) ValidateMap(_ context.Context, req validator.MapRequest, resp *validator.MapResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if _, ok := req.ConfigValue.Elements()["auto_auth_path"]; ok {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid metadata key",
			"auto_auth_path is not a metadata key: Warden refuses it. Set it with warden_identity_config in "+
				"the namespace, once its auth mount exists.")
	}
}

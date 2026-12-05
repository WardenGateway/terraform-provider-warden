package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/WardenGateway/terraform-provider-warden/internal/diags"
	"github.com/WardenGateway/terraform-provider-warden/internal/tfutil"
	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
	"github.com/hashicorp/terraform-plugin-framework-validators/mapvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/mapdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/stephnangue/warden/api"
)

var (
	_ resource.ResourceWithConfigure   = &roleResource{}
	_ resource.ResourceWithIdentity    = &roleResource{}
	_ resource.ResourceWithImportState = &roleResource{}
)

// roleImport is warden_role's import ID.
var roleImport = tfutil.ImportFormat{Object: "name", Example: "team-a//support-agent"}

// The limits Warden puts on a role (logical/role.go).
const (
	maxRoleDescriptionBytes   = 1024
	maxRoleMetadataKeys       = 32
	maxRoleMetadataKeyBytes   = 128
	maxRoleMetadataValueBytes = 1024
)

// NewRoleResource returns warden_role.
func NewRoleResource() resource.Resource {
	return &roleResource{}
}

// roleResource is warden_role: what a caller running under a role may do,
// and how discovery describes the role to agents.
type roleResource struct {
	data *wardenclient.Data
}

type roleModel struct {
	Namespace    types.String `tfsdk:"namespace"`
	Name         types.String `tfsdk:"name"`
	Description  types.String `tfsdk:"description"`
	Policies     types.Set    `tfsdk:"policies"`
	CredSpecName types.String `tfsdk:"cred_spec_name"`
	Skill        types.String `tfsdk:"skill"`
	ProviderPath types.String `tfsdk:"provider_path"`
	Metadata     types.Map    `tfsdk:"metadata"`
	GovernedOnly types.Bool   `tfsdk:"governed_only"`
	KeyProofOnly types.Bool   `tfsdk:"key_proof_only"`
}

type roleIdentityModel struct {
	Namespace types.String `tfsdk:"namespace"`
	Name      types.String `tfsdk:"name"`
}

func (m roleModel) identity() roleIdentityModel {
	return roleIdentityModel{Namespace: tfutil.IdentityNamespace(m.Namespace), Name: m.Name}
}

func (m roleModel) object() diags.Object {
	ns, name := m.Namespace.ValueString(), m.Name.ValueString()
	return diags.Object{Type: "warden_role", Kind: "role", Name: name, Namespace: ns,
		ImportID: tfutil.FormatImportID(ns, name)}
}

func (r *roleResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_role"
}

func (r *roleResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "A Warden role: what a caller running under it may do, the policies it holds and " +
			"the credential it is served, and how discovery describes the role to agents. A group grants it.\n\n" +
			"Terraform writes over the version of the role it read: an apply never overwrites a change made after " +
			"its plan, and fails instead, saying so.\n\n" +
			"Changing `namespace` or `name` replaces the role. Destroying it deletes it: the groups that grant it " +
			"keep its name, and grant nothing through it until a role of that name exists again; Warden names them " +
			"in a warning. The built-in roles, `warden-admin` and the others, are Warden's own: a group grants " +
			"them by name.",
		Attributes: map[string]schema.Attribute{
			"namespace": tfutil.NamespaceAttribute(),
			"name": schema.StringAttribute{
				MarkdownDescription: "The role's name: letters, digits, `_`, `-` and `.`, starting and ending with " +
					"a letter, a digit or `_`. Names starting with `warden-`, in any case, are the built-in roles'. " +
					"Changing it replaces the role.",
				Required:      true,
				Validators:    []validator.String{tfutil.RoleName()},
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"description": schema.StringAttribute{
				MarkdownDescription: "What the role is for, which discovery shows an agent choosing a role. At " +
					"most 1024 bytes. Defaults to `\"\"`.",
				Optional:   true,
				Computed:   true,
				Default:    stringdefault.StaticString(""),
				Validators: []validator.String{stringvalidator.LengthAtMost(maxRoleDescriptionBytes)},
			},
			"policies": schema.SetAttribute{
				MarkdownDescription: "The policies a caller running under the role holds, by name. A policy that " +
					"doesn't exist yet is a warning: it can be written after the role. `root` is refused, and so are " +
					"`default` and the names starting with `default-`, reserved for the built-in policies, which " +
					"every request holds already. Defaults to none.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(types.SetValueMust(types.StringType, []attr.Value{})),
				Validators:  []validator.Set{setvalidator.ValueStringsAre(tfutil.GrantedPolicyName())},
			},
			"cred_spec_name": schema.StringAttribute{
				MarkdownDescription: "The credential spec a caller running under the role is served, by name. A " +
					"spec that doesn't exist yet is a warning. Defaults to `\"\"`, none.",
				Optional:   true,
				Computed:   true,
				Default:    stringdefault.StaticString(""),
				Validators: []validator.String{tfutil.ObjectName()},
			},
			"skill": schema.StringAttribute{
				MarkdownDescription: "The skill that teaches an agent to use the role, by name: lower-case letters " +
					"and digits, joined by single hyphens. Warden doesn't check that it exists. Defaults to `\"\"`, " +
					"none.",
				Optional:   true,
				Computed:   true,
				Default:    stringdefault.StaticString(""),
				Validators: []validator.String{tfutil.SkillName()},
			},
			"provider_path": schema.StringAttribute{
				MarkdownDescription: "The provider mount the role is used with, as Warden names it, with a " +
					"trailing slash: a `warden_provider_mount`'s `mount_path`. Discovery offers the role to the " +
					"agents that sign in at the mount's `auto_auth_path`. Defaults to `\"\"`, none.",
				Optional:   true,
				Computed:   true,
				Default:    stringdefault.StaticString(""),
				Validators: []validator.String{tfutil.MountRef()},
			},
			"metadata": schema.MapAttribute{
				MarkdownDescription: "Free-form labels, as strings: at most 32 keys, each at most 128 bytes, and " +
					"values of at most 1024. Left out, the role has none: removing the attribute clears what is " +
					"there.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     mapdefault.StaticValue(types.MapValueMust(types.StringType, map[string]attr.Value{})),
				Validators: []validator.Map{
					mapvalidator.SizeAtMost(maxRoleMetadataKeys),
					mapvalidator.KeysAre(stringvalidator.LengthBetween(1, maxRoleMetadataKeyBytes)),
					mapvalidator.ValueStringsAre(stringvalidator.LengthAtMost(maxRoleMetadataValueBytes)),
				},
			},
			"governed_only": schema.BoolAttribute{
				MarkdownDescription: "Whether only governed membership grants the role: a static group listing a " +
					"governed, active entity. No virtual group grants it then, so neither an unclaimed agent nor a " +
					"human holds it; Warden warns, naming the virtual groups that list it. Defaults to `false`.",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
			"key_proof_only": schema.BoolAttribute{
				MarkdownDescription: "Whether the role is granted only to a request whose credential proved " +
					"possession of its key: a DPoP-bound ticket, or a client certificate from a direct TLS " +
					"handshake. A bearer credential, or a certificate a proxy passes in a header, is refused. " +
					"Defaults to `false`.",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
		},
	}
}

func (r *roleResource) IdentitySchema(_ context.Context, _ resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = tfutil.IdentitySchema(true, map[string]string{
		"name": "The role's name.",
	})
}

func (r *roleResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.data = providerData(req.ProviderData, &resp.Diagnostics)
}

// input is the body of a create or an update: every field, the empty ones
// included, so an update clears what the configuration leaves out.
func (m roleModel) input(ctx context.Context) (api.RoleInput, diag.Diagnostics) {
	var out diag.Diagnostics
	policies, metadata := []string{}, map[string]string{}
	if !m.Policies.IsNull() && !m.Policies.IsUnknown() {
		out.Append(m.Policies.ElementsAs(ctx, &policies, false)...)
	}
	if !m.Metadata.IsNull() && !m.Metadata.IsUnknown() {
		out.Append(m.Metadata.ElementsAs(ctx, &metadata, false)...)
	}
	return api.RoleInput{
		Description:  new(m.Description.ValueString()),
		Policies:     policies,
		CredSpecName: new(m.CredSpecName.ValueString()),
		Skill:        new(m.Skill.ValueString()),
		ProviderPath: new(m.ProviderPath.ValueString()),
		Metadata:     metadata,
		GovernedOnly: new(m.GovernedOnly.ValueBool()),
		KeyProofOnly: new(m.KeyProofOnly.ValueBool()),
	}, out
}

// fromRole sets m from the role Warden returned. metadata keeps m's when
// they agree, an absent map equal to an empty one.
func (m *roleModel) fromRole(ctx context.Context, got *api.Role) diag.Diagnostics {
	var out diag.Diagnostics
	policies := got.Policies
	if policies == nil {
		policies = []string{}
	}
	set, d := types.SetValueFrom(ctx, types.StringType, policies)
	out.Append(d...)
	metadata, d := tfutil.StringMap(ctx, m.Metadata, got.Metadata)
	out.Append(d...)
	m.Description = types.StringValue(got.Description)
	m.Policies = set
	m.CredSpecName = types.StringValue(got.CredSpecName)
	m.Skill = types.StringValue(got.Skill)
	m.ProviderPath = types.StringValue(got.ProviderPath)
	m.Metadata = metadata
	m.GovernedOnly = types.BoolValue(got.GovernedOnly)
	m.KeyProofOnly = types.BoolValue(got.KeyProofOnly)
	return out
}

func (r *roleResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Creating a role")
		return
	}
	var plan roleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := plan.object()
	action := "Creating role " + o.Name
	in, d := plan.input(ctx)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	c, err := r.data.Client(o.Namespace)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	out, err := c.Sys().CreateRoleWithContext(ctx, o.Name, &in)
	if err != nil {
		// A 409 is also a namespace being created or deleted: only a role that
		// reads back already exists.
		if diags.Conflict(err) {
			if _, rerr := c.Sys().ReadRoleWithContext(ctx, o.Name); rerr == nil {
				diags.AlreadyExists(&resp.Diagnostics, o)
				return
			}
		}
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}

	// The role exists: save it before anything else can fail.
	resp.Diagnostics.Append(tfutil.SaveCreated(ctx, &resp.State, plan, resp.Identity, plan.identity())...)
	resp.Diagnostics.Append(setRoleHash(ctx, resp.Private, out.Hash)...)
	diags.AddWarnings(&resp.Diagnostics, action, out.Warnings)
	if resp.Diagnostics.HasError() {
		return
	}
	// What Warden stored: Terraform fails the apply if it isn't the plan.
	resp.Diagnostics.Append(plan.fromRole(ctx, out)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *roleResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Reading a role")
		return
	}
	var state roleModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := state.object()
	action := "Reading role " + o.Name
	// First: a Read that removes the resource returns the identity too.
	resp.Diagnostics.Append(resp.Identity.Set(ctx, state.identity())...)

	c, err := r.data.Client(o.Namespace)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	got, err := c.Sys().ReadRoleWithContext(ctx, o.Name)
	if diags.NotFound(err) || inNamespaceBeingDeleted(ctx, r.data, &resp.Diagnostics, o, err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	resp.Diagnostics.Append(state.fromRole(ctx, got)...)
	resp.Diagnostics.Append(setRoleHash(ctx, resp.Private, got.Hash)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

func (r *roleResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Updating a role")
		return
	}
	var plan roleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := plan.object()
	action := "Updating role " + o.Name
	hash, d := roleHash(ctx, req.Private, o)
	resp.Diagnostics.Append(d...)
	in, d := plan.input(ctx)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	c, err := r.data.Client(o.Namespace)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	out, err := updateRole(ctx, sysRoles{c.Sys()}, o.Name, hash, in)
	switch {
	case errors.Is(err, errRoleChanged):
		diags.Changed(&resp.Diagnostics, o)
		return
	case err != nil:
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	resp.Diagnostics.Append(setRoleHash(ctx, resp.Private, out.Hash)...)
	diags.AddWarnings(&resp.Diagnostics, action, out.Warnings)
	resp.Diagnostics.Append(plan.fromRole(ctx, out)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, plan.identity())...)
}

func (r *roleResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Deleting a role")
		return
	}
	var state roleModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := state.object()
	action := "Deleting role " + o.Name
	c, err := r.data.Client(o.Namespace)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	// Delete is not conditional: destroy means gone, whatever changed. A
	// role already gone is what destroy wanted. The warning names the groups
	// that still list it.
	warnings, err := c.Sys().DeleteRoleWithContext(ctx, o.Name, "")
	if err != nil && !diags.NotFound(err) {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	diags.AddWarnings(&resp.Diagnostics, action, warnings)
}

// ImportState takes <namespace>//<name>, or the identity's two.
func (r *roleResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	var id roleIdentityModel
	if req.ID != "" {
		ns, name, d := roleImport.Parse(req.ID)
		resp.Diagnostics.Append(d...)
		if d.HasError() {
			return
		}
		id = roleIdentityModel{Namespace: types.StringValue(ns), Name: types.StringValue(name)}
	} else {
		resp.Diagnostics.Append(req.Identity.Get(ctx, &id)...)
		if resp.Diagnostics.HasError() {
			return
		}
	}
	if why := checkString(ctx, tfutil.RoleName(), id.Name); why != "" {
		resp.Diagnostics.AddError("Invalid import ID",
			fmt.Sprintf("warden_role imports a role by <namespace>//<name>, such as %s. %s", roleImport.Example, why))
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("namespace"), tfutil.StateNamespace(id.Namespace))...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("name"), id.Name)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, roleIdentityModel{
		Namespace: tfutil.IdentityNamespace(id.Namespace), Name: id.Name,
	})...)
}

// errRoleChanged is an update Warden refused because the role is not the
// version Terraform read: another write, or a delete, came in between.
var errRoleChanged = errors.New("the role changed since Terraform read it")

// roles is what the role resource's update calls, for the unit tests' fake.
type roles interface {
	Read(ctx context.Context, name string) (*api.Role, error)
	Update(ctx context.Context, name string, in *api.RoleInput) (*api.Role, error)
}

type sysRoles struct{ sys *api.Sys }

func (s sysRoles) Read(ctx context.Context, name string) (*api.Role, error) {
	return s.sys.ReadRoleWithContext(ctx, name)
}

func (s sysRoles) Update(ctx context.Context, name string, in *api.RoleInput) (*api.Role, error) {
	return s.sys.UpdateRoleWithContext(ctx, name, in)
}

// updateRole writes in over the version of the role whose hash is hash.
// Warden answers 404 for a role deleted since, and 409 for one with another
// hash. A 409 is also a namespace being created or deleted, so the role is
// read: gone or with another hash, it changed since Terraform read it; with
// the same hash, the 409 is the server's to explain. No text is matched.
func updateRole(ctx context.Context, r roles, name, hash string, in api.RoleInput) (*api.Role, error) {
	in.ExpectedHash = hash
	out, err := r.Update(ctx, name, &in)
	switch {
	case err == nil:
		return out, nil
	case diags.NotFound(err):
		return nil, errRoleChanged
	case !diags.Conflict(err):
		return nil, err
	}
	got, rerr := r.Read(ctx, name)
	switch {
	case diags.NotFound(rerr):
		return nil, errRoleChanged
	case rerr != nil:
		// The read failed: the update's refusal is still the answer.
		return nil, err
	case got.Hash != hash:
		return nil, errRoleChanged
	}
	return nil, err
}

// roleHashKey is the private-state key of the role's hash: the version the
// state's content is, which the next update must be over.
const roleHashKey = "hash"

// setRoleHash keeps hash in private state, as a JSON string: private state
// holds JSON only.
func setRoleHash(ctx context.Context, private privateSetter, hash string) diag.Diagnostics {
	b, err := json.Marshal(hash)
	if err != nil {
		var d diag.Diagnostics
		d.AddError("Can't keep the role's hash", err.Error())
		return d
	}
	return private.SetKey(ctx, roleHashKey, b)
}

// roleHash is the hash private state keeps. Create, Read and Update all set
// it, so it is missing only from a state no Read has seen since it was made
// by other means.
func roleHash(ctx context.Context, private privateGetter, o diags.Object) (string, diag.Diagnostics) {
	b, d := private.GetKey(ctx, roleHashKey)
	if d.HasError() {
		return "", d
	}
	var hash string
	if err := json.Unmarshal(b, &hash); err != nil || hash == "" {
		d.AddError(fmt.Sprintf("No version of %s %s to write over", o.Kind, o.Name),
			fmt.Sprintf("Terraform writes a role only over the version it read, and the state has none for "+
				"%s %s. Run apply again without -refresh=false: the refresh reads it.", o.Kind, o.Name))
		return "", d
	}
	return hash, d
}

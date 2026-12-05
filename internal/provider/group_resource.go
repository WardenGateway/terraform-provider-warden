package provider

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/WardenGateway/terraform-provider-warden/internal/diags"
	"github.com/WardenGateway/terraform-provider-warden/internal/tfutil"
	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/mapvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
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
	_ resource.ResourceWithConfigure      = &groupResource{}
	_ resource.ResourceWithIdentity       = &groupResource{}
	_ resource.ResourceWithImportState    = &groupResource{}
	_ resource.ResourceWithValidateConfig = &groupResource{}
	_ resource.ResourceWithModifyPlan     = &groupResource{}
)

// groupImport is warden_group's import ID.
var groupImport = tfutil.ImportFormat{Object: "name", Example: "team-a//support-agents"}

// The two types of group.
const (
	groupVirtual = "virtual"
	groupStatic  = "static"
)

// The limits Warden puts on a group (logical/group.go) and on a rule's
// selectors (helper/selector/key.go). It checks a group's metadata as a
// role's.
const (
	maxGroupDescriptionBytes = 1024
	maxGroupRoles            = 64
	maxGroupRules            = 16
	maxStaticGroupMembers    = 1000
	maxRuleSelectors         = 32
	maxSelectorValues        = 32
	maxSelectorValueBytes    = 1024
)

// mountSelector is the selector every rule has: the auth mounts it trusts.
const mountSelector = "mount"

var (
	// groupRuleType is a rule: each fact it selects, with the values it
	// matches.
	groupRuleType = types.MapType{ElemType: types.ListType{ElemType: types.StringType}}
	// groupMemberType is a member of a static group.
	groupMemberType = types.ObjectType{AttrTypes: map[string]attr.Type{
		"entity": types.StringType,
		"until":  types.StringType,
	}}
)

// NewGroupResource returns warden_group.
func NewGroupResource() resource.Resource {
	return &groupResource{}
}

// groupResource is warden_group: the roles a set of callers holds, the
// callers chosen by rules (a virtual group) or listed (a static group).
type groupResource struct {
	data *wardenclient.Data
}

type groupModel struct {
	Namespace     types.String `tfsdk:"namespace"`
	Name          types.String `tfsdk:"name"`
	Type          types.String `tfsdk:"type"`
	Description   types.String `tfsdk:"description"`
	Roles         types.Set    `tfsdk:"roles"`
	Rules         types.List   `tfsdk:"rules"`
	Members       types.Set    `tfsdk:"members"`
	ValidUntil    types.String `tfsdk:"valid_until"`
	Metadata      types.Map    `tfsdk:"metadata"`
	ID            types.String `tfsdk:"id"`
	NamespacePath types.String `tfsdk:"namespace_path"`
}

type groupMemberModel struct {
	Entity types.String `tfsdk:"entity"`
	Until  types.String `tfsdk:"until"`
}

type groupIdentityModel struct {
	Namespace types.String `tfsdk:"namespace"`
	Name      types.String `tfsdk:"name"`
}

func (m groupModel) identity() groupIdentityModel {
	return groupIdentityModel{Namespace: tfutil.IdentityNamespace(m.Namespace), Name: m.Name}
}

func (m groupModel) object() diags.Object {
	ns, name := m.Namespace.ValueString(), m.Name.ValueString()
	return diags.Object{Type: "warden_group", Kind: "group", Name: name, Namespace: ns,
		ImportID: tfutil.FormatImportID(ns, name)}
}

func (r *groupResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_group"
}

func (r *groupResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "A Warden group: the roles it grants, and who holds them. A virtual group's " +
			"members are the callers its rules match, each time one signs in; a static group lists its members, " +
			"entities of its namespace.\n\n" +
			"Terraform writes over the version of the group it read: an apply never overwrites a change made " +
			"after its plan, and fails instead, saying so.\n\n" +
			"Changing `namespace`, `name` or `type` replaces the group. Destroying it deletes it. Warden refuses " +
			"to delete a group that sponsors entities, or that entities are being handed over to: hand them to " +
			"another group first.",
		Attributes: map[string]schema.Attribute{
			"namespace": tfutil.NamespaceAttribute(),
			"name": schema.StringAttribute{
				MarkdownDescription: "The group's name: letters, digits, `_`, `-` and `.`, starting and ending " +
					"with a letter, a digit or `_`. Changing it replaces the group.",
				Required:      true,
				Validators:    []validator.String{tfutil.ObjectName()},
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"type": schema.StringAttribute{
				MarkdownDescription: "`virtual`, whose `rules` choose its members, or `static`, which lists " +
					"`members`. Changing it replaces the group.",
				Required:      true,
				Validators:    []validator.String{stringvalidator.OneOf(groupVirtual, groupStatic)},
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"description": schema.StringAttribute{
				MarkdownDescription: "What the group is for. At most 1024 bytes. Defaults to `\"\"`.",
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString(""),
				Validators:          []validator.String{stringvalidator.LengthAtMost(maxGroupDescriptionBytes)},
			},
			"roles": schema.SetAttribute{
				MarkdownDescription: "The roles the group grants its members, by name: at most 64. The built-in " +
					"roles, `warden-admin` and the others, are granted by name too, except `warden-root`, which only " +
					"a group the server's bootstrap block declares grants. A role that doesn't exist yet is a " +
					"warning: it can be written after the group. A virtual group can't grant a role that is " +
					"`governed_only`. Defaults to none.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(types.SetValueMust(types.StringType, []attr.Value{})),
				Validators: []validator.Set{
					setvalidator.SizeAtMost(maxGroupRoles),
					setvalidator.ValueStringsAre(tfutil.GrantedRoleName()),
				},
			},
			"rules": schema.ListAttribute{
				MarkdownDescription: "A virtual group's rules, required there: 1 to 16. A caller who signs in is " +
					"a member when the facts of its sign-in match a rule: every fact the rule selects, each with " +
					"one of the values listed. A value with `*` or `?` is a glob: `*` matches any run of characters " +
					"but `/`, `**` any run, `?` one character but `/`, and `\\` escapes them. Every rule has a " +
					"`mount` selector, the auth mounts it trusts, such as a `warden_auth_<method>`'s " +
					"`mount_path`; the facts of a mount are its built-in ones and those its `facts` map publishes. " +
					"A rule has at most 32 selectors, of 1 to 32 values each. A mount or a fact no listed mount " +
					"produces is a warning. A static group has none.",
				ElementType: groupRuleType,
				Optional:    true,
				Validators: []validator.List{
					listvalidator.SizeBetween(1, maxGroupRules),
					listvalidator.ValueMapsAre(
						mapvalidator.SizeAtMost(maxRuleSelectors),
						mapvalidator.KeysAre(tfutil.FactName()),
						mapvalidator.ValueListsAre(
							listvalidator.SizeBetween(1, maxSelectorValues),
							listvalidator.ValueStringsAre(stringvalidator.LengthBetween(1, maxSelectorValueBytes)),
						),
						trustedMounts{},
					),
				},
			},
			"members": schema.SetNestedAttribute{
				MarkdownDescription: "A static group's members: at most 1000. Removing one ends its membership. " +
					"A virtual group has none. Defaults to none.",
				Optional:   true,
				Computed:   true,
				Default:    setdefault.StaticValue(types.SetValueMust(groupMemberType, []attr.Value{})),
				Validators: []validator.Set{setvalidator.SizeAtMost(maxStaticGroupMembers)},
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"entity": schema.StringAttribute{
							MarkdownDescription: "The entity, by name: a `warden_entity`'s `name`, in the group's " +
								"namespace.",
							Required:   true,
							Validators: []validator.String{tfutil.ObjectName()},
						},
						"until": schema.StringAttribute{
							MarkdownDescription: "When the membership ends, in RFC 3339 and in UTC, such as " +
								"`2027-01-31T00:00:00Z`, as Warden writes it: a fraction of a second has no " +
								"trailing zero. Left out, it doesn't end. An ended membership grants " +
								"nothing, and Warden drops it at the group's next write: the plan warns until it " +
								"is removed from the configuration, and fails when it changes the group.",
							Optional:   true,
							Validators: []validator.String{tfutil.UTCTime()},
						},
					},
				},
			},
			"valid_until": schema.StringAttribute{
				MarkdownDescription: "When the group stops granting its roles, in RFC 3339 and in UTC, such as " +
					"`2027-06-30T23:59:59Z`, as Warden writes it: a fraction of a second has no trailing zero. " +
					"Left out, it doesn't stop.",
				Optional:   true,
				Validators: []validator.String{tfutil.UTCTime()},
			},
			"metadata": schema.MapAttribute{
				MarkdownDescription: "Free-form labels, as strings: at most 32 keys, each at most 128 bytes, and " +
					"values of at most 1024. Left out, the group has none: removing the attribute clears what is " +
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
			"id": schema.StringAttribute{
				MarkdownDescription: "The group's ID, which Warden gives it.",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"namespace_path": schema.StringAttribute{
				MarkdownDescription: "The group's namespace, named from the root: `team-a`, or `/` for the root. " +
					"It is the form `warden_entity`'s `sponsor.namespace` takes, unlike `namespace`, which is " +
					"relative to the provider's. An entity in a namespace below the group's names the group as " +
					"its sponsor with it: `sponsor = { group = warden_group.platform.name, namespace = " +
					"warden_group.platform.namespace_path }`. Known at plan when `namespace` is.",
				Computed: true,
			},
		},
	}
}

func (r *groupResource) IdentitySchema(_ context.Context, _ resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = tfutil.IdentitySchema(true, map[string]string{
		"name": "The group's name.",
	})
}

func (r *groupResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.data = providerData(req.ProviderData, &resp.Diagnostics)
}

// namespacePath is the namespace_path of a group in relative, its
// namespace: unknown until the provider is configured.
func (r *groupResource) namespacePath(relative types.String) types.String {
	if r.data == nil {
		return types.StringUnknown()
	}
	return pathFromRoot(r.data.SignIn().Namespace, relative)
}

// pathFromRoot is relative, a resource's namespace, named from the root,
// provider being the provider's namespace: "/" for the root, as
// warden_entity's sponsor.namespace takes it. Unknown while relative is.
func pathFromRoot(provider string, relative types.String) types.String {
	if relative.IsUnknown() {
		return types.StringUnknown()
	}
	return types.StringValue(fromRoot(strings.Trim(provider+"/"+relative.ValueString(), "/")))
}

// trustedMounts checks a rule's mount selector: every rule has one, and an
// exact value names an auth mount as Warden does, "auth/ci/". A glob is left
// to the server, and so is a value with an escape.
type trustedMounts struct{}

func (trustedMounts) Description(context.Context) string {
	return `has a "mount" selector, whose exact values are auth mounts such as "auth/ci/"`
}

func (v trustedMounts) MarkdownDescription(ctx context.Context) string { return v.Description(ctx) }

func (trustedMounts) ValidateMap(ctx context.Context, req validator.MapRequest, resp *validator.MapResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	mounts, ok := req.ConfigValue.Elements()[mountSelector]
	if !ok {
		resp.Diagnostics.AddAttributeError(req.Path, "Missing mount selector",
			"Every rule names the auth mounts it trusts in a mount selector, such as "+
				"mount = [warden_auth_jwt.ci.mount_path]: Warden refuses a rule without one.")
		return
	}
	list, ok := mounts.(types.List)
	if !ok || list.IsUnknown() {
		return
	}
	for i, e := range list.Elements() {
		s, ok := e.(types.String)
		if !ok || strings.ContainsAny(s.ValueString(), `*?\`) {
			continue
		}
		var sresp validator.StringResponse
		tfutil.AuthMountRef().ValidateString(ctx, validator.StringRequest{
			Path: req.Path.AtMapKey(mountSelector).AtListIndex(i), ConfigValue: s,
		}, &sresp)
		resp.Diagnostics.Append(sresp.Diagnostics...)
	}
}

// ValidateConfig ties rules and members to the type, as Warden does, and
// refuses an entity listed twice: Warden would keep one membership.
func (r *groupResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var m groupModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	switch m.Type.ValueString() {
	case groupVirtual:
		if m.Rules.IsNull() {
			resp.Diagnostics.AddAttributeError(path.Root("rules"), "Missing rules",
				"A virtual group's members are the callers its rules match: set rules, with at least one rule.")
		}
		if !m.Members.IsNull() {
			resp.Diagnostics.AddAttributeError(path.Root("members"), "Members in a virtual group",
				"A virtual group lists no members: its rules choose them. A static group lists its members.")
		}
	case groupStatic:
		if !m.Rules.IsNull() {
			resp.Diagnostics.AddAttributeError(path.Root("rules"), "Rules in a static group",
				"A static group has no rules: it lists its members. A virtual group's rules choose them.")
		}
	}
	if m.Members.IsNull() || m.Members.IsUnknown() {
		return
	}
	var members []groupMemberModel
	resp.Diagnostics.Append(m.Members.ElementsAs(ctx, &members, false)...)
	seen := map[string]bool{}
	for _, mem := range members {
		if mem.Entity.IsNull() || mem.Entity.IsUnknown() {
			continue
		}
		name := mem.Entity.ValueString()
		if seen[name] {
			resp.Diagnostics.AddAttributeError(path.Root("members"), "Entity listed twice",
				fmt.Sprintf("Entity %s is listed twice in members, and Warden keeps one membership per entity. "+
					"List it once, with the until it should have.", name))
		}
		seen[name] = true
	}
}

// endedMembers are the members whose until is before now.
func endedMembers(ctx context.Context, members types.Set, now time.Time) ([]groupMemberModel, diag.Diagnostics) {
	if members.IsNull() || members.IsUnknown() {
		return nil, nil
	}
	var all, ended []groupMemberModel
	d := members.ElementsAs(ctx, &all, false)
	for _, m := range all {
		if m.Until.IsNull() || m.Until.IsUnknown() {
			continue
		}
		if t, err := time.Parse(time.RFC3339, m.Until.ValueString()); err == nil && now.After(t) {
			ended = append(ended, m)
		}
	}
	return ended, d
}

// membershipEnded reports a member whose until is past: an error when the
// plan writes the group, since Warden drops the member at a write and the
// result would not be the plan; a warning otherwise.
func membershipEnded(out *diag.Diagnostics, o diags.Object, m groupMemberModel, writes bool) {
	entity, until := m.Entity.ValueString(), m.Until.ValueString()
	summary := fmt.Sprintf("Membership of %s ended", entity)
	if writes {
		out.AddAttributeError(path.Root("members"), summary,
			fmt.Sprintf("The membership of %s in %s ended on %s, and Warden drops it at the group's next write, "+
				"which this plan makes. Remove it from the configuration.", entity, o.Name, until))
		return
	}
	out.AddAttributeWarning(path.Root("members"), summary,
		fmt.Sprintf("The membership of %s in %s ended on %s. Remove it from the configuration.",
			entity, o.Name, until))
}

// ModifyPlan gives namespace_path, so an entity's sponsor that names it is
// known at plan. A namespace known only at apply is known when Terraform
// plans again before Create or Update, so they need not set it. ModifyPlan
// also reports the members whose membership has ended. A read keeps them,
// marked expired, so a group nobody changes has no diff; the next write
// drops them.
func (r *groupResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return // a destroy
	}
	var plan groupModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("namespace_path"), r.namespacePath(plan.Namespace))...)
	ended, d := endedMembers(ctx, plan.Members, time.Now())
	resp.Diagnostics.Append(d...)
	writes := req.State.Raw.IsNull() || !req.Plan.Raw.Equal(req.State.Raw)
	for _, m := range ended {
		membershipEnded(&resp.Diagnostics, plan.object(), m, writes)
	}
}

// input is the body of a create or an update: the type and every field, the
// empty ones included, so an update clears what the configuration leaves
// out. Warden refuses rules in a static group and members in a virtual one,
// even empty: each is sent only for its type.
func (m groupModel) input(ctx context.Context) (api.GroupInput, diag.Diagnostics) {
	var out diag.Diagnostics
	roles, metadata := []string{}, map[string]string{}
	if !m.Roles.IsNull() && !m.Roles.IsUnknown() {
		out.Append(m.Roles.ElementsAs(ctx, &roles, false)...)
	}
	if !m.Metadata.IsNull() && !m.Metadata.IsUnknown() {
		out.Append(m.Metadata.ElementsAs(ctx, &metadata, false)...)
	}
	in := api.GroupInput{
		Type:        m.Type.ValueString(),
		Description: new(m.Description.ValueString()),
		Roles:       roles,
		ValidUntil:  new(m.ValidUntil.ValueString()),
		Metadata:    metadata,
	}
	switch in.Type {
	case groupVirtual:
		in.Rules = []map[string][]string{}
		if !m.Rules.IsNull() && !m.Rules.IsUnknown() {
			out.Append(m.Rules.ElementsAs(ctx, &in.Rules, false)...)
		}
	case groupStatic:
		var members []groupMemberModel
		if !m.Members.IsNull() && !m.Members.IsUnknown() {
			out.Append(m.Members.ElementsAs(ctx, &members, false)...)
		}
		// By name: Warden resolves each to its entity.
		in.Members = make([]api.GroupMemberInput, 0, len(members))
		for _, mem := range members {
			in.Members = append(in.Members, api.GroupMemberInput{
				Name: mem.Entity.ValueString(), Until: mem.Until.ValueString(),
			})
		}
	}
	return in, out
}

// nullIfEmpty is a string Warden returned, "" for none: null, as the
// configuration leaves it out.
func nullIfEmpty(s string) types.String {
	if s == "" {
		return types.StringNull()
	}
	return types.StringValue(s)
}

// fromGroup sets m from the group Warden returned. Its times are in the form
// the configuration's must have; metadata keeps m's when they agree, an
// absent map equal to an empty one.
func (m *groupModel) fromGroup(ctx context.Context, got *api.Group) diag.Diagnostics {
	var out diag.Diagnostics
	roles := got.Roles
	if roles == nil {
		roles = []string{}
	}
	set, d := types.SetValueFrom(ctx, types.StringType, roles)
	out.Append(d...)
	rules := types.ListNull(groupRuleType)
	if len(got.Rules) > 0 {
		rules, d = types.ListValueFrom(ctx, groupRuleType, got.Rules)
		out.Append(d...)
	}
	members := make([]groupMemberModel, 0, len(got.Members))
	for _, gm := range got.Members {
		members = append(members, groupMemberModel{Entity: types.StringValue(gm.Name), Until: nullIfEmpty(gm.Until)})
	}
	memberSet, d := types.SetValueFrom(ctx, groupMemberType, members)
	out.Append(d...)
	metadata, d := tfutil.StringMap(ctx, m.Metadata, got.Metadata)
	out.Append(d...)
	m.ID = types.StringValue(got.ID)
	m.Type = types.StringValue(got.Type)
	m.Description = types.StringValue(got.Description)
	m.Roles = set
	m.Rules = rules
	m.Members = memberSet
	m.ValidUntil = nullIfEmpty(got.ValidUntil)
	m.Metadata = metadata
	return out
}

// writeMembers refuses a write that Warden would make otherwise than
// planned: a membership that ended since the plan is dropped by the write.
func writeMembers(ctx context.Context, out *diag.Diagnostics, plan groupModel) {
	ended, d := endedMembers(ctx, plan.Members, time.Now())
	out.Append(d...)
	for _, m := range ended {
		membershipEnded(out, plan.object(), m, true)
	}
}

func (r *groupResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Creating a group")
		return
	}
	var plan groupModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := plan.object()
	action := "Creating group " + o.Name
	writeMembers(ctx, &resp.Diagnostics, plan)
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
	out, err := c.Sys().CreateGroupWithContext(ctx, o.Name, &in)
	if err != nil {
		// A 409 is also a namespace being created or deleted: only a group
		// that reads back already exists.
		if diags.Conflict(err) {
			if _, rerr := c.Sys().ReadGroupWithContext(ctx, o.Name, ""); rerr == nil {
				diags.AlreadyExists(&resp.Diagnostics, o)
				return
			}
		}
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}

	// The group exists: save it before anything else can fail.
	plan.ID = types.StringValue(out.ID)
	resp.Diagnostics.Append(tfutil.SaveCreated(ctx, &resp.State, plan, resp.Identity, plan.identity())...)
	resp.Diagnostics.Append(setHash(ctx, resp.Private, out.Hash)...)
	diags.AddWarnings(&resp.Diagnostics, action, out.Warnings)
	if resp.Diagnostics.HasError() {
		return
	}
	// What Warden stored: Terraform fails the apply if it isn't the plan.
	resp.Diagnostics.Append(plan.fromGroup(ctx, out)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *groupResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Reading a group")
		return
	}
	var state groupModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := state.object()
	action := "Reading group " + o.Name
	// First: a Read that removes the resource returns the identity too.
	resp.Diagnostics.Append(resp.Identity.Set(ctx, state.identity())...)

	c, err := r.data.Client(o.Namespace)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	// By name alone: a group of the other type under the name is a diff on
	// type, which replaces it.
	got, err := c.Sys().ReadGroupWithContext(ctx, o.Name, "")
	if diags.NotFound(err) || inNamespaceBeingDeleted(ctx, r.data, &resp.Diagnostics, o, err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	resp.Diagnostics.Append(state.fromGroup(ctx, got)...)
	state.NamespacePath = r.namespacePath(state.Namespace)
	resp.Diagnostics.Append(setHash(ctx, resp.Private, got.Hash)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

func (r *groupResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Updating a group")
		return
	}
	var plan groupModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := plan.object()
	action := "Updating group " + o.Name
	hash, d := storedHash(ctx, req.Private, o)
	resp.Diagnostics.Append(d...)
	writeMembers(ctx, &resp.Diagnostics, plan)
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
	out, err := updateGroup(ctx, c.Sys(), o.Name, hash, in)
	switch {
	case errors.Is(err, errChanged):
		diags.Changed(&resp.Diagnostics, o)
		return
	case err != nil:
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	resp.Diagnostics.Append(setHash(ctx, resp.Private, out.Hash)...)
	diags.AddWarnings(&resp.Diagnostics, action, out.Warnings)
	resp.Diagnostics.Append(plan.fromGroup(ctx, out)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, plan.identity())...)
}

// updateGroup writes in over the version of the group whose hash is hash.
func updateGroup(ctx context.Context, sys *api.Sys, name, hash string, in api.GroupInput) (*api.Group, error) {
	in.ExpectedHash = hash
	return writeOver(ctx, hash,
		func(ctx context.Context) (*api.Group, error) { return sys.UpdateGroupWithContext(ctx, name, &in) },
		func(ctx context.Context) (string, error) {
			got, err := sys.ReadGroupWithContext(ctx, name, "")
			if err != nil {
				return "", err
			}
			return got.Hash, nil
		})
}

func (r *groupResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Deleting a group")
		return
	}
	var state groupModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := state.object()
	action := "Deleting group " + o.Name
	c, err := r.data.Client(o.Namespace)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	// Delete is not conditional: destroy means gone, whatever changed. A
	// group already gone is what destroy wanted. Never with force: a group
	// that sponsors entities is refused, and the entities keep their sponsor.
	warnings, err := c.Sys().DeleteGroupWithContext(ctx, o.Name, state.Type.ValueString(), "", false)
	if err != nil && !diags.NotFound(err) {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	diags.AddWarnings(&resp.Diagnostics, action, warnings)
}

// ImportState takes <namespace>//<name>, or the identity's two.
func (r *groupResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	var id groupIdentityModel
	if req.ID != "" {
		ns, name, d := groupImport.Parse(req.ID)
		resp.Diagnostics.Append(d...)
		if d.HasError() {
			return
		}
		id = groupIdentityModel{Namespace: types.StringValue(ns), Name: types.StringValue(name)}
	} else {
		resp.Diagnostics.Append(req.Identity.Get(ctx, &id)...)
		if resp.Diagnostics.HasError() {
			return
		}
	}
	if why := checkString(ctx, tfutil.ObjectName(), id.Name); why != "" {
		resp.Diagnostics.AddError("Invalid import ID",
			fmt.Sprintf("warden_group imports a group by <namespace>//<name>, such as %s. %s", groupImport.Example, why))
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("namespace"), tfutil.StateNamespace(id.Namespace))...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("name"), id.Name)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, groupIdentityModel{
		Namespace: tfutil.IdentityNamespace(id.Namespace), Name: id.Name,
	})...)
}

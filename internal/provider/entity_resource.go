package provider

import (
	"context"
	"errors"
	"fmt"
	"strings"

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
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/mapdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
	"github.com/stephnangue/warden/api"
)

var (
	_ resource.ResourceWithConfigure      = &entityResource{}
	_ resource.ResourceWithIdentity       = &entityResource{}
	_ resource.ResourceWithImportState    = &entityResource{}
	_ resource.ResourceWithValidateConfig = &entityResource{}
	_ resource.ResourceWithModifyPlan     = &entityResource{}
)

// entityImport is warden_entity's import ID.
var entityImport = tfutil.ImportFormat{Object: "name", Example: "team-a//billing-agent"}

// The kind of entity: the only one Warden supports yet.
const entityAgent = "agent"

// An entity's states. Retired is final.
const (
	entityActive    = "active"
	entitySuspended = "suspended"
	entityRetired   = "retired"
)

// A sponsor's status: the sponsor, or a handover no member has accepted yet.
const (
	sponsorAccepted = "accepted"
	sponsorPending  = "pending"
)

// The limits Warden puts on an entity (logical/entity.go). It checks an
// entity's metadata as a role's.
const (
	maxEntityDescriptionBytes = 1024
	maxEntityProfileBytes     = 256
	maxEntityAliases          = 32
)

var (
	// entityProfileType is what the agent is, as Warden's profile has it.
	entityProfileType = types.ObjectType{AttrTypes: map[string]attr.Type{
		"purpose":   types.StringType,
		"runtime":   types.StringType,
		"publisher": types.StringType,
	}}
	// entityAliasType is a native identity the entity claims.
	entityAliasType = types.ObjectType{AttrTypes: map[string]attr.Type{
		"mount": types.StringType,
		"name":  types.StringType,
	}}
	// entitySponsorType is the group accountable for the entity.
	entitySponsorType = types.ObjectType{AttrTypes: map[string]attr.Type{
		"group":     types.StringType,
		"namespace": types.StringType,
	}}
)

// NewEntityResource returns warden_entity.
func NewEntityResource() resource.Resource {
	return &entityResource{}
}

// entityResource is warden_entity: an agent of record, the group of humans
// accountable for it, and the native identities it signs in with.
type entityResource struct {
	data *wardenclient.Data
}

type entityModel struct {
	Namespace        types.String `tfsdk:"namespace"`
	Name             types.String `tfsdk:"name"`
	Kind             types.String `tfsdk:"kind"`
	Description      types.String `tfsdk:"description"`
	Profile          types.Object `tfsdk:"profile"`
	Metadata         types.Map    `tfsdk:"metadata"`
	Aliases          types.Set    `tfsdk:"aliases"`
	State            types.String `tfsdk:"state"`
	Sponsor          types.Object `tfsdk:"sponsor"`
	SponsorStatus    types.String `tfsdk:"sponsor_status"`
	GovernedBy       types.String `tfsdk:"governed_by"`
	UngovernedReason types.String `tfsdk:"ungoverned_reason"`
	ID               types.String `tfsdk:"id"`
}

type entityProfileModel struct {
	Purpose   types.String `tfsdk:"purpose"`
	Runtime   types.String `tfsdk:"runtime"`
	Publisher types.String `tfsdk:"publisher"`
}

type entityAliasModel struct {
	Mount types.String `tfsdk:"mount"`
	Name  types.String `tfsdk:"name"`
}

type entitySponsorModel struct {
	Group     types.String `tfsdk:"group"`
	Namespace types.String `tfsdk:"namespace"`
}

type entityIdentityModel struct {
	Namespace types.String `tfsdk:"namespace"`
	Name      types.String `tfsdk:"name"`
}

func (m entityModel) identity() entityIdentityModel {
	return entityIdentityModel{Namespace: tfutil.IdentityNamespace(m.Namespace), Name: m.Name}
}

func (m entityModel) object() diags.Object {
	ns, name := m.Namespace.ValueString(), m.Name.ValueString()
	return diags.Object{Type: "warden_entity", Kind: "entity", Name: name, Namespace: ns,
		ImportID: tfutil.FormatImportID(ns, name)}
}

func (r *entityResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_entity"
	// A rename in place changes the name, and with it the identity.
	resp.ResourceBehavior.MutableIdentity = true
}

func (r *entityResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "A Warden entity: an agent of record. It says what the agent does, names its " +
			"sponsor, the virtual group of humans accountable for it, and claims the native identities the agent " +
			"signs in with, such as a workload's SPIFFE ID.\n\n" +
			"Once an entity claims a native identity, virtual groups no longer grant the agent roles: it holds " +
			"those of the static groups that list the entity, and only while the entity is active and governed, " +
			"with an accepted sponsor and a description.\n\n" +
			"Terraform writes over the version of the entity it read: an apply never overwrites a change made " +
			"after its plan, and fails instead, saying so. It reads the entity by its ID, so a rename made outside " +
			"Terraform is a diff, which the apply puts back.\n\n" +
			"Changing `name` renames the entity in place. Changing `namespace` or `kind` replaces it. A retired " +
			"entity can't be changed: any change to one plans its replacement. Destroying an entity deletes it, " +
			"and releases the native identities it claims.",
		Attributes: map[string]schema.Attribute{
			"namespace": tfutil.NamespaceAttribute(),
			"name": schema.StringAttribute{
				MarkdownDescription: "The entity's name: letters, digits, `_`, `-` and `.`, starting and ending " +
					"with a letter, a digit or `_`, and not `id`. Changing it renames the entity in place: its ID, " +
					"its native identities, its sponsor and the static groups that list it stay.",
				Required:   true,
				Validators: []validator.String{tfutil.EntityName()},
			},
			"kind": schema.StringAttribute{
				MarkdownDescription: "The kind of entity: `agent`, the only one Warden supports yet. Defaults to " +
					"`agent`.",
				Optional:      true,
				Computed:      true,
				Default:       stringdefault.StaticString(entityAgent),
				Validators:    []validator.String{stringvalidator.OneOf(entityAgent)},
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"description": schema.StringAttribute{
				MarkdownDescription: "What the agent does. At most 1024 bytes. With an accepted sponsor, it makes " +
					"the entity governed. Defaults to `\"\"`.",
				Optional:   true,
				Computed:   true,
				Default:    stringdefault.StaticString(""),
				Validators: []validator.String{stringvalidator.LengthAtMost(maxEntityDescriptionBytes)},
			},
			"profile": schema.SingleNestedAttribute{
				MarkdownDescription: "What the agent is, each field at most 256 bytes. Left out, the entity has " +
					"none: removing the attribute clears what is there.",
				Optional: true,
				Attributes: map[string]schema.Attribute{
					"purpose": schema.StringAttribute{
						MarkdownDescription: "What the agent is for, such as `billing`.",
						Optional:            true,
						Validators:          []validator.String{stringvalidator.LengthBetween(1, maxEntityProfileBytes)},
					},
					"runtime": schema.StringAttribute{
						MarkdownDescription: "Where the agent runs, such as `kubernetes`.",
						Optional:            true,
						Validators:          []validator.String{stringvalidator.LengthBetween(1, maxEntityProfileBytes)},
					},
					"publisher": schema.StringAttribute{
						MarkdownDescription: "Who makes the agent.",
						Optional:            true,
						Validators:          []validator.String{stringvalidator.LengthBetween(1, maxEntityProfileBytes)},
					},
				},
			},
			"metadata": schema.MapAttribute{
				MarkdownDescription: "Free-form labels, as strings: at most 32 keys, each at most 128 bytes, and " +
					"values of at most 1024. Left out, the entity has none: removing the attribute clears what is " +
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
			"aliases": schema.SetNestedAttribute{
				MarkdownDescription: "The native identities the entity claims: at most 32. A caller that signs " +
					"in with one is this entity. Warden refuses one that another active or suspended entity " +
					"claims: remove it from that entity first. One a retired entity claims is taken from it. " +
					"Removing one releases it. Defaults to none.",
				Optional:   true,
				Computed:   true,
				Default:    setdefault.StaticValue(types.SetValueMust(entityAliasType, []attr.Value{})),
				Validators: []validator.Set{setvalidator.SizeAtMost(maxEntityAliases)},
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"mount": schema.StringAttribute{
							MarkdownDescription: "The auth mount, by path: a `warden_auth_<method>`'s " +
								"`mount_path`, such as `auth/spiffe/`. Warden refuses a mount that admits people.",
							Required:   true,
							Validators: []validator.String{tfutil.AuthMountRef()},
						},
						"name": schema.StringAttribute{
							MarkdownDescription: "The native identity, as the mount derives it from a credential: " +
								"for SPIFFE, the SVID's SPIFFE ID; for the other methods, the fact their " +
								"`alias_name_source` names. 1 to 512 bytes, with no control character.",
							Required:   true,
							Validators: []validator.String{tfutil.NativeIdentity()},
						},
					},
				},
			},
			"state": schema.StringAttribute{
				MarkdownDescription: "`active`; `suspended`, which holds no role until it is active again; or " +
					"`retired`, which is final: a retired entity holds no role and can't be changed. Defaults to " +
					"`active`.",
				Optional:   true,
				Computed:   true,
				Default:    stringdefault.StaticString(entityActive),
				Validators: []validator.String{stringvalidator.OneOf(entityActive, entitySuspended, entityRetired)},
			},
			"sponsor": schema.SingleNestedAttribute{
				MarkdownDescription: "The virtual group of humans accountable for the agent. Warden makes it the " +
					"sponsor at once only when the provider signed in as a human member of the group, with a " +
					"ticket from the group's namespace. Otherwise the apply proposes a handover, which a member " +
					"accepts, and `sponsor_status` is `pending` until then. A new sponsor cancels a handover in " +
					"progress. The sponsor's members may hand the entity over to another group themselves: once that " +
					"group accepts, the next plan shows it as a diff, unless `lifecycle { ignore_changes = [sponsor] }` " +
					"leaves the sponsor to them. Left out, the entity has none: removing the attribute removes the " +
					"sponsor and cancels a handover, and the entity is ungoverned.",
				Optional: true,
				Attributes: map[string]schema.Attribute{
					"group": schema.StringAttribute{
						MarkdownDescription: "The group's name: a virtual `warden_group`'s `name`.",
						Required:            true,
						Validators:          []validator.String{tfutil.ObjectName()},
					},
					"namespace": schema.StringAttribute{
						MarkdownDescription: "The group's namespace, named from the root, not from the " +
							"provider's: the entity's own or one above it, such as `team-a`, or `/` for the root. " +
							"A `warden_group`'s `namespace_path` gives it. Left out, the entity's own.",
						Optional:   true,
						Validators: []validator.String{tfutil.AbsoluteNamespace()},
					},
				},
			},
			"sponsor_status": schema.StringAttribute{
				MarkdownDescription: "`accepted` when `sponsor` is the entity's sponsor, `pending` while it is " +
					"a handover no member has accepted yet; null without a sponsor.",
				Computed: true,
			},
			"governed_by": schema.StringAttribute{
				MarkdownDescription: "`warden` once the entity has an accepted sponsor and a description; null " +
					"before.",
				Computed: true,
			},
			"ungoverned_reason": schema.StringAttribute{
				MarkdownDescription: "What an ungoverned entity lacks, such as `no sponsor`; null for a " +
					"governed one.",
				Computed: true,
			},
			"id": schema.StringAttribute{
				MarkdownDescription: "The entity's ID, which Warden gives it. It stays across a rename.",
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
		},
	}
}

func (r *entityResource) IdentitySchema(_ context.Context, _ resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = tfutil.IdentitySchema(true, map[string]string{
		"name": "The entity's name. It changes when the entity is renamed.",
	})
}

func (r *entityResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.data = providerData(req.ProviderData, &resp.Diagnostics)
}

// ValidateConfig refuses a profile with no field: Warden stores none, and
// the read would not be the plan.
func (r *entityResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var profile types.Object
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("profile"), &profile)...)
	if resp.Diagnostics.HasError() || profile.IsNull() || profile.IsUnknown() {
		return
	}
	for _, v := range profile.Attributes() {
		if !v.IsNull() {
			return
		}
	}
	resp.Diagnostics.AddAttributeError(path.Root("profile"), "Empty profile",
		"Warden stores a profile with no field as none. Set purpose, runtime or publisher, or leave profile out.")
}

// ModifyPlan plans the replacement of a retired entity that the plan
// changes: Warden refuses every change to one.
func (r *entityResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() || req.State.Raw.IsNull() {
		return // a destroy or a create
	}
	var plan, state entityModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() || state.State.ValueString() != entityRetired {
		return
	}
	resp.RequiresReplace = append(resp.RequiresReplace, retiredChanges(plan, state)...)
}

// retiredChanges are the attributes the plan changes: an unknown value
// counts, since it may.
func retiredChanges(plan, state entityModel) path.Paths {
	var out path.Paths
	for _, a := range []struct {
		name        string
		plan, state attr.Value
	}{
		{"name", plan.Name, state.Name},
		{"description", plan.Description, state.Description},
		{"profile", plan.Profile, state.Profile},
		{"metadata", plan.Metadata, state.Metadata},
		{"aliases", plan.Aliases, state.Aliases},
		{"state", plan.State, state.State},
		{"sponsor", plan.Sponsor, state.Sponsor},
	} {
		if !a.plan.Equal(a.state) {
			out = append(out, path.Root(a.name))
		}
	}
	return out
}

// input is the body of a create or an update: every descriptive field, the
// empty ones included, so an update clears what the configuration leaves
// out.
func (m entityModel) input(ctx context.Context) (api.EntityInput, diag.Diagnostics) {
	var out diag.Diagnostics
	metadata, profile := map[string]string{}, map[string]string{}
	if !m.Metadata.IsNull() && !m.Metadata.IsUnknown() {
		out.Append(m.Metadata.ElementsAs(ctx, &metadata, false)...)
	}
	if !m.Profile.IsNull() && !m.Profile.IsUnknown() {
		var p entityProfileModel
		out.Append(m.Profile.As(ctx, &p, basetypes.ObjectAsOptions{})...)
		for k, v := range map[string]types.String{"purpose": p.Purpose, "runtime": p.Runtime, "publisher": p.Publisher} {
			if !v.IsNull() && !v.IsUnknown() {
				profile[k] = v.ValueString()
			}
		}
	}
	return api.EntityInput{
		Description: new(m.Description.ValueString()),
		Profile:     profile,
		Metadata:    metadata,
	}, out
}

// aliases are the native identities m claims.
func (m entityModel) aliases(ctx context.Context) ([]entityAliasModel, diag.Diagnostics) {
	var out []entityAliasModel
	if m.Aliases.IsNull() || m.Aliases.IsUnknown() {
		return out, nil
	}
	d := m.Aliases.ElementsAs(ctx, &out, false)
	return out, d
}

// sponsor is the sponsor m names, with ok false for none.
func (m entityModel) sponsor(ctx context.Context) (entitySponsorModel, bool, diag.Diagnostics) {
	var s entitySponsorModel
	if m.Sponsor.IsNull() || m.Sponsor.IsUnknown() {
		return s, false, nil
	}
	d := m.Sponsor.As(ctx, &s, basetypes.ObjectAsOptions{})
	return s, !d.HasError() && !s.Group.IsUnknown() && !s.Namespace.IsUnknown(), d
}

// ref is the sponsor as a proposal names it: the namespace as written,
// "" for the entity's own.
func (s entitySponsorModel) ref() api.SponsorRef {
	return api.SponsorRef{Group: s.Group.ValueString(), Namespace: s.Namespace.ValueString()}
}

// names reports whether s names sp. entityNS is the entity's namespace from
// the root, with no slash at either end; Warden writes a sponsor's with a
// trailing one, and "/" for the root.
func (s entitySponsorModel) names(sp *api.EntitySponsor, entityNS string) bool {
	if sp == nil {
		return false
	}
	ns := entityNS
	if !s.Namespace.IsNull() {
		ns = strings.Trim(s.Namespace.ValueString(), "/")
	}
	return s.Group.ValueString() == sp.Group && ns == strings.Trim(sp.Namespace, "/")
}

// sponsorValue is sp in the configuration's form: no namespace for the
// entity's own, "/" for the root.
func sponsorValue(ctx context.Context, sp *api.EntitySponsor, entityNS string) (types.Object, diag.Diagnostics) {
	ns := types.StringValue(strings.Trim(sp.Namespace, "/"))
	switch ns.ValueString() {
	case entityNS:
		ns = types.StringNull()
	case "":
		ns = types.StringValue("/")
	}
	return types.ObjectValueFrom(ctx, entitySponsorType.AttrTypes,
		entitySponsorModel{Group: types.StringValue(sp.Group), Namespace: ns})
}

// sponsorOf is the sponsor to keep for what Warden read, and its status.
// prior, the state's or the plan's, stays when it names the sponsor or the
// pending handover, so a handover no member has accepted yet is not a diff.
// Otherwise it is the sponsor, or else the pending handover.
func sponsorOf(ctx context.Context, prior types.Object, got *api.Entity, entityNS string) (types.Object, types.String, diag.Diagnostics) {
	var m entityModel
	m.Sponsor = prior
	s, ok, d := m.sponsor(ctx)
	if d.HasError() {
		return prior, types.StringNull(), d
	}
	switch {
	case ok && s.names(got.Sponsor, entityNS):
		return prior, types.StringValue(sponsorAccepted), nil
	case ok && s.names(got.PendingSponsor, entityNS):
		return prior, types.StringValue(sponsorPending), nil
	case got.Sponsor != nil:
		v, d := sponsorValue(ctx, got.Sponsor, entityNS)
		return v, types.StringValue(sponsorAccepted), d
	case got.PendingSponsor != nil:
		v, d := sponsorValue(ctx, got.PendingSponsor, entityNS)
		return v, types.StringValue(sponsorPending), d
	}
	return types.ObjectNull(entitySponsorType.AttrTypes), types.StringNull(), nil
}

// fromEntity sets m from the entity Warden returned. entityNS is the
// entity's namespace from the root. Metadata keeps m's when they agree, an
// absent map equal to an empty one, and the sponsor keeps m's when it names
// the sponsor or the pending handover.
func (m *entityModel) fromEntity(ctx context.Context, got *api.Entity, entityNS string) diag.Diagnostics {
	var out diag.Diagnostics
	profile := types.ObjectNull(entityProfileType.AttrTypes)
	if p := got.Profile; p["purpose"] != "" || p["runtime"] != "" || p["publisher"] != "" {
		v, d := types.ObjectValueFrom(ctx, entityProfileType.AttrTypes, entityProfileModel{
			Purpose: nullIfEmpty(p["purpose"]), Runtime: nullIfEmpty(p["runtime"]), Publisher: nullIfEmpty(p["publisher"]),
		})
		out.Append(d...)
		profile = v
	}
	aliases := make([]entityAliasModel, 0, len(got.Aliases))
	for _, a := range got.Aliases {
		aliases = append(aliases, entityAliasModel{Mount: types.StringValue(a.Mount), Name: types.StringValue(a.Name)})
	}
	aliasSet, d := types.SetValueFrom(ctx, entityAliasType, aliases)
	out.Append(d...)
	metadata, d := tfutil.StringMap(ctx, m.Metadata, got.Metadata)
	out.Append(d...)
	sponsor, status, d := sponsorOf(ctx, m.Sponsor, got, entityNS)
	out.Append(d...)
	m.ID = types.StringValue(got.ID)
	m.Name = types.StringValue(got.Name)
	m.Kind = types.StringValue(got.Kind)
	m.Description = types.StringValue(got.Description)
	m.Profile = profile
	m.Metadata = metadata
	m.Aliases = aliasSet
	m.State = types.StringValue(got.State)
	m.Sponsor = sponsor
	m.SponsorStatus = status
	m.GovernedBy = nullIfEmpty(got.GovernedBy)
	m.UngovernedReason = nullIfEmpty(got.UngovernedReason)
	return out
}

// entityNamespace is the namespace of an entity in relative, the
// resource's namespace, from the root: no slash at either end, "" for the
// root.
func (r *entityResource) entityNamespace(relative string) string {
	return strings.Trim(r.data.SignIn().Namespace+"/"+relative, "/")
}

// entitySteps writes an entity in steps, each over the version the last one
// returned, and keeps the state in step with Warden after each: an error in
// a later step leaves the state with what Warden has, the new name included.
type entitySteps struct {
	sys      *api.Sys
	id       string
	entityNS string
	plan     entityModel
	resp     *resource.UpdateResponse
	cur      *api.Entity
	warnings []string
}

// write makes one step over the current version: a 404, or a 409 from an
// entity with another hash, is errChanged.
func (s *entitySteps) write(ctx context.Context, step func(ctx context.Context, hash string) (*api.Entity, error)) error {
	hash := s.cur.Hash
	out, err := writeOver(ctx, hash,
		func(ctx context.Context) (*api.Entity, error) { return step(ctx, hash) },
		func(ctx context.Context) (string, error) { return entityHash(ctx, s.sys, s.id) })
	if err != nil {
		return err
	}
	s.done(ctx, out)
	return nil
}

// done keeps out, the entity a step returned, as the state.
func (s *entitySteps) done(ctx context.Context, out *api.Entity) {
	s.cur = out
	s.warnings = append(s.warnings, out.Warnings...)
	m := s.plan
	s.resp.Diagnostics.Append(m.fromEntity(ctx, out, s.entityNS)...)
	s.resp.Diagnostics.Append(s.resp.State.Set(ctx, m)...)
	s.resp.Diagnostics.Append(s.resp.Identity.Set(ctx, m.identity())...)
	s.resp.Diagnostics.Append(setHash(ctx, s.resp.Private, out.Hash)...)
}

// reread reads the entity after the steps that return none: the claims and
// releases of native identities.
func (s *entitySteps) reread(ctx context.Context) error {
	out, err := s.sys.ReadEntityByIDWithContext(ctx, s.id)
	if err != nil {
		return err
	}
	s.done(ctx, out)
	return nil
}

// entityHash is the hash of the entity with id.
func entityHash(ctx context.Context, sys *api.Sys, id string) (string, error) {
	got, err := sys.ReadEntityByIDWithContext(ctx, id)
	if err != nil {
		return "", err
	}
	return got.Hash, nil
}

// aliasChanges are the native identities to release, those cur claims and
// want doesn't, and those to claim, those want has and cur doesn't. A
// release names its mount by accessor, which also names a mount disabled
// since.
func aliasChanges(cur []api.EntityAlias, want []entityAliasModel) (release, claim []api.AliasRef) {
	type key struct{ mount, name string }
	wanted := map[key]bool{}
	for _, a := range want {
		wanted[key{a.Mount.ValueString(), a.Name.ValueString()}] = true
	}
	have := map[key]bool{}
	for _, a := range cur {
		k := key{a.Mount, a.Name}
		have[k] = true
		if !wanted[k] {
			release = append(release, api.AliasRef{MountAccessor: a.MountAccessor, Name: a.Name})
		}
	}
	for _, a := range want {
		if k := (key{a.Mount.ValueString(), a.Name.ValueString()}); !have[k] {
			claim = append(claim, api.AliasRef{Mount: k.mount, Name: k.name})
		}
	}
	return release, claim
}

func (r *entityResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Creating an entity")
		return
	}
	var plan entityModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := plan.object()
	action := "Creating entity " + o.Name
	in, d := plan.input(ctx)
	resp.Diagnostics.Append(d...)
	aliases, d := plan.aliases(ctx)
	resp.Diagnostics.Append(d...)
	sponsor, hasSponsor, d := plan.sponsor(ctx)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	in.Kind = plan.Kind.ValueString()
	for _, a := range aliases {
		in.Aliases = append(in.Aliases, api.AliasRef{Mount: a.Mount.ValueString(), Name: a.Name.ValueString()})
	}
	c, err := r.data.Client(o.Namespace)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	sys := c.Sys()
	out, err := sys.CreateEntityWithContext(ctx, o.Name, &in)
	if err != nil {
		// A 409 is also a native identity another entity claims, or a
		// namespace being created or deleted: only an entity that reads back
		// already exists.
		if diags.Conflict(err) {
			if _, rerr := sys.ReadEntityWithContext(ctx, o.Name); rerr == nil {
				diags.AlreadyExists(&resp.Diagnostics, o)
				return
			}
		}
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}

	// The entity exists: save it, as Warden has it, before anything else can
	// fail.
	entityNS := r.entityNamespace(o.Namespace)
	saved := plan
	resp.Diagnostics.Append(saved.fromEntity(ctx, out, entityNS)...)
	resp.Diagnostics.Append(tfutil.SaveCreated(ctx, &resp.State, saved, resp.Identity, saved.identity())...)
	resp.Diagnostics.Append(setHash(ctx, resp.Private, out.Hash)...)
	diags.AddWarnings(&resp.Diagnostics, action, out.Warnings)
	if resp.Diagnostics.HasError() {
		return
	}
	// Then the sponsor and the state, each over the version the last step
	// returned.
	var warnings []string
	if hasSponsor {
		out, err = sys.ProposeSponsorWithContext(ctx, o.Name, sponsor.ref(), out.Hash)
		if err != nil {
			diags.AddError(&resp.Diagnostics, r.data, action, err)
			return
		}
		warnings = append(warnings, out.Warnings...)
	}
	if state := plan.State.ValueString(); state != out.State {
		out, err = sys.SetEntityStateWithContext(ctx, o.Name, state, out.Hash)
		if err != nil {
			diags.AddError(&resp.Diagnostics, r.data, action, err)
			return
		}
		warnings = append(warnings, out.Warnings...)
	}
	diags.AddWarnings(&resp.Diagnostics, action, warnings)
	// What Warden stored: Terraform fails the apply if it isn't the plan.
	resp.Diagnostics.Append(plan.fromEntity(ctx, out, entityNS)...)
	resp.Diagnostics.Append(setHash(ctx, resp.Private, out.Hash)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *entityResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Reading an entity")
		return
	}
	var state entityModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := state.object()
	action := "Reading entity " + o.Name
	// First: a Read that removes the resource returns the identity too.
	resp.Diagnostics.Append(resp.Identity.Set(ctx, state.identity())...)

	c, err := r.data.Client(o.Namespace)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	// By ID, which a rename keeps; by name once, after an import.
	var got *api.Entity
	if id := state.ID.ValueString(); id != "" {
		got, err = c.Sys().ReadEntityByIDWithContext(ctx, id)
	} else {
		got, err = c.Sys().ReadEntityWithContext(ctx, o.Name)
	}
	if diags.NotFound(err) || inNamespaceBeingDeleted(ctx, r.data, &resp.Diagnostics, o, err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	resp.Diagnostics.Append(state.fromEntity(ctx, got, r.entityNamespace(o.Namespace))...)
	resp.Diagnostics.Append(setHash(ctx, resp.Private, got.Hash)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, state.identity())...)
}

func (r *entityResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Updating an entity")
		return
	}
	var plan, state entityModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// The entity is named as Warden has it until the rename: the state's
	// name.
	o := state.object()
	action := "Updating entity " + o.Name
	hash, d := storedHash(ctx, req.Private, o)
	resp.Diagnostics.Append(d...)
	in, d := plan.input(ctx)
	resp.Diagnostics.Append(d...)
	aliases, d := plan.aliases(ctx)
	resp.Diagnostics.Append(d...)
	sponsor, hasSponsor, d := plan.sponsor(ctx)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	if plan.Name.ValueString() != o.Name {
		in.NewName = plan.Name.ValueString()
	}
	c, err := r.data.Client(o.Namespace)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	s := &entitySteps{sys: c.Sys(), id: state.ID.ValueString(), entityNS: r.entityNamespace(o.Namespace),
		plan: plan, resp: resp, cur: &api.Entity{Name: o.Name, Hash: hash}}
	defer func() { diags.AddWarnings(&resp.Diagnostics, action, s.warnings) }()
	fail := func(err error) {
		if errors.Is(err, errChanged) {
			diags.Changed(&resp.Diagnostics, o)
			return
		}
		diags.AddError(&resp.Diagnostics, r.data, action, err)
	}

	// 1. The fields, and the rename: every update writes over the version
	// Terraform read, even one that changes only what follows.
	if err := s.write(ctx, func(ctx context.Context, hash string) (*api.Entity, error) {
		in.ExpectedHash = hash
		return s.sys.UpdateEntityWithContext(ctx, o.Name, &in)
	}); err != nil {
		fail(err)
		return
	}
	name := s.cur.Name

	// 2. The native identities: released, then claimed, never moved from
	// another entity. Neither returns the entity: it is read again after.
	release, claim := aliasChanges(s.cur.Aliases, aliases)
	var aerr error
	for _, ref := range release {
		if aerr = s.sys.RemoveAliasWithContext(ctx, name, ref); aerr != nil {
			break
		}
	}
	for _, ref := range claim {
		if aerr != nil {
			break
		}
		var out *api.AliasClaim
		if out, aerr = s.sys.ClaimAliasWithContext(ctx, name, ref, false, false); aerr == nil {
			s.warnings = append(s.warnings, out.Warnings...)
		}
	}
	if len(release)+len(claim) > 0 {
		if err := s.reread(ctx); err != nil && aerr == nil {
			aerr = err
		}
	}
	if aerr != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, aerr)
		return
	}

	// 3. The sponsor. None removes the sponsor and cancels a handover. One
	// that is neither the sponsor nor the handover cancels the handover, which
	// its members could otherwise still accept, and is proposed. One that is
	// either is left as it is, with a handover its members started.
	cur := s.cur
	var steps []func(ctx context.Context, hash string) (*api.Entity, error)
	cancel := func(ctx context.Context, hash string) (*api.Entity, error) {
		return s.sys.RemoveSponsorWithContext(ctx, name, true, hash)
	}
	switch {
	case !hasSponsor:
		if cur.PendingSponsor != nil {
			steps = append(steps, cancel)
		}
		if cur.Sponsor != nil {
			steps = append(steps, func(ctx context.Context, hash string) (*api.Entity, error) {
				return s.sys.RemoveSponsorWithContext(ctx, name, false, hash)
			})
		}
	case !sponsor.names(cur.Sponsor, s.entityNS) && !sponsor.names(cur.PendingSponsor, s.entityNS):
		if cur.PendingSponsor != nil {
			steps = append(steps, cancel)
		}
		steps = append(steps, func(ctx context.Context, hash string) (*api.Entity, error) {
			return s.sys.ProposeSponsorWithContext(ctx, name, sponsor.ref(), hash)
		})
	}
	// 4. The state.
	if want := plan.State.ValueString(); want != cur.State {
		steps = append(steps, func(ctx context.Context, hash string) (*api.Entity, error) {
			return s.sys.SetEntityStateWithContext(ctx, name, want, hash)
		})
	}
	for _, step := range steps {
		if err := s.write(ctx, step); err != nil {
			fail(err)
			return
		}
	}
}

func (r *entityResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Deleting an entity")
		return
	}
	var state entityModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := state.object()
	action := "Deleting entity " + o.Name
	c, err := r.data.Client(o.Namespace)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	// Delete is not conditional: destroy means gone, whatever changed. An
	// entity already gone is what destroy wanted. Warden deletes a retired
	// one only with force, which the destroy of a retired entity means.
	retired := state.State.ValueString() == entityRetired
	warnings, err := c.Sys().DeleteEntityWithContext(ctx, o.Name, "", retired)
	if err != nil && !diags.NotFound(err) {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	diags.AddWarnings(&resp.Diagnostics, action, warnings)
}

// ImportState takes <namespace>//<name>, or the identity's two. Read then
// finds the entity by name, once, and keeps its ID.
func (r *entityResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	var id entityIdentityModel
	if req.ID != "" {
		ns, name, d := entityImport.Parse(req.ID)
		resp.Diagnostics.Append(d...)
		if d.HasError() {
			return
		}
		id = entityIdentityModel{Namespace: types.StringValue(ns), Name: types.StringValue(name)}
	} else {
		resp.Diagnostics.Append(req.Identity.Get(ctx, &id)...)
		if resp.Diagnostics.HasError() {
			return
		}
	}
	if why := checkString(ctx, tfutil.EntityName(), id.Name); why != "" {
		resp.Diagnostics.AddError("Invalid import ID",
			fmt.Sprintf("warden_entity imports an entity by <namespace>//<name>, such as %s. %s", entityImport.Example, why))
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("namespace"), tfutil.StateNamespace(id.Namespace))...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("name"), id.Name)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, entityIdentityModel{
		Namespace: tfutil.IdentityNamespace(id.Namespace), Name: id.Name,
	})...)
}

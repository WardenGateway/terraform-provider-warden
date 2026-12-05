package provider

import (
	"context"
	"fmt"

	"github.com/WardenGateway/terraform-provider-warden/internal/diags"
	"github.com/WardenGateway/terraform-provider-warden/internal/tfutil"
	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/stephnangue/warden/api"
)

var (
	_ resource.ResourceWithConfigure      = &skillResource{}
	_ resource.ResourceWithIdentity       = &skillResource{}
	_ resource.ResourceWithImportState    = &skillResource{}
	_ resource.ResourceWithModifyPlan     = &skillResource{}
	_ resource.ResourceWithValidateConfig = &skillResource{}
)

// skillImport is warden_skill's import ID: the name alone.
var skillImport = tfutil.GlobalImport{Object: "name", Example: "deploy-runbook"}

// skillsGlobal says why a skill is managed from the root namespace.
const skillsGlobal = "Skills are global: agents in every namespace read them, and they are written from the root."

// The categories Warden takes (core/skill_types.go).
const (
	skillAgentFlow       = "agent-flow"
	skillShared          = "shared"
	skillProviderGuide   = "provider-guide"
	skillTroubleshooting = "troubleshooting"
	skillCustom          = "custom"
)

// Warden's limits on a skill (core/skill_types.go), in bytes but for
// requires, in names.
const (
	maxSkillDescriptionBytes = 1024
	maxSkillBodyBytes        = 256 * 1024
	maxSkillRequires         = 32
	maxSkillUpstreamBytes    = 256
	maxSkillProviderBytes    = 64
)

// NewSkillResource is the warden_skill resource.
func NewSkillResource() resource.Resource {
	return &skillResource{}
}

// skillResource manages a skill of Warden's global set, from the root
// namespace.
type skillResource struct {
	data *wardenclient.Data
}

type skillModel struct {
	Name         types.String `tfsdk:"name"`
	Description  types.String `tfsdk:"description"`
	Category     types.String `tfsdk:"category"`
	Body         types.String `tfsdk:"body"`
	Requires     types.List   `tfsdk:"requires"`
	Upstream     types.String `tfsdk:"upstream"`
	ProviderType types.String `tfsdk:"provider_type"`
	Origin       types.String `tfsdk:"origin"`
}

type skillIdentityModel struct {
	Name types.String `tfsdk:"name"`
}

func (m skillModel) identity() skillIdentityModel {
	return skillIdentityModel{Name: m.Name}
}

func (m skillModel) object() diags.Object {
	name := m.Name.ValueString()
	return diags.Object{Type: "warden_skill", Kind: "skill", Name: name, ImportID: name, Global: true}
}

func (r *skillResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_skill"
}

func (r *skillResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "An agent skill: a recipe in Markdown, with a line on what it is for, that agents " +
			"read from Warden to learn how to work through it. " + skillsGlobal + " This resource needs a " +
			"provider configuration with no namespace.\n\n" +
			"Warden seeds skills of its own: `troubleshooting` when it is first set up, and with the first " +
			"mount of a provider type, that type's guide, named after it (`aws`; `mcp-aws` for `mcp_aws`). " +
			"**A seeded skill already exists, so creating one fails: import it to manage it.** Destroying one " +
			"deletes it. `troubleshooting` stays deleted, but a provider type's guide comes back with the next " +
			"mount of that type, in the same apply or later.",
		Attributes: map[string]schema.Attribute{
			"name": schema.StringAttribute{
				MarkdownDescription: "The skill's name: lower-case letters and digits, joined by single hyphens, " +
					"at most 64 characters. Changing it replaces the skill.",
				Required:      true,
				Validators:    []validator.String{tfutil.SkillName()},
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"description": schema.StringAttribute{
				MarkdownDescription: "What the skill is for, in the line an agent reads before choosing it: at " +
					"most 1024 bytes.",
				Required:   true,
				Validators: []validator.String{stringvalidator.LengthBetween(1, maxSkillDescriptionBytes)},
			},
			"category": schema.StringAttribute{
				MarkdownDescription: "`agent-flow`, `shared`, `provider-guide`, `troubleshooting` or `custom`. A " +
					"`provider-guide` needs `provider_type`.",
				Required: true,
				Validators: []validator.String{stringvalidator.OneOf(skillAgentFlow, skillShared, skillProviderGuide,
					skillTroubleshooting, skillCustom)},
			},
			"body": schema.StringAttribute{
				MarkdownDescription: "The recipe, in Markdown, often read from a file: at most 256 KiB.",
				Required:            true,
				Validators:          []validator.String{stringvalidator.LengthBetween(1, maxSkillBodyBytes)},
			},
			"requires": schema.ListAttribute{
				MarkdownDescription: "The skills an agent reads before this one, by name: at most 32. Warden " +
					"doesn't check that they exist. Defaults to none.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     listdefault.StaticValue(types.ListValueMust(types.StringType, []attr.Value{})),
				Validators: []validator.List{
					listvalidator.SizeAtMost(maxSkillRequires),
					listvalidator.ValueStringsAre(tfutil.SkillName()),
				},
			},
			"upstream": schema.StringAttribute{
				MarkdownDescription: "The outside system the skill is about, such as `AWS`: at most 256 bytes. " +
					"Defaults to `\"\"`, none.",
				Optional:   true,
				Computed:   true,
				Default:    stringdefault.StaticString(""),
				Validators: []validator.String{stringvalidator.LengthAtMost(maxSkillUpstreamBytes)},
			},
			"provider_type": schema.StringAttribute{
				MarkdownDescription: "The provider type the skill guides, such as `aws`: at most 64 bytes, and " +
					"required for a `provider-guide`. Warden calls it `provider`, which in Terraform is a " +
					"meta-argument. Defaults to `\"\"`, none.",
				Optional:   true,
				Computed:   true,
				Default:    stringdefault.StaticString(""),
				Validators: []validator.String{stringvalidator.LengthAtMost(maxSkillProviderBytes)},
			},
			"origin": schema.StringAttribute{
				MarkdownDescription: "`user` for a skill made through Warden's API, as this resource makes one; " +
					"`seed` for one Warden seeded, since imported.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
		},
	}
}

func (r *skillResource) IdentitySchema(_ context.Context, _ resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = tfutil.IdentitySchema(false, map[string]string{"name": "The skill's name."})
}

func (r *skillResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.data = providerData(req.ProviderData, &resp.Diagnostics)
}

// ValidateConfig refuses a provider guide that names no provider type, as
// Warden does.
func (r *skillResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var m skillModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if m.Category.ValueString() != skillProviderGuide || m.ProviderType.IsUnknown() || m.ProviderType.ValueString() != "" {
		return
	}
	resp.Diagnostics.AddAttributeError(path.Root("provider_type"), "Missing provider_type",
		"A provider-guide skill guides a provider type: set provider_type to it, such as \"aws\".")
}

// ModifyPlan refuses a skill from a provider whose namespace isn't the root,
// before any request: the server's own refusal reads as a missing grant.
func (r *skillResource) ModifyPlan(_ context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return // a destroy: Read and Delete check
	}
	requireRootNamespace(r.data, &resp.Diagnostics, "warden_skill", skillsGlobal)
}

// input is the body of a create or an update: every field, the empty ones
// included, since an update keeps what it leaves out.
func (m skillModel) input(ctx context.Context) (api.SkillInput, diag.Diagnostics) {
	requires := []string{}
	var d diag.Diagnostics
	if !m.Requires.IsNull() && !m.Requires.IsUnknown() {
		d = m.Requires.ElementsAs(ctx, &requires, false)
	}
	return api.SkillInput{
		Description: new(m.Description.ValueString()),
		Category:    new(m.Category.ValueString()),
		Requires:    requires,
		Upstream:    new(m.Upstream.ValueString()),
		Provider:    new(m.ProviderType.ValueString()),
		Body:        new(m.Body.ValueString()),
	}, d
}

// fromSkill sets m from what Warden returned, all but the name.
func (m *skillModel) fromSkill(ctx context.Context, got *api.Skill) diag.Diagnostics {
	requires := got.Requires
	if requires == nil {
		requires = []string{} // a read leaves out what is empty
	}
	list, d := types.ListValueFrom(ctx, types.StringType, requires)
	m.Description = types.StringValue(got.Description)
	m.Category = types.StringValue(got.Category)
	m.Body = types.StringValue(got.Body)
	m.Requires = list
	m.Upstream = types.StringValue(got.Upstream)
	m.ProviderType = types.StringValue(got.Provider)
	m.Origin = types.StringValue(got.Origin)
	return d
}

func (r *skillResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Creating a skill")
		return
	}
	var plan skillModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := plan.object()
	action := "Creating skill " + o.Name
	in, d := plan.input(ctx)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	c, err := r.data.Client("")
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	out, err := c.Sys().CreateSkillWithContext(ctx, o.Name, &in)
	if err != nil {
		if diags.Conflict(err) {
			if _, rerr := c.Sys().ReadSkillWithContext(ctx, o.Name); rerr == nil {
				diags.AlreadyExists(&resp.Diagnostics, o)
				return
			}
		}
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}

	// The skill exists: save it before anything else can fail.
	resp.Diagnostics.Append(tfutil.SaveCreated(ctx, &resp.State, plan, resp.Identity, plan.identity())...)
	diags.AddWarnings(&resp.Diagnostics, action, out.Warnings)
	if resp.Diagnostics.HasError() {
		return
	}
	// What Warden stored: Terraform fails the apply if it isn't the plan.
	resp.Diagnostics.Append(plan.fromSkill(ctx, out)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *skillResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Reading a skill")
		return
	}
	var state skillModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := state.object()
	action := "Reading skill " + o.Name
	// First: a Read that removes the resource returns the identity too.
	resp.Diagnostics.Append(resp.Identity.Set(ctx, state.identity())...)
	if !requireRootNamespace(r.data, &resp.Diagnostics, "warden_skill", skillsGlobal) {
		return
	}

	c, err := r.data.Client("")
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	got, err := c.Sys().ReadSkillWithContext(ctx, o.Name)
	if diags.NotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	logReadWarnings(ctx, action, got.Warnings)
	resp.Diagnostics.Append(state.fromSkill(ctx, got)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

func (r *skillResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Updating a skill")
		return
	}
	var plan skillModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := plan.object()
	action := "Updating skill " + o.Name
	in, d := plan.input(ctx)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	c, err := r.data.Client("")
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	out, err := c.Sys().UpdateSkillWithContext(ctx, o.Name, &in)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	diags.AddWarnings(&resp.Diagnostics, action, out.Warnings)
	resp.Diagnostics.Append(plan.fromSkill(ctx, out)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, plan.identity())...)
}

func (r *skillResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Deleting a skill")
		return
	}
	var state skillModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// A destroy with -refresh=false comes here without a Read: from a child
	// namespace, Warden's refusal would read as a missing grant.
	if !requireRootNamespace(r.data, &resp.Diagnostics, "warden_skill", skillsGlobal) {
		return
	}
	o := state.object()
	action := "Deleting skill " + o.Name
	c, err := r.data.Client("")
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	// A skill already gone is what destroy wanted.
	warnings, err := c.Sys().DeleteSkillWithContext(ctx, o.Name)
	if err != nil && !diags.NotFound(err) {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	diags.AddWarnings(&resp.Diagnostics, action, warnings)
}

func (r *skillResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if !requireRootNamespace(r.data, &resp.Diagnostics, "warden_skill", skillsGlobal) {
		return
	}
	var id skillIdentityModel
	if req.ID != "" {
		name, d := skillImport.Parse(req.ID)
		resp.Diagnostics.Append(d...)
		if d.HasError() {
			return
		}
		id = skillIdentityModel{Name: types.StringValue(name)}
	} else {
		resp.Diagnostics.Append(req.Identity.Get(ctx, &id)...)
		if resp.Diagnostics.HasError() {
			return
		}
	}
	if why := checkString(ctx, tfutil.SkillName(), id.Name); why != "" {
		resp.Diagnostics.AddError("Invalid import ID",
			fmt.Sprintf("warden_skill imports a skill by its name, such as %s. %s", skillImport.Example, why))
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("name"), id.Name)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, id)...)
}

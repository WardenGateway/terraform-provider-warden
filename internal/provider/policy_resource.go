package provider

import (
	"context"
	"errors"
	"fmt"

	"github.com/WardenGateway/terraform-provider-warden/internal/diags"
	"github.com/WardenGateway/terraform-provider-warden/internal/tfutil"
	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/stephnangue/warden/api"
)

var (
	_ resource.ResourceWithConfigure   = &policyResource{}
	_ resource.ResourceWithIdentity    = &policyResource{}
	_ resource.ResourceWithImportState = &policyResource{}
)

// policyImport is warden_policy's import ID.
var policyImport = tfutil.ImportFormat{Object: "name", Example: "team-a//github-ro"}

// NewPolicyResource returns warden_policy.
func NewPolicyResource() resource.Resource {
	return &policyResource{}
}

type policyResource struct {
	data *wardenclient.Data
}

type policyModel struct {
	Namespace   types.String `tfsdk:"namespace"`
	Name        types.String `tfsdk:"name"`
	Type        types.String `tfsdk:"type"`
	Policy      types.String `tfsdk:"policy"`
	CASRequired types.Bool   `tfsdk:"cas_required"`
}

type policyIdentityModel struct {
	Namespace types.String `tfsdk:"namespace"`
	Name      types.String `tfsdk:"name"`
}

func (m policyModel) identity() policyIdentityModel {
	return policyIdentityModel{Namespace: tfutil.IdentityNamespace(m.Namespace), Name: m.Name}
}

func (m policyModel) object() diags.Object {
	ns, name := m.Namespace.ValueString(), m.Name.ValueString()
	return diags.Object{Type: "warden_policy", Kind: policyKind(m.Type.ValueString()), Name: name, Namespace: ns,
		ImportID: tfutil.FormatImportID(ns, name)}
}

func (r *policyResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_policy"
}

func (r *policyResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "A Warden policy: a capability-based policy (`cbp`), which grants capabilities on " +
			"paths, or an MCP policy (`mcp`), which narrows the methods, tools, resources and prompts a " +
			"capability-based grant reaches on an MCP path.\n\n" +
			"Terraform writes over the version of the policy it read, with Warden's check-and-set: an apply " +
			"never overwrites a change made after its plan, and fails instead, saying so.\n\n" +
			"Changing `namespace`, `name` or `type` replaces the policy. Destroying it deletes it: roles and " +
			"groups that name it keep the name, and get nothing from it. The built-in policies, `default-cbp`, " +
			"`default-mcp` and `default-sponsor`, are managed with `warden_builtin_policy`.",
		Attributes: map[string]schema.Attribute{
			"namespace": tfutil.NamespaceAttribute(),
			"name": schema.StringAttribute{
				MarkdownDescription: "The policy's name: lower-case letters, digits, `_`, `-` and `.`. Names are " +
					"unique across both types. `root`, `default` and names starting with `default-` are taken. " +
					"Changing it replaces the policy.",
				Required:      true,
				Validators:    []validator.String{tfutil.CustomPolicyName()},
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"type": schema.StringAttribute{
				MarkdownDescription: "`cbp`, a capability-based policy, or `mcp`, an MCP policy. Defaults to " +
					"`cbp`. Changing it replaces the policy.",
				Optional:      true,
				Computed:      true,
				Default:       stringdefault.StaticString(api.PolicyTypeCBP),
				Validators:    []validator.String{stringvalidator.OneOf(api.PolicyTypeCBP, api.PolicyTypeMCP)},
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"policy": schema.StringAttribute{
				MarkdownDescription: "The policy document, in HCL or JSON. Warden stores it as written and " +
					"returns it so, so it is compared as text: a change in spacing is a change.",
				Required: true,
			},
			"cas_required": schema.BoolAttribute{
				MarkdownDescription: "Whether Warden refuses every write to the policy that doesn't name the " +
					"version it writes over. Terraform always names it. Defaults to `false`.",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
		},
	}
}

func (r *policyResource) IdentitySchema(_ context.Context, _ resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = tfutil.IdentitySchema(true, map[string]string{
		"name": "The policy's name.",
	})
}

func (r *policyResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.data = providerData(req.ProviderData, &resp.Diagnostics)
}

func (r *policyResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Creating a policy")
		return
	}
	var plan policyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := plan.object()
	action := "Creating " + o.Kind + " " + o.Name
	c, err := r.data.Client(o.Namespace)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	out, err := createPolicy(ctx, sysPolicies{c.Sys()}, plan.Type.ValueString(), o.Name, api.PolicyInput{
		Policy:      plan.Policy.ValueString(),
		CASRequired: plan.CASRequired.ValueBool(),
	})
	var exists *policyExistsError
	switch {
	case errors.As(err, &exists):
		o.Kind = policyKind(exists.Type)
		diags.AlreadyExists(&resp.Diagnostics, o)
		return
	case err != nil:
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}

	resp.Diagnostics.Append(tfutil.SaveCreated(ctx, &resp.State, plan, resp.Identity, plan.identity())...)
	resp.Diagnostics.Append(setDataVersion(ctx, resp.Private, writtenVersion(-1))...)
	diags.AddWarnings(&resp.Diagnostics, action, out.Warnings)
}

func (r *policyResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Reading a policy")
		return
	}
	var state policyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := state.object()
	action := "Reading " + o.Kind + " " + o.Name
	// First: a Read that removes the resource returns the identity too.
	resp.Diagnostics.Append(resp.Identity.Set(ctx, state.identity())...)
	c, err := r.data.Client(o.Namespace)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}

	// An import knows the name, not the type: it looks for both.
	look := []string{state.Type.ValueString()}
	if state.Type.IsNull() {
		look = policyTypes
	}
	var got *api.PolicyOutput
	for _, t := range look {
		got, err = c.Sys().GetPolicyOfTypeWithContext(ctx, t, o.Name)
		if err == nil {
			state.Type = types.StringValue(t)
			break
		}
		if inNamespaceBeingDeleted(ctx, r.data, &resp.Diagnostics, o, err) {
			resp.State.RemoveResource(ctx)
			return
		}
		if !diags.NotFound(err) {
			diags.AddError(&resp.Diagnostics, r.data, action, err)
			return
		}
	}
	if got == nil {
		resp.State.RemoveResource(ctx)
		return
	}

	state.Policy = types.StringValue(got.Policy)
	state.CASRequired = types.BoolValue(got.CASRequired)
	resp.Diagnostics.Append(setDataVersion(ctx, resp.Private, got.DataVersion)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

func (r *policyResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Updating a policy")
		return
	}
	var plan policyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := plan.object()
	version, d := dataVersion(ctx, req.Private, o)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	action := "Updating " + o.Kind + " " + o.Name
	out, ok := writePolicyAt(ctx, r.data, &resp.Diagnostics, action, o, plan.Type.ValueString(), version, api.PolicyInput{
		Policy:      plan.Policy.ValueString(),
		CASRequired: plan.CASRequired.ValueBool(),
	})
	if !ok {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, plan.identity())...)
	resp.Diagnostics.Append(setDataVersion(ctx, resp.Private, writtenVersion(version))...)
	diags.AddWarnings(&resp.Diagnostics, action, out.Warnings)
}

func (r *policyResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Deleting a policy")
		return
	}
	var state policyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := state.object()
	action := "Deleting " + o.Kind + " " + o.Name
	c, err := r.data.Client(o.Namespace)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	// Delete is not conditional: destroy means gone, whatever changed. A
	// policy already gone is what destroy wanted.
	err = c.Sys().DeletePolicyOfTypeWithContext(ctx, state.Type.ValueString(), o.Name)
	if err != nil && !diags.NotFound(err) {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
	}
}

// ImportState takes <namespace>//<name>, or the identity's two. The type is
// left for Read to find.
func (r *policyResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	var id policyIdentityModel
	if req.ID != "" {
		ns, name, d := policyImport.Parse(req.ID)
		resp.Diagnostics.Append(d...)
		if d.HasError() {
			return
		}
		id = policyIdentityModel{Namespace: types.StringValue(ns), Name: types.StringValue(name)}
	} else {
		resp.Diagnostics.Append(req.Identity.Get(ctx, &id)...)
		if resp.Diagnostics.HasError() {
			return
		}
	}
	if why := checkString(ctx, tfutil.CustomPolicyName(), id.Name); why != "" {
		resp.Diagnostics.AddError("Invalid import ID",
			fmt.Sprintf("warden_policy imports a policy by <namespace>//<name>, such as %s. %s",
				policyImport.Example, why))
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("namespace"), tfutil.StateNamespace(id.Namespace))...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("name"), id.Name)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("type"), types.StringNull())...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, policyIdentityModel{
		Namespace: tfutil.IdentityNamespace(id.Namespace), Name: id.Name,
	})...)
}

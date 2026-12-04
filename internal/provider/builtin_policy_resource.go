package provider

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/WardenGateway/terraform-provider-warden/internal/diags"
	"github.com/WardenGateway/terraform-provider-warden/internal/tfutil"
	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/stephnangue/warden/api"
)

var (
	_ resource.ResourceWithConfigure   = &builtinPolicyResource{}
	_ resource.ResourceWithIdentity    = &builtinPolicyResource{}
	_ resource.ResourceWithImportState = &builtinPolicyResource{}
)

// builtinPolicies are the built-in policies every namespace holds, by name,
// with their type (core/policy_builtin.go).
var builtinPolicies = map[string]string{
	"default-cbp":     api.PolicyTypeCBP,
	"default-mcp":     api.PolicyTypeMCP,
	"default-sponsor": api.PolicyTypeCBP,
}

// builtinPolicyNames are their names, sorted, for the schema and the
// messages.
var builtinPolicyNames = slices.Sorted(maps.Keys(builtinPolicies))

// builtinPolicyImport is warden_builtin_policy's import ID.
var builtinPolicyImport = tfutil.ImportFormat{Object: "name", Example: "team-a//default-cbp"}

// NewBuiltinPolicyResource returns warden_builtin_policy.
func NewBuiltinPolicyResource() resource.Resource {
	return &builtinPolicyResource{}
}

type builtinPolicyResource struct {
	data *wardenclient.Data
}

type builtinPolicyModel struct {
	Namespace   types.String `tfsdk:"namespace"`
	Name        types.String `tfsdk:"name"`
	Policy      types.String `tfsdk:"policy"`
	CASRequired types.Bool   `tfsdk:"cas_required"`
}

func (m builtinPolicyModel) identity() policyIdentityModel {
	return policyIdentityModel{Namespace: tfutil.IdentityNamespace(m.Namespace), Name: m.Name}
}

func (m builtinPolicyModel) object() diags.Object {
	ns, name := m.Namespace.ValueString(), m.Name.ValueString()
	return diags.Object{Type: "warden_builtin_policy", Kind: "built-in policy", Name: name, Namespace: ns,
		ImportID: tfutil.FormatImportID(ns, name)}
}

func (m builtinPolicyModel) input() api.PolicyInput {
	return api.PolicyInput{Policy: m.Policy.ValueString(), CASRequired: m.CASRequired.ValueBool()}
}

func (r *builtinPolicyResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_builtin_policy"
}

func (r *builtinPolicyResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "One of the built-in policies every Warden namespace holds: `default-cbp`, which " +
			"grants the discovery endpoints; `default-mcp`, the contract of Warden's own MCP server; and " +
			"`default-sponsor`, which lets sponsors reach their endpoints. Warden attaches all three to every " +
			"request in the namespace, beside the caller's own policies, so a grant written here reaches every " +
			"caller there; emptying one turns off what it grants.\n\n" +
			"**Creating it takes over the built-in** and writes over what is there: Warden seeds the three in " +
			"every namespace, and never deletes one. **Destroying it leaves the policy as last applied**, and " +
			"Terraform stops managing it.\n\n" +
			"The provider reads `sys/introspect/self`, which `default-cbp` grants, when it starts. Without it " +
			"the provider reads `sys/introspect/roles`, which `default-cbp` grants too, and without either it " +
			"can only warn.\n\n" +
			"Terraform writes over the version of the policy it read, with Warden's check-and-set: an apply " +
			"never overwrites a change made after its plan, and fails instead, saying so. Changing `namespace` " +
			"or `name` replaces it.",
		Attributes: map[string]schema.Attribute{
			"namespace": tfutil.NamespaceAttribute(),
			"name": schema.StringAttribute{
				MarkdownDescription: "Which built-in: `default-cbp`, `default-mcp` or `default-sponsor`. Its type " +
					"follows: `default-mcp` is an MCP policy, the two others capability-based. Changing it " +
					"replaces the resource.",
				Required:      true,
				Validators:    []validator.String{stringvalidator.OneOf(builtinPolicyNames...)},
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"policy": schema.StringAttribute{
				MarkdownDescription: "The policy document, in HCL or JSON; empty or only comments to grant " +
					"nothing. Warden stores it as written and returns it so, so it is compared as text.",
				Required: true,
			},
			"cas_required": schema.BoolAttribute{
				MarkdownDescription: "Whether Warden refuses every write to the policy that doesn't name the " +
					"version it writes over. Terraform always names it. Defaults to `false`: Warden takes it " +
					"from each write, so creating the resource sets it.",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
		},
	}
}

func (r *builtinPolicyResource) IdentitySchema(_ context.Context, _ resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = tfutil.IdentitySchema(true, map[string]string{
		"name": "The built-in's name: `default-cbp`, `default-mcp` or `default-sponsor`.",
	})
}

func (r *builtinPolicyResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.data = providerData(req.ProviderData, &resp.Diagnostics)
}

// Create takes over the built-in: it reads its version and writes over it.
func (r *builtinPolicyResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Writing a built-in policy")
		return
	}
	var plan builtinPolicyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := plan.object()
	action := "Writing built-in policy " + o.Name
	policyType := builtinPolicies[o.Name]
	c, err := r.data.Client(o.Namespace)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	// A built-in Warden couldn't seed reads as none: version 0 writes it.
	version := 0
	got, err := c.Sys().GetPolicyOfTypeWithContext(ctx, policyType, o.Name)
	switch {
	case err == nil:
		version = got.DataVersion
	case !diags.NotFound(err):
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	out, ok := writePolicyAt(ctx, r.data, &resp.Diagnostics, action, o, policyType, version, plan.input())
	if !ok {
		return
	}
	resp.Diagnostics.Append(tfutil.SaveCreated(ctx, &resp.State, plan, resp.Identity, plan.identity())...)
	resp.Diagnostics.Append(setDataVersion(ctx, resp.Private, writtenVersion(version))...)
	diags.AddWarnings(&resp.Diagnostics, action, out.Warnings)
}

func (r *builtinPolicyResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Reading a built-in policy")
		return
	}
	var state builtinPolicyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := state.object()
	action := "Reading built-in policy " + o.Name
	// First: a Read that removes the resource returns the identity too.
	resp.Diagnostics.Append(resp.Identity.Set(ctx, state.identity())...)
	c, err := r.data.Client(o.Namespace)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	got, err := c.Sys().GetPolicyOfTypeWithContext(ctx, builtinPolicies[o.Name], o.Name)
	if diags.NotFound(err) || inNamespaceBeingDeleted(ctx, r.data, &resp.Diagnostics, o, err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	state.Policy = types.StringValue(got.Policy)
	state.CASRequired = types.BoolValue(got.CASRequired)
	resp.Diagnostics.Append(setDataVersion(ctx, resp.Private, got.DataVersion)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

func (r *builtinPolicyResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Updating a built-in policy")
		return
	}
	var plan builtinPolicyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := plan.object()
	action := "Updating built-in policy " + o.Name
	version, d := dataVersion(ctx, req.Private, o)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	out, ok := writePolicyAt(ctx, r.data, &resp.Diagnostics, action, o, builtinPolicies[o.Name], version, plan.input())
	if !ok {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, plan.identity())...)
	resp.Diagnostics.Append(setDataVersion(ctx, resp.Private, writtenVersion(version))...)
	diags.AddWarnings(&resp.Diagnostics, action, out.Warnings)
}

// Delete sends nothing: Warden refuses to delete a built-in. The policy
// keeps what was last applied.
func (r *builtinPolicyResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state builtinPolicyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := state.object()
	where := "the provider's namespace"
	if o.Namespace != "" {
		where = "namespace " + o.Namespace
	}
	resp.Diagnostics.AddWarning("Built-in policy "+o.Name+" is left as last applied",
		fmt.Sprintf("Warden never deletes a built-in policy: %s keeps, in %s, the content Terraform last wrote, "+
			"and Terraform no longer manages it. To grant nothing through it, apply it empty before removing "+
			"it from the configuration.", o.Name, where))
}

// ImportState takes <namespace>//<name>, or the identity's two.
func (r *builtinPolicyResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	var id policyIdentityModel
	if req.ID != "" {
		ns, name, d := builtinPolicyImport.Parse(req.ID)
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
	if !slices.Contains(builtinPolicyNames, id.Name.ValueString()) {
		resp.Diagnostics.AddError("Invalid import ID",
			fmt.Sprintf("%q is not a built-in policy: they are %s. warden_builtin_policy imports one by "+
				"<namespace>//<name>, such as %s; any other policy is a warden_policy.",
				id.Name.ValueString(), strings.Join(builtinPolicyNames, ", "), builtinPolicyImport.Example))
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("namespace"), tfutil.StateNamespace(id.Namespace))...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("name"), id.Name)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, policyIdentityModel{
		Namespace: tfutil.IdentityNamespace(id.Namespace), Name: id.Name,
	})...)
}

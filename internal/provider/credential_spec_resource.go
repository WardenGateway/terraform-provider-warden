package provider

import (
	"context"
	"fmt"
	"time"

	"github.com/WardenGateway/terraform-provider-warden/internal/diags"
	"github.com/WardenGateway/terraform-provider-warden/internal/tfutil"
	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/mapvalidator"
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
	"github.com/hashicorp/terraform-plugin-log/tflog"
	"github.com/stephnangue/warden/api"
)

var (
	_ resource.ResourceWithConfigure      = &credentialSpecResource{}
	_ resource.ResourceWithIdentity       = &credentialSpecResource{}
	_ resource.ResourceWithImportState    = &credentialSpecResource{}
	_ resource.ResourceWithModifyPlan     = &credentialSpecResource{}
	_ resource.ResourceWithValidateConfig = &credentialSpecResource{}
)

// credentialSpecImport is a credential spec's import ID.
var credentialSpecImport = tfutil.ImportFormat{Object: "name", Example: "team-a//partner-api"}

// NewCredentialSpecResource returns warden_credential_spec.
func NewCredentialSpecResource() resource.Resource {
	return &credentialSpecResource{}
}

// credentialSpecResource is warden_credential_spec: what credential Warden
// issues from a source, its config passed through, its secrets write-only.
type credentialSpecResource struct {
	data *wardenclient.Data
}

type credentialSpecModel struct {
	Namespace       types.String    `tfsdk:"namespace"`
	Name            types.String    `tfsdk:"name"`
	Source          types.String    `tfsdk:"source"`
	Type            types.String    `tfsdk:"type"`
	Config          types.Map       `tfsdk:"config"`
	ConfigWO        types.Map       `tfsdk:"config_wo"`
	ConfigWOVersion types.Int64     `tfsdk:"config_wo_version"`
	MinTTL          tfutil.Duration `tfsdk:"min_ttl"`
	MaxTTL          tfutil.Duration `tfsdk:"max_ttl"`
	RotationPeriod  tfutil.Duration `tfsdk:"rotation_period"`
	Connected       types.Bool      `tfsdk:"connected"`
	StoredSecrets   types.Set       `tfsdk:"stored_secrets"`
	RotationManaged types.Set       `tfsdk:"rotation_managed"`
}

type credentialSpecIdentityModel struct {
	Namespace types.String `tfsdk:"namespace"`
	Name      types.String `tfsdk:"name"`
}

func (m credentialSpecModel) identity() credentialSpecIdentityModel {
	return credentialSpecIdentityModel{Namespace: tfutil.IdentityNamespace(m.Namespace), Name: m.Name}
}

func (m credentialSpecModel) object() diags.Object {
	ns, name := m.Namespace.ValueString(), m.Name.ValueString()
	return diags.Object{Type: "warden_credential_spec", Kind: "credential spec", Name: name, Namespace: ns,
		ImportID: tfutil.FormatImportID(ns, name)}
}

func (r *credentialSpecResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_credential_spec"
}

// durationAttribute is a spec's duration: whole seconds, "0s" by default.
func durationAttribute(description string) schema.StringAttribute {
	return schema.StringAttribute{
		MarkdownDescription: description,
		CustomType:          tfutil.DurationType{},
		Optional:            true,
		Computed:            true,
		Default:             stringdefault.StaticString("0s"),
		Validators:          []validator.String{tfutil.WholeSeconds()},
	}
}

func (r *credentialSpecResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "A credential spec: what credential Warden issues from a source, such as AWS keys " +
			"for an IAM role, a Vault token or a partner's API key. A role names it, and Warden issues the " +
			"credential to the role's agents, who never hold the source's own secrets.\n\n" +
			"`source` is a `warden_credential_source`'s name, or `local`, the built-in source every namespace " +
			"has, for a spec that holds its credential itself. `type` is the credential type: left out, Warden " +
			"infers it from the source and `config`, which the `local` source can't do.\n\n" +
			"**`config` is passed through:** its keys are the credential type's, as its documentation lists them, " +
			"each a string. Warden stores a key the type doesn't have without a word, and nothing reads it: check " +
			"each key's spelling against the type's documentation. An `api_key` spec is the exception: it takes a " +
			"key it doesn't declare for part of the credential, and masks it.\n\n" +
			"**Secrets go in `config_wo`,** which is never in the plan or the state, and may hold ephemeral values. " +
			"It is sent on create, and again when `config_wo_version` changes. A read shows a secret masked, so " +
			"Terraform could not compare one in `config`: the plan fails on a key of `config` the type masks. When " +
			"`type` is left out, the plan can't ask it, and the apply fails after the write instead. To clear a key " +
			"of `config_wo`, set it to `\"\"` and change the version: Terraform can't tell which keys a write-only " +
			"map held, so taking both arguments away sends nothing.\n\n" +
			"**Only the keys you declare in `config` are managed.** Terraform compares each with Warden's value. " +
			"A key you don't declare keeps the value Warden has, and is not in the state. A key removed from " +
			"`config` is cleared. The keys in `rotation_managed` are not compared: from the first rotation, their " +
			"values are the rotation's. Neither are the tokens Warden writes to an OAuth2 spec when it is " +
			"connected with `warden cred spec connect`: Terraform never sends them, so an apply doesn't " +
			"disconnect it.\n\n" +
			"**Warden checks most specs when they are written,** on create and on each update, by issuing a " +
			"credential from them: a spec whose source can't issue one fails the apply. A spec on the `local` " +
			"source holds its own secret, and is not checked. Nor is a spec that can only be issued for a " +
			"request: one with `subject_token_source` (a token exchange), one with `delegated_user_auth_mount` " +
			"(it acts for a user), one with `secret_spec` (it reads its secret through another spec), and an " +
			"OAuth2 spec not yet connected. Warden still refuses one whose source type can't issue it that way; " +
			"any other error shows on its first request. A connected OAuth2 spec is not checked on an update, " +
			"so its token isn't spent.\n\n" +
			"Changing `name`, `source`, `type` or `namespace` replaces the spec.",
		Attributes: map[string]schema.Attribute{
			"namespace": tfutil.NamespaceAttribute(),
			"name": schema.StringAttribute{
				MarkdownDescription: "The spec's name, which a role names: `partner-api`. Changing it replaces the " +
					"spec.",
				Required:      true,
				Validators:    []validator.String{tfutil.ObjectName()},
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"source": schema.StringAttribute{
				MarkdownDescription: "The source Warden issues the credential from: a `warden_credential_source`'s " +
					"`name`, or `local`, the built-in source. Refer to the source's `name` rather than typing it, " +
					"so the source is created first and destroyed last. Changing it replaces the spec.",
				Required:      true,
				Validators:    []validator.String{tfutil.ObjectName()},
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"type": schema.StringAttribute{
				MarkdownDescription: "The credential type: `api_key`, `aws_access_keys`, `vault_token`, " +
					"`oauth_bearer_token`, or another the server has. Left out, Warden infers it from the source " +
					"and `config`; a `local` spec must set it. Changing it replaces the spec.",
				Optional: true,
				Computed: true,
				Validators: []validator.String{stringvalidator.RegexMatches(providerTypeRegex,
					"a credential type, in lower case, such as api_key or aws_access_keys")},
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
					stringplanmodifier.RequiresReplace(),
				},
			},
			"config": schema.MapAttribute{
				MarkdownDescription: "The keys of the spec's config this configuration manages, other than " +
					"secrets, each a string: `{ mint_method = \"sts_assume_role\" }`. No value is `\"\"`: remove a " +
					"key to clear it. Left out, Terraform manages no key.",
				ElementType: types.StringType,
				Optional:    true,
				Validators:  []validator.Map{mapvalidator.ValueStringsAre(tfutil.NotEmptySetting())},
			},
			"config_wo": schema.MapAttribute{
				MarkdownDescription: "The spec's secrets, each a string: `{ api_key = var.partner_api_key }`. " +
					"Write-only: never in the plan or the state, and may hold ephemeral values. Sent on create, " +
					"and again when `config_wo_version` changes. A key set to `\"\"` is cleared.",
				ElementType: types.StringType,
				Optional:    true,
				WriteOnly:   true,
			},
			"config_wo_version": schema.Int64Attribute{
				MarkdownDescription: "A number to change to send `config_wo` again: Terraform can't see a " +
					"write-only value change. Without it, `config_wo` is sent once, on create, and not after an " +
					"import.",
				Optional: true,
				Validators: []validator.Int64{
					int64validator.AlsoRequires(path.MatchRoot("config_wo")),
				},
			},
			"min_ttl": durationAttribute("The shortest lifetime a request may ask of the credential, in whole " +
				"seconds, such as `15m`. Defaults to `0s`, no minimum."),
			"max_ttl": durationAttribute("How long Warden serves a credential before it issues or reads it " +
				"again, in whole seconds, such as `1h`: a longer lease is cut to it. Defaults to `0s`, no limit."),
			"rotation_period": durationAttribute("How often Warden rotates a secret the spec holds itself, in " +
				"whole seconds, such as `720h`. Defaults to `0s`, no rotation."),
			"connected": schema.BoolAttribute{
				MarkdownDescription: "Whether an OAuth2 spec that needs a person's consent was connected with " +
					"`warden cred spec connect`.",
				Computed: true,
			},
			"stored_secrets": schema.SetAttribute{
				MarkdownDescription: "The keys of the config Warden holds as secrets: names, never values.",
				ElementType:         types.StringType,
				Computed:            true,
			},
			"rotation_managed": schema.SetAttribute{
				MarkdownDescription: "The keys of the config rotation rewrites. Terraform doesn't compare them in " +
					"`config`: from the first rotation, their values are the rotation's.",
				ElementType: types.StringType,
				Computed:    true,
			},
		},
	}
}

func (r *credentialSpecResource) IdentitySchema(_ context.Context, _ resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = tfutil.IdentitySchema(true, map[string]string{
		"name": "The spec's name: `partner-api`.",
	})
}

func (r *credentialSpecResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.data = providerData(req.ProviderData, &resp.Diagnostics)
}

// ValidateConfig refuses what Warden would: a spec on the local source
// without a type, which it can't infer, and a min_ttl longer than max_ttl,
// unless max_ttl is 0s, no limit. And a key in config and config_wo.
func (r *credentialSpecResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var m credentialSpecModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(keysInBoth(m.Config, m.ConfigWO)...)
	if m.Source.ValueString() == "local" && m.Type.IsNull() {
		resp.Diagnostics.AddAttributeError(path.Root("type"), "Missing type",
			"Warden can't infer the type of a spec on the local source, which issues several: set type, such "+
				"as \"api_key\".")
	}
	if m.MinTTL.IsNull() || m.MinTTL.IsUnknown() || m.MaxTTL.IsNull() || m.MaxTTL.IsUnknown() {
		return
	}
	lo, err1 := tfutil.ParseDuration(m.MinTTL.ValueString())
	hi, err2 := tfutil.ParseDuration(m.MaxTTL.ValueString())
	if err1 == nil && err2 == nil && hi != 0 && lo > hi {
		resp.Diagnostics.AddAttributeError(path.Root("min_ttl"), "min_ttl longer than max_ttl",
			fmt.Sprintf("min_ttl, %s, is longer than max_ttl, %s: Warden refuses it. Shorten min_ttl, or set "+
				"max_ttl to 0s for no limit.", m.MinTTL.ValueString(), m.MaxTTL.ValueString()))
	}
}

// ModifyPlan fails the plan on a key of config the credential type masks, as
// the source's does. It needs the type: left out, Warden infers it on
// create, and only the read after the write can tell.
func (r *credentialSpecResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() || r.data == nil {
		return
	}
	var plan credentialSpecModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() || plan.Namespace.IsUnknown() || plan.Type.IsUnknown() || plan.Type.IsNull() ||
		plan.Config.IsUnknown() || len(plan.Config.Elements()) == 0 {
		return
	}
	if !req.State.Raw.IsNull() {
		var state credentialSpecModel
		resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
		if resp.Diagnostics.HasError() || (plan.Type.Equal(state.Type) && plan.Config.Equal(state.Config)) {
			return
		}
	}
	o := plan.object()
	c, err := r.data.Client(o.Namespace)
	if err != nil {
		return // the apply reports it
	}
	info, err := c.Sys().GetCredentialSpecTypeWithContext(ctx, plan.Type.ValueString())
	if err != nil {
		tflog.Debug(ctx, "The credential type's sensitive fields could not be read", map[string]any{
			"type": plan.Type.ValueString(), "error": err.Error(),
		})
		return
	}
	planSecrets(&resp.Diagnostics, o, plan.Type.ValueString(), info, plan.Config)
}

// durations parses m's min_ttl, max_ttl and rotation_period.
func (m credentialSpecModel) durations(out *diag.Diagnostics) (minTTL, maxTTL, period time.Duration) {
	return parseDuration(out, "min_ttl", m.MinTTL), parseDuration(out, "max_ttl", m.MaxTTL),
		parseDuration(out, "rotation_period", m.RotationPeriod)
}

func (r *credentialSpecResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Creating a credential spec")
		return
	}
	var plan, config credentialSpecModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := plan.object()
	action := "Creating credential spec " + o.Name
	declared, d := tfutil.Settings(ctx, plan.Config)
	resp.Diagnostics.Append(d...)
	wo, d := tfutil.Settings(ctx, config.ConfigWO)
	resp.Diagnostics.Append(d...)
	minTTL, maxTTL, period := plan.durations(&resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	c, err := r.data.Client(o.Namespace)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	out, err := c.Sys().CreateCredentialSpecWithContext(ctx, o.Name, &api.CreateCredentialSpecInput{
		Type:           plan.Type.ValueString(), // "" when unknown: Warden infers it
		Source:         plan.Source.ValueString(),
		Config:         credentialCreate(declared, wo),
		MinTTL:         minTTL,
		MaxTTL:         maxTTL,
		RotationPeriod: period,
	})
	if err != nil {
		// A 409 is also a namespace being created or deleted: only a spec that
		// reads back already exists.
		if diags.Conflict(err) {
			if _, rerr := c.Sys().GetCredentialSpecWithContext(ctx, o.Name); rerr == nil {
				diags.AlreadyExists(&resp.Diagnostics, o)
				return
			}
		}
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}

	// The spec exists: save it before anything else can fail.
	plan.Type = types.StringValue(out.Type)
	resp.Diagnostics.Append(tfutil.SaveCreated(ctx, &resp.State, plan, resp.Identity, plan.identity())...)
	diags.AddWarnings(&resp.Diagnostics, action, out.Warnings)
	if resp.Diagnostics.HasError() {
		return
	}
	// As saved, until the read-back says.
	plan.Connected = types.BoolNull()
	plan.StoredSecrets, plan.RotationManaged = types.SetNull(types.StringType), types.SetNull(types.StringType)
	r.readBack(ctx, c, &resp.Diagnostics, action, &plan, declared)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

// readBack reads the spec m names after a write, for what only Warden knows,
// and fails on a declared key Warden masks: the plan could not check it, and
// its value is in the state.
func (r *credentialSpecResource) readBack(ctx context.Context, c *api.Client, out *diag.Diagnostics, action string, m *credentialSpecModel, declared map[string]string) {
	info, err := c.Sys().GetCredentialSpecWithContext(ctx, m.Name.ValueString())
	if err != nil {
		diags.AddError(out, r.data, action, err)
		return
	}
	r.setComputed(ctx, out, m, info)
	if masked := maskedKeys(declared, info.Config); len(masked) > 0 {
		diags.SecretInConfig(out, m.object(), masked, true)
	}
}

// setComputed sets m's attributes that only Warden knows.
func (r *credentialSpecResource) setComputed(ctx context.Context, out *diag.Diagnostics, m *credentialSpecModel, info *api.CredentialSpecInfo) {
	var d diag.Diagnostics
	m.Connected = types.BoolValue(info.Connected)
	m.StoredSecrets, d = stringSet(ctx, info.StoredSecrets)
	out.Append(d...)
	m.RotationManaged, d = stringSet(ctx, info.RotationManaged)
	out.Append(d...)
}

func (r *credentialSpecResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Reading a credential spec")
		return
	}
	var state credentialSpecModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := state.object()
	action := "Reading credential spec " + o.Name
	// First: a Read that removes the resource returns the identity too.
	resp.Diagnostics.Append(resp.Identity.Set(ctx, state.identity())...)

	c, err := r.data.Client(o.Namespace)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	info, err := c.Sys().GetCredentialSpecWithContext(ctx, o.Name)
	if diags.NotFound(err) || inNamespaceBeingDeleted(ctx, r.data, &resp.Diagnostics, o, err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	state.Source = types.StringValue(info.Source)
	state.Type = types.StringValue(info.Type)
	state.MinTTL = tfutil.DurationValue(tfutil.FormatDuration(info.MinTTL))
	state.MaxTTL = tfutil.DurationValue(tfutil.FormatDuration(info.MaxTTL))
	state.RotationPeriod = tfutil.DurationValue(tfutil.FormatDuration(info.RotationPeriod))
	r.setComputed(ctx, &resp.Diagnostics, &state, info)

	// Only the keys the state manages: an imported spec, or one whose
	// configuration sets no config, manages none. The keys Warden writes to
	// a connected OAuth2 spec are never among them.
	declared, d := tfutil.Settings(ctx, state.Config)
	resp.Diagnostics.Append(d...)
	cfg, d := tfutil.ReadSettings(ctx, state.Config, credentialConfigRead(declared, info.Config, info.RotationManaged))
	resp.Diagnostics.Append(d...)
	state.Config = cfg
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

func (r *credentialSpecResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Updating a credential spec")
		return
	}
	var plan, state, config credentialSpecModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := plan.object()
	action := "Updating credential spec " + o.Name
	planned, d := tfutil.Settings(ctx, plan.Config)
	resp.Diagnostics.Append(d...)
	prior, d := tfutil.Settings(ctx, state.Config)
	resp.Diagnostics.Append(d...)
	wo, d := tfutil.Settings(ctx, config.ConfigWO)
	resp.Diagnostics.Append(d...)
	minTTL, maxTTL, period := plan.durations(&resp.Diagnostics)
	wasMin, wasMax, wasPeriod := state.durations(&resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	in := &api.UpdateCredentialSpecInput{
		MinTTL:         changedDuration(minTTL, wasMin),
		MaxTTL:         changedDuration(maxTTL, wasMax),
		RotationPeriod: changedDuration(period, wasPeriod),
	}
	if body := credentialUpdate(planned, prior, tfutil.RemovedSettings(plan.Config, prior), wo,
		configWOSent(config.ConfigWO, config.ConfigWOVersion, state.ConfigWOVersion, false)); len(body) > 0 {
		in.Config = body
	}

	c, err := r.data.Client(o.Namespace)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	// Only what changed: a plan that changes config_wo_version alone, or
	// removes it, may send nothing.
	if in.Config != nil || in.MinTTL != nil || in.MaxTTL != nil || in.RotationPeriod != nil {
		out, err := c.Sys().UpdateCredentialSpecWithContext(ctx, o.Name, in)
		if err != nil {
			diags.AddError(&resp.Diagnostics, r.data, action, err)
			return
		}
		diags.AddWarnings(&resp.Diagnostics, action, out.Warnings)
	}
	// As they were, until the read-back says.
	plan.Connected = state.Connected
	plan.StoredSecrets, plan.RotationManaged = state.StoredSecrets, state.RotationManaged
	r.readBack(ctx, c, &resp.Diagnostics, action, &plan, planned)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, plan.identity())...)
}

func (r *credentialSpecResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Deleting a credential spec")
		return
	}
	var state credentialSpecModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := state.object()
	action := "Deleting credential spec " + o.Name
	c, err := r.data.Client(o.Namespace)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	if err := c.Sys().DeleteCredentialSpecWithContext(ctx, o.Name); err != nil && !diags.NotFound(err) {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
	}
}

// ImportState takes <namespace>//<name>, or the identity's two. config is
// not imported, nor are secrets: the first apply writes the keys the
// configuration declares, and config_wo when it has a version.
func (r *credentialSpecResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	var id credentialSpecIdentityModel
	if req.ID != "" {
		ns, name, d := credentialSpecImport.Parse(req.ID)
		resp.Diagnostics.Append(d...)
		if d.HasError() {
			return
		}
		id = credentialSpecIdentityModel{Namespace: types.StringValue(ns), Name: types.StringValue(name)}
	} else {
		resp.Diagnostics.Append(req.Identity.Get(ctx, &id)...)
		if resp.Diagnostics.HasError() {
			return
		}
	}
	if why := checkString(ctx, tfutil.ObjectName(), id.Name); why != "" {
		resp.Diagnostics.AddError("Invalid import ID",
			fmt.Sprintf("warden_credential_spec imports a credential spec by <namespace>//<name>, such as %s. %s",
				credentialSpecImport.Example, why))
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("namespace"), tfutil.StateNamespace(id.Namespace))...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("name"), id.Name)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, credentialSpecIdentityModel{
		Namespace: tfutil.IdentityNamespace(id.Namespace), Name: id.Name,
	})...)
}

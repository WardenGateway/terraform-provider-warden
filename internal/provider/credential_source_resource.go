package provider

import (
	"context"
	"fmt"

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
	_ resource.ResourceWithConfigure      = &credentialSourceResource{}
	_ resource.ResourceWithIdentity       = &credentialSourceResource{}
	_ resource.ResourceWithImportState    = &credentialSourceResource{}
	_ resource.ResourceWithModifyPlan     = &credentialSourceResource{}
	_ resource.ResourceWithValidateConfig = &credentialSourceResource{}
)

// credentialSourceImport is a credential source's import ID.
var credentialSourceImport = tfutil.ImportFormat{Object: "name", Example: "team-a//vault-prod"}

// NewCredentialSourceResource returns warden_credential_source.
func NewCredentialSourceResource() resource.Resource {
	return &credentialSourceResource{}
}

// credentialSourceResource is warden_credential_source: a source of
// credentials, its config passed through, its secrets write-only.
type credentialSourceResource struct {
	data *wardenclient.Data
}

type credentialSourceModel struct {
	Namespace       types.String    `tfsdk:"namespace"`
	Name            types.String    `tfsdk:"name"`
	Type            types.String    `tfsdk:"type"`
	Config          types.Map       `tfsdk:"config"`
	ConfigWO        types.Map       `tfsdk:"config_wo"`
	ConfigWOVersion types.Int64     `tfsdk:"config_wo_version"`
	RotationPeriod  tfutil.Duration `tfsdk:"rotation_period"`
	StoredSecrets   types.Set       `tfsdk:"stored_secrets"`
	RotationManaged types.Set       `tfsdk:"rotation_managed"`
}

type credentialSourceIdentityModel struct {
	Namespace types.String `tfsdk:"namespace"`
	Name      types.String `tfsdk:"name"`
}

func (m credentialSourceModel) identity() credentialSourceIdentityModel {
	return credentialSourceIdentityModel{Namespace: tfutil.IdentityNamespace(m.Namespace), Name: m.Name}
}

func (m credentialSourceModel) object() diags.Object {
	ns, name := m.Namespace.ValueString(), m.Name.ValueString()
	return diags.Object{Type: "warden_credential_source", Kind: "credential source", Name: name, Namespace: ns,
		ImportID: tfutil.FormatImportID(ns, name)}
}

func (r *credentialSourceResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_credential_source"
}

func (r *credentialSourceResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "A credential source: where Warden gets the credentials it issues, such as a Vault " +
			"server (`hvault`), an AWS account (`aws`) or an OAuth2 server (`oauth2`). A credential spec names it " +
			"by `name`. Every namespace also has a built-in source, `local`, for specs that hold their own " +
			"secret: it is not created here.\n\n" +
			"**`config` is passed through:** its keys are the source type's, as the type's documentation lists " +
			"them, each a string. Warden stores a key the type doesn't have without a word, and nothing reads " +
			"it: check each key's spelling against the type's documentation.\n\n" +
			"**Secrets go in `config_wo`,** which is never in the plan or the state, and may hold ephemeral values. " +
			"It is sent on create, and again when `config_wo_version` changes. A read shows a secret masked, so " +
			"Terraform could not compare one in `config`: the plan fails on a key of `config` the type masks. To " +
			"clear a key of `config_wo`, set it to `\"\"` and change the version: Terraform can't tell which keys a " +
			"write-only map held, so taking both arguments away sends nothing.\n\n" +
			"**Only the keys you declare in `config` are managed.** Terraform compares each with Warden's value. " +
			"A key you don't declare keeps the value Warden has, and is not in the state. A key removed from " +
			"`config` is cleared. The keys in `rotation_managed` are not compared: from the first rotation, their " +
			"values are the rotation's.\n\n" +
			"**Some types check the source against its server when it is written,** on create and on each " +
			"update, such as `hvault`, and `aws` with keys: a source that can't reach its server, or sign in " +
			"to it, then fails the apply.\n\n" +
			"Changing `name`, `type` or `namespace` replaces the source. Warden refuses to delete a source while " +
			"a spec names it. A delete first revokes the credentials the source issued: any Warden could not " +
			"revoke stay valid until they expire, and the destroy shows Warden's warning with their count.",
		Attributes: map[string]schema.Attribute{
			"namespace": tfutil.NamespaceAttribute(),
			"name": schema.StringAttribute{
				MarkdownDescription: "The source's name, which a spec's `source` names: `vault-prod`. Not `local`, " +
					"the built-in source's. Changing it replaces the source.",
				Required:      true,
				Validators:    []validator.String{tfutil.SourceName()},
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"type": schema.StringAttribute{
				MarkdownDescription: "The source type: `hvault`, `aws`, `azure`, `gcp`, `github`, `gitlab`, " +
					"`apikey`, `oauth2`, `local`, or another the server has. Changing it replaces the source.",
				Required: true,
				Validators: []validator.String{stringvalidator.RegexMatches(providerTypeRegex,
					"a source type, in lower case, such as hvault, aws or oauth2")},
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"config": schema.MapAttribute{
				MarkdownDescription: "The keys of the source's config this configuration manages, other than " +
					"secrets, each a string: `{ vault_address = \"https://vault.example.com\" }`. No value is " +
					"`\"\"`: remove a key to clear it. Left out, Terraform manages no key.",
				ElementType: types.StringType,
				Optional:    true,
				Validators:  []validator.Map{mapvalidator.ValueStringsAre(tfutil.NotEmptySetting())},
			},
			"config_wo": schema.MapAttribute{
				MarkdownDescription: "The source's secrets, each a string: `{ secret_id = var.vault_secret_id }`. " +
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
			"rotation_period": schema.StringAttribute{
				MarkdownDescription: "How often Warden rotates the source's own secret, in whole seconds, such as " +
					"`24h`. Defaults to `0s`, no rotation. Some types require one, such as `hvault` signing in " +
					"with `approle`, and a source that holds no secret refuses one.",
				CustomType: tfutil.DurationType{},
				Optional:   true,
				Computed:   true,
				Default:    stringdefault.StaticString("0s"),
				Validators: []validator.String{tfutil.WholeSeconds()},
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

func (r *credentialSourceResource) IdentitySchema(_ context.Context, _ resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = tfutil.IdentitySchema(true, map[string]string{
		"name": "The source's name: `vault-prod`.",
	})
}

func (r *credentialSourceResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.data = providerData(req.ProviderData, &resp.Diagnostics)
}

func (r *credentialSourceResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var m credentialSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(keysInBoth(m.Config, m.ConfigWO)...)
}

// ModifyPlan fails the plan on a key of config the source type masks: a
// secret, which Terraform couldn't read back, and the state would hold in
// clear. It asks the type, so it is skipped when the provider's role may not
// read it: the read after the write is the backstop. A type unknown at plan
// is known when the apply plans the source again, before writing it. A plan
// that changes neither the type nor config asks nothing.
func (r *credentialSourceResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() || r.data == nil {
		return
	}
	var plan credentialSourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() || plan.Namespace.IsUnknown() || plan.Type.IsUnknown() || plan.Config.IsUnknown() ||
		len(plan.Config.Elements()) == 0 {
		return
	}
	if !req.State.Raw.IsNull() {
		var state credentialSourceModel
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
	info, err := c.Sys().GetCredentialSourceTypeWithContext(ctx, plan.Type.ValueString())
	if err != nil {
		tflog.Debug(ctx, "The source type's sensitive fields could not be read", map[string]any{
			"type": plan.Type.ValueString(), "error": err.Error(),
		})
		return
	}
	planSecrets(&resp.Diagnostics, o, plan.Type.ValueString(), info, plan.Config)
}

func (r *credentialSourceResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Creating a credential source")
		return
	}
	var plan, config credentialSourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := plan.object()
	name := o.Name
	action := "Creating credential source " + name
	declared, d := tfutil.Settings(ctx, plan.Config)
	resp.Diagnostics.Append(d...)
	wo, d := tfutil.Settings(ctx, config.ConfigWO)
	resp.Diagnostics.Append(d...)
	period := parseDuration(&resp.Diagnostics, "rotation_period", plan.RotationPeriod)
	if resp.Diagnostics.HasError() {
		return
	}
	c, err := r.data.Client(o.Namespace)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	out, err := c.Sys().CreateCredentialSourceWithContext(ctx, name, &api.CreateCredentialSourceInput{
		Type:           plan.Type.ValueString(),
		Config:         credentialCreate(declared, wo),
		RotationPeriod: period,
	})
	if err != nil {
		// A 409 is also a namespace being created or deleted: only a source
		// that reads back already exists.
		if diags.Conflict(err) {
			if _, rerr := c.Sys().GetCredentialSourceWithContext(ctx, name); rerr == nil {
				diags.AlreadyExists(&resp.Diagnostics, o)
				return
			}
		}
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}

	// The source exists: save it before anything else can fail.
	resp.Diagnostics.Append(tfutil.SaveCreated(ctx, &resp.State, plan, resp.Identity, plan.identity())...)
	diags.AddWarnings(&resp.Diagnostics, action, out.Warnings)
	if resp.Diagnostics.HasError() {
		return
	}
	// As saved, until the read-back says.
	plan.StoredSecrets, plan.RotationManaged = types.SetNull(types.StringType), types.SetNull(types.StringType)
	r.readBack(ctx, c, &resp.Diagnostics, action, &plan, declared)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

// readBack reads the source m names after a write, for what only Warden
// knows, and fails on a declared key Warden masks: the plan could not check
// it, and its value is in the state.
func (r *credentialSourceResource) readBack(ctx context.Context, c *api.Client, out *diag.Diagnostics, action string, m *credentialSourceModel, declared map[string]string) {
	info, err := c.Sys().GetCredentialSourceWithContext(ctx, m.Name.ValueString())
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
func (r *credentialSourceResource) setComputed(ctx context.Context, out *diag.Diagnostics, m *credentialSourceModel, info *api.CredentialSourceInfo) {
	var d diag.Diagnostics
	m.StoredSecrets, d = stringSet(ctx, info.StoredSecrets)
	out.Append(d...)
	m.RotationManaged, d = stringSet(ctx, info.RotationManaged)
	out.Append(d...)
}

func (r *credentialSourceResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Reading a credential source")
		return
	}
	var state credentialSourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := state.object()
	action := "Reading credential source " + o.Name
	// First: a Read that removes the resource returns the identity too.
	resp.Diagnostics.Append(resp.Identity.Set(ctx, state.identity())...)

	c, err := r.data.Client(o.Namespace)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	info, err := c.Sys().GetCredentialSourceWithContext(ctx, o.Name)
	if diags.NotFound(err) || inNamespaceBeingDeleted(ctx, r.data, &resp.Diagnostics, o, err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	state.Type = types.StringValue(info.Type)
	state.RotationPeriod = tfutil.DurationValue(tfutil.FormatDuration(info.RotationPeriod))
	r.setComputed(ctx, &resp.Diagnostics, &state, info)

	// Only the keys the state manages: an imported source, or one whose
	// configuration sets no config, manages none.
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

func (r *credentialSourceResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Updating a credential source")
		return
	}
	var plan, state, config credentialSourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := plan.object()
	action := "Updating credential source " + o.Name
	planned, d := tfutil.Settings(ctx, plan.Config)
	resp.Diagnostics.Append(d...)
	prior, d := tfutil.Settings(ctx, state.Config)
	resp.Diagnostics.Append(d...)
	wo, d := tfutil.Settings(ctx, config.ConfigWO)
	resp.Diagnostics.Append(d...)
	period := parseDuration(&resp.Diagnostics, "rotation_period", plan.RotationPeriod)
	was := parseDuration(&resp.Diagnostics, "rotation_period", state.RotationPeriod)
	if resp.Diagnostics.HasError() {
		return
	}
	in := &api.UpdateCredentialSourceInput{
		Config: credentialUpdate(planned, prior, tfutil.RemovedSettings(plan.Config, prior), wo,
			configWOSent(config.ConfigWO, config.ConfigWOVersion, state.ConfigWOVersion, false)),
		RotationPeriod: changedDuration(period, was),
	}

	c, err := r.data.Client(o.Namespace)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	// Only what changed: a plan that changes config_wo_version alone, or
	// removes it, may send nothing.
	if len(in.Config) > 0 || in.RotationPeriod != nil {
		out, err := c.Sys().UpdateCredentialSourceWithContext(ctx, o.Name, in)
		if err != nil {
			diags.AddError(&resp.Diagnostics, r.data, action, err)
			return
		}
		diags.AddWarnings(&resp.Diagnostics, action, out.Warnings)
	}
	// As they were, until the read-back says.
	plan.StoredSecrets, plan.RotationManaged = state.StoredSecrets, state.RotationManaged
	r.readBack(ctx, c, &resp.Diagnostics, action, &plan, planned)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, plan.identity())...)
}

func (r *credentialSourceResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Deleting a credential source")
		return
	}
	var state credentialSourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := state.object()
	action := "Deleting credential source " + o.Name
	c, err := r.data.Client(o.Namespace)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	deleteCredentialSource(ctx, c.Sys(), r.data, &resp.Diagnostics, action, o.Name)
}

// sourceDeleter is the call a delete makes: an interface, so it is tested
// against a fake.
type sourceDeleter interface {
	DeleteCredentialSourceWithWarnings(ctx context.Context, name string) ([]string, error)
}

// deleteCredentialSource deletes the source name; one already gone counts as
// deleted. The server's warnings, such as credentials of the source it could
// not revoke, go to out.
func deleteCredentialSource(ctx context.Context, sys sourceDeleter, d *wardenclient.Data, out *diag.Diagnostics, action, name string) {
	warnings, err := sys.DeleteCredentialSourceWithWarnings(ctx, name)
	if err != nil && !diags.NotFound(err) {
		diags.AddError(out, d, action, err)
		return
	}
	diags.AddWarnings(out, action, warnings)
}

// ImportState takes <namespace>//<name>, or the identity's two. config is
// not imported, nor are secrets: the first apply writes the keys the
// configuration declares, and config_wo when it has a version.
func (r *credentialSourceResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	var id credentialSourceIdentityModel
	if req.ID != "" {
		ns, name, d := credentialSourceImport.Parse(req.ID)
		resp.Diagnostics.Append(d...)
		if d.HasError() {
			return
		}
		id = credentialSourceIdentityModel{Namespace: types.StringValue(ns), Name: types.StringValue(name)}
	} else {
		resp.Diagnostics.Append(req.Identity.Get(ctx, &id)...)
		if resp.Diagnostics.HasError() {
			return
		}
	}
	if why := checkString(ctx, tfutil.SourceName(), id.Name); why != "" {
		resp.Diagnostics.AddError("Invalid import ID",
			fmt.Sprintf("warden_credential_source imports a credential source by <namespace>//<name>, such as %s. %s",
				credentialSourceImport.Example, why))
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("namespace"), tfutil.StateNamespace(id.Namespace))...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("name"), id.Name)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, credentialSourceIdentityModel{
		Namespace: tfutil.IdentityNamespace(id.Namespace), Name: id.Name,
	})...)
}

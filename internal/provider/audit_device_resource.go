package provider

import (
	"context"
	"fmt"
	"time"

	"github.com/WardenGateway/terraform-provider-warden/internal/diags"
	"github.com/WardenGateway/terraform-provider-warden/internal/tfutil"
	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/objectplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
	"github.com/stephnangue/warden/api"
)

var (
	_ resource.ResourceWithConfigure   = &auditDeviceResource{}
	_ resource.ResourceWithIdentity    = &auditDeviceResource{}
	_ resource.ResourceWithImportState = &auditDeviceResource{}
	_ resource.ResourceWithModifyPlan  = &auditDeviceResource{}
)

// auditDeviceImport is warden_audit_device's import ID: the path alone.
var auditDeviceImport = tfutil.GlobalImport{Object: "path", Example: "main-log"}

// auditDevicesGlobal says why an audit device is managed from the root
// namespace.
const auditDevicesGlobal = "Audit devices are global: each records the requests of every namespace, and they " +
	"are managed from the root."

// auditFile is the one type of audit device Warden has.
const auditFile = "file"

// Warden's bounds on a file device's config (audit/config.go).
const (
	maxAuditRotateSize  = 100 * 1024 * 1024 * 1024
	minAuditMaxBackups  = 1
	maxAuditMaxBackups  = 1000
	minAuditBufferSize  = 1
	maxAuditBufferSize  = 100000
	minAuditFlushPeriod = 100 * time.Millisecond
	maxAuditFlushPeriod = time.Hour
)

// auditHMACKey is the config key Warden takes the HMAC key under.
const auditHMACKey = "hmac_key"

// NewAuditDeviceResource is the warden_audit_device resource.
func NewAuditDeviceResource() resource.Resource {
	return &auditDeviceResource{}
}

// auditDeviceResource manages an audit device, from the root namespace.
type auditDeviceResource struct {
	data *wardenclient.Data
}

type auditDeviceModel struct {
	Path             types.String `tfsdk:"path"`
	Type             types.String `tfsdk:"type"`
	Description      types.String `tfsdk:"description"`
	Config           types.Object `tfsdk:"config"`
	HMACKeyWO        types.String `tfsdk:"hmac_key_wo"`
	HMACKeyWOVersion types.Int64  `tfsdk:"hmac_key_wo_version"`
	Accessor         types.String `tfsdk:"accessor"`
}

// auditFileConfigModel is a file device's config, under Warden's names. A
// key left out is not sent: Warden uses its default, and a read lacks it.
type auditFileConfigModel struct {
	FilePath    types.String    `tfsdk:"file_path"`
	FileMode    types.String    `tfsdk:"file_mode"`
	RotateSize  types.Int64     `tfsdk:"rotate_size"`
	RotateDaily types.Bool      `tfsdk:"rotate_daily"`
	MaxBackups  types.Int64     `tfsdk:"max_backups"`
	Prefix      types.String    `tfsdk:"prefix"`
	BufferSize  types.Int64     `tfsdk:"buffer_size"`
	FlushPeriod tfutil.Duration `tfsdk:"flush_period"`
	SaltFields  types.List      `tfsdk:"salt_fields"`
	OmitFields  types.List      `tfsdk:"omit_fields"`
}

var auditFileConfigTypes = map[string]attr.Type{
	"file_path":    types.StringType,
	"file_mode":    types.StringType,
	"rotate_size":  types.Int64Type,
	"rotate_daily": types.BoolType,
	"max_backups":  types.Int64Type,
	"prefix":       types.StringType,
	"buffer_size":  types.Int64Type,
	"flush_period": tfutil.DurationType{},
	"salt_fields":  types.ListType{ElemType: types.StringType},
	"omit_fields":  types.ListType{ElemType: types.StringType},
}

type auditDeviceIdentityModel struct {
	Path types.String `tfsdk:"path"`
}

func (m auditDeviceModel) identity() auditDeviceIdentityModel {
	return auditDeviceIdentityModel{Path: m.Path}
}

func (m auditDeviceModel) object() diags.Object {
	p := m.Path.ValueString()
	return diags.Object{Type: "warden_audit_device", Kind: "audit device", Name: p, ImportID: p, Global: true}
}

func (r *auditDeviceResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_audit_device"
}

func (r *auditDeviceResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "An audit device: where Warden records each request and its response, as lines of " +
			"JSON. " + auditDevicesGlobal + " This resource needs a provider configuration with no namespace.\n\n" +
			"Once a device exists, Warden refuses a request that no device could record: with a single device, " +
			"a full disk or a file Warden can't write stops every request. With no device, Warden serves " +
			"requests unaudited.\n\n" +
			"**Every change replaces the device**: Warden changes no device in place. Between the disable and " +
			"the enable, a server with no other device serves requests unaudited, and a key Warden generated " +
			"is lost with the old device, so the hashes in its log can no longer be checked. To change a device " +
			"without a gap, add the new one at another path, apply, then remove the old one. Guard a device " +
			"that matters, so that a plan to replace or destroy it fails:\n\n" +
			"```terraform\nlifecycle {\n  prevent_destroy = true\n}\n```\n\n" +
			"A device declared in the server config is the server's: Warden refuses to change or remove it " +
			"through its API, and creating one at its path fails.",
		Attributes: map[string]schema.Attribute{
			"path": schema.StringAttribute{
				MarkdownDescription: "The device's path, with no slash at either end, such as `main-log`. Changing " +
					"it replaces the device.",
				Required:      true,
				Validators:    []validator.String{tfutil.AuditPath()},
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"type": schema.StringAttribute{
				MarkdownDescription: "The device's type: `file`, the only one Warden has. Changing it replaces " +
					"the device.",
				Required:      true,
				Validators:    []validator.String{stringvalidator.OneOf(auditFile)},
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"description": schema.StringAttribute{
				MarkdownDescription: "A description of the device. Changing it replaces the device. Defaults to " +
					"`\"\"`, none.",
				Optional:      true,
				Computed:      true,
				Default:       stringdefault.StaticString(""),
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"config": schema.SingleNestedAttribute{
				MarkdownDescription: "The file device's settings. Each one left out takes Warden's default, " +
					"given below. Changing any replaces the device. Left out, every default.",
				Optional:      true,
				PlanModifiers: []planmodifier.Object{objectplanmodifier.RequiresReplace()},
				Attributes:    auditFileConfigAttributes(),
			},
			"hmac_key_wo": schema.StringAttribute{
				MarkdownDescription: "The key of the HMAC-SHA256 Warden hashes values with before it logs them, " +
					"such as the credentials it issues: a hashed value reads `hmac-sha256:<hex>`. Write-only: it is " +
					"never in the plan or the state, and it may be an ephemeral value. It is sent on create, and " +
					"again when `hmac_key_wo_version` changes. Left out, Warden generates a key that no one can " +
					"read, and that the device's replacement doesn't keep: Warden's `sys/audit-hash/<path>` " +
					"endpoint is then the only way to check a value against the log. Set the key to check values " +
					"without Warden, and to keep the hashes the same across a replacement.",
				Optional:   true,
				WriteOnly:  true,
				Validators: []validator.String{stringvalidator.LengthAtLeast(1)},
			},
			"hmac_key_wo_version": schema.Int64Attribute{
				MarkdownDescription: "A number to change to send `hmac_key_wo` again: Terraform can't see a " +
					"write-only value change. Changing it replaces the device. Without it, the key is sent once, " +
					"on create, and not after an import.",
				Optional: true,
				Validators: []validator.Int64{
					int64validator.AlsoRequires(path.MatchRoot("hmac_key_wo")),
				},
				PlanModifiers: []planmodifier.Int64{int64planmodifier.RequiresReplace()},
			},
			"accessor": schema.StringAttribute{
				MarkdownDescription: "Warden's accessor of the device, such as `audit_file_39efba33`. A device " +
					"enabled again at the same path has another one.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
		},
	}
}

// auditFileConfigAttributes are config's attributes: a file device's
// settings, with Warden's defaults and bounds (audit/config.go).
func auditFileConfigAttributes() map[string]schema.Attribute {
	paths := func(what string) schema.ListAttribute {
		return schema.ListAttribute{
			MarkdownDescription: what + " Warden refuses a path that names no field of an entry. Defaults to none.",
			ElementType:         types.StringType,
			Optional:            true,
			Validators: []validator.List{
				listvalidator.ValueStringsAre(stringvalidator.LengthAtLeast(1)),
			},
		}
	}
	return map[string]schema.Attribute{
		"file_path": schema.StringAttribute{
			MarkdownDescription: "The log file, on the Warden server. Warden writes a test entry to it when the " +
				"device is enabled, and the apply fails if it can't. A relative path is from the server's " +
				"working directory. Defaults to `warden_audit.log`.",
			Optional:   true,
			Validators: []validator.String{stringvalidator.LengthAtLeast(1)},
		},
		"file_mode": schema.StringAttribute{
			MarkdownDescription: "The mode of a log file Warden creates, in octal. Defaults to `0600`.",
			Optional:            true,
			Validators:          []validator.String{tfutil.FileMode()},
		},
		"rotate_size": schema.Int64Attribute{
			MarkdownDescription: "The size in bytes at which Warden starts a new file, at most 100 GiB; `0` " +
				"rotates on no size. Defaults to `104857600`, 100 MiB.",
			Optional:   true,
			Validators: []validator.Int64{int64validator.Between(0, maxAuditRotateSize)},
		},
		"rotate_daily": schema.BoolAttribute{
			MarkdownDescription: "Whether Warden also starts a new file each day. Defaults to `true`.",
			Optional:            true,
		},
		"max_backups": schema.Int64Attribute{
			MarkdownDescription: "How many rotated files Warden keeps, from 1 to 1000. Defaults to `5`.",
			Optional:            true,
			Validators:          []validator.Int64{int64validator.Between(minAuditMaxBackups, maxAuditMaxBackups)},
		},
		"prefix": schema.StringAttribute{
			MarkdownDescription: "Text Warden writes before each entry. Defaults to `\"\"`, none.",
			Optional:            true,
		},
		"buffer_size": schema.Int64Attribute{
			MarkdownDescription: "How many entries Warden holds before it writes them, from 1 to 100000. " +
				"Defaults to `100`.",
			Optional:   true,
			Validators: []validator.Int64{int64validator.Between(minAuditBufferSize, maxAuditBufferSize)},
		},
		"flush_period": schema.StringAttribute{
			MarkdownDescription: "How long Warden holds entries at most before it writes them, from `100ms` to " +
				"`1h`. Defaults to `5s`.",
			CustomType: tfutil.DurationType{},
			Optional:   true,
			Validators: []validator.String{tfutil.DurationBetween(minAuditFlushPeriod, maxAuditFlushPeriod)},
		},
		"salt_fields": paths("Fields of an entry Warden hashes with the HMAC key, by their dotted paths, such " +
			"as `request.client_ip`. They add to `response.credential.data`, which Warden always hashes."),
		"omit_fields": paths("Fields of an entry Warden leaves out, by their dotted paths."),
	}
}

func (r *auditDeviceResource) IdentitySchema(_ context.Context, _ resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = tfutil.IdentitySchema(false, map[string]string{"path": "The device's path."})
}

func (r *auditDeviceResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.data = providerData(req.ProviderData, &resp.Diagnostics)
}

// ModifyPlan refuses a device from a provider whose namespace isn't the
// root, before any request: the server's own refusal reads as a missing
// grant.
func (r *auditDeviceResource) ModifyPlan(_ context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return // a destroy: Read and Delete check
	}
	requireRootNamespace(r.data, &resp.Diagnostics, "warden_audit_device", auditDevicesGlobal)
}

// input is the body of the enable: the config's keys that are set, and the
// HMAC key when there is one.
func (m auditDeviceModel) input(ctx context.Context, hmacKey types.String) (api.AuditInput, diag.Diagnostics) {
	cfg := map[string]any{}
	var d diag.Diagnostics
	if !m.Config.IsNull() && !m.Config.IsUnknown() {
		var c auditFileConfigModel
		d.Append(m.Config.As(ctx, &c, basetypes.ObjectAsOptions{})...)
		if d.HasError() {
			return api.AuditInput{}, d
		}
		setString(cfg, "file_path", c.FilePath)
		setString(cfg, "file_mode", c.FileMode)
		setInt64(cfg, "rotate_size", c.RotateSize)
		if !c.RotateDaily.IsNull() {
			cfg["rotate_daily"] = c.RotateDaily.ValueBool()
		}
		setInt64(cfg, "max_backups", c.MaxBackups)
		setString(cfg, "prefix", c.Prefix)
		setInt64(cfg, "buffer_size", c.BufferSize)
		if !c.FlushPeriod.IsNull() {
			// Warden reads a time.Duration from JSON: nanoseconds.
			p, err := tfutil.ParseDuration(c.FlushPeriod.ValueString())
			if err != nil {
				d.AddAttributeError(path.Root("config").AtName("flush_period"), "Invalid duration", err.Error())
				return api.AuditInput{}, d
			}
			cfg["flush_period"] = int64(p)
		}
		for key, l := range map[string]types.List{"salt_fields": c.SaltFields, "omit_fields": c.OmitFields} {
			if l.IsNull() {
				continue
			}
			s := []string{}
			d.Append(l.ElementsAs(ctx, &s, false)...)
			cfg[key] = s
		}
	}
	if !hmacKey.IsNull() && !hmacKey.IsUnknown() {
		cfg[auditHMACKey] = hmacKey.ValueString()
	}
	return api.AuditInput{Type: m.Type.ValueString(), Description: m.Description.ValueString(), Config: cfg}, d
}

func setString(cfg map[string]any, key string, v types.String) {
	if !v.IsNull() && !v.IsUnknown() {
		cfg[key] = v.ValueString()
	}
}

func setInt64(cfg map[string]any, key string, v types.Int64) {
	if !v.IsNull() && !v.IsUnknown() {
		cfg[key] = v.ValueInt64()
	}
}

// fromAudit sets m from what Warden returned, all but the path. Warden
// returns the config as it was sent, its HMAC key masked, and none of its
// defaults: a key not sent reads as null, and a device sent no setting keeps
// config as m had it, left out or empty. The keys Warden takes that have no
// attribute, enabled and format, are left out: Warden refuses them at any
// value but their default.
func (m *auditDeviceModel) fromAudit(ctx context.Context, got *api.Audit, action string) diag.Diagnostics {
	m.Type = types.StringValue(got.Type)
	m.Description = types.StringValue(got.Description)
	m.Accessor = types.StringValue(got.Accessor)

	var prior auditFileConfigModel
	var d diag.Diagnostics
	if !m.Config.IsNull() && !m.Config.IsUnknown() {
		d.Append(m.Config.As(ctx, &prior, basetypes.ObjectAsOptions{})...)
	}
	read := &configRead{data: got.Config, action: action}
	c := auditFileConfigModel{
		FilePath:    read.String("file_path"),
		FileMode:    read.String("file_mode"),
		RotateSize:  read.Int64("rotate_size"),
		RotateDaily: read.Bool("rotate_daily"),
		MaxBackups:  read.Int64("max_backups"),
		Prefix:      read.String("prefix"),
		BufferSize:  read.Int64("buffer_size"),
		FlushPeriod: tfutil.DurationNull(),
	}
	if ns := read.Int64("flush_period"); !ns.IsNull() {
		c.FlushPeriod = tfutil.DurationValue(tfutil.FormatDuration(time.Duration(ns.ValueInt64())))
	}
	var ld diag.Diagnostics
	c.SaltFields, ld = auditPaths(ctx, read.List("salt_fields"), prior.SaltFields)
	d.Append(ld...)
	c.OmitFields, ld = auditPaths(ctx, read.List("omit_fields"), prior.OmitFields)
	d.Append(ld...)
	d.Append(read.diags...)
	if d.HasError() {
		return d
	}
	if m.Config.IsNull() && c.empty() {
		return d // no setting, and none configured: config stays left out
	}
	obj, od := types.ObjectValueFrom(ctx, auditFileConfigTypes, c)
	d.Append(od...)
	m.Config = obj
	return d
}

// empty reports whether c sets nothing.
func (c auditFileConfigModel) empty() bool {
	return c.FilePath.IsNull() && c.FileMode.IsNull() && c.RotateSize.IsNull() && c.RotateDaily.IsNull() &&
		c.MaxBackups.IsNull() && c.Prefix.IsNull() && c.BufferSize.IsNull() && c.FlushPeriod.IsNull() &&
		c.SaltFields.IsNull() && c.OmitFields.IsNull()
}

// auditPaths is a list of field paths as read: null when the read lacks it,
// unless the state had it empty.
func auditPaths(ctx context.Context, read []string, prior types.List) (types.List, diag.Diagnostics) {
	if read == nil {
		if !prior.IsNull() && !prior.IsUnknown() && len(prior.Elements()) == 0 {
			return prior, nil
		}
		return types.ListNull(types.StringType), nil
	}
	return types.ListValueFrom(ctx, types.StringType, read)
}

// importable reports whether the read of a path Warden refused to enable a
// device at found one to import. A device declared in the server config is
// the server's, as Warden's refusal says.
func importable(info *api.Audit, err error) bool {
	return err == nil && !info.Declarative
}

// checkAuditDevice checks the device sys/audit/<path> returned against the
// state's accessor. It is not ours when it is another device: ours was
// disabled, and another enabled at the path since; Create will refuse to
// adopt it. An import knows no accessor yet. A device declared in the server
// config is ours, with a warning.
func checkAuditDevice(got *api.Audit, accessor types.String, p string) (bool, diag.Diagnostics) {
	var d diag.Diagnostics
	if acc := accessor.ValueString(); acc != "" && got.Accessor != acc {
		return false, d
	}
	if got.Type != auditFile {
		d.AddError(fmt.Sprintf("Audit device %s is of type %s", p, got.Type),
			"This version of the provider manages file devices only: upgrade it to manage this one.")
		return false, d
	}
	if got.Declarative {
		d.AddWarning(p+" is declared in the server config",
			"Warden refuses API changes to it. Remove this warden_audit_device from the configuration and from "+
				"the state (terraform state rm); change the device in the server config.")
	}
	return true, d
}

func (r *auditDeviceResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Enabling an audit device")
		return
	}
	var plan auditDeviceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// A write-only value is null in the plan: it is read from the config.
	var hmacKey types.String
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("hmac_key_wo"), &hmacKey)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := plan.object()
	p := o.Name
	action := "Enabling audit device " + p
	in, d := plan.input(ctx, hmacKey)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	c, err := r.data.Client("")
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	out, err := c.Sys().EnableAuditWithWarnings(ctx, p, &in)
	if err != nil {
		// Warden refuses a taken path as a bad request, and a path that
		// overlaps another device's too: only a device at this very path
		// already exists. A declared one is the server's, as its error says.
		if info, rerr := c.Sys().AuditInfoWithContext(ctx, p); importable(info, rerr) {
			diags.AlreadyExists(&resp.Diagnostics, o)
			return
		}
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}

	// The device exists: save it before anything else can fail.
	if out.Accessor != "" {
		plan.Accessor = types.StringValue(out.Accessor)
	}
	resp.Diagnostics.Append(tfutil.SaveCreated(ctx, &resp.State, plan, resp.Identity, plan.identity())...)
	diags.AddWarnings(&resp.Diagnostics, action, out.Warnings)
	if resp.Diagnostics.HasError() || out.Accessor != "" {
		return
	}
	// An answer with no accessor: read it.
	info, err := c.Sys().AuditInfoWithContext(ctx, p)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, "Reading audit device "+p, err)
		return
	}
	plan.Accessor = types.StringValue(info.Accessor)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *auditDeviceResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Reading an audit device")
		return
	}
	var state auditDeviceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := state.object()
	action := "Reading audit device " + o.Name
	// First: a Read that removes the resource returns the identity too.
	resp.Diagnostics.Append(resp.Identity.Set(ctx, state.identity())...)
	if !requireRootNamespace(r.data, &resp.Diagnostics, "warden_audit_device", auditDevicesGlobal) {
		return
	}

	c, err := r.data.Client("")
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	got, err := c.Sys().AuditInfoWithContext(ctx, o.Name)
	if diags.NotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	ours, d := checkAuditDevice(got, state.Accessor, o.Name)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !ours {
		resp.State.RemoveResource(ctx)
		return
	}
	resp.Diagnostics.Append(state.fromAudit(ctx, got, action)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

// Update has nothing to send: every argument replaces the device, and a new
// hmac_key_wo alone is not sent. It saves the plan.
func (r *auditDeviceResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan auditDeviceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, plan.identity())...)
}

func (r *auditDeviceResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Disabling an audit device")
		return
	}
	var state auditDeviceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// A destroy with -refresh=false comes here without a Read: from a child
	// namespace, Warden's refusal would read as a missing grant.
	if !requireRootNamespace(r.data, &resp.Diagnostics, "warden_audit_device", auditDevicesGlobal) {
		return
	}
	o := state.object()
	action := "Disabling audit device " + o.Name
	c, err := r.data.Client("")
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	// The disable names a path, not a device: a device enabled there since
	// ours was disabled is someone else's, and stays.
	info, err := c.Sys().AuditInfoWithContext(ctx, o.Name)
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
	if err := c.Sys().DisableAuditWithContext(ctx, o.Name); err != nil && !diags.NotFound(err) {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
	}
}

func (r *auditDeviceResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if !requireRootNamespace(r.data, &resp.Diagnostics, "warden_audit_device", auditDevicesGlobal) {
		return
	}
	var id auditDeviceIdentityModel
	if req.ID != "" {
		p, d := auditDeviceImport.Parse(req.ID)
		resp.Diagnostics.Append(d...)
		if d.HasError() {
			return
		}
		id = auditDeviceIdentityModel{Path: types.StringValue(p)}
	} else {
		resp.Diagnostics.Append(req.Identity.Get(ctx, &id)...)
		if resp.Diagnostics.HasError() {
			return
		}
	}
	if why := checkString(ctx, tfutil.AuditPath(), id.Path); why != "" {
		resp.Diagnostics.AddError("Invalid import ID",
			fmt.Sprintf("warden_audit_device imports an audit device by its path, such as %s. %s",
				auditDeviceImport.Example, why))
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("path"), id.Path)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, id)...)
}

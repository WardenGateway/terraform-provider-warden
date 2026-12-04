package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/WardenGateway/terraform-provider-warden/internal/diags"
	"github.com/WardenGateway/terraform-provider-warden/internal/tfutil"
	"github.com/WardenGateway/terraform-provider-warden/internal/wardenapi"
	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/mapdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/hashicorp/terraform-plugin-log/tflog"
	"github.com/stephnangue/warden/api"
)

// authMountImport is an auth mount's import ID.
var authMountImport = tfutil.ImportFormat{Object: "path", Example: "team-a//ci"}

// authResources names the resource of each auth method the provider
// manages, for the message of an import of a mount of another type.
var authResources = map[string]string{
	"cert":       "warden_auth_cert",
	"jwt":        "warden_auth_jwt",
	"kubernetes": "warden_auth_kubernetes",
	"oidc":       "warden_auth_oidc",
	"spiffe":     "warden_auth_spiffe",
}

// authMethod is what one warden_auth_<method> adds to the auth mount every
// method shares: its type, its page, and its own attributes.
type authMethod struct {
	// Type is the mount's type, as sys/auth/<path> names it: "cert". The
	// resource is warden_auth_<Type>.
	Type string
	// Description leads the resource's page. What every auth mount's page
	// says follows it.
	Description string
	// FactsSources says what a source of facts is on this method, as
	// sentences: "A source is a field of the certificate: `cn`, …".
	FactsSources string
	// Attributes are the method's own, entity_kind and alias_name_source
	// among them where the method has them (authEntityKind,
	// authAliasNameSource).
	Attributes map[string]schema.Attribute
	// ConfigValidators check what ties the method's attributes together,
	// offline.
	ConfigValidators []resource.ConfigValidator
}

// resourceType is the method's resource type: warden_auth_cert.
func (m authMethod) resourceType() string { return "warden_auth_" + m.Type }

// authMountModel is the half of an auth mount's model every method shares.
// A method's model embeds it.
type authMountModel struct {
	Namespace   types.String `tfsdk:"namespace"`
	Path        types.String `tfsdk:"path"`
	Description types.String `tfsdk:"description"`
	Accessor    types.String `tfsdk:"accessor"`
	MountPath   types.String `tfsdk:"mount_path"`
	Facts       types.Map    `tfsdk:"facts"`
}

func (m *authMountModel) mount() *authMountModel { return m }

type authMountIdentityModel struct {
	Namespace types.String `tfsdk:"namespace"`
	Path      types.String `tfsdk:"path"`
}

func (m *authMountModel) identity() authMountIdentityModel {
	return authMountIdentityModel{Namespace: tfutil.IdentityNamespace(m.Namespace), Path: m.Path}
}

// authModel is a method's model: the shared half, embedded, and the
// method's attributes.
type authModel interface {
	mount() *authMountModel
	// config is every attribute of the method's own, as auth/<path>/config
	// takes them: facts is added by the base. Every attribute is sent on
	// every write, so the server's merge onto what it has is a replace.
	config(ctx context.Context) (map[string]any, diag.Diagnostics)
	// fromConfig sets the method's attributes from a read of
	// auth/<path>/config.
	fromConfig(ctx context.Context, read *configRead)
}

// authModelOf is a pointer to a method's model, T.
type authModelOf[T any] interface {
	*T
	authModel
}

// authMountResource is warden_auth_<method>: the mount, enabled with its
// type and description only, and its config, written once the mount exists.
type authMountResource[T any, P authModelOf[T]] struct {
	method authMethod
	data   *wardenclient.Data
}

// newAuthMountResource returns method's resource.
func newAuthMountResource[T any, P authModelOf[T]](method authMethod) resource.Resource {
	return &authMountResource[T, P]{method: method}
}

func (r *authMountResource[T, P]) object(m *authMountModel) diags.Object {
	ns, p := m.Namespace.ValueString(), m.Path.ValueString()
	return diags.Object{Type: r.method.resourceType(), Kind: "auth mount", Name: authMountPath(p), Namespace: ns,
		ImportID: tfutil.FormatImportID(ns, p)}
}

// authMountPath is how Warden names the auth mount at p: auth/<p>/.
func authMountPath(p string) string { return "auth/" + p + "/" }

func (r *authMountResource[T, P]) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_auth_" + r.method.Type
}

func (r *authMountResource[T, P]) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	attrs := map[string]schema.Attribute{
		"namespace": tfutil.NamespaceAttribute(),
		"path": schema.StringAttribute{
			MarkdownDescription: "The mount's path, with no slash at either end: `ci`, or `teams/ci`. Changing it " +
				"replaces the mount.",
			Required:      true,
			Validators:    []validator.String{tfutil.MountPath()},
			PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
		},
		"description": schema.StringAttribute{
			MarkdownDescription: "A description of the mount. Changed in place: the mount keeps its accessor.",
			Optional:            true,
			Computed:            true,
			Default:             stringdefault.StaticString(""),
		},
		"accessor": schema.StringAttribute{
			MarkdownDescription: "Warden's accessor of the mount, such as `auth_" + r.method.Type + "_39efba33`. A " +
				"mount enabled again at the same path has another one.",
			Computed:      true,
			PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
		},
		"mount_path": schema.StringAttribute{
			MarkdownDescription: "`auth/<path>/`, the name the rest of Warden gives the mount: a group rule's " +
				"`mount`, an entity alias's `mount`, `auto_auth_path`. Refer to it rather than typing the path, " +
				"so the mount is created first and destroyed last.",
			Computed:      true,
			PlanModifiers: []planmodifier.String{tfutil.MountPathFrom("auth/")},
		},
		"facts": schema.MapAttribute{
			MarkdownDescription: "Facts the mount publishes beyond its built-in ones, as a map of source to " +
				"fact name. " + r.method.FactsSources + " The built-in facts are always published under their " +
				"own names. Left out, none.",
			ElementType: types.StringType,
			Optional:    true,
			Computed:    true,
			Default:     mapdefault.StaticValue(types.MapValueMust(types.StringType, map[string]attr.Value{})),
		},
	}
	maps.Copy(attrs, r.method.Attributes)
	resp.Schema = schema.Schema{
		MarkdownDescription: r.method.Description + "\n\n" + authMountPage(attrs),
		Attributes:          attrs,
	}
}

// authMountPage is what every auth mount's page says after the method's own.
// attrs are the resource's: a method whose alias is fixed has no
// alias_name_source, one that admits people only no entity_kind.
func authMountPage(attrs map[string]schema.Attribute) string {
	derive := ""
	for _, a := range []string{"entity_kind", "alias_name_source"} {
		if _, ok := attrs[a]; ok {
			derive += "`" + a + "`, "
		}
	}
	derive += "or the `facts` behind the alias"
	return "Terraform enables the mount, then writes its config with every attribute: one left out is " +
		"written as its default, so removing a line resets the setting.\n\n" +
		"**Replacing an auth mount is never harmless.** Changing `path` or `namespace` disables the mount and " +
		"enables a new one, with a new accessor: every ticket the old one issued is refused, and an `auto_auth_path` " +
		"that named it names nothing until it is written again. Warden refuses to disable a mount while native " +
		"identities are claimed on it, so the replacement fails until they are released. Guard a mount that " +
		"matters:\n\n" +
		"```terraform\nlifecycle {\n  prevent_destroy = true\n}\n```\n\n" +
		"Changing how the mount derives native identities (" + derive + ") is refused too while identities are " +
		"claimed on it: release or move them first.\n\n" +
		"A mount the server's bootstrap block declares can be imported and read, but Warden refuses every change to " +
		"it: change it in the server config."
}

func (r *authMountResource[T, P]) IdentitySchema(_ context.Context, _ resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = tfutil.IdentitySchema(true, map[string]string{
		"path": "The mount's path, with no slash at either end: `ci`.",
	})
}

func (r *authMountResource[T, P]) ConfigValidators(context.Context) []resource.ConfigValidator {
	return r.method.ConfigValidators
}

func (r *authMountResource[T, P]) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.data = providerData(req.ProviderData, &resp.Diagnostics)
}

// configOf is m's config, facts included, as auth/<path>/config takes it.
func configOf(ctx context.Context, m authModel) (map[string]any, diag.Diagnostics) {
	cfg, d := m.config(ctx)
	if d.HasError() {
		return nil, d
	}
	facts, fd := stringMap(ctx, m.mount().Facts)
	d.Append(fd...)
	if facts == nil {
		// Sent empty, not left out: left out, Warden keeps what it has.
		facts = map[string]string{}
	}
	cfg["facts"] = facts
	return cfg, d
}

// authWriteOnly is a method model with write-only secrets. They are null in
// the plan and in the state, so their values come from the configuration.
type authWriteOnly[P any] interface {
	// writeOnly adds to cfg the secrets the write sends, from config, the
	// configuration's model: on create (prior nil) each one configured; on
	// update, each whose version changed, and "" for each removed with its
	// version (writeOnlySecret). A secret left out of cfg keeps its value in
	// Warden.
	writeOnly(cfg map[string]any, config, prior P)
}

// addWriteOnly adds m's write-only secrets to cfg when its method has any.
// prior is the state's model, nil on create.
func (r *authMountResource[T, P]) addWriteOnly(ctx context.Context, cfg map[string]any, m P, config tfsdk.Config, prior P) diag.Diagnostics {
	w, ok := any(m).(authWriteOnly[P])
	if !ok {
		return nil
	}
	var c T
	d := config.Get(ctx, &c)
	if d.HasError() {
		return d
	}
	w.writeOnly(cfg, P(&c), prior)
	return d
}

// writeOnlySecret says whether a write sends a write-only secret, and what:
// value and version are the configuration's, priorVersion the state's.
//   - On create, the secret when it is set.
//   - On update, the secret when its version is set and changed: raised,
//     lowered or added. A version removed with the secret kept sends nothing:
//     the secret stops being versioned.
//   - "", which clears it, when the secret and its version are both removed
//     and the state had a version: the only sign a secret was there.
func writeOnlySecret(value types.String, version, priorVersion types.Int64, creating bool) (string, bool) {
	switch {
	case creating:
		return value.ValueString(), !value.IsNull()
	case !value.IsNull() && !version.IsNull() && !version.Equal(priorVersion):
		return value.ValueString(), true
	case value.IsNull() && version.IsNull() && !priorVersion.IsNull():
		return "", true
	}
	return "", false
}

// stringList is l's elements, as a config write sends a list: empty, never
// nil, for a null or empty list, so the write clears what Warden has.
func stringList(ctx context.Context, l types.List) ([]string, diag.Diagnostics) {
	out := []string{}
	if l.IsNull() || l.IsUnknown() {
		return out, nil
	}
	d := l.ElementsAs(ctx, &out, false)
	return out, d
}

func (r *authMountResource[T, P]) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Creating an auth mount")
		return
	}
	var plan T
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	m := P(&plan)
	b := m.mount()
	o := r.object(b)
	p := b.Path.ValueString()
	action := "Creating auth mount " + o.Name

	cfg, d := configOf(ctx, m)
	resp.Diagnostics.Append(d...)
	resp.Diagnostics.Append(r.addWriteOnly(ctx, cfg, m, req.Config, nil)...)
	if resp.Diagnostics.HasError() {
		return
	}
	c, err := r.data.Client(o.Namespace)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	out, err := c.Sys().EnableAuthWithWarnings(ctx, p, &api.AuthMountInput{
		Type:        r.method.Type,
		Description: b.Description.ValueString(),
	})
	if err != nil {
		// A 409 is also a path that overlaps another mount's: only a mount
		// at this very path already exists.
		if conflict(err) {
			if _, rerr := c.Sys().AuthInfoWithContext(ctx, p); rerr == nil {
				diags.AlreadyExists(&resp.Diagnostics, o)
				return
			}
		}
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}

	// The mount exists: save it before the config write can fail.
	if out.Accessor != "" {
		b.Accessor = types.StringValue(out.Accessor)
	}
	b.MountPath = types.StringValue(authMountPath(p))
	resp.Diagnostics.Append(tfutil.SaveCreated(ctx, &resp.State, plan, resp.Identity, b.identity())...)
	diags.AddWarnings(&resp.Diagnostics, action, out.Warnings)
	if resp.Diagnostics.HasError() {
		return
	}
	r.writeConfig(ctx, c, &resp.Diagnostics, "Configuring auth mount "+o.Name, p, cfg)
}

// writeConfig writes cfg to the config of the mount at p.
func (r *authMountResource[T, P]) writeConfig(ctx context.Context, c *api.Client, out *diag.Diagnostics, action, p string, cfg map[string]any) {
	res, err := wardenapi.WritePath(ctx, c, "auth/"+p+"/config", cfg)
	if err != nil {
		diags.AddError(out, r.data, action, err)
		return
	}
	diags.AddWarnings(out, action, res.Warnings)
}

func (r *authMountResource[T, P]) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Reading an auth mount")
		return
	}
	var state T
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	m := P(&state)
	b := m.mount()
	o := r.object(b)
	p := b.Path.ValueString()
	action := "Reading auth mount " + o.Name
	// First: a Read that removes the resource returns the identity too.
	resp.Diagnostics.Append(resp.Identity.Set(ctx, b.identity())...)

	c, err := r.data.Client(o.Namespace)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	info, err := c.Sys().AuthInfoWithContext(ctx, p)
	if diags.NotFound(err) || inNamespaceBeingDeleted(ctx, r.data, &resp.Diagnostics, o, err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	logReadWarnings(ctx, action, info.Warnings)
	ours, d := r.checkMount(info, b.Accessor, o.Name)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !ours {
		resp.State.RemoveResource(ctx)
		return
	}

	res, err := wardenapi.ReadPath(ctx, c, "auth/"+p+"/config")
	if diags.NotFound(err) || inNamespaceBeingDeleted(ctx, r.data, &resp.Diagnostics, o, err) {
		// Disabled between the two reads, or its namespace being deleted.
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	logReadWarnings(ctx, action, res.Warnings)

	b.Description = types.StringValue(info.Description)
	b.Accessor = types.StringValue(info.Accessor)
	b.MountPath = types.StringValue(authMountPath(p))
	read := &configRead{data: res.Data, action: action}
	facts, d := tfutil.StringMap(ctx, b.Facts, read.StringMap("facts"))
	resp.Diagnostics.Append(d...)
	b.Facts = facts
	m.fromConfig(ctx, read)
	resp.Diagnostics.Append(read.diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

// checkMount checks the mount sys/auth/<path> returned against the state's
// accessor. It is not ours when it is another mount: ours was disabled, and
// another enabled at the path since; Create will refuse to adopt it. An
// import knows no accessor yet: it fails instead when the mount is not of the
// resource's type. A mount the bootstrap block owns is ours, with a warning.
func (r *authMountResource[T, P]) checkMount(info *api.AuthMountOutput, accessor types.String, name string) (bool, diag.Diagnostics) {
	var d diag.Diagnostics
	importing := accessor.IsNull() || accessor.IsUnknown() || accessor.ValueString() == ""
	switch {
	case info.Type != r.method.Type && importing:
		use := ", and the provider has no resource for " + info.Type + " mounts"
		if rt, ok := authResources[info.Type]; ok {
			use = ": import it into " + rt
		}
		d.AddError(fmt.Sprintf("Auth mount %s is of type %s", name, info.Type),
			fmt.Sprintf("%s manages %s mounts only%s.", r.method.resourceType(), r.method.Type, use))
		return false, d
	case info.Type != r.method.Type, !importing && info.Accessor != accessor.ValueString():
		return false, nil
	}
	if info.Declarative {
		d.AddWarning(name+" is owned by the server's bootstrap block",
			fmt.Sprintf("Warden refuses API changes to it. Remove this %s from the configuration and from the "+
				"state (terraform state rm); change the mount in the server config.", r.method.resourceType()))
	}
	return true, d
}

// logReadWarnings logs a read's warnings: shown at every plan, they would be
// noise.
func logReadWarnings(ctx context.Context, action string, warnings []string) {
	if len(warnings) > 0 {
		tflog.Warn(ctx, "Warden warned on a read", map[string]any{"action": action, "warnings": warnings})
	}
}

func (r *authMountResource[T, P]) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Updating an auth mount")
		return
	}
	var plan, state T
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	m := P(&plan)
	b := m.mount()
	o := r.object(b)
	p := b.Path.ValueString()
	action := "Updating auth mount " + o.Name

	configChanged, err := changedBesides(req.Plan, req.State, "description")
	if err != nil {
		resp.Diagnostics.AddError(action+" failed", "The plan could not be compared with the state: "+err.Error()+
			". This is a provider bug.")
		return
	}
	cfg, d := configOf(ctx, m)
	resp.Diagnostics.Append(d...)
	resp.Diagnostics.Append(r.addWriteOnly(ctx, cfg, m, req.Config, P(&state))...)
	if resp.Diagnostics.HasError() {
		return
	}
	c, err := r.data.Client(o.Namespace)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	if !b.Description.Equal(P(&state).mount().Description) {
		warnings, err := c.Sys().TuneAuthWithWarnings(ctx, p, map[string]any{"description": b.Description.ValueString()})
		if err != nil {
			diags.AddError(&resp.Diagnostics, r.data, action, err)
			return
		}
		diags.AddWarnings(&resp.Diagnostics, action, warnings)
	}
	if configChanged {
		r.writeConfig(ctx, c, &resp.Diagnostics, action, p, cfg)
		if resp.Diagnostics.HasError() {
			return
		}
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, b.identity())...)
}

// changedBesides reports whether plan and state differ in an attribute other
// than those named. The maps As fills are the values' own: they are read,
// never changed.
func changedBesides(plan tfsdk.Plan, state tfsdk.State, besides ...string) (bool, error) {
	var p, s map[string]tftypes.Value
	if err := plan.Raw.As(&p); err != nil {
		return false, err
	}
	if err := state.Raw.As(&s); err != nil {
		return false, err
	}
	for name, v := range p {
		if !slices.Contains(besides, name) && !v.Equal(s[name]) {
			return true, nil
		}
	}
	return false, nil
}

func (r *authMountResource[T, P]) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Disabling an auth mount")
		return
	}
	var state T
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	b := P(&state).mount()
	o := r.object(b)
	p := b.Path.ValueString()
	action := "Disabling auth mount " + o.Name

	c, err := r.data.Client(o.Namespace)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	// The disable names a path, not a mount: a mount enabled there since
	// ours was disabled is someone else's, and stays.
	info, err := c.Sys().AuthInfoWithContext(ctx, p)
	if diags.NotFound(err) {
		return
	}
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	if acc := b.Accessor.ValueString(); acc != "" && info.Accessor != acc {
		return
	}
	warnings, err := c.Sys().DisableAuthWithOptions(ctx, p, nil)
	if err != nil && !diags.NotFound(err) {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	diags.AddWarnings(&resp.Diagnostics, action, warnings)
}

// ImportState takes <namespace>//<path>, or the identity's two. Read then
// checks the mount's type.
func (r *authMountResource[T, P]) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	var id authMountIdentityModel
	if req.ID != "" {
		ns, p, d := authMountImport.Parse(req.ID)
		resp.Diagnostics.Append(d...)
		if d.HasError() {
			return
		}
		id = authMountIdentityModel{Namespace: types.StringValue(ns), Path: types.StringValue(p)}
	} else {
		resp.Diagnostics.Append(req.Identity.Get(ctx, &id)...)
		if resp.Diagnostics.HasError() {
			return
		}
	}
	if why := authImportPathProblem(ctx, id.Path); why != "" {
		resp.Diagnostics.AddError("Invalid import ID",
			fmt.Sprintf("%s imports an auth mount by <namespace>//<path>, such as %s. %s",
				r.method.resourceType(), authMountImport.Example, why))
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("namespace"), tfutil.StateNamespace(id.Namespace))...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("path"), id.Path)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, authMountIdentityModel{
		Namespace: tfutil.IdentityNamespace(id.Namespace), Path: id.Path,
	})...)
}

// authImportPathProblem says why p can't be imported: "" when it can. A
// path written as the mount's name, auth/ci/, is told to drop the auth/ and
// the slashes: no mount path starts with auth.
func authImportPathProblem(ctx context.Context, p types.String) string {
	if rest, ok := strings.CutPrefix(p.ValueString(), "auth/"); ok && strings.Trim(rest, "/") != "" {
		return fmt.Sprintf("The path is the mount's own, with no slash at either end: write %q, not %q.",
			strings.Trim(rest, "/"), p.ValueString())
	}
	return checkString(ctx, tfutil.MountPath(), p)
}

// authEntityKind is the entity_kind attribute of a method that has one.
func authEntityKind() schema.StringAttribute {
	return schema.StringAttribute{
		MarkdownDescription: "The kind of entity the mount admits: `agent` or `human`. Defaults to `agent`.",
		Optional:            true,
		Computed:            true,
		Default:             stringdefault.StaticString("agent"),
		Validators:          []validator.String{stringvalidator.OneOf("agent", "human")},
	}
}

// authAliasNameSource is the alias_name_source attribute of a method that
// has one. def is the fact an empty value stands for; which says what it may
// name, in Markdown; allowed, when the method limits it to a fixed list, the
// facts it may name.
func authAliasNameSource(def, which string, allowed ...string) schema.StringAttribute {
	a := schema.StringAttribute{
		MarkdownDescription: "The fact whose first value is a credential's native identity, its alias: " + which +
			". Left out, `" + def + "`. Applies to credentials admitted after the change.",
		Optional: true,
		Computed: true,
		Default:  stringdefault.StaticString(""),
	}
	if len(allowed) > 0 {
		a.Validators = []validator.String{stringvalidator.OneOf(allowed...)}
	}
	return a
}

// agentAudiencesRule: a mount that admits agents binds an audience
// (auth/helper/admit.go RequireAgentAudiences). entity_kind left out is
// agent. why says, as sentences, what the audiences are and what they keep
// out.
func agentAudiencesRule(kind types.String, audiences types.List, why string, out *diag.Diagnostics) {
	if kind.IsUnknown() || kind.ValueString() == "human" || audiences.IsUnknown() {
		return
	}
	if len(audiences.Elements()) == 0 {
		out.AddAttributeError(path.Root("bound_audiences"), "Audiences required",
			"A mount that admits agents, as entity_kind \"agent\" (the default) does, needs bound_audiences: "+why+
				" Set bound_audiences, or entity_kind = \"human\" for a mount that admits users.")
	}
}

// publishedFacts is what a mount publishes, sorted: its built-in facts and
// the values of facts. ok is false while a value is unknown.
func publishedFacts(builtins []string, facts types.Map) (names []string, ok bool) {
	if facts.IsUnknown() {
		return nil, false
	}
	names = slices.Clone(builtins)
	for _, v := range facts.Elements() {
		s, isString := v.(types.String)
		if !isString || s.IsUnknown() {
			return nil, false
		}
		names = append(names, s.ValueString())
	}
	slices.Sort(names)
	return slices.Compact(names), true
}

// backtickList writes vs as Markdown code, joined with commas and a final
// "or".
func backtickList(vs []string) string {
	quoted := make([]string, len(vs))
	for i, v := range vs {
		quoted[i] = "`" + v + "`"
	}
	if len(quoted) < 2 {
		return strings.Join(quoted, "")
	}
	return strings.Join(quoted[:len(quoted)-1], ", ") + " or " + quoted[len(quoted)-1]
}

// configRead reads the values of a read: auth/<path>/config, a trust domain.
// A mount never configured reads {}: a key the read lacks is null, so the
// plan writes the config. A value of another type than the provider expects
// is an error.
type configRead struct {
	data   map[string]any
	action string
	diags  diag.Diagnostics
}

func (r *configRead) unexpected(key string, v any, want string) {
	r.diags.AddError(r.action+" failed", fmt.Sprintf("Warden returned %s = %v (a %T) where the provider expects %s. "+
		"The server is newer or older than this provider expects, or this is a provider bug.", key, v, v, want))
}

// String is key's string, null when the read lacks it.
func (r *configRead) String(key string) types.String {
	v, ok := r.data[key]
	if !ok || v == nil {
		return types.StringNull()
	}
	s, ok := v.(string)
	if !ok {
		r.unexpected(key, v, "a string")
		return types.StringNull()
	}
	return types.StringValue(s)
}

// Bool is key's boolean, null when the read lacks it.
func (r *configRead) Bool(key string) types.Bool {
	v, ok := r.data[key]
	if !ok || v == nil {
		return types.BoolNull()
	}
	b, ok := v.(bool)
	if !ok {
		r.unexpected(key, v, "a boolean")
		return types.BoolNull()
	}
	return types.BoolValue(b)
}

// Int64 is key's integer, null when the read lacks it.
func (r *configRead) Int64(key string) types.Int64 {
	v, ok := r.data[key]
	if !ok || v == nil {
		return types.Int64Null()
	}
	if n, ok := v.(json.Number); ok {
		if i, err := n.Int64(); err == nil {
			return types.Int64Value(i)
		}
	}
	r.unexpected(key, v, "an integer")
	return types.Int64Null()
}

// Duration is key's duration, in its shortest form, null when the read lacks
// it.
func (r *configRead) Duration(key string) tfutil.Duration {
	s := r.String(key)
	if s.IsNull() {
		return tfutil.DurationNull()
	}
	return tfutil.DurationRead(s.ValueString())
}

// List is key's list of strings, nil when the read lacks it or it is null:
// Warden returns an empty list as null.
func (r *configRead) List(key string) []string {
	v, ok := r.data[key]
	if !ok || v == nil {
		return nil
	}
	l, ok := v.([]any)
	if !ok {
		r.unexpected(key, v, "a list of strings")
		return nil
	}
	out := make([]string, len(l))
	for i, e := range l {
		s, ok := e.(string)
		if !ok {
			r.unexpected(fmt.Sprintf("%s[%d]", key, i), e, "a string")
			return nil
		}
		out[i] = s
	}
	return out
}

// Map is key's JSON object, nil when the read lacks it or it is null.
func (r *configRead) Map(key string) map[string]any {
	v, ok := r.data[key]
	if !ok || v == nil {
		return nil
	}
	m, ok := v.(map[string]any)
	if !ok {
		r.unexpected(key, v, "an object")
		return nil
	}
	return m
}

// StringMap is key's map of strings, nil when the read lacks it or it is
// null.
func (r *configRead) StringMap(key string) map[string]string {
	v, ok := r.data[key]
	if !ok || v == nil {
		return nil
	}
	m, ok := v.(map[string]any)
	if !ok {
		r.unexpected(key, v, "a map of strings")
		return nil
	}
	out := make(map[string]string, len(m))
	for k, e := range m {
		s, ok := e.(string)
		if !ok {
			r.unexpected(key+"."+k, e, "a string")
			return nil
		}
		out[k] = s
	}
	return out
}

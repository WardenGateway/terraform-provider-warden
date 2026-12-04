package provider

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/WardenGateway/terraform-provider-warden/internal/diags"
	"github.com/WardenGateway/terraform-provider-warden/internal/tfutil"
	"github.com/WardenGateway/terraform-provider-warden/internal/wardenapi"
	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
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
	"github.com/stephnangue/warden/api"
)

var (
	_ resource.ResourceWithConfigure        = &spiffeTrustDomainResource{}
	_ resource.ResourceWithIdentity         = &spiffeTrustDomainResource{}
	_ resource.ResourceWithImportState      = &spiffeTrustDomainResource{}
	_ resource.ResourceWithConfigValidators = &spiffeTrustDomainResource{}
)

// spiffeTrustDomainImport is warden_spiffe_trust_domain's import ID. A trust
// domain's name holds no slash, so the last one ends the mount.
var spiffeTrustDomainImport = tfutil.ImportFormat{Object: "mount/name", Example: "team-a//spiffe/prod.example.org"}

// The bundle endpoint profiles (auth/spiffe/spiffe.go).
const (
	profileWeb    = "https_web"
	profileSPIFFE = "https_spiffe"
)

// digestPrefix starts the value Read gives a bundle Warden holds but
// Terraform didn't write: no configuration has it, so the plan writes the
// configured value.
const digestPrefix = "sha256:"

// NewSPIFFETrustDomainResource returns warden_spiffe_trust_domain.
func NewSPIFFETrustDomainResource() resource.Resource {
	return &spiffeTrustDomainResource{}
}

type spiffeTrustDomainResource struct {
	data *wardenclient.Data
}

type spiffeTrustDomainModel struct {
	Namespace             types.String `tfsdk:"namespace"`
	Mount                 types.String `tfsdk:"mount"`
	Name                  types.String `tfsdk:"name"`
	BundlePEM             types.String `tfsdk:"bundle_pem"`
	BundleJSON            types.String `tfsdk:"bundle_json"`
	BundleEndpointURL     types.String `tfsdk:"bundle_endpoint_url"`
	BundleEndpointProfile types.String `tfsdk:"bundle_endpoint_profile"`
	EndpointSPIFFEID      types.String `tfsdk:"endpoint_spiffe_id"`
	WebPKICAPEM           types.String `tfsdk:"web_pki_ca_pem"`
	Federated             types.Bool   `tfsdk:"federated"`
	X509AuthorityCount    types.Int64  `tfsdk:"x509_authority_count"`
	JWTAuthorityCount     types.Int64  `tfsdk:"jwt_authority_count"`
}

type spiffeTrustDomainIdentityModel struct {
	Namespace types.String `tfsdk:"namespace"`
	Mount     types.String `tfsdk:"mount"`
	Name      types.String `tfsdk:"name"`
}

func (m spiffeTrustDomainModel) identity() spiffeTrustDomainIdentityModel {
	return spiffeTrustDomainIdentityModel{Namespace: tfutil.IdentityNamespace(m.Namespace), Mount: m.Mount, Name: m.Name}
}

// path is the trust domain's: auth/<mount>/trust-domain/<name>.
func (m spiffeTrustDomainModel) path() string {
	return "auth/" + m.Mount.ValueString() + "/trust-domain/" + m.Name.ValueString()
}

func (m spiffeTrustDomainModel) object() diags.Object {
	ns, mount, name := m.Namespace.ValueString(), m.Mount.ValueString(), m.Name.ValueString()
	return diags.Object{Type: "warden_spiffe_trust_domain", Kind: "trust domain",
		Name: name + " on " + authMountPath(mount), Namespace: ns,
		ImportID: tfutil.FormatImportID(ns, mount+"/"+name)}
}

// body is every attribute, as the write takes them: the write replaces the
// trust domain, so one left out is cleared.
func (m spiffeTrustDomainModel) body() map[string]any {
	return map[string]any{
		"bundle_pem":              m.BundlePEM.ValueString(),
		"bundle_json":             m.BundleJSON.ValueString(),
		"bundle_endpoint_url":     m.BundleEndpointURL.ValueString(),
		"bundle_endpoint_profile": m.BundleEndpointProfile.ValueString(),
		"endpoint_spiffe_id":      m.EndpointSPIFFEID.ValueString(),
		"web_pki_ca_pem":          m.WebPKICAPEM.ValueString(),
	}
}

// fromRead sets m from a read of the trust domain. The read returns no
// bundle, only digests of the values last written (writtenDigest), and the
// endpoint settings of a federated trust domain only.
func (m *spiffeTrustDomainModel) fromRead(read *configRead) {
	m.computedFromRead(read)
	m.BundlePEM = writtenDigest(m.BundlePEM, read.String("bundle_pem_sha256"))
	m.BundleJSON = writtenDigest(m.BundleJSON, read.String("bundle_json_sha256"))
	m.WebPKICAPEM = writtenDigest(m.WebPKICAPEM, read.String("web_pki_ca_pem_sha256"))
	m.BundleEndpointURL = types.StringValue("")
	m.BundleEndpointProfile = types.StringValue("")
	m.EndpointSPIFFEID = types.StringValue("")
	if m.Federated.ValueBool() {
		m.BundleEndpointURL = emptyIfNull(read.String("bundle_endpoint_url"))
		m.BundleEndpointProfile = emptyIfNull(read.String("bundle_endpoint_profile"))
		m.EndpointSPIFFEID = emptyIfNull(read.String("endpoint_spiffe_id"))
	}
}

// computedFromRead sets the attributes only Warden knows.
func (m *spiffeTrustDomainModel) computedFromRead(read *configRead) {
	m.Federated = read.Bool("federated")
	m.X509AuthorityCount = read.Int64("x509_authority_count")
	m.JWTAuthorityCount = read.Int64("jwt_authority_count")
}

// writtenDigest is the state of a value Warden returns as the digest of what
// was last written: the state's own value when the digest is its, "" when
// Warden holds none, and otherwise sha256:<digest>, which no configuration
// is, so the plan writes the configured value. Warden hashes the exact
// string (auth/spiffe/spiffe.go sha256Hex), so this does too.
func writtenDigest(state, digest types.String) types.String {
	d := digest.ValueString()
	switch {
	case d == "":
		return types.StringValue("")
	case !state.IsNull() && state.ValueString() != "" && sha256Hex(state.ValueString()) == d:
		return state
	}
	return types.StringValue(digestPrefix + d)
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func emptyIfNull(s types.String) types.String {
	if s.IsNull() {
		return types.StringValue("")
	}
	return s
}

func (r *spiffeTrustDomainResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_spiffe_trust_domain"
}

func (r *spiffeTrustDomainResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	optional := func(description string, validators ...validator.String) schema.StringAttribute {
		return schema.StringAttribute{
			MarkdownDescription: description,
			Optional:            true,
			Computed:            true,
			Default:             stringdefault.StaticString(""),
			Validators:          validators,
		}
	}
	const digestOnly = " Warden returns only its digest: one written outside Terraform reads as `sha256:<digest>`, " +
		"and the plan writes the configured value."
	replaces := []planmodifier.String{stringplanmodifier.RequiresReplace()}
	resp.Schema = schema.Schema{
		MarkdownDescription: "A SPIFFE trust domain of a spiffe mount, and the authorities that sign its SVIDs: " +
			"a workload signs in to the mount with an SVID of one of its trust domains. A static trust domain " +
			"holds the bundle written to it. A federated one fetches its bundle from the trust domain's bundle " +
			"endpoint (SPIFFE Federation): within about a minute of being written, then at the refresh interval " +
			"the bundle sets, 5 minutes when it sets none.\n\n" +
			"Every apply writes the whole trust domain: an attribute left out is cleared. **A write drops a " +
			"federated trust domain's fetched bundle** until the next fetch: until then, its SVIDs are checked " +
			"against the bundle written with it, and none are admitted without one.\n\n" +
			"Warden returns no bundle, only digests of the values last written, which Terraform compares with " +
			"its own: a bundle written outside Terraform shows in the plan, as `sha256:<digest>`. A fetched " +
			"bundle never does.\n\n" +
			"Terraform refuses to create a trust domain that exists: import it instead. Changing `namespace`, " +
			"`mount` or `name` replaces the trust domain.",
		Attributes: map[string]schema.Attribute{
			"namespace": tfutil.NamespaceAttribute(),
			"mount": schema.StringAttribute{
				MarkdownDescription: "The spiffe mount's `path`, with no slash at either end: " +
					"`warden_auth_spiffe.<name>.path`. Changing it replaces the trust domain.",
				Required:      true,
				Validators:    []validator.String{tfutil.MountPath()},
				PlanModifiers: replaces,
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The trust domain's name, such as `prod.example.org`: lower-case letters, " +
					"digits, `.`, `-` and `_`, with no `spiffe://`. Changing it replaces the trust domain.",
				Required:      true,
				Validators:    []validator.String{tfutil.TrustDomainName()},
				PlanModifiers: replaces,
			},
			"bundle_pem": optional("The trust domain's X.509 authorities: CA certificates, in PEM. A static trust " +
				"domain needs this or `bundle_json`. A federated one may have one, which is used until its bundle " +
				"is fetched; `https_spiffe` needs one, to check the endpoint." + digestOnly),
			"bundle_json": optional("A SPIFFE trust bundle, the JWKS document of the trust domain's X.509 and JWT " +
				"authorities: a trust domain whose workloads sign in with JWT-SVIDs needs this. Not with " +
				"`bundle_pem`." + digestOnly),
			"bundle_endpoint_url": optional("The https:// URL a federated trust domain's bundle is fetched from. "+
				"Needs `bundle_endpoint_profile`.", tfutil.HTTPSURL()),
			"bundle_endpoint_profile": optional("How the bundle endpoint is checked, which makes the trust domain "+
				"federated: `https_web`, by its TLS certificate, against `web_pki_ca_pem` or the system's roots, "+
				"or `https_spiffe`, by its X.509-SVID, `endpoint_spiffe_id`, against the bundle. Left out, the "+
				"trust domain is static.", stringvalidator.OneOf(profileWeb, profileSPIFFE)),
			"endpoint_spiffe_id": optional("The SPIFFE ID of the endpoint's X.509-SVID, in this trust domain, such " +
				"as `spiffe://prod.example.org/spire/server`. With `https_spiffe` only, which needs it."),
			"web_pki_ca_pem": optional("The PEM CA certificates the endpoint's TLS certificate must chain to, with " +
				"`https_web` only. Left out, the system's roots." + digestOnly),
			"federated": schema.BoolAttribute{
				MarkdownDescription: "Whether Warden fetches the bundle from an endpoint: `bundle_endpoint_profile` " +
					"is set.",
				Computed: true,
			},
			"x509_authority_count": schema.Int64Attribute{
				MarkdownDescription: "How many X.509 authorities Warden holds for the trust domain: the written " +
					"bundle's, or the last fetched one's.",
				Computed: true,
			},
			"jwt_authority_count": schema.Int64Attribute{
				MarkdownDescription: "How many JWT authorities Warden holds for the trust domain, as " +
					"`x509_authority_count`.",
				Computed: true,
			},
		},
	}
}

func (r *spiffeTrustDomainResource) IdentitySchema(_ context.Context, _ resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = tfutil.IdentitySchema(true, map[string]string{
		"mount": "The spiffe mount's path, with no slash at either end: `spiffe`.",
		"name":  "The trust domain's name: `prod.example.org`.",
	})
}

func (r *spiffeTrustDomainResource) ConfigValidators(context.Context) []resource.ConfigValidator {
	return []resource.ConfigValidator{trustDomainRules{}}
}

func (r *spiffeTrustDomainResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.data = providerData(req.ProviderData, &resp.Diagnostics)
}

func (r *spiffeTrustDomainResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Creating a trust domain")
		return
	}
	var plan spiffeTrustDomainModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := plan.object()
	action := "Creating trust domain " + o.Name
	c, err := r.data.Client(o.Namespace)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	// The write is an upsert: only a read says the trust domain exists.
	_, err = wardenapi.ReadPath(ctx, c, plan.path())
	switch {
	case err == nil:
		diags.AlreadyExists(&resp.Diagnostics, o)
		return
	case !diags.NotFound(err):
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	res, err := wardenapi.WritePath(ctx, c, plan.path(), plan.body())
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}

	resp.Diagnostics.Append(tfutil.SaveCreated(ctx, &resp.State, plan, resp.Identity, plan.identity())...)
	diags.AddWarnings(&resp.Diagnostics, action, res.Warnings)
	if resp.Diagnostics.HasError() {
		return
	}
	if r.readComputed(ctx, c, &resp.Diagnostics, action, &plan) {
		resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
	}
}

// readComputed reads the trust domain just written for the attributes only
// Warden knows. The others are the plan's: Warden holds what was sent.
func (r *spiffeTrustDomainResource) readComputed(ctx context.Context, c *api.Client, out *diag.Diagnostics, action string, m *spiffeTrustDomainModel) bool {
	res, err := wardenapi.ReadPath(ctx, c, m.path())
	if err != nil {
		diags.AddError(out, r.data, action, err)
		return false
	}
	read := &configRead{data: res.Data, action: action}
	m.computedFromRead(read)
	out.Append(read.diags...)
	return !out.HasError()
}

func (r *spiffeTrustDomainResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Reading a trust domain")
		return
	}
	var state spiffeTrustDomainModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := state.object()
	action := "Reading trust domain " + o.Name
	// First: a Read that removes the resource returns the identity too.
	resp.Diagnostics.Append(resp.Identity.Set(ctx, state.identity())...)
	c, err := r.data.Client(o.Namespace)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	// A 404 is the trust domain gone, or its mount.
	res, err := wardenapi.ReadPath(ctx, c, state.path())
	if diags.NotFound(err) || inNamespaceBeingDeleted(ctx, r.data, &resp.Diagnostics, o, err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	logReadWarnings(ctx, action, res.Warnings)
	read := &configRead{data: res.Data, action: action}
	state.fromRead(read)
	resp.Diagnostics.Append(read.diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

func (r *spiffeTrustDomainResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Updating a trust domain")
		return
	}
	var plan spiffeTrustDomainModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := plan.object()
	action := "Updating trust domain " + o.Name
	c, err := r.data.Client(o.Namespace)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	res, err := wardenapi.WritePath(ctx, c, plan.path(), plan.body())
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	diags.AddWarnings(&resp.Diagnostics, action, res.Warnings)
	if !r.readComputed(ctx, c, &resp.Diagnostics, action, &plan) {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, plan.identity())...)
}

func (r *spiffeTrustDomainResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Deleting a trust domain")
		return
	}
	var state spiffeTrustDomainModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	o := state.object()
	action := "Deleting trust domain " + o.Name
	c, err := r.data.Client(o.Namespace)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	// A trust domain already gone, or its mount, is what destroy wanted.
	res, err := wardenapi.DeletePath(ctx, c, state.path())
	if err != nil {
		if !diags.NotFound(err) {
			diags.AddError(&resp.Diagnostics, r.data, action, err)
		}
		return
	}
	diags.AddWarnings(&resp.Diagnostics, action, res.Warnings)
}

// ImportState takes <namespace>//<mount>/<name>, or the identity's three.
// The bundles are not imported: Read gives each its digest, and the first
// apply writes the configured ones.
func (r *spiffeTrustDomainResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	var id spiffeTrustDomainIdentityModel
	if req.ID != "" {
		ns, object, d := spiffeTrustDomainImport.Parse(req.ID)
		resp.Diagnostics.Append(d...)
		if d.HasError() {
			return
		}
		mount, name := cutLast(object, "/")
		id = spiffeTrustDomainIdentityModel{Namespace: types.StringValue(ns),
			Mount: types.StringValue(mount), Name: types.StringValue(name)}
	} else {
		resp.Diagnostics.Append(req.Identity.Get(ctx, &id)...)
		if resp.Diagnostics.HasError() {
			return
		}
	}
	if why := trustDomainImportProblem(ctx, id.Mount, id.Name); why != "" {
		resp.Diagnostics.AddError("Invalid import ID",
			fmt.Sprintf("warden_spiffe_trust_domain imports a trust domain by <namespace>//<mount>/<name>, such as "+
				"%s. %s", spiffeTrustDomainImport.Example, why))
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("namespace"), tfutil.StateNamespace(id.Namespace))...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("mount"), id.Mount)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("name"), id.Name)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, spiffeTrustDomainIdentityModel{
		Namespace: tfutil.IdentityNamespace(id.Namespace), Mount: id.Mount, Name: id.Name,
	})...)
}

// trustDomainImportProblem says why the trust domain name of mount can't be
// imported: "" when it can.
func trustDomainImportProblem(ctx context.Context, mount, name types.String) string {
	if mount.ValueString() == "" {
		return "It names no mount."
	}
	if why := authImportPathProblem(ctx, mount); why != "" {
		return why
	}
	return checkString(ctx, tfutil.TrustDomainName(), name)
}

// cutLast cuts s at its last sep: "" and s when it has none.
func cutLast(s, sep string) (before, after string) {
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return "", s
	}
	return s[:i], s[i+len(sep):]
}

// trustDomainRules checks, offline, what Warden checks across a trust
// domain's attributes (auth/spiffe/paths.go validateTrustDomainConfig).
type trustDomainRules struct{}

func (trustDomainRules) Description(context.Context) string {
	return "a static trust domain needs a bundle; a federated one, an endpoint its profile can check"
}

func (v trustDomainRules) MarkdownDescription(ctx context.Context) string { return v.Description(ctx) }

func (trustDomainRules) ValidateResource(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var m spiffeTrustDomainModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	for _, v := range []types.String{m.BundlePEM, m.BundleJSON, m.BundleEndpointURL, m.BundleEndpointProfile,
		m.EndpointSPIFFEID, m.WebPKICAPEM} {
		if v.IsUnknown() {
			return
		}
	}
	set := func(v types.String) bool { return v.ValueString() != "" }
	refuse := func(attr, summary, detail string) {
		resp.Diagnostics.AddAttributeError(path.Root(attr), summary, detail)
	}
	hasBundle := set(m.BundlePEM) || set(m.BundleJSON)
	if set(m.BundlePEM) && set(m.BundleJSON) {
		refuse("bundle_json", "Two bundles", "Set bundle_pem or bundle_json, not both: Warden refuses a trust "+
			"domain with both.")
	}
	switch m.BundleEndpointProfile.ValueString() {
	case "":
		for attr, v := range map[string]types.String{"bundle_endpoint_url": m.BundleEndpointURL,
			"endpoint_spiffe_id": m.EndpointSPIFFEID, "web_pki_ca_pem": m.WebPKICAPEM} {
			if set(v) {
				refuse(attr, "Profile required", attr+" is a federated trust domain's: set "+
					"bundle_endpoint_profile too, or remove it.")
			}
		}
		if !hasBundle {
			refuse("bundle_pem", "Bundle required", "A static trust domain needs its authorities: set bundle_pem "+
				"or bundle_json. A federated one fetches them: set bundle_endpoint_url and "+
				"bundle_endpoint_profile.")
		}
	case profileWeb:
		trustDomainEndpointRule(m, refuse)
		if set(m.EndpointSPIFFEID) {
			refuse("endpoint_spiffe_id", "Not with https_web", "endpoint_spiffe_id is https_spiffe's: an "+
				"https_web endpoint is checked by its TLS certificate, against web_pki_ca_pem or the system's "+
				"roots.")
		}
	case profileSPIFFE:
		trustDomainEndpointRule(m, refuse)
		if set(m.WebPKICAPEM) {
			refuse("web_pki_ca_pem", "Not with https_spiffe", "web_pki_ca_pem is https_web's: an https_spiffe "+
				"endpoint is checked by its X.509-SVID, against the bundle.")
		}
		if !hasBundle {
			refuse("bundle_pem", "Bundle required", "https_spiffe needs a bundle, bundle_pem or bundle_json, with "+
				"the X.509 authorities that sign the endpoint's SVID.")
		}
		id, name := m.EndpointSPIFFEID.ValueString(), m.Name.ValueString()
		switch {
		case id == "":
			refuse("endpoint_spiffe_id", "SPIFFE ID required", "https_spiffe needs endpoint_spiffe_id, the "+
				"SPIFFE ID of the endpoint's X.509-SVID.")
		case !m.Name.IsUnknown() && id != "spiffe://"+name && !strings.HasPrefix(id, "spiffe://"+name+"/"):
			refuse("endpoint_spiffe_id", "SPIFFE ID of another trust domain", fmt.Sprintf("%q is not in the "+
				"trust domain %s: Warden takes an endpoint of the trust domain only, spiffe://%s/….", id, name, name))
		}
	}
}

// trustDomainEndpointRule: a federated trust domain names its endpoint.
func trustDomainEndpointRule(m spiffeTrustDomainModel, refuse func(attr, summary, detail string)) {
	if m.BundleEndpointURL.ValueString() == "" {
		refuse("bundle_endpoint_url", "Endpoint required", "A federated trust domain needs bundle_endpoint_url, "+
			"the https:// URL its bundle is fetched from.")
	}
}

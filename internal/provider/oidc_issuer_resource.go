package provider

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/WardenGateway/terraform-provider-warden/internal/diags"
	"github.com/WardenGateway/terraform-provider-warden/internal/tfutil"
	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/stephnangue/warden/api"
)

var (
	_ resource.ResourceWithConfigure      = &oidcIssuerResource{}
	_ resource.ResourceWithImportState    = &oidcIssuerResource{}
	_ resource.ResourceWithModifyPlan     = &oidcIssuerResource{}
	_ resource.ResourceWithValidateConfig = &oidcIssuerResource{}
)

// oidcIssuerGlobal says why the OIDC issuer is managed from the root
// namespace.
const oidcIssuerGlobal = "The OIDC issuer is global: one per server, it signs the assertions of every " +
	"namespace, and it is managed from the root."

// oidcIssuerImportID is the import ID: the issuer is the one in no namespace.
const oidcIssuerImportID = "//"

// oidcIssuerRewrite is the private state key a failed write leaves: Warden
// may hold settings it didn't publish, so the next plan writes them again.
const oidcIssuerRewrite = "rewrite"

// Warden's default cache lifetime of the keys (core/oidc_issuer_config.go).
const defaultJWKSCacheTTL = time.Minute

// The publisher's types, and none, which Warden takes for no publisher.
const (
	publisherLocalFile = "local_file"
	publisherHTTPPut   = "http_put"
	publisherS3        = "s3"
	publisherAzureBlob = "azure_blob"
	publisherGCS       = "gcs"
	publisherNone      = "none"
)

// publisherKind is what Warden takes for one type of publisher
// (core/oidc_publisher*.go).
type publisherKind struct {
	// name is the type's name in a sentence: "an s3 publisher".
	name string
	// keys are the publisher keys the type takes, type aside.
	keys []string
	// required are the keys Warden refuses the type without.
	required []string
	// secret is the key Warden takes publisher_secret_wo under, "" for a
	// type with none; secretText names it in a sentence.
	secret, secretText string
	// secretRequired: Warden refuses the type without its secret.
	secretRequired bool
	// paired is the key that names the secret, "" for none. Warden
	// rewrites it when it rotates the secret, and it is sent with the
	// secret.
	paired string
}

var publisherKinds = map[string]publisherKind{
	publisherLocalFile: {
		name: "a local_file publisher", keys: []string{"dir"}, required: []string{"dir"},
	},
	publisherHTTPPut: {
		name: "an http_put publisher", keys: []string{"base_url", "auth_header"}, required: []string{"base_url"},
		secret: "auth_value", secretText: "header value",
	},
	publisherS3: {
		name:     "an s3 publisher",
		keys:     []string{"bucket", "region", "prefix", "endpoint", "access_key_id", "rotation_period"},
		required: []string{"bucket", "region", "access_key_id"},
		secret:   "secret_access_key", secretText: "secret access key", secretRequired: true,
		paired: "access_key_id",
	},
	publisherAzureBlob: {
		name: "an azure_blob publisher",
		keys: []string{"account_name", "container", "prefix", "endpoint", "tenant_id", "client_id", "secret_id",
			"rotation_period"},
		required: []string{"account_name", "container", "tenant_id", "client_id"},
		secret:   "client_secret", secretText: "client secret", secretRequired: true,
		paired: "secret_id",
	},
	publisherGCS: {
		name: "a gcs publisher", keys: []string{"bucket", "prefix", "endpoint", "rotation_period"},
		required: []string{"bucket"},
		secret:   "credentials_json", secretText: "service account key", secretRequired: true,
	},
}

// publisherKeys are the publisher's keys, type aside, in the order the plan
// reports them.
var publisherKeys = []string{
	"dir", "base_url", "auth_header", "bucket", "region", "prefix", "endpoint", "access_key_id", "account_name",
	"container", "tenant_id", "client_id", "secret_id", "rotation_period",
}

// publisherRotation is the key whose value is a duration.
const publisherRotation = "rotation_period"

var publisherAttrTypes = func() map[string]attr.Type {
	t := map[string]attr.Type{"type": types.StringType}
	for _, k := range publisherKeys {
		t[k] = types.StringType
	}
	t[publisherRotation] = tfutil.DurationType{}
	return t
}()

// NewOIDCIssuerResource is the warden_oidc_issuer resource.
func NewOIDCIssuerResource() resource.Resource {
	return &oidcIssuerResource{}
}

type oidcIssuerResource struct {
	data *wardenclient.Data
}

type oidcIssuerModel struct {
	Enabled                  types.Bool      `tfsdk:"enabled"`
	IssuerURL                types.String    `tfsdk:"issuer_url"`
	AssertionTTL             tfutil.Duration `tfsdk:"assertion_ttl"`
	KeyRotationPeriod        tfutil.Duration `tfsdk:"key_rotation_period"`
	JWKSCacheTTL             tfutil.Duration `tfsdk:"jwks_cache_ttl"`
	RetiredKeyGrace          tfutil.Duration `tfsdk:"retired_key_grace"`
	Publisher                types.Object    `tfsdk:"publisher"`
	PublisherSecretWO        types.String    `tfsdk:"publisher_secret_wo"`
	PublisherSecretWOVersion types.Int64     `tfsdk:"publisher_secret_wo_version"`
	Ready                    types.Bool      `tfsdk:"ready"`
}

func (r *oidcIssuerResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_oidc_issuer"
}

func (r *oidcIssuerResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Warden's OIDC issuer, which signs the identity assertions AWS, GCP and Azure " +
			"verify to issue credentials with no stored cloud key. A cloud fetches the issuer's discovery " +
			"document and keys from `<issuer_url>/.well-known/openid-configuration` and `<issuer_url>/oidc/jwks`: " +
			"Warden serves them at its own address, and a publisher copies them where clouds can reach them, " +
			"such as a bucket. " + oidcIssuerGlobal + " This resource needs a provider configuration with no " +
			"namespace.\n\n" +
			"There is one issuer: create writes over the settings Warden holds, so import them first to see " +
			"what a plan changes. Destroy disables the issuer and removes its publisher, secret included. The " +
			"URL and the signing keys stay: enabled again, the issuer signs with the keys clouds already " +
			"trust.\n\n" +
			"With a publisher, each apply that changes the issuer publishes the documents again. When " +
			"publishing fails, so does the apply, but Warden has saved the settings: the next plan writes " +
			"them again.",
		Attributes: map[string]schema.Attribute{
			"enabled": schema.BoolAttribute{
				MarkdownDescription: "Whether the issuer signs assertions and serves its documents. Disabled, " +
					"it keeps its settings and keys. Defaults to `true`.",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(true),
			},
			"issuer_url": schema.StringAttribute{
				MarkdownDescription: "The issuer's URL: the `iss` of each assertion, and where clouds fetch the " +
					"documents from. An `https://` URL, or `http://` on a loopback host for a test, with no " +
					"trailing slash, such as `https://oidc.example.com`. Each cloud's trust names it: changing " +
					"it breaks that trust until the clouds name the new one.",
				Required:   true,
				Validators: []validator.String{tfutil.IssuerURL(), tfutil.NoSurroundingSpace()},
			},
			"assertion_ttl": schema.StringAttribute{
				MarkdownDescription: "How long an assertion is valid, in whole seconds, at least `1m`. It caps " +
					"the assertion lifetime of every credential source. Defaults to `5m`.",
				CustomType: tfutil.DurationType{},
				Optional:   true,
				Computed:   true,
				Default:    stringdefault.StaticString("5m"),
				Validators: []validator.String{tfutil.NotZeroSeconds(), tfutil.DurationBetween(time.Minute, 0)},
			},
			"key_rotation_period": schema.StringAttribute{
				MarkdownDescription: "How often Warden replaces its signing key, in whole seconds, such as " +
					"`720h`, and longer than `jwks_cache_ttl`: each new key is published a cache lifetime " +
					"before it signs. Defaults to `0s`, one key kept.",
				CustomType: tfutil.DurationType{},
				Optional:   true,
				Computed:   true,
				Default:    stringdefault.StaticString("0s"),
				Validators: []validator.String{tfutil.WholeSeconds()},
			},
			"jwks_cache_ttl": schema.StringAttribute{
				MarkdownDescription: "How long a cloud may cache the keys, sent as their `Cache-Control` " +
					"max-age, in whole seconds. Defaults to `1m`.",
				CustomType: tfutil.DurationType{},
				Optional:   true,
				Computed:   true,
				Default:    stringdefault.StaticString("1m"),
				Validators: []validator.String{tfutil.NotZeroSeconds()},
			},
			"retired_key_grace": schema.StringAttribute{
				MarkdownDescription: "How long a replaced key stays published beyond `assertion_ttl`, in whole " +
					"seconds, so that the assertions it signed can still be verified. Defaults to `1h`.",
				CustomType: tfutil.DurationType{},
				Optional:   true,
				Computed:   true,
				Default:    stringdefault.StaticString("1h"),
				Validators: []validator.String{tfutil.NotZeroSeconds()},
			},
			"publisher": schema.SingleNestedAttribute{
				MarkdownDescription: "Where Warden copies the discovery document and the keys, for clouds that " +
					"can't reach Warden. Each type takes the keys below that name it, and the plan refuses " +
					"the others. Left out, Warden serves the documents at its own address only.",
				Optional:   true,
				Attributes: publisherAttributes(),
			},
			"publisher_secret_wo": schema.StringAttribute{
				MarkdownDescription: "The publisher's secret: the `http_put` header's value, the `s3` secret " +
					"access key, the `azure_blob` client secret, or the `gcs` service account key, as JSON. " +
					"`s3`, `azure_blob` and `gcs` need it. Write-only: it is never in the plan or the state, and " +
					"it may be an ephemeral value. It is sent on create, when the publisher's type changes, " +
					"when `access_key_id` or `secret_id` does, and when `publisher_secret_wo_version` does. Left " +
					"out then, Warden keeps the secret it holds, but an `http_put` header is no longer sent.",
				Optional:   true,
				WriteOnly:  true,
				Validators: []validator.String{stringvalidator.LengthAtLeast(1)},
			},
			"publisher_secret_wo_version": schema.Int64Attribute{
				MarkdownDescription: "A number to change to send `publisher_secret_wo` again: Terraform can't " +
					"see a write-only value change.",
				Optional: true,
				Validators: []validator.Int64{
					int64validator.AlsoRequires(path.MatchRoot("publisher_secret_wo")),
				},
			},
			"ready": schema.BoolAttribute{
				MarkdownDescription: "Whether the issuer has a key to sign with.",
				Computed:            true,
			},
		},
	}
}

// publisherAttributes are publisher's attributes: type, and the keys of
// every type, each taken by the types it names.
func publisherAttributes() map[string]schema.Attribute {
	text := func(description string, more ...validator.String) schema.StringAttribute {
		return schema.StringAttribute{
			MarkdownDescription: description,
			Optional:            true,
			Validators: append([]validator.String{stringvalidator.LengthAtLeast(1), tfutil.NoSurroundingSpace()},
				more...),
		}
	}
	return map[string]schema.Attribute{
		"type": schema.StringAttribute{
			MarkdownDescription: "The publisher's type: `local_file`, `http_put`, `s3`, `azure_blob` or `gcs`.",
			Required:            true,
			Validators: []validator.String{stringvalidator.OneOf(publisherLocalFile, publisherHTTPPut, publisherS3,
				publisherAzureBlob, publisherGCS)},
		},
		"dir": text("For `local_file`, which needs it: the directory, on the Warden server, Warden writes the " +
			"documents to, as `.well-known/openid-configuration` and `oidc/jwks`, for a process of yours to " +
			"copy or serve."),
		"base_url": text("For `http_put`, which needs it: the URL Warden PUTs the documents under, as "+
			"`<base_url>/.well-known/openid-configuration` and `<base_url>/oidc/jwks`.", tfutil.WebURL()),
		"auth_header": text("For `http_put`: the header Warden sends `publisher_secret_wo` in, which it needs. " +
			"Defaults to `Authorization`."),
		"bucket": text("For `s3` and `gcs`, which need it: the bucket Warden writes the documents to."),
		"region": text("For `s3`, which needs it: the bucket's region."),
		"prefix": text("For `s3`, `azure_blob` and `gcs`: the path in the bucket or container the documents " +
			"go under, such as `issuer`. Defaults to none: they go at its root."),
		"endpoint": text("For `s3`, `azure_blob` and `gcs`: the storage service's URL, for an S3-compatible "+
			"store, a private endpoint or an emulator. Defaults to the cloud's own. Warden signs in to Azure's "+
			"public cloud only.", tfutil.WebURL()),
		"access_key_id": text("For `s3`, which needs it: the ID of the access key Warden writes with, whose " +
			"secret is `publisher_secret_wo`. Changing it sends the secret again."),
		"account_name": text("For `azure_blob`, which needs it: the storage account."),
		"container":    text("For `azure_blob`, which needs it: the blob container."),
		"tenant_id":    text("For `azure_blob`, which needs it: the tenant of the service principal Warden writes as."),
		"client_id": text("For `azure_blob`, which needs it: the service principal's application (client) ID, " +
			"whose client secret is `publisher_secret_wo`."),
		"secret_id": text("For `azure_blob`: the ID of the client secret, which a rotation deletes once it " +
			"has a new one; without it, the old secret stays until it expires. Changing it sends the secret " +
			"again."),
		publisherRotation: schema.StringAttribute{
			MarkdownDescription: "For `s3`, `azure_blob` and `gcs`: how often Warden replaces the publisher's " +
				"credential with one it creates, as a Go duration of at least `24h`, such as `720h`. Warden " +
				"then holds a secret Terraform doesn't know, and changes `access_key_id` or `secret_id` itself: " +
				"the state keeps the one sent. An `s3` key must be an IAM user's, whose ID starts with `AKIA`. " +
				"Left out, Warden doesn't rotate it.",
			CustomType: tfutil.DurationType{},
			Optional:   true,
			Validators: []validator.String{tfutil.GoDuration(), tfutil.DurationBetween(24*time.Hour, 0)},
		},
	}
}

func (r *oidcIssuerResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.data = providerData(req.ProviderData, &resp.Diagnostics)
}

// publisherAttr is the publisher's attribute k, null when there is no
// publisher.
func publisherAttr(o types.Object, k string) attr.Value {
	if v, ok := o.Attributes()[k]; ok {
		return v
	}
	if k == publisherRotation {
		return tfutil.DurationNull()
	}
	return types.StringNull()
}

// publisherValue is a publisher attribute's text, and whether it is set:
// neither null nor unknown.
func publisherValue(v attr.Value) (string, bool) {
	s, ok := v.(interface{ ValueString() string })
	if !ok || v.IsNull() || v.IsUnknown() {
		return "", false
	}
	return s.ValueString(), true
}

// publisherType is the publisher's type, "" for no publisher, and whether
// it is known.
func publisherType(o types.Object) (string, bool) {
	if o.IsNull() {
		return "", true
	}
	if o.IsUnknown() {
		return "", false
	}
	t := publisherAttr(o, "type")
	v, set := publisherValue(t)
	return v, set || t.IsNull()
}

// durationOf is d's duration, and whether it is set and parses.
func durationOf(d tfutil.Duration) (time.Duration, bool) {
	if d.IsNull() || d.IsUnknown() {
		return 0, false
	}
	v, err := tfutil.ParseDuration(d.ValueString())
	return v, err == nil
}

func (r *oidcIssuerResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var m oidcIssuerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(m.validate()...)
}

// validate refuses what Warden would: a rotation no longer than the keys'
// cache lifetime, and a publisher with keys of another type, without those
// its type needs, or with a secret it can't use.
func (m oidcIssuerModel) validate() diag.Diagnostics {
	var d diag.Diagnostics
	if p, ok := durationOf(m.KeyRotationPeriod); ok && p > 0 && !m.JWKSCacheTTL.IsUnknown() {
		ttl, set := durationOf(m.JWKSCacheTTL)
		if !set {
			ttl = defaultJWKSCacheTTL
		}
		if p <= ttl {
			d.AddAttributeError(path.Root("key_rotation_period"), "Key rotation within the cache lifetime",
				fmt.Sprintf("Warden takes a key_rotation_period longer than jwks_cache_ttl, %s: each new key is "+
					"published a cache lifetime before it signs.", tfutil.FormatDuration(ttl)))
		}
	}

	secret := !m.PublisherSecretWO.IsNull()
	typ, known := publisherType(m.Publisher)
	kind, ok := publisherKinds[typ]
	switch {
	case !known:
		return d
	case typ == "":
		if secret {
			d.AddAttributeError(path.Root("publisher_secret_wo"), "Secret with no publisher",
				"publisher_secret_wo is the publisher's secret, and there is no publisher: set publisher, or "+
					"leave the secret out.")
		}
		return d
	case !ok:
		return d // type's validator says why
	}
	attrs := m.Publisher.Attributes()
	for _, k := range publisherKeys {
		if !attrs[k].IsNull() && !slices.Contains(kind.keys, k) {
			d.AddAttributeError(path.Root("publisher").AtName(k), "Key of another publisher type",
				fmt.Sprintf("%s is not a key of %s, which takes %s.", k, kind.name, andList(kind.keys)))
		}
	}
	for _, k := range kind.required {
		if attrs[k].IsNull() {
			d.AddAttributeError(path.Root("publisher").AtName(k), "Missing publisher key",
				fmt.Sprintf("%s needs %s.", capitalize(kind.name), k))
		}
	}
	switch {
	case kind.secret == "" && secret:
		d.AddAttributeError(path.Root("publisher_secret_wo"), "Secret the publisher can't use",
			capitalize(kind.name)+" takes no secret: leave publisher_secret_wo out.")
	case typ == publisherHTTPPut && !attrs["auth_header"].IsNull() && !secret:
		d.AddAttributeError(path.Root("publisher").AtName("auth_header"), "Header with no value",
			"auth_header names the header Warden sends publisher_secret_wo in, and there is no secret: set "+
				"it, or leave auth_header out.")
	}
	if id, set := publisherValue(attrs["access_key_id"]); typ == publisherS3 && set &&
		!attrs[publisherRotation].IsNull() && !strings.HasPrefix(id, "AKIA") {
		d.AddAttributeError(path.Root("publisher").AtName("access_key_id"), "Key Warden can't rotate",
			"Warden rotates an IAM user's access key only, whose ID starts with AKIA: temporary credentials "+
				"can't create keys. Leave rotation_period out.")
	}
	return d
}

// andList is keys as a sentence: "a, b and c".
func andList(keys []string) string {
	if len(keys) == 1 {
		return keys[0]
	}
	return strings.Join(keys[:len(keys)-1], ", ") + " and " + keys[len(keys)-1]
}

func capitalize(s string) string {
	return strings.ToUpper(s[:1]) + s[1:]
}

// ModifyPlan refuses an issuer from a provider whose namespace isn't the
// root, and a publisher that would be left without its secret. After a
// failed write, it plans the write again.
func (r *oidcIssuerResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return // a destroy: Delete checks
	}
	if !requireRootNamespace(r.data, &resp.Diagnostics, "warden_oidc_issuer", oidcIssuerGlobal) {
		return
	}
	var plan oidcIssuerModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	var secret types.String
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("publisher_secret_wo"), &secret)...)
	var state *oidcIssuerModel
	if !req.State.Raw.IsNull() {
		state = &oidcIssuerModel{}
		resp.Diagnostics.Append(req.State.Get(ctx, state)...)
	}
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(checkSecret(plan, state, secret)...)
	if state == nil {
		return
	}
	rewrite, d := req.Private.GetKey(ctx, oidcIssuerRewrite)
	resp.Diagnostics.Append(d...)
	if len(rewrite) > 0 {
		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("ready"), types.BoolUnknown())...)
		resp.Diagnostics.AddWarning("The OIDC issuer's last write failed",
			"Warden may hold settings it didn't publish: this apply writes them again, which publishes them.")
	}
}

// checkSecret refuses a plan that would send a publisher without the secret
// it needs: a type that needs one, on create or a type change; a new key
// naming the secret, which is sent with it.
func checkSecret(plan oidcIssuerModel, state *oidcIssuerModel, secret types.String) diag.Diagnostics {
	var d diag.Diagnostics
	typ, known := publisherType(plan.Publisher)
	kind, ok := publisherKinds[typ]
	if !secret.IsNull() || !known || !ok {
		return d
	}
	prior := ""
	if state != nil {
		prior, _ = publisherType(state.Publisher)
	}
	switch {
	case kind.secretRequired && prior != typ:
		d.AddAttributeError(path.Root("publisher_secret_wo"), "Missing publisher secret",
			fmt.Sprintf("%s needs its %s: set publisher_secret_wo.", capitalize(kind.name), kind.secretText))
	case kind.paired != "" && state != nil &&
		!publisherAttr(plan.Publisher, kind.paired).Equal(publisherAttr(state.Publisher, kind.paired)):
		d.AddAttributeError(path.Root("publisher").AtName(kind.paired), "Missing publisher secret",
			fmt.Sprintf("A new %s is sent with its %s: set publisher_secret_wo.", kind.paired, kind.secretText))
	}
	return d
}

// sendsSecret reports whether a write sends the publisher's secret, with
// the key naming it: on create, when the type changes, when that key does,
// and when publisher_secret_wo_version does.
func sendsSecret(plan oidcIssuerModel, state *oidcIssuerModel) bool {
	if state == nil {
		return true
	}
	typ, _ := publisherType(plan.Publisher)
	prior, _ := publisherType(state.Publisher)
	if typ != prior || !plan.PublisherSecretWOVersion.Equal(state.PublisherSecretWOVersion) {
		return true
	}
	k := publisherKinds[typ].paired
	return k != "" && !publisherAttr(plan.Publisher, k).Equal(publisherAttr(state.Publisher, k))
}

// input is the body of a write: every setting, and the publisher's keys of
// its type, a key left out sent empty to clear it. The secret and the key
// naming it are sent when send is.
func (m oidcIssuerModel) input(send bool, secret types.String) (*api.OIDCIssuerConfigInput, diag.Diagnostics) {
	var d diag.Diagnostics
	in := &api.OIDCIssuerConfigInput{
		Enabled:   m.Enabled.ValueBoolPointer(),
		IssuerURL: m.IssuerURL.ValueStringPointer(),
		Publisher: publisherInput(m.Publisher, send, secret),
	}
	for _, f := range []struct {
		name string
		v    tfutil.Duration
		to   **time.Duration
	}{
		{"assertion_ttl", m.AssertionTTL, &in.AssertionTTL},
		{"key_rotation_period", m.KeyRotationPeriod, &in.KeyRotationPeriod},
		{"jwks_cache_ttl", m.JWKSCacheTTL, &in.JWKSCacheTTL},
		{"retired_key_grace", m.RetiredKeyGrace, &in.RetiredKeyGrace},
	} {
		v, err := tfutil.ParseDuration(f.v.ValueString())
		if err != nil {
			d.AddAttributeError(path.Root(f.name), "Invalid duration", err.Error())
			continue
		}
		*f.to = &v
	}
	return in, d
}

// publisherInput is the publisher as sent: none for no publisher.
func publisherInput(o types.Object, send bool, secret types.String) map[string]string {
	typ, _ := publisherType(o)
	kind, ok := publisherKinds[typ]
	if !ok {
		return map[string]string{"type": publisherNone}
	}
	out := map[string]string{"type": typ}
	for _, k := range kind.keys {
		if k != kind.paired || send {
			out[k], _ = publisherValue(publisherAttr(o, k))
		}
	}
	if send && kind.secret != "" && !secret.IsNull() {
		out[kind.secret] = secret.ValueString()
	}
	return out
}

// clearsSecret reports whether a write must first clear the secret Warden
// may hold: an http_put publisher's is optional, and with none in the
// configuration, none is sent. Warden keeps a secret when none is sent, and
// only a change of type clears it. The configuration may have dropped a
// secret sent with no version: nothing tells.
func clearsSecret(plan oidcIssuerModel, secret types.String) bool {
	typ, _ := publisherType(plan.Publisher)
	return typ == publisherHTTPPut && secret.IsNull()
}

// fromConfig fills m from the issuer's settings as read. Unconfigured, the
// issuer reads as disabled, with no URL and zero durations.
func (m *oidcIssuerModel) fromConfig(got *api.OIDCIssuerConfig) diag.Diagnostics {
	m.Enabled = types.BoolValue(got.Enabled)
	m.IssuerURL = types.StringValue(got.IssuerURL)
	m.AssertionTTL = tfutil.DurationValue(tfutil.FormatDuration(got.AssertionTTL))
	m.KeyRotationPeriod = tfutil.DurationValue(tfutil.FormatDuration(got.KeyRotationPeriod))
	m.JWKSCacheTTL = tfutil.DurationValue(tfutil.FormatDuration(got.JWKSCacheTTL))
	m.RetiredKeyGrace = tfutil.DurationValue(tfutil.FormatDuration(got.RetiredKeyGrace))
	m.Ready = types.BoolValue(got.Ready)
	var d diag.Diagnostics
	m.Publisher, d = readPublisher(got.Publisher, m.Publisher)
	return d
}

// readPublisher is the publisher as read, its secret masked and left out.
// Once Warden rotates the secret, it changes the key naming it too: prior's
// is kept, the one Terraform sent.
func readPublisher(read map[string]string, prior types.Object) (types.Object, diag.Diagnostics) {
	var d diag.Diagnostics
	typ := read["type"]
	if typ == "" || typ == publisherNone {
		return types.ObjectNull(publisherAttrTypes), d
	}
	kind, ok := publisherKinds[typ]
	if !ok {
		d.AddError("The OIDC issuer's publisher is of type "+typ,
			"This version of the provider manages local_file, http_put, s3, azure_blob and gcs publishers "+
				"only: upgrade it to manage this one.")
		return types.ObjectNull(publisherAttrTypes), d
	}
	attrs := map[string]attr.Value{"type": types.StringValue(typ)}
	for _, k := range publisherKeys {
		v, set := read[k]
		switch {
		case !set || v == "" || !slices.Contains(kind.keys, k):
			attrs[k] = publisherAttr(types.ObjectNull(publisherAttrTypes), k)
		case k == publisherRotation:
			attrs[k] = tfutil.DurationValue(v)
		default:
			attrs[k] = types.StringValue(v)
		}
	}
	if p, _ := publisherType(prior); kind.paired != "" && read[publisherRotation] != "" && p == typ {
		attrs[kind.paired] = publisherAttr(prior, kind.paired)
	}
	o, dd := types.ObjectValue(publisherAttrTypes, attrs)
	d.Append(dd...)
	return o, d
}

// write sends plan, and sets its ready from the answer. state is nil on
// create.
func (r *oidcIssuerResource) write(ctx context.Context, plan *oidcIssuerModel, state *oidcIssuerModel, secret types.String) diag.Diagnostics {
	const action = "Configuring the OIDC issuer"
	send := sendsSecret(*plan, state)
	in, d := plan.input(send, secret)
	if d.HasError() {
		return d
	}
	c, err := r.data.Client("")
	if err != nil {
		diags.AddError(&d, r.data, action, err)
		return d
	}
	if clearsSecret(*plan, secret) {
		reset := &api.OIDCIssuerConfigInput{Publisher: map[string]string{"type": publisherNone}}
		if _, err := c.Sys().WriteOIDCIssuerConfigWithContext(ctx, reset); err != nil {
			diags.AddError(&d, r.data, action, err)
			return d
		}
	}
	out, err := c.Sys().WriteOIDCIssuerConfigWithContext(ctx, in)
	if err != nil {
		diags.AddError(&d, r.data, action, err)
		return d
	}
	plan.Ready = types.BoolValue(out.Ready)
	diags.AddWarnings(&d, action, out.Warnings)
	return d
}

func (r *oidcIssuerResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Configuring the OIDC issuer")
		return
	}
	var plan oidcIssuerModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	// A write-only value is null in the plan: it is read from the config.
	var secret types.String
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("publisher_secret_wo"), &secret)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// A failed write leaves no state: the next apply creates, so writes,
	// again.
	resp.Diagnostics.Append(r.write(ctx, &plan, nil, secret)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *oidcIssuerResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Reading the OIDC issuer")
		return
	}
	var state oidcIssuerModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !requireRootNamespace(r.data, &resp.Diagnostics, "warden_oidc_issuer", oidcIssuerGlobal) {
		return
	}
	const action = "Reading the OIDC issuer"
	c, err := r.data.Client("")
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	got, err := c.Sys().ReadOIDCIssuerConfigWithContext(ctx)
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	resp.Diagnostics.Append(state.fromConfig(got)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

// Update writes the plan. A failed write keeps the prior state, and marks it
// for the next plan to write again: Warden saves the settings before it
// publishes them, so the next read can match the configuration while the
// documents are unpublished.
func (r *oidcIssuerResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Configuring the OIDC issuer")
		return
	}
	var plan, state oidcIssuerModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	var secret types.String
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("publisher_secret_wo"), &secret)...)
	if resp.Diagnostics.HasError() {
		return
	}
	d := r.write(ctx, &plan, &state, secret)
	resp.Diagnostics.Append(d...)
	if d.HasError() {
		resp.Diagnostics.Append(resp.Private.SetKey(ctx, oidcIssuerRewrite, []byte("true"))...)
		return
	}
	resp.Diagnostics.Append(resp.Private.SetKey(ctx, oidcIssuerRewrite, nil)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

// Delete disables the issuer and removes its publisher. Its URL and keys
// stay, so that enabled again, it signs with keys clouds trust.
func (r *oidcIssuerResource) Delete(ctx context.Context, _ resource.DeleteRequest, resp *resource.DeleteResponse) {
	if r.data == nil {
		notConfigured(&resp.Diagnostics, "Disabling the OIDC issuer")
		return
	}
	// A destroy with -refresh=false comes here without a Read: from a child
	// namespace, Warden's refusal would read as a missing grant.
	if !requireRootNamespace(r.data, &resp.Diagnostics, "warden_oidc_issuer", oidcIssuerGlobal) {
		return
	}
	const action = "Disabling the OIDC issuer"
	c, err := r.data.Client("")
	if err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
		return
	}
	disabled := false
	in := &api.OIDCIssuerConfigInput{Enabled: &disabled, Publisher: map[string]string{"type": publisherNone}}
	if _, err := c.Sys().WriteOIDCIssuerConfigWithContext(ctx, in); err != nil {
		diags.AddError(&resp.Diagnostics, r.data, action, err)
	}
}

// ImportState takes //: the issuer is the server's one, in no namespace.
// Read fills the state.
func (r *oidcIssuerResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if !requireRootNamespace(r.data, &resp.Diagnostics, "warden_oidc_issuer", oidcIssuerGlobal) {
		return
	}
	if req.ID != oidcIssuerImportID {
		resp.Diagnostics.AddError("Invalid import ID",
			fmt.Sprintf("The import ID %q can't be used: there is one OIDC issuer, in no namespace. Expected %s.",
				req.ID, oidcIssuerImportID))
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("issuer_url"), types.StringValue(""))...)
}

package provider

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/WardenGateway/terraform-provider-warden/internal/tfutil"
	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/mapvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/defaults"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/objectdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
)

var (
	_ resource.ResourceWithConfigure        = &authMountResource[authOIDCModel, *authOIDCModel]{}
	_ resource.ResourceWithIdentity         = &authMountResource[authOIDCModel, *authOIDCModel]{}
	_ resource.ResourceWithImportState      = &authMountResource[authOIDCModel, *authOIDCModel]{}
	_ resource.ResourceWithConfigValidators = &authMountResource[authOIDCModel, *authOIDCModel]{}

	_ authWriteOnly[*authOIDCModel] = &authOIDCModel{}
)

// The ID token claims every oidc mount publishes under their own names
// (auth/method/oidc/facts.go builtinFacts).
var oidcBuiltinFacts = []string{"sub", "iss", "aud"}

// How the client authenticates at the token endpoint
// (auth/method/oidc/config.go).
const (
	clientAuthSecret = "client_secret"
	clientAuthKeyJWT = "private_key_jwt"
	clientAuthNone   = "none"
)

// The ID token signing algorithms Warden verifies (auth/method/oidc/config.go
// supportedAlgs).
var oidcSigningAlgs = []string{"RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512", "EdDSA"}

// The longest session a mount issues, and the bounds of
// mfa_options.reauthenticate_after (auth/helper/mfa.go).
const (
	maxSessionTTL          = 8 * time.Hour
	minReauthenticateAfter = 5 * time.Minute
)

// sessionFloor is the least a session must have left for the provider to use
// it (architecture, section 5).
const sessionFloor = 5 * time.Minute

// mfaOptionsTypes are mfa_options' attributes.
var mfaOptionsTypes = map[string]attr.Type{
	"require":              types.MapType{ElemType: types.ListType{ElemType: types.StringType}},
	"reauthenticate_after": tfutil.DurationType{},
}

// noMFAOptions is mfa_options unset, as a read gives it: {}.
var noMFAOptions = types.ObjectValueMust(mfaOptionsTypes, map[string]attr.Value{
	"require":              types.MapNull(types.ListType{ElemType: types.StringType}),
	"reauthenticate_after": tfutil.DurationNull(),
})

// NewAuthOIDCResource returns warden_auth_oidc.
func NewAuthOIDCResource() resource.Resource {
	listOf := func(values ...string) defaults.List {
		elems := make([]attr.Value, len(values))
		for i, v := range values {
			elems[i] = types.StringValue(v)
		}
		return listdefault.StaticValue(types.ListValueMust(types.StringType, elems))
	}
	return newAuthMountResource[authOIDCModel](authMethod{
		Type: "oidc",
		Description: "An oidc auth mount: people sign in with `warden login` through an OpenID Connect identity " +
			"provider, and get a session. The mount admits people only.\n\n" +
			"Every config write fetches the identity provider's discovery document from `oidc_discovery_url`: a " +
			"provider Warden can't reach fails the apply, and one that publishes another issuer is refused.",
		FactsSources: "A source is an ID token claim, or a JSON Pointer into nested claims, starting with `/`: " +
			"`{ preferred_username = \"username\" }` publishes the claim `preferred_username` as the fact `username`.",
		Attributes: map[string]schema.Attribute{
			"alias_name_source": authAliasNameSource("sub",
				"`sub`, `iss`, `aud`, or a fact `facts` publishes, for an identity provider whose `sub` differs "+
					"from one application to the next"),
			"oidc_discovery_url": schema.StringAttribute{
				MarkdownDescription: "The identity provider's issuer, under which `/.well-known/openid-configuration` " +
					"is its discovery document, such as `https://login.example.com`. ID tokens must carry it as `iss`.",
				Required:   true,
				Validators: []validator.String{tfutil.WebURL()},
			},
			"oidc_discovery_ca_pem": schema.StringAttribute{
				MarkdownDescription: "PEM CA certificates that verify the identity provider's TLS certificate, when " +
					"a public CA doesn't. Left out, the system's roots.",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"client_id": schema.StringAttribute{
				MarkdownDescription: "Warden's client ID at the identity provider. ID tokens must carry it as `aud`.",
				Required:            true,
				Validators:          []validator.String{stringvalidator.LengthAtLeast(1)},
			},
			"client_auth": schema.StringAttribute{
				MarkdownDescription: "How Warden authenticates at the identity provider's token endpoint: " +
					"`client_secret`, with `client_secret_wo`; `private_key_jwt`, with `private_key_wo`; or `none`, a " +
					"public client. Defaults to `client_secret`. Changing it removes the other's secret or key from " +
					"Warden.",
				Optional:   true,
				Computed:   true,
				Default:    stringdefault.StaticString(clientAuthSecret),
				Validators: []validator.String{stringvalidator.OneOf(clientAuthSecret, clientAuthKeyJWT, clientAuthNone)},
			},
			"client_secret_wo": schema.StringAttribute{
				MarkdownDescription: "The client secret, for `client_auth = \"client_secret\"`, which needs one. " +
					"Write-only: it is never in the plan or the state, and it may be an ephemeral value. It is sent " +
					"on create, again when `client_secret_wo_version` changes, and when `client_auth` changes to " +
					"`client_secret`. Warden never returns it.",
				Optional:  true,
				WriteOnly: true,
			},
			"client_secret_wo_version": schema.Int64Attribute{
				MarkdownDescription: "A number to change to send `client_secret_wo` again: Terraform can't see a " +
					"write-only value change. Without it, the secret is sent on create, and not after an import.",
				Optional:   true,
				Validators: []validator.Int64{int64validator.AlsoRequires(path.MatchRoot("client_secret_wo"))},
			},
			"private_key_wo": schema.StringAttribute{
				MarkdownDescription: "The PEM RSA private key the client signs its assertions with, for " +
					"`client_auth = \"private_key_jwt\"`, which needs one. Write-only, and sent, as " +
					"`client_secret_wo`, with `private_key_wo_version`.",
				Optional:  true,
				WriteOnly: true,
			},
			"private_key_wo_version": schema.Int64Attribute{
				MarkdownDescription: "A number to change to send `private_key_wo` again. Without it, the key is " +
					"sent on create, and not after an import.",
				Optional:   true,
				Validators: []validator.Int64{int64validator.AlsoRequires(path.MatchRoot("private_key_wo"))},
			},
			"client_certificate": schema.StringAttribute{
				MarkdownDescription: "The PEM certificate of `private_key_wo`, with `private_key_jwt` only, for an " +
					"identity provider that knows the key by its certificate: its SHA-256 thumbprint is sent as the " +
					"assertion's `x5t#S256`.",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"client_assertion_kid": schema.StringAttribute{
				MarkdownDescription: "The key ID the identity provider knows `private_key_wo` by, sent as the " +
					"assertion's `kid`.",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"supported_algs": schema.ListAttribute{
				MarkdownDescription: "The algorithms an ID token may be signed with: " + backtickList(oidcSigningAlgs) +
					". Defaults to `[\"RS256\"]`.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     listOf("RS256"),
				Validators: []validator.List{
					listvalidator.SizeAtLeast(1),
					listvalidator.ValueStringsAre(stringvalidator.OneOf(oidcSigningAlgs...)),
				},
			},
			"allowed_redirect_uris": schema.ListAttribute{
				MarkdownDescription: "The redirect URIs a sign-in may use, matched exactly. A loopback one " +
					"(`localhost`, `127.0.0.1`, `::1`) matches on any port: `http://localhost/oidc/callback` allows " +
					"`warden login`'s.",
				ElementType: types.StringType,
				Required:    true,
				Validators: []validator.List{
					listvalidator.SizeAtLeast(1),
					listvalidator.ValueStringsAre(tfutil.WebURL()),
				},
			},
			"scopes": schema.ListAttribute{
				MarkdownDescription: "The scopes a sign-in asks for, `openid` among them. Defaults to " +
					"`[\"openid\", \"profile\"]`.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     listOf("openid", "profile"),
				Validators: []validator.List{
					listvalidator.SizeAtLeast(1),
					listvalidator.ValueStringsAre(tfutil.NotBlank(), tfutil.NoSurroundingSpace()),
				},
			},
			"session_ttl": schema.StringAttribute{
				MarkdownDescription: "How long a session lasts, in whole seconds, at most `8h`: it can't be revoked " +
					"before. Defaults to `1h`. The provider needs more than 5 minutes left on a session, so a mount " +
					"whose sessions last 5 minutes or less can't sign Terraform in.",
				CustomType: tfutil.DurationType{},
				Optional:   true,
				Computed:   true,
				Default:    stringdefault.StaticString("1h"),
				Validators: []validator.String{
					tfutil.NotZeroSeconds(), tfutil.DurationBetween(0, maxSessionTTL), sessionFloorWarning{},
				},
			},
			"dpop_enabled": schema.BoolAttribute{
				MarkdownDescription: "Whether each session is bound to a key the `warden` CLI holds, proven on " +
					"every request (DPoP). Off, a session is a bearer token. Applies from the next sign-in. Defaults " +
					"to `true`.",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(true),
			},
			"mfa_options": schema.SingleNestedAttribute{
				MarkdownDescription: "What every sign-in must meet, checked at sign-in and on every request, so a " +
					"change applies to sessions already issued. Left out, nothing.",
				Optional: true,
				Computed: true,
				Default:  objectdefault.StaticValue(noMFAOptions),
				Attributes: map[string]schema.Attribute{
					"require": schema.MapAttribute{
						MarkdownDescription: "Facts the ID token must hold, as a group rule's: a fact the mount " +
							"publishes, to the values it accepts, any one of them. Every fact must match. The " +
							"identity provider is asked for them at sign-in.",
						ElementType: types.ListType{ElemType: types.StringType},
						Optional:    true,
						Validators: []validator.Map{
							mapvalidator.SizeAtLeast(1),
							mapvalidator.ValueListsAre(listvalidator.SizeAtLeast(1),
								listvalidator.ValueStringsAre(stringvalidator.LengthAtLeast(1))),
						},
					},
					"reauthenticate_after": schema.StringAttribute{
						MarkdownDescription: "How long after the person signed in at the identity provider a session " +
							"ends, from `5m` to `8h`. Each sign-in then asks for a new one.",
						CustomType: tfutil.DurationType{},
						Optional:   true,
						Validators: []validator.String{tfutil.DurationBetween(minReauthenticateAfter, maxSessionTTL)},
					},
				},
			},
		},
		ConfigValidators: []resource.ConfigValidator{oidcRules{}},
	})
}

type authOIDCModel struct {
	authMountModel
	AliasNameSource       types.String    `tfsdk:"alias_name_source"`
	OIDCDiscoveryURL      types.String    `tfsdk:"oidc_discovery_url"`
	OIDCDiscoveryCAPEM    types.String    `tfsdk:"oidc_discovery_ca_pem"`
	ClientID              types.String    `tfsdk:"client_id"`
	ClientAuth            types.String    `tfsdk:"client_auth"`
	ClientSecretWO        types.String    `tfsdk:"client_secret_wo"`
	ClientSecretWOVersion types.Int64     `tfsdk:"client_secret_wo_version"`
	PrivateKeyWO          types.String    `tfsdk:"private_key_wo"`
	PrivateKeyWOVersion   types.Int64     `tfsdk:"private_key_wo_version"`
	ClientCertificate     types.String    `tfsdk:"client_certificate"`
	ClientAssertionKID    types.String    `tfsdk:"client_assertion_kid"`
	SupportedAlgs         types.List      `tfsdk:"supported_algs"`
	AllowedRedirectURIs   types.List      `tfsdk:"allowed_redirect_uris"`
	Scopes                types.List      `tfsdk:"scopes"`
	SessionTTL            tfutil.Duration `tfsdk:"session_ttl"`
	DPoPEnabled           types.Bool      `tfsdk:"dpop_enabled"`
	MFAOptions            types.Object    `tfsdk:"mfa_options"`
}

type mfaOptionsModel struct {
	Require             types.Map       `tfsdk:"require"`
	ReauthenticateAfter tfutil.Duration `tfsdk:"reauthenticate_after"`
}

// config never sends entity_kind: an oidc mount admits people only, and
// Warden refuses any other kind.
func (m *authOIDCModel) config(ctx context.Context) (map[string]any, diag.Diagnostics) {
	var d diag.Diagnostics
	list := func(l types.List) []string {
		out, ld := stringList(ctx, l)
		d.Append(ld...)
		return out
	}
	mfa, md := mfaOptionsConfig(ctx, m.MFAOptions)
	d.Append(md...)
	return map[string]any{
		"alias_name_source":     m.AliasNameSource.ValueString(),
		"oidc_discovery_url":    m.OIDCDiscoveryURL.ValueString(),
		"oidc_discovery_ca_pem": m.OIDCDiscoveryCAPEM.ValueString(),
		"client_id":             m.ClientID.ValueString(),
		"client_auth":           m.ClientAuth.ValueString(),
		"client_certificate":    m.ClientCertificate.ValueString(),
		"client_assertion_kid":  m.ClientAssertionKID.ValueString(),
		"supported_algs":        list(m.SupportedAlgs),
		"allowed_redirect_uris": list(m.AllowedRedirectURIs),
		"scopes":                list(m.Scopes),
		"session_ttl":           m.SessionTTL.ValueString(),
		"dpop_enabled":          m.DPoPEnabled.ValueBool(),
		"mfa_options":           mfa,
	}, d
}

// mfaOptionsConfig is mfa_options as a write takes it: {} when unset, which
// clears it. A null is a 400 (auth/helper/mfa.go ParseMFAOptions).
func mfaOptionsConfig(ctx context.Context, o types.Object) (map[string]any, diag.Diagnostics) {
	out := map[string]any{}
	if o.IsNull() || o.IsUnknown() {
		return out, nil
	}
	var v mfaOptionsModel
	d := o.As(ctx, &v, basetypes.ObjectAsOptions{})
	if d.HasError() {
		return out, d
	}
	if !v.Require.IsNull() && !v.Require.IsUnknown() {
		var require map[string][]string
		d.Append(v.Require.ElementsAs(ctx, &require, false)...)
		out["require"] = require
	}
	if !v.ReauthenticateAfter.IsNull() && !v.ReauthenticateAfter.IsUnknown() {
		out["reauthenticate_after"] = v.ReauthenticateAfter.ValueString()
	}
	return out, d
}

// writeOnly sends each secret as writeOnlySecret says, and each one
// configured when client_auth changes: Warden then drops the stored secret
// and key unless the write sends them (auth/method/oidc/path_config.go). The
// read never shows them, so Read leaves the pairs as they are.
func (m *authOIDCModel) writeOnly(cfg map[string]any, config, prior *authOIDCModel) {
	authChanged := prior != nil && !m.ClientAuth.Equal(prior.ClientAuth)
	priorVersion := func(v func(*authOIDCModel) types.Int64) types.Int64 {
		if prior == nil {
			return types.Int64Null()
		}
		return v(prior)
	}
	for _, s := range []struct {
		key                   string
		value                 types.String
		version, priorVersion types.Int64
	}{
		{"client_secret", config.ClientSecretWO, config.ClientSecretWOVersion,
			priorVersion(func(p *authOIDCModel) types.Int64 { return p.ClientSecretWOVersion })},
		{"private_key", config.PrivateKeyWO, config.PrivateKeyWOVersion,
			priorVersion(func(p *authOIDCModel) types.Int64 { return p.PrivateKeyWOVersion })},
	} {
		if authChanged && !s.value.IsNull() {
			cfg[s.key] = s.value.ValueString()
			continue
		}
		if v, ok := writeOnlySecret(s.value, s.version, s.priorVersion, prior == nil); ok {
			cfg[s.key] = v
		}
	}
}

func (m *authOIDCModel) fromConfig(ctx context.Context, read *configRead) {
	m.AliasNameSource = read.String("alias_name_source")
	m.OIDCDiscoveryURL = read.String("oidc_discovery_url")
	m.OIDCDiscoveryCAPEM = read.String("oidc_discovery_ca_pem")
	m.ClientID = read.String("client_id")
	m.ClientAuth = read.String("client_auth")
	m.ClientCertificate = read.String("client_certificate")
	m.ClientAssertionKID = read.String("client_assertion_kid")
	m.SessionTTL = read.Duration("session_ttl")
	m.DPoPEnabled = read.Bool("dpop_enabled")
	for _, l := range []struct {
		dst *types.List
		key string
	}{
		{&m.SupportedAlgs, "supported_algs"},
		{&m.AllowedRedirectURIs, "allowed_redirect_uris"},
		{&m.Scopes, "scopes"},
	} {
		var d diag.Diagnostics
		*l.dst, d = tfutil.StringList(ctx, *l.dst, read.List(l.key))
		read.diags.Append(d...)
	}
	m.MFAOptions = mfaOptionsRead(read)
}

// mfaOptionsRead is mfa_options from a read, which gives {} when it is
// unset: an object with neither attribute. A mount never configured lacks
// the key: null, so the plan writes the config.
func mfaOptionsRead(read *configRead) types.Object {
	if _, ok := read.data["mfa_options"]; !ok {
		return types.ObjectNull(mfaOptionsTypes)
	}
	o := read.Map("mfa_options")
	require := types.MapNull(types.ListType{ElemType: types.StringType})
	if raw, ok := o["require"]; ok {
		facts, isMap := raw.(map[string]any)
		if !isMap {
			read.unexpected("mfa_options.require", raw, "a map of lists of strings")
			return types.ObjectNull(mfaOptionsTypes)
		}
		elems := make(map[string]attr.Value, len(facts))
		for name, values := range facts {
			sub := &configRead{data: map[string]any{name: values}, action: read.action}
			list, d := types.ListValueFrom(context.Background(), types.StringType, sub.List(name))
			read.diags.Append(sub.diags...)
			read.diags.Append(d...)
			elems[name] = list
		}
		var d diag.Diagnostics
		require, d = types.MapValue(types.ListType{ElemType: types.StringType}, elems)
		read.diags.Append(d...)
	}
	sub := &configRead{data: o, action: read.action}
	reauth := sub.Duration("reauthenticate_after")
	read.diags.Append(sub.diags...)
	return types.ObjectValueMust(mfaOptionsTypes, map[string]attr.Value{
		"require":              require,
		"reauthenticate_after": reauth,
	})
}

// sessionFloorWarning warns of a session_ttl the provider can't use: it
// refuses a session with sessionFloor or less left.
type sessionFloorWarning struct{}

func (sessionFloorWarning) Description(context.Context) string {
	return "warns when sessions last " + tfutil.FormatDuration(sessionFloor) + " or less"
}

func (v sessionFloorWarning) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (sessionFloorWarning) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	d, err := tfutil.ParseDuration(req.ConfigValue.ValueString())
	if err != nil || d <= 0 || d > sessionFloor {
		return
	}
	resp.Diagnostics.AddAttributeWarning(req.Path, "Sessions too short for Terraform",
		fmt.Sprintf("A session from this mount lasts %s. The Warden provider needs more than %s left on a "+
			"session, so Terraform can't sign in with one from this mount.", req.ConfigValue.ValueString(),
			tfutil.FormatDuration(sessionFloor)))
}

// oidcRules checks, offline, what Warden checks across attributes.
type oidcRules struct{}

func (oidcRules) Description(context.Context) string {
	return "client_auth's secret or key, the facts the alias and mfa_options name, and the openid scope"
}

func (v oidcRules) MarkdownDescription(ctx context.Context) string { return v.Description(ctx) }

func (oidcRules) ValidateResource(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var m authOIDCModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	oidcClientAuthRule(&m, &resp.Diagnostics)
	oidcFactsRule(ctx, &m, &resp.Diagnostics)
	if !m.Scopes.IsNull() && !m.Scopes.IsUnknown() {
		var scopes []types.String
		resp.Diagnostics.Append(m.Scopes.ElementsAs(ctx, &scopes, false)...)
		if !slices.ContainsFunc(scopes, func(s types.String) bool { return s.IsUnknown() || s.ValueString() == "openid" }) {
			resp.Diagnostics.AddAttributeError(path.Root("scopes"), "openid scope required",
				"scopes must include \"openid\": without it, the identity provider issues no ID token.")
		}
	}
}

// oidcClientAuthRule: client_auth has the secret or key it needs, and none it
// would not use (auth/method/oidc/config.go checkClientAuth). client_auth
// left out is client_secret.
func oidcClientAuthRule(m *authOIDCModel, out *diag.Diagnostics) {
	for _, v := range []types.String{m.ClientAuth, m.ClientSecretWO, m.PrivateKeyWO, m.ClientCertificate} {
		if v.IsUnknown() {
			return
		}
	}
	auth := m.ClientAuth.ValueString()
	if auth == "" {
		auth = clientAuthSecret
	}
	set := map[string]bool{
		"client_secret_wo":   m.ClientSecretWO.ValueString() != "",
		"private_key_wo":     m.PrivateKeyWO.ValueString() != "",
		"client_certificate": m.ClientCertificate.ValueString() != "",
	}
	needs, uses := map[string]string{
		clientAuthSecret: "client_secret_wo",
		clientAuthKeyJWT: "private_key_wo",
	}, map[string][]string{
		clientAuthSecret: {"client_secret_wo"},
		clientAuthKeyJWT: {"private_key_wo", "client_certificate"},
	}
	if need := needs[auth]; need != "" && !set[need] {
		out.AddAttributeError(path.Root(need), "Missing "+need,
			fmt.Sprintf("client_auth %q needs %s: Warden refuses the config without it.", auth, need))
	}
	for _, attribute := range []string{"client_secret_wo", "private_key_wo", "client_certificate"} {
		if set[attribute] && !slices.Contains(uses[auth], attribute) {
			out.AddAttributeError(path.Root(attribute), "Not with client_auth "+auth,
				fmt.Sprintf("%s is not used with client_auth %q, and Warden refuses it: remove it, or set "+
					"client_auth to the one that uses it.", attribute, auth))
		}
	}
}

// oidcFactsRule: alias_name_source and the facts mfa_options requires name
// facts the mount publishes (auth/helper/facts.go, auth/helper/mfa.go).
func oidcFactsRule(ctx context.Context, m *authOIDCModel, out *diag.Diagnostics) {
	published, ok := publishedFacts(oidcBuiltinFacts, m.Facts)
	if !ok {
		return
	}
	notPublished := func(p path.Path, name string) {
		out.AddAttributeError(p, "Fact not published",
			fmt.Sprintf("%q is not a fact this mount publishes: %s. Publish it with facts first.", name,
				strings.Join(published, ", ")))
	}
	if alias := m.AliasNameSource.ValueString(); alias != "" && !slices.Contains(published, alias) {
		notPublished(path.Root("alias_name_source"), alias)
	}
	if m.MFAOptions.IsNull() || m.MFAOptions.IsUnknown() {
		return
	}
	var mfa mfaOptionsModel
	out.Append(m.MFAOptions.As(ctx, &mfa, basetypes.ObjectAsOptions{UnhandledUnknownAsEmpty: true})...)
	names := make([]string, 0, len(mfa.Require.Elements()))
	for name := range mfa.Require.Elements() {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if !slices.Contains(published, name) {
			notPublished(path.Root("mfa_options").AtName("require").AtMapKey(name), name)
		}
	}
}

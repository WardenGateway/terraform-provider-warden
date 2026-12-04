package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/WardenGateway/terraform-provider-warden/internal/tfutil"
	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var (
	_ resource.ResourceWithConfigure        = &authMountResource[authJWTModel, *authJWTModel]{}
	_ resource.ResourceWithIdentity         = &authMountResource[authJWTModel, *authJWTModel]{}
	_ resource.ResourceWithImportState      = &authMountResource[authJWTModel, *authJWTModel]{}
	_ resource.ResourceWithConfigValidators = &authMountResource[authJWTModel, *authJWTModel]{}
)

// The claims every jwt mount publishes as facts under their own names
// (auth/method/jwt/facts.go jwtBuiltinFacts).
var jwtBuiltinFacts = []string{"sub", "iss", "aud"}

// NewAuthJWTResource returns warden_auth_jwt.
func NewAuthJWTResource() resource.Resource {
	emptyList := listdefault.StaticValue(types.ListValueMust(types.StringType, []attr.Value{}))
	return newAuthMountResource[authJWTModel](authMethod{
		Type: "jwt",
		Description: "A jwt auth mount: callers sign in with a JWT signed by an issuer Warden trusts, such as a " +
			"CI system's OIDC token.\n\n" +
			"Warden takes the issuer's keys from exactly one of `oidc_discovery_url`, `jwks_url` and " +
			"`jwt_validation_pubkeys`. With either URL, it fetches the keys at every config write: an issuer it " +
			"can't reach fails the apply.",
		FactsSources: "A source is a claim name, or a JSON Pointer into nested claims, starting with `/`: " +
			"`{ repository_owner = \"owner\" }` publishes the claim `repository_owner` as the fact `owner`.",
		Attributes: map[string]schema.Attribute{
			"entity_kind": authEntityKind(),
			"alias_name_source": authAliasNameSource("sub",
				"`sub`, `iss`, `aud` or a fact `facts` publishes"),
			"oidc_discovery_url": schema.StringAttribute{
				MarkdownDescription: "The issuer's URL, under which `/.well-known/openid-configuration` names its " +
					"keys, such as `https://token.actions.githubusercontent.com`.",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"oidc_discovery_ca_pem": schema.StringAttribute{
				MarkdownDescription: "PEM CA certificates that verify `oidc_discovery_url`'s TLS certificate, when " +
					"the system's don't.",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"jwks_url": schema.StringAttribute{
				MarkdownDescription: "The URL of the issuer's keys, a JWKS, such as " +
					"`https://token.actions.githubusercontent.com/.well-known/jwks`.",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"jwks_ca_pem": schema.StringAttribute{
				MarkdownDescription: "PEM CA certificates that verify `jwks_url`'s TLS certificate, when the " +
					"system's don't.",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"jwt_validation_pubkeys": schema.ListAttribute{
				MarkdownDescription: "PEM public keys, RSA or ECDSA, that verify tokens with no fetch: for an " +
					"issuer Warden can't reach. Warden stores each key without the spaces and newlines around it, " +
					"and they are compared so: `[file(\"key.pem\")]` keeps its last newline. After an import, the " +
					"first plan may add it back, which changes nothing in Warden.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     emptyList,
				Validators:  []validator.List{listvalidator.ValueStringsAre(tfutil.NotBlank())},
			},
			"bound_issuer": schema.StringAttribute{
				MarkdownDescription: "The `iss` a token must carry. Left out, any.",
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString(""),
			},
			"bound_subject": schema.StringAttribute{
				MarkdownDescription: "The `sub` a token must carry. Left out, any.",
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString(""),
			},
			"bound_audiences": schema.ListAttribute{
				MarkdownDescription: "The audiences a token must carry one of. Required when `entity_kind` is " +
					"`agent`: without it, a token the issuer minted for any other service would be admitted.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     emptyList,
				Validators: []validator.List{listvalidator.ValueStringsAre(
					tfutil.NotBlank(), tfutil.NoSurroundingSpace())},
			},
			"bound_claims": schema.StringAttribute{
				MarkdownDescription: "Claims a token must carry, as a JSON object written with `jsonencode`: " +
					"`jsonencode({ repository = \"acme/api\", ref = \"refs/heads/main\" })`. A value matches a " +
					"claim of its own type only: `true` a boolean claim, `\"true\"` a string one, `1` a number. " +
					"Each value is a string, a number or a boolean: a list or an object would match no token. " +
					"Left out, none.",
				Optional:   true,
				Validators: []validator.String{tfutil.ClaimsObject()},
			},
			"user_claim": schema.StringAttribute{
				MarkdownDescription: "The claim that names the caller. Defaults to `sub`.",
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString("sub"),
				Validators:          []validator.String{stringvalidator.LengthAtLeast(1)},
			},
			"token_ttl": schema.StringAttribute{
				MarkdownDescription: "How long a ticket issued by the mount lasts, in whole seconds, such as `15m`. " +
					"Defaults to `1h`.",
				CustomType: tfutil.DurationType{},
				Optional:   true,
				Computed:   true,
				Default:    stringdefault.StaticString("1h"),
				Validators: []validator.String{tfutil.NotZeroSeconds()},
			},
			"max_age": schema.StringAttribute{
				MarkdownDescription: "The oldest a token may be when it is presented, from its `iat`, in whole " +
					"seconds, such as `10m`: an older token, or one without `iat`, is refused. Defaults to `0s`, " +
					"no limit.",
				CustomType: tfutil.DurationType{},
				Optional:   true,
				Computed:   true,
				Default:    stringdefault.StaticString("0s"),
				Validators: []validator.String{tfutil.WholeSeconds()},
			},
		},
		ConfigValidators: []resource.ConfigValidator{jwtRules{}},
	})
}

type authJWTModel struct {
	authMountModel
	EntityKind           types.String    `tfsdk:"entity_kind"`
	AliasNameSource      types.String    `tfsdk:"alias_name_source"`
	OIDCDiscoveryURL     types.String    `tfsdk:"oidc_discovery_url"`
	OIDCDiscoveryCAPEM   types.String    `tfsdk:"oidc_discovery_ca_pem"`
	JWKSURL              types.String    `tfsdk:"jwks_url"`
	JWKSCAPEM            types.String    `tfsdk:"jwks_ca_pem"`
	JWTValidationPubkeys types.List      `tfsdk:"jwt_validation_pubkeys"`
	BoundIssuer          types.String    `tfsdk:"bound_issuer"`
	BoundSubject         types.String    `tfsdk:"bound_subject"`
	BoundAudiences       types.List      `tfsdk:"bound_audiences"`
	BoundClaims          types.String    `tfsdk:"bound_claims"`
	UserClaim            types.String    `tfsdk:"user_claim"`
	TokenTTL             tfutil.Duration `tfsdk:"token_ttl"`
	MaxAge               tfutil.Duration `tfsdk:"max_age"`
}

func (m *authJWTModel) config(ctx context.Context) (map[string]any, diag.Diagnostics) {
	var d diag.Diagnostics
	pubkeys, ld := stringList(ctx, m.JWTValidationPubkeys)
	d.Append(ld...)
	audiences, ld := stringList(ctx, m.BoundAudiences)
	d.Append(ld...)
	// Sent empty, not left out: left out, Warden keeps the claims it has.
	claims := map[string]any{}
	if s := m.BoundClaims.ValueString(); s != "" {
		if err := json.Unmarshal([]byte(s), &claims); err != nil {
			d.AddAttributeError(path.Root("bound_claims"), "Invalid claims", "bound_claims is not a JSON object: "+
				err.Error()+".")
		}
	}
	return map[string]any{
		"entity_kind":            m.EntityKind.ValueString(),
		"alias_name_source":      m.AliasNameSource.ValueString(),
		"oidc_discovery_url":     m.OIDCDiscoveryURL.ValueString(),
		"oidc_discovery_ca_pem":  m.OIDCDiscoveryCAPEM.ValueString(),
		"jwks_url":               m.JWKSURL.ValueString(),
		"jwks_ca_pem":            m.JWKSCAPEM.ValueString(),
		"jwt_validation_pubkeys": pubkeys,
		"bound_issuer":           m.BoundIssuer.ValueString(),
		"bound_subject":          m.BoundSubject.ValueString(),
		"bound_audiences":        audiences,
		"bound_claims":           claims,
		"user_claim":             m.UserClaim.ValueString(),
		"token_ttl":              m.TokenTTL.ValueString(),
		"max_age":                m.MaxAge.ValueString(),
	}, d
}

func (m *authJWTModel) fromConfig(ctx context.Context, read *configRead) {
	m.EntityKind = read.String("entity_kind")
	m.AliasNameSource = read.String("alias_name_source")
	m.OIDCDiscoveryURL = read.String("oidc_discovery_url")
	m.OIDCDiscoveryCAPEM = read.String("oidc_discovery_ca_pem")
	m.JWKSURL = read.String("jwks_url")
	m.JWKSCAPEM = read.String("jwks_ca_pem")
	m.BoundIssuer = read.String("bound_issuer")
	m.BoundSubject = read.String("bound_subject")
	m.UserClaim = read.String("user_claim")
	m.TokenTTL = read.Duration("token_ttl")
	m.MaxAge = read.Duration("max_age")
	var d diag.Diagnostics
	m.JWTValidationPubkeys, d = tfutil.StringList(ctx, m.JWTValidationPubkeys, read.List("jwt_validation_pubkeys"))
	read.diags.Append(d...)
	m.BoundAudiences, d = tfutil.StringList(ctx, m.BoundAudiences, read.List("bound_audiences"))
	read.diags.Append(d...)
	m.BoundClaims = claimsRead(m.BoundClaims, read.Map("bound_claims"))
}

// claimsRead is bound_claims as Read keeps it, given the state's and the
// claims Warden returned: the state's spelling when they mean the same,
// null when Warden has none and the state none either, and Warden's claims
// as JSON otherwise.
func claimsRead(prior types.String, claims map[string]any) types.String {
	if claims == nil {
		claims = map[string]any{}
	}
	if !prior.IsNull() && !prior.IsUnknown() && tfutil.SameJSON(prior.ValueString(), claims) {
		return prior
	}
	if len(claims) == 0 {
		return types.StringNull()
	}
	raw, err := json.Marshal(claims)
	if err != nil {
		// A map Warden decoded from JSON always encodes again.
		return types.StringValue(fmt.Sprint(claims))
	}
	return types.StringValue(string(raw))
}

// jwtRules checks, offline, what the server checks across attributes:
// exactly one key source; audiences on a mount that admits agents; an alias
// that is a fact the mount publishes.
type jwtRules struct{}

func (jwtRules) Description(context.Context) string {
	return "exactly one key source; bound_audiences for agents; alias_name_source a published fact"
}

func (v jwtRules) MarkdownDescription(ctx context.Context) string { return v.Description(ctx) }

func (jwtRules) ValidateResource(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var m authJWTModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	jwtKeySourceRule(&m, &resp.Diagnostics)
	jwtAudiencesRule(&m, &resp.Diagnostics)
	jwtAliasRule(&m, &resp.Diagnostics)
}

// jwtKeySourceRule: exactly one of oidc_discovery_url, jwks_url and
// jwt_validation_pubkeys, "" and [] being none
// (auth/method/jwt/backend.go buildJWTConfig). An unknown one could be
// either, so only two set for sure are refused then.
func jwtKeySourceRule(m *authJWTModel, out *diag.Diagnostics) {
	var set []string
	unknown := false
	source := func(name string, isUnknown, isSet bool) {
		switch {
		case isUnknown:
			unknown = true
		case isSet:
			set = append(set, name)
		}
	}
	source("oidc_discovery_url", m.OIDCDiscoveryURL.IsUnknown(), m.OIDCDiscoveryURL.ValueString() != "")
	source("jwks_url", m.JWKSURL.IsUnknown(), m.JWKSURL.ValueString() != "")
	source("jwt_validation_pubkeys", m.JWTValidationPubkeys.IsUnknown(), len(m.JWTValidationPubkeys.Elements()) > 0)
	switch {
	case len(set) > 1:
		out.AddAttributeError(path.Root(set[1]), "More than one key source",
			fmt.Sprintf("%s are both set. Warden takes the keys that verify tokens from exactly one of "+
				"oidc_discovery_url, jwks_url and jwt_validation_pubkeys: keep one.", strings.Join(set, " and ")))
	case len(set) == 0 && !unknown:
		out.AddError("No key source", "Set exactly one of oidc_discovery_url, jwks_url and "+
			"jwt_validation_pubkeys: where Warden takes the keys that verify tokens.")
	}
}

// jwtAudiencesRule: a mount that admits agents binds an audience
// (auth/helper/admit.go RequireAgentAudiences). entity_kind left out is
// agent.
func jwtAudiencesRule(m *authJWTModel, out *diag.Diagnostics) {
	if m.EntityKind.IsUnknown() || m.EntityKind.ValueString() == "human" || m.BoundAudiences.IsUnknown() {
		return
	}
	if len(m.BoundAudiences.Elements()) == 0 {
		out.AddAttributeError(path.Root("bound_audiences"), "Audiences required",
			"A mount that admits agents, as entity_kind \"agent\" (the default) does, needs bound_audiences: the "+
				"audiences tokens for Warden carry. Without them, a token the issuer minted for any other service "+
				"would be admitted. Set bound_audiences, or entity_kind = \"human\" for a mount that admits users.")
	}
}

// jwtAliasRule: alias_name_source names a fact the mount publishes, a
// built-in claim or a value of facts (auth/helper/facts.go aliasSource).
func jwtAliasRule(m *authJWTModel, out *diag.Diagnostics) {
	alias := m.AliasNameSource
	if alias.IsNull() || alias.IsUnknown() || alias.ValueString() == "" ||
		slices.Contains(jwtBuiltinFacts, alias.ValueString()) || m.Facts.IsUnknown() {
		return
	}
	published := slices.Clone(jwtBuiltinFacts)
	for _, v := range m.Facts.Elements() {
		s, ok := v.(types.String)
		if !ok || s.IsUnknown() {
			return
		}
		published = append(published, s.ValueString())
	}
	if !slices.Contains(published, alias.ValueString()) {
		slices.Sort(published)
		out.AddAttributeError(path.Root("alias_name_source"), "Invalid alias_name_source",
			fmt.Sprintf("%q is not a fact this mount publishes: %s. Publish it with facts first.",
				alias.ValueString(), strings.Join(published, ", ")))
	}
}

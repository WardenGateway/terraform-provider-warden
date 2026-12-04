package provider

import (
	"context"

	"github.com/WardenGateway/terraform-provider-warden/internal/tfutil"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var (
	_ resource.ResourceWithConfigure        = &authMountResource[authCertModel, *authCertModel]{}
	_ resource.ResourceWithIdentity         = &authMountResource[authCertModel, *authCertModel]{}
	_ resource.ResourceWithImportState      = &authMountResource[authCertModel, *authCertModel]{}
	_ resource.ResourceWithConfigValidators = &authMountResource[authCertModel, *authCertModel]{}
)

// The certificate fields a cert mount takes its principal and its alias
// from (auth/method/cert/backend.go validPrincipalClaims, facts.go
// certAliasPolicy).
var certIdentityFields = []string{"cn", "dns_san", "email_san", "uri_san", "serial"}

// NewAuthCertResource returns warden_auth_cert.
func NewAuthCertResource() resource.Resource {
	return newAuthMountResource[authCertModel](authMethod{
		Type: "cert",
		Description: "A cert auth mount: callers sign in with a client certificate that chains to one of " +
			"`trusted_ca_pem`'s CAs (mutual TLS).",
		FactsSources: "A source is a field of the certificate: `cn`, `serial`, `ou`, `org`, `dns_san`, " +
			"`email_san`, `uri_san` or `ca`, the SHA-256 fingerprint of each CA it chains to. " +
			"`{ ou = \"team\" }` publishes the certificate's OU as the fact `team`.",
		Attributes: map[string]schema.Attribute{
			"entity_kind":       authEntityKind(),
			"alias_name_source": authAliasNameSource("cn", backtickList(certIdentityFields), certIdentityFields...),
			"trusted_ca_pem": schema.StringAttribute{
				MarkdownDescription: "The PEM certificates of the CAs a client certificate must chain to, one or " +
					"more. With more than one, Warden warns when the alias is the common name: two CAs can issue " +
					"the same one. Left out, none, and no certificate is accepted.",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"principal_claim": schema.StringAttribute{
				MarkdownDescription: "The field of the certificate that names the caller: " +
					backtickList(certIdentityFields) + ". Defaults to `cn`.",
				Optional:   true,
				Computed:   true,
				Default:    stringdefault.StaticString("cn"),
				Validators: []validator.String{stringvalidator.OneOf(certIdentityFields...)},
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
			"revocation_mode": schema.StringAttribute{
				MarkdownDescription: "How a certificate's revocation is checked at sign-in: `none`, `crl`, `ocsp` " +
					"or `best_effort`. Left out, it isn't, as with `none`.",
				Optional:   true,
				Computed:   true,
				Default:    stringdefault.StaticString(""),
				Validators: []validator.String{stringvalidator.OneOf("none", "crl", "ocsp", "best_effort")},
			},
			"crl_cache_ttl": schema.StringAttribute{
				MarkdownDescription: "How long a fetched CRL is kept, as a Go duration such as `30m`: no days, no " +
					"plain number of seconds. Left out, 1 hour.",
				Optional:   true,
				Computed:   true,
				Default:    stringdefault.StaticString(""),
				Validators: []validator.String{tfutil.GoDuration()},
			},
			"ocsp_timeout": schema.StringAttribute{
				MarkdownDescription: "How long an OCSP request may take, as a Go duration such as `3s`. Left out, " +
					"5 seconds.",
				Optional:   true,
				Computed:   true,
				Default:    stringdefault.StaticString(""),
				Validators: []validator.String{tfutil.GoDuration()},
			},
		},
	})
}

type authCertModel struct {
	authMountModel
	EntityKind      types.String    `tfsdk:"entity_kind"`
	AliasNameSource types.String    `tfsdk:"alias_name_source"`
	TrustedCAPEM    types.String    `tfsdk:"trusted_ca_pem"`
	PrincipalClaim  types.String    `tfsdk:"principal_claim"`
	TokenTTL        tfutil.Duration `tfsdk:"token_ttl"`
	RevocationMode  types.String    `tfsdk:"revocation_mode"`
	CRLCacheTTL     types.String    `tfsdk:"crl_cache_ttl"`
	OCSPTimeout     types.String    `tfsdk:"ocsp_timeout"`
}

// config is authModel's: a method with list attributes returns the
// diagnostics of their conversion; this one has none.
func (m *authCertModel) config(context.Context) (map[string]any, diag.Diagnostics) { //nolint:unparam // authModel's signature
	return map[string]any{
		"entity_kind":       m.EntityKind.ValueString(),
		"alias_name_source": m.AliasNameSource.ValueString(),
		"trusted_ca_pem":    m.TrustedCAPEM.ValueString(),
		"principal_claim":   m.PrincipalClaim.ValueString(),
		"token_ttl":         m.TokenTTL.ValueString(),
		"revocation_mode":   m.RevocationMode.ValueString(),
		"crl_cache_ttl":     m.CRLCacheTTL.ValueString(),
		"ocsp_timeout":      m.OCSPTimeout.ValueString(),
	}, nil
}

func (m *authCertModel) fromConfig(_ context.Context, read *configRead) {
	m.EntityKind = read.String("entity_kind")
	m.AliasNameSource = read.String("alias_name_source")
	m.TrustedCAPEM = read.String("trusted_ca_pem")
	m.PrincipalClaim = read.String("principal_claim")
	m.TokenTTL = read.Duration("token_ttl")
	m.RevocationMode = read.String("revocation_mode")
	m.CRLCacheTTL = read.String("crl_cache_ttl")
	m.OCSPTimeout = read.String("ocsp_timeout")
}

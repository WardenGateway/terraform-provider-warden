package provider

import (
	"context"

	"github.com/WardenGateway/terraform-provider-warden/internal/tfutil"
	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var (
	_ resource.ResourceWithConfigure        = &authMountResource[authSPIFFEModel, *authSPIFFEModel]{}
	_ resource.ResourceWithIdentity         = &authMountResource[authSPIFFEModel, *authSPIFFEModel]{}
	_ resource.ResourceWithImportState      = &authMountResource[authSPIFFEModel, *authSPIFFEModel]{}
	_ resource.ResourceWithConfigValidators = &authMountResource[authSPIFFEModel, *authSPIFFEModel]{}
)

// NewAuthSPIFFEResource returns warden_auth_spiffe.
func NewAuthSPIFFEResource() resource.Resource {
	return newAuthMountResource[authSPIFFEModel](authMethod{
		Type: "spiffe",
		Description: "A spiffe auth mount: workloads sign in with an SVID, an X.509-SVID in the TLS handshake or a " +
			"JWT-SVID, issued in one of the mount's trust domains: `warden_spiffe_trust_domain`. A native " +
			"identity's alias is always the SVID's SPIFFE ID, so the mount has no `alias_name_source`.",
		FactsSources: "A source is a field of the SVID: `spiffe_id`, `trust_domain`, `path`, the SPIFFE ID's " +
			"path, `svid`, `x509` or `jwt`, or `aud`, a JWT-SVID's audiences. `{ path = \"workload\" }` publishes " +
			"the SPIFFE ID's path as the fact `workload`.",
		Attributes: map[string]schema.Attribute{
			"entity_kind": authEntityKind(),
			"token_ttl": schema.StringAttribute{
				MarkdownDescription: "How long a ticket issued by the mount lasts, in whole seconds, such as `15m`, " +
					"and never past the SVID's expiry. Defaults to `1h`.",
				CustomType: tfutil.DurationType{},
				Optional:   true,
				Computed:   true,
				Default:    stringdefault.StaticString("1h"),
				Validators: []validator.String{tfutil.NotZeroSeconds()},
			},
			"max_age": schema.StringAttribute{
				MarkdownDescription: "The oldest a JWT-SVID may be when it is presented, from its `iat`, in whole " +
					"seconds, such as `10m`: an older one, or one without `iat`, is refused. X.509-SVIDs carry no " +
					"issue time and are not checked. Defaults to `0s`, no limit.",
				CustomType: tfutil.DurationType{},
				Optional:   true,
				Computed:   true,
				Default:    stringdefault.StaticString("0s"),
				Validators: []validator.String{tfutil.WholeSeconds()},
			},
			"bound_audiences": schema.ListAttribute{
				MarkdownDescription: "The audiences a JWT-SVID must carry one of. Required when `entity_kind` is " +
					"`agent`, even on a mount whose workloads sign in with X.509-SVIDs only, which carry none.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     listdefault.StaticValue(types.ListValueMust(types.StringType, []attr.Value{})),
				Validators: []validator.List{listvalidator.ValueStringsAre(
					tfutil.NotBlank(), tfutil.NoSurroundingSpace())},
			},
		},
		ConfigValidators: []resource.ConfigValidator{spiffeAudiencesRule{}},
	})
}

type authSPIFFEModel struct {
	authMountModel
	EntityKind     types.String    `tfsdk:"entity_kind"`
	TokenTTL       tfutil.Duration `tfsdk:"token_ttl"`
	MaxAge         tfutil.Duration `tfsdk:"max_age"`
	BoundAudiences types.List      `tfsdk:"bound_audiences"`
}

// config never sends alias_name_source: Warden refuses it on a spiffe mount,
// whatever its value (auth/helper/facts.go, a fixed AliasPolicy).
func (m *authSPIFFEModel) config(ctx context.Context) (map[string]any, diag.Diagnostics) {
	audiences, d := stringList(ctx, m.BoundAudiences)
	return map[string]any{
		"entity_kind":     m.EntityKind.ValueString(),
		"token_ttl":       m.TokenTTL.ValueString(),
		"max_age":         m.MaxAge.ValueString(),
		"bound_audiences": audiences,
	}, d
}

func (m *authSPIFFEModel) fromConfig(ctx context.Context, read *configRead) {
	m.EntityKind = read.String("entity_kind")
	m.TokenTTL = read.Duration("token_ttl")
	m.MaxAge = read.Duration("max_age")
	var d diag.Diagnostics
	m.BoundAudiences, d = tfutil.StringList(ctx, m.BoundAudiences, read.List("bound_audiences"))
	read.diags.Append(d...)
}

// spiffeAudiencesRule is agentAudiencesRule, for JWT-SVIDs.
type spiffeAudiencesRule struct{}

func (spiffeAudiencesRule) Description(context.Context) string {
	return "bound_audiences is required when entity_kind is agent"
}

func (v spiffeAudiencesRule) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (spiffeAudiencesRule) ValidateResource(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var m authSPIFFEModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	agentAudiencesRule(m.EntityKind, m.BoundAudiences, "the audiences JWT-SVIDs for Warden carry. Without them, a "+
		"JWT-SVID minted for any other service would be admitted. Warden requires them on a mount whose "+
		"workloads sign in with X.509-SVIDs only, too.", &resp.Diagnostics)
}

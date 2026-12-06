package provider

import (
	"context"

	"github.com/WardenGateway/terraform-provider-warden/internal/tfutil"
	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var (
	_ resource.ResourceWithConfigure        = &authMountResource[authKubernetesModel, *authKubernetesModel]{}
	_ resource.ResourceWithIdentity         = &authMountResource[authKubernetesModel, *authKubernetesModel]{}
	_ resource.ResourceWithImportState      = &authMountResource[authKubernetesModel, *authKubernetesModel]{}
	_ resource.ResourceWithConfigValidators = &authMountResource[authKubernetesModel, *authKubernetesModel]{}

	_ authWriteOnly[*authKubernetesModel] = &authKubernetesModel{}
)

// NewAuthKubernetesResource returns warden_auth_kubernetes.
func NewAuthKubernetesResource() resource.Resource {
	return newAuthMountResource[authKubernetesModel](authMethod{
		Type: "kubernetes",
		Description: "A kubernetes auth mount: workloads sign in with their service account token, which Warden " +
			"checks with the cluster's TokenReview API at each sign-in. Writing the config makes no call to the " +
			"cluster.",
		FactsSources: "A source is a field of the TokenReview: `service_account_namespace`, " +
			"`service_account_name`, `service_account_uid`, `username`, `groups` or `aud`. " +
			"`{ service_account_namespace = \"team\" }` publishes the service account's namespace as the fact " +
			"`team`.",
		Attributes: map[string]schema.Attribute{
			"entity_kind": authEntityKind(),
			"alias_name_source": authAliasNameSource("username",
				"`username`, `system:serviceaccount:<namespace>:<name>`, which a service account made again "+
					"under the same name keeps, or `service_account_uid`, which it doesn't",
				"username", "service_account_uid"),
			"kubernetes_host": schema.StringAttribute{
				MarkdownDescription: "The cluster's API server, such as `https://10.0.0.1:6443`.",
				Required:            true,
				Validators:          []validator.String{stringvalidator.LengthAtLeast(1)},
			},
			"kubernetes_ca_cert": schema.StringAttribute{
				MarkdownDescription: "The PEM CA certificates that verify the API server's TLS certificate. " +
					"Required unless `tls_skip_verify` is `true`.",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"token_reviewer_jwt_wo": schema.StringAttribute{
				MarkdownDescription: "A service account token Warden calls TokenReview with. Write-only: it is " +
					"never in the plan or the state, and it may be an ephemeral value. It is sent on create, and " +
					"again when `token_reviewer_jwt_wo_version` changes. Left out, each workload's own token " +
					"reviews itself: its service account needs `system:auth-delegator`, and the token must also be " +
					"valid for the Kubernetes API, which refuses one made only for Warden. To remove the token, " +
					"remove both arguments.",
				Optional:  true,
				WriteOnly: true,
			},
			"token_reviewer_jwt_wo_version": schema.Int64Attribute{
				MarkdownDescription: "A number to change to send `token_reviewer_jwt_wo` again: Terraform can't " +
					"see a write-only value change. Without it, the token is sent once, on create, and not after an " +
					"import.",
				Optional: true,
				Validators: []validator.Int64{
					int64validator.AlsoRequires(path.MatchRoot("token_reviewer_jwt_wo")),
				},
			},
			"tls_skip_verify": schema.BoolAttribute{
				MarkdownDescription: "Whether TokenReview calls skip verifying the API server's TLS certificate. " +
					"For a test cluster only. Defaults to `false`.",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
			"issuer": schema.StringAttribute{
				MarkdownDescription: "The `iss` a workload token must carry, checked before the TokenReview call. " +
					"Left out, any.",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
			},
			"disable_iss_validation": schema.BoolAttribute{
				MarkdownDescription: "Whether `issuer` is ignored. Defaults to `false`.",
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(false),
			},
			"token_ttl": schema.StringAttribute{
				MarkdownDescription: "How long a ticket issued by the mount lasts, in whole seconds, such as `15m`, " +
					"and never past the workload token's expiry. Defaults to `1h`.",
				CustomType: tfutil.DurationType{},
				Optional:   true,
				Computed:   true,
				Default:    stringdefault.StaticString("1h"),
				Validators: []validator.String{tfutil.NotZeroSeconds()},
			},
			"max_age": schema.StringAttribute{
				MarkdownDescription: "The oldest a workload token may be when it is presented, from its `iat`, in " +
					"whole seconds, such as `10m`: an older token, or one without `iat`, is refused. Defaults to " +
					"`0s`, no limit.",
				CustomType: tfutil.DurationType{},
				Optional:   true,
				Computed:   true,
				Default:    stringdefault.StaticString("0s"),
				Validators: []validator.String{tfutil.WholeSeconds()},
			},
			"bound_audiences": schema.ListAttribute{
				MarkdownDescription: "The audiences a workload token must carry one of, which TokenReview checks. " +
					"Left out, TokenReview checks the API server's own audience, and Warden warns at every write.",
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     listdefault.StaticValue(types.ListValueMust(types.StringType, []attr.Value{})),
				Validators: []validator.List{listvalidator.ValueStringsAre(
					tfutil.NotBlank(), tfutil.NoSurroundingSpace())},
			},
		},
		ConfigValidators: []resource.ConfigValidator{kubernetesCARule{}},
	})
}

type authKubernetesModel struct {
	authMountModel
	EntityKind                types.String    `tfsdk:"entity_kind"`
	AliasNameSource           types.String    `tfsdk:"alias_name_source"`
	KubernetesHost            types.String    `tfsdk:"kubernetes_host"`
	KubernetesCACert          types.String    `tfsdk:"kubernetes_ca_cert"`
	TokenReviewerJWTWO        types.String    `tfsdk:"token_reviewer_jwt_wo"`
	TokenReviewerJWTWOVersion types.Int64     `tfsdk:"token_reviewer_jwt_wo_version"`
	TLSSkipVerify             types.Bool      `tfsdk:"tls_skip_verify"`
	Issuer                    types.String    `tfsdk:"issuer"`
	DisableIssValidation      types.Bool      `tfsdk:"disable_iss_validation"`
	TokenTTL                  tfutil.Duration `tfsdk:"token_ttl"`
	MaxAge                    tfutil.Duration `tfsdk:"max_age"`
	BoundAudiences            types.List      `tfsdk:"bound_audiences"`
}

func (m *authKubernetesModel) config(ctx context.Context) (map[string]any, diag.Diagnostics) {
	audiences, d := stringList(ctx, m.BoundAudiences)
	return map[string]any{
		"entity_kind":            m.EntityKind.ValueString(),
		"alias_name_source":      m.AliasNameSource.ValueString(),
		"kubernetes_host":        m.KubernetesHost.ValueString(),
		"kubernetes_ca_cert":     m.KubernetesCACert.ValueString(),
		"tls_skip_verify":        m.TLSSkipVerify.ValueBool(),
		"issuer":                 m.Issuer.ValueString(),
		"disable_iss_validation": m.DisableIssValidation.ValueBool(),
		"token_ttl":              m.TokenTTL.ValueString(),
		"max_age":                m.MaxAge.ValueString(),
		"bound_audiences":        audiences,
	}, d
}

// writeOnly sends token_reviewer_jwt as writeOnlySecret says. The read shows
// a mask for it, never the token, so Read leaves the pair as it is.
func (m *authKubernetesModel) writeOnly(cfg map[string]any, config, prior *authKubernetesModel) {
	priorVersion := types.Int64Null()
	if prior != nil {
		priorVersion = prior.TokenReviewerJWTWOVersion
	}
	if v, ok := writeOnlySecret(config.TokenReviewerJWTWO, config.TokenReviewerJWTWOVersion, priorVersion, prior == nil); ok {
		cfg["token_reviewer_jwt"] = v
	}
}

func (m *authKubernetesModel) fromConfig(ctx context.Context, read *configRead) {
	m.EntityKind = read.String("entity_kind")
	m.AliasNameSource = read.String("alias_name_source")
	m.KubernetesHost = read.String("kubernetes_host")
	m.KubernetesCACert = read.String("kubernetes_ca_cert")
	m.TLSSkipVerify = read.Bool("tls_skip_verify")
	m.Issuer = read.String("issuer")
	m.DisableIssValidation = read.Bool("disable_iss_validation")
	m.TokenTTL = read.Duration("token_ttl")
	m.MaxAge = read.Duration("max_age")
	var d diag.Diagnostics
	m.BoundAudiences, d = tfutil.StringList(ctx, m.BoundAudiences, read.List("bound_audiences"))
	read.diags.Append(d...)
}

// kubernetesCARule: kubernetes_ca_cert unless tls_skip_verify
// (auth/method/kubernetes/backend.go buildConfig).
type kubernetesCARule struct{}

func (kubernetesCARule) Description(context.Context) string {
	return "kubernetes_ca_cert is required unless tls_skip_verify is true"
}

func (v kubernetesCARule) MarkdownDescription(ctx context.Context) string { return v.Description(ctx) }

func (kubernetesCARule) ValidateResource(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var ca types.String
	var skip types.Bool
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("kubernetes_ca_cert"), &ca)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("tls_skip_verify"), &skip)...)
	if resp.Diagnostics.HasError() || ca.IsUnknown() || skip.IsUnknown() {
		return
	}
	if ca.ValueString() == "" && !skip.ValueBool() {
		resp.Diagnostics.AddAttributeError(path.Root("kubernetes_ca_cert"), "CA certificate required",
			"Set kubernetes_ca_cert to the CA certificates of the cluster's API server: Warden verifies its TLS "+
				"certificate at each TokenReview call. tls_skip_verify = true skips that, on a test cluster only.")
	}
}

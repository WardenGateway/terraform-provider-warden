package provider

import (
	"context"
	"regexp"

	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// jwtModel is the provider block's jwt.
type jwtModel struct {
	TokenFile types.String `tfsdk:"token_file"`
	TokenEnv  types.String `tfsdk:"token_env"`
}

// jwtAttribute has no attribute for the token itself: a value in the
// configuration can end up in a plan file. Nor does it name a CI system.
func jwtAttribute() schema.Attribute {
	return schema.SingleNestedAttribute{
		MarkdownDescription: "Sign in with a JWT instead of a `warden login` session: a pipeline's ID token, a " +
			"Kubernetes service-account token or a JWT-SVID. The provider presents it on every request. " +
			"`token_file` or `token_env` names where it is. With neither, `jwt = {}`, a variable says: " +
			"`WARDEN_TOKEN` holds it, or `WARDEN_ACTIONS_ID_TOKEN_AUDIENCE` makes the provider request the job's ID " +
			"token in GitHub or Forgejo Actions, for the audience it holds, and renew it during the run. The second " +
			"beside any other source is an error.",
		Optional: true,
		Attributes: map[string]schema.Attribute{
			"token_file": schema.StringAttribute{
				MarkdownDescription: "The path of a file that holds the JWT, best given as an absolute path. The " +
					"provider reads it again during the run, so a token the platform replaces is followed.",
				Optional: true,
				Validators: []validator.String{
					tokenPlace{},
					stringvalidator.ConflictsWith(path.MatchRelative().AtParent().AtName("token_env")),
				},
			},
			"token_env": schema.StringAttribute{
				MarkdownDescription: "The name of the environment variable that holds the JWT, such as " +
					"`TFC_WORKLOAD_IDENTITY_TOKEN`: the name, not the token. It is read once, so the token must " +
					"outlast the run.",
				Optional:   true,
				Validators: []validator.String{tokenPlace{variable: true}},
			},
		},
	}
}

var variableNameRegex = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// tokenPlace checks a value that says where the JWT is: not empty, not the
// JWT itself, and a variable's name when it must be one. It never prints the
// value, which may be the token.
type tokenPlace struct{ variable bool }

func (v tokenPlace) Description(context.Context) string {
	if v.variable {
		return "must be the name of an environment variable"
	}
	return "must be the path of a file"
}

func (v tokenPlace) MarkdownDescription(ctx context.Context) string { return v.Description(ctx) }

func (v tokenPlace) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	attr, place := "jwt."+lastStep(req.Path), "the path of the file that holds the JWT"
	if v.variable {
		place = "the name of the environment variable that holds the JWT"
	}
	value := req.ConfigValue.ValueString()
	_, notJWT := wardenclient.ParseJWT(value)
	switch {
	case value == "":
		resp.Diagnostics.AddAttributeError(req.Path, "Empty "+attr,
			attr+" is empty. It takes "+place+". To take the JWT from WARDEN_TOKEN, leave it out or make it null.")
	case notJWT == nil:
		resp.Diagnostics.AddAttributeError(req.Path, "A JWT in "+attr,
			attr+" holds a JWT. It takes "+place+", never the JWT itself: a token in the configuration can end up "+
				"in a plan file.")
	case v.variable && !variableNameRegex.MatchString(value):
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid "+attr,
			attr+" takes "+place+": letters, digits and underscores, such as TFC_WORKLOAD_IDENTITY_TOKEN.")
	}
}

// lastStep is the name of the attribute at p.
func lastStep(p path.Path) string {
	step, _ := p.Steps().LastStep()
	if name, ok := step.(path.PathStepAttributeName); ok {
		return string(name)
	}
	return p.String()
}

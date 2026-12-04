package tfutil

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// MountPathFrom plans a mount's mount_path from its path attribute, as the
// rest of Warden names the mount: prefix, the path, a trailing slash. An auth
// mount at "ci" is "auth/ci/". The value is known at plan time, so whatever
// refers to it is planned with it.
func MountPathFrom(prefix string) planmodifier.String {
	return mountPathFrom{prefix: prefix}
}

type mountPathFrom struct{ prefix string }

func (m mountPathFrom) Description(context.Context) string {
	return "mount_path is " + m.prefix + "<path>/"
}

func (m mountPathFrom) MarkdownDescription(ctx context.Context) string { return m.Description(ctx) }

func (m mountPathFrom) PlanModifyString(ctx context.Context, req planmodifier.StringRequest, resp *planmodifier.StringResponse) {
	var p types.String
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("path"), &p)...)
	if p.IsNull() || p.IsUnknown() {
		return
	}
	resp.PlanValue = types.StringValue(m.prefix + p.ValueString() + "/")
}

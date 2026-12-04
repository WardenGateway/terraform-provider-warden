package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// checkString runs v on s, as a configuration's value, and returns why it
// refused it: "" when it didn't. An import ID is checked with the
// attribute's own validator this way, so import and plan refuse the same.
func checkString(ctx context.Context, v validator.String, s types.String) string {
	var resp validator.StringResponse
	v.ValidateString(ctx, validator.StringRequest{Path: path.Root("import"), ConfigValue: s}, &resp)
	for _, d := range resp.Diagnostics.Errors() {
		return d.Detail()
	}
	return ""
}

package tfutil

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// SaveCreated saves the state of an object the creating call has just made,
// before anything else can fail: the read-back, the server's warnings, a
// second call. An error after it then taints the resource instead of losing
// it, and the error shown is the real one.
//
// model is the plan, with what the creating call returned (an accessor, an
// id) and what the provider computes itself (a mount_path) filled in. Every
// value still unknown is saved as null: Terraform and OpenTofu refuse an
// unknown value in the state an apply returns, with or without errors, and
// save it as null anyway. identity, when the resource has one, is set from
// identityModel.
func SaveCreated(ctx context.Context, state *tfsdk.State, model any, identity *tfsdk.ResourceIdentity, identityModel any) diag.Diagnostics {
	var diags diag.Diagnostics
	diags.Append(state.Set(ctx, model)...)
	if diags.HasError() {
		return diags
	}
	raw, err := tftypes.Transform(state.Raw, func(_ *tftypes.AttributePath, v tftypes.Value) (tftypes.Value, error) {
		if !v.IsKnown() {
			return tftypes.NewValue(v.Type(), nil), nil
		}
		return v, nil
	})
	if err != nil {
		diags.AddError("Saving the created object", "The state could not be saved: "+err.Error()+
			". This is a provider bug.")
		return diags
	}
	state.Raw = raw
	if identity != nil && identityModel != nil {
		diags.Append(identity.Set(ctx, identityModel)...)
	}
	return diags
}

package tfutil

import (
	"context"
	"maps"
	"slices"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// StringList is what Read keeps for a list of strings whose default is the
// empty list, given what the server returned. Warden trims every element of
// a list it is sent and returns an empty list as null, so read is compared
// with prior by meaning: element by element, trimmed, an absent list equal to
// an empty one. When they agree, prior keeps the configuration's spelling
// (file("key.pem") keeps its last newline). When they don't, the state takes
// the server's value, and the plan shows the drift. A null prior, as after an
// import, takes the server's value, the empty list included.
func StringList(ctx context.Context, prior types.List, read []string) (types.List, diag.Diagnostics) {
	if !prior.IsNull() && !prior.IsUnknown() {
		var p []string
		if diags := prior.ElementsAs(ctx, &p, false); diags.HasError() {
			return prior, diags
		}
		if sameTrimmed(p, read) {
			return prior, nil
		}
	}
	if read == nil {
		read = []string{}
	}
	return types.ListValueFrom(ctx, types.StringType, read)
}

func sameTrimmed(a, b []string) bool {
	return slices.EqualFunc(a, b, func(x, y string) bool {
		return strings.TrimSpace(x) == strings.TrimSpace(y)
	})
}

// StringMap is StringList for a map of strings: an absent map equals an
// empty one, and anything else is compared key by key.
func StringMap(ctx context.Context, prior types.Map, read map[string]string) (types.Map, diag.Diagnostics) {
	if !prior.IsNull() && !prior.IsUnknown() {
		var p map[string]string
		if diags := prior.ElementsAs(ctx, &p, false); diags.HasError() {
			return prior, diags
		}
		if maps.Equal(p, read) {
			return prior, nil
		}
	}
	if read == nil {
		read = map[string]string{}
	}
	return types.MapValueFrom(ctx, types.StringType, read)
}

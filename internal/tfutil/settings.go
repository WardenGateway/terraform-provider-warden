package tfutil

import (
	"context"
	"encoding/json"
	"math/big"
	"slices"
	"strconv"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// Settings are a map the provider passes through to Warden: a provider
// mount's config, whose keys are its type's. Each value is a string, as the
// configuration writes it, and only the keys the configuration declares are
// managed: Read compares those with Warden's values and adds none.

// Settings is m's keys and values. A null or unknown map has none, and an
// element still unknown is left out.
func Settings(ctx context.Context, m types.Map) (map[string]string, diag.Diagnostics) {
	if m.IsNull() || m.IsUnknown() {
		return nil, nil
	}
	var elems map[string]types.String
	d := m.ElementsAs(ctx, &elems, false)
	if d.HasError() {
		return nil, d
	}
	out := make(map[string]string, len(elems))
	for k, v := range elems {
		if !v.IsNull() && !v.IsUnknown() {
			out[k] = v.ValueString()
		}
	}
	return out, d
}

// SettingValue is s as a write sends it. A value that starts with [ or { and
// is JSON is sent as JSON, as warden write sends it: a list, or a map such as
// a rest mount's headers. Any other value is sent as the string, which
// Warden parses by the key's type: "true", "10485760", "30s".
func SettingValue(s string) any {
	if (!strings.HasPrefix(s, "[") && !strings.HasPrefix(s, "{")) || !json.Valid([]byte(s)) {
		return s
	}
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return s
	}
	return v
}

// SameSetting reports whether declared, a value as the configuration writes
// it, means got, Warden's value for the key: the same boolean or number, the
// same duration ("120" and "2m0s"), the same JSON, the same URL with or
// without its trailing slash. Warden returns an empty list or map as null.
func SameSetting(declared string, got any) bool {
	switch g := got.(type) {
	case nil:
		return declared == "" || declared == "null" || declared == "[]" || declared == "{}"
	case string:
		if declared == g {
			return true
		}
		if strings.Contains(declared, "://") && strings.TrimRight(declared, "/") == strings.TrimRight(g, "/") {
			return true
		}
		dd, derr := ParseDuration(declared)
		gd, gerr := ParseDuration(g)
		return derr == nil && gerr == nil && dd == gd
	case bool:
		b, err := strconv.ParseBool(declared)
		return err == nil && b == g
	case json.Number:
		return sameNumber(declared, g.String())
	case float64:
		return sameNumber(declared, strconv.FormatFloat(g, 'g', -1, 64))
	case []any, map[string]any:
		return SameJSON(declared, g)
	}
	return false
}

func sameNumber(a, b string) bool {
	x, ok := new(big.Rat).SetString(a)
	if !ok {
		return false
	}
	y, ok := new(big.Rat).SetString(b)
	return ok && x.Cmp(y) == 0
}

// FormatSetting writes got, Warden's value for a key, as the configuration
// would: a string as it is, a boolean or a number as text, a list or a map as
// JSON, null as "".
func FormatSetting(got any) string {
	switch g := got.(type) {
	case nil:
		return ""
	case string:
		return g
	case bool:
		return strconv.FormatBool(g)
	case json.Number:
		return g.String()
	}
	b, err := json.Marshal(got)
	if err != nil {
		return ""
	}
	return string(b)
}

// ReadSettings is what the state holds after a read: prior's keys only. Each
// keeps prior's spelling when Warden's value means the same, and takes
// Warden's, written as FormatSetting does, when it doesn't, so the plan
// writes it back. A key Warden doesn't return leaves the map, and the plan
// writes it again. A null map stays null: no key is managed.
func ReadSettings(ctx context.Context, prior types.Map, read map[string]any) (types.Map, diag.Diagnostics) {
	declared, d := Settings(ctx, prior)
	if d.HasError() || prior.IsNull() || prior.IsUnknown() {
		return prior, d
	}
	out := make(map[string]attr.Value, len(declared))
	for k, v := range declared {
		got, ok := read[k]
		switch {
		case !ok:
		case SameSetting(v, got):
			out[k] = types.StringValue(v)
		default:
			out[k] = types.StringValue(FormatSetting(got))
		}
	}
	m, md := types.MapValue(types.StringType, out)
	d.Append(md...)
	return m, d
}

// ChangedSettings is what an update writes: each key of plan that state
// lacks or holds another value for. A write merges onto what Warden holds,
// so a key left out keeps its value there.
func ChangedSettings(plan, state map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range plan {
		if old, ok := state[k]; !ok || old != v {
			out[k] = v
		}
	}
	return out
}

// RemovedSettings is the keys of state that plan lacks, sorted. A key whose
// value is still unknown is in plan; an unknown plan removes none.
func RemovedSettings(plan types.Map, state map[string]string) []string {
	if plan.IsUnknown() {
		return nil
	}
	elems := plan.Elements()
	var out []string
	for k := range state {
		if _, ok := elems[k]; !ok {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

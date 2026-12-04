package provider

import (
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"
)

func TestClaimsRead(t *testing.T) {
	tests := []struct {
		name   string
		prior  types.String
		claims map[string]any
		want   types.String
	}{
		{"none, and none in the state", types.StringNull(), nil, types.StringNull()},
		{"cleared: Warden reads {}", types.StringNull(), map[string]any{}, types.StringNull()},
		{"{} kept as written", types.StringValue("{}"), nil, types.StringValue("{}")},
		{"the same claims keep the state's spelling", types.StringValue(`{ "n" : 1, "a" : "b" }`),
			map[string]any{"a": "b", "n": float64(1)}, types.StringValue(`{ "n" : 1, "a" : "b" }`)},
		{"changed claims are Warden's", types.StringValue(`{"a":"b"}`),
			map[string]any{"a": "c"}, types.StringValue(`{"a":"c"}`)},
		{"a type changed is a change", types.StringValue(`{"ok":true}`),
			map[string]any{"ok": "true"}, types.StringValue(`{"ok":"true"}`)},
		{"claims cleared outside", types.StringValue(`{"a":"b"}`), nil, types.StringNull()},
		{"an import", types.StringNull(), map[string]any{"b": "2", "a": "1"}, types.StringValue(`{"a":"1","b":"2"}`)},
	}
	for _, tt := range tests {
		if got := claimsRead(tt.prior, tt.claims); !got.Equal(tt.want) {
			t.Errorf("%s: got %v, want %v", tt.name, got, tt.want)
		}
	}
}

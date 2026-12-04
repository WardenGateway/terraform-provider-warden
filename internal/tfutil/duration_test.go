package tfutil

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr/xattr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

func TestDurationSemanticEquals(t *testing.T) {
	tests := []struct {
		a, b string
		want bool
	}{
		{"30m", "30m0s", true},
		{"1800s", "30m", true},
		{"1800", "30m", true},
		{"1d", "24h0m0s", true},
		{"0s", "0", true},
		{"1h30m", "90m", true},
		{"30m", "31m", false},
		{"30m", "nonsense", false},
		{"nonsense", "nonsense", false},
	}
	for _, tt := range tests {
		got, diags := DurationValue(tt.a).StringSemanticEquals(context.Background(), DurationValue(tt.b))
		if diags.HasError() {
			t.Fatal(diags)
		}
		if got != tt.want {
			t.Errorf("%q equals %q: %v, want %v", tt.a, tt.b, got, tt.want)
		}
	}
}

func TestDurationValidate(t *testing.T) {
	tests := []struct {
		value Duration
		want  string
	}{
		{DurationValue("15m"), ""},
		{DurationValue("7d"), ""},
		{DurationValue("3600"), ""},
		{DurationNull(), ""},
		{DurationUnknown(), ""},
		{DurationValue(""), `"" is not a duration: write "0s" for none.`},
		{DurationValue("an hour"), `"an hour" is not a duration: write it as Warden reads one, such as 30s, 15m, 1h30m or 7d.`},
	}
	for _, tt := range tests {
		var resp xattr.ValidateAttributeResponse
		tt.value.ValidateAttribute(context.Background(), xattr.ValidateAttributeRequest{Path: path.Root("ttl")}, &resp)
		got := ""
		if resp.Diagnostics.HasError() {
			got = resp.Diagnostics[0].Detail()
		}
		if got != tt.want {
			t.Errorf("%v: got %q, want %q", tt.value, got, tt.want)
		}
	}
}

func TestDurationType(t *testing.T) {
	ctx := context.Background()
	v, err := DurationType{}.ValueFromTerraform(ctx, tftypes.NewValue(tftypes.String, "1h"))
	if err != nil {
		t.Fatal(err)
	}
	d, ok := v.(Duration)
	if !ok || d.ValueString() != "1h" {
		t.Fatalf("ValueFromTerraform = %#v, want the Duration 1h", v)
	}
	if !d.Type(ctx).Equal(DurationType{}) {
		t.Error("a Duration's type is not DurationType")
	}
	if !d.Equal(DurationValue("1h")) || d.Equal(DurationValue("60m")) {
		t.Error("Equal compares the spelling, as the framework expects; semantic equality is separate")
	}
}

func TestDurationRead(t *testing.T) {
	tests := []struct{ read, want string }{
		{"1h0m0s", "1h"},
		{"1h30m0s", "1h30m"},
		{"15m0s", "15m"},
		{"1m30s", "1m30s"},
		{"720h0m0s", "720h"},
		{"10h0m5s", "10h0m5s"},
		{"0s", "0s"},
		{"500ms", "500ms"},
		{"not a duration", "not a duration"},
	}
	for _, tt := range tests {
		if got := DurationRead(tt.read).ValueString(); got != tt.want {
			t.Errorf("DurationRead(%q) = %q, want %q", tt.read, got, tt.want)
		}
	}
}

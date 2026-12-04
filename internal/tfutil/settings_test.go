package tfutil

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func settings(t *testing.T, kv map[string]string) types.Map {
	t.Helper()
	if kv == nil {
		return types.MapNull(types.StringType)
	}
	m, d := types.MapValueFrom(context.Background(), types.StringType, kv)
	if d.HasError() {
		t.Fatal(d)
	}
	return m
}

func TestSettings(t *testing.T) {
	ctx := context.Background()
	got, d := Settings(ctx, settings(t, map[string]string{"timeout": "30s", "token_prefix": ""}))
	if d.HasError() || !reflect.DeepEqual(got, map[string]string{"timeout": "30s", "token_prefix": ""}) {
		t.Errorf("Settings = %v, %v", got, d)
	}
	// An element still unknown is left out; a null or unknown map has none.
	withUnknown := types.MapValueMust(types.StringType, map[string]attr.Value{
		"base_url": types.StringValue("https://x"), "auto_auth_path": types.StringUnknown(),
	})
	got, _ = Settings(ctx, withUnknown)
	if !reflect.DeepEqual(got, map[string]string{"base_url": "https://x"}) {
		t.Errorf("Settings with an unknown element = %v", got)
	}
	for _, m := range []types.Map{types.MapNull(types.StringType), types.MapUnknown(types.StringType)} {
		if got, _ := Settings(ctx, m); got != nil {
			t.Errorf("Settings(%v) = %v, want nil", m, got)
		}
	}
}

func TestSettingValue(t *testing.T) {
	tests := []struct {
		s    string
		want any
	}{
		{"30s", "30s"},
		{"true", "true"},
		{"10485760", "10485760"},
		{"", ""},
		{`{"X-Team":"platform","n":1}`, map[string]any{"X-Team": "platform", "n": json.Number("1")}},
		{`["a","b"]`, []any{"a", "b"}},
		// Not JSON, or JSON that doesn't start a list or a map: a string.
		{`{not json}`, `{not json}`},
		{`["a"] tail`, `["a"] tail`},
		{` {"a":"b"}`, ` {"a":"b"}`},
		{`"quoted"`, `"quoted"`},
	}
	for _, tt := range tests {
		if got := SettingValue(tt.s); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("SettingValue(%q) = %#v, want %#v", tt.s, got, tt.want)
		}
	}
}

func TestSameSetting(t *testing.T) {
	tests := []struct {
		declared string
		got      any
		want     bool
	}{
		{"auth/spiffe/", "auth/spiffe/", true},
		{"auth/spiffe/", "auth/ci/", false},
		// Warden trims a URL's trailing slash; only a URL is compared so.
		{"https://billing.example.com/", "https://billing.example.com", true},
		{"https://billing.example.com", "https://billing.example.com/v2", false},
		{"auth/spiffe", "auth/spiffe/", false},
		// Durations, as Warden parses and renders them.
		{"120", "2m0s", true},
		{"30s", "30s", true},
		{"2m", "2m0s", true},
		{"1h", "30m0s", false},
		// Booleans and numbers, sent as strings, read typed.
		{"false", false, true},
		{"true", false, false},
		{"maybe", false, false},
		{"10485760", json.Number("10485760"), true},
		{"1e3", json.Number("1000"), true},
		{"10", json.Number("11"), false},
		{"ten", json.Number("10"), false},
		{"1.5", 1.5, true},
		// JSON, in any spacing or key order.
		{`{ "b": "2", "a": "1" }`, map[string]any{"a": "1", "b": "2"}, true},
		{`{"a":"1"}`, map[string]any{"a": "2"}, false},
		{`["x","y"]`, []any{"x", "y"}, true},
		// Warden returns an empty list or map, and an unset one, as null.
		{"", nil, true},
		{"{}", nil, true},
		{"[]", nil, true},
		{"x", nil, false},
		{"", "", true},
	}
	for _, tt := range tests {
		if got := SameSetting(tt.declared, tt.got); got != tt.want {
			t.Errorf("SameSetting(%q, %#v) = %v, want %v", tt.declared, tt.got, got, tt.want)
		}
	}
}

func TestFormatSetting(t *testing.T) {
	tests := []struct {
		got  any
		want string
	}{
		{"2m0s", "2m0s"},
		{false, "false"},
		{json.Number("10485760"), "10485760"},
		{map[string]any{"b": "2", "a": json.Number("1")}, `{"a":1,"b":"2"}`},
		{[]any{"x"}, `["x"]`},
		{nil, ""},
	}
	for _, tt := range tests {
		if got := FormatSetting(tt.got); got != tt.want {
			t.Errorf("FormatSetting(%#v) = %q, want %q", tt.got, got, tt.want)
		}
	}
}

func TestReadSettings(t *testing.T) {
	ctx := context.Background()
	read := map[string]any{
		"base_url":       "https://billing.example.com",
		"timeout":        "2m0s",
		"max_body_size":  json.Number("1048576"),
		"auto_auth_path": "auth/spiffe/",
		"token_header":   "Authorization",
	}
	tests := []struct {
		name        string
		prior, want map[string]string
	}{
		{"the same, in the configuration's spelling",
			map[string]string{"base_url": "https://billing.example.com/", "timeout": "120", "max_body_size": "1048576"},
			map[string]string{"base_url": "https://billing.example.com/", "timeout": "120", "max_body_size": "1048576"}},
		{"changed outside Terraform: Warden's value, so the plan writes it back",
			map[string]string{"timeout": "30s", "auto_auth_path": "auth/ci/"},
			map[string]string{"timeout": "2m0s", "auto_auth_path": "auth/spiffe/"}},
		{"a key Warden doesn't return leaves the map",
			map[string]string{"tiemout": "30s", "timeout": "2m"},
			map[string]string{"timeout": "2m"}},
		{"keys not declared are not added", map[string]string{}, map[string]string{}},
		{"null stays null", nil, nil},
	}
	for _, tt := range tests {
		got, d := ReadSettings(ctx, settings(t, tt.prior), read)
		if d.HasError() {
			t.Fatalf("%s: %v", tt.name, d)
		}
		if want := settings(t, tt.want); !got.Equal(want) {
			t.Errorf("%s: ReadSettings = %v, want %v", tt.name, got, want)
		}
	}
}

func TestChangedSettings(t *testing.T) {
	plan := map[string]string{"timeout": "30s", "base_url": "https://x", "token_prefix": ""}
	state := map[string]string{"timeout": "2m0s", "base_url": "https://x", "max_body_size": "1048576"}
	want := map[string]string{"timeout": "30s", "token_prefix": ""}
	if got := ChangedSettings(plan, state); !reflect.DeepEqual(got, want) {
		t.Errorf("ChangedSettings = %v, want %v", got, want)
	}
	// On an imported mount, the state manages none: every key is written.
	if got := ChangedSettings(plan, nil); !reflect.DeepEqual(got, plan) {
		t.Errorf("ChangedSettings(plan, nil) = %v, want %v", got, plan)
	}
}

func TestRemovedSettings(t *testing.T) {
	state := map[string]string{"timeout": "30s", "base_url": "https://x", "max_body_size": "1048576"}
	plan := types.MapValueMust(types.StringType, map[string]attr.Value{
		"timeout": types.StringValue("30s"), "base_url": types.StringUnknown(),
	})
	if got := RemovedSettings(plan, state); !reflect.DeepEqual(got, []string{"max_body_size"}) {
		t.Errorf("RemovedSettings = %v, want [max_body_size]: a key still unknown is kept", got)
	}
	if got := RemovedSettings(types.MapNull(types.StringType), state); !reflect.DeepEqual(got,
		[]string{"base_url", "max_body_size", "timeout"}) {
		t.Errorf("RemovedSettings(null) = %v, want every key, sorted", got)
	}
	if got := RemovedSettings(types.MapUnknown(types.StringType), state); got != nil {
		t.Errorf("RemovedSettings(unknown) = %v, want none", got)
	}
}

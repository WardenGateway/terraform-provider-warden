package tfutil

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"
)

func list(t *testing.T, elems ...string) types.List {
	t.Helper()
	if elems == nil {
		elems = []string{}
	}
	l, diags := types.ListValueFrom(context.Background(), types.StringType, elems)
	if diags.HasError() {
		t.Fatal(diags)
	}
	return l
}

func TestStringList(t *testing.T) {
	const pem = "-----BEGIN PUBLIC KEY-----\nMFkw\n-----END PUBLIC KEY-----"
	tests := []struct {
		name  string
		prior types.List
		read  []string
		want  types.List
	}{
		{"the same", list(t, "a", "b"), []string{"a", "b"}, list(t, "a", "b")},
		{"a PEM keeps its last newline", list(t, pem+"\n"), []string{pem}, list(t, pem+"\n")},
		{"empty, returned as null", list(t), nil, list(t)},
		{"emptied outside Terraform", list(t, "a"), nil, list(t)},
		{"changed outside Terraform", list(t, "a"), []string{"b"}, list(t, "b")},
		{"the order matters", list(t, "a", "b"), []string{"b", "a"}, list(t, "b", "a")},
		{"after an import, empty", types.ListNull(types.StringType), nil, list(t)},
		{"after an import", types.ListNull(types.StringType), []string{"a"}, list(t, "a")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, diags := StringList(context.Background(), tt.prior, tt.read)
			if diags.HasError() {
				t.Fatal(diags)
			}
			if !got.Equal(tt.want) {
				t.Errorf("StringList = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestStringMap(t *testing.T) {
	m := func(kv map[string]string) types.Map {
		v, diags := types.MapValueFrom(context.Background(), types.StringType, kv)
		if diags.HasError() {
			t.Fatal(diags)
		}
		return v
	}
	empty := m(map[string]string{})
	tests := []struct {
		name  string
		prior types.Map
		read  map[string]string
		want  types.Map
	}{
		{"the same", m(map[string]string{"a": "1"}), map[string]string{"a": "1"}, m(map[string]string{"a": "1"})},
		{"empty, returned as null", empty, nil, empty},
		{"changed outside Terraform", m(map[string]string{"a": "1"}), map[string]string{"a": "2"}, m(map[string]string{"a": "2"})},
		{"after an import, empty", types.MapNull(types.StringType), nil, empty},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, diags := StringMap(context.Background(), tt.prior, tt.read)
			if diags.HasError() {
				t.Fatal(diags)
			}
			if !got.Equal(tt.want) {
				t.Errorf("StringMap = %v, want %v", got, tt.want)
			}
		})
	}
}

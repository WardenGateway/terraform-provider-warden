package tfutil

import (
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource/identityschema"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func TestIdentitySchema(t *testing.T) {
	s := IdentitySchema(true, map[string]string{"name": "The role's name."})
	ns, ok := s.Attributes["namespace"].(identityschema.StringAttribute)
	if !ok || !ns.OptionalForImport || ns.RequiredForImport {
		t.Errorf("namespace = %#v, want a string optional for import", s.Attributes["namespace"])
	}
	name, ok := s.Attributes["name"].(identityschema.StringAttribute)
	if !ok || !name.RequiredForImport || name.Description != "The role's name." {
		t.Errorf("name = %#v, want a string required for import", s.Attributes["name"])
	}

	s = IdentitySchema(false, map[string]string{"path": "The device's path."})
	if _, ok := s.Attributes["namespace"]; ok || len(s.Attributes) != 1 {
		t.Errorf("attributes = %v, want path only", s.Attributes)
	}
}

func TestIdentityNamespace(t *testing.T) {
	tests := []struct {
		state, identity types.String
	}{
		{types.StringNull(), types.StringValue("")},
		{types.StringValue("team-a"), types.StringValue("team-a")},
	}
	for _, tt := range tests {
		if got := IdentityNamespace(tt.state); !got.Equal(tt.identity) {
			t.Errorf("IdentityNamespace(%v) = %v, want %v", tt.state, got, tt.identity)
		}
		if got := StateNamespace(tt.identity); !got.Equal(tt.state) {
			t.Errorf("StateNamespace(%v) = %v, want %v", tt.identity, got, tt.state)
		}
	}
	// An import block may leave the namespace out.
	if got := StateNamespace(types.StringNull()); !got.IsNull() {
		t.Errorf("StateNamespace(null) = %v, want null", got)
	}
}

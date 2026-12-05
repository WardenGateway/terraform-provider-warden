package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// The plan warns of the keys an update removes from config, with the values
// Warden keeps; a replacement and a create remove none.
func TestProviderMountRemovedKeys(t *testing.T) {
	ctx := context.Background()
	r := &providerMountResource{}
	var sresp resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sresp)
	s := sresp.Schema
	typ := s.Type().TerraformType(ctx)
	mapType := tftypes.Map{ElementType: tftypes.String}
	mount := func(p string, config map[string]string) tftypes.Value {
		cfg := tftypes.NewValue(mapType, nil)
		if config != nil {
			elems := map[string]tftypes.Value{}
			for k, v := range config {
				elems[k] = tftypes.NewValue(tftypes.String, v)
			}
			cfg = tftypes.NewValue(mapType, elems)
		}
		return tftypes.NewValue(typ, map[string]tftypes.Value{
			"namespace":   tftypes.NewValue(tftypes.String, nil),
			"path":        tftypes.NewValue(tftypes.String, p),
			"type":        tftypes.NewValue(tftypes.String, "rest"),
			"description": tftypes.NewValue(tftypes.String, ""),
			"config":      cfg,
			"accessor":    tftypes.NewValue(tftypes.String, "rest_1"),
			"mount_path":  tftypes.NewValue(tftypes.String, p+"/"),
			"mount_url":   tftypes.NewValue(tftypes.String, "/v1/"+p+"/"),
		})
	}
	declared := map[string]string{"auto_auth_path": "auth/spiffe/", "timeout": "30s", "max_body_size": "1048576"}
	tests := []struct {
		name        string
		plan, state tftypes.Value
		want        []string // in the warning's detail; nil for no warning
	}{
		{"a key removed", mount("billing", map[string]string{"auto_auth_path": "auth/spiffe/", "timeout": "30s"}),
			mount("billing", declared), []string{`max_body_size = "1048576"`}},
		{"config removed", mount("billing", nil), mount("billing", declared),
			[]string{`auto_auth_path = "auth/spiffe/"`, `max_body_size = "1048576"`, `timeout = "30s"`}},
		{"a value changed", mount("billing", map[string]string{"auto_auth_path": "auth/ci/", "timeout": "2m",
			"max_body_size": "1048576"}), mount("billing", declared), nil},
		{"replaced", mount("payments", nil), mount("billing", declared), nil},
		{"created", mount("billing", nil), tftypes.NewValue(typ, nil), nil},
		{"destroyed", tftypes.NewValue(typ, nil), mount("billing", declared), nil},
	}
	for _, tt := range tests {
		resp := resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: s, Raw: tt.plan}}
		r.ModifyPlan(ctx, resource.ModifyPlanRequest{
			Plan:  tfsdk.Plan{Schema: s, Raw: tt.plan},
			State: tfsdk.State{Schema: s, Raw: tt.state},
		}, &resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("%s: %v", tt.name, resp.Diagnostics)
		}
		warnings := resp.Diagnostics.Warnings()
		if tt.want == nil {
			if len(warnings) != 0 {
				t.Errorf("%s: warned %v, want nothing", tt.name, warnings)
			}
			continue
		}
		if len(warnings) != 1 || warnings[0].Summary() != "Warden keeps the keys removed from config" {
			t.Fatalf("%s: warnings = %v, want one", tt.name, warnings)
		}
		detail := warnings[0].Detail()
		last := -1
		for _, w := range tt.want {
			i := strings.Index(detail, w)
			if i <= last {
				t.Errorf("%s: the warning lacks %s, or not in order:\n%s", tt.name, w, detail)
			}
			last = i
		}
	}
}

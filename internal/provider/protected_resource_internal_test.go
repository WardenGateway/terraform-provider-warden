package provider

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/WardenGateway/terraform-provider-warden/internal/tfutil"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/stephnangue/warden/api"
)

// listOf is a list of values.
func listOf(values ...string) types.List {
	elems := []attr.Value{}
	for _, v := range values {
		elems = append(elems, types.StringValue(v))
	}
	return types.ListValueMust(types.StringType, elems)
}

func TestIdentifiersChange(t *testing.T) {
	tests := []struct {
		name, prior string
		planned     types.String
		want        string // the warning's summary, "" for none
		detail      string
	}{
		{"unchanged", "https://warden.example.com", types.StringValue("https://warden.example.com"), "", ""},
		{"a trailing slash added", "https://warden.example.com", types.StringValue("https://warden.example.com/"),
			"", ""},
		{"a trailing slash removed", "https://warden.example.com/", types.StringValue("https://warden.example.com"),
			"", ""},
		{"another host", "https://warden.example.com", types.StringValue("https://prm.example.com/"),
			"The mounts' identifiers change", "identified as https://prm.example.com/v1/<namespace>/<mount> from"},
		{"another path", "https://example.com", types.StringValue("https://example.com/warden"),
			"The mounts' identifiers change", "identified as https://example.com/warden/v1/<namespace>/<mount>"},
		{"unknown", "https://warden.example.com", types.StringUnknown(),
			"The mounts' identifiers may change", "resource_url is known only at apply."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := identifiersChange(types.StringValue(tt.prior), tt.planned)
			if tt.want == "" {
				if len(d) != 0 {
					t.Fatalf("got %v, want no warning", d)
				}
				return
			}
			if len(d) != 1 || d[0].Severity() != diag.SeverityWarning || d[0].Summary() != tt.want {
				t.Fatalf("got %v, want the warning %q", d, tt.want)
			}
			if !strings.Contains(d[0].Detail(), tt.detail) ||
				!strings.Contains(d[0].Detail(), "whose aud is the mount's new identifier") {
				t.Errorf("the warning says %q, want it to say %q and why it matters", d[0].Detail(), tt.detail)
			}
			withPath, ok := d[0].(diag.DiagnosticWithPath)
			if !ok || !withPath.Path().Equal(path.Root("resource_url")) {
				t.Errorf("the warning is not on resource_url: %v", d[0])
			}
		})
	}
}

// The plan warns when an update changes the mounts' identifiers; a create
// and a destroy change none Terraform knows of.
func TestProtectedResourceModifyPlan(t *testing.T) {
	ctx := context.Background()
	r := &protectedResourceResource{}
	var sresp resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sresp)
	s := sresp.Schema
	typ := s.Type().TerraformType(ctx)
	at := func(url any) tftypes.Value {
		return tftypes.NewValue(typ, map[string]tftypes.Value{
			"resource_url":           tftypes.NewValue(tftypes.String, url),
			"authorization_servers":  tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{}),
			"resource_documentation": tftypes.NewValue(tftypes.String, ""),
			"cache_ttl":              tftypes.NewValue(tftypes.String, "1h"),
		})
	}
	none := tftypes.NewValue(typ, nil)
	tests := []struct {
		name        string
		plan, state tftypes.Value
		want        string // the warning's summary, "" for none
	}{
		{"moved", at("https://prm.example.com"), at("https://warden.example.com"), "The mounts' identifiers change"},
		{"unknown", at(tftypes.UnknownValue), at("https://warden.example.com"), "The mounts' identifiers may change"},
		{"a trailing slash", at("https://warden.example.com/"), at("https://warden.example.com"), ""},
		{"created", at("https://warden.example.com"), none, ""},
		{"destroyed", none, at("https://warden.example.com"), ""},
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
		if tt.want == "" {
			if len(warnings) != 0 {
				t.Errorf("%s: warned %v, want nothing", tt.name, warnings)
			}
			continue
		}
		if len(warnings) != 1 || warnings[0].Summary() != tt.want {
			t.Errorf("%s: warnings = %v, want %q", tt.name, warnings, tt.want)
		}
	}
}

func TestProtectedResourceInput(t *testing.T) {
	tests := []struct {
		name string
		m    protectedResourceModel
		want api.ProtectedResourceConfigInput
	}{
		{
			name: "defaults: the settings are sent empty, to clear them",
			m: protectedResourceModel{
				ResourceURL: types.StringValue("https://warden.example.com"), AuthorizationServers: listOf(),
				ResourceDocumentation: types.StringValue(""), CacheTTL: tfutil.DurationValue("1h"),
			},
			want: api.ProtectedResourceConfigInput{
				ResourceURL: new("https://warden.example.com"), AuthorizationServers: []string{},
				ResourceDocumentation: new(""), CacheTTL: new(time.Hour),
			},
		},
		{
			name: "every setting, a cache lifetime in days",
			m: protectedResourceModel{
				ResourceURL:           types.StringValue("https://warden.example.com/"),
				AuthorizationServers:  listOf("https://login.example.com", "http://127.0.0.1:8443"),
				ResourceDocumentation: types.StringValue("https://docs.example.com"),
				CacheTTL:              tfutil.DurationValue("2d"),
			},
			want: api.ProtectedResourceConfigInput{
				ResourceURL:           new("https://warden.example.com/"),
				AuthorizationServers:  []string{"https://login.example.com", "http://127.0.0.1:8443"},
				ResourceDocumentation: new("https://docs.example.com"), CacheTTL: new(48 * time.Hour),
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, d := tt.m.input(t.Context())
			if d.HasError() {
				t.Fatal(d)
			}
			if !reflect.DeepEqual(*got, tt.want) {
				t.Errorf("got %+v, want %+v", *got, tt.want)
			}
			if got.AuthorizationServers == nil {
				t.Error("authorization_servers is not sent: Warden would keep the ones it holds")
			}
		})
	}
}

func TestProtectedResourceFromConfig(t *testing.T) {
	tests := []struct {
		name  string
		prior types.List
		got   api.ProtectedResourceConfig
		want  protectedResourceModel
	}{
		{
			name:  "none held: an empty list",
			prior: types.ListNull(types.StringType),
			got:   api.ProtectedResourceConfig{Enabled: true, ResourceURL: "https://warden.example.com", CacheTTL: time.Hour},
			want: protectedResourceModel{
				ResourceURL: types.StringValue("https://warden.example.com"), AuthorizationServers: listOf(),
				ResourceDocumentation: types.StringValue(""), CacheTTL: tfutil.DurationValue("1h"),
			},
		},
		{
			name:  "every setting",
			prior: listOf(),
			got: api.ProtectedResourceConfig{
				Enabled: true, ResourceURL: "https://warden.example.com/",
				AuthorizationServers:  []string{"https://login.example.com"},
				ResourceDocumentation: "https://docs.example.com", CacheTTL: 90 * time.Minute,
			},
			want: protectedResourceModel{
				ResourceURL:           types.StringValue("https://warden.example.com/"),
				AuthorizationServers:  listOf("https://login.example.com"),
				ResourceDocumentation: types.StringValue("https://docs.example.com"),
				CacheTTL:              tfutil.DurationValue("1h30m"),
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := protectedResourceModel{AuthorizationServers: tt.prior}
			if d := m.fromConfig(t.Context(), &tt.got); d.HasError() {
				t.Fatal(d)
			}
			if !reflect.DeepEqual(m, tt.want) {
				t.Errorf("got %+v, want %+v", m, tt.want)
			}
		})
	}
}

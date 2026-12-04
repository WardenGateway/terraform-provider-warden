package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/stephnangue/warden/api"
)

func certResource(t *testing.T) *authMountResource[authCertModel, *authCertModel] {
	t.Helper()
	r, ok := NewAuthCertResource().(*authMountResource[authCertModel, *authCertModel])
	if !ok {
		t.Fatalf("NewAuthCertResource returned a %T", NewAuthCertResource())
	}
	return r
}

func TestCheckMount(t *testing.T) {
	const ours = "auth_cert_1111"
	tests := []struct {
		name     string
		info     api.AuthMountOutput
		accessor types.String
		wantOurs bool
		// wantError and wantWarning are the diagnostic's summary and the
		// start of its detail, "" for none.
		wantError, wantWarning [2]string
	}{
		{name: "ours", info: api.AuthMountOutput{Type: "cert", Accessor: ours},
			accessor: types.StringValue(ours), wantOurs: true},
		{name: "an import of a cert mount", info: api.AuthMountOutput{Type: "cert", Accessor: ours},
			accessor: types.StringNull(), wantOurs: true},
		{name: "another mount enabled at the path since", info: api.AuthMountOutput{Type: "cert", Accessor: "auth_cert_2222"},
			accessor: types.StringValue(ours)},
		{name: "a mount of another type enabled at the path since", info: api.AuthMountOutput{Type: "jwt", Accessor: "auth_jwt_2222"},
			accessor: types.StringValue(ours)},
		{name: "an import of a mount of a type the provider manages", info: api.AuthMountOutput{Type: "cert"},
			accessor: types.StringNull(), wantOurs: true},
		{name: "an import of a mount of another type", info: api.AuthMountOutput{Type: "approle"},
			accessor: types.StringNull(),
			wantError: [2]string{"Auth mount auth/ci/ is of type approle",
				"warden_auth_cert manages cert mounts only, and the provider has no resource for approle mounts."}},
		{name: "owned by the bootstrap block", info: api.AuthMountOutput{Type: "cert", Accessor: ours, Declarative: true},
			accessor: types.StringValue(ours), wantOurs: true,
			wantWarning: [2]string{"auth/ci/ is owned by the server's bootstrap block",
				"Warden refuses API changes to it. Remove this warden_auth_cert from the configuration"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, d := certResource(t).checkMount(&tt.info, tt.accessor, "auth/ci/")
			if got != tt.wantOurs {
				t.Errorf("ours = %v, want %v", got, tt.wantOurs)
			}
			checkOne(t, "error", d.Errors(), tt.wantError)
			checkOne(t, "warning", d.Warnings(), tt.wantWarning)
		})
	}
}

// An import of a mount of another method the provider manages names its
// resource.
func TestCheckMount_NamesTheOtherResource(t *testing.T) {
	r := certResource(t)
	r.method.Type = "kubernetes"
	_, d := r.checkMount(&api.AuthMountOutput{Type: "cert"}, types.StringNull(), "auth/ci/")
	checkOne(t, "error", d.Errors(), [2]string{"Auth mount auth/ci/ is of type cert",
		"warden_auth_kubernetes manages kubernetes mounts only: import it into warden_auth_cert."})
}

// checkOne checks that ds holds one diagnostic, of summary want[0] and a
// detail starting with want[1], or none when want is empty.
func checkOne(t *testing.T, kind string, ds diag.Diagnostics, want [2]string) {
	t.Helper()
	if want[0] == "" {
		if len(ds) > 0 {
			t.Errorf("unexpected %s: %s: %s", kind, ds[0].Summary(), ds[0].Detail())
		}
		return
	}
	if len(ds) != 1 {
		t.Fatalf("%d %ss, want 1: %v", len(ds), kind, ds)
	}
	if ds[0].Summary() != want[0] || !strings.HasPrefix(ds[0].Detail(), want[1]) {
		t.Errorf("%s:\n got %s: %s\nwant %s: %s…", kind, ds[0].Summary(), ds[0].Detail(), want[0], want[1])
	}
}

func TestAuthImportPathProblem(t *testing.T) {
	tests := []struct{ path, want string }{
		{"ci", ""},
		{"teams/ci", ""},
		{"auth/ci/", `The path is the mount's own, with no slash at either end: write "ci", not "auth/ci/".`},
		{"auth/teams/ci", `The path is the mount's own, with no slash at either end: write "teams/ci", not "auth/teams/ci".`},
		{"ci/", `"ci/" can't be used: a mount's own path has no slash at either end: write "ci".`},
		{"authors", `"authors" can't be used: Warden refuses a mount path starting with "auth".`},
	}
	for _, tt := range tests {
		got := authImportPathProblem(context.Background(), types.StringValue(tt.path))
		if !strings.HasPrefix(got, tt.want) || (tt.want == "") != (got == "") {
			t.Errorf("%q:\n got %s\nwant %s", tt.path, got, tt.want)
		}
	}
}

func TestChangedBesides(t *testing.T) {
	typ := tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"description": tftypes.String, "token_ttl": tftypes.String,
	}}
	obj := func(desc, ttl string) tftypes.Value {
		return tftypes.NewValue(typ, map[string]tftypes.Value{
			"description": tftypes.NewValue(tftypes.String, desc),
			"token_ttl":   tftypes.NewValue(tftypes.String, ttl),
		})
	}
	tests := []struct {
		name        string
		plan, state tftypes.Value
		want        bool
	}{
		{"the description alone", obj("new", "1h"), obj("old", "1h"), false},
		{"the config", obj("old", "15m"), obj("old", "1h"), true},
		{"both", obj("new", "15m"), obj("old", "1h"), true},
	}
	for _, tt := range tests {
		plan := tfsdk.Plan{Raw: tt.plan.Copy()}
		got, err := changedBesides(plan, tfsdk.State{Raw: tt.state}, "description")
		if err != nil {
			t.Fatal(err)
		}
		if got != tt.want {
			t.Errorf("%s: changed = %v, want %v", tt.name, got, tt.want)
		}
		// The framework copies the plan after Update: it must be whole.
		if !plan.Raw.Equal(tt.plan) {
			t.Errorf("%s: the plan was changed", tt.name)
		}
	}
}

func TestConfigRead(t *testing.T) {
	read := &configRead{action: "Reading auth mount auth/ci/", data: map[string]any{
		"principal_claim": "cn",
		"token_ttl":       "1h0m0s",
		"facts":           map[string]any{"ou": "team"},
		"empty_facts":     nil,
		"count":           float64(1),
	}}
	if got := read.String("principal_claim"); got.ValueString() != "cn" {
		t.Errorf("principal_claim = %v", got)
	}
	if got := read.String("revocation_mode"); !got.IsNull() {
		t.Errorf("a key the read lacks = %v, want null: a mount never configured reads {}", got)
	}
	if got := read.Duration("token_ttl"); got.ValueString() != "1h" {
		t.Errorf("token_ttl = %v, want 1h", got)
	}
	if got := read.Duration("max_age"); !got.IsNull() {
		t.Errorf("a duration the read lacks = %v, want null", got)
	}
	if got := read.StringMap("facts"); len(got) != 1 || got["ou"] != "team" {
		t.Errorf("facts = %v", got)
	}
	if got := read.StringMap("empty_facts"); got != nil {
		t.Errorf("null facts = %v, want nil", got)
	}
	if read.diags.HasError() {
		t.Fatalf("unexpected errors: %v", read.diags)
	}
	read.String("count")
	checkOne(t, "error", read.diags.Errors(), [2]string{"Reading auth mount auth/ci/ failed",
		"Warden returned count = 1 (a float64) where the provider expects a string."})
}

func TestBacktickList(t *testing.T) {
	tests := []struct {
		in   []string
		want string
	}{
		{[]string{"cn"}, "`cn`"},
		{[]string{"cn", "serial"}, "`cn` or `serial`"},
		{[]string{"cn", "dns_san", "serial"}, "`cn`, `dns_san` or `serial`"},
	}
	for _, tt := range tests {
		if got := backtickList(tt.in); got != tt.want {
			t.Errorf("%v = %s, want %s", tt.in, got, tt.want)
		}
	}
}

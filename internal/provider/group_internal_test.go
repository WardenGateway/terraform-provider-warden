package provider

import (
	"context"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/stephnangue/warden/api"
)

const (
	past   = "2020-01-31T00:00:00Z"
	future = "2999-01-31T00:00:00Z"
)

func rulesOf(t *testing.T, rules ...map[string][]string) types.List {
	t.Helper()
	out, d := types.ListValueFrom(context.Background(), groupRuleType, rules)
	if d.HasError() {
		t.Fatal(d)
	}
	return out
}

// member is a member of the configuration: until "" is left out.
func member(entity, until string) groupMemberModel {
	m := groupMemberModel{Entity: types.StringValue(entity), Until: types.StringNull()}
	if until != "" {
		m.Until = types.StringValue(until)
	}
	return m
}

func membersOf(t *testing.T, members ...groupMemberModel) types.Set {
	t.Helper()
	out, d := types.SetValueFrom(context.Background(), groupMemberType, append([]groupMemberModel{}, members...))
	if d.HasError() {
		t.Fatal(d)
	}
	return out
}

// groupOf is a planned group: every attribute known, as the defaults make
// it, no rules, no valid_until.
func groupOf(t *testing.T, typ string) groupModel {
	return groupModel{
		Namespace:   types.StringNull(),
		Name:        types.StringValue("sales-pilot"),
		Type:        types.StringValue(typ),
		Description: types.StringValue(""),
		Roles:       setOf(t),
		Rules:       types.ListNull(groupRuleType),
		Members:     membersOf(t),
		ValidUntil:  types.StringNull(),
		Metadata:    mapOf(t, nil),
		ID:          types.StringValue("b89f1522"),
	}
}

// Every field is sent, the empty ones too, and Warden refuses rules in a
// static group and members in a virtual one even when empty: each goes only
// with its type.
func TestGroupInput(t *testing.T) {
	ctx := t.Context()
	prod := map[string][]string{"mount": {"auth/spiffe/"}, "workload": {"/sales/assistant"}}
	staging := map[string][]string{"mount": {"auth/spiffe/"}, "workload": {"/sales/*", "/demo/*"}}
	m := groupOf(t, groupVirtual)
	m.Rules = rulesOf(t, staging, prod)
	in, d := m.input(ctx)
	if d.HasError() {
		t.Fatal(d)
	}
	if in.Type != groupVirtual || in.Members != nil {
		t.Errorf("virtual: type %q, members %#v; want virtual, none", in.Type, in.Members)
	}
	// As written: the rules' order, and their values'.
	if len(in.Rules) != 2 || !maps.EqualFunc(in.Rules[0], staging, slices.Equal) ||
		!maps.EqualFunc(in.Rules[1], prod, slices.Equal) {
		t.Errorf("virtual: rules = %v", in.Rules)
	}
	if in.Roles == nil || len(in.Roles) != 0 || in.Metadata == nil || len(in.Metadata) != 0 {
		t.Errorf("empty roles and metadata sent as %#v and %#v, want empty, not nil", in.Roles, in.Metadata)
	}
	// valid_until left out clears it.
	if in.Description == nil || in.ValidUntil == nil || *in.ValidUntil != "" {
		t.Errorf("description %v, valid_until %v; want both sent, valid_until empty", in.Description, in.ValidUntil)
	}
	if in.ExpectedHash != "" {
		t.Errorf("input sets expected_hash %q: only an update does", in.ExpectedHash)
	}

	m = groupOf(t, groupStatic)
	in, d = m.input(ctx)
	if d.HasError() {
		t.Fatal(d)
	}
	if in.Rules != nil || in.Members == nil || len(in.Members) != 0 {
		t.Errorf("static, no members: rules %#v, members %#v; want no rules, members empty, not nil",
			in.Rules, in.Members)
	}
	m.Members = membersOf(t, member("billing-agent", ""), member("contractor-agent", future))
	m.ValidUntil = types.StringValue(future)
	m.Roles = setOf(t, "support-agent")
	m.Metadata = mapOf(t, map[string]string{"ticket": "OPS-1234"})
	in, d = m.input(ctx)
	if d.HasError() {
		t.Fatal(d)
	}
	slices.SortFunc(in.Members, func(a, b api.GroupMemberInput) int { return strings.Compare(a.Name, b.Name) })
	// By name, never by ID: Warden resolves the name.
	if want := []api.GroupMemberInput{{Name: "billing-agent"}, {Name: "contractor-agent", Until: future}}; !slices.Equal(in.Members, want) {
		t.Errorf("static: members = %+v, want %+v", in.Members, want)
	}
	if *in.ValidUntil != future || !slices.Equal(in.Roles, []string{"support-agent"}) || in.Metadata["ticket"] != "OPS-1234" {
		t.Errorf("static: input = %+v", in)
	}
}

func TestGroupFromGroup(t *testing.T) {
	ctx := t.Context()
	rule := map[string][]string{"mount": {"auth/spiffe/"}, "workload": {"/support/*"}}

	m := groupModel{Metadata: mapOf(t, nil)}
	got := &api.Group{ID: "id-1", Name: "support-agents", Type: groupVirtual, Description: "d",
		Rules: []map[string][]string{rule}, Members: []api.GroupMember{}, ValidUntil: "2027-06-30T23:59:59.5Z"}
	if d := m.fromGroup(ctx, got); d.HasError() {
		t.Fatal(d)
	}
	if !m.Rules.Equal(rulesOf(t, rule)) || !m.Members.Equal(membersOf(t)) || !m.Roles.Equal(setOf(t)) {
		t.Errorf("virtual: rules %v, members %v, roles %v", m.Rules, m.Members, m.Roles)
	}
	if m.ID.ValueString() != "id-1" || m.Type.ValueString() != groupVirtual || m.Description.ValueString() != "d" ||
		m.ValidUntil.ValueString() != "2027-06-30T23:59:59.5Z" {
		t.Errorf("virtual: fromGroup = %+v", m)
	}
	var md map[string]string
	m.Metadata.ElementsAs(ctx, &md, false)
	if m.Metadata.IsNull() || len(md) != 0 {
		t.Errorf("virtual: metadata = %v, want an empty map", m.Metadata)
	}

	// A static group reads with no rules, as an empty list: null, as the
	// configuration has them. A member with no end, and none for the group,
	// read as "": null.
	m = groupModel{Metadata: mapOf(t, nil)}
	got = &api.Group{ID: "id-2", Type: groupStatic, Roles: []string{"support-agent"}, Rules: []map[string][]string{},
		Members: []api.GroupMember{
			{Name: "billing-agent", ID: "e1"},
			{Name: "contractor-agent", ID: "e2", Until: past, Expired: true},
		}}
	if d := m.fromGroup(ctx, got); d.HasError() {
		t.Fatal(d)
	}
	if !m.Rules.IsNull() || !m.ValidUntil.IsNull() || !m.Roles.Equal(setOf(t, "support-agent")) {
		t.Errorf("static: rules %v, valid_until %v, roles %v", m.Rules, m.ValidUntil, m.Roles)
	}
	// An expired member stays until a write drops it: no diff for a group
	// nobody changes.
	if want := membersOf(t, member("billing-agent", ""), member("contractor-agent", past)); !m.Members.Equal(want) {
		t.Errorf("static: members = %v, want %v", m.Members, want)
	}
}

// The plan refuses a member whose membership ended when it writes the group,
// since the write drops it, and warns otherwise.
func TestGroupModifyPlan(t *testing.T) {
	ctx := context.Background()
	r := &groupResource{}
	var sresp resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sresp)
	s := sresp.Schema
	value := func(m groupModel) tftypes.Value {
		st := tfsdk.State{Schema: s, Raw: tftypes.NewValue(s.Type().TerraformType(ctx), nil)}
		if d := st.Set(ctx, m); d.HasError() {
			t.Fatal(d)
		}
		return st.Raw
	}
	none := tftypes.NewValue(s.Type().TerraformType(ctx), nil)
	ended := groupOf(t, groupStatic)
	ended.Members = membersOf(t, member("billing-agent", ""), member("contractor-agent", past))
	described := ended
	described.Description = types.StringValue("Changed.")
	later := groupOf(t, groupStatic)
	later.Members = membersOf(t, member("contractor-agent", future))

	const detail = "The membership of contractor-agent in sales-pilot ended on " + past + ". Remove it from the configuration."
	tests := []struct {
		name        string
		plan, state tftypes.Value
		wantError   bool
		wantWarning string
	}{
		{"created with an ended member", value(ended), none, true, ""},
		{"changed, an ended member kept", value(described), value(ended), true, ""},
		{"unchanged, an ended member", value(ended), value(ended), false, detail},
		{"a member that ends later", value(later), none, false, ""},
		{"destroyed", none, value(ended), false, ""},
	}
	for _, tt := range tests {
		resp := resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: s, Raw: tt.plan}}
		r.ModifyPlan(ctx, resource.ModifyPlanRequest{
			Plan:  tfsdk.Plan{Schema: s, Raw: tt.plan},
			State: tfsdk.State{Schema: s, Raw: tt.state},
		}, &resp)
		errs, warnings := resp.Diagnostics.Errors(), resp.Diagnostics.Warnings()
		switch {
		case tt.wantError:
			if len(errs) != 1 || !strings.Contains(errs[0].Detail(), "contractor-agent") ||
				!strings.Contains(errs[0].Detail(), "this plan makes") {
				t.Errorf("%s: errors = %v, want one for contractor-agent", tt.name, errs)
			}
		case tt.wantWarning != "":
			if len(errs) != 0 || len(warnings) != 1 || warnings[0].Detail() != tt.wantWarning {
				t.Errorf("%s: diagnostics = %v, want the warning %q", tt.name, resp.Diagnostics, tt.wantWarning)
			}
		default:
			if len(resp.Diagnostics) != 0 {
				t.Errorf("%s: diagnostics = %v, want none", tt.name, resp.Diagnostics)
			}
		}
	}
}

// namespace_path names the group's namespace from the root, whatever the
// provider's namespace.
func TestPathFromRoot(t *testing.T) {
	tests := []struct {
		provider string
		relative types.String
		want     types.String
	}{
		{"", types.StringNull(), types.StringValue("/")},
		{"", types.StringValue("team-a"), types.StringValue("team-a")},
		{"acme", types.StringNull(), types.StringValue("acme")},
		{"acme", types.StringValue("team-a/ci"), types.StringValue("acme/team-a/ci")},
		{"acme", types.StringUnknown(), types.StringUnknown()},
	}
	for _, tt := range tests {
		if got := pathFromRoot(tt.provider, tt.relative); !got.Equal(tt.want) {
			t.Errorf("pathFromRoot(%q, %s) = %s, want %s", tt.provider, tt.relative, got, tt.want)
		}
	}
}

// Every rule has a mount selector, and its exact values are auth mounts as
// Warden names them; a glob is the server's to check.
func TestTrustedMounts(t *testing.T) {
	ctx := t.Context()
	rule := func(selectors map[string][]string) types.Map {
		elems := map[string]attr.Value{}
		for k, vs := range selectors {
			l, d := types.ListValueFrom(ctx, types.StringType, vs)
			if d.HasError() {
				t.Fatal(d)
			}
			elems[k] = l
		}
		return types.MapValueMust(groupRuleType.ElemType, elems)
	}
	tests := []struct {
		name     string
		rule     map[string][]string
		wantPath string // of the error; "" for none
		want     string // in its detail
	}{
		{"a mount", map[string][]string{"mount": {"auth/spiffe/"}, "workload": {"/a"}}, "", ""},
		{"globs", map[string][]string{"mount": {"auth/*/", "auth/team-?/", `auth/a\*b`}}, "", ""},
		{"no mount selector", map[string][]string{"workload": {"/a"}}, "rules[0]", "Warden refuses a rule without one"},
		{"no trailing slash", map[string][]string{"mount": {"auth/spiffe/", "auth/ci"}}, `rules[0]["mount"][1]`,
			`write "auth/ci/"`},
		{"not an auth mount", map[string][]string{"mount": {"spiffe/"}}, `rules[0]["mount"][0]`,
			`such as "auth/spiffe/"`},
	}
	for _, tt := range tests {
		var resp validator.MapResponse
		trustedMounts{}.ValidateMap(ctx, validator.MapRequest{
			Path: path.Root("rules").AtListIndex(0), ConfigValue: rule(tt.rule),
		}, &resp)
		errs := resp.Diagnostics.Errors()
		if tt.wantPath == "" {
			if len(errs) != 0 {
				t.Errorf("%s: errors = %v, want none", tt.name, errs)
			}
			continue
		}
		if len(errs) != 1 || !strings.Contains(errs[0].Detail(), tt.want) {
			t.Errorf("%s: errors = %v, want one with %q", tt.name, errs, tt.want)
			continue
		}
		if wp, ok := errs[0].(diag.DiagnosticWithPath); !ok || wp.Path().String() != tt.wantPath {
			t.Errorf("%s: error %v, want it at %s", tt.name, errs[0], tt.wantPath)
		}
	}
}

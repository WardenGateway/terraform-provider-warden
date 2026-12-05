package provider

import (
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/stephnangue/warden/api"
)

// skillOf is a planned skill with the defaults.
func skillOf(t *testing.T) skillModel {
	t.Helper()
	return skillModel{
		Name:         types.StringValue("deploy-runbook"),
		Description:  types.StringValue("Ship a release."),
		Category:     types.StringValue(skillCustom),
		Body:         types.StringValue("# Deploy\n"),
		Requires:     types.ListValueMust(types.StringType, []attr.Value{}),
		Upstream:     types.StringValue(""),
		ProviderType: types.StringValue(""),
		Origin:       types.StringUnknown(),
	}
}

// Every field is sent, the empty ones too: an update keeps what it leaves
// out, so leaving one out would not clear it.
func TestSkillInput(t *testing.T) {
	ctx := t.Context()
	in, d := skillOf(t).input(ctx)
	if d.HasError() {
		t.Fatal(d)
	}
	if in.Requires == nil || len(in.Requires) != 0 || in.Upstream == nil || *in.Upstream != "" ||
		in.Provider == nil || *in.Provider != "" {
		t.Errorf("empty fields sent as %+v, want each set and empty", in)
	}
	if *in.Description != "Ship a release." || *in.Category != skillCustom || *in.Body != "# Deploy\n" {
		t.Errorf("input = %+v", in)
	}
	m := skillOf(t)
	m.Category = types.StringValue(skillProviderGuide)
	m.Requires = types.ListValueMust(types.StringType, []attr.Value{
		types.StringValue("troubleshooting"), types.StringValue("aws"),
	})
	m.Upstream = types.StringValue("AWS")
	m.ProviderType = types.StringValue("aws")
	in, d = m.input(ctx)
	if d.HasError() {
		t.Fatal(d)
	}
	if len(in.Requires) != 2 || in.Requires[0] != "troubleshooting" || in.Requires[1] != "aws" ||
		*in.Upstream != "AWS" || *in.Provider != "aws" || *in.Category != skillProviderGuide {
		t.Errorf("input = %+v", in)
	}
}

// A read leaves out what is empty: no requires is an empty list, and
// Warden's provider is provider_type.
func TestSkillFromSkill(t *testing.T) {
	m := skillOf(t)
	d := m.fromSkill(t.Context(), &api.Skill{
		Name: "deploy-runbook", Description: "Ship.", Category: skillProviderGuide, Body: "# B\n",
		Provider: "aws", Upstream: "AWS", Origin: "seed",
	})
	if d.HasError() {
		t.Fatal(d)
	}
	want := skillModel{
		Name:         types.StringValue("deploy-runbook"),
		Description:  types.StringValue("Ship."),
		Category:     types.StringValue(skillProviderGuide),
		Body:         types.StringValue("# B\n"),
		Requires:     types.ListValueMust(types.StringType, []attr.Value{}),
		Upstream:     types.StringValue("AWS"),
		ProviderType: types.StringValue("aws"),
		Origin:       types.StringValue("seed"),
	}
	if !m.Requires.Equal(want.Requires) || m.Description != want.Description || m.Category != want.Category ||
		m.Body != want.Body || m.Upstream != want.Upstream || m.ProviderType != want.ProviderType ||
		m.Origin != want.Origin || m.Name != want.Name {
		t.Errorf("read %+v, want %+v", m, want)
	}
	d = m.fromSkill(t.Context(), &api.Skill{Requires: []string{"troubleshooting"}})
	if d.HasError() {
		t.Fatal(d)
	}
	if !m.Requires.Equal(types.ListValueMust(types.StringType, []attr.Value{types.StringValue("troubleshooting")})) {
		t.Errorf("requires read as %s", m.Requires)
	}
}

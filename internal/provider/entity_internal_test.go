package provider

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/stephnangue/warden/api"
)

// sponsorObj is a sponsor of the configuration: no ns leaves the namespace
// out.
func sponsorObj(t *testing.T, group string, ns ...string) types.Object {
	t.Helper()
	m := entitySponsorModel{Group: types.StringValue(group), Namespace: types.StringNull()}
	if len(ns) > 0 {
		m.Namespace = types.StringValue(ns[0])
	}
	out, d := types.ObjectValueFrom(context.Background(), entitySponsorType.AttrTypes, m)
	if d.HasError() {
		t.Fatal(d)
	}
	return out
}

func profileObj(t *testing.T, purpose, runtime string) types.Object {
	t.Helper()
	out, d := types.ObjectValueFrom(context.Background(), entityProfileType.AttrTypes, entityProfileModel{
		Purpose: nullIfEmpty(purpose), Runtime: nullIfEmpty(runtime), Publisher: types.StringNull(),
	})
	if d.HasError() {
		t.Fatal(d)
	}
	return out
}

func aliasesOf(t *testing.T, aliases ...entityAliasModel) types.Set {
	t.Helper()
	out, d := types.SetValueFrom(context.Background(), entityAliasType, append([]entityAliasModel{}, aliases...))
	if d.HasError() {
		t.Fatal(d)
	}
	return out
}

func alias(mount, name string) entityAliasModel {
	return entityAliasModel{Mount: types.StringValue(mount), Name: types.StringValue(name)}
}

// entityOf is a planned entity: every attribute known, as the defaults make
// it, no profile, no sponsor.
func entityOf(t *testing.T) entityModel {
	return entityModel{
		Namespace:        types.StringNull(),
		Name:             types.StringValue("billing-agent"),
		Kind:             types.StringValue(entityAgent),
		Description:      types.StringValue(""),
		Profile:          types.ObjectNull(entityProfileType.AttrTypes),
		Metadata:         mapOf(t, nil),
		Aliases:          aliasesOf(t),
		State:            types.StringValue(entityActive),
		Sponsor:          types.ObjectNull(entitySponsorType.AttrTypes),
		SponsorStatus:    types.StringNull(),
		GovernedBy:       types.StringNull(),
		UngovernedReason: types.StringValue("no sponsor, no description"),
		ID:               types.StringValue("6c1e0f7a"),
	}
}

// Every descriptive field is sent, the empty ones too, so an update clears
// what the configuration leaves out; a profile sends only its fields.
func TestEntityInput(t *testing.T) {
	ctx := t.Context()
	in, d := entityOf(t).input(ctx)
	if d.HasError() {
		t.Fatal(d)
	}
	if in.Description == nil || *in.Description != "" {
		t.Errorf("description %v, want sent, empty", in.Description)
	}
	if in.Profile == nil || len(in.Profile) != 0 || in.Metadata == nil || len(in.Metadata) != 0 {
		t.Errorf("no profile and no metadata sent as %#v and %#v, want empty, not nil", in.Profile, in.Metadata)
	}
	if in.Kind != "" || in.Aliases != nil || in.NewName != "" || in.ExpectedHash != "" {
		t.Errorf("input sets %+v: kind and aliases go with a create, new_name and expected_hash with an update", in)
	}

	m := entityOf(t)
	m.Description = types.StringValue("Reconciles invoices nightly.")
	m.Profile = profileObj(t, "billing", "")
	m.Metadata = mapOf(t, map[string]string{"ticket": "OPS-1234"})
	in, d = m.input(ctx)
	if d.HasError() {
		t.Fatal(d)
	}
	if *in.Description != "Reconciles invoices nightly." || len(in.Profile) != 1 || in.Profile["purpose"] != "billing" ||
		in.Metadata["ticket"] != "OPS-1234" {
		t.Errorf("input = %+v", in)
	}
}

// fromEntity reads what Warden returned in the configuration's form: a
// profile with no field is null, as are its empty fields, and an entity
// governed or not leaves the other attribute null.
func TestEntityFromEntity(t *testing.T) {
	ctx := t.Context()
	got := &api.Entity{
		ID: "6c1e0f7a", Name: "invoice-reconciler", Kind: "agent", Description: "Reconciles invoices.",
		Profile: map[string]string{"runtime": "kubernetes"}, Metadata: nil, State: "suspended",
		Aliases: []api.EntityAlias{
			{Mount: "auth/spiffe/", MountAccessor: "auth_spiffe_1", Name: "spiffe://prod.acme.com/billing"},
			{Mount: "", MountAccessor: "auth_jwt_2", Name: "repo:acme/billing"}, // a mount disabled since
		},
		Sponsor:    &api.EntitySponsor{Group: "dev-admins", Namespace: "/"},
		GovernedBy: "warden",
	}
	m := entityOf(t)
	if d := m.fromEntity(ctx, got, "team-a"); d.HasError() {
		t.Fatal(d)
	}
	if m.ID.ValueString() != "6c1e0f7a" || m.Name.ValueString() != "invoice-reconciler" ||
		m.State.ValueString() != "suspended" || m.Description.ValueString() != "Reconciles invoices." {
		t.Errorf("read %+v", m)
	}
	if !m.Profile.Equal(profileObj(t, "", "kubernetes")) {
		t.Errorf("profile = %v, want runtime only, the others null", m.Profile)
	}
	if !m.Metadata.Equal(mapOf(t, nil)) {
		t.Errorf("no metadata read as %v, want {}", m.Metadata)
	}
	want := aliasesOf(t, alias("auth/spiffe/", "spiffe://prod.acme.com/billing"), alias("", "repo:acme/billing"))
	if !m.Aliases.Equal(want) {
		t.Errorf("aliases = %v, want %v", m.Aliases, want)
	}
	if !m.Sponsor.Equal(sponsorObj(t, "dev-admins", "/")) || m.SponsorStatus.ValueString() != sponsorAccepted {
		t.Errorf("sponsor = %v (%v), want dev-admins in the root, accepted", m.Sponsor, m.SponsorStatus)
	}
	if m.GovernedBy.ValueString() != "warden" || !m.UngovernedReason.IsNull() {
		t.Errorf("governed_by %v, ungoverned_reason %v; want warden, null", m.GovernedBy, m.UngovernedReason)
	}

	got.Profile = map[string]string{}
	got.GovernedBy, got.UngovernedReason = "", "no sponsor"
	got.Sponsor = nil
	if d := m.fromEntity(ctx, got, "team-a"); d.HasError() {
		t.Fatal(d)
	}
	if !m.Profile.IsNull() || !m.Sponsor.IsNull() || !m.SponsorStatus.IsNull() || !m.GovernedBy.IsNull() ||
		m.UngovernedReason.ValueString() != "no sponsor" {
		t.Errorf("profile %v, sponsor %v (%v), governed_by %v, ungoverned_reason %v; want null but the reason",
			m.Profile, m.Sponsor, m.SponsorStatus, m.GovernedBy, m.UngovernedReason)
	}
}

// The sponsor in state is the configuration's when it names the sponsor or
// the pending handover, so a handover no member has accepted yet is not a
// diff. Otherwise it is Warden's, in the configuration's form.
func TestSponsorOf(t *testing.T) {
	null := types.ObjectNull(entitySponsorType.AttrTypes)
	sp := func(group, ns string) *api.EntitySponsor { return &api.EntitySponsor{Group: group, Namespace: ns} }
	tests := []struct {
		name             string
		prior            types.Object
		sponsor, pending *api.EntitySponsor
		entityNS         string
		want             types.Object
		status           string
	}{
		{"pending, in the entity's namespace", sponsorObj(t, "platform-team"), nil, sp("platform-team", "team-a/"),
			"team-a", sponsorObj(t, "platform-team"), sponsorPending},
		{"accepted, in the root", sponsorObj(t, "dev-admins", "/"), sp("dev-admins", "/"), nil,
			"team-a", sponsorObj(t, "dev-admins", "/"), sponsorAccepted},
		{"accepted, a handover to another left alone", sponsorObj(t, "dev-admins", "/"), sp("dev-admins", "/"),
			sp("platform-team", "team-a/"), "team-a", sponsorObj(t, "dev-admins", "/"), sponsorAccepted},
		{"pending, the sponsor another", sponsorObj(t, "platform-team"), sp("dev-admins", "/"),
			sp("platform-team", "team-a/"), "team-a", sponsorObj(t, "platform-team"), sponsorPending},
		{"the entity's namespace written out", sponsorObj(t, "platform-team", "team-a"),
			sp("platform-team", "team-a/"), nil, "team-a", sponsorObj(t, "platform-team", "team-a"), sponsorAccepted},
		{"a parent namespace", sponsorObj(t, "leads", "team-a"), sp("leads", "team-a/"), nil,
			"team-a/dev", sponsorObj(t, "leads", "team-a"), sponsorAccepted},
		{"none in the configuration: the entity's namespace left out", null, sp("platform-team", "team-a/"), nil,
			"team-a", sponsorObj(t, "platform-team"), sponsorAccepted},
		{"none in the configuration: the root", null, sp("dev-admins", "/"), nil,
			"team-a", sponsorObj(t, "dev-admins", "/"), sponsorAccepted},
		{"none in the configuration: a parent", null, nil, sp("leads", "team-a/"),
			"team-a/dev", sponsorObj(t, "leads", "team-a"), sponsorPending},
		{"an entity of the root, its own namespace left out", null, sp("dev-admins", "/"), nil,
			"", sponsorObj(t, "dev-admins"), sponsorAccepted},
		{"the same name in another namespace", sponsorObj(t, "platform-team"), sp("platform-team", "/"), nil,
			"team-a", sponsorObj(t, "platform-team", "/"), sponsorAccepted},
		{"another group, accepted by its members", sponsorObj(t, "platform-team"), sp("billing-leads", "team-a/"), nil,
			"team-a", sponsorObj(t, "billing-leads"), sponsorAccepted},
		{"removed", sponsorObj(t, "platform-team"), nil, nil, "team-a", null, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, status, d := sponsorOf(t.Context(), tt.prior, &api.Entity{Sponsor: tt.sponsor, PendingSponsor: tt.pending},
				tt.entityNS)
			if d.HasError() {
				t.Fatal(d)
			}
			if !got.Equal(tt.want) || status.ValueString() != tt.status || status.IsNull() != (tt.status == "") {
				t.Errorf("sponsorOf = %v (%v), want %v (%q)", got, status, tt.want, tt.status)
			}
		})
	}
}

// What the configuration drops is released by accessor, which also names a
// mount disabled since; what it adds is claimed by path.
func TestAliasChanges(t *testing.T) {
	cur := []api.EntityAlias{
		{Mount: "auth/spiffe/", MountAccessor: "auth_spiffe_1", Name: "spiffe://prod.acme.com/billing"},
		{Mount: "auth/spiffe/", MountAccessor: "auth_spiffe_1", Name: "spiffe://staging.acme.com/billing"},
		{Mount: "", MountAccessor: "auth_jwt_2", Name: "repo:acme/billing"},
	}
	want := []entityAliasModel{
		alias("auth/spiffe/", "spiffe://prod.acme.com/billing"),
		alias("auth/k8s/", "system:serviceaccount:billing:agent"),
	}
	release, claim := aliasChanges(cur, want)
	sortRefs := func(refs []api.AliasRef) {
		slices.SortFunc(refs, func(a, b api.AliasRef) int { return strings.Compare(a.Name, b.Name) })
	}
	sortRefs(release)
	if w := []api.AliasRef{
		{MountAccessor: "auth_jwt_2", Name: "repo:acme/billing"},
		{MountAccessor: "auth_spiffe_1", Name: "spiffe://staging.acme.com/billing"},
	}; !slices.Equal(release, w) {
		t.Errorf("release = %+v, want %+v", release, w)
	}
	if w := []api.AliasRef{{Mount: "auth/k8s/", Name: "system:serviceaccount:billing:agent"}}; !slices.Equal(claim, w) {
		t.Errorf("claim = %+v, want %+v", claim, w)
	}
	if release, claim := aliasChanges(cur[:1], want[:1]); release != nil || claim != nil {
		t.Errorf("no change: release %+v, claim %+v", release, claim)
	}
}

// With a retired entity in state, every attribute the plan changes, or may
// change, is a replacement; the computed ones are not compared.
func TestRetiredChanges(t *testing.T) {
	state := entityOf(t)
	state.State = types.StringValue(entityRetired)
	plan := state
	plan.SponsorStatus = types.StringUnknown()
	plan.GovernedBy = types.StringUnknown()
	if got := retiredChanges(plan, state); len(got) != 0 {
		t.Errorf("no change: %v", got)
	}
	plan.Name = types.StringValue("invoice-reconciler")
	plan.State = types.StringValue(entityActive)
	plan.Aliases = types.SetUnknown(entityAliasType)
	want := path.Paths{path.Root("name"), path.Root("aliases"), path.Root("state")}
	if got := retiredChanges(plan, state); !slices.EqualFunc(got, want, path.Path.Equal) {
		t.Errorf("retiredChanges = %v, want %v", got, want)
	}
}

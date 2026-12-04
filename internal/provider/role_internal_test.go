package provider

import (
	"context"
	"errors"
	"maps"
	"slices"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/stephnangue/warden/api"
)

func setOf(t *testing.T, vs ...string) types.Set {
	t.Helper()
	elems := make([]attr.Value, 0, len(vs))
	for _, v := range vs {
		elems = append(elems, types.StringValue(v))
	}
	out, d := types.SetValue(types.StringType, elems)
	if d.HasError() {
		t.Fatal(d)
	}
	return out
}

// roleOf is a planned role: every attribute known, as the defaults make it.
func roleOf(t *testing.T, policies []string, metadata map[string]string) roleModel {
	return roleModel{
		Name:         types.StringValue("support-agent"),
		Description:  types.StringValue(""),
		Policies:     setOf(t, policies...),
		CredSpecName: types.StringValue(""),
		Skill:        types.StringValue(""),
		ProviderPath: types.StringValue(""),
		Metadata:     mapOf(t, metadata),
		GovernedOnly: types.BoolValue(false),
		KeyProofOnly: types.BoolValue(false),
	}
}

// Every field is sent, the empty ones too: an update clears what the
// configuration leaves out, since Warden keeps a field the body lacks.
func TestRoleInput(t *testing.T) {
	ctx := t.Context()
	in, d := roleOf(t, nil, nil).input(ctx)
	if d.HasError() {
		t.Fatal(d)
	}
	if in.Policies == nil || len(in.Policies) != 0 || in.Metadata == nil || len(in.Metadata) != 0 {
		t.Errorf("empty policies and metadata sent as %#v and %#v, want empty, not nil", in.Policies, in.Metadata)
	}
	if in.Description == nil || in.CredSpecName == nil || in.Skill == nil || in.ProviderPath == nil ||
		in.GovernedOnly == nil || in.KeyProofOnly == nil {
		t.Errorf("a field left out of the body: %+v", in)
	}
	if in.ExpectedHash != "" {
		t.Errorf("input sets expected_hash %q: only an update does", in.ExpectedHash)
	}

	m := roleOf(t, []string{"claude-messages", "audit-read"}, map[string]string{"team": "support"})
	m.Description = types.StringValue("Answers customers.")
	m.CredSpecName = types.StringValue("anthropic-support")
	m.Skill = types.StringValue("support-runbook")
	m.ProviderPath = types.StringValue("anthropic/")
	m.GovernedOnly, m.KeyProofOnly = types.BoolValue(true), types.BoolValue(true)
	in, d = m.input(ctx)
	if d.HasError() {
		t.Fatal(d)
	}
	slices.Sort(in.Policies)
	if !slices.Equal(in.Policies, []string{"audit-read", "claude-messages"}) ||
		!maps.Equal(in.Metadata, map[string]string{"team": "support"}) ||
		*in.Description != "Answers customers." || *in.CredSpecName != "anthropic-support" ||
		*in.Skill != "support-runbook" || *in.ProviderPath != "anthropic/" || !*in.GovernedOnly || !*in.KeyProofOnly {
		t.Errorf("input = %+v", in)
	}
}

func TestRoleFromRole(t *testing.T) {
	ctx := t.Context()
	got := &api.Role{Name: "support-agent", Description: "d", CredSpecName: "s", Skill: "k", ProviderPath: "p/",
		GovernedOnly: true, KeyProofOnly: true}
	tests := []struct {
		name         string
		prior        types.Map
		read         map[string]string
		wantMetadata map[string]string
	}{
		{"none on either side: the configuration's empty map", mapOf(t, nil), nil, map[string]string{}},
		{"the same labels: the configuration's", mapOf(t, map[string]string{"team": "a"}),
			map[string]string{"team": "a"}, map[string]string{"team": "a"}},
		{"a label changed by hand: Warden's", mapOf(t, map[string]string{"team": "a"}),
			map[string]string{"team": "b"}, map[string]string{"team": "b"}},
		{"after an import: Warden's", types.MapNull(types.StringType), nil, map[string]string{}},
	}
	for _, tt := range tests {
		m := roleModel{Metadata: tt.prior}
		got.Metadata = tt.read
		if d := m.fromRole(ctx, got); d.HasError() {
			t.Fatalf("%s: %v", tt.name, d)
		}
		var md map[string]string
		m.Metadata.ElementsAs(ctx, &md, false)
		if m.Metadata.IsNull() || !maps.Equal(md, tt.wantMetadata) {
			t.Errorf("%s: metadata = %v, want %v", tt.name, m.Metadata, tt.wantMetadata)
		}
		// Warden returns no policies as null: the set is empty, not null.
		if m.Policies.IsNull() || len(m.Policies.Elements()) != 0 {
			t.Errorf("%s: policies = %v, want an empty set", tt.name, m.Policies)
		}
		if m.Description.ValueString() != "d" || m.CredSpecName.ValueString() != "s" || m.Skill.ValueString() != "k" ||
			m.ProviderPath.ValueString() != "p/" || !m.GovernedOnly.ValueBool() || !m.KeyProofOnly.ValueBool() {
			t.Errorf("%s: fromRole = %+v", tt.name, m)
		}
	}
}

// fakeRoles answers each call with the next scripted answer of its kind, and
// records the expected_hash of each update.
type fakeRoles struct {
	t       *testing.T
	reads   []answer[*api.Role]
	updates []answer[*api.Role]
	calls   []string
	hashes  []string
}

func (f *fakeRoles) Read(context.Context, string) (*api.Role, error) {
	f.calls = append(f.calls, "read")
	return next(f.t, &f.reads, "read")
}

func (f *fakeRoles) Update(_ context.Context, _ string, in *api.RoleInput) (*api.Role, error) {
	f.calls = append(f.calls, "update")
	f.hashes = append(f.hashes, in.ExpectedHash)
	return next(f.t, &f.updates, "update")
}

func TestUpdateRole(t *testing.T) {
	var (
		conflict  = &api.ResponseError{StatusCode: 409, Errors: []string{"conflict"}}
		notFound  = &api.ResponseError{StatusCode: 404, Errors: []string{`role "support-agent" not found`}}
		forbidden = &api.ResponseError{StatusCode: 403, Errors: []string{"permission denied"}}
		badInput  = &api.ResponseError{StatusCode: 400, Errors: []string{"invalid skill"}}
		atH1      = answer[*api.Role]{v: &api.Role{Hash: "h1"}}
		atH2      = answer[*api.Role]{v: &api.Role{Hash: "h2"}}
	)
	tests := []struct {
		name      string
		updates   []answer[*api.Role]
		reads     []answer[*api.Role]
		wantErr   error
		wantCalls []string
	}{
		{"written", []answer[*api.Role]{atH2}, nil, nil, []string{"update"}},
		{"a 409, the role at another hash: changed", []answer[*api.Role]{{err: conflict}},
			[]answer[*api.Role]{atH2}, errRoleChanged, []string{"update", "read"}},
		{"a 409, the role gone: changed", []answer[*api.Role]{{err: conflict}},
			[]answer[*api.Role]{{err: notFound}}, errRoleChanged, []string{"update", "read"}},
		{"a 409, the role at the hash read: the server's", []answer[*api.Role]{{err: conflict}},
			[]answer[*api.Role]{atH1}, conflict, []string{"update", "read"}},
		{"a 409, the read refused: the server's", []answer[*api.Role]{{err: conflict}},
			[]answer[*api.Role]{{err: forbidden}}, conflict, []string{"update", "read"}},
		{"a 404: deleted since", []answer[*api.Role]{{err: notFound}}, nil, errRoleChanged, []string{"update"}},
		{"a 400: the server's, no read", []answer[*api.Role]{{err: badInput}}, nil, badInput, []string{"update"}},
	}
	for _, tt := range tests {
		f := &fakeRoles{t: t, updates: tt.updates, reads: tt.reads}
		out, err := updateRole(t.Context(), f, "support-agent", "h1", api.RoleInput{})
		if !errors.Is(err, tt.wantErr) {
			t.Errorf("%s: err = %v, want %v", tt.name, err, tt.wantErr)
		}
		if tt.wantErr == nil && (out == nil || out.Hash != "h2") {
			t.Errorf("%s: out = %+v, want the written role", tt.name, out)
		}
		if !slices.Equal(f.calls, tt.wantCalls) {
			t.Errorf("%s: calls = %v, want %v", tt.name, f.calls, tt.wantCalls)
		}
		if !slices.Equal(f.hashes, []string{"h1"}) {
			t.Errorf("%s: expected_hash sent = %q, want h1", tt.name, f.hashes)
		}
	}
}

func TestRoleHash(t *testing.T) {
	ctx := t.Context()
	o := roleOf(t, nil, nil).object()
	p := private{}
	if _, d := roleHash(ctx, p, o); !d.HasError() || d[0].Summary() != "No version of role support-agent to write over" {
		t.Errorf("no hash: diagnostics = %v", d)
	}
	if d := setRoleHash(ctx, p, "9f86d08"); d.HasError() {
		t.Fatal(d)
	}
	// Private state holds JSON only.
	if string(p[roleHashKey]) != `"9f86d08"` {
		t.Errorf("private state holds %s, want a JSON string", p[roleHashKey])
	}
	if h, d := roleHash(ctx, p, o); d.HasError() || h != "9f86d08" {
		t.Errorf("roleHash = %q, %v; want 9f86d08", h, d)
	}
}

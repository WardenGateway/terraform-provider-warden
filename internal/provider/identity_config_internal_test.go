package provider

import (
	"context"
	"errors"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/stephnangue/warden/api"
)

// identityConfigOf is a planned config: the defaults.
func identityConfigOf(t *testing.T) identityConfigModel {
	return identityConfigModel{
		Namespace:      types.StringNull(),
		UnknownAliases: types.StringValue(unknownAliasesObserve),
		ExemptMounts:   setOf(t),
		AutoAuthPath:   types.StringValue(""),
	}
}

// Every setting is sent, the empty ones too: a write keeps what it leaves
// out, so leaving one out would not clear it.
func TestIdentityConfigInput(t *testing.T) {
	ctx := t.Context()
	in, d := identityConfigOf(t).input(ctx)
	if d.HasError() {
		t.Fatal(d)
	}
	if in.UnknownAliases != unknownAliasesObserve || in.ExemptMounts == nil || len(in.ExemptMounts) != 0 ||
		in.AutoAuthPath == nil || *in.AutoAuthPath != "" || in.Force {
		t.Errorf("defaults sent as %+v, want observe, exempt_mounts empty, not nil, auto_auth_path \"\", no force", in)
	}
	m := identityConfigOf(t)
	m.UnknownAliases = types.StringValue(unknownAliasesDeny)
	m.ExemptMounts = setOf(t, "auth/builders/")
	m.AutoAuthPath = types.StringValue("auth/spiffe/")
	in, d = m.input(ctx)
	if d.HasError() {
		t.Fatal(d)
	}
	if in.UnknownAliases != unknownAliasesDeny || len(in.ExemptMounts) != 1 || in.ExemptMounts[0] != "auth/builders/" ||
		*in.AutoAuthPath != "auth/spiffe/" {
		t.Errorf("input = %+v", in)
	}
}

// mounts answers AuthInfoWithContext from a map of mount name to accessor,
// or with err.
type mounts struct {
	accessors map[string]string
	err       error
	asked     []string
}

func (m *mounts) AuthInfoWithContext(_ context.Context, path string) (*api.AuthMountOutput, error) {
	m.asked = append(m.asked, path)
	if m.err != nil {
		return nil, m.err
	}
	acc, ok := m.accessors[path]
	if !ok {
		return nil, &api.ResponseError{StatusCode: 404, Errors: []string{"no auth mount"}}
	}
	return &api.AuthMountOutput{Accessor: acc}, nil
}

// auto_auth_path is kept only while the mount at its path is the one it
// names: a mount replaced at the same path, or none there, reads as "", so
// the plan writes the path again.
func TestAutoAuthPath(t *testing.T) {
	failed := errors.New("connection refused")
	tests := []struct {
		name    string
		mounts  *mounts
		path    string
		want    string
		wantErr error
	}{
		{"the same mount", &mounts{accessors: map[string]string{"spiffe": "auth_spiffe_1"}}, "auth/spiffe/",
			"auth/spiffe/", nil},
		{"replaced at the same path", &mounts{accessors: map[string]string{"spiffe": "auth_spiffe_2"}}, "auth/spiffe/",
			"", nil},
		{"no mount there", &mounts{accessors: map[string]string{}}, "auth/spiffe/", "", nil},
		{"none set", &mounts{}, "", "", nil},
		{"the read failed", &mounts{err: failed}, "auth/spiffe/", "", failed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := autoAuthPath(t.Context(), tt.mounts,
				&api.IdentityConfig{AutoAuthPath: tt.path, AutoAuthMountAccessor: "auth_spiffe_1"})
			if got != tt.want || !errors.Is(err, tt.wantErr) {
				t.Errorf("autoAuthPath = %q, %v; want %q, %v", got, err, tt.want, tt.wantErr)
			}
			if tt.path != "" && (len(tt.mounts.asked) != 1 || tt.mounts.asked[0] != "spiffe") {
				t.Errorf("asked for %v, want the mount spiffe", tt.mounts.asked)
			}
			if tt.path == "" && len(tt.mounts.asked) != 0 {
				t.Errorf("asked for %v with no auto_auth_path", tt.mounts.asked)
			}
		})
	}
}

// An exempt mount disabled since reads as "": a diff with the configuration,
// whose apply names the mount now at the path.
func TestIdentityConfigFromConfig(t *testing.T) {
	m := identityConfigOf(t)
	d := m.fromConfig(t.Context(), &api.IdentityConfig{
		UnknownAliases: unknownAliasesDeny,
		ExemptMounts: []api.ExemptMount{
			{Mount: "auth/builders/", MountAccessor: "auth_cert_1"},
			{Mount: "", MountAccessor: "auth_cert_0"},
		},
		AutoAuthPath: "auth/spiffe/",
	}, "")
	if d.HasError() {
		t.Fatal(d)
	}
	if m.UnknownAliases.ValueString() != unknownAliasesDeny || !m.ExemptMounts.Equal(setOf(t, "", "auth/builders/")) ||
		m.AutoAuthPath.ValueString() != "" {
		t.Errorf("read %+v", m)
	}
}

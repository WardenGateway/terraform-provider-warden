package provider

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/WardenGateway/terraform-provider-warden/internal/diags"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/stephnangue/warden/api"
)

func mapOf(t *testing.T, m map[string]string) types.Map {
	t.Helper()
	elems := make(map[string]attr.Value, len(m))
	for k, v := range m {
		elems[k] = types.StringValue(v)
	}
	out, d := types.MapValue(types.StringType, elems)
	if d.HasError() {
		t.Fatal(d)
	}
	return out
}

// Read compares what Warden holds in clear; the rest keeps the declared value.
func TestCredentialConfigRead(t *testing.T) {
	declared := map[string]string{
		"vault_address": "https://vault.example.com",
		"role_id":       "role-1",
		"token":         "in-config-by-mistake",
		"cleared":       "x",
	}
	read := map[string]string{
		"vault_address": "https://vault.example.com",
		"role_id":       "role-2",               // rewritten by rotation
		"token":         credentialMask,         // a secret: can't be compared
		"cleared":       "",                     // an update cleared it
		"approle_mount": "approle",              // not declared: passed on for ReadSettings to skip
		"secret_id":     credentialMask,         // masked, not declared
		"ca_data":       "LS0tLS1CRUdJTi4uLg==", // in clear, not declared
	}
	got := credentialConfigRead(declared, read, []string{"role_id", "secret_id"})
	want := map[string]any{
		"vault_address": "https://vault.example.com",
		"role_id":       "role-1",
		"token":         "in-config-by-mistake",
		"approle_mount": "approle",
		"ca_data":       "LS0tLS1CRUdJTi4uLg==",
	}
	if !maps.Equal(got, want) {
		t.Errorf("credentialConfigRead =\n%v\nwant\n%v", got, want)
	}
}

func TestMaskedKeys(t *testing.T) {
	declared := map[string]string{"client_id": "c", "private_key": "k", "client_secret": "s"}
	read := map[string]string{"client_id": "c", "private_key": credentialMask, "client_secret": credentialMask,
		"refresh_token": credentialMask}
	if got, want := maskedKeys(declared, read), []string{"client_secret", "private_key"}; !slices.Equal(got, want) {
		t.Errorf("maskedKeys = %v, want %v", got, want)
	}
	if got := maskedKeys(map[string]string{"client_id": "c"}, read); got != nil {
		t.Errorf("maskedKeys = %v, want none", got)
	}
}

func TestCredentialCreate(t *testing.T) {
	got := credentialCreate(map[string]string{"token_url": "https://idp.example.com/token", "client_id": "c"},
		map[string]string{"client_secret": "s"})
	want := map[string]string{"token_url": "https://idp.example.com/token", "client_id": "c", "client_secret": "s"}
	if !maps.Equal(got, want) {
		t.Errorf("credentialCreate = %v, want %v", got, want)
	}
	if got := credentialCreate(nil, nil); len(got) != 0 {
		t.Errorf("credentialCreate(nil, nil) = %v, want empty", got)
	}
}

func TestCredentialUpdate(t *testing.T) {
	prior := map[string]string{"client_id": "c", "default_scopes": "read", "display_name": "Partner"}
	tests := []struct {
		name    string
		planned map[string]string
		removed []string
		wo      map[string]string
		sendWO  bool
		want    map[string]string
	}{
		{"nothing changed", prior, nil, map[string]string{"client_secret": "s"}, false, map[string]string{}},
		{"a value changed, a key added",
			map[string]string{"client_id": "c", "default_scopes": "read write", "display_name": "Partner",
				"auth_header_type": "bearer"},
			nil, nil, false,
			map[string]string{"default_scopes": "read write", "auth_header_type": "bearer"}},
		{"a key removed: cleared",
			map[string]string{"client_id": "c", "default_scopes": "read"},
			[]string{"display_name"}, nil, false,
			map[string]string{"display_name": ""}},
		{"config_wo's version changed: every key of it",
			prior, nil, map[string]string{"client_secret": "s2", "private_key": ""}, true,
			map[string]string{"client_secret": "s2", "private_key": ""}},
		{"a key moved to config_wo, its version changed: config_wo's value",
			map[string]string{"default_scopes": "read", "display_name": "Partner"},
			[]string{"client_id"}, map[string]string{"client_id": "c2"}, true,
			map[string]string{"client_id": "c2"}},
		{"a key moved to config_wo, no version: not cleared",
			map[string]string{"default_scopes": "read", "display_name": "Partner"},
			[]string{"client_id"}, map[string]string{"client_id": "c"}, false,
			map[string]string{}},
	}
	for _, tt := range tests {
		if got := credentialUpdate(tt.planned, prior, tt.removed, tt.wo, tt.sendWO); !maps.Equal(got, tt.want) {
			t.Errorf("%s: credentialUpdate = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestConfigWOSent(t *testing.T) {
	var (
		wo     = mapOf(t, map[string]string{"secret_id": "s"})
		none   = types.MapNull(types.StringType)
		v1, v2 = types.Int64Value(1), types.Int64Value(2)
		noVer  = types.Int64Null()
	)
	tests := []struct {
		name                  string
		wo                    types.Map
		version, priorVersion types.Int64
		creating, want        bool
	}{
		{"create", wo, noVer, noVer, true, true},
		{"create with a version", wo, v1, noVer, true, true},
		{"create without", none, noVer, noVer, true, false},
		{"update, version unchanged", wo, v1, v1, false, false},
		{"update, version raised", wo, v2, v1, false, true},
		{"update, version lowered", wo, v1, v2, false, true},
		{"update, version added: after an import too", wo, v1, noVer, false, true},
		{"update, no version ever: sent once, on create", wo, noVer, noVer, false, false},
		{"update, version removed: no longer versioned", wo, noVer, v1, false, false},
		{"update, both removed: a map can't say what to clear", none, noVer, v1, false, false},
	}
	for _, tt := range tests {
		if got := configWOSent(tt.wo, tt.version, tt.priorVersion, tt.creating); got != tt.want {
			t.Errorf("%s: configWOSent = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestKeysInBoth(t *testing.T) {
	config := mapOf(t, map[string]string{"role_id": "r", "secret_id": "s", "token": "t"})
	wo := mapOf(t, map[string]string{"secret_id": "s", "token": "t"})
	d := keysInBoth(config, wo)
	if d.ErrorsCount() != 2 {
		t.Fatalf("keysInBoth = %v, want two errors", d)
	}
	want := "secret_id is in config and in config_wo, so Terraform would send it twice. Keep it in config_wo if " +
		"it is a secret, and in config if it isn't."
	if got := d[0].Detail(); got != want {
		t.Errorf("detail =\n%s\nwant\n%s", got, want)
	}
	for _, tt := range []struct {
		name       string
		config, wo types.Map
	}{
		{"apart", mapOf(t, map[string]string{"role_id": "r"}), wo},
		{"no config_wo", config, types.MapNull(types.StringType)},
		{"config_wo unknown", config, types.MapUnknown(types.StringType)},
	} {
		if d := keysInBoth(tt.config, tt.wo); d.HasError() {
			t.Errorf("%s: keysInBoth = %v, want none", tt.name, d)
		}
	}
}

func TestStringSet(t *testing.T) {
	ctx := context.Background()
	got, d := stringSet(ctx, nil)
	if d.HasError() || got.IsNull() || len(got.Elements()) != 0 {
		t.Errorf("stringSet(nil) = %v, want an empty set", got)
	}
	got, d = stringSet(ctx, []string{"secret_id", "token"})
	if d.HasError() || len(got.Elements()) != 2 {
		t.Errorf("stringSet = %v, want two elements", got)
	}
}

func TestPlanSecrets(t *testing.T) {
	o := diags.Object{Type: "warden_credential_spec", Kind: "credential spec", Name: "partner-api"}
	apiKey := &api.CredentialTypeInfo{Type: "api_key", SensitiveFields: []string{"api_key"},
		UndeclaredFieldsSensitive: true, DeclaredFields: []string{"api_key", "secret_path"}}
	hvault := &api.CredentialTypeInfo{Type: "hvault", SensitiveFields: []string{"secret_id", "token"}}
	tests := []struct {
		name   string
		info   *api.CredentialTypeInfo
		config map[string]string
		want   []string
	}{
		{"a secret and a key the type doesn't declare", apiKey,
			map[string]string{"api_key": "k", "secret_path": "p", "api_ky": "k"},
			[]string{"api_key is a secret", "api_ky is not a key of the api_key type"}},
		{"declared keys only", apiKey, map[string]string{"secret_path": "p"}, nil},
		{"a type that declares none: only its secrets", hvault,
			map[string]string{"role_id": "r", "secret_id": "s", "token": "t"},
			[]string{"secret_id and token are secrets"}},
		{"no config", hvault, nil, nil},
	}
	for _, tt := range tests {
		var out diag.Diagnostics
		planSecrets(&out, o, tt.info.Type, tt.info, mapOf(t, tt.config))
		var got []string
		for _, d := range out {
			got = append(got, d.Summary())
		}
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s: errors %q, want %q", tt.name, got, tt.want)
		}
	}
}

// fakeSourceDeleter answers a delete with its warnings and error, and keeps
// the name it was asked to delete.
type fakeSourceDeleter struct {
	warnings []string
	err      error
	name     string
}

func (f *fakeSourceDeleter) DeleteCredentialSourceWithWarnings(_ context.Context, name string) ([]string, error) {
	f.name = name
	return f.warnings, f.err
}

// A delete shows the server's warnings, and takes a source already gone for
// deleted.
func TestDeleteCredentialSource(t *testing.T) {
	const unrevoked = "2 credential(s) issued by the source could not be revoked and stay valid until they expire; the server log has their lease IDs"
	tests := []struct {
		name             string
		answer           fakeSourceDeleter
		errors, warnings int
	}{
		{"deleted with a warning", fakeSourceDeleter{warnings: []string{unrevoked}}, 0, 1},
		{"deleted", fakeSourceDeleter{}, 0, 0},
		{"already gone", fakeSourceDeleter{err: &api.ResponseError{StatusCode: 404, Errors: []string{"source not found"}}}, 0, 0},
		{"a 404 not from Warden", fakeSourceDeleter{err: &api.ResponseError{StatusCode: 404, RawError: true}}, 1, 0},
		{"refused", fakeSourceDeleter{err: errors.New("boom")}, 1, 0},
	}
	for _, tt := range tests {
		var out diag.Diagnostics
		deleteCredentialSource(t.Context(), &tt.answer, nil, &out, "Deleting credential source vault-src", "vault-src")
		if tt.answer.name != "vault-src" {
			t.Errorf("%s: deleted %q, want vault-src", tt.name, tt.answer.name)
		}
		if got := out.ErrorsCount(); got != tt.errors {
			t.Errorf("%s: %d errors, want %d: %v", tt.name, got, tt.errors, out)
		}
		if got := out.WarningsCount(); got != tt.warnings {
			t.Errorf("%s: %d warnings, want %d: %v", tt.name, got, tt.warnings, out)
		}
		if tt.warnings > 0 && !strings.Contains(out.Warnings()[0].Detail(), unrevoked) {
			t.Errorf("%s: warning %q, want it to hold %q", tt.name, out.Warnings()[0].Detail(), unrevoked)
		}
	}
}

func TestChangedDuration(t *testing.T) {
	if got := changedDuration(time.Hour, time.Hour); got != nil {
		t.Errorf("changedDuration(1h, 1h) = %v, want nil", *got)
	}
	if got := changedDuration(0, time.Hour); got == nil || *got != 0 {
		t.Errorf("changedDuration(0, 1h) = %v, want 0s", got)
	}
}

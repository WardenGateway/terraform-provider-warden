package provider

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/WardenGateway/terraform-provider-warden/internal/tfutil"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func TestOIDCWriteOnly(t *testing.T) {
	str := func(s string) types.String {
		if s == "" {
			return types.StringNull()
		}
		return types.StringValue(s)
	}
	num := func(n int64) types.Int64 {
		if n == 0 {
			return types.Int64Null()
		}
		return types.Int64Value(n)
	}
	// oidc is a model with client_auth, the secret and the key, each with
	// its version: 0 is null.
	oidc := func(auth, secret string, secretVersion int64, key string, keyVersion int64) *authOIDCModel {
		return &authOIDCModel{ClientAuth: str(auth),
			ClientSecretWO: str(secret), ClientSecretWOVersion: num(secretVersion),
			PrivateKeyWO: str(key), PrivateKeyWOVersion: num(keyVersion)}
	}
	tests := []struct {
		name          string
		config, prior *authOIDCModel
		want          map[string]any
	}{
		{"create", oidc(clientAuthSecret, "s1", 0, "", 0), nil,
			map[string]any{"client_secret": "s1"}},
		{"the same version", oidc(clientAuthSecret, "s2", 1, "", 0), oidc(clientAuthSecret, "", 1, "", 0),
			map[string]any{}},
		{"a new version", oidc(clientAuthSecret, "s2", 2, "", 0), oidc(clientAuthSecret, "", 1, "", 0),
			map[string]any{"client_secret": "s2"}},
		// Warden drops the secret when client_auth changes: an unversioned
		// one is sent again.
		{"client_auth changed back", oidc(clientAuthSecret, "s1", 0, "", 0), oidc(clientAuthNone, "", 0, "", 0),
			map[string]any{"client_secret": "s1"}},
		{"to private_key_jwt", oidc(clientAuthKeyJWT, "", 0, "k1", 0), oidc(clientAuthSecret, "", 3, "", 0),
			map[string]any{"private_key": "k1", "client_secret": ""}},
		{"the key and its version removed", oidc(clientAuthNone, "", 0, "", 0), oidc(clientAuthNone, "", 0, "", 1),
			map[string]any{"private_key": ""}},
		{"unchanged, unversioned", oidc(clientAuthKeyJWT, "", 0, "k1", 0), oidc(clientAuthKeyJWT, "", 0, "", 0),
			map[string]any{}},
	}
	for _, tt := range tests {
		plan := &authOIDCModel{ClientAuth: tt.config.ClientAuth}
		cfg := map[string]any{}
		plan.writeOnly(cfg, tt.config, tt.prior)
		if fmt.Sprint(cfg) != fmt.Sprint(tt.want) {
			t.Errorf("%s: sent %v, want %v", tt.name, cfg, tt.want)
		}
	}
}

func TestMFAOptions(t *testing.T) {
	ctx := context.Background()
	read := func(data map[string]any) (types.Object, diag.Diagnostics) {
		r := &configRead{data: data, action: "Reading"}
		return mfaOptionsRead(r), r.diags
	}

	// A mount never configured: the plan writes the config.
	if got, d := read(map[string]any{}); d.HasError() || !got.IsNull() {
		t.Errorf("no key read as %s (%v), want null", got, d)
	}
	// Unset: {}, the default.
	if got, d := read(map[string]any{"mfa_options": map[string]any{}}); d.HasError() || !got.Equal(noMFAOptions) {
		t.Errorf("{} read as %s (%v), want the default", got, d)
	}
	got, d := read(map[string]any{"mfa_options": map[string]any{
		"require":              map[string]any{"amr": []any{"mfa", "hwk"}},
		"reauthenticate_after": "1h0m0s",
	}})
	if d.HasError() {
		t.Fatal(d)
	}
	want := types.ObjectValueMust(mfaOptionsTypes, map[string]attr.Value{
		"require": types.MapValueMust(types.ListType{ElemType: types.StringType}, map[string]attr.Value{
			"amr": types.ListValueMust(types.StringType, []attr.Value{types.StringValue("mfa"), types.StringValue("hwk")}),
		}),
		"reauthenticate_after": tfutil.DurationValue("1h"),
	})
	if !got.Equal(want) {
		t.Errorf("read %s, want %s", got, want)
	}
	// Written back as Warden reads it.
	cfg, d := mfaOptionsConfig(ctx, got)
	if d.HasError() || fmt.Sprint(cfg) != "map[reauthenticate_after:1h require:map[amr:[mfa hwk]]]" {
		t.Errorf("wrote %v (%v)", cfg, d)
	}
	if cfg, _ := mfaOptionsConfig(ctx, noMFAOptions); len(cfg) != 0 {
		t.Errorf("unset wrote %v, want {}", cfg)
	}
	if _, d := read(map[string]any{"mfa_options": map[string]any{"require": "amr"}}); !d.HasError() {
		t.Error("a require that is not a map was read")
	}
}

func TestSessionFloorWarning(t *testing.T) {
	for v, warns := range map[string]bool{"5m": true, "300": true, "1m": true, "5m1s": false, "1h": false, "0s": false} {
		var resp validator.StringResponse
		sessionFloorWarning{}.ValidateString(context.Background(),
			validator.StringRequest{Path: path.Root("session_ttl"), ConfigValue: types.StringValue(v)}, &resp)
		if got := resp.Diagnostics.WarningsCount() == 1; got != warns || resp.Diagnostics.HasError() {
			t.Errorf("%s: %v, want a warning: %v", v, resp.Diagnostics, warns)
		}
	}
}

func TestOIDCClientAuthRule(t *testing.T) {
	tests := []struct {
		auth, secret, key, cert string
		want                    []string
	}{
		{"", "s", "", "", nil},
		{clientAuthSecret, "", "", "", []string{`client_auth "client_secret" needs client_secret_wo`}},
		{clientAuthSecret, "s", "k", "c", []string{`private_key_wo is not used with client_auth "client_secret"`,
			`client_certificate is not used with client_auth "client_secret"`}},
		{clientAuthKeyJWT, "", "k", "c", nil},
		{clientAuthKeyJWT, "s", "", "", []string{`client_auth "private_key_jwt" needs private_key_wo`,
			`client_secret_wo is not used with client_auth "private_key_jwt"`}},
		{clientAuthNone, "", "", "", nil},
		{clientAuthNone, "", "k", "", []string{`private_key_wo is not used with client_auth "none"`}},
	}
	for _, tt := range tests {
		m := &authOIDCModel{
			ClientAuth: types.StringValue(tt.auth), ClientSecretWO: types.StringValue(tt.secret),
			PrivateKeyWO: types.StringValue(tt.key), ClientCertificate: types.StringValue(tt.cert),
		}
		if tt.auth == "" {
			m.ClientAuth = types.StringNull()
		}
		var d diag.Diagnostics
		oidcClientAuthRule(m, &d)
		var got []string
		for _, e := range d.Errors() {
			got = append(got, e.Detail())
		}
		if len(got) != len(tt.want) {
			t.Errorf("%+v: got %q, want %q", tt, got, tt.want)
			continue
		}
		for i := range got {
			if !strings.Contains(got[i], tt.want[i]) {
				t.Errorf("%+v: got %q, want it to hold %q", tt, got[i], tt.want[i])
			}
		}
	}
}

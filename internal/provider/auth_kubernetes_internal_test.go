package provider

import (
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"
)

func TestWriteOnlySecret(t *testing.T) {
	var (
		none   = types.StringNull()
		secret = types.StringValue("s3cret")
		v1, v2 = types.Int64Value(1), types.Int64Value(2)
		noVer  = types.Int64Null()
	)
	tests := []struct {
		name                  string
		value                 types.String
		version, priorVersion types.Int64
		creating              bool
		wantSent              bool
		want                  string
	}{
		{"create with the secret", secret, noVer, noVer, true, true, "s3cret"},
		{"create with the secret and a version", secret, v1, noVer, true, true, "s3cret"},
		{"create without", none, noVer, noVer, true, false, ""},
		{"update, version unchanged", secret, v1, v1, false, false, ""},
		{"update, version raised", secret, v2, v1, false, true, "s3cret"},
		{"update, version lowered", secret, v1, v2, false, true, "s3cret"},
		{"update, version added", secret, v1, noVer, false, true, "s3cret"},
		{"update, no version ever: sent once, on create", secret, noVer, noVer, false, false, ""},
		{"update, version removed, secret kept: no longer versioned", secret, noVer, v1, false, false, ""},
		{"update, both removed: cleared", none, noVer, v1, false, true, ""},
		{"update, both removed, never versioned: nothing to know", none, noVer, noVer, false, false, ""},
	}
	for _, tt := range tests {
		got, sent := writeOnlySecret(tt.value, tt.version, tt.priorVersion, tt.creating)
		if sent != tt.wantSent || got != tt.want {
			t.Errorf("%s: (%q, %v), want (%q, %v)", tt.name, got, sent, tt.want, tt.wantSent)
		}
	}
}

// The token is in the config write when writeOnlySecret says so, and out of
// it otherwise: left out, Warden keeps the stored one.
func TestKubernetesWriteOnly(t *testing.T) {
	config := &authKubernetesModel{
		TokenReviewerJWTWO:        types.StringValue("reviewer-token"),
		TokenReviewerJWTWOVersion: types.Int64Value(2),
	}
	plan := &authKubernetesModel{TokenReviewerJWTWOVersion: types.Int64Value(2)}

	cfg := map[string]any{}
	plan.writeOnly(cfg, config, nil)
	if cfg["token_reviewer_jwt"] != "reviewer-token" {
		t.Errorf("create sent %v, want the token", cfg)
	}

	cfg = map[string]any{}
	plan.writeOnly(cfg, config, &authKubernetesModel{TokenReviewerJWTWOVersion: types.Int64Value(1)})
	if cfg["token_reviewer_jwt"] != "reviewer-token" {
		t.Errorf("a new version sent %v, want the token", cfg)
	}

	cfg = map[string]any{}
	plan.writeOnly(cfg, config, &authKubernetesModel{TokenReviewerJWTWOVersion: types.Int64Value(2)})
	if _, ok := cfg["token_reviewer_jwt"]; ok {
		t.Errorf("the same version sent %v, want the token left out", cfg)
	}

	cfg = map[string]any{}
	removed := &authKubernetesModel{TokenReviewerJWTWO: types.StringNull(), TokenReviewerJWTWOVersion: types.Int64Null()}
	plan.writeOnly(cfg, removed, &authKubernetesModel{TokenReviewerJWTWOVersion: types.Int64Value(2)})
	if v, ok := cfg["token_reviewer_jwt"]; !ok || v != "" {
		t.Errorf("both removed sent %v, want token_reviewer_jwt = \"\"", cfg)
	}
}

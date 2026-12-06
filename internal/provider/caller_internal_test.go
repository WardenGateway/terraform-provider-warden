package provider

import (
	"strings"
	"testing"
	"time"

	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func TestCallerFrom(t *testing.T) {
	expires := time.Date(2026, 12, 3, 19, 0, 0, 0, time.FixedZone("CET", 3600))

	t.Run("introspected", func(t *testing.T) {
		m := callerFrom(wardenclient.Caller{
			Credential:     "ticket",
			Namespace:      "team-a",
			Principal:      "ada@example.com",
			NativeIdentity: "ada",
			Kind:           "human",
			Entity:         &wardenclient.Entity{Name: "ada", ID: "ent-1", State: "active", Governed: true},
			ExpiresAt:      expires,
			KeyBound:       true,
			Introspected:   true,
		}, "warden-admin")

		want := callerModel{
			Credential:     types.StringValue("ticket"),
			Namespace:      types.StringValue("team-a"),
			Principal:      types.StringValue("ada@example.com"),
			NativeIdentity: types.StringValue("ada"),
			Kind:           types.StringValue("human"),
			Role:           types.StringValue("warden-admin"),
			ExpiresAt:      types.StringValue("2026-12-03T18:00:00Z"),
			KeyBound:       types.BoolValue(true),
		}
		got := m
		got.Entity = nil
		if got != want {
			t.Errorf("model = %+v, want %+v", got, want)
		}
		if m.Entity == nil || m.Entity.Name.ValueString() != "ada" || !m.Entity.Governed.ValueBool() {
			t.Errorf("entity = %+v", m.Entity)
		}
	})

	t.Run("no alias source, no entity", func(t *testing.T) {
		m := callerFrom(wardenclient.Caller{Credential: "ticket", Principal: "ada@example.com", Kind: "human", Introspected: true}, "r")
		if !m.NativeIdentity.IsNull() || m.Entity != nil {
			t.Errorf("native_identity = %v, entity = %+v, want both null", m.NativeIdentity, m.Entity)
		}
		if !m.ExpiresAt.IsNull() {
			t.Errorf("expires_at = %v, want null for a credential with no expiry", m.ExpiresAt)
		}
		if m.Namespace.ValueString() != "/" {
			t.Errorf("namespace = %v, want \"/\" for the root", m.Namespace)
		}
	})

	// Warden did not say who the caller is: what only it says is null, the
	// rest comes from the session.
	t.Run("fallback", func(t *testing.T) {
		m := callerFrom(wardenclient.Caller{
			Credential: "ticket",
			Namespace:  "team-a",
			ExpiresAt:  expires,
			KeyBound:   true,
		}, "warden-admin")
		if !m.Principal.IsNull() || !m.Kind.IsNull() || !m.NativeIdentity.IsNull() || m.Entity != nil {
			t.Errorf("model = %+v, want principal, kind, native_identity and entity null", m)
		}
		if m.Credential.ValueString() != "ticket" || m.Namespace.ValueString() != "team-a" ||
			m.ExpiresAt.ValueString() != "2026-12-03T18:00:00Z" || !m.KeyBound.ValueBool() || m.Role.ValueString() != "warden-admin" {
			t.Errorf("model = %+v, want the session's values", m)
		}
	})
}

// A JWT is replaced during the run: no expiry, and no key to prove.
func TestCallerFrom_JWT(t *testing.T) {
	m := callerFrom(wardenclient.Caller{Credential: "jwt", Principal: "repo:acme/infra", Kind: "agent", Introspected: true}, "infra-pipeline")
	if m.Credential.ValueString() != "jwt" || !m.ExpiresAt.IsNull() || m.KeyBound.ValueBool() {
		t.Errorf("model = %+v, want jwt, no expiry and no key", m)
	}
}

// Introspection may have refused a JWT with another status than 403.
func TestNotIntrospected(t *testing.T) {
	session := notIntrospected(wardenclient.SignInInfo{Method: "session", Namespace: "team-a"})
	if !strings.HasPrefix(session, "sys/introspect/self was refused (403) in namespace team-a, so principal") {
		t.Errorf("session: %s", session)
	}
	jwt := notIntrospected(wardenclient.SignInInfo{Method: "jwt", Namespace: "team-a"})
	if strings.Contains(jwt, "403") || !strings.Contains(jwt, "If the role has a provider_path") {
		t.Errorf("jwt: %s", jwt)
	}
}

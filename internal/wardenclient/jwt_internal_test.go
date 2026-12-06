package wardenclient

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// makeJWT builds a JWT whose second part holds claims. The signature is
// made up: the provider never verifies one.
func makeJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return jwtWithPayload(string(payload))
}

// jwtWithPayload builds a JWT whose second part is payload, as given.
func jwtWithPayload(payload string) string {
	enc := base64.RawURLEncoding
	return enc.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." +
		enc.EncodeToString([]byte(payload)) + ".c2lnbmF0dXJl"
}

func TestParseJWT_Claims(t *testing.T) {
	raw := makeJWT(t, map[string]any{
		"iss": "https://token.actions.githubusercontent.com",
		"sub": "repo:acme/infra:environment:production",
		"aud": "warden",
		"iat": 1765000000,
		"exp": 1765000300,
	})
	tok, err := ParseJWT("\n  " + raw + "\n")
	if err != nil {
		t.Fatal(err)
	}
	if tok.Value() != raw {
		t.Errorf("Value() keeps the white space around the token")
	}
	want := Claims{
		Issuer:    "https://token.actions.githubusercontent.com",
		Subject:   "repo:acme/infra:environment:production",
		Audience:  []string{"warden"},
		IssuedAt:  time.Unix(1765000000, 0).UTC(),
		ExpiresAt: time.Unix(1765000300, 0).UTC(),
	}
	if got := tok.Claims(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("claims\n got %+v\nwant %+v", got, want)
	}
	if tok.Expired(time.Unix(1765000299, 0)) || !tok.Expired(time.Unix(1765000300, 0)) {
		t.Errorf("a token expires at its exp, not before")
	}
}

func TestParseJWT_Accepted(t *testing.T) {
	tests := []struct {
		name  string
		value string
		check func(*testing.T, Claims)
	}{
		{
			name:  "no exp, as the kubernetes mount admits",
			value: jwtWithPayload(`{"sub":"system:serviceaccount:ci:terraform"}`),
			check: func(t *testing.T, c Claims) {
				if !c.ExpiresAt.IsZero() {
					t.Errorf("ExpiresAt = %v, want zero", c.ExpiresAt)
				}
			},
		},
		{
			name:  "aud as a list",
			value: jwtWithPayload(`{"aud":["warden","https://warden.example.com"]}`),
			check: func(t *testing.T, c Claims) {
				if strings.Join(c.Audience, ",") != "warden,https://warden.example.com" {
					t.Errorf("Audience = %q", c.Audience)
				}
			},
		},
		{
			name:  "exp with a fraction",
			value: jwtWithPayload(`{"exp":1765000300.5}`),
			check: func(t *testing.T, c Claims) {
				if want := time.Unix(1765000300, 500_000_000).UTC(); !c.ExpiresAt.Equal(want) {
					t.Errorf("ExpiresAt = %v, want %v", c.ExpiresAt, want)
				}
			},
		},
		{
			name:  "a padded second part",
			value: "eyJhbGciOiJub25lIn0." + base64.URLEncoding.EncodeToString([]byte(`{"exp":1765000300}`)) + ".c2ln",
			check: func(t *testing.T, c Claims) {
				if c.ExpiresAt.IsZero() {
					t.Errorf("exp not read")
				}
			},
		},
		{
			name:  "iat that is not a time is left out",
			value: jwtWithPayload(`{"iat":"yesterday","exp":1765000300}`),
			check: func(t *testing.T, c Claims) {
				if !c.IssuedAt.IsZero() {
					t.Errorf("IssuedAt = %v, want zero", c.IssuedAt)
				}
			},
		},
		{
			name:  "claims of the wrong type read as none",
			value: jwtWithPayload(`{"iss":42,"sub":["a"],"aud":{"x":1}}`),
			check: func(t *testing.T, c Claims) {
				if c.Issuer != "" || c.Subject != "" || c.Audience != nil {
					t.Errorf("claims = %+v, want none", c)
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tok, err := ParseJWT(tt.value)
			if err != nil {
				t.Fatal(err)
			}
			tt.check(t, tok.Claims())
		})
	}
}

func TestParseJWT_Malformed(t *testing.T) {
	tests := []struct {
		name   string
		value  string
		reason string
	}{
		{"a Warden token", "wds.c2VjcmV0dG9rZW52YWx1ZQ", "a JWT has 3 parts separated by dots, and this has 2"},
		{"one part", "c2VjcmV0dG9rZW52YWx1ZQ", "a JWT has 3 parts separated by dots, and this has 1"},
		{"four parts", "a.b.c.d", "a JWT has 3 parts separated by dots, and this has 4"},
		{"not base64url", "eyJhbGciOiJub25lIn0.not*base64.c2ln", "its second part is not base64url"},
		{"an array", jwtWithPayload(`["exp",1765000300]`), "its claims are not a JSON object"},
		{"null", jwtWithPayload(`null`), "its claims are not a JSON object"},
		{"trailing data", jwtWithPayload(`{"exp":1765000300} {}`), "its claims are not a JSON object"},
		{"not JSON", jwtWithPayload(`exp=1765000300`), "its claims are not a JSON object"},
		{"exp a string", jwtWithPayload(`{"exp":"1765000300"}`), "its exp claim is not a number"},
		{"exp null", jwtWithPayload(`{"exp":null}`), "its exp claim is not a number"},
		{"exp below zero", jwtWithPayload(`{"exp":-1}`), "its exp claim is not a time"},
		{"exp past year 9999", jwtWithPayload(`{"exp":1e18}`), "its exp claim is not a time"},
		{"longer than 64 KiB", jwtWithPayload(`{"pad":"` + strings.Repeat("x", MaxTokenSize) + `"}`), "it is longer than 64 KiB"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseJWT(tt.value)
			var jwtErr *JWTError
			if !errors.As(err, &jwtErr) || jwtErr.Kind != JWTMalformed {
				t.Fatalf("err = %v, want a JWTMalformed", err)
			}
			if jwtErr.Reason != tt.reason {
				t.Errorf("Reason = %q, want %q", jwtErr.Reason, tt.reason)
			}
			if strings.Contains(err.Error(), "c2VjcmV0") || (len(tt.value) > 20 && strings.Contains(err.Error(), tt.value)) {
				t.Errorf("the error prints the value: %v", err)
			}
		})
	}
}

func TestToken_NeverPrinted(t *testing.T) {
	raw := makeJWT(t, map[string]any{"sub": "canary-subject", "exp": 1765000300})
	tok, err := ParseJWT(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{fmt.Sprint(tok), fmt.Sprintf("%v %+v %#v %s", tok, tok, tok, tok)} {
		if strings.Contains(s, raw) || strings.Contains(s, strings.Split(raw, ".")[1]) {
			t.Errorf("a format verb prints the token: %s", s)
		}
	}
}

func TestCleanClaim(t *testing.T) {
	tests := []struct {
		name, in, want string
	}{
		{"plain", "repo:acme/infra:ref:refs/heads/main", "repo:acme/infra:ref:refs/heads/main"},
		{"control characters", "repo\x1b[31m:acme\r\n/infra\x00", "repo[31m:acme/infra"},
		{"a bidirectional override", "user\u202Eexe.txt", "userexe.txt"},
		{"a zero-width space", "ad\u200Bmin", "admin"},
		{"invalid UTF-8", "ok\xff", "ok�"},
		{"cut at 200 characters", strings.Repeat("é", 250), strings.Repeat("é", 200) + "…"},
		{"exactly 200 characters", strings.Repeat("a", 200), strings.Repeat("a", 200)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := cleanClaim(tt.in); got != tt.want {
				t.Errorf("cleanClaim(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestParseJWT_AudienceCut(t *testing.T) {
	aud := make([]string, 15)
	for i := range aud {
		aud[i] = fmt.Sprintf("aud-%d", i)
	}
	tok, err := ParseJWT(makeJWT(t, map[string]any{"aud": aud}))
	if err != nil {
		t.Fatal(err)
	}
	if got := tok.Claims().Audience; len(got) != maxAudiences || got[0] != "aud-0" {
		t.Errorf("Audience = %q, want the first %d", got, maxAudiences)
	}
}

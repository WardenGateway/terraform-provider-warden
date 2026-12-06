package wardenclient

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// MaxTokenSize is the longest JWT the provider reads, from a file or a
// variable. An ID token is a few kilobytes; anything longer is not one.
const MaxTokenSize = 64 << 10

// maxClaimLength is where a claim printed in a message is cut, in characters.
const maxClaimLength = 200

// maxAudiences is how many audiences a message lists.
const maxAudiences = 10

// latestExp is the latest exp the provider takes as a time: the end of year
// 9999. Beyond it, or below zero, exp is not a time.
const latestExp = 253402300799

// Token is a JWT the provider presents. Nothing in it is verified: the
// provider has no key, and whether the token is valid is Warden's to say.
// Its claims decide when to read a new token and what a message says.
//
// The token itself is never printed: String and GoString hide it, so a
// format verb or a log of the value can't leak it.
type Token struct {
	raw    string
	claims Claims
}

// Value is the token as it is sent in the Authorization header.
func (t *Token) Value() string { return t.raw }

// Claims is what was read of the token's claims, cleaned for a message.
func (t *Token) Claims() Claims { return t.claims }

// Expired is whether the token's exp has passed at now. A token with no exp
// never expires here: Warden alone decides.
func (t *Token) Expired(now time.Time) bool {
	return !t.claims.ExpiresAt.IsZero() && !now.Before(t.claims.ExpiresAt)
}

func (t *Token) String() string   { return "JWT(hidden)" }
func (t *Token) GoString() string { return "JWT(hidden)" }

// Claims are a JWT's claims as the provider read them, unverified. The
// strings are cleaned (control and format characters removed, cut at 200
// characters), because the token is input the provider did not write and a
// message goes to a terminal.
type Claims struct {
	Issuer   string
	Subject  string
	Audience []string
	// IssuedAt and ExpiresAt are zero when the claim is absent.
	IssuedAt  time.Time
	ExpiresAt time.Time
}

// ParseJWT reads a JWT's claims without verifying it. White space around
// the token is dropped. It returns a *JWTError of kind JWTMalformed whose
// Reason says what is wrong, and never the token itself; the caller sets
// the error's Source.
func ParseJWT(value string) (*Token, error) {
	value = strings.TrimSpace(value)
	malformed := func(reason string) error {
		return &JWTError{Kind: JWTMalformed, Reason: reason}
	}
	if len(value) > MaxTokenSize {
		return nil, malformed("it is longer than 64 KiB")
	}
	parts := strings.Split(value, ".")
	if len(parts) != 3 {
		return nil, malformed(fmt.Sprintf("a JWT has 3 parts separated by dots, and this has %d", len(parts)))
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return nil, malformed("its second part is not base64url")
	}

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(payload, &raw); err != nil || raw == nil {
		return nil, malformed("its claims are not a JSON object")
	}

	claims := Claims{
		Issuer:   cleanClaim(stringClaim(raw["iss"])),
		Subject:  cleanClaim(stringClaim(raw["sub"])),
		Audience: audienceClaim(raw["aud"]),
	}
	// iat is for messages only: one that is not a time is left out.
	claims.IssuedAt, _ = timeClaim(raw["iat"])
	if exp, ok := raw["exp"]; ok {
		t, reason := timeClaim(exp)
		if reason != "" {
			return nil, malformed("its exp claim " + reason)
		}
		claims.ExpiresAt = t
	}
	return &Token{raw: value, claims: claims}, nil
}

// timeClaim reads a NumericDate: seconds since the epoch, a fraction
// allowed. An absent claim is the zero time. reason says why a present one
// is not a time. A number written as a string is not a number.
func timeClaim(msg json.RawMessage) (t time.Time, reason string) {
	if msg == nil {
		return time.Time{}, ""
	}
	var v any
	dec := json.NewDecoder(bytes.NewReader(msg))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return time.Time{}, "is not a number"
	}
	n, ok := v.(json.Number)
	if !ok {
		return time.Time{}, "is not a number"
	}
	secs, err := n.Float64()
	if err != nil {
		return time.Time{}, "is not a number"
	}
	if secs < 0 || secs > latestExp {
		return time.Time{}, "is not a time"
	}
	whole := int64(secs)
	return time.Unix(whole, int64((secs-float64(whole))*float64(time.Second))).UTC(), ""
}

// stringClaim reads a string claim; anything else reads as "".
func stringClaim(msg json.RawMessage) string {
	var s string
	if msg == nil || json.Unmarshal(msg, &s) != nil {
		return ""
	}
	return s
}

// audienceClaim reads aud, a string or an array of strings, cleaned and cut
// to the first maxAudiences. Anything else reads as none.
func audienceClaim(msg json.RawMessage) []string {
	if msg == nil {
		return nil
	}
	var one string
	if json.Unmarshal(msg, &one) == nil {
		return []string{cleanClaim(one)}
	}
	var many []string
	if json.Unmarshal(msg, &many) != nil {
		return nil
	}
	if len(many) > maxAudiences {
		many = many[:maxAudiences]
	}
	out := make([]string, 0, len(many))
	for _, a := range many {
		out = append(out, cleanClaim(a))
	}
	return out
}

// cleanClaim makes a claim safe to print: control and format characters
// (a bidirectional override among them) are removed, and it is cut at
// maxClaimLength characters, with "…" where it was cut.
func cleanClaim(s string) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "�")
	}
	var b strings.Builder
	n := 0
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			continue
		}
		if n == maxClaimLength {
			b.WriteString("…")
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

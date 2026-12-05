package tfutil

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
)

// rule is a string validator that repeats one of the server's rules, so a
// value the server would refuse or change fails in terraform validate,
// offline. check returns why a value is refused, "" when it is accepted.
type rule struct {
	summary     string
	description string
	check       func(string) string
}

var _ validator.String = rule{}

func (r rule) Description(context.Context) string         { return r.description }
func (r rule) MarkdownDescription(context.Context) string { return r.description }

func (r rule) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	v := req.ConfigValue.ValueString()
	if why := r.check(v); why != "" {
		resp.Diagnostics.AddAttributeError(req.Path, r.summary, fmt.Sprintf("%q can't be used: %s.", v, why))
	}
}

// The name of a sys/ object: a role, a group, an entity, a credential
// source or spec (core/role_store.go, framework.GenericNameRegex).
var objectNameRegex = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9_.-]*[A-Za-z0-9_])?$`)

const objectNameRule = `a name is letters, digits, "_", "-" and ".", starting and ending with a letter, digit or "_"`

func objectNameProblem(v string) string {
	if !objectNameRegex.MatchString(v) {
		return objectNameRule
	}
	return ""
}

// ObjectName checks the name of a group, an entity, a credential source or
// a credential spec.
func ObjectName() validator.String {
	return rule{summary: "Invalid name", description: objectNameRule, check: objectNameProblem}
}

// entityIDSegment is the name no entity may take: Warden reads an entity by
// ID at sys/identity/entity/id/<id> (core/identity_entities.go).
const entityIDSegment = "id"

// EntityName checks an entity's own name: a name, and not "id".
func EntityName() validator.String {
	return rule{
		summary:     "Invalid entity name",
		description: objectNameRule + `, not "id"`,
		check: func(v string) string {
			if why := objectNameProblem(v); why != "" {
				return why
			}
			if v == entityIDSegment {
				return `"id" is reserved: Warden reads an entity by its ID at sys/identity/entity/id/<id>`
			}
			return ""
		},
	}
}

// maxNativeIdentityBytes is the longest native identity Warden accepts
// (logical/admission.go).
const maxNativeIdentityBytes = 512

// NativeIdentity checks a native identity's name, as an auth mount derives it
// from a credential: 1 to 512 bytes of text with no control character.
func NativeIdentity() validator.String {
	return rule{
		summary:     "Invalid native identity",
		description: "1 to 512 bytes of text, with no control character",
		check: func(v string) string {
			switch {
			case v == "":
				return "a native identity is not empty"
			case len(v) > maxNativeIdentityBytes:
				return fmt.Sprintf("a native identity is at most %d bytes", maxNativeIdentityBytes)
			case strings.ContainsFunc(v, unicode.IsControl):
				return "a native identity has no control character"
			}
			return ""
		},
	}
}

// builtinSourceName is the credential source every namespace has: no source
// may take its name (core/credential_config_store.go).
const builtinSourceName = "local"

// SourceName checks a credential source's own name: a name, and not "local",
// the built-in source's.
func SourceName() validator.String {
	return rule{
		summary:     "Invalid source name",
		description: objectNameRule + `, not "local"`,
		check: func(v string) string {
			if why := objectNameProblem(v); why != "" {
				return why
			}
			if v == builtinSourceName {
				return `every namespace has a built-in source named "local", which a spec names as it is: ` +
					`choose another name`
			}
			return ""
		},
	}
}

// NotEmptySetting checks a value of a config map whose empty values Warden
// keeps and the read leaves out: a declared "" would be missing after every
// apply. Removing the key clears it.
func NotEmptySetting() validator.String {
	return rule{
		summary:     "Invalid value",
		description: "a value that is not empty",
		check: func(v string) string {
			if v == "" {
				return "an empty value reads back as no value; remove the key to clear it"
			}
			return ""
		},
	}
}

// builtinRolePrefix starts every built-in role, in any case: no stored role
// may take a name there (core/role_builtin.go).
const builtinRolePrefix = "warden-"

// RoleName checks a role's own name: a name, and not one of the built-in
// roles' (warden-…, in any case).
func RoleName() validator.String {
	return rule{
		summary:     "Invalid role name",
		description: objectNameRule + `, not starting with "warden-"`,
		check: func(v string) string {
			if why := objectNameProblem(v); why != "" {
				return why
			}
			if len(v) >= len(builtinRolePrefix) && strings.EqualFold(v[:len(builtinRolePrefix)], builtinRolePrefix) {
				return `names starting with "warden-", in any case, are the built-in roles', which are read-only`
			}
			return ""
		},
	}
}

// builtinRootRole is the built-in role only a group the server's bootstrap
// block declares grants (core/identity_groups.go).
const builtinRootRole = "warden-root"

// GrantedRoleName checks a role a group grants: a name, which may be a
// built-in role's, and not "warden-root".
func GrantedRoleName() validator.String {
	return rule{
		summary:     "Invalid role name",
		description: objectNameRule + `, not "warden-root"`,
		check: func(v string) string {
			if why := objectNameProblem(v); why != "" {
				return why
			}
			if v == builtinRootRole {
				return `only a group the server's bootstrap block declares grants "warden-root"`
			}
			return ""
		},
	}
}

// The name of a fact a group rule selects (helper/selector/key.go).
var factNameRegex = regexp.MustCompile(`^[a-z0-9_.:/-]{1,64}$`)

const factNameRule = `a fact name is 1 to 64 lower-case letters, digits, "_", ".", ":", "/" and "-", not starting with "/"`

// FactName checks the name of a fact: a selector of a group rule.
func FactName() validator.String {
	return rule{
		summary:     "Invalid fact name",
		description: factNameRule,
		check: func(v string) string {
			if !factNameRegex.MatchString(v) || strings.HasPrefix(v, "/") {
				return factNameRule
			}
			return ""
		},
	}
}

// policyNameRegex is a policy name as Warden stores it: lower case
// (logical.CanonicalPolicyName). Warden lower-cases the name it is sent,
// which would make the state differ from the configuration, so an upper-case
// name is refused instead.
var policyNameRegex = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_.-]*[a-z0-9_])?$`)

const policyNameRule = `a policy name is lower-case letters, digits, "_", "-" and ".", starting and ending with a letter, digit or "_"`

func policyNameProblem(v string) string {
	if policyNameRegex.MatchString(v) {
		return ""
	}
	if lower := strings.ToLower(v); lower != v && policyNameRegex.MatchString(lower) {
		return fmt.Sprintf("Warden stores policy names in lower case; write %q", lower)
	}
	return policyNameRule
}

// PolicyName checks the name of any policy, as a role names one.
func PolicyName() validator.String {
	return rule{summary: "Invalid policy name", description: policyNameRule, check: policyNameProblem}
}

// GrantedPolicyName checks a policy a role grants: a policy name, not "root",
// which Warden refuses to grant, and not one reserved for the built-in
// policies, which every request holds already and Warden drops from a role
// with a warning (core/role_store.go).
func GrantedPolicyName() validator.String {
	return rule{
		summary:     "Invalid policy name",
		description: policyNameRule + `, not "root", not "default" nor starting with "default-"`,
		check: func(v string) string {
			if why := policyNameProblem(v); why != "" {
				return why
			}
			if v == "root" {
				return `Warden refuses to grant "root" through a role: it would make a root token`
			}
			if v == "default" || strings.HasPrefix(v, "default-") {
				return `"default" and names starting with "default-" are reserved for the built-in policies, ` +
					`which every request holds already: Warden would drop it from the role`
			}
			return ""
		},
	}
}

// CustomPolicyName checks warden_policy's own name: a policy name, not
// "root", which Warden never writes (core/policy_store.go), and not one
// reserved for the built-in policies, "default" and "default-…"
// (core/policy_builtin.go).
func CustomPolicyName() validator.String {
	return rule{
		summary:     "Invalid policy name",
		description: policyNameRule + `, not "root", not "default" nor starting with "default-"`,
		check: func(v string) string {
			if why := policyNameProblem(v); why != "" {
				return why
			}
			if v == "root" {
				return `"root" is Warden's own policy, which can't be written`
			}
			if v == "default" || strings.HasPrefix(v, "default-") {
				return `"default" and names starting with "default-" are the built-in policies: manage one with warden_builtin_policy`
			}
			return ""
		},
	}
}

// skillNameRegex is the Agent Skills naming rule (logical/skillname.go).
var skillNameRegex = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

// maxSkillNameLen is the longest skill name Warden accepts.
const maxSkillNameLen = 64

const skillNameRule = "a skill name is lower-case letters and digits, joined by single hyphens, at most 64 characters"

// SkillName checks a skill's name, and a role's skill.
func SkillName() validator.String {
	return rule{
		summary:     "Invalid skill name",
		description: skillNameRule,
		check: func(v string) string {
			if len(v) > maxSkillNameLen || !skillNameRegex.MatchString(v) {
				return skillNameRule
			}
			return ""
		},
	}
}

// MountPath checks a mount's own path, an auth or provider mount's, and a
// trust domain's mount: no slash at either end, as warden auth enable
// -path=ci takes it, and the server's rules for a new mount
// (core/sys_backend.go ValidateMountPath, core/sys_auth.go).
func MountPath() validator.String {
	return rule{
		summary:     "Invalid mount path",
		description: `a mount path, such as "ci" or "databases/pg", with no slash at either end`,
		check:       mountPathProblem,
	}
}

func mountPathProblem(v string) string {
	if strings.HasPrefix(v, "/") || strings.HasSuffix(v, "/") {
		return fmt.Sprintf("a mount's own path has no slash at either end: write %q. Warden adds the trailing "+
			"slash, and the resource's mount_path has it", strings.Trim(v, "/"))
	}
	segments := strings.Split(v, "/")
	for _, seg := range segments {
		if seg == "" {
			return "it has an empty segment"
		}
	}
	// Warden compares the start of the path as text, not as a segment:
	// "authors" is refused too.
	for _, reserved := range []string{"sys", "auth", "audit"} {
		if strings.HasPrefix(v, reserved) {
			return fmt.Sprintf("Warden refuses a mount path starting with %q", reserved)
		}
	}
	for _, seg := range segments {
		if seg == "role" || seg == "gateway" {
			return fmt.Sprintf("Warden reserves the segment %q for its gateway paths", seg)
		}
	}
	if strings.HasPrefix(v, "-") || strings.HasPrefix(v, "_") {
		return `Warden refuses a mount path starting with "-" or "_"`
	}
	if len(segments) > 1 && segments[len(segments)-1] == "tune" {
		return `its last segment is "tune", where Warden routes the tuning of the mount above it`
	}
	return ""
}

// MountRef checks an attribute that refers to a mount the way Warden names
// one, with a trailing slash: "auth/ci/", "aws/". The referred resource's
// mount_path is always right.
func MountRef() validator.String {
	return rule{
		summary:     "Invalid mount reference",
		description: `a mount as Warden names it, ending with a slash, such as "auth/ci/"`,
		check:       mountRefProblem,
	}
}

func mountRefProblem(v string) string {
	if !strings.HasSuffix(v, "/") {
		return fmt.Sprintf("Warden names a mount with a trailing slash: write %q. A mount resource's "+
			"mount_path is always right", v+"/")
	}
	if strings.HasPrefix(v, "/") {
		return "a mount reference doesn't start with a slash"
	}
	for _, seg := range strings.Split(strings.TrimSuffix(v, "/"), "/") {
		if seg == "" {
			return "it has an empty segment"
		}
	}
	return ""
}

// authPrefix starts the name of every auth mount: "auth/ci/".
const authPrefix = "auth/"

// AuthMountRef checks a reference to an auth mount, as a group rule's mount
// selector names one: "auth/ci/", a warden_auth_<method>'s mount_path.
func AuthMountRef() validator.String {
	return rule{
		summary:     "Invalid auth mount reference",
		description: `an auth mount as Warden names it, such as "auth/ci/"`,
		check: func(v string) string {
			if !strings.HasPrefix(v, authPrefix) || len(v) == len(authPrefix) {
				return fmt.Sprintf("Warden names an auth mount auth/<path>/, such as %q. A warden_auth_<method>'s "+
					"mount_path is always right", authPrefix+strings.Trim(strings.TrimPrefix(v, authPrefix), "/")+"/")
			}
			return mountRefProblem(v)
		},
	}
}

// NamespacePath checks warden_namespace's path: the server's rules for a new
// namespace (core/namespace_store.go). A namespace stored under a reserved
// segment before it was reserved still loads, so the namespace attribute
// (RelativeNamespace) does not refuse those.
func NamespacePath() validator.String {
	return rule{
		summary:     "Invalid namespace path",
		description: `a namespace path such as "team-a/dev", with no slash at either end`,
		check: func(v string) string {
			if why := relativeNamespaceProblem(v); why != "" {
				return why
			}
			for _, seg := range strings.Split(v, "/") {
				switch seg {
				case "role", "gateway":
					return fmt.Sprintf("Warden reserves the segment %q for its gateway paths", seg)
				case "auth", "sys":
					return fmt.Sprintf("Warden reserves the segment %q: the namespace above routes its %s paths there", seg, seg)
				}
			}
			return ""
		},
	}
}

// RelativeNamespace checks a resource's namespace attribute: relative to the
// provider's, so no slash at either end, and no empty, "." or ".." segment.
// Leaving it out, not "", is the provider's own namespace.
func RelativeNamespace() validator.String {
	return rule{
		summary:     "Invalid namespace",
		description: `a namespace relative to the provider's, such as "dev", with no slash at either end`,
		check:       relativeNamespaceProblem,
	}
}

// relativeNamespaceProblem is wardenclient's checkRelativeNamespace, which
// Data.Client applies again before every request.
func relativeNamespaceProblem(v string) string {
	if v == "" {
		return "leave namespace out for the provider's own namespace"
	}
	if strings.HasPrefix(v, "/") || strings.HasSuffix(v, "/") {
		return "it starts or ends with a slash; a namespace here is relative to the provider's, such as \"dev\""
	}
	for _, seg := range strings.Split(v, "/") {
		switch seg {
		case "":
			return "it has an empty segment"
		case ".", "..":
			return `"." and ".." are not namespaces`
		}
	}
	return ""
}

// AbsoluteNamespace checks a namespace named from the root, not from the
// provider's: "/" for the root, or a path such as "team-a" with no slash at
// either end.
func AbsoluteNamespace() validator.String {
	return rule{
		summary:     "Invalid namespace",
		description: `"/" for the root, or a namespace path from the root, such as "team-a"`,
		check: func(v string) string {
			switch v {
			case "/":
				return ""
			case "":
				return `leave it out for the object's own namespace; "/" is the root`
			}
			if strings.HasPrefix(v, "/") || strings.HasSuffix(v, "/") {
				return fmt.Sprintf(`a namespace here is named from the root, with no slash at either end: write %q, `+
					`or "/" for the root`, strings.Trim(v, "/"))
			}
			if why := relativeNamespaceProblem(v); why != "" {
				return why
			}
			return ""
		},
	}
}

// UTCTime checks a time: RFC 3339, in UTC, written as Warden writes it, with
// no trailing zero in a fraction of a second. A read returns the time in that
// form, so any other spelling of the instant would differ from the state, and
// from the configuration after an import.
func UTCTime() validator.String {
	return rule{
		summary:     "Invalid time",
		description: "an RFC 3339 time in UTC, such as 2026-12-31T23:00:00Z",
		check: func(v string) string {
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				return "a time is written in RFC 3339, in UTC, such as 2026-12-31T23:00:00Z"
			}
			want := t.UTC().Format(time.RFC3339Nano)
			switch {
			case !strings.HasSuffix(v, "Z"):
				return fmt.Sprintf("Warden stores times in UTC; write %q", want)
			case v != want:
				return fmt.Sprintf("Warden writes this time %q, and its reads return that: write it so", want)
			}
			return ""
		},
	}
}

// NoSurroundingSpace checks a list element Warden trims: with spaces around
// it, what Warden stores would differ from the configuration.
func NoSurroundingSpace() validator.String {
	return rule{
		summary:     "Invalid value",
		description: "a value with no space at either end",
		check: func(v string) string {
			if trimmed := strings.TrimSpace(v); trimmed != v {
				return fmt.Sprintf("Warden trims the spaces around it and would store %q; write that", trimmed)
			}
			return ""
		},
	}
}

// GoDuration checks a duration a method parses with Go's time.ParseDuration
// and returns as written: "30m", "1h30m", "500ms". Unlike Duration, it takes
// no days and no plain number of seconds.
func GoDuration() validator.String {
	return rule{
		summary:     "Invalid duration",
		description: "a Go duration, such as 30s, 15m or 1h30m",
		check: func(v string) string {
			d, err := time.ParseDuration(v)
			switch {
			case err != nil:
				return "write it as a Go duration, with its unit, such as 30s, 15m or 1h30m: no days, no plain number"
			case d < 0:
				return "a duration can't be negative"
			}
			return ""
		},
	}
}

// NotBlank checks a list element Warden keeps even when it is empty or
// blank, and that can never match anything then: an audience, a key.
func NotBlank() validator.String {
	return rule{
		summary:     "Invalid value",
		description: "a value that is not empty or blank",
		check: func(v string) string {
			if strings.TrimSpace(v) == "" {
				return "an empty or blank value can never match: remove it"
			}
			return ""
		},
	}
}

// ClaimsObject checks claims a token must carry, as JSON: an object whose
// values are strings, numbers or booleans. Warden stores any JSON value, but
// matches a claim only against those three, type by type
// (auth/method/jwt/helper.go claimValuesEqual): a list, an object or null
// would refuse every token.
func ClaimsObject() validator.String {
	return rule{
		summary:     "Invalid claims",
		description: "a JSON object of strings, numbers and booleans, written with jsonencode",
		check: func(v string) string {
			var claims map[string]any
			if err := json.Unmarshal([]byte(v), &claims); err != nil || claims == nil {
				return "write a JSON object with jsonencode, such as jsonencode({ repository = \"acme/api\" })"
			}
			for _, name := range slices.Sorted(maps.Keys(claims)) {
				switch claims[name].(type) {
				case string, float64, bool:
				default:
					return fmt.Sprintf("the value of %q is %s; Warden matches a claim only against a string, a "+
						"number or a boolean, so no token would match", name, jsonKind(claims[name]))
				}
			}
			return ""
		},
	}
}

func jsonKind(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case []any:
		return "a list"
	}
	return "an object"
}

// trustDomainRegex is a SPIFFE trust domain's name as Warden's path takes
// it: the characters go-spiffe allows, lower-case letters, digits, ".", "-"
// and "_" (spiffeid.TrustDomainFromString), starting and ending with a
// letter, digit or "_" (framework.GenericNameRegex).
var trustDomainRegex = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_.-]*[a-z0-9_])?$`)

const trustDomainRule = `a trust domain's name is lower-case letters, digits, ".", "-" and "_", starting and ` +
	`ending with a letter, digit or "_", such as "prod.example.org"`

// TrustDomainName checks a SPIFFE trust domain's name. Warden would take
// spiffe://prod.example.org for prod.example.org in a body, but not in the
// path the provider writes to, so the name is refused with its scheme.
func TrustDomainName() validator.String {
	return rule{
		summary:     "Invalid trust domain",
		description: trustDomainRule,
		check: func(v string) string {
			if rest, ok := strings.CutPrefix(v, "spiffe://"); ok && trustDomainRegex.MatchString(strings.TrimSuffix(rest, "/")) {
				return fmt.Sprintf("the name is the trust domain's alone, with no spiffe://: write %q",
					strings.TrimSuffix(rest, "/"))
			}
			if trustDomainRegex.MatchString(v) {
				return ""
			}
			if lower := strings.ToLower(v); trustDomainRegex.MatchString(lower) {
				return fmt.Sprintf("a trust domain's name is in lower case; write %q", lower)
			}
			return trustDomainRule
		},
	}
}

// HTTPSURL checks an https:// URL with a host, as Warden requires of an
// endpoint it fetches from.
func HTTPSURL() validator.String {
	return rule{
		summary:     "Invalid URL",
		description: "an https:// URL",
		check: func(v string) string {
			u, err := url.Parse(v)
			if err != nil || u.Scheme != "https" || u.Host == "" {
				return "Warden takes an https:// URL with a host only"
			}
			return ""
		},
	}
}

// WebURL checks an absolute http:// or https:// URL with no fragment: an
// identity provider's, a redirect URI.
func WebURL() validator.String {
	return rule{
		summary:     "Invalid URL",
		description: "an absolute http:// or https:// URL, with no fragment",
		check: func(v string) string {
			u, err := url.Parse(v)
			if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.Fragment != "" {
				return "Warden takes an absolute http:// or https:// URL, with no fragment"
			}
			return ""
		},
	}
}

// AuditPath checks an audit device's path, such as "file": no slash at
// either end, and no empty segment. Warden adds the trailing slash. Unlike
// a mount's, it has no reserved words: devices have a table of their own.
func AuditPath() validator.String {
	return rule{
		summary:     "Invalid audit device path",
		description: `an audit device's path, such as "file", with no slash at either end`,
		check: func(v string) string {
			if strings.Trim(v, "/") == "" {
				return "it names no device"
			}
			if strings.HasPrefix(v, "/") || strings.HasSuffix(v, "/") {
				return fmt.Sprintf("a device's path has no slash at either end: write %q. Warden adds the "+
					"trailing slash", strings.Trim(v, "/"))
			}
			if slices.Contains(strings.Split(v, "/"), "") {
				return "it has an empty segment"
			}
			return ""
		},
	}
}

// FileMode checks a file's mode in octal, such as "0600": three digits,
// after an optional 0. Warden reads more digits too, but they set bits a log
// file has no use for, and it writes a mode of 0 as 0600.
func FileMode() validator.String {
	return rule{
		summary:     "Invalid file mode",
		description: `a file mode in octal, such as "0600"`,
		check: func(v string) string {
			if strings.Trim(v, "01234567") != "" || len(v) < 3 || len(v) > 4 || len(v) == 4 && v[0] != '0' {
				return `write it in octal, as three digits after an optional 0, such as "0600"`
			}
			if strings.Trim(v, "0") == "" {
				return `Warden writes a mode of 0 as 0600: write "0600"`
			}
			return ""
		},
	}
}

// ExternalURL checks a URL Warden hands to clients, as Warden does
// (validateExternalHTTPSURL): an absolute https:// URL, or http:// on a
// loopback host for a test, with no space around it. httpsWhy says why it needs https. An identifier,
// which Warden builds other URLs on or compares, takes no query or
// fragment: identifier names it in the refusal, such as "a resource URL";
// "" lets any through.
func ExternalURL(httpsWhy, identifier string) validator.String {
	description := "an https:// URL, or http:// on a loopback host"
	if identifier != "" {
		description += ", with no query or fragment"
	}
	return rule{
		summary:     "Invalid URL",
		description: description,
		check:       func(v string) string { return externalURLProblem(v, httpsWhy, identifier) },
	}
}

func externalURLProblem(v, httpsWhy, identifier string) string {
	u, err := url.Parse(v)
	switch {
	case strings.TrimSpace(v) != v:
		return "write it with no space around it"
	case err != nil || u.Host == "" || u.User != nil:
		return "write an absolute https:// URL, such as https://warden.example.com"
	case u.Scheme == "http" && !loopback(u.Hostname()):
		return "Warden takes http:// on a loopback host only, for a test: " + httpsWhy
	case u.Scheme != "https" && u.Scheme != "http":
		return "write an absolute https:// URL, such as https://warden.example.com"
	case identifier != "" &&
		(u.RawQuery != "" || u.Fragment != "" || strings.HasSuffix(v, "?") || strings.HasSuffix(v, "#")):
		return identifier + " has no query or fragment"
	}
	return ""
}

// IssuerURL checks the URL of Warden's OIDC issuer, an external URL. Warden
// writes it as the tokens' iss, and the clouds fetch its discovery document
// over HTTPS. It ends with no slash: Warden drops one from the trust
// settings it describes, which then name another issuer than the tokens'.
// Warden trims the spaces around it: NoSurroundingSpace refuses them.
func IssuerURL() validator.String {
	return rule{
		summary:     "Invalid issuer URL",
		description: "an https:// URL, or http:// on a loopback host, with no query, fragment or trailing slash",
		check: func(v string) string {
			v = strings.TrimSpace(v)
			if why := externalURLProblem(v, "AWS, GCP and Azure fetch the discovery document over HTTPS",
				"an issuer URL"); why != "" {
				return why
			}
			if strings.HasSuffix(v, "/") {
				return fmt.Sprintf("write it with no trailing slash, %q: the tokens' iss keeps it, and the trust "+
					"settings Warden describes drop it", strings.TrimRight(v, "/"))
			}
			return ""
		},
	}
}

// loopback reports whether host is localhost or a loopback address.
func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

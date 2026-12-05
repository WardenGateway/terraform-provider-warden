package tfutil

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// validate runs v on value and returns the error's detail, "" when none.
func validate(t *testing.T, v validator.String, value types.String) string {
	t.Helper()
	var resp validator.StringResponse
	v.ValidateString(context.Background(), validator.StringRequest{Path: path.Root("x"), ConfigValue: value}, &resp)
	if !resp.Diagnostics.HasError() {
		return ""
	}
	return resp.Diagnostics[0].Detail()
}

func TestValidators(t *testing.T) {
	tests := []struct {
		name      string
		validator validator.String
		accepted  []string
		refused   []string
	}{
		{"ObjectName", ObjectName(),
			[]string{"deployer", "a", "_x", "a.b-c_d", "A1", "x_"},
			[]string{"", "-a", "a-", ".a", "a.", "a b", "a/b", "é"}},
		{"RoleName", RoleName(),
			[]string{"deployer", "wardenx", "my-warden-role", "warden"},
			[]string{"warden-admin", "Warden-X", "WARDEN-", "-a"}},
		{"GrantedRoleName", GrantedRoleName(),
			[]string{"deployer", "warden-admin", "warden-security-admin", "warden-roots"},
			[]string{"warden-root", "-a", "a b", ""}},
		{"FactName", FactName(),
			[]string{"mount", "repo", "k8s.io/namespace", "a:b", "x_y-z", strings.Repeat("a", 64)},
			[]string{"", "/path", "Repo", "a b", "é", strings.Repeat("a", 65)}},
		{"EntityName", EntityName(),
			[]string{"billing-agent", "ids", "my-id", "ID"},
			[]string{"id", "-a", "a b", ""}},
		{"NativeIdentity", NativeIdentity(),
			[]string{"spiffe://prod.acme.com/billing", "system:serviceaccount:billing:agent", "a b", strings.Repeat("é", 256)},
			[]string{"", "a\nb", "a\tb", strings.Repeat("a", 513)}},
		{"AbsoluteNamespace", AbsoluteNamespace(),
			[]string{"/", "team-a", "team-a/dev"},
			[]string{"", "/team-a", "team-a/", "a//b", "a/../b"}},
		{"SourceName", SourceName(),
			[]string{"vault-prod", "locals", "my-local", "Local", "LOCAL"},
			[]string{"local", "", "-a", "a b"}},
		{"NotEmptySetting", NotEmptySetting(),
			[]string{"x", " ", "0"},
			[]string{""}},
		{"PolicyName", PolicyName(),
			[]string{"read-only", "default", "default-cbp", "a.b_c"},
			[]string{"Read", "a b", "-a", ""}},
		{"GrantedPolicyName", GrantedPolicyName(),
			[]string{"read-only", "defaults", "my-default", "roots", "a.b_c"},
			[]string{"default", "default-cbp", "default-x", "root", "Read", "a b", ""}},
		{"CustomPolicyName", CustomPolicyName(),
			[]string{"read-only", "defaults", "my-default", "roots"},
			[]string{"default", "default-cbp", "default-x", "Read", "root"}},
		{"SkillName", SkillName(),
			[]string{"runbook", "a-b-1", strings.Repeat("a", 64)},
			[]string{"a--b", "-a", "a-", "A", "a_b", strings.Repeat("a", 65)}},
		{"MountPath", MountPath(),
			[]string{"ci", "databases/pg", "my-tune", "tune", "my/sys", "roles", "x/gateways"},
			[]string{"/ci", "ci/", "a//b", "sys", "systems", "authors", "audit-x", "x/role/y", "gateway", "-x", "_x", "a/tune"}},
		{"AuthMountRef", AuthMountRef(),
			[]string{"auth/ci/", "auth/team/ci/"},
			[]string{"auth/ci", "ci/", "ci", "auth/", "aws/", "/auth/ci/", "auth//ci/"}},
		{"MountRef", MountRef(),
			[]string{"auth/ci/", "aws/", "databases/pg/"},
			[]string{"auth/ci", "/auth/ci/", "auth//ci/", "/"}},
		{"NamespacePath", NamespacePath(),
			[]string{"team-a", "team-a/dev", "a.b"},
			[]string{"", "/a", "a/", "a//b", "a/./b", "..", "role", "a/gateway", "auth", "a/sys"}},
		{"RelativeNamespace", RelativeNamespace(),
			[]string{"dev", "team-a/dev", "a/role", "a/sys"},
			[]string{"", "/dev", "dev/", "a//b", ".", "a/.."}},
		{"UTCTime", UTCTime(),
			[]string{"2026-12-31T23:00:00Z", "2026-12-31T23:00:00.5Z", "2026-12-31T23:00:00.000000001Z"},
			[]string{"2026-12-31", "2026-12-31T23:00:00+01:00", "tomorrow", "2026-12-31T23:00:00.500Z",
				"2026-12-31T23:00:00.0Z", "2026-12-31T23:00:00+00:00"}},
		{"NoSurroundingSpace", NoSurroundingSpace(),
			[]string{"a b", "x"},
			[]string{" a", "a ", "a\n"}},
		{"GoDuration", GoDuration(),
			[]string{"30m", "1h30m", "500ms", "0s"},
			[]string{"", "7d", "30", "an hour", "-5s"}},
		{"NotZeroSeconds", NotZeroSeconds(),
			[]string{"1s", "15m", "7d", "3600", "an hour"}, // the Duration type refuses the last
			[]string{"0s", "0", "-1h", "1500ms"}},
		{"WholeSeconds", WholeSeconds(),
			[]string{"0s", "0", "1s", "15m", "7d"},
			[]string{"-1h", "1500ms"}},
		{"NotBlank", NotBlank(),
			[]string{"warden", " a ", "-----BEGIN PUBLIC KEY-----\n"},
			[]string{"", " ", "\n"}},
		{"ClaimsObject", ClaimsObject(),
			[]string{`{}`, `{"repository":"acme/api"}`, `{"n":1,"ok":true,"s":"x"}`},
			[]string{``, `null`, `[]`, `"x"`, `{"a":["x"]}`, `{"a":{"b":"c"}}`, `{"a":null}`, `{`}},
		{"TrustDomainName", TrustDomainName(),
			[]string{"prod.example.org", "example", "a_b-c.d", "_x"},
			[]string{"", "Prod.example.org", "spiffe://prod.example.org", "prod.example.org/", "-a", "a.", "a b", "a:8443"}},
		{"HTTPSURL", HTTPSURL(),
			[]string{"https://example.org/bundle", "https://127.0.0.1:8443"},
			[]string{"", "http://example.org", "https://", "example.org", "https:///x"}},
		{"WebURL", WebURL(),
			[]string{"https://login.example.com", "http://127.0.0.1:8400/dev/idp", "http://localhost/oidc/callback"},
			[]string{"", "ftp://x", "localhost/cb", "https://", "http://x/cb#frag"}},
		{"AuditPath", AuditPath(),
			[]string{"file", "file-2", "team/file", "sys", "auth"},
			[]string{"", "/", "/file", "file/", "a//b"}},
		{"FileMode", FileMode(),
			[]string{"0600", "600", "0640", "777", "0007"},
			[]string{"", "60", "1600", "00600", "0800", "rw-", "0000", "000", "0x1f"}},
		{"IssuerURL", IssuerURL(),
			[]string{"https://warden.example.com", "https://cdn.example.com/warden", "http://127.0.0.1:18400",
				"http://localhost:8400", "http://[::1]:8400", " https://warden.example.com "},
			[]string{"", "warden.example.com", "http://warden.example.com", "https://warden.example.com/",
				"https://", "ftp://warden.example.com", "https://warden.example.com?x=1", "https://w.example.com#f",
				"https://user@warden.example.com", "https://warden.example.com?"}},
		{"ExternalURL, an identifier", ExternalURL("clients reach it", "a resource URL"),
			[]string{"https://warden.example.com", "https://warden.example.com/", "https://example.com/warden",
				"http://127.0.0.1:8400", "http://localhost:8400"},
			[]string{"", "warden.example.com", "http://warden.example.com", "https://", "ftp://warden.example.com",
				"https://warden.example.com?x=1", "https://warden.example.com#f", "https://warden.example.com?",
				"https://user@warden.example.com", " https://warden.example.com"}},
		{"ExternalURL", ExternalURL("clients reach it", ""),
			[]string{"https://docs.example.com/warden?tab=1#setup", "http://localhost:8400/docs"},
			[]string{"", "docs.example.com", "http://docs.example.com", "https://docs.example.com/warden "}},
		{"DurationBetween", DurationBetween(5*time.Minute, 8*time.Hour),
			[]string{"5m", "1h", "8h", "300", "not a duration"}, // the Duration type refuses the last
			[]string{"4m59s", "8h1s", "1d"}},
		{"DurationBetween, at most", DurationBetween(0, 8*time.Hour),
			[]string{"1s", "8h"},
			[]string{"9h"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, v := range tt.accepted {
				if detail := validate(t, tt.validator, types.StringValue(v)); detail != "" {
					t.Errorf("%q refused: %s", v, detail)
				}
			}
			for _, v := range tt.refused {
				if detail := validate(t, tt.validator, types.StringValue(v)); detail == "" {
					t.Errorf("%q accepted, want it refused", v)
				}
			}
			if detail := validate(t, tt.validator, types.StringNull()); detail != "" {
				t.Errorf("null refused: %s", detail)
			}
			if detail := validate(t, tt.validator, types.StringUnknown()); detail != "" {
				t.Errorf("unknown refused: %s", detail)
			}
		})
	}
}

func TestValidatorMessages(t *testing.T) {
	tests := []struct {
		validator validator.String
		value     string
		want      string
	}{
		{PolicyName(), "Read-Only", `"Read-Only" can't be used: Warden stores policy names in lower case; write "read-only".`},
		{MountPath(), "/ci/", `"/ci/" can't be used: a mount's own path has no slash at either end: write "ci". Warden ` +
			`adds the trailing slash, and the resource's mount_path has it.`},
		{MountPath(), "authors", `"authors" can't be used: Warden refuses a mount path starting with "auth".`},
		{MountRef(), "auth/ci", `"auth/ci" can't be used: Warden names a mount with a trailing slash: write "auth/ci/". ` +
			`A mount resource's mount_path is always right.`},
		{AuthMountRef(), "ci/", `"ci/" can't be used: Warden names an auth mount auth/<path>/, such as "auth/ci/". ` +
			`A warden_auth_<method>'s mount_path is always right.`},
		{AuthMountRef(), "auth/ci", `"auth/ci" can't be used: Warden names a mount with a trailing slash: write ` +
			`"auth/ci/". A mount resource's mount_path is always right.`},
		{EntityName(), "id", `"id" can't be used: "id" is reserved: Warden reads an entity by its ID at ` +
			`sys/identity/entity/id/<id>.`},
		{AbsoluteNamespace(), "team-a/", `"team-a/" can't be used: a namespace here is named from the root, with no ` +
			`slash at either end: write "team-a", or "/" for the root.`},
		{RoleName(), "warden-admin", `"warden-admin" can't be used: names starting with "warden-", in any case, are ` +
			`the built-in roles', which are read-only.`},
		{GrantedRoleName(), "warden-root", `"warden-root" can't be used: only a group the server's bootstrap ` +
			`block declares grants "warden-root".`},
		{GrantedPolicyName(), "root", `"root" can't be used: Warden refuses to grant "root" through a role: it ` +
			`would make a root token.`},
		{GrantedPolicyName(), "default-cbp", `"default-cbp" can't be used: "default" and names starting with ` +
			`"default-" are reserved for the built-in policies, which every request holds already: Warden would ` +
			`drop it from the role.`},
		{CustomPolicyName(), "default-cbp", `"default-cbp" can't be used: "default" and names starting with "default-" ` +
			`are the built-in policies: manage one with warden_builtin_policy.`},
		{UTCTime(), "2026-12-31T23:00:00+01:00", `"2026-12-31T23:00:00+01:00" can't be used: Warden stores times in ` +
			`UTC; write "2026-12-31T22:00:00Z".`},
		{UTCTime(), "2026-12-31T23:00:00.500Z", `"2026-12-31T23:00:00.500Z" can't be used: Warden writes this ` +
			`time "2026-12-31T23:00:00.5Z", and its reads return that: write it so.`},
		{SourceName(), "local", `"local" can't be used: every namespace has a built-in source named "local", ` +
			`which a spec names as it is: choose another name.`},
		{NotEmptySetting(), "", `"" can't be used: an empty value reads back as no value; remove the key to clear it.`},
		{NoSurroundingSpace(), " a ", `" a " can't be used: Warden trims the spaces around it and would store "a"; write that.`},
		{RelativeNamespace(), "", `"" can't be used: leave namespace out for the provider's own namespace.`},
		{GoDuration(), "7d", `"7d" can't be used: write it as a Go duration, with its unit, such as 30s, 15m or ` +
			`1h30m: no days, no plain number.`},
		{NotZeroSeconds(), "0s", `"0s" can't be used: Warden replaces a zero with its default; leave the attribute ` +
			`out for the default.`},
		{NotZeroSeconds(), "90.5s", `"90.5s" can't be used: Warden keeps it in whole seconds and would cut the fraction.`},
		{ClaimsObject(), `{"groups":["admins"]}`, `"{\"groups\":[\"admins\"]}" can't be used: the value of "groups" ` +
			`is a list; Warden matches a claim only against a string, a number or a boolean, so no token would match.`},
		{TrustDomainName(), "spiffe://prod.example.org", `"spiffe://prod.example.org" can't be used: the name is the ` +
			`trust domain's alone, with no spiffe://: write "prod.example.org".`},
		{TrustDomainName(), "Prod.Example.org", `"Prod.Example.org" can't be used: a trust domain's name is in lower ` +
			`case; write "prod.example.org".`},
		{DurationBetween(5*time.Minute, 8*time.Hour), "1m", `"1m" can't be used: Warden takes a duration from 5m ` +
			`to 8h.`},
		{DurationBetween(0, 8*time.Hour), "9h", `"9h" can't be used: Warden takes a duration of at most 8h.`},
		{AuditPath(), "file/", `"file/" can't be used: a device's path has no slash at either end: write "file". ` +
			`Warden adds the trailing slash.`},
		{AuditPath(), "/", `"/" can't be used: it names no device.`},
		{FileMode(), "1600", `"1600" can't be used: write it in octal, as three digits after an optional 0, such ` +
			`as "0600".`},
		{FileMode(), "000", `"000" can't be used: Warden writes a mode of 0 as 0600: write "0600".`},
		{IssuerURL(), "http://warden.example.com", `"http://warden.example.com" can't be used: Warden takes http:// ` +
			`on a loopback host only, for a test: AWS, GCP and Azure fetch the discovery document over HTTPS.`},
		{IssuerURL(), "https://warden.example.com/", `"https://warden.example.com/" can't be used: write it with no ` +
			`trailing slash, "https://warden.example.com": the tokens' iss keeps it, and the trust settings Warden ` +
			`describes drop it.`},
		{ExternalURL("clients reach Warden there", "a resource URL"), "http://warden.example.com",
			`"http://warden.example.com" can't be used: Warden takes http:// on a loopback host only, for a test: ` +
				`clients reach Warden there.`},
		{ExternalURL("clients reach Warden there", ""), "https://docs.example.com/warden ",
			`"https://docs.example.com/warden " can't be used: write it with no space around it.`},
		{ExternalURL("clients reach Warden there", "a resource URL"), "https://warden.example.com?v=1",
			`"https://warden.example.com?v=1" can't be used: a resource URL has no query or fragment.`},
		{ClaimsObject(), `["a"]`, `"[\"a\"]" can't be used: write a JSON object with jsonencode, such as ` +
			`jsonencode({ repository = "acme/api" }).`},
	}
	for _, tt := range tests {
		if got := validate(t, tt.validator, types.StringValue(tt.value)); got != tt.want {
			t.Errorf("%q:\n got %s\nwant %s", tt.value, got, tt.want)
		}
	}
}

func TestNamespaceAttribute(t *testing.T) {
	a := NamespaceAttribute()
	if !a.Optional || a.Required || a.Computed {
		t.Errorf("namespace is not optional only: %+v", a)
	}
	if len(a.PlanModifiers) != 1 || len(a.Validators) != 1 {
		t.Errorf("namespace has %d plan modifiers and %d validators, want 1 and 1", len(a.PlanModifiers), len(a.Validators))
	}
}

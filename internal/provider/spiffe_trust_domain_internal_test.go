package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"
)

func TestWrittenDigest(t *testing.T) {
	const pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
	digest := sha256Hex(pem)
	tests := []struct {
		name          string
		state, digest types.String
		want          types.String
	}{
		{"written by Terraform", types.StringValue(pem), types.StringValue(digest), types.StringValue(pem)},
		{"none written, none held", types.StringValue(""), types.StringNull(), types.StringValue("")},
		{"imported, none held", types.StringNull(), types.StringNull(), types.StringValue("")},
		{"removed outside", types.StringValue(pem), types.StringNull(), types.StringValue("")},
		{"another written outside", types.StringValue(pem), types.StringValue(sha256Hex("other")),
			types.StringValue("sha256:" + sha256Hex("other"))},
		{"one written outside where none was", types.StringValue(""), types.StringValue(digest),
			types.StringValue("sha256:" + digest)},
		{"imported", types.StringNull(), types.StringValue(digest), types.StringValue("sha256:" + digest)},
		// The digest of the exact string: a newline more is another value.
		{"trimmed outside", types.StringValue(pem), types.StringValue(sha256Hex(strings.TrimSpace(pem))),
			types.StringValue("sha256:" + sha256Hex(strings.TrimSpace(pem)))},
		// What a read gave stays as it is at the next read.
		{"read again", types.StringValue("sha256:" + digest), types.StringValue(digest),
			types.StringValue("sha256:" + digest)},
	}
	for _, tt := range tests {
		if got := writtenDigest(tt.state, tt.digest); !got.Equal(tt.want) {
			t.Errorf("%s: got %s, want %s", tt.name, got, tt.want)
		}
	}
}

func TestCutLast(t *testing.T) {
	tests := []struct{ in, before, after string }{
		{"spiffe/prod.example.org", "spiffe", "prod.example.org"},
		{"mesh/prod/example.org", "mesh/prod", "example.org"},
		{"prod.example.org", "", "prod.example.org"},
		{"spiffe/", "spiffe", ""},
	}
	for _, tt := range tests {
		before, after := cutLast(tt.in, "/")
		if before != tt.before || after != tt.after {
			t.Errorf("%q: got %q, %q, want %q, %q", tt.in, before, after, tt.before, tt.after)
		}
	}
}

func TestTrustDomainImportProblem(t *testing.T) {
	ctx := context.Background()
	tests := []struct{ mount, name, want string }{
		{"spiffe", "prod.example.org", ""},
		{"mesh/prod", "example.org", ""},
		{"", "prod.example.org", "It names no mount."},
		{"auth/spiffe", "prod.example.org", `write "spiffe", not "auth/spiffe"`},
		{"spiffe", "Prod.example.org", `write "prod.example.org"`},
		{"spiffe", "", `a trust domain's name is lower-case letters`},
	}
	for _, tt := range tests {
		got := trustDomainImportProblem(ctx, types.StringValue(tt.mount), types.StringValue(tt.name))
		if (tt.want == "") != (got == "") || !strings.Contains(got, tt.want) {
			t.Errorf("%q, %q: got %q, want it to hold %q", tt.mount, tt.name, got, tt.want)
		}
	}
}

package provider

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/WardenGateway/terraform-provider-warden/internal/tfutil"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/stephnangue/warden/api"
)

// unknown, as a publisher key's value, makes it unknown.
const unknown = "<unknown>"

// pub is a publisher of type typ with keys set; the others are null.
func pub(t *testing.T, typ string, keys map[string]string) types.Object {
	t.Helper()
	attrs := map[string]attr.Value{"type": types.StringValue(typ)}
	if typ == unknown {
		attrs["type"] = types.StringUnknown()
	}
	for _, k := range publisherKeys {
		v, set := keys[k]
		switch {
		case !set:
			attrs[k] = publisherAttr(types.ObjectNull(publisherAttrTypes), k)
		case k == publisherRotation && v == unknown:
			attrs[k] = tfutil.DurationUnknown()
		case k == publisherRotation:
			attrs[k] = tfutil.DurationValue(v)
		case v == unknown:
			attrs[k] = types.StringUnknown()
		default:
			attrs[k] = types.StringValue(v)
		}
	}
	for k := range keys {
		if _, ok := attrs[k]; !ok {
			t.Fatalf("no publisher key %s", k)
		}
	}
	return types.ObjectValueMust(publisherAttrTypes, attrs)
}

var noPublisher = types.ObjectNull(publisherAttrTypes)

// issuer is a model with Warden's defaults and publisher p.
func issuer(p types.Object) oidcIssuerModel {
	return oidcIssuerModel{
		Enabled: types.BoolValue(true), IssuerURL: types.StringValue("https://oidc.example.com"),
		AssertionTTL: tfutil.DurationValue("5m"), KeyRotationPeriod: tfutil.DurationValue("0s"),
		JWKSCacheTTL: tfutil.DurationValue("1m"), RetiredKeyGrace: tfutil.DurationValue("1h"),
		Publisher: p, PublisherSecretWO: types.StringNull(), PublisherSecretWOVersion: types.Int64Null(),
		Ready: types.BoolUnknown(),
	}
}

func s3Keys(id string) map[string]string {
	return map[string]string{"bucket": "b", "region": "eu-west-1", "access_key_id": id}
}

// The plan refuses what Warden would; an unknown value is not refused.
func TestOIDCIssuerValidate(t *testing.T) {
	withSecret := func(m oidcIssuerModel, s types.String) oidcIssuerModel {
		m.PublisherSecretWO = s
		return m
	}
	rotation := func(m oidcIssuerModel, period, cache tfutil.Duration) oidcIssuerModel {
		m.KeyRotationPeriod, m.JWKSCacheTTL = period, cache
		return m
	}
	secret := types.StringValue("s")
	tests := []struct {
		name string
		m    oidcIssuerModel
		// want is the error's summary and the start of its detail.
		want [2]string
	}{
		{name: "defaults", m: issuer(noPublisher)},
		{name: "rotation longer than the cache", m: rotation(issuer(noPublisher), tfutil.DurationValue("61s"), tfutil.DurationValue("1m"))},
		{name: "rotation as long as the cache",
			m:    rotation(issuer(noPublisher), tfutil.DurationValue("60s"), tfutil.DurationValue("1m")),
			want: [2]string{"Key rotation within the cache lifetime", "Warden takes a key_rotation_period longer than jwks_cache_ttl, 1m:"}},
		{name: "rotation as long as the default cache",
			m:    rotation(issuer(noPublisher), tfutil.DurationValue("1m"), tfutil.DurationNull()),
			want: [2]string{"Key rotation within the cache lifetime", "Warden takes a key_rotation_period longer than jwks_cache_ttl, 1m:"}},
		{name: "rotation and an unknown cache", m: rotation(issuer(noPublisher), tfutil.DurationValue("1m"), tfutil.DurationUnknown())},
		{name: "an unknown rotation", m: rotation(issuer(noPublisher), tfutil.DurationUnknown(), tfutil.DurationValue("1m"))},
		{name: "a secret, no publisher", m: withSecret(issuer(noPublisher), secret),
			want: [2]string{"Secret with no publisher", "publisher_secret_wo is the publisher's secret, and there is no publisher"}},
		{name: "a secret, an unknown publisher", m: withSecret(issuer(types.ObjectUnknown(publisherAttrTypes)), secret)},
		{name: "a key of an unknown type", m: issuer(pub(t, unknown, map[string]string{"dir": "/srv"}))},
		{name: "local_file", m: issuer(pub(t, publisherLocalFile, map[string]string{"dir": "/srv"}))},
		{name: "local_file with no dir", m: issuer(pub(t, publisherLocalFile, nil)),
			want: [2]string{"Missing publisher key", "A local_file publisher needs dir."}},
		{name: "local_file with an unknown dir", m: issuer(pub(t, publisherLocalFile, map[string]string{"dir": unknown}))},
		{name: "local_file with a bucket", m: issuer(pub(t, publisherLocalFile, map[string]string{"dir": "/srv", "bucket": "b"})),
			want: [2]string{"Key of another publisher type", "bucket is not a key of a local_file publisher, which takes dir."}},
		{name: "local_file with an unknown bucket", m: issuer(pub(t, publisherLocalFile, map[string]string{"dir": "/srv", "bucket": unknown})),
			want: [2]string{"Key of another publisher type", "bucket is not a key of a local_file publisher"}},
		{name: "local_file with a secret", m: withSecret(issuer(pub(t, publisherLocalFile, map[string]string{"dir": "/srv"})), secret),
			want: [2]string{"Secret the publisher can't use", "A local_file publisher takes no secret: leave publisher_secret_wo out."}},
		{name: "local_file with an unknown secret", m: withSecret(issuer(pub(t, publisherLocalFile, map[string]string{"dir": "/srv"})), types.StringUnknown()),
			want: [2]string{"Secret the publisher can't use", "A local_file publisher takes no secret"}},
		{name: "http_put with no secret", m: issuer(pub(t, publisherHTTPPut, map[string]string{"base_url": "https://s.example.com"}))},
		{name: "http_put with a header and no secret",
			m:    issuer(pub(t, publisherHTTPPut, map[string]string{"base_url": "https://s.example.com", "auth_header": "X-Token"})),
			want: [2]string{"Header with no value", "auth_header names the header Warden sends publisher_secret_wo in"}},
		{name: "http_put with a header and a secret",
			m: withSecret(issuer(pub(t, publisherHTTPPut, map[string]string{"base_url": "https://s.example.com", "auth_header": "X-Token"})), secret)},
		{name: "s3, with no secret: the plan checks", m: issuer(pub(t, publisherS3, s3Keys("AKIA1")))},
		{name: "s3 with no region", m: withSecret(issuer(pub(t, publisherS3, map[string]string{"bucket": "b", "access_key_id": "AKIA1"})), secret),
			want: [2]string{"Missing publisher key", "An s3 publisher needs region."}},
		{name: "s3, rotated", m: withSecret(issuer(pub(t, publisherS3, map[string]string{
			"bucket": "b", "region": "r", "access_key_id": "AKIA1", publisherRotation: "720h"})), secret)},
		{name: "s3, rotated, a temporary key", m: withSecret(issuer(pub(t, publisherS3, map[string]string{
			"bucket": "b", "region": "r", "access_key_id": "ASIA1", publisherRotation: "720h"})), secret),
			want: [2]string{"Key Warden can't rotate", "Warden rotates an IAM user's access key only, whose ID starts with AKIA"}},
		{name: "s3, a temporary key not rotated", m: withSecret(issuer(pub(t, publisherS3, s3Keys("ASIA1"))), secret)},
		{name: "s3, rotated, an unknown key", m: withSecret(issuer(pub(t, publisherS3, map[string]string{
			"bucket": "b", "region": "r", "access_key_id": unknown, publisherRotation: "720h"})), secret)},
		{name: "s3, an unknown rotation, a temporary key", m: withSecret(issuer(pub(t, publisherS3, map[string]string{
			"bucket": "b", "region": "r", "access_key_id": "ASIA1", publisherRotation: unknown})), secret),
			want: [2]string{"Key Warden can't rotate", "Warden rotates an IAM user's access key only"}},
		{name: "azure_blob", m: withSecret(issuer(pub(t, publisherAzureBlob, map[string]string{
			"account_name": "a", "container": "c", "tenant_id": "t", "client_id": "i", "secret_id": "k"})), secret)},
		{name: "gcs with a region", m: withSecret(issuer(pub(t, publisherGCS, map[string]string{"bucket": "b", "region": "r"})), secret),
			want: [2]string{"Key of another publisher type",
				"region is not a key of a gcs publisher, which takes bucket, prefix, endpoint and rotation_period."}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checkOne(t, "error", tt.m.validate().Errors(), tt.want)
		})
	}
}

// A publisher that needs its secret is refused without it on create and on
// a change of type, and so is a new key naming the secret.
func TestCheckSecret(t *testing.T) {
	s3 := issuer(pub(t, publisherS3, s3Keys("AKIA1")))
	azure := func(secretID string) oidcIssuerModel {
		keys := map[string]string{"account_name": "a", "container": "c", "tenant_id": "t", "client_id": "i"}
		if secretID != "" {
			keys["secret_id"] = secretID
		}
		return issuer(pub(t, publisherAzureBlob, keys))
	}
	httpPut := issuer(pub(t, publisherHTTPPut, map[string]string{"base_url": "https://s.example.com"}))
	gcs := func(bucket string) oidcIssuerModel {
		return issuer(pub(t, publisherGCS, map[string]string{"bucket": bucket}))
	}
	missingS3 := [2]string{"Missing publisher secret", "An s3 publisher needs its secret access key: set publisher_secret_wo."}
	newKey := [2]string{"Missing publisher secret", "A new access_key_id is sent with its secret access key: set publisher_secret_wo."}
	tests := []struct {
		name   string
		plan   oidcIssuerModel
		state  *oidcIssuerModel
		secret types.String
		want   [2]string
	}{
		{name: "create", plan: s3, secret: types.StringNull(), want: missingS3},
		{name: "create with the secret", plan: s3, secret: types.StringValue("s")},
		{name: "create with an unknown secret", plan: s3, secret: types.StringUnknown()},
		{name: "create, gcs", plan: gcs("b"), secret: types.StringNull(),
			want: [2]string{"Missing publisher secret", "A gcs publisher needs its service account key: set publisher_secret_wo."}},
		{name: "create, http_put", plan: httpPut, secret: types.StringNull()},
		{name: "create, no publisher", plan: issuer(noPublisher), secret: types.StringNull()},
		{name: "create, an unknown publisher", plan: issuer(types.ObjectUnknown(publisherAttrTypes)), secret: types.StringNull()},
		{name: "unchanged", plan: s3, state: &s3, secret: types.StringNull()},
		{name: "a type change", plan: s3, state: &httpPut, secret: types.StringNull(), want: missingS3},
		{name: "a publisher added", plan: s3, state: ptr(issuer(noPublisher)), secret: types.StringNull(), want: missingS3},
		{name: "a new key", plan: issuer(pub(t, publisherS3, s3Keys("AKIA2"))), state: &s3, secret: types.StringNull(),
			want: newKey},
		{name: "a new key with its secret", plan: issuer(pub(t, publisherS3, s3Keys("AKIA2"))), state: &s3,
			secret: types.StringValue("s")},
		{name: "an unknown key", plan: issuer(pub(t, publisherS3, s3Keys(unknown))), state: &s3,
			secret: types.StringNull(), want: newKey},
		{name: "a new secret ID", plan: azure("k2"), state: ptr(azure("k1")), secret: types.StringNull(),
			want: [2]string{"Missing publisher secret", "A new secret_id is sent with its client secret: set publisher_secret_wo."}},
		{name: "a secret ID added", plan: azure("k1"), state: ptr(azure("")), secret: types.StringNull(),
			want: [2]string{"Missing publisher secret", "A new secret_id is sent with its client secret"}},
		{name: "a new gcs bucket", plan: gcs("b2"), state: ptr(gcs("b1")), secret: types.StringNull()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := checkSecret(tt.plan, tt.state, tt.secret)
			checkOne(t, "error", d.Errors(), tt.want)
			if tt.want[0] == "" {
				return
			}
			// The error is on the secret, or on the new key.
			want := "publisher_secret_wo"
			if strings.HasPrefix(tt.want[1], "A new ") {
				want = "publisher." + strings.Fields(tt.want[1])[2]
			}
			e, ok := d.Errors()[0].(diag.DiagnosticWithPath)
			if !ok {
				t.Fatalf("the error is on no attribute: %v", d)
			}
			if got := e.Path().String(); got != want {
				t.Errorf("error on %s, want %s", got, want)
			}
		})
	}
}

func ptr[T any](v T) *T { return &v }

// The secret is sent on create, on a change of type, of version, or of the
// key naming it.
func TestSendsSecret(t *testing.T) {
	s3 := issuer(pub(t, publisherS3, s3Keys("AKIA1")))
	versioned := func(m oidcIssuerModel, v int64) oidcIssuerModel {
		m.PublisherSecretWOVersion = types.Int64Value(v)
		return m
	}
	gcs := func(bucket string) oidcIssuerModel {
		return issuer(pub(t, publisherGCS, map[string]string{"bucket": bucket}))
	}
	tests := []struct {
		name  string
		plan  oidcIssuerModel
		state *oidcIssuerModel
		want  bool
	}{
		{"create", s3, nil, true},
		{"unchanged", s3, &s3, false},
		{"another setting", func() oidcIssuerModel { m := s3; m.AssertionTTL = tfutil.DurationValue("6m"); return m }(), &s3, false},
		{"a version", versioned(s3, 1), &s3, true},
		{"a new version", versioned(s3, 2), ptr(versioned(s3, 1)), true},
		{"the version removed", s3, ptr(versioned(s3, 1)), true},
		{"the same version", versioned(s3, 1), ptr(versioned(s3, 1)), false},
		{"a type change", s3, ptr(gcs("b")), true},
		{"a new key", issuer(pub(t, publisherS3, s3Keys("AKIA2"))), &s3, true},
		{"another bucket", issuer(pub(t, publisherS3, map[string]string{"bucket": "b2", "region": "eu-west-1", "access_key_id": "AKIA1"})), &s3, false},
		{"a new gcs bucket", gcs("b2"), ptr(gcs("b1")), false},
		{"the publisher removed", issuer(noPublisher), &s3, true},
	}
	for _, tt := range tests {
		if got := sendsSecret(tt.plan, tt.state); got != tt.want {
			t.Errorf("%s: sendsSecret = %v, want %v", tt.name, got, tt.want)
		}
	}
}

// Every key of the type is sent, empty to clear it; the secret and the key
// naming it, only when they are to be.
func TestPublisherInput(t *testing.T) {
	s3 := pub(t, publisherS3, map[string]string{"bucket": "b", "region": "r", "access_key_id": "AKIA1", "prefix": "p"})
	azure := pub(t, publisherAzureBlob, map[string]string{"account_name": "a", "container": "c", "tenant_id": "t", "client_id": "i"})
	httpPut := pub(t, publisherHTTPPut, map[string]string{"base_url": "https://s.example.com"})
	tests := []struct {
		name   string
		o      types.Object
		send   bool
		secret types.String
		want   map[string]string
	}{
		{"no publisher", noPublisher, true, types.StringNull(), map[string]string{"type": "none"}},
		{"s3, kept", s3, false, types.StringValue("s"), map[string]string{
			"type": "s3", "bucket": "b", "region": "r", "prefix": "p", "endpoint": "", "rotation_period": "",
		}},
		{"s3, sent", s3, true, types.StringValue("s"), map[string]string{
			"type": "s3", "bucket": "b", "region": "r", "prefix": "p", "endpoint": "", "rotation_period": "",
			"access_key_id": "AKIA1", "secret_access_key": "s",
		}},
		{"azure_blob, sent with no secret ID", azure, true, types.StringValue("s"), map[string]string{
			"type": "azure_blob", "account_name": "a", "container": "c", "prefix": "", "endpoint": "",
			"tenant_id": "t", "client_id": "i", "secret_id": "", "rotation_period": "", "client_secret": "s",
		}},
		{"http_put, sent with no secret", httpPut, true, types.StringNull(), map[string]string{
			"type": "http_put", "base_url": "https://s.example.com", "auth_header": "",
		}},
		{"gcs", pub(t, publisherGCS, map[string]string{"bucket": "b", publisherRotation: "720h"}), true, types.StringValue("{}"),
			map[string]string{"type": "gcs", "bucket": "b", "prefix": "", "endpoint": "", "rotation_period": "720h",
				"credentials_json": "{}"}},
	}
	for _, tt := range tests {
		if got := publisherInput(tt.o, tt.send, tt.secret); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s: sent\n%v\nwant\n%v", tt.name, got, tt.want)
		}
	}
}

// Only an http_put publisher with no secret clears the one Warden may hold
// first.
func TestClearsSecret(t *testing.T) {
	httpPut := issuer(pub(t, publisherHTTPPut, map[string]string{"base_url": "https://s.example.com"}))
	s3 := issuer(pub(t, publisherS3, s3Keys("AKIA1")))
	tests := []struct {
		name   string
		plan   oidcIssuerModel
		secret types.String
		want   bool
	}{
		{"http_put with no secret", httpPut, types.StringNull(), true},
		{"http_put with one", httpPut, types.StringValue("s"), false},
		{"http_put with an unknown one", httpPut, types.StringUnknown(), false},
		{"s3 with no secret", s3, types.StringNull(), false},
		{"no publisher", issuer(noPublisher), types.StringNull(), false},
	}
	for _, tt := range tests {
		if got := clearsSecret(tt.plan, tt.secret); got != tt.want {
			t.Errorf("%s: clearsSecret = %v, want %v", tt.name, got, tt.want)
		}
	}
}

// Every setting is sent, durations in Warden's terms.
func TestOIDCIssuerInput(t *testing.T) {
	m := issuer(noPublisher)
	m.Enabled = types.BoolValue(false)
	m.KeyRotationPeriod = tfutil.DurationValue("30d")
	in, d := m.input(true, types.StringNull())
	if d.HasError() {
		t.Fatal(d)
	}
	if in.Enabled == nil || *in.Enabled || in.IssuerURL == nil || *in.IssuerURL != "https://oidc.example.com" {
		t.Errorf("sent enabled %v, URL %v", in.Enabled, in.IssuerURL)
	}
	got := []*time.Duration{in.AssertionTTL, in.KeyRotationPeriod, in.JWKSCacheTTL, in.RetiredKeyGrace}
	want := []time.Duration{5 * time.Minute, 720 * time.Hour, time.Minute, time.Hour}
	for i := range want {
		if got[i] == nil || *got[i] != want[i] {
			t.Errorf("duration %d sent as %v, want %s", i, got[i], want[i])
		}
	}
	if !reflect.DeepEqual(in.Publisher, map[string]string{"type": "none"}) {
		t.Errorf("publisher sent as %v", in.Publisher)
	}

	m.RetiredKeyGrace = tfutil.DurationValue("soon")
	if _, d := m.input(true, types.StringNull()); !d.HasError() {
		t.Error("a duration that doesn't parse was sent")
	}
}

// The publisher reads as Warden has it, but for a key a rotation changed.
func TestReadPublisher(t *testing.T) {
	read := map[string]string{
		"type": "s3", "bucket": "b", "region": "eu-west-1", "access_key_id": "AKIA2",
		"secret_access_key": "***********",
	}
	rotated := map[string]string{"rotation_period": "720h"}
	for k, v := range read {
		rotated[k] = v
	}
	sent := pub(t, publisherS3, s3Keys("AKIA1"))
	sentRotated := pub(t, publisherS3, map[string]string{"bucket": "b", "region": "eu-west-1", "access_key_id": "AKIA1", publisherRotation: "720h"})
	tests := []struct {
		name  string
		read  map[string]string
		prior types.Object
		want  types.Object
	}{
		{"none", nil, sent, noPublisher},
		{"none, as typed", map[string]string{"type": "none"}, sent, noPublisher},
		{"read", read, sent, pub(t, publisherS3, s3Keys("AKIA2"))},
		{"rotated", rotated, sentRotated, sentRotated},
		{"rotated, imported", rotated, noPublisher, pub(t, publisherS3, map[string]string{
			"bucket": "b", "region": "eu-west-1", "access_key_id": "AKIA2", publisherRotation: "720h"})},
		{"rotated, another type before", rotated, pub(t, publisherGCS, map[string]string{"bucket": "b"}),
			pub(t, publisherS3, map[string]string{"bucket": "b", "region": "eu-west-1", "access_key_id": "AKIA2", publisherRotation: "720h"})},
		{"rotated, no secret ID sent", map[string]string{
			"type": "azure_blob", "account_name": "a", "container": "c", "tenant_id": "t", "client_id": "i",
			"secret_id": "k2", "rotation_period": "720h",
		}, pub(t, publisherAzureBlob, map[string]string{"account_name": "a", "container": "c", "tenant_id": "t", "client_id": "i", publisherRotation: "720h"}),
			pub(t, publisherAzureBlob, map[string]string{"account_name": "a", "container": "c", "tenant_id": "t", "client_id": "i", publisherRotation: "720h"})},
		{"a key of another type", map[string]string{"type": "local_file", "dir": "/srv", "bucket": "b"}, noPublisher,
			pub(t, publisherLocalFile, map[string]string{"dir": "/srv"})},
		{"an empty key", map[string]string{"type": "local_file", "dir": ""}, noPublisher, pub(t, publisherLocalFile, nil)},
	}
	for _, tt := range tests {
		got, d := readPublisher(tt.read, tt.prior)
		if d.HasError() {
			t.Fatalf("%s: %v", tt.name, d)
		}
		if !got.Equal(tt.want) {
			t.Errorf("%s: read\n%s\nwant\n%s", tt.name, got, tt.want)
		}
	}

	if _, d := readPublisher(map[string]string{"type": "ftp"}, noPublisher); len(d.Errors()) != 1 ||
		d.Errors()[0].Summary() != "The OIDC issuer's publisher is of type ftp" {
		t.Errorf("a publisher of type ftp read with %v", d)
	}
}

// An issuer never configured reads as disabled, with no URL, and zero
// durations.
func TestOIDCIssuerFromConfig(t *testing.T) {
	m := issuer(pub(t, publisherLocalFile, map[string]string{"dir": "/srv"}))
	if d := m.fromConfig(&api.OIDCIssuerConfig{}); d.HasError() {
		t.Fatal(d)
	}
	want := oidcIssuerModel{
		Enabled: types.BoolValue(false), IssuerURL: types.StringValue(""),
		AssertionTTL: tfutil.DurationValue("0s"), KeyRotationPeriod: tfutil.DurationValue("0s"),
		JWKSCacheTTL: tfutil.DurationValue("0s"), RetiredKeyGrace: tfutil.DurationValue("0s"),
		Publisher: noPublisher, PublisherSecretWO: types.StringNull(), PublisherSecretWOVersion: types.Int64Null(),
		Ready: types.BoolValue(false),
	}
	if !reflect.DeepEqual(m, want) {
		t.Errorf("read\n%+v\nwant\n%+v", m, want)
	}

	if d := m.fromConfig(&api.OIDCIssuerConfig{
		Enabled: true, IssuerURL: "https://oidc.example.com", Ready: true, AssertionTTL: 10 * time.Minute,
		KeyRotationPeriod: 48 * time.Hour, JWKSCacheTTL: 90 * time.Second, RetiredKeyGrace: 2 * time.Hour,
	}); d.HasError() {
		t.Fatal(d)
	}
	if m.AssertionTTL.ValueString() != "10m" || m.KeyRotationPeriod.ValueString() != "48h" ||
		m.JWKSCacheTTL.ValueString() != "1m30s" || m.RetiredKeyGrace.ValueString() != "2h" ||
		!m.Enabled.ValueBool() || !m.Ready.ValueBool() || m.IssuerURL.ValueString() != "https://oidc.example.com" {
		t.Errorf("read %+v", m)
	}
}

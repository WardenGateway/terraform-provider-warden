package provider

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/WardenGateway/terraform-provider-warden/internal/tfutil"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
	"github.com/stephnangue/warden/api"
)

// auditConfigOf is a config with every key set.
func auditConfigOf(t *testing.T) types.Object {
	t.Helper()
	return types.ObjectValueMust(auditFileConfigTypes, map[string]attr.Value{
		"file_path":    types.StringValue("/var/log/warden/audit.log"),
		"file_mode":    types.StringValue("0640"),
		"rotate_size":  types.Int64Value(0),
		"rotate_daily": types.BoolValue(false),
		"max_backups":  types.Int64Value(14),
		"prefix":       types.StringValue("warden: "),
		"buffer_size":  types.Int64Value(1),
		"flush_period": tfutil.DurationValue("1.5s"),
		"salt_fields":  types.ListValueMust(types.StringType, []attr.Value{types.StringValue("request.client_ip")}),
		"omit_fields":  types.ListValueMust(types.StringType, []attr.Value{}),
	})
}

// A key left out is not sent, so Warden uses its default; one set is sent,
// a zero and an empty list included. The flush period is in nanoseconds.
func TestAuditDeviceInput(t *testing.T) {
	ctx := t.Context()
	m := auditDeviceModel{
		Path: types.StringValue("file"), Type: types.StringValue(auditFile),
		Description: types.StringValue("Primary"), Config: types.ObjectNull(auditFileConfigTypes),
	}
	in, d := m.input(ctx, types.StringNull())
	if d.HasError() {
		t.Fatal(d)
	}
	if in.Type != auditFile || in.Description != "Primary" || len(in.Config) != 0 {
		t.Errorf("input = %+v, want the type, the description and no config", in)
	}

	m.Config = auditConfigOf(t)
	in, d = m.input(ctx, types.StringValue("k3y"))
	if d.HasError() {
		t.Fatal(d)
	}
	want := map[string]any{
		"file_path": "/var/log/warden/audit.log", "file_mode": "0640", "rotate_size": int64(0),
		"rotate_daily": false, "max_backups": int64(14), "prefix": "warden: ", "buffer_size": int64(1),
		"flush_period": int64(1_500_000_000), "salt_fields": []string{"request.client_ip"},
		"omit_fields": []string{}, "hmac_key": "k3y",
	}
	if !reflect.DeepEqual(in.Config, want) {
		t.Errorf("config sent as\n%#v\nwant\n%#v", in.Config, want)
	}
}

// A read returns the config as sent, its key masked; the provider keeps the
// keys it has attributes for.
func TestAuditDeviceFromAudit(t *testing.T) {
	ctx := t.Context()
	got := &api.Audit{
		Type: auditFile, Path: "file/", Description: "Primary", Accessor: "audit_file_1",
		Config: map[string]any{
			"file_path": "/var/log/warden/audit.log", "file_mode": "0640", "rotate_size": json.Number("0"),
			"rotate_daily": false, "max_backups": json.Number("14"), "prefix": "warden: ",
			"buffer_size": json.Number("1"), "flush_period": json.Number("1500000000"),
			"salt_fields": []any{"request.client_ip"}, "omit_fields": []any{},
			"hmac_key": "*************", "format": "json",
		},
	}
	m := auditDeviceModel{Path: types.StringValue("file"), Config: types.ObjectNull(auditFileConfigTypes)}
	if d := m.fromAudit(ctx, got, "Reading"); d.HasError() {
		t.Fatal(d)
	}
	if m.Type.ValueString() != auditFile || m.Description.ValueString() != "Primary" ||
		m.Accessor.ValueString() != "audit_file_1" {
		t.Errorf("read %+v", m)
	}
	var c auditFileConfigModel
	if d := m.Config.As(ctx, &c, basetypes.ObjectAsOptions{}); d.HasError() {
		t.Fatal(d)
	}
	if c.FlushPeriod.ValueString() != "1.5s" {
		t.Errorf("flush_period read as %s, want 1.5s", c.FlushPeriod)
	}
	if !m.Config.Equal(auditConfigOf(t)) {
		t.Errorf("config read as\n%s\nwant\n%s", m.Config, auditConfigOf(t))
	}
}

// A device enabled with no config reads only its key: config stays left out
// when it was, and stays empty when it was set empty.
func TestAuditDeviceFromAuditNoConfig(t *testing.T) {
	ctx := t.Context()
	got := &api.Audit{Type: auditFile, Config: map[string]any{"hmac_key": "*************"}}
	m := auditDeviceModel{Config: types.ObjectNull(auditFileConfigTypes)}
	if d := m.fromAudit(ctx, got, "Reading"); d.HasError() {
		t.Fatal(d)
	}
	if !m.Config.IsNull() {
		t.Errorf("config read as %s, want null", m.Config)
	}

	nulls := map[string]attr.Value{}
	for k, ty := range auditFileConfigTypes {
		nulls[k] = nullOf(t, ty)
	}
	empty := types.ObjectValueMust(auditFileConfigTypes, nulls)
	m.Config = empty
	if d := m.fromAudit(ctx, got, "Reading"); d.HasError() {
		t.Fatal(d)
	}
	if !m.Config.Equal(empty) {
		t.Errorf("config read as %s, want %s", m.Config, empty)
	}
}

func nullOf(t *testing.T, ty attr.Type) attr.Value {
	t.Helper()
	switch ty := ty.(type) {
	case basetypes.StringType:
		return types.StringNull()
	case basetypes.Int64Type:
		return types.Int64Null()
	case basetypes.BoolType:
		return types.BoolNull()
	case tfutil.DurationType:
		return tfutil.DurationNull()
	case basetypes.ListType:
		return types.ListNull(ty.ElemType)
	}
	t.Fatalf("no null for %s", ty)
	return nil
}

// Warden returns an empty list as it was sent; one it would return as no list
// still reads as the empty list the state has.
func TestAuditPaths(t *testing.T) {
	ctx := t.Context()
	empty := types.ListValueMust(types.StringType, []attr.Value{})
	null := types.ListNull(types.StringType)
	tests := []struct {
		read        []string
		prior, want types.List
	}{
		{nil, null, null},
		{nil, empty, empty},
		{[]string{}, null, empty},
		{[]string{"a"}, empty, types.ListValueMust(types.StringType, []attr.Value{types.StringValue("a")})},
	}
	for _, tt := range tests {
		got, d := auditPaths(ctx, tt.read, tt.prior)
		if d.HasError() {
			t.Fatal(d)
		}
		if !got.Equal(tt.want) {
			t.Errorf("auditPaths(%v, %s) = %s, want %s", tt.read, tt.prior, got, tt.want)
		}
	}
}

// A value of another type than sent is an error, not a silent null.
func TestAuditDeviceFromAuditUnexpected(t *testing.T) {
	got := &api.Audit{Type: auditFile, Config: map[string]any{"max_backups": "14"}}
	m := auditDeviceModel{Config: types.ObjectNull(auditFileConfigTypes)}
	if d := m.fromAudit(t.Context(), got, "Reading audit device file"); !d.HasError() {
		t.Error("max_backups as a string read without an error")
	}
}

func TestCheckAuditDevice(t *testing.T) {
	const ours = "audit_file_1111"
	tests := []struct {
		name     string
		got      api.Audit
		accessor types.String
		wantOurs bool
		// wantError and wantWarning are the diagnostic's summary and the
		// start of its detail, "" for none.
		wantError, wantWarning [2]string
	}{
		{name: "ours", got: api.Audit{Type: auditFile, Accessor: ours},
			accessor: types.StringValue(ours), wantOurs: true},
		{name: "an import", got: api.Audit{Type: auditFile, Accessor: ours},
			accessor: types.StringNull(), wantOurs: true},
		{name: "another device enabled at the path since", got: api.Audit{Type: auditFile, Accessor: "audit_file_2222"},
			accessor: types.StringValue(ours)},
		{name: "an import of a type this provider doesn't know", got: api.Audit{Type: "syslog", Accessor: ours},
			accessor: types.StringNull(),
			wantError: [2]string{"Audit device main-log is of type syslog",
				"This version of the provider manages file devices only: upgrade it to manage this one."}},
		{name: "declared in the server config", got: api.Audit{Type: auditFile, Accessor: ours, Declarative: true},
			accessor: types.StringValue(ours), wantOurs: true,
			wantWarning: [2]string{"main-log is declared in the server config",
				"Warden refuses API changes to it. Remove this warden_audit_device from the configuration"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, d := checkAuditDevice(&tt.got, tt.accessor, "main-log")
			if got != tt.wantOurs {
				t.Errorf("ours = %v, want %v", got, tt.wantOurs)
			}
			checkOne(t, "error", d.Errors(), tt.wantError)
			checkOne(t, "warning", d.Warnings(), tt.wantWarning)
		})
	}
}

// Creating a device where one is declared shows Warden's refusal, which says
// to change the server config: there is nothing to import.
func TestImportable(t *testing.T) {
	if !importable(&api.Audit{Type: auditFile}, nil) {
		t.Error("a device enabled through the API is not importable")
	}
	if importable(&api.Audit{Type: auditFile, Declarative: true}, nil) {
		t.Error("a declared device is importable")
	}
	if importable(nil, errors.New("not found")) {
		t.Error("a path with no device is importable")
	}
}

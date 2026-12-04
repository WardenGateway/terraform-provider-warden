package tfutil

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// A mount-like resource: what the creating call returns (accessor), what the
// provider computes (mount_path), what only the read-back would fill (uuid,
// settings, tags).
var createdSchema = schema.Schema{Attributes: map[string]schema.Attribute{
	"namespace":  schema.StringAttribute{Optional: true},
	"path":       schema.StringAttribute{Required: true},
	"ttl":        schema.StringAttribute{Optional: true, Computed: true, CustomType: DurationType{}},
	"accessor":   schema.StringAttribute{Computed: true},
	"mount_path": schema.StringAttribute{Computed: true},
	"uuid":       schema.StringAttribute{Computed: true},
	"settings": schema.SingleNestedAttribute{Computed: true, Attributes: map[string]schema.Attribute{
		"enabled": schema.BoolAttribute{Computed: true},
		"note":    schema.StringAttribute{Computed: true},
	}},
	"tags": schema.ListAttribute{Computed: true, ElementType: types.StringType},
}}

var settingsType = map[string]attr.Type{"enabled": types.BoolType, "note": types.StringType}

type createdModel struct {
	Namespace types.String `tfsdk:"namespace"`
	Path      types.String `tfsdk:"path"`
	TTL       Duration     `tfsdk:"ttl"`
	Accessor  types.String `tfsdk:"accessor"`
	MountPath types.String `tfsdk:"mount_path"`
	UUID      types.String `tfsdk:"uuid"`
	Settings  types.Object `tfsdk:"settings"`
	Tags      types.List   `tfsdk:"tags"`
}

type createdIdentity struct {
	Namespace types.String `tfsdk:"namespace"`
	Path      types.String `tfsdk:"path"`
}

func TestSaveCreated(t *testing.T) {
	ctx := context.Background()
	idSchema := IdentitySchema(true, map[string]string{"path": "The mount's path."})

	tests := []struct {
		name     string
		settings types.Object
	}{
		{"an unknown object", types.ObjectUnknown(settingsType)},
		{"an unknown inside a known object", types.ObjectValueMust(settingsType, map[string]attr.Value{
			"enabled": types.BoolValue(true),
			"note":    types.StringUnknown(),
		})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The plan, with the creating call's answer filled in.
			m := createdModel{
				Namespace: types.StringNull(),
				Path:      types.StringValue("ci"),
				TTL:       DurationUnknown(),
				Accessor:  types.StringValue("auth_jwt_1a2b"),
				MountPath: types.StringValue("auth/ci/"),
				UUID:      types.StringUnknown(),
				Settings:  tt.settings,
				Tags:      types.ListUnknown(types.StringType),
			}
			state := tfsdk.State{Schema: createdSchema, Raw: tftypes.NewValue(createdSchema.Type().TerraformType(ctx), nil)}
			identity := tfsdk.ResourceIdentity{Schema: idSchema, Raw: tftypes.NewValue(idSchema.Type().TerraformType(ctx), nil)}

			diags := SaveCreated(ctx, &state, m, &identity, createdIdentity{
				Namespace: IdentityNamespace(m.Namespace),
				Path:      m.Path,
			})
			if diags.HasError() {
				t.Fatal(diags)
			}
			if !state.Raw.IsFullyKnown() {
				t.Fatalf("the state holds an unknown value: %v", state.Raw)
			}

			var got createdModel
			if diags := state.Get(ctx, &got); diags.HasError() {
				t.Fatal(diags)
			}
			if got.Accessor.ValueString() != "auth_jwt_1a2b" || got.MountPath.ValueString() != "auth/ci/" ||
				got.Path.ValueString() != "ci" {
				t.Errorf("the known values were not kept: %+v", got)
			}
			if !got.UUID.IsNull() || !got.TTL.IsNull() || !got.Tags.IsNull() {
				t.Errorf("unknown values are not null: %+v", got)
			}
			if !got.Namespace.IsNull() {
				t.Errorf("namespace = %v, want null", got.Namespace)
			}

			var id createdIdentity
			if diags := identity.Get(ctx, &id); diags.HasError() {
				t.Fatal(diags)
			}
			if id.Namespace.ValueString() != "" || id.Namespace.IsNull() || id.Path.ValueString() != "ci" {
				t.Errorf("identity = %+v, want namespace \"\" and path ci", id)
			}
		})
	}
}

func TestSaveCreatedWithoutIdentity(t *testing.T) {
	ctx := context.Background()
	s := schema.Schema{Attributes: map[string]schema.Attribute{
		"enabled": schema.BoolAttribute{Required: true},
		"ready":   schema.BoolAttribute{Computed: true},
	}}
	state := tfsdk.State{Schema: s, Raw: tftypes.NewValue(s.Type().TerraformType(ctx), nil)}
	m := struct {
		Enabled types.Bool `tfsdk:"enabled"`
		Ready   types.Bool `tfsdk:"ready"`
	}{types.BoolValue(true), types.BoolUnknown()}
	if diags := SaveCreated(ctx, &state, m, nil, nil); diags.HasError() {
		t.Fatal(diags)
	}
	if !state.Raw.IsFullyKnown() {
		t.Fatalf("the state holds an unknown value: %v", state.Raw)
	}
}

package tfutil

import (
	"context"
	"fmt"
	"time"

	"github.com/hashicorp/go-secure-stdlib/parseutil"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/attr/xattr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// ParseDuration reads a duration as Warden does (parseutil's
// ParseDurationSecond): "90s", "15m", "1h30m", "7d", or a number of seconds.
func ParseDuration(s string) (time.Duration, error) {
	return parseutil.ParseDurationSecond(s)
}

// DurationType is a string attribute holding a duration. Warden renders a
// duration its own way (a read of "30m" says "30m0s"), so two values are
// compared as durations: the state keeps the configuration's spelling.
type DurationType struct {
	basetypes.StringType
}

var _ basetypes.StringTypable = DurationType{}

func (t DurationType) String() string { return "tfutil.DurationType" }

func (t DurationType) Equal(o attr.Type) bool {
	other, ok := o.(DurationType)
	return ok && t.StringType.Equal(other.StringType)
}

func (t DurationType) ValueType(context.Context) attr.Value { return Duration{} }

func (t DurationType) ValueFromString(_ context.Context, in basetypes.StringValue) (basetypes.StringValuable, diag.Diagnostics) {
	return Duration{StringValue: in}, nil
}

func (t DurationType) ValueFromTerraform(ctx context.Context, in tftypes.Value) (attr.Value, error) {
	v, err := t.StringType.ValueFromTerraform(ctx, in)
	if err != nil {
		return nil, err
	}
	s, ok := v.(basetypes.StringValue)
	if !ok {
		return nil, fmt.Errorf("unexpected value type %T", v)
	}
	return Duration{StringValue: s}, nil
}

// Duration is a value of DurationType.
type Duration struct {
	basetypes.StringValue
}

var (
	_ basetypes.StringValuableWithSemanticEquals = Duration{}
	_ xattr.ValidateableAttribute                = Duration{}
)

// DurationValue is a known duration.
func DurationValue(s string) Duration { return Duration{StringValue: basetypes.NewStringValue(s)} }

// DurationNull is a null duration.
func DurationNull() Duration { return Duration{StringValue: basetypes.NewStringNull()} }

// DurationUnknown is an unknown duration.
func DurationUnknown() Duration { return Duration{StringValue: basetypes.NewStringUnknown()} }

func (v Duration) Type(context.Context) attr.Type { return DurationType{} }

func (v Duration) Equal(o attr.Value) bool {
	other, ok := o.(Duration)
	return ok && v.StringValue.Equal(other.StringValue)
}

// StringSemanticEquals reports whether both values are the same duration.
// A value that doesn't parse equals nothing but its own spelling, which the
// framework compares before asking.
func (v Duration) StringSemanticEquals(_ context.Context, other basetypes.StringValuable) (bool, diag.Diagnostics) {
	o, ok := other.(Duration)
	if !ok {
		return false, nil
	}
	a, errA := ParseDuration(v.ValueString())
	b, errB := ParseDuration(o.ValueString())
	return errA == nil && errB == nil && a == b, nil
}

// ValidateAttribute refuses a value that is not a duration, and "": a zero
// duration is written "0s".
func (v Duration) ValidateAttribute(_ context.Context, req xattr.ValidateAttributeRequest, resp *xattr.ValidateAttributeResponse) {
	if v.IsNull() || v.IsUnknown() {
		return
	}
	s := v.ValueString()
	if s == "" {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid duration", `"" is not a duration: write "0s" for none.`)
		return
	}
	if _, err := ParseDuration(s); err != nil {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid duration",
			fmt.Sprintf("%q is not a duration: write it as Warden reads one, such as 30s, 15m, 1h30m or 7d.", s))
	}
}

package tfutil

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/hashicorp/go-secure-stdlib/parseutil"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/attr/xattr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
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

// DurationRead is a duration as Warden returned it, in its shortest form:
// "1h0m0s" is "1h", "1h30m0s" is "1h30m". Read keeps the state's spelling
// when it is the same duration, by semantic equality; the shortest form is
// what an import gets, and it is how the examples write a duration. A value
// that doesn't parse is kept as it is.
func DurationRead(s string) Duration {
	d, err := ParseDuration(s)
	if err != nil {
		return DurationValue(s)
	}
	return DurationValue(FormatDuration(d))
}

// FormatDuration writes d as Go does, without its zero minutes and seconds:
// 1h, 1h30m, 15m, 90s is 1m30s, and 0 is 0s.
func FormatDuration(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

// NotZeroSeconds checks a duration Warden keeps in whole seconds
// (framework.TypeDurationSecond) and replaces with its default when it is
// zero: a token_ttl. Zero, a fraction of a second and a negative duration
// would each be stored as another value, or make no sense.
func NotZeroSeconds() validator.String {
	return seconds(false)
}

// WholeSeconds is NotZeroSeconds for a duration whose zero Warden keeps: a
// max_age, where 0s is no limit.
func WholeSeconds() validator.String {
	return seconds(true)
}

func seconds(zeroKept bool) validator.String {
	description := "a duration of at least 1s, in whole seconds"
	if zeroKept {
		description = "a duration in whole seconds, 0s or more"
	}
	return rule{
		summary:     "Invalid duration",
		description: description,
		check: func(v string) string {
			d, err := ParseDuration(v)
			switch {
			case err != nil:
				return "" // the Duration type says why
			case d == 0 && !zeroKept:
				return "Warden replaces a zero with its default; leave the attribute out for the default"
			case d < 0:
				return "a duration can't be negative"
			case d%time.Second != 0:
				return "Warden keeps it in whole seconds and would cut the fraction"
			}
			return ""
		},
	}
}

// DurationBetween checks a duration Warden takes between min and max, both
// included; a max of 0 sets no upper bound, a min of 0 no lower one.
func DurationBetween(minimum, maximum time.Duration) validator.String {
	var description string
	switch {
	case minimum == 0:
		description = "a duration of at most " + FormatDuration(maximum)
	case maximum == 0:
		description = "a duration of at least " + FormatDuration(minimum)
	default:
		description = fmt.Sprintf("a duration from %s to %s", FormatDuration(minimum), FormatDuration(maximum))
	}
	return rule{
		summary:     "Invalid duration",
		description: description,
		check: func(v string) string {
			d, err := ParseDuration(v)
			if err != nil || (d >= minimum && (maximum == 0 || d <= maximum)) {
				return "" // the Duration type says why it doesn't parse
			}
			return "Warden takes " + description
		},
	}
}

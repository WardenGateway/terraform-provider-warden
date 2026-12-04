package tfutil

import (
	"encoding/json"
	"reflect"
)

// SameJSON reports whether s, a JSON document, means v, a value Warden
// returned: the same object, list or scalar, whatever the spacing or the
// order of the keys. Read keeps the configuration's spelling when they agree.
// A document that doesn't parse means nothing.
func SameJSON(s string, v any) bool {
	var a any
	if err := json.Unmarshal([]byte(s), &a); err != nil {
		return false
	}
	// v went through Warden's JSON and the api's: one more round trip gives
	// both sides the same Go types.
	raw, err := json.Marshal(v)
	if err != nil {
		return false
	}
	var b any
	if err := json.Unmarshal(raw, &b); err != nil {
		return false
	}
	return reflect.DeepEqual(a, b)
}

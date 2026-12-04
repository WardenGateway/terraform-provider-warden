package tfutil

import "testing"

func TestSameJSON(t *testing.T) {
	tests := []struct {
		s    string
		v    any
		want bool
	}{
		{`{"a":"b","n":1}`, map[string]any{"n": float64(1), "a": "b"}, true},
		{`{ "n" : 1 }`, map[string]any{"n": 1}, true},
		{`{"ok":true}`, map[string]any{"ok": "true"}, false},
		{`{"n":1}`, map[string]any{"n": "1"}, false},
		{`{}`, map[string]any{}, true},
		{`{}`, nil, false},
		{`["a","b"]`, []any{"a", "b"}, true},
		{`["a","b"]`, []string{"b", "a"}, false},
		{`not json`, "not json", false},
	}
	for _, tt := range tests {
		if got := SameJSON(tt.s, tt.v); got != tt.want {
			t.Errorf("SameJSON(%s, %#v) = %v, want %v", tt.s, tt.v, got, tt.want)
		}
	}
}

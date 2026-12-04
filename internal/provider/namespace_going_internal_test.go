package provider

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/stephnangue/warden/api"
)

// namespaceTree answers a read of each namespace it holds, and records the
// paths read; a namespace it lacks is an error.
type namespaceTree struct {
	tainted map[string]bool
	read    []string
}

func (f *namespaceTree) Get(_ context.Context, path string) (*api.GetNamespaceOutput, error) {
	f.read = append(f.read, path)
	tainted, ok := f.tainted[path]
	if !ok {
		return nil, errors.New("permission denied")
	}
	return &api.GetNamespaceOutput{Path: path + "/", Tainted: tainted}, nil
}

func TestTaintedNamespace(t *testing.T) {
	tests := []struct {
		name     string
		tree     map[string]bool
		ns       string
		want     string
		wantOK   bool
		wantRead []string
	}{
		{"its own", map[string]bool{"dev": true}, "dev", "dev", true, []string{"dev"}},
		{"nested", map[string]bool{"team-a": false, "team-a/dev": true}, "team-a/dev", "team-a/dev", true,
			[]string{"team-a", "team-a/dev"}},
		{"a parent, read first", map[string]bool{"team-a": true, "team-a/dev": true}, "team-a/dev", "team-a", true,
			[]string{"team-a"}},
		{"none", map[string]bool{"team-a": false, "team-a/dev": false}, "team-a/dev", "", false,
			[]string{"team-a", "team-a/dev"}},
		// A role that can't read the namespaces: the 409 stays Warden's.
		{"a read refused", map[string]bool{"team-a/dev": true}, "team-a/dev", "", false, []string{"team-a"}},
	}
	for _, tt := range tests {
		f := &namespaceTree{tainted: tt.tree}
		got, ok := taintedNamespace(context.Background(), f, tt.ns)
		if got != tt.want || ok != tt.wantOK {
			t.Errorf("%s: got %q, %v, want %q, %v", tt.name, got, ok, tt.want, tt.wantOK)
		}
		if !slices.Equal(f.read, tt.wantRead) {
			t.Errorf("%s: read %q, want %q", tt.name, f.read, tt.wantRead)
		}
	}
}

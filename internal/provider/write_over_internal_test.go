package provider

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/WardenGateway/terraform-provider-warden/internal/diags"
	"github.com/stephnangue/warden/api"
)

func TestWriteOver(t *testing.T) {
	var (
		conflict  = &api.ResponseError{StatusCode: 409, Errors: []string{"conflict"}}
		notFound  = &api.ResponseError{StatusCode: 404, Errors: []string{`group "ops" not found`}}
		forbidden = &api.ResponseError{StatusCode: 403, Errors: []string{"permission denied"}}
		badInput  = &api.ResponseError{StatusCode: 400, Errors: []string{"invalid skill"}}
		atH1      = answer[string]{v: "h1"}
		atH2      = answer[string]{v: "h2"}
		written   = answer[string]{v: "written"}
	)
	tests := []struct {
		name      string
		writes    []answer[string]
		reads     []answer[string]
		wantErr   error
		wantCalls []string
	}{
		{"written", []answer[string]{written}, nil, nil, []string{"write"}},
		{"a 409, the object at another hash: changed", []answer[string]{{err: conflict}},
			[]answer[string]{atH2}, errChanged, []string{"write", "read"}},
		{"a 409, the object gone: changed", []answer[string]{{err: conflict}},
			[]answer[string]{{err: notFound}}, errChanged, []string{"write", "read"}},
		{"a 409, the object at the hash read: the server's", []answer[string]{{err: conflict}},
			[]answer[string]{atH1}, conflict, []string{"write", "read"}},
		{"a 409, the read refused: the server's", []answer[string]{{err: conflict}},
			[]answer[string]{{err: forbidden}}, conflict, []string{"write", "read"}},
		{"a 404: deleted since", []answer[string]{{err: notFound}}, nil, errChanged, []string{"write"}},
		{"a 400: the server's, no read", []answer[string]{{err: badInput}}, nil, badInput, []string{"write"}},
	}
	for _, tt := range tests {
		var calls []string
		out, err := writeOver(t.Context(), "h1",
			func(context.Context) (string, error) {
				calls = append(calls, "write")
				return next(t, &tt.writes, "write")
			},
			func(context.Context) (string, error) {
				calls = append(calls, "read")
				return next(t, &tt.reads, "read")
			})
		if !errors.Is(err, tt.wantErr) {
			t.Errorf("%s: err = %v, want %v", tt.name, err, tt.wantErr)
		}
		want := ""
		if tt.wantErr == nil {
			want = "written"
		}
		if out != want {
			t.Errorf("%s: out = %q, want %q", tt.name, out, want)
		}
		if !slices.Equal(calls, tt.wantCalls) {
			t.Errorf("%s: calls = %v, want %v", tt.name, calls, tt.wantCalls)
		}
	}
}

func TestStoredHash(t *testing.T) {
	ctx := t.Context()
	o := diags.Object{Kind: "group", Name: "ops"}
	p := private{}
	if _, d := storedHash(ctx, p, o); !d.HasError() || d[0].Summary() != "No version of group ops to write over" {
		t.Errorf("no hash: diagnostics = %v", d)
	}
	if d := setHash(ctx, p, "9f86d08"); d.HasError() {
		t.Fatal(d)
	}
	// Private state holds JSON only.
	if string(p[hashKey]) != `"9f86d08"` {
		t.Errorf("private state holds %s, want a JSON string", p[hashKey])
	}
	if h, d := storedHash(ctx, p, o); d.HasError() || h != "9f86d08" {
		t.Errorf("storedHash = %q, %v; want 9f86d08", h, d)
	}
}

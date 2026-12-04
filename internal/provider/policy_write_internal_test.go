package provider

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/stephnangue/warden/api"
)

// fakePolicies answers each read by the type it names, and each write with
// the next scripted answer. It records the calls, and the CAS of each write.
type fakePolicies struct {
	t      *testing.T
	stored map[string]answer[*api.PolicyOutput] // by type
	writes []answer[*api.PolicyWriteOutput]
	calls  []string
	cas    []int
}

func (f *fakePolicies) Get(_ context.Context, policyType, _ string) (*api.PolicyOutput, error) {
	f.calls = append(f.calls, "get "+policyType)
	a, ok := f.stored[policyType]
	if !ok {
		return nil, policyNotFound
	}
	return a.v, a.err
}

func (f *fakePolicies) Write(_ context.Context, policyType, _ string, in *api.PolicyInput) (*api.PolicyWriteOutput, error) {
	f.calls = append(f.calls, "write "+policyType)
	if in.CAS == nil {
		f.t.Fatal("a write with no check-and-set")
	}
	f.cas = append(f.cas, *in.CAS)
	return next(f.t, &f.writes, "write")
}

var (
	policyNotFound = &api.ResponseError{StatusCode: 404, Errors: []string{"policy not found"}}
	casRefused     = answer[*api.PolicyWriteOutput]{err: &api.ResponseError{StatusCode: 400, Errors: []string{"refused"}}}
	writeFailed    = answer[*api.PolicyWriteOutput]{err: &api.ResponseError{StatusCode: 500, Errors: []string{"boom"}}}
	written        = answer[*api.PolicyWriteOutput]{v: &api.PolicyWriteOutput{Name: "p", Warnings: []string{"w"}}}
	readFailed     = answer[*api.PolicyOutput]{err: &api.ResponseError{StatusCode: 403, Errors: []string{"permission denied"}}}
)

func atVersion(v int) answer[*api.PolicyOutput] {
	return answer[*api.PolicyOutput]{v: &api.PolicyOutput{Name: "p", DataVersion: v}}
}

func TestCreatePolicy(t *testing.T) {
	tests := []struct {
		name      string
		stored    map[string]answer[*api.PolicyOutput]
		writes    []answer[*api.PolicyWriteOutput]
		wantErr   error
		wantType  string // of a policyExistsError
		wantCalls []string
	}{
		{name: "created",
			writes:    []answer[*api.PolicyWriteOutput]{written},
			wantCalls: []string{"write cbp"}},
		{name: "a 400 with the policy there is already exists",
			stored:    map[string]answer[*api.PolicyOutput]{"cbp": atVersion(3)},
			writes:    []answer[*api.PolicyWriteOutput]{casRefused},
			wantType:  "cbp",
			wantCalls: []string{"write cbp", "get cbp"}},
		{name: "a 400 with the name held by an MCP policy is already exists, as one",
			stored:    map[string]answer[*api.PolicyOutput]{"mcp": atVersion(1)},
			writes:    []answer[*api.PolicyWriteOutput]{casRefused},
			wantType:  "mcp",
			wantCalls: []string{"write cbp", "get cbp", "get mcp"}},
		{name: "a 400 with no policy of either type is the server's: a parse error",
			writes:    []answer[*api.PolicyWriteOutput]{casRefused},
			wantErr:   casRefused.err,
			wantCalls: []string{"write cbp", "get cbp", "get mcp"}},
		{name: "a failed read keeps the write's refusal",
			stored:    map[string]answer[*api.PolicyOutput]{"cbp": readFailed},
			writes:    []answer[*api.PolicyWriteOutput]{casRefused},
			wantErr:   casRefused.err,
			wantCalls: []string{"write cbp", "get cbp"}},
		{name: "any other error reads nothing",
			writes:    []answer[*api.PolicyWriteOutput]{writeFailed},
			wantErr:   writeFailed.err,
			wantCalls: []string{"write cbp"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakePolicies{t: t, stored: tt.stored, writes: tt.writes}
			out, err := createPolicy(t.Context(), f, "cbp", "p", api.PolicyInput{Policy: "x"})
			var exists *policyExistsError
			switch {
			case tt.wantType != "":
				if !errors.As(err, &exists) || exists.Type != tt.wantType {
					t.Fatalf("err = %v, want a %s policy that exists", err, tt.wantType)
				}
			case !errors.Is(err, tt.wantErr):
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			if err == nil && (out == nil || out.Warnings[0] != "w") {
				t.Errorf("out = %+v, want the write's answer", out)
			}
			if !slices.Equal(f.calls, tt.wantCalls) {
				t.Errorf("calls = %v, want %v", f.calls, tt.wantCalls)
			}
			if !slices.Equal(f.cas, []int{-1}) {
				t.Errorf("CAS = %v, want one write with -1", f.cas)
			}
		})
	}
}

func TestWritePolicyOver(t *testing.T) {
	tests := []struct {
		name      string
		version   int
		stored    map[string]answer[*api.PolicyOutput]
		writes    []answer[*api.PolicyWriteOutput]
		wantErr   error
		wantCalls []string
	}{
		{name: "written over the version read",
			version:   3,
			writes:    []answer[*api.PolicyWriteOutput]{written},
			wantCalls: []string{"write mcp"}},
		{name: "another version: changed since Terraform read it",
			version:   3,
			stored:    map[string]answer[*api.PolicyOutput]{"mcp": atVersion(4)},
			writes:    []answer[*api.PolicyWriteOutput]{casRefused},
			wantErr:   errPolicyChanged,
			wantCalls: []string{"write mcp", "get mcp"}},
		{name: "deleted since: changed since Terraform read it",
			version:   3,
			writes:    []answer[*api.PolicyWriteOutput]{casRefused},
			wantErr:   errPolicyChanged,
			wantCalls: []string{"write mcp", "get mcp"}},
		{name: "the version read: the 400 is the server's, a parse error",
			version:   3,
			stored:    map[string]answer[*api.PolicyOutput]{"mcp": atVersion(3)},
			writes:    []answer[*api.PolicyWriteOutput]{casRefused},
			wantErr:   casRefused.err,
			wantCalls: []string{"write mcp", "get mcp"}},
		{name: "a built-in Warden couldn't seed: none, as written over, is the server's refusal",
			version:   0,
			writes:    []answer[*api.PolicyWriteOutput]{casRefused},
			wantErr:   casRefused.err,
			wantCalls: []string{"write mcp", "get mcp"}},
		{name: "a failed read keeps the write's refusal",
			version:   3,
			stored:    map[string]answer[*api.PolicyOutput]{"mcp": readFailed},
			writes:    []answer[*api.PolicyWriteOutput]{casRefused},
			wantErr:   casRefused.err,
			wantCalls: []string{"write mcp", "get mcp"}},
		{name: "any other error reads nothing",
			version:   3,
			writes:    []answer[*api.PolicyWriteOutput]{writeFailed},
			wantErr:   writeFailed.err,
			wantCalls: []string{"write mcp"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakePolicies{t: t, stored: tt.stored, writes: tt.writes}
			_, err := writePolicyOver(t.Context(), f, "mcp", "p", tt.version, api.PolicyInput{Policy: "x"})
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			if !slices.Equal(f.calls, tt.wantCalls) {
				t.Errorf("calls = %v, want %v", f.calls, tt.wantCalls)
			}
			if !slices.Equal(f.cas, []int{tt.version}) {
				t.Errorf("CAS = %v, want one write with %d", f.cas, tt.version)
			}
		})
	}
}

func TestWrittenVersion(t *testing.T) {
	for in, want := range map[int]int{-1: 1, 0: 1, 1: 2, 41: 42} {
		if got := writtenVersion(in); got != want {
			t.Errorf("writtenVersion(%d) = %d, want %d", in, got, want)
		}
	}
}

// private is a private state for the version helpers.
type private map[string][]byte

func (p private) GetKey(_ context.Context, key string) ([]byte, diag.Diagnostics) { return p[key], nil }

func (p private) SetKey(_ context.Context, key string, value []byte) diag.Diagnostics {
	p[key] = value
	return nil
}

func TestDataVersion(t *testing.T) {
	ctx := t.Context()
	o := policyModel{Namespace: types.StringValue("team-a"), Name: types.StringValue("p"),
		Type: types.StringValue("cbp")}.object()
	p := private{}
	if _, d := dataVersion(ctx, p, o); !d.HasError() || d[0].Summary() != "No version of policy p to write over" {
		t.Errorf("no version: diagnostics = %v", d)
	}
	setDataVersion(ctx, p, 7)
	if v, d := dataVersion(ctx, p, o); d.HasError() || v != 7 {
		t.Errorf("dataVersion = %d, %v; want 7", v, d)
	}
}

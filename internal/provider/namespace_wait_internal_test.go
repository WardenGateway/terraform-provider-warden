package provider

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/stephnangue/warden/api"
)

// answer is one scripted answer of the fake.
type answer[T any] struct {
	v   T
	err error
}

// fakeNamespaces answers each call with the next scripted answer of its
// kind; the last answer of a kind repeats. A call with none scripted fails
// the test: a DELETE the script didn't expect is the bug the waits guard
// against.
type fakeNamespaces struct {
	t       *testing.T
	gets    []answer[*api.GetNamespaceOutput]
	creates []answer[*api.CreateNamespaceOutput]
	deletes []answer[*api.DeleteNamespaceOutput]
	calls   []string
}

func next[T any](t *testing.T, q *[]answer[T], call string) (T, error) {
	t.Helper()
	if len(*q) == 0 {
		var zero T
		t.Fatalf("unexpected %s", call)
		return zero, nil
	}
	a := (*q)[0]
	if len(*q) > 1 {
		*q = (*q)[1:]
	}
	return a.v, a.err
}

func (f *fakeNamespaces) Get(_ context.Context, _ string) (*api.GetNamespaceOutput, error) {
	f.calls = append(f.calls, "get")
	return next(f.t, &f.gets, "GET")
}

func (f *fakeNamespaces) Create(_ context.Context, _ string, _ *api.CreateNamespaceInput) (*api.CreateNamespaceOutput, error) {
	f.calls = append(f.calls, "create")
	return next(f.t, &f.creates, "POST")
}

func (f *fakeNamespaces) Delete(_ context.Context, _ string) (*api.DeleteNamespaceOutput, error) {
	f.calls = append(f.calls, "delete")
	return next(f.t, &f.deletes, "DELETE")
}

var (
	gone     = answer[*api.GetNamespaceOutput]{err: &api.ResponseError{StatusCode: 404, Errors: []string{"namespace not found"}}}
	tainted  = answer[*api.GetNamespaceOutput]{v: &api.GetNamespaceOutput{ID: "a1", Uuid: "ours", Tainted: true}}
	there    = answer[*api.GetNamespaceOutput]{v: &api.GetNamespaceOutput{ID: "a1", Uuid: "ours"}}
	another  = answer[*api.GetNamespaceOutput]{v: &api.GetNamespaceOutput{ID: "b2", Uuid: "theirs"}}
	refused  = answer[*api.CreateNamespaceOutput]{err: &api.ResponseError{StatusCode: 409, Errors: []string{"refused"}}}
	created  = answer[*api.CreateNamespaceOutput]{v: &api.CreateNamespaceOutput{ID: "a1", Warnings: []string{"w"}}}
	deleting = answer[*api.DeleteNamespaceOutput]{v: &api.DeleteNamespaceOutput{Status: "in_progress", Warnings: []string{"w"}}}
)

// fastPoll makes the waits read every millisecond.
func fastPoll(t *testing.T) {
	old := namespacePoll
	namespacePoll = time.Millisecond
	t.Cleanup(func() { namespacePoll = old })
}

func TestCreateNamespace(t *testing.T) {
	fastPoll(t)
	tests := []struct {
		name      string
		creates   []answer[*api.CreateNamespaceOutput]
		gets      []answer[*api.GetNamespaceOutput]
		timeout   time.Duration
		wantErr   error
		wantCalls []string
	}{
		{name: "created",
			creates:   []answer[*api.CreateNamespaceOutput]{created},
			wantCalls: []string{"create"}},
		{name: "a 409 with nothing there is another refusal, as the server said",
			creates:   []answer[*api.CreateNamespaceOutput]{refused},
			gets:      []answer[*api.GetNamespaceOutput]{gone},
			wantErr:   refused.err,
			wantCalls: []string{"create", "get"}},
		{name: "a namespace there is never adopted",
			creates:   []answer[*api.CreateNamespaceOutput]{refused},
			gets:      []answer[*api.GetNamespaceOutput]{there},
			wantErr:   errNamespaceExists,
			wantCalls: []string{"create", "get"}},
		{name: "waits for a deletion, then creates once",
			creates:   []answer[*api.CreateNamespaceOutput]{refused, created},
			gets:      []answer[*api.GetNamespaceOutput]{tainted, tainted, gone},
			wantCalls: []string{"create", "get", "get", "get", "create"}},
		{name: "the wait ends when another client's create does",
			creates:   []answer[*api.CreateNamespaceOutput]{refused},
			gets:      []answer[*api.GetNamespaceOutput]{tainted, tainted, there},
			wantErr:   errNamespaceExists,
			wantCalls: []string{"create", "get", "get", "get"}},
		{name: "a second refusal after the wait is the server's, and no loop",
			creates:   []answer[*api.CreateNamespaceOutput]{refused, refused},
			gets:      []answer[*api.GetNamespaceOutput]{tainted, gone},
			wantErr:   refused.err,
			wantCalls: []string{"create", "get", "get", "create"}},
		{name: "a deletion that lasts past the timeout",
			creates: []answer[*api.CreateNamespaceOutput]{refused},
			gets:    []answer[*api.GetNamespaceOutput]{tainted},
			timeout: 20 * time.Millisecond,
			wantErr: errStillDeleting},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeNamespaces{t: t, creates: tt.creates, gets: tt.gets}
			ctx := t.Context()
			if tt.timeout > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, tt.timeout)
				defer cancel()
			}
			out, err := createNamespace(ctx, f, "team-a", &api.CreateNamespaceInput{})
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			if err == nil && (out == nil || out.ID != "a1") {
				t.Errorf("out = %+v, want the created namespace", out)
			}
			if tt.wantCalls != nil && !slices.Equal(f.calls, tt.wantCalls) {
				t.Errorf("calls = %v, want %v", f.calls, tt.wantCalls)
			}
			if slices.Contains(f.calls, "delete") {
				t.Error("a create sent a DELETE")
			}
		})
	}
}

func TestDeleteNamespace(t *testing.T) {
	fastPoll(t)
	children := answer[*api.DeleteNamespaceOutput]{err: &api.ResponseError{StatusCode: 409, Errors: []string{"has child namespaces"}}}
	tests := []struct {
		name      string
		stateUUID string
		gets      []answer[*api.GetNamespaceOutput]
		deletes   []answer[*api.DeleteNamespaceOutput]
		timeout   time.Duration
		wantErr   error
		wantCalls []string
	}{
		{name: "already gone: nothing sent",
			stateUUID: "ours",
			gets:      []answer[*api.GetNamespaceOutput]{gone},
			wantCalls: []string{"get"}},
		{name: "another namespace at the path: ours is gone, nothing sent",
			stateUUID: "ours",
			gets:      []answer[*api.GetNamespaceOutput]{another},
			wantCalls: []string{"get"}},
		{name: "ours: one DELETE, then reads until the 404",
			stateUUID: "ours",
			gets:      []answer[*api.GetNamespaceOutput]{there, tainted, tainted, gone},
			deletes:   []answer[*api.DeleteNamespaceOutput]{deleting},
			wantCalls: []string{"get", "delete", "get", "get", "get"}},
		{name: "a null uuid in state takes the namespace there for ours",
			stateUUID: "",
			gets:      []answer[*api.GetNamespaceOutput]{another, gone},
			deletes:   []answer[*api.DeleteNamespaceOutput]{deleting},
			wantCalls: []string{"get", "delete", "get"}},
		{name: "another namespace made at the path during the wait ends it",
			stateUUID: "ours",
			gets:      []answer[*api.GetNamespaceOutput]{there, tainted, another},
			deletes:   []answer[*api.DeleteNamespaceOutput]{deleting},
			wantCalls: []string{"get", "delete", "get", "get"}},
		{name: "absent: nothing to wait for",
			stateUUID: "ours",
			gets:      []answer[*api.GetNamespaceOutput]{there},
			deletes:   []answer[*api.DeleteNamespaceOutput]{{v: &api.DeleteNamespaceOutput{Status: api.NamespaceDeleteAbsent}}},
			wantCalls: []string{"get", "delete"}},
		{name: "a refusal is the server's",
			stateUUID: "ours",
			gets:      []answer[*api.GetNamespaceOutput]{there},
			deletes:   []answer[*api.DeleteNamespaceOutput]{children},
			wantErr:   children.err,
			wantCalls: []string{"get", "delete"}},
		{name: "a deletion that lasts past the timeout: one DELETE only",
			stateUUID: "ours",
			gets:      []answer[*api.GetNamespaceOutput]{tainted},
			deletes:   []answer[*api.DeleteNamespaceOutput]{deleting},
			timeout:   20 * time.Millisecond,
			wantErr:   errStillDeleting},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeNamespaces{t: t, gets: tt.gets, deletes: tt.deletes}
			ctx := t.Context()
			if tt.timeout > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, tt.timeout)
				defer cancel()
			}
			_, err := deleteNamespace(ctx, f, "team-a", tt.stateUUID)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			if tt.wantCalls != nil && !slices.Equal(f.calls, tt.wantCalls) {
				t.Errorf("calls = %v, want %v", f.calls, tt.wantCalls)
			}
			if n := count(f.calls, "delete"); n > 1 {
				t.Errorf("%d DELETEs sent, want one at most", n)
			}
		})
	}
}

// A destroy that timed out leaves the namespace in state; the next apply's
// destroy sends DELETE again, which restarts a deletion that stopped, and
// finishes.
func TestDeleteNamespaceNextApplyFinishes(t *testing.T) {
	fastPoll(t)
	stalled := &fakeNamespaces{t: t,
		gets:    []answer[*api.GetNamespaceOutput]{tainted},
		deletes: []answer[*api.DeleteNamespaceOutput]{deleting}}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if _, err := deleteNamespace(ctx, stalled, "team-a", "ours"); !errors.Is(err, errStillDeleting) {
		t.Fatalf("first apply: err = %v, want errStillDeleting", err)
	}

	next := &fakeNamespaces{t: t,
		gets:    []answer[*api.GetNamespaceOutput]{tainted, gone},
		deletes: []answer[*api.DeleteNamespaceOutput]{deleting}}
	if _, err := deleteNamespace(t.Context(), next, "team-a", "ours"); err != nil {
		t.Fatalf("next apply: %v", err)
	}
	if want := []string{"get", "delete", "get"}; !slices.Equal(next.calls, want) {
		t.Errorf("next apply's calls = %v, want %v", next.calls, want)
	}
}

// Terraform cancels the context when a run is interrupted: the wait stops at
// once.
func TestNamespaceWaitStopsWhenCanceled(t *testing.T) {
	old := namespacePoll
	namespacePoll = time.Hour
	t.Cleanup(func() { namespacePoll = old })
	f := &fakeNamespaces{t: t,
		creates: []answer[*api.CreateNamespaceOutput]{refused},
		gets:    []answer[*api.GetNamespaceOutput]{tainted}}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error)
	go func() {
		_, err := createNamespace(ctx, f, "team-a", &api.CreateNamespaceInput{})
		done <- err
	}()
	time.Sleep(10 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, errStillDeleting) {
			t.Errorf("err = %v, want errStillDeleting", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the wait went on after the context was canceled")
	}
}

func count(calls []string, call string) int {
	n := 0
	for _, c := range calls {
		if c == call {
			n++
		}
	}
	return n
}

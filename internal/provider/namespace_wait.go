package provider

import (
	"context"
	"errors"
	"time"

	"github.com/WardenGateway/terraform-provider-warden/internal/diags"
	"github.com/stephnangue/warden/api"
)

// Warden deletes a namespace in the background. Until the job ends, the
// namespace reads with tainted: true, then 404; a create at its path answers
// 409. A namespace another client is creating reads tainted too, until its
// create ends. When the job fails, or the server restarts during it, the
// namespace stays tainted until a DELETE starts the job again.
//
// So DELETE is sent once an apply, after checking the namespace is ours, and
// never in a loop: it names a path, not a namespace, and a repeated one could
// delete a namespace someone made at the path since. Create never sends one.

var (
	// errNamespaceExists is a create that found a namespace at its path,
	// not being deleted.
	errNamespaceExists = errors.New("the namespace already exists")
	// errStillDeleting is a wait that ran out of time.
	errStillDeleting = errors.New("the namespace is still being deleted")
)

// namespaces is the calls the waits make, in the provider's namespace: an
// interface, so they are tested against a fake that deletes slowly.
type namespaces interface {
	Get(ctx context.Context, path string) (*api.GetNamespaceOutput, error)
	Create(ctx context.Context, path string, in *api.CreateNamespaceInput) (*api.CreateNamespaceOutput, error)
	Delete(ctx context.Context, path string) (*api.DeleteNamespaceOutput, error)
}

type sysNamespaces struct{ sys *api.Sys }

func (s sysNamespaces) Get(ctx context.Context, path string) (*api.GetNamespaceOutput, error) {
	return s.sys.GetNamespaceWithContext(ctx, path)
}

func (s sysNamespaces) Create(ctx context.Context, path string, in *api.CreateNamespaceInput) (*api.CreateNamespaceOutput, error) {
	return s.sys.CreateNamespaceWithContext(ctx, path, in)
}

func (s sysNamespaces) Delete(ctx context.Context, path string) (*api.DeleteNamespaceOutput, error) {
	return s.sys.DeleteNamespaceWithWarnings(ctx, path)
}

// ours reports whether the namespace read at the path, of UUID got, is the
// one the state holds. A state with no uuid (the create's read-back failed)
// takes any namespace there for its own.
func ours(state, got string) bool {
	return state == "" || state == got
}

// createNamespace creates path. When Warden answers 409, it reads the path:
//
//   - nothing there: the 409 was another refusal (a parent being deleted, a
//     mount at that path), and its error is returned as it is;
//   - a namespace not being deleted: errNamespaceExists;
//   - a namespace being deleted: it reads every namespacePoll until the
//     namespace is gone, then creates once more; or until it is no longer
//     tainted, another client's create having finished (errNamespaceExists);
//     or until ctx ends (errStillDeleting).
//
// No message text is matched.
func createNamespace(ctx context.Context, n namespaces, path string, in *api.CreateNamespaceInput) (*api.CreateNamespaceOutput, error) {
	out, err := n.Create(ctx, path, in)
	if !conflict(err) {
		return out, err
	}
	refusal := err
	got, err := n.Get(ctx, path)
	switch {
	case diags.NotFound(err):
		return nil, refusal
	case err != nil:
		return nil, err
	case !got.Tainted:
		return nil, errNamespaceExists
	}
	for {
		if !sleep(ctx, namespacePoll) {
			return nil, errStillDeleting
		}
		got, err := n.Get(ctx, path)
		switch {
		case diags.NotFound(err):
			return n.Create(ctx, path, in)
		case err != nil && ctx.Err() != nil:
			return nil, errStillDeleting
		case err != nil:
			return nil, err
		case !got.Tainted:
			return nil, errNamespaceExists
		}
	}
}

// deleteNamespace deletes path when the namespace there is ours: of UUID
// stateUUID, or any when stateUUID is "". It sends DELETE once, which also
// restarts a deletion that stopped, then reads until the namespace is gone
// or another is at the path; errStillDeleting when ctx ends first. It
// returns the DELETE's warnings.
func deleteNamespace(ctx context.Context, n namespaces, path, stateUUID string) ([]string, error) {
	got, err := n.Get(ctx, path)
	if diags.NotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !ours(stateUUID, got.Uuid) {
		return nil, nil
	}
	out, err := n.Delete(ctx, path)
	if diags.NotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if out.Status == api.NamespaceDeleteAbsent {
		return out.Warnings, nil
	}
	for {
		got, err := n.Get(ctx, path)
		switch {
		case diags.NotFound(err):
			return out.Warnings, nil
		case err == nil && !ours(stateUUID, got.Uuid):
			return out.Warnings, nil
		case err != nil && ctx.Err() != nil:
			return out.Warnings, errStillDeleting
		case err != nil:
			return out.Warnings, err
		}
		if !sleep(ctx, namespacePoll) {
			return out.Warnings, errStillDeleting
		}
	}
}

// conflict reports Warden's 409.
func conflict(err error) bool {
	var respErr *api.ResponseError
	return errors.As(err, &respErr) && respErr.StatusCode == 409
}

// sleep waits d, and reports false when ctx ends first: Terraform cancels
// the context when the run is interrupted, so the wait stops at once.
func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

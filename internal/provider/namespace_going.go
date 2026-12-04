package provider

import (
	"context"
	"strings"

	"github.com/WardenGateway/terraform-provider-warden/internal/diags"
	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/stephnangue/warden/api"
)

// Warden refuses every request inside a namespace being created or deleted
// with a 409 that names the namespace. The 409 alone doesn't say so, since
// Warden answers other refusals with a 409 too, and its message is not
// matched: a read of the namespace confirms it, as the namespace reads
// tainted.
//
// The 409 lasts while the deletion job runs, until the job has removed the
// object's mount; on a healthy server, a moment. A job that failed, or that a
// server restart cut off, leaves the namespace tainted until a DELETE starts
// it again, and every request inside answers 409 until then. Read then
// removes the object from the state with a warning, so the plan goes on: a
// warden_namespace that manages the namespace plans its replacement, and its
// destroy sends that DELETE.

// namespaceGetter reads a namespace by its path, relative to the provider's.
type namespaceGetter interface {
	Get(ctx context.Context, path string) (*api.GetNamespaceOutput, error)
}

// inNamespaceBeingDeleted reports whether err, from a request Read made for
// o, is Warden's refusal of a request inside a namespace being deleted, and
// then adds the warning that says so. The provider's own namespace is never
// confirmed: it is read from its parent, outside the provider's namespace,
// and Warden's message stands.
func inNamespaceBeingDeleted(ctx context.Context, d *wardenclient.Data, out *diag.Diagnostics, o diags.Object, err error) bool {
	if !diags.Conflict(err) || o.Namespace == "" {
		return false
	}
	c, cerr := d.Client("")
	if cerr != nil {
		return false
	}
	ns, ok := taintedNamespace(ctx, sysNamespaces{c.Sys()}, o.Namespace)
	if ok {
		diags.InNamespaceBeingDeleted(out, o, ns)
	}
	return ok
}

// taintedNamespace returns the first namespace on ns's path, from the top,
// that reads tainted: team-a, then team-a/dev. A read that fails ends the
// search, unconfirmed.
func taintedNamespace(ctx context.Context, nss namespaceGetter, ns string) (string, bool) {
	parts := strings.Split(ns, "/")
	for i := range parts {
		p := strings.Join(parts[:i+1], "/")
		got, err := nss.Get(ctx, p)
		if err != nil || got == nil {
			return "", false
		}
		if got.Tainted {
			return p, true
		}
	}
	return "", false
}

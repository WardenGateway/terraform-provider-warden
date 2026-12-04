package acctest

import (
	"context"
	"fmt"
	"math/rand/v2"
	"os"
	"path"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/WardenGateway/terraform-provider-warden/internal/diags"
	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
)

// deleteTimeout bounds the cleanup of one test's namespace. Warden deletes a
// namespace in the background; a test's is small, and gone in moments.
const deleteTimeout = 2 * time.Minute

// Namespace creates a namespace for t in the provider's namespace, named
// after the test (TestAccRole_basic gets tf-acc-role-basic-7f3a), and
// returns its path, relative to the provider's, as a resource's namespace
// attribute takes it. Every test owns one, so tests run in parallel and
// leave nothing behind.
//
// At cleanup it deletes the namespace, and every namespace made inside it,
// deepest first, waiting until each is gone: Warden refuses to delete a
// namespace with children, and deletes in the background. A test that fails
// half-way is cleaned up the same. Without TF_ACC, it skips the test.
func Namespace(t *testing.T) string {
	t.Helper()
	// As resource.Test does: the unit tests run without a server.
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC is unset: an acceptance test")
	}
	d := signedIn(t)
	c, err := d.Client("")
	if err != nil {
		t.Fatal(err)
	}
	name := namespaceName(t.Name())
	if _, err := c.Sys().CreateNamespaceWithContext(t.Context(), name, nil); err != nil {
		t.Fatalf("creating namespace %s: %v", name, err)
	}
	t.Cleanup(func() {
		// The test's context is canceled before cleanup runs.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), deleteTimeout)
		defer cancel()
		if err := deleteNamespace(ctx, d, name); err != nil {
			t.Errorf("deleting namespace %s: %v", name, err)
		}
	})
	return name
}

var notNameChars = regexp.MustCompile(`[^a-z0-9]+`)

// namespaceName is tf-acc-, the test's name in lower case with anything
// else than letters and digits made a hyphen, and a random suffix, so a
// test run twice against the same server doesn't collide with what a killed
// run left.
func namespaceName(testName string) string {
	n := strings.TrimPrefix(testName, "TestAcc")
	n = strings.Trim(notNameChars.ReplaceAllString(strings.ToLower(n), "-"), "-")
	if len(n) > 40 {
		n = strings.TrimRight(n[:40], "-")
	}
	return fmt.Sprintf("tf-acc-%s-%04x", n, rand.Uint32()&0xffff)
}

// deleteNamespace deletes ns, relative to the provider's namespace, after
// its children, and waits until it is gone.
func deleteNamespace(ctx context.Context, d *wardenclient.Data, ns string) error {
	in, err := d.Client(ns)
	if err != nil {
		return err
	}
	children, err := in.Sys().ListNamespacesWithContext(ctx, false, false)
	if err != nil {
		if diags.NotFound(err) {
			return nil
		}
		return fmt.Errorf("listing its children: %w", err)
	}
	for _, child := range children {
		// The list names each child by its absolute path, "team-a/x/".
		name := path.Base(strings.TrimSuffix(child.Path, "/"))
		if err := deleteNamespace(ctx, d, ns+"/"+name); err != nil {
			return err
		}
	}

	parent, name := path.Split(ns)
	above, err := d.Client(strings.TrimSuffix(parent, "/"))
	if err != nil {
		return err
	}
	if _, err := above.Sys().DeleteNamespaceWithWarnings(ctx, name); err != nil && !diags.NotFound(err) {
		return fmt.Errorf("deleting %s: %w", ns, err)
	}
	for {
		_, err := above.Sys().GetNamespaceWithContext(ctx, name)
		if diags.NotFound(err) {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%s is still there: %w (last read: %v)", ns, ctx.Err(), err)
		case <-time.After(250 * time.Millisecond):
		}
	}
}

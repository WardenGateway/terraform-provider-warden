package acctest_test

import (
	"os"
	"regexp"
	"testing"

	"github.com/WardenGateway/terraform-provider-warden/internal/acctest"
	"github.com/WardenGateway/terraform-provider-warden/internal/diags"
)

// The harness's namespace is made, and deleted at cleanup with what a test
// made inside it, two levels deep.
func TestAccNamespace(t *testing.T) {
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC is unset: this test needs warden server -dev")
	}
	var ns string
	t.Run("nested", func(t *testing.T) {
		ns = acctest.Namespace(t)
		if !regexp.MustCompile(`^tf-acc-namespace-nested-[0-9a-f]{4}$`).MatchString(ns) {
			t.Errorf("namespace = %q, want tf-acc-namespace-nested-xxxx", ns)
		}
		if _, err := acctest.ClientIn(t, ns).Sys().CreateNamespaceWithContext(t.Context(), "child", nil); err != nil {
			t.Fatal(err)
		}
		if _, err := acctest.ClientIn(t, ns+"/child").Sys().CreateNamespaceWithContext(t.Context(), "leaf", nil); err != nil {
			t.Fatal(err)
		}
	})
	// The subtest's cleanup has run.
	if _, err := acctest.Client(t).Sys().GetNamespaceWithContext(t.Context(), ns); !diags.NotFound(err) {
		t.Errorf("namespace %s is still there after the cleanup: %v", ns, err)
	}
}

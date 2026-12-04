package acctest

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"sync"
	"testing"

	"github.com/hashicorp/go-version"
)

// cliVersion is the version of the Terraform or OpenTofu CLI the tests run,
// read once.
var cliVersion = sync.OnceValues(func() (*version.Version, error) {
	bin := os.Getenv("TF_ACC_TERRAFORM_PATH")
	if bin == "" {
		bin = "terraform"
	}
	cmd := exec.Command(bin, "version", "-json")
	// The version check needs no call to HashiCorp's checkpoint service.
	cmd.Env = append(os.Environ(), "CHECKPOINT_DISABLE=1")
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("running %s version -json: %w", bin, err)
	}
	// OpenTofu reports its own version under the same key.
	var v struct {
		Version string `json:"terraform_version"`
	}
	if err := json.Unmarshal(out, &v); err != nil {
		return nil, fmt.Errorf("reading %s version -json: %w", bin, err)
	}
	return version.NewVersion(v.Version)
})

// CLIBelow is a step's SkipFunc that skips it on a CLI older than minimum:
// an import block with an identity needs Terraform or OpenTofu 1.12, and a
// TestCase's TerraformVersionChecks would skip every step, not one.
func CLIBelow(minimum string) func() (bool, error) {
	return func() (bool, error) {
		have, err := cliVersion()
		if err != nil {
			return false, err
		}
		want, err := version.NewVersion(minimum)
		if err != nil {
			return false, err
		}
		return have.LessThan(want), nil
	}
}

// CLISupportsIdentity reports whether the CLI keeps a resource identity in
// state: Terraform and OpenTofu 1.12 and later. The provider sets one on
// every CLI; only a CLI that keeps it can be checked for it.
func CLISupportsIdentity(t *testing.T) bool {
	t.Helper()
	below, err := CLIBelow("1.12.0")()
	if err != nil {
		t.Fatal(err)
	}
	return !below
}

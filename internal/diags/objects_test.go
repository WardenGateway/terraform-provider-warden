package diags

import (
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
)

func TestAlreadyExists(t *testing.T) {
	var out diag.Diagnostics
	AlreadyExists(&out, Object{Type: "warden_role", Kind: "role", Name: "deployer", Namespace: "team-a", ImportID: "team-a//deployer"})
	if len(out) != 1 || out[0].Severity() != diag.SeverityError {
		t.Fatalf("diagnostics = %v, want one error", out)
	}
	if got, want := out[0].Summary(), "Role deployer already exists"; got != want {
		t.Errorf("summary = %q, want %q", got, want)
	}
	want := "Role deployer exists in namespace team-a, and Terraform doesn't take over an object it didn't create: " +
		"destroying this configuration would destroy it. Import it into this resource to manage it:\n\n" +
		"    terraform import warden_role.<name> team-a//deployer\n\n" +
		"where warden_role.<name> is this resource's address, shown above."
	if got := out[0].Detail(); got != want {
		t.Errorf("detail =\n%s\nwant\n%s", got, want)
	}
}

func TestAlreadyExistsInTheProvidersNamespace(t *testing.T) {
	var out diag.Diagnostics
	AlreadyExists(&out, Object{Type: "warden_auth_jwt", Kind: "auth mount", Name: "ci", ImportID: "ci"})
	if got, want := out[0].Summary(), "Auth mount ci already exists"; got != want {
		t.Errorf("summary = %q, want %q", got, want)
	}
	want := "Auth mount ci exists in the provider's namespace, and Terraform doesn't take over an object it didn't " +
		"create: destroying this configuration would destroy it. Import it into this resource to manage it:\n\n" +
		"    terraform import warden_auth_jwt.<name> ci\n\n" +
		"where warden_auth_jwt.<name> is this resource's address, shown above."
	if got := out[0].Detail(); got != want {
		t.Errorf("detail =\n%s\nwant\n%s", got, want)
	}
}

func TestChanged(t *testing.T) {
	var out diag.Diagnostics
	Changed(&out, Object{Type: "warden_role", Kind: "role", Name: "deployer", Namespace: "team-a", ImportID: "team-a//deployer"})
	if len(out) != 1 || out[0].Severity() != diag.SeverityError {
		t.Fatalf("diagnostics = %v, want one error", out)
	}
	if got, want := out[0].Summary(), "Role deployer changed since Terraform read it"; got != want {
		t.Errorf("summary = %q, want %q", got, want)
	}
	want := "Warden refused this change: role deployer in namespace team-a was changed after the plan was made, " +
		"and the change would have overwritten it without showing it. Run apply again: the new plan shows what " +
		"changed. A plan made with -refresh=false compares with the last apply, not with Warden: run it without."
	if got := out[0].Detail(); got != want {
		t.Errorf("detail =\n%s\nwant\n%s", got, want)
	}
}

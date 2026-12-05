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

// A global object is in no namespace, the provider's included.
func TestAlreadyExistsGlobal(t *testing.T) {
	var out diag.Diagnostics
	AlreadyExists(&out, Object{Type: "warden_skill", Kind: "skill", Name: "troubleshooting", ImportID: "troubleshooting",
		Global: true})
	want := "Skill troubleshooting exists in Warden, and Terraform doesn't take over an object it didn't create: " +
		"destroying this configuration would destroy it. Import it into this resource to manage it:\n\n" +
		"    terraform import warden_skill.<name> troubleshooting\n\n" +
		"where warden_skill.<name> is this resource's address, shown above."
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

func TestInNamespaceBeingDeleted(t *testing.T) {
	ci := Object{Type: "warden_auth_jwt", Kind: "auth mount", Name: "ci"}
	tests := []struct {
		object                               Object
		namespace, objectNS, summary, detail string
	}{
		{ci, "team-a/dev", "team-a/dev", "Namespace team-a/dev is being deleted",
			"Auth mount ci is in namespace team-a/dev, which Warden is deleting with everything in it. Terraform " +
				"removes the auth mount from the state, so the plan creates it again. A deletion that lasts has " +
				"stopped: deleting namespace team-a/dev again starts it, as the destroy of the warden_namespace that " +
				"manages it does."},
		{ci, "team-a", "team-a/dev", "Namespace team-a is being deleted",
			"Auth mount ci is in namespace team-a/dev, inside namespace team-a, which Warden is deleting with " +
				"everything in it. Terraform removes the auth mount from the state, so the plan creates it again. A " +
				"deletion that lasts has stopped: deleting namespace team-a again starts it, as the destroy of the " +
				"warden_namespace that manages it does."},
		// A namespace's one object has no name.
		{Object{Type: "warden_identity_config", Kind: "identity config"}, "team-a", "team-a",
			"Namespace team-a is being deleted",
			"Identity config is in namespace team-a, which Warden is deleting with everything in it. Terraform " +
				"removes the identity config from the state, so the plan creates it again. A deletion that lasts " +
				"has stopped: deleting namespace team-a again starts it, as the destroy of the warden_namespace " +
				"that manages it does."},
	}
	for _, tt := range tests {
		var out diag.Diagnostics
		o := tt.object
		o.Namespace, o.ImportID = tt.objectNS, tt.objectNS+"//"+o.Name
		InNamespaceBeingDeleted(&out, o, tt.namespace)
		if len(out) != 1 || out[0].Severity() != diag.SeverityWarning {
			t.Fatalf("diagnostics = %v, want one warning", out)
		}
		if got := out[0].Summary(); got != tt.summary {
			t.Errorf("summary = %q, want %q", got, tt.summary)
		}
		if got := out[0].Detail(); got != tt.detail {
			t.Errorf("detail =\n%s\nwant\n%s", got, tt.detail)
		}
	}
}

func TestSecretInConfig(t *testing.T) {
	o := Object{Type: "warden_credential_source", Kind: "credential source", Name: "vault-prod"}
	tests := []struct {
		keys          []string
		written       bool
		summary, want string
	}{
		{[]string{"secret_id"}, false, "secret_id is a secret",
			"Warden masks secret_id in the config of credential source vault-prod, so Terraform can't read it back, " +
				"and the state would hold its value in clear. Move it to config_wo, which is never in the plan or the " +
				"state, with config_wo_version."},
		{[]string{"secret_id"}, true, "secret_id is a secret",
			"Warden masks secret_id in the config of credential source vault-prod, so Terraform can't read it back, " +
				"and its value is now in the state in clear. Move it to config_wo, which is never in the plan or the " +
				"state, with config_wo_version, and apply again."},
		{[]string{"client_secret", "private_key"}, false, "client_secret and private_key are secrets",
			"Warden masks client_secret and private_key in the config of credential source vault-prod, so Terraform " +
				"can't read them back, and the state would hold their values in clear. Move them to config_wo, which " +
				"is never in the plan or the state, with config_wo_version."},
		{[]string{"client_secret", "private_key"}, true, "client_secret and private_key are secrets",
			"Warden masks client_secret and private_key in the config of credential source vault-prod, so Terraform " +
				"can't read them back, and their values are now in the state in clear. Move them to config_wo, which " +
				"is never in the plan or the state, with config_wo_version, and apply again."},
	}
	for _, tt := range tests {
		var out diag.Diagnostics
		SecretInConfig(&out, o, tt.keys, tt.written)
		if len(out) != 1 || out[0].Severity() != diag.SeverityError {
			t.Fatalf("%v: diagnostics = %v, want one error", tt.keys, out)
		}
		if got := out[0].Summary(); got != tt.summary {
			t.Errorf("summary = %q, want %q", got, tt.summary)
		}
		if got := out[0].Detail(); got != tt.want {
			t.Errorf("detail =\n%s\nwant\n%s", got, tt.want)
		}
	}
}

func TestUndeclaredInConfig(t *testing.T) {
	o := Object{Type: "warden_credential_spec", Kind: "credential spec", Name: "partner-api"}
	tests := []struct {
		keys          []string
		summary, want string
	}{
		{[]string{"api_ky"}, "api_ky is not a key of the api_key type",
			"The api_key type doesn't declare api_ky, so Warden takes it for part of the credential of credential " +
				"spec partner-api, and masks it: Terraform can't read it back, and the state would hold its value in " +
				"clear. If it is misspelled, correct it. If it is part of the credential, move it to config_wo, with " +
				"config_wo_version."},
		{[]string{"region", "tenant"}, "region and tenant are not keys of the api_key type",
			"The api_key type doesn't declare region and tenant, so Warden takes them for part of the credential of " +
				"credential spec partner-api, and masks them: Terraform can't read them back, and the state would hold " +
				"their values in clear. If they are misspelled, correct them. If they are part of the credential, " +
				"move them to config_wo, with config_wo_version."},
	}
	for _, tt := range tests {
		var out diag.Diagnostics
		UndeclaredInConfig(&out, o, "api_key", tt.keys)
		if len(out) != 1 || out[0].Severity() != diag.SeverityError {
			t.Fatalf("%v: diagnostics = %v, want one error", tt.keys, out)
		}
		if got := out[0].Summary(); got != tt.summary {
			t.Errorf("summary = %q, want %q", got, tt.summary)
		}
		if got := out[0].Detail(); got != tt.want {
			t.Errorf("detail =\n%s\nwant\n%s", got, tt.want)
		}
	}
}

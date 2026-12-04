package provider

import (
	"testing"

	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
)

// fakeServer is a server version and a provider namespace.
type fakeServer struct {
	atLeast   bool
	version   string
	namespace string
}

func (f fakeServer) ServerAtLeast(string) bool { return f.atLeast }
func (f fakeServer) ServerVersion() string     { return f.version }
func (f fakeServer) SignIn() wardenclient.SignInInfo {
	return wardenclient.SignInInfo{Address: "https://warden.example.com", Namespace: f.namespace}
}

func TestRequireServer(t *testing.T) {
	var out diag.Diagnostics
	checkServer(fakeServer{atLeast: true, version: "0.24.0"}, &out, path.Root("max_age"), "0.24.0")
	if out.HasError() {
		t.Fatalf("a server at the version was refused: %v", out)
	}

	checkServer(fakeServer{atLeast: false, version: "0.23.1"}, &out, path.Root("max_age"), "0.24.0")
	if len(out) != 1 {
		t.Fatalf("diagnostics = %v, want one error", out)
	}
	if got, want := out[0].Summary(), "max_age needs Warden 0.24.0 or later"; got != want {
		t.Errorf("summary = %q, want %q", got, want)
	}
	if got, want := out[0].Detail(), "https://warden.example.com runs Warden 0.23.1."; got != want {
		t.Errorf("detail = %q, want %q", got, want)
	}
	withPath, ok := out[0].(diag.DiagnosticWithPath)
	if !ok || !withPath.Path().Equal(path.Root("max_age")) {
		t.Errorf("the error is not on max_age: %v", out[0])
	}

	// No Data: validate, or an unknown provider configuration.
	out = nil
	requireServer(nil, &out, path.Root("max_age"), "9.0.0")
	if out.HasError() {
		t.Errorf("no Data was refused: %v", out)
	}
}

func TestRequireRootNamespace(t *testing.T) {
	var out diag.Diagnostics
	if !checkRootNamespace(fakeServer{namespace: ""}, &out, "warden_audit_device", "Audit devices are global.") ||
		out.HasError() {
		t.Fatalf("the root was refused: %v", out)
	}

	ok := checkRootNamespace(fakeServer{namespace: "team-a"}, &out, "warden_audit_device", "Audit devices are global.")
	if ok || len(out) != 1 {
		t.Fatalf("ok = %v, diagnostics = %v; want false and one error", ok, out)
	}
	if got, want := out[0].Summary(), "warden_audit_device is managed from the root namespace"; got != want {
		t.Errorf("summary = %q, want %q", got, want)
	}
	want := "Audit devices are global. This provider's namespace is team-a. Use a provider configuration with no namespace."
	if got := out[0].Detail(); got != want {
		t.Errorf("detail = %q, want %q", got, want)
	}

	out = nil
	if !requireRootNamespace(nil, &out, "warden_audit_device", "Audit devices are global.") || out.HasError() {
		t.Errorf("no Data was refused: %v", out)
	}
}

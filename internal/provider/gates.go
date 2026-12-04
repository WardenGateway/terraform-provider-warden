package provider

import (
	"fmt"

	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
)

// server is what the gates read from the provider's Data.
type server interface {
	ServerAtLeast(minimum string) bool
	ServerVersion() string
	SignIn() wardenclient.SignInInfo
}

// requireServer refuses, at plan time, an attribute the server is too old
// for: attr needs Warden minimum or later. A resource calls it in
// ModifyPlan when attr is set. It does nothing when d is nil: a guard only,
// since ModifyPlan is not called by validate and Configure refuses an
// unknown provider configuration. A version Configure accepted without
// comparing (a dev build) passes.
func requireServer(d *wardenclient.Data, out *diag.Diagnostics, attr path.Path, minimum string) {
	if d == nil {
		return
	}
	checkServer(d, out, attr, minimum)
}

func checkServer(s server, out *diag.Diagnostics, attr path.Path, minimum string) {
	if s.ServerAtLeast(minimum) {
		return
	}
	out.AddAttributeError(attr, fmt.Sprintf("%s needs Warden %s or later", attr, minimum),
		fmt.Sprintf("%s runs Warden %s.", s.SignIn().Address, s.ServerVersion()))
}

// requireRootNamespace refuses a root-only resource (an audit device, a
// skill, the OIDC issuer, the protected resource) from a provider whose
// namespace is not the root. From a child namespace the server refuses them
// in ways that mislead: a 400, or a 403 that reads as a missing grant. So
// the resource calls it before any request, in ModifyPlan (not for a
// destroy), ImportState and Read. what says why the object is global:
// "Audit devices are global." It reports whether the namespace is the root;
// it is true when d is nil.
func requireRootNamespace(d *wardenclient.Data, out *diag.Diagnostics, resourceType, what string) bool {
	if d == nil {
		return true
	}
	return checkRootNamespace(d, out, resourceType, what)
}

func checkRootNamespace(s server, out *diag.Diagnostics, resourceType, what string) bool {
	ns := s.SignIn().Namespace
	if ns == "" {
		return true
	}
	out.AddError(resourceType+" is managed from the root namespace",
		fmt.Sprintf("%s This provider's namespace is %s. Use a provider configuration with no namespace.", what, ns))
	return false
}

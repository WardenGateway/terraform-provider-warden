package provider

import (
	"fmt"

	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
	"github.com/hashicorp/terraform-plugin-framework/diag"
)

// providerData takes the provider's Data from a ProviderData. It is the one
// way a resource or data source gets it. nil, before Configure (during
// validate) or when the provider's configuration is unknown, is not an
// error: the caller has no Data yet.
func providerData(pd any, out *diag.Diagnostics) *wardenclient.Data {
	if pd == nil {
		return nil
	}
	d, ok := pd.(*wardenclient.Data)
	if !ok {
		out.AddError("Unexpected provider data",
			fmt.Sprintf("Expected a *wardenclient.Data, got a %T. This is a provider bug.", pd))
		return nil
	}
	return d
}

// notConfigured reports a call made with no Data: Terraform calls Read,
// Create and the rest only after Configure.
func notConfigured(out *diag.Diagnostics, action string) {
	out.AddError("The Warden provider is not configured",
		action+": the provider was not configured before this call. This is a provider bug.")
}

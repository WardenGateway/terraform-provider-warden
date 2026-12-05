package provider_test

import (
	"regexp"
	"testing"
	"time"

	"github.com/WardenGateway/terraform-provider-warden/internal/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
)

const caller = "data.warden_caller.me"

func expect(attr string, v knownvalue.Check) statecheck.StateCheck {
	return statecheck.ExpectKnownValue(caller, tfjsonpath.New(attr), v)
}

// The example the docs show, signed in at the root with the session of
// warden login.
func TestAccCaller(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{{
			Config: acctest.Example(t, "data-sources/warden_caller/data-source.tf"),
			ConfigStateChecks: []statecheck.StateCheck{
				expect("credential", knownvalue.StringExact("ticket")),
				expect("namespace", knownvalue.StringExact("/")),
				expect("role", knownvalue.StringExact("warden-admin")),
				expect("principal", knownvalue.NotNull()),
				expect("kind", knownvalue.StringExact("human")),
				expect("expires_at", knownvalue.StringRegexp(regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$`))),
				expect("key_bound", knownvalue.Bool(true)),
			},
		}},
	})
}

// refused runs warden_caller with the provider pointed at the session
// directory setup returns, and expects Configure to stop with summary.
func refused(t *testing.T, setup func() string, hcl string, summary string) {
	t.Helper()
	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			acctest.PreCheckAddress(t)
			t.Setenv("WARDEN_SESSION_DIR", setup())
		},
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{{
			Config:      acctest.Config(hcl),
			ExpectError: regexp.MustCompile(regexp.QuoteMeta(summary)),
		}},
	})
}

const callerOnly = `data "warden_caller" "me" {}`

func TestAccCaller_NoSession(t *testing.T) {
	refused(t, func() string { return acctest.EmptySessionDir(t) }, callerOnly, "No warden login session")
}

func TestAccCaller_Expired(t *testing.T) {
	refused(t, func() string { return acctest.SessionDir(t, -time.Hour) }, callerOnly, "The warden login session has expired")
}

func TestAccCaller_UnderTheFloor(t *testing.T) {
	refused(t, func() string { return acctest.SessionDir(t, 2*time.Minute) }, callerOnly, "The warden login session is about to expire")
}

// The bearer session's mount grants warden-viewer only.
func TestAccCaller_RoleNotGranted(t *testing.T) {
	refused(t, func() string { return acctest.BearerSessionDir(t) }, `
provider "warden" {
  role = "warden-admin"
}

data "warden_caller" "me" {}
`, "Role not granted")
}

func TestAccCaller_BearerTicket(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			acctest.PreCheckAddress(t)
			t.Setenv("WARDEN_SESSION_DIR", acctest.BearerSessionDir(t))
		},
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{{
			Config: acctest.Config(`
provider "warden" {
  role = "warden-viewer"
}

data "warden_caller" "me" {}
`),
			ConfigStateChecks: []statecheck.StateCheck{
				expect("role", knownvalue.StringExact("warden-viewer")),
				expect("key_bound", knownvalue.Bool(false)),
			},
		}},
	})
}

// A credential variable left in the shell is ignored: the provider still
// signs in with the session. The warning is checked in wardenclient's tests:
// the test framework can't expect a warning.
func TestAccCaller_IgnoredVariables(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			acctest.PreCheckSession(t)
			t.Setenv("WARDEN_TOKEN", "not-a-ticket")
			t.Setenv("WARDEN_AUTH_NAMESPACE", "elsewhere")
		},
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{{
			Config: acctest.Config(callerOnly),
			ConfigStateChecks: []statecheck.StateCheck{
				expect("credential", knownvalue.StringExact("ticket")),
				expect("key_bound", knownvalue.Bool(true)),
			},
		}},
	})
}

package provider_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/WardenGateway/terraform-provider-warden/internal/acctest"
	"github.com/WardenGateway/terraform-provider-warden/internal/diags"
	"github.com/hashicorp/terraform-plugin-testing/config"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
	"github.com/stephnangue/warden/api"
)

const auditDevice = "warden_audit_device.primary"

// auditLogDir is a directory for the test's log files. Called before
// ownAuditDevices, it is removed after the devices are disabled: a device
// whose directory is gone fails to rotate, and a server whose only device
// fails refuses every request, the disable included.
func auditLogDir(t *testing.T) string {
	t.Helper()
	return t.TempDir()
}

// ownAuditDevices claims paths for the test's own devices. They are global,
// so a run that couldn't clean up leaves them for the next one: it disables
// them now, and again when the test ends, however it ends.
func ownAuditDevices(t *testing.T, paths ...string) {
	t.Helper()
	acctest.SkipUnlessAcc(t)
	// Signed in now: the test's context is canceled before cleanup runs.
	sys := acctest.Client(t).Sys()
	disableAll := func(ctx context.Context) {
		for _, p := range paths {
			if err := sys.DisableAuditWithContext(ctx, p); err != nil && !diags.NotFound(err) {
				t.Errorf("disabling audit device %s: %v", p, err)
			}
		}
	}
	disableAll(t.Context())
	t.Cleanup(func() { disableAll(context.WithoutCancel(t.Context())) })
}

// enableByHand enables a device at p with the client, logging to file.
func enableByHand(t *testing.T, p, file string) string {
	t.Helper()
	out, err := acctest.Client(t).Sys().EnableAuditWithWarnings(context.Background(), p, &api.AuditInput{
		Type: "file", Description: "Made by hand.", Config: map[string]any{"file_path": file},
	})
	if err != nil {
		t.Fatal(err)
	}
	return out.Accessor
}

// auditDeviceIs checks Warden's device at p: its description, and its
// config but for the masked key, as JSON.
func auditDeviceIs(t *testing.T, p, description string, config map[string]any) resource.TestCheckFunc {
	return func(*terraform.State) error {
		got, err := acctest.Client(t).Sys().AuditInfoWithContext(context.Background(), p)
		if err != nil {
			return err
		}
		if got.Config["hmac_key"] == nil {
			return fmt.Errorf("device %s has no HMAC key", p)
		}
		cfg := maps.Clone(got.Config)
		delete(cfg, "hmac_key")
		gotJSON, err := json.Marshal(cfg)
		if err != nil {
			return err
		}
		wantJSON, err := json.Marshal(config)
		if err != nil {
			return err
		}
		if got.Type != "file" || got.Description != description || string(gotJSON) != string(wantJSON) {
			return fmt.Errorf("Warden has %s %q %s, want file %q %s", got.Type, got.Description, gotJSON,
				description, wantJSON)
		}
		return nil
	}
}

// accessorOf keeps the accessor of the device at main-log in *acc, or
// checks it is still *acc, or another one.
func accessorOf(t *testing.T, acc *string, same bool) resource.TestCheckFunc {
	return func(*terraform.State) error {
		got, err := acctest.Client(t).Sys().AuditInfoWithContext(context.Background(), "main-log")
		if err != nil {
			return err
		}
		switch {
		case *acc == "":
		case same && got.Accessor != *acc:
			return fmt.Errorf("device main-log is %s, want %s", got.Accessor, *acc)
		case !same && got.Accessor == *acc:
			return fmt.Errorf("device main-log is still %s, want a new device", *acc)
		}
		*acc = got.Accessor
		return nil
	}
}

func TestAccAuditDevice(t *testing.T) {
	ctx := context.Background()
	dir := auditLogDir(t)
	ownAuditDevices(t, "main-log")
	sys := func() *api.Sys { return acctest.Client(t).Sys() }
	file := filepath.Join(dir, "audit.log")

	// The example's first device, logging where the test can write.
	local := acctest.Config(fmt.Sprintf(`
resource "warden_audit_device" "primary" {
  path        = "main-log"
  type        = "file"
  description = "Every request, kept two weeks."

  config = {
    file_path   = %q
    rotate_size = 0
    max_backups = 14
    salt_fields = ["request.client_ip"]
  }
}
`, file))
	described := strings.Replace(local, "Every request, kept two weeks.", "Every request, kept a week.", 1)
	week := strings.Replace(described, "max_backups = 14", "max_backups = 7", 1)
	bare := acctest.Config(`
resource "warden_audit_device" "primary" {
  path = "main-log"
  type = "file"
}
`)
	exampleConfig := map[string]any{"file_path": file, "rotate_size": 0, "max_backups": 14, "salt_fields": []string{"request.client_ip"}}
	weekConfig := map[string]any{"file_path": file, "rotate_size": 0, "max_backups": 7, "salt_fields": []string{"request.client_ip"}}
	replaced := resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
		plancheck.ExpectResourceAction(auditDevice, plancheck.ResourceActionDestroyBeforeCreate),
	}}

	created := []statecheck.StateCheck{
		statecheck.ExpectKnownValue(auditDevice, tfjsonpath.New("path"), knownvalue.StringExact("main-log")),
		statecheck.ExpectKnownValue(auditDevice, tfjsonpath.New("type"), knownvalue.StringExact("file")),
		statecheck.ExpectKnownValue(auditDevice, tfjsonpath.New("config"), knownvalue.ObjectExact(map[string]knownvalue.Check{
			"file_path":    knownvalue.StringExact(file),
			"file_mode":    knownvalue.Null(),
			"rotate_size":  knownvalue.Int64Exact(0),
			"rotate_daily": knownvalue.Null(),
			"max_backups":  knownvalue.Int64Exact(14),
			"prefix":       knownvalue.Null(),
			"buffer_size":  knownvalue.Null(),
			"flush_period": knownvalue.Null(),
			"salt_fields":  knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("request.client_ip")}),
			"omit_fields":  knownvalue.Null(),
		})),
		statecheck.ExpectKnownValue(auditDevice, tfjsonpath.New("accessor"),
			knownvalue.StringRegexp(regexp.MustCompile(`^audit_file_`))),
	}
	if acctest.CLISupportsIdentity(t) {
		created = append(created, statecheck.ExpectIdentity(auditDevice, map[string]knownvalue.Check{
			"path": knownvalue.StringExact("main-log"),
		}))
	}

	var acc, theirs string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		// The last step left a device of someone else's at the path: the
		// destroy keeps it.
		CheckDestroy: accessorOf(t, &theirs, true),
		Steps: []resource.TestStep{
			// 1. Created.
			{
				Config:            local,
				ConfigStateChecks: created,
				Check: resource.ComposeTestCheckFunc(
					auditDeviceIs(t, "main-log", "Every request, kept two weeks.", exampleConfig),
					accessorOf(t, &acc, true),
				),
			},
			// 2. Import by ID, import block, identity.
			{
				ResourceName:                         auditDevice,
				Config:                               local,
				ImportState:                          true,
				ImportStateId:                        "main-log",
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "path",
			},
			{
				ResourceName:    auditDevice,
				Config:          local,
				ImportState:     true,
				ImportStateKind: resource.ImportBlockWithID,
				ImportStateId:   "main-log",
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(auditDevice, plancheck.ResourceActionNoop),
				}},
			},
			{
				ResourceName:    auditDevice,
				Config:          local,
				ImportState:     true,
				ImportStateKind: resource.ImportBlockWithResourceIdentity,
				SkipFunc:        acctest.CLIBelow("1.12.0"),
				ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(auditDevice, plancheck.ResourceActionNoop),
				}},
			},
			// 3. A new description replaces the device.
			{
				Config:           described,
				ConfigPlanChecks: replaced,
				Check: resource.ComposeTestCheckFunc(
					auditDeviceIs(t, "main-log", "Every request, kept a week.", exampleConfig),
					accessorOf(t, &acc, false),
				),
			},
			// 4. So does a setting.
			{
				Config:           week,
				ConfigPlanChecks: replaced,
				Check: resource.ComposeTestCheckFunc(
					auditDeviceIs(t, "main-log", "Every request, kept a week.", weekConfig),
					accessorOf(t, &acc, false),
				),
			},
			// 5. And removing the config: Warden's defaults, and nothing
			// sent.
			{
				Config:           bare,
				ConfigPlanChecks: replaced,
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(auditDevice, tfjsonpath.New("config"), knownvalue.Null()),
					statecheck.ExpectKnownValue(auditDevice, tfjsonpath.New("description"), knownvalue.StringExact("")),
				},
				Check: resource.ComposeTestCheckFunc(
					auditDeviceIs(t, "main-log", "", map[string]any{}),
					accessorOf(t, &acc, false),
				),
			},
			// 6. Disabled with the client: enabled again.
			{
				PreConfig: func() {
					if err := sys().DisableAuditWithContext(ctx, "main-log"); err != nil {
						t.Fatal(err)
					}
				},
				Config: week,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(auditDevice, plancheck.ResourceActionCreate),
				}},
				Check: accessorOf(t, &acc, false),
			},
			// 7. Replaced with the client by a device of the same config:
			// another accessor, so not ours, and not taken over.
			{
				PreConfig: func() {
					if err := sys().DisableAuditWithContext(ctx, "main-log"); err != nil {
						t.Fatal(err)
					}
					if _, err := sys().EnableAuditWithWarnings(ctx, "main-log", &api.AuditInput{
						Type: "file", Description: "Every request, kept a week.", Config: weekConfig,
					}); err != nil {
						t.Fatal(err)
					}
				},
				Config: week,
				ExpectError: regexp.MustCompile(`Audit device main-log already exists(.|\n)*exists in Warden(.|\n)*` +
					`terraform import warden_audit_device.<name> main-log`),
			},
			// 8. Theirs disabled: ours enabled again.
			{
				PreConfig: func() {
					if err := sys().DisableAuditWithContext(ctx, "main-log"); err != nil {
						t.Fatal(err)
					}
				},
				Config: week,
				Check:  auditDeviceIs(t, "main-log", "Every request, kept a week.", weekConfig),
			},
			// 9. Replaced with the client at the end: the destroy that ends
			// the test doesn't refresh, and its disable leaves a device that
			// isn't ours.
			{
				Config: week,
				Check: func(*terraform.State) error {
					if err := sys().DisableAuditWithContext(ctx, "main-log"); err != nil {
						return err
					}
					theirs = enableByHand(t, "main-log", file)
					return nil
				},
				ExpectNonEmptyPlan: true,
			},
		},
	})
}

// auditHashedWith checks whether the device at p hashes a canary with key,
// through Warden's sys/audit-hash.
func auditHashedWith(t *testing.T, p, key string, want bool) resource.TestCheckFunc {
	return func(*terraform.State) error {
		const canary = "acc-canary-value"
		got, err := acctest.Client(t).Sys().AuditHashWithContext(context.Background(), p, canary)
		if err != nil {
			return err
		}
		mac := hmac.New(sha256.New, []byte(key))
		mac.Write([]byte(canary))
		expected := "hmac-sha256:" + hex.EncodeToString(mac.Sum(nil))
		if (got.Hash == expected) != want {
			return fmt.Errorf("device %s hashes to %s, and with key %s to %s; want them equal: %v", p, got.Hash,
				key, expected, want)
		}
		return nil
	}
}

// The example, both devices: planned as written, then applied with their
// files where the test can write.
func TestAccAuditDevice_Example(t *testing.T) {
	ctx := context.Background()
	dir := auditLogDir(t)
	ownAuditDevices(t, "main-log", "siem-log")
	const key = "acc-siem-hmac-key"
	vars := config.Variables{"siem_hmac_key": config.StringVariable(key)}
	example := acctest.Example(t, "resources/warden_audit_device/resource.tf")
	local := example
	for from, to := range map[string]string{
		"/var/log/warden/audit.log":  filepath.Join(dir, "audit.log"),
		"/mnt/audit/warden/siem.log": filepath.Join(dir, "siem.log"),
	} {
		if !strings.Contains(local, from) {
			t.Fatalf("the example has no %s", from)
		}
		local = strings.Replace(local, from, to, 1)
	}
	siem := "warden_audit_device.siem"
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			for _, p := range []string{"main-log", "siem-log"} {
				_, err := acctest.Client(t).Sys().AuditInfoWithContext(ctx, p)
				if err := acctest.Gone("audit device "+p, err); err != nil {
					return err
				}
			}
			return nil
		},
		Steps: []resource.TestStep{
			{Config: example, ConfigVariables: vars, PlanOnly: true, ExpectNonEmptyPlan: true},
			{
				Config:          local,
				ConfigVariables: vars,
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(siem, tfjsonpath.New("config").AtMapKey("flush_period"),
						knownvalue.StringExact("1s")),
					statecheck.ExpectKnownValue(siem, tfjsonpath.New("hmac_key_wo_version"), knownvalue.Int64Exact(1)),
				},
				Check: resource.ComposeTestCheckFunc(
					auditDeviceIs(t, "main-log", "Every request, kept two weeks.", map[string]any{
						"file_path": filepath.Join(dir, "audit.log"), "rotate_size": 0, "max_backups": 14,
						"salt_fields": []string{"request.client_ip"},
					}),
					auditDeviceIs(t, "siem-log", "Sent to the SIEM.", map[string]any{
						"file_path": filepath.Join(dir, "siem.log"), "file_mode": "0640",
						"flush_period": 1_000_000_000, "rotate_daily": false, "rotate_size": 1073741824,
						"max_backups": 2, "salt_fields": []string{"request.client_ip", "auth.alias_name"},
						"omit_fields": []string{"auth.policy_results"},
					}),
					auditHashedWith(t, "siem-log", key, true),
					notInState(key),
				),
			},
			// The second device imported: all but the key's version, which
			// Warden doesn't keep.
			{
				ResourceName:                         siem,
				Config:                               local,
				ConfigVariables:                      vars,
				ImportState:                          true,
				ImportStateId:                        "siem-log",
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "path",
				ImportStateVerifyIgnore:              []string{"hmac_key_wo_version"},
			},
		},
	})
}

// The HMAC key is sent, never kept: a value hashes with it, and the state
// doesn't hold it. A new version replaces the device with the new key.
func TestAccAuditDevice_HMACKey(t *testing.T) {
	dir := auditLogDir(t)
	ownAuditDevices(t, "acc-hmac")
	withKey := func(key, version string) string {
		return acctest.Config(fmt.Sprintf(`
resource "warden_audit_device" "primary" {
  path                = "acc-hmac"
  type                = "file"
  hmac_key_wo         = %q
  hmac_key_wo_version = %s

  config = {
    file_path = %q
  }
}
`, key, version, filepath.Join(dir, "hmac.log")))
	}
	generated := acctest.Config(fmt.Sprintf(`
resource "warden_audit_device" "primary" {
  path = "acc-hmac"
  type = "file"

  config = {
    file_path = %q
  }
}
`, filepath.Join(dir, "hmac.log")))
	noKey := resource.ComposeTestCheckFunc(notInState("acc-hmac-key-1"), notInState("acc-hmac-key-2"))
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: withKey("acc-hmac-key-1", "1"),
				Check:  resource.ComposeTestCheckFunc(auditHashedWith(t, "acc-hmac", "acc-hmac-key-1", true), noKey),
			},
			// A new key alone is not sent.
			{Config: withKey("acc-hmac-key-2", "1"), PlanOnly: true},
			// With a new version, it is.
			{
				Config: withKey("acc-hmac-key-2", "2"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(auditDevice, plancheck.ResourceActionDestroyBeforeCreate),
				}},
				Check: resource.ComposeTestCheckFunc(auditHashedWith(t, "acc-hmac", "acc-hmac-key-2", true), noKey),
			},
			// Removed: Warden generates one.
			{
				Config: generated,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(auditDevice, plancheck.ResourceActionDestroyBeforeCreate),
				}},
				Check: resource.ComposeTestCheckFunc(auditHashedWith(t, "acc-hmac", "acc-hmac-key-2", false), noKey),
			},
			// Disabled with the client at the end: the destroy that ends the
			// test doesn't refresh, so its disable finds nothing, which is
			// what destroying asks.
			{
				Config: generated,
				Check: func(*terraform.State) error {
					return acctest.Client(t).Sys().DisableAuditWithContext(context.Background(), "acc-hmac")
				},
				ExpectNonEmptyPlan: true,
			},
		},
	})
}

// Enabling a device at a path that has one fails: Terraform doesn't take
// over what it didn't make.
func TestAccAuditDevice_AlreadyExists(t *testing.T) {
	dir := auditLogDir(t)
	ownAuditDevices(t, "acc-taken")
	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			acctest.PreCheckSession(t)
			enableByHand(t, "acc-taken", filepath.Join(dir, "taken.log"))
		},
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{{
			Config: acctest.Config(fmt.Sprintf(`
resource "warden_audit_device" "primary" {
  path = "acc-taken"
  type = "file"

  config = {
    file_path = %q
  }
}
`, filepath.Join(dir, "mine.log"))),
			ExpectError: regexp.MustCompile(`Audit device acc-taken already exists(.|\n)*exists in Warden(.|\n)*` +
				`terraform import warden_audit_device.<name> acc-taken`),
		}},
	})
}

// A path that overlaps another device's is not that device: Warden's own
// refusal is shown.
func TestAccAuditDevice_Overlap(t *testing.T) {
	dir := auditLogDir(t)
	ownAuditDevices(t, "acc-overlap")
	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			acctest.PreCheckSession(t)
			enableByHand(t, "acc-overlap", filepath.Join(dir, "taken.log"))
		},
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{{
			Config: acctest.Config(fmt.Sprintf(`
resource "warden_audit_device" "primary" {
  path = "acc-overlap/inner"
  type = "file"

  config = {
    file_path = %q
  }
}
`, filepath.Join(dir, "mine.log"))),
			ExpectError: regexp.MustCompile(`path already in use`),
		}},
	})
}

// From a provider in a child namespace, a device is refused before any
// request, with what to do: the plan, an import and a destroy.
func TestAccAuditDevice_RootOnly(t *testing.T) {
	ns := acctest.Namespace(t)
	dir := auditLogDir(t)
	ownAuditDevices(t, "acc-root-only")
	hcl := fmt.Sprintf(`
resource "warden_audit_device" "primary" {
  path = "acc-root-only"
  type = "file"

  config = {
    file_path = %q
  }
}
`, filepath.Join(dir, "root.log"))
	inRoot, inChild := acctest.Config(hcl), acctest.ConfigIn(ns, hcl)
	refused := regexp.MustCompile(`warden_audit_device is managed from the root namespace(.|\n)*This provider's\s+` +
		`namespace\s+is\s+` + regexp.QuoteMeta(ns))
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			// The plan, before anything exists.
			{Config: inChild, PlanOnly: true, ExpectError: refused},
			// An import.
			{
				ResourceName:  auditDevice,
				Config:        inChild,
				ImportState:   true,
				ImportStateId: "acc-root-only",
				ExpectError:   refused,
			},
			{Config: inRoot},
			// A plan, the device in the state.
			{Config: inChild, ExpectError: refused},
			// A destroy.
			{Config: inChild, Destroy: true, ExpectError: refused},
			// Nothing changed.
			{Config: inRoot, PlanOnly: true},
		},
	})
}

// A destroy that doesn't refresh first comes to the disable, which refuses
// too.
func TestAccAuditDevice_RootOnlyNoRefresh(t *testing.T) {
	ns := acctest.Namespace(t)
	dir := auditLogDir(t)
	ownAuditDevices(t, "acc-root-only-no-refresh")
	hcl := fmt.Sprintf(`
resource "warden_audit_device" "primary" {
  path = "acc-root-only-no-refresh"
  type = "file"

  config = {
    file_path = %q
  }
}
`, filepath.Join(dir, "root.log"))
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		AdditionalCLIOptions:     &resource.AdditionalCLIOptions{Plan: resource.PlanOptions{NoRefresh: true}},
		Steps: []resource.TestStep{
			{Config: acctest.Config(hcl)},
			{
				Config:      acctest.ConfigIn(ns, hcl),
				Destroy:     true,
				ExpectError: regexp.MustCompile(`warden_audit_device is managed from the root namespace`),
			},
			{Config: acctest.Config(hcl), PlanOnly: true},
		},
	})
}

// What Warden would refuse fails the plan. The wants are text, not
// patterns.
func TestAccAuditDevice_Validation(t *testing.T) {
	tests := []struct{ lines, want string }{
		{`path = "/main-log"`, `a device's path has no slash at either end: write "main-log"`},
		{`path = "main-log/"`, `a device's path has no slash at either end: write "main-log"`},
		{`path = "/"`, `it names no device`},
		{`path = "a//b"`, `it has an empty segment`},
		{`type = "syslog"`, `value must be one of: ["file"]`},
		{`config = { file_path = "" }`, `string length must be at least 1, got: 0`},
		{`config = { file_mode = "644x" }`, `write it in octal, as three digits after an optional 0, such as "0600"`},
		{`config = { file_mode = "0000" }`, `Warden writes a mode of 0 as 0600: write "0600"`},
		{`config = { rotate_size = -1 }`, `value must be between 0 and 107374182400, got: -1`},
		{`config = { rotate_size = 107374182401 }`, `value must be between 0 and 107374182400, got: 107374182401`},
		{`config = { max_backups = 0 }`, `value must be between 1 and 1000, got: 0`},
		{`config = { max_backups = 1001 }`, `value must be between 1 and 1000, got: 1001`},
		{`config = { buffer_size = 0 }`, `value must be between 1 and 100000, got: 0`},
		{`config = { buffer_size = 100001 }`, `value must be between 1 and 100000, got: 100001`},
		{`config = { flush_period = "50ms" }`, `Warden takes a duration from 100ms to 1h`},
		{`config = { flush_period = "2h" }`, `Warden takes a duration from 100ms to 1h`},
		{`config = { salt_fields = [""] }`, `string length must be at least 1, got: 0`},
		{`config = { omit_fields = [""] }`, `string length must be at least 1, got: 0`},
		{`hmac_key_wo = ""`, `string length must be at least 1, got: 0`},
		{`hmac_key_wo_version = 1`, `Attribute "hmac_key_wo" must be specified when "hmac_key_wo_version" is specified`},
	}
	steps := make([]resource.TestStep, 0, len(tests))
	for _, tt := range tests {
		// Each row's lines win over the valid device's: HCL refuses an
		// attribute set twice.
		attrs := map[string]string{"path": `"acc-validation"`, "type": `"file"`}
		delete(attrs, strings.TrimSpace(strings.SplitN(tt.lines, "=", 2)[0]))
		var b strings.Builder
		for _, k := range []string{"path", "type"} {
			if v, ok := attrs[k]; ok {
				fmt.Fprintf(&b, "  %s = %s\n", k, v)
			}
		}
		steps = append(steps, resource.TestStep{
			Config:   acctest.Config("resource \"warden_audit_device\" \"primary\" {\n" + b.String() + "  " + tt.lines + "\n}\n"),
			PlanOnly: true,
			// Terraform wraps the message: a space matches any.
			ExpectError: regexp.MustCompile(strings.ReplaceAll(regexp.QuoteMeta(tt.want), " ", `\s+`)),
		})
	}
	// An import ID that names no device fails before any request.
	for id, want := range map[string]string{
		"main-log/": `warden_audit_device imports an audit device by its path, such as main-log. "main-log/" can't ` +
			`be used: a device's path has no slash at either end`,
		"team-a//main-log": `it names namespace "team-a", and this object is global, in no namespace.`,
	} {
		steps = append(steps, resource.TestStep{
			ResourceName:  auditDevice,
			Config:        acctest.Config("resource \"warden_audit_device\" \"primary\" {\n  path = \"acc-validation\"\n  type = \"file\"\n}\n"),
			ImportState:   true,
			ImportStateId: id,
			ExpectError:   regexp.MustCompile(strings.ReplaceAll(regexp.QuoteMeta(want), " ", `\s+`)),
		})
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheckSession(t) },
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		Steps:                    steps,
	})
}

package provider

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/WardenGateway/terraform-provider-warden/internal/diags"
	"github.com/WardenGateway/terraform-provider-warden/internal/tfutil"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/stephnangue/warden/api"
)

// A credential source's or spec's config is passed through, as a provider
// mount's is: its keys are the type's, and only the keys of config the
// configuration declares are managed. The secrets are in config_wo, a
// write-only map, sent on create and when config_wo_version changes.

// credentialMask is what a read of a credential source or spec shows in place
// of a secret (core/sys_credentials.go maskValue).
const credentialMask = "***********"

// credentialConfigRead is what Read compares the declared keys with: Warden's
// config without its empty values, which are keys an update cleared. A key
// Read can't compare keeps declared's value: a masked one, and one rotation
// rewrites, whose value is the rotation's from the first rotation.
func credentialConfigRead(declared, read map[string]string, rotationManaged []string) map[string]any {
	out := make(map[string]any, len(read))
	for k, v := range read {
		switch {
		case v == "":
		case v == credentialMask || slices.Contains(rotationManaged, k):
			if d, ok := declared[k]; ok {
				out[k] = d
			}
		default:
			out[k] = v
		}
	}
	return out
}

// maskedKeys is the keys of declared that read shows masked, sorted: secrets
// the configuration put in config.
func maskedKeys(declared, read map[string]string) []string {
	var out []string
	for k := range declared {
		if read[k] == credentialMask {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

// credentialCreate is the config a create sends: config, then config_wo.
func credentialCreate(config, wo map[string]string) map[string]string {
	out := make(map[string]string, len(config)+len(wo))
	maps.Copy(out, config)
	maps.Copy(out, wo)
	return out
}

// credentialUpdate is the config an update sends. Warden merges it onto what
// it holds, so it holds only what changed; sending the whole map would write
// the configuration's old value over a key rotation has rewritten since.
//   - Each key of planned that prior lacks or holds another value for
//     (tfutil.ChangedSettings).
//   - Each key of removed as "", which clears it. A key moved to config_wo is
//     not cleared: config_wo sends it, or Warden keeps its value.
//   - Each key of wo, when sendWO: config_wo's version changed.
func credentialUpdate(planned, prior map[string]string, removed []string, wo map[string]string, sendWO bool) map[string]string {
	out := tfutil.ChangedSettings(planned, prior)
	for _, k := range removed {
		if _, ok := wo[k]; !ok {
			out[k] = ""
		}
	}
	if sendWO {
		maps.Copy(out, wo)
	}
	return out
}

// configWOSent says whether a write sends config_wo, the configuration's
// map, with version the configuration's config_wo_version and priorVersion
// the state's: on create when it is set; on update when its version is set
// and changed. A map can't say which keys it held, so taking both arguments
// away sends nothing: a key is cleared by setting it to "" and changing the
// version.
func configWOSent(wo types.Map, version, priorVersion types.Int64, creating bool) bool {
	if wo.IsNull() {
		return false
	}
	return creating || (!version.IsNull() && !version.Equal(priorVersion))
}

// keysInBoth refuses a key that is in config and in config_wo: Terraform
// would send both values.
func keysInBoth(config, wo types.Map) diag.Diagnostics {
	var out diag.Diagnostics
	if config.IsUnknown() || wo.IsUnknown() {
		return out
	}
	inWO := wo.Elements()
	keys := slices.Sorted(maps.Keys(config.Elements()))
	for _, k := range keys {
		if _, ok := inWO[k]; ok {
			out.AddAttributeError(path.Root("config_wo").AtMapKey(k), "Key in config and in config_wo",
				fmt.Sprintf("%s is in config and in config_wo, so Terraform would send it twice. Keep it in config_wo "+
					"if it is a secret, and in config if it isn't.", k))
		}
	}
	return out
}

// planSecrets fails the plan on the keys of config that the type, typeName,
// masks, as info says: Terraform couldn't read them back, and the state would
// hold them in clear. A key the type masks only because it doesn't declare it
// (api_key) may be misspelled, and its error says so.
func planSecrets(out *diag.Diagnostics, o diags.Object, typeName string, info *api.CredentialTypeInfo, config types.Map) {
	var secret, undeclared []string
	for _, k := range slices.Sorted(maps.Keys(config.Elements())) {
		switch {
		case slices.Contains(info.SensitiveFields, k):
			secret = append(secret, k)
		case info.Masks(k):
			undeclared = append(undeclared, k)
		}
	}
	if len(secret) > 0 {
		diags.SecretInConfig(out, o, secret, false)
	}
	if len(undeclared) > 0 {
		diags.UndeclaredInConfig(out, o, typeName, undeclared)
	}
}

// parseDuration is v, a duration attribute its type has validated, as a
// time.Duration. name is the attribute's, for the error.
func parseDuration(out *diag.Diagnostics, name string, v tfutil.Duration) time.Duration {
	d, err := tfutil.ParseDuration(v.ValueString())
	if err != nil {
		out.AddAttributeError(path.Root(name), "Invalid duration", err.Error())
	}
	return d
}

// changedDuration is what an update sends for a duration: now when it
// differs from was, else nil, and Warden keeps its value.
func changedDuration(now, was time.Duration) *time.Duration {
	if now == was {
		return nil
	}
	return &now
}

// stringSet is vs as a set attribute: empty, never null, when vs is.
func stringSet(ctx context.Context, vs []string) (types.Set, diag.Diagnostics) {
	if vs == nil {
		vs = []string{}
	}
	return types.SetValueFrom(ctx, types.StringType, vs)
}

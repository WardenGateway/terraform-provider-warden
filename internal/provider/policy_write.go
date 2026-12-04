package provider

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/WardenGateway/terraform-provider-warden/internal/diags"
	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/stephnangue/warden/api"
)

// errPolicyChanged is a write Warden refused because the policy is not at
// the version Terraform read: another write, or a delete, came in between.
var errPolicyChanged = errors.New("the policy changed since Terraform read it")

// policyExistsError is a create Warden refused because a policy of the name
// exists, of Type. Names are unique across both types.
type policyExistsError struct {
	Type string
}

func (e *policyExistsError) Error() string {
	return fmt.Sprintf("a %s policy of this name exists", e.Type)
}

// policies is what the policy resources call, for the unit tests' fake.
type policies interface {
	Get(ctx context.Context, policyType, name string) (*api.PolicyOutput, error)
	Write(ctx context.Context, policyType, name string, in *api.PolicyInput) (*api.PolicyWriteOutput, error)
}

type sysPolicies struct{ sys *api.Sys }

func (s sysPolicies) Get(ctx context.Context, policyType, name string) (*api.PolicyOutput, error) {
	return s.sys.GetPolicyOfTypeWithContext(ctx, policyType, name)
}

func (s sysPolicies) Write(ctx context.Context, policyType, name string, in *api.PolicyInput) (*api.PolicyWriteOutput, error) {
	return s.sys.WritePolicy(ctx, policyType, name, in)
}

// policyTypes are the two types, in the order a name is looked for.
var policyTypes = []string{api.PolicyTypeCBP, api.PolicyTypeMCP}

// createPolicy writes a policy that doesn't exist yet: check-and-set -1,
// so never over one that does. Warden answers every refusal with a 400, a
// policy there or a parse error alike, so on a 400 the name is read as
// either type: found, the policy exists; not found, the 400 is the server's
// to explain. No message text is matched.
func createPolicy(ctx context.Context, p policies, policyType, name string, in api.PolicyInput) (*api.PolicyWriteOutput, error) {
	cas := -1
	in.CAS = &cas
	out, err := p.Write(ctx, policyType, name, &in)
	if err == nil || !badRequest(err) {
		return out, err
	}
	for _, t := range policyTypes {
		_, rerr := p.Get(ctx, t, name)
		switch {
		case rerr == nil:
			return nil, &policyExistsError{Type: t}
		case !diags.NotFound(rerr):
			// The read failed: the write's refusal is still the answer.
			return nil, err
		}
	}
	return nil, err
}

// writePolicyOver writes over version of the policy, 0 for one that doesn't
// exist. On a 400 it reads the policy: at another version, or gone when
// version is not 0, it changed since Terraform read it; at version, the 400
// is the server's to explain, a parse error most often.
func writePolicyOver(ctx context.Context, p policies, policyType, name string, version int, in api.PolicyInput) (*api.PolicyWriteOutput, error) {
	in.CAS = &version
	out, err := p.Write(ctx, policyType, name, &in)
	if err == nil || !badRequest(err) {
		return out, err
	}
	got, rerr := p.Get(ctx, policyType, name)
	current := 0
	switch {
	case rerr == nil:
		current = got.DataVersion
	case !diags.NotFound(rerr):
		return nil, err
	}
	if current != version {
		return nil, errPolicyChanged
	}
	return nil, err
}

// writePolicyAt writes in over version of the policy o names, in o's
// namespace, and maps a refusal: errPolicyChanged is diags.Changed. ok is
// false when it added an error.
func writePolicyAt(ctx context.Context, d *wardenclient.Data, out *diag.Diagnostics, action string, o diags.Object,
	policyType string, version int, in api.PolicyInput) (*api.PolicyWriteOutput, bool) {
	c, err := d.Client(o.Namespace)
	if err != nil {
		diags.AddError(out, d, action, err)
		return nil, false
	}
	res, err := writePolicyOver(ctx, sysPolicies{c.Sys()}, policyType, o.Name, version, in)
	switch {
	case errors.Is(err, errPolicyChanged):
		diags.Changed(out, o)
		return nil, false
	case err != nil:
		diags.AddError(out, d, action, err)
		return nil, false
	}
	return res, true
}

// writtenVersion is the version a successful write over version leaves:
// Warden raises the version by one a write, and check-and-set -1 writes
// over none.
func writtenVersion(version int) int {
	if version < 0 {
		return 1
	}
	return version + 1
}

// badRequest reports Warden's 400.
func badRequest(err error) bool {
	var respErr *api.ResponseError
	return errors.As(err, &respErr) && respErr.StatusCode == 400
}

// dataVersionKey is the private-state key of the policy's data_version:
// the version the state's content is, which the next write must be over.
const dataVersionKey = "data_version"

type privateGetter interface {
	GetKey(ctx context.Context, key string) ([]byte, diag.Diagnostics)
}

type privateSetter interface {
	SetKey(ctx context.Context, key string, value []byte) diag.Diagnostics
}

// setDataVersion keeps v in private state.
func setDataVersion(ctx context.Context, private privateSetter, v int) diag.Diagnostics {
	return private.SetKey(ctx, dataVersionKey, []byte(strconv.Itoa(v)))
}

// dataVersion is the version private state keeps. Create, Read and Update
// all set it, so it is missing only from a state no Read has seen since it
// was made by other means.
func dataVersion(ctx context.Context, private privateGetter, o diags.Object) (int, diag.Diagnostics) {
	b, d := private.GetKey(ctx, dataVersionKey)
	if d.HasError() {
		return 0, d
	}
	v, err := strconv.Atoi(string(b))
	if err != nil || v < 1 {
		d.AddError(fmt.Sprintf("No version of %s %s to write over", o.Kind, o.Name),
			fmt.Sprintf("Terraform writes a policy only over the version it read, and the state has none for "+
				"%s %s. Run apply again without -refresh=false: the refresh reads it.", o.Kind, o.Name))
		return 0, d
	}
	return v, d
}

// policyKind is what the messages call a policy of type t.
func policyKind(t string) string {
	if t == api.PolicyTypeMCP {
		return "MCP policy"
	}
	return "policy"
}

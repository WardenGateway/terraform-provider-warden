package wardenclient

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/hashicorp/terraform-plugin-log/tflog"
	"github.com/stephnangue/warden/api"
)

// Parts of Warden's refusals that say why a JWT is not admitted. The api
// exports none of them. A wording that changes costs the precise message,
// never the sign-in: the refusal is then reported as it was.
const (
	msgNoDecision     = "no auth mount could decide"
	msgNoAutoAuthPath = "sets no auto_auth_path"
	msgAuthMountGone  = "auto_auth_path names no auth mount"
	msgHumanMount     = "cannot admit through a human mount"
	msgOtherMethod    = `auth method "`
	msgPolicyRefused  = "permission denied"
)

// confirm asks a management path about a JWT that introspection refused,
// and returns caller when that path takes the JWT under the role.
//
// The two can disagree, and the management paths are the ones resources use:
//
//   - They admit a JWT through the auto_auth_path of its auth namespace, and
//     nothing else. Introspection judges a role that has a provider_path at
//     that provider's auth mount, so it can refuse a JWT they take.
//   - They say why they refuse one. Introspection answers the same thing for
//     a namespace with no auto_auth_path, a mount that is gone or of another
//     kind, and a token that failed a check.
//
// sys/identity/config is read because every namespace has it and it is not
// an introspection path. Whether the role may read it doesn't matter: Warden
// judges the JWT, then the role, and the policy last. The request is sent
// only after a refusal, so a run that works never sends it.
func (c *connect) confirm(ctx context.Context, caller Caller, refused *ConnectError) (Caller, error) {
	if refused.Kind == ConnectUnavailable && wardenSays(refused.Err, msgNoDecision) {
		refused.Kind = ConnectNoDecision
	}
	switch refused.Kind {
	case ConnectNotAccepted, ConnectNoDecision, ConnectRoleNotGranted, ConnectRoleUndecided, ConnectRoleNotListed:
	default:
		return Caller{}, refused
	}

	resp, err := c.client.RawRequestWithContext(ctx, c.client.NewRequest(http.MethodGet, "/v1/"+StepIdentityConfig))
	if resp != nil {
		defer func() { _ = resp.Body.Close() }()
	}
	if err == nil || isPolicyRefusal(err) {
		tflog.Info(ctx, "Introspection refused the JWT or its role, and the management paths take them: going on",
			map[string]any{"role": c.role, "refusal": refused.Error()})
		return caller, nil
	}

	kind, ok := confirmedKind(refused.Kind, err)
	if !ok {
		return Caller{}, refused
	}
	refused.Kind, refused.Step, refused.Err = kind, StepIdentityConfig, err
	if kind == ConnectRoleNotGranted {
		refused.Role, refused.CredentialNamespace = c.role, c.info.Credential.Namespace
	}
	return Caller{}, refused
}

// confirmedKind is what a management path's refusal, err, makes of
// introspection's. ok is false when it says nothing more.
func confirmedKind(refused ConnectErrorKind, err error) (kind ConnectErrorKind, ok bool) {
	var respErr *api.ResponseError
	if !errors.As(err, &respErr) || respErr.RawError {
		return 0, false
	}
	switch respErr.StatusCode {
	case http.StatusBadRequest:
		return ConnectNoAutoAuthPath, wardenSays(err, msgNoAutoAuthPath)
	case http.StatusForbidden:
		// The JWT is admitted, and the role is not granted to it.
		if refused == ConnectRoleNotListed {
			return refused, true
		}
		return ConnectRoleNotGranted, true
	case http.StatusUnauthorized:
		switch {
		case wardenSays(err, msgAuthMountGone):
			return ConnectAuthMountGone, true
		case wardenSays(err, msgHumanMount):
			return ConnectHumanMount, true
		case wardenSays(err, msgOtherMethod):
			return ConnectOtherCredential, true
		}
		// The mount did not admit the JWT. One that could not decide answers
		// the same here, so introspection's "could not decide" stands.
		return ConnectNotAccepted, refused != ConnectNoDecision && refused != ConnectRoleUndecided
	}
	return 0, false
}

// isPolicyRefusal reports Warden's 403 for a request the role's policies
// don't allow. Warden looks at the policies only once the role is granted,
// and its 403 for a role that is not has another text. A proxy's 403 is
// neither.
func isPolicyRefusal(err error) bool {
	var respErr *api.ResponseError
	return errors.As(err, &respErr) && respErr.StatusCode == http.StatusForbidden && !respErr.RawError &&
		len(respErr.Errors) == 1 && respErr.Errors[0] == msgPolicyRefused
}

// wardenSays reports whether err is Warden's answer, not a proxy's, and one
// of its messages holds text.
func wardenSays(err error, text string) bool {
	var respErr *api.ResponseError
	if !errors.As(err, &respErr) || respErr.RawError {
		return false
	}
	for _, msg := range respErr.Errors {
		if strings.Contains(msg, text) {
			return true
		}
	}
	return false
}

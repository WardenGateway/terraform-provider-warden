package wardenclient

import (
	"os"

	"github.com/stephnangue/warden/api"
)

// NoRoleError is returned when nothing names a role: not the role attribute,
// not WARDEN_ROLE, and not the credential (a machine has no session role).
type NoRoleError struct {
	// Method is the sign-in's method, for the message.
	Method string
	// SignIn is how the provider signed in, for the command that chooses a
	// role. Connect sets it; ResolveRole doesn't know it.
	SignIn SignInInfo
}

func (e *NoRoleError) Error() string {
	return "no Warden role: set role in the provider block, or WARDEN_ROLE"
}

// ResolveRole applies the role's precedence: the role attribute, then
// WARDEN_ROLE, then the credential's default role. An empty attribute is
// unset. None at all is an error, so every request carries a role.
func ResolveRole(attr string, method string, cred *Credential) (string, error) {
	if attr != "" {
		return attr, nil
	}
	if env := os.Getenv(api.EnvWardenRole); env != "" {
		return env, nil
	}
	if cred != nil && cred.DefaultRole != "" {
		return cred.DefaultRole, nil
	}
	return "", &NoRoleError{Method: method}
}

package diags

import "strings"

// defaultMount is the auth mount a bare warden login signs in through.
const defaultMount = "auth/oidc/"

// SignInCommand is the warden login command that signs in again to addr's
// namespace ns through mount, the session's auth mount. A bare warden login
// would sign in to http://127.0.0.1:8400 when the shell has no WARDEN_ADDR,
// and through auth/oidc/ whatever mount the session came from, and the
// provider would report the same session again. So:
//
//   - WARDEN_ADDR always;
//   - -namespace, left out for the root;
//   - -path when mount is not auth/oidc/: auth/oidc-prod/ is -path=oidc-prod.
//
// env are more variables to set, "NAME=value", after WARDEN_ADDR.
func SignInCommand(addr, ns, mount string, env ...string) string {
	cmd := command(addr, env, "warden login", ns)
	if mount != "" && mount != defaultMount {
		cmd += " -path=" + strings.TrimSuffix(strings.TrimPrefix(mount, "auth/"), "/")
	}
	return cmd
}

// RoleUseCommand is the warden role use command that lists the roles of the
// session for addr's namespace ns, and chooses one.
func RoleUseCommand(addr, ns string) string {
	return command(addr, nil, "warden role use", ns)
}

func command(addr string, env []string, name, ns string) string {
	parts := append([]string{"WARDEN_ADDR=" + addr}, env...)
	parts = append(parts, name)
	if ns != "" {
		parts = append(parts, "-namespace="+ns)
	}
	return strings.Join(parts, " ")
}

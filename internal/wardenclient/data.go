package wardenclient

import (
	"fmt"
	"strings"
	"time"

	"github.com/stephnangue/warden/api"
)

// Data is what Configure gives every resource and data source. It is plain
// values and a client nothing writes, so parallel calls share it safely.
type Data struct {
	base    *api.Client
	info    SignInInfo
	role    string
	caller  Caller
	version string
}

// Caller is who the provider acts as, as sys/introspect/self answered in
// Configure.
type Caller struct {
	// Credential is "ticket" or "jwt"; later "certificate".
	Credential string
	// Namespace is the credential's, where its roles are granted: normalized,
	// "" for the root. It is absolute, unlike a resource's namespace.
	Namespace string
	// Principal, NativeIdentity and Kind are "" when unknown.
	Principal      string
	NativeIdentity string
	Kind           string
	// Entity is the entity that claims the native identity, nil when none
	// does or when unknown.
	Entity *Entity
	// ExpiresAt is zero for a credential with no expiry.
	ExpiresAt time.Time
	KeyBound  bool
	// Introspected is false when the server did not say who the caller is
	// (sys/introspect/self was refused): Principal, NativeIdentity, Kind and
	// Entity are then unknown, and the rest comes from the sign-in.
	Introspected bool
}

// Entity is the entity that claims a credential's native identity.
type Entity struct {
	Name     string
	ID       string
	State    string
	Governed bool
}

// Client returns a client for relative, a namespace relative to the
// provider's: "" is the provider's own. It checks relative again, though a
// resource's validator checked it first: that a resource can't reach outside
// the provider's namespace must not rest on each resource remembering the
// validator. The copy shares the base client's credential and transport, and
// has its own headers.
func (d *Data) Client(relative string) (*api.Client, error) {
	if relative != "" {
		if err := checkRelativeNamespace(relative); err != nil {
			err.Provider = d.info.Namespace
			return nil, err
		}
	}
	abs := relative
	switch {
	case relative == "":
		abs = d.info.Namespace
	case d.info.Namespace != "":
		abs = d.info.Namespace + "/" + relative
	}
	return d.base.WithNamespace(abs), nil
}

// Role is the role every request is sent under.
func (d *Data) Role() string { return d.role }

// Caller is who the provider acts as.
func (d *Data) Caller() Caller {
	c := d.caller
	if c.Entity != nil {
		e := *c.Entity
		c.Entity = &e
	}
	return c
}

// SignIn is how the provider signed in, for a message's way to sign in
// again.
func (d *Data) SignIn() SignInInfo { return d.info }

// ServerAtLeast reports whether the server is at least minimum, a release
// version such as "0.24.0". It is true for a version Configure accepted
// without comparing (an unreleased "dev" build, a custom build), so a gate
// never refuses what Configure let through.
func (d *Data) ServerAtLeast(minimum string) bool {
	return serverAtLeast(d.version, minimum)
}

// ServerVersion is the version the server reported in Configure, as it
// reported it: "0.23.1", a "dev" build. A message names it when a gate
// refuses.
func (d *Data) ServerVersion() string { return d.version }

// RelativeNamespaceError is a resource's namespace the provider refuses.
type RelativeNamespaceError struct {
	// Namespace is the resource's, as written.
	Namespace string
	// Provider is the provider's namespace it is relative to, "" for the
	// root.
	Provider string
	Reason   string
}

func (e *RelativeNamespaceError) Error() string {
	return fmt.Sprintf("the namespace %q can't be used: %s; it is relative to the provider's namespace, %s",
		e.Namespace, e.Reason, displayNamespace(e.Provider))
}

// checkRelativeNamespace applies the rules of a resource's namespace: no
// leading or trailing slash, no empty segment, no "." or "..". Nothing is
// normalized: a value the provider changed would be an inconsistent result
// in Terraform.
func checkRelativeNamespace(ns string) *RelativeNamespaceError {
	refuse := func(reason string) *RelativeNamespaceError {
		return &RelativeNamespaceError{Namespace: ns, Reason: reason}
	}
	if strings.HasPrefix(ns, "/") || strings.HasSuffix(ns, "/") {
		return refuse("it starts or ends with a slash")
	}
	for _, seg := range strings.Split(ns, "/") {
		switch seg {
		case "":
			return refuse("it has an empty segment")
		case ".", "..":
			return refuse(`"." and ".." are not namespaces`)
		}
	}
	return nil
}

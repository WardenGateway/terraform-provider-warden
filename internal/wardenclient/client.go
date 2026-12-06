// Package wardenclient is the only package that builds a Warden client,
// reads WARDEN_* variables or opens a warden login session. It imports no
// Terraform framework package, so it is tested as plain Go.
package wardenclient

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/stephnangue/warden/api"
)

// maxIdleConnsPerHost lets Terraform's ten parallel calls each keep a
// connection to Warden over plain http. cleanhttp's default is GOMAXPROCS+1,
// three on a 2-core CI runner. Over TLS, HTTP/2 multiplexes one connection
// and this changes nothing.
const maxIdleConnsPerHost = 16

// Option changes how New builds the client. Production passes none.
type Option func(*options)

type options struct {
	minRetryWait, maxRetryWait time.Duration
	connectTimeout             time.Duration
}

// WithRetryWaits sets the waits between retries, for tests. The api's are 1
// to 1.5 seconds, and NewClientFromConfig puts them back when they are zero,
// so a test of three attempts would take seconds. Both must be positive.
func WithRetryWaits(minWait, maxWait time.Duration) Option {
	return func(o *options) {
		o.minRetryWait, o.maxRetryWait = minWait, maxWait
	}
}

// WithConnectTimeout sets Connect's deadline, for tests: ConnectTimeout is
// too long to wait for in one.
func WithConnectTimeout(d time.Duration) Option {
	return func(o *options) { o.connectTimeout = d }
}

// Settings is what the provider block says about reaching Warden.
type Settings struct {
	// Address is the address attribute; "" leaves it to WARDEN_ADDR.
	Address string
	// Namespace is the namespace attribute; nil (null) leaves it to
	// WARDEN_NAMESPACE. "" and "/" name the root.
	Namespace *string
	// UserAgent is sent with every request.
	UserAgent string
}

// Base is the provider's one client, and what was resolved to build it.
type Base struct {
	// Client sends every request. It carries no credential until a SignIn
	// attaches one, and it is never written after Configure.
	Client *api.Client
	// Address is the address the client sends to, as configured.
	Address string
	// Namespace is the provider's namespace, normalized: no leading or
	// trailing slash, and "" for the root.
	Namespace string
	// Warnings are for the person running Terraform.
	Warnings []Warning

	connectTimeout time.Duration
}

// Warning is a warning for the person running Terraform. It is plain text,
// since this package imports no framework; diags turns it into a diagnostic.
type Warning struct {
	Summary string
	Detail  string
}

// ErrNoAddress is returned when neither the address attribute nor
// WARDEN_ADDR names a Warden address. There is no default address: the CLI's
// http://127.0.0.1:8400 would bind a configuration to whatever runs there.
var ErrNoAddress = errors.New("no Warden address: set address in the provider block, or WARDEN_ADDR")

// AddressError is an address the provider refuses.
type AddressError struct {
	// Address is the address with any password masked.
	Address string
	Reason  string
}

func (e *AddressError) Error() string {
	return fmt.Sprintf("the address %s can't be used: %s", e.Address, e.Reason)
}

// NamespaceError is a namespace the provider refuses.
type NamespaceError struct {
	Namespace string
	Reason    string
}

func (e *NamespaceError) Error() string {
	return fmt.Sprintf("the namespace %q can't be used: %s", e.Namespace, e.Reason)
}

// EnvironmentError is a WARDEN_* variable the provider reads that can't be
// parsed. The api's message names the variable.
type EnvironmentError struct {
	Err error
}

func (e *EnvironmentError) Error() string {
	return "reading the environment: " + e.Err.Error()
}

func (e *EnvironmentError) Unwrap() error { return e.Err }

// SignInTLSError is a sign-in that could not set up its TLS client
// certificate.
type SignInTLSError struct {
	Method string
	Err    error
}

func (e *SignInTLSError) Error() string {
	return fmt.Sprintf("setting up TLS for the %s sign-in: %v", e.Method, e.Err)
}

func (e *SignInTLSError) Unwrap() error { return e.Err }

// New builds the provider's base client. It reads how to reach Warden from
// the environment and never a credential: WARDEN_TOKEN, WARDEN_CLIENT_CERT,
// WARDEN_CLIENT_KEY and WARDEN_AUTH_NAMESPACE can't reach a request through
// it, and a broken one can't stop the provider. Only a sign-in reads them.
//
// The order matters. ReadConnectionEnvironment overwrites fields and needs
// the transport unwrapped, and the sign-in's TLS step needs the transport
// unwrapped too, so both come before anything the provider sets.
func New(s Settings, signIn SignIn, opts ...Option) (*Base, error) {
	if signIn == nil {
		return nil, errors.New("wardenclient.New: no sign-in")
	}
	var o options
	for _, opt := range opts {
		opt(&o)
	}

	// 1. NewConfig reads no WARDEN_* variable.
	cfg := api.NewConfig()
	if cfg.Error != nil {
		return nil, fmt.Errorf("building the HTTP client: %w", cfg.Error)
	}

	// 2. How to reach Warden, never a credential.
	if err := cfg.ReadConnectionEnvironment(); err != nil {
		return nil, &EnvironmentError{Err: err}
	}
	// What the warnings call the credential each request carries.
	credential := "the session's ticket"
	if signIn.Method() == "jwt" {
		credential = "the JWT"
	}
	var warnings []Warning
	if cfg.SRVLookup {
		warnings = append(warnings, Warning{
			Summary: api.EnvWardenSRVLookup + " is set and not used",
			Detail: "The provider sends requests to the address it is given. With SRV lookup, DNS " +
				"would choose the host that receives " + credential + ", and TLS would check " +
				"the name DNS chose.",
		})
	}
	// With SRV lookup the request goes to the host DNS returns while the Host
	// header keeps the address, so DNS would decide who gets the credential.
	cfg.SRVLookup = false

	// 3. The sign-in's turn at TLS.
	if err := signIn.TLS(cfg); err != nil {
		return nil, &SignInTLSError{Method: signIn.Method(), Err: err}
	}

	// 4. The address: the attribute wins over WARDEN_ADDR.
	if s.Address != "" {
		cfg.Address = s.Address
	}
	if cfg.Address == "" {
		return nil, ErrNoAddress
	}
	u, err := checkAddress(cfg.Address)
	if err != nil {
		return nil, err
	}
	ns, err := resolveNamespace(s.Namespace)
	if err != nil {
		return nil, err
	}
	if t := cfg.TLSConfig(); t != nil && t.InsecureSkipVerify {
		warnings = append(warnings, Warning{
			Summary: "TLS verification is off",
			Detail:  api.EnvWardenSkipVerify + " is set: the server's certificate is not checked.",
		})
	}
	if u.Scheme == "http" && !isLoopback(u.Hostname()) {
		detail := "The session's ticket travels unencrypted to " + u.Redacted() + ". Use an https address."
		if signIn.Method() == "jwt" {
			// A bearer token: unlike a key-bound ticket, it works for whoever
			// reads it.
			detail = "The JWT travels unencrypted to " + u.Redacted() + ". Whoever reads it can use it " +
				"until it expires. Use an https address."
		}
		warnings = append(warnings, Warning{Summary: "The connection to Warden is not encrypted", Detail: detail})
	}

	// 5. More idle connections, on the transport NewConfig built.
	inner, ok := cfg.HttpClient.Transport.(*http.Transport)
	if !ok {
		return nil, fmt.Errorf("the HTTP transport is a %T, not an *http.Transport", cfg.HttpClient.Transport)
	}
	inner.MaxIdleConnsPerHost = maxIdleConnsPerHost

	// 6. What the transport does to every request: the logging round-tripper
	// and the retry rule, both set on cfg before the client exists, so the
	// Config every copy shares is never written after requests start.
	cfg.HttpClient.Transport = newLoggingTransport(inner)
	cfg.CheckRetry = retryReadsOnly
	if o.minRetryWait > 0 {
		cfg.MinRetryWait, cfg.MaxRetryWait = o.minRetryWait, o.maxRetryWait
	}

	// 7. The client, which reads no environment either.
	c, err := api.NewClientFromConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("building the Warden client: %w", err)
	}

	// 8. The base headers. The role comes after sign-in, since the session
	// may supply it.
	headers := make(http.Header)
	if s.UserAgent != "" {
		headers.Set("User-Agent", s.UserAgent)
	}
	if ns != "" {
		headers.Set(api.NamespaceHeaderName, ns)
	}
	c.SetHeaders(headers)

	timeout := ConnectTimeout
	if o.connectTimeout > 0 {
		timeout = o.connectTimeout
	}
	// WARDEN_CLIENT_TIMEOUT bounds each call; when it is shorter, it bounds
	// Connect's calls together too.
	if t := c.ClientTimeout(); t > 0 && t < timeout {
		timeout = t
	}
	return &Base{Client: c, Address: cfg.Address, Namespace: ns, Warnings: warnings, connectTimeout: timeout}, nil
}

// checkAddress refuses an address the provider can't use safely: one that is
// not http or https, has no host, or carries a user and password, which an
// error's URL would print.
func checkAddress(addr string) (*url.URL, error) {
	u, err := url.Parse(addr)
	if err != nil {
		return nil, &AddressError{Address: maskAddress(addr), Reason: "it is not a URL"}
	}
	if u.User != nil {
		return nil, &AddressError{
			Address: u.Redacted(),
			Reason:  "it carries a user and password, which error messages would print; remove them",
		}
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, &AddressError{Address: u.Redacted(), Reason: "only http and https addresses are supported"}
	}
	if u.Host == "" {
		return nil, &AddressError{Address: u.Redacted(), Reason: "it names no host"}
	}
	return u, nil
}

// maskAddress hides everything before an "@" in an address url.Parse
// refused, in case it held a password.
func maskAddress(addr string) string {
	if i := strings.LastIndex(addr, "@"); i >= 0 {
		if j := strings.Index(addr, "://"); j >= 0 && j < i {
			return addr[:j+3] + "xxxxx" + addr[i:]
		}
		return "xxxxx" + addr[i:]
	}
	return addr
}

// isLoopback reports whether host is this machine: "localhost" or a loopback
// IP address.
func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// resolveNamespace applies the namespace's precedence: the attribute, then
// WARDEN_NAMESPACE, then the root. "" and "/" name the root, so the
// attribute can say "root" when WARDEN_NAMESPACE is exported.
func resolveNamespace(attr *string) (string, error) {
	raw := os.Getenv(api.EnvWardenNamespace)
	if attr != nil {
		raw = *attr
	}
	return normalizeNamespace(raw)
}

// normalizeNamespace drops leading and trailing slashes, and refuses an
// empty segment, "." and "..". The server wants a whole namespace path and
// resolves no relative one.
func normalizeNamespace(raw string) (string, error) {
	ns := strings.Trim(strings.TrimSpace(raw), "/")
	if ns == "" {
		return "", nil
	}
	for _, seg := range strings.Split(ns, "/") {
		switch seg {
		case "":
			return "", &NamespaceError{Namespace: raw, Reason: "it has an empty segment"}
		case ".", "..":
			return "", &NamespaceError{Namespace: raw, Reason: `"." and ".." are not namespaces`}
		}
	}
	return ns, nil
}

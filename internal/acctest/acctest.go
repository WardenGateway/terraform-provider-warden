// Package acctest is the acceptance tests' harness: the provider served in
// the test process, the configuration header every test starts with, the
// checks that a Warden and a session are there, and sessions made up for
// the tests that need a broken one.
//
// The tests run against warden server -dev, signed in twice:
//
//	export WARDEN_ADDR=http://127.0.0.1:8400
//	export WARDEN_SESSION_DIR=$(mktemp -d)
//	export WARDEN_ACC_BEARER_SESSION_DIR=$(mktemp -d)
//	warden login -role=warden-admin
//	WARDEN_SESSION_DIR=$WARDEN_ACC_BEARER_SESSION_DIR warden login -path=oidc-bearer -role=warden-viewer
//	TF_ACC=1 go test ./internal/provider/ ./internal/acctest/ -v
package acctest

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/WardenGateway/terraform-provider-warden/internal/diags"
	"github.com/WardenGateway/terraform-provider-warden/internal/provider"
	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/stephnangue/warden/api"
	"github.com/stephnangue/warden/api/dpop"
	"github.com/stephnangue/warden/api/session"
)

// EnvBearerSessionDir names the session directory of the second sign-in, a
// bearer ticket granted warden-viewer only. The tests that need it skip when
// it is unset.
const EnvBearerSessionDir = "WARDEN_ACC_BEARER_SESSION_DIR"

// Header starts every test configuration: the required_providers block
// people really write. The harness matches the provider by its full address,
// so it serves wardengateway/warden (Main sees to it).
const Header = `terraform {
  required_providers {
    warden = {
      source = "wardengateway/warden"
    }
  }
}

`

// ProtoV6ProviderFactories serves the provider in the test process, so a
// test's t.Setenv reaches it.
var ProtoV6ProviderFactories = map[string]func() (tfprotov6.ProviderServer, error){
	"warden": providerserver.NewProtocol6WithError(provider.New("test")()),
}

// Main runs a package's tests. Without TF_ACC_PROVIDER_NAMESPACE the harness
// serves registry.terraform.io/hashicorp/warden, and Terraform would go to
// the registry for wardengateway/warden; Main sets it when it is unset, so a
// bare TF_ACC=1 go test works.
func Main(m *testing.M) {
	if os.Getenv("TF_ACC_PROVIDER_NAMESPACE") == "" {
		_ = os.Setenv("TF_ACC_PROVIDER_NAMESPACE", "wardengateway")
	}
	os.Exit(m.Run())
}

// Config is hcl after the Header.
func Config(hcl string) string {
	return Header + hcl
}

// Example is the configuration of examples/<path>, after the Header: the
// tests run the examples the docs show, so an example that stops working
// fails CI. path names the example's own file, data-source.tf, never its
// terraform.tf: two required_providers blocks are an error.
//
// The test runs the configuration in a directory of its own, so
// ${path.module} is replaced by the example's directory: a file() there
// reads the file beside the example, as it does when the example is run
// where it is.
func Example(t *testing.T, path string) string {
	t.Helper()
	file := ExamplePath(t, path)
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("reading the example: %v", err)
	}
	return Header + strings.ReplaceAll(string(b), "${path.module}", filepath.Dir(file))
}

// ExamplePath is the absolute path of examples/<path>: for a test's own
// configuration that reads a file of an example.
func ExamplePath(t *testing.T, path string) string {
	t.Helper()
	_, here, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("can't find the examples: no caller information")
	}
	return filepath.Join(filepath.Dir(here), "..", "..", "examples", path)
}

// ExampleIn is Example with a provider block for namespace in front, so the
// example runs in the test's own namespace and stays what the docs show,
// with no test plumbing in it.
func ExampleIn(t *testing.T, namespace, path string) string {
	t.Helper()
	return providerIn(namespace) + strings.TrimPrefix(Example(t, path), Header)
}

// ConfigIn is Config with a provider block for namespace in front: a
// test's own configuration, in the test's namespace.
func ConfigIn(namespace, hcl string) string {
	return providerIn(namespace) + hcl
}

func providerIn(namespace string) string {
	return Header + fmt.Sprintf("provider \"warden\" {\n  namespace = %q\n}\n\n", namespace)
}

// Gone is what CheckDestroy returns for a read of what: nil when err is
// Warden's own 404, an error when the object is still there or the read
// failed otherwise.
func Gone(what string, err error) error {
	if diags.NotFound(err) {
		return nil
	}
	if err == nil {
		return fmt.Errorf("%s still exists", what)
	}
	return fmt.Errorf("reading %s: %w", what, err)
}

const signInHelp = "the acceptance tests need warden server -dev and a warden login session:\n" +
	"  export WARDEN_ADDR=http://127.0.0.1:8400\n" +
	"  export WARDEN_SESSION_DIR=$(mktemp -d)\n" +
	"  warden login -role=warden-admin"

// SkipUnlessAcc skips the test without TF_ACC, as resource.Test does: the
// unit tests run without a server. A test that calls the server before
// resource.Test calls it first.
func SkipUnlessAcc(t *testing.T) {
	t.Helper()
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC is unset: an acceptance test")
	}
}

// Env is the variables' values now, for a test that changes them between two
// steps and sets them back.
func Env(names ...string) map[string]string {
	env := make(map[string]string, len(names))
	for _, name := range names {
		env[name] = os.Getenv(name)
	}
	return env
}

// PreCheckAddress fails the test when WARDEN_ADDR is unset. It is for the
// tests that point the provider at a session directory of their own.
func PreCheckAddress(t *testing.T) {
	t.Helper()
	if os.Getenv(api.EnvWardenAddress) == "" {
		t.Fatal("WARDEN_ADDR is unset; " + signInHelp)
	}
}

// PreCheckSession fails the test when WARDEN_ADDR is unset or there is no
// session for it, in WARDEN_NAMESPACE or a parent.
func PreCheckSession(t *testing.T) {
	t.Helper()
	PreCheckAddress(t)
	st, err := session.DefaultStore()
	if err != nil {
		t.Fatalf("reading the session store: %v", err)
	}
	s, err := st.Find(os.Getenv(api.EnvWardenAddress), os.Getenv(api.EnvWardenNamespace))
	if err != nil {
		t.Fatalf("reading the session store: %v", err)
	}
	if s == nil {
		t.Fatalf("no session for %s in %s; %s", os.Getenv(api.EnvWardenAddress), st.Dir, signInHelp)
	}
}

// BearerSessionDir is the second sign-in's session directory. The test
// skips, saying how to sign in, when there is none.
func BearerSessionDir(t *testing.T) string {
	t.Helper()
	dir := os.Getenv(EnvBearerSessionDir)
	if dir == "" {
		t.Skip(EnvBearerSessionDir + " is unset; sign in with a bearer ticket to run this test:\n" +
			"  export " + EnvBearerSessionDir + "=$(mktemp -d)\n" +
			"  WARDEN_SESSION_DIR=$" + EnvBearerSessionDir + " warden login -path=oidc-bearer -role=warden-viewer")
	}
	return dir
}

// Client is a client signed in as the provider would be, for CheckDestroy
// and changes made behind Terraform's back. It sends requests in the
// provider's namespace, under its role.
func Client(t *testing.T) *api.Client {
	t.Helper()
	return ClientIn(t, "")
}

// ClientIn is Client for namespace, relative to the provider's, as a
// resource's namespace attribute is: "" is the provider's own.
func ClientIn(t *testing.T, namespace string) *api.Client {
	t.Helper()
	c, err := signedIn(t).Client(namespace)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// signedIn signs in as the provider would, with the session the tests use.
func signedIn(t *testing.T) *wardenclient.Data {
	t.Helper()
	PreCheckSession(t)
	signIn := wardenclient.NewSessionSignIn()
	base, err := wardenclient.New(wardenclient.Settings{UserAgent: "terraform-provider-warden/acctest"}, signIn)
	if err != nil {
		t.Fatalf("building the client: %v", err)
	}
	data, _, err := wardenclient.Connect(t.Context(), base, signIn, "")
	if err != nil {
		t.Fatalf("signing in: %v", err)
	}
	return data
}

// SessionDir makes a session directory with a made-up session for
// WARDEN_ADDR, in WARDEN_NAMESPACE, whose ticket expires in left (negative:
// expired). The server never accepts the ticket: the tests use it for the
// sessions the provider refuses before sending a request.
func SessionDir(t *testing.T, left time.Duration) string {
	t.Helper()
	PreCheckAddress(t)
	dir := EmptySessionDir(t)
	addr, err := session.NormalizeAddr(os.Getenv(api.EnvWardenAddress))
	if err != nil {
		t.Fatal(err)
	}
	st := &session.Store{Dir: dir, KeysInFiles: true}
	s := &session.Session{
		Addr:      addr,
		Namespace: session.NormalizeNamespace(os.Getenv(api.EnvWardenNamespace)),
		Mount:     "auth/oidc/",
		Token:     "made-up-ticket",
		Role:      "warden-admin",
		ExpiresAt: time.Now().Add(left).Truncate(time.Second),
	}
	k, err := dpop.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.StoreKey(s, k); err != nil {
		t.Fatal(err)
	}
	if err := st.Save(s); err != nil {
		t.Fatal(err)
	}
	return dir
}

// EmptySessionDir makes a session directory with no session. A session
// directory must be its owner's alone.
func EmptySessionDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

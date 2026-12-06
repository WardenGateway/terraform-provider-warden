package acctest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/WardenGateway/terraform-provider-warden/internal/wardenapi"
	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
	"github.com/stephnangue/warden/api"
)

// EnvJWTDir names a directory that keeps every JWT the tests sign, and the
// fake runner's request tokens, for CI's check that none is in the log.
const EnvJWTDir = "WARDEN_ACC_JWT_DIR"

// What JWTNamespace sets up, and the claims a JWT from JWTIssuer.Sign has.
const (
	JWTRole    = "tf-acc"
	JWTSubject = "repo:acme@1234/infra@5678:environment:production"

	jwtIssuerURL = "https://ci.example.com"
	jwtAudience  = "warden"
	jwtGroup     = "pipelines"
)

// JWTIssuer signs JWTs as a pipeline's platform does, with a key of the
// test's own.
type JWTIssuer struct {
	key *ecdsa.PrivateKey
}

// NewJWTIssuer makes an issuer with a new key.
func NewJWTIssuer(t *testing.T) *JWTIssuer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &JWTIssuer{key: key}
}

// PublicKey is the issuer's public key in PEM, as jwt_validation_pubkeys
// takes it.
func (i *JWTIssuer) PublicKey(t *testing.T) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(&i.key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// KeySet is the issuer's public key as a JWKS, as jwks_url serves it.
func (i *JWTIssuer) KeySet(t *testing.T) []byte {
	t.Helper()
	point, err := i.key.PublicKey.Bytes() // 0x04, then x and y
	if err != nil {
		t.Error(err)
		return nil
	}
	enc := base64.RawURLEncoding
	return fmt.Appendf(nil, `{"keys":[{"kty":"EC","crv":"P-256","alg":"ES256","use":"sig","kid":"1","x":%q,"y":%q}]}`,
		enc.EncodeToString(point[1:33]), enc.EncodeToString(point[33:]))
}

// Sign returns a JWT that the mount of JWTNamespace admits for an hour and
// whose role its group grants. claims adds to its claims, or replaces them.
func (i *JWTIssuer) Sign(t *testing.T, claims map[string]any) string {
	t.Helper()
	now := time.Now()
	all := map[string]any{
		"iss": jwtIssuerURL, "aud": jwtAudience, "sub": JWTSubject, "generation": "1",
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
	}
	for k, v := range claims {
		all[k] = v
	}
	payload, err := json.Marshal(all)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding
	signed := enc.EncodeToString([]byte(`{"alg":"ES256","typ":"JWT"}`)) + "." + enc.EncodeToString(payload)
	digest := sha256.Sum256([]byte(signed))
	r, s, err := ecdsa.Sign(rand.Reader, i.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	token := signed + "." + enc.EncodeToString(sig)

	keepSecret(t, token)
	return token
}

// keepSecret keeps secret in EnvJWTDir, when it is set.
func keepSecret(t *testing.T, secret string) {
	t.Helper()
	dir := os.Getenv(EnvJWTDir)
	if dir == "" {
		return
	}
	f, err := os.CreateTemp(dir, "*.jwt")
	if err != nil {
		t.Fatalf("%s: %v", EnvJWTDir, err)
	}
	defer f.Close()
	if _, err := f.WriteString(secret); err != nil {
		t.Fatalf("%s: %v", EnvJWTDir, err)
	}
}

// ActionsRunner is the token service of an Actions runner, as a job that may
// request an ID token sees it.
type ActionsRunner struct {
	// Env is what the runner sets in the job's environment.
	Env map[string]string

	mu       sync.Mutex
	claims   map[string]any
	requests int
	last     time.Time
}

// NewActionsRunner starts one that gives issuer's JWTs, each valid for life
// and for the audience it is asked for.
func NewActionsRunner(t *testing.T, issuer *JWTIssuer, life time.Duration) *ActionsRunner {
	t.Helper()
	requestToken := "runner-" + rand.Text()
	keepSecret(t, requestToken)
	r := &ActionsRunner{claims: map[string]any{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.requests++
		if req.Header.Get("Authorization") != "Bearer "+requestToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		r.last = time.Now()
		claims := maps.Clone(r.claims)
		claims["aud"] = req.URL.Query().Get("audience")
		claims["exp"] = r.last.Add(life).Unix()
		_ = json.NewEncoder(w).Encode(map[string]any{"count": 1, "value": issuer.Sign(t, claims)})
	}))
	t.Cleanup(srv.Close)
	r.Env = map[string]string{
		wardenclient.EnvActionsRequestURL:   srv.URL + "/?api-version=2.0",
		wardenclient.EnvActionsRequestToken: requestToken,
	}
	return r
}

// SetClaims adds claims to the JWTs it gives from now on, and returns when it
// gave the last one.
func (r *ActionsRunner) SetClaims(claims map[string]any) time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	maps.Copy(r.claims, claims)
	return r.last
}

// Requests is how many requests it received.
func (r *ActionsRunner) Requests() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.requests
}

// TokenFile writes token to a new file and returns its path.
func TokenFile(t *testing.T, token string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "warden-token")
	if err := os.WriteFile(p, []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// JWTNamespace is Namespace, ready for a pipeline: the auth mount auth/ci/
// admits issuer's JWTs, the namespace's auto_auth_path names it, and a
// virtual group grants JWTRole, which may do anything there, to a JWT whose
// generation claim is "1".
func JWTNamespace(t *testing.T, issuer *JWTIssuer) string {
	t.Helper()
	ns := Namespace(t)
	c := ClientIn(t, ns)
	JWTMount(t, c, issuer, "ci", nil)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("setting up namespace %s: %v", ns, err)
		}
	}
	autoAuthPath := "auth/ci/"
	_, err := c.Sys().WriteIdentityConfigWithContext(t.Context(), &api.IdentityConfigInput{AutoAuthPath: &autoAuthPath})
	must(err)
	must(c.Sys().PutPolicyWithContext(t.Context(), JWTRole,
		`path "*" { capabilities = ["create", "read", "update", "delete", "list", "sudo"] }`))
	_, err = c.Sys().CreateRoleWithContext(t.Context(), JWTRole, &api.RoleInput{Policies: []string{JWTRole}})
	must(err)
	_, err = c.Sys().CreateGroupWithContext(t.Context(), jwtGroup, jwtGroupInput("1"))
	must(err)
	return ns
}

// JWTMount enables the auth mount auth/<path>/ of type jwt, which admits
// issuer's JWTs. config adds to its settings, or replaces them.
func JWTMount(t *testing.T, c *api.Client, issuer *JWTIssuer, path string, config map[string]any) {
	t.Helper()
	if err := c.Sys().EnableAuthWithContext(t.Context(), path, &api.AuthMountInput{Type: "jwt"}); err != nil {
		t.Fatalf("enabling auth/%s/: %v", path, err)
	}
	all := map[string]any{
		"jwt_validation_pubkeys": []string{issuer.PublicKey(t)},
		"bound_issuer":           jwtIssuerURL,
		"bound_audiences":        []string{jwtAudience},
		"entity_kind":            "agent",
		"user_claim":             "sub",
		"facts":                  map[string]string{"generation": "gen"},
	}
	for k, v := range config {
		all[k] = v
	}
	if _, err := wardenapi.WritePath(t.Context(), c, "auth/"+path+"/config", all); err != nil {
		t.Fatalf("configuring auth/%s/: %v", path, err)
	}
}

// GrantGeneration makes JWTNamespace's group grant JWTRole to the JWTs whose
// generation claim is generation, and to no other.
func GrantGeneration(t *testing.T, c *api.Client, generation string) error {
	_, err := c.Sys().UpdateGroupWithContext(t.Context(), jwtGroup, jwtGroupInput(generation))
	return err
}

func jwtGroupInput(generation string) *api.GroupInput {
	return &api.GroupInput{
		Type:  "virtual",
		Roles: []string{JWTRole},
		Rules: []map[string][]string{{"mount": {"auth/ci/"}, "gen": {generation}}},
	}
}

// ConfigJWT is hcl after a provider block for namespace, with attrs added to
// it: `jwt = {}`, and what else the test needs.
func ConfigJWT(namespace, attrs, hcl string) string {
	return Header + fmt.Sprintf("provider \"warden\" {\n  namespace = %q\n  %s\n}\n\n", namespace, attrs) + hcl
}

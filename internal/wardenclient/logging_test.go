package wardenclient_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
	"github.com/hashicorp/terraform-plugin-log/tflogtest"
	"github.com/stephnangue/warden/api"
)

// Nothing secret reaches the log, at TRACE: not the ticket, the proof, a
// bearer token, a body either way, a query value, or a response header.
func TestLogging_NeverLogsCredentials(t *testing.T) {
	canaries := []string{
		"TICKET-CANARY", "PROOF-CANARY", "JWT-CANARY", "BODY-CANARY",
		"QUERY-CANARY", "RESPONSE-CANARY", "HEADER-CANARY",
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Secret", "HEADER-CANARY")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"secret":"RESPONSE-CANARY"}}`))
	}))
	t.Cleanup(srv.Close)

	var out bytes.Buffer
	ctx := tflogtest.RootLogger(t.Context(), &out)

	b := newFastBase(t, srv.URL)
	b.Client.SetToken("TICKET-CANARY")
	b.Client.SetRole("deployer")
	b.Client.SetRequestSigner(func(req *http.Request) error {
		req.Header.Set("DPoP", "PROOF-CANARY")
		req.Header.Set("Authorization", "Bearer JWT-CANARY")
		return nil
	})

	write := b.Client.NewRequest(http.MethodPost, "/v1/sys/policies/acl/x")
	write.Params.Set("secret", "QUERY-CANARY")
	if err := write.SetJSONBody(map[string]string{"policy": "BODY-CANARY"}); err != nil {
		t.Fatal(err)
	}
	read := b.Client.NewRequest(http.MethodGet, readPath)
	read.Params.Set("list", "QUERY-CANARY")
	for _, req := range []*api.Request{write, read} {
		resp, err := b.Client.RawRequestWithContext(ctx, req)
		if err != nil {
			t.Fatalf("%s %s: %v", req.Method, req.URL.Path, err)
		}
		_ = resp.Body.Close()
	}

	// A transport error, whose *url.Error would print the URL with its query.
	dead := newFastBase(t, closedPort(t))
	failed := dead.Client.NewRequest(http.MethodGet, readPath)
	failed.Params.Set("token", "QUERY-CANARY")
	if resp, err := dead.Client.RawRequestWithContext(ctx, failed); err == nil {
		_ = resp.Body.Close()
		t.Fatal("request to a closed port succeeded")
	}

	logs := out.String()
	for _, want := range []string{`"Warden request"`, `"Warden request failed"`, "/v1/sys/policies/acl/x", `"query_keys":["secret"]`, `"role":"deployer"`, `"status":200`} {
		if !strings.Contains(logs, want) {
			t.Errorf("the log lacks %s:\n%s", want, logs)
		}
	}
	for _, canary := range canaries {
		if strings.Contains(logs, canary) {
			t.Errorf("the log holds %s:\n%s", canary, logs)
		}
	}
}

// The jwt sign-in's own log lines and its requests, at TRACE, through a
// token that is replaced and a replacement that can't be read: the token's
// source and its auth namespace are logged, and no part of a token.
func TestLogging_JWTSignIn(t *testing.T) {
	cleanEnv(t)
	clock := newTestClock()
	first := newJWT(t, "FIRST-CANARY", clock.Now().Add(2*time.Minute))
	second := newJWT(t, "SECOND-CANARY", clock.Now().Add(time.Hour))
	path := tokenFile(t, first)
	f := jwtWarden(t, "team-a", first, second)
	f.answer(readPathJWT, http.StatusOK, map[string]any{"data": map[string]any{}})

	var out bytes.Buffer
	ctx := tflogtest.RootLogger(t.Context(), &out)
	ns := "team-a"
	signIn := wardenclient.NewJWTSignIn(wardenclient.JWTConfig{TokenFile: path}, wardenclient.WithClock(clock.Now))
	b, err := wardenclient.New(wardenclient.Settings{Address: f.URL(), Namespace: &ns}, signIn)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, _, err := wardenclient.Connect(ctx, b, signIn, pipelineRole); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	const notAJWT = "NOT-A-JWT-CANARY"
	for _, tok := range []string{second, notAJWT} {
		writeToken(t, path, tok)
		clock.Advance(time.Second)
		resp, err := b.Client.RawRequestWithContext(ctx, b.Client.NewRequest(http.MethodGet, readPathJWT))
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		_ = resp.Body.Close()
	}

	logs := out.String()
	for _, want := range []string{
		`"auth_namespace":"team-a"`, `"source":"` + path + `"`, `"Signing in with a JWT"`,
		`"Read a newer JWT"`, `"No newer JWT was read; the current one is used while it is valid"`,
	} {
		if !strings.Contains(logs, want) {
			t.Errorf("the log lacks %s:\n%s", want, logs)
		}
	}
	secrets := []string{notAJWT}
	for _, tok := range []string{first, second} {
		parts := strings.Split(tok, ".")
		secrets = append(secrets, tok, parts[1], parts[2])
	}
	for _, secret := range secrets {
		if strings.Contains(logs, secret) {
			t.Errorf("the log holds a part of a token, %q:\n%s", secret, logs)
		}
	}
}

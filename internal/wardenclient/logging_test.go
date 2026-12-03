package wardenclient_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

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

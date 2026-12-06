package wardenclient

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/hashicorp/terraform-plugin-log/tflog"
	"github.com/stephnangue/warden/api"
)

// loggedHeaders are the only request headers ever logged. The list is an
// allow-list: a header added later is not logged until it is added here, so
// the ticket (X-Warden-Token), the proof (DPoP) and the JWT (Authorization)
// stay out of the log at every level.
var loggedHeaders = []struct{ header, field string }{
	{api.NamespaceHeaderName, "namespace"},
	{api.AuthNamespaceHeaderName, "auth_namespace"},
	{api.RoleHeaderName, "role"},
	{api.RequestHeaderName, "request_id"},
}

// loggingTransport logs one DEBUG line per attempt through tflog, on the
// request's context. It logs the method, the path, the query's keys, the
// status, the duration and the allow-listed headers: never a body, at any
// level, since a write's body holds write-only secrets. It reads the request
// and never changes it.
type loggingTransport struct {
	inner http.RoundTripper
}

func newLoggingTransport(inner http.RoundTripper) *loggingTransport {
	return &loggingTransport{inner: inner}
}

func (t *loggingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	start := time.Now()
	resp, err := t.inner.RoundTrip(req)

	fields := map[string]any{
		"method":      req.Method,
		"path":        req.URL.Path,
		"duration_ms": time.Since(start).Milliseconds(),
	}
	if keys := queryKeys(req.URL); len(keys) > 0 {
		fields["query_keys"] = keys
	}
	for _, h := range loggedHeaders {
		if v := req.Header.Get(h.header); v != "" {
			fields[h.field] = v
		}
	}

	if err != nil {
		fields["error"] = transportErrorText(err)
		tflog.Debug(req.Context(), "Warden request failed", fields)
		return resp, err
	}
	fields["status"] = resp.StatusCode
	tflog.Debug(req.Context(), "Warden request", fields)
	return resp, nil
}

// CloseIdleConnections passes the call on to the inner transport.
// retryablehttp calls it on the http.Client after an error, and http.Client
// passes it on only when the round-tripper has the method.
func (t *loggingTransport) CloseIdleConnections() {
	if c, ok := t.inner.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

// queryKeys returns the query's keys, sorted, and never its values.
func queryKeys(u *url.URL) []string {
	q := u.Query()
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// transportErrorText is err without the URL a *url.Error would print with
// its query values.
func transportErrorText(err error) string {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return urlErr.Err.Error()
	}
	return err.Error()
}

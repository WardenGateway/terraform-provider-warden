package wardenclient

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"github.com/stephnangue/warden/api"
)

type noRetryKey struct{}

// NoRetry marks ctx so a request made with it is sent once, even a GET. It is
// the one opt-out, for a read that has an effect: reading credentials from a
// provider mount mints them, and a second attempt would mint twice.
func NoRetry(ctx context.Context) context.Context {
	return context.WithValue(ctx, noRetryKey{}, true)
}

// retryReadsOnly is the client's CheckRetry. It retries GET and HEAD as the
// api's policy does, and sends every other request once: a write that may
// have reached the server is never sent again. A write that fails surfaces as
// an error, and the person applies again.
//
// It is a pure function, safe on the Config every copy of the client shares.
func retryReadsOnly(ctx context.Context, resp *http.Response, err error) (bool, error) {
	if noRetry, _ := ctx.Value(noRetryKey{}).(bool); noRetry {
		return false, nil
	}
	switch requestMethod(resp, err) {
	case http.MethodGet, http.MethodHead:
		return api.DefaultRetryPolicy(ctx, resp, err)
	default:
		return false, nil
	}
}

// requestMethod is the method of the request behind resp or err: the
// response's request when there is a response, else the *url.Error's Op that
// http.Client.Do returns, which is the method in title case ("Get", "Post").
// It returns "" when neither says, and "" is never retried: the policy fails
// closed.
func requestMethod(resp *http.Response, err error) string {
	if resp != nil && resp.Request != nil {
		return resp.Request.Method
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		switch urlErr.Op {
		case "Get":
			return http.MethodGet
		case "Head":
			return http.MethodHead
		}
	}
	return ""
}

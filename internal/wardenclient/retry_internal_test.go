package wardenclient

import (
	"errors"
	"net"
	"net/http"
	"net/url"
	"testing"
)

// The policy fails closed: with no response and no *url.Error, it can't tell
// a read from a write, so it doesn't retry.
func TestRetryReadsOnly_FailsClosed(t *testing.T) {
	retry, err := retryReadsOnly(t.Context(), nil, errors.New("something failed"))
	if retry || err != nil {
		t.Errorf("retryReadsOnly = %v, %v; want false, nil", retry, err)
	}
}

// Pins the format the policy relies on: http.Client.Do returns a *url.Error
// whose Op is the method in title case. A Go release that changed it would
// fail here, and until then only cost retries.
func TestURLErrorOp(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := "http://" + l.Addr().String()
	_ = l.Close()

	for method, want := range map[string]string{
		http.MethodGet:  http.MethodGet,
		http.MethodHead: http.MethodHead,
		http.MethodPost: "",
		http.MethodPut:  "",
	} {
		req, err := http.NewRequestWithContext(t.Context(), method, addr, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, doErr := http.DefaultClient.Do(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		var urlErr *url.Error
		if !errors.As(doErr, &urlErr) {
			t.Fatalf("%s: err = %v, want a *url.Error", method, doErr)
		}
		if got := requestMethod(nil, doErr); got != want {
			t.Errorf("%s: requestMethod = %q (Op %q), want %q", method, got, urlErr.Op, want)
		}
	}
}

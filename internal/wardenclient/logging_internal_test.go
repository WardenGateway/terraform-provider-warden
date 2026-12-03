package wardenclient

import (
	"net/http"
	"testing"
)

type closingTransport struct {
	http.RoundTripper
	closed int
}

func (c *closingTransport) CloseIdleConnections() { c.closed++ }

// retryablehttp closes idle connections after an error through the
// http.Client, which reaches the transport only if the round-tripper passes
// the call on.
func TestLoggingTransport_ForwardsCloseIdleConnections(t *testing.T) {
	inner := &closingTransport{}
	client := &http.Client{Transport: newLoggingTransport(inner)}

	client.CloseIdleConnections()
	if inner.closed != 1 {
		t.Errorf("inner CloseIdleConnections called %d times, want 1", inner.closed)
	}
}

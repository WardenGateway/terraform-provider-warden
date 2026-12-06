package wardenclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-log/tflog"
)

// EnvActionsAudience makes jwt = {} request the job's ID token from the
// Actions runner, for the audience it holds. It has no default: the
// platform's own is shared by every service that takes it, and a mount bound
// to it would admit a token made for any of them.
const EnvActionsAudience = "WARDEN_ACTIONS_ID_TOKEN_AUDIENCE"

// The runner sets these in a job that may request an ID token. They say
// where the process runs, not what the person wants: alone, they turn
// nothing on.
const (
	EnvActionsRequestURL   = "ACTIONS_ID_TOKEN_REQUEST_URL"
	EnvActionsRequestToken = "ACTIONS_ID_TOKEN_REQUEST_TOKEN"
)

const (
	actionsAttempts = 3
	actionsTimeout  = 5 * time.Second
	actionsBackoff  = 500 * time.Millisecond
	// actionsRetry is how long a request that failed is not made again.
	actionsRetry = 5 * time.Second
)

// actionsAudience is EnvActionsAudience's value. "" is unset.
func actionsAudience() string { return strings.TrimSpace(os.Getenv(EnvActionsAudience)) }

// actionsSource requests the job's ID token from the token service of
// GitHub Actions, or of Forgejo Actions, which speaks its protocol. GitHub's
// token lives for minutes, so it is requested again before it expires.
type actionsSource struct {
	audience  string
	userAgent string
	client    *http.Client
	backoff   time.Duration
}

func newActionsSource(audience, userAgent string) *actionsSource {
	// A transport of its own: the system's CA roots and the standard proxy
	// variables. WARDEN_CACERT is about Warden's certificate. Requests are
	// minutes apart, so no connection is kept.
	transport := &http.Transport{Proxy: http.ProxyFromEnvironment, DisableKeepAlives: true}
	return &actionsSource{
		audience:  audience,
		userAgent: userAgent,
		client: &http.Client{
			Transport: transport,
			Timeout:   actionsTimeout,
			// The request token goes to the address the runner gave only.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		backoff: actionsBackoff,
	}
}

// source names the token service by its host, never by its whole URL.
func (s *actionsSource) source() TokenSource {
	src := TokenSource{Kind: TokenActions}
	if u, err := actionsURL(); err == nil {
		src.Name = u.Host
	}
	return src
}

func (*actionsSource) rule() refreshRule { return refreshRule{nearExpiry: true, retry: actionsRetry} }

// read requests a token: three attempts at most, under 17 seconds in all,
// since the cache's mutex is held meanwhile. No error holds the request
// token, the URL's query or the answer's body.
func (s *actionsSource) read(ctx context.Context) (string, error) {
	u, err := actionsURL()
	if err != nil {
		return "", err
	}
	requestToken := strings.TrimSpace(os.Getenv(EnvActionsRequestToken))
	if requestToken == "" {
		return "", &JWTError{Kind: JWTActionsUnset, Source: s.source(), Variable: EnvActionsRequestToken}
	}
	// Added to the query as it is: the rest is the runner's.
	if u.RawQuery != "" {
		u.RawQuery += "&"
	}
	u.RawQuery += "audience=" + url.QueryEscape(s.audience)

	for attempt := 1; ; attempt++ {
		value, again, failed := s.request(ctx, u, requestToken)
		if failed == nil {
			return value, nil
		}
		failed.Attempts = attempt
		if !again || attempt == actionsAttempts || !sleep(ctx, s.backoff*time.Duration(attempt)) {
			return "", failed
		}
	}
}

// request is one attempt. again says whether another may do better.
func (s *actionsSource) request(ctx context.Context, u *url.URL, requestToken string) (value string, again bool, failed *JWTError) {
	fail := func(status int, err error) *JWTError {
		return &JWTError{Kind: JWTActionsFailed, Source: s.source(), Status: status, Err: err}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", false, &JWTError{Kind: JWTActionsAddress, Source: s.source()}
	}
	req.Header.Set("Authorization", "Bearer "+requestToken)
	req.Header.Set("Accept", "application/json")
	if s.userAgent != "" {
		req.Header.Set("User-Agent", s.userAgent)
	}

	start := time.Now()
	fields := map[string]any{"host": u.Host, "audience": s.audience}
	resp, err := s.client.Do(req)
	fields["duration_ms"] = time.Since(start).Milliseconds()
	if err != nil {
		err = actionsTransportError(err)
		fields["error"] = err.Error()
		tflog.Debug(ctx, "ID token request failed", fields)
		return "", ctx.Err() == nil, fail(0, err)
	}
	defer resp.Body.Close()
	fields["status"] = resp.StatusCode
	tflog.Debug(ctx, "ID token request", fields)

	if resp.StatusCode != http.StatusOK {
		again := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
		return "", again, fail(resp.StatusCode, nil)
	}
	// The token, and the little JSON around it.
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2*MaxTokenSize))
	if err != nil {
		return "", ctx.Err() == nil, fail(0, actionsTransportError(err))
	}
	var answer struct {
		Value string `json:"value"`
	}
	// A decoding error can quote the body: it is dropped.
	if json.Unmarshal(body, &answer) != nil || strings.TrimSpace(answer.Value) == "" {
		return "", false, &JWTError{Kind: JWTMalformed, Source: s.source(), Reason: "its answer has no value"}
	}
	return answer.Value, false, nil
}

// actionsURL is the runner's address. It carries the request token, so it is
// https; http is for a token service on this machine. The error never prints
// it.
func actionsURL() (*url.URL, error) {
	raw := strings.TrimSpace(os.Getenv(EnvActionsRequestURL))
	if raw == "" {
		return nil, &JWTError{Kind: JWTActionsUnset, Source: TokenSource{Kind: TokenActions}, Variable: EnvActionsRequestURL}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || (u.Scheme != "https" && (u.Scheme != "http" || !isLoopback(u.Hostname()))) {
		return nil, &JWTError{Kind: JWTActionsAddress, Source: TokenSource{Kind: TokenActions}}
	}
	return u, nil
}

// actionsTransportError is err without the URL a *url.Error prints.
func actionsTransportError(err error) error {
	var timeout interface{ Timeout() bool }
	if errors.As(err, &timeout) && timeout.Timeout() {
		return fmt.Errorf("no answer in %d seconds", int(actionsTimeout.Seconds()))
	}
	return errors.New(transportErrorText(err))
}

// sleep waits for d. false when ctx ended first.
func sleep(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

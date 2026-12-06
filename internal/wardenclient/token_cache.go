package wardenclient

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/hashicorp/terraform-plugin-log/tflog"
)

// renewMargin is the most of a token's life that may be left when a source
// that renews tokens is asked for a new one. A token that lives less than
// three margins is renewed with a third of its life left.
const renewMargin = time.Minute

// tokenCache holds the token a JWT sign-in presents: the freshest valid
// token its source gave. The signer asks it before every attempt of every
// request, ten at once, so one mutex guards it. The mutex is held across
// the source's I/O: whoever finds the copy stale asks the source, and the
// others wait, then find the copy fresh. One read, however many wait.
//
// It is the one state the provider changes after Configure.
type tokenCache struct {
	src tokenSource
	now func() time.Time

	mu sync.Mutex
	// token is the copy, never nil.
	token *Token
	// gotAt is when the copy arrived.
	gotAt time.Time
	// askedAt is when the source was last asked, whatever it answered.
	askedAt time.Time
	// lastErr is the last ask's error, nil when it answered with a token.
	lastErr error
}

// newTokenCache reads src's token for the first time, at Configure. Any
// failure is an error, an expired token included. now is the clock: nil is
// time.Now.
func newTokenCache(ctx context.Context, src tokenSource, now func() time.Time) (*tokenCache, error) {
	if now == nil {
		now = time.Now
	}
	at := now()
	tok, err := readToken(ctx, src, at)
	if err != nil {
		return nil, err
	}
	return &tokenCache{src: src, now: now, token: tok, gotAt: at, askedAt: at}, nil
}

// first returns the copy, for Configure: its claims name the caller in
// Configure's messages.
func (c *tokenCache) first() *Token {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.token
}

// current returns the token to send now: the copy, after asking the source
// for a newer one when the copy is stale. A copy that has expired by this
// machine's clock is never returned. The error is then a *JWTError of kind
// JWTExpiredDuringRun, and the request is not sent.
func (c *tokenCache) current(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if c.stale(now) {
		c.renew(ctx, now)
	}
	if c.token.Expired(now) {
		return "", &JWTError{
			Kind:      JWTExpiredDuringRun,
			Source:    c.src.source(),
			ExpiresAt: c.token.claims.ExpiresAt,
			Now:       now,
			Err:       c.lastErr,
		}
	}
	return c.token.raw, nil
}

// stale says whether to ask the source again at now. c.mu is held.
func (c *tokenCache) stale(now time.Time) bool {
	r := c.src.rule()
	since := now.Sub(c.askedAt)
	if c.lastErr != nil && since < r.retry {
		return false
	}
	if r.every > 0 && since >= r.every {
		return true
	}
	if r.nearExpiry {
		exp := c.token.claims.ExpiresAt
		if exp.IsZero() {
			return false
		}
		margin := min(renewMargin, exp.Sub(c.gotAt)/3)
		return exp.Sub(now) < margin
	}
	return false
}

// renew asks the source once. A token that parses and has not expired
// replaces the copy. Anything else (a file caught half-written, a source
// that fails) is logged without the token, and the copy is kept. c.mu is
// held.
func (c *tokenCache) renew(ctx context.Context, now time.Time) {
	// A request that Terraform cancels must not fail the read for the
	// others waiting on it: the read keeps the context's logger, not its
	// cancellation.
	tok, err := readToken(context.WithoutCancel(ctx), c.src, now)
	c.askedAt = now
	if err != nil {
		c.lastErr = err
		tflog.Warn(ctx, "No newer JWT was read; the current one is used while it is valid", map[string]any{
			"source": c.src.source().String(),
			"error":  err.Error(),
		})
		return
	}
	c.lastErr = nil
	if tok.raw == c.token.raw {
		return
	}
	c.token, c.gotAt = tok, now
	fields := map[string]any{"source": c.src.source().String()}
	if exp := tok.claims.ExpiresAt; !exp.IsZero() {
		fields["expires_at"] = exp.Format(time.RFC3339)
	}
	tflog.Debug(ctx, "Read a newer JWT", fields)
}

// readToken asks src once: a token that parses and has not expired at now.
// Its error is a *JWTError naming the source.
func readToken(ctx context.Context, src tokenSource, now time.Time) (*Token, error) {
	value, err := src.read(ctx)
	if err != nil {
		return nil, err
	}
	tok, err := ParseJWT(value)
	if err != nil {
		var jwtErr *JWTError
		if errors.As(err, &jwtErr) {
			jwtErr.Source = src.source()
		}
		return nil, err
	}
	if tok.Expired(now) {
		return nil, &JWTError{Kind: JWTExpired, Source: src.source(), ExpiresAt: tok.claims.ExpiresAt, Now: now}
	}
	return tok, nil
}

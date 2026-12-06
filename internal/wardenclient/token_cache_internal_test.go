package wardenclient

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// t0 is when every test's clock starts.
var t0 = time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)

// fakeClock is a clock a test moves by hand, so no test sleeps.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{now: t0} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// fakeSource is a token source a test controls: what it answers, the
// refresh rule, and how many times it was asked.
type fakeSource struct {
	mu    sync.Mutex
	value string
	err   error
	r     refreshRule
	reads atomic.Int32
	// ctxErr records the context's error at the last read.
	ctxErr error
	// slow, when set, runs during each read: a source that takes its time.
	slow func()
}

func (s *fakeSource) source() TokenSource {
	return TokenSource{Kind: TokenFile, Name: "/run/fake/token", Attr: "jwt.token_file"}
}

func (s *fakeSource) rule() refreshRule { return s.r }

func (s *fakeSource) read(ctx context.Context) (string, error) {
	s.reads.Add(1)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ctxErr = ctx.Err()
	if s.slow != nil {
		s.slow()
	}
	if s.err != nil {
		return "", &JWTError{Kind: JWTFileUnreadable, Source: s.source(), Err: s.err}
	}
	return s.value, nil
}

func (s *fakeSource) set(value string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.value, s.err = value, err
}

// tokenFor returns a JWT that expires at exp, with sub naming it.
func tokenFor(t *testing.T, sub string, exp time.Time) string {
	t.Helper()
	return makeJWT(t, map[string]any{"sub": sub, "iat": t0.Unix(), "exp": exp.Unix()})
}

func mustCache(t *testing.T, src tokenSource, clock *fakeClock) *tokenCache {
	t.Helper()
	c, err := newTokenCache(t.Context(), src, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func mustCurrent(t *testing.T, c *tokenCache) string {
	t.Helper()
	got, err := c.current(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestTokenCache_StaleAfterOneSecond(t *testing.T) {
	clock := newFakeClock()
	first := tokenFor(t, "first", t0.Add(time.Hour))
	src := &fakeSource{value: first, r: refreshRule{every: time.Second, retry: time.Second}}
	c := mustCache(t, src, clock)

	clock.Advance(999 * time.Millisecond)
	mustCurrent(t, c)
	if n := src.reads.Load(); n != 1 {
		t.Fatalf("reads = %d before 1 second, want 1 (the first)", n)
	}

	second := tokenFor(t, "second", t0.Add(time.Hour))
	src.set(second, nil)
	clock.Advance(time.Millisecond)
	if got := mustCurrent(t, c); got != second {
		t.Errorf("after 1 second the newer token is not used")
	}
	if n := src.reads.Load(); n != 2 {
		t.Errorf("reads = %d, want 2", n)
	}
}

func TestTokenCache_FileReplaced(t *testing.T) {
	clock := newFakeClock()
	path := filepath.Join(t.TempDir(), "token")
	first := tokenFor(t, "first", t0.Add(10*time.Minute))
	writeFile(t, path, first+"\n")
	c := mustCache(t, newFileSource(path), clock)

	// The kubelet swaps the projected file: a new token, a new expiry.
	second := tokenFor(t, "second", t0.Add(time.Hour))
	writeFile(t, path, second)
	clock.Advance(time.Second)
	if got := mustCurrent(t, c); got != second {
		t.Errorf("the rewritten file is not followed")
	}

	// The first token's expiry passes, and the second is still valid.
	clock.Advance(15 * time.Minute)
	if got := mustCurrent(t, c); got != second {
		t.Errorf("the newer token is not kept")
	}
}

func TestTokenCache_HalfWrittenFileKeepsTheCopy(t *testing.T) {
	clock := newFakeClock()
	path := filepath.Join(t.TempDir(), "token")
	first := tokenFor(t, "first", t0.Add(time.Hour))
	writeFile(t, path, first)
	c := mustCache(t, newFileSource(path), clock)

	// A writer caught half-way: the file holds the start of a token.
	writeFile(t, path, first[:12])
	clock.Advance(time.Second)
	if got := mustCurrent(t, c); got != first {
		t.Fatalf("a half-written file replaced the valid copy")
	}
	var jwtErr *JWTError
	if !errors.As(c.lastErr, &jwtErr) || jwtErr.Kind != JWTMalformed {
		t.Errorf("lastErr = %v, want a JWTMalformed", c.lastErr)
	}

	// The writer finishes. The file is read again a second after the
	// failed read, not before.
	second := tokenFor(t, "second", t0.Add(2*time.Hour))
	writeFile(t, path, second)
	clock.Advance(500 * time.Millisecond)
	if got := mustCurrent(t, c); got != first {
		t.Errorf("the file was read again within a second of the failed read")
	}
	clock.Advance(500 * time.Millisecond)
	if got := mustCurrent(t, c); got != second {
		t.Errorf("the file was not read again a second after the failed read")
	}
}

func TestTokenCache_ExpiredDuringRun(t *testing.T) {
	t.Run("the file still holds it", func(t *testing.T) {
		clock := newFakeClock()
		path := filepath.Join(t.TempDir(), "token")
		exp := t0.Add(5 * time.Minute)
		raw := tokenFor(t, "only", exp)
		writeFile(t, path, raw)
		c := mustCache(t, newFileSource(path), clock)

		clock.Advance(5 * time.Minute)
		got, err := c.current(t.Context())
		var jwtErr *JWTError
		if !errors.As(err, &jwtErr) || jwtErr.Kind != JWTExpiredDuringRun {
			t.Fatalf("err = %v, want a JWTExpiredDuringRun", err)
		}
		if got != "" {
			t.Errorf("an expired token was returned")
		}
		if !jwtErr.ExpiresAt.Equal(exp) || !jwtErr.Now.Equal(exp) || jwtErr.Source.Name != path {
			t.Errorf("error = %+v", jwtErr)
		}
		// The file was read again, and still holds the expired token.
		var last *JWTError
		if !errors.As(jwtErr.Err, &last) || last.Kind != JWTExpired {
			t.Errorf("Err = %v, want the read's JWTExpired", jwtErr.Err)
		}
		if strings.Contains(err.Error(), raw) {
			t.Errorf("the error prints the token")
		}
	})

	t.Run("a variable", func(t *testing.T) {
		clock := newFakeClock()
		t.Setenv("TFC_WORKLOAD_IDENTITY_TOKEN", tokenFor(t, "run", t0.Add(time.Minute)))
		c := mustCache(t, newEnvSource("TFC_WORKLOAD_IDENTITY_TOKEN"), clock)

		clock.Advance(time.Minute)
		_, err := c.current(t.Context())
		var jwtErr *JWTError
		if !errors.As(err, &jwtErr) || jwtErr.Kind != JWTExpiredDuringRun || jwtErr.Err != nil {
			t.Fatalf("err = %#v, want a JWTExpiredDuringRun with no source error", err)
		}
	})

	t.Run("the source fails", func(t *testing.T) {
		clock := newFakeClock()
		src := &fakeSource{value: tokenFor(t, "only", t0.Add(time.Minute)), r: refreshRule{every: time.Second, retry: time.Second}}
		c := mustCache(t, src, clock)

		cause := errors.New("connection refused")
		src.set("", cause)
		clock.Advance(time.Minute)
		_, err := c.current(t.Context())
		if !errors.Is(err, cause) {
			t.Errorf("err = %v, want it to carry the source's error", err)
		}
	})
}

func TestTokenCache_NoExpNeverExpires(t *testing.T) {
	clock := newFakeClock()
	raw := jwtWithPayload(`{"sub":"system:serviceaccount:ci:terraform"}`)
	src := &fakeSource{value: raw, r: refreshRule{every: time.Second, retry: time.Second}}
	c := mustCache(t, src, clock)

	clock.Advance(24 * time.Hour)
	if got := mustCurrent(t, c); got != raw {
		t.Errorf("a token with no exp was not sent")
	}
	if n := src.reads.Load(); n != 2 {
		t.Errorf("reads = %d, want the file read again", n)
	}
}

// Twenty requests sign at once just after the copy went stale: one of them
// reads, and the others use what it read.
func TestTokenCache_ParallelCallersReadOnce(t *testing.T) {
	clock := newFakeClock()
	src := &fakeSource{value: tokenFor(t, "first", t0.Add(time.Hour)), r: refreshRule{every: time.Second, retry: time.Second}}
	c := mustCache(t, src, clock)

	second := tokenFor(t, "second", t0.Add(2*time.Hour))
	src.set(second, nil)
	clock.Advance(2 * time.Second)

	var wg sync.WaitGroup
	got := make([]string, 20)
	errs := make([]error, 20)
	for i := range got {
		wg.Go(func() { got[i], errs[i] = c.current(t.Context()) })
	}
	wg.Wait()
	for i := range got {
		if errs[i] != nil || got[i] != second {
			t.Fatalf("caller %d got the old token or %v", i, errs[i])
		}
	}
	if n := src.reads.Load(); n != 2 {
		t.Errorf("reads = %d, want 2: the first, and one for the twenty callers", n)
	}
}

// A source that renews tokens (the Actions runner) is asked again when less
// than a minute is left, or less than a third of the token's life when that
// is shorter.
func TestTokenCache_RenewMargin(t *testing.T) {
	tests := []struct {
		life, margin time.Duration
	}{
		{300 * time.Second, 60 * time.Second},
		{90 * time.Second, 30 * time.Second},
		{30 * time.Second, 10 * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.life.String(), func(t *testing.T) {
			clock := newFakeClock()
			exp := t0.Add(tt.life)
			src := &fakeSource{value: tokenFor(t, "first", exp), r: refreshRule{nearExpiry: true, retry: 5 * time.Second}}
			c := mustCache(t, src, clock)

			clock.Advance(tt.life - tt.margin)
			mustCurrent(t, c)
			if n := src.reads.Load(); n != 1 {
				t.Fatalf("asked again with the whole margin left (reads = %d)", n)
			}
			src.set(tokenFor(t, "second", clock.Now().Add(tt.life)), nil)
			clock.Advance(time.Second)
			mustCurrent(t, c)
			if n := src.reads.Load(); n != 2 {
				t.Errorf("not asked again inside the margin (reads = %d)", n)
			}
		})
	}
}

func TestTokenCache_FailedRenewalRetriedAfterItsWait(t *testing.T) {
	clock := newFakeClock()
	first := tokenFor(t, "first", t0.Add(300*time.Second))
	src := &fakeSource{value: first, r: refreshRule{nearExpiry: true, retry: 5 * time.Second}}
	c := mustCache(t, src, clock)

	src.set("", errors.New("503 Service Unavailable"))
	clock.Advance(250 * time.Second)
	if got := mustCurrent(t, c); got != first {
		t.Fatalf("a failed renewal dropped the valid copy")
	}
	clock.Advance(4 * time.Second)
	mustCurrent(t, c)
	if n := src.reads.Load(); n != 2 {
		t.Errorf("asked again within 5 seconds of a failure (reads = %d)", n)
	}
	second := tokenFor(t, "second", clock.Now().Add(300*time.Second))
	src.set(second, nil)
	clock.Advance(time.Second)
	if got := mustCurrent(t, c); got != second {
		t.Errorf("not asked again 5 seconds after the failure")
	}
}

// A renewal may take 17 seconds to fail. The requests that waited for it
// don't each start another, and a copy that expired meanwhile is not sent.
func TestTokenCache_SlowFailure(t *testing.T) {
	clock := newFakeClock()
	first := tokenFor(t, "first", t0.Add(300*time.Second))
	src := &fakeSource{value: first, r: refreshRule{nearExpiry: true, retry: 5 * time.Second}}
	c := mustCache(t, src, clock)

	src.set("", errors.New("503 Service Unavailable"))
	src.slow = func() { clock.Advance(17 * time.Second) }
	clock.Advance(250 * time.Second)
	for range 10 {
		mustCurrent(t, c)
	}
	if n := src.reads.Load(); n != 2 {
		t.Errorf("reads = %d, want 2: the first, and one for the ten callers", n)
	}

	clock.Advance(20 * time.Second) // 13 seconds left, less than the next renewal takes
	_, err := c.current(t.Context())
	var jwtErr *JWTError
	if !errors.As(err, &jwtErr) || jwtErr.Kind != JWTExpiredDuringRun {
		t.Errorf("err = %v, want a JWTExpiredDuringRun: the copy expired while the source was asked", err)
	}
}

// A request Terraform cancels must not fail the read for the others: the
// read runs on a context with the cancellation dropped.
func TestTokenCache_ReadIgnoresCancellation(t *testing.T) {
	clock := newFakeClock()
	src := &fakeSource{value: tokenFor(t, "first", t0.Add(time.Hour)), r: refreshRule{every: time.Second, retry: time.Second}}
	c := mustCache(t, src, clock)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	clock.Advance(time.Second)
	if _, err := c.current(ctx); err != nil {
		t.Fatal(err)
	}
	if src.ctxErr != nil {
		t.Errorf("the read saw the request's cancellation: %v", src.ctxErr)
	}
}

func TestNewTokenCache_Errors(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	empty := filepath.Join(dir, "empty")
	writeFile(t, empty, " \n")
	notJWT := filepath.Join(dir, "html")
	writeFile(t, notJWT, "<html>502 Bad Gateway</html>")
	big := filepath.Join(dir, "big")
	writeFile(t, big, strings.Repeat("x", MaxTokenSize+1))
	expired := filepath.Join(dir, "expired")
	writeFile(t, expired, tokenFor(t, "old", t0.Add(-17*time.Minute)))

	tests := []struct {
		name   string
		src    tokenSource
		kind   JWTErrorKind
		check  func(*testing.T, *JWTError)
		before func(*testing.T)
	}{
		{
			name: "a missing file", src: newFileSource(missing), kind: JWTFileUnreadable,
			check: func(t *testing.T, e *JWTError) {
				if !errors.Is(e, fs.ErrNotExist) {
					t.Errorf("Err = %v, want the OS's not-exist", e.Err)
				}
			},
		},
		{
			name: "a directory", src: newFileSource(dir), kind: JWTFileUnreadable,
			check: func(t *testing.T, e *JWTError) {
				if !strings.Contains(e.Error(), "is a directory") {
					t.Errorf("error = %v", e)
				}
			},
		},
		{name: "an empty file", src: newFileSource(empty), kind: JWTFileEmpty},
		{
			name: "not a JWT", src: newFileSource(notJWT), kind: JWTMalformed,
			check: func(t *testing.T, e *JWTError) {
				if e.Source.Name != notJWT || e.Reason != "a JWT has 3 parts separated by dots, and this has 1" {
					t.Errorf("error = %+v", e)
				}
			},
		},
		{
			name: "a file over 64 KiB", src: newFileSource(big), kind: JWTMalformed,
			check: func(t *testing.T, e *JWTError) {
				if e.Reason != "it is longer than 64 KiB" {
					t.Errorf("Reason = %q", e.Reason)
				}
			},
		},
		{
			name: "expired when read", src: newFileSource(expired), kind: JWTExpired,
			check: func(t *testing.T, e *JWTError) {
				if !e.ExpiresAt.Equal(t0.Add(-17*time.Minute)) || !e.Now.Equal(t0) {
					t.Errorf("error = %+v", e)
				}
			},
		},
		{
			name: "WARDEN_TOKEN unset", src: newWardenTokenSource(), kind: JWTVariableUnset,
			before: func(t *testing.T) { t.Setenv("WARDEN_TOKEN", "") },
			check: func(t *testing.T, e *JWTError) {
				if e.Source.Name != "WARDEN_TOKEN" || e.Source.Attr != "" {
					t.Errorf("Source = %+v, want WARDEN_TOKEN named by jwt = {}", e.Source)
				}
			},
		},
		{
			name: "a variable of white space", src: newEnvSource("CI_JOB_JWT"), kind: JWTVariableUnset,
			before: func(t *testing.T) { t.Setenv("CI_JOB_JWT", "  \n") },
			check: func(t *testing.T, e *JWTError) {
				if e.Source.Attr != "jwt.token_env" {
					t.Errorf("Source = %+v", e.Source)
				}
			},
		},
		{
			name: "a Warden token in WARDEN_TOKEN", src: newWardenTokenSource(), kind: JWTMalformed,
			before: func(t *testing.T) { t.Setenv("WARDEN_TOKEN", "wds.c2VjcmV0dG9rZW4") },
			check: func(t *testing.T, e *JWTError) {
				if strings.Contains(e.Error(), "c2VjcmV0dG9rZW4") {
					t.Errorf("the error prints the value: %v", e)
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.before != nil {
				tt.before(t)
			}
			_, err := newTokenCache(t.Context(), tt.src, newFakeClock().Now)
			var jwtErr *JWTError
			if !errors.As(err, &jwtErr) || jwtErr.Kind != tt.kind {
				t.Fatalf("err = %v, want kind %d", err, tt.kind)
			}
			if tt.check != nil {
				tt.check(t, jwtErr)
			}
		})
	}
}

func TestNewTokenCache_NoPermission(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("file modes do not bind here")
	}
	path := filepath.Join(t.TempDir(), "token")
	writeFile(t, path, tokenFor(t, "x", t0.Add(time.Hour)))
	if err := os.Chmod(path, 0o000); err != nil {
		t.Fatal(err)
	}
	_, err := newTokenCache(t.Context(), newFileSource(path), newFakeClock().Now)
	var jwtErr *JWTError
	if !errors.As(err, &jwtErr) || jwtErr.Kind != JWTFileUnreadable || !errors.Is(err, fs.ErrPermission) {
		t.Errorf("err = %v, want a JWTFileUnreadable for the permission", err)
	}
}

func TestEnvSource_WhiteSpaceDropped(t *testing.T) {
	raw := tokenFor(t, "gitlab", t0.Add(time.Hour))
	t.Setenv("WARDEN_TOKEN", "\t"+raw+"\n")
	c := mustCache(t, newWardenTokenSource(), newFakeClock())
	if got := mustCurrent(t, c); got != raw {
		t.Errorf("the variable's white space was sent")
	}
	if c.first().Claims().Subject != "gitlab" {
		t.Errorf("first() = %+v", c.first().Claims())
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

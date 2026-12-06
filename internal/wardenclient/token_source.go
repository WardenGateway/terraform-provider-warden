package wardenclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/stephnangue/warden/api"
)

// TokenSourceKind is the kind of place a JWT comes from.
type TokenSourceKind int

const (
	// TokenFile is a file the platform writes, and may rewrite during a run.
	TokenFile TokenSourceKind = iota + 1
	// TokenVariable is an environment variable, read once.
	TokenVariable
)

// TokenSource says where a JWT is, for a message: never the token itself.
type TokenSource struct {
	Kind TokenSourceKind
	// Name is the file's path or the variable's name.
	Name string
	// Attr is the provider block's attribute that named the source:
	// "jwt.token_file" or "jwt.token_env". It is "" when jwt = {} took the
	// token from WARDEN_TOKEN.
	Attr string
}

func (s TokenSource) String() string { return s.Name }

// tokenSource reads a JWT, and says when to read it again.
type tokenSource interface {
	// source says where the token is.
	source() TokenSource
	// read returns the token as the source holds it, white space dropped,
	// not yet parsed. Its error is a *JWTError.
	read(ctx context.Context) (string, error)
	// rule is when the cache asks again.
	rule() refreshRule
}

// refreshRule is when the cache asks its source for a newer token.
type refreshRule struct {
	// every: ask again when the last ask is at least this old. Zero: never
	// because of age.
	every time.Duration
	// nearExpiry: ask again when little of the token's life is left
	// (renewMargin, or a third of its life when that is shorter).
	nearExpiry bool
	// retry: after an ask that failed, wait at least this long before the
	// next.
	retry time.Duration
}

// fileReadEvery is how old the copy of a file's token may get before the
// file is read again. A platform rewrites the file before the token
// expires (the kubelet, a SPIFFE helper), and Warden checks a token's age
// against the mount's max_age as well as its exp, so the provider reads
// the file again often rather than only near expiry. One second bounds the
// reads when ten requests sign at once.
const fileReadEvery = time.Second

// fileSource reads the JWT a file holds: jwt.token_file.
type fileSource struct {
	path string
}

func newFileSource(path string) fileSource { return fileSource{path: path} }

func (s fileSource) source() TokenSource {
	return TokenSource{Kind: TokenFile, Name: s.path, Attr: "jwt.token_file"}
}

func (fileSource) rule() refreshRule {
	return refreshRule{every: fileReadEvery, retry: fileReadEvery}
}

// read reads the file. Symbolic links are followed: the kubelet's projected
// volume is one. It must be a regular file: a named pipe would block the
// read. A relative path is taken from the directory Terraform runs in.
func (s fileSource) read(context.Context) (string, error) {
	fail := func(kind JWTErrorKind, err error) (string, error) {
		return "", &JWTError{Kind: kind, Source: s.source(), Err: err}
	}
	info, err := os.Stat(s.path)
	if err != nil {
		return fail(JWTFileUnreadable, err)
	}
	switch {
	case info.IsDir():
		return fail(JWTFileUnreadable, &fs.PathError{Op: "read", Path: s.path, Err: syscall.EISDIR})
	case !info.Mode().IsRegular():
		return fail(JWTFileUnreadable, &fs.PathError{Op: "read", Path: s.path, Err: errors.New("not a regular file")})
	case info.Size() > MaxTokenSize:
		return "", &JWTError{Kind: JWTMalformed, Source: s.source(), Reason: "it is longer than 64 KiB"}
	}

	f, err := os.Open(s.path)
	if err != nil {
		return fail(JWTFileUnreadable, err)
	}
	defer f.Close()
	// The file may have grown since Stat: never read more than a token.
	data, err := io.ReadAll(io.LimitReader(f, MaxTokenSize+1))
	if err != nil {
		return fail(JWTFileUnreadable, err)
	}
	if len(data) > MaxTokenSize {
		return "", &JWTError{Kind: JWTMalformed, Source: s.source(), Reason: "it is longer than 64 KiB"}
	}
	value := strings.TrimSpace(string(data))
	if value == "" {
		return fail(JWTFileEmpty, nil)
	}
	return value, nil
}

// envSource reads the JWT an environment variable holds: the variable
// jwt.token_env names, or WARDEN_TOKEN for jwt = {}. A process's
// environment does not change, so it is read once.
type envSource struct {
	name string
	attr string
}

// newEnvSource is the variable jwt.token_env names.
func newEnvSource(name string) envSource { return envSource{name: name, attr: "jwt.token_env"} }

// newWardenTokenSource is WARDEN_TOKEN, where jwt = {} takes the token from.
// It is the variable the warden CLI already sends a JWT from.
func newWardenTokenSource() envSource { return envSource{name: api.EnvWardenToken} }

func (s envSource) source() TokenSource {
	return TokenSource{Kind: TokenVariable, Name: s.name, Attr: s.attr}
}

func (envSource) rule() refreshRule { return refreshRule{} }

// read reads the variable. An empty variable is an unset one, as
// everywhere in Warden's environment.
func (s envSource) read(context.Context) (string, error) {
	value := strings.TrimSpace(os.Getenv(s.name))
	if value == "" {
		return "", &JWTError{Kind: JWTVariableUnset, Source: s.source()}
	}
	return value, nil
}

// JWTErrorKind says why the provider can't present a JWT.
type JWTErrorKind int

const (
	// JWTFileUnreadable: the file can't be read: missing, no permission, a
	// directory, not a regular file. Err is the OS's error.
	JWTFileUnreadable JWTErrorKind = iota + 1
	// JWTFileEmpty: the file holds nothing but white space.
	JWTFileEmpty
	// JWTVariableUnset: the variable is unset or empty.
	JWTVariableUnset
	// JWTMalformed: the value is not a JWT. Reason says why.
	JWTMalformed
	// JWTExpired: the token had expired when it was read.
	JWTExpired
	// JWTExpiredDuringRun: the token expired during the run and the source
	// gave no newer one. The request was not sent. Err is what the source
	// last answered, nil when it gave the token that expired.
	JWTExpiredDuringRun
)

// JWTError is a JWT the provider can't present. It never holds the token,
// and its text never prints it. diags turns it into the message.
type JWTError struct {
	Kind   JWTErrorKind
	Source TokenSource
	// Reason says what is wrong, for JWTMalformed.
	Reason string
	// ExpiresAt is the token's exp, for JWTExpired and JWTExpiredDuringRun.
	ExpiresAt time.Time
	// Now is this machine's clock when it judged the token expired: a clock
	// that runs ahead shows in the message.
	Now time.Time
	// Err is the OS's error, or the source's last error.
	Err error
}

func (e *JWTError) Error() string {
	var msg string
	switch e.Kind {
	case JWTFileUnreadable:
		msg = "the JWT can't be read"
	case JWTFileEmpty:
		msg = fmt.Sprintf("%s holds no JWT", e.Source)
	case JWTVariableUnset:
		msg = fmt.Sprintf("%s is unset or empty", e.Source)
	case JWTMalformed:
		msg = "not a JWT: " + e.Reason
		if e.Source.Name != "" {
			msg = fmt.Sprintf("%s does not hold a JWT: %s", e.Source, e.Reason)
		}
	case JWTExpired:
		msg = fmt.Sprintf("the JWT in %s expired at %s", e.Source, e.ExpiresAt.Format(time.RFC3339))
	case JWTExpiredDuringRun:
		msg = fmt.Sprintf("the JWT in %s expired at %s during the run, and no newer one was read",
			e.Source, e.ExpiresAt.Format(time.RFC3339))
	default:
		msg = "the JWT can't be used"
	}
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

func (e *JWTError) Unwrap() error { return e.Err }

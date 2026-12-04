package gcp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"sync"
	"time"
)

// Token is an access token. Its String and GoString name no part of it, so
// a Token printed by mistake does not print the token.
type Token struct{ value string }

// NewToken is a Token holding value, for a token source of its own.
func NewToken(value string) Token { return Token{value: value} }

// String names the token without printing it.
func (Token) String() string { return "an access token" }

// GoString names the token without printing it, for %#v.
func (Token) GoString() string { return "gcp.Token{}" }

// TokenSource gives access tokens. The Google Cloud CLI is the one a person
// runs the collector with; a test gives its own. An error from it is the
// collector's own sentence and never holds the token.
type TokenSource interface {
	Token(ctx context.Context) (Token, error)
}

// GoogleCloudCLI is the token source of a person's own gcloud sign-in. It
// runs
//
//	gcloud auth print-access-token
//
// and reads the access token gcloud prints on standard output for the
// account it is signed in as, "the current active account"
// (https://docs.cloud.google.com/sdk/gcloud/reference/auth/print-access-token).
// It runs no other gcloud command: the collector never asks who is signed
// in, and nothing gcloud prints, on standard output or standard error, is
// ever printed, kept or put in an error, whether gcloud succeeds or fails.
// Its standard output holds the access token, and its words on standard
// error can name whoever is signed in and files in their home. Standard
// error is not read at all: os/exec gives gcloud the null device for it.
// A failure is named in the collector's own words, which say how to sign
// in.
type GoogleCloudCLI struct {
	// Program is the gcloud to run; empty runs gcloud as PATH finds it.
	Program string
}

// gcloudStdoutLimit is the most of gcloud's standard output the collector
// reads. An access token is at most a few kilobytes; anything past this is
// not one, and its rest is not read.
const gcloudStdoutLimit = 64 << 10

// gcloudOutputWait is how long the collector waits for gcloud's standard
// output to close once gcloud has exited or the collection's bound has
// killed it: a process gcloud started can hold it open past both, and
// os/exec would wait for it without end.
const gcloudOutputWait = 2 * time.Second

// Token runs gcloud once and reads the access token it prints: one line of
// characters an Authorization header can carry.
func (g GoogleCloudCLI) Token(ctx context.Context) (Token, error) {
	program := g.Program
	if program == "" {
		program = "gcloud"
	}
	command := exec.CommandContext(ctx, program, "auth", "print-access-token")
	stdout := &capped{limit: gcloudStdoutLimit}
	command.Stdout = stdout
	command.WaitDelay = gcloudOutputWait
	const asked = "gcloud auth print-access-token"
	err := command.Run()
	if stdout.over {
		return Token{}, fmt.Errorf("%s printed more than %d bytes, which is not the answer it prints", asked, gcloudStdoutLimit)
	}
	if err != nil {
		var exit *exec.ExitError
		switch {
		case errors.Is(err, exec.ErrNotFound):
			return Token{}, errors.New("the Google Cloud CLI, gcloud, was not found; install it and sign in with gcloud auth login")
		case ctx.Err() != nil:
			return Token{}, fmt.Errorf("%s did not finish: %w", asked, ctx.Err())
		case errors.Is(err, exec.ErrWaitDelay):
			return Token{}, fmt.Errorf("%s exited and left its output held open, so what it printed was not read whole", asked)
		case errors.As(err, &exit):
			return Token{}, fmt.Errorf("%s exited with status %d; sign in with gcloud auth login", asked, exit.ExitCode())
		}
		return Token{}, errors.New("the Google Cloud CLI could not be run")
	}
	token, why := readGcloudToken(stdout.Bytes())
	if why != "" {
		return Token{}, fmt.Errorf("%s printed what is not the answer it prints: %s; nothing it printed is kept", asked, why)
	}
	return token, nil
}

// readGcloudToken reads what gcloud printed: one access token and the line
// break after it, "\n" or "\r\n", and nothing else. When it is not that,
// the second result says what is wrong, in words that hold nothing gcloud
// printed.
func readGcloudToken(raw []byte) (Token, string) {
	line, ok := bytes.CutSuffix(raw, []byte("\n"))
	if !ok {
		return Token{}, "it does not end its line"
	}
	line = bytes.TrimSuffix(line, []byte("\r"))
	switch {
	case len(line) == 0:
		return Token{}, "it holds no access token"
	case !headerSafe(line):
		return Token{}, "it holds characters an Authorization header cannot carry, or more than one line"
	}
	return Token{value: string(line)}, ""
}

// headerSafe is whether token can follow "Bearer " in a request header:
// every byte printable ASCII, and no space.
func headerSafe(token []byte) bool {
	for _, c := range token {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}

// capped keeps the first limit bytes written to it and notes whether more
// came, so a program that prints without end cannot fill memory. The
// buffer is a named field, not an embedded one: os/exec copies a program's
// output with io.Copy, which would take an embedded bytes.Buffer's
// ReadFrom and never call Write. Past the limit Write fails, so the copy
// stops and the program's next write finds its output closed.
type capped struct {
	buffer bytes.Buffer
	limit  int
	over   bool
}

// errCapped is what Write answers once the limit is passed.
var errCapped = errors.New("past the most the collector reads")

func (c *capped) Write(p []byte) (int, error) {
	if room := c.limit - c.buffer.Len(); len(p) > room {
		c.over = true
		c.buffer.Write(p[:max(room, 0)])
		return max(room, 0), errCapped
	}
	return c.buffer.Write(p)
}

// Bytes is what was kept.
func (c *capped) Bytes() []byte { return c.buffer.Bytes() }

// maxRenewals bounds how many times one collection renews its token. A
// run lasts at most an hour and a token Google gives an hour
// ("Maximum lifetime of an access token | 3,600 seconds (1 hour)",
// https://docs.cloud.google.com/iam/quotas), so two renewals see a run through
// however old the first token gcloud printed was; more is a sign-in that
// keeps failing, and ends the collection.
const maxRenewals = 4

// session holds the access token through a collection. gcloud prints a
// token without saying when it expires, and may print one it held already,
// so the session renews it when Google answers 401 to it, as Google answers
// a token that has expired. A 401 the session cannot cure ends the
// collection with no bundle: gcloud failing to give a new token, a new
// token Google answers 401 to before any call succeeds with it, or more
// renewals than maxRenewals. A 401 is Google refusing the sign-in, not a
// door, and calls run at once, so which of them got past it first would
// depend on which goroutine ran first, and the same answers would give
// other bundles.
type session struct {
	source TokenSource

	mu      sync.Mutex
	token   Token
	turn    int   // how many tokens the session has held; a 401 names the turn it was for
	worked  bool  // a call has succeeded with the token of this turn
	renewed int   // how many times the token was renewed
	failed  error // the session could not cure a 401; nothing more is asked of it
}

// open gets the session's first token. Its error is the source's, and ends
// the collection: without a token nothing can be read.
func (s *session) open(ctx context.Context) error {
	token, err := s.source.Token(ctx)
	if err != nil {
		return err
	}
	s.token, s.turn = token, 1
	return nil
}

// current is the token to call with and the turn it is, or the error that
// ended the session.
func (s *session) current() (Token, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.token, s.turn, s.failed
}

// answered notes that Google took the token of turn.
func (s *session) answered(turn int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if turn == s.turn {
		s.worked = true
	}
}

// unauthorized is what to do when Google answered 401 to a call made with
// the token of turn: call again with the token this returns, or, when it
// returns false, stop, the session having failed. A token renewed since
// that call is tried as it is.
func (s *session) unauthorized(ctx context.Context, turn int) (Token, int, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.failed != nil:
		return Token{}, 0, false
	case turn != s.turn:
		return s.token, s.turn, true
	case s.renewed > 0 && !s.worked:
		s.failed = errors.New("Google answered 401 to a new access token from the Google Cloud CLI before it read anything with it; sign in again with gcloud auth login")
		return Token{}, 0, false
	case s.renewed == maxRenewals:
		s.failed = fmt.Errorf("Google answered 401 after the access token was renewed %d times; sign in again with gcloud auth login", maxRenewals)
		return Token{}, 0, false
	}
	token, err := s.source.Token(ctx)
	if err != nil {
		s.failed = fmt.Errorf("the Google Cloud CLI could not give a new access token: %w", err)
		return Token{}, 0, false
	}
	s.token, s.worked = token, false
	s.renewed++
	s.turn++
	return s.token, s.turn, true
}

// failure is why the session ended, or nil when it did not.
func (s *session) failure() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.failed
}

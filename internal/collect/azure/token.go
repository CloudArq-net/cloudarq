package azure

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Resource is what an access token is for, named as the Azure CLI's
// --resource-type names it.
type Resource string

// The two resources the collector reads: Microsoft Graph, for the
// applications, and Azure Resource Manager, for the subscriptions and
// their managed identities. Microsoft's token endpoint gives a token for
// one resource at a time, so a collection holds one of each.
const (
	Graph Resource = "ms-graph"
	ARM   Resource = "arm"
)

// name is the resource as the collector's sentences name it.
func (r Resource) name() string {
	if r == Graph {
		return "Microsoft Graph"
	}
	return "Azure Resource Manager"
}

// Token is an access token and what the collector reads of the answer that
// gave it: the tenant it was issued in and when it expires. Its String and
// GoString name the tenant alone, so a Token printed by mistake does not
// print the token.
type Token struct {
	AccessToken string
	Tenant      string
	ExpiresOn   time.Time
}

// String names the token without printing it.
func (t Token) String() string { return "an access token for tenant " + t.Tenant }

// GoString names the token without printing it, for %#v.
func (t Token) GoString() string {
	return "azure.Token{Tenant: " + strconv.QuoteToASCII(t.Tenant) + "}"
}

// TokenSource gives access tokens. The Azure CLI is the one a person runs
// the collector with; a test gives its own. An error from it is the
// collector's own sentence and never holds the token.
type TokenSource interface {
	Token(ctx context.Context, resource Resource) (Token, error)
}

// AzureCLI is the token source of a person's own az login. It runs
//
//	az account get-access-token --resource-type <resource> --output json [--tenant <tenant>]
//
// and reads accessToken, tenant and expires_on from what az prints on
// standard output. Nothing az prints, on standard output or standard
// error, is ever printed, kept or put in an error, whether az succeeds or
// fails: its standard output holds the access token, and its words on
// standard error can name whoever is signed in and files in their home.
// A failure is named in the collector's own words, which say how to sign
// in. Standard error is not read at all: os/exec gives az the null device
// for it, so there is nothing to bound and nothing to leave in memory.
type AzureCLI struct {
	// Program is the az to run; empty runs az as PATH finds it.
	Program string
	// Tenant, when not empty, is passed as --tenant: the tenant whose
	// tokens az gives instead of its default's. When it is an ID, a token
	// az answers for another tenant is refused.
	Tenant string
}

// azStdoutLimit is the most of az's standard output the collector reads. A
// token answer is a few kilobytes; anything past this is not one, and its
// rest is not read.
const azStdoutLimit = 1 << 20

// azOutputWait is how long az's standard output is still read once az has
// exited or been killed. A program az started can hold it open for as long
// as that program runs, and neither az's answer nor the bound waits for it.
const azOutputWait = 2 * time.Second

// Token runs az once for resource. expires_on is a POSIX timestamp in
// seconds, an integer: azure-cli 2.90.0's
// src/azure-cli-core/azure/cli/core/_profile.py builds it as
// now_timestamp() + expires_in, and auth/util.py's now_timestamp returns
// int(time.time()). The Azure CLI's reference recommends it over expiresOn
// "because it is in UTC" (https://learn.microsoft.com/en-us/cli/azure/account).
func (a AzureCLI) Token(ctx context.Context, resource Resource) (Token, error) {
	program := a.Program
	if program == "" {
		program = "az"
	}
	args := []string{"account", "get-access-token", "--resource-type", string(resource), "--output", "json"}
	if a.Tenant != "" {
		args = append(args, "--tenant", a.Tenant)
	}
	command := exec.CommandContext(ctx, program, args...)
	stdout := &capped{limit: azStdoutLimit}
	command.Stdout = stdout
	command.WaitDelay = azOutputWait
	asked := "az account get-access-token --resource-type " + string(resource)
	err := command.Run()
	if stdout.over {
		return Token{}, fmt.Errorf("%s printed more than %d bytes, which is not the answer it prints", asked, azStdoutLimit)
	}
	// ErrWaitDelay is an az that exited with status 0 and left a program
	// holding its output: what az printed is read, as strictly as any other.
	if err != nil && (ctx.Err() != nil || !errors.Is(err, exec.ErrWaitDelay)) {
		var exit *exec.ExitError
		switch {
		case errors.Is(err, exec.ErrNotFound):
			return Token{}, errors.New("the Azure CLI, az, was not found; install it and sign in with az login")
		case ctx.Err() != nil:
			return Token{}, fmt.Errorf("%s did not finish: %w", asked, ctx.Err())
		case errors.As(err, &exit):
			return Token{}, fmt.Errorf("%s exited with status %d; sign in with az login, and give --tenant for a tenant that is not az's default", asked, exit.ExitCode())
		}
		return Token{}, fmt.Errorf("the Azure CLI could not be run: %w", err)
	}
	token, why := readAzToken(stdout.Bytes())
	if why != "" {
		return Token{}, fmt.Errorf("%s printed what is not the answer it prints: %s; nothing it printed is kept", asked, why)
	}
	// az takes a tenant's domain too, which is never the ID it answers with.
	if IsGUID(a.Tenant) && !equalFoldASCII(token.Tenant, a.Tenant) {
		return Token{}, fmt.Errorf("%s answered for another tenant than the one it was asked for with --tenant", asked)
	}
	return token, nil
}

// readAzToken reads az's answer: one JSON object holding a non-empty
// accessToken, a tenant and an expires_on written as a JSON integer, and
// nothing after it. Members it does not name are left unread. When the
// answer is not that, the second result says which member is wrong, in
// words that hold nothing az printed.
func readAzToken(raw []byte) (Token, string) {
	var answer struct {
		AccessToken *string         `json:"accessToken"`
		Tenant      *string         `json:"tenant"`
		ExpiresOn   json.RawMessage `json:"expires_on"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if decoder.Decode(&answer) != nil {
		return Token{}, "it is not a JSON object with a string accessToken, a string tenant and a number expires_on"
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return Token{}, "something follows its JSON object"
	}
	switch {
	case answer.AccessToken == nil || *answer.AccessToken == "":
		return Token{}, "it holds no accessToken"
	case !headerSafe(*answer.AccessToken):
		return Token{}, "its accessToken holds characters an Authorization header cannot carry"
	case answer.Tenant == nil || *answer.Tenant == "":
		return Token{}, "it holds no tenant"
	case answer.ExpiresOn == nil:
		return Token{}, "it holds no expires_on"
	}
	// A JSON number's text: a quoted one, a fraction or an exponent does
	// not parse as an integer.
	seconds, err := strconv.ParseInt(string(answer.ExpiresOn), 10, 64)
	if err != nil {
		return Token{}, "its expires_on is not a whole number of seconds"
	}
	return Token{AccessToken: *answer.AccessToken, Tenant: *answer.Tenant, ExpiresOn: time.Unix(seconds, 0).UTC()}, ""
}

// headerSafe is whether token can follow "Bearer " in a request header: a
// JSON Web Token's characters are all printable ASCII without a space.
func headerSafe(token string) bool {
	for i := 0; i < len(token); i++ {
		if token[i] < 0x21 || token[i] > 0x7e {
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
// stops and the program's next write finds its output closed, rather than
// printing on into nothing until the run's bound.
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

// personClaims are the claims of a Microsoft access token that name the
// person it was issued to: their object ID, their user principal name in
// its spellings, their email addresses and their names. The access token
// claims reference lists all but the email addresses
// (https://learn.microsoft.com/en-us/entra/identity-platform/access-token-claims-reference),
// which the optional claims reference lists, email "included by default if
// the user is a guest in the tenant"
// (https://learn.microsoft.com/en-us/entra/identity-platform/optional-claims-reference).
var personClaims = []string{
	"oid", "upn", "unique_name", "preferred_username", "email", "verified_primary_email", "verified_secondary_email",
	"name", "given_name", "family_name", "nickname",
}

// tokenClaims are the claims of token's payload, the second of a JSON Web
// Token's dot-separated parts, base64url-encoded JSON. It is decoded
// without checking the signature, since it is only ever read to keep people
// out of what is written and to refuse a token, and never leaves memory. A
// token that is not a JSON Web Token has none.
func tokenClaims(token string) map[string]json.RawMessage {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return nil
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return nil
	}
	var claims map[string]json.RawMessage
	if json.Unmarshal(payload, &claims) != nil {
		return nil
	}
	return claims
}

// issuedElsewhere is whether token's own claim of the tenant it was issued
// in, tid, is not tenant. A token without one, or that is not a JSON Web
// Token, says nothing of it.
func issuedElsewhere(token, tenant string) bool {
	claim, present := tokenClaims(token)["tid"]
	if !present {
		return false
	}
	var tid string
	return json.Unmarshal(claim, &tid) != nil || !equalFoldASCII(tid, tenant)
}

// tokenPeople is what token's payload says of the person it was issued to:
// each person claim's value that is a non-empty string, or each such
// string of a claim that is a list. A token without claims names no one,
// and the grammar alone strips what Microsoft refuses.
func tokenPeople(token string) []string {
	claims := tokenClaims(token)
	var named []string
	for _, claim := range personClaims {
		var one string
		var values []string
		if json.Unmarshal(claims[claim], &one) == nil {
			values = []string{one}
		} else if json.Unmarshal(claims[claim], &values) != nil {
			continue
		}
		for _, v := range values {
			if v != "" {
				named = append(named, v)
			}
		}
	}
	return named
}

// people is everyone the collection's access tokens named, gathered as
// tokens are given and read once every call is made.
type people struct {
	mu    sync.Mutex
	names []string
}

func (p *people) add(names []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, name := range names {
		if !slices.Contains(p.names, name) {
			p.names = append(p.names, name)
		}
	}
}

// longestFirst is the names, longest first and then in byte order, the
// order they are taken out in: a name inside another, as a given name is
// inside a user principal name, would otherwise leave the rest of the
// longer one behind, and the same names in any order give the same text.
func (p *people) longestFirst() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	names := slices.Clone(p.names)
	slices.SortFunc(names, func(a, b string) int {
		if len(a) != len(b) {
			return len(b) - len(a)
		}
		return strings.Compare(a, b)
	})
	return names
}

// renewBefore is how long before a token expires the collector asks for a
// new one, so that no call goes out with a token about to lapse in flight.
const renewBefore = 2 * time.Minute

// session holds the token for one resource through a collection, renewing
// it when it is about to expire, and once when Microsoft answers 401 to
// it, as long as the token renewed is still the one the 401 was for.
type session struct {
	resource Resource
	source   TokenSource
	clock    func() time.Time
	people   *people

	mu      sync.Mutex
	token   Token
	turn    int   // how many tokens the session has held; a 401 names the turn it was for
	renewed bool  // the token was got because Microsoft answered 401 to the one before
	failed  error // the source could not renew the token; nothing more is asked of it
}

// open gets the session's first token. Its error is the source's, and ends
// the collection: without a token nothing can be read.
func (s *session) open(ctx context.Context) error {
	token, err := s.source.Token(ctx, s.resource)
	if err != nil {
		return err
	}
	s.token, s.turn = token, 1
	s.people.add(tokenPeople(token.AccessToken))
	return nil
}

// current is the token to call with, renewed first when it expires within
// renewBefore, and the turn it is.
func (s *session) current(ctx context.Context) (Token, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed == nil && !s.clock().Before(s.token.ExpiresOn.Add(-renewBefore)) {
		s.renew(ctx, false)
	}
	return s.token, s.turn, s.failed
}

// unauthorized is what to do when Microsoft answered 401 to a call made
// with the token of turn: call once more with the token this returns, or,
// when it returns false, take the 401 as the answer. A token already
// renewed since that call is tried as it is; one that was itself got for a
// 401 is not renewed again, so a sign-in Microsoft will not take costs one
// renewal, not one per call.
func (s *session) unauthorized(ctx context.Context, turn int) (Token, int, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.failed != nil:
		return Token{}, 0, false
	case turn != s.turn:
		return s.token, s.turn, true
	case s.renewed:
		return Token{}, 0, false
	}
	s.renew(ctx, true)
	return s.token, s.turn, s.failed == nil
}

// renewalFailed is why the source could not renew the session's token,
// or nil when every renewal asked for was given.
func (s *session) renewalFailed() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.failed
}

// renew asks the source for a new token; s.mu is held. A token for another
// tenant than the first one's is refused: a person who switched az to
// another tenant mid-run would otherwise mix two tenants in one bundle.
func (s *session) renew(ctx context.Context, for401 bool) {
	token, err := s.source.Token(ctx, s.resource)
	switch {
	case err != nil:
		s.failed = fmt.Errorf("the Azure CLI could not give a new access token for %s: %w", s.resource.name(), err)
		return
	case token.Tenant != s.token.Tenant:
		s.failed = fmt.Errorf("the Azure CLI gave a new access token for %s in another tenant than the collection's", s.resource.name())
		return
	case issuedElsewhere(token.AccessToken, token.Tenant):
		s.failed = fmt.Errorf("the Azure CLI gave a new access token for %s that was issued in another tenant than the one it named", s.resource.name())
		return
	}
	s.people.add(tokenPeople(token.AccessToken))
	s.token, s.renewed = token, for401
	s.turn++
}

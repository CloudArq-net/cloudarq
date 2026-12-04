package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// The throttling rules. Google's errors say "RESOURCE_EXHAUSTED: This code
// may be a signal that quota is exhausted. Retries therefore may not be
// expected to work for several hours; meanwhile the retries may have
// billing implications" and "UNAVAILABLE: ... It is retryable"
// (https://google.aip.dev/194). So a call answered 429 or RESOURCE_EXHAUSTED,
// or 503 or UNAVAILABLE, is asked again at most maxRetries times, after
// Retry-After when Google sends one, up to maxWait, and after 1, 2 and 4
// seconds when it does not; then the throttle is the answer, and a refusal.
// Google's pages read do not say that its APIs send Retry-After.
const (
	maxRetries = 3
	maxWait    = 60 * time.Second
)

// maxAnswer bounds one answer's body. The largest page asked for is 1,000
// pools, or 500 of Cloud Asset's results, each a policy of at most 1,500
// principals; an answer past this is not one the collector asked for, and
// is not read.
const maxAnswer = 32 << 20

// request is one call: its method, the URL it goes to, the body a POST
// carries, the project it names as its quota project, and how the bundle
// and the collector's sentences name it.
type request struct {
	method      string
	target      string
	body        []byte // nil sends none
	userProject string // sent as X-Goog-User-Project; "" sends none
	call        string // the call as the bundle names it: method, host and path template
	on          string // what it was about, empty for the project's own reads
	reads       string // what it reads, for --explain
}

// call makes r with the session's token and returns the body Google
// answered 2xx with, or the refusal the bundle writes instead. A 429 or
// 503, or Google's RESOURCE_EXHAUSTED or UNAVAILABLE, is asked again after
// the wait; a 401 is asked again with the token the session gives for it,
// or, when the session cannot cure it, is the answer, and the collection
// ends on the session's failure.
func (c *collection) call(ctx context.Context, r request) ([]byte, *Refused) {
	c.explain(r.call, r.reads)
	token, turn, err := c.session.current()
	if err != nil {
		return nil, c.unanswered(r, 0, "the access token could not be renewed")
	}
	retries := 0
	for {
		var body io.Reader
		if r.body != nil {
			body = bytes.NewReader(r.body)
		}
		ask, err := http.NewRequestWithContext(ctx, r.method, r.target, body)
		if err != nil {
			return nil, c.unanswered(r, 0, "the request could not be made")
		}
		ask.Header.Set("Authorization", "Bearer "+token.value)
		ask.Header.Set("Accept", "application/json")
		if r.body != nil {
			ask.Header.Set("Content-Type", "application/json")
		}
		if r.userProject != "" {
			ask.Header.Set("X-Goog-User-Project", r.userProject)
		}
		answer, err := c.client.Do(ask)
		if err != nil {
			return nil, c.unanswered(r, 0, notAnswered(ctx, err))
		}
		got, err := io.ReadAll(io.LimitReader(answer.Body, maxAnswer+1))
		closed := answer.Body.Close()
		status := answer.StatusCode
		switch {
		case err != nil || closed != nil:
			return nil, c.unanswered(r, status, "Google's answer could not be read whole")
		case len(got) > maxAnswer:
			return nil, c.unanswered(r, status, fmt.Sprintf("Google answered with more than %d bytes, which is not an answer the collector asked for", maxAnswer))
		case !utf8.Valid(got):
			return nil, c.unanswered(r, status, "Google answered with what is not UTF-8, which no answer of Google's JSON is")
		}
		if status >= 200 && status <= 299 {
			c.session.answered(turn)
			return got, nil
		}
		if status == http.StatusUnauthorized {
			renewed, renewedTurn, again := c.session.unauthorized(ctx, turn)
			if !again {
				return nil, refusalOf(r, status, got)
			}
			token, turn = renewed, renewedTurn
			continue
		}
		refusal := refusalOf(r, status, got)
		if !throttled(status, refusal.Status) {
			// Google read the token to answer this, so it took it.
			c.session.answered(turn)
			return nil, refusal
		}
		if retries == maxRetries {
			return nil, refusal
		}
		wait := c.retryAfter(answer.Header.Get("Retry-After"), retries)
		retries++
		if err := c.sleep(ctx, wait); err != nil {
			return nil, c.unanswered(r, 0, "the collection was stopped while it waited to ask again")
		}
		if token, turn, err = c.session.current(); err != nil {
			return nil, c.unanswered(r, 0, "the access token could not be renewed")
		}
	}
}

// throttled is whether an answer asks to be asked again later: HTTP 429 or
// 503, or Google's status for either.
func throttled(code int, status string) bool {
	return code == http.StatusTooManyRequests || code == http.StatusServiceUnavailable ||
		status == "RESOURCE_EXHAUSTED" || status == "UNAVAILABLE"
}

// retryAfter is how long to wait before asking again: Retry-After's
// seconds or its HTTP date, at most maxWait and never less than nothing,
// or 1, 2 and 4 seconds when Google gave no value the collector reads.
func (c *collection) retryAfter(value string, retry int) time.Duration {
	value = strings.TrimSpace(value)
	if value != "" {
		if seconds, err := strconv.ParseUint(value, 10, 64); err == nil {
			if seconds >= uint64(maxWait/time.Second) {
				return maxWait
			}
			return time.Duration(seconds) * time.Second
		}
		if at, err := http.ParseTime(value); err == nil {
			return min(max(at.Sub(c.clock()), 0), maxWait)
		}
	}
	return time.Second << retry
}

// notAnswered is the collector's sentence for a call Go could not make or
// whose answer never came. Go's own words are not kept: they quote the
// URL, which names service accounts by their email, and can name a proxy's
// user.
func notAnswered(ctx context.Context, err error) string {
	var timeout interface{ Timeout() bool }
	switch {
	case ctx.Err() != nil:
		return "the collection was stopped before Google answered"
	case errors.As(err, &timeout) && timeout.Timeout(), errors.Is(err, context.DeadlineExceeded):
		return "Google did not answer within the call's bound"
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return "the host's name did not resolve"
	}
	return "the request was not sent, or its answer was not received"
}

// unanswered is a refusal in the collector's own words, for a call Google
// did not answer with its error JSON.
func (c *collection) unanswered(r request, code int, why string) *Refused {
	return &Refused{Call: r.call, On: r.on, Code: code, Why: why}
}

// refusalOf is the refusal an answer that is not 2xx is written as. When
// its body is Google's error JSON,
// {"error":{"code":…,"message":…,"status":…,"details":[…]}}
// (https://google.aip.dev/193), it keeps the status and, from the first
// ErrorInfo in details, reason, domain and metadata's service and
// permission, each only when it is a word of letters, digits, ".", "_" and
// "-"; never the message, and nothing else of details, which can hold a
// request's ID, help links and words for people. A body that is not that
// is never kept: Why says so, with the HTTP status.
func refusalOf(r request, code int, body []byte) *Refused {
	refused := &Refused{Call: r.call, On: r.on, Code: code}
	var answer struct {
		Error *struct {
			Status  string            `json:"status"`
			Details []json.RawMessage `json:"details"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &answer) != nil || answer.Error == nil || answer.Error.Status == "" {
		said := strconv.Itoa(code)
		if words := http.StatusText(code); words != "" {
			said += " " + words
		}
		refused.Why = "Google answered " + said + " without its error JSON"
		return refused
	}
	refused.Status = word(answer.Error.Status)
	for _, raw := range answer.Error.Details {
		var detail struct {
			Type     string `json:"@type"`
			Reason   string `json:"reason"`
			Domain   string `json:"domain"`
			Metadata struct {
				Service    string `json:"service"`
				Permission string `json:"permission"`
			} `json:"metadata"`
		}
		if json.Unmarshal(raw, &detail) != nil || detail.Type != "type.googleapis.com/google.rpc.ErrorInfo" {
			continue
		}
		refused.Reason, refused.Domain = word(detail.Reason), word(detail.Domain)
		refused.Service, refused.Permission = word(detail.Metadata.Service), word(detail.Metadata.Permission)
		break
	}
	if refused.Status == "" {
		refused.Why = "Google's error JSON named its status in what is not a word"
	}
	return refused
}

// word is text when it is one word of ASCII letters, digits, ".", "_" and
// "-", at most 128 bytes, as Google's status names, reasons, domains,
// services and permissions are, and empty otherwise: what Google's error
// JSON holds is kept only when it can name nobody and draw nothing on a
// terminal.
func word(text string) string {
	if len(text) > 128 {
		return ""
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '.' || c == '_' || c == '-') {
			return ""
		}
	}
	return text
}

// listing is one list the collector pages through: the request for its
// first page, the member of each page that holds its items, and the most
// pages it reads.
type listing struct {
	request
	items string // the page member holding the items, as workloadIdentityPools
	pages int    // the most pages read before the list is capped
	why   string // why pages is enough, for the limit line when it is not
}

// listed is what paging through a list gave: every item of every page
// read, in the order Google gave them, the list's status, and the refusal
// or the line saying why it is not whole when it is not.
type listed struct {
	items   []json.RawMessage
	status  string
	refused *Refused
	limit   string
}

// list reads every page of l. A page is asked for by the first page's URL
// and the nextPageToken the page before named, as pageToken, and nothing
// else: Google's pages say "If the end of the collection has been reached,
// the next_page_token field must be empty. This is the only way to
// communicate "end-of-collection" to users", and "The API may return fewer
// results than the number requested (including zero results), even if not
// at the end of the collection" (https://google.aip.dev/158). So a page
// with no items and a token is followed, and only a page with no token
// ends the list. Every page goes to the host the first one did, since the
// collector builds each URL itself.
func (c *collection) list(ctx context.Context, l listing) listed {
	items := []json.RawMessage{}
	r := l.request
	for page := 1; ; page++ {
		status := StatusPartial
		if page == 1 {
			status = StatusRefused
		}
		if page > l.pages {
			return listed{items: items, status: StatusPartial, limit: fmt.Sprintf(
				"%s%s was still paging after %d pages; %s, so the collector stopped there", l.call, onWords(l.on), l.pages, l.why)}
		}
		if page > 1 {
			r.reads = fmt.Sprintf("%s, page %d", l.reads, page)
		}
		body, refused := c.call(ctx, r)
		if refused != nil {
			return listed{items: items, status: status, refused: refused}
		}
		values, next, ok := pageOf(body, l.items)
		if !ok {
			return listed{items: items, status: status, refused: c.unanswered(r, http.StatusOK, fmt.Sprintf(
				"Google answered with what is not a page: a JSON object holding a list named %s, or none, and a string nextPageToken, or none", l.items))}
		}
		items = append(items, values...)
		if next == "" {
			return listed{items: items, status: StatusRead}
		}
		r.target = withPageToken(l.target, next)
	}
}

// withPageToken is target, the first page's URL, asking for the page token
// names.
func withPageToken(target, token string) string {
	separator := "?"
	if strings.Contains(target, "?") {
		separator = "&"
	}
	return target + separator + "pageToken=" + url.QueryEscape(token)
}

// onWords is " for <on>", or nothing for the project's own reads.
func onWords(on string) string {
	if on == "" {
		return ""
	}
	return " for " + on
}

// pageOf reads one page: the items of its items member and the token its
// nextPageToken names, empty when there is none. Google's JSON leaves out a
// list with no items, so a page without the member holds none. ok is false
// when the page is not a JSON object, its items member is not a list, its
// nextPageToken is not a string, or either is written twice or in another
// case, which could hide items or a page.
func pageOf(body []byte, member string) (values []json.RawMessage, next string, ok bool) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	if open, err := decoder.Token(); err != nil || open != json.Delim('{') {
		return nil, "", false
	}
	values = []json.RawMessage{}
	seen := map[string]bool{}
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return nil, "", false
		}
		name, _ := key.(string)
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return nil, "", false
		}
		var known string
		for _, n := range []string{member, "nextPageToken"} {
			if equalFoldASCII(name, n) {
				known = n
			}
		}
		switch {
		case known == "":
			continue
		case known != name || seen[known]:
			return nil, "", false
		}
		seen[known] = true
		if isKind(raw, 'n') {
			continue
		}
		if known == member {
			if !isKind(raw, '[') || json.Unmarshal(raw, &values) != nil {
				return nil, "", false
			}
			continue
		}
		if !isKind(raw, '"') || json.Unmarshal(raw, &next) != nil {
			return nil, "", false
		}
	}
	if _, err := decoder.Token(); err != nil {
		return nil, "", false
	}
	if values == nil {
		values = []json.RawMessage{}
	}
	return values, next, true
}

// sleepFor waits for d, or until ctx is done.
func sleepFor(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// noRedirects keeps every answer as Google gave it: its APIs answer a call
// of theirs without a redirect, and following one would send the token
// somewhere the collector did not choose.
func noRedirects(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

// errStopped marks a collection its context ended before it finished.
var errStopped = errors.New("the collection was stopped before it finished")

// equalFoldASCII is whether a and b are the same bytes but for the case of
// ASCII letters. It folds by hand, not with strings.EqualFold, whose
// Unicode tables are the compiling toolchain's.
func equalFoldASCII(a, b string) bool { return googleFold(a, b) }

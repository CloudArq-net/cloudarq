package azure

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
	"slices"
	"strconv"
	"strings"
	"time"
)

// The throttling rules: Microsoft Graph and Azure Resource Manager answer
// 429 when a caller is throttled, and Graph 503 when it is overloaded, and
// both say how long to wait in Retry-After. "Wait the number of seconds
// specified in the Retry-After header", and without one, "we recommend
// implementing an exponential backoff retry policy"
// (https://learn.microsoft.com/en-us/graph/throttling); ARM's answer
// "includes a Retry-After value"
// (https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/request-limits-and-throttling).
// The collector waits as asked up to maxWait a time, 1, 2 and 4 seconds
// without a value, and asks at most maxRetries times again before the
// throttle is the answer.
const (
	maxRetries = 3
	maxWait    = 60 * time.Second
)

// maxAnswer bounds one answer's body. Graph's largest page here is 999
// applications of four short members; an answer past this is not one the
// collector asked for, and is not read.
const maxAnswer = 32 << 20

// failure is what the bundle says of a call that did not give what it
// asked for: Microsoft's code and message, or unanswered and the
// collector's own words. Go's words for a call that failed are never kept:
// they hold the call's whole URL, and a page's holds the token Microsoft
// gave for it, whose meaning is Microsoft's alone.
type failure struct{ code, message string }

// unanswered is the code of a call Microsoft never answered, or answered
// without what was asked: its words are the collector's, not Microsoft's.
const unanswered = "Unanswered"

// get asks for target with s's token and returns the body Microsoft
// answered 2xx with. A 429 or 503 is asked again after the wait Microsoft
// gave; a 401 is asked again once, with the token renewed. Anything else is
// a failure, kept as Microsoft's code and message when the body is
// Microsoft's error JSON.
func (c *collection) get(ctx context.Context, s *session, service, target string) ([]byte, *failure) {
	token, turn, err := s.current(ctx)
	if err != nil {
		return nil, &failure{unanswered, err.Error()}
	}
	retries, reauthorized := 0, false
	for {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return nil, &failure{unanswered, notMade}
		}
		request.Header.Set("Authorization", "Bearer "+token.AccessToken)
		request.Header.Set("Accept", "application/json")
		answer, err := c.client.Do(request)
		if err != nil {
			return nil, &failure{unanswered, notAnswered(ctx, service, err)}
		}
		body, err := io.ReadAll(io.LimitReader(answer.Body, maxAnswer+1))
		closed := answer.Body.Close()
		switch {
		case err != nil || closed != nil:
			return nil, &failure{unanswered, service + "'s answer could not be read whole"}
		case len(body) > maxAnswer:
			return nil, &failure{unanswered, fmt.Sprintf("%s answered with more than %d bytes, which is not an answer the collector asked for", service, maxAnswer)}
		}
		status := answer.StatusCode
		switch {
		case status >= 200 && status <= 299:
			return body, nil
		case status == http.StatusUnauthorized && !reauthorized:
			reauthorized = true
			if renewed, renewedTurn, again := s.unauthorized(ctx, turn); again {
				token, turn = renewed, renewedTurn
				continue
			}
		case (status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable) && retries < maxRetries:
			wait := c.retryAfter(answer.Header.Get("Retry-After"), retries)
			retries++
			if err := c.sleep(ctx, wait); err != nil {
				return nil, &failure{unanswered, "the collection was stopped while it waited to ask again"}
			}
			if token, turn, err = s.current(ctx); err != nil {
				return nil, &failure{unanswered, err.Error()}
			}
			continue
		}
		return nil, refusalOf(service, status, body)
	}
}

// notMade is what the bundle says of a call no request could be made for.
const notMade = "the request could not be made"

// notAnswered is why a call got no answer, in fixed words that name the
// kind of failure and nothing Go said of it.
func notAnswered(ctx context.Context, service string, err error) string {
	var timeout interface{ Timeout() bool }
	switch {
	case ctx.Err() != nil:
		return "the collection was stopped before " + service + " answered"
	case errors.As(err, &timeout) && timeout.Timeout(), errors.Is(err, context.DeadlineExceeded):
		return service + " did not answer within the call's bound"
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return "the host's name did not resolve"
	}
	return "the request was not sent, or its answer was not received"
}

// retryAfter is how long to wait before asking again: Retry-After's
// seconds or its HTTP date, at most maxWait and never less than nothing,
// or 1, 2 and 4 seconds when Microsoft gave no value the collector reads.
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

// refusalOf keeps a refusal's code and message when its body is
// Microsoft's error JSON, {"error":{"code":…,"message":…}}, and nothing
// else of it: Graph's innerError holds a request ID and a date, which name
// the request and would make two collections of the same tenant differ.
// A body that is not that is never kept; the status alone is named.
func refusalOf(service string, status int, body []byte) *failure {
	var answer struct {
		Error *struct {
			Code    *string `json:"code"`
			Message *string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &answer) == nil && answer.Error != nil && answer.Error.Code != nil && *answer.Error.Code != "" {
		message := ""
		if answer.Error.Message != nil {
			message = *answer.Error.Message
		}
		return &failure{*answer.Error.Code, message}
	}
	said := strconv.Itoa(status)
	if words := http.StatusText(status); words != "" {
		said += " " + words
	}
	return &failure{unanswered, fmt.Sprintf("%s answered %s without Microsoft's error JSON", service, said)}
}

// listing is one list the collector pages through: where it starts, the
// member of each page that links the next, and what the bundle and
// --explain call it.
type listing struct {
	call    string   // the call as the bundle names it: method, host and path template
	on      string   // what the list is of, for a refusal line: empty for the tenant's own lists
	reads   string   // what the call reads, for --explain
	service string   // "Graph" or "ARM", for the collector's sentences
	session *session // whose token asks for it
	first   string   // the first page's URL
	next    string   // the page member that holds the next page's URL
	pages   int      // the most pages read before the list is capped
	why     string   // why pages is enough, for the limit line when it is not
}

// listed is what paging through a list gave: every item of every page
// read, in the order Microsoft gave them, the list's status, and the line
// saying why it is not whole when it is not.
type listed struct {
	items   []json.RawMessage
	status  string
	refused *Refused
	limit   string
}

// list reads every page of l. It follows each next page's URL whole, as
// Microsoft asks ("Use the entire URL", https://learn.microsoft.com/en-us/graph/paging),
// but only to the scheme, host and path of the list's first page: a next
// page elsewhere is not followed, and the list is partial. The token goes
// only to Microsoft's own host, and a next page on that host at another
// path, as /v1.0/users, would read people's objects into a list of
// applications.
func (c *collection) list(ctx context.Context, l listing) listed {
	first, err := url.Parse(l.first)
	if err != nil {
		return listed{status: StatusRefused, refused: &Refused{Call: l.call, On: l.on, Code: unanswered, Message: notMade}}
	}
	items := []json.RawMessage{}
	target := l.first
	for page := 1; ; page++ {
		status := StatusPartial
		if page == 1 {
			status = StatusRefused
		}
		if page > l.pages {
			return listed{items: items, status: StatusPartial, limit: fmt.Sprintf(
				"%s%s was still paging after %d pages; %s, so the collector stopped there", l.call, onWords(l.on), l.pages, l.why)}
		}
		reads := l.reads
		if page > 1 {
			reads = fmt.Sprintf("%s, page %d", l.reads, page)
		}
		c.explain(l.call, reads)
		body, fail := c.get(ctx, l.session, l.service, target)
		if fail != nil {
			return listed{items: items, status: status, refused: &Refused{Call: l.call, On: l.on, Code: fail.code, Message: fail.message}}
		}
		values, next, ok := pageOf(body, l.next)
		if !ok {
			return listed{items: items, status: status, refused: &Refused{Call: l.call, On: l.on, Code: unanswered, Message: fmt.Sprintf(
				"%s answered without a page of values: a JSON object holding one list named value and, when a page follows, its URL as a string", l.service)}}
		}
		items = append(items, values...)
		if next == "" {
			return listed{items: items, status: StatusRead}
		}
		if why := elsewhere(first, next); why != "" {
			return listed{items: items, status: StatusPartial, limit: fmt.Sprintf(
				"%s%s named its next page %s, so the collector did not follow it and the list is partial", l.call, onWords(l.on), why)}
		}
		target = next
	}
}

// onWords is " for <on>", or nothing for the tenant's own lists.
func onWords(on string) string {
	if on == "" {
		return ""
	}
	return " for " + on
}

// pageOf reads one page: the items of its value list, and the URL its
// next member names, empty when there is none or it is null. ok is false
// when the page is not a JSON object holding one list named value, or writes
// either member twice: Go keeps the last of two, so the items, or the pages
// that follow, of the other would be missing from a list said to be whole.
func pageOf(body []byte, next string) (values []json.RawMessage, link string, ok bool) {
	var page map[string]json.RawMessage
	if json.Unmarshal(body, &page) != nil || writtenTwice(body, "value", next) {
		return nil, "", false
	}
	if json.Unmarshal(page["value"], &values) != nil || values == nil {
		return nil, "", false
	}
	if raw, present := page[next]; present && !bytes.Equal(raw, []byte("null")) {
		if json.Unmarshal(raw, &link) != nil {
			return nil, "", false
		}
	}
	return values, link, true
}

// writtenTwice is whether body, a JSON object, has more than one member of
// any of names, read as JSON reads them: an escaped spelling is the name.
func writtenTwice(body []byte, names ...string) bool {
	decoder := json.NewDecoder(bytes.NewReader(body))
	if _, err := decoder.Token(); err != nil {
		return true
	}
	seen := map[string]bool{}
	for decoder.More() {
		name, err := decoder.Token()
		if err != nil {
			return true
		}
		member, _ := name.(string)
		if seen[member] && slices.Contains(names, member) {
			return true
		}
		seen[member] = true
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return true
		}
	}
	return false
}

// elsewhere is why a next page's URL is not one the collector follows, or
// empty when it is: the same scheme, host and path as the list's first
// page, in any case, and no user information. The words name the host and
// never the rest of the URL, which can hold anything.
func elsewhere(first *url.URL, next string) string {
	link, err := url.Parse(next)
	switch {
	case err != nil:
		return "with a URL that does not parse"
	case link.Host == "":
		return "without a host"
	case !equalFoldASCII(link.Scheme, first.Scheme) || !equalFoldASCII(link.Host, first.Host):
		return "at another scheme or host, " + link.Scheme + "://" + link.Host
	case link.User != nil:
		return "with user information before its host"
	case !equalFoldASCII(link.EscapedPath(), first.EscapedPath()):
		return "at another path than the list's own"
	}
	return ""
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

// noRedirects keeps every answer as Microsoft gave it: Graph and ARM
// answer a GET of theirs without a redirect, and following one would send
// the request somewhere the collector did not choose.
func noRedirects(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

// errStopped marks a collection its context ended before it finished.
var errStopped = errors.New("the collection was stopped before it finished")

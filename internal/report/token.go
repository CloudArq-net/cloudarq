package report

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/CloudArq-net/cloudarq/internal/errorf"
	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/jsonread"
	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/parse/casefold"
	"github.com/CloudArq-net/cloudarq/internal/registry"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// token is a pasted token's claims, in the order the token lists them: a
// string claim is its text, any other value its JSON as written, compacted,
// which is what the table shows.
type token struct {
	order  []string
	values map[trust.ClaimKey]string
	// null holds the claims whose value is JSON null, which the engine
	// compares as the empty string, as decoding null into a string leaves
	// it.
	null map[trust.ClaimKey]bool
	// shapes holds what a claim is when it is neither a string nor null: a
	// list, an object, a number or a boolean. AWS documents a string
	// condition as comparing a key to a string, and no rule for what one
	// compares in such a claim, so the engine compares none.
	shapes map[trust.ClaimKey]string
	// lists holds the members of each claim that is a list of one string
	// or more, which is how a token carries a claim of several values.
	lists   map[trust.ClaimKey][]string
	decoded bool // read from the middle segment of a whole token
}

// caller is the kind of principal a token describes.
type caller int

const (
	// neitherKnown is a token that names no issuer and carries no key of an
	// AWS principal's: it is read on its claims alone.
	neitherKnown caller = iota
	// issuedToken is a token that names its issuer: an identity provider
	// issued it, and it is presented through sts:AssumeRoleWithWebIdentity.
	issuedToken
	// awsPrincipal is a token that names no issuer and carries a key the
	// parser reads as a claim of an AWS principal's, as the admits view's
	// witness of an AWS principal's grant carries them.
	awsPrincipal
)

// kindRead is one way AWS may read the names that say what kind of
// principal a token describes: the kind the token then describes, and, for
// an issued token's, the issuer AWS reads for iss. For every reading but the
// engine's own, key is the name AWS reads, name the token's that the reading
// takes as key, which AWS may not, and as how name stands to key, as claim
// sets it.
type kindRead struct {
	kind      caller
	iss       string
	key, name string
	as        naming
}

// kindReads are the ways AWS may read what kind of principal the token
// describes. One naming an issuer is an issued token; one naming none that
// carries aws:PrincipalAccount, aws:PrincipalArn or aws:PrincipalOrgID, in
// any ASCII case, as AWS reads a context key's name, describes an AWS
// principal; any other is neither known. iss is a claim of the token's, not
// a context key, and is read as claim reads one.
//
// The first is the engine's: iss as written. Where the token names no
// issuer so, and carries one of those keys only under a name that is the
// key only if a letter outside ASCII folds onto another, the next reads
// that name as the key; and each of the token's other names that may be
// iss is a reading of iss.
func (t token) kindReads() []kindRead {
	iss := t.claim("iss", false)
	rs := []kindRead{{kind: issuedToken, iss: iss.value}}
	if !iss.present {
		rs[0].kind = neitherKnown
		for _, k := range aws.TenancyClaims() {
			r := t.claim(string(k), true)
			if r.present {
				rs = rs[:1]
				rs[0].kind = awsPrincipal
				break
			}
			if len(r.spelled) > 0 && len(rs) == 1 {
				rs = append(rs, kindRead{kind: awsPrincipal, key: string(k), name: r.spelled[0].claim, as: nameBeyondASCII})
			}
		}
	}
	for _, other := range iss.spelled {
		rs = append(rs, kindRead{kind: issuedToken, iss: other.value, key: "iss", name: other.claim, as: other.as})
	}
	return rs
}

// readToken accepts the decoded payload, a JSON object, or the whole
// token, whose middle segment is decoded first. Only the payload is read:
// a signature is not checked here.
func readToken(text []byte) (token, error) {
	if len(text) > MaxTokenBytes {
		return token{}, errorf.Errorf("the token is %d bytes; the engine reads up to %d", len(text), MaxTokenBytes)
	}
	trimmed := bytes.TrimSpace(text)
	tok := token{values: map[trust.ClaimKey]string{}, null: map[trust.ClaimKey]bool{}, shapes: map[trust.ClaimKey]string{}, lists: map[trust.ClaimKey][]string{}}
	if payload, ok := jwtPayload(trimmed); ok {
		trimmed, tok.decoded = payload, true
	}
	if err := nesting(trimmed, MaxTokenNesting, "token"); err != nil {
		return token{}, err
	}
	dec := jsonread.NewDecoder(trimmed)
	open, err := dec.Token()
	if err != nil || open != json.Delim('{') {
		return token{}, errors.New("the token is neither a decoded payload, a JSON object, nor a whole token with a payload segment")
	}
	for dec.More() {
		name, err := dec.Token()
		if err != nil {
			return token{}, errorf.Errorf("read the token's claims: %w", err)
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return token{}, errorf.Errorf("read the token's claims: %w", err)
		}
		claim := name.(string)
		if _, seen := tok.values[trust.ClaimKey(claim)]; !seen {
			tok.order = append(tok.order, claim)
		}
		tok.values[trust.ClaimKey(claim)] = claimText(raw)
		tok.null[trust.ClaimKey(claim)] = string(bytes.TrimSpace(raw)) == "null"
		tok.shapes[trust.ClaimKey(claim)] = shapeOf(raw)
		if members, ok := claimMembers(raw); ok {
			tok.lists[trust.ClaimKey(claim)] = members
		} else {
			delete(tok.lists, trust.ClaimKey(claim))
		}
	}
	if _, err := dec.Token(); err != nil {
		return token{}, errorf.Errorf("read the token's claims: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return token{}, errors.New("the token has bytes after its payload")
	}
	return tok, nil
}

// jwtPayload is the decoded middle segment of a three-segment token, when
// the text has that shape and the segment is base64url.
func jwtPayload(text []byte) ([]byte, bool) {
	parts := strings.Split(string(text), ".")
	if len(parts) != 3 || strings.ContainsAny(string(text), " \t\r\n{}") {
		return nil, false
	}
	claims := parts[1]
	for strings.HasSuffix(claims, "=") {
		claims = claims[:len(claims)-1]
	}
	payload, err := base64.RawURLEncoding.DecodeString(claims)
	if err != nil {
		return nil, false
	}
	return payload, true
}

// claimText is a claim's value as the table shows it: a string is its own
// text, and a number, a boolean, null, a list or an object is its JSON,
// compacted.
func claimText(raw json.RawMessage) string {
	var s string
	if err := jsonread.Unmarshal(raw, &s); err == nil {
		return s
	}
	return compacted(raw)
}

// compacted is raw, a JSON value the token's decoder has read, without the
// white space between its tokens, as json.Compact writes it: outside a
// string, JSON's white space is a space, a tab, a line feed or a carriage
// return, and a string, kept byte for byte, ends at the first quote no
// backslash escapes. json.Compact, which nothing else in the WebAssembly
// module calls, made the module 1,682 bytes larger, 461 once compressed
// with brotli; TestCompactedIsJSONCompact holds the two to the same text.
func compacted(raw []byte) string {
	b := make([]byte, 0, len(raw))
	inString, escaped := false, false
	for _, c := range raw {
		switch {
		case escaped:
			escaped = false
		case inString && c == '\\':
			escaped = true
		case c == '"':
			inString = !inString
		case !inString && (c == ' ' || c == '\t' || c == '\n' || c == '\r'):
			continue
		}
		b = append(b, c)
	}
	return string(b)
}

// claimMembers is the members of a claim that is a list of one string or more.
// An empty list, and one holding anything but a string, is not one: what
// AWS reads from either is not documented.
func claimMembers(raw json.RawMessage) ([]string, bool) {
	var items []json.RawMessage
	if jsonread.Unmarshal(raw, &items) != nil || len(items) == 0 {
		return nil, false
	}
	members := make([]string, len(items))
	for i, item := range items {
		if bytes.TrimSpace(item)[0] != '"' || jsonread.Unmarshal(item, &members[i]) != nil {
			return nil, false
		}
	}
	return members, true
}

// shapeOf names what a claim's value is when it is neither a string nor
// null, and is empty for those two. The decoder has read the value, so its
// first byte says which it is.
func shapeOf(raw json.RawMessage) string {
	switch bytes.TrimSpace(raw)[0] {
	case '"', 'n':
		return ""
	case '[':
		return "a list"
	case '{':
		return "an object"
	case 't', 'f':
		return "a boolean"
	}
	return "a number"
}

// keyRead is what AWS reads from a token for one condition key a grant holds:
// the claim it reads, and the value there, which the token may not carry.
type keyRead struct {
	claim   string
	value   string
	present bool
	null    bool // the token sets the claim to JSON null
	// shape is what the claim is when it is neither a string nor null, as
	// token.shapes holds it, and what AWS compares there is not known.
	shape string
	// members are the values the token carries in a list for a key whose
	// set is what one of the request's values must take, as readsAnyValue
	// says, read from a claim the census records the issuer's tokens may
	// carry with several values. AWS gives ForAnyValue:StringEquals and
	// ForAnyValue:StringLike as "At least one condition key value in the
	// request must match one of the values in your policy", so the key is
	// compared with each of them.
	members []string
	// unnamed is set when what AWS's table names as what it reads, held in
	// claim, is no claim a token is known to carry: a phrase, as Login with
	// Amazon's "User ID", or a spelling no vendor sentence ties to a claim
	// of that name. What the token carries for the key is then not known.
	unnamed bool
	// instead is the reading AWS takes instead when the token sets no value
	// for claim. It is held beside a claim set to the empty string or to
	// null, both of which the engine compares as the empty string, since
	// AWS does not say whether either is a value.
	instead *keyRead
	// as is how claim, the name the token carries the value under, stands
	// to the name AWS reads, as token.claim sets it.
	as naming
	// spelled are the readings of the token's other names that are, or may
	// be, the name AWS reads: AWS compares one of the values, and does not
	// say which, or the name is one only under a rule AWS does not
	// document. The reading is settled only where they all agree. Each
	// carries no other names of its own.
	spelled []keyRead
}

// list is the reading of the key that is a list, where one is.
func (r keyRead) list() (keyRead, bool) {
	readings := append([]keyRead{r}, r.spelled...)
	if r.instead != nil {
		readings = append(readings, *r.instead)
	}
	i := slices.IndexFunc(readings, func(r keyRead) bool { return r.shape == "a list" })
	return readings[max(i, 0)], i >= 0
}

// naming is how a name the token carries stands to the name AWS reads.
type naming int

const (
	// nameWritten is the name itself.
	nameWritten naming = iota
	// nameInAnyCase is a context key's name in other ASCII letter case, which
	// AWS reads as the key.
	nameInAnyCase
	// nameInOtherCase is a token claim's name in other ASCII letter case, which
	// AWS does not say whether it reads as the claim.
	nameInOtherCase
	// nameBeyondASCII is a name that is the one AWS reads only if a letter
	// outside ASCII folds onto another, which no AWS page documents.
	nameBeyondASCII
)

// readKey is what AWS reads for key from a token of issuer's. The census
// records the claim AWS reads each key it documents from, which is not
// always the claim of the key's name: oaud reads aud, and aud reads azp, or
// aud when the token sets no azp. A key the census does not record for the
// issuer is one the parser kept unread or as written, and reads the claim of
// its own name.
//
// A key the census does not record is a context key AWS fills when it is a
// service's, as aws.IsServiceKey tells one from a provider's claim: an AWS
// principal's own keys, which a payload describing one carries as a policy
// names them. Any other name is a claim of a token's.
func (tok token) readKey(issuer trust.IssuerRef, key trust.ClaimKey) keyRead {
	read, documented := registry.AWSConditionKeyClaim(issuer, string(key))
	switch {
	case !documented:
		return tok.claim(string(key), aws.IsServiceKey(key))
	case read.Claim == "":
		return keyRead{claim: read.Table, unnamed: true}
	}
	anyValue := readsAnyValue(issuer, key)
	named := func(claim string) keyRead {
		r := tok.namedClaim(claim)
		if anyValue && !r.unnamed && registry.CarriesSeveralValues(issuer, claim) {
			r.members = tok.lists[trust.ClaimKey(r.claim)]
			for i := range r.spelled {
				r.spelled[i].members = tok.lists[trust.ClaimKey(r.spelled[i].claim)]
			}
		}
		return r
	}
	r := named(read.Claim)
	if read.Fallback == "" || r.unnamed {
		return r
	}
	instead := named(read.Fallback)
	switch {
	case !r.present:
		// A name that may be the claim AWS prefers stays a reading beside
		// the one AWS takes when the token sets none.
		instead.spelled = append(instead.spelled, r.spelled...)
		return instead
	case r.value == "":
		// The other names of the claim AWS may read instead are readings
		// beside this one: the key is open where any of the values AWS may
		// compare disagrees with another, wherever it is held.
		r.spelled, instead.spelled = append(r.spelled, instead.spelled...), nil
		r.instead = &instead
	}
	return r
}

// namedClaim is the token's value for a claim as AWS's table writes its
// name, which may be a phrase no token's payload holds.
func (tok token) namedClaim(claim string) keyRead {
	if _, named := trust.Claim(claim); !named {
		return keyRead{claim: claim, unnamed: true}
	}
	return tok.claim(claim, false)
}

// claim is what AWS reads from the token under name: the value of one of
// the token's names that is certainly name, or none, and beside it a
// reading for each other name that is, or may be, name.
//
// contextKey is set when name is a context key AWS fills, which a payload
// describing an AWS principal carries as a policy names it. "Context key
// names are not case-sensitive. For example, including the aws:SourceIP
// context key is equivalent to testing for AWS:SourceIp."
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition.html,
// read 2026-12-05). The sentence names no exception, and the pages listing
// the keys the engine reads, aws:PrincipalArn,
// aws:PrincipalAccount, aws:PrincipalOrgID and sts:ExternalId
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html
// and https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html,
// read 2026-12-05), say nothing otherwise, so the name in any ASCII case is
// the key, compared as the registry compares keys. A payload may carry the
// key twice, in two cases: AWS says of tag keys, which it also reads without
// regard to case, that a condition "matches both tags, but only one value
// matches", and not which (the condition element's page, above), so each is
// a reading.
//
// Otherwise name is a claim of a token's. A provider's condition key is a
// context key too, and the parser reads its name without regard to case;
// what no page says is how AWS fills the key from the token. AWS names the
// key after a claim, "Define condition keys using the name of the OIDC
// provider (token.actions.githubusercontent.com) followed by a claim
// (:aud)", maps each key to the claim it reads from, and says nothing of a
// claim whose name differs in case from that one, for OIDC providers or for
// SAML assertions (the IAM and AWS STS keys page). A token's claim names
// are case-sensitive: "This name is case sensitive." (RFC 7519,
// https://www.rfc-editor.org/rfc/rfc7519#section-10.1.1). So only name as written
// is certainly the claim, and a name in other ASCII case may be.
//
// For either, a name that is this one only if a letter outside ASCII folds
// onto another may be it: no AWS page documents a folding for one, and the
// engine reads it under the widest one, as the parser reads such a key.
//
// The reading is of the name as written, or, where the token does not carry
// it so, of the first other name, in the token's order, that is certainly
// it.
func (tok token) claim(name string, contextKey bool) keyRead {
	read := keyRead{claim: name}
	for _, held := range tok.order {
		as, spelled := namingOf(held, name, contextKey)
		if !spelled {
			continue
		}
		k := trust.ClaimKey(held)
		r := keyRead{claim: held, value: tok.values[k], present: true, null: tok.null[k], shape: tok.shapes[k], as: as}
		// Each statement stands alone: in one assignment, r would be read
		// before its other names were set.
		switch {
		case !read.present && as <= nameInAnyCase:
			r.spelled = read.spelled
			read = r
		case as == nameWritten:
			// A context key's name in another case came first, and is
			// another name for the one written.
			others := read.spelled
			read.spelled = nil
			r.spelled = append(others, read)
			read = r
		default:
			read.spelled = append(read.spelled, r)
		}
	}
	return read
}

// namingOf is how held, a name the token carries, stands to name, the one
// AWS reads, and false when it is not name under any folding.
func namingOf(held, name string, contextKey bool) (naming, bool) {
	switch {
	case held == name:
		return nameWritten, true
	case registry.EqualFoldASCII(held, name) && contextKey:
		return nameInAnyCase, true
	case registry.EqualFoldASCII(held, name):
		return nameInOtherCase, true
	case (beyondASCIIBytes(held) || beyondASCIIBytes(name)) && casefold.Wide(held) == casefold.Wide(name):
		return nameBeyondASCII, true
	}
	return 0, false
}

// beyondASCIIBytes reports whether s holds a byte outside ASCII. Two names
// that hold none are one under the widest folding exactly when they are one
// under ASCII's, so only such a name is spelled wide, which allocates.
func beyondASCIIBytes(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return true
		}
	}
	return false
}

// readFrom is the claim the reading's value comes from, when that is not
// key itself: a claim of another name, as oaud reads aud, or a name that
// is key only under a rule AWS does not document. A context key's name in
// another case is the key.
func (r keyRead) readFrom(key string) string {
	if r.claim == key || r.as == nameInAnyCase {
		return ""
	}
	return r.claim
}

// claims are the claims the reading reads: its own, the one AWS reads
// instead when the token leaves which it reads open, and every other name
// that is, or may be, the one AWS reads, which the key's row speaks for.
func (r keyRead) claims() []string {
	out := []string{r.claim}
	if r.instead != nil {
		out = append(out, r.instead.claim)
	}
	for i := range r.spelled {
		out = append(out, r.spelled[i].claim)
	}
	return out
}

// folds reports that whether the token's value for the reading, or one of
// its members, is among what s admits rests on how AWS folds a letter
// outside ASCII with case variants of its own, which no AWS page documents.
func (r keyRead) folds(s eval.StringSet) bool {
	if r.members != nil {
		return slices.ContainsFunc(r.members, func(m string) bool { return eval.Decide(s, m) == eval.Undecided })
	}
	return r.present && eval.Decide(s, r.value) == eval.Undecided
}

// verdict is whether a reading meets a constraint: it does, it does not,
// or the token leaves the reading open and its readings disagree.
type verdict int

const (
	misses verdict = iota
	meets
	open
)

// against is the reading's verdict on a constraint, as settled gives it.
func (r keyRead) against(s eval.StringSet) verdict {
	v, _ := r.settled(s)
	return v
}

// settled is the reading's verdict on a constraint: its own, alone, where
// every other name the token may carry the key under agrees, and open where
// one does not, with the index in spelled of the first that does not, or -1.
func (r keyRead) settled(s eval.StringSet) (verdict, int) {
	v := r.alone(s)
	for i := range r.spelled {
		if v != open && r.spelled[i].alone(s) != v {
			return open, i
		}
	}
	return v, -1
}

// alone is the verdict of the reading's own name on a constraint. An absent
// claim meets only a constraint that admits everything, as the engine's
// Admits holds. A reading with members meets a constraint one of them is
// in, and misses one none is in. What AWS compares in a claim no token is
// known to carry, or in one that is not a string, is not known, and the
// verdict is open; so is it for a value whose match ignoring case rests on
// a folding AWS does not document, and for members under a constraint not
// evaluated.
func (r keyRead) alone(s eval.StringSet) verdict {
	if r.members != nil && !eval.IsUnknown(s) {
		switch {
		case slices.ContainsFunc(r.members, func(m string) bool { return eval.Decide(s, m) == eval.Inside }):
			return meets
		case r.folds(s):
			return open
		}
		return misses
	}
	if r.unnamed || r.shape != "" || r.folds(s) {
		return open
	}
	v := misses
	if r.present && s.Contains(r.value) || !r.present && s.IsTop() {
		v = meets
	}
	if r.instead != nil && r.instead.against(s) != v {
		return open
	}
	return v
}

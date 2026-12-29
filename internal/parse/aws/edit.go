package aws

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/CloudArq-net/cloudarq/internal/errorf"
	"github.com/CloudArq-net/cloudarq/internal/parse/casefold"
)

// Removed is what RemovePrincipal takes out of a policy to remove one
// principal: the least that takes the principal out and leaves every other
// byte as it was.
type Removed int

const (
	// RemovedPrincipal is the principal alone, out of a list of its kind
	// that names others.
	RemovedPrincipal Removed = iota + 1
	// RemovedKind is the member of Principal the principal is the only
	// value of, as "AWS": "111122223333", beside other members.
	RemovedKind
	// RemovedStatement is the statement, whose Principal names nothing but
	// the principal.
	RemovedStatement
)

// RemovePrincipal is raw with one principal removed: the one whose string
// literal is written at [start, end), as Written reads it. It removes the
// least that takes that principal out: the principal from a list of its
// kind that names others, with the comma beside it; the member of Principal
// the principal is the only value of, beside other members; or, when the
// Principal member it sits in names nothing else, the statement, out of the
// Statement member that holds it. Every other byte stays as written. What
// removing it does to who the policy lets in is not decided here: whoever
// asks reads the result again.
//
// It refuses, and returns no bytes, unless the bytes at [start, end) are
// exactly one principal string under a Principal member of a statement, and
// that statement writes its Effect once, as "Allow", and writes no
// NotPrincipal. Removing a principal from a Deny, or from beside a
// NotPrincipal, which names who is excluded rather than who is admitted,
// can let more in. Offsets that land anywhere else are refused, never moved
// to the nearest principal: a guessed edit is an edit to something the
// caller did not name.
func RemovePrincipal(raw []byte, start, end int) ([]byte, Removed, error) {
	root, err := parseTree(raw)
	if err != nil {
		return nil, 0, errorf.Errorf("the policy is not read: %w", err)
	}
	if root.kind != kindObject {
		return nil, 0, errors.New("the policy is not an object")
	}
	for i, m := range root.members {
		if m.name != "Statement" {
			continue
		}
		if m.value.kind == kindObject {
			if r, found := locate(m.value, start, end); found {
				return r.remove(raw, root, i)
			}
			continue
		}
		if m.value.kind != kindArray {
			continue
		}
		for j, s := range m.value.items {
			if s.kind != kindObject {
				continue
			}
			if r, found := locate(s, start, end); found {
				return r.remove(raw, m.value, j)
			}
		}
	}
	return nil, 0, errorf.Errorf("the bytes at %d-%d are not one principal written under a statement's Principal", start, end)
}

// located is where a principal string sits in a statement: the statement,
// the Principal value that holds it, the member of that value it is under
// and, for a principal in a list, its index in the list; principal is nil
// for a Principal that is the string itself.
type located struct {
	statement, principal *value
	member               int // the index of the member of principal the string is under
	item                 int // the string's index in that member's list, -1 when it is the member's value
}

// locate finds the principal string written at [start, end) under a
// Principal member of s.
func locate(s *value, start, end int) (located, bool) {
	at := func(v *value) bool { return v.kind == kindString && v.start == start && v.end == end }
	for _, m := range s.members {
		if m.name != "Principal" {
			continue
		}
		if at(m.value) {
			return located{statement: s}, true
		}
		if m.value.kind != kindObject {
			continue
		}
		for k, pm := range m.value.members {
			if at(pm.value) {
				return located{statement: s, principal: m.value, member: k, item: -1}, true
			}
			if pm.value.kind != kindArray {
				continue
			}
			for i, item := range pm.value.items {
				if at(item) {
					return located{statement: s, principal: m.value, member: k, item: i}, true
				}
			}
		}
	}
	return located{}, false
}

// remove cuts the principal out of raw, once the statement it sits in is
// one a principal may be removed from. holder is the value that holds the
// statement, the root object or the Statement member's list, and at is the
// statement's index in it.
func (l located) remove(raw []byte, holder *value, at int) ([]byte, Removed, error) {
	effects, allow, notPrincipal := 0, false, false
	for _, m := range l.statement.members {
		switch m.name {
		case "Effect":
			effects++
			allow = m.value.kind == kindString && m.value.text == "Allow"
		case "NotPrincipal":
			notPrincipal = true
		}
	}
	switch {
	case effects != 1 || !allow:
		return nil, 0, errors.New(`the statement does not write its Effect once, as "Allow", and a principal is removed only from an Allow statement, since removing one from a Deny lets more in`)
	case notPrincipal:
		return nil, 0, errors.New("the statement writes NotPrincipal, which names who is excluded rather than who is admitted, and removing a principal beside it may let more in")
	}
	if l.principal == nil {
		return cutElement(raw, holder, at), RemovedStatement, nil
	}
	list := l.principal.members[l.member].value
	switch {
	case l.item >= 0 && len(list.items) > 1:
		return cutElement(raw, list, l.item), RemovedPrincipal, nil
	case len(l.principal.members) > 1:
		return cutElement(raw, l.principal, l.member), RemovedKind, nil
	}
	return cutElement(raw, holder, at), RemovedStatement, nil
}

// cutElement is raw without element i of c, an object's member or a list's
// item, and the separator beside it: up to where the next element starts,
// or, for the last of several, from where the one before it ends. An only
// element goes with everything between c's delimiters, leaving {} or [].
// A member starts at its name.
func cutElement(raw []byte, c *value, i int) []byte {
	starts, ends := c.elements()
	from, to := starts[i], ends[i]
	switch {
	case len(starts) == 1:
		from, to = c.start+1, c.end-1
	case i < len(starts)-1:
		to = starts[i+1]
	default:
		from = ends[i-1]
	}
	return slices.Concat(raw[:from], raw[to:])
}

// LetNoOneIn is the trust policy that lets no one in, written to replace
// raw where removing a principal would leave raw with no statement, a
// policy IAM refuses: "MalformedPolicyDocument: Could not parse the policy:
// Statement is empty!". Its one statement denies sts:AssumeRole, the action
// an AWS principal assumes a role through (assumeActions), to every AWS
// principal, which IAM accepts as a trust policy. It is not the Deny that
// keeps everyone out: with no Allow statement the policy lets no one in
// through any action, and the Deny is there because a trust policy needs a
// statement. The Version raw writes comes first, its value as written;
// raw's other members do not. A policy that writes no Version gets none.
// A Version IAM refuses is refused here, since the result would keep it
// and IAM would refuse that too: written more than once ("Duplicate JSON
// key: Version."), not a string ("The text does not match the expected
// JSON data type String."), or a string that is neither language version
// ("The version 2013-10-17 is not valid. Use one of the following
// versions: 2008-10-17, 2012-10-17."), in IAM Access Analyzer's words for
// an AWS::IAM::AssumeRolePolicyDocument. What the result admits is not
// decided here: whoever asks reads it again.
// versionKept ends the refusal of a Version IAM refuses: why it refuses
// the replacement too.
const versionKept = ", which IAM refuses, and the policy that would replace it keeps the Version as written"

func LetNoOneIn(raw []byte) ([]byte, error) {
	root, err := parseTree(raw)
	if err != nil {
		return nil, errorf.Errorf("the policy is not read: %w", err)
	}
	if root.kind != kindObject {
		return nil, errors.New("the policy is not an object")
	}
	var version *value
	for _, m := range root.members {
		if m.name != "Version" {
			continue
		}
		if version != nil {
			return nil, errors.New("the policy writes Version more than once" + versionKept)
		}
		version = m.value
	}
	out := []byte("{\n")
	if version != nil {
		switch {
		case version.kind != kindString:
			return nil, errors.New("Version is " + describe(version) + ", not a string" + versionKept)
		case version.text != "2012-10-17" && version.text != "2008-10-17":
			return nil, errors.New("Version " + strconv.QuoteToASCII(version.text) + ` is neither "2012-10-17" nor "2008-10-17"` + versionKept)
		}
		out = append(append(append(out, `  "Version": `...), version.bytes()...), ",\n"...)
	}
	return append(out, `  "Statement": [
    {
      "Sid": "DenyEveryone",
      "Effect": "Deny",
      "Principal": {"AWS": "*"},
      "Action": "sts:AssumeRole"
    }
  ]
}`...), nil
}

// elements are where each element of an object or a list starts and ends.
func (v *value) elements() (starts, ends []int) {
	for _, m := range v.members {
		starts, ends = append(starts, m.start), append(ends, m.value.end)
	}
	for _, item := range v.items {
		starts, ends = append(starts, item.start), append(ends, item.end)
	}
	return starts, ends
}

// Added is what AddCondition writes to narrow a statement: the least that
// makes the statement require one key to be one value under StringEquals.
type Added int

const (
	// AddedCondition is a Condition, written where the statement writes
	// none, holding the one block and the one key.
	AddedCondition Added = iota + 1
	// AddedOperator is a StringEquals block, written where the Condition
	// writes none, holding the one key.
	AddedOperator
	// AddedKey is the key, written in the StringEquals block, which does
	// not name it.
	AddedKey
	// AddedNarrowed is the list the StringEquals block names the key with,
	// which holds the value and others, replaced by the value alone.
	AddedNarrowed
)

// Addition is the one change AddCondition makes: what it wrote, and where.
// The policy it leaves is raw[:Offset] + Text + raw[Offset+Length:], so a
// caller can say the change, or make it again, from the original's bytes.
type Addition struct {
	Added Added
	// Offset is where in the original the change is made; Length is how
	// many of the original's bytes it replaces, 0 but for AddedNarrowed;
	// and Text is what is written there.
	Offset, Length int
	Text           string
	// Key is the condition key as the policy left writes it: the key named
	// where the change writes it, and the policy's own spelling of it where
	// the change replaces the list the policy names it with.
	Key string
}

// narrowOperator is the one operator AddCondition writes under: an exact
// match on the value, compared as AWS compares StringEquals, with case.
const narrowOperator = "StringEquals"

// variableStart is what AWS reads, in a policy of the 2012 language, as
// the start of a policy variable, which it replaces with a value of the
// request before it compares: AddCondition writes text alone, and reads a
// list as text alone, so a value holding it is refused whichever Version
// the document writes. variableWords ends that refusal.
const (
	variableStart = "${"
	variableWords = ` holds "${", which AWS reads as the start of a policy variable, and the engine writes and compares text alone`
)

// otherSpelling is the first member of o, an object, whose name is not
// name but is spelt as it under a case folding, and whether there is one:
// the reader reads only the spelling AWS documents (parseStatement,
// parseConditions), and which of the two IAM would read is not known.
func otherSpelling(o *value, name string) (string, bool) {
	for _, m := range o.members {
		if m.name != name && casefold.Wide(m.name) == casefold.Wide(name) {
			return m.name, true
		}
	}
	return "", false
}

// spelledOtherwise is the refusal of an edit beside other, a member spelt
// as name under another case.
func spelledOtherwise(other, name string) error {
	return errors.New("the member " + strconv.QuoteToASCII(other) + " is spelt as " + name + " under another case, which the engine does not read as " + name + ", and which of the two IAM reads is not known")
}

// AddCondition is raw with the statement written at [start, end) made to
// require key to be want under StringEquals, and the change it made. A
// statement's conditions all hold at once, so the edit lets in no token the
// statement did not let in before, which whoever asks proves by reading the
// result again. It writes the least that does: where the statement writes
// no Condition, one, after its last member; where the Condition writes no
// StringEquals block, one, after its last block; where the block does not
// name the key under any spelling AWS may read as it, the key, after the
// block's last key; each with the separators the object it goes in already
// writes. Where the block names the key with a list holding want and
// others, it replaces the list with want. Every other byte stays as
// written.
//
// It refuses, and returns no bytes, unless [start, end) is exactly one
// statement's object under a Statement member, and that statement writes
// its Effect once, as "Allow": a condition on a Deny narrows what it
// refuses, and so lets more in. It refuses a Condition or a StringEquals
// block written more than once, or as anything but an object, since which
// copy IAM keeps is not known; a key the block writes more than once under
// spellings that may be one key; a key the block names with want
// alone already, where there is nothing to narrow; and a key it names with
// a value that is not a list holding want, where the edit would let no one
// in, or be one whose effect the engine has not read. It refuses an empty
// key or want, which names nothing; a want holding "${", or a value the
// block names the key with that holds it, list items included, which AWS
// may read as a policy variable (variableStart); and an Effect, a
// Condition or a StringEquals spelt under another case beside where it
// would write, which the reader does not read as the member, and of which
// which one IAM reads is not known. And it refuses where an operator block
// of the Condition but StringEquals itself names the key, under any
// spelling that folds to it, ForAnyValue:StringEquals,
// StringEqualsIfExists, StringNotEquals, StringLike and Null among them:
// what the two let in together is not what StringEquals lets in alone.
//
// Given also, it makes the statement require each of those keys to be its
// value too, written after key in the one place it writes key, as one
// change; it refuses two keys that are one under a case folding, each
// refusal above of any of the keys or values, and a StringEquals block
// that names any of them already, where two places would change.
func AddCondition(raw []byte, start, end int, key, want string, also ...Pair) ([]byte, Addition, error) {
	pairs := append([]Pair{{Key: key, Want: want}}, also...)
	for k, p := range pairs {
		switch {
		case !utf8.ValidString(p.Key) || !utf8.ValidString(p.Want):
			return nil, Addition{}, errors.New("the key or the value is not UTF-8, and a policy is")
		case p.Key == "" || p.Want == "":
			return nil, Addition{}, errors.New("the key or the value is empty, and names nothing")
		case strings.Contains(p.Want, variableStart):
			return nil, Addition{}, errors.New("the value " + strconv.QuoteToASCII(p.Want) + variableWords)
		case slices.ContainsFunc(pairs[:k], func(q Pair) bool { return casefold.Wide(q.Key) == casefold.Wide(p.Key) }):
			return nil, Addition{}, errors.New("the key " + strconv.QuoteToASCII(p.Key) + " is named twice, under spellings AWS may read as one key")
		}
	}
	root, err := parseTree(raw)
	if err != nil {
		return nil, Addition{}, errorf.Errorf("the policy is not read: %w", err)
	}
	if root.kind != kindObject {
		return nil, Addition{}, errors.New("the policy is not an object")
	}
	for _, m := range root.members {
		if m.name != "Statement" {
			continue
		}
		statements := []*value{m.value}
		if m.value.kind == kindArray {
			statements = m.value.items
		}
		for _, s := range statements {
			if s.kind == kindObject && s.start == start && s.end == end {
				return addTo(raw, s, pairs)
			}
		}
	}
	return nil, Addition{}, errorf.Errorf("the bytes at %d-%d are not one statement written under Statement", start, end)
}

// Pair is a condition key, and the one value AddCondition makes it require.
type Pair struct{ Key, Want string }

// written is the members that require each of pairs, in order, with colon
// between a name and its value, and a comma, spaced as colon is, between
// two members.
func written(pairs []Pair, colon string) string {
	members := make([]string, len(pairs))
	for k, p := range pairs {
		members[k] = jsonString(p.Key) + colon + jsonString(p.Want)
	}
	comma := ","
	if strings.Contains(colon, " ") {
		comma = ", "
	}
	return strings.Join(members, comma)
}

// addTo makes the addition to statement s, once it is one a condition may
// be added to.
func addTo(raw []byte, s *value, pairs []Pair) ([]byte, Addition, error) {
	key, want := pairs[0].Key, pairs[0].Want
	for _, name := range []string{"Effect", "Condition"} {
		if other, found := otherSpelling(s, name); found {
			return nil, Addition{}, spelledOtherwise(other, name)
		}
	}
	effects, allow := 0, false
	var conditions []*value
	for _, m := range s.members {
		switch m.name {
		case "Effect":
			effects++
			allow = m.value.kind == kindString && m.value.text == "Allow"
		case "Condition":
			conditions = append(conditions, m.value)
		}
	}
	switch {
	case effects != 1 || !allow:
		return nil, Addition{}, errors.New(`the statement does not write its Effect once, as "Allow", and a condition is added only to an Allow statement, since a condition on a Deny lets more in`)
	case len(conditions) > 1:
		return nil, Addition{}, errors.New("the statement writes Condition more than once, and which one IAM keeps is not known")
	case len(conditions) == 0:
		colon := colonOf(raw, s)
		return splice(raw, AddedCondition, s, key, `"Condition"`+colon+`{"`+narrowOperator+`"`+colon+`{`+written(pairs, colon)+`}}`)
	}
	condition := conditions[0]
	if condition.kind != kindObject {
		return nil, Addition{}, errors.New("Condition is " + describe(condition) + ", not an object")
	}
	if other, found := otherSpelling(condition, narrowOperator); found {
		return nil, Addition{}, spelledOtherwise(other, narrowOperator)
	}
	for _, p := range pairs {
		if operator, found := otherOperator(condition, p.Key); found {
			return nil, Addition{}, errors.New("the Condition names " + strconv.QuoteToASCII(p.Key) + " under " + strconv.QuoteToASCII(operator) + " as well, and a condition is added only where " + narrowOperator + " alone names the key, since what the two let in together is not what " + narrowOperator + " lets in")
		}
	}
	var blocks []*value
	for _, m := range condition.members {
		if m.name == narrowOperator {
			blocks = append(blocks, m.value)
		}
	}
	switch {
	case len(blocks) > 1:
		return nil, Addition{}, errors.New("the Condition writes " + narrowOperator + " more than once, and which block IAM keeps is not known")
	case len(blocks) == 0:
		colon := colonOf(raw, s, condition)
		return splice(raw, AddedOperator, condition, key, `"`+narrowOperator+`"`+colon+`{`+written(pairs, colon)+`}`)
	}
	block := blocks[0]
	if block.kind != kindObject {
		return nil, Addition{}, errors.New(narrowOperator + " is " + describe(block) + ", not an object")
	}
	var named []member
	for _, m := range block.members {
		if casefold.Wide(m.name) == casefold.Wide(key) {
			named = append(named, m)
		}
		if len(pairs) > 1 && slices.ContainsFunc(pairs, func(p Pair) bool { return casefold.Wide(m.name) == casefold.Wide(p.Key) }) {
			return nil, Addition{}, errors.New("the " + narrowOperator + " block names " + strconv.QuoteToASCII(m.name) + " already, and several keys are added only to a block that names none of them, so that the change is made in one place")
		}
	}
	switch len(named) {
	case 0:
		colon := colonOf(raw, s, block, condition)
		return splice(raw, AddedKey, block, key, written(pairs, colon))
	case 1:
		return narrowed(raw, named[0].value, named[0].name, want)
	}
	return nil, Addition{}, errors.New("the " + narrowOperator + " block writes " + strconv.QuoteToASCII(key) + " more than once, under spellings AWS may read as one key, and which IAM keeps is not known")
}

// otherOperator is the first operator block of condition, an object, but
// StringEquals itself, that names key under a spelling that folds to it,
// and whether there is one: ForAnyValue:StringEquals, StringEqualsIfExists,
// StringNotEquals, StringLike and Null among them.
func otherOperator(condition *value, key string) (string, bool) {
	for _, m := range condition.members {
		if m.name == narrowOperator {
			continue
		}
		for _, k := range m.value.members {
			if casefold.Wide(k.name) == casefold.Wide(key) {
				return m.name, true
			}
		}
	}
	return "", false
}

// narrowed replaces v, the value the StringEquals block names key with, by
// want, where v is a list that holds want and others. key is the block's
// own spelling of the key.
func narrowed(raw []byte, v *value, key, want string) ([]byte, Addition, error) {
	requires := narrowOperator + " already requires " + strconv.QuoteToASCII(key) + " to be "
	switch v.kind {
	case kindString:
		if strings.Contains(v.text, variableStart) {
			return nil, Addition{}, errors.New("the value " + narrowOperator + " names " + strconv.QuoteToASCII(key) + " with, " + strconv.QuoteToASCII(v.text) + "," + variableWords)
		}
		if v.text == want {
			return nil, Addition{}, errors.New(requires + strconv.QuoteToASCII(want) + ", so there is nothing to narrow")
		}
		return nil, Addition{}, errors.New(requires + strconv.QuoteToASCII(v.text) + ", and requiring " + strconv.QuoteToASCII(want) + " beside it would let no one in")
	case kindArray:
	default:
		return nil, Addition{}, errors.New("the value " + narrowOperator + " names " + strconv.QuoteToASCII(key) + " with is " + describe(v) + ", not a string or a list of strings")
	}
	held := false
	for _, item := range v.items {
		if item.kind != kindString {
			return nil, Addition{}, errors.New("the list " + narrowOperator + " names " + strconv.QuoteToASCII(key) + " with holds " + describe(item) + ", not a string")
		}
		if strings.Contains(item.text, variableStart) {
			return nil, Addition{}, errors.New("the list " + narrowOperator + " names " + strconv.QuoteToASCII(key) + " with holds " + strconv.QuoteToASCII(item.text) + "," + variableWords + ", so what the list lets in is not read")
		}
		held = held || item.text == want
	}
	switch {
	case !held:
		return nil, Addition{}, errors.New(requires + "one of " + describe(v) + ", which does not hold " + strconv.QuoteToASCII(want) + ", so requiring it would let no one in")
	case len(v.items) == 1:
		return nil, Addition{}, errors.New(requires + strconv.QuoteToASCII(want) + ", so there is nothing to narrow")
	}
	text := jsonString(want)
	at := Addition{Added: AddedNarrowed, Offset: v.start, Length: v.end - v.start, Text: text, Key: key}
	return slices.Concat(raw[:v.start], []byte(text), raw[v.end:]), at, nil
}

// splice writes member, a member's text naming key, into object o as its
// last member: after the last member it has, with a comma and the
// whitespace that precedes that member, or, in an object with none, just
// inside its brace.
func splice(raw []byte, added Added, o *value, key, member string) ([]byte, Addition, error) {
	at := Addition{Added: added, Offset: o.start + 1, Text: member, Key: key}
	if n := len(o.members); n > 0 {
		last := o.members[n-1]
		lead := last.start
		for lead > o.start+1 && strings.IndexByte(" \t\n\r", raw[lead-1]) >= 0 {
			lead--
		}
		at.Offset, at.Text = last.value.end, ","+string(raw[lead:last.start])+member
	}
	return slices.Concat(raw[:at.Offset], []byte(at.Text), raw[at.Offset:]), at, nil
}

// colonOf is the separator written between a member's name and its value,
// as ": " or ":", by the last member of the first of inner that has one, or
// else of s, the statement, which writes Effect and so has one.
func colonOf(raw []byte, s *value, inner ...*value) string {
	o := s
	for _, in := range inner {
		if len(in.members) > 0 {
			o = in
			break
		}
	}
	last := o.members[len(o.members)-1]
	return string(raw[nameEnd(raw, last.start):last.value.start])
}

// nameEnd is where the string literal that starts at start, a member's
// name, ends: past its closing quote.
func nameEnd(raw []byte, start int) int {
	i := start + 1
	for raw[i] != '"' {
		if raw[i] == '\\' {
			i++
		}
		i++
	}
	return i + 1
}

// jsonString is s as a JSON string literal: a quote, a backslash and a
// control character escaped, every other rune as it is.
func jsonString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r < 0x20:
			const digits = "0123456789abcdef"
			b.WriteString(`\u00`)
			b.WriteByte(digits[r>>4])
			b.WriteByte(digits[r&0xF])
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

package report

import (
	"slices"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/ring"
)

// Whose resources a service acts for, where its place turns on that
// (sourcesRead), is read of the conditions its grant keeps unread, and said
// of them too: an answer keeps no other copy, so a re-mark reads and says
// the same (heldAgain, heldWordsAgain).

// keptCondition is a condition as unreadOf writes one.
type keptCondition struct {
	operator, key string // lower-cased
	values        []string
}

// keptConditionOf reads back an entry unreadOf wrote. A key may hold a space,
// so it ends where a list of values begins; an entry with none is read as
// a key alone, which names no key of AWS's.
func keptConditionOf(entry string) keptCondition {
	operator, rest, _ := strings.Cut(entry, " ")
	for at := range rest {
		if values, ok := quotedList(rest[at:]); ok && at > 0 && rest[at-1] == ' ' {
			return keptCondition{operator, rest[:at-1], values}
		}
	}
	return keptCondition{operator, rest, nil}
}

// ofSource reports whether the condition is on aws:SourceAccount or
// aws:SourceArn.
func (c keptCondition) ofSource() bool {
	return c.key == "aws:sourceaccount" || c.key == "aws:sourcearn"
}

// writtenTwice reports whether unread keeps the key of its entry at i under the
// same operator again, as a statement writing it twice is kept: which of
// the two AWS evaluates is not known, so neither says anything.
func writtenTwice(unread []string, i int) bool {
	c := keptConditionOf(unread[i])
	return slices.ContainsFunc(unread[:i], c.sameKey) || slices.ContainsFunc(unread[i+1:], c.sameKey)
}

// sameKey reports whether entry, as unreadOf writes one, is a condition on
// the same key under the same operator.
func (c keptCondition) sameKey(entry string) bool {
	other := keptConditionOf(entry)
	return other.operator == c.operator && other.key == c.key
}

// sourceConditionAt is the condition unread keeps at i, one on
// aws:SourceAccount or aws:SourceArn, read alone by the rule the
// statement's was (aws.SourceConditionOf).
func sourceConditionAt(unread []string, i int) aws.SourceCondition {
	c := keptConditionOf(unread[i])
	if writtenTwice(unread, i) {
		return aws.SourceCondition{Key: c.key}
	}
	return aws.SourceConditionOf(c.operator, c.key, c.values)
}

// organisationsAt is the Organizations the condition unread keeps at i
// holds every request to a resource of one of (aws.SourceOrganisations),
// nil for one on any other key than aws:SourceOrgID.
func organisationsAt(unread []string, i int) []string {
	c := keptConditionOf(unread[i])
	if c.key != "aws:sourceorgid" || writtenTwice(unread, i) {
		return nil
	}
	return aws.SourceOrganisations(c.operator, c.values)
}

// besides is what the conditions a grant keeps unread, on keys other than
// aws:SourceAccount and aws:SourceArn, say of whose resources its service
// acts for in an account of organisation, "" where none was read.
// Conditions nobody could tell the grant's, which it keeps as nil, are not
// read.
func besides(unread []string, organisation string) ring.Besides {
	if unread == nil {
		return ring.BesidesNotRead
	}
	out := ring.NothingBesides
	for i, entry := range unread {
		if keptConditionOf(entry).ofSource() {
			continue
		}
		out = ring.BesidesNotRead
		if ids := organisationsAt(unread, i); organisation != "" && len(ids) > 0 && !slices.ContainsFunc(ids, func(id string) bool { return id != organisation }) {
			return ring.OwnOrganisation
		}
	}
	return out
}

// whoseHow is what the how line of a service's population says, after the
// principal it names, of whose resources the service acts for: a clause,
// nil where the line says none, and whether the clause says that a
// condition holds the service to someone.
type whoseHow struct {
	clause []Span
	holds  bool
}

// The ends of the clauses a how line says, which no other words of one end
// with: a re-mark tells by them which clause it kept (heldWordsAgain).
const (
	heldToAccount      = " is read as holding it to this account's own resources"
	heldToOrganisation = " is read as holding it to this account's AWS Organization"
	whoseNotKnown      = "; whose resources it then acts for is not known"
)

// whoseHow is the clause of a population of p's service resting on basis,
// whose grant keeps unread, with each condition key as written gives it:
// that a condition holds the service to the account or, where the account
// made the role, to its Organization, which both populations of such a
// service say; or else what each condition says, where the service is left
// not known.
func (p *placed) whoseHow(basis string, unread []string, written func(key string) string) whoseHow {
	switch {
	case !sourcesRead(p.issuer, p.facts):
	case basis == ring.ServiceAccountWorkload.String() && p.heldByStatement():
		return whoseHow{spans(Span{Text: ", and its condition on "}, Span{Text: "aws:SourceAccount", Mark: "code"}, Span{Text: " or "}, Span{Text: "aws:SourceArn", Mark: "code"}, Span{Text: heldToAccount}), true}
	case !p.facts.ServiceLinked && p.facts.ActsForTheOrganisation(p.issuer):
		return whoseHow{spans(Span{Text: ", and its condition on "}, Span{Text: "aws:SourceOrgID", Mark: "code"}, Span{Text: heldToOrganisation}), true}
	case basis == ring.ServicePrincipal.String():
		if says := whatEachSays(p.facts.SourceKeys(strings.TrimPrefix(string(p.issuer), aws.ServiceIssuerPrefix)), unread, written); len(says) > 0 {
			return whoseHow{append(append(spans(Span{Text: ", and "}), says...), Span{Text: whoseNotKnown}), false}
		}
	}
	return whoseHow{}
}

// whatEachSays is what the conditions kept unread say of whose resources a
// service acts for, in the order kept: the accounts or Organizations each
// names, the accounts it refuses, and last the keys of those that say
// neither, but for a key said already. One on a key the service never
// sends, as sent says, says nothing of it.
func whatEachSays(sent aws.SourceKeys, unread []string, written func(key string) string) []Span {
	var said [][]Span
	var keys, silent []string
	for i, entry := range unread {
		c := keptConditionOf(entry)
		verb, values, conjunction := " names ", organisationsAt(unread, i), " or "
		if c.ofSource() {
			if sent == aws.SourceKeysNeverSent {
				continue
			}
			source := sourceConditionAt(unread, i)
			if values = source.Names; values == nil {
				verb, values, conjunction = " refuses ", source.Refuses, " and "
			}
		}
		if len(values) == 0 {
			silent = append(silent, c.key)
			continue
		}
		words := keySays(written(c.key), verb, values, conjunction)
		if !slices.ContainsFunc(said, func(s []Span) bool { return slices.Equal(s, words) }) {
			said, keys = append(said, words), append(keys, c.key)
		}
	}
	eval.SortOrdered(silent)
	var named [][]Span
	for _, key := range slices.Compact(silent) {
		if !slices.Contains(keys, key) {
			named = append(named, spans(Span{Text: written(key), Mark: "code"}))
		}
	}
	switch len(named) {
	case 0:
	case 1:
		said = append(said, append(append(spans(Span{Text: "its condition on "}), named[0]...), Span{Text: " is not read"}))
	default:
		said = append(said, append(append(spans(Span{Text: "its conditions on "}), joined(named, " and ")...), Span{Text: " are not read"}))
	}
	return joined(said, " and ")
}

// keySays is a condition key with what a condition on it says of some
// accounts or Organizations: "aws:SourceAccount names 111122223333 or
// 444455556666".
func keySays(key, verb string, values []string, conjunction string) []Span {
	var each [][]Span
	for _, v := range values {
		each = append(each, spans(Span{Text: v, Mark: "exact"}))
	}
	return append(spans(Span{Text: key, Mark: "code"}, Span{Text: verb}), joined(each, conjunction)...)
}

// keptAs reports whether a how line kept is one that says what w does of
// whose resources its service acts for, and of nothing else: its clause,
// each key in any letter case, since the grant keeps them lower-cased,
// followed by what howWords writes after it, where the term holds a
// condition (conditioned) or none; and no other clause's end.
func (w whoseHow) keptAs(how []Span, conditioned bool) bool {
	ends, noOther := 0, 0
	for _, s := range how {
		switch s.Text {
		case heldToAccount, heldToOrganisation, whoseNotKnown:
			ends++
		case heldNoOther:
			noOther++
		}
	}
	if w.clause == nil {
		return ends == 0 && noOther == 0
	}
	at := spansAt(keysFolded(how), keysFolded(w.clause))
	next := at + len(w.clause)
	if ends != 1 || at < 0 || next >= len(how) {
		return false
	}
	switch {
	case conditioned:
		return noOther == 0 && how[next].Text == ", on condition that "
	case w.holds:
		return noOther == 1 && how[next].Text == heldNoOther
	}
	return noOther == 0
}

// keysFolded is spans with the text of each marked as code lower-cased.
func keysFolded(s []Span) []Span {
	s = slices.Clone(s)
	for i := range s {
		if s[i].Mark == "code" {
			s[i].Text = fold(s[i].Text)
		}
	}
	return s
}

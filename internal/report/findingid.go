package report

import (
	"encoding/hex"
	"maps"
	"slices"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/evidence/sha256"
	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// A finding's stable id and its pairing key.
//
// The id is the SHA-256, in lowercase hex, of the JSON array
//
//	["cloudarq.finding/1", rule, role, issuer, condition]
//
// where rule is the finding's rule id; role is the role's ARN as the
// bundle lists it, path and partition included; issuer is the grant's
// issuer as the answer writes it, a provider's normalised URL, a SAML
// provider's ARN, or aws:sts for an AWS principal, whose account is a
// claim of its term and so is part of the condition; and condition is an
// array of strings: the finding's condition, conditionOf's, and
// deniesCondition's where Denies of the policy change whom the way in
// names; and after it the conditions its statement writes that its term
// does not read, unreadOf's, as the finding writes both. The pairing key is the SHA-256, in
// lowercase hex, of the same array without the condition:
//
//	["cloudarq.finding/1", rule, role, issuer]
//
// The array is written as JSON with no whitespace, and each string as
// encoding/json writes one: a quotation mark and a backslash escaped with
// a backslash; a control character as \b, \f, \n, \r or \t where it is
// one of those and as \u00 and two lowercase hex digits otherwise; "<",
// ">", "&", U+2028 and U+2029 as \u and four lowercase hex digits; and any
// other character as its UTF-8 bytes. The engine reads no document that
// is not UTF-8, so no two strings are written alike. This form is fixed
// for "cloudarq.finding/1": a reader may recompute either key from the
// recipe, and a key made any other way would be another name at the head
// of the array, never another form under this one.
//
// What a key is kept across, and what moves it, follows from the array.
// Nothing the parser drops before it makes a term is in it: whitespace,
// the order of the statements, their Sids. Nothing two writings read alike
// is either, since the term is the engine's reading and the conditions it
// does not read are written in one form: the case of a condition key, a
// value alone or in a list of one, the order of a list's values and their
// repeats, an account bare or as its root ARN. Nor are the spellings
// eval.Reduced brings together: a run of stars and question marks that
// holds a star in any order, as "**", "*?" or "?*", and a list member
// another member's pattern holds symbol by symbol, in a list Reduced
// compares within its fixed count. A longer list keeps every member, and
// some spellings that admit the same strings keep two ids. One way in
// written in two statements is two populations with one id. Anything else
// moves the id: a value or an operator that changes the condition as
// reduced, as a held member added to a list past that count, a condition
// the engine does not read added, removed or given other values, another
// rule, and the role renamed or moved, which moves the pairing key too.
//
// A Deny is in the id only where it decides the answer: where what the
// Denies of the policy leave changes whom the way in names
// (ring.Population.DeniesNarrow), what each leaves is in it, and an edit
// that leaves other callers moves it, so that what a reader decided of one
// outsider is not kept for another. A way in that names whom its own
// statement names, whatever Denies stand beside it, has the id it has
// without them.
//
// A term keeps its id through releases of the engine that read and reduce
// it alike; one that reads what an earlier release left Unknown, or
// reduces a spelling an earlier release kept, gives the finding a new id
// and keeps its pairing key, which tells a reader the condition's writing
// changed.

// findingVersion heads the array a finding's keys are the hash of.
const findingVersion = "cloudarq.finding/1"

// keysOf is the id and the pairing key of the finding of rule that a way
// in through issuer, whose condition is condition, gives the role whose
// ARN is role.
func keysOf(rule, role string, issuer trust.IssuerRef, condition []string) (id, pairing string) {
	e := &encoder{}
	e.b = append(e.b, '[')
	for i, s := range [...]string{findingVersion, rule, role, string(issuer)} {
		e.comma(i)
		e.quote(s)
	}
	head := len(e.b)
	e.b = append(e.b, ',', '[')
	for i, c := range condition {
		e.comma(i)
		e.quote(c)
	}
	e.b = append(e.b, ']', ']')
	idSum := sha256.Sum256(e.b)
	pairingSum := sha256.Sum256(append(e.b[:head:head], ']'))
	return hex.EncodeToString(idSum[:]), hex.EncodeToString(pairingSum[:])
}

// conditionOf is a way in's condition: each claim its term holds, in the
// claims' byte order, written claim=rendering, the constraint reduced by
// eval.Reduced, so that spellings it brings together, a run of stars and
// question marks in any order or a list member another member's pattern
// holds symbol by symbol within its budgets, are one condition and one id,
// and then rendered as the answer's admits renders it, in which an Unknown
// is "?" and, in parentheses and each quoted, the parser's names for what
// it could not read, as an operator, a key, a policy variable or a
// principal as written, never the sentence saying why, which is the
// caveat's. A term that holds no claim is an empty condition, never a
// missing one.
func conditionOf(term eval.Term) []string {
	out := make([]string, 0, len(term))
	for _, claim := range eval.Sorted(maps.Keys(term)) {
		out = append(out, string(claim)+"="+eval.Reduced(term[claim]).String())
	}
	return out
}

// deniesCondition is what each of the Denies a way in is read beside
// leaves its callers (waysOut), one string a Deny, in byte order, each
// once: "deny unless" and the claims a caller it spares meets one of, each
// written as conditionOf writes a claim, in byte order, each once, joined
// by "or". A caller meets every Deny, so two Denies are two strings, and
// one that spares by either of two claims is one: the two leave different
// callers. A value waysOut leaves out, as another account's than the way
// in's, or one another Deny refuses, is not in it, so a Deny edited to spare
// that account too leaves the id. An ARN pattern with a wildcard before its
// account settles none, and stays. Where which of several values is a
// caller's is not settled (sparedBy.listed), the claim is written with the
// SHA-256, in lowercase hex, of what conditionOf writes after the "=", which
// moves with every value of the list and does not grow with it.
//
// Where those strings take more than deniesWritten together, one stands for
// them all: "deny unless sha256:" and the SHA-256, in lowercase hex, of
// their JSON array, written as a key's is. A way in then carries a fixed
// number of bytes of its Denies, however many they are and whatever they
// list, and any edit that moves one of the strings moves the one.
func deniesCondition(denies []wayOut) []string {
	said := slices.Compact(deniesSaid(denies))
	if !pastWritten(said) {
		return said
	}
	e := &encoder{}
	e.b = append(e.b, '[')
	for i, s := range said {
		e.comma(i)
		e.quote(s)
	}
	return []string{"deny unless sha256:" + digest(append(e.b, ']'))}
}

// deniesWritten is how many bytes of strings deniesCondition writes out of
// what the Denies of a policy leave a way in: a couple of dozen accounts,
// or half a dozen roles, and not the hundreds a trust policy has room to
// list, which a way in for each of its principals would repeat.
const deniesWritten = 512

// pastWritten reports whether what the Denies leave a way in, as deniesSaid
// writes it, takes more than deniesWritten.
func pastWritten(said []string) bool {
	size := 0
	for _, s := range said {
		size += len(s)
	}
	return size > deniesWritten
}

// deniesSaid is each string deniesCondition writes of the Denies, in full,
// one a Deny: the same as often as Denies leave the same.
func deniesSaid(denies []wayOut) []string {
	out := make([]string, 0, len(denies))
	for _, d := range denies {
		var alternatives []string
		for _, by := range d.claims {
			if by.listed {
				alternatives = append(alternatives, string(by.claim)+"=sha256:"+digest([]byte(eval.Reduced(by.values).String())))
				continue
			}
			alternatives = append(alternatives, conditionOf(eval.Term{by.claim: by.values})...)
		}
		eval.SortOrdered(alternatives)
		out = append(out, "deny unless "+strings.Join(slices.Compact(alternatives), " or "))
	}
	eval.SortOrdered(out)
	return out
}

// unreadOf is the conditions a statement writes that a grant of it does
// not read, as aws.Document.Unread names them, each written "operator key
// values": the operator and the key lower-cased in ASCII, as the parser
// files a key, and values the JSON array of the values, in byte order,
// each once. They are in byte order too, each once, since the order of a
// statement's conditions, and a condition written twice, mean nothing.
func unreadOf(unread []aws.Condition) []string {
	written := make([]string, 0, len(unread))
	for _, c := range unread {
		e := &encoder{}
		e.b = append(e.b, '[')
		for i, v := range slices.Compact(eval.Sorted(slices.Values(c.Values))) {
			e.comma(i)
			e.quote(v)
		}
		e.b = append(e.b, ']')
		written = append(written, fold(c.Operator)+" "+fold(c.Key)+" "+string(e.b))
	}
	eval.SortOrdered(written)
	return slices.Compact(written)
}

// isSumHex reports whether s is a key as keysOf writes one: a SHA-256 in
// lowercase hex.
func isSumHex(s string) bool {
	if len(s) != hex.EncodedLen(sha256.Size) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !('0' <= s[i] && s[i] <= '9' || 'a' <= s[i] && s[i] <= 'f') {
			return false
		}
	}
	return true
}

// identify writes the id and the pairing key of each finding of an answer
// to the role whose ARN is role, from the condition and the unread
// conditions the finding writes, which the policy as read gave it. A
// finding whose unread conditions are not known, because the engine could
// not tell which of its statement's principals its grant was read from, is
// left without keys rather than given another's.
func (a *Answer) identify(role string) {
	for i := range a.Grants {
		g := &a.Grants[i]
		for j := range g.Populations {
			f := g.Populations[j].Finding
			if f == nil || f.Condition == nil || f.Unread == nil {
				continue
			}
			f.ID, f.PairingKey = keysOf(f.Rule, role, trust.IssuerRef(g.Issuer), slices.Concat(f.Condition, f.Unread))
		}
	}
}

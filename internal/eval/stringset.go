package eval

import (
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/CloudArq-net/cloudarq/internal/parse/casefold"
)

// StringSet is a set of possible values for a single claim.
//
// Implementations are immutable. Every operation returns a new value.
//
// Values are not comparable with ==, because compound sets hold slices and
// the comparison would panic at runtime. Compare renderings instead: String
// is canonical, so two sets render identically exactly when they normalised
// to the same form.
type StringSet interface {
	// Contains reports whether v may be a member: it is one, or whether it
	// is rests on a folding AWS does not document, as Decide tells apart.
	// It is exact for every set that holds no value matched ignoring case.
	Contains(v string) bool

	// Meet is intersection: the values admitted by BOTH sets.
	Meet(StringSet) StringSet

	// Join is union: the values admitted by EITHER set.
	Join(StringSet) StringSet

	// IsEmpty reports whether the set is PROVABLY empty.
	// It returns false whenever emptiness cannot be decided. Never the reverse.
	IsEmpty() bool

	// IsTop reports whether the set provably admits every string.
	IsTop() bool

	// String renders the set for humans and for golden files. Stable across runs.
	String() string
}

// Membership is whether a value is in a set: it is, it is not, or which
// rests on how AWS folds a letter outside ASCII with case variants of its
// own, which no AWS page documents.
type Membership int

const (
	Outside Membership = iota
	Inside
	Undecided
)

// Decide is whether v is a member of s. It is Undecided only where a value
// matched ignoring case meets a v holding a letter outside ASCII with case
// variants of its own, that letter read as any run of characters spelling
// the value; Contains is true exactly where it is not Outside. An answer
// that rests on Undecided is neither a proven admission nor a proven
// refusal. A set this package did not build is read by Contains alone,
// as an upper bound: Outside where it is false, Undecided where it is true.
func Decide(s StringSet, v string) Membership {
	switch n := s.(type) {
	case decider:
		return n.decide(v)
	case nil:
		panic("eval: Decide on a nil StringSet")
	}
	if s.Contains(v) {
		return Undecided
	}
	return Outside
}

// decider is a set this package built, which decides membership itself.
type decider interface{ decide(v string) Membership }

// certainly is the Membership a decided answer has.
func certainly(in bool) Membership {
	if in {
		return Inside
	}
	return Outside
}

// Exact is the singleton {v}. The value is literal: "*" and "?" in v are
// ordinary characters, which is what an exact-match claim value means.
func Exact(v string) StringSet { return exact{v} }

// IgnoringCase is the set AWS's StringEqualsIgnoreCase admits for v: every
// spelling of v that differs from it in ASCII letter case alone. Whether
// AWS folds a letter outside ASCII onto another spelling is not documented,
// so a value holding one that has case variants of its own is Unknown, and
// a candidate holding one is read as possibly matching, that letter
// standing for any run of characters. Two writings of v that differ in
// ASCII case alone build one set.
func IgnoringCase(v string) StringSet {
	if strings.ContainsFunc(v, foldsOutsideASCII) {
		return Unknown("the value " + strconv.QuoteToASCII(v) + " holds a letter outside ASCII with case variants of its own; AWS documents no folding for it, so which values it matches ignoring case is not known")
	}
	return folded{asciiLower(v)}
}

// Any is the set of every string.
func Any() StringSet { return full{} }

// None is the set with no members.
func None() StringSet { return empty{} }

// Unknown is every string, because a constraint on this claim existed and
// could not be evaluated. It is the top element: as far as we can prove, the
// claim is unconstrained. What distinguishes it from Any is provenance, which
// Reason and IsUnknown expose so that a union that swallowed one stays
// observable.
func Unknown(reason string) StringSet { return unknown{reasons: []string{reason}} }

// Reason returns the explanation carried by an Unknown, and "" for anything
// else. Two Unknowns that met or joined carry both explanations.
func Reason(s StringSet) string {
	if u, ok := s.(unknown); ok {
		return strings.Join(u.reasons, "; ")
	}
	return ""
}

// IsUnknown reports whether s is an Unknown, or was derived from one.
//
// Join always preserves the flag. Meet drops it whenever the other operand
// narrows, on purpose: an un-evaluated AND-constraint can only narrow, so the
// other operand is already the sound upper bound, and the inexactness is
// recorded per result by the parser, the one layer that knows why evaluation
// failed. The flag survives a Meet only when the other operand is itself
// everything, because then nothing narrowed.
func IsUnknown(s StringSet) bool {
	_, ok := s.(unknown)
	return ok
}

// OneOfItsValues is the set a condition reads on a claim that may hold
// several values when it asks only that one of them be among values, as
// AWS's ForAnyValue:StringEquals and ForAnyValue:StringLike do: "At least
// one condition key value in the request must match one of the values in
// your policy". A token holding the claim with one value v is in it exactly
// when values holds v, so Contains and Decide read values. Met with
// another such set whose values Within proves among its own, or its own
// among the other's, it is the set whose values are among the other's,
// exactly: each of its tokens holds one of those values, which is one of
// the other's. It meets every other set that is neither empty nor every
// string in Unknown, another such set among them: a token may meet each
// with a different value, as a Facebook user's amr holds authenticated and
// graph.facebook.com, so no one value need be in both, and met as the
// claim's one value the two would admit fewer tokens than meet both. A
// values that is empty or every string,
// Unknown among them, is returned as it is, since no value meets the one
// and every value the other, and a set already of one of a claim's values
// is returned as it is.
func OneOfItsValues(values StringSet) StringSet {
	if o, ok := values.(oneOf); ok {
		return o
	}
	if values.IsEmpty() || values.IsTop() {
		return values
	}
	return oneOf{values}
}

// exact is the singleton set.
type exact struct{ v string }

func (e exact) Contains(v string) bool     { return v == e.v }
func (e exact) decide(v string) Membership { return certainly(e.Contains(v)) }
func (e exact) IsEmpty() bool              { return false }
func (e exact) IsTop() bool                { return false }
func (e exact) Meet(o StringSet) StringSet { return meet(e, o) }
func (e exact) Join(o StringSet) StringSet { return join(e, o) }

// String quotes the value, as do the Glob and Unknown renderers, so that
// String is injective: an Exact whose value starts with "like:" must not
// render like a Glob, and a value containing " | " must not read as two
// members of a union. Golden files hold this text, and the join and the
// report read constraints back from it, so two different sets with one
// rendering would be indistinguishable. The quoting is ASCII-only because
// strconv.Quote keeps whichever runes the running Go release's Unicode
// tables call printable, and a rendering must not change with a toolchain
// upgrade.
func (e exact) String() string { return strconv.QuoteToASCII(e.v) }

// full is the set of every string.
type full struct{}

func (full) Contains(string) bool         { return true }
func (full) decide(string) Membership     { return Inside }
func (full) IsEmpty() bool                { return false }
func (full) IsTop() bool                  { return true }
func (f full) Meet(o StringSet) StringSet { return meet(f, o) }
func (f full) Join(o StringSet) StringSet { return join(f, o) }
func (full) String() string               { return "*" }

// empty is the set with no members. It is the only value for which IsEmpty
// is true, because it is the only one whose emptiness is proven rather than
// suspected.
type empty struct{}

func (empty) Contains(string) bool         { return false }
func (empty) decide(string) Membership     { return Outside }
func (empty) IsEmpty() bool                { return true }
func (empty) IsTop() bool                  { return false }
func (e empty) Meet(o StringSet) StringSet { return meet(e, o) }
func (e empty) Join(o StringSet) StringSet { return join(e, o) }
func (empty) String() string               { return "∅" }

// unknown is every string, flagged. See Unknown.
type unknown struct {
	// reasons is sorted and deduplicated so that two Unknowns combined in
	// either order render identically; golden files depend on that.
	reasons []string
}

func (unknown) Contains(string) bool         { return true }
func (unknown) decide(string) Membership     { return Inside }
func (unknown) IsEmpty() bool                { return false }
func (unknown) IsTop() bool                  { return true }
func (u unknown) Meet(o StringSet) StringSet { return meet(u, o) }
func (u unknown) Join(o StringSet) StringSet { return join(u, o) }

func (u unknown) String() string {
	quoted := make([]string, len(u.reasons))
	for i, r := range u.reasons {
		quoted[i] = strconv.QuoteToASCII(r)
	}
	return "?(" + strings.Join(quoted, ", ") + ")"
}

func mergeUnknown(a, b unknown) unknown {
	reasons := slices.Concat(a.reasons, b.reasons)
	SortOrdered(reasons)
	return unknown{reasons: slices.Compact(reasons)}
}

// folded is a value matched ignoring ASCII letter case. v is that value in
// ASCII lower case, so the set renders one way however it was written, and
// holds no letter outside ASCII with case variants of its own.
type folded struct{ v string }

// Contains is true where decide is not Outside.
func (f folded) Contains(v string) bool { return f.decide(v) != Outside }

// decide compares an ASCII spelling byte by byte up to ASCII letter case.
// A candidate holding a letter outside ASCII with case variants may fold
// onto the value in ways AWS does not document: it is Undecided when, each
// such letter read as any run of characters, it spells the value, and
// Outside when it does not.
func (f folded) decide(v string) Membership {
	if !strings.ContainsFunc(v, foldsOutsideASCII) {
		return certainly(len(v) == len(f.v) && asciiLower(v) == f.v)
	}
	if foldMatch([]rune(v), []rune(f.v)) {
		return Undecided
	}
	return Outside
}

func (folded) IsEmpty() bool                { return false }
func (folded) IsTop() bool                  { return false }
func (f folded) Meet(o StringSet) StringSet { return meet(f, o) }
func (f folded) Join(o StringSet) StringSet { return join(f, o) }
func (f folded) String() string             { return "anycase:" + strconv.QuoteToASCII(f.v) }

// foldMatch reports whether candidate, each letter of it that folds beyond
// ASCII read as any run of characters and every other character compared
// up to ASCII case, spells value. One row of a table over value's prefixes
// per character of candidate, as glob matching without backtracking.
func foldMatch(candidate, value []rune) bool {
	row := make([]bool, len(value)+1)
	row[0] = true
	for _, c := range candidate {
		next := make([]bool, len(value)+1)
		if foldsOutsideASCII(c) {
			reached := false
			for j := range row {
				reached = reached || row[j]
				next[j] = reached
			}
		} else {
			for j := 1; j <= len(value); j++ {
				next[j] = row[j-1] && asciiLowerRune(c) == value[j-1]
			}
		}
		row = next
	}
	return row[len(value)]
}

// foldsOutsideASCII reports whether r is outside ASCII with case variants
// of its own, read from the engine's case folding tables, never from the
// toolchain's, whose Unicode version moves with the compiler.
func foldsOutsideASCII(r rune) bool { return r >= utf8.RuneSelf && casefold.HasVariants(r) }

// asciiLower is s with its ASCII capitals in lower case and every other
// byte as it was.
func asciiLower(s string) string { return strings.Map(asciiLowerRune, s) }

func asciiLowerRune(r rune) rune {
	if 'A' <= r && r <= 'Z' {
		return r + ('a' - 'A')
	}
	return r
}

// union is the set of strings in at least one member.
//
// Members are exact, glob, value-ignoring-case or inter nodes, never None, Any or Unknown: join
// folds those away first, so a union node exists only where no single member
// decides the whole set.
type union struct {
	members []StringSet // sorted by String, no duplicates, at least two
}

func (u union) Contains(v string) bool {
	for _, m := range u.members {
		if m.Contains(v) {
			return true
		}
	}
	return false
}

// decide is Inside when a member is, and otherwise Undecided when a member
// is.
func (u union) decide(v string) Membership {
	out := Outside
	for _, m := range u.members {
		switch Decide(m, v) {
		case Inside:
			return Inside
		case Undecided:
			out = Undecided
		}
	}
	return out
}

// IsEmpty and IsTop are false. The rules are "empty only when every member is
// empty" and "top only when some member is top", and by construction no
// member is either: exact and glob always have a witness, an intersection
// never claims emptiness, and join removes None, Any and Unknown before a
// union node is built. Both rules therefore evaluate to false, which is also
// the sound answer to each question when it cannot be decided.
func (union) IsEmpty() bool { return false }
func (union) IsTop() bool   { return false }

func (u union) Meet(o StringSet) StringSet { return meet(u, o) }
func (u union) Join(o StringSet) StringSet { return join(u, o) }
func (u union) String() string             { return renderMembers(u.members, " | ") }

// inter is the set of strings matching every one of at least two distinct
// patterns, a pattern being a glob or a value matched ignoring case. It
// exists because deciding whether two patterns share a string needs
// automata, which this package does not build: the node keeps every pattern
// and answers Contains exactly.
type inter struct {
	members []StringSet // globs by pattern, then values ignoring case by value; no duplicates, at least two
}

func (i inter) Contains(v string) bool {
	for _, m := range i.members {
		if !m.Contains(v) {
			return false
		}
	}
	return true
}

// decide is Outside when a member is, and otherwise Undecided when a
// member is.
func (i inter) decide(v string) Membership {
	out := Inside
	for _, m := range i.members {
		switch Decide(m, v) {
		case Outside:
			return Outside
		case Undecided:
			out = Undecided
		}
	}
	return out
}

// IsEmpty is false even when the patterns cannot possibly agree, such as "a*"
// and "b*". Emptiness is undecided here, and undecided must read as "not
// proven empty": reporting a dangerous policy as admitting nothing is the
// worst output this program can produce.
func (inter) IsEmpty() bool { return false }

// IsTop is false: every member rejects some string, a glob the empty
// string and a value ignoring case any of another length, so the
// intersection does too.
func (inter) IsTop() bool { return false }

func (i inter) Meet(o StringSet) StringSet { return meet(i, o) }
func (i inter) Join(o StringSet) StringSet { return join(i, o) }
func (i inter) String() string             { return renderMembers(i.members, " & ") }

// oneOf is the set of tokens one of whose values for the claim values
// holds. See OneOfItsValues.
type oneOf struct {
	values StringSet // neither empty nor top, and not itself a oneOf
}

// Contains and decide read a token holding the claim with the one value v.
func (o oneOf) Contains(v string) bool     { return o.values.Contains(v) }
func (o oneOf) decide(v string) Membership { return Decide(o.values, v) }

// IsEmpty and IsTop are false: values holds some value, which a token may
// hold, and refuses some value, which may be the token's only one.
func (oneOf) IsEmpty() bool { return false }
func (oneOf) IsTop() bool   { return false }

func (o oneOf) Meet(x StringSet) StringSet { return meet(o, x) }
func (o oneOf) Join(x StringSet) StringSet { return join(o, x) }

// String is the rendering of values, so it is the one rendering two sets
// share: the join and the report read a constraint back from a rendering,
// and each knows from the claim's key whether the claim holds several
// values, so each reads this set as the values it words. AdmittedSet tells
// a Term holding it from a Term holding values by more than the rendering.
func (o oneOf) String() string { return o.values.String() }

// meetOneOf is the meet of two sets neither empty nor top, at least one of
// them of one of a claim's values. Where both are, and Within proves the
// values of one among the other's, it is that one, as OneOfItsValues says;
// where it proves each among the other's, the two render alike, so the
// meet is the same either way. Anywhere else it is Unknown, with the two
// renderings in order so that the meet is the same either way.
func meetOneOf(a, b StringSet) StringSet {
	oa, aOne := a.(oneOf)
	ob, bOne := b.(oneOf)
	switch {
	case aOne && bOne && Within(oa.values, ob.values):
		return oa
	case aOne && bOne && Within(ob.values, oa.values):
		return ob
	}
	pair := []string{a.String(), b.String()}
	SortOrdered(pair)
	return Unknown("the claim may hold several values, and a token may meet " + pair[0] + " with one of them and " + pair[1] + " with another, so which tokens meet both is not known")
}

// meet implements Meet for every node.
//
// The rules are applied in an order that matters. None wins over Unknown,
// because Unknown ∧ None is None: an unevaluated constraint cannot resurrect
// a set that is proven empty. Unknown then wins over Any, because a set that
// already admits everything gains nothing from Any but must not lose the
// flag that says a constraint went unevaluated.
func meet(a, b StringSet) StringSet {
	if a.IsEmpty() || b.IsEmpty() {
		return empty{}
	}
	ua, aUnknown := a.(unknown)
	ub, bUnknown := b.(unknown)
	switch {
	case aUnknown && bUnknown:
		return mergeUnknown(ua, ub)
	case aUnknown:
		return meetUnknown(ua, b)
	case bUnknown:
		return meetUnknown(ub, a)
	}
	if a.IsTop() {
		return b
	}
	if b.IsTop() {
		return a
	}
	if severalValued(a, b) {
		return meetOneOf(a, b)
	}
	// Both sides are now unions of terms. Intersection distributes over
	// union, and each pairwise Meet of terms is either decided outright or
	// becomes an intersection node. The pairs are joined once, all
	// together: joined one at a time, each join sorted the union so far
	// again, and 264 patterns met with 264 values did not finish in ten
	// minutes.
	ta, tb := terms(a), terms(b)
	pairs := make([]StringSet, 0, len(ta)*len(tb))
	for _, s := range ta {
		for _, t := range tb {
			pairs = append(pairs, meetTerms(s, t))
		}
	}
	return joinEvery(pairs)
}

// Pairs is how many pairs of terms s.Meet(o) meets one by one: the
// product of the two sets' members, a set that is not a union being one,
// and none where either set is empty, everything, Unknown or of one of a
// claim's values, which Meet decides whole. Each pair is a member of the
// meet that it renders and sorts, and that every reader of the set reads
// in turn, so it is the measure a caller bounds a meet by before making
// it, the same for the same sets on every run.
func Pairs(s, o StringSet) int {
	if s.IsEmpty() || o.IsEmpty() || s.IsTop() || o.IsTop() || severalValued(s, o) {
		return 0
	}
	return len(terms(s)) * len(terms(o))
}

// meetUnknown is Unknown ∧ x for a non-empty x that is not itself Unknown:
// x, because an unevaluated AND-constraint can only ever narrow, so x is a
// sound upper bound. When x provably admits everything nothing narrowed, and
// the Unknown is kept so that IsUnknown stays true.
func meetUnknown(u unknown, x StringSet) StringSet {
	if x.IsTop() {
		return u
	}
	return x
}

// meetTerms is Meet between two terms, a term being an exact, a pattern or
// an intersection node. An exact decides the answer outright by membership.
// Anything else is the merged list of patterns, because this package does
// not decide glob ∧ glob, nor whether a glob admits a value in some case.
func meetTerms(s, t StringSet) StringSet {
	if e, ok := s.(exact); ok {
		return meetExact(e, t)
	}
	if e, ok := t.(exact); ok {
		return meetExact(e, s)
	}
	return newInter(slices.Concat(patternsOf(s), patternsOf(t)))
}

// meetExact is {e} when o holds e, nothing when it does not, and Unknown
// when which is not decided: {e} would claim o admits e, nothing that it
// refuses it, and either is a proven answer resting on a guess. A set this
// package built leaves it undecided only where it rests on a folding AWS
// does not document; a set built elsewhere, only because its Contains may
// be an upper bound, which is no dialect's folding.
func meetExact(e exact, o StringSet) StringSet {
	switch Decide(o, e.v) {
	case Inside:
		return e
	case Outside:
		return empty{}
	}
	if _, built := o.(decider); built {
		return Unknown("whether " + e.String() + " is among " + o.String() + " " + undocumentedFold + ", so the claim is either that value or nothing")
	}
	return Unknown("whether " + e.String() + " is among " + o.String() + " is not known: that set says it may hold the value and never proves it does, so the claim is either that value or nothing")
}

// Within reports whether s.Meet(o) renders as s: whether Meet proves every
// value of s a value of o, as it does for a value by membership and for a
// pattern only against the same pattern. It never builds the meet, whose
// members, one for each pair of the two sets' members, take work as the
// square of their count to join: each pair is met alone, a value of s
// against the values of o by looking it up, and the answer is no at the
// first pair whose meet is not a member of s, nor a value a pattern of s
// holds, nor nothing.
//
// A set of one of a claim's values is within another such set exactly
// where Within answers its values within the other's: every token one of
// whose values is among the first's values has one among the second's, and
// a token whose one value is among the first's and not the second's is in
// the first set alone. Beside a set of the claim's one value it is within
// it, or holds it, only where one of the two is empty or every string:
// anywhere else their meet is Unknown, which renders as neither.
func Within(s, o StringSet) bool {
	if s.IsEmpty() || o.IsEmpty() || s.IsTop() || o.IsTop() {
		return s.Meet(o).String() == s.String()
	}
	if severalValued(s, o) {
		vs, sOne := s.(oneOf)
		vo, oOne := o.(oneOf)
		return sOne && oOne && Within(vs.values, vo.values)
	}
	members := terms(s)
	made := make(map[string]bool, len(members))
	for _, m := range members {
		made[m.String()] = false
	}
	values := map[string]bool{}
	for _, u := range terms(o) {
		if e, ok := u.(exact); ok {
			values[e.v] = true
		}
	}
	for _, m := range members {
		e, isValue := m.(exact)
		if isValue && values[e.v] {
			made[m.String()] = true
		}
		for _, u := range terms(o) {
			if _, ok := u.(exact); ok && isValue {
				continue
			}
			switch p := meetTerms(m, u).(type) {
			case empty:
			case unknown:
				return false
			case exact:
				if _, ok := made[p.String()]; ok {
					made[p.String()] = true
				}
			default:
				if _, ok := made[p.String()]; !ok {
					return false
				}
				made[p.String()] = true
			}
		}
	}
	for _, m := range members {
		if !made[m.String()] {
			return false
		}
	}
	return true
}

// undocumentedFold is what the reason of an Unknown meetExact makes says,
// and so every caveat that records one: RestsOnFolding reads it.
const undocumentedFold = "rests on how AWS folds a letter outside ASCII with case variants of its own, which no AWS page documents"

// terms flattens a union into its members; anything else is a single term.
func terms(s StringSet) []StringSet {
	if u, ok := s.(union); ok {
		return u.members
	}
	return []StringSet{s}
}

// patternsOf flattens an intersection into its patterns; a glob or a value
// ignoring case is a single pattern. Callers guarantee no other kind
// reaches here, and a violation of that guarantee must fail loudly rather
// than produce a wrong set.
func patternsOf(s StringSet) []StringSet {
	switch n := s.(type) {
	case inter:
		return n.members
	case glob, folded:
		return []StringSet{n}
	}
	panic("eval: " + s.String() + " is not a pattern")
}

// newInter normalises a fresh list of patterns: sorted for a stable
// rendering, deduplicated so that p ∧ p is p, and collapsed to the bare
// pattern when only one remains.
func newInter(patterns []StringSet) StringSet {
	Sort(patterns, comparePatterns)
	patterns = slices.CompactFunc(patterns, func(a, b StringSet) bool { return comparePatterns(a, b) == 0 })
	if len(patterns) == 1 {
		return patterns[0]
	}
	return inter{members: patterns}
}

// comparePatterns orders globs by pattern before values ignoring case by
// value.
func comparePatterns(a, b StringSet) int {
	ga, aGlob := a.(glob)
	gb, bGlob := b.(glob)
	switch {
	case aGlob && bGlob:
		return strings.Compare(ga.pattern, gb.pattern)
	case aGlob:
		return -1
	case bGlob:
		return 1
	}
	return strings.Compare(a.(folded).v, b.(folded).v)
}

// join implements Join for every node.
//
// Unknown absorbs everything, including None: an unevaluated branch could
// admit anything, so the union could admit anything. Any absorbs the rest,
// None contributes nothing, and whatever remains is flattened into one union.
// Two sets of one of a claim's values join as one of the claim's values
// among either's, which is the tokens one of whose values the one or the
// other holds; such a set and a set of the claim's one value are not one
// set this package builds, and join in Unknown.
func join(a, b StringSet) StringSet {
	ua, aUnknown := a.(unknown)
	ub, bUnknown := b.(unknown)
	switch {
	case aUnknown && bUnknown:
		return mergeUnknown(ua, ub)
	case aUnknown:
		return ua
	case bUnknown:
		return ub
	}
	if a.IsTop() || b.IsTop() {
		return full{}
	}
	if a.IsEmpty() {
		return b
	}
	if b.IsEmpty() {
		return a
	}
	if severalValued(a, b) {
		oa, aOne := a.(oneOf)
		ob, bOne := b.(oneOf)
		if aOne && bOne {
			return oneOf{oa.values.Join(ob.values)}
		}
		pair := []string{a.String(), b.String()}
		SortOrdered(pair)
		return Unknown("the claim may hold several values, and of " + pair[0] + " and " + pair[1] + " one asks only that one of them be among it and the other that the claim's one value be, which together are not one set this package builds")
	}
	return newUnion(slices.Concat(terms(a), terms(b)))
}

// severalValued reports whether either set is of one of a claim's values.
func severalValued(a, b StringSet) bool {
	_, aOne := a.(oneOf)
	_, bOne := b.(oneOf)
	return aOne || bOne
}

// joinEvery is the join of the pairs meet makes, each the meet of two
// terms, normalised once, by join's rules: an Unknown absorbs everything
// and carries every reason, None contributes nothing, and the members of
// whatever remains form one union. No pair is Any: meet returns before it
// pairs when either side is top, and a union never holds a top set, so
// each pair is a meet of two sets neither of which is top, which is a
// value, a pattern, an intersection of patterns, None or Unknown. So it is
// what joining the pairs one at a time from None gives, without
// normalising the union so far at every step.
func joinEvery(sets []StringSet) StringSet {
	var reasons []string
	unknowns := false
	var members []StringSet
	for _, s := range sets {
		switch {
		case IsUnknown(s):
			unknowns = true
			reasons = append(reasons, s.(unknown).reasons...)
		case !s.IsEmpty():
			members = append(members, terms(s)...)
		}
	}
	switch {
	case unknowns:
		SortOrdered(reasons)
		return unknown{reasons: slices.Compact(reasons)}
	case len(members) == 0:
		return empty{}
	}
	return newUnion(members)
}

// newUnion normalises a fresh list of terms. Duplicates are dropped; an exact
// that another term certainly contains is dropped, which is the rule that
// Exact(a) ∨ Glob(q) is Glob(q) when q matches a; the rest are sorted by
// rendering so that the same set built in any order prints identically; and
// a single survivor is returned bare. Each term is rendered once, before
// the sort: rendering both terms of every comparison cost more than the
// sort.
func newUnion(members []StringSet) StringSet {
	if len(members) == 1 {
		return members[0]
	}
	keys := make([]string, len(members))
	for i, m := range members {
		keys[i] = m.String()
	}
	sortStable(len(members), func(i, j int) bool { return keys[i] < keys[j] }, func(i, j int) {
		keys[i], keys[j] = keys[j], keys[i]
		members[i], members[j] = members[j], members[i]
	})
	distinct := 0
	for i, m := range members {
		if i == 0 || keys[i] != keys[i-1] {
			members[distinct] = m
			distinct++
		}
	}
	members = members[:distinct]
	kept := make([]StringSet, 0, len(members))
	for i, m := range members {
		if e, ok := m.(exact); ok && containedByOther(e.v, members, i) {
			continue
		}
		kept = append(kept, m)
	}
	if len(kept) == 1 {
		return kept[0]
	}
	return union{members: kept}
}

// containedByOther reports whether a member other than members[skip]
// certainly contains v: dropping an exact another member holds only on a
// folding AWS does not document would leave a member that is a guess.
func containedByOther(v string, members []StringSet, skip int) bool {
	for j, m := range members {
		if j != skip && Decide(m, v) == Inside {
			return true
		}
	}
	return false
}

func renderMembers[S StringSet](members []S, sep string) string {
	parts := make([]string, len(members))
	for i, m := range members {
		parts[i] = m.String()
	}
	return "(" + strings.Join(parts, sep) + ")"
}

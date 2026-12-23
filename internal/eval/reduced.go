package eval

import (
	"slices"
	"strings"
	"unicode/utf8"
)

// reduceBudget bounds the pairs of a list's patterns Reduced compares, and
// cellBudget the cells those comparisons may fill, one for each rune of a
// pattern against each rune of another, so a long list, or a list of long
// patterns, costs no more than a fixed count: a count, not a clock, since a
// trust policy is input on a runner that reads it. Past either, the list's
// members are reduced one by one and none is left out.
const (
	reduceBudget = 4096
	cellBudget   = 1 << 18
)

// Reduced is s written in one form of the spellings that admit the same
// strings, for naming what a set admits rather than showing how it was
// written: a run of stars and question marks in a pattern is its question
// marks followed by one star where it holds a star, and a member of a list
// that another member is shown to hold, symbol by symbol, is left out, in a
// list within its budgets. It admits exactly what s admits. It is not a
// normal form: spellings it does not bring together keep two forms, such as
// a member held only by several others together, a member another holds
// where the symbol-by-symbol test says no, as "aa*a" beside "aa?*", and
// every member of a list past its budgets. An Unknown, a value and a value
// ignoring case are returned as they are.
func Reduced(s StringSet) StringSet {
	r, _ := reduced(s)
	return r
}

// reduced is Reduced, and whether it changed s: a set it leaves alone is
// returned as it is, so a long list nothing in it changes is not built
// again.
func reduced(s StringSet) (StringSet, bool) {
	switch n := s.(type) {
	case glob:
		if p := oneStar(n.pattern); p != n.pattern {
			return Glob(p), true
		}
		return s, false
	case inter:
		patterns, changed := reducedEach(n.members)
		if !changed {
			return s, false
		}
		return newInter(patterns), true
	case oneOf:
		values, changed := reduced(n.values)
		if !changed {
			return s, false
		}
		return oneOf{values}, true
	case union:
		members, changed := reducedEach(n.members)
		if changed {
			s = newUnion(members)
		}
		r := withoutHeld(s)
		if u, ok := r.(union); ok && !changed && len(u.members) == len(n.members) {
			return s, false
		}
		return r, true
	}
	return s, false
}

// reducedEach is each member reduced, and whether any changed.
func reducedEach(members []StringSet) ([]StringSet, bool) {
	out := make([]StringSet, len(members))
	changed := false
	for i, m := range members {
		var c bool
		out[i], c = reduced(m)
		changed = changed || c
	}
	return out, changed
}

// oneStar is pattern with each run of stars and question marks that holds a
// star written as its question marks followed by one star, which admits the
// same strings: such a run matches any run of characters at least as long
// as its question marks, whatever their order. A run of question marks
// alone is kept as it is.
func oneStar(pattern string) string {
	var b strings.Builder
	for i := 0; i < len(pattern); {
		if pattern[i] != '*' && pattern[i] != '?' {
			b.WriteByte(pattern[i])
			i++
			continue
		}
		marks, star := 0, false
		for ; i < len(pattern) && (pattern[i] == '*' || pattern[i] == '?'); i++ {
			if pattern[i] == '?' {
				marks++
			} else {
				star = true
			}
		}
		b.WriteString(strings.Repeat("?", marks))
		if star {
			b.WriteByte('*')
		}
	}
	return b.String()
}

// withoutHeld is a union without the patterns another of its patterns is
// shown to hold, symbol by symbol. Of two patterns that hold each other,
// the one that renders first is kept, so the result does not depend on the
// order the list was written in.
func withoutHeld(s StringSet) StringSet {
	u, ok := s.(union)
	if !ok || len(u.members)*len(u.members) > reduceBudget || cellsOf(u.members) > cellBudget {
		return s
	}
	kept := make([]StringSet, 0, len(u.members))
	for i, m := range u.members {
		held := false
		for j, o := range u.members {
			if i == j || !holds(o, m) {
				continue
			}
			// u.members is sorted by rendering, so j < i renders first.
			if j < i || !holds(m, o) {
				held = true
				break
			}
		}
		if !held {
			kept = append(kept, m)
		}
	}
	if len(kept) == 1 {
		return kept[0]
	}
	return union{members: kept}
}

// cellsOf is the most cells withoutHeld fills comparing members pair by
// pair: for each ordered pair of patterns, the runes of one times one more
// than the runes of the other. Members that are not patterns are not
// compared and add none.
func cellsOf(members []StringSet) int {
	sizes := make([]int, 0, len(members))
	total := 0
	for _, m := range members {
		if g, ok := m.(glob); ok {
			n := utf8.RuneCountInString(g.pattern)
			sizes = append(sizes, n)
			total += n
		}
	}
	cells := 0
	for _, n := range sizes {
		// n against every other pattern, each with its row for the empty prefix.
		cells += n * (total - n + len(sizes) - 1)
		if cells > cellBudget {
			break
		}
	}
	return cells
}

// Members are the sets a union is of, and a set that is no union itself.
func Members(s StringSet) []StringSet { return terms(s) }

// Union is the set of the strings any of sets admits.
func Union(sets []StringSet) StringSet { return joinEvery(sets) }

// Holds reports whether every string s admits is shown to be one o admits: a
// value by membership, and a pattern by one pattern of o that holds it symbol by
// symbol. Of any other set, and where several members of o hold one of s only
// between them, it shows nothing.
func Holds(o, s StringSet) bool {
	return !IsUnknown(o) && !slices.ContainsFunc(terms(s), func(m StringSet) bool {
		if e, ok := m.(exact); ok {
			return Decide(o, e.v) != Inside
		}
		return !o.IsTop() && !slices.ContainsFunc(terms(o), func(t StringSet) bool { return holds(t, m) })
	})
}

// holds reports whether o is shown, symbol by symbol, to hold every string
// m admits, where both are patterns; anything else is not compared and
// holds nothing.
func holds(o, m StringSet) bool {
	og, oGlob := o.(glob)
	mg, mGlob := m.(glob)
	return oGlob && mGlob && patternHolds([]rune(og.pattern), []rune(mg.pattern))
}

// patternHolds reports whether the pattern outer matches the pattern inner
// read as a string of its own symbols, where a star of outer matches any
// run of inner's symbols, stars and question marks among them, a question
// mark of outer matches one symbol of inner that is not a star, and any
// other rune of outer matches that rune alone. Each string inner admits is
// inner with its stars and question marks replaced, so where outer matches
// inner so it matches every such string: the answer is never yes in error.
// It can be no where outer does hold inner, as for "*?" and "?*".
func patternHolds(outer, inner []rune) bool {
	// A literal outer begins or ends with is inner's own, rune for rune,
	// since a literal of outer matches that rune alone: a cheap no first.
	for i := 0; i < len(outer) && outer[i] != '*' && outer[i] != '?'; i++ {
		if i >= len(inner) || inner[i] != outer[i] {
			return false
		}
	}
	for i := 1; i <= len(outer) && outer[len(outer)-i] != '*' && outer[len(outer)-i] != '?'; i++ {
		if i > len(inner) || inner[len(inner)-i] != outer[len(outer)-i] {
			return false
		}
	}
	// at[j] is whether outer[:i] matches inner[:j], for the i reached.
	at, next := make([]bool, len(inner)+1), make([]bool, len(inner)+1)
	at[0] = true
	for _, r := range outer {
		some := false
		for j := 0; j <= len(inner); j++ {
			switch {
			case r == '*':
				next[j] = at[j] || j > 0 && next[j-1]
			case j == 0:
				next[j] = false
			case r == '?':
				next[j] = at[j-1] && inner[j-1] != '*'
			default:
				next[j] = at[j-1] && inner[j-1] == r
			}
			some = some || next[j]
		}
		// A row all false stays so: no longer prefix of outer matches.
		if !some {
			return false
		}
		at, next = next, at
	}
	return at[len(inner)]
}

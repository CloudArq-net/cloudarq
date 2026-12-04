package join

import (
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// A witness is an identity both grants of a pair admit: a token, aud set
// aside, that satisfies one term of the overlap. It is built from the
// overlap's own constraints, then confirmed against both grants with
// Admits, so the sentence never names an identity the lattice would not
// accept. Where the walk below finds nothing, or gives up, the pair is not
// dropped: only IsEmpty may drop a pair, and the Link says that no example
// could be built.
//
// The walk decides glob-and-glob exactly when it runs to the end, which
// the lattice does not; its negative answer is deliberately not used as a
// decision, because it does not always run to the end, and because a
// second decision procedure would need laws of its own, checked in eval
// beside the lattice's.

type token = map[trust.ClaimKey]string

// shape is what the join can read of one claim's constraint. eval keeps
// its node types unexported and its rendering canonical, and golden files
// already hold that rendering, so the join reads the rendering back and
// keeps only what a witness and a sentence need.
type shape struct {
	kind    shapeKind
	text    string  // the value of an exactValue or a foldedValue, the pattern of a globPattern
	members []shape // the patterns of an allOf, the alternatives of an anyOf
}

type shapeKind int

const (
	exactValue  shapeKind = iota // one value, every character literal
	globPattern                  // a StringLike pattern
	foldedValue                  // one value in any ASCII letter case, every character literal, its text in lower case
	allOf                        // the strings matching every pattern
	anyOf                        // the strings matching any member
)

// constraint is one claim of a Term as the join reads it: either the shape
// of its constraint, or the fact that it admits everything as far as the
// lattice could evaluate, which is the one case a Term keeps without a
// shape.
type constraint struct {
	claim trust.ClaimKey
	top   bool
	shape shape
}

// constraintsOf reads a Term in claim order, so that everything built from
// it, witness and sentence alike, is a function of the Term alone.
func constraintsOf(term eval.Term) []constraint {
	out := make([]constraint, 0, len(term))
	for _, k := range slices.Sorted(maps.Keys(term)) {
		if term[k].IsTop() {
			out = append(out, constraint{claim: k, top: true})
			continue
		}
		out = append(out, constraint{claim: k, shape: readShape(term[k].String())})
	}
	return out
}

// witnessOf is the first identity, in canonical term order, that the
// overlap's own constraints yield and that both sides admit. A claim the
// overlap leaves unconstrained is witnessed by leaving it out: an absent
// claim satisfies only a constraint that admits everything.
//
// Both sides are asked, not the overlap alone and not one side: the
// overlap is the lattice's Meet, which today never admits more than both
// operands, but a witness is a promise printed to a user, and the
// promise is kept by asking the grants themselves rather than by trusting
// that every future widening in eval stays on the safe side. Each must
// admit it for certain: a side that admits it only where a letter outside
// ASCII folds in a way AWS does not document may refuse it.
func witnessOf(overlap, sideA, sideB eval.AdmittedSet) token {
	for _, term := range overlap.Terms() {
		if tok, ok := termWitness(constraintsOf(term)); ok && sideA.Decide(tok) == eval.Inside && sideB.Decide(tok) == eval.Inside {
			return tok
		}
	}
	return nil
}

func termWitness(constraints []constraint) (token, bool) {
	tok := token{}
	for _, c := range constraints {
		if c.top {
			continue
		}
		v, ok := c.shape.witness()
		if !ok {
			return nil, false
		}
		tok[c.claim] = v
	}
	return tok, true
}

// witness is a string the shape contains: a value is its own, and so is a
// value in any case, as eval writes it, a pattern's is its shortest
// instance, an intersection's is the shortest string every pattern
// matches, and a union's is the first of its members' in canonical order.
func (s shape) witness() (string, bool) {
	switch s.kind {
	case exactValue, foldedValue:
		return s.text, true
	case globPattern:
		return sharedInstance([]string{s.text})
	case allOf:
		return shortestOf(s.members, walkBound)
	}
	for _, m := range s.members {
		if w, ok := m.witness(); ok {
			return w, true
		}
	}
	return "", false
}

func (s shape) patterns() []string {
	out := make([]string, len(s.members))
	for i, m := range s.members {
		out[i] = m.text
		if m.kind == foldedValue {
			out[i] += " in any letter case"
		}
	}
	return out
}

// sharedInstance is the shortest string every pattern matches, when one
// exists and the walk finds it within walkBound states. It walks the
// product of the patterns: a state is one position in each pattern; a star
// may be skipped, or absorb a rune without moving; consuming a rune
// advances every pattern at once, and the rune is the one a literal fixes,
// on which every literal must agree, or "x" when only stars and "?" are
// waiting. A value in any case is a pattern of literals alone, its star
// and its ? among them, each agreeing with a rune up to ASCII letter case:
// where a glob's literal fixes the rune as well, the rune is the glob's,
// which compares exactly. Level by level, each level closed under star skips before any
// rune is consumed, so the first accepting state is reached by the fewest
// runes, and among those by the plainest path: stars deleted rather than
// filled.
func sharedInstance(patterns []string) (string, bool) { return shortestShared(patterns, walkBound) }

// walkBound caps the states one walk visits. Patterns of the form *a*b*c*
// make the shortest common instance the shortest common supersequence
// problem, NP-hard in the number of patterns, so no bound covers every
// input and the walk gives up past this one; a pair is then a Link with no
// example, never a missing Link, since the walk's negative answer is never
// a decision. Measured on the shapes the tests hold: a branch pin against
// a repository pin visits 66 states, the four patterns of the
// three-patterns case 485, the eight of golden case 11 need 126,481 and
// are past the cap, and the cap stops the six-pattern supersequence shape
// of TestSharedInstanceGivesUpPastTheBound in about fifty milliseconds
// instead of never.
const walkBound = 1 << 16

// shortestShared is sharedInstance under an explicit bound.
func shortestShared(patterns []string, bound int) (string, bool) {
	members := make([]shape, len(patterns))
	for i, p := range patterns {
		members[i] = shape{kind: globPattern, text: p}
	}
	return shortestOf(members, bound)
}

// shortestOf is the walk over the patterns of an intersection, each a glob
// or a value in any case, under an explicit bound.
func shortestOf(members []shape, bound int) (string, bool) {
	w := walk{units: make([][]rune, len(members)), anyCase: make([]bool, len(members)), seen: map[string]bool{}, bound: bound}
	for i, m := range members {
		w.units[i] = []rune(m.text)
		w.anyCase[i] = m.kind == foldedValue
	}
	frontier := w.skipStars([]step{{at: make([]int, len(members))}})
	for len(frontier) > 0 {
		for _, s := range frontier {
			if w.accepting(s.at) {
				return string(s.text), true
			}
		}
		if w.exhausted() {
			return "", false
		}
		var next []step
		for _, s := range frontier {
			if r, at, ok := w.consume(s.at); ok {
				next = append(next, step{at, append(slices.Clone(s.text), r)})
			}
		}
		frontier = w.skipStars(next)
	}
	return "", false
}

// walk is one search over the product of the patterns: the patterns as
// runes, which of them are values in any case, the states already
// reached, and the most it may reach.
type walk struct {
	units   [][]rune
	anyCase []bool
	seen    map[string]bool
	bound   int
}

// step is one state of the walk and the runes that reached it.
type step struct {
	at   []int
	text []rune
}

func (w *walk) exhausted() bool { return len(w.seen) >= w.bound }

// skipStars closes a level under star skips: every state reachable from the
// given ones without consuming a rune, in a fixed order, dropping any
// state an earlier level already reached, since re-reaching it with more
// runes can find nothing shorter. Past the bound it adds nothing, and the
// level it returns is partial; the caller checks it for an accepting
// state, which is still a real one, then stops.
func (w *walk) skipStars(states []step) []step {
	var out []step
	var visit func(s step)
	visit = func(s step) {
		k := stateKey(s.at)
		if w.exhausted() || w.seen[k] {
			return
		}
		w.seen[k] = true
		out = append(out, s)
		for i, u := range w.units {
			if !w.anyCase[i] && s.at[i] < len(u) && u[s.at[i]] == '*' {
				next := slices.Clone(s.at)
				next[i]++
				visit(step{next, s.text})
			}
		}
	}
	for _, s := range states {
		visit(s)
	}
	return out
}

func (w *walk) accepting(at []int) bool {
	for i, u := range w.units {
		if at[i] != len(u) {
			return false
		}
	}
	return true
}

// consume advances every pattern over one rune, when one rune satisfies
// them all. A glob's literal fixes the rune exactly; a value in any case
// fixes it up to ASCII letter case, and yields to a glob's literal that
// agrees with it so.
func (w *walk) consume(at []int) (rune, []int, bool) {
	r, fixed, exactly := 'x', false, false
	next := slices.Clone(at)
	for i, u := range w.units {
		if at[i] == len(u) {
			return 0, nil, false
		}
		c := u[at[i]]
		switch {
		case w.anyCase[i]:
			if fixed && lowerASCII(c) != lowerASCII(r) {
				return 0, nil, false
			}
			if !fixed {
				r, fixed = c, true
			}
			next[i]++
		case c == '*':
		case c == '?':
			next[i]++
		default:
			if fixed && (exactly && c != r || !exactly && lowerASCII(c) != lowerASCII(r)) {
				return 0, nil, false
			}
			r, fixed, exactly = c, true, true
			next[i]++
		}
	}
	return r, next, true
}

// lowerASCII is r in lower case when it is an ASCII capital, and r
// otherwise: the one folding AWS documents for a value compared ignoring
// case.
func lowerASCII(r rune) rune {
	if 'A' <= r && r <= 'Z' {
		return r + ('a' - 'A')
	}
	return r
}

func stateKey(at []int) string {
	parts := make([]string, len(at))
	for i, p := range at {
		parts[i] = strconv.Itoa(p)
	}
	return strings.Join(parts, ",")
}

// readShape reads the rendering eval produced for a constraint that is not
// top. Anything else is a rendering this package was never taught, and the
// only safe answer is to stop: guessing at it could put a wrong witness
// into an Established sentence.
func readShape(text string) shape {
	s, rest, ok := parseShape(text)
	if !ok || rest != "" {
		panic("join: cannot read the constraint rendering " + strconv.QuoteToASCII(text))
	}
	return s
}

// parseShape reads one shape from the front of text and returns what
// follows it. The grammar is eval's String: a quoted value, "like:" and a
// quoted pattern, "anycase:" and a quoted value, or a parenthesised list of
// members joined by " | " or " & ".
func parseShape(text string) (shape, string, bool) {
	switch {
	case strings.HasPrefix(text, "like:"):
		pattern, rest, ok := quoted(text[len("like:"):])
		return shape{kind: globPattern, text: pattern}, rest, ok
	case strings.HasPrefix(text, "anycase:"):
		value, rest, ok := quoted(text[len("anycase:"):])
		return shape{kind: foldedValue, text: value}, rest, ok
	case strings.HasPrefix(text, `"`):
		value, rest, ok := quoted(text)
		return shape{kind: exactValue, text: value}, rest, ok
	case strings.HasPrefix(text, "("):
		return parseMembers(text[1:])
	}
	return shape{}, "", false
}

// parseMembers reads two or more members under one separator, then the
// closing parenthesis. An intersection holds patterns only, globs and
// values in any case, which is how eval builds it and what the walk relies
// on.
func parseMembers(text string) (shape, string, bool) {
	first, rest, ok := parseShape(text)
	if !ok {
		return shape{}, "", false
	}
	kind, sep := anyOf, " | "
	if strings.HasPrefix(rest, " & ") {
		kind, sep = allOf, " & "
	}
	members := []shape{first}
	for strings.HasPrefix(rest, sep) {
		var m shape
		if m, rest, ok = parseShape(rest[len(sep):]); !ok {
			return shape{}, "", false
		}
		members = append(members, m)
	}
	if len(members) < 2 || !strings.HasPrefix(rest, ")") {
		return shape{}, "", false
	}
	if kind == allOf && slices.ContainsFunc(members, func(m shape) bool { return m.kind != globPattern && m.kind != foldedValue }) {
		return shape{}, "", false
	}
	return shape{kind: kind, members: members}, rest[1:], true
}

// quoted reads one Go-quoted string, the form eval writes with
// strconv.QuoteToASCII, and returns the text after it.
func quoted(text string) (string, string, bool) {
	q, err := strconv.QuotedPrefix(text)
	if err != nil {
		return "", "", false
	}
	v, err := strconv.Unquote(q)
	return v, text[len(q):], err == nil
}

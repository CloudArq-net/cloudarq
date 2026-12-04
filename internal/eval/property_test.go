package eval

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// alphabet is deliberately tiny, and includes both metacharacters, so that
// random patterns and values collide constantly. Over a large alphabet every
// pair of sets is disjoint and the laws below pass without testing anything.
var alphabet = []rune("ab/*?")

// corpus is every string over the alphabet up to length 3, so that "agrees
// on the corpus" is exhaustive at that length rather than lucky. Property
// tests judge equality on it; reflect.DeepEqual would compare structure,
// which may differ between two sets that admit the same strings.
var corpus = buildCorpus(3)

func buildCorpus(maxLen int) []string {
	out := []string{""}
	frontier := []string{""}
	for n := 0; n < maxLen; n++ {
		var next []string
		for _, s := range frontier {
			for _, r := range alphabet {
				next = append(next, s+string(r))
			}
		}
		out = append(out, next...)
		frontier = next
	}
	return out
}

// TestCorpusIsExhaustive guards the guard. Every law below judges equality
// on the corpus, so a corpus that silently shrank would weaken all of them
// at once without failing any.
func TestCorpusIsExhaustive(t *testing.T) {
	const want = 1 + 5 + 25 + 125 // lengths 0 to 3 over five runes
	if len(corpus) != want {
		t.Fatalf("corpus has %d strings, want %d", len(corpus), want)
	}
	seen := make(map[string]bool, len(corpus))
	for _, s := range corpus {
		if seen[s] {
			t.Fatalf("corpus repeats %q", s)
		}
		seen[s] = true
	}
}

func genString() *rapid.Generator[string] {
	return rapid.StringOfN(rapid.RuneFrom(alphabet), 0, 4, -1)
}

// genSet draws from all five constructors and, below the depth limit, from
// Meet and Join of smaller draws, so that union and intersection nodes are
// subject to the same laws as the primitives.
func genSet(depth int) *rapid.Generator[StringSet] {
	return rapid.Map(genModelled(depth, plainDraws), func(m modelled) StringSet { return m.set })
}

// foldAlphabet holds every letter outside ASCII with case variants the
// laws on Decide name: é and É, the Kelvin sign, the long s, the dotless i
// and the sharp s, beside the ASCII letters each may fold onto and both
// metacharacters, so that values matched ignoring case meet candidates
// whose membership rests on an undocumented folding constantly.
var foldAlphabet = []rune("sSkiI*?éÉKſıß")

// foldLetters is the part of foldAlphabet outside ASCII with case variants.
var foldLetters = []rune("éÉKſıß")

// foldCorpus is every string over foldAlphabet up to length 2: each letter
// alone and beside every other, the ground every Decide law runs on.
var foldCorpus = func() []string {
	out := []string{""}
	for _, a := range foldAlphabet {
		out = append(out, string(a))
		for _, b := range foldAlphabet {
			out = append(out, string(a)+string(b))
		}
	}
	return out
}()

func genFoldString() *rapid.Generator[string] {
	return rapid.StringOfN(rapid.RuneFrom(foldAlphabet), 0, 3, -1)
}

// draws is what a set generator draws its values from, and whether it also
// draws values matched ignoring case.
type draws struct {
	str          func() *rapid.Generator[string]
	ignoringCase bool
}

var (
	plainDraws = draws{str: genString}
	foldDraws  = draws{str: genFoldString, ignoringCase: true}
)

// modelled is a set beside literal, what it admits where AWS folds no
// letter outside ASCII, written without the package's code: a regexp for
// a glob, a byte comparison up to ASCII case for a value matched ignoring
// case, conjunction and disjunction for Meet and Join. bound is whether
// building it met a folding AWS does not document, an Unknown standing
// for a value or nothing, after which the set is a bound literal does not
// describe.
type modelled struct {
	set     StringSet
	literal func(string) bool
	bound   bool
}

// genModelled is genSet over the given draws, every set beside its model.
// Over plainDraws it draws exactly what genSet always drew.
func genModelled(depth int, d draws) *rapid.Generator[modelled] {
	return rapid.Custom(func(t *rapid.T) modelled {
		kinds := 5
		if d.ignoringCase {
			kinds = 6
		}
		if depth > 0 {
			kinds += 2
		}
		switch k := rapid.IntRange(0, kinds-1).Draw(t, "kind"); {
		case k == 0:
			v := d.str().Draw(t, "exact")
			return modelled{set: Exact(v), literal: func(x string) bool { return x == v }}
		case k == 1:
			p := d.str().Draw(t, "glob")
			return modelled{set: Glob(p), literal: func(x string) bool { return referenceMatch(p, x) }}
		case k == 2:
			return modelled{set: Any(), literal: func(string) bool { return true }}
		case k == 3:
			return modelled{set: None(), literal: func(string) bool { return false }}
		case k == 4:
			return modelled{set: Unknown(rapid.SampledFrom([]string{"r1", "r2"}).Draw(t, "reason")), literal: func(string) bool { return true }}
		case k == 5 && d.ignoringCase:
			return ignoringCaseModelled(d.str().Draw(t, "ignoring case"))
		case k == kinds-2:
			return meetModelled(genModelled(depth-1, d).Draw(t, "l"), genModelled(depth-1, d).Draw(t, "r"))
		default:
			return joinModelled(genModelled(depth-1, d).Draw(t, "l"), genModelled(depth-1, d).Draw(t, "r"))
		}
	})
}

// ignoringCaseModelled is IgnoringCase(v) beside its model. A v holding a
// letter outside ASCII with case variants builds an Unknown, which admits
// what literal does not.
func ignoringCaseModelled(v string) modelled {
	return modelled{
		set:     IgnoringCase(v),
		literal: func(x string) bool { return equalUpToASCIICase(x, v) },
		bound:   strings.ContainsAny(v, string(foldLetters)),
	}
}

// meetModelled is Meet beside its model. A Meet that comes out Unknown
// where neither operand was one is a value met with values matched
// ignoring case on a folding AWS does not document.
func meetModelled(l, r modelled) modelled {
	set := l.set.Meet(r.set)
	return modelled{
		set:     set,
		literal: func(x string) bool { return l.literal(x) && r.literal(x) },
		bound:   l.bound || r.bound || (IsUnknown(set) && !IsUnknown(l.set) && !IsUnknown(r.set)),
	}
}

func joinModelled(l, r modelled) modelled {
	return modelled{
		set:     l.set.Join(r.set),
		literal: func(x string) bool { return l.literal(x) || r.literal(x) },
		bound:   l.bound || r.bound,
	}
}

// equalUpToASCIICase compares byte by byte, A to Z read as a to z and
// every other byte as itself: matching ignoring case where AWS folds no
// letter outside ASCII.
func equalUpToASCIICase(x, v string) bool {
	if len(x) != len(v) {
		return false
	}
	lower := func(b byte) byte {
		if 'A' <= b && b <= 'Z' {
			return b + 'a' - 'A'
		}
		return b
	}
	for i := 0; i < len(x); i++ {
		if lower(x[i]) != lower(v[i]) {
			return false
		}
	}
	return true
}

// probesFor is the fixed corpus plus a few random strings: the same ground
// every run, and some ground nobody chose.
func probesFor(t *rapid.T) []string {
	extra := rapid.SliceOfN(genString(), 0, 4).Draw(t, "probes")
	return append(append([]string{}, corpus...), extra...)
}

// disagreement returns a probe on which a and b differ, and whether one exists.
func disagreement(a, b StringSet, ps []string) (string, bool) {
	for _, p := range ps {
		if a.Contains(p) != b.Contains(p) {
			return p, true
		}
	}
	return "", false
}

func TestMeetCommutative(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		a, b := genSet(2).Draw(t, "a"), genSet(2).Draw(t, "b")
		if p, bad := disagreement(a.Meet(b), b.Meet(a), probesFor(t)); bad {
			t.Fatalf("%s ∧ %s and %s ∧ %s disagree on %q", a, b, b, a, p)
		}
	})
}

func TestJoinCommutative(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		a, b := genSet(2).Draw(t, "a"), genSet(2).Draw(t, "b")
		if p, bad := disagreement(a.Join(b), b.Join(a), probesFor(t)); bad {
			t.Fatalf("%s ∨ %s and %s ∨ %s disagree on %q", a, b, b, a, p)
		}
	})
}

func TestMeetAssociative(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		a, b, c := genSet(1).Draw(t, "a"), genSet(1).Draw(t, "b"), genSet(1).Draw(t, "c")
		if p, bad := disagreement(a.Meet(b).Meet(c), a.Meet(b.Meet(c)), probesFor(t)); bad {
			t.Fatalf("(%s ∧ %s) ∧ %s and %s ∧ (%s ∧ %s) disagree on %q", a, b, c, a, b, c, p)
		}
	})
}

func TestJoinAssociative(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		a, b, c := genSet(1).Draw(t, "a"), genSet(1).Draw(t, "b"), genSet(1).Draw(t, "c")
		if p, bad := disagreement(a.Join(b).Join(c), a.Join(b.Join(c)), probesFor(t)); bad {
			t.Fatalf("(%s ∨ %s) ∨ %s and %s ∨ (%s ∨ %s) disagree on %q", a, b, c, a, b, c, p)
		}
	})
}

func TestMeetIdempotent(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		a := genSet(2).Draw(t, "a")
		if p, bad := disagreement(a.Meet(a), a, probesFor(t)); bad {
			t.Fatalf("%s ∧ %s disagrees with %s on %q", a, a, a, p)
		}
	})
}

func TestJoinIdempotent(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		a := genSet(2).Draw(t, "a")
		if p, bad := disagreement(a.Join(a), a, probesFor(t)); bad {
			t.Fatalf("%s ∨ %s disagrees with %s on %q", a, a, a, p)
		}
	})
}

func TestAbsorption(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		a, b := genSet(2).Draw(t, "a"), genSet(2).Draw(t, "b")
		ps := probesFor(t)
		if p, bad := disagreement(a.Meet(a.Join(b)), a, ps); bad {
			t.Fatalf("%s ∧ (%s ∨ %s) disagrees with %s on %q", a, a, b, a, p)
		}
		if p, bad := disagreement(a.Join(a.Meet(b)), a, ps); bad {
			t.Fatalf("%s ∨ (%s ∧ %s) disagrees with %s on %q", a, a, b, a, p)
		}
	})
}

// TestMeetNarrows is monotonicity: adding a constraint can never widen the
// admitted set. Without it a policy with more conditions could be reported
// as admitting more, and nothing downstream could be trusted.
func TestMeetNarrows(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		a, b := genSet(2).Draw(t, "a"), genSet(2).Draw(t, "b")
		m := a.Meet(b)
		for _, s := range probesFor(t) {
			if m.Contains(s) && !(a.Contains(s) && b.Contains(s)) {
				t.Fatalf("%s ∧ %s = %s admits %q, which one operand rejects", a, b, m, s)
			}
		}
	})
}

func TestJoinWidens(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		a, b := genSet(2).Draw(t, "a"), genSet(2).Draw(t, "b")
		j := a.Join(b)
		for _, s := range probesFor(t) {
			if (a.Contains(s) || b.Contains(s)) && !j.Contains(s) {
				t.Fatalf("%s ∨ %s = %s rejects %q, which one operand admits", a, b, j, s)
			}
		}
	})
}

// TestMeetIsExact is the other half of TestMeetNarrows: Meet must not drop a
// value both operands admit. That would be under-approximation, a set
// reported smaller than reality, which is the failure this engine exists
// to never produce.
func TestMeetIsExact(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		a, b := genSet(2).Draw(t, "a"), genSet(2).Draw(t, "b")
		m := a.Meet(b)
		for _, s := range probesFor(t) {
			if a.Contains(s) && b.Contains(s) && !m.Contains(s) {
				t.Fatalf("%s ∧ %s = %s rejects %q, which both operands admit", a, b, m, s)
			}
		}
	})
}

// TestJoinIsExact is the other half of TestJoinWidens: Join must not admit a
// value neither operand does, or every finding would be a false alarm.
func TestJoinIsExact(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		a, b := genSet(2).Draw(t, "a"), genSet(2).Draw(t, "b")
		j := a.Join(b)
		for _, s := range probesFor(t) {
			if j.Contains(s) && !(a.Contains(s) || b.Contains(s)) {
				t.Fatalf("%s ∨ %s = %s admits %q, which neither operand does", a, b, j, s)
			}
		}
	})
}

// TestEmptyImpliesNoMembers checks IsEmpty in the only direction it promises.
// The converse is deliberately not asserted: a set with no member in the
// corpus may still be undecided, and undecided must answer false.
func TestEmptyImpliesNoMembers(t *testing.T) {
	exercised := 0
	rapid.Check(t, func(t *rapid.T) {
		a := genSet(3).Draw(t, "a")
		if !a.IsEmpty() {
			return
		}
		exercised++
		for _, s := range probesFor(t) {
			if a.Contains(s) {
				t.Fatalf("%s.IsEmpty() = true, but it contains %q", a, s)
			}
		}
	})
	// A law that fires only on empty sets is vacuous if the generator never
	// produced one, and nothing above would have noticed.
	if exercised == 0 {
		t.Fatalf("no generated set was empty; the property was never exercised")
	}
	t.Logf("exercised on %d empty sets", exercised)
}

func TestTopImpliesAllMembers(t *testing.T) {
	exercised := 0
	rapid.Check(t, func(t *rapid.T) {
		a := genSet(3).Draw(t, "a")
		if !a.IsTop() {
			return
		}
		exercised++
		for _, s := range probesFor(t) {
			if !a.Contains(s) {
				t.Fatalf("%s.IsTop() = true, but it rejects %q", a, s)
			}
		}
	})
	if exercised == 0 {
		t.Fatalf("no generated set was top; the property was never exercised")
	}
	t.Logf("exercised on %d top sets", exercised)
}

// referenceMatch is an independent oracle for the hand-written matcher: the
// pattern compiled to a regexp with every literal escaped, "*" as ".*" and
// "?" as ".", anchored, and "." permitted to match a newline. A glob
// translated to a regexp is wrong when done carelessly, with an unescaped
// literal or a "." that stops at a newline; done carefully it is a second
// opinion that shares no code with glob.go.
func referenceMatch(pattern, value string) bool {
	var re strings.Builder
	re.WriteString("^(?s:")
	for _, r := range pattern {
		switch r {
		case '*':
			re.WriteString(".*")
		case '?':
			re.WriteString(".")
		default:
			re.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	re.WriteString(")$")
	return regexp.MustCompile(re.String()).MatchString(value)
}

// TestGlobAgreesWithReferenceMatcher checks the matcher itself, which no
// lattice law can: the laws hold just as well over a consistently wrong
// Contains. The alphabet adds a two-byte rune so that "one character" is
// checked at the rune level, which is also what the reference's "." means,
// and every regexp metacharacter, so that an implementation that escaped
// only some of them could not agree with the reference.
func TestGlobAgreesWithReferenceMatcher(t *testing.T) {
	wide := rapid.StringOfN(rapid.RuneFrom([]rune(`ab/*?é.+()[]|\^$`)), 0, 6, -1)
	rapid.Check(t, func(t *rapid.T) {
		p := wide.Draw(t, "pattern")
		g := Glob(p)
		values := append(probesFor(t), rapid.SliceOfN(wide, 1, 6).Draw(t, "wide")...)
		for _, v := range values {
			if got, want := g.Contains(v), referenceMatch(p, v); got != want {
				t.Fatalf("Glob(%q).Contains(%q) = %v, reference matcher says %v", p, v, got, want)
			}
		}
	})
}

// TestStringIsDeterministic holds identical input to identical bytes at this
// layer: the same set built in any order renders byte-identically, so golden
// files and anything else keyed on the rendering cannot depend on statement
// order.
func TestStringIsDeterministic(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		a, b, c := genSet(1).Draw(t, "a"), genSet(1).Draw(t, "b"), genSet(1).Draw(t, "c")
		if x, y := a.Join(b).Join(c).String(), c.Join(b).Join(a).String(); x != y {
			t.Fatalf("join order changed the rendering: %q vs %q", x, y)
		}
		if x, y := a.Meet(b).Meet(c).String(), c.Meet(b).Meet(a).String(); x != y {
			t.Fatalf("meet order changed the rendering: %q vs %q", x, y)
		}
	})
}

// --- AdmittedSet ---------------------------------------------------------

var claimKeys = []ClaimKey{"sub", "aud", "iss"}

// genTerm draws each constraint from the StringSet generator or, half the
// time, from a Meet of two globs, so that undecided intersections, the case
// IsEmpty must never guess on, are common rather than a rare composition.
func genTerm() *rapid.Generator[Term] {
	return rapid.Map(genModelledTerm(plainDraws), func(m modelledTerm) Term { return m.term })
}

// modelledTerm is a Term beside its model: each claim present in the token
// held by its constraint's model, and each claim absent from it held only
// by a constraint that is top, as Admits reads one.
type modelledTerm struct {
	term    Term
	literal func(token) bool
	bound   bool
}

func genModelledTerm(d draws) *rapid.Generator[modelledTerm] {
	return rapid.Custom(func(t *rapid.T) modelledTerm {
		claims := map[ClaimKey]modelled{}
		for _, k := range rapid.SliceOfN(rapid.SampledFrom(claimKeys), 0, 3).Draw(t, "claims") {
			if d.ignoringCase && rapid.Bool().Draw(t, "ignoring case") {
				// A value matched ignoring case is one kind in eight among
				// the sets below, too rare for a token to meet one often.
				claims[k] = ignoringCaseModelled(d.str().Draw(t, "value"))
			} else if rapid.Bool().Draw(t, "undecided") {
				// "p?*" and "*?q" are always real, distinct patterns; a bare
				// random string is usually star-free and normalises to Exact.
				p, q := d.str().Draw(t, "p")+"?*", "*?"+d.str().Draw(t, "q")
				claims[k] = meetModelled(
					modelled{set: Glob(p), literal: func(x string) bool { return referenceMatch(p, x) }},
					modelled{set: Glob(q), literal: func(x string) bool { return referenceMatch(q, x) }},
				)
			} else {
				claims[k] = genModelled(1, d).Draw(t, "set")
			}
		}
		m := modelledTerm{term: Term{}}
		for k, c := range claims {
			m.term[k] = c.set
			m.bound = m.bound || c.bound
		}
		m.literal = func(tok token) bool {
			for k, c := range claims {
				v, present := tok[k]
				if (present && !c.literal(v)) || (!present && !c.set.IsTop()) {
					return false
				}
			}
			return true
		}
		return m
	})
}

// holdsIntersection reports whether some constraint of s is an undecided
// intersection node, the shape whose emptiness this package does not decide.
func holdsIntersection(s AdmittedSet) bool {
	for _, term := range s.Terms() {
		for _, c := range term {
			if _, ok := c.(inter); ok {
				return true
			}
		}
	}
	return false
}

// genAdmitted draws from every constructor and, below the depth limit, from
// Meet and Join. The wide kind has enough terms that a Meet of two overflows
// the cap, and the widened kind draws exactly that Meet directly, so the
// widening path is under the same laws as everything else on every run
// rather than only when the dice compose two wide sets.
func genAdmitted(depth int) *rapid.Generator[AdmittedSet] {
	return rapid.Map(genModelledAdmitted(depth, plainDraws), func(m modelledAdmitted) AdmittedSet { return m.set })
}

// modelledAdmitted is an AdmittedSet beside its model, a token admitted
// where some Term's model holds it. bound is whether building it met a
// folding AWS does not document, or widened past the term cap.
type modelledAdmitted struct {
	set     AdmittedSet
	literal func(token) bool
	bound   bool
}

// genModelledAdmitted is genAdmitted over the given draws, every set
// beside its model. Over plainDraws it draws exactly what genAdmitted
// always drew.
func genModelledAdmitted(depth int, d draws) *rapid.Generator[modelledAdmitted] {
	wide := func(claim ClaimKey) func(token) bool {
		return func(tok token) bool {
			v, present := tok[claim]
			for i := range 20 {
				if present && v == string(claim)+"-"+strconv.Itoa(i) {
					return true
				}
			}
			return false
		}
	}
	return rapid.Custom(func(t *rapid.T) modelledAdmitted {
		kinds := 6
		if depth > 0 {
			kinds = 8
		}
		switch rapid.IntRange(0, kinds-1).Draw(t, "kind") {
		case 0:
			drawn := rapid.SliceOfN(genModelledTerm(d), 1, 3).Draw(t, "terms")
			m := modelledAdmitted{}
			terms := make([]Term, len(drawn))
			for i, term := range drawn {
				terms[i] = term.term
				m.bound = m.bound || term.bound
			}
			m.set = NewAdmittedSet(terms...)
			m.literal = func(tok token) bool {
				for _, term := range drawn {
					if term.literal(tok) {
						return true
					}
				}
				return false
			}
			return m
		case 1:
			return modelledAdmitted{set: Everything(), literal: func(token) bool { return true }}
		case 2:
			return modelledAdmitted{set: Nothing(), literal: func(token) bool { return false }}
		case 3:
			claim := rapid.SampledFrom(claimKeys).Draw(t, "claim")
			return modelledAdmitted{set: wideSet(claim, 20), literal: wide(claim)}
		case 4:
			term := genModelledTerm(d).Draw(t, "term")
			return modelledAdmitted{
				set:     NewAdmittedSet(term.term).WithCaveat(Caveat{Claim: "sub", Reason: "generated", Source: "test"}),
				literal: term.literal,
				bound:   term.bound,
			}
		case 5:
			sub, aud := wide("sub"), wide("aud")
			return modelledAdmitted{
				set:     wideSet("sub", 20).Meet(wideSet("aud", 20)),
				literal: func(tok token) bool { return sub(tok) && aud(tok) },
				bound:   true,
			}
		case 6:
			l, r := genModelledAdmitted(depth-1, d).Draw(t, "l"), genModelledAdmitted(depth-1, d).Draw(t, "r")
			set := l.set.Meet(r.set)
			return modelledAdmitted{
				set:     set,
				literal: func(tok token) bool { return l.literal(tok) && r.literal(tok) },
				bound:   l.bound || r.bound || overflowed(set) || slices.ContainsFunc(set.Caveats(), RestsOnFolding),
			}
		default:
			l, r := genModelledAdmitted(depth-1, d).Draw(t, "l"), genModelledAdmitted(depth-1, d).Draw(t, "r")
			set := l.set.Join(r.set)
			return modelledAdmitted{
				set:     set,
				literal: func(tok token) bool { return l.literal(tok) || r.literal(tok) },
				bound:   l.bound || r.bound || overflowed(set),
			}
		}
	})
}

// genToken draws claim values from the same small alphabet as the sets, plus
// the values the wide sets use, so that tokens are admitted often enough for
// the implications below to be exercised rather than vacuous.
func genToken() *rapid.Generator[token] { return genTokenOf(genString) }

func genTokenOf(str func() *rapid.Generator[string]) *rapid.Generator[token] {
	return rapid.Custom(func(t *rapid.T) token {
		tok := token{}
		for _, k := range rapid.SliceOfN(rapid.SampledFrom(claimKeys), 0, 3).Draw(t, "keys") {
			if rapid.Bool().Draw(t, "wide") {
				tok[k] = string(k) + "-" + strconv.Itoa(rapid.IntRange(0, 24).Draw(t, "n"))
			} else {
				tok[k] = str().Draw(t, "value")
			}
		}
		return tok
	})
}

func overflowed(s AdmittedSet) bool {
	return hasOverflowCaveat(s, "Meet") || hasOverflowCaveat(s, "Join") || hasOverflowCaveat(s, "NewAdmittedSet")
}

// TestAdmittedMeetNarrows is the soundness property: adding a constraint can
// never widen the admitted set. It is stated for results that did not hit
// the term cap; a widened result is allowed to admit more, and
// TestMeetNeverUnderApproximates covers it in the direction that matters.
func TestAdmittedMeetNarrows(t *testing.T) {
	exercised := 0
	rapid.Check(t, func(t *rapid.T) {
		a, b := genAdmitted(2).Draw(t, "a"), genAdmitted(2).Draw(t, "b")
		m := a.Meet(b)
		if overflowed(m) {
			return
		}
		for _, tok := range rapid.SliceOfN(genToken(), 1, 8).Draw(t, "tokens") {
			if m.Admits(tok) {
				exercised++
				if !(a.Admits(tok) && b.Admits(tok)) {
					t.Fatalf("%s ∧ %s = %s admits %v, which one operand rejects", a, b, m, tok)
				}
			}
		}
	})
	if exercised == 0 {
		t.Fatalf("no Meet admitted any token; the property was never exercised")
	}
	t.Logf("exercised on %d admitted tokens", exercised)
}

func TestAdmittedJoinWidens(t *testing.T) {
	exercised := 0
	rapid.Check(t, func(t *rapid.T) {
		a, b := genAdmitted(2).Draw(t, "a"), genAdmitted(2).Draw(t, "b")
		j := a.Join(b)
		for _, tok := range rapid.SliceOfN(genToken(), 1, 8).Draw(t, "tokens") {
			if a.Admits(tok) || b.Admits(tok) {
				exercised++
				if !j.Admits(tok) {
					t.Fatalf("%s ∨ %s = %s rejects %v, which one operand admits", a, b, j, tok)
				}
			}
		}
	})
	if exercised == 0 {
		t.Fatalf("no operand admitted any token; the property was never exercised")
	}
	t.Logf("exercised on %d admitted tokens", exercised)
}

func TestExcludesAgreesWithAdmits(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		s := genAdmitted(2).Draw(t, "s")
		for _, tok := range rapid.SliceOfN(genToken(), 1, 8).Draw(t, "tokens") {
			claim, got, ok := s.Excludes(tok)
			if ok == s.Admits(tok) {
				t.Fatalf("%s: Excludes(%v) ok = %v but Admits = %v", s, tok, ok, s.Admits(tok))
			}
			if !ok && (claim != "" || got != nil) {
				t.Fatalf("%s: an admitted token came back with claim %q and constraint %v", s, claim, got)
			}
			if ok && claim != "" {
				// The blamed constraint must be one the token really fails:
				// present and not contained, or absent and not top.
				v, present := tok[claim]
				if (present && got.Contains(v)) || (!present && got.IsTop()) {
					t.Fatalf("%s: Excludes blames %q = %v, which the token satisfies", s, claim, got)
				}
			}
		}
	})
}

// TestMeetNeverUnderApproximates is the direction the term cap must not
// break: a token both operands admit is admitted by their Meet, widened or not.
func TestMeetNeverUnderApproximates(t *testing.T) {
	exercised, widened := 0, 0
	rapid.Check(t, func(t *rapid.T) {
		a, b := genAdmitted(2).Draw(t, "a"), genAdmitted(2).Draw(t, "b")
		m := a.Meet(b)
		if overflowed(m) {
			widened++
		}
		for _, tok := range rapid.SliceOfN(genToken(), 1, 8).Draw(t, "tokens") {
			if a.Admits(tok) && b.Admits(tok) {
				exercised++
				if !m.Admits(tok) {
					t.Fatalf("%s ∧ %s = %s rejects %v, which both operands admit", a, b, m, tok)
				}
			}
		}
	})
	if exercised == 0 || widened == 0 {
		t.Fatalf("exercised on %d tokens with %d widened Meets; both must be positive", exercised, widened)
	}
	t.Logf("exercised on %d tokens, %d Meets widened", exercised, widened)
}

// TestAdmittedStringIsDeterministic: the same set built in any order renders
// identically, so nothing keyed on the rendering can depend on statement
// order.
func TestAdmittedStringIsDeterministic(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		a, b, c := genAdmitted(1).Draw(t, "a"), genAdmitted(1).Draw(t, "b"), genAdmitted(1).Draw(t, "c")
		if x, y := a.Join(b).Join(c).String(), c.Join(b).Join(a).String(); x != y {
			t.Fatalf("join order changed the rendering: %q vs %q", x, y)
		}
		if x, y := a.Meet(b).String(), b.Meet(a).String(); x != y {
			t.Fatalf("meet order changed the rendering: %q vs %q", x, y)
		}
		if x := NewAdmittedSet(a.Terms()...).String(); x != a.String() {
			t.Fatalf("rebuilding from Terms() changed the rendering: %q vs %q", x, a.String())
		}
	})
}

// TestAdmittedGeneratorIsNotStale guards the guards: every case the laws
// above rely on must actually be drawn, or the laws pass on nothing.
func TestAdmittedGeneratorIsNotStale(t *testing.T) {
	var empty, top, inexact, admitted, undecided int
	rapid.Check(t, func(t *rapid.T) {
		s := genAdmitted(2).Draw(t, "s")
		if s.IsEmpty() {
			empty++
		}
		if s.IsTop() {
			top++
		}
		if !s.Exact() {
			inexact++
		}
		if s.Admits(genToken().Draw(t, "token")) {
			admitted++
		}
		if holdsIntersection(s) {
			undecided++
		}
	})
	if empty == 0 || top == 0 || inexact == 0 || admitted == 0 || undecided == 0 {
		t.Fatalf("generator drew empty=%d top=%d inexact=%d admitted=%d undecided=%d; every count must be positive", empty, top, inexact, admitted, undecided)
	}
	t.Logf("generator drew empty=%d top=%d inexact=%d admitted=%d undecided=%d", empty, top, inexact, admitted, undecided)
}

// TestAdmittedTopImpliesAdmitsAll and TestAdmittedEmptyImpliesAdmitsNone
// check IsTop and IsEmpty in the one direction each promises. A caller that
// reads either as a verdict on a policy, "admits everything" or "admits
// nothing", is wrong whenever the answer claims more than it proved.
func TestAdmittedTopImpliesAdmitsAll(t *testing.T) {
	exercised := 0
	rapid.Check(t, func(t *rapid.T) {
		s := genAdmitted(2).Draw(t, "s")
		if !s.IsTop() {
			return
		}
		exercised++
		for _, tok := range rapid.SliceOfN(genToken(), 1, 8).Draw(t, "tokens") {
			if !s.Admits(tok) {
				t.Fatalf("%s.IsTop() = true, but it rejects %v", s, tok)
			}
		}
	})
	if exercised == 0 {
		t.Fatalf("no generated set was top; the property was never exercised")
	}
	t.Logf("exercised on %d top sets", exercised)
}

func TestAdmittedEmptyImpliesAdmitsNone(t *testing.T) {
	exercised := 0
	rapid.Check(t, func(t *rapid.T) {
		s := genAdmitted(2).Draw(t, "s")
		if !s.IsEmpty() {
			return
		}
		exercised++
		for _, tok := range rapid.SliceOfN(genToken(), 1, 8).Draw(t, "tokens") {
			if s.Admits(tok) {
				t.Fatalf("%s.IsEmpty() = true, but it admits %v", s, tok)
			}
		}
	})
	if exercised == 0 {
		t.Fatalf("no generated set was empty; the property was never exercised")
	}
	t.Logf("exercised on %d empty sets", exercised)
}

// --- Decide --------------------------------------------------------------

// membership names a Membership for a failure message.
func membership(m Membership) string {
	switch m {
	case Outside:
		return "Outside"
	case Inside:
		return "Inside"
	case Undecided:
		return "Undecided"
	}
	return "Membership(" + strconv.Itoa(int(m)) + ")"
}

// TestDecideIsContainsSplitOnFolding holds Decide, on a StringSet and on an
// AdmittedSet, to three laws over sets and candidates that hold letters
// outside ASCII with case variants:
//
//   - Contains, and Admits, are true exactly where Decide is not Outside;
//   - a candidate holding no such letter is decided, Inside or Outside;
//   - on a set whose building met no folding AWS does not document, Decide
//     is Inside exactly where the set admits the candidate with no letter
//     outside ASCII folded, so that Inside never rests on such a folding.
//
// The third law is stated on the model each set is drawn beside, because a
// set cannot say it met such a folding once a Meet narrowed the Unknown
// that recorded it away; an AdmittedSet records it as a caveat only for
// the Meets it ran itself.
func TestDecideIsContainsSplitOnFolding(t *testing.T) {
	for _, r := range foldLetters {
		if !foldsOutsideASCII(r) {
			t.Fatalf("%q has no case variants in the folding tables; the laws below would not meet one", r)
		}
	}
	holdsFoldLetter := func(x string) bool { return strings.ContainsAny(x, string(foldLetters)) }

	var undecided, insideFolding, restsOnFolding, bound int
	rapid.Check(t, func(t *rapid.T) {
		m := genModelled(2, foldDraws).Draw(t, "s")
		if m.bound {
			bound++
		}
		probes := append(slices.Clone(foldCorpus), rapid.SliceOfN(genFoldString(), 0, 4).Draw(t, "probes")...)
		for _, x := range probes {
			got := Decide(m.set, x)
			if m.set.Contains(x) != (got != Outside) {
				t.Fatalf("%s: Contains(%q) = %v but Decide = %s", m.set, x, m.set.Contains(x), membership(got))
			}
			if got == Undecided {
				undecided++
				if !holdsFoldLetter(x) {
					t.Fatalf("%s: Decide(%q) = Undecided, but %q holds no letter outside ASCII with case variants", m.set, x, x)
				}
			}
			if m.bound {
				continue
			}
			if (got == Inside) != m.literal(x) {
				t.Fatalf("%s: Decide(%q) = %s, but read with no letter outside ASCII folded it admits it: %v", m.set, x, membership(got), m.literal(x))
			}
			if holdsFoldLetter(x) && got == Inside {
				insideFolding++
			}
			if got == Undecided {
				restsOnFolding++
			}
		}
	})

	var tokUndecided, tokInside, tokRestsOnFolding int
	rapid.Check(t, func(t *rapid.T) {
		// Four sets a draw: a token Undecided on every Term it is not
		// refused by is rare on any one.
		for _, m := range rapid.SliceOfN(genModelledAdmitted(2, foldDraws), 4, 4).Draw(t, "sets") {
			// Beside tokens drawn blind, three per Term holding, for each
			// claim, a value of the corpus its constraint contains: tokens
			// a blind draw would reach only by luck.
			tokens := rapid.SliceOfN(genTokenOf(genFoldString), 1, 8).Draw(t, "tokens")
			for _, term := range m.set.Terms() {
				for range 3 {
					tok := token{}
					for _, k := range slices.Sorted(maps.Keys(term)) {
						var held []string
						for _, v := range foldCorpus {
							if term[k].Contains(v) {
								held = append(held, v)
							}
						}
						if len(held) > 0 {
							tok[k] = rapid.SampledFrom(held).Draw(t, "held")
						}
					}
					tokens = append(tokens, tok)
				}
			}
			for _, tok := range tokens {
				got := m.set.Decide(tok)
				if m.set.Admits(tok) != (got != Outside) {
					t.Fatalf("%s: Admits(%v) = %v but Decide = %s", m.set, tok, m.set.Admits(tok), membership(got))
				}
				folds := slices.ContainsFunc(slices.Collect(maps.Values(tok)), holdsFoldLetter)
				if got == Undecided {
					tokUndecided++
					if !folds {
						t.Fatalf("%s: Decide(%v) = Undecided, but no claim of it holds a letter outside ASCII with case variants", m.set, tok)
					}
				}
				if m.bound {
					continue
				}
				if (got == Inside) != m.literal(tok) {
					t.Fatalf("%s: Decide(%v) = %s, but read with no letter outside ASCII folded it admits it: %v", m.set, tok, membership(got), m.literal(tok))
				}
				if folds && got == Inside {
					tokInside++
				}
				if got == Undecided {
					tokRestsOnFolding++
				}
			}
		}
	})

	// Each law fires only on a case the draws must reach: an answer that
	// rests on folding, on a set the third law reads and on any, and one
	// that is Inside although the candidate holds such a letter, for sets
	// and for tokens. How many sets the third law skipped is told, not
	// required: the counts above already show it reads the rest.
	if undecided == 0 || insideFolding == 0 || restsOnFolding == 0 || tokUndecided == 0 || tokInside == 0 || tokRestsOnFolding == 0 {
		t.Fatalf("drew undecided=%d insideFolding=%d restsOnFolding=%d bound=%d tokUndecided=%d tokInside=%d tokRestsOnFolding=%d; every count must be positive",
			undecided, insideFolding, restsOnFolding, bound, tokUndecided, tokInside, tokRestsOnFolding)
	}
	t.Logf("drew undecided=%d insideFolding=%d restsOnFolding=%d bound=%d tokUndecided=%d tokInside=%d tokRestsOnFolding=%d",
		undecided, insideFolding, restsOnFolding, bound, tokUndecided, tokInside, tokRestsOnFolding)
}

// TestWithinIsWhatMeetSays: Within answers as the meet built whole and
// rendered as the first set does, for sets drawn over plain values and
// over values matched ignoring case: the first drawn alone, or as the
// second, or narrowed or widened from it, so that sets within others are
// drawn as often as sets that are not. Those draws mostly take Within's
// shortcut for a set empty or top, so three checks in four draw by
// drawWithinPair instead, and the shapes its member-by-member path is
// about must each be reached as often as a stated floor.
func TestWithinIsWhatMeetSays(t *testing.T) {
	var reached withinShapes
	for _, d := range []draws{plainDraws, foldDraws} {
		within, total := 0, 0
		rapid.Check(t, func(t *rapid.T) {
			var s, o StringSet
			if rapid.IntRange(0, 3).Draw(t, "shaped") == 0 {
				o = genModelled(2, d).Draw(t, "o").set
				s = genModelled(2, d).Draw(t, "s").set
				switch rapid.IntRange(0, 3).Draw(t, "related") {
				case 1:
					s = o
				case 2:
					s = o.Meet(s)
				case 3:
					s = o.Join(s)
				}
			} else {
				s, o = drawWithinPair(t)
			}
			want := s.Meet(o).String() == s.String()
			if got := Within(s, o); got != want {
				t.Fatalf("Within(%s, %s) is %t; the meet, %s, says %t", s, o, got, s.Meet(o), want)
			}
			reached.count(s, o, want)
			total++
			if want {
				within++
			}
		})
		t.Logf("ignoring case %t: %d of %d drawn within", d.ignoringCase, within, total)
	}
	// Over 200 checks, three in four drawn by drawWithinPair, ten seeds
	// reached at least 158 member-by-member pairs, 45 unions within, 60
	// not, 92 intersections, 24 Unknown meets and 64 intersections beside
	// their own pattern; each floor is under half of that.
	reached.atLeast(t, withinShapes{memberwise: 75, unionWithin: 20, unionNot: 25, intersection: 40, unknownMeet: 10, interBesideOwn: 25})
}

// withinRunes are the runes of the values drawWithinPair draws: letters
// matched ignoring case, the Kelvin sign and the long s that AWS may fold
// onto two of them, and é, so that a value meets a value matched ignoring
// case on a folding AWS does not document often.
var withinRunes = []rune("aks\u212Aſé")

// drawWithinAnyCase is a value matched ignoring case, over ASCII letters
// only, so that it is never Unknown itself.
func drawWithinAnyCase(t *rapid.T, label string) StringSet {
	return IgnoringCase(rapid.StringOfN(rapid.RuneFrom([]rune("aksAKS")), 1, 2, -1).Draw(t, label+" any case"))
}

// drawWithinLeaf is a value, a pattern, or a value matched ignoring case.
func drawWithinLeaf(t *rapid.T, label string) StringSet {
	switch rapid.IntRange(0, 2).Draw(t, label) {
	case 0:
		return Exact(rapid.StringOfN(rapid.RuneFrom(withinRunes), 1, 2, -1).Draw(t, label+" value"))
	case 1:
		return drawWithinPattern(t, label)
	}
	return drawWithinAnyCase(t, label)
}

// drawWithinPattern is a glob over a, k and s holding a metacharacter,
// so that it is a pattern and never everything.
func drawWithinPattern(t *rapid.T, label string) StringSet {
	letters := rapid.StringOfN(rapid.RuneFrom([]rune("aks")), 1, 2, -1).Draw(t, label+" letters")
	meta := rapid.SampledFrom([]string{"*", "?"}).Draw(t, label+" meta")
	if rapid.Bool().Draw(t, label+" meta first") {
		return Glob(meta + letters)
	}
	return Glob(letters + meta)
}

// drawWithinIntersection is the meet of two or three patterns, each a
// glob or a value matched ignoring case.
func drawWithinIntersection(t *rapid.T, label string) StringSet {
	var out StringSet = Any()
	for i := range rapid.IntRange(2, 3).Draw(t, label+" leaves") {
		l := label + " leaf " + strconv.Itoa(i)
		if rapid.IntRange(0, 2).Draw(t, l) == 0 {
			out = out.Meet(drawWithinAnyCase(t, l))
		} else {
			out = out.Meet(drawWithinPattern(t, l))
		}
	}
	return out
}

// drawWithinPair draws s and o for Within so that most pairs reach its
// member-by-member path: o a union of two to six members, values,
// patterns, values matched ignoring case and intersections; s built
// from o's own members, so that it is often within o, beside members of
// its own, a pattern beside its intersection with another, or a value
// AWS may fold onto a letter o matches ignoring case.
func drawWithinPair(t *rapid.T) (StringSet, StringSet) {
	var o StringSet = None()
	for i := range rapid.IntRange(2, 6).Draw(t, "o members") {
		l := "o member " + strconv.Itoa(i)
		if rapid.IntRange(0, 4).Draw(t, l+" intersection") == 0 {
			o = o.Join(drawWithinIntersection(t, l))
		} else {
			o = o.Join(drawWithinLeaf(t, l))
		}
	}
	own := terms(o)
	patterns := slices.DeleteFunc(slices.Clone(own), func(m StringSet) bool {
		_, isGlob := m.(glob)
		_, isFolded := m.(folded)
		return !isGlob && !isFolded
	})
	var s StringSet = None()
	for i := range rapid.IntRange(1, 6).Draw(t, "s members") {
		l := "s member " + strconv.Itoa(i)
		switch rapid.IntRange(0, 9).Draw(t, l) {
		case 0, 1, 2, 3:
			s = s.Join(rapid.SampledFrom(own).Draw(t, l+" of o"))
		case 4, 5:
			p := drawWithinPattern(t, l+" pattern")
			if len(patterns) > 0 && rapid.Bool().Draw(t, l+" pattern of o") {
				p = rapid.SampledFrom(patterns).Draw(t, l+" o pattern")
			}
			s = s.Join(p).Join(p.Meet(drawWithinPattern(t, l+" with")))
		case 6:
			s = s.Join(drawWithinIntersection(t, l))
		case 7:
			s = s.Join(Exact(rapid.SampledFrom([]string{"\u212A", "ſ", "é", "\u212Aa", "ſk", "aé"}).Draw(t, l+" folding")))
		default:
			s = s.Join(drawWithinLeaf(t, l))
		}
	}
	// Met with o until meeting it again changes nothing, s is within o:
	// each pattern of s beside its intersection with every pattern of o.
	if rapid.Bool().Draw(t, "settled in o") {
		for range 4 {
			m := s.Meet(o)
			if m.String() == s.String() {
				break
			}
			s = m
		}
	}
	return s, o
}

// withinShapes counts the pairs a property of Within drew, and those of
// them that reach its member-by-member path, neither set empty nor top,
// by shape: a union within the second set and one not, a first set that
// is or holds an intersection, a meet that is Unknown though neither set
// is, and a union holding an intersection beside one of its own patterns.
type withinShapes struct {
	pairs, memberwise, unionWithin, unionNot, intersection, unknownMeet, interBesideOwn int
}

func (c *withinShapes) count(s, o StringSet, within bool) {
	c.pairs++
	if s.IsEmpty() || o.IsEmpty() || s.IsTop() || o.IsTop() {
		return
	}
	c.memberwise++
	if _, ok := s.(union); ok {
		if within {
			c.unionWithin++
		} else {
			c.unionNot++
		}
	}
	if IsUnknown(s.Meet(o)) {
		c.unknownMeet++
	}
	held, beside := false, false
	for _, m := range terms(s) {
		i, ok := m.(inter)
		if !ok {
			continue
		}
		held = true
		for _, p := range i.members {
			for _, n := range terms(s) {
				beside = beside || n.String() == p.String()
			}
		}
	}
	if held {
		c.intersection++
	}
	if beside {
		c.interBesideOwn++
	}
}

// atLeast fails unless every shape was reached as often as floor says it
// must be in 200 pairs, scaled to the pairs drawn, so that a property
// that stops reaching a shape fails rather than passes on nothing.
func (c withinShapes) atLeast(t *testing.T, floor withinShapes) {
	t.Helper()
	need := func(f int) int { return f * c.pairs / 200 }
	if c.memberwise < need(floor.memberwise) || c.unionWithin < need(floor.unionWithin) || c.unionNot < need(floor.unionNot) ||
		c.intersection < need(floor.intersection) || c.unknownMeet < need(floor.unknownMeet) || c.interBesideOwn < need(floor.interBesideOwn) {
		t.Fatalf("reached %s; in 200 pairs it must reach %s", c, floor)
	}
	t.Logf("reached %s", c)
}

func (c withinShapes) String() string {
	return fmt.Sprintf("memberwise=%d of %d pairs, unionWithin=%d unionNot=%d intersection=%d unknownMeet=%d interBesideOwn=%d",
		c.memberwise, c.pairs, c.unionWithin, c.unionNot, c.intersection, c.unknownMeet, c.interBesideOwn)
}

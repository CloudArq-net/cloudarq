package eval

import (
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// probes is the fixed corpus every table cell is judged on. "ab" is in both
// Glob("a*") and Glob("*b"); "ba" is in neither; "c" is in nothing but Any.
var probes = []string{"", "a", "b", "ab", "ba", "c"}

// assertMembers checks s against every probe: the listed ones must be
// contained and every other probe must be rejected.
func assertMembers(t *testing.T, label string, s StringSet, want []string) {
	t.Helper()
	for _, p := range probes {
		exp := slices.Contains(want, p)
		if got := s.Contains(p); got != exp {
			t.Errorf("%s = %s: Contains(%q) = %v, want %v", label, s, p, got, exp)
		}
	}
}

// cell is one entry of an operation table: two operands and the behaviour
// the result must exhibit. Concrete types are never asserted, because a
// result may be normalised to any node that admits the same strings.
type cell struct {
	name    string
	x, y    StringSet
	want    []string // probes the result contains
	empty   bool     // IsEmpty
	top     bool     // IsTop
	unknown bool     // IsUnknown
}

func checkTable(t *testing.T, opName string, op func(a, b StringSet) StringSet, table []cell) {
	t.Helper()
	all := probes
	for _, c := range table {
		want := c.want
		if want == nil && c.top {
			want = all
		}
		// Every cell is checked in both operand orders; the tables are
		// symmetric and an asymmetric implementation must not pass.
		for _, o := range []struct {
			label string
			got   StringSet
		}{
			{c.name, op(c.x, c.y)},
			{c.name + " (flipped)", op(c.y, c.x)},
		} {
			assertMembers(t, opName+" "+o.label, o.got, want)
			if o.got.IsEmpty() != c.empty {
				t.Errorf("%s %s = %s: IsEmpty() = %v, want %v", opName, o.label, o.got, o.got.IsEmpty(), c.empty)
			}
			if o.got.IsTop() != c.top {
				t.Errorf("%s %s = %s: IsTop() = %v, want %v", opName, o.label, o.got, o.got.IsTop(), c.top)
			}
			if IsUnknown(o.got) != c.unknown {
				t.Errorf("%s %s = %s: IsUnknown() = %v, want %v", opName, o.label, o.got, IsUnknown(o.got), c.unknown)
			}
		}
	}
}

func TestMeetTable(t *testing.T) {
	none, top, unk := None(), Any(), Unknown("r")
	exA, exB := Exact("a"), Exact("b")
	gA, gB := Glob("a*"), Glob("*b")
	checkTable(t, "Meet", StringSet.Meet, []cell{
		{name: "None ∧ None", x: none, y: none, empty: true},
		{name: "None ∧ Exact", x: none, y: exA, empty: true},
		{name: "None ∧ Glob", x: none, y: gA, empty: true},
		{name: "None ∧ Any", x: none, y: top, empty: true},
		{name: "None ∧ Unknown", x: none, y: unk, empty: true},

		{name: "Exact ∧ Exact, equal", x: exA, y: Exact("a"), want: []string{"a"}},
		{name: "Exact ∧ Exact, different", x: exA, y: exB, empty: true},
		{name: "Exact ∧ Glob, matching", x: exA, y: gA, want: []string{"a"}},
		{name: "Exact ∧ Glob, not matching", x: exA, y: gB, empty: true},
		{name: "Exact ∧ Any", x: exA, y: top, want: []string{"a"}},
		{name: "Exact ∧ Unknown", x: exA, y: unk, want: []string{"a"}},

		{name: "Glob ∧ Glob, same", x: gA, y: Glob("a*"), want: []string{"a", "ab"}},
		{name: "Glob ∧ Glob, different", x: gA, y: gB, want: []string{"ab"}},
		{name: "Glob ∧ Any", x: gA, y: top, want: []string{"a", "ab"}},
		{name: "Glob ∧ Unknown", x: gA, y: unk, want: []string{"a", "ab"}},

		{name: "Any ∧ Any", x: top, y: top, top: true},
		{name: "Any ∧ Unknown", x: top, y: unk, top: true, unknown: true},

		{name: "Unknown ∧ Unknown", x: unk, y: Unknown("s"), top: true, unknown: true},
	})
}

func TestJoinTable(t *testing.T) {
	none, top, unk := None(), Any(), Unknown("r")
	exA, exB := Exact("a"), Exact("b")
	gA, gB := Glob("a*"), Glob("*b")
	checkTable(t, "Join", StringSet.Join, []cell{
		{name: "None ∨ None", x: none, y: none, empty: true},
		{name: "None ∨ Exact", x: none, y: exA, want: []string{"a"}},
		{name: "None ∨ Glob", x: none, y: gA, want: []string{"a", "ab"}},
		{name: "None ∨ Any", x: none, y: top, top: true},
		{name: "None ∨ Unknown", x: none, y: unk, top: true, unknown: true},

		{name: "Exact ∨ Exact, equal", x: exA, y: Exact("a"), want: []string{"a"}},
		{name: "Exact ∨ Exact, different", x: exA, y: exB, want: []string{"a", "b"}},
		{name: "Exact ∨ Glob, matching", x: exA, y: gA, want: []string{"a", "ab"}},
		{name: "Exact ∨ Glob, not matching", x: exA, y: gB, want: []string{"a", "b", "ab"}},
		{name: "Exact ∨ Any", x: exA, y: top, top: true},
		{name: "Exact ∨ Unknown", x: exA, y: unk, top: true, unknown: true},

		{name: "Glob ∨ Glob, same", x: gA, y: Glob("a*"), want: []string{"a", "ab"}},
		{name: "Glob ∨ Glob, different", x: gA, y: gB, want: []string{"a", "b", "ab"}},
		{name: "Glob ∨ Any", x: gA, y: top, top: true},
		{name: "Glob ∨ Unknown", x: gA, y: unk, top: true, unknown: true},

		{name: "Any ∨ Any", x: top, y: top, top: true},
		{name: "Any ∨ Unknown", x: top, y: unk, top: true, unknown: true},

		{name: "Unknown ∨ Unknown", x: unk, y: Unknown("s"), top: true, unknown: true},
	})
}

func TestIsEmptyNeverGuesses(t *testing.T) {
	s := Glob("a*").Meet(Glob("*b"))
	if s.IsEmpty() {
		t.Fatalf("%s.IsEmpty() = true; the set contains %q", s, "ab")
	}
	if !s.Contains("ab") {
		t.Fatalf("%s.Contains(%q) = false", s, "ab")
	}
	// Semantically empty: nothing starts with both "a" and "b". Deciding that
	// needs automata, so the only sound answer today is "not proven".
	d := Glob("a*").Meet(Glob("b*"))
	if d.IsEmpty() {
		t.Fatalf("%s.IsEmpty() = true; emptiness of two globs is undecided here and must not be claimed", d)
	}
}

// compounds are the two node kinds the tables do not name, so that every
// rule is also exercised against them.
func compounds() []StringSet {
	return []StringSet{
		Exact("a").Join(Glob("b*")), // union
		Glob("a*").Meet(Glob("*b")), // intersection
	}
}

func TestUnknownAbsorbsUnderJoin(t *testing.T) {
	unk := Unknown("r")
	others := append([]StringSet{None(), Exact("a"), Glob("a*"), Any(), Unknown("s")}, compounds()...)
	for _, x := range others {
		for _, got := range []StringSet{unk.Join(x), x.Join(unk)} {
			if !IsUnknown(got) || !got.IsTop() {
				t.Errorf("Unknown ∨ %s = %s: IsUnknown() = %v, IsTop() = %v; want both true", x, got, IsUnknown(got), got.IsTop())
			}
			assertMembers(t, "Unknown ∨ "+x.String(), got, probes)
		}
	}
}

func TestUnknownIsIdentityUnderMeet(t *testing.T) {
	unk := Unknown("r")
	narrowing := append([]StringSet{None(), Exact("a"), Glob("a*")}, compounds()...)
	for _, x := range narrowing {
		for _, got := range []StringSet{unk.Meet(x), x.Meet(unk)} {
			for _, p := range probes {
				if got.Contains(p) != x.Contains(p) {
					t.Errorf("Unknown ∧ %s = %s: disagrees with %s on %q", x, got, x, p)
				}
			}
			if got.IsEmpty() != x.IsEmpty() {
				t.Errorf("Unknown ∧ %s = %s: IsEmpty() = %v, want %v", x, got, got.IsEmpty(), x.IsEmpty())
			}
			// The flag is dropped deliberately: inexactness is recorded as a
			// caveat on the admitted set, and a lattice that kept the flag
			// would call everything unknown.
			if IsUnknown(got) {
				t.Errorf("Unknown ∧ %s = %s: IsUnknown() = true; Meet must not carry the flag", x, got)
			}
		}
	}
	// Nothing narrowed, so the flag survives: the claim is still unconstrained
	// AND a constraint on it went unevaluated.
	for _, x := range []StringSet{Any(), Unknown("s")} {
		for _, got := range []StringSet{unk.Meet(x), x.Meet(unk)} {
			if !IsUnknown(got) || !got.IsTop() {
				t.Errorf("Unknown ∧ %s = %s: IsUnknown() = %v, IsTop() = %v; want both true", x, got, IsUnknown(got), got.IsTop())
			}
		}
	}
}

func TestIsUnknownPropagatesThroughJoin(t *testing.T) {
	s := Exact("a").Join(Unknown("r")).Join(Glob("b*"))
	if !IsUnknown(s) {
		t.Errorf("IsUnknown(%s) = false after a Join with an Unknown", s)
	}
	if got := Reason(s); got != "r" {
		t.Errorf("Reason(%s) = %q, want %q", s, got, "r")
	}
	// A Join whose Unknown is buried under a Meet of a Join still surfaces it.
	deep := Glob("a*").Join(Unknown("r")).Meet(Any())
	if !IsUnknown(deep) {
		t.Errorf("IsUnknown(%s) = false", deep)
	}
	m := Unknown("r").Meet(Exact("a"))
	if IsUnknown(m) || Reason(m) != "" {
		t.Errorf("IsUnknown(%s) = %v, Reason = %q; Meet must drop the flag", m, IsUnknown(m), Reason(m))
	}
}

func TestStringIsStable(t *testing.T) {
	same := []struct {
		name string
		a, b StringSet
	}{
		{
			"union built in two orders",
			Exact("a").Join(Glob("b*")).Join(Exact("c")),
			Exact("c").Join(Glob("b*").Join(Exact("a"))),
		},
		{
			"intersection built in two orders",
			Glob("a*").Meet(Glob("*b")),
			Glob("*b").Meet(Glob("a*")),
		},
		{
			"unknown reasons in two orders",
			Unknown("x").Join(Unknown("y")),
			Unknown("y").Join(Unknown("x")),
		},
		{
			"distribution reaches the same normal form",
			Exact("a").Join(Glob("b*")).Meet(Glob("*c")),
			Glob("*c").Meet(Glob("b*")).Join(Glob("*c").Meet(Exact("a"))),
		},
		{
			"nested unions flatten",
			Exact("a").Join(Exact("b")).Join(Exact("c").Join(Exact("d"))),
			Exact("d").Join(Exact("c")).Join(Exact("b")).Join(Exact("a")),
		},
	}
	for _, c := range same {
		if c.a.String() != c.b.String() {
			t.Errorf("%s: %q != %q", c.name, c.a.String(), c.b.String())
		}
	}
}

// TestStringForms pins the rendering, because golden files hold it and the
// join and the report read constraints back from it. Values and patterns are quoted so that no two
// distinct sets share a rendering, and non-ASCII is escaped so that the
// rendering cannot change when a Go release updates its Unicode tables.
func TestStringForms(t *testing.T) {
	cases := []struct {
		s    StringSet
		want string
	}{
		{Exact("x"), `"x"`},
		{Exact("like:a*"), `"like:a*"`},
		{Glob("a*"), `like:"a*"`},
		{Any(), `*`},
		{None(), `∅`},
		{Unknown("r"), `?("r")`},
		{Unknown("b").Join(Unknown("a")), `?("a", "b")`},
		{Exact("a").Join(Glob("b*")), `("a" | like:"b*")`},
		{Glob("a*").Meet(Glob("*b")), `(like:"*b" & like:"a*")`},
		{Glob("a*").Meet(Glob("*b")).Join(Exact("c")), `("c" | (like:"*b" & like:"a*"))`},
		{Exact(`a"b`), `"a\"b"`},
		{Exact("café"), `"caf\` + `u00e9"`},
		{Glob("caf*é"), `like:"caf*\` + `u00e9"`},
		{Unknown("é"), `?("\` + `u00e9")`},
		{Exact("\xff"), `"\xff"`},
	}
	for _, c := range cases {
		if got := c.s.String(); got != c.want {
			t.Errorf("String() = %q, want %q", got, c.want)
		}
	}
	if Exact("like:a*").String() == Glob("a*").String() {
		t.Errorf("an Exact and a Glob must never render identically")
	}
}

func TestReason(t *testing.T) {
	if got := Reason(Unknown("r")); got != "r" {
		t.Errorf("Reason(Unknown(%q)) = %q", "r", got)
	}
	if got := Reason(Unknown("b").Join(Unknown("a"))); got != "a; b" {
		t.Errorf("Reason of two joined Unknowns = %q, want %q", got, "a; b")
	}
	if got := Reason(Unknown("a").Meet(Unknown("a"))); got != "a" {
		t.Errorf("Reason of the same Unknown twice = %q, want %q", got, "a")
	}
	if got := Reason(Any().Meet(Unknown("k"))); got != "k" {
		t.Errorf("Reason(Any ∧ Unknown) = %q, want %q", got, "k")
	}
	others := append([]StringSet{Exact("a"), Glob("a*"), Any(), None()}, compounds()...)
	for _, s := range others {
		if got := Reason(s); got != "" {
			t.Errorf("Reason(%s) = %q, want empty", s, got)
		}
	}
}

func TestExactIsLiteral(t *testing.T) {
	if Exact("a*").Contains("ab") || !Exact("a*").Contains("a*") {
		t.Errorf(`Exact("a*") must contain "a*" and nothing else`)
	}
	if Exact("a?").Contains("ab") {
		t.Errorf(`Exact("a?") must not contain "ab"`)
	}
}

func TestMeetDistributesOverUnion(t *testing.T) {
	s := Exact("a").Join(Glob("b*")).Meet(Glob("*c"))
	for _, v := range []string{"bc", "bxc", "b/c"} {
		if !s.Contains(v) {
			t.Errorf("%s.Contains(%q) = false", s, v)
		}
	}
	for _, v := range []string{"a", "b", "c", "ac"} {
		if s.Contains(v) {
			t.Errorf("%s.Contains(%q) = true", s, v)
		}
	}
	if s.IsEmpty() {
		t.Errorf("%s.IsEmpty() = true", s)
	}
	if got := s.String(); got != `(like:"*c" & like:"b*")` {
		t.Errorf("String() = %q; the empty branch must be dropped", got)
	}
}

func TestMeetOfUnionsIsPairwise(t *testing.T) {
	ab := Exact("a").Join(Exact("b"))
	bc := Exact("b").Join(Exact("c"))
	if got := ab.Meet(bc).String(); got != `"b"` {
		t.Errorf("(a | b) ∧ (b | c) = %s, want \"b\"", got)
	}
	// Two unions of Exacts with nothing in common are PROVABLY empty: every
	// pairwise Meet is decided, so the lattice may say so.
	cd := Exact("c").Join(Exact("d"))
	if got := ab.Meet(cd); !got.IsEmpty() {
		t.Errorf("(a | b) ∧ (c | d) = %s, want a provably empty set", got)
	}
	mixed := Exact("a").Join(Glob("b*")).Meet(Exact("bb").Join(Glob("a*")))
	assertMembers(t, "(a | b*) ∧ (bb | a*)", mixed, []string{"a"})
	if !mixed.Contains("bb") {
		t.Errorf("%s must contain %q", mixed, "bb")
	}
}

func TestJoinFlattensNestedUnions(t *testing.T) {
	s := Exact("a").Join(Exact("b")).Join(Exact("c").Join(Exact("a")))
	if got := s.String(); got != `("a" | "b" | "c")` {
		t.Errorf("String() = %q", got)
	}
	assertMembers(t, "flattened union", s, []string{"a", "b", "c"})
}

func TestJoinAbsorbsExactIntoContainingTerm(t *testing.T) {
	cases := []struct {
		name string
		s    StringSet
		want string
	}{
		{"exact into glob", Exact("ab").Join(Exact("c")).Join(Glob("a*")), `("c" | like:"a*")`},
		{"exact into glob, other nesting", Exact("ab").Join(Exact("c").Join(Glob("a*"))), `("c" | like:"a*")`},
		{"exact into intersection", Exact("ab").Join(Glob("a*").Meet(Glob("*b"))), `(like:"*b" & like:"a*")`},
		{"exact kept when nothing contains it", Exact("ba").Join(Glob("a*")), `("ba" | like:"a*")`},
	}
	for _, c := range cases {
		if got := c.s.String(); got != c.want {
			t.Errorf("%s: String() = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestMeetMergesIntersections(t *testing.T) {
	i := Glob("a*").Meet(Glob("*b"))
	cases := []struct {
		name string
		s    StringSet
		want string
	}{
		{"same glob again", i.Meet(Glob("a*")), `(like:"*b" & like:"a*")`},
		{"new glob", i.Meet(Glob("?*")), `(like:"*b" & like:"?*" & like:"a*")`},
		{"intersection with intersection", i.Meet(Glob("?*").Meet(Glob("a*"))), `(like:"*b" & like:"?*" & like:"a*")`},
		{"exact resolves an intersection", Exact("ab").Meet(i), `"ab"`},
	}
	for _, c := range cases {
		if got := c.s.String(); got != c.want {
			t.Errorf("%s: String() = %q, want %q", c.name, got, c.want)
		}
	}
	if got := Exact("b").Meet(i); !got.IsEmpty() {
		t.Errorf("Exact(\"b\") ∧ %s = %s, want a provably empty set", i, got)
	}
	if got := Exact("ab").Meet(Exact("c").Join(Glob("a*"))); got.String() != `"ab"` {
		t.Errorf("Exact ∧ union = %s, want \"ab\"", got)
	}
}

func TestJoinKeepsIntersectionsAsMembers(t *testing.T) {
	i := Glob("a*").Meet(Glob("*b"))
	j := Glob("c*").Meet(Glob("*d"))
	s := i.Join(j)
	if got := s.String(); got != `((like:"*b" & like:"a*") | (like:"*d" & like:"c*"))` {
		t.Errorf("String() = %q", got)
	}
	for _, v := range []string{"ab", "axb", "cd", "cxd"} {
		if !s.Contains(v) {
			t.Errorf("%s.Contains(%q) = false", s, v)
		}
	}
	for _, v := range []string{"ad", "cb", ""} {
		if s.Contains(v) {
			t.Errorf("%s.Contains(%q) = true", s, v)
		}
	}
}

// TestCompoundNodesMakeNoClaims: a union or intersection node never asserts
// emptiness or totality. The one below IS every string, but proving that
// needs automata, so IsTop must stay false while Contains stays true.
func TestCompoundNodesMakeNoClaims(t *testing.T) {
	total := Glob("?*").Join(Exact(""))
	if total.IsTop() {
		t.Errorf("%s.IsTop() = true; totality of a union is undecided and must not be claimed", total)
	}
	for _, p := range probes {
		if !total.Contains(p) {
			t.Errorf("%s.Contains(%q) = false", total, p)
		}
	}
	for _, s := range compounds() {
		if s.IsTop() || s.IsEmpty() {
			t.Errorf("%s: IsTop() = %v, IsEmpty() = %v; want both false", s, s.IsTop(), s.IsEmpty())
		}
	}
}

func TestCompoundsAgainstAny(t *testing.T) {
	for _, s := range compounds() {
		for _, got := range []StringSet{s.Meet(Any()), Any().Meet(s)} {
			if got.String() != s.String() {
				t.Errorf("%s ∧ Any = %s, want the set unchanged", s, got)
			}
		}
		for _, got := range []StringSet{s.Join(Any()), Any().Join(s)} {
			if !got.IsTop() || IsUnknown(got) {
				t.Errorf("%s ∨ Any = %s, want Any", s, got)
			}
		}
		for _, got := range []StringSet{s.Meet(None()), None().Meet(s)} {
			if !got.IsEmpty() {
				t.Errorf("%s ∧ None = %s, want None", s, got)
			}
		}
		for _, got := range []StringSet{s.Join(None()), None().Join(s)} {
			if got.String() != s.String() {
				t.Errorf("%s ∨ None = %s, want the set unchanged", s, got)
			}
		}
	}
}

// A value matched ignoring case admits every spelling of it that differs in
// ASCII letter case alone, and nothing that differs in any other way. Its
// rendering is canonical: two writings that differ in case alone are one set.
func TestIgnoringCaseAdmitsTheValueInAnyASCIICasing(t *testing.T) {
	s := IgnoringCase("repo:Acme/infra:ref:refs/heads/main")
	for _, v := range []string{"repo:acme/infra:ref:refs/heads/main", "REPO:ACME/INFRA:REF:REFS/HEADS/MAIN", "repo:Acme/Infra:ref:refs/heads/Main"} {
		if !s.Contains(v) {
			t.Errorf("%s admits no %q", s, v)
		}
	}
	for _, v := range []string{"", "repo:acme/infra:ref:refs/heads/mai", "repo:acme/infra:ref:refs/heads/main2", "repo:acne/infra:ref:refs/heads/main", "repo:acme/infra:ref:refs/heads/maim"} {
		if s.Contains(v) {
			t.Errorf("%s admits %q", s, v)
		}
	}
	if got, want := s.String(), `anycase:"repo:acme/infra:ref:refs/heads/main"`; got != want {
		t.Errorf("String() = %s, want %s", got, want)
	}
	if got, want := IgnoringCase("REPO:ACME/INFRA:REF:REFS/HEADS/MAIN").String(), s.String(); got != want {
		t.Errorf("a writing in another case renders %s, want %s", got, want)
	}
	if s.IsEmpty() || s.IsTop() || IsUnknown(s) {
		t.Errorf("%s: IsEmpty %v, IsTop %v, IsUnknown %v; want all false", s, s.IsEmpty(), s.IsTop(), IsUnknown(s))
	}
}

// Whether AWS folds a letter outside ASCII onto another spelling is not
// documented, so a request value holding one may match: such a letter is
// read as standing for any run of characters. A value written with one
// cannot be read at all.
func TestIgnoringCaseAdmitsWhatAWSMayFoldBeyondASCII(t *testing.T) {
	s := IgnoringCase("refs/heads/main")
	for _, v := range []string{"refſ/heads/main", "refs/heads/maİn", "ſ"} {
		if !s.Contains(v) {
			t.Errorf("%s admits no %q, which AWS may fold onto it", s, v)
		}
	}
	for _, v := range []string{"refs/heads/ma中n", "refſ/heads/mai", "ſrefs/heads/mainx"} {
		if s.Contains(v) {
			t.Errorf("%s admits %q, which no folding of its letters spells as the value", s, v)
		}
	}
	u := IgnoringCase("straße")
	if !IsUnknown(u) || Reason(u) == "" {
		t.Errorf("IgnoringCase(%q) = %s, want Unknown with a reason", "straße", u)
	}
	if got := IgnoringCase("ma中n"); !got.Contains("MA中N") || got.Contains("ma丮n") {
		t.Errorf("%s: a character with no case must compare as itself", got)
	}
}

// Against an exact value the answer is decided by membership; against a
// pattern, or another value ignoring case, both are kept as an intersection,
// which answers Contains exactly; joined with a value it admits, it absorbs
// the value.
func TestIgnoringCaseMeetsAndJoins(t *testing.T) {
	s := IgnoringCase("repo:acme/infra")
	if got := s.Meet(Exact("REPO:ACME/infra")); got.String() != Exact("REPO:ACME/infra").String() {
		t.Errorf("Meet(Exact admitted) = %s", got)
	}
	if got := s.Meet(Exact("repo:acme/other")); !got.IsEmpty() {
		t.Errorf("Meet(Exact not admitted) = %s, want ∅", got)
	}
	if got := s.Meet(IgnoringCase("REPO:ACME/INFRA")); got.String() != s.String() {
		t.Errorf("Meet(itself in another case) = %s, want %s", got, s)
	}
	i := s.Meet(Glob("repo:acme/*"))
	if got, want := i.String(), `(like:"repo:acme/*" & anycase:"repo:acme/infra")`; got != want {
		t.Errorf("Meet(Glob) = %s, want %s", got, want)
	}
	if !i.Contains("repo:acme/INFRA") || i.Contains("repo:ACME/infra") || i.IsEmpty() {
		t.Errorf("%s answers Contains wrongly", i)
	}
	if got := Glob("repo:acme/*").Meet(s).String(); got != i.String() {
		t.Errorf("Meet is not commutative: %s vs %s", got, i)
	}
	if got := s.Join(Exact("REPO:acme/INFRA")); got.String() != s.String() {
		t.Errorf("Join(Exact admitted) = %s, want %s", got, s)
	}
	if got, want := s.Join(Exact("x")).String(), `("x" | anycase:"repo:acme/infra")`; got != want {
		t.Errorf("Join(Exact not admitted) = %s, want %s", got, want)
	}
}

// Where AWS may fold an exact value onto one matched ignoring case, or may
// not, neither the value nor nothing is proven, so the Meet is Unknown, in
// either order, and its reason says what it rests on. Nothing would call a
// grant AWS may honour one nobody can use; the value would claim a folding
// no page documents. A value the folding cannot spell is refused outright.
func TestIgnoringCaseAndAValueAWSMayFoldMeetInAnUnknown(t *testing.T) {
	set, value := IgnoringCase("refs/heads/main"), Exact("refſ/heads/main")
	const reason = `whether "ref\u017f/heads/main" is among anycase:"refs/heads/main" rests on how AWS folds a letter outside ASCII with case variants of its own, which no AWS page documents, so the claim is either that value or nothing`
	for _, got := range []StringSet{set.Meet(value), value.Meet(set)} {
		if !IsUnknown(got) || Reason(got) != reason {
			t.Errorf("%s ∧ %s = %s, want Unknown because %s", set, value, got, reason)
		}
	}
	if got := set.Meet(Exact("refſ/heads/mai")); !got.IsEmpty() {
		t.Errorf("%s ∧ a value no folding spells as it = %s, want ∅", set, got)
	}
}

// An intersection is decided by the least certain pattern that does not
// refuse: a value one pattern admits only on a folding AWS does not document
// is Undecided, although the other pattern certainly admits it, and one any
// pattern certainly refuses is Outside, whatever the folding.
func TestAnIntersectionIsUndecidedWhereAPatternOfItIs(t *testing.T) {
	s := Glob("ref*").Meet(IgnoringCase("refs/heads/main"))
	for _, c := range []struct {
		v    string
		want Membership
	}{
		{"refs/heads/MAIN", Inside},
		{"refſ/heads/main", Undecided},
		{"REFſ/heads/main", Outside},
		{"refs/heads/other", Outside},
		{"refſ/heads/other", Outside},
	} {
		if got := Decide(s, c.v); got != c.want {
			t.Errorf("Decide(%s, %q) = %s, want %s", s, c.v, membership(got), membership(c.want))
		}
	}
}

// A union is decided by the surest member that does not refuse: a value one
// member certainly admits is Inside, although another admits it only on a
// folding AWS does not document, and one admitted only so is Undecided. The
// sets with no structure answer for every value: Any and Unknown hold it,
// and None does not.
func TestAUnionIsDecidedByItsSurestMember(t *testing.T) {
	u := IgnoringCase("set").Join(Glob("ſe*")).Join(Exact("x"))
	for _, c := range []struct {
		s    StringSet
		v    string
		want Membership
	}{
		{u, "SET", Inside},
		{u, "x", Inside},
		{u, "ſet", Inside},
		{u, "Sſ", Undecided},
		{u, "other", Outside},
		{Any(), "ſ", Inside},
		{Unknown("r"), "ſ", Inside},
		{None(), "ſ", Outside},
	} {
		if got := Decide(c.s, c.v); got != c.want {
			t.Errorf("Decide(%s, %q) = %s, want %s", c.s, c.v, membership(got), membership(c.want))
		}
	}
}

// foreignValue is a StringSet this package did not build that says it holds
// one value, and not that it is empty, so that a Meet reads its structure.
type foreignValue struct {
	foreignSet
	v string
}

func (f foreignValue) Contains(v string) bool { return v == f.v }
func (foreignValue) IsEmpty() bool            { return false }

// A value met with a set this package did not build is undecided because
// that set's Contains may be an upper bound, not because of how AWS folds
// case: the reason names no dialect, and RestsOnFolding does not read it as
// AWS's.
func TestAValueMetWithAForeignSetRestsOnNoFolding(t *testing.T) {
	const want = `whether "a" is among "looks exact" is not known: that set says it may hold the value and never proves it does, so the claim is either that value or nothing`
	for _, got := range []StringSet{Exact("a").Meet(foreignValue{v: "a"}), Exact("b").Join(Exact("a")).Meet(foreignValue{v: "a"})} {
		if r := Reason(got); r != want {
			t.Errorf("the reason is %q, want %q", r, want)
		}
		if RestsOnFolding(Caveat{Claim: "sub", Reason: Reason(got), Source: "Meet"}) {
			t.Errorf("%s is read as resting on how AWS folds case", got)
		}
	}
}

// Contains on a set this package did not build may be an upper bound, so
// Decide takes its refusal as one and never its admission as proven.
func TestDecideReadsAForeignSetAsAnUpperBound(t *testing.T) {
	f := foreignValue{v: "a"}
	for v, want := range map[string]Membership{"a": Undecided, "b": Outside} {
		if got := Decide(f, v); got != want {
			t.Errorf("Decide(a foreign set that says it holds a, %q) = %s, want %s", v, membership(got), membership(want))
		}
	}
}

// A set this package cannot read fails loudly, with words that name the
// fault: a nil set has no members to decide, and a foreign set has no
// patterns to intersect. Any answer would be one nothing supports, and a
// foreign set left out of an intersection would widen it without a word.
func TestASetThisPackageCannotReadFailsLoudly(t *testing.T) {
	for _, c := range []struct {
		name string
		do   func()
		want string
	}{
		{"Decide on nil", func() { Decide(nil, "a") }, "eval: Decide on a nil StringSet"},
		{"a pattern met with a foreign set", func() { Glob("a*").Meet(foreignValue{v: "a"}) }, `eval: "looks exact" is not a pattern`},
	} {
		func() {
			defer func() {
				if got := recover(); got != c.want {
					t.Errorf("%s panicked with %v, want %q", c.name, got, c.want)
				}
			}()
			c.do()
		}()
	}
}

// Within is whether the meet of two sets renders as the first, answered
// member by member: a value by membership, which a member undecided on it
// leaves unproven though another holds it; a pattern only against the
// same pattern, so that a pattern beside another in the second set is not
// proven within it; and a union only where each of its members is made
// again, and nothing beside them but values one of them holds.
func TestWithinTable(t *testing.T) {
	const kelvin = "K"
	for _, c := range []struct {
		name string
		s, o StringSet
		want bool
	}{
		{"nothing in a value", None(), Exact("a"), true},
		{"a value in nothing", Exact("a"), None(), false},
		{"everything in everything", Any(), Any(), true},
		{"a value in everything", Exact("a"), Any(), true},
		{"everything in a value", Any(), Exact("a"), false},
		{"Unknown in Unknown", Unknown("r"), Unknown("r"), true},
		{"a value in Unknown", Exact("a"), Unknown("r"), true},
		{"Unknown in a value", Unknown("r"), Exact("a"), false},
		{"a value in itself", Exact("a"), Exact("a"), true},
		{"a value in another", Exact("a"), Exact("b"), false},
		{"a value in a pattern holding it", Exact("ab"), Glob("a*"), true},
		{"a value in a pattern not holding it", Exact("ba"), Glob("a*"), false},
		{"a pattern in itself", Glob("a*"), Glob("a*"), true},
		{"a pattern in another", Glob("a*"), Glob("b*"), false},
		{"a pattern in itself beside another", Glob("a*"), Glob("a*").Join(Glob("b*")), false},
		{"two patterns in themselves", Glob("a*").Join(Glob("b*")), Glob("a*").Join(Glob("b*")), false},
		{"a pattern in itself beside a value it does not hold", Glob("a*"), Glob("a*").Join(Exact("ba")), true},
		{"a pattern in values it holds", Glob("a*"), Exact("ab").Join(Exact("c")), false},
		{"values in values holding them", Exact("a").Join(Exact("b")), Exact("a").Join(Exact("b")).Join(Exact("c")), true},
		{"values in values holding one", Exact("a").Join(Exact("b")), Exact("a").Join(Exact("c")), false},
		{"values in a pattern and values", Exact("a").Join(Exact("bx")), Glob("b*").Join(Exact("a")), true},
		{"a pattern and its intersection in two patterns", Glob("a*").Join(Glob("a*").Meet(Glob("*b"))), Glob("a*").Join(Glob("*b")), true},
		{"a value AWS may fold, beside it", Exact(kelvin), Exact(kelvin).Join(IgnoringCase("k")), false},
		{"a value AWS may fold", Exact(kelvin), IgnoringCase("k"), false},
		{"a value in any case beside a value it may fold onto", IgnoringCase("k"), IgnoringCase("k").Join(Exact(kelvin)), false},
		{"a value in any case in itself", IgnoringCase("k"), IgnoringCase("k"), true},
	} {
		if got := Within(c.s, c.o); got != c.want {
			t.Errorf("%s: Within(%s, %s) = %t, want %t", c.name, c.s, c.o, got, c.want)
		}
		if meet := c.s.Meet(c.o).String() == c.s.String(); meet != c.want {
			t.Errorf("%s: the meet of %s and %s is %s, which says %t, want %t", c.name, c.s, c.o, c.s.Meet(c.o), meet, c.want)
		}
	}
}

// TestAMeetOfTwoListsTakesTimeAsTheirPairs: a StringLike of n patterns
// met with a StringEqualsIgnoreCase of n values on one claim is n² pairs,
// none of which this package decides. Each pair was joined into the union
// so far one at a time, and every join sorted the whole union again,
// rendering both members of every comparison: 60 of each took 17 seconds
// and 264 of each, 4,086 characters of policy, did not finish in ten
// minutes. The meet is built in a goroutine so that a slow one fails here
// in five seconds rather than hanging the run.
func TestAMeetOfTwoListsTakesTimeAsTheirPairs(t *testing.T) {
	const n = 60
	var patterns, values StringSet = None(), None()
	for i := range n {
		patterns = patterns.Join(Glob("*a" + strconv.Itoa(i)))
		values = values.Join(IgnoringCase("b" + strconv.Itoa(i)))
	}
	done := make(chan StringSet, 1)
	start := time.Now()
	go func() { done <- patterns.Meet(values) }()
	select {
	case met := <-done:
		t.Logf("%d patterns met with %d values in %v", n, n, time.Since(start))
		if members := strings.Count(met.String(), " | ") + 1; members != n*n {
			t.Errorf("the meet holds %d members, want one for each of the %d pairs", members, n*n)
		}
		if met.IsEmpty() {
			t.Errorf("no pair is decided, so the meet is not proven empty: %s", met)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("%d patterns met with %d values have not returned in five seconds", n, n)
	}
}

// TestPairsIsWhatAMeetMeetsOneByOne: a meet distributes over the members
// of two unions, a set that is not one being one member, and decides an
// empty, everything or Unknown operand whole, meeting no pair.
func TestPairsIsWhatAMeetMeetsOneByOne(t *testing.T) {
	two := Glob("a*").Join(Glob("*b"))
	three := Exact("x").Join(IgnoringCase("y")).Join(Glob("z?"))
	for _, c := range []struct {
		s, o StringSet
		want int
	}{
		{two, three, 6},
		{three, two, 6},
		{two, Glob("c*"), 2},
		{Exact("x"), Exact("y"), 1},
		{two, None(), 0},
		{two, Any(), 0},
		{Unknown("not read"), three, 0},
	} {
		if got := Pairs(c.s, c.o); got != c.want {
			t.Errorf("Pairs(%s, %s) = %d, want %d", c.s, c.o, got, c.want)
		}
	}
}

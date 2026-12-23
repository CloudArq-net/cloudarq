package eval

import (
	"fmt"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// TestReducedSpellings: the spellings Reduced brings together, and those it
// keeps apart.
func TestReducedSpellings(t *testing.T) {
	cases := []struct {
		name string
		in   StringSet
		want string
	}{
		{"a run of stars", Glob("repo:acme/app:**"), `like:"repo:acme/app:*"`},
		{"runs of stars inside", Glob("a***b?**c"), `like:"a*b?*c"`},
		{"a list member another holds", Glob("repo:acme/app:*").Join(Glob("repo:acme/app:ref:*")), `like:"repo:acme/app:*"`},
		{"held after its stars are one", Glob("repo:acme/app:ref:*").Join(Glob("repo:acme/app:***")), `like:"repo:acme/app:*"`},
		{"members held by none", Glob("repo:acme/app:*").Join(Glob("repo:acme/web:**")), `(like:"repo:acme/app:*" | like:"repo:acme/web:*")`},
		{"a star holds no rune", Glob("a?").Join(Glob("ab")).Join(Glob("a?*")), `like:"a?*"`},
		{"a question mark is not a star", Glob("a?b").Join(Glob("a*b")).Join(Glob("a?c")), `(like:"a*b" | like:"a?c")`},
		{"a run of stars and question marks", Glob("a*?b**?*c?"), `like:"a?*b?*c?"`},
		{"two orders of one run", Glob("?*").Join(Glob("*?")), `like:"?*"`},
		{"a question mark alone", Glob("a??b"), `like:"a??b"`},
		{"two spellings it does not bring together", Glob("a*").Join(Glob("b*")).Join(Glob("?")).Join(Glob("??*")), `(like:"?" | like:"??*" | like:"a*" | like:"b*")`},
		{"a star is not one rune", Glob("a?").Join(Glob("a*")), `like:"a*"`},
		{"a value another holds", Exact("repo:x").Join(Glob("repo:**")), `like:"repo:*"`},
		{"an intersection", Glob("a**").Meet(Glob("*b")), `(like:"*b" & like:"a*")`},
		{"one of its values", OneOfItsValues(Glob("x**").Join(Glob("xy*"))), `like:"x*"`},
		{"an intersection left alone", Glob("a*").Meet(Glob("*b")), `(like:"*b" & like:"a*")`},
		{"one of its values left alone", OneOfItsValues(Glob("x*").Join(Glob("y*"))), OneOfItsValues(Glob("x*").Join(Glob("y*"))).String()},
		{"a value", Exact("a**"), `"a**"`},
		{"every string", Any(), `*`},
		{"an Unknown", Unknown("why"), Unknown("why").String()},
	}
	for _, c := range cases {
		if got := Reduced(c.in).String(); got != c.want {
			t.Errorf("%s: Reduced(%s) is %s, want %s", c.name, c.in, got, c.want)
		}
	}
}

// TestReducedKeepsOneOfTwoThatHoldEachOther: of two members that hold each
// other, the one that renders first stays, whichever order they come in.
func TestReducedKeepsOneOfTwoThatHoldEachOther(t *testing.T) {
	a, b := glob{pattern: "a*", segments: [][]rune{[]rune("a"), nil}}, glob{pattern: "a*", segments: [][]rune{[]rune("a"), nil}}
	if got := withoutHeld(union{members: []StringSet{a, b}}).String(); got != `like:"a*"` {
		t.Errorf("two members that hold each other reduce to %s, want one of them", got)
	}
}

// TestReducedPastItsBudget: a list too long to compare pair by pair has its
// members reduced one by one and none left out.
func TestReducedPastItsBudget(t *testing.T) {
	var s StringSet = Glob("a**")
	n := 1
	for ; n*n <= reduceBudget; n++ {
		s = s.Join(Glob("a" + strings.Repeat("b", n) + "**"))
	}
	got := Reduced(s).String()
	if strings.Contains(got, "**") || strings.Count(got, "like:") != n {
		t.Errorf("a list of %d patterns past the budget reduces to %s; want each with one star and none left out", n, got)
	}
}

// TestReducedPastItsPairBudget: a list of short patterns, within the cell
// budget but with more pairs than the pair budget, has its members reduced
// one by one and none left out, though "a*" holds every other member.
func TestReducedPastItsPairBudget(t *testing.T) {
	var s StringSet = Glob("a*")
	for i := 0; i < 64; i++ {
		s = s.Join(Glob(fmt.Sprintf("a%02d*", i)))
	}
	u, ok := s.(union)
	if !ok || len(u.members)*len(u.members) <= reduceBudget || cellsOf(u.members) > cellBudget {
		t.Fatalf("the list %.80s... is not past the pair budget alone, so the test examines nothing", s)
	}
	if got := Reduced(s).String(); strings.Count(got, "like:") != 65 {
		t.Errorf("65 patterns past the pair budget reduce to %.80s...; want none left out", got)
	}
}

// TestReducedPastItsCellBudget: a list whose patterns are too long to
// compare within a fixed count has its members reduced one by one and none
// left out, so what one condition costs does not grow with the square of
// its list's characters. Two members of about a thousand runes each, one
// holding the other, are past it.
func TestReducedPastItsCellBudget(t *testing.T) {
	long := "repo:acme/r:ref:refs/heads/" + strings.Repeat("x", 1000)
	s := Glob(long + "**").Join(Glob(long + "y*"))
	if u, ok := s.(union); !ok || cellsOf(u.members) <= cellBudget {
		t.Fatalf("the list %.80s... is not past the cell budget, so the test examines nothing", s)
	}
	got := Reduced(s).String()
	if strings.Contains(got, "**") || strings.Count(got, "like:") != 2 {
		t.Errorf("two patterns of %d runes reduce to %.80s...; want each with one star and none left out", len(long)+2, got)
	}
}

// TestReducedAdmitsTheSame: Reduced admits exactly what it is given, on
// every string of the corpus, over any set and over lists drawn so that
// Reduced changes them: patterns of one shared prefix with runs of stars
// and question marks after it, where one member often holds another. The
// test fails unless some draws were changed and some left a member out, so
// the property never passes on draws Reduced leaves alone.
func TestReducedAdmitsTheSame(t *testing.T) {
	sameAfter := func(t *rapid.T, s StringSet) StringSet {
		r := Reduced(s)
		for _, v := range corpus {
			if Decide(r, v) != Decide(s, v) {
				t.Fatalf("Reduced(%s) = %s decides %q %v, where it decides %v", s, r, v, Decide(r, v), Decide(s, v))
			}
		}
		return r
	}
	rapid.Check(t, func(t *rapid.T) { sameAfter(t, genSet(2).Draw(t, "s")) })
	changed, leftOut := 0, 0
	rapid.Check(t, func(t *rapid.T) {
		s := genReducible().Draw(t, "s")
		r := sameAfter(t, s)
		if r.String() != s.String() {
			changed++
		}
		if members(r) < members(s) {
			leftOut++
		}
	})
	t.Logf("of the lists drawn, Reduced changed %d and left a member out of %d", changed, leftOut)
	if changed == 0 || leftOut == 0 {
		t.Errorf("of the lists drawn, Reduced changed %d and left a member out of %d; want some of each, or the property examined nothing", changed, leftOut)
	}
}

// genReducible draws a list of one to three patterns that share a prefix,
// each followed by a run of stars and question marks or a literal.
func genReducible() *rapid.Generator[StringSet] {
	tails := []string{"", "a", "*", "**", "?", "?*", "*?", "*?*", "a*", "*a"}
	return rapid.Custom(func(t *rapid.T) StringSet {
		prefix := rapid.StringOfN(rapid.RuneFrom([]rune("ab/")), 0, 2, -1).Draw(t, "prefix")
		s := Glob(prefix + rapid.SampledFrom(tails).Draw(t, "tail"))
		for n := rapid.IntRange(1, 3).Draw(t, "n"); n > 1; n-- {
			s = s.Join(Glob(prefix + rapid.SampledFrom(tails).Draw(t, "tail")))
		}
		return s
	})
}

// members is how many members a list holds, and one for anything else.
func members(s StringSet) int {
	if u, ok := s.(union); ok {
		return len(u.members)
	}
	return 1
}

// TestPatternHoldsIsNeverWrong: where one pattern is said to hold another,
// every string the other admits it admits too.
func TestPatternHoldsIsNeverWrong(t *testing.T) {
	long := buildCorpus(5)
	rapid.Check(t, func(t *rapid.T) {
		outer, inner := genString().Draw(t, "outer"), genString().Draw(t, "inner")
		if !patternHolds([]rune(outer), []rune(inner)) {
			return
		}
		for _, v := range long {
			if referenceMatch(inner, v) && !referenceMatch(outer, v) {
				t.Fatalf("%q is said to hold %q, but %q matches only the second", outer, inner, v)
			}
		}
	})
}

// TestHolds: a set holds another where each member of the other is a value of
// it, or a pattern one member of it holds symbol by symbol, and says no of what
// it cannot show; and what it says a set holds, the set admits.
func TestHolds(t *testing.T) {
	list := func(sets ...StringSet) StringSet { return Union(sets) }
	for _, c := range []struct {
		name string
		o, s StringSet
		want bool
	}{
		{"a value and itself", Exact("a"), Exact("a"), true},
		{"a value and another", Exact("a"), Exact("b"), false},
		{"a pattern and a value of it", Glob("a*"), Exact("ab"), true},
		{"a value and a pattern", Exact("a*"), Glob("a*"), false},
		{"a pattern and itself", Glob("a*"), Glob("a*"), true},
		{"a pattern and a narrower one", Glob("a*"), Glob("a?b*"), true},
		{"a pattern and a wider one", Glob("a?*"), Glob("a*"), false},
		{"a list and a list of what its members hold", list(Glob("a*"), Exact("b")), list(Glob("ab*"), Exact("b"), Exact("ac")), true},
		{"a list and a list of one more", list(Glob("a*"), Exact("b")), list(Glob("ab*"), Exact("c")), false},
		{"a list that holds a pattern only between its members", list(Glob("?"), Glob("??*")), Glob("?*"), false},
		{"everything", Glob("*"), Glob("a*"), true},
		{"what was not read, and what it is asked of", Unknown("x"), Glob("a*"), false},
		{"a pattern and what was not read", Glob("a*"), Unknown("x"), false},
	} {
		if got := Holds(c.o, c.s); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	if got := Members(list(Glob("b*"), Exact("a"))); len(got) != 2 || len(Members(Exact("a"))) != 1 {
		t.Errorf("the members of a list of two are %v, and a value is not its own", got)
	}
	rapid.Check(t, func(t *rapid.T) {
		text := rapid.StringMatching(`[ab?*]{0,4}`)
		o, s, v := Glob(text.Draw(t, "o")), Glob(text.Draw(t, "s")), rapid.StringMatching(`[ab]{0,5}`).Draw(t, "v")
		if Holds(o, s) && Decide(s, v) == Inside && Decide(o, v) != Inside {
			t.Fatalf("%s is said to hold %s, which admits %q alone", o, s, v)
		}
	})
}

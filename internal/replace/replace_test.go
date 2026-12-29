package replace

import (
	"math/rand/v2"
	"strings"
	"testing"
)

// library is what strings.Replacer makes of it, which All is held to.
func library(s string, pairs ...[2]string) string {
	var oldnew []string
	for _, p := range pairs {
		oldnew = append(oldnew, p[0], p[1])
	}
	return strings.NewReplacer(oldnew...).Replace(s)
}

func TestAll(t *testing.T) {
	escapes := [][2]string{{"${*}", ""}, {"${?}", ""}}
	for _, tc := range []struct {
		s     string
		pairs [][2]string
		want  string
	}{
		// One pass from the left: what a replacement leaves is not read again,
		// as it is where one pair is replaced everywhere before the next.
		{"${${*}?}", escapes, "${?}"},
		{"${*}${?}*", escapes, "*"},
		{"?*", [][2]string{{"?", "*"}, {"*", "x"}}, "*x"},
		// The first pair that matches wins, not the longest.
		{"abc", [][2]string{{"a", "1"}, {"abc", "2"}}, "1bc"},
		{"abc", [][2]string{{"abc", "2"}, {"a", "1"}}, "2"},
		{"aaa", [][2]string{{"aa", "b"}}, "ba"},
		{"a", [][2]string{{"a", "1"}, {"a", "2"}}, "1"},
		{"", escapes, ""},
		{"", [][2]string{{"", "x"}}, "x"},
		{"ab", [][2]string{{"", "-"}}, "-a-b-"},
		{"ab", [][2]string{{"", "-"}, {"a", "x"}}, "-x-b-"},
		{"ab", [][2]string{{"a", "x"}, {"", "-"}}, "x-b-"},
		{"\u00e9\u20ac", [][2]string{{"\u00e9", "\u20ac"}, {"\u20ac", ""}}, "\u20ac"},
		{"ab", nil, "ab"},
	} {
		if got := All(tc.s, tc.pairs...); got != tc.want {
			t.Errorf("All(%+q, %+q) = %+q, want %+q", tc.s, tc.pairs, got, tc.want)
		}
		if got := library(tc.s, tc.pairs...); got != tc.want {
			t.Errorf("the library makes %+q of %+q with %+q, want %+q", got, tc.s, tc.pairs, tc.want)
		}
	}
}

// All makes of any text and any pairs what the library's Replacer makes of them.
func TestAllIsTheLibrarysReplacer(t *testing.T) {
	// Few pieces, so that the texts and what is replaced often overlap: letters
	// of one, two, three and four bytes, two that share their first byte, one
	// byte that is no letter, and those of a policy's escapes.
	pieces := []string{"a", "b", "ab", "aa", "$", "{", "}", "*", "?", "${*}", "${?}", "\u00e9", "\u00e8", "\u20ac", "\U0001f511", "\xc3", " "}
	changed, matched := 0, map[int]int{}
	for seed := range uint64(200000) {
		g := rand.New(rand.NewPCG(seed, 1))
		text := func(most int) string {
			var b strings.Builder
			for range g.IntN(most + 1) {
				b.WriteString(pieces[g.IntN(len(pieces))])
			}
			return b.String()
		}
		pairs := make([][2]string, g.IntN(6))
		for i := range pairs {
			pairs[i] = [2]string{text(3), text(3)}
		}
		s := text(12)
		got, want := All(s, pairs...), library(s, pairs...)
		if got != want {
			t.Fatalf("seed %d: All(%+q, %+q) = %+q, and the library makes %+q", seed, s, pairs, got, want)
		}
		if got != s {
			changed++
		}
		matched[len(pairs)]++
	}
	if changed < 50000 || len(matched) != 6 {
		t.Errorf("only %d texts changed, with %v pairs: the draw proves little", changed, matched)
	}
}

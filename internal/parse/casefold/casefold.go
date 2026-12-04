// Package casefold says what a name may be when it is compared regardless
// of case. AWS reads action names and condition keys without regard to case
// and documents no folding for a letter outside ASCII, so a letter with case
// variants is read as every rune or sequence Unicode's case folding may turn
// it into: the simple, the full and the Turkic foldings together, and each
// letter another folds onto it. Reading it as one of them would be a guess,
// and on a policy that differs from another by that letter, a guess in the
// narrow direction.
//
// What a letter may be is read from data, never from the standard library.
// The unicode package carries the Unicode version its toolchain was built
// with: Go 1.24's (Unicode 15.0.0) give U+FB05 LATIN SMALL LIGATURE LONG S T
// no simple folding and Go 1.27's (Unicode 17.0.0) fold it onto U+FB06, so an
// answer read from them depends on the compiler, and the WebAssembly engine
// and the command line are built by different ones. The tables here are
// generated from CaseFolding.txt of Unicode 17.0.0, committed under testdata
// with its licence, and a test fails when the two disagree.
package casefold

import (
	"slices"
	"strings"
	"unicode/utf8"
)

// spelling is a rune and its wide spelling.
type spelling struct {
	r    rune
	text string
}

// HasVariants reports whether case folding relates r to another rune or
// sequence: whether a comparison that ignores case may read r as something
// other than itself. A letter with no case, and a mark that appears only
// inside what a letter folds to, has none.
func HasVariants(r rune) bool {
	_, found := slices.BinarySearchFunc(variants[:], r, func(run [2]rune, r rune) int {
		switch {
		case run[1] < r:
			return -1
		case run[0] > r:
			return 1
		}
		return 0
	})
	return found
}

// shift is a run of runes each spelled wide as one other rune: from lo to hi,
// step runes apart, each spelled as itself plus by.
type shift struct {
	lo, hi rune
	step   int32
	by     int32
}

// shifted is the one rune r is spelled wide as, when a shift holds r.
func shifted(r rune) (rune, bool) {
	at, found := slices.BinarySearchFunc(shifts[:], r, func(s shift, r rune) int {
		switch {
		case s.hi < r:
			return -1
		case s.lo > r:
			return 1
		}
		return 0
	})
	if !found || (r-shifts[at].lo)%shifts[at].step != 0 {
		return 0, false
	}
	return r + shifts[at].by, true
}

// Wide is s spelled so that two strings some case folding may make one are
// spelled alike: each rune reads as its full folding, and runes the simple
// or the Turkic folding relate are read as the least of them. It merges more
// than any one folding does. U+0130 folds to i under the Turkic folding and
// to i with U+0307 COMBINING DOT ABOVE under the full one, so both must be
// spelled alike, and the dot reads as nothing wherever it stands. Equal wide
// spellings mean "may be one", never "are one", which is the reading an
// upper bound needs; a wide spelling is compared, never printed.
//
// A byte that is not UTF-8 is kept as it is, so that two different strings
// never meet through a replacement character.
func Wide(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		at, found := slices.BinarySearchFunc(wide[:], r, bySpelledRune)
		switch one, isShifted := shifted(r); {
		case r == utf8.RuneError && size == 1:
			b.WriteByte(s[i])
		case found:
			b.WriteString(wide[at].text)
		case isShifted:
			b.WriteRune(one)
		default:
			b.WriteRune(r)
		}
		i += size
	}
	return b.String()
}

// IntoASCII reports whether r lies outside ASCII and case folding may turn
// it into ASCII text: a Kelvin sign into k, a long s into s, a sharp s into
// ss, a ligature into its letters, a dotted or a dotless i into i. A name
// holding one may be a name written wholly in ASCII.
func IntoASCII(r rune) bool {
	if r < utf8.RuneSelf {
		return false
	}
	if one, isShifted := shifted(r); isShifted {
		return one < utf8.RuneSelf
	}
	at, found := slices.BinarySearchFunc(wide[:], r, bySpelledRune)
	if !found || wide[at].text == "" {
		return false
	}
	for i := 0; i < len(wide[at].text); i++ {
		if wide[at].text[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

func bySpelledRune(s spelling, r rune) int { return int(s.r - r) }

// SimpleFoldsTo reports whether name is the ASCII name ascii under
// Unicode's simple case folding, which is how encoding/json reads a
// member's name as a field's when the two are not written alike: an ASCII
// letter is one with its other case, the Kelvin sign with k and the long s
// with s, and no other rune past ASCII is one with any ASCII rune. Those two
// are the lines of CaseFolding.txt, of status C or S, that map a rune past
// ASCII into ASCII, and a test holds the toolchain's folding to them rune by
// rune. A byte of ascii past ASCII is one with itself alone.
func SimpleFoldsTo(name []byte, ascii string) bool {
	i := 0
	for j := 0; j < len(ascii); j++ {
		if i >= len(name) {
			return false
		}
		c, size := name[i], 1
		if c >= utf8.RuneSelf && ascii[j] < utf8.RuneSelf {
			var r rune
			r, size = utf8.DecodeRune(name[i:])
			if c = simplyASCII(r); c == 0 {
				return false
			}
		}
		if lowerASCII(c) != lowerASCII(ascii[j]) {
			return false
		}
		i += size
	}
	return i == len(name)
}

// simplyASCII is the ASCII letter the simple folding makes the rune r past
// ASCII one with, or 0.
func simplyASCII(r rune) byte {
	switch r {
	case 'K':
		return 'k'
	case 'ſ':
		return 's'
	}
	return 0
}

// lowerASCII is b in lower case when it is an ASCII letter, else b.
func lowerASCII(b byte) byte {
	if 'A' <= b && b <= 'Z' {
		return b + 'a' - 'A'
	}
	return b
}

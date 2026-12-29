package trust

import (
	"regexp"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Three properties hold the trust model. Two of them need parsers:
// provider-independence, which Check holds every parser to over the cases
// in conformance.go, each written in every provider's syntax; and "no
// parser may narrow", which Check refuses too (TestCheckRejectsANarrowingParser)
// and each parser's own property tests draw at random. This file holds the
// one that needs no parser: claim normalisation is injective, which with
// the issuer's spelling kept means it never merges two names, whatever
// their case.

// genClaimName draws a claim name of the shapes issuers use, mixed case
// included.
func genClaimName() *rapid.Generator[string] {
	return rapid.StringOfN(rapid.RuneFrom([]rune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789.:/-")), 1, 24, -1)
}

// genHost draws an issuer host: at least one dot, never a slash.
func genHost() *rapid.Generator[string] {
	return rapid.Custom(func(t *rapid.T) string {
		labels := rapid.SliceOfN(rapid.StringOfN(rapid.RuneFrom([]rune("abcdefghijklmnopqrstuvwxyz0123456789-")), 1, 12, -1), 2, 4).Draw(t, "labels")
		return strings.Join(labels, ".")
	})
}

// recase flips the case of a random subset of letters.
func recase(t *rapid.T, s string) string {
	var b strings.Builder
	for _, r := range s {
		if rapid.Bool().Draw(t, "flip") {
			b.WriteString(strings.ToUpper(string(r)))
		} else {
			b.WriteString(strings.ToLower(string(r)))
		}
	}
	return b.String()
}

func TestClaimIsInjective(t *testing.T) {
	exercised := 0
	rapid.Check(t, func(t *rapid.T) {
		a := genClaimName().Draw(t, "a")
		b := a
		if rapid.Bool().Draw(t, "recase") {
			b = recase(t, a)
		} else {
			b = genClaimName().Draw(t, "b")
		}
		if a != b {
			exercised++
		}
		ka, oka := Claim(a)
		kb, okb := Claim(b)
		if !oka || !okb {
			t.Fatalf("a well-formed name was refused: %q -> %v, %q -> %v", a, oka, b, okb)
		}
		if (a == b) != (ka == kb) {
			t.Fatalf("names %q and %q map to %q and %q", a, b, ka, kb)
		}
	})
	if exercised == 0 {
		t.Fatalf("every pair was identical; the property was never exercised")
	}
	t.Logf("exercised on %d distinct pairs", exercised)
}

func TestNormaliseIssuerIsIdempotentAndCaseInsensitiveOnTheHost(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		host := genHost().Draw(t, "host")
		path := rapid.SampledFrom([]string{"", "/org/2c3f7a0e", "/ng/api/oidc/account/AbC123"}).Draw(t, "path")
		raw := rapid.SampledFrom([]string{"", "https://", "http://", "HTTPS://"}).Draw(t, "scheme") + recase(t, host) + path
		if rapid.Bool().Draw(t, "slash") {
			raw += "/"
		}
		want := IssuerRef("https://" + host + path)
		got, ok := NormaliseIssuer(raw)
		if !ok || got != want {
			t.Fatalf("NormaliseIssuer(%q) = (%q, %v), want %q", raw, got, ok, want)
		}
		if again, ok := NormaliseIssuer(string(want)); !ok || again != want {
			t.Fatalf("NormaliseIssuer is not idempotent: %q -> %q", want, again)
		}
	})
}

// TestAKeyIsTheKeyOfItself: whatever a name is drawn from, the key it is
// given is its own key, since the registry reads a key again; and a name that
// is not one plain host and path, after one scheme at its start and one slash
// at its end, keeps what makes it so, and is no key a plain name is given.
// What is plain is a pattern of this test's own, not the code's.
func TestAKeyIsTheKeyOfItself(t *testing.T) {
	plain := regexp.MustCompile(`^(?:[Hh][Tt][Tt][Pp][Ss]?://)?([a-z0-9-]+(?:\.[a-z0-9-]+)*(?:/[A-Za-z0-9._~-]+)*)/?$`)
	parts := []string{"token.actions.githubusercontent.com", "idp.example.com", "org", "x", "/", "/", "//", "://", "https://", "HTTP://", "ai", "ftp://", "?", "#", "@", ":", ":443", ".", "%2F", "\u212a", " ", "\xff"}
	seen := map[bool]int{}
	rapid.Check(t, func(t *rapid.T) {
		raw := strings.Join(rapid.SliceOfN(rapid.SampledFrom(parts), 1, 6).Draw(t, "parts"), "")
		key, ok := NormaliseIssuer(raw)
		if !ok {
			return
		}
		if again, ok := NormaliseIssuer(string(key)); !ok || again != key {
			t.Fatalf("the key of %+q is %+q, whose own key is (%+q, %v)", raw, key, again, ok)
		}
		name := plain.FindStringSubmatch(raw)
		seen[name != nil]++
		if name != nil && key != IssuerRef("https://"+name[1]) {
			t.Fatalf("the key of the plain name %+q is %+q", raw, key)
		}
		if name == nil && plain.MatchString(string(key)) {
			t.Fatalf("%+q is not plain, and its key is the plain name's %+q", raw, key)
		}
	})
	if seen[true] == 0 || seen[false] == 0 {
		t.Fatalf("drew %d plain names and %d others", seen[true], seen[false])
	}
}

package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/jsonread"
	"github.com/CloudArq-net/cloudarq/internal/jsonread/jsonreadtest"
	"github.com/CloudArq-net/cloudarq/internal/vendors"
)

// The engine reads its JSON with jsonread, and these tests hold jsonread to
// encoding/json on the very types and inputs the engine reads: a bundle,
// an answer kept and handed back, a member's name, a claim, and the token
// streams of the readers of a document, a bundle and a token. Every input
// is read by both, as written and corrupted at random from a fixed source,
// and the values, the errors and every field of an UnmarshalTypeError must
// agree.

// mutants is each input, then count corruptions of the inputs: bytes cut,
// inserted, replaced and spliced in from another input, members' names in
// other letter cases, and values swapped for values of other kinds.
func mutants(in [][]byte, count int, seed uint64) [][]byte {
	r := rand.New(rand.NewPCG(seed, seed+1))
	const alphabet = "{}[]:,\" \\ntrufalse-.eE019u\x00\t\xff\xc3\xa9"
	values := []string{`null`, `true`, `0`, `-1`, `1.5`, `1e400`, `99999999999999999999`, `""`, `"x"`, `[]`, `{}`, `[null]`, `{"a":1}`, `"\ud800"`}
	out := append([][]byte(nil), in...)
	for len(out) < len(in)+count {
		s := bytes.Clone(in[r.IntN(len(in))])
		for k := r.IntN(3); k >= 0; k-- {
			p := r.IntN(len(s) + 1)
			switch r.IntN(7) {
			case 0:
				if p < len(s) {
					s = append(s[:p:p], s[p+1:]...)
				}
			case 1:
				s = append(s[:p:p], append([]byte{alphabet[r.IntN(len(alphabet))]}, s[p:]...)...)
			case 2:
				s = s[:p]
			case 3:
				if p < len(s) {
					s[p] = alphabet[r.IntN(len(alphabet))]
				}
			case 4:
				o := in[r.IntN(len(in))]
				a := r.IntN(len(o) + 1)
				b := min(len(o), a+r.IntN(200))
				s = append(s[:p:p], append(bytes.Clone(o[a:b]), s[p:]...)...)
			case 5:
				// A member's name in another case: the letters after a
				// quotation mark that a colon follows.
				if q := bytes.IndexByte(s[p:], '"'); q >= 0 {
					for i := p + q + 1; i < len(s) && s[i] != '"'; i++ {
						switch c := s[i]; {
						case 'a' <= c && c <= 'z' && r.IntN(2) == 0:
							s[i] = c - 'a' + 'A'
						case 'A' <= c && c <= 'Z' && r.IntN(2) == 0:
							s[i] = c - 'A' + 'a'
						}
					}
				}
			case 6:
				// A member's value of another kind, the value it had
				// left to a member after it.
				if q := bytes.IndexByte(s[p:], ':'); q >= 0 {
					at := p + q + 1
					v := values[r.IntN(len(values))] + `,"_":`
					s = append(s[:at:at], append([]byte(v), s[at:]...)...)
				}
			}
		}
		out = append(out, s)
	}
	return out
}

// differ is how jsonread's read of data into a fresh T differs from
// encoding/json's, "" when it does not.
func differ[T any](data []byte) string {
	var want, got T
	werr := json.Unmarshal(data, &want)
	gerr := jsonread.Unmarshal(data, &got)
	switch {
	case (werr == nil) != (gerr == nil):
		return fmt.Sprintf("encoding/json %v, jsonread %v", werr, gerr)
	case werr != nil && werr.Error() != gerr.Error():
		return fmt.Sprintf("encoding/json %q, jsonread %q", werr, gerr)
	case werr != nil:
		var w, g *json.UnmarshalTypeError
		if errors.As(werr, &w) != errors.As(gerr, &g) || w != nil && !reflect.DeepEqual(*w, *g) {
			return fmt.Sprintf("encoding/json %#v, jsonread %#v", werr, gerr)
		}
	case !reflect.DeepEqual(want, got):
		return fmt.Sprintf("encoding/json %+v, jsonread %+v", want, got)
	}
	return ""
}

// readAlike holds jsonread to encoding/json reading each input into a T,
// and reports how many inputs each read without an error, so that a test
// can tell it compared values and not only refusals.
func readAlike[T any](t *testing.T, in [][]byte) (read int) {
	t.Helper()
	var mistyped int
	for _, data := range in {
		if d := differ[T](data); d != "" {
			t.Fatalf("%T, input %.400q: %s", *new(T), data, d)
		}
		var v T
		var kind *json.UnmarshalTypeError
		switch err := json.Unmarshal(data, &v); {
		case err == nil:
			read++
		case errors.As(err, &kind):
			mistyped++
		}
	}
	t.Logf("%T: %d inputs, %d read whole, %d with a value of the wrong kind", *new(T), len(in), read, mistyped)
	return read
}

func testdataJSON(t *testing.T, pattern string) [][]byte {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(testdata, pattern))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no files match %s: %v", pattern, err)
	}
	var out [][]byte
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, raw)
	}
	return out
}

func TestABundleReadsAsEncodingJSONReadsIt(t *testing.T) {
	bundles := testdataJSON(t, "bundles/*/bundle.json")
	in := mutants(append(bundles, testdataJSON(t, "policies/*.json")...), 20000, 1)
	if read := readAlike[collected](t, in); read < len(bundles) {
		t.Fatalf("%d inputs read whole; the test compared too few values", read)
	}
}

func TestAnAnswerKeptReadsAsEncodingJSONReadsIt(t *testing.T) {
	var answers [][]byte
	for _, doc := range everyCorpusDocument(t) {
		answers = append(answers, AdmitsFor(doc.raw, []byte(doc.owners)))
	}
	in := mutants(answers, 4000, 2)
	if read := readAlike[Answer](t, in); read < len(answers) {
		t.Fatalf("%d inputs read whole; the test compared too few values", read)
	}
}

// A member's name as a bundle writes it, quotes and escapes included, and
// a claim's value, read as a string.
func TestAStringReadsAsEncodingJSONReadsIt(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	pieces := []string{`a`, `Z`, `é`, `\u00e9`, `\ud800`, `\udc00`, `\ud83d\ude00`, `\ud800\u0041`, `\"`, `\\`, `\/`, `\b`, `\n`, `\x`, `\u12`, "\xff", "\x01", ` `, `"`}
	var in [][]byte
	for range 20000 {
		var b strings.Builder
		if r.IntN(10) > 0 {
			b.WriteString(`"`)
		}
		for range r.IntN(6) {
			b.WriteString(pieces[r.IntN(len(pieces))])
		}
		if r.IntN(10) > 0 {
			b.WriteString(`"`)
		}
		in = append(in, []byte(b.String()))
	}
	in = append(in, []byte(`1`), []byte(`null`), []byte(`[]`), []byte(`{"a":1}`), []byte(`true`), []byte(` "a" `))
	if read := readAlike[string](t, in); read < 1000 {
		t.Fatalf("%d inputs read whole; the test compared too few values", read)
	}
}

// A claim's value as a token's reader holds it, read as claimMembers reads
// it: as a list of values, and then each value of the list as a string.
func TestAClaimsMembersReadAsEncodingJSONReadsThem(t *testing.T) {
	seeds := []string{`["a"]`, `["repo:acme/app:ref:refs/heads/main","repo:acme/app:environment:prod"]`, `[]`, `["\u00e9","\ud800","","\"\\"]`, `[1]`, `["a",null]`, `[["a"]]`, `[{"a":1}]`, `[true,false]`, `"a"`, `null`, `1`, `{"a":["b"]}`, ` [ "a" , "b" ] `, `["a"] x`, `["a"`, "[\"\xff\"]"}
	var claims [][]byte
	for _, s := range seeds {
		claims = append(claims, []byte(s))
	}
	in := mutants(claims, 20000, 7)
	if read := readAlike[[]json.RawMessage](t, in); read < len(seeds)/2 {
		t.Fatalf("%d inputs read whole; the test compared too few values", read)
	}
	var members [][]byte
	for _, data := range in {
		var list []json.RawMessage
		if json.Unmarshal(data, &list) == nil {
			for _, member := range list {
				members = append(members, member)
			}
		}
	}
	if read := readAlike[string](t, members); read < 1000 {
		t.Fatalf("%d members read whole; the test compared too few values", read)
	}
}

// The values the conditions of the corpus's policies name, and lists of
// them, each read as a list of strings, as the reader of the list a
// narrowing replaced reads it.
func TestAConditionsValuesReadAsEncodingJSONReadsThem(t *testing.T) {
	var values [][]byte
	var walk func(v any, inCondition bool)
	walk = func(v any, inCondition bool) {
		switch v := v.(type) {
		case map[string]any:
			for k, inner := range v {
				if inCondition {
					if keys, ok := inner.(map[string]any); ok {
						for _, value := range keys {
							raw, err := json.Marshal(value)
							if err != nil {
								t.Fatal(err)
							}
							values = append(values, raw)
						}
					}
					continue
				}
				walk(inner, strings.EqualFold(k, "Condition"))
			}
		case []any:
			for _, inner := range v {
				walk(inner, false)
			}
		}
	}
	for _, policy := range append(testdataJSON(t, "policies/*.json"), testdataJSON(t, "fixes/*/aws.json")...) {
		var v any
		if json.Unmarshal(policy, &v) == nil {
			walk(v, false)
		}
	}
	if len(values) < 20 {
		t.Fatalf("the corpus's policies gave %d condition values", len(values))
	}
	for i, n := 0, len(values); i < n; i++ {
		values = append(values, []byte("["+string(values[i])+"]"), []byte("["+string(values[i])+", "+string(values[(i+1)%n])+"]"))
	}
	in := mutants(values, 20000, 8)
	if read := readAlike[[]string](t, in); read < len(values)/4 {
		t.Fatalf("%d inputs read whole; the test compared too few values", read)
	}
}

// The token streams the engine's readers walk: every token with where it
// ends, as the readers of a document do; and an object's members, each
// name a token and each value read whole, as the readers of a token and of
// a bundle's Organization do.
func TestTheTokenStreamsReadAsEncodingJSONReadsThem(t *testing.T) {
	docs := append(testdataJSON(t, "policies/*.json"), testdataJSON(t, "bundles/*/bundle.json")...)
	for _, data := range mutants(docs, 20000, 5) {
		lib, ours := json.NewDecoder(bytes.NewReader(data)), jsonread.NewDecoder(data)
		lib.UseNumber()
		if w, g := tokenStream(lib.Token, lib.InputOffset), tokenStream(ours.Token, ours.InputOffset); w != g {
			t.Fatalf("tokens of %.300q:\nencoding/json %s\njsonread %s", data, w, g)
		}
		lib, ours = json.NewDecoder(bytes.NewReader(data)), jsonread.NewDecoder(data)
		lib.UseNumber()
		w := memberStream(lib.Token, lib.More, lib.InputOffset, func(raw *json.RawMessage) error { return lib.Decode(raw) })
		if g := memberStream(ours.Token, ours.More, ours.InputOffset, ours.Decode); w != g {
			t.Fatalf("members of %.300q:\nencoding/json %s\njsonread %s", data, w, g)
		}
	}
}

func tokenStream(token func() (json.Token, error), offset func() int64) string {
	var b strings.Builder
	for range 100000 {
		tok, err := token()
		fmt.Fprintf(&b, "%T %v %v %d|", tok, tok, err, offset())
		if err != nil {
			break
		}
	}
	return b.String()
}

func memberStream(token func() (json.Token, error), more func() bool, offset func() int64, decode func(*json.RawMessage) error) string {
	var b strings.Builder
	tok, err := token()
	fmt.Fprintf(&b, "%T %v %v|", tok, tok, err)
	for err == nil && more() {
		name, err := token()
		fmt.Fprintf(&b, "%v %v %d|", name, err, offset())
		if err != nil {
			return b.String()
		}
		var raw json.RawMessage
		err = decode(&raw)
		fmt.Fprintf(&b, "%q %v %d|", raw, err, offset())
		if err != nil {
			return b.String()
		}
	}
	tok, err = token()
	fmt.Fprintf(&b, "%T %v %v|", tok, tok, err)
	tok, err = token()
	fmt.Fprintf(&b, "%T %v %v|", tok, tok, err)
	return b.String()
}

// Every type this package reads with jsonread.Unmarshal, and the vendors'
// list it reads through vendors, is of the kinds jsonread reads, and none
// has a method encoding/json would call in place of its kind's reading but
// json.RawMessage's, which jsonread calls too. The registry holds the
// census's tenancy data to the same in its own tests.
func TestTheTypesReadAreOfTheKindsJSONReadReads(t *testing.T) {
	jsonreadtest.OfKindsRead(t,
		reflect.TypeFor[collected](),
		reflect.TypeFor[Answer](),
		reflect.TypeFor[string](),
		reflect.TypeFor[[]json.RawMessage](),
		reflect.TypeFor[[]string](),
		reflect.TypeFor[[]vendors.Account](),
	)
}

// numbers no float64 keeps as they are written, or holds at all.
var numbers = []string{"1e400", "-1e400", "-0", "1E+2", "9007199254740993", strings.Repeat("9", 400)}

// Where text, an object or a list is expected, a number is not one, as it
// is not one whatever its size: the readers that look at a document's first
// token, at a bundle's members and at an Organization's say so of a number
// no float64 holds as they say it of 1.
func TestANumberWhereSomethingElseIsExpectedReadsAsAnyNumber(t *testing.T) {
	for _, n := range numbers {
		for _, form := range []string{"%s", "%s {}", "[%s]", `{"Role":%s}`, `{"Version":"2012-10-17","Statement":%s}`, `{"Statement":[%s]}`} {
			raw, one := fmt.Appendf(nil, form, n), fmt.Appendf(nil, form, "1")
			_, got := topOf(raw)
			_, want := topOf(one)
			if got != want {
				t.Errorf("topOf(%.80s) is %t, and %t of %s", raw, got, want, one)
			}
			items, gotList := elementsAt(raw, 0)
			ones, wantList := elementsAt(one, 0)
			if gotList != wantList || len(items) != len(ones) {
				t.Errorf("elementsAt(%.80s) is %d elements, %t, and %d, %t of %s", raw, len(items), gotList, len(ones), wantList, one)
			}
		}
		for _, form := range []string{"%s", `{"account":%s}`, `{"organization":%s}`, `{"organization":{"id":%s}}`, `{"organization":{"id":%s,"ID":1}}`} {
			raw, one := fmt.Appendf(nil, form, n), fmt.Appendf(nil, form, "1")
			if got, want := organizationWrittenOnce(raw), organizationWrittenOnce(one); got != want {
				t.Errorf("organizationWrittenOnce(%.80s) is %t, and %t of %s", raw, got, want, one)
			}
		}
	}
}

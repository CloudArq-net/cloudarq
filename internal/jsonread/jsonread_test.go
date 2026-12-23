//go:build go1.27 && goexperiment.jsonv2

package jsonread

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// The package is held to encoding/json itself: every input below is read
// by both, and the values, the errors and every field of an
// UnmarshalTypeError must agree. The inputs are seeds that reach each kind
// and each rule, and the seeds cut, spliced and corrupted at random from a
// fixed source, so a run reads the same inputs every time.

type inner struct {
	N int8 `json:"n"`
	I int  // read by its Go name
	S []string
	B bool            `json:"b,omitempty"`
	P *string         `json:"p"`
	R json.RawMessage `json:"r"`
}

type embedsRaw struct{ json.RawMessage }

type outer struct {
	Format *string            `json:"format"`
	Name   string             `json:"name"`
	Upper  string             `json:"NAME"`
	Kelvin string             `json:"kind"`
	Under  string             `json:"long_name"`
	Dash   string             `json:"long-name"`
	Slash  string             `json:"a/b"`
	Tilde  string             `json:"c~d"`
	Inner  inner              `json:"inner"`
	PInner *inner             `json:"pinner"`
	List   []inner            `json:"list"`
	PList  []*inner           `json:"plist"`
	Raws   []json.RawMessage  `json:"raws"`
	Embeds []embedsRaw        `json:"embeds"`
	Skip   string             `json:"-"`
	hidden string             //nolint:unused // a member of its name is not read into it
	Ints   []int64            `json:"ints"`
	I16    int16              `json:"i16"`
	I32    int32              //
	U8     []int8             `json:"u8"`
	Nested [][]string         `json:"nested"`
	PP     **string           `json:"pp"`
	Anon   struct{ X, Y int } `json:"anon"`
	Bools  []bool             `json:"bools"`
}

var seeds = []string{
	`{"format":"1","name":"a","NAME":"b","kind":"k","long_name":"u","long-name":"d","a/b":"s","c~d":"t"}`,
	`{"inner":{"n":1,"I":-2,"S":["x","y"],"b":true,"p":"q","r":{"z":[1,2]}},"pinner":{"n":-128,"r":null}}`,
	`{"list":[{"n":127},{"S":[]},null,{"S":null}],"plist":[null,{"I":3}],"raws":[1,"a",{"b":[]},null,true]}`,
	`{"embeds":[{"a":1},"x",null],"ints":[9223372036854775807,-9223372036854775808,0,-0],"i16":-32768,"I32":2147483647}`,
	`{"u8":[1,-1,127],"nested":[["a"],[],null,["b","c"]],"pp":"x","anon":{"X":1,"y":2},"bools":[true,false,null]}`,
	`{"Format":"F","NAME":"exact","Name":"folded","KIND":"Kind","Long_Name":"x","LONG-NAME":"y","A/B":"z","C~D":"w"}`,
	`{"format":"a","format":"b","inner":{"S":["1","2","3"]},"inner":{"S":["4"]},"inner":{"n":5},"list":[{"n":1,"S":["a","b"]},{"n":2}],"list":[{"I":7}]}`,
	`{"name":5,"inner":{"n":300},"list":[{"n":"x"}],"ints":[1.5],"I32":1e2,"i16":99999999999999999999999,"bools":["t"]}`,
	`{"inner":[1],"list":{"a":1},"pinner":7,"anon":[],"nested":[[1]],"pp":{"a":[1,{"b":2}]},"format":["x"],"name":{"q":{"r":[]}}}`,
	`{"name":"\ud800","NAME":"\ud800A","kind":"\udc00x","long_name":"😀","a/b":"é\"\\\/\b\f\n\r\t","c~d":"` + "\xff\xfe" + `"}`,
	` [1,2] `, `"top"`, `null`, `true`, `12`, `{}`, `[]`, `{"unknown":{"deep":[1,2,{"x":null}]},"name":"after"}`,
	`{"ints":[18446744073709551616,10000000000000000000,99999999999999999999,-9223372036854775809,1e400,0.0,-1,01]}`,
	"{\"nKme\":\"kelvin\",\"\xffname\":\"bad\",\"na\\u006de\":\"escaped\"}",
	`{"\u212Aind":"k1","KIND":"k2","inner":{"ſ":["s1"],"\u017F":["s2"],"ı":1,"İ":2,"N":3},"ſkip":"no","LONG_NAME":"q","nAME":"n"}`,
	`{"K":1,"kinK":"k","inner":{"ſx":[],"İ":4,"\u0131":5},"Name":"m","name\u0000":"z"}`,
	"{} \xc3\xa9", "[]\xc2\x85", "{}\xef\xbb\xbf", "1 \xcd\xb8", "null\x01", `"a"'`, `{}"`, "true\t\n x", "{}\xe2\x80\xa8", "0 \xf0\x9f\x98\x80", "[] \xf4\x90\x80\x80", "{} \xed\xa0\x80",
}

const alphabet = "{}[]:,\" \\/ntrufalse-+.eE0129xu\x00\x01\t\n\r\xff\xc3\xa9~"

// large is seeds of many kilobytes, built from the seeds: a decoder that
// reads in parts reads such an input over several, and words an error at
// a part's end by what it has read, so the inputs must cross those ends
// at every kind of token.
func large() []string {
	r := rand.New(rand.NewPCG(5, 6))
	var valid []string
	for _, s := range seeds {
		if json.Valid([]byte(s)) {
			valid = append(valid, s)
		}
	}
	var out []string
	for range 8 {
		var b strings.Builder
		b.WriteString(`{"list":[`)
		for i := range 40 + r.IntN(200) {
			if i > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, `{"n":%d,"S":[%q,"%s"],"r":%s}`, r.IntN(100), strings.Repeat("é", r.IntN(30)), strings.Repeat("x", r.IntN(90)), valid[r.IntN(len(valid))])
		}
		fmt.Fprintf(&b, `],"name":"%s","raws":[%s,%s]}`, strings.Repeat("\\u00e9", r.IntN(2000)), valid[r.IntN(len(valid))], valid[r.IntN(len(valid))])
		out = append(out, b.String())
	}
	return out
}

// inputs is n inputs: the seeds as they are, then the seeds mutated, one
// in twenty of them a large seed.
func inputs(n int) [][]byte {
	r := rand.New(rand.NewPCG(1, 2))
	var out [][]byte
	big := large()
	for _, s := range append(seeds[:len(seeds):len(seeds)], big...) {
		out = append(out, []byte(s))
	}
	for len(out) < n {
		s := []byte(seeds[r.IntN(len(seeds))])
		if r.IntN(20) == 0 {
			s = []byte(big[r.IntN(len(big))])
		}
		for k := r.IntN(4); k >= 0; k-- {
			switch r.IntN(5) {
			case 0:
				if len(s) > 0 {
					p := r.IntN(len(s))
					s = append(s[:p:p], s[p+1:]...)
				}
			case 1:
				p := r.IntN(len(s) + 1)
				s = append(s[:p:p], append([]byte{alphabet[r.IntN(len(alphabet))]}, s[p:]...)...)
			case 2:
				s = s[:r.IntN(len(s)+1)]
			case 3:
				o := seeds[r.IntN(len(seeds))]
				a, b := r.IntN(len(o)+1), r.IntN(len(o)+1)
				if a > b {
					a, b = b, a
				}
				p := r.IntN(len(s) + 1)
				s = append(s[:p:p], append([]byte(o[a:b]), s[p:]...)...)
			case 4:
				if len(s) > 0 {
					s[r.IntN(len(s))] = alphabet[r.IntN(len(alphabet))]
				}
			}
		}
		out = append(out, s)
	}
	return out
}

// same reports how the two reads of one input differ, "" when they agree.
func same(wantErr, gotErr error, want, got any) string {
	if (wantErr == nil) != (gotErr == nil) {
		return fmt.Sprintf("errors: encoding/json %v, jsonread %v", wantErr, gotErr)
	}
	if wantErr != nil {
		if wantErr.Error() != gotErr.Error() {
			return fmt.Sprintf("error text: encoding/json %q, jsonread %q", wantErr, gotErr)
		}
		var w, g *json.UnmarshalTypeError
		if errors.As(wantErr, &w) != errors.As(gotErr, &g) {
			return fmt.Sprintf("error types: encoding/json %T, jsonread %T", wantErr, gotErr)
		}
		if w != nil && !reflect.DeepEqual(*w, *g) {
			return fmt.Sprintf("UnmarshalTypeError: encoding/json %+v, jsonread %+v", *w, *g)
		}
		return ""
	}
	if !reflect.DeepEqual(want, got) {
		return fmt.Sprintf("values: encoding/json %#v, jsonread %#v", want, got)
	}
	return ""
}

// readsAsLibrary reads each input into a fresh T, and then, over what the
// first input of a pair left, the second, with both readers.
func readsAsLibrary[T any](t *testing.T, in [][]byte) {
	t.Helper()
	for i, data := range in {
		var want, got T
		werr, gerr := json.Unmarshal(data, &want), Unmarshal(data, &got)
		if d := same(werr, gerr, want, got); d != "" {
			t.Fatalf("%T, input %q: %s", want, data, d)
		}
		if werr == nil {
			next := in[(i*7+3)%len(in)]
			werr, gerr = json.Unmarshal(next, &want), Unmarshal(next, &got)
			if d := same(werr, gerr, want, got); d != "" {
				t.Fatalf("%T, input %q over %q: %s", want, next, data, d)
			}
		}
	}
}

func TestUnmarshalReadsAsEncodingJSON(t *testing.T) {
	in := inputs(60000)
	readsAsLibrary[outer](t, in)
	readsAsLibrary[*outer](t, in)
	readsAsLibrary[[]outer](t, in)
	readsAsLibrary[struct {
		Name   string `json:"name"`
		Format *string
	}](t, in)
	readsAsLibrary[string](t, in)
	readsAsLibrary[[]string](t, in)
	readsAsLibrary[int8](t, in)
	readsAsLibrary[bool](t, in)
	readsAsLibrary[json.RawMessage](t, in)
	readsAsLibrary[[]embedsRaw](t, in)
}

// A value of a kind it does not read is refused, not read as some other.
func TestUnmarshalRefusesAKindItDoesNotRead(t *testing.T) {
	defer func() {
		if r := recover(); r == nil || !strings.Contains(fmt.Sprint(r), "map[string]int") {
			t.Fatalf("recovered %v", r)
		}
	}()
	var m map[string]int
	_ = Unmarshal([]byte(`{}`), &m)
}

// A struct with a member name outside ASCII is refused: names are matched
// without case by ASCII rules and the two characters that fold into ASCII.
func TestUnmarshalRefusesANameOutsideASCII(t *testing.T) {
	defer func() {
		if r := recover(); r == nil || !strings.Contains(fmt.Sprint(r), "not ASCII") {
			t.Fatalf("recovered %v", r)
		}
	}()
	var v struct {
		E string `json:"é"`
	}
	_ = Unmarshal([]byte(`{}`), &v)
}

// step is one call a script makes of a decoder.
type step int

const (
	callToken step = iota
	callMore
	callOffset
	callDecode
)

// run makes the calls of script on a decoder of data, writing down what
// each returns, until it has made them all or ten have failed.
func run(script []step, useNumber bool, token func() (json.Token, error), more func() bool, offset func() int64, decode func(*json.RawMessage) error) []string {
	var out []string
	failed := 0
	for _, s := range script {
		switch s {
		case callToken:
			tok, err := token()
			out = append(out, fmt.Sprintf("token %T %v %v", tok, tok, err))
			if err != nil {
				failed++
			}
		case callMore:
			out = append(out, fmt.Sprintf("more %v", more()))
		case callOffset:
			out = append(out, fmt.Sprintf("offset %d", offset()))
		case callDecode:
			var raw json.RawMessage
			err := decode(&raw)
			out = append(out, fmt.Sprintf("decode %q %v", raw, err))
			if err != nil {
				failed++
			}
		}
		if failed == 10 {
			break
		}
	}
	return out
}

func TestDecoderReadsAsEncodingJSON(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	for _, data := range inputs(60000) {
		script := make([]step, 3+r.IntN(40))
		for i := range script {
			script[i] = step(r.IntN(4))
		}
		useNumber := r.IntN(2) == 0
		lib := json.NewDecoder(bytes.NewReader(data))
		ours := NewDecoder(data)
		if useNumber {
			lib.UseNumber()
			ours.UseNumber()
		}
		want := run(script, useNumber, lib.Token, lib.More, lib.InputOffset, func(raw *json.RawMessage) error { return lib.Decode(raw) })
		got := run(script, useNumber, ours.Token, ours.More, ours.InputOffset, ours.Decode)
		if !reflect.DeepEqual(want, got) {
			for i := range want {
				if i >= len(got) || want[i] != got[i] {
					t.Fatalf("input %q, script %v, call %d: encoding/json %q, jsonread %q", data, script, i, want[i:], got[min(i, len(got)):])
				}
			}
			t.Fatalf("input %q: encoding/json made %d calls, jsonread %d", data, len(want), len(got))
		}
	}
}

// A read takes its decoder from those kept from earlier reads, as
// encoding/json's does, and a string with nothing escaped is read as the
// bytes between its quotes: reading one allocates the string alone. A
// reader that reads many short values, as the walk of a bundle's members
// does, is held to bounds measured on encoding/json's.
func TestAShortStringReadAllocatesTheStringAlone(t *testing.T) {
	for _, in := range [][]byte{[]byte(`"abcdefghij"`), []byte(`"abcdéfghij"`)} {
		var s string
		if n := testing.AllocsPerRun(1000, func() { _ = Unmarshal(in, &s) }); n > 1 {
			t.Errorf("%s: %v allocations a read", in, n)
		}
	}
}

// edges is input at the edges of what encoding/json accepts, which the
// random inputs above reach seldom or never: a byte order mark, nesting
// at and past the library's limit of 10,000 levels, numbers JSON's grammar
// refuses or an int cannot hold, \u escapes of every shape, the same
// member written twice and in other cases, and bytes that are not UTF-8.
func edges() [][]byte {
	var in []string
	bom := "\xef\xbb\xbf"
	in = append(in, bom+`{}`, bom+`"a"`, bom, `{}`+bom, `"`+bom+`"`, `[1,`+bom+`2]`, `{"name":`+bom+`"a"}`, `{`+bom+`"name":"a"}`)
	for _, depth := range []int{1, 2, 64, 9999, 10000, 10001, 12000} {
		open, closed := strings.Repeat("[", depth), strings.Repeat("]", depth)
		in = append(in, open+closed, open+"1"+closed, open+closed[1:], open)
		objects := strings.Repeat(`{"a":`, depth)
		in = append(in, objects+"1"+strings.Repeat("}", depth), objects+"1"+strings.Repeat("}", depth-1))
		in = append(in, `{"unknown":`+open+closed+`,"name":"after"}`, `{"list":[{"r":`+open+closed+`}]}`, `{"nested":[`+open+closed+`]}`)
	}
	in = append(in,
		``, ` `, "\t\n\r ", `nul`, `tru`, `fals`, `n`, `nulll`, `truefalse`, `[`, `{`, `"`, `{"name"`, `{"name":`, `{"name":"a"`, `{"name":"a",}`, `[1,]`, `[,1]`, `{,}`, `{"a" "b"}`, `{"a":1 "b":2}`, `{'a':1}`, `{a:1}`,
		`-`, `1.`, `.1`, `+1`, `1e`, `1e+`, `1E5`, `1e-400`, `1e400`, `0x1`, `00`, `-01`, `-0`, `-0.0`, `0.0e0`, `Infinity`, `-Infinity`, `NaN`, `1_000`,
		`{"i16":32767}`, `{"i16":32768}`, `{"i16":-32769}`, `{"inner":{"n":128}}`, `{"inner":{"n":-129}}`, `{"inner":{"n":1.0}}`, `{"inner":{"n":1e0}}`, `{"inner":{"n":-0}}`, `{"ints":[9223372036854775808]}`, `{"ints":[-9223372036854775808,-9223372036854775809]}`, `{"I32":"1"}`, `{"inner":{"n":"1"}}`,
		`"A"`, `"é"`, `"é"`, `"𝄞"`, `"\uDD1E\uD834"`, `"\uD834x"`, `"\uD834A"`, `"\uD834"`, `"\uDD1E"`, `"\u0000"`, `"\u00"`, `"\u00g0"`, `"\U0041"`, `"\x41"`, `"\'"`, `"\a"`, `"\`, `"\u`, `"\uD834\`, `"\uD834\u`,
		`{"name":"escaped"}`, `{"name":"x","name":"y"}`, `{"NAME":"z"}`, `{"name":"a","NAME":"b","Name":"c","nAmE":"d"}`, `{"Name":"c","name":"a"}`, `{"NAME":"b","name":"a","NAME":"e"}`, `{"format":null,"format":"x","format":null}`, `{"list":[{"n":1}],"list":null,"list":[]}`, `{"pp":"x","pp":null}`,
		"\"a\x01b\"", "\"a\tb\"", "\"a\nb\"", "\"\x7f\"", "\"\xc0\xaf\"", "\"\xed\xa0\x80\"", "\"\xe2\x82\"", "\"\xf4\x90\x80\x80\"", "\"\xf0\x9f\x98\x80\"", "{\"na\xffme\":\"x\"}", "{\"name\":\"\xff\"}", "{\"\xc3\xa9\":1,\"name\":\"\xc3\"}",
	)
	out := make([][]byte, len(in))
	for i, s := range in {
		out[i] = []byte(s)
	}
	return out
}

func TestEdgesReadAsEncodingJSON(t *testing.T) {
	in := edges()
	valid := 0
	for _, data := range in {
		if json.Valid(data) {
			valid++
		}
	}
	if valid < 40 || len(in)-valid < 40 {
		t.Fatalf("%d of %d inputs are JSON: the edges must hold both kinds", valid, len(in))
	}
	t.Logf("%d inputs, %d of them JSON", len(in), valid)
	readsAsLibrary[outer](t, in)
	readsAsLibrary[*outer](t, in)
	readsAsLibrary[[]outer](t, in)
	readsAsLibrary[string](t, in)
	readsAsLibrary[[]string](t, in)
	readsAsLibrary[int8](t, in)
	readsAsLibrary[int64](t, in)
	readsAsLibrary[bool](t, in)
	readsAsLibrary[json.RawMessage](t, in)
	readsAsLibrary[[]json.RawMessage](t, in)
	readsAsLibrary[[]embedsRaw](t, in)
	// Every token in turn; then the members of an object, each name a
	// token and each value read whole; then calls of every kind in turn.
	tokens := make([]step, 0, 2*12002)
	for range 12002 {
		tokens = append(tokens, callToken, callOffset)
	}
	members := []step{callToken}
	for range 50 {
		members = append(members, callMore, callToken, callOffset, callDecode, callOffset)
	}
	mixed := []step{callMore, callOffset, callToken, callMore, callDecode, callOffset, callToken, callToken, callMore, callOffset, callDecode, callDecode, callToken, callOffset}
	for _, data := range in {
		for _, script := range [][]step{tokens, members, mixed} {
			for _, useNumber := range []bool{false, true} {
				lib, ours := json.NewDecoder(bytes.NewReader(data)), NewDecoder(data)
				if useNumber {
					lib.UseNumber()
					ours.UseNumber()
				}
				want := run(script, useNumber, lib.Token, lib.More, lib.InputOffset, func(raw *json.RawMessage) error { return lib.Decode(raw) })
				got := run(script, useNumber, ours.Token, ours.More, ours.InputOffset, ours.Decode)
				if !reflect.DeepEqual(want, got) {
					for i := range want {
						if i >= len(got) || want[i] != got[i] {
							t.Fatalf("input %.200q, call %d: encoding/json %.300q, jsonread %.300q", data, i, want[i:min(i+3, len(want))], got[min(i, len(got)):min(i+3, len(got))])
						}
					}
					t.Fatalf("input %.200q: encoding/json made %d calls, jsonread %d", data, len(want), len(got))
				}
			}
		}
	}
}

// complete is a value of each kind, each whole as it stands.
var complete = []string{`{}`, `{"name":"a"}`, `[]`, `[1,"a"]`, `""`, `"a"`, `0`, `12`, `-1.5e3`, `true`, `false`, `null`}

// between is what may stand between a value and the text after it.
var between = []string{"", " ", "\t\r\n ", strings.Repeat(" ", 5000)}

// tails is text to put after a value: every single byte, alone and with
// more after it; characters of two, three and four bytes, printed as they
// are and not; the first bytes of one cut short, and bytes that begin none;
// whole values, and pieces of them; the words a refusal is made of; and
// tails of many kilobytes.
func tails() []string {
	var out []string
	for b := range 256 {
		c := string([]byte{byte(b)})
		out = append(out, c, c+"x", c+c, c+" ]}")
	}
	for _, c := range []string{
		"\u0080", "\u0085", "\u00a0", "\u00ad", "\u00e9", "\u0301", "\u0378", "\u07ff",
		"\u0800", "\u2028", "\u202e", "\u20ac", "\ue000", "\ufeff", "\ufffd", "\uffff",
		"\U00010000", "\U0001f600", "\U000e0001", "\U0010ffff",
	} {
		out = append(out, c, c+"x")
		for n := 1; n < len(c); n++ {
			out = append(out, c[:n], c[:n]+"x", c[:n]+c)
		}
	}
	out = append(out, "\xc0\xaf", "\xe0\x80\xaf", "\xed\xa0\x80", "\xf0\x80\x80\xaf", "\xf4\x90\x80\x80", "\x80\x80\x80\x80")
	out = append(out, complete...)
	out = append(out, `,{}`, `:{}`, `]]`, `}}`, `[[`, `{{`, `{"a"`, `"a`, `"\`, `\"`, `\u0041`, `\n`, `nul`, `tru`, `.5`, `e5`, `-`, `//`, `/* */`)
	out = append(out, "after object key", " (expecting ':')", "'after object name'", "in literal")
	for _, c := range []string{"{", "[", "]", ",", ":", `"`, "x", "0", " ", "\x00", "\xff", "\u00e9", "\U0001f600", "{}"} {
		out = append(out, strings.Repeat(c, 100_000/len(c)))
	}
	return out
}

// Text after a value is refused in encoding/json's own words, whichever
// character it begins with and whatever kind of value it follows. Where
// the text only goes on with the value, as a digit does after a number,
// or is whitespace, both readers read it.
func TestTextAfterAValueIsRefusedInEncodingJSONsWords(t *testing.T) {
	after, refused := tails(), 0
	for _, value := range complete {
		for _, space := range between {
			for _, tail := range after {
				data := []byte(value + space + tail)
				var want, got json.RawMessage
				werr, gerr := json.Unmarshal(data, &want), Unmarshal(data, &got)
				if d := same(werr, gerr, want, got); d != "" {
					t.Errorf("%s, %d bytes of whitespace, then %.20q: %s", value, len(space), tail, d)
				}
				if werr != nil && strings.HasSuffix(werr.Error(), " after top-level value") {
					refused++
				}
			}
		}
	}
	if refused < 50_000 {
		t.Errorf("%d inputs were refused for the text after their value: the test must hold the words of many", refused)
	}
}

// Whatever follows a value, but whitespace, is an error, and nothing of
// the value is read. This asks nothing of encoding/json and nothing of the
// words: a reader that lost them must still refuse.
func TestWhateverFollowsAValueIsAnError(t *testing.T) {
	refuses := func(value, text string) {
		t.Helper()
		got := json.RawMessage("untouched")
		err := Unmarshal([]byte(value+text), &got)
		if blank := strings.Trim(text, " \t\r\n") == ""; blank != (err == nil) {
			t.Errorf("%s, then %.40q: error %v", value, text, err)
		}
		if err != nil && string(got) != "untouched" {
			t.Errorf("%s, then %.40q: refused, and yet %.40q was read", value, text, got)
		}
	}
	after := tails()
	number := func(value string) bool { return strings.Trim(value, "-+.e0123456789") == "" }
	for _, value := range complete {
		for b := range 256 {
			c := string([]byte{byte(b)})
			// After a number, a digit may be more of it.
			if !number(value) || b < '0' || b > '9' {
				refuses(value, c)
			}
			refuses(value, " "+c)
		}
		for _, tail := range after {
			refuses(value, "\n"+tail)
		}
	}
	for i, tail := range inputs(20_000) {
		value := complete[i%len(complete)]
		if number(value) {
			value += " "
		}
		refuses(value, string(tail))
	}
}

// A refusal names one character, so the text after a value, however long,
// is not copied to word it.
func TestTheTextAfterAValueIsNotCopied(t *testing.T) {
	data := []byte("{}" + strings.Repeat("x", 1<<20))
	var before, after runtime.MemStats
	var v outer
	runtime.ReadMemStats(&before)
	for range 100 {
		if Unmarshal(data, &v) == nil {
			t.Fatal("text after a value was read")
		}
	}
	runtime.ReadMemStats(&after)
	if n := (after.TotalAlloc - before.TotalAlloc) / 100; n > 16<<10 {
		t.Errorf("refusing %d bytes after a value allocated %d bytes", len(data)-2, n)
	}
}

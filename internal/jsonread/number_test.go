package jsonread

import (
	"encoding/json"
	"strings"
	"testing"
)

// written are numbers a float64 does not keep as they are written: whole
// numbers past 2^53, exponents, a zero with a sign, a fraction's last zero,
// numbers no float64 holds, one of them of 400 digits; and two it does.
var written = []string{
	"0", "12",
	"9007199254740993", "-9007199254740993", "9223372036854775808", "18446744073709551617", "123456789012345678901234567890123456789",
	"1e3", "1E3", "1E+2", "1e-3", "10e-1", "1e400", "-1e400", "1e-400",
	"-0", "-0.0", "0.0", "0e0", "0e999",
	"1.0", "1.10", "0.1000000000000000055511151231257827",
	strings.Repeat("9", 400), "-" + strings.Repeat("1234567890", 40) + ".5e-7",
}

// Every number is given as the document writes it, wherever it stands,
// and no caller has to ask. It has no build constraint: whichever file this
// package builds from, the number is the same one.
func TestANumberIsGivenAsItIsWritten(t *testing.T) {
	for _, n := range written {
		for _, c := range []struct {
			in     string
			before int // tokens before the number
			end    int64
		}{
			{n, 0, int64(len(n))},
			{" \n" + n + " ", 0, int64(len(n)) + 2},
			{"[" + n + "]", 1, int64(len(n)) + 1},
			{"[true, " + n + ",null]", 2, int64(len(n)) + 7},
			{`{"a":` + n + `}`, 2, int64(len(n)) + 5},
			{`{"a":{"b":[` + n + `]}}`, 5, int64(len(n)) + 11},
		} {
			d := NewDecoder([]byte(c.in))
			for range c.before {
				if _, err := d.Token(); err != nil {
					t.Fatalf("%q: a token before the number: %v", c.in, err)
				}
			}
			tok, err := d.Token()
			if got, ok := tok.(json.Number); err != nil || !ok || got.String() != n {
				t.Errorf("%q: the number is given as %T %v, error %v; want %s as it is written", c.in, tok, tok, err, n)
			}
			if at := d.InputOffset(); at != c.end {
				t.Errorf("%q: the number ends at %d; want %d", c.in, at, c.end)
			}
		}
	}
}

// A number is never text, though json.Number is written as a string is: a
// reader that asks for a string where a number stands is told there is none.
// Text that only looks like a number stays text.
func TestANumberIsNoText(t *testing.T) {
	for _, n := range written {
		if tok, err := NewDecoder([]byte(n)).Token(); err != nil {
			t.Errorf("%s: %v", n, err)
		} else if s, ok := tok.(string); ok {
			t.Errorf("%s is given as the text %q", n, s)
		}
		tok, err := NewDecoder([]byte(`"` + n + `"`)).Token()
		if s, ok := tok.(string); err != nil || !ok || s != n {
			t.Errorf("%q in quotes is given as %T %v, error %v; want the text", n, tok, tok, err)
		}
		var s string
		if err := Unmarshal([]byte(n), &s); err == nil {
			t.Errorf("%s is read into a string as %q; want an error", n, s)
		}
	}
}

// What JSON does not write as a number is refused, not given as far as it
// goes.
func TestWhatIsNoNumberIsRefused(t *testing.T) {
	for _, in := range []string{"-", "+1", ".5", "-.5", "1.", "1e", "1e+", "01", "-01", "00", "0x1", "1_000", "NaN", "Infinity", "-Infinity"} {
		d := NewDecoder([]byte("[" + in + "]"))
		var err error
		for range 3 {
			if _, err = d.Token(); err != nil {
				break
			}
		}
		if err == nil {
			t.Errorf("[%s] is read whole; want an error", in)
		}
	}
}

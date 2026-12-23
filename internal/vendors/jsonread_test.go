package vendors

import (
	"bytes"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"reflect"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/jsonread"
)

// The list is read with jsonread, and jsonread is held here to
// encoding/json on the list's own type: the list as copied, and the list
// corrupted at random from a fixed source, read by both, to the same rows
// or the same error.
func TestTheListReadsAsEncodingJSONReadsIt(t *testing.T) {
	r := rand.New(rand.NewPCG(9, 10))
	const alphabet = "{}[]:,\" \\ntrufalse-019\x00\xff\xc3\xa9"
	values := []string{`null`, `true`, `0`, `-1`, `""`, `"x"`, `[]`, `{}`, `[null]`, `{"url":1}`}
	read, mistyped := 0, 0
	for n := range 20000 {
		s := bytes.Clone(list)
		if n > 0 {
			for k := r.IntN(3); k >= 0; k-- {
				p := r.IntN(len(s) + 1)
				switch r.IntN(5) {
				case 0:
					if p < len(s) {
						s = append(s[:p:p], s[p+1:]...)
					}
				case 1:
					s = append(s[:p:p], append([]byte{alphabet[r.IntN(len(alphabet))]}, s[p:]...)...)
				case 2:
					s = s[:p]
				case 3:
					// A member's name in capitals.
					if q := bytes.IndexByte(s[p:], '"'); q >= 0 && p+q+2 < len(s) {
						s[p+q+1] &^= 0x20
					}
				case 4:
					// A member's value of another kind, the value it had
					// left to a member after it.
					if q := bytes.IndexByte(s[p:], ':'); q >= 0 {
						at := p + q + 1
						v := values[r.IntN(len(values))] + `,"_":`
						s = append(s[:at:at], append([]byte(v), s[at:]...)...)
					}
				}
			}
		}
		var want, got []Account
		werr, gerr := json.Unmarshal(s, &want), jsonread.Unmarshal(s, &got)
		var w, g *json.UnmarshalTypeError
		switch {
		case (werr == nil) != (gerr == nil), werr != nil && werr.Error() != gerr.Error():
			t.Fatalf("input %.300q: encoding/json %v, jsonread %v", s, werr, gerr)
		case errors.As(werr, &w) != errors.As(gerr, &g), w != nil && !reflect.DeepEqual(*w, *g):
			t.Fatalf("input %.300q: encoding/json %#v, jsonread %#v", s, werr, gerr)
		case !reflect.DeepEqual(want, got):
			t.Fatalf("input %.300q: encoding/json %+v, jsonread %+v", s, want, got)
		case werr == nil:
			read++
		case w != nil:
			mistyped++
		}
	}
	if read < 100 || mistyped < 100 {
		t.Fatalf("%d inputs read whole and %d with a value of the wrong kind; the test compared too few", read, mistyped)
	}
	t.Logf("%d inputs read whole, %d with a value of the wrong kind", read, mistyped)
}

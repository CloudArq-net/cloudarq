package errorf

import (
	"errors"
	"fmt"
	"io"
	"math"
	"testing"

	"pgregory.net/rapid"
)

// TestItSaysWhatFmtSays holds every format of the verbs this package knows to
// fmt's own: the same words, and the same errors wrapped, in any order and
// number, whatever the strings hold.
func TestItSaysWhatFmtSays(t *testing.T) {
	wrapped := []error{io.EOF, io.ErrUnexpectedEOF, errors.New("grant \"é\" \xff"), fmt.Errorf("read: %w", io.EOF)}
	rapid.Check(t, func(t *rapid.T) {
		text := rapid.OneOf(rapid.String(), rapid.SampledFrom([]string{"", "%", "%d", "\xff\xfe", "é", "\u2028", "\U0001f600", "\x00\x7f", "a\"b\\c`"}))
		words := rapid.SampledFrom([]string{"", " ", "the role ", ", é", "(", "%%", "100%% of "})
		format := words.Draw(t, "words")
		var args []any
		for range rapid.IntRange(0, 5).Draw(t, "verbs") {
			switch verb := rapid.SampledFrom([]string{"%s", "%+q", "%d", "%v", "%w"}).Draw(t, "verb"); verb {
			case "%s", "%+q":
				format, args = format+verb, append(args, text.Draw(t, "text"))
			case "%d":
				format, args = format+verb, append(args, rapid.OneOf(rapid.Int(), rapid.SampledFrom([]int{0, math.MaxInt, math.MinInt})).Draw(t, "number"))
			default:
				format, args = format+verb, append(args, rapid.SampledFrom(wrapped).Draw(t, "error"))
			}
			format += words.Draw(t, "words")
		}
		got, want := Errorf(format, args...), fmt.Errorf(format, args...)
		if got.Error() != want.Error() {
			t.Fatalf("Errorf(%q, %#v) says %q, fmt %q", format, args, got, want)
		}
		if one, ones := errors.Unwrap(got), errors.Unwrap(want); one != ones {
			t.Fatalf("Errorf(%q) wraps %v, fmt %v", format, one, ones)
		}
		_, many := got.(interface{ Unwrap() []error })
		if _, wantMany := want.(interface{ Unwrap() []error }); many != wantMany {
			t.Fatalf("Errorf(%q) wraps many: %v, fmt %v", format, many, wantMany)
		}
		for _, e := range wrapped {
			if errors.Is(got, e) != errors.Is(want, e) {
				t.Fatalf("Errorf(%q) is %v: %v, fmt %v", format, e, errors.Is(got, e), errors.Is(want, e))
			}
		}
	})
}

// TestSprintfSaysWhatFmtSays: Sprintf is Errorf's words alone.
func TestSprintfSaysWhatFmtSays(t *testing.T) {
	if got, want := Sprintf("%s.bindings[%d] %+q: %v, 5%%", "a", -3, "é", io.EOF), fmt.Sprintf("%s.bindings[%d] %+q: %v, 5%%", "a", -3, "é", io.EOF); got != want {
		t.Errorf("Sprintf says %q, fmt %q", got, want)
	}
}

// TestItPanicsOnWhatItDoesNotKnow: a verb it does not know, a value of
// another kind than its verb takes, a verb with no value and a value with no
// verb each panic, where fmt writes its complaint into the words.
func TestItPanicsOnWhatItDoesNotKnow(t *testing.T) {
	type named string
	for _, c := range []struct {
		format string
		args   []any
	}{
		{"%q", []any{"a"}},
		{"%x", []any{1}},
		{"%+d", []any{1}},
		{"%+", []any{"a"}},
		{"%+s", []any{"a"}},
		{"%", nil},
		{"100%", nil},
		{"%s", []any{1}},
		{"%s", []any{named("a")}},
		{"%s", []any{[]byte("a")}},
		{"%s", []any{io.EOF}},
		{"%d", []any{"a"}},
		{"%d", []any{int64(1)}},
		{"%v", []any{"a"}},
		{"%v", []any{nil}},
		{"%w", []any{nil}},
		{"%s", nil},
		{"none", []any{"a"}},
		{"%s", []any{"a", "b"}},
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("Errorf(%q, %#v) did not panic", c.format, c.args)
				}
			}()
			Errorf(c.format, c.args...)
		}()
	}
}

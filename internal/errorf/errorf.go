// Package errorf words the engine's errors as fmt.Errorf words them, for the
// few verbs the engine writes.
//
// fmt prints any value of any type, by reflection, and one call of it links
// the whole of it into the WebAssembly engine, with the tables that write and
// read floats: about 23,000 bytes compressed, for strings, ints and errors.
package errorf

import (
	"errors"
	"strconv"
	"strings"
)

// Errorf is fmt.Errorf for the verbs %s and %+q of a string, %d of an int, %v
// and %w of an error that is not nil, and %%: the same words, and the same
// errors wrapped. Any other verb, a value of another type, and more or fewer
// values than verbs panic: test/arch reads every call of the engine's for
// one.
func Errorf(format string, args ...any) error {
	text, wrapped := write(format, args)
	switch len(wrapped) {
	case 0:
		return errors.New(text)
	case 1:
		return &one{text, wrapped[0]}
	}
	return &several{text, wrapped}
}

// Sprintf is the words Errorf writes.
func Sprintf(format string, args ...any) string {
	text, _ := write(format, args)
	return text
}

type one struct {
	text string
	err  error
}

func (e *one) Error() string { return e.text }
func (e *one) Unwrap() error { return e.err }

type several struct {
	text string
	errs []error
}

func (e *several) Error() string   { return e.text }
func (e *several) Unwrap() []error { return e.errs }

func write(format string, args []any) (string, []error) {
	var out []byte
	var wrapped []error
	for {
		text, verb, found := strings.Cut(format, "%")
		out = append(out, text...)
		if !found {
			break
		}
		if after, ok := strings.CutPrefix(verb, "%"); ok {
			out, format = append(out, '%'), after
			continue
		}
		verb, quoted := strings.CutPrefix(verb, "+q")
		if len(args) == 0 || !quoted && verb == "" {
			panic("errorf: a verb with no value")
		}
		arg := args[0]
		args = args[1:]
		if quoted {
			out, format = strconv.AppendQuoteToASCII(out, arg.(string)), verb
			continue
		}
		switch verb[0] {
		case 's':
			out = append(out, arg.(string)...)
		case 'd':
			out = strconv.AppendInt(out, int64(arg.(int)), 10)
		case 'v', 'w':
			err := arg.(error)
			out = append(out, err.Error()...)
			if verb[0] == 'w' {
				wrapped = append(wrapped, err)
			}
		default:
			panic("errorf: a verb it does not know")
		}
		format = verb[1:]
	}
	if len(args) > 0 {
		panic("errorf: a value with no verb")
	}
	return string(out), wrapped
}

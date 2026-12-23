//go:build go1.27 && goexperiment.jsonv2

package jsonread

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"io"
	"reflect"
	"strings"
	"sync"
	"unicode/utf8"
)

// Unmarshal reads data into the value v points to as encoding/json's
// Unmarshal reads it, for the kinds the engine reads: structs, pointers,
// slices, strings, booleans and signed integers, and json.RawMessage
// itself or a struct that embeds it, whose UnmarshalJSON keeps the value's
// bytes. As encoding/json does, it refuses input that is not one JSON
// value before it reads any of it; reads a member's name exactly, or else
// as the first field whose name is the same without case; leaves a value
// as it was for null, but a pointer or a slice nil; reads a duplicate
// member over what the first left; and reads on past a value of the wrong
// kind, returning the first such error once the rest is read.
//
// v must be a non-nil pointer, and every type it reaches must be of those
// kinds; the tests hold each type the engine reads to both.
func Unmarshal(data []byte, v any) error {
	st := states.Get().(*state)
	defer st.done()
	st.read(data)
	if err := whole(&st.dec, data); err != nil {
		return err
	}
	st.read(data)
	rv := reflect.ValueOf(v).Elem()
	u := &st.u
	u.dec, u.root, u.err = &st.dec, rv.Type(), nil
	u.value(rv)
	return u.err
}

// state is a decoder and what Unmarshal knows of the types it has read,
// kept from one read to the next as encoding/json keeps its decoders, so
// that a read of a short value allocates little more than the value.
type state struct {
	in  bytes.Buffer
	dec jsontext.Decoder
	u   unmarshal
}

var states = sync.Pool{New: func() any { return new(state) }}

// read makes the decoder a decoder of data that holds it whole, as
// Unmarshal's does: a decoder that reads its input in parts words an error
// at a part's end by the bytes it has read.
func (st *state) read(data []byte) {
	st.in = *bytes.NewBuffer(data)
	st.dec.Reset(&st.in, json.DefaultOptionsV1())
}

// done lets go of the input and the value read and returns the state to
// the pool.
func (st *state) done() {
	st.read(nil)
	st.u.err = nil
	states.Put(st)
}

// whole refuses data, read by dec, unless it is one JSON value and
// whitespace, in the words Unmarshal refuses it in.
func whole(dec *jsontext.Decoder, data []byte) error {
	if _, err := dec.ReadValue(); err == io.EOF {
		return errUnexpectedEnd
	} else if err != nil {
		return syntaxError(err)
	}
	rest := bytes.TrimLeft(data[dec.InputOffset():], " \t\r\n")
	if len(rest) == 0 {
		return nil
	}
	// encoding/json names the character that follows the value. jsontext's
	// exported calls word that only where they format, as Value.Compact
	// does, and a call of that links its whole formatter into the
	// WebAssembly engine, about 8,000 bytes compressed, for this one error.
	// So the decoder quotes the character, given it, and no more of the
	// text, where an object's first name waits for its colon. That object
	// is cut short whatever the character is, so the read is always
	// refused. The colon would be taken there, and is quoted here.
	if rest[0] == ':' {
		return errors.New("invalid character ':' after top-level value")
	}
	_, n := utf8.DecodeRune(rest)
	dec.Reset(bytes.NewBufferString(`{""`+string(rest[:n])), json.DefaultOptionsV1())
	_, err := dec.ReadValue()
	return errors.New(strings.Replace(syntaxError(err).Error(), "after object key", "after top-level value", 1))
}

type unmarshal struct {
	dec    *jsontext.Decoder
	root   reflect.Type
	err    error
	fields map[reflect.Type][]field
}

// field is a struct field a member can be read into: its JSON name and
// its index.
type field struct {
	name  string
	index int
}

var rawType = reflect.TypeFor[json.RawMessage]()

func (u *unmarshal) value(v reflect.Value) {
	t := v.Type()
	if raw, ok := rawOf(v); ok {
		val, _ := u.dec.ReadValue()
		raw.SetBytes(append(raw.Bytes()[:0], val...))
		return
	}
	switch t.Kind() {
	case reflect.Pointer:
		if u.dec.PeekKind() == 'n' {
			u.dec.ReadToken()
			v.SetZero()
			return
		}
		if v.IsNil() {
			v.Set(reflect.New(t.Elem()))
		}
		u.value(v.Elem())
	case reflect.Struct:
		tok, _ := u.dec.ReadToken()
		switch tok.Kind() {
		case 'n':
		case '{':
			fields := u.fieldsOf(t)
			for u.dec.PeekKind() != '}' {
				quoted, _ := u.dec.ReadValue()
				if i := lookup(fields, unquoted(quoted)); i >= 0 {
					u.value(v.Field(fields[i].index))
				} else {
					u.dec.SkipValue()
				}
			}
			u.dec.ReadToken()
		default:
			u.wrongToken(t, tok.Kind())
		}
	case reflect.Slice:
		tok, _ := u.dec.ReadToken()
		switch tok.Kind() {
		case 'n':
			v.SetZero()
		case '[':
			// An element is read over whatever the slice's capacity
			// already holds there, as encoding/json reads it.
			capacity := v.Cap()
			if capacity > 0 {
				v.SetLen(capacity)
			}
			i := 0
			for u.dec.PeekKind() != ']' {
				if i == capacity {
					v.Grow(1)
					capacity = v.Cap()
					v.SetLen(capacity)
				}
				i++
				u.value(v.Index(i - 1))
			}
			if i == 0 {
				v.Set(reflect.MakeSlice(t, 0, 0))
			} else {
				v.SetLen(i)
			}
			u.dec.ReadToken()
		default:
			u.wrongToken(t, tok.Kind())
		}
	case reflect.Bool:
		tok, _ := u.dec.ReadToken()
		switch tok.Kind() {
		case 'n':
		case 't', 'f':
			v.SetBool(tok.Bool())
		default:
			u.wrongToken(t, tok.Kind())
		}
	case reflect.String:
		val, _ := u.dec.ReadValue()
		switch val.Kind() {
		case 'n':
		case '"':
			v.SetString(string(unquoted(val)))
		default:
			u.wrongValue(t, val, "")
		}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		val, _ := u.dec.ReadValue()
		switch val.Kind() {
		case 'n':
		case '0':
			neg := val[0] == '-'
			digits := val
			if neg {
				digits = val[1:]
			}
			n, ok := parseUint(digits)
			most := uint64(1) << (t.Bits() - 1)
			if !ok || neg && n > most || !neg && n > most-1 {
				u.wrongValue(t, val, " "+string(val))
				return
			}
			if neg {
				v.SetInt(int64(-n))
			} else {
				v.SetInt(int64(n))
			}
		default:
			u.wrongValue(t, val, "")
		}
	default:
		panic("jsonread: cannot read into " + t.String())
	}
}

// rawOf is the json.RawMessage a value of v's type keeps its JSON in: v
// itself, or the RawMessage a struct embeds, whose UnmarshalJSON is the
// struct's.
func rawOf(v reflect.Value) (reflect.Value, bool) {
	t := v.Type()
	if t == rawType {
		return v, true
	}
	if t.Kind() == reflect.Struct {
		for i := 0; i < t.NumField(); i++ {
			if f := t.Field(i); f.Anonymous && f.Type == rawType {
				return v.Field(i), true
			}
		}
	}
	return reflect.Value{}, false
}

// fieldsOf is the fields of t a member can be read into, in t's order.
func (u *unmarshal) fieldsOf(t reflect.Type) []field {
	fields, ok := u.fields[t]
	if ok {
		return fields
	}
	if u.fields == nil {
		u.fields = map[reflect.Type][]field{}
	}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		if !f.IsExported() || tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		if name == "" {
			name = f.Name
		}
		for j := 0; j < len(name); j++ {
			if name[j] >= utf8.RuneSelf {
				panic("jsonread: cannot read a member into " + t.String() + "." + f.Name + ", whose name is not ASCII")
			}
		}
		fields = append(fields, field{name, i})
	}
	u.fields[t] = fields
	return fields
}

// lookup is the field a member's name reads into: the one of that name,
// or else the first whose name is the same without case; -1 for none.
func lookup(fields []field, name []byte) int {
	for i := range fields {
		if fields[i].name == string(name) {
			return i
		}
	}
	for i := range fields {
		if equalFold(name, fields[i].name) {
			return i
		}
	}
	return -1
}

// equalFold is strings.EqualFold(name, field) for a field name in ASCII:
// each character of name is the field's, the field's in the other case,
// or the one character outside ASCII that folds to it, the Kelvin sign
// for k and the long s for s.
func equalFold(name []byte, field string) bool {
	i := 0
	for len(name) > 0 {
		r, n := utf8.DecodeRune(name)
		name = name[n:]
		if i == len(field) {
			return false
		}
		c := rune(field[i] | 0x20)
		switch {
		case r == rune(field[i]):
		case 'a' <= c && c <= 'z' && r|0x20 == c && r < utf8.RuneSelf:
		case r == '\u212a' && c == 'k', r == '\u017f' && c == 's':
		default:
			return false
		}
		i++
	}
	return i == len(field)
}

// unquoted is the text of the JSON string val, as encoding/json reads it:
// the bytes between its quotes where nothing in them is escaped or other
// than UTF-8, which it reads as they are, and else val unquoted.
func unquoted(val []byte) []byte {
	text := val[1 : len(val)-1]
	if bytes.IndexByte(text, '\\') >= 0 || !utf8.Valid(text) {
		text, _ = jsontext.AppendUnquote(nil, val)
	}
	return text
}

// parseUint is the value of a run of decimal digits, and false when it
// overflows or is no such run: a number with a sign, a fraction or an
// exponent is no int, and either way the int cannot hold it.
func parseUint(b []byte) (uint64, bool) {
	var v uint64
	n := 0
	for ; n < len(b) && '0' <= b[n] && b[n] <= '9'; n++ {
		v = 10*v + uint64(b[n]-'0')
	}
	switch {
	case n == 0 || len(b) != n || b[0] == '0' && string(b) != "0":
		return 0, false
	case n >= 20 && (b[0] != '1' || v < 1e19 || n > 20):
		return 0, false
	}
	return v, true
}

// wrongToken records that the token just read, which begins a value of the
// wrong kind for t, cannot be read into t, and skips the rest of the value.
func (u *unmarshal) wrongToken(t reflect.Type, k jsontext.Kind) {
	u.fail(t, k, "", u.dec.InputOffset())
	if k == '{' || k == '[' {
		for depth := u.dec.StackDepth(); u.dec.StackDepth() >= depth; {
			u.dec.ReadToken()
		}
	}
}

// wrongValue records that the value just read cannot be read into t,
// with literal after its kind where it is a number out of t's range.
func (u *unmarshal) wrongValue(t reflect.Type, val jsontext.Value, literal string) {
	offset := u.dec.InputOffset()
	if k := val.Kind(); k != '{' && k != '[' {
		u.fail(t, k, literal, offset)
	} else {
		u.fail(t, k, literal, offset-int64(len(val))+1)
	}
}

// fail records the first value that cannot be read, as encoding/json's
// UnmarshalTypeError reports it.
func (u *unmarshal) fail(t reflect.Type, k jsontext.Kind, literal string, offset int64) {
	if u.err != nil {
		return
	}
	var kind string
	switch k {
	case '"':
		kind = "string"
	case '0':
		kind = "number"
	case 't', 'f':
		kind = "bool"
	case '[':
		kind = "array"
	default:
		kind = "object"
	}
	pointer := string(u.dec.StackPointer())
	var root string
	if pointer != "" {
		root = u.root.Name()
	}
	u.err = &json.UnmarshalTypeError{
		Value:  kind + literal,
		Type:   t,
		Offset: offset,
		Struct: root,
		Field:  strings.ReplaceAll(strings.TrimPrefix(pointer, "/"), "/", "."),
	}
}

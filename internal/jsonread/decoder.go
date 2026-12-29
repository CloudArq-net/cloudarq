//go:build go1.27 && goexperiment.jsonv2

// Package jsonread reads JSON as encoding/json reads it, over
// encoding/json/jsontext: a Decoder of tokens, and Unmarshal into the
// structs, pointers, lists, strings, booleans, ints and raw values the
// engine reads.
//
// encoding/json's Decoder.Decode and Unmarshal hand every value to its
// reflection-driven decoder, which serves any Go type: every reader of it,
// whatever it reads, carries that decoder whole, and with it time, its
// sorting and its encodings, which is most of the WebAssembly engine's
// JSON. This package reads the same bytes on the same tokenizer, with the
// same options, to the same values and the same errors, and its tests hold
// it to encoding/json itself on every type the engine reads.
package jsonread

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"io"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/replace"
)

// A Decoder reads JSON tokens from a byte slice as encoding/json's Decoder
// reads them from a reader over that slice, after a call to UseNumber.
type Decoder struct {
	dec *jsontext.Decoder
	err error
	// hadPeeked is whether More was called, and hadEOF whether Token
	// reached the end of the input, since the last token or value; each
	// moves where InputOffset says the decoder is.
	hadPeeked bool
	hadEOF    bool
}

// NewDecoder returns a decoder of data.
func NewDecoder(data []byte) *Decoder {
	d := &Decoder{dec: new(jsontext.Decoder)}
	reset(d.dec, bytes.NewReader(data))
	return d
}

// reset makes dec a decoder of r under encoding/json's own options. It is the
// one place that sets a decoder up: where there are more, the WebAssembly
// engine's linker no longer sees which options are given, and keeps the call
// that takes any, and with it all of fmt.
func reset(dec *jsontext.Decoder, r io.Reader) {
	dec.Reset(r, json.DefaultOptionsV1())
}

// Token returns the next token: a json.Delim, a bool, a string, a
// json.Number, which is the number as it is written and never a float64,
// or nil for null; io.EOF at the end of the input.
func (d *Decoder) Token() (json.Token, error) {
	if d.err != nil {
		return nil, d.err
	}
	// A string or a number is read as a value, which is its bytes as they
	// are written: a jsontext.Token's own String writes a float too, and
	// would link that into the WebAssembly engine.
	var tok jsontext.Token
	var val jsontext.Value
	var err error
	k := d.dec.PeekKind()
	if k == '"' || k == '0' {
		val, err = d.dec.ReadValue()
	} else {
		tok, err = d.dec.ReadToken()
		k = tok.Kind()
	}
	if err != nil {
		// The input ends inside a token, or after a prefix of a value
		// that nothing but separators follow, which is the end of the
		// stream as encoding/json reports it.
		if errors.Is(err, io.ErrUnexpectedEOF) {
			rest := AfterSpace(d.dec.UnreadBuffer())
			for len(rest) > 0 && (rest[0] == ',' || rest[0] == ':') {
				rest = AfterSpace(rest[1:])
			}
			if len(rest) == 0 {
				d.hadEOF = true
				return nil, io.EOF
			}
			return nil, io.ErrUnexpectedEOF
		}
		return nil, syntaxError(err)
	}
	d.hadPeeked, d.hadEOF = false, false
	switch k {
	case 'n':
		return nil, nil
	case 'f':
		return false, nil
	case 't':
		return true, nil
	case '"':
		return string(unquoted(val)), nil
	case '0':
		return json.Number(val), nil
	default:
		return json.Delim(k), nil
	}
}

// More reports whether another element of the current object or list
// follows.
func (d *Decoder) More() bool {
	d.hadPeeked = true
	k := d.dec.PeekKind()
	if k == 0 {
		if d.err == nil {
			// A peek does not tell the end of the input from an error,
			// and a read does.
			_, err := d.dec.ReadToken()
			if err == nil {
				err = errors.New("json: successful read after failed peek")
			}
			d.err = syntaxError(err)
		}
		return d.err != io.EOF
	}
	return k != ']' && k != '}'
}

// InputOffset is where the decoder is: the end of the last token or value
// read, or, after More or after Token reached the end of the input, the
// start of what follows, as encoding/json counts it.
func (d *Decoder) InputOffset() int64 {
	offset := d.dec.InputOffset()
	if d.hadPeeked || d.hadEOF {
		unread := d.dec.UnreadBuffer()
		trailing := AfterSpace(unread)
		if len(trailing) > 0 {
			offset += int64(len(unread) - len(trailing))
			if d.hadEOF && (trailing[0] == ',' || trailing[0] == ':') {
				offset++
			}
		}
	}
	return offset
}

// Decode reads the next value whole into raw, as encoding/json's Decode
// reads one into a json.RawMessage.
func (d *Decoder) Decode(raw *json.RawMessage) error {
	if d.err != nil {
		return d.err
	}
	b, err := d.dec.ReadValue()
	if err != nil {
		d.err = syntaxError(err)
		if d.err.Error() == errUnexpectedEnd.Error() {
			d.err = io.ErrUnexpectedEOF
		}
		return d.err
	}
	d.hadPeeked, d.hadEOF = false, false
	*raw = append((*raw)[:0], b...)
	return nil
}

var errUnexpectedEnd = errors.New("unexpected end of JSON input")

// syntaxWords word a syntax error as encoding/json words it.
var syntaxWords = [][2]string{
	{"object name", "object key"},
	{"at start of value", "looking for beginning of value"},
	{"at start of string", "looking for beginning of object key string"},
	{"after object value", "after object key:value pair"},
	{"in number", "in numeric literal"},
}

// syntaxError is the error encoding/json reports for the tokenizer's err:
// its text alone, without where it occurred, in encoding/json's words.
func syntaxError(err error) error {
	serr, ok := err.(*jsontext.SyntacticError)
	if !ok || serr == nil {
		return err
	}
	if serr.Err == io.ErrUnexpectedEOF {
		serr.Err = errUnexpectedEnd
	}
	msg := serr.Err.Error()
	if i := strings.Index(msg, " (expecting"); i >= 0 && !strings.Contains(msg, " in literal") {
		msg = msg[:i]
	}
	return errors.New(replace.All(msg, syntaxWords...))
}

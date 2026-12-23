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
	"reflect"
	"strings"
)

// A Decoder reads JSON tokens from a byte slice as encoding/json's Decoder
// reads them from a reader over that slice.
type Decoder struct {
	dec       *jsontext.Decoder
	err       error
	useNumber bool
	// hadPeeked is whether More was called, and hadEOF whether Token
	// reached the end of the input, since the last token or value; each
	// moves where InputOffset says the decoder is.
	hadPeeked bool
	hadEOF    bool
}

// NewDecoder returns a decoder of data.
func NewDecoder(data []byte) *Decoder {
	return &Decoder{dec: jsontext.NewDecoder(bytes.NewReader(data), json.DefaultOptionsV1())}
}

// UseNumber makes Token return a number as a json.Number rather than a
// float64.
func (d *Decoder) UseNumber() { d.useNumber = true }

// Token returns the next token: a json.Delim, a bool, a string, a float64
// or a json.Number, or nil for null; io.EOF at the end of the input.
func (d *Decoder) Token() (json.Token, error) {
	if d.err != nil {
		return nil, d.err
	}
	tok, err := d.dec.ReadToken()
	if err != nil {
		// The input ends inside a token, or after a prefix of a value
		// that nothing but separators follow, which is the end of the
		// stream as encoding/json reports it.
		if errors.Is(err, io.ErrUnexpectedEOF) {
			if len(bytes.Trim(d.dec.UnreadBuffer(), " \r\n\t,:")) == 0 {
				d.hadEOF = true
				return nil, io.EOF
			}
			return nil, io.ErrUnexpectedEOF
		}
		return nil, syntaxError(err)
	}
	d.hadPeeked, d.hadEOF = false, false
	switch k := tok.Kind(); k {
	case 'n':
		return nil, nil
	case 'f':
		return false, nil
	case 't':
		return true, nil
	case '"':
		return tok.String(), nil
	case '0':
		if d.useNumber {
			return json.Number(tok.String()), nil
		}
		v, err := tok.Float()
		if err != nil {
			return nil, &json.UnmarshalTypeError{Value: "number " + tok.String(), Type: reflect.TypeFor[float64](), Offset: d.InputOffset()}
		}
		return v, nil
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
		trailing := bytes.TrimLeft(unread, " \n\r\t")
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

// syntaxReplacer words a syntax error as encoding/json words it.
var syntaxReplacer = strings.NewReplacer(
	"object name", "object key",
	"at start of value", "looking for beginning of value",
	"at start of string", "looking for beginning of object key string",
	"after object value", "after object key:value pair",
	"in number", "in numeric literal",
)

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
	return errors.New(syntaxReplacer.Replace(msg))
}

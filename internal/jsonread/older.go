//go:build !go1.27 || !goexperiment.jsonv2

package jsonread

import (
	"bytes"
	"encoding/json"
)

// Before Go 1.27, or with the jsonv2 experiment off, this package does not
// read over encoding/json/jsontext: jsontext is built only under that
// experiment, and the reading it is held to is Go 1.27's. encoding/json
// itself is then what this package reads as.

// A Decoder reads JSON tokens from a byte slice.
type Decoder struct{ *json.Decoder }

// NewDecoder returns a decoder of data, which gives a number as it is
// written.
func NewDecoder(data []byte) *Decoder {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	return &Decoder{dec}
}

// Decode reads the next value whole into raw.
func (d *Decoder) Decode(raw *json.RawMessage) error { return d.Decoder.Decode(raw) }

// Unmarshal reads data into the value v points to.
func Unmarshal(data []byte, v any) error { return json.Unmarshal(data, v) }

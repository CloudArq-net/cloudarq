//go:build !go1.27 || !goexperiment.jsonv2

package jsonreadtest

// OverJSONText says whether jsonread reads over encoding/json/jsontext in
// this build, or as encoding/json itself does, whose words for a fault and
// whose cost are its own.
const OverJSONText = false

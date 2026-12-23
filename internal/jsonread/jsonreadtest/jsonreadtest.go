// Package jsonreadtest holds the types a package reads with
// jsonread.Unmarshal to what jsonread reads, in that package's own tests.
package jsonreadtest

import (
	"encoding/json"
	"reflect"
	"testing"
)

// OfKindsRead fails t unless each of types, and every type it reaches
// through a pointer, a slice or an exported field json does not skip, is
// a struct, a pointer, a slice, a string, a boolean or an int, embeds no
// field, and has no method encoding/json would call in place of its
// kind's reading; json.RawMessage, whose UnmarshalJSON jsonread calls
// too, is the one such type allowed.
func OfKindsRead(t testing.TB, types ...reflect.Type) {
	t.Helper()
	unmarshalers := []reflect.Type{reflect.TypeFor[json.Unmarshaler](), reflect.TypeFor[interface{ UnmarshalText([]byte) error }]()}
	raw := reflect.TypeFor[json.RawMessage]()
	seen := map[reflect.Type]bool{}
	var check func(reflect.Type)
	check = func(ty reflect.Type) {
		if seen[ty] {
			return
		}
		seen[ty] = true
		for _, u := range unmarshalers {
			if ty != raw && (ty.Implements(u) || reflect.PointerTo(ty).Implements(u)) {
				t.Fatalf("%v has a method encoding/json calls to read it", ty)
			}
		}
		switch ty.Kind() {
		case reflect.Pointer, reflect.Slice:
			if ty != raw {
				check(ty.Elem())
			}
		case reflect.Struct:
			for i := range ty.NumField() {
				if f := ty.Field(i); f.IsExported() && f.Tag.Get("json") != "-" {
					if f.Anonymous {
						t.Fatalf("%v embeds %v", ty, f.Type)
					}
					check(f.Type)
				}
			}
		case reflect.String, reflect.Bool, reflect.Int:
		default:
			t.Fatalf("%v is of a kind jsonread does not read", ty)
		}
	}
	for _, ty := range types {
		check(ty)
	}
}

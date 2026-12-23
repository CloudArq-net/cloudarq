package report

import (
	"bytes"
	"errors"
	"math/bits"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/jsonread"
	"github.com/CloudArq-net/cloudarq/internal/parse/casefold"
)

// folded refuses an AWS bundle that holds, in an object ReadBundle reads, a
// member written twice, or a member the decoder reads as one it names
// (collected) though it is not written so. Every other member is not read,
// whatever a newer collector writes; but the decoder merges two members of
// one name, the first read where the second does not write over it, and
// reads a member as a field when Unicode's simple folding makes their names
// one, the long s and the Kelvin sign taken for ASCII letters: a role's
// name, its trust policy, the account, read from a member cloudarq-collect
// aws does not write. The refusal names it, as the Entra reader's does.
//
// The case rule is the decoder's own and no wider: a member spelt with ß,
// ﬆ or İ for ss, st or i is one the decoder does not read, and the walk
// passes it as it passes any member it does not know. Names are compared
// as they decode, so two spellings that decode to the same text, two
// different invalid UTF-8 or lone-surrogate spellings both read as "x�",
// are refused as a member written twice, though the decoder accepts them.
//
// It is called on a bundle the decoder has read, but holds without it, and
// never loops: in every object and list it steps through it refuses a value
// missing, a member with no name or no colon, members or items with no
// comma between them or a comma before the close, a name with an escape
// JSON does not have, and a string, an object or a list left open. It does
// not check what a value it steps over holds, a literal's spelling or which
// bracket closes what: the decoder refuses those.
func folded(raw []byte) error {
	return foldedAs(raw, reflect.TypeFor[collected]())
}

// foldedAs checks the value raw, which the decoder reads into a t, and every
// value the decoder reads within it.
func foldedAs(raw []byte, t reflect.Type) error {
	return walker{knowns: map[reflect.Type]*known{}}.walk(raw, t)
}

// walker walks one bundle, holding what it knows of each struct it meets,
// made once in the walk.
type walker struct {
	knowns map[reflect.Type]*known
}

// walk checks raw, read into t. It goes through an object's members in
// order, each value a slice of raw, and into the members the reader names
// alone, so that a member it does not know, however large, is stepped over
// and never copied; what it keeps of an object is a key of each member's
// name's hash, not the name, and of where it is nothing: a
// refusal is placed as it returns. A value of another kind than t is not
// its to refuse: the decoder refuses it.
func (k walker) walk(raw []byte, t reflect.Type) error {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.Slice:
		s := scan{raw: raw}
		if !s.opens('[') {
			return nil
		}
		for i := 0; ; i++ {
			if more, err := s.more(']', i == 0); err != nil || !more {
				return err
			}
			item, err := s.value()
			if err != nil {
				return err
			}
			if err := k.walk(item, t.Elem()); err != nil {
				return stepOut(err, "", i)
			}
		}
	case reflect.Struct:
		return k.object(raw, k.knownOf(t))
	}
	return nil
}

// eachMember calls each with every member of the object raw opens, in order,
// its name as written with its quotes; it reports whether raw opens one.
func eachMember(raw []byte, each func(written, value []byte) error) (bool, error) {
	s := scan{raw: raw}
	if !s.opens('{') {
		return false, nil
	}
	for first := true; ; first = false {
		if more, err := s.more('}', first); err != nil || !more {
			return true, err
		}
		written, value, err := s.member()
		if err != nil {
			return true, err
		}
		if err := each(written, value); err != nil {
			return true, err
		}
	}
}

// object checks an object of the struct of: first that it names each member
// once, then, member by member in order, that one it does not know is read
// by the decoder as none it knows, and each it knows. It goes through the
// members once for both, each name decoded once, and keeps of each member
// only a key of its name's hash and its place; what it finds of a member is
// said once it knows that no member is written twice, which is said first.
func (k walker) object(raw []byte, of *known) error {
	n := 0
	opened, err := eachMember(raw, func(_, _ []byte) error {
		n++
		return nil
	})
	if !opened || err != nil {
		return err
	}
	var keys []int
	place := bits.Len(uint(n))
	if n > 1 {
		keys = make([]int, 0, n)
	}
	var found error
	_, err = eachMember(raw, func(written, value []byte) error {
		var hash uint64
		name, look := written[1:len(written)-1], true
		if readAsWritten(written) {
			hash = nameHash(name)
		} else {
			decoded, err := decode(written)
			if err != nil {
				return err
			}
			// A name longer than the longest name known spelt wholly
			// in runes of utf8.UTFMax bytes is none known and folds
			// to none, and is not copied to be looked at.
			hash, look = nameHash(decoded), len(decoded) <= utf8.UTFMax*of.longest
			if look {
				name = []byte(decoded)
			}
		}
		if n > 1 {
			keys = append(keys, int(hash<<place|uint64(len(keys))))
		}
		if found == nil && look {
			found = k.member(name, value, of)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := writtenOnceEach(raw, keys, place); err != nil {
		return err
	}
	return found
}

// member checks one member of an object of the struct of, named name, its
// value value.
func (k walker) member(name, value []byte, of *known) error {
	if f, ok := of.fields[string(name)]; ok {
		return stepOut(k.walk(value, f.typ), f.name, 0)
	}
	for _, known := range of.names {
		if casefold.SimpleFoldsTo(name, known) {
			return &refusedAt{said: "holds the member " + strconv.QuoteToASCII(string(name)) + ", which differs from " + strconv.QuoteToASCII(known) + " only by case"}
		}
	}
	return nil
}

// writtenOnceEach refuses an object that writes a member twice, naming the
// first written again. Its keys are one for each member, in order: the hash
// of its name above the place bits, its place among the members below. It
// sorts them, and only members whose hashes meet are looked at again, so
// that a collision of hashes is never taken for a name written twice: one
// written as the first of its hash was is that name again, and any other is
// decoded again and compared by its name.
func writtenOnceEach(raw []byte, keys []int, place int) error {
	slices.Sort(keys)
	again := keys[:0]
	for i := 0; i < len(keys); {
		j := i + 1
		for j < len(keys) && keys[j]>>place == keys[i]>>place {
			j++
		}
		if j-i > 1 {
			for _, key := range keys[i:j] {
				again = append(again, key)
			}
		}
		i = j
	}
	if len(again) == 0 {
		return nil
	}
	eval.Sort(again, func(a, b int) int { return a&(1<<place-1) - b&(1<<place-1) })
	type first struct {
		written []byte
		seen    bool
	}
	firsts := map[int]*first{}
	seen := map[string]bool{}
	at := 0
	_, err := eachMember(raw, func(written, _ []byte) error {
		if len(again) == 0 || again[0]&(1<<place-1) != at {
			at++
			return nil
		}
		hash := again[0] >> place
		again, at = again[1:], at+1
		f := firsts[hash]
		if f == nil {
			firsts[hash] = &first{written: written}
			return nil
		}
		if bytes.Equal(written, f.written) {
			return twice(nameString(written))
		}
		if !f.seen {
			seen[nameString(f.written)], f.seen = true, true
		}
		name := nameString(written)
		if seen[name] {
			return twice(name)
		}
		seen[name] = true
		return nil
	})
	return err
}

// twice is the refusal of an object that writes the member name twice.
func twice(name string) error {
	return &refusedAt{said: "holds the member " + strconv.QuoteToASCII(name) + " twice, and which of the two is meant is not known"}
}

// nameHash is the FNV-1a hash of a member's name: the same in every run, as
// a pure package's must be, and never the last word, since names whose
// hashes meet are compared as they are.
func nameHash[S ~string | ~[]byte](name S) uint64 {
	h := uint64(14695981039346656037)
	for i := 0; i < len(name); i++ {
		h = (h ^ uint64(name[i])) * 1099511628211
	}
	return h
}

// nameString is a member's name, written with its quotes, as encoding/json
// reads it.
func nameString(written []byte) string {
	if readAsWritten(written) {
		return string(written[1 : len(written)-1])
	}
	name, _ := decode(written)
	return name
}

// readAsWritten reports whether a member's name, written with its quotes,
// holds no escape and no byte past ASCII.
func readAsWritten(written []byte) bool {
	inner := written[1 : len(written)-1]
	return bytes.IndexByte(inner, '\\') < 0 && !slices.ContainsFunc(inner, func(b byte) bool { return b >= utf8.RuneSelf })
}

// decode is what encoding/json decodes a member's name, written with its
// quotes, to.
func decode(written []byte) (string, error) {
	var name string
	if err := jsonread.Unmarshal(written, &name); err != nil {
		return "", errors.New("the bundle names a member " + strconv.QuoteToASCII(string(written)) + ", whose escape JSON does not have" + ", so this bundle is not as cloudarq-collect wrote it")
	}
	return name, nil
}

// refusedAt is the walk's refusal of what it found in an object, said of the
// object's place in the bundle, which is spelt step by step as the walk
// returns through the objects and lists the object is in.
type refusedAt struct {
	at, said string
}

func (p *refusedAt) Error() string {
	at := strings.TrimPrefix(p.at, ".")
	if at == "" {
		at = "top level"
	}
	return "the bundle's " + at + " " + p.said + ", so this bundle is not as cloudarq-collect wrote it"
}

// stepOut is err, when it is a refusedAt, placed one step further from the
// top level: in the member name, or in the item index when name is "".
func stepOut(err error, name string, index int) error {
	if p, ok := err.(*refusedAt); ok && name != "" {
		p.at = "." + name + p.at
	} else if ok {
		p.at = "[" + strconv.Itoa(index) + "]" + p.at
	}
	return err
}

// known is what the walk knows of a struct the decoder reads into: each
// field by the name the decoder reads it by, its tag cut at the first comma
// and none when tagged "-", and those names in the order of the fields, the
// order in which the decoder matches a name that is not written alike, and
// the length of the longest.
type known struct {
	fields  map[string]field
	names   []string
	longest int
}

// field is one field of a known struct: its JSON name and its type.
type field struct {
	name string
	typ  reflect.Type
}

// knownOf is the known of the struct t, made once in the walk.
func (k walker) knownOf(t reflect.Type) *known {
	if of, ok := k.knowns[t]; ok {
		return of
	}
	of := &known{fields: map[string]field{}}
	for i := range t.NumField() {
		if name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ","); name != "-" {
			of.fields[name] = field{name: name, typ: t.Field(i).Type}
			of.names = append(of.names, name)
			of.longest = max(of.longest, len(name))
		}
	}
	k.knowns[t] = of
	return of
}

// scan steps through one JSON value, handing out the members or items of
// the object or list it opens as slices of it.
type scan struct {
	raw []byte
	at  int
}

// space skips white space.
func (s *scan) space() {
	for s.at < len(s.raw) && (s.raw[s.at] == ' ' || s.raw[s.at] == '\t' || s.raw[s.at] == '\n' || s.raw[s.at] == '\r') {
		s.at++
	}
}

// opens reports whether the value opens with open, and steps past it.
func (s *scan) opens(open byte) bool {
	s.space()
	if s.at < len(s.raw) && s.raw[s.at] == open {
		s.at++
		return true
	}
	return false
}

// more reports whether a member or an item follows, stepping past the
// comma before it, or past close when none does. After the first it
// requires the comma, and a close never follows one; the object or list
// left open is a refusal.
func (s *scan) more(close byte, first bool) (bool, error) {
	s.space()
	switch {
	case s.at >= len(s.raw):
		return false, s.unread()
	case s.raw[s.at] == close:
		s.at++
		return false, nil
	case first:
		return true, nil
	case s.raw[s.at] != ',':
		return false, s.unread()
	}
	s.at++
	s.space()
	if s.at >= len(s.raw) || s.raw[s.at] == close {
		return false, s.unread()
	}
	return true, nil
}

// member is the next member's name, as written with its quotes, and its
// value.
func (s *scan) member() (name, value []byte, err error) {
	if name, err = s.value(); err != nil {
		return nil, nil, err
	}
	s.space()
	if len(name) < 2 || name[0] != '"' || name[len(name)-1] != '"' || s.at >= len(s.raw) || s.raw[s.at] != ':' {
		return nil, nil, s.unread()
	}
	s.at++
	value, err = s.value()
	return name, value, err
}

// value is the next value, as written, and steps past it: a string to its
// closing quote, an object or a list to the bracket that closes it, and
// anything else to the comma, colon, bracket or space that ends it. No
// value there, or one left open, is a refusal.
func (s *scan) value() ([]byte, error) {
	s.space()
	start, depth := s.at, 0
	for ; s.at < len(s.raw); s.at++ {
		switch s.raw[s.at] {
		case '"':
			for s.at++; s.at < len(s.raw) && s.raw[s.at] != '"'; s.at++ {
				if s.raw[s.at] == '\\' {
					s.at++
				}
			}
		case '{', '[':
			depth++
			continue
		case '}', ']':
			if depth == 0 {
				return s.ended(start)
			}
			depth--
		case ',', ':', ' ', '\t', '\n', '\r':
			if depth == 0 {
				return s.ended(start)
			}
			continue
		default:
			continue
		}
		// A string, an object or a list has closed: the value ends
		// there when it is the outermost.
		if depth == 0 {
			s.at++
			return s.ended(start)
		}
	}
	if depth > 0 {
		return nil, s.unread()
	}
	return s.ended(start)
}

// ended is the value from start to where the scan stands, or a refusal
// when there is none.
func (s *scan) ended(start int) ([]byte, error) {
	if s.at <= start || s.at > len(s.raw) {
		return nil, s.unread()
	}
	return s.raw[start:s.at], nil
}

// unread is the refusal of JSON the walk cannot step through.
func (s *scan) unread() error {
	return errors.New("this file is not a CloudArq bundle: it holds no JSON value where byte " + strconv.Itoa(s.at) + " of one of its objects or lists stands; give the engine the file cloudarq-collect aws writes")
}

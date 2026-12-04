package report

import (
	"encoding/json"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// web/engine/answer.ts types the answer the WebAssembly engine writes, for
// the explorer and any other caller, by the names this package writes it
// under. A member written here and not typed there is one a caller of the
// typed answer cannot read without a cast, and no type checker reports it,
// since the check runs on TypeScript alone. So the members of Answer whose
// values are JSON's own, a number, a string, a boolean or a list of
// strings, are read from the Go type, and each must be typed in answer.ts's
// Answer under its JSON name, optional exactly where the engine leaves it
// out when empty, and as the type its value is. Members whose values are
// objects or lists of objects of the engine's own are not compared, and
// answer.ts's Answer does not type all of them: of what the engine writes
// for an AWS answer, headline, rings, beside, refused, nobody,
// declarations and bounds are not in it.

// answerTS is answer.ts as the repository holds it.
const answerTS = "../../web/engine/answer.ts"

// tsMember is one member of a TypeScript interface as answer.ts declares
// it: its name, whether it is optional, and its type as written.
type tsMember struct {
	optional bool
	typ      string
}

// interfaceMembers reads the members answer.ts declares in the exported
// interface name, one a line, indented by one tab, as `name: type;` or
// `name?: type;`. Comment lines, which begin with /** or *, declare none.
func interfaceMembers(t *testing.T, source, name string) map[string]tsMember {
	t.Helper()
	head := "\nexport interface " + name + " {\n"
	start := strings.Index(source, head)
	if start < 0 {
		t.Fatalf("%s declares no interface %s", answerTS, name)
	}
	body := source[start+len(head):]
	end := strings.Index(body, "\n}\n")
	if end < 0 {
		t.Fatalf("%s: interface %s does not end on a line of its own", answerTS, name)
	}
	member := regexp.MustCompile(`^\t([A-Za-z_][A-Za-z0-9_]*)(\?)?: ([^;]+);$`)
	out := map[string]tsMember{}
	for _, line := range strings.Split(body[:end], "\n") {
		if m := member.FindStringSubmatch(line); m != nil {
			out[m[1]] = tsMember{optional: m[2] == "?", typ: m[3]}
		}
	}
	if len(out) == 0 {
		t.Fatalf("%s: interface %s declares no member this test reads", answerTS, name)
	}
	return out
}

// jsonOwnType is the TypeScript type of a Go value whose JSON is JSON's own,
// and false for any other.
func jsonOwnType(typ reflect.Type) (string, bool) {
	switch typ.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64,
		reflect.Float32, reflect.Float64:
		return "number", true
	case reflect.String:
		return "string", true
	case reflect.Bool:
		return "boolean", true
	case reflect.Slice:
		if typ.Elem().Kind() == reflect.String {
			return "string[]", true
		}
	}
	return "", false
}

func TestTheWebAnswerTypesEveryPlainMemberOfAnswer(t *testing.T) {
	source, err := os.ReadFile(answerTS)
	if err != nil {
		t.Fatal(err)
	}
	typed := interfaceMembers(t, string(source), "Answer")
	answer := reflect.TypeFor[Answer]()
	compared := 0
	for i := range answer.NumField() {
		field := answer.Field(i)
		tag, ok := field.Tag.Lookup("json")
		if !field.IsExported() || !ok || tag == "-" {
			continue
		}
		want, plain := jsonOwnType(field.Type)
		if !plain {
			continue
		}
		name, options, _ := strings.Cut(tag, ",")
		optional := strings.Contains(","+options+",", ",omitempty,")
		compared++
		mark := ""
		if optional {
			mark = "?"
		}
		got, declared := typed[name]
		switch {
		case !declared:
			t.Errorf("answer.ts's Answer does not type %s, which the engine writes from Answer.%s: want %s%s: %s;", name, field.Name, name, mark, want)
		case got.optional != optional || got.typ != want:
			gotMark := ""
			if got.optional {
				gotMark = "?"
			}
			t.Errorf("answer.ts's Answer types %s%s: %s; Answer.%s is written as %s%s: %s;", name, gotMark, got.typ, field.Name, name, mark, want)
		}
	}
	if compared == 0 {
		t.Fatal("Answer has no member whose value is JSON's own, so nothing was compared")
	}
}

// The remarks are such a member, and the WebAssembly engine writes them:
// AppendAdmits, the entry it answers admits through, remarks on the owner
// a GitHub grant is pinned to by name, as a list of strings.
func TestTheWebAssemblyEngineWritesRemarks(t *testing.T) {
	policy := []byte(`{"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
  "Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},
  "Action": "sts:AssumeRoleWithWebIdentity",
  "Condition": {"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"},
    "StringLike": {"token.actions.githubusercontent.com:sub": "repo:acme/app:*"}}}]}`)
	var members map[string]json.RawMessage
	if err := json.Unmarshal(AppendAdmits(nil, policy), &members); err != nil {
		t.Fatal(err)
	}
	var remarks []string
	if err := json.Unmarshal(members["remarks"], &remarks); err != nil {
		t.Fatalf("remarks is %s, not a list of strings: %v", members["remarks"], err)
	}
	if want := []string{"github:acme: its name may pass to another owner."}; !reflect.DeepEqual(remarks, want) {
		t.Errorf("remarks = %q, want %q", remarks, want)
	}
}

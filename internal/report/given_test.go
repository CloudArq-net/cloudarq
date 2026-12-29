package report

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// givenDir holds what a person pastes first that is not a bare trust
// policy, and the policy several of them wrap (policy.json).
const givenDir = "../../testdata/given"

// GivenCase is one input of givenDir and what the engine must say of it:
// the words that name what was unwrapped, or the words that name what the
// input is instead of a trust policy. The command's own tests read the
// same files (cmd/cloudarq/given_test.go).
type givenCase struct {
	file      string
	unwrapped string // the answer reads the wrapped policy and says this
	refused   string // the answer reads no policy and says this
}

var givenCases = []givenCase{
	{file: "01-get-role.json", unwrapped: "read from Role.AssumeRolePolicyDocument in the output of aws iam get-role"},
	{file: "02-get-role-url-encoded.json", unwrapped: "was URL-encoded"},
	{file: "03-list-roles-one.json", unwrapped: `Roles[0].AssumeRolePolicyDocument (role "lambda-worker") in the output of aws iam list-roles`},
	{file: "04-url-encoded.txt", unwrapped: "was URL-encoded"},
	{file: "05-list-roles-several.json", refused: `aws iam list-roles, with 2 roles: "lambda-worker", "deploy"`},
	{file: "06-get-policy-version.json", refused: "aws iam get-policy-version: a permissions policy. It says what the role can do, not who can get in."},
	{file: "07-get-role-policy.json", refused: "aws iam get-role-policy: a permissions policy"},
	{file: "08-collector-bundle.json", refused: "a bundle cloudarq-collect wrote"},
	{file: "09-terraform.tf", refused: "This is Terraform"},
	{file: "10-cloudformation.yaml", refused: "This is a CloudFormation template"},
	{file: "11-cloudformation.json", refused: "This is a CloudFormation template"},
	{file: "12-yaml.yaml", refused: "This looks like YAML"},
	{file: "13-not-a-policy.json", refused: `no Statement member, so it is not an IAM trust policy; its top-level members are "name", "enabled"`},
	{file: "14-version-only.json", refused: `no Statement member, so it is not an IAM trust policy; its top-level members are "Version"`},
	{file: "15-empty-object.json", refused: "no Statement member, so it is not an IAM trust policy; it writes no member at all"},
	{file: "16-two-policies.json", refused: "This is more than one JSON value, one after another. A trust policy is one JSON object alone, so none of them is read."},
	{file: "17-get-role-and-more.json", refused: "This is a JSON object with more text after it. A trust policy is one JSON object alone, so none of it is read."},
	{file: "18-role-twice.json", refused: `This writes "Role" twice, each of which can hold a trust policy, so which one is meant is not known, and none is read.`},
	{file: "19-role-beside-a-policy.json", refused: `This writes "Role" and "AssumeRolePolicyDocument", each of which can hold a trust policy, so which one is meant is not known, and none is read.`},
	{file: "20-role-policy-twice.json", refused: `This is a role from aws iam get-role, but it writes "AssumeRolePolicyDocument" twice, so which is the role's trust policy is not known, and none is read.`},
	{file: "21-roles-twice.json", refused: `This writes "Roles" twice, each of which can hold a trust policy, so which one is meant is not known, and none is read.`},
	{file: "22-list-roles-policy-twice.json", refused: `This is the output of aws iam list-roles, but its one role writes "AssumeRolePolicyDocument" twice, so which is the role's trust policy is not known, and none is read.`},
	{file: "23-url-encoded-two-policies.txt", refused: "This is more than one JSON value, one after another."},
	{file: "24-url-encoded-version-only.txt", refused: `no Statement member, so it is not an IAM trust policy; its top-level members are "Version"`},
	{file: "25-url-encoded-not-a-policy.txt", refused: `no Statement member, so it is not an IAM trust policy; its top-level members are "name", "enabled"`},
	{file: "26-get-role-no-statement.json", refused: `Role.AssumeRolePolicyDocument, in the output of aws iam get-role, has no Statement member, so it is not an IAM trust policy; its top-level members are "Version", "Foo".`},
	{file: "27-get-role-version-only.json", refused: `Role.AssumeRolePolicyDocument, in the output of aws iam get-role, has no Statement member, so it is not an IAM trust policy; its top-level members are "Version".`},
	{file: "28-get-role-in-get-role.json", refused: `Role.AssumeRolePolicyDocument, in the output of aws iam get-role, has no Statement member, so it is not an IAM trust policy; its top-level members are "Role".`},
	{file: "29-get-role-string-no-statement.json", refused: `Role.AssumeRolePolicyDocument, in the output of aws iam get-role, has no Statement member, so it is not an IAM trust policy; its top-level members are "Version", "Foo".`},
	{file: "30-get-role-url-encoded-no-statement.json", refused: `Role.AssumeRolePolicyDocument, in the output of aws iam get-role, has no Statement member, so it is not an IAM trust policy; its top-level members are "Version", "Foo".`},
	{file: "31-list-roles-one-no-statement.json", refused: `Roles[0].AssumeRolePolicyDocument (role "r"), in the output of aws iam list-roles, has no Statement member, so it is not an IAM trust policy; its top-level members are "Version", "Foo".`},
	{file: "32-get-role-string-two-policies.json", refused: "Role.AssumeRolePolicyDocument, in the output of aws iam get-role, is more than one JSON value, one after another. A trust policy is one JSON object alone, so none of them is read."},
	{file: "33-get-role-url-encoded-two-policies.json", refused: "Role.AssumeRolePolicyDocument, in the output of aws iam get-role, is more than one JSON value, one after another. A trust policy is one JSON object alone, so none of them is read."},
	{file: "34-role-in-two-cases.json", refused: `This writes "Role" and "role", each of which can hold a trust policy, so which one is meant is not known, and none is read.`},
	{file: "35-role-policy-in-two-cases.json", refused: `This is a role from aws iam get-role, but it writes "AssumeRolePolicyDocument" and "assumeRolePolicyDocument", so which is the role's trust policy is not known, and none is read.`},
	{file: "36-url-encoded-then-json.txt", refused: `This begins as a URL-encoded policy does, with %7B, but is not URL-encoded throughout: the '"' at byte 3 is written as it is, where URL encoding writes an escape. It is not decoded, and none of it is read.`},
	{file: "37-s3-bucket-policy.json", refused: "This is the shape aws s3api get-bucket-policy, aws kms get-key-policy and aws lambda get-policy print: a resource policy, written as text in its Policy member. It says who can use a bucket, a key or a function, not who can assume a role."},
	{file: "38-kms-key-policy.json", refused: "This is the shape aws s3api get-bucket-policy, aws kms get-key-policy and aws lambda get-policy print: a resource policy, written as text in its Policy member."},
	{file: "40-permissions-policy.json", refused: "This is a permissions policy. It says what the role can do, not who can get in. Paste the output of aws iam get-role --role-name <name> instead."},
	{file: "41-permissions-policy-one-statement.json", refused: "This is a permissions policy. It says what the role can do, not who can get in. Paste the output of aws iam get-role --role-name <name> instead."},
	{file: "42-url-encoded-permissions-policy.txt", refused: "This is a permissions policy. It says what the role can do, not who can get in. Paste the output of aws iam get-role --role-name <name> instead."},
}

func readGiven(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(givenDir, name))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// answerMap is an answer's JSON as a map, as a page reads it.
func answerMap(t *testing.T, answer []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(answer, &m); err != nil {
		t.Fatalf("the answer is not JSON: %v", err)
	}
	return m
}

// A trust policy given inside the output of the AWS CLI, or URL-encoded,
// is answered as the policy itself, by the path the WebAssembly engine
// takes (AppendAdmits), and the answer says what was taken off: the
// answer is the bare policy's, with that one member more. Read as a
// policy, the wrapper's members would each be a statement that admits
// anyone, and the URL-encoded policy would be refused in the JSON
// reader's words.
func TestAPolicyGivenInsideAWrapperIsAnsweredAsThePolicy(t *testing.T) {
	bare := answerMap(t, AppendAdmits(nil, readGiven(t, "policy.json")))
	for _, c := range givenCases {
		if c.unwrapped == "" {
			continue
		}
		t.Run(c.file, func(t *testing.T) {
			got := answerMap(t, AppendAdmits(nil, readGiven(t, c.file)))
			said, _ := got["unwrapped"].(string)
			if !strings.Contains(said, c.unwrapped) {
				t.Fatalf("unwrapped is %q, want it to say %q; error %q", said, c.unwrapped, got["error"])
			}
			// Who can get in is the bare policy's: the headline, the rings,
			// the lines beside them, the bounds and each grant's sentence.
			for _, member := range []string{"headline", "rings", "beside", "bounds"} {
				if !reflect.DeepEqual(got[member], bare[member]) {
					t.Errorf("%s is not the bare policy's:\n got %v\nwant %v", member, got[member], bare[member])
				}
			}
			grants, _ := got["grants"].([]any)
			want, _ := bare["grants"].([]any)
			if len(grants) != len(want) {
				t.Fatalf("%d grants, want %d", len(grants), len(want))
			}
			for i := range grants {
				g, w := grants[i].(map[string]any), want[i].(map[string]any)
				if g["sentence"] != w["sentence"] {
					t.Errorf("grant %d says %q, want %q", i+1, g["sentence"], w["sentence"])
				}
			}
		})
	}
}

// A policy is named a permissions policy only where every statement is one:
// it names a resource, no principal, and nothing else IAM does not define.
// Any other is read as the trust policy it may be meant for, and lets in
// whom it does.
func TestAPolicyThatMayBeATrustPolicyIsRead(t *testing.T) {
	const permissions = `{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}`
	for name, statements := range map[string]string{
		"a principal beside a resource":                 `[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole","Resource":"*"}]`,
		"no principal and no resource":                  `[{"Effect":"Allow","Action":"sts:AssumeRole"}]`,
		"one of two names a principal":                  `[` + permissions + `,{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]`,
		"one of two names those let in by NotPrincipal": `[` + permissions + `,{"Effect":"Allow","NotPrincipal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"sts:AssumeRole"}]`,
		"one of two names no resource":                  `[` + permissions + `,{"Effect":"Allow","Action":"sts:AssumeRole"}]`,
		"a principal misspelled":                        `[{"Effect":"Allow","Principle":{"AWS":"*"},"Action":"sts:AssumeRole","Resource":"*"}]`,
		"a principal in lower case":                     `[{"Effect":"Allow","principal":{"AWS":"*"},"Action":"sts:AssumeRole","Resource":"*"}]`,
		"the statements written twice":                  `[` + permissions + `],"Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]`,
		"the trust statements first of the two":         `[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}],"Statement":[` + permissions + `]`,
		"a principal beside the statement":              `[` + permissions + `],"Principal":{"AWS":"*"}`,
		"a NotPrincipal beside the statement":           `[` + permissions + `],"NotPrincipal":{"AWS":"*"}`,
		"no statement in the list":                      `[]`,
		"a statement that is no object":                 `[` + permissions + `,"s3"]`,
	} {
		a := AnswerOf([]byte(`{"Version":"2012-10-17","Statement":` + statements + `}`))
		if strings.Contains(a.Error, "permissions policy") {
			t.Errorf("%s: named a permissions policy, and no grant of it is read", name)
		}
	}
}

// A permissions policy that holds what the policy reader refuses, a byte
// that is not UTF-8 here, is refused in the reader's words, which say where
// it is, and not named as one.
func TestAPermissionsPolicyTheReaderRefusesIsRefusedInItsWords(t *testing.T) {
	policy := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::acme` + "\xff" + `"}]}`
	_, err := readPolicy([]byte(policy))
	if err == nil {
		t.Fatal("the reader takes the policy, so this is not the case it says it is")
	}
	if a := AnswerOf([]byte(policy)); a.Error != err.Error() {
		t.Errorf("refused as %q, want the reader's own %q", a.Error, err)
	}
}

// A policy the AWS CLI prints as an object inside its output is read where
// it stands: its statement is located at the lines the reader sees, and
// the document is the text given, as long and as many lines.
func TestAPolicyInsideGetRoleIsLocatedWhereItIsWritten(t *testing.T) {
	raw := readGiven(t, "01-get-role.json")
	a := AnswerOf(raw)
	if a.Error != "" || a.Document == nil || len(a.Document.Statements) != 1 {
		t.Fatalf("not read: %q", a.Error)
	}
	s := a.Document.Statements[0]
	if s.FirstLine != 11 || s.LastLine != 17 {
		t.Errorf("the statement is at lines %d-%d, want 11-17, where 01-get-role.json writes it", s.FirstLine, s.LastLine)
	}
	if string(raw[s.Offset:s.Offset+s.Length]) == "" || raw[s.Offset] != '{' || raw[s.Offset+s.Length-1] != '}' {
		t.Errorf("the statement's bytes are %q", raw[s.Offset:s.Offset+s.Length])
	}
	if a.Document.Bytes != len(raw) || a.Document.SHA256 != digest(raw) {
		t.Errorf("the document is %d bytes, digest %s; want the text given, %d bytes, digest %s", a.Document.Bytes, a.Document.SHA256, len(raw), digest(raw))
	}
}

// A document that is not one trust policy is named, with what to paste
// instead, and gets no headline, no ring and no grant: no verdict about
// who can get in, in the answer and in the explanation of a token. Read
// as a policy, the JSON ones would say anyone could assume the role, an
// object that writes no Statement that who can is not known, and text
// after the first JSON value would be refused in the JSON reader's words,
// or not read at all beside a wrapper the first value is.
func TestADocumentThatIsNoTrustPolicyGetsNoVerdict(t *testing.T) {
	token := []byte(`{"iss":"https://token.actions.githubusercontent.com","aud":"sts.amazonaws.com","sub":"repo:acme/infra:ref:refs/heads/main"}`)
	for _, c := range givenCases {
		if c.refused == "" {
			continue
		}
		t.Run(c.file, func(t *testing.T) {
			raw := readGiven(t, c.file)
			got := answerMap(t, AppendAdmits(nil, raw))
			said, _ := got["error"].(string)
			if !strings.Contains(said, c.refused) {
				t.Errorf("error is %q, want it to say %q", said, c.refused)
			}
			if !strings.Contains(said, "aws iam get-role --role-name <name>") {
				t.Errorf("error is %q, want it to say what to paste instead", said)
			}
			for _, parserWords := range []string{"after the document", "invalid character", "looking for beginning of value"} {
				if strings.Contains(said, parserWords) {
					t.Errorf("error is %q, in the JSON reader's words", said)
				}
			}
			for _, verdict := range []string{"headline", "rings", "beside", "document", "unwrapped"} {
				if _, ok := got[verdict]; ok {
					t.Errorf("the answer carries %q: %v", verdict, got[verdict])
				}
			}
			if grants, _ := got["grants"].([]any); len(grants) != 0 {
				t.Errorf("the answer carries %d grants", len(grants))
			}
			x := answerMap(t, ExplainFor(raw, token, nil))
			if said, _ := x["error"].(string); !strings.Contains(said, c.refused) {
				t.Errorf("the explanation's error is %q, want it to say %q", said, c.refused)
			}
			if _, ok := x["result"]; ok {
				t.Errorf("the explanation carries a result: %v", x["result"])
			}
		})
	}
}

// Only text that begins as a URL-encoded object does, with %7B, is
// decoded: a policy the AWS CLI prints as JSON text inside the role is
// read as written, so a %2A it holds in a value stays %2A and is not read
// as the * it would decode to. The answer is the bare policy's, and the
// policy with the value decoded is answered otherwise, so the two are
// told apart here.
func TestOnlyURLEncodedTextIsDecoded(t *testing.T) {
	policy := func(sub string) string {
		return `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"accounts.google.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"accounts.google.com:sub":"` + sub + `"}}}]}`
	}
	held, err := json.Marshal(map[string]any{"Role": map[string]string{"AssumeRolePolicyDocument": policy("%2A")}})
	if err != nil {
		t.Fatal(err)
	}
	got := answerMap(t, AppendAdmits(nil, held))
	if said, _ := got["unwrapped"].(string); !strings.Contains(said, "It was written as a string") || strings.Contains(said, "URL-encoded") {
		t.Fatalf("unwrapped is %q; error %q", said, got["error"])
	}
	bare := answerMap(t, AppendAdmits(nil, []byte(policy("%2A"))))
	decoded := answerMap(t, AppendAdmits(nil, []byte(policy("*"))))
	if reflect.DeepEqual(bare["grants"], decoded["grants"]) {
		t.Fatal("the policy answers alike with %2A and with *, so this test cannot tell decoded from not")
	}
	for _, member := range []string{"headline", "rings", "beside", "bounds", "grants"} {
		if !reflect.DeepEqual(got[member], bare[member]) {
			t.Errorf("%s is not the policy's as written:\n got %v\nwant %v", member, got[member], bare[member])
		}
	}
}

// Text is decoded only where it is URL-encoded throughout, as IAM encodes
// a policy: every byte but a letter, a digit, -, ., _ and ~ written as an
// escape. Text that begins %7B and holds a byte written as it is that the
// encoding escapes, a quote or a plus, or a % that starts no escape, is
// named, and none of it is read. Decoded, a raw + would be a plus sign to
// one encoder and a space to another.
func TestOnlyTextURLEncodedThroughoutIsDecoded(t *testing.T) {
	encoded := func(s string) string {
		out := ""
		for _, b := range []byte(s) {
			out += fmt.Sprintf("%%%02x", b)
		}
		return out
	}
	open := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"}]}`
	if said, _ := answerMap(t, AppendAdmits(nil, []byte(encoded(open))))["unwrapped"].(string); !strings.Contains(said, "was URL-encoded") {
		t.Fatalf("the policy URL-encoded throughout, in lower-case hex, is not decoded: unwrapped %q", said)
	}
	for _, c := range []struct{ raw, says string }{
		{"%7B%22Version%22%3A%222012-10-17%22%2C%22Statement%22%3A%5B%5D%2C%22Id%22%3A%22a+b%22%7D", "the '+' at byte 80 is written as it is, where URL encoding writes an escape"},
		{"  %7B%22Version%22%3A%222012-10-17%22%2C%22Statement%22%3A%5B%5D%7D%2", "the % at byte 67 starts no escape"},
		{encoded(`{"Version":"2012-10-17",`) + `"Statement":[]}`, "the '\"' at byte 72 is written as it is"},
	} {
		got := answerMap(t, AppendAdmits(nil, []byte(c.raw)))
		said, _ := got["error"].(string)
		if !strings.Contains(said, "This begins as a URL-encoded policy does, with %7B, but is not URL-encoded throughout: "+c.says) || !strings.Contains(said, "aws iam get-role --role-name <name>") {
			t.Errorf("%q: error is %q, want it to say %q and what to paste", c.raw, said, c.says)
		}
		for _, verdict := range []string{"headline", "rings", "document", "unwrapped"} {
			if _, ok := got[verdict]; ok {
				t.Errorf("%q: the answer carries %q", c.raw, verdict)
			}
		}
	}
}

// A policy taken off the output of aws iam get-role, or decoded, that the
// policy reader then refuses is refused in the reader's words after the
// words that say where it was written, which its offsets are counted in.
// The answer carries no unwrapped member: that says a policy was read.
func TestAPolicyTakenOffThenRefusedSaysWhereItWasWritten(t *testing.T) {
	policy := `{"Version":"2012-10-17","Statement":[],"Action":"` + "ﬅ" + `s:AssumeRole"}`
	asString, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	encoded := ""
	for _, b := range []byte(policy) {
		encoded += fmt.Sprintf("%%%02X", b)
	}
	token := []byte(`{"iss":"https://token.actions.githubusercontent.com","aud":"sts.amazonaws.com","sub":"repo:acme/infra:ref:refs/heads/main"}`)
	for _, c := range []struct{ name, raw, where, reader string }{
		{"in place", `{"Role":{"AssumeRolePolicyDocument":` + policy + `}}`, "Role.AssumeRolePolicyDocument, in the output of aws iam get-role, is not read.", "U+FB05 at byte 85 is a character AWS refuses"},
		{"as a string", `{"Role":{"AssumeRolePolicyDocument":` + string(asString) + `}}`, "Role.AssumeRolePolicyDocument, in the output of aws iam get-role, is not read. It was written as a string, and its lines are counted in that string.", "U+FB05 at byte 49 is a character AWS refuses"},
		{"URL-encoded", encoded, "The document was URL-encoded, as IAM's API returns a policy, and was decoded before it was read. Its lines are counted in the decoded policy.", "U+FB05 at byte 49 is a character AWS refuses"},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, got := range []map[string]any{answerMap(t, AppendAdmits(nil, []byte(c.raw))), answerMap(t, ExplainFor([]byte(c.raw), token, nil))} {
				said, _ := got["error"].(string)
				if !strings.HasPrefix(said, c.where) || !strings.Contains(said, c.reader) {
					t.Errorf("error is %q, want it to open %q and say %q", said, c.where, c.reader)
				}
				if _, ok := got["unwrapped"]; ok {
					t.Errorf("unwrapped is %q beside an error: no policy was read", got["unwrapped"])
				}
			}
		})
	}
}

// An edit's offsets index the text given, and the digest it names is of
// the text given with the edit made: inside the output of aws iam
// get-role, the output with the policy in it edited, as the document's
// digest is of the output. The policy made from a bundle that holds that
// text (AppendFixed) is the same text, under the same digest.
func TestAnEditInsideGetRoleNamesTheTextGivenWithTheEditMade(t *testing.T) {
	const head, tail = "{\n  \"Role\": {\n    \"RoleName\": \"partner\",\n    \"AssumeRolePolicyDocument\": ", ",\n    \"MaxSessionDuration\": 3600\n  }\n}\n"
	owners := []byte("aws:444455556666")
	for _, c := range []struct{ name, policy, after string }{
		{"a principal removed", partnerBesideEC2, partnerRemoved},
		{"the policy replaced", partnerAlone, noOneIn},
	} {
		t.Run(c.name, func(t *testing.T) {
			given, want := head+c.policy+tail, head+c.after+tail
			fix := fixOf(t, AnswerFor([]byte(given), owners), "arn:aws:iam::111122223333:root")
			if fix.Status != "proven" || fix.Edit == nil {
				t.Fatalf("the partner's fix is %+v", *fix)
			}
			if fix.Edit.SHA256 != digest([]byte(want)) {
				t.Errorf("the edit names sha256 %s, want %s, the text given with the edit made", fix.Edit.SHA256, digest([]byte(want)))
			}
			var made fixedOf
			if err := json.Unmarshal(AppendFixed(nil, bundleOf(t, nil, testRole{"partner", given}), owners, "arn:aws:iam::"+bundleAccount+":role/partner", fix.Edit.Leaf.Start, fix.Edit.Leaf.End), &made); err != nil {
				t.Fatal(err)
			}
			if made.Policy == nil || *made.Policy != want || made.SHA256 != fix.Edit.SHA256 {
				t.Errorf("AppendFixed made %+v, want the text given with the edit made, under the digest the fix names", made)
			}
		})
	}
	t.Run("a narrowing", func(t *testing.T) {
		raw := readGiven(t, "39-get-role-github.json")
		a, err := AnswerNarrowing(raw, []byte("github:acme"), []Narrowing{{Grant: 1, Claim: "environment", Value: "prod"}})
		if err != nil || len(a.Grants) != 1 || len(a.Grants[0].Populations) != 1 {
			t.Fatalf("not answered: %v %q", err, a.Error)
		}
		n := a.Grants[0].Populations[0].Way.Fix.Narrow
		if n == nil || n.Status != "proven" || n.Edit == nil || n.Edit.Adds == nil {
			t.Fatalf("the narrowing is %+v", n)
		}
		add := n.Edit.Adds
		edited := string(raw[:add.Offset]) + add.Text + string(raw[add.Offset+add.Length:])
		var read struct {
			Role struct {
				AssumeRolePolicyDocument struct {
					Statement []struct {
						Condition map[string]map[string]any
					}
				}
			}
		}
		if err := json.Unmarshal([]byte(edited), &read); err != nil || len(read.Role.AssumeRolePolicyDocument.Statement) != 1 ||
			read.Role.AssumeRolePolicyDocument.Statement[0].Condition["StringEquals"]["token.actions.githubusercontent.com:environment"] != "prod" {
			t.Fatalf("the edit made at its offsets in the text given does not narrow the policy in it: %v\n%s", err, edited)
		}
		if n.Edit.SHA256 != digest([]byte(edited)) {
			t.Errorf("the narrowing names sha256 %s, want %s, the text given with the edit made", n.Edit.SHA256, digest([]byte(edited)))
		}
	})
}

// An object that writes no Statement and holds what the policy reader
// refuses, a character AWS refuses in a policy, is refused in the reader's
// words, which say where; URL-encoded, it is refused for the same
// character in the text decoded, not for the encoding's percent signs.
func TestAnObjectTheReaderRefusesIsRefusedInItsWords(t *testing.T) {
	object := `{"Action": "` + "\ufb05" + `s:AssumeRole"}`
	encoded := ""
	for _, b := range []byte(object) {
		encoded += fmt.Sprintf("%%%02X", b)
	}
	for _, raw := range []string{object, encoded} {
		got := answerMap(t, AppendAdmits(nil, []byte(raw)))
		if said, _ := got["error"].(string); !strings.Contains(said, "U+FB05 at byte 12 is a character AWS refuses in a policy document") {
			t.Errorf("%q: error is %q", raw, said)
		}
	}
}

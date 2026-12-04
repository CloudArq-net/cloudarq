package report

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// hiddenWritten are the characters the words name where they stand, written
// out here apart from the engine's table: Unicode 16.0's
// Default_Ignorable_Code_Point (DerivedCoreProperties.txt), the line and
// paragraph separators, the interlinear annotation characters and the
// braille blank.
var hiddenWritten = [][2]rune{
	{0x00ad, 0x00ad}, {0x034f, 0x034f}, {0x061c, 0x061c}, {0x115f, 0x1160},
	{0x17b4, 0x17b5}, {0x180b, 0x180f}, {0x200b, 0x200f}, {0x2028, 0x202e},
	{0x2060, 0x206f}, {0x2800, 0x2800}, {0x3164, 0x3164}, {0xfe00, 0xfe0f},
	{0xfeff, 0xfeff}, {0xffa0, 0xffa0}, {0xfff0, 0xfffb}, {0x1bca0, 0x1bca3},
	{0x1d173, 0x1d17a}, {0xe0000, 0xe0fff},
}

// hiddenRune is whether a character is in hiddenWritten.
func hiddenRune(r rune) bool {
	for _, h := range hiddenWritten {
		if r >= h[0] && r <= h[1] {
			return true
		}
	}
	return false
}

// TestASentenceNamesTheFirstAndLastOfEachHiddenRange: a sentence holding
// the first and the last character of each range names each where it
// stands, with every digit of its code point, and a quoted string writes
// each as its escape, a pair of escapes above U+FFFF, which reads back as
// the same string.
func TestASentenceNamesTheFirstAndLastOfEachHiddenRange(t *testing.T) {
	for _, h := range hiddenWritten {
		in := "a" + string(h[0]) + "b" + string(h[1]) + "c"
		want := fmt.Sprintf("a<U+%04X>b<U+%04X>c", h[0], h[1])
		if got := withoutControls(in); got != want {
			t.Errorf("%U-%U: withoutControls gives %+q, want %s", h[0], h[1], got, want)
		}
		quoted := quote(in)
		if strings.ContainsFunc(quoted, hiddenRune) {
			t.Errorf("%U-%U: quote gives %+q", h[0], h[1], quoted)
		}
		var back string
		if err := json.Unmarshal([]byte(quoted), &back); err != nil || back != in {
			t.Errorf("%U-%U: quote gives %s, which reads as %+q (%v)", h[0], h[1], quoted, back, err)
		}
	}
	if got := quote("main\U000E0041"); got != `"main\udb40\udc41"` {
		t.Errorf("quote writes U+E0041 as %s", got)
	}
}

// grantFixture is a grant fixture with old written as new.
func grantFixture(t *testing.T, dir, file, old, new string) []byte {
	t.Helper()
	doc, err := os.ReadFile(filepath.Join(testdata, dir, file))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(doc), old) {
		t.Fatalf("%s does not write %q", file, old)
	}
	return []byte(strings.Replace(string(doc), old, new, 1))
}

// jsonWords are the words of every claim of every grant an answer's JSON
// carries, as JSON reads them.
func jsonWords(t *testing.T, js string) []string {
	t.Helper()
	var a struct {
		Grants []struct {
			Terms [][]struct {
				Words string `json:"words"`
			} `json:"terms"`
		} `json:"grants"`
	}
	if err := json.Unmarshal([]byte(js), &a); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, g := range a.Grants {
		for _, term := range g.Terms {
			for _, c := range term {
				out = append(out, c.Words)
			}
		}
	}
	return out
}

// tagA is the tag character LATIN CAPITAL LETTER A, which a reader sees
// nothing of: a subject holding it inside "main" reads as "main".
const tagA = "\U000E0041"

// An AWS subject pattern with a soft hyphen in it, the one character of
// the table AWS lets a policy hold (it refuses U+E0041), is named where it
// stands in the text, in the JSON words, which are prose, and kept as
// written in the JSON value.
func TestAnAWSSubjectNamesASoftHyphenInTheTextAndTheWords(t *testing.T) {
	doc := grantFixture(t, "grants/02-one-repo-any-branch", "aws.json", "repo:acme/infra:*", `repo:acme/in\u00adfra:*`)
	a := AnswerFor(doc, nil)
	js := string(a.JSON())
	namesWhereItStands(t, a.Text(Options{}), js, []string{"any subject beginning repo:acme/in<U+00AD>fra:"}, `"value":"repo:acme/in`+"\u00ad"+`fra:*"`)
	if w := "any subject beginning repo:acme/in<U+00AD>fra:"; !slices.Contains(jsonWords(t, js), w) {
		t.Errorf("the JSON words are %q, without %q", jsonWords(t, js), w)
	}
}

// So is a Google provider's.
func TestAGoogleSubjectNamesATagCharacterInTheTextAndTheWords(t *testing.T) {
	doc := grantFixture(t, "grants/02-one-repo-any-branch", "gcp.json", "'repo:acme/infra:'", `'repo:acme/in\udb40\udc41fra:'`)
	a := GCPAnswerFor(doc, nil)
	js := string(a.JSON())
	namesWhereItStands(t, a.Text(Options{}), js, []string{"any subject beginning repo:acme/in<U+E0041>fra:"}, `"value":"repo:acme/in`+tagA+`fra:*"`)
	if w := "any subject beginning repo:acme/in<U+E0041>fra:"; !slices.Contains(jsonWords(t, js), w) {
		t.Errorf("the JSON words are %q, without %q", jsonWords(t, js), w)
	}
}

// And an Azure credential's.
func TestAnAzureSubjectNamesATagCharacterInTheTextAndTheWords(t *testing.T) {
	doc := []byte(`{"name": "infra", "issuer": "https://token.actions.githubusercontent.com", "subject": null, "audiences": ["api://AzureADTokenExchange"],
  "claimsMatchingExpression": {"value": "claims['sub'] matches 'repo:acme/in\udb40\udc41fra:*' and claims['repository_owner_id'] eq '123'", "languageVersion": 1}}`)
	a := AzureAnswerFor(doc, nil)
	js := string(a.JSON())
	namesWhereItStands(t, a.Text(Options{}), js, []string{"any subject beginning repo:acme/in<U+E0041>fra:"}, `"value":"repo:acme/in`+tagA+`fra:*"`)
	if w := "any subject beginning repo:acme/in<U+E0041>fra:"; !slices.Contains(jsonWords(t, js), w) {
		t.Errorf("the JSON words are %q, without %q", jsonWords(t, js), w)
	}
}

// The --narrow instruction's "key": "value" is a JSON literal a reader
// copies into the policy: a hidden character in the value is its escape
// there, a pair of escapes above U+FFFF, and a C1 control too, so the
// copy is the value; the edit writes the character itself, which the
// sentence says, and its digest is of that.
func TestANarrowingsLiteralEscapesWhatItWouldHide(t *testing.T) {
	for value, want := range map[string]string{
		"pr\u00adod": `"token.actions.githubusercontent.com:environment": "pr\u00adod"`,
	} {
		a, err := AnswerNarrowing([]byte(ownRepository), ownOwner, []Narrowing{{Grant: 1, Claim: "environment", Value: value}})
		if err != nil {
			t.Fatal(err)
		}
		f := narrowOf(t, a, 1, 1)
		if f == nil || f.Status != fixProven {
			t.Fatalf("%+q: narrowing %+v", value, f)
		}
		if !strings.Contains(f.Sentence, want) {
			t.Errorf("%+q: the narrowing says %q, without %s", value, f.Sentence, want)
		}
	}
	for text, want := range map[string]string{
		"a\u0085b": `"a\u0085b"`,
		"a\u202eb": `"a\u202eb"`,
		"a" + tagA: `"a\udb40\udc41"`,
		"a\"\\\nb": `"a\"\\\u000ab"`,
	} {
		if got := jsonQuoted(text); got != want {
			t.Errorf("jsonQuoted(%+q) = %s, want %s", text, got, want)
		}
	}
}

// A fix's sentence quotes the principal it removes so that it can be
// found: where the document writes a hidden character in it as the
// character itself, the quote writes its escape and says so, and where it
// is.
func TestAFixQuotesAHiddenCharacterInThePrincipalItRemoves(t *testing.T) {
	policy := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":["arn:aws:iam::111122223333:role/de` + "\u00ad" + `ploy","444455556666"]},"Action":"sts:AssumeRole"}]}`
	a := answerOf(t, AdmitsFor([]byte(policy), []byte("aws:444455556666")))
	var f *Fix
	for _, g := range a.Grants {
		for _, p := range g.Populations {
			if p.Place == "outsider" {
				f = p.Way.Fix
			}
		}
	}
	want := `In statement 1, line 1, remove "arn:aws:iam::111122223333:role/de\u00adploy" (at byte offset 75, where the document writes U+00AD as the character itself, not its escape) from Principal.AWS.`
	if f == nil || f.Status != "proven" || f.Sentence != want {
		t.Errorf("the fix is %+v; want it saying %q", f, want)
	}
}

// Two notes are one where their messages are one as written: a message
// holding a hidden character and one holding the typed name of it are two,
// each printed.
func TestTwoNotesAreOneByTheirMessageAsWritten(t *testing.T) {
	var out text
	out.notes("notes", []Note{
		{Number: 1, Kind: "caveat", Message: "the value a\u200bb"},
		{Number: 2, Kind: "caveat", Message: "the value a<U+200B>b"},
	})
	if strings.Contains(out.String(), "same as note") {
		t.Errorf("two notes are printed as one:\n%s", out.String())
	}
}

// Two app roles are one where they are one as written: a value holding a
// C1 control and the value without it are two, each said.
func TestTwoAppRolesAreOneByTheirWordsAsWritten(t *testing.T) {
	const first = "7a000000-0000-4000-8000-0000000000e7"
	const second = "7a000000-0000-4000-8000-0000000000e8"
	raw := testBundle(t, applyEach(principalsListed("read", testVendorOf(testVendor, testVendorApp, func(v map[string]any) {
		v["app_role_assignments"] = map[string]any{"status": "read", "items": []any{
			map[string]any{"id": "a1", "resourceId": testGraph, "appRoleId": first},
			map[string]any{"id": "a2", "resourceId": testGraph, "appRoleId": second},
		}}
	})), func(b map[string]any) {
		b["resource_principals"].([]any)[0].(map[string]any)["appRoles"] = []any{map[string]any{"id": first, "value": "Mail Read"}, map[string]any{"id": second, "value": "Mail\u0085 Read"}}
	}))
	said := reachSaid(vendorIn(t, vendorFindingsOf(t, raw), testVendor))
	if !strings.Contains(said, `"Mail Read" and "Mail\u0085 Read"`) {
		t.Errorf("the two roles are not each said:\n%s", said)
	}
}

// A value that is one character reordering the words around it is
// printable: it holds something, and the words show it, named or escaped,
// rather than saying it names none.
func TestAValueOfOneReorderingCharacterIsShownNotNone(t *testing.T) {
	for _, v := range []string{"\u202e", "\u2066", tagA} {
		if !printable(v) {
			t.Errorf("%+q is not printable", v)
		}
		if s := scopeSpan(v); s.Text == "no scope" || s.Text != quote(v) {
			t.Errorf("the scope %+q is said as %+v", v, s)
		}
	}
}

// The --narrow literal is the value, a character the words name written as
// its escape; the edit writes the character itself, and the digest is of
// those bytes. Where the
// value holds such a character the sentence says so, naming it, and the
// bytes it says the edit writes are the edit's: the literal with each
// character named written as itself.
func TestANarrowingSaysTheEditWritesTheCharacterItself(t *testing.T) {
	const host = "token.actions.githubusercontent.com"
	anyRepository := strings.Replace(ownRepository, `"repo:acme/app:*"`, `"repo:acme/*"`, 1)
	for _, c := range []struct {
		policy  string
		n       Narrowing
		literal string
		names   []rune
	}{
		{ownRepository, Narrowing{Grant: 1, Claim: "environment", Value: "pr\u00adod"}, `"` + host + `:environment": "pr\u00adod"`, []rune{0xad}},
		{anyRepository, Narrowing{Grant: 1, Claim: "environment", Value: "pr\u00adod", Repository: "acme/app"}, `"` + host + `:environment": "pr\u00adod", "` + host + `:repository": "acme/app"`, []rune{0xad}},
		{withEquals(`"` + host + `:environment": ["staging", "pr` + "\u00ad" + `od"]`), Narrowing{Grant: 1, Claim: "environment", Value: "pr\u00adod"}, `"pr\u00adod"`, []rune{0xad}},
	} {
		a, err := AnswerNarrowing([]byte(c.policy), ownOwner, []Narrowing{c.n})
		if err != nil {
			t.Fatal(err)
		}
		f := narrowOf(t, a, 1, 1)
		if f == nil || f.Status != fixProven {
			t.Errorf("%+q: narrowing %+v", c.n, f)
			continue
		}
		var named []string
		written := c.literal
		for _, r := range c.names {
			named = append(named, fmt.Sprintf("U+%04X", r))
			written = strings.ReplaceAll(written, fmt.Sprintf(`\u%04x`, r), string(r))
		}
		says := c.literal + " (the edit writes " + strings.Join(named, ", ") + " as the character itself, not its escape, and the digest is of that)"
		if !strings.Contains(f.Sentence, says) {
			t.Errorf("%+q: the narrowing says %q, without %s", c.n, f.Sentence, says)
		}
		if !strings.Contains(f.Edit.Adds.Text, written) {
			t.Errorf("%+q: the edit writes %+q, without %+q", c.n, f.Edit.Adds.Text, written)
		}
		if got := digest(narrowedBy(t, c.policy, f)); got != f.Edit.SHA256 {
			t.Errorf("%+q: the edit's digest is %s, and the policy it leaves is %s", c.n, f.Edit.SHA256, got)
		}
	}
	a, err := AnswerNarrowing([]byte(ownRepository), ownOwner, []Narrowing{{Grant: 1, Claim: "environment", Value: "prod"}})
	if err != nil {
		t.Fatal(err)
	}
	if f := narrowOf(t, a, 1, 1); f == nil || strings.Contains(f.Sentence, "as the character itself") {
		t.Errorf("a value holding no such character: %+v", f)
	}
}

// jsonFields are the values of every member named key anywhere in an
// answer's JSON, as JSON reads them.
func jsonFields(t *testing.T, js []byte, key string) []string {
	t.Helper()
	var doc any
	if err := json.Unmarshal(js, &doc); err != nil {
		t.Fatal(err)
	}
	var out []string
	var walk func(any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			for k, x := range v {
				if s, ok := x.(string); ok && k == key {
					out = append(out, s)
				}
				walk(x)
			}
		case []any:
			for _, x := range v {
				walk(x)
			}
		}
	}
	walk(doc)
	return out
}

// A note's message is prose: a character the words name is named in it
// where it stands, in the JSON as in the text, and a value it quotes keeps
// its escape. The construct a note names and the reason an unknown
// constraint records are values, the document's text, and are as written.
func TestAnAWSNotesMessageNamesTheCharacterItHides(t *testing.T) {
	doc := grantFixture(t, "policies", "10-policy-variable.json", "PrincipalTag/team", "PrincipalTag/te\u00adam")
	js := AnswerFor(doc, nil).JSON()
	want := `the value "${aws:PrincipalTag/te\u00adam}" on sub holds the policy variable ${aws:PrincipalTag/te<U+00AD>am}, which is resolved per request`
	messages := jsonFields(t, js, "message")
	if !slices.ContainsFunc(messages, func(m string) bool { return strings.HasPrefix(m, want) }) || slices.ContainsFunc(messages, func(m string) bool { return strings.ContainsFunc(m, hiddenRune) }) {
		t.Errorf("the messages are %q, without %q", messages, want)
	}
	for _, key := range []string{"construct", "reason"} {
		if !slices.Contains(jsonFields(t, js, key), "${aws:PrincipalTag/te\u00adam}") {
			t.Errorf("the %ss are %+q, without the variable as written", key, jsonFields(t, js, key))
		}
	}
}

// So is a Google answer's.
func TestAGoogleNotesMessageNamesTheCharacterItHides(t *testing.T) {
	_, a := doorOf(t, bindingsOf(accountPolicy, binding("roles/iam.workl‮oadIdentityUser", testSubject)), "")
	want := "the binding's role roles/iam.workl<U+202E>oadIdentityUser is not among the roles"
	messages := jsonFields(t, a.JSON(), "message")
	if !slices.ContainsFunc(messages, func(m string) bool { return strings.HasPrefix(m, want) }) || slices.ContainsFunc(messages, func(m string) bool { return strings.ContainsFunc(m, hiddenRune) }) {
		t.Errorf("the messages are %q, without %q", messages, want)
	}
}

// Notes whose messages print as one, a byte that is not UTF-8 being
// written as U+FFFD in each, are one: the later says it is the same as the
// first.
func TestNotesThatPrintAsOneAreOne(t *testing.T) {
	var out text
	out.notes("notes", []Note{
		{Number: 1, Kind: "caveat", Message: "the value a\x9bb"},
		{Number: 2, Kind: "caveat", Message: "the value a\xffb"},
		{Number: 3, Kind: "caveat", Message: "the value a\ufffdb"},
	})
	if got := strings.Count(out.String(), "same as note 1"); got != 2 {
		t.Errorf("three notes printing as one are said as:\n%s", out.String())
	}
}

// Notes whose messages differ by a control are two, each printed: the
// control is named where it stands, so they do not print as one, and the
// one with the control is not said to be the same as the one without.
func TestNotesThatDifferByAControlAreTwo(t *testing.T) {
	var out text
	out.notes("notes", []Note{
		{Number: 1, Kind: "caveat", Message: "the value a\x01b"},
		{Number: 2, Kind: "caveat", Message: "the value ab"},
		{Number: 3, Kind: "caveat", Message: "the value a\u0085b"},
	})
	if strings.Contains(out.String(), "same as note") {
		t.Errorf("notes that differ by a control are printed as one:\n%s", out.String())
	}
	for _, w := range []string{"the value a<U+0001>b", "the value ab", "the value a<U+0085>b"} {
		if !strings.Contains(out.String(), w) {
			t.Errorf("the notes do not say %q:\n%s", w, out.String())
		}
	}
}

// A text holding a byte that is not UTF-8 prints as valid UTF-8, with or
// without a listed character beside it: the byte is written as U+FFFD, as
// strings.Map wrote it, and never passes raw, since 0x9B alone is a control
// sequence introducer to some terminals.
func TestAByteNotUTF8IsWrittenAsTheReplacementCharacter(t *testing.T) {
	cases := []struct{ text, words, runes string }{
		{"a\x9b31mb", "a�31mb", "a�31mb"},
		{"a\x9b31m​b", "a�31m<U+200B>b", "a�31m​b"},
		{"a\xff\x01b", "a�<U+0001>b", "a�\x01b"},
	}
	for _, c := range cases {
		s := sentence([]Span{{Text: c.text}})
		checks := []struct{ name, got, want string }{
			{"withoutControls", withoutControls(c.text), c.words},
			{"asRunes", asRunes(c.text), c.runes},
			{"plain", plain([]Span{{Text: c.text}}), c.words},
			{"sentence", s.Sentence, c.words},
			{"sentence's span", s.Spans[0].Text, c.words},
		}
		for _, k := range checks {
			if !utf8.ValidString(k.got) || k.got != k.want {
				t.Errorf("%s(%q) = %q, want %q", k.name, c.text, k.got, k.want)
			}
		}
	}
}

// rawControl is whether a character is a C0 control but the newline the
// text writes between its lines, DEL or a C1 control: one a terminal acts
// on, which the words name and never print as it is.
func rawControl(r rune) bool { return (r < 0x20 && r != '\n') || (r >= 0x7f && r <= 0x9f) }

// An environment prod with NEXT LINE (U+0085) after it is not prod: the
// text and the lines that explain a token against it name the character
// where it stands, and the JSON value is the value as written.
func TestAnEnvironmentWithANextLineReadsAsItIsWritten(t *testing.T) {
	doc := hiddenIn(t, "aws.json", "ref:refs/heads/main", `environment:prod\u0085`)
	a := AnswerFor(doc, nil)
	text, js := a.Text(Options{}), a.JSON()
	if w := "whose sub is repo:acme/infra:environment:prod<U+0085>."; !strings.Contains(text, w) {
		t.Errorf("the text does not say %q:\n%s", w, text)
	}
	if strings.ContainsFunc(text, rawControl) {
		t.Errorf("the text holds a control as it is:\n%+q", text)
	}
	if v := "repo:acme/infra:environment:prod\u0085"; !slices.Contains(jsonFields(t, js, "value"), v) {
		t.Errorf("the JSON values are %+q, without %+q", jsonFields(t, js, "value"), v)
	}
	token := []byte(`{"iss":"https://token.actions.githubusercontent.com","aud":"sts.amazonaws.com","sub":"repo:acme/infra:environment:prod"}`)
	explained := ExplanationOf(doc, token).Text(Options{})
	if w := "repo:acme/infra:environment:prod<U+0085>"; !strings.Contains(explained, w) {
		t.Errorf("the explanation does not say %q:\n%s", w, explained)
	}
	if strings.ContainsFunc(explained, rawControl) {
		t.Errorf("the explanation holds a control as it is:\n%+q", explained)
	}
}

// An escape (U+001B) and a control sequence introducer (U+009B) in a
// subject, and an escape in a Sid, are named where they stand, never
// printed as they are: either would begin a sequence a terminal acts on.
// The Sid is quoted, so it is named as its escape.
func TestAnEscapeAndAControlSequenceIntroducerAreNamed(t *testing.T) {
	doc := hiddenIn(t, "aws.json", "repo:acme/infra:ref:refs/heads/main", `repo:acme/\u001b[31minfra:ref:refs/heads/\u009b2Kmain`)
	doc = []byte(strings.Replace(string(doc), `"GitHubOneRepoOneBranch"`, `"Sid\u001b[2KLine"`, 1))
	text := AnswerFor(doc, nil).Text(Options{})
	for _, w := range []string{
		"whose sub is repo:acme/<U+001B>[31minfra:ref:refs/heads/<U+009B>2Kmain.",
		`statement[0] "Sid\x1b[2KLine"`,
	} {
		if !strings.Contains(text, w) {
			t.Errorf("the text does not say %q:\n%s", w, text)
		}
	}
	if strings.ContainsFunc(text, rawControl) {
		t.Errorf("the text holds a control as it is:\n%+q", text)
	}
	for _, c := range []string{"\x1b", "\u009b"} {
		if got, want := plain([]Span{{Text: c}}), "<U+"+codePoint([]rune(c)[0])+">"; got != want {
			t.Errorf("plain(%+q) = %q, want %q", c, got, want)
		}
	}
}

// A newline inside a value is named where it stands, and a tab and a
// carriage return with it: the sentence stays on its line, and the value
// is not read as two lines.
func TestANewlineInsideAValueIsNamed(t *testing.T) {
	doc := hiddenIn(t, "aws.json", "refs/heads/main", `refs/heads/ma\nin`)
	text := AnswerFor(doc, nil).Text(Options{})
	if w := "whose sub is repo:acme/infra:ref:refs/heads/ma<U+000A>in."; !strings.Contains(text, w) {
		t.Errorf("the text does not say %q:\n%s", w, text)
	}
	if got := withoutControls("a\nb\tc\rd"); got != "a<U+000A>b<U+0009>c<U+000D>d" {
		t.Errorf("withoutControls gives %+q", got)
	}
}

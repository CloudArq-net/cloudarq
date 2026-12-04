package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// answersDir holds documents whose whole answer is kept as a reader sees
// it, each case a directory: the policy, aws.json; the owners it declares,
// one a line as --owner takes them, in owners.txt when it declares any; the
// rationale that says why the answer is right; and the goldens. The goldens
// are the answer's JSON as --json prints it, the answer as the command
// prints it, and what --explain says after the answer of who each grant
// lets in.
const answersDir = "testdata/answers"

var update = flag.Bool("update", false, "write the golden files of testdata/answers from this run, then read the rationale beside each and say why the new answer is right")

// answerCase is one case of testdata/answers: its policy and its owners.
func answerCase(t *testing.T, name string) (doc, owners []byte) {
	t.Helper()
	doc, err := os.ReadFile(filepath.Join(answersDir, name, "aws.json"))
	if err != nil {
		t.Fatal(err)
	}
	owners, err = os.ReadFile(filepath.Join(answersDir, name, "owners.txt"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	return doc, owners
}

// plainDigests holds the SHA-256 of the JSON answer of every document of
// the corpus that holds no character a reader would not see or that
// reorders the words around it, and no control character in a value,
// written or escaped, for an AWS, an Azure and a Google answer, with no
// owner declared and with one.
const plainDigests = "testdata/plain-answers.sha256"

// holdsHidden is whether a document holds a character hiddenInText names,
// or a C0 or C1 control or DEL in a value, as it is or as its escape. A
// JSON document holds no C0 control as it is but the whitespace between
// its tokens, which is no value's, so a C0 control is looked for as its
// escape alone: a \u escape, or one of the short escapes JSON writes the
// controls it names with. A backslash is the start of an escape, and the
// character after it is its first, so an escaped backslash is passed over
// whole.
func holdsHidden(doc []byte) bool {
	if bytes.ContainsFunc(doc, func(r rune) bool { return hiddenInText(r) || (r >= 0x7f && r <= 0x9f) }) {
		return true
	}
	for i := 0; i+1 < len(doc); i++ {
		if doc[i] != '\\' {
			continue
		}
		i++
		switch c := doc[i]; {
		case c == 'b' || c == 'f' || c == 'n' || c == 'r' || c == 't':
			return true
		case c == 'u' && i+4 < len(doc):
			r, err := strconv.ParseUint(string(doc[i+1:i+5]), 16, 32)
			if err == nil && (hiddenInText(rune(r)) || r < 0x20 || (r >= 0x7f && r <= 0x9f)) {
				return true
			}
		}
	}
	return false
}

// TestAnAnswerWithNoHiddenCharacterKeepsItsJSON: naming a hidden character
// or a control in the words changes nothing in the JSON of a document that
// holds none, whichever dialect answers it; the digests were taken before
// the words named either.
func TestAnAnswerWithNoHiddenCharacterKeepsItsJSON(t *testing.T) {
	corpus := []struct {
		dialect  string
		patterns []string
		answer   func(doc, owners []byte) []byte
	}{
		{"aws", []string{"../../testdata/grants/*/aws.json", "../../testdata/policies/*.json", "../../testdata/rings/*/aws.json", "../../testdata/fixes/*/aws.json", answersDir + "/*/aws.json", "testdata/escapes.json"},
			func(doc, owners []byte) []byte { return AnswerFor(doc, owners).JSON() }},
		{"azure", []string{"../../testdata/grants/*/azure.json", "../../testdata/credentials/*.json"},
			func(doc, owners []byte) []byte { return AzureAnswerFor(doc, owners).JSON() }},
		{"gcp", []string{"../../testdata/grants/*/gcp.json", "../../testdata/providers/*.json"},
			func(doc, owners []byte) []byte { return GCPAnswerFor(doc, owners).JSON() }},
	}
	var got []string
	for _, c := range corpus {
		held := 0
		for _, pattern := range c.patterns {
			paths, err := filepath.Glob(pattern)
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range paths {
				doc, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				if holdsHidden(doc) {
					continue
				}
				held++
				for i, owners := range [][]byte{nil, []byte("github:acme\n")} {
					sum := sha256.Sum256(c.answer(doc, owners))
					got = append(got, c.dialect+" "+filepath.ToSlash(p)+" "+strconv.Itoa(i)+" "+hex.EncodeToString(sum[:]))
				}
			}
		}
		if held < 20 {
			t.Fatalf("%d %s documents hold no hidden character; the digests would hold too little", held, c.dialect)
		}
	}
	all := strings.Join(got, "\n") + "\n"
	if *update {
		if err := os.WriteFile(plainDigests, []byte(all), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(plainDigests)
	if err != nil {
		t.Fatal(err)
	}
	wantLines := strings.Split(strings.TrimSuffix(string(want), "\n"), "\n")
	if len(wantLines) != len(got) {
		t.Errorf("%d answers, and %d digests in %s", len(got), len(wantLines), plainDigests)
	}
	for i := range min(len(got), len(wantLines)) {
		if got[i] != wantLines[i] {
			t.Errorf("the JSON answer changed:\n got %s\nwant %s", got[i], wantLines[i])
		}
	}
}

// answerCases is every case under testdata/answers, by name.
func answerCases(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(answersDir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			names = append(names, e.Name())
		}
	}
	if len(names) < 7 {
		t.Fatalf("%d cases under %s; the goldens would hold too little", len(names), answersDir)
	}
	return names
}

// TestAnswerGoldens holds every case of testdata/answers to its goldens.
func TestAnswerGoldens(t *testing.T) {
	for _, name := range answerCases(t) {
		doc, owners := answerCase(t, name)
		a := AnswerFor(doc, owners)
		explained := ""
		if lines := a.ExplainWays(""); len(lines) > 0 {
			explained = strings.Join(lines, "\n") + "\n"
		}
		for _, golden := range []struct{ file, got string }{
			{"answer.json", string(a.JSON()) + "\n"},
			{"answer.txt", a.Text(Options{})},
			{"explain.txt", explained},
		} {
			path := filepath.Join(answersDir, name, golden.file)
			if *update {
				if err := os.WriteFile(path, []byte(golden.got), 0o600); err != nil {
					t.Fatal(err)
				}
				continue
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if golden.got != string(want) {
				t.Errorf("%s: the answer is not the golden file\n--- got ---\n%s\n--- want ---\n%s", path, golden.got, want)
			}
		}
		// A golden with no rationale is folklore: the first time it
		// disagrees with reality, the file is what gets believed.
		if _, err := os.Stat(filepath.Join(answersDir, name, "rationale.md")); err != nil {
			t.Errorf("%s has no rationale beside it: %v", name, err)
		}
	}
	if *update {
		t.Log("golden files written; read each rationale and say why the new answer is right")
	}
}

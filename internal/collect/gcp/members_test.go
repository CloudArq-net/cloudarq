package gcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"maps"
	"os"
	"strings"
	"testing"
)

// memberCase is one case of testdata/callers/gcp-cases.json at the top of
// the repository: a member of an allow policy's binding, the class
// withoutGooglePeople reads it as, and the member as a bundle writes it.
type memberCase struct {
	ID     string `json:"id"`
	Class  string `json:"class"`
	Member string `json:"member"`
	Want   string `json:"want"`
	Source string `json:"source"`
}

const memberCases = "../../../testdata/callers/gcp-cases.json"

// memberClasses is how many cases of each class the table holds. A loader
// that read fewer, or a class gone from the table, would leave a class
// unheld while every case left passed.
var memberClasses = map[string]int{"A": 18, "B": 6, "C": 5, "E": 16, "F": 22}

// The table's size, and how many of its members the strip must change.
const (
	memberCaseCount    = 67
	memberCasesChanged = 35
)

// memberTable reads the table, refusing a member of a case it does not
// know, anything after the list, a case with an empty field but the
// member, an id twice, and counts other than memberClasses'.
func memberTable(t *testing.T) []memberCase {
	t.Helper()
	raw, err := os.ReadFile(memberCases)
	if err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var cases []memberCase
	if err := decoder.Decode(&cases); err != nil {
		t.Fatalf("%s: %v", memberCases, err)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		t.Fatalf("%s holds something after its list of cases (%v)", memberCases, err)
	}
	classes, ids, changed := map[string]int{}, map[string]bool{}, 0
	for _, c := range cases {
		if c.ID == "" || c.Class == "" || c.Want == "" || c.Source == "" {
			t.Fatalf("%s: a case with an empty field: %+v", memberCases, c)
		}
		if ids[c.ID] {
			t.Fatalf("%s: the id %s twice", memberCases, c.ID)
		}
		ids[c.ID] = true
		classes[c.Class]++
		if c.Want != c.Member {
			changed++
		}
	}
	if len(cases) != memberCaseCount || !maps.Equal(classes, memberClasses) || changed != memberCasesChanged {
		t.Fatalf("%s holds %d cases of classes %v, %d of them changed by the strip; it holds %d of classes %v, %d changed",
			memberCases, len(cases), classes, changed, memberCaseCount, memberClasses, memberCasesChanged)
	}
	return cases
}

// TestEveryMemberOfTheTableIsWrittenAsItsWant holds the strip to the
// table, byte for byte; each want to itself, written again; and each class
// to what it means: A and the classes that name no one are kept whole, and
// what the strip writes for any other member is never read as a workload
// identity pool's principal.
func TestEveryMemberOfTheTableIsWrittenAsItsWant(t *testing.T) {
	cases := memberTable(t)
	matched, fixed := 0, 0
	for _, c := range cases {
		got := withoutGooglePeople(c.Member)
		if got != c.Want {
			t.Errorf("%s (%s):\n got %+q\nwant %+q", c.ID, c.Class, got, c.Want)
		} else {
			matched++
		}
		if again := withoutGooglePeople(c.Want); again != c.Want {
			t.Errorf("%s: its want, written again, reads %+q", c.ID, again)
		} else {
			fixed++
		}
		if pool := googlePoolPrincipal(c.Member); pool != (c.Class == "A") {
			t.Errorf("%s (%s): read as a pool's principal: %v", c.ID, c.Class, pool)
		}
		switch c.Class {
		case "A", "B", "C":
			if c.Want != c.Member {
				t.Errorf("%s (%s) is not kept whole", c.ID, c.Class)
			}
		case "E", "F":
			if googlePoolPrincipal(c.Want) {
				t.Errorf("%s (%s): %+q is written as a pool's principal", c.ID, c.Class, c.Want)
			}
			if !strings.HasSuffix(c.Want, googleRemoved) {
				t.Errorf("%s (%s): %+q does not end on %s", c.ID, c.Class, c.Want, googleRemoved)
			}
		default:
			t.Errorf("%s: no class %s", c.ID, c.Class)
		}
	}
	t.Logf("%d of %d cases written as their want; %d wants unchanged when written again", matched, len(cases), fixed)
}

// TestTheStripIsOneFileThatStandsAlone: members.go compiles as a package
// of its one file, importing nothing, so a copy of it compiles in any
// package and reads no name the rest of this one declares: the same text
// cannot mean two things in two packages.
func TestTheStripIsOneFileThatStandsAlone(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "members.go", nil, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	if len(file.Imports) != 0 {
		t.Errorf("members.go imports %d packages", len(file.Imports))
	}
	if _, err := (&types.Config{}).Check("gcp", fset, []*ast.File{file}, nil); err != nil {
		t.Errorf("members.go does not compile alone: %v", err)
	}
}

// TestAMemberBesideAKeptKindIsNotKept: a member that begins like a kind
// kept whole but is not one, deleted: before a domain or before a deleted
// service account, is of no class that keeps it and is written (removed)
// whole; a person's kind with no value after it is written as its kind.
func TestAMemberBesideAKeptKindIsNotKept(t *testing.T) {
	for member, want := range map[string]string{
		"deleted:domain:acme.example": googleRemoved,
		"deleted:deleted:serviceAccount:deploy@acme-prod.iam.gserviceaccount.com?uid=100000000000000000001": googleRemoved,
		"principalSet://goog/group/": "principalSet://goog/group/" + googleRemoved,
		"user:":                      "user:" + googleRemoved,
	} {
		if got := withoutGooglePeople(member); got != want {
			t.Errorf("%+q is written %+q, want %+q", member, got, want)
		}
	}
}

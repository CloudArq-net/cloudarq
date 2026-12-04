package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/parse/gcp"
)

// googleMemberCases is the table the engine's and the collector's copies
// of the Google Cloud strip are both held to.
const googleMemberCases = testdata + "/callers/gcp-cases.json"

// googleMemberCase is one case of the table: a member of an allow policy's
// binding, the class the strip reads it as, and the member as a bundle
// writes it.
type googleMemberCase struct {
	ID     string `json:"id"`
	Class  string `json:"class"`
	Member string `json:"member"`
	Want   string `json:"want"`
	Source string `json:"source"`
}

// googleMemberClasses is how many cases of each class the table holds, as
// the collector's test counts them: a loader that read fewer, or a class
// gone from the table, would leave a class unheld while every case left
// passed.
var googleMemberClasses = map[string]int{"A": 18, "B": 6, "C": 5, "E": 16, "F": 22}

// The table's size, and how many of its members the strip must change.
const (
	googleMemberCaseCount    = 67
	googleMemberCasesChanged = 35
)

// googleMemberTable reads the table as the collector's test does: no
// member it does not know, nothing after the list, no empty field but the
// member, no id twice, and the counts googleMemberClasses gives.
func googleMemberTable(t testing.TB) []googleMemberCase {
	t.Helper()
	raw, err := os.ReadFile(googleMemberCases)
	if err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var cases []googleMemberCase
	if err := decoder.Decode(&cases); err != nil {
		t.Fatalf("%s: %v", googleMemberCases, err)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		t.Fatalf("%s holds something after its list of cases (%v)", googleMemberCases, err)
	}
	classes, ids, changed := map[string]int{}, map[string]bool{}, 0
	for _, c := range cases {
		if c.ID == "" || c.Class == "" || c.Want == "" || c.Source == "" {
			t.Fatalf("%s: a case with an empty field: %+v", googleMemberCases, c)
		}
		if ids[c.ID] {
			t.Fatalf("%s: the id %s twice", googleMemberCases, c.ID)
		}
		ids[c.ID] = true
		classes[c.Class]++
		if c.Want != c.Member {
			changed++
		}
	}
	if len(cases) != googleMemberCaseCount || !maps.Equal(classes, googleMemberClasses) || changed != googleMemberCasesChanged {
		t.Fatalf("%s holds %d cases of classes %v, %d of them changed by the strip; it holds %d of classes %v, %d changed",
			googleMemberCases, len(cases), classes, changed, googleMemberCaseCount, googleMemberClasses, googleMemberCasesChanged)
	}
	return cases
}

// TestEveryCaseOfTheGoogleMemberTableReadsAsItsWant holds the engine's
// copy of the Google Cloud strip to the table, byte for byte, and each
// want to itself; and each member the strip keeps as a workload identity
// pool's principal to the parser, which reads one there too: the engine
// writes every member it prints through the strip, so a member it reads
// as a pool's principal and the strip did not keep would be printed as
// another member than the one it binds.
func TestEveryCaseOfTheGoogleMemberTableReadsAsItsWant(t *testing.T) {
	cases := googleMemberTable(t)
	matched, fixed, pools := 0, 0, 0
	for _, c := range cases {
		if got := withoutGooglePeople(c.Member); got != c.Want {
			t.Errorf("%s (%s):\n got %+q\nwant %+q", c.ID, c.Class, got, c.Want)
		} else {
			matched++
		}
		if again := withoutGooglePeople(c.Want); again != c.Want {
			t.Errorf("%s: its want, written again, reads %+q", c.ID, again)
		} else {
			fixed++
		}
		policy, err := json.Marshal(map[string]any{"bindings": []any{map[string]any{"role": "roles/viewer", "members": []string{c.Member}}}})
		if err != nil {
			t.Fatal(err)
		}
		members, err := gcp.ParseMembers(policy)
		if err != nil || len(members) != 1 {
			t.Fatalf("%s: the parser reads %d members of a policy holding one: %v", c.ID, len(members), err)
		}
		if pool := members[0].Pool != ""; pool != (c.Class == "A") {
			t.Errorf("%s (%s): the parser reads a pool's principal: %v", c.ID, c.Class, pool)
		} else if pool {
			pools++
		}
	}
	if pools != googleMemberClasses["A"] {
		t.Errorf("%d members read as a pool's principal by the parser, and the table holds %d of class A", pools, googleMemberClasses["A"])
	}
	t.Logf("%d of %d cases written as their want; %d wants unchanged when written again; %d pool principals read so by the parser", matched, len(cases), fixed, pools)
}

// TestNoMemberTheStripWritesNamesAPerson: what the strip writes in place
// of a member of a kind that can name a person, or of no kind it knows,
// ends on (removed) and holds nothing of the member's value but its kind.
func TestNoMemberTheStripWritesNamesAPerson(t *testing.T) {
	examined := 0
	for _, c := range googleMemberTable(t) {
		if c.Class != "E" && c.Class != "F" {
			continue
		}
		got := withoutGooglePeople(c.Member)
		kind := strings.TrimSuffix(got, googleRemoved)
		if kind == got || !strings.HasPrefix(c.Member, kind) {
			t.Errorf("%s (%s): %+q is not the member's kind and %s", c.ID, c.Class, got, googleRemoved)
		}
		examined++
	}
	if examined != googleMemberClasses["E"]+googleMemberClasses["F"] {
		t.Errorf("%d members of classes E and F examined", examined)
	}
}

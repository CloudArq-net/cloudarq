package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/ring"
)

// TestAVerdictNeverReadsWhatItDoesNotKnowAsNearer: an answer the engine
// could not give has no verdict, and a place an answer names that this
// version does not know, in a ring or beside the rings, is read as anyone.
func TestAVerdictNeverReadsWhatItDoesNotKnowAsNearer(t *testing.T) {
	if v := (Answer{Error: "not read", Rings: []Row{{Place: "anyone", State: "unknown"}}}).Verdict(); v != (Verdict{}) {
		t.Errorf("an answer not given: %+v, want none", v)
	}
	exact := func(place string) Row { return Row{Place: place, State: "exact"} }
	for _, a := range []Answer{
		{Rings: []Row{exact("anyone"), {Place: "nearer-than-people", State: "exact", GrantNumbers: []int{1}}}},
		{Rings: []Row{exact("anyone")}, Beside: []Row{{Place: "beside-the-rings", State: "unknown", GrantNumbers: []int{1}}}},
	} {
		if v := a.Verdict(); !v.Reaches || v.Outermost != ring.Anyone || !v.Meets(ring.Anyone, true, false) {
			t.Errorf("%+v: %+v, want anyone reached", a, v)
		}
	}
	if (Verdict{Reaches: true, Outermost: ring.People}).Meets(ring.Yours, true, false) {
		t.Errorf("the ring of people meets a threshold at yours")
	}
}

// TestABundlesVerdictIsTheEngines: a whole bundle's verdict is the
// engine's, so that every reader of a bundle holds it to a gate alike: the
// outermost ring any of its doors reaches; not exact where any door's
// place is not, or the collector was refused or capped anything; and
// anyone reached, not exact, where its list of doors was not read whole.
func TestABundlesVerdictIsTheEngines(t *testing.T) {
	read := func(path string) []byte {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(testdata, path, "bundle.json"))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	anyone := Verdict{Reaches: true, Outermost: ring.Anyone, NotExact: true}
	// One line of 513 bytes, past the 512 the engine reads a line.
	pastTheirBounds := []byte(strings.Repeat("1", 513))
	cases := []struct {
		name string
		got  func() (Verdict, error)
		want Verdict
	}{
		{"AWS bundle 01, cloud services alone", func() (Verdict, error) {
			b, err := ReadBundle(read("bundles/01-aws-service-linked-roles"))
			return b.Verdict(nil), err
		}, Verdict{NotExact: true}},
		{"AWS bundle 10, its list of roles refused", func() (Verdict, error) {
			b, err := ReadBundle(read("bundles/10-refusal-names-a-person"))
			return b.Verdict(nil), err
		}, anyone},
		{"Entra bundle 24, its service principals refused", func() (Verdict, error) {
			b, err := ReadAzureBundle(read("azure-bundles/24-principals-refused"))
			return b.Verdict(nil), err
		}, anyone},
		{"Entra bundle 11, the empty tenant, its standing note on subscriptions", func() (Verdict, error) {
			b, err := ReadAzureBundle(read("azure-bundles/11-empty-tenant"))
			return b.Verdict(nil), err
		}, Verdict{NotExact: true}},
		{"Google Cloud bundle 09, its Cloud Asset search refused", func() (Verdict, error) {
			b, err := ReadGCPBundle(read("gcp-bundles/09-cloud-asset-disabled"))
			return b.Verdict(nil), err
		}, anyone},
		// A role the engine could not answer, as one with no trust
		// document, may admit anyone: a bundle's verdict never reads it
		// as admitting nobody.
		{"AWS bundle 01, a role with no trust document", func() (Verdict, error) {
			raw := read("bundles/01-aws-service-linked-roles")
			var bundle map[string]any
			if err := json.Unmarshal(raw, &bundle); err != nil {
				return Verdict{}, err
			}
			pages := bundle["pages"].([]any)
			roles := pages[0].(map[string]any)["Roles"].([]any)
			delete(roles[0].(map[string]any), "AssumeRolePolicyDocument")
			raw, err := json.Marshal(bundle)
			if err != nil {
				return Verdict{}, err
			}
			b, err := ReadBundle(raw)
			return b.Verdict(nil), err
		}, anyone},
		// A door the engine could not answer, as one beside owners past
		// their bounds or one past the findings' bound, may admit anyone,
		// in a tenant and in a project alike.
		{"Entra bundle 01, owners past their bounds", func() (Verdict, error) {
			b, err := ReadAzureBundle(read("azure-bundles/01-classic-application"))
			return b.Verdict(pastTheirBounds), err
		}, anyone},
		{"Google Cloud bundle 01, owners past their bounds", func() (Verdict, error) {
			b, err := ReadGCPBundle(gcpTestBundle(t, nil))
			return b.Verdict(pastTheirBounds), err
		}, anyone},
		{"Google Cloud bundle 13, owners past their bounds", func() (Verdict, error) {
			b, err := ReadGCPBundle(gcpCaseBundle(t, "13-binding-on-a-resource", nil))
			return b.Verdict(pastTheirBounds), err
		}, anyone},
		{"Google Cloud, doors past the findings' bound", func() (Verdict, error) {
			b, err := ReadGCPBundle(gcpTestBundle(t, edits(accounts(8), providers(8), repositories(64))))
			return b.Verdict(nil), err
		}, anyone},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := c.got()
			if err != nil {
				t.Fatal(err)
			}
			if got != c.want {
				t.Errorf("%+v, want %+v", got, c.want)
			}
		})
	}
}

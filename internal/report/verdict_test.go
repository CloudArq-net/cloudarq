package report

import (
	"encoding/json"
	"errors"
	"io/fs"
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

// TestAGateReadsWhatTheFindingsSay: the gate and the reason a role has no
// answer come from an answer with no fix said of it, and the findings from
// one with them. Over every role of every bundle of the corpus, with its
// owners, with none and with owners past their bounds, which no answer is
// given for, the two say the same, so a gate passes no bundle its findings
// would stop.
func TestAGateReadsWhatTheFindingsSay(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join(testdata, "bundles", "*", "bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	pastTheirBounds := []byte(strings.Repeat("1", 513))
	answers, unread := 0, 0
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		b, err := ReadBundle(raw)
		if err != nil {
			continue
		}
		owners, err := os.ReadFile(filepath.Join(filepath.Dir(path), "owners.txt"))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
		for _, declared := range [][]byte{nil, owners, pastTheirBounds} {
			var want Verdict
			for _, role := range b.Roles {
				said := b.AnswerFor(role, declared)
				if got := b.WhyUnread(role, declared); got != said.Error {
					t.Errorf("%s, %s: no answer because %q, and the findings say %q", path, role.Name, got, said.Error)
				}
				want = want.join(said.bundled())
				answers++
				if said.Error != "" {
					unread++
				}
			}
			want = want.ofBundle(len(b.Refused) > 0 || len(b.Limits) > 0, b.RolesNotWhole())
			if got := b.Verdict(declared); got != want {
				t.Errorf("%s: the gate reads %+v, and the findings say %+v", path, got, want)
			}
		}
	}
	if answers < 150 || unread < 50 {
		t.Fatalf("%d answers held against each other, %d of them refused, fewer than the corpus's bundles give", answers, unread)
	}
	t.Logf("%d answers held against each other, %d of them refused", answers, unread)
}

// TestAGateFollowsTheAccountsOwnRoles: a role that trusts only a role of
// its own account is as open as that one. Behind one a user of the account
// may use, a gate reads the account's own; behind one another company may
// use, anyone, not known; and behind one only a declared owner's builds may
// use, that owner's, which is followed with the owners the gate was given.
func TestAGateFollowsTheAccountsOwnRoles(t *testing.T) {
	trusts := func(name, principal string) BundleRole {
		return BundleRole{Name: name, Arn: roleARN(name), Document: []byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"` + principal + `"},"Action":"sts:AssumeRole"}]}`)}
	}
	for _, c := range []struct {
		name, first string
		want        Verdict
	}{
		{"a user of the account", "arn:aws:iam::" + bundleAccount + ":user/ada", Verdict{Reaches: true, Outermost: ring.Yours}},
		{"another company", "arn:aws:iam::222233330000:root", Verdict{Reaches: true, Outermost: ring.Anyone, NotExact: true}},
	} {
		b := Bundle{Account: bundleAccount, Partition: "aws", Roles: []BundleRole{trusts("entry", c.first), trusts("behind", roleARN("entry"))}}
		if got := b.Verdict(nil); got != c.want {
			t.Errorf("behind a role %s may use, the gate reads %+v, want %+v", c.name, got, c.want)
		}
	}

	builds := []byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::` + bundleAccount + `:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"},"StringLike":{"token.actions.githubusercontent.com:sub":"repo:acme/app:*"}}}]}`)
	b := Bundle{Account: bundleAccount, Partition: "aws", Roles: []BundleRole{{Name: "ci", Arn: roleARN("ci"), Document: builds}, trusts("admin", roleARN("ci"))}}
	if got := b.Verdict([]byte("github:acme")); got.NotExact || got.Outermost != ring.Yours {
		t.Errorf("behind a role a declared owner's builds may use, the gate reads %+v, want no one outside", got)
	}
	if got := b.Verdict(nil); got.Outermost != ring.Anyone {
		t.Errorf("with no owner declared the gate reads %+v, so declaring one is not what this measures", got)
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

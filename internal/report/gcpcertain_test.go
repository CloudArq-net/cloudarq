//go:build !tinygo

package report

import (
	"encoding/json"
	"fmt"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// A setting that may keep a member out is never said to let it in for
// certain, and is named beside the answer: a pool, a provider or the
// account itself disabled or deleted, and a member that selects by an
// attribute the provider maps nothing to.
func TestWhatMayKeepAMemberOutIsNeverCertain(t *testing.T) {
	pool := func(b map[string]any) map[string]any { return at(b, "pools", "items", 0).(map[string]any) }
	provider := func(b map[string]any) map[string]any {
		return at(b, "pools", "items", 0, "providers", "items", 0).(map[string]any)
	}
	account := func(b map[string]any) map[string]any { return at(b, "serviceAccounts", "items", 0).(map[string]any) }
	selecting := func(member string) func(map[string]any) {
		return bindingsOf(accountPolicy, binding(testImpersonor, "principalSet://iam.googleapis.com/"+testPool+member))
	}
	alone := edits(bindingsOf(projectPolicy), bindingsOf(organisationPolicy), bindingsOf(accountPolicy, binding(testImpersonor, testWeb)))
	for name, c := range map[string]struct {
		edit  func(map[string]any)
		bound string
	}{
		"a disabled account":                   {func(b map[string]any) { account(b)["disabled"] = true }, "account-state"},
		"a disabled pool":                      {func(b map[string]any) { pool(b)["disabled"] = true }, "pool-state"},
		"a deleted pool":                       {func(b map[string]any) { pool(b)["state"] = "DELETED" }, "pool-state"},
		"a pool whose state was not read":      {func(b map[string]any) { delete(pool(b), "state") }, "pool-state"},
		"a disabled provider":                  {func(b map[string]any) { provider(b)["disabled"] = true }, "provider-state"},
		"a deleted provider":                   {func(b map[string]any) { provider(b)["state"] = "DELETED" }, "provider-state"},
		"an attribute mapped to nothing":       {selecting("/attribute.nope/x"), ""},
		"a group where google.groups has none": {selecting("/group/admins"), ""},
	} {
		_, a := doorOf(t, edits(alone, c.edit), "")
		if strings.Contains(a.Headline.Sentence, " can act as") || !strings.Contains(a.Headline.Sentence, " could act as this service account") {
			t.Errorf("%s: %q", name, a.Headline.Sentence)
		}
		if c.bound != "" && !slices.Contains(boundIDs(a), c.bound) {
			t.Errorf("%s: bounds %v, want %s", name, boundIDs(a), c.bound)
		}
	}
	_, active := doorOf(t, alone, "")
	if ids := boundIDs(active); !strings.HasPrefix(active.Headline.Sentence, "A named outsider can act as") || !slices.Equal(ids, []string{denyPoliciesBound, accessBoundaryBound}) {
		t.Errorf("nothing of these: %q, bounds %v", active.Headline.Sentence, ids)
	}
	// a resource's door rests on no account of its own, and says no bound of one
	project := resourcesOf(t, edits(alone, func(b map[string]any) { account(b)["disabled"] = true; provider(b)["disabled"] = true }, bindingsOf(projectPolicy, binding("roles/storage.admin", testWeb))))[0].Answer(nil)
	if ids := boundIDs(project); !slices.Contains(ids, "provider-state") || slices.Contains(ids, "account-state") || !strings.Contains(project.Headline.Sentence, "could hold a role") {
		t.Errorf("a resource's door: %q, bounds %v", project.Headline.Sentence, ids)
	}
}

// A binding that carries a condition with no expression is conditioned on
// something the bundle does not show: never as one that always holds.
func TestAConditionWithNoExpressionIsNotRead(t *testing.T) {
	alone := edits(bindingsOf(projectPolicy), bindingsOf(organisationPolicy))
	for name, condition := range map[string]map[string]any{"a title alone": {"title": "x"}, "nothing": {}, "an empty expression": {"expression": ""}} {
		b := binding(testImpersonor, testWeb)
		b["condition"] = condition
		_, a := doorOf(t, edits(alone, bindingsOf(accountPolicy, b)), "")
		if !strings.HasPrefix(a.Headline.Sentence, "A named outsider could act as") || a.Grants[0].Exact || !slices.ContainsFunc(a.Grants[0].Notes, func(n Note) bool {
			return strings.HasPrefix(n.Message, "the binding carries a condition with no expression")
		}) {
			t.Errorf("%s: %q, %+v", name, a.Headline.Sentence, a.Grants[0].Notes)
		}
	}
}

// folders puts a chain of n folders between the project and what end names,
// with nothing bound anywhere.
func folders(n int, end string) func(map[string]any) {
	return edits(bindingsOf(projectPolicy), bindingsOf(organisationPolicy), bindingsOf(accountPolicy), func(b map[string]any) {
		name := func(i int) string { return "folders/" + strconv.Itoa(100000000000+i) }
		at(b, "project").(map[string]any)["parent"] = name(0)
		ancestors := at(b, "ancestors").(map[string]any)
		items := ancestors["items"].([]any)
		for i := range n {
			parent := end
			if i < n-1 {
				parent = name(i + 1)
			}
			items = append(items, map[string]any{"name": name(i), "parent": parent,
				"policy": map[string]any{"status": "read", "policy": map[string]any{"version": json.Number("1"), "bindings": []any{}}}})
		}
		ancestors["items"] = items
	})
}

// What stands above a project is read whole only where its chain of parents
// ends at an organisation: a folder written with no parent is one Google
// refused to show, and a chain longer than the engine follows is not
// followed.
func TestAChainThatEndsAtNoOrganisationIsNotWhole(t *testing.T) {
	organisation := ""
	if b, err := ReadGCPBundle(gcpTestBundle(t, nil)); err == nil {
		organisation = b.Ancestors.Items[0].Name
	}
	headline := func(n int, end string) string {
		_, a := doorOf(t, folders(n, end), "")
		return a.Headline.Sentence
	}
	const none = "Nobody can act as this service account"
	if s := headline(1, organisation); !strings.HasPrefix(s, none) {
		t.Errorf("a folder in the organisation: %q", s)
	}
	if s := headline(1, ""); strings.HasPrefix(s, none) || !strings.Contains(s, "not everything above the project was read") {
		t.Errorf("a folder with no parent: %q", s)
	}
	if s := headline(64, organisation); !strings.HasPrefix(s, none) {
		t.Errorf("64 folders: %q", s)
	}
	const past = "the chain of parents above the project runs past 64 folders, the most the engine follows"
	if s := headline(65, organisation); strings.HasPrefix(s, none) || !strings.Contains(s, past) {
		t.Errorf("65 folders: %q", s)
	}
	// a chain that ends at a parent the bundle does not hold, or at none,
	// stops there, and is said to run past nothing
	for _, end := range []string{"", "folders/999999999999"} {
		if s := headline(65, end); strings.HasPrefix(s, none) || strings.Contains(s, "64 folders") {
			t.Errorf("65 folders that end at %q: %q", end, s)
		}
	}
}

// A chain of folders costs memory as its length, not its square.
func TestAChainOfFoldersCostsMemoryAsItsLength(t *testing.T) {
	allocated := func(n int) uint64 {
		raw := gcpTestBundle(t, folders(n, ""))
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		if _, err := ReadGCPBundle(raw); err != nil {
			t.Fatal(err)
		}
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc
	}
	small, large := allocated(500), allocated(2000)
	if ratio := float64(large) / float64(small); ratio > 6 {
		t.Error(fmt.Sprintf("4 times as many folders took %.1f times the memory: %d bytes, then %d", ratio, small, large))
	}
}

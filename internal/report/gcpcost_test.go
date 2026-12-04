//go:build !tinygo

package report

import (
	"bytes"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/parse/gcp"
)

// Answering a door states the digest and the lines of the bundle as it was
// read, and takes neither again: with what no door rests on written over in
// the bundle's bytes after the read, every door's document is the one read.
func TestAnsweringADoorDoesNotReadTheWholeBundleAgain(t *testing.T) {
	const rests = "a line no door rests on"
	raw := gcpTestBundle(t, edits(accounts(40), func(b map[string]any) {
		b["limits"] = append(at(b, "limits").([]any), rests)
	}))
	sum, count, at := digest(raw), lines(raw), bytes.Index(raw, []byte(rests))
	b, err := ReadGCPBundle(raw)
	if err != nil {
		t.Fatal(err)
	}
	over := b.Doors[0].project.raw[at : at+len(rests)]
	for k := range over {
		over[k] = '\n'
	}
	if digest(b.Doors[0].project.raw) == sum || lines(b.Doors[0].project.raw) == count {
		t.Fatal("the bytes written over move neither the digest nor the lines")
	}
	if len(b.Doors) != 40 {
		t.Fatalf("%d doors", len(b.Doors))
	}
	for _, d := range b.Doors {
		a := d.Answer(nil)
		if a.Error != "" || a.Document == nil || a.Document.SHA256 != sum || a.Document.Lines != count || a.Document.Bytes != len(raw) {
			t.Fatalf("%s: the document is %+v, error %q", d.Email, a.Document, a.Error)
		}
	}
}

// Reading a bundle costs as its members, never as the square of how many
// any list of it holds: each list here is read at two sizes, the second
// four times the first (holdsCounted).
func TestReadingABundleCostsAsItsMembers(t *testing.T) {
	binary := countedBinary(t)
	numbered := func(n int, name func(i string) string) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = name(strconv.Itoa(1000000 + i))
		}
		return out
	}
	otherPool := func(i string) string {
		return "principal://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/p" + i + "/subject/s"
	}
	// person is a member outside federation the engine counts and answers
	// no door by.
	person := func(i string) string { return "domain:" + i + ".example" }
	for _, c := range []struct {
		list  string
		small int
		edit  func(n int) func(map[string]any)
	}{
		{"service accounts", 3000, accounts},
		// Providers of a name and nothing more, which the parser does not read.
		{"a pool's providers", 6000, func(n int) func(map[string]any) {
			return func(b map[string]any) {
				items := []any{}
				for _, name := range numbered(n, func(i string) string { return testPool + "/providers/p" + i }) {
					items = append(items, map[string]any{"name": name})
				}
				at(b, "pools", "items", 0, "providers").(map[string]any)["items"] = items
			}
		}},
		{"pools", 3000, func(n int) func(map[string]any) {
			return func(b map[string]any) {
				first := at(b, "pools", "items", 0).(map[string]any)
				items := []any{first}
				for _, name := range numbered(n, func(i string) string {
					return "projects/123456789012/locations/global/workloadIdentityPools/p" + i
				}) {
					items = append(items, map[string]any{"name": name, "state": "ACTIVE", "providers": map[string]any{"status": "read", "items": []any{}}})
				}
				at(b, "pools").(map[string]any)["items"] = items
			}
		}},
		{"folders above", 3000, func(n int) func(map[string]any) {
			return func(b map[string]any) {
				items := at(b, "ancestors", "items").([]any)
				for _, name := range numbered(n, func(i string) string { return "folders/" + i }) {
					items = append(items, map[string]any{"name": name, "parent": "", "policy": map[string]any{"status": "read", "policy": map[string]any{"version": json.Number("1")}}})
				}
				at(b, "ancestors").(map[string]any)["items"] = items
			}
		}},
		// Four times the accounts by four times the project's members.
		{"service accounts by the project's members", 100, func(n int) func(map[string]any) {
			return edits(accounts(n), bindingsOf(projectPolicy, binding(testImpersonor, numbered(20*n, person)...)))
		}},
		{"pools the project's members name", 2500, func(n int) func(map[string]any) {
			return edits(accounts(1), bindingsOf(projectPolicy, binding(testImpersonor, numbered(n, otherPool)...)))
		}},
		{"roles not read", 4000, func(n int) func(map[string]any) {
			var bindings []map[string]any
			for _, role := range numbered(n, func(i string) string { return "roles/custom.r" + i }) {
				bindings = append(bindings, binding(role, testSubject))
			}
			return edits(accounts(1), bindingsOf(projectPolicy, bindings...))
		}},
		{"resources the search found", 1500, func(n int) func(map[string]any) {
			return func(b map[string]any) {
				accounts(n)(b)
				items := []any{}
				for _, name := range numbered(n, func(i string) string { return "//storage.googleapis.com/b" + i }) {
					items = append(items, map[string]any{"resource": name, "policy": map[string]any{"bindings": []any{binding("roles/storage.admin", testSubject)}}})
				}
				at(b, "assets").(map[string]any)["items"] = items
			}
		}},
		{"members the search found on one resource", 2000, func(n int) func(map[string]any) {
			return searchResultOf("//storage.googleapis.com/one", "", "roles/storage.admin", numbered(n, otherPool)...)
		}},
	} {
		t.Run(c.list, func(t *testing.T) {
			holdsCounted(t, binary, c.small, func(n int) func() {
				raw := gcpTestBundle(t, c.edit(n))
				return func() {
					if _, err := ReadGCPBundle(raw); err != nil {
						t.Fatal(err)
					}
				}
			})
		})
	}
}

// Reading a provider costs as its document, and never as the square of any
// list, mapping, condition or nesting it holds.
func TestReadingAProviderCostsAsItsLength(t *testing.T) {
	binary := countedBinary(t)
	clauses := func(n int, between, operator string) string {
		out := make([]string, n)
		for i := range out {
			out[i] = "assertion.c" + strconv.Itoa(1000+i) + operator
		}
		return strings.Join(out, between)
	}
	provider := func(audiences []string, mapping map[string]any, condition string) map[string]any {
		return map[string]any{"oidc": map[string]any{"issuerUri": "https://x", "allowedAudiences": audiences}, "attributeMapping": mapping, "attributeCondition": condition}
	}
	one := []string{"x"}
	for _, c := range []struct {
		shape string
		small int
		of    func(n int) map[string]any
	}{
		{"audiences", 20000, func(n int) map[string]any {
			audiences := make([]string, n)
			for i := range audiences {
				audiences[i] = "aud" + strconv.Itoa(1000000+i)
			}
			return provider(audiences, nil, "")
		}},
		{"mapped attributes", 4000, func(n int) map[string]any {
			mapping := map[string]any{}
			for i := range n {
				mapping["attribute.a"+strconv.Itoa(1000000+i)] = "assertion.a" + strconv.Itoa(1000000+i)
			}
			return provider(one, mapping, "attribute.a1000000 == 'x'")
		}},
		{"a condition of alternatives", 500, func(n int) map[string]any { return provider(one, nil, clauses(n, " || ", " == 'v'")) }},
		{"a condition of conjuncts", 500, func(n int) map[string]any { return provider(one, nil, clauses(n, " && ", " == 'v'")) }},
		{"a condition of refusals of one claim", 250, func(n int) map[string]any {
			return provider(one, nil, strings.Repeat("assertion.sub != 'a' && ", n)+"true")
		}},
		{"a condition of negations", 1000, func(n int) map[string]any {
			return provider(one, nil, strings.Repeat("!", n)+"(assertion.sub == 'a')")
		}},
		{"a member nested", 200, func(n int) map[string]any {
			nested := strings.Repeat("[", n) + strings.Repeat("]", n)
			return map[string]any{"oidc": map[string]any{"issuerUri": "https://x"}, "x509": map[string]any{"trustStore": json.RawMessage(nested)}}
		}},
	} {
		t.Run(c.shape, func(t *testing.T) {
			holdsCounted(t, binary, c.small, func(n int) func() {
				raw, err := json.Marshal(c.of(n))
				if err != nil {
					t.Fatal(err)
				}
				return func() {
					if _, err := gcp.ParseProvider(raw); err != nil {
						t.Fatal(err)
					}
				}
			})
		})
	}
}

// A name written twice is refused at either end of a list of many, and a
// resource the search names in many results is one door, its results in
// their order.
func TestANameTwiceInALongListIsRefused(t *testing.T) {
	twice := func(of ...any) func(map[string]any) {
		return func(b map[string]any) {
			list := at(b, of...).(map[string]any)
			items := list["items"].([]any)
			list["items"] = append(items, items[0])
		}
	}
	for _, c := range []struct {
		edit func(map[string]any)
		want string
	}{
		{edits(accounts(50), twice("serviceAccounts")), `names the service account "110000000000000000" twice`},
		{edits(accounts(50), func(b map[string]any) {
			at(b, "serviceAccounts", "items", 49).(map[string]any)["email"] = at(b, "serviceAccounts", "items", 0, "email")
			at(b, "serviceAccounts", "items", 49).(map[string]any)["name"] = at(b, "serviceAccounts", "items", 0, "name")
		}), "names two service accounts by one email"},
		{edits(providers(50), twice("pools", "items", 0, "providers")), `names the provider "` + testPool + `/providers/actions0" twice`},
	} {
		if _, err := ReadGCPBundle(gcpTestBundle(t, c.edit)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q, want %q", err, c.want)
		}
	}
	one, two := "//storage.googleapis.com/one", "//storage.googleapis.com/two"
	resources := resourcesOf(t, edits(
		searchResultOf(two, "", "roles/storage.admin", testSubject),
		searchResultOf(one, "", "roles/storage.admin", testSubject),
		searchResultOf(two, "storage.googleapis.com/Bucket", "roles/storage.objectViewer", testWholePool)))
	k := slices.IndexFunc(resources, func(r GCPResource) bool { return r.Name == two })
	if k < 0 || resources[k].Kind != "storage.googleapis.com/Bucket" || len(resources[k].own.searched) != 2 || resources[k].own.searched[0].members[0].Text != testSubject {
		t.Errorf("the resource of two results is %v, place %d", namesOf(resources), k)
	}
}

// poolNames are the names of n pools of the test project.
func poolNames(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = "projects/123456789012/locations/global/workloadIdentityPools/p" + strconv.Itoa(1000000+i)
	}
	return out
}

// Answering every door of a project costs as its bundle and what the
// answers write, never as the doors by the members by the pools: each
// shape here is answered at one size and at four times it (holdsCounted).
// A door past a bound of the engine's writes no more than why, so nothing
// the answers write stops the first three.
func TestAnsweringTheDoorsOfAProjectCostsAsItsBundle(t *testing.T) {
	binary := countedBinary(t)
	pools := func(n int, shape func(i int, pool any) any) func(map[string]any) {
		return func(b map[string]any) {
			items := []any{}
			for i, name := range poolNames(n) {
				items = append(items, shape(i, map[string]any{"name": name, "state": "ACTIVE", "providers": map[string]any{"status": "read", "items": []any{}}}))
			}
			at(b, "pools").(map[string]any)["items"] = items
		}
	}
	asWritten := func(_ int, pool any) any { return pool }
	naming := func(n, pools int, name func(i int) string) func(map[string]any) {
		members := make([]string, n)
		for i := range members {
			members[i] = "principalSet://iam.googleapis.com/" + name(i%pools) + "/attribute.repository/acme/repo" + strconv.Itoa(i)
		}
		return bindingsOf(projectPolicy, binding(testImpersonor, members...))
	}
	outside := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = "serviceAccount:x" + strconv.Itoa(1000000+i) + "@other.iam.gserviceaccount.com"
		}
		return out
	}
	refusedBy := func(call string, on any) map[string]any {
		return map[string]any{"call": call, "on": on, "code": json.Number("403"), "status": "PERMISSION_DENIED", "reason": "", "domain": "", "service": "", "permission": "", "why": ""}
	}
	conditions := func(b map[string]any, expression string) map[string]any {
		return map[string]any{"role": b["role"], "members": b["members"], "condition": map[string]any{"expression": expression}}
	}
	for _, c := range []struct {
		shape string
		small int
		edit  func(n int) func(map[string]any)
	}{
		{"accounts by members by the pools they name", 50, func(n int) func(map[string]any) {
			names := poolNames(4 * n)
			return edits(accounts(n), pools(4*n, asWritten), naming(12*n, 4*n, func(i int) string { return names[i] }))
		}},
		{"accounts by members that escape a pool of another project", 50, func(n int) func(map[string]any) {
			return edits(accounts(n), pools(4*n, asWritten), naming(12*n, 4*n, func(i int) string {
				return "projects/999999999999/locations/global/workloadIdentityPools/%70" + strconv.Itoa(1000000+i)
			}))
		}},
		{"accounts by members past the bound of one pool", 60, func(n int) func(map[string]any) {
			return edits(accounts(n), naming(12*n, 1, func(int) string { return testPool }))
		}},
		{"accounts by members that open no door", 60, func(n int) func(map[string]any) {
			return edits(accounts(n), withRole("projects/acme-prod/roles/reader", "storage.objects.get"),
				bindingsOf(projectPolicy, binding("projects/acme-prod/roles/reader", outside(40*n)...)))
		}},
		{"accounts by members outside", 40, func(n int) func(map[string]any) {
			return edits(accounts(n), bindingsOf(projectPolicy, binding(testImpersonor, outside(40*n)...)))
		}},
		{"members outside of one door", 6000, func(n int) func(map[string]any) {
			return bindingsOf(accountPolicy, binding(testImpersonor, outside(n)...))
		}},
		{"members under one long condition", 400, func(n int) func(map[string]any) {
			return bindingsOf(projectPolicy, conditions(binding("roles/viewer", outside(n)...), strings.Repeat("a", 1000*n)))
		}},
		{"results of the search", 1500, func(n int) func(map[string]any) {
			return func(b map[string]any) {
				items := []any{}
				for i := range n {
					for _, resource := range []string{"//storage.googleapis.com/projects/_/buckets/b" + strconv.Itoa(i), "//storage.googleapis.com/projects/_/buckets/one", "//cloudresourcemanager.googleapis.com/projects/acme-prod"} {
						items = append(items, map[string]any{"resource": resource, "policy": map[string]any{"bindings": []any{binding("roles/viewer", outside(1)...)}}})
					}
				}
				at(b, "assets").(map[string]any)["items"] = items
			}
		}},
		// The limits are the collector's lines about calls the doors do not
		// rest on, so no answer writes one.
		{"accounts by limits about none of them", 250, func(n int) func(map[string]any) {
			return edits(accounts(n), func(b map[string]any) {
				for i := range 32 * n {
					b["limits"] = append(at(b, "limits").([]any), "GET storage.googleapis.com/storage/v1/b"+strconv.Itoa(i)+" was not asked")
				}
			})
		}},
		// Google refused each account its own policy, and each of the
		// project's roles nothing binds.
		{"accounts by the refusals of their policies", 1000, func(n int) func(map[string]any) {
			return edits(accounts(n), func(b map[string]any) {
				refused := []any{}
				for _, item := range at(b, "serviceAccounts", "items").([]any) {
					account := item.(map[string]any)
					account["policy"] = map[string]any{"status": "refused", "policy": nil}
					refused = append(refused, refusedBy(callServiceAccountPolicy, account["uniqueId"]))
				}
				for i := range 16 * n {
					refused = append(refused, refusedBy(callProjectRole, "projects/acme-prod/roles/r"+strconv.Itoa(i)))
				}
				b["refused"] = refused
			})
		}},
	} {
		t.Run(c.shape, func(t *testing.T) {
			holdsCounted(t, binary, c.small, func(n int) func() {
				raw := gcpTestBundle(t, c.edit(n))
				return func() {
					b, err := ReadGCPBundle(raw)
					if err != nil {
						t.Fatal(err)
					}
					for _, d := range b.Doors {
						d.Answer(nil)
					}
					for _, d := range b.Resources {
						d.Answer(nil)
					}
				}
			})
		})
	}
}

// The refusals and the limits that say why something was not read are those
// of its call and of what the call was about, in the bundle's order,
// whatever stands between them: a call or a name another opens with is not
// that one.
func TestTheReasonsOfACallAreItsOwnInTheBundlesOrder(t *testing.T) {
	const about = callProviders + " for " + testPool
	limits := []string{about + " ended, z", "x", about + "-2 ended", about, callPools + " ended", about + " ended, a", "", about + " ", about + " ended, z"}
	var refused []GCPRefusal
	for _, r := range [][2]string{{callRole, "b"}, {callProjectRole, "a"}, {callRole, "a"}, {callPools, ""}, {callRole, "ab"}, {callProjectRole, "a"}, {callPools, "a"}} {
		refused = append(refused, GCPRefusal{Call: r[0], On: r[1], Code: len(refused)})
	}
	p := &gcpProject{limits: limits, refused: refused}
	for lead, want := range map[string][]string{
		about:                {limits[0], limits[5], limits[7], limits[8]},
		about + "-2":         {limits[2]},
		callPools:            {limits[4]},
		callProviders:        {limits[0], limits[2], limits[3], limits[5], limits[7], limits[8]},
		callFolder:           nil,
		"zz":                 nil,
		about + " ended, zz": nil,
	} {
		if got := p.limitsOf(lead); !slices.Equal(got, want) {
			t.Errorf("limits of %q: %q, want %q", lead, got, want)
		}
	}
	for _, c := range []struct {
		on    string
		calls []string
		want  []GCPRefusal
	}{
		{"a", []string{callRole, callProjectRole, callOrganizationRole}, []GCPRefusal{refused[1], refused[2], refused[5]}},
		{"b", []string{callProjectRole, callRole}, []GCPRefusal{refused[0]}},
		{"", []string{callPools}, []GCPRefusal{refused[3]}},
		{"", []string{callRole}, nil},
		{"c", []string{callRole}, nil},
	} {
		if got := p.refusedOf(c.on, c.calls...); !slices.Equal(got, c.want) {
			t.Errorf("refusals of %q on %q: %+v, want %+v", c.calls, c.on, got, c.want)
		}
	}
}

// The members outside a door are all counted, and no more of them are said
// by value than the engine places grants for one door: the answer says it
// where it leaves any out.
func TestTheMembersOutsideADoorSaidByValueAreBounded(t *testing.T) {
	const more = ", and more that are counted here and not named, past the 512 the engine names)"
	outside := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = "serviceAccount:x" + strconv.Itoa(9000000-i) + "@other.iam.gserviceaccount.com"
		}
		return out
	}
	for _, c := range []struct {
		name             string
		account, project []string
		count, named     int
		first            string
		said             bool
	}{
		{"at the bound", outside(512), nil, 512, 512, outside(512)[511], false},
		{"past it", outside(513), nil, 513, 512, outside(513)[512], true},
		{"past it across two policies", outside(300), outside(600), 900, 512, outside(600)[599], true},
		{"one twice", append(outside(512), outside(512)...), nil, 1024, 512, outside(512)[511], false},
	} {
		_, a := doorOf(t, edits(bindingsOf(organisationPolicy), bindingsOf(accountPolicy, binding(testImpersonor, c.account...)), bindingsOf(projectPolicy, binding(testImpersonor, c.project...))), "")
		if a.Outside == nil || len(a.Outside.Members) != 1 {
			t.Fatalf("%s: %+v", c.name, a.Outside)
		}
		m := a.Outside.Members[0]
		if m.Count != c.count || len(m.Values) != c.named || m.Values[0] != c.first || !slices.IsSorted(m.Values) {
			t.Errorf("%s: %d counted, %d named from %s", c.name, m.Count, len(m.Values), m.Values[0])
		}
		if strings.Contains(a.Outside.Sentence, more) != c.said {
			t.Errorf("%s: %.200q", c.name, a.Outside.Sentence)
		}
	}
}

// Proving a door's fixes reads a binding again once, however many of its
// members the door's grants are of: the work is counted in what reading the
// binding's members allocates, of which no machine's load is a part.
func TestABindingIsReadAgainOncePerDoor(t *testing.T) {
	const grants = 8
	// parsing is what a binding of grants members of one pool and others
	// outside federation allocates to be read, and proving what binding the
	// door's grants again from it does.
	allocates := func(others int) (parsing, proving float64) {
		var members []string
		for i := range grants {
			members = append(members, "principalSet://iam.googleapis.com/"+testPool+"/attribute.repository/acme/repo"+strconv.Itoa(i))
		}
		for i := range others {
			members = append(members, "serviceAccount:x"+strconv.Itoa(1000000+i)+"@other.iam.gserviceaccount.com")
		}
		d, _ := doorOf(t, bindingsOf(accountPolicy, binding(testImpersonor, members...)), "")
		r, err := d.read()
		if err != nil || len(r.grants) != grants {
			t.Fatalf("%d grants, %v", len(r.grants), err)
		}
		at := r.parts[0].member.binding
		policy := slices.Concat([]byte(`{"bindings": [`), r.project.raw[at.start:at.end], []byte(`]}`))
		parsing = testing.AllocsPerRun(3, func() {
			if _, err := gcp.ParseMembers(policy); err != nil {
				t.Fatal(err)
			}
		})
		return parsing, testing.AllocsPerRun(3, func() {
			if again, differs := r.eachAgain(); differs != 0 || len(again) != grants {
				t.Fatalf("grant %d of %d binds again to another", differs, len(again))
			}
		})
	}
	parsingFew, provingFew := allocates(0)
	parsingMany, provingMany := allocates(2000)
	if parsingMany < 4*parsingFew {
		t.Fatalf("2,000 more members read with %.0f allocations, and none with %.0f: what reading them costs is not counted", parsingMany, parsingFew)
	}
	times := (provingMany - provingFew) / (parsingMany - parsingFew)
	t.Logf("the binding was read again %.2f times", times)
	if times > 1.1 {
		t.Errorf("the binding of a door's %d grants was read again %.2f times, want once", grants, times)
	}
}

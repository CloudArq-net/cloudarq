//go:build !tinygo

package report

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// gcpBundleCases is the collector's corpus of Google Cloud projects'
// bundles, each as cloudarq-collect gcp writes it.
const gcpBundleCases = "../../testdata/gcp-bundles"

// gcpCorpus is every bundle of the corpus, by case.
func gcpCorpus(t *testing.T) map[string][]byte {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(gcpBundleCases, "*", "bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	// Fourteen cases: one fewer, and every test that walks the corpus
	// would pass over what is left.
	if len(paths) < 14 {
		t.Fatalf("%d Google Cloud bundles, and the corpus holds fourteen", len(paths))
	}
	out := map[string][]byte{}
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		out[filepath.Base(filepath.Dir(p))] = raw
	}
	return out
}

// gcpTestBundle is the corpus's first case, a service account opened to
// one subject of a GitHub pool, decoded, edited and written again, its
// organisation's group written as a person (gcpCaseBundle).
func gcpTestBundle(t *testing.T, edit func(map[string]any)) []byte {
	t.Helper()
	return gcpCaseBundle(t, "01-github-subject-to-service-account", edit)
}

// organisationGroup is the organisation's one member as the corpus's cases
// were collected, a group.
const organisationGroup = "group:(removed)"

// organisationMembers are the members of the organisation's one binding.
func organisationMembers(b map[string]any) []any {
	return at(b, "ancestors", "items", 0, "policy", "policy", "bindings", 0, "members").([]any)
}

// asCollected writes the organisation's member back as the case was
// collected, a group.
func asCollected(b map[string]any) { organisationMembers(b)[0] = organisationGroup }

// gcpCaseBundle is a case of the corpus decoded, edited and written again.
// As collected, the organisation's policy binds one group, which can stand
// for a service account, so that every door of the case is one whose
// answer is not read whole (standsForAccount); the tests read it with that
// member written as a person instead, on the same line, so that its doors
// are read whole until an edit says otherwise, as asCollected does.
func gcpCaseBundle(t *testing.T, name string, edit func(map[string]any)) []byte {
	t.Helper()
	raw, ok := gcpCorpus(t)[name]
	if !ok {
		t.Fatalf("the corpus holds no case %s", name)
	}
	var b map[string]any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&b); err != nil {
		t.Fatal(err)
	}
	if members := organisationMembers(b); len(members) != 1 || members[0] != organisationGroup {
		t.Fatalf("%s: the organisation's policy binds %v, and the tests read it as one group", name, members)
	}
	organisationMembers(b)[0] = "user:(removed)"
	if edit != nil {
		edit(b)
	}
	out, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Every bundle of the corpus is read, with every service account it holds
// a door, each list's status as written, and every policy and provider
// read by the parser.
func TestEveryGCPBundleOfTheCorpusIsRead(t *testing.T) {
	doors := 0
	for name, raw := range gcpCorpus(t) {
		b, err := ReadGCPBundle(raw)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		var c struct {
			ServiceAccounts struct {
				Status string
				Items  []json.RawMessage
			} `json:"serviceAccounts"`
			Pools struct {
				Status string
				Items  []json.RawMessage
			} `json:"pools"`
		}
		if err := json.Unmarshal(raw, &c); err != nil {
			t.Fatal(err)
		}
		if len(b.Doors) != len(c.ServiceAccounts.Items) || b.ServiceAccounts != c.ServiceAccounts.Status || len(b.Pools.Items) != len(c.Pools.Items) || b.Pools.Status != c.Pools.Status {
			t.Errorf("%s: %d doors of %d service accounts (%s), %d pools of %d (%s)", name, len(b.Doors), len(c.ServiceAccounts.Items), b.ServiceAccounts, len(b.Pools.Items), len(c.Pools.Items), b.Pools.Status)
		}
		for _, d := range b.Doors {
			p := d.project
			for _, policy := range append([]policyRead{d.own, p.policy}, p.above...) {
				if policy.unread != nil {
					t.Errorf("%s: the allow policy of %s was not read: %v", name, policy.resource, policy.unread)
				}
			}
			for _, pool := range p.pools {
				if pool.unread != nil {
					t.Errorf("%s: %v", name, pool.unread)
				}
			}
		}
		doors += len(b.Doors)
	}
	if doors < 10 {
		t.Errorf("%d doors over the corpus; the reading was held over too few", doors)
	}
	t.Logf("%d doors read over the corpus", doors)
}

// A bundle whose project policy binds five thousand people, which the
// collector writes user:(removed), is read in a few megabytes: what a
// policy's members keep of their bindings grows with the bindings, not
// with the members times the binding.
func TestAPolicyOfManyMembersIsReadInMemoryOfItsSize(t *testing.T) {
	const n = 5000
	raw := gcpTestBundle(t, func(b map[string]any) {
		removed := make([]any, n)
		for i := range removed {
			removed[i] = "user:(removed)"
		}
		at(b, "policy").(map[string]any)["policy"] = map[string]any{"version": json.Number("1"), "bindings": []any{map[string]any{"role": "roles/owner", "members": removed}}}
		at(b, "people", 1).(map[string]any)["removed"] = json.Number(strconv.Itoa(n))
	})
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	b, err := ReadGCPBundle(raw)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 128<<20 {
		t.Errorf("reading a bundle of %d bytes whose project policy binds %d members allocated %d MB", len(raw), n, allocated>>20)
	}
	runtime.KeepAlive(b)
}

// Each member of a policy is where the bundle writes it: the bytes at its
// offset are the member as a JSON string, and its path names it.
func TestAPolicysMembersAreWhereTheBundleWritesThem(t *testing.T) {
	corpus := gcpCorpus(t)
	members := 0
	for _, name := range []string{"10-people-replaced", "14-trust-domain-principal", "07-conditional-binding", "13-binding-on-a-resource"} {
		raw := corpus[name]
		r := &bundleReader{raw: raw}
		root, err := read(raw)
		if err != nil {
			t.Fatal(err)
		}
		b, p := r.bundle(root)
		if r.err != nil {
			t.Fatal(r.err)
		}
		policies := append([]policyRead{p.policy}, p.above...)
		for _, d := range b.Doors {
			policies = append(policies, d.own)
		}
		for _, res := range p.results {
			policies = append(policies, res.policy)
		}
		for _, policy := range policies {
			for _, m := range policy.members {
				written := string(raw[m.at.start:m.at.end])
				if want := quote(m.Text); written != want || !strings.HasPrefix(m.path, policy.path+".policy.bindings[") {
					t.Errorf("%s: %s at %s, want %s under %s", name, written, m.path, want, policy.path)
				}
				members++
			}
		}
	}
	if members < 15 {
		t.Errorf("%d members located; the policies hold more", members)
	}
	t.Logf("%d members located where the bundle writes them", members)
}

// TestAHostileGCPBundleIsRefusedInWords: a bundle that is not one project's
// as the collector writes it is refused whole, in words naming what is
// wrong and where, and each refusal is for its own reason, since the
// bundle each starts from is read.
func TestAHostileGCPBundleIsRefusedInWords(t *testing.T) {
	set := func(value any, path ...any) func(map[string]any) {
		return func(b map[string]any) {
			at(b, path[:len(path)-1]...).(map[string]any)[path[len(path)-1].(string)] = value
		}
	}
	drop := func(path ...any) func(map[string]any) {
		return func(b map[string]any) {
			delete(at(b, path[:len(path)-1]...).(map[string]any), path[len(path)-1].(string))
		}
	}
	twice := func(path ...any) func(map[string]any) {
		return func(b map[string]any) {
			list := at(b, path[:len(path)-1]...).(map[string]any)
			key := path[len(path)-1].(string)
			list[key] = append(list[key].([]any), list[key].([]any)[0])
		}
	}
	other := func(edit func(map[string]any), path ...any) func(map[string]any) {
		return func(b map[string]any) {
			list := at(b, path[:len(path)-1]...).(map[string]any)
			key := path[len(path)-1].(string)
			var copied map[string]any
			raw, _ := json.Marshal(list[key].([]any)[0])
			decoder := json.NewDecoder(bytes.NewReader(raw))
			decoder.UseNumber()
			_ = decoder.Decode(&copied)
			edit(copied)
			list[key] = append(list[key].([]any), copied)
		}
	}
	provider := func(raw string) func(map[string]any) {
		return set([]any{json.RawMessage(raw)}, "pools", "items", 0, "providers", "items")
	}
	refusal := map[string]any{"call": "GET x", "on": "", "code": json.Number("403"), "status": "PERMISSION_DENIED", "reason": "", "domain": "", "service": "", "permission": "", "why": ""}
	withRefusal := func(member string, value any) func(map[string]any) {
		return func(b map[string]any) {
			r := map[string]any{}
			for k, v := range refusal {
				r[k] = v
			}
			if value == nil {
				delete(r, member)
			} else {
				r[member] = value
			}
			b["refused"] = []any{r}
		}
	}
	const pool = "projects/123456789012/locations/global/workloadIdentityPools/github"
	base := string(gcpTestBundle(t, nil))
	cases := []struct {
		name string
		raw  []byte
		edit func(map[string]any)
		says string
	}{
		{name: "past the bound", raw: append(bytes.Repeat([]byte(" "), MaxBundleBytes), "{}"...), says: "this file is larger than 64 MB, the most the engine reads of a bundle"},
		{name: "not JSON", raw: []byte("not json"), says: "this file is not a CloudArq bundle (invalid character 'o' in literal null (expecting 'u')); give the engine the file cloudarq-collect writes"},
		{name: "no format", edit: drop("format"), says: "this file is not a CloudArq bundle: it names no format; give the engine the file cloudarq-collect writes"},
		{name: "another format", edit: set("cloudarq.collect/v9", "format"), says: `this bundle's format is "cloudarq.collect/v9", and this engine reads cloudarq.collect/v1`},
		{name: "no provider", edit: drop("provider"), says: "this bundle names no provider, and this engine reads bundles of AWS accounts, Entra tenants and Google Cloud projects"},
		{name: "another provider", edit: set("oci", "provider"), says: `this bundle is of "oci", and this engine reads bundles of AWS accounts, Entra tenants and Google Cloud projects`},
		{name: "an Entra tenant's", edit: set("azure", "provider"), says: `this bundle is of "azure", and this engine reads bundles of AWS accounts, Entra tenants and Google Cloud projects`},
		{name: "a member the collector does not write", edit: set(true, "complete"), says: `the bundle's top level holds the member "complete", which cloudarq-collect gcp does not write, so this bundle is not as cloudarq-collect wrote it`},
		{name: "no people", edit: drop("people"), says: `the bundle's top level has no member "people", so this bundle is not as cloudarq-collect wrote it`},
		{name: "a member written twice", raw: []byte(strings.Replace(base, "{", `{"limits": [],`, 1)), says: `the bundle's top level writes the member "limits" twice, and which of the two is meant is not known`},
		{name: "a project partly read", edit: set("partial", "project", "status"), says: `the bundle's project.status says "partial", which is none of read and refused`},
		{name: "a project's number that is not one", edit: set("12345678901x", "project", "number"), says: `the bundle's project.number is "12345678901x", which is not a project's number`},
		{name: "a project read with no number", edit: set("", "project", "number"), says: "the bundle's project says read and names no ID or no number"},
		{name: "a project under a project", edit: set("projects/1", "project", "parent"), says: `the bundle's project.parent is "projects/1", which is neither folders/<number> nor organizations/<number>`},
		{name: "a policy refused that holds one", edit: set("refused", "policy", "status"), says: "the bundle's policy says refused and holds a policy"},
		{name: "a policy read that is null", edit: set(nil, "policy", "policy"), says: "the bundle's policy.policy is not an object, and a policy read is one"},
		{name: "a policy that is not a status and a policy", edit: set(true, "policy", "etag"), says: `the bundle's policy holds the member "etag"`},
		{name: "an ancestors status the collector does not write", edit: set("done", "ancestors", "status"), says: `the bundle's ancestors.status says "done", which is none of read, refused and partial`},
		{name: "ancestors refused that hold one", edit: set("refused", "ancestors", "status"), says: "the bundle's ancestors says refused and holds 1 item"},
		{name: "a project among the ancestors", edit: set("projects/1", "ancestors", "items", 0, "name"), says: `the bundle's ancestors.items[0].name is "projects/1"`},
		{name: "an ancestor twice", edit: twice("ancestors", "items"), says: `the bundle's ancestors names "organizations/111111111111" twice`},
		{name: "ancestors without items", edit: drop("ancestors", "items"), says: `the bundle's ancestors has no member "items"`},
		{name: "a pool's display name", edit: set("GitHub", "pools", "items", 0, "displayName"), says: `the bundle's pools.items[0] holds the member "displayName"`},
		{name: "another project's pool", edit: set("projects/999999999999/locations/global/workloadIdentityPools/github", "pools", "items", 0, "name"), says: `the bundle's pools.items[0].name names the pool "projects/999999999999/locations/global/workloadIdentityPools/github", which is not one of project "acme-prod"'s`},
		{name: "a pool's name of another shape", edit: set(pool+"/providers/actions", "pools", "items", 0, "name"), says: "which is not projects/<project>/locations/<location>/workloadIdentityPools/<pool>"},
		{name: "a pool twice", edit: twice("pools", "items"), says: "the bundle's pools names the pool " + strconv.QuoteToASCII(pool) + " twice"},
		{name: "a pool disabled in words", edit: set("yes", "pools", "items", 0, "disabled"), says: "the bundle's pools.items[0].disabled is not true or false"},
		{name: "a pool's state written null", edit: set(nil, "pools", "items", 0, "state"), says: "the bundle's pools.items[0].state is not a string"},
		{name: "a provider that is not an object", edit: provider(`"github"`), says: "the bundle's pools.items[0].providers.items[0] is not an object, and a provider is one"},
		{name: "another pool's provider", edit: provider(`{"name": "projects/123456789012/locations/global/workloadIdentityPools/other/providers/a", "oidc": {}}`), says: "which is not one of the pool " + strconv.QuoteToASCII(pool) + "'s providers"},
		{name: "a pool named with an escape", edit: set(pool+"\x1b[2J\u202e", "pools", "items", 0, "name"), says: "which is not one of the pool " + strconv.QuoteToASCII(pool+"\x1b[2J\u202e") + "'s providers"},
		{name: "a provider named twice", edit: provider(`{"name": "` + pool + `/providers/a", "name": "` + pool + `/providers/b", "oidc": {}}`), says: `the bundle's pools.items[0].providers.items[0] writes the member "name" 2 times, and a provider names itself once`},
		{name: "a provider twice", edit: twice("pools", "items", 0, "providers", "items"), says: "the bundle's pools.items[0].providers names the provider " + strconv.QuoteToASCII(pool+"/providers/actions") + " twice"},
		{name: "providers refused that hold one", edit: set("refused", "pools", "items", 0, "providers", "status"), says: "the bundle's pools.items[0].providers says refused and holds 1 item"},
		{name: "a service account with no policy", edit: drop("serviceAccounts", "items", 0, "policy"), says: `the bundle's serviceAccounts.items[0] has no member "policy"`},
		{name: "a service account named for another", edit: set("projects/acme-prod/serviceAccounts/other@acme-prod.iam.gserviceaccount.com", "serviceAccounts", "items", 0, "name"), says: "which is not projects/<project>/serviceAccounts/<its email>"},
		{name: "a unique ID that is not a number", edit: set("deploy", "serviceAccounts", "items", 0, "uniqueId"), says: `the bundle's serviceAccounts.items[0].uniqueId is "deploy", which is not a number`},
		{name: "a service account disabled in words", edit: set("false", "serviceAccounts", "items", 0, "disabled"), says: "the bundle's serviceAccounts.items[0].disabled is not true or false"},
		{name: "a service account twice", edit: twice("serviceAccounts", "items"), says: `the bundle's serviceAccounts names the service account "110000000000000000001" twice`},
		{name: "two service accounts of one email", edit: other(func(s map[string]any) { s["uniqueId"] = "110000000000000000002" }, "serviceAccounts", "items"), says: "the bundle's serviceAccounts names two service accounts by one email"},
		{name: "a service accounts status the collector does not write", edit: set("done", "serviceAccounts", "status"), says: `the bundle's serviceAccounts.status says "done"`},
		{name: "permissions that are not a list", edit: set("iam.serviceAccounts.getAccessToken", "roles", "items", 0, "includedPermissions"), says: "the bundle's roles.items[0].includedPermissions is not a list"},
		{name: "a permission that is not a string", edit: set([]any{true}, "roles", "items", 0, "includedPermissions"), says: "the bundle's roles.items[0].includedPermissions[0] is not a string"},
		{name: "a role twice", edit: twice("roles", "items"), says: `the bundle's roles names the role "roles/iam.workloadIdentityUser" twice`},
		{name: "an asset that is not an object", edit: set([]any{"bucket"}, "assets", "items"), says: "the bundle's assets.items[0] is not an object"},
		{name: "an asset's explanation", edit: set([]any{map[string]any{"resource": "x", "explanation": map[string]any{}}}, "assets", "items"), says: `the bundle's assets.items[0] holds the member "explanation"`},
		{name: "an asset on no resource", edit: set([]any{map[string]any{"assetType": "storage.googleapis.com/Bucket", "policy": map[string]any{}}}, "assets", "items"), says: `the bundle's assets.items[0] has no member "resource"`},
		{name: "an asset on a resource by a relative name", edit: set([]any{map[string]any{"resource": "projects/_/buckets/b"}}, "assets", "items"), says: `the bundle's assets.items[0].resource is "projects/_/buckets/b", which is not a full resource name, //<service>/<resource>`},
		{name: "an asset whose policy is not one", edit: set([]any{map[string]any{"resource": "//storage.googleapis.com/b", "policy": []any{}}}, "assets", "items"), says: "the bundle's assets.items[0].policy is not an object, and a policy is one"},
		{name: "an asset's type in a list", edit: set([]any{map[string]any{"resource": "//storage.googleapis.com/b", "assetType": []any{}}}, "assets", "items"), says: "the bundle's assets.items[0].assetType is not a string"},
		{name: "an asset's folders in a string", edit: set([]any{map[string]any{"resource": "//storage.googleapis.com/b", "folders": "folders/1"}}, "assets", "items"), says: "the bundle's assets.items[0].folders is not a list"},
		{name: "a refusal's code in words", edit: withRefusal("code", "403"), says: "the bundle's refused[0].code is not a number"},
		{name: "a refusal's code with a fraction", edit: withRefusal("code", json.Number("403.5")), says: "the bundle's refused[0].code is 403.5, which is not a whole number of at least 0"},
		{name: "a refusal with no why", edit: withRefusal("why", nil), says: `the bundle's refused[0] has no member "why"`},
		{name: "a refusal with Google's message", edit: withRefusal("message", "Permission denied"), says: `the bundle's refused[0] holds the member "message"`},
		{name: "a limit that is not a sentence", edit: set([]any{json.Number("3")}, "limits"), says: "the bundle's limits[0] is not a string"},
		{name: "people none of whom was removed", edit: set(json.Number("0"), "people", 0, "removed"), says: "the bundle's people[0].removed is 0, which is not a whole number of at least 1"},
		{name: "people counted in words", edit: set("1", "people", 0, "removed"), says: "the bundle's people[0].removed is not a number"},
	}
	said := map[string]string{}
	for _, c := range cases {
		raw := c.raw
		if raw == nil {
			raw = gcpTestBundle(t, c.edit)
		}
		_, err := ReadGCPBundle(raw)
		if err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: refused with %v; want it to say %q", c.name, err, c.says)
			continue
		}
		if earlier, ok := said[err.Error()]; ok {
			t.Errorf("%s is refused for the reason %s is: %v", c.name, earlier, err)
		}
		said[err.Error()] = c.name
		if strings.ContainsFunc(err.Error(), func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			t.Errorf("%s: the refusal holds a control character: %q", c.name, err)
		}
	}
	if _, err := ReadGCPBundle(gcpTestBundle(t, nil)); err != nil {
		t.Fatalf("the bundle the refusals start from is refused: %v", err)
	}
	t.Logf("%d hostile bundles, each refused for its own reason", len(cases))
}

// A bundle of a provider the engine reads none of is refused by
// UnreadBundle in the readers' words, and its findings are the format and
// the reason alone.
func TestABundleOfNoProviderReadIsRefusedNamingTheThree(t *testing.T) {
	for raw, says := range map[string]string{
		`{"format":"cloudarq.collect/v1","provider":"oci"}`: `this bundle is of "oci", and this engine reads bundles of AWS accounts, Entra tenants and Google Cloud projects`,
		`{"format":"cloudarq.collect/v1","provider":"AWS"}`: `this bundle is of "AWS", and this engine reads bundles of AWS accounts, Entra tenants and Google Cloud projects`,
		`{"format":"cloudarq.collect/v1"}`:                  "this bundle names no provider, and this engine reads bundles of AWS accounts, Entra tenants and Google Cloud projects",
		`{"format":"cloudarq.collect/v1","provider":null}`:  "this bundle names no provider, and this engine reads bundles of AWS accounts, Entra tenants and Google Cloud projects",
		`{"provider":"oci"}`:                                "this file is not a CloudArq bundle: it names no format; give the engine the file cloudarq-collect writes",
		`[]`:                                                "this file is not a CloudArq bundle: it holds no JSON object; give the engine the file cloudarq-collect writes",
	} {
		err := UnreadBundle([]byte(raw))
		if err == nil || !strings.Contains(err.Error(), says) {
			t.Errorf("%s: %v, want %q", raw, err, says)
			continue
		}
		var findings map[string]string
		if json.Unmarshal(UnreadFindings([]byte(raw)), &findings) != nil || len(findings) != 2 || findings["format"] != FindingsFormat || findings["error"] != err.Error() {
			t.Errorf("%s: the findings are %s", raw, UnreadFindings([]byte(raw)))
		}
	}
}

// A provider the parser does not read leaves its pool's providers not read
// whole, with the parser's reason, and every other provider of the pool
// still read; the bundle is read all the same.
func TestAProviderTheParserDoesNotReadIsSaid(t *testing.T) {
	const pool = "projects/123456789012/locations/global/workloadIdentityPools/github"
	raw := gcpTestBundle(t, func(b map[string]any) {
		items := at(b, "pools", "items", 0, "providers", "items").([]any)
		at(b, "pools", "items", 0, "providers").(map[string]any)["items"] = append(items, json.RawMessage(`{"name": "`+pool+`/providers/labelled", "state": "ACTIVE"}`))
	})
	b, err := ReadGCPBundle(raw)
	if err != nil {
		t.Fatal(err)
	}
	p := b.Doors[0].project.pools[0]
	if p.unread == nil || !strings.Contains(p.unread.Error(), "the provider "+strconv.QuoteToASCII(pool+"/providers/labelled")+" was not read: workload identity pool provider: ") || len(p.providers) != 1 {
		t.Errorf("the pool reads %d providers, and says %v", len(p.providers), p.unread)
	}
	if b.Pools.Items[0].Count != 2 {
		t.Errorf("the findings count %d providers, and the bundle holds 2", b.Pools.Items[0].Count)
	}
}

// The findings of a project's bundle are JSON whose members are the
// contract's, in its order, each door's answer the bytes its Answer
// writes, the service accounts' first and then the resources', every list's status as the bundle says it, and the people as
// the bundle counts them; a bundle refused is the format and the reason.
func TestAGCPBundlesFindingsAreItsDoorsAnswers(t *testing.T) {
	resources := 0
	for name, raw := range gcpCorpus(t) {
		findings := GCPFindings(raw, []byte("github:acme\n"), "e")
		var f struct {
			Format, Provider string
			Project          map[string]string
			Doors            []struct {
				Door, UniqueID, Email, Kind, Name string
				Answer                            json.RawMessage
			}
			People []GCPPeople
		}
		if err := json.Unmarshal(findings, &f); err != nil {
			t.Fatalf("%s: %v\n%s", name, err, findings)
		}
		var order []string
		decoder := json.NewDecoder(bytes.NewReader(findings))
		_, _ = decoder.Token()
		for decoder.More() {
			key, _ := decoder.Token()
			order = append(order, key.(string))
			var skip json.RawMessage
			_ = decoder.Decode(&skip)
		}
		want := []string{"format", "provider", "project", "ancestors", "pools", "serviceAccounts", "roles", "assets", "collected_at", "collector", "engine", "bundle_sha256", "doors", "refused", "limits", "people"}
		if strings.Join(order, " ") != strings.Join(want, " ") {
			t.Errorf("%s: the members are %v", name, order)
		}
		b, err := ReadGCPBundle(raw)
		if err != nil {
			t.Fatal(err)
		}
		if f.Format != FindingsFormat || f.Provider != "gcp" || f.Project["id"] != b.Project.ID || len(f.Doors) != len(b.Doors)+len(b.Resources) || len(f.People) != len(b.People) {
			t.Errorf("%s: %+v", name, f)
		}
		for i, d := range f.Doors {
			if i >= len(b.Doors) {
				r := b.Resources[i-len(b.Doors)]
				if d.Door != "resource" || d.Kind != r.Kind || d.Name != r.Name || !bytes.Equal(d.Answer, r.Answer([]byte("github:acme\n")).JSON()) {
					t.Errorf("%s: door %d is %s %s %s", name, i, d.Door, d.Kind, d.Name)
				}
				resources++
				continue
			}
			if d.Door != "service-account" || d.UniqueID != b.Doors[i].UniqueID || !bytes.Equal(d.Answer, b.Doors[i].Answer([]byte("github:acme\n")).JSON()) {
				t.Errorf("%s: door %d is %s %s", name, i, d.Door, d.UniqueID)
			}
		}
	}
	if resources < 2 {
		t.Errorf("%d resources' doors over the corpus; the findings were held over too few", resources)
	}
	var refused map[string]string
	if json.Unmarshal(GCPFindings([]byte(`{"format":"cloudarq.collect/v1","provider":"gcp"}`), nil, "e"), &refused) != nil || len(refused) != 2 || !strings.Contains(refused["error"], `has no member "project"`) {
		t.Errorf("the findings of a bundle refused are %v", refused)
	}
}

// accounts gives the project n service accounts, each a copy of the
// first, with a policy of its own that binds nothing.
func accounts(n int) func(map[string]any) {
	return func(b map[string]any) {
		first := at(b, "serviceAccounts", "items", 0).(map[string]any)
		items := []any{}
		for i := range n {
			account := maps.Clone(first)
			account["email"] = "sa" + strconv.Itoa(i) + "@acme-prod.iam.gserviceaccount.com"
			account["name"] = "projects/acme-prod/serviceAccounts/" + account["email"].(string)
			account["uniqueId"] = strconv.Itoa(110000000000000000 + i)
			account["policy"] = map[string]any{"status": "read", "policy": map[string]any{"version": json.Number("1")}}
			items = append(items, account)
		}
		at(b, "serviceAccounts").(map[string]any)["items"] = items
	}
}

// providers gives the test pool n providers, each a copy of its first.
func providers(n int) func(map[string]any) {
	return func(b map[string]any) {
		first := at(b, "pools", "items", 0, "providers", "items", 0).(map[string]any)
		items := []any{}
		for i := range n {
			provider := maps.Clone(first)
			provider["name"] = testPool + "/providers/actions" + strconv.Itoa(i)
			items = append(items, provider)
		}
		at(b, "pools", "items", 0, "providers").(map[string]any)["items"] = items
	}
}

// A bundle's findings hold its doors' answers to a bound in all, whatever
// its doors multiply: eight service accounts, each taking the project's
// 64 repositories met with 8 providers in 512 grants, would write more
// than the bound. The doors are answered in the order the findings write
// them while their answers fit; the door whose answer would take them past
// the bound is not answered, nor is any door after it, each saying so and
// why, and none of them Nobody.
func TestABundlesAnswersAreBounded(t *testing.T) {
	raw := gcpTestBundle(t, edits(accounts(8), providers(8), repositories(64)))
	b, err := ReadGCPBundle(raw)
	if err != nil {
		t.Fatal(err)
	}
	findings := GCPFindings(raw, nil, "t")
	var f struct {
		Doors []struct {
			Answer json.RawMessage
		}
	}
	if err := json.Unmarshal(findings, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Doors) != len(b.Doors)+len(b.Resources) || len(b.Doors) != 8 || len(b.Resources) != 1 {
		t.Fatalf("%d doors written, of %d service accounts and %d resources", len(f.Doors), len(b.Doors), len(b.Resources))
	}
	beyond := func(lead, enter string) string {
		return lead + " the answers of this bundle's doors, in the order its findings write them, past " + strconv.Itoa(maxAnswersBytes>>20) + " MB, the most the engine writes of one bundle's answers, so who can " + enter + " is not answered"
	}
	const actAs = "act as this service account through workload identity federation"
	written, crossed := 0, -1
	for k, door := range f.Doors {
		var a struct {
			Error    string
			Grants   []json.RawMessage
			Headline *struct{ Sentence string }
		}
		if err := json.Unmarshal(door.Answer, &a); err != nil {
			t.Fatal(err)
		}
		enter := actAs
		if k == len(b.Doors) {
			enter = "hold a role on this project, and on everything in it, through workload identity federation"
		}
		switch {
		case crossed < 0 && a.Error == "":
			if len(a.Grants) != 512 {
				t.Errorf("door %d: %d grants", k+1, len(a.Grants))
			}
			written += len(door.Answer)
		case crossed < 0:
			crossed = k
			if a.Error != beyond("answering it would take", enter) {
				t.Errorf("door %d, the first not answered: %q", k+1, a.Error)
			}
			if whole := len(b.Doors[k].Answer(nil).JSON()); written+whole <= maxAnswersBytes {
				t.Errorf("door %d is not answered, and its answer of %d bytes after %d fits", k+1, whole, written)
			}
		case a.Error != beyond("answering a door before it would have taken", enter):
			t.Errorf("door %d, after the first not answered: %q", k+1, a.Error)
		}
		if a.Error != "" && (len(a.Grants) != 0 || a.Headline != nil) {
			t.Errorf("door %d is not answered and says %d grants and %v", k+1, len(a.Grants), a.Headline)
		}
	}
	if crossed < 1 || written > maxAnswersBytes {
		t.Errorf("the first door not answered is %d, after %d bytes of answers; findings of %d bytes", crossed+1, written, len(findings))
	}
	t.Logf("%d doors answered in %d bytes, the findings %d bytes", crossed, written, len(findings))
}

// A bundle's envelope is refused in words of the file, never of the
// program that reads it.
func TestAnEnvelopeIsRefusedInWordsOfTheFile(t *testing.T) {
	for raw, want := range map[string]string{
		`[]`:                              "it holds no JSON object",
		`"x"`:                             "it holds no JSON object",
		`7`:                               "it holds no JSON object",
		`{"format": 7}`:                   "its format is not a string",
		`{"format": "x", "provider": []}`: "its provider is not a string",
	} {
		err := UnreadBundle([]byte(raw))
		if err == nil || !strings.Contains(err.Error(), "this file is not a CloudArq bundle: "+want) || strings.Contains(err.Error(), "Go ") {
			t.Errorf("%s: %v", raw, err)
		}
		if _, read := ReadGCPBundle([]byte(raw)); read == nil || read.Error() != err.Error() {
			t.Errorf("%s: read as a bundle of Google Cloud, %v", raw, read)
		}
	}
}

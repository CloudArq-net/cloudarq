package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/report"
)

// azureBundleCases is the corpus of Entra tenants' bundles, each as
// cloudarq-collect azure writes it, beside a rationale of what the
// collector read; azureBundleGoldens is where the command's answers to
// them are held.
const azureBundleCases = "../../testdata/azure-bundles"

var azureBundleGoldens = filepath.Join("testdata", "azure-bundles")

func azureBundleCaseNames(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(azureBundleCases)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			names = append(names, e.Name())
		}
	}
	// Twenty-six cases: one fewer, its goldens taken with it, and every
	// test that walks the corpus would pass over what is left.
	if len(names) < 26 {
		t.Fatalf("%d Azure bundle cases, and the corpus holds twenty-six; the goldens would cover too little", len(names))
	}
	return names
}

// azureDeclared are the cases answered a second time with owners declared,
// and the owners: the GitHub organisation the doors of case 10 trust, the
// owner ID case 12's flexible credential is pinned to, and the GitHub
// organisation the blueprints of cases 15 and 17 trust: two credentials
// that each let it in, so neither deletion is proven, and one, whose
// proven deletion is a blueprint's. Their goldens
// are the case's name with .declared before the extension.
var azureDeclared = map[string][]string{
	"10-many-doors":                   {"github:acme"},
	"12-github-repository-owner":      {"github:@123456"},
	"15-blueprint-and-its-identities": {"github:acme"},
	"17-identity-list-refused":        {"github:acme"},
}

// azureBundleRun is one run of the corpus: the golden's name, the bundle,
// and the flags that declare its owners.
type azureBundleRun struct {
	golden, path string
	owners       []string
}

func azureBundleRuns(t *testing.T) []azureBundleRun {
	var runs []azureBundleRun
	for _, name := range azureBundleCaseNames(t) {
		path := filepath.Join(azureBundleCases, name, "bundle.json")
		runs = append(runs, azureBundleRun{golden: name, path: path})
		if owners, ok := azureDeclared[name]; ok {
			var flags []string
			for _, o := range owners {
				flags = append(flags, "--owner", o)
			}
			runs = append(runs, azureBundleRun{golden: name + ".declared", path: path, owners: flags})
		}
	}
	return runs
}

// TestAzureBundleGoldens runs every case of testdata/azure-bundles end to
// end, as TestBundleGoldens runs an AWS account's: the command's text and
// its JSON, and, where the command says anything on standard error or
// exits other than 0, both, in <run>.stderr, which both forms must agree
// on. The cases azureDeclared names run again with their owners declared.
// A golden beside which a <case>.rationale.md stands says why the engine
// answers a door as it does where the case's own rationale, which is the
// collector's, does not. The findings name the engine that wrote them,
// which changes with every commit, so the goldens hold
// "cloudarq (this build)" in its place.
func TestAzureBundleGoldens(t *testing.T) {
	thisBuild := `"engine":` + strconv.Quote(engineName(t))
	runs := azureBundleRuns(t)
	names := azureBundleCaseNames(t)
	goldens, err := os.ReadDir(azureBundleGoldens)
	if err != nil && !*update {
		t.Fatal(err)
	}
	rationales := 0
	for _, g := range goldens {
		run, extension, _ := strings.Cut(g.Name(), ".")
		if form, declared := strings.CutPrefix(extension, "declared."); declared {
			run, extension = run+".declared", form
		}
		switch {
		case extension == "rationale.md" && slices.Contains(names, run):
			rationales++
		case slices.Contains([]string{"txt", "json", "stderr"}, extension) && slices.ContainsFunc(runs, func(r azureBundleRun) bool { return r.golden == run }):
		default:
			t.Errorf("testdata/azure-bundles/%s is the golden of no case under %s", g.Name(), azureBundleCases)
		}
	}
	for _, run := range runs {
		var said *result
		for _, form := range []struct {
			extension string
			args      []string
		}{
			{".txt", append(append([]string{}, run.owners...), "--bundle", run.path)},
			{".json", append(append([]string{"--json"}, run.owners...), "--bundle", run.path)},
		} {
			got := ask(t, form.args...)
			if said == nil {
				said = &got
			} else if got.stderr != said.stderr || got.code != said.code {
				t.Errorf("%s: the JSON exits %d saying %q, the text %d saying %q", run.golden, got.code, got.stderr, said.code, said.stderr)
			}
			stdout := got.stdout
			if form.extension == ".json" && !strings.Contains(stdout, `"error":`) {
				if strings.Count(stdout, thisBuild) != 1 {
					t.Fatalf("%s: the findings do not name this build, %s, once:\n%s", run.golden, thisBuild, stdout)
				}
				stdout = strings.Replace(stdout, thisBuild, `"engine":"cloudarq (this build)"`, 1)
			}
			matchesGolden(t, filepath.Join(azureBundleGoldens, run.golden+form.extension), stdout)
		}
		stderr := filepath.Join(azureBundleGoldens, run.golden+".stderr")
		if said.code == 0 && said.stderr == "" {
			if *update {
				if err := os.Remove(stderr); err != nil && !errors.Is(err, fs.ErrNotExist) {
					t.Fatal(err)
				}
			} else if _, err := os.Stat(stderr); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("%s: the command exits 0 saying nothing on standard error, and %s says otherwise", run.golden, stderr)
			}
			continue
		}
		matchesGolden(t, stderr, fmt.Sprintf("exit %d\n%s", said.code, said.stderr))
	}
	if *update {
		t.Log("golden files written; read each case's rationale, and the one beside the golden where there is one, and say why the new answer is right")
	}
	t.Logf("%d runs over %d Azure bundles held to their goldens, %d with a rationale beside them", len(runs), len(names), rationales)
}

// The findings the command prints are the engine's bytes, with the owners
// declared, and one newline after them; standard error quotes the one line
// the collector writes of every subscription list it was answered.
func TestAnAzureBundleAsJSONIsTheEnginesFindingsBytes(t *testing.T) {
	const said = `cloudarq admits: the collector says: "GET management.azure.com/subscriptions lists only the subscriptions this sign-in has been granted access to, ` +
		`so a subscription of the tenant it holds no role on, and its managed identities, are not in this bundle"` + "\n"
	path := filepath.Join(azureBundleCases, "10-many-doors", "bundle.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, owners := range [][]string{nil, {"github:acme"}} {
		args := []string{"--bundle", path, "--json"}
		for _, owner := range owners {
			args = append(args, "--owner", owner)
		}
		got := ask(t, args...)
		want := string(report.AzureFindings(raw, []byte(strings.Join(owners, "\n")), engineName(t))) + "\n"
		if got.code != exitAnswered || got.stderr != said || got.stdout != want {
			t.Fatalf("%v: exit %d, stderr %q\n got %s\nwant %s", owners, got.code, got.stderr, got.stdout, want)
		}
	}
}

// A bundle of a provider the engine reads no bundles of, or a file that is
// no bundle, is refused in words that name the three it reads, exit 1,
// with the findings the format and the reason alone; and one of AWS's is
// read as it always was.
func TestABundleOfAnotherProviderIsRefusedInWordsNamingTheThree(t *testing.T) {
	dir := t.TempDir()
	for _, c := range []struct{ raw, says string }{
		{`{"format":"cloudarq.collect/v1","provider":"oci","project":"p"}`, `this bundle is of "oci", and this engine reads bundles of AWS accounts, Entra tenants and Google Cloud projects`},
		// a provider is read as written: only aws names an AWS account, and
		// only gcp a Google Cloud project
		{`{"format":"cloudarq.collect/v1","provider":"AWS"}`, `this bundle is of "AWS", and this engine reads bundles of AWS accounts, Entra tenants and Google Cloud projects`},
		{`{"format":"cloudarq.collect/v1","provider":"GCP"}`, `this bundle is of "GCP", and this engine reads bundles of AWS accounts, Entra tenants and Google Cloud projects`},
		{`{"format":"cloudarq.collect/v1"}`, `this bundle names no provider, and this engine reads bundles of AWS accounts, Entra tenants and Google Cloud projects`},
		{`not json`, `this file is not a CloudArq bundle (invalid character 'o' in literal null (expecting 'u')); give the engine the file cloudarq-collect writes`},
		{`{"provider":"oci"}`, `this file is not a CloudArq bundle: it names no format; give the engine the file cloudarq-collect writes`},
	} {
		path := filepath.Join(dir, "bundle.json")
		if err := os.WriteFile(path, []byte(c.raw), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, json := range []bool{false, true} {
			args := []string{"--bundle", path}
			if json {
				args = append(args, "--json")
			}
			got := ask(t, args...)
			if got.code != exitUnread || got.stderr != "cloudarq admits: "+c.says+"\n" {
				t.Errorf("%s: exit %d, stderr %q", c.raw, got.code, got.stderr)
			}
			if wantOut := `{"format":"cloudarq.findings/v1","error":` + strconv.Quote(c.says) + "}\n"; json && got.stdout != wantOut || !json && got.stdout != "" {
				t.Errorf("%s: stdout %q", c.raw, got.stdout)
			}
		}
	}
	aws, _ := writtenBundle(t, map[string]string{"deploy": bundleGitHubTrust}, []any{}, []any{})
	raw, err := os.ReadFile(aws)
	if err != nil {
		t.Fatal(err)
	}
	if got := ask(t, "--bundle", aws, "--json"); got.code != exitAnswered || got.stdout != string(report.Findings(raw, nil, engineName(t)))+"\n" {
		t.Fatalf("an AWS account's bundle: exit %d, stderr %q", got.code, got.stderr)
	}
}

// A door whose credentials the engine cannot read is exit 1 and named, by
// its kind and its ID, on standard error, and every other door is
// answered all the same; a door Microsoft refused is answered as not
// known, which is an answer, and what the collector was refused and capped
// is said on standard error, the door it was about with it.
func TestADoorNotReadIsExit1AndNamedAndTheRestAreAnswered(t *testing.T) {
	bundle := `{"format":"cloudarq.collect/v1","provider":"azure","tenant":"eeeeeeee-0000-4000-8000-000000000000",
"applications":{"status":"partial","items":[
 {"id":"a1000000-0000-4000-8000-0000000000a1","appId":"b1000000-0000-4000-8000-0000000000a1","displayName":"deploy","signInAudience":"AzureADMyOrg",
  "credentials":{"status":"read","read_at":"graph/beta","items":[{"name":"no member a credential has"}]}},
 {"id":"a2000000-0000-4000-8000-0000000000a2","appId":"b2000000-0000-4000-8000-0000000000a2","displayName":"billing","signInAudience":"AzureADMyOrg",
  "credentials":{"status":"refused","read_at":"graph/beta","items":[]}}]},
"subscriptions":{"status":"read","items":[]},
"refused":[{"call":"GET graph.microsoft.com/beta/applications/{id}/federatedIdentityCredentials","on":"a2000000-0000-4000-8000-0000000000a2","code":"Authorization_RequestDenied","message":"Insufficient privileges to complete the operation."}],
"limits":["GET graph.microsoft.com/v1.0/applications was still paging after 301 pages; why, so the collector stopped there"]}`
	path := filepath.Join(t.TempDir(), "tenant.json")
	if err := os.WriteFile(path, []byte(bundle), 0o600); err != nil {
		t.Fatal(err)
	}
	got := ask(t, "--bundle", path)
	wantErr := `cloudarq admits: the application "a1000000-0000-4000-8000-0000000000a1": federated identity credential: [0] is not a credential: no issuer, subject, audiences or claimsMatchingExpression member, and no properties member holding one` + "\n" +
		`cloudarq admits: the collector was refused "GET graph.microsoft.com/beta/applications/{id}/federatedIdentityCredentials" for "a2000000-0000-4000-8000-0000000000a2": "Authorization_RequestDenied: Insufficient privileges to complete the operation."` + "\n" +
		`cloudarq admits: the collector says: "GET graph.microsoft.com/v1.0/applications was still paging after 301 pages; why, so the collector stopped there"` + "\n"
	if got.code != exitUnread || got.stderr != wantErr {
		t.Fatalf("exit %d, stderr\n%s\nwant\n%s", got.code, got.stderr, wantErr)
	}
	for _, said := range []string{
		`"deploy"  "a1000000-0000-4000-8000-0000000000a1"`,
		`"billing"  "a2000000-0000-4000-8000-0000000000a2"`,
		"Who can sign in as this application through federated identity credentials is not known: its credentials were not read, as the collector was refused",
	} {
		if !strings.Contains(got.stdout, said) {
			t.Errorf("stdout lacks %q:\n%s", said, got.stdout)
		}
	}
}

// --explain names each door its ways are of, by its kind and its name.
func TestExplainNamesEachDoorItsWaysAreOf(t *testing.T) {
	got := ask(t, "--explain", "--bundle", filepath.Join(azureBundleCases, "10-many-doors", "bundle.json"))
	for _, heading := range []string{
		"cloudarq admits, who and how, for the application \"deploy\":\n",
		"cloudarq admits, who and how, for the managed identity \"deployer\":\n",
	} {
		if !strings.Contains(got.stderr, heading) {
			t.Errorf("stderr lacks %q:\n%s", heading, got.stderr)
		}
	}
	if strings.Contains(got.stderr, "for the role") || got.code != exitAnswered {
		t.Fatalf("exit %d, stderr:\n%s", got.code, got.stderr)
	}
}

// A managed identity of a subscription Azure Resource Manager places in
// another tenant is answered, and said to be that tenant's under its name.
func TestAnIdentityOfAnotherTenantsSubscriptionIsSaidToBeIts(t *testing.T) {
	got := ask(t, "--bundle", filepath.Join(azureBundleCases, "10-many-doors", "bundle.json"))
	want := `"reporter"  "/subscriptions/52000000-0000-4000-8000-0000000000b2/resourcegroups/partner/providers/Microsoft.ManagedIdentity/userAssignedIdentities/reporter"` + "\n\n" +
		`This managed identity is in subscription "partner reporting" (52000000-0000-4000-8000-0000000000b2), which Azure Resource Manager says is in tenant "ffffffff-0000-4000-8000-000000000000", not the tenant this bundle was read from.` + "\n\n"
	if !strings.Contains(got.stdout, want) || strings.Count(got.stdout, "not the tenant this bundle was read from") != 1 {
		t.Fatalf("stdout:\n%s", got.stdout)
	}
}

// A bundle a collector wrote before it read the lists of
// agentIdentityBlueprint and agentIdentity objects holds neither, and is
// read all the same: each application is said, in a line of its own above
// its answer, not to be known as a blueprint or not, referring to the
// service principals' lines for why, and those end on a line saying an
// agentIdentity of a blueprint held nowhere here may exist and a line
// saying, once for every application, that the bundle holds no list of
// blueprints; its answer, text and JSON, is the one the bundle with both
// lists read whole and empty gives, byte for byte.
func TestABundleWithoutTheBlueprintListsSaysEachApplicationMayBeOne(t *testing.T) {
	const line = "Whether this application is an agentIdentityBlueprint was not read: the list of agentIdentityBlueprint objects was not read whole, " +
		"and the service principals' lines say why, once for every door; " +
		"if it is, whoever can sign in as it can also obtain tokens as each agentIdentity it created.\n"
	const unheld = "Whether any agentIdentity of this tenant was created from a blueprint this bundle holds as no application, no agentIdentityBlueprint " +
		"and no vendor's service principal was not read: this bundle holds no list of agentIdentity objects; whoever holds such a blueprint's credentials " +
		"can also obtain tokens as each agentIdentity it created.\n" +
		"Which applications are agentIdentityBlueprint objects was not read whole: this bundle holds no list of agentIdentityBlueprint objects; " +
		"each application not otherwise known to be one or not says so above its answer.\n"
	path := filepath.Join(azureBundleCases, "10-many-doors", "bundle.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// the two lists are cut out of the bundle's own bytes, so that every
	// door's credentials stand where they stood
	from, to := strings.Index(string(raw), `  "agent_identity_blueprints": {`), strings.Index(string(raw), `  "service_principals": {`)
	if from < 0 || to < from {
		t.Fatalf("the bundle does not hold the two lists before its service principals:\n%s", raw)
	}
	older := append(append([]byte{}, raw[:from]...), raw[to:]...)
	olderPath := filepath.Join(t.TempDir(), "older.json")
	if err := os.WriteFile(olderPath, older, 0o600); err != nil {
		t.Fatal(err)
	}
	now, before := ask(t, "--bundle", path), ask(t, "--bundle", olderPath)
	if before.code != exitAnswered || before.stderr != now.stderr {
		t.Fatalf("exit %d, stderr %q", before.code, before.stderr)
	}
	if n := strings.Count(before.stdout, line); n != 3 {
		t.Errorf("the line is said %d times, once for each of the three applications:\n%s", n, before.stdout)
	}
	if strings.Contains(now.stdout, "agentIdentityBlueprint") {
		t.Errorf("a bundle whose lists were read whole says what it need not:\n%s", now.stdout)
	}
	if n := strings.Count(before.stdout, unheld); n != 1 || !strings.HasSuffix(before.stdout, unheld) {
		t.Errorf("the service principals do not end once on the lines that an agentIdentity of a blueprint held nowhere may exist and that no list of blueprints is held:\n%s", before.stdout)
	}
	if got := strings.ReplaceAll(strings.ReplaceAll(before.stdout, line, ""), unheld, ""); got != now.stdout {
		t.Errorf("without the line, the answers differ:\n%s\nfrom\n%s", got, now.stdout)
	}
	for _, header := range []string{`"audit"  "a3000000-0000-4000-8000-0000000000a3"`, `"deploy"  "a1000000-0000-4000-8000-0000000000a1"`, `"billing"  "a2000000-0000-4000-8000-0000000000a2"`} {
		if !strings.Contains(before.stdout, header+"\n\n"+line) {
			t.Errorf("the line does not stand under %s:\n%s", header, before.stdout)
		}
	}
	// the findings: each application door gains the line as its reach,
	// and its answer is the same
	var nowFindings, beforeFindings struct {
		Doors []map[string]json.RawMessage `json:"doors"`
	}
	if err := json.Unmarshal([]byte(ask(t, "--json", "--bundle", path).stdout), &nowFindings); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(ask(t, "--json", "--bundle", olderPath).stdout), &beforeFindings); err != nil {
		t.Fatal(err)
	}
	for i, door := range beforeFindings.Doors {
		application := string(door["door"]) == `"application"`
		if _, reached := door["reach"]; reached != application {
			t.Errorf("door %d (%s) has reach: %v", i, door["door"], reached)
		}
		if reach := string(nowFindings.Doors[i]["reach"]); application != strings.HasPrefix(reach, `[{"sentence":"Not read: the passwordCredentials`) || strings.Count(reach, `"sentence"`) > 1 {
			t.Errorf("door %d of the bundle whose lists were read whole has the reach %s", i, reach)
		}
		if string(door["answer"]) != string(nowFindings.Doors[i]["answer"]) {
			t.Errorf("door %d is answered otherwise:\n%s\n%s", i, door["answer"], nowFindings.Doors[i]["answer"])
		}
	}
}

// TestABundleWithoutTheServicePrincipalsSaysVendorsWereNotRead: a bundle a
// collector wrote before it read service principals holds neither list;
// the command reads it, says once that the vendors' applications were not
// read, never that there are none, answers no vendor's door, and answers
// every other door as it answers the bundle that holds the lists, with the
// same exit code and the same standard error.
func TestABundleWithoutTheServicePrincipalsSaysVendorsWereNotRead(t *testing.T) {
	const line = "Which applications other organisations registered in this tenant was not read: this bundle holds no list of service principals, so what any of them can do here is not known either.\n"
	path := filepath.Join(azureBundleCases, "20-vendor-application-and-tenant-wide-scopes", "bundle.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// the two lists are cut out of the bundle's own bytes, so that every
	// other door's credentials stand where they stood
	from, to := strings.Index(string(raw), `  "service_principals": {`), strings.Index(string(raw), `  "subscriptions": {`)
	if from < 0 || to < from {
		t.Fatalf("the bundle does not hold the two lists before its subscriptions:\n%s", raw)
	}
	older := append(append([]byte{}, raw[:from]...), raw[to:]...)
	olderPath := filepath.Join(t.TempDir(), "older.json")
	if err := os.WriteFile(olderPath, older, 0o600); err != nil {
		t.Fatal(err)
	}
	now, before := ask(t, "--bundle", path), ask(t, "--bundle", olderPath)
	if before.code != now.code || before.stderr != now.stderr {
		t.Fatalf("exit %d, stderr %q; the bundle with the lists exits %d, %q", before.code, before.stderr, now.code, now.stderr)
	}
	if !strings.HasSuffix(before.stdout, "\n\n"+line) || strings.Count(before.stdout, line) != 1 {
		t.Errorf("the line does not end the text once:\n%s", before.stdout)
	}
	for _, never := range []string{"vendor", "none of them", "Microsoft's services tenant"} {
		if strings.Contains(before.stdout, never) {
			t.Errorf("a bundle that holds no service principals says %q:\n%s", never, before.stdout)
		}
	}
	vendor := strings.Index(now.stdout, `"expense sync"  "5b000000-0000-4000-8000-0000000000f1"`)
	if vendor < 0 || !strings.HasPrefix(before.stdout, now.stdout[:vendor]) {
		t.Errorf("the doors before the vendor's are answered otherwise:\n%s\nfrom\n%s", before.stdout, now.stdout)
	}
	var nowFindings, beforeFindings struct {
		ServicePrincipals struct {
			Status    string          `json:"status"`
			Counted   json.RawMessage `json:"counted"`
			Sentences []struct {
				Sentence string `json:"sentence"`
			} `json:"sentences"`
		} `json:"service_principals"`
		Doors []map[string]json.RawMessage `json:"doors"`
	}
	if err := json.Unmarshal([]byte(ask(t, "--json", "--bundle", path).stdout), &nowFindings); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(ask(t, "--json", "--bundle", olderPath).stdout), &beforeFindings); err != nil {
		t.Fatal(err)
	}
	sp := beforeFindings.ServicePrincipals
	if sp.Status != "absent" || string(sp.Counted) != "null" || len(sp.Sentences) != 1 || sp.Sentences[0].Sentence+"\n" != line {
		t.Errorf("the findings say %+v of the service principals", sp)
	}
	if len(beforeFindings.Doors) != len(nowFindings.Doors)-1 {
		t.Fatalf("%d doors, and the bundle with the lists has %d, one a vendor's", len(beforeFindings.Doors), len(nowFindings.Doors))
	}
	for i, door := range beforeFindings.Doors {
		if string(door["door"]) == `"vendor-application"` || string(door["answer"]) != string(nowFindings.Doors[i]["answer"]) {
			t.Errorf("door %d (%s) is answered otherwise", i, door["door"])
		}
	}
}

// TestATenantsListNotReadIsSaidInTheText: the findings hold each list's
// status, and the text says in one sentence of each list of applications,
// subscriptions and managed identities that is not "read" that it is not,
// and that a bundle of no door holds none, so that a list refused is never
// silence; a list read whole says nothing.
func TestATenantsListNotReadIsSaidInTheText(t *testing.T) {
	const (
		head    = `{"format":"cloudarq.collect/v1","provider":"azure","tenant":"eeeeeeee-0000-4000-8000-000000000000",`
		app     = `{"id":"a2000000-0000-4000-8000-0000000000a2","appId":"b2000000-0000-4000-8000-0000000000a2","displayName":"billing","signInAudience":"AzureADMyOrg","credentials":{"status":"read","read_at":"graph/beta","items":[]}}`
		noLists = `"registration_definitions":{"status":"read","items":[]},"registration_assignments":{"status":"read","items":[]},"resource_groups":{"status":"read","read_whole":0,"not_asked":0,"items":[]},`
		noDoor  = "This bundle holds no application, no user-assigned managed identity and no vendor's service principal, so nothing is answered as a door here.\n"
	)
	sub := func(status string) string {
		return `{"subscriptionId":"51000000-0000-4000-8000-0000000000b1","tenantId":"eeeeeeee-0000-4000-8000-000000000000","displayName":"production",` + noLists + `"identities":{"status":"` + status + `","items":[]}}`
	}
	list := func(apps, items, subs, subItems string) string {
		return head + `"applications":{"status":"` + apps + `","items":[` + items + `]},"subscriptions":{"status":"` + subs + `","items":[` + subItems + `]},"refused":[],"limits":[]}`
	}
	const (
		appsRefused = "The tenant's list of applications was refused, so which applications it holds, and who can sign in as them, is not known.\n"
		appsPartial = "The tenant's list of applications was read in part, so which others it holds, and who can sign in as them, is not known.\n"
		subsRefused = "The list of subscriptions was refused, so which subscriptions there are, and who can sign in as the user-assigned managed identities they hold, is not known.\n"
		subsPartial = "The list of subscriptions was read in part, so which others there are, and who can sign in as the user-assigned managed identities they hold, is not known.\n"
		idsRefused  = `The list of user-assigned managed identities of the subscription "production" (51000000-0000-4000-8000-0000000000b1) was refused, so which it holds, and who can sign in as them, is not known.` + "\n"
		idsPartial  = `The list of user-assigned managed identities of the subscription "production" (51000000-0000-4000-8000-0000000000b1) was read in part, so which others it holds, and who can sign in as them, is not known.` + "\n"
	)
	for name, c := range map[string]struct {
		bundle string
		want   []string
	}{
		"nothing held":        {list("read", "", "read", ""), []string{noDoor}},
		"both refused":        {list("refused", "", "refused", ""), []string{noDoor, appsRefused, subsRefused}},
		"both in part":        {list("partial", app, "partial", ""), []string{appsPartial, subsPartial}},
		"identities refused":  {list("read", app, "read", sub("refused")), []string{idsRefused}},
		"identities in part":  {list("read", app, "read", sub("partial")), []string{idsPartial}},
		"every list read":     {list("read", app, "read", sub("read")), nil},
		"none, all read, sub": {list("read", "", "read", sub("read")), []string{noDoor}},
	} {
		path := filepath.Join(t.TempDir(), "tenant.json")
		if err := os.WriteFile(path, []byte(c.bundle), 0o600); err != nil {
			t.Fatal(err)
		}
		got := ask(t, "--bundle", path)
		if got.code != exitAnswered {
			t.Fatalf("%s: exit %d, %s", name, got.code, got.stderr)
		}
		at := 0
		for _, want := range c.want {
			i := strings.Index(got.stdout[at:], want)
			if i < 0 {
				t.Errorf("%s: the text does not say, in its place, %q:\n%s", name, want, got.stdout)
				continue
			}
			at += i + len(want)
		}
		for _, said := range []string{noDoor, appsRefused, appsPartial, subsRefused, subsPartial, idsRefused, idsPartial} {
			if want := map[bool]int{true: 1}[slices.Contains(c.want, said)]; strings.Count(got.stdout, said) != want {
				t.Errorf("%s: the text says %q %d times, want %d", name, said, strings.Count(got.stdout, said), want)
			}
		}
		if strings.HasPrefix(got.stdout, "\n") || strings.Contains(got.stdout, "\n\n\n") {
			t.Errorf("%s: the text holds a blank line too many:\n%q", name, got.stdout)
		}
	}
}

// TestABundleNamingItsProviderTwiceIsRefusedBeforeAReader: the provider
// chooses the reader, and the decoder takes the last of two members in any
// case, so a bundle naming it twice would choose its own reader: it is
// refused, whichever providers it names, before any reads it.
func TestABundleNamingItsProviderTwiceIsRefusedBeforeAReader(t *testing.T) {
	const rest = `,"account":"111122223333","tenant":"eeeeeeee-0000-4000-8000-000000000000","roles":[],"refused":[],"limits":[]}`
	for _, members := range []string{
		`"provider":"azure","Provider":"aws"`, `"provider":"aws","PROVIDER":"azure"`, `"provider":"aws","provider":"aws"`, `"Provider":"gcp","provider":"gcp"`, `"provider":"aws","\u0070rovider":"aws"`,
	} {
		path := filepath.Join(t.TempDir(), "bundle.json")
		if err := os.WriteFile(path, []byte(`{"format":"cloudarq.collect/v1",`+members+rest), 0o600); err != nil {
			t.Fatal(err)
		}
		const want = "this bundle writes the member \"provider\" 2 times, in any letter case, and which reader it is for is not known"
		got := ask(t, "--bundle", path)
		if got.code != exitUnread || got.stdout != "" || got.stderr != "cloudarq admits: "+want+"\n" {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", members, got.code, got.stdout, got.stderr)
		}
		if got := ask(t, "--json", "--bundle", path); got.code != exitUnread || !strings.Contains(got.stdout, "which reader it is for is not known") {
			t.Errorf("%s: as JSON exit %d, stdout %q", members, got.code, got.stdout)
		}
	}
}

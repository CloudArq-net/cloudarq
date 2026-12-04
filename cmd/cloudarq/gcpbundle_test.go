package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/report"
)

// gcpBundleCases is the corpus of Google Cloud projects' bundles, each as
// cloudarq-collect gcp writes it, beside a rationale of what the collector
// read.
const gcpBundleCases = "../../testdata/gcp-bundles"

// gcpAssetsReach is the line every bundle of the corpus whose Cloud Asset
// search was answered holds, as the command says it on standard error.
const gcpAssetsReach = `cloudarq admits: the collector says: "GET cloudasset.googleapis.com/v1/projects/{project}:searchAllIamPolicies searched the policies set on the project's resources for policy:workloadIdentityPools, ` +
	`which was observed to find a workload identity pool's principal:// and principalSet:// members alike, and one whose subject holds a percent escape, ` +
	`but not all asset types are searchable, so a workload identity pool's principal bound directly on a resource may hold a role this bundle does not show; ` +
	`and Google returns only the bindings a query matches, so a binding on a resource to allUsers, allAuthenticatedUsers, principalSet://goog/public:all ` +
	`or a Kubernetes service account written serviceAccount:PROJECT_ID.svc.id.goog[NAMESPACE/KSA_NAME], none of which holds the word workloadIdentityPools, ` +
	`is not looked for, and anyone, or such an account, may hold a role there that this bundle does not show"` + "\n"

// The findings the command prints for a project's bundle are the engine's
// bytes, with the owners declared, and one newline after them; standard
// error quotes the line the collector writes of Cloud Asset's search.
func TestAGCPBundleAsJSONIsTheEnginesFindingsBytes(t *testing.T) {
	path := filepath.Join(gcpBundleCases, "01-github-subject-to-service-account", "bundle.json")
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
		want := string(report.GCPFindings(raw, []byte(strings.Join(owners, "\n")), engineName(t))) + "\n"
		if got.code != exitAnswered || got.stderr != gcpAssetsReach || got.stdout != want {
			t.Fatalf("%v: exit %d, stderr %q\n got %s\nwant %s", owners, got.code, got.stderr, got.stdout, want)
		}
	}
}

// As text, each service account is answered under its display name and
// email, in the order of its unique ID; a bundle that holds none says so
// in place of the answers, and --explain names each account it explains.
func TestAGCPBundleIsAnsweredServiceAccountByServiceAccount(t *testing.T) {
	path := filepath.Join(gcpBundleCases, "12-many-pages", "bundle.json")
	got := ask(t, "--bundle", path)
	deploy := strings.Index(got.stdout, `"deploy"  "deploy@acme-prod.iam.gserviceaccount.com"`+"\n\n")
	reports := strings.Index(got.stdout, "\n"+`"reports"  "reports@acme-prod.iam.gserviceaccount.com"`+"\n\n")
	if got.code != exitAnswered || deploy != 0 || reports < 0 || !strings.Contains(got.stdout[reports:], "Who can act as this service account through workload identity federation is not known: a member counted outside federation, of the kind group:") {
		t.Fatalf("exit %d:\n%s", got.code, got.stdout)
	}
	explained := ask(t, "--explain", "--bundle", path)
	if !strings.Contains(explained.stderr, "\ncloudarq admits, who and how, for the service account \"deploy@acme-prod.iam.gserviceaccount.com\":\n  grant 1\n    who  ") {
		t.Errorf("--explain says:\n%s", explained.stderr)
	}
	empty := ask(t, "--bundle", filepath.Join(gcpBundleCases, "11-empty-project", "bundle.json"))
	if empty.code != exitAnswered || empty.stdout != "The project's list of service accounts was read whole and holds none, so no service account of it is a door here.\n" {
		t.Errorf("a project with no service account: exit %d, %q", empty.code, empty.stdout)
	}
}

// What the collector was refused and capped goes to standard error, each
// call and what it was about quoted in ASCII, with Google's status, reason,
// service and permission, or the collector's own words where Google gave
// none; a service account whose answer rests on them is answered as not
// known, which is an answer, exit 0.
func TestAGCPBundlesRefusalsGoToStandardError(t *testing.T) {
	got := ask(t, "--bundle", filepath.Join(gcpBundleCases, "08-ancestors-refused", "bundle.json"))
	for _, want := range []string{
		`cloudarq admits: the collector was refused "GET cloudresourcemanager.googleapis.com/v3/folders/{folder}" for "folders/222222222222": "403 PERMISSION_DENIED, IAM_PERMISSION_DENIED, cloudresourcemanager.googleapis.com, resourcemanager.folders.get"` + "\n",
		`cloudarq admits: the collector was refused "POST cloudresourcemanager.googleapis.com/v3/folders/{folder}:getIamPolicy" for "folders/222222222222": "403 PERMISSION_DENIED, IAM_PERMISSION_DENIED, cloudresourcemanager.googleapis.com, resourcemanager.folders.getIamPolicy"` + "\n",
		gcpAssetsReach,
	} {
		if !strings.Contains(got.stderr, want) {
			t.Errorf("standard error does not say\n%s\nit says\n%s", want, got.stderr)
		}
	}
	if got.code != exitAnswered || !strings.Contains(got.stdout, "who else can is not known, since not everything above the project was read") {
		t.Errorf("exit %d:\n%s", got.code, got.stdout)
	}
	dir := t.TempDir()
	raw, err := os.ReadFile(filepath.Join(gcpBundleCases, "09-cloud-asset-disabled", "bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	why := strings.Replace(string(raw), `"why": ""`, `"why": "Google answered with what is not a page"`, 1)
	why = strings.Replace(why, `"status": "PERMISSION_DENIED"`, `"status": ""`, 1)
	path := filepath.Join(dir, "bundle.json")
	if err := os.WriteFile(path, []byte(why), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := ask(t, "--bundle", path); !strings.Contains(got.stderr, `cloudarq admits: the collector was refused "GET cloudasset.googleapis.com/v1/projects/{project}:searchAllIamPolicies": "Google answered with what is not a page"`+"\n") {
		t.Errorf("a refusal in the collector's words is said as\n%s", got.stderr)
	}
}

// A refusal Google answered that also carries the collector's why, a
// deleted pool's providers, says the why after Google's words on standard
// error, as the collector prints it, and so does the answer that rests on
// what was refused. The why is the collector's, word for word.
func TestAGCPRefusalsWhyFollowsGooglesWords(t *testing.T) {
	const why = "the pool is deleted, and Google lists no providers under a deleted pool, so this pool's providers are not read"
	raw, err := os.ReadFile(filepath.Join(gcpBundleCases, "01-github-subject-to-service-account", "bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var b map[string]any
	if err := dec.Decode(&b); err != nil {
		t.Fatal(err)
	}
	pool := b["pools"].(map[string]any)["items"].([]any)[0].(map[string]any)
	pool["state"] = "DELETED"
	pool["providers"] = map[string]any{"status": "refused", "items": []any{}}
	const call = "GET iam.googleapis.com/v1/projects/{project}/locations/{location}/workloadIdentityPools/{pool}/providers"
	b["refused"] = []any{map[string]any{"call": call, "on": pool["name"], "code": json.Number("404"), "status": "NOT_FOUND", "reason": "", "domain": "", "service": "", "permission": "", "why": why}}
	written, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "bundle.json")
	if err := os.WriteFile(path, written, 0o600); err != nil {
		t.Fatal(err)
	}
	got := ask(t, "--bundle", path)
	name := pool["name"].(string)
	if want := `cloudarq admits: the collector was refused "` + call + `" for "` + name + `": "404 NOT_FOUND; ` + why + `"` + "\n"; !strings.Contains(got.stderr, want) {
		t.Errorf("standard error does not say\n%s\nit says\n%s", want, got.stderr)
	}
	if want := "the providers of the pool " + name + " were not read whole, as Google refused " + call + ` with 404 NOT_FOUND; "` + why + `"`; got.code != exitAnswered || !strings.Contains(got.stdout, want) {
		t.Errorf("exit %d, the answer does not say\n%s\nit says\n%s", got.code, want, got.stdout)
	}
}

// plantedEscape is a terminal escape that retitles the window, then the
// 8-bit control sequence introducer clearing the screen: what a bundle
// written by hand may spell inside any name it holds.
const plantedEscape = "\x1b]0;owned\x07\u009b2J"

// actedOn is the first character of s a terminal acts on, besides the
// newline that ends each line: a C0 or C1 control or DEL; -1 for none.
func actedOn(s string) rune {
	for _, r := range s {
		if r != '\n' && (r < 0x20 || r >= 0x7f && r <= 0x9f) {
			return r
		}
	}
	return -1
}

// editedCase is a case of the corpus decoded, edited and written to a file
// of its own, whose path it gives.
func editedCase(t *testing.T, name string, edit func(b map[string]any)) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(gcpBundleCases, name, "bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var b map[string]any
	if err := dec.Decode(&b); err != nil {
		t.Fatal(err)
	}
	edit(b)
	written, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "bundle.json")
	if err := os.WriteFile(path, written, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// errorsOf are the sentences a findings document says a door, or the
// bundle, was not answered in: its own error and each door's answer's.
func errorsOf(t *testing.T, findings string) []string {
	t.Helper()
	var f struct {
		Error string
		Doors []struct{ Answer struct{ Error string } }
	}
	if err := json.Unmarshal([]byte(findings), &f); err != nil {
		t.Fatalf("the findings are no JSON: %v", err)
	}
	var out []string
	if f.Error != "" {
		out = append(out, f.Error)
	}
	for _, d := range f.Doors {
		if d.Answer.Error != "" {
			out = append(out, d.Answer.Error)
		}
	}
	return out
}

// No escape a hand-written bundle plants in a name reaches the terminal:
// each name a refusal of the bundle, or a door's error, says is quoted in
// ASCII where the sentence is composed, so standard error, which prints
// those sentences as they are, holds no control character, and the
// findings' errors none either, as text and as JSON. A name inside an
// answer's headline is quoted alike. Each name is one the reader keeps as
// the bundle spells it: a pool's, a provider's, a role's, the project's
// ID, a search result's resource and a service account's email.
func TestNoEscapeAHandWrittenGCPBundlePlantsReachesTheTerminal(t *testing.T) {
	const pool = "projects/123456789012/locations/global/workloadIdentityPools/github"
	items := func(b map[string]any, path ...string) map[string]any {
		var v any = b
		for _, p := range path {
			v = v.(map[string]any)[p]
		}
		return v.(map[string]any)
	}
	first := func(b map[string]any, path ...string) map[string]any {
		return items(b, path...)["items"].([]any)[0].(map[string]any)
	}
	twice := func(list map[string]any) {
		list["items"] = append(list["items"].([]any), list["items"].([]any)[0])
	}
	unreadPolicy := func() map[string]any {
		return map[string]any{"bindings": []any{map[string]any{"role": "roles/viewer", "members": []any{json.Number("5")}}}}
	}
	for _, c := range []struct {
		name  string
		edit  func(b map[string]any)
		code  int
		names []string
		// said is where the quoted names are said: in a sentence on
		// standard error, or in the answer's headline on standard output
		inHeadline bool
	}{
		{name: "a role named twice", code: exitUnread, names: []string{"roles/x" + plantedEscape}, edit: func(b map[string]any) {
			first(b, "roles")["name"] = "roles/x" + plantedEscape
			twice(items(b, "roles"))
		}},
		{name: "a pool named twice", code: exitUnread, names: []string{pool + plantedEscape}, edit: func(b map[string]any) {
			p := first(b, "pools")
			p["name"] = pool + plantedEscape
			first(p, "providers")["name"] = pool + plantedEscape + "/providers/actions"
			twice(items(b, "pools"))
		}},
		{name: "a provider named twice", code: exitUnread, names: []string{pool + "/providers/actions" + plantedEscape}, edit: func(b map[string]any) {
			p := first(b, "pools")
			first(p, "providers")["name"] = pool + "/providers/actions" + plantedEscape
			twice(p["providers"].(map[string]any))
		}},
		{name: "another project's pool, the project's ID spelt with an escape", code: exitUnread, names: []string{"projects/9" + plantedEscape + "/locations/global/workloadIdentityPools/github", "acme" + plantedEscape}, edit: func(b map[string]any) {
			items(b, "project")["id"] = "acme" + plantedEscape
			p := first(b, "pools")
			p["name"] = "projects/9" + plantedEscape + "/locations/global/workloadIdentityPools/github"
			first(p, "providers")["name"] = p["name"].(string) + "/providers/actions"
		}},
		{name: "a search result not read", code: exitUnread, names: []string{"//storage.googleapis.com/b" + plantedEscape}, edit: func(b map[string]any) {
			items(b, "assets")["items"] = []any{map[string]any{"resource": "//storage.googleapis.com/b" + plantedEscape, "assetType": "storage.googleapis.com/Bucket", "policy": unreadPolicy()}}
		}},
		{name: "a service account's own policy not read", code: exitUnread, names: []string{"projects/acme-prod/serviceAccounts/de" + plantedEscape + "ploy@acme-prod.iam.gserviceaccount.com"}, edit: func(b map[string]any) {
			account := first(b, "serviceAccounts")
			account["email"] = "de" + plantedEscape + "ploy@acme-prod.iam.gserviceaccount.com"
			account["name"] = "projects/acme-prod/serviceAccounts/" + account["email"].(string)
			items(account, "policy")["policy"] = unreadPolicy()
		}},
		{name: "the project's policy not read", code: exitUnread, names: []string{"projects/acme" + plantedEscape}, edit: func(b map[string]any) {
			items(b, "project")["id"] = "acme" + plantedEscape
			items(b, "policy")["policy"] = unreadPolicy()
		}},
		{name: "a provider not read", code: exitAnswered, inHeadline: true, names: []string{pool + "/providers/labelled" + plantedEscape}, edit: func(b map[string]any) {
			providers := items(first(b, "pools"), "providers")
			providers["items"] = append(providers["items"].([]any), map[string]any{"name": pool + "/providers/labelled" + plantedEscape, "state": "ACTIVE"})
		}},
	} {
		path := editedCase(t, "01-github-subject-to-service-account", c.edit)
		for _, asJSON := range []bool{false, true} {
			args := []string{"--bundle", path}
			if asJSON {
				args = append(args, "--json")
			}
			got := ask(t, args...)
			if got.code != c.code {
				t.Errorf("%s, --json %v: exit %d, want %d; stderr %q", c.name, asJSON, got.code, c.code, got.stderr)
			}
			if r := actedOn(got.stderr); r >= 0 {
				t.Errorf("%s, --json %v: standard error holds %U:\n%q", c.name, asJSON, r, got.stderr)
			}
			if r := actedOn(got.stdout); r >= 0 {
				t.Errorf("%s, --json %v: standard output holds %U", c.name, asJSON, r)
			}
			said := got.stderr
			switch {
			case c.inHeadline && asJSON:
				var f struct {
					Doors []struct {
						Answer struct{ Headline struct{ Sentence string } }
					}
				}
				if err := json.Unmarshal([]byte(got.stdout), &f); err != nil || len(f.Doors) == 0 {
					t.Fatalf("%s: the findings are %v, %d doors", c.name, err, len(f.Doors))
				}
				said = f.Doors[0].Answer.Headline.Sentence
			case c.inHeadline:
				said = got.stdout
			case asJSON:
				for _, e := range errorsOf(t, got.stdout) {
					if r := actedOn(e); r >= 0 {
						t.Errorf("%s: the findings' error holds %U: %q", c.name, r, e)
					}
				}
			}
			for _, name := range c.names {
				if !strings.Contains(said, strconv.QuoteToASCII(name)) {
					t.Errorf("%s, --json %v: %s is not said quoted in\n%s", c.name, asJSON, strconv.QuoteToASCII(name), said)
				}
			}
		}
	}
}

// The providers of two pools handed to --dialect gcp are refused naming
// both pools, each quoted in ASCII, so that an escape a pool's name holds
// reaches neither standard error nor the answer's error.
func TestNoEscapeAPoolsNamePlantsReachesTheTerminal(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "gcp-inputs", "two-pools.json"))
	if err != nil {
		t.Fatal(err)
	}
	const gitlab = "projects/123456789012/locations/global/workloadIdentityPools/gitlab"
	escape, err := json.Marshal(plantedEscape)
	if err != nil {
		t.Fatal(err)
	}
	hostile := strings.ReplaceAll(string(raw), gitlab, gitlab+string(escape[1:len(escape)-1]))
	if hostile == string(raw) {
		t.Fatal("the document names no gitlab pool")
	}
	path := filepath.Join(t.TempDir(), "providers.json")
	if err := os.WriteFile(path, []byte(hostile), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, asJSON := range []bool{false, true} {
		args := []string{"--dialect", "gcp", path}
		if asJSON {
			args = append(args, "--json")
		}
		got := ask(t, args...)
		if got.code != exitUnread || !strings.Contains(got.stderr, strconv.QuoteToASCII(gitlab+plantedEscape)) {
			t.Errorf("--json %v: exit %d, standard error\n%q", asJSON, got.code, got.stderr)
		}
		if r := actedOn(got.stderr); r >= 0 {
			t.Errorf("--json %v: standard error holds %U:\n%q", asJSON, r, got.stderr)
		}
		if r := actedOn(got.stdout); r >= 0 {
			t.Errorf("--json %v: standard output holds %U", asJSON, r)
		}
		if asJSON {
			var a struct{ Error string }
			if err := json.Unmarshal([]byte(got.stdout), &a); err != nil || actedOn(a.Error) >= 0 {
				t.Errorf("the answer's error is %q (%v)", a.Error, err)
			}
		}
	}
}

// A bundle whose doors multiply what each answer holds is answered under
// the engine's bounds, as text and as JSON alike: nine service accounts
// each take the project's 64 repositories met with 8 providers, and the
// doors whose answers would take the findings past their bound are not
// answered, exit 1 with each named on standard error and why; one door
// past the grants the engine places for a door is not answered either.
func TestAGCPBundlePastTheEnginesBoundsIsExitOne(t *testing.T) {
	const pool = "projects/123456789012/locations/global/workloadIdentityPools/github"
	repositories := func(n int) []any {
		members := []any{}
		for i := range n {
			members = append(members, "principalSet://iam.googleapis.com/"+pool+"/attribute.repository/acme/repo"+strconv.Itoa(i))
		}
		return members
	}
	edit := func(accounts, members, providers int) func(map[string]any) {
		return func(b map[string]any) {
			list := b["serviceAccounts"].(map[string]any)
			first := list["items"].([]any)[0].(map[string]any)
			items := []any{}
			for i := range accounts {
				account := maps.Clone(first)
				account["email"] = "sa" + strconv.Itoa(i) + "@acme-prod.iam.gserviceaccount.com"
				account["name"] = "projects/acme-prod/serviceAccounts/" + account["email"].(string)
				account["uniqueId"] = strconv.Itoa(110000000000000000 + i)
				account["policy"] = map[string]any{"status": "read", "policy": map[string]any{"version": json.Number("1")}}
				items = append(items, account)
			}
			list["items"] = items
			held := b["pools"].(map[string]any)["items"].([]any)[0].(map[string]any)["providers"].(map[string]any)
			provider := held["items"].([]any)[0].(map[string]any)
			items = []any{}
			for i := range providers {
				copied := maps.Clone(provider)
				copied["name"] = pool + "/providers/actions" + strconv.Itoa(i)
				items = append(items, copied)
			}
			held["items"] = items
			b["policy"].(map[string]any)["policy"] = map[string]any{"version": json.Number("1"), "bindings": []any{map[string]any{"role": "roles/iam.workloadIdentityUser", "members": repositories(members)}}}
		}
	}
	const (
		account = "act as this service account through workload identity federation"
		project = "hold a role on this project, and on everything in it, through workload identity federation"
		answers = " the answers of this bundle's doors, in the order its findings write them, past 32 MB, the most the engine writes of one bundle's answers, so who can "
		grants  = "answering it would place more than 512 grants, the most the engine places for one door, so who can "
	)
	type unanswered struct{ door, why string }
	for _, c := range []struct {
		name string
		path string
		says []unanswered
	}{
		{"answers past the findings' bound", editedCase(t, "01-github-subject-to-service-account", edit(9, 64, 8)), []unanswered{
			{`the service account "sa8@acme-prod.iam.gserviceaccount.com"`, "answering it would take" + answers + account + " is not answered"},
			{`the project "//cloudresourcemanager.googleapis.com/projects/acme-prod"`, "answering a door before it would have taken" + answers + project + " is not answered"},
		}},
		{"a door past its grants' bound", editedCase(t, "01-github-subject-to-service-account", edit(1, 513, 1)), []unanswered{
			{`the service account "sa0@acme-prod.iam.gserviceaccount.com"`, grants + account + " is not answered"},
			{`the project "//cloudresourcemanager.googleapis.com/projects/acme-prod"`, grants + project + " is not answered"},
		}},
	} {
		var stderr [2]string
		for k, asJSON := range []bool{false, true} {
			args := []string{"--bundle", c.path}
			if asJSON {
				args = append(args, "--json")
			}
			got := ask(t, args...)
			stderr[k] = got.stderr
			if got.code != exitUnread || strings.Count(got.stderr, "is not answered\n") != len(c.says) {
				t.Errorf("%s, --json %v: exit %d, standard error\n%s", c.name, asJSON, got.code, got.stderr)
			}
			for _, u := range c.says {
				if line := "cloudarq admits: " + u.door + ": " + u.why + "\n"; !strings.Contains(got.stderr, line) {
					t.Errorf("%s, --json %v: standard error does not say\n%s", c.name, asJSON, line)
				}
				if !asJSON && !strings.Contains(got.stdout, "\n\n"+u.why+"\n") {
					t.Errorf("%s: the text does not say %q", c.name, u.why)
				}
				if asJSON && !slices.Contains(errorsOf(t, got.stdout), u.why) {
					t.Errorf("%s: no error of the findings says %q", c.name, u.why)
				}
			}
		}
		if stderr[0] != stderr[1] {
			t.Errorf("%s: the text and the JSON leave other doors unanswered:\n%s\n%s", c.name, stderr[0], stderr[1])
		}
	}
}

// A service account whose answer the engine could not give, its own
// policy one the parser does not read, is exit 1, with the account named
// on standard error, and the findings still written.
func TestAGCPServiceAccountTheEngineDoesNotAnswerIsExitOne(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(gcpBundleCases, "01-github-subject-to-service-account", "bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	broken := strings.Replace(string(raw), `"role": "roles/iam.workloadIdentityUser",`, `"role": "roles/iam.workloadIdentityUser", "role": "roles/viewer",`, 1)
	if broken == string(raw) {
		t.Fatal("the bundle binds no roles/iam.workloadIdentityUser")
	}
	path := filepath.Join(t.TempDir(), "bundle.json")
	if err := os.WriteFile(path, []byte(broken), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, json := range []bool{false, true} {
		args := []string{"--bundle", path}
		if json {
			args = append(args, "--json")
		}
		got := ask(t, args...)
		says := "cloudarq admits: the service account " + strconv.QuoteToASCII("deploy@acme-prod.iam.gserviceaccount.com") + ": the allow policy of " + strconv.QuoteToASCII("projects/acme-prod/serviceAccounts/deploy@acme-prod.iam.gserviceaccount.com") + " was not read: IAM policy: "
		if got.code != exitUnread || !strings.HasPrefix(got.stderr, says) || json && !strings.Contains(got.stdout, `"error":"the allow policy of \"projects/acme-prod/serviceAccounts/`) {
			t.Errorf("--json %v: exit %d, stderr %q, stdout %q", json, got.code, got.stderr, got.stdout)
		}
	}
}

// A project's bundle the engine does not read, one holding a member
// cloudarq-collect gcp does not write, is exit 1 with the reason on
// standard error, as text and as JSON, and the findings say the reason
// alone: no door of it is answered.
func TestAGCPBundleTheEngineDoesNotReadIsExitOne(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(gcpBundleCases, "01-github-subject-to-service-account", "bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	unread := strings.Replace(string(raw), `"provider": "gcp",`, `"provider": "gcp", "doors": [],`, 1)
	if unread == string(raw) {
		t.Fatal("the bundle names no provider gcp")
	}
	path := filepath.Join(t.TempDir(), "bundle.json")
	if err := os.WriteFile(path, []byte(unread), 0o600); err != nil {
		t.Fatal(err)
	}
	const says = `cloudarq admits: the bundle's top level holds the member "doors", which cloudarq-collect gcp does not write, so this bundle is not as cloudarq-collect wrote it` + "\n"
	for _, json := range []bool{false, true} {
		args := []string{"--bundle", path}
		if json {
			args = append(args, "--json")
		}
		got := ask(t, args...)
		if got.code != exitUnread || got.stderr != says {
			t.Errorf("--json %v: exit %d, stderr %q", json, got.code, got.stderr)
		}
		if json && got.stdout != string(report.GCPFindings([]byte(unread), nil, engineName(t)))+"\n" || !json && got.stdout != "" || strings.Contains(got.stdout, "deploy@") {
			t.Errorf("--json %v: stdout %q", json, got.stdout)
		}
	}
}

// gcpBundleInputs holds the bundles written for the goldens alone, each
// beside its rationale: a door the collector's corpus holds none of.
var gcpBundleInputs = filepath.Join("testdata", "gcp-bundles-inputs")

// gcpBundleGoldens is where the command's answers to every Google Cloud
// bundle are held.
var gcpBundleGoldens = filepath.Join("testdata", "gcp-bundles")

// gcpBundleRun is one run of a Google Cloud bundle: the golden's name, the
// bundle, the rationale that says what it holds, and the flags that
// declare its owners.
type gcpBundleRun struct {
	golden, path, rationale string
	owners                  []string
}

// gcpDeclared are the bundles answered a second time with owners
// declared, and the owners: the GitHub organisation the door read whole
// trusts. Their goldens are the run's name with .declared before the
// extension.
var gcpDeclared = map[string][]string{
	"inputs-door-read-whole": {"github:acme"},
}

// gcpBundleRuns is every case of the collector's corpus, by its name, and
// every bundle of gcpBundleInputs, as inputs-<name>, each again with the
// owners gcpDeclared names.
func gcpBundleRuns(t *testing.T) []gcpBundleRun {
	t.Helper()
	var runs []gcpBundleRun
	cases, err := filepath.Glob(filepath.Join(gcpBundleCases, "*", "bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	// Fourteen cases and eleven inputs: one fewer, its goldens taken with
	// it, and every test that walks them would pass over what is left.
	if len(cases) < 14 {
		t.Fatalf("%d Google Cloud bundle cases, and the corpus holds fourteen", len(cases))
	}
	for _, path := range cases {
		dir := filepath.Dir(path)
		runs = append(runs, gcpBundleRun{golden: filepath.Base(dir), path: path, rationale: filepath.Join(dir, "rationale.md")})
	}
	inputs, err := filepath.Glob(filepath.Join(gcpBundleInputs, "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(inputs) < 11 {
		t.Fatalf("%d bundles under %s, and it holds eleven", len(inputs), gcpBundleInputs)
	}
	for _, path := range inputs {
		name := strings.TrimSuffix(filepath.Base(path), ".json")
		runs = append(runs, gcpBundleRun{golden: "inputs-" + name, path: path, rationale: filepath.Join(gcpBundleInputs, name+".rationale.md")})
	}
	for _, run := range slices.Clone(runs) {
		if owners, ok := gcpDeclared[run.golden]; ok {
			var flags []string
			for _, o := range owners {
				flags = append(flags, "--owner", o)
			}
			declared := run
			declared.golden, declared.owners = run.golden+".declared", flags
			runs = append(runs, declared)
		}
	}
	slices.SortFunc(runs, func(x, y gcpBundleRun) int { return strings.Compare(x.golden, y.golden) })
	return runs
}

// TestGCPBundleGoldens runs every Google Cloud bundle end to end, as
// TestAzureBundleGoldens runs an Entra tenant's: the command's text and its
// JSON, and, where the command says anything on standard error or exits
// other than 0, both, in <run>.stderr, which both forms must agree on.
// Every bundle stands beside a rationale of what it holds. The findings
// name the engine that wrote them, which changes with every commit, so the
// goldens hold "cloudarq (this build)" in its place. No golden outlives its
// run.
func TestGCPBundleGoldens(t *testing.T) {
	thisBuild := `"engine":` + strconv.Quote(engineName(t))
	runs := gcpBundleRuns(t)
	goldens, err := os.ReadDir(gcpBundleGoldens)
	if err != nil && !*update {
		t.Fatal(err)
	}
	for _, g := range goldens {
		run, extension, _ := strings.Cut(g.Name(), ".")
		if form, declared := strings.CutPrefix(extension, "declared."); declared {
			run, extension = run+".declared", form
		}
		if !slices.Contains([]string{"txt", "json", "stderr"}, extension) || !slices.ContainsFunc(runs, func(r gcpBundleRun) bool { return r.golden == run }) {
			t.Errorf("testdata/gcp-bundles/%s is the golden of no run", g.Name())
		}
	}
	doors, resources := 0, 0
	for _, run := range runs {
		if _, err := os.Stat(run.rationale); err != nil {
			t.Errorf("%s has no rationale beside its bundle: %v", run.golden, err)
		}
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
			if form.extension == ".json" {
				if strings.Count(stdout, thisBuild) != 1 {
					t.Fatalf("%s: the findings do not name this build, %s, once:\n%s", run.golden, thisBuild, stdout)
				}
				stdout = strings.Replace(stdout, thisBuild, `"engine":"cloudarq (this build)"`, 1)
				doors += strings.Count(stdout, `{"door":"service-account",`)
				resources += strings.Count(stdout, `{"door":"resource",`)
			}
			matchesGolden(t, filepath.Join(gcpBundleGoldens, run.golden+form.extension), stdout)
		}
		stderr := filepath.Join(gcpBundleGoldens, run.golden+".stderr")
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
	if doors < 15 || resources < 7 {
		t.Errorf("%d service accounts and %d resources answered over the runs; the goldens hold too few", doors, resources)
	}
	if *update {
		t.Log("golden files written; read each bundle's rationale and say why the new answer is right")
	}
	t.Logf("%d runs over Google Cloud bundles, %d service accounts and %d resources, held to their goldens", len(runs), doors, resources)
}

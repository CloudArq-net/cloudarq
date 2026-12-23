package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/report"
)

// gcpCase is one document --dialect gcp answers in the goldens: the name
// its goldens take, its path, and the rationale that says what it holds.
type gcpCase struct{ name, path, rationale string }

// gcpInputs holds the documents written for --dialect gcp's goldens alone,
// each beside its rationale: what no document of the parser's corpus is.
var gcpInputs = filepath.Join("testdata", "gcp-inputs")

// gcpCases are the documents of the goldens, sorted by name: every document
// of testdata/providers, the providers the parser reads and the policies it
// reads beside them; the Google Cloud document of every case of
// testdata/grants, as grants-<case>; and every document of gcpInputs, as
// inputs-<name>.
func gcpCases(t *testing.T) []gcpCase {
	t.Helper()
	var cases []gcpCase
	glob := func(pattern string) []string {
		paths, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		return paths
	}
	for _, p := range glob(filepath.Join(testdata, "providers", "*.json")) {
		name := strings.TrimSuffix(filepath.Base(p), ".json")
		cases = append(cases, gcpCase{name, p, strings.TrimSuffix(p, ".json") + ".rationale.md"})
	}
	for _, p := range glob(filepath.Join(testdata, "grants", "*", "gcp.json")) {
		dir := filepath.Dir(p)
		cases = append(cases, gcpCase{"grants-" + filepath.Base(dir), p, filepath.Join(dir, "rationale.md")})
	}
	for _, p := range glob(filepath.Join(gcpInputs, "*.json")) {
		name := strings.TrimSuffix(filepath.Base(p), ".json")
		cases = append(cases, gcpCase{"inputs-" + name, p, filepath.Join(gcpInputs, name+".rationale.md")})
	}
	slices.SortFunc(cases, func(x, y gcpCase) int { return strings.Compare(x.name, y.name) })
	if len(cases) < 60 {
		t.Fatalf("%d documents for --dialect gcp; the goldens would hold too little", len(cases))
	}
	return cases
}

// gcpGoldens is where the goldens of --dialect gcp are, one text and one
// JSON for each document.
var gcpGoldens = filepath.Join("testdata", "gcp-providers")

// TestGCPGoldenOutput holds every document of gcpCases, answered with
// --dialect gcp, to its golden text and JSON, as TestAzureGoldenOutput
// holds the credentials. A document the engine answers exits 0 with
// nothing on standard error; one it refuses, an allow policy handed alone
// or providers of two pools, exits 1 with the reason on standard error and
// the refusal on standard output, which is its golden. Each golden stands
// beside a rationale: the document's own, and, where the answer says more
// than it, one beside the golden. No golden outlives its document.
func TestGCPGoldenOutput(t *testing.T) {
	cases := gcpCases(t)
	answered, refused := 0, 0
	for _, c := range cases {
		raw, err := os.ReadFile(c.path)
		if err != nil {
			t.Fatal(err)
		}
		answer := report.GCPAnswerFor(raw, nil)
		wantCode, wantStderr := 0, ""
		if answer.Error != "" {
			wantCode, wantStderr = 1, answer.Error+"\n"
			refused++
		} else {
			answered++
		}
		for _, form := range []struct {
			extension string
			args      []string
		}{
			{".txt", []string{"--dialect", "gcp", c.path}},
			{".json", []string{"--dialect", "gcp", "--json", c.path}},
		} {
			golden := filepath.Join(gcpGoldens, c.name+form.extension)
			got := ask(t, form.args...)
			if got.code != wantCode || got.stderr != wantStderr {
				t.Fatalf("%s: exit %d, stderr %q; want exit %d, stderr %q", c.name, got.code, got.stderr, wantCode, wantStderr)
			}
			if *update {
				if err := os.WriteFile(golden, []byte(got.stdout), 0o600); err != nil {
					t.Fatal(err)
				}
				continue
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatal(err)
			}
			if got.stdout != string(want) {
				t.Errorf("%s: the output is not the golden file\n--- got ---\n%s\n--- want ---\n%s", golden, got.stdout, want)
			}
		}
		if _, err := os.Stat(c.rationale); err != nil {
			t.Errorf("%s has no rationale beside its document: %v", c.name, err)
		}
	}
	entries, err := os.ReadDir(gcpGoldens)
	if err != nil {
		t.Fatal(err)
	}
	beside := 0
	for _, e := range entries {
		name, extension, _ := strings.Cut(e.Name(), ".")
		if !slices.ContainsFunc(cases, func(c gcpCase) bool { return c.name == name }) || !slices.Contains([]string{"txt", "json", "rationale.md"}, extension) {
			t.Errorf("%s is no golden of a document --dialect gcp answers", e.Name())
		}
		if extension == "rationale.md" {
			beside++
		}
	}
	if len(entries) < 2*len(cases) {
		t.Errorf("%d files for %d documents", len(entries), len(cases))
	}
	// the corpus's fourteen allow policies and the two pools written here
	if answered < 45 || refused < 15 {
		t.Errorf("%d documents answered and %d refused; the goldens reach too little", answered, refused)
	}
	if *update {
		t.Log("golden files written; read each document's rationale, and the one beside the golden where there is one, and say why the new answer is right")
	}
	t.Logf("%d documents held to their goldens, %d answered and %d refused, %d with a rationale beside the golden", len(cases), answered, refused, beside)
}

// --dialect gcp writes the bytes report.GCPAnswerFor writes, from a file
// or from standard input, wherever the flag stands, with owners declared
// as for any dialect; and a document it refuses is exit code 1 with the
// refusal on standard error once and the answer on standard output.
func TestTheGCPDialectIsTheEnginesBytes(t *testing.T) {
	path := filepath.Join(testdata, "providers", "06-google-recommended.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	a := report.GCPAnswerFor(raw, nil)
	for _, args := range [][]string{{"--dialect", "gcp", "--json", path}, {"--json", path, "--dialect", "gcp"}, {"--dialect=gcp", "--json", path}} {
		if got := ask(t, args...); got.code != 0 || got.stdout != string(a.JSON())+"\n" || got.stderr != "" {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", args, got.code, got.stdout, got.stderr)
		}
	}
	if got := (invocation{args: []string{"admits", "--dialect", "gcp", "-"}, stdin: string(raw)}).run(t); got.code != 0 || got.stdout != a.Text(report.Options{}) {
		t.Errorf("standard input: exit %d\n%s", got.code, got.stdout)
	}
	declared := report.GCPAnswerFor(raw, []byte("github:acme"))
	if got := ask(t, "--dialect", "gcp", "--owner", "github:acme", "--json", path); got.code != 0 || got.stdout != string(declared.JSON())+"\n" || !strings.Contains(got.stdout, `"declared":true`) {
		t.Errorf("an owner declared: exit %d, stdout %q", got.code, got.stdout)
	}
	// an AWS trust policy named as Google Cloud's is refused in the
	// parser's words, and the answer still goes to standard output
	policy := grantCase(t, "01-one-repo-one-branch")
	rawPolicy, err := os.ReadFile(policy)
	if err != nil {
		t.Fatal(err)
	}
	refused := report.GCPAnswerFor(rawPolicy, nil)
	if got := ask(t, "--dialect", "gcp", policy); got.code != 1 || strings.TrimSpace(got.stderr) != refused.Error || got.stdout != refused.Text(report.Options{}) || !strings.HasPrefix(refused.Error, "workload identity pool provider: ") {
		t.Errorf("an AWS policy read as Google Cloud's: exit %d, stderr %q, stdout %q", got.code, got.stderr, got.stdout)
	}
	// an allow policy is refused in words that say why
	binding := filepath.Join(testdata, "providers", "35-binding-by-subject.json")
	if got := ask(t, "--dialect", "gcp", binding); got.code != 1 || !strings.Contains(got.stderr, "an allow policy names who is bound to a role, not who a provider admits") || strings.Count(got.stderr, "\n") != 1 {
		t.Errorf("an allow policy: exit %d, stderr %q", got.code, got.stderr)
	}
}

// With --explain, a Google Cloud answer says what the command reads before
// it answers and, after it, who each provider lets in, how and the fix, as
// an Azure answer does, on standard error alone; the fix is named in words
// and says that disabling the provider is no revocation.
func TestExplainSaysWhoAndHowOfAProvider(t *testing.T) {
	path := filepath.Join(testdata, "providers", "06-google-recommended.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	a := report.GCPAnswerFor(raw, nil)
	got := ask(t, "--dialect", "gcp", "--explain", path)
	if got.code != 0 || got.stdout != a.Text(report.Options{}) {
		t.Fatalf("exit %d, stdout %q", got.code, got.stdout)
	}
	plan := strings.Join(report.ExplainPlan(path, "", nil, nil), "\n")
	ways := strings.Join(a.ExplainWays(""), "\n")
	if got.stderr != plan+"\n"+ways+"\n" {
		t.Errorf("--explain wrote\n%s\nwant the plan and the ways:\n%s\n%s", got.stderr, plan, ways)
	}
	for _, want := range []string{"    how  Provider 1 (\"projects/123456789012/locations/global/workloadIdentityPools/github/providers/github\")", "    fix  Tightening the attributeCondition of provider 1", "disabling or soft-deleting the provider is no revocation"} {
		if !strings.Contains(got.stderr, want) {
			t.Errorf("--explain does not say %q:\n%s", want, got.stderr)
		}
	}
}

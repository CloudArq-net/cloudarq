package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// gcpInput is the bundle of gcpBundleInputs named name.
func gcpInput(name string) string { return filepath.Join(gcpBundleInputs, name+".json") }

// findingsDoor is what these tests read of one door of a project's
// findings: which door it is and what names it, the policies its answer
// rests on, and of its answer the headline, the statements and the fix of
// every way in.
type findingsDoor struct {
	Door, Kind, Name, Email string
	Policies                []struct{ Resource, Status string }
	Answer                  struct {
		Error    string
		Headline struct{ Sentence string }
		Document struct{ Statements []struct{ Sid string } }
		Grants   []struct {
			Populations []struct {
				Way struct {
					Fix struct {
						Status, Check, Sentence string
						ShutsOut, After         *struct{ Sentence string }
					}
				}
			}
		}
	}
}

// fixes are the fixes of every way in of the door's answer.
func (d findingsDoor) fixes() []string {
	var out []string
	for _, g := range d.Answer.Grants {
		for _, p := range g.Populations {
			f := p.Way.Fix
			said := f.Status + " " + f.Check + ": " + f.Sentence
			if f.After != nil {
				said += " | after: " + f.After.Sentence
			}
			out = append(out, said)
		}
	}
	return out
}

// projectFindings runs the command on a project's bundle for its findings,
// with the owners given, and reads its doors and what it says of Cloud
// Asset's search.
func projectFindings(t *testing.T, path string, owners ...string) (doors []findingsDoor, assets struct{ Status, Sentence string }) {
	t.Helper()
	args := []string{"--json", "--bundle", path}
	for _, o := range owners {
		args = append(args, "--owner", o)
	}
	got := ask(t, args...)
	var f struct {
		Doors  []findingsDoor
		Assets struct{ Status, Sentence string }
	}
	if err := json.Unmarshal([]byte(got.stdout), &f); err != nil || got.code != exitAnswered {
		t.Fatalf("%s: exit %d, %v\n%s%s", path, got.code, err, got.stdout, got.stderr)
	}
	return f.Doors, f.Assets
}

// resourceDoors are the doors of the findings that are resources.
func resourceDoors(doors []findingsDoor) []findingsDoor {
	return slices.DeleteFunc(slices.Clone(doors), func(d findingsDoor) bool { return d.Door != "resource" })
}

// A pool's principal bound on the project, with a role that lets no
// member act as a service account, is a door of its own: the project's,
// whose words say the role holds on everything in it, resting on the
// project's policy and the organisation's above it; as text, it follows
// the service accounts under its kind and full name.
func TestAProjectsBindingToAPoolsPrincipalIsADoor(t *testing.T) {
	path := gcpInput("project-storage-admin")
	doors, _ := projectFindings(t, path)
	resources := resourceDoors(doors)
	if len(doors) != 2 || doors[0].Door != "service-account" || len(resources) != 1 {
		t.Fatalf("the doors are %+v", doors)
	}
	project := resources[0]
	if project.Kind != "project" || project.Name != "//cloudresourcemanager.googleapis.com/projects/acme-prod" {
		t.Errorf("the project's door is %s %s", project.Kind, project.Name)
	}
	if len(project.Policies) != 2 || project.Policies[0] != (struct{ Resource, Status string }{"projects/acme-prod", "read"}) || project.Policies[1].Resource != "organizations/111111111111" {
		t.Errorf("the project's door rests on %+v", project.Policies)
	}
	if want := "A named outsider can hold a role on this project, and on everything in it, through workload identity federation."; project.Answer.Headline.Sentence != want {
		t.Errorf("the headline is %q, want %q", project.Answer.Headline.Sentence, want)
	}
	text := ask(t, "--bundle", path).stdout
	account := strings.Index(text, `"deploy"  "deploy@acme-prod.iam.gserviceaccount.com"`+"\n\n")
	block := strings.Index(text, "\n\n"+`"project"  "//cloudresourcemanager.googleapis.com/projects/acme-prod"`+"\n\nread from a google cloud bundle as a project's bindings · ")
	if account != 0 || block < 0 || !strings.Contains(text[block:], "bound to roles/storage.admin on projects/acme-prod") {
		t.Errorf("the text is\n%s", text)
	}
}

// A resource Cloud Asset's search alone found is a door, never read whole,
// its own policy partial; a result for the project, here by its number, is
// no second door, and its binding, the one the project's policy writes, is
// one member of the project's door; and what the search holds is said once,
// in the findings and in the text.
func TestAResourceCloudAssetAloneFoundIsNeverReadWhole(t *testing.T) {
	path := gcpInput("search-result-door")
	doors, assets := projectFindings(t, path)
	resources := resourceDoors(doors)
	if len(resources) != 2 || resources[0].Kind != "project" || resources[1].Kind != "storage.googleapis.com/Bucket" || resources[1].Name != "//storage.googleapis.com/acme-artifacts" {
		t.Fatalf("the resource doors are %+v", resources)
	}
	project, bucket := resources[0], resources[1]
	if len(project.Answer.Document.Statements) != 1 || strings.Contains(project.Answer.Headline.Sentence, "not known") {
		t.Errorf("the project's door: %d members, %q", len(project.Answer.Document.Statements), project.Answer.Headline.Sentence)
	}
	const says = "who else can is not known, since the allow policy of //storage.googleapis.com/acme-artifacts was read only through Cloud Asset's search, whose results hold only the bindings that matched the collector's query"
	if !strings.Contains(bucket.Answer.Headline.Sentence, says) || bucket.Policies[0] != (struct{ Resource, Status string }{"//storage.googleapis.com/acme-artifacts", "partial"}) {
		t.Errorf("the bucket's door: %q, %+v", bucket.Answer.Headline.Sentence, bucket.Policies)
	}
	if len(bucket.Answer.Document.Statements) != 2 {
		t.Errorf("the bucket's door holds %d members, its own and the project's", len(bucket.Answer.Document.Statements))
	}
	const once = "Cloud Asset's search holds only the bindings that matched the collector's query: "
	if !strings.HasPrefix(assets.Sentence, once) || assets.Status != "read" {
		t.Errorf("the findings say of the search %+v", assets)
	}
	if text := ask(t, "--bundle", path).stdout; strings.Count(text, once) != 1 || !strings.HasSuffix(text, assets.Sentence+"\n") {
		t.Errorf("the text says what the search holds %d times:\n%s", strings.Count(text, once), text)
	}
	if _, none := projectFindings(t, gcpInput("project-storage-admin")); none.Sentence != "" {
		t.Errorf("a bundle no search result of which is a door says %q", none.Sentence)
	}
}

// projectChange is the sentence a proven removal on the project's own door
// ends on in place of issuedBefore: IAM checks the project's policy at each
// request, so a federated token issued before the change no longer gets in
// once the change has propagated.
const projectChange = `IAM checks allow policies each time a principal tries to access the project, so once the change has propagated, which Google says takes "typically 2 minutes, potentially 7 minutes or longer", a federated token issued before it no longer holds the role through this member; a token minted with the role before then, such as a service account's access token, keeps working until it expires.`

// Removing a member from its binding is proven on a door read whole where
// it lets in its owners alone and no member left lets them in: the fix
// names the member, the binding's role and the policy the change is made
// in, and for the project's policy how many doors the same change touches,
// ending on what the change leaves working, which on the project's door is
// not what it is on a service account's;
// one refused because another member still lets the owners in says so;
// and no door not read whole proves any.
func TestAMembersRemovalIsProvenOnlyOnADoorReadWhole(t *testing.T) {
	const web = `"principalSet://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/github/attribute.repository/acme/web"`
	const infra = `"principalSet://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/github/attribute.repository/acme/infra"`
	doors, _ := projectFindings(t, gcpInput("removal-proven"))
	if want := []string{"proven : Remove member 1 (" + web + "), line 81, from its binding of roles/iam.workloadIdentityUser in the allow policy of projects/acme-prod/serviceAccounts/deploy@acme-prod.iam.gserviceaccount.com. " + issuedBefore + " | after: Nobody can act as this service account through workload identity federation: no binding read whose role lets a member act as it names a workload identity pool's principal or anyone. Who can run code on a resource this service account is attached to, which acts as it, was not read."}; !slices.Equal(doors[0].fixes(), want) {
		t.Errorf("a removal from the account's own policy:\n%q\nwant\n%q", doors[0].fixes(), want)
	}
	doors, _ = projectFindings(t, gcpInput("project-removal"))
	if len(doors) != 3 {
		t.Fatalf("%d doors", len(doors))
	}
	if len(resourceDoors(doors)) != 1 {
		t.Fatalf("%d of the doors are resources", len(resourceDoors(doors)))
	}
	for _, d := range doors {
		last := issuedBefore
		if d.Door == "resource" {
			last = projectChange
		}
		want := "proven : Remove member 1 (" + infra + "), line 36, from its binding of roles/iam.workloadIdentityUser in the allow policy of projects/acme-prod, which applies to everything in the project, so the same change touches 3 doors of this bundle, this one among them. " + last
		if fixes := d.fixes(); len(fixes) != 1 || !strings.HasPrefix(fixes[0], want+" | after: Nobody can ") {
			t.Errorf("%s%s: %q\nwant it to begin %q", d.Email, d.Name, fixes, want)
		}
	}
	doors, _ = projectFindings(t, gcpInput("removal-refused"))
	if want := []string{
		"unproven owner: No fix the engine can prove yet: grant 2 also lets github:@123456 and repository acme/web in by name, so removing this member does not shut them out.",
		"unproven owner: No fix the engine can prove yet: grant 1 also lets github:@123456 and repository acme/web in by name, so removing this member does not shut them out.",
	}; !slices.Equal(doors[0].fixes(), want) {
		t.Errorf("a member another binding still lets in: %q", doors[0].fixes())
	}
	notWhole := 0
	for _, run := range gcpBundleRuns(t) {
		doors, _ := projectFindings(t, run.path)
		for _, d := range doors {
			if !strings.Contains(d.Answer.Headline.Sentence, "not known") {
				continue
			}
			notWhole++
			for _, fix := range d.fixes() {
				if strings.HasPrefix(fix, "proven") {
					t.Errorf("%s: a door not read whole proves %q", run.golden, fix)
				}
			}
		}
	}
	if notWhole < 5 {
		t.Errorf("%d doors not read whole examined", notWhole)
	}
}

// A resource's door the engine cannot answer is a line on standard error,
// naming the resource, and exit code 1, as a service account's is: a
// result of Cloud Asset's search whose binding names its role twice, which
// the parser does not read, is the bucket's door's error, and every other
// door is answered all the same.
func TestAResourcesDoorTheEngineCannotAnswerIsALine(t *testing.T) {
	raw, err := os.ReadFile(gcpInput("search-result-door"))
	if err != nil {
		t.Fatal(err)
	}
	const role = `"role": "roles/storage.objectViewer"`
	if strings.Count(string(raw), role) != 1 {
		t.Fatalf("the bundle binds roles/storage.objectViewer %d times", strings.Count(string(raw), role))
	}
	path := filepath.Join(t.TempDir(), "bundle.json")
	if err := os.WriteFile(path, []byte(strings.Replace(string(raw), role, role+", "+role, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	got := ask(t, "--bundle", path)
	const line = `cloudarq admits: the resource "//storage.googleapis.com/acme-artifacts": Cloud Asset's result at assets.items[1], for "//storage.googleapis.com/acme-artifacts", was not read: IAM policy: `
	if got.code != exitUnread || strings.Count(got.stderr, "cloudarq admits: the ") != 2 || !strings.HasPrefix(got.stderr, line) || !strings.Contains(got.stderr, "\ncloudarq admits: the collector says: ") {
		t.Errorf("exit %d, standard error\n%s", got.code, got.stderr)
	}
	if !strings.HasPrefix(got.stdout, `"deploy"  "deploy@acme-prod.iam.gserviceaccount.com"`+"\n\n") || !strings.Contains(got.stdout, `"project"  "//cloudresourcemanager.googleapis.com/projects/acme-prod"`+"\n\nread from a google cloud bundle as a project's bindings") {
		t.Errorf("the other doors are not answered:\n%s", got.stdout)
	}
}

// No person a bundle written by hand holds is printed: every member of the
// strip's table that names a person, or is of no kind the strip knows, is
// planted in every policy a door rests on, a service account's by a role
// that lets it act as the account and by one whose permissions were not
// read, the project's, the organisation's and a resource Cloud Asset's
// search found, and neither the member nor its value is in the text, the
// findings or what --explain prints. A value the bundle's other doors
// print as it is, before anything is planted, is no person and is not
// looked for.
func TestNoPersonOfAHandWrittenBundleIsPrinted(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "callers", "gcp-cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct{ Class, Member, Want string }
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	var planted []string
	for _, c := range cases {
		if (c.Class == "E" || c.Class == "F") && c.Member != c.Want {
			planted = append(planted, c.Member)
		}
	}
	base, err := os.ReadFile(gcpInput("search-result-door"))
	if err != nil {
		t.Fatal(err)
	}
	var b map[string]any
	if err := json.Unmarshal(base, &b); err != nil {
		t.Fatal(err)
	}
	people := func() []any {
		out := []any{}
		for _, p := range planted {
			out = append(out, p)
		}
		return out
	}
	binding := func(role string) map[string]any { return map[string]any{"role": role, "members": people()} }
	add := func(policy any, role string) {
		p := policy.(map[string]any)
		p["bindings"] = append(p["bindings"].([]any), binding(role))
	}
	account := b["serviceAccounts"].(map[string]any)["items"].([]any)[0].(map[string]any)["policy"].(map[string]any)["policy"]
	add(account, "roles/iam.workloadIdentityUser")
	add(account, "roles/editor")
	add(b["policy"].(map[string]any)["policy"], "roles/owner")
	add(b["ancestors"].(map[string]any)["items"].([]any)[0].(map[string]any)["policy"].(map[string]any)["policy"], "roles/browser")
	for _, result := range b["assets"].(map[string]any)["items"].([]any) {
		add(result.(map[string]any)["policy"], "roles/storage.admin")
	}
	written, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "bundle.json")
	if err := os.WriteFile(path, written, 0o600); err != nil {
		t.Fatal(err)
	}
	said := func(path string) string {
		var all strings.Builder
		for _, args := range [][]string{{"--bundle", path}, {"--json", "--bundle", path}, {"--explain", "--bundle", path}} {
			got := ask(t, args...)
			if got.code != exitAnswered {
				t.Fatalf("%v: exit %d\n%s", args, got.code, got.stderr)
			}
			all.WriteString(got.stdout + got.stderr)
		}
		return all.String()
	}
	before, after := said(gcpInput("search-result-door")), said(path)
	looked := 0
	for _, member := range planted {
		for _, value := range []string{member, personOf(member)} {
			if len(value) < 6 || strings.Contains(before, value) || strings.Contains(before, jsonString(value)) {
				continue
			}
			looked++
			if strings.Contains(after, value) || strings.Contains(after, jsonString(value)) {
				t.Errorf("%+q is printed", value)
			}
		}
	}
	if looked < 2*len(planted)-10 {
		t.Errorf("%d values looked for, of %d members planted", looked, len(planted))
	}
	// the account's own binding by a role that lets a member act as it holds
	// two Google accounts of the table, each counted and neither said
	if !strings.Contains(after, `{"kind":"user:","by":"opening-role","count":2,"values":[]}`) {
		t.Errorf("the planted members are not counted where they bind")
	}
	t.Logf("%d members planted in the bindings of five policies, %d values looked for in the text, the findings and --explain", len(planted), looked)
}

// personOf is what a member names after its kind, as the strip writes the
// kinds that can name a person: the value of a Google account, a group, a
// workforce pool's principal and the deny policies' forms, deleted or not;
// and the whole member for any other.
func personOf(member string) string {
	for _, kind := range []string{"deleted:user:", "deleted:group:", "user:", "group:", "deleted:principal://", "deleted:principalSet://",
		"principal://iam.googleapis.com/locations/global/workforcePools/", "principalSet://iam.googleapis.com/locations/global/workforcePools/",
		"principal://goog/subject/", "principalSet://goog/group/"} {
		if value, ok := strings.CutPrefix(member, kind); ok {
			return value
		}
	}
	return member
}

// jsonString is a value as the findings write it inside a string, without
// its quotes.
func jsonString(value string) string {
	quoted, _ := json.Marshal(value)
	return strings.Trim(string(quoted), `"`)
}

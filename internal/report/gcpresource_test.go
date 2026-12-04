//go:build !tinygo

package report

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/ring"
)

// searchResultOf adds one of Cloud Asset's results to the bundle: a policy
// on the resource named, of one binding.
func searchResultOf(resource, assetType, role string, members ...string) func(map[string]any) {
	return func(b map[string]any) {
		listed := []any{}
		for _, m := range members {
			listed = append(listed, m)
		}
		assets := at(b, "assets").(map[string]any)
		assets["items"] = append(assets["items"].([]any), map[string]any{"resource": resource, "assetType": assetType,
			"policy": map[string]any{"bindings": []any{map[string]any{"role": role, "members": listed}}}})
	}
}

// resourcesOf reads the corpus's first case, edited, and gives its
// resources' doors.
func resourcesOf(t *testing.T, edit func(map[string]any)) []GCPResource {
	t.Helper()
	b, err := ReadGCPBundle(gcpTestBundle(t, edit))
	if err != nil {
		t.Fatal(err)
	}
	return b.Resources
}

// namesOf are the doors' kinds and names.
func namesOf(resources []GCPResource) []string {
	var out []string
	for _, r := range resources {
		out = append(out, r.Kind+" "+r.Name)
	}
	return out
}

// A resource is a door when its own policy binds a workload identity
// pool's principal or a member that names anyone, with any role: the
// project, the organisation and a resource Cloud Asset's search found,
// in the order of their names; a resource whose own policy binds neither,
// whatever the policies above it bind, is not.
func TestAResourceIsADoorWhenItsOwnPolicyBindsFederation(t *testing.T) {
	if got := resourcesOf(t, nil); len(got) != 0 {
		t.Errorf("a project whose policies bind people alone has resource doors: %v", namesOf(got))
	}
	got := resourcesOf(t, edits(
		bindingsOf(projectPolicy, binding("roles/storage.admin", testWeb)),
		bindingsOf(organisationPolicy, binding("roles/browser", "allUsers")),
		searchResultOf("//storage.googleapis.com/acme-artifacts", "storage.googleapis.com/Bucket", "roles/storage.objectViewer", testInfra),
	))
	want := []string{
		"organization //cloudresourcemanager.googleapis.com/organizations/111111111111",
		"project //cloudresourcemanager.googleapis.com/projects/acme-prod",
		"storage.googleapis.com/Bucket //storage.googleapis.com/acme-artifacts",
	}
	if !slices.Equal(namesOf(got), want) {
		t.Fatalf("the doors are %v", namesOf(got))
	}
	// the bucket takes its own binding and those of the project and the
	// organisation above it, each grant naming its role and its resource
	var bindings []string
	for _, b := range got[2].Answer(nil).Bindings {
		bindings = append(bindings, b.Role+" on "+b.Resource)
	}
	if !slices.Equal(bindings, []string{"roles/storage.objectViewer on //storage.googleapis.com/acme-artifacts", "roles/storage.admin on projects/acme-prod", "roles/browser on organizations/111111111111"}) {
		t.Errorf("the bucket's grants come from %v", bindings)
	}
	// the project takes the organisation's binding, and the organisation
	// takes nothing from below it
	if n := len(got[1].Answer(nil).Grants); n != 2 {
		t.Errorf("the project's door has %d grants", n)
	}
	if n := len(got[0].Answer(nil).Grants); n != 1 {
		t.Errorf("the organisation's door has %d grants", n)
	}
}

// A container whose own allow policy Google refused is a door whose answer
// is not known, never one passed over: what the policy binds was not read,
// and it may bind a pool's principal or anyone to any role on the
// container and everything in it. With no service account in the project,
// the organisation's and the project's doors are then the only lines that
// say so beside the refusal.
func TestARefusedContainerPolicyIsADoorNotKnown(t *testing.T) {
	refused := func(path []any) func(map[string]any) {
		return func(b map[string]any) {
			at(b, path...).(map[string]any)["status"] = "refused"
			at(b, path...).(map[string]any)["policy"] = nil
		}
	}
	noAccounts := func(b map[string]any) { at(b, "serviceAccounts").(map[string]any)["items"] = []any{} }
	for _, c := range []struct {
		name string
		edit func(map[string]any)
		want []string
	}{
		{"the project's and the organisation's", edits(noAccounts, refused(projectPolicy), refused(organisationPolicy)), []string{
			"organization //cloudresourcemanager.googleapis.com/organizations/111111111111",
			"project //cloudresourcemanager.googleapis.com/projects/acme-prod",
		}},
		{"the organisation's alone", refused(organisationPolicy), []string{
			"organization //cloudresourcemanager.googleapis.com/organizations/111111111111",
		}},
	} {
		got := resourcesOf(t, c.edit)
		if !slices.Equal(namesOf(got), c.want) {
			t.Errorf("%s refused: the doors are %v, want %v", c.name, namesOf(got), c.want)
			continue
		}
		for _, r := range got {
			a := r.Answer(nil)
			if !strings.HasPrefix(a.Headline.Sentence, "Who can hold a role on this "+r.Noun()+", and on everything in it, through workload identity federation is not known: ") ||
				!strings.Contains(a.Headline.Sentence, "the allow policy of "+strings.TrimPrefix(r.Name, resourceManager)+" was not read") ||
				len(a.Rings) != 5 || a.Rings[ring.Anyone].State != ring.StateUnknown.String() || a.Error != "" {
				t.Errorf("%s refused, %s: %q, rings %d", c.name, r.Name, a.Headline.Sentence, len(a.Rings))
			}
			if p := r.Policies(); p[0] != (GCPPolicyStatus{strings.TrimPrefix(r.Name, resourceManager), listRefused}) {
				t.Errorf("%s refused, %s: the door rests on %+v", c.name, r.Name, p)
			}
		}
	}
}

// A result of Cloud Asset's search for a resource getIamPolicy read, the
// project by its ID or its number, the organisation, or a service account
// by its email or its unique ID, is no door of its own: its members are
// taken beside the policy read, the one it writes in the same binding
// once, and what the door rests on is read whole by the policy read.
func TestASearchResultForAResourceReadIsNoSecondDoor(t *testing.T) {
	const account = "//iam.googleapis.com/projects/acme-prod/serviceAccounts/"
	for name, c := range map[string]struct {
		edit  func(map[string]any)
		parts int
	}{
		"the project by its ID": {edits(bindingsOf(projectPolicy, binding("roles/viewer", testWeb)),
			searchResultOf("//cloudresourcemanager.googleapis.com/projects/acme-prod", "cloudresourcemanager.googleapis.com/Project", "roles/viewer", testWeb)), 1},
		"the project by its number, with another member": {edits(bindingsOf(projectPolicy, binding("roles/viewer", testWeb)),
			searchResultOf("//cloudresourcemanager.googleapis.com/projects/123456789012", "cloudresourcemanager.googleapis.com/Project", "roles/viewer", testWeb, testInfra)), 2},
		"the organisation":               {searchResultOf("//cloudresourcemanager.googleapis.com/organizations/111111111111", "cloudresourcemanager.googleapis.com/Organization", "roles/viewer", testWeb), 1},
		"a service account by its email": {searchResultOf(account+"deploy@acme-prod.iam.gserviceaccount.com", "iam.googleapis.com/ServiceAccount", testImpersonor, testSubject), 1},
		"a service account by its ID":    {searchResultOf(account+"110000000000000000001", "iam.googleapis.com/ServiceAccount", testImpersonor, testWeb), 2},
	} {
		b, err := ReadGCPBundle(gcpTestBundle(t, c.edit))
		if err != nil {
			t.Fatal(err)
		}
		var a GCPAnswer
		switch {
		case strings.HasPrefix(name, "a service account"):
			if len(b.Resources) != 0 {
				t.Errorf("%s: %v", name, namesOf(b.Resources))
				continue
			}
			a = b.Doors[0].Answer(nil)
		case len(b.Resources) != 1 || !strings.HasPrefix(b.Resources[0].Name, "//cloudresourcemanager.googleapis.com/") || b.Resources[0].of == resourceDoor:
			t.Errorf("%s: %v", name, namesOf(b.Resources))
			continue
		default:
			a = b.Resources[0].Answer(nil)
		}
		if len(a.Document.Statements) != c.parts || strings.Contains(a.Headline.Sentence, "not known") {
			t.Errorf("%s: %d parts, %q", name, len(a.Document.Statements), a.Headline.Sentence)
		}
		for _, binding := range a.Bindings {
			if strings.HasPrefix(binding.Resource, "//") {
				t.Errorf("%s: a grant names its resource as the search does, %s", name, binding.Resource)
			}
		}
	}
}

// A resource Cloud Asset's search alone found is never read whole, and
// says why in the words of the search; the project read whole is, and so
// is the organisation, nothing standing above it; the project, with what
// stands above it not read whole, is not.
func TestAResourcesDoorIsReadWholeOnlyWhereEveryPolicyItRestsOnIs(t *testing.T) {
	got := resourcesOf(t, edits(
		bindingsOf(projectPolicy, binding("roles/storage.admin", testWeb)),
		bindingsOf(organisationPolicy, binding("roles/browser", testInfra)),
		searchResultOf("//storage.googleapis.com/acme-artifacts", "storage.googleapis.com/Bucket", "roles/storage.objectViewer", testSubject),
	))
	if len(got) != 3 {
		t.Fatalf("%v", namesOf(got))
	}
	for _, r := range got {
		a := r.Answer(nil)
		notKnown := strings.Contains(a.Headline.Sentence, "not known")
		if notKnown != (r.of == resourceDoor) {
			t.Errorf("%s: %q", r.Name, a.Headline.Sentence)
		}
	}
	if s := got[2].Answer(nil).Headline.Sentence; !strings.HasSuffix(s, "who else can is not known, since the allow policy of //storage.googleapis.com/acme-artifacts was read only through Cloud Asset's search, whose results hold only the bindings that matched the collector's query.") {
		t.Errorf("the bucket's headline is %q", s)
	}
	if p := got[2].Policies(); len(p) != 3 || p[0] != (GCPPolicyStatus{"//storage.googleapis.com/acme-artifacts", listPartial}) || p[1].Resource != "projects/acme-prod" {
		t.Errorf("the bucket's door rests on %+v", p)
	}
	partly := resourcesOf(t, edits(bindingsOf(projectPolicy, binding("roles/storage.admin", testWeb)), func(b map[string]any) {
		at(b, "ancestors").(map[string]any)["status"] = "partial"
	}))
	if s := partly[0].Answer(nil).Headline.Sentence; !strings.Contains(s, "who else can is not known, since not everything above the project was read") {
		t.Errorf("the project with what stands above it read in part: %q", s)
	}
}

// A folder's door rests on its own policy and on those of the folders and
// the organisation above it, by the parents the bundle names; a folder
// whose parent the bundle does not hold is not read whole.
func TestAFoldersDoorRestsOnWhatStandsAboveIt(t *testing.T) {
	folder := func(parent string) func(map[string]any) {
		return func(b map[string]any) {
			at(b, "project").(map[string]any)["parent"] = "folders/333333333333"
			ancestors := at(b, "ancestors").(map[string]any)
			ancestors["items"] = append(ancestors["items"].([]any), map[string]any{"name": "folders/333333333333", "parent": parent,
				"policy": map[string]any{"status": "read", "policy": map[string]any{"version": 1, "bindings": []any{binding("roles/viewer", testWeb)}}}})
		}
	}
	got := resourcesOf(t, edits(folder("organizations/111111111111"), bindingsOf(organisationPolicy, binding("roles/browser", testInfra))))
	if !slices.Equal(namesOf(got), []string{"folder //cloudresourcemanager.googleapis.com/folders/333333333333", "organization //cloudresourcemanager.googleapis.com/organizations/111111111111"}) {
		t.Fatalf("%v", namesOf(got))
	}
	a := got[0].Answer(nil)
	if len(a.Grants) != 2 || a.Bindings[1].Resource != "organizations/111111111111" || strings.Contains(a.Headline.Sentence, "not known") {
		t.Errorf("the folder's door: %+v, %q", a.Bindings, a.Headline.Sentence)
	}
	if p := got[0].Policies(); len(p) != 2 || p[0].Resource != "folders/333333333333" || p[1].Resource != "organizations/111111111111" {
		t.Errorf("the folder's door rests on %+v", p)
	}
	if words := got[0].Answer(nil).Bounds.Items[1].Sentence; words != "Principal Access Boundary policies can name a workload identity pool's principals and keep them from resources, this folder and everything in it among them, and were not read." {
		t.Errorf("%q", words)
	}
	broken := resourcesOf(t, folder("folders/444444444444"))
	if s := broken[0].Answer(nil).Headline.Sentence; !strings.Contains(s, "who else can is not known, since not everything above folders/333333333333 was read") {
		t.Errorf("a folder whose parent the bundle does not hold: %q", s)
	}
	// a folder whose folders.get Google refused is written with no parent,
	// as the organisation is, and the list partial: the parents the bundle
	// names end there, and its door is still not read whole
	refused := resourcesOf(t, func(b map[string]any) {
		at(b, "project").(map[string]any)["parent"] = "folders/333333333333"
		at(b, "ancestors").(map[string]any)["status"] = "partial"
		at(b, "ancestors").(map[string]any)["items"] = []any{map[string]any{"name": "folders/333333333333", "parent": "",
			"policy": map[string]any{"status": "read", "policy": map[string]any{"version": 1, "bindings": []any{binding("roles/viewer", testWeb)}}}}}
		b["refused"] = []any{map[string]any{"call": callFolder, "on": "folders/333333333333", "code": json.Number("403"), "status": "PERMISSION_DENIED",
			"reason": "IAM_PERMISSION_DENIED", "domain": "", "service": "", "permission": "resourcemanager.folders.get", "why": ""}}
	})
	if len(refused) != 1 || refused[0].of != folderDoor {
		t.Fatalf("%v", namesOf(refused))
	}
	if s := refused[0].Answer(nil).Headline.Sentence; !strings.HasSuffix(s, "who else can is not known, since not everything above folders/333333333333 was read, as Google refused "+callFolder+" with 403 PERMISSION_DENIED, IAM_PERMISSION_DENIED, resourcemanager.folders.get.") {
		t.Errorf("a folder whose folders.get was refused: %q", s)
	}
}

// What stands above the project is read whole only along the parents the
// bundle names, whatever the list's status says: a parent the bundle does
// not hold, or parents that lead round in a loop, which a bundle written
// by hand can hold, leave the doors of the service accounts and of the
// project not read whole, and a folder in the loop too, its door answered
// rather than read without end.
func TestAProjectsDoorsRestOnTheParentsTheBundleNames(t *testing.T) {
	parent := func(name string) func(map[string]any) {
		return func(b map[string]any) { at(b, "project").(map[string]any)["parent"] = name }
	}
	folder := func(name, parent string, members ...string) func(map[string]any) {
		return func(b map[string]any) {
			ancestors := at(b, "ancestors").(map[string]any)
			ancestors["items"] = append(ancestors["items"].([]any), map[string]any{"name": name, "parent": parent,
				"policy": map[string]any{"status": "read", "policy": map[string]any{"version": 1, "bindings": []any{binding("roles/viewer", members...)}}}})
		}
	}
	const above = "not everything above the project was read"
	onProject := edits(withRole("roles/storage.admin", "storage.objects.get"), withRole("roles/viewer", "resourcemanager.folders.get"), bindingsOf(projectPolicy, binding("roles/storage.admin", testWeb)))
	for _, c := range []struct {
		name   string
		edit   func(map[string]any)
		whole  bool
		folder string
	}{
		{"the parents held up to the organisation", edits(onProject, parent("folders/333333333333"), folder("folders/333333333333", "organizations/111111111111", "user:(removed)")), true, ""},
		{"a parent the bundle does not hold", edits(onProject, parent("folders/333333333333")), false, ""},
		{"parents in a loop", edits(onProject, parent("folders/333333333333"), folder("folders/333333333333", "folders/444444444444", testInfra), folder("folders/444444444444", "folders/333333333333", "user:(removed)")),
			false, "not everything above folders/333333333333 was read"},
	} {
		b, err := ReadGCPBundle(gcpTestBundle(t, c.edit))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		project := slices.IndexFunc(b.Resources, func(r GCPResource) bool { return r.of == projectDoor })
		if len(b.Doors) != 1 || project < 0 {
			t.Fatalf("%s: %d service accounts, resources %v", c.name, len(b.Doors), namesOf(b.Resources))
		}
		for _, a := range []GCPAnswer{b.Doors[0].Answer(nil), b.Resources[project].Answer(nil)} {
			if said := strings.Contains(a.Headline.Sentence, above); said == c.whole || strings.Contains(a.Headline.Sentence, "not known") == c.whole {
				t.Errorf("%s: %q", c.name, a.Headline.Sentence)
			}
		}
		if c.folder == "" {
			continue
		}
		at := slices.IndexFunc(b.Resources, func(r GCPResource) bool { return r.of == folderDoor })
		if at < 0 || !strings.Contains(b.Resources[at].Answer(nil).Headline.Sentence, c.folder) {
			t.Errorf("%s: the folder's door: %v", c.name, namesOf(b.Resources))
		}
	}
}

// A role whose name hides a condition still opens a resource's door, read
// as holding unconditionally, with the doubt stated once on each grant, in
// the parser's words: by the parser on a member it bound, by the door on a
// member that names anyone, which no provider binds; and the door is not
// read whole. A member of its binding outside federation holds that role on
// the resource, and is counted by a role that opens the door, where on a
// service account it would be by a role not read.
func TestARoleThatHidesAConditionOpensAResourceAsNotRead(t *testing.T) {
	const role = "roles/storage.admin_withcond_2b17cc25d2cd9e2c54d8"
	got := resourcesOf(t, bindingsOf(projectPolicy, binding(role, testWeb, "allUsers", "serviceAccount:ci@other.iam.gserviceaccount.com")))
	if len(got) != 1 {
		t.Fatalf("%v", namesOf(got))
	}
	a := got[0].Answer(nil)
	said := `the binding's role is written "` + role + `", the name Google gives a role whose binding has a condition that a version 1 read leaves out, so the condition is not read and the grant is read as if the binding applied unconditionally`
	if len(a.Grants) != 2 {
		t.Fatalf("%d grants: %+v", len(a.Grants), a.Grants)
	}
	// The member the parser bound states it where the parser reads the
	// policy, beside its provider's audience; the member that names anyone
	// states it where the bundle writes the role, and nothing else.
	for i, want := range []struct {
		source string
		others int
	}{{"bindings[0].role", 1}, {"policy.policy.bindings[0].role", 0}} {
		g := a.Grants[i]
		var caveats, anomalies []Note
		for _, n := range g.Notes {
			switch {
			case n.Message != said:
			case n.Kind == "caveat":
				caveats = append(caveats, n)
			default:
				anomalies = append(anomalies, n)
			}
		}
		if g.Exact || len(caveats) != 1 || caveats[0].Source != want.source || len(anomalies) != 1 || anomalies[0].Construct != "_withcond_" || len(g.Notes) != 2+want.others {
			t.Errorf("grant %d: %+v", i+1, g.Notes)
		}
	}
	if !strings.Contains(a.Headline.Sentence, "the role "+role+" is the name Google gives a role whose binding has a condition that a version 1 read leaves out, so the condition was not read") {
		t.Errorf("%q", a.Headline.Sentence)
	}
	if a.Outside == nil || !slices.ContainsFunc(a.Outside.Members, func(m GCPOutsideMembers) bool {
		return m.Kind == "serviceAccount:" && m.By == byOpeningRole
	}) {
		t.Errorf("the member outside federation: %+v", a.Outside)
	}
}

// Every other member of a resource's bindings holds a role on it outside
// workload identity federation, and is counted by kind, never placed, each
// by a role that opens the door.
func TestAResourcesOtherMembersHoldARoleOnItOutsideFederation(t *testing.T) {
	got := resourcesOf(t, edits(asCollected, bindingsOf(projectPolicy, binding("roles/storage.admin", testWeb), binding("roles/owner", "user:(removed)", "serviceAccount:ci@other.iam.gserviceaccount.com"))))
	a := got[0].Answer(nil)
	want := "Outside workload identity federation, a role on this project, and on everything in it, is held by 1 group: member, 1 serviceAccount: member (serviceAccount:ci@other.iam.gserviceaccount.com) and 1 user: member; the rings place none of them."
	if a.Outside == nil || a.Outside.Sentence != want {
		t.Fatalf("%+v\nwant %q", a.Outside, want)
	}
	for _, m := range a.Outside.Members {
		if m.By != byOpeningRole {
			t.Errorf("%+v", m)
		}
	}
}

// On a resource's door too, a grant counted only because its binding's
// condition was not read, hidden behind the role's name or not evaluated,
// is never placed as certain, where the same member on a binding read
// whole is.
func TestAResourcesGrantCountedByWhatWasNotReadIsNeverCertain(t *testing.T) {
	for _, c := range []struct {
		name    string
		binding map[string]any
		state   string
	}{
		{"a binding read whole", binding("roles/storage.admin", testWeb), "exact"},
		{"a role whose name hides its condition", binding("roles/storage.admin_withcond_2b17cc25d2cd9e2c54d8", testWeb), "unknown"},
		{"a condition the parser does not evaluate", conditioned(binding("roles/storage.admin", testWeb), testCondition), "unknown"},
	} {
		got := resourcesOf(t, bindingsOf(projectPolicy, c.binding))
		if len(got) != 1 {
			t.Fatalf("%s: %v", c.name, namesOf(got))
		}
		a := got[0].Answer(nil)
		if places := gcpPlacesOf(a); !slices.Equal(places, []string{"outsider " + c.state}) {
			t.Errorf("%s: the grant lands at %v", c.name, places)
		}
		if states := statesOf(a); len(states) == 0 || slices.ContainsFunc(states, func(s string) bool { return s != c.state }) {
			t.Errorf("%s: the populations are %v", c.name, states)
		}
	}
}

// A result of Cloud Asset's search that gives no assetType, absent or
// empty, is read all the same: the resource is a door, the findings write
// no kind for it rather than an empty one, and the text says Cloud Asset
// did not give its type where the kind would be.
func TestAResourceWhoseTypeCloudAssetDidNotGiveIsReadAndSaidSo(t *testing.T) {
	const bucket = "//storage.googleapis.com/acme-artifacts"
	for name, edit := range map[string]func(map[string]any){
		"an assetType given": searchResultOf(bucket, "storage.googleapis.com/Bucket", "roles/storage.objectViewer", testWeb),
		"an empty assetType": searchResultOf(bucket, "", "roles/storage.objectViewer", testWeb),
		"no assetType": edits(searchResultOf(bucket, "", "roles/storage.objectViewer", testWeb), func(b map[string]any) {
			delete(at(b, "assets", "items", 0).(map[string]any), "assetType")
		}),
	} {
		raw := gcpTestBundle(t, edit)
		b, err := ReadGCPBundle(raw)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		i := slices.IndexFunc(b.Resources, func(r GCPResource) bool { return r.Name == bucket })
		if i < 0 {
			t.Fatalf("%s: the doors are %v", name, namesOf(b.Resources))
		}
		given := name == "an assetType given"
		words := `"storage.googleapis.com/Bucket"`
		if !given {
			words = "a resource whose type Cloud Asset did not give"
		}
		if got := b.Resources[i].KindWords(); got != words {
			t.Errorf("%s: the text names its kind %q", name, got)
		}
		var findings struct{ Doors []map[string]json.RawMessage }
		if err := json.Unmarshal(GCPFindings(raw, nil, "cloudarq (test)"), &findings); err != nil {
			t.Fatal(err)
		}
		door := slices.IndexFunc(findings.Doors, func(d map[string]json.RawMessage) bool { return string(d["name"]) == `"`+bucket+`"` })
		if door < 0 {
			t.Fatalf("%s: no door names the bucket", name)
		}
		if kind, written := findings.Doors[door]["kind"]; written != given || given && string(kind) != `"storage.googleapis.com/Bucket"` {
			t.Errorf("%s: the findings write the kind %s (%v)", name, kind, written)
		}
	}
}

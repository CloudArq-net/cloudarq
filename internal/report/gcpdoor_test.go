//go:build !tinygo

package report

import (
	"bytes"
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/parse/gcp"
	"github.com/CloudArq-net/cloudarq/internal/ring"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// The pool, the principals and the roles the door tests bind, all of the
// corpus's first case: one pool, github, whose one provider pins the
// repository owner's ID.
const (
	testPool       = "projects/123456789012/locations/global/workloadIdentityPools/github"
	testSubject    = "principal://iam.googleapis.com/" + testPool + "/subject/repo:acme/infra:ref:refs/heads/main"
	testWholePool  = "principalSet://iam.googleapis.com/" + testPool + "/*"
	testOtherPool  = "principalSet://iam.googleapis.com/projects/999999999999/locations/global/workloadIdentityPools/github/*"
	testImpersonor = "roles/iam.workloadIdentityUser"
)

// binding is one binding of an allow policy, as the bundle keeps it.
func binding(role string, members ...string) map[string]any {
	listed := []any{}
	for _, m := range members {
		listed = append(listed, m)
	}
	return map[string]any{"role": role, "members": listed}
}

// bindingsOf sets the bindings of the policy at path, which the bundle
// keeps as {status, policy}.
func bindingsOf(path []any, bindings ...map[string]any) func(map[string]any) {
	return func(b map[string]any) {
		listed := []any{}
		for _, binding := range bindings {
			listed = append(listed, binding)
		}
		at(b, path...).(map[string]any)["policy"] = map[string]any{"version": json.Number("1"), "bindings": listed}
	}
}

// The policies of the corpus's first case, by path.
var (
	accountPolicy      = []any{"serviceAccounts", "items", 0, "policy"}
	projectPolicy      = []any{"policy"}
	organisationPolicy = []any{"ancestors", "items", 0, "policy"}
)

// withRole adds a role and its permissions to what the bundle read.
func withRole(name string, permissions ...string) func(map[string]any) {
	return func(b map[string]any) {
		listed := []any{}
		for _, p := range permissions {
			listed = append(listed, p)
		}
		roles := at(b, "roles").(map[string]any)
		roles["items"] = append(roles["items"].([]any), map[string]any{"name": name, "includedPermissions": listed})
	}
}

// edits makes one edit of several.
func edits(all ...func(map[string]any)) func(map[string]any) {
	return func(b map[string]any) {
		for _, edit := range all {
			edit(b)
		}
	}
}

// doorOf reads the corpus's first case, edited, and answers its first
// service account with the owners declared.
func doorOf(t *testing.T, edit func(map[string]any), owners string) (GCPDoor, GCPAnswer) {
	t.Helper()
	b, err := ReadGCPBundle(gcpTestBundle(t, edit))
	if err != nil {
		t.Fatal(err)
	}
	return b.Doors[0], b.Doors[0].Answer([]byte(owners))
}

// gcpPlacesOf is where each grant of an answer lands, by number.
func gcpPlacesOf(a GCPAnswer) []string {
	var out []string
	for _, g := range a.Grants {
		out = append(out, strings.Join(g.Placement, "+")+" "+g.PlacementState)
	}
	return out
}

// boundsOf is the bounds an answer names, by id.
func boundIDs(a GCPAnswer) []string {
	if a.Bounds == nil {
		return nil
	}
	var out []string
	for _, b := range a.Bounds.Items {
		out = append(out, b.Bound)
	}
	return out
}

// A binding opens the door by what its role lets a member do, never by the
// role's name: a role of any name holding one permission that acts as a
// service account opens it, a role read that holds none does not, and a
// role whose permissions were not read, or whose name hides a condition,
// is read as opening it, with the doubt stated and the door not read
// whole.
func TestARoleOpensTheDoorByItsPermissions(t *testing.T) {
	for _, permission := range openingPermissions {
		_, a := doorOf(t, edits(withRole("projects/acme-prod/roles/signer", permission), bindingsOf(accountPolicy, binding("projects/acme-prod/roles/signer", testSubject))), "")
		if len(a.Grants) != 1 || !a.Grants[0].Exact || strings.Contains(a.Headline.Sentence, "not known") {
			t.Errorf("a role holding %s: %d grants, headline %q", permission, len(a.Grants), a.Headline.Sentence)
		}
	}
	_, closed := doorOf(t, edits(withRole("roles/iam.serviceAccountViewer", "iam.serviceAccounts.get", "iam.serviceAccounts.list"), bindingsOf(accountPolicy, binding("roles/iam.serviceAccountViewer", testSubject))), "")
	if len(closed.Grants) != 0 || !strings.HasPrefix(closed.Headline.Sentence, "Nobody can act as this service account through workload identity federation") {
		t.Errorf("a role that lets no member act as the account opens it: %d grants, %q", len(closed.Grants), closed.Headline.Sentence)
	}
	for role, says := range map[string]string{
		"roles/iam.serviceAccountTokenCreator":            "the binding's role roles/iam.serviceAccountTokenCreator is not among the roles whose permissions this bundle holds",
		testImpersonor + "_withcond_2b17cc25d2cd9e2c54d8": "the binding's role is written " + testImpersonor + "_withcond_2b17cc25d2cd9e2c54d8, the name Google gives a role whose binding has a condition that a version 1 read leaves out",
	} {
		edit := bindingsOf(accountPolicy, binding(role, testSubject))
		if strings.Contains(role, "_withcond_") {
			// the bundle lists the role's permissions under the name, and it
			// is read as not read all the same: the condition is hidden
			edit = edits(withRole(role, "iam.serviceAccounts.getAccessToken"), edit)
		}
		_, a := doorOf(t, edit, "")
		if len(a.Grants) != 1 || a.Grants[0].Exact || !slices.ContainsFunc(a.Grants[0].Notes, func(n Note) bool {
			return strings.HasPrefix(n.Message, says) && n.Source == "serviceAccounts.items[0].policy.policy.bindings[0].role"
		}) {
			t.Errorf("%s: %+v", role, a.Grants)
			continue
		}
		if !strings.Contains(a.Headline.Sentence, "who else can is not known") || !strings.Contains(a.Headline.Sentence, role) {
			t.Errorf("%s: the headline is %q", role, a.Headline.Sentence)
		}
	}
}

// A role whose name hides a condition says two things of each grant, once
// each: that the condition is not read and the binding is read as holding
// unconditionally, in the parser's words, which the parser states on a
// member it bound and the door on a member that names anyone; and that the
// role's permissions were not read, so it is read as letting the member act
// as the account, in the door's.
func TestARoleThatHidesAConditionIsSaidOnceOnEachGrant(t *testing.T) {
	role := testImpersonor + "_withcond_2b17cc25d2cd9e2c54d8"
	_, a := doorOf(t, bindingsOf(accountPolicy, binding(role, testSubject, "allUsers")), "")
	if len(a.Grants) != 2 {
		t.Fatalf("%d grants", len(a.Grants))
	}
	hidden := `the binding's role is written "` + role + `", the name Google gives a role whose binding has a condition that a version 1 read leaves out, so the condition is not read and the grant is read as if the binding applied unconditionally`
	unread := "the binding's role is written " + role + ", the name Google gives a role whose binding has a condition that a version 1 read leaves out, so the role's permissions were not read; it is read as letting the member act as this service account"
	roleAt := "serviceAccounts.items[0].policy.policy.bindings[0].role"
	for i, want := range [][]Note{
		{{Kind: "caveat", Message: hidden, Source: "bindings[0].role"}, {Kind: "caveat", Message: unread, Source: roleAt}},
		{{Kind: "caveat", Message: hidden, Source: roleAt}, {Kind: "caveat", Message: unread, Source: roleAt}},
	} {
		var said []Note
		for _, n := range a.Grants[i].Notes {
			if n.Kind == "caveat" {
				said = append(said, Note{Kind: n.Kind, Message: n.Message, Source: n.Source})
			}
		}
		slices.SortFunc(said, func(x, y Note) int { return strings.Compare(x.Message+x.Source, y.Message+y.Source) })
		slices.SortFunc(want, func(x, y Note) int { return strings.Compare(x.Message+x.Source, y.Message+y.Source) })
		if !slices.Equal(said, want) || a.Grants[i].Exact {
			t.Errorf("grant %d's caveats: %+v\nwant %+v", i+1, said, want)
		}
		anomalies := slices.IndexFunc(a.Grants[i].Notes, func(n Note) bool { return n.Kind == "anomaly" && n.Construct == "_withcond_" && n.Message == hidden })
		if anomalies < 0 {
			t.Errorf("grant %d states no _withcond_ anomaly: %+v", i+1, a.Grants[i].Notes)
		}
	}
}

// A binding on the project, a folder or the organisation applies to every
// service account under it, and its members are on the door as the
// account's own are, the binding's resource named.
func TestABindingAboveTheAccountOpensIt(t *testing.T) {
	for name, path := range map[string][]any{"projects/acme-prod": projectPolicy, "organizations/111111111111": organisationPolicy} {
		_, a := doorOf(t, edits(bindingsOf(accountPolicy), bindingsOf(path, binding(testImpersonor, testSubject))), "")
		if len(a.Grants) != 1 || len(a.Bindings) != 1 || a.Bindings[0].Resource != name || a.Bindings[0].Role != testImpersonor || a.Bindings[0].WorkloadIdentityPoolProvider != testPool+"/providers/actions" {
			t.Errorf("%s: %+v", name, a.Bindings)
		}
		if strings.Contains(a.Headline.Sentence, "not known") || a.Grants[0].Placement[0] != ring.Outsider.String() {
			t.Errorf("%s: %q, placed %v", name, a.Headline.Sentence, a.Grants[0].Placement)
		}
	}
}

// A member of a pool the bundle does not hold, another project's or one
// the list did not show, and a member of a pool whose providers were not
// read whole, or which lists none, admits everything, with the reason
// stated, and is placed with anyone; and the door is not read whole where
// what was not read is a pool's providers.
func TestAMemberWhosePoolsProvidersWereNotReadAdmitsEverything(t *testing.T) {
	for _, c := range []struct {
		name   string
		edit   func(map[string]any)
		member string
		says   string
		whole  bool
	}{
		{"another project's pool", nil, testOtherPool, "which this bundle does not hold", false},
		{"a pool the list did not show", func(b map[string]any) { at(b, "pools").(map[string]any)["items"] = []any{} }, testWholePool, "which this bundle does not hold", false},
		{"providers read in part", func(b map[string]any) { at(b, "pools", "items", 0, "providers").(map[string]any)["status"] = "partial" }, testWholePool, "whose providers were not read whole", false},
		{"a pool with no provider", func(b map[string]any) { at(b, "pools", "items", 0, "providers").(map[string]any)["items"] = []any{} }, testWholePool, "which lists no provider", true},
	} {
		edit := bindingsOf(accountPolicy, binding(testImpersonor, c.member))
		if c.edit != nil {
			edit = edits(c.edit, edit)
		}
		_, a := doorOf(t, edit, "")
		if len(a.Grants) != 1 || !a.Grants[0].Top || a.Grants[0].Exact || a.Grants[0].Placement[0] != ring.Anyone.String() || !strings.Contains(a.Grants[0].Sentence, c.says) {
			t.Errorf("%s: %+v", c.name, a.Grants)
			continue
		}
		way := a.Grants[0].Populations[0].Way
		if !strings.Contains(way.How.Sentence, c.says+", so it is read as letting anyone in") || way.Fix.Status != fixUnproven {
			t.Errorf("%s: the way is %q, its fix %+v", c.name, way.How.Sentence, way.Fix)
		}
		if notKnown := strings.Contains(a.Headline.Sentence, "who else can is not known"); notKnown == c.whole {
			t.Errorf("%s: the headline is %q", c.name, a.Headline.Sentence)
		}
		if a.Rings[ring.Anyone].State != ring.StateUnknown.String() || !slices.Equal(a.Rings[ring.Anyone].GrantNumbers, []int{1}) {
			t.Errorf("%s: the ring of anyone is %+v", c.name, a.Rings[ring.Anyone])
		}
	}
}

// A member that names anyone, on a binding that lets it act as the
// account, is placed with anyone, said to name anyone; on one that does
// not, it is nowhere.
func TestAMemberThatNamesAnyoneIsPlacedWithAnyone(t *testing.T) {
	alone := edits(bindingsOf(projectPolicy), bindingsOf(organisationPolicy))
	for _, member := range anyoneMembers {
		_, a := doorOf(t, edits(alone, bindingsOf(accountPolicy, binding(testImpersonor, member))), "")
		if len(a.Grants) != 1 || a.Grants[0].Placement[0] != ring.Anyone.String() || a.Grants[0].Sentence != "This member is "+member+", which names anyone, so it is read as admitting every identity." {
			t.Errorf("%s: %+v", member, a.Grants)
			continue
		}
		headline, row := "Anyone could act as this service account through workload identity federation.", "Anyone could act as this service account through workload identity federation: a member names anyone, or a workload identity pool or a provider whose issuer was not read."
		if member == googleAccounts {
			headline, row = googleAccountsSA, googleAccountsSA
		}
		if a.Headline.Sentence != headline || a.Rings[ring.Anyone].Sentence != row {
			t.Errorf("%s: %q; %q", member, a.Headline.Sentence, a.Rings[ring.Anyone].Sentence)
		}
		if a.Outside != nil {
			t.Errorf("%s is counted outside federation: %+v", member, a.Outside)
		}
		// a member read as everything is met with no provider, so the text
		// shows no table of what a provider narrows
		if text := a.Text(Options{}); strings.Contains(text, "nothing in the provider narrows it") || !strings.Contains(text, "member[0] \""+member+"\" · offset ") {
			t.Errorf("%s is shown as\n%s", member, text)
		}
		_, closed := doorOf(t, edits(alone, withRole("roles/viewer", "resourcemanager.projects.get"), bindingsOf(accountPolicy, binding("roles/viewer", member))), "")
		if len(closed.Grants) != 0 || closed.Outside != nil {
			t.Errorf("%s on a role that lets no one act as the account: %+v", member, closed)
		}
	}
}

// Google's names for what lets a member act as a service account, and for
// a member that names anyone, written out as its pages spell them rather
// than read from the lists the door reads them by, so that a name gone from
// a list is not gone from the test as well: each permission alone, in a
// role no other test names, opens the door to the member; each member alone
// is placed with anyone, and never counted outside federation, where a door
// with nothing else on it would read as nobody's.
func TestEachNameGoogleGivesOpensTheDoorAsItsPagesSpellIt(t *testing.T) {
	for _, permission := range []string{
		"iam.serviceAccounts.getAccessToken",
		"iam.serviceAccounts.getOpenIdToken",
		"iam.serviceAccounts.implicitDelegation",
		"iam.serviceAccounts.signBlob",
		"iam.serviceAccounts.signJwt",
		"iam.serviceAccountKeys.create", "storage.hmacKeys.create", "storage.googleapis.com/hmacKeys.create",
		"iam.serviceAccounts.setIamPolicy",
		"resourcemanager.projects.setIamPolicy",
		"resourcemanager.folders.setIamPolicy",
		"resourcemanager.organizations.setIamPolicy",
	} {
		_, a := doorOf(t, edits(withRole("projects/acme-prod/roles/minter", permission), bindingsOf(accountPolicy, binding("projects/acme-prod/roles/minter", testSubject))), "")
		if len(a.Grants) != 1 || !a.Grants[0].Exact || a.Grants[0].Placement[0] != ring.Outsider.String() {
			t.Errorf("a role holding %s alone: %d grants, headline %q", permission, len(a.Grants), a.Headline.Sentence)
		}
	}
	alone := edits(bindingsOf(projectPolicy), bindingsOf(organisationPolicy))
	for _, member := range []string{"allUsers", "allAuthenticatedUsers", "principalSet://goog/public:all"} {
		_, a := doorOf(t, edits(alone, bindingsOf(accountPolicy, binding(testImpersonor, member))), "")
		if len(a.Grants) != 1 || a.Grants[0].Placement[0] != ring.Anyone.String() || a.Outside != nil || strings.HasPrefix(a.Headline.Sentence, "Nobody") {
			t.Errorf("%s: %d grants, outside %+v, headline %q", member, len(a.Grants), a.Outside, a.Headline.Sentence)
		}
	}
}

// A role that lets a member attach the account to a resource, and holds
// no permission that lets it act as the account itself, may let it in:
// Google says a member needs, beside it, the permissions to create the
// resource, which the bundle does not read. Its member's grant is placed
// unknown and said could, with Google's words on it; the door is not read
// whole, and names the role; a member outside federation it binds is
// counted by it, in its own words. A role that holds both lets the member
// act as the account, and its grant is exact.
func TestARoleThatOnlyAttachesTheAccountMayLetAMemberIn(t *testing.T) {
	const attach = "roles/iam.serviceAccountUser"
	user := withRole(attach, "iam.serviceAccounts.actAs", "iam.serviceAccounts.get", "iam.serviceAccounts.list")
	_, a := doorOf(t, edits(user, bindingsOf(accountPolicy, binding(attach, testSubject))), "")
	if len(a.Grants) != 1 || a.Grants[0].Exact || !slices.ContainsFunc(a.Grants[0].Notes, func(n Note) bool {
		return n.Kind == "caveat" && n.Source == "serviceAccounts.items[0].policy.policy.bindings[0].role" && strings.HasPrefix(n.Message, "the binding's role "+attach+" holds iam.serviceAccounts.actAs and no permission that lets the member act as this service account itself; Google says \"To create a resource and attach a service account, you need permissions to create that resource and permission to attach the service account to resources\"")
	}) {
		t.Fatalf("%+v", a.Grants)
	}
	if got := gcpPlacesOf(a); !slices.Equal(got, []string{"outsider unknown"}) {
		t.Errorf("the grant lands at %v", got)
	}
	want := "A named outsider could act as this service account through workload identity federation; who else can is not known, since the role " + attach + " holds iam.serviceAccounts.actAs, which lets a member attach this service account to a resource it creates, and what a member it binds can create was not read."
	if a.Headline.Sentence != want {
		t.Errorf("the headline is\n%q\nwant\n%q", a.Headline.Sentence, want)
	}
	if fix := a.Grants[0].Populations[0].Way.Fix; fix.Status != fixUnproven || fix.Check != checkGrants {
		t.Errorf("the removal is %s %s", fix.Status, fix.Check)
	}
	alone := edits(bindingsOf(projectPolicy), bindingsOf(organisationPolicy))
	_, outside := doorOf(t, edits(alone, user, bindingsOf(accountPolicy, binding(attach, "serviceAccount:ci@other.iam.gserviceaccount.com", "user:(removed)"), binding(testImpersonor, "user:(removed)"))), "")
	if outside.Outside == nil || outside.Outside.Sentence != "Outside workload identity federation, 1 user: member can act as this service account by a role that lets them, and 1 serviceAccount: member (serviceAccount:ci@other.iam.gserviceaccount.com) and 1 user: member may, by a role that lets them attach this service account to a resource they create; the rings place none of them." {
		t.Fatalf("the members outside federation: %+v", outside.Outside)
	}
	if !slices.ContainsFunc(outside.Outside.Members, func(m GCPOutsideMembers) bool {
		return m.Kind == "serviceAccount:" && m.By == "attaching-role" && m.Count == 1
	}) {
		t.Errorf("the members outside federation: %+v", outside.Outside.Members)
	}
	_, both := doorOf(t, edits(withRole(attach, "iam.serviceAccounts.actAs", "iam.serviceAccounts.getAccessToken"), bindingsOf(accountPolicy, binding(attach, testSubject))), "")
	if got := gcpPlacesOf(both); !slices.Equal(got, []string{"outsider exact"}) || !both.Grants[0].Exact {
		t.Errorf("a role that also lets the member act as the account: %v", got)
	}
}

// A member that links a Kubernetes ServiceAccount of a GKE cluster to the
// account, serviceAccount:PROJECT_ID.svc.id.goog[NAMESPACE/KSA_NAME], as
// Google's page on Workload Identity Federation for GKE writes it, is a
// principal of the project's GKE pool, PROJECT_ID.svc.id.goog: federation,
// never a member counted outside it. The bundle holds no such pool, so it
// is read as letting anyone in, as a member of any pool the bundle does not
// hold is, and the door is not read whole, whichever project the member
// names. A resource whose own policy binds one is a door. A member that is
// not of the form is a service account outside federation, as before.
func TestAKubernetesServiceAccountLinkedByGKEIsAPoolsPrincipal(t *testing.T) {
	alone := edits(bindingsOf(projectPolicy), bindingsOf(organisationPolicy))
	for member, pool := range map[string]string{
		"serviceAccount:acme-prod.svc.id.goog[ci/runner]":         "projects/acme-prod/locations/global/workloadIdentityPools/acme-prod.svc.id.goog",
		"serviceAccount:vendor-proj.svc.id.goog[default/builder]": "projects/vendor-proj/locations/global/workloadIdentityPools/vendor-proj.svc.id.goog",
	} {
		_, a := doorOf(t, edits(alone, bindingsOf(accountPolicy, binding(testImpersonor, member))), "")
		if len(a.Grants) != 1 || a.Outside != nil || len(a.Bindings) != 1 || a.Bindings[0].WorkloadIdentityPool != pool || a.Grants[0].Placement[0] != ring.Anyone.String() {
			t.Errorf("%s: %d grants, outside %+v, bindings %+v", member, len(a.Grants), a.Outside, a.Bindings)
			continue
		}
		want := "Anyone could act as this service account through workload identity federation; who else can is not known, since the providers of the pool " + pool + ", which a member names and this bundle does not hold, were not read."
		if a.Headline.Sentence != want {
			t.Errorf("%s: the headline is\n%q\nwant\n%q", member, a.Headline.Sentence, want)
		}
	}
	// A bundle written by hand can hold a pool of that name: the member is
	// then met with its providers, as one that names the pool and selects
	// nothing further, and binds again from its bytes the same way.
	held, a := doorOf(t, edits(alone, poolNamed("projects/123456789012/locations/global/workloadIdentityPools/acme-prod.svc.id.goog", "actions"),
		bindingsOf(accountPolicy, binding(testImpersonor, "serviceAccount:acme-prod.svc.id.goog[ci/runner]"))), "")
	if len(a.Grants) != 1 || a.Bindings[0].WorkloadIdentityPoolProvider != "projects/123456789012/locations/global/workloadIdentityPools/acme-prod.svc.id.goog/providers/actions" {
		t.Fatalf("a pool of the name held: %+v", a.Bindings)
	}
	r, err := held.read()
	if err != nil {
		t.Fatal(err)
	}
	if _, differs := r.eachAgain(); differs != 0 {
		t.Errorf("grant %d binds again to another grant", differs)
	}
	resources := resourcesOf(t, bindingsOf(projectPolicy, binding("roles/storage.admin", "serviceAccount:acme-prod.svc.id.goog[ci/runner]")))
	if got := namesOf(resources); !slices.Equal(got, []string{"project //cloudresourcemanager.googleapis.com/projects/acme-prod"}) {
		t.Errorf("a project binding a linked Kubernetes ServiceAccount: doors %v", got)
	}
	for _, member := range []string{
		"serviceAccount:acme-prod.svc.id.goog",
		"serviceAccount:acme/prod.svc.id.goog[ci/runner]",
		"serviceAccount:.svc.id.goog[ci/runner]",
		"serviceAccount:acme-prod.svc.id.goog[ci/runner",
		"serviceAccount:acme-prod.example.com[ci/runner]",
		"deleted:serviceAccount:acme-prod.svc.id.goog[ci/runner]",
	} {
		_, a := doorOf(t, edits(alone, bindingsOf(accountPolicy, binding(testImpersonor, member))), "")
		if len(a.Grants) != 0 || a.Outside == nil {
			t.Errorf("%s: %d grants, outside %+v", member, len(a.Grants), a.Outside)
		}
	}
}

// A member outside federation that can stand for a service account may be
// one a federated workload can act as, through another door, and so act as
// this one; the engine does not follow who can act as it. The door is then
// never read whole: never Nobody, never a removal proven, its headline
// saying why, with the kinds of such member it holds. Each kind is written
// out here as a bundle holds it, by each kind of role that counts it, on a
// service account's door and on a resource's; the kinds that name people
// alone, or a deleted principal, leave the door as it was.
func TestAMemberThatCanStandForAServiceAccountLeavesTheDoorNotKnown(t *testing.T) {
	alone := edits(bindingsOf(projectPolicy), bindingsOf(organisationPolicy))
	const notFollowed = ", can stand for a service account, and who can act as one through workload identity federation is not followed"
	for _, c := range []struct{ member, kind string }{
		{"serviceAccount:deploy@acme-prod.iam.gserviceaccount.com", "serviceAccount:"},
		{"group:(removed)", "group:"},
		{"domain:example.com", "domain:"},
		{"projectOwner:acme-prod", "projectOwner:"},
		{"projectEditor:acme-prod", "projectEditor:"},
		{"projectViewer:acme-prod", "projectViewer:"},
		{"principalSet://cloudresourcemanager.googleapis.com/projects/123456789012/type/ServiceAccount", "principalSet://"},
		{"principalSet://cloudresourcemanager.googleapis.com/organizations/111111111111/type/ServiceAccount", "principalSet://"},
	} {
		for role, edit := range map[string]func(map[string]any){
			"a role that lets it act as the account": nil,
			"a role not read":                        func(map[string]any) {},
			"a role that attaches the account":       withRole("roles/iam.serviceAccountUser", "iam.serviceAccounts.actAs"),
		} {
			bound := testImpersonor
			switch {
			case edit == nil:
				edit = func(map[string]any) {}
			case role == "a role not read":
				bound = "roles/iam.serviceAccountTokenCreator"
			default:
				bound = "roles/iam.serviceAccountUser"
			}
			_, a := doorOf(t, edits(alone, edit, bindingsOf(accountPolicy, binding(bound, c.member))), "")
			want := "Who can act as this service account through workload identity federation is not known: a member counted outside federation, of the kind " + c.kind + notFollowed + "."
			if a.Headline.Sentence != want || len(a.Rings) != 5 || a.Rings[ring.Anyone].State != ring.StateUnknown.String() {
				t.Errorf("%s by %s: the headline is\n%q\nwant\n%q", c.member, role, a.Headline.Sentence, want)
			}
		}
	}
	// the case as collected: what the people strip leaves of a group in a
	// collected bundle, group:(removed), keeps its kind, and the
	// organisation's group leaves every door not read whole
	_, collected := doorOf(t, asCollected, "")
	if !strings.HasSuffix(collected.Headline.Sentence, "; who else can is not known, since a member counted outside federation, of the kind group:"+notFollowed+".") {
		t.Errorf("the case as collected: %q", collected.Headline.Sentence)
	}
	// two kinds are named once each, in byte order
	_, two := doorOf(t, edits(alone, bindingsOf(accountPolicy, binding(testImpersonor, "serviceAccount:b@acme-prod.iam.gserviceaccount.com", "group:(removed)", "serviceAccount:a@acme-prod.iam.gserviceaccount.com"))), "")
	if want := "Who can act as this service account through workload identity federation is not known: a member counted outside federation, of the kind group: or serviceAccount:" + notFollowed + "."; two.Headline.Sentence != want {
		t.Errorf("two kinds: %q\nwant %q", two.Headline.Sentence, want)
	}
	// beside a pool's principal, the removal of that principal is not proven
	_, beside := doorOf(t, edits(alone, bindingsOf(accountPolicy, binding(testImpersonor, testSubject, "serviceAccount:hop@acme-prod.iam.gserviceaccount.com"))), "")
	if len(beside.Grants) != 1 || !strings.HasSuffix(beside.Headline.Sentence, "; who else can is not known, since a member counted outside federation, of the kind serviceAccount:"+notFollowed+".") {
		t.Errorf("beside a pool's principal: %q", beside.Headline.Sentence)
	}
	if fix := beside.Grants[0].Populations[0].Way.Fix; fix.Status != fixUnproven || fix.Check != checkGrants {
		t.Errorf("beside a pool's principal, the removal is %s %s: %q", fix.Status, fix.Check, fix.Sentence)
	}
	// a resource's door, which every role opens
	resources := resourcesOf(t, edits(alone, bindingsOf(projectPolicy, binding("roles/storage.admin", testWeb, "serviceAccount:ci@other.iam.gserviceaccount.com"))))
	if len(resources) != 1 {
		t.Fatalf("%d resources", len(resources))
	}
	project := resources[0].Answer(nil)
	if !strings.HasSuffix(project.Headline.Sentence, "; who else can is not known, since a member counted outside federation, of the kind serviceAccount:"+notFollowed+".") {
		t.Errorf("the project's door: %q", project.Headline.Sentence)
	}
	if fix := project.Grants[0].Populations[0].Way.Fix; fix.Status != fixUnproven || fix.Check != checkGrants {
		t.Errorf("the project's removal is %s %s", fix.Status, fix.Check)
	}
	// members that stand for no service account, or a deleted one, leave a
	// door read whole as it was, counted outside federation all the same
	for _, member := range []string{
		"user:(removed)",
		"deleted:user:(removed)",
		"deleted:serviceAccount:old@acme-prod.iam.gserviceaccount.com?uid=110000000000000000002",
		"deleted:group:(removed)",
		"principal://iam.googleapis.com/locations/global/workforcePools/(removed)",
		"principalSet://iam.googleapis.com/locations/global/workforcePools/(removed)",
		"principalSet://cloudresourcemanager.googleapis.com/projects/123456789012/type/ServiceAgent",
	} {
		_, a := doorOf(t, edits(alone, bindingsOf(accountPolicy, binding(testImpersonor, member))), "")
		if !strings.HasPrefix(a.Headline.Sentence, "Nobody can act as this service account") || a.Outside == nil {
			t.Errorf("%s: %q", member, a.Headline.Sentence)
		}
	}
	// a role that lets no member act as the account counts no member
	_, closed := doorOf(t, edits(alone, withRole("roles/iam.serviceAccountViewer", "iam.serviceAccounts.get"), bindingsOf(accountPolicy, binding("roles/iam.serviceAccountViewer", "serviceAccount:deploy@acme-prod.iam.gserviceaccount.com"))), "")
	if !strings.HasPrefix(closed.Headline.Sentence, "Nobody can act as this service account") || closed.Outside != nil {
		t.Errorf("a role that lets no member act as the account: %q", closed.Headline.Sentence)
	}
}

// A member of a kind the engine does not read as standing for none may be a
// workload's: the door is not read whole, the member is counted nowhere, and
// the clause says which kind it is, where its kind names no one. The kinds
// are the ones a closed list does not hold, so that one Google adds later is
// read so too.
func TestAMemberOfAKindNotReadLeavesTheDoorNotKnown(t *testing.T) {
	alone := edits(bindingsOf(projectPolicy), bindingsOf(organisationPolicy))
	const known = "Who can act as this service account through workload identity federation is not known: "
	const kept = "a member the bundle writes (removed), of which neither the kind nor the value was kept, so what it stood for is not known."
	unread := func(kind string) string {
		return "a member of the kind " + kind + " names no workload identity pool as the engine reads one, and who gets in through it is not known."
	}
	const other = "a member is of a kind the engine does not read, and who gets in through it is not known."
	for member, want := range map[string]string{
		"(removed)": kept,
		"principalSet://cloudresourcemanager.googleapis.com/projects/123456789012":                               other,
		"principalSet://cloudresourcemanager.googleapis.com/projects/123456789012/type/WorkloadIdentity":         other,
		"principal://mypool.global.123456789012.workload.id.goog/ns/a/sa/b":                                      other,
		"principalSet://mypool.global.123456789012.workload.id.goog/*":                                           other,
		"principal://agents.global.org-1.system.id.goog/resources/aiplatform/projects/1":                         unread("principal://"),
		"principalSet://iam.googleapis.com/projects/1/name/locations/global/workloadIdentityPools/p/namespace/n": other,
		"deleted:principal://iam.googleapis.com/locations/global/workforcePools/w/subject/x":                     unread("deleted:principal://"),
		"deleted:principalSet://iam.googleapis.com/" + testPool + "/*":                                           unread("deleted:principalSet://"),
		"principal://goog/subject/alice@example.com":                                                             unread("principal://goog/subject/"),
		"AllUsers":                other,
		" allUsers":               other,
		"allAuthenticatedusers":   other,
		"principalHierarchy://x":  other,
		"workloadSet:acme/runner": other,
	} {
		for _, role := range []string{testImpersonor, "roles/iam.serviceAccountTokenCreator"} {
			_, a := doorOf(t, edits(alone, bindingsOf(accountPolicy, binding(role, member))), "")
			if a.Headline.Sentence != known+want || a.Outside != nil {
				t.Errorf("%s by %s: outside %+v, and the headline is\n%q\nwant\n%q", member, role, a.Outside, a.Headline.Sentence, known+want)
			}
		}
	}
	// several are said once, with how many
	_, many := doorOf(t, edits(alone, bindingsOf(accountPolicy, binding(testImpersonor, "(removed)", "(removed)", "AllUsers", "allusers", "user:(removed)"))), "")
	if want := known + "2 members are of a kind the engine does not read, and who gets in through them is not known; 2 members the bundle writes (removed), of which neither the kind nor the value was kept, so what they stood for is not known."; many.Headline.Sentence != want {
		t.Errorf("several: %q\nwant %q", many.Headline.Sentence, want)
	}
	// beside a pool's principal, its removal is not proven
	_, beside := doorOf(t, edits(alone, bindingsOf(accountPolicy, binding(testImpersonor, testSubject, "(removed)"))), "")
	if fix := beside.Grants[0].Populations[0].Way.Fix; fix.Status != fixUnproven || fix.Check != checkGrants {
		t.Errorf("beside a pool's principal, the removal is %s %s: %q", fix.Status, fix.Check, fix.Sentence)
	}
	// a container whose own policy holds one is a door, not passed over
	if got := namesOf(resourcesOf(t, edits(alone, bindingsOf(projectPolicy, binding("roles/storage.admin", "AllUsers"))))); !slices.Equal(got, []string{"project //cloudresourcemanager.googleapis.com/projects/acme-prod"}) {
		t.Errorf("a project that binds one: doors %v", got)
	}
}

// The collector's strip and the reader run together: a member of each kind
// the strip keeps no kind of, projectOwner: and its two fellows among them,
// leaves the door not known however the bundle writes it.
func TestWhatTheCollectorsStripLeavesIsReadByTheReader(t *testing.T) {
	below := func(path string) string {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		_, after, ok := strings.Cut(string(raw), "\n// This file stands alone")
		if !ok {
			t.Fatalf("%s has no text to compare", path)
		}
		return after
	}
	if below("gcpmembers.go") != below("../collect/gcp/members.go") {
		t.Fatal("the reader's strip is not the collector's")
	}
	alone := edits(bindingsOf(projectPolicy), bindingsOf(organisationPolicy))
	for _, member := range []string{"projectOwner:acme-prod", "projectEditor:acme-prod", "projectViewer:acme-prod", "specialGroup:x", "group:a@b.example", "domain:b.example"} {
		written := withoutGooglePeople(member)
		_, a := doorOf(t, edits(alone, bindingsOf(accountPolicy, binding(testImpersonor, written))), "")
		if strings.HasPrefix(a.Headline.Sentence, "Nobody") || !strings.Contains(a.Headline.Sentence, "is not known") {
			t.Errorf("%s, collected as %s: %q", member, written, a.Headline.Sentence)
		}
	}
}

// What the answer says of the members outside federation is no more than
// their binding gives them: a deleted principal's has no access, and one
// under a condition, which the engine does not evaluate, may.
func TestAMemberOutsideIsSaidNoSurerThanItsBinding(t *testing.T) {
	alone := edits(bindingsOf(projectPolicy), bindingsOf(organisationPolicy))
	under := func(expression string, members ...string) map[string]any {
		return conditioned(binding(testImpersonor, members...), expression)
	}
	_, a := doorOf(t, edits(alone, bindingsOf(accountPolicy, under("false", "user:(removed)"), binding(testImpersonor, "deleted:user:(removed)"), binding(testImpersonor, "user:(removed)"))), "")
	want := "Outside workload identity federation, 1 user: member can act as this service account by a role that lets them, 1 user: member may, under a condition that was not evaluated, and 1 deleted:user: member, which is deleted, has no access while it is; the rings place none of them."
	if a.Outside == nil || a.Outside.Sentence != want {
		t.Errorf("%+v\nwant %q", a.Outside, want)
	}
	project := resourcesOf(t, edits(alone, bindingsOf(projectPolicy, binding("roles/storage.admin", testWeb), under("false", "user:(removed)"), binding(testImpersonor, "deleted:user:(removed)", "deleted:user:(removed)"))))[0].Answer(nil)
	want = "Outside workload identity federation, a role on this project, and on everything in it, may be held, under a condition that was not evaluated, by 1 user: member, and 2 deleted:user: members, which are deleted, hold none while they are; the rings place none of them."
	if project.Outside == nil || project.Outside.Sentence != want {
		t.Errorf("%+v\nwant %q", project.Outside, want)
	}
}

// Every other member of a binding that lets members act as the account, or
// may, is counted by kind outside federation and never placed: a service
// account and a domain by value, in byte order, and every other kind by
// count alone.
func TestEveryOtherMemberIsCountedByKindAndNeverPlaced(t *testing.T) {
	const trustDomain = "principal://example.global.org-111111111111.system.id.goog/resources/aiplatform/projects/123456789012/locations/us-central1/reasoningEngines/release"
	_, a := doorOf(t, edits(asCollected,
		bindingsOf(accountPolicy, binding(testImpersonor, "user:(removed)", "serviceAccount:z@other.iam.gserviceaccount.com", "serviceAccount:a@other.iam.gserviceaccount.com", "domain:example.com", trustDomain,
			"principal://example.global.org-111111111111.system.id.goog/resources/x/a%40b", "principalSet://iam.googleapis.com/locations/global/workforcePools/(removed)", "(removed)", "projectOwner:acme-prod", "group:(removed)")),
		bindingsOf(projectPolicy, binding("roles/owner", "user:(removed)", "serviceAccount:ops@acme-prod.iam.gserviceaccount.com")),
	), "")
	if len(a.Grants) != 0 || a.Outside == nil {
		t.Fatalf("%+v", a)
	}
	got := map[string]GCPOutsideMembers{}
	for _, m := range a.Outside.Members {
		got[m.By+" "+m.Kind] = m
	}
	for key, want := range map[string]GCPOutsideMembers{
		"opening-role serviceAccount:": {Count: 2, Values: []string{"serviceAccount:a@other.iam.gserviceaccount.com", "serviceAccount:z@other.iam.gserviceaccount.com"}},
		"opening-role domain:":         {Count: 1, Values: []string{"domain:example.com"}},
		"opening-role principalSet://": {Count: 1, Values: []string{}},
		"opening-role user:":           {Count: 1, Values: []string{}},
		"opening-role group:":          {Count: 1, Values: []string{}},
		"opening-role projectOwner:":   {Count: 1, Values: []string{}},
		"unread-role user:":            {Count: 1, Values: []string{}},
		"unread-role serviceAccount:":  {Count: 1, Values: []string{"serviceAccount:ops@acme-prod.iam.gserviceaccount.com"}},
		"unread-role group:":           {Count: 1, Values: []string{}},
	} {
		if m := got[key]; m.Count != want.Count || !slices.Equal(m.Values, want.Values) {
			t.Errorf("%s: %+v, want %+v", key, m, want)
		}
	}
	if len(got) != 9 {
		t.Errorf("%d kinds counted: %+v", len(got), a.Outside.Members)
	}
	if strings.Contains(a.Outside.Sentence, "a%40b") || strings.Contains(a.Outside.Sentence, "projectOwner:acme-prod") {
		t.Errorf("the sentence names a member it counts: %q", a.Outside.Sentence)
	}
	if !strings.HasPrefix(a.Outside.Sentence, "Outside workload identity federation, 1 domain: member (domain:example.com), ") || !strings.HasSuffix(a.Outside.Sentence, " may, by a role whose permissions were not read; the rings place none of them.") {
		t.Errorf("the members outside federation are said as %q", a.Outside.Sentence)
	}
}

// A service account whose own policy, the project, what stands above it,
// or a policy of these was not read is never one nobody gets in through:
// its headline says who cannot be known, and why, in the bundle's words,
// and its rings are written, the ring of anyone unknown.
func TestADoorNotReadWholeIsNeverNobody(t *testing.T) {
	refused := func(call, on string) map[string]any {
		return map[string]any{"call": call, "on": on, "code": json.Number("403"), "status": "PERMISSION_DENIED", "reason": "IAM_PERMISSION_DENIED", "domain": "", "service": "", "permission": "x.y.z", "why": ""}
	}
	for _, c := range []struct {
		name string
		edit func(map[string]any)
		says string
	}{
		{"its own policy refused", func(b map[string]any) {
			at(b, accountPolicy...).(map[string]any)["status"] = "refused"
			at(b, accountPolicy...).(map[string]any)["policy"] = nil
			b["refused"] = []any{refused(callServiceAccountPolicy, "110000000000000000001")}
		}, "its own allow policy was not read, as Google refused " + callServiceAccountPolicy + " with 403 PERMISSION_DENIED, IAM_PERMISSION_DENIED, x.y.z"},
		{"the project's policy refused", func(b map[string]any) {
			at(b, projectPolicy...).(map[string]any)["status"] = "refused"
			at(b, projectPolicy...).(map[string]any)["policy"] = nil
		}, "the allow policy of projects/acme-prod was not read, and the bundle does not say why"},
		{"the organisation's policy refused", func(b map[string]any) {
			at(b, organisationPolicy...).(map[string]any)["status"] = "refused"
			at(b, organisationPolicy...).(map[string]any)["policy"] = nil
			b["refused"] = []any{refused(callOrganizationPolicy, "organizations/111111111111")}
		}, "the allow policy of organizations/111111111111 was not read, as Google refused " + callOrganizationPolicy},
		{"what stands above in part", func(b map[string]any) {
			at(b, "ancestors").(map[string]any)["status"] = "partial"
			b["limits"] = []any{callFolder + " named more than 32 folders above the project"}
		}, `not everything above the project was read, as the collector says "` + callFolder + ` named more than 32 folders above the project"`},
		// a limit line makes what it names partial whatever the list's
		// status says, as a bundle written by hand can say read beside it
		{"a limit on what stands above beside a list said read", func(b map[string]any) {
			b["limits"] = append(b["limits"].([]any), callFolder+" named organizations/111111111111 above itself, so what stands above it is not read")
		}, `not everything above the project was read, as the collector says "` + callFolder + ` named organizations/111111111111 above itself, so what stands above it is not read"`},
		{"the pools in part", func(b map[string]any) { at(b, "pools").(map[string]any)["status"] = "partial" }, "the project's list of workload identity pools was not read whole, and the bundle does not say why"},
		{"the project refused", func(b map[string]any) {
			at(b, "project").(map[string]any)["status"] = "refused"
			at(b, "project").(map[string]any)["number"] = ""
			at(b, "project").(map[string]any)["parent"] = ""
			at(b, "ancestors").(map[string]any)["status"] = "refused"
			at(b, "ancestors").(map[string]any)["items"] = []any{}
			b["refused"] = []any{map[string]any{"call": callProject, "on": "", "code": json.Number("0"), "status": "", "reason": "", "domain": "", "service": "", "permission": "", "why": "the connection was refused"}}
		}, "Resource Manager did not answer for the project, so what stands above it was not read, as the collector did not read " + callProject + `: "the connection was refused"`},
	} {
		_, a := doorOf(t, edits(bindingsOf(accountPolicy), c.edit), "")
		want := "Who can act as this service account through workload identity federation is not known: " + c.says
		if !strings.HasPrefix(a.Headline.Sentence, want) || len(a.Rings) != 5 || a.Rings[ring.Anyone].State != ring.StateUnknown.String() || a.Bounds == nil {
			t.Errorf("%s:\n%q\nwant it to open\n%q\nrings %d", c.name, a.Headline.Sentence, want, len(a.Rings))
		}
		if strings.Contains(a.Headline.Sentence, "Nobody") {
			t.Errorf("%s: %q", c.name, a.Headline.Sentence)
		}
	}
}

// A service account read whole on which no binding that lets a member act
// as it names a pool's principal or anyone is one nobody gets in through
// that way, and its answer says nothing after the headline but the
// members outside federation.
func TestADoorReadWholeWithNoMemberIsNobody(t *testing.T) {
	_, a := doorOf(t, bindingsOf(accountPolicy), "")
	if a.Headline.Sentence != "Nobody can act as this service account through workload identity federation: no binding read whose role lets a member act as it names a workload identity pool's principal or anyone. Who can run code on a resource this service account is attached to, which acts as it, was not read." || a.Rings != nil || a.Bounds != nil || len(a.Grants) != 0 {
		t.Errorf("%+v", a)
	}
}

// A pool's state is named as a bound wherever it could narrow who gets in,
// a pool not active, disabled, or whose state was not read, and never
// narrows: the grants of a deleted pool are its providers' all the same.
// One such pool among those the members name is enough, wherever it stands
// among them.
func TestAPoolsStateIsABoundAndNeverANarrowing(t *testing.T) {
	_, active := doorOf(t, nil, "")
	if slices.Contains(boundIDs(active), poolStateBound) {
		t.Errorf("an active pool is a bound: %v", boundIDs(active))
	}
	for name, edit := range map[string]func(map[string]any){
		"deleted":                          func(b map[string]any) { at(b, "pools", "items", 0).(map[string]any)["state"] = "DELETED" },
		"disabled":                         func(b map[string]any) { at(b, "pools", "items", 0).(map[string]any)["disabled"] = true },
		"no state":                         func(b map[string]any) { delete(at(b, "pools", "items", 0).(map[string]any), "state") },
		"another pool":                     bindingsOf(accountPolicy, binding(testImpersonor, testOtherPool)),
		"another pool, then the pool held": bindingsOf(accountPolicy, binding(testImpersonor, testOtherPool, testSubject)),
	} {
		_, a := doorOf(t, edit, "")
		if got := boundIDs(a); !slices.Equal(got, []string{poolStateBound, denyPoliciesBound, accessBoundaryBound}) {
			t.Errorf("%s: bounds %v", name, got)
		}
		if !strings.HasPrefix(name, "another pool") && !slices.Equal(gcpPlacesOf(a), []string{"outsider unknown"}) {
			t.Errorf("%s: the grants land at %v, and the pool's own at %v", name, gcpPlacesOf(a), gcpPlacesOf(active))
		}
		if !strings.HasPrefix(a.Bounds.Sentence, "Each of these can narrow who can act as this service account through workload identity federation, and the answer reads none of them as narrowing it: whether a pool a member names is disabled or deleted, deny policies and Principal Access Boundary policies") {
			t.Errorf("%s: %q", name, a.Bounds.Sentence)
		}
	}
}

// A member is met with every provider of its pool, a soft-deleted one
// among them, each grant the parser's; and a member written twice, on two
// bindings, is two parts.
func TestAMemberIsMetWithEveryProviderOfItsPool(t *testing.T) {
	b, err := ReadGCPBundle(gcpCorpus(t)["05-soft-deleted-provider"])
	if err != nil {
		t.Fatal(err)
	}
	a := b.Doors[0].Answer(nil)
	if len(a.Grants) != 2 || a.Bindings[0].WorkloadIdentityPoolProvider == a.Bindings[1].WorkloadIdentityPoolProvider || a.Grants[0].Statement != 0 || a.Grants[1].Statement != 0 {
		t.Fatalf("%+v", a.Bindings)
	}
	_, twice := doorOf(t, bindingsOf(accountPolicy, binding(testImpersonor, testSubject), binding("roles/iam.serviceAccountTokenCreator", testSubject)), "")
	if len(twice.Document.Statements) != 2 || len(twice.Grants) != 2 {
		t.Errorf("%d parts and %d grants", len(twice.Document.Statements), len(twice.Grants))
	}
}

// Each part is located where the bundle writes it, each grant's issuer
// where its provider writes it, and each claim's written members are the
// bundle's: the bytes at a part's offset are the member, and a written
// member's line holds its name.
func TestADoorsPartsAreWhereTheBundleWritesThem(t *testing.T) {
	examined := 0
	for name, raw := range gcpCorpus(t) {
		b, err := ReadGCPBundle(raw)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(string(raw), "\n")
		for _, d := range b.Doors {
			a := d.Answer(nil)
			for _, s := range a.Document.Statements {
				if got := string(raw[s.Offset : s.Offset+s.Length]); got != quote(s.Sid) || digest(raw[s.Offset:s.Offset+s.Length]) != s.SHA256 {
					t.Errorf("%s: statement %d is %s, sid %q", name, s.Index, got, s.Sid)
				}
				examined++
			}
			for _, g := range a.Grants {
				var all []Written
				if g.IssuerWritten != nil {
					all = append(all, *g.IssuerWritten)
				}
				for _, term := range g.Terms {
					for _, c := range term {
						all = append(all, c.Written...)
					}
				}
				for _, w := range all {
					last := w.Member[strings.LastIndexAny(w.Member, ".]")+1:]
					if !strings.Contains(lines[w.Line-1], `"`+last+`"`) && !strings.HasSuffix(w.Member, "]") {
						t.Errorf("%s: line %d is %q, and the answer writes %s there", name, w.Line, lines[w.Line-1], w.Member)
					}
					if strings.HasSuffix(w.Member, "]") && !strings.Contains(lines[w.Line-1], g.Sid) {
						t.Errorf("%s: line %d is %q, and the answer writes the member there", name, w.Line, lines[w.Line-1])
					}
					examined++
				}
			}
		}
	}
	if examined < 30 {
		t.Errorf("%d places examined; too few", examined)
	}
}

// Every member an answer prints goes through the strip, not only those it
// keeps whole: a member the parser reads as a pool's principal, here one
// whose text a person's address replaces once it was read, as a parser
// reading a spelling the strip does not keep would leave it, is printed as
// the strip writes it, in the text, the JSON and what --explain prints,
// never as the address. So it is wherever the answer says the member: met
// with a provider of its pool; read as admitting everything, its pool one
// the bundle does not hold, in the grant's sentence and its anomaly; and
// in the sentence that says why no answer is given, where the parser binds
// it to none of its pool's providers.
func TestEveryMemberAnAnswerPrintsGoesThroughTheStrip(t *testing.T) {
	for _, c := range []struct {
		name  string
		edit  func(map[string]any)
		apart bool
	}{
		{"met with its provider", nil, false},
		{"of a pool the bundle does not hold", func(b map[string]any) { at(b, "pools").(map[string]any)["items"] = []any{} }, false},
		{"bound by the parser to none of its pool's providers", nil, true},
	} {
		b, err := ReadGCPBundle(gcpTestBundle(t, c.edit))
		if err != nil {
			t.Fatal(err)
		}
		d := b.Doors[0]
		k := slices.IndexFunc(d.own.members, func(m memberRead) bool { return m.Pool != "" })
		if k < 0 {
			t.Fatal("the account's own policy binds no pool's principal")
		}
		d.own.members[k].Text = "user:alice@example.com"
		if c.apart {
			elsewhere, err := gcp.ParseProvider([]byte(githubProvider("123456789012", "gitlab", "actions")))
			if err != nil {
				t.Fatal(err)
			}
			d.project.pools[0].providers[0].provider = elsewhere
		}
		a := d.Answer(nil)
		if (a.Error != "") != c.apart || !c.apart && len(a.Grants) == 0 {
			t.Fatalf("%s: %+v", c.name, a)
		}
		printed := a.Text(Options{}) + string(a.JSON()) + strings.Join(d.ExplainWays(a), "\n")
		if strings.Contains(printed, "alice@example.com") || !strings.Contains(printed, `"user:(removed)"`) {
			t.Errorf("%s: the member is printed as\n%s", c.name, printed)
		}
	}
}

// doorAnswers is every door's answer over the corpus and the doors these
// tests build, service accounts and resources, alone and with owners
// declared.
func doorAnswers(t *testing.T) []GCPAnswer {
	t.Helper()
	var out []GCPAnswer
	bundles := [][]byte{}
	for _, raw := range gcpCorpus(t) {
		bundles = append(bundles, raw)
	}
	for _, edit := range []func(map[string]any){
		bindingsOf(accountPolicy, binding(testImpersonor, "allUsers", testOtherPool, "serviceAccount:ci@other.iam.gserviceaccount.com", "user:(removed)")),
		edits(withRole("projects/acme-prod/roles/signer", "iam.serviceAccounts.signJwt"), bindingsOf(organisationPolicy, binding("projects/acme-prod/roles/signer", testWholePool, "domain:example.com"))),
		bindingsOf(projectPolicy, binding("roles/editor", testSubject)),
		// a condition with two alternatives on two claims, which the answer
		// says as two terms
		func(b map[string]any) {
			at(b, "pools", "items", 0, "providers", "items", 0).(map[string]any)["attributeCondition"] = "assertion.repository_owner_id == '123456' || assertion.repository == 'acme/infra'"
		},
		// a door of each kind of resource, none read whole: the project's
		// binds a role whose name hides its condition, the organisation's
		// a pool the bundle does not hold, and the bucket is known from
		// Cloud Asset's search alone; then the project's door read whole,
		// whose member's removal is proven
		edits(bindingsOf(projectPolicy, binding("roles/storage.admin", testSubject, "allUsers", "user:(removed)"), binding(testImpersonor+"_withcond_2b17cc25d2cd9e2c54d8", testWholePool)),
			bindingsOf(organisationPolicy, binding("roles/browser", testOtherPool, "domain:example.com")),
			func(b map[string]any) {
				at(b, "assets").(map[string]any)["items"] = []any{map[string]any{"resource": "//storage.googleapis.com/acme-artifacts", "assetType": "storage.googleapis.com/Bucket",
					"policy": map[string]any{"bindings": []any{map[string]any{"role": "roles/storage.objectViewer", "members": []any{testSubject}}}}}}
			}),
		bindingsOf(projectPolicy, binding("roles/storage.admin", testSubject)),
	} {
		bundles = append(bundles, gcpTestBundle(t, edit))
	}
	for _, raw := range bundles {
		b, err := ReadGCPBundle(raw)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range b.Doors {
			out = append(out, d.Answer(nil), d.Answer([]byte("github:acme\naws:210987654321\n")))
		}
		for _, d := range b.Resources {
			out = append(out, d.Answer(nil), d.Answer([]byte("github:acme\naws:210987654321\n")))
		}
	}
	return out
}

// A service account's answer is the bytes encoding/json writes of it, and
// the same answer every time it is given.
func TestADoorsAnswerIsWhatEncodingJSONWrites(t *testing.T) {
	for _, a := range doorAnswers(t) {
		want, err := json.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		if got := a.JSON(); !bytes.Equal(got, want) {
			t.Fatalf("the encoder wrote\n%s\nencoding/json writes\n%s", got, want)
		}
	}
	b, err := ReadGCPBundle(gcpTestBundle(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	first := b.Doors[0].Answer(nil).JSON()
	for range 5 {
		if again := b.Doors[0].Answer(nil).JSON(); !bytes.Equal(again, first) {
			t.Fatal("the answer differs from one reading to the next")
		}
	}
}

// doorOwnWords are the words the rendering of a door's answer composes,
// beside those every rendering does.
var doorOwnWords = []string{
	"read from a google cloud bundle as a service account's bindings",
	"read from a google cloud bundle as a project's bindings",
	"read from a google cloud bundle as a folder's bindings",
	"read from a google cloud bundle as an organization's bindings",
	"read from a google cloud bundle as a resource's bindings",
	"nothing in the provider narrows it",
	"bound to", "on", "through",
	"members", "member",
	"term",
}

// TestTheDoorRenderingSaysNothingOfItsOwn holds the rendering of every
// service account's answer to the rule the other renderings are held to:
// nothing in it but the answer's strings and the words declared, and none
// of another dialect's.
func TestTheDoorRenderingSaysNothingOfItsOwn(t *testing.T) {
	letters := regexp.MustCompile(`\p{L}+`)
	printed := map[string]bool{}
	examined := 0
	for _, a := range doorAnswers(t) {
		out := a.Text(Options{})
		for _, w := range doorOwnWords {
			printed[w] = printed[w] || strings.Contains(out, w)
		}
		if otherDialectsWords.MatchString(out) {
			t.Errorf("the rendering says %q", otherDialectsWords.FindString(out))
		}
		// The words declared go first among strings of one length: an
		// answer's " member" would otherwise take the head of the
		// rendering's "members".
		said := slices.DeleteFunc(slices.Concat(doorOwnWords, ownWords, withTheirControlsNamed(a.gcpStrings())), func(s string) bool { return s == "" })
		slices.SortStableFunc(said, func(x, y string) int { return len(y) - len(x) })
		residue := out
		for _, s := range said {
			residue = strings.ReplaceAll(residue, s, " ")
		}
		if left := letters.FindAllString(residue, -1); len(left) > 0 {
			t.Errorf("the rendering says %q, which is neither the answer's nor declared:\n%s", left, residue)
		}
		examined++
	}
	for _, w := range doorOwnWords {
		if !printed[w] {
			t.Errorf("declared here and printed by no rendering: %q", w)
		}
	}
	t.Logf("%d service accounts' renderings carry no word but the answer's and those declared", examined)
}

// A policy the parser does not read, as one whose binding names its role
// twice, is no answer for the doors that rest on it: a sentence in Error,
// naming the policy. The project's own policy, not read, may bind a
// pool's principal, so its door is answered, with the same sentence,
// rather than passed over.
func TestAPolicyTheParserDoesNotReadIsNoAnswer(t *testing.T) {
	raw := gcpTestBundle(t, nil)
	if !bytes.Contains(raw, []byte(`"role": "roles/owner"`)) {
		t.Fatal("the bundle binds no roles/owner")
	}
	raw = bytes.Replace(raw, []byte(`"role": "roles/owner"`), []byte(`"role": "roles/owner", "role": "roles/viewer"`), 1)
	b, err := ReadGCPBundle(raw)
	if err != nil {
		t.Fatal(err)
	}
	a := b.Doors[0].Answer(nil)
	if !strings.HasPrefix(a.Error, `the allow policy of "projects/acme-prod" was not read: IAM policy: `) || a.Document != nil || len(a.Grants) != 0 {
		t.Errorf("%+v", a)
	}
	if out := a.Text(Options{}); out != a.Error+"\n" {
		t.Errorf("the text is %q", out)
	}
	if len(b.Resources) != 1 || b.Resources[0].of != projectDoor || b.Resources[0].Answer(nil).Error != a.Error {
		t.Errorf("the project's door: %v", namesOf(b.Resources))
	}
}

// A member's pool is the bundle's pool where the two may be one: the same
// segments, or the project spelt by ID on one side and by number on the
// other where the bundle read both, or where projects.get was refused and
// only one is known; another pool ID, location or project is another
// pool, which admits everything.
func TestAMembersPoolIsTheBundlesWhereTheyMayBeOne(t *testing.T) {
	byID := "principal://iam.googleapis.com/projects/acme-prod/locations/global/workloadIdentityPools/github/subject/repo:acme/infra:ref:refs/heads/main"
	for _, c := range []struct {
		name, member string
		edit         func(map[string]any)
		held         bool
	}{
		{"the project by ID", byID, nil, true},
		{"the project by ID, projects.get refused", byID, func(b map[string]any) {
			at(b, "project").(map[string]any)["status"] = "refused"
			at(b, "project").(map[string]any)["id"] = ""
			at(b, "project").(map[string]any)["parent"] = ""
			at(b, "ancestors").(map[string]any)["status"] = "refused"
			at(b, "ancestors").(map[string]any)["items"] = []any{}
		}, true},
		{"another project's ID", strings.Replace(byID, "acme-prod", "acme-dev", 1), nil, false},
		{"another pool", strings.Replace(testSubject, "/github/", "/gitlab/", 1), nil, false},
		{"another location", strings.Replace(testSubject, "/global/", "/europe-west1/", 1), nil, false},
		{"a percent escape in the pool", strings.Replace(testSubject, "/github/", "/git%68ub/", 1), nil, true},
	} {
		edit := bindingsOf(accountPolicy, binding(testImpersonor, c.member))
		if c.edit != nil {
			edit = edits(c.edit, edit)
		}
		_, a := doorOf(t, edit, "")
		if len(a.Grants) != 1 {
			t.Errorf("%s: %d grants", c.name, len(a.Grants))
			continue
		}
		if held := a.Bindings[0].WorkloadIdentityPoolProvider != ""; held != c.held {
			t.Errorf("%s: %+v, %s", c.name, a.Bindings[0], a.Grants[0].Sentence)
		}
		// A member that spells the project by ID keeps its doubt under the
		// provider, whose name spells it by number, and the doubt gives
		// Google's rule as its reason.
		if g := a.Grants[0]; c.member == byID && (g.Exact || !slices.ContainsFunc(g.Notes, func(n Note) bool {
			return strings.Contains(n.Message, `Google says "You must use the project number, not the project ID, in the member identifier"`)
		})) {
			t.Errorf("%s: exact %v, %+v", c.name, g.Exact, g.Notes)
		}
	}
}

// A provider whose name spells the project by the ID of the project the
// bundle read, which Resource Manager answered with its number, is placed
// by that number, as Google names it: its default audience is derived, and
// a member naming the pool by the number is its member, with nothing in
// doubt; one naming it by the ID, as the provider's name does, is read as
// its member too, in doubt, giving Google's rule that a member uses the
// project's number. Where projects.get did not answer, or the number is not an int64
// of at least one, the provider is read as the document alone says, its
// audience unconstrained with the doubt stated, and the number is never
// guessed.
func TestAProviderNamedByProjectIDIsPlacedByTheBundlesNumber(t *testing.T) {
	const byIDPool = "projects/acme-prod/locations/global/workloadIdentityPools/github"
	byID := func(b map[string]any) {
		pool := at(b, "pools", "items", 0).(map[string]any)
		pool["name"] = byIDPool
		at(pool, "providers", "items", 0).(map[string]any)["name"] = byIDPool + "/providers/actions"
	}
	subjectByID := strings.Replace(testSubject, testPool, byIDPool, 1)
	placed := `the name spells the project by its ID, "acme-prod"; Google names a project by its number in a provider's full resource name and in the pool a member names, and the number given for that project, 123456789012, places the provider as "` + testPool + `/providers/actions"`
	audience := `("//iam.googleapis.com/` + testPool + `/providers/actions" | "https://iam.googleapis.com/` + testPool + `/providers/actions")`
	noted := func(g Grant, message string) bool {
		return slices.ContainsFunc(g.Notes, func(n Note) bool { return n.Message == message })
	}
	writtenAt := func(member string) func(Written) bool { return func(w Written) bool { return w.Member == member } }
	_, a := doorOf(t, edits(byID, bindingsOf(accountPolicy, binding(testImpersonor, testSubject, subjectByID))), "")
	if len(a.Grants) != 2 {
		t.Fatalf("%d grants", len(a.Grants))
	}
	for k, g := range a.Grants {
		// grant 1 is the member by number, grant 2 the member by ID
		inDoubt := slices.ContainsFunc(g.Notes, func(n Note) bool {
			return n.Kind == "caveat" && strings.Contains(n.Message, `by the project's ID, as the provider's name does`) && strings.Contains(n.Message, `Google says "You must use the project number, not the project ID, in the member identifier"`)
		})
		if g.Exact != (k == 0) || inDoubt != (k == 1) || g.Terms[0][0].Claim != "aud" || g.Terms[0][0].Rendered != audience || !noted(g, placed) {
			t.Errorf("grant %d: exact %v, %+v", k+1, g.Exact, g.Notes)
		}
		// The audience is spelt by the provider's name and the project's
		// number, and says both where the bundle writes them.
		if written := g.Terms[0][0].Written; !slices.ContainsFunc(written, writtenAt("project.number")) || !slices.ContainsFunc(written, writtenAt("pools.items[0].providers.items[0].name")) {
			t.Errorf("%s: aud is written at %+v", g.Sid, written)
		}
		if slices.ContainsFunc(g.Terms[0][1].Written, writtenAt("project.number")) {
			t.Errorf("%s: %s is written at the project's number: %+v", g.Sid, g.Terms[0][1].Claim, g.Terms[0][1].Written)
		}
	}
	// The project's number spells no audience a provider lists, nor that of
	// a provider whose name spells its number already.
	listed := func(b map[string]any) {
		oidc := at(b, "pools", "items", 0, "providers", "items", 0, "oidc").(map[string]any)
		oidc["allowedAudiences"] = []any{"https://example.com/acme"}
	}
	for name, edit := range map[string]func(map[string]any){"an audience listed": edits(byID, listed), "a name by number": nil} {
		_, d := doorOf(t, edit, "")
		if len(d.Grants) != 1 || d.Grants[0].Terms[0][0].Claim != "aud" || slices.ContainsFunc(d.Grants[0].Terms[0][0].Written, writtenAt("project.number")) {
			t.Errorf("%s: %+v", name, d.Grants)
		}
	}
	// A removal's proof reads the provider again from its bytes, the same
	// way, so the door read whole still proves one.
	_, alone := doorOf(t, byID, "")
	if fixes := fixesOf(alone); len(fixes) != 1 || !strings.HasPrefix(fixes[0], fixProven+" : Remove member 1") {
		t.Errorf("the removal: %q", fixes)
	}
	project := func(member string, value any) func(map[string]any) {
		return func(b map[string]any) { at(b, "project").(map[string]any)[member] = value }
	}
	refused := edits(project("status", "refused"), project("parent", ""), func(b map[string]any) {
		at(b, "ancestors").(map[string]any)["status"] = "refused"
		at(b, "ancestors").(map[string]any)["items"] = []any{}
	})
	for name, edit := range map[string]func(map[string]any){
		"projects.get refused": refused,
		"the number zero":      project("number", "0"),
		"a number past int64":  project("number", "99999999999999999999"),
	} {
		_, a := doorOf(t, edits(byID, edit, bindingsOf(accountPolicy, binding(testImpersonor, subjectByID))), "")
		if len(a.Grants) != 1 || a.Bindings[0].WorkloadIdentityPoolProvider == "" {
			t.Errorf("%s: %d grants, %+v", name, len(a.Grants), a.Bindings)
			continue
		}
		g := a.Grants[0]
		unplaced := `allowedAudiences is empty and name "` + byIDPool + `/providers/actions" is not of the form projects/<number>/locations/<location>/workloadIdentityPools/<pool>/providers/<provider>, so the audience Google requires cannot be derived and aud is read as unconstrained`
		if g.Exact || noted(g, placed) || !noted(g, unplaced) {
			t.Errorf("%s: %+v", name, g.Notes)
		}
	}
}

// A pool's providers are read whole only when the list was, every provider
// of it was read by the parser, and no refusal or limit names it: a limit
// line makes what it names partial whatever the status says.
func TestAPoolsProvidersAreWholeOnlyWhenNothingSaysOtherwise(t *testing.T) {
	providers := []any{"pools", "items", 0, "providers"}
	for name, edit := range map[string]func(map[string]any){
		"a limit naming them": func(b map[string]any) {
			b["limits"] = []any{callProviders + " for " + testPool + " answered the provider x more than once, so one of its answers is kept and the others are not"}
		},
		"a refusal naming them": func(b map[string]any) {
			b["refused"] = []any{map[string]any{"call": callProviders, "on": testPool, "code": json.Number("429"), "status": "RESOURCE_EXHAUSTED", "reason": "", "domain": "", "service": "", "permission": "", "why": ""}}
		},
		"one the parser does not read": func(b map[string]any) {
			list := at(b, providers...).(map[string]any)
			list["items"] = append(list["items"].([]any), map[string]any{"name": testPool + "/providers/labelled", "state": "ACTIVE"})
		},
	} {
		_, a := doorOf(t, edits(edit, bindingsOf(accountPolicy, binding(testImpersonor, testWholePool))), "")
		if len(a.Grants) != 1 || a.Bindings[0].WorkloadIdentityPoolProvider != "" || !strings.Contains(a.Headline.Sentence, "the providers of the pool "+testPool+" were not read whole") {
			t.Errorf("%s: %d grants, %q", name, len(a.Grants), a.Headline.Sentence)
		}
	}
}

// deletedPoolWhy is the collector's why for a deleted pool's providers,
// which Google answered 404 NOT_FOUND, as the collector writes it.
const deletedPoolWhy = "the pool is deleted, and Google lists no providers under a deleted pool, so this pool's providers are not read"

// A refusal Google answered that also carries the collector's why says
// both: Google's words, then the why, where the answer words what was not
// read. A deleted pool's providers are the one refusal the collector
// writes so; one with no why says Google's words alone.
func TestARefusalSaysItsWhyAfterGooglesWords(t *testing.T) {
	refused := func(why string) func(map[string]any) {
		return func(b map[string]any) {
			at(b, "pools", "items", 0).(map[string]any)["state"] = "DELETED"
			providers := at(b, "pools", "items", 0, "providers").(map[string]any)
			providers["status"], providers["items"] = "refused", []any{}
			b["refused"] = []any{map[string]any{"call": callProviders, "on": testPool, "code": json.Number("404"), "status": "NOT_FOUND", "reason": "", "domain": "", "service": "", "permission": "", "why": why}}
		}
	}
	lead := "the providers of the pool " + testPool + " were not read whole, as Google refused " + callProviders + " with 404 NOT_FOUND"
	for _, c := range []struct{ why, want string }{
		{deletedPoolWhy, lead + "; " + quote(deletedPoolWhy) + "."},
		{"", lead + "."},
	} {
		_, a := doorOf(t, edits(refused(c.why), bindingsOf(accountPolicy, binding(testImpersonor, testWholePool))), "")
		if !strings.HasSuffix(a.Headline.Sentence, c.want) || len(a.Grants) != 1 || a.Grants[0].Exact {
			t.Errorf("why %q: the headline says %q\nwant it to end %q", c.why, a.Headline.Sentence, c.want)
		}
		if got := plain(a.Headline.Spans); got != a.Headline.Sentence {
			t.Errorf("why %q: the spans say %q", c.why, got)
		}
	}
}

// A member the engine places in a pool whose providers the parser binds it
// to none of is no answer: the two readings disagree, and a member that
// vanished from the door would be silence. The pool is named quoted in
// ASCII, so that a terminal escape a bundle written by hand spells in its
// name is said and never acted on.
func TestAMemberTheTwoReadingsPlaceApartIsNoAnswer(t *testing.T) {
	const planted = "\x1b]0;owned\x07\u009b2J"
	for _, pool := range []string{testPool, testPool + planted} {
		b, err := ReadGCPBundle(gcpTestBundle(t, func(b map[string]any) {
			at(b, "pools", "items", 0).(map[string]any)["name"] = pool
			at(b, "pools", "items", 0, "providers", "items", 0).(map[string]any)["name"] = pool + "/providers/actions"
			bindingsOf(accountPolicy, binding(testImpersonor, "principal://iam.googleapis.com/"+pool+"/subject/repo:acme/infra:ref:refs/heads/main"))(b)
		}))
		if err != nil {
			t.Fatal(err)
		}
		held := &b.Doors[0].project.pools[0].providers[0]
		elsewhere, err := gcp.ParseProvider([]byte(githubProvider("123456789012", "gitlab", "actions")))
		if err != nil {
			t.Fatal(err)
		}
		held.provider = elsewhere
		a := b.Doors[0].Answer(nil)
		if !strings.Contains(a.Error, "names the pool "+strconv.QuoteToASCII(pool)+", and the parser binds it to none of that pool's providers") || len(a.Grants) != 0 {
			t.Errorf("%+q: %+v", pool, a)
		}
		if strings.ContainsFunc(a.Error, func(r rune) bool { return r < 0x20 || r >= 0x7f && r <= 0x9f }) {
			t.Errorf("%+q: the error holds a control character: %+q", pool, a.Error)
		}
	}
}

// A member on attribute.aws_role of a provider of AWS under Google's
// default mapping lets in the sessions of the role it names, exactly, with
// the reading stated on the grant, where the whole pool would otherwise be
// read as admitted; the account is the provider's, and the headline is not
// in doubt.
func TestAMemberOnGooglesDefaultAWSRoleLetsInItsSessions(t *testing.T) {
	b, err := ReadGCPBundle(gcpCaseBundle(t, "04-aws-default-mapping", nil))
	if err != nil {
		t.Fatal(err)
	}
	a := b.Doors[0].Answer(nil)
	if len(a.Grants) != 1 {
		t.Fatalf("%d grants", len(a.Grants))
	}
	g := a.Grants[0]
	terms := map[string]string{}
	for _, term := range g.Terms[0] {
		terms[term.Claim] = term.Rendered
	}
	if !g.Exact || terms["arn"] != `like:"arn:aws:sts::210987654321:assumed-role/deploy/*"` || terms["aws:principalaccount"] != `"210987654321"` || strings.Contains(a.Headline.Sentence, "not known") {
		t.Errorf("exact %v, %v, %q", g.Exact, terms, a.Headline.Sentence)
	}
	if len(g.Notes) != 1 || g.Notes[0].Anomaly != gcp.DefaultMapping || g.Notes[0].Claim != "arn" {
		t.Errorf("the notes: %+v", g.Notes)
	}
}

// A member met with a provider of AWS shows no token, and its caption says
// why, as an answer about the provider alone says it: what the provider
// takes is a signed request, not a token with a payload.
func TestAProviderOfAWSShowsNoTokenThroughAServiceAccount(t *testing.T) {
	b, err := ReadGCPBundle(gcpCorpus(t)["04-aws-default-mapping"])
	if err != nil {
		t.Fatal(err)
	}
	a := b.Doors[0].Answer(nil)
	if len(a.Grants) != 1 || a.Grants[0].Witness != "" || !strings.HasSuffix(a.Grants[0].Caption, " "+awsPayloadWords) {
		t.Errorf("%+v", a.Grants)
	}
}

// testCondition is a binding's condition, which the parser does not
// evaluate.
const testCondition = "request.time < timestamp('2027-01-01T00:00:00Z')"

// conditioned is a binding with the condition expression given.
func conditioned(b map[string]any, expression string) map[string]any {
	b["condition"] = map[string]any{"expression": expression}
	return b
}

// statesOf is the state of every population of every grant of an answer,
// in order.
func statesOf(a GCPAnswer) []string {
	var out []string
	for _, g := range a.Grants {
		for _, p := range g.Populations {
			out = append(out, p.State)
		}
	}
	return out
}

// A grant counted only because something it rests on was not read, its
// binding's role or the binding's condition, is never placed as certain:
// the member may not act as the account at all. Its placement and every
// population of it are unknown, and the ring and the headline say it
// could, where the same member on a binding read whole can.
func TestAGrantCountedByWhatWasNotReadIsNeverCertain(t *testing.T) {
	const withcond = testImpersonor + "_withcond_2b17cc25d2cd9e2c54d8"
	for _, c := range []struct {
		name string
		edit func(map[string]any)
		sure bool
	}{
		{"a binding read whole", bindingsOf(accountPolicy, binding(testImpersonor, testSubject)), true},
		{"a role whose permissions were not read", bindingsOf(accountPolicy, binding("roles/iam.serviceAccountTokenCreator", testSubject)), false},
		{"a role whose name hides its condition", edits(withRole(withcond, "iam.serviceAccounts.getAccessToken"), bindingsOf(accountPolicy, binding(withcond, testSubject))), false},
		{"a condition the parser does not evaluate", bindingsOf(accountPolicy, conditioned(binding(testImpersonor, testSubject), testCondition)), false},
	} {
		_, a := doorOf(t, c.edit, "")
		state, verb := ring.StateExact.String(), "can"
		if !c.sure {
			state, verb = ring.StateUnknown.String(), "could"
		}
		if got := gcpPlacesOf(a); !slices.Equal(got, []string{"outsider " + state}) {
			t.Errorf("%s: the grant lands at %v", c.name, got)
		}
		if got := statesOf(a); len(got) == 0 || slices.ContainsFunc(got, func(s string) bool { return s != state }) {
			t.Errorf("%s: the populations are %v", c.name, got)
		}
		if a.Rings[ring.Outsider].State != state || !strings.HasPrefix(a.Headline.Sentence, "A named outsider "+verb+" act as this service account") {
			t.Errorf("%s: the ring is %s, the headline %q", c.name, a.Rings[ring.Outsider].State, a.Headline.Sentence)
		}
	}
}

// poolNamed renames the test pool, and its one provider under it as
// provider, with the audience the provider accepts listed, so that the
// provider's name spells no audience in doubt.
func poolNamed(pool, provider string) func(map[string]any) {
	return func(b map[string]any) {
		at(b, "pools", "items", 0).(map[string]any)["name"] = pool
		p := at(b, "pools", "items", 0, "providers", "items", 0).(map[string]any)
		p["name"] = pool + "/providers/" + provider
		p["oidc"].(map[string]any)["allowedAudiences"] = []any{"https://example.com/acme"}
	}
}

// A grant whose binding the parser binds only on a reading that leaves
// undecided whether the binding applies at all may let nobody in, and is
// never placed as certain: its placement and every population of it are
// unknown, and the headline says could, as for a role not read. Each
// doubt of the kind Bind states is written out here as a bundle can hold
// it, rather than read from the parser, so that a doubt dropped there is
// not dropped from the test as well; each grant still states its own
// doubt. The one doubt no bundle can hold, a provider with no name of the
// form, whose name the reader refuses unless it is one of its pool's, is
// the parser's test's alone. A member whose binding is settled is placed
// as certain.
func TestAGrantWhoseBindingMayNotApplyIsNeverCertain(t *testing.T) {
	const withcond = testImpersonor + "_withcond_2b17cc25d2cd9e2c54d8"
	for _, c := range []struct {
		name, member string
		edit         func(map[string]any)
		says         string
	}{
		{"the project by ID, the provider by number", "principalSet://iam.googleapis.com/projects/acme-prod/locations/global/workloadIdentityPools/github/*", nil,
			"the project by ID in the member and by number in the provider"},
		{"the project by ID, the provider placed by the bundle's number", "principalSet://iam.googleapis.com/projects/acme-prod/locations/global/workloadIdentityPools/github/*",
			poolNamed("projects/acme-prod/locations/global/workloadIdentityPools/github", "actions"), "by the project's ID, as the provider's name does, and the provider is placed by the project's number"},
		// where projects.get did not answer, the number that would place the
		// provider is not known
		{"the project by number, the provider by ID and not placed", testWholePool, edits(poolNamed("projects/acme-prod/locations/global/workloadIdentityPools/github", "actions"), func(b map[string]any) {
			at(b, "project").(map[string]any)["status"] = "refused"
			at(b, "project").(map[string]any)["number"] = ""
			at(b, "project").(map[string]any)["parent"] = ""
			at(b, "ancestors").(map[string]any)["status"] = "refused"
			at(b, "ancestors").(map[string]any)["items"] = []any{}
		}), "whether they are the same project is not stated"},
		// a number that is not an int64 of at least one places nothing
		{"the project by ID, the provider by the same ID and not placed", "principalSet://iam.googleapis.com/projects/acme-prod/locations/global/workloadIdentityPools/github/*",
			edits(poolNamed("projects/acme-prod/locations/global/workloadIdentityPools/github", "actions"), func(b map[string]any) { at(b, "project").(map[string]any)["number"] = "0" }),
			"by the project's ID, as the provider's name does, and no number given places the provider"},
		{"a percent escape in the pool", "principalSet://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/git%68ub/*", nil,
			`which contains "%"; whether Google decodes percent escapes in a principal identifier is not documented, so whether it is the provider's pool`},
		{"a percent escape in the fixed text", "principalSet://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPool%73/github/*", nil,
			"holds a percent escape in the host iam.googleapis.com or the segments projects, locations and workloadIdentityPools"},
		{"the scheme in another case", "PrincipalSet://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/github/*", nil,
			"in another case than Google prints it"},
		{"the host in another case", "principalSet://IAM.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/github/*", nil,
			"in another case than Google prints it"},
		{"a percent escape in the selector's kind", "principal://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/github/%73ubject/repo:acme/infra:ref:refs/heads/main", nil,
			`the member selects from the pool by "%73ubject/repo:acme/infra:ref:refs/heads/main", which contains "%"`},
		{"a selector Google documents for no such pool", "principalSet://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/github/namespace/default", nil,
			"Google documents subject/VALUE under principal://"},
		{"no selector", "principalSet://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/github", nil,
			"the member names the pool and selects nothing from it"},
		{"a condition", "", bindingsOf(accountPolicy, conditioned(binding(testImpersonor, testWholePool), testCondition)), "the binding carries the condition"},
		{"a role whose name hides its condition", "", edits(withRole(withcond, "iam.serviceAccounts.getAccessToken"), bindingsOf(accountPolicy, binding(withcond, testWholePool))),
			"the name Google gives a role whose binding has a condition that a version 1 read leaves out"},
	} {
		edit := c.edit
		if c.member != "" {
			edit = edits(bindingsOf(accountPolicy, binding(testImpersonor, c.member)), func(b map[string]any) {
				if c.edit != nil {
					c.edit(b)
				}
			})
		}
		_, a := doorOf(t, edit, "")
		if len(a.Grants) != 1 || !slices.ContainsFunc(a.Grants[0].Notes, func(n Note) bool { return n.Kind == "caveat" && strings.Contains(n.Message, c.says) }) {
			t.Errorf("%s: the grant does not state its doubt: %+v", c.name, a.Grants)
			continue
		}
		if got := gcpPlacesOf(a); !slices.Equal(got, []string{"outsider unknown"}) {
			t.Errorf("%s: the grant lands at %v", c.name, got)
		}
		if got := statesOf(a); len(got) == 0 || slices.ContainsFunc(got, func(s string) bool { return s != ring.StateUnknown.String() }) {
			t.Errorf("%s: the populations are %v", c.name, got)
		}
		if !strings.HasPrefix(a.Headline.Sentence, "A named outsider could act as this service account through workload identity federation") {
			t.Errorf("%s: the headline is %q", c.name, a.Headline.Sentence)
		}
	}
	_, settled := doorOf(t, bindingsOf(accountPolicy, binding(testImpersonor, testWholePool)), "")
	if got := gcpPlacesOf(settled); !slices.Equal(got, []string{"outsider exact"}) || !strings.HasPrefix(settled.Headline.Sentence, "A named outsider can act as this service account") {
		t.Errorf("a member whose binding is settled lands at %v, the headline %q", got, settled.Headline.Sentence)
	}
}

// A binding's condition, which the parser does not evaluate, is stated on
// the grant of every member of the binding in the same words: by the
// parser on a member it bound, and by the door on a member that names
// anyone or whose pool's providers were not read, which no provider binds,
// where the bundle writes the condition. A condition longer than a
// sentence repeats is cut as the parser cuts it.
func TestABindingsConditionIsStatedOnEveryMembersGrant(t *testing.T) {
	for _, condition := range []string{testCondition, testCondition + " && '" + strings.Repeat("é", 150) + "' != ''"} {
		_, a := doorOf(t, bindingsOf(accountPolicy, conditioned(binding(testImpersonor, testSubject, "allUsers", testOtherPool), condition)), "")
		if len(a.Grants) != 3 {
			t.Fatalf("%d grants: %+v", len(a.Grants), a.Grants)
		}
		said := func(g Grant, kind string) []Note {
			var out []Note
			for _, n := range g.Notes {
				if n.Kind == kind && (n.Source == "bindings[0].condition" || n.Source == "serviceAccounts.items[0].policy.policy.bindings[0].condition") {
					out = append(out, n)
				}
			}
			return out
		}
		bound := said(a.Grants[0], "caveat")
		if len(bound) != 1 || !strings.HasPrefix(bound[0].Message, "the binding carries the condition ") {
			t.Fatalf("the parser's grant: %+v", a.Grants[0].Notes)
		}
		for _, g := range a.Grants[1:] {
			caveats, anomalies := said(g, "caveat"), said(g, "anomaly")
			if len(caveats) != 1 || caveats[0].Message != bound[0].Message || caveats[0].Source != "serviceAccounts.items[0].policy.policy.bindings[0].condition" {
				t.Errorf("%s: the caveats %+v, the parser's %q", g.Sid, caveats, bound[0].Message)
			}
			if len(anomalies) != 1 || anomalies[0].Anomaly != "unmodelled-construct" || anomalies[0].Construct != "condition" || anomalies[0].Message != bound[0].Message {
				t.Errorf("%s: the anomalies %+v", g.Sid, anomalies)
			}
			if g.Exact {
				t.Errorf("%s is exact under a condition not evaluated", g.Sid)
			}
		}
	}
	// a binding with no condition says none
	_, a := doorOf(t, bindingsOf(accountPolicy, binding(testImpersonor, "allUsers")), "")
	if len(a.Grants) != 1 || !a.Grants[0].Exact || len(a.Grants[0].Notes) != 0 {
		t.Errorf("a binding with no condition: %+v", a.Grants)
	}
}

// googleAccounts is the member that names anyone with a Google account,
// and googleAccountsSA what a service account's ring of anyone and its
// headline say of it alone.
const (
	googleAccounts   = "allAuthenticatedUsers"
	googleAccountsSA = "Anyone with a Google account (allAuthenticatedUsers) could act as this service account, outside workload identity federation."
)

// allAuthenticatedUsers is anyone with a Google account, and Google says it
// "Does not include identities that come from external identity providers
// (IdPs) through identity federation": it is placed with anyone, and the
// ring of anyone and the headline say it gets in outside workload identity
// federation, never through it, in the JSON's spans as in its sentences. A
// member that names anyone beside it keeps its own words in the ring, and
// the headline, which names the outermost reach once, keeps them too.
func TestAnyoneWithAGoogleAccountIsNeverSaidToComeThroughFederation(t *testing.T) {
	alone := edits(bindingsOf(projectPolicy), bindingsOf(organisationPolicy))
	_, a := doorOf(t, edits(alone, bindingsOf(accountPolicy, binding(testImpersonor, googleAccounts))), "")
	anyone := a.Rings[ring.Anyone]
	if a.Headline.Sentence != googleAccountsSA || anyone.Sentence != googleAccountsSA || plain(a.Headline.Spans) != a.Headline.Sentence || plain(anyone.Spans) != anyone.Sentence {
		t.Errorf("the headline %+v, the ring %+v", a.Headline, anyone)
	}
	if anyone.State != ring.StateUnknown.String() || !slices.Equal(anyone.GrantNumbers, []int{1}) || !slices.ContainsFunc(anyone.Spans, func(s Span) bool { return s.Text == googleAccounts && s.Mark == "code" }) {
		t.Errorf("the ring %+v", anyone)
	}
	_, both := doorOf(t, edits(alone, bindingsOf(accountPolicy, binding(testImpersonor, "allUsers", googleAccounts))), "")
	want := "Anyone could act as this service account through workload identity federation: a member names anyone, or a workload identity pool or a provider whose issuer was not read. " + googleAccountsSA
	if both.Rings[ring.Anyone].Sentence != want || plain(both.Rings[ring.Anyone].Spans) != want || both.Headline.Sentence != "Anyone could act as this service account through workload identity federation." {
		t.Errorf("beside allUsers: the ring %q, the headline %q", both.Rings[ring.Anyone].Sentence, both.Headline.Sentence)
	}
	// the door not read whole says who else can is not known after it
	_, unread := doorOf(t, edits(alone, bindingsOf(accountPolicy, binding("roles/iam.serviceAccountTokenCreator", googleAccounts))), "")
	if !strings.HasPrefix(unread.Headline.Sentence, strings.TrimSuffix(googleAccountsSA, ".")+"; who else can is not known, since the permissions of the role roles/iam.serviceAccountTokenCreator were not read") {
		t.Errorf("a door not read whole: %q", unread.Headline.Sentence)
	}
	got := resourcesOf(t, bindingsOf(projectPolicy, binding("roles/viewer", googleAccounts)))
	if len(got) != 1 {
		t.Fatalf("%v", namesOf(got))
	}
	project := got[0].Answer(nil)
	const held = "Anyone with a Google account (allAuthenticatedUsers) could hold a role on this project, and on everything in it, outside workload identity federation"
	if !strings.HasPrefix(project.Headline.Sentence, held) || project.Rings[ring.Anyone].Sentence != held+"." {
		t.Errorf("the project: the headline %q, the ring %q", project.Headline.Sentence, project.Rings[ring.Anyone].Sentence)
	}
}

// repositories binds roles/iam.workloadIdentityUser on the project to n
// repositories of the test pool, each a member its one provider meets in
// one grant, on every door of the project.
func repositories(n int) func(map[string]any) {
	members := make([]string, n)
	for i := range members {
		members[i] = "principalSet://iam.googleapis.com/" + testPool + "/attribute.repository/acme/repo" + strconv.Itoa(i)
	}
	return bindingsOf(projectPolicy, binding(testImpersonor, members...))
}

// A door whose answer would place more grants than the engine places for
// one door is not answered: its answer is a sentence in Error saying so
// and why, with no headline and no rings, never Nobody, and the text says
// the sentence; a door at the bound is answered. The bound holds on a
// service account's door and on a resource's alike.
func TestADoorPastItsGrantBoundIsNotAnswered(t *testing.T) {
	notAnswered := func(enter string) string {
		return "answering it would place more than " + strconv.Itoa(maxDoorGrants) + " grants, the most the engine places for one door, so who can " + enter + " is not answered"
	}
	for _, n := range []int{maxDoorGrants, maxDoorGrants + 1} {
		b, err := ReadGCPBundle(gcpTestBundle(t, edits(bindingsOf(accountPolicy), repositories(n))))
		if err != nil {
			t.Fatal(err)
		}
		if len(b.Resources) != 1 {
			t.Fatalf("%d members: %d resources", n, len(b.Resources))
		}
		for _, c := range []struct {
			a     GCPAnswer
			enter string
		}{
			{b.Doors[0].Answer(nil), "act as this service account through workload identity federation"},
			{b.Resources[0].Answer(nil), "hold a role on this project, and on everything in it, through workload identity federation"},
		} {
			a := c.a
			if n == maxDoorGrants {
				if a.Error != "" || len(a.Grants) != n {
					t.Errorf("%d members, at the bound: %d grants, error %q", n, len(a.Grants), a.Error)
				}
				continue
			}
			if a.Error != notAnswered(c.enter) || len(a.Grants) != 0 || a.Headline != nil || a.Rings != nil || !a.beyondABound {
				t.Errorf("%d members, past the bound: %d grants, error %q, headline %v", n, len(a.Grants), a.Error, a.Headline)
			}
			if out := a.Text(Options{}); out != a.Error+"\n" {
				t.Errorf("%d members, past the bound: the text is %q", n, out)
			}
		}
	}
}

// A role that lets a member act as no account today may let it make itself
// able to: by what a pool's provider accepts, by what a custom role holds,
// by an API key bound to the account. Each is read, in both spellings
// Google gives a permission, as one that may open the door, never one that
// leaves it exact.
func TestAPermissionThatChangesWhoCanActMayOpenTheDoor(t *testing.T) {
	const changing = "projects/acme-prod/roles/changing"
	for _, permission := range []string{
		"iam.workloadIdentityPools.create", "iam.workloadIdentityPools.update",
		"iam.workloadIdentityPoolProviders.create", "iam.workloadIdentityPoolProviders.update",
		"iam.roles.update", "iam.serviceAccountApiKeyBindings.create",
		"iam.workloadIdentityPools.setIamPolicy", "resourcemanager.projects.move",
		"deploymentmanager.deployments.create", "deploymentmanager.deployments.update",
		"resourcemanager.folders.move", "iam.workloadIdentityPools.undelete", "iam.workloadIdentityPoolProviders.undelete",
		"iam.roles.undelete", "iam.workloadIdentityPoolManagedIdentities.update", "iam.workforcePoolProviders.create",
		"deploymentmanager.deployments.setIamPolicy",
	} {
		for _, spelt := range []string{permission, strings.Replace(strings.Replace(strings.Replace(permission, "deploymentmanager.", "deploymentmanager.googleapis.com/", 1), "resourcemanager.", "cloudresourcemanager.googleapis.com/", 1), "iam.", "iam.googleapis.com/", 1)} {
			_, a := doorOf(t, edits(withRole(changing, "iam.roles.get", spelt), bindingsOf(accountPolicy), bindingsOf(organisationPolicy), bindingsOf(projectPolicy, binding(changing, testWeb, "user:(removed)"))), "")
			want := "A named outsider could act as this service account through workload identity federation; who else can is not known, since the role " + changing + " holds " + spelt + ", by which a member may make itself able to act as this service account, and what a member it binds does with it was not read."
			if a.Headline.Sentence != want {
				t.Errorf("%s: the headline is\n%q\nwant\n%q", spelt, a.Headline.Sentence, want)
				continue
			}
			if a.Grants[0].Exact || !slices.ContainsFunc(a.Grants[0].Notes, func(n Note) bool {
				return n.Kind == "caveat" && n.Source == "policy.policy.bindings[0].role" && strings.HasPrefix(n.Message, "the binding's role "+changing+" holds "+spelt+" and no permission that lets the member act as this service account itself")
			}) {
				t.Errorf("%s: the grant's notes %+v", spelt, a.Grants[0].Notes)
			}
			if a.Outside == nil || a.Outside.Sentence != "Outside workload identity federation, 1 user: member may, by a role that lets them change who can; the rings place none of them." || a.Outside.Members[0].By != "changing-role" {
				t.Errorf("%s: outside %+v", spelt, a.Outside)
			}
			if fix := a.Grants[0].Populations[0].Way.Fix; fix.Status != fixUnproven {
				t.Errorf("%s: the removal is %s", spelt, fix.Status)
			}
		}
	}
	// beside actAs, both are said
	_, both := doorOf(t, edits(withRole(changing, "iam.serviceAccounts.actAs", "iam.roles.update"), bindingsOf(accountPolicy), bindingsOf(organisationPolicy), bindingsOf(projectPolicy, binding(changing, testWeb))), "")
	if h := both.Headline.Sentence; !strings.Contains(h, "holds iam.serviceAccounts.actAs, which") || !strings.Contains(h, "holds iam.roles.update, by which") {
		t.Errorf("both: %q", h)
	}
	// a permission that opens the door opens it by the other spelling too
	_, opens := doorOf(t, edits(withRole(changing, "iam.googleapis.com/serviceAccounts.getAccessToken"), bindingsOf(accountPolicy, binding(changing, testSubject)), bindingsOf(organisationPolicy), bindingsOf(projectPolicy)), "")
	if !strings.HasPrefix(opens.Headline.Sentence, "A named outsider can act as this service account") {
		t.Errorf("the other spelling: %q", opens.Headline.Sentence)
	}
}

// A door nobody enters by a binding says what its answer does not read: an
// application on a resource uses the service account attached to it as its
// identity
// (https://docs.cloud.google.com/iam/docs/attach-service-accounts, "it uses
// the service account attached to the resource as its identity", read
// 2026-11-25), and who can run one there is in no policy the answer reads.
func TestADoorNobodyEntersSaysWhatRunsAsTheAccountIsNotRead(t *testing.T) {
	_, a := doorOf(t, edits(bindingsOf(accountPolicy), bindingsOf(organisationPolicy), bindingsOf(projectPolicy)), "")
	const want = "Nobody can act as this service account through workload identity federation: no binding read whose role lets a member act as it names a workload identity pool's principal or anyone. Who can run code on a resource this service account is attached to, which acts as it, was not read."
	if a.Headline.Sentence != want {
		t.Errorf("the headline is\n%q\nwant\n%q", a.Headline.Sentence, want)
	}
}

// A refusal or a limit of a call the bundle says was read is never passed
// over: which of the two holds is not known, so who can act as the account
// is not known, whatever the list or the role holds, however the refusal
// spells the call's case and what it was about; and the project, which may
// bind anyone, is a door. One about another account, role or folder says
// nothing of this door.
func TestARefusalBesideReadIsNeverNobody(t *testing.T) {
	const role = "projects/acme-prod/roles/closing"
	refusal := func(call, on string) func(map[string]any) {
		return func(b map[string]any) {
			b["refused"] = append(b["refused"].([]any), map[string]any{"call": call, "on": on, "code": 403, "status": "PERMISSION_DENIED", "reason": "", "domain": "", "service": "", "permission": "", "why": ""})
		}
	}
	limit := func(line string) func(map[string]any) {
		return func(b map[string]any) { b["limits"] = append(b["limits"].([]any), line) }
	}
	const closed = "nobody"
	for _, c := range []struct {
		name string
		edit func(map[string]any)
		want string // what the headline says of the thing refused, or closed
	}{
		{"nothing refused", edits(), closed},
		{"the project's policy", refusal(callProjectPolicy, ""), "the allow policy of projects/acme-prod was not read whole"},
		{"the project's policy, named", refusal(callProjectPolicy, "projects/acme-prod"), "the allow policy of projects/acme-prod was not read whole"},
		{"the project's policy, by its number", refusal(callProjectPolicy, "projects/123456789012"), "the allow policy of projects/acme-prod was not read whole"},
		{"the project's policy, in another case", refusal(strings.ToUpper(callProjectPolicy), ""), "the allow policy of projects/acme-prod was not read whole"},
		{"the organisation's policy", refusal(callOrganizationPolicy, "organizations/111111111111"), "the allow policy of organizations/111111111111 was not read whole"},
		{"the account's policy", refusal(callServiceAccountPolicy, "110000000000000000001"), "its own allow policy was not read whole"},
		{"the account's policy, by its email", refusal(callServiceAccountPolicy, "DEPLOY@acme-prod.iam.gserviceaccount.com"), "its own allow policy was not read whole"},
		{"the account's policy, by its name", refusal(callServiceAccountPolicy, "projects/acme-prod/serviceAccounts/deploy@acme-prod.iam.gserviceaccount.com"), "its own allow policy was not read whole"},
		{"another account's policy", refusal(callServiceAccountPolicy, "110000000000000000002"), closed},
		{"another folder's policy", refusal(callFolderPolicy, "folders/999"), closed},
		{"a role listed", refusal(callProjectRole, role), "the permissions of the role " + role + " were not read"},
		{"a role listed, in another case", refusal(callProjectRole, strings.ToUpper(role)), "the permissions of the role " + role + " were not read"},
		{"another role", refusal(callProjectRole, "projects/acme-prod/roles/other"), closed},
		{"a limit of the project's policy", limit(callProjectPolicy + " answered a page that was cut"), "the allow policy of projects/acme-prod was not read whole"},
		{"a limit of the account's policy", limit(callServiceAccountPolicy + " for 110000000000000000001 was cut"), "its own allow policy was not read whole"},
		{"a limit of every account's policy", limit(callServiceAccountPolicy + " was cut"), "its own allow policy was not read whole"},
		{"a limit of another account's policy", limit(callServiceAccountPolicy + " for 110000000000000000002 was cut"), closed},
		{"a limit of a role", limit(callProjectRole + " for " + role + " was cut"), "the permissions of the role " + role + " were not read"},
		{"a limit of a role, in another case", limit(strings.ToLower(callProjectRole) + " for " + role + " was cut"), "the permissions of the role " + role + " were not read"},
		{"a limit of the pools, in another case", limit(strings.ToUpper(callPools) + " answered a page that was cut"), "the project's list of workload identity pools was not read whole"},
		{"a limit of another role", limit(callProjectRole + " for projects/acme-prod/roles/other was cut"), closed},
	} {
		raw := gcpTestBundle(t, edits(withRole(role, "a.b.c"), bindingsOf(accountPolicy, binding(role, testWeb)), bindingsOf(projectPolicy), bindingsOf(organisationPolicy), c.edit))
		b, err := ReadGCPBundle(raw)
		if err != nil {
			t.Fatal(err)
		}
		h := b.Doors[0].Answer(nil).Headline.Sentence
		if c.want == closed && !strings.HasPrefix(h, "Nobody can act") || c.want != closed && (strings.HasPrefix(h, "Nobody") || !strings.Contains(h, c.want)) {
			t.Errorf("%s: the headline is %q", c.name, h)
		}
		isDoor := slices.ContainsFunc(b.Resources, func(r GCPResource) bool { return r.of == projectDoor })
		if isDoor != strings.Contains(c.want, "policy of projects/acme-prod") {
			t.Errorf("%s: the project is a door: %v", c.name, isDoor)
		}
		for _, r := range b.Resources {
			if h := r.Answer(nil).Headline.Sentence; !strings.Contains(h, "not known") || !strings.Contains(h, "was not read whole") {
				t.Errorf("%s: the door %s: %q", c.name, r.Name, h)
			}
		}
	}
	// a role refused and listed as opening the door is not certain to
	_, opened := doorOf(t, edits(withRole(role, "iam.serviceAccounts.signJwt"), bindingsOf(accountPolicy, binding(role, testWeb)), refusal(callProjectRole, role)), "")
	if !strings.HasPrefix(opened.Headline.Sentence, "A named outsider could act") {
		t.Errorf("an opening role refused: %q", opened.Headline.Sentence)
	}
}

// The collector asks for each role alone, and lists one that answered with
// all its permissions: a role it could not read is refused by its name and
// not listed, and the list then says partial. So a role listed in a list
// read in part is read whole, and one not listed is not known, never one
// that opens no door.
func TestAListOfRolesReadInPartHidesNoPermissionOfARoleItLists(t *testing.T) {
	const listed, unlisted = "projects/acme-prod/roles/listed", "projects/acme-prod/roles/unlisted"
	partly := func(b map[string]any) {
		at(b, "roles").(map[string]any)["status"] = "partial"
		b["refused"] = append(b["refused"].([]any), map[string]any{"call": callProjectRole, "on": unlisted, "code": 403, "status": "PERMISSION_DENIED", "reason": "", "domain": "", "service": "", "permission": "", "why": ""})
	}
	for _, c := range []struct {
		name, bound string
		permissions []string
		headline    string
	}{
		{"a listed role that opens nothing", listed, []string{"a.b.c"}, "Nobody can act"},
		{"a listed role that opens the door", listed, []string{"iam.serviceAccounts.signJwt"}, "A named outsider can act"},
		{"a role that is not listed", unlisted, []string{"a.b.c"}, "A named outsider could act"},
	} {
		_, a := doorOf(t, edits(withRole(listed, c.permissions...), bindingsOf(accountPolicy, binding(c.bound, testWeb)), bindingsOf(projectPolicy), bindingsOf(organisationPolicy), partly), "")
		if !strings.HasPrefix(a.Headline.Sentence, c.headline) {
			t.Errorf("%s: %q", c.name, a.Headline.Sentence)
		}
		if unread := strings.Contains(a.Headline.Sentence, "the permissions of the role "+unlisted+" were not read"); unread != (c.bound == unlisted) {
			t.Errorf("%s: the headline says the role was not read: %v: %q", c.name, unread, a.Headline.Sentence)
		}
	}
}

// A repository beside an owner is the user's by its owner, declared, and
// the sentence says each by its own phrase, as a role's does: the
// repository was never declared.
func TestARepositoryBesideAnOwnerIsSaidByItsOwnPhrase(t *testing.T) {
	const issuer = "https://token.actions.githubusercontent.com"
	owner := ring.Owner{Issuer: issuer, Namespace: ring.NamespaceGitHub, Scope: ring.ScopeOwner, Kind: ring.KindName, Value: "acme", Declared: true}
	repository := ring.Owner{Issuer: issuer, Namespace: ring.NamespaceGitHub, Scope: ring.ScopeRepository, Kind: ring.KindName, Value: "acme/web", Declared: true}
	r := rowOf(ring.Yours, []placed{grantAt(1, issuer, "GitHub Actions", ring.Yours, ring.StateExact, []ring.Owner{owner, repository}, ring.Pinned)})
	want := "github:acme, declared as yours, and repository acme/web, its owner declared, can " + serviceAccount.enter() + "."
	if got := plain(doorYoursWords(r, serviceAccount)); got != want {
		t.Errorf("a repository beside an owner is said\n%q, want\n%q", got, want)
	}
}

// Two repositories of one owner declared are the user's by its owner, not
// by their owners: the sentence names one owner where one declaration is
// behind them, and owners where two are.
func TestTwoRepositoriesOfOneOwnerAreSaidByItsOwner(t *testing.T) {
	const issuer = "https://token.actions.githubusercontent.com"
	facts, _ := factsOf(trust.Grant{Issuer: trust.IssuerRef(issuer)}, nil)
	repository := func(name string) ring.Owner {
		return ring.Owner{Issuer: issuer, Namespace: ring.NamespaceGitHub, Scope: ring.ScopeRepository, Kind: ring.KindName, Value: name, Declared: true, Recyclable: true}
	}
	for _, c := range []struct{ declared, other, want string }{
		{"github:acme", "acme/web", "its owner declared"},
		{"github:acme\ngithub:globex", "globex/x", "their owners declared"},
	} {
		g := grantAt(1, issuer, "GitHub Actions", ring.Yours, ring.StateExact, []ring.Owner{repository("acme/infra"), repository(c.other)}, ring.Pinned)
		g.facts, g.mine = facts, ownership{declared: ring.ReadDeclarations(c.declared).Owners}
		r := rowOf(ring.Yours, []placed{g})
		want := "Repository acme/infra and repository " + c.other + ", " + c.want + ", can " + serviceAccount.enter() + "."
		if got := plain(doorYoursWords(r, serviceAccount)); got != want {
			t.Errorf("declared %q: the repositories are said\n%q, want\n%q", c.declared, got, want)
		}
	}
}

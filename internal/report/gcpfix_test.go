//go:build !tinygo

package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/ring"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// The members of the test pool that select a repository of its one
// provider's owner, each pinned to that owner and the repository.
const (
	testWeb   = "principalSet://iam.googleapis.com/" + testPool + "/attribute.repository/acme/web"
	testInfra = "principalSet://iam.googleapis.com/" + testPool + "/attribute.repository/acme/infra"
)

// testNoneLeft is the headline of a service account read whole on which no
// binding names a pool's principal or anyone.
const testNoneLeft = "Nobody can act as this service account through workload identity federation: no binding read whose role lets a member act as it names a workload identity pool's principal or anyone. Who can run code on a resource this service account is attached to, which acts as it, was not read."

// fixesOf are the fixes of every way in of an answer, grant by grant, each
// as its status, its check and its sentence.
func fixesOf(a GCPAnswer) []string {
	var out []string
	for _, g := range a.Grants {
		for _, p := range g.Populations {
			out = append(out, p.Way.Fix.Status+" "+p.Way.Fix.Check+": "+p.Way.Fix.Sentence)
		}
	}
	return out
}

// projectChange is the sentence a proven removal on the project's own door
// ends on, where Step 4's issuedBefore is not true: IAM checks the
// project's policy at each request, so a federated token issued before the
// change no longer gets in once the change has propagated.
const projectChange = `IAM checks allow policies each time a principal tries to access the project, so once the change has propagated, which Google says takes "typically 2 minutes, potentially 7 minutes or longer", a federated token issued before it no longer holds the role through this member; a token minted with the role before then, such as a service account's access token, keeps working until it expires.`

// TestEveryProvenDoorFixSaysWhatWasIssuedBeforeItKeepsWorking: a proven fix
// to a door, an Entra credential's deletion and a Google Cloud member's
// removal from a service account's binding, ends on the sentence saying that
// what was issued before the change keeps working until it expires, as a
// last span of its own, so that the text and the JSON say it alike; a
// removal on a Google Cloud resource's door ends instead on when the change
// reaches a token already issued; a proven edit to an AWS trust policy, and
// the policy that replaces a whole one, end on their own words; and a fix
// not proven says neither.
func TestEveryProvenDoorFixSaysWhatWasIssuedBeforeItKeepsWorking(t *testing.T) {
	_, google := doorOf(t, nil, "")
	entra := answeredWhole([]byte(heldTwice), nil)
	b, err := ReadGCPBundle(gcpTestBundle(t, edits(bindingsOf(accountPolicy), bindingsOf(projectPolicy, binding(testImpersonor, testWeb)))))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Resources) != 1 || b.Resources[0].of != projectDoor {
		t.Fatalf("the project's door: %+v", b.Resources)
	}
	project := b.Resources[0].Answer(nil)
	replaced := fixOf(t, answerOf(t, AdmitsFor([]byte(partnerAlone), nil)), "arn:aws:iam::111122223333:root")
	proven := map[string]struct {
		fix  *Fix
		last string
	}{
		"an Entra deletion":                   {entra.Grants[2].Populations[0].Way.Fix, issuedBefore},
		"a Google Cloud service account door": {google.Grants[0].Populations[0].Way.Fix, issuedBefore},
		"a Google Cloud resource door":        {project.Grants[0].Populations[0].Way.Fix, projectChange},
	}
	for _, name := range slices.Sorted(maps.Keys(proven)) {
		f, want := proven[name].fix, proven[name].last
		if f.Status != fixProven || len(f.Spans) == 0 {
			t.Errorf("%s: %+v is not a proven fix", name, f)
			continue
		}
		if last := f.Spans[len(f.Spans)-1]; last != (Span{Text: " " + want}) || last.Mark != "" || !strings.HasSuffix(f.Sentence, "."+last.Text) || plain(f.Spans) != f.Sentence ||
			strings.Count(f.Sentence, want) != 1 {
			t.Errorf("%s: the fix says %q, ending on %+v", name, f.Sentence, f.Spans[len(f.Spans)-1])
		}
		if wantsIssued := want == issuedBefore; strings.Contains(f.Sentence, issuedBefore) != wantsIssued {
			t.Errorf("%s: the fix says %q, which holds the sentence of what was issued before: %t", name, f.Sentence, !wantsIssued)
		}
	}
	edited := fixOf(t, answerOf(t, AdmitsFor([]byte(partnerBesideEC2), []byte("aws:444455556666"))), "arn:aws:iam::111122223333:root")
	if edited.Status != fixProven || edited.Sentence != `In statement 2 ("Partner"), lines 10-15, remove "arn:aws:iam::111122223333:root" from Principal.AWS.` || plain(edited.Spans) != edited.Sentence {
		t.Errorf("the edit to a trust policy says %q", edited.Sentence)
	}
	if f := replaced; f.Status != fixProven || strings.Contains(f.Sentence, issuedBefore) || plain(f.Spans) != f.Sentence ||
		!strings.HasSuffix(f.Sentence, ` The role's "Revoke active sessions" ends those sessions now. Deleting the role instead also removes what its permissions allow.`) {
		t.Errorf("the replacement says %q", f.Sentence)
	}
	if f := entra.Grants[0].Populations[0].Way.Fix; f.Status != fixUnproven || strings.Contains(f.Sentence, issuedBefore) {
		t.Errorf("a fix not proven says %q", f.Sentence)
	}
}

// Removing a member from its binding is proven on a service account read
// whole, where the member lets in its owners alone and no member left lets
// them in: the fix names the member, the role and the account's policy,
// says what goes and the headline after it, and carries no edit.
func TestARemovalIsProvenOnADoorReadWhole(t *testing.T) {
	_, a := doorOf(t, nil, "")
	if len(a.Grants) != 1 || len(a.Grants[0].Populations) != 1 {
		t.Fatalf("%+v", a.Grants)
	}
	fix := a.Grants[0].Populations[0].Way.Fix
	want := `Remove member 1 ("` + testSubject + `"), line 122, from its binding of roles/iam.workloadIdentityUser in the allow policy of projects/acme-prod/serviceAccounts/deploy@acme-prod.iam.gserviceaccount.com. ` + issuedBefore
	if fix.Status != fixProven || fix.Check != "" || fix.Sentence != want || fix.Edit != nil {
		t.Errorf("the fix is %+v\nwant %q", fix, want)
	}
	if fix.ShutsOut == nil || !strings.HasPrefix(fix.ShutsOut.Sentence, "Grant 1 is taken out, and no grant left lets ") ||
		fix.After == nil || fix.After.Sentence != testNoneLeft {
		t.Errorf("what goes is %+v, and after it %+v", fix.ShutsOut, fix.After)
	}
	// a grant left that lands farther out than the member's, one that names
	// anyone, still lands where it did, each grant weighed against its own
	// place before the removal, and the removal is proven all the same
	_, beside := doorOf(t, bindingsOf(accountPolicy, binding(testImpersonor, testSubject, "allUsers")), "")
	if len(beside.Grants) != 2 || beside.Grants[0].Populations[0].Way.Fix.Status != fixProven || beside.Grants[0].Populations[0].Way.Fix.Sentence != want {
		t.Errorf("beside a member that names anyone, the fixes are %q", fixesOf(beside))
	}
}

// A proven removal's After is the door read again and said as its own
// answer says it: a grant left whose binding carries a condition the
// parser does not evaluate may let nobody in, so it is placed unknown, and
// its outsider could act as the account, never can, as the door's own
// headline says. Which removals are proven does not change.
func TestAfterARemovalAGrantLeftOnWhatWasNotReadIsNeverCertain(t *testing.T) {
	other := "principal://iam.googleapis.com/" + testPool + "/subject/repo:other/x:ref:refs/heads/main"
	_, a := doorOf(t, edits(
		func(b map[string]any) {
			delete(at(b, "pools", "items", 0, "providers", "items", 0).(map[string]any), "attributeCondition")
		},
		bindingsOf(accountPolicy, binding(testImpersonor, testSubject), conditioned(binding(testImpersonor, other), "request.time < timestamp('2020-01-01T00:00:00Z')")),
	), "github:acme")
	if len(a.Grants) != 2 || !strings.HasPrefix(a.Headline.Sentence, "A named outsider could act as this service account") {
		t.Fatalf("%d grants, the headline %q", len(a.Grants), a.Headline.Sentence)
	}
	fix := a.Grants[0].Populations[0].Way.Fix
	if fix.Status != fixProven || fix.After == nil {
		t.Fatalf("the removal of member 1 is %s %s: %q", fix.Status, fix.Check, fix.Sentence)
	}
	if fix.After.Sentence != "A named outsider could act as this service account through workload identity federation." || fix.After.Spans[0] != (Span{Text: "A named outsider", Mark: "unknown"}) {
		t.Errorf("after the removal: %q, %+v", fix.After.Sentence, fix.After.Spans)
	}
}

// anotherOwnersProvider adds a second provider to the test pool, the first
// with its condition naming another owner of the platform.
func anotherOwnersProvider(b map[string]any) {
	providers := at(b, "pools", "items", 0, "providers").(map[string]any)
	other := maps.Clone(providers["items"].([]any)[0].(map[string]any))
	other["name"] = testPool + "/providers/other"
	other["attributeCondition"] = "assertion.repository_owner_id == '654321'"
	providers["items"] = append(providers["items"].([]any), other)
}

// Each check a removal is proven by refuses it on its own: a door not read
// whole; a member that lets in a term of other owners, through its own
// provider or another of its pool; a member another binding still binds,
// under another role or the same; and a member Cloud Asset's search alone
// shows on a door whose own policy getIamPolicy read whole.
func TestEachCheckOfARemovalRefusesItAlone(t *testing.T) {
	asset := func(resource string, members ...string) func(map[string]any) {
		return searchResultOf(resource, "iam.googleapis.com/ServiceAccount", testImpersonor, members...)
	}
	const account = "//iam.googleapis.com/projects/acme-prod/serviceAccounts/"
	for _, c := range []struct {
		name  string
		edit  func(map[string]any)
		check string
		says  string
	}{
		{"the organisation's policy refused", func(b map[string]any) {
			at(b, organisationPolicy...).(map[string]any)["status"] = "refused"
			at(b, organisationPolicy...).(map[string]any)["policy"] = nil
		}, checkGrants, "No fix the engine can prove yet: not everything this service account's answer rests on was read whole, so what removing this member leaves is not known."},
		{"a term of other owners", func(b map[string]any) {
			at(b, "pools", "items", 0, "providers", "items", 0).(map[string]any)["attributeCondition"] = "assertion.repository_owner_id == '123456' || assertion.repository_owner_id == '654321'"
			bindingsOf(accountPolicy, binding(testImpersonor, testWeb))(b)
		}, checkPrincipal, `No fix the engine can prove yet: member 1 ("` + testWeb + `"), line 122, also lets in a term placed with other owners, or with none, so removing it would shut that out too.`},
		{"the member bound twice", edits(withRole("roles/iam.serviceAccountTokenCreator", "iam.serviceAccounts.signJwt"), bindingsOf(accountPolicy, binding(testImpersonor, testWeb), binding("roles/iam.serviceAccountTokenCreator", testWeb))),
			checkOwner, "No fix the engine can prove yet: grant 2 also lets github:@123456 and repository acme/web in by name, so removing this member does not shut them out."},
		{"a member the search alone shows", edits(bindingsOf(accountPolicy), asset(account+"110000000000000000001", testWeb)),
			checkGrants, "No fix the engine can prove yet: this member is in Cloud Asset's search result for this policy and not in the policy getIamPolicy read whole, so what removing it leaves is not known."},
		// a member written twice under one role, in two bindings or twice in
		// one, is two parts: removing one leaves the other
		{"the member bound twice under one role", bindingsOf(accountPolicy, binding(testImpersonor, testWeb), binding(testImpersonor, testWeb)),
			checkOwner, "No fix the engine can prove yet: grant 2 also lets github:@123456 and repository acme/web in by name, so removing this member does not shut them out."},
		{"the member written twice in one binding", bindingsOf(accountPolicy, binding(testImpersonor, testWeb, testWeb)),
			checkOwner, "No fix the engine can prove yet: grant 2 also lets github:@123456 and repository acme/web in by name, so removing this member does not shut them out."},
		// one owner still let in is enough to leave the removal unproven
		{"a member of one owner bound twice", edits(withRole("roles/iam.serviceAccountTokenCreator", "iam.serviceAccounts.signJwt"), bindingsOf(accountPolicy, binding(testImpersonor, testWholePool), binding("roles/iam.serviceAccountTokenCreator", testWholePool))),
			checkOwner, "No fix the engine can prove yet: grant 2 also lets github:@123456 in by name, so removing this member does not shut it out."},
		// a member met with two providers is one part of two grants, and its
		// removal takes both: the second's other owner would go too
		{"a member another provider lets other owners in through", edits(anotherOwnersProvider, bindingsOf(accountPolicy, binding(testImpersonor, testWholePool))),
			checkPrincipal, `No fix the engine can prove yet: member 1 ("` + testWholePool + `"), line 136, also lets in a term placed with other owners, or with none, so removing it would shut that out too.`},
	} {
		_, a := doorOf(t, c.edit, "")
		if len(a.Grants) == 0 {
			t.Errorf("%s: no grant: %+v", c.name, a)
			continue
		}
		fix := a.Grants[0].Populations[0].Way.Fix
		if fix.Status != fixUnproven || fix.Check != c.check || fix.Sentence != c.says || fix.After != nil || fix.ShutsOut != nil {
			t.Errorf("%s: the fix is %s %s %q\nwant %s %q", c.name, fix.Status, fix.Check, fix.Sentence, c.check, c.says)
		}
	}
	// the member the search shows beside the policy read is the policy's,
	// one part, and its removal is proven by the policy read
	_, both := doorOf(t, asset(account+"deploy@acme-prod.iam.gserviceaccount.com", testSubject), "")
	if len(both.Document.Statements) != 1 || both.Grants[0].Populations[0].Way.Fix.Status != fixProven {
		t.Errorf("a member the search and the policy read both write: %d parts, %v", len(both.Document.Statements), fixesOf(both))
	}
}

// A removal from the project's policy says that the policy applies to
// everything in the project, and how many doors of the bundle take the
// member: every service account whose door the role opens, and the
// project's own; one only the project's door takes says it touches that
// door alone.
func TestARemovalFromTheProjectsPolicySaysTheDoorsItTouches(t *testing.T) {
	b, err := ReadGCPBundle(gcpTestBundle(t, edits(bindingsOf(accountPolicy), bindingsOf(projectPolicy, binding(testImpersonor, testWeb)))))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Doors) != 1 || len(b.Resources) != 1 {
		t.Fatalf("%d service accounts and %d resources", len(b.Doors), len(b.Resources))
	}
	const touches = ", which applies to everything in the project, so the same change touches 2 doors of this bundle, this one among them."
	for _, c := range []struct {
		a    GCPAnswer
		last string
	}{{b.Doors[0].Answer(nil), issuedBefore}, {b.Resources[0].Answer(nil), projectChange}} {
		if fixes := fixesOf(c.a); len(fixes) != 1 || !strings.HasPrefix(fixes[0], "proven : Remove member 1 (") || !strings.HasSuffix(fixes[0], "from its binding of roles/iam.workloadIdentityUser in the allow policy of projects/acme-prod"+touches+" "+c.last) {
			t.Errorf("%q\nwant it to end %q", fixes, c.last)
		}
	}
	_, alone := doorOf(t, edits(withRole("roles/storage.admin", "storage.objects.get"), bindingsOf(projectPolicy, binding("roles/storage.admin", testWeb))), "")
	if len(alone.Grants) != 1 {
		t.Fatalf("the account's own member alone is its door: %+v", alone.Bindings)
	}
	b, err = ReadGCPBundle(gcpTestBundle(t, edits(withRole("roles/storage.admin", "storage.objects.get"), bindingsOf(projectPolicy, binding("roles/storage.admin", testWeb)))))
	if err != nil {
		t.Fatal(err)
	}
	if fixes := fixesOf(b.Resources[0].Answer(nil)); len(fixes) != 1 || !strings.HasSuffix(fixes[0], ", which applies to everything in the project; of this bundle's doors, the change touches this one alone. "+projectChange) {
		t.Errorf("a member the project's door alone takes: %q", fixes)
	}
}

// secondAccount adds a second service account to the bundle, reports@,
// whose own allow policy is the one given, as the bundle keeps it.
func secondAccount(policy map[string]any) func(map[string]any) {
	return func(b map[string]any) {
		accounts := at(b, "serviceAccounts").(map[string]any)
		accounts["items"] = append(accounts["items"].([]any), map[string]any{
			"name":        "projects/acme-prod/serviceAccounts/reports@acme-prod.iam.gserviceaccount.com",
			"email":       "reports@acme-prod.iam.gserviceaccount.com",
			"uniqueId":    "110000000000000000002",
			"disabled":    false,
			"displayName": "reports",
			"policy":      policy,
		})
	}
}

// A removal from the project's policy counts every door the project's
// policy applies to, a service account whose own policy the parser did
// not read among them: that door's answer is no answer, but the project's
// binding holds on it as on any account of the project, so the change
// touches it all the same.
func TestTheTouchCountCountsADoorWhosePolicyWasNotRead(t *testing.T) {
	unreadPolicy := map[string]any{"status": "read", "policy": map[string]any{"bindings": []any{map[string]any{"role": "roles/viewer", "members": []any{5}}}}}
	b, err := ReadGCPBundle(gcpTestBundle(t, edits(bindingsOf(accountPolicy), bindingsOf(projectPolicy, binding(testImpersonor, testWeb)), secondAccount(unreadPolicy))))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Doors) != 2 || len(b.Resources) != 1 {
		t.Fatalf("%d service accounts and %d resources", len(b.Doors), len(b.Resources))
	}
	if unread := b.Doors[1].Answer(nil); !strings.HasPrefix(unread.Error, `the allow policy of "projects/acme-prod/serviceAccounts/reports@acme-prod.iam.gserviceaccount.com" was not read: `) {
		t.Fatalf("reports@'s own policy is read: %q", unread.Error)
	}
	const touches = ", which applies to everything in the project, so the same change touches 3 doors of this bundle, this one among them."
	for _, a := range []GCPAnswer{b.Doors[0].Answer(nil), b.Resources[0].Answer(nil)} {
		if fixes := fixesOf(a); len(fixes) != 1 || !strings.HasPrefix(fixes[0], "proven : ") || !strings.Contains(fixes[0], touches) {
			t.Errorf("%q\nwant it to say %q", fixes, touches)
		}
	}
}

// A proof places every grant but the member's again, and past the bound
// on what one answer's fixes place, a fix says so: of 65 grants each
// pinned to an owner of its own, the subject of a branch of a repository
// of that owner, the first 63 are proven and the rest are not.
func TestARemovalPastTheBoundSaysSo(t *testing.T) {
	var members []string
	for i := range 65 {
		members = append(members, "principal://iam.googleapis.com/"+testPool+"/subject/repo:owner"+strconv.Itoa(i)+"/infra:ref:refs/heads/main")
	}
	unpinned := func(b map[string]any) {
		at(b, "pools", "items", 0, "providers", "items", 0).(map[string]any)["attributeCondition"] = "assertion.ref == 'refs/heads/main'"
	}
	_, a := doorOf(t, edits(unpinned, bindingsOf(accountPolicy, binding(testImpersonor, members...))), "")
	fixes := fixesOf(a)
	if len(fixes) != 65 {
		t.Fatalf("%d fixes", len(fixes))
	}
	for i, fix := range fixes {
		proven := strings.HasPrefix(fix, "proven ")
		bound := fix == "unproven bound: No fix the engine can prove yet: proving it would take the engine past the "+strconv.Itoa(maxMemberProofPlacements)+" grants it places again for one answer's fixes."
		if proven != (i < 63) || bound != (i >= 63) {
			t.Errorf("grant %d: %q", i+1, fix)
		}
	}
}

// Every grant met with a provider binds again from its bytes, its member's
// binding and its provider, to the grant it states, over every door of the
// corpus and of the doors these tests build; and a grant that would not is
// the first the proof names, its member's removal unproven.
func TestEveryGrantBindsAgainFromItsBytes(t *testing.T) {
	bound := 0
	for _, raw := range append(mapValues(gcpCorpus(t)), gcpTestBundle(t, bindingsOf(projectPolicy, binding(testImpersonor, testWeb, testInfra)))) {
		b, err := ReadGCPBundle(raw)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range b.Doors {
			r, err := d.read()
			if err != nil {
				continue
			}
			again, differs := r.eachAgain()
			if differs != 0 || len(again) != len(r.grants) {
				t.Errorf("%s: grant %d binds again to another grant", d.Email, differs)
			}
			for _, g := range r.grants {
				if g.kind == providerGrant {
					bound++
				}
			}
		}
	}
	if bound < 10 {
		t.Errorf("%d grants bound again", bound)
	}
	d, _ := doorOf(t, nil, "")
	r, err := d.read()
	if err != nil {
		t.Fatal(err)
	}
	r.grants[0].grant.Admits = eval.Everything()
	if _, differs := r.eachAgain(); differs != 1 {
		t.Fatalf("a grant other than its bytes state binds again to itself: %d", differs)
	}
	a := Answer{Document: r.document(), Grants: []Grant{{Populations: []Population{{}}}}}
	pop := ring.Population{Place: ring.Outsider, Owners: []ring.Owner{{Value: "acme"}}}
	placed := placeParts([]trust.Grant{r.grants[0].grant}, []int{1}, ring.Declarations{}, nil)
	fix := r.prove(0, pop, a.Document.Statements[0], placed, ring.Declarations{}, nil, 1)
	if fix.Check != checkGrants || fix.Sentence != "No fix the engine can prove yet: grant 1, bound again from its member's and its provider's bytes, states another grant than it does in this bundle, so what removing this member leaves is not known." {
		t.Errorf("%+v", fix)
	}
}

// mapValues are a map's values in the order of its keys.
func mapValues(m map[string][]byte) [][]byte {
	var out [][]byte
	for _, k := range slices.Sorted(maps.Keys(m)) {
		out = append(out, m[k])
	}
	return out
}

// No fix in an answer is proven but a member's removal: every proven fix
// opens on Remove and names a member, and none names a provider.
func TestOnlyAMembersRemovalIsProven(t *testing.T) {
	proven := 0
	for _, a := range doorAnswers(t) {
		for _, g := range a.Grants {
			for _, p := range g.Populations {
				if p.Way == nil || p.Way.Fix == nil {
					t.Fatalf("a way in has no fix: %+v", p)
				}
				f := p.Way.Fix
				if f.Status != fixProven {
					continue
				}
				proven++
				if !strings.HasPrefix(f.Sentence, "Remove member ") || strings.Contains(f.Sentence, "provider") || f.Edit != nil || f.ShutsOut == nil || f.After == nil {
					t.Errorf("a proven fix is %+v", f)
				}
			}
		}
	}
	if proven < 3 {
		t.Errorf("%d proven fixes examined", proven)
	}
}

// Removing a member whose role let it make a key, or write a policy, leaves
// the keys it made and the bindings it wrote, which the fix says; one whose
// role holds neither says nothing of them, and one whose role's permissions
// were not read says so only of a role that may hold them.
func TestARemovalSaysWhatTheRoleLetItsMemberLeaveBehind(t *testing.T) {
	const (
		keys     = " The role holds iam.serviceAccountKeys.create, so a key it was used to make stays after the change; which keys there are was not read."
		bindings = " so a binding it was used to write stays after the change; which bindings it wrote was not read."
		hmac     = " The role holds iam.serviceAccountKeys.create and storage.hmacKeys.create, so a key it was used to make stays after the change; which keys there are was not read."
		unread   = " The role's permissions were not read; where it holds iam.serviceAccountKeys.create, storage.hmacKeys.create or a setIamPolicy permission, the keys made and the bindings written with it stay after the change."
	)
	account := func(role string, permissions ...string) string {
		_, a := doorOf(t, edits(withRole(role, permissions...), bindingsOf(projectPolicy), bindingsOf(organisationPolicy), bindingsOf(accountPolicy, binding(role, testWeb))), "")
		f := a.Grants[0].Populations[0].Way.Fix
		if f.Status != fixProven {
			t.Fatalf("%s: %+v", role, f)
		}
		return f.Sentence
	}
	if s := account("roles/a", "iam.serviceAccountKeys.create"); !strings.HasSuffix(s, keys) {
		t.Errorf("keys: %q", s)
	}
	if s := account("roles/b", "resourcemanager.projects.setIamPolicy"); !strings.HasSuffix(s, " The role holds resourcemanager.projects.setIamPolicy,"+bindings) {
		t.Errorf("a project's policy: %q", s)
	}
	if s := account("roles/h", "storage.hmacKeys.create", "iam.serviceAccountKeys.create"); !strings.HasSuffix(s, hmac) {
		t.Errorf("HMAC keys: %q", s)
	}
	if s := account("roles/c", "iam.serviceAccounts.setIamPolicy", "iam.serviceAccountKeys.create"); !strings.HasSuffix(s, keys+" The role holds iam.serviceAccounts.setIamPolicy,"+bindings) {
		t.Errorf("both: %q", s)
	}
	if s := account("roles/d", "iam.serviceAccounts.getAccessToken"); strings.Contains(s, "stays after the change") {
		t.Errorf("neither: %q", s)
	}
	project := func(edit func(map[string]any), role string) string {
		f := resourcesOf(t, edits(edit, bindingsOf(accountPolicy), bindingsOf(organisationPolicy), bindingsOf(projectPolicy, binding(role, testWeb))))[0].Answer(nil).Grants[0].Populations[0].Way.Fix
		if f.Status != fixProven {
			t.Fatalf("%s: %+v", role, f)
		}
		return f.Sentence
	}
	if s := project(withRole("roles/a", "storage.buckets.setIamPolicy"), "roles/a"); !strings.HasSuffix(s, " The role holds storage.buckets.setIamPolicy,"+bindings) {
		t.Errorf("a resource's role: %q", s)
	}
	if s := project(func(map[string]any) {}, "roles/unlisted"); !strings.HasSuffix(s, unread) {
		t.Errorf("a resource's role not read: %q", s)
	}
}

// A provider whose tokens are verified against keys uploaded to it lets in
// whoever holds them, whatever its condition names: its owner declared
// answers nothing, the door is not said to let in nobody outside, no
// removal of its member is proven, and the member is named. A document of
// the provider alone says the same.
func TestAProviderOfUploadedKeysIsHeldByNobodyTheEngineCanName(t *testing.T) {
	for spelling, named := range map[string]string{"jwksJson": "oidc.jwksJson", "jwks_json": "oidc.jwksJson", "discoveryUri": "oidc.discoveryUri", "discovery_uri": "oidc.discoveryUri"} {
		var provider map[string]any
		_, a := doorOf(t, func(b map[string]any) {
			provider = at(b, "pools", "items", 0, "providers", "items", 0).(map[string]any)
			provider["oidc"].(map[string]any)[spelling] = "https://a.example"
		}, "github:@123456")
		raw, err := json.Marshal(provider)
		if err != nil {
			t.Fatal(err)
		}
		document := GCPAnswerFor(raw, []byte("github:@123456"))
		for name, answered := range map[string]GCPAnswer{"bundle": a, "document": document} {
			if answered.Error != "" || strings.HasPrefix(answered.Headline.Sentence, "Nothing outside") || len(answered.Grants) != 1 {
				t.Errorf("%s, %s: %d grants, %q %s", name, spelling, len(answered.Grants), answered.Headline.Sentence, answered.Error)
				continue
			}
			g := answered.Grants[0]
			if g.Exact || g.PlacementState != "unknown" || !slices.Equal(g.Placement, []string{"anyone"}) || g.Populations[0].Way.Fix.Status == fixProven {
				t.Errorf("%s, %s: exact %v, %v %s, the fix %s", name, spelling, g.Exact, g.Placement, g.PlacementState, g.Populations[0].Way.Fix.Status)
			}
			if told := fmt.Sprintf("%+v", g.Notes); !strings.Contains(told, named) {
				t.Errorf("%s, %s: no note names the member: %s", name, spelling, told)
			}
		}
	}
}

// readAgain is the bundle without the bytes of one member and one comma
// beside them.
func readAgain(t *testing.T, raw []byte, st Statement) GCPBundle {
	t.Helper()
	before, after := bytes.TrimRight(raw[:st.Offset], " \t\r\n"), bytes.TrimLeft(raw[st.Offset+st.Length:], " \t\r\n")
	if rest, ok := bytes.CutPrefix(after, []byte(",")); ok {
		after = rest
	} else {
		before = bytes.TrimSuffix(before, []byte(","))
	}
	b, err := ReadGCPBundle(slices.Concat(before, after))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// What a proven removal says comes after it is what the bundle read again
// without the member's bytes says of the door: over a seeded set of
// bundles of one or two pools, ten kinds of provider, members of each kind
// in the account's policy, the project's and the organisation's, some
// conditioned, beside members that name anyone. A resource that is no door
// any more without the member is said to be none.
func TestWhatComesAfterARemovalIsTheDoorReadAgain(t *testing.T) {
	const pools = "projects/123456789012/locations/global/workloadIdentityPools/"
	github := map[string]any{"oidc": map[string]any{"issuerUri": "https://token.actions.githubusercontent.com"}}
	condition := func(of map[string]any, expression string) map[string]any {
		out := maps.Clone(of)
		out["attributeCondition"] = expression
		return out
	}
	disabled := condition(github, "assertion.repository_owner_id == '123456'")
	disabled["disabled"] = true
	kinds := []map[string]any{
		github, disabled,
		condition(github, "assertion.repository_owner_id == '123456'"),
		condition(github, "assertion.repository_owner_id == '999'"),
		condition(github, "false"),
		{"aws": map[string]any{"accountId": "111122223333"}, "attributeMapping": map[string]any{"google.subject": "assertion.arn", "attribute.repository": "assertion.account"}},
		{"saml": map[string]any{"idpMetadataXml": "<x/>"}, "attributeMapping": map[string]any{"google.subject": "assertion.subject", "attribute.repository": "assertion.attributes['r'][0]"}},
		{"oidc": map[string]any{"issuerUri": "https://sts.windows.net/11111111-1111-1111-1111-111111111111/"}},
		condition(map[string]any{"oidc": map[string]any{"issuerUri": "https://gitlab.com"}}, "assertion.namespace_id == '77'"),
		{"oidc": map[string]any{"issuerUri": "https://idp.example.com"}},
	}
	anyOf := func(r *rand.Rand, all []string) string { return all[r.IntN(len(all))] }
	proven, none := 0, 0
	for seed := range uint64(400) {
		r := rand.New(rand.NewPCG(seed, 1))
		members := []string{"allUsers", "allAuthenticatedUsers", "principalSet://goog/public:all", "user:a"}
		var written []any
		for i := range 1 + r.IntN(2) {
			pool := pools + "p" + strconv.Itoa(i)
			var providers []any
			for j := range 1 + r.IntN(2) {
				p := map[string]any{"state": "ACTIVE", "attributeMapping": map[string]any{"google.subject": "assertion.sub", "attribute.repository": "assertion.repository", "attribute.repository_owner": "assertion.repository_owner"}}
				maps.Copy(p, kinds[r.IntN(len(kinds))])
				p["name"] = pool + "/providers/v" + strconv.Itoa(j)
				providers = append(providers, p)
			}
			written = append(written, map[string]any{"name": pool, "state": "ACTIVE", "mode": "FEDERATION_ONLY", "providers": map[string]any{"status": "read", "items": providers}})
			set := "principalSet://iam.googleapis.com/" + pool
			members = append(members, set+"/*", set+"/attribute.repository/acme/web", set+"/attribute.repository/acme/infra", set+"/attribute.repository_owner/acme", set+"/attribute.repository/111122223333",
				"principal://iam.googleapis.com/"+pool+"/subject/repo:acme/web:ref:refs/heads/main")
		}
		bindings := func(most int) []map[string]any {
			var out []map[string]any
			for range r.IntN(most + 1) {
				var bound []string
				for range 1 + r.IntN(3) {
					if m := anyOf(r, members); !slices.Contains(bound, m) {
						bound = append(bound, m)
					}
				}
				b := binding(anyOf(r, []string{testImpersonor, "roles/x.y"}), bound...)
				if r.IntN(4) == 0 {
					b = conditioned(b, "request.time < timestamp('2030-01-01T00:00:00Z')")
				}
				out = append(out, b)
			}
			return out
		}
		raw := gcpTestBundle(t, edits(
			withRole("roles/x.y", anyOf(r, []string{"a.b.c", "iam.serviceAccounts.signJwt", "iam.serviceAccounts.actAs", "iam.roles.update"})),
			func(b map[string]any) { at(b, "pools").(map[string]any)["items"] = written },
			bindingsOf(accountPolicy, bindings(2)...), bindingsOf(projectPolicy, bindings(1)...), bindingsOf(organisationPolicy, bindings(1)...)))
		owners := []byte(anyOf(r, []string{"", "github:@123456", "aws:111122223333", "issuer:https://idp.example.com"}))
		b, err := ReadGCPBundle(raw)
		if err != nil {
			t.Fatal(err)
		}
		check := func(name string, a GCPAnswer, again func(GCPBundle) (GCPAnswer, bool)) {
			for _, g := range a.Grants {
				for _, p := range g.Populations {
					fix := p.Way.Fix
					if fix.Status != fixProven {
						continue
					}
					proven++
					reread, door := again(readAgain(t, raw, a.Document.Statements[g.Statement]))
					if door {
						if fix.After.Sentence != reread.Headline.Sentence || jsonSpans(fix.After.Spans) != jsonSpans(reread.Headline.Spans) {
							t.Errorf("seed %d, %s, grant %d: after it\n%q\nread again\n%q", seed, name, g.Number, fix.After.Sentence, reread.Headline.Sentence)
						}
						continue
					}
					none++
					if !strings.HasSuffix(fix.After.Sentence, " own allow policy then names no workload identity pool's principal and no member that names anyone, so this bundle read again would hold no door for it.") ||
						strings.HasPrefix(fix.After.Sentence, "Nobody can hold") == slices.ContainsFunc(a.Grants, func(o Grant) bool { return o.Statement != g.Statement }) {
						t.Errorf("seed %d, %s, grant %d of %d, no door any more: after it\n%q, what goes %q", seed, name, g.Number, len(a.Grants), fix.After.Sentence, fix.ShutsOut.Sentence)
					}
				}
			}
		}
		for _, d := range b.Doors {
			check(d.Email, d.Answer(owners), func(b GCPBundle) (GCPAnswer, bool) { return b.Doors[0].Answer(owners), true })
		}
		for _, d := range b.Resources {
			check(d.Name, d.Answer(owners), func(b GCPBundle) (GCPAnswer, bool) {
				k := slices.IndexFunc(b.Resources, func(x GCPResource) bool { return x.Name == d.Name && x.Kind == d.Kind })
				if k < 0 {
					return GCPAnswer{}, false
				}
				return b.Resources[k].Answer(owners), true
			})
		}
	}
	if proven < 100 || none < 10 {
		t.Errorf("%d removals proven, %d of doors that are none without them", proven, none)
	}
}

// jsonSpans are spans as the JSON answer writes them.
func jsonSpans(s []Span) string {
	out, err := json.Marshal(s)
	if err != nil {
		panic(err)
	}
	return string(out)
}

// Cloud Asset's search and getIamPolicy are two reads of one policy, so a
// member both hold is one member, and what comes after its removal is the
// door read again with it in neither. A search that still holds it once
// the policy read does not is never taken as nobody: the door stays the
// member's, and no removal of it is proven, for the two reads disagree.
func TestASearchThatStillHoldsARemovedMemberIsNeverNobody(t *testing.T) {
	const (
		account = "//iam.googleapis.com/projects/acme-prod/serviceAccounts/deploy@acme-prod.iam.gserviceaccount.com"
		project = "//cloudresourcemanager.googleapis.com/projects/acme-prod"
	)
	none := edits(bindingsOf(accountPolicy), bindingsOf(projectPolicy), bindingsOf(organisationPolicy))
	for _, c := range []struct {
		name         string
		policy       []any
		search, role string
		door         func(GCPBundle) (GCPAnswer, bool)
	}{
		{"the account's policy", accountPolicy, account, testImpersonor, func(b GCPBundle) (GCPAnswer, bool) { return b.Doors[0].Answer(nil), true }},
		{"the project's policy", projectPolicy, project, "roles/viewer", func(b GCPBundle) (GCPAnswer, bool) {
			k := slices.IndexFunc(b.Resources, func(r GCPResource) bool { return r.of == projectDoor })
			if k < 0 {
				return GCPAnswer{}, false
			}
			return b.Resources[k].Answer(nil), true
		}},
	} {
		read := func(edit func(map[string]any)) (GCPAnswer, bool) {
			b, err := ReadGCPBundle(gcpTestBundle(t, edits(none, edit)))
			if err != nil {
				t.Fatal(err)
			}
			return c.door(b)
		}
		held := bindingsOf(c.policy, binding(c.role, testWeb))
		searched := searchResultOf(c.search, "", c.role, testWeb)
		before, ok := read(edits(held, searched))
		if !ok || len(before.Grants) != 1 {
			t.Fatalf("%s: %d grants, a door %v", c.name, len(before.Grants), ok)
		}
		fix := before.Grants[0].Populations[0].Way.Fix
		if fix.Status != fixProven || !strings.HasPrefix(fix.After.Sentence, "Nobody can ") {
			t.Fatalf("%s: %+v", c.name, fix)
		}
		if gone, door := read(edits()); door && gone.Headline.Sentence != fix.After.Sentence {
			t.Errorf("%s: after it %q, and with the member in neither read %q", c.name, fix.After.Sentence, gone.Headline.Sentence)
		}
		stale, ok := read(searched)
		if !ok || len(stale.Grants) != 1 || !strings.HasPrefix(stale.Headline.Sentence, "A named outsider can ") {
			t.Fatalf("%s: the search alone holds the member, a door %v: %q", c.name, ok, stale.Headline.Sentence)
		}
		left := stale.Grants[0].Populations[0].Way.Fix
		if left.Status == fixProven || left.Sentence != "No fix the engine can prove yet: this member is in Cloud Asset's search result for this policy and not in the policy getIamPolicy read whole, so what removing it leaves is not known." {
			t.Errorf("%s: the search alone holds the member: %+v", c.name, left)
		}
	}
}

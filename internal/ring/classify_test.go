package ring

import (
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// declare reads a declaration the test states, failing on any refusal.
func declare(t testing.TB, text string) []Declaration {
	t.Helper()
	d := ReadDeclarations(text)
	if d.Overrun != nil || len(d.Refused) != 0 {
		t.Fatalf("declaration %q: %+v %v", text, d.Overrun, d.Refused)
	}
	return d.Owners
}

func ownersText(owners []Owner) string {
	parts := make([]string, len(owners))
	for i, o := range owners {
		parts[i] = o.String()
	}
	return strings.Join(parts, "; ")
}

func like(pattern string) eval.StringSet { return eval.Glob(pattern) }

func either(sets ...eval.StringSet) eval.StringSet {
	out := sets[0]
	for _, s := range sets[1:] {
		out = out.Join(s)
	}
	return out
}

func both(sets ...eval.StringSet) eval.StringSet {
	out := sets[0]
	for _, s := range sets[1:] {
		out = out.Meet(s)
	}
	return out
}

// TestSubjectPins holds the pin rule to every form GitHub documents: a
// subject pins through the deepest owner part its literal prefix runs
// through, delimiter included, and pins nothing when the prefix stops
// short, a wildcard stands before the owner, the owner is empty or holds a
// character GitHub's names cannot, the subject is led by a literal that
// never pins or by one the census does not record, or any alternative of a
// union does not pin.
func TestSubjectPins(t *testing.T) {
	cases := []struct {
		name string
		sub  eval.StringSet
		want []Owner
	}{
		{"a branch of one repository", eval.Exact("repo:acme/infra:ref:refs/heads/main"), []Owner{githubName("acme")}},
		{"every repository of an owner", like("repo:acme/*"), []Owner{githubName("acme")}},
		{"a prefix that stops before the delimiter", like("repo:acme*"), nil},
		{"a wildcard between the owner and its delimiter", like("repo:acme*/*"), nil},
		{"the name closed and any id", like("repo:acme@*/*"), []Owner{githubName("acme")}},
		{"the name and the id", like("repo:acme@123456/*"), []Owner{githubID("123456", "acme")}},
		{"an id not closed", like("repo:acme@123*"), []Owner{githubName("acme")}},
		{"an id after a wildcard", like("repo:*@123456/*"), nil},
		{"a question mark in the owner", like("repo:acm?/*"), nil},
		{"a question mark closing the owner", like("repo:acme?*"), nil},
		{"the immutable form, exactly", eval.Exact("repo:acme@123456/infra@456789:ref:refs/heads/main"), []Owner{githubID("123456", "acme")}},
		{"led by the owner, exactly", eval.Exact("repository_owner:acme"), []Owner{githubName("acme")}},
		{"led by the owner", like("repository_owner:acme:*"), []Owner{githubName("acme")}},
		{"led by the owner id, exactly", eval.Exact("repository_owner_id:123456"), []Owner{githubID("123456", "")}},
		{"led by the owner id", like("repository_owner_id:123456:*"), []Owner{githubID("123456", "")}},
		{"an owner id not closed", like("repository_owner_id:123*"), nil},
		{"led by the repository id", like("repository_id:456789:*"), []Owner{githubRepositoryID("456789")}},
		{"a called workflow", like("job_workflow_ref:acme/deploy/.github/workflows/deploy.yml@*"), nil},
		{"a called workflow, exactly", eval.Exact("job_workflow_ref:acme/deploy/.github/workflows/deploy.yml@refs/heads/main"), nil},
		{"a custom property", like("repo_property_workspace_id:ws-*"), nil},
		{"a prefix a never-pin literal extends", like("repo_prop*"), nil},
		{"an empty owner", like("repo:/*"), nil},
		{"an empty owner, exactly", eval.Exact("repo:/infra:ref:refs/heads/main"), nil},
		{"a character GitHub's names cannot hold", like("repo:ac.me/*"), nil},
		{"a replacement character", like("repo:ac\ufffdme/*"), nil},
		{"a byte that is not UTF-8", eval.Exact("repo:ac\xffme/x"), nil},
		{"a subject that ends after the owner", eval.Exact("repo:acme"), []Owner{githubName("acme")}},
		{"an empty id after a closed name", like("repo:acme@/*"), []Owner{githubName("acme")}},
		{"a prefix inside the leading literal", like("rep*"), nil},
		{"a prefix that is the leading literal", like("repo:*"), nil},
		{"a literal the census does not record", eval.Exact("foo:acme/x"), nil},
		{"an owner key that does not lead", eval.Exact("environment:production%3Aeastus:repository_owner:octo-org"), nil},
		{"a recorded literal after another key", eval.Exact("user:acme/infra:repo:acme/infra"), nil},
		{"a character after the owner that is not its delimiter", eval.Exact("repository_owner:acme/x"), nil},
		{"a pattern no recorded form can match", like("repository:acme/*"), nil},
		{"a union of two owners", either(like("repo:acme/*"), like("repo:beta/*")), []Owner{githubName("acme"), githubName("beta")}},
		{"a union with one open member", either(like("repo:acme/*"), like("repo:acme*")), nil},
		{"a union with a called workflow", either(eval.Exact("repo:acme/x:ref:refs/heads/main"), like("job_workflow_ref:acme/*")), nil},
		{"an intersection one member pins", both(like("repo:acme/*"), like("repo:*/infra:*")), []Owner{githubName("acme")}},
		{"an intersection no member pins", both(like("repo:*"), like("*:ref:refs/heads/main")), nil},
		{"an intersection of two owners", both(like("repo:acme/*"), like("repo:beta/*")), []Owner{githubName("acme"), githubName("beta")}},
	}
	for _, c := range cases {
		p := Classify(grantOf(githubIssuer, eval.Term{"sub": c.sub}), githubFacts(), nil)
		wantPlace, wantBasis := Outsider, Pinned
		if c.want == nil {
			wantPlace, wantBasis = Platform, Unpinned
		}
		if !slices.Equal(p.Places, []Place{wantPlace}) || p.State != StateExact || ownersText(p.Owners) != ownersText(c.want) || p.Populations[0].Basis != wantBasis {
			t.Errorf("%s: sub %s placed %s (%v), want %s exact %s [%s]", c.name, c.sub, p, p.Populations[0].Basis, wantPlace, wantBasis, ownersText(c.want))
		}
	}
}

// TestTenancyClaimPins: a claim the census records as naming a tenant pins
// through a finite set of exact values, the whole value being the tenant;
// a pattern, a value no owner can have, a claim with no scope and a claim
// also recorded as naming none, by its name or by a name ending in *, pin
// nothing.
func TestTenancyClaimPins(t *testing.T) {
	unscoped := githubFacts()
	unscoped.Tenancy.Claims = append(unscoped.Tenancy.Claims, TenancyClaim{Claim: "workspace", Kind: KindID})
	contradicted := githubFacts()
	contradicted.Tenancy.Claims = append(contradicted.Tenancy.Claims, TenancyClaim{Claim: "actor_id", Scope: ScopeOwner, Kind: KindID})
	contradicted.Tenancy.NotTenancy = []trust.ClaimKey{"actor_id"}
	covered := githubFacts()
	covered.Tenancy.Claims = append(covered.Tenancy.Claims, TenancyClaim{Claim: "repo_property_team", Scope: ScopeOwner, Kind: KindName})
	covered.Tenancy.NotTenancy = []trust.ClaimKey{"repo_property_*"}
	noCharacters := githubFacts()
	noCharacters.Tenancy.OwnerCharacters = nil
	// no sentence says an enterprise's id never passes on, so it is
	// recyclable although it is an id
	enterprise := func(v string, k Kind) Owner {
		return Owner{Issuer: githubIssuer, Namespace: NamespaceGitHub, Scope: ScopeEnterprise, Kind: k, Value: v, Recyclable: true}
	}
	cases := []struct {
		name  string
		facts Facts
		term  eval.Term
		want  []Owner
	}{
		{"an owner by name", githubFacts(), eval.Term{"repository_owner": eval.Exact("acme")}, []Owner{githubName("acme")}},
		{"an owner by id", githubFacts(), eval.Term{"repository_owner_id": eval.Exact("123456")}, []Owner{githubID("123456", "")}},
		{"two owners", githubFacts(), eval.Term{"repository_owner": either(eval.Exact("acme"), eval.Exact("beta"))}, []Owner{githubName("acme"), githubName("beta")}},
		{"one owner pinned twice", githubFacts(), eval.Term{"repository_owner": eval.Exact("acme"), "sub": like("repo:acme/*")}, []Owner{githubName("acme")}},
		{"a repository by name", githubFacts(), eval.Term{"repository": eval.Exact("acme/infra")}, []Owner{{Issuer: githubIssuer, Namespace: NamespaceGitHub, Scope: ScopeRepository, Kind: KindName, Value: "acme/infra", Recyclable: true}}},
		{"a repository by id", githubFacts(), eval.Term{"repository_id": eval.Exact("456789")}, []Owner{githubRepositoryID("456789")}},
		// Census v0.2.0 records the enterprise's name as not naming a tenant,
		// unverified: a claim the census does not list pins nothing
		{"an enterprise by name", githubFacts(), eval.Term{"enterprise": eval.Exact("acme-ent")}, nil},
		{"an enterprise by id", githubFacts(), eval.Term{"enterprise_id": eval.Exact("42")}, []Owner{enterprise("42", KindID)}},
		{"an owner pattern", githubFacts(), eval.Term{"repository_owner": like("acme*")}, nil},
		{"an owner and a pattern", githubFacts(), eval.Term{"repository_owner": either(eval.Exact("acme"), like("acme-*"))}, nil},
		{"an intersection of patterns", githubFacts(), eval.Term{"repository_owner": both(like("acme*"), like("*me"))}, nil},
		{"an empty owner", githubFacts(), eval.Term{"repository_owner": eval.Exact("")}, nil},
		{"an empty repository", githubFacts(), eval.Term{"repository": eval.Exact("")}, nil},
		{"a character GitHub's names cannot hold", githubFacts(), eval.Term{"repository_owner": eval.Exact("ac.me")}, nil},
		{"any character, when none is verified", noCharacters, eval.Term{"repository_owner": eval.Exact("ac.me")}, []Owner{githubName("ac.me")}},
		{"a claim with no scope", unscoped, eval.Term{"workspace": eval.Exact("ws-1")}, nil},
		{"a claim also recorded as naming none", contradicted, eval.Term{"actor_id": eval.Exact("583231")}, nil},
		{"a claim every name beginning so is recorded as naming none", covered, eval.Term{"repo_property_team": eval.Exact("acme")}, nil},
		{"the person who started the run", githubFacts(), eval.Term{"actor_id": eval.Exact("583231")}, nil},
		{"a claim the census does not list", githubFacts(), eval.Term{"repository_visibility": eval.Exact("private")}, nil},
	}
	for _, c := range cases {
		p := Classify(grantOf(githubIssuer, c.term), c.facts, nil)
		want := Placement{Outcome: Placed, Places: []Place{Platform}, State: StateExact}
		if c.want != nil {
			want = Placement{Outcome: Placed, Places: []Place{Outsider}, State: StateExact, Owners: c.want}
		}
		if p.String() != want.String() {
			t.Errorf("%s: %v placed\n got  %s\n want %s", c.name, eval.NewAdmittedSet(c.term), p, want)
		}
	}
}

// TestASubjectPartIsRecyclableAsItsClaimIs: an owner a subject names is the
// value of the tenancy claim of its form's scope and its part's kind, as
// GitHub's repository_owner_id:123456: is repository_owner_id's, and it can
// pass to someone else unless the census records that the claim's value
// cannot, as an owner a claim names reads. A part that no claim of that
// scope and kind records, or that two do, is recyclable: which claim it is
// was not established.
func TestASubjectPartIsRecyclableAsItsClaimIs(t *testing.T) {
	recording := func(claim trust.ClaimKey, recyclable Established) Facts {
		f := githubFacts()
		for i, c := range f.Tenancy.Claims {
			if c.Claim == claim {
				f.Tenancy.Claims[i].Recyclable = recyclable
			}
		}
		return f
	}
	twoOwnerIDs := githubFacts()
	twoOwnerIDs.Tenancy.Claims = append(twoOwnerIDs.Tenancy.Claims, TenancyClaim{Claim: "owner_account_id", Scope: ScopeOwner, Kind: KindID, Recyclable: No})
	cases := []struct {
		name  string
		facts Facts
		sub   string
		want  bool
	}{
		{"an owner id the census calls immutable", githubFacts(), "repository_owner_id:123456:*", false},
		{"an owner id whose immutability is unverified", recording("repository_owner_id", Unverified), "repository_owner_id:123456:*", true},
		{"an owner id after its name, unverified", recording("repository_owner_id", Unverified), "repo:acme@123456/*", true},
		{"a repository id whose immutability is unverified", recording("repository_id", Unverified), "repository_id:456789:*", true},
		{"a repository id the census calls immutable", githubFacts(), "repository_id:456789:*", false},
		{"an owner name the census says passes on", githubFacts(), "repo:acme/*", true},
		{"an owner name a census calls immutable", recording("repository_owner", No), "repo:acme/*", false},
		{"an owner id two claims could be", twoOwnerIDs, "repository_owner_id:123456:*", true},
	}
	for _, c := range cases {
		p := Classify(grantOf(githubIssuer, eval.Term{"sub": like(c.sub)}), c.facts, nil)
		if len(p.Populations) != 1 || len(p.Populations[0].Owners) != 1 {
			t.Fatalf("%s: placed %s", c.name, p)
		}
		if got := p.Populations[0].Owners[0].Recyclable; got != c.want {
			t.Errorf("%s: %s recyclable %v, want %v", c.name, p.Populations[0].Owners[0], got, c.want)
		}
	}
}

// TestPinsAcrossClaims: a term is a conjunction, so any one claim that
// pins confines it, and declaring every owner of any one pin moves it to
// yours.
func TestPinsAcrossClaims(t *testing.T) {
	term := eval.Term{"sub": like("repo:acme/*"), "repository_owner_id": eval.Exact("123456")}
	cases := []struct {
		declared string
		want     string
	}{
		{"", Placement{Outcome: Placed, Places: []Place{Outsider}, State: StateExact, Owners: []Owner{githubName("acme"), githubID("123456", "")}}.String()},
		{"github:acme", Placement{Outcome: Placed, Places: []Place{Yours}, State: StateExact, Owners: []Owner{declaredAs(githubName("acme")), githubID("123456", "")}}.String()},
		{"github:@123456", Placement{Outcome: Placed, Places: []Place{Yours}, State: StateExact, Owners: []Owner{githubName("acme"), declaredAs(githubID("123456", ""))}}.String()},
		{"github:beta", Placement{Outcome: Placed, Places: []Place{Outsider}, State: StateExact, Owners: []Owner{githubName("acme"), githubID("123456", "")}}.String()},
	}
	for _, c := range cases {
		if got := Classify(grantOf(githubIssuer, term), githubFacts(), declare(t, c.declared)).String(); got != c.want {
			t.Errorf("declared %q:\n got  %s\n want %s", c.declared, got, c.want)
		}
	}
	// A union pin moves to yours only when every owner it names is declared.
	union := eval.Term{"sub": either(like("repo:acme/*"), like("repo:beta/*"))}
	if got := Classify(grantOf(githubIssuer, union), githubFacts(), declare(t, "github:acme")); got.Places[0] != Outsider {
		t.Errorf("a union of acme and beta with acme alone declared placed %s, want outsider", got)
	}
	if got := Classify(grantOf(githubIssuer, union), githubFacts(), declare(t, "github:beta")); got.Places[0] != Outsider {
		t.Errorf("a union of acme and beta with beta alone declared placed %s, want outsider", got)
	}
	if got := Classify(grantOf(githubIssuer, union), githubFacts(), declare(t, "github:acme\ngithub:beta")); got.Places[0] != Yours {
		t.Errorf("a union of acme and beta with both declared placed %s, want yours", got)
	}
}

// TestDistinctIsTheSortedSetOfOwners holds the merge sort written out for
// Owner to the standard library's: over lists with repeats, distinct keeps
// every owner once, in compareOwners' order, exactly as slices sorts and
// compacts them. The counts prove the lists repeated owners and were long
// enough for the merge to recurse.
func TestDistinctIsTheSortedSetOfOwners(t *testing.T) {
	genOwner := rapid.Custom(func(t *rapid.T) Owner {
		return Owner{
			Issuer:     rapid.SampledFrom([]trust.IssuerRef{githubIssuer, aws.AWSPrincipalIssuer}).Draw(t, "issuer"),
			Namespace:  rapid.SampledFrom([]Namespace{"", NamespaceGitHub, NamespaceAWS}).Draw(t, "namespace"),
			Scope:      Scope(rapid.IntRange(int(ScopeNone), int(ScopeProvider)).Draw(t, "scope")),
			Kind:       Kind(rapid.IntRange(int(KindName), int(KindID)).Draw(t, "kind")),
			Value:      rapid.SampledFrom([]string{"", "acm", "acme", "beta", "123456"}).Draw(t, "value"),
			Name:       rapid.SampledFrom([]string{"", "acme"}).Draw(t, "name"),
			Recyclable: rapid.Bool().Draw(t, "recyclable"),
			Declared:   rapid.Bool().Draw(t, "declared"),
		}
	})
	examined, repeated, long := 0, 0, 0
	enoughExamples(t, func(t *rapid.T) {
		pool := rapid.SliceOfN(genOwner, 1, 8).Draw(t, "pool")
		owners := rapid.SliceOfN(rapid.SampledFrom(pool), 0, 30).Draw(t, "owners")
		want := slices.Compact(slices.SortedFunc(slices.Values(owners), compareOwners))
		if got := distinct(slices.Clone(owners)); !slices.Equal(got, want) {
			t.Fatalf("distinct(%s)\n got  %s\n want %s", ownersText(owners), ownersText(got), ownersText(want))
		}
		examined++
		if len(want) < len(owners) {
			repeated++
		}
		if len(owners) >= 8 {
			long++
		}
	})
	if examined == 0 || repeated == 0 || long == 0 {
		t.Fatalf("examined=%d repeated=%d long=%d; every count must be positive", examined, repeated, long)
	}
	t.Logf("examined=%d repeated=%d long=%d", examined, repeated, long)
}

// TestDeclaredOwnersMatchAsTheirPlatformCompares: a declaration matches a
// pin of the same namespace, scope and kind; names compare exactly unless a
// vendor sentence says they are unique regardless of case; a name-and-id
// declaration matches either pin, an id-only one only an id pin, a
// name-only one only a name pin; a repository pinned by its name matches
// the owner its name leads with, declared by name; and an owner in no
// namespace is never matched.
func TestDeclaredOwnersMatchAsTheirPlatformCompares(t *testing.T) {
	ignoringCase := githubFacts()
	ignoringCase.Tenancy.NamesIgnoreCase = true
	elsewhere := githubFacts()
	elsewhere.Namespace = ""
	anotherPlatform := githubFacts()
	anotherPlatform.Namespace = "ghes"
	byName := eval.Term{"sub": like("repo:acme/*")}
	byID := eval.Term{"sub": like("repo:acme@123456/*")}
	repository := eval.Term{"repository": eval.Exact("acme/infra")}
	cases := []struct {
		name     string
		facts    Facts
		term     eval.Term
		declared string
		want     Place
	}{
		{"the name", githubFacts(), byName, "github:acme", Yours},
		{"the name in another case", githubFacts(), byName, "github:ACME", Outsider},
		{"the name in another case, case ignored by the platform", ignoringCase, byName, "github:ACME", Yours},
		{"name and id against a name pin", githubFacts(), byName, "github:acme@999", Yours},
		{"name and id against an id pin", githubFacts(), byID, "github:other@123456", Yours},
		{"an id against a name pin", githubFacts(), byName, "github:@123456", Outsider},
		{"a name against an id pin", githubFacts(), byID, "github:acme", Outsider},
		{"another id", githubFacts(), byID, "github:@1234567", Outsider},
		{"a look-alike name", githubFacts(), byName, "github:acme-evil", Outsider},
		{"a shorter name", githubFacts(), byName, "github:acm", Outsider},
		{"an issuer outside the namespace", elsewhere, byName, "github:acme", Outsider},
		{"an issuer in another namespace", anotherPlatform, byName, "github:acme", Outsider},
		{"an owner id against a repository id", githubFacts(), eval.Term{"repository_id": eval.Exact("456789")}, "github:@456789", Outsider},
		{"a repository", githubFacts(), repository, "github:acme", Yours},
		{"an account", githubFacts(), byName, "aws:111122223333", Outsider},
	}
	for _, c := range cases {
		p := Classify(grantOf(githubIssuer, c.term), c.facts, declare(t, c.declared))
		if !slices.Equal(p.Places, []Place{c.want}) {
			t.Errorf("%s: declared %q, placed %s, want %s", c.name, c.declared, p, c.want)
		}
		if declared := slices.ContainsFunc(p.Owners, func(o Owner) bool { return o.Declared }); declared != (c.want == Yours) {
			t.Errorf("%s: an owner is marked declared: %v, want %v", c.name, declared, c.want == Yours)
		}
	}
}

// TestANameDeclaredInAnotherCaseIsUnknownWhileTheCaseRuleIsUnverified: a
// pin to acme beside the declaration github:ACME places a named outsider,
// and the place is not exact while the census leaves unverified whether
// GitHub's names are unique regardless of case: ACME may be acme's own
// name or another owner's. A name that differs in more than letter case,
// or a rule the census settles either way, leaves no such doubt.
func TestANameDeclaredInAnotherCaseIsUnknownWhileTheCaseRuleIsUnverified(t *testing.T) {
	byName := eval.Term{"sub": eval.Exact("repo:acme/infra:ref:refs/heads/main")}
	for _, c := range []struct {
		name     string
		declared string
		state    State
	}{
		{"the name in another case", "github:ACME", StateUnknown},
		{"one letter in another case", "github:acMe", StateUnknown},
		{"another case beside another owner", "github:other\ngithub:Acme", StateUnknown},
		{"a look-alike name", "github:acme-evil", StateExact},
		{"no declaration", "", StateExact},
	} {
		p := Classify(grantOf(githubIssuer, byName), githubFacts(), declare(t, c.declared))
		if !slices.Equal(p.Places, []Place{Outsider}) || p.State != c.state {
			t.Errorf("%s: declared %q under an unverified case rule, placed %s %s, want outsider %s", c.name, c.declared, p, p.State, c.state)
		}
		if slices.ContainsFunc(p.Owners, func(o Owner) bool { return o.Declared }) {
			t.Errorf("%s: declared %q, an owner is marked declared", c.name, c.declared)
		}
	}
	// A rule the census settles leaves no doubt: names that compare exactly
	// keep the outsider exact, and names unique regardless of case declare.
	exactly, ignoringCase := githubFacts(), githubFacts()
	exactly.Tenancy.NamesCaseKnown = true
	ignoringCase.Tenancy.NamesCaseKnown, ignoringCase.Tenancy.NamesIgnoreCase = true, true
	for _, c := range []struct {
		name  string
		facts Facts
		place Place
	}{
		{"names that compare exactly", exactly, Outsider},
		{"names unique regardless of case", ignoringCase, Yours},
	} {
		p := Classify(grantOf(githubIssuer, byName), c.facts, declare(t, "github:ACME"))
		if !slices.Equal(p.Places, []Place{c.place}) || p.State != StateExact {
			t.Errorf("%s: declared github:ACME, placed %s %s, want %s exact", c.name, p, p.State, c.place)
		}
	}
}

// TestARepositoryOfAnOwnerDeclaredInAnotherCaseIsUnknownWhileTheCaseRuleIsUnverified:
// a pin to the repository acme/infra beside the declaration github:ACME
// places a named outsider, and the place is not exact while the census
// leaves unverified whether GitHub's names are unique regardless of case:
// the repository's owner, acme, may be ACME or another owner. The owner
// part is read by the census's form repo:<owner>/<repo>, so a repository
// whose owner differs in more than letter case stays where it was, and so
// does every repository under a rule the census settles either way. Where
// the census records no
// such form, no part of the name can be shown to be its owner's: any name
// declared in the namespace may be the owner in another case, the doubt
// holds, and the name is not split. The doubt moves exact to unknown and
// nothing else: the place stays the outsider, and no owner is declared.
func TestARepositoryOfAnOwnerDeclaredInAnotherCaseIsUnknownWhileTheCaseRuleIsUnverified(t *testing.T) {
	repository := func(name string) eval.Term { return eval.Term{"repository": eval.Exact(name)} }
	withSub := func(name string) eval.Term {
		return eval.Term{"repository": eval.Exact(name), "sub": eval.Exact("repo:" + name + ":ref:refs/heads/main")}
	}
	exactly, ignoringCase := githubFacts(), githubFacts()
	exactly.Tenancy.NamesCaseKnown = true
	ignoringCase.Tenancy.NamesCaseKnown, ignoringCase.Tenancy.NamesIgnoreCase = true, true
	formless := githubFacts()
	formless.Tenancy.SubjectForms = slices.DeleteFunc(slices.Clone(formless.Tenancy.SubjectForms), func(f SubjectForm) bool {
		return f.Lead == "repo:" && len(f.Parts) == 1
	})
	for _, c := range []struct {
		name     string
		facts    Facts
		term     eval.Term
		declared string
		state    State
	}{
		{"the owner in another case", githubFacts(), repository("acme/infra"), "github:ACME", StateUnknown},
		{"the owner in the other case", githubFacts(), repository("ACME/infra"), "github:acme", StateUnknown},
		{"one letter in another case", githubFacts(), repository("acme/infra"), "github:acMe", StateUnknown},
		{"another case beside another owner", githubFacts(), repository("acme/infra"), "github:other\ngithub:Acme", StateUnknown},
		{"the owner in another case, with sub", githubFacts(), withSub("acme/infra"), "github:ACME", StateUnknown},
		{"the owner in the other case, with sub", githubFacts(), withSub("ACME/infra"), "github:acme", StateUnknown},
		{"another owner", githubFacts(), repository("other/infra"), "github:ACME", StateExact},
		{"a repository named as the owner is", githubFacts(), repository("acmeinfra/acme"), "github:ACME", StateExact},
		{"no declaration", githubFacts(), repository("acme/infra"), "", StateExact},
		{"names that compare exactly", exactly, repository("acme/infra"), "github:ACME", StateExact},
		{"no repository form, another owner", formless, repository("other/infra"), "github:ACME", StateUnknown},
		{"no repository form, the owner in another case", formless, repository("acme/infra"), "github:ACME", StateUnknown},
		{"no repository form, the same case", formless, repository("acme/infra"), "github:acme", StateUnknown},
		{"no repository form, no declaration", formless, repository("other/infra"), "", StateExact},
		{"no repository form, a declaration of another namespace", formless, repository("other/infra"), "aws:111122223333", StateExact},
	} {
		p := Classify(grantOf(githubIssuer, c.term), c.facts, declare(t, c.declared))
		if !slices.Equal(p.Places, []Place{Outsider}) || p.State != c.state {
			t.Errorf("%s: declared %q, placed %s %s, want outsider %s", c.name, c.declared, p, p.State, c.state)
		}
		if slices.ContainsFunc(p.Owners, func(o Owner) bool { return o.Declared }) {
			t.Errorf("%s: declared %q, an owner is marked declared", c.name, c.declared)
		}
	}

	// A subject that pins the declared owner in the same case makes the
	// grant the user's, as it does without the repository beside it.
	if p := Classify(grantOf(githubIssuer, withSub("acme/infra")), githubFacts(), declare(t, "github:acme")); !slices.Equal(p.Places, []Place{Yours}) || p.State != StateExact {
		t.Errorf("the owner in the same case, with sub: declared github:acme, placed %s %s, want yours exact", p, p.State)
	}

	// With no form to read the owner part by, the name is not split: the
	// grant names the repository it pins and no owner beside it.
	p := Classify(grantOf(githubIssuer, repository("other/infra")), formless, declare(t, "github:ACME"))
	want := []Owner{{Issuer: githubIssuer, Namespace: NamespaceGitHub, Scope: ScopeRepository, Kind: KindName, Value: "other/infra", Recyclable: true}}
	if !slices.Equal(p.Owners, want) {
		t.Errorf("no repository form: declared github:ACME, owners %v, want %v", p.Owners, want)
	}
}

// TestARepositoryIsYoursWhereTheOwnerItsNameLeadsWithIsDeclared: a grant
// pinned by the repository claim alone, as GitHub's repository under
// StringEquals with no sub, is the user's where the owner part of the
// repository's name is an owner declared, as the same grant pinned by a
// subject is. The owner part is read by the census's form of a repository's
// name, repo:<owner>/<repo>, and compared by the census's case rule, the one
// a subject pin is compared by: exactly unless the census says names are
// unique regardless of case. A repository's name carries its owner's name
// and no id, so an owner declared by its id alone is not shown to hold it,
// nor shown not to: the outsider is unknown, under every case rule. An
// owner part that differs, acme-evil, or a declared name standing in the
// repository's place, evil/acme, names another owner; a pattern on the
// claim, with a wildcard in the owner part, is not read for an owner, and
// none of them is the user's. Where no form reads the owner part, nothing
// is shown to be the owner's, and the outsider stays unknown.
func TestARepositoryIsYoursWhereTheOwnerItsNameLeadsWithIsDeclared(t *testing.T) {
	repository := func(set eval.StringSet) eval.Term { return eval.Term{"repository": set} }
	exactly, ignoringCase := githubFacts(), githubFacts()
	exactly.Tenancy.NamesCaseKnown = true
	ignoringCase.Tenancy.NamesCaseKnown, ignoringCase.Tenancy.NamesIgnoreCase = true, true
	formless := githubFacts()
	formless.Tenancy.SubjectForms = slices.DeleteFunc(slices.Clone(formless.Tenancy.SubjectForms), func(f SubjectForm) bool {
		return f.Lead == "repo:" && len(f.Parts) == 1
	})
	for _, c := range []struct {
		name     string
		facts    Facts
		term     eval.Term
		declared string
		place    Place
		state    State
	}{
		{"the owner declared", githubFacts(), repository(eval.Exact("acme/infra")), "github:acme", Yours, StateExact},
		{"the owner declared with its id", githubFacts(), repository(eval.Exact("acme/infra")), "github:acme@123456", Yours, StateExact},
		{"the owner declared beside another", githubFacts(), repository(eval.Exact("acme/infra")), "github:beta\ngithub:acme", Yours, StateExact},
		{"names that compare exactly", exactly, repository(eval.Exact("acme/infra")), "github:acme", Yours, StateExact},
		{"names unique regardless of case", ignoringCase, repository(eval.Exact("acme/infra")), "github:ACME", Yours, StateExact},
		{"names unique regardless of case, the same case", ignoringCase, repository(eval.Exact("acme/infra")), "github:acme", Yours, StateExact},
		{"names unique regardless of case, the repository in another case", ignoringCase, repository(eval.Exact("ACME/infra")), "github:acme", Yours, StateExact},
		{"an id declaration", githubFacts(), repository(eval.Exact("acme/infra")), "github:@123456", Outsider, StateUnknown},
		{"an id declaration, names that compare exactly", exactly, repository(eval.Exact("acme/infra")), "github:@123456", Outsider, StateUnknown},
		{"an id declaration, names unique regardless of case", ignoringCase, repository(eval.Exact("acme/infra")), "github:@123456", Outsider, StateUnknown},
		{"an id declaration, no repository form", formless, repository(eval.Exact("acme/infra")), "github:@123456", Outsider, StateUnknown},
		{"an owner that only starts like it", githubFacts(), repository(eval.Exact("acme-evil/infra")), "github:acme", Outsider, StateExact},
		{"the declared name in the repository's place", githubFacts(), repository(eval.Exact("evil/acme")), "github:acme", Outsider, StateExact},
		{"no repository form, the same case", formless, repository(eval.Exact("acme/infra")), "github:acme", Outsider, StateUnknown},
	} {
		p := Classify(grantOf(githubIssuer, c.term), c.facts, declare(t, c.declared))
		if !slices.Equal(p.Places, []Place{c.place}) || p.State != c.state {
			t.Errorf("%s: declared %q, placed %s %s, want %s %s", c.name, c.declared, p, p.State, c.place, c.state)
		}
		if declared := slices.ContainsFunc(p.Owners, func(o Owner) bool { return o.Declared }); declared != (c.place == Yours) {
			t.Errorf("%s: declared %q, an owner marked declared: %v, want %v", c.name, c.declared, declared, c.place == Yours)
		}
	}

	// A wildcard in the owner part is not read for an owner: the grant is
	// the user's under no reading, and no owner is marked declared.
	for _, pattern := range []string{"*/infra", "ac*/infra", "acme*/infra", "a?me/infra"} {
		p := Classify(grantOf(githubIssuer, repository(eval.Glob(pattern))), githubFacts(), declare(t, "github:acme"))
		if slices.Contains(p.Places, Yours) || p.State == StateExact || slices.ContainsFunc(p.Owners, func(o Owner) bool { return o.Declared }) {
			t.Errorf("StringLike %q: declared github:acme, placed %s %s", pattern, p, p.State)
		}
	}

	// The report asks the same rule which declarations a pinned owner
	// matches: the repository's owner declared names it, by its owner part.
	acme := Owner{Issuer: githubIssuer, Namespace: NamespaceGitHub, Scope: ScopeRepository, Kind: KindName, Value: "acme/infra", Recyclable: true}
	for text, want := range map[string]bool{"github:acme": true, "github:acme@123456": true, "github:ACME": false, "github:@123456": false, "github:acme-evil": false, "aws:111122223333": false} {
		if got := declare(t, text)[0].Names(acme, githubFacts()); got != want {
			t.Errorf("%s names the repository acme/infra: %v, want %v", text, got, want)
		}
	}
}

// TestARepositoryOfAnotherOwnersIDIsNotYours: a declaration that names an
// owner by its name and its id says which owner the name is. A grant
// pinned to a repository by its name and, beside it, to an owner's id that
// differs from the one declared admits only tokens of that other owner,
// whatever the repository's name leads with: the repository pin is not
// the declared owner's, and the grant stays a named outsider, exact, as it
// was before a repository was read by its owner part, and so does a
// pattern or a set of ids that holds no id the one declared. An owner id
// that is the one declared, or a declaration that names no id, leaves the
// repository the declared owner's. A pattern or a set of ids that may hold
// the declared id and others, or a constraint on the owner id not read,
// leaves the repository in doubt: a named outsider, unknown, never yours. A subject pin still matches on the
// name alone, beside an owner id that differs: that is not settled here.
func TestARepositoryOfAnotherOwnersIDIsNotYours(t *testing.T) {
	for _, c := range []struct {
		name     string
		term     eval.Term
		declared string
		place    Place
		state    State
	}{
		{"another owner's id", eval.Term{"repository": eval.Exact("acme/infra"), "repository_owner_id": eval.Exact("999")}, "github:acme@123456", Outsider, StateExact},
		{"another owner's id, beside the declared one's", eval.Term{"repository": eval.Exact("acme/infra"), "repository_owner_id": eval.Exact("999")}, "github:acme@123456\ngithub:beta", Outsider, StateExact},
		{"the declared owner's id", eval.Term{"repository": eval.Exact("acme/infra"), "repository_owner_id": eval.Exact("123456")}, "github:acme@123456", Yours, StateExact},
		{"no id declared", eval.Term{"repository": eval.Exact("acme/infra"), "repository_owner_id": eval.Exact("999")}, "github:acme", Yours, StateExact},
		{"a pattern admitting no id declared", eval.Term{"repository": eval.Exact("acme/infra"), "repository_owner_id": like("9*")}, "github:acme@123456", Outsider, StateExact},
		{"a pattern admitting the declared id and others", eval.Term{"repository": eval.Exact("acme/infra"), "repository_owner_id": like("12345?")}, "github:acme@123456", Outsider, StateUnknown},
		{"two ids, one the declared one", eval.Term{"repository": eval.Exact("acme/infra"), "repository_owner_id": either(eval.Exact("123456"), eval.Exact("999"))}, "github:acme@123456", Outsider, StateUnknown},
		{"an owner id not read", eval.Term{"repository": eval.Exact("acme/infra"), "repository_owner_id": eval.Unknown("not read")}, "github:acme@123456", Outsider, StateUnknown},
	} {
		p := Classify(grantOf(githubIssuer, c.term), githubFacts(), declare(t, c.declared))
		if !slices.Equal(p.Places, []Place{c.place}) || p.State != c.state {
			t.Errorf("%s: declared %q, placed %s %s, want %s %s", c.name, c.declared, p, p.State, c.place, c.state)
		}
		repository := slices.IndexFunc(p.Owners, func(o Owner) bool { return o.Scope == ScopeRepository })
		if repository < 0 || p.Owners[repository].Declared != (c.place == Yours) {
			t.Errorf("%s: declared %q, the repository among %v marked declared, want %v", c.name, c.declared, p.Owners, c.place == Yours)
		}
	}
	unread := grantOf(githubIssuer, eval.Term{"repository": eval.Exact("acme/infra")})
	unread.Admits = unread.Admits.WithCaveat(eval.Caveat{Claim: "repository_owner_id", Reason: "not read", Source: "test"})
	if p := Classify(unread, githubFacts(), declare(t, "github:acme@123456")); !slices.Equal(p.Places, []Place{Outsider}) || p.State != StateUnknown {
		t.Errorf("a caveat on the owner id: placed %s %s, want outsider unknown", p, p.State)
	}
}

// TestAnOwnerPinnedInOneFormBesideAnOwnerDeclaredInTheOtherIsInDoubt: an
// owner declared by its name alone does not say what its id is, and one
// declared by its id alone does not say what it is called. An owner's id
// pinned beside an owner declared by name alone, as repository_owner_id or
// the id of a subject's repo:acme@123456/ pins one, may be the declared
// owner's id and may not: a named outsider, unknown. So is an owner's name
// pinned beside an owner declared by id alone, as a subject, the name part
// of a subject that leaves the id open, or a claim the facts record as an
// owner's name pins one: these facts record repository_owner so, which
// GitHub's census through AWS does not, AWS documenting no key for it. A
// pin that shows the holder to be another, a name beside the id that the
// declared name may not be, or another declaration that writes an id
// beside the name declared, leaves the outsider exact; and a declaration
// that writes both the name and the id decides as it did.
func TestAnOwnerPinnedInOneFormBesideAnOwnerDeclaredInTheOtherIsInDoubt(t *testing.T) {
	aud := eval.Exact("sts.amazonaws.com")
	for _, c := range []struct {
		name     string
		term     eval.Term
		declared string
		place    Place
		state    State
	}{
		{"an owner id beside the owner declared by name", eval.Term{"aud": aud, "repository_owner_id": eval.Exact("123456")}, "github:acme", Outsider, StateUnknown},
		{"the id of an id-form subject beside the owner declared by name", eval.Term{"aud": aud, "sub": like("repo:acme@123456/app@7:*")}, "github:acme", Outsider, StateUnknown},
		{"an id-form subject of every repository beside the owner declared by name", eval.Term{"aud": aud, "sub": like("repo:acme@1/*")}, "github:acme", Outsider, StateUnknown},
		{"two owner ids beside the owner declared by name", eval.Term{"aud": aud, "repository_owner_id": either(eval.Exact("123456"), eval.Exact("654321"))}, "github:acme", Outsider, StateUnknown},
		{"an owner name beside the owner declared by id", eval.Term{"aud": aud, "sub": like("repo:acme/*")}, "github:@123456", Outsider, StateUnknown},
		{"the name part of a subject beside the owner declared by id", eval.Term{"aud": aud, "sub": like("repo:acme@*")}, "github:@123456", Outsider, StateUnknown},
		{"repository_owner beside the owner declared by id", eval.Term{"aud": aud, "repository_owner": eval.Exact("acme")}, "github:@123456", Outsider, StateUnknown},
		{"the id of an id-form subject spelling another name", eval.Term{"aud": aud, "sub": like("repo:beta@123456/app@7:*")}, "github:acme", Outsider, StateExact},
		{"an owner id beside a pin of another owner's name", eval.Term{"aud": aud, "sub": like("repo:beta/*"), "repository_owner_id": eval.Exact("123456")}, "github:acme", Outsider, StateExact},
		{"an owner id beside the name declared with another id too", eval.Term{"aud": aud, "repository_owner_id": eval.Exact("123456")}, "github:acme\ngithub:acme@999999", Outsider, StateExact},
		{"an owner id beside the owner declared by name and that id", eval.Term{"aud": aud, "repository_owner_id": eval.Exact("123456")}, "github:acme@123456", Yours, StateExact},
		{"an owner id beside the owner declared by name and another id", eval.Term{"aud": aud, "repository_owner_id": eval.Exact("123456")}, "github:acme@999999", Outsider, StateExact},
		{"an owner name beside the owner declared by name and an id", eval.Term{"aud": aud, "sub": like("repo:acme/*")}, "github:acme@999999", Yours, StateExact},
	} {
		p := Classify(grantOf(githubIssuer, c.term), githubFacts(), declare(t, c.declared))
		if !slices.Equal(p.Places, []Place{c.place}) || p.State != c.state {
			t.Errorf("%s: declared %q, placed %s %s, want %s %s", c.name, c.declared, p, p.State, c.place, c.state)
		}
	}
}

// TestANamePinBesideAnIDPartThatCannotBeTheDeclaredIDIsNotYours: a
// declaration that names an owner by its name and its id says which owner
// the name is. A subject that writes that name and goes on into the id
// beside it, repo:beta@654* as GCP's startsWith('repo:beta@654') and
// AWS's StringLike write it, admits only tokens whose owner's id is one it
// may carry: where none of them is the declared id, no token of the
// declared owner meets it, whatever pins the name beside it,
// repository_owner, a repository's name or the subject's own name part.
// Only a later holder of the name could, which the engine does not read:
// a named outsider, unknown, never yours. A ? or a * within the id is
// read for whether the declared id can stand there. Where it can, the
// place is the one the name pin has alone: yours, exact. A subject that
// carries no owner's id at all says nothing of it, and leaves the name
// pin's own place too, as it has without the subject: repo:beta@1?, which
// ends inside the id, where a subject of repo:<name>@<id>/ goes on, and
// the literal repo:beta@12*, which StringEquals reads as itself, admit no
// token, and are yours, exact, and yours, unknown, the literal making the
// value a bound. So it is where a ? just past the declared id
// stands for its delimiter: repo:acme@123456?* admits
// repo:acme@123456/infra, as the draw of seed 16121582369655166894 has it,
// which the oracle of TestANamePinNeverMakesYoursWhatTheOwnerIDReadExcludes
// once took for an exclusion. A literal that closes another id, and a
// repository_owner_id of another id, leave the outsider exact, as they
// did. A name declared alone does not say what its id is, and keeps the
// place the name pin gives it; an id declared alone is in doubt as it
// was. Where the census does not say whether names differ by case alone,
// a subject spelling the name in another case is read beside it too.
func TestANamePinBesideAnIDPartThatCannotBeTheDeclaredIDIsNotYours(t *testing.T) {
	aud := eval.Exact("sts.amazonaws.com")
	owner := eval.Exact("beta")
	for _, c := range []struct {
		name     string
		term     eval.Term
		declared string
		place    Place
		state    State
	}{
		{"repository_owner beside an id part that begins otherwise", eval.Term{"aud": aud, "repository_owner": owner, "sub": like("repo:beta@654*")}, "github:beta@123456", Outsider, StateUnknown},
		{"the subject alone", eval.Term{"aud": aud, "sub": like("repo:beta@654*")}, "github:beta@123456", Outsider, StateUnknown},
		{"a repository's name beside it", eval.Term{"aud": aud, "repository": eval.Exact("beta/infra"), "sub": like("repo:beta@654*")}, "github:beta@123456", Outsider, StateUnknown},
		{"an id part longer than the declared id", eval.Term{"aud": aud, "repository_owner": owner, "sub": like("repo:beta@1234567*")}, "github:beta@123456", Outsider, StateUnknown},
		{"a ? the declared id cannot fill", eval.Term{"aud": aud, "repository_owner": owner, "sub": like("repo:beta@1234?7/*")}, "github:beta@123456", Outsider, StateUnknown},
		{"a ? for the whole id", eval.Term{"aud": aud, "repository_owner": owner, "sub": like("repo:beta@?/*")}, "github:beta@123456", Outsider, StateUnknown},
		{"a ? ending a subject shorter than the declared id", eval.Term{"aud": aud, "repository_owner": owner, "sub": like("repo:beta@1?")}, "github:beta@123456", Yours, StateExact},
		{"a * within the id the declared id cannot match", eval.Term{"aud": aud, "repository_owner": owner, "sub": like("repo:beta@9*6/*")}, "github:beta@123456", Outsider, StateUnknown},
		{"a literal * StringEquals reads as itself", eval.Term{"aud": aud, "repository_owner": owner, "sub": eval.Exact("repo:beta@12*")}, "github:beta@123456", Yours, StateUnknown},
		{"one value of two that cannot be the declared id", eval.Term{"aud": aud, "repository_owner": owner, "sub": either(like("repo:beta@654*"), like("repo:beta@123456/*"))}, "github:beta@123456", Outsider, StateUnknown},
		{"another case of the name, the case rule not known", eval.Term{"aud": aud, "repository_owner": owner, "sub": like("repo:BETA@654*")}, "github:beta@123456", Outsider, StateUnknown},
		{"an id part the declared id begins with", eval.Term{"aud": aud, "repository_owner": owner, "sub": like("repo:beta@12*")}, "github:beta@123456", Yours, StateExact},
		{"the subject alone, an id part the declared id begins with", eval.Term{"aud": aud, "sub": like("repo:beta@12*")}, "github:beta@123456", Yours, StateExact},
		{"a ? the declared id may fill", eval.Term{"aud": aud, "repository_owner": owner, "sub": like("repo:beta@1234?6/*")}, "github:beta@123456", Yours, StateExact},
		{"a * within the id a later / may close", eval.Term{"aud": aud, "repository_owner": owner, "sub": like("repo:beta@1*7/*")}, "github:beta@123456", Yours, StateExact},
		{"a * for the whole id", eval.Term{"aud": aud, "repository_owner": owner, "sub": like("repo:beta@*")}, "github:beta@123456", Yours, StateExact},
		{"a ? just past the declared id, which its delimiter fills", eval.Term{"aud": aud, "repository": eval.Exact("acme/infra"), "sub": like("repo:acme@123456?*")}, "github:acme@123456", Yours, StateExact},
		{"the declared id closed", eval.Term{"aud": aud, "repository_owner": owner, "sub": like("repo:beta@123456/*")}, "github:beta@123456", Yours, StateExact},
		{"another id closed", eval.Term{"aud": aud, "repository_owner": owner, "sub": eval.Exact("repo:beta@654321/infra:ref:refs/heads/main")}, "github:beta@123456", Outsider, StateExact},
		{"another owner id", eval.Term{"aud": aud, "repository_owner": owner, "repository_owner_id": eval.Exact("654321")}, "github:beta@123456", Outsider, StateExact},
		{"the name declared alone", eval.Term{"aud": aud, "repository_owner": owner, "sub": like("repo:beta@654*")}, "github:beta", Yours, StateExact},
		{"the id declared alone", eval.Term{"aud": aud, "repository_owner": owner, "sub": like("repo:beta@654*")}, "github:@123456", Outsider, StateUnknown},
		{"another name's id part", eval.Term{"aud": aud, "sub": like("repo:acme@654*")}, "github:beta@123456", Outsider, StateExact},
	} {
		p := Classify(grantOf(githubIssuer, c.term), githubFacts(), declare(t, c.declared))
		if !slices.Equal(p.Places, []Place{c.place}) || p.State != c.state {
			t.Errorf("%s: %v declared %q, placed %s %s, want %s %s", c.name, c.term, c.declared, p, p.State, c.place, c.state)
		}
	}
}

// TestAnOwnerIDWrittenAnywhereInTheSubjectHoldsANamePin: an owner's id a
// subject writes holds a name pin beside it to the declared id wherever
// the subject writes it. GitHub's custom subject templates write each key
// they hold as key:value, in the order chosen, and the census lists
// repository_owner_id:<id>: among the forms a subject leads with. A
// subject that leads with the key and goes on into the id without closing
// it, as GCP's startsWith('repository_owner_id:654') does, admits only
// tokens whose owner's id begins as written; one that writes the key after
// the first, repo:beta/infra:repository_owner_id:654321 or
// repository_owner:beta:repository_owner_id:654321, admits only tokens
// whose subject carries that id there. With beta declared by id 123456,
// neither is the declared owner's, and the name pinned beside it, by
// repository_owner, a repository's name or the subject's own owner part,
// leaves the holder in doubt: a named outsider, unknown, never yours. That
// a later key of the subject is the owner's id, and not text within the
// value of a key before it, is not shown, so an id written there is only
// ever a doubt. An id the declared id may fill keeps the name pin's place,
// yours, exact. A repository's id is no owner's, a subject led by another
// owner id closed pins that owner as it did, and a name declared alone
// keeps its place.
func TestAnOwnerIDWrittenAnywhereInTheSubjectHoldsANamePin(t *testing.T) {
	aud := eval.Exact("sts.amazonaws.com")
	owner := eval.Exact("beta")
	infra := eval.Exact("beta/infra")
	for _, c := range []struct {
		name     string
		term     eval.Term
		declared string
		place    Place
		state    State
	}{
		{"a subject led by an owner id that begins otherwise", eval.Term{"aud": aud, "repository_owner": owner, "sub": like("repository_owner_id:654*")}, "github:beta@123456", Outsider, StateUnknown},
		{"and a repository's name beside it", eval.Term{"aud": aud, "repository_owner": owner, "repository": infra, "sub": like("repository_owner_id:654*")}, "github:beta@123456", Outsider, StateUnknown},
		{"a repository's name alone beside it", eval.Term{"aud": aud, "repository": infra, "sub": like("repository_owner_id:654*")}, "github:beta@123456", Outsider, StateUnknown},
		{"a subject led by an owner id another declared id cannot begin", eval.Term{"aud": aud, "repository_owner": owner, "sub": like("repository_owner_id:12*")}, "github:beta@654321", Outsider, StateUnknown},
		{"a ? in the leading id the declared id cannot fill", eval.Term{"aud": aud, "repository_owner": owner, "sub": like("repository_owner_id:65?321:*")}, "github:beta@123456", Outsider, StateUnknown},
		{"a subject led by an owner id the declared id begins with", eval.Term{"aud": aud, "repository_owner": owner, "sub": like("repository_owner_id:123*")}, "github:beta@123456", Yours, StateExact},
		{"a ? just past the leading declared id", eval.Term{"aud": aud, "repository_owner": owner, "sub": like("repository_owner_id:123456?*")}, "github:beta@123456", Yours, StateExact},
		{"a subject led by another owner id closed", eval.Term{"aud": aud, "repository_owner": owner, "sub": eval.Exact("repository_owner_id:654321:repository:beta/infra")}, "github:beta@123456", Outsider, StateExact},
		{"an owner id written after a repository", eval.Term{"aud": aud, "sub": eval.Exact("repo:beta/infra:repository_owner_id:654321")}, "github:beta@123456", Outsider, StateUnknown},
		{"an owner id written after an owner's name", eval.Term{"aud": aud, "sub": eval.Exact("repository_owner:beta:repository_owner_id:654321")}, "github:beta@123456", Outsider, StateUnknown},
		{"an owner id begun after a repository", eval.Term{"aud": aud, "sub": like("repo:beta/infra:repository_owner_id:654*")}, "github:beta@123456", Outsider, StateUnknown},
		{"an owner id written after a * a : may fill", eval.Term{"aud": aud, "sub": like("repo:beta/infra*repository_owner_id:654321")}, "github:beta@123456", Outsider, StateUnknown},
		{"an owner id written after a later key, repository_owner beside it", eval.Term{"aud": aud, "repository_owner": owner, "sub": eval.Exact("repo:beta/infra:environment:prod:repository_owner_id:654321")}, "github:beta@123456", Outsider, StateUnknown},
		{"the declared id written after a repository", eval.Term{"aud": aud, "sub": eval.Exact("repo:beta/infra:repository_owner_id:123456")}, "github:beta@123456", Yours, StateExact},
		{"the declared id written after an owner's name, a key after it", eval.Term{"aud": aud, "sub": eval.Exact("repository_owner:beta:repository_owner_id:123456:environment:prod")}, "github:beta@123456", Yours, StateExact},
		{"an owner id begun after a repository as the declared id begins", eval.Term{"aud": aud, "sub": like("repo:beta/infra:repository_owner_id:123*")}, "github:beta@123456", Yours, StateExact},
		{"a repository's id written after a repository", eval.Term{"aud": aud, "sub": eval.Exact("repo:beta/infra:repository_id:654321")}, "github:beta@123456", Yours, StateExact},
		{"an owner id written after a repository, the name declared alone", eval.Term{"aud": aud, "sub": eval.Exact("repo:beta/infra:repository_owner_id:654321")}, "github:beta", Yours, StateExact},
	} {
		p := Classify(grantOf(githubIssuer, c.term), githubFacts(), declare(t, c.declared))
		if !slices.Equal(p.Places, []Place{c.place}) || p.State != c.state {
			t.Errorf("%s: %v declared %q, placed %s %s, want %s %s", c.name, c.term, c.declared, p, p.State, c.place, c.state)
		}
	}
}

// TestANameDeclaredAloneBesideItsIDIsHeldToTheID: a name declared alone
// beside a declaration of the same name with an id says no more of the
// owner than the other does, which writes what that owner's id is: a name
// pin beside a constraint on the owner's id that cannot be that id is not
// made yours by the name alone, and places as it does with the id
// declared alone beside it: a named outsider, unknown, where the subject
// goes on into another id, and exact where repository_owner_id or a
// subject's closed id pins another owner. Where nothing is read of the
// owner's id, the name pin stays yours, exact.
//
// An owner's id written after a later key is read through a ? of a
// pattern that may stand for a rune of the key or the : closing it, as
// repo:beta/infra:repository_owner_id?654321 writes it, and only where the
// form's delimiter, or the subject's end, a * or a ?, may close it there:
// repo:beta@123456: closes the id with a : where the form closes it with
// a /, and says nothing of the owner's id. Nor does
// *repo:beta@654321/, closed by the form's delimiter or a ? that may stand
// for it, which goes on with no repository's name, as a subject of
// repo:<name>@<id>/ goes on: it carries no owner's id, and beside
// beta/infra the name pin keeps its place, yours, exact;
// *repo:beta@654321/*, which goes on, is a named outsider, unknown.
func TestANameDeclaredAloneBesideItsIDIsHeldToTheID(t *testing.T) {
	aud := eval.Exact("sts.amazonaws.com")
	owner := eval.Exact("beta")
	infra := eval.Exact("beta/infra")
	const both = "github:beta@123456\ngithub:beta"
	for _, c := range []struct {
		name     string
		term     eval.Term
		declared string
		place    Place
		state    State
	}{
		{"an id part after the name", eval.Term{"aud": aud, "sub": like("repo:beta@654*")}, both, Outsider, StateUnknown},
		{"an owner id after a repository", eval.Term{"aud": aud, "sub": like("repo:beta/infra:repository_owner_id:654321")}, both, Outsider, StateUnknown},
		{"repository_owner_id of another id", eval.Term{"aud": aud, "repository_owner": owner, "repository_owner_id": eval.Exact("654321")}, both, Outsider, StateExact},
		{"a repository beside a subject closing another id", eval.Term{"aud": aud, "repository": infra, "sub": like("repo:beta@1/*")}, both, Outsider, StateExact},
		{"repository_owner alone", eval.Term{"aud": aud, "repository_owner": owner}, both, Yours, StateExact},
		{"the name declared in another case, which the census does not say is the same", eval.Term{"aud": aud, "sub": like("repo:beta@654*")}, "github:beta@123456\ngithub:Beta", Outsider, StateUnknown},
		{"a ? for the : closing the key", eval.Term{"aud": aud, "sub": like("repo:beta/infra:repository_owner_id?654321")}, "github:beta@123456", Outsider, StateUnknown},
		{"a ? for a rune of the key", eval.Term{"aud": aud, "sub": like("repo:beta/infra:repository?owner_id:654321")}, "github:beta@123456", Outsider, StateUnknown},
		{"a ? for a rune of the key, the declared id after it", eval.Term{"aud": aud, "sub": like("repo:beta/infra:repository?owner_id:123456")}, "github:beta@123456", Yours, StateExact},
		{"an id closed by a : the form does not close it with", eval.Term{"aud": aud, "repository": infra, "sub": like("*repo:beta@123456:")}, "github:beta@123456", Yours, StateExact},
		{"another id closed by a : the form does not close it with", eval.Term{"aud": aud, "repository_owner": owner, "sub": like("x:repo:beta@654321:*")}, "github:beta@123456", Yours, StateExact},
		{"another id closed by the form's delimiter", eval.Term{"aud": aud, "repository": infra, "sub": like("*repo:beta@654321/")}, "github:beta@123456", Yours, StateExact},
		{"another id a ? may close", eval.Term{"aud": aud, "repository": infra, "sub": like("*repo:beta@654321?")}, "github:beta@123456", Yours, StateExact},
		{"another id closed by the form's delimiter, going on", eval.Term{"aud": aud, "repository": infra, "sub": like("*repo:beta@654321/*")}, "github:beta@123456", Outsider, StateUnknown},
	} {
		p := Classify(grantOf(githubIssuer, c.term), githubFacts(), declare(t, c.declared))
		if !slices.Equal(p.Places, []Place{c.place}) || p.State != c.state {
			t.Errorf("%s: %v declared %q, placed %s %s, want %s %s", c.name, c.term, c.declared, p, p.State, c.place, c.state)
		}
	}
}

// TestAQuestionMarkInTheLeadOfASubjectClosingAnIDHidesNoID: a ? of a
// pattern may stand for any rune of the lead before an owner's id, of the
// key, the name or a delimiter, where the subject closes the id too.
// repository_owner?id:654321:* admits repository_owner_id:654321:, and
// ?epo:acme@654321/*, repo?acme@654321/* and repo:acme?654321/* admit
// repo:acme@654321/, none of which a token of acme declared by id 123456
// carries: beside a repository of acme's each is a named outsider,
// unknown, as repository_owner?id:654* is, never yours. Written out,
// repository_owner_id:654321:* pins that id and stays an outsider, exact.
// So with acme declared alone as well, which the declaration with the id
// holds to it. A ? in the name is read for whether the declared name fills
// it; one it cannot fill, or the declared id written after it, keeps the
// pin's place: an outsider, unknown, and yours, exact. A ? that would leave
// the id empty, as in repo:acm?/*, stands for a rune of the name.
func TestAQuestionMarkInTheLeadOfASubjectClosingAnIDHidesNoID(t *testing.T) {
	aud := eval.Exact("sts.amazonaws.com")
	infra := eval.Exact("acme/infra")
	for _, c := range []struct {
		sub      string
		declared string
		place    Place
		state    State
	}{
		{"repository_owner?id:654321:*", "github:acme@123456", Outsider, StateUnknown},
		{"repository_owner?id:654321:*", "github:acme\ngithub:acme@123456", Outsider, StateUnknown},
		{"repository_owner_id:654321:*", "github:acme@123456", Outsider, StateExact},
		{"repository_owner?id:654*", "github:acme@123456", Outsider, StateUnknown},
		{"?epo:acme@654321/*", "github:acme@123456", Outsider, StateUnknown},
		{"repo?acme@654321/*", "github:acme@123456", Outsider, StateUnknown},
		{"repo:acme?654321/*", "github:acme@123456", Outsider, StateUnknown},
		{"repo:ac?e@654321/*", "github:acme@123456", Outsider, StateUnknown},
		{"repo:ac?@654321/*", "github:acme@123456", Outsider, StateUnknown},
		{"repo:be?a@123456/*", "github:acme@123456", Outsider, StateUnknown},
		{"repository_owner?id:123456:*", "github:acme@123456", Yours, StateExact},
		{"?epo:acme@123456/*", "github:acme@123456", Yours, StateExact},
		{"repo:ac?e@123456/*", "github:acme@123456", Yours, StateExact},
		{"repo:acm?/*", "github:acme@123456", Yours, StateExact},
	} {
		term := eval.Term{"aud": aud, "repository": infra, "sub": like(c.sub)}
		p := Classify(grantOf(githubIssuer, term), githubFacts(), declare(t, c.declared))
		if !slices.Equal(p.Places, []Place{c.place}) || p.State != c.state {
			t.Errorf("StringLike %s beside acme/infra, declared %q: placed %s %s, want %s %s", c.sub, c.declared, p, p.State, c.place, c.state)
		}
	}
}

// TestASubjectListingAnotherIDBesideANamePinIsNotYours: a subject listing
// ids closed as alternatives admits a token of each, and the one that
// carries an id no declaration holds is that owner's, whatever pins the
// name beside it. With acme declared by id 123456, a repository of acme's
// beside repo:acme@123456/... and repo:acme@654321/... is a named outsider,
// as a list of those two ids under repository_owner_id is: unknown, since
// the name is the declared owner's in the other alternative. The subject
// alone is the outsider, exact, it was; ids none of which is the declared
// one leave the repository another's, exact; and with 654321 declared too,
// by its id, every alternative is the user's. So it is where a value
// beside it pins nothing, and where the name is the other alternative of
// the subject's own list.
func TestASubjectListingAnotherIDBesideANamePinIsNotYours(t *testing.T) {
	aud := eval.Exact("sts.amazonaws.com")
	infra := eval.Exact("acme/infra")
	main := func(id string) eval.StringSet { return eval.Exact("repo:acme@" + id + "/infra:ref:refs/heads/main") }
	for _, c := range []struct {
		name     string
		term     eval.Term
		declared string
		place    Place
		state    State
	}{
		{"a repository beside two ids", eval.Term{"aud": aud, "repository": infra, "sub": either(main("123456"), main("654321"))}, "github:acme@123456", Outsider, StateUnknown},
		{"repository_owner beside two ids", eval.Term{"aud": aud, "repository_owner": eval.Exact("acme"), "sub": either(main("123456"), main("654321"))}, "github:acme@123456", Outsider, StateUnknown},
		{"the two ids alone", eval.Term{"aud": aud, "sub": either(main("123456"), main("654321"))}, "github:acme@123456", Outsider, StateExact},
		{"a repository beside two ids neither declared", eval.Term{"aud": aud, "repository": infra, "sub": either(main("654321"), main("999999"))}, "github:acme@123456", Outsider, StateExact},
		{"a repository beside two ids, both declared", eval.Term{"aud": aud, "repository": infra, "sub": either(main("123456"), main("654321"))}, "github:acme@123456\ngithub:@654321", Yours, StateExact},
		{"a repository beside the declared id twice", eval.Term{"aud": aud, "repository": infra, "sub": either(main("123456"), eval.Exact("repo:acme@123456/infra:ref:refs/heads/dev"))}, "github:acme@123456", Yours, StateExact},
		{"a repository beside another id and a value that pins nothing", eval.Term{"aud": aud, "repository": infra, "sub": either(like("re?o:acme@123456/*"), eval.Exact("repository_owner_id:654321"))}, "github:acme@123456", Outsider, StateUnknown},
		{"a repository beside the name and another id", eval.Term{"aud": aud, "repository": infra, "sub": either(like("repo:acme/*"), main("654321"))}, "github:acme@123456", Outsider, StateUnknown},
		{"the name beside another id in one list", eval.Term{"aud": aud, "sub": either(like("repo:acme/*"), eval.Exact("repository_owner_id:654321"))}, "github:acme@123456\ngithub:@654321", Yours, StateExact},
	} {
		p := Classify(grantOf(githubIssuer, c.term), githubFacts(), declare(t, c.declared))
		if !slices.Equal(p.Places, []Place{c.place}) || p.State != c.state {
			t.Errorf("%s: %v declared %q, placed %s %s, want %s %s", c.name, c.term, c.declared, p, p.State, c.place, c.state)
		}
	}
}

// TestANameDeclaredAloneInAnotherCaseThanItsIDIsInDoubt: where the census
// does not say whether names that differ in ASCII letter case alone are
// one owner, a name declared alone, github:Acme, may be the owner
// github:acme@123456 declares, whose id is then 123456, or another, whose
// id nothing declares. Beside a constraint on the owner's id that holds it
// to another id, repository_owner_id 999999 or repo:Acme@999*, the name
// pin is the user's only in the second case: a named outsider, unknown,
// never yours, exact. Where the census says the two are one owner, the
// name is held to 123456 and the pin is an outsider, exact; where it says
// they are two, the name alone holds every id and the pin is yours, exact.
// One the declared id may fill, or nothing read of the id, keeps yours,
// exact.
func TestANameDeclaredAloneInAnotherCaseThanItsIDIsInDoubt(t *testing.T) {
	aud := eval.Exact("sts.amazonaws.com")
	other := eval.Exact("999999")
	const both = "github:Acme\ngithub:acme@123456"
	folding, exact := githubFacts(), githubFacts()
	folding.Tenancy.NamesCaseKnown, folding.Tenancy.NamesIgnoreCase = true, true
	exact.Tenancy.NamesCaseKnown = true
	for _, c := range []struct {
		name     string
		term     eval.Term
		facts    Facts
		declared string
		place    Place
		state    State
	}{
		{"another owner id beside a subject of the name", eval.Term{"aud": aud, "repository_owner_id": other, "sub": like("repo:Acme/*")}, githubFacts(), both, Outsider, StateUnknown},
		{"another owner id beside repository_owner", eval.Term{"aud": aud, "repository_owner_id": other, "repository_owner": eval.Exact("Acme")}, githubFacts(), both, Outsider, StateUnknown},
		{"a subject going on into another id", eval.Term{"aud": aud, "sub": like("repo:Acme@999*")}, githubFacts(), both, Outsider, StateUnknown},
		{"github:acme@123456 alone", eval.Term{"aud": aud, "repository_owner_id": other, "sub": like("repo:Acme/*")}, githubFacts(), "github:acme@123456", Outsider, StateUnknown},
		{"names that differ in case are one owner", eval.Term{"aud": aud, "repository_owner_id": other, "sub": like("repo:Acme/*")}, folding, both, Outsider, StateExact},
		{"names that differ in case are two", eval.Term{"aud": aud, "repository_owner_id": other, "sub": like("repo:Acme/*")}, exact, both, Yours, StateExact},
		{"a subject going on into the declared id", eval.Term{"aud": aud, "sub": like("repo:Acme@123*")}, githubFacts(), both, Yours, StateExact},
		{"nothing read of the id", eval.Term{"aud": aud, "sub": like("repo:Acme/*")}, githubFacts(), both, Yours, StateExact},
	} {
		p := Classify(grantOf(githubIssuer, c.term), c.facts, declare(t, c.declared))
		if !slices.Equal(p.Places, []Place{c.place}) || p.State != c.state {
			t.Errorf("%s: %v declared %q, placed %s %s, want %s %s", c.name, c.term, c.declared, p, p.State, c.place, c.state)
		}
	}
}

// TestAnOwnerIDReadThatOnlyDeclaredIDsMayBeHoldsNoNameAway: a subject that
// writes an owner's id where no pin reads it, as a ? in its name or
// delimiter leaves it, holds a name pin beside it to that id; where every
// id it may carry is declared, by an id declared alone, or with another
// name, or with the name, every token it admits beside the name is the
// user's, and it is placed as the subject written out is: yours, exact.
// With github:acme@123456 and github:@654321 declared, a repository of
// acme's beside repo:ac?e@654321/* or repo:acme?654321/* is yours, exact,
// as beside repo:acme@654321/*; so with github:beta@654321 declared
// instead, with github:@654321 alone, where a pattern of the subject
// itself pins the name, and where each value of the subject closes an id
// declared. So, too, where the name is pinned in another letter case than
// github:acme@123456 declares it, and the census does not say whether the
// two are one owner: the token carries 123456, whatever its owner is
// called. An id no declaration holds among them, an id left open, a name
// the subject writes that is not the one pinned, or an id written after
// another key, keeps the outsider, unknown. So does a ? that stands for a
// rune of a form's lead, as in repo?acme@654321/*, ?epo:acme@654321/* and
// repository_owner?id:654321:*: a subject that rune leaves led by no form
// the census records names no owner, and may be any token's.
func TestAnOwnerIDReadThatOnlyDeclaredIDsMayBeHoldsNoNameAway(t *testing.T) {
	aud := eval.Exact("sts.amazonaws.com")
	infra := eval.Exact("acme/infra")
	const two, named, same = "github:acme@123456\ngithub:@654321", "github:acme@123456\ngithub:beta@654321", "github:acme@123456\ngithub:acme@654321"
	for _, c := range []struct {
		name     string
		term     eval.Term
		declared string
		place    Place
		state    State
	}{
		{"written out", eval.Term{"aud": aud, "repository": infra, "sub": like("repo:acme@654321/*")}, two, Yours, StateExact},
		{"a ? in the name", eval.Term{"aud": aud, "repository": infra, "sub": like("repo:ac?e@654321/*")}, two, Yours, StateExact},
		{"a ? for the lead's :", eval.Term{"aud": aud, "repository": infra, "sub": like("repo?acme@654321/*")}, two, Outsider, StateUnknown},
		{"a ? for the name's @", eval.Term{"aud": aud, "repository": infra, "sub": like("repo:acme?654321/*")}, two, Yours, StateExact},
		{"a ? leading", eval.Term{"aud": aud, "repository": infra, "sub": like("?epo:acme@654321/*")}, two, Outsider, StateUnknown},
		{"a ? in the key", eval.Term{"aud": aud, "repository": infra, "sub": like("repository_owner?id:654321:*")}, two, Outsider, StateUnknown},
		{"the id declared with another name", eval.Term{"aud": aud, "repository": infra, "sub": like("repo:ac?e@654321/*")}, named, Yours, StateExact},
		{"the id declared with the name", eval.Term{"aud": aud, "repository": infra, "sub": like("repo:ac?e@654321/*")}, same, Yours, StateExact},
		{"the id declared alone, and nothing else", eval.Term{"aud": aud, "repository": infra, "sub": like("repo:ac?e@654321/*")}, "github:@654321", Yours, StateExact},
		{"beside repository_owner", eval.Term{"aud": aud, "repository_owner": eval.Exact("acme"), "sub": like("repo:ac?e@654321/*")}, two, Yours, StateExact},
		{"beside repository_owner, the id with another name", eval.Term{"aud": aud, "repository_owner": eval.Exact("acme"), "sub": like("repo:ac?e@654321/*")}, named, Yours, StateExact},
		{"beside repository_owner, a ? in the key", eval.Term{"aud": aud, "repository_owner": eval.Exact("acme"), "sub": like("repository_owner?id:654321:*")}, two, Outsider, StateUnknown},
		{"a pattern pinning the name", eval.Term{"aud": aud, "sub": like("repo:acme@*").Meet(like("repo:ac?e@654321/*"))}, two, Yours, StateExact},
		{"the name pinned in another case than declared", eval.Term{"aud": aud, "repository_owner": eval.Exact("Acme"), "sub": like("repo:Ac?e@123456/*")}, "github:acme@123456", Yours, StateExact},
		{"the name pinned in another case than declared, a ? leading", eval.Term{"aud": aud, "repository_owner": eval.Exact("Acme"), "sub": like("?epo:Acme@123456/*")}, "github:acme@123456", Outsider, StateUnknown},
		{"each value an id declared", eval.Term{"aud": aud, "repository": infra, "sub": either(like("repo:ac?e@654321/*"), like("repo:ac?e@123456/*"))}, two, Yours, StateExact},
		{"the id undeclared", eval.Term{"aud": aud, "repository": infra, "sub": like("repo:ac?e@654321/*")}, "github:acme@123456", Outsider, StateUnknown},
		{"a pattern pinning the name, the id undeclared", eval.Term{"aud": aud, "sub": like("repo:acme@*").Meet(like("repo:ac?e@654321/*"))}, "github:acme@123456", Outsider, StateUnknown},
		{"a value of an id undeclared", eval.Term{"aud": aud, "repository": infra, "sub": either(like("repo:ac?e@654321/*"), like("repo:ac?e@999999/*"))}, two, Outsider, StateUnknown},
		{"the id left open", eval.Term{"aud": aud, "repository": infra, "sub": like("repo:ac?e@654*")}, two, Outsider, StateUnknown},
		{"another name written", eval.Term{"aud": aud, "repository": infra, "sub": like("repo:be?a@654321/*")}, two, Outsider, StateUnknown},
		{"the id after another key", eval.Term{"aud": aud, "repository": infra, "sub": like("repo:acme/infra:repository_owner_id:654321:*")}, two, Outsider, StateUnknown},
	} {
		p := Classify(grantOf(githubIssuer, c.term), githubFacts(), declare(t, c.declared))
		if !slices.Equal(p.Places, []Place{c.place}) || p.State != c.state {
			t.Errorf("%s: %v declared %q, placed %s %s, want %s %s", c.name, c.term, c.declared, p, p.State, c.place, c.state)
		}
	}
}

// TestAnOwnerIDReadHoldsNoNameWhereAnotherFormMayBeRead: a subject that
// closes an owner's id declared holds a name pinned beside it to declared
// ids only where every form the census records that the subject may be
// read by does: a ? or a run of them may stand for the lead of a form
// that writes no owner's id, or that writes the name and leaves the id to
// anything after it, and a token of the name pinned of that form carries
// any id. repository_owner????654321:* leads repository_owner_id:654321:
// and repository_owner:<three runes>654321:, which beside a repository of
// abc654321's admits a token of abc654321 whatever its id; and its lead,
// repository_owner, may lead a subject no form records, which names no
// owner. Beside it the name pin is a named outsider, unknown, with
// github:@654321 declared, with github:acme@123456 beside it, and with
// github:abc654321@123456 and github:@654321 or github:beta@654321. So is
// repo:????????654321/* beside repository_owner a123456, which may be
// repo:a123456/<a repository>; beside a repository of a123456's, infra,
// it is yours, exact, no repository's name that ? leaves it being infra.
// A subject that may lead repository_id: writes a repository's id, no
// owner's. And a value of a union that admits no token of the name pinned,
// as repo:b?ta@999999/* beside a repository of acme's, holds the name to
// no id declared, so the name pin stays an outsider, unknown: a gap, as
// no token of acme it admits carries 999999.
func TestAnOwnerIDReadHoldsNoNameWhereAnotherFormMayBeRead(t *testing.T) {
	aud := eval.Exact("sts.amazonaws.com")
	abc := eval.Exact("abc654321/infra")
	run := like("repository_owner????654321:*")
	for _, c := range []struct {
		name     string
		term     eval.Term
		declared string
		place    Place
		state    State
	}{
		{"beside repository_owner, the name declared with another id", eval.Term{"repository_owner": eval.Exact("abc654321"), "sub": run}, "github:abc654321@123456\ngithub:@654321", Outsider, StateUnknown},
		{"beside repository_owner, the id alone", eval.Term{"aud": aud, "repository_owner": eval.Exact("abc654321"), "sub": run}, "github:@654321", Outsider, StateUnknown},
		{"beside a repository, the id alone", eval.Term{"aud": aud, "repository": abc, "sub": run}, "github:@654321", Outsider, StateUnknown},
		{"beside a repository, another name with an id", eval.Term{"aud": aud, "repository": abc, "sub": run}, "github:acme@123456\ngithub:@654321", Outsider, StateUnknown},
		{"beside a repository, the name with another id, the id with another name", eval.Term{"aud": aud, "repository": abc, "sub": run}, "github:abc654321@123456\ngithub:beta@654321", Outsider, StateUnknown},
		{"a run that may lead repository_id:", eval.Term{"aud": aud, "repository": abc, "sub": like("repository_?????654321:*")}, "github:@654321", Outsider, StateUnknown},
		{"the id's form written out", eval.Term{"aud": aud, "repository": abc, "sub": like("repository_owner_id:654321:*")}, "github:@654321", Yours, StateExact},
		{"a run that may close the name before a repository", eval.Term{"aud": aud, "repository_owner": eval.Exact("a123456"), "sub": like("repo:????????654321/*")}, "github:@654321", Outsider, StateUnknown},
		{"a run beside a repository it cannot name", eval.Term{"aud": aud, "repository": eval.Exact("a123456/infra"), "sub": like("repo:????????654321/*")}, "github:@654321", Yours, StateExact},
		{"a ? for the name's @ beside repository_owner", eval.Term{"aud": aud, "repository_owner": eval.Exact("acme"), "sub": like("repo:acme?654321/*")}, "github:acme@123456\ngithub:@654321", Outsider, StateUnknown},
		{"a value admitting no token of the name", eval.Term{"aud": aud, "repository": eval.Exact("acme/infra"), "sub": either(like("repo:ac?e@654321/*"), like("repo:b?ta@999999/*"))}, "github:acme@123456\ngithub:@654321", Outsider, StateUnknown},
	} {
		p := Classify(grantOf(githubIssuer, c.term), githubFacts(), declare(t, c.declared))
		if !slices.Equal(p.Places, []Place{c.place}) || p.State != c.state {
			t.Errorf("%s: %v declared %q, placed %s %s, want %s %s", c.name, c.term, c.declared, p, p.State, c.place, c.state)
		}
	}
}

// TestAFormALeadMayStandForHoldsNoNameItCannotRead: a subject that closes
// an owner's id declared holds a name pinned beside it to that id only
// where every form the census records that it may be read by shows where
// its parts end. Were the census to record a form led by repo:x whose
// name a - closes, a character an owner's name may hold, the ? of
// repo:?cme@654321/* would stand for its x, and no form could say whose
// tokens the subject admits: beside a repository of acme's, with
// github:@654321 declared, it is a named outsider,
// unknown, where the census GitHub's issuer has leaves it yours, exact. So
// is repo:*654321/*, whose * may stand for the x and the name after it.
func TestAFormALeadMayStandForHoldsNoNameItCannotRead(t *testing.T) {
	unread := githubFacts()
	unread.Tenancy.SubjectForms = append(unread.Tenancy.SubjectForms, SubjectForm{Lead: "repo:x", Scope: ScopeOwner, Parts: []Part{{KindName, "-"}}})
	term := func(sub string) eval.Term {
		return eval.Term{"aud": eval.Exact("sts.amazonaws.com"), "repository": eval.Exact("acme/infra"), "sub": like(sub)}
	}
	for _, c := range []struct {
		name  string
		sub   string
		facts Facts
		place Place
		state State
	}{
		{"the census as it is", "repo:?cme@654321/*", githubFacts(), Yours, StateExact},
		{"a form no delimiter shows the end of", "repo:?cme@654321/*", unread, Outsider, StateUnknown},
		{"a * standing in that form's lead", "repo:*654321/*", unread, Outsider, StateUnknown},
	} {
		p := Classify(grantOf(githubIssuer, term(c.sub)), c.facts, declare(t, "github:@654321"))
		if !slices.Equal(p.Places, []Place{c.place}) || p.State != c.state {
			t.Errorf("%s: %s placed %s %s, want %s %s", c.name, c.sub, p, p.State, c.place, c.state)
		}
	}
}

// TestAnIDNoSubjectOfItsFormGoesOnFromHoldsNoName: a ? or a run of them
// may stand for the declared id's last digits and the / after it, and a
// pattern may end at the id; but a subject of repo:<name>@<id>/ goes on
// after the / with a repository's name, so the pattern carries the
// declared id only where what follows may begin one, and beside a
// repository pinned, only where it may begin that repository's. Beside a repository
// of acme's, with github:acme@123456 declared, repo:acme@12345??/* and
// repo:acme@1??????/* write a / where the repository's name would begin:
// neither admits a token of 123456, and each admits a token of acme whose
// id is another, which only a later holder of the name could carry. Each
// is a named outsider, unknown, as only says, never yours, exact.
// repo:acme@12???? and repo:acme@123456? end before the repository's
// name, and beside acme/infra admit no token at all: they carry no
// owner's id, and say nothing of it, so the name pin keeps its place,
// yours, exact, as it has without the subject. A run
// of ? as long as the id, repo:acme@??????/*, carries it, and so do a ?
// for the / before a repository's name or a *, and a * after the id;
// repo:acme@1234567/* carries another id, an outsider, exact. A form that
// writes no repository's name after the id, as repository_owner_id:, may
// end there, as before. repo:acme@12??????infra:* carries 123456 only in a
// subject of a repository whose name is a rune and then infra: beside
// acme/xinfra it is yours, exact, and beside the repository acme/infra,
// which no subject of 123456 it admits can be, a named outsider, unknown;
// so it is beside repository_owner acme, which leaves every repository,
// infra among them, where it carries 1234567. So is repo:acme@123456??????a:ref:refs/heads/main,
// whose subjects of 123456 are of a repository whose name is infra and
// then a, which is no longer infra; repo:acme@123456??????:* carries
// 123456 beside acme/infra, yours, exact.
func TestAnIDNoSubjectOfItsFormGoesOnFromHoldsNoName(t *testing.T) {
	aud := eval.Exact("sts.amazonaws.com")
	for _, c := range []struct {
		name  string
		pin   eval.Term
		sub   string
		place Place
		state State
	}{
		{"a run one longer, a / after it", eval.Term{"repository": eval.Exact("acme/infra")}, "repo:acme@12345??/*", Outsider, StateUnknown},
		{"a run one longer for five digits", eval.Term{"repository": eval.Exact("acme/infra")}, "repo:acme@1??????/*", Outsider, StateUnknown},
		{"a run as long as the digits, nothing after", eval.Term{"repository": eval.Exact("acme/infra")}, "repo:acme@12????", Yours, StateExact},
		{"a ? for the /, nothing after", eval.Term{"repository": eval.Exact("acme/infra")}, "repo:acme@123456?", Yours, StateExact},
		{"beside repository_owner", eval.Term{"repository_owner": eval.Exact("acme")}, "repo:acme@12345??/*", Outsider, StateUnknown},
		{"a run as long as the id", eval.Term{"repository": eval.Exact("acme/infra")}, "repo:acme@??????/*", Yours, StateExact},
		{"a run one longer before a repository's name", eval.Term{"repository": eval.Exact("acme/infra")}, "repo:acme@12345??infra:*", Yours, StateExact},
		{"a run one longer before a *", eval.Term{"repository": eval.Exact("acme/infra")}, "repo:acme@12345??*", Yours, StateExact},
		{"a * after the id", eval.Term{"repository": eval.Exact("acme/infra")}, "repo:acme@12345*", Yours, StateExact},
		{"another id written out", eval.Term{"repository": eval.Exact("acme/infra")}, "repo:acme@1234567/*", Outsider, StateExact},
		{"the id ending a subject of repository_owner_id:", eval.Term{"repository_owner": eval.Exact("acme")}, "repository_owner_id:12????", Yours, StateExact},
		{"a run two longer, beside a repository it cannot name", eval.Term{"repository": eval.Exact("acme/infra")}, "repo:acme@12??????infra:*", Outsider, StateUnknown},
		{"a run two longer, beside a repository it may name", eval.Term{"repository": eval.Exact("acme/xinfra")}, "repo:acme@12??????infra:*", Yours, StateExact},
		{"a run two longer, beside repository_owner", eval.Term{"repository_owner": eval.Exact("acme")}, "repo:acme@12??????infra:*", Outsider, StateUnknown},
		{"a run for the repository's name and a rune of one after it", eval.Term{"repository": eval.Exact("acme/infra")}, "repo:acme@123456??????a:ref:refs/heads/main", Outsider, StateUnknown},
		{"a run for the repository's name and a : after it", eval.Term{"repository": eval.Exact("acme/infra")}, "repo:acme@123456??????:*", Yours, StateExact},
	} {
		term := maps.Clone(c.pin)
		term["aud"], term["sub"] = aud, like(c.sub)
		p := Classify(grantOf(githubIssuer, term), githubFacts(), declare(t, "github:acme@123456"))
		if !slices.Equal(p.Places, []Place{c.place}) || p.State != c.state {
			t.Errorf("%s: %v placed %s %s, want %s %s", c.name, term, p, p.State, c.place, c.state)
		}
	}
}

// TestARepositoryNoSubjectCarriesHoldsNoNameAway: every token an
// alternative admits is of a repository the pins allow, so a value or
// pattern of the subject holds the name to the declared id only beside a
// repository a subject of it may be of. One that no subject of an allowed
// repository can be, for any owner's id, as repo:acme@??????/app:* beside
// acme/infra, or that admits no token at all, as repo:acme@12345?, which
// ends at the id, carries nothing of the owner, and beside one that
// carries the declared id leaves the grant yours, exact, as it is without
// it; and a subject whose every value carries none leaves the place the
// name pin has alone, as it has without the subject: beside acme/infra,
// repo:acme@654321?nfra:repository_owner_id:123456 carries no id of infra
// in its value read as repo:<name>@<id>/, and 123456 in the one after
// repository_owner_id:, which may be text of the value of a key before
// it; it admits no token of infra, and is yours, exact. So does
// repo:Acme?123456?Infra:* stay yours beside Acme/Infra and Acme/app,
// whose subjects of Acme are all of Infra, and repository_owner_id:12345?:*
// beside acme/app, with each id it may carry declared, beside
// repo:acme@123456/infra:*, which no token of app carries. Every
// repository a list holds is asked, and the name is held only
// where, beside each one a value or pattern may be of, it may carry the
// declared id: repo:acme@12??????infra:* beside acme/infra and acme/app
// carries 1234567 of infra and never 123456, a named outsider, unknown.
// A pattern on the repository, which pins none, leaves the name held only
// by values and patterns that carry no id but the declared one, whatever
// the repository: repo:acme@123456/infra:* is yours beside acme/infr?,
// and repo:acme@12??????infra:* an outsider, unknown.
func TestARepositoryNoSubjectCarriesHoldsNoNameAway(t *testing.T) {
	aud, infra := eval.Exact("sts.amazonaws.com"), eval.Exact("acme/infra")
	list := func(names ...string) eval.StringSet {
		set := eval.None()
		for _, n := range names {
			set = set.Join(eval.Exact(n))
		}
		return set
	}
	sub := func(values ...string) eval.StringSet {
		set := eval.None()
		for _, v := range values {
			set = set.Join(like(v))
		}
		return set
	}
	ten := "github:acme@123456"
	for d := '0'; d <= '9'; d++ {
		ten += "\ngithub:acme@12345" + string(d)
	}
	for _, c := range []struct {
		name     string
		term     eval.Term
		declared string
		place    Place
		state    State
	}{
		{"another repository after an id of ?, beside repository_owner too", eval.Term{"repository": infra, "repository_owner": eval.Exact("acme"), "sub": sub("repo:acme@123456/infra:*", "repo:acme@??????/app:*")}, "github:acme@123456", Yours, StateExact},
		{"another repository after an id of ?", eval.Term{"repository": infra, "sub": sub("repo:acme@123456/infra:*", "repo:acme@??????/app:*")}, "github:acme@123456", Yours, StateExact},
		{"another repository after a ? for the /", eval.Term{"repository": infra, "sub": sub("repo:acme@123456/infra:*", "repo:acme@123456?app:*")}, "github:acme@123456", Yours, StateExact},
		{"another repository after a ? for a digit", eval.Term{"repository": infra, "sub": sub("repo:acme@123456/infra:*", "repo:acme@12345?/app:*")}, "github:acme@123456", Yours, StateExact},
		{"an owner's id beside another repository", eval.Term{"repository": eval.Exact("acme/app"), "sub": sub("repo:acme@123456/infra:*", "repository_owner_id:12345?:*")}, ten, Yours, StateExact},
		{"a ? for the @ and the /, beside a list", eval.Term{"repository": list("Acme/Infra", "Acme/app"), "sub": like("repo:Acme?123456?Infra:*")}, "github:Acme@123456", Yours, StateExact},
		{"another key's id after a value no subject of the repository is", eval.Term{"repository": infra, "sub": like("repo:acme@654321?nfra:repository_owner_id:123456")}, "github:acme@123456", Yours, StateExact},
		{"a member ending at the id", eval.Term{"repository_owner": eval.Exact("acme"), "sub": sub("repo:acme@123456/infra:*", "repo:acme@12345?")}, "github:acme@123456", Yours, StateExact},
		{"a list, a run two longer", eval.Term{"repository": list("acme/infra", "acme/app"), "sub": like("repo:acme@12??????infra:*")}, "github:acme@123456", Outsider, StateUnknown},
		{"a list, a run for the repository's name and a rune after it", eval.Term{"repository": list("acme/infra", "acme/app"), "sub": like("repo:acme@123456??????a:ref:refs/heads/main")}, "github:acme@123456", Outsider, StateUnknown},
		{"a list of two owners' repositories", eval.Term{"repository": list("Acme/nfra", "beta/infra"), "sub": like("repo:acme@12??????infra:*")}, "github:acme@123456", Outsider, StateUnknown},
		{"a list, the id written out", eval.Term{"repository": list("acme/infra", "acme/app"), "sub": like("repo:acme@123456/infra:*")}, "github:acme@123456", Yours, StateExact},
		{"a pattern on the repository, a run two longer", eval.Term{"repository": like("acme/infr?"), "sub": like("repo:acme@12??????infra:*")}, "github:acme@123456", Outsider, StateUnknown},
		{"a pattern on the repository open at the end", eval.Term{"repository": like("acme/infr*"), "sub": like("repo:acme@12??????infra:*")}, "github:acme@123456", Outsider, StateUnknown},
		{"a pattern on the repository, the id written out", eval.Term{"repository": like("acme/infr?"), "sub": like("repo:acme@123456/infra:*")}, "github:acme@123456", Yours, StateExact},
	} {
		term := maps.Clone(c.term)
		term["aud"] = aud
		p := Classify(grantOf(githubIssuer, term), githubFacts(), declare(t, c.declared))
		if !slices.Equal(p.Places, []Place{c.place}) || p.State != c.state {
			t.Errorf("%s: %v placed %s %s, want %s %s", c.name, term, p, p.State, c.place, c.state)
		}
	}
}

// TestARepositoryRemovedMovesNoNameInward: a token of the owner's name
// may be of any repository the grant allows, and a subject holds the name
// to the declared id only where, beside every such repository, wherever
// it may carry some owner's id it may carry the declared one. Beside no
// repository, or one a pattern or an entry no form reads leaves
// unconstrained, that is every repository; so removing the repository
// asks more of the subject, never less, and moves no grant inward. With
// github:acme@123456 declared, repo:acme@12??????infra:* carries 1234567
// of infra and 123456 only of a rune and infra: beside acme/infra, beside
// acme/infra and acme/app, and with the repository removed, beside
// repository_owner acme or not, it is a named outsider, unknown. A
// pattern on the repository pins none, but its tokens are of the
// repositories it allows, and a subject is asked of those alone:
// (repo:a-b@1234?????/infra2/x | repository_owner_id:123456:*) beside
// repository_owner a-b, with github:a-b@123456, is yours, exact, beside
// a-b/inf??, of whose repositories, five runes long, the first carries no
// owner's id; the second carries the declared one. Without the pattern
// the first carries 1234 with a repository of four runes, and the grant
// is a named outsider, unknown: removing the pattern moves it outward.
// repo:acme@12345?/*, and repo:acme@12345?/infra:* beside
// repository_owner acme, carry 123450 to 123459 of whatever repository
// they carry any id of, and with each declared are yours, exact, beside
// acme/* or acme/infr? and without either. A list beside acme/infra that
// holds an entry no form reads, be.ta/app, a bare acme or /app, leaves
// every repository too, whose tokens are not read: beside repository_owner
// acme, repo:acme@1234??????:* carries 1234 with infra, and is a named
// outsider, unknown, as it is without the list. And an intersection may
// admit none of the ids its patterns may carry: repository_owner_id:12345
// and a run of twenty ? may carry 123456, but beside *:ref:refs/heads/main
// admit only 12345; beside repository_owner acme, the holder is in doubt,
// a named outsider, unknown, never yours, exact.
func TestARepositoryRemovedMovesNoNameInward(t *testing.T) {
	facts := githubFacts()
	facts.Tenancy.NamesCaseKnown = true
	ten := "github:acme@123456"
	for d := '0'; d <= '9'; d++ {
		ten += "\ngithub:acme@12345" + string(d)
	}
	owner := eval.Exact("acme")
	meet := like("repository_owner_id:12345" + strings.Repeat("?", 20)).Meet(like("*:ref:refs/heads/main"))
	for _, c := range []struct {
		name     string
		term     eval.Term
		declared string
		place    Place
		state    State
		// outward is set where the grant without its repository is a
		// named outsider, unknown, farther out than with it
		outward bool
	}{
		{"a list, a run two longer", eval.Term{"repository": either(eval.Exact("acme/infra"), eval.Exact("acme/app")), "sub": like("repo:acme@12??????infra:*")}, "github:acme@123456", Outsider, StateUnknown, false},
		{"one repository, a run two longer", eval.Term{"repository": eval.Exact("acme/infra"), "sub": like("repo:acme@12??????infra:*")}, "github:acme@123456", Outsider, StateUnknown, false},
		{"one repository beside repository_owner, a run two longer", eval.Term{"repository": eval.Exact("acme/infra"), "repository_owner": owner, "sub": like("repo:acme@12??????infra:*")}, "github:acme@123456", Outsider, StateUnknown, false},
		{"a pattern, a run into a repository it does not allow", eval.Term{"repository": like("a-b/inf??"), "repository_owner": eval.Exact("a-b"), "sub": either(like("repo:a-b@1234?????/infra2/x"), like("repository_owner_id:123456:*"))}, "github:a-b@123456", Yours, StateExact, true},
		{"a pattern open after the owner, a ? for the id's last digit", eval.Term{"repository": like("acme/*"), "sub": like("repo:acme@12345?/*")}, ten, Yours, StateExact, false},
		{"a pattern beside repository_owner, a ? for the id's last digit", eval.Term{"repository": like("acme/infr?"), "repository_owner": owner, "sub": like("repo:acme@12345?/infra:*")}, ten, Yours, StateExact, false},
		{"a list holding a name of an owner no form reads", eval.Term{"repository": either(eval.Exact("acme/infra"), eval.Exact("be.ta/app")), "repository_owner": owner, "sub": like("repo:acme@1234??????:*")}, "github:acme@123456", Outsider, StateUnknown, false},
		{"a list holding an owner's name alone", eval.Term{"repository": either(eval.Exact("acme/infra"), eval.Exact("acme")), "repository_owner": owner, "sub": like("repo:acme@1234??????:*")}, "github:acme@123456", Outsider, StateUnknown, false},
		{"a list holding a repository's name alone", eval.Term{"repository": either(eval.Exact("acme/infra"), eval.Exact("/app")), "repository_owner": owner, "sub": like("repo:acme@1234??????:*")}, "github:acme@123456", Outsider, StateUnknown, false},
		{"an intersection admitting another id", eval.Term{"repository_owner": owner, "sub": meet}, "github:acme@123456", Outsider, StateUnknown, false},
		{"an intersection beside a repository", eval.Term{"repository": eval.Exact("acme/infra"), "repository_owner": owner, "sub": meet}, "github:acme@123456", Outsider, StateUnknown, false},
	} {
		term := maps.Clone(c.term)
		term["aud"] = eval.Exact("sts.amazonaws.com")
		p := Classify(grantOf(githubIssuer, term), facts, declare(t, c.declared))
		if !slices.Equal(p.Places, []Place{c.place}) || p.State != c.state {
			t.Errorf("%s: %v placed %s %s, want %s %s", c.name, term, p, p.State, c.place, c.state)
		}
		delete(term, "repository")
		place, state := c.place, c.state
		if c.outward {
			place, state = Outsider, StateUnknown
		}
		q := Classify(grantOf(githubIssuer, term), facts, declare(t, c.declared))
		if !slices.Equal(q.Places, []Place{place}) || q.State != state {
			t.Errorf("%s, the repository removed: %v placed %s %s, want %s %s", c.name, term, q, q.State, place, state)
		}
	}
}

// TestAFactTheCensusDoesNotHoldHoldsNoNameToAnID: a subject holds a name
// to the declared id only where, beside every repository its tokens may
// be of, wherever it may carry some owner's id in some reading of the
// facts the census does not hold, it may carry the declared one in every
// reading of them; so forgetting a fact asks more of the subject, never
// less, and moves no grant inward. With github:acme@123456 declared,
// repo:acme@123456????app:* beside acme/app, repository_owner acme or not,
// carries 123456789 of app, and 123456 only of a repository whose name
// goes on after app with an a, or, where the census does not say which
// runes a repository's name holds, may end there: a named outsider,
// unknown, and as much with the repository's characters forgotten. Where
// names compare exactly, repo:Acm?@123456/infra:* beside acme/infra
// writes a name that is not acme and may be read through a ? for the /:
// it holds the name to the declared id only where it carries nothing, and
// it carries 123456 of infra; a named outsider, unknown. With the case
// rule forgotten acme may be Acme, and may not: it is no nearer, nor where
// the census does not say, as GitHub's does not. Beside repository_owner
// acme with only github:@123456 declared, repo:ACM?@123456/infra:* holds
// every token of acme to that id only if ACMe may be acme: where names
// compare exactly, or the rule is not known, a named outsider, unknown;
// where they are one owner in every casing, yours, exact. Each is placed
// as said, and no fact forgotten moves it inward.
func TestAFactTheCensusDoesNotHoldHoldsNoNameToAnID(t *testing.T) {
	exactly, folding := githubFacts(), githubFacts()
	exactly.Tenancy.NamesCaseKnown = true
	folding.Tenancy.NamesCaseKnown, folding.Tenancy.NamesIgnoreCase = true, true
	aud := eval.Exact("sts.amazonaws.com")
	for _, c := range []struct {
		name     string
		term     eval.Term
		facts    Facts
		declared string
		place    Place
		state    State
	}{
		{"a run over the / and the repository's name", eval.Term{"aud": aud, "repository": eval.Exact("acme/app"), "sub": like("repo:acme@123456????app:*")}, githubFacts(), "github:acme@123456", Outsider, StateUnknown},
		{"a run over the / and the repository's name, beside repository_owner", eval.Term{"aud": aud, "repository": eval.Exact("acme/app"), "repository_owner": eval.Exact("acme"), "sub": like("repo:acme@123456????app:*")}, githubFacts(), "github:acme@123456", Outsider, StateUnknown},
		{"a ? for the name's last rune, names compared exactly", eval.Term{"aud": aud, "repository": eval.Exact("acme/infra"), "sub": like("repo:Acm?@123456/infra:*")}, exactly, "github:acme@123456", Outsider, StateUnknown},
		{"a ? for the name's last rune, the rule unknown", eval.Term{"aud": aud, "repository": eval.Exact("acme/infra"), "sub": like("repo:Acm?@123456/infra:*")}, githubFacts(), "github:acme@123456", Outsider, StateUnknown},
		{"another casing, an id declared alone, names compared exactly", eval.Term{"aud": aud, "repository_owner": eval.Exact("acme"), "sub": like("repo:ACM?@123456/infra:*")}, exactly, "github:@123456", Outsider, StateUnknown},
		{"another casing, an id declared alone, the rule unknown", eval.Term{"aud": aud, "repository_owner": eval.Exact("acme"), "sub": like("repo:ACM?@123456/infra:*")}, githubFacts(), "github:@123456", Outsider, StateUnknown},
		{"another casing, an id declared alone, one owner in every casing", eval.Term{"aud": aud, "repository_owner": eval.Exact("acme"), "sub": like("repo:ACM?@123456/infra:*")}, folding, "github:@123456", Yours, StateExact},
	} {
		g, declared := grantOf(githubIssuer, c.term), declare(t, c.declared)
		before := Classify(g, c.facts, declared)
		if !slices.Equal(before.Places, []Place{c.place}) || before.State != c.state {
			t.Errorf("%s: %v placed %s %s, want %s %s", c.name, c.term, before, before.State, c.place, c.state)
		}
		for _, u := range unverifications {
			facts := c.facts
			tenancy := *facts.Tenancy
			facts.Tenancy = &tenancy
			u.forget(&facts)
			if failure := judgeForget(u.name, before, Classify(g, facts, declared)); failure != "" {
				t.Errorf("%s: %v: %s", c.name, c.term, failure)
			}
		}
	}
}

// TestAnIntersectionWhereAPatternOfItWritesAnIDIsInDoubt: a pattern of an
// intersection says what ids it may carry, not what the intersection
// may, and none is read as holding the intersection to the declared id:
// where one writes an owner's id, the holder is in doubt. A pattern whose
// every id is the declared one, read after a * or a ? or a later key,
// says nothing of the id at the head of the subject, which the other
// pattern may write: with github:acme@123456 declared, beside
// repository_owner acme, repository_owner_id:99999* met with
// *:repository_owner_id:123456:*, *:repository_owner_id:123456,
// *repo:acme@123456/* or *?repo:acme@123456/* admits a token of
// 99999123, whose subject writes 123456 later, as does one met with
// *:repository_owner_id:, which carries no id, or *repo:beta@1/*, whose
// name cannot be acme; each a named outsider, unknown. So, until an
// intersection is read whole, are repo:acme@123456/* met with
// repo:acme@*/infra@*; repo:acme/infra:repository_owner_id:123456:* met
// with *:ref:refs/heads/main; *repo:acme@123456/* met with it, beside
// acme/infra too; repo:acme/* met with *:repository_owner_id:123456:*,
// with repository_owner and without it; repo:acme@* met with
// repo:ac?e@654321/*, which admits only 654321; and
// repo:acme@12345?/infra:* met with *:ref:refs/heads/main, which may
// carry 123450 to 123459. Of these, repo:acme@123456/* met with
// repo:acme@*/infra@* admits only tokens of 123456, the / closing the id,
// and read whole would be yours, exact: its doubt is a gap, outward, since
// 9ec1469, which 1838110 lifted and 2506e92 restored.
func TestAnIntersectionWhereAPatternOfItWritesAnIDIsInDoubt(t *testing.T) {
	aud, owner := eval.Exact("sts.amazonaws.com"), eval.Exact("acme")
	main, head := like("*:ref:refs/heads/main"), like("repository_owner_id:99999*")
	for _, c := range []struct {
		name string
		term eval.Term
	}{
		{"another id at the head met with the id after a later key", eval.Term{"aud": aud, "repository_owner": owner, "sub": head.Meet(like("*:repository_owner_id:123456:*"))}},
		{"another id at the head met with the id at the end", eval.Term{"aud": aud, "repository_owner": owner, "sub": head.Meet(like("*:repository_owner_id:123456"))}},
		{"another id at the head met with the id anywhere", eval.Term{"aud": aud, "repository_owner": owner, "sub": head.Meet(like("*repo:acme@123456/*"))}},
		{"another id at the head met with the id after a ?", eval.Term{"aud": aud, "repository_owner": owner, "sub": head.Meet(like("*?repo:acme@123456/*"))}},
		{"another id at the head met with a key that carries no id", eval.Term{"aud": aud, "repository_owner": owner, "sub": head.Meet(like("*:repository_owner_id:"))}},
		{"another id at the head met with another name", eval.Term{"aud": aud, "repository_owner": owner, "sub": head.Meet(like("*repo:beta@1/*"))}},
		{"an id written out met with an id any, a gap", eval.Term{"aud": aud, "repository_owner": owner, "sub": like("repo:acme@123456/*").Meet(like("repo:acme@*/infra@*"))}},
		{"an id after a later key met with a ref", eval.Term{"aud": aud, "repository_owner": owner, "sub": like("repo:acme/infra:repository_owner_id:123456:*").Meet(main)}},
		{"an id anywhere met with a ref", eval.Term{"aud": aud, "repository_owner": owner, "sub": like("*repo:acme@123456/*").Meet(main)}},
		{"an id anywhere met with a ref, beside a repository", eval.Term{"aud": aud, "repository_owner": owner, "repository": eval.Exact("acme/infra"), "sub": like("*repo:acme@123456/*").Meet(main)}},
		{"a name met with an id after a later key", eval.Term{"aud": aud, "repository_owner": owner, "sub": like("repo:acme/*").Meet(like("*:repository_owner_id:123456:*"))}},
		{"a name met with an id after a later key, the subject alone", eval.Term{"aud": aud, "sub": like("repo:acme/*").Meet(like("*:repository_owner_id:123456:*"))}},
		{"an id any met with another id", eval.Term{"aud": aud, "sub": like("repo:acme@*").Meet(like("repo:ac?e@654321/*"))}},
		{"a ? for the id's last digit met with a ref", eval.Term{"aud": aud, "repository_owner": owner, "sub": like("repo:acme@12345?/infra:*").Meet(main)}},
	} {
		p := Classify(grantOf(githubIssuer, c.term), githubFacts(), declare(t, "github:acme@123456"))
		if !slices.Equal(p.Places, []Place{Outsider}) || p.State != StateUnknown {
			t.Errorf("%s: %v placed %s %s, want %s %s", c.name, c.term, p, p.State, Outsider, StateUnknown)
		}
	}
}

// TestAPatternOnTheRepositoryAsksTheDeclaredIDOfTheRepositoriesItAllows:
// beside a pattern on the repository, every token is of a repository it
// allows, and a subject is asked whether it may carry the declared id
// beside those alone. With github:acme@12345 declared,
// repo:acme@12345?I?fra:* beside acme/I* carries no id but 12345, its
// first ? the /, of a repository I<a rune>fra; and repo:acme@12345???
// beside acme/?? and repository_owner acme carries none but 12345, of a
// repository of two runes: each yours, exact. A pattern whose * stands
// first after the owner's name, acme/*fra, is read as allowing any name
// at all, as cutBegin reads a *, and repo:acme@12345?I?fra:* beside it
// is a named outsider, unknown, though it too admits only 12345: a gap.
func TestAPatternOnTheRepositoryAsksTheDeclaredIDOfTheRepositoriesItAllows(t *testing.T) {
	aud := eval.Exact("sts.amazonaws.com")
	for _, c := range []struct {
		name  string
		term  eval.Term
		place Place
		state State
	}{
		{"a * after a rune", eval.Term{"aud": aud, "repository": like("acme/I*"), "sub": like("repo:acme@12345?I?fra:*")}, Yours, StateExact},
		{"two ?, beside repository_owner", eval.Term{"aud": aud, "repository_owner": eval.Exact("acme"), "repository": like("acme/??"), "sub": like("repo:acme@12345???")}, Yours, StateExact},
		{"a * first, a gap", eval.Term{"aud": aud, "repository": like("acme/*fra"), "sub": like("repo:acme@12345?I?fra:*")}, Outsider, StateUnknown},
	} {
		p := Classify(grantOf(githubIssuer, c.term), githubFacts(), declare(t, "github:acme@12345"))
		if !slices.Equal(p.Places, []Place{c.place}) || p.State != c.state {
			t.Errorf("%s: %v placed %s %s, want %s %s", c.name, c.term, p, p.State, c.place, c.state)
		}
	}
}

// TestAValueAddedToTheSubjectMovesANameInward, a gap, inward as the
// subject widens: adding a value to a subject's list asks no less of the
// grant, yet may move it from a named outsider, unknown, to yours, exact,
// the narrower list's place being the outward one. Where names compare
// exactly, with github:a1@123456, github:@123456 and github:beta@654321
// declared, beside repository_owner a1, the subject
// repo:a1@1234567/Infra:ref:refs/heads/main or
// repo:a1@123456?I?Fra:environment:prod writes 1234567 whole, and the
// name pin is a named outsider, unknown; add repo:a1@12345*ra:*, which,
// joined into the list, takes in the value that wrote 1234567, and that
// value is read no more: yours, exact. So beside the repository a1/Infra,
// since 95b8f1a, and beside the pattern a1/I*, since 2506e92.
func TestAValueAddedToTheSubjectMovesANameInward(t *testing.T) {
	facts := githubFacts()
	facts.Tenancy.NamesCaseKnown = true
	const declared = "github:a1@123456\ngithub:@123456\ngithub:beta@654321"
	sub := either(eval.Exact("repo:a1@1234567/Infra:ref:refs/heads/main"), like("repo:a1@123456?I?Fra:environment:prod"))
	added := like("repo:a1@12345*ra:*")
	for _, c := range []struct {
		name       string
		repository eval.StringSet
	}{
		{"beside a1/Infra, a gap", eval.Exact("a1/Infra")},
		{"beside a1/I*, a gap", like("a1/I*")},
	} {
		term := eval.Term{"aud": eval.Exact("sts.amazonaws.com"), "repository_owner": eval.Exact("a1"), "repository": c.repository, "sub": sub}
		p := Classify(grantOf(githubIssuer, term), facts, declare(t, declared))
		if !slices.Equal(p.Places, []Place{Outsider}) || p.State != StateUnknown {
			t.Errorf("%s: %v placed %s %s, want %s %s", c.name, term, p, p.State, Outsider, StateUnknown)
		}
		term["sub"] = either(sub, added)
		q := Classify(grantOf(githubIssuer, term), facts, declare(t, declared))
		if !slices.Equal(q.Places, []Place{Yours}) || q.State != StateExact {
			t.Errorf("%s, a value added: %v placed %s %s, want %s %s", c.name, term, q, q.State, Yours, StateExact)
		}
	}
}

// TestAShorterRunOfQuestionMarksMovesANameInward, a gap, inward as the
// subject widens, since 9ec1469: beside repository_owner acme, with
// github:acme@654321 declared, and github:@654321 beside it or not,
// repo:acme@ and eight ? and a * is a named outsider, unknown, and the
// same with seven ?, which admits every subject the eight admit and more,
// is yours, exact: the place of the longer run is the outward one. A
// subject that may carry another id is held to the declared one where a
// * stands within two runes after it, or where it may carry no other id,
// and that reading is not monotone in the length of the run.
func TestAShorterRunOfQuestionMarksMovesANameInward(t *testing.T) {
	for _, declared := range []string{"github:acme@654321", "github:acme@654321\ngithub:@654321"} {
		for _, c := range []struct {
			name  string
			run   int
			place Place
			state State
		}{
			{"eight ?, a gap", 8, Outsider, StateUnknown},
			{"seven ?, a gap", 7, Yours, StateExact},
		} {
			term := eval.Term{"aud": eval.Exact("sts.amazonaws.com"), "repository_owner": eval.Exact("acme"), "sub": like("repo:acme@" + strings.Repeat("?", c.run) + "*")}
			p := Classify(grantOf(githubIssuer, term), githubFacts(), declare(t, declared))
			if !slices.Equal(p.Places, []Place{c.place}) || p.State != c.state {
				t.Errorf("%s: %v declared %q, placed %s %s, want %s %s", c.name, term, declared, p, p.State, c.place, c.state)
			}
		}
	}
}

// TestDeclaringAnIDBesideANameDeclaredAloneMovesAGrantOutward, a gap,
// outward as more is declared, since 7eb8368: TestDeclaringOnlyMovesInward
// means that declaring more moves no grant outward, yet an id declared
// beside a name declared alone holds the name to that id. Beside the
// repository acme/infra, repo:acme@654321/infra:* is yours, exact, with
// github:acme declared, and with github:acme@123456 declared beside it a
// named outsider, exact, its subject writing an id the declaration does
// not: the place with the id declared is the outward one.
func TestDeclaringAnIDBesideANameDeclaredAloneMovesAGrantOutward(t *testing.T) {
	term := eval.Term{"aud": eval.Exact("sts.amazonaws.com"), "repository": eval.Exact("acme/infra"), "sub": like("repo:acme@654321/infra:*")}
	for _, c := range []struct {
		name     string
		declared string
		place    Place
		state    State
	}{
		{"the name declared alone, a gap", "github:acme", Yours, StateExact},
		{"the name declared with an id beside it, a gap", "github:acme\ngithub:acme@123456", Outsider, StateExact},
	} {
		p := Classify(grantOf(githubIssuer, term), githubFacts(), declare(t, c.declared))
		if !slices.Equal(p.Places, []Place{c.place}) || p.State != c.state {
			t.Errorf("%s: %v declared %q, placed %s %s, want %s %s", c.name, term, c.declared, p, p.State, c.place, c.state)
		}
	}
}

// TestAnExactRepositoryIsReadNarrowerWhereTheCensusHoldsNoRepositoryCharacters,
// a gap, outward on the exact repository, since 1838110: where the census
// does not say which runes a repository's name holds, a repository pinned
// exactly asks the subject more than a pattern on the repository, or no
// repository, does, so removing the repository, or widening it to a
// pattern, moves the grant inward. With names one owner in every casing
// and github:acme@123456 and github:beta@654321 declared,
// repo:acme@123456?infra2:* is a named outsider, unknown, beside
// acme/Infra2, and yours, exact, with no repository; with the case rule
// not known and github:acme@123456 declared,
// repo:acme@12345??I?fra:environment:prod is a named outsider, unknown,
// beside acme/infra, and yours, exact, beside acme/in*, the second since
// 2506e92. GitHub's census records the repository's characters, and with
// it each is yours, exact, both ways: no census shipped reaches the gap.
func TestAnExactRepositoryIsReadNarrowerWhereTheCensusHoldsNoRepositoryCharacters(t *testing.T) {
	aud := eval.Exact("sts.amazonaws.com")
	folding := githubFacts()
	folding.Tenancy.NamesCaseKnown, folding.Tenancy.NamesIgnoreCase = true, true
	a, b := like("repo:acme@123456?infra2:*"), like("repo:acme@12345??I?fra:environment:prod")
	for _, c := range []struct {
		name         string
		facts        Facts
		declared     string
		exact, wider eval.Term
	}{
		{"a ? for the /, the repository removed, a gap", folding, "github:acme@123456\ngithub:beta@654321", eval.Term{"aud": aud, "repository": eval.Exact("acme/Infra2"), "sub": a}, eval.Term{"aud": aud, "sub": a}},
		{"two ? after 12345, the repository widened to a pattern, a gap", githubFacts(), "github:acme@123456", eval.Term{"aud": aud, "repository": eval.Exact("acme/infra"), "sub": b}, eval.Term{"aud": aud, "repository": like("acme/in*"), "sub": b}},
	} {
		census := c.facts
		forgotten := c.facts
		tenancy := *forgotten.Tenancy
		tenancy.RepositoryCharacters = nil
		forgotten.Tenancy = &tenancy
		for _, r := range []struct {
			name  string
			facts Facts
			term  eval.Term
			place Place
			state State
		}{
			{"the characters not held, the repository exact", forgotten, c.exact, Outsider, StateUnknown},
			{"the characters not held, the repository wider", forgotten, c.wider, Yours, StateExact},
			{"the census, the repository exact", census, c.exact, Yours, StateExact},
			{"the census, the repository wider", census, c.wider, Yours, StateExact},
		} {
			p := Classify(grantOf(githubIssuer, r.term), r.facts, declare(t, c.declared))
			if !slices.Equal(p.Places, []Place{r.place}) || p.State != r.state {
				t.Errorf("%s, %s: %v placed %s %s, want %s %s", c.name, r.name, r.term, p, p.State, r.place, r.state)
			}
		}
	}
}

// TestAnIntersectionOfRepositoryPatternsIsReadWithoutTheirRepositories, a
// gap, outward on the intersection, since 2506e92: a pattern on the
// repository asks the subject of the repositories it allows alone, but an
// intersection of two patterns is read as allowing any repository, so
// removing one of its patterns moves the grant inward. Where names compare
// exactly, with github:a1@123456 declared, beside repository_owner a1,
// repo:a1@123456?I?Fra:environment:prod is yours, exact, beside a1/I*,
// and a named outsider, unknown, beside a1/I* met with *a. No real input
// reaches it: AWS reads no second operator on the repository, and Google
// Cloud's CEL writes the intersection (startsWith and endsWith on
// assertion.repository) but no ? into the subject, and with no ? the
// subject is read alike beside the intersection and beside one pattern.
func TestAnIntersectionOfRepositoryPatternsIsReadWithoutTheirRepositories(t *testing.T) {
	facts := githubFacts()
	facts.Tenancy.NamesCaseKnown = true
	for _, c := range []struct {
		name       string
		repository eval.StringSet
		place      Place
		state      State
	}{
		{"a1/I* met with *a, a gap", like("a1/I*").Meet(like("*a")), Outsider, StateUnknown},
		{"a1/I* alone, a gap", like("a1/I*"), Yours, StateExact},
	} {
		term := eval.Term{"aud": eval.Exact("sts.amazonaws.com"), "repository_owner": eval.Exact("a1"), "repository": c.repository, "sub": like("repo:a1@123456?I?Fra:environment:prod")}
		p := Classify(grantOf(githubIssuer, term), facts, declare(t, "github:a1@123456"))
		if !slices.Equal(p.Places, []Place{c.place}) || p.State != c.state {
			t.Errorf("%s: %v placed %s %s, want %s %s", c.name, term, p, p.State, c.place, c.state)
		}
	}
}

// TestAFormOfNoPartsHoldsNoName: a form the census records that names an
// owner and writes no part of it cannot show where a name ends, and holds
// the tokens of none to an id; the registry never builds one, but facts
// given by hand may. Beside repository_owner acme, with github:@123456
// declared, a subject repo:x* is read by every form the census records as
// it is placed with GitHub's own; it never fails to be read.
func TestAFormOfNoPartsHoldsNoName(t *testing.T) {
	facts := githubFacts()
	facts.Tenancy.SubjectForms = append(facts.Tenancy.SubjectForms, SubjectForm{Lead: "repo:", Scope: ScopeOwner})
	term := eval.Term{"aud": eval.Exact("sts.amazonaws.com"), "repository_owner": eval.Exact("acme"), "sub": like("repo:x*")}
	want := Classify(grantOf(githubIssuer, term), githubFacts(), declare(t, "github:@123456"))
	var p Placement
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("%v beside a form of no parts: placing it panicked: %v", term, r)
			}
		}()
		p = Classify(grantOf(githubIssuer, term), facts, declare(t, "github:@123456"))
	}()
	if !slices.Equal(p.Places, want.Places) || p.State != want.State || slices.Contains(p.Places, Yours) {
		t.Errorf("%v beside a form of no parts: placed %s %s, want %s %s, as GitHub's own forms place it", term, p, p.State, want, want.State)
	}
}

// TestAnOwnerIDReadExactlySettlesAnOwnerDeclaredByIDAlone: an owner
// declared by its id alone may be the owner a name pins, a subject's owner
// part or the owner part of a repository's name, since the declaration
// does not say what it is called; a constraint on the owner's id beside
// the pin settles it where it was read exactly and holds out the declared
// id, whether or not it pins an owner: StringEquals of a value that is no
// owner's id, as repo:acme/* is, or of another id, and a pattern whose
// every match is known, as StringLike of 99*. It never settles it from an
// IfExists or an operator the parser does not read, which leave the claim
// unread, nor where the constraint admits the declared id, as a pattern
// or a list holding it does: there the outsider stays unknown.
func TestAnOwnerIDReadExactlySettlesAnOwnerDeclaredByIDAlone(t *testing.T) {
	declared := declare(t, "github:@123456")
	for _, pin := range []policyCondition{
		{"StringLike", githubKey + "sub", []string{"repo:beta/*"}},
		{"StringEquals", githubKey + "repository", []string{"beta/infra"}},
	} {
		for _, c := range []struct {
			name    string
			ownerID policyCondition
			state   State
		}{
			{"StringEquals of no owner's id", policyCondition{"StringEquals", githubKey + "repository_owner_id", []string{"repo:acme/*"}}, StateExact},
			{"StringEquals of another id", policyCondition{"StringEquals", githubKey + "repository_owner_id", []string{"999"}}, StateExact},
			{"a pattern that cannot match the id", policyCondition{"StringLike", githubKey + "repository_owner_id", []string{"99*"}}, StateExact},
			{"an IfExists", policyCondition{"StringEqualsIfExists", githubKey + "repository_owner_id", []string{"999"}}, StateUnknown},
			{"ForAllValues", policyCondition{"ForAllValues:StringLike", githubKey + "repository_owner_id", []string{"999"}}, StateUnknown},
			{"an operator the parser does not read", policyCondition{"NumericEquals", githubKey + "repository_owner_id", []string{"999"}}, StateUnknown},
			{"a pattern that matches the id", policyCondition{"StringLike", githubKey + "repository_owner_id", []string{"12*"}}, StateUnknown},
			{"a list holding the id", policyCondition{"StringEquals", githubKey + "repository_owner_id", []string{"123456", "999"}}, StateUnknown},
		} {
			s := policyStatement{sid: "S1", effect: "Allow", principal: policyPrincipals[0], action: policyActions[0], conditions: []policyCondition{pin, c.ownerID}}
			_, placed := placeAll(t, renderPolicy(t, []policyStatement{s}), declared)
			if len(placed) != 1 || !slices.Equal(placed[0].Places, []Place{Outsider}) || placed[0].State != c.state {
				t.Errorf("%s beside %+v, github:@123456 declared: placed %v, want an outsider, %s", c.name, pin, placed, c.state)
			}
		}
	}
}

// TestASubjectMatchedIgnoringCaseIsUnknownWhileTheCaseRuleIsUnverified: a
// subject matched ignoring case admits the owner it names in every casing.
// While the census does not say that names differing in case alone are one
// owner, another casing may be another owner: the pin names acme, the
// place stays unknown, and declaring acme does not make it yours. Where
// names compare exactly, the other casings are other owners the pin does
// not name, and the place stays unknown too. Where names are unique
// regardless of case, every casing is acme and the place is exact. An
// alternative of a union matched so leaves the union open the same way; a
// pattern of an intersection that pins exactly closes it, as a pin beside
// it on another claim decides on its own; and a value that names no owner
// is read as a condition not read, never as the platform, exact.
func TestASubjectMatchedIgnoringCaseIsUnknownWhileTheCaseRuleIsUnverified(t *testing.T) {
	const main = "repo:acme/infra:ref:refs/heads/main"
	anyCase := eval.Term{"sub": eval.IgnoringCase(main)}
	exactly, ignoringCase := githubFacts(), githubFacts()
	exactly.Tenancy.NamesCaseKnown = true
	ignoringCase.Tenancy.NamesCaseKnown, ignoringCase.Tenancy.NamesIgnoreCase = true, true
	for _, c := range []struct {
		name     string
		facts    Facts
		term     eval.Term
		declared string
		place    Place
		state    State
		basis    Basis
	}{
		{"an unverified case rule", githubFacts(), anyCase, "", Outsider, StateUnknown, Pinned},
		{"an unverified case rule, the owner declared", githubFacts(), anyCase, "github:acme", Outsider, StateUnknown, Pinned},
		{"an unverified case rule, declared in another case", githubFacts(), anyCase, "github:ACME", Outsider, StateUnknown, Pinned},
		{"names that compare exactly", exactly, anyCase, "", Outsider, StateUnknown, Pinned},
		{"names that compare exactly, the owner declared", exactly, anyCase, "github:acme", Outsider, StateUnknown, Pinned},
		{"names unique regardless of case", ignoringCase, anyCase, "", Outsider, StateExact, Pinned},
		{"names unique regardless of case, the owner declared", ignoringCase, anyCase, "github:acme", Yours, StateExact, Pinned},
		{"names unique regardless of case, declared in another case", ignoringCase, anyCase, "github:ACME", Yours, StateExact, Pinned},
		{"a union with an exact alternative, both owners declared", githubFacts(),
			eval.Term{"sub": eval.IgnoringCase(main).Join(eval.Exact("repo:beta/infra:ref:refs/heads/main"))},
			"github:acme\ngithub:beta", Outsider, StateUnknown, Pinned},
		{"an intersection with a pattern that pins exactly, the owner declared", githubFacts(),
			eval.Term{"sub": eval.IgnoringCase(main).Meet(like("repo:acme/*"))},
			"github:acme", Yours, StateExact, Pinned},
		{"beside an exact pin on another claim, its owner declared", githubFacts(),
			eval.Term{"sub": eval.IgnoringCase(main), "repository_owner": eval.Exact("acme")},
			"github:acme", Yours, StateExact, Pinned},
		{"a value that names no owner", githubFacts(), eval.Term{"sub": eval.IgnoringCase("anything")}, "", Platform, StateUnknown, UnreadConstraint},
	} {
		p := Classify(grantOf(githubIssuer, c.term), c.facts, declare(t, c.declared))
		if !slices.Equal(p.Places, []Place{c.place}) || p.State != c.state {
			t.Errorf("%s: declared %q, placed %s %s, want %s %s", c.name, c.declared, p, p.State, c.place, c.state)
			continue
		}
		if basis := p.Populations[0].Basis; basis != c.basis {
			t.Errorf("%s: declared %q, basis %v, want %v", c.name, c.declared, basis, c.basis)
		}
		if c.place != Platform && !slices.ContainsFunc(p.Owners, func(o Owner) bool { return o.Value == "acme" && o.Kind == KindName }) {
			t.Errorf("%s: declared %q, owners %v, want acme named", c.name, c.declared, p.Owners)
		}
	}
}

// TestANameDeclaredInAnotherCaseRaisesNoDoubtOutsideItsNamespace: the case
// rule compares names within the namespace a declaration is written for.
// An owner of another namespace, or of none the census records, is another
// owner than github:ACME, as it is another owner than github:acme, and the
// outsider stays exact. Of a grant with one alternative pinned to acme and
// one to the declared beta@654321, the outsider is unknown while the
// namespace is GitHub's, and is two exact outsiders where no declaration
// reaches either.
func TestANameDeclaredInAnotherCaseRaisesNoDoubtOutsideItsNamespace(t *testing.T) {
	byName := eval.Term{"repository_owner": eval.Exact("acme")}
	for _, namespace := range []Namespace{"ghes", ""} {
		facts := githubFacts()
		facts.Namespace = namespace
		for _, declared := range []string{"github:ACME", "github:acme"} {
			p := Classify(grantOf(githubIssuer, byName), facts, declare(t, declared))
			if !slices.Equal(p.Places, []Place{Outsider}) || p.State != StateExact {
				t.Errorf("namespace %q: declared %s, placed %s %s, want outsider exact", namespace, declared, p, p.State)
			}
		}
	}

	type alternative struct {
		term  int
		place Place
		state State
	}
	acme := eval.Term{
		"repository_owner": eval.Exact("acme"), "repository_owner_id": eval.Exact("123456"),
		"repository": eval.Exact("acme/infra"), "repository_id": eval.Exact("456789"),
	}
	beta := eval.Term{
		"repository_owner": eval.Exact("beta"), "repository_owner_id": eval.Exact("654321"),
		"repository": eval.Exact("beta/infra"),
	}
	grant := grantOf(githubIssuer, acme, beta)
	declared := declare(t, "github:beta@654321\ngithub:ACME")
	unrecorded := githubFacts()
	unrecorded.Namespace = ""
	for _, c := range []struct {
		name  string
		facts Facts
		want  []alternative
	}{
		{"GitHub's namespace", githubFacts(), []alternative{{0, Outsider, StateUnknown}, {1, Yours, StateExact}}},
		{"no namespace", unrecorded, []alternative{{0, Outsider, StateExact}, {1, Outsider, StateExact}}},
	} {
		p := Classify(grant, c.facts, declared)
		got := make([]alternative, len(p.Populations))
		for i, pop := range p.Populations {
			got[i] = alternative{pop.Term, pop.Place, pop.State}
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: declared github:beta@654321 and github:ACME, alternatives placed %v, want %v", c.name, got, c.want)
		}
	}
}

// TestStateOfAPlace: a place is exact only when verified facts and
// constraints read exactly decide it. An Unknown on a claim that could pin,
// a grant widened as a whole, a caveat on the subject, missing tenancy
// facts or owner characters all leave an unpinned grant's place unknown; an
// Unknown on a claim that cannot pin, or a caveat beside a pin, does not. A
// caveat leaves the place unknown whether or not the claim it is on was
// also constrained in a way that pins nothing, and whether the key it was
// filed under spells the claim or only may, in letters AWS might fold onto
// it or through a variable in the key.
func TestStateOfAPlace(t *testing.T) {
	noCharacters := githubFacts()
	noCharacters.Tenancy.OwnerCharacters = nil
	noTenancy := githubFacts()
	noTenancy.Tenancy = nil
	unknown := eval.Unknown("not read")
	caveat := func(g trust.Grant, claim trust.ClaimKey) trust.Grant {
		g.Admits = g.Admits.WithCaveat(eval.Caveat{Claim: claim, Reason: "not read", Source: "test"})
		return g
	}
	cases := []struct {
		name  string
		facts Facts
		grant trust.Grant
		place Place
		state State
		basis Basis
	}{
		{"nothing pins, all read", githubFacts(), grantOf(githubIssuer, eval.Term{"sub": like("repo:acme*")}), Platform, StateExact, Unpinned},
		{"nothing constrained", githubFacts(), grantOf(githubIssuer, eval.Term{}), Platform, StateExact, Unpinned},
		{"the subject unread", githubFacts(), grantOf(githubIssuer, eval.Term{"sub": unknown, "aud": eval.Exact("sts.amazonaws.com")}), Platform, StateUnknown, UnreadConstraint},
		{"an owner claim unread", githubFacts(), grantOf(githubIssuer, eval.Term{"sub": like("repo:acme*"), "repository_owner": unknown}), Platform, StateUnknown, UnreadConstraint},
		{"a claim that cannot pin, unread", githubFacts(), grantOf(githubIssuer, eval.Term{"sub": like("repo:acme*"), "actor": unknown}), Platform, StateExact, Unpinned},
		{"the grant widened as a whole", githubFacts(), caveat(grantOf(githubIssuer, eval.Term{}), ""), Platform, StateUnknown, UnreadConstraint},
		{"a caveat on the absent subject", githubFacts(), caveat(grantOf(githubIssuer, eval.Term{"aud": eval.Exact("x")}), "sub"), Platform, StateUnknown, UnreadConstraint},
		{"a caveat on an absent owner claim", githubFacts(), caveat(grantOf(githubIssuer, eval.Term{"sub": like("repo:acme*")}), "repository_owner_id"), Platform, StateUnknown, UnreadConstraint},
		{"a caveat on a claim that cannot pin", githubFacts(), caveat(grantOf(githubIssuer, eval.Term{"sub": like("repo:acme*")}), "actor"), Platform, StateExact, Unpinned},
		{"a caveat beside a pin", githubFacts(), caveat(grantOf(githubIssuer, eval.Term{"sub": like("repo:acme/*")}), ""), Outsider, StateExact, Pinned},
		{"an unread claim beside a pin", githubFacts(), grantOf(githubIssuer, eval.Term{"sub": like("repo:acme/*"), "repository_id": unknown}), Outsider, StateExact, Pinned},
		{"no tenancy facts", noTenancy, grantOf(githubIssuer, eval.Term{"sub": like("repo:acme/*")}), Platform, StateUnknown, TenancyNotRecorded},
		{"no owner characters, the subject constrained", noCharacters, grantOf(githubIssuer, eval.Term{"sub": like("repo:acme/*")}), Platform, StateUnknown, TenancyNotRecorded},
		{"no owner characters, the subject unconstrained", noCharacters, grantOf(githubIssuer, eval.Term{"aud": eval.Exact("x")}), Platform, StateExact, Unpinned},
		{"no owner characters, a claim pins", noCharacters, grantOf(githubIssuer, eval.Term{"sub": like("repo:acme/*"), "repository_owner_id": eval.Exact("1")}), Outsider, StateExact, Pinned},
		{"a caveat on the subject beside an open pattern on it", githubFacts(), caveat(grantOf(githubIssuer, eval.Term{"sub": like("repo:*"), "aud": eval.Exact("x")}), "sub"), Platform, StateUnknown, UnreadConstraint},
		{"a caveat on an owner claim beside a value naming nobody", githubFacts(), caveat(grantOf(githubIssuer, eval.Term{"repository_owner": eval.Exact("")}), "repository_owner"), Platform, StateUnknown, UnreadConstraint},
		{"a caveat on a spelling that may be the subject", githubFacts(), caveat(grantOf(githubIssuer, eval.Term{"aud": eval.Exact("x")}), "ſub"), Platform, StateUnknown, UnreadConstraint},
		{"a caveat on a spelling that may be an owner claim", githubFacts(), caveat(grantOf(githubIssuer, eval.Term{"sub": like("repo:acme*")}), "repoſitory_owner"), Platform, StateUnknown, UnreadConstraint},
		{"a caveat on the issuer's key spelled beyond ASCII", githubFacts(), caveat(grantOf(githubIssuer, eval.Term{"aud": eval.Exact("x")}), "token.actions.githubuſercontent.com:sub"), Platform, StateUnknown, UnreadConstraint},
		{"a caveat on a key holding a variable", githubFacts(), caveat(grantOf(githubIssuer, eval.Term{"aud": eval.Exact("x")}), "${aws:username}"), Platform, StateUnknown, UnreadConstraint},
		{"a caveat on another provider's subject", githubFacts(), caveat(grantOf(githubIssuer, eval.Term{"aud": eval.Exact("x")}), "gitlab.com:sub"), Platform, StateExact, Unpinned},
		{"a caveat on a spelling of a claim that cannot pin", githubFacts(), caveat(grantOf(githubIssuer, eval.Term{"aud": eval.Exact("x")}), "job_workflow_ſha"), Platform, StateExact, Unpinned},
		{"a caveat on an account beside a pattern naming none", Facts{PrincipalModelled: true}, caveat(grantOf(aws.AWSPrincipalIssuer, eval.Term{"aws:principalaccount": like("4*")}), "aws:principalaccount"), Platform, StateUnknown, UnreadConstraint},
		{"a caveat on a spelling that may be the organisation", Facts{PrincipalModelled: true}, caveat(grantOf(aws.AWSPrincipalIssuer, eval.Term{}), "aws:principalorgıd"), Platform, StateUnknown, UnreadConstraint},
		// a key of AWS's request context may confine callers to an account
		// or an organisation, or be absent from their requests, and no key
		// of it the tenancy claims do not name is read
		{"an organisation path unread", Facts{PrincipalModelled: true}, caveat(grantOf(aws.AWSPrincipalIssuer, eval.Term{}), "aws:principalorgpaths"), Platform, StateUnknown, UnreadConstraint},
		{"a source account unread", Facts{PrincipalModelled: true}, caveat(grantOf(aws.AWSPrincipalIssuer, eval.Term{}), "aws:sourceaccount"), Platform, StateUnknown, UnreadConstraint},
		{"a session name unread", Facts{PrincipalModelled: true}, caveat(grantOf(aws.AWSPrincipalIssuer, eval.Term{}), "sts:rolesessionname"), Platform, StateUnknown, UnreadConstraint},
		{"a source account unread on a token", githubFacts(), caveat(grantOf(githubIssuer, eval.Term{"aud": eval.Exact("x")}), "aws:sourceaccount"), Platform, StateUnknown, UnreadConstraint},
		{"a source account unread beside a pin", githubFacts(), caveat(grantOf(githubIssuer, eval.Term{"sub": like("repo:acme/*")}), "aws:sourceaccount"), Outsider, StateExact, Pinned},
		{"a source account unread beside an account", Facts{PrincipalModelled: true}, caveat(grantOf(aws.AWSPrincipalIssuer, eval.Term{"aws:principalaccount": eval.Exact("111122223333")}), "aws:sourceaccount"), Outsider, StateExact, Pinned},
		// a repository's name may lead with its owner's, which a pattern may
		// close, and the census does not record how the name is composed
		{"a pattern on a repository's name", githubFacts(), grantOf(githubIssuer, eval.Term{"repository": like("acme/*")}), Platform, StateUnknown, UnreadConstraint},
		{"patterns met on a repository's name", githubFacts(), grantOf(githubIssuer, eval.Term{"repository": both(like("acme/*"), like("*/infra"))}), Platform, StateUnknown, UnreadConstraint},
		{"a pattern on a repository's name beside a pin", githubFacts(), grantOf(githubIssuer, eval.Term{"repository": like("acme/*"), "sub": like("repo:acme/*")}), Outsider, StateExact, Pinned},
		{"a pattern on a repository's id", githubFacts(), grantOf(githubIssuer, eval.Term{"repository_id": like("4567*")}), Platform, StateExact, Unpinned},
		{"patterns met on an owner's name", githubFacts(), grantOf(githubIssuer, eval.Term{"repository_owner": both(like("acme*"), like("*me"))}), Platform, StateExact, Unpinned},
	}
	for _, c := range cases {
		p := Classify(c.grant, c.facts, nil)
		if !slices.Equal(p.Places, []Place{c.place}) || p.State != c.state || p.Populations[0].Basis != c.basis {
			t.Errorf("%s: placed %s by %v, want %s %s by %v", c.name, p, p.Populations[0].Basis, c.place, c.state, c.basis)
		}
	}
}

// TestAPlaceBesideAKeyOfAnUnknownProviderIsExactOnlyWhereItIsYours: a
// condition on a key that may be of the principal's provider or of another,
// one of the two names not a plain host and path, may be on a key no
// request carries, and then the grant admits nobody. So no place is exact
// beside one: not the whole platform, whose basis is then a condition not
// read, not the owner a condition beside it pins, and not the tenant the
// issuer names. But the owner declared as the user's is: nobody outside
// gets in whichever key it is. A provider the census does not know by the
// name the principal writes is anyone's, as it is without the condition.
// The grant whose conditions are all on the provider's own keys is placed
// as it was, one whose operators are not read among them.
func TestAPlaceBesideAKeyOfAnUnknownProviderIsExactOnlyWhereItIsYours(t *testing.T) {
	const host, tenant = "token.actions.githubusercontent.com", "oidc.example.com/tenant-1"
	facts := func(issuer trust.IssuerRef) Facts {
		switch issuer {
		case githubIssuer:
			return githubFacts()
		case "https://" + tenant:
			return perTenantFacts("tenant-1", KindID, No, Controlled)
		}
		return Facts{PrincipalModelled: true}
	}
	classify := func(provider, condition, declared string) Placement {
		t.Helper()
		d, err := aws.ParseTrustPolicy([]byte(`{"Version":"2012-10-17","Statement":{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/` + provider + `"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":` + condition + `}}`))
		if err != nil {
			t.Fatal(err)
		}
		// as the census does, it documents no key that holds a colon of its own
		lower := aws.LowercaseVocabulary(githubIssuer, "https://"+tenant)
		gs := d.Grants(role, func(issuer trust.IssuerRef, key string) (trust.ClaimKey, aws.KeyReading) {
			if strings.Contains(key, ":") {
				return "", aws.KeyNotDocumented
			}
			return lower(issuer, key)
		})
		if len(gs) != 1 {
			t.Fatalf("%d grants, want 1", len(gs))
		}
		return Classify(gs[0], facts(gs[0].Issuer), declare(t, declared))
	}
	for _, c := range []struct {
		name, provider, condition, declared string
		place                               Place
		state                               State
		basis                               Basis
	}{
		{"an audience", host + "/", `{"StringEquals":{"` + host + `:aud":"a"}}`, "", Platform, StateUnknown, UnreadConstraint},
		{"an audience beside a subject that leaves its owner open", host + "/", `{"StringEquals":{"` + host + `:aud":"a"},"StringLike":{"` + host + `/:sub":"repo:acme*"}}`, "", Platform, StateUnknown, UnreadConstraint},
		{"a subject", host, `{"StringEquals":{"` + host + `/:sub":"repo:acme/app:ref:refs/heads/main"}}`, "", Platform, StateUnknown, UnreadConstraint},
		{"an audience beside a subject pinned", host + "/", `{"StringEquals":{"` + host + `:aud":"a","` + host + `/:sub":"repo:acme/app:ref:refs/heads/main"}}`, "", Outsider, StateUnknown, Pinned},
		{"the same, its owner declared", host + "/", `{"StringEquals":{"` + host + `:aud":"a","` + host + `/:sub":"repo:acme/app:ref:refs/heads/main"}}`, "github:acme", Yours, StateExact, Pinned},
		{"the same, another's owner declared", host + "/", `{"StringEquals":{"` + host + `:aud":"a","` + host + `/:sub":"repo:acme/app:ref:refs/heads/main"}}`, "github:other", Outsider, StateUnknown, Pinned},
		{"a subject otherwise, an owner declared", host, `{"StringEquals":{"` + host + `/:sub":"repo:acme/app:ref:refs/heads/main"}}`, "github:acme", Platform, StateUnknown, UnreadConstraint},
		{"an audience, a port on the key", host, `{"StringEquals":{"` + host + `:443:aud":"a"}}`, "", Platform, StateUnknown, UnreadConstraint},
		{"an audience, a port on the principal", host + ":443", `{"StringEquals":{"` + host + `:aud":"a"}}`, "", Anyone, StateUnknown, IssuerNotSurveyed},
		{"an audience, the key's host escaped", host, `{"StringEquals":{"token%2Eactions%2Egithubusercontent%2Ecom:aud":"a"}}`, "", Platform, StateUnknown, UnreadConstraint},
		{"an audience, two dots on the key", host, `{"StringEquals":{"` + host + `..:aud":"a"}}`, "", Platform, StateUnknown, UnreadConstraint},
		{"an audience, a dot on the principal", host + ".", `{"StringEquals":{"` + host + `:aud":"a"}}`, "", Anyone, StateUnknown, IssuerNotSurveyed},
		{"an audience, a dot on the key", host, `{"StringEquals":{"` + host + `.:aud":"a"}}`, "", Platform, StateUnknown, UnreadConstraint},
		{"a subject, a dot on the key", host, `{"StringEquals":{"` + host + `.:sub":"repo:acme/app:ref:refs/heads/main"}}`, "", Platform, StateUnknown, UnreadConstraint},
		{"an audience beside a subject pinned, a dot on the key", host, `{"StringEquals":{"` + host + `.:aud":"a","` + host + `:sub":"repo:acme/app:ref:refs/heads/main"}}`, "", Outsider, StateUnknown, Pinned},
		{"the audience of a tenant, a slash doubled on the principal", strings.Replace(tenant, "/", "//", 1), `{"StringEquals":{"` + tenant + `:aud":"a"}}`, "", Anyone, StateUnknown, IssuerNotSurveyed},
		{"the audience of a tenant, a slash doubled on the key", tenant, `{"StringEquals":{"` + strings.Replace(tenant, "/", "//", 1) + `:aud":"a"}}`, "", Outsider, StateUnknown, ControlledTenant},
		{"the audience of a tenant", tenant + "/", `{"StringEquals":{"` + tenant + `:aud":"a"}}`, "", Outsider, StateUnknown, ControlledTenant},
		{"the own audience", host + "/", `{"StringEquals":{"` + host + `/:aud":"a"}}`, "", Platform, StateExact, Unpinned},
		{"the own audience under operators that are not read", host, `{"StringEqualsIgnoreCase":{"` + host + `:aud":"a"},"StringNotEqualsIgnoreCase":{"` + host + `:aud":"a"}}`, "", Platform, StateExact, Unpinned},
		{"the own key naming no claim", host, `{"StringEquals":{"` + host + `:":"a"}}`, "", Platform, StateExact, Unpinned},
		{"another provider's audience", host, `{"StringEquals":{"gitlab.com:aud":"a"}}`, "", Platform, StateExact, Unpinned},
		{"another provider's audience beside a slash", host + "/", `{"StringEquals":{"gitlab.com:aud":"a"}}`, "", Platform, StateExact, Unpinned},
		{"another provider's audience beside two slashes", host + "//", `{"StringEquals":{"gitlab.com:aud":"a"}}`, "", Anyone, StateUnknown, IssuerNotSurveyed},
		{"an audience, a query on the key", host, `{"StringEquals":{"` + host + `?q:aud":"a"}}`, "", Platform, StateUnknown, UnreadConstraint},
		{"an audience, a fragment on the key", host, `{"StringEquals":{"` + host + `#f:aud":"a"}}`, "", Platform, StateUnknown, UnreadConstraint},
		{"an audience, a user's name on the key", host, `{"StringEquals":{"me@` + host + `:aud":"a"}}`, "", Platform, StateUnknown, UnreadConstraint},
		{"an audience, a space on the key", host, `{"StringEquals":{"` + host + ` :aud":"a"}}`, "", Platform, StateUnknown, UnreadConstraint},
		{"an audience, an escape of an escape on the key", host, `{"StringEquals":{"%2574` + host[1:] + `:aud":"a"}}`, "", Platform, StateUnknown, UnreadConstraint},
		{"the audience of a tenant, a dot after the middle segment", tenant, `{"StringEquals":{"oidc.example.com./tenant-1:aud":"a"}}`, "", Outsider, StateUnknown, ControlledTenant},
		{"an audience, a query on the principal", host + "?q", `{"StringEquals":{"` + host + `:aud":"a"}}`, "", Anyone, StateUnknown, IssuerNotSurveyed},
		{"an address the request comes from", host, `{"IpAddress":{"aws:SourceIp":"203.0.113.7"}}`, "", Platform, StateUnknown, UnreadConstraint},
		{"the own audience beside a subject pinned", host + "/", `{"StringEquals":{"` + host + `/:aud":"a","` + host + `/:sub":"repo:acme/app:ref:refs/heads/main"}}`, "", Outsider, StateExact, Pinned},
		{"the own audience of a tenant", tenant + "/", `{"StringEquals":{"` + tenant + `/:aud":"a"}}`, "", Outsider, StateExact, ControlledTenant},
	} {
		p := classify(c.provider, c.condition, c.declared)
		if !slices.Equal(p.Places, []Place{c.place}) || p.State != c.state || p.Populations[0].Basis != c.basis {
			t.Errorf("%s: placed %s by %v, want %s %s by %v", c.name, p, p.Outcome, c.place, c.state, c.basis)
			continue
		}
		if c.state == StateUnknown && p.Populations[0].OwnerStarts != nil {
			t.Errorf("%s: placed with the owners' starts %q, which only a platform placed for no condition keeps", c.name, p.Populations[0].OwnerStarts)
		}
	}
}

// TestUnreadableForms: a form whose delimiter the owner characters allow,
// or that has no delimiter, cannot show where an owner ends; it pins
// nothing, and a subject any prefix of which it could match pins nothing
// either, whatever another form says.
func TestUnreadableForms(t *testing.T) {
	dashed := githubFacts()
	dashed.Tenancy.SubjectForms = append(dashed.Tenancy.SubjectForms, SubjectForm{Lead: "repo:", Scope: ScopeOwner, Parts: []Part{{KindName, "-"}, {KindID, "/"}}})
	bare := githubFacts()
	bare.Tenancy.SubjectForms = append(bare.Tenancy.SubjectForms, SubjectForm{Lead: "repo:", Scope: ScopeOwner, Parts: []Part{{KindName, ""}}})
	extended := githubFacts()
	extended.Tenancy.NeverPin = append(extended.Tenancy.NeverPin, "repo:acme/")
	longer := githubFacts()
	longer.Tenancy.NeverPin = append(longer.Tenancy.NeverPin, "repo:acme/deploy:")
	noForms := githubFacts()
	noForms.Tenancy.SubjectForms = nil
	unscoped := githubFacts()
	unscoped.Tenancy.SubjectForms = append(unscoped.Tenancy.SubjectForms, SubjectForm{Lead: "repo:", Parts: []Part{{KindName, "/"}}})
	long := githubFacts()
	long.Tenancy.SubjectForms = append(long.Tenancy.SubjectForms, SubjectForm{Lead: "repo:", Scope: ScopeOwner, Parts: []Part{{KindName, "//"}}})
	for name, facts := range map[string]Facts{
		"a delimiter inside the characters": dashed, "no delimiter": bare, "a delimiter of two characters": long,
		"a form that names no tenant": unscoped, "a never-pin literal the prefix runs into": extended,
		"a never-pin literal the prefix stops inside": longer, "no forms": noForms,
	} {
		p := Classify(grantOf(githubIssuer, eval.Term{"sub": like("repo:acme/*")}), facts, nil)
		if p.String() != (Placement{Outcome: Placed, Places: []Place{Platform}, State: StateExact}).String() {
			t.Errorf("%s: repo:acme/* placed %s, want platform exact", name, p)
		}
	}
	// A form led by a literal the subject does not reach leaves the others
	// to decide.
	unrelated := githubFacts()
	unrelated.Tenancy.SubjectForms = append(unrelated.Tenancy.SubjectForms, SubjectForm{Lead: "team:", Scope: ScopeOwner, Parts: []Part{{KindName, "-"}}})
	if p := Classify(grantOf(githubIssuer, eval.Term{"sub": like("repo:acme/*")}), unrelated, nil); p.Places[0] != Outsider {
		t.Errorf("an unreadable form under another literal changed repo:acme/* to %s", p)
	}
}

// TestShapesNoTermHolds: a term drops a claim that admits everything and
// dies with one that admits nothing, so no alternative reaches the reader
// with either; the reader still names no owner for them, and does not call
// them unread.
func TestShapesNoTermHolds(t *testing.T) {
	pins := func(string) []Owner { return []Owner{githubName("acme")} }
	for _, s := range []eval.StringSet{eval.Any(), eval.None()} {
		if got := confineShape(eval.ShapeOf(s), exactly(pins), exactly(pins)); got.owners != nil || got.unread {
			t.Errorf("%s confines to %+v", s, got)
		}
	}
}

// TestAWSPrincipals: the pseudo-issuer's tenancy facts are the parser's. An
// account or organisation pinned exactly, or an ARN whose prefix runs
// through the account's closing colon, is a named outsider. A value or a
// pattern on a tenancy claim that settles no account or organisation leaves
// anyone with an AWS account unknown, whoever is declared: AWS gives an
// account or an organisation its id, so such a pattern confines callers to
// the accounts it may match, which nobody chose and which may hold the
// user's own, and such a value may match none. That holds of an ARN cut
// before the account's closing colon, one whose account holds a wildcard,
// one with a wildcard before the account, and one in another case than
// AWS writes; of an account or organisation by pattern; and of a value no
// account or organisation id is. Nothing on a tenancy claim, or only
// claims that name no tenant, is anyone with an AWS account, exactly; an
// Unknown on a tenancy claim leaves that unknown.
func TestAWSPrincipals(t *testing.T) {
	account := awsTenant(ScopeAccount, "111122223333")
	cases := []struct {
		name     string
		term     eval.Term
		declared string
		want     string
		basis    Basis
	}{
		{"an account", eval.Term{"aws:principalaccount": eval.Exact("111122223333")}, "", "outsider exact [" + account.String() + "]", Pinned},
		{"an organisation", eval.Term{"aws:principalorgid": eval.Exact("o-a1b2c3d4e5")}, "", "outsider exact [" + awsTenant(ScopeOrganisation, "o-a1b2c3d4e5").String() + "]", Pinned},
		{"a role", eval.Term{"aws:principalarn": eval.Exact("arn:aws:iam::111122223333:role/deploy")}, "", "outsider exact [" + account.String() + "]", Pinned},
		{"a role pattern closed", eval.Term{"aws:principalarn": like("arn:aws:iam::111122223333:role/*")}, "", "outsider exact [" + account.String() + "]", Pinned},
		{"a role pattern closed, the account declared", eval.Term{"aws:principalarn": like("arn:aws:iam::111122223333:*")}, "aws:111122223333", "yours exact [" + declaredAs(account).String() + "]", Pinned},
		{"an account not closed", eval.Term{"aws:principalarn": like("arn:aws:iam::11112222333*")}, "", "platform unknown", UnreadConstraint},
		{"an account's digits, the colon not written", eval.Term{"aws:principalarn": like("arn:aws:iam::111122223333*")}, "", "platform unknown", UnreadConstraint},
		{"an account's digits, the colon not written, the account declared", eval.Term{"aws:principalarn": like("arn:aws:iam::111122223333*")}, "aws:111122223333", "platform unknown", UnreadConstraint},
		{"a digit of the account left open", eval.Term{"aws:principalarn": like("arn:aws:iam::11112222333?:*")}, "", "platform unknown", UnreadConstraint},
		{"a digit of the account left open, the account declared", eval.Term{"aws:principalarn": like("arn:aws:iam::11112222333?:*")}, "aws:111122223333", "platform unknown", UnreadConstraint},
		{"a wildcard before the account", eval.Term{"aws:principalarn": like("arn:*:iam::111122223333:*")}, "", "platform unknown", UnreadConstraint},
		{"a wildcard before the account, the account declared", eval.Term{"aws:principalarn": like("arn:*:iam::111122223333:*")}, "aws:111122223333", "platform unknown", UnreadConstraint},
		{"an ARN in upper case", eval.Term{"aws:principalarn": like("ARN:AWS:IAM::111122223333:*")}, "", "platform unknown", UnreadConstraint},
		{"an ARN in upper case, the account declared", eval.Term{"aws:principalarn": like("ARN:AWS:IAM::111122223333:*")}, "aws:111122223333", "platform unknown", UnreadConstraint},
		{"any account", eval.Term{"aws:principalarn": like("arn:aws:iam::*:role/deploy")}, "", "platform unknown", UnreadConstraint},
		{"an ARN with no resource", eval.Term{"aws:principalarn": eval.Exact("arn:aws:iam::111122223333")}, "", "platform unknown", UnreadConstraint},
		{"an ARN in upper case, exactly", eval.Term{"aws:principalarn": eval.Exact("ARN:AWS:IAM::111122223333:role/deploy")}, "", "platform unknown", UnreadConstraint},
		{"an account by pattern", eval.Term{"aws:principalaccount": like("11112222333?")}, "", "platform unknown", UnreadConstraint},
		{"an account by its start, the account declared", eval.Term{"aws:principalaccount": like("1111*")}, "aws:111122223333", "platform unknown", UnreadConstraint},
		{"an account holding a wildcard, exactly", eval.Term{"aws:principalaccount": eval.Exact("1111*")}, "", "platform unknown", UnreadConstraint},
		{"anonymous", eval.Term{"aws:principalaccount": eval.Exact("anonymous")}, "", "platform unknown", UnreadConstraint},
		{"an organisation by pattern", eval.Term{"aws:principalorgid": like("o-exampleorgi?")}, "", "platform unknown", UnreadConstraint},
		{"an organisation by its start, the organisation declared", eval.Term{"aws:principalorgid": like("o-a1b2*")}, "aws:o-a1b2c3d4e5", "platform unknown", UnreadConstraint},
		{"an organisation holding a wildcard, exactly", eval.Term{"aws:principalorgid": eval.Exact("o-a1b2*")}, "", "platform unknown", UnreadConstraint},
		{"an organisation id too short", eval.Term{"aws:principalorgid": eval.Exact("o-abc")}, "", "platform unknown", UnreadConstraint},
		{"two accounts", eval.Term{"aws:principalaccount": either(eval.Exact("111122223333"), eval.Exact("444455556666"))}, "", "outsider exact [" + account.String() + "; " + awsTenant(ScopeAccount, "444455556666").String() + "]", Pinned},
		{"an account or a pattern", eval.Term{"aws:principalaccount": either(eval.Exact("111122223333"), like("4*"))}, "", "platform unknown", UnreadConstraint},
		{"an account beside an ARN that settles none", eval.Term{"aws:principalaccount": eval.Exact("111122223333"), "aws:principalarn": like("arn:aws:iam::1111*")}, "", "outsider exact [" + account.String() + "]", Pinned},
		{"an account beside an ARN that settles none, the account declared", eval.Term{"aws:principalaccount": eval.Exact("111122223333"), "aws:principalarn": like("arn:aws:iam::1111*")}, "aws:111122223333", "yours exact [" + declaredAs(account).String() + "]", Pinned},
		{"an external id", eval.Term{"sts:externalid": eval.Exact("vendor-abc")}, "", "platform exact", Unpinned},
		{"a principal type", eval.Term{"aws:principaltype": eval.Exact("AssumedRole")}, "", "platform exact", Unpinned},
		{"everyone", eval.Term{}, "", "platform exact", Unpinned},
		{"an ARN unread", eval.Term{"aws:principalarn": eval.Unknown("deleted"), "aws:principaltype": eval.Exact("x")}, "", "platform unknown", UnreadConstraint},
		{"an account beside an unread ARN", eval.Term{"aws:principalaccount": eval.Exact("111122223333"), "aws:principalarn": eval.Unknown("session")}, "", "outsider exact [" + account.String() + "]", Pinned},
		{"the account declared", eval.Term{"aws:principalaccount": eval.Exact("111122223333")}, "aws:111122223333", "yours exact [" + declaredAs(account).String() + "]", Pinned},
		{"an organisation declared for an account", eval.Term{"aws:principalaccount": eval.Exact("111122223333")}, "aws:o-a1b2c3d4e5", "outsider unknown [" + account.String() + "]", Pinned},
		{"another account declared", eval.Term{"aws:principalaccount": eval.Exact("111122223333")}, "aws:444455556666", "outsider exact [" + account.String() + "]", Pinned},
	}
	for _, c := range cases {
		p := Classify(grantOf(aws.AWSPrincipalIssuer, c.term), Facts{PrincipalModelled: true}, declare(t, c.declared))
		if p.String() != c.want || p.Populations[0].Basis != c.basis {
			t.Errorf("%s: placed %s by %v, want %s by %v", c.name, p, p.Populations[0].Basis, c.want, c.basis)
		}
	}
}

// TestPrincipalsTheParserDoesNotModel: a principal whose kind of identity
// the parser cannot say, a CanonicalUser, an AWS ARN of another service or
// a role's ARN under Federated, is anyone's, whatever issuer its grant is
// filed under. A principal the parser modelled keeps its place beside one,
// and so does one whose statement, not its own reading, left its grant
// unevaluated. An STS ARN of a kind the parser does not know, and a root
// ARN with no account, still name identities of AWS accounts, and stay with
// the AWS issuer.
func TestPrincipalsTheParserDoesNotModel(t *testing.T) {
	const canonical = `"CanonicalUser": "79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be"`
	trap, err := os.ReadFile(filepath.Join(ringsDir, "42-principals-not-modelled", "aws.json"))
	if err != nil {
		t.Fatalf("%v", err)
	}
	account := awsTenant(ScopeAccount, "111122223333").String()
	cases := []struct {
		name string
		raw  string
		want []string // every grant's issuer and placement, sorted
	}{
		{"the trap", string(trap), []string{": anyone unknown", "aws:sts: anyone unknown", "aws:sts: anyone unknown"}},
		{"a CanonicalUser on web identity", statementDocument(`{`+canonical+`}`, `"Action": "sts:AssumeRoleWithWebIdentity"`), []string{"aws:sts: anyone unknown"}},
		{"an account beside an ARN of another service", statementDocument(`{"AWS": ["111122223333", "arn:aws:s3:::acme-artifacts"]}`, `"Action": "sts:AssumeRole"`), []string{"aws:sts: anyone unknown", "aws:sts: outsider exact [" + account + "]"}},
		{`"*" beside a CanonicalUser`, statementDocument(`{"AWS": "*", `+canonical+`}`, `"Action": "sts:AssumeRole"`), []string{": service unknown", "aws:sts: anyone unknown", "aws:sts: platform exact"}},
		{"an account its statement leaves unevaluated", statementDocument(`{"AWS": "111122223333"}`, `"NotAction": "s3:*"`), []string{"aws:sts: platform unknown"}},
		{"an STS ARN of a kind the parser does not know", statementDocument(`{"AWS": "arn:aws:sts::111122223333:other/x"}`, `"Action": "sts:AssumeRole"`), []string{"aws:sts: outsider exact [" + account + "]"}},
		{"a root ARN with no account", statementDocument(`{"AWS": "arn:aws:iam:::root"}`, `"Action": "sts:AssumeRole"`), []string{"aws:sts: platform unknown"}},
	}
	for _, c := range cases {
		grants, placements := placeAll(t, []byte(c.raw), nil)
		var got []string
		for i, g := range grants {
			got = append(got, string(g.Issuer)+": "+placements[i].String())
		}
		slices.Sort(got)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s:\n got  %q\n want %q", c.name, got, c.want)
		}
	}
}

// statementDocument is a trust policy of one Allow statement naming
// principal, with the member that says what it grants.
func statementDocument(principal, grants string) string {
	return `{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": ` + principal + `, ` + grants + `}]}`
}

// TestPerTenantIssuers: of a per-tenant issuer whose tokens are shown to
// need an account, a tenant whose owner controls membership is a named
// outsider, or yours once its issuer is declared; a tenant anyone can join
// is anyone on the platform, exact; and a tenant nobody showed to be
// controlled, or no tenant at all, is the platform, unknown. Recyclability
// is read the cautious way. A declaration names its tenant by the whole
// issuer URL: a URL the issuer's begins with, as a region's host begins
// every cluster's there, or one that runs past it, is another issuer's.
func TestPerTenantIssuers(t *testing.T) {
	const issuer trust.IssuerRef = "https://oidc.example.com/tenant-1"
	tenant := func(recyclable bool, declared bool) string {
		o := Owner{Issuer: issuer, Namespace: NamespaceIssuer, Scope: ScopeTenant, Kind: KindID, Value: "tenant-1", Recyclable: recyclable, Declared: declared}
		return "[" + o.String() + "]"
	}
	anonymous := perTenantFacts("tenant-1", KindID, Unverified, Controlled)
	anonymous.AnonymousTokens = Unverified
	cases := []struct {
		name     string
		facts    Facts
		declared string
		want     string
		basis    Basis
	}{
		{"controlled", perTenantFacts("tenant-1", KindID, Unverified, Controlled), "", "outsider exact " + tenant(true, false), ControlledTenant},
		{"controlled, never recycled", perTenantFacts("tenant-1", KindID, No, Controlled), "", "outsider exact " + tenant(false, false), ControlledTenant},
		{"controlled, recycled", perTenantFacts("tenant-1", KindID, Yes, Controlled), "", "outsider exact " + tenant(true, false), ControlledTenant},
		{"declared", perTenantFacts("tenant-1", KindID, No, Controlled), "issuer:https://OIDC.example.com/tenant-1/", "yours exact " + tenant(false, true), ControlledTenant},
		{"another tenant declared", perTenantFacts("tenant-1", KindID, No, Controlled), "issuer:https://oidc.example.com/tenant-2", "outsider exact " + tenant(false, false), ControlledTenant},
		{"the issuer's host declared", perTenantFacts("tenant-1", KindID, No, Controlled), "issuer:https://oidc.example.com", "outsider exact " + tenant(false, false), ControlledTenant},
		{"the issuer cut short declared", perTenantFacts("tenant-1", KindID, No, Controlled), "issuer:https://oidc.example.com/tenant-", "outsider exact " + tenant(false, false), ControlledTenant},
		{"an issuer running past it declared", perTenantFacts("tenant-1", KindID, No, Controlled), "issuer:https://oidc.example.com/tenant-1/x", "outsider exact " + tenant(false, false), ControlledTenant},
		{"open to anyone", perTenantFacts("tenant-1", KindID, No, OpenToAnyone), "", "platform exact", OpenTenant},
		{"open to anyone, declared", perTenantFacts("tenant-1", KindID, No, OpenToAnyone), "issuer:https://oidc.example.com/tenant-1", "platform exact", OpenTenant},
		{"membership unverified", perTenantFacts("tenant-1", KindID, No, MembershipUnverified), "", "platform unknown", MembershipNotVerified},
		{"no tenant named", perTenantFacts("", KindID, No, Controlled), "", "platform unknown", MembershipNotVerified},
		{"tokens without an account unverified", anonymous, "issuer:https://oidc.example.com/tenant-1", "anyone unknown", AccountNotVerified},
	}
	for _, c := range cases {
		p := Classify(grantOf(issuer, eval.Term{"sub": eval.Exact("system:serviceaccount:a:b")}), c.facts, declare(t, c.declared))
		if p.String() != c.want || p.Populations[0].Basis != c.basis {
			t.Errorf("%s: placed %s by %v, want %s by %v", c.name, p, p.Populations[0].Basis, c.want, c.basis)
		}
	}
}

// TestAnyoneFirst: whatever the grant constrains, an issuer the census has
// not surveyed, or one whose tokens need no account or are not shown to, is
// anyone, unknown. An identity pool's id in aud pins the pool, never who
// can get into it, guests or whoever its providers sign in. Declaring never
// moves such a grant: not the owners its conditions name, and not its
// issuer's own URL, which is what a user running the issuer would
// declare, since who runs an issuer does not bound who can obtain its
// tokens.
func TestAnyoneFirst(t *testing.T) {
	const pool = "us-east-1:12345678-abcd-abcd-abcd-123456789012"
	pinned := eval.Term{"aud": eval.Exact("sts.amazonaws.com"), "sub": like("repo:acme/*"), "repository_owner_id": eval.Exact("123456")}
	anonymous := githubFacts()
	anonymous.AnonymousTokens = Yes
	unverified := githubFacts()
	unverified.AnonymousTokens = Unverified
	surveyedNothing := githubFacts()
	surveyedNothing.IssuerKind = NotSurveyed
	for _, c := range []struct {
		name   string
		issuer trust.IssuerRef
		term   eval.Term
		facts  Facts
		basis  Basis
	}{
		{"not surveyed", githubIssuer, pinned, Facts{PrincipalModelled: true}, IssuerNotSurveyed},
		{"not surveyed, whatever else is recorded", githubIssuer, pinned, surveyedNothing, IssuerNotSurveyed},
		{"tokens without an account", githubIssuer, pinned, anonymous, TokensWithoutAccount},
		{"not shown to need an account", githubIssuer, pinned, unverified, AccountNotVerified},
		{"an identity pool's id", cognitoIssuer, eval.Term{"aud": eval.Exact(pool)}, censusFacts(cognitoIssuer), TokensWithoutAccount},
		{"an identity pool's guests", cognitoIssuer, eval.Term{"aud": eval.Exact(pool), "amr": eval.Exact("unauthenticated")}, censusFacts(cognitoIssuer), TokensWithoutAccount},
		{"an identity pool's signed-in identities", cognitoIssuer, eval.Term{"aud": eval.Exact(pool), "amr": eval.Exact("authenticated")}, censusFacts(cognitoIssuer), TokensWithoutAccount},
	} {
		for _, declared := range []string{"", "github:acme\ngithub:@123456", "issuer:" + string(c.issuer)} {
			p := Classify(grantOf(c.issuer, c.term), c.facts, declare(t, declared))
			if p.String() != "anyone unknown" || p.Populations[0].Basis != c.basis {
				t.Errorf("%s, declaring %q: placed %s by %v, want anyone unknown by %v", c.name, declared, p, p.Populations[0].Basis, c.basis)
			}
		}
	}
}

// TestIssuerlessGrants: a grant with no issuer is anyone, unknown, unless
// the statement it came from grants "*" the assume actions of AWS services
// or of the account's SAML providers only; both together are both named. A
// population this package does not know reads as every issuer.
func TestIssuerlessGrants(t *testing.T) {
	cases := []struct {
		population aws.Population
		want       string
		bases      []Basis
	}{
		{aws.EveryIssuer, "anyone unknown", []Basis{AnyIssuer}},
		{aws.AWSServices, "service unknown", []Basis{AnyService}},
		{aws.AccountSAMLProviders, "saml unknown", []Basis{AccountSAMLProviders}},
		{aws.AWSServicesAndAccountSAMLProviders, "saml+service unknown", []Basis{AccountSAMLProviders, AnyService}},
		{aws.Population(99), "anyone unknown", []Basis{AnyIssuer}},
	}
	for _, c := range cases {
		p := Classify(grantOf("", eval.Term{}), Facts{Issuerless: c.population, PrincipalModelled: true}, declare(t, "saml:arn:aws:iam::123456789012:saml-provider/VendorSSO"))
		var bases []Basis
		for _, pop := range p.Populations {
			bases = append(bases, pop.Basis)
		}
		if p.String() != c.want || !slices.Equal(bases, c.bases) {
			t.Errorf("population %d: placed %s by %v, want %s by %v", c.population, p, bases, c.want, c.bases)
		}
	}
}

// TestSAMLAndServices: a SAML provider's sign-ins and a service's callers
// are read from no trust policy, so they sit beside the rings, unknown; a
// SAML provider the user declares moves into their people, still unknown,
// and nothing else does. A service the parser's table of intermediaries
// lists is placed as one assuming a role for identities outside IAM, on the
// same line and as unknown: who receives its session is set in the
// service's own resources. One its table of workloads lists is placed as
// acting for the account's own resources, and the services held out of
// that table as any service.
func TestSAMLAndServices(t *testing.T) {
	const other trust.IssuerRef = "arn:aws:iam::123456789012:saml-provider/CompanySSO"
	service := func(name string) trust.IssuerRef { return trust.IssuerRef(aws.ServiceIssuerPrefix + name) }
	cases := []struct {
		name     string
		issuer   trust.IssuerRef
		declared string
		want     string
		basis    Basis
	}{
		{"a SAML provider", samlVendor, "", "saml unknown [" + samlOwner(samlVendor).String() + "]", SAMLProvider},
		{"the provider declared", samlVendor, "saml:" + string(samlVendor), "people unknown [" + declaredAs(samlOwner(samlVendor)).String() + "]", SAMLProvider},
		{"another provider declared", samlVendor, "saml:" + string(other), "saml unknown [" + samlOwner(samlVendor).String() + "]", SAMLProvider},
		{"a service", service("sns.amazonaws.com"), "saml:" + string(samlVendor), "service unknown", ServicePrincipal},
		{"IAM Roles Anywhere", service("rolesanywhere.amazonaws.com"), "", "service unknown", ServiceIntermediary},
		{"the IoT credentials provider", service("credentials.iot.amazonaws.com"), "", "service unknown", ServiceIntermediary},
		{"Systems Manager", service("ssm.amazonaws.com"), "", "service unknown", ServiceIntermediary},
		{"EKS Pod Identity", service("pods.eks.amazonaws.com"), "aws:111122223333", "service unknown", ServiceIntermediary},
		{"Transfer Family", service("transfer.amazonaws.com"), "", "service unknown", ServiceIntermediary},
		{"a partition's suffix no row holds", service("rolesanywhere.amazonaws.com.cn"), "", "service unknown", ServicePrincipal},
		{"Lambda", service("lambda.amazonaws.com"), "", "service unknown", ServiceAccountWorkload},
		{"Lambda spelled in capitals", service("Lambda.amazonaws.com"), "", "service unknown", ServiceAccountWorkload},
		{"ECS tasks, held to no account", service("ecs-tasks.amazonaws.com"), "", "service unknown", ServiceAccountWorkload},
		{"ECS tasks spelled in capitals, held to no account", service("ECS-Tasks.amazonaws.com"), "", "service unknown", ServiceAccountWorkload},
		{"ECS tasks in another partition's suffix", service("ecs-tasks.amazonaws.com.cn"), "", "service unknown", ServicePrincipal},
		{"ECS's own principal, which is not the tasks'", service("ecs.amazonaws.com"), "", "service unknown", ServicePrincipal},
		{"Lambda in another partition's suffix", service("lambda.amazonaws.com.cn"), "", "service unknown", ServicePrincipal},
		{"EventBridge, handed its role", service("events.amazonaws.com"), "", "service unknown", ServiceAccountWorkload},
		// AWS makes a role of its own with the trust of one passed to EC2,
		// and nobody said which path this one is on
		{"EC2", service("ec2.amazonaws.com"), "", "service unknown", ServicePrincipal},
		{"EC2 in another partition's suffix", service("ec2.amazonaws.com.cn"), "", "service unknown", ServicePrincipal},
		// held out of the table of workloads: Bedrock and Config act for the
		// account's own resources only where the trust names the account,
		// which is not read, and no sentence says whose trails CloudTrail
		// acts for
		{"Bedrock", service("bedrock.amazonaws.com"), "", "service unknown", ServicePrincipal},
		{"Config", service("config.amazonaws.com"), "", "service unknown", ServicePrincipal},
		{"CloudTrail", service("cloudtrail.amazonaws.com"), "", "service unknown", ServicePrincipal},
	}
	for _, c := range cases {
		p := Classify(grantOf(c.issuer, eval.Term{}), Facts{PrincipalModelled: true}, declare(t, c.declared))
		if p.String() != c.want || p.Populations[0].Basis != c.basis {
			t.Errorf("%s: placed %s by %v, want %s by %v", c.name, p, p.Populations[0].Basis, c.want, c.basis)
		}
	}
}

// TestRefusalsAndNobody: a Deny is a refusal whatever it admits, an Allow
// that provably admits no token is in no ring, and an effect the parser
// could not read is placed as an Allow, never exactly: it may be a Deny,
// and then the ring is not reached at all.
func TestRefusalsAndNobody(t *testing.T) {
	deny := grantOf(githubIssuer, eval.Term{})
	deny.Effect = trust.Deny
	denyNothing := grantOf(githubIssuer)
	denyNothing.Effect = trust.Deny
	denyNothing.Admits = denyNothing.Admits.WithCaveat(eval.Caveat{Reason: "not applied", Source: "test"})
	unknownEffect := grantOf(githubIssuer, eval.Term{"sub": like("repo:acme*")})
	unknownEffect.Effect = trust.EffectUnknown
	pinnedUnknownEffect := grantOf(githubIssuer, eval.Term{"sub": like("repo:acme/*")})
	pinnedUnknownEffect.Effect = trust.EffectUnknown
	cases := []struct {
		name  string
		grant trust.Grant
		want  string
	}{
		{"a Deny", deny, "refused"},
		{"a Deny not applied", denyNothing, "refused"},
		{"an Allow that admits nothing", grantOf(githubIssuer), "nobody"},
		{"an effect not read", unknownEffect, "platform unknown"},
		{"an effect not read, on a pinned owner", pinnedUnknownEffect, "outsider unknown [" + githubName("acme").String() + "]"},
	}
	for _, c := range cases {
		p := Classify(c.grant, githubFacts(), nil)
		if p.String() != c.want {
			t.Errorf("%s: placed %s, want %s", c.name, p, c.want)
		}
		if p.Outcome != Placed && (p.Places != nil || p.Populations != nil || p.Owners != nil) {
			t.Errorf("%s: a grant in no ring carries places, populations or owners: %+v", c.name, p)
		}
	}
}

// TestOutermostTerm: each alternative of an admitted set is placed on its
// own and the grant takes the outermost; its state is exact when some
// population at that place is; its owners are those of the populations
// there.
func TestOutermostTerm(t *testing.T) {
	acme := eval.Term{"sub": like("repo:acme/*")}
	beta := eval.Term{"sub": like("repo:beta/*")}
	open := eval.Term{"sub": like("repo:acme*")}
	unread := eval.Term{"sub": eval.Unknown("not read"), "aud": eval.Exact("x")}
	cases := []struct {
		name     string
		terms    []eval.Term
		declared string
		want     string
		places   []Place
	}{
		{"an owner and anyone on the platform", []eval.Term{acme, open}, "", "platform exact", []Place{Outsider, Platform}},
		{"two owners", []eval.Term{acme, beta}, "", "outsider exact [" + githubName("acme").String() + "; " + githubName("beta").String() + "]", []Place{Outsider, Outsider}},
		{"yours beside an outsider", []eval.Term{acme, beta}, "github:acme", "outsider exact [" + githubName("beta").String() + "]", []Place{Yours, Outsider}},
		{"a pin beside an unread subject", []eval.Term{acme, unread}, "", "platform unknown", []Place{Outsider, Platform}},
		{"an exact and an unknown platform", []eval.Term{open, unread}, "", "platform exact", []Place{Platform, Platform}},
	}
	for _, c := range cases {
		g := grantOf(githubIssuer, c.terms...)
		p := Classify(g, githubFacts(), declare(t, c.declared))
		var places []Place
		for i, pop := range p.Populations {
			places = append(places, pop.Place)
			if pop.Term != i {
				t.Errorf("%s: population %d is of term %d", c.name, i, pop.Term)
			}
		}
		if p.String() != c.want {
			t.Errorf("%s: placed %s, want %s", c.name, p, c.want)
		}
		// The admitted set orders its terms by rendering; the populations
		// follow that order, whichever it is.
		if !slices.Equal(slices.Sorted(slices.Values(places)), slices.Sorted(slices.Values(c.places))) || len(places) != len(g.Admits.Terms()) {
			t.Errorf("%s: populations at %v, want %v, one per term", c.name, places, c.places)
		}
	}
}

// TestZeroValues: every zero value is the cautious one, so a value nobody
// set can never read as a nearer place or a verified fact.
func TestZeroValues(t *testing.T) {
	if Place(0) != Anyone || State(0) != StateUnknown || Basis(0) != IssuerNotSurveyed || Outcome(0) != Placed {
		t.Errorf("zero place %v, state %v, basis %v, outcome %v", Place(0), State(0), Basis(0), Outcome(0))
	}
	if IssuerKind(0) != NotSurveyed || Established(0) != Unverified || Membership(0) != MembershipUnverified {
		t.Errorf("zero issuer kind %v, established %v, membership %v", IssuerKind(0), Established(0), Membership(0))
	}
	if Kind(0) != KindName || Scope(0) != ScopeNone {
		t.Errorf("zero kind %v, scope %v", Kind(0), Scope(0))
	}
	if p := Classify(grantOf(githubIssuer, eval.Term{"sub": like("repo:acme/*")}), Facts{}, nil); p.String() != "anyone unknown" || p.Populations[0].Basis != PrincipalNotModelled {
		t.Errorf("zero facts placed a pinned grant %s by %v", p, p.Populations[0].Basis)
	}
	if (Owner{Value: "acme"}).Declaration() != "" {
		t.Errorf("an owner in no namespace can be declared")
	}
}

// TestVocabulary pins every id the answer will carry: a consumer built for
// one vocabulary reads another's words as values it does not know.
func TestVocabulary(t *testing.T) {
	ids := func(n int, name func(int) string) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = name(i)
		}
		return out
	}
	cases := []struct {
		got, want []string
	}{
		{ids(7, func(i int) string { return Place(i).String() }), []string{"anyone", "platform", "outsider", "yours", "people", "saml", "service"}},
		{ids(2, func(i int) string { return State(i).String() }), []string{"unknown", "exact"}},
		{ids(3, func(i int) string { return Outcome(i).String() }), []string{"placed", "refused", "nobody"}},
		{ids(8, func(i int) string { return Scope(i).String() }), []string{"none", "owner", "repository", "enterprise", "account", "organisation", "tenant", "provider"}},
		{ids(2, func(i int) string { return Kind(i).String() }), []string{"name", "id"}},
		{ids(17, func(i int) string { return Basis(i).String() }), []string{
			"issuer-not-surveyed", "tokens-without-account", "account-not-verified", "any-issuer",
			"principal-not-modelled", "unpinned", "unread-constraint", "tenancy-not-recorded", "open-tenant",
			"membership-not-verified", "pinned", "controlled-tenant",
			"saml-provider", "account-saml-providers", "service-principal", "any-service", "service-intermediary",
		}},
	}
	for _, c := range cases {
		if !slices.Equal(c.got, c.want) {
			t.Errorf("ids %q, want %q", c.got, c.want)
		}
	}
	for p := Anyone; p <= Service; p++ {
		if p.Ring() != (p <= People) {
			t.Errorf("%s: Ring() = %v", p, p.Ring())
		}
	}
}

// TestRendering: every value renders to text a reader can tell apart from
// every other, and a value no table holds says so instead of passing for
// one that exists.
func TestRendering(t *testing.T) {
	cases := []struct {
		got, want string
	}{
		{Place(7).String(), "place(7)"},
		{Place(-1).String(), "place(-1)"},
		{State(2).String(), "state(2)"},
		{Basis(20).String(), "basis(20)"},
		{Outcome(3).String(), "outcome(3)"},
		{Scope(8).String(), "scope(8)"},
		{Kind(2).String(), "kind(2)"},
		{Placement{Outcome: Refused}.String(), "refused"},
		{Placement{Outcome: Nobody}.String(), "nobody"},
		{Placement{Outcome: Placed, Places: []Place{SAML, Service}, State: StateUnknown}.String(), "saml+service unknown"},
		{Population{Term: 2, Place: Yours, State: StateExact, Basis: Pinned, Owners: []Owner{githubName("acme")}}.String(), `2: yours exact pinned [owner name "acme" on "https://token.actions.githubusercontent.com" in github recyclable]`},
		{declaredAs(githubID("123456", "acme")).String(), `owner id "123456" named "acme" on "https://token.actions.githubusercontent.com" in github declared`},
		{(Owner{Scope: ScopeTenant, Value: "t\n"}).String(), `tenant name "t\n" on ""`},
		{githubName("acme").Declaration(), "github:acme"},
		{githubID("123456", "acme").Declaration(), "github:acme@123456"},
		{githubID("123456", "").Declaration(), "github:@123456"},
		{githubRepositoryID("456789").Declaration(), ""},
		{awsTenant(ScopeAccount, "111122223333").Declaration(), "aws:111122223333"},
		{awsTenant(ScopeOrganisation, "o-a1b2c3d4e5").Declaration(), "aws:o-a1b2c3d4e5"},
		{samlOwner(samlVendor).Declaration(), "saml:" + string(samlVendor)},
		{tenantOwner(eksIssuer, "x", KindID).Declaration(), "issuer:" + string(eksIssuer)},
		{(Declaration{Namespace: NamespaceGitHub, Name: "acme"}).String(), "github:acme"},
		{(Declaration{Namespace: NamespaceAWS, Value: "111122223333"}).String(), "aws:111122223333"},
		{hcpTerraformName("acme").Declaration(), "terraform:acme"},
		{(Owner{Issuer: hcpIssuer, Namespace: NamespaceTerraform, Scope: ScopeOwner, Kind: KindID, Value: "org-AbC123"}).Declaration(), ""},
		{(Declaration{Namespace: NamespaceTerraform, Scope: ScopeOwner, Name: "acme"}).String(), "terraform:acme"},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("rendered %q, want %q", c.got, c.want)
		}
	}
}

// TestOwnerStarts: a subject that pins no owner keeps every start of an
// owner's name its patterns write and leave open, in byte order, each
// once, and none that begins with another, which admits every name it
// would. A union holds the starts of each member that pins no owner, and
// none where one writes none; an intersection holds the longer of two
// starts one of which begins with the other, and a start one pattern
// writes beside one that writes none, and none where no subject begins
// with both of two starts.
func TestOwnerStarts(t *testing.T) {
	for _, c := range []struct {
		name string
		sub  eval.StringSet
		want []string
	}{
		{"one start", like("repo:acme*"), []string{"acme"}},
		{"a start ended by a question mark", like("repo:acm?/x"), []string{"acm"}},
		{"no start", like("repo:*"), nil},
		{"two starts", either(like("repo:beta*"), like("repo:acme*")), []string{"acme", "beta"}},
		{"a start and one that begins with it", either(like("repo:acmex*"), like("repo:acme*")), []string{"acme"}},
		{"three starts, one beginning with another", either(like("repo:beta*"), like("repo:acmex*"), like("repo:acme*")), []string{"acme", "beta"}},
		{"a start beside a member that writes none", either(like("repo:acme*"), like("repo:*")), nil},
		{"a start beside a member that pins", either(like("repo:acme/*"), like("repo:beta*")), []string{"beta"}},
		{"a start met with a pattern that writes none", both(like("repo:acme*"), like("*:ref:refs/heads/main")), []string{"acme"}},
		{"a start met with a longer one", both(like("repo:acme*"), like("repo:acmex*:*")), []string{"acmex"}},
		// A dash sorts before the question mark, so the pattern writing the
		// longer start is the first of the two.
		{"a longer start met with one it begins with", both(like("repo:acme-*"), like("repo:acme?*")), []string{"acme-"}},
		// No subject begins with both of two starts, so a third pattern of
		// the intersection writes no start either.
		{"two starts no subject begins with both of, met with a third", both(like("repo:acme*"), like("repo:beta*"), like("repo:gamma*")), nil},
	} {
		p := Classify(grantOf(githubIssuer, eval.Term{"sub": c.sub}), githubFacts(), nil)
		if len(p.Populations) != 1 {
			t.Fatalf("%s: %d populations, want one", c.name, len(p.Populations))
		}
		pop := p.Populations[0]
		if pop.Place != Platform || pop.State != StateExact || pop.Basis != Unpinned || !slices.Equal(pop.OwnerStarts, c.want) {
			t.Errorf("%s (shape kind %v): placed %s %s by %v with starts %q, want platform exact by unpinned with %q", c.name, eval.ShapeOf(c.sub).Kind, pop.Place, pop.State, pop.Basis, pop.OwnerStarts, c.want)
		}
	}
}

// TestSubjectPinsAcrossBothSubjectFormats: who the patterns a move to
// GitHub's immutable subject leaves behind let in. A pattern of each format
// pins the name and the id, so whoever registers the name again is let in
// through the name form; ids written as runs of "?" close no id, so only
// the name pins; a name written in another casing is pinned as written.
func TestSubjectPinsAcrossBothSubjectFormats(t *testing.T) {
	cases := []struct {
		name string
		sub  eval.StringSet
		want []Owner
	}{
		{"the legacy and the immutable pattern of one owner", either(like("repo:acme/*"), like("repo:acme@123456/*")), []Owner{githubName("acme"), githubID("123456", "acme")}},
		{"the legacy and the immutable branch, exactly", either(eval.Exact("repo:acme/infra:ref:refs/heads/main"), eval.Exact("repo:acme@123456/infra@456789:ref:refs/heads/main")), []Owner{githubName("acme"), githubID("123456", "acme")}},
		{"ids of six characters", like("repo:acme@??????/infra@??????:ref:refs/heads/main"), []Owner{githubName("acme")}},
		{"any environment of one repository", like("repo:acme@123456/infra@456789:environment:*"), []Owner{githubID("123456", "acme")}},
		{"the owner's name in another casing", like("repo:Acme@123456/*"), []Owner{githubID("123456", "Acme")}},
	}
	for _, c := range cases {
		p := Classify(grantOf(githubIssuer, eval.Term{"sub": c.sub}), githubFacts(), nil)
		want := slices.SortedFunc(slices.Values(c.want), compareOwners)
		if !slices.Equal(p.Places, []Place{Outsider}) || p.State != StateExact || ownersText(p.Owners) != ownersText(want) || p.Populations[0].Basis != Pinned {
			t.Errorf("%s: sub %s placed %s (%v), want outsider exact pinned [%s]", c.name, c.sub, p, p.Populations[0].Basis, ownersText(want))
		}
	}
}

// TestALiteralIsNeverPlacedWiderThanItsPattern: under StringEquals a star
// or a question mark is the character itself, so the one subject a value
// admits is admitted by the same text under StringLike as well, and whoever
// the value lets in, the pattern lets in too. A value is placed no farther
// out than the pattern of its text, or nowhere.
func TestALiteralIsNeverPlacedWiderThanItsPattern(t *testing.T) {
	for _, text := range []string{
		"repo:acme@*/*",
		"repo:acme@??????/infra@??????:ref:refs/heads/main",
		"repo:acme@*/infra@*:environment:prod",
		"repo:acme@123456/*",
		"repo:acme/infra:*",
		"repo:acme?*",
		"repo:/*",
		"job_workflow_ref:octo-org/shared/.github/workflows/deploy.yml@refs/heads/*",
	} {
		literal := Classify(grantOf(githubIssuer, eval.Term{"sub": eval.Exact(text)}), githubFacts(), nil)
		pattern := Classify(grantOf(githubIssuer, eval.Term{"sub": like(text)}), githubFacts(), nil)
		if literal.Outcome == Nobody {
			continue
		}
		if literal.Outcome != Placed || pattern.Outcome != Placed || len(literal.Places) == 0 || len(pattern.Places) == 0 {
			t.Errorf("%s: under StringEquals %s, under StringLike %s; want both placed", text, literal, pattern)
			continue
		}
		if literal.Places[0] < pattern.Places[0] {
			t.Errorf("%s: under StringEquals placed %s, farther out than under StringLike, %s", text, literal, pattern)
		}
	}
}

// TestAWildcardUnderStringEqualsIsPlacedAsABound: under StringEquals a * or
// a ? is the character, so the value is the one subject spelled so, and the
// grant admits only a token that carries that text. Where a subject form
// reads it, it is placed where the form reads it, unless it stands where
// every such form puts a repository's name, as under repo:octo-org/, where
// GitHub's rule for a repository's name allows neither character: no token
// carries the text, and the grant admits nobody. Where no form can read it, as where a star or a
// question mark stands for an id or follows a literal that never pins, it is
// placed at the owners its literal prefix pins, the place the same text has
// as a pattern, or on the platform where that prefix pins nobody, as an
// empty owner does. Either way the place is an upper bound and never exact:
// the owner it names may hold no token it admits. So it stays matched
// ignoring case, and met with a pattern, which only narrows what it admits.
// Under StringLike each text is the pattern it looks like, placed exactly
// as before.
func TestAWildcardUnderStringEqualsIsPlacedAsABound(t *testing.T) {
	cases := []struct {
		name  string
		sub   eval.StringSet
		place Place
		state State
		basis Basis
		want  []Owner
	}{
		{"a star for the workflow of an owner's custom subject", eval.Exact("repository_owner:acme:workflow:*"), Outsider, StateUnknown, Pinned, []Owner{githubName("acme")}},
		{"a star for the owner's id", eval.Exact("repo:acme@*/*"), Outsider, StateUnknown, Pinned, []Owner{githubName("acme")}},
		{"question marks for both ids", eval.Exact("repo:acme@??????/infra@??????:ref:refs/heads/main"), Outsider, StateUnknown, Pinned, []Owner{githubName("acme")}},
		{"stars for both ids of an environment", eval.Exact("repo:acme@*/infra@*:environment:prod"), Outsider, StateUnknown, Pinned, []Owner{githubName("acme")}},
		{"a question mark closing the owner", eval.Exact("repo:acme?*"), Platform, StateUnknown, Unpinned, nil},
		{"a star after the leading literal", eval.Exact("repo:*"), Platform, StateUnknown, Unpinned, nil},
		{"a star after an empty owner", eval.Exact("repo:/*"), Platform, StateUnknown, Unpinned, nil},
		{"a star after a literal that never pins", eval.Exact("job_workflow_ref:acme/deploy/.github/workflows/deploy.yml@*"), Platform, StateUnknown, Unpinned, nil},
		{"a star for the branch of a called workflow", eval.Exact("job_workflow_ref:octo-org/shared/.github/workflows/deploy.yml@refs/heads/*"), Platform, StateUnknown, Unpinned, nil},
		{"a star right after a literal that never pins", eval.Exact("job_workflow_ref:*"), Platform, StateUnknown, Unpinned, nil},
		{"a star in a repository property", eval.Exact("repo_property_env:*"), Platform, StateUnknown, Unpinned, nil},
		{"a union of a branch and a bound", either(eval.Exact("repo:acme/infra:ref:refs/heads/main"), eval.Exact("repo:beta@*/*")), Outsider, StateUnknown, Pinned, []Owner{githubName("acme"), githubName("beta")}},
		{"a union of a bound and an open pattern", either(eval.Exact("repo:acme@*/*"), like("repo:*")), Platform, StateExact, Unpinned, nil},
		{"a union of a bound that pins nobody and a pin", either(eval.Exact("repo:acme?*"), like("repo:beta/*")), Platform, StateUnknown, Unpinned, nil},
		{"a union of two bounds that pin nobody", either(eval.Exact("repo:*"), eval.Exact("repo:acme?*")), Platform, StateUnknown, Unpinned, nil},
		{"a bound matched ignoring case, met with a pattern that pins", like("repo:acme/*").Meet(eval.IgnoringCase("repo:acme@*/*")), Outsider, StateUnknown, Pinned, []Owner{githubName("acme")}},
		{"a star for a repository's name, as a pattern", like("repo:octo-org/*"), Outsider, StateExact, Pinned, []Owner{githubName("octo-org")}},
		{"a star for the owner's id, as a pattern", like("repo:acme@*/*"), Outsider, StateExact, Pinned, []Owner{githubName("acme")}},
		{"question marks for both ids, as a pattern", like("repo:acme@??????/infra@??????:ref:refs/heads/main"), Outsider, StateExact, Pinned, []Owner{githubName("acme")}},
		{"stars for both ids of an environment, as a pattern", like("repo:acme@*/infra@*:environment:prod"), Outsider, StateExact, Pinned, []Owner{githubName("acme")}},
	}
	for _, sub := range []string{"repo:octo-org/*", "repo:acme@123456/*", "repo:octo-org/infra?:ref:refs/heads/main"} {
		if p := Classify(grantOf(githubIssuer, eval.Term{"sub": eval.Exact(sub)}), githubFacts(), nil); p.Outcome != Nobody {
			t.Errorf("a wildcard for a repository's name: sub %q placed %s, want nobody", sub, p)
		}
	}
	for _, c := range cases {
		p := Classify(grantOf(githubIssuer, eval.Term{"sub": c.sub}), githubFacts(), nil)
		want := slices.SortedFunc(slices.Values(c.want), compareOwners)
		if !slices.Equal(p.Places, []Place{c.place}) || p.State != c.state || ownersText(p.Owners) != ownersText(want) || p.Populations[0].Basis != c.basis {
			t.Errorf("%s: sub %s placed %s (%v), want %s %s %s [%s]", c.name, c.sub, p, p.Populations[0].Basis, c.place, c.state, c.basis, ownersText(want))
		}
	}
	// A bound on sub leaves a place another claim pins exactly unknown: the
	// owner it pins may hold no token the subject admits.
	term := eval.Term{"repository_owner": eval.Exact("acme"), "sub": eval.Exact("repo:acme@*/*")}
	if p := Classify(grantOf(githubIssuer, term), githubFacts(), nil); !slices.Equal(p.Places, []Place{Outsider}) || p.State != StateUnknown || ownersText(p.Owners) != ownersText([]Owner{githubName("acme")}) {
		t.Errorf("repository_owner acme beside a bound on sub placed %s, want outsider unknown [github:acme]", p)
	}
	// Declared, the owner a bound pins is the user's own, unknown all the same.
	declared := []Declaration{{Namespace: NamespaceGitHub, Scope: ScopeOwner, Name: "acme"}}
	if p := Classify(grantOf(githubIssuer, eval.Term{"sub": eval.Exact("repo:acme@*/*")}), githubFacts(), declared); !slices.Equal(p.Places, []Place{Yours}) || p.State != StateUnknown {
		t.Errorf("a bound on a declared owner placed %s, want yours unknown", p)
	}
	// A bound matched ignoring case pins its owner's id, declared, where
	// names are unique regardless of case, and a pattern it is met with
	// only narrows what it admits, which may be nobody: alone or so met,
	// the place is the user's own, unknown.
	byID := declare(t, "github:@1234567")
	ignoringCase := githubFacts()
	ignoringCase.Tenancy.NamesCaseKnown, ignoringCase.Tenancy.NamesIgnoreCase = true, true
	bound := eval.IgnoringCase("repo:acme@1234567/*")
	for name, sub := range map[string]eval.StringSet{"alone": bound, "met with a pattern that pins nobody": like("repo:octo-org*").Meet(bound)} {
		if p := Classify(grantOf(githubIssuer, eval.Term{"sub": sub}), ignoringCase, byID); !slices.Equal(p.Places, []Place{Yours}) || p.State != StateUnknown {
			t.Errorf("a bound matched ignoring case on a declared id, %s: sub %s placed %s %s, want yours unknown", name, sub, p, p.State)
		}
	}
}

// TestAnIntersectionIsABoundOrAdmitsNobodyWhenAPatternOfItIs: what an
// intersection admits is among what each of its patterns admits, so where
// one is read only as a bound the intersection is one too, and where the
// census's facts show no token carries a value one admits, none carries a
// value the intersection admits. The lattice builds an intersection of
// patterns and values matched ignoring case only, and a value matched so is
// never read as carried by no token, so the shapes here are written by hand.
func TestAnIntersectionIsABoundOrAdmitsNobodyWhenAPatternOfItIs(t *testing.T) {
	pins := func(string) []Owner { return []Owner{githubName("acme")} }
	pattern := eval.Shape{Kind: eval.ShapeGlob, Text: "repo:acme/*"}
	for _, c := range []struct {
		name          string
		read          confinement
		bounded, none bool
	}{
		{"a value read for what it is", confinement{owners: pins("")}, false, false},
		{"a value read as a bound", confinement{owners: pins(""), bounded: true}, true, false},
		{"a value no token carries", confinement{owners: pins(""), bounded: true, none: true}, true, true},
	} {
		value := func(string) confinement { return c.read }
		s := eval.Shape{Kind: eval.ShapeIntersection, Members: []eval.Shape{pattern, {Kind: eval.ShapeExact, Text: "repo:acme/*"}}}
		got := confineShape(s, value, exactly(pins))
		if got.owners == nil || got.bounded != c.bounded || got.none != c.none {
			t.Errorf("%s, met with a pattern: read %+v, want owners, bounded %v, none %v", c.name, got, c.bounded, c.none)
		}
	}
}

// TestForgettingTheOwnerCharactersKeepsABoundOnTheSubject: a value on sub
// that holds a * or a ? is a bound under StringEquals, which AWS compares
// as written, so the grant may admit nobody, and its place is unknown.
// Whether a value holds one is read of its text, not through the owner
// characters, so a census without them, which leaves the subject unread,
// still leaves the place an exact pin on another claim gives unknown: alone,
// matched ignoring case, or joined with a pattern that pins.
func TestForgettingTheOwnerCharactersKeepsABoundOnTheSubject(t *testing.T) {
	noCharacters := githubFacts()
	noCharacters.Tenancy.OwnerCharacters = nil
	bound := eval.Exact("repo:acme@*/*")
	for _, c := range []struct {
		name     string
		sub      eval.StringSet
		declared string
		place    Place
	}{
		{"a bound, the owner declared", bound, "github:acme", Yours},
		{"a bound", bound, "", Outsider},
		{"a bound matched ignoring case, the owner declared", eval.IgnoringCase("repo:acme@*/*"), "github:acme", Yours},
		{"a bound joined with a pattern that pins, the owner declared", like("repo:acme/*").Join(bound), "github:acme", Yours},
	} {
		grant := grantOf(githubIssuer, eval.Term{"sub": c.sub, "repository_owner": eval.Exact("acme")})
		for name, facts := range map[string]Facts{"every fact": githubFacts(), "no owner characters": noCharacters} {
			if p := Classify(grant, facts, declare(t, c.declared)); !slices.Equal(p.Places, []Place{c.place}) || p.State != StateUnknown {
				t.Errorf("%s, %s: sub %s beside repository_owner=acme placed %s %s, want %s unknown", c.name, name, c.sub, p, p.State, c.place)
			}
		}
	}
}

// TestForgettingTheOwnerCharactersKeepsTheDoubtOfASubjectMatchedIgnoringCase:
// a subject matched ignoring case admits its owner in every casing, and
// while the census does not say whether names that differ so are one
// owner, another casing may be another owner, whom no pin names: beside a
// pin on the name of another owner's repository, which no declaration
// covers, the outsider is unknown. A census without the owner characters
// leaves the subject unread, and the doubt it raised stays.
func TestForgettingTheOwnerCharactersKeepsTheDoubtOfASubjectMatchedIgnoringCase(t *testing.T) {
	noCharacters := githubFacts()
	noCharacters.Tenancy.OwnerCharacters = nil
	grant := grantOf(githubIssuer, eval.Term{"sub": eval.IgnoringCase("repo:acme/infra:ref:refs/heads/main"), "repository": eval.Exact("beta/infra")})
	for name, facts := range map[string]Facts{"every fact": githubFacts(), "no owner characters": noCharacters} {
		if p := Classify(grant, facts, declare(t, "github:acme")); !slices.Equal(p.Places, []Place{Outsider}) || p.State != StateUnknown {
			t.Errorf("%s: placed %s %s, want outsider unknown", name, p, p.State)
		}
	}
}

// TestForgettingTheOwnerCharactersKeepsTheDoubtOfANameDeclaredInAnotherCase:
// an exact subject naming acme beside repository_owner_id 123456, with
// github:ACME declared while the census leaves GitHub's case rule
// unverified, is an outsider whose place is not known, since ACME may be
// acme. A census without the owner characters leaves the subject unread,
// and the pin on the id is the only one read; the subject may still name
// ACME in another case, so the doubt stays and the outsider stays unknown.
// With no declaration, or a declaration of another namespace, nothing
// raises the doubt and the outsider is exact either way. With a case rule
// the census settles, the subject read names acme, who is not ACME, and the
// outsider is exact; unread, it may name ACME, who may hold the id, and the
// outsider is unknown.
func TestForgettingTheOwnerCharactersKeepsTheDoubtOfANameDeclaredInAnotherCase(t *testing.T) {
	noCharacters := githubFacts()
	noCharacters.Tenancy.OwnerCharacters = nil
	settled := githubFacts()
	settled.Tenancy.NamesCaseKnown = true
	settledNoCharacters := settled
	tenancy := *settled.Tenancy
	settledNoCharacters.Tenancy = &tenancy
	settledNoCharacters.Tenancy.OwnerCharacters = nil
	grant := grantOf(githubIssuer, eval.Term{"sub": eval.Exact("repo:acme/infra:ref:refs/heads/main"), "repository_owner_id": eval.Exact("123456")})
	for _, c := range []struct {
		name     string
		facts    Facts
		declared string
		state    State
	}{
		{"every fact, declared in another case", githubFacts(), "github:ACME", StateUnknown},
		{"no owner characters, declared in another case", noCharacters, "github:ACME", StateUnknown},
		{"every fact, no declaration", githubFacts(), "", StateExact},
		{"no owner characters, no declaration", noCharacters, "", StateExact},
		{"no owner characters, a declaration of another namespace", noCharacters, "aws:111122223333", StateExact},
		{"a settled case rule, declared in another case", settled, "github:ACME", StateExact},
		{"a settled case rule, no owner characters, declared in another case", settledNoCharacters, "github:ACME", StateUnknown},
	} {
		p := Classify(grant, c.facts, declare(t, c.declared))
		if !slices.Equal(p.Places, []Place{Outsider}) || p.State != c.state {
			t.Errorf("%s: declared %q, placed %s %s, want outsider %s", c.name, c.declared, p, p.State, c.state)
		}
		if slices.ContainsFunc(p.Owners, func(o Owner) bool { return o.Declared }) {
			t.Errorf("%s: declared %q, an owner is marked declared", c.name, c.declared)
		}
	}
}

// TestAPlaceAnUnreadConstraintMayExcludeIsUnknown: an alternative is a
// conjunction, so a constraint of it the engine could not read may hold out
// any owner another constraint pins. Where an owner they pin is declared as
// the user's, or may be, it may hold out every other and leave the
// alternative to that one, so a named outsider resting on the others is
// unknown, never exact. Where no owner pinned is either, whatever it holds
// out leaves an outsider or nobody, and an alternative read whole keeps its
// place. sub="repo:acme/*" beside repository_owner in {acme, beta},
// github:ACME declared while the census leaves GitHub's case rule
// unverified, is an outsider that may be declared: the subject keeps beta
// out, and ACME may name acme. Without the owner characters the subject is
// unread, and beta, whom it may keep out, leaves the outsider unknown, with
// an owner id beside them too. With every fact, a pattern on a repository's
// name, which is not read for an owner, does the same beside the two
// owners, one declared in another case or in its own; beside two owners
// neither declared, or one owner declared, the place stays exact. Beside a
// repository's name read whole, with acme declared in its own case, the
// place is exact while the owner characters show the name's owner part to
// be acme, and unknown without them, where it was exact: no part of the
// name is shown to be its owner's, and the engine does not split it by
// guess.
func TestAPlaceAnUnreadConstraintMayExcludeIsUnknown(t *testing.T) {
	noCharacters := githubFacts()
	noCharacters.Tenancy.OwnerCharacters = nil
	two := either(eval.Exact("acme"), eval.Exact("beta"))
	pattern := like("acme/*")
	for _, c := range []struct {
		name     string
		term     eval.Term
		declared string
		place    Place
		state    State
	}{
		{"sub beside two owners, one declared in another case", eval.Term{"sub": like("repo:acme/*"), "repository_owner": two}, "github:ACME", Outsider, StateUnknown},
		{"the same beside an owner id", eval.Term{"sub": like("repo:acme/*"), "repository_owner": two, "repository_owner_id": eval.Exact("123456")}, "github:ACME", Outsider, StateUnknown},
		{"a pattern on the repository beside two owners, one declared in another case", eval.Term{"repository": pattern, "repository_owner": two}, "github:ACME", Outsider, StateUnknown},
		{"a pattern on the repository beside two owners, one declared", eval.Term{"repository": pattern, "repository_owner": two}, "github:acme", Outsider, StateUnknown},
		{"a pattern on the repository beside two owners, neither declared", eval.Term{"repository": pattern, "repository_owner": two}, "", Outsider, StateExact},
		{"a pattern on the repository beside one owner, declared", eval.Term{"repository": pattern, "repository_owner": eval.Exact("acme")}, "github:acme", Yours, StateExact},
		{"two owners read whole, one declared in another case", eval.Term{"repository_owner": two}, "github:ACME", Outsider, StateExact},
	} {
		grant := grantOf(githubIssuer, c.term)
		for name, facts := range map[string]Facts{"every fact": githubFacts(), "no owner characters": noCharacters} {
			if p := Classify(grant, facts, declare(t, c.declared)); !slices.Equal(p.Places, []Place{c.place}) || p.State != c.state {
				t.Errorf("%s, %s: placed %s %s, want %s %s", c.name, name, p, p.State, c.place, c.state)
			}
		}
	}

	// Beside a repository's name read whole, the grant is the user's while
	// the owner characters show where the name's owner part ends, and it is
	// acme, declared in its own case: the repository pin alone confines
	// every token to acme. Without them the outsider is unknown: nothing
	// shows where the owner part of acme/infra ends, the engine never
	// splits a name by guess, and an owner no part of the name is shown to
	// be may be acme in another case while the census leaves the case rule
	// unverified.
	grant := grantOf(githubIssuer, eval.Term{"repository_owner": two, "repository": eval.Exact("acme/infra")})
	for name, c := range map[string]struct {
		facts Facts
		place Place
		state State
	}{"every fact": {githubFacts(), Yours, StateExact}, "no owner characters": {noCharacters, Outsider, StateUnknown}} {
		if p := Classify(grant, c.facts, declare(t, "github:acme")); !slices.Equal(p.Places, []Place{c.place}) || p.State != c.state {
			t.Errorf("two owners beside a repository read whole, one declared, %s: placed %s %s, want %s %s", name, p, p.State, c.place, c.state)
		}
	}
}

// TestAUnionEveryMemberOfWhichNoTokenCarriesAdmitsNobody: a list of
// subjects under StringEquals admits what one of them does, so it admits
// nobody where no token carries any. Left with no member to read, the union
// pins nobody, which is not the same as anyone: read so, a grant nobody can
// use would be placed with everyone on the platform, exactly. One member a
// token may carry keeps the grant placed, by that member alone.
func TestAUnionEveryMemberOfWhichNoTokenCarriesAdmitsNobody(t *testing.T) {
	dead := either(eval.Exact("repo:acme/*"), eval.Exact("repo:beta/infra?:ref:refs/heads/main"))
	if p := Classify(grantOf(githubIssuer, eval.Term{"sub": dead}), githubFacts(), nil); p.Outcome != Nobody || !p.MintsNone {
		t.Errorf("sub %s placed %s, MintsNone %v; want nobody, no token minted", dead, p, p.MintsNone)
	}
	alive := either(dead, eval.Exact("repo:gamma/infra:ref:refs/heads/main"))
	if p := Classify(grantOf(githubIssuer, eval.Term{"sub": alive}), githubFacts(), nil); p.String() != "outsider exact ["+githubName("gamma").String()+"]" {
		t.Errorf("sub %s placed %s, want outsider exact [gamma]", alive, p)
	}
}

// TestAWildcardIsOneNoNameHoldsOnlyWhereTheFactsShowIt: a value holding a *
// or a ? where a repository's name stands admits nobody on two facts, the
// characters a repository's name can hold and a form that shows where the
// owner ends. Where the census records no such characters, records one of
// the two among them, cannot show where a form's owner ends, or lists a
// literal that leads the value and never pins, a token may carry the value,
// and the grant stays placed, never exactly. Calling it nobody's would hide
// who may hold the role.
func TestAWildcardIsOneNoNameHoldsOnlyWhereTheFactsShowIt(t *testing.T) {
	without := func(change func(*Tenancy)) Facts {
		f := githubFacts()
		change(f.Tenancy)
		return f
	}
	acme := "outsider unknown [" + githubName("acme").String() + "]"
	starred := without(func(t *Tenancy) {
		t.RepositoryCharacters = append(slices.Clone(t.RepositoryCharacters), CharRange{'*', '*'})
	})
	cases := []struct {
		name  string
		facts Facts
		sub   string
		want  string
	}{
		{"no repository characters", without(func(t *Tenancy) { t.RepositoryCharacters = nil }), "repo:acme/*", acme},
		{"a star among the repository characters, the whole name", starred, "repo:acme/*", acme},
		{"a star among the repository characters, the end of the name", starred, "repo:acme/infra*", acme},
		{"a literal that never pins leads the value", without(func(t *Tenancy) { t.NeverPin = append(slices.Clone(t.NeverPin), "repo:acme/") }), "repo:acme/*", "platform unknown"},
		{"a form with a delimiter of two characters", without(func(t *Tenancy) {
			t.SubjectForms = []SubjectForm{{Lead: "repo:", Scope: ScopeOwner, Parts: []Part{{KindName, "::"}, {KindID, "/"}}}}
		}), "repo:acme::123456/*", "platform unknown"},
	}
	for _, c := range cases {
		p := Classify(grantOf(githubIssuer, eval.Term{"sub": eval.Exact(c.sub)}), c.facts, nil)
		if p.Outcome != Placed || p.String() != c.want {
			t.Errorf("%s: sub %q placed %s, want %s", c.name, c.sub, p, c.want)
		}
	}
	for _, sub := range []string{"repo:acme/*", "repo:acme/infra*"} {
		if p := Classify(grantOf(githubIssuer, eval.Term{"sub": eval.Exact(sub)}), githubFacts(), nil); p.Outcome != Nobody {
			t.Errorf("every fact: sub %q placed %s, want nobody", sub, p)
		}
	}
}

// TestSubjectFactsSayNothingOfASAMLProviderOrAService: the subject forms
// are of an OIDC issuer's tokens, and neither a SAML sign-in nor a
// service's call is one. Given such facts all the same, the grant keeps its
// place beside the rings: a subject no token of the issuer carries says
// nothing of who assumes the role here.
func TestSubjectFactsSayNothingOfASAMLProviderOrAService(t *testing.T) {
	for issuer, want := range map[trust.IssuerRef]string{
		samlVendor: "saml unknown [" + samlOwner(samlVendor).String() + "]",
		trust.IssuerRef(aws.ServiceIssuerPrefix + "ec2.amazonaws.com"): "service unknown",
	} {
		p := Classify(grantOf(issuer, eval.Term{"sub": eval.Exact("repo:acme/*")}), githubFacts(), nil)
		if p.Outcome != Placed || p.String() != want {
			t.Errorf("%s: placed %s, want %s", issuer, p, want)
		}
	}
}

// TestUnreadBesidePins: an alternative holds an unread constraint beside
// constraints that pin it only where both are among its own, read by the
// facts of its issuer: the parser's tenancy claims for an AWS principal,
// the census's claims and subject for a shared issuer. An unread constraint
// alone pins nobody, a pin alone is read whole, and an issuer whose tenancy
// the census does not record, or an alternative the grant does not have,
// has neither.
func TestUnreadBesidePins(t *testing.T) {
	noCharacters := githubFacts()
	noCharacters.Tenancy.OwnerCharacters = nil
	noTenancy := githubFacts()
	noTenancy.Tenancy = nil
	principal := Facts{PrincipalModelled: true}
	account, arn := eval.Exact("111122223333"), eval.Unknown("session")
	owner, repository := eval.Exact("acme"), like("acme/*")
	cases := []struct {
		name   string
		issuer trust.IssuerRef
		facts  Facts
		term   eval.Term
		want   bool
	}{
		{"an account beside an unread ARN", aws.AWSPrincipalIssuer, principal, eval.Term{"aws:principalaccount": account, "aws:principalarn": arn}, true},
		{"an account beside an ARN that pins too", aws.AWSPrincipalIssuer, principal, eval.Term{"aws:principalaccount": account, "aws:principalarn": like("arn:aws:iam::111122223333:role/*")}, false},
		{"an unread ARN alone", aws.AWSPrincipalIssuer, principal, eval.Term{"aws:principalarn": arn, "aws:principaltype": eval.Exact("x")}, false},
		{"an owner beside a pattern on the repository", githubIssuer, githubFacts(), eval.Term{"repository_owner": owner, "repository": repository}, true},
		{"an owner beside a subject read whole", githubIssuer, githubFacts(), eval.Term{"repository_owner": owner, "sub": like("repo:acme/*")}, false},
		{"the same without the owner characters", githubIssuer, noCharacters, eval.Term{"repository_owner": owner, "sub": like("repo:acme/*")}, true},
		{"a pattern on the repository alone", githubIssuer, githubFacts(), eval.Term{"repository": repository}, false},
		{"a tenancy not recorded", githubIssuer, noTenancy, eval.Term{"repository_owner": owner, "repository": repository}, false},
	}
	for _, c := range cases {
		g := grantOf(c.issuer, c.term)
		if got := UnreadBesidePins(g, c.facts, 0); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
		for _, beyond := range []int{-1, 1} {
			if UnreadBesidePins(g, c.facts, beyond) {
				t.Errorf("%s: alternative %d, which the grant does not have, holds an unread constraint beside pins", c.name, beyond)
			}
		}
	}

	// Each alternative answers for itself, whichever the set orders first.
	mixed := grantOf(githubIssuer, eval.Term{"repository_owner": owner, "repository": repository}, eval.Term{"repository_owner": eval.Exact("beta")})
	var got []bool
	for i, term := range mixed.Admits.Terms() {
		_, unread := term["repository"]
		if answer := UnreadBesidePins(mixed, githubFacts(), i); answer != unread {
			t.Errorf("alternative %d, %s: %v, want %v", i, term, answer, unread)
		}
		got = append(got, unread)
	}
	if !slices.Contains(got, true) || !slices.Contains(got, false) || len(got) != 2 {
		t.Fatalf("the set holds alternatives %v, want one unread beside a pin and one not", got)
	}
}

// TestAnOrganisationPathPlacesTheOrganisationItRequires: a condition on
// aws:PrincipalOrgPaths under ForAnyValue:StringEquals or
// ForAnyValue:StringLike requires a caller of the organisation every value
// runs through, as internal/parse/aws reads AWS's sentences on the key:
// beside a pin on an account, with that organisation declared, the grant is
// the user's, since every caller it admits is of the organisation, whatever
// account it is in; nothing here rests on an account belonging to one
// organisation. A pattern whose literal prefix stops inside the id may name
// the organisation declared, and leaves the outsider unknown, never exact,
// and so does a second condition that may name it beside one requiring
// another organisation; a * in the id's place, a path that does not start with o-, ForAllValues,
// which holds where the key is absent, and an operator with no set prefix
// pin nothing, and standing without a pin the outsider stays exact; beside
// a pin the key is present, so such a form restricts there and may name
// the organisation declared, leaving the outsider unknown, never exact, as
// a negated one, which names none, does not. The grant's set does not move:
// the key stays unread in its term, an upper bound as before. Each case is
// placed with the account pinned held in a third organisation, as the
// members read say, so that what decides is the path alone; with nothing
// held, an account pinned beside an organisation declared is a named
// outsider not known, whatever the path says: the organisation's members
// were not read.
func TestAnOrganisationPathPlacesTheOrganisationItRequires(t *testing.T) {
	const org = "o-a1b2c3d4e5"
	paths := func(operator string, values ...string) string {
		return `"` + operator + `":{"aws:PrincipalOrgPaths":["` + strings.Join(values, `","`) + `"]}`
	}
	const account = `"StringEquals":{"aws:PrincipalAccount":"111122223333"}`
	for _, c := range []struct {
		name, condition, declared string
		place                     Place
		state                     State
	}{
		{"every principal in the organisation", account + "," + paths("ForAnyValue:StringLike", org+"/*"), "aws:" + org, Yours, StateExact},
		{"one path, exactly", account + "," + paths("ForAnyValue:StringEquals", org+"/r-ab12/ou-ab12-11111111/"), "aws:" + org, Yours, StateExact},
		{"two roots of the organisation", account + "," + paths("ForAnyValue:StringLike", org+"/r-ab12/*", org+"/r-cd34/*"), "aws:" + org, Yours, StateExact},
		{"the organisation alone, declared", paths("ForAnyValue:StringLike", org+"/*"), "aws:" + org, Yours, StateExact},
		{"the organisation alone, nothing declared", paths("ForAnyValue:StringLike", org+"/*"), "", Outsider, StateExact},
		{"the organisation beside another, one declared", account + "," + paths("ForAnyValue:StringLike", org+"/*", "o-f6g7h8i9j0/*"), "aws:" + org, Outsider, StateExact},
		{"a prefix stopping inside the id", account + "," + paths("ForAnyValue:StringLike", "o-a1b2*"), "aws:" + org, Outsider, StateUnknown},
		{"a prefix stopping at the id's end", account + "," + paths("ForAnyValue:StringLike", org+"*"), "aws:" + org, Outsider, StateUnknown},
		{"a prefix stopping inside another id", account + "," + paths("ForAnyValue:StringLike", "o-zz*"), "aws:" + org, Outsider, StateExact},
		// a whole path beside a prefix, or beside a value that names no
		// organisation, may admit the organisation it runs through and does
		// not require it: declared, it leaves the outsider unknown, as the
		// prefix's does; an organisation whose id only begins as the whole
		// path's does is not named
		{"a whole path beside a prefix, the prefix's organisation declared", account + "," + paths("ForAnyValue:StringLike", "o-f6g7h8i9j0/*", "o-a1b2*"), "aws:" + org, Outsider, StateUnknown},
		{"a whole path beside a prefix, the path's organisation declared", account + "," + paths("ForAnyValue:StringLike", "o-f6g7h8i9j0/*", "o-a1b2*"), "aws:o-f6g7h8i9j0", Outsider, StateUnknown},
		{"a whole path beside a root id, the path's organisation declared", account + "," + paths("ForAnyValue:StringLike", org+"/*", "r-ab12/*"), "aws:" + org, Outsider, StateUnknown},
		{"a whole path beside a prefix, a longer id declared", account + "," + paths("ForAnyValue:StringLike", org+"/*", "o-zz*"), "aws:" + org + "ff", Outsider, StateExact},
		{"a prefix stopping inside the id, an account declared", account + "," + paths("ForAnyValue:StringLike", "o-a1b2*"), "aws:444455556666", Outsider, StateExact},
		{"a * in the id's place", account + "," + paths("ForAnyValue:StringLike", "o-*/r-ab12/*"), "aws:" + org, Outsider, StateExact},
		{"a root id", account + "," + paths("ForAnyValue:StringLike", "r-ab12/*"), "aws:" + org, Outsider, StateExact},
		{"ForAllValues", account + "," + paths("ForAllValues:StringLike", org+"/*"), "aws:" + org, Outsider, StateExact},
		{"no set prefix", account + "," + paths("StringLike", org+"/*"), "aws:" + org, Outsider, StateExact},
		{"the account declared, beside the organisation", account + "," + paths("ForAnyValue:StringLike", org+"/*"), "aws:111122223333", Yours, StateExact},
		// a principal's paths may run through more than one organisation,
		// as far as the engine reads: a condition requiring one does not
		// show that a principal of another, which a second condition may
		// name, is not admitted
		{"a second condition naming another organisation, declared", paths("ForAnyValue:StringLike", org+"/*") + "," + paths("ForAnyValue:StringEquals", "o-f6g7h8i9j0/r-ab12/", "o-zzzzzzzzzz/*"), "aws:o-f6g7h8i9j0", Outsider, StateUnknown},
		{"a second condition naming another organisation, nothing declared", paths("ForAnyValue:StringLike", org+"/*") + "," + paths("ForAnyValue:StringEquals", "o-f6g7h8i9j0/r-ab12/", "o-zzzzzzzzzz/*"), "", Outsider, StateExact},
		// beside a pin the key is present, so a condition under a form that
		// pins nothing, ForAllValues, no set prefix or an IfExists, does
		// restrict there, and may name the organisation its values run
		// through: declared, it leaves the outsider unknown; standing
		// without a pin, as in the ForAllValues and no set prefix cases
		// above, it leaves the place where it was
		{"ForAllValues beside a pin of another organisation, declared", paths("ForAnyValue:StringLike", "o-aaaaaaaaaa/*") + "," + paths("ForAllValues:StringLike", "o-bbbbbbbbbb/*"), "aws:o-bbbbbbbbbb", Outsider, StateUnknown},
		{"ForAllValues beside a pin of another organisation, nothing declared", paths("ForAnyValue:StringLike", "o-aaaaaaaaaa/*") + "," + paths("ForAllValues:StringLike", "o-bbbbbbbbbb/*"), "", Outsider, StateExact},
		{"no set prefix beside a pin of another organisation, declared", paths("ForAnyValue:StringLike", "o-aaaaaaaaaa/*") + "," + paths("StringLike", "o-bbbbbbbbbb/*"), "aws:o-bbbbbbbbbb", Outsider, StateUnknown},
		{"no set prefix beside a pin of another organisation, nothing declared", paths("ForAnyValue:StringLike", "o-aaaaaaaaaa/*") + "," + paths("StringLike", "o-bbbbbbbbbb/*"), "", Outsider, StateExact},
		{"ForAllValues beside a pin and an account, declared", account + "," + paths("ForAnyValue:StringLike", "o-aaaaaaaaaa/*") + "," + paths("ForAllValues:StringLike", "o-bbbbbbbbbb/*"), "aws:o-bbbbbbbbbb", Outsider, StateUnknown},
		{"an IfExists beside a pin, declared", paths("ForAnyValue:StringLike", "o-aaaaaaaaaa/*") + "," + paths("ForAnyValue:StringEqualsIfExists", "o-bbbbbbbbbb/r-ab12/"), "aws:o-bbbbbbbbbb", Outsider, StateUnknown},
		{"ForAllValues with a prefix beside a pin, declared", paths("ForAnyValue:StringLike", "o-aaaaaaaaaa/*") + "," + paths("ForAllValues:StringLike", "o-bbbb*"), "aws:o-bbbbbbbbbb", Outsider, StateUnknown},
		{"ForAllValues beside a pin, another organisation declared", paths("ForAnyValue:StringLike", "o-aaaaaaaaaa/*") + "," + paths("ForAllValues:StringLike", "o-bbbbbbbbbb/*"), "aws:o-cccccccccc", Outsider, StateExact},
		{"a negated form beside a pin, declared", paths("ForAnyValue:StringLike", "o-aaaaaaaaaa/*") + "," + paths("ForAllValues:StringNotLike", "o-bbbbbbbbbb/*"), "aws:o-bbbbbbbbbb", Outsider, StateExact},
		// StringEquals takes a * or a ? as itself, and no path AWS writes
		// holds one: such a value is read as a pattern would be, and may
		// name the organisation it runs through, settling none, so the
		// organisation declared leaves the place unknown, never exact
		{"a * under StringEquals, nothing declared", paths("ForAnyValue:StringEquals", org+"/*"), "", Platform, StateUnknown},
		{"a * under StringEquals, declared", paths("ForAnyValue:StringEquals", org+"/*"), "aws:" + org, Platform, StateUnknown},
		{"a * under StringEquals beside an account, nothing declared", account + "," + paths("ForAnyValue:StringEquals", org+"/*"), "", Outsider, StateExact},
		{"a * under StringEquals beside an account, declared", account + "," + paths("ForAnyValue:StringEquals", org+"/*"), "aws:" + org, Outsider, StateUnknown},
		{"a ? under StringEquals beside an account, declared", account + "," + paths("ForAnyValue:StringEquals", org+"/r-ab1?/"), "aws:" + org, Outsider, StateUnknown},
	} {
		d, grants := parse(t, []byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole","Condition":{`+c.condition+`}}]}`))
		placed := 0
		for _, g := range grants {
			if g.Issuer != aws.AWSPrincipalIssuer {
				continue
			}
			placed++
			unread := slices.ContainsFunc(g.Admits.Caveats(), func(cv eval.Caveat) bool { return cv.Claim == "aws:principalorgpaths" })
			if set, held := g.Admits.Terms()[0]["aws:principalorgpaths"]; !unread || held && !strings.HasPrefix(set.String(), "?(") {
				t.Errorf("%s: aws:PrincipalOrgPaths reads %v in the term, a caveat on it %v; want it unread", c.name, set, unread)
			}
			held := append(declare(t, c.declared), heldMember(t, "111122223333", "o-zzzzzzzzzz"))
			p := Classify(g, factsOf(t, g, d), held)
			if !slices.Equal(p.Places, []Place{c.place}) || p.State != c.state {
				t.Errorf("%s: declared %q, the account held in o-zzzzzzzzzz, placed %s %s, want %s %s", c.name, c.declared, p, p.State, c.place, c.state)
			}
			want := c.state
			if strings.Contains(c.condition, account) && strings.HasPrefix(c.declared, "aws:o-") && c.place == Outsider {
				want = StateUnknown
			}
			if p := Classify(g, factsOf(t, g, d), declare(t, c.declared)); !slices.Equal(p.Places, []Place{c.place}) || p.State != want {
				t.Errorf("%s: declared %q, nothing held, placed %s %s, want %s %s", c.name, c.declared, p, p.State, c.place, want)
			}
		}
		if placed != 1 {
			t.Fatalf("%s: %d grants of an AWS principal, want 1", c.name, placed)
		}
	}
}

// heldMember is the fact that account is in organisation, which must read.
func heldMember(t failer, account, organisation string) Declaration {
	t.Helper()
	d, ok := HeldMember(account, organisation)
	if !ok {
		t.Fatalf("%s in %s is not held", account, organisation)
	}
	return d
}

// heldPolicies are the ways a trust policy pins the account 111122223333:
// by its root, by a role of it, by its id, and by a condition on the
// caller's account.
var heldPolicies = []string{
	`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"sts:AssumeRole"}]}`,
	`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:role/deploy"},"Action":"sts:AssumeRole"}]}`,
	`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"111122223333"},"Action":"sts:AssumeRole"}]}`,
	`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:PrincipalAccount":"111122223333"}}}]}`,
}

// pinnedIn is where the population of policy pinned to an owner lands,
// with its owners, placed with declared.
func pinnedIn(t *testing.T, policy string, declared []Declaration) string {
	t.Helper()
	_, placements := placeAll(t, []byte(policy), declared)
	for _, p := range placements {
		for _, pop := range p.Populations {
			if len(pop.Owners) > 0 {
				return pop.Place.String() + " " + pop.State.String() + " [" + ownersText(pop.Owners) + "]"
			}
		}
	}
	t.Fatalf("%s: no population is pinned: %v", policy, placements)
	return ""
}

// TestAnAccountHeldInADeclaredOrganisationIsYours: an account a caller
// holds to be in an organisation, having read both ids whole in one answer
// of AWS's, is the user's exactly where that organisation is declared, as
// the account declared would be, and the owner says which organisation
// holds it and that it is declared.
func TestAnAccountHeldInADeclaredOrganisationIsYours(t *testing.T) {
	held := awsTenant(ScopeAccount, "111122223333")
	held.Organisation = "o-exampleorgid"
	want := "yours exact [" + declaredAs(held).String() + "]"
	for _, policy := range heldPolicies {
		for _, declared := range [][]Declaration{
			append(declare(t, "aws:o-exampleorgid"), heldMember(t, "111122223333", "o-exampleorgid")),
			{heldMember(t, "111122223333", "o-exampleorgid"), declare(t, "aws:o-exampleorgid")[0]},
			append(declare(t, "aws:o-exampleorgid\ngithub:acme"), heldMember(t, "111122223333", "o-exampleorgid"), heldMember(t, "123456789012", "o-exampleorgid")),
		} {
			if got := pinnedIn(t, policy, declared); got != want {
				t.Errorf("%s with %v: %s, want %s", policy, declared, got, want)
			}
		}
	}
}

// TestNoHeldMembershipIsNoFact: where the organisation is not declared,
// where the one declared is another, and where the account declared is
// another, no membership makes the account yours: it is a named outsider,
// exactly. A membership declares nothing of its own. Where the
// organisation declared is the one the account may be in, as far as was
// read, because no membership holds the account, or two hold it in two
// organisations, the account stays a named outsider, and not known: whether
// it is in the organisation declared is what the organisation's members
// say, and they were not read.
func TestNoHeldMembershipIsNoFact(t *testing.T) {
	outsider, held := awsTenant(ScopeAccount, "111122223333"), awsTenant(ScopeAccount, "111122223333")
	held.Organisation = "o-exampleorgid"
	cases := map[string]struct {
		declared []Declaration
		state    State
	}{
		"nothing held":                    {declare(t, "aws:o-exampleorgid"), StateUnknown},
		"the organisation not declared":   {[]Declaration{heldMember(t, "111122223333", "o-exampleorgid")}, StateExact},
		"another organisation declared":   {append(declare(t, "aws:o-a1b2c3d4e5"), heldMember(t, "111122223333", "o-exampleorgid")), StateExact},
		"another account held":            {append(declare(t, "aws:o-exampleorgid"), heldMember(t, "444455556666", "o-exampleorgid")), StateUnknown},
		"held in two organisations":       {append(declare(t, "aws:o-exampleorgid"), heldMember(t, "111122223333", "o-exampleorgid"), heldMember(t, "111122223333", "o-a1b2c3d4e5")), StateUnknown},
		"held in two, both declared":      {append(declare(t, "aws:o-exampleorgid\naws:o-a1b2c3d4e5"), heldMember(t, "111122223333", "o-exampleorgid"), heldMember(t, "111122223333", "o-a1b2c3d4e5")), StateUnknown},
		"the account declared by another": {append(declare(t, "aws:444455556666"), heldMember(t, "111122223333", "o-exampleorgid")), StateExact},
	}
	for name, c := range cases {
		for _, policy := range heldPolicies {
			got := pinnedIn(t, policy, c.declared)
			if want := "outsider " + c.state.String(); got != want+" ["+outsider.String()+"]" && got != want+" ["+held.String()+"]" {
				t.Errorf("%s, %s: %s, want %s", name, policy, got, want)
			}
		}
	}
	twice := append(declare(t, "aws:o-exampleorgid"), heldMember(t, "111122223333", "o-exampleorgid"), heldMember(t, "111122223333", "o-exampleorgid"))
	if got := pinnedIn(t, heldPolicies[0], twice); got != "yours exact ["+declaredAs(held).String()+"]" {
		t.Errorf("one membership given twice alike is one fact, and the account lands %s", got)
	}
}

// membersDecide reports whether a membership read may decide pop: pinned
// to an AWS account held beside an organisation declared; or to an
// organisation where every account of the by-hand twin, each declared on a
// line or held in an organisation declared, is held in one organisation
// alone, or where a membership holds in it an account that is not the
// user's. An account of the twin whose own membership was not read may be
// in the organisation pinned, and nothing read decides it.
func membersDecide(pop Population, declared, members []Declaration) bool {
	heldIn := map[string][]string{}
	for _, m := range members {
		if !slices.Contains(heldIn[m.Value], m.Organisation) {
			heldIn[m.Value] = append(heldIn[m.Value], m.Organisation)
		}
	}
	declares := func(scope Scope, value string) bool {
		return slices.ContainsFunc(declared, func(d Declaration) bool {
			return d.Namespace == NamespaceAWS && d.Scope == scope && (value == "" || d.Value == value)
		})
	}
	yours := func(account string) bool {
		return declares(ScopeAccount, account) || len(heldIn[account]) == 1 && declares(ScopeOrganisation, heldIn[account][0])
	}
	var twin []string
	for _, d := range declared {
		if d.Namespace == NamespaceAWS && d.Scope == ScopeAccount {
			twin = append(twin, d.Value)
		}
	}
	for account := range heldIn {
		if yours(account) && !slices.Contains(twin, account) {
			twin = append(twin, account)
		}
	}
	everyTwinRead := len(twin) > 0 && !slices.ContainsFunc(twin, func(account string) bool { return len(heldIn[account]) != 1 })
	return slices.ContainsFunc(pop.Owners, func(o Owner) bool {
		switch {
		case o.Namespace != NamespaceAWS:
			return false
		case o.Scope == ScopeAccount:
			return declares(ScopeOrganisation, "") && len(heldIn[o.Value]) > 0
		case o.Scope == ScopeOrganisation:
			return everyTwinRead || slices.ContainsFunc(members, func(m Declaration) bool { return m.Organisation == o.Value && !yours(m.Value) })
		}
		return false
	})
}

// heldOrgPolicy pins the organisation o-exampleorgid by the caller's
// aws:PrincipalOrgID.
const heldOrgPolicy = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-exampleorgid"}}}]}`

// TestAnAccountBesideAnOrganisationIsWhatTheMembersReadSay: a trust policy
// alone never says whether an account is in an organisation. So an account
// pinned beside an organisation declared, and an organisation pinned beside
// an account declared, is a named outsider, not known: the organisation's
// members were not read. Where memberships were read, they decide: an
// account held in the organisation declared is yours, and one held in
// another is a named outsider, exactly; an organisation the account
// declared is held outside of, or that holds an account no line declares,
// is a named outsider, exactly, while one that holds only accounts declared
// may hold others nobody read, and stays not known.
func TestAnAccountBesideAnOrganisationIsWhatTheMembersReadSay(t *testing.T) {
	for _, c := range []struct {
		name     string
		policies []string
		declared []Declaration
		want     string
	}{
		{"an account beside the organisation declared", heldPolicies, declare(t, "aws:o-exampleorgid"), "outsider unknown"},
		{"an account beside two organisations declared", heldPolicies, declare(t, "aws:o-exampleorgid\naws:o-a1b2c3d4e5"), "outsider unknown"},
		{"an account beside an account declared", heldPolicies, declare(t, "aws:444455556666"), "outsider exact"},
		{"an account held in the organisation declared", heldPolicies, append(declare(t, "aws:o-exampleorgid"), heldMember(t, "111122223333", "o-exampleorgid")), "yours exact"},
		{"an account held in another organisation", heldPolicies, append(declare(t, "aws:o-a1b2c3d4e5"), heldMember(t, "111122223333", "o-exampleorgid")), "outsider exact"},
		{"an organisation beside an account declared", []string{heldOrgPolicy}, declare(t, "aws:111122223333"), "outsider unknown"},
		{"an organisation beside an account declared and held in it", []string{heldOrgPolicy}, append(declare(t, "aws:111122223333"), heldMember(t, "111122223333", "o-exampleorgid")), "outsider unknown"},
		{"an organisation beside an account declared and held in another", []string{heldOrgPolicy}, append(declare(t, "aws:111122223333"), heldMember(t, "111122223333", "o-a1b2c3d4e5")), "outsider exact"},
		{"an organisation holding an account no line declares", []string{heldOrgPolicy}, append(declare(t, "aws:111122223333"), heldMember(t, "444455556666", "o-exampleorgid")), "outsider exact"},
		{"an organisation holding only accounts declared", []string{heldOrgPolicy}, append(declare(t, "aws:111122223333\naws:444455556666"), heldMember(t, "444455556666", "o-exampleorgid"), heldMember(t, "111122223333", "o-exampleorgid")), "outsider unknown"},
		{"an organisation beside nothing declared", []string{heldOrgPolicy}, nil, "outsider exact"},
		{"an organisation beside another declared", []string{heldOrgPolicy}, declare(t, "aws:o-a1b2c3d4e5"), "outsider exact"},
		{"an organisation beside its own declaration", []string{heldOrgPolicy}, declare(t, "aws:o-exampleorgid\naws:111122223333"), "yours exact"},
	} {
		for _, policy := range c.policies {
			if got := pinnedIn(t, policy, c.declared); !strings.HasPrefix(got, c.want+" [") {
				t.Errorf("%s, %s: %s, want %s", c.name, policy, got, c.want)
			}
		}
	}
}

// TestAMembershipIsHeldOnlyOfIDsReadWhole: an account and an organisation
// are each read as the declaration grammar reads one, whole, and nothing
// else holds; a membership names no owner by itself.
func TestAMembershipIsHeldOnlyOfIDsReadWhole(t *testing.T) {
	for _, c := range [][2]string{
		{"", ""}, {"111122223333", ""}, {"", "o-exampleorgid"}, {"11112222333", "o-exampleorgid"}, {"1111222233334", "o-exampleorgid"},
		{"111122223333", "o-exampleorgid*"}, {"111122223333", "o-short"}, {"111122223333", "O-EXAMPLEORGID"}, {"o-exampleorgid", "111122223333"},
		{"111122223333", "111122223333"}, {"o-exampleorgid", "o-exampleorgid"}, {" 111122223333", "o-exampleorgid"}, {"111122223333", "o-exampleorgid\n"},
		{"arn:aws:iam::111122223333:root", "o-exampleorgid"}, {"111122223333", "arn:aws:organizations::111122223333:organization/o-exampleorgid"},
	} {
		if d, ok := HeldMember(c[0], c[1]); ok {
			t.Errorf("%q in %q is held: %+v", c[0], c[1], d)
		}
	}
	m := heldMember(t, "111122223333", "o-exampleorgid")
	if !m.IsHeldMember() || m.String() != "aws:111122223333" || declare(t, "aws:111122223333")[0].IsHeldMember() {
		t.Errorf("the membership reads %+v, %s", m, m)
	}
	account := awsTenant(ScopeAccount, "111122223333")
	inOrg := account
	inOrg.Organisation = "o-exampleorgid"
	for _, o := range []Owner{account, inOrg, awsTenant(ScopeOrganisation, "o-exampleorgid")} {
		if m.Names(o, Facts{}) {
			t.Errorf("the membership names %s", o)
		}
	}
	org := declare(t, "aws:o-exampleorgid")[0]
	if !org.Names(inOrg, Facts{}) || org.Names(account, Facts{}) || declare(t, "aws:o-a1b2c3d4e5")[0].Names(inOrg, Facts{}) {
		t.Errorf("the organisation names an account held in it: %v, one not held: %v", org.Names(inOrg, Facts{}), org.Names(account, Facts{}))
	}
	if !strings.Contains(inOrg.String(), `in organisation "o-exampleorgid"`) || inOrg.String() == account.String() {
		t.Errorf("an account held in an organisation renders %s", inOrg)
	}
}

// heldBesideUnread is a policy the report's law drew: a grant pinned to a
// role of 111122223333 or of 111122223334, beside a condition left unread,
// aws:PrincipalAccount IfExists, that may confine it to 111122223333; and a
// grant to 111122223333 in the Organization o-f6g7h8i9j0.
const heldBesideUnread = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:PrincipalArn":["arn:aws:iam::111122223333:role/*","arn:aws:iam::111122223333:role/*","arn:aws:iam::111122223334:role/*"]},"StringEqualsIfExists":{"aws:PrincipalAccount":["111122223333","111122223333","111122223333"]}}},{"Effect":"Allow","Principal":{"AWS":"111122223333"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-f6g7h8i9j0"}}}]}`

// doubtsSaid is each doubt as the owner that raises it and the claims left
// unread that may name it, sorted, so that doubts raised by declarations
// given in another order compare.
func doubtsSaid(doubts []Doubt) []string {
	var out []string
	for _, d := range doubts {
		claims := make([]string, len(d.Unread))
		for i, c := range d.Unread {
			claims[i] = string(c)
		}
		out = append(out, d.Declaration.String()+" on "+strings.Join(claims, ", "))
	}
	slices.Sort(out)
	return out
}

// TestAHeldAccountRaisesTheDoubtsItsByHandTwinRaises: the account
// 111122223333, held in the Organization declared, is the user's, so the
// grant pinned to one of its roles or to one of 111122223334's is a named
// outsider not known, beside a condition left unread that may confine it to
// 111122223333, as it is with that account declared by hand: not exactly
// an outsider, which the engine has not read.
func TestAHeldAccountRaisesTheDoubtsItsByHandTwinRaises(t *testing.T) {
	held := append(declare(t, "aws:o-f6g7h8i9j0"), heldMember(t, "444455556666", "o-f6g7h8i9j0"), heldMember(t, "111122223333", "o-f6g7h8i9j0"))
	byHand := declare(t, "aws:111122223333\naws:o-f6g7h8i9j0")
	outsider := func(declared []Declaration) Population {
		_, placed := placeAll(t, []byte(heldBesideUnread), declared)
		for _, p := range placed {
			for _, pop := range p.Populations {
				if slices.ContainsFunc(pop.Owners, func(o Owner) bool { return o.Value == "111122223334" }) {
					return pop
				}
			}
		}
		t.Fatalf("with %v no population is pinned to 111122223334: %v", declared, placed)
		return Population{}
	}
	a, h := outsider(held), outsider(byHand)
	for _, c := range []struct {
		name string
		pop  Population
	}{{"held", a}, {"by hand", h}} {
		said := doubtsSaid(c.pop.Doubts)
		if c.pop.Place != Outsider || c.pop.State != StateUnknown || len(said) != 1 || !strings.HasPrefix(said[0], "aws:111122223333 on ") {
			t.Errorf("111122223333 %s: %s, doubts %v; want outsider unknown, in doubt of 111122223333", c.name, c.pop, said)
		}
	}
	if !slices.Equal(doubtsSaid(a.Doubts), doubtsSaid(h.Doubts)) {
		t.Errorf("held, the doubts are %v; by hand, %v", doubtsSaid(a.Doubts), doubtsSaid(h.Doubts))
	}
}

// TestAHeldMembershipMovesOnlyItsAccountInward is the law of the facts a
// bundle holds: over drawn policies, owners declared and memberships, a
// membership moves a population only from a named outsider to yours, and
// only one pinned to an account held, in one organisation alone, that is
// declared; everything else lands where it lands with no membership held.
// Each population lands where it lands with each account so held declared
// by hand instead, in the state it lands in there and with the doubts it
// raises there: an account held in a declared organisation is the user's
// as the account declared is, and an unread constraint that may confine a
// grant to it leaves a named outsider unknown as it does beside the
// account declared, since the doubt is the grant's reading and not who
// declared. The exception is a population a membership read decides
// (membersDecide): pinned to an account held beside an organisation
// declared, or to an organisation beside an account declared that is held,
// or that holds an account held, it is by hand a named outsider not known,
// the organisation's members not read, and held a named outsider exactly,
// with no doubt either way. So a membership changes a population's state,
// and not its place, in two ways alone: from exact to unknown, with a
// doubt; and from unknown to exact, where a membership read decides it.
//
// A draw moves a population only where a statement pins 111122223333, a
// membership holds it in one organisation alone and that organisation is
// declared, which a free draw meets a few times in a thousand. So half the
// draws are movable: they add one of the pins of heldPolicies, hold the
// account in one drawn organisation alone, declare that organisation and
// not the account, and keep every statement an Allow, since a Deny may
// leave the pin admitting nobody; and each must move. The other half are
// drawn free, as before. A run of six checks of a hundred draws then draws
// no movable one with probability 2^-600, so the draws themselves must
// move and stay on every run. The law is also held over stated cases, each
// a policy of heldPolicies, of which one set must move and the other stay.
func TestAHeldMembershipMovesOnlyItsAccountInward(t *testing.T) {
	accounts := []string{"111122223333", "444455556666", "123456789012"}
	organisations := []string{"o-a1b2c3d4e5", "o-exampleorgid"}
	law := func(t failer, raw []byte, declarations []string, members []Declaration) (moved, stayed int) {
		t.Helper()
		declared := ReadDeclarations(strings.Join(declarations, "\n")).Owners
		heldIn := map[string][]string{}
		for _, m := range members {
			if !slices.Contains(heldIn[m.Value], m.Organisation) {
				heldIn[m.Value] = append(heldIn[m.Value], m.Organisation)
			}
		}
		heldYours := func(account string) bool {
			return len(heldIn[account]) == 1 && slices.Contains(declarations, "aws:"+heldIn[account][0])
		}
		yours := func(o Owner) bool { return o.Scope == ScopeAccount && heldYours(o.Value) }
		byHand := slices.Clone(declarations)
		for account := range heldIn {
			if heldYours(account) {
				byHand = append(byHand, "aws:"+account)
			}
		}
		_, before := placeAll(t, raw, declared)
		_, after := placeAll(t, raw, slices.Concat(members, declared))
		_, hand := placeAll(t, raw, ReadDeclarations(strings.Join(byHand, "\n")).Owners)
		for i := range before {
			if before[i].Outcome != after[i].Outcome || len(before[i].Populations) != len(after[i].Populations) {
				t.Fatalf("grant %d: %s, and with %v held, %s\n%s", i, before[i], members, after[i], raw)
			}
			if hand[i].Outcome != after[i].Outcome || len(hand[i].Populations) != len(after[i].Populations) {
				t.Fatalf("grant %d: %s with %v held and %v declared, and %s with %v declared by hand\n%s", i, after[i], members, declarations, hand[i], byHand, raw)
			}
			for j, b := range before[i].Populations {
				a, h := after[i].Populations[j], hand[i].Populations[j]
				decided := a.Place == h.Place && h.State == StateUnknown && a.State == StateExact && len(h.Doubts) == 0 && len(a.Doubts) == 0 && membersDecide(h, declared, members)
				if !decided && (a.Place != h.Place || a.State != h.State || !slices.Equal(doubtsSaid(a.Doubts), doubtsSaid(h.Doubts))) {
					t.Fatalf("grant %d: %s, doubts %v, with %v held and %v declared; %s, doubts %v, with %v declared by hand\n%s",
						i, a, doubtsSaid(a.Doubts), members, declarations, h, doubtsSaid(h.Doubts), byHand, raw)
				}
				doubted := b.State == StateExact && a.State == StateUnknown && len(a.Doubts) > 0
				settled := b.State == StateUnknown && a.State == StateExact && membersDecide(b, declared, members)
				if a.Place == b.Place && a.State != b.State && !doubted && !settled {
					t.Fatalf("grant %d: %s is %s with %v held and %v declared\n%s", i, b, a, members, declarations, raw)
				}
				if a.Place == b.Place {
					stayed++
					continue
				}
				if a.Place != Yours || b.Place != Outsider || !slices.ContainsFunc(a.Owners, yours) {
					t.Fatalf("grant %d: %s moved to %s with %v held and %v declared\n%s", i, b, a, members, declarations, raw)
				}
				moved++
			}
		}
		return moved, stayed
	}
	held := func(pairs ...string) []Declaration {
		var members []Declaration
		for i := 0; i < len(pairs); i += 2 {
			members = append(members, heldMember(t, pairs[i], pairs[i+1]))
		}
		return members
	}
	type stated struct {
		declarations []string
		members      []Declaration
	}
	moves := map[string]stated{
		"held in the organisation declared":         {[]string{"aws:o-exampleorgid"}, held("111122223333", "o-exampleorgid")},
		"held twice alike, beside another held":     {[]string{"aws:o-exampleorgid", "github:acme"}, held("111122223333", "o-exampleorgid", "111122223333", "o-exampleorgid", "123456789012", "o-a1b2c3d4e5")},
		"held in one of two organisations declared": {[]string{"aws:o-a1b2c3d4e5", "aws:o-exampleorgid"}, held("111122223333", "o-a1b2c3d4e5")},
	}
	stays := map[string]stated{
		"nothing held":                  {[]string{"aws:o-exampleorgid"}, nil},
		"the organisation not declared": {nil, held("111122223333", "o-exampleorgid")},
		"another organisation declared, the account's membership read":     {[]string{"aws:o-a1b2c3d4e5"}, held("111122223333", "o-exampleorgid")},
		"another organisation declared, the account's membership not read": {[]string{"aws:o-a1b2c3d4e5"}, held("444455556666", "o-exampleorgid")},
		"another account held":            {[]string{"aws:o-exampleorgid"}, held("444455556666", "o-exampleorgid")},
		"held in two organisations":       {[]string{"aws:o-exampleorgid"}, held("111122223333", "o-exampleorgid", "111122223333", "o-a1b2c3d4e5")},
		"held in two, both declared":      {[]string{"aws:o-exampleorgid", "aws:o-a1b2c3d4e5"}, held("111122223333", "o-exampleorgid", "111122223333", "o-a1b2c3d4e5")},
		"the account declared by another": {[]string{"aws:444455556666"}, held("111122223333", "o-exampleorgid")},
		"the account itself declared":     {[]string{"aws:111122223333"}, held("111122223333", "o-exampleorgid")},
	}
	const pinned = "111122223333"
	pins := []policyStatement{
		{sid: "Held", effect: "Allow", principal: `{"AWS": "arn:aws:iam::111122223333:root"}`, action: `"sts:AssumeRole"`},
		{sid: "Held", effect: "Allow", principal: `{"AWS": "arn:aws:iam::111122223333:role/deploy"}`, action: `"sts:AssumeRole"`},
		{sid: "Held", effect: "Allow", principal: `{"AWS": "111122223333"}`, action: `"sts:AssumeRole"`},
		{sid: "Held", effect: "Allow", principal: `{"AWS": "*"}`, action: `"sts:AssumeRole"`, conditions: []policyCondition{{"StringEquals", "aws:PrincipalAccount", []string{pinned}}}},
	}
	t.Run("drawn", func(t *testing.T) {
		moved, stayed := 0, 0
		enoughExamples(t, func(t *rapid.T) {
			statements := rapid.SliceOfN(rapid.Custom(genPolicyStatement), 1, 4).Draw(t, "statements")
			declarations := rapid.SliceOfN(rapid.SampledFrom([]string{"aws:o-a1b2c3d4e5", "aws:o-exampleorgid", "aws:111122223333", "aws:444455556666", "github:acme"}), 0, 3).Draw(t, "declared")
			var members []Declaration
			movable := rapid.Bool().Draw(t, "movable")
			heldIn := ""
			if movable {
				heldIn = rapid.SampledFrom(organisations).Draw(t, "held in")
				for i := range statements {
					statements[i].effect = "Allow"
				}
				at := rapid.IntRange(0, len(statements)).Draw(t, "pinned at")
				statements = slices.Insert(statements, at, rapid.SampledFrom(pins).Draw(t, "pin"))
				declarations = append(slices.DeleteFunc(declarations, func(d string) bool { return d == "aws:"+pinned }), "aws:"+heldIn)
				members = append(members, heldMember(t, pinned, heldIn))
			}
			raw := renderPolicy(t, statements)
			for range rapid.IntRange(0, 3).Draw(t, "memberships") {
				account, organisation := rapid.SampledFrom(accounts).Draw(t, "account"), rapid.SampledFrom(organisations).Draw(t, "organisation")
				if movable && account == pinned {
					organisation = heldIn
				}
				members = append(members, heldMember(t, account, organisation))
			}
			m, s := law(t, raw, declarations, members)
			if movable && m == 0 {
				t.Fatalf("%s is pinned, held in %s alone, which is declared, and nothing moved, %d stayed, with %v held and %v declared\n%s", pinned, heldIn, s, members, declarations, raw)
			}
			moved, stayed = moved+m, stayed+s
		})
		t.Logf("moved %d, stayed %d", moved, stayed)
		if moved == 0 || stayed == 0 {
			t.Fatalf("moved %d, stayed %d; each must be positive", moved, stayed)
		}
	})
	t.Run("stated", func(t *testing.T) {
		// The two ways a membership changes a state that keeps its place,
		// and the absence beside the one a membership read decides. The
		// drawn statement, {"AWS": "111122223333"} beside
		// aws:o-a1b2c3d4e5 declared: with the account's membership read in
		// o-exampleorgid it is in no other, and the outsider is exact, as
		// "another organisation declared, the account's membership read"
		// is; with it not read, as "another organisation declared, the
		// account's membership not read", the outsider stays not known.
		// And a grant pinned to o-a1b2c3d4e5 beside a condition on the
		// caller's account that went unread, exact with aws:o-exampleorgid
		// declared, is not known once 111122223333 is held in it, with the
		// doubt that account raises declared by hand.
		const decidedPolicy = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"111122223333"},"Action":"sts:AssumeRole"}]}`
		const doubtedPolicy = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-a1b2c3d4e5"},"StringEqualsIfExists":{"aws:PrincipalAccount":"111122223333"}}}]}`
		for name, c := range map[string]struct {
			policy        string
			declarations  []string
			members       []Declaration
			before, after State
			doubts        bool
		}{
			"unknown to exact, the account's membership read":     {decidedPolicy, []string{"aws:o-a1b2c3d4e5"}, held("111122223333", "o-exampleorgid"), StateUnknown, StateExact, false},
			"unknown kept, the account's membership not read":     {decidedPolicy, []string{"aws:o-a1b2c3d4e5"}, held("444455556666", "o-exampleorgid"), StateUnknown, StateUnknown, false},
			"exact to unknown, with the doubt the account raises": {doubtedPolicy, []string{"aws:o-exampleorgid"}, held("111122223333", "o-exampleorgid"), StateExact, StateUnknown, true},
			"unknown kept, an account declared whose membership was not read, beside one held in an organisation declared": {
				`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-exampleorgid"}}}]}`,
				[]string{"aws:o-a1b2c3d4e5", "aws:444455556666"}, held("111122223333", "o-a1b2c3d4e5"), StateUnknown, StateUnknown, false},
		} {
			law(t, []byte(c.policy), c.declarations, c.members)
			declared := ReadDeclarations(strings.Join(c.declarations, "\n")).Owners
			states := func(members []Declaration) (State, []Doubt) {
				_, placed := placeAll(t, []byte(c.policy), slices.Concat(members, declared))
				for _, p := range placed {
					for _, pop := range p.Populations {
						if pop.Place == Outsider {
							return pop.State, pop.Doubts
						}
					}
				}
				t.Fatalf("%s: no named outsider in %v", name, placed)
				return 0, nil
			}
			before, _ := states(nil)
			after, doubts := states(c.members)
			if before != c.before || after != c.after || (len(doubts) > 0) != c.doubts {
				t.Errorf("%s: outsider %s with nothing held, %s with %v held, doubts %v; want %s, %s, doubts %v", name, before, after, c.members, doubtsSaid(doubts), c.before, c.after, c.doubts)
			}
		}
		besideUnread := held("444455556666", "o-f6g7h8i9j0", "111122223333", "o-f6g7h8i9j0")
		if m, s := law(t, []byte(heldBesideUnread), []string{"aws:o-f6g7h8i9j0"}, besideUnread); m != 0 || s == 0 {
			t.Errorf("held beside an unread constraint naming it: moved %d, stayed %d; the grant pinned to the Organization is yours already", m, s)
		}
		// Each rule of which membership raises a doubt, beside the unread
		// constraint that may confine the grant pinned to 111122223333 or
		// 111122223334 to 111122223333: held in two Organizations, the
		// account is no one's, as its by-hand twin, which declares nothing
		// for it, and which Organization it is in is not read, so it stays
		// not known beside the Organization declared; held twice alike, it
		// raises its doubt once; declared by
		// hand as well, the declaration raises it and the membership does
		// not; held in an Organization not declared, it raises none.
		doubted := map[string]struct {
			declarations []string
			members      []Declaration
			state        State
			byHand       []bool
		}{
			"held in two organisations":     {[]string{"aws:o-f6g7h8i9j0"}, held("111122223333", "o-f6g7h8i9j0", "111122223333", "o-a1b2c3d4e5"), StateUnknown, nil},
			"held twice alike":              {[]string{"aws:o-f6g7h8i9j0"}, held("111122223333", "o-f6g7h8i9j0", "111122223333", "o-f6g7h8i9j0"), StateUnknown, []bool{false}},
			"declared by hand as well":      {[]string{"aws:o-f6g7h8i9j0", "aws:111122223333"}, held("111122223333", "o-f6g7h8i9j0"), StateUnknown, []bool{true}},
			"the organisation not declared": {[]string{"aws:o-a1b2c3d4e5"}, held("111122223333", "o-f6g7h8i9j0"), StateExact, nil},
		}
		for name, c := range doubted {
			law(t, []byte(heldBesideUnread), c.declarations, c.members)
			_, placed := placeAll(t, []byte(heldBesideUnread), slices.Concat(c.members, ReadDeclarations(strings.Join(c.declarations, "\n")).Owners))
			if len(placed) != 3 || len(placed[2].Populations) != 1 {
				t.Fatalf("%s: the policy places %v; grant 3 must hold one population", name, placed)
			}
			pop := placed[2].Populations[0]
			var byHand []bool
			for _, d := range pop.Doubts {
				byHand = append(byHand, !d.Declaration.IsHeldMember())
			}
			if pop.Place != Outsider || pop.State != c.state || !slices.Equal(byHand, c.byHand) {
				t.Errorf("%s: grant 3 is %s, doubts %v; want outsider %s, doubts declared by hand %v", name, pop, doubtsSaid(pop.Doubts), c.state, c.byHand)
			}
		}
		for _, policy := range heldPolicies {
			for name, c := range moves {
				m, s := law(t, []byte(policy), c.declarations, c.members)
				if m == 0 {
					t.Errorf("%s, %s: moved %d, stayed %d; the pinned account must move inward", name, policy, m, s)
				}
			}
			for name, c := range stays {
				m, s := law(t, []byte(policy), c.declarations, c.members)
				if m != 0 || s == 0 {
					t.Errorf("%s, %s: moved %d, stayed %d; the pinned account must stay where it lands", name, policy, m, s)
				}
			}
		}
	})
}

// TestAServiceIsBoundToTheAccountByWhatItsReadingRestsOn: the ground of a
// service's population says what binds it to the role's own account. A
// service whose row records that its role is passed to it, Lambda, EC2 and
// ECS tasks, rests on IAM's rule on passing whatever its statement writes,
// unless the trust binds it by a condition of its own (Facts.Bound), which
// binds any service; either way it acts for the account's own resources,
// on basis ServiceAccountWorkload, except where nobody said which account
// was read and a condition of its statement pins accounts, which may not
// be the role's own: then it is a service like any other, on ground
// pass-rule still. A Deny moves no other service's basis.
// Config and Bedrock record no passing, and a service no table lists,
// another partition's suffix, an intermediary and the face of "*" are
// bound by nothing else read.
func TestAServiceIsBoundToTheAccountByWhatItsReadingRestsOn(t *testing.T) {
	const own, other = "111122223333", "444455556666"
	service := func(name string) trust.IssuerRef { return trust.IssuerRef(aws.ServiceIssuerPrefix + name) }
	held := func(accounts ...string) *aws.SourceReading { return &aws.SourceReading{Pins: [][]string{accounts}} }
	conditioned := func(accounts ...string) *aws.SourceReading {
		return &aws.SourceReading{Pins: [][]string{accounts}, Named: [][]string{accounts}}
	}
	bare := func(name string) trust.Grant { return grantOf(service(name), eval.Term{}) }
	unread := func(name string) trust.Grant {
		g := bare(name)
		g.Admits = g.Admits.WithCaveat(eval.Caveat{Claim: "aws:sourceaccount", Reason: "not read", Source: "test"})
		return g
	}
	narrowed := grantOf(service("ecs-tasks.amazonaws.com"), eval.Term{"aws:principaltag/team": eval.Exact("a")})
	read := Facts{PrincipalModelled: true, Account: own}
	for _, c := range []struct {
		name   string
		grant  trust.Grant
		facts  Facts
		basis  Basis
		ground Ground
	}{
		{"Lambda", bare("lambda.amazonaws.com"), read, ServiceAccountWorkload, PassRule},
		{"Lambda under a condition held to the account or another", unread("lambda.amazonaws.com"), Facts{PrincipalModelled: true, Account: own, Sources: held(own, other)}, ServiceAccountWorkload, PassRule},
		{"Lambda under a condition pinning an account, no account read", unread("lambda.amazonaws.com"), Facts{PrincipalModelled: true, Sources: held(own)}, ServicePrincipal, PassRule},
		{"EC2, no path read", bare("ec2.amazonaws.com"), read, ServicePrincipal, GroundNotRead},
		{"EC2 on a path of the account's", bare("ec2.amazonaws.com"), Facts{PrincipalModelled: true, Account: own, Path: AccountsPath}, ServiceAccountWorkload, PassRule},
		{"EC2 on AWS's path", bare("ec2.amazonaws.com"), Facts{PrincipalModelled: true, Account: own, Path: AWSsPath}, ServicePrincipal, GroundNotRead},
		{"Lambda on AWS's path, beside another service", bare("lambda.amazonaws.com"), Facts{PrincipalModelled: true, Account: own, Path: AWSsPath}, ServicePrincipal, GroundNotRead},
		// handed its role, a service acts for the account's own resources,
		// unless a condition says, or may say, that it acts for others
		{"Glue", bare("glue.amazonaws.com"), read, ServiceAccountWorkload, PassRule},
		{"Glue, no account read", bare("glue.amazonaws.com"), Facts{PrincipalModelled: true}, ServiceAccountWorkload, PassRule},
		{"Glue held to the account read", unread("glue.amazonaws.com"), Facts{PrincipalModelled: true, Account: own, Sources: conditioned(own), Bound: true}, ServiceAccountWorkload, TrustCondition},
		{"Glue held to the account read, beside a condition not read", unread("glue.amazonaws.com"), Facts{PrincipalModelled: true, Account: own, Sources: conditioned(own), Besides: BesidesNotRead}, ServiceAccountWorkload, PassRule},
		{"Glue under a condition naming the account read where present", unread("glue.amazonaws.com"), Facts{PrincipalModelled: true, Account: own, Sources: &aws.SourceReading{Named: [][]string{{own}}}}, ServiceAccountWorkload, PassRule},
		{"Glue held to the account or another", unread("glue.amazonaws.com"), Facts{PrincipalModelled: true, Account: own, Sources: conditioned(own, other)}, ServicePrincipal, PassRule},
		{"Glue held to another account", unread("glue.amazonaws.com"), Facts{PrincipalModelled: true, Account: own, Sources: conditioned(other)}, ServicePrincipal, PassRule},
		{"Glue under a condition naming nobody", unread("glue.amazonaws.com"), Facts{PrincipalModelled: true, Account: own, Sources: &aws.SourceReading{Named: [][]string{nil}}}, ServicePrincipal, PassRule},
		{"Glue under a condition not read on another key", unread("glue.amazonaws.com"), Facts{PrincipalModelled: true, Account: own, Besides: BesidesNotRead}, ServicePrincipal, PassRule},
		{"Glue held to an account, no account read", unread("glue.amazonaws.com"), Facts{PrincipalModelled: true, Sources: conditioned(own)}, ServicePrincipal, PassRule},
		{"Glue held to an Organization nobody read", unread("glue.amazonaws.com"), Facts{PrincipalModelled: true, Account: own, Besides: OwnOrganisation}, ServicePrincipal, PassRule},
		{"Glue on AWS's path", bare("glue.amazonaws.com"), Facts{PrincipalModelled: true, Account: own, Path: AWSsPath}, ServicePrincipal, GroundNotRead},
		// one whose requests name the role's account acts for it alone
		{"Step Functions held to the account or another", unread("states.amazonaws.com"), Facts{PrincipalModelled: true, Account: own, Sources: conditioned(own, other)}, ServiceAccountWorkload, PassRule},
		{"Step Functions held to the Organization", unread("states.amazonaws.com"), Facts{PrincipalModelled: true, Account: own, Organisation: "o-exampleorgid", Besides: OwnOrganisation}, ServiceAccountWorkload, PassRule},
		{"Step Functions under a condition not read on another key", unread("states.amazonaws.com"), Facts{PrincipalModelled: true, Account: own, Besides: BesidesNotRead}, ServicePrincipal, PassRule},
		{"Step Functions held to an account, no account read", unread("states.amazonaws.com"), Facts{PrincipalModelled: true, Sources: conditioned(own)}, ServicePrincipal, PassRule},
		{"EventBridge through the role AWS made for it", bare("events.amazonaws.com"), Facts{PrincipalModelled: true, Account: own, ServiceLinked: true, Path: AWSsPath, Besides: BesidesNotRead}, ServiceAccountWorkload, ServiceLinked},
		{"Lambda under a condition not read on another key", unread("lambda.amazonaws.com"), Facts{PrincipalModelled: true, Account: own, Besides: BesidesNotRead}, ServiceAccountWorkload, PassRule},
		{"ECS tasks with no condition", bare("ecs-tasks.amazonaws.com"), Facts{PrincipalModelled: true, Account: own, Sources: &aws.SourceReading{}}, ServiceAccountWorkload, PassRule},
		{"ECS tasks with no condition, no account read", bare("ecs-tasks.amazonaws.com"), Facts{PrincipalModelled: true, Sources: &aws.SourceReading{}}, ServiceAccountWorkload, PassRule},
		{"ECS tasks in capitals", bare("ECS-Tasks.amazonaws.com"), read, ServiceAccountWorkload, PassRule},
		{"ECS tasks held to the account read", unread("ecs-tasks.amazonaws.com"), Facts{PrincipalModelled: true, Account: own, Sources: held(own), Bound: true}, ServiceAccountWorkload, TrustCondition},
		{"Config held to the account read", unread("config.amazonaws.com"), Facts{PrincipalModelled: true, Account: own, Sources: held(own), Bound: true}, ServiceAccountWorkload, TrustCondition},
		// bound by a Deny, the place of a service resting on passing
		// does not move, and no other's does
		{"ECS tasks bound by a Deny", bare("ecs-tasks.amazonaws.com"), Facts{PrincipalModelled: true, Account: own, Sources: &aws.SourceReading{}, Bound: true}, ServiceAccountWorkload, TrustCondition},
		{"Config bound by a Deny", bare("config.amazonaws.com"), Facts{PrincipalModelled: true, Account: own, Sources: &aws.SourceReading{}, Bound: true}, ServicePrincipal, TrustCondition},
		{"Lambda bound by its condition", unread("lambda.amazonaws.com"), Facts{PrincipalModelled: true, Account: own, Bound: true}, ServiceAccountWorkload, TrustCondition},
		{"a service no table lists, bound", bare("sns.amazonaws.com"), Facts{PrincipalModelled: true, Account: own, Bound: true}, ServicePrincipal, TrustCondition},
		{"an intermediary, bound", bare("rolesanywhere.amazonaws.com"), Facts{PrincipalModelled: true, Account: own, Bound: true}, ServiceIntermediary, TrustCondition},
		// held by its conditions without being told it is bound, as no
		// caller says, a service rests on passing or on nothing
		{"ECS tasks held, told nothing of a binding", unread("ecs-tasks.amazonaws.com"), Facts{PrincipalModelled: true, Account: own, Sources: held(own)}, ServiceAccountWorkload, PassRule},
		{"ECS tasks under a condition pinning an account, no account read", unread("ecs-tasks.amazonaws.com"), Facts{PrincipalModelled: true, Sources: held(own)}, ServicePrincipal, PassRule},
		{"ECS tasks under a condition not read", unread("ecs-tasks.amazonaws.com"), Facts{PrincipalModelled: true, Account: own, Sources: &aws.SourceReading{}}, ServiceAccountWorkload, PassRule},
		{"ECS tasks narrowed by a condition read", narrowed, read, ServiceAccountWorkload, PassRule},
		{"Config with no condition", bare("config.amazonaws.com"), read, ServicePrincipal, GroundNotRead},
		{"Bedrock with no condition", bare("bedrock.amazonaws.com"), read, ServicePrincipal, GroundNotRead},
		{"a service no table lists", bare("sns.amazonaws.com"), read, ServicePrincipal, GroundNotRead},
		{"ECS tasks in another partition's suffix", bare("ecs-tasks.amazonaws.com.cn"), read, ServicePrincipal, GroundNotRead},
		{"an intermediary", bare("rolesanywhere.amazonaws.com"), read, ServiceIntermediary, GroundNotRead},
	} {
		p := Classify(c.grant, c.facts, nil)
		if len(p.Populations) != 1 || p.Populations[0].Basis != c.basis || p.Populations[0].Ground != c.ground || p.Populations[0].Place != Service || p.Populations[0].State != StateUnknown {
			t.Errorf("%s: %+v, want one unknown service on %v, ground %v", c.name, p.Populations, c.basis, c.ground)
		}
	}
	for _, pop := range Classify(grantOf("", eval.Term{}), Facts{PrincipalModelled: true, Issuerless: aws.AWSServicesAndAccountSAMLProviders}, nil).Populations {
		if pop.Ground != GroundNotRead {
			t.Errorf("the face of *: %v on ground %v", pop.Basis, pop.Ground)
		}
	}
	for g, want := range map[Ground]string{GroundNotRead: "not-read", PassRule: "pass-rule", TrustCondition: "trust-condition"} {
		if g.String() != want {
			t.Errorf("ground %d is written %q, want %q", g, g.String(), want)
		}
	}
}

// TestAHeldServiceIsTheAccountsOwnOnlyWhereTheTrustHoldsIt: Config and
// Bedrock assume a role for a resource of whichever account a request
// names, so each is placed as acting for the account's own resources only
// where the conditions of its statement, together, hold every request to
// the account read, and where nobody said which account was read, or the
// conditions name another, it stays a service like any other. ECS tasks
// are given their role by passing it, which IAM confines to the role's own
// account, so they act for the account's own tasks wherever the conditions
// may hold a request to it, as Lambda does; where nobody said which
// account was read and the conditions pin one, whether it is the role's
// own is not known, and they are a service like any other. A service the
// held table does not list is not moved by such a condition. Conditions
// that share no account admit no request, so the grant admits nobody,
// whether or not an account was read.
func TestAHeldServiceIsTheAccountsOwnOnlyWhereTheTrustHoldsIt(t *testing.T) {
	const own, other, third = "111122223333", "444455556666", "777788889999"
	service := func(name string) trust.IssuerRef { return trust.IssuerRef(aws.ServiceIssuerPrefix + name) }
	held := func(accounts ...string) *aws.SourceReading { return &aws.SourceReading{Pins: [][]string{accounts}} }
	for _, c := range []struct {
		name    string
		service string
		facts   Facts
		basis   Basis
	}{
		{"Config held to the account read", "config.amazonaws.com", Facts{PrincipalModelled: true, Account: own, Sources: held(own)}, ServiceAccountWorkload},
		{"Bedrock held to the account read", "bedrock.amazonaws.com", Facts{PrincipalModelled: true, Account: own, Sources: held(own)}, ServiceAccountWorkload},
		{"ECS tasks held to the account read", "ecs-tasks.amazonaws.com", Facts{PrincipalModelled: true, Account: own, Sources: held(own)}, ServiceAccountWorkload},
		{"ECS tasks held to the account or another", "ecs-tasks.amazonaws.com", Facts{PrincipalModelled: true, Account: own, Sources: held(own, other)}, ServiceAccountWorkload},
		{"ECS tasks held to an account, no account read", "ecs-tasks.amazonaws.com", Facts{PrincipalModelled: true, Sources: held(own)}, ServicePrincipal},
		{"ECS tasks with no condition read", "ecs-tasks.amazonaws.com", Facts{PrincipalModelled: true, Account: own}, ServiceAccountWorkload},
		{"Config in capitals", "Config.amazonaws.com", Facts{PrincipalModelled: true, Account: own, Sources: held(own)}, ServiceAccountWorkload},
		{"Config held to another account", "config.amazonaws.com", Facts{PrincipalModelled: true, Account: own, Sources: held(other)}, ServicePrincipal},
		{"Config held to the account or another", "config.amazonaws.com", Facts{PrincipalModelled: true, Account: own, Sources: held(own, other)}, ServicePrincipal},
		{"Config held to the account by conditions that each name another", "config.amazonaws.com", Facts{PrincipalModelled: true, Account: own, Sources: &aws.SourceReading{Pins: [][]string{{own, other}, {third, own}}}}, ServiceAccountWorkload},
		{"Config with no account read", "config.amazonaws.com", Facts{PrincipalModelled: true, Sources: held(own)}, ServicePrincipal},
		{"Config with no condition read", "config.amazonaws.com", Facts{PrincipalModelled: true, Account: own}, ServicePrincipal},
		{"Config held to nothing", "config.amazonaws.com", Facts{PrincipalModelled: true, Account: own, Sources: &aws.SourceReading{}}, ServicePrincipal},
		{"CodeBuild held to the account read", "codebuild.amazonaws.com", Facts{PrincipalModelled: true, Account: own, Sources: held(own)}, ServicePrincipal},
		{"Lambda held to the account read", "lambda.amazonaws.com", Facts{PrincipalModelled: true, Account: own, Sources: held(own)}, ServiceAccountWorkload},
		{"Lambda held to an account, no account read", "lambda.amazonaws.com", Facts{PrincipalModelled: true, Sources: held(own)}, ServicePrincipal},
	} {
		p := Classify(grantOf(service(c.service), eval.Term{}), c.facts, nil)
		if len(p.Populations) != 1 || p.Populations[0].Basis != c.basis || p.Populations[0].Place != Service || p.Populations[0].State != StateUnknown {
			t.Errorf("%s: %+v, want one unknown service on %v", c.name, p.Populations, c.basis)
		}
	}
	apart := &aws.SourceReading{Pins: [][]string{{own}, {other}}}
	for _, account := range []string{own, ""} {
		if p := Classify(grantOf(service("config.amazonaws.com"), eval.Term{}), Facts{PrincipalModelled: true, Account: account, Sources: apart}, nil); p.Outcome != Nobody || !p.MintsNone {
			t.Errorf("Config held to the account and to another apart, account read %q: placed %s, MintsNone %v; want nobody", account, p, p.MintsNone)
		}
	}
}

// TestAServicePassedItsRoleIsShutOutWhereItsConditionsNameOnlyOtherAccounts:
// IAM lets only the role's own account pass it to a service ("You can only
// use the PassRole permission to pass an IAM role to a service that shares
// the same AWS account."), so Lambda, EC2 and ECS tasks assume it only for
// a resource of the account read, and AWS sends that account as
// aws:SourceAccount ("The calling service passes the account ID of the
// original resource to the called service."), a key absent from the
// request failing a condition that needs it. Where the statement's
// conditions name only other accounts, no request satisfies them, and the
// grant admits nobody, as one whose conditions share no account does.
// Where they name the account read among others, it is not shut out; read
// with no account, which account they name is not known to be another, so
// the grant is placed (TestAServiceIsBoundToTheAccountByWhatItsReadingRestsOn).
// A service given its role otherwise, Config, is held to the other account
// and stays a service like any other.
func TestAServicePassedItsRoleIsShutOutWhereItsConditionsNameOnlyOtherAccounts(t *testing.T) {
	const own, other, third = "111122223333", "444455556666", "777788889999"
	service := func(name string) trust.IssuerRef { return trust.IssuerRef(aws.ServiceIssuerPrefix + name) }
	for _, name := range []string{"lambda.amazonaws.com", "ec2.amazonaws.com", "ecs-tasks.amazonaws.com", "ECS-Tasks.amazonaws.com"} {
		for _, sources := range []aws.SourceReading{
			{Pins: [][]string{{other}}},
			{Pins: [][]string{{other, third}}},
			{Pins: [][]string{{other}, {other}}},
			{Pins: [][]string{{other, third}, {third, other}}},
		} {
			p := Classify(grantOf(service(name), eval.Term{}), Facts{PrincipalModelled: true, Account: own, Path: AccountsPath, Sources: &sources}, nil)
			if p.Outcome != Nobody || !p.MintsNone || p.Populations != nil {
				t.Errorf("%s held to %v, read in %s: placed %s, MintsNone %v; want nobody", name, sources.Pins, own, p, p.MintsNone)
			}
		}
		for _, c := range []struct {
			name    string
			account string
			sources aws.SourceReading
			basis   Basis
		}{
			{"held to the account read and another", own, aws.SourceReading{Pins: [][]string{{other, own}}}, ServiceAccountWorkload},
			{"held to another, no account read", "", aws.SourceReading{Pins: [][]string{{other}}}, ServicePrincipal},
			{"held by no pin", own, aws.SourceReading{}, ServiceAccountWorkload},
		} {
			p := Classify(grantOf(service(name), eval.Term{}), Facts{PrincipalModelled: true, Account: c.account, Path: AccountsPath, Sources: &c.sources}, nil)
			if p.Outcome != Placed || len(p.Populations) != 1 || p.Populations[0].Basis != c.basis || p.Populations[0].Ground != PassRule {
				t.Errorf("%s %s: placed %s, %+v; want one population on %v, ground pass-rule", name, c.name, p, p.Populations, c.basis)
			}
		}
	}
	p := Classify(grantOf(service("config.amazonaws.com"), eval.Term{}), Facts{PrincipalModelled: true, Account: own, Sources: &aws.SourceReading{Pins: [][]string{{other}}}}, nil)
	if p.Outcome != Placed || len(p.Populations) != 1 || p.Populations[0].Basis != ServicePrincipal {
		t.Errorf("Config held to another account: placed %s, %+v; want a service like any other", p, p.Populations)
	}
}

// TestAServicePassedItsRoleIsShutOutWhereItsConditionsRefuseTheAccount:
// Lambda, EC2 and ECS tasks assume a role passed to them for a resource of
// the role's own account alone, and a request carrying aws:SourceAccount
// carries that resource's account. Where the statement needs the key
// present and refuses the account read in it, under StringNotEquals and
// its kin (aws.SourceReading.ShutsOut), no request satisfies it, and the
// grant admits nobody. Refusing it beside nothing that needs the key
// present, which a request may then lack, or refusing another account, or
// read with no account, the grant is placed as before, and so is Config's
// under the same conditions, which acts for a resource of whichever
// account a request comes from.
func TestAServicePassedItsRoleIsShutOutWhereItsConditionsRefuseTheAccount(t *testing.T) {
	const own, other = "111122223333", "444455556666"
	service := func(name string) trust.IssuerRef { return trust.IssuerRef(aws.ServiceIssuerPrefix + name) }
	reading := func(conditions string) *aws.SourceReading {
		r := aws.SourceAccounts([]byte(`{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole","Condition":{`+conditions+`}}`), aws.SourceKeysNotKnown)
		return &r
	}
	present := `"Null":{"aws:SourceAccount":"false"},`
	refusing := reading(present + `"StringNotEquals":{"aws:SourceAccount":"` + own + `"}`)
	for _, name := range []string{"lambda.amazonaws.com", "ec2.amazonaws.com", "ecs-tasks.amazonaws.com", "ECS-Tasks.amazonaws.com"} {
		p := Classify(grantOf(service(name), eval.Term{}), Facts{PrincipalModelled: true, Account: own, Path: AccountsPath, Sources: refusing}, nil)
		if p.Outcome != Nobody || !p.MintsNone || p.Populations != nil {
			t.Errorf("%s refusing %s where it needs the key, read in it: placed %s, MintsNone %v; want nobody", name, own, p, p.MintsNone)
		}
		for _, c := range []struct {
			name    string
			account string
			sources *aws.SourceReading
		}{
			{"refusing the account read alone", own, reading(`"StringNotEquals":{"aws:SourceAccount":"` + own + `"}`)},
			{"refusing another account where it needs the key", own, reading(present + `"StringNotEquals":{"aws:SourceAccount":"` + other + `"}`)},
			{"refusing an account where it needs the key, no account read", "", refusing},
		} {
			p := Classify(grantOf(service(name), eval.Term{}), Facts{PrincipalModelled: true, Account: c.account, Path: AccountsPath, Sources: c.sources}, nil)
			if p.Outcome != Placed || len(p.Populations) != 1 || p.Populations[0].Basis != ServiceAccountWorkload || p.Populations[0].Ground != PassRule {
				t.Errorf("%s %s: placed %s, %+v; want one population acting for the account's own resources, ground pass-rule", name, c.name, p, p.Populations)
			}
		}
	}
	p := Classify(grantOf(service("config.amazonaws.com"), eval.Term{}), Facts{PrincipalModelled: true, Account: own, Sources: refusing}, nil)
	if p.Outcome != Placed || len(p.Populations) != 1 || p.Populations[0].Basis != ServicePrincipal {
		t.Errorf("Config refusing the account read: placed %s, %+v; want a service like any other", p, p.Populations)
	}
}

// TestWithoutLeavesTheRefusedPopulationsOut: a placement that is not placed
// is kept as it is, and so is one whose populations are all kept; one
// whose every population is refused lets nobody in, by Denies; and the
// rest land where the outermost population kept lands, the places, state
// and owners of the refused ones dropped with them, the placement given
// left as it was.
func TestWithoutLeavesTheRefusedPopulationsOut(t *testing.T) {
	acme := Owner{Issuer: "https://token.actions.githubusercontent.com", Value: "acme"}
	anyone := Population{Term: 0, Place: Anyone, State: StateExact}
	outsider := Population{Term: 1, Place: Outsider, State: StateUnknown, Owners: []Owner{acme}}
	service := Population{Term: 2, Place: Service, State: StateExact}
	whole := Placement{Outcome: Placed, Places: []Place{Anyone, Service}, State: StateExact, Populations: []Population{anyone, outsider, service}}
	every := func(Population) bool { return true }
	none := func(Population) bool { return false }

	for _, p := range []Placement{{Outcome: Refused}, {Outcome: Nobody, MintsNone: true}} {
		if got := p.Without(every); !reflect.DeepEqual(got, p) {
			t.Errorf("%v without every population is %+v; want it as it was", p, got)
		}
	}
	if got := whole.Without(none); !reflect.DeepEqual(got, whole) {
		t.Errorf("without nothing refused, %+v; want %+v", got, whole)
	}
	if got, want := whole.Without(every), (Placement{Outcome: Nobody, Denied: true}); !reflect.DeepEqual(got, want) {
		t.Errorf("without every population, %+v; want %+v", got, want)
	}
	got := whole.Without(func(pop Population) bool { return pop.Place == Anyone })
	want := Placement{Outcome: Placed, Places: []Place{Outsider, Service}, State: StateUnknown, Owners: []Owner{acme}, Populations: []Population{outsider, service}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("without anyone, %+v; want %+v", got, want)
	}
	if got := whole.Without(func(pop Population) bool { return pop.Place != Service }); got.String() != "service exact" {
		t.Errorf("without all but the service, %v; want service exact", got)
	}
	if !reflect.DeepEqual(whole.Populations, []Population{anyone, outsider, service}) {
		t.Errorf("Without changed the placement it was given: %+v", whole.Populations)
	}
}

// TestNotFollowedMovesWhatWasNotFollowedToAnyone: a placement that is not
// placed is kept as it is, and so is one none of whose populations is
// moved; each population moved lands with anyone, not known, on basis
// CallersNotFollowed, keeping its term, the owners it is pinned to and what
// the Denies of its policy did to it and nothing else, and the placement lands where its outermost population
// then lands, the placement given left as it was.
func TestNotFollowedMovesWhatWasNotFollowedToAnyone(t *testing.T) {
	account := declaredAs(awsTenant(ScopeAccount, "111122223333"))
	yours := Population{Term: 0, Place: Yours, State: StateExact, Basis: Pinned, Owners: []Owner{account}, SparedBy: []int{2, 3}, SparesNone: true, DeniesNarrow: true}
	service := Population{Term: 1, Place: Service, State: StateExact, Basis: ServicePrincipal}
	whole := Placement{Outcome: Placed, Places: []Place{Yours, Service}, State: StateExact, Owners: []Owner{account}, Populations: []Population{yours, service}}
	every := func(Population) bool { return true }
	none := func(Population) bool { return false }

	for _, p := range []Placement{{Outcome: Refused}, {Outcome: Nobody, MintsNone: true}} {
		if got := p.NotFollowed(every); !reflect.DeepEqual(got, p) {
			t.Errorf("%v with every population not followed is %+v; want it as it was", p, got)
		}
	}
	if got := whole.NotFollowed(none); !reflect.DeepEqual(got, whole) {
		t.Errorf("with nothing moved, %+v; want %+v", got, whole)
	}
	got := whole.NotFollowed(func(pop Population) bool { return pop.Place == Yours })
	moved := Population{Term: 0, Place: Anyone, State: StateUnknown, Basis: CallersNotFollowed, Owners: []Owner{account}, SparedBy: []int{2, 3}, SparesNone: true, DeniesNarrow: true}
	want := Placement{Outcome: Placed, Places: []Place{Anyone, Service}, State: StateUnknown, Owners: []Owner{account}, Populations: []Population{moved, service}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("with yours not followed, %+v; want %+v", got, want)
	}
	if !reflect.DeepEqual(whole.Populations, []Population{yours, service}) {
		t.Errorf("NotFollowed changed the placement it was given: %+v", whole.Populations)
	}
}

// TestALinkedServicesOwnRoleActsForTheAccountsOwnResources: a service the
// table of linked workloads lists acts for the account's own resources
// where the role is the service-linked role AWS made for it
// (Facts.ServiceLinked), on ground service-linked; the same service in a
// role the account made, and a service-linked role of a service the table
// does not list, are services like any other. A condition of the trust that
// binds the service keeps the ground it gives; IAM's rule on passing gives
// none, since nobody passed a role AWS made. Its statement's
// conditions are read as for a service given its role by passing it, which
// acts for the account's own resources too: shutting out the account read
// (Facts.ShutOut), they admit nobody; pinning an account where nobody said
// which was read (Facts.PinsUnread), the service is one like any other.
func TestALinkedServicesOwnRoleActsForTheAccountsOwnResources(t *testing.T) {
	const own, other = "111122223333", "444455556666"
	service := func(name string) trust.Grant {
		return grantOf(trust.IssuerRef(aws.ServiceIssuerPrefix+name), eval.Term{})
	}
	linked := Facts{PrincipalModelled: true, Account: own, ServiceLinked: true}
	for _, c := range []struct {
		name   string
		grant  trust.Grant
		facts  Facts
		basis  Basis
		ground Ground
	}{
		{"ECS's own role", service("ecs.amazonaws.com"), linked, ServiceAccountWorkload, ServiceLinked},
		{"ECS's own role in capitals", service("ECS.amazonaws.com"), linked, ServiceAccountWorkload, ServiceLinked},
		{"ECS's own role, no account read", service("ecs.amazonaws.com"), Facts{PrincipalModelled: true, ServiceLinked: true}, ServiceAccountWorkload, ServiceLinked},
		{"Support's own role", service("support.amazonaws.com"), linked, ServiceAccountWorkload, ServiceLinked},
		{"Elastic Load Balancing's own role", service("elasticloadbalancing.amazonaws.com"), linked, ServiceAccountWorkload, ServiceLinked},
		{"ECS's own role, bound by a condition", service("ecs.amazonaws.com"), Facts{PrincipalModelled: true, Account: own, ServiceLinked: true, Bound: true}, ServiceAccountWorkload, TrustCondition},
		{"ECS's own role, pinned where no account was read", service("ecs.amazonaws.com"), Facts{PrincipalModelled: true, ServiceLinked: true, Sources: &aws.SourceReading{Pins: [][]string{{other}}}}, ServicePrincipal, ServiceLinked},
		{"Lambda's own role, which nobody passed", service("lambda.amazonaws.com"), linked, ServiceAccountWorkload, ServiceLinked},
		{"Batch's own role, which nobody handed it", service("batch.amazonaws.com"), linked, ServiceAccountWorkload, ServiceLinked},
		{"EKS's own role", service("eks.amazonaws.com"), linked, ServiceAccountWorkload, ServiceLinked},
		{"EventBridge's own role", service("events.amazonaws.com"), linked, ServiceAccountWorkload, ServiceLinked},
		{"IAM Roles Anywhere's own role", service("rolesanywhere.amazonaws.com"), linked, ServiceAccountWorkload, ServiceLinked},
		{"EC2's own role", service("ec2.amazonaws.com"), linked, ServicePrincipal, GroundNotRead},
		{"Step Functions on AWS's path", service("states.amazonaws.com"), linked, ServicePrincipal, GroundNotRead},
		{"a role the account made trusting IAM Roles Anywhere", service("rolesanywhere.amazonaws.com"), Facts{PrincipalModelled: true, Account: own}, ServiceIntermediary, GroundNotRead},
		{"a role the account made trusting ECS", service("ecs.amazonaws.com"), Facts{PrincipalModelled: true, Account: own}, ServicePrincipal, GroundNotRead},
		{"Organizations' own role", service("organizations.amazonaws.com"), linked, ServicePrincipal, GroundNotRead},
		{"Trusted Advisor's own role", service("trustedadvisor.amazonaws.com"), linked, ServicePrincipal, GroundNotRead},
		{"Config's own role", service("config.amazonaws.com"), linked, ServicePrincipal, GroundNotRead},
		{"ECS in another partition's suffix", service("ecs.amazonaws.com.cn"), linked, ServicePrincipal, GroundNotRead},
		{"another intermediary on AWS's path", service("ssm.amazonaws.com"), linked, ServiceIntermediary, GroundNotRead},
	} {
		p := Classify(c.grant, c.facts, nil)
		if len(p.Populations) != 1 || p.Populations[0].Basis != c.basis || p.Populations[0].Ground != c.ground || p.Populations[0].Place != Service || p.Populations[0].State != StateUnknown {
			t.Errorf("%s: %+v, want one unknown service on %v, ground %v", c.name, p.Populations, c.basis, c.ground)
		}
	}
	for _, sources := range []aws.SourceReading{{Pins: [][]string{{other}}}, {Pins: [][]string{{other, own}}, Refused: []string{own}}} {
		p := Classify(service("ecs.amazonaws.com"), Facts{PrincipalModelled: true, Account: own, ServiceLinked: true, Sources: &sources}, nil)
		if p.Outcome != Nobody || !p.MintsNone || p.Populations != nil {
			t.Errorf("ECS's own role held to %v, refusing %v, read in %s: placed %s, MintsNone %v; want nobody", sources.Pins, sources.Refused, own, p, p.MintsNone)
		}
	}
	for _, pop := range Classify(grantOf("", eval.Term{}), Facts{PrincipalModelled: true, Issuerless: aws.AWSServices, ServiceLinked: true}, nil).Populations {
		if pop.Basis != AnyService || pop.Ground != GroundNotRead {
			t.Errorf("the face of * in a role AWS made: %v on ground %v", pop.Basis, pop.Ground)
		}
	}
	if ServiceLinked.String() != "service-linked" {
		t.Errorf("the ground of a linked service's own role is written %q", ServiceLinked.String())
	}
}

package ring

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"pgregory.net/rapid"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/parse/azure"
	"github.com/CloudArq-net/cloudarq/internal/parse/gcp"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// ringOf is the ring a placed grant is in, or -1 when it is only beside
// the rings.
func ringOf(p Placement) Place {
	for _, place := range p.Places {
		if place.Ring() {
			return place
		}
	}
	return -1
}

// drawnGrant is a generated grant and the census's facts for its issuer.
type drawnGrant struct {
	grant trust.Grant
	facts Facts
}

// genAnyGrant draws a grant of every kind the classifier meets: GitHub's,
// an AWS principal's, a per-tenant issuer's, one with no issuer, a SAML
// provider's, a service's, and others the census records or does not.
func genAnyGrant(t *rapid.T) drawnGrant {
	switch rapid.IntRange(0, 7).Draw(t, "kind") {
	case 0, 1, 2:
		facts := githubFacts()
		switch rapid.SampledFrom([]Established{Unverified, Yes, No}).Draw(t, "ignore case") {
		case Yes:
			facts.Tenancy.NamesIgnoreCase, facts.Tenancy.NamesCaseKnown = true, true
		case No:
			facts.Tenancy.NamesCaseKnown = true
		}
		return drawnGrant{genGitHubGrant(t, true).grant, facts}
	case 3:
		term := eval.Term{}
		if rapid.Bool().Draw(t, "account") {
			term["aws:principalaccount"] = eval.Exact(rapid.SampledFrom(universeAccounts).Draw(t, "account id"))
		}
		if rapid.Bool().Draw(t, "arn") {
			term["aws:principalarn"] = rapid.SampledFrom([]eval.StringSet{eval.Glob("arn:aws:iam::111122223333:*"), eval.Unknown("x"), eval.Glob("arn:aws:iam::*")}).Draw(t, "arn pattern")
		}
		return drawnGrant{grantOf(aws.AWSPrincipalIssuer, term), Facts{PrincipalModelled: true}}
	case 4:
		facts := perTenantFacts("tenant-1", rapid.SampledFrom([]Kind{KindName, KindID}).Draw(t, "tenant kind"),
			rapid.SampledFrom([]Established{Unverified, Yes, No}).Draw(t, "recyclable"),
			rapid.SampledFrom([]Membership{MembershipUnverified, Controlled, OpenToAnyone}).Draw(t, "membership"))
		return drawnGrant{grantOf("https://oidc.example.com/tenant-1", eval.Term{"sub": eval.Exact("x")}), facts}
	case 5:
		population := rapid.SampledFrom([]aws.Population{aws.EveryIssuer, aws.AWSServices, aws.AccountSAMLProviders, aws.AWSServicesAndAccountSAMLProviders}).Draw(t, "population")
		return drawnGrant{grantOf("", eval.Term{}), Facts{Issuerless: population, PrincipalModelled: true}}
	case 6:
		issuer := rapid.SampledFrom([]trust.IssuerRef{samlVendor, serviceIssuer("sns.amazonaws.com"), serviceIssuer(rapid.SampledFrom(intermediaryServices).Draw(t, "intermediary"))}).Draw(t, "unread")
		return drawnGrant{grantOf(issuer, genSourceTerm(t)), Facts{PrincipalModelled: true}}
	}
	issuer := rapid.SampledFrom([]trust.IssuerRef{cognitoIssuer, googleIssuer, facebookIssuer, "https://ci.example.com"}).Draw(t, "other issuer")
	return drawnGrant{grantOf(issuer, eval.Term{"sub": eval.Exact("x")}), censusFacts(issuer)}
}

// intermediaryServices are the services the parser's table of
// intermediaries lists, each of which AWS documents as assuming a role for
// identities outside IAM. The generators draw them beside a service the
// table does not list.
var intermediaryServices = []string{"rolesanywhere.amazonaws.com", "credentials.iot.amazonaws.com", "ssm.amazonaws.com", "pods.eks.amazonaws.com", "transfer.amazonaws.com"}

func serviceIssuer(name string) trust.IssuerRef {
	return trust.IssuerRef(aws.ServiceIssuerPrefix + name)
}

// isIntermediary reports whether a grant's issuer is a service the
// generators draw as one the table lists.
func isIntermediary(issuer trust.IssuerRef) bool {
	return slices.ContainsFunc(intermediaryServices, func(name string) bool { return serviceIssuer(name) == issuer })
}

// genSourceTerm draws the conditions a service's grant may carry: none, or
// the source account and the source ARN AWS recommends, read exactly, so
// that a place a later reading of them could make certain is drawn with
// them already there.
func genSourceTerm(t *rapid.T) eval.Term {
	term := eval.Term{}
	if rapid.Bool().Draw(t, "source account") {
		term["aws:sourceaccount"] = eval.Exact(rapid.SampledFrom(universeAccounts).Draw(t, "source account id"))
	}
	if rapid.Bool().Draw(t, "source arn") {
		term["aws:sourcearn"] = rapid.SampledFrom([]eval.StringSet{
			eval.Exact("arn:aws:rolesanywhere:us-east-1:111122223333:trust-anchor/TA_ID"),
			eval.Glob("arn:aws:ssm:us-east-1:111122223333:*"),
		}).Draw(t, "source arn value")
	}
	return term
}

// genAnyDeclared draws declarations over every namespace the generators pin
// in, so that each kind of grant meets a declaration that matches it, and
// the URLs of the other issuers the generators draw, which a user
// running one of them would declare, though that moves none of their
// grants.
func genAnyDeclared(t *rapid.T) []Declaration {
	candidates := []string{
		"github:acme", "github:@123456", "github:beta@654321", "github:ACME",
		"aws:111122223333", "aws:o-a1b2c3d4e5", "saml:" + string(samlVendor),
		"issuer:https://oidc.example.com/tenant-1",
		"issuer:" + string(cognitoIssuer), "issuer:" + string(googleIssuer), "issuer:" + string(facebookIssuer), "issuer:https://ci.example.com",
	}
	var lines []string
	for _, c := range candidates {
		if rapid.IntRange(0, 2).Draw(t, "declare "+c) == 0 {
			lines = append(lines, c)
		}
	}
	d := ReadDeclarations(strings.Join(lines, "\n"))
	if d.Overrun != nil || len(d.Refused) != 0 {
		t.Fatalf("the generator wrote a declaration the parser refused: %+v %v", d.Overrun, d.Refused)
	}
	return d.Owners
}

// genCaseDoubt draws the grant whose doubt only the user's declarations
// raise: a GitHub grant that pins an owner of the universe by name, in a
// subject form the census reads or by the owner's claim, while the census
// leaves GitHub's case rule unverified, with that owner declared in another
// letter case and never in its own, beside the other declarations
// genAnyDeclared draws. genAnyGrant and genAnyDeclared, drawn apart, meet
// that shape too rarely for a property that must hold such a doubt to the
// law on every run.
func genCaseDoubt(t *rapid.T) (drawnGrant, []Declaration) {
	owner := rapid.SampledFrom(universeOwners).Draw(t, "owner in another case")
	repo := rapid.SampledFrom(universeRepos).Draw(t, "repo").name
	pin := rapid.SampledFrom([]struct {
		claim trust.ClaimKey
		set   eval.StringSet
	}{
		{"sub", eval.Glob("repo:" + owner + "/*")},
		{"sub", eval.Glob("repo:" + owner + "/" + repo + ":*")},
		{"sub", eval.Exact("repo:" + owner + "/" + repo + ":ref:refs/heads/main")},
		{"sub", eval.Glob("repository_owner:" + owner + ":*")},
		{"sub", eval.Exact("repository_owner:" + owner)},
		{"repository_owner", eval.Exact(owner)},
	}).Draw(t, "pin")
	term := eval.Term{"aud": eval.Exact("sts.amazonaws.com"), pin.claim: pin.set}
	spelling := rapid.SampledFrom([]string{strings.ToUpper(owner), strings.ToUpper(owner[:1]) + owner[1:]}).Draw(t, "spelling")
	lines := []string{"github:" + spelling}
	for _, o := range genAnyDeclared(t) {
		if o.Namespace != NamespaceGitHub || o.Name != owner {
			lines = append(lines, o.String())
		}
	}
	d := ReadDeclarations(strings.Join(lines, "\n"))
	if d.Overrun != nil || len(d.Refused) != 0 {
		t.Fatalf("the generator wrote a declaration the parser refused: %+v %v", d.Overrun, d.Refused)
	}
	return drawnGrant{grantOf(githubIssuer, term), githubFacts()}, d.Owners
}

// genIDBesideRepository draws a GitHub grant whose reading of the owner's
// id rests on facts the census may not hold: a name pinned by
// repository_owner, a repository of the name's, a list of two, or a
// pattern on one, and a subject holding a value of infra that carries the
// declared id, which a token of the name meets, beside one or two values
// that write the owner's id, each led by the name as declared, in another
// letter case, or with a ? for its last rune, and the id whole or with a
// ? for its last digits. After the id a run of ? may stand for the / and
// the repository's name, as long as /infra or /site or not, before the
// rest of a repository's name, a :, a / and a name, or a *; so whether the
// rune after the run goes on with a repository's name, which only the
// repository's characters say, and whether the name written is the one
// declared, which only the case rule says, decide what the value
// carries. The census says names that differ in case alone are one owner,
// two, or nothing. The name is declared with its id.
func genIDBesideRepository(t *rapid.T) (drawnGrant, []Declaration) {
	owner := rapid.SampledFrom(universeOwners).Draw(t, "owner beside a repository")
	id := universeIDs[owner]
	facts := githubFacts()
	switch rapid.SampledFrom([]Established{Unverified, Yes, No}).Draw(t, "case rule beside a repository") {
	case Yes:
		facts.Tenancy.NamesIgnoreCase, facts.Tenancy.NamesCaseKnown = true, true
	case No:
		facts.Tenancy.NamesCaseKnown = true
	}
	term := eval.Term{"aud": eval.Exact("sts.amazonaws.com")}
	switch rapid.IntRange(0, 3).Draw(t, "the repository") {
	case 0:
		term["repository"] = eval.Exact(owner + "/infra")
	case 1:
		term["repository"] = eval.Exact(owner + "/infra").Join(eval.Exact(owner + "/site"))
	case 2:
		term["repository"] = eval.Glob(owner + "/" + rapid.SampledFrom([]string{"infr?", "inf??", "?nfra", "*"}).Draw(t, "pattern on the repository"))
	}
	if _, ok := term["repository"]; !ok || rapid.Bool().Draw(t, "repository_owner beside the repository") {
		term["repository_owner"] = eval.Exact(owner)
	}
	sub := eval.Glob("repo:" + owner + "@" + id + "/*")
	for range rapid.IntRange(1, 2).Draw(t, "values writing the id") {
		name := rapid.SampledFrom([]string{owner, strings.ToUpper(owner[:1]) + owner[1:], owner[:len(owner)-1] + "?", strings.ToUpper(owner[:1]) + owner[1:len(owner)-1] + "?"}).Draw(t, "name written")
		digits := rapid.IntRange(1, len(id)).Draw(t, "digits of the id written")
		if rapid.Bool().Draw(t, "the id whole") {
			digits = len(id)
		}
		over := rapid.SampledFrom([]int{0, 1, 5, 6, 7}).Draw(t, "a run over the / and the repository's name")
		after := rapid.SampledFrom([]string{"a:*", "e:*", "ra:*", ":*", "/infra:*", "infra:*", "/site:*", "*", ""}).Draw(t, "after the run")
		if repo := rapid.SampledFrom([]string{"", "infra", "site"}).Draw(t, "a run as long as the / and a repository's name"); repo != "" {
			over, after = len(repo)+1, repo[len(repo)-1:]+":*"
		}
		sub = sub.Join(eval.Glob("repo:" + name + "@" + id[:digits] + strings.Repeat("?", len(id)-digits+over) + after))
	}
	term["sub"] = sub
	return drawnGrant{grantOf(githubIssuer, term), facts}, ReadDeclarations("github:" + owner + "@" + id).Owners
}

// forgetsTheNamespace names the unverification that forgets where owners
// are declared.
const forgetsTheNamespace = "the namespace"

// unverifications are every census fact turned to what the census writes
// when no vendor sentence establishes it.
var unverifications = []struct {
	name   string
	forget func(*Facts)
}{
	{"the issuer", func(f *Facts) { f.IssuerKind = NotSurveyed }},
	{"anonymous tokens", func(f *Facts) { f.AnonymousTokens = Unverified }},
	{forgetsTheNamespace, func(f *Facts) { f.Namespace = "" }},
	{"the tenancy facts", func(f *Facts) { f.Tenancy = nil }},
	{"the owner characters", func(f *Facts) {
		if f.Tenancy != nil {
			f.Tenancy.OwnerCharacters = nil
		}
	}},
	{"the repository characters", func(f *Facts) {
		if f.Tenancy != nil {
			f.Tenancy.RepositoryCharacters = nil
		}
	}},
	{"the case rule", func(f *Facts) {
		if f.Tenancy != nil {
			f.Tenancy.NamesIgnoreCase, f.Tenancy.NamesCaseKnown = false, false
		}
	}},
	{"the tenant", func(f *Facts) { f.Tenant.Value = "" }},
	{"the membership", func(f *Facts) { f.Tenant.Membership = MembershipUnverified }},
	{"the recyclability", func(f *Facts) { f.Tenant.Recyclable = Unverified }},
	{"the population", func(f *Facts) { f.Issuerless = aws.EveryIssuer }},
	{"the principal", func(f *Facts) { f.PrincipalModelled = false }},
}

// TestUnverifiedFactsNeverMoveAGrantInward is data monotonicity: turning
// any census fact to unverified never moves a grant inward, never out of
// the rings, and never makes a place it leaves where it was more certain
// than it was. Every example also draws the grant whose doubt a name
// declared in another letter case raises, and the grant
// genIDBesideRepository draws, whose subject's reading of the owner's id
// rests on the repository's characters and the case rule, and holds each
// to the same law. A
// GitHub grant with an alternative no token meets, as noTokenMeets says, is
// left out, for the reason TestAnAlternativeNoTokenMeetsIsOutsideTheLaw
// holds.
func TestUnverifiedFactsNeverMoveAGrantInward(t *testing.T) {
	compared, moved, lessCertain, intermediaries, met, unmet := 0, 0, 0, 0, 0, 0
	enoughExamples(t, func(t *rapid.T) {
		d := genAnyGrant(t)
		declared := genAnyDeclared(t)
		if isIntermediary(d.grant.Issuer) {
			intermediaries++
		}
		doubted, doubting := genCaseDoubt(t)
		beside, besideDeclared := genIDBesideRepository(t)
		for _, drawn := range []struct {
			d        drawnGrant
			declared []Declaration
		}{{d, declared}, {doubted, doubting}, {beside, besideDeclared}} {
			d, declared := drawn.d, drawn.declared
			if d.grant.Issuer == githubIssuer {
				if slices.ContainsFunc(d.grant.Admits.Terms(), func(term eval.Term) bool { return noTokenMeets(term, d.facts, declared) }) {
					unmet++
					continue
				}
				met++
			}
			before := Classify(d.grant, d.facts, declared)
			for _, u := range unverifications {
				facts := d.facts
				if facts.Tenancy != nil {
					tenancy := *facts.Tenancy
					facts.Tenancy = &tenancy
				}
				u.forget(&facts)
				after := Classify(d.grant, facts, declared)
				compared++
				if failure := judgeForget(u.name, before, after); failure != "" {
					t.Fatal(failure)
				}
				if ringOf(after) != ringOf(before) {
					moved++
				}
				if slices.Equal(before.Places, after.Places) && before.State == StateExact && after.State == StateUnknown {
					lessCertain++
				}
			}
		}
	})
	counts := fmt.Sprintf("compared=%d moved=%d lessCertain=%d intermediaries=%d met=%d unmet=%d", compared, moved, lessCertain, intermediaries, met, unmet)
	if compared == 0 || moved == 0 || lessCertain == 0 || intermediaries == 0 || unmet == 0 || met <= unmet {
		t.Fatalf("%s; every count must be positive, and more GitHub grants compared than left out", counts)
	}
	t.Log(counts)
}

// noTokenMeets reports whether no token GitHub can issue meets term, while
// what is declared is true. A token is one repository's, whose owner has
// one name and one id, and a declaration of both is of one owner: whoever
// has the name has the id, and no one else has either. Every name is tried
// with every id, since a name can pass to another owner, and every
// repository's with every repository's. Of what a term constrains, only the
// claims that name an owner or a repository are asked: the minter chooses
// the others.
func noTokenMeets(term eval.Term, facts Facts, declared []Declaration) bool {
	asked := eval.Term{}
	for _, claim := range []trust.ClaimKey{"sub", "repository_owner", "repository_owner_id", "repository", "repository_id"} {
		if set, present := term[claim]; present {
			asked[claim] = set
		}
	}
	var names, ids, free []string
	for _, owner := range universeOwners {
		names = append(append(names, owner), lookalikes(owner)...)
		ids = append(ids, universeIDs[owner], universeIDs[owner]+"7")
		free = append(free, "repo_property_owner:"+owner, "foo:"+owner+"/"+universeRepos[0].name, "foo:"+owner+"/"+universeRepos[1].name)
	}
	ids = append(ids, "999999")
	admits := eval.NewAdmittedSet(asked)
	for _, name := range names {
		for _, id := range ids {
			if slices.ContainsFunc(declared, func(d Declaration) bool {
				has := d.Name == name || facts.Tenancy.NamesIgnoreCase && asciiEqualFold(d.Name, name)
				return d.Name != "" && d.ID != "" && has != (d.ID == id)
			}) {
				continue
			}
			for _, repo := range universeRepos {
				for _, other := range universeRepos {
					who := identity{owner: name, ownerID: id, repo: repository{repo.name, other.id}}
					for _, sub := range who.subjects(free) {
						if admits.Admits(who.token(sub, nil)) {
							return false
						}
					}
				}
			}
		}
	}
	return true
}

// TestAnAlternativeNoTokenMeetsIsOutsideTheLaw: an alternative whose sub is
// held to a declared owner, beside a claim held to another by name, is
// yours, by the sub; without the owner characters the sub goes unread, the
// claim alone shows the holder to be no declared owner, and the alternative
// is an outsider, exact. Beside an alternative whose outsider is unknown,
// that makes the outsider's place certain. No rule spares it: what is left
// once the sub is unread is what TestAnUnreadConstraintLeavesExactWhatNoDeclarationCanBe
// holds exact, whichever sub went unread. Nor does it say anything false
// of AWS: a token is one repository's, whose owner has one name and one id,
// so whoever the sub admits is an owner declared, and the claim holds no
// declared owner. No token meets both, and each place is of nobody. The
// terms here are those of the seeds the property failed on, each named by
// its seed, and one the generator draws seldom: a name beside the id of
// another owner, where the declaration writes both.
//
// Where the claim beside the sub holds the owner's id, and the declaration
// writes the sub's owner with another id, the alternative is an outsider,
// exact, with the owner characters too: the declared id says which owner
// the name is, and the id beside it shows the holder to be another, so the
// sub's name is not the owner declared. Seeds 6043600271339403442 and
// 7775328794395873004, and the name beside another owner's id, were
// placed yours by the name alone, which said more of the owner than the
// declaration does; they are outsiders both ways now, and no forgotten fact
// moves them.
func TestAnAlternativeNoTokenMeetsIsOutsideTheLaw(t *testing.T) {
	ignoring, exactly := githubFacts(), githubFacts()
	ignoring.Tenancy.NamesCaseKnown, ignoring.Tenancy.NamesIgnoreCase = true, true
	exactly.Tenancy.NamesCaseKnown = true
	either := eval.Exact("acme").Join(eval.Exact("beta"))
	unmet := func(owner string, claims eval.Term) eval.Term {
		term := eval.Term{"aud": eval.Exact("sts.amazonaws.com"), "sub": eval.Glob("repo:" + owner + "/*")}
		for claim, set := range claims {
			term[claim] = set
		}
		return term
	}
	for _, c := range []struct {
		name     string
		facts    Facts
		term     eval.Term
		declared string
		// first is where the alternative lands with the owner characters
		first Place
	}{
		{"11724612281455877941 and 12293085680376659913", exactly, unmet("beta", eval.Term{"repository_owner": eval.Exact("acme")}), "github:beta@654321", Yours},
		{"8464592262635672159", ignoring, unmet("beta", eval.Term{"repository_owner": eval.Exact("acme")}), "github:beta@654321", Yours},
		{"6043600271339403442", ignoring, unmet("beta", eval.Term{"repository_owner": eval.Exact("acme"), "repository_owner_id": eval.Exact("123456")}), "github:beta@654321", Outsider},
		{"7775328794395873004", exactly, unmet("beta", eval.Term{"repository_owner": eval.Exact("acme"), "repository_owner_id": eval.Exact("123456")}), "github:beta@654321", Outsider},
		{"15886931250836986972", ignoring, unmet("acme", eval.Term{"repository_owner": eval.Exact("beta")}), "github:ACME\ngithub:acme", Yours},
		{"1341164794908031221", ignoring, unmet("acme", eval.Term{"repository_owner": eval.Exact("beta"), "repository_owner_id": eval.Exact("654321")}), "github:ACME\ngithub:acme", Yours},
		{"10715595640944623020", ignoring, unmet("acme", eval.Term{"repository_owner": eval.Exact("beta"), "repository_owner_id": eval.Exact("654321"), "repository": eval.Exact("beta/infra")}), "github:acme", Yours},
		{"a name beside another owner's id", ignoring, unmet("beta", eval.Term{"repository_owner_id": eval.Exact("123456")}), "github:beta@654321", Outsider},
	} {
		declared := declare(t, c.declared)
		grant := grantOf(githubIssuer, c.term)
		before := Classify(grant, c.facts, declared)
		forgotten := c.facts
		tenancy := *c.facts.Tenancy
		tenancy.OwnerCharacters = nil
		forgotten.Tenancy = &tenancy
		after := Classify(grant, forgotten, declared)
		if !slices.Equal(before.Places, []Place{c.first}) || before.State != StateExact || !slices.Equal(after.Places, []Place{Outsider}) || after.State != StateExact {
			t.Errorf("%s: placed %s, and %s without the owner characters: want %s and then an outsider, each exact", c.name, before, after, c.first)
		}
		if !noTokenMeets(c.term, c.facts, declared) {
			t.Errorf("%s: some token meets %s", c.name, eval.NewAdmittedSet(c.term))
		}
	}
	// a token meets each of these, so the property holds the law to it
	for _, c := range []struct {
		name     string
		term     eval.Term
		declared string
	}{
		{"one owner in both", unmet("acme", eval.Term{"repository_owner": eval.Exact("acme")}), "github:acme"},
		{"one owner of two in both", unmet("acme", eval.Term{"repository_owner": either}), "github:acme"},
		{"a name another owner's id may have taken over", unmet("acme", eval.Term{"repository_owner_id": eval.Exact("654321")}), "github:acme"},
		{"a name and an id, declared apart", unmet("beta", eval.Term{"repository_owner_id": eval.Exact("123456")}), "github:beta\ngithub:@654321"},
		{"a subject nobody read", eval.Term{"sub": eval.Unknown("not read"), "repository_owner": eval.Exact("beta")}, "github:acme"},
	} {
		if noTokenMeets(c.term, ignoring, declare(t, c.declared)) {
			t.Errorf("%s: no token is found to meet %s", c.name, eval.NewAdmittedSet(c.term))
		}
	}
}

// TestASubjectNobodyReadMayHoldAnOwnersID is the grant
// TestUnverifiedFactsNeverMoveAGrantInward failed on at seeds
// 1316044373298176520, 17561560597803015307, 9009065589793131959 and
// 9080667459296610651: a sub of repo:acme@123456/* beside repository_owner
// held to acme or beta, with beta declared by its name and the id 654321,
// while the census leaves the case rule unverified. With the characters of
// an owner's name the sub reads the owner's id, 123456, which shows the
// beta repository_owner admits to be another owner than the one declared:
// an outsider, unknown. Without them the sub goes unread, and an unread
// sub may hold an owner's id, as repo:<owner>@<id>/ writes one, as much as
// an unread repository_owner_id may: beta is not shown to be the owner
// declared, and the outsider stays unknown, never made yours.
func TestASubjectNobodyReadMayHoldAnOwnersID(t *testing.T) {
	facts := githubFacts()
	grant := grantOf(githubIssuer, eval.Term{
		"aud":              eval.Exact("sts.amazonaws.com"),
		"sub":              eval.Glob("repo:acme@123456/*"),
		"repository_owner": eval.Exact("acme").Join(eval.Exact("beta")),
	})
	declared := declare(t, strings.Join([]string{
		"github:acme", "github:beta@654321", "github:ACME",
		"aws:111122223333", "aws:o-a1b2c3d4e5", "saml:" + string(samlVendor),
		"issuer:https://oidc.example.com/tenant-1",
		"issuer:" + string(cognitoIssuer), "issuer:" + string(googleIssuer), "issuer:" + string(facebookIssuer), "issuer:https://ci.example.com",
	}, "\n"))
	before := Classify(grant, facts, declared)
	if !slices.Equal(before.Places, []Place{Outsider}) || before.State != StateUnknown {
		t.Fatalf("placed %s with the owner characters, want an outsider, unknown", before)
	}
	forgotten := facts
	tenancy := *facts.Tenancy
	tenancy.OwnerCharacters = nil
	forgotten.Tenancy = &tenancy
	after := Classify(grant, forgotten, declared)
	if failure := judgeForget("the owner characters", before, after); failure != "" {
		t.Error(failure)
	}
	if !slices.Equal(after.Places, []Place{Outsider}) || after.State != StateUnknown {
		t.Errorf("placed %s without the owner characters, want an outsider, unknown", after)
	}
}

// judgeForget is the law the property holds a forgotten fact to: before is
// a grant placed with every census fact, after the same grant placed with
// the fact named name turned to unverified. It returns how after breaks the
// law, and "" when it does not.
//
// Forgetting the namespace, and that fact alone, may leave a place where it
// was and make it certain. The engine cannot yet tell a namespace the
// census did not record from one the census says does not exist: either
// way no owner of the issuer can be declared, so no name declared in
// another letter case can be the owner a grant pins, and the doubt such a
// declaration raises is gone. TestForgettingTheNamespaceGivesThePlaceBeforeTheCaseDoubt
// holds what forgetting it gives instead. Every other fact is held to the
// whole law.
func judgeForget(name string, before, after Placement) string {
	if after.Outcome != before.Outcome {
		return fmt.Sprintf("forgetting %s turned %s into %s", name, before, after)
	}
	rb, ra := ringOf(before), ringOf(after)
	switch {
	case ra == Anyone:
	case rb < 0 && ra >= 0, rb >= 0 && ra < 0:
		return fmt.Sprintf("forgetting %s moved %s to %s", name, before, after)
	case rb < 0 && !slices.Equal(before.Places, after.Places):
		return fmt.Sprintf("forgetting %s moved %s to %s", name, before, after)
	case ra > rb:
		return fmt.Sprintf("forgetting %s moved %s inward to %s", name, before, after)
	}
	if name != forgetsTheNamespace && slices.Equal(before.Places, after.Places) && before.State == StateUnknown && after.State == StateExact {
		return fmt.Sprintf("forgetting %s made %s certain: %s", name, before, after)
	}
	return ""
}

// TestForgettingAFactSettlesNoDoubtADeclarationRaises: a grant a
// declaration leaves unknown stays unknown, or moves out, when a census
// fact is forgotten, whatever the fact takes from the declaration.
// Forgetting the owner characters beside github:ACME, where one
// alternative pins the owner by sub beside a repository, leaves the place
// where it was and unknown. The law says so of a place made certain, as it
// says when the forget takes nothing. Forgetting the namespace is held by
// TestForgettingTheNamespaceGivesThePlaceBeforeTheCaseDoubt instead.
func TestForgettingAFactSettlesNoDoubtADeclarationRaises(t *testing.T) {
	byOwner := eval.Term{"repository_owner": eval.Exact("acme")}
	for _, c := range []struct {
		name     string
		grant    trust.Grant
		declared string
		forgets  string
	}{
		{"declared in another case, one alternative read without sub", grantOf(githubIssuer, byOwner, eval.Term{"sub": eval.Glob("repo:acme/*"), "repository": eval.Exact("acme/infra")}), "github:ACME", "the owner characters"},
	} {
		declared := declare(t, c.declared)
		before := Classify(c.grant, githubFacts(), declared)
		withdrawn := Classify(c.grant, githubFacts(), nil)
		if before.State != StateUnknown || withdrawn.State != StateExact || !slices.Equal(before.Places, withdrawn.Places) {
			t.Fatalf("%s: declared %s, placed %s %s, and %s %s without it: want one place, unknown and then exact", c.name, c.declared, before, before.State, withdrawn, withdrawn.State)
		}

		forgotten, forgets := githubFacts(), 0
		for _, u := range unverifications {
			if u.name == c.forgets {
				u.forget(&forgotten)
				forgets++
			}
		}
		if forgets != 1 {
			t.Fatalf("%s: %d unverifications forget %s, want one", c.name, forgets, c.forgets)
		}
		after := Classify(c.grant, forgotten, declared)
		if failure := judgeForget(c.forgets, before, after); failure != "" {
			t.Errorf("%s: declared %s, %s", c.name, c.declared, failure)
		}

		if failure, want := judgeForget("anonymous tokens", before, withdrawn), "forgetting anonymous tokens made "+before.String()+" certain: "+withdrawn.String(); failure != want {
			t.Errorf("%s: declared %s, placing %s with anonymous tokens forgotten: the law said %q, want %q", c.name, c.declared, withdrawn, failure, want)
		}
	}
}

// TestForgettingTheOwnerCharactersKeepsADeclaredOwnersAlternativeInDoubt: an
// alternative whose sub names a declared owner is yours. Without the
// characters of an owner's name the sub goes unread, and the owner a
// repository's name or id is held by, or an owner's name beside a declared
// id, is not shown to be another: the place is an outsider, and unknown.
func TestForgettingTheOwnerCharactersKeepsADeclaredOwnersAlternativeInDoubt(t *testing.T) {
	facts := githubFacts()
	facts.Tenancy.NamesCaseKnown, facts.Tenancy.NamesIgnoreCase = true, true
	without := facts
	tenancy := *facts.Tenancy
	tenancy.OwnerCharacters = nil
	without.Tenancy = &tenancy
	for _, c := range []struct {
		name     string
		term     eval.Term
		declared string
	}{
		{"a repository's name", eval.Term{"repository": eval.Exact("acme/infra"), "sub": eval.Glob("repo:acme/infra:*")}, "github:acme"},
		{"a repository's name beside an id", eval.Term{"repository": eval.Exact("acme/infra"), "sub": eval.Glob("repo:acme@123456/*")}, "github:@123456"},
		{"a repository's id", eval.Term{"repository_id": eval.Exact("456789"), "sub": eval.Glob("repo:acme/infra:*")}, "github:acme"},
		{"an owner's name beside an id", eval.Term{"repository_owner": eval.Exact("acme"), "sub": eval.Glob("repo:acme@123456/*")}, "github:@123456"},
		{"an owner's id beside a name", eval.Term{"repository_owner_id": eval.Exact("123456"), "sub": eval.Glob("repo:acme/*")}, "github:acme"},
	} {
		declared := declare(t, c.declared)
		before, after := Classify(grantOf(githubIssuer, c.term), facts, declared), Classify(grantOf(githubIssuer, c.term), without, declared)
		if !slices.Equal(before.Places, []Place{Yours}) || before.State != StateExact {
			t.Fatalf("%s: placed %s with the characters, want yours and exact", c.name, before)
		}
		if !slices.Equal(after.Places, []Place{Outsider}) || after.State != StateUnknown {
			t.Errorf("%s: placed %s without the characters, want an outsider, unknown", c.name, after)
		}
	}
}

// TestForgettingTheOwnerCharactersLeavesARepositorysHolderInDoubt is the
// grant TestUnverifiedFactsNeverMoveAGrantInward failed on at seed
// 14887794736905708478: a repository pinned by its name, beta/infra, beside
// a pattern on the owner's id that admits 654321, the id declared beside
// beta, and other ids too, while the census says names are unique
// regardless of case. With the characters of an owner's name the owner
// part reads beta, declared, and whether the owner of that id holds the
// repository is not known: an outsider, unknown. Without them no form
// reads the owner part, so no part of the name is shown to be another
// owner's than one declared, whatever the case rule: the outsider stays
// unknown, and is never made certain.
func TestForgettingTheOwnerCharactersLeavesARepositorysHolderInDoubt(t *testing.T) {
	facts := githubFacts()
	facts.Tenancy.NamesIgnoreCase, facts.Tenancy.NamesCaseKnown = true, true
	grant := grantOf(githubIssuer, eval.Term{
		"aud":                 eval.Exact("sts.amazonaws.com"),
		"repository_owner_id": eval.Glob("654*"),
		"repository":          eval.Exact("beta/infra"),
		"actor_id":            eval.Exact("583231"),
		"job_workflow_ref":    eval.Glob("beta/deploy/*"),
	})
	declared := declare(t, strings.Join([]string{
		"github:acme", "github:beta@654321", "github:ACME",
		"aws:111122223333", "aws:o-a1b2c3d4e5", "saml:" + string(samlVendor),
		"issuer:https://oidc.example.com/tenant-1",
		"issuer:" + string(cognitoIssuer), "issuer:" + string(googleIssuer), "issuer:" + string(facebookIssuer), "issuer:https://ci.example.com",
	}, "\n"))
	before := Classify(grant, facts, declared)
	if !slices.Equal(before.Places, []Place{Outsider}) || before.State != StateUnknown {
		t.Fatalf("placed %s with the owner characters, want an outsider, unknown", before)
	}
	forgotten, forgets := facts, 0
	tenancy := *facts.Tenancy
	forgotten.Tenancy = &tenancy
	for _, u := range unverifications {
		if u.name == "the owner characters" {
			u.forget(&forgotten)
			forgets++
		}
	}
	if forgets != 1 {
		t.Fatalf("%d unverifications forget the owner characters, want one", forgets)
	}
	after := Classify(grant, forgotten, declared)
	if failure := judgeForget("the owner characters", before, after); failure != "" {
		t.Error(failure)
	}
	if !slices.Equal(after.Places, []Place{Outsider}) || after.State != StateUnknown {
		t.Errorf("placed %s without the owner characters, want an outsider, unknown", after)
	}
}

// TestAnOwnerIDBesideAnUnreadOwnerPartSettlesTheHolder: a repository pinned
// by its name whose owner part no form reads, here for want of the owner
// characters, may be held by any owner declared by its name, as
// unreadHolderMayBe says, while the census says names are unique
// regardless of case. A constraint on the owner's id beside it that admits
// no token of the id declared beside the name, a pattern no other pin
// reads, shows the holder to be another owner: the outsider is exact. One
// that admits the declared id and others leaves the holder in doubt: the
// outsider is unknown. An owner declared by its name alone writes no id
// for the constraint to exclude, and stays in doubt.
func TestAnOwnerIDBesideAnUnreadOwnerPartSettlesTheHolder(t *testing.T) {
	facts := githubFacts()
	facts.Tenancy.NamesIgnoreCase, facts.Tenancy.NamesCaseKnown = true, true
	facts.Tenancy.OwnerCharacters = nil
	for _, c := range []struct {
		name     string
		ownerID  eval.StringSet
		declared string
		want     State
	}{
		{"an id pattern that cannot match the declared id", eval.Glob("777*"), "github:beta@654321", StateExact},
		{"an id pattern that matches the declared id and others", eval.Glob("654*"), "github:beta@654321", StateUnknown},
		{"an id pattern beside a name declared alone", eval.Glob("777*"), "github:beta", StateUnknown},
	} {
		grant := grantOf(githubIssuer, eval.Term{"aud": eval.Exact("sts.amazonaws.com"), "repository": eval.Exact("beta/infra"), "repository_owner_id": c.ownerID})
		got := Classify(grant, facts, declare(t, c.declared))
		if !slices.Equal(got.Places, []Place{Outsider}) || got.State != c.want {
			t.Errorf("%s: declared %s, placed %s, want an outsider, %s", c.name, c.declared, got, c.want)
		}
	}
}

// TestAnUnreadConstraintLeavesExactWhatNoDeclarationCanBe: beside a sub
// nobody read, a pin is an outsider and exact only where the declarations
// are shown to name other owners than the one it is held by.
func TestAnUnreadConstraintLeavesExactWhatNoDeclarationCanBe(t *testing.T) {
	facts := githubFacts()
	facts.Tenancy.NamesCaseKnown, facts.Tenancy.NamesIgnoreCase = true, true
	exactCase := githubFacts()
	exactCase.Tenancy.NamesCaseKnown, exactCase.Tenancy.NamesIgnoreCase = true, false
	nowhere := facts
	nowhere.Namespace = ""
	for _, c := range []struct {
		claim, value, declared string
		facts                  Facts
		want                   State
	}{
		{"repository", "Acme/infra", "github:acme", exactCase, StateExact},
		{"repository", "evil/infra", "github:acme", facts, StateExact},
		{"repository", "evil/infra", "github:@123456", facts, StateUnknown},
		{"repository", "evil/infra", "github:acme@123456", facts, StateExact},
		{"repository", "evil/infra", "", facts, StateExact},
		{"repository", "evil/infra", "aws:111122223333", facts, StateExact},
		{"repository", "acme/infra", "github:acme", nowhere, StateExact},
		{"repository", "infra", "github:acme", facts, StateUnknown},
		{"repository_id", "456789", "github:acme", facts, StateUnknown},
		{"repository_id", "456789", "github:@123456", facts, StateUnknown},
		{"repository_owner", "evil", "github:acme", facts, StateExact},
		{"repository_owner", "evil", "github:@123456", facts, StateUnknown},
		{"repository_owner", "evil", "github:acme@123456", facts, StateExact},
		{"repository_owner_id", "999999", "github:@123456", facts, StateExact},
		{"repository_owner_id", "999999", "github:acme", facts, StateUnknown},
		{"repository_owner_id", "999999", "github:acme@123456", facts, StateExact},
		{"enterprise_id", "77", "github:acme", facts, StateUnknown},
	} {
		grant := grantOf(githubIssuer, eval.Term{trust.ClaimKey(c.claim): eval.Exact(c.value), "sub": eval.Unknown("not read")})
		got := Classify(grant, c.facts, declare(t, c.declared))
		if !slices.Equal(got.Places, []Place{Outsider}) || got.State != c.want {
			t.Errorf("%s %s beside an unread sub, declared %q: placed %s, want an outsider, %s", c.claim, c.value, c.declared, got, c.want)
		}
	}
	// A repository whose owner part is the owner declared, in any case
	// where names are unique regardless of case, holds every token the
	// alternative admits to that owner, whatever the sub held: yours.
	for _, value := range []string{"acme/infra", "Acme/infra"} {
		grant := grantOf(githubIssuer, eval.Term{"repository": eval.Exact(value), "sub": eval.Unknown("not read")})
		if got := Classify(grant, facts, declare(t, "github:acme")); !slices.Equal(got.Places, []Place{Yours}) || got.State != StateExact {
			t.Errorf("repository %s beside an unread sub, declared github:acme: placed %s, want yours, exact", value, got)
		}
	}
}

// TestAnUnreadConstraintIsInDoubtOnlyWhereItMayNameADeclaredOwner: beside
// pins and a constraint nobody read, an outsider is unknown only where one
// declared owner may hold what every pin holds, and a reading of the
// constraint, by what its claim's values carry, may name that owner. One
// pin that shows the holder to be another settles it, whatever another pin
// leaves open; so does a claim no value of which says what was declared.
//
// An owner's name pinned beside github:@123456 alone is in doubt whatever
// the constraint beside it: a declaration of an id alone does not say what
// the owner is called, so the name evil is not shown to be someone else's,
// and the outsider is unknown, as a name pinned beside a repository pattern
// and one beside an owner's name not read are. They were exact while the
// name was compared with the declarations by the name alone, of which an
// id declared alone writes none; only an owner's id that differs, as 999
// beside them, settles it.
func TestAnUnreadConstraintIsInDoubtOnlyWhereItMayNameADeclaredOwner(t *testing.T) {
	ignoring, exactly := githubFacts(), githubFacts()
	ignoring.Tenancy.NamesCaseKnown, ignoring.Tenancy.NamesIgnoreCase = true, true
	exactly.Tenancy.NamesCaseKnown = true
	amazon := Facts{PrincipalModelled: true}
	unread := eval.Unknown("not read")
	evil, pattern := eval.Exact("evil"), eval.Glob("evil/*")
	for _, c := range []struct {
		name     string
		issuer   trust.IssuerRef
		facts    Facts
		term     eval.Term
		declared string
		want     State
	}{
		{"an owner's id that differs, beside a name", githubIssuer, ignoring, eval.Term{"repository_owner_id": eval.Exact("999"), "sub": eval.Glob("repo:evil/*"), "repository": pattern}, "github:@123456", StateExact},
		{"the same with the sub not read", githubIssuer, ignoring, eval.Term{"repository_owner_id": eval.Exact("999"), "sub": unread, "repository": pattern}, "github:@123456", StateExact},
		{"an owner's name in another case, beside an id", githubIssuer, exactly, eval.Term{"repository_owner": eval.Exact("acme"), "sub": eval.Glob("repo:acme@123456/*"), "repository": eval.Glob("acme/*")}, "github:ACME", StateExact},
		{"the same with the sub not read, in another case", githubIssuer, exactly, eval.Term{"repository_owner": eval.Exact("acme"), "sub": unread, "repository": eval.Glob("acme/*")}, "github:ACME", StateExact},
		{"an owner's id that differs, beside a repository's id", githubIssuer, githubFacts(), eval.Term{"repository_owner_id": eval.Exact("999"), "repository_id": eval.Exact("777"), "repository_owner": unread}, "github:@123456", StateExact},
		{"an owner's id that differs, beside a repository's name", githubIssuer, githubFacts(), eval.Term{"repository_owner_id": eval.Exact("999"), "repository": eval.Exact("evil/infra"), "repository_owner": unread}, "github:@123456", StateExact},
		{"an owner's id that differs, beside an enterprise", githubIssuer, githubFacts(), eval.Term{"repository_owner_id": eval.Exact("999"), "enterprise_id": eval.Exact("77"), "repository": pattern}, "github:@123456", StateExact},
		{"an owner's id that differs, beside a repository's id and an unread sub", githubIssuer, githubFacts(), eval.Term{"repository_owner_id": eval.Exact("999"), "repository_id": eval.Exact("777"), "sub": unread}, "github:@123456", StateExact},
		{"a name and an id, each showing another of two declared", githubIssuer, ignoring, eval.Term{"repository_owner": evil, "repository_owner_id": eval.Exact("999"), "sub": unread}, "github:@123456\ngithub:acme", StateExact},
		{"one of two owners declared, beside a pin on the other", githubIssuer, ignoring, eval.Term{"repository_owner": evil.Join(eval.Exact("acme")), "repository": eval.Exact("evil/infra"), "sub": unread}, "github:acme", StateExact},
		{"one of two owners declared, beside a pin on neither", githubIssuer, ignoring, eval.Term{"repository_owner": evil.Join(eval.Exact("acme")), "repository_id": eval.Exact("777"), "enterprise_id": unread}, "github:acme", StateUnknown},
		{"a name beside a repository pattern, which holds no id", githubIssuer, githubFacts(), eval.Term{"sub": eval.Glob("repo:evil/*"), "repository": pattern}, "github:@123456", StateUnknown},
		{"a repository's id beside a repository pattern", githubIssuer, githubFacts(), eval.Term{"repository_id": eval.Exact("777"), "repository": pattern}, "github:@123456", StateExact},
		{"an enterprise beside a repository pattern", githubIssuer, githubFacts(), eval.Term{"enterprise_id": eval.Exact("77"), "repository": pattern}, "github:@123456", StateExact},
		{"a name beside an owner's name not read", githubIssuer, githubFacts(), eval.Term{"sub": eval.Glob("repo:evil/*"), "repository_owner": unread}, "github:@123456", StateUnknown},
		// a repository's name carries no id, so its owner may be the one
		// declared by its id alone, whatever the constraint not read holds
		{"a repository's name beside an owner's name not read", githubIssuer, githubFacts(), eval.Term{"repository": eval.Exact("evil/infra"), "repository_owner": unread}, "github:@123456", StateUnknown},
		{"an owner's name declared beside an owner's id not read", githubIssuer, githubFacts(), eval.Term{"repository_id": eval.Exact("777"), "repository_owner_id": unread}, "github:acme", StateExact},
		{"a name beside an owner's id not read", githubIssuer, githubFacts(), eval.Term{"sub": eval.Glob("repo:evil/*"), "repository_owner_id": unread}, "github:@123456", StateUnknown},
		{"a repository's id beside an owner's name not read", githubIssuer, ignoring, eval.Term{"repository_id": eval.Exact("777"), "repository_owner": unread}, "github:acme", StateUnknown},
		{"a repository's id beside a repository pattern, declared by name", githubIssuer, ignoring, eval.Term{"repository_id": eval.Exact("777"), "repository": eval.Glob("*/infra")}, "github:acme", StateUnknown},
		{"a repository's name beside a sub not read", githubIssuer, githubFacts(), eval.Term{"repository": eval.Exact("evil/infra"), "sub": unread}, "github:@123456", StateUnknown},
		{"an enterprise beside a sub not read", githubIssuer, githubFacts(), eval.Term{"enterprise_id": eval.Exact("77"), "sub": unread}, "github:@123456", StateUnknown},
		{"a name beside a repository pattern, a name declared, the case rule unsettled", githubIssuer, githubFacts(), eval.Term{"sub": eval.Glob("repo:evil/*"), "repository": pattern}, "github:acme", StateUnknown},
		{"a name beside a repository pattern, a name declared, the case rule settled", githubIssuer, ignoring, eval.Term{"sub": eval.Glob("repo:evil/*"), "repository": pattern}, "github:acme", StateExact},
		{"a name and id beside a repository pattern, both declared, the case rule unsettled", githubIssuer, githubFacts(), eval.Term{"sub": eval.Glob("repo:evil@999/*"), "repository": pattern}, "github:acme@123456", StateUnknown},
		{"one of two accounts declared, beside an ARN not read", aws.AWSPrincipalIssuer, amazon, eval.Term{"aws:principalaccount": eval.Exact("111122223333").Join(eval.Exact("444455556666")), "aws:principalarn": unread}, "aws:111122223333", StateUnknown},
		{"neither of two accounts declared, beside an ARN not read", aws.AWSPrincipalIssuer, amazon, eval.Term{"aws:principalaccount": eval.Exact("111122223333").Join(eval.Exact("444455556666")), "aws:principalarn": unread}, "aws:777788889999", StateExact},
		{"one of two accounts declared, beside an organisation not read", aws.AWSPrincipalIssuer, amazon, eval.Term{"aws:principalaccount": eval.Exact("111122223333").Join(eval.Exact("444455556666")), "aws:principalorgid": unread}, "aws:111122223333", StateUnknown},
		{"neither of two accounts declared, beside an organisation not read", aws.AWSPrincipalIssuer, amazon, eval.Term{"aws:principalaccount": eval.Exact("111122223333").Join(eval.Exact("444455556666")), "aws:principalorgid": unread}, "aws:777788889999", StateExact},
		{"one of two accounts declared, every constraint read", aws.AWSPrincipalIssuer, amazon, eval.Term{"aws:principalaccount": eval.Exact("111122223333").Join(eval.Exact("444455556666"))}, "aws:111122223333", StateExact},
		{"an account beside an organisation not read, which is declared", aws.AWSPrincipalIssuer, amazon, eval.Term{"aws:principalaccount": eval.Exact("111122223333"), "aws:principalorgid": unread}, "aws:o-a1b2c3d4e5", StateUnknown},
		{"an organisation beside an ARN not read, whose account is declared", aws.AWSPrincipalIssuer, amazon, eval.Term{"aws:principalorgid": eval.Exact("o-a1b2c3d4e5"), "aws:principalarn": unread}, "aws:111122223333", StateUnknown},
		// an account beside an organisation declared is not known whatever
		// else is read: the organisation's members were not read
		{"an account beside an ARN not read, which names no organisation", aws.AWSPrincipalIssuer, amazon, eval.Term{"aws:principalaccount": eval.Exact("111122223333"), "aws:principalarn": unread}, "aws:o-a1b2c3d4e5", StateUnknown},
		{"an account beside another organisation's pin, both declared otherwise", aws.AWSPrincipalIssuer, amazon, eval.Term{"aws:principalaccount": eval.Exact("111122223333"), "aws:principalorgid": eval.Exact("o-zzzzzzzzzz"), "aws:principalarn": unread}, "aws:777788889999", StateExact},
		{"an account beside an organisation pattern, which is read and pins nothing", aws.AWSPrincipalIssuer, amazon, eval.Term{"aws:principalaccount": eval.Exact("111122223333"), "aws:principalorgid": eval.Glob("o-a1b2c3d4e*")}, "aws:o-a1b2c3d4e5", StateUnknown},
	} {
		grant := grantOf(c.issuer, c.term)
		if got := Classify(grant, c.facts, declare(t, c.declared)); !slices.Equal(got.Places, []Place{Outsider}) || got.State != c.want {
			t.Errorf("%s, declared %q: placed %s, want an outsider, %s", c.name, c.declared, got, c.want)
		}
		if without := Classify(grant, c.facts, nil); !slices.Equal(without.Places, []Place{Outsider}) || without.State != StateExact {
			t.Errorf("%s, nothing declared: placed %s, want an outsider, exact", c.name, without)
		}
	}
}

// TestForgettingTheNamespaceGivesThePlaceBeforeTheCaseDoubt: a grant whose
// repository_owner is acme, beside github:ACME while GitHub's case rule is
// unverified, is an outsider whose place is not known, since ACME may be
// acme. Forgotten, the namespace declares nobody, and the grant is placed
// exactly where v0.6.0 places it with every fact, before any declaration
// raised that doubt: "outsider exact [owner name "acme" on
// "https://token.actions.githubusercontent.com" in github recyclable]",
// the owner in no namespace now that none is known. Nothing is more
// certain than that, and nothing is further inward.
func TestForgettingTheNamespaceGivesThePlaceBeforeTheCaseDoubt(t *testing.T) {
	grant := grantOf(githubIssuer, eval.Term{"repository_owner": eval.Exact("acme")})
	declared := declare(t, "github:ACME")
	if facts := githubFacts(); facts.Tenancy.NamesCaseKnown {
		t.Fatal("GitHub's case rule is settled in these facts; the doubt this test holds needs it unverified")
	}
	before := Classify(grant, githubFacts(), declared)
	if before.State != StateUnknown || !slices.Equal(before.Places, []Place{Outsider}) {
		t.Fatalf("with every fact, beside github:ACME: placed %s; want an outsider, unknown", before)
	}
	forgotten, forgets := githubFacts(), 0
	for _, u := range unverifications {
		if u.name == forgetsTheNamespace {
			u.forget(&forgotten)
			forgets++
		}
	}
	if forgets != 1 {
		t.Fatalf("%d unverifications forget %s, want one", forgets, forgetsTheNamespace)
	}
	after := Classify(grant, forgotten, declared)
	const v060 = `outsider exact [owner name "acme" on "https://token.actions.githubusercontent.com" recyclable]`
	if after.String() != v060 {
		t.Fatalf("with the namespace forgotten, beside github:ACME: placed %s; want %s, where v0.6.0 places it", after, v060)
	}
}

// policyStatement is one generated statement of a trust policy.
type policyStatement struct {
	sid        string
	effect     string
	principal  string
	action     string
	conditions []policyCondition
}

type policyCondition struct {
	operator, key string
	values        []string
}

var (
	// GitHub, any AWS account and the web-identity action GitHub's tokens
	// need are drawn more often than the rest, because a condition pins an
	// owner there, and so removing one moves a grant.
	policyPrincipals = []string{
		`{"Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"}`,
		`{"Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"}`,
		`{"Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"}`,
		`"*"`,
		`{"AWS": "*"}`,
		`{"AWS": "*"}`,
		`{"AWS": "111122223333"}`,
		`{"AWS": "arn:aws:iam::111122223333:role/deploy"}`,
		`{"Federated": "cognito-identity.amazonaws.com"}`,
		`{"Federated": "accounts.google.com"}`,
		`{"Federated": "arn:aws:iam::123456789012:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE"}`,
		`{"Federated": "` + string(samlVendor) + `"}`,
		`{"Service": "sns.amazonaws.com"}`,
		`{"Federated": "arn:aws:iam::123456789012:oidc-provider/ci.example.com"}`,
		`{"CanonicalUser": "79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be"}`,
		`{"AWS": ["111122223333", "arn:aws:s3:::acme-artifacts"]}`,
	}
	policyActions = []string{
		`"sts:AssumeRoleWithWebIdentity"`, `"sts:AssumeRoleWithWebIdentity"`, `"sts:AssumeRole"`, `"sts:AssumeRoleWithSAML"`, `"sts:*"`,
		`["sts:AssumeRole", "sts:AssumeRoleWithSAML"]`,
	}
	policyOperators = []string{"StringEquals", "StringLike", "StringEquals", "StringLike", "ForAllValues:StringLike", "StringEqualsIfExists"}
	policyKeys      = []string{
		"token.actions.githubusercontent.com:sub", "token.actions.githubusercontent.com:sub",
		"token.actions.githubusercontent.com:aud", "token.actions.githubusercontent.com:repository_owner",
		"token.actions.githubusercontent.com:repository_owner_id", "token.actions.githubusercontent.com:repository_id",
		"token.actions.githubusercontent.com:actor_id",
		"aws:PrincipalAccount", "aws:PrincipalOrgID", "aws:PrincipalArn", "sts:ExternalId", "aws:SourceIp",
	}
)

// genPolicyValue draws a value for a condition on key from the shapes the
// rings read there: values that pin and values that nearly do, owners,
// ids, accounts, ARNs. A value written for one key is sometimes put on
// another, as a policy can.
func genPolicyValue(t *rapid.T, key string) string {
	owner := rapid.SampledFrom(universeOwners).Draw(t, "value owner")
	id := universeIDs[owner]
	byKey := map[string][]string{
		"token.actions.githubusercontent.com:sub": {
			"repo:" + owner + "/*", "repo:" + owner + "*", "repo:" + owner + "@" + id + "/*", "repo:*@" + id + "/*",
			"repo:" + owner + "/infra:ref:refs/heads/main", "job_workflow_ref:" + owner + "/deploy/*",
		},
		"token.actions.githubusercontent.com:aud":                 {"sts.amazonaws.com"},
		"token.actions.githubusercontent.com:repository_owner":    {owner, owner + "*"},
		"token.actions.githubusercontent.com:repository_owner_id": {id, id[:3] + "*"},
		"token.actions.githubusercontent.com:repository_id":       {"456789", "4567*"},
		"token.actions.githubusercontent.com:actor_id":            {"583231"},
		"aws:PrincipalAccount":                                    {"111122223333", "1111*"},
		"aws:PrincipalOrgID":                                      {"o-a1b2c3d4e5", "o-a1b2*"},
		"aws:PrincipalArn":                                        {"arn:aws:iam::111122223333:role/*", "arn:aws:iam::1111*"},
		"sts:ExternalId":                                          {"vendor-abc"},
		"aws:SourceIp":                                            {"x"},
	}
	if rapid.IntRange(0, 4).Draw(t, "another key's value") == 0 {
		key = rapid.SampledFrom(policyKeys).Draw(t, "value key")
	}
	return rapid.SampledFrom(byKey[key]).Draw(t, "value")
}

func genPolicyStatement(t *rapid.T) policyStatement {
	s := policyStatement{
		sid:       "S" + strconv.Itoa(rapid.IntRange(0, 999).Draw(t, "sid")),
		effect:    rapid.SampledFrom([]string{"Allow", "Allow", "Allow", "Deny"}).Draw(t, "effect"),
		principal: rapid.SampledFrom(policyPrincipals).Draw(t, "principal"),
		action:    rapid.SampledFrom(policyActions).Draw(t, "action"),
	}
	one := rapid.Custom(func(t *rapid.T) policyCondition {
		key := rapid.SampledFrom(policyKeys).Draw(t, "key")
		value := rapid.Custom(func(t *rapid.T) string { return genPolicyValue(t, key) })
		return policyCondition{
			operator: rapid.SampledFrom(policyOperators).Draw(t, "operator"),
			key:      key,
			values:   rapid.SliceOfN(value, 1, 2).Draw(t, "values"),
		}
	})
	s.conditions = rapid.SliceOfNDistinct(one, 0, 3, func(c policyCondition) string {
		return c.operator + "\x00" + strings.ToLower(c.key)
	}).Draw(t, "conditions")
	return s
}

func renderPolicy(t failer, statements []policyStatement) []byte {
	var parts []string
	for _, s := range statements {
		blocks := map[string]map[string][]string{}
		for _, c := range s.conditions {
			if blocks[c.operator] == nil {
				blocks[c.operator] = map[string][]string{}
			}
			blocks[c.operator][c.key] = c.values
		}
		condition, err := json.Marshal(blocks)
		if err != nil {
			t.Fatalf("%v", err)
		}
		parts = append(parts, `{"Sid": "`+s.sid+`", "Effect": "`+s.effect+`", "Principal": `+s.principal+`, "Action": `+s.action+`, "Condition": `+string(condition)+`}`)
	}
	return []byte(`{"Version": "2012-10-17", "Statement": [` + strings.Join(parts, ", ") + `]}`)
}

// placeAll reads a document and places every grant of it.
func placeAll(t failer, raw []byte, declared []Declaration) ([]trust.Grant, []Placement) {
	d, grants := parse(t, raw)
	placements := make([]Placement, len(grants))
	for i, g := range grants {
		placements[i] = Classify(g, factsOf(t, g, d), declared)
	}
	return grants, placements
}

// outward reports whether removing a condition can have turned before into
// after: a refusal stays one, a grant that admitted nobody may now be
// anywhere, a grant beside the rings stays where it was, and a grant in a
// ring stays in a ring no nearer than its own.
func outward(before, after Placement) bool {
	switch {
	case before.Outcome == Refused || after.Outcome == Refused:
		return before.Outcome == after.Outcome
	case before.Outcome == Nobody:
		return true
	case after.Outcome == Nobody:
		return false
	case ringOf(before) < 0 || ringOf(after) < 0:
		return slices.Equal(before.Places, after.Places)
	}
	return ringOf(after) <= ringOf(before)
}

// pairOutward pairs every grant of a statement before an edit with one
// after it, on the same issuer, such that each moved only outward, and
// reports whether it could: after[pairing[j]] is before[j]'s. Two
// principals of one issuer are told apart by nothing their grants carry,
// and the engine orders grants by what they admit, so a condition can make
// two of them trade places; every pairing is tried, and a statement
// projects a handful of grants. A grant after the edit that pairs with none
// before it is a way in the edit opened, and one way alone can be shut
// whole by a condition: that of AWS's services through "*", which a
// condition on aws:PrincipalOrgID that needs its key keeps out.
func pairOutward(before, after []trust.Grant, from, to []Placement) ([]int, bool) {
	pairing := make([]int, len(before))
	used := make([]bool, len(after))
	var pair func(j int) bool
	pair = func(j int) bool {
		if j == len(before) {
			return true
		}
		for k := range after {
			if used[k] || after[k].Issuer != before[j].Issuer || !outward(from[j], to[k]) {
				continue
			}
			used[k], pairing[j] = true, k
			if pair(j + 1) {
				return true
			}
			used[k] = false
		}
		return false
	}
	if !pair(0) {
		return pairing, false
	}
	for k, g := range after {
		if !used[k] && (g.Issuer != "" || !slices.Equal(to[k].Places, []Place{Service})) {
			return pairing, false
		}
	}
	return pairing, true
}

// TestRemovingTheOrganizationsConditionOpensAWayToServices keeps, as a
// fixed case, the draw TestRemovingAConditionNeverMovesAGrantInward failed
// on once in some hundred runs: "*" held to the reader's Organization is
// theirs, and no AWS service gets in; without the condition anyone on AWS
// and every service does. That is a way in opened, and no grant moved
// inward. Adding the condition back takes a way in away, which the law of
// removal does not hold of, and pairOutward says so.
func TestRemovingTheOrganizationsConditionOpensAWayToServices(t *testing.T) {
	s := policyStatement{sid: "S1", effect: "Allow", principal: `"*"`, action: `"sts:AssumeRole"`, conditions: []policyCondition{{"StringEquals", "aws:PrincipalOrgID", []string{"o-a1b2c3d4e5"}}}}
	declared := declare(t, "aws:o-a1b2c3d4e5")
	heldGrants, held := placeAll(t, renderPolicy(t, []policyStatement{s}), declared)
	s.conditions = nil
	openGrants, open := placeAll(t, renderPolicy(t, []policyStatement{s}), declared)
	if len(held) != 1 || !slices.Equal(held[0].Places, []Place{Yours}) || len(open) != 2 {
		t.Fatalf("held to the Organization %v, and open %v; want one way in, yours, and two", held, open)
	}
	if _, ok := pairOutward(heldGrants, openGrants, held, open); !ok {
		t.Errorf("removing the condition moved a grant inward: before %v, after %v", held, open)
	}
	if _, ok := pairOutward(openGrants, heldGrants, open, held); ok {
		t.Errorf("adding it passed for a removal: before %v, after %v", open, held)
	}
}

// githubKey prefixes the condition keys of the claims GitHub's tokens carry.
const githubKey = "token.actions.githubusercontent.com:"

// idBeside is how a condition on the owner's id holds the id declared
// beside a name, where it stands beside a subject's pin of that name and
// the owner is declared by name and id, as besideName recognises.
type idBeside int

const (
	// notBeside: the condition is not such a one, and the law holds of it
	// as of any other.
	notBeside idBeside = iota
	// idOnly: the condition is proven to hold only the declared id, or
	// only ids the user declares, whose holder is the user's whichever it
	// is. It is no exception.
	idOnly
	// idContradicts: the condition holds no token of the declared id.
	idContradicts
	// idMayHold: the condition may hold the declared id, and others too.
	idMayHold
	// idUnread: the condition went unread.
	idUnread
)

var idBesideNames = [...]string{"is not beside a name", "is proven to hold only declared ids", "contradicts the declared id", "may hold the declared id", "went unread"}

// pinnedName is the owner whose name every subject shape admits is of,
// and "" where it pins none, or more than one: a subject of a repository of
// that owner, as the classifier reads one. An exact value takes * and ? as
// themselves. One holding either where every form reading it puts a
// repository's name, which no repository's name holds, admits no token,
// and the classifier reads the constraint without it, as confineShape
// says; so does this, through the classifier's own noRepositoryIn under
// the census's facts, so that StringEquals of repo:acme/* beside
// repo:beta/infra:ref:refs/heads/main pins beta. A union holding no other
// value admits nobody and pins no name: StringEquals of repo:beta/* alone,
// where StringLike of it pins beta. Any other exact value written with one
// is read only as a bound, and pins no name. An intersection pins the name
// its members that pin do, the others only narrowing it.
func pinnedName(shape eval.Shape) string {
	read := classifier{grant: trust.Grant{Issuer: githubIssuer}, facts: censusFacts(githubIssuer)}
	members, union := []eval.Shape{shape}, false
	switch shape.Kind {
	case eval.ShapeUnion:
		members, union = shape.Members, true
	case eval.ShapeIntersection:
		owner := ""
		for _, m := range shape.Members {
			switch name := pinnedName(m); {
			case name == "":
			case owner != "" && name != owner:
				return ""
			default:
				owner = name
			}
		}
		return owner
	}
	owner := ""
	for _, m := range members {
		if union && m.Kind == eval.ShapeExact && read.noRepositoryIn(read.facts.Tenancy, m.Text) {
			continue
		}
		name := ""
		rest, ok := strings.CutPrefix(m.Text, "repo:")
		if before, _, slash := strings.Cut(rest, "/"); (m.Kind == eval.ShapeGlob || m.Kind == eval.ShapeExact && !strings.ContainsAny(m.Text, "*?")) && ok && slash && slices.Contains(universeOwners, before) {
			name = before
		}
		if name == "" || owner != "" && name != owner {
			return ""
		}
		owner = name
	}
	return owner
}

// conditionShape is the subject shape c alone admits, as the parser reads
// its operator: each value exactly under StringEquals, with or without
// IfExists, and as a pattern under StringLike; Unknown under any other.
func conditionShape(c policyCondition) eval.Shape {
	kind := eval.ShapeExact
	switch c.operator {
	case "StringLike":
		kind = eval.ShapeGlob
	case "StringEquals", "StringEqualsIfExists":
	default:
		return eval.Shape{Kind: eval.ShapeUnknown}
	}
	shape := eval.Shape{Kind: eval.ShapeUnion}
	for _, v := range c.values {
		shape.Members = append(shape.Members, eval.Shape{Kind: kind, Text: v})
	}
	return shape
}

// besideName recognises the one exception to removal monotonicity: the
// condition removed, s.conditions[i], is on the owner's id, on a statement
// of GitHub's tokens; the subject the parser made of the conditions on it,
// as they meet, pins an owner's name, in every alternative of the grant
// placed, as pinnedName reads it; and every declaration that
// names that owner names it by name and one id, or by the name alone
// beside one that writes that id with it, which says what the owner's id
// is. It says how the condition
// holds that id, read from what the parser made of it in the grant placed:
// idOnly where it is proven to hold only ids the user declares, the
// declared id among them, which is no exception, and the exception's kinds
// otherwise. Anything else is notBeside. doubt is set where something
// besides the id condition may leave the outsider unknown: a declaration
// that may name the owner in another letter case; an owner declared by its
// id alone, beside which no declaration writes a name, which may be the
// owner the name pins unless the id condition, read exactly, holds out its
// id, as StringEquals of 999 or StringLike of 99* does and an IfExists or
// an operator the parser does not read never does; or a condition other
// than the subject's pin and the audience.
func besideName(s policyStatement, i int, grants []trust.Grant, declared []Declaration) (kind idBeside, doubt bool) {
	if s.principal != policyPrincipals[0] || s.conditions[i].key != githubKey+"repository_owner_id" || len(grants) != 1 || grants[0].Issuer != githubIssuer {
		return notBeside, false
	}
	name := ""
	for k, term := range grants[0].Admits.Terms() {
		pinned := ""
		if set, ok := term["sub"]; ok {
			pinned = pinnedName(eval.ShapeOf(set))
		}
		if pinned == "" || k > 0 && pinned != name {
			return notBeside, false
		}
		name = pinned
	}
	if name == "" {
		return notBeside, false
	}
	owner := Owner{Issuer: githubIssuer, Namespace: NamespaceGitHub, Scope: ScopeOwner, Kind: KindName, Value: name}
	facts := censusFacts(githubIssuer)
	var ids []string
	for _, d := range declared {
		if d.Names(owner, facts) {
			ids = append(ids, d.ID)
		}
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	if len(ids) == 2 && ids[0] == "" {
		ids = ids[1:]
	}
	if len(ids) != 1 || ids[0] == "" {
		return notBeside, false
	}
	doubt = slices.ContainsFunc(declared, func(d Declaration) bool { return d.NamesInAnotherCase(owner, facts) })
	for j, c := range s.conditions {
		doubt = doubt || j != i && !(c.key == githubKey+"sub" && pinnedName(conditionShape(c)) == name) && c.key != githubKey+"aud"
	}
	alone := idsAlone(declared)
	for _, term := range grants[0].Admits.Terms() {
		set, ok := term["repository_owner_id"]
		for _, id := range alone {
			doubt = doubt || !ok || eval.IsUnknown(set) || eval.Decide(set, id) != eval.Outside
		}
		k := idUnread
		switch {
		case !ok || eval.IsUnknown(set):
		case heldToDeclaredIDs(set, declared):
			k = idOnly
		case eval.Decide(set, ids[0]) == eval.Outside:
			k = idContradicts
		default:
			k = idMayHold
		}
		if kind != notBeside && k != kind {
			return notBeside, false
		}
		kind = k
	}
	return kind, doubt
}

// idsAlone are the ids of the owners declared on GitHub by their id alone,
// beside each of which no declaration writes a name: nothing says what
// such an owner is called, so it may be the owner any name pins.
func idsAlone(declared []Declaration) []string {
	var ids []string
	for _, d := range declared {
		named := slices.ContainsFunc(declared, func(e Declaration) bool {
			return e.Namespace == NamespaceGitHub && e.Scope == ScopeOwner && e.Name != "" && e.ID == d.ID
		})
		if d.Namespace == NamespaceGitHub && d.Scope == ScopeOwner && d.Name == "" && d.ID != "" && !named {
			ids = append(ids, d.ID)
		}
	}
	return ids
}

// heldToDeclaredIDs reports whether set is proven to hold only ids the
// user declares owners by: one value, or a list of values, each written
// beside an owner in a declaration. Whoever holds such an id is the user's.
func heldToDeclaredIDs(set eval.StringSet, declared []Declaration) bool {
	shape := eval.ShapeOf(set)
	values := []eval.Shape{shape}
	if shape.Kind == eval.ShapeUnion {
		values = shape.Members
	}
	return !slices.ContainsFunc(values, func(v eval.Shape) bool {
		return v.Kind != eval.ShapeExact || !slices.ContainsFunc(declared, func(d Declaration) bool {
			return d.Namespace == NamespaceGitHub && d.Scope == ScopeOwner && d.ID == v.Text
		})
	})
}

// genBesideName draws the statement the exception to removal monotonicity
// is about, often enough that each way of holding the declared id is
// drawn at every seed: a pin of an owner's name, a condition on the
// owner's id, last, holding it in one of the ways idBeside names, and
// sometimes another condition drawn as any is; and a declaration of that
// owner by name and id beside those drawn for any statement.
func genBesideName(t *rapid.T) (policyStatement, []string) {
	owner := rapid.SampledFrom(universeOwners).Draw(t, "owner beside")
	id := universeIDs[owner]
	other := universeIDs[universeOwners[0]]
	if other == id {
		other = universeIDs[universeOwners[1]]
	}
	pin := rapid.SampledFrom([]policyCondition{
		{"StringLike", githubKey + "sub", []string{"repo:" + owner + "/infra:*"}},
		{"StringEquals", githubKey + "sub", []string{"repo:" + owner + "/infra:ref:refs/heads/main"}},
	}).Draw(t, "name pin")
	ownerID := rapid.SampledFrom([]policyCondition{
		{"StringEquals", githubKey + "repository_owner_id", []string{id}},
		{"StringEquals", githubKey + "repository_owner_id", []string{"999"}},
		{"StringEquals", githubKey + "repository_owner_id", []string{other}},
		{"StringLike", githubKey + "repository_owner_id", []string{id[:3] + "*"}},
		{"StringEquals", githubKey + "repository_owner_id", []string{id, other}},
		{"ForAllValues:StringLike", githubKey + "repository_owner_id", []string{id}},
	}).Draw(t, "owner id beside")
	s := policyStatement{sid: "S1", effect: "Allow", principal: policyPrincipals[0], action: policyActions[0], conditions: []policyCondition{pin, ownerID}}
	if extra := genPolicyStatement(t).conditions; len(extra) > 0 && extra[0].key != pin.key && extra[0].key != ownerID.key {
		s.conditions = append([]policyCondition{extra[0]}, s.conditions...)
	}
	return s, []string{"github:" + owner + "@" + id}
}

// genBesideRepository draws a statement whose subject writes an owner's
// id beside a constraint on the repository: a list of one to three
// repositories, infra, app or xinfra of that owner's, infra of the other
// owner's, or a name no form reads the owner part of, be.ta/app, the
// owner's name alone or /app; or a pattern on a repository of the
// owner's. The subject holds a value of infra carrying the owner's id and
// up to two more: a run of ? for the id's last digits, one fewer than they
// are, as many, one more or two more, and after it the delimiter and a *,
// infra, the delimiter and infra, a * or nothing, as idRun draws it; a
// value of another repository, site, after the id, a run of ? as long as
// it, a ? for its last digit or a ? for the /; or one that ends at the
// id, or at a ? for the / after it. repository_owner stands beside them
// at times. The owner is declared by name and id.
func genBesideRepository(t *rapid.T) (policyStatement, []string) {
	owner := rapid.SampledFrom(universeOwners).Draw(t, "owner of the repository")
	other := universeOwners[0]
	if other == owner {
		other = universeOwners[1]
	}
	id := universeIDs[owner]
	head, cut := "repo:"+owner+"@", id[:len(id)-1]+"?"
	values := []string{head + id + "/infra:*"}
	for range rapid.IntRange(0, 2).Draw(t, "more values of the subject") {
		digits := rapid.IntRange(1, len(id)-1).Draw(t, "digits before the run")
		run := id[:digits] + strings.Repeat("?", max(1, len(id)-digits+rapid.IntRange(-1, 2).Draw(t, "runes of the run beyond the digits")))
		values = append(values, head+rapid.SampledFrom([]string{
			run + rapid.SampledFrom([]string{"/*", "infra:*", "/infra:*", "*", ""}).Draw(t, "after the run"),
			id + "/site:*", "??????/site:*", cut + "/site:*", id + "?site:*", cut, id + "?",
		}).Draw(t, "a value beside"))
	}
	repository := policyCondition{"StringLike", githubKey + "repository", []string{owner + "/" + rapid.SampledFrom([]string{"infr?", "*", "inf??", "*a", "in*"}).Draw(t, "pattern on the repository")}}
	if rapid.IntRange(0, 3).Draw(t, "a list of repositories or a pattern") > 0 {
		repository.operator, repository.values = "StringEquals", nil
		for range rapid.IntRange(1, 3).Draw(t, "repositories listed") {
			listed := rapid.SampledFrom([]string{owner + "/infra", owner + "/infra", owner + "/app", owner + "/xinfra", other + "/infra", "be.ta/app", owner, "/app"}).Draw(t, "repository listed")
			if !slices.Contains(repository.values, listed) {
				repository.values = append(repository.values, listed)
			}
		}
	}
	s := policyStatement{sid: "S2", effect: "Allow", principal: policyPrincipals[0], action: policyActions[0], conditions: []policyCondition{
		{"StringEquals", githubKey + "aud", []string{"sts.amazonaws.com"}}, repository, {"StringLike", githubKey + "sub", values},
	}}
	if rapid.Bool().Draw(t, "repository_owner beside the repository") {
		s.conditions = append(s.conditions, policyCondition{"StringEquals", githubKey + "repository_owner", []string{owner}})
	}
	return s, []string{"github:" + owner + "@" + id}
}

// TestRemovingAConditionNeverMovesAGrantInward is removal monotonicity, in
// TestMonotonicityOfIgnorance's form: removing a condition from a statement
// never moves a grant of it inward. Adding one is not the law: a key
// written twice widens by design.
//
// It has one exception, which besideName recognises: an owner-id condition,
// beside a pin of that owner's name, where the owner is declared by name
// and id, the name declared alone beside it or not, and the id condition
// is not proven to hold only the declared id.
// The id condition is evidence in the policy of who holds the name, and
// where it contradicts the declaration, or may, the place cannot rest on
// the declaration. For exactly those draws the law asserts instead: without
// the condition the place is the name pin's own, yours, exact; with it, an
// outsider, exact where it contradicts the declared id, unknown where it may
// hold it or went unread. Where it contradicts the declared id beside
// something else that may leave the outsider unknown, as another condition
// on the token, a declaration that may name the owner in another letter
// case, or an owner declared by its id alone whose id the condition, read
// exactly, does not hold out, the outsider is either. Where the id condition is proven to hold
// only the declared id, or only ids the user declares, the place is the
// same with and without. Each of the four is drawn, by genBesideName as
// often as by chance, and counted, and every count must be positive; the
// exception's draws count among those exercised, moved and pinned too.
//
// So, by genBesideRepository, is a subject that writes the owner's id
// beside a constraint on the repository, each of whose conditions is
// removed in turn, and each removal counted, every count positive: no
// removal moves a grant inward. Removing the repository asks the subject
// of every repository, which it was asked of only those pinned; removing
// the subject is the exception's kind, a subject that writes the owner's
// id being a condition on it too: where the subject holds the name away,
// as a run of ? that carries another id of infra does, the grant is an
// outsider, unknown, with it, and may be yours, exact, without it, and is
// counted apart.
func TestRemovingAConditionNeverMovesAGrantInward(t *testing.T) {
	exercised, moved, pinned, heldAway := 0, 0, 0, 0
	beside := map[idBeside]int{}
	removedBeside := map[string]int{}
	enoughExamples(t, func(t *rapid.T) {
		s := genPolicyStatement(t)
		var lines, repository []string
		if rapid.Bool().Draw(t, "beside a name") {
			s, lines = genBesideName(t)
		} else if rapid.Bool().Draw(t, "beside a repository") {
			s, repository = genBesideRepository(t)
		}
		if len(s.conditions) == 0 {
			return
		}
		removals := []int{rapid.IntRange(0, len(s.conditions)-1).Draw(t, "removed")}
		if lines != nil && rapid.IntRange(0, 3).Draw(t, "remove the owner's id") != 0 {
			removals[0] = len(s.conditions) - 1
		}
		if repository != nil {
			removals = []int{0, 1, 2, 3}[:len(s.conditions)]
		}
		declared := genAnyDeclared(t)
		if lines = append(lines, repository...); lines != nil {
			declared = slices.Concat(declared, ReadDeclarations(strings.Join(lines, "\n")).Owners)
		}
		raw := renderPolicy(t, []policyStatement{s})
		fullGrants, full := placeAll(t, raw, declared)
		for _, i := range removals {
			reduced := s
			reduced.conditions = slices.Concat(s.conditions[:i], s.conditions[i+1:])
			lessGrants, less := placeAll(t, renderPolicy(t, []policyStatement{reduced}), declared)
			kind, doubt := besideName(s, i, fullGrants, declared)
			if kind != notBeside {
				beside[kind]++
				if len(lessGrants) != 1 || lessGrants[0].Issuer != githubIssuer {
					t.Fatalf("removing %+v beside a name left %d grants: %v", s.conditions[i], len(lessGrants), less)
				}
				with, without := full[0], less[0]
				exercised++
				pinned++
				if ringOf(with) != ringOf(without) {
					moved++
				}
				if kind == idOnly {
					if !slices.Equal(with.Places, without.Places) || with.State != without.State {
						t.Fatalf("removing %+v, which is proven to hold only declared ids, from %+v declared [%s] moved %s to %s", s.conditions[i], s.conditions, declarationsText(declared), with, without)
					}
					continue
				}
				// where the id contradicts the declared one, the outsider is
				// exact by it, unless doubt beside it leaves it unknown
				want, stateHeld := "unknown", with.State == StateUnknown
				if kind == idContradicts && !doubt {
					want, stateHeld = "exact", with.State == StateExact
				} else if kind == idContradicts {
					want, stateHeld = "exact or, by the doubt beside it, unknown", true
				}
				if !slices.Equal(without.Places, []Place{Yours}) || without.State != StateExact || !slices.Equal(with.Places, []Place{Outsider}) || !stateHeld {
					t.Fatalf("removing %+v, which %s, from %+v declared [%s]: placed %s, and %s without it; want an outsider, %s, and then yours, exact", s.conditions[i], idBesideNames[kind], s.conditions, declarationsText(declared), with, without, want)
				}
				continue
			}
			key := strings.TrimPrefix(s.conditions[i].key, githubKey)
			if repository != nil {
				removedBeside[key]++
			}
			pairing, ok := pairOutward(fullGrants, lessGrants, full, less)
			if !ok && repository != nil && key == "sub" && len(full) == 1 && len(less) == 1 && slices.Equal(full[0].Places, []Place{Outsider}) && full[0].State == StateUnknown && slices.Equal(less[0].Places, []Place{Yours}) {
				heldAway++
				continue
			}
			if !ok {
				t.Fatalf("removing %+v from %+v declared [%s] moved a grant inward, or out of its issuer:\nbefore %v\nafter  %v", s.conditions[i], s.conditions, declarationsText(declared), full, less)
			}
			for j, k := range pairing {
				if full[j].Outcome == Refused {
					continue
				}
				exercised++
				if ringOf(less[k]) != ringOf(full[j]) {
					moved++
				}
				if r := ringOf(full[j]); r == Outsider || r == Yours {
					pinned++
				}
			}
		}
	})
	if exercised == 0 || moved == 0 || pinned == 0 {
		t.Fatalf("exercised=%d moved=%d pinned=%d; every count must be positive", exercised, moved, pinned)
	}
	for _, key := range []string{"aud", "repository", "sub", "repository_owner"} {
		if removedBeside[key] == 0 {
			t.Fatalf("no draw beside a repository removed %s; the law was examined too little", key)
		}
	}
	for kind := idOnly; kind <= idUnread; kind++ {
		if beside[kind] == 0 {
			t.Fatalf("no owner-id condition beside a name that %s was drawn; the exception was examined too little", idBesideNames[kind])
		}
	}
	t.Logf("exercised=%d moved=%d pinned=%d; beside a name: contradicts=%d may-hold=%d unread=%d only=%d; beside a repository, removed: %v, a subject holding the name away=%d", exercised, moved, pinned, beside[idContradicts], beside[idMayHold], beside[idUnread], beside[idOnly], removedBeside, heldAway)
}

// idReadKinds name the ways TestANamePinNeverMakesYoursWhatTheOwnerIDReadExcludes
// draws what is read of the owner's id.
var idReadKinds = [...]string{"a subject open in the id", "a subject closing the id", "a literal * in the id", "repository_owner_id", "a subject led by the id", "the id after the subject's first key"}

// caseRules are what the census may say of an issuer's names that differ
// in ASCII letter case alone: nothing, that they are one owner, or that
// they are two.
var caseRules = [...]string{"unknown", "folding", "exact"}

// spellingsOf are the spellings an owner's name is written in here: as the
// universe has it, and with its first letter in upper case.
func spellingsOf(name string) []string {
	return []string{name, strings.ToUpper(name[:1]) + name[1:]}
}

// idMember is one value or pattern of a drawn constraint on the owner's
// id, and how it writes the id. A subject writes it after lead, which
// spells an owner's name as it is given, and closes it with delimiter; one
// that writes no id, repo:<name>/*, has a nil lead; repository_owner_id's
// is the id itself. wildcard is the ? or * that stands for a rune of the
// lead, 0 where none does, and span is set where a run of ? stands where
// the lead parts from another form's, as blurLead says; run is set where a
// run of ? stands for the id's last digits, as idRun says; plain is the
// subject with its lead written out.
type idMember struct {
	set       eval.StringSet
	lead      func(name string) string
	delimiter string
	wildcard  rune
	span, run bool
	plain     string
	// beside is set on a value of another repository than the one a
	// token is drawn of, or one ending at the id, as memberBeside draws.
	beside bool
}

// memberBeside draws a pattern of a subject that writes an owner's id, one
// of ids, after repo:<spell>@, and a repository's name that is not infra:
// app, after the id, or, unless whole is set, after a run of ? as long as
// it, after a ? for its last digit, or after a ? for the /; or that ends
// at the id, or at a ? for the / after it, and so admits no token at all.
func memberBeside(t *rapid.T, spell string, ids []string, whole bool) idMember {
	id := rapid.SampledFrom(ids).Draw(t, "id beside")
	cut, ways := id[:len(id)-1]+"?", 6
	if whole {
		ways = 1
	}
	text := "repo:" + spell + "@" + []string{id + "/app:*", strings.Repeat("?", len(id)) + "/app:*", cut + "/app:*", id + "?app:*", cut, id + "?"}[rapid.IntRange(0, ways-1).Draw(t, "a value of another repository, or ending at the id")]
	return idMember{set: eval.Glob(text), lead: func(n string) string { return "repo:" + n + "@" }, delimiter: "/", plain: text, beside: true}
}

// drawRepository draws a constraint on the repository of a token of the
// owner spell names: half the time its infra; or a list of one to three
// repositories, infra, app or nfra, of spell's, or of other's; or a
// pattern on a repository of spell's, which pins none, where pattern is
// set.
func drawRepository(t *rapid.T, spell, other string, pattern bool) eval.StringSet {
	switch rapid.IntRange(0, 3).Draw(t, "the repository by") {
	case 1:
		set := eval.None()
		for range rapid.IntRange(1, 3).Draw(t, "repositories listed") {
			set = set.Join(eval.Exact(rapid.SampledFrom([]string{spell, spell, other}).Draw(t, "owner listed") + "/" + rapid.SampledFrom([]string{"infra", "app", "nfra"}).Draw(t, "repository listed")))
		}
		return set
	case 2:
		if !pattern {
			break
		}
		return eval.Glob(spell + "/" + rapid.SampledFrom([]string{"infr?", "infr*", "*a", "in*", "?nfra"}).Draw(t, "pattern on the repository"))
	}
	return eval.Exact(spell + "/infra")
}

// blurLead is lead with ? or * standing for runes of it, the wildcard that
// does, 0 where none, and whether a run of ? spans where two forms part: a
// quarter of the time none; half the time one ?, or at times one *; and a
// quarter a run of ?
// from the first rune at which lead parts from the lead of a form the
// census records, drawn at random, on, standing for the rest of lead or
// fewer of its runes, as many as it holds or more or fewer, and at times a
// * besides. So
// repository_owner???? stands where repository_owner_id: and
// repository_owner: part, leading either, repository_????? where
// repository_id: parts, and repo????? where repository_owner: does. Where
// span is set, a run of ? always does.
func blurLead(t *rapid.T, lead string, span bool) (string, rune, bool) {
	switch w := rapid.IntRange(0, 3).Draw(t, "wildcards in the lead"); {
	case span:
	case w == 0:
		return lead, 0, false
	case w < 3:
		i := rapid.IntRange(0, len(lead)-1).Draw(t, "wildcard at")
		w := rapid.SampledFrom([]rune{'?', '?', '?', '*'}).Draw(t, "wildcard")
		return lead[:i] + string(w) + lead[i+1:], w, false
	}
	other := rapid.SampledFrom(githubFacts().Tenancy.SubjectForms).Draw(t, "form parted from").Lead
	i := 0
	for i < len(lead)-1 && i < len(other) && lead[i] == other[i] {
		i++
	}
	cut := len(lead) - i
	if rapid.Bool().Draw(t, "a run standing for fewer runes") {
		cut = rapid.IntRange(1, cut).Draw(t, "runes the run stands for")
	}
	run := cut
	if rapid.Bool().Draw(t, "a run of another length") {
		run = rapid.IntRange(1, cut+3).Draw(t, "runes of the run")
	}
	blurred := lead[:i] + strings.Repeat("?", run) + lead[i+cut:]
	if rapid.IntRange(0, 3).Draw(t, "a * besides") == 0 {
		j := rapid.IntRange(0, len(blurred)-1).Draw(t, "* at")
		blurred = blurred[:j] + "*" + blurred[j+1:]
	}
	return blurred, '?', true
}

// ownerName is base, or half the time a name that holds digits: a start of
// base and then one of ids, or a digit, as acm654321 ends in an id a
// declaration may hold, so that a run of ? before the id may stand for
// the lead of a form that writes the name. Where endsInID is set, it is
// always a start of base and one of ids.
func ownerName(t *rapid.T, base string, ids []string, endsInID bool) string {
	if !rapid.Bool().Draw(t, "a name with digits") && !endsInID {
		return base
	}
	digits := append(slices.Clone(ids), "7")
	if endsInID {
		digits = ids
	}
	return base[:rapid.IntRange(1, len(base)).Draw(t, "letters of the name")] + rapid.SampledFrom(digits).Draw(t, "digits of the name")
}

// censusAdmits reports whether sub may be the subject of a token of the
// owner named name, whose id is id, "" for any, and whose repository is
// repo, "" for any. Every form the census records is asked, whatever form
// sub was drawn in: a whole subject that is the form's lead and each of its
// parts, the name, the owner's id, closed by its delimiter or ending there,
// and anything after; a form that leads with a repository's id, any id. A
// form that writes the repository after the name or the owner's id writes
// repo there, and then ends or goes on with a rune no repository's name
// holds, as a token of that repository's would; where repo is "", one that writes it
// after the owner's id, as repo:<name>@<id>/ does, goes on after the /
// with a rune of a repository's name, and never ends at the id or the /. And a subject led by no form's lead names no owner,
// as the census says, so it may be any token's: sub admits one where the
// string it admits with ~ for each ? and each * does.
func censusAdmits(sub eval.StringSet, name, id, repo string) bool {
	s := eval.ShapeOf(sub)
	forms := githubFacts().Tenancy.SubjectForms
	unled := s.Text
	if s.Kind == eval.ShapeGlob {
		unled = strings.NewReplacer("?", "~", "*", "~").Replace(s.Text)
	}
	if eval.Decide(sub, unled) != eval.Outside && !slices.ContainsFunc(forms, func(f SubjectForm) bool { return strings.HasPrefix(unled, f.Lead) }) {
		return true
	}
	for _, f := range forms {
		head, open := f.Lead, false
		for i, p := range f.Parts {
			value := name
			if p.Kind == KindID {
				value = id
			}
			if open = value == "" || p.Kind == KindID && f.Scope != ScopeOwner; open {
				break
			}
			if head += value; i < len(f.Parts)-1 {
				head += p.Delimiter
			}
		}
		last := f.Parts[len(f.Parts)-1]
		delimiter, repository := last.Delimiter, !open && last.Kind == KindID && last.Delimiter == "/"
		if !open && repo != "" && last.Delimiter == "/" {
			head, delimiter, repository = head+"/"+repo, "", false
		}
		if admitsAfter(s, head, delimiter, open, repository) {
			return true
		}
	}
	return false
}

// admitsAfter reports whether the value or pattern s admits a string that
// begins with head and goes on with anything, where open is set; with
// delimiter and a rune of a repository's name, where repository is set;
// and otherwise ends there or goes on with delimiter, or, where delimiter
// is "", with a rune no repository's name holds. A pattern is matched
// rune by rune, a ? any rune and a * any run, keeping each place in it
// that a match of head so far may stand at.
func admitsAfter(s eval.Shape, head, delimiter string, open, repository bool) bool {
	if s.Kind != eval.ShapeGlob {
		rest, ok := strings.CutPrefix(s.Text, head)
		if after, closed := strings.CutPrefix(rest, delimiter); repository {
			r, _ := utf8.DecodeRuneInString(after)
			return ok && closed && repositoryRune(r)
		}
		r, _ := utf8.DecodeRuneInString(rest)
		return ok && (open || rest == "" || delimiter != "" && strings.HasPrefix(rest, delimiter) || delimiter == "" && !repositoryRune(r))
	}
	p := []rune(s.Text)
	at := make([]bool, len(p)+1)
	reach := func(places []bool, j int) {
		for places[j] = true; j < len(p) && p[j] == '*'; places[j] = true {
			j++
		}
	}
	reach(at, 0)
	read := func(text string) {
		for _, c := range text {
			next := make([]bool, len(p)+1)
			for j := range p {
				switch {
				case !at[j]:
				case p[j] == '*':
					reach(next, j)
				case p[j] == '?' || p[j] == c:
					reach(next, j+1)
				}
			}
			at = next
		}
	}
	read(head)
	if repository {
		read(delimiter)
		for j, ok := range at {
			if ok && j < len(p) && (p[j] == '?' || p[j] == '*' || repositoryRune(p[j])) {
				return true
			}
		}
		return false
	}
	for j, ok := range at {
		rest := string(p[j:])
		if ok && (open || strings.Trim(rest, "*") == "" || rest[0] == '?' || rest[0] == '*' || delimiter != "" && strings.HasPrefix(rest, delimiter) || delimiter == "" && !repositoryRune(p[j])) {
			return true
		}
	}
	return false
}

// repositoryRune reports whether r is a rune a repository's name may hold,
// as GitHub's census entry says.
func repositoryRune(r rune) bool {
	return slices.ContainsFunc(githubFacts().Tenancy.RepositoryCharacters, func(cr CharRange) bool { return cr.First <= r && r <= cr.Last })
}

// idRun is id with a run of ? standing for its last digits, from a digit
// drawn on: as many ? as the digits it stands for, one fewer, one more,
// which may stand for the delimiter after the id, or two more, which may
// stand for the delimiter and a rune of a repository's name; and after the
// run the delimiter and a *, a repository's name and a *, a *, or nothing.
// So repo:acme@12345??/* and repo:acme@1??????/* write a / where the
// repository's name of a subject of 123456 would begin, repo:acme@12????
// ends before it, repo:acme@12345??infra:* goes on with one, and
// repo:acme@12??????infra:* with a rune before infra.
func idRun(t *rapid.T, id, delimiter string) string {
	i := rapid.IntRange(0, len(id)-1).Draw(t, "digits before the run")
	n := max(1, len(id)-i+rapid.IntRange(-1, 2).Draw(t, "runes of the run beyond the digits"))
	return id[:i] + strings.Repeat("?", n) + rapid.SampledFrom([]string{delimiter + "*", "infra:*", "*", ""}).Draw(t, "after the run")
}

// drawIDMember draws one value or pattern of a subject that writes an
// owner's id, of the kind of read given, spelling the name as spell: the id
// one of ids, cut short, with a ? standing for a digit, unless whole is
// set, and in a pattern ? and * standing for runes of the lead, its key,
// the name or the delimiter before the id, as blurLead says, a run of ?
// spanning two forms' leads always where span is set. A pattern not drawn
// whole writes, at times, and always where run is set, a run of ? for the
// id's last digits and what follows it instead, as idRun says; where run
// is set, a subject that may close the id is a pattern.
func drawIDMember(t *rapid.T, kind int, spell string, ids []string, whole, run, span bool) idMember {
	written := rapid.SampledFrom(ids).Draw(t, "id written")
	idText := written
	if !whole {
		idText = written[:rapid.IntRange(1, len(written)).Draw(t, "digits written")]
	}
	if !whole && rapid.Bool().Draw(t, "a ?") {
		i := rapid.IntRange(0, len(idText)-1).Draw(t, "? at")
		idText = idText[:i] + "?" + idText[i+1:]
	}
	m := idMember{delimiter: "/", lead: func(n string) string { return "repo:" + n + "@" }}
	glob, after := true, "*"
	switch kind {
	case 1:
		glob = rapid.Bool().Draw(t, "a pattern closing the id") || run
		after = map[bool]string{true: "/*", false: "/infra:ref:refs/heads/main"}[glob]
	case 2:
		glob = false
	case 4:
		m.lead, m.delimiter = func(string) string { return "repository_owner_id:" }, ":"
		after = rapid.SampledFrom([]string{"*", ":*"}).Draw(t, "after the id")
	case 5:
		key := rapid.SampledFrom([]string{"repo:%s/infra:", "repository_owner:%s:"}).Draw(t, "first key")
		m.lead, m.delimiter = func(n string) string { return strings.Replace(key, "%s", n, 1) + "repository_owner_id:" }, ":"
		after = rapid.SampledFrom([]string{"", "*", ":*"}).Draw(t, "after the id")
		glob = after != ""
	}
	if glob && !whole && (run || rapid.IntRange(0, 5).Draw(t, "a run of ? for the id's last digits") == 0) {
		idText, after, m.run = idRun(t, written, m.delimiter), "", true
	}
	lead := m.lead(spell)
	if m.plain = lead + idText + after; glob {
		lead, m.wildcard, m.span = blurLead(t, lead, span)
	}
	if m.set = eval.Exact(lead + idText + after); glob {
		m.set = eval.Glob(lead + idText + after)
	}
	return m
}

// enoughFocused runs property as enoughExamples does, six times, each time
// with its run's number as focus, so that a property may draw, on a run of
// its own, a kind of draw that its floors ask for and that a hundred draws
// at random may miss: with a seed given, each run draws the same hundred.
func enoughFocused(t *testing.T, property func(t *rapid.T, focus int)) {
	t.Helper()
	for focus := range 6 {
		rapid.Check(t, func(t *rapid.T) { property(t, focus) })
	}
}

// membersOf are the alternatives set holds, as drawn: each member of a
// union, which may have dropped a value another member holds, or set
// itself.
func membersOf(set eval.StringSet, drawn []idMember) []idMember {
	s := eval.ShapeOf(set)
	shapes := []eval.Shape{s}
	if s.Kind == eval.ShapeUnion {
		shapes = s.Members
	}
	out := make([]idMember, len(shapes))
	for i, m := range shapes {
		out[i] = drawn[slices.IndexFunc(drawn, func(d idMember) bool {
			ds := eval.ShapeOf(d.set)
			return ds.Kind == m.Kind && ds.Text == m.Text
		})]
	}
	return out
}

// heldIDs are the names and ids a token of an owner declared may carry, as
// the declarations say them under a case rule that folds or does not: a
// declaration with an id, that id under any name, since the id is the
// owner's own and its name may change; a name declared alone, under that
// name in each spelling the rule makes it, any id, written "", unless a
// declaration with an id writes that name, which says what its id is.
func heldIDs(declared []Declaration, fold bool, names []string) [][2]string {
	same := func(a, b string) bool { return a == b || fold && strings.EqualFold(a, b) }
	var out [][2]string
	for _, d := range declared {
		for _, n := range names {
			switch {
			case d.ID != "":
				out = append(out, [2]string{n, d.ID})
			case same(n, d.Name) && !slices.ContainsFunc(declared, func(e Declaration) bool { return e.ID != "" && same(e.Name, d.Name) }):
				out = append(out, [2]string{n, ""})
			}
		}
	}
	return out
}

// excludesEveryHeldID reports whether some alternative of term admits a
// token of one of names, with any id, and no token that carries a name and
// id held, as heldIDs says: each value or pattern of the subject beside
// each of repository_owner_id, every other claim as it is. A token is
// asked of each claim on its own, with eval's sets: repository_owner its
// name, repository the name's infra, repository_owner_id its id, and the
// subject a whole subject of the form the member writes, as admitsTheID
// says. A token of a name that holds any id is asked only of what leads
// the id: the id, whatever the member writes of it, a ? or a * no id holds
// among them, is its own. A member with a ? or a * in its lead may stand
// for the lead of another form, so every form the census records is asked
// of it too, as censusAdmits says. An alternative that admits no token of
// any of names, as a run of ? longer than the runes it stands for may
// leave a pattern, admits no outsider's either, and excludes nothing.
func excludesEveryHeldID(term eval.Term, subs, ownerIDs []idMember, names []string, held [][2]string, ids []string) bool {
	alternatives := func(claim trust.ClaimKey, drawn []idMember) []idMember {
		if set, ok := term[claim]; ok {
			return membersOf(set, drawn)
		}
		return []idMember{{}}
	}
	near := append(idsNear(ids), "7777777", "77777777")
	var meets func(sub, ownerID idMember, name, id, repo string) bool
	meets = func(sub, ownerID idMember, name, id, repo string) bool {
		ok := func(claim trust.ClaimKey, v string) bool {
			set, present := term[claim]
			return !present || eval.Decide(set, v) != eval.Outside
		}
		whole := cmp.Or(repo, "infra")
		switch {
		case !ok("repository_owner", name) || !ok("repository", name+"/"+whole):
			return false
		case id != "" && ownerID.set != nil && eval.Decide(ownerID.set, id) == eval.Outside:
			return false
		case id == "" && sub.lead != nil:
			return slices.ContainsFunc(near, func(id string) bool { return meets(sub, ownerID, name, id, repo) })
		case sub.wildcard != 0 && censusAdmits(sub.set, name, id, repo):
			return true
		case id == "":
			return sub.set == nil || eval.Decide(sub.set, "repo:"+name+"/"+whole+":ref:refs/heads/main") != eval.Outside
		case sub.set == nil:
			return true
		case sub.lead == nil:
			return eval.Decide(sub.set, "repo:"+name+"/"+whole+":ref:refs/heads/main") != eval.Outside
		}
		return admitsTheID(sub.set, sub.lead(name), id, sub.delimiter, repo)
	}
	for _, repo := range repositoriesOf(term) {
		for _, sub := range alternatives("sub", subs) {
			for _, ownerID := range alternatives("repository_owner_id", ownerIDs) {
				if slices.ContainsFunc(names, func(n string) bool { return meets(sub, ownerID, n, "", repo) }) && !slices.ContainsFunc(held, func(h [2]string) bool { return meets(sub, ownerID, h[0], h[1], repo) }) {
					return true
				}
			}
		}
	}
	return false
}

// repositoryNames are the names, after the owner's, of the repositories a
// token is asked of where the repository is constrained: those drawn, and
// some a pattern on it may match.
var repositoryNames = []string{"infra", "app", "nfra", "infrb", "xinfra"}

// repositoriesOf are the repositories a token of term is asked of, each
// apart, as a token is of one: "", for any, where the repository is not
// constrained, and otherwise each of repositoryNames, which term's
// constraint on the repository decides under each owner's name.
func repositoriesOf(term eval.Term) []string {
	if _, ok := term["repository"]; ok {
		return repositoryNames
	}
	return []string{""}
}

// outsiderAdmitted is an id no declaration holds that a token of name, a
// name no declaration writes in any letter case, may carry through some
// alternative of term, or "": each claim is asked as excludesEveryHeldID
// asks it, of each id near ids and one far from them all, and the subject
// of every form the census records, as censusAdmits says, whatever form
// it was drawn in, with the repository infra where one is pinned.
func outsiderAdmitted(term eval.Term, subs, ownerIDs []idMember, name string, declared []Declaration, ids []string) string {
	for _, repo := range repositoriesOf(term) {
		if id := outsiderOf(term, subs, ownerIDs, name, declared, ids, repo); id != "" {
			return id
		}
	}
	return ""
}

// outsiderOf is what outsiderAdmitted says of a token whose repository is
// repo, "" for any.
func outsiderOf(term eval.Term, subs, ownerIDs []idMember, name string, declared []Declaration, ids []string, repo string) string {
	ok := func(claim trust.ClaimKey, v string) bool {
		set, present := term[claim]
		return !present || eval.Decide(set, v) != eval.Outside
	}
	members := func(claim trust.ClaimKey, drawn []idMember) []idMember {
		if set, present := term[claim]; present {
			return membersOf(set, drawn)
		}
		return []idMember{{}}
	}
	if !ok("repository_owner", name) || !ok("repository", name+"/"+cmp.Or(repo, "infra")) {
		return ""
	}
	for _, id := range append(idsNear(ids), "7777777") {
		if slices.ContainsFunc(declared, func(d Declaration) bool { return d.ID == id }) {
			continue
		}
		for _, sub := range members("sub", subs) {
			for _, ownerID := range members("repository_owner_id", ownerIDs) {
				if (ownerID.set == nil || eval.Decide(ownerID.set, id) != eval.Outside) && (sub.set == nil || censusAdmits(sub.set, name, id, repo)) {
					return id
				}
			}
		}
	}
	return ""
}

// TestANamePinNeverMakesYoursWhatTheOwnerIDReadExcludes: a name pin never
// makes yours a grant whose read owner id excludes every id a declaration
// holds of that name, nor one that admits a token of a name no declaration
// writes carrying an id none holds. An owner's name is pinned by repository_owner, by a
// repository's name, by the subject's name part, or by several; beside it
// something is read of the owner's id: the subject's id part after the
// name, open as repo:beta@654* writes it or closed by its delimiter, as a
// pattern or a value, a literal * StringEquals reads as itself,
// repository_owner_id, a subject led by repository_owner_id:, open or
// closed, or that key written after the first of a custom subject
// template, as repo:beta/infra:repository_owner_id:654321 and
// repository_owner:beta:repository_owner_id:654* write it, each drawn from
// the declared id, another owner's and ids neither declares, cut short and
// with a ? standing for a digit, and in a pattern with a ? or a * standing
// for any rune of the lead before the id, its key, the name or a
// delimiter, or a run of ? where the lead parts from another form's, as
// blurLead says; or, in a pattern, with a run of ? for the id's last
// digits, as many as it stands for, one fewer, one more or two more, and
// after it the delimiter, a repository's name, a * or nothing, as idRun
// says. The
// name may hold digits, and end in an id declared, as ownerName says. A
// subject holds one to three values or patterns, of any of those reads,
// and repository_owner_id one to three ids, closed or open.
// The name is declared with an id, once or twice, in either letter case,
// and may be declared alone too, beside an id alone, the other name, and
// the other name with an id; the census says names that differ in letter
// case alone are one owner, two, or, half the time, nothing. Or, a sixth
// of the time, nobody declares the name, an id is declared alone, more
// often the one the name ends in, and the subject writes each id whole,
// an id declared more often than the others, and half the time in a read
// that closes it.
//
// A declaration with an id holds that id, whatever the name; a name
// declared alone holds every id of that name, unless a declaration of the
// name with an id says what its id is, as heldIDs says. Where some
// alternative of the grant admits no token carrying an id held, as
// excludesEveryHeldID works out on whole subjects and eval's sets, never
// from what the classifier read, that alternative admits only tokens of
// an owner nobody declared: the grant is never yours, whatever else it
// is. Where the census does not say which case rule names follow, both are
// asked: an alternative that one excludes and the other does not leaves
// the truth unknown, so the grant is never yours, exact; one both exclude
// is never yours. Every kind of read must be drawn excluding every id
// held, beside repository_owner and without it, and so must a wildcard in
// the lead, a run of ? for an id's last digits, a subject of more than one
// value, repository_owner_id of more than one, a name declared twice with
// an id, a name spelled in another case than declared, and an alternative
// one case rule excludes and the other does not. A subject of
// repo:<name>@<id>/ goes on after the / with a repository's name, the
// one pinned where a repository is, so repo:acme@12345??/* and
// repo:acme@12???? admit no token of 123456, nor does
// repo:acme@12??????infra:* beside acme/infra, and beside a declaration
// of acme with 123456 alone they admit only tokens of acme carrying
// another id. The repository, where one is drawn, is the name's infra,
// a list of one to three, infra, app or nfra, of the name's or the other
// name's, or a pattern on one of the name's, as drawRepository says, and a
// token is asked of each repository repositoryNames holds that it allows,
// apart, as a token is of one; a quarter of the time the subject holds
// besides a value of another repository than infra, or one ending at the
// id, as memberBeside draws, which beside infra admits no token. An
// alternative that admits no token of a name, with any id near those
// drawn, beside a repository, excludes nothing beside it. Such a draw
// must exclude every id held beside a list of repositories or a pattern
// on one.
//
// And where no declaration writes the name pinned, in any letter case, a
// token of it carrying an id no declaration holds is an outsider's: where
// some alternative admits one, as outsiderAdmitted works out of every form
// the census records, the grant is never yours. A subject is asked as a
// token's in every form, not only the one it was drawn in: a lead that a
// run of ? leaves to two forms, as repository_owner????654321:* leads
// repository_owner_id:654321: and repository_owner:acm654321:, admits the
// tokens either writes. Such a token must be drawn admitted, beside a run
// of ? spanning two forms' leads, beside a name that holds digits, and
// beside one that ends in an id declared.
//
// So that each of those is drawn whatever the seed, enoughFocused gives
// four of its six runs a focus: the first draws the name declared alone in
// the spelling pinned and with an id in the other, under no case rule; the
// second a run of ? for the id's last digits in every value, most often
// of an id declared; the third a name nobody declares, ending in an id,
// beside a run of ? spanning two forms' leads; the fourth a subject open
// in the id, or repository_owner_id of two or three ids.
func TestANamePinNeverMakesYoursWhatTheOwnerIDReadExcludes(t *testing.T) {
	excluded := map[int]int{}
	var beside, alone, wildcard, union, list, oneRule, several, otherCase, outsider, spanned, digits, endsInID, runs, repositories int
	enoughFocused(t, func(t *rapid.T, focus int) {
		base := rapid.SampledFrom(universeOwners).Draw(t, "name")
		other := universeOwners[0]
		if other == base {
			other = universeOwners[1]
		}
		ids := []string{universeIDs[base], universeIDs[other], "999999", "1234567"}
		name := ownerName(t, base, ids, focus == 3)
		rule := rapid.SampledFrom([]int{0, 0, 1, 2}).Draw(t, "case rule")
		if focus == 1 {
			rule = 0
		}
		facts := githubFacts()
		facts.Tenancy.NamesCaseKnown, facts.Tenancy.NamesIgnoreCase = rule != 0, rule == 1
		spelling := func(label string, focused int) string {
			if spelled := rapid.SampledFrom(spellingsOf(name)).Draw(t, label); focus != 1 {
				return spelled
			}
			return spellingsOf(name)[focused]
		}
		var lines []string
		nobody := (rapid.IntRange(0, 5).Draw(t, "a name nobody declares") == 0 || focus == 3) && focus != 1
		for range rapid.IntRange(1, 2).Draw(t, "ids declared of the name") {
			if !nobody {
				lines = append(lines, "github:"+spelling("spelling declared", 1)+"@"+rapid.SampledFrom(ids).Draw(t, "declared id"))
			}
		}
		pool := slices.Clone(ids)
		for _, id := range ids {
			if nobody && strings.HasSuffix(name, id) {
				pool = append(pool, id, id)
			}
		}
		if rapid.IntRange(0, 3).Draw(t, "an id declared alone") == 0 || nobody {
			lines = append(lines, "github:@"+rapid.SampledFrom(pool).Draw(t, "id alone"))
		}
		if rapid.Bool().Draw(t, "the other name declared") {
			lines = append(lines, "github:"+other)
		}
		if rapid.IntRange(0, 3).Draw(t, "the other name declared with an id") == 0 {
			lines = append(lines, "github:"+other+"@"+rapid.SampledFrom(ids).Draw(t, "the other name's id"))
		}
		if (rapid.Bool().Draw(t, "the name declared alone") || focus == 1) && !nobody {
			lines = append(lines, "github:"+spelling("spelling declared alone", 0))
		}
		d := ReadDeclarations(strings.Join(lines, "\n"))
		if d.Overrun != nil || len(d.Refused) != 0 {
			t.Fatalf("the generator wrote a declaration the parser refused: %+v %v", d.Overrun, d.Refused)
		}
		spell := spelling("spelling pinned", 0)
		term := eval.Term{"aud": eval.Exact("sts.amazonaws.com")}
		kind := rapid.IntRange(0, len(idReadKinds)-1).Draw(t, "id read")
		switch {
		case nobody && rapid.Bool().Draw(t, "a read that closes the id"):
			kind = rapid.SampledFrom([]int{1, 4}).Draw(t, "read closing the id")
		case focus == 2:
			kind = rapid.SampledFrom([]int{0, 1, 1, 4}).Draw(t, "read a run of ? stands in")
		case focus == 4:
			kind = rapid.SampledFrom([]int{0, 3}).Draw(t, "read open, or of several ids")
		}
		var subs, ownerIDs []idMember
		if kind == 3 {
			n := rapid.IntRange(1, 3).Draw(t, "owner ids")
			if focus == 4 {
				n = max(n, 2)
			}
			for range n {
				written := rapid.SampledFrom(ids).Draw(t, "owner id")
				set := rapid.SampledFrom([]eval.StringSet{eval.Exact(written), eval.Glob(written[:rapid.IntRange(1, len(written)).Draw(t, "digits of the owner id")] + "*")}).Draw(t, "owner id set")
				ownerIDs = append(ownerIDs, idMember{set: set})
			}
			if rapid.Bool().Draw(t, "a subject of the name") {
				subs = []idMember{{set: eval.Glob("repo:" + spell + "/*")}}
			}
		} else {
			written := slices.Clone(ids)
			for _, o := range d.Owners {
				if o.ID != "" && (nobody || focus == 2) {
					written = append(written, o.ID, o.ID)
				}
			}
			subs = []idMember{drawIDMember(t, kind, spell, written, nobody, focus == 2, focus == 3)}
			for range rapid.IntRange(0, 2).Draw(t, "more values of the subject") {
				subs = append(subs, drawIDMember(t, rapid.SampledFrom([]int{0, 1, 2, 4, 5}).Draw(t, "id read of another value"), spell, written, nobody, focus == 2, focus == 3))
			}
			if rapid.IntRange(0, 3).Draw(t, "a value of another repository") == 0 {
				subs = append(subs, memberBeside(t, spell, written, false))
			}
		}
		join := func(drawn []idMember) eval.StringSet {
			out := eval.None()
			for _, m := range drawn {
				out = out.Join(m.set)
			}
			return out
		}
		if len(subs) > 0 {
			term["sub"] = join(subs)
		}
		if len(ownerIDs) > 0 {
			term["repository_owner_id"] = join(ownerIDs)
		}
		if _, sub := term["sub"]; !sub || rapid.Bool().Draw(t, "repository_owner") {
			term["repository_owner"] = eval.Exact(spell)
		}
		if _, owner := term["repository_owner"]; rapid.IntRange(0, 3).Draw(t, "a repository") == 0 || kind == 4 && !owner || focus == 2 {
			term["repository"] = drawRepository(t, spell, other, true)
		}
		names := append(spellingsOf(name), spellingsOf(other)...)
		folding := excludesEveryHeldID(term, subs, ownerIDs, names, heldIDs(d.Owners, true, names), ids)
		exact := excludesEveryHeldID(term, subs, ownerIDs, names, heldIDs(d.Owners, false, names), ids)
		p := Classify(grantOf(githubIssuer, term), facts, d.Owners)
		yours := slices.Contains(p.Places, Yours)
		if !slices.ContainsFunc(d.Owners, func(o Declaration) bool { return strings.EqualFold(o.Name, spell) }) {
			if id := outsiderAdmitted(term, subs, ownerIDs, spell, d.Owners, ids); id != "" {
				if yours {
					t.Fatalf("%v declared [%s], names %s: no declaration writes %s, and an alternative admits a token of it carrying %s, which none holds; the grant is placed %s %s", term, strings.Join(lines, " "), caseRules[rule], spell, id, p, p.State)
				}
				outsider++
				if slices.ContainsFunc(subs, func(m idMember) bool { return m.span }) {
					spanned++
				}
				if name != base {
					digits++
				}
				if slices.ContainsFunc(d.Owners, func(o Declaration) bool { return o.ID != "" && strings.HasSuffix(name, o.ID) }) {
					endsInID++
				}
			}
		}
		switch {
		case rule == 1 && folding || rule == 2 && exact || rule == 0 && folding && exact:
			if yours {
				t.Fatalf("%v declared [%s], names %s: an alternative admits no token carrying an id held, and the grant is placed %s %s", term, strings.Join(lines, " "), caseRules[rule], p, p.State)
			}
		case rule == 0 && (folding || exact):
			if yours && p.State == StateExact {
				t.Fatalf("%v declared [%s], names %s: an alternative admits no token carrying an id held where names differing in case are %s, and the grant is placed %s %s", term, strings.Join(lines, " "), caseRules[rule], map[bool]string{true: "one owner", false: "two"}[folding], p, p.State)
			}
			oneRule++
		default:
			return
		}
		for _, m := range append(slices.Clone(subs), ownerIDs...) {
			if m.wildcard != 0 {
				wildcard++
				break
			}
		}
		if slices.ContainsFunc(subs, func(m idMember) bool { return m.run }) {
			runs++
		}
		if set, ok := term["repository"]; ok && eval.ShapeOf(set).Kind != eval.ShapeExact {
			repositories++
		}
		excluded[kind]++
		if _, ok := term["repository_owner"]; ok {
			beside++
		} else {
			alone++
		}
		if len(subs) > 0 && len(membersOf(term["sub"], subs)) > 1 {
			union++
		}
		if len(ownerIDs) > 0 && len(membersOf(term["repository_owner_id"], ownerIDs)) > 1 {
			list++
		}
		if slices.ContainsFunc(d.Owners, func(o Declaration) bool { return o.Name != spell && strings.EqualFold(o.Name, spell) }) {
			otherCase++
		}
		withID := 0
		for _, o := range d.Owners {
			if o.ID != "" && strings.EqualFold(o.Name, name) {
				withID++
			}
		}
		if withID > 1 {
			several++
		}
	})
	for kind, name := range idReadKinds {
		if excluded[kind] == 0 {
			t.Fatalf("no draw read the owner id from %s and excluded every id held; the law was examined too little", name)
		}
	}
	for what, n := range map[string]int{"beside repository_owner": beside, "without repository_owner": alone, "with a wildcard in the lead": wildcard, "with a subject of more than one value": union, "with repository_owner_id of more than one id": list, "where one case rule excludes and the other does not": oneRule, "with the name declared twice with an id": several, "with a name declared in another case than pinned": otherCase, "with a run of ? for an id's last digits": runs, "beside a list of repositories or a pattern on one": repositories} {
		if n == 0 {
			t.Fatalf("no draw excluded every id held %s; the law was examined too little", what)
		}
	}
	for what, n := range map[string]int{"at all": outsider, "beside a run of ? spanning two forms' leads": spanned, "of a name with digits": digits, "of a name ending in an id declared": endsInID} {
		if n == 0 {
			t.Fatalf("no draw admitted an outsider's token of a name nobody declared %s; the law was examined too little", what)
		}
	}
	t.Logf("an outsider's token admitted=%d; beside a run of ? spanning two leads=%d, of a name with digits=%d, ending in an id declared=%d", outsider, spanned, digits, endsInID)
	t.Logf("excluded: open=%d closed=%d literal=%d repository_owner_id=%d led=%d later=%d; beside repository_owner=%d, without it=%d; wildcard in the lead=%d, several values=%d, several owner ids=%d, one case rule=%d, two ids of the name=%d, another case=%d, a run for the id's last digits=%d, a list of repositories or a pattern=%d", excluded[0], excluded[1], excluded[2], excluded[3], excluded[4], excluded[5], beside, alone, wildcard, union, list, oneRule, several, otherCase, runs, repositories)
}

// admitsTheID reports whether sub admits a subject that writes id as the
// owner's after lead, closed by delimiter or ending there. It is decided on
// whole subjects, as AWS and Google match sub, and never on the id part
// alone: a ? just past the id may stand for its delimiter, so
// repo:acme@123456?* admits repo:acme@123456/infra, which matching the id
// part, 123456?, against the ids, as this oracle once did, took for no
// subject of 123456. A subject is lead and id, or begins with them and the
// delimiter; and where the delimiter is the / after which repo:<name>@<id>/
// writes a repository's name, it goes on with a rune of one, and with
// repo and no rune of a repository's name after it where repo is set, so
// repo:acme@12345??/* admits no subject of
// 123456, its / standing where the repository's name begins, nor does
// repo:acme@12????, which ends at the id, nor, beside infra,
// repo:acme@12??????infra:*. A value is asked as itself. A pattern is
// asked of the subject that is lead and id, and of subjects that begin
// with lead, id and delimiter and go on as the pattern does: past as many
// runes of it, each ? an x and each * nothing; and, where it holds a *,
// with the rest of a subject, infra:ref:refs/heads/, and what follows its
// first * written so, which that * may stand for whatever the pattern
// writes before it. What follows another delimiter, or a repository's
// name, is not read: a subject goes on there as its template has it,
// whatever that holds.
func admitsTheID(sub eval.StringSet, lead, id, delimiter, repo string) bool {
	s := eval.ShapeOf(sub)
	head := lead + id + delimiter
	subject := func(v string) bool {
		rest, ok := strings.CutPrefix(v, head)
		if r, _ := utf8.DecodeRuneInString(rest); delimiter == "/" {
			after, named := strings.CutPrefix(rest, repo)
			next, _ := utf8.DecodeRuneInString(after)
			return ok && repositoryRune(r) && named && (repo == "" || !repositoryRune(next))
		}
		return v == lead+id || ok
	}
	if s.Kind == eval.ShapeExact {
		return subject(s.Text)
	}
	written := strings.NewReplacer("?", "x", "*", "")
	subjects := []string{lead + id, head}
	if len(s.Text) > len(head) {
		subjects = append(subjects, head+written.Replace(s.Text[len(head):]))
	}
	if _, rest, star := strings.Cut(s.Text, "*"); star {
		subjects = append(subjects, head+"infra:ref:refs/heads/"+written.Replace(rest))
	}
	return slices.ContainsFunc(subjects, func(v string) bool { return subject(v) && eval.Decide(sub, v) != eval.Outside })
}

// idsNear are the ids given and those one step from each: cut short, one
// digit longer, or with one digit changed. Among them is every id a value
// or pattern drawUntilID draws may write: it writes one of the ids given,
// cut short, with a ? for a digit, or open after it.
func idsNear(ids []string) []string {
	var out []string
	for _, id := range ids {
		for i := range id {
			out = append(out, id[:i+1])
			for d := '0'; d <= '9'; d++ {
				out = append(out, id[:i]+string(d)+id[i+1:])
			}
		}
		for d := '0'; d <= '9'; d++ {
			out = append(out, id+string(d))
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// drawUntilID draws one value or pattern of a subject that leads with an
// owner's id, after repo:<name>@ or repository_owner_id:, as spell names
// the owner: the id one of ids, most often whole, else cut short or with a
// ? for a digit; closed by the form's delimiter, ended there, or left open;
// and in a pattern ? and * standing for runes of the lead, its key, the
// name or a delimiter, as blurLead says, or, half the time after repo:, a ?
// standing for a rune of the name or the @, always where wild is set.
// Where closed is set, the id is written whole and closed by the form's
// delimiter.
func drawUntilID(t *rapid.T, spell string, ids []string, wild, closed bool) idMember {
	whole := rapid.SampledFrom(ids).Draw(t, "id written")
	id := whole
	switch rapid.IntRange(0, 5).Draw(t, "id written whole") {
	case 0:
		id = id[:rapid.IntRange(1, len(id)-1).Draw(t, "digits written")]
	case 1:
		i := rapid.IntRange(0, len(id)-1).Draw(t, "? at")
		id = id[:i] + "?" + id[i+1:]
	}
	m := idMember{lead: func(n string) string { return "repo:" + n + "@" }, delimiter: "/"}
	after := rapid.SampledFrom([]string{"/*", "/infra:ref:refs/heads/main", "*", ""}).Draw(t, "after the id")
	if closed {
		id, after = whole, rapid.SampledFrom([]string{"/*", "/infra:ref:refs/heads/main"}).Draw(t, "closing the id")
	}
	if rapid.Bool().Draw(t, "led by the id") && !wild {
		m.lead, m.delimiter = func(string) string { return "repository_owner_id:" }, ":"
		after = strings.ReplaceAll(after, "/", ":")
	}
	glob := wild || strings.Contains(after, "*") || rapid.Bool().Draw(t, "a pattern")
	lead := m.lead(spell)
	switch m.plain = lead + id + after; {
	case glob && m.delimiter == "/" && (rapid.Bool().Draw(t, "a ? after repo:") || wild):
		i := rapid.IntRange(len("repo:"), len(lead)-1).Draw(t, "? at")
		lead, m.wildcard = lead[:i]+"?"+lead[i+1:], '?'
	case glob:
		lead, m.wildcard, m.span = blurLead(t, lead, false)
	}
	if m.set = eval.Exact(lead + id + after); glob {
		m.set = eval.Glob(lead + id + after)
	}
	return m
}

// writtenOut is m with its lead written as the form has it, no ? or *
// standing for a rune of it.
func writtenOut(m idMember) eval.StringSet {
	if eval.ShapeOf(m.set).Kind == eval.ShapeGlob {
		return eval.Glob(m.plain)
	}
	return eval.Exact(m.plain)
}

// TestANamePinIsYoursWhereEveryOwnerIDReadIsDeclared is the completeness
// beside TestANamePinNeverMakesYoursWhatTheOwnerIDReadExcludes: a grant
// whose name pins are declared, and whose subject admits, in each of its
// alternatives, tokens of the name pinned, and only tokens that carry an
// owner's id a declaration holds, is the user's whatever the owner is
// called, and is placed as the subject written out is: yours. The name is
// pinned by repository_owner, by a repository's name, or both, and
// declared with an id once or twice, in either letter case, alone too,
// beside an id alone, the other name, and the other name with an id; the
// census says names that differ in case alone are one owner, two, or
// nothing; the name may hold digits, and end in an id, as ownerName says.
// The subject holds one to three values or patterns, each leading with an
// owner's id after repo:<name>@ or repository_owner_id:, drawn as
// drawUntilID says, the ? and * of the lead among them, and runs of ? where
// the lead parts from another form's. Which ids a value or pattern admits
// is worked out on whole subjects of every form the census records, and of
// none, as censusAdmits says, of every id near those drawn, as idsNear
// says, and one far from them, never from what the classifier read; a
// declaration with an id holds that id under any name. Where every
// alternative admits a token of some id and every id it admits is held,
// the grant must be yours, and in the state the subject written out leaves
// it, each wildcard of its lead put back as the form writes it. Such a
// grant must be drawn with a ? in the lead, with the id held only by an id
// declared alone or by the other name, with a subject of more than one
// value, and beside repository_owner and a repository's name each. The
// repository is the name's infra, a list of one to three of the name's,
// infra, app or nfra, or, beside repository_owner, a pattern on one of the
// name's, as drawRepository says; a value or pattern is asked of each
// repository of repositoryNames that one allows. Where the name is
// declared in the spelling pinned, or the census folds case, and no
// pattern is on the repository, the subject holds, a quarter of the time,
// a value of another repository than infra, or one ending at the id, as
// memberBeside draws: one that admits no token beside the repositories
// allowed carries nothing, and leaves the grant yours beside one that
// carries a declared id; written whole and closed where more than one id
// is drawn, the id is held by no declaration of the name, or a wildcard
// stands in the lead of a value, whose ids the subject read whole holds,
// and which reads a ? after an id as leaving it open. Beside a
// pattern on the repository a wildcard may be drawn in the lead: a ? there
// may stand for the / of repo:<name>/, as in repo:Acme?123456/infra:*,
// which is then a token's of the repository 123456, whatever its owner's
// id, which Acme/infr? does not allow, and the subject is asked of the
// repositories the pattern allows alone. Such a grant must be drawn too.
// So that
// each is drawn whatever the seed, enoughFocused gives four of its six
// runs a focus: the first writes, whole and closed, only ids an id
// declared alone or the other name holds; the second two or three values,
// whole and closed; the third a ? after repo: in each; the sixth a value
// of another repository, where one may be drawn.
func TestANamePinIsYoursWhereEveryOwnerIDReadIsDeclared(t *testing.T) {
	var held, wild, elsewhere, union, owner, repository, beside int
	enoughFocused(t, func(t *rapid.T, focus int) {
		base := rapid.SampledFrom(universeOwners).Draw(t, "name")
		other := universeOwners[0]
		if other == base {
			other = universeOwners[1]
		}
		ids := []string{universeIDs[base], universeIDs[other], "999999", "1234567"}
		name := ownerName(t, base, ids, false)
		rule := rapid.IntRange(0, len(caseRules)-1).Draw(t, "case rule")
		facts := githubFacts()
		facts.Tenancy.NamesCaseKnown, facts.Tenancy.NamesIgnoreCase = rule != 0, rule == 1
		var lines []string
		for range rapid.IntRange(1, 2).Draw(t, "ids declared of the name") {
			lines = append(lines, "github:"+rapid.SampledFrom(spellingsOf(name)).Draw(t, "spelling declared")+"@"+rapid.SampledFrom(ids).Draw(t, "declared id"))
		}
		if rapid.Bool().Draw(t, "an id declared alone") || focus == 1 {
			lines = append(lines, "github:@"+rapid.SampledFrom(ids).Draw(t, "id alone"))
		}
		if rapid.Bool().Draw(t, "the other name declared") {
			lines = append(lines, "github:"+other)
		}
		if rapid.Bool().Draw(t, "the other name declared with an id") {
			lines = append(lines, "github:"+other+"@"+rapid.SampledFrom(ids).Draw(t, "the other name's id"))
		}
		if rapid.Bool().Draw(t, "the name declared alone") {
			lines = append(lines, "github:"+rapid.SampledFrom(spellingsOf(name)).Draw(t, "spelling declared alone"))
		}
		d := ReadDeclarations(strings.Join(lines, "\n"))
		if d.Overrun != nil || len(d.Refused) != 0 {
			t.Fatalf("the generator wrote a declaration the parser refused: %+v %v", d.Overrun, d.Refused)
		}
		declared, elsewhereIDs := map[string]bool{}, map[string]bool{}
		for _, o := range d.Owners {
			if o.ID != "" {
				declared[o.ID] = true
			}
		}
		for id := range declared {
			elsewhereIDs[id] = !slices.ContainsFunc(d.Owners, func(o Declaration) bool { return o.ID == id && strings.EqualFold(o.Name, name) })
		}
		pool := slices.Sorted(maps.Keys(declared))
		if focused := slices.DeleteFunc(slices.Clone(pool), func(id string) bool { return !elsewhereIDs[id] }); focus == 1 && len(focused) > 0 {
			pool = focused
		}
		spell := rapid.SampledFrom(spellingsOf(name)).Draw(t, "spelling pinned")
		var subs []idMember
		n := rapid.IntRange(1, 3).Draw(t, "values of the subject")
		if focus == 2 {
			n = max(n, 2)
		}
		for range n {
			subs = append(subs, drawUntilID(t, spell, pool, focus == 3, focus == 1 || focus == 2))
		}
		term, written := eval.Term{"aud": eval.Exact("sts.amazonaws.com")}, eval.None()
		switch rapid.IntRange(0, 2).Draw(t, "the name pinned by") {
		case 0:
			term["repository_owner"] = eval.Exact(spell)
		case 1:
			term["repository"] = drawRepository(t, spell, spell, false)
		default:
			term["repository_owner"], term["repository"] = eval.Exact(spell), drawRepository(t, spell, spell, true)
		}
		named := rule == 1 || slices.ContainsFunc(d.Owners, func(o Declaration) bool { return o.Name == spell })
		if set, ok := term["repository"]; named && (!ok || eval.ShapeOf(set).Kind != eval.ShapeGlob) && (rapid.IntRange(0, 3).Draw(t, "a value of another repository") == 0 || focus == 5) {
			subs = append(subs, memberBeside(t, spell, pool, len(pool) > 1 || elsewhereIDs[pool[0]] || slices.ContainsFunc(subs, func(m idMember) bool { return m.wildcard != 0 })))
		}
		sub := eval.None()
		for _, m := range subs {
			sub, written = sub.Join(m.set), written.Join(writtenOut(m))
		}
		term["sub"] = sub
		near, some := append(idsNear(ids), "7777777", "77777777"), false
		for _, m := range membersOf(sub, subs) {
			admits := false
			for _, repo := range repositoriesOf(term) {
				if set, ok := term["repository"]; ok && eval.Decide(set, spell+"/"+repo) == eval.Outside {
					continue
				}
				for _, id := range near {
					if censusAdmits(m.set, spell, id, repo) {
						if !declared[id] {
							return
						}
						admits = true
					}
				}
			}
			if some = some || admits; !admits && !m.beside {
				return
			}
		}
		if !some {
			return
		}
		p := Classify(grantOf(githubIssuer, term), facts, d.Owners)
		outTerm := maps.Clone(term)
		outTerm["sub"] = written
		out := Classify(grantOf(githubIssuer, outTerm), facts, d.Owners)
		if !slices.Equal(p.Places, []Place{Yours}) || p.State != out.State {
			t.Fatalf("%v declared [%s], names %s: every value of the subject admits only tokens of ids declared, and the grant is placed %s %s; written out, %v is placed %s %s", term, strings.Join(lines, " "), caseRules[rule], p, p.State, written, out, out.State)
		}
		held++
		members := membersOf(sub, subs)
		if slices.ContainsFunc(members, func(m idMember) bool { return m.wildcard == '?' }) {
			wild++
		}
		if !slices.ContainsFunc(d.Owners, func(o Declaration) bool {
			return o.ID != "" && strings.EqualFold(o.Name, name) && slices.ContainsFunc(members, func(m idMember) bool {
				return slices.ContainsFunc(repositoriesOf(term), func(repo string) bool { return censusAdmits(m.set, spell, o.ID, repo) })
			})
		}) {
			elsewhere++
		}
		if len(members) > 1 {
			union++
		}
		if _, ok := term["repository_owner"]; ok {
			owner++
		}
		if _, ok := term["repository"]; ok {
			repository++
		}
		if slices.ContainsFunc(members, func(m idMember) bool { return m.beside }) {
			beside++
		}
	})
	for what, n := range map[string]int{"held at all": held, "with a ? in the lead": wild, "with the id held by no declaration of the name": elsewhere, "with a subject of more than one value": union, "beside repository_owner": owner, "beside a repository's name": repository, "beside a value of another repository or ending at the id": beside} {
		if n == 0 {
			t.Fatalf("no draw admitted only ids declared %s; the law was examined too little", what)
		}
	}
	t.Logf("held=%d; a ? in the lead=%d, the id held elsewhere=%d, several values=%d, beside repository_owner=%d, beside a repository=%d, beside a value of another repository=%d", held, wild, elsewhere, union, owner, repository, beside)
}

// TestALiteralSubWithAStarIsNoNamePin keeps, as a fixed case, the draw that
// TestRemovingAConditionNeverMovesAGrantInward failed on only at
// -rapid.checks=1000 and above: a sub of repo:beta/* under StringEquals,
// which takes the * literally and so admits no token and pins no name,
// beside a condition on the owner's id, with beta declared by name and id
// among the declarations any statement is drawn with. It is not the
// exception, and removing either condition moves no grant inward.
func TestALiteralSubWithAStarIsNoNamePin(t *testing.T) {
	s := policyStatement{sid: "S1", effect: "Allow", principal: policyPrincipals[0], action: policyActions[0], conditions: []policyCondition{
		{"StringEquals", githubKey + "sub", []string{"repo:beta/*"}},
		{"StringEquals", githubKey + "repository_owner_id", []string{"repo:acme/*"}},
	}}
	read := ReadDeclarations(strings.Join([]string{
		"github:acme", "github:@123456", "github:beta@654321", "github:ACME",
		"aws:111122223333", "aws:o-a1b2c3d4e5", "saml:" + string(samlVendor),
		"issuer:https://oidc.example.com/tenant-1",
		"issuer:" + string(cognitoIssuer), "issuer:" + string(googleIssuer), "issuer:" + string(facebookIssuer), "issuer:https://ci.example.com",
	}, "\n"))
	if read.Overrun != nil || len(read.Refused) != 0 {
		t.Fatalf("the declarations were refused: %+v %v", read.Overrun, read.Refused)
	}
	declared := read.Owners
	fullGrants, full := placeAll(t, renderPolicy(t, []policyStatement{s}), declared)
	for i := range s.conditions {
		reduced := s
		reduced.conditions = slices.Concat(s.conditions[:i], s.conditions[i+1:])
		if kind, _ := besideName(s, i, fullGrants, declared); kind != notBeside {
			t.Fatalf("removing %+v from %+v was taken for the exception, as one that %s", s.conditions[i], s.conditions, idBesideNames[kind])
		}
		lessGrants, less := placeAll(t, renderPolicy(t, []policyStatement{reduced}), declared)
		if _, ok := pairOutward(fullGrants, lessGrants, full, less); !ok {
			t.Fatalf("removing %+v from %+v declared [%s] moved a grant inward, or out of its issuer:\nbefore %v\nafter  %v", s.conditions[i], s.conditions, declarationsText(declared), full, less)
		}
	}
}

// TestRemovingARepositoryBesideAValueOfAnotherMovesNothingInward keeps, as
// a fixed case, the shape genBesideRepository draws: through AWS's
// conditions, the repository acme/infra and repository_owner acme beside a
// subject of repo:acme@123456/infra:* and repo:acme@??????/app:*, with
// github:acme@123456 declared, is yours, exact, as it is with the
// repository removed; no token of infra carries the second value. Removing
// any condition moves no grant inward.
func TestRemovingARepositoryBesideAValueOfAnotherMovesNothingInward(t *testing.T) {
	s := policyStatement{sid: "S1", effect: "Allow", principal: policyPrincipals[0], action: policyActions[0], conditions: []policyCondition{
		{"StringEquals", githubKey + "aud", []string{"sts.amazonaws.com"}},
		{"StringEquals", githubKey + "repository", []string{"acme/infra"}},
		{"StringEquals", githubKey + "repository_owner", []string{"acme"}},
		{"StringLike", githubKey + "sub", []string{"repo:acme@123456/infra:*", "repo:acme@??????/app:*"}},
	}}
	declared := declare(t, "github:acme@123456")
	fullGrants, full := placeAll(t, renderPolicy(t, []policyStatement{s}), declared)
	if len(full) != 1 || !slices.Equal(full[0].Places, []Place{Yours}) || full[0].State != StateExact {
		t.Fatalf("%+v declared [github:acme@123456]: placed %v, want yours, exact", s.conditions, full)
	}
	for i := range s.conditions {
		reduced := s
		reduced.conditions = slices.Concat(s.conditions[:i], s.conditions[i+1:])
		lessGrants, less := placeAll(t, renderPolicy(t, []policyStatement{reduced}), declared)
		if _, ok := pairOutward(fullGrants, lessGrants, full, less); !ok {
			t.Errorf("removing %+v from %+v declared [github:acme@123456] moved a grant inward, or out of its issuer:\nbefore %v\nafter  %v", s.conditions[i], s.conditions, full, less)
		}
	}
}

// TestAnIDBesideANamePinHoldingADeadValueIsTheException keeps, as fixed
// cases, the draw TestRemovingAConditionNeverMovesAGrantInward failed on
// only at -rapid.checks=1000, at seeds 2485101501788240296 and
// 3139702985433412662: a sub under StringEquals of repo:acme/*, which takes
// the * literally and so admits no token, and of beta's repository, beside
// a condition on the owner's id of repo:acme/*, which no owner's id is,
// with beta declared by name and id, and an owner declared by its id alone,
// among the declarations any statement is drawn with. The classifier reads
// the sub without its dead value, as pinning beta, so removing the id
// condition is the exception, and the condition contradicts beta's
// declared id; it is kept too without the dead value. The id condition,
// read exactly, holds out the id declared alone, so nothing beside it
// leaves the outsider unknown: an outsider, exact, with it, and yours,
// exact, without it.
func TestAnIDBesideANamePinHoldingADeadValueIsTheException(t *testing.T) {
	read := ReadDeclarations(strings.Join([]string{
		"github:acme", "github:@123456", "github:beta@654321", "github:ACME",
		"aws:111122223333", "aws:o-a1b2c3d4e5", "saml:" + string(samlVendor),
		"issuer:https://oidc.example.com/tenant-1",
		"issuer:" + string(cognitoIssuer), "issuer:" + string(googleIssuer), "issuer:" + string(facebookIssuer), "issuer:https://ci.example.com",
	}, "\n"))
	if read.Overrun != nil || len(read.Refused) != 0 {
		t.Fatalf("the declarations were refused: %+v %v", read.Overrun, read.Refused)
	}
	declared := read.Owners
	ownerID := policyCondition{"StringEquals", githubKey + "repository_owner_id", []string{"repo:acme/*"}}
	for _, sub := range [][]string{
		{"repo:acme/*", "repo:beta/infra:ref:refs/heads/main"},
		{"repo:beta/infra:ref:refs/heads/main"},
	} {
		s := policyStatement{sid: "S0", effect: "Allow", principal: policyPrincipals[0], action: policyActions[0], conditions: []policyCondition{
			{"StringEquals", githubKey + "sub", sub}, ownerID,
		}}
		reduced := s
		reduced.conditions = s.conditions[:1]
		fullGrants, full := placeAll(t, renderPolicy(t, []policyStatement{s}), declared)
		_, less := placeAll(t, renderPolicy(t, []policyStatement{reduced}), declared)
		if kind, doubt := besideName(s, 1, fullGrants, declared); kind != idContradicts || doubt {
			t.Errorf("removing %+v from %+v was taken as one that %s, doubt %v; want one that %s, with no doubt beside it", ownerID, s.conditions, idBesideNames[kind], doubt, idBesideNames[idContradicts])
		}
		if len(full) != 1 || len(less) != 1 {
			t.Fatalf("%+v placed %v, and %v without the id condition; want one grant each", s.conditions, full, less)
		}
		with, without := full[0], less[0]
		if !slices.Equal(with.Places, []Place{Outsider}) || with.State != StateExact || !slices.Equal(without.Places, []Place{Yours}) || without.State != StateExact {
			t.Errorf("%+v declared [%s]: placed %s, and %s without the id condition; want an outsider, exact, and then yours, exact", s.conditions, declarationsText(declared), with, without)
		}
	}
}

// TestANamePinTheConditionsOnTheSubjectMakeAsTheyMeetIsTheException keeps,
// as a fixed case, the draw TestRemovingAConditionNeverMovesAGrantInward
// failed on at -rapid.checks=1000, seed 2485101501788240296, once a sub's
// dead values were dropped: a sub under StringEquals of sts.amazonaws.com
// and of beta's repository, and one under StringLike of repo:beta*, neither
// of which pins a name alone, beside a condition on the owner's id of 123*
// under StringEquals, which takes the * literally. The parser meets the two
// into beta's repository, which pins beta, so removing the id condition is
// the exception: it contradicts beta's declared id, beside a condition on
// the subject that does not pin the name alone, which may leave the
// outsider unknown. Without it the place is yours, exact.
func TestANamePinTheConditionsOnTheSubjectMakeAsTheyMeetIsTheException(t *testing.T) {
	declared := ReadDeclarations("github:@123456\ngithub:beta@654321").Owners
	s := policyStatement{sid: "S0", effect: "Allow", principal: policyPrincipals[0], action: policyActions[0], conditions: []policyCondition{
		{"StringEquals", githubKey + "sub", []string{"sts.amazonaws.com", "repo:beta/infra:ref:refs/heads/main"}},
		{"StringEquals", githubKey + "repository_owner_id", []string{"123*"}},
		{"StringLike", githubKey + "sub", []string{"repo:beta*"}},
	}}
	reduced := s
	reduced.conditions = slices.Concat(s.conditions[:1], s.conditions[2:])
	fullGrants, full := placeAll(t, renderPolicy(t, []policyStatement{s}), declared)
	_, less := placeAll(t, renderPolicy(t, []policyStatement{reduced}), declared)
	if kind, doubt := besideName(s, 1, fullGrants, declared); kind != idContradicts || !doubt {
		t.Errorf("removing %+v from %+v was taken as one that %s, doubt %v; want one that %s, with doubt beside it", s.conditions[1], s.conditions, idBesideNames[kind], doubt, idBesideNames[idContradicts])
	}
	if len(full) != 1 || len(less) != 1 || !slices.Equal(full[0].Places, []Place{Outsider}) || !slices.Equal(less[0].Places, []Place{Yours}) || less[0].State != StateExact {
		t.Errorf("%+v declared [%s]: placed %v, and %v without the id condition; want an outsider, and then yours, exact", s.conditions, declarationsText(declared), full, less)
	}
}

// placementsOf renders every placement of a document, sorted, so that two
// documents holding the same statements in another order compare equal.
func placementsOf(t failer, raw []byte, declared []Declaration) []string {
	grants, placements := placeAll(t, raw, declared)
	out := make([]string, len(placements))
	for i, p := range placements {
		out[i] = string(grants[i].Issuer) + " " + grants[i].Admits.String() + " " + p.String()
	}
	slices.Sort(out)
	return out
}

// TestStatementOrderNeverMovesAGrant: shuffling the statements of a policy
// places every grant where it was: the parser's order independence, one
// layer up, where a placement that returned from inside the statement loop
// would fail it.
func TestStatementOrderNeverMovesAGrant(t *testing.T) {
	shuffled, multi := 0, 0
	enoughExamples(t, func(t *rapid.T) {
		statements := rapid.SliceOfN(rapid.Custom(genPolicyStatement), 2, 5).Draw(t, "statements")
		identity := make([]int, len(statements))
		for i := range identity {
			identity[i] = i
		}
		perm := rapid.Permutation(identity).Draw(t, "permutation")
		reordered := make([]policyStatement, len(statements))
		for i, p := range perm {
			reordered[i] = statements[p]
		}
		if !slices.Equal(perm, identity) {
			shuffled++
		}
		declared := genAnyDeclared(t)
		a := placementsOf(t, renderPolicy(t, statements), declared)
		b := placementsOf(t, renderPolicy(t, reordered), declared)
		if len(a) > 1 {
			multi++
		}
		if !slices.Equal(a, b) {
			t.Fatalf("statement order moved a grant:\n%v\n%v", a, b)
		}
	})
	if shuffled == 0 || multi == 0 {
		t.Fatalf("shuffled=%d multi=%d; every count must be positive", shuffled, multi)
	}
	t.Logf("shuffled=%d multi=%d", shuffled, multi)
}

// TestOwnerOrderNeverMovesAGrant: the order owners are declared in changes
// neither the owners read nor any placement, because declaring acme then
// beta and declaring beta then acme ask one question.
func TestOwnerOrderNeverMovesAGrant(t *testing.T) {
	permuted, declaredSome := 0, 0
	enoughExamples(t, func(t *rapid.T) {
		d := genAnyGrant(t)
		lines := rapid.SliceOfN(rapid.SampledFrom([]string{
			"github:acme", "github:@123456", "github:beta@654321", "github:acme@123456", "aws:111122223333",
			"aws:o-a1b2c3d4e5", "saml:" + string(samlVendor), "issuer:https://oidc.example.com/tenant-1", "gitlab:x", "nonsense",
		}), 0, 6).Draw(t, "lines")
		order := make([]int, len(lines))
		for i := range order {
			order[i] = i
		}
		perm := rapid.Permutation(order).Draw(t, "permutation")
		reordered := make([]string, len(lines))
		for i, p := range perm {
			reordered[i] = lines[p]
		}
		if !slices.Equal(perm, order) {
			permuted++
		}
		a, b := ReadDeclarations(strings.Join(lines, "\n")), ReadDeclarations(strings.Join(reordered, "\n"))
		if a.Overrun != nil || b.Overrun != nil {
			t.Fatalf("%+v %+v", a.Overrun, b.Overrun)
		}
		if !slices.Equal(a.Owners, b.Owners) {
			t.Fatalf("declaration order changed the owners read: %v and %v", texts(a.Owners), texts(b.Owners))
		}
		reversed := slices.Clone(a.Owners)
		slices.Reverse(reversed)
		pa, pb, pr := Classify(d.grant, d.facts, a.Owners), Classify(d.grant, d.facts, b.Owners), Classify(d.grant, d.facts, reversed)
		if pa.String() != pb.String() || pa.String() != pr.String() {
			t.Fatalf("declaration order moved a grant: %s, %s, %s", pa, pb, pr)
		}
		if slices.ContainsFunc(pa.Owners, func(o Owner) bool { return o.Declared }) {
			declaredSome++
		}
	})
	if permuted == 0 || declaredSome == 0 {
		t.Fatalf("permuted=%d declaredSome=%d; every count must be positive", permuted, declaredSome)
	}
	t.Logf("permuted=%d declaredSome=%d", permuted, declaredSome)
}

// declaredCounterpart is where declaring can move a place, and the only
// places it can move: a named outsider to yours, and a SAML provider's
// sign-ins to your people. Nothing moves out of anyone, off the platform,
// outward, or out of the rings.
func declaredCounterpart(p Place) Place {
	switch p {
	case Outsider:
		return Yours
	case SAML:
		return People
	}
	return p
}

// TestDeclaringOnlyMovesInward: declaring owners, from none and then more,
// moves a named outsider to yours and a SAML provider to your people, and
// does nothing else. The run counts the times a grant at anyone met its own
// issuer's URL newly declared, since nothing moves out of anyone and a run
// that never declared one proves nothing of it.
func TestDeclaringOnlyMovesInward(t *testing.T) {
	compared, moved, ownIssuer := 0, 0, 0
	enoughExamples(t, func(t *rapid.T) {
		d := genAnyGrant(t)
		fewer := genAnyDeclared(t)
		more := slices.Concat(fewer, genAnyDeclared(t))
		for _, step := range [][2][]Declaration{{nil, fewer}, {fewer, more}} {
			before := Classify(d.grant, d.facts, step[0])
			after := Classify(d.grant, d.facts, step[1])
			compared++
			if ringOf(before) == Anyone && !declaresIssuer(step[0], d.grant.Issuer) && declaresIssuer(step[1], d.grant.Issuer) {
				ownIssuer++
			}
			if before.Outcome != after.Outcome || len(before.Places) != len(after.Places) {
				t.Fatalf("declaring more moved %s to %s", before, after)
			}
			for i, place := range before.Places {
				if after.Places[i] != place && after.Places[i] != declaredCounterpart(place) {
					t.Fatalf("declaring more moved %s to %s", before, after)
				}
				if after.Places[i] != place {
					moved++
				}
			}
			// Each alternative is held to the same law, and an owner declared
			// stays declared, wherever its alternative now lies.
			for i, pop := range before.Populations {
				now := after.Populations[i]
				if now.Place != pop.Place && now.Place != declaredCounterpart(pop.Place) {
					t.Fatalf("declaring more moved alternative %s to %s", pop, now)
				}
				for _, o := range pop.Owners {
					if o.Declared && !slices.ContainsFunc(now.Owners, func(a Owner) bool { return a.Declared && a.Value == o.Value && a.Scope == o.Scope }) {
						t.Fatalf("declaring more undeclared %s: %s to %s", o, pop, now)
					}
				}
			}
		}
	})
	if compared == 0 || moved == 0 || ownIssuer == 0 {
		t.Fatalf("compared=%d moved=%d ownIssuer=%d; every count must be positive", compared, moved, ownIssuer)
	}
	t.Logf("compared=%d moved=%d ownIssuer=%d", compared, moved, ownIssuer)
}

// declaresIssuer reports whether one of the declarations is issuer's own
// URL.
func declaresIssuer(declared []Declaration, issuer trust.IssuerRef) bool {
	return slices.ContainsFunc(declared, func(d Declaration) bool { return d.Namespace == NamespaceIssuer && d.Value == string(issuer) })
}

// crossProviderGrants parses every provider's document of every conformance
// case, once.
func crossProviderGrants(t *testing.T) map[string]map[trust.Provider]trust.Grant {
	const grantsDir = "../../testdata/grants"
	parsers := map[trust.Provider]func([]byte) ([]trust.Grant, error){
		trust.AWS: func(raw []byte) ([]trust.Grant, error) {
			d, err := aws.ParseTrustPolicy(raw)
			if err != nil {
				return nil, err
			}
			return d.Grants(role, vocabulary), nil
		},
		trust.Azure: func(raw []byte) ([]trust.Grant, error) {
			c, err := azure.ParseFederatedCredential(raw)
			if err != nil {
				return nil, err
			}
			return c.Grants(trust.TargetRef{Kind: "application"}), nil
		},
		trust.GCP: func(raw []byte) ([]trust.Grant, error) {
			p, err := gcp.ParseProvider(raw)
			if err != nil {
				return nil, err
			}
			return p.Grants(trust.TargetRef{Kind: "workload-identity-pool-provider"}), nil
		},
	}
	out := map[string]map[trust.Provider]trust.Grant{}
	for _, c := range trust.Cases() {
		out[c.Name] = map[trust.Provider]trust.Grant{}
		for _, p := range trust.Providers {
			if _, no := c.Inexpressible[p]; no {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(grantsDir, c.Name, string(p)+".json"))
			if err != nil {
				t.Fatalf("%v", err)
			}
			grants, err := parsers[p](raw)
			if err != nil || len(grants) != 1 {
				t.Fatalf("%s/%s: %d grants, %v", c.Name, p, len(grants), err)
			}
			out[c.Name][p] = grants[0]
		}
	}
	return out
}

// TestRingsAreProviderNeutral: every conformance triple in trust.Cases()
// lands in one ring whichever cloud's dialect states it, and whatever the
// user declared. The one provider that can say more than the others for
// a case, and whose parse therefore widens, lands no nearer than they do.
func TestRingsAreProviderNeutral(t *testing.T) {
	grants := crossProviderGrants(t)
	compared, pinned := 0, 0
	enoughExamples(t, func(t *rapid.T) {
		declared := genDeclared(t)
		for _, c := range trust.Cases() {
			places := map[trust.Provider]Placement{}
			for p, g := range grants[c.Name] {
				places[p] = Classify(g, githubFacts(), declared)
			}
			for p, placement := range places {
				for q, other := range places {
					if p == q {
						continue
					}
					compared++
					switch {
					case p == c.Expressive:
						if ringOf(placement) > ringOf(other) {
							t.Fatalf("%s: %s, which widens, placed %s nearer than %s's %s", c.Name, p, placement, q, other)
						}
					case q != c.Expressive && !slices.Equal(placement.Places, other.Places):
						t.Fatalf("%s: %s placed %s, %s placed %s", c.Name, p, placement, q, other)
					}
				}
				if r := ringOf(placement); r == Outsider || r == Yours {
					pinned++
				}
			}
		}
	})
	if compared == 0 || pinned == 0 {
		t.Fatalf("compared=%d pinned=%d; both must be positive", compared, pinned)
	}
	t.Logf("compared=%d pinned=%d", compared, pinned)
}

// TestAWildcardInARepositorysPlaceAdmitsNobody: under StringEquals AWS
// compares a value as written, and a * or a ? where each subject form that
// reads the value puts a repository's name is a character no repository's
// name holds, so no token GitHub mints carries the value and the grant
// admits nobody. The same text under StringLike is a pattern, which some
// token matches, and is never placed so.
func TestAWildcardInARepositorysPlaceAdmitsNobody(t *testing.T) {
	ownerChars := []rune("abcxyz019-")
	repositoryChars := []rune("abcxyz019.-_")
	immutable, tailed := 0, 0
	enoughExamples(t, func(t *rapid.T) {
		owner := string(rapid.SliceOfN(rapid.SampledFrom(ownerChars), 1, 8).Draw(t, "owner"))
		lead := "repo:" + owner + "/"
		if rapid.Bool().Draw(t, "immutable") {
			lead = "repo:" + owner + "@" + strconv.Itoa(rapid.IntRange(1, 999999).Draw(t, "id")) + "/"
			immutable++
		}
		head := string(rapid.SliceOfN(rapid.SampledFrom(repositoryChars), 0, 6).Draw(t, "head"))
		wildcard := rapid.SampledFrom([]string{"*", "?"}).Draw(t, "wildcard")
		tail := rapid.SampledFrom([]string{"", "x", "*", ":ref:refs/heads/main", "@456789:ref:refs/heads/main", ":environment:prod"}).Draw(t, "tail")
		if tail != "" {
			tailed++
		}
		sub := lead + head + wildcard + tail
		for _, operator := range []string{"StringEquals", "StringLike"} {
			raw, err := json.Marshal(map[string]any{
				"Version": "2012-10-17",
				"Statement": []any{map[string]any{
					"Effect":    "Allow",
					"Principal": map[string]any{"Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},
					"Action":    "sts:AssumeRoleWithWebIdentity",
					"Condition": map[string]any{operator: map[string]any{
						"token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
						"token.actions.githubusercontent.com:sub": sub,
					}},
				}},
			})
			if err != nil {
				t.Fatal(err)
			}
			_, placements := placeAll(t, raw, nil)
			if len(placements) != 1 {
				t.Fatalf("%s %q: %d grants, want 1", operator, sub, len(placements))
			}
			if got := placements[0].Outcome == Nobody; got != (operator == "StringEquals") {
				t.Fatalf("%s %q: placed %+v; nobody %v, want %v", operator, sub, placements[0], got, !got)
			}
		}
	})
	if immutable == 0 || tailed == 0 {
		t.Fatalf("immutable=%d tailed=%d; every count must be positive", immutable, tailed)
	}
	t.Logf("immutable=%d tailed=%d", immutable, tailed)
}

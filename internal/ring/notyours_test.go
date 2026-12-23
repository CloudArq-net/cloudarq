package ring

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// said reads a declaration the test states, failing on any refusal, as
// declare does, with the owners the user answered are not theirs beside
// those declared, as Classify takes them.
func said(t testing.TB, text string) []Declaration {
	t.Helper()
	d := ReadDeclarations(text)
	if d.Overrun != nil || len(d.Refused) != 0 {
		t.Fatalf("declaration %q: %+v %v", text, d.Overrun, d.Refused)
	}
	return slices.Concat(d.Owners, d.NotYours)
}

// TestANoIsReadAsTheOwnerItIsAbout: a line of not: and a declaration
// answers that the owner it declares is not the user's. It is read as that
// declaration is, normalised, sorted and deduplicated, apart from the
// owners declared, and written back as not: and the owner's one form;
// what the declaration after not: would be refused for refuses the line.
func TestANoIsReadAsTheOwnerItIsAbout(t *testing.T) {
	cases := []struct {
		name          string
		text          string
		owners, nos   []string
		refusedReason []Reason
	}{
		{"an account", "not:aws:111122223333", nil, []string{"not:aws:111122223333"}, nil},
		{"not in any case, and around spaces", "  NOT:AWS:111122223333\t", nil, []string{"not:aws:111122223333"}, nil},
		{"an issuer, normalised", "not:issuer:HTTPS://OIDC.example.com/", nil, []string{"not:issuer:https://oidc.example.com"}, nil},
		{"a name keeps its case", "not:github:Acme", nil, []string{"not:github:Acme"}, nil},
		{"deduplicated and sorted", "not:aws:222233334444\nnot:aws:111122223333\nNot:aws:222233334444", nil, []string{"not:aws:111122223333", "not:aws:222233334444"}, nil},
		{"beside an Organization declared", "aws:o-a1b2c3d4e5\nnot:aws:111122223333", []string{"aws:o-a1b2c3d4e5"}, []string{"not:aws:111122223333"}, nil},
		{"not alone", "not:", nil, nil, []Reason{NoNamespace}},
		{"a No of an owner whose claims are not read", "not:gitlab:acme", nil, nil, []Reason{ClaimsNotRead}},
		{"not twice", "not:not:aws:111122223333", nil, nil, []Reason{UnknownNamespace}},
		{"not without its colon", "notaws:111122223333", nil, nil, []Reason{UnknownNamespace}},
		{"a No of an account one digit short", "not:aws:11112222333", nil, nil, []Reason{NotAnAWSID}},
		{"a yes and a No of one owner", "aws:111122223333\ngithub:acme\nnot:aws:111122223333", []string{"github:acme"}, nil, []Reason{AnsweredBoth, AnsweredBoth}},
		{"spelled apart", "AWS:111122223333\nnot:aws:111122223333\nnot:AWS:111122223333", nil, nil, []Reason{AnsweredBoth, AnsweredBoth, AnsweredBoth}},
		// a name and an id may be one owner, and so may names that differ
		// in letter case alone, which the census may not say are two
		{"a name and an id that may be one owner", "github:acme\nnot:github:@123456", nil, nil, []Reason{AnsweredBoth, AnsweredBoth}},
		{"names that differ in case alone", "github:acme\nnot:github:Acme", nil, nil, []Reason{AnsweredBoth, AnsweredBoth}},
		{"two ids are two owners", "github:@123456\nnot:github:@654321", []string{"github:@123456"}, []string{"not:github:@654321"}, nil},
		{"an Organization and an account are two owners", "not:aws:o-a1b2c3d4e5\naws:111122223333", []string{"aws:111122223333"}, []string{"not:aws:o-a1b2c3d4e5"}, nil},
		{"a refused yes answers nothing", "aws:11112222333\nnot:aws:11112222333", nil, nil, []Reason{NotAnAWSID, NotAnAWSID}},
	}
	for _, c := range cases {
		got := ReadDeclarations(c.text)
		var reasons []Reason
		for _, r := range got.Refused {
			reasons = append(reasons, r.Reason)
		}
		if !slices.Equal(texts(got.Owners), c.owners) || !slices.Equal(texts(got.NotYours), c.nos) || !slices.Equal(reasons, c.refusedReason) {
			t.Errorf("%s: ReadDeclarations(%q) declares %q, answers no to %q and refuses for %v; want %q, %q and %v", c.name, c.text, texts(got.Owners), texts(got.NotYours), reasons, c.owners, c.nos, c.refusedReason)
		}
		for _, no := range got.NotYours {
			if !no.NotYours || no.Yes().NotYours || "not:"+no.Yes().String() != no.String() {
				t.Errorf("%s: the No %+v is not the declaration of its owner after not:", c.name, no)
			}
		}
	}
}

// TestANoAboutAnOwnerRecognisedIsRefused: beside the owners a caller
// recognises as the user's, a No about one of them is refused alone, and
// the recognition, which is no line, stands: a No is about another owner.
// A membership recognises nobody, and a No about the Organization of the
// account recognised is about another owner, which may hold accounts that
// are the user's.
func TestANoAboutAnOwnerRecognisedIsRefused(t *testing.T) {
	const provider = "arn:aws:iam::111122223333:saml-provider/AWSSSO_0123456789abcdef_DO_NOT_DELETE"
	member, _ := HeldMember("444455556666", "o-a1b2c3d4e5")
	recognised := append(said(t, "aws:111122223333\nsaml:"+provider), member)
	for _, c := range []struct {
		name, text    string
		owners, nos   []string
		refusedReason []string
	}{
		{"the account recognised", "not:aws:111122223333\nnot:aws:999988887777", nil, []string{"not:aws:999988887777"}, []string{"recognised-as-yours"}},
		{"the provider recognised", "NOT:saml:" + provider, nil, nil, []string{"recognised-as-yours"}},
		{"declared and answered no", "aws:111122223333\nnot:aws:111122223333", []string{"aws:111122223333"}, nil, []string{"recognised-as-yours"}},
		{"an account a membership holds", "not:aws:444455556666", nil, []string{"not:aws:444455556666"}, nil},
		{"the Organization of the account", "not:aws:o-a1b2c3d4e5", nil, []string{"not:aws:o-a1b2c3d4e5"}, nil},
		{"declared alone", "aws:111122223333", []string{"aws:111122223333"}, nil, nil},
	} {
		got := ReadDeclarations(c.text, recognised...)
		var reasons []string
		for _, r := range got.Refused {
			reasons = append(reasons, r.Reason.String())
		}
		if !slices.Equal(texts(got.Owners), c.owners) || !slices.Equal(texts(got.NotYours), c.nos) || !slices.Equal(reasons, c.refusedReason) {
			t.Errorf("%s: ReadDeclarations(%q) beside %q declares %q, answers no to %q and refuses for %v; want %q, %q and %v", c.name, c.text, texts(recognised), texts(got.Owners), texts(got.NotYours), reasons, c.owners, c.nos, c.refusedReason)
		}
	}
}

// TestANoDeclaresNothing: a No names no owner as the user's, as a
// membership does not, so nothing a declaration is asked of moves for it.
func TestANoDeclaresNothing(t *testing.T) {
	no := said(t, "not:aws:111122223333")[0]
	if account := awsTenant(ScopeAccount, "111122223333"); no.Names(account, Facts{}) || !no.Yes().Names(account, Facts{}) {
		t.Errorf("the No names %v as the user's, or its owner's declaration does not", account)
	}
}

// vendorTrust trusts the account 444455556666, of a vendor, by its root.
const vendorTrust = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::444455556666:root"},"Action":"sts:AssumeRole"}]}`

// TestAnAccountAnsweredNoIsAnotherCompanys: an account pinned beside an
// Organization declared may be one of its members, so it is a named
// outsider not known; answered no, it is a named outsider exactly, the
// owner marked as answered, whatever the Organization declared or a
// membership read would make of it. A No about the Organization does not
// answer for the accounts it holds: one that is not the user's may hold
// accounts that are.
func TestAnAccountAnsweredNoIsAnotherCompanys(t *testing.T) {
	vendor := awsTenant(ScopeAccount, "444455556666")
	answered := vendor
	answered.NotYours = true
	held := awsTenant(ScopeAccount, "111122223333")
	held.Organisation = "o-exampleorgid"
	heldAnswered := held
	heldAnswered.NotYours = true
	for _, c := range []struct {
		name, policy string
		declared     []Declaration
		want         string
	}{
		{"the Organization declared", vendorTrust, said(t, "aws:o-a1b2c3d4e5"), "outsider unknown [" + vendor.String() + "]"},
		{"answered no beside it", vendorTrust, said(t, "aws:o-a1b2c3d4e5\nnot:aws:444455556666"), "outsider exact [" + answered.String() + "]"},
		{"answered no alone", vendorTrust, said(t, "not:aws:444455556666"), "outsider exact [" + answered.String() + "]"},
		{"declared and answered no, in that order", vendorTrust, append(said(t, "aws:o-a1b2c3d4e5\nnot:aws:444455556666"), said(t, "aws:444455556666")...), "outsider exact [" + answered.String() + "]"},
		{"a member of the Organization declared", heldPolicies[0], append(said(t, "aws:o-exampleorgid"), heldMember(t, "111122223333", "o-exampleorgid")), "yours exact [" + declaredAs(held).String() + "]"},
		{"a member answered no", heldPolicies[0], append(said(t, "aws:o-exampleorgid\nnot:aws:111122223333"), heldMember(t, "111122223333", "o-exampleorgid")), "outsider exact [" + heldAnswered.String() + "]"},
		{"its Organization answered no", heldPolicies[0], append(said(t, "not:aws:o-exampleorgid"), heldMember(t, "111122223333", "o-exampleorgid")), "outsider exact [" + held.String() + "]"},
	} {
		if got := pinnedIn(t, c.policy, c.declared); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
	if answered.String() != vendor.String()+" not yours" {
		t.Errorf("an owner answered no is written %q", answered.String())
	}
}

// TestAnOrganizationAnsweredNoIsAnotherCompanys: a population pinned to an
// Organization answered no is a named outsider exactly.
func TestAnOrganizationAnsweredNoIsAnotherCompanys(t *testing.T) {
	policy := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-a1b2c3d4e5"}}}]}`
	organisation := awsTenant(ScopeOrganisation, "o-a1b2c3d4e5")
	organisation.NotYours = true
	if got, want := pinnedIn(t, policy, said(t, "not:aws:o-a1b2c3d4e5")), "outsider exact ["+organisation.String()+"]"; got != want {
		t.Errorf("%s, want %s", got, want)
	}
}

// TestAPinAnsweredNoSettlesTheAlternative: where a pin holds every
// credential to owners answered no, the alternative is a named outsider
// exactly, though another pin is every owner declared, or a constraint
// left unread may leave it to an owner declared. Where one pins an owner
// answered no beside others, and another pin is declared, whether the
// owner answered gets in rests on how the two meet, which neither says: a
// named outsider, not known. A pin open to every casing holds a credential
// to no owner alone, so an answer about one casing settles nothing of the
// others.
func TestAPinAnsweredNoSettlesTheAlternative(t *testing.T) {
	vendor, other := awsTenant(ScopeAccount, "444455556666"), awsTenant(ScopeAccount, "777788889999")
	organisation := awsTenant(ScopeOrganisation, "o-a1b2c3d4e5")
	vendor.NotYours = true
	pinnedToBoth := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::444455556666:root"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-a1b2c3d4e5"}}}]}`
	listBeside := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:PrincipalAccount":["444455556666","777788889999"],"aws:PrincipalOrgID":"o-a1b2c3d4e5"}}}]}`
	unreadBeside := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::444455556666:root"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:PrincipalOrgID":"${aws:PrincipalTag/org}"}}}]}`
	for _, c := range []struct {
		name, policy, said, want string
	}{
		{"an Organization pin declared", pinnedToBoth, "aws:o-a1b2c3d4e5", "yours exact [" + awsTenant(ScopeAccount, "444455556666").String() + "; " + declaredAs(organisation).String() + "]"},
		{"beside it, the account answered no", pinnedToBoth, "aws:o-a1b2c3d4e5\nnot:aws:444455556666", "outsider exact [" + vendor.String() + "; " + declaredAs(organisation).String() + "]"},
		{"one of a list answered no beside an Organization declared", listBeside, "aws:o-a1b2c3d4e5\nnot:aws:444455556666", "outsider unknown [" + vendor.String() + "; " + other.String() + "; " + declaredAs(organisation).String() + "]"},
		{"a constraint unread beside the Organization declared", unreadBeside, "aws:o-a1b2c3d4e5", "outsider unknown [" + awsTenant(ScopeAccount, "444455556666").String() + "]"},
		{"and the account answered no", unreadBeside, "aws:o-a1b2c3d4e5\nnot:aws:444455556666", "outsider exact [" + vendor.String() + "]"},
	} {
		if got := pinnedIn(t, c.policy, said(t, c.said)); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
	// the unread constraint raises a doubt of the Organization declared,
	// which the answer settles
	for _, c := range []struct {
		said   string
		doubts int
	}{{"aws:o-a1b2c3d4e5", 1}, {"aws:o-a1b2c3d4e5\nnot:aws:444455556666", 0}} {
		if _, p := placeAll(t, []byte(unreadBeside), said(t, c.said)); len(p) != 1 || len(p[0].Populations) != 1 || len(p[0].Populations[0].Doubts) != c.doubts {
			t.Errorf("declared %q: %v, want %d doubts", c.said, p, c.doubts)
		}
	}
}

// TestASAMLProviderAnsweredNoIsAnotherCompanys: a SAML provider declared
// is the user's people; answered no, its sign-ins are another company's,
// a named outsider, the owner marked as answered, as every owner answered
// no moves outward. Neither is exact: who the provider signs in is set in
// its metadata. A No given beside a yes, which ReadDeclarations refuses
// together, still places it with the outsider, as a No beside a yes does
// of an account. Read together, a yes and a No about the provider are no
// answer: both lines are refused, answered-both, and the provider stays on
// the line of SAML sign-ins, unanswered.
func TestASAMLProviderAnsweredNoIsAnotherCompanys(t *testing.T) {
	const provider = "arn:aws:iam::111122223333:saml-provider/Okta"
	policy := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"` + provider + `"},"Action":"sts:AssumeRoleWithSAML","Condition":{"StringEquals":{"SAML:aud":"https://signin.aws.amazon.com/saml"}}}]}`
	both := ReadDeclarations("saml:" + provider + "\nnot:saml:" + provider)
	var reasons []Reason
	for _, r := range both.Refused {
		reasons = append(reasons, r.Reason)
	}
	if len(both.Owners) != 0 || len(both.NotYours) != 0 || !slices.Equal(reasons, []Reason{AnsweredBoth, AnsweredBoth}) {
		t.Errorf("a yes and a No about the provider read as %v and %v, refused for %v; want both lines refused, answered-both", texts(both.Owners), texts(both.NotYours), reasons)
	}
	for _, c := range []struct {
		name               string
		said               []Declaration
		place              Place
		declared, answered bool
	}{
		{"nobody answered", nil, SAML, false, false},
		{"declared", said(t, "saml:"+provider), People, true, false},
		{"answered no", said(t, "not:saml:"+provider), Outsider, false, true},
		{"answered no, then declared apart", append(said(t, "not:saml:"+provider), said(t, "saml:"+provider)...), Outsider, false, true},
		{"both read together", slices.Concat(both.Owners, both.NotYours), SAML, false, false},
	} {
		_, placements := placeAll(t, []byte(policy), c.said)
		if len(placements) != 1 || len(placements[0].Populations) != 1 || len(placements[0].Populations[0].Owners) != 1 {
			t.Fatalf("%s: %v", c.name, placements)
		}
		pop := placements[0].Populations[0]
		if o := pop.Owners[0]; pop.Place != c.place || pop.State != StateUnknown || o.NotYours != c.answered || o.Declared != c.declared {
			t.Errorf("%s: placed %s %s with %s, want %s unknown, declared %v, answered no %v", c.name, pop.Place, pop.State, o, c.place, c.declared, c.answered)
		}
	}
}

// TestANoAboutAnAccountInAnOrganizationDeclaredIsRefused: an Organization
// declared is the user's with every account in it. Where a membership the
// caller holds puts an account in it, as a scan's bundle holds the
// account that manages its Organization, a No about that account
// disagrees with the Organization declared: both lines are refused,
// answered-both, as a yes and a No about one owner are. Without the
// membership, or beside another Organization declared, nothing puts the
// account in the Organization, and the No is read; so is a No about the
// Organization of the account a membership holds, which may be a
// reseller's or a parent company's holding the user's accounts.
func TestANoAboutAnAccountInAnOrganizationDeclaredIsRefused(t *testing.T) {
	member := heldMember(t, "444455556666", "o-a1b2c3d4e5")
	for _, c := range []struct {
		name, text    string
		recognised    []Declaration
		owners, nos   []string
		refusedReason []Reason
	}{
		{"the account a membership holds in the Organization declared", "aws:o-a1b2c3d4e5\ngithub:acme\nnot:aws:444455556666", []Declaration{member}, []string{"github:acme"}, nil, []Reason{AnsweredBoth, AnsweredBoth}},
		{"in either order", "not:aws:444455556666\naws:o-a1b2c3d4e5", []Declaration{member}, nil, nil, []Reason{AnsweredBoth, AnsweredBoth}},
		{"no membership read", "aws:o-a1b2c3d4e5\nnot:aws:444455556666", nil, []string{"aws:o-a1b2c3d4e5"}, []string{"not:aws:444455556666"}, nil},
		{"another Organization declared", "aws:o-zzzzzzzzzz\nnot:aws:444455556666", []Declaration{member}, []string{"aws:o-zzzzzzzzzz"}, []string{"not:aws:444455556666"}, nil},
		{"another account answered no", "aws:o-a1b2c3d4e5\nnot:aws:777788889999", []Declaration{member}, []string{"aws:o-a1b2c3d4e5"}, []string{"not:aws:777788889999"}, nil},
		{"the account answered no alone", "not:aws:444455556666", []Declaration{member}, nil, []string{"not:aws:444455556666"}, nil},
		{"the Organization answered no", "not:aws:o-a1b2c3d4e5", []Declaration{member}, nil, []string{"not:aws:o-a1b2c3d4e5"}, nil},
	} {
		got := ReadDeclarations(c.text, c.recognised...)
		var reasons []Reason
		for _, r := range got.Refused {
			reasons = append(reasons, r.Reason)
		}
		if !slices.Equal(texts(got.Owners), c.owners) || !slices.Equal(texts(got.NotYours), c.nos) || !slices.Equal(reasons, c.refusedReason) {
			t.Errorf("%s: ReadDeclarations(%q) declares %q, answers no to %q and refuses for %v; want %q, %q and %v", c.name, c.text, texts(got.Owners), texts(got.NotYours), reasons, c.owners, c.nos, c.refusedReason)
		}
	}
}

// TestTheMembersJudgeANoBesideAnOrganizationDeclared: a declaration read
// without memberships holds two answers whose agreement is what an AWS
// Organization's members say (Declarations.JudgedByMembers) exactly where
// some membership of an account it names, in an Organization it names,
// would have a line refused as answered-both through that membership: a
// No about an AWS account beside an AWS Organization declared, whichever
// account and in either order, and so where another line refuses one of
// the two as answering its own owner both ways, since the membership then
// refuses the other: the Organization beside a yes about the account too,
// or the No beside a No about the Organization too. A yes and a No that no
// membership refuses are not: an account declared beside its Organization
// answered no, two Nos, an Organization alone, a No alone, a No about
// another namespace's owner, or the two where other lines refuse both.
func TestTheMembersJudgeANoBesideAnOrganizationDeclared(t *testing.T) {
	accounts := []string{"444455556666", "777788889999"}
	organisations := []string{"o-a1b2c3d4e5", "o-zzzzzzzzzz"}
	for _, c := range []struct {
		text   string
		judged bool
	}{
		{"aws:o-a1b2c3d4e5\nnot:aws:444455556666", true},
		{"not:aws:777788889999\ngithub:acme\naws:o-zzzzzzzzzz", true},
		{"aws:o-a1b2c3d4e5\naws:o-zzzzzzzzzz\nnot:aws:444455556666\nnot:aws:777788889999", true},
		{"aws:o-a1b2c3d4e5\nnot:aws:444455556666\naws:444455556666", true},
		{"not:aws:o-zzzzzzzzzz\nnot:aws:777788889999\naws:o-zzzzzzzzzz", true},
		{"aws:o-a1b2c3d4e5\nnot:aws:o-a1b2c3d4e5\nnot:aws:444455556666\naws:444455556666", false},
		{"", false},
		{"aws:o-a1b2c3d4e5", false},
		{"not:aws:444455556666", false},
		{"aws:444455556666\nnot:aws:o-a1b2c3d4e5", false},
		{"not:aws:o-a1b2c3d4e5\nnot:aws:444455556666", false},
		{"aws:o-a1b2c3d4e5\nnot:github:acme", false},
		{"github:acme\nnot:aws:444455556666", false},
	} {
		read := ReadDeclarations(c.text)
		if slices.ContainsFunc(read.Refused, func(r Refusal) bool { return r.Reason != AnsweredBoth }) {
			t.Fatalf("%q refuses %v without a membership, a line for another cause than answering its owner both ways", c.text, read.Refused)
		}
		refusedThrough := false
		for _, account := range accounts {
			for _, organisation := range organisations {
				member := heldMember(t, account, organisation)
				if slices.ContainsFunc(ReadDeclarations(c.text, member).Refused, func(r Refusal) bool { return r.Held == member }) {
					refusedThrough = true
				}
			}
		}
		if got := read.JudgedByMembers(); got != c.judged || refusedThrough != c.judged {
			t.Errorf("%q: judged by the members %v, refused through a membership %v; want both %v", c.text, got, refusedThrough, c.judged)
		}
	}
}

// TestTheMembersJudgeExactlyWhereAMembershipRefusesALine: over drawn
// declarations of up to eight lines, each a yes or a No about one of two
// accounts, the account a scan read or one of two Organizations, or a
// line no membership bears on, read beside the account read as a scan
// recognises it, Declarations.JudgedByMembers holds exactly where some
// membership of one of the accounts in one of the Organizations, given
// beside it, refuses a line through it; and it holds at least once.
func TestTheMembersJudgeExactlyWhereAMembershipRefusesALine(t *testing.T) {
	const read = "123456789012"
	accounts := []string{"444455556666", "777788889999", read}
	organisations := []string{"o-a1b2c3d4e5", "o-zzzzzzzzzz"}
	var lines []string
	for _, owner := range slices.Concat(accounts, organisations) {
		lines = append(lines, "aws:"+owner, "not:aws:"+owner)
	}
	lines = append(lines, "github:acme", "not:github:acme", "aws:4444555566", "not:aws:o-a1b2c3d4e5 ", "\tAWS:o-zzzzzzzzzz")
	recognised := ReadDeclarations("aws:" + read).Owners
	judged := 0
	rapid.Check(t, func(t *rapid.T) {
		text := strings.Join(rapid.SliceOfN(rapid.SampledFrom(lines), 0, 8).Draw(t, "lines"), "\n")
		refusedThrough := false
		for _, account := range accounts {
			for _, organisation := range organisations {
				member, ok := HeldMember(account, organisation)
				if !ok {
					t.Fatalf("%s in %s is not held", account, organisation)
				}
				refusedThrough = refusedThrough || slices.ContainsFunc(ReadDeclarations(text, append(slices.Clip(recognised), member)...).Refused, func(r Refusal) bool { return r.Held == member })
			}
		}
		if got := ReadDeclarations(text, recognised...).JudgedByMembers(); got != refusedThrough {
			t.Fatalf("%q: judged by the members %v, refused through a membership %v", text, got, refusedThrough)
		}
		if refusedThrough {
			judged++
		}
	})
	if judged == 0 {
		t.Fatal("no drawn declaration was judged by the members")
	}
}

// TestANoIsReadInTheFormsADeclarationIs: a No takes its owner in the one
// form a declaration takes it, and in no other: an account by its id, not
// an ARN of it, and with no space inside the line; the namespace and not:
// in any case, the owner in its own; a SAML provider in every partition,
// and a provider's name compared exactly, so that a No written in another
// case answers nothing a yes about the provider declares.
func TestANoIsReadInTheFormsADeclarationIs(t *testing.T) {
	const okta = "arn:aws:iam::111122223333:saml-provider/Okta"
	for _, c := range []struct {
		name, text    string
		owners, nos   []string
		refusedReason []Reason
	}{
		{"an account's ARN", "not:aws:arn:aws:iam::444455556666:root", nil, nil, []Reason{NotAnAWSID}},
		{"a space after not:", "not: aws:444455556666", nil, nil, []Reason{UnknownNamespace}},
		{"a space before the id", "not:aws: 444455556666", nil, nil, []Reason{NotAnAWSID}},
		{"a space before the colon", "not :aws:444455556666", nil, nil, []Reason{UnknownNamespace}},
		{"an Organization in capitals", "not:aws:O-A1B2C3D4E5", nil, nil, []Reason{NotAnAWSID}},
		{"a provider in China", "NOT:SAML:arn:aws-cn:iam::111122223333:saml-provider/Okta", nil, []string{"not:saml:arn:aws-cn:iam::111122223333:saml-provider/Okta"}, nil},
		{"a provider in GovCloud", "not:saml:arn:aws-us-gov:iam::111122223333:saml-provider/Okta", nil, []string{"not:saml:arn:aws-us-gov:iam::111122223333:saml-provider/Okta"}, nil},
		{"a provider's ARN in capitals", "not:saml:ARN:AWS:IAM::111122223333:saml-provider/Okta", nil, nil, []Reason{NotASAMLProvider}},
		{"a provider's name in another case", "not:saml:arn:aws:iam::111122223333:saml-provider/okta\nsaml:" + okta, []string{"saml:" + okta}, []string{"not:saml:arn:aws:iam::111122223333:saml-provider/okta"}, nil},
		{"one provider in two partitions", "not:saml:arn:aws-cn:iam::111122223333:saml-provider/Okta\nsaml:" + okta, []string{"saml:" + okta}, []string{"not:saml:arn:aws-cn:iam::111122223333:saml-provider/Okta"}, nil},
	} {
		got := ReadDeclarations(c.text)
		var reasons []Reason
		for _, r := range got.Refused {
			reasons = append(reasons, r.Reason)
		}
		if !slices.Equal(texts(got.Owners), c.owners) || !slices.Equal(texts(got.NotYours), c.nos) || !slices.Equal(reasons, c.refusedReason) {
			t.Errorf("%s: ReadDeclarations(%q) declares %q, answers no to %q and refuses for %v; want %q, %q and %v", c.name, c.text, texts(got.Owners), texts(got.NotYours), reasons, c.owners, c.nos, c.refusedReason)
		}
	}
	// the No in another case answers nothing of the provider the policy
	// names, which stays on the line of SAML sign-ins, unanswered
	policy := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"` + okta + `"},"Action":"sts:AssumeRoleWithSAML"}]}`
	if _, p := placeAll(t, []byte(policy), said(t, "not:saml:arn:aws:iam::111122223333:saml-provider/okta")); len(p) != 1 || len(p[0].Populations) != 1 || p[0].Populations[0].Place != SAML || p[0].Populations[0].Owners[0].NotYours {
		t.Errorf("a No in another case places the provider as %v, want on the line of SAML sign-ins, unanswered", p)
	}
}

// TestANoNeverMovesAWayInInward: over every case of the corpus, a No about
// any owner a grant is placed with, beside what the case declares, moves
// no population inward and drops none: each alternative lands where it
// did or further out, a line beside the rings stays beside them or moves
// into them, and an owner answered no is marked so and moves its
// population off the line of SAML sign-ins, where a provider nobody
// answered sits, into the rings. A No a case's declaration refuses beside
// its yes is skipped: it answers nothing.
func TestANoNeverMovesAWayInInward(t *testing.T) {
	answered := 0
	for _, c := range corpus {
		raw, err := os.ReadFile(filepath.Join(ringsDir, c.name, "aws.json"))
		if err != nil {
			t.Fatal(err)
		}
		d, grants := parse(t, raw)
		for _, g := range grants {
			facts := factsOf(t, g, d)
			declared := ReadDeclarations(owners(t, c.name))
			before := Classify(g, facts, slices.Concat(declared.Owners, declared.NotYours))
			for _, o := range before.Owners {
				if o.NotYours || o.Declaration() == "" {
					continue
				}
				text := owners(t, c.name) + "\nnot:" + o.Declaration()
				read := ReadDeclarations(text)
				if len(read.Refused) != 0 {
					continue
				}
				answered++
				after := Classify(g, facts, slices.Concat(read.Owners, read.NotYours))
				if after.Outcome != before.Outcome || len(after.Populations) != len(before.Populations) {
					t.Errorf("%s: answered no about %s, the grant is placed %v, want its populations kept, as %v", c.name, o, after, before)
					continue
				}
				for j, was := range before.Populations {
					now := after.Populations[j]
					inward := now.Term != was.Term || now.Place != was.Place && !furtherOut(was.Place, now.Place)
					held := slices.ContainsFunc(was.Owners, func(w Owner) bool { return w.Declaration() == o.Declaration() })
					unmarked := held && !slices.ContainsFunc(now.Owners, func(w Owner) bool { return w.Declaration() == o.Declaration() && w.NotYours })
					if inward || unmarked || held && now.Place == SAML {
						t.Errorf("%s: answered no about %s, alternative %d lands %s with %v, was %s with %v", c.name, o, was.Term, now.Place, now.Owners, was.Place, was.Owners)
					}
				}
			}
		}
	}
	if answered == 0 {
		t.Fatal("no owner of the corpus was answered no, so nothing was held to the property")
	}
	t.Logf("%d owners answered no", answered)
}

// furtherOut reports whether now is further out than was: a ring nearer
// anyone, or a line beside the rings moved into them.
func furtherOut(was, now Place) bool {
	switch {
	case was.Ring() && now.Ring():
		return now < was
	case !was.Ring():
		return now.Ring()
	}
	return false
}

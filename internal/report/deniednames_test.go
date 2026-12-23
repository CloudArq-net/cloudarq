package report

import (
	"slices"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/ring"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// sparesOnly is a Deny on "*" of every caller but those of the accounts, the
// roles and the organisations given.
func sparesOnly(accounts, roles, organisations []string) string {
	var conditions []string
	for _, by := range []struct {
		key    string
		values []string
	}{{"aws:PrincipalAccount", accounts}, {"aws:PrincipalArn", roles}, {"aws:PrincipalOrgID", organisations}} {
		if len(by.values) > 0 {
			conditions = append(conditions, `"`+by.key+`":["`+strings.Join(by.values, `","`)+`"]`)
		}
	}
	return denyAll(`{"StringNotEquals":{` + strings.Join(conditions, ",") + `}}`)
}

// Whom a Deny spares is read only inside whom the Allow admits: beside an
// Allow of one organisation, an account the Deny spares too gets in only as
// one of the organisation's, so neither the headline nor the finding names
// it, and an edit of it moves nothing, the finding's id included, which is
// the one the Allow alone gives. So it is where the Allow holds its callers
// to paths of the organisation, and where the Allow names accounts and the
// Deny spares others beside them; and an organisation the Allow does not
// ask for is not named beside an account that is, which has no finding,
// since nothing read says it is in the one asked for. An account written whole in
// the Allow's ARNs holds out those a Deny spares by their id. It is so
// whether the role's account is a known member of the organisation, in
// none, or neither.
func TestWhoOnlyADenySparesIsNotNamed(t *testing.T) {
	const left = "o-a1b2c3d4e5"
	ofOrg := allowUnder(`{"StringEquals":{"aws:PrincipalOrgID":"` + orgID + `"}}`)
	ofPaths := allowUnder(`{"ForAnyValue:StringLike":{"aws:PrincipalOrgPaths":["` + orgID + `/r-ab12/ou-ab12-11111111/*","` + orgID + `/r-ab12/ou-ab12-22222222/*"]}}`)
	ofRole := allowOf(`"arn:aws:iam::` + one + `:role/a"`)
	const ofOne = "arn:aws:iam::" + one + ":role/a"
	both := func(account string) string { return sparesOnly([]string{account}, nil, []string{orgID}) }
	role := func(name string) string { return "arn:aws:iam::" + three + ":role/" + name }
	cases := []struct {
		name          string
		allow         string
		denies        []string // one after the other, an edit of the Deny
		owners        []string
		refused       []string
		changedOwners []string // the owners after the last edit, where it moves them
	}{
		{name: "the organisation, or an account", allow: ofOrg, denies: []string{both(three), both(two), both(one)}, owners: []string{"aws:" + orgID}, refused: []string{three, two, one}},
		{name: "the organisation, or a role", allow: ofOrg, denies: []string{sparesOnly(nil, []string{role("a")}, []string{orgID}), sparesOnly(nil, []string{role("b")}, []string{orgID})}, owners: []string{"aws:" + orgID}, refused: []string{three}},
		{name: "the organisation by its paths, or an account", allow: ofPaths, denies: []string{both(three), both(two)}, owners: []string{"aws:" + orgID}, refused: []string{three, two}},
		{name: "another organisation too", allow: ofOrg, denies: []string{sparesOnly(nil, nil, []string{orgID, left}), sparesOnly(nil, nil, []string{orgID, "o-f6g7h8i9j0"})}, owners: []string{"aws:" + orgID}, refused: []string{left, "o-f6g7h8i9j0"}},
		{name: "another organisation, or an account", allow: ofOrg, denies: []string{sparesOnly([]string{three}, nil, []string{left}), sparesOnly([]string{three}, nil, []string{"o-f6g7h8i9j0"}), sparesOnly([]string{two}, nil, []string{left})}, owners: []string{"aws:" + three, "aws:" + orgID}, refused: []string{left, "o-f6g7h8i9j0"}, changedOwners: []string{"aws:" + two, "aws:" + orgID}},
		{name: "the account of a role, or others", allow: ofRole, denies: []string{sparesOnly([]string{one, three}, nil, []string{left}), sparesOnly([]string{one, two}, nil, []string{orgID})}, owners: []string{"aws:" + one}, refused: []string{three, two, left, orgID}},
		{name: "ARNs of an account written whole, and other accounts", allow: allowUnder(`{"StringLike":{"aws:PrincipalArn":"arn:aws:iam::` + one + `:role/*"}}`), denies: []string{sparesOnly([]string{one, three}, nil, nil), sparesOnly([]string{one, two}, nil, nil)}, owners: []string{"aws:" + one}, refused: []string{three, two}},
		{name: "the role, or an account and an organisation", allow: ofRole, denies: []string{sparesOnly([]string{three}, []string{"arn:aws:iam::" + one + ":role/a"}, []string{left}), sparesOnly([]string{two}, []string{"arn:aws:iam::" + one + ":role/a"}, []string{left})}, owners: nil, refused: []string{three, two}},
	}
	for _, c := range cases {
		for _, b := range []struct {
			name string
			edit func(map[string]any)
		}{{"no Organization said", nil}, {"in no Organization", statusOnly("not-a-member")}, {"a member", organizationMember(management, nil)}} {
			t.Run(c.name+", "+b.name, func(t *testing.T) {
				// the finding is none where the callers are an organisation's
				// alone, which meets no rule, or are not known
				found := func(policy []byte) (Answer, []string, Finding) {
					t.Helper()
					f := findingsOf(t, bundleOf(t, b.edit, testRole{"deploy", string(policy)}), "")
					if f.Error != "" || len(f.Roles) != 1 {
						t.Fatalf("error %q, %d roles", f.Error, len(f.Roles))
					}
					a := answerOf(t, f.Roles[0].Answer)
					pops, _ := awsPopulations(a)
					if len(pops) != 1 {
						t.Fatalf("the AWS principals are %+v, want one population", pops)
					}
					if pops[0].Finding == nil {
						return a, ownerLabels(pops[0]), Finding{}
					}
					return a, ownerLabels(pops[0]), *pops[0].Finding
				}
				// an Allow in doubt of being the reader's has no finding, and
				// a Deny makes none of it
				_, _, alone := found(denyLeaves(c.allow))
				var ids []string
				for i, d := range c.denies {
					a, owners, f := found(denyLeaves(c.allow, d))
					want := c.owners
					if c.changedOwners != nil && i == len(c.denies)-1 {
						want = c.changedOwners
					}
					if want != nil && !slices.Equal(owners, want) {
						t.Errorf("Deny %d: the callers are of %q, want %q", i+1, owners, want)
					}
					var callers []string
					for _, caller := range f.Callers {
						if caller.Value != nil {
							callers = append(callers, *caller.Value)
						}
					}
					for _, r := range c.refused {
						if strings.Contains(a.Headline.Sentence, r) || slices.Contains(callers, r) {
							t.Errorf("%s, which the Allow refuses, is named: %q, callers %q", r, a.Headline.Sentence, callers)
						}
					}
					if f.ID != alone.ID && c.owners != nil {
						t.Errorf("Deny %d: the id is not the Allow's own; the condition is %q", i+1, f.Condition)
					}
					ids = append(ids, f.ID)
				}
				for i, id := range ids[1:] {
					if id != ids[0] {
						t.Errorf("edit %d of the Deny moves the id", i+1)
					}
				}
			})
		}
	}
}

// Two Denies leave the callers both spare, so an account or an organisation
// the one spares and the other refuses is in no id: an edit of it leaves the
// finding's, and an edit of who both spare moves it. Where a Deny spares by
// one role of an account, an organisation another spares beside the account
// still decides which other callers get in, and moves it.
func TestAnEditOfWhoAnotherDenyRefusesKeepsTheID(t *testing.T) {
	const org, second, third = "o-a1b2c3d4e5", "o-f6g7h8i9j0", "o-k1l2m3n4o5"
	accounts := func(a ...string) string { return sparesOnly(a, nil, nil) }
	either := func(account, organisation string) string {
		return sparesOnly([]string{account}, nil, []string{organisation})
	}
	role := []string{"arn:aws:iam::" + one + ":role/a"}
	for _, c := range []struct {
		name          string
		before, after []string
		moves         bool
	}{
		{"an account the other refuses", []string{accounts(one), accounts(one, two)}, []string{accounts(one), accounts(one, three)}, false},
		{"it, the Denies the other way round", []string{accounts(one, two), accounts(one)}, []string{accounts(one, three), accounts(one)}, false},
		{"an organisation beside the account both spare", []string{accounts(one), either(one, org)}, []string{accounts(one), either(one, second)}, false},
		{"an account beside the one of several", []string{accounts(one, two), sparesOnly([]string{two, three}, nil, []string{org})}, []string{accounts(one, two), sparesOnly([]string{two, bundleAccount}, nil, []string{org})}, false},
		{"the account both spare", []string{accounts(one, two), accounts(one, three)}, []string{accounts(one, two), accounts(two, three)}, true},
		{"the organisation an account of one must be in", []string{accounts(one, two), either(one, org)}, []string{accounts(one, two), either(one, second)}, true},
		{"the organisation beside a role", []string{accounts(one), sparesOnly(nil, role, []string{org})}, []string{accounts(one), sparesOnly(nil, role, []string{second})}, true},
		{"an account of the one organisation both spare", []string{sparesOnly(nil, nil, []string{org, second}), either(one, org)}, []string{sparesOnly(nil, nil, []string{org, second}), either(two, org)}, true},
		{"an organisation the other refuses", []string{sparesOnly(nil, nil, []string{org, second}), either(one, third)}, []string{sparesOnly(nil, nil, []string{org, second}), either(one, "o-p6q7r8s9t0")}, false},
	} {
		// read in an account that is a known member of another organisation,
		// where none of these is in doubt of being the reader's
		of := func(denies []string) Finding {
			policy := denyLeaves(append([]string{anyAWSPrincipal}, denies...)...)
			f := findingsOf(t, bundleOf(t, organizationMember(management, nil), testRole{"deploy", string(policy)}), "")
			pops, _ := awsPopulations(answerOf(t, f.Roles[0].Answer))
			if len(pops) != 1 || pops[0].Finding == nil {
				t.Fatalf("%s: the AWS principals are %+v, want one with a finding", c.name, pops)
			}
			return *pops[0].Finding
		}
		before, after := of(c.before), of(c.after)
		if (before.ID != after.ID) != c.moves {
			t.Errorf("%s: the edit moves the id %v, want %v; the conditions are %q and %q", c.name, before.ID != after.ID, c.moves, before.Condition, after.Condition)
		}
	}
}

// An Allow of one role beside a Deny that spares another role alone lets
// nobody in, in the same account or not: the Deny refuses every request the
// Allow admits, and nobody is named. One it spares by a pattern the
// role matches gets in.
func TestARoleBesideADenyThatSparesAnotherIsNobody(t *testing.T) {
	role := func(account, name string) string { return "arn:aws:iam::" + account + ":role/" + name }
	allow := allowOf(`"` + role(one, "ci") + `"`)
	for _, spared := range [][]string{{role(one, "deploy")}, {role(two, "ci")}, {role(one, "deploy"), role(two, "ci")}} {
		leavesNobody(t, answerOf(t, AdmitsFor(denyLeaves(allow, sparesOnly(nil, spared, nil)), nil)))
	}
	leavesNamed(t, answerOf(t, AdmitsFor(denyLeaves(allow, denyAll(`{"StringNotLike":{"aws:PrincipalArn":["`+role(one, "c?")+`","`+role(two, "x")+`"]}}`)), nil)), "aws:"+one)
}

// Two pairs of Denies whose conditions are written alike beside a term,
// which give its finding one id, let in the same callers: over an Allow of
// any AWS principal, of accounts and of organisations, and Denies that spare
// by accounts, roles, organisations and two of them, each caller weighed by
// its claims.
func TestTwoDeniesOfOneConditionLetInTheSame(t *testing.T) {
	const account, arn, organisation trust.ClaimKey = "aws:principalaccount", "aws:principalarn", "aws:principalorgid"
	const orgA, orgB = "o-a1b2c3d4e5", "o-f6g7h8i9j0"
	role := func(id, name string) string { return "arn:aws:iam::" + id + ":role/" + name }
	var callers []map[trust.ClaimKey]string
	for _, id := range []string{one, two, three} {
		for _, name := range []string{"ci", "deploy"} {
			for _, org := range []string{"", orgA, orgB} {
				callers = append(callers, map[trust.ClaimKey]string{account: id, arn: role(id, name), organisation: org})
			}
		}
	}
	single := []aws.Spare{
		{Claim: account, Values: eval.Exact(one)}, {Claim: account, Values: eval.Exact(two)},
		{Claim: account, Values: eval.Exact(one).Join(eval.Exact(two))}, {Claim: account, Values: eval.Glob("4444*")},
		{Claim: arn, Values: eval.Exact(role(one, "ci"))}, {Claim: arn, Values: eval.Glob(role(one, "*"))}, {Claim: arn, Values: eval.Glob("arn:aws:iam::*:role/ci")},
		{Claim: organisation, Values: eval.Exact(orgA)}, {Claim: organisation, Values: eval.Exact(orgA).Join(eval.Exact(orgB))},
	}
	var denies [][]aws.Spare
	for i, a := range single {
		denies = append(denies, []aws.Spare{a})
		for _, b := range single[i+1:] {
			if a.Claim != b.Claim {
				denies = append(denies, []aws.Spare{a, b})
			}
		}
	}
	holds := func(caller map[trust.ClaimKey]string, claim trust.ClaimKey, set eval.StringSet) bool {
		return caller[claim] != "" && set.Contains(caller[claim])
	}
	shared := 0
	for _, term := range []eval.Term{{}, {account: eval.Exact(one)}, {account: single[2].Values}, {organisation: eval.Exact(orgA)}, {organisation: single[8].Values}, {arn: eval.Exact(role(one, "ci"))}, {account: eval.Glob("4444*")}, {arn: eval.Glob("arn:aws:iam::4444*")}} {
		letIn := map[string]string{}
		for i, first := range denies {
			for _, second := range denies[i:] {
				pair := []ring.Spared{{Number: 2, Alternatives: first}, {Number: 3, Alternatives: second}}
				who := make([]byte, len(callers))
				for k, c := range callers {
					who[k] = '+'
					for claim, set := range term {
						if !holds(c, claim, set) {
							who[k] = '-'
						}
					}
					for _, d := range pair {
						if !slices.ContainsFunc(d.Alternatives, func(s aws.Spare) bool { return holds(c, s.Claim, s.Values) }) {
							who[k] = '-'
						}
					}
				}
				if !slices.Contains(who, '+') {
					continue // nobody gets in, so there is no finding
				}
				condition := strings.Join(deniesCondition(waysOut(pair, term)), "\n")
				if before, written := letIn[condition]; !written {
					letIn[condition] = string(who)
				} else if shared++; before != string(who) {
					t.Errorf("of %v, the condition %q is written of two pairs of Denies that let in %s and %s, the second by %v", term, condition, before, who, pair)
				}
			}
		}
	}
	if shared == 0 {
		t.Error("no condition is written of two pairs")
	}
	t.Logf("%d conditions written of two pairs", shared)
}

// A Deny makes no answer more certain than the Allow alone does. Where a
// condition of the Allow was not read, whom only the Deny spares could get
// in, since that condition may refuse them; and where every one was read
// and holds its callers to an organisation, so could an account only the
// Deny spares, since which accounts the organisation holds was not read.
// The sentence says so and why, and no finding is about them. One the
// Allow's own read conditions name keeps what it has, its finding too. It is
// so once the answer is marked again.
func TestWhomOnlyADenySparesBesideAConditionNotReadCouldGetIn(t *testing.T) {
	arnLike := `"ArnLike":{"aws:PrincipalArn":"arn:aws:iam::` + one + `:role/x"}`
	const why = "; one of its conditions was not read."
	accounts, organisation := sparesOnly([]string{one, three}, nil, nil), sparesOnly(nil, nil, []string{orgID})
	for _, c := range []struct {
		name, allow, deny, says string
		callers                 []string // of the finding, nil where there is none
	}{
		{"an ARN field by field", allowUnder(`{` + arnLike + `}`), accounts, "aws:" + one + " and aws:" + three + " could assume this role and are not declared as yours" + why, nil},
		{"MFA", allowUnder(`{"Bool":{"aws:MultiFactorAuthPresent":"true"}}`), accounts, "aws:" + one + " and aws:" + three + " could assume this role and are not declared as yours" + why, nil},
		{"a policy variable for the account", allowUnder(`{"StringEquals":{"aws:PrincipalAccount":"${aws:PrincipalAccount}"}}`), accounts, "aws:" + one + " and aws:" + three + " could assume this role and are not declared as yours" + why, nil},
		{"accounts by a pattern", allowUnder(`{"StringLike":{"aws:PrincipalAccount":"4444*"}}`), accounts, "aws:" + one + " could assume this role and is not declared as yours" + why, nil},
		{"an ARN field by field, and an account", allowUnder(`{` + arnLike + `,"StringEquals":{"aws:PrincipalAccount":"` + one + `"}}`), accounts, "aws:" + one + " can assume this role and is not declared as yours.", []string{one}},
		{"an ARN field by field, and an account beside an organisation", allowUnder(`{` + arnLike + `,"StringEquals":{"aws:PrincipalAccount":"` + one + `"}}`), organisation, "aws:" + one + " can assume this role, and aws:" + orgID + " could; neither is declared as yours" + why, []string{one}},
		{"an ARN field by field, and an organisation beside an account", allowUnder(`{` + arnLike + `,"StringEquals":{"aws:PrincipalOrgID":"` + orgID + `"}}`), sparesOnly([]string{three}, nil, nil), "aws:" + orgID + " can assume this role, and aws:" + three + " could; neither is declared as yours" + why, nil},
		{"MFA, and an account and an organisation beside each of two", `{"Effect":"Allow","Principal":{"AWS":["` + one + `","` + two + `"]},"Action":"sts:AssumeRole","Condition":{"Bool":{"aws:MultiFactorAuthPresent":"true"}}}`, organisation, "2 named outsiders can assume this role, 1 more could; none is declared as yours" + why, []string{two, one}},
		{"every condition read", allowUnder(`{"StringEquals":{"aws:PrincipalOrgID":"` + orgID + `"}}`), sparesOnly([]string{three}, nil, nil), "aws:" + orgID + " can assume this role, and aws:" + three + " could; neither is declared as yours, and the AWS Organization's members were not read.", nil},
	} {
		policy := denyLeaves(c.allow, c.deny)
		a := answerOf(t, AdmitsFor(policy, nil))
		if says := a.Rings[ring.Outsider].Sentence; says != c.says {
			t.Errorf("%s: %q, want %q", c.name, says, c.says)
		}
		pops, _ := awsPopulations(a)
		var callers []string
		for _, pop := range pops {
			if pop.Finding != nil {
				for _, caller := range pop.Finding.Callers {
					callers = append(callers, *caller.Value)
				}
			}
		}
		if len(pops) == 0 || !slices.Equal(callers, c.callers) {
			t.Errorf("%s: %d populations, a finding of %q, want one of %q", c.name, len(pops), callers, c.callers)
		}
		for _, owner := range []string{"aws:" + one, "aws:" + three, "aws:" + orgID} {
			if got, want := remarkNow(AdmitsFor(policy, nil), owner), asPlacedAgain(AdmitsFor(policy, []byte(owner))); string(got) != string(want) {
				at := firstDifference(got, want)
				t.Errorf("%s, marked again with %s:\n...%s...\nAdmitsFor\n...%s...", c.name, owner, around(got, at), around(want, at))
			}
		}
	}
}

// What a finding's condition writes of the Denies beside a way in: a value
// another Deny refuses is in none of it, and one Deny alone has no other to
// leave a value out for; which of several values is a caller's is settled,
// and they are written out, where the Allow asks for the same claim, and is
// otherwise written by their digest, of the values left alone; and Denies
// that say one thing say it once.
func TestADenysPartOfAConditionWritesWhatItLeaves(t *testing.T) {
	const account, organisation trust.ClaimKey = "aws:principalaccount", "aws:principalorgid"
	const orgA, orgB, orgC = "o-a1b2c3d4e5", "o-a6b7c8d9e0", "o-k1l2m3n4o5"
	exact := func(values ...string) eval.StringSet {
		s := eval.Exact(values[0])
		for _, v := range values[1:] {
			s = s.Join(eval.Exact(v))
		}
		return s
	}
	deny := func(claim trust.ClaimKey, values eval.StringSet) ring.Spared {
		return ring.Spared{Number: 2, Alternatives: []aws.Spare{{Claim: claim, Values: values}}}
	}
	for _, c := range []struct {
		name   string
		term   eval.Term
		denies []ring.Spared
		want   []string
	}{
		{"accounts beside a pattern of them and an organisation", eval.Term{organisation: exact(orgA), account: eval.Glob("????????????")}, []ring.Spared{deny(account, exact(one, two, three))}, []string{"deny unless aws:principalaccount=sha256:9d1240a5eb3397515daa55d28c7ee9be4d84c5fb94d994aed87acff5d50185d3"}},
		{"three accounts and two of them, beside an organisation", eval.Term{organisation: exact(orgA)}, []ring.Spared{deny(account, exact(one, two, three)), deny(account, exact(one, two))}, []string{"deny unless aws:principalaccount=sha256:2a19c7e6519ce91d2046c8c6455157afdcb7003ea174153e70b26b157a44a246"}},
		{"three organisations and two of them, beside an account", eval.Term{account: exact(one)}, []ring.Spared{deny(organisation, exact(orgA, orgB, orgC)), deny(organisation, exact(orgA, orgB))}, []string{"deny unless aws:principalorgid=sha256:f3ddb15c7c74a05978473b14d99536bc4f3966e7dead3564aec6a85b7eab4893"}},
		{"patterns of the organisations the Allow asks for", eval.Term{account: exact(one), organisation: eval.Glob("o-a*")}, []ring.Spared{deny(organisation, eval.Glob("o-a*").Join(eval.Glob("o-a1*")))}, []string{`deny unless aws:principalorgid=like:"o-a*"`}},
		{"one account twice", eval.Term{}, []ring.Spared{deny(account, exact(one)), deny(account, exact(one))}, []string{`deny unless aws:principalaccount="` + one + `"`}},
	} {
		if got := deniesCondition(waysOut(c.denies, c.term)); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// Whether the members of the reader's Organization were read moves nothing
// of an Organization only a Deny spares beside a condition of the Allow not
// read: it could get in either way, for that condition, which is the one
// reason said.
func TestTheMembersReadMoveNothingOfWhomOnlyADenySpares(t *testing.T) {
	const org = "o-a1b2c3d4e5"
	mfa := `"Bool":{"aws:MultiFactorAuthPresent":"true"}`
	for _, allow := range []string{
		allowUnder(`{"ForAnyValue:StringEquals":{"aws:PrincipalOrgID":"` + org + `"}}`), allowUnder(`{` + mfa + `}`),
		allowUnder(`{` + mfa + `,"StringEquals":{"aws:PrincipalOrgID":"` + org + `"}}`), allowUnder(`{"StringEquals":{"aws:PrincipalOrgID":"` + org + `"}}`),
		allowUnder(`{` + mfa + `,"StringEquals":{"aws:PrincipalAccount":"` + one + `"}}`), allowUnder(`{"StringLike":{"aws:PrincipalAccount":"4444*"}}`),
	} {
		for _, deny := range []string{sparesOnly(nil, nil, []string{org}), sparesOnly([]string{three}, nil, nil), sparesOnly([]string{one}, nil, []string{org})} {
			for _, id := range []string{org, "o-f6g7h8i9j0"} {
				for _, owners := range []string{"", "aws:" + org, "aws:" + one, "aws:" + three} {
					holdSuggesting(t, denyLeaves(allow, deny), "111122223333", one, id, owners)
				}
			}
		}
	}
}

// Where the members of the reader's Organization were not read, an Allow that
// asks for it could let in and no more, and the line says why. A Deny that
// spares an account beside it leaves that doubt as it is, and so the reason:
// an account the Allow itself names would answer it, and one only a Deny
// spares does not.
func TestWhyAnOrganizationCouldGetInIsSaidBesideADeny(t *testing.T) {
	const org, unread = "o-a1b2c3d4e5", ", and the AWS Organization's members were not read."
	inOrg := `{"StringEquals":{"aws:PrincipalOrgID":"` + org + `"}}`
	for _, c := range []struct {
		name   string
		policy []byte
		want   string
	}{
		{"no Deny", denyLeaves(allowUnder(inOrg)), "aws:" + org + " could assume this role and is not declared as yours" + unread},
		{"a Deny that spares an account", denyLeaves(allowUnder(inOrg), sparesOnly([]string{three}, nil, nil)), "aws:" + three + " and aws:" + org + " could assume this role and are not declared as yours" + unread},
		{"an account the Allow asks for", denyLeaves(allowUnder(`{"StringEquals":{"aws:PrincipalOrgID":"` + org + `","aws:PrincipalAccount":"` + three + `"}}`)), "aws:" + three + " and aws:" + org + " can assume this role and are not declared as yours."},
	} {
		a := answerOf(t, oneRoleFindings(t, oneRoleBundle(t, c.policy, "111122223333", "", ""), "").Roles[0].Answer)
		if says := a.Rings[ring.Outsider].Sentence; says != c.want {
			t.Errorf("%s: %q, want %q", c.name, says, c.want)
		}
	}
}

// A Deny that spares an ARN by its fields, of a value that writes fewer than
// six, leaves nobody refused whole and takes no name away: whether AWS reads
// the fields not written as any, as it says it does in an identity-based
// policy, it does not say of a condition. By StringNotLike the value is
// text, which no caller's ARN is.
func TestAnARNShortOfItsFieldsRefusesNobody(t *testing.T) {
	short := "arn:aws:iam::" + one
	allow := `{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::` + one + `:role/x"},"Action":"sts:AssumeRole"}`
	unless := func(operator, values string) string {
		return `{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRole","Condition":{"` + operator + `":{"aws:PrincipalArn":` + values + `}}}`
	}
	roles := allowUnder(`{"StringEquals":{"aws:PrincipalArn":["` + short + `:role/x","arn:aws:iam::` + three + `:role/x"]}}`)
	for _, c := range []struct {
		name   string
		policy []byte
		want   []string // the owners named, nil where nobody gets in
	}{
		{"ArnNotLike", denyLeaves(allow, unless("ArnNotLike", `"`+short+`"`)), []string{one}},
		{"ArnNotEquals", denyLeaves(allow, unless("ArnNotEquals", `"`+short+`"`)), []string{one}},
		{"beside a role written whole", denyLeaves(roles, unless("ArnNotLike", `["`+short+`","arn:aws:iam::`+three+`:role/x"]`)), []string{one, three}},
		{"StringNotLike", denyLeaves(allow, unless("StringNotLike", `"`+short+`"`)), nil},
	} {
		var named []string
		pops, _ := awsPopulations(answerOf(t, AdmitsFor(c.policy, nil)))
		for _, pop := range pops {
			for _, o := range pop.Owners {
				named = append(named, o.Value)
			}
		}
		slices.Sort(named)
		if !slices.Equal(named, c.want) {
			t.Errorf("%s: %q are named, want %q", c.name, named, c.want)
		}
	}
}

// A Deny makes no answer surer than the Allow alone does, whether the policy
// is read alone, in a scan, or marked again. Beside an Allow that holds its
// callers to an organisation, an account only a Deny spares could get in,
// with no finding about it, a scan that read which Organization that account
// manages saying no more: "A member account can belong to only one
// organization at a time."
// (https://docs.aws.amazon.com/organizations/latest/userguide/orgs_getting-started_concepts.html).
// Answered not the reader's, it leaves an Allow of the reader's own
// Organization the answer it has alone. Beside an Allow of an account, so it
// is of an organisation only a Deny spares, and the account can get in still,
// with its finding. An Allow that holds nobody takes whom the Deny leaves for
// certain, and so does one that names it.
func TestADenyMakesNoAnswerSurerThanTheAllowAlone(t *testing.T) {
	const org, other, third = "o-a1b2c3d4e5", "o-otherorg111", "o-f6g7h8i9j0"
	const (
		opens    = "A named outsider can assume this role; so can cloud services."
		outsider = "A named outsider can assume this role."
		through  = "Not ruled out: anyone, through aws:" + org + "; cloud services can assume it."
		members  = ", and the AWS Organization's members were not read."
	)
	ofPaths := allowUnder(`{"ForAnyValue:StringLike":{"aws:PrincipalOrgPaths":"` + org + `/*"}}`)
	ofOrg := func(ids string) string { return allowUnder(`{"StringEquals":{"aws:PrincipalOrgID":[` + ids + `]}}`) }
	accounts := func(a ...string) string { return sparesOnly(a, nil, nil) }
	organisation := func(id string) string { return sparesOnly(nil, nil, []string{id}) }
	const yoursNotThem = "aws:" + org + "\nnot:aws:" + one
	for _, c := range []struct {
		name, allow, deny, owners string
		headline, says            string // says is the row of named outsiders, "" where nobody is in it
		callers                   []string
	}{
		{"the reader's Organization by its paths, and an account answered not theirs", ofPaths, accounts(one), yoursNotThem, through, "", nil},
		{"the reader's Organization by its id, and an account answered not theirs", ofOrg(`"` + org + `"`), accounts(one), yoursNotThem, through, "", nil},
		{"the reader's Organization, an account answered not theirs, and another", ofOrg(`"` + org + `"`), accounts(one, three), yoursNotThem, through, "", nil},
		{"an organisation, and an account", ofOrg(`"` + org + `"`), accounts(one), "", opens, "aws:" + org + " can assume this role, and aws:" + one + " could; neither is declared as yours" + members, nil},
		{"an organisation, and an account answered not theirs", ofOrg(`"` + org + `"`), accounts(one), "not:aws:" + one, opens, "aws:" + org + " can assume this role, and aws:" + one + " could; you answered that aws:" + one + " is not yours, and aws:" + org + " is not declared as yours" + members, nil},
		{"another organisation, and the account that manages the one scanned", ofOrg(`"` + other + `"`), accounts(management), "", opens, "aws:" + other + " can assume this role, and aws:" + management + " could; neither is declared as yours" + members, nil},
		{"two organisations, and an account", ofOrg(`"` + org + `","` + third + `"`), accounts(one), "", opens, "2 named outsiders can assume this role, 1 more could; none is declared as yours, and the AWS Organizations' members were not read.", nil},
		{"an account, and an organisation", allowOf(`"` + one + `"`), organisation(org), "", outsider, "aws:" + one + " can assume this role, and aws:" + org + " could; neither is declared as yours" + members, []string{one}},
		{"an account, and it or an organisation", allowOf(`"` + one + `"`), sparesOnly([]string{one}, nil, []string{org}), "", outsider, "aws:" + one + " can assume this role and is not declared as yours.", []string{one}},
		{"an account, and the same account", allowOf(`"` + one + `"`), accounts(one, three), "", outsider, "aws:" + one + " can assume this role and is not declared as yours.", []string{one}},
		{"any AWS principal, and an account", anyAWSPrincipal, accounts(one), "", opens, "aws:" + one + " can assume this role and is not declared as yours.", []string{one}},
		{"any AWS principal, and an account or an organisation", anyAWSPrincipal, sparesOnly([]string{one}, nil, []string{org}), "", opens, "aws:" + one + " and aws:" + org + " can assume this role and are not declared as yours.", []string{one}},
	} {
		holds := func(how string, answer []byte) {
			t.Helper()
			a := answerOf(t, answer)
			pops, _ := awsPopulations(a)
			if len(pops) != 1 {
				t.Fatalf("%s, %s: the AWS principals are %+v, want one population", c.name, how, pops)
			}
			var callers []string
			if pops[0].Finding != nil {
				for _, caller := range pops[0].Finding.Callers {
					callers = append(callers, *caller.Value)
				}
			}
			if says := a.Rings[ring.Outsider].Sentence; says != c.says && (c.says != "" || len(a.Rings[ring.Outsider].GrantNumbers) != 0) {
				t.Errorf("%s, %s: %q, want %q", c.name, how, says, c.says)
			}
			if a.Headline.Sentence != c.headline || !slices.Equal(callers, c.callers) {
				t.Errorf("%s, %s: %q with a finding of %q, want %q with one of %q", c.name, how, a.Headline.Sentence, callers, c.headline, c.callers)
			}
		}
		policy := denyLeaves(c.allow, c.deny)
		scan := func(owners string) []byte {
			f := findingsOf(t, bundleOf(t, organizationMember(management, nil), testRole{"deploy", string(policy)}), owners)
			if f.Error != "" || len(f.Roles) != 1 {
				t.Fatalf("%s: error %q, %d roles", c.name, f.Error, len(f.Roles))
			}
			return f.Roles[0].Answer
		}
		read := AdmitsFor(policy, []byte(c.owners))
		holds("read alone", read)
		holds("marked again", remarkNow(AdmitsFor(policy, nil), c.owners))
		holds("marked again as it was", remarkNow(read, c.owners))
		holds("in a scan", scan(c.owners))
		holds("in a scan, marked again", remarkNow(scan(""), c.owners))
		if c.says == "" {
			// the reader's own Organization, whose answer the Deny leaves
			alone := answerOf(t, AdmitsFor(denyLeaves(c.allow), []byte(c.owners)))
			if alone.Headline.Sentence != c.headline {
				t.Errorf("%s: the Allow alone is %q, want %q", c.name, alone.Headline.Sentence, c.headline)
			}
		}
	}
}

// Why no edit is made for a way in no principal names says of its owners what
// its row does: one that only a Deny spares, not proven to get in, is not said
// to be let in, and where none is proven, that they could be.
func TestAWayInWithNoEditSaysNothingIsLetInThatCouldBe(t *testing.T) {
	const why = " let in by a condition, not by a principal the statement names."
	for _, c := range []struct{ name, allow, says string }{
		{"an organisation", allowUnder(`{"StringEquals":{"aws:PrincipalOrgID":"` + orgID + `"}}`), "aws:" + orgID + " is"},
		{"two organisations", allowUnder(`{"StringEquals":{"aws:PrincipalOrgID":["` + orgID + `","o-a1b2c3d4e5"]}}`), "aws:o-a1b2c3d4e5 and aws:" + orgID + " are"},
		{"MFA", allowUnder(`{"Bool":{"aws:MultiFactorAuthPresent":"true"}}`), "aws:" + one + " could be"},
		{"nothing", anyAWSPrincipal, "aws:" + one + " is"},
	} {
		pops, _ := awsPopulations(answerOf(t, AdmitsFor(denyLeaves(c.allow, sparesOnly([]string{one}, nil, nil)), nil)))
		if want := "No fix the engine can prove yet: " + c.says + why; pops[0].Way.Fix.Sentence != want {
			t.Errorf("an Allow that asks for %s: %q, want %q", c.name, pops[0].Way.Fix.Sentence, want)
		}
	}
}

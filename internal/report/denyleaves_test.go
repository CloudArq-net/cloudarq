package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/ring"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// A Deny that leaves exactly one account: a trust that lets in any AWS
// principal beside a Deny refusing every caller but one account's is a
// door to that account, never to anyone on AWS. AWS, on the policy
// evaluation logic page
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html):
// "An explicit deny in either of these policies overrides the allow."; and
// on the condition operators page
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html):
// "If you are using an "Effect": "Deny" element with a negated condition
// operator like StringNotEqualsIfExists, the request is still denied even
// if the condition key is not present." So such a Deny refuses every AWS
// principal whose aws:PrincipalAccount is not the one it names. A Deny the
// engine cannot read whole may do the same, so it leaves who gets in not
// known, never anyone on AWS.

// anyAWSPrincipal is the Allow every case stands beside: any AWS principal,
// through sts:AssumeRole, with no condition.
const anyAWSPrincipal = `{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}`

// denyLeaves is a policy of the Allow and the statements given.
func denyLeaves(statements ...string) []byte {
	return []byte(`{"Version":"2012-10-17","Statement":[` + strings.Join(statements, ",") + `]}`)
}

// allowUnder is an Allow of any AWS principal through sts:AssumeRole under
// condition.
func allowUnder(condition string) string {
	return `{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole","Condition":` + condition + `}`
}

// denyAll is a Deny on "*" through sts:AssumeRole under condition.
func denyAll(condition string) string {
	return `{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRole","Condition":` + condition + `}`
}

// awsPopulations are the populations of an answer's Allow grants of AWS
// principals, and the placements of those grants.
func awsPopulations(a Answer) (pops []Population, placements [][]string) {
	for _, g := range a.Grants {
		if g.Issuer != string(aws.AWSPrincipalIssuer) || g.Effect != "Allow" {
			continue
		}
		pops = append(pops, g.Populations...)
		placements = append(placements, g.Placement)
	}
	return pops, placements
}

// ownerLabels are a population's owners by label, in order.
func ownerLabels(p Population) []string {
	var out []string
	for _, o := range p.Owners {
		out = append(out, o.Label)
	}
	return out
}

// leavesNamed holds an answer's AWS principals to one population, a named
// outsider pinned exactly to owners.
func leavesNamed(t *testing.T, a Answer, owners ...string) {
	t.Helper()
	leavesPinned(t, a, ring.StateExact, owners)
}

// leavesPinned is leavesNamed at a state.
func leavesPinned(t *testing.T, a Answer, state ring.State, owners []string) {
	t.Helper()
	pops, _ := awsPopulations(a)
	if len(pops) != 1 {
		t.Fatalf("the AWS principals are %d populations, want one pinned to %q: %+v", len(pops), owners, pops)
	}
	p := pops[0]
	if p.Place != ring.Outsider.String() || p.State != state.String() || p.Basis != ring.Pinned.String() || !slices.Equal(ownerLabels(p), owners) {
		t.Errorf("the AWS principals are %s/%s/%s %q, want outsider/%s/pinned %q", p.Place, p.State, p.Basis, ownerLabels(p), state, owners)
	}
}

// leavesNotKnown holds an answer's AWS principals to populations none of
// which is let in for certain: the Deny was not read, and may leave any
// account or none.
func leavesNotKnown(t *testing.T, a Answer) {
	t.Helper()
	pops, _ := awsPopulations(a)
	if len(pops) == 0 {
		t.Fatalf("the AWS principals are placed nowhere, want not known")
	}
	for _, p := range pops {
		if p.State != ring.StateUnknown.String() {
			t.Errorf("an AWS principals' population is %s/%s/%s %q, want it not known", p.Place, p.State, p.Basis, ownerLabels(p))
		}
	}
}

// leavesNobody holds an answer's AWS principals' grants to nobody: the
// Denies refuse every request they admit.
func leavesNobody(t *testing.T, a Answer) {
	t.Helper()
	pops, placements := awsPopulations(a)
	if len(pops) != 0 {
		t.Errorf("the AWS principals are placed %+v, want nobody", pops)
	}
	for _, p := range placements {
		if !slices.Equal(p, []string{ring.Nobody.String()}) {
			t.Errorf("an AWS principals' grant is placed %q, want nobody", p)
		}
	}
}

// neverAnyoneOnAWS holds an answer to the one thing every case of the
// family must never say: anyone on AWS, for certain; not where the AWS
// principals are placed, nor in the headline, nor in the words of the grant
// that lets them in, which say of an Allow of any of them what its
// statement names and that a Deny holds it, never that the role admits
// them, with no caption calling the set known and no empty token offered
// as one the grant admits.
func neverAnyoneOnAWS(t *testing.T, a Answer) {
	t.Helper()
	pops, _ := awsPopulations(a)
	for _, p := range pops {
		if p.Place == ring.Platform.String() && p.State == ring.StateExact.String() {
			t.Errorf("anyone on AWS, for certain (%s/%s/%s), beside a Deny that leaves at most a few", p.Place, p.State, p.Basis)
		}
	}
	if a.Headline != nil && strings.HasPrefix(a.Headline.Sentence, "Anyone on AWS can assume") {
		t.Errorf("the headline is %q", a.Headline.Sentence)
	}
	for _, g := range a.Grants {
		if g.Issuer != string(aws.AWSPrincipalIssuer) || g.Effect != "Allow" {
			continue
		}
		if strings.Contains(g.Sentence, "This role admits every AWS principal") || strings.Contains(g.Caption, "Exact means") || strings.TrimSpace(g.Witness) == "{}" {
			t.Errorf("grant %d says %q, captioned %q, with the token %q, beside a Deny that leaves at most a few", g.Number, g.Sentence, g.Caption, g.Witness)
		}
		if g.Top && g.Exact && !slices.Equal(g.Placement, []string{ring.Nobody.String()}) && !strings.HasPrefix(g.Sentence, "This statement names every AWS principal; ") {
			t.Errorf("grant %d says %q, want what its statement names and that a Deny holds it", g.Number, g.Sentence)
		}
	}
}

// The accounts the family names, each a documented example.
const one, two, three = "444455556666", "111122223333", "999988887777"

// denyLeavesCase is one policy of the family and what its AWS principals
// must be.
type denyLeavesCase struct {
	name   string
	policy []byte
	want   func(*testing.T, Answer)
}

// everyAccountBut is the patterns StringLike matches every account id but
// account by, each between before and after: for each of its twelve digits,
// each other digit in its place and any character in the rest.
func everyAccountBut(account, before, after string) string {
	var out []string
	for i := range account {
		for d := '0'; d <= '9'; d++ {
			if d != rune(account[i]) {
				out = append(out, `"`+before+strings.Repeat("?", i)+string(d)+strings.Repeat("?", len(account)-i-1)+after+`"`)
			}
		}
	}
	return "[" + strings.Join(out, ",") + "]"
}

// denyLeavesFamily is every policy of the family: the operators that leave
// an account, an ARN or an organisation, through any action that covers
// sts:AssumeRole and on any principal list holding "*"; an Allow whose own
// condition was not read, which the Deny pins all the same, to an account
// that then could get in; a Deny the
// engine cannot read whole, as one under an operator in another case or a
// policy variable; several statements.
func denyLeavesFamily() []denyLeavesCase {
	named := func(owners ...string) func(*testing.T, Answer) {
		return func(t *testing.T, a Answer) { t.Helper(); leavesNamed(t, a, owners...) }
	}
	return []denyLeavesCase{
		{"StringNotEquals on aws:PrincipalAccount", denyLeaves(anyAWSPrincipal, denyAll(`{"StringNotEquals":{"aws:PrincipalAccount":"`+one+`"}}`)), named("aws:" + one)},
		{"the Deny on the AWS face of *", denyLeaves(anyAWSPrincipal, `{"Effect":"Deny","Principal":{"AWS":"*"},"Action":"sts:AssumeRole","Condition":{"StringNotEquals":{"aws:PrincipalAccount":"`+one+`"}}}`), named("aws:" + one)},
		{"StringNotEqualsIfExists", denyLeaves(anyAWSPrincipal, denyAll(`{"StringNotEqualsIfExists":{"aws:PrincipalAccount":"`+one+`"}}`)), named("aws:" + one)},
		{"StringNotLike with no wildcard", denyLeaves(anyAWSPrincipal, denyAll(`{"StringNotLike":{"aws:PrincipalAccount":"`+one+`"}}`)), named("aws:" + one)},
		{"ArnNotEquals on aws:PrincipalArn", denyLeaves(anyAWSPrincipal, denyAll(`{"ArnNotEquals":{"aws:PrincipalArn":"arn:aws:iam::`+one+`:role/deployer"}}`)), named("aws:" + one)},
		{"ArnNotLike on every principal of the account", denyLeaves(anyAWSPrincipal, denyAll(`{"ArnNotLike":{"aws:PrincipalArn":"arn:aws:iam::`+one+`:*"}}`)), named("aws:" + one)},
		{"StringNotLike on a role prefix", denyLeaves(anyAWSPrincipal, denyAll(`{"StringNotLike":{"aws:PrincipalArn":"arn:aws:iam::`+one+`:role/ci-*"}}`)), named("aws:" + one)},
		{"StringNotEquals on aws:PrincipalOrgID", denyLeaves(anyAWSPrincipal, denyAll(`{"StringNotEquals":{"aws:PrincipalOrgID":"o-a1b2c3d4e5"}}`)), named("aws:o-a1b2c3d4e5")},
		{"two accounts", denyLeaves(anyAWSPrincipal, denyAll(`{"StringNotEquals":{"aws:PrincipalAccount":["`+one+`","`+two+`"]}}`)), named("aws:"+two, "aws:"+one)},
		{"an account or an organisation", denyLeaves(anyAWSPrincipal, denyAll(`{"StringNotEquals":{"aws:PrincipalAccount":"`+one+`","aws:PrincipalOrgID":"o-a1b2c3d4e5"}}`)), named("aws:"+one, "aws:o-a1b2c3d4e5")},
		{"a Deny through every action", denyLeaves(anyAWSPrincipal, `{"Effect":"Deny","Principal":"*","Action":"*","Condition":{"StringNotEquals":{"aws:PrincipalAccount":"`+one+`"}}}`), named("aws:" + one)},
		{"a Deny on * beside an account", denyLeaves(anyAWSPrincipal, `{"Effect":"Deny","Principal":{"AWS":["*","arn:aws:iam::`+two+`:root"]},"Action":"sts:AssumeRole","Condition":{"StringNotEquals":{"aws:PrincipalAccount":"`+one+`"}}}`), named("aws:" + one)},
		{"an Allow under a condition of its own not read", denyLeaves(`{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole","Condition":{"ArnLike":{"aws:PrincipalArn":"arn:aws:iam::*:role/deploy"}}}`, denyAll(`{"StringNotEquals":{"aws:PrincipalAccount":"`+one+`"}}`)), func(t *testing.T, a Answer) {
			t.Helper()
			leavesPinned(t, a, ring.StateUnknown, []string{"aws:" + one})
		}},
		{"an Allow of the account it leaves", denyLeaves(`{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::`+one+`:root"},"Action":"sts:AssumeRole"}`, denyAll(`{"StringNotEquals":{"aws:PrincipalAccount":"`+one+`"}}`)), named("aws:" + one)},
		{"an Allow of two accounts, one of them left", denyLeaves(`{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:PrincipalAccount":["`+two+`","`+one+`"]}}}`, denyAll(`{"StringNotEquals":{"aws:PrincipalAccount":"`+one+`"}}`)), named("aws:" + one)},
		{"two Denies with one account in both", denyLeaves(anyAWSPrincipal, denyAll(`{"StringNotEquals":{"aws:PrincipalAccount":["`+two+`","`+one+`"]}}`), denyAll(`{"StringNotEquals":{"aws:PrincipalAccount":["`+one+`","`+three+`"]}}`)), named("aws:" + one)},
		{"an account, or that account and an organisation", denyLeaves(anyAWSPrincipal, denyAll(`{"StringNotEquals":{"aws:PrincipalAccount":"`+one+`"}}`), denyAll(`{"StringNotEquals":{"aws:PrincipalAccount":"`+one+`","aws:PrincipalOrgID":"o-a1b2c3d4e5"}}`)), named("aws:" + one)},
		{"an account in one of two organisations", denyLeaves(allowOf(`"`+one+`"`), denyAll(`{"StringNotEquals":{"aws:PrincipalOrgID":["o-f6a7b8c9d0","o-a1b2c3d4e5"]}}`)), named("aws:"+one, "aws:o-a1b2c3d4e5", "aws:o-f6a7b8c9d0")},
		{"an Allow of an organisation's paths", denyLeaves(allowUnder(`{"ForAnyValue:StringLike":{"aws:PrincipalOrgPaths":"o-a1b2c3d4e5/*"}}`), denyAll(`{"StringNotEquals":{"aws:PrincipalAccount":"`+one+`"}}`)), named("aws:"+one, "aws:o-a1b2c3d4e5")},
		{"a pattern on the account", denyLeaves(anyAWSPrincipal, denyAll(`{"StringNotLike":{"aws:PrincipalAccount":"4444*"}}`)), leavesNotKnown},
		{"an ARN pattern over every account", denyLeaves(anyAWSPrincipal, denyAll(`{"ArnNotLike":{"aws:PrincipalArn":"arn:aws:iam::*:role/deploy"}}`)), leavesNotKnown},
		{"NotPrincipal", denyLeaves(anyAWSPrincipal, `{"Effect":"Deny","NotPrincipal":{"AWS":"arn:aws:iam::`+one+`:root"},"Action":"sts:AssumeRole"}`), leavesNotKnown},
		{"an operator written in another case", denyLeaves(anyAWSPrincipal, denyAll(`{"stringnotequals":{"aws:PrincipalAccount":"`+one+`"}}`)), leavesNotKnown},
		{"a policy variable", denyLeaves(anyAWSPrincipal, denyAll(`{"StringNotEquals":{"aws:PrincipalArn":"arn:aws:iam::${aws:PrincipalAccount}:root"}}`)), leavesNotKnown},
		{"a principal tag", denyLeaves(anyAWSPrincipal, denyAll(`{"StringNotEquals":{"aws:PrincipalTag/team":"payments"}}`)), leavesNotKnown},
		{"the account and MFA together", denyLeaves(anyAWSPrincipal, denyAll(`{"StringNotEquals":{"aws:PrincipalAccount":"`+one+`"},"Bool":{"aws:MultiFactorAuthPresent":"false"}}`)), leavesNotKnown},
		{"a source address", denyLeaves(anyAWSPrincipal, denyAll(`{"NotIpAddress":{"aws:SourceIp":"203.0.113.0/24"}}`)), leavesNotKnown},
		{"patterns of every account but one", denyLeaves(anyAWSPrincipal, denyAll(`{"StringLike":{"aws:PrincipalAccount":`+everyAccountBut(one, "", "")+`}}`)), leavesNotKnown},
		{"a pattern of every account", denyLeaves(anyAWSPrincipal, denyAll(`{"StringLike":{"aws:PrincipalAccount":"????????????"}}`)), leavesNotKnown},
		{"a pattern of every ARN", denyLeaves(anyAWSPrincipal, denyAll(`{"StringLike":{"aws:PrincipalArn":"arn:*"}}`)), leavesNotKnown},
		{"a pattern of every ARN of a partition", denyLeaves(anyAWSPrincipal, denyAll(`{"StringLike":{"aws:PrincipalArn":"arn:aws-us-gov:iam::*"}}`)), leavesNotKnown},
		{"patterns of every ARN but one account's", denyLeaves(anyAWSPrincipal, denyAll(`{"StringLike":{"aws:PrincipalArn":`+everyAccountBut(one, "arn:aws:iam::", ":*")+`}}`)), leavesNotKnown},
		{"every role and every user", denyLeaves(anyAWSPrincipal, denyAll(`{"StringLike":{"aws:PrincipalArn":"arn:aws:iam::*:role/*"}}`), denyAll(`{"StringLike":{"aws:PrincipalArn":"arn:aws:iam::*:user/*"}}`)), leavesNotKnown},
		{"every type of principal", denyLeaves(anyAWSPrincipal, denyAll(`{"StringEquals":{"aws:PrincipalType":["Account","AssumedRole","FederatedUser","User"]}}`)), leavesNotKnown},
		{"every external ID the Allow takes", denyLeaves(allowUnder(`{"StringLike":{"sts:ExternalId":"known-*"}}`), denyAll(`{"StringLike":{"sts:ExternalId":"kno*"}}`)), leavesNotKnown},
		{"every account, by the external ID the Allow takes", denyLeaves(allowUnder(`{"StringEquals":{"sts:ExternalId":"known"}}`), denyAll(`{"StringEquals":{"sts:ExternalId":"known"},"StringLike":{"aws:PrincipalAccount":"????????????"}}`)), leavesNotKnown},
		{"every user, the Allow's only callers", denyLeaves(allowUnder(`{"StringEquals":{"aws:PrincipalType":"User"}}`), denyAll(`{"StringLike":{"aws:PrincipalArn":"arn:aws:iam::*:user/*"}}`)), leavesNotKnown},
		{"two Denies leaving two accounts", denyLeaves(anyAWSPrincipal, denyAll(`{"StringNotEquals":{"aws:PrincipalAccount":"`+one+`"}}`), denyAll(`{"StringNotEquals":{"aws:PrincipalAccount":"`+two+`"}}`)), leavesNobody},
		{"an Allow of another account", denyLeaves(`{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::`+three+`:root"},"Action":"sts:AssumeRole"}`, denyAll(`{"StringNotEquals":{"aws:PrincipalAccount":"`+one+`"}}`)), leavesNobody},
	}
}

func TestADenyThatLeavesOneAccount(t *testing.T) {
	for _, c := range denyLeavesFamily() {
		t.Run(c.name, func(t *testing.T) {
			a := admits(c.policy, nil)
			if a.Error != "" {
				t.Fatalf("the policy is refused: %s", a.Error)
			}
			neverAnyoneOnAWS(t, a)
			c.want(t, a)
		})
	}
}

// Only the accounts every Deny leaves are said to get in, and declared:
// with the one account two Denies both spare the reader's, the door is not
// known, since who can act in a whole account is not followed, and no
// account a Deny refuses is counted as an outsider.
func TestAccountsADenyRefusesAreNotNamed(t *testing.T) {
	policy := denyLeaves(anyAWSPrincipal, denyAll(`{"StringNotEquals":{"aws:PrincipalAccount":["`+two+`","`+one+`"]}}`), denyAll(`{"StringNotEquals":{"aws:PrincipalAccount":["`+one+`","`+three+`"]}}`))
	for _, c := range []struct{ owners, place, state, basis string }{{"", "outsider", "exact", "pinned"}, {"aws:" + one, "anyone", "unknown", "callers-not-followed"}, {"aws:" + two, "outsider", "exact", "pinned"}} {
		pops, _ := awsPopulations(answerOf(t, AdmitsFor(policy, []byte(c.owners))))
		if len(pops) != 1 || pops[0].Place != c.place || pops[0].State != c.state || pops[0].Basis != c.basis || !slices.Equal(ownerLabels(pops[0]), []string{"aws:" + one}) {
			t.Errorf("with %q declared, the AWS principals are %+v, want %s, %s, %s, aws:%s alone", c.owners, pops, c.place, c.state, c.basis, one)
		}
	}
}

// Of two Allows, the one of any AWS principal is held to the account the
// Deny leaves, and the one of another account is refused whole.
func TestADenyThatLeavesOneAccountBesideTwoAllows(t *testing.T) {
	a := admits(denyLeaves(anyAWSPrincipal, `{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::999988887777:root"},"Action":"sts:AssumeRole"}`, denyAll(`{"StringNotEquals":{"aws:PrincipalAccount":"444455556666"}}`)), nil)
	neverAnyoneOnAWS(t, a)
	pops, placements := awsPopulations(a)
	if len(placements) != 2 {
		t.Fatalf("%d grants of AWS principals, want 2", len(placements))
	}
	if len(pops) != 1 || !slices.Equal(ownerLabels(pops[0]), []string{"aws:444455556666"}) || pops[0].Place != ring.Outsider.String() {
		t.Errorf("the AWS principals are %+v, want the one account the Deny leaves", pops)
	}
	if !slices.ContainsFunc(placements, func(p []string) bool { return slices.Equal(p, []string{ring.Nobody.String()}) }) {
		t.Errorf("the Allow of 999988887777 is placed %q, want nobody", placements)
	}
}

// A Deny that leaves no AWS principal through sts:AssumeRole moves nothing
// of who gets in: one on another action, as sts:TagSession, refuses only
// the tags, and any AWS principal still assumes the role.
func TestADenyOnAnotherActionLeavesAnyoneOnAWS(t *testing.T) {
	a := admits(denyLeaves(anyAWSPrincipal, `{"Effect":"Deny","Principal":"*","Action":"sts:TagSession","Condition":{"StringNotEquals":{"aws:PrincipalAccount":"444455556666"}}}`), nil)
	pops, _ := awsPopulations(a)
	if len(pops) != 1 || pops[0].Place != ring.Platform.String() || pops[0].State != ring.StateExact.String() {
		t.Errorf("the AWS principals are %+v, want anyone on AWS, exact", pops)
	}
}

// A Deny read exactly that leaves callers of every account but those it
// names leaves anyone on AWS, as the Allow says: one of an account, an
// Organization or an external ID, of one kind of principal, or of the
// principals of one name in any account, whom anyone may make under
// another. So does one that leaves such callers of an Allow that takes one
// external ID, or one kind of principal.
func TestADenyThatLeavesEveryOtherAccountLeavesAnyoneOnAWS(t *testing.T) {
	externalID, users := allowUnder(`{"StringEquals":{"sts:ExternalId":"known"}}`), allowUnder(`{"StringEquals":{"aws:PrincipalType":"User"}}`)
	for _, c := range []struct{ allow, condition string }{
		{anyAWSPrincipal, `{"StringEquals":{"aws:PrincipalAccount":["` + one + `","` + two + `"]}}`},
		{anyAWSPrincipal, `{"StringLike":{"aws:PrincipalAccount":"` + one + `"}}`},
		{anyAWSPrincipal, `{"StringEquals":{"aws:PrincipalArn":"arn:aws:iam::` + one + `:role/ci"}}`},
		{anyAWSPrincipal, `{"StringLike":{"aws:PrincipalArn":"arn:aws:iam::` + one + `:*"}}`},
		{anyAWSPrincipal, `{"StringLike":{"aws:PrincipalArn":"arn:aws:iam::*:role/deploy"}}`},
		{anyAWSPrincipal, `{"StringLike":{"aws:PrincipalArn":["arn:aws:iam::*:user/*","*:root"]}}`},
		{anyAWSPrincipal, `{"StringLike":{"aws:PrincipalArn":"arn:aws:iam::*:role/*"}}`},
		{anyAWSPrincipal, `{"StringEquals":{"aws:PrincipalOrgID":"o-a1b2c3d4e5"}}`},
		{anyAWSPrincipal, `{"StringLike":{"aws:PrincipalOrgID":"o-*"}}`},
		{anyAWSPrincipal, `{"StringEquals":{"sts:ExternalId":"known"}}`},
		{anyAWSPrincipal, `{"StringEquals":{"aws:PrincipalType":"User"}}`},
		{anyAWSPrincipal, `{"StringEquals":{"sts:ExternalId":"known"},"StringLike":{"aws:PrincipalAccount":"????????????"}}`},
		{externalID, `{"StringEquals":{"aws:PrincipalAccount":"` + one + `"}}`},
		{externalID, `{"StringEquals":{"sts:ExternalId":"another"}}`},
		{externalID, `{"StringLike":{"aws:PrincipalArn":"arn:aws:iam::*:user/*"}}`},
		{users, `{"StringEquals":{"aws:PrincipalAccount":"` + one + `"}}`},
		{users, `{"StringLike":{"aws:PrincipalArn":"arn:aws:iam::*:role/*"}}`},
	} {
		pops, _ := awsPopulations(admits(denyLeaves(c.allow, denyAll(c.condition)), nil))
		if len(pops) != 1 || pops[0].Place != ring.Platform.String() || pops[0].State != ring.StateExact.String() {
			t.Errorf("%s beside a Deny under %s: the AWS principals are %+v, want anyone on AWS, exact", c.allow, c.condition, pops)
		}
	}
}

// The door a scan reads: a role of 111122223333 whose trust lets in any
// AWS principal beside a Deny leaving 444455556666 is a door to that
// account, whose way asks whether it is the reader's, never one open to
// anyone on AWS.
func TestADoorADenyLeavesToOneAccount(t *testing.T) {
	policy := denyLeaves(anyAWSPrincipal, denyAll(`{"StringNotEquals":{"aws:PrincipalAccount":"444455556666"}}`))
	f := oneRoleFindings(t, oneRoleBundle(t, policy, "111122223333", "", ""), "")
	var a Answer
	if err := json.Unmarshal(f.Roles[0].Answer, &a); err != nil {
		t.Fatal(err)
	}
	neverAnyoneOnAWS(t, a)
	leavesNamed(t, a, "aws:444455556666")
	pops, _ := awsPopulations(a)
	if len(pops) != 1 || pops[0].Way == nil || !slices.ContainsFunc(pops[0].Way.Questions, func(q Question) bool { return q.Declaration == "aws:444455556666" }) {
		t.Errorf("the door's way asks %+v, want whether 444455556666 is the reader's", pops)
	}
}

// leftToDeclared is whether the AWS principals of an answer are the one
// account a Deny leaves, declared, whose own principals no read follows.
func leftToDeclared(pops []Population) bool {
	return len(pops) == 1 && pops[0].Place == ring.Anyone.String() && pops[0].Basis == ring.CallersNotFollowed.String() && len(pops[0].Owners) == 1 && pops[0].Owners[0].Declared
}

// An answer kept says what its Denies leave again when re-marked: over the
// family, with no owner, each account it names, another, the organisation,
// and two of them at upload and now, the answer kept re-marked with the
// owners now is the answer AdmitsFor gives with them, byte for byte, never
// a decline, and declaring the account a Deny leaves moves its door to one
// whose callers are not followed.
func TestRemarkSaysAgainWhatADenyLeaves(t *testing.T) {
	owners := []string{"", "aws:" + one, "aws:" + two, "aws:" + three, "aws:o-a1b2c3d4e5", "aws:" + one + "\naws:o-a1b2c3d4e5"}
	compared, moved := 0, 0
	for _, c := range denyLeavesFamily() {
		for _, u := range owners {
			kept := AdmitsFor(c.policy, []byte(u))
			for _, n := range owners {
				got, want := remarkNow(kept, n), asPlacedAgain(AdmitsFor(c.policy, []byte(n)))
				if !bytes.Equal(got, want) {
					at := firstDifference(got, want)
					t.Fatalf("%s, kept with %q, re-marked with %q:\n...%s...\nAdmitsFor\n...%s...", c.name, u, n, around(got, at), around(want, at))
				}
				compared++
			}
		}
	}
	a := answerOf(t, remarkNow(AdmitsFor(denyLeaves(anyAWSPrincipal, denyAll(`{"StringNotEquals":{"aws:PrincipalAccount":"`+one+`"}}`)), nil), "aws:"+one))
	pops, _ := awsPopulations(a)
	if leftToDeclared(pops) {
		moved++
	}
	if moved == 0 {
		t.Errorf("declaring %s did not move the door its Deny leaves to its callers not followed: %+v", one, pops)
	}
	t.Logf("%d answers re-marked, each AdmitsFor's", compared)
}

// What a scan says of a role a Deny leaves to one account, the re-mark the
// WebAssembly engine makes of it says again. Over the family, each policy
// the trust of a role a scan reads from an account that no Organization is
// said of, that AWS said is in none, and that is in one, the scan never
// says anyone on AWS, and the answer it kept with each owners at upload,
// in each form a caller keeps it in, re-marked with each owners now, is
// the scan's own answer with the owners now, byte for byte, never a
// decline. Declaring the account the Deny leaves moves the scan's door to
// the reader's own, and so the re-mark's.
func TestRemarkOfAScanSaysAgainWhatADenyLeaves(t *testing.T) {
	const leftOrganisation = "aws:o-a1b2c3d4e5"
	bundles := []struct {
		name string
		edit func(map[string]any)
	}{
		{"no Organization said", nil},
		{"in no Organization", statusOnly("not-a-member")},
		{"in an Organization", organizationMember(management, nil)},
	}
	owners := []string{"", "aws:" + one, "aws:" + two, "aws:" + bundleAccount, "aws:" + orgID, leftOrganisation, "not:aws:" + one, "aws:" + one + "\n" + leftOrganisation}
	compared, moved := 0, 0
	for _, c := range denyLeavesFamily() {
		for _, b := range bundles {
			t.Run(c.name+", "+b.name, func(t *testing.T) {
				bundle, scanned := bundleOf(t, b.edit, testRole{"deploy", string(c.policy)}), map[string][]byte{}
				for _, o := range owners {
					f := findingsOf(t, bundle, o)
					if f.Error != "" || len(f.Roles) != 1 {
						t.Fatalf("owners %+q: error %q, %d roles", o, f.Error, len(f.Roles))
					}
					neverAnyoneOnAWS(t, answerOf(t, f.Roles[0].Answer))
					scanned[o] = f.Roles[0].Answer
				}
				for _, u := range owners {
					for _, n := range owners {
						want := asPlacedAgain(roleUnkeyed(t, scanned[n]))
						for _, kf := range keptForms {
							got := unkeyed(remarkNow(kf.form(t, scanned[u]), n))
							if !bytes.Equal(got, want) {
								at := firstDifference(got, want)
								t.Fatalf("kept %s with %+q, re-marked with %+q:\n...%s...\nthe scan\n...%s...", kf.name, u, n, around(got, at), around(want, at))
							}
							compared++
						}
					}
				}
				if c.name != "StringNotEquals on aws:PrincipalAccount" {
					return
				}
				if pops, _ := awsPopulations(answerOf(t, scanned["aws:"+one])); leftToDeclared(pops) {
					moved++
				} else {
					t.Errorf("declaring %s, the scan places the door its Deny leaves %+v, want its callers not followed", one, pops)
				}
			})
		}
	}
	if moved != len(bundles) {
		t.Errorf("declaring %s moved the door its Deny leaves to its callers not followed in %d of %d scans", one, moved, len(bundles))
	}
	t.Logf("%d answers of a scan re-marked, each the scan's", compared)
}

// spares reads a Deny's alternatives only from conditions an answer of this
// build writes for one read whole as sparing: each under a negated
// comparison on a tenancy claim, its values a list of quoted texts. An
// answer kept with anything else, as one a hand altered, spares nothing,
// so a re-mark reads the Deny as one not read whole and the caption it
// kept declines it (settledAgain).
func TestSparesReadsOnlyTheConditionsAnAnswerWrites(t *testing.T) {
	const account = `stringnotequals aws:principalaccount ["444455556666"]`
	for _, c := range []struct {
		name   string
		unread []string
		whole  bool
		want   int
	}{
		{"an account", []string{account}, true, 1},
		{"an account or an organisation", []string{account, `stringnotequals aws:principalorgid ["o-a1b2c3d4e5"]`}, true, 2},
		{"a statement not read whole", []string{account}, false, -1},
		{"no condition", nil, true, -1},
		{"values not a list", []string{`stringnotequals aws:principalaccount 444455556666`}, true, -1},
		{"a comparison, not its negation", []string{`stringequals aws:principalaccount ["444455556666"]`}, true, -1},
		{"one of two not read", []string{account, `bool aws:multifactorauthpresent ["false"]`}, true, -1},
	} {
		got, ok := spares(denyRead{unread: c.unread, whole: c.whole})
		if c.want < 0 && ok || c.want >= 0 && (!ok || len(got) != c.want) {
			t.Errorf("%s: spares %+v, %v; want %d alternatives", c.name, got, ok, c.want)
		}
	}
	// a kept Deny whose caption says it spares, beside conditions this
	// build does not write, is declined, never read as sparing
	policy := denyLeaves(anyAWSPrincipal, denyAll(`{"StringNotEquals":{"aws:PrincipalAccount":"`+one+`"}}`))
	kept := answerOf(t, AdmitsFor(policy, nil))
	for i, g := range kept.Grants {
		if g.Caption == sparesCaption {
			kept.Grants[i].Unread = []string{`stringnotequals aws:principalaccount 444455556666`}
		}
	}
	altered, err := json.Marshal(kept)
	if err != nil {
		t.Fatal(err)
	}
	if _, declined := declinedOf(remarkNow(altered, "")); !declined {
		t.Errorf("an answer whose sparing Deny keeps conditions this build does not write was re-marked")
	}
}

// aDenyLeft is the finding of a role trusting an Allow of any AWS principal
// beside denies, each a Deny on "*" under the condition written: read with
// nobody declared, as a scan writes it.
func aDenyLeft(t *testing.T, denies ...string) Finding {
	t.Helper()
	statements := []string{anyAWSPrincipal}
	for _, d := range denies {
		statements = append(statements, denyAll(d))
	}
	return oneFindingOf(t, denyLeaves(statements...))
}

// oneFindingOf is the one finding a scan gives a role that trusts policy.
func oneFindingOf(t *testing.T, policy []byte) Finding {
	t.Helper()
	f := findingsOf(t, bundleOf(t, nil, testRole{"deploy", string(policy)}), "")
	if f.Error != "" || len(f.Roles) != 1 {
		t.Fatalf("error %q, %d roles", f.Error, len(f.Roles))
	}
	pops, _ := awsPopulations(answerOf(t, f.Roles[0].Answer))
	if len(pops) != 1 || pops[0].Finding == nil || !isKey(pops[0].Finding.ID) || !isKey(pops[0].Finding.PairingKey) {
		t.Fatalf("the AWS principals are %+v, want one with a finding and its keys", pops)
	}
	return *pops[0].Finding
}

// recipeOf is the id a reader recomputes from what finding f of an AWS
// principal writes, its condition and then its unread, an empty array where
// it writes none.
func recipeOf(t *testing.T, f Finding) string {
	t.Helper()
	return recipe(t, f.Rule, pinnedRole, "aws:sts", append(slices.Clone(f.Condition), f.Unread...))
}

// The id of a finding the Denies of its policy decide is made from what
// they leave: a decision a reader made about one outsider is not another's
// once the Deny is edited to leave that one, and the pairing key says the
// two are one way in, before and after. Two Denies that leave the same
// callers, however written, give one id, and it is the recipe's.
func TestAFindingIsNamedByWhatTheDeniesLeave(t *testing.T) {
	account := func(ids ...string) string {
		return `{"StringNotEquals":{"aws:PrincipalAccount":["` + strings.Join(ids, `","`) + `"]}}`
	}
	arn := func(resource string) string {
		return `{"ArnNotLike":{"aws:PrincipalArn":"arn:aws:iam::` + one + `:` + resource + `"}}`
	}
	const accountOrOrg = `{"StringNotEquals":{"aws:PrincipalAccount":"` + one + `","aws:PrincipalOrgID":"o-a1b2c3d4e5"}}`
	const org = `{"StringNotEquals":{"aws:PrincipalOrgID":"o-a1b2c3d4e5"}}`
	seen := map[string]string{}
	pairing := aDenyLeft(t, account(one)).PairingKey
	for _, c := range []struct {
		name      string
		denies    []string
		condition []string
	}{
		{"one account", []string{account(one)}, []string{`deny unless aws:principalaccount="` + one + `"`}},
		{"another account", []string{account(three)}, []string{`deny unless aws:principalaccount="` + three + `"`}},
		{"both", []string{account(one, three)}, nil},
		{"some roles of the account", []string{arn("role/ci-*")}, nil},
		{"every principal of the account", []string{arn("*")}, nil},
		{"the account or an organisation", []string{accountOrOrg}, []string{`deny unless aws:principalaccount="` + one + `" or aws:principalorgid="o-a1b2c3d4e5"`}},
		{"the account, in an organisation", []string{account(one), org}, []string{`deny unless aws:principalaccount="` + one + `"`, `deny unless aws:principalorgid="o-a1b2c3d4e5"`}},
	} {
		f := aDenyLeft(t, c.denies...)
		if other, ok := seen[f.ID]; ok {
			t.Errorf("%s: the id is the one of %s, %s", c.name, other, f.ID)
		}
		seen[f.ID] = c.name
		if f.PairingKey != pairing {
			t.Errorf("%s: the pairing key moved with the Deny", c.name)
		}
		if c.condition != nil && !slices.Equal(f.Condition, c.condition) {
			t.Errorf("%s: the condition is %q, want %q", c.name, f.Condition, c.condition)
		}
		if want := recipeOf(t, f); f.ID != want {
			t.Errorf("%s: the id is %s, and the recipe over the finding's condition and unread gives %s", c.name, f.ID, want)
		}
	}
	for _, c := range []struct {
		name string
		a, b []string
	}{
		{"IfExists, and a pattern with no wildcard", []string{account(one)}, []string{`{"StringNotLikeIfExists":{"aws:PrincipalAccount":"` + one + `"}}`}},
		{"the accounts in another order, one twice", []string{account(one, three)}, []string{account(three, one, three)}},
		{"the Denies in another order", []string{account(one, three), account(one, two)}, []string{account(two, one), account(three, one)}},
	} {
		if a, b := aDenyLeft(t, c.a...), aDenyLeft(t, c.b...); a.ID != b.ID {
			t.Errorf("%s: two ids, %s of %q and %s of %q", c.name, a.ID, a.Condition, b.ID, b.Condition)
		}
	}
}

// A finding whose answer no Deny of its policy changes keeps the id the
// Allow alone gives it, which is the one every release gave it: the
// decisions kept on it stay on it, whatever is written beside it.
func TestAFindingNoDenyChangesKeepsItsID(t *testing.T) {
	allow := `{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::` + one + `:root"},"Action":"sts:AssumeRole"}`
	alone := oneFindingOf(t, denyLeaves(allow))
	if want := recipe(t, alone.Rule, pinnedRole, "aws:sts", []string{`aws:principalaccount="` + one + `"`}); alone.ID != want {
		t.Fatalf("the Allow alone gives the id %s, and the recipe %s", alone.ID, want)
	}
	for _, condition := range []string{
		`{"StringNotEquals":{"aws:PrincipalAccount":"` + one + `"}}`,
		`{"StringNotEquals":{"aws:PrincipalAccount":["` + one + `","` + two + `"]}}`,
		`{"StringNotEquals":{"aws:PrincipalAccount":"` + one + `","aws:PrincipalOrgID":"o-a1b2c3d4e5"}}`,
		`{"ArnNotLike":{"aws:PrincipalArn":"arn:aws:iam::` + one + `:role/ci-*"}}`,
		`{"StringNotLike":{"aws:PrincipalAccount":"4444*"}}`,
		`{"StringEquals":{"aws:PrincipalAccount":"` + three + `"}}`,
		`{"Bool":{"aws:MultiFactorAuthPresent":"false"}}`,
	} {
		if f := oneFindingOf(t, denyLeaves(allow, denyAll(condition))); f.ID != alone.ID || f.PairingKey != alone.PairingKey || !slices.Equal(f.Condition, alone.Condition) {
			t.Errorf("beside a Deny under %s the finding is %s of %q, want %s of %q", condition, f.ID, f.Condition, alone.ID, alone.Condition)
		}
	}
	anyone := oneFindingOf(t, denyLeaves(anyAWSPrincipal))
	if f := oneFindingOf(t, denyLeaves(anyAWSPrincipal, denyAll(`{"StringEquals":{"aws:PrincipalAccount":"`+three+`"}}`))); f.ID != anyone.ID {
		t.Errorf("beside a Deny of one account the finding of anyone on AWS is %s of %q, want %s", f.ID, f.Condition, anyone.ID)
	}
}

// A re-mark keys a finding as the scan does: over the family, the answer a
// scan kept, marked again with other owners, gives each finding it kept the
// id the scan gives it with those owners, and writes the same condition of
// each it finds only now.
func TestRemarkKeysAFindingADenyDecidesAsTheScan(t *testing.T) {
	keyed, met := 0, 0
	for _, c := range denyLeavesFamily() {
		bundle, scanned := bundleOf(t, nil, testRole{"deploy", string(c.policy)}), map[string]Answer{}
		owners := []string{"", "aws:" + one, "aws:" + two}
		for _, o := range owners {
			scanned[o] = answerOf(t, findingsOf(t, bundle, o).Roles[0].Answer)
		}
		for _, u := range owners {
			kept, err := json.Marshal(scanned[u])
			if err != nil {
				t.Fatal(err)
			}
			for _, n := range owners {
				was, _ := awsPopulations(scanned[u])
				got, _ := awsPopulations(answerOf(t, remarkNow(kept, n)))
				want, _ := awsPopulations(scanned[n])
				if len(got) != len(want) {
					t.Fatalf("%s: %d populations re-marked, %d scanned", c.name, len(got), len(want))
				}
				for i := range want {
					w, g := want[i].Finding, got[i].Finding
					if (w == nil) != (g == nil) {
						t.Errorf("%s, kept with %q, re-marked with %q: finding %+v, the scan's %+v", c.name, u, n, g, w)
					}
					if w == nil || g == nil {
						continue
					}
					if !slices.Equal(g.Condition, w.Condition) {
						t.Errorf("%s, kept with %q, re-marked with %q: condition %q, the scan's %q", c.name, u, n, g.Condition, w.Condition)
					}
					if was[i].Finding == nil {
						met++
						continue
					}
					if keyed++; g.ID != w.ID || g.ID != recipeOf(t, *g) {
						t.Errorf("%s, kept with %q, re-marked with %q: id %s, the scan's %s", c.name, u, n, g.ID, w.ID)
					}
				}
			}
		}
	}
	if keyed == 0 || met == 0 {
		t.Errorf("%d findings kept and %d met only now, want some of each", keyed, met)
	}
}

// The words of a grant a Deny holds say it of the statement: that the
// Deny holds it to those it spares where the rings read whom, and that who
// is spared is not read where they do not, as beside a NotPrincipal; of an
// Allow under a condition of its own as of one with none; with no token
// offered as admitted, since the Deny may refuse it. An Allow whose every
// caller the Deny spares is said as without it. A re-mark says the same.
func TestTheWordsOfAGrantADenyHoldsAreOfItsStatement(t *testing.T) {
	account := func(ids ...string) string {
		return denyAll(`{"StringNotEquals":{"aws:PrincipalAccount":["` + strings.Join(ids, `","`) + `"]}}`)
	}
	notPrincipal := `{"Effect":"Deny","NotPrincipal":{"AWS":"arn:aws:iam::` + one + `:root"},"Action":"sts:AssumeRole"}`
	for _, c := range []struct {
		name, sentence, caption string
		held                    bool
		policy                  []byte
	}{
		{"one Deny", "This statement names every AWS principal; a Deny of this policy holds it to those it spares.", "", true, denyLeaves(anyAWSPrincipal, account(one))},
		{"two Denies", "This statement names every AWS principal; Denies of this policy hold it to those they spare.", "", true, denyLeaves(anyAWSPrincipal, account(one, two), account(one))},
		{"a pattern that names no account", "This statement names every AWS principal; a Deny of this policy holds it to those it spares.", "", true, denyLeaves(anyAWSPrincipal, denyAll(`{"StringNotLike":{"aws:PrincipalAccount":"4444*"}}`))},
		{"NotPrincipal", "This statement names every AWS principal; " + deniedUnreadWords + ".", "", true, denyLeaves(anyAWSPrincipal, notPrincipal)},
		{"one of two accounts", "This statement names any AWS principal whose aws:principalaccount is one of 111122223333, 444455556666; a Deny of this policy holds it to those it spares.", nobodyHeldNow, true, denyLeaves(allowUnder(`{"StringEquals":{"aws:PrincipalAccount":["`+one+`","`+two+`"]}}`), account(one))},
		{"an external ID beside NotPrincipal", "This statement names any AWS principal whose sts:externalid is known; " + deniedUnreadWords + ".", nobodyHeldNow, true, denyLeaves(allowUnder(`{"StringEquals":{"sts:ExternalId":"known"}}`), notPrincipal)},
		{"an organisation's paths", "This statement names any AWS principal of the organisation o-a1b2c3d4e5 that aws:PrincipalOrgPaths names" + pathWords + " A Deny of this policy holds it to those it spares.", pathCaption, true, denyLeaves(allowUnder(`{"ForAnyValue:StringLike":{"aws:PrincipalOrgPaths":"o-a1b2c3d4e5/*"}}`), account(one))},
		{"two accounts, one matched by a pattern", "This statement names any AWS principal whose aws:principalaccount is one of 111122223333, 444455556666; a Deny of this policy holds it to those it spares.", nobodyHeldNow, true, denyLeaves(allowUnder(`{"StringEquals":{"aws:PrincipalAccount":["`+one+`","`+two+`"]}}`), denyAll(`{"StringNotLike":{"aws:PrincipalAccount":"4444*"}}`))},
		{"a role, beside two of its account", "This statement names any AWS principal whose aws:principalaccount is 444455556666 and whose aws:principalarn matches arn:aws:iam::444455556666:role/ci-*; a Deny of this policy holds it to those it spares.", nobodyHeldNow, true, denyLeaves(`{"Effect":"Allow","Principal":{"AWS":"`+one+`"},"Action":"sts:AssumeRole","Condition":{"StringLike":{"aws:PrincipalArn":"arn:aws:iam::`+one+`:role/ci-*"}}}`, denyAll(`{"ArnNotEquals":{"aws:PrincipalArn":["arn:aws:iam::`+one+`:role/ci-a","arn:aws:iam::`+one+`:role/deploy"]}}`))},
		{"an account, beside one role of it", "This statement names any AWS principal whose aws:principalaccount is 444455556666; a Deny of this policy holds it to those it spares.", nobodyHeldNow, true, denyLeaves(allowOf(`"`+one+`"`), denyAll(`{"ArnNotEquals":{"aws:PrincipalArn":"arn:aws:iam::`+one+`:role/ci"}}`))},
		{"the role a pattern spares", "This role admits any AWS principal whose aws:principalaccount is 444455556666 and whose aws:principalarn is arn:aws:iam::444455556666:role/ci.", nobodyHeldNow, false, denyLeaves(allowOf(`"arn:aws:iam::`+one+`:role/ci"`), denyAll(`{"ArnNotLike":{"aws:PrincipalArn":["arn:aws:iam::*:role/c?","arn:aws:iam::`+two+`:role/x"]}}`))},
		{"the pattern it spares", "This role admits any AWS principal whose aws:principalarn matches arn:aws:iam::444455556666:role/ci-*.", nobodyHeldNow, false, denyLeaves(allowUnder(`{"StringLike":{"aws:PrincipalArn":"arn:aws:iam::`+one+`:role/ci-*"}}`), denyAll(`{"ArnNotLike":{"aws:PrincipalArn":["arn:aws:iam::`+one+`:role/ci-*","arn:aws:iam::`+two+`:role/x"]}}`))},
		{"the account it leaves", "This role admits any AWS principal whose aws:principalaccount is 444455556666.", nobodyHeldNow, false, denyLeaves(allowUnder(`{"StringEquals":{"aws:PrincipalAccount":"`+one+`"}}`), account(one))},
	} {
		t.Run(c.name, func(t *testing.T) {
			kept := AdmitsFor(c.policy, nil)
			for _, answer := range [][]byte{kept, remarkNow(kept, "aws:"+one), remarkNow(kept, "aws:"+two)} {
				said := 0
				for _, g := range answerOf(t, answer).Grants {
					if g.Issuer != string(aws.AWSPrincipalIssuer) || g.Effect != "Allow" {
						continue
					}
					said++
					if g.Sentence != c.sentence || g.Caption != c.caption || (g.Witness == "") != c.held || (g.WitnessCaption == "") != c.held {
						t.Errorf("says %q, captioned %q, with the token %q; want %q, captioned %q, a token %v", g.Sentence, g.Caption, g.Witness, c.sentence, c.caption, !c.held)
					}
				}
				if said != 1 {
					t.Errorf("%d grants of AWS principals, want 1", said)
				}
			}
		})
	}
}

// nobodyHeldNow is the caption of a grant read exactly that names someone.
const nobodyHeldNow = "Who holds those identities now is not computed here: no network request is made."

// quotedOf is the JSON strings of n values, value's of each index.
func quotedOf(n int, value func(i int) string) string {
	quoted := make([]string, n)
	for i := range quoted {
		quoted[i] = `"` + value(i) + `"`
	}
	return strings.Join(quoted, ",")
}

// The n accounts, roles of one account and organisations the sizes are
// measured over.
func nthAccount(i int) string      { return fmt.Sprintf("%012d", 444400000000+i) }
func nthRole(i int) string         { return fmt.Sprintf("arn:aws:iam::444455556666:role/r%04d", i) }
func nthOrganisation(i int) string { return fmt.Sprintf("o-%010d", i) }

// allowOf is an Allow through sts:AssumeRole of the AWS principals listed.
func allowOf(principals string) string {
	return `{"Effect":"Allow","Principal":{"AWS":[` + principals + `]},"Action":"sts:AssumeRole"}`
}

// waysInOf are the ways of an answer's AWS principals, each with its
// population's finding.
func waysInOf(a Answer) (hows []string, conditions [][]string) {
	pops, _ := awsPopulations(a)
	for _, p := range pops {
		hows = append(hows, p.Way.How.Sentence)
		if p.Finding != nil {
			conditions = append(conditions, p.Finding.Condition)
		}
	}
	return hows, conditions
}

// What is said of a way in that a Deny leaves grows with the policy, never
// with its principals times the values its Denies list: of an Allow of n
// accounts beside a Deny that spares the same n, each way in carries its own
// account. So does the answer re-marked. Counted in bytes: twice the policy
// is at most a little over twice the answer, where one that repeats every
// value in every way is four times it.
func TestAnAnswerBesideADenyGrowsWithItsPolicy(t *testing.T) {
	for _, c := range []struct {
		name   string
		policy func(n int) []byte
	}{
		{"accounts", func(n int) []byte {
			return denyLeaves(allowOf(quotedOf(n, nthAccount)), denyAll(`{"StringNotEquals":{"aws:PrincipalAccount":[`+quotedOf(n, nthAccount)+`]}}`))
		}},
		{"roles of one account", func(n int) []byte {
			return denyLeaves(allowOf(quotedOf(n, nthRole)), denyAll(`{"ArnNotEquals":{"aws:PrincipalArn":[`+quotedOf(n, nthRole)+`]}}`))
		}},
		{"accounts, or an organisation", func(n int) []byte {
			return denyLeaves(allowOf(quotedOf(n, nthAccount)), denyAll(`{"StringNotEquals":{"aws:PrincipalAccount":[`+quotedOf(n, nthAccount)+`],"aws:PrincipalOrgID":["o-a1b2c3d4e5","o-f6a7b8c9d0"]}}`))
		}},
		{"accounts, by patterns over every account", func(n int) []byte {
			return denyLeaves(allowOf(quotedOf(n, nthAccount)), denyAll(`{"ArnNotLike":{"aws:PrincipalArn":[`+quotedOf(n, func(i int) string { return fmt.Sprintf("arn:aws:iam::*:role/r%04d", i) })+`]}}`))
		}},
		{"accounts, by patterns with a wildcard before each", func(n int) []byte {
			return denyLeaves(allowOf(quotedOf(n, nthAccount)), denyAll(`{"ArnNotLike":{"aws:PrincipalArn":[`+quotedOf(n, func(i int) string { return "arn:*:iam::" + nthAccount(i) + ":role/x" })+`]}}`))
		}},
		{"accounts, by one long pattern", func(n int) []byte {
			return denyLeaves(allowOf(quotedOf(n, nthAccount)), denyAll(`{"ArnNotLike":{"aws:PrincipalArn":"arn:aws:iam::*:role/`+strings.Repeat("x", 15*n)+`"}}`))
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			before, remarkedBefore := 0, 0
			for _, n := range []int{250, 500, 1000} {
				policy := c.policy(n)
				answer := AdmitsFor(policy, nil)
				remarked := remarkNow(answer, "aws:"+one)
				t.Logf("n = %d: a policy of %d bytes, an answer of %d, re-marked %d", n, len(policy), len(answer), len(remarked))
				if _, declined := declinedOf(remarked); declined {
					t.Fatalf("n = %d: the answer is declined", n)
				}
				if before > 0 && (len(answer)*10 > before*22 || len(remarked)*10 > remarkedBefore*22) {
					t.Errorf("n = %d: the answer is %d bytes and re-marked %d, where half the policy gives %d and %d", n, len(answer), len(remarked), before, remarkedBefore)
				}
				before, remarkedBefore = len(answer), len(remarked)
			}
		})
	}
}

// saidOfDenies is how many bytes the ways and the findings' conditions of
// an answer's AWS principals take.
func saidOfDenies(t *testing.T, policy []byte) int {
	t.Helper()
	size := 0
	pops, _ := awsPopulations(admits(policy, nil))
	for _, p := range pops {
		how, err := json.Marshal(p.Way.How)
		if err != nil {
			t.Fatal(err)
		}
		size += len(how)
		if p.Finding != nil {
			for _, c := range p.Finding.Condition {
				size += len(c)
			}
		}
	}
	return size
}

// What a way in and its finding say of the Denies grows with the policy
// whatever the Denies are: many of them, a list of Organizations, or a
// list every one of many Allows of any AWS principal is held to. The owners
// each of these ways names are apart: each is one the rings place.
func TestWhatIsSaidOfTheDeniesGrowsWithThePolicy(t *testing.T) {
	for _, c := range []struct {
		name   string
		policy func(n int) []byte
	}{
		{"a Deny for each of many organisations, beside one they all spare", func(n int) []byte {
			statements := []string{allowOf(quotedOf(n, nthAccount))}
			for i := range n / 4 {
				statements = append(statements, denyAll(`{"StringNotEquals":{"aws:PrincipalOrgID":["`+nthOrganisation(n)+`","`+nthOrganisation(i)+`"]}}`))
			}
			return denyLeaves(statements...)
		}},
		{"organisations", func(n int) []byte {
			return denyLeaves(allowOf(quotedOf(n, nthAccount)), denyAll(`{"StringNotEquals":{"aws:PrincipalOrgID":[`+quotedOf(n, nthOrganisation)+`]}}`))
		}},
		{"many Allows of any AWS principal", func(n int) []byte {
			return denyLeaves(append(slices.Repeat([]string{anyAWSPrincipal}, n/4), denyAll(`{"StringNotEquals":{"aws:PrincipalAccount":[`+quotedOf(n, nthAccount)+`]}}`))...)
		}},
	} {
		before := 0
		for _, n := range []int{60, 120, 240} {
			size := saidOfDenies(t, c.policy(n))
			t.Logf("%s, n = %d: %d bytes", c.name, n, size)
			if size == 0 || before > 0 && size*10 > before*22 {
				t.Errorf("%s, n = %d: the ways and conditions are %d bytes, where half the policy gives %d", c.name, n, size, before)
			}
			before = size
		}
	}
}

// The findings of roles that each trust a policy as long as AWS stores one,
// 8,192 characters, or of many that trust one near the 2,048 it stores by
// default, are under the 25 MiB a scan's may take (Remark), by the share
// each case names, where the Deny spares by accounts or ARNs. It is not so of
// one that lists as many organisations as the Allow does accounts: every
// account's row writes each of them, and a few such roles pass the bound.
func TestRolesOfAFullPolicyStayFarUnderTheBound(t *testing.T) {
	const bound = 25 << 20
	accountsBeside := func(n int, condition string) []byte {
		return denyLeaves(allowOf(quotedOf(n, nthAccount)), denyAll(condition))
	}
	arnsNotLike := func(n int, value func(i int) string) string {
		return `{"ArnNotLike":{"aws:PrincipalArn":[` + quotedOf(n, value) + `]}}`
	}
	for _, c := range []struct {
		name                string
		policy              []byte
		bytes, roles, share int
	}{
		{"the accounts the Deny spares", accountsBeside(265, `{"StringNotEquals":{"aws:PrincipalAccount":[`+quotedOf(265, nthAccount)+`]}}`), 8174, 5, 4},
		{"patterns over every account", accountsBeside(185, arnsNotLike(185, func(i int) string { return fmt.Sprintf("arn:aws:iam::*:role/r%04d", i) })), 8170, 5, 4},
		{"patterns with a wildcard before each account", accountsBeside(166, arnsNotLike(166, func(i int) string { return "arn:*:iam::" + nthAccount(i) + ":role/x" })), 8183, 5, 4},
		{"sixty roles, thirty names of role in any account", accountsBeside(60, arnsNotLike(30, func(i int) string { return fmt.Sprintf("arn:aws:iam::*:role/deploy-%02d", i) })), 2075, 60, 1},
	} {
		if len(c.policy) != c.bytes {
			t.Fatalf("%s: the policy is %d bytes, want %d", c.name, len(c.policy), c.bytes)
		}
		var roles []testRole
		for i := range c.roles {
			roles = append(roles, testRole{fmt.Sprintf("deploy%d", i), string(c.policy)})
		}
		f := Findings(bundleOf(t, nil, roles...), nil, "cloudarq test")
		t.Logf("%s: findings of %d bytes", c.name, len(f))
		if len(f)*c.share > bound {
			t.Errorf("%s: the findings are %d bytes, over the bound of %d by %d", c.name, len(f), bound, c.share)
		}
	}
}

// A way in names, of each Deny it is read beside, the values that may
// spare its own principal, and says the Deny spares others: the account
// the Allow names, or a role's own ARN, never the rest of the list; every
// value where the Allow names any AWS principal, each being some caller's.
// Which of several Organizations an account is in is not read, so the way
// names the Deny by its statement, and the finding's condition, which its
// id is made from, writes their digest: a Deny edited to spare others
// moves it, and another order of them does not.
func TestAWayInNamesTheValuesThatMaySpareItsOwnPrincipal(t *testing.T) {
	role := func(account, name string) string { return "arn:aws:iam::" + account + ":role/" + name }
	unless := func(operator, key string, values ...string) string {
		return `"` + operator + `":{"` + key + `":["` + strings.Join(values, `","`) + `"]}`
	}
	const orgA, orgB, orgC = "o-a1b2c3d4e5", "o-f6a7b8c9d0", "o-0a1b2c3d4e"
	const how = "Statement 1, line 1, names "
	const spares = "; statement 2, line 1, refuses every AWS principal but "
	orgs := digest([]byte(`("` + orgA + `" | "` + orgB + `")`))
	for _, c := range []struct {
		name, allow, deny string
		hows              []string
		conditions        [][]string
	}{
		{"an account of three", allowOf(`"` + one + `"`), unless("StringNotEquals", "aws:PrincipalAccount", one, two, three),
			[]string{how + "this account, with no condition" + spares + "those it spares, among them one whose aws:principalaccount is 444455556666."},
			[][]string{{`aws:principalaccount="444455556666"`}}},
		{"two accounts of three, each its own", allowOf(`"` + one + `","` + two + `"`), unless("StringNotEquals", "aws:PrincipalAccount", one, two, three),
			[]string{how + "this account, with no condition" + spares + "those it spares, among them one whose aws:principalaccount is 111122223333.", how + "this account, with no condition" + spares + "those it spares, among them one whose aws:principalaccount is 444455556666."},
			[][]string{{`aws:principalaccount="111122223333"`}, {`aws:principalaccount="444455556666"`}}},
		{"a role of three", allowOf(`"` + role(one, "ci") + `"`), unless("ArnNotLike", "aws:PrincipalArn", role(one, "c?"), role(one, "deploy"), role(two, "ci")),
			[]string{how + "this principal, with no condition" + spares + "those it spares, among them one whose aws:principalarn matches " + role(one, "c?") + "."}, nil},
		{"a role by its account", allowOf(`"` + role(one, "ci") + `"`), unless("StringNotEquals", "aws:PrincipalAccount", one, two),
			[]string{how + "this principal, with no condition" + spares + "those it spares, among them one whose aws:principalaccount is 444455556666."}, nil},
		{"an account by its roles", allowOf(`"` + one + `"`), unless("ArnNotEquals", "aws:PrincipalArn", role(one, "ci"), role(one, "deploy"), role(two, "ci")),
			[]string{how + "this account, with no condition" + spares + "those it spares, among them one whose aws:principalarn is one of " + role(one, "ci") + ", " + role(one, "deploy") + "."}, nil},
		{"an account, or organisations it need not be in", allowOf(`"` + one + `"`), `"StringNotEquals":{"aws:PrincipalAccount":["` + one + `","` + two + `"],"aws:PrincipalOrgID":["` + orgA + `","` + orgB + `"]}`,
			[]string{how + "this account, with no condition" + spares + "those it spares, among them one whose aws:principalaccount is 444455556666."},
			[][]string{{`aws:principalaccount="444455556666"`}}},
		{"an account, or one organisation it need not be in", allowOf(`"` + one + `"`), `"StringNotEquals":{"aws:PrincipalAccount":"` + one + `","aws:PrincipalOrgID":"` + orgA + `"}`,
			[]string{how + "this account, with no condition" + spares + "those it spares, among them one whose aws:principalaccount is 444455556666."},
			[][]string{{`aws:principalaccount="444455556666"`}}},
		{"an account by one organisation", allowOf(`"` + one + `"`), unless("StringNotEquals", "aws:PrincipalOrgID", orgA),
			[]string{how + "this account, with no condition" + spares + "one whose aws:principalorgid is " + orgA + "."},
			[][]string{{`aws:principalaccount="444455556666"`, `deny unless aws:principalorgid="` + orgA + `"`}}},
		{"an account by one of two organisations", allowOf(`"` + one + `"`), unless("StringNotEquals", "aws:PrincipalOrgID", orgA, orgB),
			[]string{how + "this account, with no condition" + spares + "one whose aws:principalorgid is one of those it lists."},
			[][]string{{`aws:principalaccount="444455556666"`, `deny unless aws:principalorgid=sha256:` + orgs}}},
		{"a role the Deny does not spare by its ARN", allowOf(`"` + role(one, "ci") + `"`), unless("ArnNotEquals", "aws:PrincipalArn", role(one, "deploy"), role(one, "release")),
			nil, nil}, // refused whole, so no way in
		{"any AWS principal", anyAWSPrincipal, unless("StringNotEquals", "aws:PrincipalAccount", one, two),
			[]string{how + `"*", with no condition` + spares + "one whose aws:principalaccount is one of 111122223333, 444455556666."},
			[][]string{{`deny unless aws:principalaccount=("111122223333" | "444455556666")`}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			hows, conditions := waysInOf(admits(denyLeaves(c.allow, denyAll(`{`+c.deny+`}`)), nil))
			if !slices.Equal(hows, c.hows) {
				t.Errorf("the ways say\n%q\nwant\n%q", hows, c.hows)
			}
			if c.conditions != nil && !slices.EqualFunc(conditions, c.conditions, slices.Equal) {
				t.Errorf("the findings' conditions are %q, want %q", conditions, c.conditions)
			}
		})
	}
	finding := func(orgs ...string) Finding {
		f := oneFindingOf(t, denyLeaves(allowOf(`"`+one+`"`), denyAll(`{`+unless("StringNotEquals", "aws:PrincipalOrgID", orgs...)+`}`)))
		if want := recipeOf(t, f); f.ID != want {
			t.Errorf("beside a Deny unless one of %q the id is %s, and the recipe over the finding's condition and unread gives %s", orgs, f.ID, want)
		}
		return f
	}
	first := finding(orgA, orgB)
	if again := finding(orgB, orgA, orgB); again.ID != first.ID {
		t.Errorf("the organisations in another order give another id")
	}
	if other := finding(orgA, orgC); other.ID == first.ID || other.PairingKey != first.PairingKey {
		t.Errorf("a Deny edited to spare another organisation gives the id %s and the pairing key %s, of %s and %s before", other.ID, other.PairingKey, first.ID, first.PairingKey)
	}
}

// Beside a way in held to one account, a Deny edited to spare another
// keeps the finding's id, where the other is written as its id or as an ARN
// that runs through its account; a pattern with a wildcard before the
// account settles none and moves it.
func TestAnotherAccountSparedKeepsTheID(t *testing.T) {
	const org = `{"StringNotEquals":{"aws:PrincipalOrgID":"o-a1b2c3d4e5"}}`
	id := func(key string, values ...string) string {
		f := oneFindingOf(t, denyLeaves(allowOf(`"`+one+`"`), denyAll(org), denyAll(`{"StringNotLike":{"`+key+`":["`+strings.Join(values, `","`)+`"]}}`)))
		if !slices.Contains(f.Condition, `deny unless aws:principalorgid="o-a1b2c3d4e5"`) {
			t.Fatalf("the condition is %q, want the organisation in it", f.Condition)
		}
		return f.ID
	}
	const arn = "arn:aws:iam::" + one + ":role/x"
	if id("aws:PrincipalAccount", one) != id("aws:PrincipalAccount", one, two) {
		t.Errorf("another account's id moves the finding's")
	}
	if id("aws:PrincipalArn", arn) != id("aws:PrincipalArn", arn, "arn:aws:iam::"+two+":role/*") {
		t.Errorf("another account's ARN moves the finding's id")
	}
	if id("aws:PrincipalArn", arn) == id("aws:PrincipalArn", arn, "arn:*:iam::"+two+":role/x") {
		t.Errorf("a pattern that settles no account is left out")
	}
}

// Past the bytes a condition writes of the Denies, one string stands for
// what they leave, the digest of the strings it would write, and the how
// line names the Denies by their statements: one with its line, several by
// their numbers. Up to them every value is written, and the id is the
// recipe's either way.
func TestDeniesPastWhatAConditionWritesAreNamedByTheirStatements(t *testing.T) {
	accounts := func(n int) string {
		return denyAll(`{"StringNotEquals":{"aws:PrincipalAccount":[` + quotedOf(n, nthAccount) + `]}}`)
	}
	said := func(n int) string {
		values := make([]string, n)
		for i := range values {
			values[i] = `"` + nthAccount(i) + `"`
		}
		return `deny unless aws:principalaccount=(` + strings.Join(values, " | ") + `)`
	}
	digested := func(strings ...string) string {
		written, err := json.Marshal(strings)
		if err != nil {
			t.Fatal(err)
		}
		return "deny unless sha256:" + digest(written)
	}
	// roles are patterns one name may match all of, in one account, so the
	// Denies together still leave somebody
	roles := func(i int) string { return "arn:aws:iam::" + nthAccount(0) + ":role/*-" + string(rune('a'+i)) + "-*" }
	ofRoles := func(i int) string {
		return denyAll(`{"StringNotLike":{"aws:PrincipalArn":"` + roles(i) + `"}}`)
	}
	var many []string
	statements := []string{ofRoles(0), anyAWSPrincipal}
	for i := range 11 {
		many = append(many, `deny unless aws:principalarn=like:"`+roles(i)+`"`)
		if i > 0 {
			statements = append(statements, ofRoles(i))
		}
	}
	statements = append(statements, `{"Effect":"Deny","Principal":{"AWS":"`+one+`"},"Action":"sts:TagSession"}`, accounts(1))
	many = append([]string{`deny unless aws:principalaccount="` + nthAccount(0) + `"`}, many...)
	const how = `Statement 1, line 1, names "*", with no condition; statement 2, line 1, refuses every AWS principal but `
	if len(said(28)) > deniesWritten || len(said(29)) <= deniesWritten {
		t.Fatalf("28 accounts are %d bytes and 29 are %d, want the bound between", len(said(28)), len(said(29)))
	}
	for _, c := range []struct {
		name, how, condition string
		policy               []byte
	}{
		{"as many as are written", how + "one whose aws:principalaccount is one of " + strings.ReplaceAll(quotedOf(28, nthAccount), `"`, ""), said(28), denyLeaves(anyAWSPrincipal, accounts(28))},
		{"one more", how + "those its conditions spare.", digested(said(29)), denyLeaves(anyAWSPrincipal, accounts(29))},
		{"many Denies", `Statement 2, line 1, names "*", with no condition; statements 1, 3-12, 14 each refuse every AWS principal but those their conditions spare.`, digested(many...), denyLeaves(statements...)},
	} {
		t.Run(c.name, func(t *testing.T) {
			hows, _ := waysInOf(admits(c.policy, nil))
			if len(hows) != 1 || !strings.HasPrefix(strings.ReplaceAll(hows[0], ", ", ","), strings.ReplaceAll(c.how, ", ", ",")) {
				t.Errorf("the ways say\n%q\nwant\n%q", hows, c.how)
			}
			f := oneFindingOf(t, c.policy)
			if !slices.Equal(f.Condition, []string{c.condition}) {
				t.Errorf("the condition is %q, want %q", f.Condition, c.condition)
			}
			if want := recipeOf(t, f); f.ID != want {
				t.Errorf("the id is %s, and the recipe gives %s", f.ID, want)
			}
		})
	}
}

// Whatever a way in leaves out of a Deny, it says the same of every caller
// of its alternative: over terms and Denies written of accounts, ARNs,
// organisations and patterns, one and two values and one and two claims, a
// caller the term admits is one the Deny spares exactly where a value kept
// spares it, so no caller is said refused that gets in, nor the other way.
// And two Denies whose conditions are written alike beside a term, which
// give its finding one id, spare the same of its callers.
func TestAWayInLeavesOutNoValueThatSparesACallerOfItsOwn(t *testing.T) {
	const account, arn, organisation trust.ClaimKey = "aws:principalaccount", "aws:principalarn", "aws:principalorgid"
	role := func(id, name string) string { return "arn:aws:iam::" + id + ":role/" + name }
	var callers []map[trust.ClaimKey]string
	for _, id := range []string{one, two, three} {
		for _, name := range []string{"ci", "deploy"} {
			for _, org := range []string{"", "o-a1b2c3d4e5", "o-f6a7b8c9d0"} {
				callers = append(callers, map[trust.ClaimKey]string{account: id, arn: role(id, name), organisation: org})
			}
		}
	}
	singles := map[trust.ClaimKey][]eval.StringSet{
		account:      {eval.Exact(one), eval.Exact(two), eval.Glob("4444*"), eval.Glob("????????????")},
		arn:          {eval.Exact(role(one, "ci")), eval.Exact(role(two, "ci")), eval.Glob(role(one, "*")), eval.Glob("arn:aws:iam::*:role/ci"), eval.Glob("????????????"), eval.Glob("*")},
		organisation: {eval.Exact("o-a1b2c3d4e5"), eval.Exact("o-f6a7b8c9d0")},
	}
	var alternatives []aws.Spare
	for _, claim := range aws.TenancyClaims() {
		for i, s := range singles[claim] {
			alternatives = append(alternatives, aws.Spare{Claim: claim, Values: s})
			for _, o := range singles[claim][i+1:] {
				alternatives = append(alternatives, aws.Spare{Claim: claim, Values: s.Join(o)})
			}
		}
	}
	terms := []eval.Term{{}, {"aws:principaltype": eval.Exact("User")}, {arn: eval.Unknown("not read"), account: eval.Exact(one)}}
	for i, a := range alternatives {
		terms = append(terms, eval.Term{a.Claim: a.Values})
		for _, b := range alternatives[i+1:] {
			if a.Claim != b.Claim {
				terms = append(terms, eval.Term{a.Claim: a.Values, b.Claim: b.Values})
			}
		}
	}
	holds := func(caller map[trust.ClaimKey]string, claim trust.ClaimKey, set eval.StringSet) bool {
		return caller[claim] != "" && set.Contains(caller[claim])
	}
	checked, less, shared := 0, 0, 0
	for _, term := range terms {
		sparedOf := map[string]string{}
		var own []map[trust.ClaimKey]string
		for _, c := range callers {
			admitted := true
			for claim, set := range term {
				admitted = admitted && (claim == "aws:principaltype" || holds(c, claim, set))
			}
			if admitted {
				own = append(own, c)
			}
		}
		for i, a := range alternatives {
			for j := i; j < len(alternatives); j++ {
				deny := ring.Spared{Number: 2, Alternatives: []aws.Spare{a}}
				if j > i {
					deny.Alternatives = append(deny.Alternatives, alternatives[j])
				}
				w := waysOut([]ring.Spared{deny}, term)[0]
				if w.others {
					less++
				}
				who := make([]byte, len(own))
				for k, c := range own {
					spared := slices.ContainsFunc(deny.Alternatives, func(s aws.Spare) bool { return holds(c, s.Claim, s.Values) })
					kept := slices.ContainsFunc(w.claims, func(s sparedBy) bool { return holds(c, s.claim, s.values) })
					if spared != kept {
						t.Fatalf("of %v beside a Deny that spares by %v, %v is spared %v, and by what is kept, %v, %v", term, deny.Alternatives, c, spared, w.claims, kept)
					}
					who[k] = '-'
					if spared {
						who[k] = '+'
					}
					checked++
				}
				condition := strings.Join(deniesCondition([]wayOut{w}), "\n")
				if before, written := sparedOf[condition]; !written {
					sparedOf[condition] = string(who)
				} else if shared++; before != string(who) {
					t.Fatalf("of %v, the condition %q is written of two Denies that spare its callers %s and %s, the second by %v", term, condition, before, who, deny.Alternatives)
				}
			}
		}
	}
	if checked == 0 || less == 0 || shared == 0 {
		t.Errorf("%d callers compared, %d Denies said in part and %d conditions written of two, want some of each", checked, less, shared)
	}
	t.Logf("%d callers compared, %d Denies said in part, %d conditions written of two", checked, less, shared)
}

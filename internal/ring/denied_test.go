package ring

import (
	"slices"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// TestAWSPrincipalsADenyLeaves: the Denies of a policy that
// spare AWS principals by alternatives on the tenancy claims alone
// (Facts.Spared) pin an AWS principal's alternative as a condition of its
// own would. A Deny whose every alternative names an account, an ARN of
// one or an organisation leaves a named outsider; one whose alternative
// names none leaves the alternative not known, and says the Deny is why
// where nothing of its own was unread. Where the pins of the Denies and the
// alternative's own hold it to accounts alone and no account is in all of
// them, every caller is refused (SparesNone). A Deny not read whole
// (Facts.DeniedUnread) leaves an alternative nothing pins not known, never
// anyone on AWS, and moves no pinned one. Of the accounts pinned, only those
// every pin of accounts alone holds are named: a Deny refuses the rest, and
// one that spares each of them takes nothing away, whatever else it spares.
func TestAWSPrincipalsADenyLeaves(t *testing.T) {
	const one, two, three = "444455556666", "111122223333", "999988887777"
	const org = "o-a1b2c3d4e5"
	account := func(id string) string { return awsTenant(ScopeAccount, id).String() }
	spare := func(claim trust.ClaimKey, values eval.StringSet) aws.Spare {
		return aws.Spare{Claim: claim, Values: values}
	}
	deny := func(number int, alternatives ...aws.Spare) Spared {
		return Spared{Number: number, Alternatives: alternatives}
	}
	caveat := func(term eval.Term, claim trust.ClaimKey) trust.Grant {
		g := grantOf(aws.AWSPrincipalIssuer, term)
		g.Admits = g.Admits.WithCaveat(eval.Caveat{Claim: claim, Reason: "not read", Source: "test"})
		return g
	}
	leaves := func(id string) Spared { return deny(2, spare("aws:principalaccount", eval.Exact(id))) }
	anyone := grantOf(aws.AWSPrincipalIssuer, eval.Term{})
	cases := []struct {
		name         string
		grant        trust.Grant
		facts        Facts
		declared     string
		want         string
		sparedBy     []int
		sparesNone   bool
		deniedUnread bool
	}{
		{"one account", anyone, Facts{Spared: []Spared{leaves(one)}}, "", "0: outsider exact pinned [" + account(one) + "]", []int{2}, false, false},
		{"two accounts", anyone, Facts{Spared: []Spared{deny(2, spare("aws:principalaccount", either(eval.Exact(one), eval.Exact(two))))}}, "", "0: outsider exact pinned [" + account(two) + "; " + account(one) + "]", []int{2}, false, false},
		{"an account or an organisation", anyone, Facts{Spared: []Spared{deny(2, spare("aws:principalaccount", eval.Exact(one)), spare("aws:principalorgid", eval.Exact(org)))}}, "", "0: outsider exact pinned [" + account(one) + "; " + awsTenant(ScopeOrganisation, org).String() + "]", []int{2}, false, false},
		{"roles of the account by pattern", anyone, Facts{Spared: []Spared{deny(4, spare("aws:principalarn", like("arn:aws:iam::"+one+":role/ci-*")))}}, "", "0: outsider exact pinned [" + account(one) + "]", []int{4}, false, false},
		{"a role of the account beside another account's under a star as a letter", grantOf(aws.AWSPrincipalIssuer, eval.Term{"aws:principalarn": like("arn:aws:iam::" + one + ":role/*")}), Facts{Spared: []Spared{deny(2, spare("aws:principalarn", either(eval.Exact("arn:*:iam::"+two+":role/gone"), eval.Exact("arn:aws:iam::"+one+":role/ci"))))}}, "", "0: outsider exact pinned [" + account(one) + "]", []int{2}, false, false},
		{"the account declared", anyone, Facts{Spared: []Spared{leaves(one)}}, "aws:" + one, "0: yours exact pinned [" + declaredAs(awsTenant(ScopeAccount, one)).String() + "]", []int{2}, false, false},
		{"a pattern on the account", anyone, Facts{Spared: []Spared{deny(2, spare("aws:principalaccount", like("4444*")))}}, "", "0: platform unknown unread-constraint", []int{2}, false, true},
		{"an account or a pattern", anyone, Facts{Spared: []Spared{deny(2, spare("aws:principalaccount", eval.Exact(one)), spare("aws:principalarn", like("arn:aws:iam::*:role/deploy")))}}, "", "0: platform unknown unread-constraint", []int{2}, false, true},
		{"an account or a pattern of others, under one claim", anyone, Facts{Spared: []Spared{deny(2, spare("aws:principalaccount", either(eval.Exact(one), like("1111*"))))}}, "", "0: platform unknown unread-constraint", []int{2}, false, true},
		{"a pattern on the account, then an organisation", anyone, Facts{Spared: []Spared{deny(2, spare("aws:principalaccount", like("4444*")), spare("aws:principalorgid", eval.Exact(org)))}}, "", "0: platform unknown unread-constraint", []int{2}, false, true},
		{"a role of any account, then an organisation", anyone, Facts{Spared: []Spared{deny(2, spare("aws:principalarn", like("*:role/x")), spare("aws:principalorgid", eval.Exact(org)))}}, "", "0: platform unknown unread-constraint", []int{2}, false, true},
		{"every value of the organisation the Allow names", grantOf(aws.AWSPrincipalIssuer, eval.Term{"aws:principalorgid": eval.Exact(org)}), Facts{Spared: []Spared{deny(2, spare("aws:principalorgid", like("*")))}}, "", "0: outsider exact pinned [" + awsTenant(ScopeOrganisation, org).String() + "]", []int{2}, false, false},
		{"every value of the ARN the Allow names", grantOf(aws.AWSPrincipalIssuer, eval.Term{"aws:principalarn": eval.Exact("arn:aws:iam::" + one + ":role/a")}), Facts{Spared: []Spared{deny(2, spare("aws:principalarn", like("*")))}}, "", "0: outsider exact pinned [" + account(one) + "]", []int{2}, false, false},
		{"roles of two accounts, one outside the Allow's pattern of accounts", grantOf(aws.AWSPrincipalIssuer, eval.Term{"aws:principalaccount": like("4444*")}), Facts{Spared: []Spared{deny(2, spare("aws:principalarn", either(eval.Exact("arn:aws:iam::"+one+":role/a"), eval.Exact("arn:aws:iam::"+three+":role/a"))))}}, "", "0: outsider unknown pinned [" + account(one) + "; " + account(three) + "]", []int{2}, false, false},
		{"a role of an account outside the Allow's pattern", grantOf(aws.AWSPrincipalIssuer, eval.Term{"aws:principalaccount": like("4444*")}), Facts{Spared: []Spared{deny(2, spare("aws:principalarn", eval.Exact("arn:aws:iam::"+three+":role/a")))}}, "", "0: outsider unknown pinned [" + account(three) + "]", []int{2}, false, false},
		{"two accounts, one outside the Allow's pattern of ARNs", grantOf(aws.AWSPrincipalIssuer, eval.Term{"aws:principalarn": like("arn:aws:iam::4444*:role/x")}), Facts{Spared: []Spared{deny(2, spare("aws:principalaccount", either(eval.Exact(one), eval.Exact(three))))}}, "", "0: outsider unknown pinned [" + account(one) + "; " + account(three) + "]", []int{2}, false, false},
		{"two accounts, one the Allow's whole ARN refuses", grantOf(aws.AWSPrincipalIssuer, eval.Term{"aws:principalarn": eval.Exact("arn:aws:iam::" + one + ":role/x")}), Facts{Spared: []Spared{deny(2, spare("aws:principalaccount", either(eval.Exact(one), eval.Exact(three))))}}, "", "0: outsider exact pinned [" + account(one) + "]", []int{2}, false, false},
		{"two accounts, one the Allow's ARNs of a whole account refuse", grantOf(aws.AWSPrincipalIssuer, eval.Term{"aws:principalarn": like("arn:aws:iam::" + one + ":role/*")}), Facts{Spared: []Spared{deny(2, spare("aws:principalaccount", either(eval.Exact(one), eval.Exact(three))))}}, "", "0: outsider exact pinned [" + account(one) + "]", []int{2}, false, false},
		{"two accounts, one outside the Allow's pattern under the Deny's own claim", grantOf(aws.AWSPrincipalIssuer, eval.Term{"aws:principalaccount": like("4444*")}), Facts{Spared: []Spared{deny(2, spare("aws:principalaccount", either(eval.Exact(one), eval.Exact(three))))}}, "", "0: outsider unknown pinned [" + account(one) + "]", []int{2}, false, false},
		{"two accounts beside a value of theirs not read", grantOf(aws.AWSPrincipalIssuer, eval.Term{"aws:principalaccount": eval.Unknown("a policy variable"), "aws:principaltype": eval.Exact("AssumedRole")}), Facts{Spared: []Spared{deny(2, spare("aws:principalaccount", either(eval.Exact(one), eval.Exact(three))))}}, "", "0: outsider unknown pinned [" + account(one) + "; " + account(three) + "]", []int{2}, false, false},
		{"an account whose role's path may write the account the Allow's pattern does", grantOf(aws.AWSPrincipalIssuer, eval.Term{"aws:principalarn": like("arn:*:iam::" + one + ":role/*")}), Facts{Spared: []Spared{deny(2, spare("aws:principalaccount", eval.Exact(three)))}}, "", "0: outsider unknown pinned [" + account(three) + "]", []int{2}, false, false},
		{"every value", anyone, Facts{Spared: []Spared{deny(2, spare("aws:principalarn", like("*")))}}, "", "0: platform unknown unread-constraint", []int{2}, false, true},
		{"a pattern beside an ARN of its own unread", grantOf(aws.AWSPrincipalIssuer, eval.Term{"aws:principalarn": eval.Unknown("deleted"), "aws:principaltype": eval.Exact("AssumedRole")}), Facts{Spared: []Spared{deny(2, spare("aws:principalaccount", like("4444*")))}}, "", "0: platform unknown unread-constraint", []int{2}, false, false},
		{"a pattern beside a source account unread", caveat(eval.Term{}, "aws:sourceaccount"), Facts{Spared: []Spared{deny(2, spare("aws:principalaccount", like("4444*")))}}, "", "0: platform unknown unread-constraint", []int{2}, false, false},
		{"the account the Allow names", grantOf(aws.AWSPrincipalIssuer, eval.Term{"aws:principalaccount": eval.Exact(one)}), Facts{Spared: []Spared{leaves(one)}}, "", "0: outsider exact pinned [" + account(one) + "]", []int{2}, false, false},
		{"another account than the Allow names", grantOf(aws.AWSPrincipalIssuer, eval.Term{"aws:principalaccount": eval.Exact(three)}), Facts{Spared: []Spared{leaves(one)}}, "", "", []int{2}, true, false},
		{"two Denies, two accounts", anyone, Facts{Spared: []Spared{leaves(one), deny(3, spare("aws:principalaccount", eval.Exact(two)))}}, "", "", []int{2, 3}, true, false},
		{"two Denies, an account in both", anyone, Facts{Spared: []Spared{leaves(one), deny(3, spare("aws:principalaccount", either(eval.Exact(one), eval.Exact(two))))}}, "", "0: outsider exact pinned [" + account(one) + "]", []int{2, 3}, false, false},
		{"two of three accounts in both", anyone, Facts{Spared: []Spared{deny(2, spare("aws:principalaccount", either(eval.Exact(two), eval.Exact(one)))), deny(3, spare("aws:principalaccount", either(eval.Exact(one), either(eval.Exact(two), eval.Exact(three)))))}}, "", "0: outsider exact pinned [" + account(two) + "; " + account(one) + "]", []int{2, 3}, false, false},
		{"one of the two accounts the Allow names", grantOf(aws.AWSPrincipalIssuer, eval.Term{"aws:principalaccount": either(eval.Exact(one), eval.Exact(two))}), Facts{Spared: []Spared{leaves(one)}}, "", "0: outsider exact pinned [" + account(one) + "]", []int{2}, false, false},
		{"one of the two accounts the Allow names, declared", grantOf(aws.AWSPrincipalIssuer, eval.Term{"aws:principalaccount": either(eval.Exact(one), eval.Exact(two))}), Facts{Spared: []Spared{leaves(one)}}, "aws:" + one, "0: yours exact pinned [" + declaredAs(awsTenant(ScopeAccount, one)).String() + "]", []int{2}, false, false},
		{"an account refused beside an organisation", grantOf(aws.AWSPrincipalIssuer, eval.Term{"aws:principalaccount": eval.Exact(one)}), Facts{Spared: []Spared{deny(2, spare("aws:principalaccount", eval.Exact(three)), spare("aws:principalorgid", eval.Exact(org)))}}, "", "0: outsider exact pinned [" + account(one) + "; " + awsTenant(ScopeOrganisation, org).String() + "]", []int{2}, false, false},
		{"the account the Allow names, or an organisation", grantOf(aws.AWSPrincipalIssuer, eval.Term{"aws:principalaccount": eval.Exact(one)}), Facts{Spared: []Spared{deny(2, spare("aws:principalaccount", eval.Exact(one)), spare("aws:principalorgid", eval.Exact(org)))}}, "", "0: outsider exact pinned [" + account(one) + "]", []int{2}, false, false},
		{"an organisation beside the account the Allow names", grantOf(aws.AWSPrincipalIssuer, eval.Term{"aws:principalaccount": eval.Exact(one)}), Facts{Spared: []Spared{deny(2, spare("aws:principalorgid", eval.Exact(org)))}}, "", "0: outsider exact pinned [" + account(one) + "; " + awsTenant(ScopeOrganisation, org).String() + "]", []int{2}, false, false},
		{"an organisation beside another account", grantOf(aws.AWSPrincipalIssuer, eval.Term{"aws:principalaccount": eval.Exact(three)}), Facts{Spared: []Spared{deny(2, spare("aws:principalorgid", eval.Exact(org)))}}, "", "", []int{2}, false, false},
		{"a Deny not read whole", anyone, Facts{DeniedUnread: true}, "", "0: platform unknown unread-constraint", nil, false, true},
		{"a Deny not read whole beside one that leaves an account", anyone, Facts{Spared: []Spared{leaves(one)}, DeniedUnread: true}, "", "0: outsider exact pinned [" + account(one) + "]", []int{2}, false, false},
		{"a Deny not read whole beside an account", grantOf(aws.AWSPrincipalIssuer, eval.Term{"aws:principalaccount": eval.Exact(one)}), Facts{DeniedUnread: true}, "", "0: outsider exact pinned [" + account(one) + "]", nil, false, false},
		{"a Deny not read whole beside a source account unread", caveat(eval.Term{}, "aws:sourceaccount"), Facts{DeniedUnread: true}, "", "0: platform unknown unread-constraint", nil, false, false},
	}
	for _, c := range cases {
		c.facts.PrincipalModelled = true
		p := Classify(c.grant, c.facts, declare(t, c.declared))
		if len(p.Populations) != 1 {
			t.Errorf("%s: %d populations, want one", c.name, len(p.Populations))
			continue
		}
		pop := p.Populations[0]
		if c.want != "" && pop.String() != c.want {
			t.Errorf("%s: placed %s, want %s", c.name, pop, c.want)
		}
		if !slices.Equal(pop.SparedBy, c.sparedBy) || pop.SparesNone != c.sparesNone || pop.DeniedUnread != c.deniedUnread {
			t.Errorf("%s: spared by %v, sparing none %v, a Deny unread %v; want %v, %v, %v", c.name, pop.SparedBy, pop.SparesNone, pop.DeniedUnread, c.sparedBy, c.sparesNone, c.deniedUnread)
		}
	}
}

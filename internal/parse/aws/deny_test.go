package aws

import (
	"math/rand/v2"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// TestSpareOfReadsTheNegatedComparisonsOnTheTenancyClaims: a negated
// comparison on aws:PrincipalAccount, aws:PrincipalArn or
// aws:PrincipalOrgID spares the callers its values admit, as the comparison
// it negates reads them, IfExists or not. Anything else spares
// callers SpareOf does not name.
func TestSpareOfReadsTheNegatedComparisonsOnTheTenancyClaims(t *testing.T) {
	const one = "444455556666"
	for _, c := range []struct {
		operator, key string
		values        []string
		admits, not   string
		ok            bool
	}{
		{"stringnotequals", "aws:principalaccount", []string{one}, one, "111122223333", true},
		{"stringnotequalsifexists", "aws:principalaccount", []string{one, "111122223333"}, "111122223333", "999988887777", true},
		{"stringnotlike", "aws:principalarn", []string{"arn:aws:iam::" + one + ":role/ci-*"}, "arn:aws:iam::" + one + ":role/ci-build", "arn:aws:iam::" + one + ":role/admin", true},
		{"stringnotequalsignorecase", "aws:principalaccount", []string{one}, one, "111122223333", true},
		{"arnnotequals", "aws:principalarn", []string{"arn:aws:iam::" + one + ":*"}, "arn:aws:iam::" + one + ":role/a", "arn:aws:iam::111122223333:role/a", true},
		{"arnnotlikeifexists", "aws:principalarn", []string{"arn:aws:iam::" + one + ":role/deployer"}, "arn:aws:iam::" + one + ":role/deployer", "arn:aws:iam::" + one + ":role/other", true},
		{"stringnotequals", "aws:principalorgid", []string{"o-a1b2c3d4e5"}, "o-a1b2c3d4e5", "o-zzzzzzzzzz", true},
		{"stringnotequalsignorecase", "aws:principalarn", []string{"arn:aws:iam::" + one + ":root"}, "", "", false},
		{"arnnotequals", "aws:principalaccount", []string{one}, "", "", false},
		{"stringequals", "aws:principalaccount", []string{one}, "", "", false},
		{"stringnotequals", "aws:principaltag/team", []string{"a"}, "", "", false},
		{"stringnotequals", "aws:principalaccount", nil, "", "", false},
		{"stringnotequals", "aws:principalarn", []string{"arn:aws:iam::${aws:PrincipalAccount}:root"}, "", "", false},
		{"arnnotlike", "aws:principalarn", []string{"arn:aws:iam::" + one}, "", "", false},
		{"arnnotequalsifexists", "aws:principalarn", []string{"arn:aws:iam::" + one + ":role/a", "arn:aws:iam::"}, "", "", false},
		{"stringnotlike", "aws:principalarn", []string{"arn:aws:iam::" + one}, "arn:aws:iam::" + one, "arn:aws:iam::" + one + ":role/a", true},
	} {
		s, ok := SpareOf(c.operator, c.key, c.values)
		if ok != c.ok {
			t.Errorf("%s on %s %q: read %v, want %v", c.operator, c.key, c.values, ok, c.ok)
			continue
		}
		if !ok {
			continue
		}
		if string(s.Claim) != c.key || !s.Values.Contains(c.admits) || s.Values.Contains(c.not) {
			t.Errorf("%s on %s %q spares %s on %s, want %q in it and %q not", c.operator, c.key, c.values, s.Values, s.Claim, c.admits, c.not)
		}
	}
	if s, _ := SpareOf("stringnotequals", "aws:principalaccount", []string{one}); eval.ShapeOf(s.Values).Kind != eval.ShapeExact {
		t.Errorf("an account spared exactly is %s", s.Values)
	}
}

// TestADenySparesAWSPrincipalsByTheirTenancyAlone: a Deny read whole, on
// "*" or {"AWS": "*"}, through sts:AssumeRole, whose every condition is one
// SpareOf reads under an operator as AWS writes it, spares AWS principals
// by those alone. One with another condition beside them, a condition
// written twice, a value not text, another action, another principal, no
// condition, an operator in another case, a negated comparison on another
// key, or an Allow does not.
func TestADenySparesAWSPrincipalsByTheirTenancyAlone(t *testing.T) {
	const account = `"StringNotEquals":{"aws:PrincipalAccount":"444455556666"}`
	statement := func(effect, principal, action, conditions string) Statement {
		raw := `{"Effect":"` + effect + `",` + principal + `,"Action":` + action
		if conditions != "" {
			raw += `,"Condition":{` + conditions + `}`
		}
		d, err := ParseTrustPolicy([]byte(`{"Version":"2012-10-17","Statement":[` + raw + `}]}`))
		if err != nil || len(d.Statements) != 1 {
			t.Fatalf("the policy is not read: %v", err)
		}
		return d.Statements[0]
	}
	for _, c := range []struct {
		name                         string
		effect, principal, action, w string
		want                         bool
	}{
		{"on * itself", "Deny", `"Principal":"*"`, `"sts:AssumeRole"`, account, true},
		{"on the AWS face of *", "Deny", `"Principal":{"AWS":"*"}`, `"sts:AssumeRole"`, account, true},
		{"through every action of STS", "Deny", `"Principal":"*"`, `"sts:*"`, account, true},
		{"on the account or the organisation", "Deny", `"Principal":"*"`, `"sts:AssumeRole"`, account + `,"StringNotEqualsIfExists":{"aws:PrincipalOrgID":"o-a1b2c3d4e5"}`, true},
		{"on an ARN", "Deny", `"Principal":"*"`, `"sts:AssumeRole"`, `"ArnNotLike":{"aws:PrincipalArn":"arn:aws:iam::444455556666:*"}`, true},
		{"on a principal tag", "Deny", `"Principal":"*"`, `"sts:AssumeRole"`, `"StringNotEquals":{"aws:PrincipalTag/team":"payments"}`, false},
		{"beside MFA", "Deny", `"Principal":"*"`, `"sts:AssumeRole"`, account + `,"Bool":{"aws:MultiFactorAuthPresent":"false"}`, false},
		{"under an operator in another case", "Deny", `"Principal":"*"`, `"sts:AssumeRole"`, `"stringnotequals":{"aws:PrincipalAccount":"444455556666"}`, false},
		{"written twice", "Deny", `"Principal":"*"`, `"sts:AssumeRole"`, `"StringNotEquals":{"aws:PrincipalAccount":"444455556666","aws:principalaccount":"111122223333"}`, false},
		{"on a value not text", "Deny", `"Principal":"*"`, `"sts:AssumeRole"`, `"StringNotEquals":{"aws:PrincipalAccount":{"a":"b"}}`, false},
		{"through another action", "Deny", `"Principal":"*"`, `"sts:TagSession"`, account, false},
		{"through actions not read", "Deny", `"Principal":"*"`, `7`, account, false},
		{"on an account", "Deny", `"Principal":{"AWS":"arn:aws:iam::111122223333:root"}`, `"sts:AssumeRole"`, account, false},
		{"on NotPrincipal", "Deny", `"NotPrincipal":{"AWS":"arn:aws:iam::444455556666:root"}`, `"sts:AssumeRole"`, account, false},
		{"with no condition", "Deny", `"Principal":"*"`, `"sts:AssumeRole"`, ``, false},
		{"under a comparison, not its negation", "Deny", `"Principal":"*"`, `"sts:AssumeRole"`, `"StringEquals":{"aws:PrincipalAccount":"444455556666"}`, false},
		{"an Allow", "Allow", `"Principal":"*"`, `"sts:AssumeRole"`, account, false},
	} {
		if got := statement(c.effect, c.principal, c.action, c.w).SparesAWSPrincipals(); got != c.want {
			t.Errorf("a Deny %s: spares AWS principals by their tenancy alone %v, want %v", c.name, got, c.want)
		}
	}
}

// TestTokenSpareOfReadsFourNegatedComparisonsOfTheProvidersOwnKeys: a
// negated comparison of a claim of the provider spares the tokens it names;
// one under another operator, on another provider's key or a global one, with
// no value, an empty one or one that may be a policy variable is not read.
func TestTokenSpareOfReadsFourNegatedComparisonsOfTheProvidersOwnKeys(t *testing.T) {
	const issuer, host = trust.IssuerRef("https://token.actions.githubusercontent.com"), "token.actions.githubusercontent.com"
	for _, c := range []struct {
		operator, key string
		values        []string
		want          eval.StringSet
	}{
		{"stringnotequals", host + ":sub", []string{"repo:acme/*"}, eval.Exact("repo:acme/*")},
		{"stringnotequalsifexists", host + ":repository_owner_id", []string{"42"}, eval.Exact("42")},
		{"stringnotlike", host + ":sub", []string{"repo:acme/*"}, eval.Glob("repo:acme/*")},
		{"stringnotlikeifexists", host + ":sub", []string{"repo:acme/*", "repo:beta/*"}, eval.Glob("repo:acme/*").Join(eval.Glob("repo:beta/*"))},
	} {
		s, ok := TokenSpareOf(issuer, c.operator, c.key, c.values)
		if _, claim, _ := strings.Cut(c.key, ":"); !ok || string(s.Claim) != claim || !reflect.DeepEqual(s.Values, c.want) {
			t.Errorf("%s %s %q: read as %v, %v", c.operator, c.key, c.values, s, ok)
		}
	}
	for _, c := range []struct {
		issuer        trust.IssuerRef
		operator, key string
		values        []string
	}{
		{issuer, "stringlike", host + ":sub", []string{"repo:acme/*"}},
		{issuer, "stringnotequalsignorecase", host + ":sub", []string{"repo:acme/infra"}},
		{issuer, "arnnotlike", host + ":sub", []string{"repo:acme/*"}},
		{issuer, "foranyvalue:stringnotlike", host + ":sub", []string{"repo:acme/*"}},
		{issuer, "forallvalues:stringnotlike", host + ":sub", []string{"repo:acme/*"}},
		{issuer, "null", host + ":sub", []string{"true"}},
		{issuer, "stringnotlike", "gitlab.com:sub", []string{"project_path:acme/*"}},
		{issuer, "stringnotequals", "aws:principalaccount", []string{"444455556666"}},
		{issuer, "stringnotlike", host + ":sub", nil},
		{issuer, "stringnotlike", host + ":sub", []string{"repo:acme/*", ""}},
		{issuer, "stringnotlike", host + ":sub", []string{"repo:${aws:username}/*"}},
		{AWSPrincipalIssuer, "stringnotequals", host + ":sub", []string{"repo:acme/infra"}},
	} {
		if s, ok := TokenSpareOf(c.issuer, c.operator, c.key, c.values); ok {
			t.Errorf("%s: %s %s %q is read, as %v", c.issuer, c.operator, c.key, c.values, s)
		}
	}
}

// TestADenySparesAProvidersTokensByItsOwnersAlone: a Deny read whole, on the
// provider itself, through sts:AssumeRoleWithWebIdentity, whose every
// condition is one TokenSpareOf reads under an operator as AWS writes it,
// spares the provider's tokens by those alone. One with another condition
// beside them, a condition written twice, a value not text, another action,
// another provider or principal, no condition, an operator in another case, a
// comparison that is not a negated one, or an Allow does not.
func TestADenySparesAProvidersTokensByItsOwnersAlone(t *testing.T) {
	const (
		host     = "token.actions.githubusercontent.com"
		provider = `"Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/` + host + `"}`
		web      = `"sts:AssumeRoleWithWebIdentity"`
		owner    = `"StringNotLike":{"` + host + `:sub":"repo:acme/*"}`
	)
	for _, c := range []struct {
		name                         string
		effect, principal, action, w string
		want                         bool
	}{
		{"on the provider", "Deny", provider, web, owner, true},
		{"through every action of STS", "Deny", provider, `"sts:*"`, owner, true},
		{"on a subject or an owner's number", "Deny", provider, web, owner + `,"StringNotEqualsIfExists":{"` + host + `:repository_owner_id":"42"}`, true},
		{"beside a branch it asks for", "Deny", provider, web, owner + `,"StringEquals":{"` + host + `:ref":"refs/heads/main"}`, false},
		{"beside an address range", "Deny", provider, web, owner + `,"NotIpAddress":{"aws:SourceIp":"203.0.113.0/24"}`, false},
		{"under an operator in another case", "Deny", provider, web, `"stringnotlike":{"` + host + `:sub":"repo:acme/*"}`, false},
		{"written twice", "Deny", provider, web, `"StringNotLike":{"` + host + `:sub":"repo:acme/*","` + host + `:SUB":"repo:beta/*"}`, false},
		{"on a value not text", "Deny", provider, web, `"StringNotLike":{"` + host + `:sub":{"a":"b"}}`, false},
		{"on no value", "Deny", provider, web, `"StringNotLike":{"` + host + `:sub":[]}`, false},
		{"through another action", "Deny", provider, `"sts:TagSession"`, owner, false},
		{"through a role's action", "Deny", provider, `"sts:AssumeRole"`, owner, false},
		{"through actions not read", "Deny", provider, `7`, owner, false},
		{"on another provider", "Deny", `"Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/gitlab.com"}`, web, owner, false},
		{"on an account", "Deny", `"Principal":{"AWS":"arn:aws:iam::111122223333:root"}`, web, owner, false},
		{"on NotPrincipal", "Deny", `"NotPrincipal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/` + host + `"}`, web, owner, false},
		{"with no condition", "Deny", provider, web, ``, false},
		{"under a comparison, not its negation", "Deny", provider, web, `"StringLike":{"` + host + `:sub":"repo:acme/*"}`, false},
		{"an Allow", "Allow", provider, web, owner, false},
	} {
		raw := `{"Effect":"` + c.effect + `",` + c.principal + `,"Action":` + c.action
		if c.w != "" {
			raw += `,"Condition":{` + c.w + `}`
		}
		d, err := ParseTrustPolicy([]byte(`{"Version":"2012-10-17","Statement":[` + raw + `}]}`))
		if err != nil || len(d.Statements) != 1 {
			t.Fatalf("%s: the policy is not read: %v", c.name, err)
		}
		if got := d.Statements[0].SparesTokens("https://" + host); got != c.want {
			t.Errorf("a Deny %s: spares the provider's tokens by its owners alone %v, want %v", c.name, got, c.want)
		}
	}
}

// The alternative of a Deny is read in time of its list: a Deny of 1,000
// accounts, as an organisation may write its own, is read in well under the
// bound, and not in seconds.
func TestSpareOfReadsALongListInTime(t *testing.T) {
	const bound = 500 * time.Millisecond
	accounts := make([]string, 1000)
	for i := range accounts {
		accounts[i] = strconv.Itoa(100000000000 + i)
	}
	start := time.Now()
	s, ok := SpareOf("stringnotequals", string(accountClaim), accounts)
	if took := time.Since(start); took > bound {
		t.Errorf("a list of %d accounts took %s, more than %s", len(accounts), took.Round(time.Millisecond), bound)
	}
	if shape := eval.ShapeOf(s.Values); !ok || len(shape.Members) != len(accounts) {
		t.Errorf("a list of %d accounts spares %d", len(accounts), len(shape.Members))
	}
}

// eachAccountOf is n conditions, each of one account no other names.
func eachAccountOf(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = `"StringEquals":{"aws:PrincipalAccount":"` + strconv.Itoa(700000000000+i) + `"}`
	}
	return out
}

// LeavesEveryOtherAccount answers, of an Allow of any AWS principal and the
// Denies beside it as a policy writes them, whether callers of every
// account no Deny names are left. Each caller a row names is of such an
// account. Where the answer is yes, the Allow admits the one named and no
// Deny refuses it; where it is not known, each named is one the Allow does
// not admit or a Deny refuses: one of each kind anyone makes.
func TestLeavesEveryOtherAccountOfAPolicy(t *testing.T) {
	const one, other = "444455556666", "000011112222"
	caller := func(resource, principalType string) map[trust.ClaimKey]string {
		return map[trust.ClaimKey]string{accountClaim: other, arnClaim: "arn:aws:iam::" + other + ":" + resource, typeClaim: principalType, "sts:externalid": "known"}
	}
	aRole, aUser := caller("role/any", "AssumedRole"), caller("user/any", "User")
	aFederatedUser := caller("root", "FederatedUser")
	const users = `"StringEquals":{"aws:PrincipalType":"User"}`
	const externalID = `"StringEquals":{"sts:ExternalId":"known"}`
	for _, c := range []struct {
		name, allow string
		denies      []string
		left        map[trust.ClaimKey]string // nil where the answer is not known
	}{
		{"no Deny", "", nil, aRole},
		{"no Deny, and an Allow of neither kind", `"StringEquals":{"aws:PrincipalType":"FederatedUser"}`, nil, aFederatedUser},
		{"conditions no request meets", "", []string{`"StringEquals":{"aws:PrincipalAccount":"` + other + `"},"StringLike":{"aws:PrincipalAccount":"4*"}`}, aRole},

		{"the kind the Allow takes", users, []string{users}, nil},
		{"the kind the Allow does not take", users, []string{`"StringEquals":{"aws:PrincipalType":"AssumedRole"}`}, aUser},

		{"an external ID the Allow does not take", externalID, []string{`"StringEquals":{"sts:ExternalId":"another"}`}, aRole},
		{"the external ID the Allow takes", externalID, []string{externalID}, nil},
		{"an external ID the Allow does not ask for", "", []string{`"StringEquals":{"sts:ExternalId":"another"}`}, aRole},

		{"two accounts", "", []string{`"StringEquals":{"aws:PrincipalAccount":["` + one + `","111122223333"]}`}, aRole},
		{"four hundred accounts, a Deny each", "", eachAccountOf(400), aRole},
		{"one kind of a list", "", []string{`"StringEquals":{"aws:PrincipalType":["Account","AssumedRole"]}`}, aUser},
		{"both kinds of a list", "", []string{`"StringEquals":{"aws:PrincipalType":["AssumedRole","User"]}`}, nil},

		{"a kind by a list and a pattern together", "", []string{`"StringEquals":{"aws:PrincipalType":["Account","AssumedRole"]},"StringLike":{"aws:PrincipalType":"A*"}`}, aUser},
		{"every role and every user, by a list of patterns", "", []string{`"StringLike":{"aws:PrincipalArn":["arn:aws:iam::*:role/*","arn:aws:iam::*:user/*"]}`}, nil},

		{"an account's ARNs, by a pattern", "", []string{`"StringLike":{"aws:PrincipalArn":"arn:aws:iam::` + one + `:*"}`}, aRole},
		{"a tenth of the accounts, by a pattern", "", []string{`"StringLike":{"aws:PrincipalAccount":"9*"}`}, aRole},
		{"one account's ARNs, by a pattern that ends in its id", "", []string{`"StringLike":{"aws:PrincipalArn":"arn:aws:iam::999988887777*"}`}, aRole},
		{"nine tenths of the accounts, by patterns", "", []string{`"StringLike":{"aws:PrincipalAccount":["1*","2*","3*","4*","5*","6*","7*","8*","9*"]}`}, aRole},
		{"every account, by patterns", "", []string{`"StringLike":{"aws:PrincipalAccount":["0*","1*","2*","3*","4*","5*","6*","7*","8*","9*"]}`}, nil},
		{"every user, and the roles of some names", "", []string{`"StringLike":{"aws:PrincipalArn":["arn:aws:iam::*:user/*","arn:aws:iam::*:role/r*"]}`}, caller("role/any", "AssumedRole")},
		{"every role and every user of every partition", "", []string{`"StringLike":{"aws:PrincipalArn":["arn:*:iam::*:role/*","arn:*:iam::*:user/*"]}`}, nil},
		{"one external ID of two the Allow takes", `"StringEquals":{"sts:ExternalId":["another","known"]}`, []string{`"StringEquals":{"sts:ExternalId":"another"}`}, aRole},
		{"both external IDs the Allow takes, in two Denies", `"StringEquals":{"sts:ExternalId":["another","known"]}`, []string{`"StringEquals":{"sts:ExternalId":"another"}`, externalID}, nil},
		{"one external ID of a pattern the Allow takes", `"StringLike":{"sts:ExternalId":"k?o*"}`, []string{`"StringEquals":{"sts:ExternalId":"kxox"}`}, aRole},
		{"the text of the pattern the Allow takes, as an external ID", `"StringLike":{"sts:ExternalId":"k*"}`, []string{`"StringEquals":{"sts:ExternalId":"k*"}`}, aRole},
		{"every ARN, by a pattern", "", []string{`"StringLike":{"aws:PrincipalArn":"arn:aws:iam::????????????:*"}`}, nil},
	} {
		statements := []string{`"Effect":"Allow","Condition":{` + c.allow + `}`}
		for _, deny := range c.denies {
			statements = append(statements, `"Effect":"Deny","Condition":{`+deny+`}`)
		}
		var admitted, refused []eval.Term
		for _, g := range mustParse(t, `{"Version":"2012-10-17","Statement":[{"Principal":{"AWS":"*"},"Action":"sts:AssumeRole",`+strings.Join(statements, `},{"Principal":{"AWS":"*"},"Action":"sts:AssumeRole",`)+`}]}`).Grants(role, vocabulary) {
			if g.Issuer != AWSPrincipalIssuer {
				continue
			}
			if !g.Exact() {
				t.Errorf("%s: a %s is not read exactly: %s", c.name, g.Effect, g.Admits)
			}
			if g.Effect == trust.Deny {
				refused = append(refused, g.Admits.Terms()...)
			} else {
				admitted = append(admitted, g.Admits.Terms()...)
			}
		}
		if len(admitted) != 1 {
			t.Errorf("%s: the Allow admits %d terms, want one", c.name, len(admitted))
			continue
		}
		if got, want := LeavesEveryOtherAccount(admitted[0], refused), c.left != nil; got != want {
			t.Errorf("%s: %v beside Denies of %v leaves callers of every other account %v, want %v", c.name, admitted[0], refused, got, want)
		}
		gets := func(caller map[trust.ClaimKey]string) bool {
			// Each term is asked on its own: a set of more than 256 is every caller.
			return eval.NewAdmittedSet(admitted...).Admits(caller) && !slices.ContainsFunc(refused, func(term eval.Term) bool { return eval.NewAdmittedSet(term).Admits(caller) })
		}
		if c.left != nil && !gets(c.left) {
			t.Errorf("%s: %v is said to be left, and does not get in", c.name, c.left)
		}
		if c.left == nil && (gets(aRole) || gets(aUser)) {
			t.Errorf("%s: a role or a user of %s gets in, and the row says neither does", c.name, other)
		}
	}
}

// A Deny of a set nothing is known of never says callers of every other
// account are left, nor does one beside an Allow no external ID of which is
// found, as of two patterns that hold together, a set no policy writes in
// one statement.
func TestLeavesEveryOtherAccountOfASetNotReadIsNotKnown(t *testing.T) {
	both := eval.Term{ExternalIDClaim: eval.Glob("known-*").Meet(eval.Glob("*-id"))}
	if LeavesEveryOtherAccount(both, []eval.Term{{accountClaim: eval.Exact("444455556666")}}) {
		t.Errorf("callers are said to be left that send %s, and no value of it is found", both)
	}
	if LeavesEveryOtherAccount(eval.Term{}, []eval.Term{{accountClaim: eval.Unknown("not read")}}) {
		t.Errorf("a Deny of accounts not read is said to leave callers of every other account, want not known")
	}
}

// madeAccounts are the ids of the accounts LeavesEveryOtherAccount makes
// callers in: a Deny of them all leaves it no witness.
func madeAccounts(t *testing.T) []string {
	t.Helper()
	ids, all := make([]string, strangers), make([]eval.Term, strangers)
	for i := range ids {
		ids[i] = strconv.FormatInt(1e12+int64(i)*strangerStep%1e12, 10)[1:]
		all[i] = eval.Term{accountClaim: eval.Exact(ids[i])}
	}
	if LeavesEveryOtherAccount(eval.Term{}, all) {
		t.Fatalf("a Deny of the %d accounts read here leaves a witness, so they are not the ones it makes callers in", len(ids))
	}
	return ids
}

// The made accounts are spread as strangers says: every two digits stand
// side by side at every place of an id in two of them, and none is near
// another.
func TestTheMadeAccountsAreSpreadOverEveryId(t *testing.T) {
	ids := madeAccounts(t)
	held := map[[3]int]int{}
	for _, id := range ids {
		for place := range len(id) - 1 {
			held[[3]int{place, int(id[place] - '0'), int(id[place+1] - '0')}]++
		}
	}
	for place := range 11 {
		for pair := range 100 {
			if n := held[[3]int{place, pair / 10, pair % 10}]; n < 2 {
				t.Errorf("%02d stands at place %d of %d of the accounts, want two or more", pair, place, n)
			}
		}
	}
	slices.Sort(ids)
	for i := 1; i < len(ids); i++ {
		a, _ := strconv.Atoi(ids[i-1])
		b, _ := strconv.Atoi(ids[i])
		if b-a < 2_000_000_000 {
			t.Errorf("%s and %s are %d apart, want no two so near", ids[i-1], ids[i], b-a)
		}
	}
}

// everyOther is a Deny of every account whose id does not write digits at
// place, by a pattern for each other digit there.
func everyOther(digits string, place int) []eval.Term {
	var out []eval.Term
	for i := range digits {
		for d := '0'; d <= '9'; d++ {
			if d != rune(digits[i]) {
				at := place + i
				out = append(out, eval.Term{accountClaim: eval.Glob(strings.Repeat("?", at) + string(d) + strings.Repeat("?", 11-at))})
			}
		}
	}
	return out
}

// Denies by patterns that leave one account never leave anyone on AWS,
// whichever account it is, one that callers are made in among them. Those
// that leave a tenth of all accounts, or a hundredth, by one digit or by
// two side by side at any place, do.
func TestLeavesEveryOtherAccountBesidePatternsOfAccounts(t *testing.T) {
	for _, id := range append(madeAccounts(t), "444455556666", "111122223333", "000000000000", "999999999999") {
		if LeavesEveryOtherAccount(eval.Term{}, everyOther(id, 0)) {
			t.Errorf("Denies of every account but %s are said to leave every other", id)
		}
	}
	for digits := range 110 {
		written := strconv.Itoa(digits)
		if digits >= 10 {
			written = strconv.Itoa(digits + 90)[1:]
		}
		for place := range 13 - len(written) {
			if !LeavesEveryOtherAccount(eval.Term{}, everyOther(written, place)) {
				t.Errorf("Denies of every account but those writing %s at place %d are not known to leave anyone", written, place)
			}
		}
	}
}

// LeavesEveryOtherAccount says what callers drawn apart from its own say:
// over Denies drawn of patterns of accounts, of ARNs and of kinds of
// principal, where a tenth of the callers drawn get in, it says anyone does,
// and where it says so, some of them do.
func TestLeavesEveryOtherAccountAgreesWithCallersDrawnApart(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	pick := func(from ...string) string { return from[r.IntN(len(from))] }
	account := func() string {
		if r.IntN(3) == 0 {
			return pick("*", "????????????", "444455556666", "*6")
		}
		at := r.IntN(12)
		return strings.Repeat("?", at) + strconv.Itoa(r.IntN(10)) + pick("*", strings.Repeat("?", 11-at))
	}
	const names = "0123456789abcdefghijklmnopqrstuvwxyz"
	callers := make([]map[trust.ClaimKey]string, 1000)
	for i := range callers {
		id, kind := strconv.FormatInt(1e12+r.Int64N(1e12), 10)[1:], callerKinds[r.IntN(2)]
		callers[i] = map[trust.ClaimKey]string{accountClaim: id, arnClaim: "arn:aws:iam::" + id + kind.resource + string(names[r.IntN(36)]) + "-" + id, typeClaim: kind.principalType}
	}
	anyone, notKnown := 0, 0
	for range 400 {
		var refused []eval.Term
		for range 1 + r.IntN(12) {
			term := eval.Term{}
			switch r.IntN(4) {
			case 0, 1:
				term[accountClaim] = eval.Glob(account())
			case 2:
				term[arnClaim] = eval.Glob("arn:aws:iam::" + account() + pick(":*", ":role/*", ":user/*", ":role/"+string(names[r.IntN(36)])+"*"))
			case 3:
				term[accountClaim] = eval.Glob(account())
				term[typeClaim] = eval.Exact(pick("User", "AssumedRole", "Account"))
			}
			refused = append(refused, term)
		}
		in, denied := 0, eval.NewAdmittedSet(refused...)
		for _, caller := range callers {
			if !denied.Admits(caller) {
				in++
			}
		}
		switch said := LeavesEveryOtherAccount(eval.Term{}, refused); {
		case said && in == 0:
			t.Errorf("Denies of %v are said to leave anyone, and refuse all %d callers", refused, len(callers))
		case !said && in >= len(callers)/10:
			t.Errorf("Denies of %v are not known to leave anyone, and %d of %d callers get in", refused, in, len(callers))
		case said:
			anyone++
		default:
			notKnown++
		}
	}
	if anyone == 0 || notKnown == 0 {
		t.Errorf("%d drawn sets of Denies leave anyone and %d are not known to, want some of each", anyone, notKnown)
	}
	t.Logf("%d drawn sets of Denies leave anyone and %d are not known to", anyone, notKnown)
}

// Whom a Deny leaves is read in time of what it lists where it leaves
// nobody, so that every caller made is asked of every pattern: as many
// patterns as a trust policy of 8,192 characters holds, those that refuse
// everyone after all the others.
func TestLeavesEveryOtherAccountReadsALongDenyInTime(t *testing.T) {
	const bound = 2 * time.Second
	var patterns []eval.StringSet
	for i, written := 0, 0; written < 8192; i++ {
		pattern := "*" + strconv.FormatInt(int64(1000+i), 36) + "?"
		patterns = append(patterns, eval.Glob(pattern))
		written += len(pattern) + len(`"",`)
	}
	patterns = append(patterns, eval.Glob("a*"))
	refused := []eval.Term{{arnClaim: joinAll(patterns, eval.StringSet.Join)}}
	start := time.Now()
	left := LeavesEveryOtherAccount(eval.Term{}, refused)
	took := time.Since(start)
	if left || took > bound {
		t.Errorf("a Deny of %d patterns that refuse everyone: left %v, in %s, want false in less than %s", len(patterns), left, took.Round(time.Millisecond), bound)
	}
	t.Logf("%d patterns in %s", len(patterns), took.Round(time.Millisecond))
}

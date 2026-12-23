package aws

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

const (
	ofUsers = "arn:aws:iam::444455556666:user/"
	namedX  = ofUsers + "x"
	namedY  = ofUsers + "y"
)

// arnCondition is one condition on aws:PrincipalArn, as a member of a
// Condition block.
func arnCondition(operator string, values ...string) string {
	return `"` + operator + `":{"aws:PrincipalArn":["` + strings.Join(values, `","`) + `"]}`
}

// allowX is an Allow of user x under conditions, each a member of its block.
func allowX(conditions ...string) string {
	return `{"Effect":"Allow","Principal":{"AWS":"` + namedX + `"},"Action":"sts:AssumeRole"` + conditionOf(conditions) + `}`
}

// denyUnder is a Deny of a principal under conditions.
func denyUnder(principal string, conditions ...string) string {
	return `{"Effect":"Deny","Principal":` + principal + `,"Action":"sts:AssumeRole"` + conditionOf(conditions) + `}`
}

// conditionOf is the Condition member that holds operators, and none where
// there are none.
func conditionOf(operators []string) string {
	if len(operators) == 0 {
		return ""
	}
	return `,"Condition":{` + strings.Join(operators, ",") + `}`
}

// readOf is a policy of statements read, and its Allow.
func readOf(t *testing.T, statements ...string) (Reading, int) {
	t.Helper()
	r := mustParse(t, `{"Version":"2012-10-17","Statement":[`+strings.Join(statements, ",")+`]}`).Read(role, vocabulary)
	return r, slices.IndexFunc(r.Grants, func(g trust.Grant) bool { return g.Effect == trust.Allow })
}

// A grant is of a user where its Principal is one IAM user, and neither a role,
// an account nor everyone.
func TestAGrantIsOfAUserWhereItsPrincipalIsOne(t *testing.T) {
	for principal, want := range map[string]bool{
		`{"AWS":"` + namedX + `"}`:                        true,
		`{"AWS":"arn:aws:iam::444455556666:user/team/x"}`: true,
		`{"AWS":"arn:aws:iam::444455556666:role/x"}`:      false,
		`{"AWS":"arn:aws:iam::444455556666:root"}`:        false,
		`"*"`: false,
	} {
		r, i := readOf(t, `{"Effect":"Allow","Principal":`+principal+`,"Action":"sts:AssumeRole"}`)
		if got := r.OfAUser(i); got != want {
			t.Errorf("Principal %s: of a user %v, want %v", principal, got, want)
		}
	}
}

// A user nobody of whose names now gets in is let in by any other its own
// conditions ask for that no Deny read exactly refuses: each value or pattern
// they list is judged by itself. The grant keeps the name written, or, where its
// own conditions leave that out, what they ask for.
func TestAUserKeptOutNowIsReadByEveryOtherName(t *testing.T) {
	const everyone = `"*"`
	for _, c := range []struct {
		name       string
		statements []string
		holds      string // what the grant then holds aws:PrincipalArn to, "" for nobody
		any        string // and what every name of it is
	}{
		{"no condition", []string{allowX()}, namedX, ofUsers + "?*"},
		{"its own name", []string{allowX(arnCondition("StringEquals", namedX))}, namedX, namedX},
		{"every name a user may have", []string{allowX(arnCondition("StringLike", ofUsers+"*"))}, namedX, ofUsers + "?*"},
		{"another name", []string{allowX(arnCondition("StringEquals", namedY))}, namedY, namedY},
		{"a role's", []string{allowX(arnCondition("StringEquals", "arn:aws:iam::444455556666:role/x"))}, "", ""},
		{"a role's by a pattern", []string{allowX(arnCondition("StringLike", "arn:aws:iam::444455556666:role/*"))}, "", ""},
		{"a name IAM does not take", []string{allowX(arnCondition("StringEquals", ofUsers+"*"))}, "", ""},
		{"what is no ARN", []string{allowX(arnCondition("StringEquals", "x"))}, "", ""},
		{"a path IAM takes", []string{allowX(arnCondition("StringEquals", ofUsers+"*/x"))}, ofUsers + "*/x", ofUsers + "*/x"},
		{"two names at once", []string{allowX(arnCondition("StringEquals", namedX), arnCondition("StringLike", namedY))}, "", ""},
		{"names by a pattern", []string{allowX(arnCondition("StringLike", ofUsers+"a*"))}, ofUsers + "a*", ofUsers + "a*"},
		{"a condition not read", []string{allowX(arnCondition("ArnLike", ofUsers+"a*"))}, namedX, ofUsers + "?*"},
		{"names a Deny refuses whole", []string{allowX(arnCondition("StringLike", ofUsers+"a*")), denyUnder(everyone, arnCondition("StringLike", ofUsers+"a*"))}, "", ""},
		{"names a Deny refuses in part", []string{allowX(arnCondition("StringLike", ofUsers+"a*")), denyUnder(everyone, arnCondition("StringLike", ofUsers+"a?"))}, ofUsers + "a*", ofUsers + "a*"},
		{"two names, one of which a Deny refuses", []string{allowX(arnCondition("StringEquals", namedY, ofUsers+"z")), denyUnder(everyone, arnCondition("StringEquals", namedY))}, ofUsers + "z", ofUsers + "z"},
		{"a user's name or a role's", []string{allowX(arnCondition("StringEquals", namedY, "arn:aws:iam::444455556666:role/x"))}, namedY, namedY},
		{"a pattern over the kind", []string{allowX(arnCondition("StringLike", "arn:aws:iam::444455556666:????/y"))}, ofUsers + "?*", ofUsers + "?*"},
		{"a pattern wider than every user, all of whom a Deny refuses", []string{allowX(arnCondition("StringLike", "arn:*")), denyUnder(everyone, arnCondition("StringLike", ofUsers+"*"))}, "", ""},
		{"a Deny of each length", []string{allowX(), denyUnder(everyone, arnCondition("StringLike", ofUsers+"?", ofUsers+"??"))}, namedX, ofUsers + "?*"},
		{"a Deny of the user", []string{allowX(), denyUnder(`{"AWS":"` + namedX + `"}`)}, "", ""},
		{"a Deny of the user in an organisation", []string{allowX(), denyUnder(`{"AWS":"`+namedX+`"}`, `"StringEquals":{"aws:PrincipalOrgID":"o-a1b2c3d4e5"}`)}, namedX, ofUsers + "?*"},
		{"a Deny of the user's name in two conditions, the second of its names all", []string{allowX(), denyUnder(everyone, arnCondition("StringEquals", namedX), arnCondition("StringLike", ofUsers+"*"))}, namedX, ofUsers + "?*"},
		{"a Deny on another action", []string{allowX(), strings.Replace(denyUnder(everyone), "sts:AssumeRole", "sts:TagSession", 1)}, namedX, ofUsers + "?*"},
		{"an Allow of another action", []string{strings.Replace(allowX(), "sts:AssumeRole", "sts:TagSession", 1)}, "", ""},
	} {
		r, i := readOf(t, c.statements...)
		if _, ok := r.ByAnyName(i, false); ok {
			t.Errorf("%s: read by another name with nobody said to be kept out", c.name)
		}
		g, ok := r.ByAnyName(i, true)
		if ok != (c.holds != "") {
			t.Errorf("%s: read by another name %v, want %v", c.name, ok, c.holds != "")
		}
		if !ok {
			continue
		}
		// a value of the names given is written as a pattern of itself
		term := g.Admits.Terms()[0]
		if got := eval.ShapeOf(term[arnClaim]).Text; got != c.holds {
			t.Errorf("%s: held to %s, want %s", c.name, got, c.holds)
		}
		if got := eval.ShapeOf(AnyName(g, term)[arnClaim]).Text; got != c.any {
			t.Errorf("%s: every name of it is %s, want %s", c.name, got, c.any)
		}
		if !RestsOnAName(g) || RestsOnARename(g) != (c.holds != c.any) || g.Exact() || RestsOnAName(r.Grants[i]) {
			t.Errorf("%s: rests on a name %v, on a rename %v, exact %v; want it noted, a bound, and the grant read left as it was", c.name, RestsOnAName(g), RestsOnARename(g), g.Exact())
		}
	}
}

// Conditions on aws:PrincipalArn whose meeting would cost more than a document
// may are not read together, so what they ask of a name is not known.
func TestNamesTooManyToMeetAreNotKnown(t *testing.T) {
	var patterns, values []string
	for i := range 200 {
		patterns, values = append(patterns, fmt.Sprintf("%sa%d*", ofUsers, i)), append(values, fmt.Sprintf("%sb%d", ofUsers, i))
	}
	r, i := readOf(t, allowX(arnCondition("StringLike", patterns...), arnCondition("StringEquals", values...)))
	if _, ok := r.ByAnyName(i, true); !ok {
		t.Error("the user is said to have no name that lets it in")
	}
	r, i = readOf(t, allowX(), denyUnder(`{"AWS":"`+namedX+`"}`, arnCondition("StringLike", append(patterns, namedX)...), arnCondition("StringEquals", append(values, namedX)...)))
	if _, ok := r.ByAnyName(i, true); !ok {
		t.Error("a Deny whose names were not met is said to refuse every one")
	}
}

// A principal that is not a user keeps its name, and one in a statement that is
// not read whole is read as before.
func TestOnlyAUserIsReadByTheNamesItMayHave(t *testing.T) {
	for _, principal := range []string{"arn:aws:iam::444455556666:role/x", "arn:aws:sts::444455556666:federated-user/x"} {
		r, i := readOf(t, strings.ReplaceAll(allowX(arnCondition("StringEquals", namedY)), namedX, principal))
		if g, ok := r.ByAnyName(i, true); ok || !g.Admits.IsEmpty() || !g.Exact() {
			t.Errorf("%s under a condition on another ARN is read as %s, want nobody, exactly", principal, g.Admits)
		}
	}
	if g, i := readOf(t, strings.Replace(allowX(arnCondition("StringEquals", namedY)), `"Effect"`, `"NotPrincipals":1,"Effect"`, 1)); !g.Grants[i].Admits.IsTop() {
		t.Errorf("a statement not read whole is read as %s, want everything", g.Grants[i].Admits)
	}
}

// A Deny whose Principal is one role, user or federated user refuses at every
// step only an Allow whose Principal is the same one: a caller let in by the
// account, by "*" or by a condition has the name today, and another may have it
// tomorrow. What a condition of the Deny asks of a name follows the name, on
// both sides, and one of a session is not read exactly.
func TestADenyOfOnePrincipalIsOfItsIDAndNotOfItsName(t *testing.T) {
	const (
		account   = "arn:aws:iam::444455556666:root"
		r         = "arn:aws:iam::444455556666:role/r"
		q         = "arn:aws:iam::444455556666:role/q"
		federated = "arn:aws:sts::444455556666:federated-user/f"
		session   = "arn:aws:sts::444455556666:assumed-role/r/s"
	)
	allow := func(principal string, conditions ...string) string {
		return strings.Replace(allowX(conditions...), namedX, principal, 1)
	}
	deny := func(principal string, conditions ...string) string {
		return denyUnder(`{"AWS":["`+principal+`"]}`, conditions...)
	}
	is := func(names ...string) string { return arnCondition("StringEquals", names...) }
	for _, c := range []struct {
		name       string
		statements []string
		rests      bool
	}{
		{"the role", []string{allow(r), deny(r)}, false},
		{"the role by its name", []string{allow(r), denyUnder(`"*"`, is(r))}, false},
		{"the role under a condition on its name", []string{allow(r, is(r)), deny(r)}, false},
		{"another role", []string{allow(r), deny(q)}, false},
		{"the account's role of the name", []string{allow(account, is(r)), deny(r)}, true},
		{"the account's role of the name, by its id alone", []string{allow("444455556666", is(r)), deny(r)}, true},
		{"the account's user of the name", []string{allow(account, is(namedX)), deny(namedX)}, true},
		{"the account's federated user of the name", []string{allow(account, is(federated)), deny(federated)}, true},
		{"the federated user", []string{allow(federated), deny(federated)}, false},
		{"anyone's role of the name", []string{allow("*", is(r)), deny(r)}, true},
		{"anyone's role of the name, which is no ARN", []string{allow("*", is("r")), deny(r)}, false},
		{"the account's role of the name, denied by its name as well", []string{allow(account, is(r)), deny(r), denyUnder(`"*"`, is(r))}, false},
		{"the account's role of the name, denied with its account as well", []string{allow(account, is(r)), deny(r), deny(account)}, false},
		{"the account's role of the name, whose account a Deny spares not, which is asked where it is placed", []string{allow(account, is(r)), deny(r), denyUnder(`"*"`, `"StringNotEquals":{"aws:PrincipalAccount":"111122223333"}`)}, true},
		{"the account's role of the name, whose name a Deny spares not, which is asked where it is placed", []string{allow(account, is(r)), deny(r), denyUnder(`"*"`, arnCondition("StringNotEquals", q))}, true},
		{"the account's role of the name, denied while it has it", []string{allow(account, is(r)), deny(r, is(r))}, true},
		{"the account's role of the name, denied while it has another", []string{allow(account, is(r)), deny(r, is(q))}, false},
		{"the account's user of the name, denied while it has another", []string{allow(account, is(namedX)), deny(namedX, is(namedY))}, false},
		{"the account's role of the name, denied beside a tag", []string{allow(account, is(r)), deny(r, `"StringEquals":{"aws:PrincipalTag/team":"a"}`)}, false},
		{"the account's role of the name, denied in an organisation", []string{allow(account, is(r)), deny(r, `"StringEquals":{"aws:PrincipalOrgID":"o-a1b2c3d4e5"}`)}, false},
		{"the account's role of the name in an organisation, denied there", []string{allow(account, is(r), `"StringLike":{"aws:PrincipalOrgID":"o-a1b2c3d4e5"}`), deny(r, `"StringEquals":{"aws:PrincipalOrgID":"o-a1b2c3d4e5"}`)}, true},
		{"two roles of the account, both denied", []string{allow(account, is(r, q)), deny(r + `","` + q)}, true},
		{"two roles of the account, one denied", []string{allow(account, is(r, q)), deny(r)}, false},
		{"the account's roles", []string{allow(account, arnCondition("StringLike", "arn:aws:iam::444455556666:role/*")), deny(r)}, false},
		{"the account", []string{allow(account), deny(r)}, false},
		{"a session", []string{allow(session), deny(session)}, false},
		{"a role, beside its session", []string{allow(r), deny(session)}, false},
		{"the account's role of the name, beside its session", []string{allow(account, is(r)), deny(session)}, false},
		{"a session, beside its role", []string{allow(session), deny(r)}, false},
		{"the account's role of the name, spared by a NotPrincipal", []string{allow(account, is(r)), strings.Replace(deny(r), "Principal", "NotPrincipal", 1)}, false},
		{"the account's role of the name, not spared by a NotPrincipal", []string{allow(account, is(r)), strings.Replace(deny(q), "Principal", "NotPrincipal", 1)}, false},
	} {
		r, _ := readOf(t, c.statements...)
		for i, g := range r.Grants {
			want := c.rests && g.Effect == trust.Allow && g.Issuer == AWSPrincipalIssuer
			if _, got := r.ByAnyName(i, false); got != want {
				t.Errorf("%s: a %s of %s rests on a name %v, want %v", c.name, g.Effect, g.Admits, got, want)
			}
		}
	}
}

// The corpus case: a user a Deny names, one its own Allow asks for by another
// name, and the account's role of a name beside a Deny of the role that has it
// are not known to be kept out; a user asked for as a role is nobody.
func TestWhoAnAccountsNamesAloneKeepOutIsNotKnownToBe(t *testing.T) {
	const want = "kept out only by the names its account's users and roles have now: a Principal element names one by its id, a condition on aws:PrincipalArn by its name, which the account can change or give to another, so whether anyone gets in is not known"
	d, err := ParseTrustPolicy(readPolicy(t, "33-kept-out-by-a-name"))
	if err != nil {
		t.Fatal(err)
	}
	r := d.Read(role, vocabulary)
	for _, c := range []struct{ sid, principal, name, source string }{
		{"TheUserADenyNames", ofUsers + "deploy", ofUsers + "deploy", "statement[0].Principal"},
		{"AskedForByAnotherName", ofUsers + "build", ofUsers + "team/build", "statement[1].Condition"},
		{"TheAccountsRoleOfAName", "arn:aws:iam::444455556666:root", "arn:aws:iam::444455556666:role/ci", "statement[3].Condition"},
	} {
		g, ok := r.ByAnyName(slices.IndexFunc(r.Written, func(w Written) bool { return w.Text == c.principal }), true)
		if got := g.Admits.String(); !ok || got != `{aws:principalaccount="444455556666", aws:principalarn="`+c.name+`"}` || g.Exact() {
			t.Errorf("%s: %s, exact %v, want the name its statement writes, a bound", c.sid, got, g.Exact())
		}
		if a, ok := findAnomaly(g, trust.Unmodelled, "aws:PrincipalArn"); !ok || a.Claim != arnClaim || a.Message != want || a.Source != c.source {
			t.Errorf("%s: anomaly = %+v, %v; want the sentence %s", c.sid, a, ok, want)
		}
	}
	if g, ok := r.ByAnyName(slices.IndexFunc(r.Written, func(w Written) bool { return w.Text == ofUsers+"release" }), true); ok || !g.Admits.IsEmpty() || !g.Exact() {
		t.Errorf("AskedForAsARole: %s, exact %v; want nobody, exactly", g.Admits, g.Exact())
	}
}

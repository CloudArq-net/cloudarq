package oracle

import (
	"fmt"
	"strings"
	"testing"
)

// partNotRead is the reason given for a policy of which the engine did not
// read a part.
const partNotRead = "the engine did not read a part of the policy, so its answer is not to the whole of it, and none of it is compared"

// unreadPart is a policy with one part the engine does not read, and what
// that part is.
type unreadPart struct{ name, policy string }

// unreadParts is every way these tests know for a part of a trust policy
// to go unread: each way a member of a statement can, with the statement an
// Allow and a Deny, granting an action that assumes no role and one that
// does, alone and beside a sound Allow; and each way a member of the
// document can.
func unreadParts() []unreadPart {
	const (
		sid       = `"Sid":"One"`
		account   = `"Principal":{"AWS":"111122223333"}`
		condition = `"Condition":{"StringEquals":{"sts:ExternalId":"x"}}`
		sound     = `{"Effect":"Allow","Principal":{"AWS":"444455556666"},"Action":"sts:AssumeRole"}`
	)
	principals := []unreadPart{
		{"a principal kind in lower case", `"Principal":{"AWS":"111122223333","aws":"*"}`},
		{"a principal kind not known", `"Principal":{"AWS":"111122223333","Robot":"x"}`},
		{"a principal kind twice", `"Principal":{"AWS":"111122223333","AWS":"444455556666"}`},
		{"Principal twice", account + `,"Principal":{"AWS":"444455556666"}`},
		{"no Principal", ``},
		{"Principal null", `"Principal":null`},
		{"Principal a number", `"Principal":7`},
		{"Principal a list", `"Principal":["111122223333"]`},
		{"Principal of no kind", `"Principal":{}`},
		{"NotPrincipal", `"NotPrincipal":{"AWS":"111122223333"}`},
		{"NotPrincipal beside Principal", account + `,"NotPrincipal":{"AWS":"444455556666"}`},
		{"a principal that is no account", `"Principal":{"AWS":"someone"}`},
		{"a principal holding a variable", `"Principal":{"AWS":"${aws:username}"}`},
		{"a principal that is a number", `"Principal":{"AWS":[111122223333]}`},
		{"a principal kind listing nobody", `"Principal":{"AWS":[]}`},
		{"a canonical user", `"Principal":{"CanonicalUser":"x"}`},
		{"a service that is none", `"Principal":{"Service":"not a service"}`},
		{"a provider that is none", `"Principal":{"Federated":"not a provider"}`},
	}
	conditions := []unreadPart{
		{"an operator not known", `"Condition":{"Sometimes":{"sts:ExternalId":"x"}}`},
		{"an operator in lower case", `"Condition":{"stringequals":{"sts:ExternalId":"x"}}`},
		{"an operator twice", `"Condition":{"StringEquals":{"sts:ExternalId":"x"},"StringEquals":{"sts:ExternalId":"y"}}`},
		{"a key with no prefix", `"Condition":{"StringEquals":{"ExternalId":"x"}}`},
		{"a key of the request", `"Condition":{"StringEquals":{"aws:SourceIp":"192.0.2.1"}}`},
		{"a key twice", `"Condition":{"StringEquals":{"sts:ExternalId":"x","sts:ExternalId":"y"}}`},
		{"a key holding a variable", `"Condition":{"StringEquals":{"sts:${x}":"x"}}`},
		{"a value holding a variable", `"Condition":{"StringEquals":{"sts:ExternalId":"${aws:username}"}}`},
		{"a value that is an object", `"Condition":{"StringEquals":{"sts:ExternalId":{"x":"y"}}}`},
		{"no value", `"Condition":{"StringEquals":{"sts:ExternalId":[]}}`},
		{"Condition twice", condition + `,` + condition},
		{"Condition a list", `"Condition":[{"StringEquals":{"sts:ExternalId":"x"}}]`},
		{"Condition a string", `"Condition":"x"`},
		{"an operator that holds a list", `"Condition":{"StringEquals":["x"]}`},
		{"an operator that holds nothing", `"Condition":{"StringEquals":{}}`},
		{"a date", `"Condition":{"DateLessThan":{"aws:CurrentTime":"2026-01-01T00:00:00Z"}}`},
		{"an operator that passes with no key", `"Condition":{"StringEqualsIfExists":{"sts:ExternalId":"x"}}`},
		{"an operator that negates", `"Condition":{"StringNotEquals":{"sts:ExternalId":"x"}}`},
		{"an operator of a set", `"Condition":{"ForAllValues:StringEquals":{"sts:ExternalId":"x"}}`},
		{"Null", `"Condition":{"Null":{"sts:ExternalId":"false"}}`},
	}
	sids := []unreadPart{
		{"Sid a number", `"Sid":7`},
		{"Sid twice", sid + `,"Sid":"Two"`},
	}
	var out []unreadPart
	for _, effect := range []string{"Allow", "Deny"} {
		for _, action := range []string{assumeRole, "sts:TagSession"} {
			add := func(name string, members ...string) {
				s := `{"Effect":"` + effect + `","Action":"` + action + `"`
				for _, m := range members {
					if m != "" {
						s += "," + m
					}
				}
				s += "}"
				what := fmt.Sprintf("%s, %s of %s", name, effect, action)
				out = append(out, unreadPart{what, document(s)}, unreadPart{what + ", beside a sound Allow", document(sound, s)})
			}
			for _, p := range principals {
				add(p.name, sid, p.policy, condition)
			}
			for _, c := range conditions {
				add(c.name, sid, account, c.policy)
				add(c.name+", its principal listed twice", sid, `"Principal":{"AWS":["111122223333","111122223333"]}`, c.policy)
			}
			for _, s := range sids {
				add(s.name, s.policy, account, condition)
			}
			whole := `"Statement":[{` + sid + `,"Effect":"` + effect + `","Action":"` + action + `",` + account + `}]`
			const version = `"Version":"2012-10-17"`
			for _, d := range []unreadPart{
				{"Version twice", version + `,` + version + `,` + whole},
				{"Version a number", `"Version":2012,` + whole},
				{"a Version not known", `"Version":"2012-10-18",` + whole},
				{"Statement twice", version + `,` + whole + `,` + whole},
				{"Statement twice, once with nothing in it", version + `,` + whole + `,"Statement":[]`},
				{"Id twice", version + `,"Id":"a","Id":"b",` + whole},
				{"Id a number", version + `,"Id":7,` + whole},
				{"a member of the document not known", version + `,"statement":[],` + whole},
			} {
				out = append(out, unreadPart{d.name + ", " + effect + " of " + action, "{" + d.policy + "}"})
			}
		}
	}
	return out
}

// comesTo is the one line a policy comes to when every call about it, and
// every call whose answer is certain, is answered as the engine would have
// it: "compared", or the reason it is not. The reason Write gives and the
// one Score gives are the same.
func comesTo(t *testing.T, policy string) string {
	t.Helper()
	calls, file := written(t, Policy{"p.json", []byte(policy)})
	text := scored(t, calls.File, repliesTo(t, file.Calls, rightly(func(call) string { return pass }))).Text()
	if strings.HasPrefix(text, "1 answers of the engine: 1 compared, 0 not\n") && calls.Asked == 1 {
		return "compared"
	}
	reasonIn := func(s, before string) string {
		_, s, _ = strings.Cut(s, before+"\n  1: ")
		s, _, _ = strings.Cut(s, "\n    \"p.json\"\n")
		return s
	}
	said, counted := reasonIn(calls.Summary(), "1 policies: 0 asked about, 1 not"), reasonIn(text, "not compared: 1 (never a pass)")
	if said != counted || said == "" {
		t.Errorf("write gives the reason %q, and score %q", said, counted)
	}
	return said
}

// TestAPolicyNotReadWholeIsNeverCompared: where the engine says of any part
// of a policy that it did not read it, AWS is not asked about the policy
// and it counts as not compared, though every reply be a PASS: in an Allow
// and in a Deny, and in a statement that lets nobody assume the role
// whatever the part says, where the answer is right all the same. The
// answer to such a policy is the engine's and not all of the policy's.
func TestAPolicyNotReadWholeIsNeverCompared(t *testing.T) {
	parts := unreadParts()
	parts = append(parts,
		unreadPart{"a kind and an operator in lower case", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"111122223333","aws":"*"},"Action":"sts:TagSession","Condition":{"stringequals":{"sts:ExternalId":"x"}}}]}`},
		// The first operator holds a key AWS says its check cannot compare,
		// and a JSON decoder keeps the second.
		unreadPart{"an operator twice, a key AWS cannot compare under the first", document(`{"Effect":"Allow","Principal":{"AWS":"111122223333"},"Action":"sts:TagSession","Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-example1234"},"StringEquals":{"sts:ExternalId":"x"}}}`)},
		// A role as people write it, sound but for the tags it takes: the
		// whole policy is declined for them.
		unreadPart{"tags held by a condition, in a statement of their own", document(oneAccount, `{"Effect":"Allow","Principal":{"AWS":"111122223333"},"Action":"sts:TagSession","Condition":{"StringLike":{"aws:RequestTag/team":"*"}}}`)},
	)
	compared := 0
	for _, p := range parts {
		if got := comesTo(t, p.policy); got != partNotRead {
			compared++
			t.Errorf("%s: %s, not %q", p.name, got, partNotRead)
		}
	}
	t.Logf("%d policies with a part not read, %d of them come to anything else", len(parts), compared)
}

// TestAPolicyReadWholeIsCompared: a note that says what was read, and not
// that something was not, keeps no policy from being compared: that a
// statement's action assumes no role, that a principal is a service or
// everyone, that a star is read as the character it is.
func TestAPolicyReadWholeIsCompared(t *testing.T) {
	const account = `"Principal":{"AWS":"111122223333"}`
	const token = `,"Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"},"StringLike":{"token.actions.githubusercontent.com:sub":"repo:acme/*"}}`
	for _, c := range []struct{ name, statement string }{
		{"sts:TagSession", `{"Effect":"Allow",` + account + `,"Action":"sts:TagSession"}`},
		{"sts:TagSession refused", `{"Effect":"Deny",` + account + `,"Action":"sts:TagSession"}`},
		{"sts:TagSession to everyone", `{"Effect":"Allow","Principal":"*","Action":"sts:TagSession"}`},
		{"sts:AssumeRole and sts:TagSession", `{"Effect":"Allow",` + account + `,"Action":["sts:AssumeRole","sts:TagSession"]}`},
		{"GitHub", `{"Effect":"Allow",` + github + `,"Action":"sts:AssumeRoleWithWebIdentity"` + token + `}`},
		{"GitHub, with no condition", `{"Effect":"Allow",` + github + `,"Action":"sts:AssumeRoleWithWebIdentity"}`},
		{"GitHub, with a star compared as written", `{"Effect":"Allow",` + github + `,"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:sub":"repo:acme/*"}}}`},
		{"an account with an external id", `{"Sid":"Partner","Effect":"Allow",` + account + `,"Action":"sts:AssumeRole","Condition":{"StringEquals":{"sts:ExternalId":"x"}}}`},
		{"an account listed twice", `{"Effect":"Allow","Principal":{"AWS":["111122223333","111122223333"]},"Action":"sts:AssumeRole"}`},
		{"a user refused", `{"Effect":"Deny","Principal":{"AWS":"arn:aws:iam::111122223333:user/mallory"},"Action":"sts:AssumeRole"}`},
		{"a service", `{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}`},
	} {
		for _, policy := range []string{
			`{"Version":"2012-10-17","Id":"an-id","Statement":` + c.statement + `}`,
			`{"Statement":[` + c.statement + `]}`,
		} {
			if got := comesTo(t, policy); got != "compared" {
				t.Errorf("%s: not compared: %s", c.name, got)
			}
		}
	}
}

// TestTextReadByAnotherVersionIsNotSent: a "${" is plain text in a policy of
// version 2008-10-17, and of none, and a policy variable in the one the
// answer is written in, 2012-10-17. So neither a key nor a value that holds
// one is sent, whatever statement it stands in. A key that names another
// provider before one is no part the engine reads, since what follows its
// colon is no claim's name and may be more of the provider's: that alone
// keeps its policy from being sent.
func TestTextReadByAnotherVersionIsNotSent(t *testing.T) {
	const why = "the engine does not write its answer as a trust policy, since another reader may read a part of it otherwise, as a wildcard in a principal's name or a \"${\""
	for _, version := range []string{`"Version":"2008-10-17",`, ``} {
		for _, action := range []string{"sts:AssumeRoleWithWebIdentity", "sts:TagSession"} {
			for _, c := range []struct{ condition, why string }{
				{`"accounts.google.com:${sub}":"x"`, partNotRead},
				{`"token.actions.githubusercontent.com:sub":"repo:${acme}/x"`, why},
			} {
				policy := `{` + version + `"Statement":[{"Effect":"Allow",` + github + `,"Action":"` + action + `","Condition":{"StringEquals":{` + c.condition + `}}}]}`
				if got := comesTo(t, policy); got != c.why {
					t.Errorf("%s, %s on %s: %s, not %q", version, c.condition, action, got, c.why)
				}
			}
		}
	}
}

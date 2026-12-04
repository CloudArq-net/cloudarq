package aws

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"pgregory.net/rapid"

	"github.com/CloudArq-net/cloudarq/internal/parse/casefold"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// writtenAt is where the grant read from the principal text, under member,
// is written, as GrantsWritten reads it: the offsets RemovePrincipal is
// given are the reader's, never searched for. nth counts from 0 among the
// grants read from that principal.
func writtenAt(t *testing.T, policy, member, text string, nth int) (int, int) {
	t.Helper()
	_, written := mustParse(t, policy).GrantsWritten(role, LowercaseVocabulary())
	for _, w := range written {
		if w.Member == member && w.Text == text {
			if nth == 0 {
				return w.Start, w.End
			}
			nth--
		}
	}
	t.Fatalf("no grant is read from %s %q in %s", member, text, policy)
	return 0, 0
}

// RemovePrincipal takes out the least that removes the principal: the
// principal from a list that names others, with the comma beside it; the
// member of Principal it is the only value of, beside other members; or
// the statement, when its Principal names nothing else, with the comma
// beside it. Every other byte stays as written: whitespace, escapes and the
// statements around it.
func TestRemovePrincipalTakesOutTheLeast(t *testing.T) {
	cases := []struct {
		name, policy, member, text string
		nth                        int
		want                       string
		removed                    Removed
	}{
		{"the first of a list", `{"Statement":[{"Effect":"Allow","Principal":{"AWS":["111122223333","444455556666"]},"Action":"sts:AssumeRole"}]}`, "AWS", "111122223333", 0,
			`{"Statement":[{"Effect":"Allow","Principal":{"AWS":["444455556666"]},"Action":"sts:AssumeRole"}]}`, RemovedPrincipal},
		{"the middle of a list, spaced", `{"Statement":[{"Effect":"Allow","Principal":{"AWS":[ "777788889999" , "111122223333" , "444455556666" ]},"Action":"sts:AssumeRole"}]}`, "AWS", "111122223333", 0,
			`{"Statement":[{"Effect":"Allow","Principal":{"AWS":[ "777788889999" , "444455556666" ]},"Action":"sts:AssumeRole"}]}`, RemovedPrincipal},
		{"the last of a list, on lines of their own", "{\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":[\n  \"444455556666\",\r\n  \"arn:aws:iam::111122223333:root\"\n]},\"Action\":\"sts:AssumeRole\"}]}", "AWS", "arn:aws:iam::111122223333:root", 0,
			"{\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":[\n  \"444455556666\"\n]},\"Action\":\"sts:AssumeRole\"}]}", RemovedPrincipal},
		{"one of two spellings of one account, the second", `{"Statement":[{"Effect":"Allow","Principal":{"AWS":["111122223333","111122223333"]},"Action":"sts:AssumeRole"}]}`, "AWS", "111122223333", 1,
			`{"Statement":[{"Effect":"Allow","Principal":{"AWS":["111122223333"]},"Action":"sts:AssumeRole"}]}`, RemovedPrincipal},
		{"escaped, in a list", `{"Statement":[{"Effect":"Allow","Principal":{"AWS":["arn:aws:iam::111122223333:root","444455556666"]},"Action":"sts:AssumeRole"}]}`, "AWS", "arn:aws:iam::111122223333:root", 0,
			`{"Statement":[{"Effect":"Allow","Principal":{"AWS":["444455556666"]},"Action":"sts:AssumeRole"}]}`, RemovedPrincipal},
		{"a string beside another kind", `{"Statement":[{"Effect":"Allow","Principal":{"AWS":"111122223333","Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}`, "AWS", "111122223333", 0,
			`{"Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}`, RemovedKind},
		{"a list of one, after another kind", `{"Statement":[{"Effect":"Allow","Principal":{"Service": "ec2.amazonaws.com", "AWS": ["111122223333"]},"Action":"sts:AssumeRole"}]}`, "AWS", "111122223333", 0,
			`{"Statement":[{"Effect":"Allow","Principal":{"Service": "ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}`, RemovedKind},
		{"a kind written twice, the first copy", `{"Statement":[{"Effect":"Allow","Principal":{"AWS":"111122223333","AWS":"444455556666"},"Action":"sts:AssumeRole"}]}`, "AWS", "111122223333", 0,
			`{"Statement":[{"Effect":"Allow","Principal":{"AWS":"444455556666"},"Action":"sts:AssumeRole"}]}`, RemovedKind},
		{"the only principal of the first statement", `{"Version":"2012-10-17","Statement":[{"Sid":"Partner","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"sts:AssumeRole"},{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}`, "AWS", "arn:aws:iam::111122223333:root", 0,
			`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}`, RemovedStatement},
		{"the only principal of the last statement, a list of one, indented", "{\n  \"Statement\": [\n    {\"Effect\": \"Allow\", \"Principal\": {\"Service\": \"ec2.amazonaws.com\"}, \"Action\": \"sts:AssumeRole\"},\n    {\"Effect\": \"Allow\", \"Principal\": {\"AWS\": [\"111122223333\"]}, \"Action\": \"sts:AssumeRole\"}\n  ]\n}", "AWS", "111122223333", 0,
			"{\n  \"Statement\": [\n    {\"Effect\": \"Allow\", \"Principal\": {\"Service\": \"ec2.amazonaws.com\"}, \"Action\": \"sts:AssumeRole\"}\n  ]\n}", RemovedStatement},
		{"the only principal of the only statement", `{"Version":"2012-10-17","Statement":[ {"Effect":"Allow","Principal":{"AWS":"111122223333"},"Action":"sts:AssumeRole"} ]}`, "AWS", "111122223333", 0,
			`{"Version":"2012-10-17","Statement":[]}`, RemovedStatement},
		{"a statement written as the Statement member's object", `{"Statement":{"Effect":"Allow","Principal":{"AWS":"111122223333"},"Action":"sts:AssumeRole"},"Version":"2012-10-17"}`, "AWS", "111122223333", 0,
			`{"Version":"2012-10-17"}`, RemovedStatement},
		{"a Principal that is * itself", `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"},{"Effect":"Allow","Principal":{"AWS":"111122223333"},"Action":"sts:AssumeRole"}]}`, "", "*", 0,
			`{"Statement":[{"Effect":"Allow","Principal":{"AWS":"111122223333"},"Action":"sts:AssumeRole"}]}`, RemovedStatement},
		{"Principal written twice, the copy that names it alone", `{"Statement":[{"Effect":"Allow","Principal":{"AWS":"111122223333"},"Principal":{"AWS":"444455556666"},"Action":"sts:AssumeRole"},{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}`, "AWS", "111122223333", 0,
			`{"Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}`, RemovedStatement},
		{"Statement written twice, the second", `{"Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}],"Statement":[{"Effect":"Allow","Principal":{"AWS":["111122223333","444455556666"]},"Action":"sts:AssumeRole"}]}`, "AWS", "444455556666", 0,
			`{"Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}],"Statement":[{"Effect":"Allow","Principal":{"AWS":["111122223333"]},"Action":"sts:AssumeRole"}]}`, RemovedPrincipal},
	}
	for _, c := range cases {
		start, end := writtenAt(t, c.policy, c.member, c.text, c.nth)
		got, removed, err := RemovePrincipal([]byte(c.policy), start, end)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if string(got) != c.want || removed != c.removed {
			t.Errorf("%s: removed %d giving\n%s\nwant %d giving\n%s", c.name, removed, got, c.removed, c.want)
		}
	}
}

// RemovePrincipal refuses offsets that are not exactly one principal string
// under a statement's Principal, and a principal of a statement it may not
// edit: one that is not an Allow written once, or one that writes
// NotPrincipal. It never moves the offsets to the nearest principal, and
// what it refuses it does not change.
func TestRemovePrincipalRefusesWhatItMayNotEdit(t *testing.T) {
	const partner = `{"Statement":[{"Effect":"Allow","Principal":{"AWS":["111122223333","444455556666"]},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:SourceAccount":"111122223333"}}}],"Statment":{"Effect":"Allow","Principal":{"AWS":"777788889999"},"Action":"sts:AssumeRole"}}`
	at := func(policy, literal string, nth int) (int, int) {
		i := -1
		for n := 0; n <= nth; n++ {
			next := strings.Index(policy[i+1:], literal)
			if next < 0 {
				t.Fatalf("%s is not in %s %d times", literal, policy, nth+1)
			}
			i += 1 + next
		}
		return i, i + len(literal)
	}
	leafStart, leafEnd := at(partner, `"111122223333"`, 0)
	condStart, condEnd := at(partner, `"111122223333"`, 1)
	misspeltStart, misspeltEnd := at(partner, `"777788889999"`, 0)
	effectStart, effectEnd := at(partner, `"Allow"`, 0)
	cases := []struct {
		name, policy string
		start, end   int // -1 for where the policy first spells "111122223333"
		says         string
	}{
		{"one byte early", partner, leafStart - 1, leafEnd, "are not one principal"},
		{"inside the quotes", partner, leafStart + 1, leafEnd - 1, "are not one principal"},
		{"one byte long", partner, leafStart, leafEnd + 1, "are not one principal"},
		{"a condition's value that spells the account", partner, condStart, condEnd, "are not one principal"},
		{"the Effect", partner, effectStart, effectEnd, "are not one principal"},
		{"a principal in a member the grammar does not define", partner, misspeltStart, misspeltEnd, "are not one principal"},
		{"past the end", partner, len(partner) + 4, len(partner) + 18, "are not one principal"},
		{"under NotPrincipal", `{"Statement":[{"Effect":"Deny","NotPrincipal":{"AWS":"111122223333"},"Action":"sts:AssumeRole"}]}`, -1, -1, "are not one principal"},
		{"a Deny", `{"Statement":[{"Effect":"Deny","Principal":{"AWS":"111122223333"},"Action":"sts:AssumeRole"}]}`, -1, -1, `Effect once, as "Allow"`},
		{"an Effect in another case", `{"Statement":[{"Effect":"allow","Principal":{"AWS":"111122223333"},"Action":"sts:AssumeRole"}]}`, -1, -1, `Effect once, as "Allow"`},
		{"an Effect written twice", `{"Statement":[{"Effect":"Allow","Effect":"Allow","Principal":{"AWS":"111122223333"},"Action":"sts:AssumeRole"}]}`, -1, -1, `Effect once, as "Allow"`},
		{"an Effect that is not a string", `{"Statement":[{"Effect":true,"Principal":{"AWS":"111122223333"},"Action":"sts:AssumeRole"}]}`, -1, -1, `Effect once, as "Allow"`},
		{"no Effect", `{"Statement":[{"Principal":{"AWS":"111122223333"},"Action":"sts:AssumeRole"}]}`, -1, -1, `Effect once, as "Allow"`},
		{"NotPrincipal beside Principal", `{"Statement":[{"Effect":"Allow","Principal":{"AWS":"111122223333"},"NotPrincipal":{"AWS":"444455556666"},"Action":"sts:AssumeRole"}]}`, -1, -1, "writes NotPrincipal"},
		{"a condition's value in a statement written as the Statement member's object", `{"Statement":{"Effect":"Allow","Principal":{"AWS":"444455556666"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:SourceAccount":"111122223333"}}}}`, -1, -1, "are not one principal"},
		{"a Statement that is a string", `{"Statement":"111122223333"}`, -1, -1, "are not one principal"},
		{"a statement that is not an object", `{"Statement":["111122223333"]}`, -1, -1, "are not one principal"},
		{"a Principal that is a list", `{"Statement":[{"Effect":"Allow","Principal":["111122223333"],"Action":"sts:AssumeRole"}]}`, -1, -1, "are not one principal"},
		{"not JSON", `{"Statement":["111122223333"`, -1, -1, "the policy is not read"},
		{"not an object", `["111122223333"]`, -1, -1, "not an object"},
	}
	for _, c := range cases {
		if c.start < 0 {
			// the first account the policy spells, as its literal
			c.start, c.end = at(c.policy, `"111122223333"`, 0)
		}
		got, removed, err := RemovePrincipal([]byte(c.policy), c.start, c.end)
		if err == nil || !strings.Contains(err.Error(), c.says) || got != nil || removed != 0 {
			t.Errorf("%s: removed %d giving %s, err %v; want a refusal that says %q", c.name, removed, got, err, c.says)
		}
	}
}

// Over generated policies, removing any principal of an Allow statement
// leaves a policy the parser reads whose principals are the original's but
// that one, or but every principal of its statement when the statement
// went, each still written at offsets that hold it; and the bytes outside
// what was removed are the original's.
func TestRemovePrincipalRemovesThatPrincipalAndNothingElse(t *testing.T) {
	accounts := []string{"111122223333", "444455556666", "arn:aws:iam::777788889999:root", "arn:aws:iam::111122223333:role/a\\u002fb"}
	kinds := []string{"AWS", "Service"}
	removedEach := map[Removed]int{}
	rapid.Check(t, func(t *rapid.T) {
		var statements []string
		for n := rapid.IntRange(1, 3).Draw(t, "statements"); n > 0; n-- {
			var members []string
			for _, kind := range kinds {
				count := rapid.IntRange(0, 3).Draw(t, kind)
				if count == 0 {
					continue
				}
				var names []string
				for ; count > 0; count-- {
					if kind == "Service" {
						names = append(names, `"ec2.amazonaws.com"`)
						continue
					}
					names = append(names, `"`+rapid.SampledFrom(accounts).Draw(t, "account")+`"`)
				}
				if len(names) == 1 && rapid.Bool().Draw(t, "as a string") {
					members = append(members, `"`+kind+`": `+names[0])
					continue
				}
				members = append(members, `"`+kind+`": [`+strings.Join(names, ",\n  ")+`]`)
			}
			if len(members) == 0 {
				members = []string{`"AWS": "111122223333"`}
			}
			effect := rapid.SampledFrom([]string{"Allow", "Allow", "Deny"}).Draw(t, "effect")
			statements = append(statements, `{"Effect": "`+effect+`", "Principal": {`+strings.Join(members, ", ")+`}, "Action": "sts:AssumeRole"}`)
		}
		policy := "{\"Version\": \"2012-10-17\", \"Statement\": [\n" + strings.Join(statements, ",\n") + "\n]}"
		d, err := ParseTrustPolicy([]byte(policy))
		if err != nil {
			t.Fatalf("%s: %v", policy, err)
		}
		_, written := d.GrantsWritten(role, LowercaseVocabulary())
		pick := rapid.IntRange(0, len(written)-1).Draw(t, "principal")
		w := written[pick]
		got, removed, err := RemovePrincipal([]byte(policy), w.Start, w.End)
		statementOf := func(raw string, at int) int { return strings.Count(raw[:at], "\"Effect\"") - 1 }
		allow := strings.Contains(statements[statementOf(policy, w.Start)], `"Allow"`)
		if !allow {
			if err == nil {
				t.Fatalf("%s: the principal at %d-%d of a Deny was removed", policy, w.Start, w.End)
			}
			return
		}
		if err != nil {
			t.Fatalf("%s: %v", policy, err)
		}
		removedEach[removed]++
		after, err := ParseTrustPolicy(got)
		if err != nil {
			t.Fatalf("%s with %d-%d removed is\n%s\nwhich does not read: %v", policy, w.Start, w.End, got, err)
		}
		_, left := after.GrantsWritten(role, LowercaseVocabulary())
		want := map[string]int{}
		for i, o := range written {
			gone := i == pick || removed == RemovedStatement && statementOf(policy, o.Start) == statementOf(policy, w.Start)
			if !gone {
				want[o.Member+" "+o.Text]++
			}
		}
		for _, l := range left {
			want[l.Member+" "+l.Text]--
			var decoded string
			if json.Unmarshal(got[l.Start:l.End], &decoded) != nil || decoded != l.Text {
				t.Fatalf("%s: what is left says %q is written at %d-%d of\n%s", policy, l.Text, l.Start, l.End, got)
			}
		}
		for principal, n := range want {
			if n != 0 {
				t.Fatalf("%s with %d-%d removed (%d) is\n%s\nand %q is left %d times too few", policy, w.Start, w.End, removed, got, principal, n)
			}
		}
		if !strings.HasSuffix(policy, string(got[prefixKept(policy, got):])) {
			t.Fatalf("%s: more than one run of bytes was removed:\n%s", policy, got)
		}
	})
	for _, r := range []Removed{RemovedPrincipal, RemovedKind, RemovedStatement} {
		if removedEach[r] == 0 {
			t.Errorf("no generated policy removed %s; counts %v", fmt.Sprint(r), removedEach)
		}
	}
}

// prefixKept is how many leading bytes the edited policy shares with the
// original.
func prefixKept(original string, edited []byte) int {
	n := 0
	for n < len(original) && n < len(edited) && original[n] == edited[n] {
		n++
	}
	return n
}

// LetNoOneIn writes the trust policy that lets no one in: one statement, a
// Deny of sts:AssumeRole to every AWS principal, after the Version the
// original writes, its value as written, and no other member of the
// original. A policy that writes no Version gets none. A Version IAM
// refuses, written twice, not a string, or neither of the two language
// versions, is refused, since the replacement would keep it.
func TestLetNoOneInKeepsTheVersionAsWritten(t *testing.T) {
	const statement = `"Statement": [
    {
      "Sid": "DenyEveryone",
      "Effect": "Deny",
      "Principal": {"AWS": "*"},
      "Action": "sts:AssumeRole"
    }
  ]
}`
	only := `{"Effect":"Allow","Principal":{"AWS":"111122223333"},"Action":"sts:AssumeRole"}`
	cases := []struct{ name, policy, versions string }{
		{"2012-10-17, spaced", "{\n  \"Version\": \"2012-10-17\",\n  \"Statement\": [" + only + "]\n}", `  "Version": "2012-10-17",` + "\n"},
		{"2008-10-17, after the statement, unspaced", `{"Statement":` + only + `,"Version":"2008-10-17"}`, `  "Version": "2008-10-17",` + "\n"},
		{"escaped, the name too", `{"\u0056ersion":"2012\u002d10-17","Statement":[` + only + `]}`, `  "Version": "2012\u002d10-17",` + "\n"},
		{"none, beside an Id", `{"Id":"partner","Statement":[` + only + `]}`, ""},
	}
	for _, c := range cases {
		got, err := LetNoOneIn([]byte(c.policy))
		if want := "{\n" + c.versions + "  " + statement; err != nil || string(got) != want {
			t.Errorf("%s: %v\n%s\nwant\n%s", c.name, err, got, want)
			continue
		}
		d, err := ParseTrustPolicy(got)
		if err != nil || len(d.Statements) != 1 || d.Statements[0].Sid != "DenyEveryone" {
			t.Errorf("%s: the policy written reads as %+v, %v", c.name, d, err)
			continue
		}
		grants, _ := d.GrantsWritten(role, LowercaseVocabulary())
		if len(grants) == 0 {
			t.Errorf("%s: the policy written makes no grant", c.name)
		}
		for _, g := range grants {
			if g.Effect != trust.Deny {
				t.Errorf("%s: the policy written makes a grant whose effect is %s", c.name, g.Effect)
			}
		}
	}
	for _, c := range []struct{ name, policy, says string }{
		{"not JSON", `{"Statement":[`, "the policy is not read"},
		{"not an object", `["2012-10-17"]`, "not an object"},
		{"Version written twice", `{"Version":"2008-10-17","Statement":[` + only + `],"Version":"2012-10-17"}`, "the policy writes Version more than once"},
		{"Version not a string", `{"Version":20121017,"Statement":[` + only + `]}`, "Version is a number (20121017), not a string"},
		{"Version an object", `{"Version":{"Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"}]},"Statement":[` + only + `]}`, "Version is an object ("},
		{"Version neither of the two", `{"Version":"2013-10-17","Statement":[` + only + `]}`, `Version "2013-10-17" is neither "2012-10-17" nor "2008-10-17"`},
	} {
		if got, err := LetNoOneIn([]byte(c.policy)); err == nil || !strings.Contains(err.Error(), c.says) || got != nil {
			t.Errorf("%s: %s, %v; want a refusal that says %q", c.name, got, err, c.says)
		}
	}
}

// statementSpan is where the nth statement of policy is written, counted
// from 0 over the Statement members' objects in document order, as the
// reader's layout locates it: the offsets AddCondition is given are the
// statement object's own bytes, never searched for.
func statementSpan(t interface {
	Helper()
	Fatalf(string, ...any)
}, policy string, nth int) (int, int) {
	t.Helper()
	root, err := parseTree([]byte(policy))
	if err != nil {
		t.Fatalf("%s: %v", policy, err)
	}
	for _, m := range root.members {
		if m.name != "Statement" {
			continue
		}
		statements := []*value{m.value}
		if m.value.kind == kindArray {
			statements = m.value.items
		}
		for _, s := range statements {
			if s.kind != kindObject {
				continue
			}
			if nth == 0 {
				return s.start, s.end
			}
			nth--
		}
	}
	t.Fatalf("%s has no statement %d", policy, nth)
	return 0, 0
}

// AddCondition adds one key under StringEquals and writes nothing else: a
// Condition where the statement writes none, a StringEquals block where
// the Condition writes none, the key in the StringEquals block where the
// block does not name it, each after the last member of the object it goes
// in, with the separators that object already writes; or, where the block
// names the key with a list that holds the value, the list replaced by the
// value. Every other byte stays as written. AWS documents the key: "This
// key contains the name of the environment used by the job. Use this to
// implement environment-based access controls, such as separate
// permissions for development, staging, and production environments." and
// "This key identifies the git ref (branch or tag) that triggered the
// workflow run." (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html,
// read 25 Nov 2026), and the operator: "If the key that you specify in a
// policy condition is not present in the request context, the values do
// not match", which is why a token with no environment is refused.
func TestAddConditionWritesTheLeast(t *testing.T) {
	const principal = `"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/` + githubHost + `"},"Action":"sts:AssumeRoleWithWebIdentity"`
	const pretty = "{\n  \"Version\": \"2012-10-17\",\n  \"Statement\": [\n    {\n      \"Effect\": \"Allow\",\n      \"Principal\": {\"Federated\": \"arn:aws:iam::111122223333:oidc-provider/" + githubHost + "\"},\n      \"Action\": \"sts:AssumeRoleWithWebIdentity\",\n      \"Condition\": {\n        \"StringEquals\": {\n          \"" + githubHost + ":aud\": \"sts.amazonaws.com\"\n        },\n        \"StringLike\": {\n          \"" + githubHost + ":sub\": \"repo:acme/app:*\"\n        }\n      }\n    }\n  ]\n}"
	cases := []struct {
		name, policy string
		nth          int
		key, value   string
		want         string
		added        Added
	}{
		{"a key beside aud, on lines of its own", pretty, 0, githubHost + ":environment", "prod",
			strings.Replace(pretty, `:aud": "sts.amazonaws.com"`, `:aud": "sts.amazonaws.com",`+"\n          \""+githubHost+`:environment": "prod"`, 1), AddedKey},
		{"a key beside aud, unspaced", `{"Statement":[{` + principal + `,"Condition":{"StringEquals":{"` + githubHost + `:aud":"sts.amazonaws.com"},"StringLike":{"` + githubHost + `:sub":"repo:acme/app:*"}}}]}`, 0, githubHost + ":ref", "refs/heads/main",
			`{"Statement":[{` + principal + `,"Condition":{"StringEquals":{"` + githubHost + `:aud":"sts.amazonaws.com","` + githubHost + `:ref":"refs/heads/main"},"StringLike":{"` + githubHost + `:sub":"repo:acme/app:*"}}}]}`, AddedKey},
		{"a block where the Condition writes only StringLike, spaced around the colon", `{"Statement":[{` + principal + `, "Condition" : { "StringLike" : {"` + githubHost + `:sub": "repo:acme/app:*"} } }]}`, 0, githubHost + ":environment", "prod",
			`{"Statement":[{` + principal + `, "Condition" : { "StringLike" : {"` + githubHost + `:sub": "repo:acme/app:*"}, "StringEquals" : {"` + githubHost + `:environment" : "prod"} } }]}`, AddedOperator},
		{"a Condition where the statement writes none", `{"Version": "2008-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Federated": "` + githubHost + `"}, "Action": "sts:AssumeRoleWithWebIdentity"}]}`, 0, githubHost + ":environment", "prod",
			`{"Version": "2008-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Federated": "` + githubHost + `"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {"` + githubHost + `:environment": "prod"}}}]}`, AddedCondition},
		{"the second of two statements, the policy writing no Version", `{"Statement":[{` + principal + `},{` + principal + `,"Condition":{"StringEquals":{"` + githubHost + `:aud":"sts.amazonaws.com"}}}]}`, 1, githubHost + ":environment", "prod",
			`{"Statement":[{` + principal + `},{` + principal + `,"Condition":{"StringEquals":{"` + githubHost + `:aud":"sts.amazonaws.com","` + githubHost + `:environment":"prod"}}}]}`, AddedKey},
		{"a statement written as the Statement member's object", `{"Statement":{` + principal + `},"Version":"2012-10-17"}`, 0, githubHost + ":environment", "prod",
			`{"Statement":{` + principal + `,"Condition":{"StringEquals":{"` + githubHost + `:environment":"prod"}}},"Version":"2012-10-17"}`, AddedCondition},
		{"a list that holds the value, replaced by it", `{"Statement":[{` + principal + `,"Condition":{"StringEquals":{"` + githubHost + `:environment": ["staging", "prod"]}}}]}`, 0, githubHost + ":environment", "prod",
			`{"Statement":[{` + principal + `,"Condition":{"StringEquals":{"` + githubHost + `:environment": "prod"}}}]}`, AddedNarrowed},
		{"a list under another spelling of the key, the value escaped", `{"Statement":[{` + principal + `,"Condition":{"StringEquals":{"Token.Actions.GitHubUserContent.com:Environment": ["pr\u006fd", "dev"]}}}]}`, 0, githubHost + ":environment", "prod",
			`{"Statement":[{` + principal + `,"Condition":{"StringEquals":{"Token.Actions.GitHubUserContent.com:Environment": "prod"}}}]}`, AddedNarrowed},
		{"an empty Condition", `{"Statement":[{` + principal + `,"Condition":{}}]}`, 0, githubHost + ":environment", "prod",
			`{"Statement":[{` + principal + `,"Condition":{"StringEquals":{"` + githubHost + `:environment":"prod"}}}]}`, AddedOperator},
		{"an empty StringEquals block", `{"Statement":[{` + principal + `,"Condition":{"StringEquals":{ }}}]}`, 0, githubHost + ":environment", "prod",
			`{"Statement":[{` + principal + `,"Condition":{"StringEquals":{"` + githubHost + `:environment":"prod" }}}]}`, AddedKey},
		{"a Condition after a member whose name is escaped, spaced around the colon", `{"Statement":[{"Effect":"Allow","Principal":{"Federated":"` + githubHost + `"},"Act\u0069on" : "sts:AssumeRoleWithWebIdentity"}]}`, 0, githubHost + ":environment", "prod",
			`{"Statement":[{"Effect":"Allow","Principal":{"Federated":"` + githubHost + `"},"Act\u0069on" : "sts:AssumeRoleWithWebIdentity","Condition" : {"StringEquals" : {"` + githubHost + `:environment" : "prod"}}}]}`, AddedCondition},
		{"a value that JSON escapes", `{"Statement":[{` + principal + `}]}`, 0, githubHost + ":environment", "a \"b\"\\c\n\x01é",
			`{"Statement":[{` + principal + `,"Condition":{"StringEquals":{"` + githubHost + `:environment":"a \"b\"\\c\u000a\u0001é"}}}]}`, AddedCondition},
	}
	for _, c := range cases {
		start, end := statementSpan(t, c.policy, c.nth)
		got, at, err := AddCondition([]byte(c.policy), start, end, c.key, c.value)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if string(got) != c.want || at.Added != c.added {
			t.Errorf("%s: added %d giving\n%s\nwant %d giving\n%s", c.name, at.Added, got, c.added, c.want)
			continue
		}
		if spliced := c.policy[:at.Offset] + at.Text + c.policy[at.Offset+at.Length:]; spliced != string(got) {
			t.Errorf("%s: the addition says %+v, which makes\n%s\nand not\n%s", c.name, at, spliced, got)
		}
		// the key as the policy left writes it: the file's own spelling
		// where a list is replaced
		if casefold.Wide(at.Key) != casefold.Wide(c.key) || !strings.Contains(string(got), `"`+at.Key+`"`) {
			t.Errorf("%s: the addition names the key %q, which the policy left does not write", c.name, at.Key)
		}
		d, err := ParseTrustPolicy(got)
		if err != nil {
			t.Errorf("%s: the policy written does not read: %v", c.name, err)
			continue
		}
		claim := trust.ClaimKey(strings.TrimPrefix(c.key, githubHost+":"))
		for _, g := range statementGrants(d, c.nth, LowercaseVocabulary("https://"+githubHost)) {
			for _, term := range g.Admits.Terms() {
				if s, ok := term[claim]; !ok || !s.Contains(c.value) || s.Contains(c.value+"x") {
					t.Errorf("%s: a term of the statement's grant reads %s as %v", c.name, claim, s)
				}
			}
		}
	}
}

// AddCondition refuses what it may not narrow by adding: offsets that are
// not one statement's object; a statement that is not an Allow written
// once, since a condition on a Deny lets more in; a Condition or a
// StringEquals block written more than once or not as an object, where
// what IAM keeps is not known; a key the block writes more than once under
// spellings AWS may read as one; and a key the block already names with a
// value that is not a list holding the value named, where adding it would
// let no one in or change nothing. What it refuses it does not change.
func TestAddConditionRefusesWhatItMayNotNarrow(t *testing.T) {
	const principal = `"Effect":"Allow","Principal":{"Federated":"` + githubHost + `"},"Action":"sts:AssumeRoleWithWebIdentity"`
	with := func(condition string) string {
		return `{"Statement":[{` + principal + `,"Condition":` + condition + `}]}`
	}
	const plain = `{"Statement":[{` + principal + `}]}`
	start, end := statementSpan(t, plain, 0)
	cases := []struct {
		name, policy string
		start, end   int // -1 for the statement's own
		value        string
		says         string
	}{
		{"one byte early", plain, start - 1, end, "prod", "are not one statement"},
		{"one byte short", plain, start, end - 1, "prod", "are not one statement"},
		{"the Principal", plain, strings.Index(plain, `{"Federated"`), strings.Index(plain, `},"Action"`) + 1, "prod", "are not one statement"},
		{"a statement in a member the grammar does not define", `{"Statment":[{` + principal + `}]}`, start, end, "prod", "are not one statement"},
		{"a Statement that is a string", `{"Statement":"x"}`, 13, 16, "prod", "are not one statement"},
		{"not JSON", `{"Statement":[`, 0, 1, "prod", "the policy is not read"},
		{"not an object", `["x"]`, 0, 5, "prod", "not an object"},
		{"a Deny", strings.Replace(plain, "Allow", "Deny", 1), -1, -1, "prod", `Effect once, as "Allow"`},
		{"an Effect written twice", strings.Replace(plain, `"Effect":"Allow"`, `"Effect":"Allow","Effect":"Allow"`, 1), -1, -1, "prod", `Effect once, as "Allow"`},
		{"Condition written twice", `{"Statement":[{` + principal + `,"Condition":{},"Condition":{}}]}`, -1, -1, "prod", "writes Condition more than once"},
		{"a Condition that is a list", with(`[]`), -1, -1, "prod", "Condition is a list"},
		{"StringEquals written twice", with(`{"StringEquals":{"a":"b"},"StringEquals":{"c":"d"}}`), -1, -1, "prod", "writes StringEquals more than once"},
		{"a StringEquals that is a string", with(`{"StringEquals":"x"}`), -1, -1, "prod", "StringEquals is a string"},
		{"the key written twice, as one under folding", with(`{"StringEquals":{"` + githubHost + `:environment":["prod"],"` + githubHost + `:ENVIRONMENT":["prod"]}}`), -1, -1, "prod", "more than once"},
		{"the key already the value", with(`{"StringEquals":{"` + githubHost + `:environment":"prod"}}`), -1, -1, "prod", "already requires"},
		{"the key another value", with(`{"StringEquals":{"` + githubHost + `:environment":"staging"}}`), -1, -1, "prod", "would let no one in"},
		{"a list that does not hold the value", with(`{"StringEquals":{"` + githubHost + `:environment":["staging","Prod"]}}`), -1, -1, "prod", "would let no one in"},
		{"a list that holds the value and something not a string", with(`{"StringEquals":{"` + githubHost + `:environment":["prod",1]}}`), -1, -1, "prod", "not a string"},
		{"a list of the value alone", with(`{"StringEquals":{"` + githubHost + `:environment":["prod"]}}`), -1, -1, "prod", "already requires"},
		{"a value that is a number", with(`{"StringEquals":{"` + githubHost + `:environment":7}}`), -1, -1, "prod", "is a number"},
		{"a value that is not UTF-8", plain, -1, -1, "pr\xffod", "not UTF-8"},
	}
	for _, c := range cases {
		if c.start < 0 {
			c.start, c.end = statementSpan(t, c.policy, 0)
		}
		got, at, err := AddCondition([]byte(c.policy), c.start, c.end, githubHost+":environment", c.value)
		if err == nil || !strings.Contains(err.Error(), c.says) || got != nil || at != (Addition{}) {
			t.Errorf("%s: added %+v giving %s, err %v; want a refusal that says %q", c.name, at, got, err, c.says)
		}
	}
	if got, _, err := AddCondition([]byte(plain), start, end, "x:\xff", "prod"); err == nil || !strings.Contains(err.Error(), "not UTF-8") || got != nil {
		t.Errorf("a key that is not UTF-8: %s, %v", got, err)
	}
}

// AddCondition writes plain text alone, and only where no other spelling
// of what it edits sits beside it. AWS reads "${" in a policy of the 2012
// language as the start of a policy variable: "Policy variables are marked
// using a $ prefix followed by a pair of curly braces ({ }) that include
// the variable name of the value from the request", and "You must specify
// the version as 2012-10-17 to use policy variables"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_variables.html).
// A value holding it is refused whichever Version the document writes,
// since the engine writes text and a variable would compare something
// else; and so is a list the block names the key with that holds one,
// even beside the value, since what that list lets in is not read there.
// An empty key or value names nothing. And a member spelt as Condition,
// Effect or StringEquals is spelt under another case beside it, which the
// reader does not read as the member (TestTheReaderDoesNotReadAnotherSpelling),
// is refused as a key written twice is: which of the two IAM reads is not
// known.
func TestAddConditionRefusesAVariableAnEmptyNameAndAnotherSpelling(t *testing.T) {
	const principal = `"Effect":"Allow","Principal":{"Federated":"` + githubHost + `"},"Action":"sts:AssumeRoleWithWebIdentity"`
	with := func(condition string) string {
		return `{"Version":"2012-10-17","Statement":[{` + principal + `,"Condition":` + condition + `}]}`
	}
	const plain = `{"Version":"2012-10-17","Statement":[{` + principal + `}]}`
	const older = `{"Version":"2008-10-17","Statement":[{` + principal + `}]}`
	key := githubHost + ":environment"
	cases := []struct {
		name, policy, key, value, says string
	}{
		{"a value that is a policy variable", plain, key, "${aws:username}", "policy variable"},
		{"a value holding a variable inside it", plain, key, "prod-${aws:PrincipalTag/team}", "policy variable"},
		{"a value holding one under the 2008 language", older, key, "${x}", "policy variable"},
		{"a value holding one where the key is in a list", with(`{"StringEquals":{"` + key + `":["${x}","prod"]}}`), key, "${x}", "policy variable"},
		{"an empty value", plain, key, "", "empty"},
		{"an empty key", plain, "", "prod", "empty"},
		{"a list holding a variable beside the value", with(`{"StringEquals":{"` + key + `":["prod","${aws:username}"]}}`), key, "prod", "policy variable"},
		{"a list holding a variable before the value", with(`{"StringEquals":{"` + key + `":["dev-${aws:username}","prod","dev"]}}`), key, "prod", "policy variable"},
		{"the key's one value a variable", with(`{"StringEquals":{"` + key + `":"${aws:username}"}}`), key, "prod", "policy variable"},
		{"condition beside Condition", `{"Statement":[{` + principal + `,"Condition":{"StringLike":{"` + githubHost + `:sub":"repo:acme/app:*"}},"condition":{"StringEquals":{"` + key + `":"dev"}}}]}`, key, "prod", `"condition"`},
		{"condition alone", `{"Statement":[{` + principal + `,"condition":{"StringEquals":{"` + key + `":"dev"}}}]}`, key, "prod", `"condition"`},
		{"CONDITION beside no Condition", `{"Statement":[{` + principal + `,"CONDITION":{}}]}`, key, "prod", `"CONDITION"`},
		{"effect beside Effect", `{"Statement":[{` + principal + `,"effect":"Deny"}]}`, key, "prod", `"effect"`},
		{"stringequals beside StringEquals", with(`{"StringEquals":{"` + githubHost + `:aud":"sts.amazonaws.com"},"stringequals":{"` + key + `":"dev"}}`), key, "prod", `"stringequals"`},
		{"stringEquals where no StringEquals is written", with(`{"stringEquals":{"` + key + `":"dev"}}`), key, "prod", `"stringEquals"`},
	}
	for _, c := range cases {
		start, end := statementSpan(t, c.policy, 0)
		got, at, err := AddCondition([]byte(c.policy), start, end, c.key, c.value)
		if err == nil || !strings.Contains(err.Error(), c.says) || got != nil || at != (Addition{}) {
			t.Errorf("%s: added %+v giving %s, err %v; want a refusal that says %q", c.name, at, got, err, c.says)
		}
	}
}

// AddCondition writes under StringEquals itself, and only where no other
// operator block of the Condition names the key, under any spelling that
// folds to it: what the two blocks let in together is not what the one it
// edits lets in alone, so it refuses beside a ForAnyValue or IfExists
// form of StringEquals, a negated operator, a Like form and Null alike.
func TestAddConditionRefusesAKeyAnotherOperatorNames(t *testing.T) {
	const principal = `"Effect":"Allow","Principal":{"Federated":"` + githubHost + `"},"Action":"sts:AssumeRoleWithWebIdentity"`
	key := githubHost + ":environment"
	with := func(condition string) string {
		return `{"Version":"2012-10-17","Statement":[{` + principal + `,"Condition":` + condition + `}]}`
	}
	for _, c := range []struct{ name, policy, says string }{
		{"ForAnyValue:StringEquals", with(`{"ForAnyValue:StringEquals":{"` + key + `":["prod","dev"]}}`), `"ForAnyValue:StringEquals"`},
		{"StringEqualsIfExists beside StringEquals", with(`{"StringEquals":{"` + githubHost + `:aud":"sts.amazonaws.com"},"StringEqualsIfExists":{"` + key + `":"prod"}}`), `"StringEqualsIfExists"`},
		{"StringNotEquals under another spelling of the key", with(`{"StringNotEquals":{"` + githubHost + `:Environment":"dev"}}`), `"StringNotEquals"`},
		{"StringLike beside a list StringEquals names", with(`{"StringEquals":{"` + key + `":["prod","dev"]},"StringLike":{"` + key + `":"pr*"}}`), `"StringLike"`},
		{"Null", with(`{"Null":{"` + key + `":"false"}}`), `"Null"`},
	} {
		start, end := statementSpan(t, c.policy, 0)
		got, at, err := AddCondition([]byte(c.policy), start, end, key, "prod")
		if err == nil || !strings.Contains(err.Error(), c.says) || got != nil || at != (Addition{}) {
			t.Errorf("%s: added %+v giving %s, err %v; want a refusal that says %q", c.name, at, got, err, c.says)
		}
	}
}

// AddCondition given several keys writes them all in the one place it
// writes one, in the order named, as one change: a Condition, a
// StringEquals block, or the keys after the block's last; and every
// statement's grant reads each key as its one value. It refuses where the
// block names any of the keys already, since two places would change, and
// where two of the keys are one under folding, another operator names one
// of them, or a value is empty or holds "${", as it refuses one key.
func TestAddConditionWritesSeveralKeysAsOneChange(t *testing.T) {
	const principal = `"Effect":"Allow","Principal":{"Federated":"` + githubHost + `"},"Action":"sts:AssumeRoleWithWebIdentity"`
	env, repo := githubHost+":environment", githubHost+":repository"
	with := func(condition string) string {
		return `{"Version":"2012-10-17","Statement":[{` + principal + `,"Condition":` + condition + `}]}`
	}
	const plain = `{"Version":"2012-10-17","Statement":[{` + principal + `}]}`
	sub := `"StringLike":{"` + githubHost + `:sub":"repo:acme/*"}`
	for _, c := range []struct {
		name, policy, want string
		added              Added
	}{
		{"a Condition", plain, `{"Version":"2012-10-17","Statement":[{` + principal + `,"Condition":{"StringEquals":{"` + env + `":"prod","` + repo + `":"acme/app"}}}]}`, AddedCondition},
		{"a block", with(`{` + sub + `}`), with(`{` + sub + `,"StringEquals":{"` + env + `":"prod","` + repo + `":"acme/app"}}`), AddedOperator},
		{"the keys, spaced", with(`{"StringEquals": {"` + githubHost + `:aud": "sts.amazonaws.com"}, ` + sub + `}`), with(`{"StringEquals": {"` + githubHost + `:aud": "sts.amazonaws.com","` + env + `": "prod", "` + repo + `": "acme/app"}, ` + sub + `}`), AddedKey},
	} {
		start, end := statementSpan(t, c.policy, 0)
		got, at, err := AddCondition([]byte(c.policy), start, end, env, "prod", Pair{Key: repo, Want: "acme/app"})
		if err != nil || string(got) != c.want || at.Added != c.added || at.Key != env {
			t.Errorf("%s: added %+v giving\n%s\n%v; want %d giving\n%s", c.name, at, got, err, c.added, c.want)
			continue
		}
		if spliced := c.policy[:at.Offset] + at.Text + c.policy[at.Offset+at.Length:]; spliced != string(got) {
			t.Errorf("%s: the addition %+v makes\n%s", c.name, at, spliced)
		}
		d, err := ParseTrustPolicy(got)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		for _, g := range statementGrants(d, 0, LowercaseVocabulary("https://"+githubHost)) {
			for _, term := range g.Admits.Terms() {
				for claim, value := range map[trust.ClaimKey]string{"environment": "prod", "repository": "acme/app"} {
					if s, ok := term[claim]; !ok || !s.Contains(value) || s.Contains(value+"x") {
						t.Errorf("%s: a term reads %s as %v", c.name, claim, s)
					}
				}
			}
		}
	}
	for _, c := range []struct {
		name, policy string
		also         Pair
		says         string
	}{
		{"the block names one of the keys", with(`{"StringEquals":{"` + repo + `":["acme/app","acme/web"]}}`), Pair{repo, "acme/app"}, "names none of them"},
		{"the block names the first key", with(`{"StringEquals":{"` + env + `":["prod","dev"]}}`), Pair{repo, "acme/app"}, "names none of them"},
		{"two keys alike under folding", plain, Pair{githubHost + ":Environment", "dev"}, "named twice"},
		{"another operator names the second key", with(`{"StringLike":{"` + repo + `":"acme/*"}}`), Pair{repo, "acme/app"}, `"StringLike"`},
		{"an empty second value", plain, Pair{repo, ""}, "empty"},
		{"a second value holding a variable", plain, Pair{repo, "acme/${x}"}, "policy variable"},
		{"a second key that is not UTF-8", plain, Pair{"x:\xff", "acme/app"}, "not UTF-8"},
	} {
		start, end := statementSpan(t, c.policy, 0)
		got, at, err := AddCondition([]byte(c.policy), start, end, env, "prod", c.also)
		if err == nil || !strings.Contains(err.Error(), c.says) || got != nil || at != (Addition{}) {
			t.Errorf("%s: added %+v giving %s, err %v; want a refusal that says %q", c.name, at, got, err, c.says)
		}
	}
}

// The reader reads Condition, Effect and StringEquals as AWS spells them
// and no other way: a statement member spelt otherwise is one it does not
// model, and an operator spelt otherwise one it does not model either, so
// a grant read beside either is not exact, and no narrowing is proven on
// it. AddCondition refuses them as well
// (TestAddConditionRefusesAVariableAnEmptyNameAndAnotherSpelling).
func TestTheReaderDoesNotReadAnotherSpelling(t *testing.T) {
	const principal = `"Effect":"Allow","Principal":{"Federated":"` + githubHost + `"},"Action":"sts:AssumeRoleWithWebIdentity"`
	key := githubHost + ":environment"
	for _, c := range []struct{ name, policy, says string }{
		{"condition beside Condition", `{"Statement":[{` + principal + `,"Condition":{"StringEquals":{"` + githubHost + `:aud":"sts.amazonaws.com"}},"condition":{"StringEquals":{"` + key + `":"dev"}}}]}`, `the statement member "condition" is not one this parser models`},
		{"effect beside Effect", `{"Statement":[{` + principal + `,"effect":"Deny"}]}`, `the statement member "effect" is not one this parser models`},
		{"stringequals beside StringEquals", `{"Statement":[{` + principal + `,"Condition":{"StringEquals":{"` + githubHost + `:aud":"sts.amazonaws.com"},"stringequals":{"` + key + `":"dev"}}}]}`, `operator "stringequals" on environment is not modelled by this parser`},
	} {
		d, err := ParseTrustPolicy([]byte(c.policy))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		grants := d.Grants(role, LowercaseVocabulary("https://"+githubHost))
		if len(grants) == 0 {
			t.Errorf("%s: no grant is read", c.name)
		}
		for _, g := range grants {
			said := false
			for _, cv := range g.Admits.Caveats() {
				said = said || strings.Contains(cv.Reason, c.says)
			}
			if g.Exact() || !said {
				t.Errorf("%s: the grant reads exact %v with caveats %v; want an upper bound that says %q", c.name, g.Exact(), g.Admits.Caveats(), c.says)
			}
		}
	}
}

// Over generated policies, adding environment to any statement leaves the
// bytes outside the one place written as they were; an Allow statement's
// grants read the key as the one value named, every other statement's
// grants read as they did; and a Deny is refused.
func TestAddConditionNarrowsThatStatementAndNothingElse(t *testing.T) {
	addedEach := map[Added]int{}
	rapid.Check(t, func(t *rapid.T) {
		n := rapid.IntRange(1, 3).Draw(t, "statements")
		sep := rapid.SampledFrom([]string{"", " ", "\n      "}).Draw(t, "separator")
		colon := rapid.SampledFrom([]string{":", ": ", " : "}).Draw(t, "colon")
		member := func(name, value string) string { return `"` + name + `"` + colon + value }
		object := func(members []string) string {
			if len(members) == 0 {
				return "{}"
			}
			return "{" + sep + strings.Join(members, ","+sep) + "}"
		}
		var statements []string
		for i := range n {
			effect := rapid.SampledFrom([]string{"Allow", "Allow", "Deny"}).Draw(t, "effect")
			members := []string{member("Effect", `"`+effect+`"`), member("Principal", object([]string{member("Federated", `"`+githubHost+`"`)})), member("Action", `"sts:AssumeRoleWithWebIdentity"`)}
			// what the statement writes decides what is added to it, so each
			// shape is drawn as often as the others
			shape := rapid.IntRange(0, 3).Draw(t, "shape")
			var operators []string
			if rapid.Bool().Draw(t, "sub") {
				operators = append(operators, member("StringLike", object([]string{member(githubHost+":sub", `"repo:acme/app`+fmt.Sprint(i)+`:*"`)})))
			}
			var equals []string
			if rapid.Bool().Draw(t, "aud") {
				equals = append(equals, member(githubHost+":aud", `"sts.amazonaws.com"`))
			}
			if shape == 3 {
				spelling := rapid.SampledFrom([]string{githubHost + ":environment", githubHost + ":Environment"}).Draw(t, "spelling")
				list := rapid.SampledFrom([]string{`["staging", "prod"]`, `["prod", "dev", "qa"]`}).Draw(t, "list")
				equals = append(equals, member(spelling, list))
			}
			if shape >= 2 {
				operators = append(operators, member("StringEquals", object(equals)))
			}
			if shape >= 1 {
				members = append(members, member("Condition", object(operators)))
			}
			statements = append(statements, object(members))
		}
		policy := object([]string{member("Version", `"2012-10-17"`), member("Statement", "["+strings.Join(statements, ","+sep)+"]")})
		before, err := ParseTrustPolicy([]byte(policy))
		if err != nil {
			t.Fatalf("%s: %v", policy, err)
		}
		vocabulary := LowercaseVocabulary("https://" + githubHost)
		pick := rapid.IntRange(0, n-1).Draw(t, "statement")
		start, end := statementSpan(t, policy, pick)
		got, at, err := AddCondition([]byte(policy), start, end, githubHost+":environment", "prod")
		if !strings.Contains(statements[pick], `"Allow"`) {
			if err == nil {
				t.Fatalf("%s: statement %d, a Deny, was narrowed", policy, pick)
			}
			return
		}
		if err != nil {
			t.Fatalf("%s: statement %d: %v", policy, pick, err)
		}
		addedEach[at.Added]++
		if spliced := policy[:at.Offset] + at.Text + policy[at.Offset+at.Length:]; spliced != string(got) || at.Offset < start || at.Offset+at.Length > end {
			t.Fatalf("%s: the addition %+v is not the one change, inside the statement, that makes\n%s", policy, at, got)
		}
		after, err := ParseTrustPolicy(got)
		if err != nil {
			t.Fatalf("%s narrowed is\n%s\nwhich does not read: %v", policy, got, err)
		}
		if len(after.Statements) != n {
			t.Fatalf("%s narrowed reads %d statements", policy, len(after.Statements))
		}
		for i := range n {
			was, now := statementGrants(before, i, vocabulary), statementGrants(after, i, vocabulary)
			if len(was) != len(now) {
				t.Fatalf("%s: statement %d made %d grants and makes %d", got, i, len(was), len(now))
			}
			for k := range now {
				if i != pick {
					if now[k].Admits.String() != was[k].Admits.String() {
						t.Fatalf("%s: statement %d, not the one narrowed, admits %s and admitted %s", got, i, now[k].Admits, was[k].Admits)
					}
					continue
				}
				for _, term := range now[k].Admits.Terms() {
					s := term["environment"]
					if s == nil || !s.Contains("prod") || s.Contains("staging") || s.Contains("dev") || s.Contains("") {
						t.Fatalf("%s: the narrowed statement's term %v reads environment as %v", got, term, s)
					}
				}
			}
		}
	})
	for _, a := range []Added{AddedCondition, AddedOperator, AddedKey, AddedNarrowed} {
		if addedEach[a] == 0 {
			t.Errorf("no generated policy added %d; counts %v", a, addedEach)
		}
	}
}

// statementGrants are the grants a document reads from its statement i, in the
// engine's order: those whose source is that statement's own bytes, by
// address, so that two statements written alike are told apart.
func statementGrants(d Document, i int, vocabulary ClaimVocabulary) []trust.Grant {
	var out []trust.Grant
	raw := d.Statements[i].Raw
	for _, g := range d.Grants(role, vocabulary) {
		if len(g.Source) > 0 && len(g.Source) == len(raw) && &g.Source[0] == &raw[0] {
			out = append(out, g)
		}
	}
	return out
}

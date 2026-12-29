package report

import (
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// everyTrustPolicy is every AWS trust policy under testdata, by path: the
// corpus the answer's own tests read, and each case of the rings and of the
// fixes.
func everyTrustPolicy(t *testing.T) map[string][]byte {
	t.Helper()
	docs := corpus(t)
	for _, pattern := range []string{"rings/*/aws.json", "fixes/*/aws.json"} {
		paths, err := filepath.Glob(filepath.Join(testdata, pattern))
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range paths {
			raw, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			docs[p] = raw
		}
	}
	return docs
}

// admittedBy is, for each issuer a reading names and each effect, what its
// grants admit together, the grant of no issuer left out.
func admittedBy(grants []trust.Grant) map[string]eval.AdmittedSet {
	out := map[string]eval.AdmittedSet{}
	for _, g := range grants {
		if g.Issuer == "" {
			continue
		}
		key := string(g.Issuer) + " " + string(g.Effect)
		set, ok := out[key]
		if !ok {
			set = eval.Nothing()
		}
		out[key] = set.Join(g.Admits)
	}
	return out
}

// TestAPolicyWrittenFromTheAnswerReadsAsTheAnswer: wherever the answer is
// written back as a policy, the engine reads that policy as it read the
// one it answered: for every issuer and effect, the same identities, read
// exactly, and every statement asks the action its principal assumes a
// role through. A rendering that dropped a value, a claim, a statement or
// a Deny would be read narrower or wider here, before any other reader is
// asked about it.
func TestAPolicyWrittenFromTheAnswerReadsAsTheAnswer(t *testing.T) {
	written, declined, statements := 0, 0, 0
	for path, raw := range everyTrustPolicy(t) {
		rendered, err := AsPolicy(raw)
		if err != nil {
			declined++
			continue
		}
		written++
		before, err := readPolicy(raw)
		if err != nil {
			t.Fatalf("%s: written from a policy the engine did not read: %v", path, err)
		}
		after, err := readPolicy(rendered)
		if err != nil {
			t.Errorf("%s: the engine does not read the policy written from its answer: %v\n%s", path, err, rendered)
			continue
		}
		for _, g := range after.grants {
			if g.Issuer != "" && !g.Exact() {
				t.Errorf("%s: the policy written reads grant %s inexactly: %v\n%s", path, g.Issuer, g.Admits.Caveats(), rendered)
			}
		}
		want, got := admittedBy(before.grants), admittedBy(after.grants)
		for key, set := range want {
			if set.IsEmpty() {
				delete(want, key)
			}
		}
		for key := range union(want, got) {
			if want[key].String() != got[key].String() {
				t.Errorf("%s: %s: the answer admits %s, the policy written from it %s\n%s", path, key, want[key], got[key], rendered)
			}
		}
		var doc struct {
			Statement []struct {
				Principal map[string]string
				Action    string
			}
		}
		if err := json.Unmarshal(rendered, &doc); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		for _, s := range doc.Statement {
			statements++
			if want := assumedThrough(t, s.Principal); s.Action != want {
				t.Errorf("%s: a statement for %v asks %s, not %s", path, s.Principal, s.Action, want)
			}
		}
	}
	if written == 0 || declined == 0 || statements == 0 {
		t.Fatalf("%d policies written, %d declined, %d statements: the test examined too little", written, declined, statements)
	}
	t.Logf("%d policies written back, %d statements; %d declined", written, statements, declined)
}

func union(a, b map[string]eval.AdmittedSet) map[string]bool {
	out := map[string]bool{}
	for k := range a {
		out[k] = true
	}
	for k := range b {
		out[k] = true
	}
	return out
}

// assumedThrough is the action a written principal's identities assume a
// role through, read from the principal as AWS's principal page names its
// kinds.
func assumedThrough(t *testing.T, principal map[string]string) string {
	t.Helper()
	switch {
	case principal["AWS"] != "", principal["Service"] != "":
		return "sts:AssumeRole"
	case principal["Federated"] != "":
		return "sts:AssumeRoleWithWebIdentity"
	}
	t.Fatalf("a statement for %v, a principal of no kind written here", principal)
	return ""
}

// TestAPolicyIsWrittenFromTheAnswer: what each kind of grant is written as.
// An AWS principal's grant is the principal the policy names, where the
// claims say it is that one, and its other claims; a service's is the
// service; an OIDC
// provider's names the provider as the policy did and keys its claims by
// the provider's name. Each alternative of a set is one statement, a union
// of one kind one list, a value a token's several values must include is
// written ForAnyValue, and a Deny stays a Deny.
func TestAPolicyIsWrittenFromTheAnswer(t *testing.T) {
	cases := []struct{ name, policy, want string }{
		{
			"an account and a role",
			`{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": ["111122223333", "arn:aws:iam::444455556666:role/deploy"]}, "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"sts:ExternalId": "x-1"}}}]}`,
			`{"Version":"2012-10-17","Statement":[` +
				`{"Sid":"Grant1Alternative1","Effect":"Allow","Principal":{"AWS":"111122223333"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"sts:externalid":["x-1"]}}},` +
				`{"Sid":"Grant2Alternative1","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::444455556666:role/deploy"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"sts:externalid":["x-1"]}}}]}`,
		},
		{
			"an account of another partition, by its root ARN, held to its roles by the key of a principal's ARN",
			`{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws-cn:iam::111122223333:root"}, "Action": "sts:AssumeRole", "Condition": {"StringLike": {"aws:PrincipalArn": "arn:aws-cn:iam::111122223333:role/ci-*"}}}]}`,
			`{"Version":"2012-10-17","Statement":[{"Sid":"Grant1Alternative1","Effect":"Allow","Principal":{"AWS":"arn:aws-cn:iam::111122223333:root"},"Action":"sts:AssumeRole","Condition":{"StringLike":{"aws:principalarn":["arn:aws-cn:iam::111122223333:role/ci-*"]}}}]}`,
		},
		{
			"an account held to one role by the key of a principal's ARN",
			`{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": "111122223333"}, "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"aws:PrincipalArn": "arn:aws:iam::111122223333:role/ci"}}}]}`,
			`{"Version":"2012-10-17","Statement":[{"Sid":"Grant1Alternative1","Effect":"Allow","Principal":{"AWS":"111122223333"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:principalarn":["arn:aws:iam::111122223333:role/ci"]}}}]}`,
		},
		{
			"a service",
			`{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}`,
			`{"Version":"2012-10-17","Statement":[{"Sid":"Grant1Alternative1","Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}`,
		},
		{
			"a provider's tokens, a union of patterns, and a pattern a value in any case must also meet",
			`{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"}, "Action": ["sts:AssumeRoleWithWebIdentity", "sts:TagSession"], "Condition": {"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}, "StringLike": {"token.actions.githubusercontent.com:sub": ["repo:acme/*", "repo:beta/*"]}}}, {"Effect": "Allow", "Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringLike": {"token.actions.githubusercontent.com:sub": "repo:acme/*"}, "StringEqualsIgnoreCase": {"token.actions.githubusercontent.com:sub": "repo:acme/Infra:ref:refs/heads/main"}}}]}`,
			`{"Version":"2012-10-17","Statement":[` +
				`{"Sid":"Grant1Alternative1","Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":["sts.amazonaws.com"]},"StringLike":{"token.actions.githubusercontent.com:sub":["repo:acme/*","repo:beta/*"]}}},` +
				`{"Sid":"Grant2Alternative1","Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEqualsIgnoreCase":{"token.actions.githubusercontent.com:sub":["repo:acme/infra:ref:refs/heads/main"]},"StringLike":{"token.actions.githubusercontent.com:sub":["repo:acme/*"]}}}]}`,
		},
		{
			"a union of values and patterns, one statement each",
			`{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}, "StringLike": {"token.actions.githubusercontent.com:sub": ["repo:acme/*", "repo:a*b"]}}}, {"Effect": "Allow", "Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com", "token.actions.githubusercontent.com:sub": "repo:*/x:ref:refs/heads/main"}}}]}`,
			`{"Version":"2012-10-17","Statement":[` +
				`{"Sid":"Grant1Alternative1","Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":["sts.amazonaws.com"],"token.actions.githubusercontent.com:sub":["repo:*/x:ref:refs/heads/main"]}}},` +
				`{"Sid":"Grant2Alternative1","Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":["sts.amazonaws.com"]},"StringLike":{"token.actions.githubusercontent.com:sub":["repo:a*b","repo:acme/*"]}}}]}`,
		},
		{
			"a provider named with a slash, a key of another provider, and a value one of a token's must be",
			`{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Federated": "cognito-identity.amazonaws.com"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {"cognito-identity.amazonaws.com:aud": "us-east-1:12345678-abcd-abcd-abcd-123456789012"}, "ForAnyValue:StringLike": {"cognito-identity.amazonaws.com:amr": "authenticated"}}}, {"Effect": "Allow", "Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com/"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {"token.actions.githubusercontent.com/:sub": "repo:acme/x:ref:refs/heads/main"}}}, {"Effect": "Allow", "Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com/"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {"gitlab.com:aud": "b"}}}]}`,
			`{"Version":"2012-10-17","Statement":[` +
				`{"Sid":"Grant1Alternative1","Effect":"Allow","Principal":{"Federated":"cognito-identity.amazonaws.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"ForAnyValue:StringEquals":{"cognito-identity.amazonaws.com:amr":["authenticated"]},"StringEquals":{"cognito-identity.amazonaws.com:aud":["us-east-1:12345678-abcd-abcd-abcd-123456789012"]}}},` +
				`{"Sid":"Grant2Alternative1","Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com/"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"gitlab.com:aud":["b"]}}},` +
				`{"Sid":"Grant3Alternative1","Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com/"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com/:sub":["repo:acme/x:ref:refs/heads/main"]}}}]}`,
		},
		{
			"a Deny read exactly, and a statement that lets nobody in",
			`{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": "111122223333"}, "Action": "sts:AssumeRole"}, {"Effect": "Deny", "Principal": {"AWS": "arn:aws:iam::111122223333:user/mallory"}, "Action": "sts:AssumeRole"}, {"Effect": "Allow", "Principal": {"AWS": "444455556666"}, "Action": "sts:TagSession"}]}`,
			`{"Version":"2012-10-17","Statement":[` +
				`{"Sid":"Grant1Alternative1","Effect":"Allow","Principal":{"AWS":"111122223333"},"Action":"sts:AssumeRole"},` +
				`{"Sid":"Grant3Alternative1","Effect":"Deny","Principal":{"AWS":"arn:aws:iam::111122223333:user/mallory"},"Action":"sts:AssumeRole"}]}`,
		},
		{
			"nobody",
			`{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": "444455556666"}, "Action": "sts:TagSession"}]}`,
			`{"Version":"2012-10-17","Statement":[]}`,
		},
	}
	for _, c := range cases {
		got, err := AsPolicy([]byte(c.policy))
		if err != nil {
			t.Errorf("%s: not written: %v", c.name, err)
			continue
		}
		if string(got) != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.name, got, c.want)
		}
	}
}

// TestAnAnswerWithNoPolicyFormIsNotWritten: the answer is written back only
// where it is the answer exactly and a policy can hold it; otherwise the
// policy is declined with the reason, and nothing is written for another
// reader to compare. Each case names the words its reason must hold.
func TestAnAnswerWithNoPolicyFormIsNotWritten(t *testing.T) {
	const github = `"Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"}`
	cases := []struct{ name, policy, why string }{
		{"not a policy", `{"Version": "2012-10-17", "Statement": [`, "the engine did not read the policy"},
		{"no statement", `{"Version": "2012-10-17", "Statement": []}`, "holds no statement"},
		{"a version alone", `{"Version": "2012-10-17"}`, "is not a trust policy by itself"},
		{"an empty object", `{}`, "is not a trust policy by itself"},
		{"a condition not read", `{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", ` + github + `, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringMatchesSomehow": {"token.actions.githubusercontent.com:sub": "x"}}}]}`, "did not read a part of the policy, at statement[0].Condition"},
		{"a member not read, beside an action that assumes no role", `{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": "111122223333"}, "Action": "sts:TagSession", "action": "sts:AssumeRole"}]}`, "did not read a part of the policy, at statement[0]"},
		{"a member not read, in a Deny", `{"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Principal": {"AWS": "111122223333"}, "Action": "sts:TagSession", "Extra": true}]}`, "did not read a part of the policy, at statement[0]"},
		{"a condition not read, on a statement that lets nobody in", `{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": "111122223333"}, "Action": "sts:TagSession", "Condition": {"stringequals": {"sts:ExternalId": "x"}}}]}`, "did not read a part of the policy, at statement[0].Condition"},
		{"a service in upper case", `{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "EC2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}`, "is not written in lower case"},
		{"a Version written twice", `{"Version": "2012-10-17", "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": "111122223333"}, "Action": "sts:AssumeRole"}]}`, "did not read a part of the policy, at document"},
		{"a condition key a policy of 2012 reads as a variable", `{"Version": "2008-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"accounts.google.com:${sub}": "x"}}}]}`, "${"},
		{"an effect not read", `{"Version": "2012-10-17", "Statement": [{"Effect": "allow", "Principal": {"AWS": "111122223333"}, "Action": "sts:AssumeRole"}]}`, "did not read a part of the policy, at statement[0].Effect"},
		{"a token given sts:AssumeRole", `{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", ` + github + `, "Action": ["sts:AssumeRole", "sts:AssumeRoleWithWebIdentity"]}]}`, "statement 1 may grant the identities of grant 1 an assume action other than sts:AssumeRoleWithWebIdentity"},
		{"an account given every STS action", `{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": "111122223333"}, "Action": "sts:*"}]}`, "statement 1 may grant the identities of grant 1 an assume action other than sts:AssumeRole"},
		{"a value a policy of 2012 reads as a variable", `{"Version": "2008-10-17", "Statement": [{"Effect": "Allow", ` + github + `, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {"token.actions.githubusercontent.com:sub": "repo:${acme}/x"}}}]}`, "${"},
		{"a SAML provider's sign-ins, refused exactly", `{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": "111122223333"}, "Action": "sts:AssumeRole"}, {"Effect": "Deny", "Principal": {"Federated": "arn:aws:iam::111122223333:saml-provider/Corp"}, "Action": "sts:AssumeRoleWithSAML"}]}`, "no principal"},
	}
	for _, c := range cases {
		got, err := AsPolicy([]byte(c.policy))
		switch {
		case err == nil:
			t.Errorf("%s: written, as %s", c.name, got)
		case got != nil:
			t.Errorf("%s: declined, and wrote %s all the same", c.name, got)
		case !strings.Contains(err.Error(), c.why):
			t.Errorf("%s: declined as %q, which does not say %q", c.name, err, c.why)
		}
	}
}

// TestAPolicyWhoseCallersMayHaveAnotherNameIsNotWritten: where a Deny refuses
// each name an Allow asks for, the answer lets their callers in by another
// name, not ruled out, since a name can be given again. What the parser read,
// before the answer places it, lets nobody in, and is not what is asked of
// another reader.
func TestAPolicyWhoseCallersMayHaveAnotherNameIsNotWritten(t *testing.T) {
	const account = "arn:aws:iam::111122223333:"
	policy := func(principal, operator, name, denied string) []byte {
		return []byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"` + principal + `"},"Action":"sts:AssumeRole","Condition":{"` + operator + `":{"aws:PrincipalArn":"` + account + name + `"}}},{"Effect":"Deny","Principal":{"AWS":"` + account + denied + `"},"Action":"sts:AssumeRole"}]}`)
	}
	for _, c := range []struct {
		name   string
		policy []byte
	}{
		{"a role", policy("111122223333", "StringEquals", "role/ci", "role/ci")},
		{"a role, of everyone", policy("*", "StringEquals", "role/ci", "role/ci")},
		{"a user", policy("111122223333", "StringEquals", "user/ci", "user/ci")},
		{"a role under StringLike", policy("111122223333", "StringLike", "role/ci", "role/ci")},
		{"a user under StringLike", policy("111122223333", "StringLike", "user/ci", "user/ci")},
		{"a user of everyone, under StringLike", policy("*", "StringLike", "user/ci", "user/ci")},
	} {
		if a := answerFor(t, c.policy); !strings.HasPrefix(a.Headline.Sentence, "Not ruled out: ") {
			t.Errorf("%s: the answer is %q", c.name, a.Headline.Sentence)
		}
		if got, err := AsPolicy(c.policy); got != nil || !errors.Is(err, ErrPartNotRead) {
			t.Errorf("%s: written as %s, %v; want it declined for a part not read", c.name, got, err)
		}
	}
	// a pattern lets in names the Deny does not refuse, for certain
	pattern := policy("111122223333", "StringLike", "user/c?", "user/ci")
	if a := answerFor(t, pattern); a.Headline.Sentence != "A named outsider can assume this role." {
		t.Errorf("a pattern of users: the answer is %q", a.Headline.Sentence)
	}
	if got, err := AsPolicy(pattern); err != nil || !strings.Contains(string(got), `"Effect":"Deny","Principal":{"AWS":"`+account+`user/ci"}`) {
		t.Errorf("a pattern of users: written as %s, %v", got, err)
	}
}

// TestWhatIsAskedIsTheAnswer: a policy is written back only where the engine
// is sure of every grant its answer prints, and then the policy written lets
// in the same callers, whichever rule of the answer read the grants after the
// parser did. An answer may still say of a grant read exactly that who stands
// behind it is not known, as of a cloud service or a sign-in anyone can have:
// that is no doubt of who the policy lets in. It is asked over the policies
// under testdata and over some drawn as those of the names a caller may have
// are, and counts both kinds, so that it cannot pass on nothing.
func TestWhatIsAskedIsTheAnswer(t *testing.T) {
	const seeds = 2000
	policies := everyTrustPolicy(t)
	for _, byID := range []bool{true, false} {
		for seed := range uint64(seeds) {
			policies[fmt.Sprintf("policy %d, let in by its id %t", seed, byID)] = textOf(drawn(seed, byID))
		}
	}
	written, unsure, behind := 0, 0, 0
	for name, policy := range policies {
		a := answerFor(t, policy)
		sure := a.Error == "" && !slices.ContainsFunc(a.Grants, func(g Grant) bool { return !g.Exact })
		if !sure {
			unsure++
		}
		got, err := AsPolicy(policy)
		if err != nil {
			continue
		}
		written++
		if !sure {
			t.Errorf("%s: the answer is not sure of every grant (%s), and the policy is written as %s\n%s", name, a.Headline.Sentence, got, policy)
			continue
		}
		if a.Verdict().NotExact {
			behind++
		}
		again := answerFor(t, got)
		if strings.HasSuffix(string(got), `"Statement":[]}`) {
			// nobody, which no policy of this form says: its answer is that
			// it holds no statement
			if a.Verdict() != (Verdict{}) {
				t.Errorf("%s: nobody is written, and the answer is %q\n%s", name, a.Headline.Sentence, policy)
			}
		} else if again.Headline.Sentence != a.Headline.Sentence || again.Verdict() != a.Verdict() {
			t.Errorf("%s: the answer is %q, and that of the policy written %q\n%s\n%s", name, a.Headline.Sentence, again.Headline.Sentence, policy, got)
		}
	}
	t.Logf("%d policies: %d written back, %d of them with somebody behind a service or a sign-in not known; the answer is not sure of %d", len(policies), written, behind, unsure)
	if written < 100 || behind < 10 || unsure < 500 {
		t.Fatal("the test examined too little")
	}
}

// TestWhatOnlyHoldsAPolicyIsNotWritten: the answer reads the one policy
// that the output of a command holds, or that is given URL-encoded, but
// another reader would be handed the bytes given, which are no policy; so
// they are declined for that, whatever they hold, and the refusal repeats
// none of it.
func TestWhatOnlyHoldsAPolicyIsNotWritten(t *testing.T) {
	const why = "what was given is not a trust policy by itself"
	for _, c := range []struct{ name, file string }{
		{"get-role", "01-get-role.json"},
		{"get-role, URL-encoded", "02-get-role-url-encoded.json"},
		{"get-role, a provider's", "39-get-role-github.json"},
		{"list-roles", "03-list-roles-one.json"},
		{"list-roles, several", "05-list-roles-several.json"},
		{"URL-encoded", "04-url-encoded.txt"},
		{"two policies", "16-two-policies.json"},
		{"get-role, its policy written twice", "20-role-policy-twice.json"},
	} {
		if got, err := AsPolicy(readGiven(t, c.file)); got != nil || err == nil || err.Error() != why {
			t.Errorf("%s: %s, %v; want nothing written, and %q", c.name, got, err, why)
		}
	}
	if _, err := AsPolicy(readGiven(t, "policy.json")); err != nil {
		t.Errorf("the policy those hold, by itself: %v", err)
	}
}

// TestEveryKindOfNoteHasASide: a note says what was read of a policy, or
// that a part of it was not, and noteReads knows which for every kind the
// parser and the answer give, so that a kind added later is placed by
// whoever adds it. The kinds are read from the source: each constant of the
// block the parser defines them in, and each that a trust.Anomaly is built
// with. One noteReads does not know is taken for a part not read.
func TestEveryKindOfNoteHasASide(t *testing.T) {
	sides := map[string]bool{
		aws.AnyPrincipal:          true,
		aws.EmptyAudience:         true,
		aws.ServicePrincipal:      true,
		aws.NeverMet:              true,
		aws.NotAnAssumeAction:     true,
		aws.WildcardIsLiteral:     true,
		aws.VariableIsLiteral:     true,
		noIdentityProviderControl: true,
		trust.Unmodelled:          false,
		aws.DuplicateKey:          false,
		aws.Malformed:             false,
	}
	kinds := noteKinds(t)
	if len(kinds) != len(sides) {
		t.Errorf("the source gives the kinds %q, and this test places %d", kinds, len(sides))
	}
	for _, kind := range kinds {
		reads, known := noteReads(kind)
		if want, placed := sides[kind]; !known || !placed || reads != want {
			t.Errorf("a note of kind %s: says what was read %t, known %t; placed here %t, on the side %t", kind, reads, known, placed, want)
		}
	}
	if reads, known := noteReads("a kind added later"); reads || known {
		t.Errorf("a kind not known: says what was read %t, known %t", reads, known)
	}
}

// noteKinds is every kind of note an AWS trust policy's answer can carry,
// sorted: the constants of the parser's block of kinds, and every constant
// a trust.Anomaly names as its Kind in the parser and in answer.go.
func noteKinds(t *testing.T) []string {
	t.Helper()
	paths, err := filepath.Glob("../parse/aws/*.go")
	if err != nil {
		t.Fatal(err)
	}
	values, kinds := map[string]string{"Unmodelled": trust.Unmodelled}, map[string]bool{}
	var used []string
	for _, path := range append(paths, "answer.go") {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(gotoken.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.GenDecl:
				block := map[string]string{}
				for _, spec := range n.Specs {
					v, ok := spec.(*ast.ValueSpec)
					if !ok || n.Tok != gotoken.CONST || len(v.Values) != 1 {
						continue
					}
					if text, ok := v.Values[0].(*ast.BasicLit); ok && text.Kind == gotoken.STRING {
						block[v.Names[0].Name], _ = strconv.Unquote(text.Value)
					}
				}
				for name, value := range block {
					values[name] = value
					if block["DuplicateKey"] != "" {
						kinds[value] = true
					}
				}
			case *ast.CompositeLit:
				if of, ok := n.Type.(*ast.SelectorExpr); !ok || of.Sel.Name != "Anomaly" {
					break
				}
				for _, member := range n.Elts {
					m, ok := member.(*ast.KeyValueExpr)
					if !ok || m.Key.(*ast.Ident).Name != "Kind" {
						continue
					}
					switch v := m.Value.(type) {
					case *ast.Ident:
						used = append(used, v.Name)
					case *ast.SelectorExpr:
						used = append(used, v.Sel.Name)
					default:
						t.Errorf("%s: a note's Kind is no name", path)
					}
				}
			}
			return true
		})
	}
	for _, name := range used {
		// kind is a parameter or a fact's member, filled with one of these
		// constants, which the parser's own block holds.
		if value, ok := values[name]; ok {
			kinds[value] = true
		} else if name != "kind" {
			t.Errorf("a note is given the kind %s, which is no constant this test finds", name)
		}
	}
	out := make([]string, 0, len(kinds))
	for kind := range kinds {
		out = append(out, kind)
	}
	slices.Sort(out)
	return out
}

// TestNoGrantOfNoIssuerIsWritten: a policy whose grants of no issuer admit
// someone is declined, whatever else it holds, since no principal written
// says whom such a grant admits; one whose grants of no issuer admit
// nobody is written without them.
func TestNoGrantOfNoIssuerIsWritten(t *testing.T) {
	for path, raw := range everyTrustPolicy(t) {
		r, err := readPolicy(raw)
		if err != nil {
			continue
		}
		admitsSomeone := slices.ContainsFunc(r.grants, func(g trust.Grant) bool { return g.Issuer == "" && !g.Admits.IsEmpty() })
		if _, err := AsPolicy(raw); admitsSomeone && err == nil {
			t.Errorf("%s: written, though a grant of no issuer admits someone", path)
		}
	}
	if _, ok := aws.AssumeAction(""); ok {
		t.Fatal("the grant of no issuer names one assume action")
	}
}

// TestNoOneConditionWritesTwoPatternsOfOneKind: an intersection is written
// with each pattern under its own operator, so two patterns one operator
// reads cannot both be written in one condition, and the set is declined;
// nor can a union, an intersection or a set of no value be one member of
// another set. No policy the parser reads exactly carries such a set, so
// the sets are built here.
func TestNoOneConditionWritesTwoPatternsOfOneKind(t *testing.T) {
	cases := []struct {
		set eval.StringSet
		why string
	}{
		{eval.Glob("repo:acme/*").Meet(eval.Glob("*:ref:refs/heads/main")), "an intersection of two patterns StringLike reads alike"},
		{eval.Glob("repo:acme/*").Meet(eval.IgnoringCase("REPO:ACME/X")).Join(eval.Glob("repo:beta/*").Meet(eval.Glob("*:x"))), "an intersection of two patterns StringLike reads alike"},
		{eval.Exact("a").Meet(eval.Exact("b")), "is not read back"},
		{eval.Glob("repo:${owner}/*").Meet(eval.IgnoringCase("REPO:${OWNER}/X")), "reads as a policy variable"},
		{eval.Any(), "is any, which no condition writes"},
	}
	for _, c := range cases {
		_, err := alternativesOf(c.set, false)
		if err == nil || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%s: %v, not %q", c.set, err, c.why)
		}
	}
	got, err := alternativesOf(eval.Glob("repo:acme/*").Meet(eval.IgnoringCase("REPO:ACME/X")).Join(eval.Exact("a")).Join(eval.Glob("b*")), true)
	want := []alternative{
		{"ForAnyValue:StringEquals": {"a"}},
		{"ForAnyValue:StringLike": {"repo:acme/*"}, "ForAnyValue:StringEqualsIgnoreCase": {"repo:acme/x"}},
		{"ForAnyValue:StringLike": {"b*"}},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("a union of a value, a pattern and an intersection: %v, %v; want %v", got, err, want)
	}
}

// TestAGrantNoPrincipalHoldsIsNotWritten: a grant of no issuer that admits
// someone, and an OIDC provider's grant whose principal is not written as
// a Federated principal naming the provider, have no principal to be
// written with, and the policy is declined; a grant of no issuer that
// admits nobody is not written, and declines nothing. The parser builds
// none of these from a policy it reads exactly, so the readings are built
// here.
func TestAGrantNoPrincipalHoldsIsNotWritten(t *testing.T) {
	r, err := readPolicy([]byte(`{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Federated": "token.actions.githubusercontent.com"}, "Action": "sts:AssumeRoleWithWebIdentity"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	github := trust.IssuerRef("https://token.actions.githubusercontent.com")
	cases := []struct {
		name    string
		grant   trust.Grant
		written aws.Written
		why     string
	}{
		{"no issuer, admitting nobody", trust.Grant{Effect: trust.Allow, Admits: eval.Nothing()}, aws.Written{}, ""},
		{"no issuer, admitting everyone", trust.Grant{Effect: trust.Allow, Admits: eval.Everything()}, aws.Written{}, "grant 1 admits identities of no issuer the policy names"},
		{"a provider written as an AWS principal", trust.Grant{Issuer: github, Effect: trust.Allow, Admits: eval.Everything()}, aws.Written{Member: "AWS", Text: "token.actions.githubusercontent.com"}, "grant 1's provider is not written as a Federated principal naming it"},
		{"a provider written as an ARN of no provider", trust.Grant{Issuer: github, Effect: trust.Allow, Admits: eval.Everything()}, aws.Written{Member: "Federated", Text: "arn:aws:iam::111122223333:role/x"}, "grant 1's provider is not written as a Federated principal naming it"},
	}
	for _, c := range cases {
		r.grants, r.written = []trust.Grant{c.grant}, []aws.Written{c.written}
		statements, err := r.asStatements(0, c.grant)
		switch {
		case c.why == "" && (err != nil || statements != nil):
			t.Errorf("%s: %v, %v; want nothing written and nothing declined", c.name, statements, err)
		case c.why != "" && (err == nil || !strings.Contains(err.Error(), c.why)):
			t.Errorf("%s: %v, %v; want declined as %q", c.name, statements, err, c.why)
		}
	}
}

// TestNoAccountIsWrittenAsAConditionKey: Access Analyzer's checks "can't
// compare new access based on condition key values for the aws:PrincipalOrgId
// and aws:PrincipalAccount condition keys"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-checks-validating-policies.html),
// so an account a policy names in Principal is written there, and a policy
// that writes neither key is written without either.
func TestNoAccountIsWrittenAsAConditionKey(t *testing.T) {
	named := 0
	for path, raw := range everyTrustPolicy(t) {
		rendered, err := AsPolicy(raw)
		if err != nil || strings.Contains(strings.ToLower(string(raw)), "aws:principalaccount") {
			continue
		}
		if strings.Contains(string(rendered), "aws:principalaccount") {
			t.Errorf("%s: an account is written as a condition key: %s", path, rendered)
		}
		if strings.Contains(string(rendered), `"AWS":`) {
			named++
		}
	}
	if named == 0 {
		t.Fatal("no policy names an AWS principal, so nothing was examined")
	}
}

// TestAPrincipalIsNamedOnlyWhereItsClaimsSayIt: the text a policy names an
// AWS principal by is written back only where the claims are exactly what
// that text stands for. Claims that say another account, another ARN, a
// pattern or nothing of either are written as claims, under every AWS
// principal, so what is written is always the answer and never the
// policy's own words in its place.
func TestAPrincipalIsNamedOnlyWhereItsClaimsSayIt(t *testing.T) {
	const account, arn, role = "aws:principalaccount", "aws:principalarn", "arn:aws:iam::111122223333:role/deploy"
	one, other := eval.Exact("111122223333"), eval.Exact("444455556666")
	cases := []struct {
		name, text string
		term       eval.Term
		principal  string
		left       []trust.ClaimKey
	}{
		{"an account by its id", "111122223333", eval.Term{account: one}, "111122223333", nil},
		{"an account by its root ARN", "arn:aws:iam::111122223333:root", eval.Term{account: one, arn: eval.Exact(role)}, "arn:aws:iam::111122223333:root", []trust.ClaimKey{arn}},
		{"a role", role, eval.Term{account: one, arn: eval.Exact(role), "sts:externalid": eval.Exact("x")}, role, []trust.ClaimKey{"sts:externalid"}},
		{"a session of a federated user", "arn:aws:sts::111122223333:federated-user/bob", eval.Term{account: one, arn: eval.Exact("arn:aws:sts::111122223333:federated-user/bob")}, "arn:aws:sts::111122223333:federated-user/bob", nil},
		{"another account than the id's", "111122223333", eval.Term{account: other}, "*", []trust.ClaimKey{account}},
		{"another account than the root ARN's", "arn:aws:iam::111122223333:root", eval.Term{account: other}, "*", []trust.ClaimKey{account}},
		{"another account than the role's", role, eval.Term{account: other, arn: eval.Exact(role)}, "*", []trust.ClaimKey{account, arn}},
		{"another role of its account", role, eval.Term{account: one, arn: eval.Exact("arn:aws:iam::111122223333:role/other")}, "*", []trust.ClaimKey{account, arn}},
		{"a pattern of roles", role, eval.Term{account: one, arn: eval.Glob("arn:aws:iam::111122223333:role/*")}, "*", []trust.ClaimKey{account, arn}},
		{"a role by its account alone", role, eval.Term{account: one}, "*", []trust.ClaimKey{account}},
		{"no account", role, eval.Term{arn: eval.Exact(role)}, "*", []trust.ClaimKey{arn}},
		{"a pattern of accounts", "1111*", eval.Term{account: eval.Glob("1111*")}, "*", []trust.ClaimKey{account}},
		{"everyone", "*", eval.Term{account: one}, "*", []trust.ClaimKey{account}},
	}
	for _, c := range cases {
		principal, left := awsPrincipalOf(c.text, c.term)
		if principal != c.principal {
			t.Errorf("%s: written as %s, not %s", c.name, principal, c.principal)
		}
		var claims []trust.ClaimKey
		for claim := range left {
			claims = append(claims, claim)
		}
		slices.Sort(claims)
		if !slices.Equal(claims, c.left) {
			t.Errorf("%s: the claims left to write are %v, not %v", c.name, claims, c.left)
		}
	}
}

// TestADeclinedPolicyIsNotQuoted: the reason a policy is declined names a
// grant, a statement, an operator or a key, and repeats no value the policy
// holds.
func TestADeclinedPolicyIsNotQuoted(t *testing.T) {
	const marker = "marker"
	cases := []struct{ name, statement string }{
		{"an AWS principal not read", `"Principal": {"AWS": "marker"}, "Action": "sts:AssumeRole"`},
		{"a value not read", `"Principal": {"AWS": "111122223333"}, "Action": "sts:AssumeRole", "Condition": {"StringLike": {"sts:ExternalId": "marker${x}"}}`},
		{"a SAML provider", `"Principal": {"Federated": "arn:aws:iam::111122223333:saml-provider/marker"}, "Action": "sts:AssumeRoleWithSAML"`},
		{"a service named by a pattern", `"Principal": {"Service": "marker?.amazonaws.com"}, "Action": "sts:AssumeRole"`},
	}
	for _, c := range cases {
		_, err := AsPolicy([]byte(`{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", ` + c.statement + `}]}`))
		if err == nil || strings.Contains(err.Error(), marker) {
			t.Errorf("%s: %v; want declined, with nothing of the policy repeated", c.name, err)
		}
	}
	// The parser reads no such issuer, so the grant is built here.
	r := reading{written: []aws.Written{{}}}
	if _, _, err := r.principalOf(0, trust.Grant{Issuer: marker}); err == nil || strings.Contains(err.Error(), marker) {
		t.Errorf("an issuer no principal names: %v", err)
	}
}

// TestAPrincipalTextAnotherReaderMayReadAsAPatternIsDeclined: a service or
// a provider whose text holds a wildcard or a policy variable is read by
// the engine as that text and no other. "You cannot use a wildcard to match
// part of a principal name or ARN"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html),
// but AWS's own checks "allow wildcards in the Principal element for
// reference resource policies"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-checks-validating-policies.html),
// so written back it could say more than the answer, and agree with a
// policy the answer is narrower than.
func TestAPrincipalTextAnotherReaderMayReadAsAPatternIsDeclined(t *testing.T) {
	cases := []struct{ principal, action string }{
		{`"Service":"ec?.amazonaws.com"`, "sts:AssumeRole"},
		{`"Service":"${aws:PrincipalServiceName}"`, "sts:AssumeRole"},
		{`"Federated":"arn:aws:iam::*:oidc-provider/token.actions.githubusercontent.com"`, "sts:AssumeRoleWithWebIdentity"},
		{`"Federated":"arn:aws:iam::111122223333:oidc-provider/token.actions.githubuserconten?.com"`, "sts:AssumeRoleWithWebIdentity"},
		{`"Federated":"arn:aws:iam::${aws:PrincipalAccount}:oidc-provider/token.actions.githubusercontent.com"`, "sts:AssumeRoleWithWebIdentity"},
		{`"AWS":"arn:aws:iam::111122223333:role/*"`, "sts:AssumeRole"},
		{`"AWS":"arn:aws:iam::111122223333:role/${aws:username}"`, "sts:AssumeRole"},
	}
	for _, c := range cases {
		written, err := AsPolicy([]byte(`{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {` + c.principal + `}, "Action": "` + c.action + `"}]}`))
		if err == nil {
			t.Errorf("%s: written back as %s", c.principal, written)
		}
	}
}

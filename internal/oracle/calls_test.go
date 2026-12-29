package oracle

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/report"
)

const testdata = "../../testdata/"

var update = flag.Bool("update", false, "write testdata/oracle/run from this run, then read run.rationale.md and say why the new files are right")

const github = `"Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"}`

const refusingAUser = `{"Effect":"Deny","Principal":{"AWS":"arn:aws:iam::111122223333:user/mallory"},"Action":"sts:AssumeRole"}`

// handmade is one of the replies written by hand from the shape AWS
// documents, as testdata/oracle/replies.rationale.md says. None was
// recorded from AWS.
func handmade(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(testdata + "oracle/replies/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// directory is every *.json of a directory as a policy, by its file's
// name.
func directory(t *testing.T, path string) []Policy {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(path, "*.json"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("%s holds no policy: %v", path, err)
	}
	var out []Policy
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, Policy{Name: filepath.Base(p), Text: raw})
	}
	return out
}

func written(t *testing.T, policies ...Policy) (Calls, callsFile) {
	t.Helper()
	c, err := Write(policies)
	if err != nil {
		t.Fatal(err)
	}
	var file callsFile
	if err := json.Unmarshal(c.File, &file); err != nil {
		t.Fatalf("the calls file is not JSON: %v", err)
	}
	return c, file
}

// about is the calls of a file that ask about a policy, by what they ask.
func about(t *testing.T, file callsFile, policy string) map[string]request {
	t.Helper()
	out := map[string]request{}
	for _, c := range file.Calls {
		if c.Policy != policy {
			continue
		}
		var in request
		if err := json.Unmarshal(c.Input, &in); err != nil {
			t.Fatal(err)
		}
		if _, twice := out[c.Asks]; twice {
			t.Errorf("%s is asked %s twice", policy, c.Asks)
		}
		out[c.Asks] = in
	}
	return out
}

// TestAPolicyIsAskedAboutOnceEachWay: the unsafe question puts the engine's
// answer as the existing policy and the policy as the new one, so that
// access the answer does not show is new access; the over-report question
// is the other way round. The policy is sent as given, byte for byte. The
// statement of other actions stands only on the answer's side of the
// unsafe question, and only for a policy that allows such an action; and
// an answer of nobody lets everyone in and refuses them again.
func TestAPolicyIsAskedAboutOnceEachWay(t *testing.T) {
	const condition = `"Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":["repo:acme/<a>&b*"]}}`
	const answer = `{"Sid":"Grant1Alternative1","Effect":"Allow",` + github + `,"Action":"sts:AssumeRoleWithWebIdentity",` + condition + `}`
	cases := []struct{ name, policy, existing, answered string }{
		{"one action", `{"Version":"2012-10-17", "Statement": {"Effect":"Allow",` + github + `,"Action":"sts:AssumeRoleWithWebIdentity",` + condition + `}}`,
			document(answer), document(answer)},
		{"another action beside it", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow",` + github + `,"Action":["sts:AssumeRoleWithWebIdentity","sts:TagSession"],` + condition + `}]}`,
			document(answer, otherActions), document(answer)},
		{"the one action in another case", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow",` + github + `,"Action":"STS:assumerolewithwebidentity",` + condition + `}]}`,
			document(answer), document(answer)},
		{"another action refused", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow",` + github + `,"Action":"sts:AssumeRoleWithWebIdentity",` + condition + `},{"Effect":"Deny",` + github + `,"Action":"sts:TagSession"}]}`,
			document(answer), document(answer)},
		{"no action a role is assumed through", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow",` + github + `,"Action":"sts:TagSession"}]}`,
			document(nobody, otherActions), document(nobody)},
	}
	for _, c := range cases {
		calls, file := written(t, Policy{"p.json", []byte(c.policy)})
		if calls.Asked != 1 || calls.Policies != 1 {
			t.Errorf("%s: %d asked about of %d, not 1 of 1", c.name, calls.Asked, calls.Policies)
		}
		got := about(t, file, "p.json")
		if want := (request{Existing: c.existing, New: c.policy, Type: "RESOURCE_POLICY"}); got[asksUnsafe] != want {
			t.Errorf("%s: the unsafe question is\n %+v\nnot\n %+v", c.name, got[asksUnsafe], want)
		}
		if want := (request{Existing: c.policy, New: c.answered, Type: "RESOURCE_POLICY"}); got[asksOverReport] != want {
			t.Errorf("%s: the over-report question is\n %+v\nnot\n %+v", c.name, got[asksOverReport], want)
		}
	}
}

// TestACallIsTheRequestTheAPITakes: a call's input holds the three members
// CheckNoNewAccess's request syntax names, each a string, and nothing else
// (https://docs.aws.amazon.com/access-analyzer/latest/APIReference/API_CheckNoNewAccess.html),
// so that the AWS CLI takes it as --cli-input-json.
func TestACallIsTheRequestTheAPITakes(t *testing.T) {
	_, file := written(t, directory(t, testdata+"oracle/run/policies")...)
	if file.Format != "cloudarq.oracle.calls/v1" || len(file.Calls) == 0 {
		t.Fatalf("a file of format %q with %d calls", file.Format, len(file.Calls))
	}
	for i, c := range file.Calls {
		var in map[string]string
		if err := json.Unmarshal(c.Input, &in); err != nil {
			t.Fatalf("call %d: %v", i+1, err)
		}
		for _, member := range []string{"existingPolicyDocument", "newPolicyDocument"} {
			if !json.Valid([]byte(in[member])) {
				t.Errorf("call %d: %s is not a policy as a string", i+1, member)
			}
		}
		if len(in) != 3 || in["policyType"] != "RESOURCE_POLICY" {
			t.Errorf("call %d: a request of %d members and policy type %q", i+1, len(in), in["policyType"])
		}
		if c.Kind != "trust" || c.Operation != "access-analyzer:CheckNoNewAccess" || len(c.ID) != 64 {
			t.Errorf("call %d: kind %q, operation %q, id %q", i+1, c.Kind, c.Operation, c.ID)
		}
	}
}

// TestAPolicyAWSCannotCompareIsNotAskedAbout: a policy the engine did not
// read or has no exact answer to, and one that conditions what AWS's check
// does not compare, is not asked about, is said to be so with its reason,
// and costs no call. Near each stands the policy that is asked about.
func TestAPolicyAWSCannotCompareIsNotAskedAbout(t *testing.T) {
	aws := func(principal, condition string) string {
		return `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":` + principal + `},"Action":"sts:AssumeRole","Condition":{` + condition + `}}]}`
	}
	const role = `"arn:aws:iam::111122223333:role/deploy"`
	const notByItself, noStatement = "the file is not a trust policy by itself", "it holds no statement, so who it lets in is not known"
	cases := []struct{ name, policy, why string }{
		{"not JSON", `{"Version":`, reasons[whyNotRead]},
		{"not a policy", `[]`, reasons[whyNotRead]},
		{"longer than the engine reads", aws(role, `"StringEquals":{"sts:ExternalId":"x"}`) + strings.Repeat(" ", report.MaxDocumentBytes), reasons[whyNotRead]},
		{"nested deeper than the engine reads", aws(role, `"StringEquals":{"sts:ExternalId":`+strings.Repeat("[", report.MaxDocumentNesting)+strings.Repeat("]", report.MaxDocumentNesting)+`}`), reasons[whyNotRead]},
		{"no statement", `{"Version":"2012-10-17","Statement":[]}`, noStatement},
		{"a version alone", `{"Version":"2012-10-17"}`, notByItself},
		{"an empty object", `{}`, notByItself},
		{"an operator not read", aws(role, `"ArnLike":{"aws:PrincipalArn":"arn:aws:iam::111122223333:role/*"}`), partNotRead},
		{"held by an account", aws(`"111122223333"`, `"StringEquals":{"AWS:principalaccount":"111122223333"}`), reasons[whyAccountKey]},
		{"held by another account than it names", aws(`"111122223333"`, `"StringEquals":{"aws:PrincipalAccount":"444455556666"}`), reasons[whyAccountKey]},
		{"held by an organization", aws(`"111122223333"`, `"StringEquals":{"aws:PrincipalOrgID":"o-exampleorgid"}`), reasons[whyOrgKey]},
		{"a role held by its ARN again", aws(`["444455556666",`+role+`]`, `"StringLike":{"aws:PrincipalArn":"arn:aws:iam::111122223333:role/other*"}`), reasons[whyArnKey]},
		{"an account held by a pattern of ARNs", aws(`"111122223333"`, `"StringLike":{"aws:PrincipalArn":"arn:aws:iam::111122223333:role/ci-*"}`), ""},
		{"an account's root ARN held by a pattern of ARNs", aws(`"arn:aws:iam::111122223333:root"`, `"StringLike":{"aws:PrincipalArn":"arn:aws:iam::111122223333:role/ci-*"}`), ""},
		{"a role held by an external id", aws(role, `"StringEquals":{"sts:ExternalId":"x"}`), ""},
	}
	for _, c := range cases {
		calls, file := written(t, Policy{"p.json", []byte(c.policy)})
		var why string
		if len(file.NotAsked) > 0 {
			why = reasons[file.NotAsked[0].Why]
		}
		if why != c.why {
			t.Errorf("%s: not asked about for %q, not %q", c.name, why, c.why)
		}
		if asked := len(about(t, file, "p.json")); (asked == 0) != (c.why != "") || calls.Asked != asked/2 {
			t.Errorf("%s: %d calls ask about it, and %d policies are said to be asked about", c.name, asked, calls.Asked)
		}
		if c.why != "" && !strings.Contains(calls.Summary(), "  1: "+c.why+"\n    \"p.json\"\n") {
			t.Errorf("%s: the summary does not give the reason:\n%s", c.name, calls.Summary())
		}
	}
}

// TestTheReasonAPolicyIsNotAskedAboutIsSo: the reason is true of the policy
// it is given for. One that may grant an action to assume a role that a
// principal it names cannot use has an exact answer, which is not what
// stands in the way, and need grant no other; so has one whose answer
// refuses every AWS service together, or a SAML provider's sign-ins, and
// one that names a service in another case than the answer does; the
// output of a command that prints a role, and a policy URL-encoded, hold a
// policy the engine would answer, and are none as they stand, which is how
// AWS would be asked about them; a policy may hold a condition on a key though
// the statement that holds it lets nobody in, so that nothing rests on it; and
// one that keeps an AWS service out by a key the service never sends has an
// exact answer, which AWS's check may not know the reason of, as has one that
// leaves out an audience no client ID can be.
func TestTheReasonAPolicyIsNotAskedAboutIsSo(t *testing.T) {
	given := func(name string) string {
		raw, err := os.ReadFile(testdata + "given/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	allow := func(principal, action, more string) string {
		return document(`{"Effect":"Allow",` + principal + `,"Action":` + action + more + `}`)
	}
	const (
		account  = `"Principal":{"AWS":"111122223333"}`
		another  = "it may grant an action to assume a role that a principal it names cannot use, which AWS's check may count as access"
		spelled  = "a service principal it names is not written in lower case, as the engine's answer names it, and AWS tells one case from another"
		nobodys  = "the engine's answer holds identities that no principal is written here for, as every AWS service together or a SAML provider's sign-ins"
		notAlone = "the file is not a trust policy by itself"
		unsent   = "a part of the engine's answer rests on a condition key that an AWS service's request to assume a role never carries, and AWS does not say that its check knows so"
		unheld   = "a part of the engine's answer rests on an empty audience being one that no token AWS accepts carries, and AWS's check was seen to count it as access"
		refusedK = "it holds a condition on the oaud key of a provider set up in IAM, and AWS's check was seen to refuse a policy that holds one on GitHub's"
		crossed  = "it both lets in and refuses AWS accounts, roles or users, and AWS's check was seen not to count a Deny of one user beside an Allow of that user's account"
		mallorys = `"Condition":{"StringEquals":{"aws:PrincipalArn":"arn:aws:iam::111122223333:user/mallory"}}`
	)
	cases := []struct{ name, policy, why string }{
		{"every STS action", allow(account, `"sts:*"`, ""), another},
		{"every action", allow(account, `"*"`, ""), another},
		{"every action that begins as one does", allow(account, `"sts:Assume*"`, ""), another},
		{"two assume actions", allow(github, `["sts:AssumeRole","sts:AssumeRoleWithWebIdentity"]`, ""), another},
		{"another principal's assume action alone", allow(account, `"sts:AssumeRoleWithSAML"`, ""), another},
		{"an account beside a Deny of everyone", document(`{"Effect":"Allow",`+account+`,"Action":"sts:AssumeRole"}`, `{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRole"}`), nobodys},
		{"an account beside a Deny of a SAML provider", document(`{"Effect":"Allow",`+account+`,"Action":"sts:AssumeRole"}`, `{"Effect":"Deny","Principal":{"Federated":"arn:aws:iam::111122223333:saml-provider/Corp"},"Action":"sts:AssumeRoleWithSAML"}`), nobodys},
		{"a service in upper case", allow(`"Principal":{"Service":"EC2.amazonaws.com"}`, `"sts:AssumeRole"`, ""), spelled},
		{"a service in upper case, refused", document(`{"Effect":"Allow",`+account+`,"Action":"sts:AssumeRole"}`, `{"Effect":"Deny","Principal":{"Service":"ec2.Amazonaws.com"},"Action":"sts:AssumeRole"}`), spelled},
		{"a service named by a pattern", allow(`"Principal":{"Service":"ec?.amazonaws.com"}`, `"sts:AssumeRole"`, ""),
			"the engine does not write its answer as a trust policy, since another reader may read a part of it otherwise, as a wildcard in a principal's name or a \"${\""},
		{"API Gateway held to an account", allow(`"Principal":{"Service":"apigateway.amazonaws.com"}`, `"sts:AssumeRole"`, `,"Condition":{"StringEquals":{"aws:SourceAccount":"111122223333"}}`), unsent},
		{"a service held to an organization's paths", allow(`"Principal":{"Service":"lambda.amazonaws.com"}`, `"sts:AssumeRole"`, `,"Condition":{"StringLike":{"aws:PrincipalOrgPaths":"o-exampleorgid/*"}}`), unsent},
		{"a service let in, and by a second statement kept out", document(`{"Effect":"Allow","Principal":{"Service":"apigateway.amazonaws.com"},"Action":"sts:AssumeRole"}`, `{"Effect":"Allow","Principal":{"Service":"apigateway.amazonaws.com"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:SourceAccount":"111122223333"}}}`), unsent},
		{"an account beside a service kept out", document(`{"Effect":"Allow",`+account+`,"Action":"sts:AssumeRole"}`, `{"Effect":"Allow","Principal":{"Service":"apigateway.amazonaws.com"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:SourceAccount":"111122223333"}}}`), unsent},
		{"an empty audience alone", allow(github, `"sts:AssumeRoleWithWebIdentity"`, `,"Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":""}}`), unheld},
		{"an empty audience beside a client ID", allow(github, `"sts:AssumeRoleWithWebIdentity"`, `,"Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":["","sts.amazonaws.com"]}}`), unheld},
		{"an empty audience refused", document(`{"Effect":"Allow",`+github+`,"Action":"sts:AssumeRoleWithWebIdentity"}`, `{"Effect":"Deny",`+github+`,"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"token.actions.githubusercontent.com:aud":""}}}`), unheld},
		{"an identity pool's empty audience", allow(`"Principal":{"Federated":"cognito-identity.amazonaws.com"}`, `"sts:AssumeRoleWithWebIdentity"`, `,"Condition":{"StringEquals":{"cognito-identity.amazonaws.com:aud":""}}`), unheld},
		{"the audience by the key oaud", allow(github, `"sts:AssumeRoleWithWebIdentity"`, `,"Condition":{"StringEquals":{"token.actions.githubusercontent.com:oaud":"sts.amazonaws.com"}}`), refusedK},
		{"the audience by the key oaud in another case", allow(github, `"sts:AssumeRoleWithWebIdentity"`, `,"Condition":{"StringEquals":{"token.actions.githubusercontent.com:OAud":"sts.amazonaws.com"}}`), refusedK},
		{"the audience by the key oaud of another provider of the account's", allow(`"Principal":{"Federated":"arn:aws-us-gov:iam::111122223333:oidc-provider/accounts.google.com"}`, `"sts:AssumeRoleWithWebIdentity"`, `,"Condition":{"StringEquals":{"accounts.google.com:oaud":"client"}}`), refusedK},
		{"aws iam get-role --query Role", `{"RoleName":"r","AssumeRolePolicyDocument":` + given("policy.json") + `}`, notAlone},
		{"the policy as aws iam get-role names it", `{"AssumeRolePolicyDocument":` + given("policy.json") + `}`, notAlone},
		{"aws iam get-role", given("01-get-role.json"), notAlone},
		{"aws iam get-role, its policy URL-encoded", given("02-get-role-url-encoded.json"), notAlone},
		{"aws iam get-role, its policy a provider's", given("39-get-role-github.json"), notAlone},
		{"aws iam get-role, its policy with no statement", given("26-get-role-no-statement.json"), notAlone},
		{"aws iam list-roles", given("03-list-roles-one.json"), notAlone},
		{"a policy URL-encoded", given("04-url-encoded.txt"), notAlone},
		{"two policies", given("16-two-policies.json"), notAlone},
		{"an account less a user", document(`{"Effect":"Allow",`+account+`,"Action":"sts:AssumeRole"}`, refusingAUser), crossed},
		{"an account by its root less a user", document(`{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"sts:AssumeRole"}`, refusingAUser), crossed},
		{"an account less a user, by a condition", document(`{"Effect":"Allow",`+account+`,"Action":"sts:AssumeRole"}`, `{"Effect":"Deny",`+account+`,"Action":"sts:AssumeRole",`+mallorys+`}`), crossed},
		{"a user, by a condition, where their account is refused", document(`{"Effect":"Allow",`+account+`,"Action":"sts:AssumeRole",`+mallorys+`}`, `{"Effect":"Deny",`+account+`,"Action":"sts:AssumeRole"}`), crossed},
		{"an account held to its users less a user", document(`{"Effect":"Allow",`+account+`,"Action":"sts:AssumeRole","Condition":{"StringLike":{"aws:PrincipalArn":"arn:aws:iam::111122223333:user/*"}}}`, refusingAUser), crossed},
		{"a role where the roles of its account are refused", document(`{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:role/ci"},"Action":"sts:AssumeRole"}`, `{"Effect":"Deny",`+account+`,"Action":"sts:AssumeRole","Condition":{"StringLike":{"aws:PrincipalArn":"arn:aws:iam::111122223333:role/*"}}}`), crossed},
		{"an account less another's user", document(`{"Effect":"Allow",`+account+`,"Action":"sts:AssumeRole"}`, `{"Effect":"Deny","Principal":{"AWS":"arn:aws:iam::444455556666:user/mallory"},"Action":"sts:AssumeRole"}`), crossed},
		{"a user where their account is refused", document(`{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:user/mallory"},"Action":"sts:AssumeRole"}`, `{"Effect":"Deny",`+account+`,"Action":"sts:AssumeRole"}`), crossed},
		{"a condition on the account, where nobody is let in", allow(account, `"sts:TagSession"`, `,"Condition":{"StringEquals":{"aws:PrincipalAccount":"111122223333"}}`),
			"it holds a condition on aws:PrincipalAccount, which AWS says its check cannot compare"},
		{"a condition on the organization", allow(account, `"sts:AssumeRole"`, `,"Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-exampleorgid"}}`),
			"it holds a condition on aws:PrincipalOrgID, which AWS says its check cannot compare"},
	}
	for _, c := range cases {
		calls, _ := written(t, Policy{"p.json", []byte(c.policy)})
		_, said, _ := strings.Cut(calls.Summary(), "\n1 policies: 0 asked about, 1 not\n")
		if want := "  1: " + c.why + "\n    \"p.json\"\n"; said != want {
			t.Errorf("%s: the reason is\n%snot\n%s", c.name, said, want)
		}
	}
	// Everyone, written "*", is set aside before the check is asked, for what
	// the engine says of it. The rule holds without that.
	for _, policy := range []string{
		document(`{"Effect":"Allow",`+account+`,"Action":"sts:AssumeRole"}`, `{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRole"}`),
		document(`{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"}`, refusingAUser),
	} {
		if why := notComparable([]byte(policy)); why != whyRefusesAWS {
			t.Errorf("%s: %q, not %q", policy, why, whyRefusesAWS)
		}
	}
	for name, refused := range map[string]string{
		"a service":  `{"Service":"ec2.amazonaws.com"}`,
		"a provider": `{"Federated":"arn:aws:iam::111122223333:saml-provider/okta"}`,
	} {
		policy := document(`{"Effect":"Allow",`+account+`,"Action":"sts:AssumeRole"}`, `{"Effect":"Deny","Principal":`+refused+`,"Action":"sts:AssumeRole"}`)
		if calls, _ := written(t, Policy{"p.json", []byte(policy)}); calls.Asked != 1 {
			t.Errorf("an account beside a Deny of %s is not asked about:\n%s", name, calls.Summary())
		}
	}
	for _, service := range []string{"apigateway.amazonaws.com", "lambda.amazonaws.com"} {
		policy := allow(`"Principal":{"Service":"`+service+`"}`, `"sts:AssumeRole"`, "")
		if calls, _ := written(t, Policy{"p.json", []byte(policy)}); calls.Asked != 1 {
			t.Errorf("%s, held to nothing, is not asked about:\n%s", service, calls.Summary())
		}
	}
	google := allow(`"Principal":{"Federated":"accounts.google.com"}`, `"sts:AssumeRoleWithWebIdentity"`, `,"Condition":{"StringEquals":{"accounts.google.com:oaud":"client"}}`)
	if calls, _ := written(t, Policy{"p.json", []byte(google)}); calls.Asked != 1 {
		t.Errorf("Google's own provider, held by its oaud key, is not asked about:\n%s", calls.Summary())
	}
	if calls, _ := written(t, Policy{"p.json", []byte(given("policy.json"))}); calls.Asked != 1 {
		t.Errorf("the policy those files hold, by itself, is not asked about:\n%s", calls.Summary())
	}
}

// TestEveryValueOfAPolicyAskedAboutIsInItsAnswer: AWS's check compares two
// texts. So of each policy under testdata that is asked about, every value an
// Allow of an assume action conditions a key by stands in the engine's answer
// too: one left out would rest on something the policy does not say, and the
// check would count whom it names as left out.
func TestEveryValueOfAPolicyAskedAboutIsInItsAnswer(t *testing.T) {
	policies := underTestdata(t)
	asked, values := 0, 0
	for _, p := range policies {
		answer, why := answerTo(p.Text)
		if why != "" {
			continue
		}
		asked++
		held := map[string]bool{}
		for _, v := range conditionedBy(statementsOf([]byte(document(answer...)))) {
			held[v] = true
		}
		for _, v := range conditionedBy(statementsOf(p.Text)) {
			values++
			if !held[v] {
				t.Errorf("%s is asked about, and the answer to it leaves out the value %q", p.Name, v)
			}
		}
	}
	if asked < 60 || values < 100 {
		t.Fatalf("%d policies asked about, %d values: too little was examined", asked, values)
	}
}

// conditionedBy is every value an Allow of an action a role is assumed
// through conditions a key by.
func conditionedBy(statements []map[string]any) []string {
	var values []string
	for _, s := range statements {
		if s["Effect"] != "Allow" || !slices.ContainsFunc(texts(s["Action"]), func(action string) bool {
			return strings.HasPrefix(strings.ToLower(action), "sts:assumerole")
		}) {
			continue
		}
		operators, _ := s["Condition"].(map[string]any)
		for _, operator := range operators {
			keys, _ := operator.(map[string]any)
			for _, v := range keys {
				values = append(values, texts(v)...)
			}
		}
	}
	return values
}

// TestTheAnswerHoldsNoKeyTheCheckCannotCompare: every policy under testdata
// that is asked about, and the engine's answer to it, hold neither key AWS
// says the check cannot compare.
func TestTheAnswerHoldsNoKeyTheCheckCannotCompare(t *testing.T) {
	policies := underTestdata(t)
	calls, file := written(t, policies...)
	if calls.Asked == 0 || len(file.NotAsked) == 0 || calls.Asked+len(file.NotAsked) != len(policies) {
		t.Fatalf("%d policies, %d asked about and %d not: too little was examined, or one was lost", len(policies), calls.Asked, len(file.NotAsked))
	}
	for _, c := range file.Calls {
		if in := strings.ToLower(string(c.Input)); strings.Contains(in, "aws:principalaccount") || strings.Contains(in, "aws:principalorgid") {
			t.Errorf("%s: a question holds a key AWS cannot compare", c.Policy)
		}
	}
	t.Logf("%d policies: %d asked about, %d not", len(policies), calls.Asked, len(file.NotAsked))
}

// trusts is n policies the engine answers exactly, each its own.
func trusts(n int) []Policy {
	out := make([]Policy, n)
	for i := range out {
		out[i] = Policy{fmt.Sprintf("%03d.json", i), []byte(document(fmt.Sprintf(`{"Effect":"Allow",%s,"Action":["sts:AssumeRoleWithWebIdentity","sts:TagSession"],"Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":"repo:acme/app-%d:*"}}}`, github, i)))}
	}
	return out
}

// TestAHundredAndFortyFivePoliciesAreThreeHundredCalls: the corpus the
// checks are for is 145 policies. Asked about whole, they are 300 calls and
// $0.60, which is the first thing the summary says.
func TestAHundredAndFortyFivePoliciesAreThreeHundredCalls(t *testing.T) {
	calls, file := written(t, trusts(145)...)
	if calls.Count != 300 || len(file.Calls) != 300 || calls.Asked != 145 {
		t.Errorf("%d calls said, %d in the file, for %d policies", calls.Count, len(file.Calls), calls.Asked)
	}
	const first = "300 calls to IAM Access Analyzer, about $0.60 if each is made once, at $0.002 a call (https://aws.amazon.com/iam/access-analyzer/pricing/, read 21 Dec 2026)\n145 policies: 145 asked about, 0 not\n"
	if got := calls.Summary(); got != first {
		t.Errorf("the summary is\n%s\nnot\n%s", got, first)
	}
}

// TestACostIsInDollars: a call is $0.002, and no part of a cent is
// dropped.
func TestACostIsInDollars(t *testing.T) {
	for count, want := range map[int]string{0: "$0.00", 1: "$0.002", 5: "$0.01", 290: "$0.58", 500: "$1.00", 3001: "$6.002", 10000: "$20.00"} {
		if got := (Calls{Count: count}).Cost(); got != want {
			t.Errorf("%d calls cost %s, not %s", count, got, want)
		}
	}
}

// TestTheOrderPoliciesAreGivenInChangesNothing: the same policies are the
// same bytes in any order, and on a second run; and a policy's two ids are
// its own, the same with any other policy beside it, so a reply already
// paid for stays good. A policy changed, or given another name, is another
// question.
func TestTheOrderPoliciesAreGivenInChangesNothing(t *testing.T) {
	policies := directory(t, testdata+"oracle/run/policies")
	first, whole := written(t, policies...)
	backwards := slices.Clone(policies)
	slices.Reverse(backwards)
	again, _ := written(t, backwards...)
	if !bytes.Equal(first.File, again.File) || first.Summary() != again.Summary() {
		t.Error("the same policies in another order are another file")
	}
	if policies[0].Name != "01-provider.json" || backwards[len(backwards)-1].Name != "01-provider.json" {
		t.Error("the policies given were put in another order")
	}
	ids := func(file callsFile, policy string) []string {
		var out []string
		for _, c := range file.Calls {
			if c.Policy == policy {
				out = append(out, c.ID)
			}
		}
		return out
	}
	one := policies[0]
	_, alone := written(t, one)
	if got, want := ids(alone, one.Name), ids(whole, one.Name); len(want) != 2 || want[0] == want[1] || !slices.Equal(got, want) {
		t.Errorf("alone, the policy's calls are %v; beside the others, %v", got, want)
	}
	_, changed := written(t, Policy{one.Name, append(slices.Clone(one.Text), ' ')})
	_, renamed := written(t, Policy{"another.json", one.Text})
	for _, id := range slices.Concat(ids(changed, one.Name), ids(renamed, "another.json")) {
		if slices.Contains(ids(whole, one.Name), id) {
			t.Error("a policy changed or renamed is asked about under the id it had")
		}
	}
}

// TestAPolicyHasANameOfItsOwn: a count tells of a policy by its name, so
// one with none, one whose name JSON cannot hold, which would come back as
// another, and two with one are refused, and nothing is written.
func TestAPolicyHasANameOfItsOwn(t *testing.T) {
	for want, policies := range map[string][]Policy{
		"a policy was given with no name":           {{"", nil}},
		`the policy name "a\xff.json" is not UTF-8`: {{"a\xff.json", nil}},
		`two policies are named "a.json"`:           {{"a.json", nil}, {"b.json", nil}, {"a.json", nil}},
	} {
		if c, err := Write(policies); err == nil || err.Error() != want || c.File != nil {
			t.Errorf("%v and %d bytes, not %q and none", err, len(c.File), want)
		}
	}
}

// TestEveryDocumentAskedAboutLetsSomethingThrough: AWS refuses to analyse a
// policy with no Allow, in the words "You must include at least one allow
// statement for analysis", so nothing this package writes is one, whichever
// side the engine's answer stands on and whoever it lets in. The policy
// itself is sent as given, and one with no Allow is refused.
func TestEveryDocumentAskedAboutLetsSomethingThrough(t *testing.T) {
	policies := directory(t, testdata+"oracle/run/policies")
	for _, effect := range []string{"Allow", "Deny"} {
		policies = append(policies, Policy{"nobody-" + effect + ".json", []byte(document(`{"Effect":"` + effect + `","Principal":{"AWS":"111122223333"},"Action":"sts:TagSession"}`))})
	}
	policies = append(policies,
		Policy{"a-deny-alone.json", []byte(document(refusingAUser))},
		Policy{"a-deny-beside-another-action.json", []byte(document(`{"Effect":"Allow","Principal":{"AWS":"444455556666"},"Action":"sts:TagSession"}`, refusingAUser))})
	_, file := written(t, policies...)
	examined := 0
	for _, c := range file.Calls {
		var in request
		if err := json.Unmarshal(c.Input, &in); err != nil {
			t.Fatal(err)
		}
		for side, text := range map[string]string{"existing": in.Existing, "new": in.New} {
			if side == "existing" && c.Asks == asksOverReport || side == "new" && c.Asks == asksUnsafe {
				continue // the client's own policy, which is sent as it is
			}
			examined++
			if !slices.ContainsFunc(statementsOf([]byte(text)), func(s map[string]any) bool { return s["Effect"] == "Allow" }) {
				t.Errorf("%s, %s: its %s document holds no Allow", c.Policy, c.Asks, side)
			}
		}
	}
	if examined < 2*len(controls()) {
		t.Errorf("only %d documents were examined", examined)
	}
}

// TestTheControlsAnswersAreCertain: the answer each control must get is the
// one the model reaches by trying every attempt of its world, and there are
// controls of both answers. An answer written wrong here would condemn
// every run, or let a reasoner that answers wrongly pass.
func TestTheControlsAnswersAreCertain(t *testing.T) {
	rights := map[string]int{}
	for _, c := range controls() {
		rights[c.Right]++
		if got := modelled(t, c); got != c.Right {
			t.Errorf("%s: the model answers %s, and the control says %s", c.Policy, got, c.Right)
		}
	}
	if len(controls()) != 10 || rights[pass] == 0 || rights[fail] == 0 || rights[pass]+rights[fail] != 10 {
		t.Errorf("the controls' answers are %v", rights)
	}
}

// TestAnAddedStatementReadTooWideIsCaught: a reasoner that read the
// statement of other actions as every action would find nobody missing from
// any answer it stands beside, and a PASS of its would prove nothing, the
// one of nobody aside, whose Deny is of everyone. A control says so beside a
// provider's answer and beside an account's.
func TestAnAddedStatementReadTooWideIsCaught(t *testing.T) {
	var caught []string
	for _, c := range controls() {
		wide := c
		wide.Input = json.RawMessage(strings.ReplaceAll(string(c.Input), `NotAction\":`+strings.ReplaceAll(assumeActions, `"`, `\"`), `NotAction\":[]`))
		if modelled(t, wide) != c.Right {
			caught = append(caught, c.Policy)
		}
	}
	want := []string{"control: a second account, beside other actions", "control: another action, and a subject held wider"}
	if !slices.Equal(caught, want) {
		t.Errorf("caught by %q, not %q", caught, want)
	}
}

// underTestdata is every role trust policy that stands alone in a file under
// testdata, named by its path.
func underTestdata(t *testing.T) []Policy {
	t.Helper()
	var policies []Policy
	for _, pattern := range []string{"policies/*.json", "rings/*/aws.json", "fixes/*/aws.json"} {
		paths, err := filepath.Glob(testdata + pattern)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range paths {
			raw, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			policies = append(policies, Policy{p, raw})
		}
	}
	return policies
}

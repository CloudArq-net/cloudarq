package report

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"pgregory.net/rapid"

	"github.com/CloudArq-net/issuers/tenancy"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/registry"
	"github.com/CloudArq-net/cloudarq/internal/ring"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

const rejectedToken = `{
  "iss": "https://token.actions.githubusercontent.com",
  "aud": "https://github.com/acme",
  "sub": "repo:acme/infra:ref:refs/heads/main",
  "ref": "refs/heads/main",
  "repository_id": "456789",
  "repository_owner_id": "123456",
  "workflow_ref": "acme/infra/.github/workflows/deploy.yml@refs/heads/main"
}`

func results(o Outcome) map[string]string {
	out := map[string]string{}
	for _, c := range o.Claims {
		out[c.Claim] = c.Result
	}
	return out
}

func TestTheRejectedTokenAgainstTheWholeOrganisation(t *testing.T) {
	e := explanationFor(t, grantCase(t, "03-whole-organisation"), []byte(rejectedToken))
	if e.Token.Claims != 7 || e.Token.Decoded || e.Token.Error != "" {
		t.Fatalf("token = %+v", e.Token)
	}
	o := e.Grants[0]
	if o.Admitted || o.Excludes == nil || o.Excludes.Claim != "aud" || o.Excludes.Constraint != `"sts.amazonaws.com"` {
		t.Errorf("outcome = admitted %v, excludes %+v", o.Admitted, o.Excludes)
	}
	if got := plain(o.Heading); got != "Not admitted: one claim short of grant 1." {
		t.Errorf("heading = %q", got)
	}
	want := "Rejected on aud: the token carries https://github.com/acme; grant 1 admits only sts.amazonaws.com. repository_owner_id and sub satisfy grant 1, iss is grant 1's issuer, and the other 3 claims are not named by it."
	if o.Sentence != want {
		t.Errorf("sentence:\n got %q\nwant %q", o.Sentence, want)
	}
	order := []string{}
	for _, c := range o.Claims {
		order = append(order, c.Claim)
	}
	if !slices.Equal(order, []string{"iss", "aud", "repository_owner_id", "sub", "ref", "repository_id", "workflow_ref"}) {
		t.Errorf("row order = %v", order)
	}
	if r := results(o); r["iss"] != satisfies || r["aud"] != fails || r["sub"] != satisfies || r["ref"] != notNamed {
		t.Errorf("results = %v", r)
	}
	if !slices.Equal(o.Named, []string{"aud", "repository_owner_id", "sub"}) {
		t.Errorf("named = %v", o.Named)
	}
	if o.Claims[0].Written[0].Line != 8 || o.Claims[1].Written[0].Line != 13 {
		t.Errorf("the issuer is written on L8 and aud on L13: %+v %+v", o.Claims[0].Written, o.Claims[1].Written)
	}
}

func TestTheRenamedRepositoryIsNotDecided(t *testing.T) {
	renamed := `{"iss": "https://token.actions.githubusercontent.com", "aud": "sts.amazonaws.com", "sub": "repo:acme/other:ref:refs/heads/main", "repository_id": "456789"}`
	o := explanationFor(t, grantCase(t, "07-expressible-by-one-provider"), []byte(renamed)).Grants[0]
	if !o.Admitted || o.Exact || o.Excludes != nil {
		t.Errorf("outcome = %+v", o)
	}
	if got := plain(o.Heading); got != "Not excluded, and not proven admitted: sub was not evaluated." {
		t.Errorf("heading = %q", got)
	}
	want := "aud and repository_id satisfy grant 1, and iss is grant 1's issuer. sub was not evaluated: ForAllValues:StringLike on sub passes when the claim is absent, so it does not restrict what it looks like it restricts. Whether it excludes the token is not decided here. The token is admitted by the upper bound, not proven admitted by the policy."
	if o.Sentence != want {
		t.Errorf("sentence:\n got %q\nwant %q", o.Sentence, want)
	}
	if r := results(o); r["sub"] != notEvaluated {
		t.Errorf("results = %v", r)
	}
	if !slices.ContainsFunc(o.Spans, func(s Span) bool { return s.Mark == "unknown" && s.Note == 1 }) {
		t.Errorf("the unknown clause refers to note 1: %+v", o.Spans)
	}
}

func TestWhereThePatternParts(t *testing.T) {
	evil := `{"iss": "https://token.actions.githubusercontent.com", "aud": "sts.amazonaws.com", "sub": "repo:acme-evil/infra:ref:refs/heads/main", "repository_owner_id": "123456"}`
	o := explanationFor(t, grantCase(t, "03-whole-organisation"), []byte(evil)).Grants[0]
	want := "the token carries repo:acme-evil/infra:ref:refs/heads/main; grant 1 admits only a subject matching repo:acme/*; after repo:acme the pattern requires / and the token has - there"
	if o.Claims[3].Claim != "sub" || o.Claims[3].Why != want {
		t.Errorf("why = %q", o.Claims[3].Why)
	}
	cases := []struct{ pattern, value, want string }{
		{"repo:acme/infra:*", "repo:acme/other:ref:refs/heads/main", "; after repo:acme/ the pattern requires infra: and the token has other: there"},
		{"repo:acme/*", "repo:ac", "; after repo:ac the pattern requires me/ and the token ends there"},
		{"repo:acme/*", "repo:acme/x", ""},
		{"*x", "y", ""},
		{"répo:*", "rèpo:x", "; after r the pattern requires épo: and the token has èpo: there"},
	}
	for _, c := range cases {
		if got := plain(mismatch(Constraint{Kind: kindLike, Value: c.pattern}, c.value)); got != c.want {
			t.Errorf("%q vs %q: %q, want %q", c.pattern, c.value, got, c.want)
		}
	}
}

func TestTheIssuerIsCheckedBeforeTheClaims(t *testing.T) {
	foreign := `{"iss": "https://gitlab.com", "aud": "sts.amazonaws.com", "sub": "repo:acme/infra:ref:refs/heads/main", "repository_owner_id": "123456"}`
	o := explanationFor(t, grantCase(t, "03-whole-organisation"), []byte(foreign)).Grants[0]
	if o.Admitted || o.Excludes == nil || o.Excludes.Claim != "iss" || results(o)["iss"] != fails {
		t.Errorf("outcome = %+v", o)
	}
	if got := plain(o.Heading); got != "Not admitted: not from grant 1's issuer." {
		t.Errorf("heading = %q", got)
	}
	spelled := `{"iss": "HTTPS://Token.Actions.GitHubUserContent.com/", "aud": "sts.amazonaws.com", "sub": "repo:acme/infra:ref:refs/heads/main", "repository_owner_id": "123456"}`
	if o := explanationFor(t, grantCase(t, "03-whole-organisation"), []byte(spelled)).Grants[0]; !o.Admitted || results(o)["iss"] != satisfies {
		t.Errorf("an issuer spelled in another case is the same issuer: %+v", o)
	}
	absent := `{"aud": "sts.amazonaws.com", "sub": "repo:acme/infra:ref:refs/heads/main", "repository_owner_id": "123456"}`
	if o := explanationFor(t, grantCase(t, "03-whole-organisation"), []byte(absent)).Grants[0]; !o.Admitted || len(o.Claims) != 3 {
		t.Errorf("a token with no iss is read on its claims alone: %+v", o)
	}
}

// TestAnIssuerThatDiffersBeyondASCIIIsNotDecided: an issuer's host is
// compared in ASCII case, and a token whose host holds a letter outside
// ASCII, a Kelvin sign where the grant has a k, may be from the grant's
// issuer or not: no AWS page says how it compares the two. The iss row is not evaluated, an Allow
// admits the token as an upper bound, and a Deny is not applied, since it
// refuses under one reading and not under the other. A host that differs in
// ASCII case is the grant's issuer, and one that differs otherwise, both
// named plainly, is not.
func TestAnIssuerThatDiffersBeyondASCIIIsNotDecided(t *testing.T) {
	const claims = `"aud": "sts.amazonaws.com", "sub": "repo:acme/infra:ref:refs/heads/main", "repository_owner_id": "123456"}`
	kelvin := `{"iss": "https://to\u212aen.actions.githubusercontent.com", ` + claims
	e := explanationFor(t, grantCase(t, "03-whole-organisation"), []byte(kelvin))
	o := e.Grants[0]
	if !o.Admitted || o.Excludes != nil || results(o)["iss"] != notEvaluated || e.Result != notProvenResult {
		t.Errorf("result %q, outcome %+v", e.Result, o)
	}
	if got := plain(o.Heading); got != "Not excluded, and not proven admitted: iss was not evaluated." {
		t.Errorf("heading = %q", got)
	}
	why := "iss was not evaluated: the token was issued by https://to\u212aen.actions.githubusercontent.com; grant 1 admits tokens from token.actions.githubusercontent.com, and the two are not written alike, one of them not as a plain host and path; whether AWS reads them as one is not documented. Whether it excludes the token is not decided here."
	if !strings.Contains(o.Sentence, why) {
		t.Errorf("sentence:\n got %q\nwant it to hold %q", o.Sentence, why)
	}
	provider := `{"Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"}`
	deny := []byte(`{"Version": "2012-10-17", "Statement": [` +
		`{"Effect": "Allow", "Principal": ` + provider + `, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}}}, ` +
		`{"Effect": "Deny", "Principal": ` + provider + `, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {"token.actions.githubusercontent.com:sub": "repo:acme/infra:ref:refs/heads/main"}}}]}`)
	e = explanationFor(t, deny, []byte(kelvin))
	if len(e.Grants) != 2 || e.Result != notProvenResult || e.Grants[1].Admitted || results(e.Grants[1])["iss"] != notEvaluated {
		t.Errorf("a Deny whose issuer is not decided refuses under one reading only: %q, %+v", e.Result, e.Grants)
	}
	for iss, want := range map[string]string{
		"HTTPS://TOKEN.Actions.GitHubUserContent.com":          satisfies,
		"https://tolen.actions.githubusercontent.com":          fails,
		"https://to\u212aen.actions.githubusercontent.com/org": notEvaluated,
	} {
		if got := results(explanationFor(t, grantCase(t, "03-whole-organisation"), []byte(`{"iss": "`+iss+`", `+claims)).Grants[0])["iss"]; got != want {
			t.Errorf("%+q: iss %s, want %s", iss, got, want)
		}
	}
}

// TestAnIssuerNotWrittenPlainlyIsNotDecided: a token whose issuer is not the
// grant's as it is written, where one of the two is not a plain host and
// path, may be from the grant's or not, as no AWS page says. The
// answer does not rule such a token out, so the explanation does not say it
// is refused: the iss row is not evaluated, an Allow admits the token as an
// upper bound, and a Deny is not applied. An issuer of another plain name is
// still another's.
func TestAnIssuerNotWrittenPlainlyIsNotDecided(t *testing.T) {
	const host = "token.actions.githubusercontent.com"
	statementOf := func(effect, provider, key string) string {
		return `{"Effect":"` + effect + `","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/` + provider + `"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"` + key + `:aud":"one"}}}`
	}
	token := func(iss string) []byte { return []byte(`{"iss":"` + iss + `","aud":"one","sub":"x"}`) }
	for _, c := range []struct{ provider, iss, key string }{
		{host + ".", "https://" + host, host},
		{host + ":443", "https://" + host, host},
		{host, "https://" + host + ".", host},
		{host, "https://" + host + ":443", host},
		{"idp.example.com//a", "https://idp.example.com/a", "idp.example.com/a"},
		{"idp.example.com/%61", "https://idp.example.com/a", "idp.example.com/a"},
		{"%49dp.example.com", "https://idp.example.com", "idp.example.com"},
		{"idp.example.com/a?q", "https://idp.example.com/a", "idp.example.com/a"},
		{"idp.example.com/a", "https://idp.example.com/a?q", "idp.example.com/a"},
		{"idp.example.com/a#f", "https://idp.example.com/a", "idp.example.com/a"},
		{"idp.example.com/a", "https://idp.example.com/a#f", "idp.example.com/a"},
		{"me@idp.example.com", "https://idp.example.com", "idp.example.com"},
		{"idp.example.com", "https://me@idp.example.com", "idp.example.com"},
		{"idp.example.com/a\u00a0", "https://idp.example.com/a", "idp.example.com/a"},
		{"idp.example.com/a", "https://idp.example.com/a\u00a0", "idp.example.com/a"},
		{"idp.example.com/%2561", "https://idp.example.com/a", "idp.example.com/a"},
		{"idp.example.com/a", "https://idp.example.com/%2561", "idp.example.com/a"},
		{"idp.example.com/a./b", "https://idp.example.com/a/b", "idp.example.com/a/b"},
		{"idp.example.com/a/b", "https://idp.example.com/a./b", "idp.example.com/a/b"},
		{host, "https://eu." + host + ".", host},
		{host + "//", "https://" + host, host},
		{host, "https://" + host + "//", host},
		{"idp.example.com/x://" + host, "https://" + host, host},
		{host, "idp.example.com/x://" + host, host},
		{"://" + host, "https://" + host, host},
		{"ai://" + host, "https://" + host, host},
		{host, "ai://" + host, host},
		{host, "ftp://" + host, host},
		{host, "https:////" + host, host},
		{host, "//" + host, host},
		{host, "/" + host, host},
		{"idp.example.com?t=a", "https://idp.example.com?T=A", "idp.example.com"},
		{"me@idp.example.com", "https://Me@idp.example.com", "idp.example.com"},
	} {
		e := explanationFor(t, policyOf(statementOf("Allow", c.provider, c.key)), token(c.iss))
		o := e.Grants[0]
		if !o.Admitted || o.Excludes != nil || results(o)["iss"] != notEvaluated || e.Result != notProvenResult {
			t.Errorf("%s through %s: result %q, outcome %+v", c.iss, c.provider, e.Result, o)
		}
		why := "iss was not evaluated: the token was issued by " + c.iss + "; grant 1 admits tokens from " + strings.ToLower(c.provider[:1]) + c.provider[1:] + ", and the two are not written alike, one of them not as a plain host and path; whether AWS reads them as one is not documented."
		if !strings.Contains(o.Sentence, why) {
			t.Errorf("%s through %s:\n got %q\nwant it to hold %q", c.iss, c.provider, o.Sentence, why)
		}
	}
	e := explanationFor(t, policyOf(statementOf("Allow", host, host)+","+statementOf("Deny", host+".", host+".")), token("https://"+host))
	if len(e.Grants) != 2 || e.Result != notProvenResult || e.Grants[1].Admitted || results(e.Grants[1])["iss"] != notEvaluated {
		t.Errorf("a Deny whose issuer is not written plainly refuses under one reading only: %q, %+v", e.Result, e.Grants)
	}
	for iss, want := range map[string]string{
		"https://" + host:           satisfies,
		"https://" + host + "/":     satisfies,
		"https://" + host + "/acme": fails,
		"https://eu." + host:        fails,
		"https://gitlab.com":        fails,
		"https://" + host[1:]:       fails,
	} {
		if got := results(explanationFor(t, policyOf(statementOf("Allow", host, host)), token(iss)).Grants[0])["iss"]; got != want {
			t.Errorf("%s: iss %s, want %s", iss, got, want)
		}
	}
}

// TestATokenIsNotPresentedThroughAnotherPrincipal: a web-identity token is
// presented through sts:AssumeRoleWithWebIdentity, and an AWS principal or
// a service assumes a role through sts:AssumeRole, as the engine places
// them: "The Action element describes the specific action or actions that
// will be allowed or denied."
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_action.html).
// So a Deny whose principal is a service or an AWS principal refuses no
// token, and an Allow of such a principal admits none; a SAML provider's
// grant, whose sign-ins come through sts:AssumeRoleWithSAML, neither. A
// grant that names no issuer, a face of "*", stays an upper bound, except
// one placed on the line of cloud services alone, as the face of
// {"AWS":"*"} on sts:AssumeRole is: only services assume the role through
// it, and it neither admits nor refuses a token. What names no issuer is
// no identity provider's token, and is read on its claims alone, as the
// admits view's witness of an AWS principal is.
func TestATokenIsNotPresentedThroughAnotherPrincipal(t *testing.T) {
	const allowGitHub = `{"Sid":"DeployFromMain","Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com","token.actions.githubusercontent.com:sub":"repo:acme/infra:ref:refs/heads/main"}}}`
	policy := func(statements ...string) []byte {
		return []byte(`{"Version":"2012-10-17","Statement":[` + strings.Join(statements, ",") + `]}`)
	}
	token := []byte(`{"iss":"https://token.actions.githubusercontent.com","aud":"sts.amazonaws.com","sub":"repo:acme/infra:ref:refs/heads/main"}`)
	account := []byte(`{"aws:principalaccount":"111122223333"}`)
	for _, c := range []struct {
		name   string
		policy []byte
		token  []byte
		result string
		// the outcome of each grant, by issuer, that is not the GitHub Allow
		admitted map[string]bool
	}{
		{"a Deny of a service", policy(allowGitHub, `{"Sid":"NoEC2","Effect":"Deny","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}`), token, "admitted", map[string]bool{"aws:service:ec2.amazonaws.com": false}},
		{"a Deny of every AWS principal", policy(allowGitHub, `{"Sid":"NoAWS","Effect":"Deny","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}`), token, "admitted", map[string]bool{"aws:sts": false, "": false}},
		// the face of "*" filed under no issuer is placed on the line of
		// cloud services alone, and only services assume the role through it
		{"an Allow of every AWS principal", policy(`{"Sid":"AnyAWS","Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}`), token, "not admitted", map[string]bool{"aws:sts": false, "": false}},
		{"an Allow of an account", policy(`{"Sid":"Partner","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"sts:AssumeRole"}`), token, "not admitted", map[string]bool{"aws:sts": false}},
		{"an Allow of a SAML provider", policy(`{"Sid":"Corp","Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:saml-provider/CorpIdP"},"Action":"sts:AssumeRoleWithSAML"}`), token, "not admitted", map[string]bool{"arn:aws:iam::123456789012:saml-provider/CorpIdP": false}},
		{"an Allow of an account, for its own claims", policy(`{"Sid":"Partner","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"sts:AssumeRole"}`), account, "admitted", map[string]bool{"aws:sts": true}},
	} {
		e := explanationFor(t, c.policy, c.token)
		if e.Result != c.result {
			t.Errorf("%s: result %q, want %q: %s", c.name, e.Result, c.result, plain(e.Heading))
		}
		checked := 0
		for _, o := range e.Grants {
			want, named := c.admitted[o.Issuer]
			if !named {
				continue
			}
			checked++
			if o.Admitted != want {
				t.Errorf("%s: grant %d of %q admitted %v, want %v: %s %s", c.name, o.Number, o.Issuer, o.Admitted, want, plain(o.Heading), o.Sentence)
			}
			if !want && o.Issuer != "" && (o.Excludes == nil || o.Excludes.Claim != "iss" || results(o)["iss"] != fails || !strings.Contains(o.Sentence, "presented through sts:AssumeRoleWithWebIdentity")) {
				t.Errorf("%s: grant %d of %q is not refused its token on iss: %+v", c.name, o.Number, o.Issuer, o)
			}
		}
		if checked != len(c.admitted) {
			t.Errorf("%s: %d grants checked, %d expected", c.name, checked, len(c.admitted))
		}
	}
}

// TestAKeyIsReadByItsNameAsAWSReadsIt: "Condition key names are not
// case-sensitive" (AWS's Condition element page), so a payload describing an
// AWS principal by aws:PrincipalAccount, as policies write it, is read for
// the key the parser files as aws:principalaccount, in every view: a grant
// to the account admits it, a Deny of the account refuses it, and a grant
// trusting another kind of principal is not one it reaches. A token's claim
// names are case-sensitive (RFC 7519), and AWS does not say whether it reads
// a claim whose name differs in case, nor which of two values it compares
// when a payload carries a key twice in two cases, nor any folding of a
// letter outside ASCII: each leaves the key open where the values disagree,
// and settled where they agree.
func TestAKeyIsReadByItsNameAsAWSReadsIt(t *testing.T) {
	const (
		partner   = `{"Sid":"Partner","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"sts:AssumeRole"}`
		anyAWS    = `{"Sid":"AnyAWS","Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}`
		refused   = `{"Sid":"NotPartner","Effect":"Deny","Principal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"sts:AssumeRole"}`
		anyGitHub = `{"Sid":"AnyGitHub","Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity"}`
		main      = `{"Sid":"DeployFromMain","Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com","token.actions.githubusercontent.com:sub":"repo:acme/infra:ref:refs/heads/main"}}}`
		pool      = `{"Sid":"SignedIn","Effect":"Allow","Principal":{"Federated":"cognito-identity.amazonaws.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"cognito-identity.amazonaws.com:aud":"us-east-1:12345678-abcd-abcd-abcd-123456789012"},"ForAnyValue:StringLike":{"cognito-identity.amazonaws.com:amr":"authenticated"}}}`
		github    = `"iss":"https://token.actions.githubusercontent.com"`
		cognito   = `"iss":"https://cognito-identity.amazonaws.com","aud":"us-east-1:12345678-abcd-abcd-abcd-123456789012"`
		onMain    = `"repo:acme/infra:ref:refs/heads/main"`
		elsewhere = `"repo:another/infra:ref:refs/heads/main"`
		reviewed  = `{"aws:PrincipalAccount":"111122223333"}`
		twice     = `{"aws:PrincipalAccount":"111122223333","AWS:principalaccount":"444455556666"}`
	)
	for _, c := range []struct {
		name, token string
		policy      []byte
		result      string
		// sid is the grant read below, the first of that Sid; key is the
		// claim whose row is read, with the result it must carry
		sid, key, row string
		admitted      bool
		words         string
	}{
		{"the account as policies write its key", reviewed, policyOf(partner), "admitted", "Partner", "aws:principalaccount", satisfies, true, "Every claim grant 1 names is satisfied: aws:principalaccount."},
		{"another account in capitals", `{"AWS:PRINCIPALACCOUNT":"444455556666"}`, policyOf(partner), "not admitted", "Partner", "aws:principalaccount", fails, false, "the token carries 444455556666; grant 1 admits only 111122223333"},
		{"a grant of another kind beside it", reviewed, policyOf(partner, anyGitHub), "admitted", "AnyGitHub", "", "", false, "Grant 2's principal presents tokens from GitHub through sts:AssumeRoleWithWebIdentity, and the token describes an AWS principal, which assumes a role through sts:AssumeRole."},
		{"a Deny of the account", reviewed, policyOf(anyAWS, refused), "refused", "NotPartner", "aws:principalaccount", satisfies, true, "Every claim grant 3 names is satisfied: aws:principalaccount."},
		{"the key twice, the values disagreeing", twice, policyOf(partner), "not proven", "Partner", "aws:principalaccount", notEvaluated, true, "the token carries aws:PrincipalAccount and AWS:principalaccount, which AWS reads for aws:principalaccount in any letter case; AWS does not say which of the two values it compares, so what AWS reads for aws:principalaccount is not known"},
		{"the key twice, under a Deny", twice, policyOf(anyAWS, refused), "not proven", "NotPartner", "aws:principalaccount", notEvaluated, false, "AWS does not say which of the two values it compares"},
		{"the key twice, the values agreeing", `{"aws:PrincipalAccount":"111122223333","AWS:principalaccount":"111122223333"}`, policyOf(partner), "admitted", "Partner", "aws:principalaccount", satisfies, true, "Every claim grant 1 names is satisfied: aws:principalaccount."},
		{"the key twice, each value refused", `{"aws:PrincipalAccount":"444455556666","AWS:principalaccount":"555566667777"}`, policyOf(partner), "not admitted", "Partner", "aws:principalaccount", fails, false, "the token carries 444455556666; grant 1 admits only 111122223333; the token's AWS:principalaccount, which AWS reads as aws:principalaccount, fails grant 1 too"},
		{"the key in another case before it", `{"AWS:principalaccount":"444455556666","aws:principalaccount":"111122223333"}`, policyOf(partner), "not proven", "Partner", "aws:principalaccount", notEvaluated, true, "the token carries aws:principalaccount and AWS:principalaccount, which AWS reads for aws:principalaccount in any letter case"},
		{"the key in another case before it, each value refused", `{"AWS:principalaccount":"444455556666","aws:principalaccount":"555566667777"}`, policyOf(partner), "not admitted", "Partner", "aws:principalaccount", fails, false, "the token carries 555566667777; grant 1 admits only 111122223333; the token's AWS:principalaccount, which AWS reads as aws:principalaccount, fails grant 1 too"},
		{"the key beyond ASCII before it in another case", `{"awſ:principalaccount":"444455556666","AWS:PrincipalAccount":"111122223333"}`, policyOf(partner), "not proven", "Partner", "aws:principalaccount", notEvaluated, true, "the token carries awſ:principalaccount, which AWS reads for aws:principalaccount only if a letter outside ASCII folds onto another"},
		{"the key under a letter beyond ASCII", `{"awſ:principalaccount":"111122223333"}`, policyOf(partner), "not proven", "Partner", "aws:principalaccount", notEvaluated, true, "the token carries awſ:principalaccount, which AWS reads for aws:principalaccount only if a letter outside ASCII folds onto another; AWS documents no folding for it"},
		{"a claim in capitals that matches", `{` + github + `,"aud":"sts.amazonaws.com","SUB":` + onMain + `}`, policyOf(main), "not proven", "DeployFromMain", "sub", notEvaluated, true, "the token carries SUB, which AWS reads for sub only if it reads a claim's name in other letter case; a token's claim names are case-sensitive, and AWS does not say whether it does, so what AWS reads for sub is not known"},
		{"a claim in capitals that does not", `{` + github + `,"aud":"sts.amazonaws.com","SUB":` + elsewhere + `}`, policyOf(main), "not admitted", "DeployFromMain", "sub", fails, false, "the token carries no sub; grant 1 requires repo:acme/infra:ref:refs/heads/main; the token's SUB, which AWS may read for sub, fails grant 1 too"},
		{"a claim beside its own name in another case", `{` + github + `,"aud":"sts.amazonaws.com","sub":` + onMain + `,"Sub":` + elsewhere + `}`, policyOf(main), "not proven", "DeployFromMain", "sub", notEvaluated, true, "the token carries Sub, which AWS reads for sub only if it reads a claim's name in other letter case"},
		{"a claim after its own name in another case", `{` + github + `,"aud":"sts.amazonaws.com","Sub":` + elsewhere + `,"sub":` + onMain + `}`, policyOf(main), "not proven", "DeployFromMain", "sub", notEvaluated, true, "the token carries Sub, which AWS reads for sub only if it reads a claim's name in other letter case"},
		{"the audience in capitals beside an empty azp", `{` + github + `,"azp":"","AUD":"sts.amazonaws.com","sub":` + onMain + `}`, policyOf(main), "not proven", "DeployFromMain", "aud", notEvaluated, true, "the token carries AUD, which AWS reads for aud only if it reads a claim's name in other letter case"},
		{"azp in capitals", `{` + github + `,"AZP":"sts.amazonaws.com","aud":"api://another","sub":` + onMain + `}`, policyOf(main), "not proven", "DeployFromMain", "aud", notEvaluated, true, "the token carries AZP, which AWS reads for aud only if it reads a claim's name in other letter case; a token's claim names are case-sensitive, and AWS does not say whether it does, so what AWS reads for aud is not known"},
		{"a list in capitals", `{` + cognito + `,"AMR":["authenticated","cognito-idp.us-east-1.amazonaws.com/us-east-1_abc"]}`, policyOf(pool), "not proven", "SignedIn", "amr", notEvaluated, true, "the token carries AMR, which AWS reads for amr only if it reads a claim's name in other letter case"},
		{"a list beside its own name in another case", `{` + cognito + `,"amr":["authenticated"],"Amr":["unauthenticated"]}`, policyOf(pool), "not proven", "SignedIn", "amr", notEvaluated, true, "the token carries Amr, which AWS reads for amr only if it reads a claim's name in other letter case"},
	} {
		e := explanationFor(t, c.policy, []byte(c.token))
		if e.Result != c.result {
			t.Errorf("%s: result %q, want %q: %s", c.name, e.Result, c.result, e.Sentence)
		}
		at := slices.IndexFunc(e.Grants, func(o Outcome) bool { return o.Sid == c.sid })
		if at < 0 {
			t.Errorf("%s: no grant %s", c.name, c.sid)
			continue
		}
		o := e.Grants[at]
		if o.Admitted != c.admitted || !strings.Contains(o.Sentence, c.words) {
			t.Errorf("%s: grant %d admitted %v, want %v; its sentence does not say %q:\n%s", c.name, o.Number, o.Admitted, c.admitted, c.words, o.Sentence)
		}
		if c.key == "" {
			continue
		}
		if results(o)[c.key] != c.row {
			t.Errorf("%s: %s is %q, want %q", c.name, c.key, results(o)[c.key], c.row)
		}
		// Every name the token carries the key under is read for the key,
		// and none is said to be a claim the grant does not name.
		for _, row := range o.Claims {
			if row.Result == notNamed || row.ReadFrom != "" && strings.EqualFold(row.ReadFrom, row.Claim) {
				t.Errorf("%s: grant %d has the row %+v", c.name, o.Number, row)
			}
		}
	}
}

// TestWhatATokenIsIsReadAsAWSMayReadIt: the kind of principal a token
// describes, and its issuer, are read from names AWS may read otherwise than
// the engine does. iss is a claim of the token's, whose name AWS may read in
// another case, as it may any claim's; aws:PrincipalAccount is a context
// key, which AWS reads in any ASCII case and under no documented folding of
// a letter outside ASCII. Where a reading AWS may take keeps the token out of
// a grant, or lets it in, and another does not, the iss row is not
// evaluated: an Allow may admit the token and a Deny may refuse it. Where
// every reading decides the grant alike, it stays decided.
func TestWhatATokenIsIsReadAsAWSMayReadIt(t *testing.T) {
	const (
		partner    = `{"Sid":"Partner","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"sts:AssumeRole"}`
		anyGitHub  = `{"Sid":"AnyGitHub","Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity"}`
		denyGitHub = `{"Sid":"DenyGitHub","Effect":"Deny","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity"}`
		denyAWS    = `{"Sid":"DenyAWS","Effect":"Deny","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}`
		main       = `{"Sid":"DeployFromMain","Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com","token.actions.githubusercontent.com:sub":"repo:acme/infra:ref:refs/heads/main"}}}`
		denyMain   = `{"Sid":"DenyGH","Effect":"Deny","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:sub":"repo:acme/infra:ref:refs/heads/main"}}}`
		github     = `"https://token.actions.githubusercontent.com"`
		claims     = `"aud":"sts.amazonaws.com","sub":"repo:acme/infra:ref:refs/heads/main"`
		otherCase  = "the token carries %s, which AWS reads for iss only if it reads a claim's name in other letter case; a token's claim names are case-sensitive, and AWS does not say whether it does, so what AWS reads for iss is not known"
		beyond     = "the token carries awſ:principalaccount, which AWS reads for aws:principalaccount only if a letter outside ASCII folds onto another; AWS documents no folding for it, so what AWS reads for aws:principalaccount is not known, nor whether the token describes an AWS principal"
	)
	for _, c := range []struct {
		name, token string
		policy      []byte
		result      string
		// sid and issuer pick the grant read below; iss is the result its
		// iss row carries, or empty for none
		sid, issuer, iss string
		admitted         bool
		words            string
	}{
		{"iss in another case, against a Deny of every AWS principal", `{"Iss":` + github + `,` + claims + `}`, policyOf(main, denyAWS), "not proven", "DenyAWS", "aws:sts", notEvaluated, false, fmt.Sprintf(otherCase, "Iss")},
		{"iss in another case, through the grant it names", `{"Iss":` + github + `,` + claims + `}`, policyOf(main, denyAWS), "not proven", "DeployFromMain", "", "", true, "Every claim grant 3 names is satisfied: aud and sub."},
		{"iss as written, against a Deny of every AWS principal", `{"iss":` + github + `,` + claims + `}`, policyOf(main, denyAWS), "admitted", "DenyAWS", "aws:sts", fails, false, "a token is presented through sts:AssumeRoleWithWebIdentity"},
		{"another issuer in another case", `{"Iss":"https://evil.example",` + claims + `}`, policyOf(main), "not proven", "DeployFromMain", "", notEvaluated, true, fmt.Sprintf(otherCase, "Iss")},
		{"another issuer as written", `{"iss":"https://evil.example",` + claims + `}`, policyOf(main), "not admitted", "DeployFromMain", "", fails, false, "the token was issued by https://evil.example"},
		{"another issuer in capitals beside the grant's", `{"iss":` + github + `,"ISS":"https://evil.example",` + claims + `}`, policyOf(main, denyMain), "not proven", "DenyGH", "", notEvaluated, false, fmt.Sprintf(otherCase, "ISS")},
		{"another issuer in capitals, through the Allow", `{"iss":` + github + `,"ISS":"https://evil.example",` + claims + `}`, policyOf(main, denyMain), "not proven", "DeployFromMain", "", notEvaluated, true, fmt.Sprintf(otherCase, "ISS")},
		{"the grant's issuer in capitals beside it", `{"iss":` + github + `,"ISS":` + github + `,` + claims + `}`, policyOf(main), "admitted", "DeployFromMain", "", satisfies, true, "Every claim grant 1 names is satisfied: aud and sub."},
		{"two other issuers", `{"iss":"https://evil.example","ISS":"https://another.example",` + claims + `}`, policyOf(main), "not admitted", "DeployFromMain", "", fails, false, "the token was issued by https://evil.example"},
		{"an account beyond ASCII, against a Deny of GitHub", `{"awſ:principalaccount":"111122223333"}`, policyOf(partner, denyGitHub), "not proven", "DenyGitHub", "", notEvaluated, false, beyond},
		{"an account beyond ASCII, through its own grant", `{"awſ:principalaccount":"111122223333"}`, policyOf(partner, denyGitHub), "not proven", "Partner", "", "", true, "the token carries awſ:principalaccount, which AWS reads for aws:principalaccount only if a letter outside ASCII folds onto another"},
		{"an account as written, against a Deny of GitHub", `{"aws:principalaccount":"111122223333"}`, policyOf(partner, denyGitHub), "admitted", "DenyGitHub", "", "", false, "the token describes an AWS principal"},
		{"another account beyond ASCII, through any GitHub token", `{"awſ:principalaccount":"444455556666"}`, policyOf(partner, anyGitHub), "not proven", "AnyGitHub", "", notEvaluated, true, beyond},
		{"another account as written, through any GitHub token", `{"aws:principalaccount":"444455556666"}`, policyOf(partner, anyGitHub), "not admitted", "AnyGitHub", "", "", false, "the token describes an AWS principal"},
	} {
		e := explanationFor(t, c.policy, []byte(c.token))
		if e.Result != c.result {
			t.Errorf("%s: result %q, want %q: %s", c.name, e.Result, c.result, e.Sentence)
		}
		at := slices.IndexFunc(e.Grants, func(o Outcome) bool { return o.Sid == c.sid && (c.issuer == "" || o.Issuer == c.issuer) })
		if at < 0 {
			t.Errorf("%s: no grant %s of %q", c.name, c.sid, c.issuer)
			continue
		}
		o := e.Grants[at]
		if o.Admitted != c.admitted || !strings.Contains(o.Sentence, c.words) {
			t.Errorf("%s: grant %d admitted %v, want %v; its sentence does not say %q:\n%s", c.name, o.Number, o.Admitted, c.admitted, c.words, o.Sentence)
		}
		if got := results(o)["iss"]; got != c.iss {
			t.Errorf("%s: grant %d's iss row is %q, want %q", c.name, o.Number, got, c.iss)
		}
		// A name that may be iss, where the iss row is open, is read for it,
		// and is no claim the grant does not name.
		for _, row := range o.Claims {
			if c.iss == notEvaluated && row.Result == notNamed && strings.EqualFold(row.Claim, "iss") {
				t.Errorf("%s: grant %d has the row %+v", c.name, o.Number, row)
			}
		}
	}
}

// TestAKeyNoTokenIsKnownToCarryIsNotDecided: AWS's Google tab writes the
// claim it reads google/organization_number from as
// google:organization_number, and Google's reference prints the number
// inside a google claim; no page says which of the two AWS reads, so the
// census records the key with AWS's spelling and no claim. A token is then
// neither admitted nor rejected on the key, the sentence names the spelling
// AWS's table writes, and the grant has no witness, which would have to
// carry the number in some claim.
func TestAKeyNoTokenIsKnownToCarryIsNotDecided(t *testing.T) {
	policy := []byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"accounts.google.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"accounts.google.com:aud":"my-client-id","accounts.google.com:google/organization_number":"123456"}}}]}`)
	for _, token := range []string{
		`{"iss":"https://accounts.google.com","aud":"my-client-id","sub":"1","google":{"organization_number":123456}}`,
		`{"iss":"https://accounts.google.com","aud":"my-client-id","sub":"1","google:organization_number":"123456"}`,
		`{"iss":"https://accounts.google.com","aud":"my-client-id","sub":"1"}`,
	} {
		e := explanationFor(t, policy, []byte(token))
		o := e.Grants[0]
		var row ClaimOutcome
		for _, c := range o.Claims {
			if c.Claim == "google/organization_number" {
				row = c
			}
		}
		want := `AWS reads google/organization_number from what its table writes as "google:organization_number", which names no claim a token is known to carry, so what this token carries for it is not known`
		if e.Result != notProvenResult || row.Result != notEvaluated || row.Why != want {
			t.Errorf("%s: result %q, row %+v; want not proven, and the row not evaluated because\n %s", token, e.Result, row, want)
		}
	}
	if a := answerFor(t, policy); a.Grants[0].Witness != "" {
		t.Errorf("the grant's witness carries the key in a claim no token is known to carry: %s", a.Grants[0].Witness)
	}
}

// TestAClaimThatIsNotAStringIsNotDecided: AWS documents string conditions
// as comparing a key to a string, and no rule for what one compares when the
// token's claim is a list, an object, a number or a boolean. Its own post on
// IAM roles for service accounts shows a trust policy with StringEquals on
// aud "sts.amazonaws.com" allowing a pod whose token carries
// "aud": [ "sts.amazonaws.com" ]
// (https://aws.amazon.com/blogs/containers/diving-into-iam-roles-for-service-accounts/),
// so reading the list as its JSON text and rejecting the token is a guess
// AWS's own example refutes. Such a claim is not evaluated: an Allow admits
// the token only as not proven, and a Deny may refuse it. The census records
// that a cluster's tokens may carry several audiences, so that example's
// condition on aud is itself not evaluated, whatever the token carries; the
// rule is held here on GitHub's aud, which the census records no such
// sentence for, and a token with aud as a string is admitted.
func TestAClaimThatIsNotAStringIsNotDecided(t *testing.T) {
	irsa := []byte(`{ "Version": "2012-10-17", "Statement": [ { "Effect": "Allow", "Principal": { "Federated": "arn:aws:iam::111122223333:oidc-provider/oidc.eks.us-east-2.amazonaws.com/id/xxxx" }, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": { "StringEquals": { "oidc.eks.us-east-2.amazonaws.com/id/xxxx:aud": "sts.amazonaws.com", "oidc.eks.us-east-2.amazonaws.com/id/xxxx:sub": "system:serviceaccount:default:my-sa" } } } ] }`)
	pod := func(aud string) []byte {
		return []byte(`{ "aud": ` + aud + `, "exp": "2022-02-19T16:43:55+00:00", "iat": "2022-02-18T16:43:55+00:00", "iss": "https://oidc.eks.us-east-2.amazonaws.com/id/xxxx", "kubernetes.io": { "namespace": "default", "pod": { "name": "eks-iam-test3", "uid": "6fd2f65f-4554-4317-9343-c8e5d28029c3" }, "serviceaccount": { "name": "my-sa", "uid": "2c935d89-3ff0-425d-85c2-8236a6d626aa" } }, "nbf": "2022-02-18T16:43:55+00:00", "sub": "system:serviceaccount:default:my-sa" }`)
	}
	const several = "may carry several values in the claim AWS reads the condition key"
	for _, aud := range []string{`"sts.amazonaws.com"`, `[ "sts.amazonaws.com" ]`, `["other"]`} {
		e := explanationFor(t, irsa, pod(aud))
		o := e.Grants[0]
		if e.Result != notProvenResult || !o.Admitted || o.Excludes != nil || results(o)["aud"] != notEvaluated || !strings.Contains(o.Sentence, several) {
			t.Errorf("a cluster's aud %s: result %q, outcome %s / %s; want not proven, aud not evaluated because a token %s", aud, e.Result, plain(o.Heading), o.Sentence, several)
		}
	}
	workflow := []byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com","token.actions.githubusercontent.com:sub":"repo:acme/infra:ref:refs/heads/main"}}}]}`)
	run := func(aud string) []byte {
		return []byte(`{"aud": ` + aud + `, "iss": "https://token.actions.githubusercontent.com", "sub": "repo:acme/infra:ref:refs/heads/main", "repository": "acme/infra"}`)
	}
	if e := explanationFor(t, workflow, run(`"sts.amazonaws.com"`)); e.Result != admittedResult {
		t.Errorf("aud as a string: result %q, want admitted: %s", e.Result, plain(e.Heading))
	}
	for aud, shape := range map[string]string{
		`[ "sts.amazonaws.com" ]`:        "a list",
		`["other", "sts.amazonaws.com"]`: "a list",
		`["other"]`:                      "a list",
		`{"sts.amazonaws.com": true}`:    "an object",
		`12`:                             "a number",
		`true`:                           "a boolean",
	} {
		e := explanationFor(t, workflow, run(aud))
		o := e.Grants[0]
		why := "the token carries aud as " + shape + ", not a string, and AWS documents no rule for what a string condition compares in such a claim, so what AWS reads for aud is not known"
		if e.Result != notProvenResult || !o.Admitted || o.Excludes != nil || results(o)["aud"] != notEvaluated || !strings.Contains(o.Sentence, "aud was not evaluated: "+why+". ") {
			t.Errorf("aud %s: result %q, outcome %s / %s; want not proven, aud not evaluated because\n %s", aud, e.Result, plain(o.Heading), o.Sentence, why)
		}
	}
	// A Deny on a claim the token carries as a list may refuse it: Cognito
	// documents amr as a list, and a guest's holds unauthenticated.
	deny := []byte(`{"Version":"2012-10-17","Statement":[
{"Sid":"PoolIdentities","Effect":"Allow","Principal":{"Federated":"cognito-identity.amazonaws.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"cognito-identity.amazonaws.com:aud":"us-east-1:12345678-1234-1234-1234-123456789012"}}},
{"Sid":"NoGuests","Effect":"Deny","Principal":{"Federated":"cognito-identity.amazonaws.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"cognito-identity.amazonaws.com:amr":"unauthenticated"}}}]}`)
	guest := []byte(`{"iss":"https://cognito-identity.amazonaws.com","aud":"us-east-1:12345678-1234-1234-1234-123456789012","sub":"us-east-1:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","amr":["unauthenticated"]}`)
	if e := explanationFor(t, deny, guest); e.Result != notProvenResult || plain(e.Heading) != "Not excluded, and not proven admitted: grant 1 admits it, and grant 2 may refuse it." {
		t.Errorf("a guest against a Deny on amr: result %q, heading %q", e.Result, plain(e.Heading))
	}
}

// TestADenyNotAppliedMayRefuse: a Deny the parser could not fully evaluate
// is not applied, which keeps what the policy admits an upper bound, and a
// token it may name is then not proven admitted: "An explicit deny in either
// of these policies overrides the allow."
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html).
// The guard that refuses every repository but the organisation's, written
// with StringNotLike, and a Deny of every principal on the web-identity
// action, both refuse the token AWS evaluates here; the explanation says the
// Deny was not applied and may refuse it. A Deny whose issuer the token's
// rules out refuses nothing, applied or not.
func TestADenyNotAppliedMayRefuse(t *testing.T) {
	const provider = `{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"}`
	policy := func(statements ...string) []byte {
		return []byte(`{"Version":"2012-10-17","Statement":[` + strings.Join(statements, ",") + `]}`)
	}
	anyRepo := `{"Sid":"AnyRepo","Effect":"Allow","Principal":` + provider + `,"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"},"StringLike":{"token.actions.githubusercontent.com:sub":"repo:*"}}}`
	main := `{"Sid":"DeployFromMain","Effect":"Allow","Principal":` + provider + `,"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com","token.actions.githubusercontent.com:sub":"repo:acme/infra:ref:refs/heads/main"}}}`
	token := func(sub string) []byte {
		return []byte(`{"iss":"https://token.actions.githubusercontent.com","aud":"sts.amazonaws.com","sub":"` + sub + `"}`)
	}
	for _, c := range []struct {
		name          string
		policy, token []byte
		deny          int
		heading       string
	}{
		{"a guard written with StringNotLike", policy(anyRepo, `{"Sid":"OnlyAcme","Effect":"Deny","Principal":`+provider+`,"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringNotLike":{"token.actions.githubusercontent.com:sub":"repo:acme/*"}}}`),
			token("repo:evil/x:ref:refs/heads/main"), 2, "Not excluded, and not proven admitted: grant 1 admits it, and grant 2 may refuse it."},
		{"a Deny of every principal", policy(main, `{"Sid":"DenyAllWebIdentity","Effect":"Deny","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}`),
			token("repo:acme/infra:ref:refs/heads/main"), 1, "Not excluded, and not proven admitted: grant 3 admits it, and grant 1 may refuse it."},
		{"a guard written with StringNotEquals", policy(main, `{"Sid":"OnlyMain","Effect":"Deny","Principal":`+provider+`,"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringNotEquals":{"token.actions.githubusercontent.com:sub":"repo:acme/infra:ref:refs/heads/main"}}}`),
			token("repo:acme/infra:ref:refs/heads/main"), 2, "Not excluded, and not proven admitted: grant 1 admits it, and grant 2 may refuse it."},
	} {
		e := explanationFor(t, c.policy, c.token)
		if e.Result != notProvenResult || plain(e.Heading) != c.heading {
			t.Errorf("%s: result %q, heading %q; want not proven, %q", c.name, e.Result, plain(e.Heading), c.heading)
		}
		o := e.Grants[c.deny-1]
		if o.Effect != "Deny" || o.Exact || plain(o.Heading) != "Not excluded, and not proven refused: grant "+strconv.Itoa(c.deny)+" could not be fully evaluated, so it is not applied." {
			t.Errorf("%s: grant %d is %s, exact %v, heading %q", c.name, c.deny, o.Effect, o.Exact, plain(o.Heading))
		}
		if !strings.Contains(strings.ToLower(e.Sentence), "grant "+strconv.Itoa(c.deny)+" may refuse it") {
			t.Errorf("%s: sentence %q", c.name, e.Sentence)
		}
	}
	// a token from another issuer is one the Deny does not name
	gitlab := []byte(`{"iss":"https://gitlab.com","sub":"project_path:acme/infra"}`)
	guard := policy(anyRepo, `{"Sid":"OnlyAcme","Effect":"Deny","Principal":`+provider+`,"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringNotLike":{"token.actions.githubusercontent.com:sub":"repo:acme/*"}}}`)
	if e := explanationFor(t, guard, gitlab); e.Result != notAdmittedResult || strings.Contains(e.Sentence, "may refuse") {
		t.Errorf("a token of another issuer: result %q, %q", e.Result, e.Sentence)
	}
}

// TestADenyRefusesForSureOnlyWhatItsNameCovers: a Deny of the token's own
// issuer refuses it for sure only where every Allow that admits the token, or
// may, names the provider as that Deny does or as another Deny that refuses
// what it admits. Beside an Allow of a provider that AWS may read as the
// token's and the Deny's as another, and beside an Allow of every principal
// where the Deny's own provider is not named plainly, the token is not
// proven refused. The answer says "may" of the Deny then, and "admits" of no
// Allow whose issuer may not be the token's. A policy that names its
// providers plainly is refused as it was, a Deny beside an Allow of every
// principal among them, whichever account its provider is of: the policy
// alone does not say which account the role is in.
func TestADenyRefusesForSureOnlyWhatItsNameCovers(t *testing.T) {
	const (
		host, dotted, idp = "token.actions.githubusercontent.com", "token.actions.githubusercontent.com.", "idp.example.com"
		here, there       = "arn:aws:iam::111122223333:oidc-provider/", "arn:aws:iam::444455556666:oidc-provider/"
		notProven         = "Not excluded, and not proven admitted: "
		subtracts         = ": a Deny subtracts from what the Allow statements admit."
	)
	of := func(effect, principal, condition string) string {
		if principal != `"*"` {
			principal = `{"Federated":"` + principal + `"}`
		}
		return `{"Effect":"` + effect + `","Principal":` + principal + `,"Action":"sts:AssumeRoleWithWebIdentity"` + condition + `}`
	}
	on := func(key string) string { return `,"Condition":{"StringEquals":{"` + key + `":"one"}}` }
	for _, c := range []struct{ name, statements, iss, result, heading, sentence string }{
		{"an Allow that may be of the token's issuer, beside one that is", of("Allow", here+dotted, "") + "," + of("Deny", here+host, "") + "," + of("Allow", here+host, ""), host,
			notProvenResult, notProven + "grant 1 admits it, and grant 3 may admit it, and grant 2 may refuse it.", "Grant 1 admits it; grant 2 may refuse it; grant 3 may admit it."},
		{"the same with a port", of("Allow", here+idp+":8443", "") + "," + of("Allow", here+idp, "") + "," + of("Deny", here+idp, ""), idp,
			notProvenResult, notProven + "grant 1 admits it, and grant 3 may admit it, and grant 2 may refuse it.", "Grant 1 admits it; grant 2 may refuse it; grant 3 may admit it."},
		{"the token's issuer not named plainly", of("Allow", here+host, "") + "," + of("Allow", here+dotted, "") + "," + of("Deny", here+dotted, ""), dotted,
			notProvenResult, notProven + "grant 2 admits it, and grant 1 may admit it, and grant 3 may refuse it.", "Grant 1 may admit it; grant 2 admits it; grant 3 may refuse it."},
		{"an effect that could not be read, on a name that may be the token's", of("Maybe", here+dotted, "") + "," + of("Deny", here+host, "") + "," + of("Allow", here+host, ""), host,
			notProvenResult, notProven + "grant 1 admits it, and grant 3's effect could not be read, and grant 2 may refuse it.", "Grant 1 admits it; grant 2 may refuse it; grant 3 matches it, with an effect that could not be read."},
		{"a Deny of the second name that covers part of it", of("Allow", here+dotted, "") + "," + of("Allow", here+host, "") + "," + of("Deny", here+host, "") + "," + of("Deny", here+dotted, on(dotted+":aud")), host,
			notProvenResult, notProven + "grant 1 admits it, and grant 3 may admit it, and grants 2 and 4 may refuse it.", "Grant 1 admits it; grant 2 may refuse it; grant 3 may admit it; grant 4 may refuse it."},
		{"a Deny of the second name that keeps the token on a claim", of("Allow", here+host, "") + "," + of("Allow", here+dotted, "") + "," + of("Deny", here+dotted, "") + "," + of("Deny", here+host, on(host+":aud")), dotted,
			notProvenResult, notProven + "grant 3 admits it, and grant 1 may admit it, and grant 4 may refuse it.", "Grant 1 may admit it; grant 2 does not refuse it; grant 3 admits it; grant 4 may refuse it."},
		{"a Deny of the second name that refuses nobody", of("Allow", here+host, "") + "," + of("Allow", here+dotted, "") + "," + of("Deny", here+dotted, "") + "," + of("Deny", here+host, `,"Condition":{"StringEquals":{"`+host+`:aud":"x"},"StringLike":{"`+host+`:aud":"y"}}`), dotted,
			notProvenResult, notProven + "grant 3 admits it, and grant 1 may admit it, and grant 4 may refuse it.", "Grant 1 may admit it; grant 2 does not refuse it; grant 3 admits it; grant 4 may refuse it."},
		{"every principal, a Deny not named plainly, and a Deny of another provider", of("Allow", `"*"`, "") + "," + of("Deny", here+idp+":8443", "") + "," + of("Deny", here+host, ""), idp + ":8443",
			notProvenResult, notProven + "grant 1 is an upper bound, and grants 3 and 4 may refuse it.", ""},
		{"every principal, and a Deny not named plainly", of("Allow", `"*"`, "") + "," + of("Deny", here+idp+":8443", ""), idp + ":8443",
			notProvenResult, notProven + "grant 1 is an upper bound, and grant 3 may refuse it.", ""},

		{"the Allow named as the Deny names it", of("Allow", here+host, "") + "," + of("Deny", here+host, ""), host,
			refusedResult, "Refused by grant 2, though grant 1 admits it.", "Grant 1 admits it; grant 2 refuses it" + subtracts},
		{"the same, not named plainly", of("Allow", here+dotted, "") + "," + of("Deny", here+dotted, ""), dotted,
			refusedResult, "Refused by grant 2, though grant 1 admits it.", "Grant 1 admits it; grant 2 refuses it" + subtracts},
		{"both names denied", of("Allow", here+dotted, "") + "," + of("Allow", here+host, "") + "," + of("Deny", here+host, "") + "," + of("Deny", here+dotted, ""), host,
			refusedResult, "Refused by grant 2, though grant 1 admits it and grant 3 may admit it.", "Grant 1 admits it; grant 2 refuses it; grant 3 may admit it; grant 4 may refuse it" + subtracts},
		{"both names denied, and an upper bound that may be of the token's issuer", of("Allow", here+dotted, on("aws:SourceIp")) + "," + of("Allow", here+host, "") + "," + of("Deny", here+host, "") + "," + of("Deny", here+dotted, ""), host,
			refusedResult, "Refused by grant 2, though grant 1 admits it and grant 3 may admit it.", ""},
		{"both names denied, and an effect that could not be read", of("Maybe", here+dotted, "") + "," + of("Allow", here+host, "") + "," + of("Deny", here+host, "") + "," + of("Deny", here+dotted, ""), host,
			refusedResult, "Refused by grant 2, though grant 1 admits it and grant 4 may admit it.", ""},
		{"an effect that could not be read, on the token's own issuer", of("Maybe", here+host, "") + "," + of("Allow", here+host, "") + "," + of("Deny", here+host, ""), host,
			refusedResult, "Refused by grant 2, though grants 1 and 3 admit it.", ""},
		{"an Allow that may be of the token's issuer, and keeps it out on a claim", of("Allow", here+host, on(host+":sub")) + "," + of("Allow", here+dotted, "") + "," + of("Deny", here+dotted, ""), dotted,
			refusedResult, "Refused by grant 3, though grant 2 admits it.", "Grant 1 rejects it on sub; grant 2 admits it; grant 3 refuses it" + subtracts},
		{"a Deny of the second name that may refuse it, and no Allow of that name", of("Allow", here+host, "") + "," + of("Deny", here+host, "") + "," + of("Deny", here+dotted, on(dotted+":aud")), host,
			refusedResult, "Refused by grant 2, though grant 1 admits it.", "Grant 1 admits it; grant 2 refuses it; grant 3 may refuse it" + subtracts},
		{"another provider's Allow, both named plainly", of("Allow", here+host, "") + "," + of("Allow", here+idp, "") + "," + of("Deny", here+host, ""), host,
			refusedResult, "Refused by grant 3, though grant 2 admits it.", "Grant 1 rejects it on iss; grant 2 admits it; grant 3 refuses it" + subtracts},
		{"every principal, and a Deny named plainly", of("Allow", `"*"`, "") + "," + of("Deny", here+host, ""), host,
			refusedResult, "Refused by grant 3, though grant 1 admits it.", ""},
		{"every principal, and a Deny with a slash at its end", of("Allow", `"*"`, "") + "," + of("Deny", here+"acme.eu.auth0.com/", ""), "acme.eu.auth0.com/",
			refusedResult, "Refused by grant 3, though grant 1 admits it.", ""},
		{"every principal, and a Deny in another account", of("Allow", `"*"`, "") + "," + of("Deny", there+host, ""), host,
			refusedResult, "Refused by grant 3, though grant 1 admits it.", ""},
	} {
		e := explanationFor(t, []byte(`{"Version":"2012-10-17","Statement":[`+c.statements+`]}`), []byte(`{"iss":"https://`+c.iss+`","aud":"x","sub":"repo:a/b:c"}`))
		if e.Result != c.result || plain(e.Heading) != c.heading || c.sentence != "" && e.Sentence != c.sentence {
			t.Errorf("%s:\n got %q, %q, %q\nwant %q, %q, %q", c.name, e.Result, plain(e.Heading), e.Sentence, c.result, c.heading, c.sentence)
		}
	}
	for _, c := range []struct{ name, statements, token, result string }{
		{"a Deny of the second name on a claim the token spells otherwise", of("Allow", here+host, "") + "," + of("Allow", here+dotted, "") + "," + of("Deny", here+dotted, "") + "," + of("Deny", here+host, on(host+":sub")),
			`{"iss":"https://` + dotted + `","aud":"x","Sub":"one"}`, notProvenResult},
		{"a token that names no issuer, and two providers named plainly, as it was", of("Allow", here+host, "") + "," + of("Deny", here+idp, ""),
			`{"aud":"x","sub":"repo:a/b:c"}`, refusedResult},
	} {
		if e := explanationFor(t, []byte(`{"Version":"2012-10-17","Statement":[`+c.statements+`]}`), []byte(c.token)); e.Result != c.result {
			t.Errorf("%s: %q, not %q", c.name, e.Result, c.result)
		}
	}
}

// TestADenyBesideEveryPrincipalNamesTheTokensIssuerAsWritten: AWS keeps "any
// trailing slash ... exactly as they appear in the provider URL"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html),
// so beside an Allow of every principal a Deny refuses a token for sure only
// where the provider it writes is the token's issuer, but for a scheme and
// the case of the host, or the token names no issuer. Beside an Allow of the Deny's own provider alone the
// token is refused whichever way the slash is: it gets in through that name or
// not at all.
func TestADenyBesideEveryPrincipalNamesTheTokensIssuerAsWritten(t *testing.T) {
	const every, idp = `"*"`, "idp.example.com"
	of := func(effect, principal string) string {
		if principal != every {
			principal = `{"Federated":"arn:aws:iam::111122223333:oidc-provider/` + principal + `"}`
		}
		return `{"Effect":"` + effect + `","Principal":` + principal + `,"Action":"sts:AssumeRoleWithWebIdentity"}`
	}
	for _, c := range []struct{ allow, deny, iss, result string }{
		{every, idp + "/", "https://" + idp, notProvenResult},
		{every, idp, "https://" + idp + "/", notProvenResult},
		{every, idp + "/", "https://" + idp + "/", refusedResult},
		{every, idp, "https://" + idp, refusedResult},
		{every, idp + "/a/", "https://" + idp + "/a", notProvenResult},
		{every, idp + "/a", "https://" + idp + "/a/", notProvenResult},
		{every, idp + "/a/", "https://" + idp + "/a/", refusedResult},
		{every, idp + "//", "https://" + idp, notProvenResult},
		{every, idp + "/", "https://" + idp + "//", notProvenResult},
		{every, idp + "/x://gitlab.com", "https://gitlab.com", notProvenResult},
		{every, "gitlab.com", "https://" + idp + "/x://gitlab.com", notProvenResult},
		{every, "IDP.example.com", "HTTPS://idp.Example.com", refusedResult},
		{every, "https://" + idp, idp, refusedResult},
		{every, idp, "http://" + idp, refusedResult},
		{every, idp, "ftp://" + idp, notProvenResult},
		{every, "s3://" + idp, "https://" + idp, notProvenResult},
		{every, idp, "", refusedResult},
		{every, idp + ":8443", "", notProvenResult},
		{idp, idp, "https://" + idp + "/", refusedResult},
		{idp + "/", idp + "/", "https://" + idp, refusedResult},
	} {
		token := `{"iss":"` + c.iss + `","aud":"x","sub":"y"}`
		if c.iss == "" {
			token = `{"aud":"x","sub":"y"}`
		}
		e := explanationFor(t, []byte(`{"Version":"2012-10-17","Statement":[`+of("Allow", c.allow)+","+of("Deny", c.deny)+`]}`), []byte(token))
		if e.Result != c.result {
			t.Errorf("Allow %s, Deny %s, a token of %s: %q, %q; want %q", c.allow, c.deny, c.iss, e.Result, plain(e.Heading), c.result)
		}
	}
	both := of("Allow", every) + "," + of("Deny", idp+"/") + "," + of("Deny", idp)
	if e := explanationFor(t, []byte(`{"Version":"2012-10-17","Statement":[`+both+`]}`), []byte(`{"iss":"https://`+idp+`","aud":"x","sub":"y"}`)); e.Result != refusedResult {
		t.Errorf("both names denied: %q, %q", e.Result, plain(e.Heading))
	}
}

// TestAPlainConditionOnAMultivaluedKeyDecidesNothing: AWS documents amr as
// multivalued, "meaning that you test it in a policy using condition set
// operators", and does not say what an operator without a set prefix does
// on it (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html).
// Cognito says that an authenticated user's amr holds authenticated and "any
// providers used during authentication"
// (https://docs.aws.amazon.com/cognito/latest/developerguide/iam-roles.html),
// and Microsoft that "The amr claim is an array that can contain multiple
// items". A role naming two values one user carries, under two operators
// without a set prefix, is not read as admitting nobody; no token is
// admitted or refused on such a condition; and a Deny so written is not
// applied, so it may refuse any token of its issuer.
func TestAPlainConditionOnAMultivaluedKeyDecidesNothing(t *testing.T) {
	const pool = "us-east-1:12345678-1234-1234-1234-123456789012"
	const tenant = "login.microsoftonline.com/ffffffff-eeee-dddd-cccc-bbbbbbbbbbb0/v2.0"
	facebook := []byte(`{"Version":"2012-10-17","Statement":[{"Sid":"PoolSignedInThroughFacebook","Effect":"Allow","Principal":{"Federated":"cognito-identity.amazonaws.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"cognito-identity.amazonaws.com:aud":"` + pool + `","cognito-identity.amazonaws.com:amr":"authenticated"},"StringLike":{"cognito-identity.amazonaws.com:amr":"graph.facebook.com"}}}]}`)
	entra := []byte(`{"Version":"2012-10-17","Statement":[{"Sid":"WorkforceWithMFA","Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/` + tenant + `"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"` + tenant + `:aud":"api://acme-aws","` + tenant + `:amr":"mfa"},"StringLike":{"` + tenant + `:amr":"pwd"}}}]}`)
	noGuests := []byte(`{"Version":"2012-10-17","Statement":[
{"Sid":"PoolIdentities","Effect":"Allow","Principal":{"Federated":"cognito-identity.amazonaws.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"cognito-identity.amazonaws.com:aud":"` + pool + `"}}},
{"Sid":"NoGuests","Effect":"Deny","Principal":{"Federated":"cognito-identity.amazonaws.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"cognito-identity.amazonaws.com:amr":"unauthenticated"}}}]}`)
	cognitoToken := func(amr string) []byte {
		return []byte(`{"iss":"https://cognito-identity.amazonaws.com","aud":"` + pool + `","sub":"us-east-1:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","amr":` + amr + `}`)
	}
	multivalued := func(key string) func(Note) bool {
		return func(n Note) bool {
			return n.Claim == "amr" && n.Construct == key && strings.Contains(n.Message, "as multivalued")
		}
	}
	for _, c := range []struct {
		name, key, headline, place string
		policy                     []byte
	}{
		{"a Facebook user's two values", "cognito-identity.amazonaws.com:amr", "Not ruled out: anyone.", "anyone", facebook},
		{"a password and a second factor", tenant + ":amr", "Not ruled out: anyone on login.microsoftonline.com.", "platform", entra},
	} {
		a := ringsOf(t, Admits(c.policy))
		if a.Headline == nil || a.Headline.Sentence != c.headline || len(a.Grants) != 1 || a.Grants[0].Empty || !slices.Equal(a.Grants[0].Placement, []string{c.place}) || a.Grants[0].PlacementState != "unknown" {
			t.Errorf("%s: headline %+v, grants %+v", c.name, a.Headline, a.Grants)
		}
		if g := answerFor(t, c.policy).Grants; len(g) != 1 || g[0].Exact || !slices.ContainsFunc(g[0].Notes, multivalued(c.key)) {
			t.Errorf("%s: %+v", c.name, g)
		}
	}
	// aud is satisfied, and amr is not compared, whatever it holds
	for _, amr := range []string{`["authenticated","graph.facebook.com"]`, `"authenticated"`} {
		if e := explanationFor(t, facebook, cognitoToken(amr)); e.Result != notProvenResult || e.Grants[0].Excludes != nil {
			t.Errorf("amr %s against the Facebook role: result %q, %q", amr, e.Result, plain(e.Heading))
		}
	}
	// A claim the token carries as a list is not compared, for a reason of
	// its own, so the tokens that carry amr as a string are the ones that
	// show the key's reading.
	if g := answerFor(t, noGuests).Grants; len(g) != 2 || g[1].Effect != "Deny" || g[1].Exact || !slices.ContainsFunc(g[1].Notes, multivalued("cognito-identity.amazonaws.com:amr")) {
		t.Errorf("a Deny on amr: %+v", g)
	}
	for _, amr := range []string{`["unauthenticated"]`, `"unauthenticated"`, `"authenticated"`} {
		e := explanationFor(t, noGuests, cognitoToken(amr))
		if e.Result != notProvenResult || plain(e.Heading) != "Not excluded, and not proven admitted: grant 1 admits it, and grant 2 may refuse it." {
			t.Errorf("amr %s against a Deny on amr: result %q, heading %q", amr, e.Result, plain(e.Heading))
		}
		if o := e.Grants[1]; o.Effect != "Deny" || o.Exact || plain(o.Heading) != "Not excluded, and not proven refused: grant 2 could not be fully evaluated, so it is not applied." {
			t.Errorf("amr %s: grant 2 is %s, exact %v, heading %q", amr, o.Effect, o.Exact, plain(o.Heading))
		}
	}
}

// TestAConditionOnAClaimOfSeveralValuesDecidesNothing: RFC 7519 says that in
// the general case aud is an array, and the census records, on each vendor's
// sentences, the issuers whose tokens may carry several audiences: a
// Kubernetes service account token "May be repeated to request a token valid
// for multiple audiences", AWS's GetWebIdentityToken takes up to ten, and a
// Bitbucket pipeline declares a list. AWS does not say how many values its
// aud and oaud keys hold, nor what an operator without a set prefix compares
// on a claim holding several. A role naming two audiences one token carries,
// under two such operators, on aud or on oaud, which AWS reads from aud, is
// not read as admitting nobody, and a token carrying both is not refused on
// them. Where no sentence says an issuer's tokens carry several audiences, as
// for GitHub's, a condition on aud is compared as before.
func TestAConditionOnAClaimOfSeveralValuesDecidesNothing(t *testing.T) {
	const cluster = "oidc.eks.us-east-2.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE"
	const outbound = "12345678-90ab-cdef-1234-567890abcdef.tokens.sts.global.api.aws"
	const workspace = "api.bitbucket.org/2.0/workspaces/acme/pipelines-config/identity/oidc"
	role := func(sid, provider, conditions string) []byte {
		return []byte(`{"Version":"2012-10-17","Statement":[{"Sid":"` + sid + `","Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/` + provider + `"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":` + conditions + `}]}`)
	}
	eks := role("PodWithTwoAudiences", cluster, `{"StringEquals":{"`+cluster+`:aud":"sts.amazonaws.com"},"StringLike":{"`+cluster+`:aud":"vault*"}}`)
	for _, c := range []struct {
		name, claim, key string
		policy           []byte
	}{
		{"a cluster's aud named twice", "aud", cluster + ":aud", eks},
		{"AWS's outbound aud named twice", "aud", outbound + ":aud", role("OutboundTokenForTwoAudiences", outbound, `{"StringEquals":{"`+outbound+`:aud":"https://api.example.com","`+outbound+`:sub":"arn:aws:iam::444455556666:role/Caller"},"StringLike":{"`+outbound+`:aud":"sts.amazonaws.com"}}`)},
		{"a pipeline's aud named twice", "aud", workspace + ":aud", role("PipelineWithTwoAudiences", workspace, `{"StringEquals":{"`+workspace+`:aud":"ari:cloud:bitbucket::workspace/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"},"StringLike":{"`+workspace+`:aud":"api://vault*"}}`)},
		{"a cluster's oaud named twice", "oaud", cluster + ":oaud", role("PodOaudTwice", cluster, `{"StringEquals":{"`+cluster+`:oaud":"sts.amazonaws.com"},"StringLike":{"`+cluster+`:oaud":"vault*"}}`)},
	} {
		a := ringsOf(t, Admits(c.policy))
		if a.Headline == nil || a.Headline.Sentence == "Nothing outside your company can assume this role." || len(a.Grants) != 1 || a.Grants[0].Empty || slices.Contains(a.Grants[0].Placement, "nobody") {
			t.Errorf("%s: headline %+v, grants %+v", c.name, a.Headline, a.Grants)
		}
		g := answerFor(t, c.policy).Grants
		if len(g) != 1 || g[0].Exact || g[0].Empty || !slices.ContainsFunc(g[0].Notes, func(n Note) bool {
			return n.Claim == c.claim && n.Construct == c.key && strings.Contains(n.Message, "may carry several values")
		}) {
			t.Errorf("%s: %+v", c.name, g)
		}
	}
	both := []byte(`{"aud":["sts.amazonaws.com","vault"],"iss":"https://` + cluster + `","sub":"system:serviceaccount:default:my-sa"}`)
	if e := explanationFor(t, eks, both); e.Result != notProvenResult || e.Grants[0].Excludes != nil {
		t.Errorf("a token carrying both audiences: result %q, %q, excludes %+v", e.Result, plain(e.Heading), e.Grants[0].Excludes)
	}
	github := []byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com","token.actions.githubusercontent.com:sub":"repo:acme/infra:ref:refs/heads/main"}}}]}`)
	if g := answerFor(t, github).Grants; len(g) != 1 || !g[0].Exact || g[0].Admits != `{aud="sts.amazonaws.com", sub="repo:acme/infra:ref:refs/heads/main"}` {
		t.Errorf("GitHub's aud, which no sentence says carries several values: %+v", g)
	}
}

// TestADenyNotAppliedNamesItsClaims: the parser keeps no term for a Deny it
// could not fully evaluate, and the token view still lists every claim that
// Deny's conditions name, each not evaluated, since no constraint of a Deny
// not applied is compared with the token, and each with the note that kept
// it from being read where the grant carries one. A claim the Deny does not
// name is not named by it; a row saying so of a claim its statement names
// would contradict the statement, and leave the reader with no word on why
// the Deny was not applied.
func TestADenyNotAppliedNamesItsClaims(t *testing.T) {
	const pool = "us-east-1:12345678-1234-1234-1234-123456789012"
	const cognito = `{"Federated":"cognito-identity.amazonaws.com"}`
	const github = `{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"}`
	allowPool := `{"Sid":"PoolIdentities","Effect":"Allow","Principal":` + cognito + `,"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"cognito-identity.amazonaws.com:aud":"` + pool + `"}}}`
	policy := func(statements ...string) []byte {
		return []byte(`{"Version":"2012-10-17","Statement":[` + strings.Join(statements, ",") + `]}`)
	}
	noGuests := policy(allowPool, `{"Sid":"NoGuests","Effect":"Deny","Principal":`+cognito+`,"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"cognito-identity.amazonaws.com:amr":"unauthenticated"}}}`)
	noGuestOfOne := policy(allowPool, `{"Sid":"NoGuestOfOne","Effect":"Deny","Principal":`+cognito+`,"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"cognito-identity.amazonaws.com:sub":"us-east-1:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","cognito-identity.amazonaws.com:amr":"unauthenticated"}}}`)
	onlyAcme := policy(`{"Sid":"AnyRepo","Effect":"Allow","Principal":`+github+`,"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":"repo:*"}}}`,
		`{"Sid":"OnlyAcme","Effect":"Deny","Principal":`+github+`,"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringNotLike":{"token.actions.githubusercontent.com:sub":"repo:acme/*"}}}`)
	everyone := policy(allowPool, `{"Sid":"DenyAllWebIdentity","Effect":"Deny","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}`)
	guest := []byte(`{"iss":"https://cognito-identity.amazonaws.com","aud":"` + pool + `","sub":"us-east-1:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","amr":"unauthenticated"}`)
	withoutAmr := []byte(`{"iss":"https://cognito-identity.amazonaws.com","aud":"` + pool + `","sub":"us-east-1:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}`)
	evil := []byte(`{"iss":"https://token.actions.githubusercontent.com","aud":"sts.amazonaws.com","sub":"repo:evil/x:ref:refs/heads/main"}`)
	// noteSaying is the number of the grant's caveat on claim whose sentence
	// holds text, or 0.
	noteSaying := func(notes []Note, claim, text string) int {
		for _, n := range notes {
			if n.Kind == "caveat" && n.Claim == claim && strings.Contains(n.Message, text) {
				return n.Number
			}
		}
		return 0
	}
	for _, c := range []struct {
		name          string
		policy, token []byte
		deny          int
		// named are the claims the Deny names, each with the claim its
		// note is filed under and a phrase of the note's sentence; an
		// empty phrase is the note that says the Deny was not applied.
		named    map[string][2]string
		notNamed []string
		reason   string
	}{
		{"a Deny on amr", noGuests, guest, 2,
			map[string][2]string{"amr": {"amr", "as multivalued"}}, []string{"aud", "sub"},
			"amr was not evaluated: StringEquals on amr has no set prefix, and AWS documents the condition key"},
		{"a Deny on amr, for a token without amr", noGuests, withoutAmr, 2,
			map[string][2]string{"amr": {"amr", "as multivalued"}}, []string{"aud", "sub"},
			"amr was not evaluated: StringEquals on amr has no set prefix"},
		{"a Deny on amr beside an exact sub", noGuestOfOne, guest, 2,
			map[string][2]string{"amr": {"amr", "as multivalued"}, "sub": {"", "could not be fully evaluated"}}, []string{"aud"},
			"amr was not evaluated: StringEquals on amr has no set prefix"},
		{"a guard written with StringNotLike", onlyAcme, evil, 2,
			map[string][2]string{"sub": {"sub", "does not model complements"}}, []string{"aud"},
			"sub was not evaluated: StringNotLike on sub admits every value but the ones listed"},
	} {
		e := explanationFor(t, c.policy, c.token)
		o := e.Grants[c.deny-1]
		if o.Effect != "Deny" || o.Exact || plain(o.Heading) != "Not excluded, and not proven refused: grant "+strconv.Itoa(c.deny)+" could not be fully evaluated, so it is not applied." {
			t.Errorf("%s: grant %d is %s, exact %v, heading %q", c.name, c.deny, o.Effect, o.Exact, plain(o.Heading))
			continue
		}
		g := answerFor(t, c.policy).Grants[c.deny-1]
		rows := map[string]ClaimOutcome{}
		for _, row := range o.Claims {
			rows[row.Claim] = row
		}
		for claim, note := range c.named {
			row, listed := rows[claim]
			want := noteSaying(g.Notes, note[0], note[1])
			switch {
			case !listed:
				t.Errorf("%s: no row for %s, which the Deny names: %+v", c.name, claim, o.Claims)
			case row.Result != notEvaluated || row.Constraint.Kind != kindUnknown || row.Mark != "unknown":
				t.Errorf("%s: %s is %q, %+v, marked %q; want not evaluated", c.name, claim, row.Result, row.Constraint, row.Mark)
			case want == 0 || row.Note != want:
				t.Errorf("%s: %s refers to note %d; want %d, the caveat on %q saying %q, of %+v", c.name, claim, row.Note, want, note[0], note[1], g.Notes)
			case len(row.Written) == 0:
				t.Errorf("%s: %s is written in the Deny's statement, and its row says nowhere", c.name, claim)
			}
		}
		for _, claim := range c.notNamed {
			if row := rows[claim]; row.Result != notNamed {
				t.Errorf("%s: %s, which the Deny does not name, is %q", c.name, claim, row.Result)
			}
		}
		if !strings.Contains(o.Sentence, c.reason) {
			t.Errorf("%s: the sentence does not say why the Deny was not applied:\n got %q\nwant it to hold %q", c.name, o.Sentence, c.reason)
		}
	}
	// A Deny that names no claim leaves every claim of the token not named.
	if o := explanationFor(t, everyone, guest).Grants[0]; o.Effect != "Deny" || slices.ContainsFunc(o.Claims, func(row ClaimOutcome) bool {
		return row.Claim != "iss" && row.Result != notNamed
	}) {
		t.Errorf("a Deny that names no claim: %s, %+v", o.Effect, o.Claims)
	}
}

func TestTheBeyondGrantSaysSoForTheToken(t *testing.T) {
	evil := `{"iss": "https://token.actions.githubusercontent.com", "aud": "sts.amazonaws.com", "sub": "repo:acme-evil/infra:ref:refs/heads/main"}`
	o := explanationFor(t, grantCase(t, "06-unconstrained"), []byte(evil)).Grants[0]
	want := "Every claim grant 1 names is satisfied: aud. No claim but aud is named, so any identity the issuer signs for passes."
	if !o.Admitted || o.Sentence != want {
		t.Errorf("outcome = admitted %v, %q", o.Admitted, o.Sentence)
	}
	if sub := o.Claims[2]; sub.Claim != "sub" || sub.Result != notNamed || sub.Mark != "beyond" {
		t.Errorf("sub row = %+v", sub)
	}
}

func TestATokenIsReadAsPayloadOrWhole(t *testing.T) {
	payload := `{"iss":"https://token.actions.githubusercontent.com","aud":"sts.amazonaws.com","sub":"repo:acme/infra:ref:refs/heads/main","repository_owner_id":"123456","iat":1700000000,"nested":{"a":[1, 2]},"flag":true}`
	segment := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	whole := segment(`{"alg":"RS256","kid":"x"}`) + "." + segment(payload) + ".c2ln"
	for _, text := range []string{payload, whole, "  " + whole + "\n"} {
		tok, err := readToken([]byte(text))
		if err != nil {
			t.Fatalf("%q: %v", text, err)
		}
		if tok.decoded != strings.Contains(text, ".c2ln") {
			t.Errorf("decoded = %v for %q", tok.decoded, text)
		}
		if !slices.Equal(tok.order, []string{"iss", "aud", "sub", "repository_owner_id", "iat", "nested", "flag"}) {
			t.Errorf("order = %v", tok.order)
		}
		if tok.values["iat"] != "1700000000" || tok.values["nested"] != `{"a":[1,2]}` || tok.values["flag"] != "true" {
			t.Errorf("values = %v", tok.values)
		}
	}
	e := explanationFor(t, grantCase(t, "03-whole-organisation"), []byte(whole))
	if !e.Token.Decoded || e.Token.Claims != 7 || !e.Grants[0].Admitted {
		t.Errorf("a whole token: %+v", e.Token)
	}
	for _, bad := range []string{"", "[1]", `"x"`, `{"a": 1} x`, "a.b.c", "not json"} {
		if e := explanationFor(t, grantCase(t, "03-whole-organisation"), []byte(bad)); e.Token.Error == "" || len(e.Grants) != 0 {
			t.Errorf("%q read as a token: %+v", bad, e)
		}
	}
	dup, err := readToken([]byte(`{"a": "1", "a": "2"}`))
	if err != nil || dup.values["a"] != "2" || len(dup.order) != 1 {
		t.Errorf("a claim written twice: %+v, %v", dup, err)
	}
}

func TestEmptyAndWidenedGrantsForTheToken(t *testing.T) {
	raw := []byte(`{"Version":"2012-10-17","Statement":[
	  {"Sid":"Nobody","Effect":"Allow","Principal":{"Federated":"token.actions.githubusercontent.com"},"Action":"sts:AssumeRole"},
	  {"Sid":"NotKnown","Effect":"Allow","Principal":{"Federated":"token.actions.githubusercontent.com"},"NotAction":"s3:*"}]}`)
	e := explanationFor(t, raw, []byte(`{"iss":"https://token.actions.githubusercontent.com","sub":"x"}`))
	if len(e.Grants) != 2 {
		t.Fatalf("%d outcomes", len(e.Grants))
	}
	for _, o := range e.Grants {
		switch o.Sid {
		case "Nobody":
			if o.Admitted || plain(o.Heading) != "Not admitted: grant "+string(rune('0'+o.Number))+" admits nobody." {
				t.Errorf("Nobody: %+v", o)
			}
		case "NotKnown":
			if !o.Admitted || o.Exact || !strings.HasPrefix(plain(o.Heading), "Not excluded, and not proven admitted: the set is an upper bound.") || !strings.Contains(o.Sentence, "NotAction grants every action but the ones listed") {
				t.Errorf("NotKnown: %+v", o)
			}
		}
	}
}

func TestDenyOutcomesUseTheDenyWords(t *testing.T) {
	raw := []byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":{"Federated":"token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:sub":"repo:a/b:ref:refs/heads/main"}}}]}`)
	yes := explanationFor(t, raw, []byte(`{"sub":"repo:a/b:ref:refs/heads/main"}`)).Grants[0]
	no := explanationFor(t, raw, []byte(`{"sub":"repo:a/c:ref:refs/heads/main"}`)).Grants[0]
	if plain(yes.Heading) != "Refused by grant 1." || plain(no.Heading) != "Not refused: one claim short of grant 1." {
		t.Errorf("headings = %q, %q", plain(yes.Heading), plain(no.Heading))
	}
	a := answerFor(t, raw)
	if !strings.HasPrefix(a.Grants[0].Sentence, "This role refuses any token from") || a.Grants[0].Caption != "A Deny subtracts from what the Allow statements admit; it admits nobody by itself." {
		t.Errorf("Deny sentence = %q, caption %q", a.Grants[0].Sentence, a.Grants[0].Caption)
	}
}

// TestClosestAgreesWithExcludes: the term the token view shows is chosen by
// the engine's own rule for Excludes, so the claim Excludes blames must be
// the first failing claim of that term, with the same constraint.
func TestClosestAgreesWithExcludes(t *testing.T) {
	values := []string{"a", "b", "c", ""}
	blamed := 0
	rapid.Check(t, func(t *rapid.T) {
		var terms []eval.Term
		for i := rapid.IntRange(0, 4).Draw(t, "terms"); i > 0; i-- {
			term := eval.Term{}
			for _, k := range []trust.ClaimKey{"aud", "sub", "x"} {
				switch rapid.IntRange(0, 3).Draw(t, "shape") {
				case 0:
					term[k] = eval.Exact(rapid.SampledFrom(values).Draw(t, "exact"))
				case 1:
					term[k] = eval.Glob(rapid.SampledFrom(values).Draw(t, "prefix") + "*")
				case 2:
					term[k] = eval.Unknown("why")
				}
			}
			terms = append(terms, term)
		}
		set := eval.NewAdmittedSet(terms...)
		token := map[trust.ClaimKey]string{}
		for _, k := range []trust.ClaimKey{"aud", "sub", "x"} {
			if rapid.Bool().Draw(t, "present") {
				token[k] = rapid.SampledFrom(values).Draw(t, "value")
			}
		}
		// every key read from the claim of its own name, and every claim
		// settled, as a token of an issuer whose keys each read their own
		// claim is read
		reads := map[trust.ClaimKey]keyRead{}
		for _, k := range []trust.ClaimKey{"aud", "sub", "x"} {
			value, present := token[k]
			reads[k] = keyRead{claim: string(k), value: value, present: present}
		}
		term, failed := closest(set, reads, false)
		if (len(failed) == 0 && len(set.Terms()) > 0) != set.Admits(token) {
			t.Fatalf("closest says failures %v on %s for %v; Admits says %v", failed, set, token, set.Admits(token))
		}
		claim, got, ok := set.Excludes(token)
		if !ok || claim == "" {
			return
		}
		blamed++
		if failed[0] != claim || term[claim].String() != got.String() {
			t.Fatalf("closest blames %v (%s) on %s for %v; Excludes blames %s (%s)", failed, term[failed[0]], set, token, claim, got)
		}
	})
	// the property is about rejections; a generator that stopped producing
	// them would pass vacuously
	if blamed < 20 {
		t.Fatalf("only %d rejections were generated", blamed)
	}
}

func TestTheAnswerMarshalsWithoutMaps(t *testing.T) {
	// A map in the answer would marshal in key order, but a witness or a
	// row order that depended on one would not be the engine's order.
	out := Admits(grantCase(t, "03-whole-organisation"))
	var generic map[string]any
	if err := json.Unmarshal(out, &generic); err != nil {
		t.Fatal(err)
	}
	witness := generic["grants"].([]any)[0].(map[string]any)["witness"].(string)
	if !strings.HasPrefix(witness, "{\n  \"iss\": ") || !strings.Contains(witness, "\"aud\": \"sts.amazonaws.com\",\n  \"sub\": ") {
		t.Errorf("the witness lists iss, aud, sub first: %q", witness)
	}
}

// A value the grant admits is data, and a renderer sets data in code
// coloured by what the engine knows of it: the token view's sentence must carry the
// same marks as the admits view's, or the two views show one value two ways.
func TestTheRejectionSentenceMarksWhatTheGrantAdmits(t *testing.T) {
	marked := func(spans []Span, text, mark string) bool {
		return slices.ContainsFunc(spans, func(s Span) bool { return s.Text == text && s.Mark == mark })
	}
	o := explanationFor(t, grantCase(t, "03-whole-organisation"), []byte(rejectedToken)).Grants[0]
	if !marked(o.Spans, "sts.amazonaws.com", "exact") {
		t.Errorf("the audience the grant admits is not marked exact: %+v", o.Spans)
	}
	if !marked(o.Spans, "https://github.com/acme", "code") {
		t.Errorf("the token's own value is not marked code: %+v", o.Spans)
	}
	evil := `{"iss": "https://token.actions.githubusercontent.com", "aud": "sts.amazonaws.com", "sub": "repo:acme-evil/infra:ref:refs/heads/main", "repository_owner_id": "123456"}`
	o = explanationFor(t, grantCase(t, "03-whole-organisation"), []byte(evil)).Grants[0]
	if !marked(o.Spans, "repo:acme/*", "exact") {
		t.Errorf("the pattern the grant admits is not marked exact: %+v", o.Spans)
	}
	union := []byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:sub":["repo:a/b:ref:refs/heads/main","repo:a/b:environment:prod"]}}}]}`)
	o = explanationFor(t, union, []byte(`{"sub":"repo:a/c"}`)).Grants[0]
	if !marked(o.Spans, "repo:a/b:environment:prod", "exact") || !marked(o.Spans, "repo:a/b:ref:refs/heads/main", "exact") {
		t.Errorf("the alternatives the grant admits are not marked exact: %+v", o.Spans)
	}
	if want := "Rejected on sub: the token carries repo:a/c; grant 1 admits only one of repo:a/b:environment:prod and repo:a/b:ref:refs/heads/main. "; !strings.HasPrefix(o.Sentence, want) {
		t.Errorf("sentence = %q", o.Sentence)
	}
	absent := explanationFor(t, grantCase(t, "03-whole-organisation"), []byte(`{"aud": "sts.amazonaws.com"}`)).Grants[0]
	if !marked(absent.Spans, "123456", "exact") {
		t.Errorf("the value a missing claim would need is not marked exact: %+v", absent.Spans)
	}
}

const allowAndDeny = `{"Version":"2012-10-17","Statement":[
  {"Sid":"AllowOrg","Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"},"StringLike":{"token.actions.githubusercontent.com:sub":"repo:acme/*"}}},
  {"Sid":"DenyForks","Effect":"Deny","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":"repo:acme/*:pull_request"}}}]}`

// netOf reads the policy's own answer for the token, above the grants,
// through the JSON: what a reader sees before any grant.
func netOf(t *testing.T, policy, token []byte) (heading, sentence string) {
	t.Helper()
	var generic map[string]any
	if err := json.Unmarshal(Explain(policy, token), &generic); err != nil {
		t.Fatal(err)
	}
	if spans, ok := generic["heading"].([]any); ok {
		for _, s := range spans {
			heading += s.(map[string]any)["text"].(string)
		}
	}
	sentence, _ = generic["sentence"].(string)
	return heading, sentence
}

// A policy admits a token when an Allow admits it and no Deny refuses it;
// the answer for the token is that, said once above the grants. Grants sort
// Allow before Deny, so a reader that took the first grant's heading would
// show a refused token as admitted.
func TestThePolicyAnswersForTheTokenAboveItsGrants(t *testing.T) {
	policy := []byte(allowAndDeny)
	fork := []byte(`{"iss":"https://token.actions.githubusercontent.com","aud":"sts.amazonaws.com","sub":"repo:acme/infra:pull_request"}`)
	heading, sentence := netOf(t, policy, fork)
	if heading != "Refused by grant 2, though grant 1 admits it." {
		t.Errorf("fork: heading %q", heading)
	}
	if sentence != "Grant 1 admits it; grant 2 refuses it: a Deny subtracts from what the Allow statements admit." {
		t.Errorf("fork: sentence %q", sentence)
	}
	branch := []byte(`{"iss":"https://token.actions.githubusercontent.com","aud":"sts.amazonaws.com","sub":"repo:acme/infra:ref:refs/heads/main"}`)
	heading, sentence = netOf(t, policy, branch)
	if heading != "Admitted by grant 1." || sentence != "Grant 1 admits it; grant 2 does not refuse it." {
		t.Errorf("branch: heading %q, sentence %q", heading, sentence)
	}
	stranger := []byte(`{"iss":"https://token.actions.githubusercontent.com","aud":"sts.amazonaws.com","sub":"repo:other/infra:pull_request"}`)
	heading, sentence = netOf(t, policy, stranger)
	if heading != "Not admitted by any grant." || sentence != "Grant 1 rejects it on sub; grant 2 does not refuse it." {
		t.Errorf("stranger: heading %q, sentence %q", heading, sentence)
	}
	// one grant: the policy's answer is the grant's own, so the answer says it once
	e := explanationFor(t, grantCase(t, "03-whole-organisation"), []byte(rejectedToken))
	heading, sentence = netOf(t, grantCase(t, "03-whole-organisation"), []byte(rejectedToken))
	if heading != plain(e.Grants[0].Heading) || sentence != e.Grants[0].Sentence {
		t.Errorf("one grant: heading %q, sentence %q", heading, sentence)
	}
	// an upper bound admits without proving, and an effect that could not be read decides nothing
	bound := []byte(`{"Version":"2012-10-17","Statement":[
	  {"Sid":"Bound","Effect":"Allow","Principal":{"Federated":"token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"ForAllValues:StringLike":{"token.actions.githubusercontent.com:sub":"repo:acme/*"}}},
	  {"Sid":"Unread","Effect":"Maybe","Principal":{"Federated":"token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"}}}]}`)
	heading, sentence = netOf(t, bound, branch)
	if heading != "Not excluded, and not proven admitted: grant 1 is an upper bound, and grant 2's effect could not be read." {
		t.Errorf("bound: heading %q", heading)
	}
	if sentence != "Grant 1 admits it as an upper bound; grant 2 matches it, with an effect that could not be read." {
		t.Errorf("bound: sentence %q", sentence)
	}
	// a policy with no grant holds no statement, and whether it admits the
	// token is not known, as its answer says of who can assume the role
	heading, sentence = netOf(t, []byte(`{"Version":"2012-10-17","Statement":[]}`), branch)
	if heading != "The document holds no statement, so whether this token is admitted is not known." || sentence != "" {
		t.Errorf("no grant: heading %q, sentence %q", heading, sentence)
	}
}

// The token reader recurses once per level, on a stack the WebAssembly
// build fixes at link time, so its depth is bounded the way a document's
// is: refused by the entry with the depth, the bound and the byte, never a
// trap that kills the engine.
func TestATokenNestedTooDeepIsRefused(t *testing.T) {
	deep := func(n int) string { return `{"a":` + strings.Repeat("[", n) + strings.Repeat("]", n) + `}` }
	policy := grantCase(t, "03-whole-organisation")
	if e := explanationFor(t, policy, []byte(deep(MaxTokenNesting-1))); e.Token.Error != "" || e.Token.Claims != 1 {
		t.Errorf("%d levels inside the claim, the bound itself: %+v", MaxTokenNesting, e.Token)
	}
	for _, n := range []int{500, 5000, 8000} {
		e := explanationFor(t, policy, []byte(deep(n)))
		want := "the token is nested " + strconv.Itoa(n+1) + " levels deep; the engine reads up to 500 levels, and level 501 opens at byte 504"
		if e.Token.Error != want || len(e.Grants) != 0 {
			t.Errorf("%d levels:\n got %q\nwant %q", n, e.Token.Error, want)
		}
	}
	// past the size bound the size is what is said: it is checked first
	if e := explanationFor(t, policy, []byte(deep(9990))); e.Token.Error != "the token is 19986 bytes; the engine reads up to 16384" {
		t.Errorf("9990 levels: %+v", e.Token)
	}
	objects := `{"a":` + strings.Repeat(`{"b":`, 500) + "1" + strings.Repeat("}", 500) + "}"
	if e := explanationFor(t, policy, []byte(objects)); e.Token.Error != "the token is nested 501 levels deep; the engine reads up to 500 levels, and level 501 opens at byte 2500" {
		t.Errorf("500 objects inside the claim: %+v", e.Token)
	}
	whole := "eyJhbGciOiJSUzI1NiJ9." + base64.RawURLEncoding.EncodeToString([]byte(deep(5000))) + ".c2ln"
	if e := explanationFor(t, policy, []byte(whole)); !strings.HasPrefix(e.Token.Error, "the token is nested 5001 levels deep;") {
		t.Errorf("a whole token nested 5000 deep: %+v", e.Token)
	}
	// a bracket inside a claim's string is text
	if e := explanationFor(t, policy, []byte(`{"sub":"`+strings.Repeat(`[{`, 600)+`"}`)); e.Token.Error != "" || e.Token.Claims != 1 {
		t.Errorf("brackets inside a string: %+v", e.Token)
	}
}

// resultRead is the policy's result for a token and the outcomes it rests
// on, read from the JSON the WebAssembly engine returns.
type resultRead struct {
	Error  string `json:"error"`
	Token  Token  `json:"token"`
	Result string `json:"result"`
	Grants []struct {
		Statement int    `json:"statement"`
		Issuer    string `json:"issuer"`
		Effect    string `json:"effect"`
		Exact     bool   `json:"exact"`
		Admitted  bool   `json:"admitted"`
		Claims    []struct {
			Result     string `json:"result"`
			Constraint struct {
				Kind string `json:"kind"`
			} `json:"constraint"`
		} `json:"claims"`
	} `json:"grants"`
}

// expectedResult is the policy's result by the rule the heading is written
// by, applied here to the outcomes alone: a Deny that matches refuses the
// token, unless an Allow matches it too whose issuer may be the token's or
// not, and no Deny that matches is of that issuer; otherwise an exact Allow that matches, and
// whose claims the token all settles, admits it, unless a Deny may refuse
// it, as one that was not applied may unless the token's issuer, or the
// actions of the face of "*" it is, rule it out; otherwise an Allow that
// matches as an upper bound or on a claim the token leaves unsettled, or a
// statement whose effect could not be read that matches, leaves it not
// proven; otherwise no grant admits it. The token leaves a claim unsettled
// where a claim the grant read exactly is not evaluated. A document with no
// grant holds no statement, and what it admits is not known.
func expectedResult(t *testing.T, r resultRead, policy []byte) string {
	t.Helper()
	if len(r.Grants) == 0 {
		return "not known"
	}
	d, err := aws.ParseTrustPolicy(policy)
	if err != nil {
		t.Fatalf("the policy the explanation read: %v", err)
	}
	var admitted, bounded, mayRefuse, refused, open bool
	denied := map[string]bool{}
	for _, g := range r.Grants {
		denied[g.Issuer] = denied[g.Issuer] || g.Effect == "Deny" && g.Admitted
	}
	for _, g := range r.Grants {
		unsettled, short, otherIssuer, mayBeIssuer := false, false, false, false
		for _, c := range g.Claims {
			short = short || c.Result == "fails"
			unsettled = unsettled || c.Result == "not evaluated" && c.Constraint.Kind != "unknown"
			otherIssuer = otherIssuer || c.Constraint.Kind == "issuer" && c.Result == "fails"
			mayBeIssuer = mayBeIssuer || c.Constraint.Kind == "issuer" && c.Result == "not evaluated"
		}
		// a face of "*" whose actions are sts:AssumeRole or
		// sts:AssumeRoleWithSAML names no web-identity token
		noToken := g.Issuer == "" && d.Statements[g.Statement].IssuerlessPopulation() != aws.EveryIssuer
		switch {
		case g.Effect == "Deny" && g.Admitted:
			refused = true
		case g.Effect == "Deny":
			mayRefuse = mayRefuse || !short && (unsettled || !g.Exact && !otherIssuer && !noToken)
		case !g.Admitted:
		case mayBeIssuer:
			bounded, open = true, open || !denied[g.Issuer]
		case g.Effect == "Allow" && g.Exact && !unsettled:
			admitted = true
		default:
			bounded = true
		}
	}
	switch {
	case refused && !open:
		return "refused"
	case admitted && !mayRefuse && !refused:
		return "admitted"
	case admitted || bounded:
		return "not proven"
	}
	return "not admitted"
}

// TestThePolicysResultIsCarried: the explanation carries the policy's
// result for the token as a value, so that a caller can lead with the claims
// that refused a token without reading the heading's words or deciding the
// result itself. It is set with one grant and with none as with several,
// it agrees with the rule the heading is written by, and an explanation
// that read no policy or no token carries none.
func TestThePolicysResultIsCarried(t *testing.T) {
	read := func(policy, token []byte) resultRead {
		t.Helper()
		var r resultRead
		if err := json.Unmarshal(Explain(policy, token), &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	branch := []byte(`{"iss":"https://token.actions.githubusercontent.com","aud":"sts.amazonaws.com","sub":"repo:acme/infra:ref:refs/heads/main"}`)
	// AWS reads aud from azp, and from aud when the token sets no azp;
	// whether an azp of null is no azp is not documented
	unsettled := []byte(`{"iss":"https://token.actions.githubusercontent.com","aud":"sts.amazonaws.com","azp":null,"sub":"repo:acme/infra:ref:refs/heads/main","repository_owner_id":"123456"}`)
	fork := []byte(`{"iss":"https://token.actions.githubusercontent.com","aud":"sts.amazonaws.com","sub":"repo:acme/infra:pull_request"}`)
	stranger := []byte(`{"iss":"https://token.actions.githubusercontent.com","aud":"sts.amazonaws.com","sub":"repo:other/infra:pull_request"}`)
	oneBound := []byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"ForAllValues:StringLike":{"token.actions.githubusercontent.com:sub":"repo:acme/*"}}}]}`)
	oneUnread := []byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Maybe","Principal":{"Federated":"token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity"}]}`)
	oneDeny := []byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":{"Federated":"token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity"}]}`)
	noGrant := []byte(`{"Version":"2012-10-17","Statement":[]}`)
	organisation := grantCase(t, "03-whole-organisation")
	for _, c := range []struct {
		name          string
		policy, token []byte
		want          string
	}{
		{"a Deny that matches, beside an Allow that admits", []byte(allowAndDeny), fork, "refused"},
		{"an Allow that admits, beside a Deny that does not match", []byte(allowAndDeny), branch, "admitted"},
		{"no grant matches", []byte(allowAndDeny), stranger, "not admitted"},
		{"an upper bound, and an effect not read", []byte(`{"Version":"2012-10-17","Statement":[
		  {"Sid":"Bound","Effect":"Allow","Principal":{"Federated":"token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"ForAllValues:StringLike":{"token.actions.githubusercontent.com:sub":"repo:acme/*"}}},
		  {"Sid":"Unread","Effect":"Maybe","Principal":{"Federated":"token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"}}}]}`), branch, "not proven"},
		{"one grant that admits", organisation, []byte(`{"iss":"https://token.actions.githubusercontent.com","aud":"sts.amazonaws.com","sub":"repo:acme/infra:ref:refs/heads/main","repository_owner_id":"123456"}`), "admitted"},
		{"one grant that rejects", organisation, []byte(rejectedToken), "not admitted"},
		{"one upper bound", oneBound, branch, "not proven"},
		{"one effect not read", oneUnread, branch, "not proven"},
		{"one Deny that matches", oneDeny, branch, "refused"},
		{"one Deny that does not match", oneDeny, []byte(`{"iss":"https://gitlab.com"}`), "not admitted"},
		{"no grant at all", noGrant, branch, "not known"},
		{"an Allow on a claim the token leaves unsettled", organisation, unsettled, "not proven"},
		{"an Allow that admits, beside a Deny that may refuse", []byte(`{"Version":"2012-10-17","Statement":[
		  {"Effect":"Allow","Principal":{"Federated":"token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":"repo:acme/*"}}},
		  {"Effect":"Deny","Principal":{"Federated":"token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"}}}]}`), unsettled, "not proven"},
	} {
		if got := read(c.policy, c.token); got.Result != c.want || expectedResult(t, got, c.policy) != c.want {
			t.Errorf("%s: result %q, by the outcomes %q; want %q", c.name, got.Result, expectedResult(t, got, c.policy), c.want)
		}
	}
	for name, r := range map[string]resultRead{
		"a policy not read": read([]byte("not a policy"), branch),
		"a token not read":  read(organisation, []byte("not a token")),
	} {
		if r.Result != "" {
			t.Errorf("%s carries the result %q", name, r.Result)
		}
	}
	// and over the corpus, with the two documents above whose Deny refuses a
	// token, each document explained for every token of the sweep: the
	// result is always one of the five and always the rule's. No Deny of the
	// corpus refuses a token of the sweep for certain: the one that did was
	// a service's, whose principal is presented no token.
	tokens := [][]byte{branch, fork, stranger, unsettled, []byte(rejectedToken), []byte(`{"iss":"https://gitlab.com","sub":"project_path:acme/infra"}`), []byte(`{}`)}
	docs := corpus(t)
	docs["allowAndDeny"], docs["oneDeny"] = []byte(allowAndDeny), oneDeny
	seen := map[string]int{}
	for path, doc := range docs {
		for _, token := range tokens {
			r := read(doc, token)
			if r.Error != "" || r.Token.Error != "" {
				continue
			}
			if want := expectedResult(t, r, doc); r.Result != want {
				t.Errorf("%s with %s: result %q, want %q", path, token, r.Result, want)
			}
			seen[r.Result]++
		}
	}
	for _, v := range []string{"refused", "admitted", "not proven", "not admitted"} {
		if seen[v] == 0 {
			t.Errorf("no explanation of the corpus is %q; that branch went unexamined", v)
		}
	}
	t.Logf("the corpus's results: %v", seen)
}

// TestATokenGitHubNeverMintsIsSatisfiedAndSaidSo: a token whose sub is
// the text a grant placed with nobody holds it to, a * in a repository's
// place, satisfies every claim the grant names, as AWS compares them, and
// the grant's words add, once, that no token GitHub mints has that sub,
// which is why the grant is in no ring; with one grant, so does the line
// over the token. A grant placed in a ring that admits the same token says
// no such thing, and nor does a grant placed with nobody that rejects it.
func TestATokenGitHubNeverMintsIsSatisfiedAndSaidSo(t *testing.T) {
	const claims = `{"iss":"https://token.actions.githubusercontent.com","aud":"sts.amazonaws.com","sub":"`
	for _, c := range []struct {
		name, sub string
		says      []int
	}{
		{"77-literal-star-for-the-repository", "repo:octo-org/*", []int{1}},
		{"80-literal-star-for-the-repository-in-every-form", "repo:octo-org/*:ref:refs/heads/main", []int{1}},
		{"80-literal-star-for-the-repository-in-every-form", "repo:octo-org@123456/*", []int{2}},
		// grant 3 admits it too, and is placed with octo-org for its other value
		{"80-literal-star-for-the-repository-in-every-form", "repo:octo-org/*", nil},
	} {
		doc, _ := ringsCase(t, c.name)
		e := explanationFor(t, doc, []byte(claims+c.sub+`"}`))
		if len(e.Grants) == 0 {
			t.Fatalf("%s, sub %s: no grant explained: %+v", c.name, c.sub, e)
		}
		for _, o := range e.Grants {
			none := " No token GitHub mints has this sub, so grant " + strconv.Itoa(o.Number) + " is in no ring."
			if !slices.Contains(c.says, o.Number) {
				if strings.Contains(o.Sentence, "No token GitHub mints") {
					t.Errorf("%s, sub %s: grant %d, placed %v and admitted %v, says %q", c.name, c.sub, o.Number, o.Placement, o.Admitted, o.Sentence)
				}
				continue
			}
			if !o.Admitted || !slices.Equal(o.Placement, []string{"nobody"}) || len(o.Claims) == 0 || slices.ContainsFunc(o.Claims, func(r ClaimOutcome) bool { return r.Result != "satisfies" }) {
				t.Errorf("%s, sub %s: grant %d is admitted %v, placed %v, with %+v", c.name, c.sub, o.Number, o.Admitted, o.Placement, o.Claims)
			}
			if !strings.HasSuffix(o.Sentence, none) || strings.Count(o.Sentence, "No token GitHub mints") != 1 {
				t.Errorf("%s, sub %s: grant %d says %q, not once that%s", c.name, c.sub, o.Number, o.Sentence, none)
			}
			if len(e.Grants) == 1 && e.Sentence != o.Sentence {
				t.Errorf("%s, sub %s: the line over the token says %q, its one grant %q", c.name, c.sub, e.Sentence, o.Sentence)
			}
		}
	}
}

// TestTheIssuerNoTokenIsMintedByIsTheCensuss: the census gives a
// repository's characters for GitHub Actions alone, and the words saying
// no token the issuer mints has a sub were read for GitHub's tokens alone.
// Every issuer the census holds at a URL, the enterprise path among them,
// is given here, as a later census might list them for it, a subject form
// whose owner a / ends and the characters of an owner's and a repository's
// name. Where the parser reads the issuer's sub, a grant holding it to a *
// in a repository's place is placed with nobody, and a token with that sub
// satisfies it; the words name the issuer as the census names its
// platform, as a ring's label does, and name GitHub for GitHub's issuers
// alone. An issuer whose sub the parser does not read leaves the grant
// unconstrained, which no tenancy narrows.
func TestTheIssuerNoTokenIsMintedByIsTheCensuss(t *testing.T) {
	letters := []ring.CharRange{{First: 'a', Last: 'z'}}
	given := &ring.Tenancy{
		SubjectForms:         []ring.SubjectForm{{Lead: "project:", Scope: ring.ScopeOwner, Parts: []ring.Part{{Kind: ring.KindName, Delimiter: "/"}}}},
		OwnerCharacters:      letters,
		RepositoryCharacters: letters,
	}
	named, unread := map[string]bool{}, 0
	for _, e := range tenancy.All() {
		if !strings.HasPrefix(e.Issuer, "https://") {
			continue
		}
		provider := strings.TrimPrefix(string(instanceOf(e)), "https://")
		r, err := readPolicy(policyOf(`{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/` + provider + `"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"` + provider + `:sub":"project:acme/*"}}}`))
		if err != nil || len(r.grants) != 1 || len(r.grants[0].Admits.Terms()) != 1 {
			t.Errorf("%s: the policy was read as %+v, %v", e.Name, r.grants, err)
			continue
		}
		g := r.grants[0]
		if _, read := g.Admits.Terms()[0]["sub"]; !read {
			unread++
			continue
		}
		facts, names := registry.Facts(g.Issuer)
		facts.Tenancy = given
		facts.PrincipalModelled = r.doc.Statements[r.statements[0]].ModelsPrincipalOf(g)
		placement := ring.Classify(g, facts, nil)
		if !placement.MintsNone {
			t.Errorf("%s: the grant is placed %+v, not with nobody for want of a token", g.Issuer, placement)
			continue
		}
		grant, err := r.grant(0, &placed{placement: placement})
		if err != nil {
			t.Fatal(err)
		}
		tok, err := readToken([]byte(`{"iss":"` + string(g.Issuer) + `","sub":"project:acme/*"}`))
		if err != nil {
			t.Fatal(err)
		}
		o := r.outcome(&grant, tok)
		name := platformName(g.Issuer, names)
		if want := " No token " + name + " mints has this sub, so grant 1 is in no ring."; !o.Admitted || !strings.HasSuffix(o.Sentence, want) {
			t.Errorf("%s: admitted %v, says %q, not that%s", g.Issuer, o.Admitted, o.Sentence, want)
		}
		if names.Platform != "GitHub" && strings.Contains(o.Sentence, "GitHub") {
			t.Errorf("%s, on %q: the words name GitHub: %q", g.Issuer, names.Platform, o.Sentence)
		}
		named[name] = true
	}
	for _, name := range []string{"GitHub", "Bitbucket", "HCP Terraform", "Amazon EKS", "Google"} {
		if !named[name] {
			t.Errorf("no issuer was named %q; named %v", name, slices.Sorted(maps.Keys(named)))
		}
	}
	if len(named) < 9 || unread == 0 {
		t.Fatalf("%d names, %d issuers unread; the test would examine too little", len(named), unread)
	}
}

// TestAListOnAClaimOfSeveralValuesIsReadUnderForAnyValue: AWS gives
// ForAnyValue:StringEquals and ForAnyValue:StringLike as "At least one
// condition key value in the request must match one of the values in your
// policy", and the census records a Cognito identity pool's tokens as
// carrying amr with several values. A token that carries amr as a list of
// strings is read as those values: one of them in the set meets the
// condition and none misses it, in an Allow and in a Deny. A list that is
// empty or holds anything but strings, a list on a claim the census does not
// record as holding several values, and a list under an operator without a
// set prefix stay not evaluated. The witness the admits view prints carries
// amr as a list of its one value, and explain recognises it as the grant's
// own.
func TestAListOnAClaimOfSeveralValuesIsReadUnderForAnyValue(t *testing.T) {
	const pool = "us-east-1:12345678-1234-1234-1234-123456789012"
	statement := func(sid, effect, conditions string) string {
		return `{"Sid":"` + sid + `","Effect":"` + effect + `","Principal":{"Federated":"cognito-identity.amazonaws.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{` + conditions + `}}`
	}
	policy := func(statements ...string) []byte {
		return []byte(`{"Version":"2012-10-17","Statement":[` + strings.Join(statements, ",") + `]}`)
	}
	onPool := `"StringEquals":{"cognito-identity.amazonaws.com:aud":"` + pool + `"}`
	guests := policy(statement("Guests", "Allow", onPool+`,"ForAnyValue:StringLike":{"cognito-identity.amazonaws.com:amr":"unauthenticated"}`))
	facebook := policy(statement("Facebook", "Allow", onPool+`,"ForAnyValue:StringLike":{"cognito-identity.amazonaws.com:amr":"graph.*"}`))
	noGuests := policy(statement("Pool", "Allow", onPool), statement("NoGuests", "Deny", `"ForAnyValue:StringEquals":{"cognito-identity.amazonaws.com:amr":"unauthenticated"}`))
	plainOperator := policy(statement("Plain", "Allow", onPool+`,"StringLike":{"cognito-identity.amazonaws.com:amr":"authenticated"}`))
	token := func(amr string) []byte {
		return []byte(`{"iss":"https://cognito-identity.amazonaws.com","aud":"` + pool + `","sub":"us-east-1:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","amr":` + amr + `}`)
	}
	notEvaluatedAsAList := func(name string, e Explanation, claim string) {
		t.Helper()
		o := e.Grants[0]
		why := "the token carries " + claim + " as a list, not a string, and AWS documents no rule for what a string condition compares in such a claim, so what AWS reads for " + claim + " is not known"
		if results(o)[claim] != notEvaluated || o.Excludes != nil || !strings.Contains(o.Sentence, why) {
			t.Errorf("%s: %s is %s, excludes %+v, sentence %q; want it not evaluated because %s", name, claim, results(o)[claim], o.Excludes, o.Sentence, why)
		}
	}
	for _, c := range []struct {
		name   string
		policy []byte
		amr    string
		result string
	}{
		{"a guest", guests, `["unauthenticated"]`, admittedResult},
		{"a guest written as a string", guests, `"unauthenticated"`, admittedResult},
		{"a Facebook user", facebook, `["authenticated","graph.facebook.com"]`, admittedResult},
		{"a Facebook user against a Deny on guests", noGuests, `["authenticated","graph.facebook.com"]`, admittedResult},
		{"a guest against a Deny on guests", noGuests, `["unauthenticated"]`, refusedResult},
		{"a list holding a guest's value against a Deny on guests", noGuests, `["authenticated","unauthenticated"]`, refusedResult},
	} {
		e := explanationFor(t, c.policy, token(c.amr))
		if e.Result != c.result {
			t.Errorf("%s, amr %s: result %q, %q; want %s", c.name, c.amr, e.Result, plain(e.Heading), c.result)
		}
		if o := e.Grants[len(e.Grants)-1]; results(o)["amr"] != satisfies && results(o)["amr"] != fails {
			t.Errorf("%s, amr %s: amr is %s; want it evaluated", c.name, c.amr, results(o)["amr"])
		}
	}
	for _, c := range []struct {
		policy   []byte
		amr      string
		admitted string
	}{
		{guests, `["authenticated","graph.facebook.com"]`, "unauthenticated"},
		{facebook, `["unauthenticated"]`, "graph.*"},
	} {
		e := explanationFor(t, c.policy, token(c.amr))
		o := e.Grants[0]
		why := "the token carries " + strings.ReplaceAll(c.amr, " ", "") + "; grant 1 requires one of its values to be "
		if e.Result != notAdmittedResult || o.Admitted || o.Excludes == nil || o.Excludes.Claim != "amr" || results(o)["amr"] != fails || !strings.Contains(o.Sentence, why) {
			t.Errorf("amr %s: result %q, excludes %+v, amr %s, sentence %q; want amr to fail because %s…", c.amr, e.Result, o.Excludes, results(o)["amr"], o.Sentence, why)
		}
	}
	notEvaluatedAsAList("an empty list", explanationFor(t, guests, token(`[]`)), "amr")
	notEvaluatedAsAList("a list of a string and a number", explanationFor(t, guests, token(`["unauthenticated",1]`)), "amr")
	notEvaluatedAsAList("a list of a sub", explanationFor(t, policy(statement("Identity", "Allow", `"StringEquals":{"cognito-identity.amazonaws.com:aud":"`+pool+`","cognito-identity.amazonaws.com:sub":"us-east-1:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"},"ForAnyValue:StringLike":{"cognito-identity.amazonaws.com:amr":"authenticated"}`)),
		[]byte(`{"iss":"https://cognito-identity.amazonaws.com","aud":"`+pool+`","sub":["us-east-1:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"],"amr":["authenticated"]}`)), "sub")
	github := []byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"},"ForAnyValue:StringEquals":{"token.actions.githubusercontent.com:amr":"pwd"}}}]}`)
	notEvaluatedAsAList("a list of amr from an issuer whose tokens carry one", explanationFor(t, github, []byte(`{"iss":"https://token.actions.githubusercontent.com","aud":"sts.amazonaws.com","sub":"repo:acme/infra:ref:refs/heads/main","amr":["pwd"]}`)), "amr")
	if o := explanationFor(t, plainOperator, token(`["authenticated"]`)).Grants[0]; results(o)["amr"] != notEvaluated || o.Excludes != nil {
		t.Errorf("a list under StringLike: amr is %s, excludes %+v; want it not evaluated", results(o)["amr"], o.Excludes)
	}
	g := answerFor(t, guests).Grants[0]
	if !strings.Contains(g.Witness, `"amr": ["unauthenticated"]`) {
		t.Errorf("the guests' witness is %s; want amr as a list of its one value", g.Witness)
	}
	if o := explanationFor(t, guests, []byte(g.Witness)).Grants[0]; !o.Admitted || !o.Witness {
		t.Errorf("explain does not admit the guests' own witness: admitted=%v witness=%v", o.Admitted, o.Witness)
	}
}

// TestATokenWithoutAClaimOfSeveralValuesIsWordedAsOneOfItsValues: a token
// that carries no amr fails a ForAnyValue condition on it, which AWS gives
// as "At least one condition key value in the request must match one of the
// values in your policy", adding "For no matching context key or if the key
// does not exist, the condition returns false". What the grant requires is
// worded as it is for a token carrying amr as a list: one of its values.
func TestATokenWithoutAClaimOfSeveralValuesIsWordedAsOneOfItsValues(t *testing.T) {
	const pool = "us-east-1:12345678-1234-1234-1234-123456789012"
	guests := []byte(`{"Version":"2012-10-17","Statement":[{"Sid":"Guests","Effect":"Allow","Principal":{"Federated":"cognito-identity.amazonaws.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"cognito-identity.amazonaws.com:aud":"` + pool + `"},"ForAnyValue:StringLike":{"cognito-identity.amazonaws.com:amr":"unauthenticated"}}}]}`)
	e := explanationFor(t, guests, []byte(`{"iss":"https://cognito-identity.amazonaws.com","aud":"`+pool+`","sub":"us-east-1:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}`))
	o := e.Grants[0]
	why := "the token carries no amr; grant 1 requires one of its values to be unauthenticated"
	if e.Result != notAdmittedResult || o.Excludes == nil || o.Excludes.Claim != "amr" || results(o)["amr"] != fails || !strings.Contains(o.Sentence, why) {
		t.Errorf("a token without amr: result %q, excludes %+v, amr %s, sentence %q; want amr to fail because %s", e.Result, o.Excludes, results(o)["amr"], o.Sentence, why)
	}
}

// TestAGrantOfAnotherKindSaysWhatItTrusts: a token an identity provider
// issued is presented through sts:AssumeRoleWithWebIdentity, and an AWS
// principal, which a payload naming no issuer describes in its own keys,
// assumes a role through sts:AssumeRole. Neither gets in through a grant of
// the other kind, and no claim is what keeps it out: the roll call and the
// grant's own words say what the grant trusts, from the one fact, and never
// a claim the caller cannot carry. A Deny of the other kind does not refuse
// it, nor may it, whatever that Deny's conditions leave unread, and a
// statement whose effect could not be read does not match it.
func TestAGrantOfAnotherKindSaysWhatItTrusts(t *testing.T) {
	const (
		ci     = `{"Sid":"CI","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:role/ci"},"Action":"sts:AssumeRole"}`
		github = `{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"}`
	)
	deploy := `{"Sid":"Deploy","Effect":"Allow","Principal":` + github + `,"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com","token.actions.githubusercontent.com:sub":"repo:acme/infra:ref:refs/heads/main"}}}`
	guard := `{"Sid":"OnlyAcme","Effect":"Deny","Principal":` + github + `,"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringNotLike":{"token.actions.githubusercontent.com:sub":"repo:acme/*"}}}`
	kinds := policyOf(
		`{"Effect":"Allow","Principal":`+github+`,"Action":"sts:AssumeRoleWithWebIdentity"}`,
		`{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}`,
		`{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:saml-provider/Okta"},"Action":"sts:AssumeRoleWithSAML","Condition":{"StringEquals":{"SAML:aud":"https://signin.aws.amazon.com/saml"}}}`,
		`{"Effect":"Allow","Principal":{"Federated":"cognito-identity.amazonaws.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"cognito-identity.amazonaws.com:aud":"us-east-1:12345678-1234-1234-1234-123456789012"}}}`)
	token := []byte(`{"iss":"https://token.actions.githubusercontent.com","aud":"sts.amazonaws.com","sub":"repo:acme/infra:ref:refs/heads/main"}`)
	role := []byte(`{"aws:principalaccount":"111122223333","aws:principalarn":"arn:aws:iam::111122223333:role/ci"}`)
	// the words of each grant the caller is of another kind than, by number
	type words struct{ heading, sentence string }
	for _, c := range []struct {
		name                      string
		policy, caller            []byte
		result, heading, sentence string
		other                     map[int]words
		excludesIss               bool
	}{
		{"a token against an AWS principal's grant", policyOf(ci, deploy), token, admittedResult, "Admitted by grant 2.", "Grant 1 trusts only AWS principals; grant 2 admits it.",
			map[int]words{1: {"Not admitted: grant 1 trusts only AWS principals.", "Grant 1's principal is an AWS principal, which assumes a role through sts:AssumeRole, and a token is presented through sts:AssumeRoleWithWebIdentity."}}, true},
		{"an AWS role against a GitHub provider's grant", policyOf(ci, deploy), role, admittedResult, "Admitted by grant 1.", "Grant 1 admits it; grant 2 trusts only tokens from GitHub.",
			map[int]words{2: {"Not admitted: grant 2 trusts only tokens from GitHub.", "Grant 2's principal presents tokens from GitHub through sts:AssumeRoleWithWebIdentity, and the token describes an AWS principal, which assumes a role through sts:AssumeRole."}}, false},
		{"an AWS role against a Deny of a GitHub provider it does not apply", policyOf(ci, guard), role, admittedResult, "Admitted by grant 1.", "Grant 1 admits it; grant 2 does not refuse it.",
			map[int]words{2: {"Not refused: grant 2 refuses only tokens from GitHub.", "Grant 2's principal presents tokens from GitHub through sts:AssumeRoleWithWebIdentity, and the token describes an AWS principal, which assumes a role through sts:AssumeRole."}}, false},
		{"a token against an AWS principal's statement whose effect could not be read", policyOf(strings.Replace(ci, `"Allow"`, `"Maybe"`, 1), deploy), token, admittedResult, "Admitted by grant 2.", "Grant 1 does not match it; grant 2 admits it.",
			map[int]words{1: {"Not matched: grant 1 names only AWS principals.", "Grant 1's principal is an AWS principal, which assumes a role through sts:AssumeRole, and a token is presented through sts:AssumeRoleWithWebIdentity."}}, true},
		{"an AWS role against grants of every other kind", kinds, role, notAdmittedResult, "Not admitted by any grant.", "Grant 1 trusts only the SAML provider Okta; grant 2 trusts only the service ec2.amazonaws.com; grant 3 trusts only tokens from cognito-identity.amazonaws.com; grant 4 trusts only tokens from GitHub.",
			map[int]words{
				1: {"Not admitted: grant 1 trusts only the SAML provider Okta.", "Grant 1's principal is the SAML provider Okta, whose sign-ins assume a role through sts:AssumeRoleWithSAML, and the token describes an AWS principal, which assumes a role through sts:AssumeRole."},
				2: {"Not admitted: grant 2 trusts only the service ec2.amazonaws.com.", "Grant 2's principal is the service ec2.amazonaws.com, which assumes a role through sts:AssumeRole, and the token describes an AWS principal, not a service."},
				3: {"Not admitted: grant 3 trusts only tokens from cognito-identity.amazonaws.com.", "Grant 3's principal presents tokens from cognito-identity.amazonaws.com through sts:AssumeRoleWithWebIdentity, and the token describes an AWS principal, which assumes a role through sts:AssumeRole."},
				4: {"Not admitted: grant 4 trusts only tokens from GitHub.", "Grant 4's principal presents tokens from GitHub through sts:AssumeRoleWithWebIdentity, and the token describes an AWS principal, which assumes a role through sts:AssumeRole."},
			}, false},
	} {
		e := explanationFor(t, c.policy, c.caller)
		if e.Result != c.result || plain(e.Heading) != c.heading || e.Sentence != c.sentence {
			t.Errorf("%s: result %q, heading %q, sentence %q; want %q, %q, %q", c.name, e.Result, plain(e.Heading), e.Sentence, c.result, c.heading, c.sentence)
		}
		for n, want := range c.other {
			o := e.Grants[n-1]
			if o.Admitted || plain(o.Heading) != want.heading || o.Sentence != want.sentence {
				t.Errorf("%s: grant %d admitted %v, heading %q, sentence %q; want %q, %q", c.name, n, o.Admitted, plain(o.Heading), o.Sentence, want.heading, want.sentence)
			}
			// the token carries iss, which the grant's issuer is not; an AWS
			// principal carries no claim the grant's term names
			if iss := o.Excludes != nil && o.Excludes.Claim == "iss" && o.Excludes.Constraint == o.Issuer; iss != c.excludesIss || !c.excludesIss && o.Excludes != nil {
				t.Errorf("%s: grant %d excludes %+v", c.name, n, o.Excludes)
			}
		}
	}
}

// marks is the text of the spans marked mark.
func marks(spans []Span, mark string) string {
	var out strings.Builder
	for _, s := range spans {
		if s.Mark == mark {
			out.WriteString(s.Text)
		}
	}
	return out.String()
}

// TestAGrantSaysOfADenyWhatTheHeadlineSays: beside an Allow of any provider, a
// Deny on a provider written otherwise than the token's issuer by a slash alone,
// or on one whose name AWS may read in another as well, may refuse the token. Its
// own paragraph, its row for iss and its value admitted say no more than the
// headline does. Two written alike, and plain or with a slash at the end, refuse.
func TestAGrantSaysOfADenyWhatTheHeadlineSays(t *testing.T) {
	const web = "sts:AssumeRoleWithWebIdentity"
	policy := func(statements ...[2]string) []byte {
		written := make([]map[string]any, 0, len(statements))
		for _, s := range statements {
			provider := s[1]
			if provider != "*" {
				provider = "arn:aws:iam::111122223333:oidc-provider/" + provider
			}
			written = append(written, map[string]any{"Effect": s[0], "Principal": map[string]any{"Federated": provider}, "Action": web})
		}
		doc, err := json.Marshal(map[string]any{"Version": "2012-10-17", "Statement": written})
		if err != nil {
			t.Fatal(err)
		}
		return doc
	}
	ask := func(issuer string, doc []byte) Explanation {
		return explanationFor(t, doc, []byte(`{"iss": "https://`+issuer+`", "aud": "x", "sub": "y"}`))
	}
	const (
		slash   = "Not excluded, and not proven refused: iss was not evaluated."
		another = "Not excluded, and not proven refused: the token may come through a provider of another name."
	)
	const (
		undocumented = "; whether AWS reads them as one is not documented"
		unsure       = "The other 2 claims are not named by it. iss was not evaluated: %s. Whether it excludes the token is not decided here."
		elsewhere    = "iss is grant 2's issuer, and the other 2 claims are not named by it. The provider grant 2 names is not written as a plain host and path; whether AWS reads another provider's name as the same one is not documented."
		refused      = "grant 2 names no claim, so every token from its issuer is refused."
	)
	for _, c := range []struct{ deny, issuer, heading, sentence, why, marked string }{
		{"idp.example.com/", "idp.example.com", slash, unsure, "the token was issued by https://idp.example.com; grant 2 names idp.example.com/, and the two differ by a slash at the end" + undocumented, ""},
		{"idp.example.com", "idp.example.com/", slash, unsure, "the token was issued by https://idp.example.com/; grant 2 names idp.example.com, and the two differ by a slash at the end" + undocumented, ""},
		{"IDP.example.com/a/", "idp.example.com/a", slash, unsure, "the token was issued by https://idp.example.com/a; grant 2 names IDP.example.com/a/, and the two differ by a slash at the end" + undocumented, ""},
		{"idp.example.com", "idp.example.com:8443", slash, unsure, "the token was issued by https://idp.example.com:8443; grant 2 admits tokens from idp.example.com, and the two are not written alike, one of them not as a plain host and path" + undocumented, ""},
		{"idp.example.com:8443", "idp.example.com:8443", another, elsewhere, "", "whether AWS reads another provider's name as the same one is not documented"},
		{"idp.example.com.", "idp.example.com.", another, elsewhere, "", "whether AWS reads another provider's name as the same one is not documented"},
		{"idp.example.com", "idp.example.com", "Refused by grant 2.", refused, "", ""},
		{"idp.example.com/", "idp.example.com/", "Refused by grant 2.", refused, "", ""},
		{"idp.example.com", "IDP.example.com", "Refused by grant 2.", refused, "", ""},
	} {
		e := ask(c.issuer, policy([2]string{"Allow", "*"}, [2]string{"Deny", c.deny}))
		o, sentence, result, mark, marked := e.Grants[1], c.sentence, satisfies, "", c.marked
		if c.why != "" {
			sentence, result, mark, marked = fmt.Sprintf(c.sentence, c.why), notEvaluated, "unknown", c.why
		}
		if refuses := c.heading == "Refused by grant 2."; plain(o.Heading) != c.heading || o.Admitted != refuses || (e.Result == refusedResult) != refuses {
			t.Errorf("a Deny on %s and a token of %s: %s\ngrant 2, admitted %t: %s\nwant %s", c.deny, c.issuer, plain(e.Heading), o.Admitted, plain(o.Heading), c.heading)
		}
		if o.Sentence != sentence || plain(o.Spans) != sentence || marks(o.Spans, "unknown") != marked {
			t.Errorf("a Deny on %s and a token of %s: %s\nin spans: %s\nmarked unknown: %s\nwant %s\nmarked %s", c.deny, c.issuer, o.Sentence, plain(o.Spans), marks(o.Spans, "unknown"), sentence, marked)
		}
		if row := o.Claims[0]; row.Claim != "iss" || row.Result != result || row.Mark != mark || row.Why != c.why {
			t.Errorf("a Deny on %s and a token of %s: iss %s, marked %q, %q; want %s, %q, %q", c.deny, c.issuer, row.Result, row.Mark, row.Why, result, mark, c.why)
		}
	}

	// An Allow says of itself what it did before a Deny stood beside it.
	const odd = "An Allow names a provider that is not written as a plain host and path; whether AWS reads that name as this issuer's is not documented."
	three := ask("idp.example.com", policy([2]string{"Allow", "idp.example.com"}, [2]string{"Allow", "idp.example.com:8443"}, [2]string{"Deny", "idp.example.com"}))
	for _, want := range []struct {
		admitted                  bool
		heading, sentence, marked string
	}{
		{true, "Admitted by grant 1.", "grant 1 names no claim, so every token from its issuer is admitted. No claim but aud is named, so any identity the issuer signs for passes.", ""},
		{false, another, "iss is grant 2's issuer, and the other 2 claims are not named by it. " + odd, "whether AWS reads that name as this issuer's is not documented"},
	} {
		i := 0
		if !want.admitted {
			i = 1
		}
		if o := three.Grants[i]; o.Admitted != want.admitted || plain(o.Heading) != want.heading || o.Sentence != want.sentence || plain(o.Spans) != want.sentence || marks(o.Spans, "unknown") != want.marked {
			t.Errorf("grant %d, admitted %t: %s %s\nin spans: %s\nmarked unknown: %s\nwant %+v", i+1, o.Admitted, plain(o.Heading), o.Sentence, plain(o.Spans), marks(o.Spans, "unknown"), want)
		}
	}

	// A list may hold one value for each of two conditions no single value meets.
	const aud, both = "token.actions.githubusercontent.com:aud", `{"StringEquals": {"%[1]s": "x"}, "StringLike": {"%[1]s": "z"}}`
	const listed = "the token carries aud as a list, not a string, and AWS documents no rule for what a string condition compares in such a claim, so what AWS reads for aud is not known"
	for _, c := range []struct{ allow, issuer, conditions, aud, deny, heading, sentence string }{
		{"token.actions.githubusercontent.com:443", "token.actions.githubusercontent.com:443", fmt.Sprintf(both, aud), `["x", "z"]`, " may refuse it", "Not excluded, and not proven refused: %s could not be fully evaluated, so it is not applied.", "aud was not evaluated: " + listed},
		{"token.actions.githubusercontent.com", "token.actions.githubusercontent.com", fmt.Sprintf(both, aud), `["x", "z"]`, " may refuse it", "Not excluded, and not proven refused: %s could not be fully evaluated, so it is not applied.", "aud was not evaluated: " + listed},
		{"token.actions.githubusercontent.com", "token.actions.githubusercontent.com", fmt.Sprintf(both, aud), `"x", "AUD": ["x", "z"]`, " may refuse it", "Not excluded, and not proven refused: %s could not be fully evaluated, so it is not applied.", "aud was not evaluated: " + strings.Replace(listed, "aud", "AUD", 1)},
		{"token.actions.githubusercontent.com", "token.actions.githubusercontent.com", fmt.Sprintf(both, aud), `"x"`, " does not refuse it", "Not refused: %s admits nobody.", "no token satisfies every condition it names"},
		{"token.actions.githubusercontent.com", "token.actions.githubusercontent.com", fmt.Sprintf(both, aud), `7`, " does not refuse it", "Not refused: %s admits nobody.", "no token satisfies every condition it names"},
		{"token.actions.githubusercontent.com", "token.actions.githubusercontent.com", strings.Replace(fmt.Sprintf(both, "token.actions.githubusercontent.com:sub"), `"x"`, `"x", "`+aud+`": "x"`, 1), `["x", "z"]`, " does not refuse it", "Not refused: %s admits nobody.", "no token satisfies every condition it names"},
	} {
		doc := `{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"}, "Action": "` + web + `"}, {"Effect": "Allow", "Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/` + c.allow + `"}, "Action": "` + web + `"}, {"Effect": "Deny", "Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"}, "Action": "` + web + `", "Condition": ` + c.conditions + `}]}`
		e := explanationFor(t, []byte(doc), []byte(`{"iss": "https://`+c.issuer+`", "aud": `+c.aud+`, "sub": "y"}`))
		o, may := e.Grants[slices.IndexFunc(e.Grants, func(o Outcome) bool { return o.Effect == "Deny" })], strings.Contains(c.deny, "may")
		n := "grant " + strconv.Itoa(o.Number)
		if !strings.Contains(e.Sentence, strings.TrimPrefix(n, "g")+c.deny) || (e.Result == admittedResult) == may || o.Admitted || plain(o.Heading) != fmt.Sprintf(c.heading, n) || !strings.Contains(o.Sentence, c.sentence) || plain(o.Spans) != o.Sentence {
			t.Errorf("%s, a token of %s with aud %s: %s %s\n%s: %s %s", c.conditions, c.issuer, c.aud, plain(e.Heading), e.Sentence, n, plain(o.Heading), o.Sentence)
		}
		rows := 0
		for _, row := range o.Claims {
			if row.Claim == "aud" {
				rows++
			}
		}
		if rows != 1 {
			t.Errorf("%s: aud has %d rows, want one", c.conditions, rows)
		}
	}

	// Google's aud is read from azp, or from aud where the token sets no azp.
	google := explanationFor(t, []byte(`{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Federated": "accounts.google.com"}, "Action": "`+web+`"}, {"Effect": "Deny", "Principal": {"Federated": "accounts.google.com"}, "Action": "`+web+`", "Condition": `+fmt.Sprintf(both, "accounts.google.com:aud")+`}]}`), []byte(`{"iss": "https://accounts.google.com", "azp": null, "aud": ["x", "z"], "sub": "y"}`))
	if google.Sentence != "Grant 1 admits it; grant 2 may refuse it." {
		t.Errorf("Google's aud as a list, beside an azp of null: %s", google.Sentence)
	}
	// An issuer that is empty is none a provider's name may be.
	if row := explanationFor(t, policy([2]string{"Allow", "idp.example.com"}), []byte(`{"iss": "", "aud": "x", "sub": "y"}`)).Grants[0].Claims[0]; row.Claim != "iss" || row.Result != fails {
		t.Errorf("an empty issuer: %s %s", row.Claim, row.Result)
	}

	names := []string{"idp.example.com", "idp.example.com/", "idp.example.com.", "idp.example.com:8443", "idp.example.com//", "IDP.example.com/a", "other.example.com"}
	for _, allow := range append([]string{"*"}, names...) {
		for _, deny := range names {
			for _, second := range names {
				doc := policy([2]string{"Allow", allow}, [2]string{"Deny", deny}, [2]string{"Deny", second})
				for _, issuer := range names {
					e := ask(issuer, doc)
					for _, o := range e.Grants {
						n, does, did := "rant "+strconv.Itoa(o.Number), "refuse", "Refused by "
						if o.Effect == "Allow" {
							does, did = "admit", "Admitted by "
						}
						sure, may := strings.Contains(e.Sentence, n+" "+does+"s it;") || strings.Contains(e.Sentence, n+" "+does+"s it.") || strings.Contains(e.Sentence, n+" "+does+"s it:"), strings.Contains(e.Sentence, n+" may "+does+" it") || strings.Contains(e.Sentence, n+" admits it as an upper bound")
						if said := strings.HasPrefix(plain(o.Heading), did); said != sure || o.Effect == "Deny" && o.Admitted != sure || may != strings.HasPrefix(plain(o.Heading), "Not excluded") {
							t.Fatalf("an Allow of %s, Denies on %s and %s, a token of %s: %s\ngrant %d, admitted %t: %s", allow, deny, second, issuer, e.Sentence, o.Number, o.Admitted, plain(o.Heading))
						}
					}
				}
			}
		}
	}
}

// TestWhyADenyOnlyMayRefuseIsTrue: every reason the answer gives for a Deny that
// only may refuse the token is true of the names it is given for, and a Deny whose
// own claim keeps the token out does not refuse it, in the headline as in its own
// paragraph.
func TestWhyADenyOnlyMayRefuseIsTrue(t *testing.T) {
	scheme := regexp.MustCompile(`(?i)^https?://`)
	name := func(written string) string {
		written = scheme.ReplaceAllString(written, "")
		host, _, _ := strings.Cut(written, "/")
		return strings.ToLower(host) + written[len(host):]
	}
	plainName := regexp.MustCompile(`^[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z][a-z0-9-]*(/[A-Za-z0-9._~-]*[A-Za-z0-9_~-])*/?$`)
	names := []string{"idp.example.com", "idp.example.com/", "IDP.example.com", "idp.example.com:8443", "idp.example.com.", "idp.example.com//", "gitlab.com", "token.actions.githubusercontent.com", "idp.example.com/a", "idp.example.com/a/"}
	issuers := []string{"", "https://idp.example.com", "https://idp.example.com/", "ftp://idp.example.com", "HTTP://IDP.example.com/", "idp.example.com", "https://idp.example.com:8443", "https://idp.example.com.", "https://idp.example.com//", "https://gitlab.com", "https://token.actions.githubusercontent.com//", "ftp://idp.example.com/a/"}
	statement := func(effect, provider, aud string) string {
		principal, condition := "*", ""
		if provider != "*" {
			principal = "arn:aws:iam::111122223333:oidc-provider/" + provider
			if aud != "" {
				key := strings.TrimSuffix(provider, "/") + ":aud"
				condition = `, "Condition": {"StringEquals": {"` + key + `": "` + aud + `"}, "StringLike": {"` + key + `": "` + strings.TrimPrefix(aud, "not ") + `"}}`
			}
		}
		return `{"Effect": "` + effect + `", "Principal": {"Federated": "` + principal + `"}, "Action": "sts:AssumeRoleWithWebIdentity"` + condition + `}`
	}
	const (
		slash  = "the two differ by a slash at the end"
		own    = " names is not written as a plain host and path"
		allow  = "An Allow names a provider that is not written as a plain host and path"
		short  = "Not refused: one claim short"
		nobody = "admits nobody"
	)
	said := map[string]int{}
	check := func(allows, denies []string, aud, issuer string) {
		var statements []string
		for _, a := range allows {
			statements = append(statements, statement("Allow", a, ""))
		}
		for _, d := range denies {
			statements = append(statements, statement("Deny", d, aud))
		}
		doc := `{"Version": "2012-10-17", "Statement": [` + strings.Join(statements, ", ") + `]}`
		token := `{"iss": "` + issuer + `", "aud": "x", "sub": "y"}`
		if issuer == "" {
			token = `{"aud": "x", "sub": "y"}`
		}
		e := explanationFor(t, []byte(doc), []byte(token))
		wild := slices.ContainsFunc(allows, func(a string) bool { return a != "*" && !plainName.MatchString(name(a)) })
		for _, o := range e.Grants {
			if o.Effect != "Deny" {
				continue
			}
			deny := denies[o.Statement-len(allows)]
			n, heading := "rant "+strconv.Itoa(o.Number), plain(o.Heading)
			roll := map[bool]string{true: "refuses it", false: "does not refuse it"}[strings.HasPrefix(heading, "Refused by")]
			if strings.HasPrefix(heading, "Not excluded") {
				roll = "may refuse it"
			}
			for words, holds := range map[string]bool{
				slash: name(deny)+"/" == name(issuer) || name(deny) == name(issuer)+"/",
				own:   !plainName.MatchString(name(deny)),
				allow: wild,
			} {
				if strings.Contains(o.Sentence, words) {
					said[words]++
					if !holds {
						t.Errorf("Allows of %q, a Deny on %s, a token of %q: %s", allows, deny, issuer, o.Sentence)
					}
				}
			}
			if !strings.Contains(e.Sentence, n+" "+roll) {
				t.Errorf("Allows of %q, Denies on %q with aud %q, a token of %q: %s\ngrant %d: %s", allows, denies, aud, issuer, e.Sentence, o.Number, heading)
			}
			for _, words := range []string{short, nobody} {
				if strings.Contains(heading, words) {
					said[words]++
				}
			}
		}
	}
	for i, issuer := range issuers {
		for _, a := range append([]string{"*"}, names...) {
			for _, b := range names {
				for _, aud := range []string{"", "x", "z", "not x"} { // the last holds for nobody
					check([]string{a}, []string{b}, aud, issuer)
				}
				for j := i % 3; j < len(names); j += 3 {
					check([]string{a}, []string{b, names[j]}, "", issuer)
					check([]string{a, names[j]}, []string{b}, "", issuer)
				}
			}
		}
	}
	for _, words := range []string{slash, own, allow, short, nobody} {
		if said[words] == 0 {
			t.Errorf("%q was never said", words)
		}
	}

	for _, c := range []struct{ policy, issuer, heading, sentence string }{
		{statement("Allow", "*", "") + "," + statement("Deny", "idp.example.com", ""), "ftp://idp.example.com", "Not excluded, and not proven refused: iss was not evaluated.", "grant 2 admits tokens from idp.example.com, and the two are not written alike, one of them not as a plain host and path"},
		{statement("Allow", "*", "") + "," + statement("Deny", "idp.example.com:8443", ""), "", "Not excluded, and not proven refused: the token may come through a provider of another name.", " The provider grant 2 names is not written as a plain host and path; whether AWS reads another provider's name as the same one is not documented."},
		{statement("Allow", "*", "") + "," + statement("Deny", "idp.example.com", "not x"), "https://idp.example.com", "Not excluded, and not proven refused: grant 2 could not be fully evaluated, so it is not applied.", "aud was not evaluated"},
		{statement("Allow", "idp.example.com", "") + "," + statement("Allow", "idp.example.com:8443", "") + "," + statement("Deny", "idp.example.com", ""), "https://idp.example.com", "Not excluded, and not proven refused: the token may come through a provider of another name.", " An Allow names a provider that is not written as a plain host and path; whether AWS reads that name as this issuer's is not documented."},
		{statement("Allow", "*", "") + "," + statement("Deny", "token.actions.githubusercontent.com", "z"), "https://token.actions.githubusercontent.com.", "Not refused: one claim short of grant 2.", "Rejected on aud"},
		{statement("Allow", "idp.example.com", "") + "," + strings.Replace(statement("Allow", "idp.example.com:8443", ""), "Allow", "Permit", 1) + "," + statement("Deny", "idp.example.com", ""), "https://idp.example.com", "Not excluded, and not proven refused: the token may come through a provider of another name.", " A statement whose effect could not be read names a provider that is not written as a plain host and path; "},
	} {
		e := explanationFor(t, []byte(`{"Version": "2012-10-17", "Statement": [`+c.policy+`]}`), []byte(strings.Replace(`{"iss": "`+c.issuer+`", "aud": "x", "sub": "y"}`, `"iss": "", `, "", 1)))
		o := e.Grants[slices.IndexFunc(e.Grants, func(o Outcome) bool { return o.Effect == "Deny" })]
		if plain(o.Heading) != c.heading || !strings.Contains(o.Sentence, c.sentence) {
			t.Errorf("%s, a token of %s: %s\ngrant %d: %s %s", c.policy, c.issuer, plain(e.Heading), o.Number, plain(o.Heading), o.Sentence)
		}
	}

	// Said of both, though the second alone is sure.
	e := explanationFor(t, []byte(`{"Version": "2012-10-17", "Statement": [`+statement("Allow", "*", "")+","+statement("Deny", "idp.example.com/", "")+","+statement("Deny", "idp.example.com", "")+`]}`), []byte(`{"iss": "https://idp.example.com", "aud": "x", "sub": "y"}`))
	if got := plain(e.Heading); got != "Refused by grants 2 and 3, though grant 1 admits it." {
		t.Errorf("two Denies, one of them a slash away from the token: %s", got)
	}
}

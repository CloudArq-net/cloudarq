package aws

import (
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// TestAssumeAction: an identity assumes a role through one action, which
// its issuer says: an AWS principal and a service through sts:AssumeRole,
// an OIDC provider's token through sts:AssumeRoleWithWebIdentity, a SAML
// provider's sign-in through sts:AssumeRoleWithSAML. The grant of no
// issuer, a face of "*" or a principal not read, may assume through any.
func TestAssumeAction(t *testing.T) {
	cases := []struct {
		issuer trust.IssuerRef
		want   string
		ok     bool
	}{
		{AWSPrincipalIssuer, "sts:AssumeRole", true},
		{ServiceIssuerPrefix + "ec2.amazonaws.com", "sts:AssumeRole", true},
		{githubIssuer, "sts:AssumeRoleWithWebIdentity", true},
		{"https://oidc.eks.us-east-1.amazonaws.com/id/ABC", "sts:AssumeRoleWithWebIdentity", true},
		{samlProvider, "sts:AssumeRoleWithSAML", true},
		{"", "", false},
	}
	for _, c := range cases {
		if got, ok := AssumeAction(c.issuer); got != c.want || ok != c.ok {
			t.Errorf("AssumeAction(%q) = %q, %v; want %q, %v", c.issuer, got, ok, c.want, c.ok)
		}
	}
}

// TestMayGrantOtherAssume: a statement may grant an identity an assume
// action that identities of its kind never call, which STS refuses and
// the answer rightly leaves out. Each case is one statement and the issuer
// asked about; every case answering true is a statement whose grant to
// that issuer a reader counting such requests would count wider than the
// answer.
func TestMayGrantOtherAssume(t *testing.T) {
	cases := []struct {
		name   string
		action string
		issuer trust.IssuerRef
		want   bool
	}{
		{"an account through its own action", `"Action": "sts:AssumeRole"`, AWSPrincipalIssuer, false},
		{"an account, with session tags", `"Action": ["sts:AssumeRole", "sts:TagSession"]`, AWSPrincipalIssuer, false},
		{"an account through every STS action", `"Action": "sts:*"`, AWSPrincipalIssuer, true},
		{"an account through a web identity", `"Action": "sts:AssumeRoleWithWebIdentity"`, AWSPrincipalIssuer, true},
		{"a service through SAML", `"Action": "sts:AssumeRoleWithSAML"`, ServiceIssuerPrefix + "ec2.amazonaws.com", true},
		{"a service through its own action", `"Action": "sts:assumerole"`, ServiceIssuerPrefix + "ec2.amazonaws.com", false},
		{"a token through its own action", `"Action": "sts:AssumeRoleWithWebIdentity"`, githubIssuer, false},
		{"a token through sts:AssumeRole", `"Action": "sts:AssumeRole"`, githubIssuer, true},
		{"a token through every action", `"Action": "*"`, githubIssuer, true},
		{"a token, every action but sts:AssumeRole", `"NotAction": "sts:AssumeRole"`, githubIssuer, true},
		{"a token, every action but the other two, which NotAction does not read", `"NotAction": ["sts:AssumeRole", "sts:AssumeRoleWithSAML"]`, githubIssuer, true},
		{"a SAML sign-in through its own action", `"Action": "sts:AssumeRoleWithSAML"`, samlProvider, false},
		{"a SAML sign-in through a web identity", `"Action": "sts:AssumeRoleWithWebIdentity"`, samlProvider, true},
		{"actions not read", `"Action": 5`, AWSPrincipalIssuer, true},
		{"an action a folding beyond ASCII may read as SAML's", `"Action": ["sts:AssumeRole", "sts:AssumeRoleWith` + longS + `AML"]`, AWSPrincipalIssuer, true},
		{"no issuer, whose face assumes through any", `"Action": "sts:*"`, "", false},
	}
	for _, c := range cases {
		d := mustParse(t, `{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": "111122223333"}, `+c.action+`}]}`)
		if got := d.Statements[0].MayGrantOtherAssume(c.issuer); got != c.want {
			t.Errorf("%s: MayGrantOtherAssume(%q) = %v, want %v", c.name, c.issuer, got, c.want)
		}
	}
}

// TestProviderName: AWS forms an OIDC provider's condition keys from its
// name as the Federated principal writes it, the part of an IAM provider
// ARN after oidc-provider/, slash and case as written, or a built-in
// provider's bare name. An ARN of anything else names no provider.
func TestProviderName(t *testing.T) {
	cases := []struct {
		text, want string
		ok         bool
	}{
		{"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com", "token.actions.githubusercontent.com", true},
		{"arn:aws:iam::123456789012:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/ABC/", "oidc.eks.us-east-1.amazonaws.com/id/ABC/", true},
		{"arn:aws-cn:iam::123456789012:oidc-provider/Example.com:8443", "Example.com:8443", true},
		{"cognito-identity.amazonaws.com", "cognito-identity.amazonaws.com", true},
		{samlProvider, "", false},
		{"arn:aws:sts::123456789012:oidc-provider/x", "", false},
		{"arn:aws:iam::123456789012:role/oidc-provider/x", "", false},
		{"arn:aws", "", false},
	}
	for _, c := range cases {
		if got, ok := ProviderName(c.text); got != c.want || ok != c.ok {
			t.Errorf("ProviderName(%q) = %q, %v; want %q, %v", c.text, got, ok, c.want, c.ok)
		}
	}
}

// TestProviderNameIsTheParsersOwn: the name ProviderName gives is the one
// the parser reads the principal's own keys by. A key spelled with it is
// read as the token's claim; one spelled with the issuer's registry key,
// which drops the trailing slash, is another provider's.
func TestProviderNameIsTheParsersOwn(t *testing.T) {
	const federated = "arn:aws:iam::123456789012:oidc-provider/acme.eu.auth0.com/"
	name, ok := ProviderName(federated)
	if !ok {
		t.Fatalf("ProviderName(%q) names no provider", federated)
	}
	d := mustParse(t, `{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Federated": "`+federated+`"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {"`+name+`:sub": "a", "acme.eu.auth0.com:aud": "b"}}}]}`)
	grants := d.Grants(trust.TargetRef{Kind: "role"}, LowercaseVocabulary("https://acme.eu.auth0.com"))
	if len(grants) != 1 {
		t.Fatalf("%d grants, want 1", len(grants))
	}
	terms := grants[0].Admits.Terms()
	if len(terms) != 1 {
		t.Fatalf("%d terms, want 1: %s", len(terms), grants[0].Admits)
	}
	if _, own := terms[0]["sub"]; !own {
		t.Errorf("the key spelled with ProviderName's name is not read as the claim sub: %s", grants[0].Admits)
	}
	if _, foreign := terms[0]["acme.eu.auth0.com:aud"]; !foreign {
		t.Errorf("the key spelled with the registry key is read as the provider's own: %s", grants[0].Admits)
	}
}

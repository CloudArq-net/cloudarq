package aws

import (
	"slices"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// toOrgID, toOrgPaths and toSource are conditions the tests write: the two
// keys no AWS service's request carries, and one that no other caller's does.
const (
	toOrgID    = `"StringEquals": {"aws:PrincipalOrgID": "o-a1b2c3d4e5"}`
	toOrgPaths = `"ForAnyValue:StringLike": {"aws:PrincipalOrgPaths": "o-a1b2c3d4e5/*"}`
	toSource   = `"StringEquals": {"aws:SourceAccount": "111122223333"}`
)

// allowing is an Allow of principal on action under the operator blocks.
func allowing(principal, action string, blocks ...string) string {
	return statement(`"Effect": "Allow", "Principal": ` + principal + `, "Action": ` + action + `, "Condition": {` + strings.Join(blocks, ", ") + `}`)
}

// ways are the issuers a policy's grants let someone in by, sorted, and ""
// among them for the identities whose issuer no statement names.
func ways(t *testing.T, policy string) []string {
	t.Helper()
	var out []string
	for _, g := range grantsOf(t, policy) {
		if g.Effect != trust.Deny && !g.Admits.IsEmpty() {
			out = append(out, string(g.Issuer))
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

const (
	noIssuer = ""
	ofAWS    = string(AWSPrincipalIssuer)
	ofLambda = ServiceIssuerPrefix + "lambda.amazonaws.com"
)

// TestAConditionOnTheOrganisationShutsOutEveryService: a condition that
// fails where its key is missing lets in no caller that never carries the
// key, and an AWS service never carries the Organization's. Every form that
// holds without the key leaves the services in.
func TestAConditionOnTheOrganisationShutsOutEveryService(t *testing.T) {
	const star, assume = `"*"`, `"sts:AssumeRole"`
	both, people := []string{noIssuer, ofAWS}, []string{ofAWS}
	for _, c := range []struct {
		name   string
		policy string
		want   []string
	}{
		{"StringEquals", allowing(star, assume, toOrgID), people},
		{"StringLike", allowing(star, assume, `"StringLike": {"aws:PrincipalOrgID": "o-a1b2c3d4e5"}`), people},
		{"IfExists", allowing(star, assume, `"StringEqualsIfExists": {"aws:PrincipalOrgID": "o-a1b2c3d4e5"}`), both},
		{"StringNotEquals", allowing(star, assume, `"StringNotEquals": {"aws:PrincipalOrgID": "o-a1b2c3d4e5"}`), both},
		{"ForAnyValue", allowing(star, assume, `"ForAnyValue:StringEquals": {"aws:PrincipalOrgID": "o-a1b2c3d4e5"}`), people},
		{"the paths", allowing(star, assume, toOrgPaths), people},
		{"ForAllValues", allowing(star, assume, `"ForAllValues:StringEquals": {"aws:PrincipalOrgID": "o-a1b2c3d4e5"}`), both},
		{"Null false", allowing(star, assume, `"Null": {"aws:PrincipalOrgID": "false"}`), people},
		{"Null false, a boolean", allowing(star, assume, `"Null": {"aws:PrincipalOrgID": false}`), people},
		{"Null true", allowing(star, assume, `"Null": {"aws:PrincipalOrgID": "true"}`), both},
		{"Null of both", allowing(star, assume, `"Null": {"aws:PrincipalOrgID": ["true", "false"]}`), both},
		{"other letter case", allowing(star, assume, `"StringEquals": {"AWS:principalorgid": "o-a1b2c3d4e5"}`), people},
		{"two operators", allowing(star, assume, toOrgID, `"StringNotEquals": {"aws:PrincipalOrgID": "o-zzzzzzzzzz"}`), people},
		{"beside one not read", allowing(star, assume, toOrgID, `"IpAddress": {"aws:SourceIp": "198.51.100.0/24"}`), people},
		{"SAML", allowing(star, `"sts:AssumeRoleWithSAML"`, toOrgID), []string{noIssuer}},
		{"web identity", allowing(star, `"sts:AssumeRoleWithWebIdentity"`, toOrgID), []string{noIssuer}},
		{"every action", allowing(star, `"sts:*"`, toOrgID), both},
		{"SAML beside", allowing(star, `["sts:AssumeRole", "sts:AssumeRoleWithSAML"]`, toOrgID), both},
		{"NotAction", statement(`"Effect": "Allow", "Principal": "*", "NotAction": "s3:GetObject", "Condition": {` + toOrgID + `}`), both},
		{"NotPrincipal", statement(`"Effect": "Allow", "NotPrincipal": {"AWS": "111122223333"}, "Action": "sts:AssumeRole", "Condition": {` + toOrgID + `}`), []string{noIssuer}},
		{"a list", allowing(`{"AWS": ["*", "arn:aws:iam::111122223333:role/x"]}`, assume, toOrgID), people},
		{"the AWS member", allowing(`{"AWS": "*"}`, assume, toOrgID), people},
		{"the account", allowing(star, assume, `"StringEquals": {"aws:PrincipalAccount": "111122223333"}`), both},
		{"the ARN", allowing(star, assume, `"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::111122223333:role/*"}`), both},
		{"ForAnyValue and IfExists", allowing(star, assume, `"ForAnyValue:StringLikeIfExists": {"aws:PrincipalOrgID": "o-*"}`), both},
		{"ForAnyValue, negated", allowing(star, assume, `"ForAnyValue:StringNotLike": {"aws:PrincipalOrgID": "o-*"}`), both},
		{"ForAllValues beside Null false", allowing(star, assume, `"ForAllValues:StringEquals": {"aws:PrincipalOrgID": "o-a1b2c3d4e5"}`, `"Null": {"aws:PrincipalOrgID": "false"}`), people},
		{"an operator AWS doesn't have", allowing(star, assume, `"stringequals": {"aws:PrincipalOrgID": "o-a1b2c3d4e5"}`), both},
		{"no value", allowing(star, assume, `"StringEquals": {"aws:PrincipalOrgID": []}`), both},
		{"a value that is no string", allowing(star, assume, `"StringEquals": {"aws:PrincipalOrgID": {}}`), both},
		{"a key written twice", allowing(star, assume, `"StringEquals": {"aws:PrincipalOrgID": "o-a1b2c3d4e5", "AWS:PrincipalOrgID": "o-a1b2c3d4e5"}`), both},
		{"a member not read", statement(`"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole", "Condition": {` + toOrgID + `}, "Because": "x"`), both},
	} {
		if got := ways(t, c.policy); !slices.Equal(got, c.want) {
			t.Errorf("%s: lets in by %q, want %q", c.name, got, c.want)
		}
	}
	// a Deny keeps out what it did: its own words, and the services it spares
	deny := `{"Effect": "Deny", "Principal": "*", "Action": "sts:AssumeRole", "Condition": {`
	for _, written := range []string{toOrgID, `"StringNotEquals": {"aws:PrincipalOrgID": "o-a1b2c3d4e5"}`} {
		policy := `{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"}, ` + deny + written + `}}]}`
		if got := ways(t, policy); !slices.Equal(got, both) {
			t.Errorf("beside a Deny with %s: lets in by %q, want %q", written, got, both)
		}
	}
}

// TestAServiceHeldToTheOrganisationIsNobody: the grant of a service the
// statement names stays, lets nobody in, and says why, in place of the note
// that the condition was not evaluated.
func TestAServiceHeldToTheOrganisationIsNobody(t *testing.T) {
	const why = `an AWS service's request never carries "aws:PrincipalOrgID", and the condition on it fails without it, so this statement lets nobody assume the role through this principal`
	g := oneGrant(t, allowing(`{"Service": "lambda.amazonaws.com"}`, `"sts:AssumeRole"`, toOrgID, `"IpAddress": {"aws:SourceIp": "198.51.100.0/24"}`))
	if string(g.Issuer) != ofLambda || !g.Admits.IsEmpty() || !g.Exact() {
		t.Fatalf("grant = %+v; want Lambda's, nobody, exactly", g)
	}
	if a, ok := findAnomaly(g, NeverMet, "aws:PrincipalOrgID"); !ok || a.Message != why || a.Source != "statement[0].Condition" {
		t.Errorf("note = %+v, %v; want %q", a, ok, why)
	}
	if a, ok := findAnomaly(g, trust.Unmodelled, "aws:PrincipalOrgID"); ok {
		t.Errorf("the condition that shuts the service out is also said not to be evaluated: %+v", a)
	}
	if _, ok := findAnomaly(g, trust.Unmodelled, "aws:SourceIp"); !ok {
		t.Error("the condition beside it that was not read is no longer said")
	}
	for name, block := range map[string]string{"the account": toSource, "IfExists": `"StringEqualsIfExists": {"aws:PrincipalOrgID": "o-a1b2c3d4e5"}`} {
		if got := ways(t, allowing(`{"Service": "lambda.amazonaws.com"}`, `"sts:AssumeRole"`, block)); !slices.Equal(got, []string{ofLambda}) {
			t.Errorf("%s: lets in by %q, want Lambda", name, got)
		}
	}
}

// TestAServiceHeldByAKeyItNeverSendsIsNobody: API Gateway sends neither
// aws:SourceAccount nor aws:SourceArn, so a condition that needs one lets it
// in nowhere, the account that wrote it included, and the grant says which.
// Every other service is let in, and so is API Gateway by a form that holds
// without the key.
func TestAServiceHeldByAKeyItNeverSendsIsNobody(t *testing.T) {
	const gateway, assume = `{"Service": "apigateway.amazonaws.com"}`, `"sts:AssumeRole"`
	for key, block := range map[string]string{
		"aws:SourceAccount": toSource,
		"aws:SourceArn":     `"ArnLike": {"aws:SourceArn": "arn:aws:execute-api:eu-west-1:111122223333:*"}`,
		"AWS:SourceAccount": `"StringEquals": {"AWS:SourceAccount": "111122223333"}`,
	} {
		g := oneGrant(t, allowing(gateway, assume, block))
		want := `apigateway.amazonaws.com's request never carries "` + key + `", and the condition on it fails without it, so this statement lets nobody assume the role through this principal`
		if a, ok := findAnomaly(g, NeverMet, key); !g.Admits.IsEmpty() || !g.Exact() || !ok || a.Message != want {
			t.Errorf("%s: grant = %+v; want nobody, exactly, and %q", key, g, want)
		}
		if got, stands := ways(t, allowing(`{"Service": ["apigateway.amazonaws.com", "lambda.amazonaws.com"]}`, assume, block)), []string{ofLambda}; !slices.Equal(got, stands) {
			t.Errorf("%s, beside Lambda: lets in by %q, want %q", key, got, stands)
		}
	}
	for name, block := range map[string]string{
		"IfExists":                  `"StringEqualsIfExists": {"aws:SourceAccount": "111122223333"}`,
		"negated":                   `"StringNotEquals": {"aws:SourceAccount": "111122223333"}`,
		"the source's Organization": `"StringEquals": {"aws:SourceOrgID": "o-a1b2c3d4e5"}`,
	} {
		if got := ways(t, allowing(gateway, assume, block)); !slices.Equal(got, []string{ServiceIssuerPrefix + "apigateway.amazonaws.com"}) {
			t.Errorf("%s: lets in by %q, want API Gateway", name, got)
		}
	}
	// of the two that shut it out the first is said, and it's the Organization's
	g := oneGrant(t, allowing(gateway, assume, `"StringEquals": {"aws:SourceAccount": "111122223333", "aws:PrincipalOrgID": "o-a1b2c3d4e5"}`))
	if a, ok := findAnomaly(g, NeverMet, "aws:PrincipalOrgID"); !ok || !strings.HasPrefix(a.Message, "an AWS service's request never carries ") {
		t.Errorf("held by both: note = %+v, %v; want the Organization's", a, ok)
	}
}

// TestAConditionOnTheOrganisationAndOneOnlyAServiceMeetsAdmitNobody: no
// request carries both keys, so the statement lets nobody in and says why.
// One of the two that holds without its key, or the two in statements of
// their own, leaves everyone they let in.
func TestAConditionOnTheOrganisationAndOneOnlyAServiceMeetsAdmitNobody(t *testing.T) {
	const star, assume = `"*"`, `"sts:AssumeRole"`
	for key, block := range map[string]string{
		"aws:SourceAccount":         `"StringEquals": {"aws:PrincipalOrgID": "o-a1b2c3d4e5", "aws:SourceAccount": "111122223333"}`,
		"aws:SourceArn":             toOrgID + `, "ArnLike": {"aws:SourceArn": "arn:aws:s3:::x"}`,
		"aws:SourceOrgID":           toOrgID + `, "StringLike": {"aws:SourceOrgID": "o-a1b2c3d4e5"}`,
		"aws:SourceOrgPaths":        toOrgID + `, "ForAnyValue:StringLike": {"aws:SourceOrgPaths": "o-a1b2c3d4e5/*"}`,
		"aws:PrincipalIsAWSService": toOrgID + `, "Bool": {"aws:PrincipalIsAWSService": "true"}`,
	} {
		gs := grantsOf(t, allowing(star, assume, block))
		if len(gs) != 1 || gs[0].Issuer != AWSPrincipalIssuer || !gs[0].Admits.IsEmpty() || !gs[0].Exact() {
			t.Errorf("%s: grants = %+v; want the AWS principals' alone, nobody, exactly", key, gs)
			continue
		}
		want := `no request meets both the condition on "aws:PrincipalOrgID", a key an AWS service's request never carries, and the one on "` + key + `", which only an AWS service's request meets, so this statement lets nobody assume the role through this principal`
		if a, ok := findAnomaly(gs[0], NeverMet, key); !ok || a.Message != want {
			t.Errorf("%s: note = %+v, %v; want %q", key, a, ok, want)
		}
		if a, ok := findAnomaly(gs[0], trust.Unmodelled, key); ok {
			t.Errorf("%s: the condition that shuts everybody out is also said not to be evaluated: %+v", key, a)
		}
	}
	people := []string{ofAWS}
	for name, block := range map[string]string{
		"IfExists":                      `"StringEqualsIfExists": {"aws:SourceAccount": "111122223333"}`,
		"negated":                       `"StringNotEquals": {"aws:SourceArn": "arn:aws:s3:::x"}`,
		"not a service":                 `"Bool": {"aws:PrincipalIsAWSService": "false"}`,
		"a service, where it's said":    `"BoolIfExists": {"aws:PrincipalIsAWSService": "true"}`,
		"a service or not":              `"Bool": {"aws:PrincipalIsAWSService": ["true", "false"]}`,
		"a key of the request, not one": `"StringEquals": {"aws:SourceVpc": "vpc-1"}`,
	} {
		if got := ways(t, allowing(star, assume, toOrgPaths, block)); !slices.Equal(got, people) {
			t.Errorf("%s: lets in by %q, want %q", name, got, people)
		}
	}
	one, other := `{"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole", "Condition": {`+toOrgID+`}}`, `{"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole", "Condition": {`+toSource+`}}`
	if got := ways(t, `{"Version": "2012-10-17", "Statement": [`+one+`, `+other+`]}`); !slices.Equal(got, []string{noIssuer, ofAWS}) {
		t.Errorf("in two statements: lets in by %q, want both", got)
	}
	// a name beside the star is read as it is without it
	gs := grantsOf(t, allowing(`{"AWS": ["*", "111122223333"]}`, assume, toOrgPaths, toSource))
	if len(gs) != 2 || gs[0].Admits.IsEmpty() == gs[1].Admits.IsEmpty() {
		t.Errorf("a list with an account: grants = %+v; want the account's to stand and the star's to let nobody in", gs)
	}
}

// TestWhatAServiceNeverSendsIsSaidOfThePartitionsAWSSaysItOf: a condition
// on aws:SourceAccount shuts API Gateway out of a role in the partitions
// whose own page says it never sends the key, and out of a policy put in
// none, which is read as one of aws. In another, and for a service that
// sends it, the condition is left as what was not read.
func TestWhatAServiceNeverSendsIsSaidOfThePartitionsAWSSaysItOf(t *testing.T) {
	const gateway, states = "apigateway.amazonaws.com", "states.amazonaws.com"
	for partition, says := range map[string]bool{"": true, "aws": true, "aws-cn": true, "aws-eusc": true, "aws-us-gov": false, "aws-iso": false, "aws-of-tomorrow": false} {
		if NeverSends(gateway, partition) != says || NeverSends(states, partition) {
			t.Errorf("%q: never sends: API Gateway %t, want %t; Step Functions %t, want false", partition, !says, says, NeverSends(states, partition))
		}
		for _, service := range []string{gateway, states} {
			grants := mustParse(t, allowing(`{"Service": "`+service+`"}`, `"sts:AssumeRole"`, toSource)).In(partition).Grants(role, vocabulary)
			if want := says && service == gateway; len(grants) != 1 || grants[0].Admits.IsEmpty() != want {
				t.Errorf("%q, %s: %d grants, the first admits nobody: %t, want %t", partition, service, len(grants), !want, want)
			}
		}
	}
}

package aws

import (
	"fmt"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"pgregory.net/rapid"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// gh prefixes a claim with the GitHub provider's condition key prefix.
func gh(claim string) string { return githubHost + ":" + claim }

// TestOfTheRequest: of a grant's statement, as Reading.Unread gives them, the keys this parser files as
// facts of the request, as its note on each says, and no other: a
// service's key written at the top level, beside a provider's token or an
// AWS principal, except the keys that say who an AWS principal is; and
// never a key under the issuer's own prefix, whatever its name holds. So
// aws:SourceIp alone is the request's, and under the GitHub issuer's prefix
// the token's. Beside a provider's token, a key whose name is not written as
// a service's is, ${aws:username} among them, may be of that provider or of
// another, and is not said to be the request's.
func TestOfTheRequest(t *testing.T) {
	v := LowercaseVocabulary("https://token.actions.githubusercontent.com")
	statement := func(principal, action, condition string) string {
		return `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":` + principal + `,"Action":"` + action + `","Condition":{"StringEquals":{` + condition + `}}}]}`
	}
	const (
		github  = `{"Federated":"arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"}`
		account = `{"AWS":"arn:aws:iam::111122223333:root"}`
		web     = "sts:AssumeRoleWithWebIdentity"
	)
	for _, c := range []struct {
		name, doc string
		want      []trust.ClaimKey
	}{
		{"a variable alone, and under the issuer's prefix", statement(github, web, `"${aws:username}":"a","`+gh("${aws:username}")+`":"b","`+gh("aud")+`":"sts.amazonaws.com"`), nil},
		{"aws:SourceIp alone, and under the issuer's prefix", statement(github, web, `"aws:SourceIp":"a","`+gh("aws:SourceIp")+`":"b"`), []trust.ClaimKey{"aws:sourceip"}},
		{"a key of no service's characters alone", statement(github, web, `"aws_x:y":"a",":x":"b","*:sub":"c"`), nil},
		{"the same beside an account", statement(account, "sts:AssumeRole", `"aws_x:y":"a",":x":"b","*:sub":"c"`), []trust.ClaimKey{"aws_x:y", ":x", "*:sub"}},
		{"saml:sub and iam:ResourceTag beside a token", statement(github, web, `"saml:sub":"a","iam:ResourceTag/env":"b"`), []trust.ClaimKey{"saml:sub", "iam:resourcetag/env"}},
		{"an account's principal keys and the request's", statement(account, "sts:AssumeRole", `"aws:PrincipalAccount":"111122223333","sts:ExternalId":"x","aws:SourceAccount":"1","aws:PrincipalOrgPaths":"o-a1b2c3d4e5/*","${aws:username}":"u"`),
			[]trust.ClaimKey{"aws:sourceaccount", "aws:principalorgpaths", "${aws:username}"}},
	} {
		d := mustParse(t, c.doc)
		grants, written := d.GrantsWritten(role, v)
		if len(grants) != 1 {
			t.Fatalf("%s: %d grants, want 1", c.name, len(grants))
		}
		_, got, _ := d.Read(role, v).Unread(0, written[0], grants[0].Issuer)
		slices.Sort(got)
		want := slices.Sorted(slices.Values(c.want))
		if !slices.Equal(got, want) {
			t.Errorf("%s: of the request %q, want %q", c.name, got, want)
		}
	}
}

// Case 3: condition keys are case-insensitive, values are not. The key is
// matched however it is spelled; the value is kept exactly as written.
func TestKeysAreCaseInsensitiveValuesAreNot(t *testing.T) {
	g := oneGrant(t, string(readPolicy(t, "03-key-case-value-case")))
	want := `{aud="sts.amazonaws.com", sub="repo:Acme/Infra:ref:refs/heads/Main"}`
	if g.Admits.String() != want || !g.Exact() {
		t.Fatalf("Admits = %s, exact %v; want %s exact", g.Admits, g.Exact(), want)
	}
	if !g.Admits.Admits(token{"aud": "sts.amazonaws.com", "sub": "repo:Acme/Infra:ref:refs/heads/Main"}) {
		t.Errorf("the value as written must be admitted")
	}
	if g.Admits.Admits(token{"aud": "sts.amazonaws.com", "sub": "repo:acme/infra:ref:refs/heads/main"}) {
		t.Errorf("a differently cased value is a different value")
	}
	// Operator and member names are matched as the grammar spells them; an
	// unrecognised spelling widens rather than being guessed at.
	other := oneGrant(t, github(`{"stringequals": {"`+gh("sub")+`": "`+mainBranch+`"}}`))
	if !other.Admits.IsTop() || other.Exact() {
		t.Errorf("an operator spelled unlike the grammar is unmodelled; got %s exact %v", other.Admits, other.Exact())
	}
	if a, ok := findAnomaly(other, trust.Unmodelled, "stringequals"); !ok || a.Claim != "sub" {
		t.Errorf("anomaly = %+v, %v", a, ok)
	}
}

// Case 4: the same key twice inside one operator block. Both spellings
// name one key, a decoder would keep one, and the deployed policy may carry
// either; the claim becomes Unknown and the fact is recorded.
func TestDuplicateConditionKeyIsUnknown(t *testing.T) {
	g := oneGrant(t, string(readPolicy(t, "04-duplicate-condition-key")))
	want := `{aud="sts.amazonaws.com", sub=?("duplicate key ` + gh("sub") + `")}`
	if g.Admits.String() != want || g.Exact() {
		t.Fatalf("Admits = %s, exact %v; want %s inexact", g.Admits, g.Exact(), want)
	}
	if !hasCaveatOn(g, "sub") {
		t.Errorf("sub is Unknown without a caveat: %v", g.Admits.Caveats())
	}
	a, ok := findAnomaly(g, DuplicateKey, "StringEquals")
	if !ok || a.Claim != "sub" || a.Source != "statement[0].Condition" {
		t.Fatalf("duplicate-key anomaly = %+v, %v", a, ok)
	}
	if a.Message != `the key "`+gh("sub")+`" appears more than once under StringEquals; a JSON decoder keeps one and the deployed policy may carry either, so the claim is not constrained` {
		t.Errorf("message = %q", a.Message)
	}
	for _, tok := range []token{{"aud": "sts.amazonaws.com", "sub": mainBranch}, {"aud": "sts.amazonaws.com", "sub": devBranch}, {"aud": "sts.amazonaws.com", "sub": "anything"}, {"aud": "sts.amazonaws.com"}} {
		if !g.Admits.Admits(tok) {
			t.Errorf("%s must admit %v: an unknown sub is unconstrained", g.Admits, tok)
		}
	}
	if g.Admits.Admits(token{"sub": mainBranch}) {
		t.Errorf("aud is still required")
	}
}

// TestDuplicateOperatorBlockWidensEveryKeyInIt: two StringEquals blocks
// with different keys. A decoder keeps one block, so any key in either may
// be missing from the deployed policy; every key in both is Unknown.
func TestDuplicateOperatorBlockWidensEveryKeyInIt(t *testing.T) {
	g := oneGrant(t, github(`{"StringEquals": {"`+gh("sub")+`": "`+mainBranch+`"}, "StringEquals": {"`+gh("aud")+`": "sts.amazonaws.com"}}`))
	if !g.Admits.IsTop() || g.Exact() || !hasCaveatOn(g, "sub") || !hasCaveatOn(g, "aud") {
		t.Fatalf("Admits = %s, caveats %v; both keys must be Unknown with caveats", g.Admits, g.Admits.Caveats())
	}
	for _, claim := range []trust.ClaimKey{"sub", "aud"} {
		want := "the operator StringEquals appears more than once in the Condition; a JSON decoder keeps one block and the deployed policy may carry either, so the claim is not constrained"
		if !slices.ContainsFunc(g.Anomalies, func(a trust.Anomaly) bool {
			return a.Kind == DuplicateKey && a.Claim == claim && a.Construct == "StringEquals" && a.Message == want
		}) {
			t.Errorf("no duplicate-block anomaly on %s: %v", claim, g.Anomalies)
		}
	}
}

// Case 5: ForAllValues passes on an absent key, so it restricts nothing on
// its own. The claim is Unknown, declared by a caveat and an anomaly whose
// sentence says what the condition does not do.
func TestForAllValuesIsVacuousOnAbsentKey(t *testing.T) {
	g := oneGrant(t, string(readPolicy(t, "05-forallvalues-vacuous")))
	want := `{aud="sts.amazonaws.com", repository_id="456789", sub=?("ForAllValues:StringLike")}`
	if g.Admits.String() != want || g.Exact() {
		t.Fatalf("Admits = %s, exact %v; want %s inexact", g.Admits, g.Exact(), want)
	}
	if !g.Admits.Admits(token{"aud": "sts.amazonaws.com", "repository_id": "456789"}) {
		t.Errorf("a token without sub is admitted: the condition passes when the claim is absent")
	}
	if g.Admits.Admits(token{"aud": "sts.amazonaws.com", "sub": mainBranch}) {
		t.Errorf("repository_id is still required")
	}
	a, ok := findAnomaly(g, trust.Unmodelled, "ForAllValues:StringLike")
	if !ok || a.Claim != "sub" || a.Source != "statement[0].Condition" {
		t.Fatalf("anomaly = %+v, %v", a, ok)
	}
	if a.Message != "ForAllValues:StringLike on sub passes when the claim is absent, so it does not restrict what it looks like it restricts" {
		t.Errorf("message = %q", a.Message)
	}
	c := g.Admits.Caveats()
	if len(c) != 1 || c[0].Claim != "sub" || c[0].Source != "statement[0].Condition" || c[0].Reason != a.Message {
		t.Errorf("caveats = %v; want one on sub carrying the same sentence", c)
	}
}

// Case 6: IfExists is the same trap with a suffix. The suffix is parsed off
// the operator, so every operator with it is caught, and Null with it is
// not an operator AWS documents.
func TestIfExistsIsVacuousOnAbsentKey(t *testing.T) {
	g := oneGrant(t, string(readPolicy(t, "06-ifexists-vacuous")))
	if want := `{aud="sts.amazonaws.com", sub=?("StringEqualsIfExists")}`; g.Admits.String() != want || g.Exact() {
		t.Fatalf("Admits = %s, exact %v; want %s inexact", g.Admits, g.Exact(), want)
	}
	if !g.Admits.Admits(token{"aud": "sts.amazonaws.com"}) {
		t.Errorf("a token without sub is admitted")
	}
	a, ok := findAnomaly(g, trust.Unmodelled, "StringEqualsIfExists")
	if !ok || a.Claim != "sub" || a.Message != "StringEqualsIfExists on sub passes when the claim is absent, so it does not restrict what it looks like it restricts" {
		t.Errorf("anomaly = %+v, %v", a, ok)
	}
	for _, op := range []string{"StringLikeIfExists", "ArnLikeIfExists", "StringNotEqualsIfExists", "ForAllValues:StringEqualsIfExists"} {
		g := oneGrant(t, github(`{"`+op+`": {"`+gh("sub")+`": "`+mainBranch+`"}}`))
		a, ok := findAnomaly(g, trust.Unmodelled, op)
		if !g.Admits.IsTop() || g.Exact() || !hasCaveatOn(g, "sub") || !ok || !strings.Contains(a.Message, "passes when the claim is absent") {
			t.Errorf("%s: admits %s, anomaly %+v %v", op, g.Admits, a, ok)
		}
	}
	g = oneGrant(t, github(`{"NullIfExists": {"`+gh("sub")+`": "true"}}`))
	if a, ok := findAnomaly(g, trust.Unmodelled, "NullIfExists"); !ok || a.Message != `operator "NullIfExists" on sub is not modelled by this parser, so the claim is not constrained` {
		t.Errorf("NullIfExists is not an operator AWS documents; anomaly = %+v, %v", a, ok)
	}
}

// Case 7: Null reads backwards. "true" means the key must be absent,
// "false" that it must be present, and the value may be a JSON boolean.
// Neither polarity is expressible here, so both are Unknown, each with a
// sentence that says which way it reads.
func TestNullPolarity(t *testing.T) {
	gs := policyGrants(t, "07-null-polarity")
	if len(gs) != 3 {
		t.Fatalf("%d grants, want 3", len(gs))
	}
	messages := map[string]string{
		"NullTrueMeansAbsent":   `Null on sub is "true": the claim must be absent, which this parser cannot express, so the claim is not constrained`,
		"NullFalseMeansPresent": `Null on sub is "false": the claim must be present, which this parser cannot express, so the claim is not constrained`,
		"NullBooleanTyped":      `Null on sub is "true": the claim must be absent, which this parser cannot express, so the claim is not constrained`,
	}
	for sid, want := range messages {
		g := bySid(gs, sid)
		if len(g) != 1 {
			t.Fatalf("%s: %d grants", sid, len(g))
		}
		if got := g[0].Admits.String(); got != `{aud="sts.amazonaws.com", sub=?("Null")}` || g[0].Exact() || !hasCaveatOn(g[0], "sub") {
			t.Errorf("%s: Admits = %s, exact %v, caveats %v", sid, got, g[0].Exact(), g[0].Admits.Caveats())
		}
		if a, ok := findAnomaly(g[0], trust.Unmodelled, "Null"); !ok || a.Claim != "sub" || a.Message != want {
			t.Errorf("%s: anomaly = %+v, %v; want %q", sid, a, ok, want)
		}
	}
	g := oneGrant(t, github(`{"Null": {"`+gh("sub")+`": false}}`))
	if a, ok := findAnomaly(g, trust.Unmodelled, "Null"); !ok || a.Message != messages["NullFalseMeansPresent"] {
		t.Errorf("boolean false: anomaly = %+v, %v", a, ok)
	}
	g = oneGrant(t, github(`{"Null": {"`+gh("sub")+`": "maybe"}}`))
	if a, ok := findAnomaly(g, trust.Unmodelled, "Null"); !ok || a.Message != `Null on sub has the value "maybe", which is neither "true" nor "false", so the claim is not constrained` {
		t.Errorf("undocumented polarity: anomaly = %+v, %v", a, ok)
	}
	if !g.Admits.IsTop() || g.Exact() {
		t.Errorf("undocumented polarity is still Unknown: %s", g.Admits)
	}
}

// Case 8: StringLike wildcards cross every delimiter and are kept intact;
// StringEquals has no wildcard semantics at all.
func TestStringLikeWildcardsAreNotDelimiterAware(t *testing.T) {
	g := oneGrant(t, string(readPolicy(t, "08-stringlike-wildcards")))
	if want := `{aud="*", sub=like:"repo:acme*/infra*:*"}`; g.Admits.String() != want || !g.Exact() {
		t.Fatalf("Admits = %s, exact %v; want %s exact", g.Admits, g.Exact(), want)
	}
	// An organisation an outsider can register, admitted across the "/".
	if !g.Admits.Admits(token{"aud": "*", "sub": "repo:acme-evil/infrastructure:ref:refs/heads/main"}) {
		t.Errorf("the star must cross the delimiter: that is the whole finding")
	}
	if !g.Admits.Admits(token{"aud": "*", "sub": "repo:acme/infra:environment:production"}) {
		t.Errorf("the intended subject is admitted too")
	}
	// The audience is the literal string "*", not any audience.
	if g.Admits.Admits(token{"aud": "sts.amazonaws.com", "sub": mainBranch}) {
		t.Errorf(`StringEquals "*" is a literal asterisk, not a wildcard`)
	}
	q := oneGrant(t, github(`{"StringEquals": {"`+gh("sub")+`": "repo:acme/?"}}`))
	if !q.Admits.Admits(token{"sub": "repo:acme/?"}) || q.Admits.Admits(token{"sub": "repo:acme/x"}) {
		t.Errorf(`StringEquals "?" is a literal question mark: %s`, q.Admits)
	}
}

// Case 9: an operator this parser does not model is Unknown on its key,
// with an anomaly naming the operator. Never skipped.
func TestUnrecognisedOperatorIsUnknown(t *testing.T) {
	g := oneGrant(t, string(readPolicy(t, "09-unrecognised-operator")))
	want := `{actor=?("StringFuzzyMatch"), aud="sts.amazonaws.com", iat=?("DateGreaterThan"), jti=?("BinaryEquals"), repository_visibility=?("Bool"), run_attempt=?("NumericLessThan"), runner_ip=?("IpAddress"), sub=?("ArnLike")}`
	if g.Admits.String() != want || g.Exact() {
		t.Fatalf("Admits = %s, exact %v; want %s inexact", g.Admits, g.Exact(), want)
	}
	operators := map[trust.ClaimKey]string{
		"sub": "ArnLike", "repository_visibility": "Bool", "run_attempt": "NumericLessThan",
		"iat": "DateGreaterThan", "runner_ip": "IpAddress", "jti": "BinaryEquals", "actor": "StringFuzzyMatch",
	}
	for claim, op := range operators {
		if !hasCaveatOn(g, claim) {
			t.Errorf("%s is Unknown without a caveat", claim)
		}
		// An operator AWS documents is spelled as AWS spells it; the one
		// AWS has not invented is quoted, so an empty or lookalike name
		// would be visible.
		name := op
		if op == "StringFuzzyMatch" {
			name = `"StringFuzzyMatch"`
		}
		a, ok := findAnomaly(g, trust.Unmodelled, op)
		if !ok || a.Claim != claim || a.Message != "operator "+name+" on "+string(claim)+" is not modelled by this parser, so the claim is not constrained" {
			t.Errorf("%s: anomaly = %+v, %v", op, a, ok)
		}
	}
	if !g.Admits.Admits(token{"aud": "sts.amazonaws.com"}) || g.Admits.Admits(token{"sub": mainBranch}) {
		t.Errorf("aud is the one constraint that holds: %s", g.Admits)
	}
}

// Case 10: a policy variable is resolved per request and is never a
// literal; the predefined escapes are literals; and under the 2008 language
// version, or with no Version at all, "${" is ordinary text.
func TestPolicyVariablesAreNotLiterals(t *testing.T) {
	gs := policyGrants(t, "10-policy-variable")
	if len(gs) != 3 {
		t.Fatalf("%d grants, want 3", len(gs))
	}
	variable := bySid(gs, "VariableIsNotALiteral")[0]
	if want := `{aud="sts.amazonaws.com", sub=?("${aws:PrincipalTag/team}")}`; variable.Admits.String() != want || variable.Exact() || !hasCaveatOn(variable, "sub") {
		t.Errorf("Admits = %s, exact %v", variable.Admits, variable.Exact())
	}
	a, ok := findAnomaly(variable, trust.Unmodelled, "${aws:PrincipalTag/team}")
	if !ok || a.Claim != "sub" || a.Message != `the value "${aws:PrincipalTag/team}" on sub holds the policy variable ${aws:PrincipalTag/team}, which is resolved per request, so the claim is not constrained` {
		t.Errorf("anomaly = %+v, %v", a, ok)
	}
	star := bySid(gs, "EscapedStarIsALiteralStarUnderStringEquals")[0]
	if want := `{aud="sts.amazonaws.com", sub="repo:acme/*:ref:refs/heads/main"}`; star.Admits.String() != want || !star.Exact() {
		t.Errorf("Admits = %s, exact %v; want %s exact", star.Admits, star.Exact(), want)
	}
	if !star.Admits.Admits(token{"aud": "sts.amazonaws.com", "sub": "repo:acme/*:ref:refs/heads/main"}) || star.Admits.Admits(token{"aud": "sts.amazonaws.com", "sub": mainBranch}) {
		t.Errorf("${*} under StringEquals is one literal asterisk: %s", star.Admits)
	}
	like := bySid(gs, "EscapedStarUnderStringLikeCannotBeExpressed")[0]
	if want := `{aud="sts.amazonaws.com", sub=?("${*}")}`; like.Admits.String() != want || like.Exact() {
		t.Errorf("Admits = %s, exact %v; want %s inexact", like.Admits, like.Exact(), want)
	}
	if a, ok := findAnomaly(like, trust.Unmodelled, "${*}"); !ok || a.Message != `the value "repo:acme/${*}:*" on sub holds the escaped wildcard ${*} under StringLike, which this parser cannot express, so the claim is not constrained` {
		t.Errorf("anomaly = %+v, %v", a, ok)
	}

	escapes := oneGrant(t, github(`{"StringEquals": {"`+gh("sub")+`": "a${?}b${$}c"}}`))
	if escapes.Admits.String() != `{sub="a?b$c"}` || !escapes.Exact() {
		t.Errorf("${?} and ${$} are literals under StringEquals: %s", escapes.Admits)
	}
	dangling := oneGrant(t, github(`{"StringEquals": {"`+gh("sub")+`": "a${b"}}`))
	if a, ok := findAnomaly(dangling, trust.Unmodelled, "${"); !ok || a.Message != `the value "a${b" on sub holds an unterminated "${", which this parser cannot read, so the claim is not constrained` || dangling.Exact() {
		t.Errorf("unterminated variable: anomaly = %+v, %v", a, ok)
	}

	// Under 2008-10-17, or with no Version element, "${" is literal text,
	// and the grant says so: a user who wrote a variable and got a
	// literal has a condition that does not do what it looks like it does.
	for _, version := range []string{`"Version": "2008-10-17", `, ``} {
		g := oneGrant(t, `{`+version+`"Statement": [{"Effect": "Allow", "Principal": {"Federated": "`+githubProvider+`"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {"`+gh("sub")+`": "${aws:username}"}}}]}`)
		if g.Admits.String() != `{sub="${aws:username}"}` || !g.Exact() {
			t.Errorf("version %q: Admits = %s, exact %v; want the literal text", version, g.Admits, g.Exact())
		}
		a, ok := findAnomaly(g, VariableIsLiteral, "${aws:username}")
		if !ok || a.Claim != "sub" || a.Source != "statement[0].Condition" || a.Message != `the value "${aws:username}" on sub holds "${aws:username}", which is literal text because this document's Version does not resolve policy variables; if a variable was meant, the condition does not do what it looks like it does` {
			t.Errorf("version %q: anomaly = %+v, %v", version, a, ok)
		}
	}
	literal := oneGrant(t, string(readPolicy(t, "21-variable-read-as-text")))
	if want := `{aud="sts.amazonaws.com", sub="${aws:username}"}`; literal.Admits.String() != want || !literal.Exact() {
		t.Errorf("case 21: Admits = %s, exact %v; want %s exact", literal.Admits, literal.Exact(), want)
	}
	if a, ok := findAnomaly(literal, VariableIsLiteral, "${aws:username}"); !ok || a.Claim != "sub" || len(literal.Anomalies) != 1 {
		t.Errorf("case 21: anomalies = %v, %v; want the one note", literal.Anomalies, ok)
	}
	// Every "${" in one value is one sentence, whatever follows it.
	if g := oneGrant(t, `{"Statement": [{"Effect": "Allow", "Principal": {"Federated": "`+githubProvider+`"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {"`+gh("sub")+`": ["a${b", "${x}${y}"]}}}]}`); len(g.Anomalies) != 2 {
		t.Errorf("literal variables: anomalies %v; want one per value holding ${", g.Anomalies)
	}
	// With a Version this parser cannot read, whether "${" is a variable is
	// not known, and the value is Unknown either way.
	for _, version := range []string{`"Version": "2020-01-01", `, `"Version": 1, `, `"Version": "2012-10-17", "Version": "2008-10-17", `} {
		g := oneGrant(t, `{`+version+`"Statement": [{"Effect": "Allow", "Principal": {"Federated": "`+githubProvider+`"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {"`+gh("sub")+`": "x${*}"}}}]}`)
		a, ok := findAnomaly(g, trust.Unmodelled, "${")
		if g.Exact() || !ok || a.Message != `the value "x${*}" on sub holds "${", and whether this document's Version reads it as a policy variable is not known, so the claim is not constrained` {
			t.Errorf("version %q: Admits = %s, anomaly %+v %v", version, g.Admits, a, ok)
		}
	}
}

// Two operators on one key are ANDed; several values under one key are
// ORed; several keys are one Term. That is AWS's own evaluation logic.
func TestOperatorsMeetAndValuesJoin(t *testing.T) {
	g := oneGrant(t, github(`{"StringEquals": {"`+gh("sub")+`": "`+mainBranch+`"}, "StringLike": {"`+gh("sub")+`": "repo:acme/*"}}`))
	if g.Admits.String() != `{sub="`+mainBranch+`"}` || !g.Exact() {
		t.Errorf("Exact ∧ Glob containing it = %s", g.Admits)
	}
	g = oneGrant(t, github(`{"StringEquals": {"`+gh("sub")+`": "`+mainBranch+`"}, "StringLike": {"`+gh("sub")+`": "repo:other/*"}}`))
	if !g.Admits.IsEmpty() || !g.Exact() {
		t.Errorf("Exact ∧ Glob not containing it admits nothing, exactly: %s exact %v", g.Admits, g.Exact())
	}
	g = oneGrant(t, github(`{"StringEquals": {"`+gh("aud")+`": "sts.amazonaws.com"}, "StringLike": {"`+gh("sub")+`": "repo:acme/*"}}`))
	if g.Admits.String() != `{aud="sts.amazonaws.com", sub=like:"repo:acme/*"}` {
		t.Errorf("keys across operator blocks are one Term: %s", g.Admits)
	}
	g = oneGrant(t, github(`{"StringEquals": {"`+gh("sub")+`": ["`+mainBranch+`", "`+devBranch+`"]}}`))
	if g.Admits.String() != `{sub=("`+devBranch+`" | "`+mainBranch+`")}` || !g.Exact() {
		t.Errorf("a value list is a union: %s", g.Admits)
	}
	g = oneGrant(t, github(`{"StringLike": {"`+gh("sub")+`": ["repo:acme/*", "repo:other/*"]}}`))
	if g.Admits.String() != `{sub=(like:"repo:acme/*" | like:"repo:other/*")}` {
		t.Errorf("a pattern list is a union of globs: %s", g.Admits)
	}
	one := oneGrant(t, github(`{"StringEquals": {"`+gh("sub")+`": ["`+mainBranch+`"]}}`))
	bare := oneGrant(t, github(`{"StringEquals": {"`+gh("sub")+`": "`+mainBranch+`"}}`))
	if one.Admits.String() != bare.Admits.String() {
		t.Errorf("a one-element list is the bare value: %s vs %s", one.Admits, bare.Admits)
	}
	if g := oneGrant(t, github(`{}`)); !g.Admits.IsTop() || !g.Exact() {
		t.Errorf("no condition is everything, exactly: %s", g.Admits)
	}
	if g := oneGrant(t, github(`{"StringEquals": {}}`)); !g.Admits.IsTop() || g.Exact() {
		t.Errorf("an operator block with no keys is outside the grammar: everything, as an upper bound; got %s exact %v", g.Admits, g.Exact())
	}
}

// TestEmptyValueListIsUnknown: AWS documents no meaning for an empty value
// list, so asserting emptiness would be a guess in the one direction that
// is never allowed.
func TestEmptyValueListIsUnknown(t *testing.T) {
	for _, op := range []string{"StringEquals", "StringLike"} {
		g := oneGrant(t, github(`{"`+op+`": {"`+gh("sub")+`": []}}`))
		if g.Admits.IsEmpty() || !g.Admits.IsTop() || g.Exact() || !hasCaveatOn(g, "sub") {
			t.Errorf("%s with []: Admits = %s, exact %v; want Unknown, declared", op, g.Admits, g.Exact())
		}
		if a, ok := findAnomaly(g, trust.Unmodelled, op); !ok || a.Message != op+" on sub lists no values; AWS documents no meaning for an empty list, so the claim is not constrained" {
			t.Errorf("%s with []: anomaly = %+v, %v", op, a, ok)
		}
	}
}

// TestForAnyValueIsUnknown: a set operator compares a multivalued request
// key, which a single-valued Term cannot hold. Unknown until set-valued
// claims exist, never the base operator.
func TestForAnyValueIsUnknown(t *testing.T) {
	for _, op := range []string{"ForAnyValue:StringEquals", "ForAnyValue:StringLike"} {
		g := oneGrant(t, github(`{"`+op+`": {"`+gh("amr")+`": "authenticated"}}`))
		if !g.Admits.IsTop() || g.Exact() || !hasCaveatOn(g, "amr") {
			t.Errorf("%s: Admits = %s, exact %v, caveats %v", op, g.Admits, g.Exact(), g.Admits.Caveats())
		}
		if a, ok := findAnomaly(g, trust.Unmodelled, op); !ok || a.Claim != "amr" || a.Message != op+" on amr compares a set of request values, which this parser does not model, so the claim is not constrained" {
			t.Errorf("%s: anomaly = %+v, %v", op, a, ok)
		}
	}
	if g := oneGrant(t, github(`{"ForAnyValue:StringEquals": {"`+gh("amr")+`": []}}`)); g.Admits.IsEmpty() || g.Exact() {
		t.Errorf("ForAnyValue with no values is not proven empty: %s", g.Admits)
	}
}

// TestAPlainOperatorOnAMultivaluedKeyIsNotEvaluated: AWS writes of amr "The
// key is multivalued, meaning that you test it in a policy using condition
// set operators", and "Multivalued context keys require a condition set
// operator"; what an operator without a set prefix does on such a key it
// does not say. Cognito's guide says that an authenticated user's amr holds
// authenticated and "any providers used during authentication", so a
// statement naming both values under two operators admits a user who signed
// in through Facebook if AWS matches any one value, although no one value
// meets both. A condition on a key AWS documents as multivalued, under an
// operator without a set prefix, is not evaluated: the claim is Unknown with
// the key named, it never narrows or empties the set, and a Deny so written
// is not applied. A set operator keeps its own reading, and so does Null,
// which tests only whether the key is present. A key not documented as
// multivalued is still compared as one value.
func TestAPlainOperatorOnAMultivaluedKeyIsNotEvaluated(t *testing.T) {
	const cognito = "cognito-identity.amazonaws.com"
	keys := func(issuer trust.IssuerRef, key string) (documented, known bool) {
		if issuer != "https://"+cognito {
			return githubKeys(issuer, key)
		}
		return slices.Contains([]string{"amr", "aud", "oaud", "sub"}, fold(key)), true
	}
	multivalued := func(issuer trust.IssuerRef, key string) bool {
		return issuer == "https://"+cognito && fold(key) == "amr" || githubMultivalued(issuer, key)
	}
	v := DocumentedKeys(keys, multivalued, noMultiValuedClaim)
	sentence := func(operator, key string) string {
		return operator + ` on amr has no set prefix, and AWS documents the condition key "` + key + `" as multivalued, which a policy tests with condition set operators; what an operator without one does on such a key AWS does not document, so the claim is not constrained`
	}
	const pool = "us-east-1:12345678-1234-1234-1234-123456789012"
	facebook := func(effect string) string {
		return statement(`"Effect": "` + effect + `", "Principal": {"Federated": "` + cognito + `"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {"` + cognito + `:aud": "` + pool + `", "` + cognito + `:amr": "authenticated"}, "StringLike": {"` + cognito + `:amr": "graph.facebook.com"}}`)
	}
	gs := mustParse(t, facebook("Allow")).Grants(role, v)
	if len(gs) != 1 {
		t.Fatalf("%d grants", len(gs))
	}
	g := gs[0]
	if g.Admits.String() != `{amr=?("multivalued key"), aud="`+pool+`"}` || g.Exact() || !hasCaveatOn(g, "amr") {
		t.Errorf("amr named twice, once for each value a Facebook user carries: %s, exact %v", g.Admits, g.Exact())
	}
	for _, want := range []string{sentence("StringEquals", cognito+":amr"), sentence("StringLike", cognito+":amr")} {
		if !slices.ContainsFunc(g.Anomalies, func(a trust.Anomaly) bool {
			return a.Kind == trust.Unmodelled && a.Claim == "amr" && a.Construct == cognito+":amr" && a.Message == want
		}) {
			t.Errorf("no anomaly says %q: %+v", want, g.Anomalies)
		}
	}
	for _, tok := range []token{{"aud": pool}, {"aud": pool, "amr": "authenticated"}, {"aud": pool, "amr": "graph.facebook.com"}, {"aud": pool, "amr": "unauthenticated"}} {
		if !g.Admits.Admits(tok) {
			t.Errorf("%v is not admitted by %s", tok, g.Admits)
		}
	}
	if g.Admits.Admits(token{"aud": "us-east-1:other", "amr": "authenticated"}) {
		t.Errorf("the condition on aud is no longer read: %s", g.Admits)
	}
	if deny := mustParse(t, facebook("Deny")).Grants(role, v); len(deny) != 1 || !deny[0].Admits.IsEmpty() || deny[0].Exact() || !hasCaveatOn(deny[0], "amr") {
		t.Errorf("a Deny on amr is applied: %+v", deny)
	}
	// every operator without a set prefix, one value or several, one
	// condition or two, in any ASCII case of the key; beside a ForAnyValue
	// condition, which is read, the claim is that condition's set and still
	// not exact
	for _, c := range []struct{ name, condition, operator, key, admits string }{
		{"StringEquals alone", `{"StringEquals": {"` + gh("amr") + `": "mfa"}}`, "StringEquals", gh("amr"), ""},
		{"StringLike alone", `{"StringLike": {"` + gh("AMR") + `": ["mf*", "pwd"]}}`, "StringLike", gh("AMR"), ""},
		{"two values one value meets", `{"StringEquals": {"` + gh("amr") + `": "mfa"}, "StringLike": {"` + gh("amr") + `": "mf*"}}`, "StringLike", gh("amr"), ""},
		{"beside a set operator", `{"StringEquals": {"` + gh("Amr") + `": "mfa"}, "ForAnyValue:StringLike": {"` + gh("amr") + `": "pwd"}}`, "StringEquals", gh("Amr"), `{amr="pwd"}`},
		{"negated", `{"StringNotEquals": {"` + gh("amr") + `": "mfa"}}`, "StringNotEquals", gh("amr"), ""},
		{"with IfExists", `{"StringEqualsIfExists": {"` + gh("amr") + `": "mfa"}}`, "StringEqualsIfExists", gh("amr"), ""},
	} {
		allow := mustParse(t, github(c.condition)).Grants(role, v)
		if len(allow) != 1 || (c.admits == "" && !allow[0].Admits.IsTop()) || (c.admits != "" && allow[0].Admits.String() != c.admits) || allow[0].Exact() || !hasCaveatOn(allow[0], "amr") {
			t.Errorf("%s: an Allow reads %+v", c.name, allow)
			continue
		}
		if !slices.ContainsFunc(allow[0].Anomalies, func(a trust.Anomaly) bool { return a.Message == sentence(c.operator, c.key) }) {
			t.Errorf("%s: no anomaly says %q: %+v", c.name, sentence(c.operator, c.key), allow[0].Anomalies)
		}
		deny := mustParse(t, strings.Replace(github(c.condition), `"Allow"`, `"Deny"`, 1)).Grants(role, v)
		if len(deny) != 1 || !deny[0].Admits.IsEmpty() || deny[0].Exact() {
			t.Errorf("%s: a Deny reads %+v; want it not applied", c.name, deny)
		}
	}
	// ForAllValues and Null read as they did, with no word on the count;
	// TestForAnyValueOnAMultivaluedKeyIsRead reads ForAnyValue
	for _, op := range []string{"ForAllValues:StringEquals", "Null"} {
		g := mustParse(t, github(`{"`+op+`": {"`+gh("amr")+`": "true"}}`)).Grants(role, v)
		if len(g) != 1 || !g[0].Admits.IsTop() || g[0].Exact() || slices.ContainsFunc(g[0].Anomalies, func(a trust.Anomaly) bool { return strings.Contains(a.Message, "multivalued") }) {
			t.Errorf("%s: %+v", op, g)
		}
	}
	// sub, which AWS does not document as multivalued, meets in one value or
	// none, and an issuer whose keys the vocabulary does not know is read as
	// before
	if g := mustParse(t, github(`{"StringEquals": {"`+gh("sub")+`": "`+mainBranch+`"}, "StringLike": {"`+gh("sub")+`": "repo:other/*"}}`)).Grants(role, v); len(g) != 1 || !g[0].Admits.IsEmpty() || !g[0].Exact() {
		t.Errorf("a key not documented as multivalued, no one value meeting both: %+v", g)
	}
	if g := mustParse(t, github(`{"StringEquals": {"`+gh("amr")+`": "mfa"}}`)).Grants(role, LowercaseVocabulary(githubIssuer)); len(g) != 1 || g[0].Admits.String() != `{amr="mfa"}` || !g[0].Exact() {
		t.Errorf("a vocabulary that reads no key as multivalued: %+v", g)
	}
}

// TestAPlainOperatorOnAKeyReadFromAMultiValuedClaimIsNotEvaluated: RFC 7519
// says that in the general case aud is an array, and Kubernetes that a
// service account token "May be repeated to request a token valid for
// multiple audiences". AWS reads a cluster's aud key from azp, or from aud
// when the token sets no azp, and its oaud key from aud, and says nothing of
// how many values either holds, nor what an operator without a set prefix
// compares on a claim holding several. A pod's token may carry
// sts.amazonaws.com and vault both, so a statement naming each under its own
// operator admits it if AWS matches any one value, although no one value
// meets both. A condition on a key read from a claim the census records as
// carrying several values, under an operator without a set prefix, is not
// evaluated: the claim is Unknown with the key named, it never narrows or
// empties the set, and a Deny so written is not applied. The one condition
// AWS's own IRSA example writes is read so too, since removing the other
// condition must not narrow the set. A set operator and Null keep their own
// reading, and sub is still compared as one value.
func TestAPlainOperatorOnAKeyReadFromAMultiValuedClaimIsNotEvaluated(t *testing.T) {
	const cluster = "oidc.eks.us-east-2.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE"
	const issuer = trust.IssuerRef("https://" + cluster)
	keys := func(i trust.IssuerRef, key string) (documented, known bool) {
		if i != issuer {
			return githubKeys(i, key)
		}
		return slices.Contains([]string{"amr", "aud", "email", "oaud", "sub"}, fold(key)), true
	}
	multivalued := func(i trust.IssuerRef, key string) bool { return i == issuer && fold(key) == "amr" }
	audiences := func(i trust.IssuerRef, key string) bool {
		return i == issuer && (fold(key) == "aud" || fold(key) == "oaud")
	}
	v := DocumentedKeys(keys, multivalued, audiences)
	sentence := func(operator, claim, key string) string {
		return operator + " on " + claim + ` has no set prefix, and a token of "https://` + cluster + `" may carry several values in the claim AWS reads the condition key "` + key + `" from; how many of them AWS compares, and what an operator without a set prefix does on them, AWS does not document, so the claim is not constrained`
	}
	pod := func(effect, condition string) string {
		return statement(`"Effect": "` + effect + `", "Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/` + cluster + `"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": ` + condition)
	}
	const sa = "system:serviceaccount:default:my-sa"
	two := `{"StringEquals": {"` + cluster + `:aud": "sts.amazonaws.com", "` + cluster + `:sub": "` + sa + `"}, "StringLike": {"` + cluster + `:aud": "vault*"}}`
	gs := mustParse(t, pod("Allow", two)).Grants(role, v)
	if len(gs) != 1 {
		t.Fatalf("%d grants", len(gs))
	}
	g := gs[0]
	if g.Admits.String() != `{aud=?("multi-valued claim"), sub="`+sa+`"}` || g.Exact() || !hasCaveatOn(g, "aud") {
		t.Errorf("aud named twice, once for each audience one token carries: %s, exact %v", g.Admits, g.Exact())
	}
	for _, want := range []string{sentence("StringEquals", "aud", cluster+":aud"), sentence("StringLike", "aud", cluster+":aud")} {
		if !slices.ContainsFunc(g.Anomalies, func(a trust.Anomaly) bool {
			return a.Kind == trust.Unmodelled && a.Claim == "aud" && a.Construct == cluster+":aud" && a.Message == want
		}) {
			t.Errorf("no anomaly says %q: %+v", want, g.Anomalies)
		}
	}
	for _, tok := range []token{{"sub": sa}, {"sub": sa, "aud": "sts.amazonaws.com"}, {"sub": sa, "aud": "vault"}, {"sub": sa, "aud": "other"}} {
		if !g.Admits.Admits(tok) {
			t.Errorf("%v is not admitted by %s", tok, g.Admits)
		}
	}
	if g.Admits.Admits(token{"sub": "system:serviceaccount:default:other", "aud": "sts.amazonaws.com"}) {
		t.Errorf("the condition on sub is no longer read: %s", g.Admits)
	}
	if deny := mustParse(t, pod("Deny", two)).Grants(role, v); len(deny) != 1 || !deny[0].Admits.IsEmpty() || deny[0].Exact() || !hasCaveatOn(deny[0], "aud") {
		t.Errorf("a Deny on aud is applied: %+v", deny)
	}
	// every operator without a set prefix, on aud or on oaud, one condition
	// or two, in any ASCII case of the key
	for _, c := range []struct{ name, condition, operator, claim, key string }{
		{"the IRSA form", `{"StringEquals": {"` + cluster + `:aud": "sts.amazonaws.com"}}`, "StringEquals", "aud", cluster + ":aud"},
		{"oaud named twice", `{"StringEquals": {"` + cluster + `:oaud": "sts.amazonaws.com"}, "StringLike": {"` + cluster + `:OAUD": "vault*"}}`, "StringLike", "oaud", cluster + ":OAUD"},
		{"a list of audiences", `{"StringLike": {"` + cluster + `:Aud": ["sts.*", "vault"]}}`, "StringLike", "aud", cluster + ":Aud"},
		{"negated", `{"StringNotEquals": {"` + cluster + `:aud": "sts.amazonaws.com"}}`, "StringNotEquals", "aud", cluster + ":aud"},
		{"with IfExists", `{"StringEqualsIfExists": {"` + cluster + `:aud": "sts.amazonaws.com"}}`, "StringEqualsIfExists", "aud", cluster + ":aud"},
	} {
		allow := mustParse(t, pod("Allow", c.condition)).Grants(role, v)
		if len(allow) != 1 || !allow[0].Admits.IsTop() || allow[0].Exact() || !hasCaveatOn(allow[0], trust.ClaimKey(c.claim)) {
			t.Errorf("%s: an Allow reads %+v", c.name, allow)
			continue
		}
		if !slices.ContainsFunc(allow[0].Anomalies, func(a trust.Anomaly) bool { return a.Message == sentence(c.operator, c.claim, c.key) }) {
			t.Errorf("%s: no anomaly says %q: %+v", c.name, sentence(c.operator, c.claim, c.key), allow[0].Anomalies)
		}
		deny := mustParse(t, pod("Deny", c.condition)).Grants(role, v)
		if len(deny) != 1 || !deny[0].Admits.IsEmpty() || deny[0].Exact() {
			t.Errorf("%s: a Deny reads %+v; want it not applied", c.name, deny)
		}
	}
	// a set operator and Null read as they did, with no word on the count
	for _, op := range []string{"ForAnyValue:StringLike", "ForAllValues:StringEquals", "Null"} {
		g := mustParse(t, pod("Allow", `{"`+op+`": {"`+cluster+`:aud": "true"}}`)).Grants(role, v)
		if len(g) != 1 || !g[0].Admits.IsTop() || g[0].Exact() || slices.ContainsFunc(g[0].Anomalies, func(a trust.Anomaly) bool { return strings.Contains(a.Message, "several values") }) {
			t.Errorf("%s: %+v", op, g)
		}
	}
	// sub, which the census does not record as carrying several values,
	// meets in one value or none
	if g := mustParse(t, pod("Allow", `{"StringEquals": {"`+cluster+`:sub": "`+sa+`"}, "StringLike": {"`+cluster+`:sub": "system:serviceaccount:other:*"}}`)).Grants(role, v); len(g) != 1 || !g[0].Admits.IsEmpty() || !g[0].Exact() {
		t.Errorf("a key not read from a claim of several values, no one value meeting both: %+v", g)
	}
	// AWS's sentence about a key comes before the census's about its claim
	if claim, reading := DocumentedKeys(keys, multivalued, func(trust.IssuerRef, string) bool { return true })(issuer, "AMR"); claim != "amr" || reading != MultivaluedRead {
		t.Errorf("amr, documented multivalued and read from a claim of several values: (%q, %v)", claim, reading)
	}
}

// cognitoVocabulary reads an identity pool's keys as the census does:
// amr documented as multivalued, aud, oaud and sub not, and GitHub's keys
// as githubKeys does.
func cognitoVocabulary() ClaimVocabulary {
	keys := func(issuer trust.IssuerRef, key string) (documented, known bool) {
		if issuer != "https://"+cognitoHost {
			return githubKeys(issuer, key)
		}
		return slices.Contains([]string{"amr", "aud", "oaud", "sub"}, fold(key)), true
	}
	multivalued := func(issuer trust.IssuerRef, key string) bool {
		return issuer == "https://"+cognitoHost && fold(key) == "amr" || githubMultivalued(issuer, key)
	}
	return DocumentedKeys(keys, multivalued, noMultiValuedClaim)
}

const (
	cognitoHost = "cognito-identity.amazonaws.com"
	cognitoPool = "us-east-1:12345678-1234-1234-1234-123456789012"
)

// identityPool is a statement trusting identity pools' tokens for the pool
// cognitoPool, with conditions beside the one on aud.
func identityPool(effect, conditions string) string {
	return statement(`"Effect": "` + effect + `", "Principal": {"Federated": "` + cognitoHost + `"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {"` + cognitoHost + `:aud": "` + cognitoPool + `"}` + conditions + `}`)
}

// TestForAnyValueOnAMultivaluedKeyIsRead: AWS's condition operators page
// gives ForAnyValue:StringEquals and ForAnyValue:StringLike as "At least
// one condition key value in the request must match one of the values in
// your policy", and its page on single-valued and multivalued keys adds
// "For no matching context key or if the key does not exist, the condition
// returns false". On a key AWS documents as multivalued, the claim's set is
// read as the values one of the request's values must take: the guest
// role's amr of AWS's own example admits a token whose amr holds
// unauthenticated and refuses one whose amr holds authenticated, and a
// token without amr is not admitted. In a Deny the same set is what it
// denies: "For a Deny statement, Match is Denied and No match is Not
// denied", so a token without the key is not denied.
func TestForAnyValueOnAMultivaluedKeyIsRead(t *testing.T) {
	v := cognitoVocabulary()
	for _, c := range []struct{ name, condition, admits string }{
		{"AWS's guest form", `"ForAnyValue:StringLike": {"` + cognitoHost + `:amr": "unauthenticated"}`, `{amr="unauthenticated", aud="` + cognitoPool + `"}`},
		{"StringEquals with two values", `"ForAnyValue:StringEquals": {"` + cognitoHost + `:AMR": ["authenticated", "graph.facebook.com"]}`, `{amr=("authenticated" | "graph.facebook.com"), aud="` + cognitoPool + `"}`},
		{"a pattern", `"ForAnyValue:StringLike": {"` + cognitoHost + `:amr": "accounts.*"}`, `{amr=like:"accounts.*", aud="` + cognitoPool + `"}`},
	} {
		allow := mustParse(t, identityPool("Allow", ", "+c.condition)).Grants(role, v)
		if len(allow) != 1 || allow[0].Admits.String() != c.admits || !allow[0].Exact() || len(allow[0].Anomalies) != 0 {
			t.Errorf("%s: an Allow reads %+v; want %s, exact", c.name, allow, c.admits)
			continue
		}
		deny := mustParse(t, identityPool("Deny", ", "+c.condition)).Grants(role, v)
		if len(deny) != 1 || deny[0].Admits.String() != c.admits || !deny[0].Exact() {
			t.Errorf("%s: a Deny reads %+v; want %s, exact", c.name, deny, c.admits)
		}
	}
	guests := mustParse(t, identityPool("Allow", `, "ForAnyValue:StringLike": {"`+cognitoHost+`:amr": "unauthenticated"}`)).Grants(role, v)[0]
	deny := mustParse(t, identityPool("Deny", `, "ForAnyValue:StringLike": {"`+cognitoHost+`:amr": "unauthenticated"}`)).Grants(role, v)[0]
	for _, c := range []struct {
		tok   token
		admit bool
	}{
		{token{"aud": cognitoPool, "amr": "unauthenticated"}, true},
		{token{"aud": cognitoPool, "amr": "authenticated"}, false},
		{token{"aud": cognitoPool}, false},
		{token{"aud": "us-east-1:other", "amr": "unauthenticated"}, false},
	} {
		if got := guests.Admits.Admits(c.tok); got != c.admit {
			t.Errorf("the guest role admits %v: %v, want %v", c.tok, got, c.admit)
		}
		if got := deny.Admits.Admits(c.tok); got != c.admit {
			t.Errorf("the Deny denies %v: %v, want %v", c.tok, got, c.admit)
		}
	}
	// the statement's other conditions say none was left unread
	doc := mustParse(t, identityPool("Allow", `, "ForAnyValue:StringLike": {"`+cognitoHost+`:amr": "unauthenticated"}`))
	r := doc.Read(role, v)
	if unread, _, found := r.Unread(0, r.Written[0], "https://"+cognitoHost); !found || len(unread) != 0 {
		t.Errorf("Unread of the guest form = %+v, %v; want none", unread, found)
	}
}

// TestTwoForAnyValueConditionsOnOneMultivaluedKeyAreNotRead: each
// ForAnyValue condition asks that one of the request's values match it, and
// two on one key may each be met by a different value: a Facebook user's
// amr holds authenticated and graph.facebook.com, and meets a
// ForAnyValue:StringEquals on the one and a ForAnyValue:StringLike on the
// other, though no one value meets both. Read as one value meeting both,
// the statement would admit nobody, exactly. Each is not evaluated, with
// its own sentence, and a Deny so written is not applied.
func TestTwoForAnyValueConditionsOnOneMultivaluedKeyAreNotRead(t *testing.T) {
	v := cognitoVocabulary()
	two := `, "ForAnyValue:StringEquals": {"` + cognitoHost + `:amr": "authenticated"}, "ForAnyValue:StringLike": {"` + cognitoHost + `:Amr": "graph.facebook.com"}`
	gs := mustParse(t, identityPool("Allow", two)).Grants(role, v)
	if len(gs) != 1 || gs[0].Admits.String() != `{amr=?("several set conditions"), aud="`+cognitoPool+`"}` || gs[0].Exact() || !hasCaveatOn(gs[0], "amr") {
		t.Fatalf("two ForAnyValue conditions on amr: %+v", gs)
	}
	for _, w := range []struct{ operator, key string }{{"ForAnyValue:StringEquals", cognitoHost + ":amr"}, {"ForAnyValue:StringLike", cognitoHost + ":Amr"}} {
		want := w.operator + ` on amr is one of several ForAnyValue conditions on the multivalued condition key "` + cognitoHost + `:amr", each of which a different value of the request may meet, which this parser does not model, so the claim is not constrained`
		if !slices.ContainsFunc(gs[0].Anomalies, func(a trust.Anomaly) bool {
			return a.Kind == trust.Unmodelled && a.Claim == "amr" && a.Construct == w.operator && a.Message == want
		}) {
			t.Errorf("no anomaly says %q: %+v", want, gs[0].Anomalies)
		}
	}
	for _, amr := range []string{"authenticated", "graph.facebook.com", "unauthenticated"} {
		if !gs[0].Admits.Admits(token{"aud": cognitoPool, "amr": amr}) {
			t.Errorf("a token whose amr holds %s is refused: %s", amr, gs[0].Admits)
		}
	}
	if deny := mustParse(t, identityPool("Deny", two)).Grants(role, v); len(deny) != 1 || !deny[0].Admits.IsEmpty() || deny[0].Exact() {
		t.Errorf("a Deny of two ForAnyValue conditions on amr is applied: %+v", deny)
	}
	// the statement's other conditions say which conditions were not read
	r := mustParse(t, identityPool("Allow", two)).Read(role, v)
	unread, _, found := r.Unread(0, r.Written[0], "https://"+cognitoHost)
	if !found || len(unread) != 2 || slices.ContainsFunc(unread, func(c Condition) bool { return c.Key == cognitoHost+":aud" }) {
		t.Errorf("Unread = %+v, %v; want the two conditions on amr", unread, found)
	}
	// one ForAnyValue condition beside a plain operator on the same key is
	// still read, the plain operator not: the claim is at most the values
	// the ForAnyValue condition names
	beside := mustParse(t, identityPool("Allow", `, "ForAnyValue:StringLike": {"`+cognitoHost+`:amr": "unauthenticated"}, "StringLike": {"`+cognitoHost+`:amr": "graph.facebook.com"}`)).Grants(role, v)
	if len(beside) != 1 || beside[0].Admits.String() != `{amr="unauthenticated", aud="`+cognitoPool+`"}` || beside[0].Exact() || !hasCaveatOn(beside[0], "amr") {
		t.Errorf("a ForAnyValue condition beside a plain operator on amr: %+v", beside)
	}
}

// TestOtherSetFormsOnAMultivaluedKeyReadAsBefore: ForAnyValue with a
// negated or a case-folding operator, ForAnyValue with IfExists, and
// ForAllValues keep their sentences on a multivalued key; ForAnyValue on a
// key the census does not document as multivalued keeps its own, since
// the census records no key as holding one value.
func TestOtherSetFormsOnAMultivaluedKeyReadAsBefore(t *testing.T) {
	v := cognitoVocabulary()
	for _, c := range []struct{ operator, claim, want string }{
		{"ForAnyValue:StringNotEquals", "amr", "ForAnyValue:StringNotEquals on amr compares a set of request values, which this parser does not model, so the claim is not constrained"},
		{"ForAnyValue:StringNotLike", "amr", "ForAnyValue:StringNotLike on amr compares a set of request values, which this parser does not model, so the claim is not constrained"},
		{"ForAnyValue:StringEqualsIgnoreCase", "amr", "ForAnyValue:StringEqualsIgnoreCase on amr compares a set of request values, which this parser does not model, so the claim is not constrained"},
		{"ForAnyValue:ArnLike", "amr", "ForAnyValue:ArnLike on amr compares a set of request values, which this parser does not model, so the claim is not constrained"},
		{"ForAnyValue:StringLikeIfExists", "amr", "ForAnyValue:StringLikeIfExists on amr passes when the claim is absent, so it does not restrict what it looks like it restricts"},
		{"ForAllValues:StringEquals", "amr", "ForAllValues:StringEquals on amr passes when the claim is absent, so it does not restrict what it looks like it restricts"},
		{"ForAnyValue:StringEquals", "sub", "ForAnyValue:StringEquals on sub compares a set of request values, which this parser does not model, so the claim is not constrained"},
	} {
		g := mustParse(t, identityPool("Allow", `, "`+c.operator+`": {"`+cognitoHost+`:`+c.claim+`": "unauthenticated"}`)).Grants(role, v)
		if len(g) != 1 || g[0].Exact() || !hasCaveatOn(g[0], trust.ClaimKey(c.claim)) {
			t.Errorf("%s on %s: %+v", c.operator, c.claim, g)
			continue
		}
		if a, ok := findAnomaly(g[0], trust.Unmodelled, c.operator); !ok || a.Message != c.want {
			t.Errorf("%s on %s: anomaly = %+v, %v; want %q", c.operator, c.claim, a, ok, c.want)
		}
	}
}

func TestNegatedAndIgnoreCaseOperatorsAreUnknown(t *testing.T) {
	messages := map[string]string{
		"StringNotEquals":           "StringNotEquals on sub admits every value but the ones listed and passes when the claim is absent; this parser does not model complements, so the claim is not constrained",
		"StringNotLike":             "StringNotLike on sub admits every value but the ones listed and passes when the claim is absent; this parser does not model complements, so the claim is not constrained",
		"StringNotEqualsIgnoreCase": "StringNotEqualsIgnoreCase on sub admits every value but the ones listed and passes when the claim is absent; this parser does not model complements, so the claim is not constrained",
	}
	for op, want := range messages {
		g := oneGrant(t, github(`{"StringEquals": {"`+gh("aud")+`": "sts.amazonaws.com"}, "`+op+`": {"`+gh("sub")+`": "`+mainBranch+`"}}`))
		if g.Admits.String() != `{aud="sts.amazonaws.com", sub=?("`+op+`")}` || g.Exact() || !hasCaveatOn(g, "sub") {
			t.Errorf("%s: Admits = %s, exact %v", op, g.Admits, g.Exact())
		}
		if a, ok := findAnomaly(g, trust.Unmodelled, op); !ok || a.Claim != "sub" || a.Message != want {
			t.Errorf("%s: anomaly = %+v, %v", op, a, ok)
		}
	}
	// StringEqualsIgnoreCase is read on sub alone; on any other key the
	// claim is not constrained.
	g := oneGrant(t, github(`{"StringEqualsIgnoreCase": {"`+gh("aud")+`": "STS.amazonaws.com"}, "StringEquals": {"`+gh("sub")+`": "`+mainBranch+`"}}`))
	if g.Admits.String() != `{aud=?("StringEqualsIgnoreCase"), sub="`+mainBranch+`"}` || g.Exact() || !hasCaveatOn(g, "aud") {
		t.Errorf("StringEqualsIgnoreCase on aud: Admits = %s, exact %v", g.Admits, g.Exact())
	}
	want := "StringEqualsIgnoreCase on aud matches the value in any casing, which this parser cannot express, so the claim is not constrained"
	if a, ok := findAnomaly(g, trust.Unmodelled, "StringEqualsIgnoreCase"); !ok || a.Claim != "aud" || a.Message != want {
		t.Errorf("StringEqualsIgnoreCase on aud: anomaly = %+v, %v", a, ok)
	}
}

// TestAListedValueMeetsAMatchIgnoringCaseInUnknown: the Kelvin sign folds to
// k in the folding tables and AWS documents no folding, so whether it is
// among the values a match ignoring case of k takes is not known, and the
// claim the two conditions share is Unknown with an anomaly saying why.
func TestAListedValueMeetsAMatchIgnoringCaseInUnknown(t *testing.T) {
	g := oneGrant(t, github(`{"StringEquals": {"`+gh("aud")+`": "sts.amazonaws.com", "`+gh("sub")+`": "repo:acme/\u212a"}, "StringEqualsIgnoreCase": {"`+gh("sub")+`": "repo:acme/k"}}`))
	if g.Exact() || !hasCaveatOn(g, "sub") {
		t.Fatalf("Admits = %s, exact %v; want sub Unknown with a caveat", g.Admits, g.Exact())
	}
	want := `the conditions on sub meet where whether "repo:acme/\u212a" is among `
	a, ok := findAnomaly(g, trust.Unmodelled, "StringEqualsIgnoreCase")
	if !ok || a.Claim != "sub" || a.Source != "statement[0].Condition" || !strings.HasPrefix(a.Message, want) {
		t.Errorf("anomaly = %+v, %v; want one on sub beginning %q", a, ok, want)
	}
}

// TestAConditionTooLargeToReadInTimeIsUnknown: a StringLike of 150 patterns
// meets a StringEqualsIgnoreCase of 200 values on sub in 30,000 pairs, none
// of which this parser decides, and each is a member of the claim's set and
// of the answer, whose time and memory grow with them. A trust policy is
// input on a runner that reads it, so the meets of one document make no
// more than 30,000 pairs together: a condition whose meet would make more
// is not read, with a note saying it is too large to read in time, and the
// claim keeps what the conditions before it say, an upper bound. One value
// more is such a condition; at 30,000 pairs the conditions read as before.
func TestAConditionTooLargeToReadInTimeIsUnknown(t *testing.T) {
	patternsWritten, patterns := writtenList("*a%d", 150)
	like := joinedOf(patterns, eval.Glob)
	underWritten, under := writtenList("b%d", 200)
	read := oneGrant(t, likeBesideAnyCase(githubProvider, patternsWritten, underWritten))
	if want := `{aud="sts.amazonaws.com", sub=` + like.Meet(joinedOf(under, eval.IgnoringCase)).String() + `}`; read.Admits.String() != want || !read.Exact() {
		t.Errorf("150 patterns and 200 values: exact %v; want the meet of the two lists, exact", read.Exact())
	}
	if _, ok := findAnomaly(read, trust.Unmodelled, "StringEqualsIgnoreCase"); ok {
		t.Errorf("150 patterns and 200 values: an anomaly on StringEqualsIgnoreCase, want none")
	}
	pastWritten, past := writtenList("b%d", 201)
	raw := likeBesideAnyCase(githubProvider, patternsWritten, pastWritten)
	g := oneGrant(t, raw)
	if want := `{aud="sts.amazonaws.com", sub=` + like.String() + `}`; g.Admits.String() != want || g.Exact() || !hasCaveatOn(g, "sub") {
		t.Errorf("150 patterns and 201 values: exact %v, caveat on sub %v; want the patterns alone, an upper bound, with a caveat on sub", g.Exact(), hasCaveatOn(g, "sub"))
	}
	if a, ok := findAnomaly(g, trust.Unmodelled, "StringEqualsIgnoreCase"); !ok || a.Claim != "sub" || a.Message != tooLargeOnSub || a.Source != "statement[0].Condition" {
		t.Errorf("150 patterns and 201 values: anomaly = %+v, %v; want %q on sub", a, ok, tooLargeOnSub)
	}
	d := mustParse(t, raw)
	reading := d.Read(role, vocabulary)
	grants, written := reading.Grants, reading.Written
	unread, _, found := reading.Unread(0, written[0], grants[0].Issuer)
	if !found || len(unread) != 1 || unread[0].Operator != "StringEqualsIgnoreCase" || !slices.Equal(unread[0].Values, past) {
		t.Errorf("150 patterns and 201 values: unread %d conditions, found %v; want the StringEqualsIgnoreCase alone", len(unread), found)
	}
	again := oneGrant(t, raw)
	if again.Admits.String() != g.Admits.String() || !slices.Equal(again.Anomalies, g.Anomalies) {
		t.Errorf("150 patterns and 201 values read twice read differently")
	}
}

// TestADocumentsMeetsShareOneBudget: a statement is read once for every
// principal it names, so twenty GitHub providers beside a StringLike of 100
// patterns and a StringEqualsIgnoreCase of 100 values on sub are twenty
// meets of 10,000 pairs, which the 30,000 of the document's budget does
// not cover. The budget is spent in the order the document is written: the
// first three providers' conditions are read, and each later provider's
// StringEqualsIgnoreCase is not, with the same note, and is listed as
// unread, its sub the patterns alone. Read twice, the document reads alike.
func TestADocumentsMeetsShareOneBudget(t *testing.T) {
	patternsWritten, patterns := writtenList("*a%d", 100)
	valuesWritten, values := writtenList("b%d", 100)
	like := joinedOf(patterns, eval.Glob)
	met := like.Meet(joinedOf(values, eval.IgnoringCase))
	providers := make([]string, 20)
	for i := range providers {
		providers[i] = fmt.Sprintf("arn:aws:iam::%012d:oidc-provider/%s", 111122220000+i, githubHost)
	}
	quoted := make([]string, len(providers))
	for i, p := range providers {
		quoted[i] = strconv.Quote(p)
	}
	raw := likeBesideAnyCase("["+strings.Join(quoted, ", ")+"]", patternsWritten, valuesWritten)
	d := mustParse(t, raw)
	read := d.Read(role, vocabulary)
	grants, written := read.Grants, read.Written
	if len(grants) != len(providers) {
		t.Fatalf("%d grants, want one for each of the %d providers", len(grants), len(providers))
	}
	for i, g := range grants {
		at := slices.Index(providers, written[i].Text)
		unread, _, found := read.Unread(0, written[i], g.Issuer)
		_, noted := findAnomaly(g, trust.Unmodelled, "StringEqualsIgnoreCase")
		switch {
		case at < 0:
			t.Errorf("grant %d is written %q, no provider of the document", i, written[i].Text)
		case at < 3:
			if want := `{aud="sts.amazonaws.com", sub=` + met.String() + `}`; g.Admits.String() != want || !g.Exact() || noted || !found || len(unread) != 0 {
				t.Errorf("provider %d of 20: exact %v, noted %v, %d unread; want the meet of the two lists, exact and read", at+1, g.Exact(), noted, len(unread))
			}
		default:
			a, _ := findAnomaly(g, trust.Unmodelled, "StringEqualsIgnoreCase")
			if want := `{aud="sts.amazonaws.com", sub=` + like.String() + `}`; g.Admits.String() != want || g.Exact() || a.Message != tooLargeOnSub || !found || len(unread) != 1 || !slices.Equal(unread[0].Values, values) {
				t.Errorf("provider %d of 20: exact %v, note %q, %d unread; want the patterns alone with the note and the StringEqualsIgnoreCase unread", at+1, g.Exact(), a.Message, len(unread))
			}
		}
	}
	again, _ := d.GrantsWritten(role, vocabulary)
	for i := range grants {
		if again[i].Admits.String() != grants[i].Admits.String() || !slices.Equal(again[i].Anomalies, grants[i].Anomalies) {
			t.Errorf("grant %d read twice reads differently", i)
		}
	}
}

// tooLargeOnSub is the note on a StringEqualsIgnoreCase on sub too large to
// read in time.
const tooLargeOnSub = "StringEqualsIgnoreCase on sub is too large to read in time beside the other conditions on sub, so sub is read without it"

// writtenList is n values made by format from 0 up, as a JSON list and as
// the values.
func writtenList(format string, n int) (string, []string) {
	values := make([]string, n)
	quoted := make([]string, n)
	for i := range n {
		values[i] = fmt.Sprintf(format, i)
		quoted[i] = strconv.Quote(values[i])
	}
	return "[" + strings.Join(quoted, ", ") + "]", values
}

// joinedOf is the union of each value read by read.
func joinedOf(values []string, read func(string) eval.StringSet) eval.StringSet {
	set := eval.None()
	for _, v := range values {
		set = set.Join(read(v))
	}
	return set
}

// likeBesideAnyCase is an Allow for federated, a provider or a JSON list
// of them, with aud and a StringLike of patterns then a
// StringEqualsIgnoreCase of values on sub.
func likeBesideAnyCase(federated, patterns, values string) string {
	if !strings.HasPrefix(federated, "[") {
		federated = strconv.Quote(federated)
	}
	return statement(`"Effect": "Allow", "Principal": {"Federated": ` + federated + `}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {"` + gh("aud") + `": "sts.amazonaws.com"}, "StringLike": {"` + gh("sub") + `": ` + patterns + `}, "StringEqualsIgnoreCase": {"` + gh("sub") + `": ` + values + `}}`)
}

// TestStringEqualsIgnoreCaseAdmitsTheValueInAnyASCIICasing: on sub, the
// operator admits the value in every ASCII letter casing and nothing else,
// one set however the policy cases it; several values are any of them. A
// value holding a letter outside ASCII with case variants of its own stays
// Unknown, since AWS documents no folding for it.
func TestStringEqualsIgnoreCaseAdmitsTheValueInAnyASCIICasing(t *testing.T) {
	for _, written := range []string{mainBranch, "REPO:Acme/INFRA:ref:refs/heads/Main"} {
		g := oneGrant(t, github(`{"StringEquals": {"`+gh("aud")+`": "sts.amazonaws.com"}, "StringEqualsIgnoreCase": {"`+gh("sub")+`": "`+written+`"}}`))
		if want := `{aud="sts.amazonaws.com", sub=anycase:"repo:acme/infra:ref:refs/heads/main"}`; g.Admits.String() != want || !g.Exact() || hasCaveatOn(g, "sub") {
			t.Errorf("%s: Admits = %s, exact %v; want %s, exact", written, g.Admits, g.Exact(), want)
		}
		for sub, want := range map[string]bool{
			mainBranch:                             true,
			"repo:ACME/Infra:REF:refs/heads/MAIN":  true,
			"repo:acme/infra:ref:refs/heads/mainx": false,
			"repo:acme/infra:ref:refs/heads/mai":   false,
			"repo:acme/other:ref:refs/heads/main":  false,
		} {
			if got := g.Admits.Admits(token{"aud": "sts.amazonaws.com", "sub": sub}); got != want {
				t.Errorf("%s: admits sub %q = %v, want %v", written, sub, got, want)
			}
		}
	}
	several := oneGrant(t, github(`{"StringEquals": {"`+gh("aud")+`": "sts.amazonaws.com"}, "StringEqualsIgnoreCase": {"`+gh("sub")+`": ["`+mainBranch+`", "repo:acme/web:ref:refs/heads/main"]}}`))
	if !several.Exact() || !several.Admits.Admits(token{"aud": "sts.amazonaws.com", "sub": "repo:Acme/Web:ref:refs/heads/main"}) || several.Admits.Admits(token{"aud": "sts.amazonaws.com", "sub": "repo:acme/api:ref:refs/heads/main"}) {
		t.Errorf("several values: Admits = %s, exact %v", several.Admits, several.Exact())
	}
	beyond := oneGrant(t, github(`{"StringEquals": {"`+gh("aud")+`": "sts.amazonaws.com"}, "StringEqualsIgnoreCase": {"`+gh("sub")+`": "repo:acme/caf\u00e9:ref:refs/heads/main"}}`))
	if beyond.Admits.String() != `{aud="sts.amazonaws.com", sub=?("StringEqualsIgnoreCase")}` || beyond.Exact() || !hasCaveatOn(beyond, "sub") {
		t.Errorf("a letter outside ASCII: Admits = %s, exact %v", beyond.Admits, beyond.Exact())
	}
	want := `the value "repo:acme/caf\u00e9:ref:refs/heads/main" on sub holds a letter outside ASCII with case variants of its own; AWS documents no folding for it, so which values StringEqualsIgnoreCase matches is not known and the claim is not constrained`
	if a, ok := findAnomaly(beyond, trust.Unmodelled, "StringEqualsIgnoreCase"); !ok || a.Claim != "sub" || a.Message != want {
		t.Errorf("a letter outside ASCII: anomaly = %+v, %v", a, ok)
	}
}

// TestARequestLetterOutsideASCIIMayFoldOntoTheValue: how AWS folds a letter
// outside ASCII is not documented, so a request value holding one with case
// variants of its own is admitted when that letter, read as any run of
// characters, spells the value. The read is wider than AWS's may be, never
// narrower.
func TestARequestLetterOutsideASCIIMayFoldOntoTheValue(t *testing.T) {
	g := oneGrant(t, github(`{"StringEquals": {"`+gh("aud")+`": "sts.amazonaws.com"}, "StringEqualsIgnoreCase": {"`+gh("sub")+`": "`+mainBranch+`"}}`))
	for sub, want := range map[string]bool{
		"repo:acme/infra:ref:ref\u017f/heads/main":   true,
		"repo:acme/infra:ref:\u017f":                 true,
		"repo:acme/infra:ref:ref\u017f/heads/mainx":  false,
		"repo:other/infra:ref:ref\u017f/heads/main":  false,
		"repo:acme/infra:ref:refs/heads/main\u00e9x": false,
	} {
		if got := g.Admits.Admits(token{"aud": "sts.amazonaws.com", "sub": sub}); got != want {
			t.Errorf("admits sub %q = %v, want %v", sub, got, want)
		}
	}
}

// TestMisShapedLeavesAreUnknown: a value that is not a string or a list of
// strings, at any depth of the condition block, is Unknown with a sentence
// naming the JSON type met and quoting the source.
func TestMisShapedLeavesAreUnknown(t *testing.T) {
	claimLevel := []struct {
		value string
		want  string
	}{
		{`123`, "StringEquals on sub has a value that is a number (123) where a string or a list of strings is expected, so the claim is not constrained"},
		{`null`, "StringEquals on sub has a value that is null (null) where a string or a list of strings is expected, so the claim is not constrained"},
		{`{"x": 1}`, `StringEquals on sub has a value that is an object ({"x": 1}) where a string or a list of strings is expected, so the claim is not constrained`},
		{`true`, "StringEquals on sub has a value that is a boolean (true) where a string or a list of strings is expected, so the claim is not constrained"},
		{`["a", 1]`, "StringEquals on sub lists a number (1) where a string is expected, so the claim is not constrained"},
		{`[["a"]]`, `StringEquals on sub lists a list (["a"]) where a string is expected, so the claim is not constrained`},
	}
	for _, c := range claimLevel {
		g := oneGrant(t, github(`{"StringEquals": {"`+gh("aud")+`": "sts.amazonaws.com", "`+gh("sub")+`": `+c.value+`}}`))
		if g.Admits.String() != `{aud="sts.amazonaws.com", sub=?("StringEquals")}` || g.Exact() || !hasCaveatOn(g, "sub") {
			t.Errorf("%s: Admits = %s, exact %v", c.value, g.Admits, g.Exact())
		}
		if a, ok := findAnomaly(g, Malformed, "StringEquals"); !ok || a.Claim != "sub" || a.Message != c.want {
			t.Errorf("%s: anomaly = %+v, %v", c.value, a, ok)
		}
	}
	statementLevel := []struct {
		condition string
		want      string
	}{
		{`"x"`, `Condition is a string ("x"), not an object, so what it requires is not known`},
		{`[]`, `Condition is a list ([]), not an object, so what it requires is not known`},
		{`{"StringEquals": "x"}`, `the operator block StringEquals is a string ("x"), not an object, so what it requires is not known`},
		{`{"StringEquals": ["a"]}`, `the operator block StringEquals is a list (["a"]), not an object, so what it requires is not known`},
	}
	for _, c := range statementLevel {
		g := oneGrant(t, github(c.condition))
		if !g.Admits.IsTop() || g.Exact() || !hasCaveatOn(g, "") {
			t.Errorf("%s: Admits = %s, exact %v, caveats %v; want everything with a whole-grant caveat", c.condition, g.Admits, g.Exact(), g.Admits.Caveats())
		}
		if !slices.ContainsFunc(g.Anomalies, func(a trust.Anomaly) bool {
			return a.Kind == Malformed && a.Message == c.want && a.Source == "statement[0].Condition"
		}) {
			t.Errorf("%s: anomalies %v lack %q", c.condition, g.Anomalies, c.want)
		}
	}
	// A long value is quoted truncated, so a sentence stays a sentence.
	long := oneGrant(t, github(`{"StringEquals": {"`+gh("sub")+`": {"padding": "`+strings.Repeat("x", 200)+`"}}}`))
	if a, ok := findAnomaly(long, Malformed, "StringEquals"); !ok || len(a.Message) > 200 || !strings.Contains(a.Message, "...)") {
		t.Errorf("long value: anomaly = %+v, %v", a, ok)
	}
}

// TestRequestContextKeysAreUnknown: aws: and sts: keys describe the request,
// not the token. A token carries no such claim, so a real constraint on one
// would reject every token; Unknown with an anomaly is the sound reading.
func TestRequestContextKeysAreUnknown(t *testing.T) {
	g := oneGrant(t, github(`{"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}, "StringEquals": {"sts:ExternalId": "x", "`+gh("aud")+`": "sts.amazonaws.com"}}`))
	if want := `{aud="sts.amazonaws.com", aws:sourceip=?("IpAddress", "aws:sourceip"), sts:externalid=?("sts:externalid")}`; g.Admits.String() != want || g.Exact() {
		t.Fatalf("Admits = %s, exact %v; want %s inexact", g.Admits, g.Exact(), want)
	}
	for key, claim := range map[string]trust.ClaimKey{"aws:SourceIp": "aws:sourceip", "sts:ExternalId": "sts:externalid"} {
		if !hasCaveatOn(g, claim) {
			t.Errorf("%s is Unknown without a caveat", claim)
		}
		a, ok := findAnomaly(g, trust.Unmodelled, key)
		if !ok || a.Claim != claim || a.Message != `the condition key "`+key+`" is a fact about the request, not a claim of the token, so this parser does not evaluate it and the claim is not constrained` {
			t.Errorf("%s: anomaly = %+v, %v", key, a, ok)
		}
	}
	if !g.Admits.Admits(token{"aud": "sts.amazonaws.com"}) {
		t.Errorf("a token without request-context claims is admitted")
	}
}

// TestForeignProviderKeysStayVerbatim: a statement with two federated
// providers projects one grant each, and each grant keeps the other
// provider's keys as written. The token of one provider never carries the
// other's keys, so those terms admit nothing through it, which is what AWS
// does with a positive operator on an absent key.
func TestForeignProviderKeysStayVerbatim(t *testing.T) {
	const gitlab = "arn:aws:iam::123456789012:oidc-provider/gitlab.com"
	raw := statement(`"Effect": "Allow",
		"Principal": {"Federated": ["` + githubProvider + `", "` + gitlab + `"]},
		"Action": "sts:AssumeRoleWithWebIdentity",
		"Condition": {
			"StringEquals": {"` + gh("aud") + `": "sts.amazonaws.com", "gitlab.com:aud": "https://gitlab.com"},
			"StringLike": {"` + gh("sub") + `": "repo:acme/*", "gitlab.com:sub": "project_path:acme/*"}
		}`)
	gs := mustParse(t, raw).Grants(role, LowercaseVocabulary(githubIssuer, "https://gitlab.com"))
	if len(gs) != 2 {
		t.Fatalf("%d grants, want one per provider", len(gs))
	}
	var githubGrant, gitlabGrant trust.Grant
	for _, g := range gs {
		switch g.Issuer {
		case githubIssuer:
			githubGrant = g
		case "https://gitlab.com":
			gitlabGrant = g
		default:
			t.Fatalf("unexpected issuer %q", g.Issuer)
		}
	}
	wantGitHub := `{aud="sts.amazonaws.com", gitlab.com:aud="https://gitlab.com", gitlab.com:sub=like:"project_path:acme/*", sub=like:"repo:acme/*"}`
	if githubGrant.Admits.String() != wantGitHub || !githubGrant.Exact() {
		t.Errorf("GitHub grant = %s, exact %v; want %s", githubGrant.Admits, githubGrant.Exact(), wantGitHub)
	}
	wantGitLab := `{aud="https://gitlab.com", sub=like:"project_path:acme/*", token.actions.githubusercontent.com:aud="sts.amazonaws.com", token.actions.githubusercontent.com:sub=like:"repo:acme/*"}`
	if gitlabGrant.Admits.String() != wantGitLab || !gitlabGrant.Exact() {
		t.Errorf("GitLab grant = %s, exact %v; want %s", gitlabGrant.Admits, gitlabGrant.Exact(), wantGitLab)
	}
	if githubGrant.Admits.Admits(token{"aud": "sts.amazonaws.com", "sub": "repo:acme/infra"}) {
		t.Errorf("a GitHub token lacks the GitLab keys, so this statement admits none")
	}
	if githubGrant.Admits.IsEmpty() {
		t.Errorf("that is not proven emptiness; IsEmpty must stay false")
	}
	// Under a vacuous operator a foreign key widens like any other.
	g := oneGrant(t, github(`{"ForAllValues:StringLike": {"gitlab.com:sub": "project_path:acme/*"}}`))
	if !g.Admits.IsTop() || g.Exact() || !hasCaveatOn(g, "gitlab.com:sub") {
		t.Errorf("foreign key under ForAllValues: %s, caveats %v", g.Admits, g.Admits.Caveats())
	}
}

// TestIssuerIdentifiersWithPathsAndPorts: the identifier after
// oidc-provider/ is a host, possibly with a path or a port, and a
// condition key belongs to this principal exactly when it starts with that
// identifier and a colon, compared without regard to ASCII case.
func TestIssuerIdentifiersWithPathsAndPorts(t *testing.T) {
	const circle = "https://oidc.circleci.com/org/2C3F7A0E"
	g := mustParse(t, statement(`"Effect": "Allow",
		"Principal": {"Federated": "arn:aws:iam::123456789012:oidc-provider/oidc.circleci.com/org/2C3F7A0E"},
		"Action": "sts:AssumeRoleWithWebIdentity",
		"Condition": {"StringEquals": {
			"oidc.circleci.com/org/2c3f7a0e:sub": "x",
			"OIDC.CircleCI.com/org/2C3F7A0E:aud": "y",
			"oidc.circleci.com/org/ffffffff:sub": "z"
		}}`)).Grants(role, LowercaseVocabulary(circle))
	if len(g) != 1 || g[0].Issuer != circle {
		t.Fatalf("grants = %+v; want the issuer with its path, case kept", g)
	}
	if want := `{aud="y", oidc.circleci.com/org/ffffffff:sub="z", sub="x"}`; g[0].Admits.String() != want || !g[0].Exact() {
		t.Errorf("Admits = %s, want %s: this org's keys are its claims, the other org's key stays foreign", g[0].Admits, want)
	}
	port := mustParse(t, statement(`"Effect": "Allow",
		"Principal": {"Federated": "arn:aws:iam::123456789012:oidc-provider/gitlab.example.com:8443"},
		"Action": "sts:AssumeRoleWithWebIdentity",
		"Condition": {"StringEquals": {"gitlab.example.com:8443:sub": "x"}}`)).Grants(role, LowercaseVocabulary("https://gitlab.example.com:8443"))
	if len(port) != 1 || port[0].Issuer != "https://gitlab.example.com:8443" || port[0].Admits.String() != `{sub="x"}` {
		t.Errorf("port: grants = %+v", port)
	}
	for _, partition := range []string{"aws", "aws-cn", "aws-us-gov"} {
		g := oneGrant(t, statement(`"Effect": "Allow", "Principal": {"Federated": "arn:`+partition+`:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"}, "Action": "sts:AssumeRoleWithWebIdentity"`))
		if g.Issuer != githubIssuer {
			t.Errorf("partition %s: issuer %q", partition, g.Issuer)
		}
	}
	// Not an ARN at all: a bare provider name, whatever it looks like.
	spoof := oneGrant(t, statement(`"Effect": "Allow", "Principal": {"Federated": "https://evil.example/oidc-provider/token.actions.githubusercontent.com"}, "Action": "sts:AssumeRoleWithWebIdentity"`))
	if spoof.Issuer != "https://evil.example/oidc-provider/token.actions.githubusercontent.com" {
		t.Errorf("a URL that is not an ARN names the host it names: %q", spoof.Issuer)
	}
}

// TestProviderNameIsTheKeyPrefixAsWritten: AWS forms a provider's condition
// keys from the provider's name as registered, and a provider created from
// an issuer URL that ends in a slash keeps the slash. The registry key
// drops it, so the prefix a key is matched against is the name as written
// in the principal, not the issuer.
func TestProviderNameIsTheKeyPrefixAsWritten(t *testing.T) {
	const auth0 = trust.IssuerRef("https://acme.eu.auth0.com")
	raw := string(readPolicy(t, "24-provider-name-with-a-trailing-slash"))
	gs := mustParse(t, raw).Grants(role, LowercaseVocabulary(githubIssuer, auth0))
	if len(gs) != 2 {
		t.Fatalf("%d grants, want 2", len(gs))
	}
	slash := bySid(gs, "ProviderRegisteredWithATrailingSlash")
	if len(slash) != 1 || slash[0].Issuer != auth0 || slash[0].Admits.String() != `{aud="AbCdEf0123456789"}` || !slash[0].Exact() {
		t.Errorf("provider registered with a trailing slash: %+v; want its aud as the claim, exactly, on the registry issuer", slash)
	}
	if len(slash) == 1 && !slash[0].Admits.Admits(token{"aud": "AbCdEf0123456789"}) {
		t.Errorf("the token AWS admits is admitted")
	}
	// Which key the one without the slash is, no page says: it is not read as
	// the provider's own, nor as another's, whatever the statement's Sid says.
	without := bySid(gs, "KeyWithoutTheSlashNamesAnotherProvider")
	if len(without) != 1 || without[0].Issuer != auth0 || !without[0].Admits.IsTop() || without[0].Exact() || !hasCaveatOn(without[0], "acme.eu.auth0.com:aud") {
		t.Errorf("key without the slash: %+v; want everything, declared, with a caveat on the key", without)
	}
	// Without the vocabulary the claim is Unknown and the anomaly names the
	// key with its slash.
	unknown := bySid(mustParse(t, raw).Grants(role, vocabulary), "ProviderRegisteredWithATrailingSlash")
	if len(unknown) != 1 || !unknown[0].Admits.IsTop() || unknown[0].Exact() || !hasCaveatOn(unknown[0], "aud") {
		t.Errorf("without the vocabulary: %+v", unknown)
	}
	if a, ok := findAnomaly(unknown[0], trust.Unmodelled, "acme.eu.auth0.com/:aud"); !ok || a.Claim != "aud" {
		t.Errorf("without the vocabulary: anomaly = %+v, %v", a, ok)
	}
	// A path with a trailing slash, and a bare provider name with one.
	for _, c := range []struct{ identifier, issuer string }{
		{"login.example.com/tenant/", "https://login.example.com/tenant"},
		{"login.example.com/", "https://login.example.com"},
	} {
		for _, principal := range []string{"arn:aws:iam::123456789012:oidc-provider/" + c.identifier, c.identifier} {
			g := mustParse(t, statement(`"Effect": "Allow", "Principal": {"Federated": "`+principal+`"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {"`+c.identifier+`:sub": "alice"}}`)).Grants(role, LowercaseVocabulary(trust.IssuerRef(c.issuer)))
			if len(g) != 1 || g[0].Issuer != trust.IssuerRef(c.issuer) || g[0].Admits.String() != `{sub="alice"}` || !g[0].Exact() {
				t.Errorf("%s: grants = %+v; want {sub=\"alice\"} on %s", principal, g, c.issuer)
			}
		}
	}
}

// notToldSentence is the sentence of a key whose provider may be the
// principal's or another, each as it is written, and notToldWords its end.
// It is of the two names where one colon parts the key's from a claim, and
// otherwise of where the key's name ends. Of an ARN it gives what follows the
// account, which is nobody's to print.
func notToldSentence(key, principal string) string {
	if _, provider, ok := strings.Cut(principal, ":oidc-provider/"); ok {
		principal = "oidc-provider/" + provider
	}
	key, principal = strconv.QuoteToASCII(key), strconv.QuoteToASCII(principal)
	if oneClaim.MatchString(fold(key)) {
		return `the provider named in the condition key ` + key + ` and the principal's, ` + principal + `, are not written alike, and no AWS page read says whether a key written otherwise than a provider's name names it` + notToldWords
	}
	return `where the provider's name ends in the condition key ` + key + ` cannot be told, beside the principal's provider ` + principal + notToldWords
}

const notToldWords = `, so whether the key is of the principal's provider is not known and the claim is not constrained`

// oneClaim is a quoted key with one colon and, after it, a claim that no
// port begins.
var oneClaim = regexp.MustCompile(`^"[^:]*:[0-9]*[a-z_~-]([a-z0-9._~-]*[a-z0-9_~-])?"$`)

// notTold reports whether a caveat says so.
func notTold(c eval.Caveat) bool { return strings.HasSuffix(c.Reason, notToldWords) }

// providerARN is the ARN of the OIDC provider of that name.
func providerARN(provider string) string {
	return "arn:aws:iam::111122223333:oidc-provider/" + provider
}

// federated is an Allow, or whatever effect says, for the OIDC provider of
// that name, under condition.
func federated(effect, provider, condition string) string {
	return statement(`"Effect": "` + effect + `", "Principal": {"Federated": "` + providerARN(provider) + `"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": ` + condition)
}

// contradicting are two conditions on key that no one value meets.
func contradicting(key string) string {
	return `{"StringEquals": {"` + key + `": "one"}, "StringLike": {"` + key + `": "two*"}}`
}

// TestAProviderNotNamedPlainlyIsNotKnown: where a condition key and the
// principal write two names of providers and one of them is not a plain host
// and path, the key may be of the principal's provider or of another, as no
// page of AWS says. A port, a slash at the end, a dot at the end of the host
// or of a segment, a slash doubled, an escape, and an escape of an escape, a
// query, a fragment, a user's name and white space are not plain, on the
// principal as on the key, whatever the other writes. Such a key was read as
// another provider's, so two conditions on it that no one value meets
// admitted nobody, exactly. It is read as not known for one condition as for
// two, on any claim, and the note names the key and the principal.
func TestAProviderNotNamedPlainlyIsNotKnown(t *testing.T) {
	const idp, tenant = trust.IssuerRef("https://idp.example.com"), trust.IssuerRef("https://idp.example.com/Tenant")
	// as the census does, it documents no key that holds a colon of its own
	lower := LowercaseVocabulary(githubIssuer, idp, tenant)
	known := func(issuer trust.IssuerRef, key string) (trust.ClaimKey, KeyReading) {
		if strings.Contains(key, ":") {
			return "", KeyNotDocumented
		}
		return lower(issuer, key)
	}
	for _, c := range []struct{ name, principal, key string }{
		{"a slash on the principal alone", "idp.example.com/", "idp.example.com"},
		{"a slash on the key alone", "idp.example.com", "idp.example.com/"},
		{"two slashes on the principal", "idp.example.com//", "idp.example.com"},
		{"two slashes on the principal and one on the key", "idp.example.com//", "idp.example.com/"},
		{"three slashes on the principal", "idp.example.com///", "idp.example.com"},
		{"two slashes on the key", "idp.example.com", "idp.example.com//"},
		{"a slash after a path on the principal", "idp.example.com/Tenant/", "idp.example.com/Tenant"},
		{"a slash after a path on the key", "idp.example.com/Tenant", "idp.example.com/Tenant/"},
		{"two slashes after a path on the principal", "idp.example.com/Tenant//", "idp.example.com/Tenant"},
		{"two slashes after a path on the key", "idp.example.com/Tenant", "idp.example.com/Tenant//"},
		{"a slash and the path in another case", "idp.example.com/Tenant/", "idp.example.com/tenant"},
		{"a slash and the host in another case", "IDP.example.com/", "idp.Example.com"},
		{"a scheme on the principal", "https://idp.example.com", "idp.example.com"},
		{"a scheme and a slash on the principal", "https://idp.example.com/", "idp.example.com"},
		{"a slash after a port", "idp.example.com:8443/", "idp.example.com:8443"},
		{"GitHub's provider with a slash", githubHost + "/", githubHost},
		{"GitHub's key with a slash", githubHost, githubHost + "/"},
		{"a dot on the principal", "idp.example.com.", "idp.example.com"},
		{"a dot on the key", "idp.example.com", "idp.example.com."},
		{"a dot before a path on the principal", "idp.example.com./Tenant", "idp.example.com/Tenant"},
		{"a dot before a path on the key", "idp.example.com/Tenant", "idp.example.com./Tenant"},
		{"a dot before a port", "idp.example.com.:8443", "idp.example.com:8443"},
		{"a dot on the principal and a slash on the key", "idp.example.com.", "idp.example.com/"},
		{"a slash on the principal and a dot on the key", "idp.example.com/", "idp.example.com."},
		{"a dot and a slash on the principal", "idp.example.com./", "idp.example.com"},
		{"GitHub's provider with a dot", githubHost + ".", githubHost},
		{"GitHub's key with a dot", githubHost, githubHost + "."},
		{"a slash doubled before the path on the principal", "idp.example.com//Tenant", "idp.example.com/Tenant"},
		{"a slash doubled before the path on the key", "idp.example.com/Tenant", "idp.example.com//Tenant"},
		{"a slash doubled inside the path of the principal", "idp.example.com/one//two", "idp.example.com/one/two"},
		{"a slash doubled inside the path of the key", "idp.example.com/one/two", "idp.example.com/one//two"},
		{"three slashes inside the path", "idp.example.com/one///two", "idp.example.com/one/two"},
		{"a slash doubled in one place on the principal and in another on the key", "idp.example.com//one/two", "idp.example.com/one//two"},
		{"a slash doubled on the principal and a dot on the key", "idp.example.com/one//two", "idp.example.com./one/two"},
		{"a port on the principal", "idp.example.com:8443", "idp.example.com"},
		{"a port on the key", "idp.example.com", "idp.example.com:8443"},
		{"a port before a path on the principal", "idp.example.com:8443/a", "idp.example.com/a"},
		{"a port before a path on the key", "idp.example.com/a", "idp.example.com:8443/a"},
		{"another port", "idp.example.com:8443", "idp.example.com:9443"},
		{"a port and a slash after it on the principal", "idp.example.com:8443/", "idp.example.com"},
		{"a dot and a port on the principal", "idp.example.com.:8443", "idp.example.com"},
		{"a port with no digits on the key", "idp.example.com/a", "idp.example.com:/a"},
		{"GitHub's provider with a port", githubHost + ":443", githubHost},
		{"GitHub's key with a port", githubHost, githubHost + ":443"},
		{"two dots on the principal", "idp.example.com..", "idp.example.com"},
		{"two dots on the key", "idp.example.com", "idp.example.com.."},
		{"two dots before a path", "idp.example.com../a", "idp.example.com/a"},
		{"a path of one dot on the principal", "idp.example.com/.", "idp.example.com"},
		{"a path of one dot on the key", "idp.example.com", "idp.example.com/."},
		{"a segment of one dot at the end", "idp.example.com/one", "idp.example.com/one/."},
		{"a segment of one dot in the principal's path", "idp.example.com/one/./two", "idp.example.com/one/two"},
		{"a segment of one dot in the key's path", "idp.example.com/one/two", "idp.example.com/one/./two"},
		{"a segment of two dots in the key's path", "idp.example.com/two", "idp.example.com/one/../two"},
		{"a dot at the end of the principal's path", "idp.example.com/one.", "idp.example.com/one"},
		{"a dot at the end of the key's path", "idp.example.com/one", "idp.example.com/one."},
		{"a letter of the principal's path escaped", "idp.example.com/%61", "idp.example.com/a"},
		{"a letter of the key's path escaped", "idp.example.com/a", "idp.example.com/%61"},
		{"a letter escaped in upper-case hex", "idp.example.com/%6B", "idp.example.com/k"},
		{"a letter escaped in lower-case hex", "idp.example.com/k", "idp.example.com/%6b"},
		{"a capital escaped, against the small letter", "idp.example.com/%41", "idp.example.com/a"},
		{"a letter of the host escaped", "idp.example.com", "%69dp.example.com"},
		{"the dots of the host escaped", "idp.example.com", "idp%2Eexample%2ecom"},
		{"a slash of the principal's path escaped", "idp.example.com/one%2Ftwo", "idp.example.com/one/two"},
		{"a slash of the key's path escaped", "idp.example.com/one/two", "idp.example.com/one%2ftwo"},
		{"the slash after the host escaped", "idp.example.com/one", "idp.example.com%2Fone"},
		{"the colon before a port escaped", "idp.example.com", "idp.example.com%3A8443"},
		{"the colon before a port escaped on one side", "idp.example.com:8443", "idp.example.com%3a8443"},
		{"a slash, and a letter beyond ASCII that may be the key's", "idp.example.com/\u212a/", "idp.example.com/k"},
		{"a query on the principal", "idp.example.com/a?x=1", "idp.example.com/a"},
		{"a query on the key", "idp.example.com/a", "idp.example.com/a?x=1"},
		{"a query that is empty on the key", "idp.example.com", "idp.example.com?"},
		{"a fragment on the principal", "idp.example.com/a#x", "idp.example.com/a"},
		{"a fragment on the key", "idp.example.com/a", "idp.example.com/a#x"},
		{"a user's name on the principal", "me@idp.example.com", "idp.example.com"},
		{"a user's name on the key", "idp.example.com", "me@idp.example.com"},
		{"a user's name and password on the key", "idp.example.com", "me:pw@idp.example.com"},
		{"a user's name with a dot and a password on the key", "idp.example.com", "m.e:pw@idp.example.com"},
		{"a space on the key", "idp.example.com", "idp.example.com "},
		{"a space before the key", "idp.example.com", " idp.example.com"},
		{"an em space on the key", "idp.example.com/a", "idp.example.com\u2003/a"},
		{"a no-break space on the principal", "idp.example.com/a\u00a0", "idp.example.com/a"},
		{"a no-break space on the key", "idp.example.com/a", "idp.example.com/a\u00a0"},
		{"an escape of an escape on the principal", "idp.example.com/%2561", "idp.example.com/a"},
		{"an escape of an escape on the key", "idp.example.com/a", "idp.example.com/%2561"},
		{"a dot after a middle segment on the principal", "idp.example.com/one./two", "idp.example.com/one/two"},
		{"a dot after a middle segment on the key", "idp.example.com/one/two", "idp.example.com/one./two"},
		{"a dot that begins the host", "idp.example.com", ".idp.example.com"},
		{"an empty label inside the host", "idp.example.com", "idp..example.com"},
		{"a slash before the host", "idp.example.com", "/idp.example.com"},
		{"a scheme on the key", "idp.example.com", "https://idp.example.com"},
		{"a character an address keeps for itself", "idp.example.com/a", "idp.example.com/a;b"},
		{"an underscore in the host", "idp.example.com", "idp_x.example.com"},
		{"a percent sign that escapes nothing", "idp.example.com/a", "idp.example.com/%6"},
		{"a port that is no number", "idp.example.com/one", "idp.example.com:84a3/one"},
		{"a letter beyond ASCII", "idp.example.com", "idp.ex\u4e00mple.com"},
		// how near the names are is not asked
		{"another host with two slashes", "idp.example.com", "idp.example.org//"},
		{"another host beside two slashes", "idp.example.com//", "idp.example.org"},
		{"another host with a port on both", "idp.example.com:8443", "idp.example.org:8443"},
		{"another path beside a slash doubled", "idp.example.com/one//two", "idp.example.com/one/three"},
		{"a segment more after a slash doubled", "idp.example.com//one", "idp.example.com/one/one"},
		// a colon after the first may be a port's, or a path's that goes on
		{"a colon in the claim of another host", "idp.example.com", "idp.example.org:https"},
		{"a colon in the path, which goes back", "idp.example.com/c", "idp.example.com/a:b/../c"},
		{"digits after a colon in the path", "idp.example.com/one:8443", "idp.example.com/one"},
		{"seventy colons", "idp.example.com", "idp.example.com/" + strings.Repeat(":a", 70)},
	} {
		for _, claim := range []string{"aud", "sub"} {
			key := c.key + ":" + claim
			for form, condition := range map[string]string{
				"one condition":                   `{"StringEquals": {"` + key + `": "one"}}`,
				"two conditions no value meets":   contradicting(key),
				"an operator that is not read":    `{"StringEqualsIgnoreCase": {"` + key + `": "one"}, "StringNotEqualsIgnoreCase": {"` + key + `": "one"}}`,
				"a condition an absent key meets": `{"StringEqualsIfExists": {"` + key + `": "one"}}`,
			} {
				for _, v := range []ClaimVocabulary{known, nil} {
					gs := mustParse(t, federated("Allow", c.principal, condition)).Grants(role, v)
					if len(gs) != 1 {
						t.Fatalf("%s, %s on %s: %d grants, want 1", c.name, form, claim, len(gs))
					}
					g := gs[0]
					if !g.Admits.IsTop() || g.Exact() || !hasCaveatOn(g, trust.ClaimKey(fold(key))) {
						t.Errorf("%s, %s on %s: %s, exact %v, caveats %v; want everything, declared, with a caveat on the key", c.name, form, claim, g.Admits, g.Exact(), g.Admits.Caveats())
					}
					if a, ok := findAnomaly(g, trust.Unmodelled, key); !ok || a.Claim != trust.ClaimKey(fold(key)) || a.Message != notToldSentence(key, providerARN(c.principal)) {
						t.Errorf("%s, %s on %s: anomaly = %+v, %v; want the sentence\n%s", c.name, form, claim, a, ok, notToldSentence(key, providerARN(c.principal)))
					}
					if !slices.ContainsFunc(g.Admits.Caveats(), notTold) {
						t.Errorf("%s, %s on %s: no caveat of %v says so", c.name, form, claim, g.Admits.Caveats())
					}
				}
			}
		}
	}
}

// TestAKeyOfAnotherProviderIsReadAsItWas: where the principal and the key
// each write a plain host and path, one slash at the end of either set
// aside, a key of another host, or of another path of the same host, is
// another provider's, and conditions on it that no value meets admit nobody,
// exactly.
func TestAKeyOfAnotherProviderIsReadAsItWas(t *testing.T) {
	for _, c := range []struct{ name, principal, key string }{
		{"another host", "idp.example.com", "idp.example.org"},
		{"a subdomain on the key", "idp.example.com", "eu.idp.example.com"},
		{"a subdomain on the principal", "eu.idp.example.com", "idp.example.com"},
		{"a host that begins the same", "idp.example.com", "idp.example.co"},
		{"a host that goes on", "idp.example.com", "idp.example.com.example.org"},
		{"a host with a hyphen", "idp.example.com", "idp-2.example.com"},
		{"another host, in capitals", "IDP.example.com", "IDP.Example.ORG"},
		{"another path", "idp.example.com/one", "idp.example.com/two"},
		{"a path on the principal alone", "idp.example.com/one", "idp.example.com"},
		{"a path on the key alone", "idp.example.com", "idp.example.com/one"},
		{"a longer path", "idp.example.com/one", "idp.example.com/one/two"},
		{"a slash inside a segment of the key", "idp.example.com/onetwo", "idp.example.com/one/two"},
		{"a dot inside the path", "idp.example.com/one.two", "idp.example.com/onetwo"},
		{"two dots inside a segment", "idp.example.com/a..b", "idp.example.com/c"},
		{"a segment that begins with a dot", "idp.example.com/one", "idp.example.com/.one"},
		{"every character of a plain path", "idp.example.com/Az09-._~z", "idp.example.com/Az09-._~y"},
		{"the digits of a port without its colon", "idp.example.com", "idp.example.com8443"},
		{"GitHub's and GitLab's", githubHost, "gitlab.com"},
		// one slash at the end, as AWS documents names with
		{"another host with a slash", "idp.example.com", "idp.example.org/"},
		{"another host beside a slash", "idp.example.com/", "idp.example.org"},
		{"a slash on both", "sts.windows.net/11111111-2222-3333-4444-555555555555/", "acme.eu.auth0.com/"},
		{"a path on the key alone, a slash on the principal", "idp.example.com/", "idp.example.com/one"},
	} {
		key := c.key + ":aud"
		nobody := oneGrant(t, federated("Allow", c.principal, contradicting(key)))
		if !nobody.Admits.IsEmpty() || !nobody.Exact() || len(nobody.Anomalies) != 0 {
			t.Errorf("%s: two conditions no value meets give %s, exact %v, %+v; want nobody, exactly", c.name, nobody.Admits, nobody.Exact(), nobody.Anomalies)
		}
		one := oneGrant(t, federated("Allow", c.principal, `{"StringEquals": {"`+key+`": "one"}}`))
		if want := "{" + fold(key) + `="one"}`; one.Admits.String() != want || !one.Exact() {
			t.Errorf("%s: %s, exact %v; want %s, exactly", c.name, one.Admits, one.Exact(), want)
		}
	}
	// a claim holds slashes and dots of its own, and begins with digits
	for _, claim := range []string{"groups/a.b", "example.org/groups", "2fa", "amr"} {
		key := "idp.example.org:" + claim
		if g := oneGrant(t, federated("Allow", "idp.example.com", contradicting(key))); !g.Admits.IsEmpty() || !g.Exact() {
			t.Errorf("%s: %s, exact %v; want nobody, exactly", key, g.Admits, g.Exact())
		}
	}
}

// TestWhatFollowsTheProvidersOwnNameMayBeAPort: a key that writes the
// principal's name, a colon and then digits alone, or digits and a slash, a
// colon or another character no claim begins with, may be of a longer name
// than the principal's, one with a port. A claim that holds a slash or a
// colon further on is the provider's own.
func TestWhatFollowsTheProvidersOwnNameMayBeAPort(t *testing.T) {
	for claim, port := range map[string]bool{
		"8443:sub": true, "8443/x:aud": true, "8443": true, "8443?x:aud": true, "%38443:aud": true, ":sub": true, "/x:aud": true,
		"https://ns/claim": false, "ns:claim": false, "groups/a": false, "2fa": false, "_x": false,
	} {
		key := "idp.example.com:" + claim
		g := oneGrant(t, federated("Allow", "idp.example.com", `{"StringEquals": {"`+key+`": "one"}}`))
		if _, own := findAnomaly(g, trust.Unmodelled, key); !own || !g.Admits.IsTop() || g.Exact() || slices.ContainsFunc(g.Admits.Caveats(), notTold) != port {
			t.Errorf("%s: %s, exact %v, %v; want it not known, and whose it is not known either: %v", key, g.Admits, g.Exact(), g.Admits.Caveats(), port)
		}
	}
}

// TestAKeyThatEndsInAPortNamesNoClaim: a key of a name, a colon and digits
// alone may be a whole provider's name with its port, so it is not surely a
// claim of another provider.
func TestAKeyThatEndsInAPortNamesNoClaim(t *testing.T) {
	for key, known := range map[string]bool{"idp.example.org:443": false, "idp.example.org:": false, "idp.example.org:2fa": true} {
		g := oneGrant(t, federated("Allow", "idp.example.com", contradicting(key)))
		if g.Admits.IsEmpty() != known || slices.ContainsFunc(g.Admits.Caveats(), notTold) == known {
			t.Errorf("%s: %s, %v; want it surely another provider's: %v", key, g.Admits, g.Admits.Caveats(), known)
		}
	}
}

// TestAServicesKeyNamesNoProvider: a key with a service's name before its
// colon is a fact about the request, whatever its name is, none and one with
// a space among them, and its note names no provider. One that may hold a
// host after a scheme or a user's name is left open as a provider's.
func TestAServicesKeyNamesNoProvider(t *testing.T) {
	for key, service := range map[string]bool{
		"aws:SourceIp": true, "aws:": true, "aws:Source Ip": true, "aws:Source\u00a0Ip": true, "aws:RequestTag/a@b": true, "aws:Principal(Tag)/x": true, "sts:ExternalId ": true,
		"me:pw@idp.example.com:aud": false, "me:pw%40idp.example.com:aud": false, "https://idp.example.com:aud": false, "ftp://idp.example.com:aud": false, ":aud": false, "me@idp:aud": false,
	} {
		g := oneGrant(t, github(`{"StringEquals": {"`+key+`": "one"}}`))
		a, said := findAnomaly(g, trust.Unmodelled, key)
		want := "the condition key " + strconv.QuoteToASCII(key) + " is a fact about the request, not a claim of the token, so this parser does not evaluate it and the claim is not constrained"
		if !said || g.Exact() || (a.Message == want) != service || slices.ContainsFunc(g.Admits.Caveats(), notTold) == service {
			t.Errorf("%q: exact %v, %+v; want a fact about the request: %v", key, g.Exact(), a, service)
		}
	}
}

// TestAKeyThatBeginsAsAnARNIsNotKnown: the provider's own ARN, as it is
// copied from the policy, the path of it, and a scheme without its slashes are
// no service's key and no other provider's plain name, whose first segment is
// a host, holds a dot and ends in a label that begins with a letter, as no
// number that writes an address does. No AWS page read says what such a key
// names.
func TestAKeyThatBeginsAsAnARNIsNotKnown(t *testing.T) {
	const arn = "arn:aws:iam::111122223333:oidc-provider/"
	for _, principal := range []string{"idp.example.com", githubHost, "idp.example.com/a"} {
		for _, before := range []string{arn, "ARN:aws:iam::111122223333:oidc-provider/", "arn:aws-cn:iam::111122223333:oidc-provider/", "oidc-provider/", "OIDC-Provider/", "https:", "HTTP:", "oidc/x/"} {
			notKnownWhose(t, principal, before+principal)
		}
	}
	for _, number := range []string{"127.1", "0x7f.0.0.1", "10.0.0.1", "10.0.0.9", "idp.example.0x1"} {
		notKnownWhose(t, "127.0.0.1", number)
		notKnownWhose(t, "idp.example.com", number)
		notKnownWhose(t, number, "idp.example.com")
	}
	notKnownWhose(t, "localhost", "idp.example.com")
}

// TestAKeyOfManyColonsIsRead: a key of nothing but colons, or of a provider
// and tens of thousands of them, is read, and not known.
func TestAKeyOfManyColonsIsRead(t *testing.T) {
	for _, before := range []string{"", "idp.example.org"} {
		key := before + strings.Repeat(":", 60000)
		g := oneGrant(t, federated("Allow", "idp.example.com", `{"StringEquals": {"`+key+`": "one"}}`))
		if !g.Admits.IsTop() || g.Exact() || !slices.ContainsFunc(g.Admits.Caveats(), notTold) {
			t.Errorf("%q and 60,000 colons: exact %v; want everything, declared", before, g.Exact())
		}
	}
}

// notKnownWhose fails t unless two conditions no value meets, on a key of the
// provider named, leave a role that trusts principal open, and say that whose
// the key is is not known.
func notKnownWhose(t *testing.T, principal, named string) {
	t.Helper()
	key := named + ":aud"
	g := oneGrant(t, federated("Allow", principal, contradicting(key)))
	if a, said := findAnomaly(g, trust.Unmodelled, key); g.Exact() || g.Admits.IsEmpty() || !said || !strings.Contains(a.Message, "so whether the key is of the principal's provider is not known") {
		t.Errorf("the principal %q and a key of %q: %s, exact %v, %+v; want it not known whose the key is", principal, named, g.Admits, g.Exact(), g.Anomalies)
	}
}

// TestASlashAndAnOddSpellingAreNeverTwoProviders: setting the one slash at
// the end aside makes no name plain that is odd in anything else, so a name
// with both is not surely another provider's than any it is not written
// like, whichever of the two writes the slash, and however far apart they are.
func TestASlashAndAnOddSpellingAreNeverTwoProviders(t *testing.T) {
	for _, odd := range []string{"idp.example.com:8443", "idp.example.com.", "idp.example.com/a//b", "idp.example.com/a.", "idp.example.com/%61", "idp.example.com/%2561", "idp.example.com?q", "idp.example.com#f", "me@idp.example.com", "idp.example.com/a\u00a0b"} {
		for _, other := range []string{"idp.example.com", "idp.example.org", "gitlab.com/a"} {
			for _, pair := range [][2]string{{odd + "/", other}, {odd, other + "/"}, {odd + "/", other + "/"}} {
				notKnownWhose(t, pair[0], pair[1])
				notKnownWhose(t, pair[1], pair[0])
			}
		}
		notKnownWhose(t, odd, odd+"/")
		notKnownWhose(t, odd+"/", odd)
	}
}

// TestTwoSlashesAtTheEndAreNotOne: one slash at the end is set aside and no
// second one, so a name that ends in two is not plain, and is not surely
// another provider's than any other name.
func TestTwoSlashesAtTheEndAreNotOne(t *testing.T) {
	for _, name := range []string{"idp.example.com", "idp.example.com/a"} {
		for _, other := range []string{name, name + "/", "idp.example.org", "idp.example.org/", "idp.example.com/b"} {
			notKnownWhose(t, name+"//", other)
			notKnownWhose(t, other, name+"//")
		}
	}
}

// plainName and plainKey are a provider's name and a key of one, as an
// expression writes them: the parser says of two names that they are two
// only where both are matched and differ in more than a slash at the end, and
// this is written apart from how it tells.
var (
	plainName = regexp.MustCompile(`^([a-z0-9-]+\.)+[a-z][a-z0-9-]*(/[A-Za-z0-9._~-]*[A-Za-z0-9_~-])*/?$`)
	plainKey  = regexp.MustCompile(`^((?:[a-z0-9-]+\.)+[a-z][a-z0-9-]*(?:/[A-Za-z0-9._~-]*[A-Za-z0-9_~-])*)/?:[0-9]*[A-Za-z_~-]([A-Za-z0-9._~-]*[A-Za-z0-9_~-])?$`)
)

// TestOnlyTwoPlainNamesAreSurelyTwoProviders: a provider's name is drawn as
// the labels of its host and the segments of its path, and the principal and
// the key each write one, with any characters put in anywhere, a port, a
// slash, a dot, an escape, a query, a user's name, white space among them.
// Two conditions no value meets on the key admit nobody, exactly, where both
// names are plain (plainName, plainKey) and differ, and nowhere else.
func TestOnlyTwoPlainNamesAreSurelyTwoProviders(t *testing.T) {
	words := rapid.SampledFrom([]string{"aa", "bb", "ab"})
	put := rapid.SampledFrom([]string{".", "/", "//", "/./", "/../", ":", ":1", ":443", "%", "%61", "%2561", "%2E", "@", "x@", "x:y@", "?", "?q=1", "#", "#f", " ", "\t", "\u00a0", "\u3002", "\u212a", "\u00e4", ";", ",", "+", "&", "=", "!", "$", "'", "(", ")", "[", "]", "|", "^", "`", "{", "}", "<", ">", "_", "~", "-", "A", "0"})
	name := rapid.Custom(func(t *rapid.T) string {
		s := strings.Join(rapid.SliceOfN(words, 2, 3).Draw(t, "labels"), ".")
		for _, segment := range rapid.SliceOfN(words, 0, 3).Draw(t, "segments") {
			s += "/" + segment
		}
		return s
	})
	spell := func(t *rapid.T, s string) string {
		for range rapid.SampledFrom([]int{0, 0, 1, 1, 2, 3}).Draw(t, "put in") {
			at := rapid.IntRange(0, len(s)).Draw(t, "at")
			for !utf8.ValidString(s[:at]) {
				at--
			}
			s = s[:at] + put.Draw(t, "what") + s[at:]
		}
		return s
	}
	sure := 0
	rapid.Check(t, func(t *rapid.T) {
		one := name.Draw(t, "name")
		other := one
		if rapid.Bool().Draw(t, "another name") {
			other = name.Draw(t, "other")
		}
		provider, key := spell(t, one), spell(t, other)+":aud"
		doc, err := ParseTrustPolicy([]byte(statement(`"Effect": "Allow", "Principal": {"Federated": ` + strconv.QuoteToASCII(providerARN(provider)) + `}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {` + strconv.QuoteToASCII(key) + `: "one"}, "StringLike": {` + strconv.QuoteToASCII(key) + `: "two*"}}`)))
		if err != nil {
			t.Fatal(err)
		}
		g := doc.Grants(role, nil)[0]
		named := plainKey.FindStringSubmatch(fold(key))
		two := plainName.MatchString(fold(provider)) && named != nil && named[1] != strings.TrimSuffix(fold(provider), "/")
		if nobody := g.Admits.IsEmpty() && g.Exact(); nobody != two {
			t.Fatalf("the principal %q and the key %q: %s, exact %v; want nobody, exactly: %v", provider, key, g.Admits, g.Exact(), two)
		}
		if two {
			sure++
		}
	})
	if sure == 0 {
		t.Error("no two plain names were drawn, so no sure answer was examined")
	}
}

// TestTheProvidersOwnKeyIsReadBesideOneSpelledOtherwise: a key spelled as
// the principal spells its provider, slash and all, is the provider's own:
// two conditions on it that no value meets admit nobody, whatever stands
// beside them, and a subject it pins stays pinned beside a condition on a
// key without the slash, which leaves the set an upper bound.
func TestTheProvidersOwnKeyIsReadBesideOneSpelledOtherwise(t *testing.T) {
	const own, otherwise = githubHost + "/", githubHost
	closed := oneGrant(t, federated("Allow", own, contradicting(own+":aud")))
	if !closed.Admits.IsEmpty() || !closed.Exact() || len(closed.Anomalies) != 0 {
		t.Errorf("two conditions no value meets on the own key: %s, exact %v, %+v; want nobody, exactly", closed.Admits, closed.Exact(), closed.Anomalies)
	}
	beside := oneGrant(t, federated("Allow", own, `{"StringEquals": {"`+own+`:aud": "one", "`+otherwise+`:sub": "x"}, "StringLike": {"`+own+`:aud": "two*"}}`))
	if !beside.Admits.IsEmpty() {
		t.Errorf("the same beside a key without the slash: %s; want nobody", beside.Admits)
	}
	pinned := oneGrant(t, federated("Allow", own, `{"StringEquals": {"`+own+`:sub": "`+mainBranch+`", "`+otherwise+`:aud": "one"}, "StringLike": {"`+otherwise+`:aud": "two*"}}`))
	if pinned.Exact() || !pinned.Admits.Admits(token{"sub": mainBranch}) || pinned.Admits.Admits(token{"sub": devBranch}) {
		t.Errorf("a subject pinned on the own key beside an audience on one without the slash: %s, exact %v; want that subject alone, not exactly", pinned.Admits, pinned.Exact())
	}
}

// TestADenyOnAProviderSpelledOtherwiseIsNotApplied: which key the condition
// names is not known, so neither is what the Deny refuses, and it refuses
// nothing here and says so.
func TestADenyOnAProviderSpelledOtherwiseIsNotApplied(t *testing.T) {
	for _, c := range []struct{ principal, key string }{{githubHost + "/", githubHost}, {githubHost, githubHost + "/"}, {githubHost + ".", githubHost}, {githubHost, githubHost + "."}, {"idp.example.com/a//b", "idp.example.com/a/b"}, {"idp.example.com/a/b", "idp.example.com/a//b"}, {githubHost + ":443", githubHost}, {"idp.example.com/a", "idp.example.com:443/a"}, {"idp.example.com/a", "idp.example.com/%61"}} {
		g := oneGrant(t, federated("Deny", c.principal, `{"StringEquals": {"`+c.key+`:sub": "`+mainBranch+`"}}`))
		if _, said := findAnomaly(g, trust.Unmodelled, "Deny"); !g.Admits.IsEmpty() || g.Exact() || !said {
			t.Errorf("a Deny of %s on %s:sub: %s, exact %v, %+v; want nothing refused, not exactly, and said", c.principal, c.key, g.Admits, g.Exact(), g.Anomalies)
		}
	}
}

// TestADenyOnAProviderThatMayBeTheAllowsIsNotApplied: a Deny whose principal
// and an Allow's write two names of providers, one of them not plain, may
// refuse the Allow's tokens or none of them, as no page of AWS says which, so
// it is not applied and says so, as one that writes the same provider with
// another account is not. A Deny of another provider, both named plainly, and
// one of the provider as the Allow writes it, are read as they were.
func TestADenyOnAProviderThatMayBeTheAllowsIsNotApplied(t *testing.T) {
	for _, c := range []struct {
		allow, deny string
		applied     bool
	}{
		{githubHost, githubHost + ".", false}, {githubHost + ".", githubHost, false}, {githubHost, githubHost + ":443", false},
		{"idp.example.com/a/b", "idp.example.com/a//b", false}, {"idp.example.com/%61", "idp.example.com/a", false}, {"idp.example.com:1", "idp.example.com:2", false},
		{githubHost + ".", githubHost + ".", true}, {"idp.example.com:1", "idp.example.com:1", true}, {githubHost, "idp.example.com.", false}, {"idp.example.com/a", "idp.example.com/b.", false}, {"idp.example.com:1", githubHost, false},
		{"idp.example.com/a?q", "idp.example.com/a", false}, {"idp.example.com/a", "idp.example.com/a#f", false}, {githubHost, "me@" + githubHost, false}, {githubHost, githubHost + "\u00a0", false},
		{"idp.example.com/%2561", "idp.example.com/a", false}, {"idp.example.com/a/b", "idp.example.com/a./b", false},
		{githubHost, "gitlab.com", true}, {"idp.example.com/a", "idp.example.com/b", true},
	} {
		d := mustParse(t, `{"Version": "2012-10-17", "Statement": [
			{"Effect": "Allow", "Principal": {"Federated": "`+providerARN(c.allow)+`"}, "Action": "sts:AssumeRoleWithWebIdentity"},
			{"Effect": "Deny", "Principal": {"Federated": "`+providerARN(c.deny)+`"}, "Action": "sts:AssumeRoleWithWebIdentity"}]}`)
		for _, g := range d.Grants(role, nil) {
			a, said := findAnomaly(g, trust.Unmodelled, "Federated")
			switch {
			case g.Effect == trust.Allow || c.applied:
				if !g.Exact() || !g.Admits.IsTop() || len(g.Anomalies) != 0 {
					t.Errorf("an Allow of %s and a Deny of %s: %+v; want every token of its issuer, exactly", c.allow, c.deny, g)
				}
			case g.Exact() || !g.Admits.IsEmpty() || !said || strings.Contains(a.Message, "111122223333") || !strings.Contains(a.Message, strconv.QuoteToASCII("oidc-provider/"+c.deny)+" is written otherwise than "+strconv.QuoteToASCII("oidc-provider/"+c.allow)):
				t.Errorf("an Allow of %s and a Deny of %s: %+v; want the Deny not applied, and said", c.allow, c.deny, g)
			}
		}
	}
}

// TestADenyOfAProviderAnAllowWritesAlikeIsApplied: a Deny on a provider an
// Allow names in the same words refuses that Allow's tokens, whichever name
// another Allow writes beside it, plain or not.
func TestADenyOfAProviderAnAllowWritesAlikeIsApplied(t *testing.T) {
	for _, denied := range []string{githubHost, "idp.example.com:8443"} {
		d := mustParse(t, `{"Version": "2012-10-17", "Statement": [
			{"Effect": "Allow", "Principal": {"Federated": ["`+providerARN(githubHost)+`", "`+providerARN("idp.example.com:8443")+`"]}, "Action": "sts:AssumeRoleWithWebIdentity"},
			{"Effect": "Deny", "Principal": {"Federated": "`+providerARN(denied)+`"}, "Action": "sts:AssumeRoleWithWebIdentity"}]}`)
		gs := d.Grants(role, nil)
		if at := slices.IndexFunc(gs, func(g trust.Grant) bool { return g.Effect == trust.Deny }); len(gs) != 3 || at < 0 || !gs[at].Exact() || !gs[at].Admits.IsTop() {
			t.Errorf("a Deny of %s: %+v; want every token of its issuer refused, exactly", denied, gs)
		}
	}
}

// TestAProviderIsSpelledOtherwiseOnlyBesideItself: a key of a provider with
// a slash or a dot at its end says nothing of how an AWS principal, a
// service or a SAML provider is spelled, whose names no such key spells.
func TestAProviderIsSpelledOtherwiseOnlyBesideItself(t *testing.T) {
	for name, c := range map[string]struct{ principal, action string }{
		"a role":          {`{"AWS": "arn:aws:iam::123456789012:role/ci"}`, "sts:AssumeRole"},
		"a service":       {`{"Service": "lambda.amazonaws.com"}`, "sts:AssumeRole"},
		"a SAML provider": {`{"Federated": "` + samlProvider + `"}`, "sts:AssumeRoleWithSAML"},
	} {
		for _, key := range []string{"idp.example.com/:aud", "lambda.amazonaws.com/:aud", "lambda.amazonaws.com.:aud", "lambda.amazonaws.com:aud", "lambda.amazonaws.com:443:aud", ":aud"} {
			g := oneGrant(t, statement(`"Effect": "Allow", "Principal": `+c.principal+`, "Action": "`+c.action+`", "Condition": {"StringEquals": {"`+key+`": "one"}}`))
			said := func(a trust.Anomaly) bool { return strings.HasSuffix(a.Message, notToldWords) }
			if slices.ContainsFunc(g.Anomalies, said) || slices.ContainsFunc(g.Admits.Caveats(), notTold) {
				t.Errorf("%s beside %s: %+v, caveats %v; want nothing said of how the provider is spelled", name, key, g.Anomalies, g.Admits.Caveats())
			}
		}
	}
}

// TestAProviderSpelledOtherwiseInCase32: the case's six statements, read as
// its rationale says.
func TestAProviderSpelledOtherwiseInCase32(t *testing.T) {
	gs := policyGrants(t, "32-provider-spelled-otherwise-in-the-key")
	if len(gs) != 6 {
		t.Fatalf("%d grants, want 6", len(gs))
	}
	for sid, c := range map[string]struct{ key, provider string }{
		"TwoConditionsNoTokenMeetsOnAKeyWithoutTheSlash":   {"idp.example.com:aud", "idp.example.com/"},
		"GitHubsAudienceOnAKeyWithoutTheSlash":             {gh("aud"), githubHost + "/"},
		"TwoConditionsNoTokenMeetsOnAKeyWithoutTheDot":     {gh("aud"), githubHost + "."},
		"TwoConditionsNoTokenMeetsOnAKeyThatDoublesASlash": {"idp.example.com/one//two:aud", "idp.example.com/one/two"},
		"TwoConditionsNoTokenMeetsOnAKeyWithoutThePort":    {"idp.example.com:aud", "idp.example.com:8443"},
	} {
		g := bySid(gs, sid)
		if len(g) != 1 || !g[0].Admits.IsTop() || g[0].Exact() {
			t.Errorf("%s: %+v; want everything, declared", sid, g)
			continue
		}
		if a, ok := findAnomaly(g[0], trust.Unmodelled, c.key); !ok || a.Message != notToldSentence(c.key, providerARN(c.provider)) {
			t.Errorf("%s: anomaly = %+v, %v", sid, a, ok)
		}
	}
	if own := bySid(gs, "TwoConditionsNoTokenMeetsOnTheProvidersOwnKey"); len(own) != 1 || !own[0].Admits.IsEmpty() || !own[0].Exact() {
		t.Errorf("the provider's own key: %+v; want nobody, exactly", own)
	}
}

// TestUnknownVocabularyIsUnknown: AWS matches keys case-insensitively and
// the token's claim names belong to the issuer. Without the issuer's
// vocabulary the policy's spelling cannot be reconciled with the token's,
// and a guessed spelling could name a claim no token carries, which would
// reject every token. So the claim is Unknown, and declared.
func TestUnknownVocabularyIsUnknown(t *testing.T) {
	raw := statement(`"Effect": "Allow", "Principal": {"Federated": "arn:aws:iam::123456789012:oidc-provider/gitlab.com"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {"gitlab.com:sub": "x"}}`)
	for name, v := range map[string]ClaimVocabulary{"github only": vocabulary, "nil": nil} {
		gs := mustParse(t, raw).Grants(role, v)
		if len(gs) != 1 || !gs[0].Admits.IsTop() || gs[0].Exact() || !hasCaveatOn(gs[0], "sub") {
			t.Errorf("%s: grants = %+v", name, gs)
			continue
		}
		a, ok := findAnomaly(gs[0], trust.Unmodelled, "gitlab.com:sub")
		if !ok || a.Claim != "sub" || a.Message != `the claim vocabulary of "https://gitlab.com" is not known to this parser, so the spelling "sub" of the condition key "gitlab.com:sub" cannot be reconciled with the token's and the claim is not constrained` {
			t.Errorf("%s: anomaly = %+v, %v", name, a, ok)
		}
	}
	known := mustParse(t, raw).Grants(role, LowercaseVocabulary(githubIssuer, "https://gitlab.com"))
	if len(known) != 1 || known[0].Admits.String() != `{sub="x"}` || !known[0].Exact() {
		t.Errorf("with the vocabulary: %+v", known)
	}
}

func TestLowercaseVocabulary(t *testing.T) {
	v := LowercaseVocabulary(githubIssuer)
	if key, reading := v(githubIssuer, "Repository_ID"); reading != ClaimRead || key != "repository_id" {
		t.Errorf("known issuer: (%q, %v)", key, reading)
	}
	if key, reading := v("https://gitlab.com", "sub"); reading != IssuerNotKnown || key != "" {
		t.Errorf("unknown issuer: (%q, %v)", key, reading)
	}
	if _, reading := LowercaseVocabulary()(githubIssuer, "sub"); reading != IssuerNotKnown {
		t.Errorf("an empty vocabulary knows nothing")
	}
}

// githubKeys stands in for the keys AWS documents for GitHub's tokens: its
// GitHub tab and the default ones, which carry no repository_owner,
// enterprise or workflow_ref. Keys compare without ASCII case, as AWS
// reads them and as the census compares them.
func githubKeys(issuer trust.IssuerRef, key string) (documented, known bool) {
	if issuer != githubIssuer {
		return false, false
	}
	keys := []string{"amr", "aud", "email", "oaud", "sub", "actor", "actor_id", "job_workflow_ref", "repository", "repository_id", "repository_owner_id", "workflow", "ref", "environment", "enterprise_id"}
	return slices.Contains(keys, fold(key)), true
}

// githubMultivalued stands in for the keys AWS documents as multivalued for
// GitHub's tokens: amr, of which its Default tab says "The key is
// multivalued, meaning that you test it in a policy using condition set
// operators."
func githubMultivalued(issuer trust.IssuerRef, key string) bool {
	return issuer == githubIssuer && fold(key) == "amr"
}

// noMultiValuedClaim stands in for a census that records no claim of any
// issuer's tokens as carrying several values.
func noMultiValuedClaim(trust.IssuerRef, string) bool { return false }

func TestDocumentedKeys(t *testing.T) {
	v := DocumentedKeys(githubKeys, githubMultivalued, noMultiValuedClaim)
	cases := []struct {
		issuer  trust.IssuerRef
		key     string
		claim   trust.ClaimKey
		reading KeyReading
	}{
		{githubIssuer, "Repository_Owner_ID", "repository_owner_id", ClaimRead},
		{githubIssuer, "sub", "sub", ClaimRead},
		{githubIssuer, "AMR", "amr", MultivaluedRead},
		{githubIssuer, "repository_owner", "", KeyNotDocumented},
		// an issuer whose keys are not known has none read
		{"https://gitlab.com", "sub", "", IssuerNotKnown},
		{"https://accounts.google.com", "sub", "", IssuerNotKnown},
	}
	for _, c := range cases {
		if claim, reading := v(c.issuer, c.key); claim != c.claim || reading != c.reading {
			t.Errorf("%s, %s: (%q, %v), want (%q, %v)", c.issuer, c.key, claim, reading, c.claim, c.reading)
		}
	}
}

// TestAKeyAWSDoesNotDocumentIsUnknown: a condition reads a token's claim
// only through a key AWS puts in the request context, and AWS documents no
// repository_owner key for GitHub. Under every operator the claim is
// Unknown, the set an upper bound, and the key named; the keys AWS
// documents, the vendor's own hardening among them, are read as before.
func TestAKeyAWSDoesNotDocumentIsUnknown(t *testing.T) {
	v := DocumentedKeys(githubKeys, githubMultivalued, noMultiValuedClaim)
	const want = `the condition key "token.actions.githubusercontent.com:repository_owner" is not one AWS documents for the tokens of "https://token.actions.githubusercontent.com", so whether a request carries it is not known and the claim is not constrained`
	for operator, condition := range map[string]string{
		"StringEquals":    `{"StringEquals": {"` + gh("aud") + `": "sts.amazonaws.com", "` + gh("repository_owner") + `": "acme"}}`,
		"StringLike":      `{"StringEquals": {"` + gh("aud") + `": "sts.amazonaws.com"}, "StringLike": {"` + gh("repository_owner") + `": "acme*"}}`,
		"StringNotEquals": `{"StringEquals": {"` + gh("aud") + `": "sts.amazonaws.com"}, "StringNotEquals": {"` + gh("repository_owner") + `": "acme"}}`,
	} {
		gs := mustParse(t, github(condition)).Grants(role, v)
		if len(gs) != 1 || gs[0].Exact() || !hasCaveatOn(gs[0], "repository_owner") || !strings.Contains(gs[0].Admits.String(), `repository_owner=?(`) || !strings.Contains(gs[0].Admits.String(), `aud="sts.amazonaws.com"`) {
			t.Errorf("%s: grants = %+v", operator, gs)
			continue
		}
		if a, ok := findAnomaly(gs[0], trust.Unmodelled, gh("repository_owner")); !ok || a.Claim != "repository_owner" || a.Message != want {
			t.Errorf("%s: anomaly = %+v, %v", operator, a, ok)
		}
	}
	for _, key := range []string{"sub", "aud", "repository_owner_id", "Repository_ID", "enterprise_id"} {
		gs := mustParse(t, github(`{"StringEquals": {"`+gh(key)+`": "x"}}`)).Grants(role, v)
		if len(gs) != 1 || !gs[0].Exact() || gs[0].Admits.String() != `{`+strings.ToLower(key)+`="x"}` {
			t.Errorf("%s, a key AWS documents: grants = %+v", key, gs)
		}
	}
	// A key whose name is itself not known, a letter beyond ASCII that AWS
	// may fold onto a documented key's or a variable that may become one,
	// is Unknown for that, and not said to be a key AWS does not document.
	for _, key := range []string{gh(longS + "ub"), gh("${aws:username}")} {
		gs := mustParse(t, github(`{"StringEquals": {"`+key+`": "x"}}`)).Grants(role, v)
		if len(gs) != 1 || gs[0].Exact() {
			t.Errorf("%s: grants = %+v", key, gs)
			continue
		}
		for _, a := range gs[0].Anomalies {
			if strings.Contains(a.Message, "AWS documents for the tokens of") {
				t.Errorf("%s is said to be undocumented, although which key it is is not known: %s", key, a.Message)
			}
		}
	}
}

// TestKeysThatNameNoClaim: a key with an empty claim part, a claim with
// whitespace, or no provider prefix at all is not a condition key this
// parser can read; Unknown, with the key quoted.
func TestKeysThatNameNoClaim(t *testing.T) {
	cases := []struct {
		key  string
		want string
	}{
		{gh(""), `the condition key "token.actions.githubusercontent.com:" names no claim, so the claim is not constrained`},
		{gh("my claim"), `the condition key "token.actions.githubusercontent.com:my claim" names no claim, so the claim is not constrained`},
		{"sub", `the condition key "sub" has no provider prefix, so which request value it names is not known and the claim is not constrained`},
	}
	for _, c := range cases {
		g := oneGrant(t, github(`{"StringEquals": {"`+c.key+`": "x"}}`))
		if !g.Admits.IsTop() || g.Exact() || !hasCaveatOn(g, trust.ClaimKey(strings.ToLower(c.key))) {
			t.Errorf("%q: Admits = %s, exact %v, caveats %v", c.key, g.Admits, g.Exact(), g.Admits.Caveats())
		}
		if a, ok := findAnomaly(g, Malformed, c.key); !ok || a.Message != c.want {
			t.Errorf("%q: anomaly = %+v, %v", c.key, a, ok)
		}
	}
}

// TestVacuityIsNamedWhateverTheKey: the sentence "this condition does not
// do what it looks like it does" is the finding, and it is owed whether or
// not the key could be read. A ForAllValues on a key the parser cannot
// place still passes when the claim is absent, and the anomaly says so
// beside whatever the key's own anomaly says.
func TestVacuityIsNamedWhateverTheKey(t *testing.T) {
	const gitlab = "arn:aws:iam::123456789012:oidc-provider/gitlab.com"
	cases := []struct {
		name     string
		raw      string
		operator string
		claim    trust.ClaimKey
		beside   string // the Construct of the key's own anomaly
	}{
		{"unknown vocabulary", statement(`"Effect": "Allow", "Principal": {"Federated": "` + gitlab + `"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"ForAllValues:StringLike": {"gitlab.com:sub": "project_path:acme/*"}}`),
			"ForAllValues:StringLike", "sub", "gitlab.com:sub"},
		{"anonymous principal", statement(`"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole", "Condition": {"ForAllValues:StringLike": {"` + gh("sub") + `": "repo:acme/*"}}`),
			"ForAllValues:StringLike", trust.ClaimKey(gh("sub")), gh("sub")},
		{"request context key", statement(`"Effect": "Allow", "Principal": {"AWS": "123456789012"}, "Action": "sts:AssumeRole", "Condition": {"ForAllValues:StringEquals": {"aws:TagKeys": "team"}}`),
			"ForAllValues:StringEquals", "aws:tagkeys", "aws:TagKeys"},
		{"service principal", statement(`"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole", "Condition": {"ForAllValues:StringEquals": {"aws:SourceAccount": "123456789012"}}`),
			"ForAllValues:StringEquals", "aws:sourceaccount", "aws:SourceAccount"},
		{"duplicate key", github(`{"ForAllValues:StringEquals": {"` + gh("sub") + `": "a", "` + gh("sub") + `": "b"}}`),
			"ForAllValues:StringEquals", "sub", "ForAllValues:StringEquals"},
		{"ifexists on a request key", github(`{"StringEqualsIfExists": {"aws:SourceIp": "203.0.113.7"}}`),
			"StringEqualsIfExists", "aws:sourceip", "aws:SourceIp"},
	}
	for _, c := range cases {
		gs := mustParse(t, c.raw).Grants(role, vocabulary)
		if len(gs) == 0 {
			t.Fatalf("%s: no grant", c.name)
		}
		// The face read first: for "*" the AWS one, whose issuer sorts last.
		g := gs[len(gs)-1]
		want := c.operator + " on " + string(c.claim) + " passes when the claim is absent, so it does not restrict what it looks like it restricts"
		if !slices.ContainsFunc(g.Anomalies, func(a trust.Anomaly) bool {
			return a.Kind == trust.Unmodelled && a.Claim == c.claim && a.Construct == c.operator && a.Message == want
		}) {
			t.Errorf("%s: anomalies %v lack the vacuity sentence %q", c.name, g.Anomalies, want)
		}
		if c.beside != c.operator && !slices.ContainsFunc(g.Anomalies, func(a trust.Anomaly) bool { return a.Construct == c.beside }) {
			t.Errorf("%s: the key's own anomaly on %q is gone: %v", c.name, c.beside, g.Anomalies)
		}
		if g.Exact() || !hasCaveatOn(g, c.claim) {
			t.Errorf("%s: exact %v, caveats %v; the claim is Unknown and declared", c.name, g.Exact(), g.Admits.Caveats())
		}
	}
}

// TestUnrecognisedOperatorIsNamedWhateverTheKey: an operator this parser
// does not model is named in an anomaly even when the key beside it has
// a story of its own, so a reporter can say both.
func TestUnrecognisedOperatorIsNamedWhateverTheKey(t *testing.T) {
	cases := []struct {
		name     string
		raw      string
		operator string
		claim    trust.ClaimKey
	}{
		{"request context key", github(`{"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}, "StringEquals": {"` + gh("aud") + `": "sts.amazonaws.com"}}`), "IpAddress", "aws:sourceip"},
		{"unknown vocabulary", statement(`"Effect": "Allow", "Principal": {"Federated": "arn:aws:iam::123456789012:oidc-provider/gitlab.com"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"ArnLike": {"gitlab.com:sub": "x"}}`), "ArnLike", "sub"},
		{"no prefix", github(`{"ArnLike": {"sub": "x"}}`), "ArnLike", "sub"},
		{"no claim", github(`{"ArnLike": {"` + gh("") + `": "x"}}`), "ArnLike", trust.ClaimKey(gh(""))},
	}
	for _, c := range cases {
		g := oneGrant(t, c.raw)
		want := "operator " + c.operator + " on " + string(c.claim) + " is not modelled by this parser, so the claim is not constrained"
		if a, ok := findAnomaly(g, trust.Unmodelled, c.operator); !ok || a.Claim != c.claim || a.Message != want {
			t.Errorf("%s: anomaly = %+v, %v; want %q", c.name, a, ok, want)
		}
		if g.Exact() || !hasCaveatOn(g, c.claim) {
			t.Errorf("%s: exact %v, caveats %v", c.name, g.Exact(), g.Admits.Caveats())
		}
	}
}

// TestForAnyValueWithNoValuesSaysSo: AWS documents nothing about
// ForAnyValue over an empty list, so the set is Unknown as under every
// other operator, and the sentence states the one fact that is certain: the
// list is empty.
func TestForAnyValueWithNoValuesSaysSo(t *testing.T) {
	for _, op := range []string{"ForAnyValue:StringEquals", "ForAnyValue:StringLike"} {
		g := oneGrant(t, github(`{"StringEquals": {"`+gh("aud")+`": "sts.amazonaws.com"}, "`+op+`": {"`+gh("sub")+`": []}}`))
		if g.Admits.IsEmpty() || g.Exact() || !hasCaveatOn(g, "sub") {
			t.Errorf("%s with []: Admits = %s, exact %v; want Unknown, declared", op, g.Admits, g.Exact())
		}
		want := op + " on sub lists no values; AWS documents no meaning for an empty list, so the claim is not constrained"
		if !slices.ContainsFunc(g.Anomalies, func(a trust.Anomaly) bool {
			return a.Kind == trust.Unmodelled && a.Claim == "sub" && a.Construct == op && a.Message == want
		}) {
			t.Errorf("%s with []: anomalies %v lack %q", op, g.Anomalies, want)
		}
	}
}

// TestOperatorSpellingsThatAreNotOperators: the vacuity sentence asserts
// an AWS behaviour, so it is printed only for an operator AWS documents.
// A bare suffix, a doubled suffix, two set prefixes, a suffix on Null or a
// space inside the name is not an operator, and says so.
func TestOperatorSpellingsThatAreNotOperators(t *testing.T) {
	for _, op := range []string{"IfExists", "StringEqualsIfExistsIfExists", "StringEquals IfExists", "NULLIfExists", "ForAnyValue:ForAllValues:StringEqualsIfExists", "ForAllValues:", "ForAllValues:FooIfExists", "stringlikeifexists"} {
		g := oneGrant(t, github(`{"`+op+`": {"`+gh("sub")+`": "`+mainBranch+`"}}`))
		want := "operator " + strconv.Quote(op) + " on sub is not modelled by this parser, so the claim is not constrained"
		if a, ok := findAnomaly(g, trust.Unmodelled, op); !ok || a.Message != want {
			t.Errorf("%q: anomaly = %+v, %v; want %q", op, a, ok, want)
		}
		if !g.Admits.IsTop() || g.Exact() || !hasCaveatOn(g, "sub") {
			t.Errorf("%q: Admits = %s, exact %v", op, g.Admits, g.Exact())
		}
	}
	// Every documented operator takes the suffix and either prefix.
	for _, op := range []string{"ForAllValues:ArnLikeIfExists", "ForAnyValue:NumericLessThanIfExists", "BoolIfExists", "ForAllValues:Null"} {
		g := oneGrant(t, github(`{"`+op+`": {"`+gh("sub")+`": "x"}}`))
		if a, ok := findAnomaly(g, trust.Unmodelled, op); !ok || !strings.Contains(a.Message, "passes when the claim is absent") {
			t.Errorf("%q: anomaly = %+v, %v; a documented operator with the suffix or the prefix is vacuous on an absent key", op, a, ok)
		}
	}
}

// TestNullBooleanInAList: a one-element list holds its element's polarity
// whether the element is the string or the JSON boolean.
func TestNullBooleanInAList(t *testing.T) {
	cases := map[string]string{
		`[false]`:       `Null on sub is "false": the claim must be present, which this parser cannot express, so the claim is not constrained`,
		`[true]`:        `Null on sub is "true": the claim must be absent, which this parser cannot express, so the claim is not constrained`,
		`["false"]`:     `Null on sub is "false": the claim must be present, which this parser cannot express, so the claim is not constrained`,
		`[true, false]`: `Null on sub has the value a list ([true, false]), which is neither "true" nor "false", so the claim is not constrained`,
	}
	for value, want := range cases {
		g := oneGrant(t, github(`{"Null": {"`+gh("sub")+`": `+value+`}}`))
		if a, ok := findAnomaly(g, trust.Unmodelled, "Null"); !ok || a.Message != want {
			t.Errorf("%s: anomaly = %+v, %v; want %q", value, a, ok, want)
		}
	}
}

// TestStringLikeStarRequiresPresence: a StringLike of "*" passes only when
// the key is present, whatever its value. eval.Glob("*") admits every
// string and a Term drops such a claim, which would turn a presence test
// into no test at all: an Allow would admit tokens without the claim and
// call itself exact, and a Deny would deny every token. Presence is not a
// set of values, so the claim is Unknown, and a Deny built on it is not
// applied.
func TestStringLikeStarRequiresPresence(t *testing.T) {
	gs := policyGrants(t, "13-stringlike-star-requires-presence")
	if len(gs) != 3 {
		t.Fatalf("%d grants, want 3", len(gs))
	}
	const want = "StringLike on environment matches every value but only when the claim is present, which this parser cannot express, so the claim is not constrained"
	only := bySid(gs, "AllowOnlyJobsThatRunInAnEnvironment")
	if len(only) != 1 || only[0].Admits.String() != `{aud="sts.amazonaws.com", environment=?("StringLike")}` || only[0].Exact() || !hasCaveatOn(only[0], "environment") {
		t.Errorf("Allow with environment \"*\": %+v", only)
	}
	if a, ok := findAnomaly(only[0], trust.Unmodelled, "StringLike"); !ok || a.Claim != "environment" || a.Message != want {
		t.Errorf("presence anomaly = %+v, %v", a, ok)
	}
	acme := bySid(gs, "AllowAcmeRepositories")
	if len(acme) != 1 || acme[0].Admits.String() != `{aud="sts.amazonaws.com", sub=like:"repo:acme/*"}` || !acme[0].Exact() {
		t.Errorf("the ordinary Allow is exact: %+v", acme)
	}
	deny := bySid(gs, "DenyAnyJobThatRunsInAnEnvironment")
	if len(deny) != 1 || !deny[0].Admits.IsEmpty() || deny[0].Exact() {
		t.Fatalf("Deny with environment \"*\": %+v; want nothing denied, declared", deny)
	}
	if _, ok := findAnomaly(deny[0], trust.Unmodelled, "StringLike"); !ok {
		t.Errorf("the Deny names the presence test: %v", deny[0].Anomalies)
	}
	if _, ok := findAnomaly(deny[0], trust.Unmodelled, "Deny"); !ok {
		t.Errorf("the Deny says it is not applied: %v", deny[0].Anomalies)
	}
	noEnvironment := token{"aud": "sts.amazonaws.com", "sub": "repo:acme/infra:ref:refs/heads/main"}
	if !admittedDownstream(gs, githubIssuer, noEnvironment) {
		t.Errorf("a token without an environment claim is admitted by the second Allow and denied by nothing")
	}
	// Every pattern that admits every string is the same presence test, on
	// the principal's own key or on another provider's.
	for _, condition := range []string{
		`{"StringLike": {"` + gh("environment") + `": "**"}}`,
		`{"StringLike": {"` + gh("environment") + `": "***"}}`,
		`{"StringLike": {"` + gh("environment") + `": ["prod-*", "*"]}}`,
		`{"StringLike": {"gitlab.com:sub": "*"}}`,
		`{"StringLike": {"` + gh("aud") + `": "*"}, "StringEquals": {"` + gh("sub") + `": "` + mainBranch + `"}}`,
	} {
		g := oneGrant(t, github(condition))
		if g.Exact() {
			t.Errorf("%s: reported exact; a presence test is not expressible", condition)
		}
		if _, ok := findAnomaly(g, trust.Unmodelled, "StringLike"); !ok {
			t.Errorf("%s: no anomaly on StringLike: %v", condition, g.Anomalies)
		}
		deny := oneGrant(t, statement(`"Effect": "Deny", "Principal": {"Federated": "`+githubProvider+`"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": `+condition))
		if !deny.Admits.IsEmpty() || deny.Exact() {
			t.Errorf("Deny %s: %s exact %v; want nothing denied, declared", condition, deny.Admits, deny.Exact())
		}
	}
	// A pattern that rejects some string is a real constraint and stays.
	g := oneGrant(t, github(`{"StringLike": {"`+gh("environment")+`": "?*"}}`))
	if g.Admits.String() != `{environment=like:"?*"}` || !g.Exact() {
		t.Errorf("?* is a pattern, not a presence test: %s exact %v", g.Admits, g.Exact())
	}
}

// admittedDownstream is what a consumer computes from the grants of one
// issuer: admitted by an Allow, or a possibly-Allow, and by no Deny.
func admittedDownstream(gs []trust.Grant, issuer trust.IssuerRef, tok token) bool {
	allowed := false
	for _, g := range gs {
		if g.Issuer != issuer || !g.Admits.Admits(tok) {
			continue
		}
		if g.Effect == trust.Deny {
			return false
		}
		allowed = true
	}
	return allowed
}

// TestOperatorBlockWithoutKeys: the grammar gives an operator block at
// least one key, and no page read says how IAM evaluates a block with
// none. The other blocks' set is a superset of every reading, so it is
// kept as an upper bound with the block named; a Deny built on one is not
// applied.
func TestOperatorBlockWithoutKeys(t *testing.T) {
	gs := policyGrants(t, "17-operator-block-without-keys")
	if len(gs) != 3 {
		t.Fatalf("%d grants, want 3", len(gs))
	}
	sentence := func(op string) string {
		return "the operator block " + op + " lists no keys; the IAM grammar requires at least one, so what it requires is not known"
	}
	beside := bySid(gs, "EmptyStringEqualsBesideAnAudience")
	if len(beside) != 1 || beside[0].Admits.String() != `{sub=like:"repo:acme/*"}` || beside[0].Exact() || !hasCaveatOn(beside[0], "") {
		t.Errorf("empty block beside a pattern: %+v; want the pattern kept as an upper bound", beside)
	}
	if a, ok := findAnomaly(beside[0], Malformed, "StringEquals"); !ok || a.Message != sentence("StringEquals") || a.Source != "statement[0].Condition" {
		t.Errorf("anomaly = %+v, %v", a, ok)
	}
	alone := bySid(gs, "EmptyUnrecognisedOperator")
	if len(alone) != 1 || !alone[0].Admits.IsTop() || alone[0].Exact() {
		t.Errorf("empty unrecognised block: %+v; want everything, inexact", alone)
	}
	if a, ok := findAnomaly(alone[0], Malformed, "ArnLike"); !ok || a.Message != sentence("ArnLike") {
		t.Errorf("anomaly = %+v, %v", a, ok)
	}
	deny := bySid(gs, "DenyWithAnEmptyBlock")
	if len(deny) != 1 || !deny[0].Admits.IsEmpty() || deny[0].Exact() {
		t.Fatalf("Deny with an empty block: %+v; want nothing denied, declared", deny)
	}
	if _, ok := findAnomaly(deny[0], Malformed, "StringEqualsIfExists"); !ok {
		t.Errorf("the empty block is named on the Deny: %v", deny[0].Anomalies)
	}
	if _, ok := findAnomaly(deny[0], trust.Unmodelled, "Deny"); !ok {
		t.Errorf("the Deny says it is not applied: %v", deny[0].Anomalies)
	}
}

// The letters the folding tests turn on, spelled as escapes so that the
// difference from s, k and E is visible in the source.
const (
	longS      = "\u017f" // LATIN SMALL LETTER LONG S, which simple folding equates with s
	kelvinSign = "\u212a" // KELVIN SIGN, which simple folding equates with k
	dotlessI   = "\u0131" // LATIN SMALL LETTER DOTLESS I: upper-cases to I, in no simple-folding orbit
	dottedI    = "\u0130" // LATIN CAPITAL LETTER I WITH DOT ABOVE: lower-cases to i, in no simple-folding orbit
	cyrillicIe = "\u0415" // CYRILLIC CAPITAL LETTER IE, a lookalike of E with no folding relation to it
	umlautU    = "\u00fc" // a letter outside ASCII with a case variant of its own
	umlautUCap = "\u00dc"
	cjk        = "\u4e2d" // a letter with no case at all
)

// TestKeysBeyondASCIICaseAreUnknown: AWS documents that context key names
// are not case-sensitive and shows it on ASCII letters; what it does with
// a letter outside ASCII that has case variants of its own is not
// documented. A parser that folded such a letter would claim AWS folds it,
// and one that did not would claim AWS does not; either guess is the
// narrow direction on one of two documents that differ by one letter. So
// a key holding one is Unknown, declared, whoever it would belong to, and
// two spellings that would be one key under that folding are Unknown as a
// possible duplicate, since a decoder would then keep either.
func TestKeysBeyondASCIICaseAreUnknown(t *testing.T) {
	const issuer = trust.IssuerRef("https://" + umlautU + "nicode.example")
	unicode := func(condition string) string {
		return statement(`"Effect": "Allow", "Principal": {"Federated": "arn:aws:iam::123456789012:oidc-provider/` + umlautU + `nicode.example"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": ` + condition)
	}
	const folding = `holds a letter outside ASCII with case variants of its own; AWS documents no folding for it, so which key it names is not known and the claim is not constrained`
	cases := []struct {
		name  string
		raw   string
		claim trust.ClaimKey
		key   string
	}{
		{"identifier spelled beyond ASCII", unicode(`{"StringEquals": {"` + umlautU + `nicode.example:sub": "x"}}`), "sub", umlautU + "nicode.example:sub"},
		{"identifier recased beyond ASCII", unicode(`{"StringEquals": {"` + umlautUCap + `nicode.example:sub": "x"}}`), trust.ClaimKey(umlautUCap + "nicode.example:sub"), umlautUCap + "nicode.example:sub"},
		{"long s in the identifier", github(`{"StringEquals": {"token.actions.githubu` + longS + `ercontent.com:sub": "` + mainBranch + `"}}`), trust.ClaimKey("token.actions.githubu" + longS + "ercontent.com:sub"), "token.actions.githubu" + longS + "ercontent.com:sub"},
		{"kelvin sign in the identifier", github(`{"StringEquals": {"to` + kelvinSign + `en.actions.githubusercontent.com:sub": "` + mainBranch + `"}}`), trust.ClaimKey("to" + kelvinSign + "en.actions.githubusercontent.com:sub"), "to" + kelvinSign + "en.actions.githubusercontent.com:sub"},
		{"long s in the claim", github(`{"StringEquals": {"` + gh(longS+"ub") + `": "` + mainBranch + `"}}`), trust.ClaimKey(longS + "ub"), gh(longS + "ub")},
		{"in a request key", github(`{"StringEquals": {"aw` + longS + `:SourceIp": "203.0.113.7"}}`), trust.ClaimKey("aw" + longS + ":sourceip"), "aw" + longS + ":SourceIp"},
		// The Turkic i's are case variants of i and I through the upper- and
		// lower-case mappings alone; simple folding leaves them in place, and
		// a check that asked simple folding alone read them as letters with
		// no case, admitting nobody, exactly.
		{"dotless i in the identifier", github(`{"StringEquals": {"token.actions.g` + dotlessI + `thubusercontent.com:sub": "` + mainBranch + `"}}`), trust.ClaimKey("token.actions.g" + dotlessI + "thubusercontent.com:sub"), "token.actions.g" + dotlessI + "thubusercontent.com:sub"},
		{"capital i with a dot in the identifier", github(`{"StringEquals": {"TOKEN.ACTIONS.G` + dottedI + `THUBUSERCONTENT.COM:SUB": "` + mainBranch + `"}}`), trust.ClaimKey("token.actions.g" + dottedI + "thubusercontent.com:sub"), "TOKEN.ACTIONS.G" + dottedI + "THUBUSERCONTENT.COM:SUB"},
		{"capital i with a dot in the claim", github(`{"StringEquals": {"` + gh("repository_v"+dottedI+"sibility") + `": "public"}}`), trust.ClaimKey("repository_v" + dottedI + "sibility"), gh("repository_v" + dottedI + "sibility")},
	}
	for _, c := range cases {
		gs := mustParse(t, c.raw).Grants(role, LowercaseVocabulary(githubIssuer, issuer))
		if len(gs) != 1 {
			t.Fatalf("%s: %d grants", c.name, len(gs))
		}
		g := gs[0]
		if !g.Admits.IsTop() || g.Exact() || !hasCaveatOn(g, c.claim) {
			t.Errorf("%s: Admits = %s, exact %v, caveats %v; want Unknown on %q, declared", c.name, g.Admits, g.Exact(), g.Admits.Caveats(), c.claim)
		}
		if a, ok := findAnomaly(g, trust.Unmodelled, c.key); !ok || a.Claim != c.claim || a.Message != "the condition key "+strconv.QuoteToASCII(c.key)+" "+folding {
			t.Errorf("%s: anomaly = %+v, %v", c.name, a, ok)
		}
		// Under a Deny the Unknown makes the Deny inapplicable.
		deny := strings.Replace(c.raw, `"Effect": "Allow"`, `"Effect": "Deny"`, 1)
		if d := mustParse(t, deny).Grants(role, LowercaseVocabulary(githubIssuer, issuer)); len(d) != 1 || !d[0].Admits.IsEmpty() || d[0].Exact() {
			t.Errorf("%s as a Deny: %+v; want nothing denied, declared", c.name, d)
		}
	}
	// A letter outside ASCII with no case variants raises no such question.
	ideograph := oneGrant(t, github(`{"StringEquals": {"`+gh(cjk)+`": "x"}}`))
	if ideograph.Admits.String() != `{`+cjk+`="x"}` || !ideograph.Exact() {
		t.Errorf("a claim spelled with a letter that has no case: %s exact %v", ideograph.Admits, ideograph.Exact())
	}
	// Two spellings that are one key under such a folding may be a
	// duplicate, and a decoder would keep either: every one of them is
	// Unknown, the ASCII spelling included.
	pairs := []struct {
		name string
		raw  string
		keys []string
	}{
		{"identifier recased", unicode(`{"StringEquals": {"` + umlautU + `nicode.example:sub": "a", "` + umlautUCap + `nicode.example:sub": "b"}}`), []string{umlautU + "nicode.example:sub", umlautUCap + "nicode.example:sub"}},
		{"long s", github(`{"StringEquals": {"token.actions.githubu` + longS + `ercontent.com:sub": "` + mainBranch + `", "` + gh("sub") + `": "` + devBranch + `"}}`), []string{"token.actions.githubu" + longS + "ercontent.com:sub", gh("sub")}},
		{"kelvin sign", github(`{"StringEquals": {"` + gh("sub") + `": "` + mainBranch + `", "to` + kelvinSign + `en.actions.githubusercontent.com:sub": "` + devBranch + `"}}`), []string{gh("sub"), "to" + kelvinSign + "en.actions.githubusercontent.com:sub"}},
		{"dotless i", github(`{"StringEquals": {"` + gh("sub") + `": "` + mainBranch + `", "token.actions.g` + dotlessI + `thubusercontent.com:sub": "` + devBranch + `"}}`), []string{gh("sub"), "token.actions.g" + dotlessI + "thubusercontent.com:sub"}},
		{"capital i with a dot", github(`{"StringEquals": {"token.actions.g` + dottedI + `thubusercontent.com:sub": "` + mainBranch + `", "` + gh("sub") + `": "` + devBranch + `"}}`), []string{"token.actions.g" + dottedI + "thubusercontent.com:sub", gh("sub")}},
	}
	for _, c := range pairs {
		gs := mustParse(t, c.raw).Grants(role, LowercaseVocabulary(githubIssuer, issuer))
		if len(gs) != 1 {
			t.Fatalf("%s: %d grants", c.name, len(gs))
		}
		g := gs[0]
		if g.Admits.IsEmpty() || !g.Admits.IsTop() || g.Exact() || !hasCaveatOn(g, "sub") {
			t.Errorf("%s: Admits = %s, exact %v, caveats %v; want Unknown on sub, declared", c.name, g.Admits, g.Exact(), g.Admits.Caveats())
		}
		want := "the keys " + strconv.QuoteToASCII(c.keys[0]) + " and " + strconv.QuoteToASCII(c.keys[1]) + " under StringEquals are one key if AWS folds letters outside ASCII, which no page documents; a JSON decoder would then keep one and the deployed policy may carry either, so the claim is not constrained"
		if !slices.ContainsFunc(g.Anomalies, func(a trust.Anomaly) bool {
			return a.Kind == DuplicateKey && a.Claim == "sub" && a.Construct == "StringEquals" && a.Message == want
		}) {
			t.Errorf("%s: anomalies %v lack the possible-duplicate sentence %q", c.name, g.Anomalies, want)
		}
		if !g.Admits.Admits(token{"sub": mainBranch}) || !g.Admits.Admits(token{"sub": devBranch}) {
			t.Errorf("%s: both branches are admitted: %s", c.name, g.Admits)
		}
	}
	// The golden document, rendered exactly.
	gs := policyGrants(t, "19-keys-beyond-ascii-case")
	if len(gs) != 4 {
		t.Fatalf("%d grants, want 4", len(gs))
	}
	longSKey := "token.actions.githubu" + longS + "ercontent.com:sub"
	deny := bySid(gs, "DenyWithALongSInTheProvider")
	if len(deny) != 1 || !deny[0].Admits.IsEmpty() || deny[0].Exact() {
		t.Fatalf("Deny with a long s: %+v; want nothing denied, declared", deny)
	}
	if a, ok := findAnomaly(deny[0], trust.Unmodelled, longSKey); !ok || a.Message != "the condition key "+strconv.QuoteToASCII(longSKey)+" "+folding {
		t.Errorf("Deny anomaly = %+v, %v", a, ok)
	}
	if _, ok := findAnomaly(deny[0], trust.Unmodelled, "Deny"); !ok {
		t.Errorf("the Deny says it is not applied: %v", deny[0].Anomalies)
	}
	claim := bySid(gs, "LongSInTheClaim")
	if want := `{aud="sts.amazonaws.com", ` + longS + `ub=?(` + strconv.QuoteToASCII("folding of "+gh(longS+"ub")) + `)}`; len(claim) != 1 || claim[0].Admits.String() != want || claim[0].Exact() {
		t.Errorf("long s in the claim: %+v; want %s inexact", claim, want)
	}
	if len(claim) == 1 && !claim[0].Admits.Admits(token{"aud": "sts.amazonaws.com"}) {
		t.Errorf("a token with aud alone is admitted")
	}
	// The reason names the first spelling in the block, the long-s one.
	two := bySid(gs, "TwoSpellingsThatMayBeOneKey")
	possible := strconv.QuoteToASCII("possible duplicate key " + longSKey)
	either := `"provider ` + githubHost + ` or another"`
	if want := `{aud="sts.amazonaws.com", sub=?(` + possible + `), ` + longSKey + `=?(` + strconv.QuoteToASCII("folding of "+longSKey) + `, ` + possible + `, ` + either + `)}`; len(two) != 1 || two[0].Admits.String() != want || two[0].Exact() {
		t.Errorf("two spellings: %+v; want %s inexact", two, want)
	}
	if len(two) == 1 && (!two[0].Admits.Admits(token{"aud": "sts.amazonaws.com", "sub": mainBranch}) || !two[0].Admits.Admits(token{"aud": "sts.amazonaws.com", "sub": devBranch})) {
		t.Errorf("both branches are admitted: %s", two[0].Admits)
	}
	// Three spellings are listed in full.
	three := oneGrant(t, github(`{"StringEquals": {"`+gh("sub")+`": "a", "to`+kelvinSign+`en.actions.githubusercontent.com:sub": "b", "token.actions.githubu`+longS+`ercontent.com:sub": "c"}}`))
	if !slices.ContainsFunc(three.Anomalies, func(a trust.Anomaly) bool {
		return a.Kind == DuplicateKey && strings.HasPrefix(a.Message, `the keys "token.actions.githubusercontent.com:sub", "to\u212aen.actions.githubusercontent.com:sub" and "token.actions.githubu\u017fercontent.com:sub" under StringEquals are one key`)
	}) {
		t.Errorf("three spellings: %v", three.Anomalies)
	}
	// The mirror: the letter sits in the provider identifier and the key is
	// ASCII. Under a wider folding the key is the provider's own sub.
	const eksProvider = "arn:aws:iam::123456789012:oidc-provider/oidc.eks.us-west-2.amazonaws.com/id/" + kelvinSign + "1"
	eks := bySid(gs, "AsciiKeyOnAProviderSpelledBeyondASCII")
	if len(eks) != 1 || eks[0].Issuer != "https://oidc.eks.us-west-2.amazonaws.com/id/"+kelvinSign+"1" || !eks[0].Admits.IsTop() || eks[0].Exact() || !hasCaveatOn(eks[0], "oidc.eks.us-west-2.amazonaws.com/id/k1:sub") {
		t.Errorf("ASCII key on a provider spelled beyond ASCII: %+v; want everything, declared on the folded key", eks)
	}
	if a, ok := findAnomaly(eks[0], trust.Unmodelled, "oidc.eks.us-west-2.amazonaws.com/id/K1:sub"); !ok || a.Claim != "oidc.eks.us-west-2.amazonaws.com/id/k1:sub" || a.Message != `the condition key "oidc.eks.us-west-2.amazonaws.com/id/K1:sub" is a claim of the Federated principal `+strconv.QuoteToASCII(eksProvider)+` if AWS folds letters outside ASCII, which no page documents, so which key it names is not known and the claim is not constrained` {
		t.Errorf("provider-side folding anomaly = %+v, %v", a, ok)
	}
	if !eks[0].Admits.Admits(token{"sub": "system:serviceaccount:ns:sa"}) {
		t.Errorf("the service account AWS admits under a Unicode folding is admitted")
	}
}

// TestProviderIdentifierBeyondASCIICase: the letter that raises the folding
// question can sit in the provider identifier rather than in the key. A
// key that is the provider's own under simple case folding and another
// provider's under ASCII folding is Unknown, as the same key spelled with
// the letter itself is; so is a key that is another provider's under every
// folding, since the principal's name is not plain; and a Deny built on the
// question is not applied.
func TestProviderIdentifierBeyondASCIICase(t *testing.T) {
	const identifier = "oidc.eks.us-west-2.amazonaws.com/id/" + kelvinSign + "1"
	const provider = "arn:aws:iam::123456789012:oidc-provider/" + identifier
	eks := func(effect, condition string) []trust.Grant {
		return mustParse(t, statement(`"Effect": "`+effect+`", "Principal": {"Federated": "`+provider+`"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": `+condition)).Grants(role, LowercaseVocabulary(githubIssuer, "https://"+identifier))
	}
	want := `the condition key "oidc.eks.us-west-2.amazonaws.com/id/K1:sub" is a claim of the Federated principal ` + strconv.QuoteToASCII(provider) + ` if AWS folds letters outside ASCII, which no page documents, so which key it names is not known and the claim is not constrained`
	gs := eks("Allow", `{"StringEquals": {"oidc.eks.us-west-2.amazonaws.com/id/K1:sub": "system:serviceaccount:ns:sa", "gitlab.com:sub": "x"}}`)
	if len(gs) != 1 {
		t.Fatalf("%d grants", len(gs))
	}
	g := gs[0]
	const claim = trust.ClaimKey("oidc.eks.us-west-2.amazonaws.com/id/k1:sub")
	if got := g.Admits.String(); !g.Admits.IsTop() || g.Exact() || !hasCaveatOn(g, claim) || !hasCaveatOn(g, "gitlab.com:sub") {
		t.Errorf("Admits = %s, exact %v, caveats %v; want both keys Unknown, since the principal names its provider with a letter no plain name holds", got, g.Exact(), g.Admits.Caveats())
	}
	if a, ok := findAnomaly(g, trust.Unmodelled, "oidc.eks.us-west-2.amazonaws.com/id/K1:sub"); !ok || a.Claim != claim || a.Message != want {
		t.Errorf("anomaly = %+v, %v; want %q", a, ok, want)
	}
	if !g.Admits.Admits(token{"sub": "system:serviceaccount:ns:sa", "gitlab.com:sub": "x"}) {
		t.Errorf("the key AWS would read as sub under a Unicode folding does not reject the token")
	}
	// The identical spelling is the provider's own key, and Unknown for the
	// letter it holds itself, with that sentence and not this one.
	same := eks("Allow", `{"StringEquals": {"`+identifier+`:sub": "x"}}`)[0]
	if a, ok := findAnomaly(same, trust.Unmodelled, identifier+":sub"); !ok || a.Claim != "sub" || !strings.Contains(a.Message, "holds a letter outside ASCII") || !hasCaveatOn(same, "sub") {
		t.Errorf("identical spelling: anomaly = %+v, %v, caveats %v", a, ok, same.Admits.Caveats())
	}
	if slices.ContainsFunc(same.Anomalies, func(a trust.Anomaly) bool {
		return strings.Contains(a.Message, "is a claim of the Federated principal")
	}) {
		t.Errorf("the provider-side sentence is owed only to a key the ASCII folding does not place: %v", same.Anomalies)
	}
	deny := eks("Deny", `{"StringEquals": {"oidc.eks.us-west-2.amazonaws.com/id/K1:sub": "system:serviceaccount:ns:sa"}}`)[0]
	if !deny.Admits.IsEmpty() || deny.Exact() {
		t.Errorf("Deny: %s exact %v; want nothing denied, declared", deny.Admits, deny.Exact())
	}
	if _, ok := findAnomaly(deny, trust.Unmodelled, "Deny"); !ok {
		t.Errorf("the Deny says it is not applied: %v", deny.Anomalies)
	}
	// A provider identifier with no such letter raises no such question,
	// whatever its case: the ASCII folding places every key.
	plain := mustParse(t, statement(`"Effect": "Allow", "Principal": {"Federated": "arn:aws:iam::123456789012:oidc-provider/oidc.eks.us-west-2.amazonaws.com/id/K1"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {"OIDC.EKS.US-WEST-2.AMAZONAWS.COM/ID/k1:sub": "x"}}`)).Grants(role, LowercaseVocabulary("https://oidc.eks.us-west-2.amazonaws.com/id/K1"))
	if len(plain) != 1 || plain[0].Admits.String() != `{sub="x"}` || !plain[0].Exact() {
		t.Errorf("ASCII identifier: %+v", plain)
	}
}

// TestCertainDuplicateBesideAPossibleOne: a block whose spellings of one
// key are a certain duplicate under the ASCII folding AWS documents, beside
// a spelling that is the same key only under a wider folding, is described
// as exactly that. Calling the whole group a possible duplicate was false
// for two of the three keys it named.
func TestCertainDuplicateBesideAPossibleOne(t *testing.T) {
	longSKey := "token.actions.githubu" + longS + "ercontent.com:sub"
	g := oneGrant(t, github(`{"StringEquals": {"`+gh("aud")+`": "sts.amazonaws.com", "`+gh("sub")+`": "`+mainBranch+`", "`+gh("SUB")+`": "`+devBranch+`", "`+longSKey+`": "repo:x/y"}}`))
	want := `the key "token.actions.githubusercontent.com:sub" appears more than once under StringEquals; "token.actions.githubusercontent.com:sub" and "token.actions.githubu\u017fercontent.com:sub" are one key if AWS folds letters outside ASCII, which no page documents; a JSON decoder keeps one and the deployed policy may carry either, so the claim is not constrained`
	for _, claim := range []trust.ClaimKey{"sub", trust.ClaimKey(longSKey)} {
		if !slices.ContainsFunc(g.Anomalies, func(a trust.Anomaly) bool {
			return a.Kind == DuplicateKey && a.Claim == claim && a.Construct == "StringEquals" && a.Message == want
		}) {
			t.Errorf("no duplicate-key anomaly on %q with the mixed sentence: %v", claim, g.Anomalies)
		}
	}
	duplicate := strconv.QuoteToASCII("duplicate key " + gh("sub"))
	if got := g.Admits.String(); got != `{aud="sts.amazonaws.com", sub=?(`+duplicate+`), `+longSKey+`=?(`+duplicate+`, `+strconv.QuoteToASCII("folding of "+longSKey)+`, "provider `+githubHost+` or another")}` || g.Exact() || !hasCaveatOn(g, "sub") {
		t.Errorf("Admits = %s, exact %v; the certain duplicate names the reason", got, g.Exact())
	}
	for _, tok := range []token{{"aud": "sts.amazonaws.com", "sub": mainBranch}, {"aud": "sts.amazonaws.com", "sub": devBranch}, {"aud": "sts.amazonaws.com", "sub": "repo:x/y"}} {
		if !g.Admits.Admits(tok) {
			t.Errorf("%v is admitted: which copy is deployed is not known", tok)
		}
	}
	// Two certain duplicates that may be one key: each is named, then both.
	two := oneGrant(t, github(`{"StringEquals": {"`+gh("sub")+`": "a", "`+gh("SUB")+`": "b", "`+longSKey+`": "c", "token.actions.githubu`+longS+`ercontent.com:SUB": "d"}}`))
	want = `the keys "token.actions.githubusercontent.com:sub" and "token.actions.githubu\u017fercontent.com:sub" each appear more than once under StringEquals; "token.actions.githubusercontent.com:sub" and "token.actions.githubu\u017fercontent.com:sub" are one key if AWS folds letters outside ASCII, which no page documents; a JSON decoder keeps one and the deployed policy may carry either, so the claim is not constrained`
	if a, ok := findAnomaly(two, DuplicateKey, "StringEquals"); !ok || a.Message != want {
		t.Errorf("two certain groups: anomaly = %+v, %v; want %q", a, ok, want)
	}
}

// TestSAMLAudIsReadFromTheAssertionsRecipientField: SAML:aud is not a fact
// about the request, as an AWS service's keys are: AWS fills it from the
// SAML assertion, and from the assertion's Recipient field rather than its
// Audience. The claim stays Unknown, as this parser reads no SAML
// assertion; only the sentence says where the value comes from.
func TestSAMLAudIsReadFromTheAssertionsRecipientField(t *testing.T) {
	const want = `the condition key "SAML:aud" is filled from the SAML assertion: AWS says "The value for this key comes from the SAML Recipient field in the assertion, not the Audience field.", and this parser does not read SAML assertions, so the claim is not constrained`
	gs := policyGrants(t, "27-saml-aud-from-the-recipient-field")
	if len(gs) != 1 {
		t.Fatalf("%d grants, want 1", len(gs))
	}
	g := gs[0]
	if g.Issuer != "arn:aws:iam::123456789012:saml-provider/AcmeSSO" || !g.Admits.IsTop() || g.Exact() || !hasCaveatOn(g, "saml:aud") {
		t.Errorf("SAML:aud on a SAML provider: issuer %s, %s exact %v; want every identity, declared, with a caveat on saml:aud", g.Issuer, g.Admits, g.Exact())
	}
	if a, ok := findAnomaly(g, trust.Unmodelled, "SAML:aud"); !ok || a.Claim != "saml:aud" || a.Message != want {
		t.Errorf("anomaly on SAML:aud = %+v, %v;\nwant the sentence %s", a, ok, want)
	}
	// The key is the same whoever the principal is, and so is its sentence.
	role := oneGrant(t, statement(`"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::123456789012:role/ci"}, "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"saml:aud": "https://signin.aws.amazon.com/saml"}}`))
	if a, ok := findAnomaly(role, trust.Unmodelled, "saml:aud"); !ok || a.Message != strings.Replace(want, `"SAML:aud"`, `"saml:aud"`, 1) {
		t.Errorf("anomaly on saml:aud on a role = %+v, %v", a, ok)
	}
}

// TestServiceConditionKeysAreRequestContext: a key whose prefix names an
// AWS service rather than an identity provider, iam:ResourceTag/env or
// saml:sub, describes the request or the role, not a claim of the token.
// Read as another provider's key it became an exact constraint on a claim
// no token carries, and the grant rejected every token AWS admits. A
// provider's prefix is a host, which has a dot; a service prefix never
// does, so the two are told apart by the dot.
func TestServiceConditionKeysAreRequestContext(t *testing.T) {
	const sentence = " is a fact about the request, not a claim of the token, so this parser does not evaluate it and the claim is not constrained"
	gs := policyGrants(t, "18-service-condition-keys")
	if len(gs) != 3 {
		t.Fatalf("%d grants, want 3", len(gs))
	}
	tagged := bySid(gs, "ResourceTagBesideASubject")
	if len(tagged) != 1 {
		t.Fatalf("%d grants for the tagged statement", len(tagged))
	}
	if want := `{aud="sts.amazonaws.com", iam:resourcetag/env=?("iam:resourcetag/env"), sub="` + mainBranch + `"}`; tagged[0].Admits.String() != want || tagged[0].Exact() || !hasCaveatOn(tagged[0], "iam:resourcetag/env") {
		t.Errorf("iam:ResourceTag on an OIDC principal: %s exact %v; want %s inexact", tagged[0].Admits, tagged[0].Exact(), want)
	}
	if a, ok := findAnomaly(tagged[0], trust.Unmodelled, "iam:ResourceTag/env"); !ok || a.Claim != "iam:resourcetag/env" || a.Message != `the condition key "iam:ResourceTag/env"`+sentence {
		t.Errorf("anomaly = %+v, %v", a, ok)
	}
	if !tagged[0].Admits.Admits(token{"aud": "sts.amazonaws.com", "sub": mainBranch}) {
		t.Errorf("the main branch is admitted whatever the role's tags")
	}
	saml := bySid(gs, "SamlSubjectOnARole")
	if len(saml) != 1 {
		t.Fatalf("%d grants for the SAML statement", len(saml))
	}
	if want := `{aws:principalaccount="123456789012", aws:principalarn="arn:aws:iam::123456789012:role/ci", saml:sub=?("saml:sub")}`; saml[0].Issuer != AWSPrincipalIssuer || saml[0].Admits.String() != want || saml[0].Exact() || !hasCaveatOn(saml[0], "saml:sub") {
		t.Errorf("saml:sub on a role principal: %s exact %v; want %s inexact", saml[0].Admits, saml[0].Exact(), want)
	}
	if a, ok := findAnomaly(saml[0], trust.Unmodelled, "saml:sub"); !ok || a.Message != `the condition key "saml:sub"`+sentence {
		t.Errorf("anomaly = %+v, %v", a, ok)
	}
	if !saml[0].Admits.Admits(token{"aws:principalaccount": "123456789012", "aws:principalarn": "arn:aws:iam::123456789012:role/ci"}) {
		t.Errorf("the named role is admitted")
	}
	deny := bySid(gs, "DenyByResourceTag")
	if len(deny) != 1 || !deny[0].Admits.IsEmpty() || deny[0].Exact() {
		t.Fatalf("Deny by a resource tag: %+v; want nothing denied, declared", deny)
	}
	for _, c := range []struct{ kind, construct string }{{trust.Unmodelled, "iam:ResourceTag/env"}, {trust.Unmodelled, "Deny"}} {
		if _, ok := findAnomaly(deny[0], c.kind, c.construct); !ok {
			t.Errorf("the Deny lacks the %s anomaly: %v", c.construct, deny[0].Anomalies)
		}
	}
	// Any service prefix reads the same way, and a Deny built on one is
	// not applied.
	for _, key := range []string{"iam:ResourceTag/env", "saml:namequalifier", "ec2:SourceInstanceARN"} {
		deny := oneGrant(t, statement(`"Effect": "Deny", "Principal": {"AWS": "123456789012"}, "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"`+key+`": "x"}}`))
		if !deny.Admits.IsEmpty() || deny.Exact() {
			t.Errorf("Deny on %s: %s exact %v; want nothing denied, declared", key, deny.Admits, deny.Exact())
		}
		if _, ok := findAnomaly(deny, trust.Unmodelled, "Deny"); !ok {
			t.Errorf("Deny on %s does not say it is not applied: %v", key, deny.Anomalies)
		}
	}
	// On the anonymous principal too: a service key is not a provider's.
	anyone := awsFace(t, statement(`"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"iam:ResourceTag/env": "prod"}}`))
	if a, ok := findAnomaly(anyone, trust.Unmodelled, "iam:ResourceTag/env"); !ok || !strings.HasSuffix(a.Message, sentence) {
		t.Errorf("anonymous principal: anomaly = %+v, %v", a, ok)
	}
	// Another provider's key still stays verbatim: its prefix is a host.
	foreign := oneGrant(t, github(`{"StringEquals": {"accounts.google.com:aud": "x"}}`))
	if foreign.Admits.String() != `{accounts.google.com:aud="x"}` || !foreign.Exact() {
		t.Errorf("a built-in provider's key on a GitHub grant stays verbatim: %s exact %v", foreign.Admits, foreign.Exact())
	}
}

// TestPolicyVariableInAKeyIsUnknown: the variables page allows a policy
// variable in the Resource element and in condition values, never in a
// key. A key holding one was read as the literal claim name, called
// exact, and rejected every token; which key AWS reads it as is not
// known, and a variable is never compared as a literal.
func TestPolicyVariableInAKeyIsUnknown(t *testing.T) {
	gs := policyGrants(t, "20-policy-variable-in-a-key")
	if len(gs) != 2 {
		t.Fatalf("%d grants, want 2", len(gs))
	}
	inClaim := bySid(gs, "VariableInTheClaimPosition")
	if want := `{${aws:username}=?("${aws:username}"), aud="sts.amazonaws.com"}`; len(inClaim) != 1 || inClaim[0].Admits.String() != want || inClaim[0].Exact() || !hasCaveatOn(inClaim[0], "${aws:username}") {
		t.Errorf("variable in the claim position: %+v; want %s inexact", inClaim, want)
	}
	if len(inClaim) == 1 && !inClaim[0].Admits.Admits(token{"aud": "sts.amazonaws.com"}) {
		t.Errorf("a token with aud alone is admitted")
	}
	inProvider := bySid(gs, "VariableInTheProviderPosition")
	if len(inProvider) != 1 || !inProvider[0].Admits.IsTop() || inProvider[0].Exact() || !hasCaveatOn(inProvider[0], "${aws:principaltag/provider}:sub") {
		t.Errorf("variable in the provider position: %+v; want everything, declared", inProvider)
	}
	cases := []struct {
		key, variable string
		claim         trust.ClaimKey
	}{
		{gh("${aws:username}"), "${aws:username}", "${aws:username}"},
		{"${aws:username}:sub", "${aws:username}", "${aws:username}:sub"},
		{gh("sub${*}"), "${*}", "sub${*}"},
		{"aws:PrincipalTag/${aws:username}", "${aws:username}", "aws:principaltag/${aws:username}"},
	}
	for _, c := range cases {
		g := oneGrant(t, github(`{"StringEquals": {"`+c.key+`": "x"}}`))
		if !g.Admits.IsTop() || g.Exact() || !hasCaveatOn(g, c.claim) {
			t.Errorf("%s: Admits = %s, exact %v, caveats %v; want Unknown on %q, declared", c.key, g.Admits, g.Exact(), g.Admits.Caveats(), c.claim)
		}
		want := "the condition key " + strconv.Quote(c.key) + " holds the policy variable " + c.variable + "; AWS documents variables in condition values and the Resource element, not in keys, so which key it names is not known and the claim is not constrained"
		if a, ok := findAnomaly(g, trust.Unmodelled, c.variable); !ok || a.Claim != c.claim || a.Message != want {
			t.Errorf("%s: anomaly = %+v, %v; want %q", c.key, a, ok, want)
		}
	}
	// Under the 2008 language "${" is literal text in a key as in a value,
	// and the grant says so.
	literal := oneGrant(t, `{"Version": "2008-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Federated": "`+githubProvider+`"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {"`+gh("${aws:username}")+`": "x"}}}]}`)
	if literal.Admits.String() != `{${aws:username}="x"}` || !literal.Exact() {
		t.Errorf("2008: %s exact %v", literal.Admits, literal.Exact())
	}
	if a, ok := findAnomaly(literal, VariableIsLiteral, "${aws:username}"); !ok || a.Claim != "${aws:username}" || a.Message != `the condition key "`+gh("${aws:username}")+`" holds "${aws:username}", which is literal text because this document's Version does not resolve policy variables; if a variable was meant, the condition does not do what it looks like it does` {
		t.Errorf("2008: anomaly = %+v, %v", a, ok)
	}
}

// TestOperatorNamesAreQuotedWhenNotDocumented: a sentence naming an
// operator AWS documents spells it as AWS does; any other spelling is
// quoted, so an empty or a lookalike name is visible rather than a blank.
func TestOperatorNamesAreQuotedWhenNotDocumented(t *testing.T) {
	empty := oneGrant(t, github(`{"": {"`+gh("sub")+`": "x"}}`))
	if a, ok := findAnomaly(empty, trust.Unmodelled, ""); !ok || a.Claim != "sub" || a.Message != `operator "" on sub is not modelled by this parser, so the claim is not constrained` {
		t.Errorf("empty operator: anomaly = %+v, %v", a, ok)
	}
	if c := empty.Admits.Caveats(); len(c) != 1 || c[0].Reason != `operator "" on sub is not modelled by this parser, so the claim is not constrained` {
		t.Errorf("empty operator: caveats %v", c)
	}
	null := oneGrant(t, github(`{"": null}`))
	if a, ok := findAnomaly(null, Malformed, ""); !ok || a.Message != `the operator block "" is null (null), not an object, so what it requires is not known` {
		t.Errorf("empty operator on a null block: anomaly = %+v, %v", a, ok)
	}
	blank := oneGrant(t, github(`{" ": {}}`))
	if a, ok := findAnomaly(blank, Malformed, " "); !ok || a.Message != `the operator block " " lists no keys; the IAM grammar requires at least one, so what it requires is not known` {
		t.Errorf("blank operator on an empty block: anomaly = %+v, %v", a, ok)
	}
	twice := oneGrant(t, github(`{"": {"`+gh("sub")+`": "x"}, "": {"`+gh("aud")+`": "y"}}`))
	if !slices.ContainsFunc(twice.Anomalies, func(a trust.Anomaly) bool {
		return a.Kind == DuplicateKey && a.Message == `the operator "" appears more than once in the Condition; a JSON decoder keeps one block and the deployed policy may carry either`
	}) {
		t.Errorf("empty operator twice: %v", twice.Anomalies)
	}
	// A lookalike letter is spelled as its escape.
	lookalike := oneGrant(t, github(`{"String`+cyrillicIe+`quals": {"`+gh("sub")+`": 5}}`))
	for _, want := range []string{
		`operator "String\u0415quals" on sub is not modelled by this parser, so the claim is not constrained`,
		`"String\u0415quals" on sub has a value that is a number (5) where a string or a list of strings is expected, so the claim is not constrained`,
	} {
		if !slices.ContainsFunc(lookalike.Anomalies, func(a trust.Anomaly) bool { return a.Message == want }) {
			t.Errorf("lookalike operator: anomalies %v lack %q", lookalike.Anomalies, want)
		}
	}
	// A claim spelled outside ASCII is quoted in the sentence too.
	claim := oneGrant(t, github(`{"ArnLike": {"`+gh(cjk)+`": "x"}}`))
	if a, ok := findAnomaly(claim, trust.Unmodelled, "ArnLike"); !ok || a.Message != `operator ArnLike on "\u4e2d" is not modelled by this parser, so the claim is not constrained` {
		t.Errorf("non-ASCII claim: anomaly = %+v, %v", a, ok)
	}
}

// TestVacuitySentenceFollowsTheEffect: an operator that passes on an
// absent key restricts nothing in an Allow, and in a Deny it denies more
// than it reads. The operators page says so for the Deny: "the request is
// still denied even if the condition key is not present". Which tokens
// the Deny denies beside those depends on the operator: a positive one
// denies the values it names, a negated one every value but them, so the
// value named is the one token a negated Deny does not deny. The set is
// sound either way; the sentence a user reads must be true either
// way.
func TestVacuitySentenceFollowsTheEffect(t *testing.T) {
	denies := map[string]string{
		"StringEqualsIfExists":              " on sub passes when the claim is absent, so this Deny denies tokens without the claim as well as the ones it names",
		"ForAllValues:StringLike":           " on sub passes when the claim is absent, so this Deny denies tokens without the claim as well as the ones it names",
		"ForAllValues:ArnLikeIfExists":      " on sub passes when the claim is absent, so this Deny denies tokens without the claim as well as the ones it names",
		"StringNotEqualsIfExists":           " on sub passes when the claim is absent, so this Deny denies tokens without the claim as well as every token whose claim does not match the values it names",
		"StringNotLikeIfExists":             " on sub passes when the claim is absent, so this Deny denies tokens without the claim as well as every token whose claim does not match the values it names",
		"StringNotEqualsIgnoreCaseIfExists": " on sub passes when the claim is absent, so this Deny denies tokens without the claim as well as every token whose claim does not match the values it names",
		"ArnNotLikeIfExists":                " on sub passes when the claim is absent, so this Deny denies tokens without the claim as well as every token whose claim does not match the values it names",
		"NotIpAddressIfExists":              " on sub passes when the claim is absent, so this Deny denies tokens without the claim as well as every token whose claim does not match the values it names",
		"ForAllValues:StringNotEquals":      " on sub passes when the claim is absent, so this Deny denies tokens without the claim as well as every token whose claim does not match the values it names",
	}
	for op, sentence := range denies {
		deny := oneGrant(t, statement(`"Effect": "Deny", "Principal": {"Federated": "`+githubProvider+`"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"`+op+`": {"`+gh("sub")+`": "`+mainBranch+`"}}`))
		if a, ok := findAnomaly(deny, trust.Unmodelled, op); !ok || a.Message != op+sentence {
			t.Errorf("Deny with %s: anomaly = %+v, %v; want %q", op, a, ok, op+sentence)
		}
		if !deny.Admits.IsEmpty() || deny.Exact() || !hasCaveatOn(deny, "sub") {
			t.Errorf("Deny with %s: %s exact %v; the set is still nothing denied, declared", op, deny.Admits, deny.Exact())
		}
		for _, effect := range []string{"Allow", "allow"} {
			g := oneGrant(t, statement(`"Effect": "`+effect+`", "Principal": {"Federated": "`+githubProvider+`"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"`+op+`": {"`+gh("sub")+`": "`+mainBranch+`"}}`))
			if a, ok := findAnomaly(g, trust.Unmodelled, op); !ok || a.Message != op+" on sub passes when the claim is absent, so it does not restrict what it looks like it restricts" {
				t.Errorf("%s with %s: anomaly = %+v, %v", effect, op, a, ok)
			}
		}
	}
}

// TestValueListsScaleWithTheDocument: a StringEquals over thousands of
// values once joined them one at a time, each Join renormalising the
// union so far, cubic in the list; 4,000 values took over a minute and
// 8,000 never returned. A 300 KB document must project in time and
// memory proportional to what it says.
func TestValueListsScaleWithTheDocument(t *testing.T) {
	values := make([]string, 8000)
	for i := range values {
		values[i] = fmt.Sprintf(`"repo:acme/r%d:ref:refs/heads/main"`, i)
	}
	raw := github(`{"StringEquals": {"` + gh("sub") + `": [` + strings.Join(values, ", ") + `]}}`)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	start := time.Now()
	g := oneGrant(t, raw)
	elapsed := time.Since(start)
	runtime.ReadMemStats(&after)
	allocated := after.TotalAlloc - before.TotalAlloc
	if !g.Exact() || !g.Admits.Admits(token{"sub": "repo:acme/r7999:ref:refs/heads/main"}) || g.Admits.Admits(token{"sub": "repo:acme/r8000:ref:refs/heads/main"}) {
		t.Errorf("the list is the union of its values: %v", g.Exact())
	}
	if limit := uint64(512 << 20); allocated > limit {
		t.Errorf("allocated %d MB projecting %d bytes, limit %d MB", allocated>>20, len(raw), limit>>20)
	}
	if elapsed > 30*time.Second {
		t.Errorf("projecting %d values took %v", len(values), elapsed)
	}
	t.Logf("%d values, %d bytes: %v, %d MB allocated", len(values), len(raw), elapsed, allocated>>20)
	// Thousands of unrecognised operators on one key merged their reasons
	// one at a time the same way.
	var blocks []string
	for i := 0; i < 20000; i++ {
		blocks = append(blocks, fmt.Sprintf(`"Op%d": {"%s": "x"}`, i, gh("sub")))
	}
	start = time.Now()
	g = oneGrant(t, github(`{`+strings.Join(blocks, ", ")+`}`))
	if elapsed := time.Since(start); elapsed > 30*time.Second || g.Exact() {
		t.Errorf("%d operators on one key took %v, exact %v", len(blocks), elapsed, g.Exact())
	}
}

// TestMayNameReadsKeysAsTheParserFilesThem: a caveat is filed under the
// key's name as the parser read it, and a classifier asking whether an
// unread constraint was on a claim that names a tenant gets its answer from
// the parser's own rules. Each document below leaves a constraint unread,
// and the caveat it declares must be one MayName reads as possibly on the
// claim the key could be, and never on a claim it cannot be: another
// provider's key, or a key that folds onto some other claim.
func TestMayNameReadsKeysAsTheParserFilesThem(t *testing.T) {
	cases := []struct {
		name      string
		raw       string
		issuer    trust.IssuerRef
		may, mayN []trust.ClaimKey
	}{
		{"a set operator on the subject", github(`{"ForAnyValue:StringLike": {"` + gh("sub") + `": "repo:acme/*"}}`), githubIssuer, []trust.ClaimKey{"sub"}, []trust.ClaimKey{"aud", "repository_owner"}},
		{"a long s in the claim", github(`{"StringEquals": {"` + gh(longS+"ub") + `": "` + mainBranch + `"}}`), githubIssuer, []trust.ClaimKey{"sub"}, []trust.ClaimKey{"aud"}},
		{"a long s in an owner claim", github(`{"StringEquals": {"` + gh("repo"+longS+"itory_owner") + `": "acme"}}`), githubIssuer, []trust.ClaimKey{"repository_owner"}, []trust.ClaimKey{"sub", "repository"}},
		{"a long s in the provider", github(`{"StringEquals": {"token.actions.githubu` + longS + `ercontent.com:sub": "` + mainBranch + `"}}`), githubIssuer, []trust.ClaimKey{"sub"}, []trust.ClaimKey{"aud"}},
		{"a kelvin sign in the provider", github(`{"StringEquals": {"to` + kelvinSign + `en.actions.githubusercontent.com:repository_owner_id": "1"}}`), githubIssuer, []trust.ClaimKey{"repository_owner_id"}, []trust.ClaimKey{"sub", "repository_owner"}},
		{"a capital i with a dot in the provider", github(`{"StringEquals": {"TOKEN.ACTIONS.G` + dottedI + `THUBUSERCONTENT.COM:SUB": "` + mainBranch + `"}}`), githubIssuer, []trust.ClaimKey{"sub"}, []trust.ClaimKey{"aud"}},
		{"a variable in the key", github(`{"StringEquals": {"` + gh("${aws:username}") + `": "x"}}`), githubIssuer, []trust.ClaimKey{"sub", "repository_owner", "aud"}, nil},
		{"another provider's key under a set operator", github(`{"ForAnyValue:StringLike": {"gitlab.com:sub": "x"}}`), githubIssuer, nil, []trust.ClaimKey{"sub"}},
		{"a request key spelled beyond ASCII", github(`{"StringEquals": {"aw` + longS + `:SourceIp": "203.0.113.7"}}`), githubIssuer, []trust.ClaimKey{"aws:sourceip"}, []trust.ClaimKey{"sub"}},
		{"a dotless i in the organisation key", statement(`"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"aws:PrincipalOrg` + dotlessI + `D": "o-a1b2c3d4e5"}}`), AWSPrincipalIssuer, []trust.ClaimKey{"aws:principalorgid"}, []trust.ClaimKey{"aws:principalaccount", "aws:principalarn"}},
		{"a key the tenancy claims do not include", statement(`"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole", "Condition": {"ForAnyValue:StringLike": {"aws:PrincipalOrgPaths": "o-a1b2c3d4e5/*"}}`), AWSPrincipalIssuer, nil, []trust.ClaimKey{"aws:principalorgid", "aws:principalaccount", "aws:principalarn"}},
	}
	for _, c := range cases {
		var caveats []eval.Caveat
		for _, g := range mustParse(t, c.raw).Grants(role, LowercaseVocabulary(githubIssuer)) {
			if g.Issuer == c.issuer {
				caveats = append(caveats, g.Admits.Caveats()...)
			}
		}
		if len(caveats) == 0 {
			t.Errorf("%s: the grant on %s carries no caveat, so nothing here was examined", c.name, c.issuer)
			continue
		}
		mayName := func(claim trust.ClaimKey) bool {
			return slices.ContainsFunc(caveats, func(cv eval.Caveat) bool { return MayName(cv.Claim, c.issuer, claim) })
		}
		for _, claim := range c.may {
			if !mayName(claim) {
				t.Errorf("%s: no caveat of %v is read as possibly on %s", c.name, caveats, claim)
			}
		}
		for _, claim := range c.mayN {
			if mayName(claim) {
				t.Errorf("%s: a caveat of %v is read as possibly on %s, which its key cannot be", c.name, caveats, claim)
			}
		}
	}
	// A provider registered from a URL ending in a slash keeps it in its
	// keys, where the issuer drops it.
	if !MayName(trust.ClaimKey("host.example/:"+longS+"ub"), "https://host.example", "sub") {
		t.Error("a key with the provider's trailing slash is not read as the provider's")
	}
	// A key may write more of them, and so may an issuer whose provider does.
	for _, c := range []struct {
		key    trust.ClaimKey
		issuer trust.IssuerRef
	}{{"host.example//:sub", "https://host.example"}, {"host.example/a//:sub", "https://host.example/a"}, {"host.example/a:sub", "https://host.example/a//"}} {
		if !MayName(c.key, c.issuer, "sub") || MayName(c.key, c.issuer, "aud") {
			t.Errorf("MayName(%q, %q): sub %v, aud %v; want sub alone", c.key, c.issuer, MayName(c.key, c.issuer, "sub"), MayName(c.key, c.issuer, "aud"))
		}
	}
	// So is a key of a provider that is not named plainly, or beside an issuer
	// that is not, however far the two names are.
	for _, c := range []struct {
		key    trust.ClaimKey
		issuer trust.IssuerRef
	}{
		{"host.example.:sub", "https://host.example"}, {"host.example:sub", "https://host.example."}, {"host.example/:sub", "https://host.example."},
		{"host.example/a//b:sub", "https://host.example/a/b"}, {"host.example/a/b:sub", "https://host.example//a/b"},
		{"host.example..:sub", "https://host.example"}, {"host.example:443:sub", "https://host.example"}, {"host.example:sub", "https://host.example:443"},
		{"host.example/a.:sub", "https://host.example/a"}, {"host.example/./a:sub", "https://host.example/a"}, {"host.example/%61:sub", "https://host.example/a"},
		{"eu.host.example.:sub", "https://host.example"}, {"host.example/ab:sub", "https://host.example/a//b"},
		{"/host.example:sub", "https://host.example"}, {"host.example:x:sub", "https://host.example"},
		{"host.example/a?q:sub", "https://host.example/a"}, {"host.example/a:sub", "https://host.example/a#f"}, {"me@host.example:sub", "https://host.example"},
		{"host.example/a:sub", "https://host.example/a\u00a0"}, {"host.example/%2561:sub", "https://host.example/a"}, {"host.example/a./b:sub", "https://host.example/a/b"},
		{"https://host.example:sub", "https://host.example"}, {"host.example/a:sub", "https://host.example/A"},
	} {
		if !MayName(c.key, c.issuer, "sub") || MayName(c.key, c.issuer, "aud") {
			t.Errorf("MayName(%q, %q): sub %v, aud %v; want sub alone", c.key, c.issuer, MayName(c.key, c.issuer, "sub"), MayName(c.key, c.issuer, "aud"))
		}
	}
	for _, c := range []struct {
		key    trust.ClaimKey
		issuer trust.IssuerRef
	}{
		{"eu.host.example:sub", "https://host.example"}, {"other.example/:sub", "https://host.example"}, {"host.example/ab:sub", "https://host.example/a/b"},
		{"aws:sub", "https://host.example"}, {"aws:requesttag/x:sub", "https://host.example"}, {"host.example.:sub", "aws:sts"},
	} {
		if MayName(c.key, c.issuer, "sub") {
			t.Errorf("MayName(%q, %q) reads another provider's key as the provider's", c.key, c.issuer)
		}
	}
}

// TestAsksNoParticularValueReadsTheCaveatsTheParserFiles: each condition
// below is parsed from a statement a vendor's account is trusted by, and
// every caveat the parser files on the external ID is read. A condition a
// caller meets by sending no external ID, or one of its own choosing, asks
// for none in particular; every other caveat says nothing of what the
// claim may hold.
func TestAsksNoParticularValueReadsTheCaveatsTheParserFiles(t *testing.T) {
	cases := []struct {
		name      string
		condition string
		want      bool
	}{
		{"StringLike with a star", `{"StringLike": {"sts:ExternalId": "*"}}`, true},
		{"StringLike with wildcards alone", `{"StringLike": {"sts:ExternalId": ["**", "*"]}}`, true},
		{"an operator with the IfExists suffix", `{"StringEqualsIfExists": {"sts:ExternalId": "vendor-abc"}}`, true},
		{"an operator with the ForAllValues prefix", `{"ForAllValues:StringEquals": {"sts:ExternalId": "vendor-abc"}}`, true},
		{"StringNotEquals", `{"StringNotEquals": {"sts:ExternalId": "vendor-abc"}}`, true},
		{"StringNotLike", `{"StringNotLike": {"sts:ExternalId": "vendor-*"}}`, true},
		{"StringNotEqualsIgnoreCase", `{"StringNotEqualsIgnoreCase": {"sts:ExternalId": "vendor-abc"}}`, true},
		{"Null true", `{"Null": {"sts:ExternalId": "true"}}`, true},
		{"Null false", `{"Null": {"sts:ExternalId": "false"}}`, true},
		{"an operator with the ForAnyValue prefix", `{"ForAnyValue:StringEquals": {"sts:ExternalId": "vendor-abc"}}`, false},
		{"Null of neither value", `{"Null": {"sts:ExternalId": "maybe"}}`, false},
		{"an operator this parser does not model", `{"StringEqualsIgnoreCase": {"sts:ExternalId": "vendor-abc"}}`, false},
		{"StringLike that lists no values", `{"StringLike": {"sts:ExternalId": []}}`, false},
		{"an operator block written twice", `{"StringEquals": {"sts:ExternalId": "vendor-abc"}, "StringEquals": {"sts:ExternalId": "vendor-xyz"}}`, false},
		{"an operator spelled unlike the grammar", `{"stringequals": {"sts:ExternalId": "vendor-abc"}}`, false},
		{"Null with the IfExists suffix", `{"NullIfExists": {"sts:ExternalId": "true"}}`, false},
	}
	for _, c := range cases {
		g := oneGrant(t, statement(`"Effect": "Allow", "Principal": {"AWS": "123456789012"}, "Action": "sts:AssumeRole", "Condition": `+c.condition))
		var caveats []eval.Caveat
		for _, cv := range g.Admits.Caveats() {
			if cv.Claim == ExternalIDClaim {
				caveats = append(caveats, cv)
			}
		}
		if len(caveats) == 0 {
			t.Errorf("%s: no caveat on %s, so nothing here was examined: %v", c.name, ExternalIDClaim, g.Admits.Caveats())
			continue
		}
		for _, cv := range caveats {
			if got := AsksNoParticularValue(cv); got != c.want {
				t.Errorf("%s: AsksNoParticularValue(%q) = %v, want %v", c.name, cv.Reason, got, c.want)
			}
		}
	}
}

// The subjects the immutable-format tests read. GitHub's OIDC reference
// gives the immutable syntax repo:OWNER@OWNER-ID/REPO@REPO-ID:ref:refs/heads/BRANCH
// and prints the environment and pull_request contexts in the name form
// only; the immutable ones here put the ids in the repo segment, where the
// reference says they always are.
const (
	immutableMain    = "repo:acme@123456/infra@456789:ref:refs/heads/main"
	immutableDev     = "repo:acme@123456/infra@456789:ref:refs/heads/dev"
	immutableTag     = "repo:acme@123456/infra@456789:ref:refs/tags/v1.0.0"
	immutableProd    = "repo:acme@123456/infra@456789:environment:prod"
	immutablePull    = "repo:acme@123456/infra@456789:pull_request"
	immutableSibling = "repo:acme@123456/web@222222:ref:refs/heads/main"
	// The names acme and infra registered again by someone else, under new
	// ids: what the immutable form exists to keep out.
	immutableRecycled = "repo:acme@999999/infra@111111:ref:refs/heads/main"
	// An owner id that begins with acme's, and an owner whose name does.
	immutableLongerID   = "repo:acme@1234567/infra@456789:ref:refs/heads/main"
	immutableOtherOwner = "repo:acme-x@777777/infra@888888:ref:refs/heads/main"
	legacyProd          = "repo:acme/infra:environment:prod"
	legacyPull          = "repo:acme/infra:pull_request"
	legacySibling       = "repo:acme/web:ref:refs/heads/main"
)

// subjectGrant is the one grant of a GitHub statement that pins the
// audience and puts op on sub with values, written as JSON: a string or a
// list.
func subjectGrant(t *testing.T, op, values string) trust.Grant {
	t.Helper()
	if op == "StringEquals" {
		return oneGrant(t, github(`{"StringEquals": {"`+gh("aud")+`": "sts.amazonaws.com", "`+gh("sub")+`": `+values+`}}`))
	}
	return oneGrant(t, github(`{"StringEquals": {"`+gh("aud")+`": "sts.amazonaws.com"}, "`+op+`": {"`+gh("sub")+`": `+values+`}}`))
}

// subjectsAdmitted holds g to an exact reading that admits every subject in
// in and none in out, each on a token with the audience g pins.
func subjectsAdmitted(t *testing.T, label string, g trust.Grant, in, out []string) {
	t.Helper()
	if !g.Exact() {
		t.Errorf("%s: Admits = %s is not exact", label, g.Admits)
	}
	for _, sub := range in {
		if !g.Admits.Admits(token{"aud": "sts.amazonaws.com", "sub": sub}) {
			t.Errorf("%s: %s is not admitted; Admits = %s", label, sub, g.Admits)
		}
	}
	for _, sub := range out {
		if g.Admits.Admits(token{"aud": "sts.amazonaws.com", "sub": sub}) {
			t.Errorf("%s: %s is admitted; Admits = %s", label, sub, g.Admits)
		}
	}
}

// TestLegacySubjectPatternsAdmitNoImmutableSubject: a role written for the
// name form keeps admitting the name form and admits no immutable subject,
// its own repository and branch included. AWS's StringLike is case-sensitive
// with "*" any run and "?" one character, and StringEquals is exact
// matching: "repo:acme/" is a literal prefix, and an immutable subject has
// "@123456" where it has "/".
func TestLegacySubjectPatternsAdmitNoImmutableSubject(t *testing.T) {
	immutable := []string{immutableMain, immutableDev, immutableTag, immutableProd, immutablePull, immutableSibling, immutableRecycled}
	cases := []struct {
		name, op, values string
		in, out          []string
	}{
		{"any context of one repository", "StringLike", `"repo:acme/infra:*"`,
			[]string{mainBranch, legacyProd, legacyPull}, []string{legacySibling}},
		{"one branch, equal", "StringEquals", `"` + mainBranch + `"`,
			[]string{mainBranch}, []string{legacyProd, legacyPull, legacySibling}},
		{"one branch, like", "StringLike", `"` + mainBranch + `"`,
			[]string{mainBranch}, []string{legacyProd, legacyPull, legacySibling}},
		{"any repository of one owner", "StringLike", `"repo:acme/*"`,
			[]string{mainBranch, legacyProd, legacyPull, legacySibling}, nil},
	}
	for _, c := range cases {
		subjectsAdmitted(t, c.name, subjectGrant(t, c.op, c.values), c.in, append(c.out, immutable...))
	}
}

// TestConditionsAdvisedForImmutableSubjects: the conditions GitHub's pages
// give for the immutable subject, each with all it admits. GitHub's OIDC
// reference and AWS guide, and the README of AWS's credentials action, pin
// one branch under StringEquals, which admits that one subject. GitHub's
// Docker guide writes repo:my-org@OWNER-ID/* for an organisation, which
// admits every repository, branch, tag, environment and pull request of
// owner id 123456, and both patterns where an organisation's repositories
// use both formats, which admits the name form of every repository under
// the name acme besides. None admits the names registered again under new
// ids, nor an owner id or name that only begins with acme's.
func TestConditionsAdvisedForImmutableSubjects(t *testing.T) {
	cases := []struct {
		name, op, values string
		in, out          []string
	}{
		{"one immutable branch", "StringEquals", `"` + immutableMain + `"`,
			[]string{immutableMain},
			[]string{mainBranch, immutableDev, immutableTag, immutableProd, immutablePull, immutableSibling, immutableRecycled, immutableLongerID}},
		{"every repository of one owner id", "StringLike", `"repo:acme@123456/*"`,
			[]string{immutableMain, immutableDev, immutableTag, immutableProd, immutablePull, immutableSibling},
			[]string{mainBranch, legacySibling, immutableRecycled, immutableLongerID, immutableOtherOwner}},
		{"both formats of one owner", "StringLike", `["repo:acme/*", "repo:acme@123456/*"]`,
			[]string{mainBranch, legacyProd, legacyPull, legacySibling, immutableMain, immutableDev, immutableTag, immutableProd, immutablePull, immutableSibling},
			[]string{immutableRecycled, immutableLongerID, immutableOtherOwner, "repo:acme-x/infra:ref:refs/heads/main"}},
	}
	for _, c := range cases {
		subjectsAdmitted(t, c.name, subjectGrant(t, c.op, c.values), c.in, c.out)
	}
}

// TestImmutableSubjectPatterns: StringLike and StringEquals over the
// immutable form, read by AWS's operators table. "*" is any run and "?" one
// character, either crossing "@", "/" and ":"; under StringEquals both are
// the characters themselves, "Exact matching". Every comparison is
// case-sensitive, and the GitHub pages read do not say how the token cases
// the names, so a casing other than the policy's is not admitted.
func TestImmutableSubjectPatterns(t *testing.T) {
	cases := []struct {
		name, op, values string
		in, out          []string
	}{
		// The name with any id admits the names registered again under new
		// ids, which the immutable form exists to keep out.
		{"the owner's name and any id", "StringLike", `"repo:acme@*/*"`,
			[]string{immutableMain, immutableProd, immutablePull, immutableSibling, immutableRecycled, immutableLongerID},
			[]string{mainBranch, immutableOtherOwner, "repo:Acme@123456/infra@456789:ref:refs/heads/main"}},
		{"a star under StringEquals after the id", "StringEquals", `"repo:acme@123456/*"`,
			[]string{"repo:acme@123456/*"},
			[]string{immutableMain, immutableSibling, immutablePull}},
		{"a star under StringEquals for the id", "StringEquals", `"repo:acme@*/*"`,
			[]string{"repo:acme@*/*"},
			[]string{immutableMain, immutableRecycled, immutableSibling}},
		{"one environment", "StringEquals", `"` + immutableProd + `"`,
			[]string{immutableProd},
			[]string{legacyProd, "repo:acme@123456/infra@456789:environment:Prod", "repo:acme@123456/infra@456789:environment:prod-eu", immutableMain, immutablePull}},
		{"any environment", "StringLike", `"repo:acme@123456/infra@456789:environment:*"`,
			[]string{immutableProd, "repo:acme@123456/infra@456789:environment:staging"},
			[]string{immutableMain, immutablePull, immutableTag, legacyProd}},
		{"branches only", "StringLike", `"repo:acme@123456/infra@456789:ref:refs/heads/*"`,
			[]string{immutableMain, immutableDev},
			[]string{immutablePull, immutableTag, immutableProd}},
		{"pull requests", "StringEquals", `"` + immutablePull + `"`,
			[]string{immutablePull},
			[]string{legacyPull, immutableMain}},
		// Six characters each: the ids registered again are admitted too.
		{"ids of six characters", "StringLike", `"repo:acme@??????/infra@??????:ref:refs/heads/main"`,
			[]string{immutableMain, immutableRecycled},
			[]string{immutableLongerID, "repo:acme@12345/infra@456789:ref:refs/heads/main", immutableDev}},
		// One character, any character: another owner's name is admitted.
		{"one character after the owner's name", "StringLike", `"repo:acme?*"`,
			[]string{mainBranch, immutableMain, immutableRecycled, immutableOtherOwner, "repo:acmex/infra:ref:refs/heads/main"},
			[]string{"repo:acme", "repo:acm/infra:ref:refs/heads/main"}},
		{"the owner's name in another casing", "StringLike", `"repo:Acme@123456/*"`,
			[]string{"repo:Acme@123456/infra@456789:ref:refs/heads/main"},
			[]string{immutableMain, "repo:ACME@123456/infra@456789:ref:refs/heads/main"}},
		{"the token's names in another casing", "StringEquals", `"` + immutableMain + `"`,
			[]string{immutableMain},
			[]string{"repo:Acme@123456/Infra@456789:ref:refs/heads/main"}},
	}
	for _, c := range cases {
		subjectsAdmitted(t, c.name, subjectGrant(t, c.op, c.values), c.in, c.out)
	}
}

// TestAWildcardUnderStringEqualsIsTheCharacter: AWS's condition operators
// table gives StringEquals as "Exact matching, case sensitive", so a * or a
// ? in its value is the character, and the value admits the one subject
// spelled so; a StringEquals written where StringLike was meant reads as a
// pattern and does not work as one. Each such value on sub is noted, with
// what AWS compares and the operator that reads wildcards. The same text
// under StringLike is a pattern and is not noted, and neither are the
// escapes ${*} and ${?}, which write the character on purpose, nor a star
// on aud.
func TestAWildcardUnderStringEqualsIsTheCharacter(t *testing.T) {
	const kind = "wildcard-is-literal"
	noted := func(g trust.Grant) []trust.Anomaly {
		var out []trust.Anomaly
		for _, a := range g.Anomalies {
			if a.Kind == kind {
				out = append(out, a)
			}
		}
		return out
	}
	values := []string{
		"repo:octo-org/*",
		"repo:acme@*/*",
		"repo:acme@??????/infra@??????:ref:refs/heads/main",
		"repo:acme@*/infra@*:environment:prod",
	}
	for _, v := range values {
		g := subjectGrant(t, "StringEquals", `"`+v+`"`)
		subjectsAdmitted(t, v+" under StringEquals", g, []string{v}, []string{mainBranch, immutableMain, immutableProd, "repo:octo-org/octo-repo:ref:refs/heads/main"})
		notes := noted(g)
		if len(notes) != 1 || notes[0].Claim != "sub" || notes[0].Construct != "StringEquals" || notes[0].Source != "statement[0].Condition" {
			t.Errorf("%s under StringEquals: notes %+v, want one %s on sub", v, notes, kind)
		}
	}
	octo := noted(subjectGrant(t, "StringEquals", `"repo:octo-org/*"`))
	if want := `the value "repo:octo-org/*" on sub is compared as written: AWS's condition operators table gives StringEquals as "Exact matching, case sensitive", so each "*" it holds is the character, not a wildcard, and the value matches only a sub that is exactly this text; StringLike is the operator that reads * and ? as wildcards`; len(octo) != 1 || octo[0].Message != want {
		t.Errorf("notes = %+v\nwant the message %s", octo, want)
	}
	both := noted(subjectGrant(t, "StringEquals", `["repo:acme@??????/infra@*:ref:refs/heads/main", "`+mainBranch+`"]`))
	if len(both) != 1 || !strings.Contains(both[0].Message, `so each "*" and "?" it holds is the character`) {
		t.Errorf("a value holding both wildcards beside one holding none: notes %+v", both)
	}
	for _, op := range []string{"ForAnyValue:StringEquals", "ForAllValues:StringEquals", "StringEqualsIfExists"} {
		if notes := noted(subjectGrant(t, op, `"repo:octo-org/*"`)); len(notes) != 1 || notes[0].Construct != op {
			t.Errorf("%s: notes %+v, want one %s", op, notes, kind)
		}
	}
	for _, v := range values {
		g := subjectGrant(t, "StringLike", `"`+v+`"`)
		if notes := noted(g); notes != nil || !g.Exact() {
			t.Errorf("%s under StringLike: exact %v, notes %+v; want a pattern and no note", v, g.Exact(), notes)
		}
	}
	for _, c := range []struct{ name, document string }{
		{"escapes under StringEquals", github(`{"StringEquals": {"` + gh("aud") + `": "sts.amazonaws.com", "` + gh("sub") + `": ["repo:acme/${*}:ref:refs/heads/main", "repo:acme/infra${?}:ref:refs/heads/main"]}}`)},
		{"a star on aud", github(`{"StringEquals": {"` + gh("aud") + `": "*", "` + gh("sub") + `": "` + mainBranch + `"}}`)},
		{"a star under StringNotEquals", github(`{"StringEquals": {"` + gh("aud") + `": "sts.amazonaws.com"}, "StringNotEquals": {"` + gh("sub") + `": "repo:octo-org/*"}}`)},
		{"a value that is not a string", github(`{"StringEquals": {"` + gh("aud") + `": "sts.amazonaws.com", "` + gh("sub") + `": ["repo:octo-org/*", 7]}}`)},
	} {
		if notes := noted(oneGrant(t, c.document)); notes != nil {
			t.Errorf("%s: notes %+v, want none", c.name, notes)
		}
	}
}

package aws_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/registry"
	"github.com/CloudArq-net/cloudarq/internal/trust"
	"github.com/CloudArq-net/issuers/tenancy"
)

// The keys of sign-in providers beside an AWS principal, read as the
// command reads them, with the census's vocabulary: which of them a session
// may hold with several values, and which it holds with one or not at all.

const (
	sessionRole  = `{"AWS": "arn:aws:iam::111122223333:role/deploy"}`
	sessionPool  = "cognito-identity.amazonaws.com"
	sessionEKS   = "oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE"
	sessionOther = "idp.example.com"
	sessionSTS   = "a1d2b0fd-1177-4468-9351-2f0000000723.tokens.sts.global.api.aws"
	// CircleCI's provider and Entra's, each with its path in another case than
	// the census has it: AWS reads a key in any case, so its keys are theirs.
	sessionCircleCI = "oidc.circleci.com/ORG/11111111-2222-3333-4444-555555555555"
	sessionEntra    = "login.microsoftonline.com/11111111-2222-3333-4444-555555555555/V2.0"
)

// census is the vocabulary the command reads a policy with.
var census = aws.DocumentedKeys(registry.AWSDocumentsConditionKey, registry.AWSDocumentsMultivalued, registry.AWSReadsAMultiValuedClaim)

// sessionStatement is a statement on principal, through the action it
// assumes a role with.
func sessionStatement(effect, principal, condition string) string {
	action := "sts:AssumeRole"
	if strings.Contains(principal, "Federated") {
		action = "sts:AssumeRoleWithWebIdentity"
	}
	return `{"Effect": "` + effect + `", "Principal": ` + principal + `, "Action": "` + action + `", "Condition": ` + condition + `}`
}

// sessionGrants reads a policy of the statements given.
func sessionGrants(t *testing.T, vocabulary aws.ClaimVocabulary, statements ...string) []trust.Grant {
	t.Helper()
	raw := `{"Version": "2012-10-17", "Statement": [` + strings.Join(statements, ", ") + `]}`
	doc, err := aws.ParseTrustPolicy([]byte(raw))
	if err != nil {
		t.Fatalf("%s: %v", raw, err)
	}
	return doc.Grants(trust.TargetRef{}, vocabulary)
}

// plain is a condition of one key under one operator, listing one value.
func plain(operator, key, value string) string {
	return `{"` + operator + `": {"` + key + `": "` + value + `"}}`
}

// TestASessionsProviderKeyMayHoldSeveralValues: a session of an AWS
// principal's role may have come from a sign-in provider, and carries the
// provider's keys AWS marks "Available in session". One that may hold
// several values holds them there too, so a condition on it with no set
// prefix is not read, in an Allow, where it would name its callers exactly,
// and in a Deny, where it would refuse them exactly. A key that holds one
// value, and one AWS says no session carries, is read as it was.
func TestASessionsProviderKeyMayHoldSeveralValues(t *testing.T) {
	for _, c := range []struct {
		name, principal, key string
		exact                bool
	}{
		{"amr of an identity pool", sessionRole, sessionPool + ":amr", false},
		{"amr under an account", `{"AWS": "111122223333"}`, sessionPool + ":amr", false},
		{"amr under an account's root", `{"AWS": "arn:aws:iam::111122223333:root"}`, sessionPool + ":amr", false},
		{"amr under a user", `{"AWS": "arn:aws:iam::111122223333:user/dana"}`, sessionPool + ":amr", false},
		{"amr in another case", sessionRole, "Cognito-Identity.amazonaws.com:AMR", false},
		{"amr by the Default tab", sessionRole, "token.actions.githubusercontent.com:amr", false},
		{"aud of a cluster's tokens", sessionRole, sessionEKS + ":aud", false},
		{"aud of a cluster, its path in another case", sessionRole, strings.ToLower(sessionEKS) + ":AUD", false},
		{"aud of a provider nobody surveyed", sessionRole, sessionOther + ":aud", false},
		{"amr of a provider nobody surveyed", sessionRole, sessionOther + ":amr", false},
		{"a key of a provider nobody surveyed", sessionRole, sessionOther + ":groups", false},
		{"aud of a provider with a port", sessionRole, sessionOther + ":8443:aud", false},
		{"a key AWS does not document for the provider", sessionRole, "token.actions.githubusercontent.com:runner_environment", false},
		{"a key AWS's table for the provider leaves out", sessionRole, "graph.facebook.com:email", false},
		{"a provider's name no host has", sessionRole, "idp.example.com/a b:aud", false},

		{"sub of GitHub's tokens", sessionRole, "token.actions.githubusercontent.com:sub", true},
		{"aud of GitHub's tokens", sessionRole, "token.actions.githubusercontent.com:aud", true},
		{"sub of an identity pool", sessionRole, sessionPool + ":sub", true},
		{"aud of an identity pool", sessionRole, sessionPool + ":aud", true},
		{"sub of a cluster's tokens", sessionRole, sessionEKS + ":sub", true},
		{"sub of a provider whose keys are not recorded", sessionRole, "gitlab.com:sub", true},
		{"sub of a provider nobody surveyed", sessionRole, sessionOther + ":sub", true},
		{"aud of a provider, its path in another case", sessionRole, sessionEntra + ":aud", true},
		{"a key whose name holds a colon and ends in sub", sessionRole, sessionOther + ":acme:sub", false},
		{"digits before sub, a port or the claim's own", sessionRole, sessionOther + ":8443:sub", false},
		{"digits no port has before sub", sessionRole, sessionOther + ":111122223333:sub", false},
		{"digits before oaud", sessionRole, sessionOther + ":111122223333:oaud", false},
		{"sub AWS's table for the provider leaves out", sessionRole, "oidc.circleci.com/org/1c5a2f7e:sub", true},

		{"not in session: a key of GitHub's tab", sessionRole, "token.actions.githubusercontent.com:repository", true},
		{"not in session: oaud, read from a claim of several values", sessionRole, sessionEKS + ":oaud", true},
		{"not in session: oaud of a provider nobody surveyed", sessionRole, sessionOther + ":oaud", true},
		{"not in session: email of a provider nobody surveyed", sessionRole, sessionOther + ":Email", true},
		{"not in session: a key of GitLab.com's tab", sessionRole, "gitlab.com:namespace_id", true},
		{"not in session: a key of Buildkite's tab", sessionRole, "agent.buildkite.com:pipeline_id", true},
		{"not in session: a key of the AWS STS tab", sessionRole, sessionSTS + ":ou_path", true},
		{"not in session: a key of Oracle's tab", sessionRole, "idcs-abc123.identity.oraclecloud.com:rpst_id", true},
		{"not in session: oaud of an identity pool", sessionRole, sessionPool + ":oaud", true},
		{"not in session: a key of CircleCI's tab, its path in another case", sessionRole, sessionCircleCI + ":oidc.circleci.com/project-id", true},
		{"GitLab.com's key on another host is not in its tab", sessionRole, "gitlab.example.com:namespace_id", false},
		{"GitLab.com's key on a host that ends in its name", sessionRole, "notgitlab.com:namespace_id", false},

		// The Default tab's No is for a provider "not listed in the tab
		// options", and these are listed.
		{"oaud, which GitLab.com's tab leaves out", sessionRole, "gitlab.com:oaud", false},
		{"oaud of GitLab.com, written with a slash", sessionRole, "gitlab.com/:oaud", false},
		{"email, which GitLab.com's tab leaves out", sessionRole, "GitLab.com:email", false},
		{"oaud, which Buildkite's tab leaves out", sessionRole, "agent.buildkite.com:oaud", false},
		{"oaud, which Oracle's tab leaves out", sessionRole, "idcs-abc123.identity.oraclecloud.com:oaud", false},
		{"oaud, which the AWS STS tab leaves out", sessionRole, sessionSTS + ":oaud", false},
		{"oaud, which CircleCI's tab leaves out, its path in another case", sessionRole, sessionCircleCI + ":oaud", false},
		{"email, which the identity pools' tab leaves out", sessionRole, sessionPool + ":email", false},

		{"a token of one provider carries no key of another", `{"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"}`, sessionPool + ":amr", true},
		{"a service comes from no sign-in provider", `{"Service": "ec2.amazonaws.com"}`, sessionPool + ":amr", true},
	} {
		for _, effect := range []string{"Allow", "Deny"} {
			for _, operator := range []string{"StringEquals", "StringLike"} {
				g := sessionGrants(t, census, sessionStatement(effect, c.principal, plain(operator, c.key, "authenticated")))[0]
				if g.Exact() != c.exact {
					t.Errorf("%s, %s %s: %s exact %v, want exact %v", c.name, effect, operator, g.Admits, g.Exact(), c.exact)
				}
				if holds := effect == "Allow" || c.exact; g.Admits.IsEmpty() == holds {
					t.Errorf("%s, %s %s: %s, empty %v", c.name, effect, operator, g.Admits, g.Admits.IsEmpty())
				}
			}
		}
	}
}

// TestASessionsKeyOfSeveralValuesIsNamed: the note names the key that may
// hold several values and says AWS does not document what an operator
// without a set prefix does then. It never says AWS lets the caller in.
func TestASessionsKeyOfSeveralValuesIsNamed(t *testing.T) {
	for _, c := range []struct {
		name, key  string
		vocabulary aws.ClaimVocabulary
		want       string
	}{
		{"a key AWS documents as multivalued", sessionPool + ":amr", census,
			`StringEquals on cognito-identity.amazonaws.com:amr has no set prefix, and AWS documents the condition key "cognito-identity.amazonaws.com:amr" as multivalued, which a policy tests with condition set operators; what an operator without one does on such a key AWS does not document, so the claim is not constrained`},
		{"a key read from a claim of several values", sessionEKS + ":aud", census,
			`StringEquals on ` + strings.ToLower(sessionEKS) + `:aud has no set prefix, and a token of "https://` + sessionEKS + `" may carry several values in the claim AWS reads the condition key "` + sessionEKS + `:aud" from; how many of them AWS compares, and what an operator without a set prefix does on them, AWS does not document, so the claim is not constrained`},
		{"a key of a provider nobody surveyed", sessionOther + ":aud", census,
			`StringEquals on idp.example.com:aud has no set prefix, and the condition key "idp.example.com:aud" may hold several values in the session of a caller who signed in through that provider, since this parser knows of no sentence that it holds one; what an operator without a set prefix does on several AWS does not document, so the claim is not constrained`},
		{"a key read with no vocabulary", sessionPool + ":amr", nil,
			`StringEquals on cognito-identity.amazonaws.com:amr has no set prefix, and the condition key "cognito-identity.amazonaws.com:amr" may hold several values in the session of a caller who signed in through that provider, since this parser knows of no sentence that it holds one; what an operator without a set prefix does on several AWS does not document, so the claim is not constrained`},
	} {
		g := sessionGrants(t, c.vocabulary, sessionStatement("Allow", sessionRole, plain("StringEquals", c.key, "x")))[0]
		if len(g.Anomalies) != 1 {
			t.Errorf("%s: %d anomalies, want 1: %+v", c.name, len(g.Anomalies), g.Anomalies)
			continue
		}
		if a := g.Anomalies[0]; a.Kind != trust.Unmodelled || a.Claim != trust.ClaimKey(strings.ToLower(c.key)) || a.Construct != c.key || a.Message != c.want {
			t.Errorf("%s: anomaly %+v,\nwant the sentence %s", c.name, a, c.want)
		}
	}
}

// TestTheCaseOfASessionsKeys holds testdata/policies case 31 to its rationale.
func TestTheCaseOfASessionsKeys(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "policies", "31-a-key-a-session-holds-several-values-of.json"))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := aws.ParseTrustPolicy(raw)
	if err != nil {
		t.Fatal(err)
	}
	const inRole = `{aws:principalaccount="111122223333", aws:principalarn="arn:aws:iam::111122223333:role/`
	want := map[string]struct {
		admits    string
		exact     bool
		anomalies int
	}{
		"TwoConditionsNoOneValueMeets": {inRole + `deploy", cognito-identity.amazonaws.com:amr=?("multivalued key")}`, false, 2},
		"AProviderNobodySurveyed":      {inRole + `reader", idp.example.com:aud=?("key of a session")}`, false, 1},
		"AKeyOfOneValue":               {inRole + `ci", token.actions.githubusercontent.com:sub="repo:acme/infra:ref:refs/heads/main"}`, true, 0},
		"AKeyNoSessionCarries":         {inRole + `build", gitlab.com:namespace_id="12345"}`, true, 0},
		"DenyOnTheSameKey":             {eval.Nothing().String(), false, 2},
	}
	grants := doc.Grants(trust.TargetRef{}, census)
	if len(grants) != len(want) {
		t.Fatalf("%d grants, want %d", len(grants), len(want))
	}
	for _, g := range grants {
		var statement struct{ Sid string }
		if err := json.Unmarshal(g.Source, &statement); err != nil {
			t.Fatal(err)
		}
		if w := want[statement.Sid]; g.Admits.String() != w.admits || g.Exact() != w.exact || len(g.Anomalies) != w.anomalies {
			t.Errorf("%s: %s, exact %v, %d anomalies; want %s, exact %v, %d", statement.Sid, g.Admits, g.Exact(), len(g.Anomalies), w.admits, w.exact, w.anomalies)
		}
	}
}

// TestASetOperatorOnASessionsKeyStaysUnread: ForAnyValue, which this parser
// reads on the principal's own multivalued key, is not read on the key of a
// provider a session may have come from, whose claim it is not.
func TestASetOperatorOnASessionsKeyStaysUnread(t *testing.T) {
	for _, operator := range []string{"ForAnyValue:StringEquals", "ForAnyValue:StringLike", "ForAllValues:StringEquals", "StringEqualsIfExists", "StringNotEquals", "Null"} {
		g := sessionGrants(t, census, sessionStatement("Allow", sessionRole, plain(operator, sessionPool+":amr", "false")))[0]
		if g.Exact() || g.Admits.IsEmpty() {
			t.Errorf("%s: %s exact %v, want callers held and not exact", operator, g.Admits, g.Exact())
		}
	}
}

// sessionReadings are the ways an operator without a set prefix might read a
// key of several values, none of which AWS documents: that one of the values
// matches, that each does, and that the first does.
var sessionReadings = []struct {
	name  string
	match func(held, listed []string) bool
}{
	{"any value", func(held, listed []string) bool {
		return slices.ContainsFunc(held, func(v string) bool { return slices.Contains(listed, v) })
	}},
	{"every value", func(held, listed []string) bool {
		return !slices.ContainsFunc(held, func(v string) bool { return !slices.Contains(listed, v) })
	}},
	{"the first value", func(held, listed []string) bool { return slices.Contains(listed, held[0]) }},
}

// readsNobody is whether the grants say nobody is let in: each term of each
// Allow is refused whole by a Deny read exactly, one of whose terms holds
// each claim it names to a set the Allow's is within, as the answer takes a
// refusal.
func readsNobody(grants []trust.Grant) bool {
	for _, g := range grants {
		if g.Effect != trust.Allow {
			continue
		}
		for _, term := range g.Admits.Terms() {
			if !slices.ContainsFunc(grants, func(d trust.Grant) bool {
				return d.Effect == trust.Deny && d.Exact() && slices.ContainsFunc(d.Admits.Terms(), func(deny eval.Term) bool {
					for claim, set := range deny {
						held, ok := term[claim]
						if !ok || eval.IsUnknown(held) || eval.IsUnknown(set) || !eval.Within(held, set) {
							return false
						}
					}
					return true
				})
			}) {
				return false
			}
		}
	}
	return true
}

// TestNoSessionAWSMayLetInIsReadAsNobody holds every policy of an Allow of
// one or two conditions on a key, and a Deny of one or none, over three
// values: where a session gets in under a reading of the operators AWS
// leaves open, the policy is not read as nobody. On a key of one value the
// answer is AWS's both ways, nobody where no value gets in and nowhere else,
// so that no such key is widened.
//
// What each policy that hid a caller was is told apart by what hid it. The
// Allow's two conditions, each met by another value, were met in one value,
// which no value met, or one the Deny then refused. Beside an Allow of one
// condition a Deny hides nobody while StringEquals and StringLike are read
// alike, since what matches the Allow's list then matches a Deny's that
// holds it; it does where the two are read apart.
func TestNoSessionAWSMayLetInIsReadAsNobody(t *testing.T) {
	const unauthenticated, authenticated, facebook = "unauthenticated", "authenticated", "graph.facebook.com"
	lists := [][]string{{unauthenticated}, {authenticated}, {facebook}, {unauthenticated, authenticated}, {unauthenticated, facebook}, {authenticated, facebook}, {unauthenticated, authenticated, facebook}}
	orNone := append([][]string{nil}, lists...)
	// What amr holds, as AWS lists it: only unauthenticated, or
	// authenticated and the name of the login provider.
	several := [][]string{{unauthenticated}, {authenticated, facebook}, {facebook, authenticated}}
	one := lists[:3]
	written := func(list []string) string {
		b, err := json.Marshal(list)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for _, c := range []struct {
		key      string
		sessions [][]string
		single   bool
	}{
		{sessionPool + ":amr", several, false},
		{sessionEKS + ":aud", several, false},
		{sessionOther + ":aud", several, false},
		{sessionOther + ":groups", several, false},
		{sessionPool + ":sub", one, true},
		{"token.actions.githubusercontent.com:sub", one, true},
		{"gitlab.com:sub", one, true},
	} {
		policies, nobody := 0, 0
		var by []string // what hid a caller, in the order met
		hidden, first := map[string]int{}, map[string]string{}
		for _, equals := range lists {
			for _, like := range orNone {
				condition := `{"StringEquals": {"` + c.key + `": ` + written(equals) + `}`
				if like != nil {
					condition += `, "StringLike": {"` + c.key + `": ` + written(like) + `}`
				}
				allow := sessionStatement("Allow", sessionRole, condition+"}")
				for _, denied := range orNone {
					statements := []string{allow}
					if denied != nil {
						statements = append(statements, sessionStatement("Deny", sessionRole, `{"StringLike": {"`+c.key+`": `+written(denied)+`}}`))
					}
					policies++
					read := readsNobody(sessionGrants(t, census, statements...))
					if read {
						nobody++
					}
					// letIn is the first session let in, by the readings of the
					// two operators alike before apart.
					letIn := func(alike bool) string {
						for i, e := range sessionReadings {
							for j, l := range sessionReadings {
								for _, held := range c.sessions {
									if (i == j) == alike && e.match(held, equals) && (like == nil || l.match(held, like)) && (denied == nil || !l.match(held, denied)) {
										return "a session holding " + written(held) + ", StringEquals comparing " + e.name + " and StringLike " + l.name
									}
								}
							}
						}
						return ""
					}
					who, what := letIn(true), "the operators read alike, "
					if who == "" {
						who, what = letIn(false), "the operators read apart, "
					}
					if c.single && !read && who == "" {
						t.Errorf("%s holds one value and is read as letting in someone no value lets in: %s", c.key, strings.Join(statements, " "))
					}
					if !read || who == "" {
						continue
					}
					switch {
					case readsNobody(sessionGrants(t, census, allow)):
						what += "the Allow's two conditions met in one value"
					case like == nil:
						what += "a Deny beside an Allow of one condition"
					default:
						what += "a Deny beside an Allow of two conditions"
					}
					if hidden[what]++; hidden[what] == 1 {
						by, first[what] = append(by, what), strings.Join(statements, " ")+" hides "+who
					}
				}
			}
		}
		for _, what := range by {
			t.Errorf("%s: %d policies read as nobody may let in a caller, %s; the first: %s", c.key, hidden[what], what, first[what])
		}
		if c.single && nobody == 0 {
			t.Errorf("%s: no policy of %d is read as nobody, so the test holds nothing", c.key, policies)
		}
		t.Logf("%s: %d policies, %d read as nobody", c.key, policies, nobody)
	}
}

// The sweep: every key that may hold several values, under every kind of
// principal the parser reads, for an Allow and a Deny, with each operator AWS
// documents alone and two of them on the key at once. AWS documents no answer
// for an operator without a set prefix on several values, so an answer read
// exactly is right only where it holds under every reading AWS could have,
// and what is asked here is whether any is not. What AWS would do is judged
// by the code below, which shares nothing with the parser: the operators, the
// comparisons and which callers hold which key are written again from AWS's
// pages, so that one mistake is not in both.

// The pages the keys and the operators below are taken from.
const (
	pageOfKeys       = "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html"
	pageOfGlobalKeys = "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html"
	pageOfSTSKeys    = "https://docs.aws.amazon.com/service-authorization/latest/reference/list_sts.html"
)

// sweptKey is a condition key the sweep asks about. provider is the host and
// path of the sign-in provider it is a claim of, and name what follows the
// colon; provider is empty for a key AWS fills, and name is then all of it.
type sweptKey struct {
	provider, name string
	// notInSession is set where AWS answers No in the Available in session
	// column, so that no role session carries the key.
	notInSession bool
}

func (k sweptKey) String() string {
	if k.provider == "" {
		return k.name
	}
	return k.provider + ":" + k.name
}

// keysAWSCallsMultivalued is the keys AWS's pages say hold several values,
// each group with the line that says so, as the page had it on 2026-12-22.
var keysAWSCallsMultivalued = []struct {
	line, page string
	keys       []sweptKey
}{
	{"The key is multivalued, meaning that you test it in a policy using condition set operators.", pageOfKeys, []sweptKey{
		{provider: sessionPool, name: "amr"},
		// The Default tab's, which the page gives for any provider it has no
		// tab for.
		{provider: "token.actions.githubusercontent.com", name: "amr"},
		{provider: sessionOther, name: "amr"},
	}},
	{"Value type: Multivalued.", pageOfKeys, []sweptKey{
		{provider: sessionSTS, name: "ou_path", notInSession: true},
		{name: "aws:TagKeys"},
	}},
	{"Items marked with [] can have a value that is a list of the specified type.", pageOfKeys, []sweptKey{
		{name: "saml:commonName"}, {name: "saml:cn"}, {name: "saml:edupersonaffiliation"}, {name: "saml:edupersonassurance"},
		{name: "saml:edupersonentitlement"}, {name: "saml:edupersonnickname"}, {name: "saml:edupersonorgunitdn"},
		{name: "saml:edupersonscopedaffiliation"}, {name: "saml:edupersontargetedid"}, {name: "saml:eduorghomepageuri"},
		{name: "saml:eduorgidentityauthnpolicyuri"}, {name: "saml:eduorglegalname"}, {name: "saml:eduorgsuperioruri"},
		{name: "saml:eduorgwhitepagesuri"}, {name: "saml:givenName"}, {name: "saml:mail"}, {name: "saml:name"},
		{name: "saml:organizationStatus"}, {name: "saml:primaryGroupSID"}, {name: "saml:surname"}, {name: "saml:uid"},
		{name: "saml:x500UniqueIdentifier"},
	}},
	{"This key is multivalued.", pageOfKeys, []sweptKey{
		{name: "iam:RequestIdentityProviderIssuers"}, {name: "iam:ResourceIdentityProviderIssuers"},
		{name: "sts:IdentityTokenAudience"}, {name: "sts:IdentityTokenScope"}, {name: "sts:RequestContextProviders"},
	}},
	{"Value type – Multivalued", pageOfGlobalKeys, []sweptKey{
		{name: "aws:PrincipalOrgPaths"}, {name: "aws:PrincipalServiceNamesList"}, {name: "aws:VpceOrgPaths"},
		{name: "aws:ResourceOrgPaths"}, {name: "aws:CalledVia"}, {name: "aws:SourceOrgPaths"},
	}},
	{"Filters access by the transitive tag keys that are passed in the request ArrayOfString", pageOfSTSKeys, []sweptKey{
		{name: "sts:TransitiveTagKeys"},
	}},
}

// keysNobodyRecorded are keys neither the vocabulary nor AWS's pages say
// anything of, so that several values are not ruled out: of a provider the
// census has not surveyed, and of one it records no keys for.
var keysNobodyRecorded = []sweptKey{
	{provider: sessionOther, name: "aud"},
	{provider: sessionOther, name: "groups"},
	{provider: sessionOther + ":8443/realms/acme", name: "aud"},
	{provider: "gitlab.com", name: "aud"},
	{provider: "gitlab.com", name: "groups_direct"},
	// Keys of the Default tab at a provider that has a tab of its own.
	{provider: "gitlab.com", name: "oaud"},
	{provider: "agent.buildkite.com", name: "oaud"},
	{provider: sessionCircleCI, name: "oaud"},
	// A key with a colon in its claim, and digits before it as a port has.
	{provider: sessionOther, name: "111122223333:sub"},
	{provider: sessionOther, name: "8443:sub"},
}

// keysOfTheVocabulary is every key of every provider of the census that the
// vocabulary reads as holding several values, or as read from a claim that
// may, each per-tenant provider under one tenant: a key added there is swept
// from then on. AWS's table answers Yes for amr, aud and sub on every tab
// that lists them, and No for oaud and email on every tab that lists those,
// which the AWS STS tab does not.
func keysOfTheVocabulary(t *testing.T) []sweptKey {
	t.Helper()
	const tenant = "11111111-2222-3333-4444-555555555555"
	var keys []sweptKey
	for _, issuer := range tenancy.All() {
		provider := strings.TrimSuffix(strings.TrimPrefix(issuer.Issuer, "https://"), "/")
		for strings.Contains(provider, "<") {
			before, rest, _ := strings.Cut(provider, "<")
			_, after, _ := strings.Cut(rest, ">")
			provider = before + tenant + after
		}
		ref, ok := aws.ProviderIssuer(provider)
		if !ok {
			t.Fatalf("%s names no provider", provider)
		}
		for _, key := range issuer.AWSConditionKeys {
			switch _, reading := census(ref, key.Key); reading {
			case aws.IssuerNotKnown, aws.KeyNotDocumented:
				t.Fatalf("%s:%s is a key of the census the vocabulary does not read", provider, key.Key)
			case aws.MultivaluedRead, aws.MultiValuedClaimRead:
				listed := !strings.HasSuffix(provider, ".tokens.sts.global.api.aws")
				keys = append(keys, sweptKey{provider: provider, name: key.Key, notInSession: listed && (key.Key == "oaud" || key.Key == "email")})
			}
		}
	}
	return keys
}

// sweptKeys is every key of the three lists, each once.
func sweptKeys(t *testing.T) []sweptKey {
	t.Helper()
	keys := keysOfTheVocabulary(t)
	if len(keys) == 0 {
		t.Fatal("the vocabulary reads no key as holding several values, so the sweep holds nothing of it")
	}
	for _, group := range keysAWSCallsMultivalued {
		keys = append(keys, group.keys...)
	}
	var once []sweptKey
	for _, key := range append(keys, keysNobodyRecorded...) {
		if !slices.Contains(once, key) {
			once = append(once, key)
		}
	}
	return once
}

// sweptPrincipal is a kind of principal beside a key: how it is written, and
// whether a caller it names may hold the key.
type sweptPrincipal struct {
	kind, written string
	mayHold       bool
}

// sweptPrincipals is every kind of principal the parser reads, beside key. A
// caller that is an AWS principal may hold a provider's key where AWS puts it
// in a role's session. A caller of "*" may hold any. A caller who signs in
// presents one provider's token, which holds that provider's keys and no
// other's, and a service signs in through none. A key AWS fills may be held
// beside any of them, but for the organization's: a service is in none
// (organisationKeys).
func sweptPrincipals(key sweptKey) []sweptPrincipal {
	ownIsHost, filledByAWS, inSession := !strings.ContainsAny(key.provider, "/:"), key.provider == "", !key.notInSession
	ofTheOrganisation := filledByAWS && strings.HasPrefix(strings.ToLower(key.name), "aws:principalorg")
	another := "token.actions.githubusercontent.com"
	if key.provider == another {
		another = "accounts.google.com"
	}
	principals := []sweptPrincipal{
		{"an account", `{"AWS": "111122223333"}`, inSession},
		{"an account's root", `{"AWS": "arn:aws:iam::111122223333:root"}`, inSession},
		{"a role", sessionRole, inSession},
		{"a user", `{"AWS": "arn:aws:iam::111122223333:user/dana"}`, inSession},
		{"every role, by a wildcard", `{"AWS": "arn:aws:iam::111122223333:role/*"}`, inSession},
		{"an ARN of another service", `{"AWS": "arn:aws:s3::111122223333:thing"}`, inSession},
		{"a role's session", `{"AWS": "arn:aws:sts::111122223333:assumed-role/deploy/build"}`, inSession},
		{"a federated user's session", `{"AWS": "arn:aws:sts::111122223333:federated-user/dana"}`, inSession},
		{"a deleted principal's id", `{"AWS": "a-principal-since-deleted"}`, inSession},
		{`"*"`, `"*"`, true},
		{`AWS "*"`, `{"AWS": "*"}`, true},
		{"another provider", `{"Federated": "arn:aws:iam::111122223333:oidc-provider/` + another + `"}`, filledByAWS},
		{"a SAML provider", `{"Federated": "arn:aws:iam::111122223333:saml-provider/idp"}`, filledByAWS},
		{"a service", `{"Service": "ec2.amazonaws.com"}`, filledByAWS && !ofTheOrganisation},
		{"a canonical user", `{"CanonicalUser": "a-canonical-user"}`, true},
	}
	if !filledByAWS {
		principals = append(principals, sweptPrincipal{"the key's provider", `{"Federated": "arn:aws:iam::111122223333:oidc-provider/` + key.provider + `"}`, true})
		if ownIsHost {
			principals = append(principals, sweptPrincipal{"the key's provider, by its name alone", `{"Federated": "` + key.provider + `"}`, true})
		}
	}
	return principals
}

// sweptOperators are the condition operators of AWS's page of them
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html,
// read 2026-12-22), without a set prefix or an IfExists.
var sweptOperators = []string{
	"StringEquals", "StringNotEquals", "StringEqualsIgnoreCase", "StringNotEqualsIgnoreCase", "StringLike", "StringNotLike",
	"NumericEquals", "NumericNotEquals", "NumericLessThan", "NumericLessThanEquals", "NumericGreaterThan", "NumericGreaterThanEquals",
	"DateEquals", "DateNotEquals", "DateLessThan", "DateLessThanEquals", "DateGreaterThan", "DateGreaterThanEquals",
	"Bool", "BinaryEquals", "IpAddress", "NotIpAddress", "ArnEquals", "ArnLike", "ArnNotEquals", "ArnNotLike", "Null",
}

// sweptTest is one operator and the values it lists.
type sweptTest struct {
	operator string
	values   []string
}

// matches is whether one value of the key is among those the operator lists,
// its Not aside, and whether this judge knows how the operator compares.
func (s sweptTest) matches(held string) (matches, known bool) {
	for _, listed := range s.values {
		switch {
		case strings.Contains(s.operator, "IgnoreCase"):
			matches = matches || strings.ToLower(held) == strings.ToLower(listed)
		case strings.Contains(s.operator, "Like"):
			matches = matches || likeAsAWS(listed, held)
		default:
			matches = matches || held == listed
		}
	}
	return matches, strings.Contains(s.operator, "String")
}

// likeAsAWS is whether text matches pattern, in which * is any characters,
// none among them, and ? is one.
func likeAsAWS(pattern, text string) bool {
	switch {
	case pattern == "":
		return text == ""
	case pattern[0] == '*':
		return likeAsAWS(pattern[1:], text) || text != "" && likeAsAWS(pattern, text[1:])
	}
	return text != "" && (pattern[0] == '?' || pattern[0] == text[0]) && likeAsAWS(pattern[1:], text[1:])
}

// answers is every answer AWS could give a caller holding held, all the
// readings an operator could have among them: true where one lets the
// condition pass, and where one fails it. On no value the condition fails,
// but for a Not, an IfExists and ForAllValues, which pass; on one value each
// operator does what the page says. On several, a set prefix says which must
// match, and without one no page does: any value may meet the condition,
// every value may have to, or none may do, and a Not may be read of each
// value or of the whole. An operator this judge cannot compare may do either.
func (s sweptTest) answers(held []string) (passes, fails bool) {
	not := strings.Contains(s.operator, "Not")
	answer := func(pass bool) { passes, fails = passes || pass, fails || !pass }
	some, every := false, true
	for _, value := range held {
		match, known := s.matches(value)
		if !known {
			return true, true
		}
		some, every = some || match != not, every && match != not
	}
	switch {
	case strings.HasPrefix(s.operator, "ForAllValues:"):
		answer(every)
	case strings.HasPrefix(s.operator, "ForAnyValue:"):
		answer(some)
	case s.operator == "Null":
		return true, true
	case len(held) == 0:
		answer(not || strings.HasSuffix(s.operator, "IfExists"))
	case len(held) == 1:
		answer(some)
	default:
		answer(some)
		answer(every)
		answer(false)
		if not {
			answer(true)
		}
	}
	return passes, fails
}

// sweptConditions is every condition the sweep writes on a key: each operator
// alone, with IfExists and with a set prefix, and two operators on the key at
// once, on values apart. The operators that compare text are written on two
// values as well, and two of them that pass on no absent key on values shared.
func sweptConditions() [][]sweptTest {
	const authenticated, facebook = "authenticated", "graph.facebook.com"
	values := func(operator string, listed ...string) sweptTest {
		if strings.Contains(operator, "Like") {
			listed[0] = listed[0][:4] + "*"
		}
		return sweptTest{operator, listed}
	}
	alone := slices.Clone(sweptOperators)
	for _, operator := range sweptOperators {
		if operator != "Null" {
			alone = append(alone, operator+"IfExists")
		}
		if strings.HasPrefix(operator, "String") {
			alone = append(alone, "ForAnyValue:"+operator, "ForAllValues:"+operator)
		}
	}
	var out [][]sweptTest
	for _, operator := range alone {
		out = append(out, []sweptTest{values(operator, authenticated)})
		if strings.Contains(operator, "String") {
			out = append(out, []sweptTest{values(operator, authenticated, facebook)})
		}
	}
	present := []string{"StringEquals", "StringLike", "StringEqualsIgnoreCase", "ForAnyValue:StringEquals", "ForAnyValue:StringLike"}
	together := append(present, "StringNotEquals", "StringNotLike", "StringNotEqualsIgnoreCase",
		"StringEqualsIfExists", "StringLikeIfExists", "StringNotEqualsIfExists", "ForAllValues:StringEquals")
	for i, first := range together {
		for j, second := range together[i+1:] {
			out = append(out, []sweptTest{values(first, authenticated), values(second, facebook)})
			if i+1+j < len(present) {
				out = append(out, []sweptTest{values(first, authenticated, facebook), values(second, facebook)})
			}
		}
	}
	return out
}

// kindOfTest is what the counts file a condition under.
func kindOfTest(tests []sweptTest) string {
	operator := tests[0].operator
	switch {
	case len(tests) > 1:
		return "two operators"
	case operator == "Null":
		return "Null"
	case strings.Contains(operator, ":"):
		return "a set operator"
	case strings.HasSuffix(operator, "IfExists"):
		return "with IfExists"
	case strings.Contains(operator, "Not"):
		return "the Not form"
	}
	return "alone"
}

// sweptCallers is what a caller may hold of a key: nothing, and one, two and
// three of the values the conditions list and values they do not.
func sweptCallers() [][]string {
	values := []string{"authenticated", "graph.facebook.com", "Authenticated", "unauthenticated"}
	callers := [][]string{nil}
	for held := 1; held < 1<<len(values)-1; held++ {
		var caller []string
		for i, value := range values {
			if held&(1<<i) != 0 {
				caller = append(caller, value)
			}
		}
		callers = append(callers, caller)
	}
	return callers
}

// says is what the parser's set says of a caller holding held of key: yes,
// no, or neither, where the set holds some of the values and not others, or
// is not known.
func says(admits eval.AdmittedSet, key sweptKey, held []string) (yes, no bool) {
	no = true
	for _, term := range admits.Terms() {
		set, ok := term[trust.ClaimKey(strings.ToLower(key.String()))]
		if own, isOwn := term[trust.ClaimKey(strings.ToLower(key.name))]; !ok && isOwn {
			set, ok = own, true
		}
		if !ok {
			return true, false
		}
		if eval.IsUnknown(set) {
			no = false
			continue
		}
		in := 0
		for _, value := range held {
			if set.Contains(value) {
				in++
			}
		}
		if in > 0 && in == len(held) {
			return true, false
		}
		no = no && in == 0
	}
	return false, no
}

// sweepCount is how many answers the sweep read of one kind, how many of them
// were exact, and how many were wrong, exact or not, as sweep says.
type sweepCount struct {
	kind               string
	read, exact, wrong int
}

// sweepCounts are the counts of one division of the sweep, in the order met.
type sweepCounts []sweepCount

func (c *sweepCounts) add(kind string, exact, wrong bool) {
	i := slices.IndexFunc(*c, func(count sweepCount) bool { return count.kind == kind })
	if i < 0 {
		i, *c = len(*c), append(*c, sweepCount{kind: kind})
	}
	count := &(*c)[i]
	count.read++
	if exact {
		count.exact++
	}
	if wrong {
		count.wrong++
	}
}

// falseClose is what the sweep found of one key under one kind of principal
// and one effect: how many conditions were answered wrong, and the first.
type falseClose struct {
	key               sweptKey
	principal, effect string
	conditions        int
	first             string
}

// sweep reads every key of keys under every kind of principal, for each
// effect and each of conditions, with vocabulary, and holds each answer to
// what AWS could do. An exact answer is wrong where AWS's readings differ,
// whatever it says, and where it says the other thing. One not exact is an
// upper bound, and is wrong where it leaves out a caller that a reading lets
// in, or, for a Deny, where it refuses anyone.
func sweep(t *testing.T, keys []sweptKey, conditions [][]sweptTest, vocabulary aws.ClaimVocabulary) (byDivision [5]sweepCounts, found []falseClose) {
	t.Helper()
	callers := sweptCallers()
	type answer struct{ passes, fails bool }
	answers := make([][]answer, len(conditions))
	for i, tests := range conditions {
		for _, held := range callers {
			// Two conditions pass where both do, each read its own way.
			both := answer{passes: true}
			for _, test := range tests {
				passes, fails := test.answers(held)
				both = answer{both.passes && passes, both.fails || fails}
			}
			answers[i] = append(answers[i], both)
		}
	}
	for _, key := range keys {
		written := make([]string, len(conditions))
		for i, tests := range conditions {
			blocks := make([]string, len(tests))
			for j, test := range tests {
				listed, err := json.Marshal(test.values)
				if err != nil {
					t.Fatal(err)
				}
				blocks[j] = `"` + test.operator + `": {"` + key.String() + `": ` + string(listed) + `}`
			}
			written[i] = "{" + strings.Join(blocks, ", ") + "}"
		}
		for _, principal := range sweptPrincipals(key) {
			for _, effect := range []string{"Allow", "Deny"} {
				statements, condition := make([]string, len(conditions)), map[string]int{}
				for i := range conditions {
					statements[i] = `{"Effect": "` + effect + `", "Principal": ` + principal.written + `, "Action": ["sts:AssumeRole", "sts:AssumeRoleWithWebIdentity", "sts:AssumeRoleWithSAML"], "Condition": ` + written[i] + `}`
					condition[statements[i]] = i
				}
				closes := falseClose{key: key, principal: principal.kind, effect: effect}
				grants := sessionGrants(t, vocabulary, statements...)
				for _, g := range grants {
					i, ok := condition[string(g.Source)]
					if !ok {
						t.Fatalf("a grant of no statement written: %s", g.Source)
					}
					wrong := false
					for n, held := range callers {
						if len(held) > 0 && !principal.mayHold {
							break
						}
						could := answers[i][n]
						yes, no := says(g.Admits, key, held)
						switch {
						case g.Exact():
							wrong = wrong || could.passes && could.fails || could.passes && no || could.fails && yes
						case effect == "Allow":
							wrong = wrong || could.passes && no
						default:
							wrong = wrong || !g.Admits.IsEmpty()
						}
					}
					if wrong {
						if closes.conditions++; closes.conditions == 1 {
							closes.first = statements[i]
						}
					}
					provider := key.provider
					if provider == "" {
						provider, _, _ = strings.Cut(key.name, ":")
						provider = "AWS's own, " + provider
					}
					for division, kind := range []string{"every answer", principal.kind, effect, kindOfTest(conditions[i]), provider} {
						byDivision[division].add(kind, g.Exact(), wrong)
					}
				}
				if len(grants) < len(statements) {
					t.Fatalf("%d grants of %d statements", len(grants), len(statements))
				}
				if closes.conditions > 0 {
					found = append(found, closes)
				}
			}
		}
	}
	return byDivision, found
}

// TestNoKeyOfSeveralValuesIsReadExactly is the sweep: no answer about a key
// that may hold several values is exact unless AWS gives it under every
// reading, and none leaves out a caller AWS may let in. Every one that does
// is named.
func TestNoKeyOfSeveralValuesIsReadExactly(t *testing.T) {
	keys, conditions := sweptKeys(t), sweptConditions()
	byDivision, found := sweep(t, keys, conditions, census)
	for _, f := range found {
		t.Errorf("%s under %s, %s: %d answered as AWS may not answer them; the first: %s", f.key, f.principal, f.effect, f.conditions, f.first)
	}
	if all := byDivision[0][0]; all.exact == 0 {
		t.Errorf("none of %d answers is exact, so the sweep holds nothing", all.read)
	}
	for division, name := range []string{"in all", "by principal", "by effect", "by operator", "by provider"} {
		for _, count := range byDivision[division] {
			t.Logf("%s, %s: %d answers, %d exact, %d wrong under a reading", name, count.kind, count.read, count.exact, count.wrong)
		}
	}
	t.Logf("%d keys, %d conditions, %d callers", len(keys), len(conditions), len(sweptCallers()))
}

// TestNoKeyOfSeveralValuesIsReadExactlyInCapitals sweeps every provider's
// keys written in capitals, provider and name, which AWS reads as the same
// keys, under the operators that compare text and two of them at once.
func TestNoKeyOfSeveralValuesIsReadExactlyInCapitals(t *testing.T) {
	var keys []sweptKey
	for _, key := range sweptKeys(t) {
		if key.provider != "" {
			keys = append(keys, sweptKey{provider: strings.ToUpper(key.provider), name: strings.ToUpper(key.name), notInSession: key.notInSession})
		}
	}
	var conditions [][]sweptTest
	for _, operator := range sweptOperators {
		if strings.HasPrefix(operator, "String") {
			conditions = append(conditions, []sweptTest{{operator, []string{"authenticated"}}})
		}
	}
	conditions = append(conditions, []sweptTest{{"StringEquals", []string{"authenticated"}}, {"StringLike", []string{"grap*"}}})
	byDivision, found := sweep(t, keys, conditions, census)
	for _, f := range found {
		t.Errorf("%s under %s, %s: %d answered as AWS may not answer them; the first: %s", f.key, f.principal, f.effect, f.conditions, f.first)
	}
	all := byDivision[0][0]
	if len(keys) == 0 || all.exact == 0 {
		t.Errorf("%d keys, %d answers, %d exact, so the sweep holds nothing", len(keys), all.read, all.exact)
	}
	t.Logf("%d keys, %d conditions: %d answers, %d exact, %d wrong under a reading", len(keys), len(conditions), all.read, all.exact, all.wrong)
}

// TestTheSweepSeesAKeyReadAsOneValue holds the sweep to finding what it is
// for: with a vocabulary that reads every key as one value, it names every
// key a provider's token or session may hold, under every principal whose
// identity or token this parser reads, for an Allow and for a Deny.
func TestTheSweepSeesAKeyReadAsOneValue(t *testing.T) {
	one := func(_ trust.IssuerRef, key string) (trust.ClaimKey, aws.KeyReading) {
		return trust.ClaimKey(strings.ToLower(key)), aws.ClaimRead
	}
	keys := sweptKeys(t)
	_, found := sweep(t, keys, [][]sweptTest{{{"StringEquals", []string{"authenticated"}}}}, one)
	seen := map[string]bool{}
	for _, f := range found {
		seen[fmt.Sprint(f.key, f.principal, f.effect)] = true
	}
	for _, key := range keys {
		principals := []string{"the key's provider"}
		if !key.notInSession {
			principals = append(principals, "an account", "an account's root", "a role", "a user")
		}
		for _, principal := range principals {
			for _, effect := range []string{"Allow", "Deny"} {
				if want := key.provider != ""; want != seen[fmt.Sprint(key, principal, effect)] {
					t.Errorf("%s under %s, %s: named %v, want %v", key, principal, effect, !want, want)
				}
			}
		}
	}
}

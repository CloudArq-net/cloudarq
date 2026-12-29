package report

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/ring"
)

// A Deny that leaves named owners alone: a trust that names no owner of a
// shared provider's tokens, beside a Deny refusing every token but those of
// the owners it names, lets in those owners or nobody, never anyone on the
// provider. AWS, on the policy evaluation logic page
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html):
// "An explicit deny in either of these policies overrides the allow."; and
// on the condition operators page
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html):
// "If the policy condition requires that the key is not matched, such as
// StringNotLike or ArnNotLike, and the right key is not present, the
// condition is true." The pages were read 24 December 2026.
//
// The Deny is read so only where it is read whole. Beside anything in doubt
// the answer stays anyone, since a door that is open must never read as
// less.

const (
	ownersHost = "token.actions.githubusercontent.com"
	hcpHost    = "app.terraform.io"
)

// tokenStatement is a statement on the tokens of host, a provider of the
// role's own account.
func tokenStatement(effect, host, condition string) string {
	return `{"Effect":"` + effect + `","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/` + host + `"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":` + condition + `}`
}

// anyToken is an Allow of every token of host under one audience.
func anyToken(host string) string {
	return tokenStatement("Allow", host, `{"StringEquals":{"`+host+`:aud":"sts.amazonaws.com"}}`)
}

// denyTokens is a Deny on GitHub's tokens under a condition in which "gh:"
// stands for the provider's host before a claim.
func denyTokens(condition string) string {
	return tokenStatement("Deny", ownersHost, strings.ReplaceAll(condition, `"gh:`, `"`+ownersHost+`:`))
}

func ownersPolicy(statements ...string) []byte {
	return []byte(`{"Version":"2012-10-17","Statement":[` + strings.Join(statements, ",") + `]}`)
}

// tokenPopulations are the populations of an answer's Allows of host.
func tokenPopulations(a Answer, host string) (pops []Population) {
	for _, g := range a.Grants {
		if g.Effect == "Allow" && g.Issuer == "https://"+host {
			pops = append(pops, g.Populations...)
		}
	}
	return pops
}

type denyOwnersCase struct {
	name   string
	host   string
	policy []byte
	// unnamed is whether a Deny of the policy leaves tokens by the number of
	// an enterprise or a repository, and none by an owner alone
	unnamed bool
}

// The words said after what an Allow lets in, of a Deny that names owners
// and of one that names none.
const (
	namesOwners   = "another one refuses every owner but those it names, and who is left is not worked out."
	namesNoOwners = "another one refuses some of them, and who is left is not worked out."
)

const acmeAlone = `{"StringNotLike":{"gh:sub":"repo:acme/*"}}`

// ownersLeft are the policies whose Denies refuse every token but those of
// the owners they name.
func ownersLeft() []denyOwnersCase {
	gh := func(name string, denies ...string) denyOwnersCase {
		statements := []string{anyToken(ownersHost)}
		for _, d := range denies {
			statements = append(statements, denyTokens(d))
		}
		return denyOwnersCase{name: name, host: ownersHost, policy: ownersPolicy(statements...)}
	}
	unnamed := func(c denyOwnersCase) denyOwnersCase {
		c.unnamed = true
		return c
	}
	return []denyOwnersCase{
		gh("one owner by sub", acmeAlone),
		gh("one exact sub", `{"StringNotEquals":{"gh:sub":"repo:acme/infra:ref:refs/heads/main"}}`),
		gh("one owner by sub, if the claim is there", `{"StringNotLikeIfExists":{"gh:sub":"repo:acme/*"}}`),
		gh("one exact sub, if the claim is there", `{"StringNotEqualsIfExists":{"gh:sub":"repo:acme/infra:ref:refs/heads/main"}}`),
		gh("one owner by name and id", `{"StringNotLike":{"gh:sub":"repo:acme@123456/*"}}`),
		gh("one owner's name, a key AWS does not list", `{"StringNotEquals":{"gh:repository_owner":"acme"}}`),
		gh("one owner's id", `{"StringNotEquals":{"gh:repository_owner_id":"123456"}}`),
		unnamed(gh("one repository's id", `{"StringNotEquals":{"gh:repository_id":"456789"}}`)),
		unnamed(gh("one repository's id in the subject", `{"StringNotLike":{"gh:sub":"repository_id:456789:*"}}`)),
		unnamed(gh("one repository's id and one enterprise's", `{"StringNotEquals":{"gh:repository_id":"456789","gh:enterprise_id":"123"}}`)),
		unnamed(gh("one repository's id, or an owner's name", `{"StringNotLike":{"gh:sub":["repository_id:456789:*","repo:acme/*"]}}`)),
		gh("one repository's id, beside a Deny that names an owner", `{"StringNotEquals":{"gh:repository_id":"456789"}}`, acmeAlone),
		// a repository's name begins with its owner's, which no slash is in
		gh("one owner's repositories by name", `{"StringNotLike":{"gh:repository":"acme/*"}}`),
		gh("some of one owner's repositories", `{"StringNotLike":{"gh:repository":"acme/infra-*"}}`),
		gh("two owners' repositories by name", `{"StringNotLike":{"gh:repository":["acme/*","beta/infra"]}}`),
		gh("one repository", `{"StringNotEquals":{"gh:repository":"acme/infra"}}`),
		unnamed(gh("one enterprise's id", `{"StringNotEquals":{"gh:enterprise_id":"123"}}`)),
		gh("two owners", `{"StringNotLike":{"gh:sub":["repo:acme/*","repo:beta/*"]}}`),
		gh("two Denies, one owner", acmeAlone, `{"StringNotEquals":{"gh:repository_owner_id":"123456"}}`),
		gh("two Denies, two owners", acmeAlone, `{"StringNotLike":{"gh:sub":"repo:beta/*"}}`),
		// a token of the repository passes too, whoever's it is
		unnamed(gh("one Deny, two claims under one operator", `{"StringNotEquals":{"gh:repository_owner_id":"123456","gh:repository_id":"456789"}}`)),
		gh("one Deny, two claims under two operators", `{"StringNotLike":{"gh:sub":"repo:acme/*"},"StringNotEquals":{"gh:repository_owner_id":"123456"}}`),
		gh("beside a Deny that leaves everyone", acmeAlone, `{"StringLike":{"gh:sub":"repo:evil/*"}}`),
		{name: "every action of STS denied", host: ownersHost, policy: ownersPolicy(anyToken(ownersHost), strings.Replace(denyTokens(acmeAlone), "sts:AssumeRoleWithWebIdentity", "sts:*", 1))},
		{name: "an Allow of one person", host: ownersHost, policy: ownersPolicy(tokenStatement("Allow", ownersHost, `{"StringEquals":{"`+ownersHost+`:actor_id":"42"}}`), denyTokens(acmeAlone))},
		{name: "an Allow of every repository", host: ownersHost, policy: ownersPolicy(tokenStatement("Allow", ownersHost, `{"StringLike":{"`+ownersHost+`:sub":"repo:*"}}`), denyTokens(acmeAlone))},
		{name: "an Allow with no condition", host: ownersHost, policy: ownersPolicy(strings.Replace(anyToken(ownersHost), `,"Condition":{"StringEquals":{"`+ownersHost+`:aud":"sts.amazonaws.com"}}`, "", 1), denyTokens(acmeAlone))},
		{name: "one organisation of HCP Terraform", host: hcpHost, policy: ownersPolicy(anyToken(hcpHost), tokenStatement("Deny", hcpHost, `{"StringNotLike":{"`+hcpHost+`:sub":"organization:acme:*"}}`))},
	}
}

// anyoneLeft are the policies whose Denies leave anyone on the provider, or
// are in some doubt of leaving fewer.
func anyoneLeft() []denyOwnersCase {
	gh := func(name, condition string) denyOwnersCase {
		return denyOwnersCase{name: name, host: ownersHost, policy: ownersPolicy(anyToken(ownersHost), denyTokens(condition))}
	}
	with := func(name, old, new string) denyOwnersCase {
		deny := denyTokens(acmeAlone)
		if !strings.Contains(deny, old) {
			panic(name + ": nothing to replace")
		}
		return denyOwnersCase{name: name, host: ownersHost, policy: ownersPolicy(anyToken(ownersHost), strings.Replace(deny, old, new, 1))}
	}
	alone := func(name, claim, value string) denyOwnersCase {
		return denyOwnersCase{name: name, host: ownersHost, policy: ownersPolicy(tokenStatement("Allow", ownersHost, `{"StringEquals":{"`+ownersHost+`:aud":"sts.amazonaws.com","`+ownersHost+`:`+claim+`":"`+value+`"}}`))}
	}
	return []denyOwnersCase{
		{name: "no Deny", host: ownersHost, policy: ownersPolicy(anyToken(ownersHost))},
		alone("a person by name", "actor", "alice"),
		alone("a person by id", "actor_id", "42"),
		alone("Dependabot", "actor", "dependabot[bot]"),
		alone("a workflow's name", "workflow", "deploy"),
		alone("a ref", "ref", "refs/heads/main"),
		alone("an environment", "environment", "production"),
		alone("a called workflow", "job_workflow_ref", "acme/infra/.github/workflows/deploy.yml@refs/heads/main"),
		// a star that reaches past one owner
		gh("owners whose name begins so", `{"StringNotLike":{"gh:sub":"repo:acme*"}}`),
		gh("every repository", `{"StringNotLike":{"gh:sub":"repo:*"}}`),
		gh("every subject", `{"StringNotLike":{"gh:sub":"*"}}`),
		gh("one owner or every other", `{"StringNotLike":{"gh:sub":["repo:acme/*","repo:*"]}}`),
		gh("one repository's name of any owner", `{"StringNotLike":{"gh:sub":"repo:*/infra:*"}}`),
		gh("one letter of the owner open", `{"StringNotLike":{"gh:sub":"repo:acm?/*"}}`),
		gh("a pattern on the repository", `{"StringNotLike":{"gh:repository":"acme*"}}`),
		gh("any owner's repository of one name", `{"StringNotLike":{"gh:repository":"*/infra"}}`),
		gh("one letter of a repository's owner open", `{"StringNotLike":{"gh:repository":"acm?/*"}}`),
		gh("one owner's repositories, or those whose owner's name begins so", `{"StringNotLike":{"gh:repository":["acme/*","beta*"]}}`),
		// the star runs across a slash and a colon, and a stranger names a
		// branch of a repository of theirs x@123456/y: the subject
		// repo:evil/foo:ref:refs/heads/x@123456/y matches
		gh("an owner's id after a star", `{"StringNotLike":{"gh:sub":"repo:*@123456/*"}}`),
		gh("a pattern on the owner's id", `{"StringNotLike":{"gh:repository_owner_id":"12*"}}`),
		gh("a star compared as written", `{"StringNotEquals":{"gh:sub":"repo:acme/*"}}`),
		// a second condition of any kind
		gh("on one ref", `{"StringNotLike":{"gh:sub":"repo:acme/*"},"StringEquals":{"gh:ref":"refs/heads/main"}}`),
		gh("on every ref but one", `{"StringNotLike":{"gh:sub":"repo:acme/*"},"StringNotEquals":{"gh:ref":"refs/heads/main"}}`),
		gh("on every ref but one, under one operator", `{"StringNotEquals":{"gh:sub":"repo:acme/infra:ref:refs/heads/main","gh:ref":"refs/heads/main"}}`),
		gh("from some addresses", `{"StringNotLike":{"gh:sub":"repo:acme/*"},"IpAddress":{"aws:SourceIp":"203.0.113.0/24"}}`),
		gh("on the audience the Allow asks for", `{"StringNotLike":{"gh:sub":"repo:acme/*"},"StringEquals":{"gh:aud":"sts.amazonaws.com"}}`),
		gh("over TLS", `{"StringNotLike":{"gh:sub":"repo:acme/*"},"Bool":{"aws:SecureTransport":"true"}}`),
		gh("on a claim of another provider", `{"StringNotLike":{"gh:sub":"repo:acme/*","gitlab.com:sub":"project_path:acme/*"}}`),
		// a claim that names no owner
		gh("one owner refused", `{"StringLike":{"gh:sub":"repo:evil/*"}}`),
		// a workspace's and a project's id say nothing of an organisation, and
		// the engine knows no claim that holds one
		{name: "every workspace of HCP Terraform but one", host: hcpHost, policy: ownersPolicy(anyToken(hcpHost), tokenStatement("Deny", hcpHost, `{"StringNotEquals":{"`+hcpHost+`:terraform_workspace_id":"ws-1"}}`))},
		{name: "every project of HCP Terraform but one", host: hcpHost, policy: ownersPolicy(anyToken(hcpHost), tokenStatement("Deny", hcpHost, `{"StringNotEquals":{"`+hcpHost+`:terraform_project_id":"prj-1"}}`))},
		gh("every person but one", `{"StringNotEquals":{"gh:actor_id":"42"}}`),
		gh("every ref but one alone", `{"StringNotEquals":{"gh:ref":"refs/heads/main"}}`),
		gh("every audience but one", `{"StringNotEquals":{"gh:aud":"sts.amazonaws.com"}}`),
		gh("every called workflow but one", `{"StringNotLike":{"gh:sub":"job_workflow_ref:acme/infra/*"}}`),
		gh("a key AWS lists of AWS principals", `{"StringNotEquals":{"aws:PrincipalAccount":"444455556666"}}`),
		// an operator other than the four
		gh("in any letter case", `{"StringNotEqualsIgnoreCase":{"gh:sub":"repo:acme/infra:ref:refs/heads/main"}}`),
		gh("as an ARN", `{"ArnNotLike":{"gh:sub":"repo:acme/*"}}`),
		gh("for any value", `{"ForAnyValue:StringNotLike":{"gh:sub":"repo:acme/*"}}`),
		gh("for all values", `{"ForAllValues:StringNotLike":{"gh:sub":"repo:acme/*"}}`),
		gh("the claim absent", `{"Null":{"gh:sub":"true"}}`),
		gh("an operator in another case", `{"stringnotlike":{"gh:sub":"repo:acme/*"}}`),
		gh("an operator AWS does not have", `{"StringNotLikes":{"gh:sub":"repo:acme/*"}}`),
		// a value in doubt
		gh("a policy variable", `{"StringNotLike":{"gh:sub":"repo:${aws:username}/*"}}`),
		gh("a policy variable after the owner", `{"StringNotLike":{"gh:sub":"repo:acme/${aws:username}:*"}}`),
		gh("an empty value", `{"StringNotEquals":{"gh:sub":""}}`),
		gh("an empty value beside an owner", `{"StringNotLike":{"gh:sub":["repo:acme/*",""]}}`),
		gh("an empty list", `{"StringNotLike":{"gh:sub":[]}}`),
		gh("a value that is no text", `{"StringNotEquals":{"gh:repository_owner_id":123456}}`),
		gh("the condition written twice", `{"StringNotLike":{"gh:sub":"repo:acme/*","gh:sub":"repo:beta/*"}}`),
		gh("the operator written twice", `{"StringNotLike":{"gh:sub":"repo:acme/*"},"StringNotLike":{"gh:sub":"repo:beta/*"}}`),
		gh("the claim written in two cases", `{"StringNotLike":{"gh:sub":"repo:acme/*","gh:SUB":"repo:beta/*"}}`),
		// a statement not read whole
		with("another account's provider", "123456789012", "444455556666"),
		with("another provider", "oidc-provider/"+ownersHost, "oidc-provider/gitlab.com"),
		with("the provider's bare name", "arn:aws:iam::123456789012:oidc-provider/", ""),
		with("every principal", `{"Federated":"arn:aws:iam::123456789012:oidc-provider/`+ownersHost+`"}`, `"*"`),
		with("every AWS principal", `{"Federated":"arn:aws:iam::123456789012:oidc-provider/`+ownersHost+`"}`, `{"AWS":"*"}`),
		with("every federated principal", `{"Federated":"arn:aws:iam::123456789012:oidc-provider/`+ownersHost+`"}`, `{"Federated":"*"}`),
		with("NotPrincipal", `"Principal"`, `"NotPrincipal"`),
		with("NotAction", `"Action"`, `"NotAction"`),
		with("another action", "sts:AssumeRoleWithWebIdentity", "sts:TagSession"),
		with("sts:AssumeRole", "sts:AssumeRoleWithWebIdentity", "sts:AssumeRole"),
		with("a resource", `"Effect"`, `"Resource":"*","Effect"`),
		with("a member IAM does not have", `"Effect"`, `"Conditions":{},"Effect"`),
		with("an effect written twice", `"Effect":"Deny"`, `"Effect":"Deny","Effect":"Allow"`),
	}
}

// TestADenyThatLeavesNamedOwnersIsNotAnyone: beside a Deny that refuses
// every token but those of the owners it names, an Allow that names nobody
// is not known, never anyone on the provider, and nothing said of it, in the
// headline, the ring, the grant or the way to close it, says that anyone on
// the provider gets in or that the Deny should go.
func TestADenyThatLeavesNamedOwnersIsNotAnyone(t *testing.T) {
	for _, c := range ownersLeft() {
		t.Run(c.name, func(t *testing.T) {
			a := answerOf(t, AdmitsFor(c.policy, nil))
			pops := tokenPopulations(a, c.host)
			if len(pops) != 1 {
				t.Fatalf("%d populations, want one", len(pops))
			}
			if p := pops[0]; p.Place != ring.Platform.String() || p.State != ring.StateUnknown.String() || len(p.Owners) != 0 {
				t.Errorf("placed %s/%s/%s %q, want the platform, not known, naming nobody", p.Place, p.State, p.Basis, ownerLabels(p))
			}
			// the one place anyone is named: whom the Allow's own words let in,
			// in the same breath as the Deny that refuses every other owner
			platform := map[string]string{ownersHost: "GitHub", hcpHost: "HCP Terraform"}[c.host]
			allows := "This statement allows anyone on " + platform + "; " + namesOwners
			if c.unnamed {
				allows = "This statement allows anyone on " + platform + "; " + namesNoOwners
			}
			said := []string{a.Headline.Sentence}
			for _, r := range a.Rings {
				said = append(said, r.Sentence)
			}
			for _, g := range a.Grants {
				if g.Effect == "Allow" {
					said = append(said, g.Caption, g.WitnessCaption)
					if g.Sentence != allows && strings.HasPrefix(g.Sentence, "This statement allows anyone on ") {
						t.Errorf("the statement says %q, want %q", g.Sentence, allows)
					}
					if g.Witness != "" {
						t.Errorf("a token is offered as one the grant admits: %s", g.Witness)
					}
				}
			}
			for _, s := range said {
				for _, never := range []string{"Anyone on", "anyone on", "whoever holds it", "Exact means", "This role admits"} {
					if strings.Contains(s, never) {
						t.Errorf("%q says %q beside a Deny that leaves named owners", s, never)
					}
				}
			}
			for _, g := range a.Grants {
				if spares := strings.HasSuffix(g.Caption, ": this one refuses every token but those its conditions name."); g.Effect == "Deny" && !spares && c.name != "beside a Deny that leaves everyone" {
					t.Errorf("the Deny says %q", g.Caption)
				}
			}
			if fix := pops[0].Way.Fix; fix == nil || strings.Contains(strings.ToLower(fix.Sentence), "deny") {
				t.Errorf("the fix is %+v, want one that leaves the Deny alone", fix)
			}
		})
	}
}

// TestWhatIsSaidWhereADenyLeavesOwners holds, whole, each sentence said of
// owners a Deny leaves: the headline, the ring's and the grant's, on one
// provider, on two, beside AWS principals nothing confines, and of an Allow
// with a condition of its own or with an effect not read.
func TestWhatIsSaidWhereADenyLeavesOwners(t *testing.T) {
	const (
		left     = namesOwners
		everyAWS = `{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}`
	)
	type provider struct{ host, name, deny, condition, whose string }
	github := provider{ownersHost, "GitHub", denyTokens(acmeAlone), `{"StringEquals":{"` + ownersHost + `:environment":"production"}}`, "environment is production"}
	hcp := provider{hcpHost, "HCP Terraform", tokenStatement("Deny", hcpHost, `{"StringNotLike":{"`+hcpHost+`:sub":"organization:acme:*"}}`), `{"StringLike":{"` + hcpHost + `:sub":"organization:*"}}`, "sub matches organization:*"}
	type want struct {
		name     string
		policy   []byte
		headline string
		platform string
		grants   []string
	}
	cases := []want{
		{"both providers", ownersPolicy(anyToken(ownersHost), github.deny, anyToken(hcpHost), hcp.deny),
			"Not ruled out: the owners on 2 platforms this policy does not refuse.",
			"The owners on HCP Terraform or GitHub this policy does not refuse could assume this role; whether they can is not proven.",
			[]string{"This statement allows anyone on HCP Terraform; " + left, "This statement allows anyone on GitHub; " + left}},
		{"both providers beside every AWS principal", ownersPolicy(everyAWS, anyToken(ownersHost), github.deny, anyToken(hcpHost), hcp.deny),
			"Anyone on 1-3 platforms can assume this role; so can cloud services.",
			"Anyone on AWS can assume this role; the owners on HCP Terraform or GitHub this policy does not refuse could.",
			[]string{"This statement allows anyone on HCP Terraform; " + left, "This statement allows anyone on GitHub; " + left}},
	}
	for _, p := range []provider{github, hcp} {
		headline := "Not ruled out: the " + p.name + " owners this policy does not refuse."
		platform := "The " + p.name + " owners this policy does not refuse could assume this role; whether they can is not proven."
		allows := "This statement allows anyone on " + p.name + "; " + left
		conditioned := tokenStatement("Allow", p.host, p.condition)
		unread := strings.Replace(anyToken(p.host), `"Allow"`, `"allow"`, 1)
		bare := strings.Replace(anyToken(p.host), `,"Condition":{"StringEquals":{"`+p.host+`:aud":"sts.amazonaws.com"}}`, "", 1)
		cases = append(cases,
			want{p.name, ownersPolicy(anyToken(p.host), p.deny), headline, platform, []string{allows}},
			want{p.name + ", no condition at all", ownersPolicy(bare, p.deny), headline, platform, []string{allows}},
			want{p.name + " beside every AWS principal", ownersPolicy(everyAWS, anyToken(p.host), p.deny),
				"Anyone on 1-2 platforms can assume this role; so can cloud services.",
				"Anyone on AWS can assume this role; the " + p.name + " owners this policy does not refuse could.", []string{allows}},
			want{p.name + ", a condition of its own", ownersPolicy(conditioned, p.deny), headline, platform,
				[]string{"This statement names any token from " + p.host + " whose " + p.whose + "; " + left}},
			want{p.name + ", an effect not read", ownersPolicy(unread, p.deny), headline, platform,
				[]string{"This statement, whose effect could not be read, may admit any token from " + p.host + " whose aud is sts.amazonaws.com; " + left}},
			want{p.name + ", an effect not read and no condition", ownersPolicy(strings.Replace(bare, `"Allow"`, `"allow"`, 1), p.deny), headline, platform,
				[]string{"This statement, whose effect could not be read, may admit every identity " + p.host + " issues a token to; " + left}},
		)
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a := answerOf(t, AdmitsFor(c.policy, nil))
			if a.Headline.Sentence != c.headline {
				t.Errorf("headline %q, want %q", a.Headline.Sentence, c.headline)
			}
			for _, r := range a.Rings {
				if r.Place == ring.Platform.String() && r.Sentence != c.platform {
					t.Errorf("the platform's ring says %q, want %q", r.Sentence, c.platform)
				}
			}
			var grants []string
			for _, g := range a.Grants {
				if g.Effect != "Deny" && (g.Issuer == "https://"+ownersHost || g.Issuer == "https://"+hcpHost) {
					grants = append(grants, g.Sentence)
				}
			}
			if !slices.Equal(grants, c.grants) {
				t.Errorf("the grants say\n%s\nwant\n%s", strings.Join(grants, "\n"), strings.Join(c.grants, "\n"))
			}
		})
	}
}

// TestEachPlatformOnALineIsSaidByItsOwnDeny: where a Deny leaves the owners
// it names on one platform, anyone on it is refused by every statement of the
// policy, whatever stands beside: another platform nothing confines, not
// known; one that is known; a second Allow of the platform itself whose own
// condition is not read; and so many platforms that they are counted.
func TestEachPlatformOnALineIsSaidByItsOwnDeny(t *testing.T) {
	const everyAWS = `{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}`
	google := `{"Effect":"Allow","Principal":{"Federated":"accounts.google.com"},"Action":"sts:AssumeRoleWithWebIdentity"}`
	github, hcp := []string{anyToken(ownersHost), denyTokens(acmeAlone)}, []string{anyToken(hcpHost), tokenStatement("Deny", hcpHost, `{"StringNotLike":{"`+hcpHost+`:sub":"organization:acme:*"}}`)}
	const (
		someAWS = `{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole","Condition":{"StringLike":{"aws:PrincipalAccount":"12*"}}}`
		github1 = `"arn:aws:iam::123456789012:oidc-provider/` + ownersHost + `"`
	)
	bare := strings.Replace(anyToken(ownersHost), `,"Condition":{"StringEquals":{"`+ownersHost+`:aud":"sts.amazonaws.com"}}`, "", 1)
	partly := tokenStatement("Allow", ownersHost, `{"StringLike":{"`+ownersHost+`:repository":"acme/*"}}`)
	for _, c := range []struct {
		name               string
		statements         []string
		headline, platform string
	}{
		{"another platform beside it", append([]string{google}, github...),
			"Not ruled out: anyone on Google, or the GitHub owners this policy does not refuse.",
			"Anyone on Google, or the GitHub owners this policy does not refuse, could assume this role."},
		{"another platform beside two", append(append([]string{google}, github...), hcp...),
			"Not ruled out: anyone on Google, or the owners on 2 platforms this policy does not refuse.",
			"Anyone on Google, or the owners on HCP Terraform or GitHub this policy does not refuse, could assume this role."},
		{"another Allow of the platform, not read", append([]string{partly}, github...),
			"Not ruled out: the GitHub owners this policy does not refuse.",
			"The GitHub owners this policy does not refuse could assume this role; whether they can is not proven."},
		{"another platform and every AWS principal", append([]string{everyAWS, google}, github...),
			"Anyone on 1-3 platforms can assume this role; so can cloud services.",
			"Anyone on AWS can assume this role; anyone on Google, or the GitHub owners this policy does not refuse, could."},
		{"four platforms, one of them with a Deny", append([]string{everyAWS, google, anyToken(hcpHost)}, github...),
			"Anyone on 2-4 platforms can assume this role; so can cloud services.",
			"Anyone on 2 platforms can assume this role; anyone on Google, or the GitHub owners this policy does not refuse, could."},
		{"AWS principals of accounts not read", append([]string{someAWS}, github...),
			"Not ruled out: anyone on AWS, or the GitHub owners this policy does not refuse; cloud services can assume it.",
			"Anyone on AWS, or the GitHub owners this policy does not refuse, could assume this role."},
		{"one statement of two platforms", []string{strings.Replace(bare, github1, `["`+strings.Trim(github1, `"`)+`","`+strings.Replace(strings.Trim(github1, `"`), ownersHost, hcpHost, 1)+`"]`, 1), denyTokens(acmeAlone)},
			"Anyone on 1-2 platforms can assume this role.",
			"Anyone on HCP Terraform can assume this role; the GitHub owners this policy does not refuse could."},
		{"two platforms, a Deny on GitHub alone", append([]string{anyToken(hcpHost)}, github...),
			"Anyone on 1-2 platforms can assume this role.",
			"Anyone on HCP Terraform can assume this role; the GitHub owners this policy does not refuse could."},
		{"more platforms than are named", append(append([]string{everyAWS, google}, github...), hcp...),
			"Anyone on 1-4 platforms can assume this role; so can cloud services.",
			"Anyone on AWS can assume this role; anyone on Google, or the owners on 2 more platforms this policy does not refuse, could."},
	} {
		t.Run(c.name, func(t *testing.T) {
			policy := ownersPolicy(c.statements...)
			kept := AdmitsFor(policy, nil)
			for _, a := range []Answer{answerOf(t, kept), answerOf(t, remarkNow(kept, "github:beta"))} {
				if a.Headline.Sentence != c.headline {
					t.Errorf("headline %q, want %q", a.Headline.Sentence, c.headline)
				}
				if got := placedRow(a, ring.Platform.String()).Sentence; got != c.platform {
					t.Errorf("the platform's ring says %q, want %q", got, c.platform)
				}
			}
		})
	}
}

// TestADenyInDoubtLeavesAnyone: a Deny that leaves anyone on the provider,
// or that is in any doubt of leaving fewer, takes nothing from an answer of
// anyone.
func TestADenyInDoubtLeavesAnyone(t *testing.T) {
	for _, c := range anyoneLeft() {
		t.Run(c.name, func(t *testing.T) {
			a := answerOf(t, AdmitsFor(c.policy, nil))
			pops := tokenPopulations(a, c.host)
			if len(pops) != 1 {
				t.Fatalf("%d populations, want one", len(pops))
			}
			if p := pops[0]; p.Place != ring.Platform.String() || p.State != ring.StateExact.String() || p.Basis != ring.Unpinned.String() {
				t.Errorf("placed %s/%s/%s, want anyone on the platform, for certain", p.Place, p.State, p.Basis)
			}
			if platform := map[string]string{ownersHost: "GitHub", hcpHost: "HCP Terraform"}[c.host]; !strings.HasPrefix(a.Headline.Sentence, "Anyone on "+platform+" can assume this role") {
				t.Errorf("headline %q", a.Headline.Sentence)
			}
		})
	}
}

// TestADenyThatLeavesOwnersMovesNoGrantThatNamesOne: an Allow that names its
// owner says beside such a Deny what it says beside one in doubt, which takes
// nothing from it. So does one whose own conditions leave it not known, but
// for who could get in by it: the Deny refuses anyone else there too.
func TestADenyThatLeavesOwnersMovesNoGrantThatNamesOne(t *testing.T) {
	const could = "The GitHub owners this policy does not refuse could assume this role; whether they can is not proven."
	for _, c := range []struct{ name, condition, owners, who string }{
		{"the owner the Deny leaves", `{"StringLike":{"` + ownersHost + `:sub":"repo:acme/*"}}`, "", ""},
		{"the owner the Deny leaves, declared", `{"StringLike":{"` + ownersHost + `:sub":"repo:acme/*"}}`, "github:acme", ""},
		{"another owner", `{"StringLike":{"` + ownersHost + `:sub":"repo:evil/*"}}`, "", ""},
		{"an owner's id", `{"StringEquals":{"` + ownersHost + `:repository_owner_id":"999"}}`, "", ""},
		{"a subject not read", `{"StringLike":{"` + ownersHost + `:sub":"*"}}`, "", could},
		{"a condition not read", `{"StringEquals":{"` + ownersHost + `:repository_owner":"acme"}}`, "", could},
	} {
		allow := tokenStatement("Allow", ownersHost, c.condition)
		inDoubt := answerOf(t, AdmitsFor(ownersPolicy(allow, denyTokens(`{"StringNotLike":{"gh:sub":"repo:acme/*"},"StringNotEquals":{"gh:ref":"refs/heads/main"}}`)), []byte(c.owners)))
		beside := answerOf(t, AdmitsFor(ownersPolicy(allow, denyTokens(acmeAlone)), []byte(c.owners)))
		if c.who == "" && inDoubt.Headline.Sentence != beside.Headline.Sentence {
			t.Errorf("%s: headline %q beside the Deny, %q beside one in doubt", c.name, beside.Headline.Sentence, inDoubt.Headline.Sentence)
		}
		var said []string
		for i, a := range []Answer{inDoubt, beside} {
			for _, g := range a.Grants {
				if g.Effect == "Allow" {
					if who := g.Populations[0].Way.Who; c.who != "" {
						if got := who.Sentence; i == 1 && (got != c.who || a.Headline.Sentence != "Not ruled out: the GitHub owners this policy does not refuse.") {
							t.Errorf("%s: %q, and by the grant %q, want %q", c.name, a.Headline.Sentence, got, c.who)
						}
						g.Populations[0].Way.Who = nil
					}
					b, err := json.Marshal([]any{g.Sentence, g.Caption, g.Witness, g.Placement, g.PlacementState, g.Populations})
					if err != nil {
						t.Fatal(err)
					}
					said = append(said, string(b))
				}
			}
		}
		if len(said) != 2 || said[0] != said[1] {
			t.Errorf("%s: the grant beside the Deny differs from the grant beside one in doubt:\n%s", c.name, strings.Join(said, "\n"))
		}
	}
}

// TestRemarkSaysAgainWhatADenyLeavesOfTokens: an answer kept and marked
// again with owners declared says of such a Deny what reading the policy
// with those owners says, byte for byte, whoever is declared.
func TestRemarkSaysAgainWhatADenyLeavesOfTokens(t *testing.T) {
	for _, c := range append(ownersLeft(), anyoneLeft()...) {
		for _, owners := range []string{"", "github:acme", "github:evil@999", "terraform:acme"} {
			kept := AdmitsFor(c.policy, nil)
			again := remarkNow(kept, owners)
			if reason, declined := declinedOf(again); declined {
				t.Errorf("%s, declaring %q: declined, %v", c.name, owners, reason)
				continue
			}
			read, marked := answerOf(t, AdmitsFor(c.policy, []byte(owners))), answerOf(t, again)
			if read.Headline.Sentence != marked.Headline.Sentence {
				t.Errorf("%s, declaring %q: headline %q marked again, %q read", c.name, owners, marked.Headline.Sentence, read.Headline.Sentence)
			}
			a, _ := json.Marshal([]any{read.Grants, read.Rings, read.Refused})
			b, _ := json.Marshal([]any{marked.Grants, marked.Rings, marked.Refused})
			if string(a) != string(b) {
				t.Errorf("%s, declaring %q: marked again otherwise than read:\n%s\n%s", c.name, owners, b, a)
			}
		}
	}
}

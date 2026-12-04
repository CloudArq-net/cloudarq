package azure

import (
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

const (
	github    = trust.IssuerRef("https://token.actions.githubusercontent.com")
	gitlab    = trust.IssuerRef("https://gitlab.com")
	terraform = trust.IssuerRef("https://app.terraform.io")
	google    = trust.IssuerRef("https://accounts.google.com")
)

// TestSplitClausesScansQuotesFirst: " and " is a separator only outside a
// comparand, so a subject that happens to contain the word is one clause.
func TestSplitClausesScansQuotesFirst(t *testing.T) {
	cases := []struct {
		expression string
		want       []string
	}{
		{"claims['sub'] eq 'a'", []string{"claims['sub'] eq 'a'"}},
		{
			"claims['sub'] eq 'a' and claims['repository_id'] eq '1' and claims['job_workflow_ref'] matches 'x/*'",
			[]string{"claims['sub'] eq 'a'", "claims['repository_id'] eq '1'", "claims['job_workflow_ref'] matches 'x/*'"},
		},
		{
			"claims['sub'] eq 'repo:acme/a and b:ref:refs/heads/main' and claims['repository_id'] eq '1'",
			[]string{"claims['sub'] eq 'repo:acme/a and b:ref:refs/heads/main'", "claims['repository_id'] eq '1'"},
		},
		// A doubled quote stays inside the comparand while the split runs.
		{
			"claims['sub'] eq 'it''s and more' and claims['repository_id'] eq '1'",
			[]string{"claims['sub'] eq 'it''s and more'", "claims['repository_id'] eq '1'"},
		},
		// An unterminated comparand swallows the rest of the expression.
		{"claims['sub'] eq 'a and claims['repository_id'] eq '1'", []string{"claims['sub'] eq 'a and claims['repository_id'] eq '1'"}},
		// The separator is exactly " and ": other spellings are clause text.
		{"claims['sub'] eq 'a' AND claims['repository_id'] eq '1'", []string{"claims['sub'] eq 'a' AND claims['repository_id'] eq '1'"}},
		{"claims['sub'] eq 'a'  and  claims['repository_id'] eq '1'", []string{"claims['sub'] eq 'a' ", " claims['repository_id'] eq '1'"}},
		// Empty pieces are kept, so the grammar can refuse them.
		{"claims['sub'] eq 'a' and ", []string{"claims['sub'] eq 'a'", ""}},
		{" and claims['sub'] eq 'a'", []string{"", "claims['sub'] eq 'a'"}},
		{"", []string{""}},
	}
	for _, c := range cases {
		got := splitClauses(c.expression)
		if strings.Join(got, "\x00") != strings.Join(c.want, "\x00") {
			t.Errorf("splitClauses(%q) = %q, want %q", c.expression, got, c.want)
		}
	}
}

func TestParseClauseIsStrict(t *testing.T) {
	accepted := []struct {
		text string
		want clause
	}{
		{"claims['sub'] eq 'repo:acme/infra:ref:refs/heads/main'", clause{name: "sub", operator: "eq", comparand: "repo:acme/infra:ref:refs/heads/main"}},
		{"claims['sub'] matches 'repo:acme/*'", clause{name: "sub", operator: "matches", comparand: "repo:acme/*"}},
		// An operator the grammar does not know still parses as a clause;
		// what it means is decided by evaluation, not by the tokenizer.
		{"claims['repository_id'] startsWith '4567'", clause{name: "repository_id", operator: "startsWith", comparand: "4567"}},
		{"claims['sub'] EQ 'a'", clause{name: "sub", operator: "EQ", comparand: "a"}},
		// The claim name is kept as written, quotes in the comparand as written.
		{"claims['SUB'] eq 'a'", clause{name: "SUB", operator: "eq", comparand: "a"}},
		{"claims['sub'] eq 'it''s'", clause{name: "sub", operator: "eq", comparand: "it''s"}},
		// The leftmost pair is the escape, so this comparand is a'' and the
		// third quote closes it; what the pair means is evaluation's question.
		{"claims['sub'] eq 'a'''", clause{name: "sub", operator: "eq", comparand: "a''"}},
		{"claims['sub'] eq ''", clause{name: "sub", operator: "eq", comparand: ""}},
		{"claims['sub'] eq ' and '", clause{name: "sub", operator: "eq", comparand: " and "}},
		{"claims['oidc.circleci.com/project-id'] eq 'x'", clause{name: "oidc.circleci.com/project-id", operator: "eq", comparand: "x"}},
	}
	for _, c := range accepted {
		got, ok := parseClause(c.text)
		c.want.text = c.text
		if !ok || got != c.want {
			t.Errorf("parseClause(%q) = (%+v, %v), want (%+v, true)", c.text, got, ok, c.want)
		}
	}
	rejected := []string{
		"",
		" ",
		"claims['sub'] eq 'a' ",
		" claims['sub'] eq 'a'",
		"claims['sub']  eq 'a'",
		"claims['sub'] eq  'a'",
		"claims['sub']\teq 'a'",
		"claims['sub'] eq\t'a'",
		"claims['sub']eq'a'",
		"claims['sub'] eq a",
		"claims['sub'] eq \"a\"",
		"claims[\"sub\"] eq 'a'",
		"claims[ 'sub' ] eq 'a'",
		"claims['sub'] eq 'a' and claims['repository_id'] eq '1'",
		"claims['sub'] eq 'a' or claims['sub'] eq 'b'",
		"not claims['sub'] eq 'a'",
		"(claims['sub'] eq 'a')",
		"claims['sub'] == 'a'",
		"claims[sub] eq 'a'",
		"claims['sub",
		"claims['",
		"claims['sub'] eq 'a",
		"claims['sub'] eq a'",
		"claims['sub'] eq 'a'b'",
		"claims[''] eq 'a'",
		"claims['a b'] eq 'a'",
		"claims['a\nb'] eq 'a'",
		"claims['sub'] 'a'",
		"claims['sub'] eq",
		"claims['sub'] e-q 'a'",
		"claims['sub'] eq 'a' 'b'",
		"Claims['sub'] eq 'a'",
		"claims['sub'].value eq 'a'",
	}
	for _, text := range rejected {
		if got, ok := parseClause(text); ok {
			t.Errorf("parseClause(%q) = %+v, want refused", text, got)
		}
	}
}

func TestDocumentedClaimsFollowMicrosoftsTable(t *testing.T) {
	ops := func(issuer trust.IssuerRef, claim trust.ClaimKey) string {
		lang, ok := documentedLanguage(issuer)
		if !ok {
			return "issuer undocumented"
		}
		return strings.Join(lang.operators[claim], ",")
	}
	cases := []struct {
		issuer trust.IssuerRef
		claim  trust.ClaimKey
		want   string
	}{
		{github, "sub", "eq,matches"},
		{github, "job_workflow_ref", "eq,matches"},
		{github, "repository_id", "eq"},
		{github, "repository_owner_id", "eq"},
		{github, "environment", ""},
		{github, "aud", ""},
		{gitlab, "sub", "eq,matches"},
		{gitlab, "project_id", "eq"},
		{gitlab, "namespace_id", ""},
		{gitlab, "user_id", ""},
		{gitlab, "repository_id", ""},
		{"https://gitlab.acme.com", "sub", "eq,matches"},
		{"https://gitlab.acme.com", "project_id", "eq"},
		{"https://gitlab.acme.ca", "sub", "eq,matches"},
		{"https://gitlab.acme.co.uk.ca", "sub", "eq,matches"},
		{terraform, "sub", "eq,matches"},
		{"https://app.eu.terraform.io", "sub", "eq,matches"},
		// Outside the documented forms.
		{google, "sub", "issuer undocumented"},
		{"", "sub", "issuer undocumented"},
		{"https://gitlab.acme.org", "sub", "issuer undocumented"},
		{"https://gitlab.com/group", "sub", "issuer undocumented"},
		// A path is no part of a documented form, even one that ends as
		// the documented hosts do.
		{"https://gitlab.acme.org/group.com", "sub", "issuer undocumented"},
		{"https://gitlab.acme.com/group.ca", "sub", "issuer undocumented"},
		{"https://gitlab.ca", "sub", "issuer undocumented"},
		{"https://gitlabx.com", "sub", "issuer undocumented"},
		{"https://mygitlab.acme.com", "sub", "issuer undocumented"},
		{"https://token.actions.githubusercontent.com/acme", "sub", "issuer undocumented"},
		{"https://app.terraform.io/x", "sub", "issuer undocumented"},
	}
	for _, c := range cases {
		if got := ops(c.issuer, c.claim); got != c.want {
			t.Errorf("documentedClaims(%q)[%q] = %q, want %q", c.issuer, c.claim, got, c.want)
		}
	}
	// What an expression must name: sub and an immutable claim for GitHub;
	// for GitLab, sub and one of three claims whatever the subject, and
	// project_id unless the subject is the immutable one; nothing stated
	// for Terraform Cloud.
	required := func(issuer trust.IssuerRef) string {
		lang, _ := documentedLanguage(issuer)
		groups := make([]string, len(lang.required))
		for i, g := range lang.required {
			groups[i] = spellClaims(g)
		}
		rule := strings.Join(groups, "; ")
		if lang.mutable != nil {
			rule += "; " + spellClaims(lang.mutable) + " unless sub begins " + lang.immutable
		}
		return rule
	}
	if got := required(github); got != "sub; repository_id or repository_owner_id" {
		t.Errorf("GitHub requires %q", got)
	}
	for _, issuer := range []trust.IssuerRef{gitlab, "https://gitlab.acme.com", "https://gitlab.acme.ca"} {
		if got := required(issuer); got != "sub; project_id, namespace_id or user_id; project_id unless sub begins project_id:" {
			t.Errorf("%s requires %q", issuer, got)
		}
	}
	for _, issuer := range []trust.IssuerRef{terraform, "https://app.eu.terraform.io"} {
		if got := required(issuer); got != "" {
			t.Errorf("%s requires %q, want nothing stated", issuer, got)
		}
	}
}

// evaluated runs one expression under an issuer and renders the Term it
// produces claim by claim, before any normalisation: a Term whose only
// claim is Unknown would collapse to Everything inside an AdmittedSet, and
// the tests here are about what the evaluator said, not what the lattice
// keeps of it.
func evaluated(expression string, issuer trust.IssuerRef) (string, *reading) {
	r := &reading{}
	term := r.evaluate(expression, issuer)
	parts := make([]string, 0, len(term))
	for _, k := range slices.Sorted(maps.Keys(term)) {
		parts = append(parts, string(k)+"="+term[k].String())
	}
	return "{" + strings.Join(parts, ", ") + "}", r
}

func TestEvaluateModelsTheDocumentedLanguage(t *testing.T) {
	cases := []struct {
		expression string
		want       string
	}{
		{"claims['sub'] eq 'repo:acme/infra:ref:refs/heads/main' and claims['repository_id'] eq '456789'", `{repository_id="456789", sub="repo:acme/infra:ref:refs/heads/main"}`},
		{"claims['sub'] matches 'repo:acme/*' and claims['repository_owner_id'] eq '123456'", `{repository_owner_id="123456", sub=like:"repo:acme/*"}`},
		{"claims['sub'] matches 'repo:acme/infra:ref:refs/heads/????' and claims['repository_id'] eq '1'", `{repository_id="1", sub=like:"repo:acme/infra:ref:refs/heads/????"}`},
		// A pattern without a wildcard is an exact value; eq never has one.
		{"claims['sub'] matches 'repo:acme/infra:ref:refs/heads/main' and claims['repository_id'] eq '1'", `{repository_id="1", sub="repo:acme/infra:ref:refs/heads/main"}`},
		{"claims['sub'] eq 'repo:acme/*' and claims['repository_id'] eq '1'", `{repository_id="1", sub="repo:acme/*"}`},
		// Both immutable claims, in any order.
		{"claims['repository_owner_id'] eq '123456' and claims['sub'] eq 'a' and claims['repository_id'] eq '1'", `{repository_id="1", repository_owner_id="123456", sub="a"}`},
		// A pattern that matches everything is Any, which the lattice drops.
		{"claims['sub'] matches '*' and claims['repository_id'] eq '456789'", `{repository_id="456789", sub=*}`},
		{"claims['sub'] matches '**' and claims['repository_id'] eq '456789'", `{repository_id="456789", sub=*}`},
		{"claims['job_workflow_ref'] matches 'acme/workflows/.github/workflows/deploy.yml@refs/heads/main' and claims['sub'] eq 'a' and claims['repository_id'] eq '1'", `{job_workflow_ref="acme/workflows/.github/workflows/deploy.yml@refs/heads/main", repository_id="1", sub="a"}`},
	}
	for _, c := range cases {
		got, r := evaluated(c.expression, github)
		if got != c.want {
			t.Errorf("evaluate(%q) = %s, want %s", c.expression, got, c.want)
		}
		if len(r.caveats) != 0 {
			t.Errorf("evaluate(%q) caveats = %v, want none: the reader models every clause", c.expression, r.caveats)
		}
	}
}

func TestEvaluateWidensWhatItDoesNotModel(t *testing.T) {
	cases := []struct {
		name       string
		issuer     trust.IssuerRef
		expression string
		want       string
		unknown    []trust.ClaimKey // claims left Unknown, each of which must carry a caveat
		kinds      string
	}{
		{
			"repeated claim", github,
			"claims['sub'] eq 'a' and claims['sub'] eq 'b' and claims['repository_id'] eq '1'",
			`{repository_id="1", sub=?("repeated claim")}`, []trust.ClaimKey{"sub"}, "unmodelled-construct",
		},
		{
			"repeated claim, identical clauses", github,
			"claims['sub'] eq 'a' and claims['sub'] eq 'a' and claims['repository_id'] eq '1'",
			`{repository_id="1", sub=?("repeated claim")}`, []trust.ClaimKey{"sub"}, "unmodelled-construct",
		},
		{
			"escaped quote", github,
			"claims['sub'] eq 'repo:acme/it''s:ref:refs/heads/main' and claims['repository_id'] eq '1'",
			`{repository_id="1", sub=?("escaped quote")}`, []trust.ClaimKey{"sub"}, "unmodelled-construct",
		},
		{
			"empty comparand", github,
			"claims['sub'] eq '' and claims['repository_id'] eq '1'",
			`{repository_id="1", sub=?("empty comparand")}`, []trust.ClaimKey{"sub"}, "unmodelled-construct",
		},
		{
			"empty pattern", github,
			"claims['sub'] matches '' and claims['repository_id'] eq '1'",
			`{repository_id="1", sub=?("empty comparand")}`, []trust.ClaimKey{"sub"}, "unmodelled-construct",
		},
		{
			"undocumented claim", github,
			"claims['sub'] eq 'a' and claims['environment'] eq 'production' and claims['repository_id'] eq '1'",
			`{environment=?("undocumented claim"), repository_id="1", sub="a"}`, []trust.ClaimKey{"environment"}, "unmodelled-construct",
		},
		{
			"undocumented operator for the claim", github,
			"claims['sub'] eq 'a' and claims['repository_id'] matches '45*'",
			`{repository_id=?("undocumented operator"), sub="a"}`, []trust.ClaimKey{"repository_id"}, "unmodelled-construct",
		},
		{
			"operator the language does not have", github,
			"claims['sub'] eq 'a' and claims['repository_id'] startsWith '4567'",
			`{repository_id=?("undocumented operator"), sub="a"}`, []trust.ClaimKey{"repository_id"}, "unmodelled-construct",
		},
		{
			"operator in the wrong case", github,
			"claims['sub'] EQ 'a' and claims['repository_id'] eq '1'",
			`{repository_id="1", sub=?("undocumented operator")}`, []trust.ClaimKey{"sub"}, "unmodelled-construct",
		},
		{
			"claim name folded", github,
			"claims['SUB'] eq 'a' and claims['Repository_Id'] eq '1'",
			`{sub=?("required claim missing")}`, []trust.ClaimKey{"sub"}, "claim-folded,claim-folded,unmodelled-construct,unmodelled-construct",
		},
		{
			"claim name folded onto a repeated claim", github,
			"claims['SUB'] eq 'a' and claims['sub'] eq 'b' and claims['repository_id'] eq '1'",
			`{repository_id="1", sub=?("repeated claim")}`, []trust.ClaimKey{"sub"}, "claim-folded,unmodelled-construct",
		},
		{
			"issuer Microsoft does not list", google,
			"claims['sub'] eq 'a' and claims['repository_id'] eq '1'",
			`{repository_id=?("undocumented issuer"), sub=?("undocumented issuer")}`, []trust.ClaimKey{"repository_id", "sub"}, "unmodelled-construct,unmodelled-construct",
		},
		{
			"no issuer at all", "",
			"claims['sub'] eq 'a'",
			`{sub=?("undocumented issuer")}`, []trust.ClaimKey{"sub"}, "unmodelled-construct",
		},
		{
			"gitlab does not document repository_id", gitlab,
			"claims['sub'] matches 'project_path:acme/*' and claims['project_id'] eq '42' and claims['repository_id'] eq '1'",
			`{project_id="42", repository_id=?("undocumented claim"), sub=like:"project_path:acme/*"}`, []trust.ClaimKey{"repository_id"}, "unmodelled-construct",
		},
		{
			"matches everything is exact and noted", github,
			"claims['sub'] matches '*' and claims['repository_id'] eq '1'",
			`{repository_id="1", sub=*}`, nil, "undocumented-acceptance",
		},
	}
	for _, c := range cases {
		got, r := evaluated(c.expression, c.issuer)
		if got != c.want {
			t.Errorf("%s: evaluate(%q) = %s, want %s", c.name, c.expression, got, c.want)
		}
		if kinds := joinKinds(r.anomalies); kinds != c.kinds {
			t.Errorf("%s: anomaly kinds %q, want %q", c.name, kinds, c.kinds)
		}
		for _, k := range c.unknown {
			if !hasCaveatOn(r.caveats, k) {
				t.Errorf("%s: %s is Unknown without a caveat: %v", c.name, k, r.caveats)
			}
		}
		if len(c.unknown) == 0 && len(r.caveats) != 0 {
			t.Errorf("%s: unexpected caveats %v", c.name, r.caveats)
		}
	}
}

// TestExpressionSentences pins, word for word, the sentences the golden
// corpus does not: a user reads these verbatim, so a drift in one is a
// change in what the engine says.
func TestExpressionSentences(t *testing.T) {
	cases := []struct {
		name       string
		issuer     trust.IssuerRef
		expression string
		want       trust.Anomaly
	}{
		{
			"empty expression", github, "",
			trust.Anomaly{Kind: trust.Unmodelled, Claim: "sub", Construct: "empty expression",
				Message: "claimsMatchingExpression.value is empty; Microsoft documents no empty expression, so nothing the expression says about the token is modelled",
				Source:  "claimsMatchingExpression.value"},
		},
		{
			"no issuer", "", "claims['sub'] eq 'a'",
			trust.Anomaly{Kind: trust.Unmodelled, Claim: "sub", Construct: `""`,
				Message: `Microsoft documents claim expressions for GitHub, GitLab and Terraform Cloud issuers; whether Entra evaluates "claims['sub'] eq 'a'" without an issuer is not documented`,
				Source:  "claimsMatchingExpression.value"},
		},
		{
			"empty comparand", github, "claims['sub'] eq '' and claims['repository_id'] eq '1'",
			trust.Anomaly{Kind: trust.Unmodelled, Claim: "sub", Construct: "empty comparand",
				Message: `"claims['sub'] eq ''" compares against the empty string; Microsoft does not say whether Entra accepts an empty comparand`,
				Source:  "claimsMatchingExpression.value"},
		},
		{
			"empty pattern", github, "claims['sub'] matches '' and claims['repository_id'] eq '1'",
			trust.Anomaly{Kind: trust.Unmodelled, Claim: "sub", Construct: "empty comparand",
				Message: `"claims['sub'] matches ''" compares against the empty string; Microsoft does not say whether Entra accepts an empty comparand`,
				Source:  "claimsMatchingExpression.value"},
		},
		{
			"operator outside the two listed", github, "claims['sub'] EQ 'a' and claims['repository_id'] eq '1'",
			trust.Anomaly{Kind: trust.Unmodelled, Claim: "sub", Construct: "EQ",
				Message: `Microsoft lists "eq" and "matches" for claims['sub'] under issuer "https://token.actions.githubusercontent.com", not "EQ", so whether Entra evaluates "claims['sub'] EQ 'a'" is not documented`,
				Source:  "claimsMatchingExpression.value"},
		},
		{
			"empty clause", github, "claims['sub'] eq 'a' and claims['repository_id'] eq '1' and ",
			trust.Anomaly{Kind: trust.Unmodelled, Claim: "sub", Construct: "empty clause",
				Message: `the expression has an empty clause: "and" is written with nothing on one side of it; Microsoft's grammar joins clauses of the form claims['<name>'] eq '<value>' or claims['<name>'] matches '<value>' with "and", so nothing the expression says about the token is modelled`,
				Source:  "claimsMatchingExpression.value"},
		},
		{
			"unbalanced quote", github, "claims['sub'] eq 'o'reilly' and claims['repository_id'] eq '1'",
			trust.Anomaly{Kind: trust.Unmodelled, Claim: "sub", Construct: "unbalanced quote",
				Message: `the expression holds an odd number of single quotes, so where its claim names and comparands begin and end cannot be read; Microsoft's grammar encloses each in single quotes, so nothing the expression says about the token is modelled`,
				Source:  "claimsMatchingExpression.value"},
		},
		{
			"no clause on sub", github, "claims['repository_id'] eq '456789'",
			trust.Anomaly{Kind: trust.Unmodelled, Claim: "sub", Construct: "missing required claim",
				Message: `the expression names no clause on sub; Microsoft says a flexible federated identity credential for issuer "https://token.actions.githubusercontent.com" must match it, so whether Entra accepts or evaluates this expression is not documented`,
				Source:  "claimsMatchingExpression.value"},
		},
		{
			"no immutable claim", github, "claims['sub'] matches 'repo:acme/*'",
			trust.Anomaly{Kind: trust.Unmodelled, Claim: "sub", Construct: "missing required claim",
				Message: `the expression names no clause on repository_id or repository_owner_id; Microsoft says a flexible federated identity credential for issuer "https://token.actions.githubusercontent.com" must match one of them, so whether Entra accepts or evaluates this expression is not documented`,
				Source:  "claimsMatchingExpression.value"},
		},
		{
			"claim GitLab does not list", gitlab, "claims['sub'] eq 'project_path:acme/web:ref_type:branch:ref:main' and claims['project_id'] eq '42' and claims['repository_id'] eq '1'",
			trust.Anomaly{Kind: trust.Unmodelled, Claim: "repository_id", Construct: "claims['repository_id']",
				Message: `Microsoft does not list claims['repository_id'] for issuer "https://gitlab.com", so whether Entra refuses the expression, applies "claims['repository_id'] eq '1'" as written or drops that clause alone is not documented, and repository_id is not read`,
				Source:  "claimsMatchingExpression.value"},
		},
		{
			"claim a GitLab rule names but the list does not", gitlab, "claims['sub'] eq 'project_id:42:ref_type:branch:ref:main' and claims['project_id'] eq '42' and claims['namespace_id'] eq '7'",
			trust.Anomaly{Kind: trust.Unmodelled, Claim: "namespace_id", Construct: "claims['namespace_id']",
				Message: `Microsoft says an expression for issuer "https://gitlab.com" must match one of project_id, namespace_id or user_id, but does not list claims['namespace_id'] among the claims and operators it supports for that issuer, so whether Entra refuses the expression, applies "claims['namespace_id'] eq '7'" as written or drops that clause alone is not documented, and namespace_id is not read`,
				Source:  "claimsMatchingExpression.value"},
		},
		{
			"no clause on any of GitLab's three claims", gitlab, "claims['sub'] matches 'project_id:42:*'",
			trust.Anomaly{Kind: trust.Unmodelled, Claim: "sub", Construct: "missing required claim",
				Message: `the expression names no clause on project_id, namespace_id or user_id; Microsoft says a flexible federated identity credential for issuer "https://gitlab.com" must match one of them, so whether Entra accepts or evaluates this expression is not documented`,
				Source:  "claimsMatchingExpression.value"},
		},
	}
	for _, c := range cases {
		_, r := evaluated(c.expression, c.issuer)
		if len(r.anomalies) != 1 || r.anomalies[0] != c.want {
			t.Errorf("%s: anomalies%s\n  want%s", c.name, renderAnomalies(r.anomalies), renderAnomalies([]trust.Anomaly{c.want}))
		}
		if len(r.caveats) != 1 || r.caveats[0] != (eval.Caveat{Claim: c.want.Claim, Reason: c.want.Message, Source: c.want.Source}) {
			t.Errorf("%s: caveats %v must carry the anomaly's sentence", c.name, r.caveats)
		}
	}
}

// TestUnparseableExpressionDropsEveryClause: when one clause is outside the
// grammar the operator that was dropped may have governed the others, so
// nothing survives but the audience; sub carries the Unknown.
func TestUnparseableExpressionDropsEveryClause(t *testing.T) {
	expressions := []string{
		"claims['sub'] eq 'a' or claims['sub'] eq 'b'",
		"claims['repository_id'] eq '1' and claims['sub'] eq 'a' or claims['sub'] eq 'b'",
		"claims['repository_id'] eq '1' and not claims['sub'] eq 'a'",
		"claims['repository_id'] eq '1' and (claims['sub'] eq 'a')",
		"claims['repository_id'] eq '1' AND claims['sub'] eq 'a'",
		"claims['repository_id'] eq '1' and claims['sub'] eq a",
		"claims['repository_id'] eq '1' and claims[sub] == 'a'",
		"claims['repository_id'] eq '1' and ",
		"claims['repository_id'] eq '1' and claims['sub'] eq 'a",
		" claims['repository_id'] eq '1'",
		"",
		"   ",
	}
	for _, expression := range expressions {
		got, r := evaluated(expression, github)
		if got != `{sub=?("unparseable expression")}` {
			t.Errorf("evaluate(%q) = %s; every clause must be dropped and sub left Unknown", expression, got)
		}
		if !hasCaveatOn(r.caveats, "sub") {
			t.Errorf("evaluate(%q): sub is Unknown without a caveat", expression)
		}
		if len(r.anomalies) != 1 || r.anomalies[0].Kind != trust.Unmodelled || r.anomalies[0].Claim != "sub" {
			t.Errorf("evaluate(%q): anomalies = %+v, want one unmodelled-construct on sub", expression, r.anomalies)
		}
	}
	// The sentence names the clause that broke the grammar, not the whole
	// expression, so the user can see which part is outside the language;
	// the construct names the fact, so a reporter can count it.
	_, r := evaluated("claims['repository_id'] eq '1' and claims['sub'] eq 'a' or claims['sub'] eq 'b'", github)
	if a := r.anomalies[0]; a.Construct != "unparseable clause" || !strings.HasPrefix(a.Message, `"claims['sub'] eq 'a' or claims['sub'] eq 'b'" is not of the form`) {
		t.Errorf("anomaly = %+v, want the offending clause named", a)
	}
	_, r = evaluated("", github)
	if c := r.anomalies[0].Construct; c != "empty expression" {
		t.Errorf("Construct = %s, want the empty expression named", c)
	}
	// Every piece outside the grammar is named, not only the first, so that
	// the list is the same whichever order the clauses were written in.
	got, r := evaluated("claims['sub'] eq a and claims['repository_id'] eq '1' and claims['x'] eq y", github)
	if got != `{sub=?("unparseable expression")}` || len(r.anomalies) != 2 || len(r.caveats) != 2 ||
		!strings.HasPrefix(r.anomalies[0].Message, `"claims['sub'] eq a" is`) || !strings.HasPrefix(r.anomalies[1].Message, `"claims['x'] eq y" is`) {
		t.Errorf("two broken clauses: %s %+v", got, r.anomalies)
	}
	// Two pieces that read alike once the quoting cut them are still two
	// facts: a fact dropped for resembling another would be silence.
	long := strings.Repeat("a", 210)
	got, r = evaluated("claims['sub'] eq "+long+"X and claims['sub'] eq "+long+"Y", github)
	if got != `{sub=?("unparseable expression")}` || len(r.anomalies) != 2 || r.anomalies[0] != r.anomalies[1] {
		t.Errorf("two long broken clauses: %s%s", got, renderAnomalies(r.anomalies))
	}
	// An empty piece is named as such, so that the sentence says what was
	// wrong rather than quoting nothing.
	for _, expression := range []string{
		"claims['sub'] eq 'a' and claims['repository_id'] eq '1' and ",
		" and claims['sub'] eq 'a' and claims['repository_id'] eq '1'",
		"claims['sub'] eq 'a' and  and claims['repository_id'] eq '1'",
	} {
		got, r := evaluated(expression, github)
		if got != `{sub=?("unparseable expression")}` || len(r.anomalies) != 1 || r.anomalies[0].Construct != "empty clause" {
			t.Errorf("evaluate(%q) = %s%s", expression, got, renderAnomalies(r.anomalies))
		}
	}
}

// TestClausesPastTheCapAreUnknown: an expression is read up to clauseCap
// clauses, where every clause is what it says; past the cap nothing of it
// is read, sub is Unknown with the count stated, and no clause survives,
// which is wider than any conjunction and never a truncation of one.
func TestClausesPastTheCapAreUnknown(t *testing.T) {
	expression := func(n int) string {
		clauses := make([]string, n)
		for i := range clauses {
			clauses[i] = "claims['c" + strconv.Itoa(i) + "'] eq 'v'"
		}
		return strings.Join(clauses, " and ")
	}
	got, r := evaluated(expression(clauseCap), terraform)
	if !strings.HasPrefix(got, `{c0=?("undocumented claim"), `) || !strings.Contains(got, `c255=?("undocumented claim")`) || len(r.anomalies) != clauseCap {
		t.Errorf("at the cap every clause is read: %d anomalies, %.80s", len(r.anomalies), got)
	}
	got, r = evaluated(expression(clauseCap+1), terraform)
	if got != `{sub=?("too many clauses")}` {
		t.Errorf("past the cap: evaluate = %s", got)
	}
	want := trust.Anomaly{Kind: trust.Unmodelled, Claim: "sub", Construct: "clause count",
		Message: "the expression has 257 clauses; Microsoft documents at most four claims for any issuer, and this parser reads at most 256 clauses, so nothing the expression says about the token is modelled",
		Source:  "claimsMatchingExpression.value"}
	if len(r.anomalies) != 1 || r.anomalies[0] != want || !hasCaveatOn(r.caveats, "sub") {
		t.Errorf("past the cap: anomalies%s caveats %v", renderAnomalies(r.anomalies), r.caveats)
	}
	// Past the cap the pieces are not read far enough to be judged: a clause
	// outside the grammar among them is not reported on its own.
	_, r = evaluated(expression(clauseCap+1)+" and not a clause", terraform)
	if len(r.anomalies) != 1 || r.anomalies[0].Construct != "clause count" {
		t.Errorf("past the cap with a broken piece: anomalies%s", renderAnomalies(r.anomalies))
	}
}

// TestUnbalancedQuoteIsOneFactWhateverTheOrder: with a stray single quote
// the lexer cannot tell where the comparands end, so which text a piece
// holds depends on which clause the quote sits in. The expression is
// therefore judged as a whole, by its quote count, which no reordering
// changes; naming pieces would name different pieces for the same clauses
// in another order.
func TestUnbalancedQuoteIsOneFactWhateverTheOrder(t *testing.T) {
	forward := "claims['sub'] eq 'o'reilly' and claims['repository_id'] eq '1'"
	backward := "claims['repository_id'] eq '1' and claims['sub'] eq 'o'reilly'"
	a, ra := evaluated(forward, github)
	b, rb := evaluated(backward, github)
	if a != b || a != `{sub=?("unparseable expression")}` {
		t.Errorf("evaluate = %s and %s", a, b)
	}
	if !slices.Equal(ra.anomalies, rb.anomalies) || !slices.Equal(ra.caveats, rb.caveats) {
		t.Errorf("clause order changed the facts:%s\n---%s", renderAnomalies(ra.anomalies), renderAnomalies(rb.anomalies))
	}
	if len(ra.anomalies) != 1 || ra.anomalies[0].Construct != "unbalanced quote" || !hasCaveatOn(ra.caveats, "sub") {
		t.Errorf("anomalies%s caveats %v", renderAnomalies(ra.anomalies), ra.caveats)
	}
	// A doubled quote is two quotes: the comparand is not the problem the
	// sentence above describes, and the escape it holds is named instead.
	_, r := evaluated("claims['sub'] eq 'it''s' and claims['repository_id'] eq '1'", github)
	if len(r.anomalies) != 1 || r.anomalies[0].Construct != "escaped quote" {
		t.Errorf("a doubled quote is balanced: %s", renderAnomalies(r.anomalies))
	}
}

// TestGitHubExpressionMustMatchSubAndAnImmutableClaim: Microsoft says a
// GitHub expression must match sub and one or both of repository_id and
// repository_owner_id. One that does not is outside the documented
// language, and nothing it says is modelled: sub carries the Unknown and
// an anomaly names each missing clause. The facts about the clauses it
// does hold are still recorded, so that a user reading the anomaly
// list sees why a claim that looks present is not the one required.
func TestGitHubExpressionMustMatchSubAndAnImmutableClaim(t *testing.T) {
	const missing = "missing required claim"
	cases := []struct {
		expression string
		constructs []string
		kinds      string
	}{
		{"claims['sub'] matches 'repo:acme/*'", []string{missing}, "unmodelled-construct"},
		{"claims['sub'] eq 'repo:acme/infra:ref:refs/heads/main'", []string{missing}, "unmodelled-construct"},
		{"claims['sub'] matches '*'", []string{"*", missing}, "undocumented-acceptance,unmodelled-construct"},
		{"claims['sub'] matches 'repo:acme/*' and claims['job_workflow_ref'] matches 'acme/*'", []string{missing}, "unmodelled-construct"},
		{"claims['repository_id'] eq '456789'", []string{missing}, "unmodelled-construct"},
		{"claims['repository_owner_id'] eq '123456'", []string{missing}, "unmodelled-construct"},
		{"claims['job_workflow_ref'] eq 'acme/infra/.github/workflows/deploy.yml@refs/heads/main'", []string{missing, missing}, "unmodelled-construct,unmodelled-construct"},
		{"claims['environment'] eq 'production'", []string{"claims['environment']", missing, missing}, "unmodelled-construct,unmodelled-construct,unmodelled-construct"},
		// A Unicode fold of sub counts toward no rule.
		{"claims['ſub'] eq 'a' and claims['repository_id'] eq '1'", []string{`claims['\u017fub']`, missing}, "claim-folded,unmodelled-construct"},
	}
	for _, c := range cases {
		got, r := evaluated(c.expression, github)
		if got != `{sub=?("required claim missing")}` {
			t.Errorf("evaluate(%q) = %s; nothing outside the documented shape is modelled", c.expression, got)
		}
		constructs := make([]string, len(r.anomalies))
		for i, a := range r.anomalies {
			constructs[i] = a.Construct
		}
		if !slices.Equal(constructs, c.constructs) || joinKinds(r.anomalies) != c.kinds {
			t.Errorf("evaluate(%q): constructs %q of kinds %s, want %q of kinds %s", c.expression, constructs, joinKinds(r.anomalies), c.constructs, c.kinds)
		}
		// Each missing group is its own fact, named in the sentence.
		named := 0
		for _, a := range r.anomalies {
			if a.Construct == missing && (strings.HasPrefix(a.Message, "the expression names no clause on sub;") || strings.HasPrefix(a.Message, "the expression names no clause on repository_id or repository_owner_id;")) {
				named++
			}
		}
		if want := strings.Count(strings.Join(c.constructs, ","), missing); named != want {
			t.Errorf("evaluate(%q): %d missing-claim sentences name their group, want %d", c.expression, named, want)
		}
		if !hasCaveatOn(r.caveats, "sub") {
			t.Errorf("evaluate(%q): sub is Unknown without a caveat", c.expression)
		}
	}
	// A clause on a required claim counts whatever it evaluated to, and a
	// folded spelling reads nothing.
	for expression, want := range map[string]string{
		"claims['sub'] EQ 'a' and claims['repository_id'] matches '4*'":                    `{repository_id=?("undocumented operator"), sub=?("undocumented operator")}`,
		"claims['SUB'] eq 'a' and claims['REPOSITORY_OWNER_ID'] eq '1'":                    `{sub=?("required claim missing")}`,
		"claims['sub'] eq 'a' and claims['sub'] eq 'b' and claims['repository_id'] eq '1'": `{repository_id="1", sub=?("repeated claim")}`,
	} {
		if got, _ := evaluated(expression, github); got != want {
			t.Errorf("evaluate(%q) = %s, want %s", expression, got, want)
		}
	}
	// The shape is Microsoft's rule for GitHub; Terraform Cloud documents
	// sub and nothing else, and GitLab's rules are tested on their own.
	got, r := evaluated("claims['sub'] matches 'organization:acme:*'", terraform)
	if got != `{sub=like:"organization:acme:*"}` || len(r.anomalies) != 0 {
		t.Errorf("%s: evaluate = %s%s", terraform, got, renderAnomalies(r.anomalies))
	}
}

// gitlabMutable is the sentence a GitLab expression records when it names
// no clause on project_id and its subject may be mutable.
const gitlabMutable = `the expression names no clause on project_id and does not confine sub to subjects that begin with "project_id:"; Microsoft says a flexible federated identity credential for issuer "https://gitlab.com" must match project_id when the subject is mutable, and the one subject it calls immutable for that issuer begins with "project_id:", so whether Entra accepts or evaluates this expression is not documented`

// TestGitLabExpressionMeetsBothOfMicrosoftsRules: Microsoft states two
// rules for GitLab on two pages, and an expression is read as written only
// when it meets both. sub is required by both; one of project_id,
// namespace_id or user_id by one page whatever the subject; project_id by
// the other when the subject is mutable. Whether the subject is mutable is
// decided from the clause on sub only where every subject it admits begins
// "project_id:", the one form Microsoft calls immutable; anything else,
// GitLab's other id-led forms included, is read as possibly mutable, the
// wider reading. namespace_id and user_id meet the first rule but are not
// in the list of claims and operators, so a clause on either is Unknown.
func TestGitLabExpressionMeetsBothOfMicrosoftsRules(t *testing.T) {
	const (
		missing   = "missing required claim"
		namespace = "claims['namespace_id']"
		user      = "claims['user_id']"
		wide      = `{sub=?("required claim missing")}`
	)
	cases := []struct {
		name       string
		issuer     trust.IssuerRef
		expression string
		want       string
		constructs []string // in the order the reader records them
	}{
		// Read as written: project_id meets both rules whatever the subject.
		{"mutable subject with project_id", gitlab,
			"claims['sub'] matches 'project_path:acme/web:*' and claims['project_id'] eq '42'",
			`{project_id="42", sub=like:"project_path:acme/web:*"}`, nil},
		{"immutable subject with project_id", gitlab,
			"claims['project_id'] eq '42' and claims['sub'] eq 'project_id:42:ref_type:branch:ref:main'",
			`{project_id="42", sub="project_id:42:ref_type:branch:ref:main"}`, nil},
		{"Microsoft's example with namespace_id", gitlab,
			"claims['sub'] matches 'project_id:57382910:*' and claims['project_id'] eq '57382910' and claims['namespace_id'] eq '9'",
			`{namespace_id=?("undocumented claim"), project_id="57382910", sub=like:"project_id:57382910:*"}`, []string{namespace}},
		{"a self-managed host", "https://gitlab.acme.com",
			"claims['sub'] eq 'project_path:acme/web:ref_type:branch:ref:main' and claims['project_id'] eq '42'",
			`{project_id="42", sub="project_path:acme/web:ref_type:branch:ref:main"}`, nil},
		{"a clause on project_id counts whatever it evaluated to", gitlab,
			"claims['sub'] eq 'project_path:a:x' and claims['project_id'] matches '4*'",
			`{project_id=?("undocumented operator"), sub="project_path:a:x"}`, []string{"matches"}},
		{"a folded project_id meets no rule", gitlab,
			"claims['sub'] eq 'project_path:a:x' and claims['PROJECT_ID'] eq '42'",
			wide, []string{"claims['PROJECT_ID']", missing, missing}},
		// Read as written without project_id: the subject is decided
		// immutable, and namespace_id or user_id meets the other rule.
		{"immutable pattern with namespace_id", gitlab,
			"claims['sub'] matches 'project_id:42:*' and claims['namespace_id'] eq '9'",
			`{namespace_id=?("undocumented claim"), sub=like:"project_id:42:*"}`, []string{namespace}},
		{"immutable value with user_id", gitlab,
			"claims['sub'] eq 'project_id:42:ref_type:branch:ref:main' and claims['user_id'] eq '7'",
			`{sub="project_id:42:ref_type:branch:ref:main", user_id=?("undocumented claim")}`, []string{user}},
		{"the bare prefix with namespace_id", gitlab,
			"claims['sub'] matches 'project_id:*' and claims['namespace_id'] eq '9'",
			`{namespace_id=?("undocumented claim"), sub=like:"project_id:*"}`, []string{namespace}},
		// Outside the language: a rule is not met, or cannot be shown met.
		{"Microsoft's example with no second claim", gitlab,
			"claims['sub'] matches 'project_id:57382910:*'", wide, []string{missing}},
		{"mutable subject alone", gitlab,
			"claims['sub'] matches 'project_path:acme/web:*'", wide, []string{missing, missing}},
		{"mutable subject with namespace_id", gitlab,
			"claims['sub'] matches 'project_path:acme/*' and claims['namespace_id'] eq '9'", wide, []string{namespace, missing}},
		{"a pattern that could match either form", gitlab,
			"claims['sub'] matches 'project_*' and claims['namespace_id'] eq '9'", wide, []string{namespace, missing}},
		{"a wildcard inside the prefix", gitlab,
			"claims['sub'] matches 'project_id?42:*' and claims['user_id'] eq '7'", wide, []string{user, missing}},
		{"the prefix without its colon", gitlab,
			"claims['sub'] eq 'project_id' and claims['namespace_id'] eq '9'", wide, []string{namespace, missing}},
		{"the prefix in another case", gitlab,
			"claims['sub'] eq 'PROJECT_ID:42:x' and claims['namespace_id'] eq '9'", wide, []string{namespace, missing}},
		{"GitLab's job_project_id form", gitlab,
			"claims['sub'] matches 'job_project_id:42:*' and claims['namespace_id'] eq '9'", wide, []string{namespace, missing}},
		{"a subject that matches everything", gitlab,
			"claims['sub'] matches '*' and claims['namespace_id'] eq '9'", wide, []string{"*", namespace, missing}},
		{"an unknown subject", gitlab,
			"claims['sub'] eq 'project_id:it''s' and claims['namespace_id'] eq '9'", wide, []string{"escaped quote", namespace, missing}},
		{"a repeated subject", gitlab,
			"claims['sub'] eq 'project_id:1:x' and claims['sub'] eq 'project_id:2:x' and claims['namespace_id'] eq '9'", wide, []string{"repeated claim", namespace, missing}},
		{"no clause on sub", gitlab,
			"claims['project_id'] eq '42' and claims['namespace_id'] eq '9'", wide, []string{namespace, missing}},
		{"no clause on sub nor project_id", gitlab,
			"claims['namespace_id'] eq '9'", wide, []string{namespace, missing, missing}},
		{"a miscased namespace_id meets nothing", gitlab,
			"claims['sub'] matches 'project_id:42:*' and claims['Namespace_Id'] eq '9'", wide, []string{"claims['Namespace_Id']", missing}},
	}
	for _, c := range cases {
		got, r := evaluated(c.expression, c.issuer)
		if got != c.want {
			t.Errorf("%s: evaluate(%q) = %s, want %s", c.name, c.expression, got, c.want)
		}
		constructs := make([]string, len(r.anomalies))
		for i, a := range r.anomalies {
			constructs[i] = a.Construct
		}
		if !slices.Equal(constructs, c.constructs) {
			t.Errorf("%s: constructs %q, want %q%s", c.name, constructs, c.constructs, renderAnomalies(r.anomalies))
		}
		if c.want == wide && !hasCaveatOn(r.caveats, "sub") {
			t.Errorf("%s: sub is Unknown without a caveat", c.name)
		}
	}
	// The rule on a mutable subject is its own fact, beside the rule on
	// the three claims, each named in its own sentence.
	_, r := evaluated("claims['sub'] matches 'project_path:acme/web:*'", gitlab)
	if len(r.anomalies) != 2 || r.anomalies[1].Message != gitlabMutable || r.anomalies[1].Claim != "sub" || r.anomalies[1].Kind != trust.Unmodelled ||
		!strings.HasPrefix(r.anomalies[0].Message, "the expression names no clause on project_id, namespace_id or user_id;") {
		t.Errorf("mutable subject alone:%s", renderAnomalies(r.anomalies))
	}
	if len(r.caveats) != 2 || r.caveats[1] != (eval.Caveat{Claim: "sub", Reason: gitlabMutable, Source: "claimsMatchingExpression.value"}) {
		t.Errorf("mutable subject alone: caveats %v must carry each sentence", r.caveats)
	}
}

// gitlabSubjects are comparands for a GitLab clause on sub: the immutable
// form as a value and as patterns, and every near miss of it a waiver could
// be fooled by: a wildcard inside the prefix, the prefix without its colon
// or in another case, GitLab's other id-led forms and its path-led ones,
// and a pattern that matches everything.
var gitlabSubjects = []string{
	"project_id:42:ref_type:branch:ref:main", "project_id:42:*", "project_id:*", "project_id:",
	"project_id?42:*", "project_id*", "project_*", "project_id", "PROJECT_ID:42:*", "*",
	"job_project_id:42:*", "source_project_id:42:*", "project_path:acme/web:*", "project_path:acme/web:ref_type:branch:ref:main",
}

// TestGitLabReadingNeverAdmitsAMutableSubjectWithoutProjectID: whenever a
// GitLab expression's clause on sub is read as written, the expression meets
// both of Microsoft's rules, judged from the document and from the tokens it
// admits rather than from the reader's own decision: it names sub, it names
// one of project_id, namespace_id or user_id, and unless it names
// project_id, no token it admits carries a subject that does not begin
// "project_id:". A waiver that took a near miss for the immutable form would
// admit such a token here. The space is small enough to walk whole.
func TestGitLabReadingNeverAdmitsAMutableSubjectWithoutProjectID(t *testing.T) {
	var subjects []string
	for _, s := range gitlabSubjects {
		subjects = append(subjects, s, fill(s, "ab"), fill(s, ""))
	}
	subjects = append(subjects, "project_id:42:x", "project_idx:42", "project_ix:42:x", "PROJECT_ID:42:x", "job_project_id:42:x", "project_path:acme/web:ref_type:branch:ref:main")
	others := [][]clauseSpec{
		nil,
		{{"namespace_id", "eq", "9"}},
		{{"user_id", "eq", "7"}},
		{{"project_id", "eq", "42"}},
		{{"Project_Id", "eq", "42"}},
		{{"namespace_id", "eq", "9"}, {"project_id", "eq", "42"}},
		{{"Namespace_Id", "eq", "9"}},
	}
	read, waived, refused, checked := 0, 0, 0, 0
	for _, issuer := range []string{string(gitlab), "https://gitlab.acme.ca"} {
		for _, subject := range gitlabSubjects {
			for _, spelling := range []string{"sub", "SUB"} {
				for _, operator := range []string{"eq", "matches"} {
					for _, rest := range others {
						for _, last := range []bool{false, true} {
							clauses := append([]clauseSpec{{spelling, operator, subject}}, rest...)
							if last {
								clauses = append(slices.Clone(rest), clauses[0])
							}
							d := documentSpec{issuer: issuer, audiences: []string{audienceName}, clauses: clauses, version: "1", connective: " and "}
							c, err := ParseFederatedCredential(d.json())
							if err != nil {
								t.Fatalf("%s: %v", d.expression(), err)
							}
							g := c.Grants(infraApp)[0]
							if slices.ContainsFunc(g.Anomalies, func(a trust.Anomaly) bool {
								return a.Claim == "sub" && (a.Kind == trust.Unmodelled || a.Kind == ClaimFolded)
							}) {
								refused++
								continue
							}
							read++
							// A name in another case reads nothing and is
							// refused above, so a clause counts as written.
							named := func(claims ...string) bool {
								return slices.ContainsFunc(clauses, func(c clauseSpec) bool { return slices.Contains(claims, c.claim) })
							}
							if !named("sub") || !named("project_id", "namespace_id", "user_id") {
								t.Fatalf("%s: read as written without a claim Microsoft's rules require: %s", d.expression(), g.Admits)
							}
							if named("project_id") {
								continue
							}
							waived++
							for _, s := range subjects {
								token := token{"aud": audienceName, "sub": s, "namespace_id": "9", "user_id": "7"}
								if !g.Admits.Admits(token) {
									continue
								}
								checked++
								if !strings.HasPrefix(s, "project_id:") {
									t.Fatalf("%s is read as written without project_id and admits sub %q, which may be mutable: %s", d.expression(), s, g.Admits)
								}
							}
						}
					}
				}
			}
		}
	}
	if read == 0 || waived == 0 || refused == 0 || checked == 0 {
		t.Fatalf("read %d, waived %d, refused %d, checked %d; every count must be positive", read, waived, refused, checked)
	}
	t.Logf("read %d as written, %d of them without project_id, refused %d, checked %d admitted tokens", read, waived, refused, checked)
}

// TestClaimNamesFoldUnderCaseFolding: ſ (U+017F) folds to s under
// Unicode case folding, so claims['ſub'] is folded onto sub as an ASCII
// case variant is, and meets no rule. K (U+212A) folds to k, but "key" is
// no documented claim, so its clause is an undocumented one. A name spelled
// as some issuer documents it is never folded, and a name outside ASCII
// reaches no sentence unescaped.
func TestClaimNamesFoldUnderCaseFolding(t *testing.T) {
	got, r := evaluated("claims['ſub'] eq 'a' and claims['repository_id'] eq '1'", github)
	if got != `{sub=?("required claim missing")}` || joinKinds(r.anomalies) != "claim-folded,unmodelled-construct" {
		t.Errorf("long s: %s%s", got, renderAnomalies(r.anomalies))
	}
	for _, a := range r.anomalies {
		if strings.ContainsRune(a.Message, 'ſ') || strings.ContainsRune(a.Construct, 'ſ') {
			t.Errorf("a non-ASCII name reached a sentence unescaped: %+v", a)
		}
	}
	if !strings.HasPrefix(r.anomalies[0].Message, `claims['\u017fub'] differs from claims['sub'] only in case;`) {
		t.Errorf("the folded clause is not named with its escaped spelling: %s", r.anomalies[0].Message)
	}
	got, r = evaluated("claims['\u212aey'] eq 'a' and claims['sub'] eq 's' and claims['repository_id'] eq '1'", github)
	if got != "{repository_id=\"1\", sub=\"s\", \u212aey=?(\"undocumented claim\")}" || joinKinds(r.anomalies) != "unmodelled-construct" ||
		!strings.HasPrefix(r.anomalies[0].Message, `Microsoft does not list claims['\u212aey'] for issuer`) || !strings.HasSuffix(r.anomalies[0].Message, "and that claim is not read") {
		t.Errorf("Kelvin sign: %s%s", got, renderAnomalies(r.anomalies))
	}
	for name, want := range map[string]string{
		"SUB": "sub", "Repository_ID": "repository_id", "JOB_WORKFLOW_REF": "job_workflow_ref", "ſub": "sub",
		"repoſitory_id": "repository_id", "Project_Id": "project_id", "NAMESPACE_ID": "namespace_id", "AUD": "aud",
	} {
		if got := foldedName(t, name); got != want {
			t.Errorf("%q folds to %q, want %q", name, got, want)
		}
	}
	for _, name := range []string{"sub ", "su", "subx", "\u212aey", "répository_id", "project_id", "user_id", "aud", "projeſt_id"} {
		if got := foldedName(t, name); got != "" {
			t.Errorf("%q folds to %q, want no fold", name, got)
		}
	}
}

// foldedName reports which documented claim a name folds to, or ""
// when it folds to none, by the key returned beside the claim-folded
// anomaly the fold records.
func foldedName(t *testing.T, name string) string {
	t.Helper()
	r := &reading{}
	key, folded := r.claimKey(name)
	recorded := slices.ContainsFunc(r.anomalies, func(a trust.Anomaly) bool { return a.Kind == "claim-folded" })
	if folded != recorded || !folded && string(key) != name {
		t.Fatalf("claimKey(%q) = %q, %v with claim-folded recorded %v", name, key, folded, recorded)
	}
	if folded {
		return string(key)
	}
	return ""
}

// TestAFoldedClauseHasOneCaveat: a clause whose name folds to a documented
// claim is caveated once, by the sentence that names the name as written,
// the claim it folds to, and all four readings. No second sentence quotes
// a spelling nobody wrote, or says the clause meets a rule it does not.
func TestAFoldedClauseHasOneCaveat(t *testing.T) {
	for _, c := range []struct {
		issuer     trust.IssuerRef
		expression string
		want       eval.Caveat
	}{
		{github, "claims['sub'] eq 'a' and claims['repository_id'] eq '1' and claims['Project_Id'] eq '1'",
			eval.Caveat{Claim: "project_id", Source: expressionSource, Reason: "claims['Project_Id'] differs from claims['project_id'] only in case; Microsoft does not say whether claim names are case-sensitive, so whether Entra refuses the expression, applies the clause as written, reads it as claims['project_id'] or drops that clause alone is not documented, and project_id is not read"}},
		{gitlab, "claims['sub'] eq 'project_id:7:a' and claims['project_id'] eq '7' and claims['Namespace_Id'] eq '5'",
			eval.Caveat{Claim: "namespace_id", Source: expressionSource, Reason: "claims['Namespace_Id'] differs from claims['namespace_id'] only in case; Microsoft does not say whether claim names are case-sensitive, so whether Entra refuses the expression, applies the clause as written, reads it as claims['namespace_id'] or drops that clause alone is not documented, and namespace_id is not read"}},
		{terraform, "claims['sub'] matches 'organization:acme:*' and claims['Project_Id'] eq '1'",
			eval.Caveat{Claim: "project_id", Source: expressionSource, Reason: "claims['Project_Id'] differs from claims['project_id'] only in case; Microsoft does not say whether claim names are case-sensitive, so whether Entra refuses the expression, applies the clause as written, reads it as claims['project_id'] or drops that clause alone is not documented, and project_id is not read"}},
		{terraform, "claims['sub'] matches 'organization:acme:*' and claims['AUD'] eq '1'",
			eval.Caveat{Claim: "aud", Source: expressionSource, Reason: "claims['AUD'] differs from claims['aud'] only in case; Microsoft does not say whether claim names are case-sensitive, so whether Entra refuses the expression, applies the clause as written, reads it as claims['aud'] or drops that clause alone is not documented, and aud is not read"}},
	} {
		_, r := evaluated(c.expression, c.issuer)
		if len(r.caveats) != 1 || r.caveats[0] != c.want {
			t.Errorf("%s: evaluate(%q): caveats %q, want only %q", c.issuer, c.expression, r.caveats, c.want)
		}
	}
	// Where the fold leaves a rule unmet, the rule's own sentence says so.
	_, r := evaluated("claims['sub'] eq 'project_id:7:a' and claims['Namespace_Id'] eq '5'", gitlab)
	if got := joinKinds(r.anomalies); got != "claim-folded,unmodelled-construct" || r.caveats[1].Claim != "sub" || strings.Contains(r.caveats[0].Reason, "must match") {
		t.Errorf("a fold leaving GitLab's rule unmet:%s", renderAnomalies(r.anomalies))
	}
}

// TestCaseVariantsOfSubAndAudFoldUnderAnyIssuer: the facts about a clause
// must name the claim a reader asks about. sub and aud are the two claims
// every credential constrains whatever its issuer, so a name that differs
// from either only in case folds to it even where Microsoft documents no
// claims at all, and even though no issuer's table lists aud. The folded
// claim is Unknown and caveated, and the clauses beside it hold.
func TestCaseVariantsOfSubAndAudFoldUnderAnyIssuer(t *testing.T) {
	got, r := evaluated("claims['Sub'] eq 'x'", google)
	if got != `{sub=?("claim name case")}` || joinKinds(r.anomalies) != "claim-folded" || !hasCaveatOn(r.caveats, "sub") {
		t.Errorf("Sub under an undocumented issuer: %s%s caveats %v", got, renderAnomalies(r.anomalies), r.caveats)
	}
	got, r = evaluated("claims['sub'] eq 'a' and claims['AUD'] eq 'other' and claims['repository_id'] eq '1'", github)
	if got != `{aud=?("claim name case"), repository_id="1", sub="a"}` || joinKinds(r.anomalies) != "claim-folded" || !hasCaveatOn(r.caveats, "aud") || hasCaveatOn(r.caveats, "sub") {
		t.Errorf("AUD under GitHub: %s%s caveats %v", got, renderAnomalies(r.anomalies), r.caveats)
	}
	if want := "claims['AUD'] differs from claims['aud'] only in case; Microsoft does not say whether claim names are case-sensitive, so whether Entra refuses the expression, applies the clause as written, reads it as claims['aud'] or drops that clause alone is not documented, and aud is not read"; r.anomalies[0].Message != want {
		t.Errorf("message %q, want %q", r.anomalies[0].Message, want)
	}
}

// TestAClaimNameInAnotherCaseLeavesSubUnknown: a clause whose name matches
// a documented claim only in case counts toward none of the issuer's rules,
// so where it stands in for sub or for the immutable claim GitHub and
// GitLab require, the expression lacks a required clause, which Entra may
// apply as nothing; and under Terraform Cloud the folded claim is sub
// itself. Either way sub is Unknown and caveated, and no claim is held to a
// value. The sentence about case is kept.
func TestAClaimNameInAnotherCaseLeavesSubUnknown(t *testing.T) {
	cases := []struct {
		issuer     trust.IssuerRef
		expression string
	}{
		{github, "claims['Sub'] matches 'repo:evil/*' and claims['repository_owner_id'] eq '1001'"},
		{github, "claims['SUB'] eq 'repo:acme/app:ref:refs/heads/main' and claims['repository_id'] eq '2001'"},
		{github, "claims['sub'] matches 'repo:acme/*' and claims['Repository_Owner_Id'] eq '1001'"},
		{github, "claims['SUB'] eq 'a' and claims['REPOSITORY_OWNER_ID'] eq '1'"},
		{gitlab, "claims['Sub'] matches 'project_path:acme/*' and claims['project_id'] eq '7'"},
		{gitlab, "claims['SUB'] eq 'project_id:7:ref_type:branch:ref:main' and claims['project_id'] eq '7'"},
		{gitlab, "claims['sub'] eq 'project_path:acme/app:ref_type:branch:ref:main' and claims['Project_Id'] eq '7'"},
		{terraform, "claims['Sub'] matches 'organization:acme:*'"},
		{terraform, "claims['SUB'] eq 'organization:acme:project:p:workspace:w:run_phase:apply'"},
		{"https://app.eu.terraform.io", "claims['sUb'] matches 'organization:acme:*'"},
	}
	platform := func(issuer trust.IssuerRef) string {
		switch {
		case issuer == github:
			return "GitHub"
		case isGitLabIssuer(issuer):
			return "GitLab"
		}
		return "Terraform Cloud"
	}
	for _, c := range cases {
		t.Run(platform(c.issuer), func(t *testing.T) { caseVariantLeavesSubUnknown(t, c.issuer, c.expression) })
	}
}

// caseVariantLeavesSubUnknown checks one expression under one issuer.
func caseVariantLeavesSubUnknown(t *testing.T, issuer trust.IssuerRef, expression string) {
	r := &reading{}
	term := r.evaluate(expression, issuer)
	got, _ := evaluated(expression, issuer)
	if !eval.IsUnknown(term["sub"]) {
		t.Errorf("%s: evaluate(%q) = %s; sub must be Unknown", issuer, expression, got)
	}
	for k, set := range term {
		if k != "sub" && !eval.IsUnknown(set) && !set.IsTop() {
			t.Errorf("%s: evaluate(%q) = %s; %s is held to a value, narrower than the expression applied as nothing", issuer, expression, got, k)
		}
	}
	if !hasCaveatOn(r.caveats, "sub") {
		t.Errorf("%s: evaluate(%q): sub is Unknown without a caveat", issuer, expression)
	}
	said := false
	for _, a := range r.anomalies {
		if a.Kind == ClaimFolded && strings.Contains(a.Message, "Microsoft does not say whether claim names are case-sensitive") {
			said = true
		}
	}
	if !said {
		t.Errorf("%s: evaluate(%q): no claim-folded fact keeps the sentence about case%s", issuer, expression, renderAnomalies(r.anomalies))
	}
}

// TestClaimNamesInSentencesAreASCII: a claim name reaches a sentence only
// escaped, like every other piece of document text, so that a control
// character written into a lookup cannot rewrite the line that reports it.
func TestClaimNamesInSentencesAreASCII(t *testing.T) {
	for _, expression := range []string{
		"claims['\x1bx'] eq 'a' and claims['sub'] eq 's' and claims['repository_id'] eq '1'",
		"claims['\x1bx'] eq 'a' and claims['\x1bx'] eq 'b' and claims['sub'] eq 's' and claims['repository_id'] eq '1'",
		"claims['\x1bSUB'] eq 'a' and claims['sub'] eq 's' and claims['repository_id'] eq '1'",
	} {
		_, r := evaluated(expression, github)
		if len(r.anomalies) == 0 {
			t.Fatalf("evaluate(%q) recorded nothing", expression)
		}
		for _, a := range r.anomalies {
			if strings.ContainsRune(a.Message, 0x1b) || strings.ContainsRune(a.Construct, 0x1b) {
				t.Errorf("a control character reached a sentence: %+v", a)
			}
			if !strings.Contains(a.Message, `claims['\x1b`) {
				t.Errorf("the lookup is not spelt with its escape: %s", a.Message)
			}
		}
		for _, c := range r.caveats {
			if strings.ContainsRune(c.Reason, 0x1b) {
				t.Errorf("a control character reached a caveat: %+v", c)
			}
		}
	}
	// A name as long as a document is cut like any other quoted text.
	long := strings.Repeat("x", 5000)
	_, r := evaluated("claims['"+long+"'] eq 'a' and claims['sub'] eq 's' and claims['repository_id'] eq '1'", github)
	if a := r.anomalies[0]; len(a.Message) > 800 || !strings.Contains(a.Message, "claims['"+strings.Repeat("x", 200)+"...']") {
		t.Errorf("unbounded lookup in a sentence: %d bytes: %s", len(a.Message), a.Message[:300])
	}
}

func joinKinds(as []trust.Anomaly) string {
	kinds := make([]string, len(as))
	for i, a := range as {
		kinds[i] = a.Kind
	}
	return strings.Join(kinds, ",")
}

func hasCaveatOn(cs []eval.Caveat, k trust.ClaimKey) bool {
	for _, c := range cs {
		if c.Claim == k {
			return true
		}
	}
	return false
}

// TestAClauseNotSpelledAsDocumentedLeavesOnlyItsClaimUnknown: a clause
// counts as documented only when its name is spelled exactly as the
// issuer's list spells it. Any other name, undocumented, another issuer's,
// a case variant or a Unicode fold, may make Entra refuse the expression,
// apply the clause as written, read it as the claim it folds to, or drop
// that clause alone; no reading drops a clause spelled as documented, since
// "and" joins them. So the clause's own claim is Unknown, a fold's being
// the documented claim it folds to, the clauses beside it hold, and the
// fact is recorded on that claim, naming it as unread.
func TestAClauseNotSpelledAsDocumentedLeavesOnlyItsClaimUnknown(t *testing.T) {
	const ghSub = "claims['sub'] eq 'repo:acme/infra:ref:refs/heads/main' and claims['repository_id'] eq '456789'"
	cases := []struct {
		issuer     trust.IssuerRef
		expression string
		want       string
		unread     trust.ClaimKey
	}{
		{github, ghSub + " and claims['environment'] eq 'production'",
			`{environment=?("undocumented claim"), repository_id="456789", sub="repo:acme/infra:ref:refs/heads/main"}`, "environment"},
		{github, ghSub + " and claims['Job_Workflow_Ref'] eq 'acme/infra/.github/workflows/deploy.yml@refs/heads/main'",
			`{job_workflow_ref=?("claim name case"), repository_id="456789", sub="repo:acme/infra:ref:refs/heads/main"}`, "job_workflow_ref"},
		{github, ghSub + " and claims['Repository_Owner_Id'] eq '1001'",
			`{repository_id="456789", repository_owner_id=?("claim name case"), sub="repo:acme/infra:ref:refs/heads/main"}`, "repository_owner_id"},
		{github, ghSub + " and claims['AUD'] eq 'api://AzureADTokenExchange'",
			`{aud=?("claim name case"), repository_id="456789", sub="repo:acme/infra:ref:refs/heads/main"}`, "aud"},
		{github, ghSub + " and claims['repoſitory_owner_id'] eq '2'",
			`{repository_id="456789", repository_owner_id=?("claim name case"), sub="repo:acme/infra:ref:refs/heads/main"}`, "repository_owner_id"},
		{github, ghSub + " and claims['Project_Id'] eq '7'",
			`{project_id=?("claim name case"), repository_id="456789", sub="repo:acme/infra:ref:refs/heads/main"}`, "project_id"},
		{gitlab, "claims['sub'] matches 'project_id:42:*' and claims['namespace_id'] eq '9'",
			`{namespace_id=?("undocumented claim"), sub=like:"project_id:42:*"}`, "namespace_id"},
		{gitlab, "claims['sub'] eq 'project_path:acme/app:ref_type:branch:ref:main' and claims['project_id'] eq '7' and claims['projeſt_id'] eq 'y'",
			`{project_id="7", projeſt_id=?("undocumented claim"), sub="project_path:acme/app:ref_type:branch:ref:main"}`, "projeſt_id"},
		{terraform, "claims['sub'] matches 'organization:acme:*' and claims['Foo'] eq 'x'",
			`{Foo=?("undocumented claim"), sub=like:"organization:acme:*"}`, "Foo"},
	}
	for _, c := range cases {
		got, r := evaluated(c.expression, c.issuer)
		if got != c.want {
			t.Errorf("%s: evaluate(%q) = %s, want %s", c.issuer, c.expression, got, c.want)
		}
		for _, cv := range r.caveats {
			if cv.Claim != c.unread {
				t.Errorf("%s: evaluate(%q): a caveat on %s, want only on %s: %s", c.issuer, c.expression, cv.Claim, c.unread, cv.Reason)
			}
		}
		if !hasCaveatOn(r.caveats, c.unread) {
			t.Errorf("%s: evaluate(%q): %s is Unknown without a caveat%s", c.issuer, c.expression, c.unread, renderAnomalies(r.anomalies))
		}
	}
}

// TestAClauseNotSpelledAsDocumentedMeetsNoRule: such a clause never counts
// toward what the issuer's rules require, so with only documented clauses
// counted a missing sub or immutable claim leaves sub Unknown and nothing
// held. A fold through a Unicode letter is no exception.
func TestAClauseNotSpelledAsDocumentedMeetsNoRule(t *testing.T) {
	for _, c := range []struct {
		issuer     trust.IssuerRef
		expression string
	}{
		{github, "claims['ſub'] eq 'a' and claims['repository_id'] eq '1'"},
		{github, "claims['sub'] eq 'a' and claims['repoſitory_id'] eq '1'"},
		{gitlab, "claims['sub'] matches 'project_id:42:*' and claims['Namespace_Id'] eq '9'"},
		{gitlab, "claims['sub'] matches 'project_path:acme/*' and claims['namespace_id'] eq '9' and claims['Project_Id'] eq '7'"},
	} {
		got, r := evaluated(c.expression, c.issuer)
		if got != `{sub=?("required claim missing")}` || !hasCaveatOn(r.caveats, "sub") {
			t.Errorf("%s: evaluate(%q) = %s; a clause not spelled as documented meets no rule%s", c.issuer, c.expression, got, renderAnomalies(r.anomalies))
		}
	}
}

// TestAMisspelledClauseNamesEveryReading: the sentence names each reading
// and which claim is unread.
func TestAMisspelledClauseNamesEveryReading(t *testing.T) {
	_, r := evaluated("claims['sub'] eq 'a' and claims['repository_id'] eq '1' and claims['Job_Workflow_Ref'] eq 'w'", github)
	want := "claims['Job_Workflow_Ref'] differs from claims['job_workflow_ref'] only in case; Microsoft does not say whether claim names are case-sensitive, so whether Entra refuses the expression, applies the clause as written, reads it as claims['job_workflow_ref'] or drops that clause alone is not documented, and job_workflow_ref is not read"
	if len(r.anomalies) != 1 || r.anomalies[0].Message != want || r.anomalies[0].Claim != "job_workflow_ref" {
		t.Errorf("fold:%s\nwant %q", renderAnomalies(r.anomalies), want)
	}
	_, r = evaluated("claims['sub'] eq 'a' and claims['repository_id'] eq '1' and claims['Foo'] eq 'x'", github)
	want = "Microsoft does not list claims['Foo'] for issuer \"https://token.actions.githubusercontent.com\", so whether Entra refuses the expression, applies \"claims['Foo'] eq 'x'\" as written or drops that clause alone is not documented, and Foo is not read"
	if len(r.anomalies) != 1 || r.anomalies[0].Message != want || r.anomalies[0].Claim != "Foo" {
		t.Errorf("undocumented:%s\nwant %q", renderAnomalies(r.anomalies), want)
	}
}

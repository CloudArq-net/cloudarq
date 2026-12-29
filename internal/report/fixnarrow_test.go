//go:build !tinygo

package report

import (
	"encoding/json"
	"flag"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"runtime/metrics"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"pgregory.net/rapid"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// The sources the narrowing's words rest on, read on 25 Nov 2026:
//
// AWS's condition keys page documents the two keys the engine narrows on
// for GitHub's tokens: environment, "This key contains the name of the
// environment used by the job. Use this to implement environment-based
// access controls, such as separate permissions for development, staging,
// and production environments."; and ref, "This key identifies the git ref
// (branch or tag) that triggered the workflow run."
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html).
// Its operators page: "If the key that you specify in a policy condition
// is not present in the request context, the values do not match", so a
// run whose job uses no environment is shut out too
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html).
//
// GitHub's OIDC reference gives the branch form of sub "only if the job
// doesn't reference an environment", which is why the engine adds a
// condition beside sub and never replaces sub
// (https://docs.github.com/en/actions/reference/security/oidc).
//
// GitHub's events page gives GITHUB_REF as "Default branch" for
// pull_request_target, schedule and workflow_run, so a ref pin on the
// default branch lets in a run one of those started, a pull request from
// outside the repository included where it starts pull_request_target
// (https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows).
//
// GitHub's manage-environments page: "Anyone that can edit workflows in
// the repository can create environments via a workflow file, but only
// repository admins can configure the environment.", so an environment is
// no review by itself
// (https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments).

const githubHost = "token.actions.githubusercontent.com"

// ownRepository lets in every run of the repository acme/app, on any ref,
// with or without an environment.
const ownRepository = `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "Deploy",
      "Effect": "Allow",
      "Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"},
        "StringLike": {"token.actions.githubusercontent.com:sub": "repo:acme/app:*"}
      }
    }
  ]
}`

// withEquals is ownRepository with its StringEquals block holding more.
func withEquals(more string) string {
	return strings.Replace(ownRepository, `"sts.amazonaws.com"}`, `"sts.amazonaws.com", `+more+`}`, 1)
}

var ownOwner = []byte("github:acme")

// fatalT is what the helpers need of a test, which a property's test is
// too.
type fatalT interface {
	Helper()
	Fatalf(string, ...any)
}

// narrowedBy is the policy a proven narrowing leaves, made from its
// addition alone: what precedes the offset, the text, and what follows the
// bytes it replaces.
func narrowedBy(t fatalT, policy string, f *Fix) []byte {
	t.Helper()
	if f == nil || f.Status != fixProven || f.Edit == nil || f.Edit.Adds == nil {
		t.Fatalf("not a proven narrowing: %+v", f)
	}
	a := f.Edit.Adds
	if a.Offset < 0 || a.Length < 0 || a.Offset+a.Length > len(policy) {
		t.Fatalf("the addition %+v is not inside the policy", a)
	}
	return []byte(policy[:a.Offset] + a.Text + policy[a.Offset+a.Length:])
}

// narrowOf is the narrowing an answer says for grant g's population p,
// both from 1.
func narrowOf(t fatalT, a Answer, g, p int) *Fix {
	t.Helper()
	if a.Error != "" {
		t.Fatalf("the answer is refused: %s", a.Error)
	}
	way := a.Grants[g-1].Populations[p-1].Way
	if way == nil || way.Fix == nil {
		t.Fatalf("grant %d population %d carries no fix", g, p)
	}
	return way.Fix.Narrow
}

// ghToken is a GitHub token's claims, as the engine's terms read them.
func ghToken(claims ...string) map[eval.ClaimKey]string {
	out := map[eval.ClaimKey]string{"aud": "sts.amazonaws.com"}
	for i := 0; i+1 < len(claims); i += 2 {
		out[eval.ClaimKey(claims[i])] = claims[i+1]
	}
	return out
}

// A narrowing the reader asked for adds the condition named to the
// statement and nothing else, and is proven: the policy made from the
// addition has the digest the edit names, reads again with the grant's
// environment the value alone, lets in a run of the repository that uses
// it and shuts out one that uses another or none, and opens on the
// headline the fix says comes after it. The answer is otherwise the one
// asked without it, the fix it had as a removal included.
func TestANarrowingAddsTheConditionNamedAndProvesIt(t *testing.T) {
	a, err := AnswerNarrowing([]byte(ownRepository), ownOwner, []Narrowing{{Grant: 1, Claim: "environment", Value: "prod"}})
	if err != nil {
		t.Fatal(err)
	}
	f := narrowOf(t, a, 1, 1)
	if f == nil || f.Status != fixProven || f.Check != "" {
		t.Fatalf("narrowing: %+v", f)
	}
	adds := f.Edit.Adds
	want := Adds{Conditions: []AddedCondition{{Key: githubHost + ":environment", Value: "prod"}}, Operator: "StringEquals", Form: "key", Line: 10}
	if !slices.Equal(adds.Conditions, want.Conditions) || adds.Operator != want.Operator || adds.Form != want.Form || adds.Line != want.Line {
		t.Errorf("adds %+v; want conditions, operator, form and line of %+v", *adds, want)
	}
	if f.Edit.Removes != "" || !slices.Equal(f.Edit.GrantNumbers, []int{1}) || f.Edit.Statement != 0 || f.Edit.Sid != "Deploy" {
		t.Errorf("edit %+v", *f.Edit)
	}
	edited := narrowedBy(t, ownRepository, f)
	if digest(edited) != f.Edit.SHA256 {
		t.Errorf("the edit names the digest %s and the policy made from its addition has %s", f.Edit.SHA256, digest(edited))
	}
	if !strings.HasPrefix(string(edited), ownRepository[:adds.Offset]) || !strings.HasSuffix(string(edited), ownRepository[adds.Offset+adds.Length:]) {
		t.Errorf("the edit changes bytes outside its addition:\n%s", edited)
	}
	again, err := readPolicy(edited)
	if err != nil || len(again.grants) != 1 || !again.grants[0].Exact() {
		t.Fatalf("the narrowed policy reads %v, %+v", err, again.grants)
	}
	admits := again.grants[0].Admits
	for _, c := range []struct {
		name string
		tok  map[eval.ClaimKey]string
		in   bool
	}{
		{"a run that uses prod", ghToken("sub", "repo:acme/app:environment:prod", "environment", "prod", "ref", "refs/heads/main"), true},
		{"a run on main with no environment", ghToken("sub", "repo:acme/app:ref:refs/heads/main", "ref", "refs/heads/main"), false},
		{"a run that uses staging", ghToken("sub", "repo:acme/app:environment:staging", "environment", "staging"), false},
		{"another repository's run that uses prod", ghToken("sub", "repo:acme/web:environment:prod", "environment", "prod"), false},
	} {
		if got := admits.Decide(c.tok) == eval.Inside; got != c.in {
			t.Errorf("%s: admitted %v after the narrowing", c.name, got)
		}
	}
	if f.After == nil || AnswerFor(edited, ownOwner).Headline == nil || f.After.Sentence != AnswerFor(edited, ownOwner).Headline.Sentence {
		t.Errorf("the fix says after it %+v; the narrowed policy read again opens on %+v", f.After, AnswerFor(edited, ownOwner).Headline)
	}
	if f.ShutsOut == nil || !strings.Contains(f.ShutsOut.Sentence, "environment") || !strings.Contains(f.ShutsOut.Sentence, "none") {
		t.Errorf("shuts out: %+v", f.ShutsOut)
	}
	for _, said := range []string{"line 10", "prod", "is not a review", "--token"} {
		if !strings.Contains(f.Sentence, said) {
			t.Errorf("the narrowing says %q, without %q", f.Sentence, said)
		}
	}
	if strings.Contains(strings.ToLower(f.Sentence), "production") || strings.Contains(strings.ToLower(f.Sentence), "reviewed") {
		t.Errorf("the narrowing says what the reader did not: %q", f.Sentence)
	}
	plain := AnswerFor([]byte(ownRepository), ownOwner)
	a.Grants[0].Populations[0].Way.Fix.Narrow = nil
	if string(a.JSON()) != string(plain.JSON()) {
		t.Errorf("without its narrowing the answer is\n%s\nand asked without one\n%s", a.JSON(), plain.JSON())
	}
}

// A narrowing by ref is written as one by environment is, and says what a
// ref pin admits that a reader may not expect: a run pull_request_target,
// workflow_run, schedule or another event started carries the default
// branch as its ref. It says how to check the pipeline's own runs: with
// --token, on the narrowed policy.
func TestANarrowingByRefSaysWhatARefAdmits(t *testing.T) {
	a, err := AnswerNarrowing([]byte(ownRepository), ownOwner, []Narrowing{{Grant: 1, Population: 1, Claim: "ref", Value: "refs/heads/main"}})
	if err != nil {
		t.Fatal(err)
	}
	f := narrowOf(t, a, 1, 1)
	if f == nil || f.Status != fixProven || !slices.Equal(f.Edit.Adds.Conditions, []AddedCondition{{Key: githubHost + ":ref", Value: "refs/heads/main"}}) {
		t.Fatalf("narrowing: %+v", f)
	}
	for _, said := range []string{"pull_request_target", "workflow_run", "schedule", "and other events", "default branch", "a pull request from outside the repository", "run cloudarq admits on the narrowed policy with --token"} {
		if !strings.Contains(f.Sentence, said) {
			t.Errorf("the narrowing says %q, without %q", f.Sentence, said)
		}
	}
	again, err := readPolicy(narrowedBy(t, ownRepository, f))
	if err != nil {
		t.Fatal(err)
	}
	if again.grants[0].Admits.Decide(ghToken("sub", "repo:acme/app:environment:prod", "environment", "prod", "ref", "refs/heads/main")) != eval.Inside ||
		again.grants[0].Admits.Decide(ghToken("sub", "repo:acme/app:ref:refs/heads/dev", "ref", "refs/heads/dev")) != eval.Outside {
		t.Errorf("the ref pin reads %s", again.grants[0].Admits)
	}
}

// Where StringEquals names the key with a list that holds the value and
// others, the list is replaced by the value, and every value it drops is
// named as shut out beside the runs with no environment: the set is
// strictly smaller, and the proof shows each dropped value let in before
// and refused after.
func TestANarrowingOfAListNamesEachValueItDrops(t *testing.T) {
	policy := withEquals(`"token.actions.githubusercontent.com:environment": ["staging", "prod", "dev"]`)
	a, err := AnswerNarrowing([]byte(policy), ownOwner, []Narrowing{{Grant: 1, Claim: "environment", Value: "prod"}})
	if err != nil {
		t.Fatal(err)
	}
	f := narrowOf(t, a, 1, 1)
	if f == nil || f.Status != fixProven || f.Edit.Adds.Form != "list" || f.Edit.Adds.Text != `"prod"` {
		t.Fatalf("narrowing: %+v", f)
	}
	for _, dropped := range []string{"staging", "dev"} {
		if !slices.ContainsFunc(f.ShutsOut.Spans, func(s Span) bool { return s.Text == dropped && s.Mark == "code" }) {
			t.Errorf("shuts out %q, without %s", f.ShutsOut.Sentence, dropped)
		}
	}
	before, err := readPolicy([]byte(policy))
	if err != nil {
		t.Fatal(err)
	}
	after, err := readPolicy(narrowedBy(t, policy, f))
	if err != nil {
		t.Fatal(err)
	}
	for _, env := range []string{"staging", "dev"} {
		tok := ghToken("sub", "repo:acme/app:environment:"+env, "environment", env)
		if before.grants[0].Admits.Decide(tok) != eval.Inside || after.grants[0].Admits.Decide(tok) != eval.Outside {
			t.Errorf("a run that uses %s: before %v, after %v", env, before.grants[0].Admits.Decide(tok), after.grants[0].Admits.Decide(tok))
		}
	}
}

// A narrowing the engine cannot prove says which check refused it, in the
// words a condition on the claim would be said in, and makes no edit: a
// population that is not yours, a claim the engine does not narrow GitHub's
// tokens on, a value the way in does not let in now or lets in alone, a
// grant whose set is an upper bound, an edit the statement's shape
// refuses, and one that would move another grant.
func TestANarrowingIsRefusedWithTheCheck(t *testing.T) {
	shared := strings.Replace(ownRepository, `"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"`,
		`"Federated": ["arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com", "arn:aws:iam::111122223333:oidc-provider/gitlab.com"]`, 1)
	// under the 2008 language a "${" is text, so the grant reads exact and
	// the edit itself refuses the list
	older := strings.Replace(withEquals(`"token.actions.githubusercontent.com:environment": ["prod", "${aws:username}"]`), "2012-10-17", "2008-10-17", 1)
	cases := []struct {
		name, policy string
		owners       []byte
		claim, value string
		check, says  string
	}{
		{"an outsider's way in", ownRepository, nil, "environment", "prod", "place", "yours"},
		{"a claim AWS documents that the engine does not narrow on", ownRepository, ownOwner, "workflow", "deploy", "claim", "environment"},
		{"sub, which a narrowing never replaces", ownRepository, ownOwner, "sub", "repo:acme/app:environment:prod", "claim", "environment"},
		{"a value the list does not hold", withEquals(`"token.actions.githubusercontent.com:environment": ["staging", "dev"]`), ownOwner, "environment", "prod", "named", "let no one in"},
		{"a value already the only one", withEquals(`"token.actions.githubusercontent.com:environment": "prod"`), ownOwner, "environment", "prod", "named", "nothing to narrow"},
		{"a set that is an upper bound", withEquals(`"aws:RequestedRegion": "eu-west-1"`), ownOwner, "environment", "prod", "condition", "narrower than the bound"},
		{"a list holding a policy variable", older, ownOwner, "environment", "prod", "span", "policy variable"},
		{"a policy variable the 2012 language reads", withEquals(`"token.actions.githubusercontent.com:environment": ["prod", "${aws:username}"]`), ownOwner, "environment", "prod", "condition", "narrower than the bound"},
		{"a statement another provider shares", shared, ownOwner, "environment", "prod", "grants", "grant"},
		{"a ref that names a branch alone", ownRepository, ownOwner, "ref", "main", "named", "refs/heads/<branch> or refs/tags/<tag>"},
		{"a ref a pull request's run carries", ownRepository, ownOwner, "ref", "refs/pull/1/merge", "named", "refs/heads/<branch> or refs/tags/<tag>"},
		{"a value holding a control character", ownRepository, ownOwner, "environment", "pr\x07od", "named", "control character"},
		{"a value that starts with a space", ownRepository, ownOwner, "environment", " prod", "named", "white space"},
		{"a value that ends with a space", ownRepository, ownOwner, "ref", "refs/heads/main ", "named", "white space"},
	}
	// refs git's check-ref-format rejects, so GitHub writes no run on one
	for _, ref := range []string{"refs/heads/a..b", "refs/heads/x.lock", "refs/heads/a b", "refs/heads/main/", "refs/heads/.x", "refs/tags/v1^{}",
		"refs/heads/", "refs/heads/a//b", "refs/heads/a.", "refs/heads/a@{b", "refs/heads/a~1", "refs/heads/a:b", "refs/heads/a?", "refs/heads/a*",
		"refs/heads/a[b", `refs/heads/a\b`, "refs/heads/x/.y", "refs/heads/x.lock/y"} {
		cases = append(cases, struct {
			name, policy string
			owners       []byte
			claim, value string
			check, says  string
		}{"a ref git rejects, " + ref, ownRepository, ownOwner, "ref", ref, "named", "git rejects"})
	}
	// branches and tags a command of git's refuses, though
	// git check-ref-format accepts the ref, each said with the command
	// that refuses it: git branch, git check-ref-format --branch, git tag;
	// and a name of 40 hexadecimal characters with a lowercase letter,
	// which GitHub's page does not name, said as one GitHub may refuse
	for ref, says := range map[string]string{
		"refs/heads/HEAD": "git branch refuses to create", "refs/heads/-x": "git check-ref-format --branch", "refs/heads/-": "git check-ref-format --branch",
		"refs/tags/-x": "git tag refuses to create", "refs/tags/HEAD": "git tag, from git 2.48.0 on, refuses to create",
		"refs/heads/0123456789abcdef0123456789abcdef01234567": "as one GitHub may refuse a push of",
	} {
		cases = append(cases, struct {
			name, policy string
			owners       []byte
			claim, value string
			check, says  string
		}{"a branch or a tag refused, " + ref, ownRepository, ownOwner, "ref", ref, "named", says})
	}
	// branches and tags GitHub refuses a push of: a name of 40
	// characters of 0-9 and A-F, or one beginning refs/
	for _, ref := range []string{"refs/tags/0123456789ABCDEF0123456789ABCDEF01234567", "refs/heads/0123456789012345678901234567890123456789",
		"refs/heads/refs/x", "refs/tags/refs/heads/main"} {
		cases = append(cases, struct {
			name, policy string
			owners       []byte
			claim, value string
			check, says  string
		}{"a ref GitHub refuses, " + ref, ownRepository, ownOwner, "ref", ref, "named", "GitHub refuses"})
	}
	for _, c := range cases {
		// the grant GitHub's tokens are let in by, wherever the engine
		// numbers it
		grant := slices.IndexFunc(AnswerFor([]byte(c.policy), c.owners).Grants, func(g Grant) bool { return g.Issuer == string(narrowIssuer) }) + 1
		a, err := AnswerNarrowing([]byte(c.policy), c.owners, []Narrowing{{Grant: grant, Claim: c.claim, Value: c.value}})
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		f := narrowOf(t, a, grant, 1)
		switch {
		case f == nil:
			t.Errorf("%s: no narrowing is said", c.name)
		case f.Status != fixUnproven || f.Check != c.check || f.Edit != nil || f.ShutsOut != nil || f.After != nil:
			t.Errorf("%s: %s %s %q; want unproven by %s", c.name, f.Status, f.Check, f.Sentence, c.check)
		case !strings.Contains(f.Sentence, c.says) || !strings.Contains(f.Sentence, "the engine does not prove it"):
			t.Errorf("%s: %q does not say %q", c.name, f.Sentence, c.says)
		}
	}
}

// A narrowing names a population of the answer by its grant's number and
// its own, from 1, and is refused whole where it names none, or names one
// twice: no answer is given with a narrowing it did not ask for.
func TestANarrowingThatNamesNoPopulationIsRefused(t *testing.T) {
	// a Deny lets in no population, and a grant of an Allow lets in one a
	// term; a statement's conditions all hold at once, so a grant read
	// from one is one term
	deny := `{"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"}, "Action": "sts:AssumeRoleWithWebIdentity"}]}`
	for _, c := range []struct {
		name, policy string
		narrowings   []Narrowing
		says         string
	}{
		{"grant 0", ownRepository, []Narrowing{{Grant: 0, Claim: "environment", Value: "prod"}}, "grant 0"},
		{"past the last grant", ownRepository, []Narrowing{{Grant: 2, Claim: "environment", Value: "prod"}}, "grant 2"},
		{"past the grant's populations", ownRepository, []Narrowing{{Grant: 1, Population: 2, Claim: "environment", Value: "prod"}}, "population 2"},
		{"the grant alone where it lets in none", deny, []Narrowing{{Grant: 1, Claim: "environment", Value: "prod"}}, "lets in no population"},
		{"a population of a grant that lets in none", deny, []Narrowing{{Grant: 1, Population: 1, Claim: "environment", Value: "prod"}}, "no population 1"},
		{"one population twice", ownRepository, []Narrowing{{Grant: 1, Claim: "environment", Value: "prod"}, {Grant: 1, Population: 1, Claim: "ref", Value: "refs/heads/main"}}, "twice"},
		{"a document not read", "{", []Narrowing{{Grant: 1, Claim: "environment", Value: "prod"}}, "not read"},
	} {
		a, err := AnswerNarrowing([]byte(c.policy), ownOwner, c.narrowings)
		if err == nil || !strings.Contains(err.Error(), c.says) || !reflect.DeepEqual(a, Answer{}) {
			t.Errorf("%s: %v, %+v; want a refusal that says %q and no answer", c.name, err, a.Headline, c.says)
		}
	}
}

// Asked for no narrowing, the answer is the one AnswerFor gives, byte for
// byte, for every policy of the test corpus with and without its owners:
// no existing answer changes a byte unless the reader named something.
func TestNoNarrowingLeavesEveryAnswerAsItWas(t *testing.T) {
	var paths []string
	for _, pattern := range []string{"../../testdata/fixes/*/aws.json", "../../testdata/grants/*/aws.json", "../../testdata/policies/*.json", "../../testdata/rings/*/aws.json"} {
		found, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		paths = append(paths, found...)
	}
	if len(paths) < 50 {
		t.Fatalf("%d policies; the answers would be held over too few", len(paths))
	}
	for _, p := range paths {
		doc, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, owners := range [][]byte{nil, ownOwner, []byte("aws:444455556666\ngithub:acme")} {
			a, err := AnswerNarrowing(doc, owners, nil)
			if err != nil {
				t.Errorf("%s: %v", p, err)
				continue
			}
			if got, want := a.JSON(), AnswerFor(doc, owners).JSON(); string(got) != string(want) {
				t.Errorf("%s with owners %q: the answer asked with no narrowing is not AnswerFor's", p, owners)
			}
		}
	}
}

// --explain says the narrowing the reader asked for, with what it shuts
// out, the headline after it and the digest, for a population of their
// own; and still never the removal fix such a population carries.
func TestExplainWaysSaysTheNarrowingAskedFor(t *testing.T) {
	a, err := AnswerNarrowing([]byte(ownRepository), ownOwner, []Narrowing{{Grant: 1, Claim: "environment", Value: "prod"}})
	if err != nil {
		t.Fatal(err)
	}
	f := a.Grants[0].Populations[0].Way.Fix
	said := strings.Join(a.ExplainWays(""), "\n")
	for _, line := range []string{
		"    narrow  " + f.Narrow.Sentence,
		"            " + f.Narrow.ShutsOut.Sentence,
		"            after it: " + f.Narrow.After.Sentence,
		"            sha256 of the policy after it: " + f.Narrow.Edit.SHA256,
	} {
		if !strings.Contains(said, line+"\n") && !strings.HasSuffix(said, line) {
			t.Errorf("--explain does not say %q:\n%s", line, said)
		}
	}
	if strings.Contains(said, "    fix  ") {
		t.Errorf("--explain tells the reader to shut out their own:\n%s", said)
	}
}

// Over policies made of parts, a narrowing never widens: wherever one is
// proven, its addition is the only change to the bytes, and every token of
// a bounded universe that a grant of the narrowed policy lets in, a grant
// of the original of the same issuer and effect lets in; the narrowed
// grant lets in no token whose claim is not the value named. The
// narrowed policy read again opens on the headline the fix says. Each
// kind of addition a population of yours can take is proven at least
// once.
func TestANarrowingNeverWidens(t *testing.T) {
	// the universe holds tokens in GitHub's default subject form alone: sub
	// names the environment where the token carries one, and the ref, or a
	// pull request, only where it carries none
	repos := []string{"repo:acme/app", "repo:acme/web", "repo:evil/app"}
	envs := []string{"", "prod", "staging", "dev"}
	refs := []string{"", "refs/heads/main", "refs/heads/dev", "refs/tags/v1", "refs/pull/1/merge"}
	var universe []map[eval.ClaimKey]string
	for _, repo := range repos {
		for _, env := range envs {
			for _, ref := range refs {
				var tok map[eval.ClaimKey]string
				switch {
				case env != "":
					tok = ghToken("sub", repo+":environment:"+env, "environment", env)
				case ref == "":
					continue
				case strings.HasPrefix(ref, "refs/pull/"):
					tok = ghToken("sub", repo+":pull_request")
				default:
					tok = ghToken("sub", repo+":ref:"+ref)
				}
				if ref != "" {
					tok["ref"] = ref
				}
				universe = append(universe, tok)
			}
		}
	}
	// lets reports whether the grants of a reading let tok in: an Allow
	// may, and no exact Deny refuses it
	lets := func(x *reading, tok map[eval.ClaimKey]string) bool {
		in := false
		for _, gr := range x.grants {
			switch {
			case gr.Effect == trust.Deny && gr.Exact() && gr.Admits.Decide(tok) == eval.Inside:
				return false
			case gr.Effect == trust.Allow && gr.Admits.Decide(tok) != eval.Outside:
				in = true
			}
		}
		return in
	}
	proven := map[string]int{}
	narrows := func(t *rapid.T) {
		// a statement beside another of the issuer is narrowed only where
		// neither lets in a run the other shuts out, so a policy of one
		// statement is drawn half the time
		n := rapid.SampledFrom([]int{1, 1, 1, 2, 3, 3}).Draw(t, "statements")
		var statements []string
		for i := range n {
			var equals, like []string
			// aud is written in most statements, so that a StringEquals block
			// without the key narrowed on is drawn often
			if rapid.IntRange(0, 3).Draw(t, "aud") > 0 {
				equals = append(equals, `"`+githubHost+`:aud": "sts.amazonaws.com"`)
			}
			// sub in the forms a reader writes, a branch's and an
			// environment's exact among them, of one repository or another
			repo := rapid.SampledFrom([]string{"app", "web"}).Draw(t, "repository")
			sub := rapid.SampledFrom([]string{`"repo:acme/` + repo + `:*"`, `"repo:acme/*"`, `["repo:acme/app:*", "repo:acme/web:*"]`, `"repo:acme/` + repo + `:ref:refs/heads/main"`, `"repo:acme/` + repo + `:environment:prod"`, `"repo:acme/` + repo + `:environment:*"`}).Draw(t, "sub")
			like = append(like, `"`+githubHost+`:sub": `+sub)
			if env := rapid.SampledFrom([]string{"", `"prod"`, `["staging", "prod"]`, `["prod", "dev", "staging"]`, `["staging"]`}).Draw(t, "environment"); env != "" {
				equals = append(equals, `"`+githubHost+`:environment": `+env)
			}
			if rapid.Bool().Draw(t, "ref") {
				equals = append(equals, `"`+githubHost+`:ref": ["refs/heads/main", "refs/heads/dev"]`)
			}
			// a third of the statements write no StringEquals at all, so
			// that the form that adds the block is drawn as often as the
			// others; and sub is written in most, since a population is
			// yours only where it pins the owner
			var blocks []string
			if len(equals) > 0 && rapid.IntRange(0, 2).Draw(t, "equals written") > 0 {
				blocks = append(blocks, `"StringEquals": {`+strings.Join(equals, ", ")+`}`)
			}
			if rapid.IntRange(0, 3).Draw(t, "sub written") > 0 {
				blocks = append(blocks, `"StringLike": {`+strings.Join(like, ", ")+`}`)
			}
			effect := "Allow"
			if i > 0 && rapid.IntRange(0, 4).Draw(t, "deny") == 0 {
				effect = "Deny"
			}
			statement := `{"Effect": "` + effect + `", "Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/` + githubHost + `"}, "Action": "sts:AssumeRoleWithWebIdentity"`
			if len(blocks) > 0 {
				statement += `, "Condition": {` + strings.Join(blocks, ", ") + `}`
			}
			statements = append(statements, statement+"}")
		}
		policy := "{\n  \"Version\": \"2012-10-17\",\n  \"Statement\": [\n    " + strings.Join(statements, ",\n    ") + "\n  ]\n}"
		original, err := readPolicy([]byte(policy))
		if err != nil {
			t.Fatalf("%s: %v", policy, err)
		}
		plain := AnswerFor([]byte(policy), ownOwner)
		if len(plain.Grants) == 0 {
			return
		}
		g := rapid.IntRange(1, len(plain.Grants)).Draw(t, "grant")
		if len(plain.Grants[g-1].Populations) == 0 {
			return
		}
		p := rapid.IntRange(1, len(plain.Grants[g-1].Populations)).Draw(t, "population")
		claim := rapid.SampledFrom([]string{"environment", "ref"}).Draw(t, "claim")
		value := rapid.SampledFrom(map[string][]string{"environment": {"prod", "staging", "dev"}, "ref": {"refs/heads/main", "refs/tags/v1"}}[claim]).Draw(t, "value")
		a, err := AnswerNarrowing([]byte(policy), ownOwner, []Narrowing{{Grant: g, Population: p, Claim: claim, Value: value}})
		if err != nil {
			t.Fatalf("%s: %v", policy, err)
		}
		f := narrowOf(t, a, g, p)
		if f == nil {
			t.Fatalf("%s: grant %d population %d says no narrowing", policy, g, p)
		}
		if f.Status != fixProven {
			if f.Edit != nil || f.Check == "" {
				t.Fatalf("%s: an unproven narrowing %+v", policy, f)
			}
			return
		}
		proven[f.Edit.Adds.Form]++
		edited := narrowedBy(t, policy, f)
		if digest(edited) != f.Edit.SHA256 {
			t.Fatalf("%s: the digest is not the narrowed policy's", policy)
		}
		again, err := readPolicy(edited)
		if err != nil {
			t.Fatalf("%s narrowed is\n%s\nwhich does not read: %v", policy, edited, err)
		}
		if len(again.grants) != len(original.grants) {
			t.Fatalf("%s: %d grants, %d after", edited, len(original.grants), len(again.grants))
		}
		// the engine numbers grants by what they mean, so the narrowed one
		// is found by the statement and the principal it is read from
		k, found := original.readAgain(g-1, again)
		if !found {
			t.Fatalf("%s: grant %d is not read again once", edited, g)
		}
		for _, tok := range universe {
			for _, effect := range []trust.Effect{trust.Allow, trust.Deny} {
				was, now := false, false
				for _, gr := range original.grants {
					was = was || gr.Effect == effect && gr.Admits.Decide(tok) != eval.Outside
				}
				for _, gr := range again.grants {
					now = now || gr.Effect == effect && gr.Admits.Decide(tok) != eval.Outside
				}
				// an Allow lets no more in, and a Deny refuses no less
				if effect == trust.Allow && now && !was || effect == trust.Deny && was && !now {
					t.Fatalf("%s narrowed is\n%s\nand the %s grants' reach of %v went from %v to %v", policy, edited, effect, tok, was, now)
				}
			}
			if v, ok := tok[eval.ClaimKey(claim)]; (!ok || v != value) && again.grants[k].Admits.Decide(tok) != eval.Outside {
				t.Fatalf("%s narrowed is\n%s\nand grant %d still lets in %v", policy, edited, g, tok)
			}
			// a run the narrowed grant let in and shuts out is shut out of
			// the role, as what the fix shuts out says
			if original.grants[g-1].Admits.Decide(tok) == eval.Inside && again.grants[k].Admits.Decide(tok) == eval.Outside && lets(again, tok) {
				t.Fatalf("%s narrowed is\n%s\nand the role still lets in %v, which grant %d shuts out: %s", policy, edited, tok, g, f.ShutsOut.Sentence)
			}
		}
		// a run in GitHub's form gets in through the narrowed grant
		if !slices.ContainsFunc(universe, func(tok map[eval.ClaimKey]string) bool {
			return again.grants[k].Admits.Decide(tok) == eval.Inside
		}) {
			t.Fatalf("%s narrowed is\n%s\nand grant %d lets in no run GitHub writes a token for", policy, edited, g)
		}
		if f.After == nil || AnswerFor(edited, ownOwner).Headline == nil || f.After.Sentence != AnswerFor(edited, ownOwner).Headline.Sentence {
			t.Fatalf("%s narrowed: the fix says after it %+v and the policy read again opens on %+v", policy, f.After, AnswerFor(edited, ownOwner).Headline)
		}
	}
	// a population is yours only where a condition pins its owner, so the
	// statement writes a Condition already, and a Condition is never the
	// form proven here; aws.AddCondition's own tests hold that form
	forms := []string{"operator", "key", "list"}
	unproven := func() bool {
		return slices.ContainsFunc(forms, func(form string) bool { return proven[form] == 0 })
	}
	// what is drawn is chance, and the rarest form is proven by one draw in
	// seventeen, so the draws go on until each form was. Ten rounds without
	// one are not chance.
	for round := 0; round < 10 && (round == 0 || unproven()) && !t.Failed(); round++ {
		rapid.Check(t, narrows)
	}
	for _, form := range forms {
		if proven[form] == 0 {
			t.Errorf("no narrowing proven of the form %s; counts %v", form, proven)
		}
	}
}

// The witness of the named population: a token of its term with the
// claim named is let in after the narrowing.
func TestANarrowingKeepsTheNamedPopulationIn(t *testing.T) {
	policy := strings.Replace(ownRepository, `"repo:acme/app:*"`, `"repo:acme/app:environment:*"`, 1)
	a, err := AnswerNarrowing([]byte(policy), ownOwner, []Narrowing{{Grant: 1, Claim: "environment", Value: "prod"}})
	if err != nil {
		t.Fatal(err)
	}
	f := narrowOf(t, a, 1, 1)
	again, err := readPolicy(narrowedBy(t, policy, f))
	if err != nil {
		t.Fatal(err)
	}
	if again.grants[0].Admits.Decide(ghToken("sub", "repo:acme/app:environment:prod", "environment", "prod")) != eval.Inside {
		t.Errorf("the named population is not let in: %s", again.grants[0].Admits)
	}
	if fmt.Sprint(f.Edit.GrantNumbers) != "[1]" {
		t.Errorf("grants %v", f.Edit.GrantNumbers)
	}
}

// GitHub writes sub as repo:OWNER/REPO:environment:NAME for a job that
// uses an environment, and as repo:OWNER/REPO:ref:REF only for one that
// uses none, so a narrowing is proven only where a token in that default
// form gets in before and after it. A way in whose sub names a branch, or
// another environment, lets no run in once it requires an environment or
// another ref, and the narrowing is refused, not proven. A way in whose sub
// already names only runs the condition lets in has nothing to narrow: the
// condition shuts out no run GitHub writes a token for, and it is refused.
func TestANarrowingLetsInARunGitHubWrites(t *testing.T) {
	subOf := func(sub string) string {
		return strings.Replace(ownRepository, `"repo:acme/app:*"`, `"`+sub+`"`, 1)
	}
	for _, c := range []struct {
		name, sub    string
		claim, value string
		proven       bool
		says         string
	}{
		{"a branch's sub, then an environment", "repo:acme/app:ref:refs/heads/main", "environment", "prod", false, "never the one GitHub writes"},
		{"a branch's sub, then another branch", "repo:acme/app:ref:refs/heads/main", "ref", "refs/heads/dev", false, "never the one GitHub writes"},
		{"another environment's sub", "repo:acme/app:environment:staging", "environment", "prod", false, "never the one GitHub writes"},
		{"an environment's sub, then that environment", "repo:acme/app:environment:prod", "environment", "prod", false, "nothing to narrow"},
		{"a branch's sub, then that branch", "repo:acme/app:ref:refs/heads/main", "ref", "refs/heads/main", false, "nothing to narrow"},
		{"any environment's sub, then a branch", "repo:acme/app:environment:*", "ref", "refs/heads/main", true, ""},
		{"every repository of the owner, then an environment", "repo:acme/*", "environment", "prod", true, ""},
	} {
		policy := subOf(c.sub)
		a, err := AnswerNarrowing([]byte(policy), ownOwner, []Narrowing{{Grant: 1, Claim: c.claim, Value: c.value}})
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		f := narrowOf(t, a, 1, 1)
		switch {
		case c.proven && (f == nil || f.Status != fixProven):
			t.Errorf("%s: %+v; want it proven", c.name, f)
		case !c.proven && (f == nil || f.Status != fixUnproven || f.Check != checkNamed || f.Edit != nil || !strings.Contains(f.Sentence, c.says)):
			t.Errorf("%s: %+v; want it refused by named, saying %q", c.name, f, c.says)
		case c.says == "never the one GitHub writes" && !strings.Contains(f.Sentence, "let no one in"):
			t.Errorf("%s: %q does not say the condition would let no one in", c.name, f.Sentence)
		}
	}
}

// A run the narrowed grant shuts out is shut out of the role only where
// no other Allow of the policy lets it in: where one does, the narrowing
// is refused by the grants check, naming that grant, and not said to shut
// anything out. A grant whose sub names branches alone lets no run that
// uses an environment in, and its own narrowing is refused by named.
func TestANarrowingIsRefusedWhereAnotherGrantLetsTheRunIn(t *testing.T) {
	two := func(second string) string {
		return strings.Replace(ownRepository, "\n    }\n  ]", "\n    },\n    "+second+"\n  ]", 1)
	}
	statement := func(sub string) string {
		return `{"Effect": "Allow", "Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringLike": {"token.actions.githubusercontent.com:sub": "` + sub + `"}}}`
	}
	for _, c := range []struct {
		name, policy  string
		proven, named bool
	}{
		{"every repository of the owner beside", two(statement("repo:acme/*")), false, false},
		{"the same repository's branches beside", two(statement("repo:acme/app:ref:refs/heads/*")), false, true},
		{"another repository beside", two(statement("repo:acme/web:*")), true, false},
	} {
		byGrants := 0
		plain := AnswerFor([]byte(c.policy), ownOwner)
		if len(plain.Grants) != 2 {
			t.Fatalf("%s: %d grants", c.name, len(plain.Grants))
		}
		for g := range plain.Grants {
			for p := range plain.Grants[g].Populations {
				a, err := AnswerNarrowing([]byte(c.policy), ownOwner, []Narrowing{{Grant: g + 1, Population: p + 1, Claim: "environment", Value: "prod"}})
				if err != nil {
					t.Fatal(err)
				}
				f := narrowOf(t, a, g+1, p+1)
				if f == nil {
					t.Errorf("%s: grant %d says no narrowing", c.name, g+1)
					continue
				}
				other := "grant " + fmt.Sprint(2-g)
				switch {
				case c.proven && f.Status != fixProven:
					t.Errorf("%s: grant %d: %s %s %q; want it proven", c.name, g+1, f.Status, f.Check, f.Sentence)
				case c.proven:
				case c.named && f.Status == fixUnproven && f.Check == checkNamed:
				case f.Status != fixUnproven || f.Check != checkGrants || f.ShutsOut != nil || !strings.Contains(f.Sentence, other+" still lets in"):
					t.Errorf("%s: grant %d: %s %s %q; want it refused by grants, naming %s", c.name, g+1, f.Status, f.Check, f.Sentence, other)
				default:
					byGrants++
				}
			}
		}
		if !c.proven && byGrants == 0 {
			t.Errorf("%s: no narrowing is refused by grants", c.name)
		}
	}
}

// Where the reader names more than one narrowing, the lines say that each
// is proven alone, on the policy as it is now; with one, they do not.
func TestNarrowingLinesSayEachIsProvenAlone(t *testing.T) {
	const alone = "  each is proven alone, on the policy as it is now: make one, then ask again for the next."
	policy := strings.Replace(ownRepository, "\n    }\n  ]", "\n    },\n    "+`{"Effect": "Allow", "Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringLike": {"token.actions.githubusercontent.com:sub": "repo:acme/web:*"}}}`+"\n  ]", 1)
	both, err := AnswerNarrowing([]byte(policy), ownOwner, []Narrowing{{Grant: 1, Claim: "environment", Value: "prod"}, {Grant: 2, Claim: "environment", Value: "prod"}})
	if err != nil {
		t.Fatal(err)
	}
	if lines := both.NarrowingLines(); len(lines) < 2 || lines[1] != alone {
		t.Errorf("two narrowings say\n%s", strings.Join(lines, "\n"))
	}
	one, err := AnswerNarrowing([]byte(policy), ownOwner, []Narrowing{{Grant: 1, Claim: "environment", Value: "prod"}})
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(one.NarrowingLines(), alone) {
		t.Errorf("one narrowing says it is one of several:\n%s", strings.Join(one.NarrowingLines(), "\n"))
	}
}

// A condition's key is the key as the policy writes it after the edit: where a list
// is replaced, the file's own spelling of the key. A value a list writes
// twice is named once in what the narrowing shuts out.
func TestANarrowingOfAListKeepsItsSpellingAndNamesADroppedValueOnce(t *testing.T) {
	spelled := withEquals(`"Token.Actions.GitHubUserContent.com:Environment": ["staging", "prod"]`)
	a, err := AnswerNarrowing([]byte(spelled), ownOwner, []Narrowing{{Grant: 1, Claim: "environment", Value: "prod"}})
	if err != nil {
		t.Fatal(err)
	}
	f := narrowOf(t, a, 1, 1)
	if f == nil || f.Status != fixProven || f.Edit.Adds.Conditions[0].Key != "Token.Actions.GitHubUserContent.com:Environment" || !strings.Contains(f.Sentence, "Token.Actions.GitHubUserContent.com:Environment") {
		t.Errorf("narrowing a list under the file's own spelling: %+v", f)
	}
	twice := withEquals(`"token.actions.githubusercontent.com:environment": ["staging", "prod", "staging"]`)
	a, err = AnswerNarrowing([]byte(twice), ownOwner, []Narrowing{{Grant: 1, Claim: "environment", Value: "prod"}})
	if err != nil {
		t.Fatal(err)
	}
	f = narrowOf(t, a, 1, 1)
	if f == nil || f.Status != fixProven {
		t.Fatalf("narrowing a list that writes a value twice: %+v", f)
	}
	named := 0
	for _, s := range f.ShutsOut.Spans {
		if s.Text == "staging" && s.Mark == "code" {
			named++
		}
	}
	if named != 1 {
		t.Errorf("shuts out %q names staging %d times", f.ShutsOut.Sentence, named)
	}
}

// narrowingSamples are answers that say a narrowing, proven in each form a
// population of yours can take and refused, for the contract's tests.
func narrowingSamples(t *testing.T) [][]byte {
	t.Helper()
	var out [][]byte
	for _, c := range []struct {
		policy string
		n      Narrowing
	}{
		{ownRepository, Narrowing{Grant: 1, Claim: "environment", Value: "prod"}},
		{ownRepository, Narrowing{Grant: 1, Claim: "ref", Value: "refs/heads/main"}},
		{withEquals(`"token.actions.githubusercontent.com:environment": ["staging", "prod"]`), Narrowing{Grant: 1, Claim: "environment", Value: "prod"}},
		{strings.Replace(ownRepository, `"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"},`, "", 1), Narrowing{Grant: 1, Claim: "environment", Value: "prod"}},
		{ownRepository, Narrowing{Grant: 1, Claim: "workflow", Value: "deploy"}},
		{strings.Replace(ownRepository, `"repo:acme/app:*"`, `"repo:acme/*"`, 1), Narrowing{Grant: 1, Claim: "environment", Value: "prod", Repository: "acme/app"}},
	} {
		a, err := AnswerNarrowing([]byte(c.policy), ownOwner, []Narrowing{c.n})
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, a.JSON())
	}
	return out
}

// The answer's JSON writes a narrowing on the fix of the population it
// names, as narrow: its status, its check where it is refused, its words,
// and, where it is proven, the edit, whose adds says the conditions it
// writes, as one list of key and value in the order the edit writes them,
// and where they go, beside what it shuts out and the headline after it.
// The adds writes no key or value of its own. The fix it had as a removal
// is written as it was.
func TestANarrowingIsWrittenInTheAnswersJSON(t *testing.T) {
	type condition struct{ Key, Value string }
	type adds struct {
		Conditions           []condition
		Operator, Form, Text string
		Offset, Length, Line int
	}
	type narrow struct {
		Status, Check, Sentence string
		Spans                   []Span
		Edit                    *struct {
			Removes      string
			GrantNumbers []int
			SHA256       string
			Adds         *adds
		}
		ShutsOut, After *struct{ Sentence string }
	}
	type answer struct {
		Grants []struct {
			Populations []struct {
				Way struct {
					Fix struct {
						Status string
						Check  string
						Narrow *narrow
					}
				}
			}
		}
	}
	// the members adds writes, by name
	type members struct {
		Grants []struct {
			Populations []struct {
				Way struct {
					Fix struct {
						Narrow struct {
							Edit struct {
								Adds map[string]json.RawMessage
							}
						}
					}
				}
			}
		}
	}
	for _, c := range []struct {
		name       string
		n          Narrowing
		status     string
		check      string
		withAdding bool
	}{
		{"proven", Narrowing{Grant: 1, Claim: "environment", Value: "prod"}, fixProven, "", true},
		{"refused", Narrowing{Grant: 1, Claim: "workflow", Value: "deploy"}, fixUnproven, checkClaim, false},
	} {
		a, err := AnswerNarrowing([]byte(ownRepository), ownOwner, []Narrowing{c.n})
		if err != nil {
			t.Fatal(err)
		}
		// each answer decoded afresh: a member one does not write must not
		// keep what the one before wrote
		var decoded answer
		if err := json.Unmarshal(a.JSON(), &decoded); err != nil {
			t.Fatal(err)
		}
		fix := decoded.Grants[0].Populations[0].Way.Fix
		said := a.Grants[0].Populations[0].Way.Fix
		got := fix.Narrow
		switch {
		case fix.Status != said.Status || fix.Check != said.Check:
			t.Errorf("%s: the removal fix is written as %s %s, and is %s %s", c.name, fix.Status, fix.Check, said.Status, said.Check)
		case got == nil:
			t.Errorf("%s: the JSON writes no narrow:\n%s", c.name, a.JSON())
		case got.Status != c.status || got.Check != c.check || got.Sentence != said.Narrow.Sentence || len(got.Spans) != len(said.Narrow.Spans):
			t.Errorf("%s: narrow is written as %+v", c.name, *got)
		case !c.withAdding && (got.Edit != nil || got.ShutsOut != nil || got.After != nil):
			t.Errorf("%s: a refused narrowing writes an edit or what follows it: %+v", c.name, *got)
		case c.withAdding && (got.Edit == nil || got.Edit.Adds == nil || got.ShutsOut == nil || got.After == nil):
			t.Errorf("%s: a proven narrowing writes no edit, adds or what follows it: %+v", c.name, *got)
		case c.withAdding:
			want := said.Narrow.Edit.Adds
			written := adds{[]condition{{githubHost + ":environment", "prod"}}, want.Operator, want.Form, want.Text, want.Offset, want.Length, want.Line}
			if !reflect.DeepEqual(*got.Edit.Adds, written) ||
				got.Edit.Removes != "" || got.Edit.SHA256 != said.Narrow.Edit.SHA256 || !slices.Equal(got.Edit.GrantNumbers, []int{1}) {
				t.Errorf("%s: the edit is written as %+v, adds %+v; want adds %+v", c.name, *got.Edit, *got.Edit.Adds, written)
			}
			var named members
			if err := json.Unmarshal(a.JSON(), &named); err != nil {
				t.Fatal(err)
			}
			members := slices.Sorted(maps.Keys(named.Grants[0].Populations[0].Way.Fix.Narrow.Edit.Adds))
			if !slices.Equal(members, []string{"conditions", "form", "length", "line", "offset", "operator", "text"}) {
				t.Errorf("%s: adds writes the members %v", c.name, members)
			}
		}
	}
}

// A way in that lets in any repository of the owner is narrowed by naming
// the repository beside an environment or a ref: the engine adds both
// conditions to the same StringEquals block as one edit, which adds names
// in conditions, the claim's first and the repository's after it, in the
// order the edit writes them; and proves it as
// it proves one, a run of that repository in GitHub's form let in before
// and after, and a run of another repository shut out. AWS documents
// repository for GitHub's tokens. A repository is named only beside an
// environment or a ref, in the form <owner>/<repository>, and only one
// whose runs the grant lets in now.
func TestANarrowingOfAnyRepositoryNamesTheRepository(t *testing.T) {
	anyRepository := strings.Replace(ownRepository, `"repo:acme/app:*"`, `"repo:acme/*"`, 1)
	a, err := AnswerNarrowing([]byte(anyRepository), ownOwner, []Narrowing{{Grant: 1, Claim: "environment", Value: "prod", Repository: "acme/app"}})
	if err != nil {
		t.Fatal(err)
	}
	f := narrowOf(t, a, 1, 1)
	if f == nil || f.Status != fixProven {
		t.Fatalf("narrowing: %+v", f)
	}
	adds := f.Edit.Adds
	if adds.Form != "key" || !reflect.DeepEqual(adds.Conditions, []AddedCondition{{Key: githubHost + ":environment", Value: "prod"}, {Key: githubHost + ":repository", Value: "acme/app"}}) {
		t.Errorf("adds %+v", *adds)
	}
	again, err := readPolicy(narrowedBy(t, anyRepository, f))
	if err != nil || len(again.grants) != 1 {
		t.Fatalf("%v %+v", err, again.grants)
	}
	for _, c := range []struct {
		name string
		tok  map[eval.ClaimKey]string
		in   bool
	}{
		{"a run of acme/app that uses prod", ghToken("sub", "repo:acme/app:environment:prod", "environment", "prod", "repository", "acme/app"), true},
		{"a run of acme/web that uses prod", ghToken("sub", "repo:acme/web:environment:prod", "environment", "prod", "repository", "acme/web"), false},
		{"a run of acme/app that uses staging", ghToken("sub", "repo:acme/app:environment:staging", "environment", "staging", "repository", "acme/app"), false},
	} {
		if got := again.grants[0].Admits.Decide(c.tok) == eval.Inside; got != c.in {
			t.Errorf("%s: admitted %v after the narrowing", c.name, got)
		}
	}
	for _, said := range []string{"acme/app", "prod", "is not a review", "--token"} {
		if !strings.Contains(f.Sentence, said) {
			t.Errorf("the narrowing says %q, without %q", f.Sentence, said)
		}
	}
	if f.ShutsOut == nil || !strings.Contains(f.ShutsOut.Sentence, "another repository") {
		t.Errorf("shuts out: %+v", f.ShutsOut)
	}
	if !strings.Contains(string(a.JSON()), `"conditions":[{"key":"token.actions.githubusercontent.com:environment","value":"prod"},{"key":"token.actions.githubusercontent.com:repository","value":"acme/app"}]`) {
		t.Errorf("the answer's JSON does not write both conditions: %s", a.JSON())
	}
	byRef, err := AnswerNarrowing([]byte(anyRepository), ownOwner, []Narrowing{{Grant: 1, Claim: "ref", Value: "refs/heads/main", Repository: "acme/app"}})
	if err != nil {
		t.Fatal(err)
	}
	if f := narrowOf(t, byRef, 1, 1); f == nil || f.Status != fixProven || !strings.Contains(f.Sentence, "acme/app") {
		t.Errorf("by ref: %+v", f)
	}
	for _, c := range []struct {
		name, policy, claim, value, repository string
		check, says                            string
	}{
		{"a repository the grant does not let in", strings.Replace(ownRepository, `"repo:acme/app:*"`, `"repo:acme/web:*"`, 1), "environment", "prod", "acme/app", "named", "no run of the repository"},
		{"another owner's repository", anyRepository, "environment", "prod", "evil/app", "named", "no run of the repository"},
		{"an owner alone", anyRepository, "environment", "prod", "acme", "named", "<owner>/<repository>"},
		{"a repository holding a wildcard", anyRepository, "environment", "prod", "acme/*", "named", "<owner>/<repository>"},
		{"a repository that ends with a space", anyRepository, "environment", "prod", "acme/app ", "named", "white space"},
		{"a repository alone", anyRepository, "repository", "acme/app", "", "claim", "beside"},
	} {
		a, err := AnswerNarrowing([]byte(c.policy), ownOwner, []Narrowing{{Grant: 1, Claim: c.claim, Value: c.value, Repository: c.repository}})
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		f := narrowOf(t, a, 1, 1)
		if f == nil || f.Status != fixUnproven || f.Check != c.check || f.Edit != nil || !strings.Contains(f.Sentence, c.says) {
			t.Errorf("%s: %+v; want it refused by %s, saying %q", c.name, f, c.check, c.says)
		}
	}
}

// Two keys never combine by accident: a narrowing that names a repository
// the way in's sub does not let in is refused, and so is one whose
// StringEquals block names repository already, with a list that holds the
// repository named, where the edit would change two places. Where both
// hold, the block is refused first, since no edit is written to prove the
// runs on, and that one reason is enough to refuse it; naming the
// repository the sub lets in, once the block is fixed, is asked again.
// None of them writes an edit.
func TestTwoKeysOfANarrowingNeverCombineByAccident(t *testing.T) {
	listed := `"token.actions.githubusercontent.com:repository": ["acme/app", "acme/web"]`
	block := `the StringEquals block names "token.actions.githubusercontent.com:repository" already`
	for _, c := range []struct {
		name, policy, repository string
		check, says              string
	}{
		{"a repository the sub does not let in", ownRepository, "acme/web", checkNamed, "lets in no run of the repository acme/web"},
		{"a block that names repository with a list holding it", withEquals(listed), "acme/app", checkSpan, block},
		{"a block that names repository with a list holding it, on any repository", strings.Replace(withEquals(listed), `"repo:acme/app:*"`, `"repo:acme/*"`, 1), "acme/app", checkSpan, block},
		{"both", withEquals(listed), "acme/web", checkSpan, block},
	} {
		a, err := AnswerNarrowing([]byte(c.policy), ownOwner, []Narrowing{{Grant: 1, Claim: "environment", Value: "prod", Repository: c.repository}})
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		f := narrowOf(t, a, 1, 1)
		if f == nil || f.Status != fixUnproven || f.Check != c.check || f.Edit != nil || f.ShutsOut != nil || f.After != nil || !strings.Contains(f.Sentence, c.says) {
			t.Errorf("%s: %+v; want it refused by %s, with no edit, saying %q", c.name, f, c.check, c.says)
		}
	}
}

// ghStatement is a statement of GitHub's issuer, of the effect given, with
// the condition blocks given.
func ghStatement(effect, condition string) string {
	return `{"Effect": "` + effect + `", "Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {` + condition + `}}`
}

// ghPolicy is a trust policy of the statements given.
func ghPolicy(statements ...string) string {
	return `{"Version": "2012-10-17", "Statement": [` + strings.Join(statements, ", ") + `]}`
}

// ghKey is GitHub's condition key for claim, quoted.
func ghKey(claim string) string { return `"` + githubHost + `:` + claim + `"` }

// letsIn reports whether a policy lets tok in: an Allow of it may, of any
// principal, one of "*" or NotPrincipal included, and no exact Deny
// refuses it, as cloudarq admits says.
func letsIn(t fatalT, policy []byte, tok map[eval.ClaimKey]string) bool {
	t.Helper()
	x, err := readPolicy(policy)
	if err != nil {
		t.Fatalf("the policy is not read: %v", err)
	}
	in := false
	for _, gr := range x.grants {
		switch {
		case gr.Effect == trust.Deny && gr.Exact() && gr.Admits.Decide(tok) == eval.Inside:
			return false
		case gr.Effect == trust.Allow && gr.Admits.Decide(tok) != eval.Outside:
			in = true
		}
	}
	return in
}

// getsIn reports whether a policy is proven to let tok in: an exact Allow
// of it admits it, and no Deny that may apply to the issuer's tokens
// refuses it or may: a Deny not read whole, of the issuer or of a
// principal that may cover it, may refuse every token, as cloudarq admits
// says ("may refuse it").
func getsIn(t fatalT, policy []byte, tok map[eval.ClaimKey]string) bool {
	t.Helper()
	x, err := readPolicy(policy)
	if err != nil {
		t.Fatalf("the policy is not read: %v", err)
	}
	in := false
	for _, gr := range x.grants {
		mayApply := gr.Issuer == "https://"+githubHost || gr.Issuer == ""
		switch {
		case gr.Effect == trust.Deny && mayApply && (!gr.Exact() || gr.Admits.Decide(tok) != eval.Outside):
			return false
		case gr.Effect == trust.Allow && gr.Exact() && gr.Admits.Decide(tok) == eval.Inside:
			in = true
		}
	}
	return in
}

// What a narrowing says is shut out, or that it lets a run in, or that
// nothing would, holds of the token named: where another grant still lets
// in a run the narrowing shuts out of its own, where a Deny refuses every
// run it lets in, and where only a sample of runs says there is none, the
// narrowing is not proven.
func TestANarrowingSaysOnlyWhatItProves(t *testing.T) {
	aud := ghKey("aud") + `: "sts.amazonaws.com"`
	own := ghStatement("Allow", `"StringEquals": {`+aud+`}, "StringLike": {`+ghKey("sub")+`: "repo:acme/app:*"}`)
	second := func(sub string) string {
		return ghStatement("Allow", `"StringLike": {`+ghKey("sub")+`: "`+sub+`"}`)
	}
	release := ghToken("sub", "repo:acme/app:ref:refs/heads/release", "ref", "refs/heads/release", "repository", "acme/app")
	ids := ghStatement("Allow", `"StringEquals": {`+aud+`}, "StringLike": {`+ghKey("sub")+`: "repo:acme@1/app@2:*"}`)
	idsAndName := ghStatement("Allow", `"StringEquals": {`+aud+`, `+ghKey("repository")+`: "acme/app"}, "StringLike": {`+ghKey("sub")+`: "repo:acme@1/app@2:*"}`)
	prod := Narrowing{Grant: 1, Claim: "environment", Value: "prod"}
	main := Narrowing{Grant: 1, Claim: "ref", Value: "refs/heads/main"}
	for _, c := range []struct {
		name, policy, owner string
		n                   Narrowing
		tok                 map[eval.ClaimKey]string
		// want is "shut" where tok is shut out of grant 1 and another grant
		// lets it in, "in" where the narrowing is true and tok gets in with
		// it, "denied" where a Deny refuses every run it lets in, and
		// otherwise words the engine does not prove, which tok belies
		want string
	}{
		{"1a another grant's pattern holds the branch", ghPolicy(own, second("repo:acme/app:*release*")), "github:acme", prod, release, "shut"},
		{"1b another grant's owner is a wildcard", ghPolicy(own, second("repo:*/app:ref:refs/heads/release")), "github:acme", prod, release, "shut"},
		{"1c another grant's subject is a wildcard before the ref", ghPolicy(own, second("*:ref:refs/heads/release")), "github:acme", prod, release, "shut"},
		{"2 a subject of ids beside a grant on the repository's names", ghPolicy(ids, ghStatement("Allow", `"StringEquals": {`+ghKey("repository")+`: "acme/app"}`)), "github:acme@1",
			prod, ghToken("sub", "repo:acme@1/app@2:ref:refs/heads/main", "ref", "refs/heads/main", "repository", "acme/app"), "shut"},
		{"2 a subject of ids with the repository's names is narrowed", ghPolicy(idsAndName), "github:acme@1",
			prod, ghToken("sub", "repo:acme@1/app@2:environment:prod", "environment", "prod", "ref", "refs/heads/main", "repository", "acme/app"), "in"},
		{"3 an exact Deny on the environment named", ghPolicy(own, ghStatement("Deny", `"StringEquals": {`+ghKey("environment")+`: "prod"}`)), "github:acme",
			prod, ghToken("sub", "repo:acme/app:environment:prod", "environment", "prod", "ref", "refs/heads/main", "repository", "acme/app"), "denied"},
		{"4 a subject only a sample says shuts out nothing", ghPolicy(ghStatement("Allow", `"StringEquals": {`+aud+`}, "StringLike": {`+ghKey("sub")+`: "repo:acme/app:*od"}`)), "github:acme",
			prod, ghToken("sub", "repo:acme/app:environment:food", "environment", "food", "ref", "refs/heads/main", "repository", "acme/app"), "nothing to narrow"},
		{"4 a repository only a sample says no run of gets in", ghPolicy(ghStatement("Allow", `"StringEquals": {`+aud+`}, "StringLike": {`+ghKey("sub")+`: "repo:acme/*:environment:*-prod", `+ghKey("environment")+`: "eu*"}`)), "github:acme",
			Narrowing{Grant: 1, Claim: "ref", Value: "refs/heads/main", Repository: "acme/web"}, ghToken("sub", "repo:acme/web:environment:eu-prod", "environment", "eu-prod", "ref", "refs/heads/main", "repository", "acme/web"), "would let no one in"},
		{"4 a subject only a sample says GitHub never writes", ghPolicy(ghStatement("Allow", `"StringEquals": {`+aud+`}, "StringLike": {`+ghKey("sub")+`: "repo:acme/*:ref:refs/heads/main", `+ghKey("repository")+`: "*-svc"}`)), "github:acme",
			main, ghToken("sub", "repo:acme/a-svc:ref:refs/heads/main", "ref", "refs/heads/main", "repository", "acme/a-svc"), "never the one GitHub writes"},
	} {
		t.Run(c.name, func(t *testing.T) {
			a, err := AnswerNarrowing([]byte(c.policy), []byte(c.owner), []Narrowing{c.n})
			if err != nil {
				t.Fatal(err)
			}
			f := narrowOf(t, a, 1, 1)
			if f == nil {
				t.Fatal("no narrowing is said")
			}
			switch c.want {
			case "shut":
				if f.Status == fixProven && letsIn(t, narrowedBy(t, c.policy, f), c.tok) {
					t.Fatalf("the narrowing is proven, saying %q, yet the policy it leaves lets in %v", f.ShutsOut.Sentence, c.tok)
				}
				if f.Status != fixUnproven || f.Check != checkGrants || !strings.Contains(f.Sentence, "grant 2") {
					t.Fatalf("%s %s %q; want it refused by grants, naming grant 2", f.Status, f.Check, f.Sentence)
				}
			case "in":
				if f.Status != fixProven {
					t.Fatalf("%s %s %q; want it proven", f.Status, f.Check, f.Sentence)
				}
				if !getsIn(t, narrowedBy(t, c.policy, f), c.tok) {
					t.Fatalf("the policy the narrowing leaves is not proven to let in %v", c.tok)
				}
			case "denied":
				if letsIn(t, []byte(c.policy), c.tok) {
					t.Fatalf("the Deny does not refuse %v", c.tok)
				}
				if f.Status == fixProven {
					t.Fatalf("the narrowing is proven, %q, though a Deny refuses every run it lets in", f.Sentence)
				}
			default:
				if !letsIn(t, []byte(c.policy), c.tok) {
					t.Fatalf("the policy does not let in %v", c.tok)
				}
				if f.Status == fixProven || strings.Contains(f.Sentence, c.want) || f.Check != checkNamed || !strings.Contains(f.Sentence, "prove") {
					t.Fatalf("%s %s %q; want it refused by named, saying the engine does not prove it, and never %q, which %v belies", f.Status, f.Check, f.Sentence, c.want, c.tok)
				}
			}
		})
	}
}

// A Deny that may apply to the issuer's tokens and is not read whole may
// refuse every run, as cloudarq admits --token says of it ("may refuse
// it"), so no narrowing past it is proven: one the parser could not read,
// and so does not apply, of the issuer, and one whose principal may cover
// the issuer, each refuses the run named by the narrowing.
func TestANarrowingIsRefusedWhereADenyIsNotReadWhole(t *testing.T) {
	own := ghStatement("Allow", `"StringEquals": {`+ghKey("aud")+`: "sts.amazonaws.com"}, "StringLike": {`+ghKey("sub")+`: "repo:acme/app:*"}`)
	envProd := `"StringEquals": {` + ghKey("environment") + `: "prod"}`
	until := `"DateLessThan": {"aws:CurrentTime": "2099-01-01T00:00:00Z"}`
	deny := func(principal, action, condition string) string {
		return `{"Effect": "Deny", ` + principal + `, ` + action + `, "Condition": {` + condition + `}}`
	}
	federated := `"Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"}`
	web := `"Action": "sts:AssumeRoleWithWebIdentity"`
	prod := Narrowing{Claim: "environment", Value: "prod"}
	main := Narrowing{Claim: "ref", Value: "refs/heads/main"}
	for _, c := range []struct {
		name, deny string
		n          Narrowing
	}{
		{"a Deny on the environment until a time", ghStatement("Deny", envProd+`, `+until), prod},
		{"a Deny on the ref until a time", ghStatement("Deny", `"StringEquals": {`+ghKey("ref")+`: "refs/heads/main"}, `+until), main},
		{"a Deny written with NotAction", deny(federated, `"NotAction": "sts:AssumeRole"`, envProd), prod},
		{"a Deny that ignores case", deny(federated, web, `"StringEqualsIgnoreCase": {`+ghKey("environment")+`: "PROD"}`), prod},
		{"a Deny of every principal", deny(`"Principal": "*"`, web, envProd), prod},
		{"a Deny of every federated principal", deny(`"Principal": {"Federated": "*"}`, web, envProd), prod},
		{"a Deny written with NotPrincipal", deny(`"NotPrincipal": {"AWS": "arn:aws:iam::111122223333:root"}`, web, envProd), prod},
	} {
		t.Run(c.name, func(t *testing.T) {
			policy := ghPolicy(own, c.deny)
			plain := AnswerFor([]byte(policy), []byte("github:acme"))
			allow := 0
			var denies []int
			for _, g := range plain.Grants {
				switch {
				case g.Effect == string(trust.Allow) && g.Issuer == "https://"+githubHost && len(g.Populations) == 1:
					allow = g.Number
				case g.Effect == string(trust.Deny) && !g.Exact && (g.Issuer == "https://"+githubHost || g.Issuer == ""):
					denies = append(denies, g.Number)
				}
			}
			if allow == 0 || len(denies) != 1 {
				t.Fatalf("the answer has no one Allow of GitHub's and one Deny not read whole that may apply: %+v", plain.Grants)
			}
			n := c.n
			n.Grant = allow
			a, err := AnswerNarrowing([]byte(policy), []byte("github:acme"), []Narrowing{n})
			if err != nil {
				t.Fatal(err)
			}
			f := narrowOf(t, a, allow, 1)
			if f == nil {
				t.Fatal("no narrowing is said")
			}
			name := "grant " + fmt.Sprint(denies[0])
			if f.Status == fixProven || f.Check != checkGrants || !strings.Contains(f.Sentence, name) || !strings.Contains(f.Sentence, "not read whole") {
				t.Fatalf("%s %s %q; want it refused by grants, saying %s, a Deny, is not read whole", f.Status, f.Check, f.Sentence, name)
			}
		})
	}
}

// narrowSeeds is how many policies TestANarrowingProvenHoldsOfEveryRunGitHubWrites draws.
var narrowSeeds = flag.Int("narrow.seeds", 2000, "policies the narrowing property draws")

// Every narrowing said proven, of a policy of several grants of GitHub's
// issuer, Allow and Deny, with a wildcard in each part of sub, and some
// whose principal may cover the issuer, "*", Federated "*", AWS "*" or
// NotPrincipal, or of an Allow of pull requests beside a Deny of one pull
// request's ref, or of every ref, holds of
// every run in GitHub's default form drawn: no run it says is shut out of
// the grant gets into the policy it leaves, and some run GitHub writes, on
// a ref it writes and with an id on both parts of sub or on neither, of
// the owner declared, is proven to get in with it, one no Deny refuses or
// may refuse.
func TestANarrowingProvenHoldsOfEveryRunGitHubWrites(t *testing.T) {
	owners := []string{"acme", "acme@1", "ac", "evil", "x"}
	// app@7 is the repository app spelled with an id no grant names, which
	// a Deny of app@2 does not refuse; web@3 is web in the id form, a run of
	// which a Deny of the repository acme/app does not refuse
	repos := []string{"app", "app@2", "app@7", "a", "web", "web@3", "x"}
	envs := []string{"prod", "prodx", "prx", "staging", "food", "pr", "x"}
	// refs/pull/2/merge is a pull request's ref no grant names, which a
	// Deny of refs/pull/1/merge, or of refs/pull/1/*, does not refuse; and
	// refs/tags/x a tag no grant names, which a Deny of refs/tags/v* does
	// not refuse, so a run on it may be the one that gets in
	refs := []string{"refs/heads/main", "refs/heads/release", "refs/heads/x", "refs/tags/v1", "refs/tags/x", "refs/pull/1/merge", "refs/pull/2/merge"}
	universe := defaultFormRuns(owners, repos, envs, refs)
	narrowings := []Narrowing{{Claim: "environment", Value: "prod"}, {Claim: "ref", Value: "refs/heads/main"}, {Claim: "environment", Value: "prod", Repository: "acme/app"}}
	proven, said, shortcut := 0, 0, 0
	for seed := range uint64(*narrowSeeds) {
		rnd := rand.New(rand.NewPCG(seed, 0x6e6172726f77))
		pick := func(from ...string) string { return from[rnd.IntN(len(from))] }
		var statements []string
		// a policy of nested prefixes is two Allows and a Deny of the
		// issuer, each read whole, whose subjects name a prefix and one
		// under it, environment:prx* under environment:pr* and
		// ref:refs/heads/x* under ref:refs/heads/*, of acme/app
		nested := rnd.IntN(4) == 0
		// a policy of pull requests is an Allow of acme/app's runs, an
		// Allow of its pull requests and a Deny, of the same provider, of
		// one pull request's ref, of those under one, or of every ref under
		// refs/: whether a ref is a pull request's decides the form of sub
		// GitHub writes
		pulls := !nested && rnd.IntN(4) == 0
		// draw picks which more a statement's subject or conditions hold;
		// of nested prefixes or pull requests, none
		draw := func() int {
			if nested || pulls {
				return -1
			}
			return rnd.IntN(8)
		}
		count := 1 + rnd.IntN(3)
		if nested || pulls {
			count = 3
		}
		for s := range count {
			var equals, like []string
			if rnd.IntN(4) > 0 {
				equals = append(equals, ghKey("aud")+`: "sts.amazonaws.com"`)
			}
			one := func() string {
				switch {
				case nested:
					return "repo:acme/app:" + pick("*", "environment:pr*", "environment:prx*", "ref:refs/heads/*", "ref:refs/heads/x*")
				case pulls && s == 1:
					return "repo:acme/app:pull_request"
				case pulls:
					return "repo:acme/app:*"
				}
				return "repo:" + pick("acme", "acme@1", "*", "ac*", "evil") + "/" + pick("app", "app@2", "*", "a*", "web") + ":" +
					pick("*", "environment:prod", "environment:pr*", "environment:prx*", "environment:*od", "ref:refs/heads/main", "ref:refs/heads/*", "ref:refs/heads/x*", "ref:*release*", "pull_request", "*release*")
			}
			subs := []string{one()}
			switch draw() {
			case 0:
				subs = []string{pick("*:ref:refs/heads/release", "repo:acme/*", "repo:acme@1/*")}
			case 1:
				subs = nil
			case 2, 3:
				// a list of two or three: what the grant lets in is a union
				// of patterns, which met with itself is written apart
				for range 1 + rnd.IntN(2) {
					subs = append(subs, one())
				}
			}
			if len(subs) > 0 {
				like = append(like, ghKey("sub")+`: `+jsonList(subs...))
			}
			switch draw() {
			case 0:
				equals = append(equals, ghKey("environment")+`: "prod"`)
			case 1:
				like = append(like, ghKey("environment")+`: "pr*"`)
			case 2:
				equals = append(equals, ghKey("repository")+`: "acme/app"`)
			case 3:
				equals = append(equals, ghKey("ref")+`: "refs/heads/main"`)
			case 4:
				like = append(like, ghKey("environment")+`: `+pick(`["pr*", "staging"]`, `["pr*", "*od", "x"]`))
			case 5:
				like = append(like, ghKey("ref")+`: `+pick(`["refs/heads/*", "refs/tags/v*"]`, `["refs/heads/main", "*release*", "refs/tags/*"]`))
			}
			if pulls && s == 2 {
				switch rnd.IntN(3) {
				case 0:
					equals = append(equals, ghKey("ref")+`: "refs/pull/1/merge"`)
				case 1:
					like = append(like, ghKey("ref")+`: "refs/pull/1/*"`)
				default:
					// every ref GitHub writes, so the runs that get past it
					// are on none, or on one GitHub never writes
					like = append(like, ghKey("ref")+`: "refs/*"`)
				}
			}
			if len(equals)+len(like) == 0 {
				equals = append(equals, ghKey("aud")+`: "sts.amazonaws.com"`)
			}
			var blocks []string
			if len(equals) > 0 {
				blocks = append(blocks, `"StringEquals": {`+strings.Join(equals, ", ")+`}`)
			}
			if len(like) > 0 {
				blocks = append(blocks, `"StringLike": {`+strings.Join(like, ", ")+`}`)
			}
			effect := "Allow"
			if !nested && !pulls && s > 0 && rnd.IntN(4) == 0 || (nested || pulls) && s == 2 {
				effect = "Deny"
				// a Deny the parser does not read whole, and so does not
				// apply, may still refuse every run
				if !nested && !pulls && rnd.IntN(3) == 0 {
					blocks = append(blocks, `"DateLessThan": {"aws:CurrentTime": "2099-01-01T00:00:00Z"}`)
				}
			}
			statement := ghStatement(effect, strings.Join(blocks, ", "))
			// a statement whose principal may cover the issuer: an Allow
			// of it may let in a run the narrowing shuts out
			if !nested && !pulls && s > 0 && rnd.IntN(5) == 0 {
				statement = mayCover(pick(`"Principal": "*"`, `"Principal": {"Federated": "*"}`, `"Principal": {"AWS": "*"}`, `"NotPrincipal": {"AWS": "arn:aws:iam::111122223333:root"}`), effect, strings.Join(blocks, ", "))
			}
			statements = append(statements, statement)
		}
		policy := ghPolicy(statements...)
		owner := []byte(pick("github:acme", "github:acme@1"))
		original, err := readPolicy([]byte(policy))
		if err != nil {
			continue
		}
		plain := AnswerFor([]byte(policy), owner)
		for g := range plain.Grants {
			for p := range plain.Grants[g].Populations {
				for _, n := range narrowings {
					n.Grant, n.Population = g+1, p+1
					a, err := AnswerNarrowing([]byte(policy), owner, []Narrowing{n})
					if err != nil {
						t.Fatalf("seed %d: %s: %v", seed, policy, err)
					}
					f := narrowOf(t, a, g+1, p+1)
					if f == nil {
						continue
					}
					said++
					if f.Status != fixProven {
						continue
					}
					proven++
					edited := narrowedBy(t, policy, f)
					kept := func(tok map[eval.ClaimKey]string) bool {
						return tok[eval.ClaimKey(n.Claim)] == n.Value && (n.Repository == "" || tok[repositoryClaim] == n.Repository)
					}
					in := false
					for _, tok := range universe {
						before := original.grants[g].Admits.Decide(tok) == eval.Inside
						switch {
						case before && !kept(tok) && letsIn(t, edited, tok):
							t.Fatalf("seed %d: %s narrowed by %+v: it says %q, yet the policy it leaves lets in %v", seed, policy, n, f.ShutsOut.Sentence, tok)
						case before && kept(tok) && isGitHubsRef(tok["ref"]) && isGitHubsSub(tok["sub"]) && isOwnersSub(tok["sub"], string(owner), policy) && getsIn(t, edited, tok):
							in = true
						}
					}
					if !in {
						t.Fatalf("seed %d: %s narrowed by %+v, of statement %d, is proven, yet no run drawn gets in with it", seed, policy, n, original.statements[g]+1)
					}
					if !withinAlone(t, original, g, edited) {
						shortcut++
					}
				}
			}
		}
	}
	t.Logf("%d seeds: %d narrowings said, %d proven, %d of them proven within the grant only by reading a set written alike as within itself", *narrowSeeds, said, proven, shortcut)
	if *narrowSeeds >= 2000 && shortcut == 0 {
		t.Errorf("of %d seeds, no narrowing is proven within the grant only by reading a set written alike as within itself (narrowedWithin), so the property does not reach it", *narrowSeeds)
	}
}

// withinAlone reports whether each term of grant g of original, read
// again from edited, is within a term of the grant as it was, as within
// proves it, meeting each set with the old one and never reading a set
// written alike as within itself.
func withinAlone(t fatalT, original *reading, g int, edited []byte) bool {
	t.Helper()
	again, err := readPolicy(edited)
	if err != nil {
		t.Fatalf("%s does not read: %v", edited, err)
	}
	k, found := original.readAgain(g, again)
	if !found {
		t.Fatalf("%s: grant %d is not read again once", edited, g+1)
	}
	for _, nt := range again.grants[k].Admits.Terms() {
		if !slices.ContainsFunc(original.grants[g].Admits.Terms(), func(old eval.Term) bool { return within(nt, old) }) {
			return false
		}
	}
	return true
}

// defaultFormRuns are the runs in GitHub's default form of each owner and
// repository given, as written, with an id or not: sub names the
// environment where the run carries one, and the ref, or a pull request,
// only where it carries none; the repository claim is the names, without
// ids, the sub writes.
func defaultFormRuns(owners, repos, envs, refs []string) []map[eval.ClaimKey]string {
	names := func(part string) string { name, _, _ := strings.Cut(part, "@"); return name }
	var universe []map[eval.ClaimKey]string
	for _, o := range owners {
		for _, r := range repos {
			repo := "repo:" + o + "/" + r
			repository := names(o) + "/" + names(r)
			for _, env := range envs {
				for _, ref := range append([]string{""}, refs...) {
					tok := ghToken("sub", repo+":environment:"+env, "environment", env, "repository", repository)
					if ref != "" {
						tok["ref"] = ref
					}
					universe = append(universe, tok)
				}
			}
			for _, ref := range refs {
				sub := repo + ":ref:" + ref
				if strings.HasPrefix(ref, "refs/pull/") {
					sub = repo + ":pull_request"
				}
				universe = append(universe, ghToken("sub", sub, "ref", ref, "repository", repository))
			}
		}
	}
	return universe
}

// jsonList is the values as a condition writes them: one quoted, or a
// list of them.
func jsonList(values ...string) string {
	if len(values) == 1 {
		return `"` + values[0] + `"`
	}
	return `["` + strings.Join(values, `", "`) + `"]`
}

// An Allow whose principal may cover GitHub's issuer, "*", Federated "*",
// AWS "*" or NotPrincipal, lets in the tokens its condition admits, as
// admits says of it ("anyone · unknown"), so a narrowing of GitHub's own
// grant does not shut out of the role a run that Allow may still let in:
// it is refused by grants, naming that Allow, and never proven.
func TestANarrowingCountsAnAllowThatMayCoverTheIssuer(t *testing.T) {
	own := ghStatement("Allow", `"StringEquals": {`+ghKey("aud")+`: "sts.amazonaws.com"}, "StringLike": {`+ghKey("sub")+`: "repo:acme/app:*"}`)
	staging := ghToken("sub", "repo:acme/app:environment:staging", "environment", "staging", "ref", "refs/heads/main", "repository", "acme/app")
	for _, c := range []struct{ name, principal string }{
		{"every principal", `"Principal": "*"`},
		{"every federated principal", `"Principal": {"Federated": "*"}`},
		{"every AWS principal", `"Principal": {"AWS": "*"}`},
		{"NotPrincipal", `"NotPrincipal": {"AWS": "arn:aws:iam::111122223333:root"}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			policy := ghPolicy(own, mayCover(c.principal, "Allow", `"StringLike": {`+ghKey("sub")+`: "repo:acme/app:*"}`))
			plain := AnswerFor([]byte(policy), []byte("github:acme"))
			grant, issuerless := 0, 0
			for _, g := range plain.Grants {
				switch {
				case g.Effect == string(trust.Allow) && g.Issuer == "https://"+githubHost:
					grant = g.Number
				case g.Effect == string(trust.Allow) && g.Issuer == "":
					issuerless = g.Number
				}
			}
			if grant == 0 || issuerless == 0 {
				t.Fatalf("the answer has no Allow of GitHub's and one that names no issuer: %+v", plain.Grants)
			}
			a, err := AnswerNarrowing([]byte(policy), []byte("github:acme"), []Narrowing{{Grant: grant, Claim: "environment", Value: "prod"}})
			if err != nil {
				t.Fatal(err)
			}
			f := narrowOf(t, a, grant, 1)
			if f == nil {
				t.Fatal("no narrowing is said")
			}
			if f.Status == fixProven {
				t.Fatalf("the narrowing of grant %d is proven, saying %q, yet grant %d may still let in %v (letsIn: %v)", grant, f.ShutsOut.Sentence, issuerless, staging, letsIn(t, narrowedBy(t, policy, f), staging))
			}
			name := "grant " + fmt.Sprint(issuerless)
			if f.Check != checkGrants || !strings.Contains(f.Sentence, name) {
				t.Fatalf("%s %s %q; want it refused by grants, naming %s", f.Status, f.Check, f.Sentence, name)
			}
		})
	}
}

// An Allow whose principal names a provider otherwise than by a plain host
// and path may be of GitHub's provider or of another, as no page of AWS says which, so a narrowing of
// GitHub's own grant is not proven to shut out of the role a run that Allow
// may still let in. It is refused by grants, saying so of that Allow, and
// not that it still lets the run in. An Allow of another provider, named
// plainly, keeps the narrowing proven.
func TestANarrowingCountsAnAllowOfAProviderNotNamedPlainly(t *testing.T) {
	own := ghStatement("Allow", `"StringEquals": {`+ghKey("aud")+`: "sts.amazonaws.com"}, "StringLike": {`+ghKey("sub")+`: "repo:acme/app:*"}`)
	for _, c := range []struct {
		provider string
		proven   bool
	}{
		{githubHost + ".", false}, {githubHost + ":443", false}, {githubHost + "%2E", false}, {"%74" + githubHost[1:], false},
		{githubHost + "?q", false}, {githubHost + "#f", false}, {"me@" + githubHost, false}, {githubHost + "\u00a0", false}, {"%2574" + githubHost[1:], false},
		{githubHost + "./a", false}, {"idp.example.com.", false}, {"gitlab.com", true}, {"idp.example.com", true},
	} {
		principal := `"Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/` + c.provider + `"}`
		for name, condition := range map[string]string{"under no condition": ``, "under its own key": `"StringLike": {"` + c.provider + `:sub": "repo:acme/app:*"}`} {
			policy := ghPolicy(own, mayCover(principal, "Allow", condition))
			grant, other := grantFrom(t, policy, 1), onlyGrantFrom(t, policy, 2)
			a, err := AnswerNarrowing([]byte(policy), ownOwner, []Narrowing{{Grant: grant, Claim: "environment", Value: "prod"}})
			if err != nil {
				t.Fatal(err)
			}
			f := narrowOf(t, a, grant, 1)
			if f == nil {
				t.Fatalf("%s, %s: no narrowing is said", c.provider, name)
			}
			if c.proven {
				if f.Status != fixProven {
					t.Errorf("%s, %s: %s %s %q; want it proven", c.provider, name, f.Status, f.Check, f.Sentence)
				}
				continue
			}
			want := fmt.Sprintf("the engine does not prove that grant %d does not still let in runs", other)
			if f.Status == fixProven || f.Check != checkGrants || !strings.Contains(f.Sentence, want) {
				t.Errorf("%s, %s: %s %s %q; want it refused by grants, holding %q", c.provider, name, f.Status, f.Check, f.Sentence, want)
			}
		}
	}
}

// onlyGrantFrom is the number of the one grant the answer reads from
// statement s of policy, counted from 1, whatever its issuer.
func onlyGrantFrom(t testing.TB, policy string, s int) int {
	t.Helper()
	number := 0
	for _, g := range AnswerFor([]byte(policy), ownOwner).Grants {
		if g.Statement == s-1 {
			if number != 0 {
				t.Fatalf("statement %d is read as more than one grant", s)
			}
			number = g.Number
		}
	}
	if number == 0 {
		t.Fatalf("no grant is read from statement %d", s)
	}
	return number
}

// mayCover is a statement of the effect given whose principal, as given,
// may cover GitHub's issuer, with the condition blocks given.
func mayCover(principal, effect, condition string) string {
	return `{"Effect": "` + effect + `", ` + principal + `, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {` + condition + `}}`
}

// documentedClaims are claims of GitHub's tokens whose keys AWS documents,
// which the engine reads whole as literals.
var documentedClaims = []string{"actor", "workflow", "job_workflow_ref", "repository_id", "actor_id"}

// ownWithClaims is a policy of one statement, the usual own one, whose
// StringEquals block also names, for each count of counts, a documented
// claim with that many literal values. The runs a narrowing of it on
// environment tries are 162 times the product of each count plus one:
// two audiences, three owners, three repositories, and nine runs of each
// in GitHub's default form, times a fresh value beside each claim's.
func ownWithClaims(counts ...int) string {
	keys := []string{ghKey("aud") + `: "sts.amazonaws.com"`}
	for c, count := range counts {
		var vs []string
		for v := range count {
			// an id claim's values are decimal numbers, as GitHub
			// writes an id
			value := fmt.Sprintf(`"v%d"`, v)
			if strings.HasSuffix(documentedClaims[c], "_id") {
				value = fmt.Sprintf(`"%d"`, v+1)
			}
			vs = append(vs, value)
		}
		keys = append(keys, ghKey(documentedClaims[c])+`: [`+strings.Join(vs, ", ")+`]`)
	}
	return ghPolicy(ghStatement("Allow", `"StringEquals": {`+strings.Join(keys, ", ")+`}, "StringLike": {`+ghKey("sub")+`: "repo:acme/app:*"}`))
}

// manyOwners is a policy whose one statement lets in 41 repositories, each
// of its own owner, acme's first, and the owners declaring each.
func manyOwners() (policy, owners string) {
	var subs, declared []string
	for k := range 41 {
		owner := fmt.Sprintf("org%d", k)
		if k == 0 {
			owner = "acme"
		}
		declared = append(declared, "github:"+owner)
		subs = append(subs, fmt.Sprintf(`"repo:%s/svc%d:*"`, owner, k))
	}
	return ghPolicy(ghStatement("Allow", `"StringEquals": {`+ghKey("aud")+`: "sts.amazonaws.com"}, "StringLike": {`+ghKey("sub")+`: [`+strings.Join(subs, ", ")+`]}`)), strings.Join(declared, "\n")
}

// heapObjects is the runtime's metric of the bytes the heap's live and
// not yet swept objects hold.
const heapObjects = "/memory/classes/heap/objects:bytes"

// measured is measuredOf grant 1.
func measured(t *testing.T, policy, owners string) (time.Duration, uint64, *Fix) {
	t.Helper()
	return measuredOf(t, policy, owners, 1)
}

// measuredOf is how long a narrowing of environment prod of the population
// of the grant numbered placed as yours takes, the most heap it holds
// beyond what was held before it, sampled each millisecond, and the
// narrowing. One that gives no answer within ten seconds fails the test
// at once, left running.
func measuredOf(t *testing.T, policy, owners string, grant int) (time.Duration, uint64, *Fix) {
	t.Helper()
	plain := AnswerFor([]byte(policy), []byte(owners))
	pop := 0
	for j, p := range plain.Grants[grant-1].Populations {
		if p.Place == "yours" {
			pop = j + 1
		}
	}
	if pop == 0 {
		t.Fatalf("no population of grant %d is placed as yours: %+v", grant, plain.Grants[grant-1].Populations)
	}
	runtime.GC()
	sample := []metrics.Sample{{Name: heapObjects}}
	metrics.Read(sample)
	base := sample[0].Value.Uint64()
	var peak atomic.Uint64
	done, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		s := []metrics.Sample{{Name: heapObjects}}
		for {
			metrics.Read(s)
			if v := s[0].Value.Uint64(); v > base && v-base > peak.Load() {
				peak.Store(v - base)
			}
			select {
			case <-done:
				return
			case <-time.After(time.Millisecond):
			}
		}
	}()
	start := time.Now()
	type answered struct {
		a   Answer
		err error
	}
	answer := make(chan answered, 1)
	go func() {
		a, err := AnswerNarrowing([]byte(policy), []byte(owners), []Narrowing{{Grant: grant, Population: pop, Claim: "environment", Value: "prod"}})
		answer <- answered{a, err}
	}()
	var got answered
	select {
	case got = <-answer:
	case <-time.After(10 * time.Second):
		close(done)
		<-stopped
		t.Fatalf("no answer within 10 s, holding %d MB by then", peak.Load()>>20)
	}
	took := time.Since(start)
	close(done)
	<-stopped
	if got.err != nil {
		t.Fatal(got.err)
	}
	return took, peak.Load(), narrowOf(t, got.a, grant, pop)
}

// tooMany is what a narrowing whose runs are past the cap says.
const tooMany = "the engine would have to try more than 101,250 runs in GitHub's default form to prove it, which is past what it tries, so it does not prove the edit."

// The runs a narrowing tries are the product of the values of each slot,
// so ordinary policies make many: the engine counts them before it makes
// one, and past its cap of 101,250 says it would have to try too many to
// prove the edit, never that the edit does not hold. Each policy answers
// within half a second, holding under 100 MB: five claims of five values,
// five of eight, and 41 repositories of 41 owners, each past the cap; one
// whose runs are exactly the cap, 162 times 5 to the fourth, is tried and
// proven; and one just past it, 162 times 313 times 2, is refused.
func TestANarrowingTriesNoMoreThanItsCap(t *testing.T) {
	const bound, held = 500 * time.Millisecond, 100 << 20
	many, declared := manyOwners()
	for _, c := range []struct {
		name, policy, owners string
		tried                bool
	}{
		{"five claims of five values", ownWithClaims(5, 5, 5, 5, 5), "github:acme", false},
		{"five claims of eight values", ownWithClaims(8, 8, 8, 8, 8), "github:acme", false},
		{"41 repositories of 41 owners", many, declared, false},
		{"runs exactly at the cap", ownWithClaims(4, 4, 4, 4), "github:acme", true},
		{"runs just past the cap", ownWithClaims(312, 1), "github:acme", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			took, peak, f := measured(t, c.policy, c.owners)
			if f == nil {
				t.Fatal("no narrowing is said")
			}
			if took > bound || peak > held {
				t.Errorf("it took %v and held %d MB; want under %v and %d MB", took, peak>>20, bound, held>>20)
			}
			switch {
			case c.tried && (f.Status != fixProven || strings.Contains(f.Sentence, "past what it tries")):
				t.Errorf("%s %s %q; want the runs tried, and the narrowing proven", f.Status, f.Check, f.Sentence)
			case !c.tried && (f.Status == fixProven || f.Check != checkNamed || !strings.HasSuffix(f.Sentence, tooMany)):
				t.Errorf("%s %s %q; want it refused by named, ending %q", f.Status, f.Check, f.Sentence, tooMany)
			}
		})
	}
}

// BenchmarkANarrowingAtTheCap is a narrowing whose runs are exactly the
// cap, each tried: what tryCap is measured by.
func BenchmarkANarrowingAtTheCap(b *testing.B) {
	policy := []byte(ownWithClaims(4, 4, 4, 4))
	n := []Narrowing{{Grant: 1, Claim: "environment", Value: "prod"}}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := AnswerNarrowing(policy, ownOwner, n); err != nil {
			b.Fatal(err)
		}
	}
}

// A grant whose sub is a list of patterns lets in a union of them, which
// met with itself is written apart, so within does not prove the narrowed
// grant's terms within the grant's: narrowedWithin reads a set written
// alike in both as within itself. The narrowing is proven, and of every
// run in GitHub's default form drawn, none it shuts out gets into the
// policy it leaves, and a run of the environment gets in.
func TestANarrowingOfAListOfPatternsIsProvenWithinTheGrant(t *testing.T) {
	policy := ghPolicy(ghStatement("Allow", `"StringEquals": {`+ghKey("aud")+`: "sts.amazonaws.com"}, "StringLike": {`+ghKey("sub")+`: ["repo:acme/app:*", "repo:acme/web:*"]}`))
	original, err := readPolicy([]byte(policy))
	if err != nil {
		t.Fatal(err)
	}
	a, err := AnswerNarrowing([]byte(policy), ownOwner, []Narrowing{{Grant: 1, Claim: "environment", Value: "prod"}})
	if err != nil {
		t.Fatal(err)
	}
	f := narrowOf(t, a, 1, 1)
	if f == nil || f.Status != fixProven {
		t.Fatalf("the narrowing is not proven: %+v", f)
	}
	edited := narrowedBy(t, policy, f)
	if withinAlone(t, original, 0, edited) {
		t.Fatalf("within alone proves %s within the grant, so this does not pin narrowedWithin", edited)
	}
	in := false
	for _, tok := range defaultFormRuns([]string{"acme", "evil"}, []string{"app", "web", "x"}, []string{"prod", "staging", "x"}, []string{"refs/heads/main", "refs/tags/v1", "refs/pull/1/merge"}) {
		before := original.grants[0].Admits.Decide(tok) == eval.Inside
		switch {
		case before && tok["environment"] != "prod" && letsIn(t, edited, tok):
			t.Fatalf("it says %q, yet the policy it leaves lets in %v", f.ShutsOut.Sentence, tok)
		case before && tok["environment"] == "prod" && getsIn(t, edited, tok):
			in = true
		}
	}
	if !in {
		t.Fatalf("no run of the environment prod gets into %s", edited)
	}
}

// globLists is a policy of two statements of GitHub's issuer, each whose
// sub is a list of patterns, repo:acme/s0:* on, n of them in the first
// and the first m in the second, with the condition blocks more beside
// it.
func globLists(n, m int, more string) string {
	like := func(n int) string {
		var subs []string
		for k := range n {
			subs = append(subs, fmt.Sprintf("repo:acme/s%d:*", k))
		}
		return `"StringLike": {` + ghKey("sub") + `: ` + jsonList(subs...) + `}`
	}
	return ghPolicy(ghStatement("Allow", like(n)), ghStatement("Allow", like(m)+", "+more))
}

// grantFrom is the number the answer gives the grant of GitHub's issuer read
// from statement s, counted from 1.
func grantFrom(t testing.TB, policy string, s int) int {
	t.Helper()
	r, err := readPolicy([]byte(policy))
	if err != nil {
		t.Fatal(err)
	}
	for q := range r.grants {
		if r.statements[q] == s-1 && r.grants[q].Issuer == "https://"+githubHost {
			return q + 1
		}
	}
	t.Fatalf("no grant of GitHub's issuer is read from statement %d", s)
	return 0
}

// pastDeciding is how a narrowing whose meets are past the engine's cap
// ends why it is not proven.
const pastDeciding = "which is past what it decides, so it does not prove the edit."

// What proves that another grant does not let in a run the narrowing
// shuts out meets the grants' sets, and a meet of two lists of patterns
// takes a pair of each member of one and each of the other, and makes as
// many members, each met again with the narrowed grant's: the engine
// counts the pairs before it meets one, and past its cap of 300 says it
// would have to compare too many, never that the edit does not hold. Each
// policy answers within half a second, holding under 100 MB: lists of 41
// and 41 patterns, 20 and 20, and 20 and 16 beside a grant not read whole
// are past the cap; 20 and 15, the cap, and 15 and 15 and 3 and 3 are met,
// and refused for the grant not read whole as before; and 41 and 41
// beside a grant read whole need not be met at all, since the runs tried
// decide it.
func TestANarrowingMeetsNoMoreThanItsCap(t *testing.T) {
	const bound, held = 500 * time.Millisecond, 100 << 20
	mfa := `"Bool": {"aws:MultiFactorAuthPresent": "true"}`
	for _, c := range []struct {
		name, policy string
		past, proven bool
	}{
		{"41 and 41 patterns beside a grant not read whole", globLists(41, 41, mfa), true, false},
		{"20 and 20 patterns beside a grant not read whole", globLists(20, 20, mfa), true, false},
		{"20 and 16 patterns beside a grant not read whole", globLists(20, 16, mfa), true, false},
		{"20 and 15 patterns beside a grant not read whole", globLists(20, 15, mfa), false, false},
		{"15 and 15 patterns beside a grant not read whole", globLists(15, 15, mfa), false, false},
		{"3 and 3 patterns beside a grant not read whole", globLists(3, 3, mfa), false, false},
		{"41 and 41 patterns beside a grant read whole", globLists(41, 41, `"StringEquals": {`+ghKey("environment")+`: "prod"}`), false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			grant := grantFrom(t, c.policy, 1)
			took, peak, f := measuredOf(t, c.policy, "github:acme", grant)
			if f == nil {
				t.Fatal("no narrowing is said")
			}
			if took > bound || peak > held {
				t.Errorf("it took %v and held %d MB; want under %v and %d MB", took, peak>>20, bound, held>>20)
			}
			switch {
			case c.past && (f.Status == fixProven || f.Check != checkGrants || !strings.HasSuffix(f.Sentence, pastDeciding)):
				t.Errorf("%s %s %q; want it refused by grants, ending %q", f.Status, f.Check, f.Sentence, pastDeciding)
			case c.proven && f.Status != fixProven:
				t.Errorf("%s %s %q; want it proven", f.Status, f.Check, f.Sentence)
			case !c.past && !c.proven && (f.Status == fixProven || f.Check != checkGrants || strings.HasSuffix(f.Sentence, pastDeciding)):
				t.Errorf("%s %s %q; want the grants met, and the narrowing refused by grants", f.Status, f.Check, f.Sentence)
			}
		})
	}
}

// BenchmarkANarrowingMeetingAtTheCap is a narrowing whose one meet takes
// exactly the cap, lists of 20 and 15 patterns: what meetCap is measured
// by.
func BenchmarkANarrowingMeetingAtTheCap(b *testing.B) {
	policy := globLists(20, 15, `"Bool": {"aws:MultiFactorAuthPresent": "true"}`)
	n := []Narrowing{{Grant: grantFrom(b, policy, 1), Claim: "environment", Value: "prod"}}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := AnswerNarrowing([]byte(policy), ownOwner, n); err != nil {
			b.Fatal(err)
		}
	}
}

// repositoryList is a policy whose first statement is the usual own one,
// and whose second lets in n repositories, each written owner/b, the
// owners a@9 on, or a9 on where ids is false.
func repositoryList(n int, ids bool) string {
	var vs []string
	for k := range n {
		owner := fmt.Sprintf("a%d", k+9)
		if ids {
			owner = fmt.Sprintf("a@%d", k+9)
		}
		vs = append(vs, owner+"/b")
	}
	return ghPolicy(
		ghStatement("Allow", `"StringEquals": {`+ghKey("aud")+`: "sts.amazonaws.com"}, "StringLike": {`+ghKey("sub")+`: "repo:acme/app:*"}`),
		ghStatement("Allow", `"StringEquals": {`+ghKey("repository")+`: `+jsonList(vs...)+`}`))
}

// The values a narrowing tries for each slot are kept as a set, so a
// policy naming hundreds of literals, each owner spelled with an id or
// not, is read in time near linear in them: each answers within half a
// second, holding under 100 MB.
func TestANarrowingReadsManyLiteralsAtOnce(t *testing.T) {
	const bound, held = 500 * time.Millisecond, 100 << 20
	for _, c := range []struct {
		name string
		ids  bool
	}{{"760 owners spelled with an id", true}, {"760 owners spelled without one", false}} {
		t.Run(c.name, func(t *testing.T) {
			policy := repositoryList(760, c.ids)
			took, peak, f := measuredOf(t, policy, "github:acme", grantFrom(t, policy, 1))
			if f == nil {
				t.Fatal("no narrowing is said")
			}
			if took > bound || peak > held {
				t.Errorf("it took %v and held %d MB; want under %v and %d MB", took, peak>>20, bound, held>>20)
			}
		})
	}
}

// denyOfProvider is a policy of an Allow of acme/app, one of acme/app in
// the environment staging, and a Deny of staging whose principal is the
// one given.
func denyOfProvider(principal string) string {
	return ghPolicy(
		ghStatement("Allow", `"StringEquals": {`+ghKey("aud")+`: "sts.amazonaws.com"}, "StringLike": {`+ghKey("sub")+`: "repo:acme/app:*"}`),
		ghStatement("Allow", `"StringEquals": {`+ghKey("aud")+`: "sts.amazonaws.com", `+ghKey("environment")+`: "staging"}, "StringLike": {`+ghKey("sub")+`: "repo:acme/app:*"}`),
		mayCover(`"Principal": {"Federated": "`+principal+`"}`, "Deny", `"StringEquals": {`+ghKey("environment")+`: "staging"}`))
}

// A Deny is credited with refusing a run only where its principal is
// written as the narrowed grant's: IAM compares a principal as written, so
// a Deny of another account's provider, of any account's or of the bare
// host, each of which the parser reads onto GitHub's issuer, is not
// applied, and may refuse every run. A narrowing that would rest on it is
// refused by grants, saying the Deny is not read whole; the same
// provider's is proven, shutting out staging.
func TestANarrowingCountsADenyOnlyOfTheSameProvider(t *testing.T) {
	staging := ghToken("sub", "repo:acme/app:environment:staging", "environment", "staging", "ref", "refs/heads/main", "repository", "acme/app")
	for _, c := range []struct {
		name, principal string
		proven          bool
	}{
		{"another account's provider", "arn:aws:iam::999999999999:oidc-provider/" + githubHost, false},
		{"any account's provider", "arn:aws:iam::*:oidc-provider/" + githubHost, false},
		{"the bare host", githubHost, false},
		{"the provider with a dot at the end of its host", "arn:aws:iam::111122223333:oidc-provider/" + githubHost + ".", false},
		{"the provider with a port", "arn:aws:iam::111122223333:oidc-provider/" + githubHost + ":443", false},
		{"the provider with a letter escaped", "arn:aws:iam::111122223333:oidc-provider/%74" + githubHost[1:], false},
		{"the provider with a letter escaped twice", "arn:aws:iam::111122223333:oidc-provider/%2574" + githubHost[1:], false},
		{"the provider with a query", "arn:aws:iam::111122223333:oidc-provider/" + githubHost + "?q", false},
		{"the provider with a fragment", "arn:aws:iam::111122223333:oidc-provider/" + githubHost + "#f", false},
		{"the provider with a user's name", "arn:aws:iam::111122223333:oidc-provider/me@" + githubHost, false},
		{"the provider with a no-break space", "arn:aws:iam::111122223333:oidc-provider/" + githubHost + "\u00a0", false},
		{"another host with a dot at its end", "arn:aws:iam::111122223333:oidc-provider/idp.example.com.", false},
		{"the same provider", "arn:aws:iam::111122223333:oidc-provider/" + githubHost, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			policy := denyOfProvider(c.principal)
			grant, deny := grantFrom(t, policy, 1), onlyGrantFrom(t, policy, 3)
			a, err := AnswerNarrowing([]byte(policy), ownOwner, []Narrowing{{Grant: grant, Claim: "environment", Value: "prod"}})
			if err != nil {
				t.Fatal(err)
			}
			f := narrowOf(t, a, grant, 1)
			if f == nil {
				t.Fatal("no narrowing is said")
			}
			if c.proven {
				if f.Status != fixProven {
					t.Fatalf("%s %s %q; want it proven", f.Status, f.Check, f.Sentence)
				}
				if letsIn(t, narrowedBy(t, policy, f), staging) {
					t.Fatalf("it says %q, yet the policy it leaves lets in %v", f.ShutsOut.Sentence, staging)
				}
				return
			}
			want := fmt.Sprintf("grant %d, a Deny that may apply to the tokens grant %d lets in, is not read whole, so it may refuse every run, and the engine does not prove that any run gets in with the condition.", deny, grant)
			if f.Status == fixProven || f.Check != checkGrants || !strings.HasSuffix(f.Sentence, want) {
				t.Fatalf("%s %s %q; want it refused by grants, ending %q", f.Status, f.Check, f.Sentence, want)
			}
		})
	}
}

// A Deny whose principal is the bare host, or this account's provider with
// its host written in another case, may or may not be applied by AWS to a
// token that comes through the narrowed grant's provider, so it is not
// applied, and may refuse every run, the runs the other grant lets in
// among them. The narrowing that would rest on one, or on both, says the
// Denies are not read whole and that no run is proven to get in, never
// that the narrowing does not shut the runs out.
func TestANarrowingRestingOnADenyOfAnotherProviderSaysOnlyThatItIsNotProven(t *testing.T) {
	bare := mayCover(`"Principal": {"Federated": "`+githubHost+`"}`, "Deny", `"StringEquals": {`+ghKey("environment")+`: "staging"}`)
	cased := mayCover(`"Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/`+strings.ToUpper(githubHost)+`"}`, "Deny", `"StringEquals": {`+ghKey("environment")+`: "staging"}`)
	allows := []string{
		ghStatement("Allow", `"StringEquals": {`+ghKey("aud")+`: "sts.amazonaws.com"}, "StringLike": {`+ghKey("sub")+`: "repo:acme/app:*"}`),
		ghStatement("Allow", `"StringEquals": {`+ghKey("aud")+`: "sts.amazonaws.com", `+ghKey("environment")+`: "staging"}, "StringLike": {`+ghKey("sub")+`: "repo:acme/app:*"}`),
	}
	for _, c := range []struct {
		name   string
		denies []string
	}{
		{"the bare host", []string{bare}},
		{"this account's provider in another case", []string{cased}},
		{"both", []string{bare, cased}},
	} {
		t.Run(c.name, func(t *testing.T) {
			policy := ghPolicy(append(slices.Clone(allows), c.denies...)...)
			grant := grantFrom(t, policy, 1)
			a, err := AnswerNarrowing([]byte(policy), ownOwner, []Narrowing{{Grant: grant, Claim: "environment", Value: "prod"}})
			if err != nil {
				t.Fatal(err)
			}
			f := narrowOf(t, a, grant, 1)
			if f == nil {
				t.Fatal("no narrowing is said")
			}
			each := "it"
			if len(c.denies) > 1 {
				each = "each"
			}
			want := "not read whole, so " + each + " may refuse every run, and the engine does not prove that any run gets in with the condition."
			if f.Status == fixProven || f.Check != checkGrants || !strings.HasSuffix(f.Sentence, want) || strings.Contains(f.Sentence, "does not shut them out") {
				t.Fatalf("%s %s %q; want it refused by grants, ending %q", f.Status, f.Check, f.Sentence, want)
			}
		})
	}
}

// nestedPrefixes is a policy whose first Allow lets in the runs of
// acme/app under prefix, whose second lets in those sub names, and whose
// Deny, of the same provider, refuses only the runs under the longer
// prefix longer.
func nestedPrefixes(sub, prefix, longer string) string {
	return ghPolicy(
		ghStatement("Allow", `"StringEquals": {`+ghKey("aud")+`: "sts.amazonaws.com"}, "StringLike": {`+ghKey("sub")+`: "repo:acme/app:`+prefix+`*"}`),
		ghStatement("Allow", `"StringEquals": {`+ghKey("aud")+`: "sts.amazonaws.com"}, "StringLike": {`+ghKey("sub")+`: "`+sub+`"}`),
		ghStatement("Deny", `"StringEquals": {`+ghKey("aud")+`: "sts.amazonaws.com"}, "StringLike": {`+ghKey("sub")+`: "repo:acme/app:`+longer+`*"}`))
}

// Where a prefix a grant names lies under a shorter one, the runs tried
// hold a value after the shorter that does not begin with the longer: a
// run on refs/heads/feature, or one that uses the environment pra, which
// the Deny of refs/heads/x or of prx does not refuse, is let in by the
// other grant, so narrowing the first is refused by grants, never proven.
func TestANarrowingTriesAValueUnderTheShorterOfTwoPrefixes(t *testing.T) {
	for _, c := range []struct {
		name, policy string
		n            Narrowing
		run          map[eval.ClaimKey]string
	}{
		{"refs", nestedPrefixes("repo:acme/app:*", "ref:refs/heads/", "ref:refs/heads/x"), Narrowing{Claim: "ref", Value: "refs/heads/main"},
			ghToken("sub", "repo:acme/app:ref:refs/heads/feature", "repository", "acme/app", "ref", "refs/heads/feature")},
		{"environments", nestedPrefixes("repo:acme/app:environment:pr*", "environment:pr", "environment:prx"), Narrowing{Claim: "environment", Value: "prod"},
			ghToken("sub", "repo:acme/app:environment:pra", "repository", "acme/app", "environment", "pra", "ref", "refs/heads/main")},
	} {
		t.Run(c.name, func(t *testing.T) {
			grant, other := grantFrom(t, c.policy, 1), grantFrom(t, c.policy, 2)
			c.n.Grant = grant
			a, err := AnswerNarrowing([]byte(c.policy), ownOwner, []Narrowing{c.n})
			if err != nil {
				t.Fatal(err)
			}
			f := narrowOf(t, a, grant, 1)
			if f == nil {
				t.Fatal("no narrowing is said")
			}
			if f.Status == fixProven {
				t.Fatalf("it is proven, saying %q, yet the policy it leaves lets in %v: %t", f.ShutsOut.Sentence, c.run, letsIn(t, narrowedBy(t, c.policy, f), c.run))
			}
			if f.Check != checkGrants || !strings.Contains(f.Sentence, fmt.Sprintf("grant %d still lets", other)) {
				t.Fatalf("%s %s %q; want it refused by grants, naming grant %d", f.Status, f.Check, f.Sentence, other)
			}
		})
	}
}

// Where a run the narrowing would shut out is let in by another grant and
// refused by no Deny, the narrowing says that grant still lets it in, so
// the narrowing alone does not shut it out of the role, naming no Deny: a
// Deny of the same provider that refuses other runs, those of staging, is
// no reason for that one.
func TestANarrowingSaysARunNoDenyRefusesIsNotShutOut(t *testing.T) {
	own := ghStatement("Allow", `"StringEquals": {`+ghKey("aud")+`: "sts.amazonaws.com"}, "StringLike": {`+ghKey("sub")+`: "repo:acme/app:*"}`)
	of := func(env string) string {
		return ghStatement("Allow", `"StringEquals": {`+ghKey("aud")+`: "sts.amazonaws.com"}, "StringLike": {`+ghKey("sub")+`: "repo:acme/app:environment:`+env+`"}`)
	}
	deny := mayCover(`"Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/`+githubHost+`"}`, "Deny", `"StringEquals": {`+ghKey("environment")+`: "staging"}`)
	dev := ghToken("sub", "repo:acme/app:environment:dev", "environment", "dev", "ref", "refs/heads/main", "repository", "acme/app")
	policy := ghPolicy(own, of("staging"), of("dev"), deny)
	grant, staging, other := grantFrom(t, policy, 1), grantFrom(t, policy, 2), grantFrom(t, policy, 3)
	a, err := AnswerNarrowing([]byte(policy), ownOwner, []Narrowing{{Grant: grant, Claim: "environment", Value: "prod"}})
	if err != nil {
		t.Fatal(err)
	}
	f := narrowOf(t, a, grant, 1)
	if f == nil {
		t.Fatal("no narrowing is said")
	}
	if f.Status == fixProven || f.Check != checkGrants {
		t.Fatalf("%s %s %q; want it refused by grants", f.Status, f.Check, f.Sentence)
	}
	if !letsIn(t, []byte(policy), dev) {
		t.Fatalf("the policy does not let in %v", dev)
	}
	want := fmt.Sprintf("grant %d still lets in runs the condition would shut out of grant %d, so narrowing grant %d alone does not shut them out of the role.", other, grant, grant)
	if !strings.HasSuffix(f.Sentence, want) || strings.Contains(f.Sentence, "Deny") || strings.Contains(f.Sentence, fmt.Sprintf("grant %d", staging)) {
		t.Fatalf("%q; want it to end %q, naming neither grant %d nor a Deny", f.Sentence, want, staging)
	}
}

// isGitHubsRef reports whether ref is one GitHub writes for a run: a
// branch's, refs/heads/<branch>, a tag's, refs/tags/<tag>, or a pull
// request's, refs/pull/<number>/merge.
func isGitHubsRef(ref string) bool {
	for _, under := range []string{"refs/heads/", "refs/tags/"} {
		if name, ok := strings.CutPrefix(ref, under); ok && name != "" {
			return true
		}
	}
	number, ok := strings.CutPrefix(ref, "refs/pull/")
	number, merge := strings.CutSuffix(number, "/merge")
	return ok && merge && number != "" && number[0] != '0' && strings.Trim(number, "0123456789") == ""
}

// isGitHubsSub reports whether sub spells its owner and its repository as
// GitHub does: each with an id, as repo:acme@1/app@2, or neither.
func isGitHubsSub(sub string) bool {
	rest, _ := strings.CutPrefix(sub, "repo:")
	repo, _, _ := strings.Cut(rest, ":")
	owner, name, _ := strings.Cut(repo, "/")
	return strings.Contains(owner, "@") == strings.Contains(name, "@")
}

// isOwnersSub reports whether sub is of the owner declared, written
// github:<name> or github:<name>@<id>, as the declaration and the policy
// hold it: in the name form, or with the id declared, else with an id the
// policy names for the name, else with any id.
func isOwnersSub(sub, declared, policy string) bool {
	rest, _ := strings.CutPrefix(sub, "repo:")
	owner, _, _ := strings.Cut(rest, "/")
	name, id, hasID := strings.Cut(owner, "@")
	want, wantID, declaredID := strings.Cut(strings.TrimPrefix(declared, "github:"), "@")
	named := regexp.MustCompile(`repo:`+regexp.QuoteMeta(name)+`@([0-9]+)/`).FindAllStringSubmatch(policy, -1)
	switch {
	case name != want:
		return false
	case !hasID:
		return true
	case declaredID:
		return id == wantID
	case len(named) > 0:
		return slices.ContainsFunc(named, func(m []string) bool { return m[1] == id })
	}
	return true
}

// The run that shows a narrowing lets someone in carries a ref GitHub
// writes: where a Deny refuses every run on a ref under refs/, the runs
// with no ref, or on a ref GitHub never writes, that get past it show
// nothing, so narrowing to the environment prod is never proven; where
// the Deny refuses only the branches, a run of prod on a tag gets in, and
// the narrowing is proven.
func TestANarrowingRestsOnARunOnARefGitHubWrites(t *testing.T) {
	own := ghStatement("Allow", `"StringEquals": {`+ghKey("aud")+`: "sts.amazonaws.com"}, "StringLike": {`+ghKey("sub")+`: "repo:acme/app:*"}`)
	tag := ghToken("sub", "repo:acme/app:environment:prod", "environment", "prod", "ref", "refs/tags/v1", "repository", "acme/app")
	for _, c := range []struct {
		refs   string
		proven bool
	}{
		{"refs/*", false},
		{"refs/heads/*", true},
	} {
		t.Run(c.refs, func(t *testing.T) {
			policy := ghPolicy(own, ghStatement("Deny", `"StringLike": {`+ghKey("ref")+`: "`+c.refs+`"}`))
			grant := grantFrom(t, policy, 1)
			a, err := AnswerNarrowing([]byte(policy), ownOwner, []Narrowing{{Grant: grant, Claim: "environment", Value: "prod"}})
			if err != nil {
				t.Fatal(err)
			}
			f := narrowOf(t, a, grant, 1)
			if f == nil {
				t.Fatal("no narrowing is said")
			}
			if !c.proven {
				for _, ref := range []string{"refs/heads/main", "refs/tags/v1", "refs/pull/2/merge"} {
					if run := ghToken("sub", "repo:acme/app:environment:prod", "environment", "prod", "ref", ref, "repository", "acme/app"); letsIn(t, []byte(policy), run) {
						t.Fatalf("the policy lets in %v", run)
					}
				}
				if f.Status == fixProven || f.Check != checkGrants || !strings.Contains(f.Sentence, fmt.Sprintf("grant %d, a Deny", grantFrom(t, policy, 2))) {
					t.Fatalf("%s %s %q; want it refused by grants, naming the Deny", f.Status, f.Check, f.Sentence)
				}
				return
			}
			if f.Status != fixProven {
				t.Fatalf("%s %s %q; want it proven", f.Status, f.Check, f.Sentence)
			}
			if !getsIn(t, narrowedBy(t, policy, f), tag) {
				t.Fatalf("the policy the narrowing leaves is not proven to let in %v", tag)
			}
		})
	}
}

// GitHub spells sub with an id on both its owner and its repository, as
// repo:acme@1/web@2, or on neither, so a run whose sub spells one alone,
// as repo:acme/web@9, is one GitHub never writes: where the Deny of
// acme/web refuses every run of it the narrowed grant lets in, and only
// such a run gets past, narrowing the grant to refs/heads/main of acme/web
// is never proven.
func TestANarrowingRestsOnASubGitHubWrites(t *testing.T) {
	policy := ghPolicy(
		ghStatement("Allow", `"StringEquals": {`+ghKey("aud")+`: "sts.amazonaws.com"}, "StringLike": {`+ghKey("sub")+`: "repo:acme/app:ref:refs/heads/main"}`),
		ghStatement("Allow", `"StringEquals": {`+ghKey("aud")+`: "sts.amazonaws.com"}, "StringLike": {`+ghKey("sub")+`: "repo:acme/*:environment:*"}`),
		ghStatement("Deny", `"StringLike": {`+ghKey("sub")+`: "repo:acme/web:*"}`))
	grant := grantFrom(t, policy, 2)
	a, err := AnswerNarrowing([]byte(policy), ownOwner, []Narrowing{{Grant: grant, Claim: "ref", Value: "refs/heads/main", Repository: "acme/web"}})
	if err != nil {
		t.Fatal(err)
	}
	f := narrowOf(t, a, grant, 1)
	if f == nil {
		t.Fatal("no narrowing is said")
	}
	for _, sub := range []string{"repo:acme/web:environment:x", "repo:acme@1/web@2:environment:x"} {
		if run := ghToken("sub", sub, "environment", "x", "ref", "refs/heads/main", "repository", "acme/web"); f.Status == fixProven && getsIn(t, narrowedBy(t, policy, f), run) {
			t.Fatalf("the policy the narrowing leaves lets in %v", run)
		}
	}
	if f.Status == fixProven {
		t.Fatalf("it is proven, %q, though no run GitHub writes of acme/web on refs/heads/main gets in with it", f.Sentence)
	}
}

// The run that shows a narrowing lets someone in is one of the owner as
// the declarations and the policy hold it: of the id declared, else of an
// id the policy names for the owner's name, else of any one id. A run of
// acme@9, a name acme re-registered, is one GitHub can write, but not the
// owner's: where the policy names acme@1 and a Deny refuses each run of
// acme@1, narrowing the grant of acme's id form is never proven, nor where
// acme@1 is declared; where the policy names no id and none is declared,
// a run of any one id shows that someone gets in.
func TestANarrowingRestsOnARunOfTheOwnersID(t *testing.T) {
	main := ghStatement("Allow", `"StringEquals": {`+ghKey("aud")+`: "sts.amazonaws.com", `+ghKey("sub")+`: "repo:acme/app:ref:refs/heads/main"}`)
	idForm := ghStatement("Allow", `"StringEquals": {`+ghKey("aud")+`: "sts.amazonaws.com"}, "StringLike": {`+ghKey("sub")+`: "repo:acme@*/*"}`)
	for _, c := range []struct {
		name, policy, owners string
		proven               bool
	}{
		{"the policy names acme@1, which a Deny refuses", ghPolicy(main, idForm, ghStatement("Deny", `"StringLike": {`+ghKey("sub")+`: "repo:acme@1/*"}`)), "github:acme", false},
		{"acme@1 is declared, and a Deny refuses it", ghPolicy(main, idForm, ghStatement("Deny", `"StringLike": {`+ghKey("sub")+`: "repo:acme@1/*"}`)), "github:acme@1", false},
		{"no id is named or declared", ghPolicy(main, idForm), "github:acme", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			grant := grantFrom(t, c.policy, 2)
			a, err := AnswerNarrowing([]byte(c.policy), []byte(c.owners), []Narrowing{{Grant: grant, Claim: "environment", Value: "prod"}})
			if err != nil {
				t.Fatal(err)
			}
			f := narrowOf(t, a, grant, 1)
			if f == nil {
				t.Fatal("no narrowing is said")
			}
			own := ghToken("sub", "repo:acme@1/app@2:environment:prod", "environment", "prod", "ref", "refs/heads/main", "repository", "acme/app")
			if !c.proven {
				if letsIn(t, []byte(c.policy), own) {
					t.Fatalf("the policy lets in %v", own)
				}
				if f.Status == fixProven {
					t.Fatalf("it is proven, %q, though no run of acme@1 gets in with it", f.Sentence)
				}
				return
			}
			if f.Status != fixProven {
				t.Fatalf("%s %s %q; want it proven", f.Status, f.Check, f.Sentence)
			}
			if !getsIn(t, narrowedBy(t, c.policy, f), own) {
				t.Fatalf("the policy the narrowing leaves is not proven to let in %v", own)
			}
		})
	}
}

// pullRequests is a policy whose first Allow lets in every run of
// acme/app, whose second lets in its pull requests, and whose Deny, of the
// same provider, refuses the runs on the pull refs its condition names.
func pullRequests(deny string) string {
	return ghPolicy(
		ghStatement("Allow", `"StringEquals": {`+ghKey("aud")+`: "sts.amazonaws.com"}, "StringLike": {`+ghKey("sub")+`: "repo:acme/app:*"}`),
		ghStatement("Allow", `"StringEquals": {`+ghKey("aud")+`: "sts.amazonaws.com"}, "StringLike": {`+ghKey("sub")+`: "repo:acme/app:pull_request"}`),
		ghStatement("Deny", deny))
}

// GitHub's reference writes sub as pull_request "when the workflow is
// triggered by a pull request event", and does not say whether
// pull_request_target, whose ref is the default branch, is one, so a run
// whose sub is pull_request may be on a branch: where the second grant
// lets in pull_request on refs/heads/main, narrowing the first to an
// environment, or to refs/heads/release, is refused by grants, naming the
// second, never proven; and such a run is never the one that shows that
// someone gets in.
func TestANarrowingTriesAPullRequestOnABranch(t *testing.T) {
	policy := ghPolicy(
		ghStatement("Allow", `"StringEquals": {`+ghKey("aud")+`: "sts.amazonaws.com"}, "StringLike": {`+ghKey("sub")+`: "repo:acme/app:*"}`),
		ghStatement("Allow", `"StringEquals": {`+ghKey("aud")+`: "sts.amazonaws.com", `+ghKey("sub")+`: "repo:acme/app:pull_request", `+ghKey("ref")+`: "refs/heads/main"}`))
	target := ghToken("sub", "repo:acme/app:pull_request", "ref", "refs/heads/main", "repository", "acme/app")
	grant, other := grantFrom(t, policy, 1), grantFrom(t, policy, 2)
	for _, n := range []Narrowing{{Claim: "environment", Value: "prod"}, {Claim: "ref", Value: "refs/heads/release"}} {
		n.Grant = grant
		a, err := AnswerNarrowing([]byte(policy), ownOwner, []Narrowing{n})
		if err != nil {
			t.Fatal(err)
		}
		f := narrowOf(t, a, grant, 1)
		switch {
		case f == nil:
			t.Fatalf("%s: no narrowing is said", n.Claim)
		case f.Status == fixProven:
			t.Fatalf("%s: it is proven, saying %q, yet the policy it leaves lets in %v: %t", n.Claim, f.ShutsOut.Sentence, target, letsIn(t, narrowedBy(t, policy, f), target))
		case f.Check != checkGrants || !strings.Contains(f.Sentence, fmt.Sprintf("grant %d still lets", other)):
			t.Fatalf("%s: %s %s %q; want it refused by grants, naming grant %d", n.Claim, f.Status, f.Check, f.Sentence, other)
		}
	}
	// the second grant lets in only such a run, so narrowing it shows no
	// one gets in
	a, err := AnswerNarrowing([]byte(policy), ownOwner, []Narrowing{{Grant: other, Claim: "environment", Value: "prod"}})
	if err != nil {
		t.Fatal(err)
	}
	if f := narrowOf(t, a, other, 1); f == nil || f.Status == fixProven {
		t.Fatalf("narrowing grant %d, which lets in only a run whose sub is pull_request on a branch, is said %+v", other, f)
	}
}

// A run's claims agree with the ids its sub spells, and with the id of the
// owner declared: GitHub writes no token of repo:acme@7/app@12 whose
// repository_owner_id is 1 or whose repository_id is 99, nor one of acme
// declared as acme@7 whose repository_owner_id is 1, so a grant that lets
// in only such a token is never proven to let anyone in once narrowed;
// where the ids agree, it is.
func TestANarrowingRestsOnARunWhoseClaimsAgreeWithItsIDs(t *testing.T) {
	for _, c := range []struct {
		sub, claim, value, owners string
		proven                    bool
	}{
		{"repo:acme@7/app@12:*", "repository_owner_id", "1", "github:acme@7", false},
		{"repo:acme@7/app@12:*", "repository_id", "99", "github:acme@7", false},
		{"repo:acme@7/app@12:*", "repository_owner_id", "1", "github:acme", false},
		{"repo:acme/app:*", "repository_owner_id", "1", "github:acme@7", false},
		{"repo:acme@7/app@12:*", "repository_owner_id", "7", "github:acme@7", true},
		{"repo:acme@7/app@12:*", "repository_id", "12", "github:acme@7", true},
		{"repo:acme/app:*", "repository_owner_id", "7", "github:acme@7", true},
		{"repo:acme/app:*", "repository_owner_id", "1", "github:acme", true},
		{"repo:acme/app:*", "repository_id", "2", "github:acme", true},
	} {
		name := c.sub + " " + c.claim + "=" + c.value + " " + c.owners
		policy := ghPolicy(ghStatement("Allow", `"StringEquals": {`+ghKey("aud")+`: "sts.amazonaws.com", `+ghKey(c.claim)+`: "`+c.value+`"}, "StringLike": {`+ghKey("sub")+`: "`+c.sub+`"}`))
		grant := grantFrom(t, policy, 1)
		a, err := AnswerNarrowing([]byte(policy), []byte(c.owners), []Narrowing{{Grant: grant, Claim: "environment", Value: "prod"}})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		f := narrowOf(t, a, grant, 1)
		switch {
		case f == nil:
			t.Errorf("%s: no narrowing is said", name)
		case c.proven != (f.Status == fixProven):
			t.Errorf("%s: %s %s %q; want proven %t", name, f.Status, f.Check, f.Sentence, c.proven)
		}
	}
}

// GitHub writes sub as pull_request for a run whose ref is a pull
// request's, so whether a ref begins refs/pull/ decides the form of sub:
// the runs tried hold a pull ref no Deny names, as refs/pull/2/merge,
// which the Deny of refs/pull/1/merge, or of refs/pull/1/*, does not
// refuse and the second grant lets in, so narrowing the first is refused
// by grants, naming the second, never proven.
func TestANarrowingTriesAPullRequestNoDenyNames(t *testing.T) {
	pull := ghToken("sub", "repo:acme/app:pull_request", "ref", "refs/pull/2/merge", "repository", "acme/app")
	for _, deny := range []string{
		`"StringEquals": {` + ghKey("ref") + `: "refs/pull/1/merge"}`,
		`"StringLike": {` + ghKey("ref") + `: "refs/pull/1/*"}`,
	} {
		for _, n := range []Narrowing{{Claim: "environment", Value: "prod"}, {Claim: "ref", Value: "refs/heads/main"}} {
			t.Run(deny+" "+n.Claim, func(t *testing.T) {
				policy := pullRequests(deny)
				grant, other := grantFrom(t, policy, 1), grantFrom(t, policy, 2)
				n.Grant = grant
				a, err := AnswerNarrowing([]byte(policy), ownOwner, []Narrowing{n})
				if err != nil {
					t.Fatal(err)
				}
				f := narrowOf(t, a, grant, 1)
				if f == nil {
					t.Fatal("no narrowing is said")
				}
				if f.Status == fixProven {
					t.Fatalf("it is proven, saying %q, yet the policy it leaves lets in %v: %t", f.ShutsOut.Sentence, pull, letsIn(t, narrowedBy(t, policy, f), pull))
				}
				if f.Check != checkGrants || !strings.Contains(f.Sentence, fmt.Sprintf("grant %d still lets", other)) {
					t.Fatalf("%s %s %q; want it refused by grants, naming grant %d", f.Status, f.Check, f.Sentence, other)
				}
			})
		}
	}
}

// A narrowing decides each run by an index of each set of literals and
// prefixes in UTF-8, and any other set by the set: either way as the
// grant's set decides it. Of grants of literals, prefixes, patterns of ?
// and of stars within, values ignoring case, a letter outside ASCII, and
// a claim the token leaves out, each token, of values in UTF-8 and not,
// is decided alike.
func TestANarrowingDecidesEachRunAsTheGrantDoes(t *testing.T) {
	conditions := []string{
		`"StringEquals": {` + ghKey("aud") + `: "sts.amazonaws.com"}, "StringLike": {` + ghKey("sub") + `: ["repo:acme/app:*", "repo:acme/web:environment:prod", "repo:ácme/*"]}`,
		`"StringLike": {` + ghKey("sub") + `: ["repo:acme/a?p:*", "repo:*/app:ref:refs/heads/main", "repo:acme/app*"]}`,
		`"StringEqualsIgnoreCase": {` + ghKey("sub") + `: "repo:ACME/app:environment:prod"}, "StringLike": {` + ghKey("ref") + `: "refs/heads/*"}`,
		`"StringEquals": {` + ghKey("environment") + `: ["prod", "stáging"], ` + ghKey("repository") + `: "acme/app"}`,
		`"StringLike": {` + ghKey("environment") + `: ["*"], ` + ghKey("sub") + `: "repo:acme/app:*"}`,
	}
	subs := []string{"repo:acme/app:environment:prod", "repo:acme/app", "repo:acme/web:environment:prod", "repo:acme/web:environment:prod2", "repo:ácme/x:ref:refs/heads/main", "repo:acme/abp:pull_request", "repo:evil/app:ref:refs/heads/main", "repo:ACME/APP:environment:prod", "repo:acme/app\xff:x", "repo:\xffcme/x", "repo:acme/"}
	var toks []map[eval.ClaimKey]string
	for _, sub := range subs {
		for _, env := range []string{"", "prod", "stáging", "prod\xff"} {
			for _, ref := range []string{"", "refs/heads/main", "refs/tags/v1"} {
				tok := ghToken("sub", sub, "repository", "acme/app")
				if env != "" {
					tok["environment"] = env
				}
				if ref != "" {
					tok["ref"] = ref
				}
				toks = append(toks, tok)
				bare := maps.Clone(tok)
				delete(bare, "aud")
				toks = append(toks, bare)
			}
		}
	}
	indexed, bySet := 0, 0
	for _, c := range conditions {
		r, err := readPolicy([]byte(ghPolicy(ghStatement("Allow", c))))
		if err != nil {
			t.Fatal(err)
		}
		for q, g := range r.grants {
			d := deciderOf(g.Admits)
			for _, term := range d {
				for _, cd := range term {
					if cd.literals != nil {
						indexed++
					} else {
						bySet++
					}
				}
			}
			for _, tok := range toks {
				if got, want := decideToken(d, tok), g.Admits.Decide(tok); got != want {
					t.Errorf("of %s, grant %d decides %q as %v; the set decides it as %v", c, q+1, tok, got, want)
				}
			}
		}
	}
	if indexed == 0 || bySet == 0 {
		t.Fatalf("%d sets are decided by an index and %d by the set; want some of each", indexed, bySet)
	}
}

// decideToken is whether tok is in the set d decides, as each term's
// claimDeciders decide each claim the token holds: inside where a term
// holds each of its claims, outside where each term refuses one,
// undecided otherwise, a claim missing from the token held only by a set
// that is top. It is what a runDecider says of a run's token.
func decideToken(d decider, tok map[eval.ClaimKey]string) eval.Membership {
	out := eval.Outside
	for _, term := range d {
		m := eval.Inside
		for _, c := range term {
			held := eval.Outside
			if v, present := tok[c.claim]; present {
				held = c.decide(v)
			} else if c.set.IsTop() {
				held = eval.Inside
			}
			if held == eval.Outside || held == eval.Undecided && m == eval.Inside {
				m = held
			}
			if m == eval.Outside {
				break
			}
		}
		switch m {
		case eval.Inside:
			return eval.Inside
		case eval.Undecided:
			out = eval.Undecided
		}
	}
	return out
}

// tokenOf is the token of the run x: each claim it holds, as claim reads
// it.
func tokenOf(x run) map[eval.ClaimKey]string {
	tok := map[eval.ClaimKey]string{}
	for _, key := range append([]eval.ClaimKey{"sub", "environment", "ref", repositoryClaim, "aud"}, x.b.t.claims...) {
		if v, held := x.claim(key); held {
			tok[key] = v
		}
	}
	return tok
}

// A narrowing decides each run by the decisions of its values, never
// writing its token: of the grants of
// TestANarrowingDecidesEachRunAsTheGrantDoes, and of runs of owners,
// repositories, environments and refs in UTF-8 and not, of literals and
// prefixes the grants name and fresh values, with an id or none, each
// run is decided by the judge as the grant's set decides its token, and
// as the grant's decider does, and the subs of grants written alike are
// decided by one index.
func TestANarrowingDecidesEachRunByItsValuesAsItsToken(t *testing.T) {
	conditions := []string{
		`"StringEquals": {` + ghKey("aud") + `: "sts.amazonaws.com"}, "StringLike": {` + ghKey("sub") + `: ["repo:acme/app:*", "repo:acme/web:environment:prod", "repo:ácme/*"]}`,
		`"StringLike": {` + ghKey("sub") + `: ["repo:acme/a?p:*", "repo:*/app:ref:refs/heads/main", "repo:acme/app*"]}`,
		`"StringEqualsIgnoreCase": {` + ghKey("sub") + `: "repo:ACME/app:environment:prod"}, "StringLike": {` + ghKey("ref") + `: "refs/heads/*"}`,
		`"StringEquals": {` + ghKey("environment") + `: ["prod", "stáging"], ` + ghKey("repository") + `: "acme/app"}`,
		`"StringLike": {` + ghKey("environment") + `: ["*"], ` + ghKey("sub") + `: "repo:acme/app:*"}`,
		`"StringEquals": {` + ghKey("sub") + `: ["repo:acme/app:environment:prod", "repo:acme/app:pull_request", "repo:acme@1/app@2:ref:refs/heads/main"], ` + ghKey("repository_owner_id") + `: "1"}, "StringLike": {` + ghKey("sub") + `: ["repo:acme/app:ref:refs/tags/*", "repo:acme/:*", "repo:acme/ap*"]}`,
	}
	tr := &trial{
		claims: []eval.ClaimKey{"aud", "repository_owner_id"},
		values: [][]string{{"sts.amazonaws.com", "x"}, {"1", "2", "\xff"}},
		owners: []string{"acme", "acme@1", "ácme", "ACME", "\xffcme", "x"},
		names:  []string{"app", "app@2", "web", "abp", "ap", "app\xff", "", "x"},
		envs:   []string{"prod", "prod2", "stáging", "prod\xff", ""},
		refs:   []string{"refs/heads/main", "refs/tags/v1", "refs/pull/1/merge", "refs/heads/\xff", ""},
	}
	if got, want := tr.count(), 2*3*6*8*(5*6+5+4); got != want {
		t.Fatalf("the trial counts %d runs; want %d", got, want)
	}
	for _, c := range conditions {
		r, err := readPolicy([]byte(ghPolicy(ghStatement("Allow", c))))
		if err != nil {
			t.Fatal(err)
		}
		deciders := r.deciders()
		j := tr.judge(deciders)
		runs := 0
		for x := range tr.runs() {
			runs++
			tok := tokenOf(x)
			for q, g := range r.grants {
				got, bySet, byDecider := j.decide(q, x), g.Admits.Decide(tok), decideToken(deciders[q], tok)
				if got != bySet || got != byDecider {
					t.Fatalf("of %s, grant %d decides the run %q as %v; its token is decided as %v by the set and %v by the decider", c, q+1, tok, got, bySet, byDecider)
				}
			}
		}
		if runs != tr.count() {
			t.Fatalf("the trial makes %d runs; it counts %d", runs, tr.count())
		}
	}
	r, err := readPolicy([]byte(globSubs(3)))
	if err != nil {
		t.Fatal(err)
	}
	j := tr.judge(r.deciders())
	again, err := readPolicy([]byte(globSubs(3)))
	if err != nil {
		t.Fatal(err)
	}
	j.compile(deciderOf(again.grants[0].Admits))
	j.compile(deciderOf(r.grants[0].Admits))
	if len(j.indexes) != 1 {
		t.Errorf("the subs of three grants written alike are decided by %d indexes; want 1", len(j.indexes))
	}
}

// globSubs is a policy of one Allow of GitHub's issuer whose sub is a list
// of n patterns, repo:acme/app0:* on, each a repository of acme's.
func globSubs(n int) string {
	var subs []string
	for k := range n {
		subs = append(subs, fmt.Sprintf("repo:acme/app%d:*", k))
	}
	return ghPolicy(ghStatement("Allow", `"StringEquals": {`+ghKey("aud")+`: "sts.amazonaws.com"}, "StringLike": {`+ghKey("sub")+`: `+jsonList(subs...)+`}`))
}

// costsOf is, of each f, the least time it takes of five calls, and the
// allocations its last makes. The calls take turns, each f once a round,
// so a spell of load on the machine falls on each alike.
func costsOf(fs ...func()) (least []time.Duration, allocs []uint64) {
	least, allocs = make([]time.Duration, len(fs)), make([]uint64, len(fs))
	for k := range 5 {
		for j, f := range fs {
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			start := time.Now()
			f()
			took := time.Since(start)
			runtime.ReadMemStats(&after)
			if k == 0 || took < least[j] {
				least[j] = took
			}
			allocs[j] = after.Mallocs - before.Mallocs
		}
	}
	return least, allocs
}

// A narrowing of a grant whose sub is a list of n patterns tries runs of
// each repository the list names, a number of runs near n, and decides
// each against what can admit it, not against all n patterns; it reads
// the list's repositories as a set, and only once the runs are counted
// within the cap. So it costs near what the answer without the narrowing
// does, however long the list. Of 800 patterns, whose narrowing is
// proven, and of 1,600, whose runs are past the cap and refused, it
// allocates no more than 3 times, and takes no more than 4 times as long
// as, that answer (each the least of five calls, taking turns). Were each run decided
// against every pattern, or the list's repositories gathered by searching
// what has been gathered, either would grow as n times n.
func TestANarrowingOfManyPatternsCostsNearTheAnswerWithoutIt(t *testing.T) {
	for _, c := range []struct {
		n      int
		proven bool
	}{{800, true}, {1600, false}} {
		t.Run(fmt.Sprintf("%d patterns", c.n), func(t *testing.T) {
			policy := []byte(globSubs(c.n))
			plain := AnswerFor(policy, ownOwner)
			if len(plain.Grants) != 1 || len(plain.Grants[0].Populations) != 1 || plain.Grants[0].Populations[0].Place != "yours" {
				t.Fatalf("want one grant of one population placed as yours: %+v", plain.Grants)
			}
			var a Answer
			narrowing := []Narrowing{{Grant: 1, Population: 1, Claim: "environment", Value: "prod"}}
			var err error
			spent, allocations := costsOf(func() { a, err = AnswerNarrowing(policy, ownOwner, narrowing) }, func() { AnswerFor(policy, ownOwner) })
			if err != nil {
				t.Fatal(err)
			}
			took, allocs, without, allocsWithout := spent[0], allocations[0], spent[1], allocations[1]
			f := narrowOf(t, a, 1, 1)
			switch {
			case f == nil:
				t.Fatal("no narrowing is said")
			case c.proven && f.Status != fixProven:
				t.Fatalf("%s %s %q; want it proven", f.Status, f.Check, f.Sentence)
			case !c.proven && (f.Status == fixProven || f.Check != checkNamed || !strings.HasSuffix(f.Sentence, tooMany)):
				t.Fatalf("%s %s %q; want it refused by named, ending %q", f.Status, f.Check, f.Sentence, tooMany)
			}
			t.Logf("with the narrowing %v and %d allocations; without it %v and %d", took, allocs, without, allocsWithout)
			if allocs > 3*allocsWithout {
				t.Errorf("it made %d allocations, %.1f times the %d of the answer without it; want no more than 3 times", allocs, float64(allocs)/float64(allocsWithout), allocsWithout)
			}
			if took > 4*without {
				t.Errorf("it took %v, %.1f times the %v of the answer without it; want no more than 4 times", took, float64(took)/float64(without), without)
			}
		})
	}
}

// GitHub's documentation shows repository_owner_id and repository_id each
// as a decimal number, as its OIDC page's example token, "repository_id":
// "74" and "repository_owner_id": "65", and the ids of its immutable sub,
// repo:octo-org@123456/octo-repo@456789, and the engine takes no other
// form as one GitHub writes: a grant that lets in only a token whose id
// is not one, as acme, app, an empty id or one with a leading 0, is not
// proven to let a run in once a condition is added, and its narrowing is
// refused, saying the id is not a decimal number, never proven.
func TestANarrowingOfAGrantPinningAnIDGitHubNeverWritesIsRefused(t *testing.T) {
	for _, c := range []struct{ claim, value string }{
		{"repository_owner_id", "acme"}, {"repository_id", "app"}, {"repository_id", ""}, {"repository_owner_id", ""},
		{"repository_owner_id", "01"}, {"repository_id", "-2"}, {"repository_id", "2.0"},
	} {
		name := c.claim + "=" + strconv.Quote(c.value)
		policy := ghPolicy(ghStatement("Allow", `"StringEquals": {`+ghKey("aud")+`: "sts.amazonaws.com", `+ghKey(c.claim)+`: "`+c.value+`"}, "StringLike": {`+ghKey("sub")+`: "repo:acme/app:*"}`))
		grant := grantFrom(t, policy, 1)
		a, err := AnswerNarrowing([]byte(policy), ownOwner, []Narrowing{{Grant: grant, Claim: "environment", Value: "prod"}})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		switch f := narrowOf(t, a, grant, 1); {
		case f == nil:
			t.Errorf("%s: no narrowing is said", name)
		case f.Status == fixProven:
			t.Errorf("%s: proven, though GitHub writes no run with that id", name)
		case f.Check != checkNamed || !strings.Contains(f.Sentence, "decimal number"):
			t.Errorf("%s: %s %q; want it refused by named, saying GitHub writes each id as a decimal number", name, f.Check, f.Sentence)
		}
	}
}

// A grant that lets in only a run on a ref GitHub writes no run on, a
// branch git refuses to create or one GitHub refuses a push of, is never
// proven to let anyone in once narrowed on another claim; a name of 39
// hexadecimal characters, or a branch with a dash after its first slash,
// is one GitHub writes a run on.
func TestANarrowingRestsOnNoRunOfARefGitHubRefuses(t *testing.T) {
	for ref, proven := range map[string]bool{
		"refs/heads/HEAD": false, "refs/tags/-x": false, "refs/tags/HEAD": false, "refs/heads/-x": false, "refs/heads/0123456789abcdef0123456789abcdef01234567": false, "refs/tags/refs/x": false,
		"refs/heads/0123456789abcdef0123456789abcdef0123456": true, "refs/heads/a/-x": true,
	} {
		policy := ghPolicy(ghStatement("Allow", `"StringEquals": {`+ghKey("aud")+`: "sts.amazonaws.com", `+ghKey("ref")+`: "`+ref+`"}, "StringLike": {`+ghKey("sub")+`: "repo:acme/app:*"}`))
		grant := grantFrom(t, policy, 1)
		a, err := AnswerNarrowing([]byte(policy), ownOwner, []Narrowing{{Grant: grant, Claim: "environment", Value: "prod"}})
		if err != nil {
			t.Fatalf("%s: %v", ref, err)
		}
		if f := narrowOf(t, a, grant, 1); f == nil || proven != (f.Status == fixProven) {
			t.Errorf("%s: %+v; want proven %t", ref, f, proven)
		}
	}
}

// A refusal says only what its source says. git branch, git tag and
// git check-ref-format --branch refuse a branch or a tag whose name
// begins with a dash, or is HEAD, but a push of one may be taken, and
// nothing GitHub documents says it writes no run on one: so the narrowing to one is refused as not proven, never
// as one that would let no one in. An id that is not a decimal number is
// one GitHub's reference never shows, not one it says it never writes.
// Where no run is found, the refusal names each of these among what makes
// a run one GitHub writes.
func TestANarrowingRefusalSaysOnlyWhatItsSourceSays(t *testing.T) {
	for _, ref := range []string{"refs/heads/HEAD", "refs/heads/-x", "refs/tags/-x", "refs/tags/HEAD"} {
		a, err := AnswerNarrowing([]byte(ownRepository), ownOwner, []Narrowing{{Grant: 1, Claim: "ref", Value: ref}})
		if err != nil {
			t.Fatal(err)
		}
		f := narrowOf(t, a, 1, 1)
		if f == nil || f.Status == fixProven || strings.Contains(f.Sentence, "GitHub writes no run") || strings.Contains(f.Sentence, "let no one in") {
			t.Errorf("%s: %+v; want it not proven, saying neither that GitHub writes no run on it nor that it lets no one in", ref, f)
		}
	}
	policy := ghPolicy(ghStatement("Allow", `"StringEquals": {`+ghKey("aud")+`: "sts.amazonaws.com", `+ghKey("repository_id")+`: "app"}, "StringLike": {`+ghKey("sub")+`: "repo:acme/app:*"}`))
	a, err := AnswerNarrowing([]byte(policy), ownOwner, []Narrowing{{Grant: grantFrom(t, policy, 1), Claim: "environment", Value: "prod"}})
	if err != nil {
		t.Fatal(err)
	}
	if f := narrowOf(t, a, 1, 1); f == nil || strings.Contains(f.Sentence, "GitHub writes each id") || strings.Contains(f.Sentence, "writes no such id") {
		t.Errorf("a non-decimal repository_id: %+v; want it refused without a rule GitHub's page does not state", f)
	}
	policy = ghPolicy(ghStatement("Allow", `"StringEquals": {`+ghKey("aud")+`: "sts.amazonaws.com", `+ghKey("ref")+`: "refs/tags/HEAD"}, "StringLike": {`+ghKey("sub")+`: "repo:acme/app:*"}`))
	a, err = AnswerNarrowing([]byte(policy), ownOwner, []Narrowing{{Grant: grantFrom(t, policy, 1), Claim: "environment", Value: "prod"}})
	if err != nil {
		t.Fatal(err)
	}
	if f := narrowOf(t, a, 1, 1); f == nil || !strings.Contains(f.Sentence, "decimal number") || !strings.Contains(f.Sentence, "git branch, git tag or git check-ref-format --branch refuses") || !strings.Contains(f.Sentence, "refuses a push of") {
		t.Errorf("a grant of a tag named HEAD alone: %+v; want the refusal to name decimal ids and the names git and GitHub refuse among what makes a run one GitHub writes", f)
	}
}

// A refusal names the command its source names, never git's commands at
// large: git update-ref writes refs/tags/-x. A name
// of 40 hexadecimal characters with a lowercase letter is not one GitHub's
// page names, "40 characters containing only 0-9 and A-F", so its refusal
// does not say GitHub refuses it, nor that no run is on it. The README
// says the same, and quotes what git tag printed when it was run.
func TestANarrowingRefusalNamesTheCommandItsSourceNames(t *testing.T) {
	for _, ref := range []string{"refs/heads/HEAD", "refs/heads/-x", "refs/tags/-x", "refs/tags/HEAD", "refs/heads/0123456789abcdef0123456789abcdef01234567", "refs/tags/0123456789ABCDEF0123456789abcdef01234567"} {
		a, err := AnswerNarrowing([]byte(ownRepository), ownOwner, []Narrowing{{Grant: 1, Claim: "ref", Value: ref}})
		if err != nil {
			t.Fatal(err)
		}
		f := narrowOf(t, a, 1, 1)
		if f == nil || f.Status == fixProven {
			t.Fatalf("%s: %+v; want it refused", ref, f)
		}
		for _, overstated := range []string{"git refuses", "git's own commands", "GitHub refuses", "GitHub writes no run", "let no one in"} {
			if strings.Contains(f.Sentence, overstated) {
				t.Errorf("%s: %q says %q, which its source does not", ref, f.Sentence, overstated)
			}
		}
	}
	readme, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(strings.Fields(string(readme)), " ")
	if strings.Contains(text, "git's own commands") {
		t.Error("the README says git's own commands refuse a name, which only git branch, git checkout -b, git check-ref-format --branch and git tag are shown to")
	}
	if !strings.Contains(text, "fatal: '-x' is not a valid tag name.") {
		t.Error("the README does not quote what git tag -- -x printed")
	}
}

// Each refusal of a branch or a tag says what its source says and no
// more: a name GitHub's page restricts is one "which looks like a Git
// object ID", not one spelled "as a Git object ID is", since git writes
// an object ID in lowercase, and one of SHA-256 is 64 characters; the
// refusal of refs/tags/-x gives the version and what git tag says, not
// the claim again; and that of refs/tags/HEAD gives the version from
// which git tag refuses it, since git tag HEAD succeeds with git 2.43.
// The README speaks of no ref the engine does not refuse, as
// refs/heads/@, and says plainly why a lowercase name is refused.
func TestANarrowingRefusalSaysWhatItsSourceSaysAndNoMore(t *testing.T) {
	for ref, says := range map[string][]string{
		"refs/heads/0123456789abcdef0123456789abcdef01234567": {"looks like a Git object ID", "40 characters of 0-9 and A-F"},
		"refs/tags/0123456789ABCDEF0123456789ABCDEF01234567":  {"which looks like a Git object ID", "40 characters of 0-9 and A-F"},
		"refs/tags/-x":   {"git 2.43", "is not a valid tag name"},
		"refs/tags/HEAD": {"git tag, from git 2.48.0 on, refuses to create"},
	} {
		a, err := AnswerNarrowing([]byte(ownRepository), ownOwner, []Narrowing{{Grant: 1, Claim: "ref", Value: ref}})
		if err != nil {
			t.Fatal(err)
		}
		f := narrowOf(t, a, 1, 1)
		if f == nil || f.Status == fixProven {
			t.Fatalf("%s: %+v; want it refused", ref, f)
		}
		for _, want := range says {
			if !strings.Contains(f.Sentence, want) {
				t.Errorf("%s: %q does not say %q", ref, f.Sentence, want)
			}
		}
		for _, overstated := range []string{"as a Git object ID is", "since git tag refuses a tag whose name begins with a dash"} {
			if strings.Contains(f.Sentence, overstated) {
				t.Errorf("%s: %q says %q, which its source does not", ref, f.Sentence, overstated)
			}
		}
	}
	readme, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(strings.Fields(string(readme)), " ")
	for _, overstated := range []string{"`refs/heads/@`", "names only 0-9 and A-F", "as a Git object ID is"} {
		if strings.Contains(text, overstated) {
			t.Errorf("the README says %q, which its source does not", overstated)
		}
	}
}

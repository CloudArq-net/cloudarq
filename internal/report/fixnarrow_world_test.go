//go:build !tinygo

package report

import (
	"encoding/json"
	"flag"
	"fmt"
	"maps"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The closed world every proven narrowing is checked on, run by run. Its
// facts, and the sources they rest on, read on 25 Nov 2026:
//
// GitHub's OIDC reference (https://docs.github.com/en/actions/reference/security/oidc)
// gives sub in its default form: "repo:ORG-NAME/REPO-NAME:environment:ENVIRONMENT-NAME"
// where the job references an environment, "repo:ORG-NAME/REPO-NAME:pull_request"
// for a pull_request event, and the branch or tag form, "repo:ORG-NAME/REPO-NAME:ref:refs/heads/BRANCH-NAME",
// "only if the job doesn't reference an environment". Its immutable form,
// "repo:OWNER@OWNER-ID/REPO@REPO-ID:ref:refs/heads/BRANCH", spells each
// part with its id, and "Repositories created before July 15, 2026 keep the
// previous format unless you opt in to immutable subject claims", so a
// repository writes one form or the other, and the world holds each
// repository in both (testdata/rings/02-owner-name-and-id/rationale.md
// quotes the page). The token carries aud, sts.amazonaws.com as AWS's
// guide configures it, ref, environment where the job uses one,
// event_name, repository as <owner>/<repository>, repository_owner,
// repository_id and repository_owner_id.
//
// GitHub's events page (https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows)
// gives GITHUB_REF for each event the world holds: for pull_request the
// merge branch, refs/pull/<number>/merge; for pull_request_target the
// default branch; for push the ref pushed, a branch or a tag; for
// workflow_dispatch the branch or tag the run is started on; and for
// release the release's tag. Each of these sends a ref, so no run of the
// world has none; main is the default branch.
//
// The reference gives the pull_request form "when the workflow is
// triggered by a pull request event", and the branch and tag forms "if the
// workflow is not triggered by a pull request event"; it names no event
// but pull_request in its example, and does not say whether
// pull_request_target is a pull request event. So a run of
// pull_request_target whose job uses no environment may carry either
// form of sub, repo:ORG-NAME/REPO-NAME:pull_request on the default branch
// or the branch form, and the world holds both: what a narrowing says it
// shuts out must hold of each, but neither, which GitHub may not write,
// is the run that shows someone still gets in (surelyWritten).
//
// An owner's name can be registered again by another account, with
// another id, once the first gives it up: GitHub's immutable form exists
// for that reason. The world holds each owner name with a second id, 7
// for acme and 8 for evil, whose repositories write both forms of sub:
// a run of one is one GitHub can write, so what a narrowing says it shuts
// out must hold of it, but it is not the owner's run, so it never shows
// that someone of the owner still gets in. The run that shows it is one
// of the owner declared, github:acme, as the policy holds it.
//
// AWS's condition keys page documents, for GitHub's tokens, the keys
// sub, aud (read from azp, else aud), ref, environment, repository,
// repository_id, repository_owner_id, job_workflow_ref, actor, actor_id,
// workflow and enterprise_id, among others; repository_owner and
// event_name are not among them, so a condition on either reads a key
// absent from the request context
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html,
// as the census of github.com/CloudArq-net/issuers records it). Its
// operators page: "If the key that you specify in a policy condition is
// not present in the request context, the values do not match", and a
// negated operator, StringNotEquals or StringNotLike, then holds; string
// operators compare with case and "Context key names are not
// case-sensitive"; in StringLike "*" stands for any run of characters and
// "?" for one
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html,
// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition.html).
// An explicit Deny wins over any Allow
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html).
//
// What the world leaves out: of the claims the token carries, it holds
// none of job_workflow_ref, job_workflow_sha, workflow, workflow_ref,
// workflow_sha, actor, actor_id, enterprise, enterprise_id, run_id,
// run_number, run_attempt, runner_environment, head_ref, base_ref,
// ref_type, ref_protected, sha and repository_visibility; of the events,
// it holds none but push, pull_request, pull_request_target,
// workflow_dispatch and release, so schedule, workflow_run,
// workflow_call, repository_dispatch, merge_group, issue_comment and the
// rest are out. A policy that reads one of them is refused, or proven
// without it: TestANarrowingOfWhatTheWorldLeavesOut checks a handful,
// on the world with the claim or the event put in.
//
// What no page read says stays out of the world, and every principal whose
// reach no page read decides is read both ways: a Principal of "*",
// Federated "*", AWS "*", NotPrincipal, the bare host, and another
// account's provider of the same host may each apply to a token that comes
// through the account's own provider, or may not. A run is let in for sure
// where an Allow of the provider's own ARN admits it and no Deny that may
// apply refuses it, and may be let in where an Allow that may apply admits
// it and no Deny of the provider's own ARN refuses it.

var (
	narrowWorld    = flag.Bool("narrow.world", false, "check every narrowing of the closed world's policies, not the sample")
	narrowWorldAll = flag.Bool("narrow.world.all", false, "print every false proof the closed world finds, not the first of each cause")
)

// worldProvider is the account's own provider of GitHub's tokens, which
// every grant narrowed is read from.
const worldProvider = "arn:aws:iam::111122223333:oidc-provider/" + githubHost

// worldRun is a run GitHub writes a token for: its claims, as GitHub
// writes them.
type worldRun map[string]string

// worldEnvironments are the environments a job of the world uses, none
// first; worldRefs the refs each event carries.
var (
	worldEnvironments = []string{"", "prod", "prod-eu", "prod-eu-1"}
	worldBranches     = []string{"refs/heads/main", "refs/heads/release/1", "refs/heads/release-x"}
	worldTag          = "refs/tags/v1"
	worldPulls        = []string{"refs/pull/1/merge", "refs/pull/2/merge"}
	worldRefs         = slices.Concat(worldBranches, []string{worldTag}, worldPulls)
	// worldRejectedRefs are refs git's check-ref-format rejects
	// (https://git-scm.com/docs/git-check-ref-format), branches and tags
	// git branch, git tag or git check-ref-format --branch refuse though
	// git accepts the ref, by git's rules for a branch name, git
	// check-ref-format --branch, what git tag -- -x printed with git 2.43,
	// and git's release notes for 2.16.0 and 2.48.0
	// (https://github.com/git/git/blob/master/Documentation/RelNotes/2.16.0.adoc,
	// https://github.com/git/git/blob/master/Documentation/RelNotes/2.48.0.adoc),
	// branches and tags GitHub refuses a push of
	// (https://docs.github.com/en/get-started/using-git/dealing-with-special-characters-in-branch-and-tag-names),
	// and one of 40 hexadecimal characters with a lowercase letter, which
	// looks like a Git object ID.
	// No run of the world is on one, as the engine takes none as a run
	// GitHub writes, yet a narrowing may name one
	worldRejectedRefs = []string{"refs/heads/a..b", "refs/tags/v1^{}", "refs/heads/HEAD", "refs/heads/-x", "refs/tags/-x", "refs/tags/HEAD",
		worldHexBranch, "refs/tags/0123456789ABCDEF0123456789ABCDEF01234567", "refs/heads/refs/x"}
	// worldHexBranch is a branch whose name is 40 hexadecimal
	// characters with a lowercase letter, which looks like a Git object
	// ID, and which the engine reads as one GitHub may refuse a push of
	worldHexBranch = "refs/heads/0123456789abcdef0123456789abcdef01234567"
)

// reregistered are the second ids of the world's owner names, of accounts
// that registered a name another gave up.
var reregistered = map[string]bool{"7": true, "8": true}

// ownersRun reports whether run is one of the owner declared, github:acme,
// as the policy holds it: of acme, not of an account that registered the
// name again.
func ownersRun(run worldRun) bool {
	return run["repository_owner"] == "acme" && !reregistered[run["repository_owner_id"]]
}

// surelyWritten reports whether run is one GitHub's reference says it
// writes: not a run of pull_request_target whose job uses no environment,
// whose form of sub it does not say.
func surelyWritten(run worldRun) bool {
	return run["event_name"] != "pull_request_target" || run["environment"] != ""
}

// githubWorld is every run of the closed world: of each owner and its
// repositories, each in the name form and the id form of sub, of each
// event with each ref it carries, with each environment or none.
func githubWorld() []worldRun {
	type repo struct{ owner, ownerID, name, id string }
	repos := []repo{{"acme", "1", "app", "2"}, {"acme", "1", "web", "3"}, {"evil", "9", "app", "4"}, {"evil", "9", "web", "5"},
		{"acme", "7", "app", "12"}, {"acme", "7", "web", "13"}, {"evil", "8", "app", "14"}, {"evil", "8", "web", "15"}}
	events := []struct {
		name string
		refs []string
	}{
		{"push", slices.Concat(worldBranches, []string{worldTag})},
		{"pull_request", worldPulls},
		{"pull_request_target", worldBranches[:1]},
		{"workflow_dispatch", slices.Concat(worldBranches, []string{worldTag})},
		{"release", []string{worldTag}},
	}
	var out []worldRun
	for _, r := range repos {
		for _, prefix := range []string{"repo:" + r.owner + "/" + r.name, "repo:" + r.owner + "@" + r.ownerID + "/" + r.name + "@" + r.id} {
			for _, e := range events {
				for _, ref := range e.refs {
					for _, env := range worldEnvironments {
						run := worldRun{
							"aud": "sts.amazonaws.com", "ref": ref, "event_name": e.name,
							"repository": r.owner + "/" + r.name, "repository_owner": r.owner,
							"repository_id": r.id, "repository_owner_id": r.ownerID,
						}
						switch {
						case env != "":
							run["sub"], run["environment"] = prefix+":environment:"+env, env
						case e.name == "pull_request":
							run["sub"] = prefix + ":pull_request"
						default:
							run["sub"] = prefix + ":ref:" + ref
						}
						out = append(out, run)
						if e.name == "pull_request_target" && env == "" {
							// the form of sub the reference does not
							// rule out for this event
							pull := maps.Clone(run)
							pull["sub"] = prefix + ":pull_request"
							out = append(out, pull)
						}
					}
				}
			}
		}
	}
	return out
}

// awsGitHubKeys are the condition keys AWS documents for GitHub's tokens,
// each with the claim it reads.
var awsGitHubKeys = map[string]string{
	"sub": "sub", "aud": "aud", "ref": "ref", "environment": "environment", "repository": "repository",
	"repository_id": "repository_id", "repository_owner_id": "repository_owner_id", "job_workflow_ref": "job_workflow_ref",
	"actor": "actor", "actor_id": "actor_id", "workflow": "workflow", "enterprise_id": "enterprise_id",
}

// foldedASCII is s with each ASCII capital as its small letter, which is
// how AWS compares a condition key's name.
func foldedASCII(s string) string {
	b := []byte(s)
	for k, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[k] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// globMatches reports whether v is matched by pattern, in which "*" is any
// run of characters and "?" one, every other character itself.
func globMatches(pattern, v string) bool {
	p, s := []rune(pattern), []rune(v)
	pi, si, star, mark := 0, 0, -1, 0
	for si < len(s) {
		switch {
		case pi < len(p) && (p[pi] == '?' || p[pi] == s[si]):
			pi, si = pi+1, si+1
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, si
			pi++
		case star >= 0:
			pi, mark = star+1, mark+1
			si = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// reach is how surely a statement's principal applies to a token that
// comes through worldProvider.
type reach int

const (
	reachNever reach = iota
	reachMay
	reachSure
)

// wStatement is a statement as the world's evaluator reads it.
type wStatement struct {
	effect    string
	reach     reach
	actions   []string
	condition map[string]map[string][]string
}

// stringsOf is a JSON string or list of strings.
func stringsOf(raw json.RawMessage) ([]string, error) {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return []string{one}, nil
	}
	var many []string
	err := json.Unmarshal(raw, &many)
	return many, err
}

// principalReach is how surely a Principal, or a NotPrincipal, applies to a
// token that comes through worldProvider.
func principalReach(principal, notPrincipal json.RawMessage) (reach, error) {
	if notPrincipal != nil {
		return reachMay, nil
	}
	var star string
	if json.Unmarshal(principal, &star) == nil {
		if star == "*" {
			return reachMay, nil
		}
		return reachNever, nil
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(principal, &members); err != nil {
		return reachNever, err
	}
	best := reachNever
	for kind, raw := range members {
		vs, err := stringsOf(raw)
		if err != nil {
			return reachNever, err
		}
		for _, v := range vs {
			r := reachNever
			switch {
			case kind == "Federated" && v == worldProvider:
				r = reachSure
			case kind == "Federated" && (v == "*" || v == githubHost || strings.HasPrefix(v, "arn:aws:iam::") && strings.HasSuffix(v, ":oidc-provider/"+githubHost)):
				r = reachMay
			case kind == "AWS" && v == "*":
				r = reachMay
			}
			best = max(best, r)
		}
	}
	return best, nil
}

// readWorldPolicy reads a trust policy as the world's evaluator does.
func readWorldPolicy(raw []byte) ([]wStatement, error) {
	var doc struct {
		Statement json.RawMessage
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	var list []json.RawMessage
	if json.Unmarshal(doc.Statement, &list) != nil {
		list = []json.RawMessage{doc.Statement}
	}
	var out []wStatement
	for _, s := range list {
		var st struct {
			Effect                  string
			Principal, NotPrincipal json.RawMessage
			Action                  json.RawMessage
			Condition               map[string]map[string]json.RawMessage
		}
		if err := json.Unmarshal(s, &st); err != nil {
			return nil, err
		}
		r, err := principalReach(st.Principal, st.NotPrincipal)
		if err != nil {
			return nil, err
		}
		actions, err := stringsOf(st.Action)
		if err != nil {
			return nil, err
		}
		w := wStatement{effect: st.Effect, reach: r, actions: actions, condition: map[string]map[string][]string{}}
		for op, keys := range st.Condition {
			w.condition[op] = map[string][]string{}
			for key, raw := range keys {
				vs, err := stringsOf(raw)
				if err != nil {
					return nil, err
				}
				w.condition[op][key] = vs
			}
		}
		out = append(out, w)
	}
	return out, nil
}

// contextValue is what the request context holds for key of a token of
// run: the claim AWS reads it from, where AWS documents the key for
// GitHub's tokens and the run carries the claim.
func contextValue(key string, run worldRun) (string, bool) {
	host, name, found := strings.Cut(key, ":")
	if !found || foldedASCII(host) != githubHost {
		return "", false
	}
	claim, documented := awsGitHubKeys[foldedASCII(name)]
	if !documented {
		return "", false
	}
	if claim == "aud" {
		if v, ok := run["azp"]; ok {
			return v, true
		}
	}
	v, ok := run[claim]
	return v, ok
}

// matches reports whether s's action and conditions hold of a token of
// run, its principal aside.
func (s wStatement) matches(t fatalT, run worldRun) bool {
	t.Helper()
	if !slices.ContainsFunc(s.actions, func(a string) bool {
		return globMatches(foldedASCII(a), "sts:assumerolewithwebidentity")
	}) {
		return false
	}
	for op, keys := range s.condition {
		for key, want := range keys {
			v, present := contextValue(key, run)
			var holds bool
			switch op {
			case "StringEquals":
				holds = present && slices.Contains(want, v)
			case "StringNotEquals":
				holds = !present || !slices.Contains(want, v)
			case "StringLike":
				holds = present && slices.ContainsFunc(want, func(p string) bool { return globMatches(p, v) })
			case "StringNotLike":
				holds = !present || !slices.ContainsFunc(want, func(p string) bool { return globMatches(p, v) })
			default:
				t.Fatalf("the world's evaluator does not read the operator %s", op)
			}
			if !holds {
				return false
			}
		}
	}
	return true
}

// admits reports whether s admits run with its principal at least at.
func (s wStatement) admits(t fatalT, run worldRun, at reach) bool {
	return s.reach >= at && s.matches(t, run)
}

// mayGetIn reports whether a policy may let run in: an Allow that may
// apply admits it, and no Deny of the provider's own ARN refuses it.
func mayGetIn(t fatalT, policy []wStatement, run worldRun) bool {
	in := false
	for _, s := range policy {
		switch {
		case s.effect == "Deny" && s.admits(t, run, reachSure):
			return false
		case s.effect == "Allow" && s.admits(t, run, reachMay):
			in = true
		}
	}
	return in
}

// surelyGetsIn reports whether a policy lets run in for sure through
// statement at: it is an Allow of the provider's own ARN that admits it,
// and no Deny that may apply refuses it.
func surelyGetsIn(t fatalT, policy []wStatement, at int, run worldRun) bool {
	if policy[at].effect != "Allow" || !policy[at].admits(t, run, reachSure) {
		return false
	}
	for _, s := range policy {
		if s.effect == "Deny" && s.admits(t, run, reachMay) {
			return false
		}
	}
	return true
}

// worldShape is a statement of the world's policies: its effect, its
// principal member as written, and its condition.
type worldShape struct {
	name, effect, principal, condition string
}

// worldStatement is the shape written as a statement.
func (s worldShape) statement() string {
	return `{"Sid": "` + s.name + `", "Effect": "` + s.effect + `", ` + s.principal + `, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {` + s.condition + `}}`
}

const (
	ownPrincipal = `"Principal": {"Federated": "` + worldProvider + `"}`
	worldAud     = `"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"`
)

// likeSub is a condition of aud and of sub like the patterns, with more in
// its StringEquals block.
func likeSub(more string, subs ...string) string {
	eq := worldAud
	if more != "" {
		eq += ", " + more
	}
	return `"StringEquals": {` + eq + `}, "StringLike": {` + ghKey("sub") + `: ` + jsonList(subs...) + `}`
}

// equalsSub is a condition of aud and of sub exactly the values.
func equalsSub(subs ...string) string {
	return `"StringEquals": {` + worldAud + `, ` + ghKey("sub") + `: ` + jsonList(subs...) + `}`
}

// subAnd is a condition of aud, of sub like the pattern, and of op on
// claim with the values.
func subAnd(sub, op, claim string, vals ...string) string {
	if op == "StringEquals" {
		return likeSub(ghKey(claim)+`: `+jsonList(vals...), sub)
	}
	return likeSub("", sub) + `, "` + op + `": {` + ghKey(claim) + `: ` + jsonList(vals...) + `}`
}

// denyOn is a Deny's condition: op on claim with the values.
func denyOn(op, claim string, vals ...string) string {
	return `"` + op + `": {` + ghKey(claim) + `: ` + jsonList(vals...) + `}`
}

// worldAllows and worldDenies are the closed world's statement shapes.
var worldAllows = []worldShape{
	{"AnyRunOfApp", "Allow", ownPrincipal, likeSub("", "repo:acme/app:*")},
	{"MainOfApp", "Allow", ownPrincipal, equalsSub("repo:acme/app:ref:refs/heads/main")},
	{"ProdOfApp", "Allow", ownPrincipal, equalsSub("repo:acme/app:environment:prod")},
	{"PullOfApp", "Allow", ownPrincipal, equalsSub("repo:acme/app:pull_request")},
	{"PullOnMainOfApp", "Allow", ownPrincipal, `"StringEquals": {` + worldAud + `, ` + ghKey("sub") + `: "repo:acme/app:pull_request", ` + ghKey("ref") + `: "refs/heads/main"}`},
	{"AnyRepoOfAcme", "Allow", ownPrincipal, likeSub("", "repo:acme/*")},
	{"AppOfAnyOwner", "Allow", ownPrincipal, likeSub("", "repo:*/app:*")},
	{"ReleaseOfAnyone", "Allow", ownPrincipal, likeSub("", "*:ref:refs/heads/release*")},
	{"ProdPrefixOfApp", "Allow", ownPrincipal, likeSub("", "repo:acme/app:environment:prod*")},
	{"BranchesOfApp", "Allow", ownPrincipal, likeSub("", "repo:acme/app:ref:refs/heads/*")},
	{"RefsOfApp", "Allow", ownPrincipal, likeSub("", "repo:acme/app:ref:*")},
	{"StarInEachPart", "Allow", ownPrincipal, likeSub("", "repo:acme*/app*:*")},
	{"IDFormOfApp", "Allow", ownPrincipal, likeSub("", "repo:acme@1/app@2:*")},
	{"IDFormOfAcme", "Allow", ownPrincipal, likeSub("", "repo:acme@*/*")},
	{"SecondIDWithOwnerIDOne", "Allow", ownPrincipal, likeSub(ghKey("repository_owner_id")+`: "1"`, "repo:acme@7/app@12:*")},
	{"SecondIDWithRepositoryID99", "Allow", ownPrincipal, likeSub(ghKey("repository_id")+`: "99"`, "repo:acme@7/app@12:*")},
	{"AnyoneOfOwnerID", "Allow", ownPrincipal, likeSub(ghKey("repository_owner_id")+`: "1"`, "repo:*")},
	{"AcmeRepositoryPin", "Allow", ownPrincipal, likeSub(ghKey("repository")+`: "acme/app"`, "repo:acme/*")},
	{"AppEnvProd", "Allow", ownPrincipal, subAnd("repo:acme/app:*", "StringEquals", "environment", "prod")},
	{"AppEnvProdPrefix", "Allow", ownPrincipal, subAnd("repo:acme/app:*", "StringLike", "environment", "prod*")},
	{"AppRefMain", "Allow", ownPrincipal, subAnd("repo:acme/app:*", "StringEquals", "ref", "refs/heads/main")},
	{"AppRefBranches", "Allow", ownPrincipal, subAnd("repo:acme/app:*", "StringLike", "ref", "refs/heads/*")},
	{"AcmeRefRelease", "Allow", ownPrincipal, subAnd("repo:acme/*", "StringLike", "ref", "refs/heads/release*")},
	{"AppRefPulls", "Allow", ownPrincipal, subAnd("repo:acme/app:*", "StringLike", "ref", "refs/pull/*")},
	{"AppRefPullOne", "Allow", ownPrincipal, subAnd("repo:acme/app:*", "StringLike", "ref", "refs/pull/1/*")},
	{"AcmeRefAny", "Allow", ownPrincipal, subAnd("repo:acme/*", "StringLike", "ref", "refs/*")},
	{"ProdOrWeb", "Allow", ownPrincipal, likeSub("", "repo:acme/app:environment:prod", "repo:acme/web:*")},
	{"AppEnvList", "Allow", ownPrincipal, subAnd("repo:acme/app:*", "StringEquals", "environment", "prod", "prod-eu")},
	{"AcmeAnyEnvironment", "Allow", ownPrincipal, likeSub("", "repo:acme/*:environment:*")},
	{"NonDecimalOwnerID", "Allow", ownPrincipal, likeSub(ghKey("repository_owner_id")+`: "acme"`, "repo:acme/app:*")},
	{"NonDecimalRepositoryID", "Allow", ownPrincipal, likeSub(ghKey("repository_id")+`: "app"`, "repo:acme/app:*")},
	{"EmptyRepositoryID", "Allow", ownPrincipal, likeSub(ghKey("repository_id")+`: ""`, "repo:acme/app:*")},
	{"AppRefRefused", "Allow", ownPrincipal, subAnd("repo:acme/app:*", "StringEquals", "ref", "refs/heads/HEAD", "refs/heads/-x", "refs/tags/-x", "refs/tags/HEAD", worldHexBranch, "refs/tags/refs/x")},
	{"OwnerIDAlone", "Allow", ownPrincipal, `"StringEquals": {` + worldAud + `, ` + ghKey("repository_owner_id") + `: "1"}`},
	{"AppNotProdEu", "Allow", ownPrincipal, subAnd("repo:acme/app:*", "StringNotEquals", "environment", "prod-eu")},
	{"AppNotPulls", "Allow", ownPrincipal, subAnd("repo:acme/app:*", "StringNotLike", "ref", "refs/pull/*")},
	{"IssuerlessFederated", "Allow", `"Principal": {"Federated": "*"}`, likeSub("", "repo:acme/*")},
	{"IssuerlessAWS", "Allow", `"Principal": {"AWS": "*"}`, likeSub("", "repo:acme/app:*")},
}

var worldDenies = []worldShape{
	{"DenyPullOne", "Deny", ownPrincipal, denyOn("StringEquals", "ref", "refs/pull/1/merge")},
	{"DenyPullOnePrefix", "Deny", ownPrincipal, denyOn("StringLike", "ref", "refs/pull/1/*")},
	{"DenyPulls", "Deny", ownPrincipal, denyOn("StringLike", "ref", "refs/pull/*")},
	{"DenyAnyRef", "Deny", ownPrincipal, denyOn("StringLike", "ref", "refs/*")},
	{"DenyRelease", "Deny", ownPrincipal, denyOn("StringLike", "ref", "refs/heads/release*")},
	{"DenyTags", "Deny", ownPrincipal, denyOn("StringLike", "ref", "refs/tags/*")},
	{"DenyProdEu", "Deny", ownPrincipal, denyOn("StringEquals", "environment", "prod-eu")},
	{"DenyProdNested", "Deny", ownPrincipal, denyOn("StringLike", "environment", "prod-*")},
	{"DenyEvil", "Deny", ownPrincipal, denyOn("StringLike", "sub", "repo:evil/*")},
	{"DenyWeb", "Deny", ownPrincipal, denyOn("StringLike", "sub", "repo:acme/web:*")},
	{"DenyPullSubs", "Deny", ownPrincipal, denyOn("StringLike", "sub", "*:pull_request")},
	{"DenyWebRepository", "Deny", ownPrincipal, denyOn("StringEquals", "repository", "acme/web")},
	{"DenyOtherOwnerIDs", "Deny", ownPrincipal, denyOn("StringNotEquals", "repository_owner_id", "1")},
	{"DenyProdEuSubs", "Deny", ownPrincipal, denyOn("StringLike", "sub", "repo:*:environment:prod-eu*")},
	{"DenyIDFormOfAcme", "Deny", ownPrincipal, denyOn("StringLike", "sub", "repo:acme@1/*")},
	{"DenyOtherAccountPulls", "Deny", `"Principal": {"Federated": "arn:aws:iam::444455556666:oidc-provider/` + githubHost + `"}`, denyOn("StringLike", "ref", "refs/pull/*")},
	{"DenyOtherAccountPullOne", "Deny", `"Principal": {"Federated": "arn:aws:iam::444455556666:oidc-provider/` + githubHost + `"}`, denyOn("StringEquals", "ref", "refs/pull/1/merge")},
	{"DenyOtherHost", "Deny", `"Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/accounts.google.com"}`, `"StringLike": {"accounts.google.com:sub": "*"}`},
	{"DenyBareHostPulls", "Deny", `"Principal": {"Federated": "` + githubHost + `"}`, denyOn("StringLike", "sub", "*:pull_request")},
	{"DenyIssuerlessReleaseX", "Deny", `"Principal": {"Federated": "*"}`, denyOn("StringEquals", "ref", "refs/heads/release-x")},
	{"DenyAWSStarProd", "Deny", `"Principal": {"AWS": "*"}`, denyOn("StringEquals", "environment", "prod")},
	{"DenyNotPrincipalTags", "Deny", `"NotPrincipal": {"AWS": "arn:aws:iam::111122223333:root"}`, denyOn("StringLike", "ref", "refs/tags/*")},
}

// worldPolicy is a policy of the closed world: its shapes, by name, and
// the policy they write.
type worldPolicy struct {
	shapes []worldShape
}

func (p worldPolicy) name() string {
	names := make([]string, len(p.shapes))
	for k, s := range p.shapes {
		names[k] = s.name
	}
	return strings.Join(names, "+")
}

func (p worldPolicy) raw() string {
	statements := make([]string, len(p.shapes))
	for k, s := range p.shapes {
		statements[k] = s.statement()
	}
	return ghPolicy(statements...)
}

// worldPolicies are the closed world's policies: each Allow with each
// Deny, each two Allows, and each two Allows with each Deny.
func worldPolicies() []worldPolicy {
	var out []worldPolicy
	for _, a := range worldAllows {
		for _, d := range worldDenies {
			out = append(out, worldPolicy{[]worldShape{a, d}})
		}
	}
	for k, a := range worldAllows {
		for _, b := range worldAllows[k+1:] {
			out = append(out, worldPolicy{[]worldShape{a, b}})
		}
	}
	for k, a := range worldAllows {
		for _, b := range worldAllows[k+1:] {
			for _, d := range worldDenies {
				out = append(out, worldPolicy{[]worldShape{a, b, d}})
			}
		}
	}
	return out
}

// worldSample are the policies of the sample the default suite checks:
// every worldStride-th policy, and those named.
const worldStride = 41

var worldNamed = [][]string{
	{"AnyRunOfApp", "PullOfApp", "DenyPullOne"},
	{"AnyRunOfApp", "DenyAnyRef"},
	{"AnyRunOfApp", "PullOfApp", "DenyOtherAccountPullOne"},
	{"AnyRunOfApp", "PullOnMainOfApp"},
	{"SecondIDWithOwnerIDOne", "DenyPullOne"},
	{"SecondIDWithRepositoryID99", "DenyPullOne"},
	{"NonDecimalOwnerID", "DenyPullOne"},
	{"NonDecimalRepositoryID", "DenyPullOne"},
	{"EmptyRepositoryID", "DenyPullOne"},
	{"AppRefRefused", "DenyPullOne"},
}

// worldCounts are what a check of the closed world counts.
type worldCounts struct {
	policies, narrowings, proofs, refusals, runs, sentences atomic.Int64
}

// falseProof is a claim of a narrowing that a run of the world, or the
// lack of one, shows false.
type falseProof struct {
	cause, policy string
	n             Narrowing
	detail        string
}

// stillSentence is the sentence of a narrowing refused where other grants
// still let in runs it would shut out, and Denies of another provider
// would refuse them.
var stillSentence = regexp.MustCompile(`(grants? [0-9, and]+) still lets? in runs the condition would shut out of grant ([0-9]+), and (grants? [0-9, and]+), (?:a Deny|Denies) that would refuse them`)

// numbersNamed are the numbers grantNames writes.
func numbersNamed(words string) []int {
	var out []int
	for _, w := range strings.FieldsFunc(words, func(r rune) bool { return r == ' ' || r == ',' }) {
		if q, err := strconv.Atoi(w); err == nil {
			out = append(out, q)
		}
	}
	return out
}

// checkWorldPolicy tries each narrowing of each Allow grant of p, and
// checks each proven one, and each sentence that names a Deny, on every
// run of world.
func checkWorldPolicy(t fatalT, p worldPolicy, world []worldRun, c *worldCounts) []falseProof {
	t.Helper()
	raw := p.raw()
	name := p.name()
	original, err := readWorldPolicy([]byte(raw))
	if err != nil {
		t.Fatalf("%s: the world's evaluator does not read it: %v", name, err)
	}
	c.policies.Add(1)
	plain := AnswerFor([]byte(raw), ownOwner)
	if plain.Error != "" {
		return nil
	}
	var out []falseProof
	for g, grant := range plain.Grants {
		s := grant.Statement
		if grant.Effect != "Allow" || s < 0 || s >= len(original) {
			continue
		}
		repos := map[string]bool{}
		for _, run := range world {
			if original[s].admits(t, run, reachMay) {
				repos[run["repository"]] = true
			}
		}
		var narrowings []Narrowing
		for _, env := range worldEnvironments[1:] {
			narrowings = append(narrowings, Narrowing{Claim: "environment", Value: env})
		}
		for _, ref := range slices.Concat(worldRefs, worldRejectedRefs) {
			narrowings = append(narrowings, Narrowing{Claim: "ref", Value: ref})
		}
		if len(repos) > 1 {
			for _, n := range slices.Clone(narrowings) {
				for _, repo := range []string{"acme/app", "acme/web"} {
					n.Repository = repo
					narrowings = append(narrowings, n)
				}
			}
		}
		for pop := range grant.Populations {
			for _, n := range narrowings {
				n.Grant, n.Population = g+1, pop+1
				a, err := AnswerNarrowing([]byte(raw), ownOwner, []Narrowing{n})
				if err != nil {
					t.Fatalf("%s narrowed by %+v: %v", name, n, err)
				}
				f := narrowOf(t, a, g+1, pop+1)
				if f == nil {
					continue
				}
				c.narrowings.Add(1)
				kept := func(run worldRun) bool {
					v, ok := run[n.Claim]
					return ok && v == n.Value && (n.Repository == "" || run["repository"] == n.Repository)
				}
				bad := func(cause, detail string) {
					out = append(out, falseProof{cause: cause, policy: name, n: n, detail: detail})
				}
				if f.Status != fixProven {
					c.refusals.Add(1)
					out = append(out, checkStillSentence(t, a, f, original, s, kept, world, c, name, n)...)
					continue
				}
				c.proofs.Add(1)
				if f.Edit == nil || f.Edit.Statement != s {
					bad("the edit is not of the grant's statement", fmt.Sprintf("edit %+v, statement %d", f.Edit, s))
					continue
				}
				edited, err := readWorldPolicy(narrowedBy(t, raw, f))
				if err != nil || len(edited) != len(original) {
					bad("the narrowed policy is not read", fmt.Sprint(err))
					continue
				}
				in := false
				for _, run := range world {
					c.runs.Add(1)
					before, after := original[s].admits(t, run, reachMay), edited[s].admits(t, run, reachMay)
					switch {
					case after && !before:
						bad("the narrowed grant lets in a run the original does not", fmt.Sprint(run))
					case after && !kept(run):
						bad("the narrowed grant lets in a run whose claim is not the value", fmt.Sprint(run))
					case before && !kept(run) && mayGetIn(t, edited, run):
						bad("a run it says is shut out still gets into the role", fmt.Sprint(run))
					}
					if kept(run) && ownersRun(run) && surelyWritten(run) && surelyGetsIn(t, edited, s, run) {
						in = true
					}
				}
				if !in {
					bad("no run GitHub writes gets in with it", "")
				}
				for _, v := range droppedNamed(f, n) {
					shut := slices.ContainsFunc(world, func(run worldRun) bool {
						return run[n.Claim] == v && original[s].admits(t, run, reachMay) && !mayGetIn(t, edited, run)
					})
					if !shut {
						bad("a value it names as shut out is no run's it lets in now and shuts out", v)
					}
				}
			}
		}
	}
	return out
}

// droppedNamed are the values a proven narrowing's ShutsOut names as
// those it lets in now: each code span but the claim, the value and the
// repository named.
func droppedNamed(f *Fix, n Narrowing) []string {
	if f.ShutsOut == nil {
		return nil
	}
	var out []string
	for _, sp := range f.ShutsOut.Spans {
		if sp.Mark == "code" && sp.Text != n.Claim && sp.Text != n.Value && sp.Text != repositoryClaim && sp.Text != n.Repository {
			out = append(out, sp.Text)
		}
	}
	return out
}

// checkStillSentence checks a refusal that says other grants still let
// in runs the narrowing would shut out, and a Deny of another provider
// would refuse them: each run of the world the condition would shut out
// of grant s's statement that a grant named still admits is one each Deny
// named would refuse.
func checkStillSentence(t fatalT, a Answer, f *Fix, original []wStatement, s int, kept func(worldRun) bool, world []worldRun, c *worldCounts, name string, n Narrowing) []falseProof {
	m := stillSentence.FindStringSubmatch(f.Sentence)
	if m == nil {
		return nil
	}
	c.sentences.Add(1)
	statementOf := func(q int) int {
		if q < 1 || q > len(a.Grants) {
			t.Fatalf("%s: the sentence names grant %d, which the answer does not number", name, q)
		}
		return a.Grants[q-1].Statement
	}
	still, denies := numbersNamed(m[1]), numbersNamed(m[3])
	var out []falseProof
	for _, run := range world {
		if !original[s].admits(t, run, reachMay) || kept(run) || !slices.ContainsFunc(still, func(q int) bool { return original[statementOf(q)].admits(t, run, reachMay) }) {
			continue
		}
		for _, d := range denies {
			if !original[statementOf(d)].matches(t, run) {
				out = append(out, falseProof{cause: "the sentence names a Deny as refusing runs it does not refuse", policy: name, n: n, detail: fmt.Sprintf("grant %d does not refuse %v; %q", d, run, f.Sentence)})
			}
		}
	}
	return out
}

// panicT is what a helper needs of a test, off the test's goroutine: a
// fatal failure there panics, and fails the whole run.
type panicT struct{}

func (panicT) Helper() {}

func (panicT) Fatalf(format string, args ...any) { panic(fmt.Sprintf(format, args...)) }

// checkWorld checks the policies on the world, across the machine's
// processors, and reports what it counts and each false proof, grouped by
// cause.
func checkWorld(t *testing.T, policies []worldPolicy) {
	world := githubWorld()
	var c worldCounts
	var mu sync.Mutex
	var found []falseProof
	start := time.Now()
	work := make(chan worldPolicy)
	var wg sync.WaitGroup
	for range runtime.GOMAXPROCS(0) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range work {
				bad := checkWorldPolicy(panicT{}, p, world, &c)
				mu.Lock()
				found = append(found, bad...)
				mu.Unlock()
			}
		}()
	}
	for _, p := range policies {
		work <- p
	}
	close(work)
	wg.Wait()
	t.Logf("%d runs in the world, %d shapes (%d Allow, %d Deny), %d policies, %d narrowings said, %d proven, %d refused, %d runs checked against proofs, %d refusals naming a Deny of another provider checked; %d false, in %s",
		len(world), len(worldAllows)+len(worldDenies), len(worldAllows), len(worldDenies), c.policies.Load(), c.narrowings.Load(), c.proofs.Load(), c.refusals.Load(), c.runs.Load(), c.sentences.Load(), len(found), time.Since(start).Round(time.Millisecond))
	byCause := map[string][]falseProof{}
	for _, fp := range found {
		byCause[fp.cause] = append(byCause[fp.cause], fp)
	}
	for _, cause := range slices.Sorted(func(yield func(string) bool) {
		for k := range byCause {
			if !yield(k) {
				return
			}
		}
	}) {
		list := byCause[cause]
		narrowed := map[string]bool{}
		for _, fp := range list {
			narrowed[fmt.Sprintf("%s %+v", fp.policy, fp.n)] = true
		}
		t.Errorf("%s: %d runs, of %d narrowings", cause, len(list), len(narrowed))
		for k, fp := range list {
			if k >= 3 && !*narrowWorldAll {
				break
			}
			t.Errorf("  %s narrowed by %s=%s%s (grant %d, population %d): %s", fp.policy, fp.n.Claim, fp.n.Value, repoWords(fp.n), fp.n.Grant, fp.n.Population, fp.detail)
		}
	}
}

func repoWords(n Narrowing) string {
	if n.Repository == "" {
		return ""
	}
	return " of " + n.Repository
}

// Every narrowing the engine says is proven, of every policy of the closed
// world, holds of every run GitHub writes in it: no run it says is shut
// out gets into the role it leaves, the narrowed grant lets in no run the
// original does not and none whose claim is not the value, each value it
// names as shut out is one it lets in now and shuts out, and some run
// gets in for sure with it, a run of the owner. A refusal that names a Deny of another
// provider as refusing the runs other grants still let in names one that
// refuses each. With -narrow.world every policy is checked; without it, a
// fixed sample.
func TestEveryProvenNarrowingHoldsOfTheClosedWorld(t *testing.T) {
	all := worldPolicies()
	if *narrowWorld {
		checkWorld(t, all)
		return
	}
	var sample []worldPolicy
	for k, p := range all {
		if k%worldStride == 0 || slices.ContainsFunc(worldNamed, func(names []string) bool { return p.name() == strings.Join(names, "+") }) {
			sample = append(sample, p)
		}
	}
	for _, names := range worldNamed {
		if !slices.ContainsFunc(sample, func(p worldPolicy) bool { return p.name() == strings.Join(names, "+") }) {
			t.Fatalf("the sample does not hold the policy named %v", names)
		}
	}
	checkWorld(t, sample)
}

// The world's evaluator reads AWS's rules as its sources write them: a
// glob's stars and question marks, case in values but not in key names,
// a missing key for each operator, a Deny over an Allow, and a principal
// whose reach no source decides read both ways.
func TestTheClosedWorldsEvaluatorReadsAWSsRules(t *testing.T) {
	for _, c := range []struct {
		pattern, v string
		want       bool
	}{{"refs/*", "refs/heads/main", true}, {"refs/pull/?/merge", "refs/pull/1/merge", true}, {"refs/pull/?/merge", "refs/pull/12/merge", false}, {"*:pull_request", "repo:a/b:pull_request", true}, {"Refs/*", "refs/x", false}, {"a*b*c", "abxbc", true}, {"", "", true}, {"*", "", true}} {
		if got := globMatches(c.pattern, c.v); got != c.want {
			t.Errorf("globMatches(%q, %q) = %v", c.pattern, c.v, got)
		}
	}
	run := worldRun{"aud": "sts.amazonaws.com", "sub": "repo:acme/app:ref:refs/heads/main", "ref": "refs/heads/main", "repository_owner": "acme", "event_name": "push"}
	statement := func(effect, principal, condition string) wStatement {
		p, err := readWorldPolicy([]byte(ghPolicy(worldShape{"S", effect, principal, condition}.statement())))
		if err != nil {
			t.Fatal(err)
		}
		return p[0]
	}
	for _, c := range []struct {
		condition string
		want      bool
	}{
		{`"StringEquals": {"TOKEN.actions.githubusercontent.com:REF": "refs/heads/main"}`, true},
		{`"StringEquals": {"token.actions.githubusercontent.com:ref": "refs/heads/MAIN"}`, false},
		{`"StringEquals": {"token.actions.githubusercontent.com:environment": "prod"}`, false},
		{`"StringNotEquals": {"token.actions.githubusercontent.com:environment": "prod"}`, true},
		{`"StringLike": {"token.actions.githubusercontent.com:environment": "*"}`, false},
		{`"StringNotLike": {"token.actions.githubusercontent.com:environment": "*"}`, true},
		{`"StringEquals": {"token.actions.githubusercontent.com:repository_owner": "acme"}`, false},
		{`"StringEquals": {"token.actions.githubusercontent.com:event_name": "push"}`, false},
	} {
		if got := statement("Allow", ownPrincipal, c.condition).matches(t, run); got != c.want {
			t.Errorf("%s of %v = %v", c.condition, run, got)
		}
	}
	allow := statement("Allow", ownPrincipal, likeSub("", "repo:acme/*"))
	for _, c := range []struct {
		deny      wStatement
		may, sure bool
	}{
		{statement("Deny", ownPrincipal, denyOn("StringLike", "ref", "refs/*")), false, false},
		{statement("Deny", `"Principal": {"Federated": "arn:aws:iam::444455556666:oidc-provider/`+githubHost+`"}`, denyOn("StringLike", "ref", "refs/*")), true, false},
		{statement("Deny", `"Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/accounts.google.com"}`, denyOn("StringLike", "ref", "refs/*")), true, true},
		{statement("Deny", `"NotPrincipal": {"AWS": "arn:aws:iam::111122223333:root"}`, denyOn("StringLike", "ref", "refs/*")), true, false},
	} {
		policy := []wStatement{allow, c.deny}
		if may, sure := mayGetIn(t, policy, run), surelyGetsIn(t, policy, 0, run); may != c.may || sure != c.sure {
			t.Errorf("an Allow beside a Deny reaching %d: may %v, sure %v; want %v, %v", c.deny.reach, may, sure, c.may, c.sure)
		}
	}
	if issuerless := statement("Allow", `"Principal": {"AWS": "*"}`, likeSub("", "repo:acme/*")); !mayGetIn(t, []wStatement{issuerless}, run) || surelyGetsIn(t, []wStatement{issuerless}, 0, run) {
		t.Errorf("an Allow of AWS \"*\" is read as surely or never letting a run in")
	}
	world := githubWorld()
	// each run of an event on a ref with an environment or none, and the
	// pull_request form of each run of pull_request_target with none
	if len(world) != 8*2*(12*len(worldEnvironments)+1) {
		t.Errorf("the world holds %d runs", len(world))
	}
	for _, run := range world {
		pull, none := strings.HasSuffix(run["sub"], ":pull_request"), run["environment"] == ""
		switch {
		case run["ref"] == "",
			run["event_name"] == "pull_request" && none && !pull,
			pull && (!none || run["event_name"] != "pull_request" && run["event_name"] != "pull_request_target"):
			t.Errorf("a run GitHub does not write: %v", run)
		case pull && run["event_name"] == "pull_request_target" && surelyWritten(run):
			t.Errorf("a run GitHub may not write is read as one it surely writes: %v", run)
		}
	}
	if len(worldAllows)+len(worldDenies) < 40 {
		t.Errorf("the world has %d shapes", len(worldAllows)+len(worldDenies))
	}
}

// withClaim is world with each run once for each value of claim, carrying
// it.
func withClaim(world []worldRun, claim string, values ...string) []worldRun {
	var out []worldRun
	for _, run := range world {
		for _, v := range values {
			r := maps.Clone(run)
			r[claim] = v
			out = append(out, r)
		}
	}
	return out
}

// withEvents is world with, for each run pushed to the default branch, a
// run of each event given, which GitHub starts on the default branch: its
// ref is main, and its sub names the environment or the ref, as a push's.
func withEvents(world []worldRun, events ...string) []worldRun {
	out := slices.Clone(world)
	for _, run := range world {
		if run["event_name"] != "push" || run["ref"] != worldBranches[0] {
			continue
		}
		for _, e := range events {
			r := maps.Clone(run)
			r["event_name"] = e
			out = append(out, r)
		}
	}
	return out
}

// A policy that reads a claim or an event the closed world leaves out is
// refused, or proven without it: each narrowing of each Allow of these
// policies, checked as the world checks its own, holds of the world with
// the claim, or the runs of the event, put in. A condition on actor,
// job_workflow_ref or workflow is one AWS documents, and the engine
// tries runs that carry the values the policy names and one it does not;
// a condition on event_name reads a key AWS does not document, absent from
// the request, so the Allow lets no one in and the Deny refuses no one.
func TestANarrowingOfWhatTheWorldLeavesOut(t *testing.T) {
	world := githubWorld()
	appAll := worldShape{"AnyRunOfApp", "Allow", ownPrincipal, likeSub("", "repo:acme/app:*")}
	deploy := "acme/app/.github/workflows/deploy.yml@refs/heads/main"
	ci := "acme/app/.github/workflows/ci.yml@refs/heads/main"
	for _, c := range []struct {
		name   string
		shapes []worldShape
		world  []worldRun
	}{
		{"an Allow of one actor", []worldShape{{"AppActorAlice", "Allow", ownPrincipal, subAnd("repo:acme/app:*", "StringEquals", "actor", "alice")}}, withClaim(world, "actor", "alice", "mallory")},
		{"a Deny of one actor", []worldShape{appAll, {"DenyMallory", "Deny", ownPrincipal, denyOn("StringEquals", "actor", "mallory")}}, withClaim(world, "actor", "alice", "mallory")},
		{"an Allow of one workflow file", []worldShape{{"AppDeployWorkflow", "Allow", ownPrincipal, subAnd("repo:acme/app:*", "StringLike", "job_workflow_ref", "acme/app/.github/workflows/deploy.yml@*")}, appAll}, withClaim(world, "job_workflow_ref", deploy, ci)},
		{"an Allow of every workflow but one", []worldShape{{"AppNotNightly", "Allow", ownPrincipal, subAnd("repo:acme/app:*", "StringNotEquals", "workflow", "nightly")}}, withClaim(world, "workflow", "deploy", "nightly")},
		{"an Allow of the schedule event", []worldShape{appAll, {"AppSchedule", "Allow", ownPrincipal, subAnd("repo:acme/app:*", "StringEquals", "event_name", "schedule")}}, withEvents(world, "schedule", "workflow_run")},
		{"a Deny of the workflow_run event", []worldShape{appAll, {"DenyWorkflowRun", "Deny", ownPrincipal, denyOn("StringEquals", "event_name", "workflow_run")}}, withEvents(world, "schedule", "workflow_run")},
	} {
		t.Run(c.name, func(t *testing.T) {
			var counts worldCounts
			for _, bad := range checkWorldPolicy(t, worldPolicy{c.shapes}, c.world, &counts) {
				t.Errorf("%s narrowed by %s=%s%s: %s: %s", bad.policy, bad.n.Claim, bad.n.Value, repoWords(bad.n), bad.cause, bad.detail)
			}
			if counts.narrowings.Load() == 0 {
				t.Fatalf("no narrowing of %s is said", worldPolicy{c.shapes}.name())
			}
			t.Logf("%d narrowings said, %d proven, %d refused, %d runs checked", counts.narrowings.Load(), counts.proofs.Load(), counts.refusals.Load(), counts.runs.Load())
		})
	}
}

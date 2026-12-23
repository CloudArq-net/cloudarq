package report

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The rules about GitHub's subject, read as a consumer reads them: through
// the JSON, each population by "grant/population" as its place, its state,
// and its finding's rule, callers and refs.

// githubRead is every population of an answer, as "place state rule
// callers refs", each caller written kind:value, or "place state -" for
// one with no finding.
func githubRead(t *testing.T, answer []byte) map[string]string {
	t.Helper()
	var a struct {
		Error  string `json:"error"`
		Grants []struct {
			Number      int `json:"number"`
			Populations []struct {
				Place   string `json:"place"`
				State   string `json:"state"`
				Finding *struct {
					Rule    string `json:"rule"`
					Callers []struct {
						Kind  string  `json:"kind"`
						Value *string `json:"value"`
					} `json:"callers"`
					Inputs struct {
						Refs string `json:"refs"`
					} `json:"inputs"`
				} `json:"finding"`
			} `json:"populations"`
		} `json:"grants"`
	}
	if err := json.Unmarshal(answer, &a); err != nil {
		t.Fatalf("the answer is not JSON: %v\n%s", err, answer)
	}
	if a.Error != "" {
		t.Fatalf("the answer is a refusal: %s", a.Error)
	}
	read := map[string]string{}
	for _, g := range a.Grants {
		for i, p := range g.Populations {
			line := p.Place + " " + p.State + " -"
			if f := p.Finding; f != nil {
				var callers []string
				for _, c := range f.Callers {
					value := "null"
					if c.Value != nil {
						value = *c.Value
					}
					callers = append(callers, c.Kind+":"+value)
				}
				line = p.Place + " " + p.State + " " + f.Rule + " " + strings.Join(callers, ",") + " " + f.Inputs.Refs
			}
			read[strconv.Itoa(g.Number)+"/"+strconv.Itoa(i)] = line
		}
	}
	return read
}

// TestGitHubSubjectRules: a GitHub way in pinned to an owner meets the rule
// about every repository of the owner where its subject leaves the
// repository to a wildcard; the rule about every branch of a repository
// where it names the repository and leaves every branch to one; and the
// rule about a branch pattern where it admits a branch of a repository it
// names that the policy does not write; the widest first. A way in that
// names its branches, its tags, its environment or its pull requests
// exactly meets none, nor does one whose term constrains another claim,
// which may narrow it, one the engine did not read whole, or a subject in a
// form GitHub writes only once an owner customises it. Each holds whether
// the owner is declared or not: the place moves from outsider to yours,
// and the finding stays.
func TestGitHubSubjectRules(t *testing.T) {
	aud := map[string]any{githubKey + "aud": "sts.amazonaws.com"}
	equals := func(subject any) string {
		return githubPolicy(githubCondition{"StringEquals": {githubKey + "aud": "sts.amazonaws.com", githubKey + "sub": subject}})
	}
	branch := func(b string) string { return "repo:acme/app:ref:refs/heads/" + b }
	for _, c := range []struct {
		name, policy string
		// want is every population read with nothing declared; declared, if
		// not "", is the place and state of population 1/0 read with acme
		// declared, whose finding is the same.
		want     map[string]string
		declared string
	}{
		// every repository of the owner
		{"repo:acme/*", githubLike(`"repo:acme/*"`),
			map[string]string{"1/0": "outsider exact github/any-repository github-owner:acme any-branch"}, "yours exact"},
		{"the immutable form's owner", githubLike(`"repo:acme@123456/*"`),
			map[string]string{"1/0": "outsider exact github/any-repository github-owner:acme@123456 any-branch"}, ""},
		{"three owners", githubLike(`["repo:acme/*","repo:beta/*","repo:gamma/*"]`),
			map[string]string{"1/0": "outsider exact github/any-repository github-owner:acme,github-owner:beta,github-owner:gamma any-branch"}, ""},
		{"every repository's main branch", githubLike(`"repo:acme/*:ref:refs/heads/main"`),
			map[string]string{"1/0": "outsider exact github/any-repository github-owner:acme not-known"}, "yours exact"},
		{"every repository's environment", githubLike(`"repo:acme/*:environment:prod"`),
			map[string]string{"1/0": "outsider exact github/any-repository github-owner:acme not-known"}, ""},
		{"every repository's every tail", githubLike(`"repo:acme/*:*"`),
			map[string]string{"1/0": "outsider exact github/any-repository github-owner:acme any-branch"}, ""},
		{"every repository's every branch", githubLike(`"repo:acme/*:ref:refs/heads/*"`),
			map[string]string{"1/0": "outsider exact github/any-repository github-owner:acme any-branch"}, ""},
		{"a repository of one character or more", githubLike(`"repo:acme/?*"`),
			map[string]string{"1/0": "outsider exact github/any-repository github-owner:acme any-branch"}, ""},
		// a tail after the repository's wildcard that no colon leads: the
		// wildcard takes the repository's name and the start of what GitHub
		// writes after it, as of "repo:acme/unrelated:ref:refs/heads/x-prod"
		// or "repo:acme/other:environment:staging-prod"
		{"every repository's branches and environments ending -prod", githubLike(`"repo:acme/*-prod"`),
			map[string]string{"1/0": "outsider exact github/any-repository github-owner:acme not-known"}, "yours exact"},
		{"every repository's branches and environments ending main", githubLike(`"repo:acme/*main"`),
			map[string]string{"1/0": "outsider exact github/any-repository github-owner:acme not-known"}, ""},
		{"every repository's branches and environments ending /deploy", githubLike(`"repo:acme/*/deploy"`),
			map[string]string{"1/0": "outsider exact github/any-repository github-owner:acme not-known"}, ""},
		{"every repository's runs holding prod", githubLike(`"repo:acme/*prod*"`),
			map[string]string{"1/0": "outsider exact github/any-repository github-owner:acme not-known"}, ""},
		// the wildcard takes the repository and part of a lead GitHub
		// writes, the tail the rest of it: ":e*" of ":environment:x", and
		// ":prod" of ":environment:prod"; and a tail that leaves a ref's
		// name to a wildcard after the lead every ref shares
		{"every repository's environments, by a colon and an e", githubLike(`"repo:acme/*:e*"`),
			map[string]string{"1/0": "outsider exact github/any-repository github-owner:acme not-known"}, ""},
		{"every repository's environment prod, by its colon alone", githubLike(`"repo:acme/*:prod"`),
			map[string]string{"1/0": "outsider exact github/any-repository github-owner:acme not-known"}, ""},
		{"every repository's refs, by their lead and a wildcard", githubLike(`"repo:acme/*:ref:*"`),
			map[string]string{"1/0": "outsider exact github/any-repository github-owner:acme any-branch"}, ""},
		// a tail no subject GitHub writes ends with: two colons, the first
		// leading neither a ref nor an environment
		{"a tail GitHub writes in no subject", githubLike(`"repo:acme/*:x:y"`),
			map[string]string{"1/0": "outsider exact -"}, ""},
		{"the widest first", githubLike(`["repo:acme/app:*","repo:acme/*:ref:refs/heads/main"]`),
			map[string]string{"1/0": "outsider exact github/any-repository github-owner:acme any-branch"}, ""},
		// a repository of two characters or more lets in no repository of
		// one, and the repository is not one the subject names
		{"a repository of two characters or more", githubLike(`"repo:acme/??*"`),
			map[string]string{"1/0": "outsider exact -"}, ""},
		// a ? in the repository leaves it open, and names no repository
		{"a ? in the repository", githubLike(`"repo:acme/ap?:ref:refs/heads/main"`),
			map[string]string{"1/0": "outsider exact -"}, "yours exact"},

		// every branch of one repository
		{"repo:acme/app:*", githubLike(`"repo:acme/app:*"`),
			map[string]string{"1/0": "outsider exact github/any-branch github-repository:acme/app any-branch"}, "yours exact"},
		{"every ref", githubLike(`"repo:acme/app:ref:*"`),
			map[string]string{"1/0": "outsider exact github/any-branch github-repository:acme/app any-branch"}, ""},
		{"every branch", githubLike(`"repo:acme/app:ref:refs/heads/*"`),
			map[string]string{"1/0": "outsider exact github/any-branch github-repository:acme/app any-branch"}, "yours exact"},
		{"every branch of one character or more", githubLike(`"repo:acme/app:ref:refs/heads/?*"`),
			map[string]string{"1/0": "outsider exact github/any-branch github-repository:acme/app any-branch"}, ""},
		{"every branch, the ref begun by a wildcard", githubLike(`"repo:acme/app:*heads/*"`),
			map[string]string{"1/0": "outsider exact github/any-branch github-repository:acme/app any-branch"}, ""},
		{"a ? in the tail", githubLike(`"repo:acme/app:ref?refs/heads/*"`),
			map[string]string{"1/0": "outsider exact github/any-branch github-repository:acme/app any-branch"}, ""},
		{"every branch and every tag", githubLike(`"repo:acme/app:ref:refs/*"`),
			map[string]string{"1/0": "outsider exact github/any-branch github-repository:acme/app any-branch"}, ""},
		{"the immutable form's repository", githubLike(`"repo:acme@123456/app@456789:*"`),
			map[string]string{"1/0": "outsider exact github/any-branch github-repository:acme@123456/app@456789 any-branch"}, ""},
		{"two repositories, one twice", githubLike(`["repo:acme/app:*","repo:acme/web:ref:refs/heads/*","repo:acme/app:ref:*"]`),
			map[string]string{"1/0": "outsider exact github/any-branch github-repository:acme/app,github-repository:acme/web any-branch"}, ""},
		// every branch admitted by the members together, none of which
		// admits every branch alone
		{"branches of one character, and of two or more", githubLike(`["repo:acme/app:ref:refs/heads/?","repo:acme/app:ref:refs/heads/??*"]`),
			map[string]string{"1/0": "outsider exact github/any-branch github-repository:acme/app any-branch"}, "yours exact"},
		// a run of a branch the pattern of repositories admits is no more
		// than that pattern: the set is its, and names no repository
		{"a branch beside the repository's name begun", githubLike(`["repo:acme/app:ref:refs/heads/main","repo:acme/app*"]`),
			map[string]string{"1/0": "outsider exact -"}, ""},
		// an id written as a pattern is not one GitHub writes
		{"an owner's id left to a wildcard", githubLike(`"repo:acme@*/*"`),
			map[string]string{"1/0": "outsider exact -"}, ""},
		// an id on the owner alone is a subject GitHub never writes
		{"an id on the owner alone", githubLike(`"repo:acme@123456/app:*"`),
			map[string]string{"1/0": "outsider exact -"}, ""},

		// a repository whose name is begun and left to a wildcard is not
		// one the subject names, so neither is a branch of it: it is a
		// pattern of repositories, which no rule reads
		{"a repository's name begun", githubLike(`"repo:acme/app*"`),
			map[string]string{"1/0": "outsider exact -"}, "yours exact"},
		{"a repository's name begun, one branch", githubLike(`"repo:acme/ap*:ref:refs/heads/main"`),
			map[string]string{"1/0": "outsider exact -"}, "yours exact"},
		// a run the set admits through a pattern of repositories is on a
		// branch the policy writes, not one of a branch pattern
		{"a branch beside a pattern of repositories", githubLike(`["repo:acme/app:ref:refs/heads/main","repo:acme/ap*:ref:refs/heads/x"]`),
			map[string]string{"1/0": "outsider exact -"}, ""},
		// and the repository it begins is not named by it
		{"a branch pattern beside a pattern of repositories", githubLike(`["repo:acme/app:ref:refs/heads/main*","repo:acme/ap*:ref:refs/heads/main"]`),
			map[string]string{"1/0": "outsider exact github/branch-pattern github-repository:acme/app branch-pattern"}, ""},

		// a branch pattern
		{"a branch under any ref", githubLike(`"repo:acme/app:*/hotfix/*"`),
			map[string]string{"1/0": "outsider exact github/branch-pattern github-repository:acme/app branch-pattern"}, ""},
		{"a branch written that a pattern admits", githubLike(`["repo:acme/app:ref:refs/heads/hotfix/*","repo:acme/app:ref:refs/heads/hotfix/x"]`),
			map[string]string{"1/0": "outsider exact github/branch-pattern github-repository:acme/app branch-pattern"}, ""},
		{"branches of two characters or more", githubLike(`"repo:acme/app:ref:refs/heads/??*"`),
			map[string]string{"1/0": "outsider exact github/branch-pattern github-repository:acme/app branch-pattern"}, ""},
		{"a branch prefix", githubLike(`"repo:acme/app:ref:refs/heads/hotfix/*"`),
			map[string]string{"1/0": "outsider exact github/branch-pattern github-repository:acme/app branch-pattern"}, "yours exact"},
		{"a branch's name and more", githubLike(`"repo:acme/app:ref:refs/heads/main*"`),
			map[string]string{"1/0": "outsider exact github/branch-pattern github-repository:acme/app branch-pattern"}, ""},
		{"a ? in the branch", githubLike(`"repo:acme/app:ref:refs/heads/v?"`),
			map[string]string{"1/0": "outsider exact github/branch-pattern github-repository:acme/app branch-pattern"}, ""},
		{"a branch written beside a pattern of it", githubLike(`["repo:acme/app:ref:refs/heads/main","repo:acme/app:ref:refs/heads/mai?"]`),
			map[string]string{"1/0": "outsider exact github/branch-pattern github-repository:acme/app branch-pattern"}, ""},

		// the branches, the tag, the environment or the pull requests the
		// policy writes
		{"one branch", equals(branch("main")),
			map[string]string{"1/0": "outsider exact -"}, "yours exact"},
		{"two branches", equals([]string{branch("main"), branch("dev")}),
			map[string]string{"1/0": "outsider exact -"}, "yours exact"},
		{"two branches under StringLike", githubLike(`["repo:acme/app:ref:refs/heads/main","repo:acme/app:ref:refs/heads/dev"]`),
			map[string]string{"1/0": "outsider exact -"}, ""},
		{"one tag", equals("repo:acme/app:ref:refs/tags/v1"),
			map[string]string{"1/0": "outsider exact -"}, ""},
		{"every tag", githubLike(`"repo:acme/app:ref:refs/tags/*"`),
			map[string]string{"1/0": "outsider exact -"}, "yours exact"},
		{"an environment", equals("repo:acme/app:environment:prod"),
			map[string]string{"1/0": "outsider exact -"}, ""},
		{"pull requests", equals("repo:acme/app:pull_request"),
			map[string]string{"1/0": "outsider exact -"}, ""},

		// the owner open: the rules about the whole platform
		{"the owner left open", githubLike(`"repo:acme*"`),
			map[string]string{"1/0": "platform exact web-identity/owner-left-open platform:null not-read"}, ""},
		{"a ? in the owner", githubLike(`"repo:acm?/app:*"`),
			map[string]string{"1/0": "platform exact web-identity/owner-left-open platform:null not-read"}, ""},
		{"no owner", githubLike(`"repo:*"`),
			map[string]string{"1/0": "platform exact web-identity/no-owner platform:null not-read"}, ""},

		// StringEquals compares a * as written: no repository is named *,
		// and the grant lets in nobody
		{"a literal * under StringEquals", equals("repo:acme/*"), map[string]string{}, ""},
		// StringEquals beside StringLike in one statement: the term holds
		// their meet, the one branch
		{"StringEquals beside StringLike", githubPolicy(githubCondition{
			"StringEquals": {githubKey + "aud": "sts.amazonaws.com", githubKey + "sub": branch("main")},
			"StringLike":   {githubKey + "sub": "repo:acme/app:*"},
		}), map[string]string{"1/0": "outsider exact -"}, ""},
		// in two statements: a population each, and each on its own
		{"StringEquals and StringLike in two statements", githubPolicy(
			githubCondition{"StringEquals": {githubKey + "aud": "sts.amazonaws.com", githubKey + "sub": branch("main")}},
			githubCondition{"StringEquals": aud, "StringLike": {githubKey + "sub": "repo:acme/app:*"}},
		), map[string]string{"1/0": "outsider exact -", "2/0": "outsider exact github/any-branch github-repository:acme/app any-branch"}, ""},

		// another claim the term constrains may narrow it
		{"the owner's id beside", githubPolicy(githubCondition{
			"StringEquals": {githubKey + "aud": "sts.amazonaws.com", githubKey + "repository_owner_id": "123456"},
			"StringLike":   {githubKey + "sub": "repo:acme/app:*"},
		}), map[string]string{"1/0": "outsider exact -"}, ""},
		{"the actor beside", githubPolicy(githubCondition{
			"StringEquals": {githubKey + "aud": "sts.amazonaws.com", githubKey + "actor": "octocat"},
			"StringLike":   {githubKey + "sub": "repo:acme/app:*"},
		}), map[string]string{"1/0": "outsider exact -"}, "yours exact"},
		{"the ref beside", githubPolicy(githubCondition{
			"StringEquals": {githubKey + "aud": "sts.amazonaws.com", githubKey + "ref": "refs/heads/main"},
			"StringLike":   {githubKey + "sub": "repo:acme/*"},
		}), map[string]string{"1/0": "outsider exact -"}, ""},
		// a condition the engine does not read
		{"a condition not read", githubPolicy(githubCondition{
			"StringEquals":    aud,
			"StringLike":      {githubKey + "sub": "repo:acme/app:*"},
			"NumericLessThan": {"aws:EpochTime": "1"},
		}), map[string]string{"1/0": "outsider exact -"}, ""},
		// the subject matched ignoring case is not read exactly
		{"StringEqualsIgnoreCase", githubPolicy(githubCondition{
			"StringEquals":           aud,
			"StringEqualsIgnoreCase": {githubKey + "sub": branch("main")},
		}), map[string]string{"1/0": "outsider unknown -"}, ""},
		// no subject at all is admitted
		{"an empty list", githubLike(`[]`), map[string]string{"1/0": "platform unknown -"}, ""},
		// a customised form: an owner's, and a repository's alone
		{"a customised owner", equals("repository_owner:acme"),
			map[string]string{"1/0": "outsider exact -"}, "yours exact"},
		{"a customised repository", equals("repo:acme/app"),
			map[string]string{"1/0": "outsider exact -"}, ""},
	} {
		got := githubRead(t, AdmitsFor([]byte(c.policy), nil))
		if !maps.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
		if c.declared == "" {
			continue
		}
		declared := githubRead(t, AdmitsFor([]byte(c.policy), []byte("github:acme\n")))["1/0"]
		place, finding, _ := strings.Cut(c.want["1/0"], " exact ")
		if want := c.declared + " " + finding; declared != want || place != "outsider" {
			t.Errorf("%s, acme declared: %s, want %s", c.name, declared, want)
		}
	}
}

// TestGitHubFindingIDIsTheWayInNotItsSpelling: a role whose trust policy
// lets in every branch of a repository has one finding, whose id is the
// same however the policy writes that way in, its statements in either
// order, its list in either order, its whitespace, a Sid or none, a value
// or a list of that value alone, its audience, a value with no wildcard,
// under StringEquals or StringLike, which read it alike; and another where
// the subject is another.
func TestGitHubFindingIDIsTheWayInNotItsSpelling(t *testing.T) {
	open := githubCondition{"StringEquals": {githubKey + "aud": "sts.amazonaws.com"}, "StringLike": {githubKey + "sub": []string{"repo:acme/app:*", "repo:acme/web:ref:refs/heads/main"}}}
	other := githubCondition{"StringEquals": {githubKey + "aud": "sts.amazonaws.com", githubKey + "sub": "repo:beta/x:ref:refs/heads/main"}}
	reordered := githubCondition{"StringEquals": {githubKey + "aud": []string{"sts.amazonaws.com"}}, "StringLike": {githubKey + "sub": []string{"repo:acme/web:ref:refs/heads/main", "repo:acme/app:*"}}}
	likeAudience := githubCondition{"StringLike": {githubKey + "aud": "sts.amazonaws.com", githubKey + "sub": []string{"repo:acme/web:ref:refs/heads/main", "repo:acme/app:*"}}}
	elsewhere := githubCondition{"StringEquals": {githubKey + "aud": "sts.amazonaws.com"}, "StringLike": {githubKey + "sub": []string{"repo:acme/app:ref:*", "repo:acme/web:ref:refs/heads/main"}}}
	written := func(indent bool, statements ...map[string]any) string {
		policy := map[string]any{"Version": "2012-10-17", "Statement": statements}
		raw, err := json.Marshal(policy)
		if indent {
			raw, err = json.MarshalIndent(policy, "", "    ")
		}
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	idOf := func(policy string) string {
		t.Helper()
		findings := roleFindings(t, "deploy", policy)
		keysHeld(t, "deploy", findings)
		if len(findings) != 1 || findings[0].rule != wantAnyBranch {
			t.Fatalf("the findings are %v, want one %s", findings, wantAnyBranch)
		}
		return findings[0].id
	}
	first := idOf(written(false, githubStatement("", open), githubStatement("", other)))
	if second := idOf(written(true, githubStatement("", other), githubStatement("Deploy", reordered))); second != first {
		t.Errorf("the same way in written another way has the id %s, and %s", second, first)
	}
	if fourth := idOf(written(false, githubStatement("", likeAudience), githubStatement("", other))); fourth != first {
		t.Errorf("the audience under StringLike has the id %s, and under StringEquals %s", fourth, first)
	}
	if third := idOf(written(false, githubStatement("", elsewhere), githubStatement("", other))); third == first {
		t.Errorf("another subject has the id %s of the first", third)
	}
}

// TestGitHubSubjectRulesBesideADeny: a Deny of GitHub's tokens in the same
// policy refuses some of the runs the subject admits, so that not every
// branch, not every repository, or no branch but the ones the policy
// writes may be let in: a way in beside one meets none of the rules about
// its subject. Nor does one beside a Deny the engine could not read whole,
// which it does not apply, and which may refuse every run of GitHub's: one
// for every principal, one whose actions are written as those it does not
// name, and one of GitHub's tokens beside a condition the engine does not
// read.
func TestGitHubSubjectRulesBesideADeny(t *testing.T) {
	statement := func(effect, subject string) map[string]any {
		s := githubStatement("", githubCondition{"StringEquals": {githubKey + "aud": "sts.amazonaws.com"}, "StringLike": {githubKey + "sub": subject}})
		s["Effect"] = effect
		return s
	}
	for _, c := range []struct {
		name    string
		allowed any
		denied  string
	}{
		{"every branch, one refused", "repo:acme/app:*", "repo:acme/app:ref:refs/heads/dev"},
		{"every repository, some refused", "repo:acme/*", "repo:acme/secret*"},
		{"a branch pattern, all its branches refused", []string{"repo:acme/app:ref:refs/heads/main", "repo:acme/app:ref:refs/heads/hotfix/*"}, "repo:acme/app:ref:refs/heads/hotfix/*"},
	} {
		allow := statement("Allow", "")
		allow["Condition"].(githubCondition)["StringLike"][githubKey+"sub"] = c.allowed
		raw, err := json.Marshal(map[string]any{"Version": "2012-10-17", "Statement": []any{allow, statement("Deny", c.denied)}})
		if err != nil {
			t.Fatal(err)
		}
		if got := githubRead(t, AdmitsFor(raw, nil))["1/0"]; got != "outsider exact -" {
			t.Errorf("%s: %s, want outsider exact -", c.name, got)
		}
	}
	notApplied := []struct {
		name string
		deny map[string]any
	}{
		{"every principal's web identity", map[string]any{"Effect": "Deny", "Principal": "*", "Action": "sts:AssumeRoleWithWebIdentity"}},
		{"GitHub's tokens on every action but one", map[string]any{"Effect": "Deny", "Principal": githubStatement("", nil)["Principal"], "NotAction": "sts:TagSession"}},
		{"GitHub's tokens from any address", githubStatement("", githubCondition{"StringLike": {githubKey + "sub": "repo:acme/*"}, "IpAddress": {"aws:SourceIp": "0.0.0.0/0"}})},
	}
	notApplied[2].deny["Effect"] = "Deny"
	for _, allowed := range []any{"repo:acme/*", "repo:acme/app:*", []string{"repo:acme/app:ref:refs/heads/main", "repo:acme/app:ref:refs/heads/hotfix/*"}} {
		for _, d := range notApplied {
			allow := statement("Allow", "")
			allow["Condition"].(githubCondition)["StringLike"][githubKey+"sub"] = allowed
			raw, err := json.Marshal(map[string]any{"Version": "2012-10-17", "Statement": []any{allow, d.deny}})
			if err != nil {
				t.Fatal(err)
			}
			// a Deny for every principal is a grant of each issuer it
			// names, numbered before the Allow's, so the way in is read
			// wherever it is: the one population of an outsider
			read := githubRead(t, AdmitsFor(raw, nil))
			var outsiders []string
			for _, got := range read {
				if strings.HasPrefix(got, "outsider ") {
					outsiders = append(outsiders, got)
				}
			}
			if len(outsiders) != 1 || outsiders[0] != "outsider exact -" {
				t.Errorf("%v beside a Deny of %s it does not apply: %v, want one outsider exact -", allowed, d.name, outsiders)
			}
		}
	}
}

// TestGitHubSubjectRulesInTimeOfTheirSubject: the rules about a GitHub
// subject are answered in time of the members it lists, read once for a
// way in, whichever rules and inputs ask. Found by a review: 800
// repositories, each with its main branch and a pattern of its own, took
// twelve seconds, against a sixth of one before the rules.
func TestGitHubSubjectRulesInTimeOfTheirSubject(t *testing.T) {
	const (
		repositories = 800
		bound        = time.Second
	)
	var subject []string
	want := map[string]string{}
	var callers []string
	for i := range repositories {
		repository := fmt.Sprintf("acme/app%d", i)
		subject = append(subject, "repo:"+repository+":ref:refs/heads/main", "repo:"+repository+":ref:refs/heads/x?")
		callers = append(callers, "github-repository:"+repository)
	}
	// the repositories in the order of the members, which the subject
	// keeps as it renders them: in the order of their text, where the
	// colon after a repository's name comes after every digit
	slices.SortFunc(callers, func(a, b string) int { return strings.Compare(a+":", b+":") })
	want["1/0"] = "outsider exact github/branch-pattern " + strings.Join(callers, ",") + " branch-pattern"
	raw, err := json.Marshal(subject)
	if err != nil {
		t.Fatal(err)
	}
	document := githubLike(string(raw))
	start := time.Now()
	done := make(chan []byte, 1)
	go func() { done <- AdmitsFor([]byte(document), nil) }()
	select {
	case <-time.After(bound):
		t.Fatalf("%d repositories, %d bytes: no answer in %s", repositories, len(document), bound)
	case answer := <-done:
		took := time.Since(start)
		if got := githubRead(t, answer); !maps.Equal(got, want) {
			t.Errorf("%d repositories: %.300v, want each a branch pattern", repositories, got)
		}
		t.Logf("%d repositories, %d bytes: answered in %s", repositories, len(document), took.Round(time.Microsecond))
	}
}

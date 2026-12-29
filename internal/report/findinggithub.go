package report

import (
	"slices"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/replace"
	"github.com/CloudArq-net/cloudarq/internal/ring"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// GitHub's subject, sub, in its default form, as GitHub's OIDC reference
// (https://docs.github.com/en/actions/reference/security/oidc) writes it
// for a run of the repository ORG-NAME/REPO-NAME:
//
//	repo:ORG-NAME/REPO-NAME:environment:ENVIRONMENT-NAME  the job references an environment
//	repo:ORG-NAME/REPO-NAME:pull_request                  a pull request event, and no environment
//	repo:ORG-NAME/REPO-NAME:ref:refs/heads/BRANCH-NAME    a branch, and neither
//	repo:ORG-NAME/REPO-NAME:ref:refs/tags/TAG-NAME        a tag, and neither
//
// In its words: "The subject claim includes the environment name when the
// job references an environment."; "The subject claim includes the
// pull_request string when the workflow is triggered by a pull request
// event, but only if the job doesn't reference an environment."; "The
// subject claim includes the branch name of the workflow, but only if the
// job doesn't reference an environment, and if the workflow is not
// triggered by a pull request event.", and the same of the tag name. "Any
// : within the metadata values will be replaced with %3A in the subject
// claim", so no name the subject holds after the repository holds a colon.
//
// Its immutable form writes the owner and the repository each with its id,
// as "repo:octo-org@123456/octo-repo@456789:ref:refs/heads/main", and
// "repositories created after July 15, 2026 now use an immutable default
// subject format that includes both the owner ID and repository ID". "The
// @ separator is used between names and IDs because @ cannot appear in
// GitHub usernames or repository names."
//
// An owner may customise the subject: "Customizing the claims results in a
// new format for the entire sub claim". The rules below read the default
// form and the immutable one, and no other: a subject written for a
// customised form, as "repository_owner:acme", meets none of them, which
// says nothing of how narrow it is.
const (
	subjectLead     = "repo:"
	refTail         = ":ref:"
	branchRefs      = "refs/heads/"
	branchTail      = refTail + branchRefs
	environmentTail = ":environment:"
	pullRequestTail = ":pull_request"
)

// The claims a GitHub way in's term may constrain for the rules below to
// read it: its subject, and the audience, which every token of a run asks
// for alike. A term constraining any other claim, repository_owner_id,
// ref, job_workflow_ref, environment or actor among them, may narrow or
// empty what its subject admits, and the rules do not decide it.
const (
	subClaim eval.ClaimKey = "sub"
	audClaim eval.ClaimKey = "aud"
)

// The characters of an owner's name and a repository's, as the issuers
// census states them for GitHub (owner_charset, repository_charset): an
// owner's, letters, digits and dashes, and the underscore GitHub adds to a
// managed user's name; a repository's, as GitHub's page on creating one
// says (https://docs.github.com/en/repositories/creating-and-managing-repositories/creating-a-new-repository),
// "can only contain ASCII letters, digits, and the characters ., -, and _".
const (
	ownerCharacters      = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	repositoryCharacters = ownerCharacters + "."
)

// The refs a GitHub way in admits, beside not-known and not-read.
const (
	refsAnyBranch     = "any-branch"
	refsBranchPattern = "branch-pattern"
)

// githubWay is the subject of a GitHub way in the rules below read, and its
// members, each pattern or value of a list, or the subject itself: read is
// true only for a way in of GitHub's issuer pinned to an owner, outsider or
// yours, whose term constrains its subject and no claim but it and the
// audience, of a grant with no caveat, which could be a condition nobody
// read, in a policy with no Deny of GitHub's tokens, and none the parser
// could not read whole, which it does not apply, and which may be one of
// them: either may refuse some of the runs the subject admits, and the
// rules say what every run of a kind gets, or that a run the policy does
// not write does, and do not subtract a Deny from either. A Deny read
// exactly that refuses no token, as one on aud "" alone, refuses none of
// those runs, and does not count.
func githubWay(w *wayIn) (subject eval.StringSet, members []eval.Shape, read bool) {
	terms := w.grant.Admits.Terms()
	pinned := w.pop.Place == ring.Outsider || w.pop.Place == ring.Yours
	denied := slices.ContainsFunc(w.refusals, func(d trust.Grant) bool {
		return (d.Issuer == w.grant.Issuer || !d.Exact()) && !(d.Exact() && d.Admits.IsEmpty())
	})
	if w.grant.Issuer != narrowIssuer || !pinned || denied || w.pop.Term < 0 || w.pop.Term >= len(terms) || len(w.grant.Admits.Caveats()) > 0 {
		return nil, nil, false
	}
	term := terms[w.pop.Term]
	subject, read = term[subClaim]
	for claim := range term {
		read = read && (claim == subClaim || claim == audClaim)
	}
	shape := eval.ShapeOf(subject)
	members = []eval.Shape{shape}
	if shape.Kind == eval.ShapeUnion {
		members = shape.Members
	}
	return subject, members, read
}

// githubReading is what the rules about a GitHub subject read of a way in,
// read once for it (readGitHub), whichever rules and inputs ask: whether
// its subject is read (githubWay); the owners each of whose repositories it
// lets in (repositoryOpenOwners); whether a member lets in every branch of
// every repository of an owner; and the repositories whose every branch,
// or a branch the policy does not write, it lets in.
type githubReading struct {
	read          bool
	openOwners    []string
	everyBranch   bool
	branchOpen    []string
	branchPattern []string
}

// readGitHub is the reading of a way in, the zero reading where githubWay
// does not read its subject.
func readGitHub(w *wayIn) githubReading {
	subject, members, read := githubWay(w)
	if !read {
		return githubReading{}
	}
	repositories := namedRepositories(members)
	r := githubReading{read: true, branchOpen: branchOpenRepositories(members, repositories), branchPattern: branchPatternRepositories(subject, members, repositories)}
	r.openOwners, r.everyBranch = repositoryOpenOwners(members)
	return r
}

// githubAnyRepository is RuleGitHubAnyRepository: a GitHub way in one of
// whose members leaves the repository of an owner it names to a wildcard.
func githubAnyRepository(w *wayIn) bool {
	return len(w.github.openOwners) > 0
}

// repositoryOpenOwners are the owners githubAnyRepository names, each once,
// in the order of the members that name them, and whether one of the
// members lets in every branch of every repository of its owner.
func repositoryOpenOwners(members []eval.Shape) (owners []string, everyBranch bool) {
	for _, m := range members {
		owner, every, open := repositoryOpen(m)
		if open && !slices.Contains(owners, owner) {
			owners = append(owners, owner)
		}
		everyBranch = everyBranch || every
	}
	return owners, everyBranch
}

// repositoryOpen reads a member as "repo:" OWNER "/" W C: a pattern whose
// literal start closes an owner's name, as GitHub writes one, with or
// without its id, and leaves the repository to W, a run of wildcards with a
// * in it and at most one ?, which admits every repository's name, since
// none is empty, and any run of characters after it. C is the rest:
// nothing, which admits every run of every repository of the owner; or a
// tail that admits the end of one GitHub writes after a repository, a
// witness from tailWitnessed, so that "repo:" OWNER "/" X T, for every
// repository X, is a run W C admits, W taking X and the start of T. every
// is true where C is nothing or admits ":ref:refs/heads/" B for every
// branch B, as its rests after that lead prove it (everyBranchAdmitted),
// and then the member is open too. A tail that admits the end of none
// GitHub writes, or that the witnesses miss, leaves the member unread,
// never read as narrow.
func repositoryOpen(m eval.Shape) (owner string, every, open bool) {
	if m.Kind != eval.ShapeGlob {
		return "", false, false
	}
	literal := eval.LiteralPrefix(m.Text)
	owner, named := strings.CutPrefix(literal, subjectLead)
	owner, closed := strings.CutSuffix(owner, "/")
	rest := m.Text[len(literal):]
	tail := rest
	for tail != "" && (tail[0] == '*' || tail[0] == '?') {
		tail = tail[1:]
	}
	wildcards := rest[:len(rest)-len(tail)]
	if !named || !closed || !partWritten(owner, ownerCharacters) || !strings.Contains(wildcards, "*") || strings.Count(wildcards, "?") > 1 {
		return "", false, false
	}
	every = tail == "" || everyBranchAdmitted(rests(tail, branchTail))
	return owner, every, every || tailWitnessed(tail)
}

// subjectLeads are what GitHub's default subject writes after a repository
// before a name: an environment's, a branch's ref, a tag's; and
// pull_request, which a name never follows.
var subjectLeads = []string{environmentTail, branchTail, refTail + "refs/tags/", pullRequestTail}

// tailWitnessed reports whether tail, which begins with no wildcard,
// admits the end of a tail GitHub writes after every repository alike: a
// witness lead+name, written (tailWritten), whose end from some point of
// lead, or from its name, tail admits, as eval decides it: only Inside is
// a proof. The end from a point of lead is that end of lead and a name
// filled in from a pattern it leaves (rests); a name alone is one filled
// in from tail, after lead and after lead and an x, so that a ref's name
// need not begin with what tail begins with. What comes before the end is
// the repository's wildcard's, with the repository's name.
func tailWitnessed(tail string) bool {
	glob := eval.Glob(tail)
	admits := func(witness, end string) bool {
		return tailWritten(witness) && eval.Decide(glob, end) == eval.Inside
	}
	for _, lead := range subjectLeads {
		for i := range len(lead) {
			for _, rest := range rests(tail, lead[i:]) {
				for _, name := range filled(rest) {
					if admits(lead+name, lead[i:]+name) {
						return true
					}
				}
			}
		}
		for _, name := range filled(tail) {
			if admits(lead+name, name) || admits(lead+"x"+name, name) {
				return true
			}
		}
	}
	return false
}

// filled is pattern with every ? an x and every * nothing, then with every
// * an x: two values the pattern admits, the shortest and one longer.
func filled(pattern string) []string {
	x := strings.ReplaceAll(pattern, "?", "x")
	return []string{strings.ReplaceAll(x, "*", ""), strings.ReplaceAll(x, "*", "x")}
}

// tailWritten reports whether tail is what GitHub's default subject holds
// after a repository: a branch's or a tag's ref, one GitHub writes a run on
// (writtenRef), an environment's name, which holds no colon, or
// pull_request.
func tailWritten(tail string) bool {
	if ref, ok := strings.CutPrefix(tail, refTail); ok {
		return !strings.HasPrefix(ref, pullRefs) && writtenRef(ref)
	}
	if environment, ok := strings.CutPrefix(tail, environmentTail); ok {
		return environment != "" && !strings.Contains(environment, ":")
	}
	return tail == pullRequestTail
}

// githubAnyBranch is RuleGitHubAnyBranch: a GitHub way in one of whose
// members leaves every branch of a repository it names to a wildcard.
func githubAnyBranch(w *wayIn) bool {
	return len(w.github.branchOpen) > 0
}

// branchOpenRepositories are the repositories githubAnyBranch names, each
// once, in the order of the members that name them (namedRepositories):
// each whose every branch the subject admits, as the rests of its members
// after the repository's branch lead prove it (everyBranchAdmitted), one
// member alone or several together.
func branchOpenRepositories(members []eval.Shape, repositories []string) []string {
	var out []string
	for _, repository := range repositories {
		lead := subjectLead + repository + branchTail
		if everyBranchAdmitted(leadRests(membersAfter(members, lead), lead)) {
			out = append(out, repository)
		}
	}
	return out
}

// everyBranchAdmitted reports whether patterns, what a branch must match
// for one of the members to admit a run on it, admit every branch together,
// none of which is empty. A pattern of wildcards alone admits every value
// of as many characters as its ?s, and of more where it holds a *; one
// that holds any other character admits no value that lacks it, and is not
// counted, so a branch of other characters, of a length no pattern of
// wildcards admits, is admitted by none. Every branch is admitted where
// some pattern of wildcards holds a *, and every length from 1 to its ?s
// is one a pattern admits.
func everyBranchAdmitted(patterns []string) bool {
	from := -1
	var lengths []int
	for _, p := range patterns {
		if !madeOf(p, "*?") {
			continue
		}
		n := strings.Count(p, "?")
		switch {
		case !strings.Contains(p, "*"):
			lengths = append(lengths, n)
		case from < 0 || n < from:
			from = n
		}
	}
	if from < 0 {
		return false
	}
	for l := 1; l < from; l++ {
		if !slices.Contains(lengths, l) {
			return false
		}
	}
	return true
}

// githubBranchPattern is RuleGitHubBranchPattern: a GitHub way in whose
// subject admits a run on a branch of a repository it names that the
// policy does not write.
func githubBranchPattern(w *wayIn) bool {
	return len(w.github.branchPattern) > 0
}

// branchPatternRepositories are the repositories githubBranchPattern names,
// each once, in the order of the members that name them (namedRepositories).
// A repository's branch counts where it is a witness: a branch filled in
// from a pattern a member leaves after the repository's branch lead
// (leadRests), on which GitHub writes a run (writtenRef), that no member
// writes after that lead (branchesWritten), and whose run the subject
// admits, as eval decides it: only Inside is a proof.
func branchPatternRepositories(subject eval.StringSet, members []eval.Shape, repositories []string) []string {
	var out []string
	for _, repository := range repositories {
		lead := subjectLead + repository + branchTail
		after := membersAfter(members, lead)
		written := branchesWritten(after, lead)
		witness := func(b string) bool {
			return writtenRef(branchRefs+b) && !slices.Contains(written, b) && eval.Decide(subject, lead+b) == eval.Inside
		}
		for _, rest := range leadRests(after, lead) {
			if slices.ContainsFunc(fillings(rest, len(written)+1), witness) {
				out = append(out, repository)
				break
			}
		}
	}
	return out
}

// namedRepositories are the repositories the members name, each once, in
// the order of the members: what a member writes after "repo:", up to the
// colon that closes it, where no wildcard comes before that colon and it is
// a repository as GitHub writes one (repositoryWritten). A member that
// begins a repository's name and leaves the rest to a wildcard, as
// "repo:acme/app*", names none: it is a pattern of repositories.
func namedRepositories(members []eval.Shape) []string {
	var out []string
	for _, m := range members {
		rest, named := strings.CutPrefix(m.Text, subjectLead)
		end := strings.IndexAny(rest, ":*?")
		if (m.Kind == eval.ShapeExact || m.Kind == eval.ShapeGlob) && named && end >= 0 && rest[end] == ':' && repositoryWritten(rest[:end]) && !slices.Contains(out, rest[:end]) {
			out = append(out, rest[:end])
		}
	}
	return out
}

// membersAfter are the members that may admit a value beginning with
// lead, in their order: an exact member that begins with it, and a glob
// whose literal start (eval.LiteralPrefix) and lead agree as far as both
// go. No other member has a rest after lead (rests) or writes a branch
// after it, since a character of its literal start differs from lead's,
// so the rests and branches of these are those of every member, read
// without a member that cannot hold one.
func membersAfter(members []eval.Shape, lead string) []eval.Shape {
	var out []eval.Shape
	for _, m := range members {
		switch m.Kind {
		case eval.ShapeExact:
			if strings.HasPrefix(m.Text, lead) {
				out = append(out, m)
			}
		case eval.ShapeGlob:
			if literal := eval.LiteralPrefix(m.Text); strings.HasPrefix(lead, literal) || strings.HasPrefix(literal, lead) {
				out = append(out, m)
			}
		}
	}
	return out
}

// leadRests are the patterns a branch b must match for a glob member to
// admit lead+b, each a rest of the member after lead (rests) that holds a
// wildcard, in the order of the members.
func leadRests(members []eval.Shape, lead string) []string {
	var out []string
	for _, m := range members {
		if m.Kind != eval.ShapeGlob {
			continue
		}
		for _, rest := range rests(m.Text, lead) {
			if strings.ContainsAny(rest, "*?") {
				out = append(out, rest)
			}
		}
	}
	return out
}

// branchesWritten are the branches the members write after lead: the rest
// of an exact member that begins with lead, and a rest of a glob member
// after it that holds no wildcard, as "main" of
// "repo:acme/ap*:ref:refs/heads/main" after "repo:acme/app:ref:refs/heads/".
func branchesWritten(members []eval.Shape, lead string) []string {
	var out []string
	for _, m := range members {
		switch m.Kind {
		case eval.ShapeExact:
			if b, ok := strings.CutPrefix(m.Text, lead); ok {
				out = append(out, b)
			}
		case eval.ShapeGlob:
			for _, rest := range rests(m.Text, lead) {
				if !strings.ContainsAny(rest, "*?") {
					out = append(out, rest)
				}
			}
		}
	}
	return out
}

// rests are the patterns a value v must match for pattern, a StringLike
// pattern, to match prefix+v: pattern from each point it can reach having
// matched prefix, a * matching any run of characters and a ? any one, as
// eval.Glob reads them, character by character. prefix+v matches pattern
// exactly where v matches one of them.
func rests(pattern, prefix string) []string {
	p := []rune(pattern)
	reach := make([]bool, len(p)+1)
	reach[0] = true
	past := func() {
		for i, r := range p {
			reach[i+1] = reach[i+1] || reach[i] && r == '*'
		}
	}
	past()
	for _, c := range prefix {
		next := make([]bool, len(p)+1)
		for i, r := range p {
			if reach[i] {
				next[i] = next[i] || r == '*'
				next[i+1] = next[i+1] || r == '?' || r == c
			}
		}
		reach = next
		past()
	}
	var out []string
	for i := range reach {
		if reach[i] {
			out = append(out, string(p[i:]))
		}
	}
	return out
}

// fillingCharacters are the characters fillings puts for a wildcard, each
// a character a branch's name may hold.
const fillingCharacters = "xyzabcdefghijklmnopqrstuvw0123456789"

// fillings are values of pattern: for each of the first n characters of
// fillingCharacters, at most all of them, pattern with every ? and every *
// that character; then the same with every * nothing. Where pattern holds
// a wildcard, the first n differ from each other, so a list of n-1
// branches holds at most n-1 of them.
func fillings(pattern string, n int) []string {
	n = min(n, len(fillingCharacters))
	var out []string
	for _, star := range []bool{true, false} {
		for _, c := range fillingCharacters[:n] {
			filler := ""
			if star {
				filler = string(c)
			}
			out = append(out, replace.All(pattern, [2]string{"?", string(c)}, [2]string{"*", filler}))
		}
	}
	return out
}

// refsOf is which refs a GitHub way in admits, for one that meets a rule
// about its subject: any-branch where the subject admits every branch of a
// repository it names (githubAnyBranch), or a member every branch of every
// repository of an owner, as repositoryOpen reads "repo:acme/*" and
// "repo:acme/*:*"; branch-pattern where a branch the policy does not write
// is admitted; and not-known where neither is shown, which never says the
// refs are narrow.
func refsOf(r githubReading) string {
	switch {
	case r.everyBranch || len(r.branchOpen) > 0:
		return refsAnyBranch
	case len(r.branchPattern) > 0:
		return refsBranchPattern
	}
	return inputNotKnown
}

// partWritten reports whether part is an owner or a repository as GitHub's
// subject writes it: a name of characters alone, with its id after an @
// in the immutable form, a decimal number (decimalID).
func partWritten(part, characters string) bool {
	name, id, withID := strings.Cut(part, "@")
	return name != "" && madeOf(name, characters) && (!withID || decimalID(id))
}

// repositoryWritten reports whether repository is owner/name as GitHub's
// subject writes it: each part written (partWritten), and each with its
// id, as the immutable form writes them, or neither.
func repositoryWritten(repository string) bool {
	owner, name, found := strings.Cut(repository, "/")
	return found && partWritten(owner, ownerCharacters) && partWritten(name, repositoryCharacters) && strings.Contains(owner, "@") == strings.Contains(name, "@")
}

// The callers of the rules about a GitHub subject: each owner whose every
// repository is let in, or each repository whose branches are.
func anyRepositoryCallers(w *wayIn) []Caller {
	return githubCallers(callerGitHubOwner, w.github.openOwners)
}

func anyBranchCallers(w *wayIn) []Caller {
	return githubCallers(callerGitHubRepository, w.github.branchOpen)
}

func branchPatternCallers(w *wayIn) []Caller {
	return githubCallers(callerGitHubRepository, w.github.branchPattern)
}

// githubCallers are callers of one kind, one for each value.
func githubCallers(kind string, values []string) []Caller {
	out := make([]Caller, len(values))
	for i := range values {
		out[i] = Caller{Kind: kind, Value: &values[i]}
	}
	return out
}

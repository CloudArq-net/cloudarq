package ring

import (
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode"

	"pgregory.net/rapid"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// The soundness oracle: for every generated grant, every alternative placed
// outsider or yours with owners O, and every token minted by construction
// that the alternative admits, the token was minted for an owner in O,
// compared by the platform's rule. An alternative placed yours is held to
// more, since the ring says every token it admits is the user's: the
// token's owner, by name or by id, is one of O marked declared, and one a
// declaration names, read from the declarations as written rather than
// from the classifier's marks. The owner is known because the test minted
// the token, never parsed back from it, and the engine's own witness plays
// no part. A classifier that read repo:acme* as pinning acme meets a token
// minted for acme-evil that the grant admits, and fails here; so does one
// that placed a pin of acme and beta yours with only acme declared, on a
// token minted for beta.

// enoughExamples runs a property over six hundred examples rather than
// rapid's hundred, as the Terraform reader's properties do, so that the
// rarest shapes the counts below insist on are drawn with room to spare.
func enoughExamples(t *testing.T, property func(*rapid.T)) {
	t.Helper()
	for range 6 {
		rapid.Check(t, property)
	}
}

// The universe the generators draw from and the pools mint from. It is
// small on purpose, so that the patterns a generator writes and the tokens
// a pool mints collide.
var (
	universeOwners = []string{"acme", "beta"}
	universeIDs    = map[string]string{"acme": "123456", "beta": "654321"}
	universeRepos  = []repository{{"infra", "456789"}, {"site", "987654"}}
)

type repository struct{ name, id string }

// identity is who a GitHub token is minted for: the repository's owner,
// by name and by id, and the repository, and how it misses the owners the
// pool was minted around, "" when it is one of them under its own id.
type identity struct {
	owner, ownerID string
	repo           repository
	miss           missKind
}

// missKind is how an identity the pool mints misses the owners it was
// minted around. Each kind is the evidence for its own class of defect, so
// the oracle counts the tokens of each it sees admitted: a pool that
// stopped minting one kind would otherwise pass on the others' counts.
type missKind string

const (
	// lookalike is a name imitating an owner's, which an owner glob read as
	// a pin lets in.
	lookalike missKind = "look-alike"
	// reregistered is an owner's name under an id nobody drew: the name
	// released and registered again, which a name pin lets in and an id pin
	// keeps out.
	reregistered missKind = "re-registered"
	// otherID is an owner's name under an id that extends its own, or under
	// an id another owner was pinned by.
	otherID missKind = "another id"
	// stranger is an owner nobody drew.
	stranger missKind = "random"
)

// contexts are the subject tails a pool mints, among them branches whose
// names carry an owner's id or name mid-string: "They can include slash /
// for hierarchical (directory) grouping" (git-check-ref-format).
func contexts() []string {
	out := []string{"ref:refs/heads/main", "environment:prod", "pull_request"}
	out = append(out, foldingTails...)
	for _, owner := range universeOwners {
		out = append(out, "ref:refs/heads/x@"+universeIDs[owner]+"/y", "ref:refs/heads/"+owner+"/x")
	}
	return out
}

// foldingTails are branches whose names hold a letter outside ASCII with
// case variants of its own, each standing where a letter of main or all of
// it would: AWS documents no folding for such a letter, so whether a value
// ignoring case matches a subject holding one is not known.
var foldingTails = []string{
	"ref:refs/heads/mé", "ref:refs/heads/É", "ref:refs/heads/ma\u212An",
	"ref:refs/heads/ſ", "ref:refs/heads/ma\u0131n", "ref:refs/heads/maiß",
}

// truth is what the oracle knows of whether AWS admits a value: it does,
// it does not, or which of the two rests on a folding of a letter outside
// ASCII that AWS does not document.
type truth int

const (
	refuses truth = iota
	admits
	undecided
)

// and is the truth of two constraints that must both hold.
func (a truth) and(b truth) truth {
	switch {
	case a == refuses || b == refuses:
		return refuses
	case a == admits && b == admits:
		return admits
	}
	return undecided
}

// or is the truth of two alternatives of which one must hold.
func (a truth) or(b truth) truth {
	switch {
	case a == admits || b == admits:
		return admits
	case a == refuses && b == refuses:
		return refuses
	}
	return undecided
}

// matcher is the oracle's own reading of a constraint on sub, never the
// engine's for a value ignoring case.
type matcher func(sub string) truth

// literally is the truth of an exact value or a pattern, which the engine's
// own matcher decides: it is held to a reference matcher elsewhere.
func literally(s eval.StringSet) matcher {
	return func(sub string) truth {
		if s.Contains(sub) {
			return admits
		}
		return refuses
	}
}

// ignoringCase is the truth of StringEqualsIgnoreCase on an ASCII value: a
// subject that spells it up to ASCII letter case is admitted; one holding a
// letter outside ASCII with case variants of its own, that spells it with
// each such letter read as any run of characters, is undecided, since no
// AWS page says what that letter folds onto; anything else is refused.
func ignoringCase(value string) matcher {
	return func(sub string) truth {
		if asciiEqualFold(sub, value) {
			return admits
		}
		var pattern strings.Builder
		folds := false
		for _, r := range sub {
			switch {
			case r >= 0x80 && hasCase(r):
				pattern.WriteString(".*")
				folds = true
			case 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z':
				pattern.WriteString("[" + string(unicode.ToLower(r)) + string(unicode.ToUpper(r)) + "]")
			default:
				pattern.WriteString(regexp.QuoteMeta(string(r)))
			}
		}
		if folds && regexp.MustCompile(`^(?s:`+pattern.String()+`)$`).MatchString(value) {
			return undecided
		}
		return refuses
	}
}

// hasCase reports whether any of the toolchain's case mappings relates r
// to another rune.
func hasCase(r rune) bool {
	return unicode.ToUpper(r) != r || unicode.ToLower(r) != r || unicode.SimpleFold(r) != r
}

// asciiEqualFold reports whether a and b are one string up to ASCII letter
// case, the only folding AWS documents. strings.EqualFold also folds the
// Kelvin sign onto k and the long s onto s.
func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}

// subjects are every subject a GitHub identity can be issued, in every form
// the census records, plus the ones any identity can have: a called public
// workflow's, a custom property's, and the free subjects drawn for the
// grant.
func (id identity) subjects(free []string) []string {
	var out []string
	for _, ctx := range contexts() {
		out = append(out,
			"repo:"+id.owner+"/"+id.repo.name+":"+ctx,
			"repo:"+id.owner+"@"+id.ownerID+"/"+id.repo.name+"@"+id.repo.id+":"+ctx)
	}
	out = append(out,
		"repository_owner:"+id.owner, "repository_owner:"+id.owner+":environment:prod",
		"repository_owner_id:"+id.ownerID, "repository_owner_id:"+id.ownerID+":environment:prod",
		"repository_id:"+id.repo.id+":ref:refs/heads/main",
		"repo_property_workspace_id:ws-abc123")
	for _, owner := range universeOwners {
		out = append(out, "job_workflow_ref:"+owner+"/deploy/.github/workflows/deploy.yml@refs/heads/main")
	}
	return append(out, free...)
}

// lookalikes are the names that imitate an owner: a case variant, one
// appended to, one inserted into, one truncated and one with its last
// character replaced.
func lookalikes(owner string) []string {
	if owner == "" {
		return nil
	}
	half := len(owner) / 2
	return []string{
		strings.ToUpper(owner), strings.ToUpper(owner[:1]) + owner[1:],
		owner + "-evil", owner + "x",
		owner[:half] + "-" + owner[half:],
		owner[:len(owner)-1],
		owner[:len(owner)-1] + "x",
	}
}

// pool mints the identities a grant's tokens are checked against: the
// universe's owners and the owners the classifier named, every look-alike
// of each, a random owner, each name under another id (a name released
// and re-registered) and under an id that extends its own.
func pool(t *rapid.T, named []Owner) []identity {
	names := slices.Clone(universeOwners)
	ids := map[string]string{}
	for k, v := range universeIDs {
		ids[k] = v
	}
	extraIDs := []string{}
	extraRepos := slices.Clone(universeRepos)
	for _, o := range named {
		switch {
		case o.Scope == ScopeOwner && o.Kind == KindName:
			names = append(names, o.Value)
		case o.Scope == ScopeOwner && o.Kind == KindID:
			extraIDs = append(extraIDs, o.Value, o.Value+"7")
			if o.Name != "" {
				names = append(names, o.Name)
			}
		case o.Scope == ScopeRepository && o.Kind == KindName:
			owner, repo, _ := strings.Cut(o.Value, "/")
			names = append(names, owner)
			extraRepos = append(extraRepos, repository{repo, "111"})
		case o.Scope == ScopeRepository && o.Kind == KindID:
			extraRepos = append(extraRepos, repository{"r" + o.Value, o.Value}, repository{"s", o.Value + "7"})
		}
	}
	random := rapid.StringMatching(`[a-z][a-z0-9-]{0,6}`).Draw(t, "random owner")
	var out []identity
	seen := map[string]bool{}
	add := func(owner, ownerID string, miss missKind) {
		for _, r := range extraRepos {
			key := owner + "\x00" + ownerID + "\x00" + r.name + "\x00" + r.id
			if !seen[key] {
				seen[key] = true
				out = append(out, identity{owner, ownerID, r, miss})
			}
		}
	}
	for _, name := range slices.Compact(slices.Sorted(slices.Values(names))) {
		own := ids[name]
		if own == "" {
			own = "100000"
		}
		add(name, own, "")
		add(name, "999999", reregistered)
		add(name, own+"7", otherID)
		for _, id := range extraIDs {
			if id != own {
				add(name, id, otherID)
			}
		}
		for _, l := range lookalikes(name) {
			add(l, own, lookalike)
			add(l, "999999", lookalike)
		}
	}
	add(random, "424242", stranger)
	return out
}

// token is a GitHub token minted for id with sub as its subject; every
// claim the minter chooses carries the value the grant constrains it to,
// so that only the claims naming a tenant decide who is admitted.
func (id identity) token(sub string, chosen map[trust.ClaimKey]string) map[trust.ClaimKey]string {
	tok := map[trust.ClaimKey]string{
		"sub":                 sub,
		"repository_owner":    id.owner,
		"repository_owner_id": id.ownerID,
		"repository":          id.owner + "/" + id.repo.name,
		"repository_id":       id.repo.id,
	}
	for k, v := range chosen {
		tok[k] = v
	}
	return tok
}

// in reports whether id is one of the owners, compared by GitHub's rule as
// the facts record it: names exactly unless the census says otherwise, ids
// exactly.
func (id identity) in(owners []Owner, ignoreCase bool) bool {
	for _, o := range owners {
		switch {
		case o.Scope == ScopeOwner && o.Kind == KindName && (id.owner == o.Value || ignoreCase && asciiEqualFold(id.owner, o.Value)):
			return true
		case o.Scope == ScopeOwner && o.Kind == KindID && id.ownerID == o.Value:
			return true
		case o.Scope == ScopeRepository && o.Kind == KindName && id.owner+"/"+id.repo.name == o.Value:
			return true
		case o.Scope == ScopeRepository && o.Kind == KindID && id.repo.id == o.Value:
			return true
		}
	}
	return false
}

// declaredBy reports whether a declaration names id's owner as the
// user's, by the owner's name, compared by GitHub's rule as the facts
// record it, or by its id. Only a GitHub declaration carries either.
func (id identity) declaredBy(declared []Declaration, ignoreCase bool) bool {
	for _, d := range declared {
		switch {
		case d.Name != "" && (id.owner == d.Name || ignoreCase && asciiEqualFold(id.owner, d.Name)):
			return true
		case d.ID != "" && id.ownerID == d.ID:
			return true
		}
	}
	return false
}

// declaredOwners are the owners the classifier marked declared, which are
// the ones a ring of the user's own names.
func declaredOwners(owners []Owner) []Owner {
	var out []Owner
	for _, o := range owners {
		if o.Declared {
			out = append(out, o)
		}
	}
	return out
}

// declarationsText is declarations as a failure prints them.
func declarationsText(declared []Declaration) string {
	parts := make([]string, len(declared))
	for i, d := range declared {
		parts[i] = d.String()
	}
	return strings.Join(parts, " ")
}

// witness is a string the pattern matches: each star deleted and each
// question mark a letter.
func witness(pattern string) string {
	return strings.ReplaceAll(strings.ReplaceAll(pattern, "*", ""), "?", "x")
}

// subjectDraw is one alternative of a generated subject constraint, and
// what the generator knows of it by construction: whether it imitates an
// owner without pinning one, whether any identity at all can be issued
// a subject it matches, and whether it is a value holding a * or a ?,
// which AWS compares as written, so that it may admit nobody.
type subjectDraw struct {
	set      eval.StringSet
	nearMiss bool
	imitates string
	free     string // a subject any identity can be issued, "" when none
	bound    bool
	// match is the oracle's own reading of the constraint, nil when it is
	// not read, as for a value ignoring case that holds a letter outside
	// ASCII with case variants, whose set says nothing of what it admits.
	match matcher
	// fold is the reason of the Unknown the engine met two constraints in
	// where neither was one, which the parser records in a caveat on the
	// claim, and "" where they met in no such Unknown.
	fold string
}

// known is what the draw is: a subject that pins an owner, a pattern that
// imitates an owner's pin, or a subject no recorded form leads, and
// whether it is a bound.
func (s subjectDraw) known() subjectKnown {
	if s.match == nil {
		return subjectKnown{}
	}
	return subjectKnown{pins: !s.nearMiss, imitation: s.nearMiss && s.free == "", unled: s.free != "", bound: s.bound}
}

// subjectKnown is what the generator knows of a subject constraint by
// construction: whether it pins an owner, and which kinds of near miss, a
// constraint that reads like a pin and pins nobody, reach what it admits.
// The two kinds are told apart because each stands for its own class of
// defect: a pattern imitating an owner (repo:acme*, repo:acm?/*) for the
// owner glob, a subject no form leads (a called workflow's) for the
// literals that never pin. Counted together, a generator that stopped
// drawing one kind would pass on the other's count. A bound is a
// constraint that may admit nobody, which no place it reaches is exact
// about.
type subjectKnown struct{ pins, imitation, unled, bound bool }

// or is what is known of a union: it pins when both sides do, a near miss
// on either side reaches it, and it is a bound when both sides are, since
// one that is not may admit somebody.
func (a subjectKnown) or(b subjectKnown) subjectKnown {
	return subjectKnown{pins: a.pins && b.pins, imitation: a.imitation || b.imitation, unled: a.unled || b.unled, bound: a.bound && b.bound}
}

// and is what is known of an intersection: it pins when either side does,
// since the other only narrows, a near miss reaches it only through both
// sides, and it is a bound when either side is, since what it admits is
// among what that side admits.
func (a subjectKnown) and(b subjectKnown) subjectKnown {
	return subjectKnown{pins: a.pins || b.pins, imitation: a.imitation && b.imitation, unled: a.unled && b.unled, bound: a.bound || b.bound}
}

// genSubject draws one alternative of a sub constraint: most often a form
// that pins an owner of the universe, often a near miss that imitates one,
// sometimes a subject no recorded form leads, and, where bounds is set, a
// value holding a * or a ? that a form reads, which is a bound, or a value
// or a bound matched ignoring case, and a subject holding a letter outside
// ASCII with case variants of its own: exact, ignoring case, or exact and
// met with the same subject's main branch ignoring case, which is a bound
// since whether AWS folds the letter onto main's is not documented.
func genSubject(t *rapid.T, bounds bool) subjectDraw {
	owner := rapid.SampledFrom(universeOwners).Draw(t, "owner")
	id := universeIDs[owner]
	repo := rapid.SampledFrom(universeRepos).Draw(t, "repo")
	pinning := []string{
		"repo:" + owner + "/*", "repo:" + owner + "/" + repo.name + ":*", "repo:" + owner + "@*/*",
		"repo:" + owner + "@" + id + "/*", "repo:" + owner + "@" + id[:3] + "*", "repo:" + owner + "/*:ref:refs/heads/main",
		"repository_owner:" + owner + ":*", "repository_owner_id:" + id + ":*", "repository_id:" + repo.id + ":*",
	}
	exact := []string{
		"repo:" + owner + "/" + repo.name + ":ref:refs/heads/main",
		"repo:" + owner + "@" + id + "/" + repo.name + "@" + repo.id + ":ref:refs/heads/main",
		"repository_owner:" + owner, "repository_owner_id:" + id,
	}
	bound := []string{"repo:" + owner + "@*/*", "repo:" + owner + "@??????/" + repo.name + "@??????:ref:refs/heads/main"}
	nearMisses := []string{
		"repo:" + owner + "*", "repo:" + owner[:len(owner)-1] + "?/*", "repo:" + owner[:1] + "*/*",
		"repo:*@" + id + "/*", "repo:*/" + repo.name + ":*", "*" + owner + "/*", "repo:" + owner + "-*",
		"repository_owner:" + owner + "*", "repository_owner_id:" + id[:3] + "*", "repo:*", "rep*",
	}
	free := []string{
		"job_workflow_ref:" + owner + "/deploy/*", "repo_property_owner:" + owner,
		"job_workflow_ref:" + owner + "/deploy/.github/workflows/deploy.yml@refs/heads/main", "foo:" + owner + "/" + repo.name,
	}
	folding := "repo:" + owner + "/" + repo.name + ":" + rapid.SampledFrom(foldingTails).Draw(t, "folding tail")
	main := "repo:" + owner + "/" + repo.name + ":ref:refs/heads/main"
	shapes := 9
	if bounds {
		shapes = 15
	}
	literal := func(s eval.StringSet) subjectDraw { return subjectDraw{set: s, match: literally(s)} }
	switch rapid.IntRange(0, shapes).Draw(t, "shape") {
	case 0, 1, 2:
		return literal(eval.Glob(rapid.SampledFrom(pinning).Draw(t, "pinning")))
	case 3, 4:
		return literal(eval.Exact(rapid.SampledFrom(exact).Draw(t, "exact")))
	case 5, 6, 7:
		d := literal(eval.Glob(rapid.SampledFrom(nearMisses).Draw(t, "near miss")))
		d.nearMiss, d.imitates = true, owner
		return d
	case 10:
		d := literal(eval.Exact(rapid.SampledFrom(bound).Draw(t, "bound")))
		d.bound = true
		return d
	case 11:
		v := rapid.SampledFrom(exact).Draw(t, "exact ignoring case")
		return subjectDraw{set: eval.IgnoringCase(v), match: ignoringCase(v)}
	case 12:
		v := rapid.SampledFrom(bound).Draw(t, "bound ignoring case")
		return subjectDraw{set: eval.IgnoringCase(v), bound: true, match: ignoringCase(v)}
	case 13:
		return literal(eval.Exact(folding))
	case 14:
		return subjectDraw{set: eval.IgnoringCase(folding)}
	case 15:
		folded := literal(eval.Exact(folding)).match
		set := eval.Exact(folding).Meet(eval.IgnoringCase(main))
		return subjectDraw{set: set, bound: true, match: func(sub string) truth { return folded(sub).and(ignoringCase(main)(sub)) }, fold: eval.Reason(set)}
	}
	s := rapid.SampledFrom(free).Draw(t, "free")
	d := literal(eval.Glob(s))
	d.nearMiss, d.imitates, d.free = true, owner, witness(s)
	return d
}

// githubDraw is a generated GitHub grant and what the generator knows of it.
type githubDraw struct {
	grant  trust.Grant
	terms  []termDraw // per term of the grant's admitted set, in its order
	free   []string
	chosen map[trust.ClaimKey]string
}

// termDraw is what the generator knows of one alternative of a grant by
// construction, never read back from the classifier: whether its subject
// pins an owner and whether a claim does, which kind of near miss reaches
// what it admits with no claim pinning it, the owner the near miss
// imitates, and whether its subject is a bound.
type termDraw struct {
	subjectPins, claimPins bool
	imitation, unled       bool
	imitates               string
	subjectBound           bool
	// subject is the oracle's own reading of the sub constraint, nil when
	// the term has none or it is not read.
	subject matcher
}

func (k termDraw) nearMiss() bool { return k.imitation || k.unled }

// claimDraw is a value a claim naming a tenant is constrained to, and
// whether it pins by construction: a finite set of exact values does, a
// pattern on a claim whose whole value is the tenant never does, and a
// pattern that closes the owner's name at the head of owner/repo does,
// since an owner's name holds no /.
type claimDraw struct {
	set  eval.StringSet
	pins bool
}

// genGitHubGrant draws a GitHub grant of one or two terms: a subject of one
// to three alternatives, joined or met, each drawn as genSubject draws it
// with bounds, and some of the claims that name a tenant or that the
// minter chooses.
func genGitHubGrant(t *rapid.T, bounds bool) githubDraw {
	d := githubDraw{chosen: map[trust.ClaimKey]string{"aud": "sts.amazonaws.com"}}
	var terms []eval.Term
	var drawn []termDraw
	var subjects []matcher
	var folds []string
	for range rapid.IntRange(1, 2).Draw(t, "terms") {
		term := eval.Term{"aud": eval.Exact("sts.amazonaws.com")}
		var subject subjectKnown
		imitated := ""
		if rapid.IntRange(0, 5).Draw(t, "subject") != 0 {
			first := genSubject(t, bounds)
			set, match := first.set, first.match
			if first.fold != "" {
				folds = append(folds, first.fold)
			}
			subject, imitated = first.known(), first.imitates
			if first.free != "" {
				d.free = append(d.free, first.free)
			}
			for range rapid.IntRange(0, 2).Draw(t, "alternatives") {
				next := genSubject(t, bounds)
				if next.free != "" {
					d.free = append(d.free, next.free)
				}
				if next.fold != "" {
					folds = append(folds, next.fold)
				}
				if rapid.Bool().Draw(t, "join") {
					set, subject, match = set.Join(next.set), subject.or(next.known()), eitherMatch(match, next.match)
				} else {
					met := set.Meet(next.set)
					fresh := eval.IsUnknown(met) && !eval.IsUnknown(set) && !eval.IsUnknown(next.set)
					set, subject, match = met, subject.and(next.known()), bothMatch(match, next.match)
					// two constraints that met in an Unknown hold one
					// value or nothing, which is a bound
					if fresh {
						folds, subject.bound = append(folds, eval.Reason(met)), true
					}
				}
				if imitated == "" {
					imitated = next.imitates
				}
			}
			// an unread subject admits every subject, so what was drawn for
			// it no longer says what it admits
			if rapid.IntRange(0, 9).Draw(t, "unread") == 0 {
				set, subject, match = eval.Unknown("not read"), subjectKnown{}, nil
			}
			term["sub"] = set
			subjects = append(subjects, match)
		} else {
			subjects = append(subjects, nil)
		}
		owner := rapid.SampledFrom(universeOwners).Draw(t, "claim owner")
		repo := rapid.SampledFrom(universeRepos).Draw(t, "claim repo")
		claims := map[trust.ClaimKey][]claimDraw{
			"repository_owner":    {{eval.Exact(owner), true}, {eval.Glob(owner + "*"), false}, {eval.Exact(owner).Join(eval.Exact("beta")), true}},
			"repository_owner_id": {{eval.Exact(universeIDs[owner]), true}, {eval.Glob(universeIDs[owner][:3] + "*"), false}},
			"repository": {
				{eval.Exact(owner + "/" + repo.name), true}, {eval.Glob(owner + "/*"), true},
				// a wildcard in the owner part, and an owner that only
				// starts like the one declared, pin nobody declared
				{eval.Glob("*/" + repo.name), false}, {eval.Glob(owner[:2] + "*/" + repo.name), false}, {eval.Exact(owner + "-evil/" + repo.name), true},
			},
			"repository_id": {{eval.Exact(repo.id), true}, {eval.Glob(repo.id + "*"), false}},
		}
		claimPins := false
		for _, claim := range []trust.ClaimKey{"repository_owner", "repository_owner_id", "repository", "repository_id"} {
			if rapid.IntRange(0, 7).Draw(t, "with "+string(claim)) == 0 {
				value := rapid.SampledFrom(claims[claim]).Draw(t, string(claim))
				term[claim], claimPins = value.set, claimPins || value.pins
			}
		}
		if rapid.IntRange(0, 3).Draw(t, "actor") == 0 {
			term["actor_id"] = eval.Exact("583231")
			d.chosen["actor_id"] = "583231"
		}
		if rapid.IntRange(0, 3).Draw(t, "workflow") == 0 {
			term["job_workflow_ref"] = eval.Glob(owner + "/deploy/*")
			d.chosen["job_workflow_ref"] = owner + "/deploy/x"
		}
		terms = append(terms, term)
		drawn = append(drawn, termDraw{
			subjectPins:  subject.pins,
			claimPins:    claimPins,
			imitation:    subject.imitation && !claimPins,
			unled:        subject.unled && !claimPins,
			imitates:     imitated,
			subjectBound: subject.bound,
			subject:      subjects[len(subjects)-1],
		})
	}
	d.grant = grantOf(githubIssuer, terms...)
	// The parser files a caveat on a claim whose constraints met in an
	// Unknown neither was, in its own words, and the grant is then an
	// upper bound on it.
	for _, fold := range folds {
		d.grant.Admits = d.grant.Admits.WithCaveat(eval.Caveat{Claim: "sub", Reason: "the conditions on sub meet where " + fold, Source: "statement[0].Condition"})
	}
	// The admitted set orders its terms by rendering; the generator's
	// knowledge follows each term there.
	for _, term := range d.grant.Admits.Terms() {
		i := slices.IndexFunc(terms, func(u eval.Term) bool { return eval.NewAdmittedSet(u).String() == eval.NewAdmittedSet(term).String() })
		if i < 0 {
			d.terms = append(d.terms, termDraw{})
			continue
		}
		d.terms = append(d.terms, drawn[i])
	}
	return d
}

// eitherMatch is the oracle's reading of a union, and bothMatch of an intersection;
// a side that is not read leaves the whole unread.
func eitherMatch(a, b matcher) matcher {
	if a == nil || b == nil {
		return nil
	}
	return func(sub string) truth { return a(sub).or(b(sub)) }
}

func bothMatch(a, b matcher) matcher {
	if a == nil || b == nil {
		return nil
	}
	return func(sub string) truth { return a(sub).and(b(sub)) }
}

// genDeclared draws what the user declared: nothing, or some of the
// universe's owners by name, by id, or by both.
func genDeclared(t *rapid.T) []Declaration {
	var lines []string
	for _, owner := range universeOwners {
		switch rapid.IntRange(0, 5).Draw(t, "declare "+owner) {
		case 0:
			lines = append(lines, "github:"+owner)
		case 1:
			lines = append(lines, "github:@"+universeIDs[owner])
		case 2:
			lines = append(lines, "github:"+owner+"@"+universeIDs[owner])
		}
	}
	d := ReadDeclarations(strings.Join(lines, "\n"))
	if d.Overrun != nil || len(d.Refused) != 0 {
		t.Fatalf("the generator wrote a declaration the parser refused: %+v %v", d.Overrun, d.Refused)
	}
	return d.Owners
}

// soundnessCounts are what one run of the oracle examined. Every count but
// yours and nobody must be above zero, so that the oracle cannot pass by
// examining nothing, and each kind of pin and of near miss is counted on
// its own, so that a generator that stopped drawing one kind cannot pass
// on another's count.
type soundnessCounts struct {
	admitted, nearMissRejected, outsider, platform int
	subjectPinned, claimPinned                     int // tokens held to the owners of an alternative that its subject, or one of its claims, pins by construction
	nearMissDrawn                                  int // alternatives a near miss reaches with no claim pinning them
	imitationForeign, unledForeign                 int // tokens of owners other than the one imitated, admitted by an alternative a near miss of each kind reaches
	lookalikeAdmitted                              int // of the imitation's, those minted for a look-alike (acme-evil for repo:acme*), which the owner glob is caught on
	reregisteredAdmitted                           int // tokens of a name registered again held to the owners of a pinned alternative, which a name pin read as an id pin is caught on
	yoursAdmitted                                  int // tokens an alternative placed yours admits, each held to the declarations, which a pin placed yours with an owner undeclared is caught on
	yours                                          int
	nobody                                         int // grants whose alternatives meet in nothing, which the lattice proves
	boundsHeld, boundsMet                          int // alternatives whose subject is a bound by construction, each held off exact, and of them those whose subject is an intersection
	pinsHeld                                       int // alternatives that pin by construction, each held off the platform, exact, where no condition would confine it
	undecided                                      int // subjects whose admission rests on a folding of a letter outside ASCII that AWS does not document, each held off a sub the engine holds exactly
}

func TestSoundnessOracle(t *testing.T) {
	var c soundnessCounts
	enoughExamples(t, func(t *rapid.T) {
		d := genGitHubGrant(t, true)
		facts := githubFacts()
		facts.Tenancy.NamesIgnoreCase = rapid.IntRange(0, 4).Draw(t, "ignore case") == 0
		declared := genDeclared(t)
		p := Classify(d.grant, facts, declared)
		switch {
		case p.Outcome == Nobody:
			c.nobody++
			return
		case p.Outcome != Placed || len(p.Places) != 1:
			t.Fatalf("a GitHub grant placed %s", p)
		}
		switch p.Places[0] {
		case Outsider:
			c.outsider++
		case Yours:
			c.yours++
		case Platform:
			c.platform++
		}
		terms := d.grant.Admits.Terms()
		for _, pop := range p.Populations {
			term := eval.NewAdmittedSet(terms[pop.Term])
			drawn := d.terms[pop.Term]
			pinned := pop.Place == Outsider || pop.Place == Yours
			// an alternative a condition confines to named owners is at the
			// platform only as an upper bound: exact there says no condition
			// confines it, which is false
			if drawn.subjectPins || drawn.claimPins {
				c.pinsHeld++
				if pop.Place == Platform && pop.State == StateExact {
					t.Fatalf("term %s pins an owner by construction and is placed %s", term, pop)
				}
			}
			// an alternative whose subject is a bound may admit nobody, so no
			// place it reaches is exact
			if drawn.subjectBound {
				c.boundsHeld++
				if eval.ShapeOf(terms[pop.Term]["sub"]).Kind == eval.ShapeIntersection {
					c.boundsMet++
				}
				if pop.State == StateExact {
					t.Fatalf("term %s is a bound on its subject by construction and is placed %s, exact", term, pop)
				}
			}
			if drawn.nearMiss() {
				c.nearMissDrawn++
			} else if !pinned {
				continue
			}
			for _, id := range pool(t, pop.Owners) {
				for _, sub := range id.subjects(d.free) {
					tok := id.token(sub, d.chosen)
					if drawn.subject != nil {
						heldSubject(t, &c, d.grant, terms[pop.Term], drawn.subject, sub)
					}
					admitted := term.Admits(tok)
					if admitted && id.owner != drawn.imitates {
						if drawn.imitation {
							c.imitationForeign++
							if id.miss == lookalike {
								c.lookalikeAdmitted++
							}
						}
						if drawn.unled {
							c.unledForeign++
						}
					}
					if !pinned {
						continue
					}
					if !admitted {
						if id.miss != "" {
							c.nearMissRejected++
						}
						continue
					}
					c.admitted++
					if id.miss == reregistered {
						c.reregisteredAdmitted++
					}
					if drawn.subjectPins {
						c.subjectPinned++
					}
					if drawn.claimPins {
						c.claimPinned++
					}
					if !id.in(pop.Owners, facts.Tenancy.NamesIgnoreCase || matchedIgnoringCase(terms[pop.Term])) {
						t.Fatalf("term %s placed %s with owners [%s] admits a token minted for %+v: %v", term, pop, ownersText(pop.Owners), id, tok)
					}
					if pop.Place != Yours {
						continue
					}
					c.yoursAdmitted++
					if !id.in(declaredOwners(pop.Owners), facts.Tenancy.NamesIgnoreCase) || !id.declaredBy(declared, facts.Tenancy.NamesIgnoreCase) {
						t.Fatalf("term %s placed yours with owners [%s] admits a token minted for %+v, and the declarations are [%s]: %v", term, ownersText(pop.Owners), id, declarationsText(declared), tok)
					}
				}
			}
		}
	})
	if c.admitted == 0 || c.nearMissRejected == 0 || c.outsider == 0 || c.platform == 0 || c.subjectPinned == 0 || c.claimPinned == 0 ||
		c.nearMissDrawn == 0 || c.imitationForeign == 0 || c.unledForeign == 0 || c.lookalikeAdmitted == 0 || c.reregisteredAdmitted == 0 || c.yoursAdmitted == 0 || c.pinsHeld == 0 ||
		c.boundsHeld == 0 || c.boundsMet == 0 || c.undecided == 0 {
		t.Fatalf("%+v; every count but yours and nobody must be positive", c)
	}
	t.Logf("%+v", c)
}

// noNearer reports whether after is where before was, or farther out: a
// place no nearer the user's ring, and, in the same place, no more certain.
func noNearer(before, after Place, was, is State) bool {
	return after < before || after == before && !(was == StateUnknown && is == StateExact)
}

// idsBesideANameFile holds a fixed sample of the GitHub grants drawn when
// the classifier began to read the ids declared and pinned beside an
// owner's name, each with the place the classifier gave it before, at
// 0278252, and the one it gives now.
//
// They were drawn once, as the soundness oracle draws GitHub grants, each
// alternative given beside them no owner-id constraint, the id of acme,
// another id, both, or one nobody read, under each of the three case
// rules, and each owner of the universe declared not at all, by its name,
// by its id alone or by both: twenty thousand grants, rapid's seed 1, with
// 27670 populations. Placed by a build of 0278252 and by this one, 1364
// populations moved out of yours, 465 stayed where they were and became
// unknown, 45 grants were made certain by a population moved out to their
// ring, and none moved inward. The file keeps the first forty of the grants
// that moved a population out of yours, thirty that made one unknown, ten
// made certain, and twenty that moved nothing, a hundred in all, in the
// order drawn. Draws 3 and 464 have moved again since, from an outsider,
// exact, to an outsider, unknown, as the classifier came to read an
// owner's id beside an owner declared by its name alone, which
// anIDBesideANameAloneFile holds; the place before is still 0278252's.
const idsBesideANameFile = "testdata/ids-beside-a-name.jsonl"

// anIDBesideANameAloneFile holds, as idsBesideANameFile does, a fixed
// sample of GitHub grants drawn when the classifier began to read an
// owner's id pinned beside an owner declared by its name alone as one that
// may be that owner's, each with the place a build of 153ad73 gave it and
// the one it gives now.
//
// They were drawn once, by math/rand's seed 1: one or two alternatives,
// each holding aud and, or not, a subject of the legacy form, the id form
// or another, an owner-id constraint of acme's id, another id, two ids, a
// pattern or one nobody read, repository_owner and repository; under each
// of the three case rules; acme and beta each declared not at all, by
// name, by id alone or by both: twenty thousand grants, 29939
// populations. Placed by a build of 153ad73 and by this one, 1493
// populations in 1443 grants stayed where they were and became unknown,
// none moved out of yours, no grant was made certain, and none moved
// inward. The file keeps the first sixty of the grants that made a
// population unknown and the first twenty that moved nothing, eighty in
// all, in the order drawn. Draw 12 has moved since, inward, from an
// outsider, unknown, to an outsider, exact, as the classifier came to
// settle an owner declared by its id alone, github:@654321, by the
// StringLike of 9* on repository_owner_id beside beta's name, read exactly,
// which holds its id out: the owner's ruled exception, as settledByAnID
// recognises it; the place before is still 153ad73's.
const anIDBesideANameAloneFile = "testdata/an-id-beside-a-name-alone.jsonl"

// drawnPlace is a placement as the file writes it: its places, its state,
// each population's place and state, and, of the place now, its text.
type drawnPlace struct {
	Text        string      `json:"text"`
	Places      []string    `json:"places"`
	State       string      `json:"state"`
	Populations [][2]string `json:"populations"`
}

// drawnGitHubGrant is one grant of the file: its alternatives, each claim's
// set written as setWritten reads it, its caveats, the case rule it was
// placed under, as factsUnder reads it, and the declarations beside it.
type drawnGitHubGrant struct {
	Terms    []map[string]json.RawMessage `json:"terms"`
	Caveats  []eval.Caveat                `json:"caveats"`
	Case     int                          `json:"case"`
	Declared []string                     `json:"declared"`
}

// placedBeforeAndNow is one line of the file.
type placedBeforeAndNow struct {
	Draw  int              `json:"draw"`
	Grant drawnGitHubGrant `json:"grant"`
	Base  drawnPlace       `json:"base"`
	Head  drawnPlace       `json:"head"`
}

// setWritten reads a set as the file writes it: "=v" is the value v, "~p"
// the pattern p, "^v" v in any letter case, "?r" a constraint not read for
// the reason r, "*" every value and "0" none; {"or": [...]} and
// {"and": [...]} are the union and the intersection of their members.
func setWritten(t *testing.T, raw json.RawMessage) eval.StringSet {
	t.Helper()
	var text string
	if json.Unmarshal(raw, &text) == nil {
		switch {
		case text == "*":
			return eval.Any()
		case text == "0":
			return eval.None()
		case strings.HasPrefix(text, "="):
			return eval.Exact(text[1:])
		case strings.HasPrefix(text, "~"):
			return eval.Glob(text[1:])
		case strings.HasPrefix(text, "^"):
			return eval.IgnoringCase(text[1:])
		case strings.HasPrefix(text, "?"):
			return eval.Unknown(text[1:])
		}
		t.Fatalf("%s writes no set", raw)
	}
	var node map[string][]json.RawMessage
	if err := json.Unmarshal(raw, &node); err != nil || len(node) != 1 || len(node["or"])+len(node["and"]) < 2 {
		t.Fatalf("%s writes no set: %v", raw, err)
	}
	members, union := node["and"], node["or"] != nil
	if union {
		members = node["or"]
	}
	s := setWritten(t, members[0])
	for _, m := range members[1:] {
		if union {
			s = s.Join(setWritten(t, m))
		} else {
			s = s.Meet(setWritten(t, m))
		}
	}
	return s
}

// placedBeforeAndNowFile reads a file of grants placed before and now.
func placedBeforeAndNowFile(t *testing.T, file string) []placedBeforeAndNow {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var out []placedBeforeAndNow
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var p placedBeforeAndNow
		if err := json.Unmarshal([]byte(line), &p); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		out = append(out, p)
	}
	return out
}

// placeIndex is the place a name writes.
func placeIndex(t *testing.T, name string) Place {
	t.Helper()
	i := slices.Index(placeNames[:], name)
	if i < 0 {
		t.Fatalf("%q names no place", name)
	}
	return Place(i)
}

// stateIndex is the state a name writes.
func stateIndex(t *testing.T, name string) State {
	t.Helper()
	i := slices.Index(stateNames[:], name)
	if i < 0 {
		t.Fatalf("%q names no state", name)
	}
	return State(i)
}

// writtenNow is a placement as the file writes it, but for its text: its
// places, its state and each population's place and state, in term order.
func writtenNow(got Placement) drawnPlace {
	written := drawnPlace{State: got.State.String(), Places: []string{}, Populations: [][2]string{}}
	for _, place := range got.Places {
		written.Places = append(written.Places, place.String())
	}
	for _, pop := range got.Populations {
		written.Populations = append(written.Populations, [2]string{pop.Place.String(), pop.State.String()})
	}
	return written
}

// ringWritten is the ring a placement the file writes is in, or -1.
func ringWritten(t *testing.T, p drawnPlace) Place {
	for _, name := range p.Places {
		if place := placeIndex(t, name); place.Ring() {
			return place
		}
	}
	return -1
}

// TestReadingTheIDsBesideANameOnlyMovesOutward: reading the ids declared
// and pinned beside an owner's name moves a place only outward, from yours
// to an outsider and from exact to unknown, never back. An owner declared
// by its id alone does not say what it is called, so a name pin beside it
// is not shown to be someone else's; and an id pin beside a name that does
// not admit the id declared alone, or that went unread, does not show the
// name to be the owner declared. The grants idsBesideANameFile keeps are
// placed where it says they are placed now, the grant's places, its state
// and every population's place and state, so a population moved anywhere
// fails here although the grant's text may not show it; and no place it
// says is inward of the place beside it from before: not the grant's
// ring, unless a
// population moved out to that ring, exact, which makes the grant's place
// certain, the ring reached by an outsider nobody read to be the user's;
// and not any population's. So are the grants anIDBesideANameAloneFile
// keeps, placed before by a build that read an owner's id beside an owner
// declared by its name alone as another owner's: an owner declared by its
// name alone does not say what its id is, so an id pinned beside it is not
// shown to be someone else's.
//
// One move inward is the owner's ruled exception, which settledByAnID
// recognises: a population, in the same place, made exact from unknown by
// a constraint on the owner's id, read exactly, that holds out the id of
// every owner declared by its id alone, which may otherwise be the owner a
// name pins. The grant it is the outermost population of is made exact
// with it. Each is counted, and logged.
func TestReadingTheIDsBesideANameOnlyMovesOutward(t *testing.T) {
	movedOut, madeUnknown, madeCertain, settled, grants := heldOutward(t, idsBesideANameFile)
	if movedOut == 0 || madeUnknown == 0 || madeCertain == 0 {
		t.Fatalf("%d populations moved out of yours, %d made unknown, %d grants made certain; the sample holds nothing this change moves", movedOut, madeUnknown, madeCertain)
	}
	t.Logf("%d grants: %d populations moved out of yours, %d made unknown, %d made exact by an owner's id read exactly; %d grants made certain by a population moved out to their ring", grants, movedOut, madeUnknown, settled, madeCertain)
	movedOut, madeUnknown, madeCertain, settled, grants = heldOutward(t, anIDBesideANameAloneFile)
	if madeUnknown == 0 {
		t.Fatalf("%s: no population made unknown; the sample holds nothing this change moves", anIDBesideANameAloneFile)
	}
	t.Logf("%s, %d grants: %d populations moved out of yours, %d made unknown, %d made exact by an owner's id read exactly; %d grants made certain by a population moved out to their ring", anIDBesideANameAloneFile, grants, movedOut, madeUnknown, settled, madeCertain)
}

// settledByAnID reports whether term, an alternative of grant, holds a
// constraint on the owner's id read exactly that holds out the id of every
// owner declared by its id alone, as idsAlone says, of which there is one
// at least: the claim is in the term and not Unknown, the grant carries no
// caveat that may be on it, which an IfExists, ForAllValues or an operator
// the parser does not read files, and each such id is decided to be
// outside it.
func settledByAnID(grant trust.Grant, term eval.Term, declared []Declaration) bool {
	ids := idsAlone(declared)
	set, ok := term["repository_owner_id"]
	caveat := slices.ContainsFunc(grant.Admits.Caveats(), func(cv eval.Caveat) bool {
		return cv.Claim == "" || cv.Claim == "repository_owner_id"
	})
	return len(ids) > 0 && ok && !eval.IsUnknown(set) && !caveat && !slices.ContainsFunc(ids, func(id string) bool {
		return eval.Decide(set, id) != eval.Outside
	})
}

// heldOutward places each grant of a file of grants placed before and now
// where the file says it is placed now, holds no place now inward of the
// place before, as TestReadingTheIDsBesideANameOnlyMovesOutward says, and
// counts the populations moved out of yours, those made unknown, the
// grants made certain, the populations made exact by an owner's id read
// exactly, as settledByAnID says, and the grants.
func heldOutward(t *testing.T, file string) (movedOut, madeUnknown, madeCertain, settled, grants int) {
	t.Helper()
	placed := placedBeforeAndNowFile(t, file)
	for _, p := range placed {
		var terms []eval.Term
		for _, written := range p.Grant.Terms {
			term := eval.Term{}
			for claim, set := range written {
				term[trust.ClaimKey(claim)] = setWritten(t, set)
			}
			terms = append(terms, term)
		}
		grant := grantOf(githubIssuer, terms...)
		for _, cv := range p.Grant.Caveats {
			grant.Admits = grant.Admits.WithCaveat(cv)
		}
		facts := githubFacts()
		switch p.Grant.Case {
		case 1:
			facts.Tenancy.NamesCaseKnown, facts.Tenancy.NamesIgnoreCase = true, true
		case 2:
			facts.Tenancy.NamesCaseKnown = true
		}
		declared := ReadDeclarations(strings.Join(p.Grant.Declared, "\n")).Owners
		got := Classify(grant, facts, declared)
		if got.String() != p.Head.Text {
			t.Errorf("draw %d, %s declared [%s]: placed %s, want %s", p.Draw, grant.Admits, declarationsText(declared), got, p.Head.Text)
		}
		now := writtenNow(got)
		if !slices.Equal(now.Places, p.Head.Places) || now.State != p.Head.State || !slices.Equal(now.Populations, p.Head.Populations) {
			t.Errorf("draw %d, %s declared [%s]: placed %v %s, populations %v; the file says %v %s, populations %v", p.Draw, grant.Admits, declarationsText(declared), now.Places, now.State, now.Populations, p.Head.Places, p.Head.State, p.Head.Populations)
		}
		if len(p.Base.Populations) != len(p.Head.Populations) {
			t.Fatalf("draw %d: %d populations before, %d now", p.Draw, len(p.Base.Populations), len(p.Head.Populations))
		}
		rb, ra := ringWritten(t, p.Base), ringWritten(t, p.Head)
		movedInto, settledHere := false, false
		for i, a := range p.Head.Populations {
			movedInto = movedInto || placeIndex(t, a[0]) == ra && stateIndex(t, a[1]) == StateExact && placeIndex(t, p.Base.Populations[i][0]) > ra
		}
		for i, b := range p.Base.Populations {
			a := p.Head.Populations[i]
			before, after := placeIndex(t, b[0]), placeIndex(t, a[0])
			if noNearer(before, after, stateIndex(t, b[1]), stateIndex(t, a[1])) {
				continue
			}
			if before != after || i >= len(got.Populations) || !settledByAnID(grant, grant.Admits.Terms()[got.Populations[i].Term], declared) {
				t.Errorf("draw %d: population %d placed %s %s now, inward of %s %s before", p.Draw, i, a[0], a[1], b[0], b[1])
			}
			settled++
			settledHere = true
		}
		if rb >= 0 && !noNearer(rb, ra, stateIndex(t, p.Base.State), stateIndex(t, p.Head.State)) {
			if ra != rb || !movedInto && !settledHere {
				t.Errorf("draw %d: placed %s %s now, inward of %v %s before", p.Draw, p.Head.Places, p.Head.State, p.Base.Places, p.Base.State)
			}
			if movedInto {
				madeCertain++
			}
		}
		for i, b := range p.Base.Populations {
			a := p.Head.Populations[i]
			before, after := placeIndex(t, b[0]), placeIndex(t, a[0])
			switch {
			case after < before:
				movedOut++
			case a[1] != b[1] && stateIndex(t, a[1]) == StateUnknown:
				madeUnknown++
			}
		}
	}
	return movedOut, madeUnknown, madeCertain, settled, len(placed)
}

// heldSubject holds the engine's sub constraint of a term to the oracle's
// own reading of the conditions drawn: a subject they may admit is never
// refused, and where the engine holds sub exactly, with no value ignoring
// case in it and no caveat on it in the grant, its answer is the oracle's
// and never rests on a folding AWS does not document. A sub the engine
// leaves Unknown answers nothing, and neither does one the grant says it
// is an upper bound on, as where an Unknown vanished beside a pattern.
func heldSubject(t *rapid.T, c *soundnessCounts, g trust.Grant, term eval.Term, drawn matcher, sub string) {
	held, ok := term["sub"]
	if !ok {
		held = eval.Any()
	}
	truth := drawn(sub)
	if truth == undecided {
		c.undecided++
	}
	if truth != refuses && !held.Contains(sub) {
		t.Fatalf("term %s refuses the subject %q, which the conditions drawn may admit", eval.NewAdmittedSet(term), sub)
	}
	if eval.IsUnknown(held) || matchedIgnoringCase(term) || slices.ContainsFunc(g.Admits.Caveats(), func(cv eval.Caveat) bool { return cv.Claim == "" || cv.Claim == "sub" }) {
		return
	}
	switch {
	case truth == undecided:
		t.Fatalf("term %s holds sub exactly, and whether AWS admits the subject %q rests on a folding of a letter outside ASCII that AWS does not document", eval.NewAdmittedSet(term), sub)
	case held.Contains(sub) != (truth == admits):
		t.Fatalf("term %s holds sub exactly and admits the subject %q: %t, and the conditions drawn admit it: %t", eval.NewAdmittedSet(term), sub, held.Contains(sub), truth == admits)
	}
}

// awsIdentity is who an AWS principal is: its account, the organisation
// the account is in, and its ARN.
type awsIdentity struct {
	account, org, arn string
	nearMiss          bool
}

var (
	universeAccounts = []string{"111122223333", "444455556666"}
	universeOrgs     = map[string]string{"111122223333": "o-a1b2c3d4e5", "444455556666": "o-f6g7h8i9j0"}
)

// awsPool mints principals of the universe's accounts, of accounts one
// digit away, and in organisations one character away, each as a role and
// as a user.
func awsPool(t *rapid.T) []awsIdentity {
	random := rapid.StringMatching(`[0-9]{12}`).Draw(t, "random account")
	var out []awsIdentity
	for _, acct := range append(slices.Clone(universeAccounts), "111122223334", "211122223333", random) {
		orgs := []string{universeOrgs[acct], "o-a1b2c3d4e5x", "o-a1b2c3d4e6", ""}
		for _, org := range orgs {
			for _, resource := range []string{"role/deploy", "user/ci"} {
				near := universeOrgs[acct] == "" || org != universeOrgs[acct]
				out = append(out, awsIdentity{acct, org, "arn:aws:iam::" + acct + ":" + resource, near})
			}
		}
	}
	return out
}

func (id awsIdentity) token(chosen map[trust.ClaimKey]string) map[trust.ClaimKey]string {
	tok := map[trust.ClaimKey]string{"aws:principalaccount": id.account, "aws:principalarn": id.arn, "aws:principaltype": "AssumedRole"}
	if id.org != "" {
		tok["aws:principalorgid"] = id.org
	}
	for k, v := range chosen {
		tok[k] = v
	}
	return tok
}

func (id awsIdentity) in(owners []Owner) bool {
	for _, o := range owners {
		if o.Scope == ScopeAccount && o.Value == id.account || o.Scope == ScopeOrganisation && o.Value == id.org {
			return true
		}
	}
	return false
}

// declaredBy reports whether a declaration names id's account or its
// organisation, read from the declaration as written: an AWS id names
// itself and nothing else.
func (id awsIdentity) declaredBy(declared []Declaration) bool {
	return slices.ContainsFunc(declared, func(d Declaration) bool {
		return d.Namespace == NamespaceAWS && (d.Scope == ScopeAccount && d.Value == id.account || d.Scope == ScopeOrganisation && d.Value == id.org)
	})
}

// awsNearMisses are an account one digit from the universe's first and an
// organisation one character from its first, which a user might
// declare and which name nobody the grants here pin.
var awsNearMisses = []string{"111122223334", "o-a1b2c3d4e6"}

// genAWSDeclared draws what the user declared of AWS: nothing, or some
// of the universe's accounts and organisations and of their near misses.
func genAWSDeclared(t *rapid.T) []Declaration {
	var lines []string
	for _, acct := range universeAccounts {
		for _, id := range []string{acct, universeOrgs[acct]} {
			if rapid.IntRange(0, 2).Draw(t, "declare "+id) == 0 {
				lines = append(lines, "aws:"+id)
			}
		}
	}
	for _, id := range awsNearMisses {
		if rapid.IntRange(0, 1).Draw(t, "declare "+id) == 0 {
			lines = append(lines, "aws:"+id)
		}
	}
	d := ReadDeclarations(strings.Join(lines, "\n"))
	if d.Overrun != nil || len(d.Refused) != 0 {
		t.Fatalf("the generator wrote a declaration the parser refused: %+v %v", d.Overrun, d.Refused)
	}
	return d.Owners
}

// TestSoundnessOracleOnAWSPrincipals is the oracle over the pseudo-issuer:
// every principal a grant placed on an account or an organisation admits
// is in it, and every principal a grant placed yours admits is of an
// account or an organisation a declaration names as written. A near miss
// declared, an account one digit away or an organisation one character
// away, names nobody the grant pins.
func TestSoundnessOracleOnAWSPrincipals(t *testing.T) {
	admitted, rejected, outsider, platform, yoursAdmitted, nearMissDeclared := 0, 0, 0, 0, 0, 0
	enoughExamples(t, func(t *rapid.T) {
		acct := rapid.SampledFrom(universeAccounts).Draw(t, "account")
		org := universeOrgs[acct]
		options := map[trust.ClaimKey][]eval.StringSet{
			"aws:principalaccount": {eval.Exact(acct), eval.Exact(acct).Join(eval.Exact("444455556666")), eval.Glob(acct[:11] + "?"), eval.Unknown("x")},
			"aws:principalorgid":   {eval.Exact(org), eval.Glob(org + "*"), eval.Exact("o-A1B2C3D4E5")},
			"aws:principalarn": {
				eval.Exact("arn:aws:iam::" + acct + ":role/deploy"), eval.Glob("arn:aws:iam::" + acct + ":*"),
				eval.Glob("arn:aws:iam::" + acct[:11] + "*"), eval.Glob("arn:aws:iam::*:role/deploy"), eval.Glob("arn:aws:iam::" + acct + "*"),
			},
		}
		term := eval.Term{}
		for _, claim := range aws.TenancyClaims() {
			if rapid.Bool().Draw(t, "with "+string(claim)) {
				term[claim] = rapid.SampledFrom(options[claim]).Draw(t, string(claim))
			}
		}
		chosen := map[trust.ClaimKey]string{}
		if rapid.Bool().Draw(t, "external id") {
			term["sts:externalid"] = eval.Exact("vendor-abc")
			chosen["sts:externalid"] = "vendor-abc"
		}
		g := grantOf(aws.AWSPrincipalIssuer, term)
		declared := genAWSDeclared(t)
		p := Classify(g, Facts{PrincipalModelled: true}, declared)
		switch p.Places[0] {
		case Outsider:
			outsider++
			if slices.ContainsFunc(declared, func(d Declaration) bool { return slices.Contains(awsNearMisses, d.Value) }) {
				nearMissDeclared++
			}
		case Yours:
		case Platform:
			platform++
			return
		default:
			t.Fatalf("an AWS principal placed %s", p)
		}
		for _, id := range awsPool(t) {
			tok := id.token(chosen)
			if !g.Admits.Admits(tok) {
				if id.nearMiss {
					rejected++
				}
				continue
			}
			admitted++
			if !id.in(p.Owners) {
				t.Fatalf("%s placed %s admits %+v", g.Admits, p, id)
			}
			if p.Places[0] != Yours {
				continue
			}
			yoursAdmitted++
			if !id.in(declaredOwners(p.Owners)) || !id.declaredBy(declared) {
				t.Fatalf("%s placed yours with owners [%s] admits %+v, and the declarations are [%s]", g.Admits, ownersText(p.Owners), id, declarationsText(declared))
			}
		}
	})
	if admitted == 0 || rejected == 0 || outsider == 0 || platform == 0 || yoursAdmitted == 0 || nearMissDeclared == 0 {
		t.Fatalf("admitted=%d nearMissRejected=%d outsider=%d platform=%d yoursAdmitted=%d nearMissDeclared=%d; every count must be positive", admitted, rejected, outsider, platform, yoursAdmitted, nearMissDeclared)
	}
	t.Logf("admitted=%d nearMissRejected=%d outsider=%d platform=%d yoursAdmitted=%d nearMissDeclared=%d", admitted, rejected, outsider, platform, yoursAdmitted, nearMissDeclared)
}

// samlProviders are SAML providers of the role's account and of another,
// each with a near miss: a name one letter away, and the same name in
// another case, which IAM spells as another ARN.
var samlProviders = []trust.IssuerRef{
	"arn:aws:iam::123456789012:saml-provider/CorpIdP",
	"arn:aws:iam::123456789012:saml-provider/CorpIdQ",
	"arn:aws:iam::123456789012:saml-provider/corpidp",
	"arn:aws:iam::210987654321:saml-provider/CorpIdP",
}

// TestSoundnessOracleOnSAMLProviders holds the ring of your people to the
// declarations as written: a provider's sign-ins are placed there when a
// declaration names that provider, by its whole ARN, and only then, so a
// provider whose near miss alone is declared stays beside the rings.
func TestSoundnessOracleOnSAMLProviders(t *testing.T) {
	people, beside, nearMissDeclared := 0, 0, 0
	enoughExamples(t, func(t *rapid.T) {
		provider := rapid.SampledFrom(samlProviders).Draw(t, "provider")
		var lines []string
		for _, arn := range samlProviders {
			if rapid.IntRange(0, 2).Draw(t, "declare "+string(arn)) == 0 {
				lines = append(lines, "saml:"+string(arn))
			}
		}
		read := ReadDeclarations(strings.Join(lines, "\n"))
		if read.Overrun != nil || len(read.Refused) != 0 {
			t.Fatalf("the generator wrote a declaration the parser refused: %+v %v", read.Overrun, read.Refused)
		}
		declared := slices.ContainsFunc(read.Owners, func(d Declaration) bool { return d.Namespace == NamespaceSAML && d.Value == string(provider) })
		p := Classify(grantOf(provider, eval.Term{}), Facts{PrincipalModelled: true}, read.Owners)
		if p.Outcome != Placed || len(p.Populations) != 1 {
			t.Fatalf("a SAML provider placed %s", p)
		}
		switch place := p.Populations[0].Place; {
		case place == People && declared:
			people++
		case place == SAML && !declared:
			beside++
			if len(read.Owners) > 0 {
				nearMissDeclared++
			}
		default:
			t.Fatalf("%s placed %s, and the declarations are [%s]", provider, p, declarationsText(read.Owners))
		}
	})
	if people == 0 || beside == 0 || nearMissDeclared == 0 {
		t.Fatalf("people=%d beside=%d nearMissDeclared=%d; every count must be positive", people, beside, nearMissDeclared)
	}
	t.Logf("people=%d beside=%d nearMissDeclared=%d", people, beside, nearMissDeclared)
}

// TestSoundnessOracleOnServices holds the line of cloud services to what a
// trust policy shows of it: who can make a service act, or receives its
// session, is not in the policy, so a service's grant is placed on the line
// and never exact, whatever conditions it carries and whatever the user
// declares. A service the parser's table of intermediaries lists is placed
// as one assuming a role for identities outside IAM; a condition naming the
// account or the trust anchor it acts for names nobody who receives its
// session, as a certificate holder does from IAM Roles Anywhere. The
// generator draws both kinds of service, with and without such conditions,
// and the counts say it did.
func TestSoundnessOracleOnServices(t *testing.T) {
	intermediaries, others, conditioned := 0, 0, 0
	enoughExamples(t, func(t *rapid.T) {
		d := genAnyGrant(t)
		if !strings.HasPrefix(string(d.grant.Issuer), aws.ServiceIssuerPrefix) {
			return
		}
		p := Classify(d.grant, d.facts, genAnyDeclared(t))
		if p.Outcome != Placed || p.State != StateUnknown || len(p.Populations) != 1 {
			t.Fatalf("%s placed %s", d.grant.Issuer, p)
		}
		pop := p.Populations[0]
		want := ServicePrincipal
		if isIntermediary(d.grant.Issuer) {
			want = ServiceIntermediary
			intermediaries++
		} else {
			others++
		}
		if pop.Place != Service || pop.State != StateUnknown || pop.Basis != want || len(pop.Owners) != 0 {
			t.Fatalf("%s with %s placed %s; want service unknown %s", d.grant.Issuer, d.grant.Admits, pop, want)
		}
		if len(d.grant.Admits.Terms()) > 0 && len(d.grant.Admits.Terms()[0]) > 0 {
			conditioned++
		}
	})
	if intermediaries == 0 || others == 0 || conditioned == 0 {
		t.Fatalf("intermediaries=%d others=%d conditioned=%d; every count must be positive", intermediaries, others, conditioned)
	}
	t.Logf("intermediaries=%d others=%d conditioned=%d", intermediaries, others, conditioned)
}

// TestSoundnessOracleOnTheCorpus holds every GitHub grant of testdata/rings
// to the same law, read through the parser rather than built by hand:
// whatever a document placed on an owner admits was minted for that owner,
// and whatever it placed yours, for an owner its case declared. A subject
// matched ignoring case admits its owner's name in every letter case, and
// the census does not settle whether those are one owner, so what such a
// term admits was minted for an owner it names up to letter case.
func TestSoundnessOracleOnTheCorpus(t *testing.T) {
	var placed []classified
	for _, c := range corpus {
		for _, got := range classifyCase(t, c) {
			if got.grant.Issuer == githubIssuer {
				placed = append(placed, got)
			}
		}
	}
	admitted, examined, yoursAdmitted := 0, 0, 0
	rapid.Check(t, func(t *rapid.T) {
		for _, got := range placed {
			terms := got.grant.Admits.Terms()
			for _, pop := range got.placement.Populations {
				if pop.Place != Outsider && pop.Place != Yours {
					continue
				}
				examined++
				term := eval.NewAdmittedSet(terms[pop.Term])
				anyCase := matchedIgnoringCase(terms[pop.Term])
				for _, id := range pool(t, pop.Owners) {
					for _, sub := range id.subjects(nil) {
						tok := id.token(sub, map[trust.ClaimKey]string{"aud": "sts.amazonaws.com"})
						if !term.Admits(tok) {
							continue
						}
						admitted++
						if !id.in(pop.Owners, anyCase) {
							t.Fatalf("%s placed %s admits %+v", got.sid, pop, id)
						}
						if pop.Place != Yours {
							continue
						}
						yoursAdmitted++
						if !id.in(declaredOwners(pop.Owners), false) || !id.declaredBy(got.declared, false) {
							t.Fatalf("%s placed %s admits %+v, and the declarations are [%s]", got.sid, pop, id, declarationsText(got.declared))
						}
					}
				}
			}
		}
	})
	if admitted == 0 || examined == 0 || yoursAdmitted == 0 {
		t.Fatalf("admitted=%d examined=%d yoursAdmitted=%d; each must be positive", admitted, examined, yoursAdmitted)
	}
	t.Logf("admitted=%d yoursAdmitted=%d over %d populations", admitted, yoursAdmitted, examined)
}

// matchedIgnoringCase reports whether a term's sub admits a value in every
// ASCII letter casing: on its own, as an alternative of a union or as a
// pattern of an intersection.
func matchedIgnoringCase(term eval.Term) bool {
	set, ok := term["sub"]
	if !ok {
		return false
	}
	var open func(eval.Shape) bool
	open = func(s eval.Shape) bool {
		return s.Kind == eval.ShapeIgnoringCase || slices.ContainsFunc(s.Members, open)
	}
	return open(eval.ShapeOf(set))
}

// TestSoundnessOracleOnOrganisationPaths is the oracle over a condition on
// aws:PrincipalOrgPaths, which the grant's set leaves unread and the ring
// reads from the statement: principals are minted in every organisation of
// the universe and its near misses, whatever their account, so that nothing
// rests on an account belonging to one organisation, each with its path; a
// principal of no organisation carries no path, as AWS says: "This key is
// included in the request context only if the principal is a member of an
// organization." Every principal an alternative placed outsider or yours
// admits, by its set and by the condition as AWS compares it, is of an
// owner it names, and every one placed yours of an owner declared as
// written. The condition is compared as AWS does only under ForAnyValue
// with StringEquals or StringLike; under any other operator the oracle
// counts every principal the set admits as admitted, which is wider than
// AWS and so holds the ring to more.
func TestSoundnessOracleOnOrganisationPaths(t *testing.T) {
	orgs := []string{"o-a1b2c3d4e5", "o-f6g7h8i9j0", "o-a1b2c3d4e5x", "o-a1b2c3d4e6", ""}
	admitted, outsider, yoursAdmitted, pathPinned := 0, 0, 0, 0
	enoughExamples(t, func(t *rapid.T) {
		acct := rapid.SampledFrom(universeAccounts).Draw(t, "account")
		org := rapid.SampledFrom(orgs[:2]).Draw(t, "organisation")
		values := []string{
			org + "/*", org + "/r-ab12/*", org + "/r-ab12/ou-ab12-11111111/", org[:6] + "*", org + "*", org + "?/*",
			"o-*/r-ab12/*", "r-ab12/*", "*", "o-f6g7h8i9j0/*", org, org + "/r-ab1?/*",
		}
		operator := rapid.SampledFrom([]string{"ForAnyValue:StringLike", "ForAnyValue:StringEquals", "ForAllValues:StringLike", "ForAnyValue:StringLikeIfExists", "StringLike", "ForAnyValue:StringNotLike"}).Draw(t, "operator")
		listed := rapid.SliceOfNDistinct(rapid.SampledFrom(values), 1, 3, rapid.ID[string]).Draw(t, "values")
		condition := `"` + operator + `":{"aws:PrincipalOrgPaths":["` + strings.Join(listed, `","`) + `"]}`
		accountPinned := rapid.Bool().Draw(t, "account pin")
		if accountPinned {
			condition += `,"StringEquals":{"aws:PrincipalAccount":"` + acct + `"}`
		}
		d, grants := parse(t, []byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole","Condition":{`+condition+`}}]}`))
		declared := genAWSDeclared(t)
		for _, g := range grants {
			if g.Issuer != aws.AWSPrincipalIssuer {
				continue
			}
			p := Classify(g, factsOf(t, g, d), declared)
			switch p.Places[0] {
			case Outsider:
				outsider++
			case Yours:
			default:
				continue
			}
			if !accountPinned {
				pathPinned++
			}
			for _, a := range append(slices.Clone(universeAccounts), "111122223334") {
				for _, o := range orgs {
					for _, rest := range []string{"/r-ab12/ou-ab12-11111111/", "/r-cd34/"} {
						id := awsIdentity{account: a, org: o, arn: "arn:aws:iam::" + a + ":role/deploy"}
						tok := id.token(nil)
						path := ""
						if o != "" {
							path = o + rest
							tok["aws:principalorgpaths"] = path
						}
						if !g.Admits.Admits(tok) || !pathsAdmit(operator, listed, path) {
							continue
						}
						admitted++
						if !id.in(p.Owners) {
							t.Fatalf("%s placed %s admits %+v with path %q", condition, p, id, path)
						}
						if p.Places[0] != Yours {
							continue
						}
						yoursAdmitted++
						if !id.in(declaredOwners(p.Owners)) || !id.declaredBy(declared) {
							t.Fatalf("%s placed yours with owners [%s] admits %+v with path %q, and the declarations are [%s]", condition, ownersText(p.Owners), id, path, declarationsText(declared))
						}
					}
				}
			}
		}
	})
	if admitted == 0 || outsider == 0 || yoursAdmitted == 0 || pathPinned == 0 {
		t.Fatalf("admitted=%d outsider=%d yoursAdmitted=%d pathPinned=%d; every count must be positive", admitted, outsider, yoursAdmitted, pathPinned)
	}
	t.Logf("admitted=%d outsider=%d yoursAdmitted=%d pathPinned=%d", admitted, outsider, yoursAdmitted, pathPinned)
}

// TestAFormThatPinsNothingLeavesAPolicyWithNoPinInPlace is a law over the
// shapes the oracle above draws, a condition on aws:PrincipalOrgPaths
// beside an account pin or none: adding a second one under a form that
// pins nothing, ForAllValues, an operator with no set prefix, an IfExists,
// or a * in the organisation's place, to a policy whose conditions on the
// key pin no organisation never changes any grant's place or state,
// whatever is declared; a form that fails where the key is absent takes the
// AWS services' grant away whole, since none of them sends it. Such a
// form standing without a pin may hold of a principal in no organisation,
// which carries no path: ForAllValues holds where the key is absent, and
// that a principal in no organisation passes it is the finding, so it
// leaves the place as it would be without it. Beside a ForAnyValue pin it
// differs: the pin fails where the key is absent, so there the key is
// present, the second condition restricts, and it may name the
// organisation declared, which leaves the outsider unknown, never exact;
// TestAnOrganisationPathPlacesTheOrganisationItRequires holds that side.
func TestAFormThatPinsNothingLeavesAPolicyWithNoPinInPlace(t *testing.T) {
	compared, named := 0, 0
	enoughExamples(t, func(t *rapid.T) {
		acct := rapid.SampledFrom(universeAccounts).Draw(t, "account")
		org := rapid.SampledFrom([]string{"o-a1b2c3d4e5", "o-f6g7h8i9j0", "o-a1b2c3d4e6"}).Draw(t, "organisation")
		values := []string{
			org + "/*", org + "/r-ab12/*", org + "/r-ab12/ou-ab12-11111111/", org[:6] + "*", org + "*", org + "?/*",
			"o-*/r-ab12/*", "r-ab12/*", "*", "o-f6g7h8i9j0/*", org, org + "/r-ab1?/*",
		}
		paths := func(operator string, listed []string) string {
			return `"` + operator + `":{"aws:PrincipalOrgPaths":["` + strings.Join(listed, `","`) + `"]}`
		}
		baseOperator := rapid.SampledFrom([]string{"ForAnyValue:StringLike", "ForAnyValue:StringEquals", "ForAllValues:StringLike", "ForAnyValue:StringLikeIfExists", "StringLike", "ForAnyValue:StringNotLike"}).Draw(t, "operator")
		base := []string{paths(baseOperator, rapid.SliceOfNDistinct(rapid.SampledFrom(values), 1, 3, rapid.ID[string]).Draw(t, "values"))}
		// an operator written twice in one Condition is a member a decoder
		// may drop, another case than this law's
		used := []string{baseOperator}
		if rapid.Bool().Draw(t, "account pin") {
			base, used = append(base, `"StringEquals":{"aws:PrincipalAccount":"`+acct+`"}`), append(used, "StringEquals")
		}
		var added string
		if rapid.Bool().Draw(t, "a * in the organisation's place") {
			operator := rapid.SampledFrom([]string{"ForAnyValue:StringLike", "ForAnyValue:StringEquals"}).Draw(t, "added operator")
			if slices.Contains(used, operator) {
				return
			}
			added = paths(operator, rapid.SliceOfNDistinct(rapid.SampledFrom([]string{"o-*/r-ab12/*", "o-*/*", "o-*/r-ab12/"}), 1, 2, rapid.ID[string]).Draw(t, "added values"))
		} else {
			operator := rapid.SampledFrom([]string{"ForAllValues:StringLike", "ForAllValues:StringEquals", "StringLike", "StringEquals", "ForAnyValue:StringEqualsIfExists", "StringLikeIfExists"}).Draw(t, "added operator")
			if slices.Contains(used, operator) {
				return
			}
			added = paths(operator, rapid.SliceOfNDistinct(rapid.SampledFrom(values), 1, 3, rapid.ID[string]).Draw(t, "added values"))
		}
		principal := rapid.SampledFrom([]string{`"*"`, `{"AWS":"*"}`, `{"AWS":"arn:aws:iam::` + acct + `:root"}`}).Draw(t, "principal")
		policy := func(conditions []string) []byte {
			return []byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":` + principal + `,"Action":"sts:AssumeRole","Condition":{` + strings.Join(conditions, ",") + `}}]}`)
		}
		before, after := policy(base), policy(append(slices.Clone(base), added))
		d, grants := parse(t, before)
		if len(grants) == 0 || len(aws.OrganisationPaths(grants[0].Source).Pins) > 0 {
			return
		}
		dAfter, grantsAfter := parse(t, after)
		if !strings.Contains(added, "ForAllValues") && !strings.Contains(added, "IfExists") {
			// a form that needs the key shuts out every AWS service, which
			// sends none, and with them the face of "*" they come in by
			grants = slices.DeleteFunc(grants, func(g trust.Grant) bool { return g.Issuer == "" })
		}
		if len(grants) != len(grantsAfter) {
			t.Fatalf("%s holds %d grants, and with %s %d", before, len(grants), added, len(grantsAfter))
		}
		declared := genAWSDeclared(t)
		for i, g := range grants {
			was, is := Classify(g, factsOf(t, g, d), declared), Classify(grantsAfter[i], factsOf(t, grantsAfter[i], dAfter), declared)
			if !slices.Equal(was.Places, is.Places) || was.State != is.State {
				t.Fatalf("%s placed %s %s; with %s added, %s %s; declared [%s]", before, was, was.State, added, is, is.State, declarationsText(declared))
			}
			compared++
			if len(aws.OrganisationPaths(g.Source).Starts) > 0 || len(aws.OrganisationPaths(g.Source).Names) > 0 {
				named++
			}
		}
	})
	if compared == 0 || named == 0 {
		t.Fatalf("compared=%d named=%d; both must be positive", compared, named)
	}
	t.Logf("compared=%d named=%d", compared, named)
}

// pathsAdmit is whether a principal with path, "" for one of no
// organisation, meets a condition on aws:PrincipalOrgPaths listing values
// under operator: under ForAnyValue, which fails where the key is absent,
// a match of one value, equal under StringEquals and under StringLike
// where * is any run of characters and ? any one; under any other
// operator, as admitted.
func pathsAdmit(operator string, values []string, path string) bool {
	switch operator {
	case "ForAnyValue:StringEquals":
		return path != "" && slices.Contains(values, path)
	case "ForAnyValue:StringLike":
		return path != "" && slices.ContainsFunc(values, func(v string) bool {
			pattern := strings.NewReplacer(`\*`, ".*", `\?`, ".").Replace(regexp.QuoteMeta(v))
			return regexp.MustCompile("^" + pattern + "$").MatchString(path)
		})
	}
	return true
}

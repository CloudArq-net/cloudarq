//go:build !tinygo

package report

import (
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/registry"
	"github.com/CloudArq-net/cloudarq/internal/ring"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// How to narrow your own code's way in, once you name who should get in.
// A population placed as yours is never told how to shut itself out
// (ExplainWays), since the one edit a removal makes shuts the owner out.
// Narrowing is not that advice: the reader names a population of their
// own and the one value of a claim the runs that should get in carry, and
// the engine adds that one condition, under StringEquals, to the statement
// the population is let in by. A statement's conditions all hold at once,
// so adding one can only narrow; the engine still proves it, as it proves
// a removal, on the policy read again with the same owners: it reads with
// no fault the original does not have; every other grant is one of the
// original's, one for one, placed by the same facts; each term of the
// narrowed grant is within a term of the original; the narrowed grant lets
// in no token whose claim is not the value named, those with no such claim
// included; and its set is exact. A run gets in only with a token GitHub
// writes, whose sub names the environment where the job uses one and the
// ref only where it uses none, so the narrowing is proven only where a
// token in that default form, of a repository the grant names, on a ref
// GitHub writes, whose name git accepts and neither git branch, git tag
// nor git check-ref-format --branch refuses, nor GitHub refuses a push of,
// nor looks like a Git object ID (writtenRef), whose sub is pull_request
// only on a pull request's ref (formWritten) and spells an id on both
// the owner and the repository or on neither (writtenSub), whose
// repository_owner_id and repository_id are decimal numbers
// (idsWritten) and the ids its sub spells, of an owner declared, with
// the id declared, else one the policy names (pool.owners), gets in
// both before and after it, and no Deny that may apply to the issuer's
// tokens refuses it or may (mayDeny): one not read whole may refuse every
// run, so the narrowing is refused past it (deniesNotWhole); a sub that
// names a branch, or another environment, would let no run in,
// and a subject the engine does not read in that form proves nothing; and
// where no run in that form the grant lets in now is shut out, sub already
// names only the runs the condition lets in, so there is nothing to
// narrow. That no run gets in, or none is shut out, is said only where
// each term of the grant is read whole in that form (pool), so the runs
// tried are every run; a sample shows only that a run does. What the fix
// says it shuts out is said of the role: each other Allow of the issuer
// must be proven not to let in a run the narrowing shuts out
// (notProvenShut), and so must an Allow that names no issuer and may
// apply to its tokens, as one of "*" may (mayApply); where one lets one
// in, and no exact Deny refuses it, or is not proven not to, the
// narrowing is refused. The runs tried are counted before any is made,
// and past tryCap the narrowing is refused, not tried. Several narrowings
// are each proven alone, on the policy as it is now. Where the block
// already names the key with a list holding the value, the list is
// replaced by the value, and every value it drops is said by name in what
// the fix shuts out. Nothing is narrowed unasked,
// and nothing here is in the WebAssembly engine, which stays within its
// size budget without it: the command line asks for it.
//
// GitHub's tokens are narrowed on environment or ref, the two keys AWS
// documents for them that name who should get in without replacing sub:
// GitHub writes the branch form of sub "only if the job doesn't reference
// an environment", so replacing sub with a branch would shut out a job on
// that branch that uses an environment. Adding a key leaves sub as it is.
//
// A way in that lets in any repository of the owner is narrowed by naming
// the repository too, beside an environment or a ref, never alone: the
// engine adds both keys, repository the third AWS documents for GitHub's
// tokens, to the same StringEquals block as one edit, and proves it as it
// proves one key, with each run in GitHub's form carrying the repository
// its sub names, as GitHub writes it.

// Narrowing is a population of an answer the reader names, and the one
// value of a claim its runs should carry: Grant is the grant's number and
// Population the population's, both from 1, as the answer numbers them;
// Population 0 names a grant's only population.
// Repository, where it is not "", is the repository, written
// <owner>/<repository>, those runs should be of as well.
type Narrowing struct {
	Grant, Population int
	Claim, Value      string
	Repository        string
}

// narrowIssuer is the issuer whose tokens the engine narrows, and
// narrowClaims the claims it narrows them on, in the order a reader is
// asked for them: the environment the job uses first, since a ref pin
// lets in a run another event started on the default branch.
const narrowIssuer trust.IssuerRef = "https://token.actions.githubusercontent.com"

var narrowClaims = []string{"environment", "ref"}

// repositoryClaim is the claim a narrowing names a repository on, beside
// one of narrowClaims.
const repositoryClaim = "repository"

// narrowOperator is the operator a narrowing writes under, as
// aws.AddCondition writes it.
const narrowOperator = "StringEquals"

// AnswerNarrowing is the answer AnswerFor gives, with each narrowing named
// said on the fix of the population it names, as Narrow: proven, or
// unproven with the check that refused it. With none named it is
// AnswerFor's answer, byte for byte. A narrowing that names no population
// of the answer, a population named twice, or a policy not read, where no
// population is there to name, is refused whole, with no answer.
func AnswerNarrowing(policy, owners []byte, narrowings []Narrowing) (Answer, error) {
	a, p := answerPlaced(policy, owners, nil, "")
	if len(narrowings) == 0 {
		return a, nil
	}
	if a.Error != "" {
		return Answer{}, errors.New("the policy is not read, so no population of it is named: " + a.Error)
	}
	type at struct{ grant, population int }
	var named []at
	for _, n := range narrowings {
		if n.Grant < 1 || n.Grant > len(a.Grants) {
			return Answer{}, fmt.Errorf("grant %d is not one of the answer's, which numbers its %d from 1", n.Grant, len(a.Grants))
		}
		pops := len(a.Grants[n.Grant-1].Populations)
		j := n.Population
		switch {
		case j == 0 && pops == 1:
			j = 1
		case j == 0 && pops == 0:
			return Answer{}, fmt.Errorf("grant %d lets in no population, so there is none to narrow", n.Grant)
		case j == 0:
			return Answer{}, fmt.Errorf("grant %d lets in %d populations, so name one of them, as %d.1", n.Grant, pops, n.Grant)
		case j < 0 || j > pops:
			return Answer{}, fmt.Errorf("grant %d has no population %d: it lets in %d", n.Grant, j, pops)
		}
		if slices.Contains(named, at{n.Grant, j}) {
			return Answer{}, fmt.Errorf("population %d.%d is named twice, and one narrowing is proven a population", n.Grant, j)
		}
		named = append(named, at{n.Grant, j})
	}
	for k, n := range narrowings {
		i, j := named[k].grant-1, named[k].population-1
		pop := &a.Grants[i].Populations[j]
		way := *pop.Way
		fix := *way.Fix
		fix.Narrow = p.read.narrow(i, j, n, p)
		way.Fix = &fix
		pop.Way = &way
	}
	return a, nil
}

// narrow is the narrowing n of grant i's population j, placed as p: the
// condition added to the statement the grant was read from, and proven,
// or the check that refused it.
func (r *reading) narrow(i, j int, n Narrowing, p *placing) *Fix {
	g := r.grants[i]
	pop := p.placed[i].placement.Populations[j]
	refuse := func(check string, why []Span) *Fix { return narrowRefused(check, n, why) }
	switch {
	case pop.Place != ring.Yours:
		return refuse(checkPlace, spans(Span{Text: "this way in is placed as " + pop.Place.String() + ", not as yours, and the engine narrows only your own code's way in; another's is shut out, not narrowed."}))
	case n.Claim == repositoryClaim || !narrowsOn(g.Issuer, n.Claim):
		return refuse(checkClaim, claimWords(g.Issuer))
	case n.Repository != "" && !narrowsOn(g.Issuer, repositoryClaim):
		return refuse(checkClaim, claimWords(g.Issuer))
	case strings.ContainsFunc(n.Value+n.Repository, unicode.IsControl):
		return refuse(checkNamed, spans(Span{Text: "the value holds a control character, which the engine does not write into a condition."}))
	case strings.TrimFunc(n.Value, unicode.IsSpace) != n.Value || strings.TrimFunc(n.Repository, unicode.IsSpace) != n.Repository:
		return refuse(checkNamed, spans(Span{Text: "the value begins or ends with white space, which a reader of the policy does not see, and the engine does not write it."}))
	case n.Repository != "" && !isRepository(n.Repository):
		return refuse(checkNamed, spans(Span{Text: "the engine narrows on a repository written as "}, code("<owner>/<repository>"), Span{Text: ", in letters, digits, "}, code("-"), Span{Text: ", "}, code("_"), Span{Text: " and "}, code("."), Span{Text: ", and "}, code(n.Repository), Span{Text: " is not."}))
	case n.Claim == "ref" && !strings.HasPrefix(n.Value, "refs/heads/") && !strings.HasPrefix(n.Value, "refs/tags/"):
		return refuse(checkNamed, spans(Span{Text: "the engine narrows on a ref written as "}, code("refs/heads/<branch>"), Span{Text: " or "}, code("refs/tags/<tag>"), Span{Text: ", and "}, code(n.Value), Span{Text: " is neither."}))
	case n.Claim == "ref" && refRejected(n.Value) != "":
		return refuse(checkNamed, spans(Span{Text: "git rejects "}, code(n.Value), Span{Text: " as the name of a ref, since " + refRejected(n.Value) + ", so GitHub writes no run on it, and the condition would let no one in."}))
	case n.Claim == "ref" && pushRefused(n.Value) != "":
		return refuse(checkNamed, spans(Span{Text: "GitHub refuses "}, code(n.Value), Span{Text: " as a branch or a tag a run is on, since " + pushRefused(n.Value) + ", so GitHub writes no run on it, and the condition would let no one in."}))
	case n.Claim == "ref" && objectIDLike(n.Value):
		return refuse(checkNamed, spans(Span{Text: "the engine reads "}, code(n.Value), Span{Text: " as one GitHub may refuse a push of: GitHub's page on branch and tag names restricts names that look like Git object IDs, and spells them as 40 characters of 0-9 and A-F, and a name of 40 hexadecimal characters with a lowercase a-f looks like a Git object ID too, so the engine does not take a run on it as one GitHub writes, and does not prove that the condition lets anyone in."}))
	case n.Claim == "ref":
		if refuser, why := createRefused(n.Value); refuser != "" {
			return refuse(checkNamed, spans(Span{Text: refuser}, code(n.Value), Span{Text: why + ", so the engine does not take a run on it as one GitHub writes, and does not prove that the condition lets anyone in."}))
		}
	}
	switch {
	case g.Effect != trust.Allow:
		return refuse(checkEffect, spans(Span{Text: "statement " + strconv.Itoa(r.statements[i]+1) + " is not read as an Allow, and the engine narrows only an Allow."}))
	case !g.Exact():
		return refuse(checkCondition, narrowBoundWords(i))
	}
	terms := g.Admits.Terms()
	if pop.Term < 0 || pop.Term >= len(terms) {
		return refuse(checkNamed, spans(Span{Text: "the population is let in by no term of grant " + strconv.Itoa(i+1) + " the engine reads."}))
	}
	term := terms[pop.Term]
	claim := eval.ClaimKey(n.Claim)
	if set, constrained := term[claim]; constrained {
		switch {
		case eval.Decide(set, n.Value) == eval.Outside:
			return refuse(checkNamed, spans(Span{Text: "grant " + strconv.Itoa(i+1) + " lets in no token whose "}, code(n.Claim), Span{Text: " is "}, code(n.Value), Span{Text: " now, so the condition would let no one in."}))
		case set.String() == eval.Exact(n.Value).String():
			return refuse(checkNamed, spans(Span{Text: "grant " + strconv.Itoa(i+1) + " lets in only tokens whose "}, code(n.Claim), Span{Text: " is "}, code(n.Value), Span{Text: " already, so there is nothing to narrow."}))
		}
	}
	host := strings.TrimPrefix(string(g.Issuer), "https://") + ":"
	var also []aws.Pair
	if n.Repository != "" {
		also = []aws.Pair{{Key: host + repositoryClaim, Want: n.Repository}}
	}
	st := r.statements[i]
	at := r.lay.statements[st]
	edited, added, err := aws.AddCondition(r.raw, at.start, at.end, host+n.Claim, n.Value, also...)
	if err != nil {
		return refuse(checkSpan, spanWords(err.Error()))
	}
	again, err := readPolicyAfter(edited, &r.read)
	if err != nil {
		return refuse(checkParse, spans(Span{Text: "with the condition added, the policy is not read: " + err.Error() + "."}))
	}
	if fault, ok := newAnomaly(*r, again, true); ok {
		return refuse(checkParse, spans(Span{Text: "with the condition added, the policy reads with a fault it does not have now: " + fault.Message + "."}))
	}
	k, ok := r.readAgain(i, again)
	if !ok {
		return refuse(checkGrants, spans(Span{Text: "with the condition added, grant " + strconv.Itoa(i+1) + " is not read again, once, from the principal it is read from now."}))
	}
	placedAgain := again.place(p.declared.Owners, p.recognised...)
	if why, ok := r.othersAlike(i, again, k, placedAgain, p); !ok {
		return refuse(checkGrants, why)
	}
	narrowed := again.grants[k]
	if !narrowed.Exact() {
		return refuse(checkCondition, narrowBoundWords(i))
	}
	m := &meetBudget{left: meetCap}
	for _, t := range narrowed.Admits.Terms() {
		in := false
		for _, old := range g.Admits.Terms() {
			var ok bool
			if in, ok = narrowedWithin(t, old, m); !ok {
				return refuse(checkWithin, pastDecidingWords("that, with the condition added, grant "+strconv.Itoa(i+1)+" lets in no token it does not let in now"))
			}
			if in {
				break
			}
		}
		if !in {
			return refuse(checkWithin, spans(Span{Text: "with the condition added, grant " + strconv.Itoa(i+1) + " would let in a token it does not let in now."}))
		}
		if s, constrained := t[claim]; !constrained || s.String() != eval.Exact(n.Value).String() {
			return refuse(checkWithin, spans(Span{Text: "with the condition added, grant " + strconv.Itoa(i+1) + " would still let in a token whose "}, code(n.Claim), Span{Text: " is not "}, code(n.Value), Span{Text: "."}))
		}
		if s, constrained := t[repositoryClaim]; n.Repository != "" && (!constrained || s.String() != eval.Exact(n.Repository).String()) {
			return refuse(checkWithin, spans(Span{Text: "with the conditions added, grant " + strconv.Itoa(i+1) + " would still let in a token whose "}, code(repositoryClaim), Span{Text: " is not "}, code(n.Repository), Span{Text: "."}))
		}
	}
	if _, ok := witnessOfTerm(term); !ok {
		return refuse(checkNamed, spans(Span{Text: "with the condition added, grant " + strconv.Itoa(i+1) + " is not proven to let this population in with "}, code(n.Claim), Span{Text: " "}, code(n.Value), Span{Text: "."}))
	}
	list := listed(r.raw, added)
	tries := r.tries(i, n, list, p.declared.Owners)
	trial := tries.trial()
	if trial.count() > tryCap {
		return refuse(checkNamed, tooManyWords())
	}
	runs := trial.runs()
	// each run is decided against what can admit it (decider), as the
	// grants' sets decide it, by the decision of each of its values (judge)
	admits := trial.judge(r.deciders())
	admitsNarrowed := admits.compile(deciderOf(narrowed.Admits))
	number := strconv.Itoa(i + 1)
	ofRepository := func(x run) bool {
		if n.Repository == "" {
			return true
		}
		repository, _ := x.claim(repositoryClaim)
		return repository == n.Repository
	}
	if n.Repository != "" && !anyRun(runs, func(x run) bool {
		return ofRepository(x) && admits.decide(i, x) == eval.Inside
	}) {
		if !tries.whole[i] {
			return refuse(checkNamed, spans(Span{Text: "the engine finds no run of the repository "}, code(n.Repository), Span{Text: " in GitHub's default form that grant " + number + " lets in now, and does not prove there is none, so it does not prove that the conditions would let anyone in."}))
		}
		return refuse(checkNamed, spans(Span{Text: "grant " + number + " lets in no run of the repository "}, code(n.Repository), Span{Text: " in GitHub's default form now, so the conditions would let no one in."}))
	}
	admitted := func(x run) bool {
		v, _ := x.claim(claim)
		aud, _ := x.claim("aud")
		return v == n.Value && ofRepository(x) && tries.named("claim:aud", aud) && admits.decide(i, x) == eval.Inside && admitsNarrowed.decide(x) == eval.Inside
	}
	// in are the runs of the owner GitHub writes, on a ref it writes and
	// with a sub it writes, the grant lets in, both before and after the
	// condition: one of them is the run that shows someone still gets in
	in := func(yield func(run) bool) {
		for x := range runs {
			if x.onWrittenRef() && writtenSub(x.b.sub(x.s.tail)) && formWritten(x) && idsWritten(x) && tries.owners(x, p.declared.Owners) && admitted(x) && !yield(x) {
				return
			}
		}
	}
	if !anyRun(in, func(run) bool { return true }) {
		// whether the engine reads the sub in GitHub's default form is
		// asked only of a narrowing no run gets in with
		_, _, _, recognised := subjects(term)
		switch {
		case !recognised:
			return refuse(checkNamed, spans(Span{Text: "the "}, code("sub"), Span{Text: " grant " + number + " lets in is not one the engine reads in GitHub's default form, "}, code("repo:<owner>/<repository>:…"), Span{Text: ", so it does not prove that any run gets in with the condition."}))
		case anyRun(runs, admitted) && !anyRun(runs, func(x run) bool { return idsWritten(x) && admitted(x) }):
			return refuse(checkNamed, slices.Concat(spans(Span{Text: "with the condition added, each run the engine finds, for "}), runWords(n), spans(Span{Text: ", that grant " + number + " lets in carries a "}, code("repository_owner_id"), Span{Text: " or a "}, code("repository_id"), Span{Text: " that is not a decimal number with no leading 0, the form GitHub's documentation shows its ids in, and the engine takes no other as one GitHub writes, so it does not prove that the condition lets anyone in."})))
		case anyRun(runs, admitted):
			return refuse(checkNamed, slices.Concat(spans(Span{Text: "with the condition added, the engine finds no run of yours GitHub writes, for "}), runWords(n), spans(Span{Text: ", that grant " + number + " lets in, and does not prove there is none, so it does not prove that the condition lets anyone in: such a run is on a ref "}, code("refs/heads/<branch>"), Span{Text: ", "}, code("refs/tags/<tag>"), Span{Text: " or "}, code("refs/pull/<number>/merge"), Span{Text: " whose name git accepts and is not one git branch, git tag or git check-ref-format --branch refuses, nor one GitHub refuses a push of or that looks like a Git object ID, its "}, code("sub"), Span{Text: " is "}, code("pull_request"), Span{Text: " only on a pull request's ref and spells the owner and the repository each with its id or neither, its "}, code("repository_owner_id"), Span{Text: " and "}, code("repository_id"), Span{Text: " are each a decimal number with no leading 0 and the ids its "}, code("sub"), Span{Text: " spells, and it is of an owner declared, with the id declared, else one the policy names."})))
		case !tries.whole[i]:
			return refuse(checkNamed, slices.Concat(spans(Span{Text: "with the condition added, the engine finds no run in GitHub's default form, for "}), runWords(n), spans(Span{Text: ", that grant " + number + " lets in, and does not prove there is none, so it does not prove that the condition lets anyone in."})))
		}
		return refuse(checkNamed, slices.Concat(spans(Span{Text: "with the condition added, the "}, code("sub"), Span{Text: " grant " + number + " requires is never the one GitHub writes for "}), runWords(n), spans(Span{Text: ", so the condition would let no one in."})))
	}
	if unread := r.deniesNotWhole(i); len(unread) > 0 {
		return refuse(checkGrants, notWholeWords(i+1, unread))
	}
	if denied := r.deniedAll(i, in, admits); len(denied) > 0 {
		return refuse(checkGrants, deniedWords(i+1, denied))
	}
	// still are the grants that let in a run shut out of grant i that no
	// Deny refuses; past are those that let in one only a Deny of another
	// provider, of unheeded, would refuse; shutOf are, of each value tried
	// of the claim, the first none, whether a run of it is shut out
	slot := trial.envs
	if claim == "ref" {
		slot = trial.refs
	}
	shutOf := make([]bool, 1+len(slot))
	var still, past, unheeded []int
	gather := func(into *[]int, qs []int) {
		for _, q := range qs {
			if !slices.Contains(*into, q) {
				*into = append(*into, q)
			}
		}
	}
	// a run grant i refuses is shut out by no condition, so a block of
	// runs it refuses each of is not made
	mine := admits.grant(i)
	for x := range trial.runsOf(func(b *block) bool { return !mine.refuses(b) }) {
		if mine.decide(x) == eval.Inside && admitsNarrowed.decide(x) == eval.Outside {
			if claim == "ref" {
				shutOf[1+x.s.ref] = true
			} else {
				shutOf[1+x.s.env] = true
			}
			by, others := r.stillLetIn(i, x, admits)
			if len(others) == 0 {
				gather(&still, by)
				continue
			}
			gather(&past, by)
			gather(&unheeded, others)
		}
	}
	// shut are the values of the claim of the runs shut out, "" for none
	shut := map[string]bool{}
	for k, of := range shutOf {
		if of {
			v, _ := heldAt(slot, k-1)
			shut[v] = true
		}
	}
	if len(shut) == 0 {
		if !tries.whole[i] {
			return refuse(checkNamed, spans(Span{Text: "with the condition added, the engine finds no run in GitHub's default form that grant " + number + " lets in now and would shut out, and does not prove there is none, so it does not prove that the condition narrows the grant at all."}))
		}
		return refuse(checkNamed, spans(Span{Text: "with the condition added, grant " + number + " shuts out no run in GitHub's default form that it lets in now: its "}, code("sub"), Span{Text: " already names only such runs, so there is nothing to narrow."}))
	}
	if len(still) > 0 {
		slices.Sort(still)
		return refuse(checkGrants, stillWords(i+1, still, nil))
	}
	if len(past) > 0 {
		slices.Sort(past)
		slices.Sort(unheeded)
		return refuse(checkGrants, stillWords(i+1, past, unheeded))
	}
	unproven, decided := r.notProvenShut(i, narrowed, tries, m)
	if !decided {
		return refuse(checkGrants, pastDecidingWords("that no other grant still lets in a run the condition would shut out of grant "+number))
	}
	if len(unproven) > 0 {
		return refuse(checkGrants, unprovenWords(i+1, unproven))
	}
	var dropped []string
	for _, v := range list {
		if v != n.Value && !slices.Contains(dropped, v) && shut[v] {
			dropped = append(dropped, v)
		}
	}
	var after Answer
	after.rings(placedAgain, again.grants, p.declared)
	edit := r.narrowEdit(i, n, added, edited)
	instruction := sentence(narrowWords(*edit, n))
	return &Fix{
		Status:   fixProven,
		Sentence: instruction.Sentence,
		Spans:    instruction.Spans,
		Edit:     edit,
		ShutsOut: sentence(narrowShutsOutWords(i+1, n, dropped)),
		After:    after.Headline,
	}
}

// narrowedWithin reports whether term is within old, as within does,
// reading a claim whose set the two write alike as within at once, which
// within proves at the cost of meeting the set with itself. ok is false
// where the meets the rest takes are past what m has left (meetBudget.within).
func narrowedWithin(term, old eval.Term, m *meetBudget) (in, ok bool) {
	rest := eval.Term{}
	for claim, o := range old {
		t, constrained := term[claim]
		if !constrained || eval.IsUnknown(t) || eval.IsUnknown(o) || t.String() != o.String() {
			rest[claim] = o
		}
	}
	return m.within(term, rest)
}

// meetCap is the most pairs of members the meets of one narrowing take,
// counted before each is made. A meet of two sets takes a pair of each
// member of one and each of the other, and makes as many members, so two
// lists of a few dozen patterns take thousands, and meeting what they
// make with a third list takes as many again; past the cap the engine
// says it does not decide the edit, rather than meet them. The time a
// meet takes grows as the square of the pairs it takes, so the cap bounds
// the time of all of them. Measured natively, a narrowing whose one meet
// takes exactly the cap, lists of 20 and 15 patterns, answers in 0.09 to
// 0.12 s, allocating 28 MB in all (BenchmarkANarrowingMeetingAtTheCap);
// one of 41 and 41, past it, in 0.02 s, where meeting them gave no answer
// in 300 s (TestANarrowingMeetsNoMoreThanItsCap).
const meetCap = 300

// meetBudget is what is left of meetCap to one narrowing's meets.
type meetBudget struct{ left int }

// setMembers is how many members s is written as: those of a union, or one.
func setMembers(s eval.StringSet) int {
	if shape := eval.ShapeOf(s); shape.Kind == eval.ShapeUnion {
		return len(shape.Members)
	}
	return 1
}

// take reports whether pairs are within what m has left, and takes them
// where they are.
func (m *meetBudget) take(pairs int) bool {
	if pairs > m.left {
		return false
	}
	m.left -= pairs
	return true
}

// within is within(term, deny), its meets counted before one is made:
// false, with none made, where a claim of deny is one term does not
// constrain, or one either set is Unknown of, as within finds it; and ok
// false, with none made, where the pairs its meets take are past what m
// has left.
func (m *meetBudget) within(term, deny eval.Term) (in, ok bool) {
	pairs := 0
	for claim, d := range deny {
		t, constrained := term[claim]
		if !constrained || eval.IsUnknown(t) || eval.IsUnknown(d) {
			return false, true
		}
		pairs = plus(pairs, times(setMembers(t), setMembers(d)))
	}
	if !m.take(pairs) {
		return false, false
	}
	return within(term, deny), true
}

// meet is the terms of x met with y, as AdmittedSet's Meet makes them,
// its pairs counted before it is made; ok is false, with none made, where
// they are past what m has left.
func (m *meetBudget) meet(x, y eval.Term) ([]eval.Term, bool) {
	pairs := 0
	for claim, s := range y {
		if t, both := x[claim]; both {
			pairs = plus(pairs, times(setMembers(t), setMembers(s)))
		}
	}
	if !m.take(pairs) {
		return nil, false
	}
	return eval.NewAdmittedSet(x).Meet(eval.NewAdmittedSet(y)).Terms(), true
}

// pastDecidingWords is why a narrowing is not proven where proving what
// is named would take meets past meetCap.
func pastDecidingWords(what string) []Span {
	return spans(Span{Text: "the engine would have to compare more than " + groupedDigits(meetCap) + " pairs of the values and patterns the grants' conditions name to prove " + what + ", which is past what it decides, so it does not prove the edit."})
}

// narrowsOn reports whether the engine narrows the tokens of issuer on
// claim: GitHub's, on a claim it narrows on whose condition key AWS
// documents for them.
func narrowsOn(issuer trust.IssuerRef, claim string) bool {
	documented, _ := registry.AWSDocumentsConditionKey(issuer, claim)
	return issuer == narrowIssuer && (slices.Contains(narrowClaims, claim) || claim == repositoryClaim) && documented
}

// readAgain is the grant of the policy read again that grant i is read
// again as: read from the same statement, by the same issuer, from the
// principal written alike, and the only grant of either policy so read.
func (r *reading) readAgain(i int, again reading) (int, bool) {
	alike := func(x reading, k int) bool {
		return x.statements[k] == r.statements[i] && x.grants[k].Issuer == r.grants[i].Issuer &&
			x.written[k].Member == r.written[i].Member && x.written[k].Text == r.written[i].Text
	}
	found, k := 0, -1
	for q := range again.grants {
		if alike(again, q) {
			found, k = found+1, q
		}
	}
	for q := range r.grants {
		if q != i && alike(*r, q) {
			return 0, false
		}
	}
	return k, found == 1
}

// othersAlike reports whether every grant of the policy read again but
// the narrowed one, numbered k there, is one of the original's but grant
// i, one for one, with the same caveats and placed by the same facts, and
// why not where one is not.
func (r *reading) othersAlike(i int, again reading, k int, placedAgain []placed, p *placing) ([]Span, bool) {
	others := again
	others.grants = slices.Delete(slices.Clone(again.grants), k, k+1)
	others.written = slices.Delete(slices.Clone(again.written), k, k+1)
	others.statements = slices.Delete(slices.Clone(again.statements), k, k+1)
	twins, missing, extra := twinsOf(*r, []int{i + 1}, others)
	switch {
	case extra:
		return spans(Span{Text: "with the condition added, the policy would make a grant it does not make now, so the condition reaches beyond grant " + strconv.Itoa(i+1) + "."}), false
	case missing > 0:
		return spans(Span{Text: "with the condition added, grant " + strconv.Itoa(missing) + " would not be made as it is now."}), false
	}
	for q, twin := range twins {
		at := q
		if q >= k {
			at++
		}
		if !sameCaveats(again.grants[at], r.grants[twin]) || !placedAlike(placedAgain[at], p.placed[twin]) {
			return spans(Span{Text: "with the condition added, grant " + strconv.Itoa(twin+1) + " would not be placed as it is now."}), false
		}
	}
	return nil, true
}

// witnessOfTerm is a token of term's: for each claim it constrains to a
// set that is not every value, a value of that set, as a grant's witness
// is made (Constraint.witness). ok is false where a claim's set has no
// value the engine can write.
func witnessOfTerm(term eval.Term) (map[eval.ClaimKey]string, bool) {
	tok := map[eval.ClaimKey]string{}
	for claim, set := range term {
		c, err := constraintOf(set)
		if err != nil {
			return tok, false
		}
		if c.Kind == kindAny {
			continue
		}
		v, ok := c.witness()
		if !ok {
			return tok, false
		}
		tok[claim] = v
	}
	return tok, true
}

// ghSub is the sub GitHub writes, in its default form, for a run of repo,
// written repo:<owner>/<repository>, whose job uses the environment env
// where it is not "", on the ref ref where it is not "": it names the
// environment where the job uses one, a pull request where the ref is
// one's, under pullRefs, and the ref otherwise.
func ghSub(repo, env, ref string) string {
	switch {
	case env != "":
		return repo + ":environment:" + env
	case strings.HasPrefix(ref, pullRefs):
		return repo + ":pull_request"
	}
	return repo + ":ref:" + ref
}

// ghRepository is the repository GitHub's repository claim names for a
// run of repo, written repo:<owner>/<repository>: <owner>/<repository>,
// each without its id.
func ghRepository(repo string) string {
	owner, name, _ := strings.Cut(strings.TrimPrefix(repo, "repo:"), "/")
	return withoutID(owner) + "/" + withoutID(name)
}

// pullRefs is what a pull request's ref begins with, as GitHub writes it
// for a run a pull request started, refs/pull/<number>/merge.
const pullRefs = "refs/pull/"

// formWritten reports whether tok, in GitHub's default form, is a run
// whose form of sub GitHub's OIDC reference
// (https://docs.github.com/en/actions/reference/security/oidc) says it
// writes: any but one whose sub is pull_request on a ref that is not a
// pull request's. The reference writes sub as pull_request "when the
// workflow is triggered by a pull request event", and the branch and tag
// forms "if the workflow is not triggered by a pull request event"; it
// names pull_request alone in its example and does not say whether
// pull_request_target, whose ref is the default branch, is a pull request
// event. So a run with no environment whose sub is pull_request, on a
// branch, may be written: on each ref tried that is not a pull request's,
// a branch's or any other, it is tried as one a narrowing may shut out,
// which is never shown false by a run that is not written, but it is
// never the run that shows that someone still gets in; a run of the
// branch form on that branch is written by a push to it. Until a run
// GitHub writes shows which form pull_request_target carries, a
// narrowing that such a run could get past is not proven.
func formWritten(x run) bool {
	sub, _ := x.claim("sub")
	ref, _ := x.claim("ref")
	rest, _ := strings.CutPrefix(sub, "repo:")
	_, form, _ := strings.Cut(rest, ":")
	return form != "pull_request" || strings.HasPrefix(ref, pullRefs)
}

// writtenRef reports whether ref is one GitHub writes for a run: a
// branch's, refs/heads/<branch>, or a tag's, refs/tags/<tag>, whose name
// git accepts (refRejected) and is not one git branch, git tag or
// git check-ref-format --branch refuses (createRefused), nor one GitHub
// refuses a push of (pushRefused) or that looks like a Git object ID
// (objectIDLike), or a pull request's,
// refs/pull/<number>/merge. GitHub's documentation of its token's claims
// lists ref and does not say a token may carry none, so a run with no
// ref, or on any other, is tried only as one a narrowing may shut out,
// never as the run that shows that someone still gets in.
func writtenRef(ref string) bool {
	for _, under := range []string{"refs/heads/", "refs/tags/"} {
		if name, ok := strings.CutPrefix(ref, under); ok && name != "" {
			refuser, _ := createRefused(ref)
			return refRejected(ref) == "" && refuser == "" && pushRefused(ref) == "" && !objectIDLike(ref)
		}
	}
	number, pull := strings.CutPrefix(ref, pullRefs)
	number, merge := strings.CutSuffix(number, "/merge")
	return pull && merge && number != "" && number[0] != '0' && strings.Trim(number, "0123456789") == ""
}

// refRejected is why git rejects ref as the name of a ref, by the rules
// of git check-ref-format (https://git-scm.com/docs/git-check-ref-format),
// each in its order there, or "" where git accepts it: no
// slash-separated component begins with a dot or ends with .lock; it
// holds a slash; no two dots in a row; no byte below \040, no \177, no
// space, ~, ^ or :; no ?, * or [; it neither begins nor ends with a
// slash, and holds no two in a row; it does not end with a dot; it holds
// no @{; it is not @ alone; and it holds no \. GitHub writes a run only
// on a branch or a tag git holds, so no run is on a ref git rejects.
func refRejected(ref string) string {
	for _, part := range strings.Split(ref, "/") {
		switch {
		case strings.HasPrefix(part, "."):
			return "a part of it between slashes begins with a dot"
		case strings.HasSuffix(part, ".lock"):
			return "a part of it between slashes ends with .lock"
		}
	}
	switch {
	case !strings.Contains(ref, "/"):
		return "it holds no slash"
	case strings.Contains(ref, ".."):
		return "it holds two dots in a row"
	case strings.ContainsFunc(ref, func(c rune) bool { return c < 0o40 || c == 0o177 }):
		return "it holds a control character"
	case strings.ContainsAny(ref, " ~^:"):
		return "it holds a space, a ~, a ^ or a :"
	case strings.ContainsAny(ref, "?*["):
		return "it holds a ?, a * or a ["
	case strings.HasPrefix(ref, "/") || strings.HasSuffix(ref, "/"):
		return "it begins or ends with a slash"
	case strings.Contains(ref, "//"):
		return "it holds two slashes in a row"
	case strings.HasSuffix(ref, "."):
		return "it ends with a dot"
	case strings.Contains(ref, "@{"):
		return "it holds @{"
	case ref == "@":
		return "it is @ alone"
	case strings.Contains(ref, `\`):
		return `it holds a \`
	}
	return ""
}

// createRefused is the command of git's that refuses ref, whose name
// git accepts as a ref's (refRejected), as a branch or a tag, said as the
// words before ref, and why, said as the words after it; or "" where
// none of these does. They are the commands the sources name, not git at
// large: git update-ref writes refs/tags/-x.
//
// Of a branch, git check-ref-format --branch "may be stricter than what
// git check-ref-format refs/heads/$name says (e.g. a dash may appear at
// the beginning of a ref component, but it is explicitly forbidden at the
// beginning of a branch name)"
// (https://git-scm.com/docs/git-check-ref-format), and git's release
// notes for 2.16.0 say "git branch" and "git checkout -b" "are now
// forbidden from creating a branch whose name is "HEAD""
// (https://github.com/git/git/blob/master/Documentation/RelNotes/2.16.0.adoc).
//
// Of a tag, git tag -- -x, run with git 2.43, printed "fatal: '-x' is not
// a valid tag name."; in 2.43 the check is strbuf_check_tag_ref in
// builtin/tag.c, which refuses a name that begins with a dash and not
// HEAD, and git tag HEAD succeeds there. git's release notes for 2.48.0
// say ""git tag" has been taught to refuse to create refs/tags/HEAD", so
// git tag refuses it from 2.48.0 on
// (https://github.com/git/git/blob/master/Documentation/RelNotes/2.48.0.adoc).
//
// A push of such a ref to a bare repository is taken, and nothing GitHub
// documents says it writes no run on one. The engine does not take a run
// on one as one GitHub writes, so it proves no narrowing that rests on
// one, and refuses a narrowing to one as not proven, never as one that
// lets no one in.
func createRefused(ref string) (refuser, why string) {
	if name, ok := strings.CutPrefix(ref, "refs/heads/"); ok {
		switch {
		case strings.HasPrefix(name, "-"):
			return "git's rules for a branch name, git check-ref-format --branch, refuse ", ", since they forbid a dash at the beginning of a branch name"
		case name == "HEAD":
			return "git branch refuses to create ", ", since git's release notes for 2.16.0 say git branch and git checkout -b are forbidden from creating a branch whose name is HEAD"
		}
	}
	if name, ok := strings.CutPrefix(ref, "refs/tags/"); ok {
		switch {
		case strings.HasPrefix(name, "-"):
			return "git tag refuses to create ", ": with git 2.43, it says a name that begins with a dash \"is not a valid tag name\""
		case name == "HEAD":
			return "git tag, from git 2.48.0 on, refuses to create ", ", as git's release notes for 2.48.0 say"
		}
	}
	return "", ""
}

// pushRefused is why GitHub refuses a push of ref as a branch or a tag,
// or "" where it does not say it does. GitHub "restricts a small number
// of branch and tag names from being pushed up": "No names which look
// like Git object IDs (40 characters containing only 0-9 and A-F)" and
// "No names beginning with refs/"
// (https://docs.github.com/en/get-started/using-git/dealing-with-special-characters-in-branch-and-tag-names);
// a push of one is refused with the error GH002, which that page does not
// name. GitHub writes a run only on a branch or a tag its repository
// holds, so no run is on one of these. The page spells a name that looks
// like a Git object ID with 0-9 and A-F alone; one with a lowercase a-f
// looks like one too, and is read as one GitHub may refuse
// (objectIDLike).
func pushRefused(ref string) string {
	for _, under := range []string{"refs/heads/", "refs/tags/"} {
		name, ok := strings.CutPrefix(ref, under)
		switch {
		case !ok:
		case len(name) == 40 && strings.Trim(name, "0123456789ABCDEF") == "":
			return "GitHub refuses a push of a branch or a tag whose name is 40 characters of 0-9 and A-F, which looks like a Git object ID"
		case strings.HasPrefix(name, "refs/"):
			return "GitHub refuses a push of a branch or a tag whose name begins with refs/"
		}
	}
	return ""
}

// objectIDLike reports whether ref is a branch's or a tag's whose name is
// 40 hexadecimal characters, a lowercase a-f among them. GitHub's page
// restricts names that look like Git object IDs, and spells them as "40
// characters containing only 0-9 and A-F" (pushRefused); a name with a
// lowercase a-f looks like one too, so the engine reads it as one GitHub
// may refuse, but does not say GitHub refuses it. It does not take a run
// on it as one GitHub writes, and proves no narrowing to it or resting on
// it.
func objectIDLike(ref string) bool {
	for _, under := range []string{"refs/heads/", "refs/tags/"} {
		if name, ok := strings.CutPrefix(ref, under); ok && len(name) == 40 && strings.Trim(name, "0123456789abcdefABCDEF") == "" && pushRefused(ref) == "" {
			return true
		}
	}
	return false
}

// decimalID reports whether id is in the form GitHub's documentation
// shows its ids in: a decimal number, digits with no leading 0. That
// documentation states no rule for an id's form; it shows a token's ids
// so, "repository_id": "74" and "repository_owner_id": "65"
// (https://docs.github.com/en/actions/concepts/security/openid-connect),
// and its reference the ids of the immutable sub,
// "repo:octo-org@123456/octo-repo@456789:ref:refs/heads/main"
// (https://docs.github.com/en/actions/reference/security/oidc).
func decimalID(id string) bool {
	return id != "" && id[0] != '0' && strings.Trim(id, "0123456789") == ""
}

// idsWritten reports whether x's repository_owner_id and repository_id,
// where it carries them, are each a decimal number (decimalID): a run
// whose id is not one, as acme, app or an empty id, is not taken as one
// GitHub writes, so it is tried only as one a narrowing may shut out, and
// a narrowing of a grant that lets in no other run is not proven.
func idsWritten(x run) bool {
	for _, claim := range []eval.ClaimKey{"repository_owner_id", "repository_id"} {
		if v, carried := x.claim(claim); carried && !decimalID(v) {
			return false
		}
	}
	return true
}

// writtenSub reports whether sub, in GitHub's default form, spells its
// owner and its repository as GitHub writes them: each with its id, as
// repo:acme@123456/app@789, or neither, as repo:acme/app. A sub with an id
// on one alone, or an @ that begins no id, is one GitHub never writes, so
// a run of it is tried only as one a narrowing may shut out.
func writtenSub(sub string) bool {
	rest, _ := strings.CutPrefix(sub, "repo:")
	repo, _, _ := strings.Cut(rest, ":")
	owner, name, _ := strings.Cut(repo, "/")
	id := func(part string) (has, ok bool) {
		name := withoutID(part)
		has = name != part
		return has, has && decimalID(part[len(name)+1:]) || !has && !strings.Contains(part, "@")
	}
	o, ownerOK := id(owner)
	r, nameOK := id(name)
	return ownerOK && nameOK && o == r
}

// withoutID is an owner or a repository as GitHub's repository claim
// names it: where sub spells it with its id, as acme@123456, the name
// before the id alone.
func withoutID(part string) string {
	name, id, found := strings.Cut(part, "@")
	if found && name != "" && id != "" && strings.Trim(id, "0123456789") == "" {
		return name
	}
	return part
}

// piece is one member of a set the engine reads whole: a literal, or,
// where prefix is true, every value that begins with text, a pattern
// whose one star ends it.
type piece struct {
	text   string
	prefix bool
}

// piecesOf are the members of set, each a piece; none where set is every
// value. ok is false where a member is no piece, or the set is Unknown.
func piecesOf(set eval.StringSet) ([]piece, bool) {
	if set == nil || set.IsTop() && !eval.IsUnknown(set) {
		return nil, true
	}
	c, err := constraintOf(set)
	if err != nil {
		return nil, false
	}
	members := []Constraint{c}
	if c.Kind == kindUnion {
		members = c.Members
	}
	var out []piece
	for _, m := range members {
		switch {
		case m.Kind == kindExact:
			out = append(out, piece{text: m.Value})
		case m.Kind == kindLike && strings.Index(m.Value, "*") == len(m.Value)-1 && !strings.Contains(m.Value, "?"):
			out = append(out, piece{text: strings.TrimSuffix(m.Value, "*"), prefix: true})
		default:
			return nil, false
		}
	}
	return out, true
}

// ghSubject is a sub the engine reads whole in GitHub's default form: a
// literal owner and repository, or the owner's every repository where
// name is "", then everything where form is "", or form environment or
// ref with after the piece that follows it, or form pull_request.
type ghSubject struct {
	owner, name, form string
	after             piece
}

// readSubject reads p as a ghSubject; ok is false where it is not one.
func readSubject(p piece) (ghSubject, bool) {
	rest, found := strings.CutPrefix(p.text, "repo:")
	part := func(s string) bool {
		return s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.@") == ""
	}
	if !found {
		return ghSubject{}, false
	}
	if owner, ok := strings.CutSuffix(rest, "/"); ok && p.prefix && part(owner) {
		return ghSubject{owner: owner}, true
	}
	repo, after, colon := strings.Cut(rest, ":")
	owner, name, slash := strings.Cut(repo, "/")
	if !colon || !slash || !part(owner) || !part(name) {
		return ghSubject{}, false
	}
	s := ghSubject{owner: owner, name: name}
	for _, form := range []string{"environment", "ref"} {
		if v, ok := strings.CutPrefix(after, form+":"); ok && (p.prefix || v != "") {
			s.form, s.after = form, piece{text: v, prefix: p.prefix}
			return s, true
		}
	}
	switch {
	case p.prefix && after == "":
		return s, true
	case !p.prefix && after == "pull_request":
		s.form = "pull_request"
		return s, true
	}
	return ghSubject{}, false
}

// pool is what the engine tries a narrowing on: for each slot of a run
// in GitHub's default form (its owner, its repository, its environment,
// its ref, and each other claim), the pieces the grants' terms name, and
// whole, for each grant, whether every term of it is read whole. Where
// each term a question is asked of is read whole, the runs tried answer
// it for every run in that form: each value of a slot holds the same
// pieces as one of the values tried, a literal or a fresh value after
// each prefix. Where one is not, its runs are a sample, which can show
// that a run gets in but never that none does.
type pool struct {
	pieces map[string][]piece
	whole  map[int]bool
	// ids are, of each owner's name, the ids of the owner's literals
	// that spell it with one, as name@id: each once, kept so owners asks
	// of a run's owner alone, not of every owner piece
	ids map[string]map[string]bool
}

// tries is the pool of grant i's narrowing n: the terms of every grant of
// the issuer, the value named, the repository, the values of list and
// the owners declared, so a run of each is tried.
func (r *reading) tries(i int, n Narrowing, list []string, declared []ring.Declaration) pool {
	pl := pool{pieces: map[string][]piece{}, whole: map[int]bool{}}
	pl.literal("claim:aud", "sts.amazonaws.com")
	// whether a ref begins refs/pull/ decides the form of sub GitHub writes
	// for a run on it (ghSub), so it is a prefix of the refs tried: a ref
	// under it that no grant names is tried, as well as each one named
	pl.pieces["ref"] = append(pl.pieces["ref"], piece{text: pullRefs, prefix: true})
	pl.literal(n.Claim, n.Value)
	pl.literal(n.Claim, list...)
	if owner, name, ok := strings.Cut(n.Repository, "/"); ok {
		pl.literal("owner", owner)
		pl.literal("name", name)
	}
	for _, d := range declared {
		switch {
		case d.Namespace != ring.NamespaceGitHub || d.Name == "":
		case d.ID != "":
			pl.literal("owner", d.Name+"@"+d.ID)
		default:
			pl.literal("owner", d.Name)
		}
	}
	for q, o := range r.grants {
		if !r.mayApply(i, q) {
			continue
		}
		pl.whole[q] = o.Exact()
		for _, t := range o.Admits.Terms() {
			pl.whole[q] = pl.add(t) && pl.whole[q]
		}
	}
	pl.ids = map[string]map[string]bool{}
	for _, p := range pl.pieces["owner"] {
		if name := withoutID(p.text); !p.prefix && name != p.text {
			if pl.ids[name] == nil {
				pl.ids[name] = map[string]bool{}
			}
			pl.ids[name][p.text[len(name)+1:]] = true
		}
	}
	return pl
}

// owners reports whether sub, in GitHub's default form, is of an owner
// declared, as the declarations and the policy hold it: in the name form,
// of the name declared; or with an id, the id declared where one is,
// else, of the name declared, an id the policy names for that name where
// it names one, else any one. A run of the name with another id, as of a
// name re-registered, is one GitHub can write, so it is tried as a run a
// narrowing may shut out, but it is not the owner's, so it never shows
// that the owner's runs still get in.
//
// The run's other claims agree with the ids its sub spells, and its id is
// the one its repository_owner_id carries where its sub spells none:
// GitHub's OIDC reference (https://docs.github.com/en/actions/reference/security/oidc)
// gives the immutable form "repo:OWNER@OWNER-ID/REPO@REPO-ID:ref:refs/heads/BRANCH",
// "an immutable default subject format that includes both the owner ID
// and repository ID", and the claims repository_owner_id, "The ID of the
// organization in which the repository is stored", and repository_id,
// "The ID of the repository from where the workflow is running", so the
// token of one run writes each id alike in both; a run whose
// repository_owner_id or repository_id is not the id its sub spells is
// one GitHub never writes.
func (pl pool) owners(x run, declared []ring.Declaration) bool {
	sub, _ := x.claim("sub")
	rest, _ := strings.CutPrefix(sub, "repo:")
	repo, _, _ := strings.Cut(rest, ":")
	part, repoPart, _ := strings.Cut(repo, "/")
	name := withoutID(part)
	id := strings.TrimPrefix(part[len(name):], "@")
	repoID := strings.TrimPrefix(repoPart[len(withoutID(repoPart)):], "@")
	ownerID, ownerCarried := x.claim("repository_owner_id")
	if v, carried := x.claim("repository_id"); carried && repoID != "" && v != repoID || ownerCarried && id != "" && ownerID != id {
		return false
	}
	if ownerCarried && id == "" {
		id = ownerID
	}
	named := pl.ids[name]
	return slices.ContainsFunc(declared, func(d ring.Declaration) bool {
		switch {
		case d.Namespace != ring.NamespaceGitHub:
			return false
		case id == "":
			return d.Name != "" && d.Name == name
		case d.ID != "":
			return d.ID == id && (d.Name == "" || d.Name == name)
		}
		return d.Name == name && (len(named) == 0 || named[id])
	})
}

// literal adds each value to slot as a literal.
func (pl pool) literal(slot string, values ...string) {
	for _, v := range values {
		pl.pieces[slot] = append(pl.pieces[slot], piece{text: v})
	}
}

// named reports whether v is a literal of slot: for an audience, one
// GitHub writes by default or a grant names, not a fresh value tried only
// to prove that no run gets in.
func (pl pool) named(slot, v string) bool {
	return slices.Contains(pl.pieces[slot], piece{text: v})
}

// add adds the pieces of term to the pool, and reports whether term is
// read whole; where it is not, a witness of each value it names is added.
func (pl pool) add(term eval.Term) bool {
	whole := true
	for claim, set := range term {
		ps, ok := piecesOf(set)
		switch claim {
		case "sub":
			for _, p := range ps {
				s, read := readSubject(p)
				ok = ok && read
				if read {
					pl.literal("owner", s.owner)
					if s.name != "" {
						pl.literal("name", s.name)
					}
					if s.form == "environment" || s.form == "ref" {
						pl.pieces[s.form] = append(pl.pieces[s.form], s.after)
					}
				}
			}
			if !ok {
				repos, envs, refs, _ := subjects(eval.Term{"sub": set})
				for _, repo := range repos {
					owner, name, _ := strings.Cut(strings.TrimPrefix(repo, "repo:"), "/")
					pl.literal("owner", owner)
					pl.literal("name", name)
				}
				pl.literal("environment", envs...)
				pl.literal("ref", refs...)
			}
		case "environment", "ref":
			if ok {
				pl.pieces[string(claim)] = append(pl.pieces[string(claim)], ps...)
			} else {
				pl.literal(string(claim), values(set)...)
			}
		case repositoryClaim:
			for _, p := range ps {
				owner, name, slash := strings.Cut(p.text, "/")
				ok = ok && slash && owner != "" && (p.prefix == (name == ""))
				pl.literal("owner", owner)
				if name != "" {
					pl.literal("name", name)
				}
			}
			if !ok {
				for _, v := range values(set) {
					owner, name, _ := strings.Cut(v, "/")
					pl.literal("owner", owner)
					pl.literal("name", name)
				}
			}
		default:
			for _, p := range ps {
				ok = ok && !p.prefix
				pl.literal("claim:"+string(claim), p.text)
			}
			if !ok {
				pl.literal("claim:"+string(claim), values(set)...)
			}
		}
		whole = whole && ok
	}
	return whole
}

// values are the values tried for slot: each literal, and after each
// prefix, and after nothing, a value that begins with no longer piece and
// is no literal, so it holds just the pieces the prefix holds, of a ref
// one GitHub writes where the engine finds one; for an
// owner or a repository, each spelled with an id too, which GitHub's
// repository claim names without it.
//
// It keeps what it has made, the literals and their names without an id
// as sets, and the pieces' texts sorted, so it is near linear in the
// pieces, however many a policy names.
func (pl pool) values(slot string) []string {
	ps := pl.pieces[slot]
	named := slot == "owner" || slot == "name"
	texts := make([]string, 0, len(ps))
	literals, bare, prefixes := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, p := range ps {
		texts = append(texts, p.text)
		prefixes[p.text] = prefixes[p.text] || p.prefix
		if !p.prefix {
			literals[p.text] = true
			if named {
				bare[withoutID(p.text)] = true
			}
		}
	}
	slices.Sort(texts)
	// taken reports whether a piece begins with v, the first text not
	// before it doing so where any does, or v is a literal's name
	taken := func(v string) bool {
		k, _ := slices.BinarySearch(texts, v)
		return k < len(texts) && strings.HasPrefix(texts[k], v) || bare[v]
	}
	// fresh is after and one character no piece holds next after it, so
	// no piece begins with it: no piece longer than after is a prefix of
	// it, since one would begin with it, and it is no literal. Every
	// value whose longest prefix piece is after, and that is no literal,
	// holds the same pieces, the prefix pieces that after begins with;
	// there are finitely many pieces, and so a character none holds.
	fresh := func(after string) string {
		for _, c := range "xyzabcdefghijklmnopqrstuvw0123456789" {
			if v := after + string(c); !taken(v) {
				return v
			}
		}
		for c := rune(0xc0); ; c++ {
			if v := after + string(c); !taken(v) {
				return v
			}
		}
	}
	// alike reports whether v holds the same pieces as fresh(after): it
	// begins with after, no longer prefix piece begins it, and it is no
	// literal
	alike := func(v, after string) bool {
		if !strings.HasPrefix(v, after) || literals[v] {
			return false
		}
		for k := len(after) + 1; k <= len(v); k++ {
			if prefixes[v[:k]] {
				return false
			}
		}
		return true
	}
	// tried is the value tried after a prefix: of a ref, one GitHub writes
	// (writtenRef) that holds the same pieces as fresh(after), where the
	// engine finds one, so a run on it may show that someone gets in; and
	// otherwise fresh(after). Either holds the pieces each value does whose
	// longest prefix piece is after.
	tried := func(after string) string {
		if slot != "ref" {
			return fresh(after)
		}
		for _, c := range "xyzabcdefghijklmnopqrstuvw0123456789" {
			for _, v := range []string{after + string(c), "refs/heads/" + string(c), "refs/tags/" + string(c)} {
				if writtenRef(v) && alike(v, after) {
					return v
				}
			}
		}
		for _, c := range "0123456789" {
			for _, v := range []string{after + string(c) + "/merge", pullRefs + string(c) + "/merge"} {
				if writtenRef(v) && alike(v, after) {
					return v
				}
			}
		}
		return fresh(after)
	}
	var out []string
	made := map[string]bool{}
	add := func(v string) {
		if !made[v] {
			made[v] = true
			out = append(out, v)
		}
	}
	seen := map[piece]bool{}
	withID := map[string]string{}
	for _, p := range ps {
		if seen[p] {
			continue
		}
		seen[p] = true
		if p.prefix {
			add(tried(p.text))
			continue
		}
		add(p.text)
		if named && p.text != "" {
			name := withoutID(p.text)
			v, found := withID[name]
			for id := 9; !found; id++ {
				v = name + "@" + strconv.Itoa(id)
				found = !literals[v]
			}
			withID[name] = v
			add(v)
		}
	}
	add(tried(""))
	return out
}

// tryCap is the most runs the engine tries a narrowing on. The runs are
// the product of the values tried for each slot, so a few claims of a few
// values each make many; past the cap the engine says it does not prove
// the edit, rather than try them. Measured natively, a narrowing whose
// runs are the cap answers in 0.002 s, allocating 0.3 MB in all and
// holding under 8 MB at once, since it holds one run at a time
// (BenchmarkANarrowingAtTheCap, TestANarrowingTriesNoMoreThanItsCap); the
// WebAssembly build carries no narrowing.
const tryCap = 101_250

// tooManyWords is why a narrowing whose runs are past tryCap is refused.
func tooManyWords() []Span {
	return spans(Span{Text: "the engine would have to try more than " + groupedDigits(tryCap) + " runs in GitHub's default form to prove it, which is past what it tries, so it does not prove the edit."})
}

// groupedDigits is n written with a comma before each group of three
// digits, as 90,000.
func groupedDigits(n int) string {
	d := strconv.Itoa(n)
	for k := len(d) - 3; k > 0; k -= 3 {
		d = d[:k] + "," + d[k:]
	}
	return d
}

// times is a times b, or math.MaxInt where that is more; neither is
// negative.
func times(a, b int) int {
	if a == 0 || b == 0 {
		return 0
	}
	if a > math.MaxInt/b {
		return math.MaxInt
	}
	return a * b
}

// plus is a plus b, or math.MaxInt where that is more; neither is
// negative.
func plus(a, b int) int {
	if a > math.MaxInt-b {
		return math.MaxInt
	}
	return a + b
}

// others are the slots of the pool runs takes a value of for a claim
// other than the sub, environment, ref and repository runs writes, in
// order, each with its values.
func (pl pool) others() (claims []eval.ClaimKey, values [][]string) {
	for _, slot := range slices.Sorted(maps.Keys(pl.pieces)) {
		claim, other := strings.CutPrefix(slot, "claim:")
		if !other || claim == "sub" || claim == "environment" || claim == "ref" || claim == repositoryClaim {
			continue
		}
		claims = append(claims, eval.ClaimKey(claim))
		values = append(values, pl.values(slot))
	}
	return claims, values
}

// trial is the values a pool tries (values): of each claim other than
// the sub, environment, ref and repository runs writes (others), and of
// the owner, the repository's name, the environment and the ref. They
// are made once of a pool, and count and runs each read them, so neither
// makes them again. The rest is made once the runs are counted within
// the cap (shape), and kept as the runs are made: tails and shapes, the
// forms of a run of each owner and repository; valid, whether each tail
// is in UTF-8, and allValid, whether all are; written, whether each ref
// is one GitHub writes, as writtenRef says, decided when first asked; and
// blocks, the number of the last block made, so no two blocks of a trial
// share one.
type trial struct {
	claims                    []eval.ClaimKey
	values                    [][]string
	owners, names, envs, refs []string
	tails                     []string
	valid                     []bool
	allValid                  bool
	shapes                    []shape
	written                   []uint8
	blocks                    int
}

// trial is the values pl tries.
func (pl pool) trial() *trial {
	t := &trial{owners: pl.values("owner"), names: pl.values("name"), envs: pl.values("environment"), refs: pl.values("ref")}
	t.claims, t.values = pl.others()
	return t
}

// count is how many runs runs makes, counted before any is made, or
// math.MaxInt where that is more.
func (t *trial) count() int {
	n := 1
	for _, vs := range t.values {
		n = times(n, len(vs))
	}
	envs, refs := len(t.envs), len(t.refs)
	notPulls := 0
	for _, ref := range t.refs {
		if !strings.HasPrefix(ref, pullRefs) {
			notPulls++
		}
	}
	n = times(n, times(len(t.owners), len(t.names)))
	return times(n, plus(plus(times(envs, 1+refs), refs), notPulls))
}

// shape is the form of a run of an owner and a repository's name (block):
// tail, the index of the tail its sub ends with after
// repo:<owner>/<repository>, the tail ghSub writes for its environment
// and ref; env and ref, the indexes of its environment and its ref, each
// -1 where it carries none.
type shape struct{ tail, env, ref int }

// shape makes the tails and shapes of the runs, once, in the order runs
// makes them: of each environment tried, a run with each ref tried or
// none, then of each ref tried, a run with no environment, and on each
// that is not a pull request's, a run whose sub is pull_request. An
// environment or a ref tried that is "" is one the run carries none of,
// as a token holds no claim of "".
func (t *trial) shape() {
	if t.shapes != nil {
		return
	}
	at := map[string]int{}
	tail := func(env, ref string) int {
		s := ghSub("", env, ref)
		k, made := at[s]
		if !made {
			k = len(t.tails)
			at[s] = k
			t.tails = append(t.tails, s)
			t.valid = append(t.valid, utf8.ValidString(s))
		}
		return k
	}
	index := func(vs []string, k int) int {
		if k < 0 || vs[k] == "" {
			return -1
		}
		return k
	}
	t.shapes = []shape{}
	for e, env := range t.envs {
		for r := -1; r < len(t.refs); r++ {
			ref := ""
			if r >= 0 {
				ref = t.refs[r]
			}
			t.shapes = append(t.shapes, shape{tail(env, ref), index(t.envs, e), index(t.refs, r)})
		}
	}
	for r, ref := range t.refs {
		pull := shape{tail("", pullRefs), -1, index(t.refs, r)}
		if !strings.HasPrefix(ref, pullRefs) {
			// the second a run that may be of pull_request_target
			// (formWritten)
			t.shapes = append(t.shapes, shape{tail("", ref), -1, index(t.refs, r)})
		}
		t.shapes = append(t.shapes, pull)
	}
	t.allValid = !slices.Contains(t.valid, false)
	t.written = make([]uint8, len(t.refs))
}

// block is the runs of one owner and repository's name tried: a, the
// sub each run of them begins with, repo:<owner>/<repository>, each
// run's sub a followed by its tail (ghSub), written into the one buffer
// a pass of runs makes, not a string of each block. id is the block's
// number in its trial, and the rest is made of a when first asked for:
// each sub, the repository, and whether a is in UTF-8.
type block struct {
	t          *trial
	id         int
	owner      string
	name       string
	a          []byte
	subs       []string
	repository string
	valid      uint8
}

// sub is the sub of the runs of b whose tail is the trial's tail.
func (b *block) sub(tail int) string {
	if b.subs[tail] == "" {
		b.subs[tail] = string(b.a) + b.t.tails[tail]
	}
	return b.subs[tail]
}

// repo is the repository GitHub's repository claim names for the runs of
// b (ghRepository).
func (b *block) repo() string {
	if b.repository == "" {
		b.repository = ghRepository("repo:" + b.owner + "/" + b.name)
	}
	return b.repository
}

// inUTF8 reports whether a is in UTF-8: a sub of b is exactly where a and
// its tail both are, since its tail begins with a colon, which no rune
// a leaves unfinished takes as its own.
func (b *block) inUTF8() bool {
	if b.valid == 0 {
		b.valid = 1
		if utf8.Valid(b.a) {
			b.valid = 2
		}
	}
	return b.valid == 2
}

// run is one run in GitHub's default form a trial makes: of the block b,
// in the shape s, with the value of each other claim of the trial its
// index in at. It is read by its values' indexes, so deciding it is a
// lookup of what each value is decided once, and no token of it is
// written: claim reads it as a token holds it.
type run struct {
	b  *block
	s  shape
	at []int
}

// claim is the value of the claim key the run's token holds, and whether
// it holds one: its sub, its environment and ref where it carries them,
// its repository, the value of each other claim tried, and the audience
// GitHub writes by default where no other claim tried is the audience.
func (x run) claim(key eval.ClaimKey) (string, bool) {
	t := x.b.t
	switch key {
	case "sub":
		return x.b.sub(x.s.tail), true
	case "environment":
		return heldAt(t.envs, x.s.env)
	case "ref":
		return heldAt(t.refs, x.s.ref)
	case repositoryClaim:
		return x.b.repo(), true
	}
	if k := slices.Index(t.claims, key); k >= 0 {
		return t.values[k][x.at[k]], true
	}
	if key == "aud" {
		return "sts.amazonaws.com", true
	}
	return "", false
}

// heldAt is the value of vs at k, and false where k is -1, for none.
func heldAt(vs []string, k int) (string, bool) {
	if k < 0 {
		return "", false
	}
	return vs[k], true
}

// onWrittenRef reports whether the run's ref is one GitHub writes
// (writtenRef), as the trial decides each ref once.
func (x run) onWrittenRef() bool {
	t := x.b.t
	if x.s.ref < 0 {
		return writtenRef("")
	}
	if t.written[x.s.ref] == 0 {
		t.written[x.s.ref] = 1
		if writtenRef(t.refs[x.s.ref]) {
			t.written[x.s.ref] = 2
		}
	}
	return t.written[x.s.ref] == 2
}

// runs are the runs of the values tried, each in GitHub's default form
// (ghSub), made one at a time as they are asked for, none held: of each
// owner and repository tried, a run whose job uses each environment
// tried, with each ref tried or none, and a run on each ref tried with
// none, and, on each ref tried that is not a pull request's, a run with
// none whose sub is pull_request, as one of pull_request_target on a
// branch may be (formWritten); each with each value of each other claim
// tried, innermost. There are count of them. Each is read through the
// one block and the one slice of indexes a pass of runs makes, so a
// caller keeps what it reads of a run, never the run, which holds the
// next once it is asked for.
func (t *trial) runs() iter.Seq[run] {
	return t.runsOf(nil)
}

// runsOf are the runs of runs of each block keep holds of, or of every
// block where keep is nil, in the order runs makes them.
func (t *trial) runsOf(keep func(*block) bool) iter.Seq[run] {
	t.shape()
	return func(yield func(run) bool) {
		for _, vs := range t.values {
			if len(vs) == 0 {
				return
			}
		}
		at := make([]int, len(t.values))
		b := &block{t: t, subs: make([]string, len(t.tails))}
		for _, owner := range t.owners {
			for _, name := range t.names {
				t.blocks++
				a, subs := b.a[:0], b.subs
				clear(subs)
				a = append(append(append(append(a, "repo:"...), owner...), '/'), name...)
				*b = block{t: t, id: t.blocks, owner: owner, name: name, a: a, subs: subs}
				if keep != nil && !keep(b) {
					continue
				}
				for _, s := range t.shapes {
					clear(at)
					for {
						if !yield(run{b, s, at}) {
							return
						}
						k := len(at) - 1
						for ; k >= 0; k-- {
							if at[k]++; at[k] < len(t.values[k]) {
								break
							}
							at[k] = 0
						}
						if k < 0 {
							break
						}
					}
				}
			}
		}
	}
}

// anyRun reports whether a run of runs is one f holds of, making none
// after it.
func anyRun(runs iter.Seq[run], f func(run) bool) bool {
	for x := range runs {
		if f(x) {
			return true
		}
	}
	return false
}

// mayApply reports whether grant q may apply to the tokens of grant i's
// issuer: one of the issuer's own, or one that names no issuer, the face
// of "*" for every identity or a principal the parser does not read, as
// Federated "*" and NotPrincipal are, unless its statement's actions are
// ones no token is presented through (assumesWithoutAToken), as admits
// --token reads it. An Allow that may apply counts as one of the issuer's
// does, in what still lets a run in and what is not proven not to.
func (r *reading) mayApply(i, q int) bool {
	o := r.grants[q]
	if o.Issuer == r.grants[i].Issuer {
		return true
	}
	return o.Issuer == "" && !assumesWithoutAToken(o, r.doc.Statements[r.statements[q]])
}

// mayDeny reports whether grant q is a Deny that may apply to the tokens
// of grant i's issuer (mayApply).
func (r *reading) mayDeny(i, q int) bool {
	return r.grants[q].Effect == trust.Deny && r.mayApply(i, q)
}

// deniesNotWhole are the numbers of the Denies that may apply to the
// tokens of grant i's issuer (mayDeny) and are not read whole. Such a
// Deny may refuse every run: one the parser could not evaluate is read
// as refusing none and is not applied, which keeps what an Allow lets in
// an upper bound, never proof that a run gets past it; admits --token
// says it may refuse the token.
func (r *reading) deniesNotWhole(i int) []int {
	var out []int
	for q, d := range r.grants {
		if r.mayDeny(i, q) && !d.Exact() {
			out = append(out, q+1)
		}
	}
	return out
}

// deniedAll are the numbers of the Deny grants that may apply to the
// tokens of grant i's issuer (mayDeny) and refuse, or are not proven not
// to refuse, each run of in, where every run of in is so; none where one
// gets past every Deny. A Deny not read whole is not proven not to refuse
// any run, and is refused before this is asked (deniesNotWhole). admits
// decides each grant's set (deciders).
func (r *reading) deniedAll(i int, in iter.Seq[run], admits *judge) []int {
	var out []int
	for x := range in {
		var by []int
		for q, d := range r.grants {
			if r.mayDeny(i, q) && (!d.Exact() || admits.decide(q, x) != eval.Outside) {
				by = append(by, q+1)
			}
		}
		if len(by) == 0 {
			return nil
		}
		for _, q := range by {
			if !slices.Contains(out, q) {
				out = append(out, q)
			}
		}
	}
	slices.Sort(out)
	return out
}

// notProvenShut are the numbers of the Allow grants but i that may apply
// to the tokens of grant i's issuer (mayApply) and are not proven not to
// let in a run narrowed shuts out of grant i. Another grant is proven so
// where, for each of its terms and each of grant i's, the two are
// disjoint, as the sets' own Meet proves
// it; or each term of their overlap is within a term of narrowed, or of
// an exact Deny of the issuer whose principal names grant i's provider
// (sameProvider); or both terms, and every Deny of the issuer, are read
// whole, so the runs tried, none of which it let in, are every run in
// GitHub's default form (pool), and no meet is made. decided is false
// where the meets are past what m has left, and then nothing is proven.
func (r *reading) notProvenShut(i int, narrowed trust.Grant, tries pool, m *meetBudget) (out []int, decided bool) {
	g := r.grants[i]
	var denies []eval.Term
	deniesWhole := true
	for q, d := range r.grants {
		if d.Effect == trust.Deny && d.Issuer == g.Issuer {
			deniesWhole = deniesWhole && tries.whole[q]
			if d.Exact() && r.sameProvider(i, q) {
				denies = append(denies, d.Admits.Terms()...)
			}
		}
	}
	// inside reports whether t is within a term of in, and ok false where
	// that is past what m has left
	inside := func(t eval.Term, in []eval.Term) (found, ok bool) {
		for _, o := range in {
			if found, ok = m.within(t, o); found || !ok {
				return found, ok
			}
		}
		return false, true
	}
	for q, o := range r.grants {
		if q == i || o.Effect != trust.Allow || !r.mayApply(i, q) {
			continue
		}
		if tries.whole[i] && tries.whole[q] && deniesWhole {
			continue
		}
		for _, gt := range g.Admits.Terms() {
			for _, ot := range o.Admits.Terms() {
				met, ok := m.meet(gt, ot)
				if !ok {
					return nil, false
				}
				for _, both := range met {
					narrowedIn, ok := inside(both, narrowed.Admits.Terms())
					if !ok {
						return nil, false
					}
					if narrowedIn {
						continue
					}
					denied, ok := inside(both, denies)
					if !ok {
						return nil, false
					}
					if !denied {
						out = append(out, q+1)
					}
				}
			}
		}
	}
	return slices.Compact(out), true
}

// deniedWords is why a narrowing of grant number is refused where each
// run the engine finds it letting in is refused by a Deny of the grants
// numbered denies, or is not proven not to be.
func deniedWords(number int, denies []int) []Span {
	return spans(Span{Text: "with the condition added, each run in GitHub's default form the engine finds grant " + strconv.Itoa(number) + " letting in is refused by " + grantNames(denies) + ", a Deny, or is not proven to get past it, so the engine does not prove that any run gets in with the condition."})
}

// notWholeWords is why a narrowing of grant number is refused where the
// Denies numbered denies may apply to its issuer's tokens and are not
// read whole, so each may refuse every run it lets in.
func notWholeWords(number int, denies []int) []Span {
	who := grantNames(denies) + ", a Deny that may apply to the tokens grant " + strconv.Itoa(number) + " lets in, is not read whole, so it may refuse"
	if len(denies) > 1 {
		who = grantNames(denies) + ", Denies that may apply to the tokens grant " + strconv.Itoa(number) + " lets in, are not read whole, so each may refuse"
	}
	return spans(Span{Text: who + " every run, and the engine does not prove that any run gets in with the condition."})
}

// unprovenWords is why a narrowing of grant number is refused where the
// grants numbered others are not proven not to let in a run it shuts out.
func unprovenWords(number int, others []int) []Span {
	n := strconv.Itoa(number)
	return spans(Span{Text: "the engine does not prove that " + grantNames(others) + " does not still let in runs the condition would shut out of grant " + n + ", so it does not prove that narrowing grant " + n + " shuts them out of the role."})
}

// grantNames are the grants numbered, in words: grant 2, or grants 2 and 3.
func grantNames(numbers []int) string {
	names := make([]string, len(numbers))
	for k, q := range numbers {
		names[k] = strconv.Itoa(q)
	}
	if len(names) == 1 {
		return "grant " + names[0]
	}
	return "grants " + strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

// repositoriesOf are the repositories a term's repository names, each
// written repo:<owner>/<repository>, as a witness writes each value.
func repositoriesOf(term eval.Term) []string {
	var out []string
	for _, v := range values(term[repositoryClaim]) {
		out = append(out, "repo:"+v)
	}
	return out
}

// isRepository reports whether name is written <owner>/<repository>, each
// part not empty and in letters, digits, -, _ and . alone, as GitHub
// names them.
func isRepository(name string) bool {
	owner, repo, found := strings.Cut(name, "/")
	part := func(p string) bool {
		return p != "" && strings.Trim(p, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.") == ""
	}
	return found && part(owner) && part(repo)
}

// subjects are the repositories a term's sub names, each written
// repo:<owner>/<repository>, and the environments and refs it names after
// them: of each value of the set, as a witness writes it, the text up to
// its second colon, with a repository named x where a pattern leaves its
// name to a wildcard, then what follows environment: or ref:; and any
// repository where the term does not constrain sub. ok is false where no
// value is in that form.
func subjects(term eval.Term) (repos, envs, refs []string, ok bool) {
	set, constrained := term["sub"]
	if !constrained || set.IsTop() {
		return []string{"repo:x/x"}, nil, nil, true
	}
	var rs, es, fs distinct
	for _, v := range values(set) {
		rest, prefixed := strings.CutPrefix(v, "repo:")
		repo, after, _ := strings.Cut(rest, ":")
		owner, name, slash := strings.Cut(repo, "/")
		if !prefixed || !slash || owner == "" {
			continue
		}
		if name == "" {
			name = "x"
		}
		rs.add("repo:" + owner + "/" + name)
		if env, found := strings.CutPrefix(after, "environment:"); found && env != "" {
			es.add(env)
		}
		if ref, found := strings.CutPrefix(after, "ref:"); found && ref != "" {
			fs.add(ref)
		}
	}
	return rs.list, es.list, fs.list, len(rs.list) > 0
}

// values are a value of each member of set where it is a union, or of the
// set, as a witness writes it; none where set is nil, every value, or one
// the engine does not read.
func values(set eval.StringSet) []string {
	if set == nil {
		return nil
	}
	c, err := constraintOf(set)
	if err != nil {
		return nil
	}
	members := []Constraint{c}
	if c.Kind == kindUnion {
		members = c.Members
	}
	var out distinct
	for _, m := range members {
		if w, ok := m.witness(); ok {
			out.add(w)
		}
	}
	return out.list
}

// distinct is values, each once, in the order first added, and the set
// of them, so a value is added in one lookup however many there are.
type distinct struct {
	list []string
	seen map[string]bool
}

// add adds v to d where it is not in it.
func (d *distinct) add(v string) {
	if d.seen[v] {
		return
	}
	if d.seen == nil {
		d.seen = map[string]bool{}
	}
	d.seen[v] = true
	d.list = append(d.list, v)
}

// decider is how a token is decided against an AdmittedSet as its Decide
// does: Inside where a term holds each of its claims, Outside where each
// term refuses one, Undecided otherwise, a claim missing from the token
// held only by a set that is top; a narrowing decides its runs by it, made
// for their trial (judge). A set of pieces (piecesOf), each in UTF-8,
// is decided by an index of them, so a value is decided against the
// pieces that can admit it, its own text and its prefixes, not against
// each piece of the set: the set lets in v exactly where v is a literal
// of it, or begins with a prefix of it, as a pattern whose one star ends
// it matches, rune by rune, a value of valid UTF-8. Any other set, or a
// value not in UTF-8 that the index does not let in, is decided by the
// set itself. Each term holds its claims in order of the claim.
type decider [][]claimCheck

// claimCheck is the claimDecider of one claim of a term.
type claimCheck struct {
	claim eval.ClaimKey
	claimDecider
}

// claimDecider decides one claim of a term: by set, or where literals is
// not nil, by literals and prefixes, the texts of set's pieces, and
// lengths, the lengths of the prefixes, each once, shortest first, so a
// value is looked up by its prefixes of those lengths alone. stems are the
// prefixes cut to the shortest of those lengths: a value whose first bytes
// are no stem begins with no prefix, and is looked up once, not once for
// each length. A narrowing decides tens of thousands of runs this way, most
// of them let in by no prefix. A set of one literal and no prefix, as an
// aud or the environment a narrowing names, is the literal only, compared
// with a value rather than looked up.
type claimDecider struct {
	set                       eval.StringSet
	literals, prefixes, stems map[string]bool
	lengths                   []int
	only                      string
}

// deciders are a decider of each grant's set, by the grant's number less
// one.
func (r *reading) deciders() []decider {
	out := make([]decider, len(r.grants))
	for q, o := range r.grants {
		out[q] = deciderOf(o.Admits)
	}
	return out
}

// deciderOf is the decider of a.
func deciderOf(a eval.AdmittedSet) decider {
	terms := a.Terms()
	out := make(decider, len(terms))
	for k, term := range terms {
		for _, claim := range slices.Sorted(maps.Keys(term)) {
			out[k] = append(out[k], claimCheck{claim, claimDeciderOf(term[claim])})
		}
	}
	return out
}

// claimDeciderOf is the claimDecider of set: indexed where set is no top
// and its pieces are each in UTF-8.
func claimDeciderOf(set eval.StringSet) claimDecider {
	c := claimDecider{set: set}
	if set == nil || set.IsTop() {
		return c
	}
	ps, ok := piecesOf(set)
	if !ok || len(ps) == 0 || slices.ContainsFunc(ps, func(p piece) bool { return !utf8.ValidString(p.text) }) {
		return c
	}
	c.literals, c.prefixes, c.stems = map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, p := range ps {
		if p.prefix {
			c.prefixes[p.text] = true
			c.lengths = append(c.lengths, len(p.text))
		} else {
			c.literals[p.text] = true
		}
	}
	slices.Sort(c.lengths)
	c.lengths = slices.Compact(c.lengths)
	if len(c.lengths) > 0 {
		for p := range c.prefixes {
			c.stems[p[:c.lengths[0]]] = true
		}
	}
	if len(ps) == 1 && !ps[0].prefix {
		c.only = ps[0].text
	}
	return c
}

// decide is whether v is in the claim's set, as eval.Decide says. A value
// the index lets in is in the set whether or not it is in UTF-8: it is a
// literal, which is in UTF-8, so it is too, or it begins with the bytes
// of a prefix in UTF-8, whose runes it then begins with. Only a value the
// index refuses is asked whether it is in UTF-8, and decided by the set
// where it is not.
func (c claimDecider) decide(v string) eval.Membership {
	if c.literals == nil {
		return eval.Decide(c.set, v)
	}
	if c.only != "" && v == c.only || c.only == "" && c.literals[v] {
		return eval.Inside
	}
	if len(c.lengths) > 0 && len(v) >= c.lengths[0] && c.stems[v[:c.lengths[0]]] {
		for _, k := range c.lengths {
			if k > len(v) {
				break
			}
			if c.prefixes[v[:k]] {
				return eval.Inside
			}
		}
	}
	if !utf8.ValidString(v) {
		return eval.Decide(c.set, v)
	}
	return eval.Outside
}

// judge decides the runs of a trial against the grants' sets, as their
// deciders decide a token of each run: each claim of each term a
// runCheck, which decides each value of its slot once and looks it up
// for each run after, so a run is decided by a few lookups, not a token
// written and each of its claims looked up and decided again. A sub is
// decided for each block of runs at once (subIndex), and the sets of
// pieces a sub is decided by are shared by the grants that write them
// alike, as the narrowed grant writes the grant's. of are the deciders of
// the grants, each made into a runDecider when first asked for.
type judge struct {
	t       *trial
	of      []decider
	made    []runDecider
	indexes []*subIndex
}

// runDecider is a decider made for a trial's runs: of each term, a
// runCheck of each of its claims, in its order.
type runDecider [][]*runCheck

// runCheck decides one claim of a term, as its claimDecider decides the
// value a run's token holds of it, by where the value is read from:
// the sub, the repository, the environment, the ref, the other claim of
// that index, or fixed, a claim of the same value in every run. known
// is, of each value of the slot, 0 until it is decided and then its
// Membership plus 1: of a sub's, the tails of block's runs, where the set
// is not indexed; of the repository's, block's one. A run that carries no environment or ref
// is fixed, as a token with no such claim is decided. index is what a
// sub is decided by where the claim's set is indexed. refusesAll is, of
// an other claim, 0 until refuses asks, then 2 where the set refuses each
// of its values, and 1 where not.
type runCheck struct {
	claimDecider
	from       int
	fixed      eval.Membership
	known      []uint8
	block      int
	index      *subIndex
	refusesAll uint8
}

// where a runCheck reads its value from, other than an other claim's
// index
const (
	fromSub = -1 - iota
	fromRepository
	fromEnvironment
	fromRef
	fromNone
)

// judge is the judge of t's runs against the grants whose deciders are
// of, by the grant's number less one.
func (t *trial) judge(of []decider) *judge {
	t.shape()
	return &judge{t: t, of: of, made: make([]runDecider, len(of))}
}

// decide is whether x is in grant q's set, as its decider says.
func (j *judge) decide(q int, x run) eval.Membership {
	return j.grant(q).decide(x)
}

// grant is grant q's decider made for the judge's runs.
func (j *judge) grant(q int) runDecider {
	if j.made[q] == nil {
		j.made[q] = j.compile(j.of[q])
	}
	return j.made[q]
}

// compile is d made for the judge's runs.
func (j *judge) compile(d decider) runDecider {
	out := make(runDecider, len(d))
	for k, term := range d {
		for _, c := range term {
			out[k] = append(out[k], j.check(c))
		}
	}
	return out
}

// check is the runCheck of c. A claim the run's token holds none of is
// decided as a token is: inside where its set is top, outside otherwise.
func (j *judge) check(c claimCheck) *runCheck {
	t := j.t
	k := &runCheck{claimDecider: c.claimDecider, fixed: eval.Outside}
	if c.set.IsTop() {
		k.fixed = eval.Inside
	}
	switch c.claim {
	case "sub":
		k.from = fromSub
		if c.literals != nil {
			k.index = j.indexOf(c.claimDecider)
		} else {
			k.known = make([]uint8, len(t.tails))
		}
		return k
	case repositoryClaim:
		k.from, k.known = fromRepository, make([]uint8, 1)
		return k
	case "environment":
		k.from, k.known = fromEnvironment, make([]uint8, len(t.envs))
		return k
	case "ref":
		k.from, k.known = fromRef, make([]uint8, len(t.refs))
		return k
	}
	if at := slices.Index(t.claims, c.claim); at >= 0 {
		k.from, k.known = at, make([]uint8, len(t.values[at]))
		return k
	}
	k.from = fromNone
	if c.claim == "aud" {
		k.fixed = c.decide("sts.amazonaws.com")
	}
	return k
}

// decide is whether x is in the set, as decider's decide says of x's
// token: inside where a term holds each of its claims, outside where each
// term refuses one, undecided otherwise.
func (d runDecider) decide(x run) eval.Membership {
	out := eval.Outside
	for _, term := range d {
		switch decideRunTerm(term, x) {
		case eval.Inside:
			return eval.Inside
		case eval.Undecided:
			out = eval.Undecided
		}
	}
	return out
}

// refuses reports whether d decides each run of b outside: each term has
// a claim that refuses the value of each run of b (runCheck.refuses).
func (d runDecider) refuses(b *block) bool {
	for _, term := range d {
		if !slices.ContainsFunc(term, func(c *runCheck) bool { return c.refuses(b) }) {
			return false
		}
	}
	return true
}

// refuses reports whether the claim's set is proven to refuse the value
// of each run of b: one no run holds, where the set refuses that; each
// value of an other claim, each decided once; or, by its index, each
// sub of b, each in UTF-8. Of an environment, a ref, the repository, or
// a sub the set decides itself, it is not asked, and false.
func (c *runCheck) refuses(b *block) bool {
	switch {
	case c.from >= 0:
		if c.refusesAll == 0 {
			c.refusesAll = 2
			for k := range b.t.values[c.from] {
				if c.of(k, b.t.values[c.from]) != eval.Outside {
					c.refusesAll = 1
					break
				}
			}
		}
		return c.refusesAll == 2
	case c.from == fromNone:
		return c.fixed == eval.Outside
	case c.from == fromSub && c.index != nil:
		return b.inUTF8() && b.t.allValid && !slices.Contains(c.index.of(b), true)
	}
	return false
}

// decideRunTerm is whether x holds every claim of term.
func decideRunTerm(term []*runCheck, x run) eval.Membership {
	out := eval.Inside
	for _, c := range term {
		switch c.decide(x) {
		case eval.Outside:
			return eval.Outside
		case eval.Undecided:
			out = eval.Undecided
		}
	}
	return out
}

// decide is whether the value x's token holds of the claim is in its
// set, or, where it holds none, fixed: of an other claim, the
// environment, the ref, the sub, and else the repository.
func (c *runCheck) decide(x run) eval.Membership {
	if c.from >= 0 {
		return c.of(x.at[c.from], x.b.t.values[c.from])
	}
	switch c.from {
	case fromNone:
		return c.fixed
	case fromEnvironment:
		if x.s.env < 0 {
			return c.fixed
		}
		return c.of(x.s.env, x.b.t.envs)
	case fromRef:
		if x.s.ref < 0 {
			return c.fixed
		}
		return c.of(x.s.ref, x.b.t.refs)
	case fromSub:
		b, tail := x.b, x.s.tail
		if c.index != nil {
			switch {
			case c.index.of(b)[tail]:
				return eval.Inside
			case b.inUTF8() && b.t.valid[tail]:
				return eval.Outside
			}
			return eval.Decide(c.set, b.sub(tail))
		}
		if c.block != b.id {
			clear(c.known)
			c.block = b.id
		}
		if m := c.known[tail]; m != 0 {
			return eval.Membership(m - 1)
		}
		m := c.claimDecider.decide(b.sub(tail))
		c.known[tail] = uint8(m) + 1
		return m
	}
	if c.block != x.b.id {
		c.known[0] = uint8(c.claimDecider.decide(x.b.repo())) + 1
		c.block = x.b.id
	}
	return eval.Membership(c.known[0] - 1)
}

// of is whether values[k] is in the set, decided once.
func (c *runCheck) of(k int, values []string) eval.Membership {
	if m := c.known[k]; m != 0 {
		return eval.Membership(m - 1)
	}
	m := c.claimDecider.decide(values[k])
	c.known[k] = uint8(m) + 1
	return m
}

// subIndex is what an indexed set of a sub's pieces (claimDecider) lets in
// of each block's runs, made for the block at once: pieces, the set's
// pieces sorted by their text, each once, and the prefixes and lengths
// of its claimDecider. in is, of each tail of the block numbered block,
// whether the index lets in its run's sub. A sub, a followed by a tail,
// begins with a prefix piece no longer than a where a does, and with a
// longer one, or is a literal, where the piece begins with a and the rest
// of it begins, or is, the tail: those pieces are together where sorted,
// and found by a search. So a block is decided by as many lookups as
// there are lengths, and a search, however many runs it holds. The index
// lets in a sub exactly where claimDecider's decide does; where it does
// not, a sub not in UTF-8 is decided by the set, as decide does. none is
// whether the index lets in no sub of owner's, asked once of each owner
// as of a block, of repo:<owner>/; asked is whether it has been asked.
type subIndex struct {
	pieces   []piece
	prefixes map[string]bool
	lengths  []int
	block    int
	in       []bool
	owner    string
	asked    bool
	none     bool
}

// indexOf is the subIndex of c, one the judge has already made of the
// same pieces where it has.
func (j *judge) indexOf(c claimDecider) *subIndex {
	ps := make([]piece, 0, len(c.literals)+len(c.prefixes))
	for text := range c.literals {
		ps = append(ps, piece{text: text})
	}
	for text := range c.prefixes {
		ps = append(ps, piece{text: text, prefix: true})
	}
	slices.SortFunc(ps, func(p, q piece) int {
		if c := strings.Compare(p.text, q.text); c != 0 {
			return c
		}
		switch {
		case p.prefix == q.prefix:
			return 0
		case q.prefix:
			return -1
		}
		return 1
	})
	for _, x := range j.indexes {
		if slices.Equal(x.pieces, ps) {
			return x
		}
	}
	x := &subIndex{pieces: ps, prefixes: c.prefixes, lengths: c.lengths, in: make([]bool, len(j.t.tails))}
	j.indexes = append(j.indexes, x)
	return x
}

// of is, of each tail of b, whether the index lets in the sub of b's runs
// that ends with it.
func (x *subIndex) of(b *block) []bool {
	if x.block == b.id {
		return x.in
	}
	x.block = b.id
	if !x.asked || x.owner != b.owner {
		owner := b.a[:len("repo:")+len(b.owner)+1]
		k := x.first(owner)
		x.owner, x.asked = b.owner, true
		x.none = !x.prefixOf(owner) && (k == len(x.pieces) || !x.begins(k, owner))
	}
	a, tails := b.a, b.t.tails
	all := !x.none && x.prefixOf(a)
	for t := range x.in {
		x.in[t] = all
	}
	if all || x.none {
		return x.in
	}
	for k := x.first(a); k < len(x.pieces) && x.begins(k, a); k++ {
		p := x.pieces[k]
		rest := p.text[len(a):]
		for t, tail := range tails {
			x.in[t] = x.in[t] || p.prefix && strings.HasPrefix(tail, rest) || !p.prefix && tail == rest
		}
	}
	return x.in
}

// prefixOf reports whether a prefix piece is a prefix of a.
func (x *subIndex) prefixOf(a []byte) bool {
	for _, k := range x.lengths {
		if k > len(a) {
			return false
		}
		if x.prefixes[string(a[:k])] {
			return true
		}
	}
	return false
}

// first is the index of the first piece not before a: each piece that
// begins with a is at it or after, together, since one that does not and
// is not before a is after each that does.
func (x *subIndex) first(a []byte) int {
	k, n := 0, len(x.pieces)
	for k < n {
		if h := int(uint(k+n) >> 1); x.pieces[h].text < string(a) {
			k = h + 1
		} else {
			n = h
		}
	}
	return k
}

// begins reports whether piece k begins with a.
func (x *subIndex) begins(k int, a []byte) bool {
	text := x.pieces[k].text
	return len(text) >= len(a) && text[:len(a)] == string(a)
}

// stillLetIn are the numbers of the grants of the policy but grant i that
// still let tok in: an Allow that may apply to grant i's issuer's tokens
// (mayApply) and is proven to admit it, its set exact and tok inside it,
// unless an exact Deny of that issuer whose principal names grant i's
// provider (sameProvider) refuses it. One that may admit it but is not
// proven to is not proven not to (notProvenShut). unheeded are the exact
// Denies of the issuer that would refuse tok but name another provider,
// where one still lets it in. The grants of the policy read again but the
// narrowed one are the original's, one for one (othersAlike), so the
// original's are read, by the numbers the answer gives them. admits
// decides each grant's set (deciders).
func (r *reading) stillLetIn(i int, x run, admits *judge) (out, unheeded []int) {
	issuer := r.grants[i].Issuer
	for q, d := range r.grants {
		if d.Effect != trust.Deny || !d.Exact() || d.Issuer != issuer || admits.decide(q, x) != eval.Inside {
			continue
		}
		if r.sameProvider(i, q) {
			return nil, nil
		}
		unheeded = append(unheeded, q+1)
	}
	for q, o := range r.grants {
		if q != i && o.Effect == trust.Allow && r.mayApply(i, q) && o.Exact() && admits.decide(q, x) == eval.Inside {
			out = append(out, q+1)
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, unheeded
}

// sameProvider reports whether grant q's principal, as its statement
// writes it, names the provider grant i's names: written alike, or the
// ARN of an OIDC provider of the same partition, account and host. The
// parser reads a principal of another account's provider, of any
// account's, or the bare host, as the same issuer, but AWS may never apply
// a Deny of one to a token that comes through grant i's provider, so the
// narrowing credits such a Deny with refusing no run; one that may refuse
// still lowers what is proven (deniesNotWhole, deniedAll).
func (r *reading) sameProvider(i, q int) bool {
	a, b := r.written[i], r.written[q]
	if a.Member != b.Member {
		return false
	}
	if a.Text == b.Text {
		return true
	}
	pa, aok := oidcProviderOf(a.Text)
	pb, bok := oidcProviderOf(b.Text)
	return aok && bok && pa == pb
}

// oidcProviderOf is the partition, account and host of an OIDC provider's ARN,
// arn:<partition>:iam::<account>:oidc-provider/<host>, its account twelve
// digits and its host with no wildcard; ok is false for any other text.
func oidcProviderOf(arn string) (string, bool) {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) != 6 || parts[0] != "arn" || parts[1] == "" || parts[2] != "iam" || parts[3] != "" {
		return "", false
	}
	account := parts[4]
	host, provider := strings.CutPrefix(parts[5], "oidc-provider/")
	if len(account) != 12 || strings.Trim(account, "0123456789") != "" || !provider || host == "" || strings.ContainsAny(host, "*?") {
		return "", false
	}
	return parts[1] + ":" + account + ":" + host, true
}

// runWords are the runs a narrowing names, in words.
func runWords(n Narrowing) []Span {
	if n.Claim == "environment" {
		return spans(Span{Text: "a run whose job uses the environment "}, code(n.Value))
	}
	return spans(Span{Text: "a run on "}, code(n.Value))
}

// stillWords is why a narrowing of grant number is refused where the
// grants numbered others still let in a run it shuts out of that grant,
// and the Denies numbered unheeded, which would refuse it, name another
// provider than that grant's principal (sameProvider). AWS may or may not
// apply those to the grant's tokens, so the narrowing is then said only
// not to be proven to shut the runs out of the role. Where some such run
// is refused by no Deny at all, unheeded is none and others are the
// grants that let those runs in: the narrowing alone does not shut them
// out, and a Deny that would refuse other runs is not named for them.
func stillWords(number int, others, unheeded []int) []Span {
	names := make([]string, len(others))
	for k, q := range others {
		names[k] = strconv.Itoa(q)
	}
	who := "grant " + names[0] + " still lets"
	if len(names) > 1 {
		who = "grants " + strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1] + " still let"
	}
	n := strconv.Itoa(number)
	if len(unheeded) == 0 {
		return spans(Span{Text: who + " in runs the condition would shut out of grant " + n + ", so narrowing grant " + n + " alone does not shut them out of the role."})
	}
	denies, it := grantNames(unheeded)+", a Deny that would refuse them, names a provider other than the one grant "+n+"'s principal names", "it"
	if len(unheeded) > 1 {
		denies, it = grantNames(unheeded)+", Denies that would refuse them, name providers other than the one grant "+n+"'s principal names", "them"
	}
	return spans(Span{Text: who + " in runs the condition would shut out of grant " + n + ", and " + denies + "; AWS may not apply " + it + " to a token that comes through grant " + n + "'s provider, so the engine does not count " + it + " as refusing those runs, and narrowing grant " + n + " alone is not proven to shut them out of the role."})
}

// listed is the values of the list a narrowing replaced, in the order the
// policy writes them; none where it replaced none.
func listed(raw []byte, added aws.Addition) []string {
	if added.Added != aws.AddedNarrowed {
		return nil
	}
	var values []string
	if json.Unmarshal(raw[added.Offset:added.Offset+added.Length], &values) != nil {
		return nil
	}
	return values
}

// narrowEdit is the edit a proven narrowing names: the statement, the
// principal the grant is read from, the grant it narrows, the condition
// it adds, by the key's spelling in the policy it leaves, and where, and
// the digest of edited, the policy it leaves.
func (r *reading) narrowEdit(i int, n Narrowing, added aws.Addition, edited []byte) *Edit {
	w := r.written[i]
	st := r.statements[i]
	at := r.lay.statements[st]
	return &Edit{
		Statement:    st,
		Sid:          r.doc.Statements[st].Sid,
		FirstLine:    r.lay.line(at.start),
		LastLine:     r.lay.line(at.end - 1),
		Leaf:         Leaf{Text: w.Text, Member: "Principal." + w.Member, Line: r.lay.line(w.Start), Start: w.Start, End: w.End},
		GrantNumbers: []int{i + 1},
		SHA256:       digest(edited),
		Adds: &Adds{
			Conditions: conditionsOf(added.Key, n),
			Operator:   narrowOperator,
			Form:       formName(added.Added),
			Offset:     added.Offset,
			Length:     added.Length,
			Text:       added.Text,
			Line:       r.lay.line(added.Offset),
		},
	}
}

// conditionsOf are the keys a narrowing writes, in the order the edit
// writes them, each with its value: the claim's, under key, its spelling in
// the policy the edit leaves; then, where it names one, the repository's,
// which the edit writes after it in the same block.
func conditionsOf(key string, n Narrowing) []AddedCondition {
	out := []AddedCondition{{Key: key, Value: n.Value}}
	if n.Repository != "" {
		out = append(out, AddedCondition{Key: strings.TrimPrefix(string(narrowIssuer), "https://") + ":" + repositoryClaim, Value: n.Repository})
	}
	return out
}

// formName is where a narrowing writes its first key, as Adds.Form writes
// it.
func formName(a aws.Added) string {
	switch a {
	case aws.AddedCondition:
		return "condition"
	case aws.AddedOperator:
		return "operator"
	case aws.AddedKey:
		return "key"
	}
	return "list"
}

// code is text in the code face.
func code(text string) Span { return Span{Text: text, Mark: "code"} }

// narrowRefused is a narrowing the engine does not prove: what the
// condition named would let in, then why it is not proven.
func narrowRefused(check string, n Narrowing, why []Span) *Fix {
	s := sentence(slices.Concat(conditionWords(n), spans(Span{Text: "; the engine does not prove it: "}), why))
	return &Fix{Status: fixUnproven, Check: check, Sentence: s.Sentence, Spans: s.Spans}
}

// conditionWords is what a condition on the claim named, naming the value,
// would let in, in words that promise no more than the claim says.
func conditionWords(n Narrowing) []Span {
	lead := spans(Span{Text: "A condition on "}, code(n.Claim), Span{Text: " naming "}, code(n.Value), Span{Text: " would let in only "})
	of := ""
	if n.Repository != "" {
		lead = spans(Span{Text: "A condition on "}, code(n.Claim), Span{Text: " naming "}, code(n.Value), Span{Text: ", with one on "}, code(repositoryClaim), Span{Text: " naming "}, code(n.Repository), Span{Text: ", would let in only "})
		of = " of that repository"
	}
	switch n.Claim {
	case "environment":
		return append(lead, spans(Span{Text: "runs" + of + " whose job uses that environment"})...)
	case "ref":
		return append(lead, spans(Span{Text: "runs" + of + " on that ref"})...)
	}
	return append(lead, spans(Span{Text: "tokens" + of + " whose "}, code(n.Claim), Span{Text: " is that value"})...)
}

// claimWords is why the engine does not narrow on a claim.
func claimWords(issuer trust.IssuerRef) []Span {
	if issuer != narrowIssuer {
		return spans(Span{Text: "the engine narrows only GitHub's tokens, on "}, code("environment"), Span{Text: " or "}, code("ref"), Span{Text: ", and this way in is not GitHub's."})
	}
	return spans(Span{Text: "the engine narrows GitHub's tokens on "}, code("environment"), Span{Text: " or "}, code("ref"), Span{Text: ", and on "}, code(repositoryClaim), Span{Text: " only beside one of them, the keys AWS documents for them that name who should get in without replacing "}, code("sub"), Span{Text: "."})
}

// narrowBoundWords is why a narrowing of a grant whose set is an upper bound is
// not proven.
func narrowBoundWords(i int) []Span {
	return spans(Span{Text: "the set grant " + strconv.Itoa(i+1) + " lets in is an upper bound, so with the condition it would be narrower than the bound, which is not proven to be the set."})
}

// narrowWords is a proven narrowing in words: where and what to add, what
// the condition lets in, what that does not mean, and what the engine has
// not read.
func narrowWords(e Edit, n Narrowing) []Span {
	a := e.Adds
	c := a.Conditions[0]
	ref := statementWords(e)
	written := make([]string, len(a.Conditions))
	for k, w := range a.Conditions {
		written[k] = jsonQuoted(w.Key) + ": " + jsonQuoted(w.Value)
	}
	var values []string
	for _, w := range a.Conditions {
		values = append(values, w.Key, w.Value)
	}
	pair := append([]Span{code(strings.Join(written, ", "))}, writesItself(values...)...)
	line := spans(Span{Text: ", at line " + strconv.Itoa(a.Line) + ", "})
	var what []Span
	switch a.Form {
	case "condition":
		what = slices.Concat(spans(Span{Text: "add a "}, code("Condition"), Span{Text: " holding "}, code(narrowOperator), Span{Text: " with "}), pair, spans(Span{Text: "."}))
	case "operator":
		what = slices.Concat(spans(Span{Text: "add "}, code(narrowOperator), Span{Text: " with "}), pair, spans(Span{Text: " to its "}, code("Condition"), Span{Text: "."}))
	case "key":
		what = slices.Concat(spans(Span{Text: "add "}), pair, spans(Span{Text: " to its "}, code(narrowOperator), Span{Text: " block."}))
	default:
		what = slices.Concat(spans(Span{Text: "replace the list "}, code(narrowOperator), Span{Text: " names "}, code(c.Key), Span{Text: " with by "}, code(jsonQuoted(c.Value))), writesItself(c.Value), spans(Span{Text: "."}))
	}
	out := slices.Concat(spans(Span{Text: "In "}), ref, line, what)
	runs := spans(Span{Text: " This lets in only runs "})
	if n.Repository != "" {
		runs = spans(Span{Text: " This lets in only runs of the repository "}, code(n.Repository), Span{Text: " "})
	}
	switch n.Claim {
	case "environment":
		out = slices.Concat(out, runs, spans(Span{Text: "whose job uses the environment "}, code(n.Value), Span{Text: ". An environment is not a review by itself: anyone who can edit the repository's workflows can name it in a workflow file, and only repository admins can configure it."}))
	default:
		out = slices.Concat(out, runs, spans(Span{Text: "on "}, code(n.Value), Span{Text: ". Runs started by "}, code("pull_request_target"), Span{Text: ", "}, code("workflow_run"), Span{Text: ", "}, code("schedule"), Span{Text: " and other events carry the default branch as their ref, so if this is the default branch, they get in too, and a run a pull request from outside the repository started can be one of them."}))
	}
	return append(out, spans(Span{Text: " Whether your pipeline's own runs still get in rests on their tokens, which the engine has not read: run "}, code("cloudarq admits"), Span{Text: " on the narrowed policy with "}, code("--token"), Span{Text: " to check one."})...)
}

// narrowShutsOutWords is what a proven narrowing of grant number shuts
// out: every token whose claim is not the value, those with none
// included, and by name each value of a list it replaced that the grant
// lets in now, each once. It is said only once every other Allow of the
// issuer is proven not to let in a run it shuts out (notProvenShut).
func narrowShutsOutWords(number int, n Narrowing, dropped []string) []Span {
	out := spans(Span{Text: "Grant " + strconv.Itoa(number) + " then lets in only tokens whose "}, code(n.Claim), Span{Text: " is "}, code(n.Value), Span{Text: ": "})
	if n.Repository != "" {
		out = spans(Span{Text: "Grant " + strconv.Itoa(number) + " then lets in only tokens whose "}, code(repositoryClaim), Span{Text: " is "}, code(n.Repository), Span{Text: " and whose "}, code(n.Claim), Span{Text: " is "}, code(n.Value), Span{Text: ": a run of another repository is shut out, and "})
	}
	var named []Span
	for k, v := range dropped {
		switch {
		case k > 0 && k == len(dropped)-1:
			named = append(named, Span{Text: " or "})
		case k > 0:
			named = append(named, Span{Text: ", "})
		}
		named = append(named, code(v))
	}
	switch {
	case n.Claim == "environment" && len(named) > 0:
		return slices.Concat(out, spans(Span{Text: "runs that use "}), named, spans(Span{Text: ", which it lets in now, and runs whose job uses none, are shut out."}))
	case n.Claim == "environment":
		return append(out, spans(Span{Text: "a run whose job uses another environment, or none, is shut out."})...)
	case len(named) > 0:
		return slices.Concat(out, spans(Span{Text: "runs on "}), named, spans(Span{Text: ", which it lets in now, and runs on any other ref, or with none, are shut out."}))
	}
	return append(out, spans(Span{Text: "a run on any other ref, or with none, is shut out."})...)
}

// writesItself is what a narrowing's sentence says after a literal
// jsonQuoted wrote of values that hold a character it writes as its escape
// (escapedInLiteral): the edit writes each as the character itself, so the
// digest is of the bytes with the character, and a reader who pastes the
// literal makes the same value in other bytes. It is nothing where no
// value holds one.
func writesItself(values ...string) []Span {
	var names []string
	for _, v := range values {
		for _, r := range v {
			if name := "U+" + codePoint(r); escapedInLiteral(r) && !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
	}
	if len(names) == 0 {
		return nil
	}
	return spans(Span{Text: " (the edit writes " + strings.Join(names, ", ") + " as the character itself, not its escape, and the digest is of that)"})
}

// jsonQuoted is text as a JSON string literal a reader copies into the
// policy: a quote, a backslash and a control character escaped, and a
// character the words would name (escapedInLiteral) as its
// escape, a pair of escapes above U+FFFF, so that the literal a reader
// copies is the value; every other rune as it is. The edit writes such a
// character as itself, which the sentence says (writesItself).
func jsonQuoted(text string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range text {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r < 0x20 || escapedInLiteral(r):
			writeEscape(&b, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// NarrowingLines are what the command prints after the answer where the
// reader named a narrowing: under a heading, each population named, by its
// grant's number and its own where the grant lets in more than one, and
// the narrowing in the lines --explain says it in. Where it says more than
// one, a line after the heading says each is proven alone, on the policy as
// it is now. An answer that says no narrowing has none.
func (a Answer) NarrowingLines() []string {
	said := 0
	for _, g := range a.Grants {
		for _, p := range g.Populations {
			if p.Way != nil && p.Way.Fix != nil && p.Way.Fix.Narrow != nil {
				said++
			}
		}
	}
	var lines []string
	for _, g := range a.Grants {
		for j, p := range g.Populations {
			if p.Way == nil || p.Way.Fix == nil || p.Way.Fix.Narrow == nil {
				continue
			}
			if lines == nil {
				lines = []string{"cloudarq admits, narrowing:"}
				if said > 1 {
					lines = append(lines, "  each is proven alone, on the policy as it is now: make one, then ask again for the next.")
				}
			}
			at := "  grant " + strconv.Itoa(g.Number)
			if len(g.Populations) > 1 {
				at += ", population " + strconv.Itoa(j+1)
			}
			lines = append(append(lines, at), narrowLines(p.Way.Fix.Narrow)...)
		}
	}
	return lines
}

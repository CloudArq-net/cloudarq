//go:build !tinygo

package report

import (
	"encoding/json"
	"iter"
	"maps"
	"slices"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// A caller that one policy lets in and another refuses, found by trying.
//
// The callers tried are ones that can be: a token GitHub writes, whose sub,
// repository, ref and environment are those of one run; an AWS principal whose
// ARN is of its account; and for another issuer a token of the values the
// policies themselves write, and values beside them. An audience is only ever
// one that a policy writes, since which others the identity provider takes is
// in no policy; and only a claim that a caller may truly lack is left out
// (mayLack). Whether a caller gets in is never decided here: the engine's own
// answer is asked of each policy, and only a yes and a no make a caller.

// newcomer is a caller that gets in: its token as admits --token reads it, and what
// the token lacks that a condition lets pass for lacking it.
type newcomer struct {
	token string
	lacks []string
}

const (
	// maxTried and maxAsked bound the callers made for one way in, and those
	// the engine is asked about.
	maxTried = 20000
	maxAsked = 200
)

// awsKeys are the keys an AWS principal's caller is written with, as AWS
// spells them.
var awsKeys = map[trust.ClaimKey]string{
	"aws:principalaccount":  "aws:PrincipalAccount",
	"aws:principalarn":      "aws:PrincipalArn",
	"aws:principalorgid":    "aws:PrincipalOrgID",
	"aws:principalorgpaths": "aws:PrincipalOrgPaths",
	"sts:externalid":        "sts:ExternalId",
}

// mayLack are the claims a caller may truly come without: a job that names
// no environment, an account in no Organization, a call that sends no
// external id. sub and aud are in every token, and of any other claim it isn't
// known here.
func mayLack(issuer trust.IssuerRef, claim trust.ClaimKey) (string, bool) {
	switch {
	case issuer == narrowIssuer && claim == "environment":
		return "environment", true
	case issuer == aws.AWSPrincipalIssuer && (claim == "aws:principalorgid" || claim == "aws:principalorgpaths" || claim == "sts:externalid"):
		return awsKeys[claim], true
	}
	return "", false
}

// findCaller is a caller of a term of to's grant i that from refuses, or
// anybody the term lets in where from is nil, there being no role; nil where
// none was found, which shows nothing.
func findCaller(from, to *trustSide, i int, term eval.Term) *newcomer {
	issuer := to.read.grants[i].Issuer
	try := &trying{issuer: issuer, term: term, sets: map[trust.ClaimKey][]eval.StringSet{}, lets: map[trust.ClaimKey][]eval.StringSet{}}
	for _, s := range []*trustSide{to, from} {
		if s == nil {
			continue
		}
		for _, g := range s.read.grants {
			if g.Issuer != issuer && g.Issuer != "" {
				continue
			}
			for _, t := range g.Admits.Terms() {
				for claim, set := range t {
					try.sets[claim] = append(try.sets[claim], set)
					if g.Effect != trust.Deny {
						try.lets[claim] = append(try.lets[claim], set)
					}
				}
			}
		}
	}
	tried, asked := 0, 0
	for values := range try.callers() {
		if tried++; tried > maxTried || asked == maxAsked {
			return nil
		}
		tok, _, ok := tokenFor(issuer, values)
		if !ok || !try.mayMeet(values) || from != nil && from.surelyLetsIn(issuer, tok) {
			continue
		}
		asked++
		c := newcomer{token: tokenText(issuer, tok)}
		if to.letsIn(c.token, nil) == admittedResult && (from == nil || refusedSurely(from.letsIn(c.token, nil))) {
			return &c
		}
		var lacks []trust.ClaimKey
		for _, claim := range eval.Sorted(maps.Keys(try.sets)) {
			if name, may := mayLack(issuer, claim); may && values[claim] == "" {
				lacks, c.lacks = append(lacks, claim), append(c.lacks, name)
			}
		}
		if len(lacks) > 0 && to.letsIn(c.token, lacks) == admittedResult && (from == nil || refusedSurely(from.letsIn(c.token, lacks))) {
			return &c
		}
	}
	return nil
}

func refusedSurely(result string) bool { return result == refusedResult || result == notAdmittedResult }

// letsIn is the engine's answer of a caller, with each condition that passes
// or fails for want of a claim the caller lacks read as AWS documents it.
func (s *trustSide) letsIn(token string, lacks []trust.ClaimKey) string {
	policy := s.policy
	if len(lacks) > 0 {
		var left bool
		if policy, left = withoutClaims(policy, lacks); !left {
			return notAdmittedResult
		}
	}
	return ExplanationFor(policy, []byte(token), nil).Result
}

// surelyLetsIn is whether a way in read whole, with no Deny beside it,
// holds the caller: a quick no before the engine is asked.
func (s *trustSide) surelyLetsIn(issuer trust.IssuerRef, tok token) bool {
	if slices.ContainsFunc(s.read.grants, func(g trust.Grant) bool { return g.Effect != trust.Allow }) {
		return false
	}
	for i, g := range s.read.grants {
		if g.Issuer == issuer && s.readWhole(i) && tok.heldBy(g) {
			return true
		}
	}
	return false
}

// withoutClaims is a policy as it reads for a caller that lacks the claims
// given, in what its set operators and IfExists say of a missing key: "If the
// condition key is not present, evaluate the condition element as true" of
// IfExists; ForAllValues "returns true if there are no context keys in the
// request"; and under ForAnyValue, for no matching context key, "the condition
// returns false"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html,
// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-single-vs-multi-valued-context-keys.html).
// It is false where no statement that lets anybody in is left. The policy is
// one readSide read, so every statement has the form that asks.
func withoutClaims(policy []byte, lacks []trust.ClaimKey) ([]byte, bool) {
	var doc struct {
		Version   json.RawMessage `json:",omitempty"`
		Statement []map[string]any
	}
	if json.Unmarshal(policy, &doc) != nil {
		var alone struct{ Statement map[string]any }
		_ = json.Unmarshal(policy, &alone)
		doc.Statement = []map[string]any{alone.Statement}
	}
	lacked := func(key string) bool {
		return slices.ContainsFunc(lacks, func(claim trust.ClaimKey) bool {
			key := foldASCII(key)
			return key == string(claim) || strings.HasSuffix(key, ":"+string(claim)) && !strings.HasPrefix(key, "aws:") && !strings.HasPrefix(key, "sts:")
		})
	}
	var kept []map[string]any
	left := false
	for _, s := range doc.Statement {
		operators, _ := s["Condition"].(map[string]any)
		meets := true
		for _, operator := range slices.Collect(maps.Keys(operators)) {
			keys, _ := operators[operator].(map[string]any)
			for _, key := range slices.Collect(maps.Keys(keys)) {
				if !lacked(key) {
					continue
				}
				switch {
				case strings.HasSuffix(operator, "IfExists"), strings.HasPrefix(operator, "ForAllValues:"):
					delete(keys, key)
				case strings.HasPrefix(operator, "ForAnyValue:"):
					meets = false
				}
			}
			if len(keys) == 0 {
				delete(operators, operator)
			}
		}
		if len(operators) == 0 {
			delete(s, "Condition")
		}
		if meets {
			kept, left = append(kept, s), left || s["Effect"] == "Allow"
		}
	}
	doc.Statement = kept
	out, _ := json.Marshal(doc)
	return out, left
}

// tokenText is a token as admits prints one and reads one, an AWS caller's
// keys spelled as AWS spells them.
func tokenText(issuer trust.IssuerRef, tok token) string {
	if issuer != aws.AWSPrincipalIssuer {
		return payload(issuer, tok.values, tok.lists)
	}
	spelled := map[trust.ClaimKey]string{}
	for claim, v := range tok.values {
		if name, ok := awsKeys[claim]; ok {
			claim = trust.ClaimKey(name)
		}
		spelled[claim] = v
	}
	return payload(issuer, spelled, nil)
}

// trying makes the callers of one term.
type trying struct {
	issuer trust.IssuerRef
	term   eval.Term
	// sets is what either policy asks of each claim, the term's policy's
	// first.
	sets map[trust.ClaimKey][]eval.StringSet
	// lets are those of the ways in alone.
	lets map[trust.ClaimKey][]eval.StringSet
}

// mayMeet is whether the values may meet the term: a claim that isn't there
// meets only what isn't read.
func (t *trying) mayMeet(values map[trust.ClaimKey]string) bool {
	for claim, set := range t.term {
		if v, there := values[claim]; there && !set.Contains(v) || !there && !set.IsTop() && !eval.IsUnknown(set) {
			return false
		}
	}
	return true
}

// texts are the values and the patterns a set is written with.
func texts(s eval.Shape) (out []string) {
	if s.Text != "" {
		out = append(out, s.Text)
	}
	for _, m := range s.Members {
		out = append(out, texts(m)...)
	}
	return out
}

// allowed are the values and patterns the ways in write for a claim, those of
// a Deny left out.
func (t *trying) allowed(claim trust.ClaimKey) (out []string) {
	for _, s := range t.lets[claim] {
		out = append(out, texts(eval.ShapeOf(s))...)
	}
	return out
}

// written are the values and patterns either policy writes for a claim, the
// term's first, each once.
func (t *trying) written(claim trust.ClaimKey) (out []string) {
	sets := t.sets[claim]
	if s, ok := t.term[claim]; ok {
		sets = append([]eval.StringSet{s}, sets...)
	}
	for _, s := range sets {
		for _, text := range texts(eval.ShapeOf(s)) {
			if !slices.Contains(out, text) {
				out = append(out, text)
			}
		}
	}
	return out
}

// fillsOf are values of a pattern, each star read as one of the words given
// and each question mark as a letter; and a value itself.
func fillsOf(pattern string, words ...string) (out []string) {
	if !strings.ContainsAny(pattern, "*?") {
		return []string{pattern}
	}
	for _, w := range words {
		out = append(out, strings.NewReplacer("*", w, "?", "x").Replace(pattern))
	}
	return out
}

// beside is a value like v that isn't v: another number for a number.
func beside(v string) string {
	if v != "" && madeOf(v, "0123456789") {
		last := byte('1')
		if v[len(v)-1] == last {
			last = '2'
		}
		return v[:len(v)-1] + string(last)
	}
	return v + "-another"
}

// values are what a claim is tried with: what the policies write for it, and
// where the term leaves room, a value beside each. An audience is only what
// they write.
func (t *trying) values(claim trust.ClaimKey) []string {
	var out []string
	add := func(vs ...string) {
		for _, v := range vs {
			if set, held := t.term[claim]; v != "" && (!held || set.Contains(v)) && !slices.Contains(out, v) {
				out = append(out, v)
			}
		}
	}
	for _, w := range t.written(claim) {
		add(fillsOf(w, "another", "x", "")...)
	}
	if claim == "aud" {
		if len(t.allowed(claim)) == 0 { // the audience AWS's own pages have a client ask for
			add("sts.amazonaws.com")
		}
		return out
	}
	numbers := len(out) > 0 && !slices.ContainsFunc(out, func(v string) bool { return !madeOf(v, "0123456789") })
	for _, v := range slices.Clone(out) {
		add(beside(v))
	}
	if !numbers { // an id is never a word
		add("another")
	}
	return out
}

// callers yields what each caller tried carries for the claims that either
// policy names, one caller at a time, the nearest to what is written first.
func (t *trying) callers() iter.Seq[map[trust.ClaimKey]string] {
	return func(yield func(map[trust.ClaimKey]string) bool) {
		var makes iter.Seq[map[trust.ClaimKey]string]
		switch {
		case t.issuer == narrowIssuer:
			makes = t.runs()
		case t.issuer == aws.AWSPrincipalIssuer:
			makes = t.principals()
		case strings.HasPrefix(string(t.issuer), "https://"):
			makes = func(yield func(map[trust.ClaimKey]string) bool) {
				for _, sub := range t.values("sub") {
					if !yield(map[trust.ClaimKey]string{"sub": sub}) {
						return
					}
				}
			}
		default:
			return
		}
		for made := range makes {
			var rest []trust.ClaimKey
			for _, claim := range eval.Sorted(maps.Keys(t.sets)) {
				if _, there := made[claim]; !there {
					rest = append(rest, claim)
				}
			}
			if t.issuer != aws.AWSPrincipalIssuer && !slices.Contains(rest, "aud") && made["aud"] == "" {
				rest = append(rest, "aud")
			}
			for claim, v := range made {
				if v == "" { // a claim the caller doesn't carry
					delete(made, claim)
				}
			}
			if !t.fill(made, rest, yield) {
				return
			}
		}
	}
}

// fill yields made with every choice of values for the claims left.
func (t *trying) fill(made map[trust.ClaimKey]string, rest []trust.ClaimKey, yield func(map[trust.ClaimKey]string) bool) bool {
	if len(rest) == 0 {
		return yield(maps.Clone(made))
	}
	claim := rest[0]
	if _, may := mayLack(t.issuer, claim); may {
		if !t.fill(made, rest[1:], yield) {
			return false
		}
	}
	for _, v := range t.values(claim) {
		made[claim] = v
		if !t.fill(made, rest[1:], yield) {
			return false
		}
	}
	delete(made, claim)
	return true
}

// principals are AWS principals: an account, and where either policy asks
// for an ARN, one of the account's.
func (t *trying) principals() iter.Seq[map[trust.ClaimKey]string] {
	return func(yield func(map[trust.ClaimKey]string) bool) {
		accounts, arns := t.written("aws:principalaccount"), t.written("aws:principalarn")
		for _, arn := range arns {
			if parts := strings.SplitN(arn, ":", 6); len(parts) == 6 && !slices.Contains(accounts, parts[4]) {
				accounts = append(accounts, parts[4])
			}
		}
		accounts = append(accounts, "999999999999")
		for _, account := range accounts {
			if len(account) != 12 || !madeOf(account, "0123456789") {
				continue
			}
			if len(arns) == 0 {
				if !yield(map[trust.ClaimKey]string{"aws:principalaccount": account}) {
					return
				}
				continue
			}
			var its []string
			for _, arn := range arns {
				parts := strings.SplitN(arn, ":", 6)
				if len(parts) != 6 || parts[2] != "iam" {
					continue
				}
				parts[4] = account
				its = append(its, fillsOf(strings.Join(parts, ":"), "another", "x", "another/x")...)
				parts[5] = "role/another"
				its = append(its, strings.Join(parts, ":"))
			}
			its = append(its, "arn:aws:iam::"+account+":role/another")
			for _, arn := range its {
				if strings.HasSuffix(arn, ":root") {
					continue
				}
				if !yield(map[trust.ClaimKey]string{"aws:principalaccount": account, "aws:principalarn": arn}) {
					return
				}
			}
		}
	}
}

// runs are runs of GitHub's: a repository, and what in it started the run,
// each claim as GitHub writes it for that run.
func (t *trying) runs() iter.Seq[map[trust.ClaimKey]string] {
	var owners, names, contexts []string
	add := func(to *[]string, vs ...string) {
		for _, v := range vs {
			if v != "" && !slices.Contains(*to, v) {
				*to = append(*to, v)
			}
		}
	}
	add(&contexts, "ref:refs/heads/another-branch", "ref:refs/heads/main", "environment:another-environment", "pull_request", "ref:refs/tags/another-tag")
	parts := func(repository string) {
		owner, name, _ := strings.Cut(repository, "/")
		add(&owners, fillsOf(owner, "", "-another", "another")...)
		add(&names, fillsOf(name, "", "another", "-another")...)
	}
	for _, sub := range t.written("sub") {
		if rest, ok := strings.CutPrefix(sub, "repo:"); ok {
			repository, context, _ := strings.Cut(rest, ":")
			parts(repository)
			add(&contexts, fillsOf(context, "another", "another/x", "", "x")...)
		}
	}
	for _, repository := range t.written("repository") {
		parts(repository)
	}
	for _, owner := range t.written("repository_owner") {
		add(&owners, fillsOf(owner, "-another", "another")...)
	}
	for _, environment := range t.written("environment") {
		for _, e := range fillsOf(environment, "another") {
			add(&contexts, "environment:"+e)
		}
	}
	refs := []string{"refs/heads/main", "refs/heads/another-branch"}
	for _, ref := range t.written("ref") {
		for _, r := range fillsOf(ref, "another", "refs/heads/another") {
			add(&contexts, "ref:"+r)
			add(&refs, r)
		}
	}
	add(&owners, "another-owner")
	add(&names, "app", "another-repository")
	return func(yield func(map[trust.ClaimKey]string) bool) {
		for _, owner := range owners {
			for _, name := range names {
				for _, context := range contexts {
					for made := range t.run(owner, name, context, refs) {
						if !yield(made) {
							return
						}
					}
				}
			}
		}
	}
}

// run is the claims of one run that the policies ask for, once for each ref
// it may be on: its context says the ref, but for a job that names an
// environment, which runs on any.
func (t *trying) run(owner, name, context string, refs []string) iter.Seq[map[trust.ClaimKey]string] {
	return func(yield func(map[trust.ClaimKey]string) bool) {
		if strings.HasPrefix(owner, "-") || !madeOf(owner, ghName+"@") || !madeOf(name, ghName+"._@") {
			return
		}
		environment, named := strings.CutPrefix(context, "environment:")
		if !named {
			environment = ""
		}
		ref, onRef := strings.CutPrefix(context, "ref:")
		switch {
		case named && environment != "":
		case onRef && writtenRef(ref) && !strings.HasPrefix(ref, pullRefs):
			refs = []string{ref}
		case context == "pull_request":
			refs = []string{pullRefs + "1/merge"}
		default:
			return
		}
		repository := withoutID(owner) + "/" + withoutID(name)
		for _, ref := range refs {
			if !writtenRef(ref) {
				continue
			}
			all := map[trust.ClaimKey]string{
				"sub": "repo:" + owner + "/" + name + ":" + context, "repository": repository, "repository_owner": withoutID(owner),
				"ref": ref, "environment": environment,
			}
			made := map[trust.ClaimKey]string{"sub": all["sub"]}
			for claim, v := range all {
				if _, asked := t.sets[claim]; asked {
					made[claim] = v
				}
			}
			if !yield(made) {
				return
			}
			if _, asked := t.sets["ref"]; !asked {
				return
			}
		}
	}
}

// ghName are the characters of a GitHub owner's name; a repository's may
// hold a dot and an underscore too.
const ghName = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-"

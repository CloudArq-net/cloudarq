//go:build !tinygo

package report

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	plans "github.com/CloudArq-net/cloudarq/internal/parse/terraform"
	"github.com/CloudArq-net/cloudarq/internal/ring"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// Two trust policies of one role, what it trusts now and what it will trust,
// and whether the second lets anybody in whom the first refuses.
//
// There are three answers, and each of the first two is shown:
//
//   - It opens: a caller is held that the second lets in and the first
//     refuses, each by the answer the engine gives of that caller
//     (ExplanationFor). The caller is found by trying (callers.go).
//   - It opens nothing: each way in of the second lies inside the first. A
//     way in lies inside where the statement that gives it is one of the
//     first's, or one of them with less in it (insideStatement), which holds
//     of a condition the engine doesn't read as well, since it is the same
//     condition; or where its set is inside a set of the first's that is
//     read whole (insideGrant). Either way each Deny of the first must
//     still refuse whom it refused, or have refused nobody of that way in.
//   - Otherwise it can't be told. That no caller was found shows nothing.
//
// Nothing here is in the WebAssembly engine: only the command compares.

// maxCompared is the longest policy compared. AWS takes a trust policy of
// 8,192 characters at most, white space aside.
const maxCompared = 64 << 10

// newWay is a way into the role that isn't shown to be there now: a term of
// a grant, by its place in the answer.
type newWay struct {
	grant, term int
	who, set    string // the sentences admits has for who comes in by it
	place       ring.Place
	// counts is whether it lands at the ring asked about or beyond, or may,
	// and maybe that it only may.
	counts, maybe bool
	// service is a cloud service's way in: no caller is written for one.
	service bool
	// alone is whether all that is between it and a way in there now is the
	// permission of its own that a caller needs to come in through its whole
	// account (asksLess).
	alone bool
	// own is the role's own account where the way in is that account's and
	// nobody declared it, and "" otherwise.
	own    string
	caller *newcomer
}

// comparison is what changes between the two.
type comparison struct {
	// ways are the ways in not shown to be there now, the outermost first.
	ways []newWay
	// still says who gets in now and will, where that is anyone or anyone on
	// a platform (openTo).
	still []stillIn
	// to is what it will trust as read, nil where it isn't.
	to *trustSide
	// unread is why the two are not compared, "" where they are.
	unread unreadSide
}

// stillIn is who gets in now and will, and by which grant.
type stillIn struct {
	grant int
	who   string
}

type unreadSide int

const (
	bothRead unreadSide = iota
	beforeUnread
	afterUnread
)

// trustSide is one side: the policy read and placed as admits reads it, and
// its statements as they are written.
type trustSide struct {
	policy  []byte
	answer  Answer
	read    *reading
	placed  []placed
	written writtenTrust
}

// readSide reads a policy, and is nil where the engine doesn't read it or
// AWS would not take it.
func readSide(policy, owners []byte) *trustSide {
	if len(policy) > maxCompared {
		return nil
	}
	a, p := answerPlaced(policy, owners, "", "", nil, "")
	w, ok := trustWritten(policy)
	if p == nil || !ok || p.read.notTaken() {
		return nil
	}
	return &trustSide{policy: policy, answer: a, read: p.read, placed: p.placed, written: w}
}

// notTaken is whether the policy breaks the grammar AWS asks of one, or
// writes a member twice, so that what AWS would hold is not known. The parser
// says so too of a condition's value written true and not "true", which AWS
// takes: what a condition may hold is trustWritten's to say.
func (r *reading) notTaken() bool {
	broken := func(a trust.Anomaly) bool {
		return a.Kind == aws.Malformed && !strings.HasSuffix(a.Source, ".Condition") || a.Kind == aws.DuplicateKey
	}
	return len(r.doc.Statements) == 0 || slices.ContainsFunc(r.doc.Anomalies, broken) ||
		slices.ContainsFunc(r.grants, func(g trust.Grant) bool { return slices.ContainsFunc(g.Anomalies, broken) })
}

// compareTrust compares what a role trusts now, nil for no role, with what
// it will trust. account is the role's own, "" where it isn't known, and at
// the ring whose doors count.
func compareTrust(before, after, owners []byte, account string, at ring.Place) comparison {
	same := before != nil && string(before) == string(after)
	to := readSide(after, owners)
	switch {
	case to == nil && same:
		return comparison{}
	case to == nil:
		return comparison{unread: afterUnread}
	}
	var from *trustSide
	out := comparison{to: to}
	if before != nil && !same {
		if from = readSide(before, owners); from == nil {
			out.unread = beforeUnread
		}
	}
	for i, g := range to.read.grants {
		if g.Effect == trust.Deny || g.Admits.IsEmpty() {
			continue
		}
		whole := same || from != nil && to.statementInside(i, from)
		for t, term := range g.Admits.Terms() {
			inside, alone := whole, false
			if !whole && from != nil {
				inside, alone = to.termInside(i, term, from, account)
			}
			if inside {
				for _, who := range to.openTo(i, t) {
					out.still = append(out.still, stillIn{i, who})
				}
				continue
			}
			w := to.wayAt(i, t, at)
			w.alone = alone
			if of, ok := term["aws:principalaccount"]; ok && account != "" && w.place == ring.Outsider && eval.Within(of, eval.Exact(account)) {
				w.own = account
			}
			if out.unread == bothRead && !w.service {
				w.caller = findCaller(from, to, i, term)
			}
			out.ways = append(out.ways, w)
		}
	}
	eval.Sort(out.ways, func(a, b newWay) int { return int(a.place) - int(b.place) })
	return out
}

// wayAt is a term of a grant as the answer places it.
func (s *trustSide) wayAt(i, term int, at ring.Place) newWay {
	w := newWay{grant: i, term: term, set: s.answer.Grants[i].Sentence, counts: true}
	for _, p := range s.answer.Grants[i].Populations {
		if p.Term != term {
			continue
		}
		if p.Way != nil && p.Way.Who != nil {
			w.who = p.Way.Who.Sentence
		}
		place, known := placeNamed(p.Place)
		w.place = place
		switch {
		case known && place == ring.Service:
			w.service = true
			w.counts = p.Basis == ring.AnyService.String() || p.Basis == ring.ServiceIntermediary.String()
		case known && place.Ring():
			w.maybe = p.State != "exact" && place > at
			w.counts = w.maybe || place <= at
		}
	}
	return w
}

// openTo says who comes in by a term of a grant, where that is shown to be
// anyone, or anyone on a platform: read whole, as each Deny on them is, and
// placed there for certain.
func (s *trustSide) openTo(i, term int) (who []string) {
	issuer := s.read.grants[i].Issuer
	for j, g := range s.read.grants {
		if (j == i || g.Effect != trust.Allow && (g.Issuer == "" || g.Issuer == issuer)) && !s.readWhole(j) {
			return nil
		}
	}
	for _, p := range s.answer.Grants[i].Populations {
		place, _ := placeNamed(p.Place)
		if p.Term == term && p.State == "exact" && (place == ring.Anyone || place == ring.Platform) && p.Way != nil && p.Way.Who != nil {
			who = append(who, p.Way.Who.Sentence)
		}
	}
	return who
}

// trusts is whether grant i lets somebody in through the identity provider
// whose ARN ends in named.
func (s *trustSide) trusts(i int, named string) bool {
	g := s.read.grants[i]
	arn := strings.SplitN(s.placed[i].principal, ":", 6)
	return g.Effect == trust.Allow && !g.Admits.IsEmpty() && len(arn) == 6 && foldASCII(strings.TrimSuffix(arn[5], "/")) == foldASCII(named)
}

// trustsOneOf is whether it does through one that a plan makes, so that nobody
// may get in by the grant before the plan is applied.
func (s *trustSide) trustsOneOf(i int, made []plans.ProviderChange) bool {
	return slices.ContainsFunc(made, func(p plans.ProviderChange) bool { return p.Makes != "" && s.trusts(i, p.Makes) })
}

// statementInside is whether the statement a grant comes from is one the
// role trusts by now, or one of those with less in it, while no Deny of now
// is lost.
func (s *trustSide) statementInside(i int, from *trustSide) bool {
	if !s.written.sameVariables(from.written) {
		return false
	}
	it := s.written.statements[s.read.statements[i]]
	return slices.ContainsFunc(from.written.statements, func(now writtenRule) bool {
		return now.effect == "Allow" && it.inside(now)
	}) && !slices.ContainsFunc(from.written.statements, func(now writtenRule) bool { return now.effect == "Deny" && !s.written.refuses(now) })
}

// refuses is whether a Deny of the policy refuses whomever d does.
func (w writtenTrust) refuses(d writtenRule) bool {
	return slices.ContainsFunc(w.statements, func(e writtenRule) bool { return e.effect == "Deny" && d.inside(e) })
}

// termInside is whether everybody a term may admit gets in now, by one way
// in that is read whole and past every Deny; and where they aren't shown to,
// whether they would but for the permission of asksLess.
func (s *trustSide) termInside(i int, term eval.Term, from *trustSide, account string) (inside, alone bool) {
	issuer := s.read.grants[i].Issuer
	if issuer == "" || !slices.ContainsFunc(from.read.grants, func(g trust.Grant) bool { return g.Issuer == issuer }) {
		return false, false
	}
	for j, d := range from.read.grants {
		if d.Effect == trust.Allow {
			continue
		}
		kept := s.written.sameVariables(from.written) && s.written.refuses(from.written.statements[from.read.statements[j]])
		if !kept && !(d.Effect == trust.Deny && from.readWhole(j) && refusesNobodyOf(d, issuer, term)) {
			return false, false
		}
	}
	for j, g := range from.read.grants {
		if g.Effect != trust.Allow || g.Issuer != issuer || !from.readWhole(j) || !slices.ContainsFunc(g.Admits.Terms(), func(now eval.Term) bool { return termHolds(now, term) }) {
			continue
		}
		if issuer != aws.AWSPrincipalIssuer || !s.asksLess(i, term, from, j, account) {
			return true, false
		}
		alone = true
	}
	return false, alone
}

// asksLess is whether a caller of the role's own account, or of one that may
// be, needs a policy of its own to come in now and none to come in by the
// term: a statement that names the whole account asks for one, and one that
// names a role or a user of it doesn't (asWhole).
func (s *trustSide) asksLess(i int, term eval.Term, from *trustSide, j int, account string) bool {
	if !asWhole(from.placed[j].principal) || asWhole(s.placed[i].principal) {
		return false
	}
	of, ok := term["aws:principalaccount"]
	return !ok || account == "" || eval.Decide(of, account) != eval.Outside
}

// readWhole is whether a grant is read exactly, with no part of its
// statement left out, so that its set is what the statement says and not
// more.
func (s *trustSide) readWhole(i int) bool {
	g := s.read.grants[i]
	return g.Exact() && len(s.read.unread(i)) == 0 && !slices.ContainsFunc(g.Anomalies, func(a trust.Anomaly) bool {
		reads, _ := noteReads(a.Kind)
		return !reads
	})
}

// termHolds is whether every token of in is shown to be one of out's.
func termHolds(out, in eval.Term) bool {
	for claim, set := range out {
		if set.IsTop() && !eval.IsUnknown(set) {
			continue
		}
		its, ok := in[claim]
		if !ok || !eval.Holds(set, its) && !eval.Within(its, set) {
			return false
		}
	}
	return true
}

// refusesNobodyOf is whether a Deny read whole refuses nobody of a term.
func refusesNobodyOf(d trust.Grant, issuer trust.IssuerRef, term eval.Term) bool {
	if d.Admits.IsEmpty() || d.Issuer != "" && d.Issuer != issuer {
		return true
	}
	return !slices.ContainsFunc(d.Admits.Terms(), func(refused eval.Term) bool {
		for claim, set := range refused {
			if its, ok := term[claim]; ok && !eval.IsUnknown(set) && !eval.IsUnknown(its) && set.Meet(its).IsEmpty() {
				return false
			}
		}
		return true
	})
}

// writtenTrust is a trust policy as it is written, with what may be written
// two ways and means the same written one way.
type writtenTrust struct {
	version    string
	variables  bool // a value holds "${", which one version reads and another doesn't
	statements []writtenRule
}

// writtenRule is a statement of it. Its Sid says nothing, but AWS takes no
// policy that writes one twice.
type writtenRule struct {
	sid        string
	effect     string
	notAction  bool
	principals []string // "<kind>|<principal>"
	actions    []string // in lower case, which AWS doesn't tell apart
	asks       []writtenAsk
}

// writtenAsk is one key under one operator.
type writtenAsk struct {
	operator, key string
	values        []string
}

// strictMembers decodes an object whose members are each written once.
func strictMembers(raw json.RawMessage) (map[string]json.RawMessage, bool) {
	d := json.NewDecoder(strings.NewReader(string(raw)))
	if open, err := d.Token(); err != nil || open != json.Delim('{') {
		return nil, false
	}
	out := map[string]json.RawMessage{}
	for d.More() {
		name, err := d.Token()
		if err != nil {
			return nil, false
		}
		var value json.RawMessage
		if _, twice := out[name.(string)]; twice || d.Decode(&value) != nil {
			return nil, false
		}
		out[name.(string)] = value
	}
	return out, true
}

// writtenValuesOf is a value or a list of them, each as its text, sorted and
// each once.
func writtenValuesOf(raw json.RawMessage) ([]string, bool) {
	var one any
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.UseNumber()
	if d.Decode(&one) != nil {
		return nil, false
	}
	list, ok := one.([]any)
	if !ok {
		list = []any{one}
	}
	out := make([]string, 0, len(list))
	for _, v := range list {
		switch v := v.(type) {
		case string:
			out = append(out, v)
		case json.Number:
			out = append(out, v.String())
		case bool:
			out = append(out, map[bool]string{true: "true", false: "false"}[v])
		default:
			return nil, false
		}
	}
	eval.SortOrdered(out)
	return slices.Compact(out), true
}

// trustWritten reads a policy so, and is false for one that AWS would not take
// or that is written in a way not known here.
func trustWritten(policy []byte) (writtenTrust, bool) {
	top, ok := strictMembers(policy)
	if !ok {
		return writtenTrust{}, false
	}
	out := writtenTrust{variables: strings.Contains(string(policy), "${")}
	if raw, ok := top["Version"]; ok && json.Unmarshal(raw, &out.version) != nil {
		return writtenTrust{}, false
	}
	var statements []json.RawMessage
	if json.Unmarshal(top["Statement"], &statements) != nil {
		statements = []json.RawMessage{top["Statement"]}
	}
	sids := map[string]bool{}
	for _, raw := range statements {
		rule, ok := ruleIn(raw)
		if !ok || rule.sid != "" && sids[rule.sid] {
			return writtenTrust{}, false
		}
		sids[rule.sid] = true
		out.statements = append(out.statements, rule)
	}
	return out, true
}

func ruleIn(raw json.RawMessage) (out writtenRule, ok bool) {
	members, ok := strictMembers(raw)
	if !ok || json.Unmarshal(members["Effect"], &out.effect) != nil || out.effect != "Allow" && out.effect != "Deny" {
		return out, false
	}
	action := members["Action"]
	if action == nil {
		action, out.notAction = members["NotAction"], true
	}
	for name := range members {
		switch name {
		case "Sid":
			if json.Unmarshal(members[name], &out.sid) != nil {
				return out, false
			}
		case "Effect", "Condition":
		case "Principal", "Action", "NotAction":
		default: // a NotPrincipal and a Resource among them, which AWS takes in no trust policy
			return out, false
		}
	}
	if out.principals, ok = principalsIn(members["Principal"]); !ok {
		return out, false
	}
	if out.actions, ok = writtenValuesOf(action); !ok || len(out.actions) == 0 {
		return out, false
	}
	for i, a := range out.actions {
		out.actions[i] = foldASCII(a)
	}
	if members["Condition"] == nil {
		return out, true
	}
	conditions, ok := strictMembers(members["Condition"])
	if !ok {
		return out, false
	}
	for _, operator := range eval.Sorted(maps.Keys(conditions)) {
		keys, ok := strictMembers(conditions[operator])
		if !ok || !anOperator(operator) {
			return out, false
		}
		for _, key := range eval.Sorted(maps.Keys(keys)) {
			values, ok := writtenValuesOf(keys[key])
			if !ok {
				return out, false
			}
			out.asks = append(out.asks, askOf(operator, key, values))
		}
	}
	return out, true
}

func principalsIn(raw json.RawMessage) ([]string, bool) {
	var all string
	if json.Unmarshal(raw, &all) == nil {
		return []string{"*"}, all == "*"
	}
	kinds, ok := strictMembers(raw)
	if !ok || len(kinds) == 0 {
		return nil, false
	}
	var out []string
	for _, kind := range eval.Sorted(maps.Keys(kinds)) {
		values, ok := writtenValuesOf(kinds[kind])
		if !ok || len(values) == 0 {
			return nil, false
		}
		for _, v := range values {
			if kind == "AWS" {
				v = wholeAccount(v)
			}
			out = append(out, kind+"|"+v)
		}
	}
	return out, true
}

// asWhole is whether a principal is a whole account, by its number or its
// root's ARN in any part of AWS.
func asWhole(principal string) bool {
	if parts := strings.Split(principal, ":"); len(parts) == 6 && parts[2] == "iam" && parts[5] == "root" {
		return true
	}
	return len(principal) == 12 && madeOf(principal, "0123456789")
}

// wholeAccount is an account's root written as its number, which is the
// same principal.
func wholeAccount(principal string) string {
	if number, ok := strings.CutPrefix(principal, "arn:aws:iam::"); ok {
		if number, ok = strings.CutSuffix(number, ":root"); ok && len(number) == 12 && madeOf(number, "0123456789") {
			return number
		}
	}
	return principal
}

// askOf writes a condition one way: a pattern with nothing in it to match is
// a value, and AWS compares an ARN alike under its two operators.
func askOf(operator, key string, values []string) writtenAsk {
	prefix, base := "", operator
	if at := strings.LastIndex(operator, ":"); at >= 0 {
		prefix, base = operator[:at+1], operator[at+1:]
	}
	name, ifExists := strings.CutSuffix(base, "IfExists")
	switch {
	case name == "StringLike" && !slices.ContainsFunc(values, func(v string) bool { return strings.ContainsAny(v, "*?") }):
		name = "StringEquals"
	case name == "ArnEquals":
		name = "ArnLike"
	}
	if ifExists {
		name += "IfExists"
	}
	return writtenAsk{operator: prefix + name, key: foldASCII(key), values: values}
}

// operators are the condition operators IAM lists
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html).
// It takes no policy that writes another.
var operators = []string{
	"StringEquals", "StringNotEquals", "StringEqualsIgnoreCase", "StringNotEqualsIgnoreCase", "StringLike", "StringNotLike",
	"NumericEquals", "NumericNotEquals", "NumericLessThan", "NumericLessThanEquals", "NumericGreaterThan", "NumericGreaterThanEquals",
	"DateEquals", "DateNotEquals", "DateLessThan", "DateLessThanEquals", "DateGreaterThan", "DateGreaterThanEquals",
	"Bool", "BinaryEquals", "IpAddress", "NotIpAddress", "ArnEquals", "ArnLike", "ArnNotEquals", "ArnNotLike", "Null",
}

func anOperator(written string) bool {
	for _, set := range []string{"ForAllValues:", "ForAnyValue:"} {
		written = strings.TrimPrefix(written, set)
	}
	return slices.Contains(operators, strings.TrimSuffix(written, "IfExists"))
}

// sameVariables is whether "${" reads the same in both.
func (w writtenTrust) sameVariables(o writtenTrust) bool {
	return w.version == o.version || !w.variables && !o.variables
}

// inside is whether whoever meets the statement meets o: it names no
// principal and no action that o doesn't, and asks all that o asks.
func (s writtenRule) inside(o writtenRule) bool {
	if s.notAction != o.notAction || s.notAction && !slices.Equal(s.actions, o.actions) {
		return false
	}
	everyone := slices.Contains(o.principals, "*") || slices.Contains(o.principals, "AWS|*")
	if slices.ContainsFunc(s.principals, func(p string) bool {
		return !slices.Contains(o.principals, p) && !(everyone && strings.HasPrefix(p, "AWS|"))
	}) {
		return false
	}
	for _, a := range s.actions {
		if !slices.Contains(o.actions, a) && !slices.ContainsFunc(o.actions, func(p string) bool { return eval.Holds(eval.Glob(p), eval.Glob(a)) }) {
			return false
		}
	}
	return !slices.ContainsFunc(o.asks, func(ask writtenAsk) bool {
		return !slices.ContainsFunc(s.asks, func(its writtenAsk) bool { return its.atLeast(ask) })
	})
}

// anyOf are the operators under which a value more lets more requests
// through, whatever comes before the operator or after it.
var anyOf = []string{"StringEquals", "StringLike", "StringEqualsIgnoreCase", "ArnLike", "IpAddress"}

// atLeast is whether a request that meets the condition meets o.
func (a writtenAsk) atLeast(o writtenAsk) bool {
	if a.operator != o.operator || a.key != o.key {
		return false
	}
	base := a.operator[strings.LastIndex(a.operator, ":")+1:]
	return slices.Equal(a.values, o.values) || len(a.values) > 0 && slices.Contains(anyOf, strings.TrimSuffix(base, "IfExists")) && subset(a.values, o.values)
}

func subset(s, o []string) bool {
	return !slices.ContainsFunc(s, func(v string) bool { return !slices.Contains(o, v) })
}

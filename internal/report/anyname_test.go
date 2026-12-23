package report

import (
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/ring"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// A caller of account three, as a request of theirs is judged: the role or the
// user it is, by the ARN it had when the policy was saved, "" for one made
// since; the ARN it has now; the AWS Organization its account is in, "" for
// none; and the value of its tag team, "" for no tag.
type callerNow struct{ was, arn, org, team string }

// asks is one condition: an operator, without a set prefix, on a key.
type asks struct {
	operator, key string
	values        []string
}

// ruled is one statement: the principals it names, "*" or ARNs, and what it
// asks, every one of which must hold.
type ruled struct {
	effect     string
	principals []string
	asks       []asks
}

// likeText is a StringLike pattern matched: "*" any run of characters, "?" any
// one (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html).
func likeText(pattern, text string) bool {
	if pattern == "" {
		return text == ""
	}
	if pattern[0] == '*' {
		return likeText(pattern[1:], text) || text != "" && likeText(pattern, text[1:])
	}
	return text != "" && (pattern[0] == '?' || pattern[0] == text[0]) && likeText(pattern[1:], text[1:])
}

// hold judges one condition by that page: a key the request does not carry
// fails a plain operator and meets one with IfExists or a negated one, and an
// Arn operator compares "Each of the six colon-delimited components".
func (a asks) hold(c callerNow) bool {
	value := map[string]string{"aws:PrincipalArn": c.arn, "aws:PrincipalAccount": three, "aws:PrincipalOrgID": c.org, "aws:PrincipalTag/team": c.team}[a.key]
	operator, ifExists := strings.CutSuffix(a.operator, "IfExists")
	negated := strings.Contains(operator, "Not")
	if value == "" {
		return ifExists || negated
	}
	return negated != slices.ContainsFunc(a.values, func(v string) bool {
		switch {
		case strings.HasSuffix(operator, "Equals") && !strings.HasPrefix(operator, "Arn"):
			return v == value
		case strings.HasPrefix(operator, "String"):
			return likeText(v, value)
		}
		parts, of := strings.SplitN(v, ":", 6), strings.SplitN(value, ":", 6)
		for i := range parts {
			if len(parts) != len(of) || !likeText(parts[i], of[i]) {
				return false
			}
		}
		return true
	})
}

// takes judges whether a statement is of a request: its Principal names the
// caller, a role or a user by its id and so by what it was, or its account, or
// everyone, and every condition holds.
func (s ruled) takes(c callerNow) bool {
	return slices.ContainsFunc(s.principals, func(p string) bool { return p == "*" || p == owner || p == c.was }) &&
		!slices.ContainsFunc(s.asks, func(a asks) bool { return !a.hold(c) })
}

// judged judges a policy: an Allow takes the request and no Deny does.
func judged(policy []ruled, c callerNow) bool {
	of := func(effect string) bool {
		return slices.ContainsFunc(policy, func(s ruled) bool { return s.effect == effect && s.takes(c) })
	}
	return of("Allow") && !of("Deny")
}

// text is the policy as written.
func (s ruled) text() string {
	var conditions []string
	for i, a := range s.asks {
		if slices.ContainsFunc(s.asks[:i], func(b asks) bool { return b.operator == a.operator }) {
			continue
		}
		var keys []string
		for _, b := range s.asks[i:] {
			if b.operator == a.operator {
				keys = append(keys, `"`+b.key+`":["`+strings.Join(b.values, `","`)+`"]`)
			}
		}
		conditions = append(conditions, `"`+a.operator+`":{`+strings.Join(keys, ",")+`}`)
	}
	under := ""
	if len(conditions) > 0 {
		under = `,"Condition":{` + strings.Join(conditions, ",") + `}`
	}
	return `{"Effect":"` + s.effect + `","Principal":{"AWS":["` + strings.Join(s.principals, `","`) + `"]},"Action":"sts:AssumeRole"` + under + `}`
}

func textOf(policy []ruled) []byte {
	var out []string
	for _, s := range policy {
		out = append(out, s.text())
	}
	return denyLeaves(out...)
}

// everyCaller is each caller of the account the judge tries: roles x and y,
// which keep their names, and roles made since under any; users x and y, which
// may have been renamed, and users made since; each under every name, in every
// Organization, with every tag, that the policies drawn tell apart.
func everyCaller() []callerNow {
	roles := []string{roleX, roleY, "arn:aws:iam::" + three + ":role/abc"}
	names := []string{userX, userY, users + "a", users + "ab", users + "xb", users + "abc", users + "xyz", users + "xyzxyz", users + "team/x", users + "q" + strings.Repeat("z", 63)}
	var out []callerNow
	for _, org := range []string{"", orgA, orgB} {
		for _, team := range []string{"", "a", "b"} {
			for _, name := range roles {
				out = append(out, callerNow{"", name, org, team})
			}
			out = append(out, callerNow{roleX, roleX, org, team}, callerNow{roleY, roleY, org, team})
			for _, name := range names {
				for _, was := range []string{"", userX, userY} {
					out = append(out, callerNow{was, name, org, team})
				}
			}
		}
	}
	return out
}

const (
	orgA = "o-aaaaaaaaaa"
	orgB = "o-bbbbbbbbbb"
)

// drawAsks is a block of one to three keys, each once, aws:PrincipalArn most
// often, and mostly of one kind, negated or not, as people write a Deny.
func drawAsks(r *rand.Rand) []asks {
	names := []string{userX, userX, userY, userY, userY, roleX, roleY, users + "*", users + "?", users + "??", users + "x*", users + "a*", users + "?*", "arn:aws:iam::" + three + ":role/*", "arn:aws:iam::" + three + ":*", "arn:aws:iam::*:role/*", "*:user/*", "arn:aws:iam::" + one + ":user/x", "*"}
	negated := r.IntN(2) == 0
	var out []asks
	for _, key := range []struct {
		name   string
		values []string
		in     int
	}{{"aws:PrincipalArn", names, 10}, {"aws:PrincipalAccount", []string{one, three, three}, 3}, {"aws:PrincipalOrgID", []string{orgA, orgB}, 6}, {"aws:PrincipalTag/team", []string{"a", "b"}, 1}} {
		if r.IntN(12) >= key.in || len(out) == 3 {
			continue
		}
		operators := []string{"StringEquals", "StringLike", "ArnLike", "ArnEquals"}
		if key.name != "aws:PrincipalArn" {
			operators = operators[:2]
		}
		operator, values := operators[r.IntN(len(operators))], []string(nil)
		for range 1 + r.IntN(2) {
			v := key.values[r.IntN(len(key.values))]
			// a pattern is written mostly under an operator that reads one
			if !slices.Contains(values, v) && (operator != "StringEquals" || !strings.ContainsAny(v, "*?") || r.IntN(4) == 0) && (operator[0] == 'S' || v != "*") {
				values = append(values, v)
			}
		}
		if values == nil {
			values = key.values[:1]
		}
		if negated != (r.IntN(8) == 0) {
			operator = strings.NewReplacer("Equals", "NotEquals", "Like", "NotLike").Replace(operator)
		}
		if r.IntN(4) == 0 {
			operator += "IfExists"
		}
		out = append(out, asks{operator, key.name, values})
	}
	return out
}

// drawn is a policy of the seed. Of a caller let in by its id: an Allow of a
// user or a role, or two, sometimes under conditions, beside one or two Denies
// of everyone or of the account. Of one let in by a name: an Allow of the
// account or of everyone held to names, beside one or two Denies of the role or
// the user that had it, and sometimes one of everyone.
func drawn(seed uint64, byID bool) []ruled {
	r := rand.New(rand.NewPCG(seed, 7))
	pick := func(all ...[]string) []string { return all[r.IntN(len(all))] }
	block := func() []asks {
		for {
			if out := drawAsks(r); len(out) > 0 {
				return out
			}
		}
	}
	maybe := func(in int) []asks {
		if r.IntN(in) > 0 {
			return nil
		}
		return block()
	}
	var out []ruled
	if byID {
		out = append(out, ruled{"Allow", pick([]string{userX}, []string{userX}, []string{userX}, []string{roleX}, []string{userX, userY}), maybe(4)})
		if r.IntN(3) == 0 {
			out[0].asks = []asks{{"StringEquals", "aws:PrincipalOrgID", []string{orgA}}}
		}
		for range 1 + r.IntN(2) {
			out = append(out, ruled{"Deny", pick([]string{"*"}, []string{"*"}, []string{owner}, []string{userX}), block()})
		}
		return out
	}
	held := pick([]string{roleX}, []string{userX}, []string{roleX, roleY}, []string{roleX, userX})
	allow := ruled{"Allow", pick([]string{"*"}, []string{owner}), []asks{{"StringEquals", "aws:PrincipalArn", held}}}
	if r.IntN(3) == 0 {
		allow.asks = append(allow.asks, asks{"StringEquals", "aws:PrincipalAccount", []string{three}})
	}
	if r.IntN(3) == 0 {
		allow.asks = append(allow.asks, asks{"StringEqualsIfExists", "aws:PrincipalOrgID", []string{orgA}})
	}
	out = append(out, allow)
	for range 1 + r.IntN(2) {
		out = append(out, ruled{"Deny", pick(held, held, []string{roleX}, []string{userX}), maybe(3)})
	}
	if r.IntN(3) > 0 {
		out = append(out, ruled{"Deny", []string{"*"}, block()})
	}
	return out
}

// letIn is whether a policy's answer places an AWS principal an Allow names,
// and whether it does one for certain.
func letIn(t *testing.T, policy []byte) (placed, sure bool) {
	t.Helper()
	r, err := readPolicy(policy)
	if err != nil {
		t.Fatalf("%v\n%s", err, policy)
	}
	for i, p := range r.place(ring.Declarations{}, "") {
		if g := r.grants[i]; g.Effect == trust.Allow && g.Issuer == aws.AWSPrincipalIssuer && p.placement.Outcome == ring.Placed {
			placed, sure = true, sure || p.placement.State == ring.StateExact
		}
	}
	return placed, sure
}

// The rule, over policies drawn of every shape it may meet: a role or a user
// named in a Principal element is one principal, by its id, and one named by
// aws:PrincipalArn is a name, which a user may take and its account may give to
// another. So no answer says that nobody gets in where a judge of its own,
// written from AWS's pages alone, finds a name under which somebody does,
// whatever other keys stand beside the name, however many Denies there are and
// whatever operators join them; nor, with an Organization the reader's, that
// all who do are; and no Deny makes it surer that somebody does.
// What reads as not known though nobody gets in is counted, and is the rare one.
func TestNoAnswerIsClosedWhereSomeNameLetsTheCallerIn(t *testing.T) {
	callers := everyCaller()
	for _, of := range []struct {
		name string
		byID bool
	}{{"a caller let in by its id", true}, {"a caller let in by a name", false}} {
		const policies = 3000
		opened, closed, careful, wrong, theirs := 0, 0, 0, 0, 0
		for seed := range uint64(policies) {
			policy := drawn(seed, of.byID)
			in := slices.ContainsFunc(callers, func(c callerNow) bool { return judged(policy, c) })
			placed, sure := letIn(t, textOf(policy))
			switch {
			case in && !placed:
				if wrong++; wrong <= 3 {
					t.Errorf("%s, seed %d: a name lets a caller in and nobody is said to be:\n%s", of.name, seed, textOf(policy))
				}
			case in:
				opened++
			case !placed:
				closed++
			case !sure:
				careful++
			}
			// one owner is the reader's, and nobody else let in is said to be
			outside := slices.ContainsFunc(callers, func(c callerNow) bool { return c.org != orgA && judged(policy, c) })
			if pops, _ := awsPopulations(answerOf(t, AdmitsFor(textOf(policy), []byte("aws:"+orgA)))); outside && !slices.ContainsFunc(pops, func(p Population) bool { return p.Place != ring.Yours.String() }) {
				if theirs++; theirs <= 3 {
					t.Errorf("%s, seed %d: with one Organization the reader's, a caller of none is let in by a name and is not said to be:\n%s", of.name, seed, textOf(policy))
				}
			}
			if sure {
				if _, alone := letIn(t, textOf(policy[:1])); !alone {
					t.Errorf("%s, seed %d: a Deny makes sure what the Allow alone does not:\n%s", of.name, seed, textOf(policy))
				}
			}
		}
		if wrong > 0 {
			t.Errorf("%s: %d of %d policies read closed where a name lets a caller in", of.name, wrong, policies)
		}
		if theirs > 0 {
			t.Errorf("%s: %d of %d policies let in nobody but the reader's where a name lets in another", of.name, theirs, policies)
		}
		if opened < policies/20 || closed < policies/20 {
			t.Errorf("%s: %d policies open and %d closed of %d, want a twentieth of each at least, or the test asks little", of.name, opened, closed, policies)
		}
		t.Logf("%s: %d policies, %d open, %d closed, %d not known though nobody gets in", of.name, policies, opened, closed, careful)
	}
}

// The shapes that were read wrong, each as it was found, beside what holds
// each: the judge above agrees with every one that somebody may get in, and
// that nobody does.
func TestTheShapesANameLeadsRound(t *testing.T) {
	is := func(key string, values ...string) asks { return asks{"StringEquals", key, values} }
	but := func(keys ...string) (out []asks) {
		for i := 0; i < len(keys); i += 2 {
			out = append(out, asks{"StringNotEquals", keys[i], []string{keys[i+1]}})
		}
		return out
	}
	const arn, account, org = "aws:PrincipalArn", "aws:PrincipalAccount", "aws:PrincipalOrgID"
	allow := func(principal string, conditions ...asks) ruled {
		return ruled{"Allow", []string{principal}, conditions}
	}
	deny := func(principal string, conditions ...asks) ruled {
		return ruled{"Deny", []string{principal}, conditions}
	}
	lengths, kinds := []string{}, []string{"arn:aws:iam::????????????:user/*"}
	for i := range 29 {
		lengths = append(lengths, users+strings.Repeat("?", i+1))
		kinds = append(kinds, "arn:aws:iam::????????????:role/t"+strings.Repeat("0", i)+"-*")
	}
	everyone := ruled{"Allow", nil, nil}
	for i := range 20 {
		everyone.principals = append(everyone.principals, users+"u"+strings.Repeat("0", i))
	}
	const could, none = "unknown", ""
	for _, c := range []struct {
		name   string
		policy []ruled
		state  string // of each population of the Allow, "" for nobody
	}{
		{"a user in an Organization, beside a Deny that spares another name or another Organization", []ruled{allow(userX, is(org, orgA)), deny("*", but(arn, userY, org, orgB)...)}, could},
		{"two Denies that spare another name or an Organization each", []ruled{allow(userX), deny("*", but(arn, userY, org, orgB)...), deny("*", but(arn, userY, org, orgA)...)}, could},
		{"a Deny that spares another name or an Organization, and one that spares another Organization", []ruled{allow(userX), deny("*", but(arn, userY, org, orgA)...), deny("*", but(org, orgB)...)}, could},
		{"everyone of a role's name and account, a Deny of the role, and one of every other account", []ruled{allow("*", is(arn, roleX), is(account, three)), deny(roleX), deny("*", but(account, three)...)}, could},
		{"everyone of a role's name, a Deny of the role, and one of every other account", []ruled{allow("*", is(arn, roleX)), deny(roleX), deny("*", but(account, three)...)}, could},
		{"everyone of a role's name, a Deny of the role, and one of its account", []ruled{allow("*", is(arn, roleX)), deny(roleX), deny(owner)}, none},
		{"everyone of a role's name, a Deny of the role, and one of every name but another", []ruled{allow("*", is(arn, roleX)), deny(roleX), deny("*", but(arn, roleY)...)}, none},
		{"a Deny of the user while its name has one letter or two", []ruled{allow(userX), deny(userX, asks{"StringLike", arn, []string{users + "?", users + "??"}})}, could},
		{"a user asked for by how its name begins, denied while it is no longer than one letter more", []ruled{allow(userX, asks{"StringLike", arn, []string{users + "x*"}}), deny(userX, asks{"StringLike", arn, []string{userX, users + "x?"}})}, could},
		{"a Deny of the user while its name has up to 29 letters", []ruled{allow(userX), deny(userX, asks{"StringLike", arn, lengths})}, could},
		{"a Deny of the user whatever its name", []ruled{allow(userX), deny(userX, asks{"StringLike", arn, []string{users + "*"}})}, none},
		{"a user asked for under a path that holds a star", []ruled{allow(userX, is(arn, users+"*/x"))}, could},
		{"a user asked for by a name that holds a star, which IAM does not take", []ruled{allow(userX, is(arn, users+"*"))}, none},
		{"twenty users beside a Deny of every user and of patterns of roles", []ruled{everyone, deny("*", asks{"StringLike", arn, kinds})}, none},
		{"a user beside a Deny of every name but the roles of its account", []ruled{allow(userX), deny("*", asks{"ArnNotLike", arn, []string{"arn:aws:iam::" + three + ":role/*"}})}, none},
		{"a user asked for by how its name begins, beside a Deny of all that begins so", []ruled{allow(userX, asks{"StringLike", arn, []string{users + "a*"}}), deny("*", asks{"StringLike", arn, []string{users + "a*"}})}, none},
		{"a user asked for by how its name begins, beside a Deny of every name but those that begin otherwise", []ruled{allow(userX, asks{"StringLike", arn, []string{users + "a*"}}), deny("*", asks{"StringNotLike", arn, []string{users + "x*"}})}, none},
	} {
		pops, _ := awsPopulations(answerOf(t, AdmitsFor(textOf(c.policy), nil)))
		if (len(pops) == 0) != (c.state == none) || slices.ContainsFunc(pops, func(p Population) bool { return p.State != c.state || p.Finding != nil }) {
			t.Errorf("%s: read as %+v, want each %q, with no finding\n%s", c.name, pops, c.state, textOf(c.policy))
		}
		in := slices.ContainsFunc(append(everyCaller(), callerNow{userX, users + "*/x", "", ""}), func(caller callerNow) bool { return judged(c.policy, caller) })
		if in != (c.state != none) {
			t.Errorf("%s: the judge says somebody gets in: %v", c.name, in)
		}
	}
}

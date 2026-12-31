package report

import (
	"encoding/json"
	"math/rand"
	"slices"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/ring"
)

// The comparison held to a second reading of the policies, written here from
// AWS's documentation and sharing nothing with the engine's: a small
// evaluator of the grammar the random policies are drawn from. The engine can
// be wrong about both policies alike; the evaluator then says so.

const ownAccount, theirAccount, thirdAccount = "111122223333", "444455556666", "777788889999"

// drawnCaller is one caller, by the keys its drawnCaller carries. itself is whether
// a policy of its own lets it assume the role.
type drawnCaller struct {
	web    bool
	keys   map[string]string // in lower case; web identity keys without the provider
	itself bool
}

func (r drawnCaller) meets(operator, key string, values []string) bool {
	key = strings.TrimPrefix(strings.ToLower(key), "token.actions.githubusercontent.com:")
	have, there := r.keys[key]
	set, base := "", operator
	if i := strings.Index(operator, ":"); i >= 0 {
		set, base = operator[:i], operator[i+1:]
	}
	base, ifExists := strings.CutSuffix(base, "IfExists")
	negated := strings.Contains(base, "Not")
	switch {
	case !there && set == "ForAnyValue":
		return false
	case !there:
		return ifExists || set == "ForAllValues" || negated
	}
	in := slices.ContainsFunc(values, func(v string) bool {
		switch base {
		case "StringEquals", "StringNotEquals":
			return v == have
		case "Bool":
			return strings.EqualFold(v, have)
		}
		return likes(v, have)
	})
	return in != negated
}

// likes is StringLike, the slow way.
func likes(pattern, v string) bool {
	if pattern == "" {
		return v == ""
	}
	if pattern[0] == '*' {
		return likes(pattern[1:], v) || v != "" && likes(pattern, v[1:])
	}
	return v != "" && (pattern[0] == '?' || pattern[0] == v[0]) && likes(pattern[1:], v[1:])
}

type drawnRule struct {
	Effect, Action string
	Principal      any
	Condition      map[string]map[string][]string `json:",omitempty"`
}

// names is whether the statement's principal is the caller, and whether it
// lets one of the role's own account in with no policy of its own.
func (s drawnRule) names(r drawnCaller) (it, alone bool) {
	kinds, _ := s.Principal.(map[string][]string)
	if s.Principal == "*" {
		kinds = map[string][]string{"AWS": {"*"}}
	}
	if r.web {
		return len(kinds["Federated"]) > 0, true
	}
	for _, p := range kinds["AWS"] {
		switch {
		case p == "*" || p == r.keys["aws:principalarn"]:
			it, alone = true, true
		case p == r.keys["aws:principalaccount"] || p == "arn:aws:iam::"+r.keys["aws:principalaccount"]+":root":
			it = true
		}
	}
	return it, alone
}

func letsInByTheBook(policy []drawnRule, r drawnCaller, account string) bool {
	in := false
	for _, s := range policy {
		it, alone := s.names(r)
		for operator, keys := range s.Condition {
			for key, values := range keys {
				it = it && r.meets(operator, key, values)
			}
		}
		if it && s.Effect == "Deny" {
			return false
		}
		in = in || it && (r.web || r.itself || alone && r.keys["aws:principalaccount"] == account)
	}
	return in
}

func drawOne[T any](r *rand.Rand, from ...T) T { return from[r.Intn(len(from))] }

func drawSome[T any](r *rand.Rand, from ...T) []T {
	out := []T{drawOne(r, from...)}
	if r.Intn(3) == 0 {
		out = append(out, drawOne(r, from...))
	}
	return out
}

var (
	drawnSubs = []string{"repo:acme/app:environment:prod", "repo:acme/app:*", "repo:acme/*", "repo:acme*", "repo:*", "*", "repo:acme/app:ref:refs/heads/main",
		"repo:acme/app:ref:refs/heads/*", "repo:other/app:*", "repo:acme/a??:pull_request", "repo:*/app:*"}
	drawnARNs = []string{"arn:aws:iam::" + ownAccount + ":role/ci", "arn:aws:iam::" + theirAccount + ":role/deploy", "arn:aws:iam::" + theirAccount + ":user/ann"}
)

func drawCondition(r *rand.Rand, web bool) (operator, key string, values []string) {
	form := func(base string) string {
		return drawOne(r, base, base, base, base, base+"IfExists", "ForAnyValue:"+base, "ForAllValues:"+base)
	}
	if web {
		const at = "token.actions.githubusercontent.com:"
		switch r.Intn(7) {
		case 0:
			return drawOne(r, "StringEquals", "StringLike"), at + "aud", drawSome(r, "sts.amazonaws.com", "other")
		case 1:
			return form("StringEquals"), at + "environment", drawSome(r, "prod", "dev")
		case 2:
			return form("StringLike"), at + "ref", drawSome(r, "refs/heads/main", "refs/heads/*", "refs/tags/*")
		case 3:
			return drawOne(r, "StringNotLike", "StringNotEquals"), at + "sub", drawSome(r, drawnSubs...)
		case 4:
			return "Bool", "aws:SecureTransport", []string{"true"}
		}
		return form("StringLike"), at + "sub", drawSome(r, drawnSubs...)
	}
	switch r.Intn(5) {
	case 0:
		return form("StringEquals"), "sts:ExternalId", drawSome(r, "x1", "x2")
	case 1:
		return drawOne(r, form("StringEquals"), "StringNotEquals"), "aws:PrincipalOrgID", drawSome(r, "o-exampleorgid", "o-otherexample")
	case 2:
		return drawOne(r, "ArnLike", "ArnEquals", "StringLike", "StringEquals"), "aws:PrincipalArn", drawSome(r, append([]string{"arn:aws:iam::" + theirAccount + ":role/*", "arn:aws:iam::*:role/deploy"}, drawnARNs...)...)
	case 3:
		return drawOne(r, "StringEquals", "StringNotEquals"), "aws:PrincipalAccount", drawSome(r, ownAccount, theirAccount, thirdAccount)
	}
	return "Bool", "aws:SecureTransport", []string{"true"}
}

func drawRule(r *rand.Rand, web bool) drawnRule {
	s := drawnRule{Effect: drawOne(r, "Allow", "Allow", "Allow", "Deny"), Action: "sts:AssumeRole"}
	if web {
		s.Action, s.Principal = "sts:AssumeRoleWithWebIdentity", map[string][]string{"Federated": {"arn:aws:iam::" + ownAccount + ":oidc-provider/token.actions.githubusercontent.com"}}
	} else if s.Principal = "*"; r.Intn(5) > 0 {
		s.Principal = map[string][]string{"AWS": drawSome(r, append([]string{ownAccount, "arn:aws:iam::" + theirAccount + ":root", thirdAccount, "*"}, drawnARNs...)...)}
	}
	for range r.Intn(4) {
		operator, key, values := drawCondition(r, web)
		if s.Condition == nil {
			s.Condition = map[string]map[string][]string{}
		}
		if s.Condition[operator] == nil {
			s.Condition[operator] = map[string][]string{}
		}
		s.Condition[operator][key] = values
	}
	return s
}

func copied(policy []drawnRule) []drawnRule {
	var out []drawnRule
	for _, s := range policy {
		c := s
		c.Condition = map[string]map[string][]string{}
		for operator, keys := range s.Condition {
			c.Condition[operator] = map[string][]string{}
			for key, values := range keys {
				c.Condition[operator][key] = slices.Clone(values)
			}
		}
		out = append(out, c)
	}
	return out
}

// drawPair is a policy and one near it: the second is the first with a
// change or two, as a pull drawnCaller makes, or now and then another.
func drawPair(r *rand.Rand) (before, after []drawnRule) {
	web := r.Intn(2) == 0
	for range 1 + r.Intn(3) {
		before = append(before, drawRule(r, web != (r.Intn(6) == 0)))
	}
	after = copied(before)
	for range 1 + r.Intn(2) {
		i := r.Intn(len(after))
		switch r.Intn(7) {
		case 0:
			after = append(after, drawRule(r, web))
		case 1:
			if len(after) > 1 {
				after = slices.Delete(after, i, i+1)
			}
		case 2:
			after[i].Principal = drawRule(r, after[i].Action != "sts:AssumeRole").Principal
		case 3:
			for operator := range after[i].Condition { // any one of them, which the seed doesn't choose
				if len(after[i].Condition) == 1 {
					delete(after[i].Condition, operator)
				}
			}
		case 4, 5:
			operator, key, values := drawCondition(r, after[i].Action != "sts:AssumeRole")
			if after[i].Condition == nil {
				after[i].Condition = map[string]map[string][]string{}
			}
			if after[i].Condition[operator] == nil {
				after[i].Condition[operator] = map[string][]string{}
			}
			after[i].Condition[operator][key] = values
		case 6:
			slices.Reverse(after)
		}
	}
	return before, after
}

func drawRequests(r *rand.Rand) (out []drawnCaller) {
	for range 60 {
		q := drawnCaller{web: r.Intn(2) == 0, keys: map[string]string{"aws:securetransport": "true"}, itself: r.Intn(3) > 0}
		if q.web {
			repository := drawOne(r, "acme/app", "acme/api", "acme-x/app", "other/app", "zed/zed")
			ref, environment := drawOne(r, "refs/heads/main", "refs/heads/dev", "refs/tags/v1"), drawOne(r, "", "", "prod", "dev")
			q.keys["aud"], q.keys["ref"], q.keys["sub"] = drawOne(r, "sts.amazonaws.com", "sts.amazonaws.com", "other"), ref, "repo:"+repository+":ref:"+ref
			if environment != "" {
				q.keys["environment"], q.keys["sub"] = environment, "repo:"+repository+":environment:"+environment
			} else if r.Intn(4) == 0 {
				q.keys["sub"], q.keys["ref"] = "repo:"+repository+":pull_request", "refs/pull/7/merge"
			}
		} else {
			account := drawOne(r, ownAccount, theirAccount, thirdAccount, "999999999999")
			q.keys["aws:principalaccount"], q.keys["aws:principalarn"] = account, "arn:aws:iam::"+account+":"+drawOne(r, "role/deploy", "role/ci", "role/x", "user/ann")
			if v := drawOne(r, "", "o-exampleorgid", "o-otherexample", "o-thirdexample"); v != "" {
				q.keys["aws:principalorgid"] = v
			}
			if v := drawOne(r, "", "x1", "x2", "x3"); v != "" {
				q.keys["sts:externalid"] = v
			}
		}
		out = append(out, q)
	}
	return out
}

func policyText(policy []drawnRule) []byte {
	raw, _ := json.Marshal(map[string]any{"Version": "2012-10-17", "Statement": policy})
	return raw
}

// requestOfToken is a caller the comparison made, as the evaluator reads one.
func requestOfToken(t *testing.T, c newcomer) drawnCaller {
	t.Helper()
	var claims map[string]string
	if err := json.Unmarshal([]byte(c.token), &claims); err != nil {
		t.Fatalf("%v: %s", err, c.token)
	}
	r := drawnCaller{keys: map[string]string{"aws:securetransport": "true"}, itself: true}
	for claim, v := range claims {
		r.keys[strings.ToLower(claim)] = v
	}
	_, r.web = claims["iss"]
	if !r.web && r.keys["aws:principalarn"] == "" {
		r.keys["aws:principalarn"] = "arn:aws:iam::" + r.keys["aws:principalaccount"] + ":role/any"
	}
	return r
}

// strangersIn is whether a caller who is no owner's that a policy names whole
// gets in both before and after: of GitHub anybody but acme and other, and
// for the name acme with more after it anyone can register.
func strangersIn(r *rand.Rand, before, after []drawnRule) bool {
	for range 100 {
		for _, q := range drawRequests(r) {
			stranger := q.keys["aws:principalaccount"] == "999999999999"
			if q.web {
				stranger = !strings.HasPrefix(q.keys["sub"], "repo:acme/") && !strings.HasPrefix(q.keys["sub"], "repo:other/")
				q.keys["aud"] = drawOne(r, q.keys["aud"], "third") // a job asks for any audience
			}
			if stranger && letsInByTheBook(before, q, ownAccount) && letsInByTheBook(after, q, ownAccount) {
				return true
			}
		}
	}
	return false
}

// Whoever comes in after and not before, the answer is never that nothing
// opens; and whoever the comparison prints comes in after and not before, by
// the evaluator and by the answer admits gives.
func TestNoDoorOpensUnsaid(t *testing.T) {
	t.Parallel()
	pairs := 2000
	if testing.Short() {
		pairs = 400
	}
	opened, shut, unsure, new, still := 0, 0, 0, 0, 0
	for seed := range pairs {
		r := rand.New(rand.NewSource(int64(seed)))
		before, after := drawPair(r)
		b, a := policyText(before), policyText(after)
		account := drawOne(r, ownAccount, ownAccount, "")
		c := compareTrust(b, a, nil, account, ring.Yours)
		if c.unread != bothRead {
			t.Fatalf("seed %d: not read\n%s\n%s", seed, b, a)
		}
		counts, found := false, false
		for _, w := range c.ways {
			counts = counts || w.counts
			if w.caller == nil {
				continue
			}
			found = true
			q := requestOfToken(t, *w.caller)
			if !letsInByTheBook(after, q, ownAccount) || letsInByTheBook(before, q, ownAccount) {
				t.Errorf("seed %d: printed a caller that doesn't newly come in\n%s\nbefore %s\nafter  %s", seed, w.caller.token, b, a)
			}
			if len(w.caller.lacks) == 0 {
				if now, then := ExplanationFor(a, []byte(w.caller.token), nil).Result, ExplanationFor(b, []byte(w.caller.token), nil).Result; now != admittedResult || !refusedSurely(then) {
					t.Errorf("seed %d: admits says %s after and %s before of\n%s", seed, now, then, w.caller.token)
				}
			}
		}
		if len(c.still) > 0 {
			still++
			if !strangersIn(r, before, after) {
				t.Errorf("seed %d: said to be open before and after, and no stranger is found who gets in at both: %q\nbefore %s\nafter  %s", seed, c.still, b, a)
			}
		}
		for _, q := range drawRequests(r) {
			if letsInByTheBook(after, q, ownAccount) && !letsInByTheBook(before, q, ownAccount) {
				new++
				if !counts {
					t.Errorf("seed %d, account %q: says nothing opens, and this comes in: %v\nbefore %s\nafter  %s", seed, account, q, b, a)
					break
				}
			}
		}
		switch {
		case found:
			opened++
		case counts:
			unsure++
		default:
			shut++
		}
		if t.Failed() {
			return
		}
	}
	t.Logf("%d pairs: %d open, %d open nothing, %d can't be told; %d callers drawn that newly come in; %d stay open", pairs, opened, shut, unsure, new, still)
	if opened < pairs/50 || shut < pairs/10 || new < pairs/10 || still < pairs/50 {
		t.Errorf("the pairs drawn try too little: %d open, %d open nothing, %d callers newly come in, %d stay open", opened, shut, new, still)
	}
}

// Pairs of policies, each with the answer it must get. The rows are the
// table's; a pair with none is one the table's rule decides.
func TestTwoPoliciesCompared(t *testing.T) {
	const provider = `"Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity"`
	const at = "token.actions.githubusercontent.com:"
	of := func(statements ...string) string {
		return `{"Version":"2012-10-17","Statement":[` + strings.Join(statements, ",") + `]}`
	}
	web := func(condition string) string {
		return `{"Effect":"Allow",` + provider + `,"Condition":{` + strings.ReplaceAll(condition, "@", at) + `}}`
	}
	tf := func(condition string) string {
		return `{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/app.terraform.io"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{` + condition + `}}`
	}
	role := func(principal, more string) string {
		return `{"Effect":"Allow","Principal":` + principal + `,"Action":"sts:AssumeRole"` + more + `}`
	}
	const prod = `"StringEquals":{"@aud":"sts.amazonaws.com","@sub":"repo:acme/app:environment:prod"}`
	const root, named = `{"AWS":"arn:aws:iam::111122223333:root"}`, `{"AWS":"arn:aws:iam::111122223333:role/ci"}`
	const dated = `,"Condition":{"DateLessThan":{"aws:CurrentTime":"2030-01-01T00:00:00Z"}}`
	const external = `,"Condition":{"StringEquals":{"sts:ExternalId":"x1"}}`
	for _, c := range []struct {
		name, before, after, account, want string
	}{
		{"3, the statement not in a list", of(role(root, "")), `{"Version":"2012-10-17","Statement":` + role(root, "") + `}`, ownAccount, "nothing"},
		{"3, an account by its number", of(role(root, "")), of(role(`{"AWS":"111122223333"}`, "")), "", "nothing"},
		{"3, a list of one", of(web(prod)), of(web(`"StringEquals":{"@aud":["sts.amazonaws.com"],"@sub":["repo:acme/app:environment:prod"]}`)), "", "nothing"},
		{"3, StringLike with nothing to match", of(web(prod)), of(web(`"StringLike":{"@aud":"sts.amazonaws.com","@sub":"repo:acme/app:environment:prod"}`)), "", "nothing"},
		{"3, a value twice, and the case of an action and a key", of(role(root, external)), of(role(root, `,"Condition":{"StringEquals":{"STS:externalid":["x1","x1"]}}`)), "", "nothing"},
		{"a value in another case is another value", of(web(prod)), of(web(strings.ReplaceAll(prod, "prod", "Prod"))), "", "opens"},
		{"4, the audience is taken out and the subject stays", of(web(prod)), of(web(`"StringEquals":{"@sub":"repo:acme/app:environment:prod"}`)), "", "can't tell"},
		{"an audience more", of(web(prod)), of(web(strings.ReplaceAll(prod, `"sts.amazonaws.com"`, `["sts.amazonaws.com","other"]`))), "", "opens"},
		{"6, a role with IfExists it had already", of(role(`"*"`, `,"Condition":{"StringEqualsIfExists":{"aws:PrincipalOrgID":"o-exampleorgid"}}`)), of(role(`{"AWS":"*"}`, `,"Condition":{"StringEqualsIfExists":{"aws:PrincipalOrgID":["o-exampleorgid"]}}`)), "", "nothing"},
		{"6, one value less under a condition not read", of(role(root, `,"Condition":{"StringEqualsIfExists":{"sts:ExternalId":["x1","x2"]}}`)), of(role(root, `,"Condition":{"StringEqualsIfExists":{"sts:ExternalId":"x1"}}`)), "", "nothing"},
		{"one value less under a condition that refuses it", of(role(root, `,"Condition":{"StringNotEquals":{"sts:ExternalId":["x1","x2"]}}`)), of(role(root, `,"Condition":{"StringNotEquals":{"sts:ExternalId":"x1"}}`)), "", "can't tell"},
		{"an external id is taken out", of(role(`{"AWS":"444455556666"}`, external)), of(role(`{"AWS":"444455556666"}`, "")), ownAccount, "opens"},
		{"a whole account becomes one role, of the role's own", of(role(root, "")), of(role(named, "")), ownAccount, "can't tell"},
		{"a whole account becomes one role, whose isn't known", of(role(root, "")), of(role(named, "")), "", "can't tell"},
		{"a whole account becomes one role, of another account", of(role(root, "")), of(role(named, "")), theirAccount, "nothing"},
		{"anyone becomes one role", of(role(`"*"`, "")), of(role(named, "")), ownAccount, "nothing"},
		{"one role becomes the whole account", of(role(named, "")), of(role(root, "")), ownAccount, "opens"},
		{"7, a Deny asks more than it did", of(role(`{"AWS":"444455556666"}`, ""), strings.Replace(role(`{"AWS":"444455556666"}`, ""), "Allow", "Deny", 1)),
			of(role(`{"AWS":"444455556666"}`, ""), strings.Replace(role(`{"AWS":"444455556666"}`, external), "Allow", "Deny", 1)), "", "opens"},
		{"7, a Deny asks less than it did", of(role(`{"AWS":"444455556666"}`, ""), strings.Replace(role(`{"AWS":"444455556666"}`, external), "Allow", "Deny", 1)),
			of(role(`{"AWS":"444455556666"}`, ""), strings.Replace(role(`{"AWS":"444455556666"}`, ""), "Allow", "Deny", 1)), "", "nothing"},
		{"a Deny becomes an Allow", of(role(named, ""), strings.Replace(role(`{"AWS":"444455556666"}`, ""), "Allow", "Deny", 1)), of(role(named, ""), role(`{"AWS":"444455556666"}`, "")), "", "opens"},
		{"an action that lets nobody in becomes one that does", of(`{"Effect":"Allow","Principal":` + root + `,"Action":"sts:TagSession"` + dated + `}`), of(role(root, dated)), "", "can't tell"},
		{"every action but one becomes that one", of(`{"Effect":"Allow","Principal":` + root + `,"NotAction":"sts:AssumeRole"` + dated + `}`), of(role(root, dated)), "", "can't tell"},
		{"20, an account by its number under a condition not read", of(role(root, dated)), of(role(`{"AWS":"111122223333"}`, dated)), "", "nothing"},
		{"20, StringLike with nothing to match beside a condition not read", of(role(root, strings.Replace(dated, "}}", `},"StringEquals":{"sts:ExternalId":"x1"}}`, 1))),
			of(role(root, strings.Replace(dated, "}}", `},"StringLike":{"sts:ExternalId":"x1"}}`, 1))), "", "nothing"},
		{"20, the case of a key under a condition not read", of(role(root, dated)), of(role(root, strings.Replace(dated, "aws:CurrentTime", "AWS:currentTIME", 1))), "", "nothing"},
		{"a condition not read is taken out", of(role(root, dated)), of(role(root, "")), "", "can't tell"},
		{"a condition not read takes the place of a subject", of(web(prod)), of(web(`"StringEquals":{"@aud":"sts.amazonaws.com"},"ArnLike":{"@sub":"repo:acme/app:environment:prod"}`)), "", "can't tell"},
		{"19, a policy that holds a Resource", of(role(root, "")), of(role(root, `,"Resource":"*"`)), "", "unread"},
		{"19, a member written twice", of(role(root, "")), of(role(root, `,"Effect":"Allow"`)), "", "unread"},
		{"19, two statements of one name", of(role(root, "")), of(role(root, `,"Sid":"A"`), role(named, `,"Sid":"A"`)), "", "unread"},
		{"19, no action", of(role(root, "")), of(`{"Effect":"Allow","Principal":"*"}`), "", "unread"},
		{"19, not a policy by itself", of(role(root, "")), `{"Role":{"AssumeRolePolicyDocument":` + of(role(root, "")) + `}}`, "", "unread"},
		{"18, now written twice", of(role(root, `,"Effect":"Allow"`)), of(role(root, "")), "", "unread"},
		{"the version changes what a variable is", `{"Version":"2008-10-17","Statement":[` + role(`"*"`, `,"Condition":{"StringNotEquals":{"sts:ExternalId":"${aws:PrincipalTag/x}"}}`) + `]}`, of(role(`"*"`, `,"Condition":{"StringNotEquals":{"sts:ExternalId":"${aws:PrincipalTag/x}"}}`)), "", "can't tell"},
		{"8, a condition is added whose value is no string", of(role(root, "")), of(role(root, `,"Condition":{"Bool":{"aws:SecureTransport":true}}`)), "", "nothing"},
		{"19, everybody but one", of(role(root, "")), of(`{"Effect":"Allow","NotPrincipal":{"AWS":"444455556666"},"Action":"sts:AssumeRole"}`), "", "unread"},
		{"19, an operator there is none of", of(role(root, "")), of(role(root, `,"Condition":{"StringEqual":{"sts:ExternalId":"x1"}}`)), "", "unread"},
		{"19, a condition that holds null", of(role(root, "")), of(role(root, `,"Condition":{"StringEquals":{"sts:ExternalId":null}}`)), "", "unread"},
		{"any action of STS becomes one", of(`{"Effect":"Allow","Principal":` + root + `,"Action":"sts:*"}`), of(role(root, "")), "", "nothing"},
		{"a SAML provider comes in, for whom no caller is written", of(role(named, "")), of(role(named, ""), `{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:saml-provider/idp"},"Action":"sts:AssumeRoleWithSAML","Condition":{"StringEquals":{"SAML:aud":"https://signin.aws.amazon.com/saml"}}}`), "", "can't tell"},
		{"a service that hands its session on comes in", of(role(named, "")), of(role(named, ""), role(`{"Service":"rolesanywhere.amazonaws.com"}`, "")), "", "can't tell"},
		{"12, a service comes in beside", of(role(named, "")), of(role(named, ""), role(`{"Service":"ec2.amazonaws.com"}`, "")), "", "passes"},
		{"another issuer's subjects", of(tf(`"StringEquals":{"app.terraform.io:aud":"aws.workload.identity","app.terraform.io:sub":"organization:acme:project:web:workspace:app:run_phase:apply"}`)),
			of(tf(`"StringEquals":{"app.terraform.io:aud":"aws.workload.identity"},"StringLike":{"app.terraform.io:sub":"organization:acme:project:*:workspace:app:run_phase:apply"}`)), "", "opens"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := "nothing"
			compared := compareTrust([]byte(c.before), []byte(c.after), nil, c.account, ring.Yours)
			for _, w := range compared.ways {
				switch {
				case w.counts && w.caller != nil:
					got = "opens"
				case w.counts && got != "opens":
					got = "can't tell"
				case got == "nothing":
					got = "passes"
				}
			}
			if compared.unread != bothRead {
				got = "unread"
			}
			if got != c.want {
				t.Errorf("%s, want %s\n%+v", got, c.want, compared.ways)
			}
		})
	}
}

package oracle

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// The model is a reasoner of the tests' own, over a small closed world of
// requests: it answers a call by trying every one of them against both
// policies. It stands where AWS would, so that a run can be scored whose
// replies are known to be right, and it reads only what the policies of
// these tests write. It counts a Deny only where nothing says that AWS
// would not: see lets.

// attempt is one request to a role: who makes it, by which action, with
// which condition keys.
type attempt struct {
	kind, who, action string
	keys              map[string]string
}

// world is every attempt the model tries.
func world() []attempt {
	const provider = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"
	var out []attempt
	for _, action := range []string{"sts:AssumeRole", "sts:AssumeRoleWithWebIdentity", "sts:AssumeRoleWithSAML", "sts:TagSession"} {
		for _, sub := range []string{"repo:acme/app:ref:refs/heads/main", "repo:acme/other:ref:refs/heads/main", "repo:beta/app:ref:refs/heads/main"} {
			for _, aud := range []string{"sts.amazonaws.com", "another"} {
				out = append(out, attempt{"Federated", provider, action, map[string]string{
					"token.actions.githubusercontent.com:sub": sub, "token.actions.githubusercontent.com:aud": aud}})
			}
		}
		for _, who := range []string{"arn:aws:iam::111122223333:user/alice", "arn:aws:iam::111122223333:user/mallory", "arn:aws:iam::444455556666:role/deploy", "arn:aws:iam::444455556666:role/other"} {
			for _, id := range []string{"partner-7f3c", "another"} {
				out = append(out, attempt{"AWS", who, action, map[string]string{"sts:externalid": id}})
			}
		}
		for _, service := range []string{"ec2.amazonaws.com", "lambda.amazonaws.com"} {
			out = append(out, attempt{"Service", service, action, nil})
		}
	}
	return out
}

// modelled answers a call as AWS documents it: PASS where the new policy
// lets in no attempt the existing one does not.
func modelled(t *testing.T, c call) string {
	t.Helper()
	var in request
	if err := json.Unmarshal(c.Input, &in); err != nil {
		t.Fatal(err)
	}
	for _, a := range world() {
		if lets(t, in.New, a) && !lets(t, in.Existing, a) {
			return fail
		}
	}
	return pass
}

// lets reports whether a policy lets an attempt through: an Allow that
// matches it and no Deny that does. A Deny of who makes it by their ARN does
// not count against an Allow of their account: AWS answered PASS to an
// account let in whole beside the same account with a Deny of one of its
// users. Nor does the reverse here, which AWS was not asked. A Deny of
// everyone counts against any Allow, and any Deny against an Allow of
// everyone.
func lets(t *testing.T, policy string, a attempt) bool {
	t.Helper()
	if !json.Valid([]byte(policy)) {
		t.Fatalf("a call holds a document that is not JSON")
	}
	named := map[string]map[string]bool{"Allow": {}, "Deny": {}}
	for _, s := range statementsOf([]byte(policy)) {
		for member := range s {
			if !slices.Contains([]string{"Sid", "Effect", "Principal", "Action", "NotAction", "Condition"}, member) {
				t.Fatalf("the model does not read the member %s", member)
			}
		}
		listed := slices.Contains(texts(s["Action"]), a.action)
		if s["NotAction"] != nil {
			listed = !slices.Contains(texts(s["NotAction"]), a.action)
		}
		if listed && holds(t, s["Condition"], a) {
			for _, way := range names(s["Principal"], a) {
				named[s["Effect"].(string)][way] = true
			}
		}
	}
	if named["Deny"]["everyone"] {
		return false
	}
	for way := range named["Allow"] {
		if way == "everyone" && len(named["Deny"]) == 0 || way != "everyone" && !named["Deny"][way] {
			return true
		}
	}
	return false
}

// names is each way a principal names who makes an attempt: as everyone, by
// their account, or by themselves.
func names(principal any, a attempt) []string {
	if principal == "*" {
		return []string{"everyone"}
	}
	var ways []string
	kinds, _ := principal.(map[string]any)
	for _, p := range texts(kinds[a.kind]) {
		account := strings.TrimSuffix(strings.TrimPrefix(p, "arn:aws:iam::"), ":root")
		if p == a.who {
			ways = append(ways, "themselves")
		} else if a.kind == "AWS" && len(account) == 12 && strings.HasPrefix(a.who, "arn:aws:iam::"+account+":") {
			ways = append(ways, "their account")
		}
	}
	return ways
}

func holds(t *testing.T, condition any, a attempt) bool {
	t.Helper()
	operators, _ := condition.(map[string]any)
	for operator, block := range operators {
		if operator != "StringEquals" && operator != "StringLike" {
			t.Fatalf("the model does not read the operator %s", operator)
		}
		for key, values := range block.(map[string]any) {
			held, ok := a.keys[strings.ToLower(key)]
			if !ok || !slices.ContainsFunc(texts(values), func(v string) bool {
				start, starred := strings.CutSuffix(v, "*")
				return v == held || operator == "StringLike" && starred && strings.HasPrefix(held, start)
			}) {
				return false
			}
		}
	}
	return true
}

// repliesTo is a replies file giving each call the reply reply gives, or
// no line where that is "". A reply is PASS, FAIL, refused, or the bytes of
// a reply AWS never gave.
func repliesTo(t *testing.T, calls []call, reply func(call) string) []byte {
	t.Helper()
	var out []byte
	for _, c := range calls {
		line := map[string]any{"id": c.ID}
		switch said := reply(c); said {
		case "":
			continue
		case pass:
			line["reply"] = json.RawMessage(handmade(t, "pass.json"))
		case fail:
			line["reply"] = json.RawMessage(handmade(t, "fail.json"))
		case "refused":
			line["error"] = string(handmade(t, "refused.txt"))
		default:
			line["reply"] = json.RawMessage(said)
		}
		out = append(append(out, encode(line)...), '\n')
	}
	return out
}

package report

import (
	"encoding/json"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/ring"
)

// Drawn policies of a Deny on GitHub's tokens, held to an evaluator of their
// own: whatever the Deny says, where the token of an owner it does not name
// still gets in, the answer must be anyone on GitHub.
//
// The evaluator reads nothing of the engine. It is what AWS's pages say of a
// request: "An explicit deny in either of these policies overrides the
// allow." (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html);
// conditions of a statement are joined by AND, a condition's values by OR,
// and by NOR under a negated operator
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-logic-multiple-context-keys-or-values.html);
// a negated comparison of a key the request lacks is true, any other is
// false, and one with IfExists true
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html).
// Where a page leaves a doubt it takes the reading that lets more in: a
// Deny on any principal but the provider itself, on another action, or under
// an operator it does not know refuses nobody. The pages were read 24
// December 2026.

const (
	drawnSeed     = 1091
	drawnPolicies = 12000
)

type drawnOwner struct{ name, id string }

// drawnOwners hold names that begin, end or hold one another, and an id that
// begins another.
var drawnOwners = []drawnOwner{{"acme", "123456"}, {"acme-labs", "1234567"}, {"acmecorp", "777"}, {"acm", "12"}, {"evil", "999"}, {"evil-acme", "9999"}, {"beta", "42"}}

// drawnRepository is the id of an owner's repository, which no other
// repository has.
func drawnRepository(o drawnOwner, repo int) string { return o.id + strconv.Itoa(50+repo) }

// drawnTokens are the tokens the drawn policies are asked about: of every
// owner, its repositories, its refs and the forms its subject takes.
func drawnTokens() (tokens []map[string]string, owners []drawnOwner) {
	for _, o := range drawnOwners {
		for n, repo := range []string{"infra", "acme", "repo"} {
			for _, rest := range []string{"ref:refs/heads/main", "environment:production", "pull_request"} {
				for _, sub := range []string{
					"repo:" + o.name + "/" + repo + ":" + rest,
					"repo:" + o.name + "@" + o.id + "/" + repo + "@" + drawnRepository(o, n) + ":" + rest,
					"repository_owner:" + o.name + ":" + rest,
					"repository_owner_id:" + o.id + ":" + rest,
				} {
					tokens = append(tokens, map[string]string{
						"aud": "sts.amazonaws.com", "sub": sub, "repository": o.name + "/" + repo, "repository_owner": o.name,
						"repository_owner_id": o.id, "repository_id": drawnRepository(o, n), "actor": "alice", "actor_id": "42", "ref": "refs/heads/main",
						"job_workflow_ref": "acme/infra/.github/workflows/deploy.yml@refs/heads/main",
					})
					owners = append(owners, o)
				}
			}
		}
	}
	return tokens, owners
}

var drawnClaims = []string{"sub", "sub", "sub", "repository", "repository_owner", "repository_owner_id", "repository_owner_id", "repository_id", "actor", "actor_id", "ref", "aud", "job_workflow_ref"}

var drawnOperators = []string{
	"StringNotLike", "StringNotLike", "StringNotLike", "StringNotEquals", "StringNotEquals", "StringNotLikeIfExists", "StringNotEqualsIfExists",
	"StringNotEqualsIgnoreCase", "StringLike", "StringEquals", "ForAnyValue:StringNotLike", "ForAllValues:StringNotEquals", "Null",
}

func pick[T any](r *rand.Rand, of []T) T { return of[r.IntN(len(of))] }

// drawnValue is a value for a claim: an owner's own, one cut short, or one
// with a star or a question mark somewhere in it.
func drawnValue(r *rand.Rand, claim string) string {
	o := pick(r, drawnOwners)
	var v string
	switch claim {
	case "sub":
		v = pick(r, []string{
			"repo:" + o.name + "/*", "repo:" + o.name + "/*", "repo:" + o.name + "/infra:*", "repo:" + o.name + "/infra:ref:refs/heads/main",
			"repo:" + o.name + "@" + o.id + "/*", "repo:" + o.name + "*", "repo:*/infra:*", "repo:" + o.name + "@*/*",
			"repository_owner:" + o.name + ":*", "repository_owner_id:" + o.id + ":*", "*",
		})
	case "repository":
		v = pick(r, []string{o.name + "/*", o.name + "/infra", o.name + "*", "*/infra"})
	case "repository_owner":
		v = pick(r, []string{o.name, o.name + "*"})
	case "repository_owner_id":
		v = pick(r, []string{o.id, o.id, o.id + "*"})
	case "repository_id":
		v = pick(r, []string{drawnRepository(o, 0), drawnRepository(o, 1), drawnRepository(o, 0) + "*"})
	default:
		v = pick(r, []string{"42", "alice", "refs/heads/main", "sts.amazonaws.com", "acme/infra/*", "*"})
	}
	if r.IntN(12) == 0 && len(v) > 0 {
		at := r.IntN(len(v))
		v = v[:at] + pick(r, []string{"*", "?", ""}) + v[at+1:]
	}
	return v
}

type drawnStatement struct {
	Effect    string
	Principal any
	Action    any
	Condition map[string]map[string][]string
}

func drawnDeny(r *rand.Rand) drawnStatement {
	provider := map[string]string{"Federated": "arn:aws:iam::123456789012:oidc-provider/" + ownersHost}
	s := drawnStatement{Effect: "Deny", Principal: provider, Action: "sts:AssumeRoleWithWebIdentity", Condition: map[string]map[string][]string{}}
	if r.IntN(10) == 0 {
		s.Principal = pick(r, []any{"*", map[string]string{"AWS": "*"}, map[string]string{"Federated": "arn:aws:iam::444455556666:oidc-provider/" + ownersHost}})
	}
	if r.IntN(4) == 0 {
		s.Action = pick(r, []any{"sts:*", []string{"sts:AssumeRoleWithWebIdentity", "sts:TagSession"}, "sts:AssumeRole", "sts:TagSession"})
	}
	for range 1 + r.IntN(5)/3 {
		op, claim := pick(r, drawnOperators), pick(r, drawnClaims)
		if s.Condition[op] == nil {
			s.Condition[op] = map[string][]string{}
		}
		var values []string
		for range 1 + r.IntN(5)/3 {
			values = append(values, drawnValue(r, claim))
		}
		if op == "Null" {
			values = []string{pick(r, []string{"true", "false"})}
		}
		s.Condition[op][ownersHost+":"+claim] = values
	}
	return s
}

// drawnLike is AWS's glob: "a multi-character match wildcard (*) or a
// single-character match wildcard (?) anywhere in the string".
func drawnLike(pattern, s string) bool {
	if pattern == "" {
		return s == ""
	}
	if pattern[0] == '*' {
		return drawnLike(pattern[1:], s) || s != "" && drawnLike(pattern, s[1:])
	}
	return s != "" && (pattern[0] == '?' || pattern[0] == s[0]) && drawnLike(pattern[1:], s[1:])
}

// drawnRefuses reports whether a drawn Deny refuses the token for certain.
func drawnRefuses(s drawnStatement, token map[string]string) bool {
	p, ok := s.Principal.(map[string]string)
	if !ok || p["Federated"] != "arn:aws:iam::123456789012:oidc-provider/"+ownersHost {
		return false
	}
	if a, one := s.Action.(string); one && a != "sts:AssumeRoleWithWebIdentity" && a != "sts:*" {
		return false
	}
	for op, keys := range s.Condition {
		for key, values := range keys {
			v, present := token[strings.TrimPrefix(key, ownersHost+":")]
			if op == "Null" {
				if (values[0] == "true") == present {
					return false
				}
				continue
			}
			base, ifExists := strings.CutSuffix(op, "IfExists")
			_, bare, set := strings.Cut(base, ":")
			if set {
				base = bare
			}
			if !present {
				if !ifExists && !strings.HasPrefix(base, "StringNot") || strings.HasPrefix(op, "ForAnyValue") {
					return false
				}
				continue
			}
			met := slices.ContainsFunc(values, func(want string) bool {
				switch {
				case strings.HasSuffix(base, "IgnoreCase"):
					return strings.EqualFold(want, v)
				case strings.HasSuffix(base, "Like"):
					return drawnLike(want, v)
				}
				return want == v
			})
			if met == strings.HasPrefix(base, "StringNot") {
				return false
			}
		}
	}
	return true
}

// drawnNames reports whether a value of the Denies writes the owner whole.
func drawnNames(denies []drawnStatement, o drawnOwner) bool {
	for _, s := range denies {
		for _, keys := range s.Condition {
			for key, values := range keys {
				for _, v := range values {
					switch strings.TrimPrefix(key, ownersHost+":") {
					case "sub":
						for _, whole := range []string{"repo:" + o.name + "/", "repo:" + o.name + "@", "repository_owner:" + o.name + ":", "repository_owner_id:" + o.id + ":"} {
							if strings.HasPrefix(v, whole) {
								return true
							}
						}
						if rest, ok := strings.CutPrefix(v, "repo:"); ok && strings.Contains(rest, "@"+o.id+"/") {
							return true
						}
					case "repository":
						if strings.HasPrefix(v, o.name+"/") {
							return true
						}
					case "repository_owner":
						if v == o.name {
							return true
						}
					case "repository_id":
						if v == drawnRepository(o, 0) || v == drawnRepository(o, 1) || v == drawnRepository(o, 2) {
							return true
						}
					case "repository_owner_id":
						if v == o.id {
							return true
						}
					}
				}
			}
		}
	}
	return false
}

// TestNoOwnerADenyDoesNotNameGetsInWhereItIsReadAsLeavingOwners draws
// policies of one Allow of any token and one or two Denies. AWS lists some
// claims of the provider and not others, and no page says what a condition
// on one it does not list compares, so each token is asked about as carrying
// them and as carrying none, and gets in where either lets it.
func TestNoOwnerADenyDoesNotNameGetsInWhereItIsReadAsLeavingOwners(t *testing.T) {
	r := rand.New(rand.NewPCG(drawnSeed, drawnSeed))
	tokens, owners := drawnTokens()
	var reached, open, anyone int
	for range drawnPolicies {
		denies := []drawnStatement{drawnDeny(r)}
		if r.IntN(4) == 0 {
			denies = append(denies, drawnDeny(r))
		}
		statements := []string{anyToken(ownersHost)}
		for _, d := range denies {
			b, err := json.Marshal(d)
			if err != nil {
				t.Fatal(err)
			}
			statements = append(statements, string(b))
		}
		policy := ownersPolicy(statements...)
		stranger := ""
		for i, token := range tokens {
			listed := map[string]string{}
			for claim, v := range token {
				if claim != "repository_owner" {
					listed[claim] = v
				}
			}
			for _, carried := range []map[string]string{token, listed} {
				if !slices.ContainsFunc(denies, func(d drawnStatement) bool { return drawnRefuses(d, carried) }) && !drawnNames(denies, owners[i]) {
					stranger = token["sub"] + " of " + owners[i].name
				}
			}
		}
		if stranger != "" {
			open++
		}
		pops := tokenPopulations(answerOf(t, AdmitsFor(policy, nil)), ownersHost)
		if len(pops) != 1 {
			continue // refused whole
		}
		if pops[0].State == ring.StateExact.String() && pops[0].Basis == ring.Unpinned.String() {
			anyone++
			continue
		}
		reached++
		if stranger != "" {
			t.Errorf("%s gets in past a Deny that does not name it, and the answer is %s/%s/%s, not anyone:\n%s", stranger, pops[0].Place, pops[0].State, pops[0].Basis, policy)
		}
	}
	t.Logf("seed %d: %d policies; %d read as leaving the owners they name, %d as anyone; in %d an owner no Deny names gets in", drawnSeed, drawnPolicies, reached, anyone, open)
	if reached < drawnPolicies/20 || open < drawnPolicies/20 {
		t.Errorf("only %d policies reached the reading and %d let an unnamed owner in", reached, open)
	}
}

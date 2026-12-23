//go:build !tinygo

package report

import (
	"encoding/json"
	"flag"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
)

// The closed world the placing of an AWS trust policy is checked on, run
// by run: callers of sts:AssumeRole, sts:AssumeRoleWithWebIdentity and
// sts:AssumeRoleWithSAML, each with the request context AWS gives it, an
// evaluator of AWS's policy logic written apart from the engine, and the
// owners a reader declares. Its facts, and the pages they rest on:
//
// AWS's evaluation logic page
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html):
// an explicit Deny in any policy overrides any Allow. Its condition
// operators page
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html):
// string operators compare with case, StringEqualsIgnoreCase without; in
// StringLike and ArnLike "*" is any run of characters and "?" one; ArnLike
// and ArnEquals check each of the ARN's six colon-delimited parts on its
// own; "If the key that you specify in a policy condition is not present in
// the request context, the values do not match", and a negated operator
// then holds; ...IfExists holds where the key is absent and otherwise reads
// as the operator; Null "true" holds where the key is absent, "false" where
// it is present. Several values of one key are any of them, and a negated
// operator holds where none matches; several keys, or operators, are all
// of them. Its multivalued keys page
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-single-vs-multi-valued-context-keys.html):
// ForAnyValue holds where some value of the request holds, and not where
// the key is absent or empty; ForAllValues holds where every value holds,
// and where the key is absent or empty. Key names compare without case.
//
// AWS's global condition keys page
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html):
// aws:PrincipalArn, aws:PrincipalAccount and aws:PrincipalTag/<key> of a
// signed request by an IAM principal; aws:PrincipalOrgID and the
// multivalued aws:PrincipalOrgPaths, "o-.../r-.../ou-.../", only where the
// principal's account is in an organisation; aws:SourceAccount where a
// service acts for a resource; sts:ExternalId only where the caller sends
// one. For web identity, the keys of an OIDC provider are its host and
// sub, aud; for GitHub's tokens also ref, environment, repository,
// repository_id and repository_owner_id, and not repository_owner. GitHub's
// sub is "repo:OWNER/REPO:ref:REF", ":environment:NAME" where the job uses
// one, ":pull_request" on a pull request, and in the immutable form
// "repo:OWNER@OWNER-ID/REPO@REPO-ID:...". Terraform Cloud's sub is
// "organization:ORG:project:PROJECT:workspace:WS:run_phase:PHASE".
//
// The Principal: an account's root ARN, or its 12-digit id, is every
// principal of that account; a role's ARN is that role; a service is that
// service; a provider's ARN is the tokens or assertions that come through
// it. Each ARN names its own partition, and a provider's its own account:
// the world's callers are of the partition aws, and its tokens come through
// the account's own providers, so another account's provider of GitHub's
// tokens, or the account's root in another partition, reaches none of
// them, nor does the provider's bare host, which names a provider of its
// own and not the account's. "*" itself reaches a service: AWS's example of
// aws:PrincipalIsAWSService, on the global condition keys page, spares
// service principals from a Deny on "*" by a condition alone. What no page
// read decides is read both ways: "*" and {"AWS": "*"} reach every IAM
// principal, and {"AWS": "*"} may or may not reach a service; either may or
// may not reach a token or an assertion; {"Federated": "*"} may reach any
// token or assertion; a NotPrincipal may reach anyone. Which keys a request by a service carries
// beyond aws:SourceAccount is not stated, so a service's run carries no
// other; neither is how a single-valued operator reads a multivalued key,
// so no statement of the world writes one.
//
// Placing, as the engine answers it, is read thus. A population covers a
// run where its place holds it: anyone, any run; the platform, any run of
// the grant's issuer; a named outsider or yours, a run of the grant's issuer
// whose account, organisation, owner (by name or id) or repository is one
// of the population's owners; the line of SAML sign-ins or the ring of
// people, an assertion of the grant's provider; the line of services, the
// grant's service, or any where the grant names none. A population said
// exact is right about who where, of the runs its statement admits that it
// covers, yours holds only runs of an owner declared, a named outsider some
// run of none declared (a ring is the outermost its members reach, so a
// named outsider may hold a declared owner's runs beside another's), and
// the ring of people none where no SAML provider is declared. Of yours, a
// run a Deny of the policy surely refuses is none of these: it gets in
// through no statement. A population the engine reads a Deny beside
// is of the callers that Deny spares, as one pinned by a condition
// of its own is of the callers it admits, so an account the statement lets
// in outside the Organization a Deny leaves is not in it, whatever owners
// it lists.

var (
	worldAWS    = flag.Bool("world.aws", false, "check every policy of the closed world of AWS callers, not the sample")
	worldAWSAll = flag.Bool("world.aws.all", false, "print every fault the closed world of AWS callers finds, not the first of each cause")
)

const (
	awAccount      = "111122223333"
	awOther        = "444455556666"
	awOrg          = "o-a1b2c3d4e5"
	awOrgPath      = awOrg + "/r-ab12/ou-ab12-11111111/"
	awGitHub       = "token.actions.githubusercontent.com"
	awTerraform    = "app.terraform.io"
	awGeneric      = "oidc.example.com"
	awSAMLProvider = "arn:aws:iam::" + awAccount + ":saml-provider/Corp"
	awAssume       = "sts:AssumeRole"
	awWeb          = "sts:AssumeRoleWithWebIdentity"
	awSAML         = "sts:AssumeRoleWithSAML"
)

// awProvider is the account's own provider of the host's tokens.
func awProvider(host string) string {
	return "arn:aws:iam::" + awAccount + ":oidc-provider/" + host
}

// awRun is one request to assume the role: who makes it, the action, and
// its request context, each key folded, each value a list.
type awRun struct {
	name   string
	kind   string // iam, service, saml, web
	action string
	issuer string // the engine's issuer the run's grants are filed under
	// The run's tenants.
	account, org, ownerName, ownerID, repository, repositoryID, service, arn string
	context                                                                  map[string][]string
}

// awDeclared reports whether the declaration names an owner of r.
func awDeclared(declaration string, r awRun) bool {
	switch declaration {
	case "aws:" + awAccount:
		return r.kind == "iam" && r.account == awAccount
	case "aws:" + awOrg:
		return r.kind == "iam" && r.org == awOrg
	case "github:acme", "github:@1", "github:acme@1":
		if r.issuer != "https://"+awGitHub {
			return false
		}
		name, id, _ := strings.Cut(strings.TrimPrefix(declaration, "github:"), "@")
		return (name == "" || r.ownerName == name) && (id == "" || r.ownerID == id)
	}
	return false
}

// awDeclarations are the declarations each policy is answered under.
var awDeclarations = []string{"", "aws:" + awAccount, "aws:" + awOrg, "github:acme", "github:@1", "github:acme@1"}

// awWorld is every run of the closed world.
func awWorld() []awRun {
	var out []awRun
	for _, acct := range []string{awAccount, awOther} {
		for _, p := range []string{"role/Deploy", "user/ci"} {
			for _, ext := range []string{"", "ext-1"} {
				arn := "arn:aws:iam::" + acct + ":" + p
				c := map[string][]string{"aws:principalarn": {arn}, "aws:principalaccount": {acct}}
				org := ""
				if acct == awAccount {
					org = awOrg
					c["aws:principalorgid"] = []string{awOrg}
					c["aws:principalorgpaths"] = []string{awOrgPath}
				}
				if p == "role/Deploy" {
					c["aws:principaltag/team"] = []string{"platform"}
				}
				if ext != "" {
					c["sts:externalid"] = []string{ext}
				}
				out = append(out, awRun{name: arn + " ext=" + ext, kind: "iam", action: awAssume, issuer: "aws:sts", account: acct, org: org, arn: arn, context: c})
			}
		}
	}
	for _, s := range []struct{ service, source string }{{"ec2.amazonaws.com", ""}, {"lambda.amazonaws.com", awAccount}, {"lambda.amazonaws.com", awOther}} {
		c := map[string][]string{}
		if s.source != "" {
			c["aws:sourceaccount"] = []string{s.source}
		}
		out = append(out, awRun{name: s.service + " for " + s.source, kind: "service", action: awAssume, issuer: "aws:service:" + s.service, service: s.service, context: c})
	}
	for _, sub := range []string{"alice", "bob"} {
		c := map[string][]string{"saml:aud": {"https://signin.aws.amazon.com/saml"}, "saml:sub": {sub}}
		out = append(out, awRun{name: "Corp sign-in " + sub, kind: "saml", action: awSAML, issuer: awSAMLProvider, arn: awSAMLProvider, context: c})
	}
	type repo struct{ owner, ownerID, name, id string }
	for _, r := range []repo{{"acme", "1", "app", "2"}, {"acme", "1", "web", "3"}, {"evil", "9", "app", "4"}} {
		for _, prefix := range []string{"repo:" + r.owner + "/" + r.name, "repo:" + r.owner + "@" + r.ownerID + "/" + r.name + "@" + r.id} {
			for _, e := range []struct{ ref, env, sub string }{
				{"refs/heads/main", "", ":ref:refs/heads/main"},
				{"refs/tags/v1", "", ":ref:refs/tags/v1"},
				{"refs/pull/1/merge", "", ":pull_request"},
				{"refs/heads/main", "prod", ":environment:prod"},
			} {
				k := func(n string) string { return awGitHub + ":" + n }
				c := map[string][]string{
					k("sub"): {prefix + e.sub}, k("aud"): {"sts.amazonaws.com"}, k("ref"): {e.ref},
					k("repository"): {r.owner + "/" + r.name}, k("repository_id"): {r.id}, k("repository_owner_id"): {r.ownerID},
				}
				if e.env != "" {
					c[k("environment")] = []string{e.env}
				}
				out = append(out, awRun{name: prefix + e.sub, kind: "web", action: awWeb, issuer: "https://" + awGitHub, arn: awProvider(awGitHub),
					ownerName: r.owner, ownerID: r.ownerID, repository: r.owner + "/" + r.name, repositoryID: r.id, context: c})
			}
		}
	}
	for _, org := range []string{"acme", "evil"} {
		for _, phase := range []string{"plan", "apply"} {
			sub := "organization:" + org + ":project:Default:workspace:prod:run_phase:" + phase
			c := map[string][]string{awTerraform + ":sub": {sub}, awTerraform + ":aud": {"aws.workload.identity"}}
			out = append(out, awRun{name: sub, kind: "web", action: awWeb, issuer: "https://" + awTerraform, arn: awProvider(awTerraform), ownerName: org, context: c})
		}
	}
	for _, sub := range []string{"user-1", "user-2"} {
		c := map[string][]string{awGeneric + ":sub": {sub}, awGeneric + ":aud": {"app"}}
		out = append(out, awRun{name: awGeneric + " " + sub, kind: "web", action: awWeb, issuer: "https://" + awGeneric, arn: awProvider(awGeneric), context: c})
	}
	return out
}

// awReach is how surely a statement's principal applies to a run.
type awReach int

const (
	awNever awReach = iota
	awMay
	awSure
)

// awStatement is a statement as the world's evaluator reads it.
type awStatement struct {
	effect                  string
	principal, notPrincipal json.RawMessage
	actions                 []string
	condition               map[string]map[string][]string
}

func awStrings(raw json.RawMessage) []string {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return []string{one}
	}
	var many []string
	if json.Unmarshal(raw, &many) != nil {
		panic(fmt.Sprintf("not a string or a list of strings: %s", raw))
	}
	return many
}

// awRead reads a policy as the world's evaluator does.
func awRead(raw string) []awStatement {
	var doc struct{ Statement []json.RawMessage }
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		panic(err)
	}
	var out []awStatement
	for _, s := range doc.Statement {
		var st struct {
			Effect                  string
			Principal, NotPrincipal json.RawMessage
			Action                  json.RawMessage
			Condition               map[string]map[string]json.RawMessage
		}
		if err := json.Unmarshal(s, &st); err != nil {
			panic(err)
		}
		w := awStatement{effect: st.Effect, principal: st.Principal, notPrincipal: st.NotPrincipal, actions: awStrings(st.Action), condition: map[string]map[string][]string{}}
		for op, keys := range st.Condition {
			w.condition[op] = map[string][]string{}
			for key, v := range keys {
				w.condition[op][key] = awStrings(v)
			}
		}
		out = append(out, w)
	}
	return out
}

// awFold is s with each ASCII capital as its small letter.
func awFold(s string) string {
	b := []byte(s)
	for k, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[k] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// awGlob reports whether v is matched by pattern, "*" any run of
// characters and "?" one.
func awGlob(pattern, v string) bool {
	p, s := []rune(pattern), []rune(v)
	pi, si, star, mark := 0, 0, -1, 0
	for si < len(s) {
		switch {
		case pi < len(p) && (p[pi] == '?' || p[pi] == s[si]):
			pi, si = pi+1, si+1
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, si
			pi++
		case star >= 0:
			pi, mark = star+1, mark+1
			si = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// awArnLike matches an ARN part by part, each of its six parts a glob.
func awArnLike(pattern, v string) bool {
	p, s := strings.SplitN(pattern, ":", 6), strings.SplitN(v, ":", 6)
	if len(p) != 6 || len(s) != 6 {
		return false
	}
	for k := range p {
		if !awGlob(p[k], s[k]) {
			return false
		}
	}
	return true
}

// awOperator is a condition operator split into its set qualifier, its
// operator, whether it is negated and whether it reads IfExists.
type awOperator struct {
	set      string // "", anyvalue, allvalues
	base     string
	negated  bool
	ifExists bool
}

func awParseOperator(op string) awOperator {
	o := awOperator{}
	f := awFold(op)
	if rest, ok := strings.CutPrefix(f, "foranyvalue:"); ok {
		o.set, f = "anyvalue", rest
	} else if rest, ok := strings.CutPrefix(f, "forallvalues:"); ok {
		o.set, f = "allvalues", rest
	}
	if rest, ok := strings.CutSuffix(f, "ifexists"); ok {
		o.ifExists, f = true, rest
	}
	switch f {
	case "stringnotequals", "stringnotlike", "arnnotequals", "arnnotlike", "stringnotequalsignorecase":
		o.negated = true
	case "stringequals", "stringlike", "arnequals", "arnlike", "stringequalsignorecase", "null":
	default:
		panic("the world's evaluator does not read the operator " + op)
	}
	o.base = f
	return o
}

// matchOne reports whether one value of the request matches one value of
// the policy, under the operator without its negation.
func (o awOperator) matchOne(want, v string) bool {
	switch o.base {
	case "stringequals", "stringnotequals":
		return want == v
	case "stringequalsignorecase", "stringnotequalsignorecase":
		return strings.EqualFold(want, v)
	case "stringlike", "stringnotlike":
		return awGlob(want, v)
	case "arnequals", "arnlike", "arnnotequals", "arnnotlike":
		return awArnLike(want, v)
	}
	panic(o.base)
}

// holds reports whether the operator holds of key's values in the context.
func (o awOperator) holds(want []string, values []string, present bool) bool {
	if o.base == "null" {
		return slices.Contains(want, "true") && !present || slices.Contains(want, "false") && present
	}
	if !present && o.ifExists {
		return true
	}
	one := func(v string) bool {
		m := slices.ContainsFunc(want, func(w string) bool { return o.matchOne(w, v) })
		return m != o.negated
	}
	switch o.set {
	case "anyvalue":
		return present && len(values) > 0 && slices.ContainsFunc(values, one)
	case "allvalues":
		return !present || len(values) == 0 || !slices.ContainsFunc(values, func(v string) bool { return !one(v) })
	}
	if !present {
		return o.negated
	}
	if len(values) != 1 {
		panic("a single-valued operator on a multivalued value")
	}
	return one(values[0])
}

// conditionHolds reports whether every condition of s holds of r.
func (s awStatement) conditionHolds(r awRun) bool {
	for op, keys := range s.condition {
		o := awParseOperator(op)
		for key, want := range keys {
			values, present := r.context[awFold(key)]
			if !o.holds(want, values, present) {
				return false
			}
		}
	}
	return true
}

// reach is how surely s's principal applies to r.
func (s awStatement) reach(r awRun) awReach {
	if s.notPrincipal != nil {
		return awMay
	}
	star := func() awReach {
		if r.kind == "iam" {
			return awSure
		}
		return awMay
	}
	var whole string
	if json.Unmarshal(s.principal, &whole) == nil {
		switch {
		case whole == "*" && r.kind == "service":
			return awSure
		case whole == "*":
			return star()
		}
		return awNever
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(s.principal, &members); err != nil {
		panic(err)
	}
	best := awNever
	for kind, raw := range members {
		for _, v := range awStrings(raw) {
			got := awNever
			switch {
			case kind == "AWS" && v == "*":
				got = star()
			case kind == "AWS" && r.kind == "iam" && (v == r.account || v == "arn:aws:iam::"+r.account+":root" || v == r.arn):
				got = awSure
			case kind == "Service" && r.kind == "service" && v == r.service:
				got = awSure
			case kind == "Federated" && v == "*" && (r.kind == "web" || r.kind == "saml"):
				got = awMay
			case kind == "Federated" && (r.kind == "web" || r.kind == "saml") && v == r.arn:
				got = awSure
			}
			best = max(best, got)
		}
	}
	return best
}

// admits is how surely s admits r: its principal reaches it, its action is
// r's and its conditions hold.
func (s awStatement) admits(r awRun) awReach {
	if !slices.ContainsFunc(s.actions, func(a string) bool { return awGlob(awFold(a), awFold(r.action)) }) || !s.conditionHolds(r) {
		return awNever
	}
	return s.reach(r)
}

// only is s as it applies to a grant read from w, one principal of it: s
// with that principal alone, or s whole for a grant read from no principal
// string.
func (s awStatement) only(w aws.Written) awStatement {
	switch {
	case w.Text == "":
	case w.Member == "":
		s.principal = json.RawMessage(awQ(w.Text))
	default:
		s.principal = json.RawMessage(`{` + awQ(w.Member) + `: ` + awQ(w.Text) + `}`)
	}
	return s
}

// awMayGetIn reports whether a policy may let r in: an Allow that may
// apply admits it, and no Deny that surely applies refuses it.
func awMayGetIn(policy []awStatement, r awRun) bool {
	in := false
	for _, s := range policy {
		switch a := s.admits(r); {
		case s.effect == "Deny" && a == awSure:
			return false
		case s.effect == "Allow" && a >= awMay:
			in = true
		}
	}
	return in
}

// awShape is a statement of the world's policies. unread marks one whose
// condition writes a key the engine does not read, a principal's tag, a
// request's tag, a source account or an organisation's paths, which must
// leave nothing it reaches beyond an owner said exact.
type awShape struct {
	name, effect, principal, action, condition string
	unread                                     bool
}

func (s awShape) statement() string {
	out := `{"Sid": "` + s.name + `", "Effect": "` + s.effect + `", ` + s.principal + `, "Action": ` + s.action
	if s.condition != "" {
		out += `, "Condition": {` + s.condition + `}`
	}
	return out + `}`
}

func awQ(s string) string { b, _ := json.Marshal(s); return string(b) }

func awList(vs ...string) string {
	if len(vs) == 1 {
		return awQ(vs[0])
	}
	b, _ := json.Marshal(vs)
	return string(b)
}

// awCond is one operator block of one key.
func awCond(op, key string, vs ...string) string {
	return awQ(op) + `: {` + awQ(key) + `: ` + awList(vs...) + `}`
}

func awAWS(vs ...string) string    { return `"Principal": {"AWS": ` + awList(vs...) + `}` }
func awFed(vs ...string) string    { return `"Principal": {"Federated": ` + awList(vs...) + `}` }
func awSvc(vs ...string) string    { return `"Principal": {"Service": ` + awList(vs...) + `}` }
func awGH(claim string) string     { return awGitHub + ":" + claim }
func awTF(claim string) string     { return awTerraform + ":" + claim }
func awRoot(account string) string { return "arn:aws:iam::" + account + ":root" }

var (
	awAssumeAction = awQ(awAssume)
	awWebAction    = awQ(awWeb)
	awSAMLAction   = awQ(awSAML)
	awAnyAction    = awQ("sts:AssumeRole*")
	awStarAWS      = awAWS("*")
	awGHFed        = awFed(awProvider(awGitHub))
	awGHAud        = awCond("StringEquals", awGH("aud"), "sts.amazonaws.com")
)

// awGHShape is an Allow of GitHub's tokens through the account's provider,
// with the audience and more.
func awGHShape(name, more string) awShape {
	return awShape{name: name, effect: "Allow", principal: awGHFed, action: awWebAction, condition: awGHAud + ", " + more}
}

// awUnread is s, marked as writing a key the engine does not read.
func awUnread(s awShape) awShape {
	s.unread = true
	return s
}

func awAllow(name, principal, condition string) awShape {
	return awShape{name: name, effect: "Allow", principal: principal, action: awAssumeAction, condition: condition}
}

var awAllows = []awShape{
	awAllow("OwnRoot", awAWS(awRoot(awAccount)), ""),
	awAllow("OwnBareID", awAWS(awAccount), ""),
	awAllow("OtherRoot", awAWS(awRoot(awOther)), ""),
	awAllow("OtherExternalID", awAWS(awRoot(awOther)), awCond("StringEquals", "sts:ExternalId", "ext-1")),
	awAllow("OtherExternalIDIfExists", awAWS(awRoot(awOther)), awCond("StringEqualsIfExists", "sts:ExternalId", "ext-1")),
	awAllow("OtherExternalIDNotNull", awAWS(awRoot(awOther)), awCond("Null", "sts:ExternalId", "false")),
	awAllow("OwnRole", awAWS("arn:aws:iam::"+awAccount+":role/Deploy"), ""),
	awAllow("BothRoots", awAWS(awRoot(awAccount), awRoot(awOther)), ""),
	awAllow("StarOrgID", awStarAWS, awCond("StringEquals", "aws:PrincipalOrgID", awOrg)),
	awAllow("StarOrgIDLike", awStarAWS, awCond("StringLike", "aws:PrincipalOrgID", "o-a1b2*")),
	awUnread(awAllow("StarOrgPathsUnder", awStarAWS, awCond("ForAnyValue:StringLike", "aws:PrincipalOrgPaths", awOrg+"/*"))),
	awUnread(awAllow("StarOrgPathsOU", awStarAWS, awCond("ForAnyValue:StringEquals", "aws:PrincipalOrgPaths", awOrgPath))),
	awUnread(awAllow("StarOrgPathsAll", awStarAWS, awCond("ForAllValues:StringLike", "aws:PrincipalOrgPaths", awOrg+"/*"))),
	awAllow("StarAccount", awStarAWS, awCond("StringEquals", "aws:PrincipalAccount", awAccount)),
	awAllow("StarOtherAccount", awStarAWS, awCond("StringEquals", "aws:PrincipalAccount", awOther)),
	awAllow("StarBothAccounts", awStarAWS, awCond("StringEquals", "aws:PrincipalAccount", awAccount, awOther)),
	awAllow("StarArnLikeOwnRoles", awStarAWS, awCond("ArnLike", "aws:PrincipalArn", "arn:aws:iam::"+awAccount+":role/*")),
	awAllow("StarArnEqualsOtherRole", awStarAWS, awCond("ArnEquals", "aws:PrincipalArn", "arn:aws:iam::"+awOther+":role/Deploy")),
	awAllow("StarNotOrg", awStarAWS, awCond("StringNotEquals", "aws:PrincipalOrgID", awOrg)),
	awAllow("StarOrgIDIfExists", awStarAWS, awCond("StringEqualsIfExists", "aws:PrincipalOrgID", awOrg)),
	awAllow("StarAlone", awStarAWS, ""),
	awAllow("StarExternalIDOnly", awStarAWS, awCond("StringEquals", "sts:ExternalId", "ext-1")),
	{name: "StarTag", effect: "Allow", principal: awStarAWS, action: awAssumeAction, condition: awCond("StringEquals", "aws:PrincipalTag/team", "platform"), unread: true},
	{name: "OwnRootTag", effect: "Allow", principal: awAWS(awRoot(awAccount)), action: awAssumeAction, condition: awCond("StringEquals", "aws:PrincipalTag/team", "platform"), unread: true},
	awAllow("StarOrgAndAccount", awStarAWS, `"StringEquals": {"aws:PrincipalOrgID": "`+awOrg+`", "aws:PrincipalAccount": "`+awAccount+`"}`),
	awAllow("StarAccountLike", awStarAWS, awCond("StringLike", "aws:PrincipalAccount", "1111*")),
	awAllow("StarNotOtherAccount", awStarAWS, awCond("StringNotEquals", "aws:PrincipalAccount", awOther)),
	awAllow("WholeStarOrgID", `"Principal": "*"`, awCond("StringEquals", "aws:PrincipalOrgID", awOrg)),
	awAllow("StarOrgIDIgnoreCase", awStarAWS, awCond("StringEqualsIgnoreCase", "aws:PrincipalOrgID", "O-A1B2C3D4E5")),
	awAllow("StarNotLikeOtherArn", awStarAWS, awCond("ArnNotLike", "aws:PrincipalArn", "arn:aws:iam::"+awOther+":*")),
	awAllow("ServiceEC2", awSvc("ec2.amazonaws.com"), ""),
	{name: "ServiceLambdaSourceAccount", effect: "Allow", principal: awSvc("lambda.amazonaws.com"), action: awAssumeAction, condition: awCond("StringEquals", "aws:SourceAccount", awAccount), unread: true},
	awAllow("ServiceBoth", awSvc("ec2.amazonaws.com", "lambda.amazonaws.com"), ""),
	{name: "SAMLCorp", effect: "Allow", principal: awFed(awSAMLProvider), action: awSAMLAction, condition: awCond("StringEquals", "SAML:aud", "https://signin.aws.amazon.com/saml")},
	awGHShape("GhAcmeAny", awCond("StringLike", awGH("sub"), "repo:acme/*")),
	awGHShape("GhAcmeAppMain", awCond("StringLike", awGH("sub"), "repo:acme/app:ref:refs/heads/main")),
	awGHShape("GhAnyOwnersApp", awCond("StringLike", awGH("sub"), "repo:*/app:*")),
	awGHShape("GhAcmeIDForm", awCond("StringLike", awGH("sub"), "repo:acme@1/*")),
	awGHShape("GhOwnerID", awCond("StringEquals", awGH("repository_owner_id"), "1")),
	{name: "GhNotOwnerID", effect: "Allow", principal: awGHFed, action: awWebAction, condition: awGHAud + `, ` + awCond("StringLike", awGH("sub"), "repo:*") + `, ` + awCond("StringNotEquals", awGH("repository_owner_id"), "9")},
	awGHShape("GhRepositoryID", awCond("StringEquals", awGH("repository_id"), "2")),
	awGHShape("GhAcmeProd", awCond("StringLike", awGH("sub"), "repo:acme/*:environment:prod")),
	{name: "GhAudOnly", effect: "Allow", principal: awGHFed, action: awWebAction, condition: awGHAud},
	awGHShape("GhRepositoryOwner", awCond("StringEquals", awGH("repository_owner"), "acme")),
	awGHShape("GhSubIfExists", awCond("StringLikeIfExists", awGH("sub"), "repo:acme/*")),
	awGHShape("GhAnyValueSub", awCond("ForAnyValue:StringLike", awGH("sub"), "repo:acme/*")),
	awGHShape("GhAllValuesSub", awCond("ForAllValues:StringLike", awGH("sub"), "repo:acme/*")),
	awGHShape("GhNotLikeEvil", awCond("StringNotLike", awGH("sub"), "repo:evil/*")),
	awGHShape("GhRepositoryLike", awCond("StringLike", awGH("repository"), "acme/*")),
	awGHShape("GhSubIgnoreCase", awCond("StringEqualsIgnoreCase", awGH("sub"), "repo:ACME/app:ref:refs/heads/main")),
	awGHShape("GhTwoSubs", awCond("StringLike", awGH("sub"), "repo:acme/*", "repo:evil/app:pull_request")),
	{name: "GhRequestTag", effect: "Allow", principal: awGHFed, action: awWebAction, condition: awGHAud + `, ` + awCond("StringLike", awGH("sub"), "repo:*") + `, ` + awCond("StringEquals", "aws:RequestTag/team", "platform"), unread: true},
	{name: "TfAcme", effect: "Allow", principal: awFed(awProvider(awTerraform)), action: awWebAction, condition: awCond("StringLike", awTF("sub"), "organization:acme:*")},
	{name: "TfAnyOrg", effect: "Allow", principal: awFed(awProvider(awTerraform)), action: awWebAction, condition: awCond("StringLike", awTF("sub"), "organization:*")},
	{name: "TfAcmeApply", effect: "Allow", principal: awFed(awProvider(awTerraform)), action: awWebAction, condition: awCond("StringLike", awTF("sub"), "organization:acme:project:*:workspace:*:run_phase:apply")},
	{name: "GenericUser", effect: "Allow", principal: awFed(awProvider(awGeneric)), action: awWebAction, condition: awCond("StringEquals", awGeneric+":sub", "user-1")},
	{name: "GenericAudOnly", effect: "Allow", principal: awFed(awProvider(awGeneric)), action: awWebAction, condition: awCond("StringEquals", awGeneric+":aud", "app")},
	{name: "WholeStarWeb", effect: "Allow", principal: `"Principal": "*"`, action: awWebAction, condition: awCond("StringLike", awGH("sub"), "repo:acme/*")},
	{name: "FederatedStarWeb", effect: "Allow", principal: awFed("*"), action: awWebAction, condition: awCond("StringLike", awGH("sub"), "repo:acme/*")},
}

func awDeny(name, principal, action, condition string) awShape {
	return awShape{name: name, effect: "Deny", principal: principal, action: action, condition: condition}
}

var awDenies = []awShape{
	awDeny("DenyOtherAccount", awStarAWS, awAssumeAction, awCond("StringEquals", "aws:PrincipalAccount", awOther)),
	awDeny("DenyNotOrg", awStarAWS, awAssumeAction, awCond("StringNotEquals", "aws:PrincipalOrgID", awOrg)),
	awDeny("DenyNoExternalID", awStarAWS, awAssumeAction, awCond("Null", "sts:ExternalId", "true")),
	awDeny("DenyNotOrgIfExists", awStarAWS, awAssumeAction, awCond("StringNotEqualsIfExists", "aws:PrincipalOrgID", awOrg)),
	awDeny("DenyOutsideOrgPaths", awStarAWS, awAssumeAction, awCond("ForAllValues:StringNotLike", "aws:PrincipalOrgPaths", awOrg+"/*")),
	awDeny("DenyOwnRoot", awAWS(awRoot(awAccount)), awAssumeAction, ""),
	awDeny("DenyTagged", awStarAWS, awAssumeAction, awCond("StringEquals", "aws:PrincipalTag/team", "platform")),
	awDeny("DenyGhEvil", awGHFed, awWebAction, awCond("StringLike", awGH("sub"), "repo:evil/*")),
	awDeny("DenyGhPulls", awGHFed, awWebAction, awCond("StringLike", awGH("sub"), "*:pull_request")),
	awDeny("DenyGhNotOwnerID", awGHFed, awWebAction, awCond("StringNotEquals", awGH("repository_owner_id"), "1")),
	awDeny("DenyGhTags", awGHFed, awWebAction, awCond("StringLike", awGH("ref"), "refs/tags/*")),
	awDeny("DenyTfEvil", awFed(awProvider(awTerraform)), awWebAction, awCond("StringLike", awTF("sub"), "organization:evil:*")),
	awDeny("DenyServices", awSvc("ec2.amazonaws.com", "lambda.amazonaws.com"), awAssumeAction, ""),
	awDeny("DenyGhOtherAccountsProvider", awFed("arn:aws:iam::"+awOther+":oidc-provider/"+awGitHub), awWebAction, ""),
	awDeny("DenyGhBareHost", awFed(awGitHub), awWebAction, ""),
	awDeny("DenyOwnRootOtherPartition", awAWS("arn:aws-cn:iam::"+awAccount+":root"), awAssumeAction, ""),
	awDeny("DenyWholeStar", `"Principal": "*"`, awAssumeAction, ""),
	awDeny("DenyStarAWS", awStarAWS, awAssumeAction, ""),
	awDeny("DenySAML", awFed(awSAMLProvider), awSAMLAction, ""),
	awDeny("DenyWholeStarNotOwn", `"Principal": "*"`, awAnyAction, awCond("StringNotEquals", "aws:PrincipalAccount", awAccount)),
	awDeny("DenyFederatedStarEvil", awFed("*"), awWebAction, awCond("StringLike", awGH("sub"), "repo:evil/*")),
	awDeny("DenyNotPrincipalOwn", `"NotPrincipal": {"AWS": "`+awRoot(awAccount)+`"}`, awAssumeAction, ""),
}

// awPolicy is a policy of the world: its shapes, in order.
type awPolicy []awShape

func (p awPolicy) name() string {
	names := make([]string, len(p))
	for k, s := range p {
		names[k] = s.name
	}
	return strings.Join(names, "+")
}

func (p awPolicy) raw() string {
	statements := make([]string, len(p))
	for k, s := range p {
		statements[k] = s.statement()
	}
	return `{"Version": "2012-10-17", "Statement": [` + strings.Join(statements, ", ") + `]}`
}

// awPolicies are each Allow alone, each Allow with each Deny, and each two
// Allows.
func awPolicies() []awPolicy {
	var out []awPolicy
	for _, a := range awAllows {
		out = append(out, awPolicy{a})
	}
	for _, a := range awAllows {
		for _, d := range awDenies {
			out = append(out, awPolicy{a, d})
		}
	}
	for k, a := range awAllows {
		for _, b := range awAllows[k+1:] {
			out = append(out, awPolicy{a, b})
		}
	}
	return out
}

// awCovers reports whether population p of grant g holds run r.
func awCovers(g Grant, p Population, r awRun) bool {
	switch p.Place {
	case "anyone":
		return true
	case "platform":
		return g.Issuer == r.issuer || g.Issuer == ""
	case "outsider", "yours":
		return g.Issuer == r.issuer && slices.ContainsFunc(p.Owners, func(o Owner) bool { return awOwns(o, r) })
	case "saml", "people":
		return r.kind == "saml" && (g.Issuer == r.issuer || p.Basis == "account-saml-providers")
	case "service":
		return r.kind == "service" && (g.Issuer == r.issuer || g.Issuer == "")
	}
	panic("a place the world does not read: " + p.Place)
}

// awOwns reports whether o is one of r's tenants.
func awOwns(o Owner, r awRun) bool {
	switch o.Scope {
	case "account":
		return r.kind == "iam" && r.account == o.Value
	case "organisation":
		return r.kind == "iam" && r.org == o.Value
	case "owner":
		return o.Kind == "name" && r.ownerName == o.Value || o.Kind == "id" && r.ownerID == o.Value && r.ownerID != ""
	case "repository":
		return r.repositoryID != "" && (r.repositoryID == o.Value || r.repository == o.Value)
	case "provider":
		return r.issuer == o.Value
	}
	return false
}

// awDeclarationForm names the form of a declaration, as a cause names it.
func awDeclarationForm(declaration string) string {
	switch declaration {
	case "aws:" + awAccount:
		return "the account declared"
	case "aws:" + awOrg:
		return "the organisation declared"
	case "github:acme":
		return "the owner declared by name"
	case "github:@1":
		return "the owner declared by id"
	case "github:acme@1":
		return "the owner declared by name and id"
	}
	return "nothing declared"
}

// awPinnedBy names what a population's owners pin it by.
func awPinnedBy(p Population) string {
	var by []string
	for _, o := range p.Owners {
		by = append(by, o.Scope+" "+o.Kind)
	}
	slices.Sort(by)
	return strings.Join(slices.Compact(by), " and ")
}

// awFault is one fault: its cause, the policy, the declaration, the run
// and what each side says.
type awFault struct {
	cause, policy, declaration, run, engine, evaluator string
}

// awCounts are what a check of the world counts. mixed is the strict
// count: populations said a named outsider, exact, that hold runs of an
// owner declared beside runs of one not declared. The ring is the
// outermost its members reach, so each is counted, and none is a fault.
type awCounts struct {
	answers, errors, runs, checks, mixed atomic.Int64
}

// awPopulations writes a grant's populations as the engine says them.
func awPopulations(g Grant) string {
	var out []string
	for _, p := range g.Populations {
		var owners []string
		for _, o := range p.Owners {
			owners = append(owners, o.Scope+" "+o.Kind+" "+o.Value)
		}
		out = append(out, fmt.Sprintf("%s %s (%s) %v", p.Place, p.State, p.Basis, owners))
	}
	return fmt.Sprintf("grant %d of statement %d, issuer %q: %s", g.Number, g.Statement, g.Issuer, strings.Join(out, "; "))
}

// awCheck answers p under each declaration and checks the answer on every
// run of world.
func awCheck(p awPolicy, world []awRun, c *awCounts) []awFault {
	raw := p.raw()
	policy := awRead(raw)
	// read is the engine's reading of the policy, which says which
	// principal of its statement each grant of the answer was read from.
	read, err := readPolicy([]byte(raw))
	var out []awFault
	for _, declaration := range awDeclarations {
		a := AnswerFor([]byte(raw), []byte(declaration))
		c.answers.Add(1)
		if a.Error == "" && err != nil {
			panic("the answer reads the policy the engine does not: " + err.Error())
		}
		if a.Error != "" {
			c.errors.Add(1)
			out = append(out, awFault{cause: "the engine refuses the policy", policy: p.name(), declaration: declaration, engine: a.Error})
			continue
		}
		bad := func(cause string, r awRun, engine, evaluator string) {
			out = append(out, awFault{cause: cause, policy: p.name(), declaration: declaration, run: r.name, engine: engine, evaluator: evaluator})
		}
		grantsOf := func(s int) []Grant {
			var gs []Grant
			for _, g := range a.Grants {
				if g.Statement == s && g.Effect == "Allow" {
					gs = append(gs, g)
				}
			}
			return gs
		}
		placed := func(g Grant) bool { return !slices.Contains(g.Placement, "nobody") && len(g.Populations) > 0 }
		anyPlaced := slices.ContainsFunc(a.Grants, func(g Grant) bool { return g.Effect == "Allow" && placed(g) })
		beyondYours := len(a.Beside) > 0 || slices.ContainsFunc(a.Rings, func(row Row) bool {
			return (row.Place == "anyone" || row.Place == "platform" || row.Place == "outsider") && (len(row.GrantNumbers) > 0 || row.State != "exact")
		})
		for _, r := range world {
			c.runs.Add(1)
			in := awMayGetIn(policy, r)
			c.checks.Add(2)
			if in && !anyPlaced {
				bad("the answer places no grant, and a run gets in", r, "no grant placed", "the run may get in")
			}
			if in && !beyondYours && !awDeclared(declaration, r) {
				bad("the rings say nothing beyond yours gets in, and a run of no owner declared gets in", r, "rings: nothing beyond yours", "the run may get in")
			}
			for s, st := range policy {
				if st.effect != "Allow" || st.admits(r) == awNever {
					continue
				}
				gs := grantsOf(s)
				c.checks.Add(1)
				var covering []Population
				for _, g := range gs {
					for _, pop := range g.Populations {
						if placed(g) && awCovers(g, pop, r) {
							covering = append(covering, pop)
						}
					}
				}
				var said []string
				for _, g := range gs {
					said = append(said, awPopulations(g))
				}
				if in && len(covering) == 0 {
					bad("a run the statement lets in is in no population of its grants", r, strings.Join(said, " | "), fmt.Sprintf("statement %d admits it", s))
				}
				// A grant is placed with nobody where Denies of the policy
				// refuse every population of it, so a run its own principal
				// surely admits through the statement, and no Deny surely
				// refuses, says the grant was wrong to, whatever its other
				// grants place. The run is the grant's where the grant is
				// filed under the run's issuer, or under none where no grant
				// of the same principal is filed under it: of "*", the face
				// for AWS principals holds theirs, and the other face the
				// rest.
				for _, g := range gs {
					if placed(g) {
						continue
					}
					c.checks.Add(1)
					w := read.written[g.Number-1]
					theirs := g.Issuer == r.issuer || g.Issuer == "" && !slices.ContainsFunc(gs, func(o Grant) bool {
						return o.Issuer == r.issuer && read.written[o.Number-1] == w
					})
					if theirs && in && st.only(w).admits(r) == awSure {
						bad("a grant said to admit nobody admits a run", r, awPopulations(g)+" placement "+strings.Join(g.Placement, ","), fmt.Sprintf("statement %d admits it through %s", s, w.Text))
					}
				}
				if p[s].unread {
					for _, g := range gs {
						for _, pop := range g.Populations {
							if placed(g) && pop.State == "exact" && (pop.Place == "platform" || pop.Place == "anyone") && awCovers(g, pop, r) {
								c.checks.Add(1)
								bad("a key the engine does not read, and a place beyond an owner said exact", r, awPopulations(g), "the key is in the request context and decides")
							}
						}
					}
				}
			}
		}
		for _, g := range a.Grants {
			if g.Effect != "Allow" || !placed(g) || g.Statement < 0 || g.Statement >= len(policy) {
				continue
			}
			st := policy[g.Statement]
			for _, pop := range g.Populations {
				if pop.State != "exact" || pop.Place != "yours" && pop.Place != "outsider" && pop.Place != "people" {
					continue
				}
				c.checks.Add(1)
				var held []awRun
				declared := 0
				for _, r := range world {
					if st.admits(r) != awNever && awCovers(g, pop, r) {
						held = append(held, r)
						if awDeclared(declaration, r) {
							declared++
						}
					}
				}
				// a run of no owner declared that may get in
				outside := func(r awRun) bool { return !awDeclared(declaration, r) && awMayGetIn(policy, r) }
				switch {
				case pop.Place == "people" && len(held) > 0:
					bad("a population said your people, exact, with no SAML provider declared", held[0], awPopulations(g), "it holds the assertion")
				case pop.Place == "yours" && slices.ContainsFunc(held, outside):
					r := held[slices.IndexFunc(held, outside)]
					bad("a population said yours, exact, holds a run of no owner declared", r, awPopulations(g), "the run is of no owner declared")
				case pop.Place == "outsider" && len(held) > 0 && declared == len(held):
					bad("a population said a named outsider, exact, holds only runs of an owner declared: pinned by "+awPinnedBy(pop)+", "+awDeclarationForm(declaration), held[0], awPopulations(g), fmt.Sprintf("each of the %d runs it holds is of an owner declared", len(held)))
				case pop.Place == "outsider" && declared > 0:
					c.mixed.Add(1)
				}
			}
		}
	}
	return out
}

// awCheckAll checks the policies across the machine's processors and
// reports the counts and the faults, by cause.
func awCheckAll(t *testing.T, policies []awPolicy) {
	world := awWorld()
	var c awCounts
	var mu sync.Mutex
	var found []awFault
	start := time.Now()
	work := make(chan awPolicy)
	var wg sync.WaitGroup
	for range runtime.GOMAXPROCS(0) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range work {
				bad := awCheck(p, world, &c)
				mu.Lock()
				found = append(found, bad...)
				mu.Unlock()
			}
		}()
	}
	for _, p := range policies {
		work <- p
	}
	close(work)
	wg.Wait()
	t.Logf("%d runs in the world, %d shapes (%d Allow, %d Deny), %d policies, %d declarations, %d answers (%d refused), %d runs evaluated, %d checks; %d faults; %d populations said a named outsider, exact, holding runs of owners declared and not declared, counted and not faults; in %s",
		len(world), len(awAllows)+len(awDenies), len(awAllows), len(awDenies), len(policies), len(awDeclarations), c.answers.Load(), c.errors.Load(), c.runs.Load(), c.checks.Load(), len(found), c.mixed.Load(), time.Since(start).Round(time.Millisecond))
	byCause := map[string][]awFault{}
	for _, f := range found {
		byCause[f.cause] = append(byCause[f.cause], f)
	}
	for _, cause := range slices.Sorted(func(yield func(string) bool) {
		for k := range byCause {
			if !yield(k) {
				return
			}
		}
	}) {
		list := byCause[cause]
		slices.SortFunc(list, func(x, y awFault) int {
			return strings.Compare(x.policy+"\x00"+x.declaration+"\x00"+x.run, y.policy+"\x00"+y.declaration+"\x00"+y.run)
		})
		policies := map[string]bool{}
		for _, f := range list {
			policies[f.policy] = true
		}
		t.Errorf("%s: %d faults, of %d policies", cause, len(list), len(policies))
		for k, f := range list {
			if k >= 2 && !*worldAWSAll {
				break
			}
			t.Errorf("  %s, declared %q, run %s: the engine says %s; the evaluator says %s", f.policy, f.declaration, f.run, f.engine, f.evaluator)
		}
	}
}

// awStride is every how many policies the default suite checks.
const awStride = 7

// Every placing of every policy of the closed world of AWS callers holds
// of every run in it: no run a policy may let in is missing from the
// populations of the grants of a statement that admits it, no population
// said exact is wrong about whose run it holds, no grant said to admit
// nobody admits a run, no answer that places no grant, or rings that say
// nothing beyond yours, leave out a run that gets in, and a statement
// that writes a key the engine does not read is placed beyond an owner
// only as unknown. With -world.aws every policy is checked; without it, a
// fixed sample.
func TestThePlacingHoldsOfTheClosedWorldOfAWSCallers(t *testing.T) {
	all := awPolicies()
	if *worldAWS {
		awCheckAll(t, all)
		return
	}
	var sample []awPolicy
	for k, p := range all {
		if k%awStride == 0 {
			sample = append(sample, p)
		}
	}
	awCheckAll(t, sample)
}

// The world's evaluator reads AWS's rules as its pages write them.
func TestTheClosedWorldOfAWSCallersReadsAWSsRules(t *testing.T) {
	for _, c := range []struct {
		pattern, v string
		want       bool
	}{{"repo:acme/*", "repo:acme/app:pull_request", true}, {"refs/pull/?/merge", "refs/pull/12/merge", false}, {"Repo:*", "repo:x", false}, {"*", "", true}} {
		if got := awGlob(c.pattern, c.v); got != c.want {
			t.Errorf("awGlob(%q, %q) = %v", c.pattern, c.v, got)
		}
	}
	if !awArnLike("arn:aws:iam::"+awAccount+":role/*", "arn:aws:iam::"+awAccount+":role/Deploy") || awArnLike("arn:aws:iam::*", "arn:aws:iam::"+awAccount+":role/Deploy") {
		t.Errorf("ArnLike does not read an ARN part by part")
	}
	world := awWorld()
	byName := map[string]awRun{}
	for _, r := range world {
		byName[r.name] = r
	}
	own := byName["arn:aws:iam::"+awAccount+":role/Deploy ext="]
	other := byName["arn:aws:iam::"+awOther+":user/ci ext=ext-1"]
	statement := func(s awShape) awStatement { return awRead(awPolicy{s}.raw())[0] }
	for _, c := range []struct {
		shape      awShape
		own, other awReach
	}{
		{awAllows[0], awSure, awNever},
		{awAllow("x", awStarAWS, awCond("StringNotEquals", "aws:PrincipalOrgID", awOrg)), awNever, awSure},
		{awAllow("x", awStarAWS, awCond("StringEqualsIfExists", "aws:PrincipalOrgID", awOrg)), awSure, awSure},
		{awAllow("x", awStarAWS, awCond("ForAnyValue:StringLike", "aws:PrincipalOrgPaths", awOrg+"/*")), awSure, awNever},
		{awAllow("x", awStarAWS, awCond("ForAllValues:StringLike", "aws:PrincipalOrgPaths", awOrg+"/*")), awSure, awSure},
		{awAllow("x", awStarAWS, awCond("ForAllValues:StringNotLike", "aws:PrincipalOrgPaths", awOrg+"/*")), awNever, awSure},
		{awAllow("x", awStarAWS, awCond("Null", "sts:ExternalId", "true")), awSure, awNever},
		{awAllow("x", awStarAWS, awCond("StringEquals", "AWS:principalaccount", awOther)), awNever, awSure},
		{awAllow("x", awStarAWS, awCond("StringEqualsIgnoreCase", "aws:PrincipalOrgID", "O-A1B2C3D4E5")), awSure, awNever},
		{awAllow("x", awStarAWS, awCond("StringEquals", "aws:PrincipalOrgID", "O-A1B2C3D4E5")), awNever, awNever},
	} {
		if got, gotOther := statement(c.shape).admits(own), statement(c.shape).admits(other); got != c.own || gotOther != c.other {
			t.Errorf("%s: own %d, other %d; want %d, %d", c.shape.statement(), got, gotOther, c.own, c.other)
		}
	}
	gh := byName["repo:acme/app:ref:refs/heads/main"]
	for _, c := range []struct {
		shape awShape
		want  awReach
	}{
		{awGHShape("x", awCond("StringEquals", awGH("repository_owner"), "acme")), awNever},
		{awGHShape("x", awCond("StringNotEquals", awGH("environment"), "prod")), awSure},
		{awGHShape("x", awCond("StringLike", awGH("environment"), "*")), awNever},
		{awShape{name: "x", effect: "Allow", principal: `"Principal": "*"`, action: awWebAction}, awMay},
		{awShape{name: "x", effect: "Allow", principal: awGHFed, action: awAssumeAction}, awNever},
	} {
		if got := statement(c.shape).admits(gh); got != c.want {
			t.Errorf("%s: %d, want %d", c.shape.statement(), got, c.want)
		}
	}
	allow, deny := statement(awAllows[0]), statement(awDeny("d", awAWS(awRoot(awAccount)), awAssumeAction, ""))
	if !awMayGetIn([]awStatement{allow}, own) || awMayGetIn([]awStatement{allow, deny}, own) {
		t.Errorf("a Deny does not win over an Allow")
	}
	if len(awAllows) < 40 || len(awDenies) < 15 {
		t.Errorf("the world has %d Allow and %d Deny shapes", len(awAllows), len(awDenies))
	}
}

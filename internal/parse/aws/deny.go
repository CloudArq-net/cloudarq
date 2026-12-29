package aws

import (
	"slices"
	"strconv"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// Spare is one alternative a Deny of a trust policy spares an AWS principal
// by: a caller whose Claim, one of TenancyClaims, holds a value Values
// admits. A Deny refuses a request when every condition it writes holds,
// so it spares one where any of them fails: its conditions are its
// alternatives, one each. AWS, on the condition operators page
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html),
// read 20 December 2026, of a negated operator: "If the policy condition
// requires that the key is not matched, such as StringNotLike or
// ArnNotLike, and the right key is not present, the condition is true."; and
// "If you are using an "Effect": "Deny" element with a negated condition
// operator like StringNotEqualsIfExists, the request is still denied even
// if the condition key is not present." So a negated condition fails only
// on a request that carries the key holding a value it lists, IfExists or
// not, and Values holds those values as the comparison it negates reads
// them; a request without the key is refused, as a pin on the claim holds
// it out.
type Spare struct {
	Claim  trust.ClaimKey
	Values eval.StringSet
}

// SpareOf is the alternative a condition of a Deny spares (Spare), the
// operator and the key lower-cased in ASCII, as the parser files a key and
// an answer keeps a condition it did not read, with its values as written:
// a negated comparison on one of the tenancy claims, every value literal
// text, and at least one. StringNotEquals spares its values exactly, and
// StringNotLike spares what they match as StringLike reads a pattern. On
// aws:PrincipalArn, ArnNotEquals and ArnNotLike spare what they match too,
// AWS writing of ArnEquals and ArnLike alike "Each of the six
// colon-delimited components of the ARN is checked separately and each can
// include multi-character match wildcards (*) or single-character match
// wildcards (?)." (the condition operators page): a pattern over the whole
// ARN matches every ARN its components do, and more, so the callers it
// spares are among those Values admits. One of fewer than six is not read:
// "When you specify an incomplete ARN (one with fewer than the standard six
// fields) in an identity-based policy, AWS automatically completes the ARN
// by adding wildcard characters (*) to all missing fields."
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html,
// read 22 December 2026), and of a condition's value no page says whether it
// does. StringNotEqualsIgnoreCase is read on aws:PrincipalAccount alone, an
// account id being digits alone, which no case folds. A value holding "${"
// may be a policy variable, whose value is the request's, and settles
// nothing. ok is false for anything else, which spares callers this reading
// does not name.
func SpareOf(operator, key string, values []string) (Spare, bool) {
	claim := trust.ClaimKey(key)
	if !slices.Contains(TenancyClaims(), claim) || len(values) == 0 {
		return Spare{}, false
	}
	base, _ := strings.CutSuffix(operator, "ifexists")
	var like bool
	switch {
	case base == "stringnotequals":
	case base == "stringnotlike":
		like = true
	case base == "stringnotequalsignorecase" && claim == accountClaim:
	case (base == "arnnotequals" || base == "arnnotlike") && claim == arnClaim:
		like = true
	default:
		return Spare{}, false
	}
	sets := make([]eval.StringSet, 0, len(values))
	for _, v := range values {
		if strings.Contains(v, "${") || strings.HasPrefix(base, "arn") && strings.Count(v, ":") < 5 {
			return Spare{}, false
		}
		if like {
			sets = append(sets, eval.Glob(v))
		} else {
			sets = append(sets, eval.Exact(v))
		}
	}
	return Spare{Claim: claim, Values: joinAll(sets, eval.StringSet.Join)}, true
}

// negatedPrincipalOperators are the operators SpareOf reads, as AWS writes
// them, which is how SparesAWSPrincipals asks for them: an operator
// written in another case is not one the parser reads (as
// negatedSourceOperators).
var negatedPrincipalOperators = []string{
	"StringNotEquals", "StringNotLike", "StringNotEqualsIgnoreCase", "ArnNotEquals", "ArnNotLike",
	"StringNotEqualsIfExists", "StringNotLikeIfExists", "StringNotEqualsIgnoreCaseIfExists", "ArnNotEqualsIfExists", "ArnNotLikeIfExists",
}

// SparesAWSPrincipals reports whether the statement, a Deny, is read whole
// as sparing AWS principals by alternatives alone (SpareOf): its principal
// is "*", which "You can use a wildcard (*) to specify all principals" says
// reaches every principal, AWS's included
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html);
// nothing widened it; its actions, read whole, cover sts:AssumeRole, the
// action an AWS principal assumes a role through; and it writes at least
// one condition, each written once, under a negated operator as AWS writes
// it, and each one SpareOf reads. The conditions of a statement hold
// together, so a condition of any other kind beside them, one this reading
// does not settle, or one written twice, which a decoder keeps one copy
// of, leaves callers the Deny does not refuse that its alternatives do not
// name; and a Deny on another action refuses no AWS principal's
// sts:AssumeRole.
func (s Statement) SparesAWSPrincipals() bool {
	return s.spares(assumeRole, func(p principal) bool { return p.kind == principalAnyone }, SpareOf)
}

// spares reports whether the statement is a Deny read whole on action, of a
// principal refuses holds, whose every condition is one read reads, under a
// negated operator as AWS writes it.
func (s Statement) spares(action string, refuses func(principal) bool, read func(operator, key string, values []string) (Spare, bool)) bool {
	if s.Effect != trust.Deny || len(s.findings.widenings) > 0 || s.Actions.unknown || !s.Actions.covers(action) || len(s.Conditions.constraints) == 0 {
		return false
	}
	if !slices.ContainsFunc(s.Principals.list, func(p principal) bool { return refuses(p) && len(p.findings.widenings) == 0 }) {
		return false
	}
	for _, c := range s.Conditions.constraints {
		texts, bad, _ := leaves(c.value)
		if c.repeated.message != "" || bad != nil || !slices.Contains(negatedPrincipalOperators, c.operator) {
			return false
		}
		if _, ok := read(fold(c.operator), fold(c.key), texts); !ok {
			return false
		}
	}
	return true
}

// TokenSpareOf is SpareOf for the tokens of an OIDC provider, issuer as the
// parser spells it: the alternative a condition of a Deny spares its tokens
// by, on a key of the provider's own, "using the name of the OIDC provider
// (token.actions.githubusercontent.com) followed by a claim (:aud)"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html,
// read 24 December 2026). Four operators are read: StringNotEquals and
// StringNotLike, and each with IfExists, which refuses a request without
// the key as the one without it does (Spare). Whether AWS documents the key
// is not asked: a request that never carries it is refused, and one that
// does is spared by its value alone. An empty value, which no page says
// how AWS compares with a claim a token leaves out, settles nothing, nor
// does one that may be a policy variable. Whom a value names is the rings'
// to say.
func TokenSpareOf(issuer trust.IssuerRef, operator, key string, values []string) (Spare, bool) {
	host, provider := strings.CutPrefix(string(issuer), "https://")
	claim, own := strings.CutPrefix(key, host+":")
	base, _ := strings.CutSuffix(operator, "ifexists")
	if !provider || !own || len(values) == 0 || base != "stringnotequals" && base != "stringnotlike" {
		return Spare{}, false
	}
	sets := make([]eval.StringSet, 0, len(values))
	for _, v := range values {
		if v == "" || strings.Contains(v, "${") {
			return Spare{}, false
		}
		if base == "stringnotlike" {
			sets = append(sets, eval.Glob(v))
		} else {
			sets = append(sets, eval.Exact(v))
		}
	}
	return Spare{Claim: trust.ClaimKey(claim), Values: joinAll(sets, eval.StringSet.Join)}, true
}

// SparesTokens is SparesAWSPrincipals for the tokens of an OIDC provider:
// it reports whether the statement, a Deny, is read whole as sparing the
// tokens of issuer by alternatives alone (TokenSpareOf). Its principal is
// the provider itself: whether "*" reaches a provider's token no page read
// says. Its actions, read whole, cover sts:AssumeRoleWithWebIdentity, the
// action a token assumes a role through. Whether the provider is the one
// an Allow names is said of the grant (refusingAs), not here.
func (s Statement) SparesTokens(issuer trust.IssuerRef) bool {
	return s.spares(assumeWithWebIdentity, func(p principal) bool { return p.kind == principalOIDC && p.issuer == issuer }, func(operator, key string, values []string) (Spare, bool) {
		return TokenSpareOf(issuer, operator, key, values)
	})
}

// partitions are the partitions an ARN is written in, as AWS lists "the
// supported partitions": "aws", "aws-cn" and "aws-us-gov"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference-arns.html,
// read 22 December 2026).
var partitions = []string{"aws", "aws-cn", "aws-us-gov"}

// typeClaim is aws:PrincipalType, lower-cased as the parser files a key.
const typeClaim trust.ClaimKey = "aws:principaltype"

// callerKinds are the callers anyone makes in an AWS account of their own,
// under a name they choose, and assumes a role with: a session of a role,
// and a user. Each is what its aws:PrincipalArn holds before its name, which
// for a session is its role's, "For IAM roles, the request context returns
// the ARN of the role, not the ARN of the user that assumed the role." (the
// global condition keys page,
// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html),
// and its aws:PrincipalType, as the principal key values table gives it
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_variables.html#principaltable).
var callerKinds = []struct{ resource, principalType string }{
	{":role/", "AssumedRole"},
	{":user/", "User"},
}

// strangers is how many AWS accounts LeavesEveryOtherAccount makes callers
// in, and strangerStep what the id of each is from the one before, past
// 999999999999 beginning again. The two are chosen together: every two
// digits stand side by side at every place of an id in two of the accounts
// or more, and no two of the ids are nearer than 2,000,000,000.
const (
	strangers    = 256
	strangerStep = 908201835021
)

// LeavesEveryOtherAccount reports whether the Denies of a policy read
// exactly, together refusing the requests that meet a term of refused,
// leave anyone on AWS anyone on AWS among the callers that meet admitted,
// an Allow's term that names no account. It is shown by witnesses: callers
// made in accounts spread over every id there is, each of a kind and under
// a name anyone makes (callerKinds), which admitted takes and no term
// refuses, whichever partition they are in. Two accounts are asked for, not
// one, so that Denies whose patterns match every account id but one leave
// no witness of anyone, whichever one it is. Denies that leave the accounts
// of a pattern leave witnesses where it writes no more than two digits side
// by side; where they leave fewer, whom they leave is not worked out here,
// so false says only that it is not known.
func LeavesEveryOtherAccount(admitted eval.Term, refused []eval.Term) bool {
	left := 0
	for i := 0; i < strangers && left < 2; i++ {
		if len(refused) == 0 || leavesCallerOf(i, admitted, refused) {
			left++
		}
	}
	return left == 2
}

// leavesCallerOf reports whether a caller of the made account numbered i is
// one admitted takes and no term of refused does, in any partition. Its
// name is one letter or digit, another for each of 36 accounts on end. A
// claim beyond its own it carries only where admitted asks for it, as an
// external ID, whose value it chooses: one of those admitted takes, its
// name standing where a pattern leaves the text open. Where admitted asks
// for none it sends none, and is in no Organization, and a Deny that asks
// spares it, since a condition read exactly requires its key.
func leavesCallerOf(i int, admitted eval.Term, refused []eval.Term) bool {
	id := strconv.FormatInt(1e12+int64(i)*strangerStep%1e12, 10)[1:]
	name := strconv.FormatInt(int64(i%36), 36)
	caller := map[trust.ClaimKey]string{accountClaim: id}
	if asked, held := admitted[ExternalIDClaim]; held {
		shape := eval.ShapeOf(asked)
		if shape.Kind == eval.ShapeUnion {
			shape = shape.Members[i%len(shape.Members)]
		}
		if shape.Kind == eval.ShapeGlob {
			shape.Text = strings.ReplaceAll(strings.ReplaceAll(shape.Text, "*", name), "?", name)
		}
		if !asked.Contains(shape.Text) {
			return false
		}
		caller[ExternalIDClaim] = shape.Text
	}
	for _, kind := range callerKinds {
		if set, held := admitted[typeClaim]; held && !set.Contains(kind.principalType) {
			continue
		}
		caller[typeClaim] = kind.principalType
		if !slices.ContainsFunc(partitions, func(partition string) bool {
			caller[arnClaim] = "arn:" + partition + ":iam::" + id + kind.resource + name
			return slices.ContainsFunc(refused, func(term eval.Term) bool {
				for claim, set := range term {
					if value, sent := caller[claim]; !sent || !set.Contains(value) {
						return false
					}
				}
				return true
			})
		}) {
			return true
		}
	}
	return false
}

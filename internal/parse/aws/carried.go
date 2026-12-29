package aws

import (
	"slices"
	"strconv"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// Some condition keys are in the requests of some callers alone. A
// condition that fails where its key is missing then keeps out every other
// caller, whatever its values: "If the key that you specify in a policy
// condition is not present in the request context, the values do not match
// and the condition is false."
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html).
// The rest is on the global condition keys page
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html).
// Every sentence was read on 27 December 2026.

// organisationKeys are the keys an AWS service's request never carries,
// lower-cased: each is there "only if the principal is a member of an
// organization", and of a policy that lets in the principals of one
// organization and nobody else, by aws:PrincipalOrgID, the page says that
// it keeps out "any AWS services that interact with your internal
// resources".
var organisationKeys = []string{string(orgClaim), string(OrgPathsClaim)}

// sourceKeys are the keys that only an AWS service's request carries,
// lower-cased: each is there "only when the call to your resource is being
// made directly by an AWS service principal".
var sourceKeys = []string{sourceAccountKey, sourceArnKey, sourceOrgKey, "aws:sourceorgpaths"}

// notSent are the keys that one service's requests to assume a role never
// carry, lower-cased, beside organisationKeys, by the service's name: "API
// Gateway doesn't provide the aws:SourceArn or aws:SourceAccount condition
// keys when it assumes an IAM role that you create in order to deliver logs
// to CloudWatch, call an integration, or invoke a Lambda authorizer."
// (https://docs.aws.amazon.com/apigateway/latest/developerguide/cross-service-confused-deputy-prevention.html).
var notSent = map[string][]string{"apigateway.amazonaws.com": {sourceAccountKey, sourceArnKey}}

// notSentIn are the partitions notSent holds in: those whose own edition of
// that page says the same, China's
// (https://docs.amazonaws.cn/en_us/apigateway/latest/developerguide/cross-service-confused-deputy-prevention.html)
// and the European one's
// (https://docs.aws.eu/en_us/apigateway/latest/developerguide/cross-service-confused-deputy-prevention.html)
// beside aws's, each read on 28 December 2026. What AWS writes of the US
// government's does not say so
// (https://docs.aws.amazon.com/govcloud-us/latest/UserGuide/govcloud-abp.html),
// and no page of another was read.
var notSentIn = []string{"aws", "aws-cn", "aws-eusc"}

// NeverSends reports whether service is known to send neither
// aws:SourceAccount nor aws:SourceArn when it assumes a role in partition,
// "" where nobody said which, which is read as aws.
func NeverSends(service, partition string) bool {
	return slices.Contains(notSent[fold(service)], sourceAccountKey) && slices.Contains(notSentIn, Document{partition: partition}.readIn())
}

// sending is p with the keys its service never sends in the partition the
// document is read in (notSent, notSentIn).
func (d Document) sending(p principal) principal {
	if p.kind == principalService && slices.Contains(notSentIn, d.readIn()) {
		p.unsent = notSent[strings.TrimPrefix(string(p.issuer), ServiceIssuerPrefix)]
	}
	return p
}

// isServiceKey is "set to true when a service uses a service principal to
// perform a direct action on your resources", and is false of every other
// caller's request that carries it.
const isServiceKey = "aws:principalisawsservice"

// neverMetBy is the conditions of the statement, by their places in its
// block, that shut out every caller p names: for an AWS service, or every
// one, those on the Organization's keys (organisationKeys), and for one
// service those on the keys it never sends (principal.unsent); for every AWS
// principal, where those shut out every service beside it, them and the
// ones only a service's request meets (sourceKeys, isServiceKey), so that
// no caller of the statement's "*" is left. It is nil where p may meet
// them all, for a principal of any other kind, and for a statement that is
// not an Allow or was not read whole.
//
// "*" is shut to services only where its actions let in nobody else beside
// the AWS principals (AWSServices): the people SAML and web identity
// providers sign in are not told apart from them there.
func (s Statement) neverMetBy(p principal) []int {
	if s.Effect != trust.Allow || len(s.findings.widenings) > 0 {
		return nil
	}
	organisation := s.failingWithout(func(c constraint) bool { return slices.Contains(organisationKeys, fold(c.key)) })
	switch p.kind {
	case principalService:
		return append(organisation, s.failingWithout(func(c constraint) bool { return slices.Contains(p.unsent, fold(c.key)) })...)
	case principalAnyone, principalAnyIssuer:
		if s.IssuerlessPopulation() != AWSServices {
			return nil
		}
		if p.kind == principalAnyIssuer || len(organisation) == 0 {
			return organisation
		}
		source := s.failingWithout(func(c constraint) bool { return slices.Contains(sourceKeys, fold(c.key)) || c.asksForAService() })
		if len(source) > 0 {
			return append(organisation, source...)
		}
	}
	return nil
}

// failingWithout is the places of the constraints on a key that holds
// picks, each of which fails where its key is missing.
func (s Statement) failingWithout(picks func(constraint) bool) []int {
	var out []int
	for i, c := range s.Conditions.constraints {
		if picks(c) && c.failsWithoutItsKey() {
			out = append(out, i)
		}
	}
	return out
}

// failsWithoutItsKey reports whether the constraint fails of a request that
// does not carry its key: under an operator as AWS writes it, with a value,
// it does, unless the operator is negated, is IfExists or ForAllValues, each
// of which holds there, or is Null, which does where its one value is
// false. ForAnyValue beside a negation or an IfExists is taken for the
// form that holds. A key written twice, or under an operator written
// twice, may not be in the deployed policy.
func (c constraint) failsWithoutItsKey() bool {
	op := parseOperator(c.operator)
	switch {
	case c.repeated.message != "" || !op.recognised || op.negated || op.ifExists || op.setPrefix == "ForAllValues":
		return false
	case op.base == "Null":
		return op.setPrefix == "" && slices.Equal(valuesWritten(c.value), []string{"false"})
	case op.base == "Bool":
		return len(valuesWritten(c.value)) > 0
	}
	texts, bad, _ := leaves(c.value)
	return bad == nil && len(texts) > 0
}

// asksForAService reports whether the constraint is aws:PrincipalIsAWSService
// held to true, and to nothing else.
func (c constraint) asksForAService() bool {
	return fold(c.key) == isServiceKey && c.operator == "Bool" && slices.Equal(valuesWritten(c.value), []string{"true"})
}

// neverMet is the note of a grant to p that the constraints at the places
// never shut every caller of out of (neverMetBy).
func (s Statement) neverMet(p principal, never []int, src string) trust.Anomaly {
	key := func(at int) string { return s.Conditions.constraints[at].key }
	first, last := key(never[0]), key(never[len(never)-1])
	a := trust.Anomaly{Kind: NeverMet, Construct: last, Source: src}
	if p.kind == principalService {
		a.Construct = first
		who := "an AWS service"
		if !slices.Contains(organisationKeys, fold(first)) {
			who = strings.TrimPrefix(string(p.issuer), ServiceIssuerPrefix)
		}
		a.Message = who + "'s request never carries " + strconv.QuoteToASCII(first) + ", and the condition on it fails without it"
	} else {
		a.Message = "no request meets both the condition on " + strconv.QuoteToASCII(first) + ", a key an AWS service's request never carries, and the one on " + strconv.QuoteToASCII(last) + ", which only an AWS service's request meets"
	}
	a.Message += ", so this statement lets nobody assume the role through this principal"
	return a
}

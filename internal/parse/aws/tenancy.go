package aws

import (
	"slices"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// Whether a grant on the pseudo-issuer admits one tenant or anyone with an
// AWS account is decided by the claims below, and which of them names a
// tenant is a fact about AWS, not about any issuer the census surveys: the
// pseudo-issuer is this parser's own. So the facts live here, beside the
// reading of the principal keys they are about, and the classifier asks
// them rather than reading a sentence this parser wrote. Every fact below
// cites the AWS sentence it rests on, read on 23 September 2026.

// orgClaim is the organisation's identity claim of the pseudo-issuer, beside
// the two a principal itself constrains, lower-cased as the parser writes
// every key.
const orgClaim trust.ClaimKey = "aws:principalorgid"

// TenantScope is what a tenant of the pseudo-issuer is: the AWS account a
// caller belongs to, or the organisation in AWS Organizations that account
// belongs to. An owner is declared at one of these scopes and matches a
// pin only at the same one, so the scope travels with every tenant.
type TenantScope string

const (
	// AccountScope is one AWS account, by its 12-digit id.
	AccountScope TenantScope = "account"
	// OrganisationScope is one organisation in AWS Organizations, by its
	// "o-" id: every account the organisation holds.
	OrganisationScope TenantScope = "organisation"
)

// Tenant is one account or one organisation, by the identifier AWS gives
// it: a pin on the pseudo-issuer names callers by the tenant they belong
// to, and one tenant is one owner, where anyone with an AWS account is
// everyone.
type Tenant struct {
	Scope TenantScope
	ID    string
}

// TenancyClaims are the claims of the pseudo-issuer whose value can name
// the tenant a caller belongs to, in sorted order. AWS, on the global
// condition keys page
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html):
//
//   - aws:PrincipalAccount: "Use this key to compare the account to which
//     the requesting principal belongs with the account identifier that you
//     specify in the policy."
//   - aws:PrincipalArn: "Use this key to compare the Amazon Resource Name
//     (ARN) of the principal that made the request with the ARN that you
//     specify in the policy."
//   - aws:PrincipalOrgID: "Use this key to compare the identifier of the
//     organization in AWS Organizations to which the requesting principal
//     belongs with the identifier specified in the policy."
//
// The list is the caller's to keep.
func TenancyClaims() []trust.ClaimKey { return []trust.ClaimKey{accountClaim, arnClaim, orgClaim} }

// ScopeNamedBy is what a value of a tenancy claim names, when it names a
// tenant: the organisation claim's an organisation, and the account claim's
// and the ARN's an account.
func ScopeNamedBy(claim trust.ClaimKey) TenantScope {
	if claim == orgClaim {
		return OrganisationScope
	}
	return AccountScope
}

// TenantOfValue is the tenant every caller whose claim holds exactly value
// belongs to, when the value names one. An account claim names the account
// when the value is an account id, and an organisation claim the
// organisation when it is an organisation id. A value that is no identifier
// names no tenant, which keeps the grant outward rather than naming an
// owner that cannot exist; aws:PrincipalAccount holds one such value, "For
// anonymous requests, the request context returns anonymous." (the global
// condition keys page). An ARN names the account in its fifth field, as
// any prefix of it that runs through that field does, so an exact value
// is read as TenantOfPrefix reads one.
func TenantOfValue(claim trust.ClaimKey, value string) (Tenant, bool) {
	switch {
	case claim == accountClaim && isAccountID(value):
		return Tenant{Scope: AccountScope, ID: value}, true
	case claim == orgClaim && isOrganisationID(value):
		return Tenant{Scope: OrganisationScope, ID: value}, true
	}
	return TenantOfPrefix(claim, value)
}

// TenantOfPrefix is the tenant every caller whose claim begins with prefix
// belongs to, when the prefix settles one: what a classifier asks of a
// pattern's literal prefix. Only an ARN names a tenant through a prefix,
// its account being the fifth colon-separated field,
// "arn:partition:service:region:account-id:resource-id", where the account
// id is "The ID of the AWS account that owns the resource, without the
// hyphens." (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference-arns.html).
// The prefix settles it only when it runs through the colon after that
// field: "arn:aws:iam::111122223333" could still run on. An account or an
// organisation claim pins through exact values alone.
func TenantOfPrefix(claim trust.ClaimKey, prefix string) (Tenant, bool) {
	fields, ok := arnFields(prefix)
	if claim != arnClaim || !ok || !isAccountID(fields[4]) {
		return Tenant{}, false
	}
	return Tenant{Scope: AccountScope, ID: fields[4]}, true
}

// isOrganisationID reports whether text is an organisation id in the form
// AWS gives one: "The regex pattern for an organization ID string requires
// "o-" followed by from 10 to 32 lowercase letters or digits."
// (https://docs.aws.amazon.com/organizations/latest/APIReference/API_Organization.html).
// An account id is 12 digits, "A 12-digit number, such as 012345678901,
// that uniquely identifies an AWS account."
// (https://docs.aws.amazon.com/accounts/latest/reference/manage-acct-identifiers.html),
// which isAccountID has always read.
func isOrganisationID(text string) bool { return organisationIDLength(text) >= 10 }

// organisationIDLength is how many lowercase letters or digits text holds
// after o-, where it is o- and no more than 32 of them, and otherwise 0.
func organisationIDLength(text string) int {
	id, ok := strings.CutPrefix(text, "o-")
	if !ok || len(id) > 32 {
		return 0
	}
	for _, c := range id {
		if !('a' <= c && c <= 'z' || '0' <= c && c <= '9') {
			return 0
		}
	}
	return len(id)
}

// OrgPathsClaim is aws:PrincipalOrgPaths as this parser files a condition
// key, lower-cased. It is a key of the request context, which the grant's
// set leaves unread; OrganisationPaths reads what it says of a caller's
// organisation for the ring, and nothing in the set moves.
const OrgPathsClaim trust.ClaimKey = "aws:principalorgpaths"

// PathReading is what a statement's conditions on aws:PrincipalOrgPaths say
// of the organisation a caller belongs to.
type PathReading struct {
	// Pins holds, for each condition that requires one, the organisations
	// its values run through: every caller the statement admits belongs to
	// one of each.
	Pins [][]Tenant
	// Starts are the starts of an organisation's id that a condition's
	// values write and leave open: each may name an organisation whose id
	// begins so, and settles none.
	Starts []string
	// Names are the organisations a condition's values run through whole
	// where another of its values settles none, or, beside a pin, where the
	// condition is under a form that pins nothing: each may be the one a
	// caller belongs to, and none is required.
	Names []string
	// Unsettled is set where a condition on the key is not read, or
	// requires no organisation: it may narrow who is admitted, name
	// another organisation, or match nothing, and the pins are not all the
	// conditions on the key say.
	Unsettled bool
}

// OrganisationPaths reads the conditions on aws:PrincipalOrgPaths in a
// statement, its bytes as a grant's Source carries them. AWS, on the global
// condition keys page
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html),
// read 25 November 2026: "Value type – Multivalued"; "This key is included
// in the request context only if the principal is a member of an
// organization. Anonymous requests do not include this key."; "When you
// use multiple values with the ForAnyValue condition operator, the
// principal's path must match one of the paths listed in the policy.";
// "Organization IDs are globally unique but OU IDs and root IDs are unique
// only within an organization."; and of "o-a1b2c3d4e5/*", that it "allows
// access for every principal in the o-a1b2c3d4e5 organization, regardless
// of their parent OU."
//
// So only ForAnyValue:StringEquals and ForAnyValue:StringLike are read,
// which fail where the key is absent: ForAllValues holds there, as does an
// IfExists, and an operator with no set prefix, or a negated one, says
// nothing this reading can use. A condition pins the organisations its
// values run through where every value, or every pattern's literal prefix,
// runs through o-<id>/ with an organisation id; a prefix that stops inside
// such an id may name an organisation and settles none, and so does the
// organisation a value runs through whole beside it, or beside a value
// that names none, since a caller of another may meet the condition; a *
// in the id's place, or a path that does not start with o-, names none, root and OU ids
// being unique only within an organisation. A literal prefix ends at a
// wildcard and at a policy variable, whichever the document's Version
// makes of one. A value under StringEquals that holds a * or a ? matches
// no path AWS writes and settles nothing: it may name what StringLike
// would read it as naming, and pins nothing. A statement whose Condition a JSON decoder may not carry,
// or that the parser does not read whole, and a key written twice under
// one operator, pin nothing. A condition on the key that is not read, or
// that pins nothing, leaves the reading unsettled.
//
// Such a form says nothing standing without a pin: ForAllValues holds of a
// principal in no organisation, and the place stays as it would be without
// it. Beside a pin it differs, since the pin fails where the key is absent
// and so the key is present there: a condition under ForAllValues, with no
// set prefix or with an IfExists, comparing by StringEquals or StringLike,
// restricts, and names what its values run through whole, and the starts
// of an id they leave open, as a condition that settles none does. A
// negated one names none.
func OrganisationPaths(statement []byte) PathReading {
	root, err := parseTree(statement)
	if err != nil {
		return PathReading{}
	}
	s := parseStatement(root, "statement")
	if len(s.findings.widenings) > 0 {
		return PathReading{}
	}
	var out PathReading
	var besideStarts, besideNames []string
	for _, c := range s.Conditions.constraints {
		texts, bad, _ := leaves(c.value)
		if fold(c.key) != string(OrgPathsClaim) {
			continue
		}
		if c.repeated.message != "" || bad != nil || len(texts) == 0 {
			out.Unsettled = true
			continue
		}
		if c.operator != "ForAnyValue:StringEquals" && c.operator != "ForAnyValue:StringLike" {
			out.Unsettled = true
			if base, ok := comparison(c.operator); ok {
				for _, text := range texts {
					org, start, _ := organisationOfPath(text, base == "StringLike")
					besideStarts = appendNonEmpty(besideStarts, start)
					besideNames = appendNonEmpty(besideNames, org)
				}
			}
			continue
		}
		var pin []Tenant
		var starts []string
		every := true
		for _, text := range texts {
			org, start, open := organisationOfPath(text, c.operator == "ForAnyValue:StringLike")
			switch {
			case org != "":
				if t := (Tenant{Scope: OrganisationScope, ID: org}); !slices.Contains(pin, t) {
					pin = append(pin, t)
				}
				every = every && !open
			case start != "":
				starts, every = append(starts, start), false
			default:
				every = false
			}
		}
		if every {
			out.Pins = append(out.Pins, pin)
			continue
		}
		out.Unsettled = true
		out.Starts = append(out.Starts, starts...)
		for _, t := range pin {
			out.Names = append(out.Names, t.ID)
		}
	}
	if len(out.Pins) > 0 {
		out.Starts = append(out.Starts, besideStarts...)
		out.Names = append(out.Names, besideNames...)
	}
	return out
}

// comparison is the comparison an operator that pins nothing makes of a
// value of aws:PrincipalOrgPaths where the key is present, StringEquals or
// StringLike, with its set prefix and any IfExists set aside; a negated
// operator, or one of another kind, names no organisation it may admit.
func comparison(operator string) (string, bool) {
	base := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSuffix(operator, "IfExists"), "ForAllValues:"), "ForAnyValue:")
	return base, base == "StringEquals" || base == "StringLike"
}

func appendNonEmpty(to []string, s string) []string {
	if s == "" {
		return to
	}
	return append(to, s)
}

// organisationOfPath is what one value of a condition on
// aws:PrincipalOrgPaths says of the organisation a path it matches begins
// with: the organisation, where the value, or its literal prefix under
// StringLike, runs through o-<id>/ with an organisation id; or, where the
// literal prefix stops inside what may be such an id, the start of it
// written, which may name an organisation whose id begins so. Anything
// else names none: a value that runs through a / after something that is
// not an organisation id, as a * in the id's place or a root's id, and a
// whole value that holds no /.
//
// StringEquals takes a * or a ? as itself, and no path AWS writes holds
// one, so such a value matches no path and settles nothing: open says so,
// and it is read as StringLike reads it, for what it may name, which is
// never narrower than what it does.
func organisationOfPath(value string, like bool) (org, start string, open bool) {
	prefix, complete := value, true
	if i := strings.Index(prefix, "${"); i >= 0 {
		prefix, complete = prefix[:i], false
	}
	if i := strings.IndexAny(prefix, "*?"); i >= 0 {
		prefix, complete, open = prefix[:i], false, !like
	}
	if id, _, found := strings.Cut(prefix, "/"); found {
		if isOrganisationID(id) {
			return id, "", open
		}
		return "", "", open
	}
	if !complete && isOrganisationIDStart(prefix) {
		return "", prefix, open
	}
	return "", "", open
}

// isOrganisationIDStart reports whether text is o- and the start of what
// may run on into an organisation id: at least one of the lowercase letters
// or digits an id holds, and no more than an id can.
func isOrganisationIDStart(text string) bool { return organisationIDLength(text) > 0 }

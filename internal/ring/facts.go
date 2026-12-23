package ring

import (
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// Facts is what is known about who can hold a credential that a grant's
// issuer vouches for: the census's entry for an OIDC issuer, in the engine's
// types, and what the parser read of the statement the grant came from,
// whether it modelled the grant's principal and, for a grant that names no
// issuer, who the statement admits. The zero value knows nothing, and every
// grant it places lands anyone. The AWS pseudo-issuers, a SAML provider, a
// service and the AWS principals, need nothing from the census: they are
// read from the grant itself, by the parser's own predicates.
type Facts struct {
	// IssuerKind is how the issuer names a tenant.
	IssuerKind IssuerKind
	// Namespace is where a user declares this issuer's owners, empty
	// when they cannot be declared: the same owner name on another host is
	// another owner, so a declaration matches only the issuers the census
	// puts in its namespace.
	Namespace Namespace
	// AnonymousTokens is whether the issuer mints tokens to people with no
	// account anywhere. Unverified reads as yes.
	AnonymousTokens Established
	// Tenancy is how a shared issuer's tokens name an owner. Nil when the
	// census records none, and then no owner is read from its tokens.
	Tenancy *Tenancy
	// Tenant is what a per-tenant issuer's URL names.
	Tenant Tenant
	// Issuerless is who a grant with no issuer admits, as the parser reads
	// the statement it came from. The zero value is every issuer.
	Issuerless aws.Population
	// Paths is what the conditions on aws:PrincipalOrgPaths of the
	// statement the grant came from say of the organisation a caller
	// belongs to, as aws.OrganisationPaths reads the statement's bytes: read
	// once for every grant of the statement, which a statement naming many
	// principals has many of. Nil reads no condition on the key, and pins
	// and names nothing by it, as for a grant re-placed from an answer
	// kept, which carries no statement's bytes.
	Paths *aws.PathReading
	// PrincipalModelled is whether the parser can say what kind of identity
	// the grant's principal names. It cannot for a CanonicalUser or an AWS
	// ARN of another service, which it files under the AWS issuer all the
	// same, or for a principal it could not read. The zero value is that it
	// cannot, and the grant is then anyone's.
	PrincipalModelled bool
	// Sources is what the conditions on aws:SourceAccount and
	// aws:SourceArn of the statement the grant came from say of the account
	// whose resource a service acts for, as aws.SourceAccounts reads the
	// statement's bytes. Nil reads none, as for a grant re-placed from an
	// answer kept.
	Sources *aws.SourceReading
	// Account is the account read: the AWS account whose role the trust
	// policy is, where the caller read it from the account, as a scan's
	// bundle does, and "" where nobody said.
	Account string
	// Bound is whether the trust binds the service a grant names to the
	// account read by a condition of its own, as the caller reads the
	// policy: the conditions on aws:SourceAccount and aws:SourceArn of the
	// statement the grant came from hold every request to a resource of
	// that account (aws.SourceReading.HoldsTo), or a Deny of the policy
	// refuses every request of the service that is not for one
	// (aws.Statement.RefusesBeyond). It decides the ground alone; the place
	// turns on Sources. The zero value binds nothing, as where nobody said
	// which account was read.
	Bound bool
	// ServiceLinked is whether the role is one AWS made for the one service
	// its trust admits, as the caller reads it from where the role is: a
	// scan's bundle lists it on IAM's path for that service, which IAM
	// keeps for AWS, with a trust admitting that service alone. A trust
	// policy carries no path, so the zero value says nothing of the role,
	// as for a policy read alone.
	ServiceLinked bool
	// Organisation is the AWS Organization the account read is in, as the
	// caller read it with the account: a scan's bundle holds the account a
	// member of it, read whole in the one answer AWS gave (HeldMember).
	// "" where nobody said, as for a policy read alone, and for an account
	// read in no Organization or whose Organization was not read.
	Organisation string
	// InNoOrganisation is whether AWS answered the scan that read the
	// account that it is in no AWS Organization, as the caller read it
	// with the account: a scan's bundle says not-a-member. False where
	// nobody said, as for a policy read alone, and for an account read in
	// an Organization, or whose Organization was refused or not read, any
	// of which may be in one.
	InNoOrganisation bool
	// Spared is, for a grant of AWS principals, each Deny of the policy that
	// refuses every AWS principal but those it spares by alternatives on
	// the tenancy claims alone (aws.Statement.SparesAWSPrincipals), as the
	// caller reads the policy's Denies: a caller of the grant gets in only
	// where it meets an alternative of every one. Nil reads no such Deny.
	Spared []Spared
	// DeniedUnread is whether, for a grant of AWS principals, the policy
	// holds a Deny that may refuse every caller but one account's, and
	// which it leaves was not read; one Spared holds is none. It is one the
	// parser does not apply, not having read it whole, on "*" under a
	// condition it does not evaluate, or on a principal it could not read,
	// as NotPrincipal; or one read exactly by patterns that may match every
	// account but a few (aws.LeavesEveryOtherAccount). So an alternative
	// nothing else pins is not known to be anyone on AWS, as one under a
	// condition of its own that was not read is not (decide).
	DeniedUnread bool
}

// Spared is one Deny of a policy that spares AWS principals by
// alternatives on the tenancy claims alone (Facts.Spared): the number of
// its grant, which the classifier reads nothing of and gives back on the
// populations it holds (Population.SparedBy), and the alternatives, a
// caller it spares meeting one of them.
type Spared struct {
	Number       int
	Alternatives []aws.Spare
}

// ActsForTheAccountAlone reports whether issuer is a service that acts
// for the account's own resources alone, whatever the trust's conditions
// say: one a row records the role as passed to (aws.Passed), Lambda, EC2
// and ECS tasks, since IAM lets only the role's own account pass it; or
// one the table of linked workloads lists, where the role is the
// service-linked role AWS made for it (linked). Its requests carry this
// account in aws:SourceAccount, so the conditions on that key and
// aws:SourceArn are read against the account read (ShutOut, PinsUnread):
// by the classifier, and by whoever tells it them, through this one
// predicate.
func (f Facts) ActsForTheAccountAlone(issuer trust.IssuerRef) bool {
	name, ok := strings.CutPrefix(string(issuer), aws.ServiceIssuerPrefix)
	return ok && (aws.Passed(name) || f.linked(name))
}

// linked reports whether the role is the service-linked role AWS made for
// service, one the table of linked workloads lists (ServiceLinked): its
// own pages say what it uses that role for, and AWS Organizations' table
// of the services that work with it has no row for it; or one the table
// of standalone workloads lists, in an account AWS answered is in no
// Organization (InNoOrganisation), where every way its pages give it to
// act across accounts is closed. Every other service-linked role, and a
// role the account made that trusts one of those services at any other
// path, is a service like any other.
func (f Facts) linked(service string) bool {
	_, ok := aws.LinkedWorkloadOf(service)
	if _, alone := aws.StandaloneWorkloadOf(service); alone && f.InNoOrganisation && f.Organisation == "" {
		ok = true
	}
	return ok && f.ServiceLinked
}

// ActsForTheOrganisation reports whether issuer is a service that acts
// through its own role for the AWS Organization the account read is in
// (Organisation): one the table of organisation workloads lists, where the
// role is the service-linked role AWS made for it (ServiceLinked), in an
// account read in an Organization. Whoever makes it act through the role
// is in that Organization: the account itself, the Organization's
// management account, or a member account registered as the service's
// delegated administrator. The classifier places such a service's callers
// with that Organization, and whoever tells them reads it through this one
// predicate. The same role in an account read in no Organization, or
// where nobody said which, is a service like any other.
func (f Facts) ActsForTheOrganisation(issuer trust.IssuerRef) bool {
	name, ok := strings.CutPrefix(string(issuer), aws.ServiceIssuerPrefix)
	if !ok || !f.ServiceLinked || f.Organisation == "" {
		return false
	}
	_, listed := aws.OrganisationWorkloadOf(name)
	return listed
}

// HeldByStatement reports whether the conditions on aws:SourceAccount and
// aws:SourceArn of the statement a grant came from hold every request to
// the account read (aws.SourceReading.HoldsTo): false where nobody said
// which account was read, or no condition was read. A service the table of
// held workloads lists acts for the account's own resources by its
// statement where it does; one given its role by passing it acts for them
// by IAM's rule on passing wherever its statement does not shut it out
// (ShutOut) or pin an account nobody said was the one read (PinsUnread),
// so this alone says whether the statement is what holds it.
func (f Facts) HeldByStatement() bool {
	return f.Sources != nil && f.Sources.HoldsTo(f.Account)
}

// ShutOut reports whether the conditions on aws:SourceAccount and
// aws:SourceArn of the statement a grant came from admit no request from a
// resource of the account read (aws.SourceReading.ShutsOut), where it was
// said: their pins name only other accounts, or they need aws:SourceAccount
// present and refuse the account read in it. A service given its role by
// passing it, or acting through its service-linked role, then makes no
// request they admit, since it acts for the account's own resources alone.
func (f Facts) ShutOut() bool {
	return f.Sources != nil && f.Sources.ShutsOut(f.Account)
}

// PinsUnread reports whether a condition on aws:SourceAccount or
// aws:SourceArn of the statement a grant came from pins accounts where
// nobody said which account was read: whether the role's own account is
// among them, or the conditions shut it out, is not known.
func (f Facts) PinsUnread() bool {
	return f.Sources != nil && len(f.Sources.Pins) > 0 && f.Account == ""
}

// IssuerKind is how an issuer names a tenant. The zero value is
// NotSurveyed.
type IssuerKind int

const (
	// NotSurveyed: the census has no entry for the issuer.
	NotSurveyed IssuerKind = iota
	// Shared: one issuer for every tenant, which its tokens' claims name.
	Shared
	// PerTenant: the issuer URL itself names the tenant.
	PerTenant
)

// Established is whether a vendor sentence establishes a census fact, and
// which way. The zero value is Unverified, and every reader takes it the
// cautious way.
type Established int

const (
	// Unverified: no vendor sentence settles the fact either way.
	Unverified Established = iota
	// Yes: a vendor sentence establishes the fact.
	Yes
	// No: a vendor sentence establishes that the fact does not hold.
	No
)

// Tenancy is how a shared issuer's tokens name an owner. The census records
// the claims, the subject forms and the literals that never pin in one
// reading of the vendor's pages, so they are present or absent together;
// the character set and the case rule are facts of their own.
type Tenancy struct {
	// Claims are the claims whose single value names a tenant. A claim not
	// listed names none.
	Claims []TenancyClaim
	// NotTenancy are claims that look as if they name a tenant and do not.
	// A name ending in * stands for every claim that begins with the text
	// before it. A claim listed here never pins, whatever Claims says of it.
	NotTenancy []trust.ClaimKey
	// SubjectForms are the forms of sub that lead with a tenant. A subject
	// led by anything else names none.
	SubjectForms []SubjectForm
	// NeverPin are leading literals whose subjects name no tenant of the
	// token's own, as GitHub's job_workflow_ref, which names the called
	// workflow rather than the caller.
	NeverPin []string
	// OwnerCharacters are the characters an owner's name may hold. Empty
	// when no vendor sentence states them, and then no delimiter can be
	// shown to end an owner, so no subject pins.
	OwnerCharacters []CharRange
	// RepositoryCharacters are the characters a repository's name may hold.
	// Empty when no vendor sentence states them, and then any character may
	// stand in a repository's place.
	RepositoryCharacters []CharRange
	// NamesIgnoreCase is true only when a vendor sentence says owners'
	// names are unique regardless of case; otherwise names compare exactly,
	// which can only leave a declared owner unmatched.
	NamesIgnoreCase bool
	// NamesCaseKnown is true when a vendor sentence settles whether owners'
	// names are unique regardless of case, either way. While it is false, a
	// declared name that differs from a pinned one in ASCII letter case
	// alone may be the same owner or another, and the pin's place is not
	// known.
	NamesCaseKnown bool
}

// TenancyClaim is one claim whose single value names a tenant.
type TenancyClaim struct {
	Claim trust.ClaimKey
	// Scope is the tenant the value names. A claim with no scope names none.
	Scope Scope
	// Kind is whether the value is a name or an id, which is how an owner
	// is declared.
	Kind Kind
	// Recyclable is whether a value can be released and pass to someone
	// else, whose tokens a pin on it would then admit. Unverified reads as
	// yes, whatever the kind: an id no sentence calls immutable may be
	// reused for all anyone has read.
	Recyclable Established
}

// SubjectForm is one way an issuer spells sub with a tenant at its head: a
// leading literal, then the tenant's parts in order, each ended by its
// delimiter.
type SubjectForm struct {
	Lead  string
	Scope Scope
	Parts []Part
}

// Part is one part of a subject form's tenant: a name or an id, and the
// delimiter after it, one character. A delimiter the owner characters allow
// cannot end the part, and a form that holds one pins nothing.
type Part struct {
	Kind      Kind
	Delimiter string
}

// CharRange is the characters from First to Last, both included.
type CharRange struct {
	First, Last rune
}

// Tenant is what a per-tenant issuer's URL names, as the census matched it
// against the issuer's pattern.
type Tenant struct {
	// Value is the tenant the URL spells, empty when it spells none.
	Value string
	Kind  Kind
	// Recyclable is whether the tenant's name can pass to another customer,
	// which would put that customer behind the same issuer URL. Unverified
	// reads as yes.
	Recyclable Established
	Membership Membership
}

// Membership is whether a per-tenant issuer's tenant is closed to strangers.
// The zero value is MembershipUnverified.
type Membership int

const (
	// MembershipUnverified: no vendor sentence says the tenant's owner
	// decides who obtains its tokens.
	MembershipUnverified Membership = iota
	// Controlled: the tenant's owner decides who obtains its tokens.
	Controlled
	// OpenToAnyone: the census lists this tenant as one anyone can join.
	OpenToAnyone
)

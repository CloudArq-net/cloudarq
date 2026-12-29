package ring

import (
	"strconv"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
)

// Place is where one population of a grant lands: one of the five rings,
// ordered from the outermost, or one of the two lines beside them. The zero
// value is Anyone, so a place nobody computed can never read as a nearer one.
type Place int

const (
	// Anyone is anyone at all, people with no account anywhere included.
	Anyone Place = iota
	// Platform is anyone who can hold an account on the issuer's platform.
	Platform
	// Outsider is one named tenant the user has not declared as theirs.
	Outsider
	// Yours is a tenant the user declared as theirs.
	Yours
	// People is the sign-ins of a SAML provider the user declared as its
	// own.
	People
	// SAML is the sign-ins of a SAML provider nobody declared: who it signs
	// in is set in the provider's metadata, which a trust policy does not
	// carry. It sits beside the rings, never among them.
	SAML
	// Service is an AWS service a grant lets assume the role: who can make
	// it act, or receives its session, is not read, and some services hand
	// the session to identities outside IAM. It sits beside the rings, never
	// among them.
	Service
)

var placeNames = [...]string{"anyone", "platform", "outsider", "yours", "people", "saml", "service"}

// String is the place's id in the answer's vocabulary.
func (p Place) String() string { return name(placeNames[:], int(p), "place") }

// Ring reports whether the place is one of the five rings rather than a
// line beside them.
func (p Place) Ring() bool { return p >= Anyone && p <= People }

// State is how certain a place is: exact for the document as read and no
// more, since what can narrow a ring from outside the document (an
// organisation's policies, whether a provider exists) is listed apart. The
// zero value is StateUnknown, which never claims a certainty nobody showed.
type State int

const (
	// StateUnknown is a place that rests on a fact nobody verified, a
	// constraint the engine could not read, or a population the document
	// does not reveal.
	StateUnknown State = iota
	// StateExact is a place that follows from verified facts and from
	// constraints read exactly.
	StateExact
)

var stateNames = [...]string{"unknown", "exact"}

// String is the state's id in the answer's vocabulary.
func (s State) String() string { return name(stateNames[:], int(s), "state") }

// Basis is what decided a population's place, which is what its sentence
// says. The zero value is IssuerNotSurveyed, the basis of the outermost
// place.
type Basis int

const (
	// IssuerNotSurveyed: the census has not surveyed the issuer, so whether
	// its tokens need an account was not determined. Anyone, unknown.
	IssuerNotSurveyed Basis = iota
	// TokensWithoutAccount: the issuer mints tokens to people with no
	// account anywhere, as an identity pool's guests. Anyone, unknown.
	TokensWithoutAccount
	// AccountNotVerified: no vendor sentence establishes that the issuer's
	// tokens need an account. Anyone, unknown.
	AccountNotVerified
	// AnyIssuer: the grant names no issuer and admits every issuer's
	// tokens, as the face of "*" on a web-identity action does. Anyone,
	// unknown.
	AnyIssuer
	// PrincipalNotModelled: the parser cannot say what kind of identity the
	// grant's principal names, a CanonicalUser, an AWS ARN of another
	// service or a principal it could not read, so the issuer the grant is
	// filed under bounds nobody. Anyone, unknown.
	PrincipalNotModelled
	// Unpinned: nothing the grant constrains names a tenant, so any account
	// holder on the platform can present a credential it admits.
	Unpinned
	// UnreadConstraint: a constraint that could name a tenant could not be
	// read, so whether it does is not known; or one is on a key that may be
	// of the principal's provider or of another, and may refuse every token
	// (aws.ProviderNotTold). Platform, unknown.
	UnreadConstraint
	// TenancyNotRecorded: the census does not record how the issuer's tokens
	// name a tenant, so none is read from them. Platform, unknown.
	TenancyNotRecorded
	// OpenTenant: the issuer names a tenant anyone can join, as Microsoft's
	// personal-account tenant. Platform, exact.
	OpenTenant
	// MembershipNotVerified: the issuer names a tenant, and no vendor
	// sentence establishes that the tenant's owner decides who obtains its
	// tokens. Platform, unknown.
	MembershipNotVerified
	// Pinned: a constraint confines every credential admitted to named
	// owners. Outsider or yours.
	Pinned
	// ControlledTenant: the issuer itself names the tenant, whose owner
	// decides who obtains its tokens. Outsider or yours.
	ControlledTenant
	// SAMLProvider: one SAML provider signs the assertions. SAML sign-ins,
	// your people once declared, or a named outsider once answered not
	// yours.
	SAMLProvider
	// AccountSAMLProviders: the face of "*" on sts:AssumeRoleWithSAML, which
	// AWS limits to the SAML providers in the role's own account. SAML
	// sign-ins.
	AccountSAMLProviders
	// ServicePrincipal: one AWS service is the principal. Cloud services.
	ServicePrincipal
	// AnyService: the face of "*" on sts:AssumeRole alone, which admits
	// every AWS service. Cloud services.
	AnyService
	// ServiceIntermediary: one AWS service the parser's table of
	// intermediaries lists is the principal, and AWS documents it as
	// assuming a role for identities outside IAM, as IAM Roles Anywhere does
	// for whoever holds a certificate its trust anchor accepts. Who they are
	// is set in the service's own resources, which no trust policy carries,
	// so the place is never exact. Cloud services.
	ServiceIntermediary
	// ServiceAccountWorkload: one AWS service the parser's table of
	// workloads lists is the principal, and AWS documents it as assuming a
	// role for a resource of the account's own, a Lambda function or an EC2
	// instance, given the role by whoever passes it, which AWS confines to
	// the role's own account, among any other uses AWS documents for it; or
	// one the table of held workloads lists: ECS tasks, given the role by
	// passing it as those are; AWS Config, Amazon Bedrock and the others,
	// where the statement's conditions on aws:SourceAccount and
	// aws:SourceArn hold every request to a resource of the account read,
	// among any other uses AWS documents for it; or one the table of linked
	// workloads lists, where the role is the service-linked role AWS made
	// for it (Facts.ServiceLinked). EC2, Lambda and ECS given the role by
	// passing it, and a service acting through its service-linked role, are
	// placed so whatever the statement writes, but for a condition naming
	// accounts where nobody said which account was read, which may name
	// none but others (Facts.PinsUnread), and for conditions naming only
	// other accounts than the one read, or needing aws:SourceAccount
	// present and refusing the one read in it, under which the grant admits
	// nobody (Facts.ShutOut). Any other service handed the role is placed so
	// only where every condition of the statement was read and none may
	// name anybody else (Facts.Besides, Facts.Sources). Which resources,
	// and who can pass the role or make them act, is not read, so the place
	// is never exact. Cloud services.
	ServiceAccountWorkload
	// ServiceOrganisationWorkload: one AWS service is the principal, the
	// account read is in an AWS Organization, and the service acts through
	// the role for that Organization (Facts.ActsForTheOrganisation): the
	// role is the service-linked role AWS made for one the parser's table
	// of organisation workloads lists, or a condition on aws:SourceOrgID
	// holds one handed its role to that Organization. It is pinned to the
	// Organization as an aws:PrincipalOrgID condition naming it pins an AWS
	// principal. Whoever makes a service act through the role AWS made for
	// it is in that Organization, though who in it is not read; a condition
	// says nothing of who makes the service act, so one handed its role is
	// placed on ServiceAccountWorkload beside this. Or the principal is no
	// service but the role AWS made for one in the account that manages
	// that Organization, which that service alone acts through
	// (Facts.OrganisationRole). Outsider or yours.
	ServiceOrganisationWorkload
	// CallersNotFollowed: an AWS principal's alternative pinned to an
	// account or an organisation of the user's, whose callers are
	// themselves principals someone may become: a role, by its trust; the
	// account's root, whose grant any principal of the account its own
	// policies let use; a principal of an account or an organisation no read
	// followed. Who can act as them is not followed to the user's own, or
	// was followed to someone outside, so nothing read rules out anyone at
	// all. Anyone, unknown. Placed by Placement.NotFollowed, never by the
	// classifier, which reads one grant and no other principal's trust.
	CallersNotFollowed
)

var basisNames = [...]string{
	"issuer-not-surveyed", "tokens-without-account", "account-not-verified", "any-issuer",
	"principal-not-modelled", "unpinned", "unread-constraint", "tenancy-not-recorded", "open-tenant",
	"membership-not-verified", "pinned", "controlled-tenant",
	"saml-provider", "account-saml-providers", "service-principal", "any-service", "service-intermediary",
	"service-account-workload", "service-organisation-workload", "callers-not-followed",
}

// String is the basis's id in the answer's vocabulary.
func (b Basis) String() string { return name(basisNames[:], int(b), "basis") }

// Ground is what binds a service a population lets in to the role's own
// account, kept apart from the basis: the basis decides the place, which
// a reader may count by, and the ground says what the reading of a
// service rests on, so a reader can count by either. One rule decides it
// for every service (classifier.service). The zero value is GroundNotRead.
type Ground int

const (
	// GroundNotRead: nothing read binds the service to the role's own
	// account: the trust binds it by no condition of its own, no row
	// records that the role is passed to it, and the role is not the
	// service-linked role of a service the table of linked workloads
	// lists; and no population but a service's is bound by anything this
	// type names.
	GroundNotRead Ground = iota
	// PassRule: IAM's rule that a role can be passed only to a service of
	// its own account, which binds a service a row records the role as
	// passed to (aws.Passed), whatever the statement letting it in writes,
	// where the trust binds it by no condition of its own: Lambda's
	// functions, EC2's instances and ECS tasks, each on basis
	// ServiceAccountWorkload, or ServicePrincipal where the place is not
	// proven (Facts.PinsUnread). Who passes the role, or makes the service
	// act, is not read.
	PassRule
	// TrustCondition: the trust binds the service to the account read by a
	// condition of its own (Facts.Bound), whatever service it is: the
	// statement's conditions on aws:SourceAccount and aws:SourceArn hold
	// every request to a resource of that account, or a Deny of the policy
	// refuses every request of the service that is not for one. The basis
	// is decided apart: ServiceAccountWorkload for a service a row records
	// the role as passed to, and for one the table of held workloads lists
	// held by its own statement's conditions; the basis it would have
	// otherwise, a Deny moving none.
	TrustCondition
	// ServiceLinked: the role is the service-linked role AWS made for the
	// service (Facts.ServiceLinked), and the table of linked workloads
	// lists it as acting through that role for the account's own resources
	// alone, where neither a condition of the trust nor IAM's rule on
	// passing binds it: on basis ServiceAccountWorkload, or ServicePrincipal
	// where the place is not proven (Facts.PinsUnread). IAM keeps the
	// role's path for AWS and lets nobody in the account edit its trust,
	// and AWS Organizations gives the service no trusted access, through
	// which an Organization's management account or a delegated
	// administrator would make it act. Who makes it act is not read.
	ServiceLinked
)

var groundNames = [...]string{"not-read", "pass-rule", "trust-condition", "service-linked"}

// String is the ground's id in the answer's vocabulary.
func (g Ground) String() string { return name(groundNames[:], int(g), "ground") }

// Outcome says whether a grant is placed at all.
type Outcome int

const (
	// Placed: the grant lets someone in, and Places says where they are.
	Placed Outcome = iota
	// Refused: the grant is a Deny. A refusal is in no ring and never
	// subtracted from an Allow's set, because what it takes away is not a
	// set the lattice can take away; a population of an Allow it refuses
	// whole is left out instead (Placement.Without).
	Refused
	// Nobody: the grant admits no token, provably, or Denies of its policy
	// refuse every population of it (Placement.Denied).
	Nobody
)

var outcomeNames = [...]string{"placed", "refused", "nobody"}

// String is the outcome's id in the answer's vocabulary.
func (o Outcome) String() string { return name(outcomeNames[:], int(o), "outcome") }

// Population is where one alternative of a grant's admitted set lands. One
// alternative is one population, except the face of "*" that admits both
// the account's SAML providers and every AWS service, which is two.
type Population struct {
	// Term is the alternative's index in the admitted set's Terms.
	Term   int
	Place  Place
	State  State
	Basis  Basis
	Ground Ground
	Owners []Owner
	// Named are, of an AWS principal's alternative placed with the
	// Organization because a service acts through a role of its management
	// account (Through), the owners its own constraints and the Denies name,
	// that account among them; nil of any other. Nothing asks about them:
	// they are whom a finding names and a fix shuts out.
	Named []Owner
	// Through is the row of that service, nil where there is none.
	Through *aws.Workload
	// OwnerStarts are, for an alternative placed with the whole platform
	// because nothing it constrains names an owner, the starts of an
	// owner's name its subject writes and leaves to a wildcard: "acme" of
	// "repo:acme*", and "acme" and "beta" of "repo:acme*" or "repo:beta*".
	// Whoever registers a name beginning with one of them is admitted.
	// They are in byte order, each once, and none begins with another,
	// which admits every name it would. Nil when the subject writes none,
	// and for every other place.
	OwnerStarts []string
	// Bounded is set where the place rests on a value read only as a bound:
	// a value on the subject that holds a * or a ?, which AWS compares as
	// written under StringEquals, so the grant admits only a token whose
	// subject is that text, and may admit nobody. The place is an upper
	// bound, and its state unknown.
	Bounded bool
	// Doubts are the declared owners an unread constraint may leave a named
	// outsider's alternative to, in the order declared. Its state is unknown
	// while there is one.
	Doubts []Doubt
	// MayBe are, of a pinned alternative, the owners pinned that no
	// declaration names, each with a declaration that writes one form of
	// an owner alone and may be it, pinned in the other, and the rule it
	// may be by, in the order pinned and then declared. Whether the place
	// is known rests on more than these; they say only what the classifier
	// held each owner to.
	MayBe []MayBe
	// SparedBy are, of an AWS principal's alternative, the numbers of the
	// Denies of its policy (Facts.Spared) whose alternatives were read
	// beside its own constraints, in the order the facts give them: those
	// that pin it, and those whose alternatives settle no owner, which
	// leave it not known. Nil where no such Deny is.
	SparedBy []int
	// SparesNone is set where the pins of those Denies and the
	// alternative's own leave no account and no organisation a caller of
	// every one could be of, a caller belonging to one account and to one
	// organisation at most, or where one of those Denies spares none of the
	// values the alternative admits: every caller it admits is one a Deny
	// refuses.
	SparesNone bool
	// RefusedBy are the numbers of the Denies that refuse the alternative
	// whole, where SparesNone is set, in no order, and nil otherwise: each
	// that does it by itself, or, where none does, those that do it
	// together. One that may spare a caller of the alternative by a value
	// that settles no owner is never one.
	RefusedBy []int
	// Together is set where no Deny of RefusedBy does it by itself.
	Together bool
	// DeniesNarrow is set where those Denies change who the alternative is
	// pinned to: its owners are not the ones its own constraints name. It
	// does not turn on what is declared.
	DeniesNarrow bool
	// OwnUnread is set where those Denies pin the alternative and one of its
	// own conditions was not read: that condition is then why an owner is
	// not proven to get in (Owner.Unproven), and otherwise which accounts an
	// organisation holds, which was not read.
	OwnUnread bool
	// DeniedUnread is set on an alternative nothing pins that is placed
	// with anyone on AWS, not known, because whom a Deny of its policy
	// leaves was not read (Facts.DeniedUnread), or it spares by an
	// alternative that settles no owner, and for nothing else: every
	// constraint of its own was read.
	DeniedUnread bool
}

// MayBe is a declaration of one form of an owner alone that may be an
// owner pinned in the other, and the rule by which it may.
type MayBe struct {
	Owner       Owner
	Declaration Declaration
	By          Form
}

// Form is the rule by which a declaration of one form of an owner alone
// may be an owner pinned in the other: ByIDAlone, an owner declared by its
// id alone, which says nothing of a name pinned; ByNameAlone, an owner
// declared by its name alone, which says nothing of an id pinned.
type Form int

const (
	ByIDAlone Form = iota + 1
	ByNameAlone
)

// Placement is where a grant lands.
type Placement struct {
	Outcome Outcome
	// Places is where a placed grant lands: the outermost ring its
	// populations reach, and the line beside the rings of each population
	// that is on one. In the rings' order, then SAML before services.
	Places []Place
	// State is exact when every place named is reached by a population
	// whose own place is exact.
	State State
	// Owners are the owners the populations at those places name, sorted.
	Owners []Owner
	// Populations is every alternative's own place, in term order.
	Populations []Population
	// MintsNone is set on a grant placed with nobody whose set admits
	// someone: nothing the issuer presents satisfies any alternative of it,
	// since the census's facts show no subject is any text it holds sub to,
	// or since its statement's conditions on aws:SourceAccount and
	// aws:SourceArn need a key both absent and present, share no account,
	// or, for a service given the role by passing it or acting through its
	// service-linked role, name only accounts other than the one read, or
	// need aws:SourceAccount present and refuse the one read in it
	// (Facts.ShutOut).
	MintsNone bool
	// Denied is set on a grant placed with nobody because Denies of its
	// policy refuse every population of it (Without).
	Denied bool
}

// String renders a placement in one line whose bytes depend on the
// placement alone, for goldens and for the determinism gate.
func (p Placement) String() string {
	if p.Outcome != Placed {
		return p.Outcome.String()
	}
	places := make([]string, len(p.Places))
	for i, place := range p.Places {
		places[i] = place.String()
	}
	return strings.Join(places, "+") + " " + p.State.String() + renderOwners(p.Owners)
}

// String renders one population the way Placement renders a grant.
func (p Population) String() string {
	return strconv.Itoa(p.Term) + ": " + p.Place.String() + " " + p.State.String() + " " + p.Basis.String() + renderOwners(p.Owners)
}

func renderOwners(owners []Owner) string {
	if len(owners) == 0 {
		return ""
	}
	parts := make([]string, len(owners))
	for i, o := range owners {
		parts[i] = o.String()
	}
	return " [" + strings.Join(parts, "; ") + "]"
}

// name is an enumeration value's id, or the kind of value and its number
// when the value is none this package defines: a value no table holds is a
// defect, and printing it as a real one would hide it.
func name(names []string, i int, kind string) string {
	if i >= 0 && i < len(names) {
		return names[i]
	}
	return kind + "(" + strconv.Itoa(i) + ")"
}

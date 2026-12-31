package ring

import (
	"cmp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// subject is the claim an OIDC token names its subject by, the one the
// census's subject forms describe.
const subject trust.ClaimKey = "sub"

// Classify places one grant, given the facts for its issuer and its
// statement and the owners the user declared. A Deny is a refusal and
// an Allow that provably admits no token is nobody; an effect the parser
// could not read is placed as an Allow, since reading it as a Deny would
// report the role narrower than it is, and never exactly, since it may be a
// Deny that admits nobody. Every other grant has each alternative of its
// admitted set placed on its own, and lands at the outermost of them. An
// alternative nothing the issuer presents satisfies is left out, and a
// grant whose every alternative is so admits nobody, which its placement
// says.
func Classify(g trust.Grant, facts Facts, declared []Declaration) Placement {
	switch {
	case g.Effect == trust.Deny:
		return Placement{Outcome: Refused}
	case g.Admits.IsEmpty():
		return Placement{Outcome: Nobody}
	}
	c := classifier{grant: g, facts: facts}
	c.declared, c.notYours = answers(declared)
	var populations []Population
	minted := false
	for i, term := range g.Admits.Terms() {
		if c.mintsNone(term) {
			continue
		}
		minted = true
		for _, pop := range c.place(term) {
			pop.Term = i
			if g.Effect == trust.EffectUnknown {
				pop.State = StateUnknown
			}
			populations = append(populations, pop)
		}
	}
	if len(populations) == 0 {
		return Placement{Outcome: Nobody, MintsNone: !minted}
	}
	return outermost(populations)
}

// mintsNone reports whether nothing the issuer presents satisfies term:
// the statement's conditions on aws:SourceAccount and aws:SourceArn admit
// no request (aws.SourceReading.AdmitsNone), or none from a resource of
// the account read where the issuer is a service acting for no other
// account's (Facts.ActsForTheAccountAlone, Facts.ShutOut); or the issuer is
// an OIDC issuer whose tenancy the census records, and its subject is held
// to values the census's facts show no subject can be.
func (c *classifier) mintsNone(term eval.Term) bool {
	if c.facts.Sources != nil && c.facts.Sources.AdmitsNone() || c.facts.ActsForTheAccountAlone(c.grant.Issuer) && c.facts.ShutOut() {
		return true
	}
	issuer, t := c.grant.Issuer, c.facts.Tenancy
	switch {
	case t == nil || !c.facts.PrincipalModelled || issuer == "" || issuer == aws.AWSPrincipalIssuer:
		return false
	case aws.IsSAMLIssuer(issuer) || strings.HasPrefix(string(issuer), aws.ServiceIssuerPrefix):
		return false
	}
	return c.subject(term, t).none
}

// answers splits what the user said of owners into what the classifier
// places owners as the user's by, the owners declared and the memberships
// beside them, and the user's Nos, which settle owners as not theirs. What
// holds no No is returned whole.
func answers(said []Declaration) (declared, notYours []Declaration) {
	if !slices.ContainsFunc(said, func(d Declaration) bool { return d.NotYours }) {
		return said, nil
	}
	for _, d := range said {
		if d.NotYours {
			notYours = append(notYours, d)
		} else {
			declared = append(declared, d)
		}
	}
	return declared, notYours
}

// classifier is one grant being placed. Among the owners declared may be
// memberships (HeldMember), which declare nothing: no declaration of one
// names an owner, and one raises a doubt only as the account it holds
// would declared by hand, where that account is the user's (doubts).
// notYours are the user's Nos, kept apart from what is declared.
type classifier struct {
	grant    trust.Grant
	facts    Facts
	declared []Declaration
	notYours []Declaration
	// like is the rest of the name a pattern on the repository writes
	// after the owner's, as repositoryOwner reads it, in the alternative
	// being read, and "" where none does.
	like string
	// ofADeny is whether what is read is what a Deny spares by
	// (SparesOwners), not a condition of an Allow's own.
	ofADeny bool
}

// place is where one alternative of the admitted set lands. A principal the
// parser did not model is anyone's, whatever issuer its grant is filed
// under. The AWS parser's pseudo-issuers are recognised by its own
// predicates: a grant with no issuer stands for whoever its statement
// admits, a SAML provider's sign-ins and a service's callers are read from
// no trust policy, and an AWS principal's tenancy facts are the parser's.
// Every other issuer is an OIDC issuer the census may know, and its place
// is never exact beside a condition on a key of which it is not known
// whether it is the principal's provider's: the key may name nothing, and
// the condition then refuses every token, whichever claim it is of and
// whatever owner is pinned beside it. Only the user's own place stays as it
// is, since nobody else gets in whichever key it is.
func (c *classifier) place(term eval.Term) []Population {
	issuer := c.grant.Issuer
	switch {
	case !c.facts.PrincipalModelled:
		return []Population{{Place: Anyone, Basis: PrincipalNotModelled}}
	case issuer == "":
		return issuerless(c.facts.Issuerless)
	case aws.IsSAMLIssuer(issuer):
		return []Population{c.samlProvider()}
	case strings.HasPrefix(string(issuer), aws.ServiceIssuerPrefix):
		return c.service(issuer)
	case issuer == aws.AWSPrincipalIssuer:
		return []Population{c.awsPrincipal(term)}
	}
	pop := c.oidc(term)
	if pop.Place != Yours && slices.ContainsFunc(c.grant.Admits.Caveats(), aws.ProviderNotTold) {
		if pop.Basis == Unpinned {
			pop = Population{Place: Platform, Basis: UnreadConstraint}
		}
		pop.State = StateUnknown
	}
	return []Population{pop}
}

// service places a service's callers beside the rings, and never exactly:
// who can make a service act, or receives its session, is not in a trust
// policy. A service the parser's table of intermediaries lists, each of
// which AWS documents as assuming a role for identities outside IAM, is
// placed as that. A condition naming the account or the trust anchor it
// acts for would not change the state: it names nobody who receives the
// session, as a certificate holder does from IAM Roles Anywhere; the role
// AWS made for such a service lets in no such holder, and is read as any
// linked workload's. A service
// acting for the account's own resources alone (Facts.ActsForTheAccountAlone)
// is placed so whatever its statement writes, but for a condition naming
// accounts where nobody said which account was read (Facts.PinsUnread),
// which may name none but others, and then it is a service like any
// other; a statement whose conditions name only other accounts, or need
// aws:SourceAccount present and refuse the account read in it, admits none
// of its requests (mintsNone). Any other service the table of held
// workloads lists acts for them where the statement's conditions hold
// every request to the account read (Facts.HeldByStatement), and, where
// its row is Handed and the role was passed to it, where no condition of
// the statement says or may say that it acts for somebody else
// (Facts.actsForTheAccount); otherwise it is a service like any other. A
// service acting for the AWS Organization the account read is in, through
// its own role or by a condition (Facts.ActsForTheOrganisation), is
// placed with that Organization, as an aws:PrincipalOrgID condition naming
// it places an AWS principal: the user's once they declare it, another
// company's once they answer that it is not theirs, and a named outsider
// while they have said neither. That is all of it where the role is the
// one AWS made for the service, since whoever makes it act is in the
// Organization. A condition says whose resource the service acts for and
// not who makes it act, so a service one holds to the Organization is also
// placed as any other handed its role, whatever is said of the
// Organization.
//
// The ground is one rule for every service, apart from the place: where
// the trust binds the service to the account read by a condition of its
// own (Facts.Bound), the condition binds it; otherwise, where a row records
// that the role is passed to it (Facts.passed), IAM's rule on passing does,
// whatever the statement writes; otherwise, where the role is a linked
// workload's service-linked role, AWS's making it so does; otherwise
// nothing read binds it.
func (c *classifier) service(issuer trust.IssuerRef) []Population {
	name := strings.TrimPrefix(string(issuer), aws.ServiceIssuerPrefix)
	service := Population{Place: Service, Basis: ServicePrincipal}
	_, intermediary := aws.IntermediaryOf(name)
	organisation := c.facts.ActsForTheOrganisation(issuer)
	switch {
	case organisation, c.facts.actsForTheAccount(name):
		service.Basis = ServiceAccountWorkload
	case intermediary:
		service.Basis = ServiceIntermediary
	}
	pops := []Population{service}
	if organisation {
		pops = []Population{c.forTheOrganisation()}
		if !c.facts.ServiceLinked {
			pops = append(pops, service)
		}
	}
	ground := GroundNotRead
	switch {
	case c.facts.Bound:
		ground = TrustCondition
	case c.facts.passed(name):
		ground = PassRule
	case c.facts.linked(name):
		ground = ServiceLinked
	}
	for i := range pops {
		pops[i].Ground = ground
	}
	return pops
}

// forTheOrganisation is the place of a service acting for the AWS
// Organization the account read is in: pinned to that Organization.
func (c *classifier) forTheOrganisation() Population {
	organisation := Owner{Issuer: c.grant.Issuer, Namespace: NamespaceAWS, Scope: ScopeOrganisation, Kind: KindID, Value: c.facts.Organisation}
	return c.pinned([]pin{{owners: []Owner{organisation}}}, nil, subjectRead{}, ServiceOrganisationWorkload)
}

// issuerless places a grant that names no issuer by who its statement
// admits. Every AWS service assumes through sts:AssumeRole and every SAML
// provider of the role's own account through sts:AssumeRoleWithSAML; any
// other population, a value this package does not know among them, is every
// issuer's tokens, and an identity pool mints those to people with no
// account.
func issuerless(p aws.Population) []Population {
	switch p {
	case aws.AWSServices:
		return []Population{{Place: Service, Basis: AnyService}}
	case aws.AccountSAMLProviders:
		return []Population{{Place: SAML, Basis: AccountSAMLProviders}}
	case aws.AWSServicesAndAccountSAMLProviders:
		return []Population{{Place: SAML, Basis: AccountSAMLProviders}, {Place: Service, Basis: AnyService}}
	}
	return []Population{{Place: Anyone, Basis: AnyIssuer}}
}

// samlProvider places a SAML provider's sign-ins beside the rings, in the
// user's people once the user declares the provider, and with a named
// outsider once they answer that it is not theirs: the No of every owner
// moves its way in outward, and here into the rings, where another
// company's sign-ins are, rather than leaving it beside them unasked. Who
// the provider signs in is set in its metadata, which no trust policy
// carries, so the place is never exact.
func (c *classifier) samlProvider() Population {
	owner := Owner{Issuer: c.grant.Issuer, Namespace: NamespaceSAML, Scope: ScopeProvider, Kind: KindName, Value: string(c.grant.Issuer), Recyclable: true}
	pop := Population{Place: SAML, Basis: SAMLProvider}
	switch {
	case c.saidNotYours(owner):
		owner.NotYours = true
		pop.Place = Outsider
	case c.covered(owner):
		owner.Declared = true
		pop.Place = People
	}
	pop.Owners = []Owner{owner}
	return pop
}

// oidc places an OIDC issuer's alternative, outermost first: anyone when
// the census has not surveyed the issuer or does not show that its tokens
// need an account; then the tenant a per-tenant issuer's URL names; then
// the owners a shared issuer's claims pin.
func (c *classifier) oidc(term eval.Term) Population {
	switch {
	case c.facts.IssuerKind != Shared && c.facts.IssuerKind != PerTenant:
		return Population{Place: Anyone, Basis: IssuerNotSurveyed}
	case c.facts.AnonymousTokens == Yes:
		return Population{Place: Anyone, Basis: TokensWithoutAccount}
	case c.facts.AnonymousTokens != No:
		return Population{Place: Anyone, Basis: AccountNotVerified}
	case c.facts.IssuerKind == PerTenant:
		return c.tenant()
	}
	return c.shared(term)
}

// tenant places a per-tenant issuer's grant: a named outsider when the
// tenant's owner controls who obtains its tokens, the platform when anyone
// can join the tenant, and the platform, unknown, when neither is shown or
// the URL names no tenant. A tenant is recyclable unless a vendor sentence
// says its name never passes on.
func (c *classifier) tenant() Population {
	t := c.facts.Tenant
	switch {
	case t.Membership == OpenToAnyone:
		return Population{Place: Platform, State: StateExact, Basis: OpenTenant}
	case t.Membership != Controlled || t.Value == "":
		return Population{Place: Platform, Basis: MembershipNotVerified}
	}
	owner := Owner{Issuer: c.grant.Issuer, Namespace: NamespaceIssuer, Scope: ScopeTenant, Kind: t.Kind, Value: t.Value, Recyclable: t.Recyclable != No}
	return c.pinned([]pin{{owners: []Owner{owner}}}, nil, subjectRead{}, ControlledTenant)
}

// shared places a shared issuer's alternative by the owners its claims pin:
// the claims the census records as naming a tenant, through exact values,
// and the subject, through the forms the census records.
func (c *classifier) shared(term eval.Term) Population {
	t := c.facts.Tenancy
	if t == nil {
		return Population{Place: Platform, Basis: TenancyNotRecorded}
	}
	return c.decide(c.sharedReading(term, t))
}

// sharedReading is what a shared issuer's claims, and its subject, say of
// one alternative.
func (c *classifier) sharedReading(term eval.Term, t *Tenancy) reading {
	var r reading
	c.like = ""
	for _, claim := range t.Claims {
		if claim.Scope == ScopeNone || t.namesNoTenant(claim.Claim) {
			continue
		}
		pattern := patternOn(claim)
		if pattern == nil && c.ofADeny {
			pattern = c.repositoriesOf(t)
		}
		read := c.confine(term, claim.Claim, exactly(c.claimOwner(t, claim)), pattern)
		if s := eval.ShapeOf(term[claim.Claim]); patternOn(claim) == nil && s.Kind == eval.ShapeGlob {
			if owner, read := t.repositoryOwner(s.Text); read {
				c.like = s.Text[len(owner):]
			}
		}
		if set, present := term[claim.Claim]; claim.Scope == ScopeOwner && claim.Kind == KindID && (present || read.unread) {
			r.ownerIDs = append(r.ownerIDs, ownerIDRead{set: set, unread: read.unread})
		}
		r.add(claim.Claim, []naming{namingOf(claim.Scope, claim.Kind)}, read)
	}
	sub, namings := c.subject(term, t), t.subjectNamings()
	if sub.unread && slices.Contains(namings, naming{ScopeOwner, KindID}) {
		r.ownerIDs = append(r.ownerIDs, ownerIDRead{unread: true})
	}
	if set, present := term[subject]; present && !sub.unread {
		r.sub = subjectRead{eval.ShapeOf(set), sub.owners != nil}
		r.ownerIDs = c.idsWritten(t, r.sub.shape, r.sub.pins, r.ownerIDs)
	}
	r.add(subject, namings, sub)
	return r
}

// SparesOwners reports whether a Deny that refuses every token of a shared
// issuer but those that meet one of alternatives leaves only the owners its
// values name. Each alternative is read as a condition of an Allow's own
// asking for its values would be (sharedReading), and names owners where
// that pins them, every value of it, read exactly; a pattern on a
// repository's name names its owner where it writes the name through the
// slash that ends it (repositoriesOf). One that pins none, as a
// pattern an owner's name runs past or a claim that names no owner, spares
// whoever meets it; one read only as a bound, as a * StringNotEquals
// compares as written, is in doubt, and so spares anyone too.
//
// named is whether what it leaves is an owner named by a name or an id of
// its own, and not by the number of an enterprise or of a repository, which
// says nothing of whose it is: an owner's own, or the one a repository's
// name begins with.
func SparesOwners(issuer trust.IssuerRef, facts Facts, alternatives []aws.Spare) (leaves, named bool) {
	c := classifier{grant: trust.Grant{Issuer: issuer}, facts: facts, ofADeny: true}
	if facts.Tenancy == nil {
		return false, false
	}
	named = true
	for _, alt := range alternatives {
		r := c.sharedReading(eval.Term{alt.Claim: alt.Values}, facts.Tenancy)
		if len(r.pins) == 0 || r.unread || r.bounded || r.caseOpen {
			return false, false
		}
		named = named && slices.ContainsFunc(r.pins, func(p pin) bool {
			return !slices.ContainsFunc(p.owners, func(o Owner) bool {
				return o.Scope != ScopeOwner && (o.Scope != ScopeRepository || o.Kind != KindName)
			})
		})
	}
	return true, named
}

// repositoriesOf reads the literal prefix of a pattern on a repository's
// name for the owner it writes whole: an owner's name holds no slash, so
// what begins with acme/ is acme's. An Allow's own pattern there is left
// unread (patternOn), as every release has read it.
func (c *classifier) repositoriesOf(t *Tenancy) func(string) confinement {
	return exactly(func(prefix string) []Owner {
		owner, read := t.repositoryOwner(prefix)
		if !read {
			return nil
		}
		return []Owner{{Issuer: c.grant.Issuer, Namespace: c.facts.Namespace, Scope: ScopeOwner, Kind: KindName, Value: owner, Recyclable: true}}
	})
}

// awsPrincipal places an AWS principal's alternative by the tenancy facts
// the parser keeps for its pseudo-issuer: an account or an organisation an
// exact value names, or an ARN whose prefix runs through the account's
// closing colon; anyone with an AWS account, not known, where a value or a
// pattern on a tenancy claim settles none, as awsReading says; otherwise
// anyone with an AWS account. The Denies of its policy that spare AWS
// principals by alternatives on those claims alone pin it as its own
// constraints would (spared), and say so on the population. A Deny makes no
// answer more certain than the Allow alone does: the population is no more
// exact than the alternative's own constraints leave it, and where those
// hold it to owners, or one of its own conditions was not read, an owner that
// only those Denies name is not proven to get in (Owner.Unproven). So where
// its own pins hold it to owners declared as the user's, a No about one that
// is not proven says nothing of who gets in: it stays the user's, not known.
//
// An alternative held to the role AWS made for a service in the account that
// manages the Organization the account read is in (Facts.OrganisationRole)
// lets in that service, acting for that Organization, and is placed as the
// service's own role is (ServiceOrganisationWorkload), whatever else narrows
// it: but where that account is said not to be the user's, and the
// Organization is not said to be another's, it is that account's. Where the
// Organization is said not to be the user's and that account is, it is not
// known: the service acts there for that account or for a member account
// registered to manage it, and whether any is registered is not read.
func (c *classifier) awsPrincipal(term eval.Term) Population {
	r := c.awsReading(term)
	pop := c.decide(r)
	if role := c.facts.OrganisationRole(term); role != nil {
		acting := c.forTheOrganisation()
		if acting.Owners[0].NotYours || !slices.ContainsFunc(pop.Owners, func(o Owner) bool { return o.NotYours && o.Value == c.facts.ManagedBy }) {
			if acting.Owners[0].NotYours && slices.ContainsFunc(pop.Owners, func(o Owner) bool { return o.Declared && o.Value == c.facts.ManagedBy }) {
				acting.State = StateUnknown
			}
			acting.Named, acting.Through, r.alone = pop.Owners, role, nil
			pop = acting
		}
	}
	pop.SparedBy, pop.SparesNone, pop.DeniesNarrow = r.sparedBy, r.sparesNone, r.deniesNarrow
	pop.RefusedBy, pop.Together, pop.OwnUnread = r.refusedBy, r.together, r.ownDoubt
	if r.alone == nil {
		return pop
	}
	if r.alone.State == StateUnknown && !r.alone.DeniedUnread {
		pop.State = StateUnknown
	}
	own, proven := pin{owners: r.alone.Owners}, false
	for i := range pop.Owners {
		o := &pop.Owners[i]
		o.Unproven = (own.owners != nil || r.ownDoubt) && !own.names(o.Value)
		proven = proven || !o.Declared && !o.Unproven
	}
	if own.owners != nil && !proven && pop.Place == Outsider {
		pop.Place, pop.State = Yours, StateUnknown
	}
	return pop
}

// awsReading is what the tenancy claims of an AWS principal say of one
// alternative. A value of one of them, or a pattern's literal prefix, that
// settles no tenant (aws.TenantOfValue, aws.TenantOfPrefix) is a
// constraint left unread, never one read that pins nothing. AWS, on its
// page of account identifiers
// (https://docs.aws.amazon.com/accounts/latest/reference/manage-acct-identifiers.html),
// read 20 December 2026: "AWS assigns the following unique identifiers to
// each AWS account:", the first "A 12-digit number, such as 012345678901,
// that uniquely identifies an AWS account." So a caller does not choose
// the account it belongs to, and a pattern that does not write one whole
// holds callers to the accounts it may match, which nobody named and which
// may be the user's own, not to anyone with an AWS account. AWS, on the
// global condition keys page
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html),
// read the same day, lists aws:PrincipalAccount and aws:PrincipalOrgID
// among the sensitive condition keys: "The use of wildcards in these
// condition keys does not have any valid use cases, even with a substring
// of the key value with a wildcard. This is because the wildcard might
// match the condition key to any value, which could pose a security
// risk." Of aws:PrincipalArn, the same page writes each value it holds as
// an ARN whose account is that id, "arn:aws:iam::123456789012:role/role-name"
// for a role; and the condition operators page
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html),
// read the same day, gives StringLike as "Case-sensitive matching. The
// values can include multi-character match wildcards (*) and
// single-character match wildcards (?) anywhere in the string.", so a
// wildcard before the account may run across the colons that would place
// it, and a prefix in another case than AWS writes an ARN may match no
// value at all. So an ARN pattern settles an account only where its
// literal prefix runs through the account's closing colon, and an account
// or an organisation only an exact value that is its id; whatever else is
// written on one of the three, the place is not known. A wildcard over the
// whole account, as "arn:aws:iam::*:role/deploy", is one such pattern: the
// prefix settles nothing, and what may hold the account's field is not
// read.
func (c *classifier) awsReading(term eval.Term) reading {
	var r reading
	for _, claim := range aws.TenancyClaims() {
		value := settles(func(v string) []Owner { return c.awsOwner(aws.TenantOfValue(claim, v)) })
		prefix := settles(func(p string) []Owner { return c.awsOwner(aws.TenantOfPrefix(claim, p)) })
		scope, _ := awsScopeOf(aws.ScopeNamedBy(claim))
		names := []naming{{scope, KindID}}
		r.add(claim, names, c.confine(term, claim, value, prefix))
	}
	c.orgPaths(&r)
	c.spared(&r, term)
	return r
}

// spared reads, beside an AWS principal's alternative, each Deny of its
// policy that spares AWS principals by alternatives on the tenancy claims
// alone (Facts.Spared), as one more constraint of the alternative: a caller
// it lets in meets an alternative of every such Deny, since "An explicit
// deny in either of these policies overrides the allow."
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html).
// Whom a Deny spares is read only inside whom the alternative admits, under
// every name they may have where only another lets them in (aws.AnyName). A
// Deny whose every alternative settles owners (spareOwners) is a pin to
// all of them, as a condition of the alternative's own naming them would
// be, or, where it spares none the alternative admits, refuses every caller
// of it (sparesNone); one whose alternative settles none, as a pattern over
// the account does, is a constraint left unread, which leaves the
// alternative not known where nothing else pins it, and may name an owner
// declared as the user's where something does. The pins then name only the
// owners that let a caller in (leaveTogether).
func (c *classifier) spared(r *reading, term eval.Term) {
	own, ownUnread, before := len(r.pins), r.unread, *r
	term = aws.AnyName(c.grant, term)
	var pinnedBy []int
	for _, d := range c.facts.Spared {
		r.sparedBy = append(r.sparedBy, d.Number)
		var owners []Owner
		settled := true
		for _, alt := range d.Alternatives {
			found, all := c.spareOwners(alt, term)
			owners, settled = append(owners, found...), settled && all
		}
		switch {
		case !settled:
			for _, alt := range d.Alternatives {
				scope, _ := awsScopeOf(aws.ScopeNamedBy(alt.Claim))
				r.add(alt.Claim, []naming{{scope, KindID}}, confinement{unread: true, doubt: UnreadConstraint})
			}
			r.deniedUnread = !ownUnread
		case owners == nil:
			r.sparesNone, r.refusedBy = true, append(r.refusedBy, d.Number)
		default:
			pinnedBy = append(pinnedBy, d.Number)
			// each owner once: many values may name one, as the roles of an
			// account do
			r.add(d.Alternatives[0].Claim, nil, confinement{owners: distinct(owners)})
		}
	}
	if len(r.pins) > own {
		alone, pins := ownersOf(r.pins[:own]), r.pins
		if len(r.pins) > 1 {
			r.leaveTogether()
		}
		if r.sparesNone {
			r.refusers(pins[:own], pins[own:], pinnedBy)
		}
		r.deniesNarrow = !slices.Equal(alone, ownersOf(r.pins))
		// last, since it marks the owners it reads as declared
		pop := c.decide(before)
		r.alone, r.ownDoubt = &pop, ownUnread || c.requestUnread()
	}
}

// ownersOf are the owners pins name, each once, in one order.
func ownersOf(pins []pin) []Owner {
	var out []Owner
	for _, p := range pins {
		out = append(out, p.owners...)
	}
	return distinct(out)
}

// leaveTogether holds the pins of an alternative, its own and its policy's
// Denies', to the owners that let a caller in. A caller belongs to one
// account, and to one organisation at most: "A member account can belong to
// only one organization at a time."
// (https://docs.aws.amazon.com/organizations/latest/userguide/orgs_getting-started_concepts.html,
// read 22 December 2026). So it meets every pin by one owner that is in all
// of them, or by an account and an organisation that are in all of them
// between the two, neither alone; which accounts an organisation holds is
// not read. An owner that is neither lets nobody in, and no pin names it:
// an account a Deny spares beside the organisation the alternative asks
// for is one. Where none is left, the Denies refuse every caller the
// alternative admits (sparesNone), and the caller leaves the population out
// as a Deny refusing it whole.
func (r *reading) leaveTogether() {
	pins, read := make([]pin, len(r.pins)), map[string]bool{}
	for i, p := range r.pins {
		pins[i].caseOpen = p.caseOpen
		for _, o := range p.owners {
			if r.letsIn(o, read, false) {
				pins[i].owners = append(pins[i].owners, o)
			}
		}
		if pins[i].owners == nil {
			r.sparesNone = true
			return
		}
	}
	r.pins = pins
}

// refusers sets which of the Denies that leave an alternative nobody refuse
// it, given the alternative's own pins and each Deny's, and the numbers of
// those: each that by itself spares no owner a caller the own pins let in may
// be of; or, where none does, those that do it together, without one that
// spares every owner an own pin names, which takes nothing from that pin.
func (r *reading) refusers(own, denies []pin, numbers []int) {
	mine, read := reading{pins: own}, map[string]bool{}
	for i, d := range denies {
		if !slices.ContainsFunc(d.owners, func(o Owner) bool { return mine.letsIn(o, read, true) }) {
			r.refusedBy = append(r.refusedBy, numbers[i])
		}
	}
	if r.refusedBy != nil {
		return
	}
	r.together = true
	for i, d := range denies {
		if !slices.ContainsFunc(own, func(p pin) bool {
			return !slices.ContainsFunc(p.owners, func(o Owner) bool { return !d.names(o.Value) })
		}) {
			r.refusedBy = append(r.refusedBy, numbers[i])
		}
	}
}

// letsIn reports whether being of o lets a caller in, as leaveTogether says:
// every pin names o, or every one names o or another a caller may be of
// beside it, which not every one names; or, where beside is set, whether a
// caller of o may get in at all, whether or not o is why, as one of an
// organisation every pin names may be. It is one answer for every owner of
// a scope the same pins name, which read keeps by those pins, so that Denies
// that each list many are not read again for each owner they list.
func (r *reading) letsIn(o Owner, read map[string]bool, beside bool) bool {
	at := r.without(o.Value, o.Value)
	if at < 0 {
		return true
	}
	of := []byte{byte(o.Scope)}
	for _, p := range r.pins {
		named := byte(0)
		if p.names(o.Value) {
			named = 1
		}
		of = append(of, named)
	}
	if in, known := read[string(of)]; known {
		return in
	}
	in := false
	for _, other := range r.pins[at].owners {
		if other.Scope != o.Scope && r.without(o.Value, other.Value) < 0 && (beside || r.without(other.Value, other.Value) >= 0) {
			in = true
			break
		}
	}
	read[string(of)] = in
	return in
}

// without is the first pin that names neither a nor b, ids of accounts or
// organisations, -1 where each names one.
func (r *reading) without(a, b string) int {
	for i, p := range r.pins {
		if !p.names(a) && !p.names(b) {
			return i
		}
	}
	return -1
}

// names reports whether the pin names the account or the organisation whose
// id is id: no id of the one is an id of the other.
func (p pin) names(id string) bool {
	for i := range p.owners {
		if p.owners[i].Value == id {
			return true
		}
	}
	return false
}

// spareOwners are the owners one alternative of a Deny spares callers by
// (aws.Spare): for each value it lists, the tenant an exact value names,
// or a pattern's literal prefix settles, as the alternative's own
// constraints are read. settled is false where one of them settles none,
// since the callers it spares are then ones nothing names. A value that
// shares nothing with what term, the Allow's alternative, admits of the claim
// spares none of its callers, and is left out: read as a pattern, a value is
// itself, or more where it holds a wildcard's letter. Of callers of one
// account a value of another spares none, and the first of theirs settles
// it. An account that term refuses by another claim is left out where that
// claim pins the accounts (leaveTogether), and stays beside a pattern that
// settles none.
func (c *classifier) spareOwners(alt aws.Spare, term eval.Term) (owners []Owner, settled bool) {
	admitted := term[alt.Claim]
	only, one := aws.TenantOfPrefix(alt.Claim, eval.LiteralPrefix(eval.ShapeOf(admitted).Text))
	shape := eval.ShapeOf(alt.Values)
	members := []eval.Shape{shape}
	if shape.Kind == eval.ShapeUnion {
		members = shape.Members
	}
	for _, m := range members {
		if admitted != nil && m.Text != "" && !aws.MayShare(admitted, m.Text) {
			continue
		}
		var found []Owner
		switch m.Kind {
		case eval.ShapeExact:
			found = c.awsOwner(aws.TenantOfValue(alt.Claim, m.Text))
		case eval.ShapeGlob:
			found = c.awsOwner(aws.TenantOfPrefix(alt.Claim, eval.LiteralPrefix(m.Text)))
		}
		if found == nil {
			return nil, false
		}
		if one && found[0].Value != only.ID {
			continue
		}
		owners = append(owners, found...)
		if one {
			break
		}
	}
	return owners, true
}

// orgPaths adds what the statement's conditions on aws:PrincipalOrgPaths say
// of the organisation a caller belongs to, which the grant's set leaves
// unread and the parser reads from the statement's own bytes, once for
// every grant of it, as the facts carry it, and nil reads nothing of: each
// condition that requires an organisation is a pin to it, as an exact
// aws:PrincipalOrgID is; and a condition whose values may name an
// organisation and settle none is a constraint left unread that may name
// only an organisation whose id begins as one of them is written, or one
// a value beside them runs through whole; beside a pin, a condition under
// a form that pins nothing may name what its values do, as the parser
// reads it, since the key is present there. The set
// moves nowhere: the key stays unread in it, and an Unknown on it in the
// term, where AWS fills it.
func (c *classifier) orgPaths(r *reading) {
	paths := c.facts.Paths
	if paths == nil {
		return
	}
	for _, tenants := range paths.Pins {
		var owners []Owner
		for _, t := range tenants {
			owners = append(owners, c.awsOwner(t, true)...)
		}
		r.add(aws.OrgPathsClaim, nil, confinement{owners: owners})
	}
	if paths.Starts != nil || paths.Names != nil {
		r.add(aws.OrgPathsClaim, []naming{{ScopeOrganisation, KindID}}, confinement{unread: true, doubt: UnreadConstraint})
		u := &r.unreadClaims[len(r.unreadClaims)-1]
		u.starts, u.ids, u.limited = paths.Starts, paths.Names, true
	}
}

// UnreadBesidePins reports whether alternative term of g, read under facts,
// holds a constraint the classifier did not read beside constraints that
// pin it: there, as decide says, whether a named outsider is exact depends
// on what the user declares, as well as on where the alternative lands.
func UnreadBesidePins(g trust.Grant, facts Facts, term int) bool {
	terms := g.Admits.Terms()
	if term < 0 || term >= len(terms) {
		return false
	}
	c := classifier{grant: g, facts: facts}
	var r reading
	switch {
	case g.Issuer == aws.AWSPrincipalIssuer:
		r = c.awsReading(terms[term])
	case facts.Tenancy != nil:
		r = c.sharedReading(terms[term], facts.Tenancy)
	}
	return len(r.pins) > 0 && r.unread
}

// awsOwner is the owner an AWS tenant names: for an account, with the
// organisation a membership holds it in, as heldIn says.
func (c *classifier) awsOwner(t aws.Tenant, ok bool) []Owner {
	scope, known := awsScope(t)
	if !ok || !known {
		return nil
	}
	o := Owner{Issuer: c.grant.Issuer, Namespace: NamespaceAWS, Scope: scope, Kind: KindID, Value: t.ID}
	if scope == ScopeAccount {
		o.Organisation = c.heldIn(t.ID)
	}
	return []Owner{o}
}

// heldIn is the organisation the memberships declared hold account in
// (HeldIn).
func (c *classifier) heldIn(account string) string { return HeldIn(account, c.declared) }

// awsScopeOf is a scope of the parser's tenants in this package's words. A
// scope the parser adds later names no owner here until this names it.
func awsScopeOf(t aws.TenantScope) (Scope, bool) {
	switch t {
	case aws.AccountScope:
		return ScopeAccount, true
	case aws.OrganisationScope:
		return ScopeOrganisation, true
	}
	return ScopeNone, false
}

func awsScope(t aws.Tenant) (Scope, bool) { return awsScopeOf(t.Scope) }

// reading is what the constraints of one alternative say about who can
// satisfy them all: the pins, each confining every credential admitted to
// its owners, and whether a constraint that could pin went unread, with the
// basis of the doubt.
type reading struct {
	pins   []pin
	unread bool
	doubt  Basis
	starts []string
	// unreadClaims are the claims whose constraints went unread, each with
	// every way a value of it names an owner.
	unreadClaims []unreadClaim
	// bounded is set when a constraint was read only as a bound on whoever
	// its value names, which may be wider than any credential it admits.
	bounded bool
	// caseOpen is set when a constraint that could not be read holds a
	// value matched ignoring case, which admits whatever owners a reading
	// would find in every casing.
	caseOpen bool
	// ownerIDs are what the constraints on a claim whose value is an
	// owner's id say of it, one a claim, whether or not they pin; and a
	// sub that went unread, where a form the census records writes an
	// owner's id in it, as repo:<owner>@<id>/ does, is one such constraint
	// unread: what it holds of the id is not known. So is a sub that writes
	// an owner's id anywhere but where a pin reads it, as repo:acme@12*,
	// repository_owner_id:12* and repo:acme/app:repository_owner_id:12
	// do, which holds the id to what it writes, as idsWritten says.
	ownerIDs []ownerIDRead
	// sub is the subject, where a form the census records reads it, which
	// idsDeclared reads again for each name pinned beside it.
	sub subjectRead
	// sparedBy, sparesNone, deniesNarrow and deniedUnread are what the
	// Denies of the policy that spare AWS principals said of the
	// alternative (spared): the numbers of those read, whether they and its
	// own constraints leave nobody, whether they change the owners
	// its own pins name, and whether one of them settled no owner where
	// every constraint of the alternative's own was read.
	sparedBy     []int
	sparesNone   bool
	deniesNarrow bool
	deniedUnread bool
	// alone is the place the alternative's own constraints give it, read
	// where a Deny pins it and otherwise nil, and ownDoubt is set there
	// where one of its own conditions was not read.
	alone    *Population
	ownDoubt bool
	// refusedBy and together are the Denies that refuse the alternative
	// whole, where sparesNone is set (refusers).
	refusedBy []int
	together  bool
}

// subjectRead is a subject's shape, and whether the subject pins an owner
// itself, as a form reads it.
type subjectRead struct {
	shape eval.Shape
	pins  bool
}

// ownerIDRead is the set of owner ids one constraint admits, and whether it
// went unread, so that the set says nothing that can be relied on. Where
// delimiter is set, it is a subject that writes an owner's id: text is the
// value or the pattern from the id on, as pattern says, delimiter what
// closes an id, name the owner's name the subject writes before it,
// matched ignoring case where caseOpen is set, or "", and repo whether
// the form writes a repository's name after the delimiter. Its set is
// every id, and what it holds of one is what may says.
type ownerIDRead struct {
	set                     eval.StringSet
	unread                  bool
	name, delimiter, text   string
	pattern, caseOpen, repo bool
}

// excludes reports whether the constraint admits no token whose owner's id
// is id: it was read exactly, and its set is decided not to hold id. A
// constraint under an IfExists, or an operator the parser does not read,
// went unread, and one whose set may hold id by a folding AWS does not
// document leaves it undecided: neither excludes it.
func (r *ownerIDRead) excludes(id string) bool {
	return !r.unread && eval.Decide(r.set, id) == eval.Outside
}

// only reports whether the constraint admits only tokens whose owner's id
// is the id d declares: it was read, and its set is that one value
// exactly. A subject that writes an owner's id holds the tokens it admits
// to the ids it may carry, as may says. It says nothing of d where the
// name it writes before the id may not be d's, as maySay says, or where it
// may carry the id d declares. Where it cannot, and the name is d's, it
// admits no token of the owner d declares, whose name no other owner holds
// while d does: only a later holder of the name could carry it, which the
// engine does not read. That holder is not the user's, and the place it
// leaves is not known. A name a pattern writes with a ? in it, which no
// form pins, may be d's where d's name fills it, as maySpell says: where it
// may not, the subject is not a token's of the owner d declares, nor
// pinned to another, and holds the pin to d only where it carries nothing.
//
// Every token the alternative admits is of a repository the pins allow,
// repos, as coveredBeside reads them: the rests of their names after the
// owner part, which a subject that writes a repository's name after the
// id must write, or nil for every repository. Beside each, where the
// subject may carry some owner's id, as carries says, it must be able to
// carry d's; where it carries none, as repo:acme@??????/app:* beside
// acme/infra, or repo:acme@12345?, which ends at the id, beside any, it
// says nothing of that repository, and one that carries none beside any
// says nothing of the owner's id: the pins alone hold the name. Beside
// every repository, an id of another length than d's, or whose runes d's
// cannot be, leads to another repository's name than d's does, as
// repo:acme@12??????infra:* carries 1234567 of infra and 123456 only of a
// rune and infra; so the subject may carry no id but those of the run d
// fills, unless what follows d's id, a * or a delimiter and a *, may be
// any repository's name. A repository constrained less is asked of no
// fewer repositories, and a subject of fewer values or patterns asks no
// more, so neither holds a name the grant with them does not. Beside a
// pattern on the repository, which pins none, the repositories are every
// one, and the subject is asked beside those the pattern allows, as like
// reads them: one that carries no id beside any says nothing of the
// owner's id, and one that does may carry no id but those of the run d
// fills beside them, as beside every repository above.
//
// What the census does not hold is read both ways, and the subject held
// only where every reading holds it: whether it may carry some id is
// asked where any rune may go on with a repository's name, and whether it
// may carry d's where it carries one only where the census says which
// runes do, as may says; and a name written with a ? that may be d's only
// in another case than d's is d's only where the census says names that
// differ in case alone are one owner, or the value is matched ignoring
// case. So forgetting a fact asks more of a subject, never less.
func (c *classifier) only(r *ownerIDRead, d Declaration, repos []string) bool {
	shape, t := eval.ShapeOf(r.set), c.facts.Tenancy
	if r.delimiter == "" {
		return !r.unread && shape.Kind == eval.ShapeExact && shape.Text == d.ID
	}
	spelled := r.name == "" || c.maySpell(KindName, d.Name, r.name, r.caseOpen)
	if !spelled && !strings.ContainsRune(r.name, '?') {
		return true
	}
	spelled = spelled && (!strings.ContainsRune(r.name, '?') || c.maySpell(KindID, d.Name, r.name, false) || r.caseOpen || t.NamesIgnoreCase)
	if !r.repo {
		repos = []string{""}
	}
	if repos == nil {
		rest, ok := cutBegin(r.text, d.ID)
		skip := 0
		if ok {
			skip = len(r.text) - len(rest)
		}
		every := r.pattern && r.may(d.ID, t, "", true) && strings.Contains(rest[:min(len(rest), 2)], "*")
		return !r.carries(t, c.like, 0) || spelled && (every || !r.carries(t, c.like, skip))
	}
	for _, repo := range repos {
		if r.carries(t, repo, 0) && !(spelled && r.may(d.ID, t, repo, true)) {
			return false
		}
	}
	return true
}

// carries reports whether a subject the constraint admits may carry an id
// as the owner's beside repo, as may says, but those of the run skip bytes
// long: each run of an owner's characters, or in a pattern of ?, that
// leads its text is asked, each ? any rune, and a * may stand for any id.
func (r *ownerIDRead) carries(t *Tenancy, repo string, skip int) bool {
	for i := 1; i <= len(r.text); i++ {
		c, id := rune(r.text[i-1]), r.text[:i]
		if r.pattern && c == '*' {
			return true
		}
		if !t.allows(c) && !(r.pattern && c == '?') {
			return false
		}
		if i != skip && r.may(id, t, repo, false) {
			return true
		}
	}
	return false
}

// may reports whether a subject the constraint admits may carry id as the
// owner's: one where the id and its delimiter follow what leads it, or the
// subject ends at the id; and where the form writes a repository's name
// after the delimiter, as repo:<name>@<id>/ does, one that goes on there
// with a rune of a repository's name, any rune where the census records
// none, and never ends at the id or the delimiter. Where a repository is
// pinned, repo is the rest of its name after the owner's, with the / that
// joins them, and the subject goes on with it and with no rune of a
// repository's name after it, as a subject of another repository would.
// So repo:acme@12345??/* and repo:acme@12???? may carry no id 123456:
// after it, a ? for the / is followed by a /, or nothing follows; nor,
// beside acme/infra, may repo:acme@12??????infra:* or
// repo:acme@123456??????a:ref:refs/heads/main, whose subjects of 123456
// are of a repository whose name is a rune and then infra, or infra and
// then a. A value is a literal, its * and ? characters no id holds; no
// delimiter is a character an id holds. In a pattern each rune before the
// first * stands for one of the id's, as cutBegin says, and after it a *
// may stand for the rest of the subject, a ? for the delimiter, and
// either for a rune of a repository's name. The repository's name is
// compared ignoring ASCII letter case, as idsHeld compares it, and a ? or
// a * in repo, as a pattern on the repository writes it, stands for any
// runes of it. Where the census records no runes of a repository's name,
// any rune may go on with one or end it: the subject may carry the id
// only where narrow is not set, and narrow asks whether it may in every
// reading of the runes.
func (r *ownerIDRead) may(id string, t *Tenancy, repo string, narrow bool) bool {
	rest, ok := strings.CutPrefix(r.text, id)
	if r.pattern {
		rest, ok = cutBegin(r.text, id)
	}
	tail, pinned := strings.CutPrefix(lowerASCII(rest), lowerASCII(repo))
	if r.pattern || strings.ContainsAny(repo, "?*") {
		tail, pinned = cutBegin(lowerASCII(rest), lowerASCII(repo))
	}
	after, closed := strings.CutPrefix(rest, r.delimiter)
	if r.pattern && strings.HasPrefix(rest, "?") {
		after, closed = rest[1:], true
	}
	known := len(t.RepositoryCharacters) > 0
	wild := func(s string) bool { return r.pattern && s != "" && strings.ContainsRune("?*", rune(s[0])) }
	named := after != "" && (!known || t.repositoryRun(after) != "" || wild(after))
	return ok && (wild(rest) && rest[0] == '*' || !r.repo && (rest == "" || closed) || closed && named && pinned && t.repositoryRun(tail) == "" && (known || !narrow))
}

// cutBegin is what of the StringLike pattern may follow prefix in a string
// it matches that begins with prefix, and whether some string it matches
// begins with prefix. Each rune of the pattern before its first * stands
// for one of the prefix's, itself or, a ?, any; a * may take the rest of
// the prefix, and stays at the head of what follows, since it may take
// more. A ? in the prefix may be any rune of the pattern's, and a * the
// rest of it. Where they all match up to the prefix's end, or to a *, some
// string does, since a pattern can go on from any place, each * matching
// nothing and each ? any rune.
func cutBegin(pattern, prefix string) (string, bool) {
	for _, r := range prefix {
		c, n := utf8.DecodeRuneInString(pattern)
		switch {
		case r == '*':
			return "", true
		case c == '*':
			return pattern, true
		case n == 0 || c != '?' && c != r && r != '?':
			return "", false
		}
		pattern = pattern[n:]
	}
	return pattern, true
}

// idsWritten is out with every value or pattern the subject's shape holds,
// in a union or an intersection, that writes an owner's id where no pin
// reads it, as a subject form whose parts lead to an owner's id reads it
// (idWritten): each holds the tokens it admits to the ids it may carry, as
// only says. One leads the subject and stops inside the id, before a * or
// a ?, as repo:acme@12* and repository_owner_id:12* do; where it closes
// the id it pins the owner of that id, where pinned says the subject pins,
// and is read where it does not: beside a value that pins nothing, or
// where a ? stands for a rune of the lead, the name or a delimiter before
// the id, as repository_owner?id:654321:* and repo:ac?e@654321/* write
// one, which no form pins; a ? that would leave the id empty and closed,
// as in repo:acm?/*, stands for a rune of the name, no id being empty. The
// others follow a : of a custom template's, or a * or a ? that may stand
// for one, and are read closed or open, as
// repo:acme/app:repository_owner_id:12 writes one. An id is read where
// what stands after it may close it as the form does: its delimiter, the
// subject's end, or a * or a ? that may be either. An id closed otherwise,
// as repo:acme@12: closes one, is not the form's, and says nothing of the
// owner's id. That the key is the owner's id there, and not text within
// the value of a key before it, is not shown, so such a read holds the
// place in doubt at most and never excludes an id. A pattern of an
// intersection says what ids it may carry, not what the intersection may:
// repository_owner_id:12345 and a run of twenty ? may carry 123456, and
// beside *:ref:refs/heads/main admit only 12345. Where one writes an id,
// the intersection is read as a constraint left unread beside them, which
// leaves the holder in doubt, as only says, whatever else is read.
func (c *classifier) idsWritten(t *Tenancy, s eval.Shape, pinned bool, out []ownerIDRead) []ownerIDRead {
	n := len(out)
	for _, m := range s.Members {
		out = c.idsWritten(t, m, pinned, out)
	}
	if s.Kind == eval.ShapeIntersection && len(out) > n {
		out = append(out, ownerIDRead{unread: true})
	}
	for i := range s.Text {
		if i > 0 && !strings.ContainsRune(":*?", rune(s.Text[i-1])) {
			continue
		}
		for _, f := range t.SubjectForms {
			t.idWritten(f, s.Text[i:], s.Kind == eval.ShapeGlob, func(name, text, delimiter string, wild bool) {
				run := t.ownerRun(text)
				stop := text[len(run):]
				open := stop != "" && eval.LiteralPrefix(stop) == ""
				if (strings.HasPrefix(stop, delimiter) || eval.LiteralPrefix(stop) == "") && (i > 0 || open || wild || !pinned) && (run != "" || open || !wild) {
					out = append(out, ownerIDRead{set: eval.Any(), name: name, delimiter: delimiter, text: text, pattern: s.Kind == eval.ShapeGlob, caseOpen: s.Kind == eval.ShapeIgnoringCase, repo: f.repositoryFollows()})
				}
			})
		}
	}
	return out
}

// idWritten reads text, which a subject's key begins, by form f: where f
// leads it, as cutLead says, names an owner, and writes an owner's id
// after parts that each close a name, it calls read with the last such
// name, "" where none comes first, the text from the id on, the delimiter
// that closes an id, and whether a ? stood for a rune of the lead, as
// partsWritten says of the rest, once for each way text may write them.
func (t *Tenancy) idWritten(f SubjectForm, text string, pattern bool, read func(name, rest, delimiter string, wild bool)) {
	rest, led := cutLead(text, f.Lead, pattern)
	if led && f.Scope == ScopeOwner && t.readable(f) {
		t.partsWritten(f.Parts, "", rest, pattern, !strings.HasPrefix(text, f.Lead), read)
	}
}

// partsWritten reads rest by parts, after name: each part before the id is
// a run of an owner's characters closed by the part's delimiter, and in a
// pattern a ? may stand for a character of the run or for the delimiter,
// so each place it may close it is read, as repo:acme?654321/* writes the
// id 654321 after acme, and repo:ac?e@654321/* after a name that ? fills;
// wild is set where a ? stood for any of them.
func (t *Tenancy) partsWritten(parts []Part, name, rest string, pattern, wild bool, read func(name, rest, delimiter string, wild bool)) {
	if len(parts) == 0 {
		return
	}
	if parts[0].Kind == KindID {
		read(name, rest, parts[0].Delimiter, wild)
		return
	}
	for i, r := range rest {
		after, closed := strings.CutPrefix(rest[i:], parts[0].Delimiter)
		run := rest[:i]
		switch {
		case i > 0 && closed:
			t.partsWritten(parts[1:], run, after, pattern, wild || strings.ContainsRune(run, '?'), read)
		case i > 0 && pattern && r == '?':
			t.partsWritten(parts[1:], run, rest[i+1:], pattern, true, read)
		}
		if !t.allows(r) && !(pattern && r == '?') {
			return
		}
	}
}

// cutLead is text after lead, where text writes it: each of its runes, or
// in a pattern a ? that may stand for one, as repository_owner_id?654321
// writes repository_owner_id: and the id after it. A run of ? alone writes
// nothing of the lead.
func cutLead(text, lead string, pattern bool) (string, bool) {
	wrote := lead == ""
	for _, r := range lead {
		c, n := utf8.DecodeRuneInString(text)
		if c != r && (!pattern || c != '?') {
			return "", false
		}
		wrote, text = wrote || c == r, text[n:]
	}
	return text, wrote
}

// unreadClaim is a claim whose constraint went unread, and every way a
// value of it names an owner.
type unreadClaim struct {
	claim trust.ClaimKey
	names []naming
	// starts and ids, where limited is set, are what the constraint writes
	// of an id: only an owner whose id begins as one of the starts is
	// written, or is one of the ids, may be one it names.
	starts, ids []string
	limited     bool
}

// mayName reports whether the constraint may name an owner of which a
// declaration says said.
func (u unreadClaim) mayName(said string) bool {
	return said != "" && (!u.limited || slices.Contains(u.ids, said) || slices.ContainsFunc(u.starts, func(s string) bool { return strings.HasPrefix(said, s) }))
}

// naming is one way a value names an owner: the scope the owner is declared
// at, and whether by its name or by its id.
type naming struct {
	scope Scope
	kind  Kind
}

// namingOf is how a value of a claim, or a part of a subject, of that scope
// and kind names an owner: a repository's name by the name of its owner,
// which leads it, and any other value by itself. No declaration is of a
// repository or of an enterprise, so the id of one names no owner any
// declaration does.
func namingOf(scope Scope, kind Kind) naming {
	if scope == ScopeRepository && kind == KindName {
		scope = ScopeOwner
	}
	return naming{scope, kind}
}

// subjectNamings is every way a subject names an owner, by the parts of the
// forms the census records.
func (t *Tenancy) subjectNamings() []naming {
	var out []naming
	for _, form := range t.SubjectForms {
		for _, part := range form.Parts {
			out = append(out, namingOf(form.Scope, part.Kind))
		}
	}
	return out
}

// add takes one constraint's confinement, on a claim whose values name an
// owner in the ways names holds. Of two doubts, a fact missing from the
// census outranks a constraint the parser could not read, so the basis does
// not depend on the order the claims were read in.
func (r *reading) add(claim trust.ClaimKey, names []naming, c confinement) {
	r.bounded = r.bounded || c.bounded
	r.caseOpen = r.caseOpen || c.unread && c.caseOpen
	if c.unread {
		r.unreadClaims = append(r.unreadClaims, unreadClaim{claim: claim, names: names})
	}
	switch {
	case c.owners != nil:
		r.pins = append(r.pins, pin{owners: c.owners, caseOpen: c.caseOpen})
	case c.unread && (!r.unread || c.doubt == TenancyNotRecorded):
		r.unread, r.doubt = true, c.doubt
	case c.starts != nil:
		r.starts = c.starts
	}
}

// decide places an alternative by what its constraints said. Any pin
// confines it, because an alternative is a conjunction. With none, it is
// the platform, exact only when every constraint that could have pinned was
// read and found not to. A constraint read only as a bound leaves either
// place unknown: the alternative lands no farther out than it, and may
// admit nobody at all. A constraint left unread that holds a value matched
// ignoring case leaves a named outsider unknown, as a pin open to every
// casing does: another casing of an owner it would name may be another
// owner, whom no pin names. A condition on a key of AWS's request context
// is one that could have pinned: some of those keys name the account or
// organisation a request comes from (aws:PrincipalOrgPaths,
// aws:SourceAccount), some are absent from whole kinds of request, and a
// condition on an absent key is false. The parser's set reads none of them
// beyond the tenancy claims; the ring reads aws:PrincipalOrgPaths from the
// statement, as orgPaths says. A constraint left unread beside the pins
// leaves a
// named outsider unknown where it raises a doubt, as doubts says: it may
// leave the alternative to an owner declared as the user's. Where it raises
// none, whatever it holds out leaves an outsider or nobody, and the
// outsider stays exact.
func (c *classifier) decide(r reading) Population {
	switch {
	case len(r.pins) > 0:
		pop := c.pinned(r.pins, r.ownerIDs, r.sub, Pinned)
		if pop.Place == Outsider && !c.heldNotYours(r.pins) {
			pop.Doubts = c.doubts(r)
			if r.caseOpen && !c.oneInEveryCase() || len(pop.Doubts) > 0 {
				pop.State = StateUnknown
			}
		}
		return r.boundedIn(pop)
	case r.unread:
		return Population{Place: Platform, Basis: r.doubt, DeniedUnread: r.deniedUnread && !c.requestUnread()}
	case c.requestUnread():
		return Population{Place: Platform, Basis: UnreadConstraint}
	case c.facts.DeniedUnread:
		// A Deny whose reading is not whole may refuse every caller but one
		// account's, and one that names the owners of the tokens it spares
		// refuses every other's: the alternative is not known to be anyone's,
		// as one under a condition of its own that was not read is not.
		return Population{Place: Platform, Basis: UnreadConstraint, DeniedUnread: true}
	}
	return r.boundedIn(Population{Place: Platform, State: StateExact, Basis: Unpinned, OwnerStarts: r.starts})
}

// boundedIn is pop, unknown and marked as a bound where the reading holds
// one.
func (r *reading) boundedIn(pop Population) Population {
	if r.bounded {
		pop.State, pop.Bounded = StateUnknown, true
	}
	return pop
}

// requestUnread reports whether the grant is an upper bound because a
// condition on a key an AWS service fills was not read. A condition on
// sts:ExternalId that the parser says asks for no value in particular is
// not one: the external ID is a value the caller chooses to send, which
// names no account, and a caller sending none, or one of its own
// choosing, meets it, as one does a StringLike "?*" the parser reads.
func (c *classifier) requestUnread() bool {
	return slices.ContainsFunc(c.grant.Admits.Caveats(), func(cv eval.Caveat) bool {
		return aws.IsServiceKey(cv.Claim) && !(cv.Claim == aws.ExternalIDClaim && aws.AsksNoParticularValue(cv))
	})
}

// pin is one constraint's confinement to owners: every credential it
// admits belongs to one of them. caseOpen is set where the constraint
// matched the names ignoring case, so that it admits each owner in every
// casing.
type pin struct {
	owners   []Owner
	caseOpen bool
}

// saidNotYours reports whether the user said o is not theirs: a No of
// theirs is about o (Declaration.Answers). Such an owner is not theirs,
// and in no doubt of being, whatever a declaration or a membership would
// make of it: an explicit answer about an owner beats what is inferred of
// it, as an account is inferred to be theirs from the Organization
// declared that holds it, or one no membership holds from the
// Organization declared that may. What was read as theirs is not
// inferred, so a No about an owner recognised is refused where the
// declaration is read beside what is recognised (RecognisedAsYours).
func (c *classifier) saidNotYours(o Owner) bool {
	return slices.ContainsFunc(c.notYours, func(d Declaration) bool { return d.Answers(o, c.facts) })
}

// pinned places an alternative confined by pins: yours when every owner of
// some pin is declared, since that pin alone holds every credential
// admitted, and a named outsider otherwise. Declaring moves nothing else.
// An owner the user said is not theirs is neither declared nor may be
// (saidNotYours). Where some pin holds every credential to such owners the
// alternative is a named outsider exactly, whatever another pin declared
// would make of it (heldNotYours); where one does not, but pins one beside
// a pin every owner of which is declared, the owner answered may be
// admitted or held out, as the pins meet, which no pin says, so the
// alternative is a named outsider not known. A No about an Organization
// answers for none of its accounts, and one not the user's may hold
// accounts that are, as a reseller's holds its customers': beside a pin
// every owner of which is an account declared or recognised, a No about
// Organizations alone takes nothing from the user, and the alternative is
// theirs, as it was without the No.
// A named outsider is not exact when some pin's every owner is declared or
// may be: a name declared in another letter case, where the census does not
// say whether names that differ so are one owner. A pin open to every
// casing is one owner in each only where the census says names are unique
// regardless of case. Otherwise another casing of a name it holds may be,
// or is, another owner that the pin admits and does not name: it makes no
// alternative yours, and leaves the outsider it names unknown. ids are the
// constraints on the owner's id beside the pins, which say whether a
// repository pinned by its name is held by the owner declared, as
// coveredBeside says, and sub the subject beside them, as idsDeclared
// reads it.
func (c *classifier) pinned(pins []pin, ids []ownerIDRead, sub subjectRead, basis Basis) Population {
	pop := Population{Place: Outsider, State: StateExact, Basis: basis}
	maybe, open, accounts := false, false, false
	oneInEveryCase := c.oneInEveryCase()
	for k, p := range pins {
		all, may := true, true
		for i := range p.owners {
			if c.saidNotYours(p.owners[i]) {
				p.owners[i].NotYours = true
				all, may = false, false
				continue
			}
			declared, doubt := c.coveredBeside(p.owners[i], pins, k, ids, sub)
			p.owners[i].Declared = declared
			all = all && declared
			may = may && (declared || doubt || c.mayBeDeclared(p.owners[i], pins, ids))
			if !declared {
				pop.MayBe = c.mayBeByForm(pop.MayBe, p.owners[i], pins, ids)
			}
		}
		if p.caseOpen && !oneInEveryCase {
			all, open = false, true
		}
		if all {
			pop.Place = Yours
			accounts = accounts || !slices.ContainsFunc(p.owners, func(o Owner) bool { return o.Scope != ScopeAccount })
		}
		maybe = maybe || may
		pop.Owners = append(pop.Owners, p.owners...)
	}
	switch {
	case accounts && !slices.ContainsFunc(pop.Owners, func(o Owner) bool { return o.NotYours && o.Scope != ScopeOrganisation }):
		// an account of the user's, whatever Organization holds it
	case c.heldNotYours(pins):
		pop.Place = Outsider
	case pop.Place == Yours && slices.ContainsFunc(pop.Owners, func(o Owner) bool { return o.NotYours }):
		pop.Place, pop.State = Outsider, StateUnknown
	case pop.Place == Outsider && (maybe || open):
		pop.State = StateUnknown
	}
	pop.Owners = distinct(pop.Owners)
	return pop
}

// heldNotYours reports whether some pin holds every credential the
// alternative admits to owners the user said are not theirs: the
// alternative is then another company's, and no declaration, no
// membership and no constraint left unread can leave it to the user, since
// a constraint beside a pin only narrows what the pin admits. A pin open to
// every casing holds a credential to no owner alone where the census does
// not say names are unique regardless of case, as pinned says.
func (c *classifier) heldNotYours(pins []pin) bool {
	return slices.ContainsFunc(pins, func(p pin) bool {
		return len(p.owners) > 0 && !(p.caseOpen && !c.oneInEveryCase()) && !slices.ContainsFunc(p.owners, func(o Owner) bool { return !c.saidNotYours(o) })
	})
}

// oneInEveryCase reports whether the census says the issuer's names are
// unique regardless of case, so that a name in every casing is one owner.
func (c *classifier) oneInEveryCase() bool {
	return c.facts.Tenancy != nil && c.facts.Tenancy.NamesCaseKnown && c.facts.Tenancy.NamesIgnoreCase
}

// confinement is what one constraint says about who can satisfy it: the
// owners every value it admits belongs to, nil when it names none, and
// whether that is because it could not be read, with the basis of the doubt.
type confinement struct {
	owners []Owner
	unread bool
	doubt  Basis
	// starts are the starts of an owner's name a subject that names none
	// writes and leaves open, nil when it writes none.
	starts []string
	// bounded is set where an exact value was read only as a bound: whoever
	// holds a credential it admits is among its owners, or anyone on the
	// platform where they are nil, and nobody may.
	bounded bool
	// none is set where the census's facts show that no token carries any
	// value the constraint admits. The rest is what the constraint says
	// without that fact, which is read wherever the fact does not hold, as
	// for a value matched ignoring case.
	none bool
	// caseOpen is set where the owners were read from a value matched
	// ignoring case, which admits each of them in every casing, and on a
	// constraint that could not be read, where it holds such a value.
	caseOpen bool
}

// exactly is a reader of exact values that reads each one for what it is.
func exactly(value func(string) []Owner) func(string) confinement {
	return func(v string) confinement { return confinement{owners: value(v)} }
}

// settles is a reader, of exact values or of patterns' literal prefixes,
// on a claim whose every value names a tenant: what it reads pins the
// owners read names, and where they are none, it is left unread, since the
// value or the pattern holds its callers to tenants the reading does not
// name, as awsReading says.
func settles(read func(string) []Owner) func(string) confinement {
	return func(text string) confinement {
		if owners := read(text); owners != nil {
			return confinement{owners: owners}
		}
		return confinement{unread: true, doubt: UnreadConstraint}
	}
}

// confine reads claim's constraint in term. value reads one exact value
// for the owners it confines to, and prefix a pattern's literal prefix for
// the owners every value beginning with it does, or for why it confines to
// none, or is nil where a pattern on the claim cannot be read for an owner. An absent claim is unconstrained, which
// pins nothing. What was read and pins nothing is unread all the same when
// the grant carries a caveat that may be on the claim: an Unknown met with
// another constraint vanishes from the term (Meet's identity), so a claim
// present with an open pattern may also have had a constraint that pinned,
// and nobody read it. Whatever was read is a bound when the grant carries
// a caveat that may be on the claim and says two of its constraints met in
// an Unknown resting on how AWS folds a letter outside ASCII: the claim
// holds the value one of them lists or nothing, so the alternative may
// admit nobody, and a pin read beside that Unknown, or where it vanished,
// is not exact. So is the name of a grant that lets nobody in under the names
// its account gives now (aws.RestsOnAName).
func (c *classifier) confine(term eval.Term, claim trust.ClaimKey, value, prefix func(string) confinement) confinement {
	var read confinement
	if set, present := term[claim]; present {
		read = confineShape(eval.ShapeOf(set), value, prefix)
	}
	if read.owners == nil && !read.unread && c.widenedOn(claim) {
		read = confinement{unread: true, doubt: UnreadConstraint}
	}
	read.bounded = read.bounded || c.foldedOn(claim) || claim == aws.PrincipalARNClaim && aws.RestsOnAName(c.grant)
	return read
}

// foldedOn reports whether the grant carries a caveat, filed under a key
// that may be claim, that two constraints met in an Unknown because whether
// a value one lists is among those the other matches ignoring case rests on
// a folding AWS does not document. No other caveat is one.
func (c *classifier) foldedOn(claim trust.ClaimKey) bool {
	return slices.ContainsFunc(c.grant.Admits.Caveats(), func(cv eval.Caveat) bool {
		return eval.RestsOnFolding(cv) && aws.MayName(cv.Claim, c.grant.Issuer, claim)
	})
}

// confineShape reads one constraint by its shape. A union is read without
// its members that no token carries, and admits nobody when every member
// is one; otherwise it confines only when every alternative does, to all their owners, and is a bound when
// one of them is; where one does not, it is read as that one, one read
// for what it is before any read as a bound. It is open to every casing
// when one of its alternatives is. An intersection confines when any of
// its patterns does, since the others only narrow, and is unread when none
// does and one could not be read; it is open to every casing only when
// each pattern that confines is, since one that pins exactly admits its
// owners in no other casing. What it admits is among what each of its
// patterns admits, so it is a bound when one of them is, and admits nobody
// when one of them does. A value matched ignoring case is read as the
// value, in the lower case it is kept in, for the owners it names, and is
// open to every casing, never read as carried by no token, since the facts
// that say so are read of the text as written; where it names none, it is unread, since the
// reader of a value knows its forms as written and not their other
// casings. Unknown pins nothing and says so, and so does a pattern with no
// prefix reader; Any and None, which no term holds, name no owner.
func confineShape(s eval.Shape, value, prefix func(string) confinement) confinement {
	switch s.Kind {
	case eval.ShapeExact:
		return value(s.Text)
	case eval.ShapeGlob:
		if prefix == nil {
			return confinement{unread: true, doubt: UnreadConstraint}
		}
		return prefix(eval.LiteralPrefix(s.Text))
	case eval.ShapeUnion:
		members := slices.DeleteFunc(slices.Clone(s.Members), func(m eval.Shape) bool { return confineShape(m, value, prefix).none })
		if len(members) == 0 {
			read := confineUnion(s.Members, value, prefix)
			read.none = true
			return read
		}
		return confineUnion(members, value, prefix)
	case eval.ShapeIntersection:
		var owners []Owner
		var unread confinement
		open, closed, bounded, none := false, false, false, false
		for _, m := range s.Members {
			member := confineShape(m, value, prefix)
			owners = append(owners, member.owners...)
			bounded, none = bounded || member.bounded, none || member.none
			if member.unread {
				unread = member
			}
			if member.owners != nil {
				open, closed = open || member.caseOpen, closed || !member.caseOpen
			}
		}
		if owners == nil {
			unread.bounded, unread.none = bounded, none
			return unread
		}
		return confinement{owners: owners, bounded: bounded, none: none, caseOpen: open && !closed}
	case eval.ShapeIgnoringCase:
		read := value(s.Text)
		read.none = false
		if read.owners == nil {
			if !read.unread {
				read.doubt = UnreadConstraint
			}
			return confinement{unread: true, doubt: read.doubt}
		}
		read.caseOpen = true
		return read
	case eval.ShapeUnknown:
		return confinement{unread: true, doubt: UnreadConstraint}
	}
	return confinement{}
}

// confineUnion reads a union by its members, as confineShape says.
func confineUnion(members []eval.Shape, value, prefix func(string) confinement) confinement {
	var read confinement
	var bound *confinement
	for _, m := range members {
		member := confineShape(m, value, prefix)
		switch {
		case member.owners == nil && !member.bounded:
			return member
		case member.owners == nil && bound == nil:
			bound = &member
		}
		read.owners = append(read.owners, member.owners...)
		read.bounded = read.bounded || member.bounded
		read.caseOpen = read.caseOpen || member.caseOpen
	}
	if bound != nil {
		return *bound
	}
	return read
}

// widenedOn reports whether the grant is only an upper bound on claim: a
// caveat on the whole set, or one the parser filed under a key that may be
// the claim, which it decides by its own rules for keys.
func (c *classifier) widenedOn(claim trust.ClaimKey) bool {
	return slices.ContainsFunc(c.grant.Admits.Caveats(), func(cv eval.Caveat) bool {
		return cv.Claim == "" || aws.MayName(cv.Claim, c.grant.Issuer, claim)
	})
}

// noOwner is a pattern on a claim whose whole value is the tenant: it
// admits values beyond its literal prefix, and whoever registers one of
// them, so it pins nothing.
func noOwner(string) confinement { return confinement{} }

// patternOn is how a pattern on a claim naming a tenant is read for an
// owner: as pinning nothing, where the claim's whole value is the tenant,
// an owner or an id, and as not read, where the value is a repository's
// name. A repository's name may lead with its owner's, as GitHub's
// owner/repo does, so a pattern closing that part confines every value to
// one owner, and the census records the claim's scope, not how its value
// is composed. Read as pinning nothing, the grant would be placed with
// anyone on the platform, exactly, under a sentence saying no condition
// confines it.
func patternOn(claim TenancyClaim) func(string) confinement {
	if claim.Scope == ScopeRepository && claim.Kind == KindName {
		return nil
	}
	return noOwner
}

// claimOwner is the owner one exact value of a tenancy claim names: the
// whole value, recyclable unless a sentence says the claim's values never
// pass on. An empty value names nobody, and an owner's name holding a
// character the verified set excludes names nobody real.
func (c *classifier) claimOwner(t *Tenancy, claim TenancyClaim) func(string) []Owner {
	return func(v string) []Owner {
		if v == "" || claim.Scope == ScopeOwner && len(t.OwnerCharacters) > 0 && t.ownerRun(v) != v {
			return nil
		}
		return []Owner{{Issuer: c.grant.Issuer, Namespace: c.facts.Namespace, Scope: claim.Scope, Kind: claim.Kind, Value: v, Recyclable: claim.Recyclable != No}}
	}
}

// namesNoTenant reports whether the census records claim among those that
// look as if they name a tenant and do not: by its name, or by a name
// ending in *, which stands for every claim that begins with the text
// before it.
func (t *Tenancy) namesNoTenant(claim trust.ClaimKey) bool {
	return slices.ContainsFunc(t.NotTenancy, func(listed trust.ClaimKey) bool {
		prefix, every := strings.CutSuffix(string(listed), "*")
		return listed == claim || every && strings.HasPrefix(string(claim), prefix)
	})
}

// subject reads the sub constraint through the census's subject forms. With
// no verified owner character set, no delimiter can be shown to end an
// owner, so a constrained subject cannot be read for one: it is unread,
// with the doubt a reading could raise, as unreadSubject says. An exact value
// holding a * or a ? is read as a bound. AWS compares a StringEquals value
// as written, so the value admits only a token whose subject is that text,
// and whether any token carries it is not read. A value a form reads is
// placed where the form reads it. One no form reads is placed where every
// subject beginning with its literal prefix is: read whole, it would pin
// nobody and land on the platform, farther out than the same text written
// as a pattern; read so, it lands no farther out than that pattern, and on
// the platform where the prefix pins nobody, as after a literal that never
// pins. Either way the place is an upper bound and never exact: the grant
// may admit nobody. It admits nobody where the * or the ? stands where every
// form reading the value puts a repository's name, which no repository's
// name holds: no token carries the value. Unread or read, it is a bound
// where its constraints met in an Unknown resting on a folding AWS does not
// document, as confine says.
func (c *classifier) subject(term eval.Term, t *Tenancy) confinement {
	if set, present := term[subject]; present && len(t.OwnerCharacters) == 0 {
		read := unreadSubject(eval.ShapeOf(set))
		read.bounded = read.bounded || c.foldedOn(subject)
		return read
	}
	value := func(v string) confinement {
		switch {
		case !strings.ContainsAny(v, "*?"):
			return confinement{owners: c.subjectOwners(t, v, true)}
		case c.someFormReads(t, v):
			return confinement{owners: c.subjectOwners(t, v, true), bounded: true, none: c.noRepositoryIn(t, v)}
		}
		return confinement{owners: c.subjectOwners(t, eval.LiteralPrefix(v), false), bounded: true}
	}
	prefix := func(p string) confinement { return confinement{owners: c.subjectOwners(t, p, false)} }
	read := c.confine(term, subject, value, prefix)
	if set, present := term[subject]; present && read.owners == nil && !read.unread {
		read.starts = c.ownerStarts(t, eval.ShapeOf(set), value, prefix)
	}
	return read
}

// unreadSubject is a subject constraint left unread for want of the owner
// characters, which keeps the doubt a reading of it with them could raise,
// so that forgetting them never makes a place more certain. It is a bound
// where a value of it holds a * or a ?, which is read of the value's text
// and not through any form, and open to every casing where a value of it
// is matched ignoring case. Without the characters, which of its
// alternatives and patterns a reading would place it by is not known, so
// either holds wherever in the constraint the value stands.
func unreadSubject(s eval.Shape) confinement {
	read := confinement{unread: true, doubt: TenancyNotRecorded}
	var walk func(eval.Shape)
	walk = func(s eval.Shape) {
		switch s.Kind {
		case eval.ShapeExact, eval.ShapeIgnoringCase:
			read.bounded = read.bounded || strings.ContainsAny(s.Text, "*?")
			read.caseOpen = read.caseOpen || s.Kind == eval.ShapeIgnoringCase
		case eval.ShapeUnion, eval.ShapeIntersection:
			for _, m := range s.Members {
				walk(m)
			}
		}
	}
	walk(s)
	return read
}

// ownerStarts are the starts of an owner's name that every subject a
// shape admits, and no owner pins, begins with one of: the name a
// pattern's literal prefix writes and leaves open, as "repo:acme*" and
// "repo:acm?/x" leave "acme" and "acm", which whoever registers a name
// that begins with it can extend. They are nil where some subject the
// shape admits begins with none, as every one "repo:*" admits. A union is
// open through each member that pins no owner, and holds the starts of
// every such member, none where one of them writes none. An intersection
// admits only what each of its patterns does: a start one of them writes
// holds, and of a start each of two write, a subject both admit begins
// with the longer where one begins with the other. Where no start of one
// begins with, or is the beginning of, a start of the other, no subject
// begins with both, and none is written. The starts are written as
// shortest says.
func (c *classifier) ownerStarts(t *Tenancy, s eval.Shape, value, prefix func(string) confinement) []string {
	switch s.Kind {
	case eval.ShapeGlob:
		if start := c.writtenStart(t, eval.LiteralPrefix(s.Text)); start != "" {
			return []string{start}
		}
	case eval.ShapeUnion:
		var starts []string
		for _, m := range s.Members {
			if confineShape(m, value, prefix).owners != nil {
				continue
			}
			ms := c.ownerStarts(t, m, value, prefix)
			if ms == nil {
				return nil
			}
			starts = append(starts, ms...)
		}
		return shortest(starts)
	case eval.ShapeIntersection:
		var starts []string
		for _, m := range s.Members {
			ms := c.ownerStarts(t, m, value, prefix)
			switch {
			case ms == nil:
				continue
			case starts == nil:
				starts = ms
			default:
				starts = longerOf(starts, ms)
			}
			if len(starts) == 0 {
				return nil
			}
		}
		return shortest(starts)
	}
	return nil
}

// longerOf are, of each start in a beside each in b where one begins with
// the other, the longer: what a subject beginning with one of a and with
// one of b begins with.
func longerOf(a, b []string) []string {
	out := []string{}
	for _, x := range a {
		for _, y := range b {
			switch {
			case strings.HasPrefix(y, x):
				out = append(out, y)
			case strings.HasPrefix(x, y):
				out = append(out, x)
			}
		}
	}
	return out
}

// shortest are starts in byte order, each once, without any that begins
// with another of them: a name that begins with it begins with the other,
// which says all it would. Nil when there are none.
func shortest(starts []string) []string {
	sorted := eval.Sorted(slices.Values(starts))
	var out []string
	for _, s := range sorted {
		if len(out) == 0 || !strings.HasPrefix(s, out[len(out)-1]) {
			out = append(out, s)
		}
	}
	return out
}

// writtenStart is the start of an owner's name text writes, where every
// subject beginning with text begins with it and no more of the name is
// written: each subject form that can read text stops inside its first
// part, at the end of a run of an owner's characters, the same run for
// each. A literal that never pins writes none.
func (c *classifier) writtenStart(t *Tenancy, text string) string {
	for _, lead := range t.NeverPin {
		if leads(text, lead, false) {
			return ""
		}
	}
	start := ""
	for _, form := range t.SubjectForms {
		owner, open, fits := c.readForm(t, form, text, false)
		switch {
		case !fits:
			continue
		case owner != nil || open == "" || start != "" && open != start:
			return ""
		}
		start = open
	}
	return start
}

// subjectOwners is who every subject that is text, or begins with it when
// complete is false, belongs to. A literal that never pins, or one the
// census does not record, confines nobody; so does text any form could
// read without reaching an owner. Otherwise the owners are those of every
// form that can read it, each through the deepest part the text closes.
func (c *classifier) subjectOwners(t *Tenancy, text string, complete bool) []Owner {
	for _, lead := range t.NeverPin {
		if leads(text, lead, complete) {
			return nil
		}
	}
	var owners []Owner
	for _, form := range t.SubjectForms {
		owner, _, fits := c.readForm(t, form, text, complete)
		switch {
		case !fits:
			continue
		case owner == nil:
			return nil
		}
		owners = append(owners, *owner)
	}
	return owners
}

// someFormReads reports whether a subject form can read v as a whole
// subject.
func (c *classifier) someFormReads(t *Tenancy, v string) bool {
	return slices.ContainsFunc(t.SubjectForms, func(f SubjectForm) bool {
		_, _, fits := c.readForm(t, f, v, true)
		return fits
	})
}

// noRepositoryIn reports whether no subject is v, because each form that
// reads it puts a repository's name where v writes a * or a ?, and the
// census's set of a repository's characters holds neither: v closes the
// form's owner, a run of a repository's characters follows, and a * or a ?
// ends it. A form that reads v otherwise, or a census that records no set,
// leaves the value one a token may carry.
func (c *classifier) noRepositoryIn(t *Tenancy, v string) bool {
	if len(t.RepositoryCharacters) == 0 || slices.ContainsFunc(t.NeverPin, func(lead string) bool { return strings.HasPrefix(v, lead) }) {
		return false
	}
	read := false
	for _, f := range t.SubjectForms {
		if _, _, fits := c.readForm(t, f, v, true); !fits {
			continue
		}
		rest, closed := t.afterOwner(f, v)
		if !closed || !f.repositoryFollows() {
			return false
		}
		place := rest[len(t.repositoryRun(rest)):]
		if place == "" || place[0] != '*' && place[0] != '?' {
			return false
		}
		read = true
	}
	return read
}

// repositoryFollows reports whether a repository's name follows the form's
// owner: the owner's last part ends with a /, which joins an owner's name to
// a repository's, as both of GitHub's repo: forms write
// repo:<owner>/<repo>.
func (f SubjectForm) repositoryFollows() bool {
	return f.Scope == ScopeOwner && len(f.Parts) > 0 && f.Parts[len(f.Parts)-1].Delimiter == "/"
}

// afterOwner is what follows the owner's parts in v, read by form f, and
// whether v closes every part, each a run of an owner's characters ended by
// its delimiter.
func (t *Tenancy) afterOwner(f SubjectForm, v string) (string, bool) {
	rest, led := strings.CutPrefix(v, f.Lead)
	if !led || !t.readable(f) {
		return "", false
	}
	for _, part := range f.Parts {
		run := t.ownerRun(rest)
		after, closed := strings.CutPrefix(rest[len(run):], part.Delimiter)
		if run == "" || !closed {
			return "", false
		}
		rest = after
	}
	return rest, true
}

// repositoryRun is the longest run at the head of s that a repository's
// name can hold.
func (t *Tenancy) repositoryRun(s string) string {
	for i, r := range s {
		if !slices.ContainsFunc(t.RepositoryCharacters, func(cr CharRange) bool { return cr.First <= r && r <= cr.Last }) {
			return s[:i]
		}
	}
	return s
}

// leads reports whether a subject led by lead can be text, or begin with
// it when complete is false: a prefix shorter than the literal is
// compatible with it too.
func leads(text, lead string, complete bool) bool {
	return strings.HasPrefix(text, lead) || !complete && strings.HasPrefix(lead, text)
}

// partRecyclable reports whether an owner a subject form's part names can
// pass to someone else. The part is the value of the tenancy claim of the
// form's scope and the part's kind, as GitHub's repository_owner_id: leads
// the owner's id, and reads as that claim's census fact does. A part that
// no claim of that scope and kind records, or that two do, is recyclable:
// which claim it is was not established.
func (t *Tenancy) partRecyclable(scope Scope, kind Kind) bool {
	var of []TenancyClaim
	for _, c := range t.Claims {
		if c.Scope == scope && c.Kind == kind {
			of = append(of, c)
		}
	}
	return len(of) != 1 || of[0].Recyclable != No
}

// readForm reads text by one subject form. fits is false when no subject of
// the form can be text or begin with it: another literal leads it, or a
// character stands where the form allows neither an owner's character nor
// the part's delimiter. When it fits, owner is who the deepest part the
// text closes names, nil when it closes none: the text stops before a
// delimiter, a part is empty, or the form cannot show where its parts end.
// A complete value closes its last part where it ends. open is the run of
// an owner's characters text ends on when it stops inside the first part,
// the start of a name it leaves open; "" when it closes an owner or writes
// none of the name.
func (c *classifier) readForm(t *Tenancy, f SubjectForm, text string, complete bool) (owner *Owner, open string, fits bool) {
	switch {
	case !leads(text, f.Lead, complete):
		return nil, "", false
	case len(text) < len(f.Lead) || !t.readable(f):
		return nil, "", true
	}
	rest, name := text[len(f.Lead):], ""
	for _, part := range f.Parts {
		run := t.ownerRun(rest)
		after := rest[len(run):]
		switch {
		case after == "" && !complete && owner == nil:
			return nil, run, true
		case after == "" && !complete:
			return owner, "", true
		case after != "" && !strings.HasPrefix(after, part.Delimiter):
			return nil, "", false
		case run == "":
			return owner, "", true
		}
		o := Owner{Issuer: c.grant.Issuer, Namespace: c.facts.Namespace, Scope: f.Scope, Kind: part.Kind, Value: run, Recyclable: t.partRecyclable(f.Scope, part.Kind)}
		if part.Kind == KindID {
			o.Name = name
		} else {
			name = run
		}
		owner = &o
		if after == "" {
			return owner, "", true
		}
		rest = after[len(part.Delimiter):]
	}
	return owner, "", true
}

// readable reports whether a form can show where each of its parts ends: it
// names a tenant, by one part or more, and every delimiter is one
// character no owner's name holds.
func (t *Tenancy) readable(f SubjectForm) bool {
	if f.Scope == ScopeNone {
		return false
	}
	for _, part := range f.Parts {
		r, size := utf8.DecodeRuneInString(part.Delimiter)
		if size == 0 || size != len(part.Delimiter) || t.allows(r) {
			return false
		}
	}
	return len(f.Parts) > 0
}

// ownerRun is the longest run at the head of s that an owner's name can
// hold.
func (t *Tenancy) ownerRun(s string) string {
	for i, r := range s {
		if !t.allows(r) {
			return s[:i]
		}
	}
	return s
}

func (t *Tenancy) allows(r rune) bool {
	return slices.ContainsFunc(t.OwnerCharacters, func(cr CharRange) bool { return cr.First <= r && r <= cr.Last })
}

// covered reports whether the user declared o as theirs.
func (c *classifier) covered(o Owner) bool {
	for _, d := range c.declared {
		if d.Names(o, c.facts) {
			return true
		}
	}
	return false
}

// coveredBeside reports whether a declaration names o, pinned beside pins,
// as covered says, and whether one leaves it in doubt. Where o is pinned
// by a name, a repository's or an owner's, and the declaration names an
// id, every constraint on the owner's id beside it admits that id alone:
// one that admits other ids too, as a pattern or a list may, or that went
// unread, leaves the holder in doubt; and one that admits no token of that
// id, as a pin to owner ids alone, none of them the id the declaration
// names, which mayHold says is not that owner's, or a pattern that cannot
// match it, shows the holder to be another owner. A name carries no id,
// and the declaration's id says which owner its name is: a subject's owner
// part that spells the name declared beside an owner's id that is not the
// one declared is another owner's name, whoever holds it now. A subject
// that writes the declared name and goes on into an id that cannot be the
// one declared admits only a later holder of the name, as only says, and
// leaves the holder in doubt, beside whatever pins the name. GitHub's
// repository_owner pins no owner here, as heldByName says. A name declared
// alone beside a declaration that writes an id with it, as idBeside says,
// is held to that id as the other declaration is, which settles it in its
// stead: it says what that owner's id is, as nameAloneMayBe says too. One
// declared in another letter case than a name declared with an id may be
// held to it as well, as caseHeld says. And whatever the name, it is
// declared where the subject beside it holds every token of it to ids
// declared, as idsDeclared says. The constraints on the owner's id are
// read beside the rest of the name of each repository a pin of
// repositories beside it holds, one of which every token it admits has,
// as only says; or beside every repository, where nothing that is read
// constrains it: no repository is pinned, a pattern on it went unread, or
// the pin holds a name whose owner part no form reads, as be.ta/app, a
// bare acme or /app, whose tokens are not read.
//
// The holder is in doubt where the declaration names o by its name and
// the constraints on the owner's id show its holder to be neither that
// owner nor another: none excludes the id, and one admits other ids too or
// went unread. The name may be the declared owner's and may not, so it
// makes no alternative yours, and leaves the outsider unknown. So is it
// where o is a repository whose owner part no form reads, for whatever
// reason, as unreadHolderMayBe says.
func (c *classifier) coveredBeside(o Owner, pins []pin, at int, ids []ownerIDRead, sub subjectRead) (declared, doubt bool) {
	var repos []string
	for _, p := range pins {
		var rs []string
		for _, q := range p.owners {
			_, r, _ := c.heldName(q)
			rs = append(rs, r)
		}
		if !slices.Contains(rs, "") {
			repos = rs
		}
	}
	for _, d := range c.declared {
		held, unsettled := false, false
		switch {
		case !d.Names(o, c.facts):
			unsettled = c.unreadHolderMayBe(d, o, pins, ids)
		case !c.heldByName(o):
			held = true
		case d.ID == "" && !c.idBeside(d):
			held, unsettled = c.caseHeld(d, pins, at, ids, repos)
		case d.ID != "":
			held, unsettled = c.heldTo(d, pins, at, ids, repos)
		}
		declared, doubt = declared || held, doubt || unsettled
	}
	return declared || c.heldByName(o) && c.idsDeclared(o, sub), doubt
}

// idsDeclared reports whether every token of o's name the subject beside
// it admits carries an owner's id a declaration holds, under any name, as
// covered says of an owner pinned by its id: the subject placed as the
// same subject written out is, as repo:ac?e@654321/* is placed as
// repo:acme@654321/*, which pins the owner of 654321. Each alternative of
// the subject must hold such tokens, and does where one of its patterns
// does, as idsHeld says. A repository's name whose owner part no form
// reads holds none. An owner's name is asked beside the repositories a
// pattern on the repository allows, like, where one does.
func (c *classifier) idsDeclared(o Owner, sub subjectRead) bool {
	name, repo, read := c.heldName(o)
	if !read {
		return false
	}
	if repo == "" {
		repo = c.like
	}
	alts := []eval.Shape{sub.shape}
	if sub.shape.Kind == eval.ShapeUnion {
		alts = sub.shape.Members
	}
	for _, alt := range alts {
		if !slices.ContainsFunc(append([]eval.Shape{alt}, alt.Members...), func(s eval.Shape) bool { return c.idsHeld(s, name, repo, sub.pins) }) {
			return false
		}
	}
	return true
}

// heldName is the owner's name o holds, and the rest of the repository's
// name after its owner part where o is a repository, as repositoryOwner
// reads it, "" where o is an owner; read is false where no form reads the
// owner part of o.
func (c *classifier) heldName(o Owner) (name, repo string, read bool) {
	if o.Scope != ScopeRepository {
		return o.Value, "", true
	}
	if owner, read := c.facts.Tenancy.repositoryOwner(o.Value); read {
		return owner, o.Value[len(owner):], true
	}
	return "", "", false
}

// idsHeld reports whether the value or pattern s, at the head of the
// subject, admits a token of the owner named name, whose repository's name
// follows repo where repo is set, and holds every such token to an owner's
// id a declaration holds. The head of s must write out the lead of a form
// the census records, no ? or * standing for a rune of it: a subject led by
// anything else names no owner, as the census says, and may be any
// token's, whatever form writes the rest. A value matched ignoring case
// admits the lead in every casing, which no form records, and holds none.
// Then every way a form the census records may read s, as formWays says,
// whose name may be name, as maySpell says, or that writes none, must
// close an owner's id a declaration holds, and one must. A way of a form
// that writes no owner's id, as repository_owner:<name>: and repo:<name>/
// do, or that a ? or a * leaves open, or that closes an id no declaration
// holds, holds the token to no id declared: repository_owner????654321:*
// may be read as repository_owner_id:654321: and as
// repository_owner:<three runes>654321:, which admits a token of abc654321
// of any id. A way whose name cannot be name says nothing of its tokens,
// and one that closes a declared id after a name that may be name only in
// another case is the one that must where the census says names that
// differ in case alone are one owner. Where the subject pins an owner itself, as pins says, its pin places it,
// and only a way in which a ? stands before the id closes, which no pin
// reads, holds the tokens to its id.
func (c *classifier) idsHeld(s eval.Shape, name, repo string, pins bool) bool {
	t, glob, lead := c.facts.Tenancy, s.Kind == eval.ShapeGlob, s.Text
	if glob {
		lead = eval.LiteralPrefix(s.Text)
	}
	if s.Kind != eval.ShapeExact && !glob || !slices.ContainsFunc(t.SubjectForms, func(f SubjectForm) bool { return strings.HasPrefix(lead, f.Lead) }) {
		return false
	}
	held, some := true, false
	for _, f := range t.SubjectForms {
		t.formWays(f, s.Text, glob, repo, func(written, id string, open, wild bool) {
			if open || written == "" || c.maySpell(KindName, name, written, false) {
				ok := id != "" && c.covered(Owner{Issuer: c.grant.Issuer, Namespace: c.facts.Namespace, Scope: ScopeOwner, Kind: KindID, Value: id})
				held, some = held && ok, some || ok && (wild || !pins) && (written == "" || c.maySpell(KindID, name, written, false) || t.NamesIgnoreCase)
			}
		})
	}
	return held && some
}

// formWays calls way for each way text, a value or a pattern as pattern
// says, may be a subject of form f: with the name the form's last name
// part closes, "" where none does, and the owner's id its id part closes,
// "" where the form writes no owner's id or text leaves it open; or with
// open set, where a * stands before the form's parts close, or the form
// cannot show where they do, so that it may be any token's; and with wild
// set where a ? stood for a rune before the id closed. Each rune of the
// lead is written, or a ? stands for it, as in cutLead; the parts are read
// as partsWays says, repo the rest of the repository's name a token pinned
// holds, "" where none is.
func (t *Tenancy) formWays(f SubjectForm, text string, pattern bool, repo string, way func(name, id string, open, wild bool)) {
	wild := false
	for _, r := range f.Lead {
		c, n := utf8.DecodeRuneInString(text)
		switch {
		case pattern && c == '*':
			way("", "", true, true)
			return
		case c != r && !(pattern && c == '?'):
			return
		}
		text, wild = text[n:], wild || c != r
	}
	if !t.readable(f) {
		way("", "", true, true)
		return
	}
	t.partsWays(f, f.Parts, "", text, pattern, wild, repo, way)
}

// partsWays reads rest by parts, after name, as formWays says. A name part
// is a run of an owner's characters, or in a pattern of ? too, closed by
// its delimiter, by a ? that may stand for it, or where the subject ends,
// so that each place it may close is read; where the form's parts end in a
// repository's name, as repositoryFollows says, the subject must go on
// from there with repo, as cutBegin says; where repo holds a *, as a
// pattern on the repository may, and the subject writes the repository's
// name whole, that name must be one repo allows. An id part is a run of an owner's characters
// closed by its delimiter or where the subject ends, and left open by a ?
// or a * after it; a form that leads with a repository's id writes no
// owner's.
func (t *Tenancy) partsWays(f SubjectForm, parts []Part, name, rest string, pattern, wild bool, repo string, way func(name, id string, open, wild bool)) {
	p := parts[0]
	if p.Kind == KindID {
		run := t.ownerRun(rest)
		switch stop := rest[len(run):]; {
		case f.Scope != ScopeOwner:
			way(name, "", false, wild)
		case run != "" && (stop == "" || strings.HasPrefix(stop, p.Delimiter)):
			way(name, run, false, wild)
		case pattern && stop != "" && strings.ContainsRune("?*", rune(stop[0])):
			way(name, "", false, wild)
		}
		return
	}
	closes := func(i, n int) {
		after, with, wild := lowerASCII(rest[i:]), lowerASCII(repo), wild || strings.ContainsRune(rest[:i+n], '?')
		_, begins := cutBegin(after, with)
		if name := t.repositoryRun(after[min(1, len(after)):]); after != "" && strings.Contains(with, "*") && !strings.ContainsAny(after[1+len(name):min(len(after), 2+len(name))], "?*") {
			begins = len(t.RepositoryCharacters) == 0 || eval.Decide(eval.Glob(with), "/"+name) != eval.Outside
		}
		switch {
		case len(parts) > 1:
			t.partsWays(f, parts[1:], rest[:i], rest[i+n:], pattern, wild, repo, way)
		case !f.repositoryFollows() || begins:
			way(rest[:i], "", false, wild)
		}
	}
	for i, r := range rest {
		switch {
		case pattern && r == '*':
			way("", "", true, true)
			return
		case i > 0 && strings.HasPrefix(rest[i:], p.Delimiter):
			closes(i, len(p.Delimiter))
			return
		case i > 0 && pattern && r == '?':
			closes(i, 1)
		case !t.allows(r) && !(pattern && r == '?'):
			return
		}
	}
	if rest != "" {
		closes(len(rest), 0)
	}
}

// heldTo reports whether the constraints beside pins hold a name pinned by
// the pin at at to the id d declares, and whether they leave it in doubt,
// as coveredBeside says: a pin that shows the holder of whatever the pins
// admit to be another owner, as anotherHolds says, settles that d does not
// hold it. Otherwise every other pin must hold no owner's id d's may not
// be among its values, as a subject listing two ids does: the name is
// that owner's in the alternative that carries it, whoever d is, and d's
// in the others, so which it is stays in doubt. A value of the name's own
// pin is another alternative, which the name does not stand beside. And
// every constraint on the owner's id must hold it to d's id, as only says,
// and one that excludes the id settles that d does not hold it, beside
// the rests of the names of the repositories pinned, repos, as only says.
func (c *classifier) heldTo(d Declaration, pins []pin, at int, ids []ownerIDRead, repos []string) (held, doubt bool) {
	if c.anotherHolds(d, pins) {
		return false, false
	}
	held, excluded := true, false
	for j, p := range pins {
		held = held && (j == at || !slices.ContainsFunc(p.owners, func(q Owner) bool {
			return q.Scope == ScopeOwner && q.Kind == KindID && !c.mayHold(d, pin{owners: []Owner{q}, caseOpen: p.caseOpen})
		}))
	}
	for _, r := range ids {
		held = held && c.only(&r, d, repos)
		excluded = excluded || r.excludes(d.ID)
	}
	return held, !excluded
}

// caseHeld reports whether d, a name declared alone that no declaration
// writes an id beside, as idBeside says, holds a name pinned beside pins,
// and whether it leaves it in doubt. It holds it, unless the census does
// not say whether names that differ in ASCII letter case alone are one
// owner, and a declaration writes an id beside d's name in another case:
// were the two one owner, that id would be d's, as idBeside says where the
// census says names are unique regardless of case. Where the constraints
// beside the pins hold the name to none of those ids, as heldTo says, the
// name is d's only if the two are two owners, which is not known: it is in
// doubt.
func (c *classifier) caseHeld(d Declaration, pins []pin, at int, ids []ownerIDRead, repos []string) (held, doubt bool) {
	other := false
	for _, e := range c.declared {
		if e.ID != "" && e.Namespace == d.Namespace && e.Scope == d.Scope && equalFoldASCII(e.Name, d.Name) {
			only, _ := c.heldTo(e, pins, at, ids, repos)
			other, held = true, held || only
		}
	}
	if !other || held || c.facts.Tenancy == nil || c.facts.Tenancy.NamesCaseKnown {
		return true, false
	}
	return false, true
}

// unreadHolderMayBe reports whether d declares by its name an owner that
// may hold o, a repository pinned by its name whose owner part no form
// reads, for whatever reason repositoryOwner gives: the census records no
// characters of an owner's name, or records no form of a repository's
// name, or the value holds no run an owner's name may hold closed by the
// form's delimiter, as betainfra or be.ta/infra. Names then says d names
// no repository's owner, and no part of the name is shown to be another
// owner's than d's, whatever the case rule. It is not asked whether d's
// name could lead the value at all: with the characters unrecorded,
// github:acme beside beta/infra is in doubt too, as is any name beside
// betainfra. Only a pin that shows the holder to be another, as mayHold
// says, or a constraint on the owner's id beside it that admits no token
// of the id d writes, settles it.
func (c *classifier) unreadHolderMayBe(d Declaration, o Owner, pins []pin, ids []ownerIDRead) bool {
	if o.Scope != ScopeRepository || o.Kind != KindName || o.Namespace == "" || c.facts.Tenancy == nil || d.Name == "" || d.Scope != ScopeOwner || d.Namespace != o.Namespace {
		return false
	}
	if _, read := c.facts.Tenancy.repositoryOwner(o.Value); read {
		return false
	}
	return c.holdsAll(d, pins) && !(d.ID != "" && excludes(ids, d.ID))
}

// heldByName reports whether o is pinned by a name that carries no id,
// which coveredBeside holds to the ids beside it: a repository's, or an
// owner's, as a subject's owner part pins one. GitHub's repository_owner
// never does: AWS documents no condition key for it, so a condition on it
// reaches the classifier unread. Alone it leaves the grant with the
// platform, unknown; beside a sub it pins nothing, and the owner is the
// one the sub's owner part names.
func (c *classifier) heldByName(o Owner) bool {
	return o.Scope == ScopeRepository || ownerByName(o)
}

// ownerByName reports whether o is an owner pinned by its name in a
// namespace the census records.
func ownerByName(o Owner) bool {
	return o.Scope == ScopeOwner && o.Kind == KindName && o.Namespace != ""
}

// anotherHolds reports whether a pin to owner ids alone shows the holder of
// whatever the pins admit to be another owner than the one d declares, as
// mayHold says.
func (c *classifier) anotherHolds(d Declaration, pins []pin) bool {
	for _, p := range pins {
		byID := true
		for _, q := range p.owners {
			byID = byID && q.Scope == ScopeOwner && q.Kind == KindID
		}
		if byID && !c.mayHold(d, p) {
			return true
		}
	}
	return false
}

// mayBeDeclared reports whether a declaration may name o although it does
// not by the case rule: it would name o were names unique regardless of
// case, and does not as they compare exactly, and the census does not say
// which rule the issuer's names follow, so whether the two are one owner is
// not known. Only the case rule stands between them: a declaration of
// another namespace than o's, or an o of no namespace the census records,
// names another owner in any case, as it does in the same case.
//
// A repository pinned by its name is held by an owner no declaration
// names, since a declaration names an owner and never a repository, and
// the doubt is that owner's: a declared name that differs from the owner
// part of the repository's name in ASCII letter case alone may be its
// owner. The owner part is read by the census's form of a repository's
// name, as repositoryOwner says. Where no form reads it, no part of the
// name is shown to be the owner's, and any name declared in o's namespace
// may be the owner's in another case. An owner declared by its id alone
// may hold any repository pinned by its name, the name carrying no id to
// compare with it, unless one of the pins shows the holder to be another
// owner, as mayHold says: an owner's id that differs settles it. So does a
// constraint on the owner's id beside the pins that holds out the id
// declared, whether or not it pins, as one of repo:acme/* does: only where
// it was read exactly, as StringEquals is, or a pattern whose every match
// is known, as excludes says, and never from an IfExists or an operator
// the parser does not read, which leave the claim unread.
//
// So may it be the owner an owner's name pins, a subject's owner part, as
// idAloneMayBe says: a declaration of an id alone does not say what the
// owner is called, so a name it does not write is not shown to be another
// owner's, and the pins and the constraints on the owner's id settle it as
// they do a repository's holder. GitHub's repository_owner pins no owner,
// as heldByName says.
// And an owner declared by its name alone may be the owner an owner's id
// pins, repository_owner_id or the id of a subject's repo:acme@123456/, as
// nameAloneMayBe says. An AWS account and an organisation, one declared and
// the other pinned, may be one as the organisation's members say, as
// MembersUnread says, unless a pin shows the holder to be another account,
// as mayHold says.
func (c *classifier) mayBeDeclared(o Owner, pins []pin, ids []ownerIDRead) bool {
	for _, d := range c.declared {
		if d.MayHoldRepository(o, c.facts) && !c.byID(d, pins, ids) || c.formMayBe(d, o, pins, ids) != 0 || d.NamesInAnotherCase(o, c.facts) || d.MembersUnread(o, c.declared) && !c.byID(d, pins, ids) {
			return true
		}
	}
	return false
}

// MembersUnread reports whether d, an AWS organisation or account declared
// among declared, may hold o, an account pinned, or be all o holds, an
// organisation pinned, as only the organisation's members say, and no
// membership among declared says otherwise: a trust policy alone never
// says whether an account is in an organisation. An account pinned beside
// an organisation declared may be in it, unless a membership holds it in
// one organisation alone (heldIn): in that one, covered says it is
// declared; and an account is in one organisation at a time, so held in
// another, it is not in this one: "A member account can belong to only one
// organization at a time."
// (https://docs.aws.amazon.com/organizations/latest/userguide/orgs_getting-started_concepts.html,
// read 2026-11-26). Only a membership read decides, the account's own,
// read whole in one answer AWS gave (HeldMember), never an absence: an
// account no membership holds may be in the organisation declared, and one
// held in two is held in neither. An organisation pinned beside an account
// declared may hold no account but the user's, unless a membership holds
// that account in one organisation alone, and it is another, or holds in
// this one an account no line declares, whom the pin admits whoever else
// it does.
func (d Declaration) MembersUnread(o Owner, declared []Declaration) bool {
	c := &classifier{declared: declared}
	switch {
	case d.IsHeldMember() || d.Namespace != NamespaceAWS || o.Namespace != NamespaceAWS:
		return false
	case d.Scope == ScopeOrganisation && o.Scope == ScopeAccount:
		return o.Organisation == ""
	case d.Scope != ScopeAccount || o.Scope != ScopeOrganisation:
		return false
	}
	if in := c.heldIn(d.Value); in != "" && in != o.Value {
		return false
	}
	org := o.Value
	return !slices.ContainsFunc(declared, func(m Declaration) bool {
		return m.IsHeldMember() && c.heldIn(m.Value) == org && !slices.ContainsFunc(declared, func(e Declaration) bool {
			return !e.IsHeldMember() && e.Namespace == NamespaceAWS && e.Scope == ScopeAccount && e.Value == m.Value
		})
	})
}

// byID reports whether d declares an owner by its id alone that a pin shows
// to hold none of what the pins admit, as mayHold says, or that a
// constraint on the owner's id beside the pins excludes.
func (c *classifier) byID(d Declaration, pins []pin, ids []ownerIDRead) bool {
	return d.Name == "" && (!c.holdsAll(d, pins) || excludes(ids, d.ID))
}

// holdsAll reports whether every pin may hold the owner d declares, as
// mayHold says.
func (c *classifier) holdsAll(d Declaration, pins []pin) bool {
	for _, p := range pins {
		if !c.mayHold(d, p) {
			return false
		}
	}
	return true
}

// excludes reports whether a constraint on the owner's id excludes id.
func excludes(ids []ownerIDRead, id string) bool {
	for _, r := range ids {
		if r.excludes(id) {
			return true
		}
	}
	return false
}

// formMayBe is the rule by which d, declaring an owner in one form alone,
// may be o, pinned in the other, as mayBeDeclared decides it: by its id
// alone, as idAloneMayBe says, where no pin shows the holder another
// owner and no constraint on the owner's id excludes it; by its name alone, as nameAloneMayBe says; and 0 where neither.
func (c *classifier) formMayBe(d Declaration, o Owner, pins []pin, ids []ownerIDRead) Form {
	switch {
	case c.idAloneMayBe(d, o) && !c.byID(d, pins, ids):
		return ByIDAlone
	case c.nameAloneMayBe(d, o, pins):
		return ByNameAlone
	}
	return 0
}

// mayBeByForm is out with every declaration that, written in one form
// alone, may be o, with the rule, as formMayBe says.
func (c *classifier) mayBeByForm(out []MayBe, o Owner, pins []pin, ids []ownerIDRead) []MayBe {
	for _, d := range c.declared {
		if form := c.formMayBe(d, o, pins, ids); form != 0 {
			out = append(out, MayBe{Owner: o, Declaration: d, By: form})
		}
	}
	return out
}

// nameAloneMayBe reports whether d declares an owner by its name alone
// that may be o, an owner pinned by its id in d's namespace: a declaration
// of a name alone does not say what the owner's id is, so an id it does
// not write is not shown to be another owner's. A pin shows it is where it
// holds no owner d may be, as mayHold says, or where it holds o beside a
// name the subject spelled before the id that d's name may not be; and so
// does a declaration that writes an id beside d's name, as idBeside says,
// and which covered compares with o in its stead.
func (c *classifier) nameAloneMayBe(d Declaration, o Owner, pins []pin) bool {
	if o.Scope != ScopeOwner || o.Kind != KindID || o.Namespace == "" || d.Name == "" || d.ID != "" || d.Scope != ScopeOwner || d.Namespace != o.Namespace {
		return false
	}
	for _, p := range pins {
		if !c.mayHold(d, p) || o.Name != "" && slices.Contains(p.owners, o) && !c.maySay(KindName, d.Name, o.Name, p.caseOpen) {
			return false
		}
	}
	return !c.idBeside(d)
}

// idBeside reports whether a declaration writes an id beside the name d
// declares, which says what that owner's id is.
func (c *classifier) idBeside(d Declaration) bool {
	named := Owner{Namespace: d.Namespace, Scope: d.Scope, Kind: KindName, Value: d.Name}
	return slices.ContainsFunc(c.declared, func(e Declaration) bool { return e.ID != "" && e.covers(named, c.oneInEveryCase()) })
}

// idAloneMayBe reports whether d declares an owner by its id alone that
// may be o, an owner pinned by its name in d's namespace: no declaration
// writes a name beside d's id, which would say what that owner is called,
// and which covered compares with o in its stead.
func (c *classifier) idAloneMayBe(d Declaration, o Owner) bool {
	if !ownerByName(o) || d.Name != "" || d.ID == "" || d.Scope != ScopeOwner || d.Namespace != o.Namespace {
		return false
	}
	for _, e := range c.declared {
		if e.Namespace == d.Namespace && e.Scope == d.Scope && e.Name != "" && e.ID == d.ID {
			return false
		}
	}
	return true
}

// NamesInAnotherCase reports whether the declaration would name o were
// names unique regardless of case, and does not as they compare exactly,
// while the census does not say which rule the issuer's names follow.
func (d Declaration) NamesInAnotherCase(o Owner, f Facts) bool {
	return f.Tenancy != nil && !f.Tenancy.NamesCaseKnown && d.covers(o, true) && !d.covers(o, false)
}

// MayHoldRepository reports whether the owner the declaration names may be
// the one that holds o, a repository pinned by its name, in another letter
// case, as mayBeDeclared says; or whatever its name, where the declaration
// names the owner by its id alone, which a repository's name does not
// carry, so that no case rule and no form shows the two to be one owner
// or two.
func (d Declaration) MayHoldRepository(o Owner, f Facts) bool {
	if o.Scope != ScopeRepository || o.Kind != KindName || o.Namespace == "" || f.Tenancy == nil || d.Namespace != o.Namespace || d.Scope != ScopeOwner {
		return false
	}
	if d.Name == "" {
		return d.ID != ""
	}
	if f.Tenancy.NamesCaseKnown {
		return false
	}
	owner, read := f.Tenancy.repositoryOwner(o.Value)
	return !read || d.Name != owner && equalFoldASCII(d.Name, owner)
}

// Doubt is a declared owner that a constraint left unread beside the pins
// of an alternative may leave it to, and the claims whose constraints may
// name that owner, in the order they were read.
type Doubt struct {
	Declaration Declaration
	Unread      []trust.ClaimKey
}

// doubts are the declared owners that the constraints r left unread may
// leave the alternative to, though its pins place it with a named outsider.
// Whoever holds a credential is one owner, so a declared one may only where
// no pin shows the holder to be another, as mayHold says; and where a
// constraint left unread could, read, name it, or a pin does and the
// constraint may hold out every other owner of that pin. A value names an
// owner by what it carries: a repository's name carries its owner's name
// and no id, so no reading of one names an owner declared by its id alone.
// A name declared in the issuer's namespace is in doubt whatever the pins
// show while the census does not say which case rule the issuer's names
// follow, where a constraint left unread could name an owner by name: it
// shows no name to compare, so the one it holds may be the declared name in
// another case. An id, or a declaration of another namespace, names no
// owner a case rule stands between. An account a membership holds in a
// declared organisation, in that one alone, is the user's as the account
// declared is, and raises the doubts the account declared by hand would:
// the doubt is the grant's reading, not who declared. It is raised once,
// and not beside the account declared by hand, which raises it itself.
func (c *classifier) doubts(r reading) []Doubt {
	var out []Doubt
	caseUnsettled := c.facts.Tenancy != nil && !c.facts.Tenancy.NamesCaseKnown
	for i, d := range c.declared {
		if d.IsHeldMember() && !c.heldYours(i) {
			continue
		}
		doubt := Doubt{Declaration: d}
		byName := false
		for _, u := range r.unreadClaims {
			if slices.ContainsFunc(u.names, func(n naming) bool { return u.mayName(d.says(n)) }) {
				doubt.Unread = append(doubt.Unread, u.claim)
			}
			byName = byName || slices.ContainsFunc(u.names, func(n naming) bool { return n.kind == KindName && d.says(n) != "" })
		}
		held := c.holdsAll(d, r.pins)
		named := r.unread && slices.ContainsFunc(r.pins, func(p pin) bool { return c.mayName(d, p) })
		if held && (named || doubt.Unread != nil) || caseUnsettled && byName && c.facts.Namespace != "" && d.Namespace == c.facts.Namespace {
			out = append(out, doubt)
		}
	}
	return out
}

// heldYours reports whether the membership c.declared[i] holds an account
// the user's as the account declared by hand would be: held in one
// organisation alone (heldIn), which is declared; and whether it is the
// first membership given of that account, which no line declares by hand.
func (c *classifier) heldYours(i int) bool {
	m := c.declared[i]
	if c.heldIn(m.Value) != m.Organisation {
		return false
	}
	declared := slices.ContainsFunc(c.declared, func(d Declaration) bool {
		return !d.IsHeldMember() && d.Namespace == NamespaceAWS && d.Scope == ScopeOrganisation && d.Value == m.Organisation
	})
	byHand := slices.ContainsFunc(c.declared, func(d Declaration) bool {
		return !d.IsHeldMember() && d.Namespace == NamespaceAWS && d.Scope == ScopeAccount && d.Value == m.Value
	})
	first := !slices.ContainsFunc(c.declared[:i], func(d Declaration) bool { return d.IsHeldMember() && d.Value == m.Value })
	return declared && !byHand && first
}

// mayHold reports whether the owner d declares is not shown to be another
// than each owner p holds: in their namespace, and either the two say
// nothing that compares, as an owner's name beside an id, or an AWS account
// beside an organisation, or what they say is the same. A repository's name
// is compared by its owner part, and compares with nothing where no form
// reads one; so does its id, and an enterprise. Two organisations compare
// with nothing either: a principal's paths may run through more than one
// organisation as far as the engine reads, and nothing here rests on an
// account belonging to one, so a pin to one organisation does not show a
// principal it admits to be outside another.
func (c *classifier) mayHold(d Declaration, p pin) bool {
	return slices.ContainsFunc(p.owners, func(o Owner) bool {
		n, value := naming{o.Scope, o.Kind}, o.Value
		if o.Scope == ScopeRepository && o.Kind == KindName {
			if owner, read := c.facts.Tenancy.repositoryOwner(o.Value); read {
				n, value = namingOf(o.Scope, o.Kind), owner
			}
		}
		said := d.says(n)
		return o.Namespace != "" && d.Namespace == o.Namespace && (said == "" || n.scope == ScopeOrganisation || c.maySay(n.kind, said, value, p.caseOpen))
	})
}

// mayName reports whether d names an owner p holds, or may in another
// letter case, by the census's case rule.
func (c *classifier) mayName(d Declaration, p pin) bool {
	return slices.ContainsFunc(p.owners, func(o Owner) bool {
		said := d.says(naming{o.Scope, o.Kind})
		return said != "" && d.Namespace == o.Namespace && c.maySay(o.Kind, said, o.Value, p.caseOpen)
	})
}

// maySpell reports whether a name a pattern writes, each ? in it any one
// rune, may be said, as maySay says: written with said's rune for each ?.
func (c *classifier) maySpell(kind Kind, said, written string, caseOpen bool) bool {
	s, w := []rune(said), []rune(written)
	if len(s) != len(w) {
		return false
	}
	for i := range w {
		if w[i] == '?' {
			w[i] = s[i]
		}
	}
	return c.maySay(kind, said, string(w), caseOpen)
}

// maySay reports whether what a declaration says of an owner may be the
// value a pin holds: the same text, or a name that differs from it in ASCII
// letter case alone, where the pin admits it in every casing or the census
// does not say that names differing so are two owners.
func (c *classifier) maySay(kind Kind, said, value string, caseOpen bool) bool {
	t := c.facts.Tenancy
	folds := kind == KindName && (caseOpen || t != nil && (t.NamesIgnoreCase || !t.NamesCaseKnown))
	return said == value || folds && equalFoldASCII(said, value)
}

// repositoryOwner is the owner part of a repository's name, read by the
// census's form of one: a subject form whose one part is an owner's name
// ended by the / a repository's name follows, as GitHub's
// repo:<owner>/<repo>. The part is the run of an owner's characters that
// leads the name and the delimiter that closes it. read is false where the
// census records no such form, or one that cannot show where an owner's
// name ends, and where the name does not lead with an owner's name closed
// so: the name is not split by any other rule.
func (t *Tenancy) repositoryOwner(name string) (owner string, read bool) {
	i := slices.IndexFunc(t.SubjectForms, func(f SubjectForm) bool {
		return f.repositoryFollows() && len(f.Parts) == 1 && f.Parts[0].Kind == KindName && t.readable(f)
	})
	if i < 0 {
		return "", false
	}
	run := t.ownerRun(name)
	if run == "" || !strings.HasPrefix(name[len(run):], t.SubjectForms[i].Parts[0].Delimiter) {
		return "", false
	}
	return run, true
}

// Without is the placement with every population refused names left out:
// one a Deny of the grant's policy refuses every request of, as the
// caller reads the policy's Denies against it, so that nobody gets in by
// it, "An explicit deny in either of these policies overrides the allow."
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html).
// What a Deny refuses of a population, short of all of it, is not a set the
// lattice takes away, so a population is left out whole or kept whole. A
// placement whose every population is left out is with nobody, Denied; the
// rest land where their outermost lands, as Classify places them.
func (p Placement) Without(refused func(Population) bool) Placement {
	if p.Outcome != Placed {
		return p
	}
	kept := slices.DeleteFunc(slices.Clone(p.Populations), refused)
	switch len(kept) {
	case len(p.Populations):
		return p
	case 0:
		return Placement{Outcome: Nobody, Denied: true}
	}
	return outermost(kept)
}

// NotFollowed is the placement with every population moved to anyone, not
// known, on basis CallersNotFollowed, where moved reports that whoever can
// act as the principals it is pinned to was not followed to the user's
// own: each keeps its term, the owners it is pinned to, which still name
// whom the grant trusts, and what the Denies of its policy did to it, which
// does not turn on whose the owners are, and nothing else. A placement that
// admits nobody, or is a refusal, is kept, and so is one moved holds none of.
func (p Placement) NotFollowed(moved func(Population) bool) Placement {
	if p.Outcome != Placed || !slices.ContainsFunc(p.Populations, moved) {
		return p
	}
	populations := slices.Clone(p.Populations)
	for i, pop := range populations {
		if moved(pop) {
			populations[i] = Population{Term: pop.Term, Place: Anyone, State: StateUnknown, Basis: CallersNotFollowed, Owners: pop.Owners, SparedBy: pop.SparedBy, SparesNone: pop.SparesNone, RefusedBy: pop.RefusedBy, Together: pop.Together, DeniesNarrow: pop.DeniesNarrow}
		}
	}
	return outermost(populations)
}

// outermost is where a grant lands: the outermost ring any population
// reaches, beside it each line one reaches, exact when every place named is
// reached by an exact population, and the owners of the populations at
// those places.
func outermost(populations []Population) Placement {
	var ring Place = -1
	for _, pop := range populations {
		if pop.Place.Ring() && (ring < 0 || pop.Place < ring) {
			ring = pop.Place
		}
	}
	var named []Place
	if ring >= 0 {
		named = append(named, ring)
	}
	for _, line := range []Place{SAML, Service} {
		if slices.ContainsFunc(populations, func(pop Population) bool { return pop.Place == line }) {
			named = append(named, line)
		}
	}
	p := Placement{Outcome: Placed, Places: named, State: StateExact, Populations: populations}
	for _, place := range named {
		if !slices.ContainsFunc(populations, func(pop Population) bool { return pop.Place == place && pop.State == StateExact }) {
			p.State = StateUnknown
		}
	}
	for _, pop := range populations {
		if slices.Contains(named, pop.Place) {
			p.Owners = append(p.Owners, pop.Owners...)
		}
	}
	p.Owners = distinct(p.Owners)
	return p
}

// distinct sorts owners into one order and drops repeats, so that the same
// owners pinned in any order, by any number of claims, render alike.
func distinct(owners []Owner) []Owner {
	sortOwners(owners)
	return slices.Compact(owners)
}

// sortOwners is a merge sort by compareOwners. It is written out because
// slices.SortFunc in its place, instantiated for Owner, measured 10,565
// bytes more of the WebAssembly engine, 3,107 once compressed with brotli,
// against a whole budget of 410,000 compressed; and an insertion sort would
// be quadratic in a union a 256 KiB document can hold thousands of owners
// in. The left half is copied out, so the merge writes each owner back
// before the right half's next unread one.
func sortOwners(owners []Owner) {
	if len(owners) < 2 {
		return
	}
	mid := len(owners) / 2
	left := append([]Owner(nil), owners[:mid]...)
	right := owners[mid:]
	sortOwners(left)
	sortOwners(right)
	i, j := 0, 0
	for i < len(left) && j < len(right) {
		if compareOwners(right[j], left[i]) < 0 {
			owners[i+j] = right[j]
			j++
		} else {
			owners[i+j] = left[i]
			i++
		}
	}
	copy(owners[i+j:], left[i:])
}

// compareOwners orders owners by namespace, scope, kind, value and name,
// then by the issuer and the two facts, so that no two different owners
// compare equal.
func compareOwners(a, b Owner) int {
	return cmp.Or(
		strings.Compare(string(a.Namespace), string(b.Namespace)),
		cmp.Compare(a.Scope, b.Scope),
		cmp.Compare(a.Kind, b.Kind),
		strings.Compare(a.Value, b.Value),
		strings.Compare(a.Name, b.Name),
		strings.Compare(string(a.Issuer), string(b.Issuer)),
		compareBool(a.Recyclable, b.Recyclable),
		compareBool(a.Declared, b.Declared),
	)
}

func compareBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

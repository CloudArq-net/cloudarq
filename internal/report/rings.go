package report

import (
	"slices"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/ring"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// rings sets what the answer says of the rings: the five rows, in order,
// each with the grants whose outermost place it is; the lines beside them
// that hold a grant; the grants in no ring; the owners declared; what was
// not read that could narrow them; the remarks on the owners whose name or
// id may pass to another; and the headline. The grants are listed
// by number and never copied, so a row cannot say something of a grant
// that the grant itself does not. grants are the ones placed, by number,
// whose subject the headline may quote; nil quotes none.
func (a *Answer) rings(placed []placed, grants []trust.Grant, declared ring.Declarations) {
	// A document with no grant holds no statement, since the parser
	// projects at least one grant from every statement, and IAM holds no
	// such policy, so the paste is not the role's. Nothing was read to place
	// in a ring: the headline says who can assume the role is not known,
	// and nothing after it is said, since an empty ring is a finding and a
	// declaration has nothing here to move; nor why a bound is not named,
	// with none named.
	if len(placed) == 0 {
		a.Headline, a.RCPsDoNotApply = sentence(noStatementWords()), ""
		return
	}
	var refused, nobody []int
	for _, p := range placed {
		switch p.placement.Outcome {
		case ring.Refused:
			refused = append(refused, p.number)
		case ring.Nobody:
			nobody = append(nobody, p.number)
		}
	}
	var rows, lines []row
	for place := ring.Anyone; place <= ring.Service; place++ {
		r := rowOf(place, placed)
		if place.Ring() {
			rows = append(rows, r)
		} else if len(r.grants) > 0 {
			lines = append(lines, r)
		}
	}
	// Who can make a service act, or receives its session, is not read, and
	// nothing read rules out people with no account anywhere: IAM Roles
	// Anywhere hands a role's session to whoever holds a certificate its
	// trust anchor accepts. So the ring of anyone is not established while
	// the line of cloud services holds a grant, whatever that line's own
	// state: reading which account a service acts for could make the line
	// exact, and would still say nothing of who receives the session. Who a
	// SAML provider signs in is not read either, so the ring is not
	// established beside sign-ins not let in for certain. A provider declared
	// as the user's is one too, in the ring of your people: a
	// declaration moves where a population is placed, never what is known of
	// it, and says whose the provider is, not whom it signs in.
	saml := lineOf(lines, ring.SAML)
	if lineOf(lines, ring.Service) != nil || saml != nil && saml.uncertain() || rows[ring.People].uncertain() {
		rows[ring.Anyone].state = ring.StateUnknown
	}
	for _, r := range rows {
		a.Rings = append(a.Rings, r.answer())
	}
	for _, r := range lines {
		a.Beside = append(a.Beside, r.answer())
	}
	a.Headline = sentence(headline(rows, lines, grants))
	if len(refused) > 0 {
		a.Refused = listing(refused, refusedWords(refused))
	}
	if len(nobody) > 0 {
		a.Nobody = listing(nobody, nobodyWords(nobody))
	}
	a.Declarations = declarationsOf(declared, placed)
	a.Bounds = boundsOf(placed, a.RCPsDoNotApply)
	a.Remarks = remarksOf(slices.Concat(rows, lines))
}

// row is one ring or line as the words read it: where it is, its state,
// and the grants whose place it is, each with its placement.
type row struct {
	place  ring.Place
	state  ring.State
	grants []placed
}

// rowOf is the row of a place. A grant belongs to a ring when that ring is
// the outermost its terms reach, and to a line when a term reaches the
// line. A row is exact when a population at its place is, which is what
// reaching it for certain takes, and a row no grant is in is exact too:
// nothing was placed there. Whether a line beside the rings leaves the
// ring of anyone unknown is decided where every row is seen, in rings.
func rowOf(place ring.Place, placed []placed) row {
	r := row{place: place, state: ring.StateExact}
	for _, p := range placed {
		if p.placement.Outcome == ring.Placed && p.reaches(place) {
			r.grants = append(r.grants, p)
		}
	}
	if len(r.grants) > 0 && !slices.ContainsFunc(r.populations(), certain) {
		r.state = ring.StateUnknown
	}
	return r
}

// reaches reports whether place is one of the grant's places.
func (p placed) reaches(place ring.Place) bool {
	for _, at := range p.placement.Places {
		if at == place {
			return true
		}
	}
	return false
}

// population is one population at a row's place, with the grant it is of.
type population struct {
	grant placed
	ring.Population
}

// certain reports whether a grant lets the population in for certain.
func certain(p population) bool { return p.State == ring.StateExact }

// uncertain reports whether a population at the row's place is not let in
// for certain.
func (r row) uncertain() bool {
	return slices.ContainsFunc(r.populations(), func(p population) bool { return !certain(p) })
}

// populations are the populations of the row's grants at its place, in
// the order of the grants and then of their terms. A row's words are said
// of these, each with its own state: one grant reaching a ring for certain
// makes the ring exact, and lends nothing to a population another grant
// placed there as unknown.
func (r row) populations() []population {
	var out []population
	for _, p := range r.grants {
		for _, pop := range p.placement.Populations {
			if pop.Place == r.place {
				out = append(out, population{grant: p, Population: pop})
			}
		}
	}
	return out
}

// leading is what a row's sentence leads with: the populations a grant lets
// in for certain, when there are any, which can assume the role, and
// otherwise every one, which could.
func (r row) leading() (pops []population, sure bool) {
	all := r.populations()
	for _, p := range all {
		if certain(p) {
			pops = append(pops, p)
		}
	}
	if len(pops) > 0 {
		return pops, true
	}
	return all, false
}

// numbers are the row's grants by number.
func (r row) numbers() []int {
	out := []int{}
	for _, p := range r.grants {
		out = append(out, p.number)
	}
	return out
}

// answer is the row as the answer carries it.
func (r row) answer() Row {
	spans := stripped(rowWords(r))
	out := Row{Place: r.place.String(), Label: withoutControls(label(r)), State: r.state.String(), GrantNumbers: r.numbers(), Sentence: plain(spans), Spans: spans}
	for _, q := range r.questions() {
		asked := stripped(questionWords(q))
		out.Questions = append(out.Questions, Question{Declaration: q.Declaration(), Sentence: plain(asked), Spans: asked})
	}
	var cited []Citation
	switch {
	case slices.ContainsFunc(r.populations(), func(p population) bool { return p.Basis == ring.AnyIssuer }):
		cited = readingOfAWS()
	case r.place == ring.Service:
		cited = readingOfIntermediaries(r.intermediaries())
	}
	if len(cited) > 0 {
		out.CitationsHeading, out.Citations = withoutControls(citationsHeading(r)), cited
	}
	return out
}

// questions are the owners the row may ask about: on a named outsider's
// row, each owner the declaration grammar has a form for that nobody has,
// and on the line of SAML sign-ins, each provider, which is declarable and
// declared by nobody. An owner's name declared with an id, which the
// grant's reading of the owner's id held out, is not asked about: the name
// declared alone is held to that id, and answering yes moves nothing.
func (r row) questions() []named {
	if r.place != ring.Outsider && r.place != ring.SAML {
		return nil
	}
	var out []named
	for _, o := range r.owners() {
		if !o.Declared && o.Declaration() != "" && !slices.ContainsFunc(r.grants, func(p placed) bool {
			return slices.ContainsFunc(p.mine.all(), func(d ring.Declaration) bool { return d.ID != "" && d.Names(o.Owner, p.facts) })
		}) {
			out = append(out, o)
		}
	}
	return out
}

// sentence is a run of spans as the answer carries a sentence.
func sentence(spans []Span) *Sentence {
	spans = stripped(spans)
	return &Sentence{Sentence: plain(spans), Spans: spans}
}

func listing(numbers []int, spans []Span) *Listing {
	spans = stripped(spans)
	return &Listing{GrantNumbers: numbers, Sentence: plain(spans), Spans: spans}
}

// declarationsOf is the declaration as the answer echoes it: the owners in
// their one normalised form, each refused line as it was written, with why,
// and each owner declared that no grant which admits is pinned to, with
// why, unless it is recognised as the reader's, which it is whatever the
// declaration says; then every owner recognised, as the declared ones are
// echoed whether a grant is pinned to them or not, since re-marking the
// answer places them again and keeps them out of what is unmatched.
func declarationsOf(d ring.Declarations, placed []placed) *Declarations {
	out := &Declarations{Normalised: []string{}, RefusedLines: []RefusedLine{}, Unmatched: []UnmatchedOwner{}}
	recognised := recognisedIn(placed)
	for _, owner := range d.Owners {
		out.Normalised = append(out.Normalised, owner.String())
		if slices.Contains(recognised, owner) {
			continue
		}
		if matched, spelledLike := match(owner, placed); !matched {
			out.Unmatched = append(out.Unmatched, UnmatchedOwner{Declaration: owner.String(), Sentence: withoutControls(unmatchedWords(owner, spelledLike, raisedBy(owner, placed)))})
		}
	}
	for _, r := range d.Refused {
		out.RefusedLines = append(out.RefusedLines, RefusedLine{Line: r.Line, Text: r.Text, Reason: r.Reason.String(), Sentence: refusalWords(r.Reason)})
	}
	out.Recognitions = recognitionsOf(recognised)
	return out
}

// recognisedIn is the owners the grants were placed with as recognised,
// which are the same for every grant of an answer.
func recognisedIn(placed []placed) []ring.Declaration {
	if len(placed) == 0 {
		return nil
	}
	return placed[0].mine.recognised
}

// OwnerRefused is why one owner declared on its own, one line, declares no
// owner, in the words the answer echoes a refused line with, or "" when it
// declares one. A blank line declares nothing and is refused here, though a
// declaration of many lines skips it: one owner given alone and blank was
// meant to declare someone. A line past the engine's bounds is not refused
// here; the whole declaration is, as the answer's error.
func OwnerRefused(owner string) string {
	d := ring.ReadDeclarations(owner)
	switch {
	case d.Overrun != nil:
		return ""
	case len(d.Refused) > 0:
		return refusalWords(d.Refused[0].Reason)
	case len(d.Owners) == 0:
		return blankWords
	}
	return ""
}

// match reports whether the declaration names an owner some grant that
// admits is pinned to, by the classifier's own rule, and the classifier
// placed that owner with the user's: a repository whose name the
// declaration leads, pinned beside an owner id that is not the one it
// declares, is another owner's, and the declaration moves nothing. When it
// names none, the first pinned owner whose declaration it is in another
// letter case, as the declaration a reader who wrote it most likely meant,
// or that the name it writes beside an id may name in another.
func match(d ring.Declaration, placed []placed) (matched bool, spelledLike *ring.Owner) {
	for _, p := range placed {
		for _, pop := range p.placement.Populations {
			for i, o := range pop.Owners {
				switch {
				case o.Declared && d.Names(o, p.facts):
					return true, nil
				case spelledLike == nil && (d.SpelledLike(o) || d.NamesInAnotherCase(o, p.facts)):
					spelledLike = &pop.Owners[i]
				}
			}
		}
	}
	return false, spelledLike
}

// raised is the doubts declaring one owner raises that no grant is pinned
// to: the repositories whose owner it may be in another letter case, the
// owners pinned by a name it may be, declared by its id alone, and those
// pinned by an id it may be, declared by its name alone, the claims left
// unread that may name it, and the AWS accounts or Organizations whose
// members were not read that may hold it or be held by it, each with the
// grants they are of, in the order the grants come.
type raised struct {
	repositories, names, ids, claims, members []raisedOn
	// organizations is how many Organizations the members not read are
	// of: the one declared, or each one pinned beside an account declared.
	organizations int
}

// raisedOn is what a doubt rests on, a repository's name or the claims left
// unread, and the grants it is of. unsettled is set where, of an owner
// pinned in the form a declaration does not write, declaring that form
// beside it would leave some grant's place not known.
type raisedOn struct {
	what      string
	numbers   []int
	unsettled bool
}

// on adds a grant to what a doubt rests on.
func on(of []raisedOn, what string, number int) []raisedOn {
	i := slices.IndexFunc(of, func(r raisedOn) bool { return r.what == what })
	if i < 0 {
		return append(of, raisedOn{what: what, numbers: []int{number}})
	}
	if !slices.Contains(of[i].numbers, number) {
		of[i].numbers = append(of[i].numbers, number)
	}
	return of
}

// raisedBy is the doubts declaring d raises over the grants placed: where a
// named outsider is not known, and would be known of d alone.
func raisedBy(d ring.Declaration, placed []placed) raised {
	var out raised
	for _, p := range placed {
		for _, pop := range p.placement.Populations {
			if pop.Place != ring.Outsider || pop.State != ring.StateUnknown {
				continue
			}
			for _, o := range pop.Owners {
				switch {
				case d.MayHoldRepository(o, p.facts):
					out.repositories = on(out.repositories, o.Value, p.number)
				case mayBeBy(pop, d, o) == ring.ByIDAlone:
					as, other := d, d
					as.Name, other.Name = o.Value, o.Value+"0"
					out.names = unsettledOn(on(out.names, o.Value, p.number), o.Value, !p.settledBy(d, pop.Term, as, other))
				case mayBeBy(pop, d, o) == ring.ByNameAlone:
					as, other := d, d
					as.ID, other.ID = o.Value, o.Value+"0"
					out.ids = unsettledOn(on(out.ids, o.Value, p.number), o.Value, !p.settledBy(d, pop.Term, as, other))
				}
				if d.MembersUnread(o, slices.Concat(p.mine.declared, p.mine.recognised)) {
					out.members = on(out.members, o.Declaration(), p.number)
				}
			}
			for _, doubt := range pop.Doubts {
				if doubt.Declaration == d && len(doubt.Unread) > 0 {
					claims := make([]string, len(doubt.Unread))
					for i, claim := range doubt.Unread {
						claims[i] = string(claim)
					}
					out.claims = on(out.claims, prose(claims), p.number)
				}
			}
		}
	}
	out.organizations = len(out.members)
	if d.Scope == ring.ScopeOrganisation {
		out.organizations = 1
	}
	return out
}

// unsettledOn marks what a doubt rests on as one that declaring the form
// not written would leave unsettled, where it is.
func unsettledOn(of []raisedOn, what string, unsettled bool) []raisedOn {
	i := slices.IndexFunc(of, func(r raisedOn) bool { return r.what == what })
	of[i].unsettled = of[i].unsettled || unsettled
	return of
}

// settledBy reports whether declaring the owner d declares written whole
// in its place, once as the owner pinned and once as another, leaves the
// grant's alternative term at a place that is known either way, as the
// classifier places the grant again beside it and every other owner: only
// then would declaring it whole settle what d leaves not known. A
// placement kept without its grant shows nothing settled.
func (p placed) settledBy(d ring.Declaration, term int, as, other ring.Declaration) bool {
	if p.grant == nil {
		return false
	}
	for _, whole := range []ring.Declaration{as, other} {
		declared := slices.Clone(p.mine.declared)
		for i := range declared {
			if declared[i] == d {
				declared[i] = whole
			}
		}
		again := ring.Classify(*p.grant, p.facts, ownership{declared: declared, recognised: p.mine.recognised}.all())
		if slices.ContainsFunc(again.Populations, func(pop ring.Population) bool { return pop.Term == term && pop.State == ring.StateUnknown }) {
			return false
		}
	}
	return true
}

// mayBeBy is the rule by which the classifier held d, declaring one form
// of an owner alone, to be possibly o, pinned in the other, as the
// population records it, and 0 where it did not.
func mayBeBy(pop ring.Population, d ring.Declaration, o ring.Owner) ring.Form {
	for _, m := range pop.MayBe {
		if m.Declaration == d && m.Owner == o {
			return m.By
		}
	}
	return 0
}

// boundsOf is what was not read and can narrow the rings, each where it can
// narrow a grant the rings place, with its sentence, and the line that
// names them all; nil where nothing can. rcps is why the organisation's
// resource control policies cannot narrow them, as Answer.RCPsDoNotApply
// says it, and empty where nothing read says so.
//
// The organisation's resource control policies, on every answer but one
// whose rcps says why not: STS supports them, and they "apply to the
// resources that are authorized as part of an operation request"
// (https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps.html),
// which for sts:AssumeRole, sts:AssumeRoleWithSAML and
// sts:AssumeRoleWithWebIdentity is the role
// (https://docs.aws.amazon.com/service-authorization/latest/reference/list_awssecuritytokenservice.html).
// The same page names three roles they do not reach. A service-linked
// role: "RCPs also do not impact AWS services' ability to assume a
// service-linked role; that is, the service-linked role's trust policy is
// also not impacted by RCPs", which reaches only a role whose trust admits
// its service and nobody else, as managedBy holds it. A role in the
// management account: "RCPs affect only resources in member accounts in
// the organization. They have no effect on resources in the management
// account." A role of an account in no organization: "RCPs affect only
// resources that are managed by accounts that are part of the organization
// which has attached the RCPs. They don't affect resources from accounts
// outside the organization." A trust policy says neither what made its
// role nor where it is, so read alone the bound stays; a scan's bundle
// says each (Bundle.rcpsDoNotApply).
//
// The calling accounts' service control policies, and each caller's own
// policies, where a placed grant may admit an AWS principal: its issuer is
// AWS's, or its principal is not modelled. "SCPs affect only IAM users and
// roles that are managed by accounts that are part of the organization"
// (https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html),
// never a token's holder or a service. A caller in another account is
// allowed "only if both evaluations return a decision of Allow", its own
// account's included
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic-cross-account.html),
// and in any account an explicit deny in the identity-based policies,
// permissions boundaries or session policies that apply to the request
// refuses it
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html).
//
// This account's identity providers, where a placed grant may be read
// through one, as needsAProvider says, an identity pool's only where it is
// written as an OIDC provider's ARN, which names a provider of the account
// the ARN names; and the identity providers of each identity pool's
// account, where a placed grant is an identity pool's, as readByAPool says.
//
// The settings of each audience, for each issuer that mints tokens to
// people with no account.
func boundsOf(placed []placed, rcps string) *Bounds {
	b := &Bounds{}
	var names []string
	add := func(id, issuer, platform string) {
		b.Items = append(b.Items, Bound{Bound: id, Issuer: issuer, Sentence: withoutControls(boundWords(id, platform))})
		names = append(names, boundName(id, platform))
	}
	awsPrincipals, providers, pools := false, false, false
	for _, p := range placed {
		if p.placement.Outcome == ring.Placed {
			awsPrincipals = awsPrincipals || p.issuer == aws.AWSPrincipalIssuer || !p.facts.PrincipalModelled
			pool := p.readByAPool()
			pools = pools || pool
			providers = providers || p.needsAProvider() && (!pool || strings.HasPrefix(p.principal, "arn:"))
		}
	}
	if rcps == "" {
		add(rcpBound, "", "")
	}
	if awsPrincipals {
		add(scpBound, "", "")
		add(callersBound, "", "")
	}
	if providers {
		add(providersBound, "", "")
	}
	if pools {
		add(poolProvidersBound, "", "")
	}
	for _, p := range placed {
		if p.mintsWithoutAccounts() && !containsIssuer(b.Items, string(p.issuer)) {
			add(settingsBound, string(p.issuer), p.platform)
		}
	}
	if len(names) == 0 {
		return nil
	}
	b.Sentence = withoutControls(boundsWords(names))
	return b
}

// readWithoutAProvider are the identity providers AWS builds in whose
// grants are read through none of the account's: "An OIDC federated
// principal can represent an OIDC IDP in your AWS account, or the 4 built
// in identity providers", each written by its name, while "When using a
// OIDC provider you add to your account, such as GitHub, you specify the
// provider's ARN"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html);
// and "If you are using an OIDC identity provider from either Google,
// Facebook, or Amazon Cognito, do not create a separate IAM identity
// provider" (https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_create_oidc.html).
// Amazon Cognito is built in and is not one of them: an identity pool reads
// OIDC and SAML sign-ins through the IAM identity providers of its account,
// "Choose an OIDC identity provider from the IAM IdPs in your AWS account"
// (https://docs.aws.amazon.com/cognito/latest/developerguide/open-id.html),
// and "Choose a SAML identity provider from the IAM IdPs in your AWS
// account" (https://docs.aws.amazon.com/cognito/latest/developerguide/saml-identity-provider.html).
var readWithoutAProvider = []string{"www.amazon.com", "graph.facebook.com", "accounts.google.com"}

// cognitoIssuer is the issuer of every identity pool's tokens, normalised.
const cognitoIssuer trust.IssuerRef = "https://cognito-identity.amazonaws.com"

// needsAProvider reports whether a grant may be read through one of this
// account's identity providers, an identity pool's grant aside, which
// readByAPool answers for unless it is written as an OIDC provider's ARN:
// one of a SAML provider, which "must be in the same
// account that the role is in"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_saml.html);
// one of an OIDC provider, unless the statement writes it by the name of
// Login with Amazon, Facebook or Google, since no page says whether any
// other name, as a host written alone, is read without a provider of the
// account; the face of a "*" whose actions a token or a SAML sign-in may be
// presented through; and one whose principal is not modelled, which may be
// any.
func (p placed) needsAProvider() bool {
	switch {
	case !p.facts.PrincipalModelled || aws.IsSAMLIssuer(p.issuer):
		return true
	case p.issuer == "":
		return p.facts.Issuerless != aws.AWSServices
	case strings.HasPrefix(string(p.issuer), "https://"):
		return !slices.Contains(readWithoutAProvider, p.principal)
	}
	return false
}

// readByAPool reports whether the grant is an identity pool's, whose
// sign-ins are read through the identity providers of the pool's own
// account, which need not be the role's: "Enhanced-flow authentication
// requires that the IAM role be in the same AWS account as the identity
// pool. But in basic authentication, where your application composes the
// AssumeRoleWithWebIdentity request, your application can request to
// assume a role in a different account. Your cross-account assume role
// request will fail, though, if the destination role has a legacy trust
// policy that doesn't enforce the aud condition."
// (https://docs.aws.amazon.com/cognito/latest/developerguide/iam-roles.html).
// So a grant with no aud condition admits only pools of the role's own
// account, whose providers the bound still names truly as each pool's.
// The pool's account is never read as the role's: aud carries "the identity
// pool ID", a region and an id, and the pool's account is in its token
// alone, which "contains information about the originating AWS account of
// the identity pool" (the same page); and the engine reads no pool, nor
// which flow a pool uses.
func (p placed) readByAPool() bool {
	return p.issuer == cognitoIssuer
}

// mintsWithoutAccounts reports whether a term of the grant is placed with
// anyone because its issuer mints tokens to people with no account.
func (p placed) mintsWithoutAccounts() bool {
	for _, pop := range p.placement.Populations {
		if pop.Basis == ring.TokensWithoutAccount {
			return true
		}
	}
	return false
}

func containsIssuer(items []Bound, issuer string) bool {
	for _, b := range items {
		if b.Issuer == issuer {
			return true
		}
	}
	return false
}

// platforms are the platforms the row's populations are on, each once, in
// the order of the grants: those a population is on for certain, and then
// the rest.
func (r row) platforms() (sure, unsure []string) {
	pops := r.populations()
	for _, p := range pops {
		if certain(p) && !slices.Contains(sure, p.grant.platform) {
			sure = append(sure, p.grant.platform)
		}
	}
	for _, p := range pops {
		if !slices.Contains(sure, p.grant.platform) && !slices.Contains(unsure, p.grant.platform) {
			unsure = append(unsure, p.grant.platform)
		}
	}
	return sure, unsure
}

// reason is why populations are placed where they are, for a sentence that
// gives one: the basis they share, when they share one and each is read as
// a bound or none is, and the grant of the first, whose issuer that
// sentence names when every one of them is on it.
func reason(pops []population) (basis ring.Basis, first placed, shared, oneIssuer bool) {
	basis, first = pops[0].Basis, pops[0].grant
	shared, oneIssuer = true, true
	for _, p := range pops {
		shared = shared && p.Basis == basis && p.Bounded == pops[0].Bounded
		oneIssuer = oneIssuer && p.grant.issuer == first.issuer
	}
	return basis, first, shared, oneIssuer
}

// named is one owner a row names, by its name in a sentence, whether a
// grant lets it in for certain, and whether it is the reader's by
// recognition alone, which a sentence says in place of its being declared.
type named struct {
	ring.Owner
	name       string
	sure       bool
	recognised bool
	listed     *Listed
}

// owners are the owners the populations here are pinned to, each once, in
// the order of the grants. In a ring of the user's own they are the
// declared ones: a pin that also names an undeclared owner there only
// narrows. In any other ring they are every one, declared or not, since a
// pin naming an outsider beside a declared owner admits both.
func (r row) owners() []named {
	declaredOnly := r.place == ring.Yours || r.place == ring.People
	var out []named
	for _, p := range r.populations() {
		for _, o := range p.Owners {
			if declaredOnly && !o.Declared {
				continue
			}
			name := ownerName(o)
			listed := p.grant.listed(o)
			if i := slices.IndexFunc(out, func(n named) bool { return n.name == name }); i >= 0 {
				out[i].sure = out[i].sure || certain(p)
				// One name written in two partitions is two accounts, and
				// a vendor publishes at most one of them.
				if !sameListed(out[i].listed, listed) {
					out[i].listed = nil
				}
				continue
			}
			declared, recognised := p.grant.mine.marks(o, p.grant.facts)
			out = append(out, named{Owner: o, name: name, sure: certain(p), recognised: recognised && !declared, listed: listed})
		}
	}
	return out
}

// samlProvider is a SAML provider a row's grants trust, by the name its
// administrator gave it, and whether it is recognised, which a provider is
// only as one the account's IAM Identity Center roles trust
// (Bundle.recognised).
type samlProvider struct {
	name           string
	identityCenter bool
}

// saml is whether a population here is the face of "*" on every SAML
// provider in the role's account, and the providers the others trust.
func (r row) saml() (face bool, providers []samlProvider) {
	for _, p := range r.populations() {
		face = face || p.Basis == ring.AccountSAMLProviders
		for _, o := range p.Owners {
			_, recognised := p.grant.mine.marks(o, p.grant.facts)
			if provider := (samlProvider{name: providerName(o.Value), identityCenter: recognised}); !slices.Contains(providers, provider) {
				providers = append(providers, provider)
			}
		}
	}
	return face, providers
}

// services is whether a population here is the face of "*" on every AWS
// service, and the names of the services the others trust.
func (r row) services() (face bool, services []string) {
	for _, p := range r.populations() {
		face = face || p.Basis == ring.AnyService
		if name, ok := strings.CutPrefix(string(p.grant.issuer), aws.ServiceIssuerPrefix); ok && !slices.Contains(services, name) {
			services = append(services, name)
		}
	}
	return face, services
}

// intermediaries are the services on the row that the parser's table of
// intermediaries lists, in the order the row names its services.
func (r row) intermediaries() []aws.Intermediary {
	_, services := r.services()
	var out []aws.Intermediary
	for _, name := range services {
		if i, ok := aws.IntermediaryOf(name); ok {
			out = append(out, i)
		}
	}
	return out
}

// oneService reports whether the line of cloud services is one named
// service.
func (r row) oneService() bool {
	face, services := r.services()
	return !face && len(services) == 1
}

// lineOf is the line at place, or nil when it holds no grant.
func lineOf(lines []row, place ring.Place) *row {
	for i := range lines {
		if lines[i].place == place {
			return &lines[i]
		}
	}
	return nil
}

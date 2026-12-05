package report

import (
	"cmp"
	"encoding/json"
	"slices"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/registry"
	"github.com/CloudArq-net/cloudarq/internal/ring"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// Re-marking: one answer a scan kept, placed again with the owners declared
// now, without its policy. Owners move nothing but where a grant's
// populations land, and everything said of the rings follows from that, so
// the answer keeps what it read and its grants are placed again by the one
// classifier. A grant is rebuilt from what the answer states of it, its
// claims' renderings and its caveats, and only once it renders back to the
// answer's own words; it is placed again only where its populations land as
// the answer kept them, but for what the owners move. Where the answer
// cannot be re-marked exactly, it is declined, never guessed at.
//
// The owners a scan recognised as the reader's, the account it read, are
// the reader's whatever they declare later, so they are placed again with
// the owners declared now, from the answer's echo of them. Each must be one
// this build recognises, and marked where the answer kept it marked, or the
// answer is declined.

// Declined is what Remark returns in place of an answer it cannot give
// exactly: why, and the sentence a reader is shown beside the answer kept,
// which stands until the role is read again.
type Declined struct {
	V int `json:"v"`
	// Declined is why the answer is not re-marked: another build of the
	// engine wrote it; the owners declared, when the role was read or now,
	// were refused whole; or what was given is not an answer this build
	// writes. Owners refused now are the cause given whatever else holds,
	// since the next upload does not read them either. Values: engine,
	// owners, answer.
	Declined string `json:"declined"`
	Sentence string `json:"sentence"`
	Spans    []Span `json:"spans"`
}

// cause is why Remark declines, as finely as the sentence beside the decline
// says it.
type cause int

const (
	anotherEngine cause = iota
	// The answer kept is the refusal of the owners declared when the role was
	// read, so it kept no grant to place again.
	ownersRefusedAtUpload
	// The owners declared now are past their bounds, beside an answer that
	// is an error or is declined for any other cause.
	ownersRefusedNow
	notAnAnswer
)

// String is the cause as Declined writes it. Both refusals of owners are
// written as owners, and the sentence says which owners were refused.
func (c cause) String() string {
	switch c {
	case anotherEngine:
		return "engine"
	case ownersRefusedAtUpload, ownersRefusedNow:
		return "owners"
	}
	return "answer"
}

// maxAnswerNesting bounds how deep an answer given to Remark may nest. The
// deepest an answer can be is a claim's constraint in a grant's terms,
// eleven levels when a union holds an intersection, which eval's sets
// allow; the decoder recurses once per level on the WebAssembly build's
// fixed stack, so a deeper answer is refused before it is read, as a deeper
// document is (nesting.go).
const maxAnswerNesting = 32

// Remark re-marks one answer a scan kept, with the owners the user declares
// now, one a line as AdmitsFor takes them. It returns the bytes the
// findings render for the policy the answer was read from, with those
// owners and the owners the answer recognised, which for an answer that
// recognised none are AdmitsFor's; or a Declined. wrote is the engine the
// scan's findings name, and engine is this one's name as Findings records
// it: facts and words can change between builds, and a bare answer does
// not say which build wrote it. The answer is read as JSON, in whatever
// form it was kept.
func Remark(answer, owners []byte, wrote, engine string) []byte {
	return AppendRemark(nil, answer, owners, wrote, engine)
}

// AppendRemark appends to dst what Remark returns and returns the extended
// buffer, as AppendAdmits does for one policy.
func AppendRemark(dst, answer, owners []byte, wrote, engine string) []byte {
	e := &encoder{b: dst}
	// The owners are read before anything else, since every decline says
	// what the next upload does with them.
	declared := ring.ReadDeclarations(string(owners))
	if wrote != engine {
		e.declined(declining(anotherEngine, declared))
		return e.b
	}
	// No bound is set here on the answer's size: a document of 262,136 bytes
	// whose 14,561 statements each name the principal "*" is answered in
	// 66,956,465 bytes, and a bound below that would decline an answer this
	// build wrote as one it does not write. The answer is bounded before it
	// arrives, by the 25 MiB a scan's findings may take, and by the loader,
	// which replaces an instance that traps or grows past its memory bound.
	var kept Answer
	if nesting(answer, maxAnswerNesting, "answer") != nil || json.Unmarshal(answer, &kept) != nil || kept.V != Version {
		e.declined(declining(notAnAnswer, declared))
		return e.b
	}
	switch {
	// The owners declared now are past their bounds, beside an answer that
	// read no grant to place again. The next upload refuses them, or never
	// reaches them when it refuses the document first, and an error does not
	// always say which; either way the role keeps the answer it has.
	case kept.Error != "" && declared.Overrun != nil:
		e.declined(declining(ownersRefusedNow, declared))
	// The owners declared at upload were refused whole after the document
	// was read, so no grant was kept; those declared now are read at the
	// next upload.
	case kept.Error != "" && isOverrunWords(kept.Error):
		e.declined(declining(ownersRefusedAtUpload, declared))
	// The document is read before the owners, so they change nothing of an
	// answer that stopped at it.
	case kept.Error != "":
		e.answer(kept)
	case kept.Document == nil:
		e.declined(declining(notAnAnswer, declared))
	// A document was read, and a declaration past its bounds is refused
	// whole, as admits refuses it.
	case declared.Overrun != nil:
		e.answer(Answer{V: Version, Error: overrunWords(*declared.Overrun), Grants: []Grant{}})
	default:
		recognised, ok := recognisedOf(kept)
		if !ok {
			e.declined(declining(notAnAnswer, declared))
			break
		}
		remarked, ok := remark(kept, declared, recognised)
		if !ok {
			e.declined(declining(notAnAnswer, declared))
			break
		}
		e.answer(remarked)
	}
	return e.b
}

// remark places every grant of a document's answer with the owners
// declared and recognised, and says again everything that follows from
// where they land. ok is false when a grant is not one this build placed.
func remark(a Answer, declared ring.Declarations, recognised []ring.Declaration) (Answer, bool) {
	where, ok := keptManagement(a)
	if !ok {
		return Answer{}, false
	}
	mine := ownership{declared: declared.Owners, recognised: recognised}
	grants := make([]trust.Grant, len(a.Grants))
	for i := range a.Grants {
		grant, ok := grantOf(a.Grants[i])
		if !ok || a.Grants[i].Number != i+1 {
			return Answer{}, false
		}
		grants[i] = grant
	}
	if a.RCPsDoNotApply == rcpsServiceLinked && !oneServiceOnly(grants) {
		return Answer{}, false
	}
	refusals := deniesOf(grants)
	// the owners the answer was kept with, beside those declared now
	either := mine.all()
	if a.Declarations != nil {
		either = append(slices.Clip(either), ring.ReadDeclarations(strings.Join(a.Declarations.Normalised, "\n")).Owners...)
	}
	placements := make([]placed, len(a.Grants))
	for i, grant := range grants {
		g := &a.Grants[i]
		facts, platform := factsOf(grant.Issuer, g.Populations)
		placements[i] = placed{number: g.Number, issuer: grant.Issuer, facts: facts, platform: platform, placement: ring.Classify(grant, facts, mine.all()), mine: mine, principal: keptPrincipal(g.Populations), grant: &grants[i]}
		kept := g.Populations
		g.Placement, g.PlacementState, g.Populations = placements[i].stated(grant, refusals)
		if !onlyOwnersMoved(kept, g.Populations, grant, facts, mine.all(), either) || !placements[i].wayAgain(g.Populations, kept) || !keysAgain(g.Populations, kept) {
			return Answer{}, false
		}
		g.findingParts()
	}
	for i := range a.Grants {
		for j := range placements[i].placement.Populations {
			if !fixAgain(a.Grants[i].Populations[j].Way, placements, grants, declared) {
				return Answer{}, false
			}
		}
	}
	a.locate(where)
	a.Headline, a.Rings, a.Beside, a.Refused, a.Nobody, a.Declarations, a.Bounds, a.Remarks = nil, nil, nil, nil, nil, nil, nil, nil
	a.rings(placements, grants, declared)
	return a, true
}

// oneServiceOnly reports whether every grant of an answer that may admit
// is one AWS service's, and one does: the only answer this build says is
// of a service-linked role (managedBy). The role's path, which says the
// rest, is not in the answer, so a role at "/" trusting one service alone
// is not told from one AWS made; nor is "management-account" or
// "not-a-member" checked against anything but the findings kept, which an
// answer with none does not have: where the role is, the answer alone does
// not show.
func oneServiceOnly(grants []trust.Grant) bool {
	for _, g := range grants {
		if g.Effect != trust.Deny {
			service, ok := strings.CutPrefix(string(g.Issuer), aws.ServiceIssuerPrefix)
			return ok && service != "" && !strings.Contains(service, "/") && onlyServiceAdmits(grants, g.Issuer)
		}
	}
	return false
}

// keptManagement is where the role an answer is of is, as its findings
// kept it, which owners move nothing of: each finding placed again says
// it again. Beside them, what the answer kept as keeping the resource
// control policies off its bounds says it too, as the bundle did
// (Bundle.rcpsDoNotApply): the management account is yes, no Organization
// is not-known, and nothing said is never yes, which would have said the
// management account; a service-linked role says nothing of where it is.
// An answer that says it nowhere says not-known. ok is false where two
// findings kept disagree, one says what no finding this build writes says,
// or the findings and what keeps the bound off disagree, or that is what
// this build never writes. The bound is said again from it (boundsOf),
// never from the bounds kept.
func keptManagement(a Answer) (string, bool) {
	where := ""
	for _, g := range a.Grants {
		for _, p := range g.Populations {
			if p.Finding == nil {
				continue
			}
			m := p.Finding.Inputs.Management
			if m != inputYes && m != inputNo && m != inputNotKnown || where != "" && m != where {
				return "", false
			}
			where = m
		}
	}
	said := ""
	switch a.RCPsDoNotApply {
	case rcpsManagement:
		said = inputYes
	case orgNone:
		said = inputNotKnown
	case "":
		if where == inputYes {
			return "", false
		}
	case rcpsServiceLinked:
		// a service-linked role's answer keeps no finding: its grants are
		// its service's alone (remark checks them, oneServiceOnly)
		if where != "" {
			return "", false
		}
	default:
		return "", false
	}
	if said != "" && where != "" && where != said {
		return "", false
	}
	where = cmp.Or(where, said, inputNotKnown)
	return where, true
}

// keysAgain sets the keys of each finding placed again that meets the rule
// its finding kept met: the role, the issuer and the term they were made
// from are the ones they would be made from now, since owners move none of
// them, so they are the keys the findings would give. A finding that meets
// a rule only now, or meets another, has none, since an answer does not
// name the role it is of; the next read of the role gives them. It is
// false where a finding kept has keys this build does not write: one
// without the other, or either not the lowercase hex of a SHA-256.
func keysAgain(placed, kept []Population) bool {
	for j := range placed {
		k := kept[j].Finding
		if k == nil {
			continue
		}
		if (k.ID == "") != (k.PairingKey == "") || k.ID != "" && (!isSumHex(k.ID) || !isSumHex(k.PairingKey)) {
			return false
		}
		if f := placed[j].Finding; f != nil && f.Rule == k.Rule {
			f.ID, f.PairingKey = k.ID, k.PairingKey
		}
	}
	return true
}

// wayAgain sets the way of each population placed again: who it is and
// what is asked of it follow from where it lands, and are said again; the
// principal as written and how the statement lets it in do not move with
// the owners, and are kept, as is the fix, which fixAgain says again once
// every grant is placed. ok is false when a population kept has no way,
// which every population this build places has.
func (p placed) wayAgain(placed, kept []Population) bool {
	for j := range placed {
		if kept[j].Way == nil {
			return false
		}
		who, questions := p.whoOf(j)
		placed[j].Way = &Way{Principal: kept[j].Way.Principal, Who: who, How: kept[j].Way.How, Questions: questions, Fix: kept[j].Way.Fix}
	}
	return true
}

// fixAgain sets the fix of a population placed again, with every grant of
// the answer placed again as placements. Owners move nothing of a fix but
// the headline a proven edit leaves: the edit was offered only when every
// grant it leaves is one of the policy's own, placed by the same facts, so
// the edited policy's answer is the grants placed again without those the
// edit takes out, whoever the owners are. The rest of a fix depends on the
// policy alone and is kept, whatever the owners were (fixes). ok is false
// for a population that kept no fix, or kept a proven one without its
// edit, neither of which this build writes.
func fixAgain(w *Way, placements []placed, grants []trust.Grant, declared ring.Declarations) bool {
	switch {
	case w.Fix == nil:
		return false
	case w.Fix.Status != fixProven:
		return true
	case w.Fix.Edit == nil:
		return false
	}
	fix := *w.Fix
	// The policy that replaces a whole one keeps none of its grants, and
	// none of its own lets anyone in, whoever the owners are: the
	// headline it opens on does not move with them.
	if fix.Edit.Removes == removedName(removedPolicy) {
		return true
	}
	var left []placed
	for _, p := range placements {
		if !slices.Contains(fix.Edit.GrantNumbers, p.number) {
			left = append(left, p)
		}
	}
	var after Answer
	after.rings(left, grants, declared)
	fix.After = after.Headline
	w.Fix = &fix
	return true
}

// recognisedOf reads the owners an answer recognised as the reader's from
// its echo, as the findings write them: the AWS account a scan read, then
// each SAML provider that account's IAM Identity Center roles trust, once
// and in order, each written as a declaration of it writes it, with the
// words its scope takes. ok is false for anything else, which
// this build never recognises: a provider without the account, one of
// another account, one by a name IAM could not give it, providers in two
// partitions, or a second account.
func recognisedOf(a Answer) (recognised []ring.Declaration, ok bool) {
	if a.Declarations == nil || len(a.Declarations.Recognitions) == 0 {
		return nil, true
	}
	for i, r := range a.Declarations.Recognitions {
		d := ring.ReadDeclarations(r.Declaration)
		if len(d.Owners) != 1 || len(d.Refused) != 0 || d.Owners[0].String() != r.Declaration || r.Sentence != recognisedBy(d.Owners[0].Scope) {
			return nil, false
		}
		owner := d.Owners[0]
		switch {
		case i == 0 && owner.Scope == ring.ScopeAccount:
		case i == 0 || owner.Scope != ring.ScopeProvider || !providerOf(owner, recognised):
			return nil, false
		case i > 1 && owner.Value <= recognised[i-1].Value:
			return nil, false
		}
		recognised = append(recognised, owner)
	}
	return recognised, true
}

// providerOf reports whether a SAML provider's ARN, which a declaration
// holds to IAM's form for one, is one the findings could recognise after
// those before it, the account first: in the account, by a name IAM could
// give it, and in the partition of any provider before it, since a bundle
// is read in one partition. An answer does not say which partition that
// was, so the first provider's partition is not held to anything.
func providerOf(provider ring.Declaration, before []ring.Declaration) bool {
	fields := strings.SplitN(provider.Value, ":", 6)
	if len(fields) != 6 || fields[4] != before[0].Value {
		return false
	}
	if name, ok := strings.CutPrefix(fields[5], "saml-provider/"); !ok || !isSAMLProviderName(name) {
		return false
	}
	return len(before) == 1 || strings.SplitN(before[1].Value, ":", 3)[1] == fields[1]
}

// grantOf is the grant an answer states, as the classifier reads one: its
// issuer, its effect, and its admitted set, each claim built from its
// rendering, which is eval's canonical statement of a set, with the caveats
// its notes carry. ok is false unless the set built renders as the answer's
// admits and is exact exactly when the answer says the grant is. The
// caveats are read from the notes alone, so the set holds whichever notes
// the answer kept, and comparing the two says only that they are in eval's
// order, each once. Notes lost whole leave a set built exact beside a grant
// the answer calls inexact; notes lost in part are caught where they would
// move the grant, since a caveat moves a population only through its basis
// and state, which remark holds to those kept.
func grantOf(g Grant) (trust.Grant, bool) {
	terms := make([]eval.Term, 0, len(g.Terms))
	for _, rows := range g.Terms {
		term := eval.Term{}
		for _, row := range rows {
			// The subject's row the answer adds to a grant that names no
			// claim but the audience: no term eval builds holds Any.
			if row.Constraint.Kind == kindAny {
				continue
			}
			set, ok := setOf(row.Rendered)
			if !ok {
				return trust.Grant{}, false
			}
			term[eval.ClaimKey(row.Claim)] = set
		}
		terms = append(terms, term)
	}
	admits := eval.NewAdmittedSet(terms...)
	var caveats []eval.Caveat
	for _, n := range g.Notes {
		if n.Kind == "caveat" {
			c := eval.Caveat{Claim: eval.ClaimKey(n.Claim), Reason: n.Message, Source: n.Source}
			caveats = append(caveats, c)
			admits = admits.WithCaveat(c)
		}
	}
	if admits.String() != g.Admits || admits.Exact() != g.Exact || !slices.Equal(admits.Caveats(), caveats) {
		return trust.Grant{}, false
	}
	return trust.Grant{Target: target, Issuer: trust.IssuerRef(g.Issuer), Effect: trust.Effect(g.Effect), Admits: admits}, true
}

// setOf is the set a claim's rendering states. A value, a pattern and the
// lists of them are read by the reader that reads them for the answer's
// constraint; an Unknown is read here, because the constraint carries its
// reasons joined into one, which cannot be split back, and the rendering
// quotes each.
func setOf(rendered string) (eval.StringSet, bool) {
	if reasons, ok := strings.CutPrefix(rendered, "?("); ok {
		return unknownOf(reasons)
	}
	if listsDeep(rendered) > maxListNesting {
		return nil, false
	}
	c, rest, err := parseConstraint(rendered)
	if err != nil || rest != "" {
		return nil, false
	}
	return c.set(), true
}

// maxListNesting is how deep eval nests the lists of a rendering: a union
// whose members are intersections. The reader and the builder below recurse
// once per list, and a rendering given to Remark is not eval's until it has
// rendered back, so one nested deeper is refused before either sees it.
const maxListNesting = 2

// listsDeep is how deep a rendering nests its parenthesised lists, outside
// the values it quotes, which may hold parentheses of their own.
func listsDeep(rendered string) int {
	depth, deepest := 0, 0
	quoted, escaped := false, false
	for i := 0; i < len(rendered); i++ {
		switch b := rendered[i]; {
		case escaped:
			escaped = false
		case quoted && b == '\\':
			escaped = true
		case b == '"':
			quoted = !quoted
		case quoted:
		case b == '(':
			depth++
			deepest = max(deepest, depth)
		case b == ')':
			depth--
		}
	}
	return deepest
}

// set builds the constraint with eval's own constructors, each of which
// normalises as the set read from a policy was normalised.
func (c Constraint) set() eval.StringSet {
	switch c.Kind {
	case kindExact:
		return eval.Exact(c.Value)
	case kindLike:
		return eval.Glob(c.Value)
	case kindAnycase:
		return eval.IgnoringCase(c.Value)
	}
	s := c.Members[0].set()
	for _, m := range c.Members[1:] {
		if c.Kind == kindUnion {
			s = s.Join(m.set())
		} else {
			s = s.Meet(m.set())
		}
	}
	return s
}

// unknownOf is the Unknown whose reasons follow "?(" in a rendering, each
// quoted, separated by ", ", up to the closing parenthesis.
func unknownOf(reasons string) (eval.StringSet, bool) {
	var s eval.StringSet
	for {
		reason, rest, err := unquote(reasons)
		if err != nil {
			return nil, false
		}
		if s == nil {
			s = eval.Unknown(reason)
		} else {
			s = s.Join(eval.Unknown(reason))
		}
		if rest == ")" {
			return s, true
		}
		var more bool
		if reasons, more = strings.CutPrefix(rest, ", "); !more {
			return nil, false
		}
	}
}

// factsOf is what place gives the classifier for a grant: the census's
// facts for its issuer, and the platform they are on; and the two facts the
// parser reads from the grant's statement, which the answer does not carry
// and its populations were placed by, one for one and whatever the owners:
// a principal the parser did not model places every population with the
// same basis, and so does whom a statement naming no issuer admits.
func factsOf(issuer trust.IssuerRef, populations []Population) (ring.Facts, string) {
	facts, names := registry.Facts(issuer)
	basis := func(b ring.Basis) bool {
		return slices.ContainsFunc(populations, func(p Population) bool { return p.Basis == b.String() })
	}
	facts.PrincipalModelled = !basis(ring.PrincipalNotModelled)
	switch services, saml := basis(ring.AnyService), basis(ring.AccountSAMLProviders); {
	case services && saml:
		facts.Issuerless = aws.AWSServicesAndAccountSAMLProviders
	case services:
		facts.Issuerless = aws.AWSServices
	case saml:
		facts.Issuerless = aws.AccountSAMLProviders
	}
	return facts, platformName(issuer, names)
}

// onlyOwnersMoved reports whether a grant's populations as the answer kept
// them and as placed again differ in nothing but what declaring owners
// moves: where each lands, and which of its owners are declared. Which are
// recognised does not move, since it does not depend on what is declared.
// Nor does a population's state, but for one pinned to an owner's name
// while the census leaves the issuer's case rule unverified: a name
// declared that differs from the owner's in letter case alone, declared or
// recognised, may be that owner or another, so the population's place goes
// from known to not known, and never back, which a re-mark cannot tell
// from a doubt such a name still raises; and for one
// of a term holding a value matched ignoring case while the census does not
// say names are one owner in every casing: such a value admits its owners
// in casings it does not name, so a named outsider it pins is not known,
// and the same population is known once another pin, declared whole, places
// it in the user's ring; and for one pinned beside a constraint the
// classifier did not read: that constraint may leave the population to a
// declared owner its pins do not show to be another, or may name one
// declared by a name in another letter case, so a named outsider is not
// known while such an owner is declared, and is once none is; and for one
// pinned to an owner's name while an owner declared by an id, either, as
// the answer was kept or as declared now: an owner declared by its id alone
// may be the one the name pins, and an id pin beside the name may admit
// another id than the one declared, or go unread, so the population's
// place may go from known to not known as such an owner is declared, and
// back as it no longer is; and, the mirror, for one pinned to an owner's
// id while an owner declared by a name, either: an owner declared by its
// name alone may be the one the id pins; and for one pinned to an AWS
// account while an Organization is declared, or to an Organization while
// an account is, either: whether the one holds the other is what the
// Organization's members say, which a trust policy does not, so the
// population is not known as such an owner is declared, and is once none
// is (ring.Declaration.MembersUnread). The rest follows from the grant
// and the facts factsOf read from the populations kept, so a grant whose
// populations say otherwise, or were lost, was not placed by this build
// from what the answer states, and is not placed again.
func onlyOwnersMoved(kept, placed []Population, grant trust.Grant, facts ring.Facts, declared, either []ring.Declaration) bool {
	caseUnsettled := facts.Tenancy != nil && !facts.Tenancy.NamesCaseKnown
	oneInEveryCase := facts.Tenancy != nil && facts.Tenancy.NamesCaseKnown && facts.Tenancy.NamesIgnoreCase
	terms := grant.Admits.Terms()
	inAnotherCase := func(o Owner) bool {
		return o.Scope == ring.ScopeOwner.String() && o.Kind == ring.KindName.String() && o.Declaration != "" &&
			slices.ContainsFunc(declared, func(d ring.Declaration) bool {
				return d.Namespace == ring.NamespaceGitHub && d.Scope == ring.ScopeOwner && inLetterCaseAlone(d.Name, o.Value)
			})
	}
	return slices.EqualFunc(kept, placed, func(k, p Population) bool {
		doubted := caseUnsettled && k.State == ring.StateExact.String() && p.State == ring.StateUnknown.String() && slices.ContainsFunc(p.Owners, inAnotherCase)
		stateMoves := doubted || !oneInEveryCase && ignoresCase(terms[p.Term]) ||
			p.Basis == ring.Pinned.String() && (ring.UnreadBesidePins(grant, facts, p.Term) || nameBesideAnID(p.Owners, either) || idBesideAName(p.Owners, either) || memberBeside(p.Owners, either))
		return k.Term == p.Term && (k.State == p.State || stateMoves) && k.Basis == p.Basis &&
			slices.EqualFunc(k.Owners, p.Owners, func(a, b Owner) bool {
				same := sameListed(a.Listed, b.Listed)
				a.Declared, b.Declared, a.Listed, b.Listed = false, false, nil, nil
				return a == b && same
			})
	})
}

// nameBesideAnID reports whether a population pins an owner by its name
// while one of the owners declared names an id, as onlyOwnersMoved says.
func nameBesideAnID(owners []Owner, declared []ring.Declaration) bool {
	return slices.ContainsFunc(owners, func(o Owner) bool {
		return o.Scope == ring.ScopeOwner.String() && o.Kind == ring.KindName.String()
	}) && slices.ContainsFunc(declared, func(d ring.Declaration) bool { return d.ID != "" })
}

// idBesideAName reports whether a population pins an owner by its id
// while one of the owners declared names a name, as onlyOwnersMoved says.
func idBesideAName(owners []Owner, declared []ring.Declaration) bool {
	return slices.ContainsFunc(owners, func(o Owner) bool {
		return o.Scope == ring.ScopeOwner.String() && o.Kind == ring.KindID.String()
	}) && slices.ContainsFunc(declared, func(d ring.Declaration) bool { return d.Name != "" })
}

// memberBeside reports whether a population pins an AWS account while one
// of the owners declared is an Organization, or an Organization while one
// is an account, as onlyOwnersMoved says.
func memberBeside(owners []Owner, declared []ring.Declaration) bool {
	declares := func(scope ring.Scope) bool {
		return slices.ContainsFunc(declared, func(d ring.Declaration) bool {
			return d.Namespace == ring.NamespaceAWS && d.Scope == scope && !d.IsHeldMember()
		})
	}
	return slices.ContainsFunc(owners, func(o Owner) bool {
		return o.Scope == ring.ScopeAccount.String() && declares(ring.ScopeOrganisation) || o.Scope == ring.ScopeOrganisation.String() && declares(ring.ScopeAccount)
	})
}

// inLetterCaseAlone reports whether two names differ, and differ in ASCII
// letter case alone: the classifier's case rule folds those letters and no
// other character.
func inLetterCaseAlone(a, b string) bool {
	if a == b || len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		if lowerASCII(a[i]) != lowerASCII(b[i]) {
			return false
		}
	}
	return true
}

func lowerASCII(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

// ignoresCase reports whether a term holds a value matched ignoring case,
// as a claim's set or among the alternatives or patterns of one.
func ignoresCase(term eval.Term) bool {
	for _, set := range term {
		if shapeIgnoresCase(eval.ShapeOf(set)) {
			return true
		}
	}
	return false
}

func shapeIgnoresCase(s eval.Shape) bool {
	return s.Kind == eval.ShapeIgnoringCase || slices.ContainsFunc(s.Members, shapeIgnoresCase)
}

// declining is the Declined for why, in the engine's words, beside the
// owners declared now. Owners past their bounds are refused whole by the
// next upload, or never reached when it refuses the document first, so
// whatever else declines the answer, the decline is theirs: every other
// says that the role is read again with the owners declared now, and the
// next upload does not read these.
func declining(why cause, declared ring.Declarations) Declined {
	if declared.Overrun != nil {
		why = ownersRefusedNow
	}
	spans := stripped(declinedWords(why))
	return Declined{V: Version, Declined: why.String(), Sentence: plain(spans), Spans: spans}
}

func (e *encoder) declined(d Declined) {
	saved := e.begin()
	e.num("v", d.V)
	e.str("declined", d.Declined)
	e.str("sentence", d.Sentence)
	e.spans("spans", d.Spans)
	e.end(saved)
}

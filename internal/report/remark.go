package report

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/jsonread"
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
// claims' renderings and its caveats, and everything those facts settle of
// it is said again by the function that said it when the policy was read
// (Grant.settle): its set and what is true of the set, the rows of its
// terms, its caption and its witness. An answer that keeps any of them
// otherwise is declined, so words edited where the answer was kept are not
// passed on as true. Its effect, which the parser reads from the statement
// and the answer does not quote, is held to the placement kept, which says
// whether it is a Deny, to the notes kept of its statement, which say
// whether it is Unknown, and to what it settles (Remark). A grant is placed
// again only where its populations land as the answer kept them, but for
// what the owners move. Where the answer cannot be re-marked exactly, it is
// declined, never guessed at.
//
// The owners a scan recognised as the reader's, the account it read, are
// the reader's whatever they declare later, so they are placed again with
// the owners declared now, from the answer's echo of them. Each must be one
// this build recognises, and marked where the answer kept it marked, or the
// answer is declined. So are the facts the scan placed every grant by that
// no grant states: the memberships its bundle held, the account read and
// the account that manages its AWS Organization, each in that Organization,
// which the echo keeps beside the account; and what the conditions on
// aws:PrincipalOrgPaths of a grant's statement say, which a grant of AWS
// principals keeps. The owners are read again beside both as the upload
// read them, and every grant is placed with what the scan placed it with.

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
// recognised none are AdmitsFor's, marked as placed again
// (Answer.PlacedAgain), since no document was read to give them; or a
// Declined. What the answer quotes of its document cannot be said again
// without the policy, so a re-mark carries it as the last read wrote it:
// the answer's error, which an answer that stopped at one holds alone, so
// that one holding anything beside it is declined; the document's
// version, digests, size, statements and anomalies, and what was taken
// off to reach it; each grant's statement and Sid, its sentence and
// spans, notes and conditions unread, and where its issuer and claims are
// written; and each way's principal as written, how it lets its
// population in, and its fix but for the headline a proven edit leaves.
// A grant's effect is held to the placement kept, since a Deny is refused
// whoever the owners are and no other grant is, and to the notes kept of
// its own statement, since the parser reads an effect as Unknown exactly
// where it notes that it read none: one on the statement's Effect member,
// missing, written twice, not a string, or neither "Allow" nor "Deny", or
// one on the statement itself, not read as one (effectUnread). An effect
// swapped for another is declined; one swapped together with the notes
// that say it is carried as kept, as the notes are, where nothing else of
// the grant turns on it. wrote is the engine the scan's findings name, and
// engine is this one's name as Findings records it: facts and words can
// change between builds, and a bare answer does not say which build wrote
// it. The answer is read as JSON, in whatever form it was kept.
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
	if nesting(answer, maxAnswerNesting, "answer") != nil || jsonread.Unmarshal(answer, &kept) != nil || kept.V != Version {
		e.declined(declining(notAnAnswer, declared))
		return e.b
	}
	switch {
	// What an answer that stopped at an error holds beside it was read from
	// no document, and no answer this build writes holds any.
	case kept.Error != "" && !errorAlone(kept):
		e.declined(declining(notAnAnswer, declared))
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
		e.placedAgain(Answer{V: Version, Error: kept.Error, Grants: []Grant{}})
	case kept.Document == nil:
		e.declined(declining(notAnAnswer, declared))
	// A document was read, and a declaration past its bounds is refused
	// whole, as admits refuses it.
	case declared.Overrun != nil:
		e.placedAgain(Answer{V: Version, Error: overrunWords(*declared.Overrun), Grants: []Grant{}})
	default:
		recognised, ok := recognisedOf(kept)
		if !ok {
			e.declined(declining(notAnAnswer, declared))
			break
		}
		// The owners are read again beside what the answer recognised and
		// the memberships it kept, as the upload read them: a No about an
		// owner recognised is refused, and so is a No about an AWS account
		// beside an AWS Organization declared, with the Organization, where
		// the scan's bundle held that account in that Organization, and
		// both are read where it did not. A policy read alone was read
		// beside no membership, as it is read again here.
		now := ring.ReadDeclarations(string(owners), recognised...)
		remarked, ok := remark(kept, now, recognised)
		if !ok {
			e.declined(declining(notAnAnswer, declared))
			break
		}
		e.placedAgain(remarked)
	}
	return e.b
}

// errorAlone reports whether an answer that stopped at an error holds the
// error alone, as every answer this build writes that stops at one does,
// whatever stopped it (answerPlaced): no grant, and none of what is said of
// a document read, which none was. The mark of an answer placed again is
// the one member beside the error that a re-mark wrote. The answer is
// compared as it writes, so a member added to Answer is held to this too.
func errorAlone(a Answer) bool {
	var k, alone encoder
	k.answer(a)
	alone.answer(Answer{V: a.V, Error: a.Error, Grants: []Grant{}, PlacedAgain: a.PlacedAgain})
	return string(k.b) == string(alone.b)
}

// remark places every grant of a document's answer with the owners
// declared and recognised, and says again everything that follows from
// where they land. ok is false when a grant is not one this build placed.
func remark(a Answer, declared ring.Declarations, recognised []ring.Declaration) (Answer, bool) {
	where, ok := keptManagement(a, heldManagement(recognised))
	if !ok {
		return Answer{}, false
	}
	used, ok := keptUsed(a)
	if !ok {
		return Answer{}, false
	}
	mine := owning(declared, recognised)
	grants := make([]trust.Grant, len(a.Grants))
	paths := make([]*aws.PathReading, len(a.Grants))
	for i := range a.Grants {
		grant, ok := grantOf(&a.Grants[i])
		if !ok || a.Grants[i].Number != i+1 {
			return Answer{}, false
		}
		grants[i] = grant
		if paths[i], ok = keptPaths(a.Grants, i); !ok {
			return Answer{}, false
		}
	}
	if a.RCPsDoNotApply == rcpsServiceLinked && !oneServiceOnly(grants) {
		return Answer{}, false
	}
	refusals, unread := deniesOf(grants), unreadDenies(grants)
	// the owners the answer was kept with; those and the ones declared now;
	// and whether these are the same, Yes and No alike
	var then []ring.Declaration
	var no []string
	if a.Declarations != nil {
		then, no = ring.ReadDeclarations(strings.Join(a.Declarations.Normalised, "\n")).Owners, a.Declarations.AnsweredNo
	}
	either := slices.Concat(mine.all(), then)
	same := slices.Equal(then, declared.Owners) &&
		slices.EqualFunc(no, declared.NotYours, func(kept string, d ring.Declaration) bool { return kept == d.Yes().String() })
	placements := make([]placed, len(a.Grants))
	// the Organization the account read is in, as the memberships the
	// answer kept hold it, as the scan placed every grant with it (place);
	// and the account being in no Organization, as the answer kept it
	organisation, inNone := ring.HeldIn(accountRead(recognised), recognised), keptInNoOrganisation(a)
	managedBy := ring.ManagedBy(accountRead(recognised), recognised)
	// what the Denies kept do to the grants of AWS principals, as the scan
	// read them (denials)
	denied := denialsAgain(a.Grants, grants)
	for i, grant := range grants {
		g := &a.Grants[i]
		facts, platform := factsOf(grant, g.Populations)
		// the answer says the role is AWS's own as the scan placed it so,
		// and oneServiceOnly held its grants to the one service above; the
		// Organization its account was read in, or its being in none; and
		// what the conditions on aws:PrincipalOrgPaths of the grant's
		// statement say, as the grant kept it
		facts.ServiceLinked, facts.Organisation, facts.ManagedBy, facts.InNoOrganisation, facts.Paths = a.RCPsDoNotApply == rcpsServiceLinked, organisation, managedBy, inNone, paths[i]
		facts.Path, facts.Partition = keptPathOf(g.Populations, accountRead(recognised)), a.Partition
		heldAgain(&facts, grant.Issuer, g.Unread, accountRead(recognised))
		facts.Bound = boundAgain(grants, a.Grants, i, facts, accountRead(recognised))
		denied.facts(&facts, grant)
		// an answer kept carries no other role's trust, so no grant to a
		// role is followed further than the scan did
		principal := keptPrincipal(g.Populations)
		kind, _, _ := identityOf(principal)
		classified, followed := provenYours(g.Populations, same).follow(grant, ring.Classify(grant, facts, mine.given()), accountRead(recognised), kind == "user")
		placement, refusing := refusing(grants, grant, classified)
		placements[i] = placed{number: g.Number, issuer: grant.Issuer, facts: facts, platform: platform, placement: placement, mine: mine, principal: principal, grant: &grants[i], conditioned: underCondition(grant, unread), refusers: refusing, spares: denied.sparing(g.Number), followed: followed}
		if !settledAgain(g, grant, &placements[i]) {
			return Answer{}, false
		}
		kept, keptExact := g.Populations, g.PlacementState == ring.StateExact.String()
		g.Placement, g.PlacementState, g.Populations = placements[i].stated(grant, refusals)
		g.captionThrough()
		if !onlyOwnersMoved(kept, g.Populations, grant, facts, mine.all(), either) || !placements[i].wayAgain(g.Populations, kept) || !keysAgain(g.Populations, kept) || !heldWordsAgain(g, &placements[i], accountRead(recognised)) || !sentenceAgain(g, grant, keptExact, &placements[i]) {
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
	// after the rings, which make the echo that keeps it where no finding
	// does
	a.markUsed(used)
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
// And so do the memberships the answer kept, held, as heldManagement reads
// them, where it kept any: a finding the owners now give, which the answer
// kept none of, is located by them as the scan located it. An answer that
// says it nowhere says not-known. ok is false where two findings kept
// disagree, one says what no finding this build writes says, or the
// findings, what keeps the bound off and the memberships disagree, or that
// is what this build never writes. The bound is said again from it
// (boundsOf), never from the bounds kept.
func keptManagement(a Answer, held string) (string, bool) {
	where := ""
	for i := range a.Grants {
		g := &a.Grants[i]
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
	if told := cmp.Or(where, said); held != "" && told != "" && told != held {
		return "", false
	}
	where = cmp.Or(where, said, held, inputNotKnown)
	return where, true
}

// keptUsed is whether the role an answer is of was used, as the answer kept
// it, which owners move nothing of: the findings of a scan say it alike of
// every way in, and an answer with no finding keeps it beside the owners
// declared (Answer.markUsed), so each finding placed again says it again.
// Neither says it of a role whose use was not read, nor of a policy read
// alone, and a finding met once marked again says not-read. ok is false
// where two findings kept disagree, or one says what no finding this build
// writes says; and where the owners' echo says what this build does not
// write there, or says it beside a finding or with no account read.
func keptUsed(a Answer) (string, bool) {
	used := ""
	for _, g := range a.Grants {
		for _, p := range g.Populations {
			if p.Finding == nil {
				continue
			}
			u := p.Finding.Inputs.Used
			if u != inputNo && u != inputNotKnown && u != inputNotRead || used != "" && u != used {
				return "", false
			}
			used = u
		}
	}
	if d := a.Declarations; d != nil && d.Used != "" {
		if used != "" || d.Memberships == nil || d.Used != inputNo && d.Used != inputNotKnown {
			return "", false
		}
		used = d.Used
	}
	return cmp.Or(used, inputNotRead), true
}

// heldManagement is whether the account read is the management account of
// its AWS Organization, as the memberships an answer kept say it, which
// the bundle held them by (heldMembers): one, the account read's alone, is
// yes, since the account that manages the Organization is the account read;
// two is no; none says nothing, as a bundle that wrote its Organization
// twice reads none and says either.
func heldManagement(recognised []ring.Declaration) string {
	switch held := slices.DeleteFunc(slices.Clone(recognised), func(d ring.Declaration) bool { return !d.IsHeldMember() }); len(held) {
	case 1:
		return inputYes
	case 2:
		return inputNo
	}
	return ""
}

// sentenceAgain says again the sentence of a grant placed again whose words
// turn on where it is placed (sentenceOf): one whose set is widened to
// everything, not exactly, beside a place that is exact all the same is
// said to admit whom the place says, with the claims not evaluated
// (placedUnread), and one whose place is not exact to admit who is not
// known (unknownWho), as the conditions on aws:PrincipalOrgPaths of the
// statement of a grant of AWS principals pin it while no owner declared
// beside the pin leaves it not known. The sentences said before those,
// of a grant whose organisations those conditions name whole
// (pathOrganisations), one a Deny refuses whole, one placed beside the
// Denies that spare its callers, which says who is not known wherever they
// leave it (pinnedByDenies), and a service's, which is never placed
// exactly, do not turn on it, and neither does any other sentence: each is
// carried as kept. Where the place moves from exact to
// not known or back, the sentence kept must be the one this build writes
// for the place kept, said by the same function over the notes kept, the
// claims among them the parser files as facts about the request
// (requestOf) said as the request's; it is then said again for the place
// now. ok is false where it is not: the sentence kept is another grant's,
// or words this build does not write there.
func sentenceAgain(g *Grant, grant trust.Grant, keptExact bool, p *placed) bool {
	nowExact := p.placement.Outcome == ring.Placed && p.placement.State == ring.StateExact
	if keptExact == nowExact || !g.Top || g.Exact || p.placement.Denied || pinnedByDenies(p.placement) || strings.HasPrefix(string(grant.Issuer), aws.ServiceIssuerPrefix) {
		return true
	}
	said := *g
	said.request, said.paths = requestOf(g.Notes), p.facts.Paths
	if _, ok := pathOrganisations(grant, &said); ok {
		return true
	}
	sentence := func(exact bool) []Span {
		if exact {
			return stripped(placedUnread(grant, &said))
		}
		return stripped(unknownWho(&said))
	}
	if !slices.Equal(g.Spans, sentence(keptExact)) || g.Sentence != plain(g.Spans) {
		return false
	}
	g.Spans = sentence(nowExact)
	g.Sentence = plain(g.Spans)
	return true
}

// requestOf are the claims a grant's notes say the parser files as facts
// about the request rather than who makes it, as its note on each says.
func requestOf(notes []Note) []trust.ClaimKey {
	var out []trust.ClaimKey
	for _, n := range notes {
		if n.Claim != "" && strings.HasSuffix(n.Message, requestFactWords) && !slices.Contains(out, trust.ClaimKey(n.Claim)) {
			out = append(out, trust.ClaimKey(n.Claim))
		}
	}
	return out
}

// requestFactWords end the parser's note on a condition key that is a fact
// about the request, not a claim of the token.
const requestFactWords = " is a fact about the request, not a claim of the token, so this parser does not evaluate it and the claim is not constrained"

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
func (p *placed) wayAgain(placed, kept []Population) bool {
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
// words its scope takes; and after them the memberships the scan read,
// which the echo keeps beside the account (membershipsOf). ok is false for
// anything else, which this build never recognises: a provider without
// the account, one of another account, one by a name IAM could not give
// it, providers in two partitions, or a second account; or memberships
// beside no account recognised.
func recognisedOf(a Answer) (recognised []ring.Declaration, ok bool) {
	if a.Declarations == nil || len(a.Declarations.Recognitions) == 0 {
		return nil, a.Declarations == nil || a.Declarations.Memberships == nil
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
	members, ok := membershipsOf(a.Declarations.Memberships, recognised[0])
	if !ok {
		return nil, false
	}
	return append(recognised, members...), true
}

// membershipsOf reads the memberships an answer kept beside the account it
// recognises, as the findings write them (Declarations.Memberships): the
// account read, then the account that manages its Organization where that
// is another, each in that Organization, by their IDs; or none, where the
// scan's bundle held none. ok is false for anything else, which no scan
// this build makes reads: none kept, which says nothing of what the scan
// read; a membership of another account first, a second of the account
// read or in another Organization, or a third; or an ID that a declaration
// does not read whole, as it is written, as an account's or an
// Organization's.
func membershipsOf(kept *[]Membership, account ring.Declaration) ([]ring.Declaration, bool) {
	if kept == nil || len(*kept) > 2 {
		return nil, false
	}
	var out []ring.Declaration
	for i, m := range *kept {
		held, ok := ring.HeldMember(m.Account, m.Organization)
		switch {
		case !ok, held.Value != m.Account, held.Organisation != m.Organization,
			i == 0 && held.Value != account.Value, i == 1 && (held.Value == out[0].Value || held.Organisation != out[0].Organisation):
			return nil, false
		}
		out = append(out, held)
	}
	return out, true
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
// its notes carry. An effect other than Allow or Deny is read as Unknown,
// as the parser reads one, so an effect this build does not write is said
// again otherwise and declined, and one it writes is held to the placement
// and the notes kept (settledAgain). ok is false where a rendering does not
// read as a set, or the caveats are not in eval's order, each once; whether
// the set renders back as the answer's admits and each claim's rendering,
// and every other member the grant settles, is settledAgain's. The caveats
// are read from the notes alone, so the set holds whichever notes the
// answer kept. Notes lost whole leave a set built exact beside a grant the
// answer calls inexact; notes lost in part are caught where they would move
// the grant, since a caveat moves a population only through its basis and
// state, which remark holds to those kept.
func grantOf(g *Grant) (trust.Grant, bool) {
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
	if !slices.Equal(admits.Caveats(), caveats) {
		return trust.Grant{}, false
	}
	effect := trust.Effect(g.Effect)
	if effect != trust.Allow && effect != trust.Deny {
		effect = trust.EffectUnknown
	}
	return trust.Grant{Target: target, Issuer: trust.IssuerRef(g.Issuer), Effect: effect, Admits: admits}, true
}

// settledAgain reports whether a grant an answer kept says what its facts
// settle as this build says it: grant, the grant it states (grantOf),
// placed as p places it, among the grants the answer kept, which say again
// which Denies refuse it whole (refusing), has its members said again (Grant.settle) with the
// notes it kept and its claims written where it kept them, and the grant
// so said writes as the grant kept, byte for byte. Every other member is
// the grant's as kept, so a difference is one of those settled. Its
// effect, which the grant is settled from, is held as well to the two
// facts the answer keeps that say it, even where nothing else of the grant
// turns on it: the placement, since a Deny is refused whoever the owners
// are and no other grant is (ring.Classify), so a grant kept refused is a
// Deny and one kept otherwise is not; and the notes of its statement, since
// the parser reads an effect as Unknown exactly where it notes that it read
// none (effectUnread), so a grant kept with such a note is an Unknown and
// one kept without is not.
func settledAgain(kept *Grant, grant trust.Grant, p *placed) bool {
	refused := slices.Equal(kept.Placement, []string{ring.Refused.String()})
	if refused != (p.placement.Outcome == ring.Refused) || effectUnread(kept) != (grant.Effect == trust.EffectUnknown) {
		return false
	}
	again := *kept
	if again.settle(grant, p, writtenAsKept(kept.Terms)) != nil {
		return false
	}
	settled := again.Caption
	again.captionThrough()
	var k, a encoder
	k.grant(kept)
	a.grant(&again)
	// the caption the placement now made may change (captionThrough)
	kept.through, kept.Caption = again.through, settled
	return string(k.b) == string(a.b)
}

// effectUnread reports whether the notes a grant kept say that the parser
// read no effect from its statement, which it then reads as Unknown: an
// anomaly on the statement's Effect member, missing, not a string, or
// neither "Allow" nor "Deny", or on the member written twice; or a
// malformed statement, one not read as a statement at all, as a value that
// is not an object or a member of the document outside the grammar, whose
// every member is unknown. A grant's notes are its own statement's alone
// (notesOf), and each says where in the document it was read, so a note is
// held to the grant's statement by that path: a note on another statement,
// or on a condition operator or a principal kind written "Effect", is not
// one.
func effectUnread(g *Grant) bool {
	statement := "statement[" + strconv.Itoa(g.Statement) + "]"
	return slices.ContainsFunc(g.Notes, func(n Note) bool {
		if n.Kind != "anomaly" {
			return false
		}
		switch n.Source {
		case statement + ".Effect":
			return true
		case statement:
			return n.Anomaly == aws.Malformed || n.Anomaly == aws.DuplicateKey && n.Construct == "Effect"
		}
		return false
	})
}

// writtenAsKept is where a grant's terms, as an answer kept them, write
// each claim: the places of its first row. The document writes a claim in
// the same places whichever term it is in, so a row of it elsewhere that
// kept others is not said again as kept, and the grant is declined.
func writtenAsKept(terms [][]Claim) func(claim string) []Written {
	return func(claim string) []Written {
		for _, rows := range terms {
			for _, row := range rows {
				if row.Claim == claim {
					return row.Written
				}
			}
		}
		return []Written{}
	}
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
// same basis, and so does whom a statement naming no issuer admits. An
// Allow naming no issuer that admits someone is kept with no population
// only where Denies refuse every population of it, which they do only where
// it is AWS services alone (refuserOf reaches no other population of it),
// so that is whom it admits.
func factsOf(grant trust.Grant, populations []Population) (ring.Facts, string) {
	facts, names := registry.Facts(grant.Issuer)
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
	case grant.Issuer == "" && grant.Effect == trust.Allow && len(populations) == 0 && !grant.Admits.IsEmpty():
		facts.Issuerless = aws.AWSServices
	}
	return facts, platformName(grant.Issuer, names)
}

// keptPathOf is whose path of IAM's the role an answer is of is on, which the
// answer carries in its populations alone: a service resting on IAM's rule
// on passing, or placed with nobody, was placed for a role on the account's
// own path, and one resting on nothing for one that was not, or whose path
// was not read, which places it alike; and a path is read with its account,
// so where the answer names none it was not read. The answer of a role AWS
// made says so of itself (ring.Facts.ServiceLinked).
func keptPathOf(populations []Population, account string) ring.RolePath {
	if slices.ContainsFunc(populations, func(p Population) bool {
		return p.Ground != ring.PassRule.String() && p.Basis != ring.ServiceAccountWorkload.String()
	}) {
		if account == "" {
			return ring.PathNotRead
		}
		return ring.AWSsPath
	}
	return ring.AccountsPath
}

// keptInNoOrganisation is whether AWS answered the scan that the account
// read is in no AWS Organization, as an answer kept it: it says so of
// itself where nothing else keeps the resource control policies off its
// bounds (orgNone), and an answer of a role AWS made, which says only
// that, kept it in a population of a service the table of standalone
// workloads lists acting for the account alone on ground service-linked,
// which a scan places so only where AWS answered so. It trusts the
// populations kept, since an answer of a role AWS made keeps the account's
// being in no Organization only in them: a population so kept in an answer
// that does not say AWS made the role, or beside memberships that hold the
// account in one, is placed otherwise again, and the answer is declined.
func keptInNoOrganisation(a Answer) bool {
	if a.RCPsDoNotApply == orgNone {
		return true
	}
	for i := range a.Grants {
		g := &a.Grants[i]
		for _, p := range g.Populations {
			if _, alone := aws.StandaloneWorkloadOf(strings.TrimPrefix(g.Issuer, aws.ServiceIssuerPrefix)); alone && strings.HasPrefix(g.Issuer, aws.ServiceIssuerPrefix) &&
				p.Basis == ring.ServiceAccountWorkload.String() && p.Ground == ring.ServiceLinked.String() {
				return true
			}
		}
	}
	return false
}

// keptPaths is what the conditions on aws:PrincipalOrgPaths of the
// statement of the answer's grant i say, as the grant kept it
// (Grant.OrgPaths), in the reading the classifier is given
// (ring.Facts.Paths): nil where it kept none, which places the grant as a
// statement writing none does. ok is false for a reading this build does
// not write: one kept on a grant of another issuer than AWS's principals,
// one that says nothing, a list left out, a pin of no organisation or of
// one twice, an id that is not an organisation's, a start that cannot
// begin one; or one other than another grant of AWS principals of the
// same statement kept, since the scan read the statement's conditions once
// for every grant of it.
func keptPaths(grants []Grant, i int) (*aws.PathReading, bool) {
	g := &grants[i]
	for at := range grants[:i] {
		other := &grants[at]
		if other.Statement == g.Statement && other.Issuer == string(aws.AWSPrincipalIssuer) && g.Issuer == other.Issuer && !samePaths(other.OrgPaths, g.OrgPaths) {
			return nil, false
		}
	}
	k := g.OrgPaths
	if k == nil {
		return nil, true
	}
	if g.Issuer != string(aws.AWSPrincipalIssuer) || k.Pins == nil || k.Starts == nil || k.Names == nil ||
		len(k.Pins) == 0 && len(k.Starts) == 0 && len(k.Names) == 0 && !k.Unsettled ||
		slices.ContainsFunc(k.Starts, func(s string) bool { return !organisationStart(s) }) ||
		slices.ContainsFunc(k.Names, func(s string) bool { return !organizationID(s) }) {
		return nil, false
	}
	r := aws.PathReading{Unsettled: k.Unsettled}
	for _, ids := range k.Pins {
		var pin []aws.Tenant
		for _, id := range ids {
			t := aws.Tenant{Scope: aws.OrganisationScope, ID: id}
			if !organizationID(id) || slices.Contains(pin, t) {
				return nil, false
			}
			pin = append(pin, t)
		}
		if len(pin) == 0 {
			return nil, false
		}
		r.Pins = append(r.Pins, pin)
	}
	if len(k.Starts) > 0 {
		r.Starts = slices.Clone(k.Starts)
	}
	if len(k.Names) > 0 {
		r.Names = slices.Clone(k.Names)
	}
	return &r, true
}

// samePaths reports whether two grants kept the same reading of the
// conditions on aws:PrincipalOrgPaths, or neither kept one.
func samePaths(a, b *OrgPaths) bool {
	if a == nil || b == nil {
		return a == b
	}
	var x, y encoder
	x.orgPaths(a)
	y.orgPaths(b)
	return string(x.b) == string(y.b)
}

// organisationStart reports whether s may begin an AWS Organization's id,
// as a condition on aws:PrincipalOrgPaths that leaves one open writes it:
// o- and at least one of the lowercase letters or digits an id holds, and
// no more than an id can.
func organisationStart(s string) bool {
	id, ok := strings.CutPrefix(s, "o-")
	return ok && id != "" && len(id) <= 32 && !strings.ContainsFunc(id, func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') })
}

// heldAgain is what the classifier read of the statement of a service
// whose place turns on its conditions on aws:SourceAccount and
// aws:SourceArn (sourcesRead): the account read, which is the account the
// answer recognises and "" where it recognises none, as for a policy read
// alone, and what the grant's conditions on those keys say together as the
// answer keeps them unread (keptSourceConditions). Nothing is taken from
// the basis kept: a population kept as acting for the account's own
// resources whose conditions do not place it so with the account
// recognised is placed otherwise again, and so declined. What the grant's
// other conditions say of whose resources it acts for is read of the same
// list, by the function a scan reads it with (besides).
func heldAgain(facts *ring.Facts, issuer trust.IssuerRef, unread []string, account string) {
	if !sourcesRead(issuer, *facts) {
		return
	}
	reading := aws.SourceReadingOf(keptSourceConditions(unread, issuer, *facts))
	facts.Account, facts.Sources, facts.Besides = account, &reading, besides(unread, facts.Organisation)
}

// boundAgain is whether the trust binds the service kept grant i names to
// the account read by a condition of its own, as the classifier is told
// (ring.Facts.Bound): the conditions on aws:SourceAccount and aws:SourceArn
// the grant keeps unread hold every request to it, read as heldAgain reads
// them; or a Deny does. An answer keeps a Deny's conditions only where
// they were not read, and not what it names ("*", {"AWS": "*"}, a
// NotPrincipal or a NotAction), so what a Deny binds is not read again:
// where every population of the grant was kept bound by a condition, a
// Deny of the grant's issuer or of none, not read exactly, every one of
// whose conditions kept unread is on either key sparing the account read
// alone (aws.SparedAccounts), is taken as the Deny the scan read. Kept
// bound beside no such Deny, the grant is placed again on whatever else
// binds it, and the answer declined.
func boundAgain(grants []trust.Grant, kept []Grant, i int, facts ring.Facts, account string) bool {
	g := grants[i]
	if !toldBound(g, account) {
		return false
	}
	if aws.SourceReadingOf(keptSourceConditions(kept[i].Unread, g.Issuer, facts)).HoldsTo(account) {
		return true
	}
	if len(kept[i].Populations) == 0 || slices.ContainsFunc(kept[i].Populations, func(p Population) bool { return p.Ground != ring.TrustCondition.String() }) {
		return false
	}
	for j, d := range grants {
		if d.Effect == trust.Deny && (d.Issuer == g.Issuer || d.Issuer == "") && !d.Exact() && sparesAlone(kept[j].Unread, account) {
			return true
		}
	}
	return false
}

// sparesAlone reports whether conditions kept unread, as unreadOf writes
// them, are some, and each is on aws:SourceAccount or aws:SourceArn under a
// negated operator sparing account alone (aws.SparedAccounts).
func sparesAlone(unread []string, account string) bool {
	for _, entry := range unread {
		if c := keptConditionOf(entry); !c.ofSource() || !slices.Equal(aws.SparedAccounts(c.operator, c.key, c.values), []string{account}) {
			return false
		}
	}
	return len(unread) > 0
}

// accountRead is the account a kept answer was read as a role of, read
// back from the owners it recognised: the account a scan read is the one
// AWS account it recognises (Bundle.recognised; a membership it holds
// recognises nobody), and "" where none or several are.
func accountRead(recognised []ring.Declaration) string {
	account := ""
	for _, d := range recognised {
		if d.Namespace != ring.NamespaceAWS || d.Scope != ring.ScopeAccount || d.Organisation != "" {
			continue
		}
		if account != "" && account != d.Value {
			return ""
		}
		account = d.Value
	}
	return account
}

// keptSourceConditions are the conditions on aws:SourceAccount and
// aws:SourceArn an answer keeps unread of a grant of issuer, each read by
// the rule the statement's were (sourceConditionAt), and read together of
// that service's requests (aws.ReadTogether), as aws.SourceConditions
// gives a statement's, for the classifier (heldAgain) and the words check
// (heldWordsAgain) alike.
func keptSourceConditions(unread []string, issuer trust.IssuerRef, facts ring.Facts) []aws.SourceCondition {
	var out []aws.SourceCondition
	for i, entry := range unread {
		if keptConditionOf(entry).ofSource() {
			out = append(out, sourceConditionAt(unread, i))
		}
	}
	service := strings.TrimPrefix(string(issuer), aws.ServiceIssuerPrefix)
	return aws.ReadTogether(out, facts.SourceKeys(service))
}

// heldWordsAgain reports whether the words the grant of a service whose
// place turns on its conditions on aws:SourceAccount and aws:SourceArn
// (sourcesRead) kept of those conditions are the ones this build writes
// for where its populations are placed again. A re-mark keeps the how
// line, the fix and the notes, and places the basis again from the
// conditions kept unread (heldAgain), so an answer whose basis and
// conditions were edited together would otherwise say the service acts
// for the account's own resources in its who line and that no condition
// holds it in the rest, or the other way round. Each population keeps the
// how line that says what the conditions kept say of whose resources its
// service acts for, and nothing else of that (whoseHow.keptAs); and
// heldFix where a condition holds the service to the account,
// organisationFix on the population of its Organization where one holds it
// to that, and neither anywhere else. A
// note, whatever it claims, ends as sourceNotes ends one, held, admitting
// none or shut out, only where the grant's placement again turns on the
// conditions kept as that ending says (sourceEnding) and sourceNoteEnds
// says a note on its key ends so; such a note ends that way. A held note
// alone is waived where the scan may have read the key otherwise than it
// is kept (keyReadAsKept). A grant placed with nobody again because the
// conditions kept admit no request, or none its service makes, kept no
// population either (onlyOwnersMoved), so the scan placed it with nobody,
// which for such a service whose set admits someone only such a reading
// does; and that reading ended every note on either key. Any other grant's
// words are not held to these.
func heldWordsAgain(g *Grant, again *placed, account string) bool {
	issuer := again.issuer
	if !sourcesRead(issuer, again.facts) {
		return true
	}
	service := strings.TrimPrefix(string(issuer), aws.ServiceIssuerPrefix)
	conditions := keptSourceConditions(g.Unread, issuer, again.facts)
	name := Span{Text: service, Mark: "code"}
	w, _ := again.facts.Held(service)
	for _, p := range g.Populations {
		whose := again.whoseHow(p.Basis, g.Unread, func(key string) string { return key })
		var how []Span
		if p.Way.How != nil {
			how = p.Way.How.Spans
		}
		conditioned := p.Term >= 0 && p.Term < len(g.Terms) && slices.ContainsFunc(g.Terms[p.Term], func(c Claim) bool { return len(c.Written) > 0 })
		if !whose.keptAs(how, conditioned) ||
			sameFix(p.Way.Fix, heldFix(name, w)) != (again.heldByStatement() && p.Basis == ring.ServiceAccountWorkload.String()) ||
			sameFix(p.Way.Fix, organisationFix(name, again.facts)) != (whose.holds && p.Basis == ring.ServiceOrganisationWorkload.String()) {
			return false
		}
	}
	ending := sourceEnding(issuer, again.facts, conditions, account, again.placement)
	for _, n := range g.Notes {
		var want, said noteEnding
		if sourceNoteEnds(conditions, n.Claim, ending) {
			want = ending
		}
		for _, e := range []noteEnding{heldNote(service), noAccountInCommonNote, absentAndPresentNote, shutOutNote(service), refusedNote(service)} {
			if strings.HasSuffix(n.Message, e.text) {
				said = e
			}
		}
		switch {
		case said == want:
		case said == noteEnding{} && !want.ofStatement && !keyReadAsKept(g.Notes, n.Claim):
		default:
			return false
		}
	}
	return true
}

// keyReadAsKept reports whether the notes on key, one of the two a held
// service's place turns on, show the scan read every condition on it as
// the answer keeps it: each anomaly on the key names it as a fact about
// the request, or an operator the scan reads (aws.ReadsSourceOperator) as
// one the set does not evaluate. The answer keeps a condition unread with
// its operator lower-cased, its values as strings, and once, so one the
// scan read as pinning nothing, as an operator written in another case
// than AWS's, a value that is not a string, or a key or an operator block
// written twice, is kept as one that pins; the parser says each of those
// of the key, and any other anomaly may be one more. Where one is said, the
// scan's reading of the key is not the answer's, and the held ending is
// not asked of its notes; it is still refused where the key does not hold.
func keyReadAsKept(notes []Note, key string) bool {
	for _, n := range notes {
		if n.Kind != "anomaly" || n.Claim != key {
			continue
		}
		if n.Anomaly != trust.Unmodelled || fold(n.Construct) != key && !aws.ReadsSourceOperator(n.Construct) {
			return false
		}
	}
	return true
}

// spansAt is where run starts in spans, or -1 where it is not there.
func spansAt(spans, run []Span) int {
	for at := 0; at+len(run) <= len(spans); at++ {
		if slices.Equal(spans[at:at+len(run)], run) {
			return at
		}
	}
	return -1
}

// sameFix reports whether a fix kept is want, a fix in words: the same
// status and words, and nothing else.
func sameFix(kept, want *Fix) bool {
	return kept != nil && kept.Status == want.Status && kept.Check == "" && kept.Sentence == want.Sentence && slices.Equal(kept.Spans, want.Spans) && kept.Edit == nil && kept.ShutsOut == nil && kept.After == nil && kept.Narrow == nil
}

// quotedList reads a list of strings as unreadOf writes one: [, the
// strings quoted and separated by commas, ]. ok is false for any other
// text.
func quotedList(text string) ([]string, bool) {
	inner, ok := strings.CutPrefix(text, "[")
	if inner, ok = strings.CutSuffix(inner, "]"); !ok {
		return nil, false
	}
	var out []string
	for inner != "" {
		if inner[0] != '"' {
			return nil, false
		}
		end := 1
		for end < len(inner) && inner[end] != '"' {
			if inner[end] == '\\' {
				end++
			}
			end++
		}
		if end >= len(inner) {
			return nil, false
		}
		v, err := strconv.Unquote(inner[:end+1])
		if err != nil {
			return nil, false
		}
		out = append(out, v)
		if inner = inner[end+1:]; inner != "" {
			if inner, ok = strings.CutPrefix(inner, ","); !ok || inner == "" {
				return nil, false
			}
		}
	}
	return out, true
}

// onlyOwnersMoved reports whether a grant's populations as the answer kept
// them and as placed again differ in nothing but what declaring owners
// moves: where each lands, and which of its owners are declared. Which are
// recognised does not move, since it does not depend on what is declared,
// but for an owner the reader said is not theirs, as kept or now: the
// answer beats the recognition, as it beats a declaration.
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
// an account is, either, a service's acting for the Organization the
// account read is in among them: whether the one holds the other is what
// the Organization's members say, which a trust policy does not, so the
// population is not known as such an owner is declared, and is once none
// is (ring.Declaration.MembersUnread); and for one pinned to an owner the
// reader said is not theirs, as the answer was kept or as said now: that
// answer settles whether the owner is theirs, which a declaration, a
// recognition or an Organization's members may otherwise leave not known,
// so the place may go from not known to known as it is said, and back as
// it no longer is; and for one beside a condition on a key that may be of
// the provider or of another (aws.ProviderNotTold), which is known only
// while it is the reader's. The rest follows from the grant
// and the facts factsOf read from the populations kept, so a grant whose
// populations say otherwise, or were lost, was not placed by this build
// from what the answer states, and is not placed again.
func onlyOwnersMoved(kept, placed []Population, grant trust.Grant, facts ring.Facts, declared, either []ring.Declaration) bool {
	notTold := slices.ContainsFunc(grant.Admits.Caveats(), aws.ProviderNotTold)
	caseUnsettled := facts.Tenancy != nil && !facts.Tenancy.NamesCaseKnown
	oneInEveryCase := facts.Tenancy != nil && facts.Tenancy.NamesCaseKnown && facts.Tenancy.NamesIgnoreCase
	terms := grant.Admits.Terms()
	// An owner pinned by its name is declared in another case when its
	// declaration and a declaration's name alone, in the same namespace,
	// differ in letter case alone. A declaration with no name writes none
	// to differ in, and an owner pinned by an id holds an @ no name does.
	inAnotherCase := func(o Owner) bool {
		return slices.ContainsFunc(declared, func(d ring.Declaration) bool {
			byName := ring.Declaration{Namespace: d.Namespace, Scope: d.Scope, Name: d.Name}
			return inLetterCaseAlone(byName.String(), o.Declaration)
		})
	}
	return slices.EqualFunc(kept, placed, func(k, p Population) bool {
		doubted := caseUnsettled && k.State == ring.StateExact.String() && p.State == ring.StateUnknown.String() && slices.ContainsFunc(p.Owners, inAnotherCase)
		// owners move a population pinned to an account or an
		// organisation between the reader's, which a grant to its callers
		// is followed from or not, and a named outsider's; and a scan that
		// followed a role its bundle lists as the reader's own is
		// re-marked with no bundle, which follows none (callers.follow)
		followed := notFollowedMove(k.Basis, p.Basis)
		if k.Basis != p.Basis && !followed {
			return k.Term == p.Term && facts.OrganisationRole(terms[p.Term]) != nil && managingMove(k, p.Basis, facts)
		}
		pinned := p.Basis == ring.Pinned.String() || p.Basis == ring.ServiceOrganisationWorkload.String()
		stateMoves := doubted || followed || notTold || !oneInEveryCase && ignoresCase(terms[p.Term]) || saidNotYours(k.Owners) || saidNotYours(p.Owners) ||
			pinned && (ring.UnreadBesidePins(grant, facts, p.Term) || nameBesideAnID(p.Owners, either) || idBesideAName(p.Owners, either) || memberBeside(p.Owners, either))
		return k.Term == p.Term && (k.State == p.State || stateMoves) && (k.Basis == p.Basis || followed) && k.Ground == p.Ground &&
			slices.EqualFunc(k.Owners, p.Owners, func(a, b Owner) bool {
				same := sameListed(a.Listed, b.Listed)
				if a.NotYours || b.NotYours {
					a.Recognised, b.Recognised = false, false
				}
				a.Declared, b.Declared, a.NotYours, b.NotYours, a.Listed, b.Listed = false, false, false, false, nil, nil
				return a == b && same
			})
	})
}

// notFollowedMove reports whether a population kept on one basis and
// placed again on another moved between pinned and callers-not-followed,
// as onlyOwnersMoved says owners and a re-mark move one.
func notFollowedMove(kept, again string) bool {
	pinned, notFollowed := ring.Pinned.String(), ring.CallersNotFollowed.String()
	return kept == pinned && again == notFollowed || kept == notFollowed && again == pinned
}

// managingMove reports whether a population k kept and placed again on
// another basis, of a term held to a role AWS made in the account that
// manages the Organization, moved between that Organization and that
// account, as a No about the account, or its undoing, moves one: it was
// pinned to the one it leaves.
func managingMove(k Population, again string, facts ring.Facts) bool {
	pinned, acting, left := ring.Pinned.String(), ring.ServiceOrganisationWorkload.String(), facts.ManagedBy
	if k.Basis == acting {
		left = facts.Organisation
	}
	return (k.Basis == pinned && again == acting || k.Basis == acting && again == pinned) &&
		slices.ContainsFunc(k.Owners, func(o Owner) bool { return o.Value == left })
}

// saidNotYours reports whether the reader said one of a population's
// owners is not theirs, as onlyOwnersMoved says.
func saidNotYours(owners []Owner) bool {
	return slices.ContainsFunc(owners, func(o Owner) bool { return o.NotYours })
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

// placedAgain writes an answer a re-mark gives, whatever it gives, marked
// as placed again: none is a read.
func (e *encoder) placedAgain(a Answer) {
	a.PlacedAgain = true
	e.answer(a)
}

func (e *encoder) declined(d Declined) {
	saved := e.begin()
	e.num("v", d.V)
	e.str("declined", d.Declined)
	e.str("sentence", d.Sentence)
	e.spans("spans", d.Spans)
	e.end(saved)
}

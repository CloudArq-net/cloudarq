//go:build !tinygo

package report

import (
	"slices"
	"strconv"

	"github.com/CloudArq-net/cloudarq/internal/parse/azure"
	"github.com/CloudArq-net/cloudarq/internal/ring"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// How to shut a population out of a workload identity, proven or not at
// all, as fix.go says it for a role. A credential is one grant, and the one
// change the engine proves is deleting it. For a population pinned to named
// owners, the engine answers the door again without the credential: every
// other credential read again from its own bytes, which must state the
// grant it states in the document, and placed again with the same owners.
// It offers the deletion only for a door of a bundle that read every one
// of its credentials whole, never for a document handed alone, which is not
// known to hold every credential of its door; and only when the credential
// lets in no population but this one's owners, no credential left lets any
// of them in by name, and every credential left lands where it does now.
// The fix then has the status proven and no Edit:
// the change is made in Entra, to the door, and not to bytes the reader
// holds, so there is no edited document to make or to take a digest of.
// Its sentence names the credential, ShutsOut what goes, and After the
// headline the door's answer opens on when it is read again without it: a
// door left with none says that nobody gets in through one.
//
// For anyone on a platform the fix names, in words, the constraint that
// would pin the population to an owner, or why none would. For anyone at
// all, no deletion is proven: the way in is through a credential whose
// issuer lets in people the engine cannot name, and the fix says so, so
// that every way in has one. Every Check an unproven fix carries is one
// fix.go defines, in the meaning it has there, with the credential where it
// says the principal.

// maxProofPlacements bounds the grants the engine places again for one
// Azure answer's fixes. A proof places every credential but one again, so a
// door costs about the square of its credentials; twenty are the most
// Microsoft lets a door hold (maxCredentials), so a door Microsoft allows
// is always within it, and a document holding more is not one door.
const maxProofPlacements = maxCredentials * maxCredentials

// azureFixes sets the fix of every population of an Azure answer's grants.
// Every credential is read again from its own bytes once, for every proof.
func (a *Answer) azureFixes(p *azurePlacing) {
	again, differs := p.read.eachAgain(p.door)
	for i := range a.Grants {
		st := a.Document.Statements[i]
		for j := range a.Grants[i].Populations {
			pop := p.placed[i].placement.Populations[j]
			var fix *Fix
			switch pop.Place {
			case ring.Platform:
				fix = azurePlatformFix(p.placed[i], pop)
			case ring.Outsider, ring.Yours:
				fix = p.prove(i, pop, st, again, differs)
			default:
				fix = unproven(checkPrincipal, slices.Concat(spans(Span{Text: "this way in is through "}), partRef(p.door, i, st, false), spans(Span{Text: " and so far the engine proves deleting a credential only where it lets in named owners and no one else."})))
			}
			a.Grants[i].Populations[j].Way.Fix = fix
		}
	}
}

// eachAgain reads every credential again from its own bytes, as the door
// would hold it with the others deleted, and returns the grant each states
// then; differs is the number of the first whose grant is not the one it
// states in the document, 0 when every one is.
func (r credentialsRead) eachAgain(d door) (again []trust.Grant, differs int) {
	for k, original := range r.grants {
		c, err := azure.ParseFederatedCredential(original.Source)
		var grants []trust.Grant
		if err == nil {
			grants = c.Grants(d.target())
		}
		if len(grants) != 1 || !sameGrant(grants[0], original) {
			if differs == 0 {
				differs = k + 1
			}
			again = append(again, original)
			continue
		}
		again = append(again, grants[0])
	}
	return again, differs
}

// sameGrant reports whether two grants mean the same: the same issuer,
// effect and admitted set, an upper bound for the same reasons.
func sameGrant(a, b trust.Grant) bool {
	return a.Issuer == b.Issuer && a.Effect == b.Effect && a.Admits.String() == b.Admits.String() && sameCaveats(a, b)
}

// prove is the fix of credential i's population pop, pinned to named
// owners: the deletion of the credential, offered only when every check
// holds. again is every credential read again from its own bytes, and
// differs the first that read otherwise.
func (p *azurePlacing) prove(i int, pop ring.Population, st Statement, again []trust.Grant, differs int) *Fix {
	targets := pop.Owners
	switch {
	// A document handed alone says nothing of how its door's credentials
	// were listed: it may be one credential of several, or a page of a
	// longer list, and a credential it does not hold may let the same owners
	// in. With this one deleted, what is left is a document the engine
	// answers as not known.
	case p.listed == nil:
		return unproven(checkGrants, spans(Span{Text: "this document is not known to hold every credential of this " + p.door.noun() + ", so what deleting this one leaves is not known."}))
	// A credential of the door not read whole may let the same owners in,
	// or be placed otherwise once this one goes, and the proof places only
	// the credentials read.
	case p.listed.incomplete():
		return unproven(checkGrants, spans(Span{Text: "not every credential of this " + p.door.noun() + " was read whole, so what deleting this one leaves is not known."}))
	case differs != 0:
		return unproven(checkGrants, spans(Span{Text: "credential " + strconv.Itoa(differs) + ", read again from its own bytes, states another grant than it does in this document, so what deleting this credential leaves is not known."}))
	case (i+1)*len(p.read.grants) > maxProofPlacements:
		return unproven(checkBound, spans(Span{Text: "proving it would take the engine past the " + strconv.Itoa(maxProofPlacements) + " grants it places again for one answer's fixes."}))
	case len(targets) == 0 || slices.ContainsFunc(p.placed[i].placement.Populations, func(other ring.Population) bool { return !pinnedTo(other, targets) }):
		return unproven(checkPrincipal, append(partRef(p.door, i, st, false), Span{Text: " also lets in a term placed with other owners, or with none, so deleting it would shut that out too."}))
	}
	var left []trust.Grant
	var numbers []int
	for k, g := range again {
		if k != i {
			left, numbers = append(left, g), append(numbers, k+1)
		}
	}
	placedAgain := placeParts(left, numbers, p.declared.Owners, p.recognised)
	var still []ring.Owner
	for _, t := range targets {
		if len(lettingIn(placedAgain, nil, []ring.Owner{t})) > 0 {
			still = append(still, t)
		}
	}
	if len(still) > 0 {
		return unproven(checkOwner, azureStillLetInWords(still, placedAgain))
	}
	for m, g := range placedAgain {
		if !placedAlike(g, p.placed[numbers[m]-1]) {
			return unproven(checkPlacements, spans(Span{Text: "with this credential deleted, grant " + strconv.Itoa(numbers[m]) + " would not be placed as it is now."}))
		}
	}
	var after Answer
	after.doorRings(placedAgain, p.declared, p.door, p.listed)
	instruction := provenSentence(slices.Concat(spans(Span{Text: "Delete "}), partRef(p.door, i, st, false), spans(Span{Text: " from this " + p.door.noun() + "."})))
	return &Fix{
		Status:   fixProven,
		Sentence: instruction.Sentence,
		Spans:    instruction.Spans,
		ShutsOut: sentence(shutsOutWords([]int{i + 1}, targets)),
		After:    after.Headline,
	}
}

// pinnedTo reports whether a population is pinned to exactly the owners
// given, as a named outsider or as the reader's own.
func pinnedTo(pop ring.Population, owners []ring.Owner) bool {
	if pop.Place != ring.Outsider && pop.Place != ring.Yours || len(pop.Owners) != len(owners) {
		return false
	}
	for _, o := range pop.Owners {
		if !slices.ContainsFunc(owners, func(t ring.Owner) bool { return sameOwner(o, t) }) {
			return false
		}
	}
	return true
}

// azureStillLetInWords is why deleting the credential does not shut its
// owners out: the credentials left that let any of them in by name, each
// with the owners it lets in, as stillLetInWords says it of grants.
func azureStillLetInWords(still []ring.Owner, left []placed) []Span {
	var s []Span
	clauses := 0
	for _, g := range left {
		var owners []ring.Owner
		for _, t := range still {
			if len(lettingIn([]placed{g}, nil, []ring.Owner{t})) > 0 {
				owners = append(owners, t)
			}
		}
		if len(owners) == 0 {
			continue
		}
		if clauses > 0 {
			s = append(s, Span{Text: ", "})
		}
		s = append(append(append(s, Span{Text: "credential " + strconv.Itoa(g.number) + " also lets "}), ownersSpans(owners)...), Span{Text: " in by name"})
		clauses++
	}
	pronoun := "it"
	if len(still) > 1 {
		pronoun = "them"
	}
	return append(s, Span{Text: ", so deleting this credential does not shut " + pronoun + " out."})
}

// azurePlatformFix is the fix of a population on a platform, as
// platformFix is for a role: the constraint that would pin it to an owner,
// in words, when nothing pins it or a constraint that might was not read;
// otherwise why none the engine can name would. The constraint is named on
// sub when the census records the forms of sub that lead with an owner,
// since a credential constrains sub by its subject or by an expression on
// any issuer Entra reads one for; a claim the census records as naming an
// owner may be one Microsoft documents no expression on for the issuer, so
// none is named by its name.
func azurePlatformFix(g placed, pop ring.Population) *Fix {
	if pop.Basis != ring.Unpinned && pop.Basis != ring.UnreadConstraint {
		return unproven(checkCondition, spans(Span{Text: unconfined(pop.Basis, pop.Bounded, g.issuer) + ", so no constraint the engine can name would pin it."}))
	}
	if t := g.facts.Tenancy; t != nil && len(t.SubjectForms) > 0 {
		return inWords(spans(Span{Text: "A constraint on "}, Span{Text: "sub", Mark: "code"}, Span{Text: " naming an owner of yours would let in only that owner's tokens; the engine does not prove that change yet."}))
	}
	return inWords(spans(Span{Text: "A constraint naming an owner of yours, on a claim of these tokens that names one, would let in only that owner's tokens; the engine does not prove that change yet."}))
}

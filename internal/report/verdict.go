package report

import "github.com/CloudArq-net/cloudarq/internal/ring"

// Verdict is what a gate on an answer reads of it: the outermost ring at
// which the answer admits someone, and whether any place it admits at is
// not exact. A pipeline holds it to a threshold of its own (cloudarq
// admits --fail-on and --fail-on-unknown); the ring is the reader's
// threshold, never the engine's ranking, and the answer itself says
// nothing of it.
//
// What was not read is never a pass, but it is said for what it is:
//
//   - A grant in a ring reaches that ring. A ring's name this version does
//     not know is read as anyone, the outermost.
//   - A grant on the line of SAML sign-ins reaches anyone: who a provider
//     nobody declared signs in is not in the document.
//   - A grant on the line of cloud services is read in full, the service
//     named, and who may make the service act is what the document does
//     not say: it reaches no ring and is not exact. Except where the
//     service hands the role's session on to identities outside IAM, as
//     IAM Roles Anywhere does to whoever holds a certificate, or "*"
//     admits every service: then nothing rules out anyone, and it reaches
//     anyone.
//   - A ring of anyone the answer marks not exact with no grant in it says
//     anyone is not ruled out. It reaches anyone where the door's parts
//     were not read whole, where a SAML provider the reader answered is not
//     theirs is placed with a named outsider, since the answer says whose
//     the provider is and not whom it signs in, or where no cause the
//     answer holds is one of the two that say otherwise: a cloud service
//     that reaches no ring, or the reader's own people let in for no
//     certain reason, whom a declaration or IAM Identity Center places in
//     the ring of your people. For those it is not exact and reaches no
//     ring of itself.
//   - An answer that places nothing, its headline saying who gets in is
//     not known, as of a document with no statement, credential or
//     provider, reaches no ring and is not exact. One whose headline says
//     nobody gets in, as of a door a bundle listed whole with no
//     credential, is exact.
//
// A condition the engine did not evaluate is already placed at the widest
// ring the grant could reach, with its state unknown; the verdict reads
// that place and never reads an unknown state as nearer. An answer the
// engine could not give, Error set, has no verdict: its zero value. A
// bundle never holds it so (bundled).
type Verdict struct {
	// Reaches reports whether the answer admits someone at a ring, and
	// Outermost is the outermost such ring.
	Reaches   bool
	Outermost ring.Place
	// NotExact reports whether a place the answer admits at, or a ring it
	// marks, is not exact.
	NotExact bool
}

// Meets reports whether the verdict meets a gate: with a ring, someone
// admitted at that ring or beyond it; with unknown, a place not exact.
func (v Verdict) Meets(threshold ring.Place, atRing, unknown bool) bool {
	return atRing && v.Reaches && v.Outermost <= threshold || unknown && v.NotExact
}

// Verdict is the answer's verdict.
func (a Answer) Verdict() Verdict {
	var v Verdict
	if a.Error != "" {
		return v
	}
	reach := func(p ring.Place) {
		if !v.Reaches || p < v.Outermost {
			v.Reaches, v.Outermost = true, p
		}
	}
	if a.Rings == nil {
		v.NotExact = a.Headline != nil && a.Headline.marks("unknown")
		return v
	}
	grants := map[int]*Grant{}
	for i := range a.Grants {
		grants[a.Grants[i].Number] = &a.Grants[i]
	}
	admitted := map[int]bool{}
	service, handsOn := false, false
	for _, row := range a.Beside {
		if len(row.GrantNumbers) == 0 {
			continue
		}
		v.NotExact = true
		for _, n := range row.GrantNumbers {
			admitted[n] = true
		}
		place, known := placeNamed(row.Place)
		if !known || place != ring.Service {
			reach(ring.Anyone)
			continue
		}
		service = true
		for _, n := range row.GrantNumbers {
			if grants[n] == nil {
				continue
			}
			for _, p := range grants[n].Populations {
				if p.Place == ring.Service.String() && (p.Basis == ring.AnyService.String() || p.Basis == ring.ServiceIntermediary.String()) {
					handsOn = true
				}
			}
		}
	}
	if handsOn {
		reach(ring.Anyone)
	}
	for _, row := range a.Rings {
		place, known := placeNamed(row.Place)
		if !known || !place.Ring() {
			place = ring.Anyone
		}
		if row.State != "exact" {
			v.NotExact = true
			if place == ring.Anyone && len(row.GrantNumbers) == 0 && (a.partsNotWhole || signInsOutside(a) || !service && !peopleUncertain(a)) {
				reach(ring.Anyone)
			}
		}
		if len(row.GrantNumbers) == 0 {
			continue
		}
		reach(place)
		for _, n := range row.GrantNumbers {
			admitted[n] = true
		}
	}
	// A ring the answer marks exact may still hold a population another
	// grant lets in for no certain reason; each admitted grant's own
	// populations are read, so that one exact grant lends its certainty to
	// no other.
	for n := range admitted {
		g := grants[n]
		if g == nil {
			continue
		}
		if g.PlacementState != "" && g.PlacementState != "exact" {
			v.NotExact = true
		}
		for _, p := range g.Populations {
			if p.State != "exact" {
				v.NotExact = true
			}
		}
	}
	return v
}

// placeNamed is the place an answer names, and whether the name is one
// this version knows.
func placeNamed(name string) (ring.Place, bool) {
	for p := ring.Anyone; p <= ring.Service; p++ {
		if p.String() == name {
			return p, true
		}
	}
	return ring.Anyone, false
}

// peopleUncertain reports whether an answer lets the reader's people in
// for no certain reason.
func peopleUncertain(a Answer) bool {
	for i := range a.Grants {
		for _, p := range a.Grants[i].Populations {
			if p.Place == ring.People.String() && p.State != "exact" {
				return true
			}
		}
	}
	return false
}

// signInsOutside reports whether an answer places a SAML provider's
// sign-ins with a named outsider for no certain reason, as a provider the
// reader answered is not theirs is placed: the answer says whose the
// provider is, not whom it signs in, so nothing rules out anyone.
func signInsOutside(a Answer) bool {
	for i := range a.Grants {
		for _, p := range a.Grants[i].Populations {
			if p.Place == ring.Outsider.String() && p.Basis == ring.SAMLProvider.String() && p.State != "exact" {
				return true
			}
		}
	}
	return false
}

// marks reports whether a span of the sentence carries the mark.
func (s Sentence) marks(mark string) bool {
	for _, span := range s.Spans {
		if span.Mark == mark {
			return true
		}
	}
	return false
}

// bundled is the answer's verdict as a bundle's verdict holds it: an
// answer the engine could not give, Error set, may admit anyone, so it
// reaches anyone and is not exact, never admitting nobody.
func (a Answer) bundled() Verdict {
	if a.Error != "" {
		return Verdict{Reaches: true, Outermost: ring.Anyone, NotExact: true}
	}
	return a.Verdict()
}

// Verdict is the account's verdict, with the owners declared, as a gate
// reads the whole bundle: every role's answer's verdict held together,
// and the bundle's own (ofBundle).
func (b Bundle) Verdict(owners []byte) Verdict {
	var v Verdict
	b = b.Following(owners)
	for _, role := range b.Roles {
		answer, _ := b.unfixed(role, owners, b.callers(owners))
		v = v.join(answer.bundled())
	}
	return v.ofBundle(len(b.Refused) > 0 || len(b.Limits) > 0, b.RolesNotWhole())
}

// join is the verdict of two answers held together: the outermost ring
// either reaches, and not exact where either is not.
func (v Verdict) join(o Verdict) Verdict {
	if o.Reaches && (!v.Reaches || o.Outermost < v.Outermost) {
		v.Reaches, v.Outermost = true, o.Outermost
	}
	v.NotExact = v.NotExact || o.NotExact
	return v
}

// ofBundle is the verdict of a bundle's answers with what the bundle says
// of itself (ofBundle): what the collector was refused or capped,
// notRead, is a part of the bundle not read, so no place it bears on is
// exact; and a list of the bundle's doors not read whole, listNotWhole,
// may lack any door at all, which could admit anyone, so it reaches
// anyone and is not exact.
func (v Verdict) ofBundle(notRead, listNotWhole bool) Verdict {
	v.NotExact = v.NotExact || notRead
	if listNotWhole {
		v = v.join(Verdict{Reaches: true, Outermost: ring.Anyone, NotExact: true})
	}
	return v
}

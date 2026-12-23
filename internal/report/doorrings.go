//go:build !tinygo

package report

import (
	"slices"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/ring"
)

// partsListed is what a bundle says of how one door's parts were read: an
// Entra door's credentials (credentialsListed, azurebundle.go), or what a
// Google Cloud service account's answer rests on. A door whose parts were
// not all read whole is never one nobody gets in through, and never clean:
// a part not read could let anyone in.
type partsListed interface {
	// incomplete reports whether the parts read may not be all the door
	// holds, or not all of each.
	incomplete() bool
	// notKnownWords is the headline of a door not read whole of which the
	// answer can say nothing further: who gets in is not known, and why.
	notKnownWords(d door) []Span
	// unreadWords says what was not read whole, and why.
	unreadWords() []Span
	// noneWords is the headline of a door read whole that holds no part.
	noneWords(d door) []Span
}

// notWhole reports whether a door's parts are listed and were not all read
// whole; a document handed alone, listed nil, says nothing of how it was
// listed, and its answer says so in its own words.
func notWhole(listed partsListed) bool { return listed != nil && listed.incomplete() }

// doorRings sets what an answer about a door says of the rings, as rings
// does for a role: the five rows, in order, each with the grants whose
// outermost place it is; the lines beside them that hold a grant; the
// grants in no ring; the owners declared; what was not read that could
// narrow them; and the headline, in the door's words. listed is what a
// bundle says of how the door's credentials were listed, nil for a
// document handed alone.
func (a *Answer) doorRings(placed []placed, declared ring.Declarations, d door, listed *credentialsListed) {
	if listed == nil {
		a.doorRingsListed(placed, declared, d, nil)
		return
	}
	a.doorRingsListed(placed, declared, d, listed)
}

// doorRingsListed is doorRings for a door whose parts a bundle lists as
// listed says, nil for a document handed alone.
func (a *Answer) doorRingsListed(placed []placed, declared ring.Declarations, d door, listed partsListed) {
	// A document that holds no part places nothing, and nothing after the
	// headline is said, as for a policy with no statement: who can get in
	// is not known from a document handed alone, and a door whose list was
	// read whole is one its vendor listed none on. A door whose list was not
	// read whole is neither: a part not read could let anyone in, so its
	// rings are written below as those of any door not read whole are, and
	// are never the rings of a door read whole.
	if len(placed) == 0 && !notWhole(listed) {
		if listed == nil {
			a.Headline = sentence(noPartWords(d))
		} else {
			a.Headline = sentence(listed.noneWords(d))
		}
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
	rows, lines := rowsAndLines(placed)
	// As for a role: a population beside the rings, or the reader's people
	// let in for no certain reason, leaves anyone at all not ruled out; and
	// so does a part of the door that was not read whole.
	if len(lines) > 0 || rows[ring.People].uncertain() || notWhole(listed) {
		rows[ring.Anyone].state = ring.StateUnknown
	}
	a.partsNotWhole = notWhole(listed)
	for _, r := range rows {
		a.Rings = append(a.Rings, r.doorAnswer(d))
	}
	for _, r := range lines {
		a.Beside = append(a.Beside, r.doorAnswer(d))
	}
	headline := doorHeadline(rows, lines, d)
	if notWhole(listed) {
		headline = incompleteHeadline(listed, headline, rows, lines, d)
	}
	a.Headline = sentence(headline)
	if len(refused) > 0 {
		a.Refused = listing(refused, refusedWords(refused, nil))
	}
	if len(nobody) > 0 {
		a.Nobody = listing(nobody, nobodyWords(nobody))
	}
	a.Declarations = declarationsOf(declared, placed)
	a.Bounds = doorBounds(placed, d)
}

// incompleteHeadline is the headline of a door whose parts were not all
// read whole, from headline, the one doorHeadline gives those that were:
// the outermost ring or line they reach, and that who else can get in is
// not known, and why; or, where they reach nothing outside the reader,
// that who can get in is not known, since a part not read could let anyone
// in.
func incompleteHeadline(listed partsListed, headline []Span, rows, lines []row, d door) []Span {
	outside := len(lines) > 0 || slices.ContainsFunc(rows[:ring.Yours], func(r row) bool { return len(r.grants) > 0 })
	if !outside {
		return listed.notKnownWords(d)
	}
	s := slices.Clone(headline)
	last := &s[len(s)-1]
	last.Text = strings.TrimSuffix(last.Text, ".")
	if last.Text == "" {
		s = s[:len(s)-1]
	}
	s = append(s, Span{Text: "; "}, Span{Text: "who else can is not known", Mark: "unknown"}, Span{Text: ", since "})
	return append(append(s, listed.unreadWords()...), Span{Text: "."})
}

// rowsAndLines are the rings and the lines that hold a grant, as rings
// sets them, for a headline of the door read again.
func rowsAndLines(placed []placed) (rows, lines []row) {
	for place := ring.Anyone; place <= ring.Service; place++ {
		r := rowOf(place, placed)
		if place.Ring() {
			rows = append(rows, r)
		} else if len(r.grants) > 0 {
			lines = append(lines, r)
		}
	}
	return rows, lines
}

// doorAnswer is the row as an answer about a door carries it, as answer is
// for a role's. No row cites a vendor's sentence: the rows that do for a
// role are the face of "*", which AWS's reading places, and the line of
// AWS's services, and no part reaches either.
func (r row) doorAnswer(d door) Row {
	words := stripped(doorRowWords(r, d))
	out := Row{Place: r.place.String(), Label: withoutControls(label(r)), State: r.state.String(), GrantNumbers: r.numbers(), Sentence: plain(words), Spans: words}
	for _, q := range r.questions() {
		asked := stripped(questionWords(q))
		out.Questions = append(out.Questions, Question{Declaration: q.Declaration(), Sentence: plain(asked), Spans: asked})
	}
	return out
}

// doorBounds is what was not read and can narrow the rings of an answer
// about a door: the door's own bounds, in the order its words list them;
// and, for each issuer that mints tokens to people with no account, the
// settings of each audience the door accepts from it, which are the
// issuer's and narrow who gets its tokens whoever trusts them. AWS's
// organisation policies and identity providers are AWS's and are never
// said here. With none, there are no bounds, and the answer carries none
// rather than another dialect's.
func doorBounds(placed []placed, d door) *Bounds {
	return doorBoundsOwn(placed, d, d.words().bounds)
}

// doorBoundsOwn is doorBounds with the door's own bounds given: a door
// whose bounds depend on what its answer read, as a service account's
// pool state does, gives them here.
func doorBoundsOwn(placed []placed, d door, bounds []doorBound) *Bounds {
	b := &Bounds{}
	var names []string
	for _, own := range bounds {
		b.Items = append(b.Items, Bound{Bound: own.id, Sentence: withoutControls(own.sentence)})
		names = append(names, own.name)
	}
	for _, p := range placed {
		if p.mintsWithoutAccounts() && !containsIssuer(b.Items, string(p.issuer)) {
			b.Items = append(b.Items, Bound{Bound: settingsBound, Issuer: string(p.issuer), Sentence: withoutControls(settingsWords(p.platform, d))})
			names = append(names, settingsName(p.platform, d))
		}
	}
	if len(b.Items) == 0 {
		return nil
	}
	b.Sentence = withoutControls(d.words().line(names))
	return b
}

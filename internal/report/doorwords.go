//go:build !tinygo

package report

import (
	"slices"
	"strconv"

	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/ring"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// The words of an answer about a door. They say what the AWS answer's words
// say, of a door and the parts its document holds in place of a role and
// its trust policy, and the door's vendor in place of AWS where a sentence
// names who decides. Every word that does not depend on the dialect is the
// AWS answer's own, called from here rather than copied: a claim's
// constraint, a caveat, an owner, a platform, a question. What is here is
// the words that do, each taking what differs from one door to another from
// the door's words (door.go), and the AWS functions they stand beside are
// named on each, so that a change to one is a reminder to read the other.

// doorSentence is the one sentence the answer states for a part's grant,
// as sentenceOf is for a statement's. A part's grant is always an Allow. A
// part that admits AWS principals, as a Google Cloud provider of AWS does,
// says so in the words sentenceOf says them in, since such a credential is
// no token from an issuer.
func doorSentence(g trust.Grant, out Grant, d door) []Span {
	w := d.words()
	admits := w.admitter + " admits "
	switch {
	case out.Empty:
		return spans(Span{Text: "This " + w.part + " admits nobody: no token satisfies every constraint it names."})
	case out.Top && !out.Exact && out.placedExact:
		// the place follows from the issuer, as placedUnread says of a
		// statement, so the sentence says whom the part admits
		who := admits + "any token from " + host(g.Issuer)
		switch g.Issuer {
		case "":
			who = admits + "any token from an issuer that was not read"
		case aws.AWSPrincipalIssuer:
			who = admits + subject(g.Issuer)
		}
		return unreadBeside([]Span{{Text: who}}, g, out)
	case out.Top && !out.Exact:
		s := []Span{{Text: "Who this " + w.part + " admits is not known", Mark: "unknown"}, {Text: ": "}}
		return append(append(s, caveatList(out.Notes)...), Span{Text: "."})
	case out.Top:
		return spans(Span{Text: admits}, beyondSpan(g.Effect, doorEveryone(g.Issuer)), Span{Text: ": nothing this " + w.part + " writes constrains it."})
	case out.Beyond:
		return spans(Span{Text: admits}, beyondSpan(g.Effect, doorEveryone(g.Issuer)), Span{Text: ", whoever holds it: the only claim named is "}, Span{Text: "aud", Mark: "code"}, Span{Text: ", and an audience is not a boundary."})
	}
	s := []Span{{Text: admits + "any token "}}
	switch g.Issuer {
	case "":
	case aws.AWSPrincipalIssuer:
		s[0].Text = admits + subject(g.Issuer) + " "
	default:
		s[0].Text += "from " + host(g.Issuer) + " "
	}
	for i, term := range out.Terms {
		if i > 0 {
			s = append(s, Span{Text: ", or "})
		}
		s = append(s, termClause(out.request, term)...)
	}
	if g.Issuer == "" {
		s = append(s, Span{Text: ", from an issuer that was not read"})
	}
	if !out.Exact {
		s = append(s, Span{Text: ", so the set shown is an upper bound"})
	}
	if out.mintsNone {
		return append(s, Span{Text: ". " + noRepositoryWords})
	}
	return append(s, Span{Text: "."})
}

// doorEveryone is the whole of what an unconstrained part admits: every
// identity its issuer gives a token to, as everyone says of an issuer for
// AWS, and of AWS principals as everyone says of them.
func doorEveryone(issuer trust.IssuerRef) string {
	switch issuer {
	case "":
		return "every identity holding a token from an issuer that was not read"
	case aws.AWSPrincipalIssuer:
		return everyone(issuer)
	}
	return "every identity " + host(issuer) + " issues a token to"
}

// doorCaption is the muted line under the sentence. Where the set is an
// upper bound, it says who may still refuse a token the set does not
// exclude, where captionOf says AWS; every other caption is captionOf's,
// whose other dialect's branches a part's Allow, from an https issuer or
// none, never reaches.
func doorCaption(g trust.Grant, out Grant, d door) string {
	if !out.Empty && !out.Exact {
		return d.words().upperBound
	}
	return captionOf(g, out)
}

// doorWitnessCaption says what the witness proves, as witnessCaption does.
// No claim is left out of it for being read from another, since the door's
// vendor reads each claim by its own name, and the set that is an upper
// bound is the part's, not a policy's; every other caption is
// witnessCaption's.
func doorWitnessCaption(g trust.Grant, out Grant, d door) string {
	unevaluated := slices.ContainsFunc(out.Terms, func(term []Claim) bool {
		return slices.ContainsFunc(term, func(c Claim) bool { return c.Constraint.Kind == kindUnknown })
	})
	if !out.Exact && !unevaluated {
		return "The decoded payload. A claim not shown is unconstrained by this grant; the set is an upper bound, so the token is " + past(string(g.Effect)) + " by the bound, not proven " + past(string(g.Effect)) + " by the " + d.words().part + "."
	}
	return witnessCaption(g, out, nil)
}

// unconstrainedSubjectOf is the row a term holds when no claim but the
// audience is named, as unconstrainedSubject is for AWS: whether the part
// writes no constraint on sub or one that admits every value, nothing in
// it narrows the subject.
func unconstrainedSubjectOf(d door) Claim {
	return Claim{
		Claim:      "sub",
		Constraint: Constraint{Kind: kindAny},
		Rendered:   "any",
		Words:      "any subject · nothing in the " + d.words().part + " narrows it",
		Mark:       "beyond",
		Written:    []Written{},
	}
}

// doorHowWords is how a part lets one term of its grant in, as howWords is
// for a statement: the part by its number, its name and its lines; the
// issuer it trusts, or the AWS principals it does; and the constraints the
// term holds, in the words the grant's sentence says them in. A part that
// writes no constraint the term holds says that none it writes is read as
// narrowing it, and one that writes none says so; a set that is an upper
// bound says that too.
func doorHowWords(g Grant, st Statement, term []Claim, writesAConstraint bool, d door) []Span {
	s := partRef(d, g.Statement, st, true)
	switch trust.IssuerRef(g.Issuer) {
	case "":
		s = append(s, Span{Text: " trusts an issuer that was not read"})
	case aws.AWSPrincipalIssuer:
		s = append(s, Span{Text: " trusts AWS principals"})
	default:
		s = append(s, Span{Text: " trusts tokens from "}, Span{Text: host(trust.IssuerRef(g.Issuer)), Mark: "code"})
	}
	var constraints [][]Span
	for _, row := range term {
		if len(row.Written) == 0 {
			continue
		}
		c := []Span{{Text: row.Claim, Mark: "code"}}
		if row.Constraint.Kind == kindUnknown {
			c = append(c, Span{Text: " was not evaluated", Mark: "unknown", Note: row.Note})
		} else {
			c = append(c, row.Constraint.clause()...)
		}
		constraints = append(constraints, c)
	}
	switch {
	case len(constraints) > 0:
		s = append(s, Span{Text: ", on condition that "})
		for i, c := range constraints {
			switch {
			case i > 0 && i == len(constraints)-1:
				s = append(s, Span{Text: " and "})
			case i > 0:
				s = append(s, Span{Text: ", "})
			}
			s = append(s, c...)
		}
	case writesAConstraint:
		s = append(s, Span{Text: ", and nothing it writes is read as narrowing it"})
	default:
		s = append(s, Span{Text: ", with no constraint"})
	}
	if !g.Exact {
		s = append(s, Span{Text: ", so the set shown is an upper bound"})
	}
	return append(s, Span{Text: "."})
}

// partRef names a part in a sentence, as statementRef names a statement:
// by the door's word for it and its number, counted from one, its name when
// it has one, and its lines, capitalised when it opens the sentence.
func partRef(d door, index int, st Statement, opening bool) []Span {
	word := d.words().part + " "
	if opening {
		word = capitalised(word)
	}
	s := []Span{{Text: word + strconv.Itoa(index+1)}}
	if st.Sid != "" {
		// the name within the quotes is as a quoted string writes it, so a
		// name that holds a quote, or a character a page would hide or act
		// on, is never read past its own quotes
		named := quote(st.Sid)
		s = append(s, Span{Text: " (\""}, Span{Text: named[1 : len(named)-1], Mark: "code"}, Span{Text: "\")"})
	}
	at := ", line " + strconv.Itoa(st.FirstLine)
	if st.LastLine != st.FirstLine {
		at = ", lines " + strconv.Itoa(st.FirstLine) + "-" + strconv.Itoa(st.LastLine)
	}
	return append(s, Span{Text: at + ","})
}

// ---- the rings ----

// doorRowWords is a row's sentence, as rowWords is for AWS. A part's grant
// reaches the four rings a token's issuer can place it in; the line of SAML
// sign-ins, the line of cloud services and the ring of the reader's people
// are AWS principals' places, which no part reaches, and a row there is
// said in words true of any population.
func doorRowWords(r row, d door) []Span {
	if len(r.grants) == 0 && r.place.Ring() {
		return spans(Span{Text: emptyRow[r.place]})
	}
	switch r.place {
	case ring.Anyone:
		return doorAnyoneWords(r, d)
	case ring.Platform:
		return doorPlatformWords(r, d)
	case ring.Outsider:
		return doorOutsiderWords(r, d)
	case ring.Yours:
		return doorYoursWords(r, d)
	}
	return spans(Span{Text: label(r), Mark: populationMark(r)}, Span{Text: " could " + d.enter() + "; who they are is not read."})
}

// doorAnyoneWords says why anyone at all could get in through the door, as
// anyoneWords does for a role: naming the issuer when every population here
// is there for one reason and on one issuer, and otherwise saying what they
// share. A part whose issuer was not read is here because its principal was
// not modelled, and the sentence says the issuer was not read.
func doorAnyoneWords(r row, d door) []Span {
	w := d.words()
	pops, sure := r.leading()
	s := spans(Span{Text: "Anyone", Mark: populationMark(r)}, Span{Text: " " + verbOf(sure) + " " + d.enter() + ": "})
	basis, first, shared, oneIssuer := reason(pops)
	switch {
	case !shared || !oneIssuer && basis != ring.PrincipalNotModelled:
		return append(s, Span{Text: "some tokens these " + w.parts + " accept may need no account."})
	case basis == ring.IssuerNotSurveyed:
		return append(s, spans(Span{Text: "whether "}, Span{Text: host(first.issuer), Mark: "code"}, Span{Text: " requires an account was not surveyed."})...)
	case basis == ring.TokensWithoutAccount:
		return append(s, spans(Span{Text: first.platform, Mark: "code"}, Span{Text: " gives tokens to guests and to whoever signs in."})...)
	case basis == ring.AccountNotVerified:
		return append(s, spans(Span{Text: "nothing read shows "}, Span{Text: first.platform, Mark: "code"}, Span{Text: " requires an account."})...)
	case basis == ring.PrincipalNotModelled && w.unread != "":
		return append(s, Span{Text: w.unread})
	case basis == ring.PrincipalNotModelled:
		return append(s, Span{Text: "a " + w.part + "'s issuer was not read."})
	}
	return append(s, Span{Text: "some tokens these " + w.parts + " accept may need no account."})
}

// doorPlatformWords says who on which platforms can get in through the door
// and who could, as platformWords does for a role.
func doorPlatformWords(r row, d door) []Span {
	sure, unsure := r.platforms()
	lead, verb := sure, "can"
	if len(sure) == 0 {
		lead, verb, unsure = unsure, "could", nil
	}
	who := Span{Text: "Anyone on " + platformList(lead), Mark: populationMark(r)}
	if len(unsure) > 0 {
		others := Span{Text: "anyone on " + platformList(unsure), Mark: "unknown"}
		if len(lead)+len(unsure) > 3 {
			who.Text = "Anyone on " + oneOrCount(lead, "platforms")
			others.Text = "anyone on " + oneOrCount(unsure, "more platforms")
		}
		return spans(who, Span{Text: " " + verb + " " + d.enter() + "; "}, others, Span{Text: " could."})
	}
	s := spans(who, Span{Text: " " + verb + " " + d.enter()})
	pops := r.populations()
	if basis, first, shared, _ := reason(pops); shared && len(lead) == 1 {
		if why := unconfined(basis, pops[0].Bounded, first.issuer); why != "" {
			s = append(s, Span{Text: "; " + why})
		}
	}
	return append(s, Span{Text: "."})
}

// doorOutsiderWords names the owners a named outsider is, as outsiderWords
// does for a role.
func doorOutsiderWords(r row, d door) []Span {
	owners := r.owners()
	sure, unsure := bySureness(owners)
	mark := populationMark(r)
	enter := " " + d.enter()
	switch {
	case len(sure) > 0 && len(unsure) > 0 && len(owners) == 2:
		return spans(ownerSpan(sure[0], mark, true), Span{Text: " can" + enter + ", and "}, ownerSpan(unsure[0], "unknown", false), Span{Text: " could"}, Span{Text: outsiderStatus(owners, false)}, Span{Text: "."})
	case len(sure) > 0 && len(unsure) > 0:
		return spans(ownersSpan(sure, mark), Span{Text: " can" + enter + ", "}, Span{Text: strconv.Itoa(len(unsure)) + " more", Mark: "unknown"}, Span{Text: " could"}, Span{Text: outsiderStatus(owners, false)}, Span{Text: "."})
	case len(owners) > 2:
		return spans(ownersSpan(owners, mark), Span{Text: " " + verbOf(len(sure) > 0) + enter}, Span{Text: outsiderStatus(owners, false)}, Span{Text: "."})
	}
	s := []Span{ownerSpan(owners[0], mark, true)}
	if len(owners) == 2 {
		s = append(s, Span{Text: " and "}, ownerSpan(owners[1], mark, false))
	}
	return append(s, spans(Span{Text: " " + verbOf(len(sure) > 0) + enter}, Span{Text: outsiderStatus(owners, true)}, Span{Text: "."})...)
}

// doorYoursWords names the owners declared as the reader's, or recognised
// as theirs, that the grants here are pinned to, as yoursWords does for a
// role.
func doorYoursWords(r row, d door) []Span {
	owners := r.owners()
	sure, unsure := bySureness(owners)
	mark := populationMark(r)
	lead, verb := owners, verbOf(len(sure) > 0)
	if len(sure) > 0 && len(unsure) > 0 {
		lead = sure
	}
	enter := " " + d.enter()
	// a repository and an owner, each said apart, are counted where more
	// that could follow them would take the sentence past its budget
	apart := len(lead) == 2 && yoursBy(lead[0]) != yoursBy(lead[1]) &&
		slices.ContainsFunc(lead, func(o named) bool { return o.Scope == ring.ScopeRepository }) && len(unsure) > 0 && len(owners) > 2
	var s []Span
	switch {
	case len(lead) > 2 || apart:
		s = spans(Span{Text: countedYours(lead, ownersBehind(r, lead)), Mark: mark}, Span{Text: " " + verb + enter})
	case len(lead) == 2 && yoursBy(lead[0]) != yoursBy(lead[1]):
		s = []Span{ownerSpan(lead[0], mark, true), {Text: ", " + yoursBy(lead[0]) + ", and "}, ownerSpan(lead[1], mark, false), {Text: ", " + yoursBy(lead[1]) + ", " + verb + enter}}
	default:
		s = []Span{ownerSpan(lead[0], mark, true)}
		if len(lead) == 2 {
			s = append(s, Span{Text: " and "}, ownerSpan(lead[1], mark, false))
		}
		s = append(s, Span{Text: ", " + pairYoursBy(r, lead) + ", " + verb + enter})
	}
	switch {
	case len(sure) > 0 && len(unsure) > 0 && len(owners) == 2:
		s = append(s, Span{Text: ", and "}, ownerSpan(unsure[0], "unknown", false), Span{Text: " could"})
	case len(sure) > 0 && len(unsure) > 0:
		s = append(s, Span{Text: ", "}, Span{Text: strconv.Itoa(len(unsure)) + " more", Mark: "unknown"}, Span{Text: " could"})
	}
	return append(s, Span{Text: "."})
}

// doorHeadline is the sentence the answer opens on, as headline is for a
// role: the outermost ring outside the reader that a grant reaches, and
// every line beside the rings that holds one, never omitted; with neither,
// a ring inside whose place is not established; and only when nothing
// outside the reader is reached and no Unknown remains, that nothing
// outside their company can get in through the parts read.
func doorHeadline(rows, lines []row, d door) []Span {
	enter := " " + d.enter()
	for _, r := range rows[:ring.Yours] {
		if len(r.grants) > 0 {
			return append(append(headlineSubject(r), Span{Text: " " + can(r) + enter}), doorLines(lines)...)
		}
	}
	if len(lines) > 0 {
		s := []Span{{Text: label(lines[0]), Mark: "unknown"}}
		for _, l := range lines[1:] {
			s = append(s, Span{Text: " and "}, Span{Text: label(l), Mark: "unknown"})
		}
		return append(s, Span{Text: " can" + enter + "."})
	}
	for _, r := range rows[ring.Yours:] {
		if len(r.grants) == 0 || r.state == ring.StateExact {
			continue
		}
		return spans(Span{Text: label(r), Mark: populationMark(r)}, Span{Text: " " + can(r) + enter + "."})
	}
	return spans(Span{Text: "Nothing outside your company", Mark: "exact"}, Span{Text: " can" + enter + "."})
}

// doorLines ends a headline with the lines beside the rings that hold a
// grant, each by its label, as clause does for a role's.
func doorLines(lines []row) []Span {
	if len(lines) == 0 {
		return spans(Span{Text: "."})
	}
	s := spans(Span{Text: "; so can "})
	for i, l := range lines {
		if i > 0 {
			s = append(s, Span{Text: " and "})
		}
		s = append(s, Span{Text: label(l), Mark: "unknown"})
	}
	return append(s, Span{Text: "."})
}

// noPartWords is the headline of a document that holds no part: an empty
// collection, which a door with none returns and a page cut from a longer
// list returns too. Who can get in through the door is what the reader
// asked, and this document does not say.
func noPartWords(d door) []Span {
	w := d.words()
	return spans(Span{Text: "The document holds no " + w.part + ", so "}, Span{Text: "who can " + w.verb + " is not known", Mark: "unknown"}, Span{Text: "."})
}

// The bound only an Entra door carries: the Conditional Access policies
// for workload identities, which can refuse an application's token
// requests. Microsoft's page, "Conditional Access for workload identities"
// (https://learn.microsoft.com/en-us/entra/identity/conditional-access/workload-identity,
// its source in MicrosoftDocs/entra-docs at commit
// 09b6a3eb78dc8f9066a4b6a8540ac73f43feda1c, ms.date 2026-03-24, read
// 2026-10-09), says: "Conditional Access for workload identities enables
// blocking service principals: From outside of known public IP ranges." and
// "The policy applies only when a service principal requests a token." The
// page names other reasons to block, which the sentence leaves to "such as".
// A federated credential is used by exactly such a request: "The external
// workload ... sends the token to Microsoft identity platform and requests
// an access token"
// (https://learn.microsoft.com/en-us/entra/workload-id/workload-identity-federation,
// its source at commit e8e042a768cb91f8839b1076c47ed07497a6aa67). Neither
// page names federated credentials beside Conditional Access, so the
// sentence says what the first page says, of token requests. Its scope is
// the page's own: "Policy can be applied to single tenant service principals
// that are registered in your tenant. Microsoft and third-party SaaS
// applications, including multitenant apps, are not covered by these
// policies. Managed identities aren't covered by policy." So a managed
// identity's words name no such bound, and every other door of Entra's says
// which applications it covers (door.go).
const (
	conditionalAccessBound = "conditional-access"
	conditionalAccessName  = "Conditional Access policies for workload identities"
)

// settingsWords is the sentence of the bound an issuer that mints tokens
// to people with no account leaves unread, as boundWords says it for a
// role: the settings of each audience the door accepts from the issuer,
// which platform names.
func settingsWords(platform string, d door) string {
	return "The settings of " + audiencesAccepted(platform, d) + ", such as whether it admits guests, can narrow " + d.words().narrows + ", and were not read."
}

// settingsName is how the line of bounds names that bound.
func settingsName(platform string, d door) string {
	return "the settings of " + audiencesAccepted(platform, d)
}

// audiencesAccepted names the audiences the door's parts accept from an
// issuer.
func audiencesAccepted(platform string, d door) string {
	return "each audience " + d.words().accepts + " from " + platform
}

package report

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/registry"
	"github.com/CloudArq-net/cloudarq/internal/ring"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// The words of the answer. A grant's own sentence is neutral about the
// issuer: what a subject is made of, or which claim names the tenant,
// belongs to the registry, and the sentence says what the engine holds and
// nothing it does not. The rings' words, further down, name what the
// registry and the classifier established, and no more.

// noun is the word for a claim's value in a phrase. The standard claims
// have names of their own; any other claim's value is a value.
func noun(claim string) string {
	switch claim {
	case "aud":
		return "audience"
	case "sub":
		return "subject"
	case "iss":
		return "issuer"
	}
	return "value"
}

// anyLetterCase follows a value matched ignoring case wherever a sentence
// shows it: the value is kept in lower case, and the grant admits it in
// every casing.
const anyLetterCase = " in any letter case"

// words is the constraint as the table's "in words" column says it, and
// as the answer's JSON carries it: prose, so a character the words name
// (withoutControls) is named in it where it stands, in the JSON too, and
// the value the constraint holds is the value as written.
func (c Constraint) words(claim string) string { return withoutControls(c.wordsAsWritten(claim)) }

// wordsAsWritten is the constraint in words, its value as written.
func (c Constraint) wordsAsWritten(claim string) string {
	n := noun(claim)
	switch c.Kind {
	case kindExact:
		return "exactly this " + n
	case kindAnycase:
		return "this " + n + " in any letter case"
	case kindLike:
		if prefix, ok := strings.CutSuffix(c.Value, "*"); ok && !strings.ContainsAny(prefix, "*?") {
			return "any " + n + " beginning " + prefix
		}
		if suffix, ok := strings.CutPrefix(c.Value, "*"); ok && !strings.ContainsAny(suffix, "*?") {
			return "any " + n + " ending " + suffix
		}
		return "any " + n + " matching this pattern"
	case kindUnion:
		return "any of these " + strconv.Itoa(len(c.Members)) + " alternatives"
	case kindIntersection:
		return "any " + n + " matching all " + strconv.Itoa(len(c.Members)) + " patterns"
	case kindUnknown:
		return "not evaluated"
	}
	return "unconstrained"
}

// clause is the constraint as a sentence says it, after the claim: "is
// sts.amazonaws.com", "matches repo:acme/*".
func (c Constraint) clause() []Span {
	switch c.Kind {
	case kindExact:
		return []Span{{Text: " is "}, {Text: shownValue(c.Value), Mark: "exact"}}
	case kindLike:
		return []Span{{Text: " matches "}, {Text: shownValue(c.Value), Mark: "exact"}}
	case kindAnycase:
		return []Span{{Text: " is "}, {Text: shownValue(c.Value), Mark: "exact"}, {Text: anyLetterCase}}
	case kindUnion:
		spans := []Span{{Text: " is one of "}}
		for i, m := range c.Members {
			if i > 0 {
				spans = append(spans, Span{Text: ", "})
			}
			spans = append(spans, m.alternative()...)
		}
		return spans
	case kindIntersection:
		spans := []Span{{Text: " matches all of "}}
		for i, m := range c.Members {
			if i > 0 {
				spans = append(spans, Span{Text: " and "})
			}
			spans = append(spans, Span{Text: shownValue(m.Value), Mark: "exact"})
			if m.Kind == kindAnycase {
				spans = append(spans, Span{Text: anyLetterCase})
			}
		}
		return spans
	}
	return []Span{{Text: " is unconstrained"}}
}

// shownValue is a value as a sentence shows it: quoted, as the claims
// table quotes it, where it is empty, which written bare would leave
// nothing between two spaces, or where it holds a quote mark, which
// written bare could read as that quoting: the empty value reads "" and
// the two characters "" read "\"\"".
func shownValue(v string) string {
	if v == "" || strings.Contains(v, `"`) {
		return strconv.QuoteToASCII(v)
	}
	return v
}

// readsAnyValue reports whether a set the parser reads on key, for the
// issuer's tokens, is what one of the token's values must take: AWS
// documents the key as multivalued, and the one condition the parser reads
// on such a key is ForAnyValue with StringEquals or StringLike, which AWS
// gives as "At least one condition key value in the request must match one
// of the values in your policy".
func readsAnyValue(issuer trust.IssuerRef, key trust.ClaimKey) bool {
	_, reading := vocabulary(issuer, string(key))
	return reading == aws.MultivaluedRead
}

// anyValueWords prefixes the row's words for a claim whose set is what one
// of the token's values must take.
const anyValueWords = "one of its values: "

// clause is the row's constraint as a sentence says it after the claim: a
// claim whose set is what one of the token's values must take includes the
// value, as one value among the token's, where any other claim is it.
func (row Claim) clause() []Span {
	c := row.Constraint
	if !row.anyValue {
		return c.clause()
	}
	switch c.Kind {
	case kindExact, kindAnycase:
		return append([]Span{{Text: " includes "}}, c.clause()[1:]...)
	case kindUnion:
		return append([]Span{{Text: " includes one of "}}, c.clause()[1:]...)
	}
	return append([]Span{{Text: " includes a value that"}}, c.clause()...)
}

// alternative is one member of a union as the sentence lists it: a value
// as itself, a pattern or an intersection as what matches it.
func (c Constraint) alternative() []Span {
	switch c.Kind {
	case kindExact:
		return []Span{{Text: shownValue(c.Value), Mark: "exact"}}
	case kindAnycase:
		return []Span{{Text: shownValue(c.Value), Mark: "exact"}, {Text: anyLetterCase}}
	}
	return append([]Span{{Text: "anything that"}}, c.clause()...)
}

// sentenceOf composes the one sentence the answer states for a grant.
func sentenceOf(g trust.Grant, out *Grant) []Span {
	if pins, ok := pathOrganisations(g, out); ok {
		return byPathOrganisations(g, out, pins)
	}
	switch {
	case out.Empty:
		return nobody(g, out)
	case out.deniedBy.numbers != nil:
		return refusedWhole(out.deniedBy)
	case sourcesAdmitNone(out.sources, out.mintsNone):
		return noSourceAccount(g, out.sources)
	case shutOut(out.alone, out.sources, out.account, out.mintsNone):
		return shutOutSentence(g, out.sources, out.account)
	case out.Top && !out.Exact && out.placedExact:
		return placedUnread(g, out)
	case out.Top && !out.Exact:
		return unknownWho(out)
	case out.Top && out.held != "" && g.Issuer == aws.AWSPrincipalIssuer:
		return spans(Span{Text: opening(g, out) + " " + everyAWSPrincipal + "; " + out.held + "."})
	case (out.Top || out.Beyond) && out.held != "" && g.Effect == trust.Allow:
		// a Deny holds a grant of no AWS principal only where it leaves the
		// owners of a platform it names (ownersLeftWords)
		return spans(Span{Text: "This statement allows anyone on " + out.platform + "; " + out.held + "."})
	case out.Top && out.held != "":
		return spans(Span{Text: opening(g, out) + " " + everyone(g.Issuer) + "; " + out.held + "."})
	case out.Top:
		return spans(Span{Text: verb(g.Effect) + " "}, beyondSpan(g.Effect, everyone(g.Issuer)), Span{Text: ": no condition constrains this statement."})
	case out.Beyond:
		return spans(Span{Text: verb(g.Effect) + " "}, beyondSpan(g.Effect, everyone(g.Issuer)), Span{Text: ", whoever holds it: the only claim named is "}, Span{Text: "aud", Mark: "code"}, Span{Text: ", and an audience is not a boundary."})
	}
	s := []Span{{Text: opening(g, out) + " " + subject(g.Issuer) + " "}}
	for i, term := range out.Terms {
		if i > 0 {
			s = append(s, Span{Text: ", or "})
		}
		s = append(s, termClause(out.request, term)...)
	}
	if !out.Exact {
		s = append(s, Span{Text: ", so the set shown is an upper bound"})
	}
	if out.held != "" {
		s = append(s, Span{Text: "; " + out.held})
	}
	if out.mintsNone {
		return append(s, Span{Text: ". " + noRepositoryWords})
	}
	return append(s, Span{Text: "."})
}

// noRepositoryWords is why a grant whose set admits someone admits nobody
// GitHub mints a token to: each alternative holds sub to a text with a * or
// a ? where a repository's name goes, which no name holds. GitHub's census
// entry is the only one that gives a repository's characters, which is the
// fact the classifier reads, and a test holds it to these.
const noRepositoryWords = "No token GitHub mints has such a sub: a * or a ? sits in a repository's place, and a repository's name holds only ASCII letters, digits, dots, hyphens and the _ character."

// pathOrganisations is, for a grant on AWS principals, the organisations
// its statement's conditions on aws:PrincipalOrgPaths require, one list a
// condition, as the ring reads them from the statement, the reading made
// once for every grant of it and carried on the grant, when that key is
// all its set leaves unread: every caveat on the grant is about it, and
// every condition on it is one the reading reads and requires an
// organisation, none unread, none leaving one open and none naming no
// organisation. The set is then wider than the truth in the rest of each
// path alone, which nothing reads, so the grant's lines say what was read,
// where unknownWho and the upper bound would say that nothing was. They
// say it only of an Allow, whose placement those facts make exact: an
// effect not read places the grant unknown, since it may be a Deny that
// admits nobody, and a Deny is placed nowhere.
func pathOrganisations(g trust.Grant, out *Grant) ([][]aws.Tenant, bool) {
	if g.Issuer != aws.AWSPrincipalIssuer || g.Effect != trust.Allow || out.Exact || out.Empty {
		return nil, false
	}
	for _, n := range out.Notes {
		if n.Kind == "caveat" && n.Claim != string(aws.OrgPathsClaim) {
			return nil, false
		}
	}
	paths := out.paths
	if paths == nil || len(paths.Pins) == 0 || paths.Unsettled {
		return nil, false
	}
	return paths.Pins, true
}

// byPathOrganisations is the one sentence of a grant pathOrganisations
// reads: whom it admits, the organisation in place of aws:PrincipalOrgPaths,
// and that the organisation is read from the statement and the rest of the
// path is not.
func byPathOrganisations(g trust.Grant, out *Grant, pins [][]aws.Tenant) []Span {
	of := []Span{{Text: "of "}}
	for i, pin := range pins {
		if i > 0 {
			of = append(of, Span{Text: ", and of "})
		}
		if len(pin) == 1 {
			of = append(of, Span{Text: "the organisation "}, Span{Text: pin[0].ID, Mark: "exact"})
			continue
		}
		of = append(of, Span{Text: "one of the organisations "})
		for j, t := range pin {
			switch {
			case j > 0 && j == len(pin)-1:
				of = append(of, Span{Text: " and "})
			case j > 0:
				of = append(of, Span{Text: ", "})
			}
			of = append(of, Span{Text: t.ID, Mark: "exact"})
		}
	}
	of = append(of, Span{Text: " that "}, Span{Text: "aws:PrincipalOrgPaths", Mark: "code"}, Span{Text: " names"})
	s := []Span{{Text: opening(g, out) + " " + subject(g.Issuer) + " "}}
	if out.Top {
		s = append(s, of...)
	}
	for i, term := range out.Terms {
		if i > 0 {
			s = append(s, Span{Text: ", or "})
		}
		s = append(s, termClauseOf(out.request, term, of)...)
	}
	s = append(s, Span{Text: pathWords})
	if out.held != "" {
		s = append(s, Span{Text: " " + capitalised(out.held) + "."})
	}
	return s
}

// pathWords end the sentence of a grant pathOrganisations reads: the ring
// reads the organisation from the statement, and nothing reads the root
// and the units after it, which can only narrow who within it is admitted.
const pathWords = ": the organisation is read from the statement and the rest of the path is not, and a path that runs on past it, as o-…/r-…/ou-…/* does, admits only some of its principals."

// pathCaption is the caption under that sentence: the place is the
// organisation's, and what the rest of the path takes away is AWS's to
// decide.
const pathCaption = "A principal of such an organisation may still be refused by AWS where the rest of its path is not one the statement writes."

// termClause is one term of a grant as clauses: "whose aud is x, whose sub
// matches y". A key the parser files as a fact of the request, as
// aws:SourceIp, one of request, is no claim of the token or the principal
// admitted, and is said after them as a fact of the request they are in:
// "in a request whose aws:sourceip was not evaluated", as the parser's note
// on it says.
func termClause(request []trust.ClaimKey, term []Claim) []Span {
	return termClauseOf(request, term, nil)
}

// termClauseOf is termClause, with aws:PrincipalOrgPaths left unread said
// as of, where of is not nil: the organisations pathOrganisations reads,
// which say who the principal is.
func termClauseOf(request []trust.ClaimKey, term []Claim, of []Span) []Span {
	var claims, facts []Claim
	for _, row := range term {
		if slices.Contains(request, trust.ClaimKey(row.Claim)) && !(of != nil && row.Claim == string(aws.OrgPathsClaim)) {
			facts = append(facts, row)
		} else {
			claims = append(claims, row)
		}
	}
	s := clausesOf(claims, of)
	if len(facts) == 0 {
		return s
	}
	if len(s) > 0 {
		s = append(s, Span{Text: ", "})
	}
	return append(append(s, Span{Text: "in a request "}), clausesOf(facts, nil)...)
}

// clausesOf is a run of rows as clauses, as termClauseOf says them.
func clausesOf(term []Claim, of []Span) []Span {
	var s []Span
	for i, row := range term {
		switch {
		case i > 0 && i == len(term)-1:
			s = append(s, Span{Text: " and "})
		case i > 0:
			s = append(s, Span{Text: ", "})
		}
		if of != nil && row.Claim == string(aws.OrgPathsClaim) && row.Constraint.Kind == kindUnknown {
			s = append(s, of...)
			continue
		}
		s = append(s, Span{Text: "whose "}, Span{Text: row.Claim, Mark: "code"})
		if row.Constraint.Kind == kindUnknown {
			s = append(s, Span{Text: " was not evaluated", Mark: "unknown", Note: row.Note})
			continue
		}
		s = append(s, row.clause()...)
	}
	return s
}

// nobody is the sentence for a set proven empty: the statement lets no
// token through this principal, and the notes say why when the engine
// recorded a reason. The note of a Deny read as sparing AWS principals
// (Grant.spares), which the rings hold an Allow to, says that it is not
// applied, and the sentence that it is not subtracted.
func nobody(g trust.Grant, out *Grant) []Span {
	s := []Span{{Text: "This statement admits nobody through " + principal(g.Issuer)}}
	for _, n := range out.Notes {
		if n.Anomaly == aws.NotAnAssumeAction || n.Anomaly == aws.NeverMet || (n.Anomaly == trust.Unmodelled && n.Construct == "Deny") {
			why := declared(out.Notes, n)
			if out.spares {
				why.Text = strings.Replace(why.Text, "not applied", "not subtracted", 1)
			}
			return append(s, Span{Text: ": "}, why, Span{Text: "."})
		}
	}
	return append(s, Span{Text: ": no token satisfies every condition it names."})
}

// refusedWhole is the sentence for a grant Denies of its policy refuse
// whole (refusing), each by itself or several together: whoever it admits,
// nobody gets in through it.
func refusedWhole(by refusers) []Span {
	together := ""
	if by.together {
		together = " together"
	}
	return spans(Span{Text: capitalised(grantsNamed(by.numbers)) + together + " " + verbFor(len(by.numbers), "refuses", "refuse") + " every request this grant admits: an explicit Deny overrides an Allow, so nobody gets in through it."})
}

// noSourceAccount is the sentence for a service's grant that admits nobody
// because its statement's conditions on aws:SourceAccount and
// aws:SourceArn, which its place turns on (sourcesRead), admit no request
// (sourcesAdmitNone): the keys they need both absent and present, where
// there are any; or else what each that pins names, in the order the
// statement writes them.
func noSourceAccount(g trust.Grant, conditions []aws.SourceCondition) []Span {
	service := strings.TrimPrefix(string(g.Issuer), aws.ServiceIssuerPrefix)
	if keys := aws.SourceReadingOf(conditions).AbsentAndPresent; len(keys) > 0 {
		var named [][]Span
		for _, key := range keys {
			named = append(named, spans(Span{Text: sourceKeyName(key), Mark: "code"}))
		}
		s := append(spans(Span{Text: "This statement admits nobody through " + service + ": its conditions need "}), joined(named, " and ")...)
		return append(s, Span{Text: " absent from the request and also present in it."})
	}
	s := append(spans(Span{Text: "This statement admits nobody through " + service + ": "}), pinsNamed(conditions)...)
	return append(s, Span{Text: ", no account in common, and a request comes from one account's resource."})
}

// shutOutSentence is the sentence for a grant of a service acting for the
// account's own resources alone that admits nobody because its statement's
// conditions on aws:SourceAccount and aws:SourceArn admit no request from
// a resource of the account read (shutOut): that they refuse that account
// in aws:SourceAccount (refusesThis), where they do
// (aws.SourceReading.Refused); or else what each that pins names, in the
// order the statement writes them; and why the service acts for the
// account read alone (actingAlone), so that a request comes from a
// resource of it alone.
func shutOutSentence(g trust.Grant, conditions []aws.SourceCondition, account string) []Span {
	service := strings.TrimPrefix(string(g.Issuer), aws.ServiceIssuerPrefix)
	lead := "This statement admits nobody through " + service + ": "
	var s []Span
	if slices.Contains(aws.SourceReadingOf(conditions).Refused, account) {
		before, after := refusesThis(service)
		s = spans(Span{Text: lead + "its conditions " + before}, Span{Text: "aws:SourceAccount", Mark: "code"}, Span{Text: after})
	} else {
		s = append(spans(Span{Text: lead}), pinsNamed(conditions)...)
	}
	before, after, _ := actingAlone(service)
	return append(s, Span{Text: before}, Span{Text: account, Mark: "exact"}, Span{Text: after + ", so a request comes from a resource of this account alone."})
}

// pinsNamed is what each condition that pins names, in the order the
// statement writes them: its key, and the accounts it pins, any of which a
// request may come from.
func pinsNamed(conditions []aws.SourceCondition) []Span {
	var named [][]Span
	for _, c := range conditions {
		if c.Pin == nil {
			continue
		}
		var accounts [][]Span
		for _, account := range c.Pin {
			accounts = append(accounts, spans(Span{Text: account, Mark: "exact"}))
		}
		named = append(named, append(spans(Span{Text: sourceKeyName(c.Key), Mark: "code"}, Span{Text: " names "}), joined(accounts, " or ")...))
	}
	return joined(named, " and ")
}

// sourceKeyName is aws:SourceAccount or aws:SourceArn as AWS writes it,
// for the key as the parser files it, lower-cased.
func sourceKeyName(key string) string {
	if key == "aws:sourcearn" {
		return "aws:SourceArn"
	}
	return "aws:SourceAccount"
}

// declared is an anomaly's sentence as a reference to the caveat that
// declares it, when one does: a Deny not applied carries both, and the
// caveat is what makes the set an upper bound. An anomaly with no caveat
// changes nothing about the set and earns no colour.
func declared(notes []Note, a Note) Span {
	for _, n := range notes {
		if n.Kind == "caveat" && n.Message == a.Message {
			return Span{Text: a.Message, Mark: "unknown", Note: n.Number}
		}
	}
	return Span{Text: a.Message, Note: a.Number}
}

// unknownWho is the sentence for a set widened to everything: nothing about
// who is admitted could be evaluated, and every caveat says why.
func unknownWho(out *Grant) []Span {
	s := []Span{{Text: "Who this statement admits is not known", Mark: "unknown"}, {Text: ": "}}
	return append(append(s, caveatList(out.Notes)...), Span{Text: "."})
}

// placedUnread is the sentence for a set widened to everything beside a
// place that is exact all the same: the place follows from what was read,
// the issuer, and what was not read are conditions, which can only narrow
// who within it is admitted. So it says whom the grant admits and which
// claims were not evaluated, as the sentence of a set narrowed by what was
// read says them, where unknownWho would say who it admits is not known.
func placedUnread(g trust.Grant, out *Grant) []Span {
	return unreadBeside([]Span{{Text: verb(g.Effect) + " " + subject(g.Issuer)}}, g, out)
}

// unreadBeside ends the sentence of a set widened to everything beside a
// place that is exact, whose opening s says whom the grant admits: the
// claims its caveats name, each not evaluated, and that the set is an
// upper bound.
func unreadBeside(s []Span, g trust.Grant, out *Grant) []Span {
	var term []Claim
	for _, n := range out.Notes {
		if n.Kind == "caveat" && n.Claim != "" && !slices.ContainsFunc(term, func(c Claim) bool { return c.Claim == n.Claim }) {
			term = append(term, Claim{Claim: n.Claim, Constraint: Constraint{Kind: kindUnknown}, Note: n.Number})
		}
	}
	if len(term) > 0 {
		s = append(append(s, Span{Text: " "}), termClause(out.request, term)...)
	}
	return append(s, Span{Text: ", so the set shown is an upper bound."})
}

// beyondSpan colours the phrase for an unconstrained identity when the
// grant admits; a Deny that refuses everyone earns no colour.
func beyondSpan(effect trust.Effect, text string) Span {
	if effect == trust.Allow {
		return Span{Text: text, Mark: "beyond"}
	}
	return Span{Text: text}
}

func verb(effect trust.Effect) string {
	switch effect {
	case trust.Allow:
		return "This role admits"
	case trust.Deny:
		return "This role refuses"
	}
	return "This statement, whose effect could not be read, may admit"
}

// opening is verb, but of an Allow that Denies of its policy hold
// (heldWords): what its statement names is then not who the role admits.
func opening(g trust.Grant, out *Grant) string {
	if g.Effect == trust.Allow && out.held != "" {
		return "This statement names"
	}
	return verb(g.Effect)
}

// subject is who a constrained grant is about: a token from the issuer,
// or an AWS principal when the issuer is the pseudo-issuer of AWS's own.
func subject(issuer trust.IssuerRef) string {
	if issuer == aws.AWSPrincipalIssuer {
		return "any AWS principal"
	}
	return "any token from " + host(issuer)
}

// everyone is the whole of what an unconstrained grant admits. The AWS
// face of "*" is every principal of every account, and never an anonymous
// one: AWS requires credentials of whoever calls sts:AssumeRole ("You must
// call this API using active credentials",
// https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_request.html),
// and people with no account are the face that names no issuer, placed
// apart. Saying otherwise here put a sentence beside the rings that
// contradicted them. A service issues no token: its grant admits the
// service, acting for whoever can make it act, which is who gets in and is
// not read.
func everyone(issuer trust.IssuerRef) string {
	switch issuer {
	case aws.AWSPrincipalIssuer:
		return everyAWSPrincipal + ", in any account"
	case "":
		// read exactly, a grant that names no issuer is only the face of
		// "*" in a Deny that refuses every AWS service
		return "every AWS service, acting for whoever can make it act"
	}
	if service, ok := strings.CutPrefix(string(issuer), aws.ServiceIssuerPrefix); ok {
		return service + ", acting for whoever can make it act"
	}
	if aws.IsSAMLIssuer(issuer) {
		// read exactly, a SAML provider's grant is only a Deny that writes
		// no condition, which refuses every sign-in through it
		return "every sign-in through " + string(issuer)
	}
	return "every identity " + host(issuer) + " issues a token to"
}

// everyAWSPrincipal is whom the AWS face of "*" names.
const everyAWSPrincipal = "every AWS principal"

// principal names the issuer after "through", a service by its own name.
func principal(issuer trust.IssuerRef) string {
	switch issuer {
	case aws.AWSPrincipalIssuer:
		return "an AWS principal"
	case "":
		return "this principal"
	}
	return strings.TrimPrefix(host(issuer), aws.ServiceIssuerPrefix)
}

// host is the issuer without its scheme, as a sentence names it.
func host(issuer trust.IssuerRef) string {
	return strings.TrimPrefix(string(issuer), "https://")
}

// captionOf is the muted line under the sentence: what the reader should
// not take the sentence to say.
//
// No caption names the surface it is read on. These words are printed by
// the command and by any page embedding the engine, from this one place, so a sentence saying
// "this page" is false in a terminal, and a sentence saying "this command"
// is false in a browser; what both can say is where the answer came from,
// which is here.
//
// A service's grant is exact when every condition on it was read, and who
// it lets in is still not known: the service acts for whoever can make it
// act, and no trust policy says who that is. Its caption says so, where an
// identity's would say that no construct went unevaluated; and, of a
// service acting for the Organization the account read is in, that it
// acts for that Organization. A grant a
// Deny refuses whole lets nobody in, which its sentence says, and has
// none. Nor has one of any AWS principal that Denies of the policy hold:
// that its set is known exactly would be read as who gets in.
func captionOf(g trust.Grant, out *Grant) string {
	switch {
	case out.spares && g.Issuer != aws.AWSPrincipalIssuer:
		return tokensCaption
	case out.spares:
		return sparesCaption
	case out.Empty, out.deniedBy.numbers != nil:
		return ""
	case !out.Exact:
		if _, ok := pathOrganisations(g, out); ok {
			return pathCaption
		}
		if out.byService {
			// a service holds no token; what AWS refuses is its request
			return "The set shown is an upper bound, not the set: a request not excluded here may still be refused by AWS."
		}
		return "The set shown is an upper bound, not the set: a token not excluded here may still be refused by AWS."
	case g.Effect == trust.Deny:
		return "A Deny subtracts from what the Allow statements admit; it admits nobody by itself."
	case out.organisation:
		return "The service acts for this account's AWS Organization, through this role, which AWS made for it. Who in the Organization can make it act is not read."
	case strings.HasPrefix(string(g.Issuer), aws.ServiceIssuerPrefix):
		return "Who can make the service act, or receives its session, is not read: who gets in through it is not known."
	case out.Beyond && out.held != "":
		return ""
	case out.Beyond:
		return "Exact means the set is known exactly, not that it is small: no construct went unevaluated."
	}
	return holdersCaption
}

// holdersCaption is the caption of a grant the identities it names get in
// by, and throughCaption that of one held to a role AWS made for a service
// in the account that manages the Organization that service acts for.
const (
	holdersCaption = "Who holds those identities now is not computed here: no network request is made."
	throughCaption = "The service acts for this account's AWS Organization, through a role in the account that manages it. Who in the Organization can make it act is not read."
)

// captionThrough gives a grant held to a role AWS made for a service
// (through) its own caption (throughCaption) where it is placed with the Organization
// that service acts for, and leaves it any other AWS principal's where the
// answers place it with the account the role is in, since that door is the
// account's own and names no service.
func (out *Grant) captionThrough() {
	if out.through && out.Caption == holdersCaption && slices.ContainsFunc(out.Populations, func(p Population) bool { return p.Basis == ring.ServiceOrganisationWorkload.String() }) {
		out.Caption = throughCaption
	}
}

// managedWords are what the findings say of a role AWS made for a service:
// the sentence, what the role is, in the words of AWS's pages on
// service-linked roles ("Service-linked roles are predefined by the
// service", and for the trust policy, "Only the service that depends on the
// service-linked role can modify or delete the role on your behalf"); and
// the caption, why who gets in through it is still not known.
//
// The caption does not confine who that is to the account. In the account,
// AWS says, "users and roles with permissions to call a service that uses a
// service-linked role may have indirect access to services that can be
// accessed by that service-linked role"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create-service-linked-role.html,
// read 2026-10-03). Beyond it, trusted access, which only an AWS
// Organization's management account can give ("You can only call this
// operation from the management account"), lets a service "perform
// operations on behalf of the organization and its accounts"
// (https://docs.aws.amazon.com/organizations/latest/APIReference/API_EnableAWSServiceAccess.html,
// read 2026-10-03); and a member account registered as the service's
// delegated administrator is one of the "administrators that can manage
// all of the organization's accounts used in the service"
// (https://docs.aws.amazon.com/organizations/latest/userguide/orgs_integrate_delegated_admin.html,
// read 2026-10-03). Either may be a reseller or a managed service provider,
// so words that named only the account's own people would describe an
// outsider as one of them. A service the table of linked workloads lists
// is given no trusted access, so its caption names whom AWS writes it acts
// for, and that no Organization makes it act across accounts through
// trusted access (aws.LinkedWorkloadOf); a management account may still
// make resources in the account by other roles, which are placed apart. It
// names nobody who makes it act: that is not always someone the account
// lets call it, as Support's page writes "AWS Support tools gather
// information about your AWS resources through API calls to provide
// customer service and technical support."
// (https://docs.aws.amazon.com/awssupport/latest/user/using-service-linked-roles-sup.html,
// read 2026-12-19). in is what was read of the account (ring.Facts), and
// refused whether AWS refused to say which AWS Organization it is in. A
// service acting through its own role for the Organization the account is
// in (ring.Facts.ActsForTheOrganisation) is made to act by whoever of that
// Organization can, so its caption names the Organization, as the answer
// places the service's callers with it, and says who of it the engine does
// not read. One the table of standalone workloads lists, in an account AWS
// answered is in no Organization (aws.StandaloneWorkloadOf), needs one for
// every way it acts across accounts, so its caption names whom it acts for,
// as a linked workload's does, and that AWS answered the account is in
// none. Any other caption is every service's, with why more is not known
// of this one, where that was read (whyNotKnown).
func managedWords(service string, in ring.Facts, refused bool) (sentence, caption string) {
	sentence = "AWS made this role for " + service + " and manages it: the service wrote its trust policy and permissions, and nobody in this account can edit them."
	in.ServiceLinked = true
	issuer := trust.IssuerRef(aws.ServiceIssuerPrefix + service)
	if in.ActsForTheOrganisation(issuer) {
		return sentence, "Who gets in through it is whoever can make " + service + " act, and that is someone in this account's AWS Organization, aws:" + in.Organisation + ": someone this account lets call it, the Organization's management account, or a member account registered as the service's delegated administrator. The engine does not read who among them."
	}
	if in.ActsForTheAccountAlone(issuer) {
		w, _ := aws.ServiceLinkedWorkloadOf(service)
		why := cmp.Or(w.TrustedAccess, "AWS Organizations gives the service no trusted access, so no management account or delegated administrator makes it act across accounts through trusted access.")
		if _, ok := aws.StandaloneWorkloadOf(service); ok {
			why = "AWS answered that this account is in no AWS Organization, so no management account or delegated administrator makes it act across accounts."
		}
		return sentence, "Who gets in through it is " + service + ", acting for " + w.ActsFor + ". " + why + " The engine does not read who makes it act."
	}
	return sentence, "Who gets in through it is whoever can make " + service + " act. That may be someone this account lets call it, or, if this account's AWS Organization gives the service trusted access, " +
		"the Organization's management account or a delegated administrator." + whyNotKnown(service, in, refused) + " The engine does not read who yet."
}

// whyNotKnown is what more the caption of a role AWS made for service says
// of why whom the service acts for is not known, a sentence after a space
// or "": that an account outside the Organization may make it act
// (aws.OutsideWayOf), or, of one that acts for the Organization its account
// is in (aws.OrganisationWorkloadOf), that AWS refused to say which that is,
// or that the bundle does not say. In another partition than aws the rows
// were not read, and it says nothing.
func whyNotKnown(service string, in ring.Facts, refused bool) string {
	if in.Elsewhere() {
		return ""
	}
	if w, ok := aws.OutsideWayOf(service); ok {
		return " An account outside the Organization may too, " + w.Where + "."
	}
	if _, ok := aws.OrganisationWorkloadOf(service); !ok || in.InNoOrganisation {
		return ""
	}
	if refused {
		return " AWS refused to tell this scan which AWS Organization the account is in, if any, so whom the service acts for through this role is not known."
	}
	return " This scan does not say which AWS Organization the account is in, if any, so whom the service acts for through this role is not known."
}

// readFromSpans names, after a value or after "no", the claim AWS reads a
// key from when it is not the key's own: "in azp, which AWS reads for aud".
// A value read from the key's own claim needs nothing more, and an absent
// one is named by its claim.
func readFromSpans(row ClaimOutcome, afterValue bool) []Span {
	key := Span{Text: row.Claim, Mark: "code"}
	switch {
	case row.ReadFrom == "" && afterValue:
		return nil
	case row.ReadFrom == "":
		return []Span{key}
	}
	from := Span{Text: row.ReadFrom, Mark: "code"}
	if afterValue {
		return []Span{{Text: " in "}, from, {Text: ", which AWS reads for "}, key}
	}
	return []Span{from, {Text: ", which AWS reads for "}, key}
}

// unsettledSpans is why a key's value is not read from a token: the claim
// AWS reads it from is not a string, or AWS reads it from what its table
// writes in a form no token is known to carry, or the token sets the claim
// AWS prefers to a value that may be no value, and AWS reads another claim
// only when the token sets none.
func unsettledSpans(key string, r keyRead) []Span {
	if r.shape != "" {
		return spans(Span{Text: "the token carries "}, Span{Text: r.claim, Mark: "code"}, Span{Text: " as " + r.shape + ", not a string, and AWS documents no rule for what a string condition compares in such a claim, so what AWS reads for "}, Span{Text: key, Mark: "code"}, Span{Text: " is not known"})
	}
	if r.unnamed {
		return spans(Span{Text: "AWS reads "}, Span{Text: key, Mark: "code"}, Span{Text: " from what its table writes as " + strconv.QuoteToASCII(r.claim) + ", which names no claim a token is known to carry, so what this token carries for it is not known"})
	}
	value := "the empty string"
	if r.null {
		value = "null"
	}
	preferred, instead := Span{Text: r.claim, Mark: "code"}, Span{Text: r.instead.claim, Mark: "code"}
	return spans(Span{Text: "the token sets "}, preferred, Span{Text: " to " + value + "; AWS reads "}, Span{Text: key, Mark: "code"}, Span{Text: " from "}, preferred, Span{Text: ", or from "}, instead, Span{Text: " when a token sets no "}, preferred, Span{Text: ", and does not say whether " + value + " is a value, so which it reads is not decided here"})
}

// spelledWhy says why key is not evaluated when the token carries it under
// two names whose values disagree on the grant's constraint: held is the
// name of the reading AWS certainly takes, which the token may carry, and
// other the other name, which stands to the name AWS reads as as says. AWS
// reads a context key's name without regard to case and does not say which
// of two such values it compares; a token's claim names are case-sensitive,
// and AWS does not say whether it reads a claim whose name differs in case;
// and it documents no folding of a letter outside ASCII. token.go's claim
// cites each page. Like every reason a row gives, it is plain words, with
// each control character in a name named.
func spelledWhy(key, held, other string, as naming) string {
	names, why := other, " only if a letter outside ASCII folds onto another; AWS documents no folding for it"
	switch as {
	case nameInAnyCase:
		names, why = held+" and "+other, anyLetterCase+"; AWS does not say which of the two values it compares"
	case nameInOtherCase:
		why = " only if it reads a claim's name in other letter case; a token's claim names are case-sensitive, and AWS does not say whether it does"
	}
	return withoutControls("the token carries " + names + ", which AWS reads for " + key + why + ", so what AWS reads for " + key + " is not known")
}

// alsoFailsSpans names, after why claim fails grant number, each of the
// token's other names for it, others, which fails the grant as well: the
// claim fails under every reading AWS may take, and a reader who sees those
// names in the token is told the grant was read against them too.
func alsoFailsSpans(claim string, others []keyRead, number int) (s []Span) {
	for i := range others {
		reads := ", which AWS may read for "
		if others[i].as == nameInAnyCase {
			reads = ", which AWS reads as "
		}
		s = append(s, Span{Text: "; the token's "}, Span{Text: others[i].claim, Mark: "code"}, Span{Text: reads}, Span{Text: claim, Mark: "code"}, Span{Text: ", fails grant " + strconv.Itoa(number) + " too"})
	}
	return s
}

// undocumentedFoldSpans says why a claim is not evaluated against a value
// matched ignoring case: the token's value holds a letter outside ASCII
// with case variants of its own, and no AWS page says what it folds onto.
func undocumentedFoldSpans(key string, r keyRead) []Span {
	return spans(Span{Text: "the token's "}, Span{Text: r.claim, Mark: "code"}, Span{Text: " holds a letter outside ASCII with case variants of its own; AWS documents no folding for it, so whether "}, Span{Text: key, Mark: "code"}, Span{Text: " matches ignoring case is not known"})
}

// unappliedConstraint is what the token view shows for a claim a Deny the
// parser did not apply names, where a grant's constraint on the claim goes:
// the Deny keeps none that is compared with the token.
const unappliedConstraint = "not applied"

// notAppliedSpans is the heading of a Deny, n, that the parser could not
// fully evaluate and did not apply, for a token it may name.
func notAppliedSpans(n string) []Span {
	return spans(Span{Text: "Not excluded, and not proven refused: "}, Span{Text: n + " could not be fully evaluated, so it is not applied.", Mark: "unknown"})
}

// issuerNotToldSpans says why a token's issuer is not evaluated against a
// grant's: the two are not equal and may be one (aws.MayBeOne), and no AWS
// page says whether AWS reads them so.
func issuerNotToldSpans(row ClaimOutcome, number int) []Span {
	return spans(Span{Text: "the token was issued by "}, Span{Text: row.Value, Mark: "code"}, Span{Text: "; grant " + strconv.Itoa(number) + " admits tokens from " + host(trust.IssuerRef(row.Constraint.Value)) + ", and the two are not written alike, one of them not as a plain host and path; whether AWS reads them as one is not documented"})
}

// noTokenSpans says why the principal of a grant, n, filed under issuer,
// presents no token: what assumes the role through it, and through which
// action. A grant filed under no issuer that presents none is the face of
// "*" that only services assume, as assumedByService says.
func noTokenSpans(n string, issuer trust.IssuerRef) []Span {
	who, through := "an AWS principal, which assumes a role", "sts:AssumeRole"
	switch {
	case issuer == "":
		who = "any AWS service, which assumes a role"
	case strings.HasPrefix(string(issuer), aws.ServiceIssuerPrefix):
		who = trusted(issuer) + ", which assumes a role"
	case aws.IsSAMLIssuer(issuer):
		who, through = trusted(issuer)+", whose sign-ins assume a role", "sts:AssumeRoleWithSAML"
	}
	return spans(Span{Text: n + "'s principal is " + who + " through "}, Span{Text: through, Mark: "code"}, Span{Text: ", and a token is presented through "}, Span{Text: "sts:AssumeRoleWithWebIdentity", Mark: "code"})
}

// holdsNoTokenSpans says why a grant an AWS service assumes the role
// through, n, filed under issuer, does not admit a token that names no
// issuer: what assumes the role through it, and through which action, and
// that a service holds no token. It does not say which action the token is
// presented through, which a token that names no issuer does not settle: a
// grant beside may read it as an AWS principal's, presented through
// sts:AssumeRole.
func holdsNoTokenSpans(n string, issuer trust.IssuerRef) []Span {
	return spans(Span{Text: n + "'s principal is " + aService(issuer) + ", which assumes a role through "}, Span{Text: "sts:AssumeRole", Mark: "code"}, Span{Text: "; a service holds no token"})
}

// aService names the service a grant filed under issuer trusts: one
// service, or any AWS service through the face of "*" filed under no
// issuer that only services assume.
func aService(issuer trust.IssuerRef) string {
	if issuer == "" {
		return "any AWS service"
	}
	return trusted(issuer)
}

// notAnAWSPrincipalsSpans says why the principal of a grant, n, filed under
// issuer, is not the AWS principal a token describes: what assumes the role
// through it, and through which action. A service assumes a role through
// the action an AWS principal does, and is another principal; so is any
// AWS service, through the face of "*" filed under no issuer that only
// services assume.
func notAnAWSPrincipalsSpans(n string, issuer trust.IssuerRef) []Span {
	var who, through string
	switch {
	case issuer == "" || strings.HasPrefix(string(issuer), aws.ServiceIssuerPrefix):
		return spans(Span{Text: n + "'s principal is " + aService(issuer) + ", which assumes a role through "}, Span{Text: "sts:AssumeRole", Mark: "code"}, Span{Text: ", and the token describes an AWS principal, not a service"})
	case aws.IsSAMLIssuer(issuer):
		who, through = "is "+trusted(issuer)+", whose sign-ins assume a role through ", "sts:AssumeRoleWithSAML"
	default:
		who, through = "presents "+trusted(issuer)+" through ", "sts:AssumeRoleWithWebIdentity"
	}
	return spans(Span{Text: n + "'s principal " + who}, Span{Text: through, Mark: "code"}, Span{Text: ", and the token describes an AWS principal, which assumes a role through "}, Span{Text: "sts:AssumeRole", Mark: "code"})
}

// trusted names the one kind of principal a grant filed under issuer
// trusts: AWS principals, a service, AWS services, a SAML provider, or the
// tokens of an identity provider, named as a ring's label names its
// platform. A grant filed under no issuer trusts one kind only where it is
// the face of "*" that only services assume, as assumedByService says.
func trusted(issuer trust.IssuerRef) string {
	switch {
	case issuer == "":
		return "AWS services"
	case issuer == aws.AWSPrincipalIssuer:
		return "AWS principals"
	case strings.HasPrefix(string(issuer), aws.ServiceIssuerPrefix):
		return "the service " + strings.TrimPrefix(string(issuer), aws.ServiceIssuerPrefix)
	case aws.IsSAMLIssuer(issuer):
		return "the SAML provider " + providerName(string(issuer))
	}
	_, names := registry.Facts(issuer)
	return "tokens from " + platformName(issuer, names)
}

// tokenCell is what the token carries for a claim, as the explanation's
// table prints it, with the claim AWS reads it from when that is not the
// claim's own name.
func tokenCell(row ClaimOutcome) string {
	switch {
	case row.ReadFrom == "":
		return row.Value
	case row.Value == "":
		return "from " + row.ReadFrom
	}
	return row.Value + " · from " + row.ReadFrom
}

// witnessHeading is the label over a witness, in the grant's effect.
func witnessHeading(effect trust.Effect) string {
	return "a token this grant " + does(effect)
}

// witnessCaption says what the witness proves. A claim the witness leaves
// out is one the grant leaves unconstrained, except an Unknown one, which
// the grant did not evaluate and the caption must not call unconstrained,
// and one the witness leaves out because AWS would read it in place of a
// claim the witness carries, which unset names; and a token admitted by an
// upper bound is not proven admitted.
func witnessCaption(g trust.Grant, out *Grant, unset []leftOut) string {
	const payload = "The decoded payload. "
	var unknown []string
	for _, term := range out.Terms {
		for _, row := range term {
			if row.Constraint.Kind == kindUnknown && !slices.Contains(unknown, row.Claim) {
				unknown = append(unknown, row.Claim)
			}
		}
	}
	but, whatever, why := "", "whatever else it carries", ""
	if len(unset) > 0 {
		claims := make([]string, len(unset))
		readings := make([]string, len(unset))
		for i, l := range unset {
			claims[i] = l.claim
			readings[i] = "AWS reads " + l.key + " from " + l.claim + " whenever a token sets one"
		}
		but = ", but for " + prose(claims)
		whatever += " but " + prose(claims)
		why = " It sets no " + prose(claims) + ": " + strings.Join(readings, "; ") + "."
	}
	switch {
	case len(unknown) > 0:
		return payload + "A claim not shown and not named by the grant is unconstrained" + but + "; " + prose(unknown) + " " + verbFor(len(unknown), "is", "are") + " not shown because " + verbFor(len(unknown), "it was", "they were") + " not evaluated, so whether " + verbFor(len(unknown), "it excludes", "they exclude") + " a token is not decided here." + why
	case !out.Exact:
		return payload + "A claim not shown is unconstrained by this grant" + but + "; the set is an upper bound, so the token is " + past(string(g.Effect)) + " by the bound, not proven " + past(string(g.Effect)) + " by the policy." + why
	case g.Effect == trust.Deny:
		return payload + "A claim not shown is unconstrained by this grant" + but + ": a token carrying these claims is refused " + whatever + "." + why
	case g.Effect == trust.EffectUnknown:
		return payload + "A claim not shown is unconstrained by this grant" + but + "; the statement's effect could not be read, so whether such a token is admitted or refused is not known." + why
	case out.Beyond:
		return payload + "A claim not shown is unconstrained by this grant" + but + ", and none of the claims shown names an identity: whoever holds a token like this is admitted." + why
	}
	return payload + "A claim not shown is unconstrained by this grant" + but + "." + why
}

// does is what a grant does to a token it matches, in the present tense.
func does(effect trust.Effect) string {
	switch effect {
	case trust.Allow:
		return "admits"
	case trust.Deny:
		return "refuses"
	}
	return "matches"
}

// spans builds a run from Spans.
func spans(parts ...Span) []Span { return parts }

// joined is a list of phrases said as one, its last two joined by
// conjunction: with " and ", "a", "a and b", "a, b and c".
func joined(items [][]Span, conjunction string) []Span {
	var s []Span
	for i, item := range items {
		switch {
		case i > 0 && i == len(items)-1:
			s = append(s, Span{Text: conjunction})
		case i > 0:
			s = append(s, Span{Text: ", "})
		}
		s = append(s, item...)
	}
	return s
}

// plainSpan is a span of words with no mark.
func plainSpan(text string) Span { return Span{Text: text} }

// plain is a run of spans as text, with each control character named where
// it stands (withoutControls): a claim value is user configuration, and a
// terminal escape inside one could rewrite the line the CLI prints it on.
func plain(s []Span) string {
	var b strings.Builder
	for _, span := range s {
		b.WriteString(span.Text)
	}
	return withoutControls(b.String())
}

// stripped is the run with the control characters named in every span,
// which is where they must be named rather than in the sentence alone: a
// page renders the spans and the command renders the sentence, and a grant
// that read differently on the two surfaces would make the differential
// between them meaningless. The spans are composed here and nowhere else,
// so they are named in place.
func stripped(spans []Span) []Span {
	for i := range spans {
		spans[i].Text = withoutControls(spans[i].Text)
	}
	return spans
}

// withoutControls leaves no C0 or C1 character a terminal acts on in the
// words: it names each, DEL with them, as <U+XXXX> where it stands, so that
// an environment prod with U+0085 after it reads as prod<U+0085>, not as
// prod. It names the newline and the tab with them: these are the words of
// one sentence, printed on one line, and a claim value carrying a newline
// would break the line the command prints it on as surely as an escape
// would. It names, the same way, each character that reorders the words
// around it or breaks their line without being a control of that range,
// and each a reader sees nothing of (hiddenInText): a name holding one
// would be read, on a terminal or a page, as other words than the
// sentence's, or as another name. A byte that is not UTF-8 is written as
// U+FFFD, as it always was: 0x9B alone is a control to some terminals, so
// only a text that is valid UTF-8 and holds none of these comes back as it
// came. Only the printed words change; the value compared, hashed or copied
// is the value as written.
func withoutControls(text string) string {
	if utf8.ValidString(text) && !strings.ContainsFunc(text, namedInWords) {
		return text
	}
	var b strings.Builder
	for _, r := range text {
		if namedInWords(r) {
			b.WriteString("<U+" + codePoint(r) + ">")
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// WithoutControls is text as the words print it (withoutControls), for a
// name the command was given and prints unquoted, a file name or a flag:
// each control and each hidden character named where it stands, and a
// plain name as it came.
func WithoutControls(text string) string { return withoutControls(text) }

// namedInWords is whether the words name a character where it stands
// (withoutControls): a control, or one hiddenInText lists.
func namedInWords(r rune) bool { return control(r) || hiddenInText(r) }

// codePoint writes a character's code point as upper-case hexadecimal, at
// least four digits, as U+XXXX writes it. The digits are taken from a fixed
// table of ASCII, so the text is ASCII hex by construction and no case
// mapping of the toolchain's Unicode tables is read to write it.
func codePoint(r rune) string {
	const hexdigits = "0123456789ABCDEF"
	var digits [8]byte
	i := len(digits)
	for v := uint32(r); v != 0 || len(digits)-i < 4; v >>= 4 {
		i--
		digits[i] = hexdigits[v&0xf]
	}
	return string(digits[i:])
}

// asRunes is text with each byte that is not UTF-8 written as U+FFFD, as
// withoutControls writes it, and every character kept, for text that is
// then quoted, where a quoted string writes a control and a hidden
// character as its escape, which names it and is the same string.
func asRunes(text string) string {
	return strings.Map(func(r rune) rune { return r }, text)
}

// control is whether a character is one of the C0 and C1 controls.
func control(r rune) bool { return r < 0x20 || (r >= 0x7f && r <= 0x9f) }

// hiddenRanges are the characters the words name where they stand, as
// ranges of code points, first and last: Unicode 16.0's
// Default_Ignorable_Code_Point (DerivedCoreProperties.txt), which holds the
// bidirectional marks, embeddings, overrides and isolates, the zero-width
// characters, the fillers, the variation selectors and the tag characters;
// with them the line and paragraph separators (U+2028, U+2029), which
// break the line a sentence is printed on, the interlinear annotation
// characters (U+FFF9 to U+FFFB), which hide the text between them, and the
// braille blank (U+2800), which prints as a space. They are written here,
// not read from the toolchain's tables, so that what is named does not
// move with the toolchain that built the engine.
var hiddenRanges = [...][2]rune{
	{0x00ad, 0x00ad}, {0x034f, 0x034f}, {0x061c, 0x061c}, {0x115f, 0x1160},
	{0x17b4, 0x17b5}, {0x180b, 0x180f}, {0x200b, 0x200f}, {0x2028, 0x202e},
	{0x2060, 0x206f}, {0x2800, 0x2800}, {0x3164, 0x3164}, {0xfe00, 0xfe0f},
	{0xfeff, 0xfeff}, {0xffa0, 0xffa0}, {0xfff0, 0xfffb}, {0x1bca0, 0x1bca3},
	{0x1d173, 0x1d17a}, {0xe0000, 0xe0fff},
}

// hiddenInText is whether a quoted string writes a character as its escape,
// and the words name it where it stands (withoutControls): one of
// hiddenRanges, which reorders the words around it, breaks their line, or
// is one a reader sees nothing of and reads the name without.
func hiddenInText(r rune) bool {
	if r < 0x00ad {
		return false
	}
	for _, h := range hiddenRanges {
		if r >= h[0] && r <= h[1] {
			return true
		}
	}
	return false
}

// escapedInLiteral is whether a JSON literal a reader may copy writes a
// character as its escape, beside the C0 controls JSON escapes itself: one
// the words name (hiddenInText), or a C1 control or DEL, which the words
// name as well. Either, written as it is, would be printed as other
// characters than the literal holds, and a copy of it would not be the
// value.
func escapedInLiteral(r rune) bool { return (r >= 0x7f && r <= 0x9f) || hiddenInText(r) }

// writeEscape writes a character as a JSON string writes it escaped: \uXXXX
// in lower-case hexadecimal, and a pair of them, the UTF-16 surrogates,
// above U+FFFF, which one \u cannot hold.
func writeEscape(b *strings.Builder, r rune) {
	const hexdigits = "0123456789abcdef"
	unit := func(u uint32) {
		b.WriteString("\\u")
		for shift := 12; shift >= 0; shift -= 4 {
			b.WriteByte(hexdigits[(u>>shift)&0xf])
		}
	}
	if r > 0xffff {
		v := uint32(r) - 0x10000
		unit(0xd800 + v>>10)
		unit(0xdc00 + v&0x3ff)
		return
	}
	unit(uint32(r))
}

// ---- the rings ----

// The words of the rings: the labels of the five rings and of the two lines
// beside them, a sentence for each, the headline the answer opens on, the
// grants in no ring, what was not read that could narrow the rings, and why
// a declared owner was refused or moved nothing. A sentence says what the
// engine placed and nothing else: a population a grant lets in for certain
// "can" assume the role, one whose place rests on a fact or a constraint
// nobody read "could", each said of its own population and never lent from
// another's, and no sentence says "only", which would read as reassurance
// about a population nobody read, but the headline of a role whose one way
// in is one subject the policy writes, which says it of that subject alone.
// No row sentence counts or numbers grants: a grant is the engine's unit,
// and a reader of the rings needs none.

// platformName is how a sentence names the platform an issuer's grants are
// on, which is where its accounts are, not the product that mints its
// tokens: AWS for AWS principals; the platform the census names, where a
// vendor sentence names one; otherwise the census's name for the issuer,
// without the qualifier it adds in parentheses, when that is two words or
// fewer, which is what a ring's label has room for; and otherwise, or when
// the census has not surveyed it, the issuer's host, without the path that
// names a tenant: the platform is the host's.
func platformName(issuer trust.IssuerRef, census registry.Names) string {
	switch {
	case issuer == aws.AWSPrincipalIssuer:
		return "AWS"
	case census.Platform != "":
		return census.Platform
	}
	name, _, _ := strings.Cut(census.Entry, " (")
	if name != "" && len(strings.Fields(name)) <= 2 {
		return name
	}
	h, _, _ := strings.Cut(host(issuer), "/")
	return h
}

// label is a row's label. The platform ring names the platform its grants
// are on, or how many there are when they are on several, and the ring of
// the user's own names what it holds.
func label(r row) string {
	switch r.place {
	case ring.Anyone:
		return "Anyone"
	case ring.Platform:
		sure, unsure := r.platforms()
		return platformsLabel(append(sure, unsure...))
	case ring.Outsider:
		return "A named outsider"
	case ring.Yours:
		return yoursLabel(r)
	case ring.People:
		return "Your people"
	case ring.SAML:
		return "SAML sign-ins"
	}
	return "Cloud services"
}

// yoursLabel names the ring of the user's own by the owners its grants are
// pinned to there: their AWS accounts, an organisation being the accounts it
// holds; their pipelines, the owners of the tokens a pipeline is given; or
// both. A ring no grant is in keeps the name it has always had.
func yoursLabel(r row) string {
	var accounts, pipelines bool
	for _, o := range r.owners() {
		if o.Namespace == ring.NamespaceAWS {
			accounts = true
		} else {
			pipelines = true
		}
	}
	switch {
	case accounts && pipelines:
		return "Your pipelines and AWS accounts"
	case accounts:
		return "Your AWS accounts"
	}
	return "Your pipelines"
}

// platformsLabel names platforms as a label or a headline has room to: one
// by its name, several by how many.
func platformsLabel(platforms []string) string {
	switch len(platforms) {
	case 0:
		return "Anyone on a platform"
	case 1:
		return "Anyone on " + platforms[0]
	}
	return "Anyone on " + strconv.Itoa(len(platforms)) + " platforms"
}

// verbOf is the verb for populations a grant lets in for certain, "can",
// or not, "could".
func verbOf(sure bool) string {
	if sure {
		return "can"
	}
	return "could"
}

// can is the verb a headline says of a row's population: "can" when the row
// is reached for certain, and always for a line and for the user's own
// people, whose population is whoever the provider signs in or the service
// acts for; "could" when the ring is the outermost the engine could not rule
// out, whose headline says so in those words (notRuledOut).
func can(r row) string {
	return verbOf(r.state == ring.StateExact || r.place == ring.People || !r.place.Ring())
}

// populationMark is the colour a row's population takes: unknown when its
// place is not established, beyond when the ring admits past any owner,
// exact when named owners confine it.
func populationMark(r row) string {
	switch {
	case r.state == ring.StateUnknown:
		return "unknown"
	case r.place == ring.Anyone || r.place == ring.Platform:
		return "beyond"
	}
	return "exact"
}

// emptyRow is the sentence of a ring no grant is placed in. It says where
// the grants are not, never who cannot get in: a grant placed further out
// admits this ring's population and more, and beside the rings a SAML
// provider or a service may let in anyone at all, which the ring of
// anyone's state says, and its sentence says only when the ring is unknown
// (anyoneUnreadWords). The ring of the user's own is where a grant is
// confined to declared owners, which a grant pinned to a declared owner and
// an outsider is not.
var emptyRow = [...]string{
	ring.Anyone:   "No grant is placed with people who have no account anywhere.",
	ring.Platform: "No grant is placed at a whole platform.",
	ring.Outsider: "No grant is placed with a named outsider.",
	ring.Yours:    "No grant is confined to owners declared as yours.",
	ring.People:   "No grant trusts a SAML provider declared as yours.",
}

// anyoneUnreadWords is the sentence of the ring of anyone when it holds no
// grant and is unknown all the same: a line beside the rings, of cloud
// services or of sign-ins, may let in people with no account anywhere, and
// who it lets in is not read. The ring's state says unknown, and a sentence
// that only said where no grant is placed would read as the opposite.
//
// Answer.rings makes the ring of anyone unknown beside a line of cloud
// services holding a grant, a line of SAML sign-ins not let in for certain,
// a ring of your people not let in for certain, or a SAML provider's
// sign-ins placed with a named outsider. rowWords picks these words from
// the unknown state alone, without asking which of the four it was, which
// holds only while Answer.rings is the one place a ring of anyone with no
// grant becomes unknown; rowOf makes a row unknown only when it holds
// grants, which these words are never said of.
const anyoneUnreadWords = "No grant is placed with people who have no account anywhere; whether a cloud service or sign-in provider this role trusts lets them in is not read."

// rowWords is a row's sentence, shown when the row opens.
func rowWords(r row) []Span {
	if len(r.grants) == 0 && r.place == ring.Anyone && r.state == ring.StateUnknown {
		return spans(Span{Text: anyoneUnreadWords})
	}
	if len(r.grants) == 0 && r.place.Ring() {
		return spans(Span{Text: emptyRow[r.place]})
	}
	switch r.place {
	case ring.Anyone:
		return anyoneWords(r)
	case ring.Platform:
		return platformWords(r)
	case ring.Outsider:
		return outsiderWords(r)
	case ring.Yours:
		return yoursWords(r)
	case ring.People, ring.SAML:
		return signInWords(r)
	}
	return serviceWords(r)
}

// anyoneWords says why anyone at all could assume the role, naming the
// issuer when every population here is there for one reason and on one
// issuer, and otherwise saying what they share. The face of "*" is placed
// here on the engine's reading of two AWS sentences, which the sentence
// says is the engine's, and on conditions it may not have read, so it says
// what the reading lets in may, never that it is let in. An identity pool
// gives tokens to guests and to whoever its providers let sign in, and a
// grant whose conditions on the kind of identity nobody read is there for
// either, so the sentence names both.
func anyoneWords(r row) []Span {
	pops, sure := r.leading()
	s := spans(Span{Text: "Anyone", Mark: populationMark(r)}, Span{Text: " " + verbOf(sure) + " assume this role: "})
	basis, first, shared, oneIssuer := reason(pops)
	switch {
	case !shared || !oneIssuer && basis != ring.AnyIssuer && basis != ring.PrincipalNotModelled:
		return append(s, Span{Text: "some credentials it trusts may need no account."})
	case basis == ring.IssuerNotSurveyed:
		return append(s, spans(Span{Text: "whether "}, Span{Text: host(first.issuer), Mark: "code"}, Span{Text: " requires an account was not surveyed."})...)
	case basis == ring.TokensWithoutAccount:
		return append(s, spans(Span{Text: first.platform, Mark: "code"}, Span{Text: " gives tokens to guests and to whoever signs in."})...)
	case basis == ring.AccountNotVerified:
		return append(s, spans(Span{Text: "nothing read shows "}, Span{Text: first.platform, Mark: "code"}, Span{Text: " requires an account."})...)
	case basis == ring.AnyIssuer:
		return append(s, Span{Text: "by the engine's reading of AWS's documentation, identity-pool guests may."})
	case basis == ring.CallersNotFollowed:
		if w, ok := first.notFollowedOf(pops[0].Term); ok && len(pops) == 1 {
			return append(s, w.words(pops[0])...)
		}
		if why, ok := principalsWords(pops); ok {
			return append(s, why...)
		}
		return append(s, Span{Text: "who can act as the AWS principals it trusts is not followed."})
	}
	return append(s, Span{Text: "it trusts a principal whose kind is not read."})
}

// platformWords says who on which platforms can assume the role and who
// could, and, for one platform every population of the row shares one
// reason for, why no owner confines them. The reason is the row's only when
// it is every population's: a population let in for certain leads the
// sentence, and its reason said of the row would be lent to one placed
// there for another. Both groups are named when three platforms or fewer
// are, which the row's budget has room for; past that, a group of more than
// one is counted. A platform of which a Deny leaves only the owners it names
// is said so, whatever stands beside it (row.byDeny), since anyone on it is
// refused.
func platformWords(r row) []Span {
	sure, unsure := r.platforms()
	lead, verb := sure, "can"
	if len(sure) == 0 {
		lead, verb, unsure = unsure, "could", nil
	}
	if len(sure) == 0 {
		switch open, left := r.byDeny(lead); {
		case len(left) == 0:
		case len(open) == 0:
			return spans(Span{Text: "The " + ownersNotRefused(left, platformList(left)), Mark: "unknown"}, Span{Text: " could assume this role; whether they can is not proven."})
		default:
			return spans(Span{Text: "Anyone on " + platformList(open) + ", or the " + ownersNotRefused(left, platformList(left)), Mark: "unknown"}, Span{Text: ", could assume this role."})
		}
	}
	who := Span{Text: "Anyone on " + platformList(lead), Mark: populationMark(r)}
	if len(unsure) > 0 {
		named := platformList
		if len(lead)+len(unsure) > 3 {
			who.Text = "Anyone on " + oneOrCount(lead, "platforms")
			named = func(platforms []string) string { return oneOrCount(platforms, "more platforms") }
		}
		others, could := Span{Mark: "unknown"}, " could."
		switch open, left := r.byDeny(unsure); {
		case len(left) == 0:
			others.Text = "anyone on " + named(open)
		case len(open) == 0:
			others.Text = "the " + ownersNotRefused(left, named(left))
		default:
			others.Text, could = "anyone on "+named(open)+", or the "+ownersNotRefused(left, named(left)), ", could."
		}
		return spans(who, Span{Text: " " + verb + " assume this role; "}, others, Span{Text: could})
	}
	s := spans(who, Span{Text: " " + verb + " assume this role"})
	pops := r.populations()
	if _, first, shared, _ := reason(pops); shared && len(lead) == 1 {
		if why := unconfinedOf(pops[0].Population, first); why != "" {
			s = append(s, Span{Text: "; " + why})
		}
	}
	return append(s, Span{Text: "."})
}

// ownersNotRefused names the owners a Deny leaves on platforms, which where
// names or counts: one platform's as its own, several platforms' as on them.
func ownersNotRefused(platforms []string, where string) string {
	owners := "owners on " + where
	if len(platforms) == 1 {
		owners = platforms[0] + " owners"
	}
	return owners + " this policy does not refuse"
}

// byDeny parts platforms none of which is known, by each one's own Deny:
// those anyone on which is not ruled out, and those of which a Deny leaves
// only the owners it names (ring.SparesOwners), which refuses anyone else on
// it in every statement of the policy.
func (r row) byDeny(platforms []string) (open, left []string) {
	pops := r.populations()
	for _, platform := range platforms {
		if slices.ContainsFunc(pops, func(p population) bool {
			return p.grant.platform == platform && (p.grant.issuer == aws.AWSPrincipalIssuer || !p.grant.facts.DeniedUnread)
		}) {
			open = append(open, platform)
			continue
		}
		left = append(left, platform)
	}
	return open, left
}

// unconfinedOf is why no owner confines a platform's population: a Deny of
// its policy not read whole where that alone left it not known
// (ring.Population.DeniedUnread), otherwise its basis's reason (unconfined).
func unconfinedOf(pop ring.Population, p *placed) string {
	if pop.DeniedUnread {
		return leftWords(p)
	}
	return unconfined(pop.Basis, pop.Bounded, p.issuer)
}

// unconfined is why no owner confines a platform's population, by the
// basis that placed it there; an AWS principal's tenant is an account or an
// organisation, and a token's an owner. A population read as a bound is
// there because the subject it admits, compared as written, names no owner
// the engine reads, not because no condition confines it: its condition
// admits only the text it spells, and the place is an upper bound.
func unconfined(basis ring.Basis, bounded bool, issuer trust.IssuerRef) string {
	if bounded {
		return "the subject it admits is compared as written, and this place is an upper bound"
	}
	switch basis {
	case ring.Unpinned:
		if issuer == aws.AWSPrincipalIssuer {
			return "no condition confines callers to one account or organisation"
		}
		return "no condition confines its tokens to one owner"
	case ring.OpenTenant:
		return "anyone can join the tenant its issuer names"
	case ring.TenancyNotRecorded:
		return "which claims name an owner is not recorded"
	case ring.UnreadConstraint:
		return "one of its conditions was not read"
	case ring.MembershipNotVerified:
		return "who can join its tenant is not established"
	}
	return ""
}

// platformList names platforms in a sentence: "A", "A or B", "A, B or C",
// four by name, and past four the first two and how many more.
func platformList(platforms []string) string {
	if len(platforms) > 4 {
		return platforms[0] + ", " + platforms[1] + " and " + strconv.Itoa(len(platforms)-2) + " other platforms"
	}
	if len(platforms) == 1 {
		return platforms[0]
	}
	return strings.Join(platforms[:len(platforms)-1], ", ") + " or " + platforms[len(platforms)-1]
}

// oneOrCount names one platform, or counts several as what they are.
func oneOrCount(platforms []string, what string) string {
	if len(platforms) == 1 {
		return platforms[0]
	}
	return strconv.Itoa(len(platforms)) + " " + what
}

// outsiderWords names the owners a named outsider is, which is the question
// the answer asks: is this one yours? Every owner a grant here admits is
// named, declared or not, since a pin naming a declared owner beside an
// outsider admits both; each is said to be let in for certain or not; and
// the sentence says which cannot be declared, a repository or an
// enterprise, which no answer to that question could move. An owner named
// one by one that a vendor publishes as its own AWS account is followed by
// the vendor, and named first beside one no vendor publishes. Where an
// owner recognised as the reader's, which no echo names, leaves a
// population not known because an AWS Organization's members were not
// read (membersUnreadIn), the sentence ends saying so, as the echo of an
// owner declared does, and so it does where that is why an owner that only a
// Deny spares is unproven (ring.Owner.Unproven); where a condition not read
// is why (ring.Population.OwnUnread), it says that one was not read; and
// where a SAML provider answered as not the reader's is here, it ends saying
// why its place is not known, as the line of SAML sign-ins said of it
// unanswered: who signs in through it is set in its metadata.
func outsiderWords(r row) []Span {
	s := outsiderOwnersWords(r)
	if n := membersUnreadIn(r); n > 0 {
		s[len(s)-1].Text = ", and the " + verbFor(n, "AWS Organization's", "AWS Organizations'") + " members were not read."
	}
	if slices.ContainsFunc(r.populations(), func(p population) bool {
		return p.OwnUnread && onlySpared(p.Population)
	}) {
		s[len(s)-1].Text = strings.TrimSuffix(s[len(s)-1].Text, ".") + "; " + unconfined(ring.UnreadConstraint, false, aws.AWSPrincipalIssuer) + "."
	}
	if providers := r.signInProviders(); len(providers) > 0 {
		s[len(s)-1].Text = strings.TrimSuffix(s[len(s)-1].Text, ".")
		if len(providers) == 1 {
			return append(s, Span{Text: "; who signs in through "}, Span{Text: providers[0], Mark: "code"}, Span{Text: " is set in its metadata."})
		}
		return append(s, Span{Text: "; who signs in through each SAML provider is set in its metadata."})
	}
	return s
}

// assumes is what a row's owners can do of the role, after "can": assume
// it; or, where every population of the row is one service's acting for
// the Organization the account read is in
// (ring.ServiceOrganisationWorkload), make that service assume it, since
// the Organization's accounts assume nothing themselves.
func (r row) assumes() string {
	if service, ok := r.organisationService(); ok {
		return "make " + service + " assume this role"
	}
	if len(r.organisationWorkloads()) > 0 {
		return "get into this role"
	}
	return "assume this role"
}

// signInProviders are the names of the SAML providers whose sign-ins the
// row holds for no certain reason, each once, in the row's order.
func (r row) signInProviders() []string {
	var names []string
	for _, p := range r.populations() {
		if p.Basis != ring.SAMLProvider || certain(p) {
			continue
		}
		for _, o := range p.Owners {
			if name := providerName(o.Value); !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
	}
	return names
}

// membersUnreadIn is how many AWS Organizations a row's populations not
// known are pinned to whose members were not read, as
// ring.Declaration.MembersUnread says of an account recognised beside one:
// a population its grant pins to an account as well holds that account's
// callers alone, and the Organization's members say nothing of them, where
// one only a Deny spares leaves the grant's own doubt as it is; and each its
// populations are pinned to an owner of which is unproven
// (ring.Owner.Unproven), an account or an Organization beside the other, but
// for those that a condition not read leaves so, whatever the members are.
func membersUnreadIn(r row) int {
	var organizations []string
	for _, p := range r.populations() {
		beside := onlySpared(p.Population)
		if beside && p.OwnUnread || !beside && (p.State != ring.StateUnknown || slices.ContainsFunc(p.Owners, func(o ring.Owner) bool { return o.Scope == ring.ScopeAccount && !p.DeniesNarrow })) {
			continue
		}
		all := slices.Concat(p.grant.mine.declared, p.grant.mine.recognised)
		for _, o := range p.Owners {
			if (beside && o.Scope == ring.ScopeOrganisation || slices.ContainsFunc(p.grant.mine.recognised, func(d ring.Declaration) bool { return d.MembersUnread(o, all) })) && !slices.Contains(organizations, o.Value) {
				organizations = append(organizations, o.Value)
			}
		}
	}
	return len(organizations)
}

// onlySpared reports whether an owner of a population is one only a Deny
// spares, not proven to get in (ring.Owner.Unproven).
func onlySpared(p ring.Population) bool {
	return slices.ContainsFunc(p.Owners, func(o ring.Owner) bool { return o.Unproven })
}

// outsiderOwnersWords is outsiderWords but for what it says of an
// Organization's members.
func outsiderOwnersWords(r row) []Span {
	owners := r.owners()
	sure, unsure := bySureness(owners)
	mark := populationMark(r)
	switch {
	case len(sure) > 0 && len(unsure) > 0 && len(owners) == 2:
		return spans(ownerSpan(sure[0], mark, true), Span{Text: listedAside(sure[0]) + " can " + r.assumes() + ", and "}, ownerSpan(unsure[0], "unknown", false), Span{Text: listedAside(unsure[0]) + " could"}, Span{Text: outsiderStatus(owners, false)}, Span{Text: "."})
	case len(sure) > 0 && len(unsure) > 0:
		return spans(ownersSpan(sure, mark), Span{Text: namedAside(sure) + " can " + r.assumes() + ", "}, Span{Text: strconv.Itoa(len(unsure)) + " more", Mark: "unknown"}, Span{Text: " could"}, Span{Text: outsiderStatus(owners, false)}, Span{Text: "."})
	case len(owners) > 2:
		return spans(ownersSpan(owners, mark), Span{Text: " " + verbOf(len(sure) > 0) + " " + r.assumes()}, Span{Text: outsiderStatus(owners, false)}, Span{Text: "."})
	}
	said := listedFirst(owners)
	s := []Span{ownerSpan(said[0], mark, true)}
	if len(said) == 2 {
		s = append(s, Span{Text: listedAside(said[0]) + " and "}, ownerSpan(said[1], mark, false))
	}
	return append(s, spans(Span{Text: listedAside(said[len(said)-1]) + " " + verbOf(len(sure) > 0) + " " + r.assumes()}, Span{Text: outsiderStatus(owners, true)}, Span{Text: "."})...)
}

// bySureness splits owners into those a grant lets in for certain, which
// can assume the role, and the rest, which could.
func bySureness(owners []named) (sure, unsure []named) {
	for _, o := range owners {
		if o.sure {
			sure = append(sure, o)
		} else {
			unsure = append(unsure, o)
		}
	}
	return sure, unsure
}

// outsiderStatus is what the question can do with a named outsider's
// owners: which are not declared as yours, which cannot be declared,
// and, beside a declared one, which of them is the outsider; and, first,
// which the reader answered are not theirs, whose question is answered,
// citing that answer. joined is a clause after the owners named one or two
// and joined by "and"; otherwise it follows a semicolon. An outsider whose
// every owner is declared is left by a grant that admits their names in
// any letter case while the census does not settle whether names that
// differ only so are one owner: another casing may be another owner, which
// no declaration names.
func outsiderStatus(owners []named, joined bool) string {
	var open, fixed, declared, answered, others []named
	for _, o := range owners {
		switch {
		case o.NotYours:
			answered = append(answered, o)
			continue
		case o.Declared:
			declared = append(declared, o)
		case o.Declaration() == "":
			fixed = append(fixed, o)
		default:
			open = append(open, o)
		}
		others = append(others, o)
	}
	n := len(owners)
	switch {
	case len(answered) == n && joined:
		return " and " + verbFor(n, "is", "are") + " not yours, as you answered"
	case len(answered) == n:
		return "; you answered that " + neitherOrNone(n) + " is yours"
	case len(answered) > 0:
		// the others are said of as a row of them alone would say it: one
		// by its name, as the joined form says it, and more together; but
		// owners declared beside an answer are a named outsider's by the
		// answer, not by how their names are matched
		said := "; you answered that " + verbFor(len(answered), answered[0].name+" is", strconv.Itoa(len(answered))+" are") + " not yours, and "
		switch {
		case len(declared) == len(others):
			return said + verbFor(len(others), others[0].name+" is", "the others are") + " declared as yours"
		case len(others) == 1:
			return said + others[0].name + strings.TrimPrefix(outsiderStatus(others, true), " and")
		}
		return said + "of the others, " + strings.TrimPrefix(outsiderStatus(others, false), "; ")
	}
	switch {
	case len(declared) == n:
		subject := " and " + verbFor(n, "is", "are")
		switch {
		case joined:
		case n == 2:
			subject = "; both are"
		default:
			subject = "; " + verbFor(n, "it is", "all are")
		}
		return subject + " declared as yours, but " + verbFor(n, "its name is", "their names are") + " admitted in any letter case, and whether names that differ only in letter case name one owner is not known"
	case len(fixed) == 0 && len(declared) == 0 && joined:
		return " and " + verbFor(n, "is", "are") + " not declared as yours"
	case len(fixed) == 0 && len(declared) == 0:
		return "; " + neitherOrNone(n) + " is declared as yours"
	case len(open) == 0 && len(declared) == 0 && joined:
		return " and cannot be declared"
	case len(open) == 0 && len(declared) == 0:
		return "; " + neitherOrNone(n) + " can be declared"
	case len(fixed) > 0 && n <= 2:
		return "; the " + fixed[0].Scope.String() + " cannot be declared"
	case len(fixed) > 0:
		return "; " + strconv.Itoa(len(fixed)) + " cannot be declared"
	case n <= 2:
		return "; " + open[0].name + " is not declared as yours"
	}
	return "; " + strconv.Itoa(len(open)) + " " + verbFor(len(open), "is", "are") + " not declared as yours"
}

// neitherOrNone is "none of them" said of two or of more.
func neitherOrNone(n int) string {
	if n == 2 {
		return "neither"
	}
	return "none"
}

// ownerSpan is an owner in a sentence, marked, and as its label when the
// sentence starts with it.
func ownerSpan(o named, mark string, first bool) Span {
	if first {
		return Span{Text: ownerLabel(o.Owner), Mark: mark}
	}
	return Span{Text: o.name, Mark: mark}
}

// ownersSpan is owners named one by one when there is one, and otherwise
// counted: as named outsiders when none is declared, and as owners when one
// is, which an outsider is not.
func ownersSpan(owners []named, mark string) Span {
	if len(owners) == 1 {
		return ownerSpan(owners[0], mark, true)
	}
	what := " named outsiders"
	if slices.ContainsFunc(owners, func(o named) bool { return o.Declared }) {
		what = " owners"
	}
	return Span{Text: strconv.Itoa(len(owners)) + what, Mark: mark}
}

const (
	// recognisedWords is why an owner nobody declared is the user's: it is
	// the account the scan read, with the user's own credentials.
	recognisedWords = "recognised: the account this scan read"
	// recognisedProviderWords is why a SAML provider nobody declared is
	// the user's: roles IAM Identity Center made in that account trust it.
	// It says that and no more, since the scan reads nothing of the
	// provider itself.
	recognisedProviderWords = "recognised: the provider this account's IAM Identity Center roles trust"
)

// recognisedBy is why an owner recognised is the user's, by its scope: a
// SAML provider is one the account's IAM Identity Center roles trust, and
// every other is the account the scan read, which is all a scan recognises
// beside it.
func recognisedBy(scope ring.Scope) string {
	if scope == ring.ScopeProvider {
		return recognisedProviderWords
	}
	return recognisedWords
}

// yoursWords names the owners declared as the user's, or recognised as
// theirs, that the grants here are pinned to, each let in for certain or
// not, and says of each which it is. An owner named one by one that a
// vendor publishes as its own AWS account is followed by what makes it the
// user's and then by the vendor. Of two owners, one a vendor publishes is
// named first, and said to be the user's on its own, as a declared owner
// beside a recognised one, or a repository beside an owner declared, is,
// so that what is said of one is said of it alone. More than two are
// counted by the owners declared or recognised behind them, a repository
// by its owner, declared, since no declaration names a repository.
func yoursWords(r row) []Span {
	owners := r.owners()
	sure, unsure := bySureness(owners)
	mark := populationMark(r)
	lead, verb := owners, verbOf(len(sure) > 0)
	if len(sure) > 0 && len(unsure) > 0 {
		lead = sure
	}
	lead = listedFirst(lead)
	// a repository and an owner, each said apart, are counted where more
	// that could follow them would take the sentence past its budget
	apart := len(lead) == 2 && lead[0].listed == nil && yoursBy(lead[0]) != yoursBy(lead[1]) &&
		slices.ContainsFunc(lead, func(o named) bool { return o.Scope == ring.ScopeRepository }) && len(unsure) > 0 && len(owners) > 2
	var s []Span
	switch {
	case len(lead) > 2 || apart:
		s = spans(Span{Text: countedYours(lead, ownersBehind(r, lead)), Mark: mark}, Span{Text: " " + verb + " " + r.assumes()})
	case len(lead) == 2 && (yoursBy(lead[0]) != yoursBy(lead[1]) || lead[0].listed != nil):
		s = []Span{ownerSpan(lead[0], mark, true), {Text: ", " + yoursBy(lead[0]) + listedWords(lead[0]) + ", and "}, ownerSpan(lead[1], mark, false), {Text: ", " + yoursBy(lead[1]) + listedWords(lead[1]) + ", " + verb + " " + r.assumes()}}
	default:
		s = []Span{ownerSpan(lead[0], mark, true)}
		if len(lead) == 2 {
			s = append(s, Span{Text: " and "}, ownerSpan(lead[1], mark, false))
		}
		s = append(s, Span{Text: ", " + pairYoursBy(r, lead) + listedWords(lead[0]) + ", " + verb + " " + r.assumes()})
	}
	switch {
	case len(sure) > 0 && len(unsure) > 0 && len(owners) == 2:
		s = append(s, Span{Text: ", and "}, ownerSpan(unsure[0], "unknown", false), Span{Text: listedAside(unsure[0]) + " could"})
	case len(sure) > 0 && len(unsure) > 0:
		s = append(s, Span{Text: ", "}, Span{Text: strconv.Itoa(len(unsure)) + " more", Mark: "unknown"}, Span{Text: " could"})
	}
	return append(s, Span{Text: "."})
}

// pairYoursBy is what makes the first of lead, one owner or two, the
// user's, as yoursBy says, and of two repositories, their owner, declared,
// where one declaration is behind both, and their owners where more are.
func pairYoursBy(r row, lead []named) string {
	by := yoursBy(lead[0])
	if len(lead) == 2 && by == repositoryYoursBy && yoursBy(lead[1]) == repositoryYoursBy && len(ownersBehind(r, lead)) != 1 {
		return "their owners declared"
	}
	return by
}

// countedYours is owners declared or recognised as the user's, or
// repositories of theirs, counted by the owners behind them: repositories
// alone as repositories of the owners declared, and repositories beside
// owners declared as owners or their repositories. Beside an owner
// recognised, the owners are counted alone, within the sentence's budget.
// Where two declarations behind them may name one owner, as a GitHub name
// declared beside an id, how many owners there are is not known, so they
// are counted up to the declarations and the account recognised behind
// them, the most there may be: the same count, recognised or declared,
// as the account is behind them either way.
func countedYours(lead []named, behind []ring.Declaration) string {
	repositories := 0
	for _, o := range lead {
		if o.Scope == ring.ScopeRepository {
			repositories++
		}
	}
	recognised := slices.ContainsFunc(lead, func(o named) bool { return o.recognised })
	n := len(behind)
	owners := strconv.Itoa(n) + verbFor(n, " owner", " owners")
	first := owners
	if mayBeOneOwner(behind) {
		owners, first = "up to "+owners, "Up to "+owners
	}
	switch {
	case repositories == len(lead):
		return strconv.Itoa(repositories) + " repositories of " + owners + " declared as yours"
	case recognised:
		return first + " declared or recognised as yours"
	case repositories > 0:
		return first + " declared as yours or " + verbFor(n, "its", "their") + " repositories"
	}
	return first + " declared as yours"
}

// mayBeOneOwner reports whether two of the declarations may name one owner,
// as ring.Declaration.MayBeOneOwnerWith says.
func mayBeOneOwner(behind []ring.Declaration) bool {
	for i, d := range behind {
		if slices.ContainsFunc(behind[i+1:], d.MayBeOneOwnerWith) {
			return true
		}
	}
	return false
}

// ownersBehind is the declarations of owners declared or recognised as the
// user's that lead's owners are the user's by: the declaration that names
// each, by the rule that placed it, so that repositories of one owner
// declared, or two pins of an owner declared by its name and id, count
// once.
func ownersBehind(r row, lead []named) []ring.Declaration {
	var behind []ring.Declaration
	for j := range lead {
		o := &lead[j]
		pops := r.populations()
		for k := range pops {
			p := &pops[k]
			if !slices.ContainsFunc(p.Owners, func(q ring.Owner) bool { return ownerName(q) == o.name }) {
				continue
			}
			mine := p.grant.mine.all()
			if i := slices.IndexFunc(mine, func(d ring.Declaration) bool { return d.Names(o.Owner, p.grant.facts) }); i >= 0 && !slices.Contains(behind, mine[i]) {
				behind = append(behind, mine[i])
			}
			break
		}
	}
	return behind
}

// The questions the findings ask of the Organization a bundle names: whether
// the account that manages it is the user's, which a reseller or a managed
// service provider may run, and whether every account in it is, which it
// is not when the Organization holds another company's.
const (
	managementQuestionWords   = "Is this account, which manages your AWS Organization, yours? A reseller or a managed service provider may run it."
	organizationQuestionWords = "Is every account in this AWS Organization yours?"
)

// wouldReadWords is what a role would read were an owner it is asked about
// declared: the headline its answer would open on.
func wouldReadWords(declaration string, headline []Span) []Span {
	return append(spans(Span{Text: "If "}, Span{Text: declaration, Mark: "code"}, Span{Text: " is yours, this role reads: "}), headline...)
}

// yoursBy is what makes an owner the user's, as a sentence says it beside
// the owner: declared, or recognised. A repository is the user's by its
// owner, declared, since no declaration names a repository.
func yoursBy(o named) string {
	switch {
	case o.recognised:
		return recognisedBy(o.Scope)
	case o.Scope == ring.ScopeRepository:
		return repositoryYoursBy
	}
	return "declared as yours"
}

// repositoryYoursBy is what makes a repository the user's: its owner,
// declared.
const repositoryYoursBy = "its owner declared"

// signInWords is the ring of the user's people and the line of SAML
// sign-ins: who a provider signs in is set in the provider, which no trust
// policy carries, and the face of "*" on sts:AssumeRoleWithSAML is every
// provider in the role's own account. A provider recognised is named by
// what the bundle shows of it, so the sentence points back at it rather
// than naming it twice.
func signInWords(r row) []Span {
	face, providers := r.saml()
	who := Span{Text: r.samlPopulation(), Mark: populationMark(r)}
	switch {
	case face:
		return spans(who, Span{Text: " can assume this role."})
	case len(providers) == 1 && providers[0].identityCenter:
		return spans(who, Span{Text: " can assume this role; who they are is set in that provider."})
	case len(providers) == 1:
		return spans(who, Span{Text: " can assume this role; who they are is set in "}, Span{Text: providers[0].name, Mark: "code"}, Span{Text: "."})
	}
	return spans(who, Span{Text: " can assume this role; each sets who they are."})
}

// serviceWords is the line of cloud services. Who can make a service act
// is not read, so the line says so, and never that no one can. One service
// the parser's table of intermediaries lists, whose row records no other
// use, is named with whom it acts for, and who they are is not read either.
// A service whose row records other uses, several services, or the face of
// "*", keep the words true of every service, which are true of those too:
// naming one use of several would drop who can make the service act, and
// who can make IAM Roles Anywhere act is whoever holds a certificate its
// trust anchor accepts. One held service the trust binds to the account by
// a condition of its own is named with whom it acts for, as a workload is.
// One held service resting on IAM's rule on passing, where nothing the
// policy writes that may reach it sets a condition (passedAlone), is named
// with whom it acts for, the rule it rests on, that the trust does not back
// it, and what is not read, in its row's words. One linked service whose
// role is the service-linked role AWS made for it (linked) is named with
// that, and whom it acts for. One handed its role is named with what AWS's
// pages say of who can make it act (handedWords). One that a role passed to it and a role AWS
// made for it both let in by the same trust (aws.PathFirst) is said to be
// one of the two, where the role's path was not read.
func serviceWords(r row) []Span {
	face, services := r.services()
	who := Span{Text: r.servicePopulation(), Mark: populationMark(r)}
	switch {
	case face:
		return spans(who, Span{Text: " can assume this role; which ones, and for whom, is not read."})
	case len(services) == 1:
		if listed := r.intermediaries(); len(listed) == 1 && !listed[0].HasOtherUses() {
			return spans(who, Span{Text: " can assume this role for " + listed[0].ActsFor + "; who they are is not read."})
		}
		if listed := r.workloads(); len(listed) == 1 && listed[0].Handed {
			return spans(who, Span{Text: handedWords(listed[0])})
		} else if len(listed) == 1 && listed[0].HasOtherUses() {
			return spans(who, Span{Text: " can assume this role for " + listed[0].ActsFor + ", among other uses; who can make it act is not read."})
		} else if len(listed) == 1 {
			w := listed[0]
			return spans(who, Span{Text: " can assume this role for " + w.ActsFor + "; which ones, and who can make them act, is not read."})
		}
		if listed := r.passedAlone(); len(listed) == 1 {
			return spans(who, Span{Text: passedWords(listed[0])})
		}
		if listed := r.linked(); len(listed) == 1 {
			return spans(who, Span{Text: " can assume this role, which AWS made for it, for " + listed[0].ActsFor + "; who can make it act is not read."})
		}
		if aws.PathFirst(services[0]) && r.populations()[0].grant.facts.Path == ring.PathNotRead {
			return spans(who, Span{Text: " can assume this role; for whom, and who can make it act, a policy alone does not say."})
		}
		return spans(who, Span{Text: " can assume this role; who can make it act is not read."})
	}
	return spans(who, Span{Text: " can assume this role; who can make them act is not read."})
}

// handedWords is what the line of w, a service handed its role, says after
// the service's name: that it acts for the account's own resources, and who
// can make it act as far as AWS's pages say, that somebody outside the
// account can or that no other account can. The second is said only of a
// service whose requests name the role's account. A statement may hold any
// other to the account's Organization (ring.Facts.ActsForTheOrganisation),
// which the answer then says can make it act.
func handedWords(w aws.Workload) string {
	const forItsOwn = " can assume this role, for this account's own resources. "
	switch {
	case w.OthersSetItGoing:
		return forItsOwn + "Who can make it act is not read, and it could be somebody outside this account."
	case w.NamesAccount:
		return forItsOwn + "AWS gives other accounts no way to make it act directly. Who in this account can is not read."
	}
	return " can assume this role for " + w.ActsFor + "; who can make it act, in this account or outside it, is not read."
}

// samlPopulation names the people a row's SAML providers sign in, for its
// sentence and for a headline that names the row: every provider in the
// role's account for the face of "*", one provider recognised by the
// relation the bundle shows, that the account's IAM Identity Center roles
// trust it, one other by the name its administrator gave it, or several by
// how many, declared as the user's in the ring of their people when each
// is, and no more when any is recognised.
func (r row) samlPopulation() string {
	face, providers := r.saml()
	switch {
	case face:
		return "People any SAML provider in this account signs in"
	case len(providers) == 1 && providers[0].identityCenter:
		return "People who sign in through the provider this account's IAM Identity Center roles trust"
	case len(providers) == 1:
		return "People " + providers[0].name + " signs in"
	case r.place == ring.People && !slices.ContainsFunc(providers, func(p samlProvider) bool { return p.identityCenter }):
		return "People " + strconv.Itoa(len(providers)) + " declared SAML providers sign in"
	}
	return "People " + strconv.Itoa(len(providers)) + " SAML providers sign in"
}

// servicePopulation names the services a row holds, for its sentence and
// for a headline that names the row: every AWS service for the face of
// "*", one by its name, or several by how many.
func (r row) servicePopulation() string {
	face, services := r.services()
	switch {
	case face:
		return "Any cloud service"
	case len(services) == 1:
		return services[0]
	}
	return strconv.Itoa(len(services)) + " cloud services"
}

// questionWords is the question the answer asks of an owner the engine
// cannot place as the user's, whether it is theirs: a SAML provider by
// the name its administrator gave it, as its line names it, and any other
// owner by the declaration answering it writes.
func questionWords(o named) []Span {
	name := o.name
	if o.Scope == ring.ScopeProvider {
		name = providerName(o.Value)
	}
	return spans(Span{Text: "Is "}, Span{Text: name, Mark: "code"}, Span{Text: " yours?"})
}

// citationsHeading is the words over the vendor's sentences a row's place
// rests on: the row, and that its place is the engine's reading of them.
func citationsHeading(r row) string {
	return label(r) + " rests on the engine's reading of what AWS writes:"
}

// readingOfAWS is what the face of "*" is placed at Anyone on, by the
// engine's reading, quoted as AWS wrote it, read 23 September 2026: the
// Principal element's wildcard, and the providers AWS builds in, one of
// which gives tokens to guests. No single AWS sentence says the face admits
// anyone; the row's sentence says the reading is the engine's, and these
// are what it reads.
func readingOfAWS() []Citation {
	const principal = "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html"
	return []Citation{
		{Quote: "You can use a wildcard (*) to specify all principals in the Principal element of a resource-based policy or in condition keys that support principals.", Source: principal},
		{Quote: "An OIDC federated principal can represent an OIDC IDP in your AWS account, or the 4 built in identity providers: Login with Amazon, Google, Facebook, and Amazon Cognito.", Source: principal},
	}
}

// readingOfIntermediaries is what the words of a line holding services AWS
// documents as assuming a role for identities outside IAM rest on: AWS's
// own sentences for each, quoted as written, in the order the services are
// given and each service's in the order its reading follows them, the
// sentences on its other uses last.
func readingOfIntermediaries(listed []aws.Intermediary) []Citation {
	var out []Citation
	for _, i := range listed {
		for _, c := range i.Citations() {
			out = append(out, Citation{Quote: c.Quote, Source: c.Source})
		}
	}
	return out
}

// passedWords is what follows the name of a held service resting on IAM's
// rule on passing alone, with no statement of the policy that may reach it
// setting a condition (passedAlone), in the words of its row: whom it acts
// for, among the other uses its row records; that only this account can
// pass the role to it, and that the trust sets no condition of its own to
// back that; and what is not read.
func passedWords(w aws.Workload) string {
	uses := ""
	if w.HasOtherUses() {
		uses = ", among other uses"
	}
	return " can assume this role for " + w.ActsFor + uses + ". AWS's rule lets only this account pass the role to " + w.Passing.To + ", and this trust sets no condition of its own to back it. " + w.Passing.Unread
}

// readingOfPassing is what the words of a line holding held services
// resting on IAM's rule on passing alone rest on: AWS's own sentences for
// each, quoted as written, in the order the services are given, each
// service's own first, then those on passing, then those on its other uses
// (aws.Workload.PassedCitations).
func readingOfPassing(listed []aws.Workload) []Citation {
	var out []Citation
	for _, w := range listed {
		for _, c := range w.PassedCitations() {
			out = append(out, Citation{Quote: c.Quote, Source: c.Source})
		}
	}
	return out
}

// readingOfWorkloads is what the words of a line holding services AWS
// documents as assuming a role for the account's own resources rest on:
// AWS's own sentences for each, quoted as written, in the order the
// services are given, the sentences on its other uses last.
func readingOfWorkloads(listed []aws.Workload) []Citation {
	var out []Citation
	for _, w := range listed {
		for _, c := range w.Citations() {
			out = append(out, Citation{Quote: c.Quote, Source: c.Source})
		}
	}
	return out
}

// ownerName names an owner in a sentence: the declaration a user would
// write for it, or what it is and its value when it cannot be declared.
func ownerName(o ring.Owner) string {
	if d := o.Declaration(); d != "" {
		return d
	}
	return o.Scope.String() + " " + o.Value
}

// ownerLabel names an owner on its own, as a sentence that starts with it
// does: an owner that cannot be declared starts with a capital, since its
// name is words, where a declaration is text the reader writes as it
// stands.
func ownerLabel(o ring.Owner) string {
	if o.Declaration() == "" {
		return capitalised(ownerName(o))
	}
	return ownerName(o)
}

// recyclableWords is the remark said of one recyclable owner, by what names
// it: a name may pass to another owner, and of an id nothing read says it
// stays with one, which holds both where a vendor sentence says the claim's
// values can be reused and where nothing read says either. The owner is
// named as its label names it, stripped of what a terminal acts on.
func recyclableWords(o ring.Owner) string {
	if o.Kind == ring.KindID {
		return withoutControls(ownerLabel(o)) + ": nothing read says its id stays with one owner."
	}
	return withoutControls(ownerLabel(o)) + ": its name may pass to another owner."
}

// providerName is a SAML provider's name, the part of its ARN after
// saml-provider/, which is what its administrator chose to call it.
func providerName(arn string) string {
	_, name, _ := strings.Cut(arn, ":saml-provider/")
	return name
}

// headline is the sentence the answer opens on. With a ring outside the
// user reached, it is the outermost one reached for certain, with
// whether one further out is not ruled out, or the outermost not ruled out
// where none is reached for certain; and every line beside the
// rings that holds a grant, never omitted, unless the role's one way in is
// one subject, which it quotes. With none, the lines alone. With
// neither, a ring inside whose place is not established, which must be
// named rather than let the sentence for an empty set of rings stand beside
// it. Only when nothing outside the user is reached, no line holds a
// grant and no Unknown remains is that sentence said.
func headline(rows, lines []row, grants []trust.Grant) []Span {
	saml, service := lineOf(lines, ring.SAML), lineOf(lines, ring.Service)
	var further *row
	for i, r := range rows[:ring.Yours] {
		if len(r.grants) == 0 {
			continue
		}
		if can(r) == "could" {
			if further == nil {
				further = &rows[i]
			}
			continue
		}
		if only := subjectHeadline(rows, lines, grants); only != nil {
			return only
		}
		s := append(headlineSubject(r), Span{Text: " can assume this role"})
		if further != nil {
			return append(s, othersToo(saml, service)...)
		}
		return append(s, clause(saml, service)...)
	}
	if further != nil {
		return notRuledOut(*further, saml, service)
	}
	if saml != nil || service != nil {
		return linesHeadline(saml, service)
	}
	for _, r := range rows[ring.Yours:] {
		if len(r.grants) == 0 || r.state == ring.StateExact || r.restsOnAName() {
			continue
		}
		if r.place == ring.People {
			return peopleHeadline(r)
		}
		return notRuledOut(r, nil, nil)
	}
	return spans(Span{Text: "Nothing outside your company", Mark: "exact"}, Span{Text: " can assume this role."})
}

// subjectHeadline is the headline of a role whose one way in is one
// subject: one web-identity grant, let in for certain and pinned to one
// owner, whose sub is one value or the subjects beginning with one prefix,
// a pattern whose one wildcard is a * at its end. "A named outsider" reads
// the same of it as of a trust in every repository the owner has, so it
// says how exact the subject is: "Only tokens whose subject is exactly
// repo:acme/api:ref:refs/heads/main can assume this role." It quotes the
// subject and reads nothing into it, since the owner is all the engine
// reads from sub; the ring's sentence still says whether the owner is
// declared. It quotes only a subject that prints as written. "Only" holds
// only while nothing else lets anyone in, in a ring or beside them; a Deny
// and a grant of nobody are in neither, and let no one in. The subject is
// read from grants, the grant of the placement's number. Nil for every
// other role, whose headline is the ring's.
func subjectHeadline(rows, lines []row, grants []trust.Grant) []Span {
	if len(lines) > 0 {
		return nil
	}
	reached := -1
	for i := range rows {
		if len(rows[i].grants) == 0 {
			continue
		}
		if reached >= 0 || len(rows[i].grants) != 1 {
			return nil
		}
		reached = i
	}
	if reached < 0 {
		return nil
	}
	g := rows[reached].grants[0]
	if !webIdentity(g.issuer) || len(g.placement.Populations) != 1 || g.number < 1 || g.number > len(grants) || grants[g.number-1].Issuer != g.issuer {
		return nil
	}
	pop := g.placement.Populations[0]
	if pop.State != ring.StateExact || pop.Basis != ring.Pinned || len(pop.Owners) != 1 {
		return nil
	}
	terms := grants[g.number-1].Admits.Terms()
	if pop.Term < 0 || pop.Term >= len(terms) {
		return nil
	}
	set, named := terms[pop.Term]["sub"]
	if !named {
		return nil
	}
	c, err := constraintOf(set)
	if err != nil {
		return nil
	}
	// A * or a ? in a value StringEquals compares is the character, and
	// the grant is placed as a bound; a pattern with any wildcard but one *
	// at its end is not one prefix.
	prefix, endsInStar := strings.CutSuffix(c.Value, "*")
	switch {
	case c.Kind == kindExact && !strings.ContainsAny(c.Value, "*?") && printsAsWritten(c.Value):
		return spans(Span{Text: "Only tokens whose subject is exactly "}, Span{Text: c.Value, Mark: "exact"}, Span{Text: " can assume this role."})
	case c.Kind == kindLike && endsInStar && !strings.ContainsAny(prefix, "*?") && printsAsWritten(prefix):
		return spans(Span{Text: "Only tokens whose subject begins "}, Span{Text: prefix, Mark: "exact"}, Span{Text: " can assume this role."})
	}
	return nil
}

// printsAsWritten is whether every character of a subject the headline
// would quote shows as itself: each is one a policy document may hold as
// written, U+0020 to U+00FF, but for DEL, the C1 controls, the no-break
// space U+00A0, which cannot be told from U+0020, and the soft hyphen
// U+00AD. A control is named on the line the answer is printed on, as
// <U+XXXX>, which would read as part of a subject quoted as written. A
// character past U+00FF is written in a policy as an escape; the direction
// marks and embeddings among them reorder what is shown, and which of the
// rest print is read from Unicode tables that move between the toolchains
// that build the command and the WebAssembly engine, so none is quoted.
// Within U+0000 to U+00FF this is unicode.IsPrint, read by hand. The ring's
// headline is said of any other subject, which the headline does not quote
// escaped either: the claim table gives it so.
func printsAsWritten(subject string) bool {
	for _, r := range subject {
		if r < ' ' || (0x7f <= r && r <= 0xa0) || r == 0xad || r > 0xff {
			return false
		}
	}
	return true
}

// headlineSubject names a reached ring's population in the headline, as
// its label does, which is on the same screen: the headline counts what
// the label counts. The platform ring that holds platforms a grant lets in
// for certain beside platforms it does not is counted as a range, from the
// certain ones, of which "can" is said, to the label's count, the excess
// marked unknown: "Anyone on 2-3 platforms".
func headlineSubject(r row) []Span {
	mark := populationMark(r)
	if r.place == ring.Platform {
		if sure, unsure := r.platforms(); len(sure) > 0 && len(unsure) > 0 {
			return []Span{
				{Text: "Anyone on " + strconv.Itoa(len(sure)), Mark: mark},
				{Text: "-" + strconv.Itoa(len(sure)+len(unsure)), Mark: "unknown"},
				{Text: " platforms", Mark: mark},
			}
		} else if len(sure) == 0 {
			switch open, left := r.byDeny(unsure); {
			case len(left) == 0:
			case len(open) == 0:
				return []Span{{Text: "The " + ownersNotRefused(left, oneOrCount(left, "platforms")), Mark: mark}}
			default:
				return []Span{{Text: platformsLabel(open) + ", or the " + ownersNotRefused(left, oneOrCount(left, "platforms")), Mark: mark}}
			}
		}
	}
	return []Span{{Text: label(r), Mark: mark}}
}

// noStatementWords is the headline of a document that holds no statement:
// a truncated paste, or one the parser reads as outside the IAM grammar.
// Who can assume the role it came from is what the reader asked, and this
// document does not say.
func noStatementWords() []Span {
	return spans(Span{Text: "The document holds no statement, so "}, Span{Text: "who can assume this role is not known", Mark: "unknown"}, Span{Text: "."})
}

// noStatementForTokenWords is the heading of a token's explanation against
// a document that holds no statement, which says what the headline of its
// answer says.
func noStatementForTokenWords() []Span {
	return spans(Span{Text: "The document holds no statement, so "}, Span{Text: "whether this token is admitted is not known", Mark: "unknown"}, Span{Text: "."})
}

// clause ends a headline whose ring is reached for certain with the lines
// beside the rings that hold a grant.
func clause(saml, service *row) []Span {
	if who, ok := besideRings(saml, service); ok {
		return spans(Span{Text: "; so can "}, who, Span{Text: "."})
	}
	return spans(Span{Text: "."})
}

// othersToo ends a headline whose ring is reached for certain where one
// further out is not ruled out, with the lines beside the rings that hold a
// grant. Those lines leave room only for the short form.
func othersToo(saml, service *row) []Span {
	if who, ok := besideRings(saml, service); ok {
		return spans(Span{Text: "; "}, who, Span{Text: " can; "}, Span{Text: "others could", Mark: "unknown"}, Span{Text: "."})
	}
	return spans(Span{Text: "; "}, Span{Text: "others are not ruled out", Mark: "unknown"}, Span{Text: "."})
}

// besideRings names the lines beside the rings that hold a grant, as a
// headline whose ring is reached ends with them, and reports whether any
// does.
func besideRings(saml, service *row) (Span, bool) {
	switch {
	case saml != nil && service != nil:
		return Span{Text: "SAML and cloud services", Mark: "unknown"}, true
	case saml != nil:
		return Span{Text: "SAML sign-ins", Mark: "unknown"}, true
	case service != nil && service.oneService():
		return Span{Text: "a cloud service", Mark: "unknown"}, true
	case service != nil:
		return Span{Text: "cloud services", Mark: "unknown"}, true
	}
	return Span{}, false
}

// notRuledOut is the headline where no ring outside the reader is reached
// for certain: the outermost ring the engine could not rule out, said as not ruled out,
// which is what the engine knows of it, where "could assume this role"
// would say of its population what nothing read establishes. The opening
// carries the unknown mark, so the state shows before the ring is named.
// The ring's name follows a colon as a phrase, not a sentence, so its first
// letter is lowered: every ring's label starts with a word ("Anyone", "A
// named outsider", "Your"), and a platform's name, after "Anyone on ",
// stays as written. The lines beside the rings that hold a grant follow,
// named and marked as clause names them, as what can assume the role:
// "Not ruled out: anyone; SAML and cloud services can assume it." A ring
// of anyone whose every population is there because whoever can act as one
// principal it trusts was not followed names it: "Not ruled out: anyone,
// through role ci."
func notRuledOut(r row, saml, service *row) []Span {
	who := headlineSubject(r)
	who[0].Text = lowered(who[0].Text)
	out := append(spans(Span{Text: "Not ruled out", Mark: "unknown"}, Span{Text: ": "}), who...)
	if through := r.through(); r.place == ring.Anyone && through != "" {
		out = append(out, Span{Text: ", through " + through})
	}
	if lines, ok := besideRings(saml, service); ok {
		return append(out, spans(Span{Text: "; "}, lines, Span{Text: " can assume it."})...)
	}
	return append(out, spans(Span{Text: "."})...)
}

// linesHeadline is the headline when no ring is reached and a line beside
// the rings holds a grant.
func linesHeadline(saml, service *row) []Span {
	var who string
	switch {
	case saml != nil && service != nil && service.oneService():
		who = "SAML sign-ins and a cloud service"
	case saml != nil && service != nil:
		who = "SAML sign-ins and cloud services"
	case saml != nil:
		who = saml.samlPopulation()
	default:
		who = service.servicePopulation()
	}
	return spans(Span{Text: who, Mark: "unknown"}, Span{Text: " can assume this role."})
}

// peopleHeadline is the headline when the user's own people are the
// only place reached: who they are is set in the provider, which is the
// Unknown the sentence for an empty set of rings would hide.
func peopleHeadline(r row) []Span {
	_, providers := r.saml()
	who := Span{Text: "Your people", Mark: populationMark(r)}
	if len(providers) == 1 {
		return spans(who, Span{Text: " can assume this role; who they are is set in "}, Span{Text: providers[0].name, Mark: "code"}, Span{Text: "."})
	}
	return spans(who, Span{Text: " can assume this role; " + strconv.Itoa(len(providers)) + " SAML providers set who they are."})
}

// refusedWords says why the Denies of a policy, numbers, are in no ring, a
// refusal placing no one, and what the rings did with them, in words true of
// each of them: one not read, one that refuses a population whole, which the
// rings leave out (refusing), and one that refuses a part of one, which they
// keep. So the rings may be wider than what the Denies leave, never
// narrower.
//
// Whether a grant lost a population is not said: of a face of "*" for AWS
// services and SAML sign-ins, a kept answer holds the sign-ins alone, as it
// would of a face for sign-ins alone, so the words must not tell the two
// apart.
//
// held are the Denies read as sparing AWS principals by their tenancy alone
// whose every value settles an account or an organisation (holding), which
// the rings hold the AWS principals of each Allow to: to the account of a
// role one spares, and not to the role.
func refusedWords(numbers, held []int) []Span {
	n := len(numbers)
	said := capitalised(grantsNamed(numbers)) + verbFor(n, " refuses, so it is", " refuse, so they are") + " in no ring; the rings may be wider than what " + verbFor(n, "it leaves", "they leave") + ", never narrower"
	if len(held) > 0 {
		said += ", and hold AWS principals to the accounts and organisations " + grantsNamed(held) + verbFor(len(held), " spares", " spare")
	}
	return spans(Span{Text: said + "."})
}

// refusedWholeWords says why a grant a Deny of its policy refuses whole, or,
// where together is set, for one of them, several do and none by itself, is
// in no ring: it admits someone, and nobody gets in through it.
func refusedWholeWords(numbers []int, together bool) []Span {
	n, by := len(numbers), "a Deny"
	if together {
		by = "Denies"
	}
	return spans(Span{Text: capitalised(grantsNamed(numbers)) + " " + verbFor(n, "is", "are each") + " refused whole by " + by + " of this policy, so " + verbFor(n, "it is", "they are") + " in no ring."})
}

// nobodyWords says why a grant that admits no token is in no ring.
func nobodyWords(numbers []int) []Span {
	n := len(numbers)
	return spans(Span{Text: capitalised(grantsNamed(numbers)) + " " + verbFor(n, "admits", "admit") + " nobody, so " + verbFor(n, "it is", "they are") + " in no ring."})
}

// capitalised is s with its first letter upper-cased. Every sentence the
// engine capitalises starts with one of its own words, and those are ASCII,
// so ASCII is the only case it folds.
func capitalised(s string) string {
	if s != "" && 'a' <= s[0] && s[0] <= 'z' {
		return string(s[0]-'a'+'A') + s[1:]
	}
	return s
}

// lowered is s with its first letter lower-cased, as capitalised's twin.
// Every phrase the engine lowers starts with one of its own words, a ring's
// label, and those are ASCII, so ASCII is the only case it folds.
func lowered(s string) string {
	if s != "" && 'A' <= s[0] && s[0] <= 'Z' {
		return string(s[0]-'A'+'a') + s[1:]
	}
	return s
}

// The bounds, by id: what can narrow the rings and was not read. Who gets
// the tokens of an issuer that mints them to people with no account is set
// by each audience its tokens carry, as an identity pool, named in aud, is
// for Amazon Cognito's: the settings are the audience's, never the issuer's.
const (
	rcpBound           = "resource-control-policies"
	scpBound           = "service-control-policies"
	callersBound       = "caller-permissions"
	providersBound     = "identity-providers"
	poolProvidersBound = "pool-identity-providers"
	settingsBound      = "audience-settings"
)

// boundWords is one bound's sentence; platform names the issuer whose
// audiences' settings it is, for that bound.
func boundWords(id, platform string) string {
	switch id {
	case rcpBound:
		return "The organisation's resource control policies can narrow who assumes this role, and were not read."
	case scpBound:
		return "For AWS principals, the calling accounts' service control policies can narrow who assumes this role, and were not read."
	case callersBound:
		// Within one account, "Resource-based policies that grant
		// permissions to an IAM role ARN are limited by an implicit deny in
		// a permissions boundary or session policy"
		// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html),
		// and naming an account "delegates authority to the account"
		// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html),
		// whose identity-based policies then allow the caller or do not.
		return "For AWS principals, each caller's own policies can narrow who assumes this role, and were not read: a Deny in them refuses it in any account, a permissions boundary or session policy that does not allow it refuses a role named as a principal by its ARN, and a caller in another account, or one a grant admits by naming its account, must also be allowed by its own identity-based policies."
	case providersBound, poolProvidersBound:
		return "Whether " + boundName(id, platform) + " exist, and which audiences they accept, can narrow who assumes this role, and was not read."
	}
	return "The settings of " + audiencesOf(platform) + ", such as whether it admits guests, can narrow who assumes this role, and were not read."
}

// boundName is how the line of bounds names one.
func boundName(id, platform string) string {
	switch id {
	case rcpBound:
		return "the organisation's resource control policies"
	case scpBound:
		return "the calling accounts' service control policies"
	case callersBound:
		return "each caller's own policies"
	case providersBound:
		return "this account's identity providers"
	case poolProvidersBound:
		// No account is named: a pool id, as AWS's example
		// "us-west-2:abcdefg-1234-5678-910a-0e8443553f95", is a region and
		// an id, and the engine reads no pool, as readByAPool says.
		return "the identity providers of each identity pool's account"
	}
	return "the settings of " + audiencesOf(platform)
}

// audiencesOf names the audiences a role accepts from an issuer.
func audiencesOf(platform string) string {
	return "each audience this role accepts from " + platform
}

// boundsWords names every bound on one line, which a view printing the
// rings prints beside them.
func boundsWords(names []string) string {
	if len(names) == 1 {
		return "This can narrow the rings and was not read: " + names[0] + "."
	}
	return "Each of these can narrow the rings and was not read: " + prose(names) + "."
}

// overrunWords is why a whole declaration was refused, counted in what the
// bound counts: lines, blank ones included, which is not a count of owners,
// since a blank line declares none.
func overrunWords(o ring.Overrun) string {
	switch o.Bound {
	case ring.DeclarationLines:
		return "the owners declared come to " + strconv.Itoa(o.Size) + " lines; the engine reads up to " + strconv.Itoa(ring.MaxDeclarationLines)
	case ring.LineBytes:
		return "line " + strconv.Itoa(o.Line) + " of the owners declared is " + strconv.Itoa(o.Size) + " bytes; the engine reads up to " + strconv.Itoa(ring.MaxDeclarationLineBytes) + " bytes a line"
	}
	return "the owners declared come to " + strconv.Itoa(o.Size) + " bytes; the engine reads up to " + strconv.Itoa(ring.MaxDeclarationBytes)
}

// isOverrunWords reports whether an answer's error is one of the sentences
// overrunWords composes, whatever its counts: the refusal of a whole
// declaration, given after the document was read and before any grant was
// kept. It reads overrunWords' own output, so the two cannot drift apart.
func isOverrunWords(text string) bool {
	for _, b := range []ring.Bound{ring.DeclarationBytes, ring.DeclarationLines, ring.LineBytes} {
		if countless(text) == countless(overrunWords(ring.Overrun{Bound: b})) {
			return true
		}
	}
	return false
}

// countless is text with each run of digits written as one 0, so that two
// sentences that differ only in what they count read alike.
func countless(text string) string {
	var b strings.Builder
	inRun := false
	for _, r := range text {
		digit := '0' <= r && r <= '9'
		switch {
		case !digit:
			b.WriteRune(r)
		case !inRun:
			b.WriteByte('0')
		}
		inRun = digit
	}
	return b.String()
}

// declinedWords is why a role's answer is not re-marked with the owners
// declared now, and what stands meanwhile. None promises that the next
// upload places the owners: Remark cannot tell an answer this build wrote
// from a forged one, nor which document either stood for, and that document
// may be one this build refuses. So each says no more than that the role is
// read again with them, or, where they are past their bounds, that it keeps
// the answer it has.
func declinedWords(why cause) []Span {
	const readAgain = "this role is read again with the owners declared now at the next upload."
	switch why {
	case anotherEngine:
		return spans(Span{Text: "This role was answered by another build of the engine, whose facts and words can differ from this one's, so " + readAgain})
	case ownersRefusedAtUpload:
		return spans(Span{Text: "The owners declared when this role was read were refused whole, so it kept no grant to place again; " + readAgain})
	case ownersRefusedNow:
		return spans(Span{Text: "The owners declared now are past what the engine reads, so this role keeps the answer it has."})
	}
	return spans(Span{Text: "This does not read as an answer this build of the engine writes, so " + readAgain})
}

// unmatchedWords is what declaring an owner did that no grant which admits
// is pinned to. When one is pinned to the same name in another letter case,
// it is which one that is and the census's case rule: that names compare
// exactly, or that whether the two are one owner is not known, while no
// vendor sentence settles the rule. When the declaration leaves an outsider
// not known, it is that the declaration was taken and what it could not be
// compared with: a repository's owner, whose name it writes in another
// letter case or, declaring an owner by its id alone, not at all; an
// owner pinned by the name or the id the declaration does not write, with
// the declaration that would settle it; a constraint nobody read; or an
// AWS account or Organization pinned beside it, the Organization's members
// not read.
// Otherwise declaring it moved nothing.
func unmatchedWords(declared ring.Declaration, spelledLike *ring.Owner, by raised) string {
	switch {
	case spelledLike != nil:
	case by.repositories != nil:
		repositories := make([]string, len(by.repositories))
		for i, r := range by.repositories {
			repositories[i] = grantsNamed(r.numbers) + verbFor(len(r.numbers), " is", " are") + " pinned to the repository " + r.what
		}
		return "taken, though no grant that admits is pinned to it: " + prose(repositories) + ", and whether this owner holds " + verbFor(len(repositories), "it", "them") + ", its name written in another letter case or not at all, is not known"
	case by.names != nil:
		return besideUnread(taken(by.names, "the owner named ", "by its id alone", "its name beside its id, as github:<name>@"+declared.ID, by.claims), by.claims)
	case by.ids != nil:
		return besideUnread(taken(by.ids, "the owner whose id is ", "by its name alone", "its id beside its name, as github:"+declared.Name+"@<id>", by.claims), by.claims)
	case by.claims != nil:
		return "taken, though no grant that admits is pinned to it: " + unreadWords(by.claims)
	case by.members != nil:
		pinned, grants := make([]string, len(by.members)), 0
		for i, r := range by.members {
			pinned[i] = grantsNamed(r.numbers) + verbFor(len(r.numbers), " is", " are") + " pinned to " + r.what
			grants += len(r.numbers)
		}
		return "taken, though no grant that admits is pinned to it: " + prose(pinned) + ", and the " + verbFor(by.organizations, "AWS Organization's", "AWS Organizations'") +
			" members were not read, so this owner could not be compared with " + verbFor(len(pinned), "it", "them") + ", and declaring it leaves the named " + verbFor(grants, "outsider", "outsiders") + " there not known"
	default:
		return "no grant that admits is pinned to it, so declaring it moves nothing"
	}
	if facts, _ := registry.Facts(spelledLike.Issuer); facts.Tenancy == nil || !facts.Tenancy.NamesCaseKnown {
		return "no grant that admits is pinned to it; one is pinned to " + spelledLike.Declaration() + ", and whether names that differ only in letter case name one owner is not known"
	}
	return "no grant that admits is pinned to it; names compare exactly, and one is pinned to " + spelledLike.Declaration()
}

// unmatchedNoWords is the echo of a No that no grant which admits is
// pinned to: it moves nothing, and an owner pinned whose declaration it may
// be in another letter case is named, as an owner declared is
// (unmatchedWords).
func unmatchedNoWords(no ring.Declaration, spelledLike *ring.Owner) string {
	if spelledLike != nil {
		return unmatchedWords(no.Yes(), spelledLike, raised{})
	}
	return "no grant that admits is pinned to it, so answering that it is not yours moves nothing"
}

// unreadWords is what the claims left unread that may name an owner
// declared are, and what that leaves: that this owner could not be
// compared with them, and the named outsiders there not known.
func unreadWords(claims []raisedOn) string {
	asked, grants := make([]string, len(claims)), 0
	for i, r := range claims {
		asked[i] = "what " + grantsNamed(r.numbers) + " may ask of " + r.what
		grants += len(r.numbers)
	}
	return prose(asked) + verbFor(len(asked), " was", " were") + " not read, so this owner could not be compared with " + verbFor(len(asked), "it", "them") +
		", and declaring it leaves the named " + verbFor(grants, "outsider", "outsiders") + " there not known"
}

// besideUnread is the echo of an owner declared in one form alone, s, and,
// where claims left unread may name it too, what unreadWords says of them,
// after it: neither doubt is left out for the other.
func besideUnread(s string, claims []raisedOn) string {
	if claims == nil {
		return s
	}
	return s + "; " + unreadWords(claims)
}

// taken is what declaring an owner did that no grant which admits is
// pinned to, where it may be an owner pinned in the one form it does not
// declare: which owners those are, by what the grants pin, that whether
// it is one of them is not known, and what would settle it, said only
// where it would: declaring that form beside it leaves each grant's place
// known whichever owner it names, as settledBy says. Where something else
// would leave a place not known all the same, nothing is said to settle it.
// Where claims left unread on other grants are said after it, it names the
// grants it would settle, which those claims leave as they are.
func taken(on []raisedOn, owner, declaredBy, settle string, claims []raisedOn) string {
	pinned := make([]string, len(on))
	settles := true
	var numbers []int
	for i, r := range on {
		pinned[i] = grantsNamed(r.numbers) + verbFor(len(r.numbers), " is", " are") + " pinned to " + owner + r.what
		settles = settles && !r.unsettled
		numbers = append(numbers, r.numbers...)
	}
	s := "taken, though no grant that admits is pinned to it: " + prose(pinned) + ", and whether this owner, declared " + declaredBy + ", is " + verbFor(len(on), "that one", "one of them") + " is not known"
	if !settles {
		return s
	}
	what := "it"
	if claims != nil {
		slices.Sort(numbers)
		what = grantsNamed(slices.Compact(numbers))
	}
	return s + "; declaring " + settle + ", would settle " + what
}

// declareAs is how an owner is declared, for a line that declared none.
const declareAs = "declare an owner as github:acme, aws:111122223333, saml:<provider ARN>, issuer:<issuer URL>, or terraform:acme for an organization at app.terraform.io"

// ownerForms is how an owner is declared in each namespace that declares
// owners by name, for a line in it that names none: that namespace's
// forms alone.
var ownerForms = map[ring.Namespace]string{
	ring.NamespaceGitHub:    "declare it as github:acme, github:acme@123456 or github:@123456",
	ring.NamespaceTerraform: "declare an organization at app.terraform.io by its name, as terraform:acme",
}

// blankWords is why an owner given alone and blank declares nothing.
const blankWords = "blank: " + declareAs

// refusalWords is why a declared line declares nothing.
func refusalWords(r ring.Refusal) string {
	switch r.Reason {
	case ring.NotUTF8:
		return "not UTF-8"
	case ring.NoNamespace:
		return "no namespace: " + declareAs
	case ring.UnknownNamespace:
		return "not a namespace owners are declared in: github, terraform, aws, saml or issuer"
	case ring.ClaimsNotRead:
		return "owners on GitLab and Buildkite cannot be declared: their claims are not read"
	case ring.NoOwner:
		return "no owner: " + ownerForms[r.Namespace]
	case ring.ARepository:
		return "a repository cannot be declared; declaring its owner, as github:acme, moves the grants pinned to that owner or to its repositories by name, and none pinned to a repository by its id"
	case ring.NotAGitHubOwner:
		return "not a GitHub owner: a name holding only " + nameCharactersWords(ring.NamespaceGitHub) + ", a name@id or @id, where the id is a number"
	case ring.NotAnAWSID:
		return "neither a 12-digit account id nor an organisation id, o- followed by 10 to 32 lower-case letters or digits"
	case ring.NotASAMLProvider:
		return "not the ARN of a SAML provider, arn:aws:iam::<account>:saml-provider/<name>"
	case ring.NotAnIssuerURL:
		return "not an https issuer URL a trust policy's provider can name, such as https://oidc.eks.us-east-1.amazonaws.com/id/<cluster>"
	case ring.NotATerraformOrganization:
		return "not the name of an organization at app.terraform.io: declare the name alone, as terraform:acme, holding only " + nameCharactersWords(ring.NamespaceTerraform)
	case ring.AnsweredBoth:
		if m := r.Held; m.IsHeldMember() {
			return "one line declares the Organization " + m.Organisation + " as yours, with every account in it, and another says the account " + m.Value + " is not yours, though AWS read that account in that Organization; answers that disagree are no answer, so no line of either is read"
		}
		return "another line may be about the same owner and answers the other way, one declaring it as yours and one saying it is not; answers that disagree are no answer, so no line of either is read"
	case ring.RecognisedAsYours:
		if r.Namespace == ring.NamespaceSAML {
			return "the scan recognises this provider as yours, since the IAM Identity Center roles of the account it read trust it, and that account is yours; not: answers for an owner the scan does not recognise, so this line is not read"
		}
		return "this is the account the scan read, which it read with your own credentials, so it is yours; not: answers for another account, so this line is not read"
	}
	return "not read, for a reason this version does not know: " + r.Reason.String()
}

// nameCharactersWords names the characters an owner's name declared in n
// holds, as the census gives them: a range as its ends, A-Z, and a single
// character as itself.
func nameCharactersWords(n ring.Namespace) string {
	var words []string
	for _, cr := range n.NameCharacters() {
		if cr.First == cr.Last {
			words = append(words, string(cr.First))
		} else {
			words = append(words, string(cr.First)+"-"+string(cr.Last))
		}
	}
	return prose(words)
}

// ---- what --explain prints ----

// ExplainPlan is what the command's --explain prints before it answers,
// one line each: every file, input and variable it reads, the owners given
// as --owner as they were given and each file of owners given as --owners,
// and that it makes no network request and no API call, since the answer
// is computed where it runs. path is "-" for standard input; a file's name
// is written as the words write one, with what it hides named where it
// stands (withoutControls).
func ExplainPlan(path, token string, owners, ownersFiles []string) []string {
	plan := []string{"cloudarq admits, before it answers:"}
	read := "  reads " + withoutControls(path)
	if path == "-" {
		read = "  reads the document from standard input"
	}
	var files []string
	for _, f := range ownersFiles {
		files = append(files, withoutControls(f))
	}
	switch {
	case len(files) > 0:
		plan = append(plan, read+" and the owners declared as yours in "+prose(files)+", and no other file")
	case path == "-":
		plan = append(plan, read+", and no file")
	default:
		plan = append(plan, read+", and no other file")
	}
	if token != "" {
		plan = append(plan, "  reads the token from the command line, and no file")
	}
	for _, owner := range owners {
		plan = append(plan, "  reads the owner "+strconv.QuoteToASCII(owner)+" from --owner, as yours")
	}
	return append(plan,
		"  consults NO_COLOR, and no other environment variable",
		"  makes no network request and no API call: the answer is computed here",
		"  writes the answer to standard output and nothing to any file",
	)
}

// ExplainCitations is what --explain prints once the command has answered,
// one line each: for every row whose place rests on the engine's reading of
// what a vendor writes, the heading the answer carries over the quotes, then
// each quote as written and the page it is on. An answer that rests on no
// reading has nothing to cite.
func (a Answer) ExplainCitations() []string {
	var lines []string
	for _, r := range append(append([]Row{}, a.Rings...), a.Beside...) {
		if len(r.Citations) == 0 {
			continue
		}
		if lines == nil {
			lines = []string{"cloudarq admits, after it answers:"}
		}
		lines = append(lines, "  "+r.CitationsHeading)
		for _, c := range r.Citations {
			lines = append(lines, "    \""+c.Quote+"\"", "      "+c.Source)
		}
	}
	return lines
}

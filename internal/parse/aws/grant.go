package aws

import (
	"slices"
	"strconv"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// ClaimVocabulary reads a condition key of an issuer's provider as the name
// the admitted set constrains it under. AWS matches condition keys without
// regard to case, and fills each from a claim of the issuer's token that is
// not always the claim of the key's own name: on AWS's Default tab oaud is
// filled from aud, and aud from azp, or from aud when the token sets no azp.
// The parser hands over the key's name after the provider and the colon,
// lower-cased, and the vocabulary answers with the name and how it knows
// it. A key it cannot read is left Unknown, for the reason it gives, rather
// than guessed at: a guessed key could be one AWS never fills, and a
// constraint on it would reject every token.
//
// The issuer registry fills this seam: which keys AWS documents for an
// issuer, which claim AWS fills each from, which of them AWS documents as
// multivalued and which claims the issuer's tokens may carry with several
// values are the census's, and a reader that tests a token against the set
// fills each name the way the census says. LowercaseVocabulary reads the
// keys of issuers the caller names as the claims of the same names; no
// issuer is named in this package.
type ClaimVocabulary func(issuer trust.IssuerRef, spelling string) (trust.ClaimKey, KeyReading)

// KeyReading is how a vocabulary reads a condition key. The zero value
// reads nothing.
type KeyReading int

const (
	// IssuerNotKnown: the vocabulary does not know the issuer's keys.
	IssuerNotKnown KeyReading = iota
	// KeyNotDocumented: AWS documents no such condition key for the
	// issuer's tokens, so whether a request carries it is not known. AWS
	// puts in the request context only the claims it maps to keys, and a
	// key not in the context is a mismatch; which of the two happens to a
	// key it does not document is not documented either.
	KeyNotDocumented
	// ClaimRead: the key is read under the name the vocabulary answers with.
	ClaimRead
	// MultivaluedRead: ClaimRead, and AWS documents the key as multivalued:
	// "The key is multivalued, meaning that you test it in a policy using
	// condition set operators." A request may carry several values for it,
	// and what an operator without a set prefix does on such a key AWS does
	// not document. The one condition this parser reads on such a key is
	// ForAnyValue with StringEquals or StringLike, so a set it reads there
	// is the values one of the request's values must take.
	MultivaluedRead
	// MultiValuedClaimRead: ClaimRead, and the issuer's tokens may carry
	// several values in the claim AWS reads the key from, as a Kubernetes
	// service account token may carry several audiences. AWS says nothing of
	// how many values the key then holds, nor what an operator without a set
	// prefix compares on such a claim.
	MultiValuedClaimRead
)

// LowercaseVocabulary knows the given issuers and reads every key of theirs
// as the claim of the same name, in lower case. It knows nothing about any
// other issuer.
func LowercaseVocabulary(issuers ...trust.IssuerRef) ClaimVocabulary {
	known := make(map[trust.IssuerRef]bool, len(issuers))
	for _, issuer := range issuers {
		known[issuer] = true
	}
	return func(issuer trust.IssuerRef, spelling string) (trust.ClaimKey, KeyReading) {
		if !known[issuer] {
			return "", IssuerNotKnown
		}
		return trust.ClaimKey(fold(spelling)), ClaimRead
	}
}

// DocumentedKeys reads the condition keys AWS documents for each issuer's
// tokens, each under its own name in lower case, which is how AWS compares
// keys. documents reports whether AWS lists key for the issuer's tokens,
// and whether the list is known at all: a key the list leaves out is not
// documented, and an issuer whose list is not known has no key the parser
// can read. multivalued reports whether AWS documents a key as multivalued
// for the issuer's tokens, and multiValuedClaim whether a sentence says the
// issuer's tokens may carry several values in the claim AWS reads the key
// from. Only such keys are read as MultivaluedRead and MultiValuedClaimRead;
// any other documented key is compared as one value, although no sentence
// says it holds one either. Which claim of the token AWS fills a key from is
// not the parser's to know, and the name says only which key the set
// constrains.
func DocumentedKeys(documents func(issuer trust.IssuerRef, key string) (documented, known bool), multivalued, multiValuedClaim func(issuer trust.IssuerRef, key string) bool) ClaimVocabulary {
	return func(issuer trust.IssuerRef, spelling string) (trust.ClaimKey, KeyReading) {
		switch documented, known := documents(issuer, spelling); {
		case !known:
			return "", IssuerNotKnown
		case !documented:
			return "", KeyNotDocumented
		case multivalued(issuer, spelling):
			return trust.ClaimKey(fold(spelling)), MultivaluedRead
		case multiValuedClaim(issuer, spelling):
			return trust.ClaimKey(fold(spelling)), MultiValuedClaimRead
		}
		return trust.ClaimKey(fold(spelling)), ClaimRead
	}
}

// Grants projects the document onto the trust model: one Grant per
// (statement, principal face), for the given target. Every statement
// projects at least one grant, whatever the parser made of it, and the loop
// has no early exit: the statement-order property is what that guarantees.
// The grants are returned in canonical order.
func (d Document) Grants(target trust.TargetRef, vocabulary ClaimVocabulary) []trust.Grant {
	grants, _ := d.GrantsWritten(target, vocabulary)
	return grants
}

// Written is a principal as a statement writes it: the member of Principal
// it sits under, "" for a Principal that is "*" itself, and its text. Both
// are empty for a grant no principal string projected: a statement with no
// Principal, with NotPrincipal, with a principal of a kind the parser does
// not know, or with one that is not a string; and for a CanonicalUser,
// which the parser does not model.
//
// Start and End are where the principal's string is written in the
// document the parser was given, [Start, End): its literal from the opening
// quote to just past the closing one, escapes as written, read from the
// decoder's own offsets and never searched for, so that the bytes there are
// the literal and decode to Text. Both are 0 for a grant no principal
// string projected; a string always has bytes before it, the document's
// opening brace at least, so a principal's Start is never 0.
type Written struct {
	Member, Text string
	Start, End   int
}

// GrantsWritten is Grants, and beside each grant, at the same index, the
// principal it was projected from as its statement writes it. It reads
// nothing Grants does not, and decides nothing about what a principal
// means: it keeps the text each grant came from through the same sort, so
// a reader can quote the principal back where the grant is shown. Two
// grants that mean the same keep their document order, the sort being
// stable, so each keeps its own principal.
func (d Document) GrantsWritten(target trust.TargetRef, vocabulary ClaimVocabulary) ([]trust.Grant, []Written) {
	r := d.Read(target, vocabulary)
	return r.Grants, r.Written
}

// Reading is a document read once: its grants and the principal each was
// projected from, as GrantsWritten gives them, and the conditions each
// grant did not read, as Unread gives them. The conditions are kept from
// the reading itself, because whether a condition was read can rest on
// what the statements and principals before it spent of the document's
// budget, and reading them again would spend it again.
type Reading struct {
	Grants  []trust.Grant
	Written []Written
	unread  map[faceOf]unreadBy
	// lists are the value lists the reading read, for a reading of a
	// document written from this one (ReadAfter)
	lists map[string]listRead
	// of is what each grant was projected from, at its index (ByAnyName)
	of []*writtenGrant
}

// faceOf names a grant as Unread is asked for it: its statement, the
// principal as written and the issuer.
type faceOf struct {
	statement int
	written   Written
	issuer    trust.IssuerRef
}

// unreadBy is what the reading left unread of the grants named alike, and
// how many there were.
type unreadBy struct {
	conditions []Condition
	request    []trust.ClaimKey
	grants     int
}

// Read reads the document for target: every statement, every principal of
// it and every face of that principal, in the order written, which is the
// order the meets of their conditions spend the document's budget in.
func (d Document) Read(target trust.TargetRef, vocabulary ClaimVocabulary) Reading {
	return d.read(target, vocabulary, newPass(nil))
}

// ReadAfter is Read, for a document written from the one prior read, as a
// narrowing writes the policy with one condition added: a value list it
// writes as the other did, under the same operator, on the same claim and
// in a statement of the same index, is the set prior made of it, not read
// again. The reading is Read's, and spends a budget of its own.
func (d Document) ReadAfter(prior Reading, target trust.TargetRef, vocabulary ClaimVocabulary) Reading {
	return d.read(target, vocabulary, newPass(prior.lists))
}

// In is the document read as the trust policy of a role in partition, as
// a bundle of an account's roles names it: an account's id alone, which
// writes no partition, is read as that partition's account, and so are the
// callers of every account the AWS face of "*" admits (compared). A
// document put in no partition is read in aws, the partition the Principal
// element page writes the account ARN in.
func (d Document) In(partition string) Document {
	d.partition = partition
	return d
}

// readIn is the partition the document is read in (In): the one it was
// put in, or aws.
func (d Document) readIn() string {
	if d.partition == "" {
		return "aws"
	}
	return d.partition
}

// read is Read, its lists read once in run.
func (d Document) read(target trust.TargetRef, vocabulary ClaimVocabulary, run *pass) Reading {
	var out []*writtenGrant
	unread := map[faceOf]unreadBy{}
	in := d.readIn()
	allowed := d.allowances(in)
	for i, s := range d.Statements {
		src := "statement[" + strconv.Itoa(i) + "]"
		for _, p := range s.Principals.list {
			if s.Effect == trust.Deny {
				p = p.refusingAs(allowed, in, src+".Principal")
			}
			for _, face := range p.faces(s, src+".Principal") {
				w := &writtenGrant{principal: d.sending(face), statement: i}
				conditions := s.grant(w, src, target, vocabulary, d.variables, run)
				out = append(out, w)
				key := faceOf{i, face.written(), face.issuer}
				unread[key] = unreadBy{conditions, s.Conditions.request(face), unread[key].grants + 1}
			}
		}
	}
	sortGrants(out)
	r := Reading{Grants: make([]trust.Grant, len(out)), Written: make([]Written, len(out)), unread: unread, lists: run.lists, of: out}
	for i, w := range out {
		r.Grants[i], r.Written[i] = w.grant, w.principal.written()
	}
	return r
}

// allowedAs is a principal a statement of the document that is not a Deny
// names: what IAM compares of it (compared), how a message names it
// (named), and the first statement that names it so.
type allowedAs struct {
	compared  comparedAs
	named     string
	statement int
	issuer    trust.IssuerRef
}

// allowances is every principal the statements of a document that are not
// a Deny name, by what the parser reads it onto that a Deny's principal is
// read onto too (meeting), each way it is compared in the partition the
// document is read in listed once, in the order written. A statement whose
// effect was not read is placed as an Allow, so its principals are here.
type allowances map[string][]allowedAs

// everyAccount is what the AWS face of "*" is read onto that a Deny on an
// account meets: the callers of every account, which the statement's
// conditions may pin to one.
const everyAccount = "every account"

// everyProvider is what each OIDC provider an Allow names is listed under
// beside its own issuer, for a Deny on a provider that may be it (MayBeOne).
const everyProvider = "every provider"

func (d Document) allowances(in string) allowances {
	allowed := allowances{}
	for i, s := range d.Statements {
		if s.Effect == trust.Deny {
			continue
		}
		for _, p := range s.Principals.list {
			key, ok := p.meeting()
			compared := p.compared(in)
			if !ok || slices.ContainsFunc(allowed[key], func(a allowedAs) bool { return a.compared == compared }) {
				continue
			}
			a := allowedAs{compared, p.named(), i, p.issuer}
			allowed[key] = append(allowed[key], a)
			if p.kind == principalOIDC {
				allowed[everyProvider] = append(allowed[everyProvider], a)
			}
		}
	}
	return allowed
}

// meeting is what the parser reads p onto, in an Allow, that a Deny's
// principal read onto the same thing refuses a grant of p by, as the rings
// take a Deny's refusal (refusingAs): an issuer of its own, as an OIDC
// provider's, a service's and a SAML provider's are; for an AWS principal
// of an account, the account; and for the AWS face of "*", every account.
// ok is false for any other principal: one the parser does not read.
func (p principal) meeting() (string, bool) {
	switch {
	case p.account != "":
		return "account " + p.account, true
	case p.kind == principalAnyone:
		return everyAccount, true
	case p.issuer != "" && p.issuer != AWSPrincipalIssuer:
		return "issuer " + string(p.issuer), true
	}
	return "", false
}

// comparedAs is what IAM compares of a principal (compared). For an AWS
// principal of an account it is the account, in its partition, and whether
// the principal is the account itself, its root, or one within it; for the
// AWS face of "*", the callers within every account, so of no one, in the
// partition the document is read in; and for any other principal, its text
// as written.
type comparedAs struct {
	root               bool
	account, partition string
	text               string
}

// compared is what IAM compares of p, as AWS documents it: the text as
// written, but for an AWS principal, which a Deny on an account may hold.
// An account is its root, which its root ARN and its 12-digit id name
// alike, the id standing for the ARN the Principal element page writes,
// "When you specify an AWS account, you can use the account ARN
// (arn:aws:iam::account-ID:root), or a shortened form that consists of the
// "AWS": prefix followed by the account ID", and "The account ARN and the
// shortened account ID behave the same way."; any other principal of an
// account is within it, and held by its root in the partition its ARN
// names, since "Using the account ARN in the Principal element does not
// limit permissions to only the root user of the account."
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html),
// and "If an assumed-role user (someone who is using a role) is being
// evaluated, AWS might validate the account first, then the role, and then
// the assumed-role user."
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notprincipal.html).
// The shortened id, and the callers the AWS face of "*" admits, are
// written with no partition, and are read in in, the partition the
// document is read in (In).
func (p principal) compared(in string) comparedAs {
	switch {
	case p.kind == principalAccount:
		return comparedAs{root: true, account: p.account, partition: p.partition(in)}
	case p.account != "":
		return comparedAs{account: p.account, partition: p.partition(in)}
	case p.kind == principalAnyone:
		return comparedAs{partition: in}
	}
	return comparedAs{text: p.text}
}

// partition is the partition of an AWS principal of an account: the one
// its ARN names, or, for an account's id alone, which names none, in, the
// partition the document is read in.
func (p principal) partition(in string) string {
	if isAccountID(p.text) {
		return in
	}
	fields, _ := arnFields(p.text)
	return fields[1]
}

// namesOrHolds reports whether a Deny on p, an account or a principal read
// onto an issuer of its own, refuses a principal an Allow names that IAM
// compares as a, both compared in in: p names it, compared alike, or, for
// an account, holds it, a principal within the account or a caller of
// every account, in the account's partition.
func (p principal) namesOrHolds(a comparedAs, in string) bool {
	denied := p.compared(in)
	within := !a.root && (a.account == denied.account || a.account == "") && a.partition == denied.partition
	return a == denied || p.kind == principalAccount && within
}

// refusingAs is p, a principal of a Deny, as the Allows of its document
// write the principals it is read onto alike (meeting). The parser reads a
// principal onto what its facts are found by, an OIDC provider's issuer
// without its ARN's account and partition, its scheme, a slash at its end
// or its host's case, a service's name ASCII lower-cased, an account
// without its partition, but IAM compares a principal as written: "In a
// Principal element, the user name part of the Amazon Resource Name (ARN)
// is case sensitive."
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html),
// "Do not try to guess the service principal, because it is case-sensitive
// and the format can vary across AWS services."
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-service.html).
// So a Deny on an account, or on a principal read onto an issuer of its
// own, refuses an Allow's principal only where it names it, or holds it,
// as AWS documents, both read in in, the partition the document is read in
// (namesOrHolds); one an Allow beside it is read onto
// alike but writes otherwise may refuse that principal or nobody, and
// which is not documented, so it is not applied, as any Deny this parser
// could not fully evaluate is not. Nor is a Deny on an OIDC provider that no
// Allow is read onto, where an Allow names one that may be it (MayBeOne). A
// Deny on "*", which "You can use a wildcard (*) to specify all principals"
// says names every principal, and one on a role, a user or a session, which
// only its ARN as written matches, need nothing here.
func (p principal) refusingAs(allowed allowances, in, src string) principal {
	var alike []allowedAs
	switch {
	case p.kind == principalAccount:
		alike = slices.Concat(allowed["account "+p.account], allowed[everyAccount])
	case p.account == "" && p.issuer != "" && p.issuer != AWSPrincipalIssuer:
		alike = allowed["issuer "+string(p.issuer)]
	}
	if len(alike) == 0 && p.kind == principalOIDC {
		alike = slices.DeleteFunc(slices.Clone(allowed[everyProvider]), func(a allowedAs) bool { return !MayBeOne(a.issuer, p.issuer) })
	}
	for _, a := range alike {
		if !p.namesOrHolds(a.compared, in) {
			than, before := strconv.QuoteToASCII(a.named)+", which ", ""
			if p.named() == a.named { // one name, and what stands before it differs, or stands in one alone
				than, before = "the one of that name which ", ", in what stands before the name"
			}
			p.findings = p.findings.clone()
			p.findings.widen(trust.Anomaly{Kind: trust.Unmodelled, Construct: p.member, Message: "the " + p.member + " principal " + strconv.QuoteToASCII(p.named()) + " is written otherwise than " + than + "statement[" + strconv.Itoa(a.statement) + "] allows" + before + ", and no AWS page read says that it names that principal or holds it, so whether this Deny refuses it is not known", Source: src})
			return p
		}
	}
	return p
}

// Unread lists the conditions of the statement at index statement that the
// grant projected from its principal w, for issuer, did not read: each key
// under an operator against which the projection recorded a fact that kept
// it from being evaluated, leaving its claim Unknown, whatever the grant's
// terms then kept of that Unknown; each whose meet with the keys before it
// on its claim was too large to read in time; and every key, where the
// statement or the principal is one whose conditions are not read at all.
// A grant is named by its statement and by the principal GrantsWritten
// gives beside it, with its issuer, which tells the two faces of "*"
// apart. found is false where the statement holds no principal so written
// with that issuer, or more than one, as two principals whose strings were
// not read may be, so that one is never guessed for the other.
//
// request is, of the same grant, the claims under which this parser files
// each condition key of the statement that describes the request rather
// than who makes it, the ones its note calls a fact about the request, as
// ConditionBlock.request gives them, whether the condition was read or left
// unread, by the budget or otherwise.
func (r Reading) Unread(statement int, w Written, issuer trust.IssuerRef) (unread []Condition, request []trust.ClaimKey, found bool) {
	u, ok := r.unread[faceOf{statement, w, issuer}]
	if !ok || u.grants != 1 {
		return nil, nil, false
	}
	return u.conditions, u.request, true
}

// written is the principal as Written gives it. A CanonicalUser's is
// empty: the parser does not model one, and its text, an S3 canonical user
// ID or whatever else the statement writes there, is nothing a grant's
// reader needs to quote back.
func (p principal) written() Written {
	if p.kind == principalCanonicalUser {
		return Written{}
	}
	return Written{Member: p.member, Text: p.text, Start: p.start, End: p.end}
}

// writtenGrant is a grant, the principal it was projected from and the index of
// its statement; and, where the statement is of the action, the term its
// principal and conditions make, and what the conditions alone ask of
// aws:PrincipalArn, nil for nothing.
type writtenGrant struct {
	grant     trust.Grant
	principal principal
	statement int
	term      eval.Term
	asked     eval.StringSet
}

const denyNotApplied = "this Deny statement could not be fully evaluated, so it is not applied; the admitted set is an upper bound"

// grant projects one statement for one face of one of its principals, w's, into
// w, and gives the conditions of the statement it did not read, as
// Reading.Unread gives them. Its meets spend the document's budget.
//
// The conditions are projected first, whatever else the statement does,
// because what they do not do is a fact the reporter prints even on a
// grant that admits nobody. The action test then comes before the set: a
// statement whose actions do not include the action this kind of
// principal assumes through admits nothing, whatever else it says, unless
// an action holding a letter outside ASCII may be that action under a
// folding AWS does not document, and then the set stands, doubted. It is
// not asked where the actions are not known, a member the parser does not
// model beside them among the reasons (ActionSet). A condition no request
// of the principal meets, needing a key none carries (neverMetBy), admits
// nothing either, and is read by that alone, so nothing says that it was
// not. A finding that left the whole statement unevaluated makes the set
// everything; otherwise the set is the conditions met with the principal's
// own identity; and every doubt is carried as a caveat, so the set is
// declared the upper bound it is.
//
// A Deny is the exception to widening. The final admitted set is Allow
// minus Deny, so an Unknown that widens a Deny would deny more than the
// policy does and report the role as narrower than it is. A Deny this
// parser could not fully evaluate is therefore not applied at all, which
// keeps the result an upper bound, and it says so.
func (s Statement) grant(w *writtenGrant, src string, target trust.TargetRef, vocabulary ClaimVocabulary, variables variableMode, run *pass) []Condition {
	p := w.principal
	g := trust.Grant{Target: target, Issuer: p.issuer, Effect: s.Effect, Source: s.Raw}
	never := s.neverMetBy(p)
	conditions, conditionAnomalies, outcomes := s.Conditions.project(w, s.Effect, vocabulary, variables, src+".Condition", never, run)
	widened := len(s.findings.widenings)+len(p.findings.widenings) > 0
	unread := []Condition{}
	for i, c := range s.Conditions.constraints {
		if slices.Contains(never, i) {
			continue
		}
		if widened || outcomes[i].unread {
			unread = append(unread, Condition{Operator: c.operator, Key: c.key, Values: valuesWritten(c.value)})
		}
	}
	g.Anomalies = distinct(slices.Concat(s.findings.anomalies, p.findings.anomalies, conditionAnomalies))
	assume := p.assumeActions()
	var folding findings
	if !s.Actions.unknown && !s.Actions.covers(assume...) {
		folding = s.Actions.foldingDoubts(assume, src+".Action")
		if len(folding.anomalies) == 0 {
			g.Anomalies = append(g.Anomalies, trust.Anomaly{Kind: NotAnAssumeAction, Construct: "Action", Message: "the actions do not include " + spellActions(assume) + ", so this statement lets nobody assume the role through this principal", Source: src + ".Action"})
			g.Admits = eval.Nothing()
			w.grant, w.term = g, nil
			return unread
		}
		g.Anomalies = distinct(append(g.Anomalies, folding.anomalies...))
	}
	if len(never) > 0 {
		g.Anomalies = append(g.Anomalies, s.neverMet(p, never, src+".Condition"))
		g.Admits = eval.Nothing()
		w.grant, w.term = g, nil
		return unread
	}
	admits := conditions
	if widened {
		admits = withCaveats(eval.Everything(), admits.Caveats())
	}
	admits = withCaveats(admits, slices.Concat(s.findings.caveats(), p.findings.caveats(), folding.caveats()))
	if s.Effect == trust.Deny && !admits.Exact() {
		a := trust.Anomaly{Kind: trust.Unmodelled, Construct: "Deny", Message: denyNotApplied, Source: src}
		g.Anomalies = append(g.Anomalies, a)
		admits = withCaveats(eval.Nothing(), append(admits.Caveats(), eval.Caveat{Reason: a.Message, Source: src}))
	}
	g.Admits = admits
	w.grant = g
	return unread
}

// distinct drops repeated anomalies, keeping the first of each. A key
// written twice under one operator is evaluated once per copy, and each
// copy reports the same duplicate; one fact is one sentence.
func distinct(anomalies []trust.Anomaly) []trust.Anomaly {
	seen := make(map[trust.Anomaly]bool, len(anomalies))
	out := make([]trust.Anomaly, 0, len(anomalies))
	for _, a := range anomalies {
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	return out
}

// sortGrants orders grants by what they mean, so that the order they are
// listed in does not depend on the order statements were written in. What
// each grant reads can: the meets of a document's conditions spend one
// budget in the order the document is written, so where they cost more
// than it holds, which condition is left unread, with its note, depends on
// that order. The key leaves out every Source, which carries the statement
// index, and the statement's bytes; two grants that mean the same keep
// their document order, the sort being stable.
func sortGrants(gs []*writtenGrant) {
	type keyed struct {
		key   string
		grant *writtenGrant
	}
	ks := make([]keyed, len(gs))
	for i, g := range gs {
		ks[i] = keyed{grantKey(g.grant), g}
	}
	eval.Sort(ks, func(a, b keyed) int { return strings.Compare(a.key, b.key) })
	for i, k := range ks {
		gs[i] = k.grant
	}
}

// grantKey renders everything about a grant but where it came from. Two
// statements that say the same thing about the same issuer, one written
// first and one last, must sort the same whichever came first.
func grantKey(g trust.Grant) string {
	var b strings.Builder
	b.WriteString(string(g.Issuer))
	b.WriteByte(0)
	b.WriteString(string(g.Effect))
	b.WriteByte(0)
	b.WriteString(g.Admits.String())
	b.WriteByte(0)
	for _, c := range g.Admits.Caveats() {
		b.WriteString(string(c.Claim) + "=" + c.Reason + ";")
	}
	b.WriteByte(0)
	for _, a := range g.Anomalies {
		b.WriteString(a.Kind + "/" + string(a.Claim) + "/" + a.Construct + "/" + a.Message + ";")
	}
	return b.String()
}

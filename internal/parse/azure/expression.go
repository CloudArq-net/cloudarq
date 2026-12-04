package azure

import (
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/parse/casefold"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// The flexible federated identity credential expression language, as
// Microsoft documents it at
// https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-flexible-federated-identity-credentials
// (ms.date 2026-09-18, preview): an expression is clauses joined by " and ",
// a clause is claims['<name>'], one space, an operator, one space, and a
// comparand in single quotes; the operators are eq and matches, and matches
// takes * for any run of characters and ? for exactly one. The page says
// nothing about whitespace beyond "a single space", nothing about case, and
// only that "single quotes are interpreted as escape characters". Everything
// it does not say is read strictly: a construct outside the documented form
// leaves its claim Unknown rather than a guessed set.

// expressionSource is where every fact about the expression is located.
const expressionSource = "claimsMatchingExpression.value"

// clauseCap bounds the clauses read from one expression. Microsoft
// documents at most four claims for any issuer and no way to constrain one
// twice, so no documented expression comes near it; past it nothing the
// expression says is read, and sub is Unknown with the fact stated, never
// a truncated conjunction, which would under-approximate. The bound is
// what keeps the parser linear: eval attaches caveats one at a time,
// sorting the list on each, and an expression records one per clause it
// cannot model.
const clauseCap = 256

// clause is one comparison as written: claims['<name>'] <operator> '<comparand>'.
type clause struct {
	text      string // the clause as written, for quoting back
	name      string // inside claims['…'], as written
	operator  string
	comparand string // between the quotes, escapes as written
}

// splitClauses cuts an expression at every " and " outside single quotes.
// The quotes are scanned first, so a subject that contains the word is one
// clause, and a doubled quote stays inside its comparand. Empty pieces are
// kept so that the grammar can refuse them.
func splitClauses(expression string) []string {
	var out []string
	start, quoted := 0, false
	for i := 0; i < len(expression); i++ {
		switch {
		case expression[i] == '\'':
			if quoted && i+1 < len(expression) && expression[i+1] == '\'' {
				i++
				continue
			}
			quoted = !quoted
		case !quoted && strings.HasPrefix(expression[i:], " and "):
			out = append(out, expression[start:i])
			i += len(" and ") - 1
			start = i + 1
		}
	}
	return append(out, expression[start:])
}

// parseClause reads one clause under the documented grammar and refuses
// anything else: a second space, a tab, double quotes, a bare comparand,
// text after the closing quote. Whether the operator means anything is not
// the grammar's question; any word in that position parses, so that an
// operator Microsoft has not documented is reported by name.
func parseClause(text string) (clause, bool) {
	rest, ok := strings.CutPrefix(text, "claims['")
	if !ok {
		return clause{}, false
	}
	name, rest, ok := strings.Cut(rest, "'")
	if !ok {
		return clause{}, false
	}
	if _, ok := trust.Claim(name); !ok {
		return clause{}, false
	}
	rest, ok = strings.CutPrefix(rest, "] ")
	if !ok {
		return clause{}, false
	}
	end := 0
	for end < len(rest) && isASCIILetter(rest[end]) {
		end++
	}
	operator, rest := rest[:end], rest[end:]
	rest, ok = strings.CutPrefix(rest, " '")
	if operator == "" || !ok {
		return clause{}, false
	}
	comparand, rest, ok := scanComparand(rest)
	if !ok || rest != "" {
		return clause{}, false
	}
	return clause{text: text, name: name, operator: operator, comparand: comparand}, true
}

func isASCIILetter(b byte) bool {
	return ('a' <= b && b <= 'z') || ('A' <= b && b <= 'Z')
}

// scanComparand reads up to the closing quote of a comparand whose opening
// quote is already consumed. A doubled quote is kept as written and does not
// close the comparand, the one reading under which Microsoft's escape
// sentence and its "single quotes" example both hold; what the pair means is
// decided by evaluate, not here.
func scanComparand(s string) (comparand, rest string, ok bool) {
	for i := 0; i < len(s); i++ {
		if s[i] != '\'' {
			continue
		}
		if i+1 < len(s) && s[i+1] == '\'' {
			i++
			continue
		}
		return s[:i], s[i+1:], true
	}
	return "", "", false
}

// operatorsByClaim is what Microsoft lists for one issuer: each claim an
// expression may name, and the operators it may use on it.
type operatorsByClaim map[trust.ClaimKey][]string

// language is what Microsoft documents of the expression language for one
// issuer: the claims an expression may name with the operators each takes,
// and the claims it must name, as groups of which one member must appear.
// mutable is a group required only of an expression whose subject may be
// mutable, which every one is unless its clause on sub admits nothing but
// subjects that begin with immutable; it is nil for an issuer whose rule
// does not depend on the subject.
type language struct {
	operators operatorsByClaim
	required  [][]trust.ClaimKey
	mutable   []trust.ClaimKey
	immutable string
}

var (
	eqAndMatches   = []string{"eq", "matches"}
	eqOnly         = []string{"eq"}
	githubLanguage = language{
		operators: operatorsByClaim{
			"sub":                 eqAndMatches,
			"job_workflow_ref":    eqAndMatches,
			"repository_id":       eqOnly,
			"repository_owner_id": eqOnly,
		},
		required: [][]trust.ClaimKey{{"sub"}, {"repository_id", "repository_owner_id"}},
	}
	// gitlabLanguage holds the rules of two of Microsoft's pages, which do
	// not agree, and an expression is read as written only when it meets
	// both: which one Entra enforces is not stated, and requiring both is
	// never narrower than requiring either. The page cited above says "When
	// you use mutable subjects with GitLab, your flexible federated identity
	// credential expression must match the sub and project_id claims".
	// https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-federated-credential-mutable-subjects
	// (ms.date 2026-07-28) says it "must match the sub claim and one or more
	// of" project_id, namespace_id and user_id, "regardless of whether sub
	// starts with project_path or project_id", and it is where Microsoft
	// says which subject is not mutable: GitLab "lets a project present a
	// subject that leads with the immutable project_id instead of
	// project_path". So a clause on sub that admits only subjects beginning
	// "project_id:" waives the first rule, and anything else leaves it in
	// force: a pattern that could match either form, an Unknown, no clause
	// at all, or GitLab's job_project_id and source_project_id forms, which
	// GitLab documents (https://docs.gitlab.com/api/projects/,
	// ci_id_token_sub_claim_components) and Microsoft does not mention.
	// namespace_id and user_id meet the second rule but are not in the first
	// page's list of claims and operators, so a clause on either is Unknown.
	gitlabLanguage = language{
		operators: operatorsByClaim{"sub": eqAndMatches, "project_id": eqOnly},
		required:  [][]trust.ClaimKey{{"sub"}, {"project_id", "namespace_id", "user_id"}},
		mutable:   []trust.ClaimKey{"project_id"},
		immutable: "project_id:",
	}
	subOnly = language{operators: operatorsByClaim{"sub": eqAndMatches}}
)

// documentedLanguage is the "Issuer URLs, supported claims, and operators
// by platform" section of the page cited above, as of 2026-09-18: GitHub
// with sub, job_workflow_ref, repository_id and repository_owner_id, of
// which "a flexible federated identity credential must match the sub claim
// and one or both of" repository_id and repository_owner_id; GitLab with
// sub, and project_id under eq alone, under the rules gitlabLanguage
// states; Terraform Cloud with sub alone and nothing said about what must
// appear. It is Microsoft's knowledge about Entra, not the issuer's about
// its tokens, which is why it sits here and not in the census. An issuer
// outside the section has no documented behaviour at all, and the second
// result says so.
func documentedLanguage(issuer trust.IssuerRef) (language, bool) {
	switch {
	case issuer == "https://token.actions.githubusercontent.com":
		return githubLanguage, true
	case issuer == "https://app.terraform.io", issuer == "https://app.eu.terraform.io":
		return subOnly, true
	case isGitLabIssuer(issuer):
		return gitlabLanguage, true
	}
	return language{}, false
}

// ruleNaming returns the required group that names a claim, nil when no
// rule does.
func (l language) ruleNaming(claim trust.ClaimKey) []trust.ClaimKey {
	for _, group := range l.required {
		if slices.Contains(group, claim) {
			return group
		}
	}
	return nil
}

// spellClaims renders a group of claims for a sentence: "repository_id or
// repository_owner_id", "project_id, namespace_id or user_id".
func spellClaims(claims []trust.ClaimKey) string {
	names := make([]string, len(claims))
	for i, c := range claims {
		names[i] = string(c)
	}
	if len(names) == 1 {
		return names[0]
	}
	return strings.Join(names[:len(names)-1], ", ") + " or " + names[len(names)-1]
}

// isGitLabIssuer matches the forms the page lists: https://gitlab.com, and
// https://gitlab.example.com or https://gitlab.example.ca "where example can
// be any string".
func isGitLabIssuer(issuer trust.IssuerRef) bool {
	host, ok := strings.CutPrefix(string(issuer), "https://gitlab.")
	if !ok || strings.Contains(host, "/") {
		return false
	}
	if host == "com" {
		return true
	}
	for _, tld := range []string{".com", ".ca"} {
		if middle, ok := strings.CutSuffix(host, tld); ok && middle != "" {
			return true
		}
	}
	return false
}

// evaluate reads an expression under an issuer into one Term. A clause this
// reader models becomes an Exact or a Glob; a clause it does not leaves its
// claim Unknown with a caveat; and an expression outside the language,
// because a piece is outside the grammar or because it lacks a clause
// Microsoft says it must have, leaves sub Unknown and nothing else, since
// what was not understood may have governed every clause, and every
// documented expression must match sub. A clause counts as documented only
// when its name is spelled exactly as the issuer's list spells it; any other
// name leaves its own claim Unknown, a fold's being the documented claim it
// folds to, while the clauses beside it hold, and it meets none of the
// issuer's rules.
func (r *reading) evaluate(expression string, issuer trust.IssuerRef) eval.Term {
	if strings.Count(expression, "'")%2 == 1 {
		return r.unbalanced()
	}
	pieces := splitClauses(expression)
	if len(pieces) > clauseCap {
		return r.tooManyClauses(len(pieces))
	}
	clauses := make([]clause, 0, len(pieces))
	var broken []string
	for _, text := range pieces {
		c, ok := parseClause(text)
		if !ok {
			broken = append(broken, text)
			continue
		}
		clauses = append(clauses, c)
	}
	if len(broken) != 0 {
		return r.unparseable(expression, broken)
	}
	lang, documented := documentedLanguage(issuer)
	keys := make([]trust.ClaimKey, len(clauses))
	folded := make([]bool, len(clauses))
	var counted []trust.ClaimKey
	count := map[trust.ClaimKey]int{}
	for i, c := range clauses {
		keys[i], folded[i] = r.claimKey(c.name)
		if !folded[i] {
			counted = append(counted, keys[i])
		}
		count[keys[i]]++
	}
	term := eval.Term{}
	for i, c := range clauses {
		key := keys[i]
		// A folded clause is caveated once, by claimKey's sentence: the
		// claim it folds to is not what was written, so nothing constraint
		// would say of that claim is about this clause.
		set := eval.Unknown("claim name case")
		if !folded[i] {
			set = r.constraint(c, key, lang, documented, issuer)
		}
		if count[key] > 1 {
			if _, seen := term[key]; !seen {
				r.doubt(trust.Anomaly{
					Kind:      trust.Unmodelled,
					Claim:     key,
					Construct: "repeated claim",
					Message:   claimLookup(string(key)) + " is constrained by " + strconv.Itoa(count[key]) + " clauses; Microsoft documents \"and\" for combining expressions against different claims and does not say what a repeated claim means",
					Source:    expressionSource,
				})
			}
			set = eval.Unknown("repeated claim")
		}
		term[key] = set
	}
	return r.required(term, counted, lang, issuer)
}

// required applies what Microsoft says an expression for the issuer must
// name. An expression missing a required clause is outside the documented
// language: whether Entra refuses it, applies it as written or applies
// nothing of it is not stated, and only the last reading is wider than the
// clauses say, so nothing they say survives and sub carries the Unknown.
// Only clauses whose names are spelled as documented are counted, so a
// fold meets no rule. The facts recorded about the clauses stand, so that a
// reader sees why a claim that looks present is not the one required. A rule that holds only
// for a mutable subject holds unless the term's own set for sub shows the
// subject is not: deciding it from the clause's text rather than from the
// set would let a repeated or unreadable clause on sub waive it.
func (r *reading) required(term eval.Term, keys []trust.ClaimKey, lang language, issuer trust.IssuerRef) eval.Term {
	names := func(group []trust.ClaimKey) bool {
		return slices.ContainsFunc(group, func(k trust.ClaimKey) bool { return slices.Contains(keys, k) })
	}
	missing := false
	for _, group := range lang.required {
		if names(group) {
			continue
		}
		which := "it"
		if len(group) > 1 {
			which = "one of them"
		}
		r.doubt(trust.Anomaly{
			Kind:      trust.Unmodelled,
			Claim:     "sub",
			Construct: "missing required claim",
			Message:   "the expression names no clause on " + spellClaims(group) + "; Microsoft says a flexible federated identity credential for issuer " + quote(string(issuer)) + " must match " + which + ", so whether Entra accepts or evaluates this expression is not documented",
			Source:    expressionSource,
		})
		missing = true
	}
	if lang.mutable != nil && !names(lang.mutable) && !confinedTo(term["sub"], lang.immutable) {
		r.doubt(trust.Anomaly{
			Kind:      trust.Unmodelled,
			Claim:     "sub",
			Construct: "missing required claim",
			Message:   "the expression names no clause on " + spellClaims(lang.mutable) + " and does not confine sub to subjects that begin with " + quote(lang.immutable) + "; Microsoft says a flexible federated identity credential for issuer " + quote(string(issuer)) + " must match " + spellClaims(lang.mutable) + " when the subject is mutable, and the one subject it calls immutable for that issuer begins with " + quote(lang.immutable) + ", so whether Entra accepts or evaluates this expression is not documented",
			Source:    expressionSource,
		})
		missing = true
	}
	if !missing {
		return term
	}
	return eval.Term{"sub": eval.Unknown("required claim missing")}
}

// confinedTo reports whether every value a set admits begins with prefix:
// an exact value that does, or a pattern whose literal run does, which
// eval.LiteralPrefix reads so that a "?" inside the prefix is never taken
// for the character it stands in for. Every other set admits a value that
// does not: Unknown, every string, and the nil of a claim no clause names,
// which eval.ShapeOf reads as Unknown.
func confinedTo(set eval.StringSet, prefix string) bool {
	shape := eval.ShapeOf(set)
	switch shape.Kind {
	case eval.ShapeExact:
		return strings.HasPrefix(shape.Text, prefix)
	case eval.ShapeGlob:
		return strings.HasPrefix(eval.LiteralPrefix(shape.Text), prefix)
	}
	return false
}

// unbalanced is the widening for an expression with an odd number of
// single quotes. Where a comparand ends is then undecidable, and which text
// a piece holds would depend on which clause the stray quote sits in, so
// the expression is judged as a whole by a count no reordering changes.
func (r *reading) unbalanced() eval.Term {
	r.doubt(trust.Anomaly{
		Kind:      trust.Unmodelled,
		Claim:     "sub",
		Construct: "unbalanced quote",
		Message:   "the expression holds an odd number of single quotes, so where its claim names and comparands begin and end cannot be read; Microsoft's grammar encloses each in single quotes, so nothing the expression says about the token is modelled",
		Source:    expressionSource,
	})
	return eval.Term{"sub": eval.Unknown("unparseable expression")}
}

// tooManyClauses is the widening for an expression past clauseCap: nothing
// of it is read, and the count is the fact, which no reordering changes.
func (r *reading) tooManyClauses(n int) eval.Term {
	r.doubt(trust.Anomaly{
		Kind:      trust.Unmodelled,
		Claim:     "sub",
		Construct: "clause count",
		Message:   "the expression has " + strconv.Itoa(n) + " clauses; Microsoft documents at most four claims for any issuer, and this parser reads at most " + strconv.Itoa(clauseCap) + " clauses, so nothing the expression says about the token is modelled",
		Source:    expressionSource,
	})
	return eval.Term{"sub": eval.Unknown("too many clauses")}
}

// unparseable is the whole-expression widening: every piece outside the
// grammar is named, not only the first, so that the facts do not depend on
// the order the clauses were written in; sub carries the Unknown; and no
// clause survives, because the operator that was not understood may have
// governed every one of them.
func (r *reading) unparseable(expression string, broken []string) eval.Term {
	if strings.TrimSpace(expression) == "" {
		r.doubt(trust.Anomaly{
			Kind:      trust.Unmodelled,
			Claim:     "sub",
			Construct: "empty expression",
			Message:   "claimsMatchingExpression.value is empty; Microsoft documents no empty expression, so nothing the expression says about the token is modelled",
			Source:    expressionSource,
		})
		return eval.Term{"sub": eval.Unknown("unparseable expression")}
	}
	for _, text := range broken {
		if text == "" {
			r.doubt(trust.Anomaly{
				Kind:      trust.Unmodelled,
				Claim:     "sub",
				Construct: "empty clause",
				Message:   "the expression has an empty clause: \"and\" is written with nothing on one side of it; Microsoft's grammar joins clauses of the form claims['<name>'] eq '<value>' or claims['<name>'] matches '<value>' with \"and\", so nothing the expression says about the token is modelled",
				Source:    expressionSource,
			})
			continue
		}
		r.doubt(trust.Anomaly{
			Kind:      trust.Unmodelled,
			Claim:     "sub",
			Construct: "unparseable clause",
			Message:   quote(text) + " is not of the form claims['<name>'] eq '<value>' or claims['<name>'] matches '<value>'; Microsoft documents no other form, so nothing the expression says about the token is modelled",
			Source:    expressionSource,
		})
	}
	return eval.Term{"sub": eval.Unknown("unparseable expression")}
}

// credentialClaims are the two claims every credential constrains whatever
// its issuer: the subject an expression must match and the audience the
// document sets.
var credentialClaims = []trust.ClaimKey{"aud", "sub"}

// documentedClaims is every claim name Microsoft documents for an
// expression under any issuer, the names its rules require included, with
// the two every credential constrains: the names a fold may land on.
var documentedClaims = func() []trust.ClaimKey {
	names := slices.Clone(credentialClaims)
	for _, lang := range []language{githubLanguage, gitlabLanguage, subOnly} {
		names = slices.AppendSeq(names, maps.Keys(lang.operators))
		for _, group := range lang.required {
			names = append(names, group...)
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}()

// claimKey is the key a clause constrains, and whether its name was
// folded. A name spelled as no documented claim is, but which case folding
// makes one, in ASCII case or through a letter such as a long s that
// Unicode folds into ASCII, is keyed as that claim, so that the facts about
// the clause name the claim a reader asks about. Microsoft does not say
// whether claim names are case-sensitive, so Entra may refuse the
// expression, apply the clause as written, read it as that claim or drop
// the clause alone; evaluate leaves that claim Unknown and counts the
// clause toward no rule. The folding is casefold's, never the toolchain's.
func (r *reading) claimKey(name string) (trust.ClaimKey, bool) {
	key := trust.ClaimKey(name)
	if slices.Contains(documentedClaims, key) {
		return key, false
	}
	wide := casefold.Wide(name)
	for _, documented := range documentedClaims {
		if casefold.Wide(string(documented)) == wide {
			r.doubt(trust.Anomaly{
				Kind:      ClaimFolded,
				Claim:     documented,
				Construct: claimLookup(name),
				Message:   claimLookup(name) + " differs from " + claimLookup(string(documented)) + " only in case; Microsoft does not say whether claim names are case-sensitive, so whether Entra refuses the expression, applies the clause as written, reads it as " + claimLookup(string(documented)) + " or drops that clause alone is not documented, and " + string(documented) + " is not read",
				Source:    expressionSource,
			})
			return documented, true
		}
	}
	return key, false
}

// equalFoldASCII reports whether two names differ at most in the case of
// ASCII letters. Every other byte must match exactly.
func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		if lowerASCII(a[i]) != lowerASCII(b[i]) {
			return false
		}
	}
	return true
}

// lowered is s with its ASCII letters in lower case.
func lowered(s string) string {
	b := []byte(s)
	for i, c := range b {
		b[i] = lowerASCII(c)
	}
	return string(b)
}

func lowerASCII(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

// constraint is the set one clause admits for its claim. The checks run
// from the fact that decides the most to the one that decides the least: an
// issuer Microsoft does not document leaves nothing to say about the clause;
// a comparand the language does not define cannot be compared under any
// operator; a claim or operator outside the issuer's list has no documented
// behaviour; and only then is the clause an exact value or a pattern. The
// construct each fact names is the thing outside the language, the issuer,
// the claim lookup or the operator word, so that a reporter can count the
// credentials that share it; the clause itself is quoted in the sentence.
func (r *reading) constraint(c clause, key trust.ClaimKey, lang language, documented bool, issuer trust.IssuerRef) eval.StringSet {
	widen := func(reason, construct, message string) eval.StringSet {
		r.doubt(trust.Anomaly{Kind: trust.Unmodelled, Claim: key, Construct: construct, Message: message, Source: expressionSource})
		return eval.Unknown(reason)
	}
	operators, listed := lang.operators[key]
	rule := lang.ruleNaming(key)
	switch {
	case !documented && issuer == "":
		return widen("undocumented issuer", quote(string(issuer)), "Microsoft documents claim expressions for GitHub, GitLab and Terraform Cloud issuers; whether Entra evaluates "+quote(c.text)+" without an issuer is not documented")
	case !documented:
		return widen("undocumented issuer", quote(string(issuer)), "Microsoft documents claim expressions for GitHub, GitLab and Terraform Cloud issuers; whether Entra evaluates "+quote(c.text)+" for issuer "+quote(string(issuer))+" is not documented")
	case strings.Contains(c.comparand, "''"):
		return widen("escaped quote", "escaped quote", "the comparand of "+quote(c.text)+" holds a doubled single quote; Microsoft says single quotes are escape characters and does not say what a doubled quote means")
	case c.comparand == "":
		return widen("empty comparand", "empty comparand", quote(c.text)+" compares against the empty string; Microsoft does not say whether Entra accepts an empty comparand")
	case !listed && rule != nil:
		return widen("undocumented claim", claimLookup(string(key)), "Microsoft says an expression for issuer "+quote(string(issuer))+" must match one of "+spellClaims(rule)+", but does not list "+claimLookup(string(key))+" among the claims and operators it supports for that issuer, so whether Entra refuses the expression, applies "+quote(c.text)+" as written or drops that clause alone is not documented, and "+unread(key)+" is not read")
	case !listed:
		return widen("undocumented claim", claimLookup(string(key)), "Microsoft does not list "+claimLookup(string(key))+" for issuer "+quote(string(issuer))+", so whether Entra refuses the expression, applies "+quote(c.text)+" as written or drops that clause alone is not documented, and "+unread(key)+" is not read")
	case !slices.Contains(operators, c.operator):
		return widen("undocumented operator", truncated(c.operator), "Microsoft lists "+quoteEach(operators)+" for "+claimLookup(string(key))+" under issuer "+quote(string(issuer))+", not "+quote(c.operator)+", so whether Entra evaluates "+quote(c.text)+" is not documented")
	case c.operator == "eq":
		return eval.Exact(c.comparand)
	}
	set := eval.Glob(c.comparand)
	if set.IsTop() {
		r.note(trust.Anomaly{
			Kind:      UndocumentedAcceptance,
			Claim:     key,
			Construct: truncated(c.comparand),
			Message:   quote(c.text) + " matches every value; Microsoft does not say whether Entra accepts a pattern that constrains nothing",
			Source:    expressionSource,
		})
	}
	return set
}

// unread names the claim a sentence says is not read: as written when it
// is short printable ASCII, and otherwise as "that claim", since the
// sentence has already quoted its lookup, clipped and escaped, and a second
// copy would double a sentence an attacker can make long.
func unread(key trust.ClaimKey) string {
	if len(key) > 64 {
		return "that claim"
	}
	for i := 0; i < len(key); i++ {
		if key[i] < 0x20 || key[i] > 0x7e {
			return "that claim"
		}
	}
	return string(key)
}

// quoteEach renders a list of operators for a sentence: "eq" and "matches".
func quoteEach(words []string) string {
	quoted := make([]string, len(words))
	for i, w := range words {
		quoted[i] = quote(w)
	}
	if len(quoted) == 1 {
		return quoted[0]
	}
	return strings.Join(quoted[:len(quoted)-1], ", ") + " and " + quoted[len(quoted)-1]
}

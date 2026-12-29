package aws

import (
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/parse/casefold"
	"github.com/CloudArq-net/cloudarq/internal/replace"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// ConditionBlock is the statement's Condition element as written: one
// constraint per (operator block, key), in document order, duplicates
// included. It is evaluated once per principal, because which keys are a
// principal's own claims depends on the principal.
type ConditionBlock struct {
	constraints []constraint
}

// constraint is one key under one operator, with its value as written.
type constraint struct {
	operator string
	key      string
	value    *value
	repeated repeat
}

// repeat records that a constraint's key or its whole operator block was
// written more than once, or that its key and another are one key under a
// folding AWS may or may not apply: what repeated, for the Unknown's
// reason, and the sentence that widens the claim. Both are empty when
// nothing repeated.
type repeat struct {
	what    string // "key token.actions.githubusercontent.com:sub" or "operator StringEquals"
	message string
}

// parseConditions reads the Condition element into constraints. A block
// that is not an object leaves the statement unevaluated; a block with no
// keys is outside the grammar and leaves the set an upper bound, because
// what IAM makes of one is not documented and the other blocks' set is a
// superset of every reading.
func parseConditions(g *memberGroup, src string, f *findings) ConditionBlock {
	if g == nil {
		return ConditionBlock{}
	}
	if len(g.values) > 1 {
		f.widen(duplicated(*g, "what the conditions require is not known", src))
		return ConditionBlock{}
	}
	src += ".Condition"
	v := g.values[0]
	if v.kind != kindObject {
		f.widen(trust.Anomaly{Kind: Malformed, Construct: "Condition", Message: "Condition is " + describe(v) + ", not an object, so what it requires is not known", Source: src})
		return ConditionBlock{}
	}
	var block ConditionBlock
	for _, op := range groupMembers(v, exactName) {
		name := spellOperator(op.name)
		if len(op.values) > 1 {
			f.note(trust.Anomaly{Kind: DuplicateKey, Construct: op.name, Message: "the operator " + name + " appears more than once in the Condition; a JSON decoder keeps one block and the deployed policy may carry either", Source: src})
		}
		for _, blockValue := range op.values {
			if blockValue.kind != kindObject {
				f.widen(trust.Anomaly{Kind: Malformed, Construct: op.name, Message: "the operator block " + name + " is " + describe(blockValue) + ", not an object, so what it requires is not known", Source: src})
				continue
			}
			if len(blockValue.members) == 0 {
				f.doubt(trust.Anomaly{Kind: Malformed, Construct: op.name, Message: "the operator block " + name + " lists no keys; the IAM grammar requires at least one, so what it requires is not known", Source: src})
				continue
			}
			for _, key := range groupMembers(blockValue, casefold.Wide) {
				repeated := repeatOf(key, op.name, len(op.values) > 1)
				for j, kv := range key.values {
					block.constraints = append(block.constraints, constraint{operator: op.name, key: key.spellings[j], value: kv, repeated: repeated})
				}
			}
		}
	}
	return block
}

// repeatOf is what a key's group, under one operator block, repeats. A
// duplicated operator block widens every key in every copy: a decoder
// keeps one block, so any key in the other may be absent from the
// deployed policy, and absent is unconstrained. Spellings that are one
// key under ASCII case folding are one key written twice. Spellings that
// are one key only under a wider folding may be one key or two; no page
// says which, and reading them as two would meet their constraints in a
// set that can be provably empty, reported exact. A group can hold both,
// and the sentence then states the certain fact and the conditional one
// each with the spellings it is about, because a sentence calling the
// whole group a possible duplicate is false for the certain pair.
func repeatOf(key memberGroup, operator string, blockRepeated bool) repeat {
	name := spellOperator(operator)
	if blockRepeated {
		return repeat{"operator " + operator, "the operator " + name + " appears more than once in the Condition; a JSON decoder keeps one block and the deployed policy may carry either, so the claim is not constrained"}
	}
	if len(key.values) == 1 {
		return repeat{}
	}
	// The spellings by ASCII fold, in order of first appearance: each
	// fold is one key for certain, spoken of by its first spelling.
	var folds []string
	copies := map[string]int{}
	spelling := map[string]string{}
	for _, s := range key.spellings {
		f := fold(s)
		if copies[f] == 0 {
			folds = append(folds, f)
			spelling[f] = strconv.QuoteToASCII(s)
		}
		copies[f]++
	}
	var certain, every, certainFolds []string
	for _, f := range folds {
		every = append(every, spelling[f])
		if copies[f] > 1 {
			certain = append(certain, spelling[f])
			certainFolds = append(certainFolds, f)
		}
	}
	const wider = " are one key if AWS folds letters outside ASCII, which no page documents"
	const decoder = "; a JSON decoder keeps one and the deployed policy may carry either, so the claim is not constrained"
	switch {
	case len(folds) == 1:
		return repeat{"duplicate key " + folds[0], "the key " + certain[0] + " appears more than once under " + name + decoder}
	case len(certain) == 0:
		return repeat{"possible duplicate key " + folds[0], "the keys " + enumerate(every) + " under " + name + wider + "; a JSON decoder would then keep one and the deployed policy may carry either, so the claim is not constrained"}
	case len(certain) == 1:
		return repeat{"duplicate key " + certainFolds[0], "the key " + certain[0] + " appears more than once under " + name + "; " + enumerate(every) + wider + decoder}
	}
	return repeat{"duplicate key " + certainFolds[0], "the keys " + enumerate(certain) + " each appear more than once under " + name + "; " + enumerate(every) + wider + decoder}
}

// enumerate renders two or more items for a sentence: "a and b", "a, b and c".
func enumerate(items []string) string {
	return strings.Join(items[:len(items)-1], ", ") + " and " + items[len(items)-1]
}

// project evaluates the block in one principal's claim space: one Term,
// starting from the principal's own identity, every constraint met with
// the others on its claim, and for every fact that kept a constraint from
// being evaluated a caveat on its claim and an anomaly saying why. The
// identity goes into the same Term rather than being met afterwards, so
// that an Unknown beside it survives normalisation and renders as such;
// a Term of Unknowns alone collapses to everything before any Meet. The
// effect is what the sentences are written for: a condition that passes
// on an absent key restricts nothing in an Allow and denies more than it
// reads in a Deny.
//
// It leaves in w the Term, without aws:PrincipalArn for a Deny, and what the
// block alone asks of that key. The constraints at the places never holds
// are read already, as ones no request of the principal meets, and say
// nothing here.
func (b ConditionBlock) project(w *writtenGrant, effect trust.Effect, vocabulary ClaimVocabulary, variables variableMode, src string, never []int, run *pass) (eval.AdmittedSet, []trust.Anomaly, []outcome) {
	outcomes := b.read(w, effect, vocabulary, variables, src, run)
	var caveats []eval.Caveat
	var anomalies []trust.Anomaly
	for i, o := range outcomes {
		if slices.Contains(never, i) {
			continue
		}
		for _, a := range o.anomalies {
			anomalies = append(anomalies, a)
			caveats = append(caveats, eval.Caveat{Claim: o.claim, Reason: a.Message, Source: src})
		}
		anomalies = append(anomalies, o.notes...)
	}
	admits := withCaveats(eval.NewAdmittedSet(w.term), caveats)
	if effect == trust.Deny {
		delete(w.term, arnClaim)
	}
	return admits, anomalies, outcomes
}

// read evaluates each constraint for p and meets it with those before it
// on its claim, in one Term starting from the principal's identity, and
// gives each constraint's outcome in the block's order. Each meet is paid
// for from run, the pairs the document's reading has left; a constraint
// whose meet would cost more than is left is not read.
//
// A ForAnyValue condition read on a multivalued key is the values one of
// the request's values must take, and two such conditions on one claim
// may each be met by a different value: a Facebook user's amr holds
// authenticated and graph.facebook.com, and meets a ForAnyValue on each,
// though no one value meets both. Met in one claim's set, the two would
// ask one value to meet both, so neither is read. Every constraint is
// evaluated before any is met, which spends nothing of the budget, so
// that the count is known before the first meet.
func (b ConditionBlock) read(w *writtenGrant, effect trust.Effect, vocabulary ClaimVocabulary, variables variableMode, src string, run *pass) []outcome {
	p := w.principal
	term := p.identity()
	outcomes := make([]outcome, len(b.constraints))
	sets := map[trust.ClaimKey]int{}
	for i, c := range b.constraints {
		outcomes[i] = c.evaluate(p, effect, vocabulary, variables, src, run)
		if outcomes[i].anyValue {
			sets[outcomes[i].claim]++
		}
	}
	for i, c := range b.constraints {
		o := outcomes[i]
		if o.anyValue && sets[o.claim] > 1 {
			message := spellOperator(c.operator) + " on " + spellClaim(o.claim) + " is one of several ForAnyValue conditions on the multivalued condition key " + strconv.QuoteToASCII(p.identifier+":"+string(o.claim)) + ", each of which a different value of the request may meet, which this parser does not model, so the claim is not constrained"
			o = outcome{claim: o.claim, set: eval.Unknown("several set conditions"), anomalies: []trust.Anomaly{{Kind: trust.Unmodelled, Claim: o.claim, Construct: c.operator, Message: message, Source: src}}, notes: o.notes}
		}
		o.unread = len(o.anomalies) > 0
		if existing, ok := term[o.claim]; ok {
			if !run.pay(eval.Pairs(existing, o.set)) {
				o.set = eval.Unknown(c.operator)
				o.anomalies = append(o.anomalies, trust.Anomaly{Kind: trust.Unmodelled, Claim: o.claim, Construct: c.operator, Message: spellOperator(c.operator) + " on " + spellClaim(o.claim) + " is too large to read in time beside the other conditions on " + spellClaim(o.claim) + ", so " + spellClaim(o.claim) + " is read without it", Source: src})
				o.unread = true
			}
			term[o.claim] = existing.Meet(o.set)
			// Two constraints meet in Unknown only where whether a value
			// one lists is among the values the other matches ignoring
			// case rests on a folding AWS does not document.
			if eval.IsUnknown(term[o.claim]) && !eval.IsUnknown(existing) && !eval.IsUnknown(o.set) {
				o.anomalies = append(o.anomalies, trust.Anomaly{Kind: trust.Unmodelled, Claim: o.claim, Construct: "StringEqualsIgnoreCase", Message: "the conditions on " + spellClaim(o.claim) + " meet where " + eval.Reason(term[o.claim]), Source: src})
			}
		} else {
			term[o.claim] = o.set
		}
		outcomes[i] = o
		if o.claim == arnClaim {
			switch {
			case w.asked == nil:
				w.asked = o.set
			case run.pay(eval.Pairs(w.asked, o.set)):
				w.asked = w.asked.Meet(o.set)
			default:
				w.asked = eval.Unknown(c.operator)
			}
		}
	}
	w.term = term
	return outcomes
}

// documentBudget is the most pairs, as eval.Pairs counts them, that the
// meets of one document's reading make together, over every statement,
// principal and claim. A StringLike of patterns met with a
// StringEqualsIgnoreCase of values on sub decides none of its pairs, and
// each is a member of the claim's set that the answer renders, once for
// every principal the statement names: the answer's time and memory grow
// with the pairs, and a trust policy is input on a runner that reads it.
// A constraint whose meet would take more than is left is not read, and
// its claim keeps what the constraints before it say, an upper bound. It
// is a count, not a clock, spent in the order the document is written,
// so the answer is the same on every run and every machine.
const documentBudget = 30_000

// pass is one reading of a document: the pairs its meets have left to
// spend, and the value lists it has read, each by the list as written
// with what reads it (listKey), beside those of the reading it follows,
// if any. A narrowing reads the policy again with one condition added,
// and each list written as before is the set the first reading made of
// it: valueSet is a function of what the key holds, so the set is the
// same, and a list of 800 patterns costs as much to read as the rest of
// the policy.
type pass struct {
	left         int
	lists, prior map[string]listRead
}

// listRead is what valueSet gave for a list.
type listRead struct {
	set   eval.StringSet
	facts []fact
	notes []trust.Anomaly
}

// newPass is a reading of a document with all of its budget, following
// the reading whose lists are prior, nil for none.
func newPass(prior map[string]listRead) *pass {
	return &pass{left: documentBudget, lists: map[string]listRead{}, prior: prior}
}

// pay takes pairs from the budget and reports whether they were there to
// take; pairs that are not leave it as it was.
func (r *pass) pay(pairs int) bool {
	if pairs > r.left {
		return false
	}
	r.left -= pairs
	return true
}

// valueSet is c.valueSet, read once for each list this pass or the one it
// follows read alike.
func (r *pass) valueSet(c constraint, texts []string, claim trust.ClaimKey, like, ignoreCase bool, variables variableMode, src string) (eval.StringSet, []fact, []trust.Anomaly) {
	key := listKey(c.operator, claim, like, ignoreCase, variables, src, texts)
	if l, ok := r.lists[key]; ok {
		return l.set, l.facts, l.notes
	}
	l, ok := r.prior[key]
	if !ok {
		l.set, l.facts, l.notes = c.valueSet(texts, claim, like, ignoreCase, variables, src)
	}
	r.lists[key] = l
	return l.set, l.facts, l.notes
}

// listKey is everything valueSet reads, each part preceded by its length
// so that no two differ only in where one part ends and the next begins.
func listKey(operator string, claim trust.ClaimKey, like, ignoreCase bool, variables variableMode, src string, texts []string) string {
	b := make([]byte, 0, 64+len(src)+len(operator)+len(claim))
	part := func(s string) {
		b = append(strconv.AppendInt(b, int64(len(s)), 10), ':')
		b = append(b, s...)
	}
	part(operator)
	part(string(claim))
	part(strconv.FormatBool(like) + strconv.FormatBool(ignoreCase) + strconv.Itoa(int(variables)))
	part(src)
	for _, t := range texts {
		part(t)
	}
	return string(b)
}

// outcome is one constraint evaluated for one principal. Every fact that
// kept it from being evaluated is an anomaly, and one is enough to make
// the set Unknown; the facts are independent, so a vacuous operator on a
// key that could not be placed is reported as both. Notes are facts that
// change nothing about the set and are worth a sentence all the same.
// unread is whether the constraint was not read: a fact kept it from
// being evaluated, or its meet with those before it on its claim would
// have cost more of the document's budget than was left. An anomaly of
// the meet itself leaves it read. anyValue is set for a ForAnyValue
// condition evaluated on a multivalued key, whose set is the values one of
// the request's values must take.
type outcome struct {
	claim     trust.ClaimKey
	set       eval.StringSet
	anomalies []trust.Anomaly
	notes     []trust.Anomaly
	unread    bool
	anyValue  bool
}

// keyScope is how a principal reads a condition key.
type keyScope int

const (
	ownClaim        keyScope = iota // prefixed by the principal's own provider: a claim of its token
	identityClaim                   // an AWS principal key on an AWS principal: a claim of the pseudo-issuer
	requestContext                  // an AWS service's key: it describes the request, not the identity
	foreignKey                      // another provider's key: kept as written; no token of this issuer carries it, and a session of an AWS principal may (sessionReading)
	untoldKey                       // the principal's own provider's or another's, which is not known (mayNameProvider)
	unknownProvider                 // a provider's key under the anonymous principal: which provider is not known
	noPrefix                        // no colon at all: not the shape of a context key
	notAName                        // the claim part is not a claim name
)

// identityKeys are the AWS principal keys that describe who the caller is,
// lower-cased. Any other service key describes the request.
var identityKeys = []string{
	"aws:principalarn",
	"aws:principalaccount",
	"aws:principalorgid",
	"aws:principaltype",
	string(ExternalIDClaim),
}

// ExternalIDClaim is the claim this parser files a condition on
// sts:ExternalId under, for an AWS principal: the key lower-cased, as it
// files every key. The caller chooses the value it sends, and it names no
// account.
const ExternalIDClaim trust.ClaimKey = "sts:externalid"

// scope says how the principal reads key, and which claim it names. The
// claim is the folded key, except for the principal's own claims, whose
// name is the part after the provider identifier and the colon.
//
// A prefix that is an identity provider's is a host, which has a dot; an
// AWS service's prefix, aws, sts, iam, saml, ec2, never does. The dot is
// what tells a provider's key, which a token of another provider cannot
// carry, from a service's, which describes the request or the role and
// which this parser does not evaluate. Mistaking a provider's key for a
// service's widens; the reverse put an exact constraint on a claim no
// token carries and rejected every token AWS admits.
func (p principal) scope(key string) (trust.ClaimKey, keyScope) {
	folded := fold(key)
	if claim, own := p.ownClaim(key); own {
		if _, ok := trust.Claim(claim); !ok {
			return trust.ClaimKey(folded), notAName
		}
		return trust.ClaimKey(claim), ownClaim
	}
	switch {
	case !strings.Contains(folded, ":"):
		return trust.ClaimKey(folded), noPrefix
	case p.mayNameProvider(key):
		return trust.ClaimKey(folded), untoldKey
	case IsServiceKey(trust.ClaimKey(folded)):
		if p.awsIdentity() && slices.Contains(identityKeys, folded) {
			return trust.ClaimKey(folded), identityClaim
		}
		return trust.ClaimKey(folded), requestContext
	case p.kind == principalAnyone || p.kind == principalAnyIssuer:
		return trust.ClaimKey(folded), unknownProvider
	}
	return trust.ClaimKey(folded), foreignKey
}

// IsServiceKey reports whether key, as this parser files a condition key,
// is one an AWS service fills rather than a claim of a provider's token:
// its prefix before the colon has no dot, where a provider's is a host.
// Beside the principal keys of an AWS principal, such a key describes the
// request, and this parser does not evaluate it.
func IsServiceKey(key trust.ClaimKey) bool {
	prefix, _, hasColon := strings.Cut(string(key), ":")
	return hasColon && !strings.Contains(prefix, ".")
}

// MayName reports whether a caveat this parser filed under key may stand
// for a constraint on claim of issuer's tokens. A key whose name is not
// known is filed under its name as written: a letter outside ASCII with case
// variants, in the claim or in the provider before it, may be the letter
// AWS reads there, and a policy variable in a key may become any key. The
// caveat says only that a constraint went unread, and a reader asking which
// claim it was on needs the parser's rules for keys, which are these: the
// key is the claim, or spells it under the widest folding AWS could apply,
// or is a key for it, spelled so, of a provider that may be issuer
// (MayBeOne), which has lost a lone slash at its end.
func MayName(key trust.ClaimKey, issuer trust.IssuerRef, claim trust.ClaimKey) bool {
	k := string(key)
	if _, variable := variableReference(k); variable {
		return true
	}
	// A key with no letter beyond ASCII that has case variants names what
	// it spells, case aside, the folding AWS documents, and folding it is
	// free where the widest folding allocates for every letter; a placement
	// asks this of every caveat.
	canon := fold
	if foldsBeyondASCII(k) {
		canon = casefold.Wide
	}
	wanted := canon(string(claim))
	if canon(k) == wanted {
		return true
	}
	name, found := strings.CutSuffix(canon(k), ":"+wanted)
	return found && !ofService(k) && MayBeOne(trust.IssuerRef("https://"+strings.TrimSuffix(name, "/")), trust.IssuerRef(canon(string(issuer))))
}

// providerNotToldWords ends the sentence about a condition key whose provider
// may be the principal's or another (principal.mayNameProvider), and no
// other. AWS forms a provider's keys from its name: "Define condition keys
// using the name of the OIDC provider (token.actions.githubusercontent.com)
// followed by a claim (:aud)"; and of iam:RequestIdentityProviderIssuers,
// whose value is "the same as the resource name in the provider ARN, the
// part after oidc-provider/", it says "The value is not normalized: letter
// case and any trailing slash are kept exactly as they appear in the
// provider URL." Both are on
// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html,
// read 2026-12-22. Neither that page nor those on creating a provider
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_create_oidc.html)
// and on the Condition element
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition.html),
// read the same day, says what a key does that writes the name otherwise: it
// may name the provider's claim, or another's, or nothing, and then the
// condition refuses every token.
const providerNotToldWords = `, so whether the key is of the principal's provider is not known and the claim is not constrained`

// ProviderNotTold reports whether a caveat this parser filed is that of a
// condition on a key of which it is not known whether it is the principal's
// provider's. Such a key may name nothing a request carries, and the
// condition then refuses every token, so a grant that carries the caveat may
// admit nobody, whatever claim the key is of. It is told by how its sentence
// ends, as no other caveat's does.
func ProviderNotTold(c eval.Caveat) bool {
	return strings.HasSuffix(c.Reason, providerNotToldWords)
}

// evaluate decides what one constraint means for one principal. The key,
// the operator and the values are each read on their own, so that every
// fact is stated: a ForAllValues still passes on an absent key whatever
// the key is, and an operator this parser does not model is named even
// when the key beside it has a story of its own. Any fact makes the claim
// Unknown, with every fact as its reason.
func (c constraint) evaluate(p principal, effect trust.Effect, vocabulary ClaimVocabulary, variables variableMode, src string, run *pass) outcome {
	claim, scope := p.scope(c.key)
	quotedKey := strconv.QuoteToASCII(c.key)
	var facts []fact
	var notes []trust.Anomaly
	if c.repeated.message != "" {
		facts = append(facts, fact{c.repeated.what, DuplicateKey, c.operator, c.repeated.message})
	}
	// keyNotKnown is set by a fact that says which key this is is not
	// known: whether AWS documents it is then not known either. values is
	// how the vocabulary read the key, which says whether it may hold
	// several values, and issuer whose key it is.
	keyNotKnown, values, issuer := false, ClaimRead, p.issuer
	if foldsBeyondASCII(c.key) {
		keyNotKnown = true
		facts = append(facts, fact{"folding of " + c.key, trust.Unmodelled, c.key, "the condition key " + quotedKey + " holds a letter outside ASCII with case variants of its own; AWS documents no folding for it, so which key it names is not known and the claim is not constrained"})
	}
	if scope != ownClaim && p.mayOwn(c.key) {
		keyNotKnown = true
		facts = append(facts, fact{"folding of provider " + p.identifier, trust.Unmodelled, c.key, "the condition key " + quotedKey + " is a claim of the Federated principal " + strconv.QuoteToASCII(p.text) + " if AWS folds letters outside ASCII, which no page documents, so which key it names is not known and the claim is not constrained"})
	}
	if reference, ok := variableReference(c.key); ok {
		if variables == variablesLiteral {
			notes = append(notes, trust.Anomaly{Kind: VariableIsLiteral, Claim: claim, Construct: reference, Message: "the condition key " + quotedKey + " holds " + strconv.QuoteToASCII(reference) + ", which is literal text because this document's Version does not resolve policy variables; if a variable was meant, the condition does not do what it looks like it does", Source: src})
		} else {
			keyNotKnown = true
			facts = append(facts, fact{reference, trust.Unmodelled, reference, "the condition key " + quotedKey + " holds the policy variable " + reference + "; AWS documents variables in condition values and the Resource element, not in keys, so which key it names is not known and the claim is not constrained"})
		}
	}
	switch scope {
	case notAName:
		facts = append(facts, fact{string(claim), Malformed, c.key, "the condition key " + quotedKey + " names no claim, so the claim is not constrained"})
	case noPrefix:
		facts = append(facts, fact{string(claim), Malformed, c.key, "the condition key " + quotedKey + " has no provider prefix, so which request value it names is not known and the claim is not constrained"})
	case requestContext:
		if claim == samlRecipientKey {
			facts = append(facts, fact{string(claim), trust.Unmodelled, c.key, "the condition key " + quotedKey + ` is filled from the SAML assertion: AWS says "The value for this key comes from the SAML Recipient field in the assertion, not the Audience field.", and this parser does not read SAML assertions, so the claim is not constrained`})
			break
		}
		facts = append(facts, fact{string(claim), trust.Unmodelled, c.key, "the condition key " + quotedKey + " is a fact about the request, not a claim of the token, so this parser does not evaluate it and the claim is not constrained"})
	case untoldKey:
		facts = append(facts, p.notTold(c.key))
	case foreignKey:
		if p.awsIdentity() {
			values, issuer = sessionReading(c.key, vocabulary)
		}
	case unknownProvider:
		facts = append(facts, fact{string(claim), trust.Unmodelled, c.key, "the condition key " + quotedKey + " is a claim of a provider this statement does not name; with every principal admitted, which provider populates it is not known, so the claim is not constrained"})
	case ownClaim:
		// Which keys AWS fills for the issuer's tokens, and from which
		// claim, the vocabulary knows and this parser does not: a guessed
		// key could be one AWS never fills, and a constraint on it would
		// reject every token.
		name, reading := trust.ClaimKey(""), IssuerNotKnown
		if vocabulary != nil {
			name, reading = vocabulary(p.issuer, string(claim))
		}
		switch {
		case reading == ClaimRead || reading == MultivaluedRead || reading == MultiValuedClaimRead:
			claim, values = name, reading
		case !keyNotKnown && mayBePort(string(claim)):
			// the principal's name, and then what may be the port of a
			// longer one
			claim, facts = trust.ClaimKey(fold(c.key)), append(facts, p.notTold(c.key))
		case reading == KeyNotDocumented:
			if !keyNotKnown {
				facts = append(facts, fact{"key not documented", trust.Unmodelled, c.key, "the condition key " + quotedKey + " is not one AWS documents for the tokens of " + strconv.QuoteToASCII(string(p.issuer)) + ", so whether a request carries it is not known and the claim is not constrained"})
			}
		default:
			facts = append(facts, fact{"vocabulary of " + string(p.issuer) + " unknown", trust.Unmodelled, c.key, "the claim vocabulary of " + strconv.QuoteToASCII(string(p.issuer)) + " is not known to this parser, so the spelling " + strconv.QuoteToASCII(string(claim)) + " of the condition key " + quotedKey + " cannot be reconciled with the token's and the claim is not constrained"})
		}
	}
	op := parseOperator(c.operator)
	on := spellOperator(c.operator) + " on " + spellClaim(claim)
	vacuous := vacuousSentence(on)
	switch {
	case effect == trust.Deny && op.negated:
		// The value a negated Deny names is the one token it does not deny.
		vacuous = on + " passes when the claim is absent, so this Deny denies tokens without the claim as well as every token whose claim does not match the values it names"
	case effect == trust.Deny:
		vacuous = on + " passes when the claim is absent, so this Deny denies tokens without the claim as well as the ones it names"
	}
	switch {
	case !op.recognised:
		facts = append(facts, fact{c.operator, trust.Unmodelled, c.operator, "operator " + on + " is not modelled by this parser, so the claim is not constrained"})
	case op.setPrefix == "ForAllValues", op.ifExists:
		facts = append(facts, fact{c.operator, trust.Unmodelled, c.operator, vacuous})
	case op.setPrefix == "ForAnyValue" && scope == ownClaim && values == MultivaluedRead && (op.base == "StringEquals" || op.base == "StringLike"):
		// AWS's condition operators page gives both as "At least one
		// condition key value in the request must match one of the values
		// in your policy", and its page on multivalued keys adds "For no
		// matching context key or if the key does not exist, the condition
		// returns false". The claim's set is then the values one of the
		// request's values must take, which eval.OneOfItsValues marks so
		// that no meet reads it as the claim's one value, and a request
		// without the key is outside it, as a Term holds a claim it names;
		// in a Deny it is what the statement denies: "For a Deny statement,
		// Match is Denied and No match is Not denied". Two such conditions
		// on one claim are not read: ConditionBlock.read says why.
	case op.setPrefix == "ForAnyValue":
		facts = append(facts, fact{c.operator, trust.Unmodelled, c.operator, on + " compares a set of request values, which this parser does not model, so the claim is not constrained"})
	case op.base == "Null":
		facts = append(facts, fact{c.operator, trust.Unmodelled, c.operator, c.nullMessage(on)})
	case op.base == "StringNotEquals", op.base == "StringNotLike", op.base == "StringNotEqualsIgnoreCase":
		facts = append(facts, fact{c.operator, trust.Unmodelled, c.operator, complementSentence(on)})
	case op.base == "StringEqualsIgnoreCase" && claim != subjectClaim:
		facts = append(facts, fact{c.operator, trust.Unmodelled, c.operator, on + " matches the value in any casing, which this parser cannot express, so the claim is not constrained"})
	case op.base != "StringEquals" && op.base != "StringLike" && op.base != "StringEqualsIgnoreCase":
		facts = append(facts, fact{c.operator, trust.Unmodelled, c.operator, "operator " + on + " is not modelled by this parser, so the claim is not constrained"})
	}
	// A request may carry several values for a key that may hold them, and a
	// constraint that compared one would narrow the set on a guess: no one
	// value meets both StringEquals "authenticated" and StringLike
	// "graph.facebook.com", and a Facebook user's amr carries both values;
	// none meets both StringEquals "sts.amazonaws.com" and StringLike
	// "vault*" on aud, and a Kubernetes service account token may carry both
	// audiences. The fact stands beside whatever else is said of the
	// operator, so that modelling that operator one day cannot make the key
	// exact. Null reads only whether the key is present, and AWS pairs it
	// with set operators on a multivalued key in its own examples.
	if values != ClaimRead && op.setPrefix == "" && op.base != "Null" {
		facts = append(facts, c.severalValues(values, on, issuer))
	}
	modelled := len(facts) == 0
	var set eval.StringSet = eval.None()
	texts, bad, inList := leaves(c.value)
	switch {
	case bad != nil && op.base == "Null":
		// Null reads its own value and has said what it found.
	case bad != nil && inList:
		facts = append(facts, fact{c.operator, Malformed, c.operator, on + " lists " + describe(bad) + " where a string is expected, so the claim is not constrained"})
	case bad != nil:
		facts = append(facts, fact{c.operator, Malformed, c.operator, on + " has a value that is " + describe(bad) + " where a string or a list of strings is expected, so the claim is not constrained"})
	case len(texts) == 0:
		facts = append(facts, fact{c.operator, trust.Unmodelled, c.operator, on + " lists no values; AWS documents no meaning for an empty list, so the claim is not constrained"})
	case modelled:
		kept, emptyNotes := withoutEmptyAudience(texts, p.issuer, claim, op, c.operator, src)
		notes = append(notes, emptyNotes...)
		if len(kept) == 0 {
			// Every value was "" on aud: the claim admits no token.
			break
		}
		var valueFacts []fact
		var valueNotes []trust.Anomaly
		set, valueFacts, valueNotes = run.valueSet(c, kept, claim, op.base == "StringLike", op.base == "StringEqualsIgnoreCase", variables, src)
		facts = append(facts, valueFacts...)
		notes = append(notes, valueNotes...)
	}
	if op.recognised && op.base == "StringEquals" && claim == subjectClaim && bad == nil {
		notes = append(notes, literalWildcards(texts, c.operator, claim, src)...)
	}
	o := outcome{claim: claim, set: set, notes: notes}
	if len(facts) == 0 {
		if op.setPrefix == "ForAnyValue" {
			o.anyValue, o.set = true, eval.OneOfItsValues(set)
		}
		return o
	}
	unknowns := make([]eval.StringSet, len(facts))
	for i, f := range facts {
		o.anomalies = append(o.anomalies, trust.Anomaly{Kind: f.kind, Claim: claim, Construct: f.construct, Message: f.message, Source: src})
		unknowns[i] = eval.Unknown(f.reason)
	}
	o.set = joinAll(unknowns, eval.StringSet.Join)
	return o
}

// severalValues is the fact that keeps a condition without a set prefix on
// a key that may hold several values from being evaluated, in the words of
// why it may: AWS's sentence about the key, the census's about the claim
// of the issuer's tokens AWS reads it from, or, for a key of a provider a
// session came from that the vocabulary does not read, that no sentence is
// known to say it holds one.
func (c constraint) severalValues(values KeyReading, on string, issuer trust.IssuerRef) fact {
	quotedKey := strconv.QuoteToASCII(c.key)
	switch values {
	case IssuerNotKnown, KeyNotDocumented:
		return fact{"key of a session", trust.Unmodelled, c.key, on + " has no set prefix, and the condition key " + quotedKey + " may hold several values in the session of a caller who signed in through that provider, since this parser knows of no sentence that it holds one; what an operator without a set prefix does on several AWS does not document, so the claim is not constrained"}
	case MultivaluedRead:
		return fact{"multivalued key", trust.Unmodelled, c.key, on + " has no set prefix, and AWS documents the condition key " + quotedKey + " as multivalued, which a policy tests with condition set operators; what an operator without one does on such a key AWS does not document, so the claim is not constrained"}
	}
	return fact{"multi-valued claim", trust.Unmodelled, c.key, on + " has no set prefix, and a token of " + strconv.QuoteToASCII(string(issuer)) + " may carry several values in the claim AWS reads the condition key " + quotedKey + " from; how many of them AWS compares, and what an operator without a set prefix does on them, AWS does not document, so the claim is not constrained"}
}

// sessionReading is how a condition key of a sign-in provider is read beside
// an AWS principal, and the issuer of that provider. A caller that is a
// role's session may have signed in through the provider, and its session
// then carries the keys AWS marks so: "Some OIDC federation condition keys
// can be used in the role session to authorize resource access. If the value
// is Yes in the Available in session column, you can use these condition
// keys in policies to define what users are allowed to access in other AWS
// services."
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html,
// read 2026-12-22). amr is Yes on its Default and Amazon Cognito tabs, aud
// on both and on its AWS STS tab, and what may hold several values in a
// token may hold them in the session: "Multivalued context keys require a
// condition set operator."
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-single-vs-multi-valued-context-keys.html,
// read 2026-12-22).
//
// The key is read as the vocabulary reads it for the provider's own tokens.
// One the vocabulary does not read keeps that answer, and may hold several
// values, but for two kinds, which are read as one value. The subject holds
// one in every token: "The "sub" value is a case-sensitive string containing
// a StringOrURI value." (https://www.rfc-editor.org/rfc/rfc7519#section-4.1.2,
// read 2026-12-22). A key AWS says no session carries (outsideSession) is
// absent, and a condition on it admits what it did.
//
// The vocabulary is asked of the provider as written and then in lower case,
// since AWS reads a key in any case and an issuer's path keeps its own. The
// provider ends at the key's first colon: "The URL should not contain a port
// number."
// (https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateOpenIDConnectProvider.html,
// read 2026-12-22). Digits and a second colon after it begin a claim's name
// or, should AWS take a port after all, end a provider's. Which is not known,
// so neither is the key.
func sessionReading(key string, vocabulary ClaimVocabulary) (KeyReading, trust.IssuerRef) {
	provider, name, _ := strings.Cut(key, ":")
	name = fold(name)
	issuer, reading := trust.IssuerRef(""), IssuerNotKnown
	for _, spelled := range []string{provider, fold(provider)} {
		if ref, ok := ProviderIssuer(spelled); ok && vocabulary != nil && reading == IssuerNotKnown {
			issuer = ref
			_, reading = vocabulary(issuer, name)
		}
	}
	if reading == IssuerNotKnown || reading == KeyNotDocumented {
		if trust.ClaimKey(name) == subjectClaim {
			return ClaimRead, issuer
		}
	}
	if outsideSession(fold(provider), name, reading) {
		return ClaimRead, issuer
	}
	return reading, issuer
}

// tabOutsideSession is the keys one tab of AWS's table of OIDC keys answers
// No in its Available in session column. provider is the provider of its
// keys, or, where each tenant has a host of its own, the end every such host
// shares, which begins with a dot.
type tabOutsideSession struct {
	provider string
	keys     []string
}

// defaultOutsideSession is the Default tab's, which AWS gives for every
// provider it has no tab for: "Use this mapping if your IdP is not listed in
// the tab options."
var defaultOutsideSession = []string{"email", "oaud"}

// tabsOutsideSession are the other tabs', for the providers whose keys the
// census does not read as one value: a key it reads so needs no row, as
// GitHub's repository and Google's organization number do not. A tab this
// list does not hold leaves its keys not known, never read as nobody's.
var tabsOutsideSession = []tabOutsideSession{
	{"gitlab.com", []string{"namespace_id", "project_id", "user_id", "user_login", "user_email", "user_access_level", "ref_protected", "pipeline_source", "runner_environment"}},
	{"agent.buildkite.com", []string{"organization_slug", "organization_id", "pipeline_slug", "pipeline_id", "cluster_name", "cluster_id", "build_branch"}},
	{".identity.oraclecloud.com", []string{"rpst_id"}},
	{".tokens.sts.global.api.aws", []string{
		"jti", "aws_account", "source_region", "principal_id", "original_session_exp", "invoked_by", "mfa_present", "mfa_age", "org_id", "ou_path",
		"identity_store_user_id", "identity_store_arn", "ec2_source_instance_arn", "ec2_role_delivery", "ec2_instance_source_vpc", "ec2_instance_source_private_ipv4",
		"lambda_source_function_arn", "glue_credential_issuing_service",
	}},
}

// outsideSession reports whether AWS says no role session carries the key
// name of provider, both lower-cased: "When a claim is not available in
// session, the OIDC condition context key can only be used in a role trust
// policy for the initial AssumeRoleWithWebIdentity authentication."
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html,
// read 2026-12-22). Of a key no tab of the provider's lists, AWS says
// neither, so it is not outside the session. That is so of email and oaud at
// a provider with a tab that leaves them out, as GitLab.com's and the AWS STS
// tab do, or where the vocabulary says AWS does not document them for the
// provider: the Default tab is then not that provider's.
func outsideSession(provider, name string, reading KeyReading) bool {
	provider = strings.TrimSuffix(provider, "/")
	for _, tab := range tabsOutsideSession {
		tenant := strings.HasPrefix(tab.provider, ".") && strings.HasSuffix(provider, tab.provider)
		if tenant || provider == tab.provider {
			return slices.Contains(tab.keys, name)
		}
	}
	return reading != KeyNotDocumented && slices.Contains(defaultOutsideSession, name)
}

// samlRecipientKey is the condition key saml:aud as this parser files it,
// lower-cased. AWS fills it from the SAML assertion, not from the request
// around it: "Except for saml:doc, all the values are derived from the
// SAML assertion", and of this key, "The value for this key comes from the
// SAML Recipient field in the assertion, not the Audience field."
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html).
const samlRecipientKey trust.ClaimKey = "saml:aud"

// subjectClaim is the claim a web identity token names its subject by.
const subjectClaim trust.ClaimKey = "sub"

// literalWildcards is a note for every value on sub that writes a * or a ?
// itself, under StringEquals in any of its forms, where AWS compares the
// value as written: the slip of a StringEquals where StringLike was meant,
// which reads as a pattern and admits the one subject spelled so. AWS's
// condition operators table gives StringEquals as "Exact matching, case
// sensitive", and StringLike as "Case-sensitive matching. The values can
// include multi-character match wildcards (*) and single-character match
// wildcards (?) anywhere in the string."
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html).
// The escapes ${*} and ${?} write the character on purpose, and are not
// read as a slip. The note is held to sub, where a subject's wildcards
// stand for an owner's repositories and branches.
func literalWildcards(texts []string, operator string, claim trust.ClaimKey, src string) []trust.Anomaly {
	var notes []trust.Anomaly
	for _, text := range texts {
		written := replace.All(text, [2]string{"${*}", ""}, [2]string{"${?}", ""})
		var held []string
		for _, w := range []string{"*", "?"} {
			if strings.Contains(written, w) {
				held = append(held, strconv.QuoteToASCII(w))
			}
		}
		if held == nil {
			continue
		}
		notes = append(notes, trust.Anomaly{Kind: WildcardIsLiteral, Claim: claim, Construct: operator, Message: "the value " + strconv.QuoteToASCII(text) + " on " + spellClaim(claim) + ` is compared as written: AWS's condition operators table gives StringEquals as "Exact matching, case sensitive", so each ` + strings.Join(held, " and ") + " it holds is the character, not a wildcard, and the value matches only a " + spellClaim(claim) + " that is exactly this text; StringLike is the operator that reads * and ? as wildcards", Source: src})
	}
	return notes
}

// fact is one reason a constraint could not be evaluated: the Unknown's
// reason, and the anomaly's kind, construct and sentence.
type fact struct {
	reason, kind, construct, message string
}

// valueSet is the set a StringEquals or StringLike lists, or a
// StringEqualsIgnoreCase on sub, each value then in any ASCII letter
// casing: the union of its values, or the facts that keep it from being
// one, and a note for every value AWS reads as literal text where a
// variable may have been meant. A value matched ignoring case that holds
// a letter outside ASCII with case variants of its own keeps it from
// being one, since AWS documents no folding for that letter. A
// pattern that admits every string is a presence test, StringLike passing
// only when the key is present; eval.Glob turns such a pattern into Any
// and a Term drops an Any-valued claim, which would read "present, any
// value" as "absent passes". Presence is not a set of values, so that
// value is Unknown.
func (c constraint) valueSet(texts []string, claim trust.ClaimKey, like, ignoreCase bool, variables variableMode, src string) (eval.StringSet, []fact, []trust.Anomaly) {
	sets := make([]eval.StringSet, 0, len(texts))
	var notes []trust.Anomaly
	for _, text := range texts {
		literal, problem := resolveVariables(text, variables, like)
		if problem.construct != "" {
			return nil, []fact{{problem.construct, trust.Unmodelled, problem.construct, "the value " + strconv.QuoteToASCII(text) + " on " + spellClaim(claim) + " " + problem.message}}, nil
		}
		if reference, ok := variableReference(text); ok && variables == variablesLiteral {
			notes = append(notes, trust.Anomaly{Kind: VariableIsLiteral, Claim: claim, Construct: reference, Message: "the value " + strconv.QuoteToASCII(text) + " on " + spellClaim(claim) + " holds " + strconv.QuoteToASCII(reference) + ", which is literal text because this document's Version does not resolve policy variables; if a variable was meant, the condition does not do what it looks like it does", Source: src})
		}
		switch {
		case like:
			sets = append(sets, eval.Glob(literal))
		case ignoreCase && foldsBeyondASCII(literal):
			return nil, []fact{{c.operator, trust.Unmodelled, c.operator, "the value " + strconv.QuoteToASCII(text) + " on " + spellClaim(claim) + " holds a letter outside ASCII with case variants of its own; AWS documents no folding for it, so which values " + spellOperator(c.operator) + " matches is not known and the claim is not constrained"}}, notes
		case ignoreCase:
			sets = append(sets, eval.IgnoringCase(literal))
		default:
			sets = append(sets, eval.Exact(literal))
		}
	}
	set := joinAll(sets, eval.StringSet.Join)
	if set.IsTop() {
		return nil, []fact{{c.operator, trust.Unmodelled, c.operator, presenceSentence(c.operator, claim)}}, notes
	}
	return set, nil, notes
}

// audienceClaim is the claim a web identity token names its audience by.
const audienceClaim trust.ClaimKey = "aud"

// The built-in providers AWS reads without an IAM OpenID Connect provider,
// normalised: "If you are using an OIDC identity provider from either
// Google, Facebook, or Amazon Cognito, do not create a separate IAM
// identity provider"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_create_oidc.html),
// and Login with Amazon is the fourth built-in provider.
const (
	poolIssuer      trust.IssuerRef = "https://cognito-identity.amazonaws.com"
	googleBuiltIn   trust.IssuerRef = "https://accounts.google.com"
	facebookBuiltIn trust.IssuerRef = "https://graph.facebook.com"
	amazonBuiltIn   trust.IssuerRef = "https://www.amazon.com"
)

// emptyAudience is why AWS accepts no token of issuer whose audience is
// "", or "" when no AWS page read says so. For an issuer read through an
// IAM OpenID Connect provider, a token's audience must match one of the
// provider's client IDs, and the ClientIDList of
// CreateOpenIDConnectProvider, in the IAM API reference, gives each as 1
// to 255 characters long. For an identity pool's token, aud is the pool's
// ID, which Cognito's GetId API reference gives as "Minimum length of 1.
// Maximum length of 55. Pattern: [\w-]+:[0-9a-f-]+". Google, Facebook and
// Amazon have no client ID list in IAM, and no AWS page read rules out an
// empty audience for them, so there "" stays a value. This rests on the
// documented lengths. A provider with no client ID at all can be made:
// tried on AWS with GitHub's tokens on 2026-12-25, it let none of them in.
func emptyAudience(issuer trust.IssuerRef) string {
	switch {
	case issuer == poolIssuer:
		return `an identity pool's token carries the pool's ID as its audience, and AWS gives an IdentityPoolId as 1 to 55 characters matching [\w-]+:[0-9a-f-]+`
	case !strings.HasPrefix(string(issuer), "https://"), issuer == googleBuiltIn, issuer == facebookBuiltIn, issuer == amazonBuiltIn:
		return ""
	}
	return "a token's audience must match a client ID of the role's OpenID Connect provider, and AWS gives a client ID as 1 to 255 characters long"
}

// withoutEmptyAudience is texts without "", and a note that says why, when
// they are the values a plain StringEquals or StringLike lists on aud for
// an issuer whose every audience emptyAudience shows to be at least one
// character long: "" matches no token AWS accepts, so beside other values
// it is left out, and alone it admits nothing, read exactly. Every other
// operator, a set prefix or IfExists, and every other claim, oaud and sub
// among them, keep "" as a value or say why they are not evaluated.
func withoutEmptyAudience(texts []string, issuer trust.IssuerRef, claim trust.ClaimKey, op operator, operatorText, src string) ([]string, []trust.Anomaly) {
	if claim != audienceClaim || op.setPrefix != "" || op.ifExists || (op.base != "StringEquals" && op.base != "StringLike") || !slices.Contains(texts, "") {
		return texts, nil
	}
	why := emptyAudience(issuer)
	if why == "" {
		return texts, nil
	}
	kept := slices.DeleteFunc(slices.Clone(texts), func(t string) bool { return t == "" })
	return kept, []trust.Anomaly{{Kind: EmptyAudience, Claim: claim, Construct: operatorText, Message: `the value "" on ` + spellClaim(claim) + " matches no token AWS accepts: " + why + ", so the value matches nothing", Source: src}}
}

// presenceSentence is what this parser says of a pattern list on claim that
// admits every string: the condition passes whenever the claim is present,
// whatever its value, and a set of values cannot say so.
func presenceSentence(operator string, claim trust.ClaimKey) string {
	return spellOperator(operator) + " on " + spellClaim(claim) + " matches every value but only when the claim is present, which this parser cannot express, so the claim is not constrained"
}

// vacuousSentence is what this parser says, for an Allow, of a condition
// that passes when the claim is absent: an operator with the IfExists
// suffix or the ForAllValues prefix.
func vacuousSentence(on string) string {
	return on + " passes when the claim is absent, so it does not restrict what it looks like it restricts"
}

// complementSentence is what this parser says of StringNotEquals,
// StringNotLike and StringNotEqualsIgnoreCase: each admits every value but
// the ones it lists, and passes when the claim is absent.
func complementSentence(on string) string {
	return on + " admits every value but the ones listed and passes when the claim is absent; this parser does not model complements, so the claim is not constrained"
}

// nullSentence is what this parser says of a Null condition whose value is
// "true", which passes only when the claim is absent, or "false", which
// passes whenever it is present, whatever value it holds.
func nullSentence(on, polarity string) string {
	if polarity == "true" {
		return on + ` is "true": the claim must be absent, which this parser cannot express, so the claim is not constrained`
	}
	return on + ` is "false": the claim must be present, which this parser cannot express, so the claim is not constrained`
}

// AsksNoParticularValue reports whether a caveat this parser filed for an
// Allow is one it files for a condition a caller meets by sending no value
// for the claim the caveat is filed under, or a value of its own choosing,
// and which so asks for no value in particular: a StringLike whose values
// admit every string, as "*" does, which passes whenever the claim is
// present; an operator with the IfExists suffix or the ForAllValues
// prefix, and StringNotEquals, StringNotLike and StringNotEqualsIgnoreCase,
// each of which passes when the claim is absent; and Null, which passes
// when the claim is absent for "true", and for "false" whenever it holds
// any value. Every other caveat is not one and says nothing of what the
// claim may hold: ForAnyValue, which fails when the claim is absent; a
// Null of neither value; an operator this parser does not model; and a
// StringLike that lists no values. A condition beside it on the same claim
// may still ask for a value, and the claim's set in the term says so.
func AsksNoParticularValue(c eval.Caveat) bool {
	text, _, found := strings.Cut(c.Reason, " on "+spellClaim(c.Claim)+" ")
	op := parseOperator(text)
	if !found || !op.recognised {
		return false
	}
	on := text + " on " + spellClaim(c.Claim)
	switch {
	case op.setPrefix == "ForAllValues", op.ifExists:
		return c.Reason == vacuousSentence(on)
	case op.setPrefix != "":
		return false
	case op.base == "StringLike":
		return c.Reason == presenceSentence(text, c.Claim)
	case op.base == "Null":
		return c.Reason == nullSentence(on, "true") || c.Reason == nullSentence(on, "false")
	case op.base == "StringNotEquals", op.base == "StringNotLike", op.base == "StringNotEqualsIgnoreCase":
		return c.Reason == complementSentence(on)
	}
	return false
}

// Condition is one key under one operator as a statement writes it: the
// operator and the key as they are spelt there, and the values listed, in
// the statement's order, a value written alone being a list of one. A value
// that is not a string is written as its text: a number as written, a
// boolean as true or false, null as null, and a list or an object, which
// the IAM grammar does not allow there, as its JSON exactly as written.
type Condition struct {
	Operator, Key string
	Values        []string
}

// request is, for the face p of a statement's principal, the claims under
// which this parser files each of the statement's condition keys that
// describes the request rather than who makes it, the ones its note calls a
// fact about the request: a service's key, beside a provider's token or an
// AWS principal, except the keys that say who an AWS principal is. A claim
// filed under the issuer's own prefix is the token's, whatever its name
// holds, so the same text written alone and under the prefix are told
// apart here, where the key is still whole.
func (cs ConditionBlock) request(p principal) []trust.ClaimKey {
	var out []trust.ClaimKey
	for _, c := range cs.constraints {
		if claim, scope := p.scope(c.key); scope == requestContext && !slices.Contains(out, claim) {
			out = append(out, claim)
		}
	}
	return out
}

// valuesWritten is what a condition lists, as Condition gives it.
func valuesWritten(v *value) []string {
	if v.kind != kindArray {
		return []string{valueText(v)}
	}
	out := make([]string, len(v.items))
	for i, item := range v.items {
		out[i] = valueText(item)
	}
	return out
}

// valueText is one value as Condition gives it.
func valueText(v *value) string {
	switch v.kind {
	case kindString, kindNumber:
		return v.text
	case kindBool:
		return strconv.FormatBool(v.boolean)
	case kindNull:
		return "null"
	}
	return string(v.bytes())
}

// nullMessage says which way a Null condition reads. AWS documents the
// value as the JSON string "true" or "false"; a JSON boolean is read here
// the same way, so nothing rests on whether AWS accepts one. A one-element list holds its element's polarity.
func (c constraint) nullMessage(on string) string {
	v := c.value
	if v.kind == kindArray && len(v.items) == 1 {
		v = v.items[0]
	}
	polarity := ""
	switch v.kind {
	case kindBool:
		polarity = strconv.FormatBool(v.boolean)
	case kindString:
		polarity = v.text
	}
	if polarity == "true" || polarity == "false" {
		return nullSentence(on, polarity)
	}
	return on + " has the value " + quoteOrDescribe(c.value) + `, which is neither "true" nor "false", so the claim is not constrained`
}

// quoteOrDescribe quotes a string value and describes any other, for a
// sentence about the value AWS would compare.
func quoteOrDescribe(v *value) string {
	if v.kind == kindString {
		return strconv.QuoteToASCII(v.text)
	}
	return describe(v)
}

// spellOperator is how a sentence names an operator: one AWS documents is
// spelled as AWS spells it, and any other spelling is quoted, so that an
// empty or a lookalike name is visible rather than a blank.
func spellOperator(text string) string {
	if parseOperator(text).recognised {
		return text
	}
	return strconv.QuoteToASCII(text)
}

// spellClaim is how a sentence names a claim: bare when it is printable
// ASCII with no space, quoted otherwise, for the same reason.
func spellClaim(claim trust.ClaimKey) string {
	for _, r := range claim {
		if r <= ' ' || r > '~' {
			return strconv.QuoteToASCII(string(claim))
		}
	}
	return string(claim)
}

// operator is a condition operator name taken apart: at most one set
// prefix, the IfExists suffix, and between them a base operator AWS
// documents, each exactly as AWS spells it. Any other spelling is not an
// operator at all, and the sentences that assert what an operator does on
// an absent key are owed only to one that exists. A negated operator,
// StringNotEquals, ArnNotLike, NotIpAddress, matches every value but the
// ones listed; the documented operators spell that with Not and no other
// documented operator holds the word.
type operator struct {
	recognised bool
	setPrefix  string
	base       string
	ifExists   bool
	negated    bool
}

// documentedOperators are the condition operators the operators page
// lists. The suffix goes on any of them but Null, which the page says
// takes none.
var documentedOperators = []string{
	"StringEquals", "StringNotEquals", "StringEqualsIgnoreCase", "StringNotEqualsIgnoreCase", "StringLike", "StringNotLike",
	"NumericEquals", "NumericNotEquals", "NumericLessThan", "NumericLessThanEquals", "NumericGreaterThan", "NumericGreaterThanEquals",
	"DateEquals", "DateNotEquals", "DateLessThan", "DateLessThanEquals", "DateGreaterThan", "DateGreaterThanEquals",
	"Bool", "BinaryEquals", "IpAddress", "NotIpAddress",
	"ArnEquals", "ArnLike", "ArnNotEquals", "ArnNotLike",
	"Null",
}

func parseOperator(text string) operator {
	var op operator
	for _, prefix := range []string{"ForAllValues", "ForAnyValue"} {
		if strings.HasPrefix(text, prefix+":") {
			op.setPrefix = prefix
			text = strings.TrimPrefix(text, prefix+":")
			break
		}
	}
	if strings.HasSuffix(text, "IfExists") {
		op.ifExists = true
		text = strings.TrimSuffix(text, "IfExists")
	}
	op.base = text
	op.recognised = slices.Contains(documentedOperators, text) && !(op.ifExists && text == "Null")
	op.negated = op.recognised && strings.Contains(text, "Not")
	return op
}

// variableProblem is why a value holding "${" could not be read as a
// literal: construct names what was met, message finishes the sentence.
type variableProblem struct {
	construct string
	message   string
}

// resolveVariables turns a value into the literal AWS compares, or says
// why it cannot. Under the 2012 language the predefined ${*}, ${?} and ${$}
// stand for the characters they name; under StringLike a literal * or ?
// is a character eval.Glob cannot express, so that value is Unknown. Any
// other reference is a policy variable, resolved per request.
func resolveVariables(text string, variables variableMode, like bool) (string, variableProblem) {
	if !strings.Contains(text, "${") {
		return text, variableProblem{}
	}
	switch variables {
	case variablesLiteral:
		return text, variableProblem{}
	case variablesUncertain:
		return "", variableProblem{"${", `holds "${", and whether this document's Version reads it as a policy variable is not known, so the claim is not constrained`}
	}
	var b strings.Builder
	rest := text
	for {
		i := strings.Index(rest, "${")
		if i < 0 {
			b.WriteString(rest)
			return b.String(), variableProblem{}
		}
		b.WriteString(rest[:i])
		rest = rest[i:]
		j := strings.Index(rest, "}")
		if j < 0 {
			return "", variableProblem{"${", `holds an unterminated "${", which this parser cannot read, so the claim is not constrained`}
		}
		reference := rest[:j+1]
		rest = rest[j+1:]
		switch reference {
		case "${*}", "${?}":
			if like {
				return "", variableProblem{reference, "holds the escaped wildcard " + reference + " under StringLike, which this parser cannot express, so the claim is not constrained"}
			}
			b.WriteByte(reference[2])
		case "${$}":
			b.WriteByte('$')
		default:
			return "", variableProblem{reference, "holds the policy variable " + reference + ", which is resolved per request, so the claim is not constrained"}
		}
	}
}

// fold lower-cases ASCII letters and nothing else. It is the folding AWS
// documents for context key names by example, aws:SourceIP for
// AWS:SourceIp, and the one this parser applies to keys and to action
// names. strings.ToLower would also fold U+212A KELVIN SIGN onto k, and a
// key is handed to the vocabulary as nearly as written.
func fold(s string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}

// foldsBeyondASCII reports whether s holds a letter outside ASCII with
// case variants of its own: a long s, a Kelvin sign, an umlaut, a dotless
// i, a ligature. Whether AWS folds such a letter onto another spelling is
// not documented, and a parser that folded it would claim AWS does while
// one that did not would claim AWS does not; either guess is the narrow
// direction on one of two documents that differ by that letter. A key
// holding one is Unknown.
func foldsBeyondASCII(s string) bool { return strings.ContainsFunc(s, foldableBeyondASCII) }

// foldableBeyondASCII reports whether r is the letter foldsBeyondASCII
// looks for: outside ASCII, with case variants of its own. Which letters
// have them is read from the engine's own case folding tables, never from
// the toolchain's, whose Unicode version moves with the compiler.
func foldableBeyondASCII(r rune) bool { return r >= utf8.RuneSelf && casefold.HasVariants(r) }

// joinAll folds items with join as a balanced tree. Join renormalises its
// result, so a left fold over n values renormalises n lists of growing
// length, cubic for a union of Exacts: 4,000 values took over a minute.
// The balanced fold renormalises each value about log n times, and the
// result is the same, because Join is associative and commutative and
// the normal form is canonical. items must not be empty.
func joinAll[T any](items []T, join func(T, T) T) T {
	for len(items) > 1 {
		merged := make([]T, 0, (len(items)+1)/2)
		for i := 0; i < len(items); i += 2 {
			if i+1 < len(items) {
				merged = append(merged, join(items[i], items[i+1]))
			} else {
				merged = append(merged, items[i])
			}
		}
		items = merged
	}
	return items[0]
}

// withCaveats declares every caveat on the set. WithCaveat re-sorts the
// set's list on each call, so a loop over the caveats of a block with
// thousands of unevaluated keys is quadratic in the block; the caveats
// are carried on empty sets and joined as a balanced tree instead.
func withCaveats(s eval.AdmittedSet, caveats []eval.Caveat) eval.AdmittedSet {
	if len(caveats) == 0 {
		return s
	}
	carriers := make([]eval.AdmittedSet, len(caveats))
	for i, c := range caveats {
		carriers[i] = eval.Nothing().WithCaveat(c)
	}
	return s.Join(joinAll(carriers, eval.AdmittedSet.Join))
}

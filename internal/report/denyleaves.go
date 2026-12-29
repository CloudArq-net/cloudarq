package report

import (
	"slices"
	"strconv"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/registry"
	"github.com/CloudArq-net/cloudarq/internal/ring"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// What the Denies of a policy do to its grants of AWS principals. The
// parser applies a Deny only where it reads it whole, and reads
// no negated operator, so a Deny on "*" refusing every caller whose
// aws:PrincipalAccount is not one account is not applied, and the Allow of
// any AWS principal beside it was read as anyone on AWS, exactly. A Deny
// that spares AWS principals by negated conditions on the tenancy claims
// alone is read here for what it spares (ring.Facts.Spared), which pins
// them as a condition of the Allow's own would; one known to leave nearly
// every caller (fewRefused) takes nothing away; any other Deny that may
// refuse every AWS principal and was not read whole, and one read exactly
// by patterns that may leave a few accounts, leaves an alternative nothing
// pins not known (ring.Facts.DeniedUnread), never anyone on AWS.
// Both are read from what a grant keeps in an answer, so that an answer
// marked again says them again (denialsAgain).

// denyRead is a Deny grant of a policy as awsDenials reads it: its number,
// its statement, its issuer, the terms it refuses, none where the parser
// did not read it exactly, whether it did, its notes, which say whether it
// is the face of "*" for AWS principals or for no issuer (aws.AnyPrincipal)
// and what of its statement was not read, the conditions it did not read as
// unreadOf writes them, and whether its statement is one the parser reads
// whole as sparing AWS principals (aws.Statement.SparesAWSPrincipals), which
// an answer does not keep.
type denyRead struct {
	number, statement int
	issuer            trust.IssuerRef
	refused           []eval.Term
	exact             bool
	notes             []Note
	unread            []string
	whole             bool
}

// denials is what the Denies of a policy do to its grants of AWS
// principals: each that spares them by alternatives alone, once for its
// statement, by the number of its grant on the AWS face of "*"; whether
// another that may refuse every AWS principal was not read whole; and the
// terms the ones read exactly refuse, which narrow a grant as far as its
// own term says (facts).
type denials struct {
	spared  []ring.Spared
	unread  bool
	refused []eval.Term
	tokens  []tokenDeny
}

// tokenDeny is a Deny that refuses every token of its issuer but those of
// the owners it names (ring.SparesOwners), by the number of its grant, and
// whether it names them, or an enterprise or a repository by its number.
type tokenDeny struct {
	number int
	issuer trust.IssuerRef
	named  bool
}

// awsDenials reads the Denies of a policy as denials. One read exactly is
// applied where it refuses a population whole (refuserOf), and otherwise
// where it may leave a few accounts (facts). One a condition of which is known
// to fail for nearly every caller (fewRefused) leaves them, whatever stands
// beside it: "All context keys in a condition element block must resolve to
// true to invoke the desired Allow or Deny effect."
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-logic-multiple-context-keys-or-values.html,
// read 22 December 2026). That is not said of one with an anomaly beyond
// those of its conditions and the one that it is not applied, as of a
// NotPrincipal or a member not modelled, nor where a key or an operator is
// written twice, since the copy deployed may be another. One of a few
// addresses (addressesRefused) leaves them too, where all such Denies on "*"
// together do (mostRefused), since enough of them side by side could refuse
// every address. Any other not read whole may refuse every caller but a few:
// the AWS face of "*", which spares by alternatives (spares) or by what
// nothing read; and a principal the parser could not read, as NotPrincipal,
// which "names who is excluded rather than who is admitted" and is filed
// under no issuer. The face of "*" for no issuer is the one for AWS services
// and identity providers' tokens, beside the AWS face of the same statement,
// and refuses no AWS principal the AWS face does not. A Deny on one account
// or principal refuses none outside it, which leaves anyone on AWS.
func awsDenials(denies []denyRead) (out denials) {
	seen := map[int]bool{}
	var addresses uint64
	for _, d := range denies {
		anyone, beside := false, 0
		for _, n := range d.notes {
			switch {
			case n.Anomaly == aws.AnyPrincipal:
				anyone = true
			case n.Anomaly == aws.DuplicateKey, n.Anomaly != "" && n.Claim == "":
				beside++
			}
		}
		if d.issuer != "" && d.issuer != aws.AWSPrincipalIssuer {
			// a Deny on another account's provider, or on one spelled
			// otherwise, has a note saying so beside the one that it is not
			// applied
			if alternatives, ok := spares(d); ok && beside < 2 {
				facts, _ := registry.Facts(d.issuer)
				if leaves, named := ring.SparesOwners(d.issuer, facts, alternatives); leaves {
					out.tokens = append(out.tokens, tokenDeny{d.number, d.issuer, named})
				}
			}
			continue
		}
		few, refused := false, uint64(0)
		for _, condition := range d.unread {
			if n, ok := addressesRefused(condition); ok {
				few, refused = true, n
			}
		}
		switch {
		case d.exact && d.issuer == aws.AWSPrincipalIssuer:
			out.refused = append(out.refused, d.refused...)
		case d.exact, beside < 2 && slices.ContainsFunc(d.unread, fewRefused):
		case few && beside < 2 && anyone:
			addresses += refused
		case d.issuer == aws.AWSPrincipalIssuer && anyone:
			alternatives, ok := spares(d)
			if !ok {
				out.unread = true
				continue
			}
			if !seen[d.statement] {
				seen[d.statement] = true
				out.spared = append(out.spared, ring.Spared{Number: d.number, Alternatives: alternatives})
			}
		case d.issuer == "" && !anyone:
			out.unread = true
		}
	}
	out.unread = out.unread || addresses > mostRefused
	return out
}

// mostRefused is the most IPv4 addresses the Denies on "*" of a policy may
// name between them and be known to leave callers of every account: one
// sixteenth of IPv4, as many as sixteen /8 blocks hold.
const mostRefused = 1 << 28

// addressesRefused reads a condition of a Deny, as unreadOf writes it, that
// names a few of the addresses a call may come from: n is how many IPv4
// addresses its blocks hold, one in two blocks counted twice. ok is false for
// any other condition.
//
// It is IpAddress on aws:SourceIp, "the requester's IP address" (the global
// condition keys page,
// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html).
// The caller picks the address it calls from, so a Deny of some of them holds
// out nobody who can call from another. The key is in the request "except
// when the requester uses a VPC endpoint to make the request" (the same
// page), so IfExists refuses the calls through one besides, and no other call
// more.
//
// Every value is an address or a block of them, "in the standard CIDR
// format", and "If you specify an IP address without the associated routing
// prefix, IAM uses the default prefix value of /32." (the condition operators
// page,
// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html).
// One that is neither, as a pattern or a policy variable, settles nothing.
//
// An IPv4 block is of eight bits or more, and awsDenials holds what all the
// Denies name to mostRefused. That is more than they refuse where blocks
// overlap, never less, and leaves fifteen sixteenths of IPv4, most of them
// public. An IPv6 block is of eight bits or more too, and refuses no call
// from an IPv4 address outside ::/8, where IPv6 writes the IPv4 addresses
// (::ffff:0:0/96, https://www.rfc-editor.org/rfc/rfc4291#section-2.5.5): no
// page says whether AWS matches one so.
//
// The values are read here and not by net/netip, which adds three thousand
// bytes to the engine a browser loads.
//
// The pages were read 22 December 2026.
func addressesRefused(condition string) (n uint64, ok bool) {
	operator, rest, _ := strings.Cut(condition, " ")
	list, address := strings.CutPrefix(rest, "aws:sourceip ")
	if !address || operator != "ipaddress" && operator != "ipaddressifexists" {
		return 0, false
	}
	values, _ := quotedList(list)
	for _, v := range values {
		address, prefix, found := strings.Cut(v, "/")
		if !found {
			prefix = "32"
		}
		bits, err := strconv.ParseUint(prefix, 10, 8)
		if err != nil || prefix[0] == '0' {
			return 0, false
		}
		if groups := strings.Split(address, "."); len(groups) == 4 {
			if bits < 8 || bits > 32 || slices.ContainsFunc(groups, func(g string) bool {
				_, err := strconv.ParseUint(g, 10, 8)
				return err != nil || len(g) > 1 && g[0] == '0'
			}) {
				return 0, false
			}
			n += 1 << (32 - bits)
			continue
		}
		before, after, short := strings.Cut(address, "::")
		groups := strings.Split(before, ":")
		first, _ := strconv.ParseUint(groups[0], 16, 16)
		if short && after != "" {
			groups = append(groups, strings.Split(after, ":")...)
		}
		if bits < 8 || bits > 128 || first < 1<<8 || len(groups) > 8 || (len(groups) == 8) == short || slices.ContainsFunc(groups, func(g string) bool {
			_, err := strconv.ParseUint(g, 16, 16)
			return err != nil || len(g) > 4
		}) {
			return 0, false
		}
	}
	return n, len(values) > 0
}

// spares are the alternatives a Deny not read whole spares AWS principals
// by, read from the conditions it did not read, each one aws.SpareOf reads
// and whose values constraintOf reads, so that the how line can say them
// (sparedHow): every condition, where its statement is one the parser
// reads whole as sparing (denyRead.whole). ok is false for any other Deny,
// and for one an answer kept with conditions this build does not write.
func spares(d denyRead) ([]aws.Spare, bool) {
	if !d.whole || len(d.unread) == 0 {
		return nil, false
	}
	var out []aws.Spare
	for _, entry := range d.unread {
		operator, rest, _ := strings.Cut(entry, " ")
		key, values, _ := strings.Cut(rest, " ")
		texts, ok := quotedList(values)
		var s aws.Spare
		if ok {
			if d.issuer == "" || d.issuer == aws.AWSPrincipalIssuer {
				s, ok = aws.SpareOf(operator, key, texts)
			} else {
				s, ok = aws.TokenSpareOf(d.issuer, operator, key, texts)
			}
		}
		if ok {
			_, err := constraintOf(s.Values)
			ok = err == nil
		}
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

// fewRefused reports whether a condition of a Deny, as unreadOf writes it, is
// known to fail on the calls of nearly every AWS principal: a caller of any
// account it does not name that calls over TLS and carries no tag meets none
// of these four. Any other condition is not known to fail so, but for one of
// a few addresses, which is counted beside the others (addressesRefused).
//
// Bool or BoolIfExists on aws:SecureTransport, false alone: "Use this key to
// check whether the request was sent using TLS.", "This key is always
// included in the request context." (the global condition keys page,
// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html),
// and STS's endpoints are listed under the protocol HTTPS
// (https://docs.aws.amazon.com/general/latest/gr/sts.html).
//
// StringNotLike on aws:PrincipalAccount of a pattern every account id meets:
// the key is in the request "for all requests" (the global condition keys
// page).
//
// StringEquals or StringEqualsIgnoreCase on aws:PrincipalTag/ and a tag, with
// values, none empty and none holding a wildcard or a policy variable: the
// key is in the request "if the principal is using an IAM user with attached
// tags" or "an IAM role with attached tags or session tags" (the same page),
// and where a key "is not present in the request context, the values do not
// match and the condition is false" (the condition operators page,
// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html).
//
// ArnLike, ArnEquals or StringEqualsIgnoreCase of values that each name one
// account or one organisation (aws.TenantOfValue): "Each of the six
// colon-delimited components of the ARN is checked separately" (the condition
// operators page), so an ARN whose fifth is an account's id matches that
// account's ARNs alone, whatever wildcards the others hold.
//
// The pages were read 22 December 2026.
func fewRefused(condition string) bool {
	switch condition {
	case `bool aws:securetransport ["false"]`, `boolifexists aws:securetransport ["false"]`, `stringnotlike aws:principalaccount ["*"]`, `stringnotlike aws:principalaccount ["????????????"]`:
		return true
	}
	operator, rest, _ := strings.Cut(condition, " ")
	switch operator {
	case "arnlike", "arnequals", "stringequalsignorecase":
		key, list, _ := strings.Cut(rest, " ")
		if values, _ := quotedList(list); len(values) > 0 && !slices.ContainsFunc(values, func(v string) bool {
			_, one := aws.TenantOfValue(trust.ClaimKey(key), v)
			return !one
		}) {
			return true
		}
	}
	operator, tag, _ := strings.Cut(condition, " aws:principaltag/")
	return (operator == "stringequals" || operator == "stringequalsignorecase") &&
		!strings.ContainsAny(tag, "*?$") && !strings.Contains(tag, `""`) && !strings.Contains(tag, "[]")
}

// denials is awsDenials of a policy read: its Deny grants with the
// conditions each did not read, and whether its statement is read whole
// as sparing AWS principals.
func (r *reading) denials() denials {
	var denies []denyRead
	for j, d := range r.grants {
		if d.Effect != trust.Deny {
			continue
		}
		s := r.statements[j]
		read := denyRead{number: j + 1, statement: s, issuer: d.Issuer, refused: d.Admits.Terms(), exact: d.Exact(), notes: ownNotes(d)}
		if unread, _, found := r.read.Unread(s, r.written[j], d.Issuer); found {
			read.unread = unreadOf(unread)
		}
		if d.Issuer == aws.AWSPrincipalIssuer {
			read.whole = r.doc.Statements[s].SparesAWSPrincipals()
		} else {
			read.whole = r.doc.Statements[s].SparesTokens(d.Issuer)
		}
		denies = append(denies, read)
	}
	return awsDenials(denies)
}

// denialsAgain is awsDenials of a policy as an answer kept it: its Deny
// grants, each with the conditions it kept as not read, the notes that say
// whether its principal is "*", and the terms it refuses, which grants, the
// kept ones read again, hold. Whether a statement is read whole as sparing
// is not in what a grant keeps of it, since a condition it read is not
// kept: the caption of the Deny read so says it (sparesCaption), and settle
// says it again from the same reading (settledAgain), so a caption that
// does not hold of the grant is declined.
func denialsAgain(kept []Grant, grants []trust.Grant) denials {
	var denies []denyRead
	for i, g := range kept {
		if g.Effect != string(trust.Deny) {
			continue
		}
		denies = append(denies, denyRead{number: g.Number, statement: g.Statement, issuer: trust.IssuerRef(g.Issuer), refused: grants[i].Admits.Terms(), exact: g.Exact, notes: g.Notes, unread: g.Unread, whole: g.Caption == sparesCaption || g.Caption == tokensCaption})
	}
	return awsDenials(denies)
}

// pinnedByDenies reports whether a population of a placement was read
// beside the Denies of its policy that spare AWS principals
// (ring.Population.SparedBy). Its place then follows from those Denies, not
// from what the grant's own statement was read to admit, so the statement's
// sentence does not say its set, widened to everything, is placed exactly
// (placedUnread): who the statement itself admits is not known
// (unknownWho). Whether such a place is exact turns on the owners declared
// (an account a Deny leaves beside an Organization declared is not known),
// which a re-mark moves without the statement's words, so a sentence that
// followed it would not be said again.
func pinnedByDenies(placement ring.Placement) bool {
	return slices.ContainsFunc(placement.Populations, func(pop ring.Population) bool { return len(pop.SparedBy) > 0 })
}

// sparing reports whether the grant numbered number is a Deny awsDenials
// reads as sparing AWS principals, or as sparing the owners of tokens.
func (d denials) sparing(number int) bool {
	return slices.ContainsFunc(d.spared, func(s ring.Spared) bool { return s.Number == number }) ||
		slices.ContainsFunc(d.tokens, func(t tokenDeny) bool { return t.number == number })
}

// holding are the numbers of the Denies, of those that spare AWS principals,
// whose every value settles an account or an organisation, as the rings read
// it: those they hold the callers of an Allow to. One with a value that
// settles none, as a pattern over the account, pins nobody.
func holding(denies []ring.Spared) (out []int) {
	for _, d := range denies {
		if !slices.ContainsFunc(d.Alternatives, func(alt aws.Spare) bool {
			return tenantsHeld(eval.Term{alt.Claim: alt.Values}, aws.ScopeNamedBy(alt.Claim)) == nil
		}) {
			out = append(out, d.Number)
		}
	}
	return out
}

// sparesCaption is the caption of a Deny read as sparing AWS principals by
// their account, ARN or Organization alone (placed.spares): the parser
// applies no negated condition, and the rings read what it spares as a
// condition of each Allow of AWS principals beside it.
const sparesCaption = "A Deny subtracts from what the Allow statements admit: this one refuses every AWS principal but those its conditions spare, and the rings read those conditions as an Allow's own."

// tokensCaption is sparesCaption for a Deny read as sparing a provider's
// tokens by the owners it names, or by the number of an enterprise or of a
// repository.
const tokensCaption = "A Deny subtracts from what the Allow statements admit: this one refuses every token but those its conditions name."

// facts sets, on the facts of a grant, what the Denies of its policy do to
// it: of a grant of a provider's tokens, whether one leaves only the owners
// it names; a Deny is told nothing. On AWS principals, Denies read exactly leave anyone on AWS anyone on AWS where they
// leave callers of accounts spread over every id
// (aws.LeavesEveryOtherAccount); where they may not, as by patterns that
// match every account id but one, whom they leave is not read, as beside a
// Deny not read whole.
func (d denials) facts(facts *ring.Facts, g trust.Grant) {
	if g.Effect == trust.Deny {
		return
	}
	if g.Issuer != aws.AWSPrincipalIssuer {
		facts.DeniedUnread = slices.ContainsFunc(d.tokens, func(t tokenDeny) bool { return t.issuer == g.Issuer })
		facts.OwnersUnnamed = facts.DeniedUnread && !slices.ContainsFunc(d.tokens, func(t tokenDeny) bool { return t.issuer == g.Issuer && t.named })
		return
	}
	facts.Spared = d.spared
	facts.DeniedUnread = d.unread || slices.ContainsFunc(g.Admits.Terms(), func(term eval.Term) bool { return !aws.LeavesEveryOtherAccount(term, d.refused) })
}

// wayOut is what one Deny of a policy that spares AWS principals
// (ring.Spared) leaves to the callers of one alternative of a grant: the
// number of its grant, the claims it spares them by, in the order it gives
// them, and whether it spares callers by values left out here, which are
// none of theirs or are not needed to say how it spares them.
type wayOut struct {
	number int
	claims []sparedBy
	others bool
}

// sparedBy is one claim a Deny spares an alternative's callers by, and the
// values of it that may be theirs. listed is set where they are several and
// which of them is a caller's is not settled: the Deny's own grant lists
// them, and what is said of the alternative names the Deny instead.
type sparedBy struct {
	claim  trust.ClaimKey
	values eval.StringSet
	listed bool
}

// waysOut is what each of the Denies leaves to the callers of term, an
// alternative of a grant of AWS principals: of an Allow of one account
// beside a Deny that spares a thousand, that account alone, so what is said
// of each alternative does not grow with what the Denies list.
//
// A value is left out where no caller of the alternative holds it: the two
// share none of the claim's values, or name two accounts, as the account
// itself or an ARN that runs through it does. Where the values of one claim
// hold every caller of the alternative (sparesEach), the Deny's other
// claims are left out. Which organisation an account is in is not read, so
// beside an alternative held to accounts, which of several organisations is
// a caller's is not settled, nor which of several accounts beside one held
// to an organisation. Where every value is left out, the Deny refuses every
// caller of the alternative, and the rings place none of them.
//
// A caller meets every Deny, so one that spares by a single claim whose
// every value settles a tenant holds the callers to those tenants as the
// alternative's own condition would (heldTo), and a value another Deny
// spares outside them is left out too.
func waysOut(denies []ring.Spared, term eval.Term) []wayOut {
	accounts, organisations := tenantsHeld(term, aws.AccountScope), tenantsHeld(term, aws.OrganisationScope)
	leftAccounts, leftOrganisations := heldTo(denies, accounts, aws.AccountScope), heldTo(denies, organisations, aws.OrganisationScope)
	out := make([]wayOut, 0, len(denies))
	for _, d := range denies {
		w := wayOut{number: d.Number}
		for _, alt := range d.Alternatives {
			own, listed := leftAccounts, accounts == nil && organisations != nil
			if aws.ScopeNamedBy(alt.Claim) == aws.OrganisationScope {
				own, listed = leftOrganisations, organisations == nil && accounts != nil
			}
			set, held := term[alt.Claim]
			members := sparedValues(alt.Values)
			left := slices.DeleteFunc(slices.Clone(members), func(m eval.Shape) bool {
				tenant, names := tenantHeld(alt.Claim, m)
				return names && own != nil && !slices.Contains(own, tenant) || held && set.Meet(setSpared(m)).IsEmpty()
			})
			w.others = w.others || len(left) < len(members)
			if len(left) == 0 {
				continue
			}
			by := sparedBy{claim: alt.Claim, values: valuesLeft(alt, members, left), listed: len(left) > 1 && listed}
			if sparesEach(alt, own, set) {
				by.listed = by.listed && !held
				w.claims, w.others = []sparedBy{by}, w.others || len(d.Alternatives) > 1
				break
			}
			w.claims = append(w.claims, by)
		}
		out = append(out, w)
	}
	return out
}

// heldTo is own, the tenants of a scope that hold every caller of a term, nil
// where none does, without those a Deny refuses that spares by one claim of
// that scope, its every value settling a tenant. One Deny alone has no other
// to leave a value out of.
func heldTo(denies []ring.Spared, own []string, scope aws.TenantScope) []string {
	if len(denies) < 2 {
		return own
	}
	for _, d := range denies {
		alt := d.Alternatives[0]
		spared := tenantsHeld(eval.Term{alt.Claim: alt.Values}, scope)
		switch {
		case len(d.Alternatives) > 1 || spared == nil:
		case own == nil:
			own = spared
		default:
			own = slices.DeleteFunc(slices.Clone(own), func(t string) bool { return !slices.Contains(spared, t) })
		}
	}
	return own
}

// sparedValues are the values and patterns a Deny spares by, one or a union,
// as aws.SpareOf reads them.
func sparedValues(values eval.StringSet) []eval.Shape {
	shape := eval.ShapeOf(values)
	if shape.Kind == eval.ShapeUnion {
		return shape.Members
	}
	return []eval.Shape{shape}
}

// setSpared is the set of one of sparedValues: a value, a pattern, or "*",
// which is every string and whose shape holds no text.
func setSpared(m eval.Shape) eval.StringSet {
	switch m.Kind {
	case eval.ShapeExact:
		return eval.Exact(m.Text)
	case eval.ShapeGlob:
		return eval.Glob(m.Text)
	}
	return eval.Any()
}

// valuesLeft is the set of the values left of members, an alternative's: its
// own set where none is left out.
func valuesLeft(alt aws.Spare, members, left []eval.Shape) eval.StringSet {
	if len(left) == len(members) {
		return alt.Values
	}
	return joinSpared(left)
}

// joinSpared is the set of one or more of sparedValues, joined in halves, since
// each join sorts its members again.
func joinSpared(members []eval.Shape) eval.StringSet {
	if len(members) == 1 {
		return setSpared(members[0])
	}
	return joinSpared(members[:len(members)/2]).Join(joinSpared(members[len(members)/2:]))
}

// tenantHeld is the id of the account or the organisation every caller
// whose claim holds m belongs to, where m settles one, as the rings read it
// (aws.TenantOfValue, aws.TenantOfPrefix).
func tenantHeld(claim trust.ClaimKey, m eval.Shape) (string, bool) {
	var t aws.Tenant
	names := false
	switch m.Kind {
	case eval.ShapeExact:
		t, names = aws.TenantOfValue(claim, m.Text)
	case eval.ShapeGlob:
		t, names = aws.TenantOfPrefix(claim, eval.LiteralPrefix(m.Text))
	}
	return t.ID, names
}

// tenantsHeld are the accounts, or the organisations, by scope, that hold
// every caller of term, as the first claim whose every value settles one
// names them; nil where none does.
func tenantsHeld(term eval.Term, scope aws.TenantScope) []string {
	for _, claim := range aws.TenancyClaims() {
		set, held := term[claim]
		if !held || aws.ScopeNamedBy(claim) != scope {
			continue
		}
		var tenants []string
		members := sparedValues(set)
		for _, m := range members {
			if t, names := tenantHeld(claim, m); names {
				tenants = append(tenants, t)
			}
		}
		if len(tenants) == len(members) {
			return tenants
		}
	}
	return nil
}

// sparesEach reports whether an alternative of a Deny spares every caller
// of a term: its claim holds a tenant's id, not an ARN, and its values hold
// each of own, the tenants the term's callers belong to; or they hold each
// value the term admits of the claim, set, nil where it holds none, and
// each pattern of it is one of theirs.
func sparesEach(alt aws.Spare, own []string, set eval.StringSet) bool {
	if len(own) > 0 && !slices.ContainsFunc(own, func(t string) bool {
		_, id := aws.TenantOfValue(alt.Claim, t)
		return !id || !alt.Values.Contains(t)
	}) {
		return true
	}
	if set == nil {
		return false
	}
	spared := sparedValues(alt.Values)
	return !slices.ContainsFunc(sparedValues(set), func(m eval.Shape) bool {
		if m.Kind == eval.ShapeExact {
			return !alt.Values.Contains(m.Text)
		}
		return m.Kind != eval.ShapeGlob || !slices.ContainsFunc(spared, func(s eval.Shape) bool { return s.Kind == m.Kind && s.Text == m.Text })
	})
}

// sparesTerm reports whether a Deny is proven to spare every caller of
// term, an alternative of a grant, by one of its alternatives (sparesEach).
func sparesTerm(d ring.Spared, term eval.Term) bool {
	return slices.ContainsFunc(d.Alternatives, func(alt aws.Spare) bool {
		return sparesEach(alt, tenantsHeld(term, aws.ScopeNamedBy(alt.Claim)), term[alt.Claim])
	})
}

// sparedHow is the how line of a population the Denies of its policy
// spared (ring.Population.SparedBy), which are every Deny the facts it was
// placed by hold (ring.Facts.Spared), as waysOut reads them for its term:
// the line said of the statement that lets it in, how, its closing full
// stop, which howWords writes as a span of its own, then followed by each
// Deny by its statement and the callers of the population it spares, each
// claim and what it holds, or, where which of several values is a caller's
// is not settled, that the statement lists them; and that it spares others,
// where it does. Where the condition would take more than deniesWritten to
// write them (pastWritten), the Denies are named by their statements alone.
// statement gives a Deny's statement, and its place in the document, by the
// number of its grant. spares read every alternative's values with
// constraintOf, which reads some of them alike, so its error is none.
func sparedHow(how []Span, denies []wayOut, statement func(number int) (int, Statement)) []Span {
	s := slices.Clone(how[:len(how)-1])
	if pastWritten(deniesSaid(denies)) {
		return append(append(s, byStatement(denies, statement)...), Span{Text: "."})
	}
	for _, d := range denies {
		ref := statementRef(statement(d.number))
		ref[0].Text = "; s" + strings.TrimPrefix(ref[0].Text, "S")
		but := " refuses every AWS principal but one "
		if d.others {
			but = " refuses every AWS principal but those it spares, among them one "
		}
		s = append(append(s, ref...), Span{Text: but})
		for i, by := range d.claims {
			if i > 0 {
				s = append(s, Span{Text: ", or one "})
			}
			s = append(s, Span{Text: "whose "}, Span{Text: string(by.claim), Mark: "code"})
			if by.listed {
				s = append(s, Span{Text: " is one of those it lists"})
				continue
			}
			c, _ := constraintOf(by.values)
			s = append(s, c.clause()...)
		}
	}
	return append(s, Span{Text: "."})
}

// byStatement names Denies by their statements and says that each spares
// some callers, not whom: one as every sentence names a statement, and
// several by their numbers, a run of them by its ends, so that a way in
// beside many Denies does not say each of their lines. Each statement is
// one Deny's here (awsDenials).
func byStatement(denies []wayOut, statement func(number int) (int, Statement)) []Span {
	if len(denies) == 1 {
		ref := statementRef(statement(denies[0].number))
		ref[0].Text = "; s" + strings.TrimPrefix(ref[0].Text, "S")
		return append(ref, Span{Text: " refuses every AWS principal but those its conditions spare"})
	}
	indexes := make([]int, len(denies))
	for i, d := range denies {
		indexes[i], _ = statement(d.number)
	}
	slices.Sort(indexes)
	var runs []string
	for i := 0; i < len(indexes); {
		first := i
		for i++; i < len(indexes) && indexes[i] == indexes[i-1]+1; i++ {
		}
		run := strconv.Itoa(indexes[first] + 1)
		if i-first > 1 {
			run += "-" + strconv.Itoa(indexes[i-1]+1)
		}
		runs = append(runs, run)
	}
	return []Span{{Text: "; statements " + strings.Join(runs, ", ") + " each refuse every AWS principal but those their conditions spare"}}
}

// deniedUnreadWords is why an AWS principal's alternative nothing pins is
// not known for a Deny of its policy (ring.Population.DeniedUnread): one
// not read whole, one sparing callers by a value that names no owner, or
// one refusing them by patterns that may match every account but a few.
const deniedUnreadWords = "a Deny of this policy may refuse every caller but a few, and whom it spares is not read as one account or organisation"

// ownersLeftWords is deniedUnreadWords for the tokens of a provider: the
// Deny is read whole, and refuses every owner but those it names. It follows
// what the grant's own statement allows, and the Deny is another one.
const ownersLeftWords = "another one refuses every owner but those it names, and who is left is not worked out"

// tokensLeftWords is ownersLeftWords where no such Deny names an owner: one
// that leaves an enterprise's tokens, or a repository's, by its number says
// nothing of whose they are.
const tokensLeftWords = "another one refuses some of them, and who is left is not worked out"

// leftWords is why an alternative of p nothing pins is not known for a Deny
// of its policy.
func leftWords(p *placed) string {
	switch {
	case p.issuer == aws.AWSPrincipalIssuer:
		return deniedUnreadWords
	case p.facts.OwnersUnnamed:
		return tokensLeftWords
	}
	return ownersLeftWords
}

// heldWords are what is said, after the statement of a grant of AWS
// principals, of the Denies of its policy that hold who it lets in: that
// they hold it to those they spare, where they change whom one of its
// populations is pinned to, refuse one whole, or are not proven to spare
// each of its callers (sparesTerm), as beside an account one role of which
// a Deny spares, or one nothing pins; that who a Deny spares is not read,
// where one nothing pins stands beside a Deny not read whole
// (ring.Facts.DeniedUnread); and "" where no Deny does either, as of an
// account every Deny spares, or where they refuse the grant whole, which
// its sentence says. Nothing of it turns on the owners declared, so an
// answer marked again says it as the read did.
func heldWords(p *placed) string {
	unread, held := false, slices.ContainsFunc(p.refusers.numbers, func(n int) bool {
		return slices.ContainsFunc(p.facts.Spared, func(d ring.Spared) bool { return d.Number == n })
	})
	var terms []eval.Term
	if len(p.facts.Spared) > 0 {
		terms = p.grant.Admits.Terms()
	}
	for _, pop := range p.placement.Populations {
		held = held || pop.DeniesNarrow || len(pop.SparedBy) > 0 && slices.ContainsFunc(p.facts.Spared, func(d ring.Spared) bool { return !sparesTerm(d, terms[pop.Term]) })
		unread = unread || pop.DeniedUnread || p.issuer == aws.AWSPrincipalIssuer && pop.Place == ring.Platform && p.facts.DeniedUnread
	}
	switch {
	case p.placement.Denied:
		return ""
	case held && len(p.facts.Spared) > 1:
		return "Denies of this policy hold it to those they spare"
	case held:
		return "a Deny of this policy holds it to those it spares"
	case unread:
		return leftWords(p)
	}
	return ""
}

package aws

import (
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// A Principal element names one IAM role or user by its id, and a condition
// on aws:PrincipalArn names whoever has the ARN. IAM's Principal page
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html)
// says it of an ARN "that points to a specific IAM role, then that ARN
// transforms to the role's unique principal ID when you save the policy", of
// a user's "then IAM transforms the ARN to the user's unique principal ID
// when you save the policy", and of a role in a condition "Because AWS does not
// convert condition key ARNs to IDs, permissions granted to the role ARN
// persist if you delete the role and then create a new role with the same
// name." An account can so give a name to another role or user, and it can
// rename a user: "Any resource or role policies that refer to the user as a
// principal (the user is being granted access) are automatically updated to use
// the new name or path."
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/id_users_rename.html). The
// pages were read 22 December 2026.
//
// AWS was asked about a role, by a role of the account before it was deleted
// and after it was made again under its name. An Allow of the account, or of "*"
// held to the account, where aws:PrincipalArn is the role's, beside a Deny whose
// Principal is the role, refused it before and let it in after; an Allow whose
// Principal is the role let it in before and refused it after. AWS was not
// asked about a renamed user, and no page read says that a condition on
// aws:PrincipalArn follows one: whether it does is not known, so whoever that
// decides is read as not known to get in.
//
// So nobody is said to get in only where nobody does under any name. A grant
// that lets nobody in by the names there are now is read again, by the same
// readers, with every name its callers may have in place of the one they have
// (ByAnyName, AnyName), whatever other keys stand beside the name, and whoever
// that lets in is not known to get in (nameNote). So is a user a Deny holds to
// an owner by the name it has now, as to an AWS Organization beside another
// name: under that name it may be anybody's. A name is one of the account its
// ARN is of, and:
//
//   - a user let in by its id may have any name and any path, since it can be
//     renamed, and never a role's;
//   - a role let in by its id keeps its name: "you can't edit the name of the
//     role after it is created"
//     (https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-user.html);
//   - whoever is let in by a name beside a Deny of an id may be another, since the
//     name of a role or a user deleted can be used again.
//
// A Deny refuses a user by its name for certain only where it takes each value
// or pattern the user's own conditions ask for whole, or, where they ask for
// none, every user of the account.

// nameNote is why a grant that lets nobody in by the names written is not said
// to let nobody in.
const nameNote = "kept out only by the names its account's users and roles have now: a Principal element names one by its id, a condition on aws:PrincipalArn by its name, which the account can change or give to another, so whether anyone gets in is not known"

// RestsOnAName reports whether a grant lets nobody in only as its account's
// users and roles are named now, which a caveat of it says (ByAnyName).
func RestsOnAName(g trust.Grant) bool { return namedIn(g, "") }

// RestsOnARename reports whether a grant names a user by its Principal and lets
// it in only under another name.
func RestsOnARename(g trust.Grant) bool { return namedIn(g, inPrincipal) }

// namedIn reports whether g has the caveat of nameNote, of the member of its
// statement given.
func namedIn(g trust.Grant, member string) bool {
	return slices.ContainsFunc(g.Admits.Caveats(), func(c eval.Caveat) bool {
		return c.Reason == nameNote && strings.HasSuffix(c.Source, member)
	})
}

// everyName is every ARN a user may have that has arn now, whatever its path
// and name: those of the users of its account and partition. It is nil where
// arn is no user's, whose name nobody can change.
func everyName(arn string) eval.StringSet {
	const user = "user/"
	fields, _ := arnFields(arn)
	if fields == nil || !strings.HasPrefix(fields[5], user) {
		return nil
	}
	return eval.Glob(strings.Join(fields[:5], ":") + ":" + user + "?*")
}

// AnyName is a term of g with every name its callers may have: the term
// itself, but where g rests on a rename.
func AnyName(g trust.Grant, term eval.Term) eval.Term {
	if RestsOnARename(g) {
		term = maps.Clone(term)
		term[arnClaim] = everyName(eval.ShapeOf(term[arnClaim]).Text)
	}
	return term
}

// MayShare reports whether a value held admits may be one a pattern matches, a
// value being the pattern of itself: not where their meet is empty, nor where
// held is a pattern that begins otherwise, which the meet of two does not say.
func MayShare(held eval.StringSet, pattern string) bool {
	h, begins := eval.ShapeOf(held), eval.LiteralPrefix(pattern)
	own := eval.LiteralPrefix(h.Text)
	return !held.Meet(eval.Glob(pattern)).IsEmpty() && (h.Kind != eval.ShapeGlob || strings.HasPrefix(own, begins) || strings.HasPrefix(begins, own))
}

// ByAnyName is the grant at i read by every name its callers may have, with the
// note that says it lets them in, if at all, by another than now (nameNote). ok
// is false where the names they have now let somebody in: nobody says that they
// do not, or, of a user (OfAUser), that a Deny narrows whose they are, and
// otherwise a Deny must refuse each that the grant's conditions list.
// It is false too where nobody gets in by any name: none meets the grant's own
// conditions, or a Deny read exactly refuses each (refuses). What the Denies not
// read exactly spare is not asked here, and is asked of the grant given as of
// any other.
//
// The grant holds the names of its user that its own conditions ask for and no
// Deny refuses, or, where they ask for none in particular, the name written,
// whose every other AnyName gives.
func (r Reading) ByAnyName(i int, nobody bool) (trust.Grant, bool) {
	w := r.of[i]
	g, asked, member := w.grant, w.asked, "Condition"
	every, term := everyName(w.principal.text), maps.Clone(w.term)
	if term == nil || every == nil && (asked == nil || w.principal.kind == principalIdentity) || every != nil && !nobody {
		return g, false
	}
	if every != nil && (asked == nil || eval.Holds(asked, every) || eval.IsUnknown(asked) && !term[arnClaim].IsEmpty()) {
		asked, member = every, inPrincipal
	}
	var names []eval.StringSet
	for _, name := range eval.Members(asked) {
		m := eval.ShapeOf(name)
		switch {
		case every == nil:
		case m.Kind == eval.ShapeExact || name.IsEmpty():
			// A user's path holds any character from "!" to "~", and its
			// name matches "[\w+=,.@-]+"
			// (https://docs.aws.amazon.com/IAM/latest/APIReference/API_UpdateUser.html,
			// read 22 December 2026).
			if !eval.Holds(every, name) || strings.ContainsAny(m.Text[strings.LastIndex(m.Text, "/"):], "*?") {
				continue
			}
		case m.Kind != eval.ShapeGlob || eval.Holds(name, every):
			name = every
		case !MayShare(every, m.Text):
			continue
		}
		term := maps.Clone(w.term)
		term[arnClaim] = name
		InAccount(term)
		if !nobody && !r.refuses(m.Text, term) {
			return g, false
		}
		if r.refuses(w.principal.text, term) {
			continue
		}
		if every != nil && !eval.Holds(every, name) {
			name = every
		}
		names = append(names, name)
	}
	if every != nil && member != inPrincipal {
		term[arnClaim] = eval.Union(names)
	}
	admits := eval.NewAdmittedSet(term)
	if names == nil || admits.IsEmpty() {
		return g, false
	}
	f := findings{anomalies: slices.Clone(g.Anomalies), doubts: g.Admits.Caveats()}
	f.doubt(trust.Anomaly{Kind: trust.Unmodelled, Claim: arnClaim, Construct: "aws:PrincipalArn", Message: nameNote, Source: "statement[" + strconv.Itoa(w.statement) + "]." + member})
	g.Anomalies, g.Admits = f.anomalies, withCaveats(admits, f.doubts)
	return g, true
}

// OfAUser reports whether the Principal of the grant at i is one IAM user, which
// no trust policy lets anyone become, whatever its name.
func (r Reading) OfAUser(i int) bool { return everyName(r.of[i].principal.text) != nil }

// inPrincipal is the member of a statement that names a user whose every name
// may be another.
const inPrincipal = "Principal"

// refuses reports whether a Deny read exactly refuses the callers term lets in
// under the name it holds, or each a pattern of it matches, who are the role,
// user or federated user id, if that is one: where the Deny's Principal is one,
// it must be the same, since an id is no name; what it asks of aws:PrincipalArn
// must hold the name whole; and the callers must meet the rest (Within).
func (r Reading) refuses(id string, term eval.Term) bool {
	for _, d := range r.of {
		if d.grant.Effect == trust.Deny && d.grant.Issuer == AWSPrincipalIssuer && d.term != nil && d.grant.Exact() &&
			(d.principal.kind != principalIdentity || d.principal.text == id) &&
			(d.asked == nil || eval.Holds(d.asked, term[arnClaim])) && Within(term, d.term) {
			return true
		}
	}
	return false
}

// InAccount holds a term to the account its ARN is of, where the ARN names one
// and the term asks for none: a "*" has no account and an ARN always has.
func InAccount(term eval.Term) {
	if name, named := term[arnClaim]; named && term[accountClaim] == nil {
		if in, ok := TenantOfPrefix(arnClaim, eval.LiteralPrefix(eval.ShapeOf(name).Text)); ok {
			term[accountClaim] = eval.Exact(in.ID)
		}
	}
}

// Within reports whether every token term admits, deny admits too, proven
// claim by claim: each claim deny constrains, term constrains to a set
// whose meet with deny's is that set, which eval decides for a value by
// membership and for a pattern only against the same pattern, member by
// member, as eval.Within answers it without building the meet. A claim
// either holds as Unknown proves nothing.
func Within(term, deny eval.Term) bool {
	for claim, d := range deny {
		t, constrained := term[claim]
		if !constrained || eval.IsUnknown(t) || eval.IsUnknown(d) || !eval.Within(t, d) {
			return false
		}
	}
	return true
}

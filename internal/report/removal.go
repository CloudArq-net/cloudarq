package report

import (
	"slices"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/ring"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// Removing a role's trust. Where AWS recorded a role unused for the 90 days
// that end four hours before the read (Use.Unused90Days), and its trust
// policy lets anyone in or is not read whole, its findings offer to replace
// that whole policy with one that lets no one in (aws.LetNoOneIn), the edit
// a fix makes where removing a principal would leave a policy no statement
// (checkReplaced), proven the same way: the replacement is read again with
// the same owners, and offered only where it lets no population in, makes
// no grant but a Deny, and reads with no fault the policy does not have, but
// for its own Deny's. It is an offer to the reader and nothing is applied.
// It stands beside the role's answer, apart from the fixes of its ways in,
// each of which shuts one population out, and from a narrowing the reader
// asks for of one (Fix.Narrow).

// Removal is the offer to remove a role's trust, written beside a role AWS
// recorded unused for 90 days whose policy does not already let no one in
// and which IAM still held, and nowhere else.
type Removal struct {
	// Status is proven where the engine read the replacement again and
	// every check held, so that with it nobody can assume the role, and
	// says nothing of whether the role is used; and unproven where no replacement is offered, and
	// Check says why. Values: proven, unproven.
	Status string
	// Check is what refused an unproven removal: the trust policy, or the
	// policy that would replace it, is not read or reads with a fault the
	// trust policy does not have; the replacement would let someone in or
	// make a grant that is not a Deny; or the role is AWS's own, by its path
	// (keptPath), so nobody in the account can edit its trust policy.
	// Values: parse, owner, grants, managed.
	Check    string
	Sentence string
	Spans    []Span
	// Policy is the trust policy that replaces the role's, as
	// aws.LetNoOneIn writes it, and SHA256 its digest, for a proven
	// removal. It is the engine's own text but for the Version, which it
	// keeps as the role's policy writes it, so the offer carries it whole,
	// unlike an edit, which leaves the reader's own text (AppendFixed).
	Policy string
	SHA256 string
}

// removal is the offer to remove the trust of role, whose answer with the
// owners declared is a and was placed by p; nil for a role AWS did not
// record unused for 90 days, for one IAM no longer held (Use.Gone), and for
// one whose policy already lets no one in, by the test the replacement is
// proven with (letsAnyoneIn and grantsBeyondDeny): there is no trust to
// remove. A policy with a fault of the document's own, such as Statement
// written twice, is not read whole, so it is not taken for one of those. A
// role on a path IAM keeps for AWS (keptPath) is offered none, whatever its
// trust says. Where the answer reads the policy, the replacement is proven
// on the reading p holds. document is the digest of the role's trust
// policy, by which a reader can tell which text was read.
func removal(role BundleRole, a Answer, p *placing, document string) *Removal {
	switch {
	case role.Use == nil || role.Use.Unused90Days != inputYes || role.Use.Gone:
		return nil
	case role.Managed != nil:
		return unprovenRemoval(checkManaged, spans(Span{Text: "AWS manages this role's trust policy for "}, Span{Text: role.Managed.Service, Mark: "code"}, Span{Text: ", and nobody in this account can edit it."}))
	case strings.HasPrefix(pathOfARN(role.Arn), identityCenterPath):
		return unprovenRemoval(checkManaged, spans(Span{Text: "IAM Identity Center made this role for a permission set, and it cannot be edited in IAM. Change who has the permission set in IAM Identity Center."}))
	case keptPath(role.Arn) != "":
		return unprovenRemoval(checkManaged, spans(Span{Text: "this role is on the path "}, Span{Text: keptPath(role.Arn), Mark: "code"}, Span{Text: ", which IAM keeps for the roles AWS makes, so nobody in this account can edit its trust policy."}))
	case p == nil:
		return unprovenRemoval(checkParse, spans(Span{Text: "its trust policy is not read: " + strings.TrimSuffix(a.Error, ".") + "."}))
	}
	r := p.read
	if !letsAnyoneIn(p.placed) && !grantsBeyondDeny(r) && len(r.doc.Anomalies) == 0 {
		return nil
	}
	replacement, err := aws.LetNoOneIn(r.raw)
	if err != nil {
		return unprovenRemoval(checkParse, spans(Span{Text: "the policy that would replace it is not made: " + err.Error() + "."}))
	}
	return replacedBy(replacement, p, document, role.Use.LeftOpen)
}

// replacedBy is the removal that replaces the policy p placed, whose digest
// is document, with replacement, read again with the same owners: proven
// where every check held, that it reads, has no fault the policy does not,
// lets no population in and makes no grant but a Deny; else unproven, for
// the check that refused it. leftOpen is what the role's use leaves open
// (Use.LeftOpen).
func replacedBy(replacement []byte, p *placing, document, leftOpen string) *Removal {
	r := p.read
	again, err := readPolicyIn(replacement, r.partition, nil)
	if err != nil {
		return unprovenRemoval(checkParse, replacedNotReadWords(err.Error()))
	}
	if fault, ok := newAnomaly(r, again, false); ok {
		return unprovenRemoval(checkParse, replacedFaultWords(fault))
	}
	if letsAnyoneIn(again.place(p.declared, p.account, p.recognised...)) {
		return unprovenRemoval(checkOwner, replacedLetsInWords())
	}
	if grantsBeyondDeny(again) {
		return unprovenRemoval(checkGrants, replacedGrantWords())
	}
	s := sentence(removalWords(document, leftOpen, namesDeleted(r)))
	return &Removal{Status: fixProven, Sentence: s.Sentence, Spans: s.Spans, Policy: string(replacement), SHA256: digest(replacement)}
}

// reservedPath begins the path of every role AWS makes that is no service's
// own, IAM Identity Center's among them (identityCenterPath, which cites
// IAM's refusal of a role anyone else makes there).
const reservedPath = "/aws-reserved/"

// keptPath is the path the role of arn is on where IAM keeps it for the
// roles AWS makes, serviceLinkedPath or reservedPath, and "" for any other
// role. Nobody in the account can edit the trust of a role there. Of a
// service-linked role, UpdateAssumeRolePolicy's UnmodifiableEntity says:
// "Only the service that depends on the service-linked role can modify or
// delete the role on your behalf"
// (https://docs.aws.amazon.com/IAM/latest/APIReference/API_UpdateAssumeRolePolicy.html).
// Of IAM Identity Center's, the IAM User Guide says: "You can't edit roles
// in IAM that were created from IAM Identity Center permission sets."
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html,
// both read on 2026-12-22). It asks nothing of the trust the role carries,
// as managedBy does: here the path alone withholds an offer.
func keptPath(arn string) string {
	path := pathOfARN(arn)
	for _, kept := range []string{serviceLinkedPath, reservedPath} {
		if strings.HasPrefix(path, kept) {
			return kept
		}
	}
	return ""
}

// whosePath is whose path of IAM's the role of arn is on (keptPath).
func whosePath(arn string) ring.RolePath {
	if keptPath(arn) != "" {
		return ring.AWSsPath
	}
	return ring.AccountsPath
}

// pathOfARN is the path a role's ARN holds, "/" for a role on none. The ARN
// always holds it, and a bundle that lists a role with another is refused
// (listedPath), so it stands also where the bundle lists no path.
func pathOfARN(arn string) string {
	_, name, _ := strings.Cut(arn, ":role/")
	return "/" + name[:strings.LastIndexByte(name, '/')+1]
}

// namesDeleted reports whether the policy read as r names a principal by its
// unique ID alone, a role's (AROA...) or a user's (AIDA...). IAM
// shows a principal so once it is deleted: "the principal ID appears in
// resource-based policies because AWS can no longer map it back to a valid
// ARN", and "you must edit the role in the policy to replace the principal
// ID with the correct ARN"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html,
// read on 2026-12-22). Whether IAM takes such a policy back as it is, the
// page does not say.
func namesDeleted(r *reading) bool {
	return slices.ContainsFunc(r.written, func(w aws.Written) bool {
		return (strings.HasPrefix(w.Text, "AROA") || strings.HasPrefix(w.Text, "AIDA")) && madeOf(w.Text, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
	})
}

// letsAnyoneIn reports whether a grant of a policy, as placed, lets a
// population in.
func letsAnyoneIn(grants []placed) bool {
	return slices.ContainsFunc(grants, func(g placed) bool { return len(g.placement.Populations) > 0 })
}

// grantsBeyondDeny reports whether the policy read as r makes a grant that
// is not a Deny, one whose effect is not read among them.
func grantsBeyondDeny(r *reading) bool {
	return slices.ContainsFunc(r.grants, func(g trust.Grant) bool { return g.Effect != trust.Deny })
}

// unprovenRemoval is a removal the engine cannot prove, for the reason
// check names, in words: no offer is made, and it says why.
func unprovenRemoval(check string, words []Span) *Removal {
	s := sentence(append([]Span{{Text: "No removal of this role's trust the engine can prove: "}}, words...))
	return &Removal{Status: fixUnproven, Check: check, Sentence: s.Sentence, Spans: s.Spans}
}

// removalWords is a proven removal in words, in the order a reader does
// them: save the trust policy as it is, since the findings do not carry it
// and its digest brings nothing back; why the removal is offered, with
// leftOpen, what that reason leaves open, in the use's own words
// (Use.LeftOpen); replace the policy; what is proven of that, which is what
// the policy does and not that the role is unused; what that stops, every grant of the trust policy, and what it does
// not stop, a session already open (replacedWords cites AWS on both); and
// how to put the trust back, by writing the policy saved as the role's trust
// policy again, which IAM may refuse where it names a principal since
// deleted (namesDeleted). Replacing the trust policy touches nothing else of
// the role, and revoking its sessions does: "IAM then attaches a policy
// named AWSRevokeOlderSessions to the role"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html,
// read on 2026-12-22). document is the digest of the policy read, of its
// text as the bundle holds it, which no other layout of it shares.
func removalWords(document, leftOpen string, deleted bool) []Span {
	code := func(text string) Span { return Span{Text: text, Mark: "code"} }
	const revoke, saved = "AWSRevokeOlderSessions", " The policy names a principal by its unique ID, as AWS shows one that was deleted, so IAM may refuse the saved policy until that ID is replaced or taken out."
	caution := ""
	if deleted {
		caution = saved
	}
	return spans(
		plainSpan("First save the role's trust policy as it is now. AWS recorded no use of the role in the 90 days that end four hours before this read."+leftOpen),
		plainSpan(" If nothing needs the role, replace the whole of its trust policy with the policy given here, which lets no one in. Proven: with this change nobody can assume the role. That nothing needs it is not proven."),
		plainSpan(" The replacement takes out every grant the role's policy makes now, and stops anyone or anything that still assumes the role from getting in again."),
		plainSpan(` Anyone already in keeps their access until their session ends, which can take hours. The role's "Revoke active sessions" ends those sessions now, by adding the policy `), code(revoke), plainSpan(" to the role."),
		plainSpan(" To put the trust back, write the policy you saved as the role's trust policy again, with "), code("aws iam update-assume-role-policy"),
		plainSpan("; the replacement changes nothing else of the role."+caution+" If you revoked sessions, "), code(revoke),
		plainSpan(" stays on the role, and denies the sessions opened before that until you remove it. The trust policy that was read has the SHA-256 "),
		code(document), plainSpan(", taken of its exact text in this bundle; the same policy laid out another way has another."),
	)
}

// removal writes the offer to remove a role's trust, and nothing for a role
// offered none.
func (e *encoder) removal(r *Removal) {
	if r == nil {
		return
	}
	e.key("removal")
	saved := e.begin()
	e.str("status", r.Status)
	e.strOmit("check", r.Check)
	e.str("sentence", r.Sentence)
	e.spans("spans", r.Spans)
	e.strOmit("policy", r.Policy)
	e.strOmit("sha256", r.SHA256)
	e.end(saved)
}

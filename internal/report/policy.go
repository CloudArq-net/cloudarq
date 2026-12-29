package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/errorf"
	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/ring"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// The kinds of reason AsPolicy declines a policy for, so that a caller can
// say which it is and repeat nothing of the policy. An error of none of
// them says that a text the engine read as itself may be read as more by
// another reader.
var (
	// ErrNotByItself: the bytes given hold a trust policy, as the output of
	// aws iam get-role does or a policy URL-encoded, or are another document
	// than a policy, one that writes no Statement among them (given).
	ErrNotByItself = errors.New("what was given is not a trust policy by itself")
	// ErrNotRead: the engine did not read the policy.
	ErrNotRead = errors.New("the engine did not read the policy")
	// ErrNoStatement: the policy's Statement is a list of nothing.
	ErrNoStatement = errors.New("the policy holds no statement, so who it lets in is not known")
	// ErrPartNotRead: the answer says of a part of the policy that it was
	// not read (partNotRead).
	ErrPartNotRead = errors.New("the engine did not read a part of the policy")
	// ErrOtherAssume: an Allow may grant its identities an assume action of
	// another kind than theirs.
	ErrOtherAssume = errors.New("STS refuses it to them and the answer leaves it out")
	// ErrNoPrincipal: a grant is of identities no principal is written here
	// for: every AWS service together, which a Deny on "*" refuses, or the
	// sign-ins through a SAML provider.
	ErrNoPrincipal = errors.New("no principal is written here for the identities")
	// ErrServiceNeverSends: a grant lets nobody in, or no service, since no
	// request of theirs carries a key its statement asks for (aws.NeverMet).
	// No policy says which keys a request carries, so another reader of one
	// may let in whom the answer keeps out.
	ErrServiceNeverSends = errors.New("a part of the answer rests on a key that an AWS service's request to assume a role never carries")
	// ErrEmptyAudience: a grant leaves out an audience of "", which no token
	// AWS accepts carries (aws.EmptyAudience). That is a limit AWS gives a
	// client ID, and nothing the policy says, so another reader of it may let
	// in a token of that audience.
	ErrEmptyAudience = errors.New("a part of the answer rests on no token carrying an empty audience")
	// ErrServiceSpelling: a service principal is written in another case than
	// the name its grant is of, and AWS tells one case from another.
	ErrServiceSpelling = errors.New("the service principal is not written in lower case, as its grant names it")
)

// AsPolicy is the answer for an AWS trust policy written back as a trust
// policy, so that another reader of policies can be asked whether the two
// let in the same identities. The policy is read as the answer reads it with
// no owner declared, and each grant is written as what the engine read of it,
// in AWS's own terms, never as the user wrote it:
//
//   - an AWS principal's grant is the account, role or user the policy
//     names, where the claims the engine read are exactly that one, and
//     otherwise every AWS principal; either is held by the claims the
//     principal does not say, which are AWS's principal keys
//     (aws:PrincipalArn, aws:PrincipalAccount and the others the parser
//     reads as the principal's);
//   - a service's grant is the service;
//   - an OIDC provider's grant names the provider as the policy did, which
//     the engine reads only for its issuer, and keys each claim by the
//     provider's name;
//   - each grant asks the one action its identities assume a role
//     through (aws.AssumeAction), and keeps its effect;
//   - each alternative of a grant's set is a statement; a claim's set is
//     StringEquals for a value, StringLike for a pattern,
//     StringEqualsIgnoreCase for a value in any case, an intersection each
//     of its patterns under its own operator, a union one alternative for
//     each of those kinds its members are, and a set of one of a token's
//     several values is written ForAnyValue.
//
// A grant that admits nobody is not written, so an answer of nobody is a
// policy of no statement.
//
// The answer is written only where it is the answer to the whole policy,
// exactly, and a policy can hold it. That who stands behind a grant read
// exactly is not known, as of a cloud service, is no doubt of who the policy
// lets in, and does not decline it. Every other policy is declined, with a
// reason that repeats none of its values, and nothing is written: bytes
// that hold a policy and are none by themselves (ErrNotByItself), since the
// other reader is handed the bytes and unwraps nothing; a policy that holds
// no statement, whose answer is not known (ErrNoStatement); one of which
// the answer says that a part was not read, whatever the part could change
// (ErrPartNotRead); a grant emptied by a key that no request of its caller
// carries, which no policy says (ErrServiceNeverSends), or that leaves out an
// audience no token carries, which none says either (ErrEmptyAudience); a
// grant of no issuer that admits someone, or of an issuer no principal written here
// names (ErrNoPrincipal); a service written in another case than the engine
// files it in (ErrServiceSpelling);
// a service or a provider whose name holds a wildcard, which the engine
// reads as written and another reader may read as a pattern; an
// intersection of two patterns of one kind, which no one condition writes;
// a condition key or a value holding "${", which the engine reads as text
// where the policy's Version says so, and a policy of version 2012-10-17,
// as the one written is, reads as a policy variable; and an Allow that may
// grant its identities an assume action of another kind
// (aws.MayGrantOtherAssume, ErrOtherAssume), which STS refuses and the
// answer leaves out, but a reader of the text may count. A rendering that
// guessed at any of these would ask the other reader about a guess.
func AsPolicy(policy []byte) ([]byte, error) {
	if g := givenAs(policy); g.unwrapped != "" || g.refused != "" {
		return nil, ErrNotByItself
	}
	r, err := readPolicy(policy)
	if err != nil {
		return nil, errorf.Errorf("%w: %w", ErrNotRead, err)
	}
	if len(r.doc.Statements) == 0 {
		return nil, ErrNoStatement
	}
	// The answer reads the grants as it places them, those kept out by the
	// names there are now by any other too, so they are placed here first, with
	// no owner declared.
	r.place(ring.Declarations{}, "")
	if at := r.partNotRead(); at != "" {
		return nil, errorf.Errorf("%w, at %s", ErrPartNotRead, at)
	}
	for i, g := range r.grants {
		if slices.ContainsFunc(g.Anomalies, func(a trust.Anomaly) bool { return a.Kind == aws.VariableIsLiteral }) {
			return nil, errorf.Errorf(`grant %d %w`, i+1, errVariable)
		}
		for _, declined := range []struct {
			kind string
			why  error
		}{
			{aws.NeverMet, ErrServiceNeverSends},
			{aws.EmptyAudience, ErrEmptyAudience},
		} {
			if slices.ContainsFunc(g.Anomalies, func(a trust.Anomaly) bool { return a.Kind == declined.kind }) {
				return nil, errorf.Errorf("grant %d: %w", i+1, declined.why)
			}
		}
	}
	doc := writtenPolicy{Version: "2012-10-17", Statement: []writtenStatement{}}
	for i, g := range r.grants {
		statements, err := r.asStatements(i, g)
		if err != nil {
			return nil, err
		}
		doc.Statement = append(doc.Statement, statements...)
	}
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	// A document of strings, maps of strings and lists of strings always
	// encodes.
	_ = e.Encode(doc)
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// errVariable completes "grant n" or "grant n's set on claim".
var errVariable = errors.New(`holds "${", which a policy of version 2012-10-17 reads as a policy variable`)

// partNotRead is where the answer first says that a part of the policy was
// not read, or "" where it says so of none: in the document's own notes; and
// of any grant, an Allow or a Deny, one that lets nobody in too, among the
// conditions it lists as unread, in a caveat, or in a note of a kind that
// says so (noteReads). It rests on the notes the answer prints (notesOf),
// so that a policy is never told read whole beside a note that it was not.
func (r *reading) partNotRead() string {
	for _, a := range r.doc.Anomalies {
		if reads, _ := noteReads(a.Kind); !reads {
			return a.Source
		}
	}
	for i, g := range r.grants {
		s := r.statements[i]
		for _, n := range notesOf(g, s, r.lay.statements[s]) {
			if reads, _ := noteReads(n.Anomaly); !reads {
				return n.Source
			}
		}
		// Of two principals written alike Unread tells neither's
		// conditions, and the notes above hold a fact for each.
		if unread, _, _ := r.read.Unread(s, r.written[i], g.Issuer); len(unread) > 0 {
			return "statement[" + strconv.Itoa(s) + "].Condition"
		}
	}
	return ""
}

// noteReads reports whether a note of a kind says what was read of a
// policy, rather than that a part of it was not, and whether the kind is
// known here. Every kind the parser gives has its side; one that is not
// known, and the caveat, which has no kind and says why a set is not exact,
// are taken for a part not read.
//
//   - A part was read, and the note says what of: the statement applies to
//     every principal (AnyPrincipal); its actions let the principal assume
//     nothing (NotAnAssumeAction), or its conditions need a key that no
//     request of the principal carries (NeverMet); a "${...}", a * or a ?
//     is the text it is written as (VariableIsLiteral, WildcardIsLiteral);
//     an audience of "" is one no token carries (EmptyAudience); the
//     statement tests none of the keys IAM asks for
//     (noIdentityProviderControl). A service's note (ServicePrincipal) says
//     who can make the service act, which no policy says: the principal
//     itself was read.
//   - A part was not: a construct outside the model (trust.Unmodelled); a
//     member written twice, of which the deployed policy may hold either
//     (DuplicateKey), a Sid, an Id or a Version too; a member of a type or
//     a value the grammar does not allow (Malformed), those three too.
func noteReads(kind string) (reads, known bool) {
	switch kind {
	case aws.AnyPrincipal, aws.EmptyAudience, aws.NeverMet, aws.NotAnAssumeAction, aws.VariableIsLiteral, aws.WildcardIsLiteral, aws.ServicePrincipal, noIdentityProviderControl:
		return true, true
	case trust.Unmodelled, aws.DuplicateKey, aws.Malformed:
		return false, true
	}
	return false, false
}

// writtenPolicy and writtenStatement are a trust policy as AsPolicy writes
// it. Members are written in the order AWS's grammar lists them, and a map
// in the order of its keys, so the same answer is the same bytes.
type writtenPolicy struct {
	Version   string             `json:"Version"`
	Statement []writtenStatement `json:"Statement"`
}

type writtenStatement struct {
	Sid       string                         `json:"Sid"`
	Effect    trust.Effect                   `json:"Effect"`
	Principal map[string]string              `json:"Principal"`
	Action    string                         `json:"Action"`
	Condition map[string]map[string][]string `json:"Condition,omitempty"`
}

// asStatements is grant i written as statements, one for each alternative
// of its set, or why it has no policy form. The grant is one the engine
// read exactly, its effect too (partNotRead).
func (r *reading) asStatements(i int, g trust.Grant) ([]writtenStatement, error) {
	number := i + 1
	switch {
	case g.Issuer == "" && g.Admits.IsEmpty():
		return nil, nil
	case g.Issuer == "":
		return nil, errorf.Errorf("grant %d admits identities of no issuer the policy names: %w", number, ErrNoPrincipal)
	}
	action, _ := aws.AssumeAction(g.Issuer)
	statement := r.statements[i]
	if g.Effect == trust.Allow && r.doc.Statements[statement].MayGrantOtherAssume(g.Issuer) {
		return nil, errorf.Errorf("statement %d may grant the identities of grant %d an assume action other than %s: %w", statement+1, number, action, ErrOtherAssume)
	}
	if g.Admits.IsEmpty() {
		return nil, nil
	}
	principal, key, err := r.principalOf(i, g)
	if err != nil {
		return nil, err
	}
	var out []writtenStatement
	for _, term := range g.Admits.Terms() {
		if g.Issuer == aws.AWSPrincipalIssuer {
			var name string
			name, term = awsPrincipalOf(r.written[i].Text, term)
			principal = map[string]string{"AWS": name}
		}
		claims := make([]trust.ClaimKey, 0, len(term))
		for claim := range term {
			claims = append(claims, claim)
		}
		eval.SortOrdered(claims)
		conditions := []map[string]map[string][]string{{}}
		for _, claim := range claims {
			alternatives, err := alternativesOf(term[claim], readsAnyValue(g.Issuer, claim))
			if err != nil {
				return nil, errorf.Errorf("grant %d's set on %s %w", number, string(claim), err)
			}
			conditions = across(conditions, key(claim), alternatives)
		}
		for _, condition := range conditions {
			if len(condition) == 0 {
				condition = nil
			}
			out = append(out, writtenStatement{
				Sid:       errorf.Sprintf("Grant%dAlternative%d", number, len(out)+1),
				Effect:    g.Effect,
				Principal: principal,
				Action:    action,
				Condition: condition,
			})
		}
	}
	return out, nil
}

// awsPrincipalOf is the AWS principal a term is written with, and the
// claims of the term left to write as conditions. It is the principal the
// policy names as text where the term's claims are exactly what text stands
// for: an account's id or root ARN where the account is that one, "The
// account ARN and the shortened account ID behave the same way", and a
// role's, a user's or a federated user session's ARN where the ARN is that
// one too
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html).
// Those claims are then the principal's to say. It is "*", every AWS
// principal, and every claim is left, for any other term.
//
// A principal the policy names is not written as its claims because
// another reader may not know the two for one. AWS's own checks "can't
// compare new access based on condition key values for the
// aws:PrincipalOrgId and aws:PrincipalAccount condition keys"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-checks-validating-policies.html),
// so an account written as a condition is one they cannot compare. The
// text is written as the policy has it, and not made again from the
// claims, because no claim says the partition of the account.
func awsPrincipalOf(text string, term eval.Term) (string, eval.Term) {
	const accountClaim, arnClaim trust.ClaimKey = "aws:principalaccount", "aws:principalarn"
	account := eval.ShapeOf(term[accountClaim])
	if account.Kind != eval.ShapeExact {
		return "*", term
	}
	said := []trust.ClaimKey{accountClaim}
	if text != account.Text && !(strings.HasPrefix(text, "arn:") && strings.HasSuffix(text, ":iam::"+account.Text+":root")) {
		arn := eval.ShapeOf(term[arnClaim])
		if arn.Kind != eval.ShapeExact || arn.Text != text || !strings.Contains(text, "::"+account.Text+":") {
			return "*", term
		}
		said = append(said, arnClaim)
	}
	left := maps.Clone(term)
	for _, claim := range said {
		delete(left, claim)
	}
	return text, left
}

// principalOf is the principal grant i is written with, "*" for an AWS
// principal, whose terms each say which (awsPrincipalOf), and the
// condition key each of its claims is written under.
func (r *reading) principalOf(i int, g trust.Grant) (map[string]string, func(trust.ClaimKey) string, error) {
	asWritten := func(claim trust.ClaimKey) string { return string(claim) }
	issuer := string(g.Issuer)
	switch {
	case g.Issuer == aws.AWSPrincipalIssuer:
		return map[string]string{"AWS": "*"}, asWritten, nil
	case strings.ContainsAny(r.written[i].Text, "*?"):
		// The engine reads the text as itself: "You cannot use a wildcard to
		// match part of a principal name or ARN"
		// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html).
		// AWS's own checks "allow wildcards in the Principal element for
		// reference resource policies"
		// (https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-checks-validating-policies.html),
		// and would read more in it than the answer says.
		return nil, nil, errorf.Errorf("grant %d's principal holds a wildcard, which another reader of the text may read as a pattern", i+1)
	case strings.HasPrefix(issuer, aws.ServiceIssuerPrefix):
		// The engine reads the name in any case and files it in lower case.
		// AWS says of a service principal that "it is case-sensitive"
		// (https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-service.html),
		// so the name filed is another principal than the one written.
		name := strings.TrimPrefix(issuer, aws.ServiceIssuerPrefix)
		if r.written[i].Text != name {
			return nil, nil, errorf.Errorf("grant %d: %w", i+1, ErrServiceSpelling)
		}
		return map[string]string{"Service": name}, asWritten, nil
	case strings.HasPrefix(issuer, "https://"):
		w := r.written[i]
		name, ok := aws.ProviderName(w.Text)
		if w.Member != "Federated" || !ok {
			return nil, nil, errorf.Errorf("grant %d's provider is not written as a Federated principal naming it", i+1)
		}
		// A claim of the provider's own is its name after the provider's
		// and a colon. One holding a colon is a key the parser kept as
		// written, another provider's or AWS's: the claims AWS reads of an
		// OIDC token, the ones the parser reads exactly, hold none.
		return map[string]string{"Federated": w.Text}, func(claim trust.ClaimKey) string {
			if strings.Contains(string(claim), ":") {
				return string(claim)
			}
			return name + ":" + string(claim)
		}, nil
	}
	return nil, nil, errorf.Errorf("grant %d: %w", i+1, ErrNoPrincipal)
}

// alternative is one way a claim's set is met: each operator it writes
// the claim under and the values that operator lists. All of them hold of
// a value the alternative admits.
type alternative map[string][]string

// alternativesOf is a claim's set as the alternatives that write it: one
// for a value, a pattern or a value in any case; one for an intersection,
// each of its patterns under its own operator; and, for a union, one for
// each kind of value or pattern its members are, listing those members in
// order, and one for each intersection among them. anyValue writes every
// operator ForAnyValue. The error completes "grant n's set on claim".
func alternativesOf(set eval.StringSet, anyValue bool) ([]alternative, error) {
	c, err := constraintOf(set)
	if err != nil {
		// err repeats the set, and a refusal repeats nothing of a policy.
		return nil, errors.New("is not read back")
	}
	members := []Constraint{c}
	if c.Kind == kindUnion {
		members = c.Members
	}
	var out []alternative
	grouped := map[string]int{}
	for _, m := range members {
		if m.Kind == kindIntersection {
			a := alternative{}
			for _, p := range m.Members {
				operator, err := operatorOf(p, anyValue)
				if err != nil {
					return nil, err
				}
				if a[operator] != nil {
					return nil, errorf.Errorf("is an intersection of two patterns %s reads alike, which no one condition writes", operator)
				}
				a[operator] = []string{p.Value}
			}
			out = append(out, a)
			continue
		}
		operator, err := operatorOf(m, anyValue)
		if err != nil {
			return nil, err
		}
		at, ok := grouped[operator]
		if !ok {
			at, grouped[operator] = len(out), len(out)
			out = append(out, alternative{})
		}
		out[at][operator] = append(out[at][operator], m.Value)
	}
	return out, nil
}

// operatorOf is the operator a value, a pattern or a value in any case is
// written under, or why it has none.
func operatorOf(c Constraint, anyValue bool) (string, error) {
	var operator string
	switch c.Kind {
	case kindExact:
		operator = "StringEquals"
	case kindLike:
		operator = "StringLike"
	case kindAnycase:
		operator = "StringEqualsIgnoreCase"
	default:
		return "", errorf.Errorf("is %s, which no condition writes", c.Kind)
	}
	if strings.Contains(c.Value, "${") {
		return "", errVariable
	}
	if anyValue {
		operator = "ForAnyValue:" + operator
	}
	return operator, nil
}

// across is every condition of conditions met with each alternative of a
// claim written under key: the cross product, each condition copied. Two
// claims are two keys, so no key is written twice under one operator.
func across(conditions []map[string]map[string][]string, key string, alternatives []alternative) []map[string]map[string][]string {
	var out []map[string]map[string][]string
	for _, condition := range conditions {
		for _, a := range alternatives {
			c := make(map[string]map[string][]string, len(condition)+1)
			for operator, keys := range condition {
				c[operator] = make(map[string][]string, len(keys)+1)
				for k, v := range keys {
					c[operator][k] = v
				}
			}
			for operator, values := range a {
				if c[operator] == nil {
					c[operator] = map[string][]string{}
				}
				c[operator][key] = values
			}
			out = append(out, c)
		}
	}
	return out
}

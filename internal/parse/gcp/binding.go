package gcp

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// Member is one member of an IAM binding, as ParseMembers reads it. Text
// is the member as written. A workload identity pool principal is taken
// apart into the pool it names and what it selects from the pool; every
// other member, a user, a group, a service account, a workforce pool
// principal, keeps Text alone, so that a member this parser does not
// model still appears in the list rather than vanishing from it.
type Member struct {
	Text      string
	Role      string
	Condition string // the binding's condition expression, "" when it has none or a version 1 read left it out (HidesCondition)
	Pool      string // projects/<project>/locations/<location>/workloadIdentityPools/<pool>, the fixed text in Google's spelling and the values as written; "" when Text is not a workload identity pool principal
	Selector  string // what follows the pool: subject/<value>, attribute.<name>/<value>, group/<value>, *, a form Google does not document, or ""
	Attribute string // google.subject, attribute.<name> or google.groups when Selector is one of the three documented forms that name a value
	Value     string // the value the selector names
	Resource  string // the resource the policy is set on, as a Cloud Asset search result names it; "" for a policy handed over alone

	form        memberForm
	spelling    resemblance
	binding     string // bindings[i]
	source      string // bindings[i].members[j]
	raw         []byte // the binding's own bytes
	conditioned bool   // whether the binding carries a condition, with an expression or not
}

// resemblance is how a member's fixed text, the scheme, the host and the
// segments projects, locations and workloadIdentityPools, matches the text
// Google prints: exactly when neither flag is set, or in a way the pages
// do not settle, a piece spelt in another ASCII case or holding a percent
// escape. RFC 3986 makes a scheme case-insensitive and lets a host hold
// percent-encoding, so both spellings exist for a URL; whether IAM reads a
// principal identifier as one is what is not stated.
type resemblance struct {
	miscased bool
	escaped  bool
}

// matches reports whether a piece of fixed text is the one Google prints
// under some reading, recording the reading it needs. A percent escape is
// never decoded (see Bind), so a piece holding one is undecided against
// any text; a piece that differs otherwise is another piece under every
// reading.
func (r *resemblance) matches(got, want string) bool {
	switch {
	case got == want:
		return true
	case strings.Contains(got, "%"):
		r.escaped = true
		return true
	case equalFoldASCII(got, want):
		r.miscased = true
		return true
	}
	return false
}

// memberForm is which of the forms Google documents a pool member takes.
// The scheme is part of the form: a subject is selected by principal://,
// the other three by principalSet://, and a selector under the other
// scheme is a form Google does not document, as is an empty or absent
// selector. A selector whose kind, the text before its first slash, holds
// a percent escape has no form as written and, decoded, may have any: it
// is kept apart from the undocumented forms so that the sentence about it
// names the escape, though both are read as the whole pool.
type memberForm int

const (
	formUndocumented memberForm = iota
	formEscaped                 // a percent escape where the form is named
	formSubject                 // principal://…/subject/<value>
	formAttribute               // principalSet://…/attribute.<name>/<value>
	formGroup                   // principalSet://…/group/<value>
	formPool                    // principalSet://…/*
)

// ParseMembers reads an IAM policy into the members of its bindings in
// document order, each with its role and the binding's condition. The
// policy may come alone, as getIamPolicy returns it; inside one result of
// Cloud Asset's searchAllIamPolicies, under "policy" beside the resource
// the policy is set on; or in a page of such results. The query that
// finds the bindings on a pool is the collector's,
// policy:workloadIdentityPools: observed on 2026-10-09, it found a pool's
// principal:// and principalSet:// members alike, where
// policy:principalSet found the principalSet:// ones alone. A policy with
// no bindings has no members, and a search result's policy holds only the
// bindings that matched the query. A page that carries a
// nextPageToken is refused, so that a policy on a later page never reads
// as absent. An error otherwise means the input is none of the three: not
// one JSON value in valid UTF-8, not an object, an object in none of the
// shapes or in two of them at once, or a member written twice or with a
// type the API does not define; a member that could not be read would
// otherwise vanish from the list, and a member that vanishes is silence.
func ParseMembers(policy []byte) ([]Member, error) {
	members, err := parseMembers(policy)
	if err != nil {
		return nil, fmt.Errorf("IAM policy: %w", err)
	}
	return members, nil
}

// The members that mark each shape, under the two spellings proto3 JSON
// accepts, and the documented name each spells. An object with none of
// them, other than the empty object, is refused: a shape this parser does
// not know read as a policy with no bindings would be silence about every
// binding it holds.
var (
	policyMarks = spellings{"version": "version", "bindings": "bindings", "auditConfigs": "auditConfigs", "audit_configs": "auditConfigs", "etag": "etag"}
	resultMarks = spellings{"resource": "resource", "assetType": "assetType", "asset_type": "assetType", "project": "project", "folders": "folders", "organization": "organization", "policy": "policy", "explanation": "explanation"}
	pageMarks   = spellings{"results": "results", "nextPageToken": "nextPageToken", "next_page_token": "nextPageToken"}
)

func parseMembers(policy []byte) ([]Member, error) {
	root, err := readDocument(policy)
	if err != nil {
		return nil, err
	}
	if root.kind != kindObject {
		return nil, fmt.Errorf("the document is %s, not an IAM policy", root.kind)
	}
	for _, marks := range []spellings{policyMarks, resultMarks, pageMarks} {
		if err := exactlySpelt(root, marks); err != nil {
			return nil, err
		}
	}
	isPolicy, isResult, isPage := marked(root, policyMarks), marked(root, resultMarks), marked(root, pageMarks)
	switch {
	case isPolicy && isResult, isPolicy && isPage, isResult && isPage:
		return nil, errors.New("the document carries the members of both a policy and a policy search result or a page of results, so it is neither")
	case isResult:
		return searchResult(root, "")
	case isPage:
		token, err := only(root, "nextPageToken", kindString, "")
		if err != nil {
			return nil, err
		}
		if token != nil && token.text != "" {
			return nil, errors.New("the page carries a nextPageToken, so there are policies this document does not hold; read every page")
		}
		results, err := only(root, "results", kindList, "")
		if err != nil || results == nil {
			return nil, err
		}
		var members []Member
		for i, item := range results.items {
			where := "results[" + strconv.Itoa(i) + "]"
			if item.kind != kindObject {
				return nil, fmt.Errorf("%s is %s, not a policy search result", where, item.kind)
			}
			if !marked(item, resultMarks) {
				return nil, errors.New(where + " is not a policy search result: none of " + strings.Join(documented(resultMarks), ", "))
			}
			found, err := searchResult(item, where+".")
			if err != nil {
				return nil, err
			}
			members = append(members, found...)
		}
		return members, nil
	case isPolicy || len(root.members) == 0:
		return bindingsOf(root, "")
	}
	return nil, errors.New("the document is not an IAM policy, a policy search result or a page of results: none of " + strings.Join(slices.Concat(documented(policyMarks), documented(resultMarks), documented(pageMarks)), ", "))
}

// marked reports whether an object writes at least one of the members that
// mark a shape.
func marked(v *value, marks spellings) bool {
	return slices.ContainsFunc(v.members, func(m member) bool { _, ok := marks[m.name]; return ok })
}

// documented lists the names a shape's members are documented under, once
// each, in name order.
func documented(marks spellings) []string {
	return slices.Compact(slices.Sorted(maps.Values(marks)))
}

// exactlySpelt refuses an object with a member that matches a shape's
// member only in ASCII case: read as another member it would drop a
// policy without a trace, and read as the member it resembles it would be
// a guess about the API.
func exactlySpelt(v *value, marks spellings) error {
	for _, m := range v.members {
		if near, ok := resembles(m.name, marks); ok {
			return fmt.Errorf("the member %s differs from %s only in case, so the document is not read", quote(m.name), quote(near))
		}
	}
	return nil
}

// searchResult reads one IamPolicySearchResult: the policy under "policy",
// each member carrying the resource the policy is set on. where prefixes
// the sources of the members, for a result inside a page.
func searchResult(v *value, where string) ([]Member, error) {
	policy, err := only(v, "policy", kindObject, strings.TrimSuffix(where, "."))
	if err != nil || policy == nil {
		return nil, err
	}
	resource, err := only(v, "resource", kindString, strings.TrimSuffix(where, "."))
	if err != nil {
		return nil, err
	}
	members, err := bindingsOf(policy, where+"policy.")
	for i := range members {
		members[i].Resource = textOf(resource)
	}
	return members, err
}

// bindingsOf reads the bindings of one policy object. where prefixes the
// sources of the members: "" for a policy handed over alone.
func bindingsOf(policy *value, where string) ([]Member, error) {
	bindings, err := only(policy, "bindings", kindList, strings.TrimSuffix(where, "."))
	if err != nil || bindings == nil {
		return nil, err
	}
	var members []Member
	for i, b := range bindings.items {
		at := where + "bindings[" + strconv.Itoa(i) + "]"
		if b.kind != kindObject {
			return nil, fmt.Errorf("%s is %s, not a binding", at, b.kind)
		}
		role, err := only(b, "role", kindString, at)
		if err != nil {
			return nil, err
		}
		list, err := only(b, "members", kindList, at)
		if err != nil {
			return nil, err
		}
		condition, err := only(b, "condition", kindObject, at)
		if err != nil {
			return nil, err
		}
		var expression *value
		if condition != nil {
			if expression, err = only(condition, "expression", kindString, at+".condition"); err != nil {
				return nil, err
			}
		}
		if list == nil {
			continue
		}
		// The members of a binding share one copy of its bytes: nothing
		// writes a member's raw, and Bind copies it into a Source of its own,
		// while a copy for each member would hold the binding once a member.
		raw := slices.Clone(b.raw)
		for j, item := range list.items {
			source := at + ".members[" + strconv.Itoa(j) + "]"
			if item.kind != kindString {
				return nil, fmt.Errorf("%s is %s, not a string", source, item.kind)
			}
			m := parseMember(item.text)
			m.Role, m.Condition = textOf(role), textOf(expression)
			m.conditioned = condition != nil
			m.binding, m.source, m.raw = at, source, raw
			members = append(members, m)
		}
	}
	return members, nil
}

// only is the one value written under a member, by its documented name or
// its proto spelling, nil when the member is absent or null. A member
// written twice, the two spellings counted together, or with a type the
// API does not define for it, is an error: a policy read either way could
// drop a member or a condition without a trace. where names the object
// for the sentence, "" for the document itself.
func only(v *value, name string, want kind, where string) (*value, error) {
	var found []*value
	for _, m := range v.members {
		if m.name == name || policyMarks[m.name] == name || resultMarks[m.name] == name || pageMarks[m.name] == name {
			found = append(found, m.value)
		}
	}
	of := ""
	if where != "" {
		of = " of " + where
	}
	switch {
	case len(found) > 1:
		return nil, fmt.Errorf("the member %s%s is written %d times", quote(name), of, len(found))
	case len(found) == 0 || found[0].kind == kindNull:
		return nil, nil
	case found[0].kind != want:
		return nil, fmt.Errorf("the member %s%s is %s, not %s", quote(name), of, found[0].kind, policyTypes[want])
	}
	return found[0], nil
}

// policyTypes names the type an IAM policy gives a member, for the error
// about one written with another.
var policyTypes = map[kind]string{kindString: "a string", kindList: "a list", kindObject: "an object"}

func textOf(v *value) string {
	if v == nil {
		return ""
	}
	return v.text
}

// The fixed text of a workload identity pool principal, as Google prints
// it: the two schemes, the host, and the segments around the values.
const (
	principalScheme    = "principal"
	principalSetScheme = "principalSet"
	principalHost      = "iam.googleapis.com"
)

// parseMember takes a member apart when it is a workload identity pool
// principal in one of the forms Google documents:
//
//	principal://iam.googleapis.com/projects/P/locations/L/workloadIdentityPools/POOL/subject/VALUE
//	principalSet://iam.googleapis.com/projects/P/locations/L/workloadIdentityPools/POOL/group/VALUE
//	principalSet://iam.googleapis.com/projects/P/locations/L/workloadIdentityPools/POOL/attribute.NAME/VALUE
//	principalSet://iam.googleapis.com/projects/P/locations/L/workloadIdentityPools/POOL/*
//
// or resembles one: the scheme, the host and the segments projects,
// locations and workloadIdentityPools are Google's own text, and a member
// that spells any of them in another ASCII case, or with a percent escape,
// names the same pool under a reading the pages do not settle, which is
// kept on the member for Bind to state. The scheme alone is matched by
// case and never by escape: RFC 3986 defines a scheme as letters, digits,
// "+", "-" and ".", with no percent-encoding, so text holding "%" before
// "://" is no scheme. The segments that carry values, the project, the
// location, the pool and the selector, are kept as written, percent
// escapes included, for Bind to weigh; a value segment left empty names
// no pool. A selector on the pool that is none of the four forms, or is
// absent, keeps the pool and the selector with no attribute; a member that
// names no pool under any reading keeps its text alone.
func parseMember(text string) Member {
	m := Member{Text: text}
	scheme, rest, ok := strings.Cut(text, "://")
	if !ok {
		return m
	}
	var set bool
	switch {
	case scheme == principalScheme, scheme == principalSetScheme:
		set = scheme == principalSetScheme
	case equalFoldASCII(scheme, principalScheme), equalFoldASCII(scheme, principalSetScheme):
		set, m.spelling.miscased = len(scheme) == len(principalSetScheme), true
	default:
		return m
	}
	host, path, _ := strings.Cut(rest, "/")
	parts := strings.SplitN(path, "/", 7)
	if len(parts) < 6 {
		return Member{Text: text}
	}
	// A piece that matched before one that did not may have left a flag
	// on m, so a member that names no pool is returned afresh.
	fixed := [...]struct{ got, want string }{{host, principalHost}, {parts[0], "projects"}, {parts[2], "locations"}, {parts[4], "workloadIdentityPools"}}
	for _, piece := range fixed {
		if !m.spelling.matches(piece.got, piece.want) {
			return Member{Text: text}
		}
	}
	pool := resourceName{project: parts[1], location: parts[3], pool: parts[5]}
	if pool.project == "" || pool.location == "" || pool.pool == "" {
		return Member{Text: text}
	}
	m.Pool = pool.poolName()
	if len(parts) == 7 {
		m.Selector = parts[6]
	}
	kind, value, _ := strings.Cut(m.Selector, "/")
	switch {
	case strings.Contains(kind, "%"):
		m.form = formEscaped
	case set && m.Selector == "*":
		m.form = formPool
	case !set && kind == "subject" && value != "":
		m.form, m.Attribute, m.Value = formSubject, "google.subject", value
	case set && kind == "group" && value != "":
		m.form, m.Attribute, m.Value = formGroup, "google.groups", value
	case set && strings.HasPrefix(kind, "attribute.") && kind != "attribute." && value != "":
		m.form, m.Attribute, m.Value = formAttribute, kind, value
	}
	return m
}

// Bind is the grant a binding's member gives the identities of this
// provider on the target, typically a service account under
// roles/iam.workloadIdentityUser: the Meet of what the provider admits
// with what the member selects, carrying both documents' facts and both
// documents' bytes. It is false when the member is not a binding on this
// provider: it is not a workload identity pool principal under any
// reading, a user, a service account, a workforce pool principal, or it
// names another pool; and when the Provider or the Member is not one the
// parser produced, since there is no document behind either to quote.
//
// A member on a subject or an attribute is resolved through the
// provider's attribute mapping exactly as a condition on the same name
// is, and a member the mapping cannot attribute to a claim admits the
// whole pool with the reason stated, since a Term keyed on the mapping
// text would admit nobody. Google's own default mapping for AWS providers
// maps attribute.aws_role by an expression, and a member on it is the
// common binding for such a provider, so that one expression is read
// backwards, by Google's definitions, into the ARNs it selects
// (assumedRole).
//
// Every form the pages do not settle is read as the widest thing it may
// be, with the doubt stated, so that a binding that may exist never reads
// as absent. A member that selects from the pool by a form Google
// documents for no workload identity pool, or for the GKE pool alone,
// namespace/NAMESPACE, a subject under principalSet://, a star under
// principal://, an empty or absent selector, is read as the whole pool:
// whether IAM accepts it and what it would select are not stated, and the
// union of every reading is at most the pool. A member whose fixed text
// is Google's only under a reading the pages do not give, another ASCII
// case or a percent escape, is read as the principal it resembles. A
// principal identifier is URL-path text, and whether Google decodes
// percent escapes in one is not documented on the pages read, so an
// escape is never decoded and never compared as written either: in the
// fixed text it leaves whether the member is a pool principal undecided;
// in the pool it leaves whether the member names this provider's pool
// undecided, and the member is read as binding it; in the selector's kind
// it leaves the form undecided, and the member is read as the whole pool;
// in a value it leaves the claim Unknown.
func (p Provider) Bind(m Member, target trust.TargetRef) (trust.Grant, bool) {
	r := &reading{}
	if !p.applies(r, m) {
		return trust.Grant{}, false
	}
	admits := meetTerm(p.admits, r.selected(p.resolver, m))
	r.conditioned(m)
	for _, c := range r.caveats {
		admits = admits.WithCaveat(c)
	}
	return trust.Grant{
		Target:    target,
		Issuer:    p.issuer,
		Admits:    admits,
		Effect:    trust.Allow,
		Anomalies: canonical(slices.Concat(p.Anomalies, r.anomalies)),
		Source:    slices.Concat([]byte(`{"provider": `), p.raw, []byte(`, "binding": `), m.raw, []byte(`}`)),
	}, true
}

// Binds reports whether Bind binds m to this provider, which rests on the
// pool m names and on nothing else of it.
func (p Provider) Binds(m Member) bool { return p.applies(&reading{}, m) }

// Undecided reports whether Bind binds m to this provider on a reading
// that leaves undecided whether the binding applies at all, and so
// whether the grant it gives lets anyone in: the member names this
// provider's pool only under a reading the pages do not settle (samePool),
// is a workload identity pool's principal only under one (respelt), selects
// from the pool by a form whose acceptance the pages do not state, or by
// an attribute the mapping maps nothing to (selected), or sits on a binding whose condition this parser does not
// evaluate or a version 1 read left out (conditioned). The grant then
// states the doubt as a caveat, as every grant of an upper bound does, and
// this is what tells the doubt apart: a reader that places the grant
// places it as one that may let nobody in, never as certain. It is false
// where Bind does not bind m, and where every doubt Bind states is about
// what the binding admits rather than whether it applies. It reads the
// member as Bind reads it, through the same functions, so that the two
// cannot disagree.
func (p Provider) Undecided(m Member) bool {
	r := &reading{}
	if !p.applies(r, m) {
		return false
	}
	r.selected(p.resolver, m)
	r.conditioned(m)
	return r.undecided
}

// applies reports whether member m's binding may apply to this provider,
// a provider and a member the parser produced and a member that names a
// pool, and states on r each doubt about whether it does: whether the
// member's pool is this provider's (samePool), and whether the member is a
// workload identity pool's principal at all (respelt).
func (p Provider) applies(r *reading, m Member) bool {
	if p.raw == nil || m.raw == nil || m.Pool == "" || !p.samePool(r, m) {
		return false
	}
	r.respelt(m)
	return true
}

// conditioned states on r the doubt about a member whose binding carries
// a condition this parser does not evaluate (UnevaluatedCondition), or
// whose role hides one (HiddenCondition): the binding may hold for no
// request at all.
func (r *reading) conditioned(m Member) {
	if condition, ok := m.UnevaluatedCondition(); ok {
		r.undecide(condition)
	}
	if hidden, ok := m.HiddenCondition(); ok {
		r.undecide(hidden)
	}
}

// assumedRoleMark is the text by which Google's default mapping for AWS
// providers tells an assumed role's ARN from any other.
const assumedRoleMark = "assumed-role"

// assumedRole is what a member on attribute.aws_role selects under Google's
// default mapping for AWS providers, applies saying why that mapping is the
// one applied: the ARNs, assertion.arn, that the mapping's expression
// (awsRoleExpression) gives the member's value. Google defines extract on
// its reference of attributes
// (https://docs.cloud.google.com/iam/docs/conditions-attribute-reference,
// last updated 2026-10-07, read 2026-10-09), to which its pages on the
// mapping link: with a suffix alone, "The characters before the first
// occurrence of the suffix, or an empty string if there are no characters
// before the suffix"; with both, "The characters between the first
// occurrence of the prefix and the first subsequent occurrence of the
// suffix, or an empty string if there are no characters between the prefix
// and the suffix"; and "If you specify a prefix or suffix that don't appear
// in the attribute, or if the suffix appears only before the prefix, the
// extract() function returns an empty string." So an ARN that holds
// assumed-role maps to the text before its first assumed-role/, then
// assumed-role/, then the text from there to the next slash; any other ARN
// maps to itself. Read backwards, a value that is an assumed role's ARN,
// text P holding no assumed-role/, then assumed-role/, then a role's name R
// holding no slash, both present, is given to exactly the ARNs P
// assumed-role/R/ followed by anything, every session of that role; a value
// that holds no assumed-role is given to that ARN alone, since every value
// the first branch gives holds assumed-role/. Any other value is not read
// backwards, nor is one written with a percent escape, nor a role's ARN
// holding a character this parser's patterns read as a wildcard: arn is
// then Unknown with the doubt stated. The reading is a fact on the grant,
// with what it rests on: that the default mapping is the one Google
// applies, and Google's definition of extract.
func (r *reading) assumedRole(res resolver, m Member, applies string) eval.Term {
	claim := res.claim("arn")
	selects := "the member selects attribute.aws_role " + quote(m.Value)
	if strings.Contains(m.Value, "%") {
		r.doubt(trust.Anomaly{Kind: trust.Unmodelled, Claim: claim, Construct: "%", Message: "the member's value " + quote(m.Value) + " contains \"%\"" + percentDoubt + "the value is not read and " + string(claim) + " is read as unconstrained", Source: m.source})
		return eval.Term{claim: eval.Unknown("percent escape")}
	}
	var arns eval.StringSet
	var shortest int
	before, role, _ := strings.Cut(m.Value, assumedRoleMark+"/")
	switch {
	case !strings.Contains(m.Value, assumedRoleMark):
		r.note(trust.Anomaly{Kind: DefaultMapping, Claim: claim, Construct: "attribute.aws_role", Message: selects + "; " + applies + ", which gives that value, an ARN that holds no assumed-role, to that ARN alone, so arn is read as that ARN", Source: m.source})
		arns, shortest = eval.Exact(m.Value), len(m.Value)
	case before == "" || role == "" || strings.Contains(role, "/"):
		r.doubt(trust.Anomaly{Kind: trust.Unmodelled, Claim: claim, Construct: "attribute.aws_role", Message: selects + "; " + applies + ", and this parser reads a value of it in two forms only, an assumed role's ARN, which is text, then assumed-role/, then a role's name holding no slash, and an ARN that holds no assumed-role, so which ARNs it selects is not stated and arn is read as unconstrained", Source: m.source})
		return eval.Term{claim: eval.Unknown("aws role")}
	case strings.ContainsAny(m.Value, "*?"):
		wildcard := m.Value[strings.IndexAny(m.Value, "*?")]
		r.doubt(trust.Anomaly{Kind: trust.Unmodelled, Claim: claim, Construct: string(wildcard), Message: selects + ", which holds \"*\" or \"?\", which this parser's patterns read as a wildcard, so the ARNs of the role's sessions cannot be stated as a pattern and arn is read as unconstrained", Source: m.source})
		return eval.Term{claim: eval.Unknown("aws role")}
	default:
		r.note(trust.Anomaly{Kind: DefaultMapping, Claim: claim, Construct: "attribute.aws_role", Message: selects + "; " + applies + ", which gives that value to the ARN of every session of the role it names, " + quote(m.Value+"/") + " followed by the session's name, reading extract as Google defines it, so arn is read as those ARNs", Source: m.source})
		arns, shortest = eval.Glob(m.Value+"/*"), len(m.Value)+1
	}
	// The default maps google.subject from assertion.arn, so every ARN read
	// here is a subject, whose length Google limits.
	if shortest > subjectLimit {
		r.doubt(trust.Anomaly{Kind: SubjectLength, Claim: claim, Construct: "attribute.aws_role", Message: selects + ", and every ARN Google's default mapping gives that value is at least " + strconv.Itoa(shortest) + " bytes long" + subjectLimitDoubt(claim, "such an ARN"), Source: m.source})
	}
	return eval.Term{claim: arns}
}

// conditionHidden is what Google writes into the name of a role whose
// binding has a condition, when the policy is read at version 1.
const conditionHidden = "_withcond_"

// HidesCondition reports whether a binding's role is written the way Google
// writes the role of a binding that has a condition when the policy is read
// at version 1: "For role bindings that include a condition, IAM appends
// the string _withcond_ to the role name, followed by a hash value; for
// example, roles/iam.serviceAccountAdmin_withcond_2b17cc25d2cd9e2c54d8.
// The condition itself is not present."
// (https://docs.cloud.google.com/iam/docs/allow-policies, read
// 2026-10-09). Such a binding is conditioned on something the policy does
// not show, and is read as holding unconditionally with the doubt stated:
// never as no binding, and never as a binding of the role its name begins
// with, which is a guess about a name Google rewrote. Every reader of a
// role in this engine asks this function, so that the rule is one rule. A
// role that holds the marker anywhere, a custom role's ID among them, is
// read so: the reading only ever adds a doubt or a way in.
func HidesCondition(role string) bool { return strings.Contains(role, conditionHidden) }

// HiddenCondition is the doubt about a member whose binding's role hides
// its condition (HidesCondition), as Bind states it on the member's grant,
// and whether there is one: the grant is read as if the binding applied
// unconditionally. A reader that answers for such a member without Bind,
// one that names anyone, say, states the same fact in the same words.
func (m Member) HiddenCondition() (trust.Anomaly, bool) {
	if !HidesCondition(m.Role) {
		return trust.Anomaly{}, false
	}
	return trust.Anomaly{Kind: trust.Unmodelled, Construct: conditionHidden, Message: "the binding's role is written " + quote(m.Role) + ", the name Google gives a role whose binding has a condition that a version 1 read leaves out, so the condition is not read and the grant is read as if the binding applied unconditionally", Source: m.binding + ".role"}, true
}

// Conditioned reports whether the member's binding carries a condition,
// one that writes no expression among them, whose meaning is not known.
func (m Member) Conditioned() bool { return m.Condition != "" || m.conditioned }

// UnevaluatedCondition is the doubt about a member whose binding carries a
// condition, as Bind states it on the member's grant, and whether there is
// one: this parser evaluates no binding's condition, so the grant is read
// as if the binding applied unconditionally, which only widens it. The
// condition is quoted as every sentence of this parser quotes a document,
// at most quoteLimit bytes of it. A reader that answers for such a member
// without Bind, one that names anyone or whose pool's providers were not
// read, states the same fact in the same words, as it does
// HiddenCondition's.
func (m Member) UnevaluatedCondition() (trust.Anomaly, bool) {
	switch {
	case !m.Conditioned():
		return trust.Anomaly{}, false
	case m.Condition == "":
		return trust.Anomaly{Kind: trust.Unmodelled, Construct: "condition", Message: "the binding carries a condition with no expression, so what it rests on is not read; the grant is read as if the binding applied unconditionally", Source: m.binding + ".condition"}, true
	}
	return trust.Anomaly{Kind: trust.Unmodelled, Construct: "condition", Message: "the binding carries the condition " + quote(m.Condition) + ", which this parser does not evaluate; the grant is read as if the binding applied unconditionally", Source: m.binding + ".condition"}, true
}

// samePool reports whether the member's pool is this provider's. Names
// compare segment by segment, and a segment of the member's that holds a
// percent escape compares under neither reading; a project spelt by
// number on one side and by ID on the other cannot be told apart from
// these two documents alone either. A member whose pool differs in no
// segment and is undecided in one is read as binding this provider, the
// wide reading, with the doubt stated. The provider's own name is compared
// as written: Google returns it, and a document that spells it with an
// escape carries a name that is not Google's. A provider whose name is not
// of the form the API returns cannot be placed in any pool, and every
// member is read as binding it, again with the doubt stated. A provider
// whose name spells the project by the ID of the project its reader was
// given is that project's, whose number the reader was given too
// (ParseProviderOfProject): a member that names the pool by number is
// compared with that number, as Google names a pool's principals, "You
// must use the project number, not the project ID, in the member
// identifier"
// (https://docs.cloud.google.com/iam/docs/workload-identity-federation-with-other-clouds,
// last updated 2026-10-08, read 2026-10-09), and a project has one
// number, so another number names another project's pool. A member that
// spells the project by ID is compared with the name as written. Under a
// provider whose name spells its project by number, such a member is
// read as binding it, and its doubt gives that sentence of Google's as
// the reason: whether IAM reads a member so spelt as naming the pool is
// what the pages do not settle, and reading it as naming none would
// narrow the grant on a reading Google does not state. A member that
// spells the project by the same ID as the provider's name is the same as
// written, and still not what Google says a member uses, whether or not a
// number given places the provider, so it carries the same doubt, and is
// read as binding this provider all the same.
func (p Provider) samePool(r *reading, m Member) bool {
	provider, ok := parseProviderName(p.Name)
	if !ok {
		r.undecide(trust.Anomaly{Kind: trust.Unmodelled, Construct: "name", Message: "the provider has no name of the form " + canonicalNameForm + ", so whether the member's pool " + quote(m.Pool) + " is this provider's is not stated; the binding is read as applying to this provider", Source: "name"})
		return true
	}
	member, _ := parsePoolName(m.Pool)
	if p.projectNumber != "" && member.numbered() {
		provider.project = p.projectNumber
	}
	switch {
	case differs(provider.location, member.location), differs(provider.pool, member.pool):
		return false
	case differs(provider.project, member.project) && provider.numbered() == member.numbered():
		return false
	case strings.Contains(m.Pool, "%"):
		r.undecide(trust.Anomaly{Kind: trust.Unmodelled, Construct: "%", Message: "the member names the pool " + quote(m.Pool) + ", which contains \"%\"" + percentDoubt + "whether it is the provider's pool " + quote(provider.poolName()) + " is not stated and the binding is read as applying to this provider", Source: m.source})
	case p.projectNumber != "" && !member.numbered():
		placed := provider
		placed.project = p.projectNumber
		r.undecide(trust.Anomaly{Kind: trust.Unmodelled, Construct: "pool", Message: "the member names the pool " + quote(m.Pool) + " by the project's ID, as the provider's name does, and the provider is placed by the project's number as " + quote(placed.poolName()) +
			"; Google says " + quote(memberByNumber) + ", so whether the member names this provider's pool is not stated, and the binding is read as applying to this provider", Source: m.source})
	case provider.project != member.project && provider.numbered():
		r.undecide(trust.Anomaly{Kind: trust.Unmodelled, Construct: "pool", Message: "the member names the pool " + quote(m.Pool) + " and the provider " + quote(provider.poolName()) +
			", the project by ID in the member and by number in the provider; Google says " + quote(memberByNumber) + ", so whether the member names this provider's pool is not stated, and the binding is read as applying to this provider", Source: m.source})
	case provider.project != member.project:
		r.undecide(trust.Anomaly{Kind: trust.Unmodelled, Construct: "pool", Message: "the member names the pool " + quote(m.Pool) + " and the provider " + quote(provider.poolName()) + "; whether they are the same project is not stated, so the binding is read as applying to this provider", Source: m.source})
	case !member.numbered():
		r.undecide(trust.Anomaly{Kind: trust.Unmodelled, Construct: "pool", Message: "the member names the pool " + quote(m.Pool) + " by the project's ID, as the provider's name does, and no number given places the provider; Google says " + quote(memberByNumber) +
			", so whether the member names this provider's pool is not stated, and the binding is read as applying to this provider", Source: m.source})
	}
	return true
}

// memberByNumber is Google's rule for the project in a pool member's
// identifier (samePool).
const memberByNumber = "You must use the project number, not the project ID, in the member identifier"

// differs reports whether a segment of the member's pool name is another
// than the provider's under every reading: the two are not the same text
// and the member's holds no percent escape, which decoded could spell the
// provider's.
func differs(provider, member string) bool {
	return provider != member && !strings.Contains(member, "%")
}

// percentDoubt is the middle of every sentence about a percent escape in
// a principal identifier: the fact the pages read do not settle.
const percentDoubt = "; whether Google decodes percent escapes in a principal identifier is not documented, so "

// fixedText names, for a sentence, the pieces of a principal identifier
// that are Google's own text rather than a value.
const fixedText = "the host iam.googleapis.com or the segments projects, locations and workloadIdentityPools"

// respelt records how the member's fixed text differs from Google's
// spelling, one fact per way it differs. The doubt is on the whole grant:
// it is the binding's existence that is undecided, not a claim.
func (r *reading) respelt(m Member) {
	if m.spelling.escaped {
		r.undecide(trust.Anomaly{Kind: trust.Unmodelled, Construct: "%", Message: "the member " + quote(m.Text) + " holds a percent escape in " + fixedText + percentDoubt + "whether it is a workload identity pool principal at all is not stated and it is read as the principal it resembles", Source: m.source})
	}
	if m.spelling.miscased {
		r.undecide(trust.Anomaly{Kind: trust.Unmodelled, Construct: "spelling", Message: "the member " + quote(m.Text) + " spells the scheme, " + fixedText + " in another case than Google prints it; whether Google reads it as a workload identity pool principal is not stated, so it is read as the principal it resembles", Source: m.source})
	}
}

// documentedForms ends every sentence about a selector Google does not
// document: what Google does document, and the reading that follows.
const documentedForms = "for a workload identity pool Google documents subject/VALUE under principal://, and group/VALUE, attribute.NAME/VALUE and * under principalSet://, and no other form, so whether Google accepts the member, and which identities it selects, is not stated; the whole pool is read as admitted"

// selected is what the member selects from the pool, as a conjunction
// to meet into the provider's set: nothing further for the whole pool,
// one value of the claim an attribute maps to, or, where the value cannot
// be attributed to a claim or the form cannot be read, nothing further
// with the doubt stated. The construct of an undocumented form is the
// selector's kind, the text before its first slash, so that a reporter
// counts members by the form rather than by the value; a selector with no
// kind is named whole, and an absent one by a phrase.
func (r *reading) selected(res resolver, m Member) eval.Term {
	switch m.form {
	case formPool:
		return nil
	// A selector of no form Google documents for the pool, as written or
	// once an escape is decoded, may make a member Google does not accept,
	// so whether the binding applies at all is in doubt, not only what it
	// selects.
	case formEscaped:
		r.undecide(trust.Anomaly{Kind: trust.Unmodelled, Construct: "%", Message: "the member selects from the pool by " + quote(m.Selector) + ", which contains \"%\"" + percentDoubt + "which identities it selects is not stated and the whole pool is read as admitted", Source: m.source})
		return nil
	case formUndocumented:
		kind, _, _ := strings.Cut(m.Selector, "/")
		construct, by := printable(kind), "selects from the pool by "+quote(m.Selector)
		switch {
		case m.Selector == "":
			construct, by = "no selector", "names the pool and selects nothing from it"
		case kind == "":
			construct = printable(m.Selector)
		}
		r.undecide(trust.Anomaly{Kind: trust.Unmodelled, Construct: construct, Message: "the member " + by + "; " + documentedForms, Source: m.source})
		return nil
	}
	if applies := res.mapping[m.Attribute].defaultRole; applies != "" {
		return r.assumedRole(res, m, applies)
	}
	root, field, _ := strings.Cut(m.Attribute, ".")
	claim, failed := res.resolve(reference{root: root, field: field})
	if failed != nil {
		selects := "the member selects " + m.Attribute + " " + quote(m.Value)
		if failed.unmapped {
			r.undecide(trust.Anomaly{Kind: trust.Unmodelled, Construct: failed.construct, Message: selects + ", which " + failed.why + ", so which claim the member constrains is not stated and the whole pool is read as admitted", Source: m.source})
			return nil
		}
		switch failed.about {
		case theProvider:
			r.doubt(trust.Anomaly{Kind: trust.Unmodelled, Construct: failed.construct, Message: selects + ", but " + failed.why + ", so nothing it says about the credential is modelled", Source: m.source})
		case theUnreadMapping:
			r.doubt(trust.Anomaly{Kind: trust.Unmodelled, Construct: failed.construct, Message: selects + ", but " + failed.why + ", so which claim the member constrains is not stated and the whole pool is read as admitted", Source: m.source})
		default:
			r.doubt(trust.Anomaly{Kind: trust.Unmodelled, Construct: failed.construct, Message: selects + ", which " + failed.why + ", so which claim the member constrains is not stated and the whole pool is read as admitted", Source: m.source})
		}
		return nil
	}
	switch {
	case m.form == formGroup:
		r.doubt(trust.Anomaly{Kind: trust.Unmodelled, Claim: claim, Construct: "group", Message: "the member selects the group " + quote(m.Value) + " of google.groups, which maps to the claim " + string(claim) + "; a list-valued claim is outside what this parser models, so " + string(claim) + " is read as unconstrained", Source: m.source})
		return eval.Term{claim: eval.Unknown("group membership")}
	case strings.Contains(m.Value, "%"):
		r.doubt(trust.Anomaly{Kind: trust.Unmodelled, Claim: claim, Construct: "%", Message: "the member's value " + quote(m.Value) + " contains \"%\"" + percentDoubt + "the value is not read and " + string(claim) + " is read as unconstrained", Source: m.source})
		return eval.Term{claim: eval.Unknown("percent escape")}
	case claim == res.subject() && len(m.Value) > subjectLimit:
		kind, _, _ := strings.Cut(m.Selector, "/")
		r.doubt(trust.Anomaly{Kind: SubjectLength, Claim: claim, Construct: kind, Message: "the member selects " + m.Attribute + " " + quote(m.Value) + ", which is " + strconv.Itoa(len(m.Value)) + " bytes long" + subjectLimitDoubt(claim, "that value"), Source: m.source})
	}
	return eval.Term{claim: eval.Exact(m.Value)}
}

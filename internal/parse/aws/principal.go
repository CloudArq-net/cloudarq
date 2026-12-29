package aws

import (
	"slices"
	"strconv"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/parse/casefold"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// AWSPrincipalIssuer is the pseudo-issuer of every AWS principal: an
// account, a role, a user, a session, the anonymous "*". Their identity is
// minted by AWS STS rather than by an OIDC provider, and it reaches a trust
// policy through the aws:PrincipalArn family of keys, which are the claims
// of this issuer.
//
// It is not spelled as a URL on purpose. Every issuer a Federated
// principal can name comes out of NormaliseIssuer with an https scheme or
// is a SAML provider ARN, and a service's issuer begins with
// ServiceIssuerPrefix, so no Service or Federated principal can land on
// this issuer; a Deny on the service sts.amazonaws.com must never subtract
// from every account's grant.
const AWSPrincipalIssuer trust.IssuerRef = "aws:sts"

// ServiceIssuerPrefix begins the pseudo-issuer of an AWS service principal:
// "aws:service:" followed by the service's name, ASCII lower-cased because
// a service principal is a DNS name. A service is not an identity provider
// and has no URL of its own, and a Federated principal can spell any host,
// cognito-identity.amazonaws.com among the four built-in providers, so a
// service that took the https form of its name would share an issuer with
// the provider of the same name, and a Deny on the one would subtract from
// the other's grants.
const ServiceIssuerPrefix = "aws:service:"

// Principals is the statement's Principal element: every principal it
// names, in document order, or one unreadable principal when it names
// nobody this parser can read. A statement always projects at least one
// grant, because a principal that exists and produces no grant is a
// statement dropped from the answer, one level down.
type Principals struct {
	list []principal
}

// nobody is the Principals of a statement whose principal could not be
// read: one unreadable principal, so that the statement still projects a
// grant. The findings that say why are recorded by the caller.
func nobody() Principals { return Principals{list: []principal{{kind: principalUnreadable}}} }

type principalKind int

const (
	// principalUnreadable names nobody this parser can read: NotPrincipal,
	// no Principal, a mis-shaped value, an unknown kind, a bad ARN. Its
	// grant has no issuer and admits everything, declared.
	principalUnreadable principalKind = iota
	// principalAnyone is "*" seen as every AWS principal, anonymous ones
	// included; principalAnyIssuer is the same "*" seen as every identity
	// whose issuer the statement does not name: every AWS service, and
	// every provider's tokens. One "*" is both, each assuming through its
	// own actions, so each projects its own grant.
	principalAnyone
	principalAnyIssuer
	principalAccount       // an AWS account, by bare id or root ARN
	principalIdentity      // an AWS role, user or federated-user session, by ARN
	principalOpaque        // an AWS principal whose ARN aws:PrincipalArn does not carry
	principalOIDC          // an OIDC provider, by ARN or by bare name
	principalSAML          // a SAML provider, by ARN
	principalService       // an AWS service
	principalCanonicalUser // an S3 canonical user id
	// principalOtherService is an AWS ARN of a service other than IAM or
	// STS, which names no principal this parser knows. It is read as an
	// opaque principal is, with its ARN Unknown and no account.
	principalOtherService
)

// principal is one thing a statement trusts, resolved to what the grant
// needs: an issuer, the identifier its own condition keys start with, the
// account it belongs to, and what its parse found. A widening finding
// means the grant admits everything as far as this parser can prove.
type principal struct {
	kind principalKind
	// member is the member of Principal the text sits under, "" for a
	// Principal that is "*" itself and for a principal no string names.
	member string
	// start and end are where the text's string literal is written in the
	// document, [start, end), both 0 for a principal no string names.
	start, end int
	text       string
	issuer     trust.IssuerRef
	identifier string         // OIDC: the provider name as written, which its condition keys start with
	ident      string         // OIDC: the identifier ASCII case-folded, the way every key is compared
	wideIdent  string         // OIDC: the identifier under the widest folding, when it holds a letter ASCII folding cannot place; "" otherwise
	account    string         // AWS: the account id, when the text names one
	unsent     []string       // service: the keys its request never carries, lower-cased, where that is known of the role's partition (Document.sending)
	undecided  trust.ClaimKey // opaque: the identity claim the text leaves Unknown
	findings   findings
}

// unmodelled is a principal whose grant admits everything, declared by a.
func unmodelled(kind principalKind, text string, issuer trust.IssuerRef, a trust.Anomaly) principal {
	p := principal{kind: kind, text: text, issuer: issuer}
	p.findings.widen(a)
	return p
}

// parsePrincipals reads Principal, or NotPrincipal, which AWS does not
// support in a role trust policy and which names who is excluded rather
// than who is admitted. Both together, neither, or a NotPrincipal leave the
// statement unevaluated.
func parsePrincipals(named, excluded *memberGroup, src string, f *findings) Principals {
	noPrincipal := trust.Anomaly{Kind: trust.Unmodelled, Construct: "Principal", Message: "the statement names no Principal, so who may assume the role through it is not known", Source: src + ".Principal"}
	switch {
	case named != nil && excluded != nil:
		f.widen(trust.Anomaly{Kind: DuplicateKey, Construct: "Principal", Message: "the statement has both Principal and NotPrincipal; the IAM grammar allows one, so who it names is not known", Source: src})
		return nobody()
	case excluded != nil:
		if len(excluded.values) > 1 {
			f.note(duplicated(*excluded, "who it excludes is not known", src))
		}
		f.widen(trust.Anomaly{Kind: trust.Unmodelled, Construct: "NotPrincipal", Message: "NotPrincipal is not supported in a role trust policy and names who is excluded rather than who is admitted, so who the statement admits is not known", Source: src + ".Principal"})
		return nobody()
	case named == nil:
		f.widen(noPrincipal)
		return nobody()
	}
	if len(named.values) > 1 {
		f.widen(duplicated(*named, "every principal named in any copy is taken and who the statement names is not known", src))
	}
	var list []principal
	for _, v := range named.values {
		list = append(list, principalsIn(v, src+".Principal", f)...)
	}
	if len(list) == 0 {
		f.widen(noPrincipal)
		return nobody()
	}
	return Principals{list: list}
}

// principalsIn reads one Principal value: "*", or an object of principal
// kinds each holding a string or a list of strings. A kind this parser
// does not know, or a value of the wrong shape, is a principal it cannot
// read, beside the ones it can. A kind written twice names every
// principal in every copy, each doubted: a decoder keeps one copy, so
// whether any one of them is deployed is not known.
func principalsIn(v *value, src string, f *findings) []principal {
	if v.kind == kindString && v.text == "*" {
		p := anyone(src)
		p.start, p.end = v.start, v.end
		return []principal{p}
	}
	if v.kind != kindObject {
		f.widen(trust.Anomaly{Kind: Malformed, Construct: "Principal", Message: "Principal is " + describe(v) + `, not "*" or an object, so who it names is not known`, Source: src})
		return []principal{{kind: principalUnreadable}}
	}
	var out []principal
	for _, g := range groupMembers(v, exactName) {
		var found []principal
		switch g.name {
		case "AWS", "Federated", "Service", "CanonicalUser":
			for _, val := range g.values {
				// An empty list names nobody and is outside the grammar,
				// which gives a list one or more values; whether IAM deploys
				// the document as written is not known, so the grants
				// beside it are upper bounds.
				if val.kind == kindArray && len(val.items) == 0 {
					f.doubt(trust.Anomaly{Kind: Malformed, Construct: g.name, Message: "the " + g.name + " principal lists no principals; the IAM grammar requires at least one, so whether the statement deploys as written is not known", Source: src})
					continue
				}
				found = append(found, principalsOfKind(g.name, val, src)...)
			}
		default:
			found = []principal{unmodelled(principalUnreadable, "", "", trust.Anomaly{Kind: trust.Unmodelled, Construct: g.name, Message: "the principal kind " + strconv.QuoteToASCII(g.name) + " is not AWS, Federated, Service or CanonicalUser, so who it names is not known", Source: src})}
		}
		if len(g.values) > 1 {
			for i := range found {
				found[i].findings.doubt(trust.Anomaly{Kind: DuplicateKey, Construct: g.name, Message: "the member " + g.name + " appears more than once in Principal; a JSON decoder keeps one and the deployed policy may carry either, so whether this principal is deployed is not known", Source: src})
			}
		}
		out = append(out, found...)
	}
	return out
}

// principalsOfKind reads one principal kind's value, a string or a list of
// strings, item by item. Each principal's grant stands alone, so an item
// that is not a string costs only its own grant, which admits everything,
// declared, and the readable principals beside it keep theirs.
func principalsOfKind(kind string, v *value, src string) []principal {
	items, inList := []*value{v}, false
	if v.kind == kindArray {
		items, inList = v.items, true
	}
	out := make([]principal, 0, len(items))
	for _, item := range items {
		switch {
		case item.kind == kindString:
			p := principalOfKind(kind, item.text, src)
			p.member, p.start, p.end = kind, item.start, item.end
			out = append(out, p)
		case inList:
			out = append(out, unmodelled(principalUnreadable, "", "", trust.Anomaly{Kind: Malformed, Construct: kind, Message: "the " + kind + " principal lists " + describe(item) + " where a string is expected, so who it names is not known", Source: src}))
		default:
			out = append(out, unmodelled(principalUnreadable, "", "", trust.Anomaly{Kind: Malformed, Construct: kind, Message: "the " + kind + " principal is " + describe(item) + " where a string or a list of strings is expected, so who it names is not known", Source: src}))
		}
	}
	return out
}

// principalOfKind reads one principal string. A policy variable is refused
// before the kind is read: the 2012 language resolves it per request, so
// the text is not the spelling of any principal and must never be compared
// as one, whatever the document's Version says.
func principalOfKind(kind, text, src string) principal {
	if reference, ok := variableReference(text); ok {
		return unmodelled(principalUnreadable, text, "", trust.Anomaly{Kind: trust.Unmodelled, Construct: reference, Message: "the " + kind + " principal " + strconv.QuoteToASCII(text) + " holds the policy variable " + reference + "; a policy variable is resolved per request and names no principal this parser can read, so who it names is not known", Source: src})
	}
	switch kind {
	case "AWS":
		return awsPrincipal(text, src)
	case "Federated":
		return federatedPrincipal(text, src)
	case "Service":
		return servicePrincipal(text, src)
	}
	return unmodelled(principalCanonicalUser, text, AWSPrincipalIssuer, trust.Anomaly{Kind: trust.Unmodelled, Construct: "CanonicalUser", Message: "a CanonicalUser principal is not modelled by this parser, so who it names is not known", Source: src})
}

// variableReference is the first "${…}" in text, or "${" when the
// reference is unterminated, and whether there is one.
func variableReference(text string) (string, bool) {
	i := strings.Index(text, "${")
	if i < 0 {
		return "", false
	}
	rest := text[i:]
	if j := strings.Index(rest, "}"); j >= 0 {
		return rest[:j+1], true
	}
	return "${", true
}

func anyone(src string) principal {
	p := principal{kind: principalAnyone, text: "*", issuer: AWSPrincipalIssuer}
	p.findings.note(trust.Anomaly{Kind: AnyPrincipal, Construct: "Principal", Message: "the statement applies to every principal, including anonymous ones", Source: src})
	return p
}

// faces is what the principal projects to, src being where the Principal
// element was read. "*" is every AWS principal and every other identity
// at once, and they assume a role through different actions, so they are
// two grants: the AWS face on the pseudo-issuer, and a face with no
// issuer for the identities whose issuer the statement does not name,
// every AWS service through sts:AssumeRole and every provider's tokens
// through the federated actions, because which of them a bare "*"
// admits is not stated anywhere read. The second face exists only when
// the statement may grant some assume action: its actions are not known,
// one of them is an assume action, or one holding a letter outside ASCII
// may be; a face admitting nobody through an action the statement never
// names would say nothing, and its sentence names the actions it may.
// So is a face of AWS services alone whose request a condition of the
// statement needs a key of that no service's carries (neverMetBy).
// Every other principal is one face.
//
// A Deny on "*" itself that writes no condition, and whose actions are
// sts:AssumeRole alone of the assume actions (AWSServices), is the
// exception: its second face refuses every AWS service, read exactly. "*"
// is every principal, "You can use a wildcard (*) to specify all
// principals"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html),
// and a Deny written so reaches service principals unless a condition
// spares them, as AWS's own example of aws:PrincipalIsAWSService spares
// them (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html).
// So that face, a Deny that names no issuer and is read exactly, refuses
// every AWS service and nothing else. {"AWS": "*"} is read as the same
// principal everywhere else, but no page read says it reaches a service
// principal; it, and a Deny on "*" through a web identity's or SAML's
// action, keep the second face unevaluated.
//
// A SAML provider's sign-ins are not modelled, so its grant admits
// everything, declared; but a Deny of one provider that writes no condition
// refuses every sign-in through it, whoever it signs in, which needs
// nothing modelled, and is read so, with every other finding on the
// principal kept (namesOneSAMLProvider).
func (p principal) faces(s Statement, src string) []principal {
	if p.kind == principalSAML && s.Effect == trust.Deny && len(s.Conditions.constraints) == 0 && namesOneSAMLProvider(p.text) {
		p.findings = p.findings.without(samlNotModelled(p.text, src))
		return []principal{p}
	}
	if p.kind != principalAnyone {
		return []principal{p}
	}
	var granted []string
	for _, action := range []string{assumeRole, assumeWithWebIdentity, assumeWithSAML} {
		if s.Actions.mayGrant(action) {
			granted = append(granted, action)
		}
	}
	if len(granted) == 0 {
		return []principal{p}
	}
	whose := "AWS services and identity providers' tokens"
	switch {
	case len(granted) == 1 && granted[0] == assumeRole:
		whose = "AWS services"
	case !slices.Contains(granted, assumeRole):
		whose = "identity providers' tokens"
	}
	other := principal{kind: principalAnyIssuer, member: p.member, start: p.start, end: p.end, text: p.text, findings: p.findings.clone()}
	if len(s.neverMetBy(other)) > 0 {
		return []principal{p}
	}
	if !s.deniesEveryService(p) {
		other.findings.widen(trust.Anomaly{Kind: trust.Unmodelled, Construct: "Principal", Message: "the statement applies to every principal, and which " + whose + " it covers through " + spellActions(granted) + " is not known", Source: src})
	}
	return []principal{p, other}
}

// deniesEveryService reports whether the second face of p refuses every
// AWS service (faces): the statement is a Deny that writes no condition,
// p is "*" itself, and its actions are sts:AssumeRole alone of the assume
// actions.
func (s Statement) deniesEveryService(p principal) bool {
	return s.Effect == trust.Deny && p.kind == principalAnyone && p.member == "" && len(s.Conditions.constraints) == 0 && s.IssuerlessPopulation() == AWSServices
}

// Population is who can present a credential that a grant naming no
// issuer admits. Two principals project such a grant: the face of "*" for
// every identity whose issuer the statement does not name, and a principal
// this parser could not read. Which of them a grant stands for decides how
// far out it lies, and it is read from the statement, never from a
// sentence this parser wrote about it.
//
// The zero value is EveryIssuer, the outermost, so an answer nobody
// computed can never read as a narrower one.
type Population int

const (
	// EveryIssuer is every identity any issuer vouches for. It holds people
	// with no account anywhere: an Amazon Cognito identity pool mints tokens
	// for guests, "unauthenticated identities are assumed by users who do
	// not log in to your app"
	// (https://docs.aws.amazon.com/cognito/latest/developerguide/iam-roles.html).
	EveryIssuer Population = iota
	// AWSServices is every AWS service, each of which assumes a role
	// through sts:AssumeRole, as AWS's own service-role trust policy shows:
	// "This trust policy allows the Amazon EC2 service to assume the role."
	// beside "Action": "sts:AssumeRole"
	// (https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-service.html).
	// Every other caller of that action is an AWS principal, since of
	// AssumeRole "You must call this API using active credentials."
	// (https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_request.html),
	// and the AWS face of "*" is their grant.
	AWSServices
	// AccountSAMLProviders is every SAML provider in the role's own
	// account: "SAML IDPs used in a role trust policy must be in the same
	// account that the role is in."
	// (https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_saml.html).
	// Who signs for each is not in the policy.
	AccountSAMLProviders
	// AWSServicesAndAccountSAMLProviders is both.
	AWSServicesAndAccountSAMLProviders
)

// IssuerlessPopulation is who a grant of this statement that names no
// issuer can admit. Such a grant is the face of the statement's "*" or the
// grant of a principal this parser could not read, and one answer serves
// every one of them: a principal it could not read may name anyone, so
// beside one the answer is every issuer, which that principal's own grant
// needs and the face of "*" beside it can only over-state. Otherwise every
// such grant is a face of "*", and the actions it assumes through decide:
// sts:AssumeRole alone is AWSServices, sts:AssumeRoleWithSAML alone is
// AccountSAMLProviders, the two together are both, and
// sts:AssumeRoleWithWebIdentity is every issuer, since any provider's token
// may be presented through it.
//
// A condition only narrows who the actions let in, so it never moves the
// answer, though one this parser could not read leaves the grants
// unevaluated. A member this parser does not model may name an action
// (ActionSet), and makes the answer every issuer.
//
// Only actions written out in full are read. Actions this parser could not
// read, and a pattern with a wildcard whatever it covers, make the answer
// every issuer. So does an action holding a letter outside ASCII that has
// a case of its own: AWS matches action names regardless of case, "The
// prefix and the action name are case insensitive."
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_action.html),
// and whether that reaches a long s or a dotless i, which would spell an
// assume action that ASCII folding reads as another string, is not
// documented.
// A statement that projects no grant without an issuer is answered
// EveryIssuer as well; there is nothing narrower to say of a grant it does
// not have.
func (s Statement) IssuerlessPopulation() Population {
	anyone := false
	for _, p := range s.Principals.list {
		switch p.kind {
		case principalUnreadable:
			return EveryIssuer
		case principalAnyone:
			anyone = true
		}
	}
	if !anyone || s.Actions.unknown {
		return EveryIssuer
	}
	services, saml := false, false
	for _, pattern := range s.Actions.patterns {
		action := eval.ShapeOf(pattern)
		switch {
		case action.Kind != eval.ShapeExact, foldsBeyondASCII(action.Text), action.Text == assumeWithWebIdentity:
			return EveryIssuer
		case action.Text == assumeRole:
			services = true
		case action.Text == assumeWithSAML:
			saml = true
		}
	}
	switch {
	case services && saml:
		return AWSServicesAndAccountSAMLProviders
	case services:
		return AWSServices
	case saml:
		return AccountSAMLProviders
	}
	return EveryIssuer
}

// ModelsPrincipalOf reports whether this parser can say what kind of
// identity the principal behind g names, g being a grant of this
// statement. It cannot for a CanonicalUser, an AWS ARN of a
// service other than IAM or STS, a Federated IAM ARN that is neither an
// OIDC nor a SAML provider, or any principal it could not read at all. The
// issuer such a grant is filed under, where it has one, is where the
// parser put it, not a population it can vouch for, so whoever places the
// grant must place it as if anyone could present a credential it admits.
// It is said here, from the statement, so that no reader has to tell it
// from a sentence this parser wrote.
func (s Statement) ModelsPrincipalOf(g trust.Grant) bool {
	for _, p := range s.Principals.list {
		if !p.modelled() && p.projects(g) {
			return false
		}
	}
	return true
}

// modelled reports whether the parser can say what kind of identity p
// names. An STS ARN of a kind it does not know, or a root ARN with no
// account, still names an identity of an AWS account, and is modelled as
// one whose ARN or account is Unknown.
func (p principal) modelled() bool {
	switch p.kind {
	case principalUnreadable, principalCanonicalUser, principalOtherService:
		return false
	}
	return true
}

// projects reports whether g, a grant of p's statement, is one p projects:
// it carries every finding p's reading recorded. A principal the parser
// does not model records a finding that names its kind or its text, and
// no grant of a principal it models carries that one. The exception errs
// outward: a principal with no finding of its own, which a missing or
// malformed Principal stands for, matches every grant of its statement.
// It is the statement's only principal unless Principal is written twice,
// and then the grants of the other copy are reported as not modelled too.
func (p principal) projects(g trust.Grant) bool {
	has := g.Anomalies
	return !slices.ContainsFunc(p.findings.anomalies, func(a trust.Anomaly) bool { return !slices.Contains(has, a) })
}

// awsPrincipal reads an AWS principal. A bare account id and the account's
// root ARN mean the same thing, every principal in that account, and are
// kept as the account constraint rather than normalised into each other.
// A role or user ARN, and a federated-user session ARN, are the values
// aws:PrincipalArn carries for those callers and are kept as written. A
// role session ARN is not: the request context of a session carries the
// role's ARN, which the session ARN does not spell, so the account is the
// constraint and the ARN is Unknown. AWS stores a role or user ARN as a
// unique id and shows the id once the principal is deleted, so a string
// that is neither an id nor an ARN is exactly that case; it, and an ARN of
// another service, are Unknown too.
//
// An ARN that no documented principal has, a wildcard in it, a region, an
// account that is not an id, a resource that is not the root, a role or a
// user, is Unknown as well, with the account kept when the field holds
// one: what IAM does with such a value at save time is not stated, and
// read as a literal it claimed the policy trusts a role named "*",
// exactly, for a document that either does not deploy or, were the
// wildcard honoured, admits every role in the account.
func awsPrincipal(text, src string) principal {
	if text == "*" {
		return anyone(src)
	}
	if isAccountID(text) {
		return principal{kind: principalAccount, text: text, issuer: AWSPrincipalIssuer, account: text}
	}
	opaque := func(kind string, undecided trust.ClaimKey, account, message string) principal {
		p := principal{kind: principalOpaque, text: text, issuer: AWSPrincipalIssuer, account: account, undecided: undecided}
		p.findings.doubt(trust.Anomaly{
			Kind: kind, Claim: undecided, Construct: text,
			Message: "the AWS principal " + strconv.QuoteToASCII(text) + " " + message,
			Source:  src,
		})
		return p
	}
	fields, ok := arnFields(text)
	if !ok {
		return opaque(trust.Unmodelled, arnClaim, "", "is neither an account id nor an ARN; it may be the unique id of a principal that has been deleted, so who it names is not known")
	}
	partition, service, region, account, resource := fields[1], fields[2], fields[3], fields[4], fields[5]
	if service != "iam" && service != "sts" {
		p := opaque(trust.Unmodelled, arnClaim, "", "is an ARN of a service other than IAM or STS, which names no principal this parser knows, so who it names is not known")
		p.kind = principalOtherService
		return p
	}
	// A malformed ARN keeps its account when the field holds an id: under
	// every reading of the value, whatever it names lies in that account.
	inAccount := ""
	if isAccountID(account) {
		inAccount = account
	}
	malformed := func(message string) principal { return opaque(Malformed, arnClaim, inAccount, message) }
	switch {
	case strings.ContainsAny(text, "*?"):
		return malformed("holds a wildcard, which AWS documents cannot match part of a principal name or ARN, so who it names is not known")
	case partition == "":
		return malformed("has no partition, so who it names is not known")
	case region != "":
		return malformed("names a region, which an IAM or STS principal ARN never has, so who it names is not known")
	case account != "" && inAccount == "":
		return malformed("has " + strconv.QuoteToASCII(account) + " where a 12-digit account id belongs, so who it names is not known")
	case service == "iam" && resource == "root" && account == "":
		// Every principal of no account at all: the constraint the root
		// ARN stands for has nothing to hold, and dropping it would read
		// the ARN as everyone, exactly.
		return opaque(trust.Unmodelled, accountClaim, "", "is a root ARN with no account id, so which account it names is not known")
	case service == "iam" && resource == "root":
		return principal{kind: principalAccount, text: text, issuer: AWSPrincipalIssuer, account: account}
	}
	kind, name, _ := strings.Cut(resource, "/")
	named := name != ""
	if service == "iam" && !(named && (kind == "role" || kind == "user")) {
		return malformed("names no account root, role or user, which are the IAM principals AWS documents, so who it names is not known")
	}
	if account == "" {
		return malformed("has no account id, so who it names is not known")
	}
	identity := principal{kind: principalIdentity, text: text, issuer: AWSPrincipalIssuer, account: account}
	switch {
	case service == "iam", named && kind == "federated-user":
		return identity
	case named && kind == "assumed-role":
		return opaque(trust.Unmodelled, arnClaim, account, "is one session of a role in account "+account+"; aws:PrincipalArn holds the role's ARN, which the session ARN does not spell, so which identity of that account it names is not known")
	}
	return opaque(trust.Unmodelled, arnClaim, account, "is an STS ARN of a kind this parser does not know, so which identity of account "+account+" it names is not known")
}

func isAccountID(text string) bool {
	if len(text) != 12 {
		return false
	}
	for _, c := range text {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// arnFields splits an ARN into its six fields: arn, partition, service,
// region, account, resource. The resource keeps any colon of its own,
// which an OIDC provider with a port has. The partition is not checked, so
// GovCloud and China ARNs read like any other.
func arnFields(text string) ([]string, bool) {
	fields := strings.SplitN(text, ":", 6)
	if len(fields) != 6 || fields[0] != "arn" {
		return nil, false
	}
	return fields, true
}

// federatedPrincipal reads a Federated principal: an IAM provider ARN, or
// the bare name AWS documents for its built-in providers, and by the same
// rule any other bare name. The issuer is recovered with ProviderIssuer so
// that it is the registry's key for the provider.
func federatedPrincipal(text, src string) principal {
	unreadable := func(kind, message string) principal {
		return unmodelled(principalUnreadable, text, "", trust.Anomaly{Kind: kind, Construct: "Federated", Message: "the Federated principal " + strconv.QuoteToASCII(text) + " " + message + ", so its issuer is not known", Source: src})
	}
	identifier, notAProvider := text, "is not a provider identifier"
	if strings.HasPrefix(text, "arn:") {
		fields, ok := arnFields(text)
		switch {
		case !ok || fields[2] != "iam":
			return unreadable(Malformed, "is not an IAM provider ARN")
		case IsSAMLIssuer(trust.IssuerRef(text)):
			// SAML assertions are not tokens this parser models.
			return unmodelled(principalSAML, text, trust.IssuerRef(text), samlNotModelled(text, src))
		case !strings.HasPrefix(fields[5], "oidc-provider/"):
			return unreadable(trust.Unmodelled, "is neither an OIDC nor a SAML provider")
		}
		identifier, _ = ProviderName(text)
		notAProvider = "names no provider"
	}
	if foldsIntoASCII(identifier) {
		return unreadable(trust.Unmodelled, "names a host holding a letter outside ASCII that case folding may turn into ASCII text, and whether AWS reads the host with that letter or with that text is not documented")
	}
	issuer, ok := ProviderIssuer(identifier)
	if !ok {
		return unreadable(Malformed, notAProvider)
	}
	return oidcPrincipal(text, identifier, issuer)
}

// samlNotModelled is the finding that the sign-ins through the SAML
// provider text names are not modelled, src being where it is written.
func samlNotModelled(text, src string) trust.Anomaly {
	return trust.Anomaly{Kind: trust.Unmodelled, Construct: "SAML", Message: "SAML federation through " + strconv.QuoteToASCII(text) + " is not modelled by this parser, so which identities it admits is not known", Source: src}
}

// namesOneSAMLProvider reports whether text is the ARN of one SAML
// provider of an account, as IAM writes it,
// "arn:aws:iam::AWS-account-ID:saml-provider/provider-name" on AWS's
// principal page
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html):
// a partition, no region, a 12-digit account id, and a provider's name,
// which CreateSAMLProvider takes as "Pattern: [\w._-]+", of 1 to 128
// characters
// (https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateSAMLProvider.html).
// A name holding a wildcard, an empty name or a region names no one
// provider, and a Deny on it is not said to refuse the sign-ins through
// any.
func namesOneSAMLProvider(text string) bool {
	fields, ok := arnFields(text)
	if !ok || fields[1] == "" || fields[2] != "iam" || fields[3] != "" || !isAccountID(fields[4]) {
		return false
	}
	name, ok := strings.CutPrefix(fields[5], "saml-provider/")
	return ok && len(name) >= 1 && len(name) <= 128 && !strings.ContainsFunc(name, func(c rune) bool {
		return !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '_' || c == '.' || c == '-')
	})
}

// IsSAMLIssuer reports whether issuer is a SAML provider's. IAM gives a SAML
// provider no URL, so the parser names a SAML grant's issuer by the
// provider's ARN, "arn:aws:iam::AWS-account-ID:saml-provider/provider-name"
// on AWS's principal page, and this is the test it applies to choose that
// name; no issuer it spells another way is an IAM ARN. Who signs for such a
// provider is in the metadata uploaded to it, "When you create the SAML
// provider resource, you upload a SAML metadata document that you get from
// your IdP."
// (https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateSAMLProvider.html),
// which a trust policy does not carry, so a caller placing grants treats
// these apart from the issuers whose tokens it reads.
func IsSAMLIssuer(issuer trust.IssuerRef) bool {
	fields, ok := arnFields(string(issuer))
	return ok && fields[2] == "iam" && strings.HasPrefix(fields[5], "saml-provider/")
}

// ProviderIssuer is the issuer a provider identifier names, as this parser
// files a Federated principal's grants under it: a host, with a path or a
// port when the provider has one, in any case, with an http or https scheme or none.
// It is false for an identifier that names no provider, one that is empty
// or holds a wildcard or whitespace, and for a host holding a letter
// outside ASCII that case folding may turn into ASCII text
// (foldsIntoASCII). Whoever compares an issuer with one a policy names, as
// a user's declaration of a tenant is compared, reads it here, so that
// the two compare alike.
func ProviderIssuer(identifier string) (trust.IssuerRef, bool) {
	if !namesAHost(identifier) || foldsIntoASCII(identifier) {
		return "", false
	}
	return trust.NormaliseIssuer(identifier)
}

// ProviderName is the name of the OIDC provider a Federated principal
// written as text names, which AWS forms the provider's condition keys
// from and this parser reads them by (oidcPrincipal): what follows
// oidc-provider/ in an IAM provider ARN, slash and case as written, or the
// text itself, the bare name AWS documents for its built-in providers. It
// is false for an ARN of anything but an IAM OIDC provider.
func ProviderName(text string) (string, bool) {
	if !strings.HasPrefix(text, "arn:") {
		return text, true
	}
	fields, ok := arnFields(text)
	if !ok || fields[2] != "iam" || !strings.HasPrefix(fields[5], "oidc-provider/") {
		return "", false
	}
	return strings.TrimPrefix(fields[5], "oidc-provider/"), true
}

// foldsIntoASCII reports whether the host a provider identifier names holds
// a letter outside ASCII that case folding may turn into ASCII text: a
// Kelvin sign into k, a long s into s, a dotted or a dotless i into i, a
// ligature into its letters. The host is the one trust.NormaliseIssuer
// reads, and the path keeps its case. Read through such a
// folding, a host registered to look like GitHub's or an EKS cluster's is
// theirs, and read without it, it is not; AWS documents neither.
func foldsIntoASCII(identifier string) bool {
	issuer, _ := trust.NormaliseIssuer(identifier)
	host, _, _ := strings.Cut(strings.TrimPrefix(string(issuer), "https://"), "/")
	return strings.ContainsFunc(host, casefold.IntoASCII)
}

func namesAHost(text string) bool {
	return text != "" && !strings.ContainsAny(text, "* \t\n\r")
}

// oidcPrincipal keys its own condition keys by the provider name as
// written in the principal, not by the issuer: AWS forms the keys from
// the name as registered, and a provider registered from an issuer URL
// that ends in a slash keeps the slash, which the registry key drops. The
// name is folded the way every condition key is, because AWS matches keys
// without regard to case.
func oidcPrincipal(text, identifier string, issuer trust.IssuerRef) principal {
	p := principal{kind: principalOIDC, text: text, issuer: issuer, identifier: identifier, ident: fold(identifier)}
	if foldsBeyondASCII(identifier) {
		p.wideIdent = casefold.Wide(identifier)
	}
	return p
}

// ownClaim reports whether key belongs to this OIDC principal, as the
// name after its identifier and a colon. The identifier may hold a colon
// of its own, a port, so the split is where its length ends, which folding
// ASCII case keeps. The comparison folds that and nothing else, the folding
// AWS documents; a key that would match only under a wider folding holds a
// letter foldsBeyondASCII sees, or is placed by mayOwn, and is Unknown on
// that account whoever it would belong to.
func (p principal) ownClaim(key string) (string, bool) {
	n := len(p.ident)
	if p.kind != principalOIDC || len(key) <= n || key[n] != ':' || fold(key[:n]) != p.ident {
		return "", false
	}
	return fold(key[n+1:]), true
}

// mayOwn reports whether key would belong to this OIDC principal under
// the widest folding AWS could apply when it does not under the ASCII
// one: the identifier holds a letter outside ASCII with case variants,
// and the key spells it another way. Which reading AWS takes is not
// documented, so such a key is Unknown rather than another provider's.
func (p principal) mayOwn(key string) bool {
	if p.wideIdent == "" {
		return false
	}
	for i := 0; i < len(key); i++ {
		if key[i] == ':' && casefold.Wide(key[:i]) == p.wideIdent {
			return true
		}
	}
	return false
}

// mayNameProvider reports whether key, which is not a claim of this OIDC
// principal's as it is written (ownClaim), may be one all the same. One
// slash at the end is set aside from the name the key writes and from the
// principal's, since AWS documents names that end in one; then the two are
// two providers' only where both are plain (plain) and still differ. Where
// they are the same after that, or either is not plain, whose the key is is
// not known. So a name with a slash and an odd spelling together, or with
// two slashes at its end, is never surely another's. A key writes a plain
// name only where one colon parts it from the claim: a second colon, digits
// alone or a slash after digits may each be the provider's port, or a name
// in front of its host.
func (p principal) mayNameProvider(key string) bool {
	name, claim, _ := strings.Cut(key, ":")
	name, own := strings.TrimSuffix(fold(name), "/"), strings.TrimSuffix(p.ident, "/")
	return p.kind == principalOIDC && !ofService(key) && (name == own || !(plain(name) && plainClaim(claim) && plain(own)))
}

// ofService reports whether key begins as AWS writes its own, with a
// service's name, which has no dot, and a colon, and so is no provider's,
// whatever name follows. "arn", "http" and "https" begin a provider's ARN or
// its URL and are no service. Any other word may be a scheme or a user's name
// in front of a host, where a slash follows it, or an "@" or an escape stands
// before the next slash or colon.
func ofService(key string) bool {
	service, name, _ := strings.Cut(key, ":")
	switch fold(service) {
	case "arn", "http", "https":
		return false
	}
	return !strings.Contains(service, ".") && spelledOneWay(service) && !strings.HasPrefix(name, "/") && !strings.ContainsAny(name[:strings.IndexAny(name+":", "/:")], "@%")
}

// named is p's text or, of an OIDC provider, its name without the ARN, which
// holds an account's number.
func (p principal) named() string {
	if p.kind == principalOIDC && p.identifier != p.text {
		return "oidc-provider/" + p.identifier
	}
	return p.text
}

// notTold is the fact of a condition on key, of which it is not known
// whether it is the principal's provider's (mayNameProvider): the name the
// key writes is not the principal's or, where what follows its first colon
// may be a part of that name, as a port is, where the name ends is not known.
func (p principal) notTold(key string) fact {
	quoted, provider := strconv.QuoteToASCII(key), strconv.QuoteToASCII(p.named())
	why := "the provider named in the condition key " + quoted + " and the principal's, " + provider + ", are not written alike, and no AWS page read says whether a key written otherwise than a provider's name names it"
	if _, claim, _ := strings.Cut(key, ":"); !plainClaim(claim) {
		why = "where the provider's name ends in the condition key " + quoted + " cannot be told, beside the principal's provider " + provider
	}
	return fact{"provider " + p.identifier + " or another", trust.Unmodelled, key, why + providerNotToldWords}
}

// MayBeOne reports whether AWS may read two issuers as one: they are equal,
// or both are OIDC providers' and one of them is not named plainly (plain).
// It is mayNameProvider's rule, of names trust.NormaliseIssuer has already
// taken a lone slash at the end from.
func MayBeOne(a, b trust.IssuerRef) bool {
	providers := strings.HasPrefix(string(a), "https://") && strings.HasPrefix(string(b), "https://")
	return a == b || providers && !(NamedPlainly(a) && NamedPlainly(b))
}

// NamedPlainly reports whether an issuer is no other name's: an OIDC
// provider's named plainly (plain), or one that is no OIDC provider's.
func NamedPlainly(issuer trust.IssuerRef) bool {
	name, provider := strings.CutPrefix(string(issuer), "https://")
	return !provider || plain(name)
}

// plain reports whether name writes a provider in the one way that leaves
// no other to write it (spelledOneWay), and its host holds a dot and ends in
// a label that begins with a letter: a first segment without a dot, as
// "oidc-provider" copied from an ARN, may stand before the host, and numbers
// write one address in many ways. Two providers named so are two where the
// names differ, a letter's case aside in the host.
func plain(name string) bool {
	host, _, _ := strings.Cut(name, "/")
	dot := strings.LastIndexByte(host, '.')
	return dot >= 0 && spelledOneWay(name) && host[dot+1] > '9'
}

// spelledOneWay reports whether name is a host of letters, digits and hyphens
// between single dots, and a path, if any, of segments parted by single slashes,
// each of the characters RFC 3986 calls unreserved, letters, digits and
// "-", ".", "_" and "~", and none ending in a dot, as "." and ".." do.
// Those characters mean themselves alone in a URL, which "should not be
// created by URI producers" escaped
// (https://www.rfc-editor.org/rfc/rfc3986#section-2.3, read 2026-12-22).
// No AWS page read says how a name with anything else in it, a port, a slash
// at its end, an escape, a query or a space, is read beside another, only
// that "The URL should not contain a port number" and that "query
// parameters are not" allowed
// (https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateOpenIDConnectProvider.html,
// read 2026-12-22), so such a name may be any other's. The one slash at
// its end that AWS documents is set aside before a name is given here
// (mayNameProvider). A letter's case is for the reader to compare: the
// host's says nothing, and the path's does.
func spelledOneWay(name string) bool {
	path, before := false, byte('.')
	for i := range len(name) {
		c := name[i]
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9', c == '-':
		case c == '/' && before != '/' && before != '.':
			path = true
		case c == '.' && (path || before != '.'), path && (c == '_' || c == '~'):
		default:
			return false
		}
		before = c
	}
	return before != '/' && before != '.'
}

// plainClaim reports whether what a key writes after its first colon is a
// claim and no part of the provider: of the characters of a plain path, so
// without a colon, and not a port.
func plainClaim(claim string) bool {
	return !mayBePort(claim) && spelledOneWay("a/"+claim)
}

// mayBePort reports whether what a key writes after a colon may begin with a
// port rather than a claim: its first character that is no digit, if it has
// one, is not one a plain path begins a segment with.
func mayBePort(claim string) bool {
	rest := strings.TrimLeft(claim, "0123456789")
	return rest == "" || !spelledOneWay("a/"+rest[:1])
}

// servicePrincipal reads a Service principal onto the service's own
// pseudo-issuer. The name is ASCII lower-cased because a service
// principal is a DNS name; a wildcard, which the principal page rules out
// for a service, or whitespace names no service.
func servicePrincipal(text, src string) principal {
	if !namesAHost(text) {
		return unmodelled(principalUnreadable, text, "", trust.Anomaly{Kind: Malformed, Construct: "Service", Message: "the Service principal " + strconv.QuoteToASCII(text) + " is not a service identifier, so which service it names is not known", Source: src})
	}
	p := principal{kind: principalService, text: text, issuer: trust.IssuerRef(ServiceIssuerPrefix + fold(text))}
	p.findings.note(trust.Anomaly{Kind: ServicePrincipal, Construct: "Service", Message: serviceNote(text), Source: src})
	return p
}

// serviceNote is what is known of who a service acts for, the service named
// as written. A service the table of intermediaries lists says for whom it
// can assume a role, and that who they are is not read; one whose row
// records other uses names that use as one among others, and keeps that
// who can make it act is not read. Any other says what is not read, in
// words true of every service. A service the table of workloads lists
// says it acts for the account's own resources, which ones and who can
// make them act not read, and names that use as one among others where its
// row records other uses. None says a service is AWS's own: nobody
// surveyed the services the table does not list. The note is carried by
// every grant the principal projects, a Deny's and one granting no assume
// action among them, so it speaks of a role the service can assume, never
// of this one.
func serviceNote(text string) string {
	if w, ok := WorkloadOf(text); ok {
		if w.HasOtherUses() {
			return text + " can assume a role for " + w.ActsFor + ", among other uses; who can make it act, or receives its session, is not read"
		}
		return text + " can assume a role for " + w.ActsFor + "; which ones, and who can make them act, is not read"
	}
	i, ok := IntermediaryOf(text)
	switch {
	case !ok:
		return text + " is an AWS service principal; who can make it act, or receives its session, is not read"
	case i.HasOtherUses():
		return text + " can assume a role for " + i.ActsForInFull + ", among other uses; who can make it act, or receives its session, is not read"
	}
	return text + " can assume a role for " + i.ActsForInFull + "; who they are is not read"
}

// The actions a principal assumes a role through, lower-cased for matching
// and spelled as AWS spells them for printing.
const (
	assumeRole            = "sts:assumerole"
	assumeWithWebIdentity = "sts:assumerolewithwebidentity"
	assumeWithSAML        = "sts:assumerolewithsaml"
)

// assumeActions lists the actions through which a principal of this kind
// can assume the role. A principal this parser cannot read or does not
// model could use any.
func (p principal) assumeActions() []string {
	switch p.kind {
	case principalOIDC:
		return []string{assumeWithWebIdentity}
	case principalSAML:
		return []string{assumeWithSAML}
	case principalAnyIssuer, principalUnreadable, principalCanonicalUser:
		return []string{assumeRole, assumeWithWebIdentity, assumeWithSAML}
	}
	return []string{assumeRole}
}

// assumeActionOf is the action an identity of issuer assumes a role
// through, lower-cased for matching (AssumeAction), or false for the
// grant of no issuer.
func assumeActionOf(issuer trust.IssuerRef) (string, bool) {
	switch {
	case issuer == "":
		return "", false
	case IsSAMLIssuer(issuer):
		return assumeWithSAML, true
	case strings.HasPrefix(string(issuer), "https://"):
		return assumeWithWebIdentity, true
	}
	return assumeRole, true
}

// AssumeAction is the action an identity of issuer assumes a role through,
// issuer being a grant's, as AWS spells it: sts:AssumeRole for an AWS
// principal and for a service, sts:AssumeRoleWithWebIdentity for an OIDC
// provider's token, whose issuer this parser spells as a URL, and
// sts:AssumeRoleWithSAML for a SAML provider's sign-in. It is false for
// the grant of no issuer, a face of "*" or of a principal not read, which
// may assume through any of the three. A grant carries no action of its
// own; its issuer implies it, as the principal's kind did
// (assumeActions).
func AssumeAction(issuer trust.IssuerRef) (string, bool) {
	action, ok := assumeActionOf(issuer)
	if !ok {
		return "", false
	}
	return spellActions([]string{action}), true
}

// MayGrantOtherAssume reports whether the statement may grant an identity
// of issuer an assume action other than the one it assumes a role through
// (AssumeAction): sts:AssumeRole or sts:AssumeRoleWithSAML to an OIDC
// provider's token, a federated action to an AWS principal or a service.
// STS takes such a request from no identity of that kind, so the answer
// has nothing to say of it; a reader that counts such a grant as access,
// as a prover over the policy's text may, would count wider than the
// answer for a reason that is not the answer's. Actions not read, and an
// action holding a letter outside ASCII whose widest reading reaches
// another assume action, may grant it. The grant of no issuer assumes
// through all three, so no action is another's for it.
func (s Statement) MayGrantOtherAssume(issuer trust.IssuerRef) bool {
	own, ok := assumeActionOf(issuer)
	if !ok {
		return false
	}
	for _, action := range []string{assumeRole, assumeWithWebIdentity, assumeWithSAML} {
		if action != own && s.Actions.mayGrant(action) {
			return true
		}
	}
	return false
}

// spellActions renders an action list for a sentence: "a", "a or b",
// "a, b or c".
func spellActions(actions []string) string {
	spelled := make([]string, len(actions))
	for i, a := range actions {
		switch a {
		case assumeRole:
			spelled[i] = "sts:AssumeRole"
		case assumeWithWebIdentity:
			spelled[i] = "sts:AssumeRoleWithWebIdentity"
		case assumeWithSAML:
			spelled[i] = "sts:AssumeRoleWithSAML"
		}
	}
	if len(spelled) == 1 {
		return spelled[0]
	}
	return strings.Join(spelled[:len(spelled)-1], ", ") + " or " + spelled[len(spelled)-1]
}

// The claims of the pseudo-issuer that a principal itself constrains: the
// aws:PrincipalArn and aws:PrincipalAccount keys, lower-cased.
const (
	arnClaim     trust.ClaimKey = "aws:principalarn"
	accountClaim trust.ClaimKey = "aws:principalaccount"
)

// PrincipalARNClaim is aws:PrincipalArn as this parser files it: an exact
// value of it in a grant's term is the ARN of the one role or user the
// principal names, kept as written (awsPrincipal).
const PrincipalARNClaim = arnClaim

// identity is the constraint the principal itself places on the claims of
// the pseudo-issuer, as the Term the conditions are met into. For an OIDC
// provider the principal names the issuer and nothing more; the
// conditions say which of its identities are admitted. An opaque
// principal leaves one identity claim Unknown, declared by the doubt its
// parse recorded.
func (p principal) identity() eval.Term {
	term := eval.Term{}
	if p.account != "" {
		term[accountClaim] = eval.Exact(p.account)
	}
	switch p.kind {
	case principalIdentity:
		term[arnClaim] = eval.Exact(p.text)
	case principalOpaque, principalOtherService:
		term[p.undecided] = eval.Unknown(p.text)
	}
	return term
}

// awsIdentity reports whether the principal's identity is what AWS's own
// principal keys describe, so that those keys are claims rather than
// facts about the request.
func (p principal) awsIdentity() bool {
	switch p.kind {
	case principalAnyone, principalAccount, principalIdentity, principalOpaque, principalOtherService:
		return true
	}
	return false
}

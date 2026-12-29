package ring

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// The bounds on a declaration, which arrives as --owner values or from any
// other caller of the engine, and the engine bounds everything it reads.
const (
	MaxDeclarationBytes     = 16 << 10
	MaxDeclarationLines     = 64
	MaxDeclarationLineBytes = 512
)

// Declaration is one owner a user declared as theirs. Nothing in the
// engine infers ownership, with one exception: a scan's findings recognise
// the AWS account the scan read as the user's, since the user's own
// credentials read it, and place it as a declaration of it is placed
// (internal/report, Bundle.recognised). Any other owner nobody declared
// stays a named outsider, the management account of that account's AWS
// Organization and the Organization itself among them, which a reseller
// or another company may hold. An organisation declared is the user's
// with every account in it, and so names the accounts a membership holds
// in it (HeldMember): the two a scan's bundle reads, whole, in the answer
// DescribeOrganization gave.
type Declaration struct {
	Namespace Namespace
	// Scope is ScopeOwner for github and terraform, ScopeAccount or
	// ScopeOrganisation for aws, ScopeProvider for saml and ScopeTenant for
	// issuer.
	Scope Scope
	// Name and ID are an owner's in a namespace that declares owners by
	// name: a GitHub owner's, either or both; an HCP Terraform
	// organization's name alone.
	Name string
	ID   string
	// Value is an AWS account or organisation id, a SAML provider's ARN, or
	// a per-tenant issuer's normalised URL.
	Value string
	// Organisation is set on a membership alone (HeldMember): the id of the
	// organisation that holds the account Value. No line declares one.
	Organisation string
	// NotYours is set on the user's No, their answer that the owner is not
	// theirs: a line of not: and the owner as a declaration of it is
	// written, as not:aws:111122223333. It declares nothing, and names no
	// owner as the user's (Names); the classifier reads it as settling
	// that each owner it answers is not theirs (classifier.saidNotYours).
	NotYours bool
}

// notYours leads a line that answers No to a question the answer asks, "Is
// aws:111122223333 yours?": the owner it asks about, written as a
// declaration of it, after not:.
const notYours = "not:"

// HeldMember is the fact that account is in organisation, which a caller
// holds that read both ids whole in one answer AWS gave, as a scan's
// bundle reads the account it was read from and the account that manages
// its Organization in the answer DescribeOrganization gave. It declares
// nothing: it names no owner (Names), and the account it holds is the
// user's only where the organisation is declared, as an account declared
// is, and only while no other membership holds that account in another
// organisation. ok is false unless account reads as an AWS account id and
// organisation as an organisation id, each whole, as a declaration reads
// one.
func HeldMember(account, organisation string) (d Declaration, ok bool) {
	a, accountRead := awsDeclaration(account)
	o, organisationRead := awsDeclaration(organisation)
	if accountRead != NoReason || organisationRead != NoReason || a.Scope != ScopeAccount || o.Scope != ScopeOrganisation {
		return Declaration{}, false
	}
	a.Organisation = o.Value
	return a, true
}

// IsHeldMember reports whether d is a membership HeldMember made rather
// than an owner declared.
func (d Declaration) IsHeldMember() bool { return d.Organisation != "" }

// HeldIn is the organisation the memberships among declared hold account
// in, and "" where none holds it, or where two hold it in two
// organisations: which one it is in is then not known, and neither is
// held.
func HeldIn(account string, declared []Declaration) string {
	in := ""
	for _, m := range declared {
		switch {
		case !m.IsHeldMember() || m.Value != account:
		case in != "" && in != m.Organisation:
			return ""
		default:
			in = m.Organisation
		}
	}
	return in
}

// ManagedBy is the account that manages the organisation the memberships
// among declared hold account in: the one other account they hold in it,
// as a scan's bundle holds the management account beside the account read;
// "" where none is, as in the management account itself, or several are.
func ManagedBy(account string, declared []Declaration) string {
	by, in := "", HeldIn(account, declared)
	for _, m := range declared {
		if in == "" || m.Organisation != in || m.Value == account || m.Value == by {
			continue
		}
		if by != "" {
			return ""
		}
		by = m.Value
	}
	return by
}

// Declarations is a declaration as read: the owners declared and those
// the user said are not theirs (NotYours), each normalised, sorted by their
// text and deduplicated so that one set has one form, and every line
// refused, with its reason, in the order written. Past a bound it is the
// bound it went past and nothing else: the whole input is refused, as a
// document past its bound is.
type Declarations struct {
	Owners   []Declaration
	NotYours []Declaration
	Refused  []Refusal
	Overrun  *Overrun
}

// Overrun is how a declaration went past a bound, as values: internal/report
// words it, since every sentence the answer carries is composed there.
type Overrun struct {
	Bound Bound
	// Line is the line past MaxDeclarationLineBytes, 1-based, and zero for
	// the other bounds.
	Line int
	// Size is what the bound counts, as given: the declaration's bytes or
	// lines, or the line's bytes.
	Size int
}

// Bound is one of the bounds a declaration is read within.
type Bound int

const (
	// DeclarationBytes is MaxDeclarationBytes, over the whole declaration.
	DeclarationBytes Bound = iota
	// DeclarationLines is MaxDeclarationLines.
	DeclarationLines
	// LineBytes is MaxDeclarationLineBytes, over one line.
	LineBytes
)

// Refusal is one line that declares nothing, and why, echoed as written so
// that the user sees what was not read.
type Refusal struct {
	Line   int // 1-based
	Text   string
	Reason Reason
	// Namespace is the namespace the line declares in, where it is one
	// that declares owners by name, and empty otherwise: the forms the
	// line is offered are its namespace's alone.
	Namespace Namespace
	// Held is, on a line refused AnsweredBoth because an Organization
	// declared and a No about an account disagree through a membership
	// the caller holds (HeldMember) and through nothing else, that
	// membership, which names both answers; zero otherwise.
	Held Declaration
}

// Reason is why a line declares nothing. Its words are internal/report's,
// which composes every sentence the answer carries. The zero value,
// NoReason, is a line that declares an owner.
type Reason int

const (
	// NoReason: the line declares an owner.
	NoReason Reason = iota
	// NotUTF8: the line is not UTF-8.
	NotUTF8
	// NoNamespace: the line names no namespace before a colon.
	NoNamespace
	// UnknownNamespace: the namespace is none owners are declared in.
	UnknownNamespace
	// ClaimsNotRead: an owner on GitLab or Buildkite, whose claims the
	// engine does not read.
	ClaimsNotRead
	// NoOwner: github: or terraform: with nothing after it.
	NoOwner
	// ARepository: a GitHub repository, which the declaration grammar has
	// no form for.
	ARepository
	// NotAGitHubOwner: not a name, a name@id or an @id, the name holding
	// only the characters the census says a GitHub owner's name holds.
	NotAGitHubOwner
	// NotAnAWSID: neither an account id nor an organisation id.
	NotAnAWSID
	// NotASAMLProvider: not the ARN of a SAML provider.
	NotASAMLProvider
	// NotAnIssuerURL: not an https issuer URL a trust policy's provider can
	// name.
	NotAnIssuerURL
	// NotATerraformOrganization: not the name of an organization at
	// https://app.terraform.io, holding a character the census says no
	// organization's name holds: a space, a colon before a workspace or a
	// project, an @ before an id, a letter beyond ASCII, a star.
	NotATerraformOrganization
	// AnsweredBoth: another line answers the other way about an owner this
	// one may be about too (MayBeOneOwnerWith), one declaring it and one
	// saying it is not the user's; or one declares an Organization, which
	// is the user's with every account in it, and the other says an account
	// is not, which a membership the caller holds puts in that
	// Organization (Refusal.Held). Answers that disagree are no answer, so
	// every line of either is refused and the owner is placed as one
	// nobody answered.
	AnsweredBoth
	// RecognisedAsYours: the line says an owner is not the user's that the
	// caller recognises as theirs from what was read, not from what they
	// said: the account a scan read, with credentials the user gave it, or
	// a SAML provider that account's IAM Identity Center roles trust. A No
	// is about another owner, so the line is refused alone, as a line
	// answering the other way from another is (AnsweredBoth), and the
	// recognition, which is no line, stands.
	RecognisedAsYours
)

var reasonNames = [...]string{"none", "not-utf-8", "no-namespace", "unknown-namespace", "claims-not-read", "no-owner", "a-repository", "not-a-github-owner", "not-an-aws-id", "not-a-saml-provider", "not-an-issuer-url", "not-a-terraform-organization", "answered-both", "recognised-as-yours"}

// String is the reason's id in the answer's vocabulary.
func (r Reason) String() string { return name(reasonNames[:], int(r), "reason") }

// String is the declaration's normalised text, one form per owner: what
// the answer echoes and what --owner takes.
func (d Declaration) String() string {
	if d.NotYours {
		return notYours + d.Yes().String()
	}
	if !d.Namespace.ByName() {
		return string(d.Namespace) + ":" + d.Value
	}
	if d.ID == "" {
		return string(d.Namespace) + ":" + d.Name
	}
	return string(d.Namespace) + ":" + d.Name + "@" + d.ID
}

// ReadDeclarations reads one declaration per line, UTF-8. Past a bound the
// whole input is refused, as a document past its bound is; a line the
// syntax does not allow is refused alone, with its reason, and so is every
// line that answers the other way an owner another line may be about, or
// an account a membership among recognised holds in an Organization
// another line declares (AnsweredBoth), or a No about an owner recognised
// as the user's (RecognisedAsYours); a blank line declares nothing and is
// not refused. recognised are the owners the caller recognises as the
// user's without a line, as a scan's findings recognise the account read;
// a membership among them recognises nobody, and says only which
// Organization holds an account.
func ReadDeclarations(text string, recognised ...Declaration) Declarations {
	if len(text) > MaxDeclarationBytes {
		return Declarations{Overrun: &Overrun{Bound: DeclarationBytes, Size: len(text)}}
	}
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if len(lines) > MaxDeclarationLines {
		return Declarations{Overrun: &Overrun{Bound: DeclarationLines, Size: len(lines)}}
	}
	// Each line as read, refused or not, beside what it declares, so that
	// an owner answered both ways is refused on every line of either.
	var read []Refusal
	var said []Declaration
	for i, raw := range lines {
		raw = strings.TrimSuffix(raw, "\r")
		if len(raw) > MaxDeclarationLineBytes {
			return Declarations{Overrun: &Overrun{Bound: LineBytes, Line: i + 1, Size: len(raw)}}
		}
		line := trimBlanks(raw)
		if line == "" {
			continue
		}
		d, reason := declaration(line)
		if d.NotYours && slices.ContainsFunc(recognised, func(r Declaration) bool { return !r.IsHeldMember() && d.Yes().MayBeOneOwnerWith(r) }) {
			reason = RecognisedAsYours
		}
		read, said = append(read, Refusal{Line: i + 1, Text: raw, Reason: reason, Namespace: d.Namespace}), append(said, d)
	}
	// A line that disagrees with another about one owner is said to, and
	// one that disagrees through a membership alone names it (Held).
	disagree := make([]bool, len(read))
	held := make([]Declaration, len(read))
	for i, no := range said {
		for j, yes := range said {
			if !no.NotYours || yes.NotYours || read[i].Reason != NoReason || read[j].Reason != NoReason {
				continue
			}
			if no.Yes().MayBeOneOwnerWith(yes) {
				disagree[i], disagree[j] = true, true
			} else if m, ok := heldIn(no, yes, recognised); ok {
				held[i], held[j] = m, m
			}
		}
	}
	var out Declarations
	byText := map[string]Declaration{}
	for i, r := range read {
		switch {
		case disagree[i]:
			r.Reason = AnsweredBoth
		case held[i] != Declaration{}:
			r.Reason, r.Held = AnsweredBoth, held[i]
		}
		if r.Reason != NoReason {
			out.Refused = append(out.Refused, r)
			continue
		}
		byText[said[i].String()] = said[i]
	}
	// The text is the owner's one form, so keying by it drops repeats, and
	// sorting the texts orders the owners with the sort of strings the
	// engine already links, where a sort of Declaration would add its own.
	texts := make([]string, 0, len(byText))
	for text := range byText {
		texts = append(texts, text)
	}
	eval.SortOrdered(texts)
	for _, text := range texts {
		if d := byText[text]; d.NotYours {
			out.NotYours = append(out.NotYours, d)
		} else {
			out.Owners = append(out.Owners, d)
		}
	}
	return out
}

// heldIn is the membership among recognised that holds the account the No
// is about in the Organization yes declares, whose every account is the
// user's: the two answers disagree, though each is about another owner.
func heldIn(no, yes Declaration, recognised []Declaration) (Declaration, bool) {
	if !judgedByMembers(no, yes) {
		return Declaration{}, false
	}
	i := slices.IndexFunc(recognised, func(m Declaration) bool {
		return m.IsHeldMember() && m.Value == no.Value && m.Organisation == yes.Value
	})
	if i < 0 {
		return Declaration{}, false
	}
	return recognised[i], true
}

// judgedByMembers reports whether no and yes are two answers whose
// agreement is what an AWS Organization's members say: a No about an AWS
// account and an AWS Organization declared. ReadDeclarations refuses both
// as answers that disagree where a membership it is given holds the
// account in that Organization (heldIn), and reads both where none does.
func judgedByMembers(no, yes Declaration) bool {
	return no.NotYours && no.Namespace == NamespaceAWS && no.Scope == ScopeAccount &&
		!yes.NotYours && !yes.IsHeldMember() && yes.Namespace == NamespaceAWS && yes.Scope == ScopeOrganisation
}

// JudgedByMembers reports whether d holds two answers whose agreement is
// what an AWS Organization's members say (judgedByMembers), one of them
// read: beside a membership holding the account in the Organization, that
// one would be refused; read without the memberships they were first read
// beside, as the owners are read again beside the answer a scan kept,
// whether it would be is not known. ReadDeclarations pairs every line that
// declares an owner before it refuses any as answering its owner both ways
// (AnsweredBoth), and refuses a line through a membership only where it
// does not refuse it so: so the other of the two may be a line it refuses
// so, as an Organization declared beside a No about it, or a No about an
// account beside a yes about it, and where it refuses both, a membership
// refuses nothing more.
func (d Declarations) JudgedByMembers() bool {
	type line struct {
		Declaration
		read bool
	}
	var lines []line
	for _, o := range slices.Concat(d.Owners, d.NotYours) {
		lines = append(lines, line{o, true})
	}
	for _, r := range d.Refused {
		if o, reason := declaration(trimBlanks(r.Text)); r.Reason == AnsweredBoth && reason == NoReason {
			lines = append(lines, line{o, false})
		}
	}
	return slices.ContainsFunc(lines, func(no line) bool {
		return slices.ContainsFunc(lines, func(yes line) bool {
			return (no.read || yes.read) && judgedByMembers(no.Declaration, yes.Declaration)
		})
	})
}

// Yes is the declaration that answers yes about the owner d is about: d
// itself, or, of a No, the declaration of the owner it says is not the
// user's.
func (d Declaration) Yes() Declaration {
	d.NotYours = false
	return d
}

// trimBlanks drops the spaces and tabs around a line, and nothing else.
func trimBlanks(s string) string {
	for s != "" && (s[0] == ' ' || s[0] == '\t') {
		s = s[1:]
	}
	for s != "" && (s[len(s)-1] == ' ' || s[len(s)-1] == '\t') {
		s = s[:len(s)-1]
	}
	return s
}

// declaration reads one line, or says why it declares nothing: a No, not:
// and the owner's declaration, or the declaration of an owner. The
// namespace, and not, are ASCII case-folded, being the syntax's own words;
// the owner keeps its case, because names compare exactly.
func declaration(line string) (Declaration, Reason) {
	if !utf8.ValidString(line) {
		return Declaration{}, NotUTF8
	}
	if len(line) >= len(notYours) && lowerASCII(line[:len(notYours)]) == notYours {
		d, reason := ownerOf(line[len(notYours):])
		d.NotYours = reason == NoReason
		return d, reason
	}
	return ownerOf(line)
}

// ownerOf reads the declaration of an owner, or says why it declares none.
func ownerOf(line string) (Declaration, Reason) {
	namespace, value, found := strings.Cut(line, ":")
	if !found {
		return Declaration{}, NoNamespace
	}
	n := Namespace(lowerASCII(namespace))
	if n.ByName() {
		return ownerDeclaration(n, value)
	}
	switch n {
	case NamespaceAWS:
		return awsDeclaration(value)
	case NamespaceSAML:
		if !aws.IsSAMLIssuer(trust.IssuerRef(value)) {
			return Declaration{}, NotASAMLProvider
		}
		return Declaration{Namespace: NamespaceSAML, Scope: ScopeProvider, Value: value}, NoReason
	case NamespaceIssuer:
		return issuerDeclaration(value)
	case "gitlab", "buildkite":
		return Declaration{}, ClaimsNotRead
	}
	return Declaration{}, UnknownNamespace
}

// ownerDeclaration reads an owner of n, a namespace that declares owners by
// name, in the platform's own notation: a name; where n has a form for an
// id, as GitHub's owners do, a name and its id joined by @, or an id alone
// after @; and where n writes repositories, owner/name, the refusal of
// one, since the grammar has no form for a repository. A refused line
// keeps n, so that the forms it is offered are n's.
func ownerDeclaration(n Namespace, value string) (Declaration, Reason) {
	grammar := byName[n]
	switch {
	case value == "":
		return Declaration{Namespace: n}, NoOwner
	case grammar.repository && strings.Contains(value, "/"):
		return Declaration{Namespace: n}, ARepository
	}
	name, id, withID := value, "", false
	if grammar.id {
		name, id, withID = strings.Cut(value, "@")
	}
	nameOK := isName(name) && holdsOnly(name, grammar.characters) || withID && name == ""
	idOK := !withID || isNumber(id)
	if !nameOK || !idOK {
		return Declaration{Namespace: n}, grammar.notAnOwner
	}
	return Declaration{Namespace: n, Scope: ScopeOwner, Name: name, ID: id}, NoReason
}

// isName reports whether s can be written as an owner's name here: some
// printable ASCII, none of it a space or a delimiter of a subject. A
// character beyond ASCII is refused: no census's owner characters reach
// beyond it, and which such characters are printable is the Unicode
// version of the toolchain that built the engine, so reading it would
// accept a name on one build and refuse it on another.
func isName(s string) bool {
	return s != "" && !strings.ContainsFunc(s, func(r rune) bool {
		return r <= ' ' || r > '~' || strings.ContainsRune(":@/", r)
	})
}

// holdsOnly reports whether every character of name is one of set, the
// characters the census says an owner's name holds in its namespace, so
// that a name no owner there can have is refused when declared rather than
// echoed as matching nobody.
func holdsOnly(name string, set []CharRange) bool {
	return !strings.ContainsFunc(name, func(r rune) bool {
		return !slices.ContainsFunc(set, func(cr CharRange) bool { return cr.First <= r && r <= cr.Last })
	})
}

func isNumber(s string) bool {
	return s != "" && !strings.ContainsFunc(s, func(r rune) bool { return r < '0' || r > '9' })
}

// awsDeclaration reads an AWS account or organisation by its id, in the
// form the parser reads one in a policy.
func awsDeclaration(value string) (Declaration, Reason) {
	for _, claim := range aws.TenancyClaims() {
		t, ok := aws.TenantOfValue(claim, value)
		if scope, known := awsScope(t); ok && known && t.ID == value {
			return Declaration{Namespace: NamespaceAWS, Scope: scope, Value: value}, NoReason
		}
	}
	return Declaration{}, NotAnAWSID
}

// issuerDeclaration reads a per-tenant issuer's tenant by its issuer URL,
// through the parser's own reading of a provider identifier, so that the
// address a link writes and the issuer a policy names compare alike: a URL
// the parser would not file a principal under, one with a wildcard or a
// host spelled to fold onto another, declares nothing. The whole URL is
// the tenant, never the census entry and the tenant it names: an EKS
// cluster's id is the same in every region, and no sentence makes it
// unique across them.
func issuerDeclaration(value string) (Declaration, Reason) {
	if len(value) < len("https://") || lowerASCII(value[:len("https://")]) != "https://" || strings.ContainsFunc(value, unicode.IsSpace) {
		return Declaration{}, NotAnIssuerURL
	}
	issuer, ok := aws.ProviderIssuer(value)
	if !ok {
		return Declaration{}, NotAnIssuerURL
	}
	return Declaration{Namespace: NamespaceIssuer, Scope: ScopeTenant, Value: string(issuer)}, NoReason
}

// Names reports whether the declaration names o as the user's, by the
// case rule of the issuer o was pinned under, which f holds. It is the rule
// the classifier declares owners by, and the one a reader asking which
// declarations moved nothing must ask. A repository pinned by its name is
// the user's where the owner its name leads with is declared by name, the
// owner part read by the census's form of a repository's name and compared
// as a pin of that owner would be; no form, no owner part, and nothing is
// named. A repository's name carries no id, so an owner declared by its id
// alone names none.
func (d Declaration) Names(o Owner, f Facts) bool {
	if d.IsHeldMember() || d.NotYours {
		return false
	}
	ignoreCase := f.Tenancy != nil && f.Tenancy.NamesIgnoreCase
	if o.Scope != ScopeRepository || o.Kind != KindName {
		return d.covers(o, ignoreCase)
	}
	return f.Tenancy != nil && d.holds(o, f.Tenancy, ignoreCase)
}

// Answers reports whether the No d is about o: it is about each owner a
// declaration of the same owner names (Names), but for the accounts an
// AWS Organization holds. An Organization that is not the user's may
// still hold accounts that are, as a reseller's holds its customers'.
func (d Declaration) Answers(o Owner, f Facts) bool {
	return !(d.Scope == ScopeOrganisation && o.Scope == ScopeAccount) && d.Yes().Names(o, f)
}

// holds reports whether the declaration names the owner part of o, a
// repository pinned by its name, read by t's form of a repository's name.
func (d Declaration) holds(o Owner, t *Tenancy, ignoreCase bool) bool {
	owner, read := t.repositoryOwner(o.Value)
	o.Scope, o.Value = ScopeOwner, owner
	return read && d.covers(o, ignoreCase)
}

// says is what the declaration writes of its owner in the way n names one:
// a GitHub owner's name or its id, an HCP Terraform organization's name, or
// an AWS id, and "" where it writes nothing of that kind or names an owner
// of another scope.
func (d Declaration) says(n naming) string {
	switch {
	case d.Scope != n.scope:
		return ""
	case d.Namespace.ByName() && n.kind == KindName:
		return d.Name
	case d.Namespace.ByName():
		return d.ID
	}
	return d.Value
}

// MayBeOneOwnerWith reports whether d and e, two declarations, may name one
// owner: of one namespace and scope, an owner declared by name of which they
// say nothing that tells two apart, as a name beside an id, or names that
// differ in ASCII letter case alone, which the census may not say are two.
// Two names, or two ids, that differ name two owners at any one time; an
// AWS id, a SAML provider's ARN and an issuer's URL name themselves.
func (d Declaration) MayBeOneOwnerWith(e Declaration) bool {
	if d.Namespace != e.Namespace || d.Scope != e.Scope || !d.Namespace.ByName() {
		return d == e
	}
	names := d.Name == "" || e.Name == "" || equalFoldASCII(d.Name, e.Name)
	ids := d.ID == "" || e.ID == "" || d.ID == e.ID
	return names && ids
}

// SpelledLike reports whether d is the declaration of o written in another
// letter case: what a user wrote who took names to compare without case,
// which they do not unless the census says so.
func (d Declaration) SpelledLike(o Owner) bool {
	written, pinned := d.String(), o.Declaration()
	return pinned != "" && pinned != written && lowerASCII(pinned) == lowerASCII(written)
}

// covers reports whether the declaration names o: the same namespace, scope
// and kind. A name declared, GitHub's or HCP Terraform's, matches a name
// pin, compared exactly unless the census records that names are unique
// regardless of case; a GitHub id matches an id pin; a per-tenant issuer's
// URL matches its tenant's issuer; an AWS id and a SAML provider's ARN
// match themselves, and an AWS organisation's id matches as well an
// account held to be in it.
func (d Declaration) covers(o Owner, ignoreCase bool) bool {
	switch {
	case d.Namespace == NamespaceAWS && d.Scope == ScopeOrganisation && o.Namespace == NamespaceAWS && o.Scope == ScopeAccount:
		return o.Organisation != "" && o.Organisation == d.Value
	case o.Namespace == "" || d.Namespace != o.Namespace || d.Scope != o.Scope:
		return false
	case d.Namespace.ByName() && o.Kind == KindName:
		return d.Name != "" && (d.Name == o.Value || ignoreCase && equalFoldASCII(d.Name, o.Value))
	case d.Namespace.ByName():
		return d.ID != "" && d.ID == o.Value
	case d.Namespace == NamespaceIssuer:
		issuer, _ := trust.NormaliseIssuer(string(o.Issuer))
		return d.Value == string(issuer)
	}
	return d.Value == o.Value
}

// equalFoldASCII compares two names folding ASCII letters and nothing else:
// the case rule the census can verify is about the characters an owner's
// name may hold, and folding a Kelvin sign onto a k would match an owner no
// declaration named.
func equalFoldASCII(a, b string) bool { return lowerASCII(a) == lowerASCII(b) }

// lowerASCII lower-cases ASCII letters and nothing else, for the words of
// the declaration syntax and the names the case rule compares.
func lowerASCII(s string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}

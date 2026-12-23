package ring

import (
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// Namespace is where a user declares an owner as theirs: the prefix of
// a declaration, github:acme, terraform:acme or aws:111122223333.
type Namespace string

const (
	// NamespaceGitHub holds github.com's owners, by name, by id, or both.
	NamespaceGitHub Namespace = "github"
	// NamespaceTerraform holds the HCP Terraform organizations at
	// https://app.terraform.io, by name. An organization of the same name
	// in HCP Europe or at a Terraform Enterprise instance is another
	// issuer's, so another owner.
	NamespaceTerraform Namespace = "terraform"
	// NamespaceAWS holds AWS accounts and organisations, by id.
	NamespaceAWS Namespace = "aws"
	// NamespaceSAML holds SAML providers, by ARN.
	NamespaceSAML Namespace = "saml"
	// NamespaceIssuer holds the tenants of per-tenant issuers, by issuer
	// URL.
	NamespaceIssuer Namespace = "issuer"
)

// byName holds the namespaces whose owners a declaration names by their
// name, the owners on a platform the census records a namespace for, with
// what each namespace's grammar adds to the name: whether an id may stand
// beside it, joined by @, and whether a repository, owner/name, is written
// in it, to be refused as one; the characters an owner's name holds there;
// and the reason a value that is no owner's is refused with. GitHub's
// owners have both. HCP Terraform's organizations have neither: none of
// the keys AWS documents for its tokens reads an organization's id, so no
// pin an id declared could match is read, and its subjects write no
// repository.
var byName = map[Namespace]struct {
	id, repository bool
	characters     []CharRange
	notAnOwner     Reason
}{
	NamespaceGitHub:    {id: true, repository: true, characters: censusNameCharacters, notAnOwner: NotAGitHubOwner},
	NamespaceTerraform: {characters: censusNameCharacters, notAnOwner: NotATerraformOrganization},
}

// censusNameCharacters are the characters the census says an owner's name
// holds, its owner_name_characters, which it gives alike for GitHub's
// owners and HCP Terraform's organizations: A-Z, a-z, 0-9, - and _. The
// classifier reads a pin's owner from a subject within the same
// characters, so a name declared with any other is no owner's there and
// could only ever fail to match. internal/registry's tests hold these to
// the census entry of each namespace.
var censusNameCharacters = []CharRange{{'A', 'Z'}, {'a', 'z'}, {'0', '9'}, {'-', '-'}, {'_', '_'}}

// NameCharacters are the characters an owner's name declared in n holds,
// as the census gives them, or none where n declares no owner by name.
func (n Namespace) NameCharacters() []CharRange {
	return slices.Clone(byName[n].characters)
}

// ByName reports whether n is a namespace whose owners a declaration names
// by their name. A declaration in any other namespace names its owner by a
// value that is no name: an AWS id, a SAML provider's ARN, an issuer's URL.
func (n Namespace) ByName() bool {
	_, ok := byName[n]
	return ok
}

// NamespacesByName is every namespace whose owners a declaration names by
// their name, in order: what a reader that words each such namespace's
// forms of its own has to cover.
func NamespacesByName() []Namespace {
	return slices.Sorted(maps.Keys(byName))
}

// Scope is what kind of tenant an owner is. The zero value, ScopeNone, is
// not a tenant at all: a fact that names no scope pins nothing.
type Scope int

const (
	// ScopeNone: the value names no tenant.
	ScopeNone Scope = iota
	// ScopeOwner is the account or organisation a repository belongs to.
	ScopeOwner
	// ScopeRepository is one repository, whatever owner holds it.
	ScopeRepository
	// ScopeEnterprise is an enterprise and every owner in it.
	ScopeEnterprise
	// ScopeAccount is one AWS account.
	ScopeAccount
	// ScopeOrganisation is one organisation in AWS Organizations.
	ScopeOrganisation
	// ScopeTenant is the tenant a per-tenant issuer's URL names.
	ScopeTenant
	// ScopeProvider is one SAML provider.
	ScopeProvider
)

var scopeNames = [...]string{"none", "owner", "repository", "enterprise", "account", "organisation", "tenant", "provider"}

// String is the scope's id in the answer's vocabulary.
func (s Scope) String() string { return name(scopeNames[:], int(s), "scope") }

// Kind is whether an owner is named by a name or by an id. A name can be
// released and registered by someone else; an id is never reused. The zero
// value is KindName, the cautious one.
type Kind int

const (
	// KindName: the value is the owner's name.
	KindName Kind = iota
	// KindID: the value is an id the platform assigned the owner.
	KindID
)

var kindNames = [...]string{"name", "id"}

// String is the kind's id in the answer's vocabulary.
func (k Kind) String() string { return name(kindNames[:], int(k), "kind") }

// Owner is one tenant a population is confined to, typed by the issuer it
// was pinned under, its scope and its kind: the same number read as a
// repository id and as an owner id names two different things.
type Owner struct {
	// Issuer is the issuer the owner was pinned under.
	Issuer trust.IssuerRef
	// Namespace is where the owner can be declared, empty when it cannot.
	Namespace Namespace
	Scope     Scope
	Kind      Kind
	// Value is the name or the id that pins, the provider's ARN, or the
	// tenant a per-tenant issuer's URL names.
	Value string
	// Name is the owner's name beside an id, when the subject that pinned
	// the id spelled the name before it, as acme in acme@123456.
	Name string
	// Recyclable is whether whoever holds Value can change: a name pin can
	// be taken over by whoever registers the name next, and so can a pin on
	// an id no vendor sentence calls immutable.
	Recyclable bool
	// Organisation is, for an AWS account, the organisation a membership
	// the classifier was given holds it in (HeldMember), empty where none
	// does, or where two hold it in two organisations.
	Organisation string
	// Declared is whether the user declared the owner as theirs.
	Declared bool
	// NotYours is whether the user said the owner is not theirs: a No of
	// theirs is about it, which it is placed by (classifier.saidNotYours).
	NotYours bool
	// Unproven is set on an owner of an AWS principal that only a Deny's
	// spared values name, beside an Allow that holds its callers to other
	// owners, or one of whose own conditions was not read: which accounts an
	// organisation holds is not read, and that condition may refuse it, so it
	// could get in, whatever the population's state says of the others.
	Unproven bool
}

// Declaration is what a user writes to declare this owner as theirs,
// and what --owner takes: github:acme, github:acme@123456,
// github:@123456, terraform:acme, aws:111122223333, saml:<provider ARN>,
// issuer:<URL>. It is empty for an owner the declaration grammar has no
// form for: a repository, an enterprise, an owner pinned by an id in a
// namespace with no form for one, or an owner outside every namespace.
func (o Owner) Declaration() string {
	switch {
	case o.Namespace.ByName() && o.Scope == ScopeOwner && o.Kind == KindName:
		return Declaration{Namespace: o.Namespace, Scope: o.Scope, Name: o.Value}.String()
	case byName[o.Namespace].id && o.Scope == ScopeOwner && o.Kind == KindID:
		return Declaration{Namespace: o.Namespace, Scope: o.Scope, Name: o.Name, ID: o.Value}.String()
	case o.Namespace == NamespaceAWS && (o.Scope == ScopeAccount || o.Scope == ScopeOrganisation):
		return "aws:" + o.Value
	case o.Namespace == NamespaceSAML && o.Scope == ScopeProvider:
		return "saml:" + o.Value
	case o.Namespace == NamespaceIssuer && o.Scope == ScopeTenant:
		return "issuer:" + string(o.Issuer)
	}
	return ""
}

// String renders every field of the owner, its value quoted, so that two
// different owners never render alike.
func (o Owner) String() string {
	var b strings.Builder
	b.WriteString(o.Scope.String() + " " + o.Kind.String() + " " + strconv.QuoteToASCII(o.Value))
	if o.Name != "" {
		b.WriteString(" named " + strconv.QuoteToASCII(o.Name))
	}
	b.WriteString(" on " + strconv.QuoteToASCII(string(o.Issuer)))
	if o.Namespace != "" {
		b.WriteString(" in " + string(o.Namespace))
	}
	if o.Organisation != "" {
		b.WriteString(" in organisation " + strconv.QuoteToASCII(o.Organisation))
	}
	if o.Recyclable {
		b.WriteString(" recyclable")
	}
	if o.Declared {
		b.WriteString(" declared")
	}
	if o.NotYours {
		b.WriteString(" not yours")
	}
	return b.String()
}

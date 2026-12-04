//go:build !tinygo

package report

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/parse/gcp"
	"github.com/CloudArq-net/cloudarq/internal/ring"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// The answer for Google Cloud read from one document: who can obtain a
// federated token through the workload identity pool providers it holds.
// Google's model, on its overview of Workload Identity Federation
// (https://docs.cloud.google.com/iam/docs/workload-identity-federation,
// read 2026-10-09): "You provide a credential from your IdP to the Security
// Token Service, which verifies the identity on the credential, and then
// returns a federated token in exchange." A provider is one way into that
// exchange, so each states one grant, and the door is every provider the
// document holds. What the federated token then reaches is another
// question: "We recommend that you use Workload Identity Federation to
// provide access directly to a Google Cloud resource … As an alternative,
// you can use service account impersonation." Both are granted by allow
// policies, which a document of providers does not hold, so this answer
// says who gets a token and never what it reaches, and says so.
//
// It is read beside the AWS and Azure readings, not as a branch of either,
// and shares with them what does not depend on the dialect: the owners
// declared, the census's facts for an issuer, the classifier, the encoder,
// the answer's types, and every word a door's answer says (door.go). The
// WebAssembly engine carries none of it, as it carries none of Azure's.

// poolProvidersWords are the words of Google Cloud's door read from one
// document. Its parts are providers, and getting in is obtaining a
// federated token, which Google exchanges for the credential a provider
// admits; the providers name the issuer, so a grant's sentence opens on the
// provider. Google may still refuse a credential an upper bound does not
// exclude, and a provider of AWS is handed a signed request, not a token,
// so the caption of an upper bound says credential.
//
// Its own bound is what the answer does not read and can narrow who
// obtains a token. Whether the pool is disabled or deleted does: on
// Google's page for the pool
// (https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.locations.workloadIdentityPools,
// read 2026-10-09), "You cannot use a disabled pool to exchange tokens, or
// use existing tokens to access resources", and of a deleted one, "While a
// pool is deleted, you cannot use it to exchange tokens, or use existing
// tokens to access resources." What a token reaches is another question,
// which the pool's sentence answers (poolSaid): the allow policies decide
// it, and deny policies and Principal Access Boundary policies, which can
// name a pool's principals
// (https://docs.cloud.google.com/iam/docs/principal-identifiers, read
// 2026-10-09), narrow it; none of them narrows who obtains the token, so
// none is a bound here.
var poolProvidersWords = doorWords{
	noun:       "workload identity pool",
	verb:       "obtain a federated token",
	part:       "provider",
	parts:      "providers",
	admitter:   "This provider",
	upperBound: "The set shown is an upper bound, not the set: a credential not excluded here may still be refused by Google.",
	kind:       "workloadIdentityPoolProvider",
	accepts:    "these providers accept",
	narrows:    "who obtains a federated token through them",
	bounds: []doorBound{
		{
			id:       poolStateBound,
			sentence: "Whether the pool is disabled or deleted can narrow who obtains a federated token through these providers, and was not read: Google says a pool in either state exchanges no token, and lets no token it exchanged reach a resource.",
			name:     "whether the pool is disabled or deleted",
		},
	},
	line: poolBoundsWords,
}

// The bounds only an answer about Google Cloud carries, by id: whether a
// pool is disabled or deleted, and the deny policies and Principal Access
// Boundary policies that can keep a pool's principals from a service
// account.
const (
	poolStateBound      = "pool-state"
	providerStateBound  = "provider-state"
	accountStateBound   = "account-state"
	denyPoliciesBound   = "deny-policies"
	accessBoundaryBound = "principal-access-boundary-policies"
)

// poolBoundsWords names every bound of an answer about providers on one
// line, as boundsWords does for a role.
func poolBoundsWords(names []string) string {
	return "Each of these can narrow who obtains a federated token through these providers, and was not read: " + prose(names) + "."
}

// gcpVersion is the "v" of every Google Cloud answer, for the reason
// azureVersion is Azure's: its statements are providers, or the members
// of a service account's bindings, and its sids their names, so a reader
// of version 1, Remark among them, declines it rather than reading it as a
// trust policy's.
const gcpVersion = 2

// GCPAnswer is the answer for Google Cloud workload identity pool
// providers read from one document, or for a door of a project's bundle, a
// service account or a resource: an Answer, each of whose members that
// names a statement, a Sid or where a claim is written says beside it what
// it means here; the pool the providers are of, or where each grant of a
// door comes from and the members outside federation; and the dialect,
// written after every other member, as an AzureAnswer writes its own.
type GCPAnswer struct {
	Answer
	// Pool is the workload identity pool the providers are of, and what the
	// answer says of it. It is absent when no document was read, and when
	// the document holds no provider, and from a door's answer.
	Pool *GCPPool `json:"pool,omitempty"`
	// Bindings are, in a door's answer, where each grant comes from, one for
	// each grant in its order: absent from an answer about providers, and
	// from one with no grant.
	Bindings []GCPBinding `json:"bindings,omitempty"`
	// Outside is, in a door's answer, what it says of the members of its
	// bindings that are neither a workload identity pool's principal nor
	// anyone, which its rings do not place; absent where there are none.
	Outside *GCPOutside `json:"outside,omitempty"`
	// Dialect is the dialect the document was read in. Values: gcp.
	Dialect string `json:"dialect"`
	// of is the door the answer is about, which the terminal shows its own
	// way: a service account's or a resource's answer reads a bundle, not a
	// document of providers.
	of door
}

// GCPBinding is where one grant of a door's answer comes from: the
// binding's resource, the one whose allow policy holds it, the door's own,
// its project, a folder or the organisation, each named as the bundle's
// policies name it, projects/<project>/serviceAccounts/<email>,
// projects/<project>, folders/<number> or organizations/<number>, and a
// resource Cloud Asset's search alone found by its full resource name; its
// role; and the workload identity pool and provider the member was met
// with. A member that names anyone names neither; one whose pool's
// providers were not read names the pool alone.
type GCPBinding struct {
	Grant                        int    `json:"grant"`
	Resource                     string `json:"resource"`
	Role                         string `json:"role"`
	WorkloadIdentityPool         string `json:"workloadIdentityPool"`
	WorkloadIdentityPoolProvider string `json:"workloadIdentityPoolProvider"`
}

// GCPOutside is what a door's answer says of the members of its bindings
// that are neither a workload identity pool's principal nor anyone: they
// can act as the service account, or may, or hold a role on the resource,
// outside workload identity federation, which is what the answer answers,
// so they are counted here and never placed in a ring; the sentence, and
// the members by kind.
type GCPOutside struct {
	Sentence string              `json:"sentence"`
	Spans    []Span              `json:"spans"`
	Members  []GCPOutsideMembers `json:"members"`
}

// GCPOutsideMembers counts the members of one kind outside federation,
// bound by one kind of role.
type GCPOutsideMembers struct {
	// Kind is the text Google writes before the member's value. A member of
	// a kind the engine does not read is counted here by none: the door is
	// not read whole, and the answer says why. Values: user:, group:,
	// serviceAccount:, domain:, deleted:user:, deleted:group:,
	// deleted:serviceAccount:, projectOwner:, projectEditor:,
	// projectViewer:, principal://, principalSet://.
	Kind string `json:"kind"`
	// By is what they are counted by: a role that opens the door, which for
	// a service account is one that lets a member act as it and for a
	// resource is any role; such a role under a condition, which the engine
	// does not evaluate; for a service account, a role whose permissions
	// were not read, one that lets a member attach it to a resource and act
	// as it no other way, or one that lets a member change who can act as
	// it and no more; or that the member is deleted. Values: opening-role,
	// condition, unread-role, attaching-role, changing-role,
	// deleted-member.
	By    string `json:"by"`
	Count int    `json:"count"`
	// Values are the members, each once, in byte order, of the kinds the
	// answer names by value because they name no person: a service
	// account and a domain. Empty for the others, which are counted and
	// never said. A door's answer names no more than 512 of them, in the
	// order its members are written here, and where it leaves any out its
	// sentence says so.
	Values []string `json:"values"`
	// cut is whether values were left out.
	cut bool
}

// GCPPool is the workload identity pool an answer's providers are of: its
// name, and in words whose providers they are, that any other provider of
// the pool is not in the document, and that what a federated token reaches
// is not answered.
type GCPPool struct {
	// Name is the pool's resource name,
	// projects/<project>/locations/<location>/workloadIdentityPools/<pool>,
	// as every provider's name spells it, byte for byte, or "" when a
	// provider names no pool, so that the providers are not known to be of
	// one.
	Name     string `json:"name"`
	Sentence string `json:"sentence"`
	Spans    []Span `json:"spans"`
}

// GCPAnswerFor reads Google Cloud workload identity pool providers, in any
// shape internal/parse/gcp's ParseProviders accepts: one provider, as the
// API's get returns it, the page its list returns, or a bare list. With
// the owners the user declares as theirs, one declaration a line, it
// answers who can obtain a federated token through them, one grant per
// provider, and says which pool they are of. It is total, as AnswerFor is:
// a document it cannot read is a sentence in Error, and so is a document
// whose providers are of more than one pool, or one that is an allow
// policy rather than providers.
func GCPAnswerFor(document, owners []byte) GCPAnswer {
	out := GCPAnswer{Answer: Answer{V: gcpVersion, Grants: []Grant{}}, Dialect: gcpDialect}
	r, err := readProviders(document)
	if err != nil {
		out.Error, out.beyondABound = err.Error(), beyondABound(err)
		return out
	}
	declared := ring.ReadDeclarations(string(owners))
	if declared.Overrun != nil {
		out.Error, out.beyondABound = overrunWords(*declared.Overrun), true
		return out
	}
	a := &out.Answer
	a.Document = r.document()
	placed := placeParts(r.grants, numbered(len(r.grants)), declared.Owners, nil)
	for i := range r.grants {
		grant, err := r.grant(i, placed[i].placement)
		if err != nil {
			return GCPAnswer{Answer: Answer{V: gcpVersion, Error: fmt.Sprintf("grant %d: %v", i+1, err), Grants: []Grant{}}, Dialect: gcpDialect}
		}
		grant.Placement, grant.PlacementState, grant.Populations = placed[i].landed()
		partWays(placed[i], &grant, a.Document.Statements[i], r.lay.providers[i].writesAConstraint(), poolProviders)
		a.Grants = append(a.Grants, grant)
	}
	a.gcpFixes(placed)
	a.doorRings(placed, declared, poolProviders, nil)
	if len(r.providers) > 0 {
		out.Pool = poolSaid(r.pool)
	}
	return out
}

// providersRead is a document of providers read in full: the document, the
// providers in document order, the one grant each states, where each is
// written, and the pool they are of, "" when one names none.
type providersRead struct {
	raw       []byte
	providers []gcp.Provider
	grants    []trust.Grant
	lay       providersLayout
	pool      string
}

// readProviders reads a document of providers, after the bounds every
// document is held to, refuses one whose providers are of more than one
// pool, and locates each provider in the document. A document the parser
// does not read as providers, and that it reads as an allow policy, is
// refused in words that say why a policy does not answer this question.
func readProviders(document []byte) (providersRead, error) {
	if len(document) > MaxDocumentBytes {
		return providersRead{}, bounded{fmt.Errorf("the document is longer than %d bytes, the most the engine reads", MaxDocumentBytes)}
	}
	if err := nesting(document, MaxDocumentNesting, "document"); err != nil {
		return providersRead{}, bounded{err}
	}
	page, err := gcp.ParsePage(document)
	if err != nil {
		if _, policy := gcp.ParseMembers(document); policy == nil {
			return providersRead{}, errors.New(policyAloneWords)
		}
		return providersRead{}, err
	}
	// A page that carries a token holds part of the pool's providers, and a
	// provider on a page it does not hold could let anyone in. The parser's
	// ParseProviders refuses it too, in words addressed to a collector;
	// this is the same refusal in words addressed to whoever handed the page
	// over.
	if page.NextPageToken != "" {
		return providersRead{}, errors.New("the document carries a nextPageToken, so it holds part of a list of providers, and the providers on the pages it does not hold could let anyone in; give every page's providers as one list")
	}
	r := providersRead{raw: document, providers: page.Providers}
	for i, p := range page.Providers {
		grants := p.Grants(trust.TargetRef{Kind: poolProviders.target().Kind, ID: p.Name})
		if len(grants) != 1 {
			return providersRead{}, fmt.Errorf("provider %d states %d grants, not one", i+1, len(grants))
		}
		r.grants = append(r.grants, grants[0])
	}
	if r.pool, err = onePool(page.Providers); err != nil {
		return providersRead{}, err
	}
	if r.lay, err = locateProviders(document, r.grants); err != nil {
		return providersRead{}, err
	}
	return r, nil
}

// policyAloneWords is why an allow policy handed alone is not answered: a
// binding names the principals a role is granted to, and which identities
// a pool's principal stands for is what the pool's providers say. The
// policy, alone, in a Cloud Asset search result or in a page of them, is
// what internal/parse/gcp's ParseMembers reads.
const policyAloneWords = "the document is an IAM allow policy, alone or in Cloud Asset's search results, and an allow policy names who is bound to a role, not who a provider admits; give --dialect gcp the providers of the pool, or give --bundle a bundle cloudarq-collect gcp wrote"

// onePool is the pool every provider names, or "" when one names none; a
// pool is never guessed for a provider that names none, and providers of
// two pools are refused rather than answered as one door, since a principal
// of one pool admits through that pool's providers alone.
func onePool(providers []gcp.Provider) (string, error) {
	var pools []string
	unnamed := false
	for _, p := range providers {
		pool, ok := poolOf(p.Name)
		switch {
		case !ok:
			unnamed = true
		case !slices.Contains(pools, pool):
			pools = append(pools, pool)
		}
	}
	slices.Sort(pools)
	if len(pools) > 1 {
		quoted := make([]string, len(pools))
		for i, p := range pools {
			quoted[i] = strconv.QuoteToASCII(p)
		}
		return "", fmt.Errorf("the providers in the document are of %d workload identity pools, %s, and the engine answers the providers of one pool at a time; give each pool's providers as a document of its own", len(pools), prose(quoted))
	}
	if unnamed || len(pools) == 0 {
		return "", nil
	}
	return pools[0], nil
}

// poolOf is the pool a provider's name names, by its segments
// projects/<project>/locations/<location>/workloadIdentityPools/<pool>/providers/<provider>,
// each value non-empty and the fixed segments as Google spells them: the
// shape internal/parse/gcp reads a provider's name by when it compares a
// binding's pool with the provider's. A name of any other shape names no
// pool. Two names compare as written, so a pool spelt by project number in
// one and by project ID in another is two pools here.
func poolOf(name string) (string, bool) {
	parts := strings.Split(name, "/")
	if len(parts) != 8 || parts[0] != "projects" || parts[2] != "locations" || parts[4] != "workloadIdentityPools" || parts[6] != "providers" {
		return "", false
	}
	if slices.Contains([]string{parts[1], parts[3], parts[5], parts[7]}, "") {
		return "", false
	}
	return strings.Join(parts[:6], "/"), true
}

// poolSaid is what the answer says of the pool named, "" for none: whose
// providers these are, that any other provider of the pool is not in the
// document, and that what a federated token reaches, which allow policies
// grant and deny policies and Principal Access Boundary policies narrow,
// is not answered here, with what a principal naming the whole pool
// admits.
func poolSaid(name string) *GCPPool {
	whose, of := []Span{{Text: "These are providers of the workload identity pool "}, {Text: name, Mark: "code"}, {Text: ", and any other provider of it is not in this document."}}, "the pool"
	if name == "" {
		whose, of = spans(Span{Text: "These providers do not all name a workload identity pool, so whether they are of one pool, and which, is not known, and any other provider of their pool is not in this document."}), "their pool"
	}
	reach := spans(Span{Text: " A federated token from them reaches only what allow policies grant " + of + "'s principals, by service account impersonation or on resources directly, less what deny policies and Principal Access Boundary policies keep from them; this document holds none of these policies, so what the token reaches is not answered here, and a principal set naming the whole pool would admit whoever any provider of " + of + " admits."})
	said := sentence(stripped(slices.Concat(whose, reach)))
	return &GCPPool{Name: name, Sentence: said.Sentence, Spans: said.Spans}
}

// document is the document block of the answer: its bytes, and each
// provider located as a statement is, by its place among the providers,
// its name, its bytes and its lines. A provider carries no version, and
// the parser states every fact about a provider on its grant, so the
// document has no version and no anomaly of its own.
func (r providersRead) document() *Document {
	doc := &Document{
		Bytes:      len(r.raw),
		Lines:      lines(r.raw),
		SHA256:     digest(r.raw),
		Version:    "",
		Statements: []Statement{},
		Anomalies:  []Note{},
	}
	for i, p := range r.providers {
		at := r.lay.providers[i]
		doc.Statements = append(doc.Statements, Statement{
			Index:     i,
			Sid:       p.Name,
			Offset:    at.start,
			Length:    at.end - at.start,
			FirstLine: r.lay.line(at.start),
			LastLine:  r.lay.line(at.end - 1),
			SHA256:    digest(r.raw[at.start:at.end]),
		})
	}
	return doc
}

// awsPayloadWords end the caption of a provider of AWS's grant: why it has
// no witness. Google "verifies them using the AWS GetCallerIdentity API"
// (https://docs.cloud.google.com/iam/docs/workload-identity-federation-with-other-clouds,
// read 2026-10-09), and its Security Token Service takes them as "a
// serialized GetCallerIdentity token", a request signed with Signature
// Version 4
// (https://docs.cloud.google.com/iam/docs/reference/sts/rest/v1/TopLevel/token,
// read 2026-10-09), which carries no payload of claims to show.
const awsPayloadWords = "No token is shown: this provider takes a GetCallerIdentity request signed with AWS credentials, not a JSON Web Token, so there is no payload to show."

// grant is the answer's Grant for provider i, the one grant it states, in
// the words of the door its providers are.
func (r providersRead) grant(i int, placement ring.Placement) (Grant, error) {
	var issuer *Written
	if at := r.lay.providers[i]; len(at.issuer) > 0 {
		w := at.issuer[0].written(r.lay.layout)
		issuer = &w
	}
	g, err := partGrant(r.grants[i], placement, i, r.providers[i].Name, issuer, func(claim string) []Written { return r.lay.writtenFor(i, claim) }, poolProviders)
	if err != nil {
		return Grant{}, err
	}
	if r.grants[i].Issuer == aws.AWSPrincipalIssuer && !g.Empty {
		g.Caption += " " + awsPayloadWords
	}
	return g, nil
}

// ---- where each provider is written ----

// providersLayout is where the things a Google Cloud answer refers to are
// written: each provider's bytes, in the parser's order, and inside each
// the members that state what it admits, with their lines. The parser
// keeps a provider's bytes but not their offset, and no location for a
// member, so the answer reads the document a second time, with the reader
// the AWS layout uses, for positions only: nothing here decides what a
// provider means, and every provider located is checked against the
// parser's own bytes, so a disagreement between the two readings is an
// error, never a wrong quotation.
type providersLayout struct {
	layout
	providers []providerLayout
}

// providerLayout is one provider: its bytes, [start, end), and each member
// the parser reads it by, every copy of it in document order, under either
// spelling proto3's JSON mapping gives it. A member spelt otherwise, in
// another ASCII case, is one the parser reports as a fact and reads
// nothing by.
type providerLayout struct {
	start, end int
	// issuer is each oidc.issuerUri, or each aws member, which is all a
	// provider of AWS says of where its credentials come from.
	issuer    []memberAt
	audiences []memberAt
	// listsAudiences is whether an audience list holds an item: a provider
	// whose list is absent or empty takes its own name as the audience
	// Google requires, so its name states aud.
	listsAudiences bool
	name           []memberAt
	account        []memberAt
	// condition holds each attributeCondition that is not null.
	condition []memberAt
}

// writtenFor lists where provider i writes what it holds of a claim, as
// writing finds it.
func (l providersLayout) writtenFor(i int, claim string) []Written {
	out := []Written{}
	for _, m := range l.providers[i].writing(claim) {
		out = append(out, m.written(l.layout))
	}
	return out
}

// writing lists the members of a provider that may write what it holds of
// a claim, in the order they are written: its attributeCondition for any
// claim, which may constrain any; its audiences for aud, or its name where
// it lists none; and its accountId for the AWS account a provider of AWS
// admits.
func (p providerLayout) writing(claim string) []memberAt {
	var members []memberAt
	switch claim {
	case "aud":
		members = p.audiences
		if !p.listsAudiences {
			members = slices.Concat(members, p.name)
		}
	case string(awsAccountClaim):
		members = p.account
	}
	members = slices.Concat(members, p.condition)
	slices.SortStableFunc(members, func(x, y memberAt) int { return x.start - y.start })
	return members
}

// writesAConstraint reports whether the provider writes a member that
// states a constraint: an audience list, an account or a condition.
func (p providerLayout) writesAConstraint() bool {
	return len(p.audiences) > 0 || len(p.account) > 0 || len(p.condition) > 0
}

// The spellings proto3's JSON mapping gives each member the layout reads,
// the documented name first, as the parser reads them; and the members
// only a provider has, any one of which, in any ASCII case, makes an
// object a provider for the parser.
var (
	pageListSpellings   = []string{"workloadIdentityPoolProviders", "workload_identity_pool_providers"}
	conditionSpellings  = []string{"attributeCondition", "attribute_condition"}
	issuerSpellings     = []string{"issuerUri", "issuer_uri"}
	audiencesSpellings  = []string{"allowedAudiences", "allowed_audiences"}
	accountSpellings    = []string{"accountId", "account_id"}
	providerMarkMembers = []string{"attributeMapping", "attribute_mapping", "attributeCondition", "attribute_condition", "oidc", "aws", "saml", "x509"}
)

// locateProviders finds every provider the parser read, in the parser's
// order, and the members of each. The document is one the parser read, so
// it is one of the shapes it takes without ambiguity: a bare list of
// providers, one provider, or a page whose list member holds them.
func locateProviders(raw []byte, grants []trust.Grant) (providersLayout, error) {
	root, err := read(raw)
	if err != nil {
		return providersLayout{}, fmt.Errorf("locate the providers: %w", err)
	}
	lay := providersLayout{layout: layout{newlines: newlinesIn(raw)}}
	objects := providerObjects(root)
	if len(objects) != len(grants) {
		return providersLayout{}, fmt.Errorf("locate the providers: the document writes %d and the parser read %d", len(objects), len(grants))
	}
	for i, o := range objects {
		if !bytes.Equal(raw[o.start:o.end], grants[i].Source) {
			return providersLayout{}, fmt.Errorf("locate the providers: provider %d as located differs from the bytes the parser read", i+1)
		}
		lay.providers = append(lay.providers, providerLayoutOf(o, raw))
	}
	return lay, nil
}

// providerObjects lists the objects the parser read as providers: the
// items of a bare list; the items of a page's list member, which the
// parser reads under either spelling and refuses beside a provider's own
// members; the object itself when it carries a member only a provider has,
// in any ASCII case, as the parser recognises one; and none for an object
// that is neither, the empty page.
func providerObjects(root *node) []*node {
	if root.kind == kindArray {
		return root.items
	}
	if root.kind != kindObject {
		return nil
	}
	for _, m := range root.members {
		if slices.Contains(pageListSpellings, m.name) {
			return m.value.items
		}
	}
	for _, m := range root.members {
		if slices.ContainsFunc(providerMarkMembers, func(mark string) bool { return fold(mark) == fold(m.name) }) {
			return []*node{root}
		}
	}
	return nil
}

// providerLayoutOf locates the members of one provider object. A member is
// read by its exact name, under either spelling, as the parser reads it.
func providerLayoutOf(o *node, raw []byte) providerLayout {
	p := providerLayout{start: o.start, end: o.end}
	for _, m := range o.members {
		at := memberAt{path: m.name, start: m.start}
		switch {
		case m.name == "name":
			p.name = append(p.name, at)
		case slices.Contains(conditionSpellings, m.name):
			if !isNull(m.value, raw) {
				p.condition = append(p.condition, at)
			}
		case m.name == "aws":
			p.issuer = append(p.issuer, at)
			p.account = append(p.account, membersSpelt(m, accountSpellings)...)
		case m.name == "oidc":
			p.issuer = append(p.issuer, membersSpelt(m, issuerSpellings)...)
			for _, a := range m.value.members {
				if slices.Contains(audiencesSpellings, a.name) {
					p.audiences = append(p.audiences, memberAt{path: m.name + "." + a.name, start: a.start})
					p.listsAudiences = p.listsAudiences || len(a.value.items) > 0
				}
			}
		}
	}
	return p
}

// membersSpelt are the members of an object member spelt one of the ways
// given, each named by its path from the provider.
func membersSpelt(m member, spellings []string) []memberAt {
	var out []memberAt
	for _, inner := range m.value.members {
		if slices.Contains(spellings, inner.name) {
			out = append(out, memberAt{path: m.name + "." + inner.name, start: inner.start})
		}
	}
	return out
}

// awsAccountClaim is the claim internal/parse/gcp gives the account a
// provider of AWS admits, the AWS parser's own name for an AWS principal's
// account, so that the two pair on it.
const awsAccountClaim trust.ClaimKey = "aws:principalaccount"

// ---- how to shut a population out ----

// noRevocationWords say why disabling or soft-deleting a provider is not
// the fix: on Google's page for the provider
// (https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.locations.workloadIdentityPools.providers,
// read 2026-10-09), "You cannot use a disabled provider to exchange
// tokens. However, existing tokens still grant access.", and "Soft-deleted
// providers are permanently deleted after approximately 30 days. You can
// restore a soft-deleted provider using providers.undelete." The parser
// reads either kind of provider as admitting what its condition admits,
// for that reason.
const noRevocationWords = "disabling or soft-deleting the provider is no revocation, since Google says of a disabled provider that \"existing tokens still grant access\", and a soft-deleted one can be restored for about thirty days"

// gcpFixes sets the fix of every population of the answer's grants. None
// is proven: a document of providers is not known to hold every provider
// of its pool, and what shuts a population out of a provider, an
// attributeCondition that no longer admits it, is a change the engine
// names and does not make. For a population on a platform, the fix names
// the claims that would pin it to an owner; for one pinned to owners, the
// fix is a condition that excludes them; for anyone at all, no condition
// the engine can name would, and the fix says so, so that every way in has
// one. Each says that disabling or deleting the provider is no fix.
func (a *Answer) gcpFixes(placed []placed) {
	for i := range a.Grants {
		st := a.Document.Statements[i]
		for j := range a.Grants[i].Populations {
			pop := placed[i].placement.Populations[j]
			var fix *Fix
			switch pop.Place {
			case ring.Platform:
				fix = gcpPlatformFix(placed[i], pop, i, st)
			case ring.Outsider, ring.Yours:
				fix = inWords(slices.Concat(spans(Span{Text: "Tightening the attributeCondition of "}), partRef(poolProviders, i, st, false), spans(Span{Text: " so that it admits none of them would stop it exchanging their credentials, though a provider of the pool this document does not hold may still; " + noRevocationWords + "; the engine does not prove that change yet."})))
			default:
				fix = unproven(checkPrincipal, slices.Concat(spans(Span{Text: "this way in is through "}), partRef(poolProviders, i, st, false), spans(Span{Text: " which lets in people the engine cannot name, so no attributeCondition it names would shut them out; " + noRevocationWords + "."})))
			}
			a.Grants[i].Populations[j].Way.Fix = fix
		}
	}
}

// gcpPlatformFix is the fix of a population on a platform, as platformFix
// is for a role: the attributeCondition that would pin it to an owner, in
// words, when nothing pins it or a constraint that might was not read;
// otherwise why none the engine can name would. A condition reads a
// token's claims by their own names, as assertion.<claim>, so the claims
// named are the ones the census records as naming an owner, sub first
// where it records the forms of sub that lead with one; an AWS account is
// the assertion's account.
func gcpPlatformFix(g placed, pop ring.Population, i int, st Statement) *Fix {
	if pop.Basis != ring.Unpinned && pop.Basis != ring.UnreadConstraint {
		return unproven(checkCondition, spans(Span{Text: unconfined(pop.Basis, pop.Bounded, g.issuer) + ", so no attributeCondition the engine can name would pin it; " + noRevocationWords + "."}))
	}
	lead := slices.Concat(spans(Span{Text: "An attributeCondition on "}), partRef(poolProviders, i, st, false))
	claims := ownerAttributes(g)
	if len(claims) == 0 {
		return inWords(slices.Concat(lead, spans(Span{Text: " naming an owner of yours, on a claim of these credentials that names one, would let in only that owner's credentials; " + noRevocationWords + "; the engine does not prove that change yet."})))
	}
	s := spans(Span{Text: " naming an owner of yours by "})
	for k, c := range claims {
		switch {
		case k > 0 && k == len(claims)-1:
			s = append(s, Span{Text: " or "})
		case k > 0:
			s = append(s, Span{Text: ", "})
		}
		s = append(s, Span{Text: c, Mark: "code"})
	}
	return inWords(slices.Concat(lead, s, spans(Span{Text: " would let in only that owner's credentials; " + noRevocationWords + "; the engine does not prove that change yet."})))
}

// ownerAttributes are the claims of a platform's credentials that name an
// owner, as an attributeCondition reads them: assertion.sub when the
// census records the forms of sub that lead with an owner, then each claim
// it records as naming one, in its order, and an AWS principal's account
// as Google names it, assertion.account. A claim naming a repository or an
// enterprise is not one: a condition on it lets in less, or more, than an
// owner's.
func ownerAttributes(g placed) []string {
	t := g.facts.Tenancy
	if t == nil {
		return nil
	}
	var out []string
	if len(t.SubjectForms) > 0 {
		out = append(out, "assertion.sub")
	}
	for _, c := range t.Claims {
		claim := "assertion." + string(c.Claim)
		if g.issuer == aws.AWSPrincipalIssuer && c.Claim == awsAccountClaim {
			claim = "assertion.account"
		}
		if c.Scope == ring.ScopeOwner && !slices.Contains(out, claim) {
			out = append(out, claim)
		}
	}
	return out
}

// ---- the answer as JSON and as text ----

// JSON is the Google Cloud answer as the command writes it, with its pool
// and its dialect.
func (a GCPAnswer) JSON() []byte {
	e := &encoder{}
	e.gcpAnswer(a)
	return e.b
}

// gcpAnswer writes a Google Cloud answer: the Answer as answer writes it,
// then the pool and the dialect, as encoding/json writes the GCPAnswer that
// embeds it.
func (e *encoder) gcpAnswer(a GCPAnswer) {
	e.answer(a.Answer)
	// answer always writes v first, so the object it closed has a member
	// and what follows it follows a comma.
	e.b = e.b[:len(e.b)-1]
	if a.Pool != nil {
		e.b = append(e.b, `,"pool":`...)
		saved := e.begin()
		e.str("name", a.Pool.Name)
		e.str("sentence", a.Pool.Sentence)
		e.spans("spans", a.Pool.Spans)
		e.end(saved)
	}
	if len(a.Bindings) > 0 {
		e.b = append(e.b, `,"bindings":[`...)
		for i, b := range a.Bindings {
			e.comma(i)
			saved := e.begin()
			e.num("grant", b.Grant)
			e.str("resource", b.Resource)
			e.str("role", b.Role)
			e.str("workloadIdentityPool", b.WorkloadIdentityPool)
			e.str("workloadIdentityPoolProvider", b.WorkloadIdentityPoolProvider)
			e.end(saved)
		}
		e.b = append(e.b, ']')
	}
	if a.Outside != nil {
		e.b = append(e.b, `,"outside":`...)
		saved := e.begin()
		e.str("sentence", a.Outside.Sentence)
		e.spans("spans", a.Outside.Spans)
		e.key("members")
		e.b = append(e.b, '[')
		for i, m := range a.Outside.Members {
			e.comma(i)
			inner := e.begin()
			e.str("kind", m.Kind)
			e.str("by", m.By)
			e.num("count", m.Count)
			e.strings("values", m.Values)
			e.end(inner)
		}
		e.b = append(e.b, ']')
		e.end(saved)
	}
	e.b = append(e.b, `,"dialect":`...)
	e.quote(a.Dialect)
	e.b = append(e.b, '}')
}

// Text is the Google Cloud answer as a terminal shows it: as an Answer is
// shown, with its parts named as providers, and with what it says of the
// pool after the block of the rings, whose bounds line names what was not
// read, and before the providers' own blocks. The pieces are the ones
// render puts together, in that order, with the pool between: render is
// built into the WebAssembly engine, which answers AWS alone, and a block
// of this answer's own is said here and not there. One blank line stands
// between blocks wherever the shared pieces would leave two, as an Azure
// answer's text does.
func (a GCPAnswer) Text(o Options) string {
	if a.of.readsBindings() {
		return a.doorText(o)
	}
	t := &text{colour: o.Colour, dialect: a.Dialect}
	if a.Error != "" {
		t.unreadDocument(a.Error, a.beyondABound)
		return t.String()
	}
	t.document(a.Document)
	t.rings(a.Answer)
	if a.Pool != nil {
		t.line(t.paint(a.Pool.Spans))
		t.block()
	}
	for i := range a.Grants {
		t.grant(&a.Grants[i], a.Document, len(a.Grants))
	}
	rendered := t.String()
	for strings.Contains(rendered, "\n\n\n") {
		rendered = strings.ReplaceAll(rendered, "\n\n\n", "\n\n")
	}
	return rendered
}

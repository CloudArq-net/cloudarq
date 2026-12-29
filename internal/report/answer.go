// Package report composes the answer: the grants of a trust policy, the
// ring each lands in, and, for a token, why each grant admits or rejects
// it, as JSON and as text for a terminal. It is the one place those words
// are composed, so that the command and the WebAssembly engine say the same
// sentence about the same document, and so that a page embedding the
// engine evaluates nothing itself. It is the rendering layer above the pure
// packages, and reaches no IO.
//
// Every entry point is total. A policy that cannot be read, a token that
// cannot, or owners declared past their bounds is stated in the answer
// rather than returned as an error, so that a caller shows the reason
// where it shows any other answer.
package report

import (
	"cmp"
	"encoding/hex"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/CloudArq-net/cloudarq/internal/errorf"
	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/evidence/sha256"
	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/parse/casefold"
	"github.com/CloudArq-net/cloudarq/internal/registry"
	"github.com/CloudArq-net/cloudarq/internal/ring"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// Version is the "v" of every answer: the JSON shape is a public contract
// between the engine and whatever reads it, and a reader that meets another
// version must say so rather than render it. The rule for it:
//
// v changes only when a field is removed or renamed, or a field's meaning
// changes. New fields, and new values of an existing field, are added under
// the same v; a consumer ignores fields it does not know, and reads a value
// it does not know as Unknown, never as clean.
//
// An answer read in Microsoft Entra's dialect is of version 2
// (azureVersion, in a file the WebAssembly engine is built without): its
// statements, its sids and a proven fix mean something else there, so a
// reader of version 1 declines it, as Remark does. So is one read in Google
// Cloud's (gcpVersion), whose statements are providers and whose bounds
// name what a federated token reaches.
//
// A consumer can tell a value it does not know only from the ones it does,
// so every field whose values are a closed set lists them beside it, after
// "Values:".
const Version = 1

// MaxDocumentBytes and MaxTokenBytes bound what the engine reads. AWS
// accepts a role trust policy of at most 8,192 characters (IAM quotas, read
// 2026-09-13), and a megabyte of JSON read call after call grows the
// WebAssembly heap without bound, since
// that runtime's collector doubles the heap whenever a collection frees
// under a third of it and linear memory never shrinks. Measured on the
// wasm build: memory settles at 72 MB for a 261 KB document and doubles
// past 576 MB for a 535 KB one. A token's values are repeated per grant in
// the explanation, so its bound is the document's divided by the grants
// the document can carry. Both sit far above anything a role or a
// workflow carries.
const (
	MaxDocumentBytes = 256 << 10
	MaxTokenBytes    = 16 << 10
)

// MaxDeclarationBytes bounds the owners declared, the engine's bound on a
// whole declaration: a reader of owners stops one byte past it, which is
// enough for the engine to refuse them.
const MaxDeclarationBytes = ring.MaxDeclarationBytes

// target is the role the policy is attached to, which a trust policy does
// not name; the engine reads no account to find it.
var target = trust.TargetRef{Kind: "role"}

// vocabulary is the one the parser reads condition keys with: the keys AWS
// documents for each issuer's tokens, which the registry reads from the
// census, each under its own name, which of them AWS documents as
// multivalued, and which it reads from a claim the issuer's tokens may carry
// with several values. Which claim of a token AWS reads each from is the
// census's too, and a token is read by it, pasted or built as a witness:
// readKey and tokenFor.
var vocabulary = aws.DocumentedKeys(registry.AWSDocumentsConditionKey, registry.AWSDocumentsMultivalued, registry.AWSReadsAMultiValuedClaim)

// Answer is what admits renders: the document as read, one Grant per
// grant of it, in the engine's order, and the rings those grants land in.
// The rings and everything after them are absent from an answer that read
// no document, and from one whose document holds no statement, which
// keeps its headline: a ring nobody placed a grant in is itself an answer,
// and nothing was read to give it.
type Answer struct {
	V     int    `json:"v"`
	Error string `json:"error,omitempty"`
	// Unwrapped says what was taken off the bytes given to reach the
	// trust policy answered: the output of aws iam get-role or
	// list-roles around it, or its URL encoding (given.go). Absent when
	// the bytes given were the policy. The document and its statements
	// are located in the policy as unwrapped.
	Unwrapped string    `json:"unwrapped,omitempty"`
	Document  *Document `json:"document,omitempty"`
	Grants    []Grant   `json:"grants"`
	// Headline is the one sentence the answer opens on: the class of identity
	// furthest from the user that can assume the role, and every line
	// beside the rings that holds a grant, which it never omits.
	Headline *Sentence `json:"headline,omitempty"`
	// Rings are the five rings, in every answer that read a statement,
	// ordered by distance and never by anything else, each listing its
	// grants by their numbers.
	Rings []Row `json:"rings,omitempty"`
	// Beside are the lines beside the rings: the populations a trust policy
	// cannot place, SAML sign-ins and cloud services, one row each when it
	// holds a grant.
	Beside []Row `json:"beside,omitempty"`
	// Refused lists the Deny grants, which are in no ring: the rings leave
	// out a population of an Allow that one refuses whole, hold AWS
	// principals to the accounts and organisations others spare, and take
	// nothing else away (refusedWords); Nobody lists the grants that admit
	// no token, and those left with no population so.
	Refused *Listing `json:"refused,omitempty"`
	Nobody  *Listing `json:"nobody,omitempty"`
	// Declarations echoes the declaration the rings were placed with, so
	// that owners a caller declared on the reader's behalf are shown.
	Declarations *Declarations `json:"declarations,omitempty"`
	// RCPsDoNotApply is why the organisation's resource control policies
	// cannot narrow who assumes the role, as a scan's bundle records it of
	// the role the answer is of, so that Bounds does not name them: AWS
	// made the role for one of its services (managed.go), it is in the
	// management account of its AWS Organization, or its account is in
	// none. Absent where the bundle records none of these or does not say,
	// from the answer to a policy read alone, which says none of them, and
	// from one that names no bounds, having read no statement.
	// Values: service-linked-role, management-account, not-a-member.
	RCPsDoNotApply string `json:"rcpsDoNotApply,omitempty"`
	// Partition is the partition of AWS the role is in, as a scan's bundle
	// names it, where that is not aws, for some of what the engine read of
	// AWS's services was read for aws alone (ring.Facts.Elsewhere). Absent
	// for a role in aws, and for a policy read alone.
	Partition string `json:"partition,omitempty"`
	// Bounds is what can narrow the rings and was not read: a ring printed
	// as exact is exact for the document read, and no more.
	Bounds *Bounds `json:"bounds,omitempty"`
	// Remarks are said of the recyclable owners of a platform the rings'
	// populations are pinned to, one sentence for each owner, once, in the
	// order of the rows and then of their owners: a name may pass to
	// another owner, and of an id nothing read says it stays with one.
	Remarks []string `json:"remarks,omitempty"`
	// PlacedAgain says the answer is no read: a re-mark gave it, placing an
	// answer a read kept again for the owners Declarations echoes, and what
	// it quotes of the document, and the document's digests, are as that
	// read wrote them (Remark). Every answer a re-mark gives writes it, an
	// answer placed again from one placed again among them, and no read
	// writes it.
	PlacedAgain bool `json:"placedAgain,omitempty"`
	// beyondABound records that Error is one of the engine's bounds rather
	// than a reading of the bytes. It is not part of the schema: the JSON
	// carries the sentence and nothing more, and the terminal rendering is
	// the only one that adds a second one to it.
	beyondABound bool
	// partsNotWhole records that the answer is of a door whose parts a
	// bundle lists and did not read whole, which leaves anyone at all not
	// ruled out whatever else the answer holds (Verdict). Not part of the
	// schema: the rings and the headline already say it.
	partsNotWhole bool
	// shapeNamed records that Error names what the bytes given are, which
	// is not a trust policy in any dialect, or a policy taken off an AWS
	// shape that the reader refused: the rendering does not send its
	// reader to another dialect. Not part of the schema.
	shapeNamed bool
}

// AzureAnswer is the answer for one workload identity's Microsoft Entra
// federated identity credentials: an Answer, each of whose members that
// names a statement, a Sid or where a claim is written says beside it what
// it means here, and the dialect it was read in, written after every member
// of the Answer. An answer that carries no dialect read an AWS trust policy,
// so every such answer keeps its bytes.
//
// The dialect is a member of its own type rather than a field of Answer
// because the WebAssembly engine, which answers AWS's dialect alone, reads
// an answer back by reflection over Answer (Remark): a field there is
// carried, named and tagged, by a module whose size is held to a budget,
// and an Answer that grew moves the code of every copy of one it makes.
type AzureAnswer struct {
	Answer
	// Dialect is the dialect the document was read in. Values: azure.
	Dialect string `json:"dialect"`
}

// azureDialect is what Dialect says of a document read as one workload
// identity's federated identity credentials.
const azureDialect = "azure"

// gcpDialect is what a GCPAnswer's Dialect says of a document read as
// Google Cloud workload identity pool providers. It is here, beside
// azureDialect, because the terminal rendering names the parts of a
// document by its dialect, and that rendering is built into the
// WebAssembly engine, which the file that answers Google Cloud is not.
const gcpDialect = "gcp"

// Document is the pasted document as the engine read it.
type Document struct {
	Bytes  int    `json:"bytes"`
	Lines  int    `json:"lines"`
	SHA256 string `json:"sha256"`
	// Version is the policy's Version as written; an Azure or a Google
	// Cloud answer's is empty, since neither a credential nor a provider
	// carries one.
	Version string `json:"version"`
	// Statements locate the policy's statements, or, in an Azure answer,
	// the credentials, and in a Google Cloud answer the providers, in the
	// order the parser read them.
	Statements []Statement `json:"statements"`
	// Anomalies are the document's own; an Azure or a Google Cloud
	// answer's are none, since each parser states every fact about a
	// credential or a provider on its grant.
	Anomalies []Note `json:"anomalies"`
	// membersOutsideTheGrammar reports that a top-level member the IAM
	// policy grammar does not define was read as a statement. The parser
	// says so of each such member in that statement's own note, which is
	// what the schema carries; this is the document-wide fact the terminal
	// rendering states once, above the grants.
	membersOutsideTheGrammar bool
}

// Statement locates one statement in the document: its bytes, so that a
// caller can quote them from the source, and its lines, so that it can mark
// them in the document. In an Azure answer it locates one federated
// identity credential: the object Graph returns, or the resource Resource
// Manager returns with the credential under its properties; Index is its
// place among the document's credentials and Sid its name, "" when the
// name was not read. In a Google Cloud answer it locates one workload
// identity pool provider: Index is its place among the document's
// providers and Sid its name, the provider's full resource name as
// written, "" when the name was not read.
type Statement struct {
	Index     int    `json:"index"`
	Sid       string `json:"sid"`
	Offset    int    `json:"offset"`
	Length    int    `json:"length"`
	FirstLine int    `json:"firstLine"`
	LastLine  int    `json:"lastLine"`
	SHA256    string `json:"sha256"`
}

// Grant is one grant as the answer states it.
type Grant struct {
	Number int `json:"number"` // 1-based, in the engine's order
	// Statement is the index of the statement the grant came from, and Sid
	// that statement's Sid; in an Azure answer, the credential's index and
	// its name, each credential stating one grant; and in a Google Cloud
	// answer, the provider's, each provider stating one grant.
	Statement int    `json:"statement"`
	Sid       string `json:"sid"`
	Issuer    string `json:"issuer"`
	// IssuerWritten is where the Principal names the issuer, when a leaf of
	// it does; otherwise the Principal member's own line. In an Azure answer
	// it is the credential's issuer member, absent when none is written; in
	// a Google Cloud answer, the provider's oidc.issuerUri, or its aws member
	// for a provider of AWS, absent when neither is written.
	IssuerWritten *Written `json:"issuerWritten,omitempty"`
	Effect        string   `json:"effect"`
	Exact         bool     `json:"exact"`
	// Beyond reports that the identities admitted are unconstrained: no
	// claim but the audience is named, and an audience is not a boundary.
	Beyond bool `json:"beyond"`
	Empty  bool `json:"empty"`
	Top    bool `json:"top"`
	// Admits is the engine's canonical rendering of the admitted set.
	Admits string `json:"admits"`
	// Terms are the alternatives of the admitted set, each a conjunction of
	// claims in claim order; a Term shows one row per claim it names.
	Terms [][]Claim `json:"terms"`
	Notes []Note    `json:"notes"`
	// Unread are the conditions the grant's statement writes that the
	// grant does not read, as unreadOf writes them: each key under an
	// operator whose reading recorded what kept it from being evaluated,
	// and every condition of a statement or a principal whose conditions
	// are not read at all. The notes say why in words. Empty where it reads
	// every one, and null where the engine cannot tell which of the
	// statement's principals the grant was read from, which says they are
	// not known, never that there are none. A finding of the grant writes
	// them again beside its condition. An Azure or a Google Cloud answer's
	// is null, since no reading of a credential, a provider or a binding
	// lists them.
	Unread []string `json:"unread"`
	// OrgPaths is what the conditions on aws:PrincipalOrgPaths of the
	// grant's statement say of the organisation a caller belongs to, as the
	// ring read them from the statement's bytes to place the grant
	// (ring.Facts.Paths), so that a re-mark, which has no statement, places
	// it by the same reading. Written on a grant of AWS principals, the one
	// issuer whose place the reading moves, where the statement writes a
	// condition on the key; absent where it writes none, and on every other
	// grant.
	OrgPaths *OrgPaths `json:"orgPaths,omitempty"`
	Sentence string    `json:"sentence"`
	Spans    []Span    `json:"spans"`
	Caption  string    `json:"caption"`
	// Witness is the decoded payload of one token the grant admits, or ""
	// when none could be built, and "" on purpose for a grant an AWS service
	// assumes the role through, since a service holds no token, and for one
	// Denies of the policy hold (heldWords), which may refuse the token.
	// WitnessHeading and WitnessCaption are the words printed over it, in
	// the grant's effect and saying what the witness proves and what it
	// does not.
	Witness        string `json:"witness,omitempty"`
	WitnessHeading string `json:"witnessHeading,omitempty"`
	WitnessCaption string `json:"witnessCaption,omitempty"`
	// Placement is where the grant lands: the outermost ring its terms
	// reach, and each line beside the rings one reaches, of the populations
	// no Deny of the policy refuses whole; or refused, for a Deny, and
	// nobody, for a grant that admits no token or whose every population a
	// Deny refuses whole.
	// Values: anyone, platform, outsider, yours, people, saml, service,
	// refused, nobody.
	Placement []string `json:"placement,omitempty"`
	// PlacementState is exact when the placement follows from verified
	// facts and constraints read exactly, and unknown otherwise; it is
	// absent beside refused and nobody. Values: exact, unknown.
	PlacementState string `json:"placementState,omitempty"`
	// Populations are where each term lands on its own, in term order, with
	// the owners that pin it.
	Populations []Population `json:"populations,omitempty"`
	// mintsNone is the placement's: nothing the issuer presents satisfies
	// the grant's set, though the set admits someone: no token the issuer
	// mints, or no request a service makes, as its statement's conditions
	// on aws:SourceAccount and aws:SourceArn need a key both absent and
	// present or share no account (sourcesAdmitNone), or name only other
	// accounts than the one a service given the role by passing it acts for,
	// or refuse that one where they need aws:SourceAccount present
	// (shutOut).
	mintsNone bool
	// deniedBy are the Denies that refuse the grant whole,
	// where its placement says they do (ring.Placement.Denied), and nil
	// otherwise.
	deniedBy refusers
	// placedExact is the placement's: the grant is placed, and exactly,
	// by what its own statement was read to admit, not by the Denies
	// beside it (pinnedByDenies).
	placedExact bool
	// byService is set on a grant an AWS service assumes the role through
	// (assumedByService), whose caller holds no token.
	byService bool
	// request is the parser's: the claims it files the statement's keys
	// under that describe the request, which the sentence says as the
	// request's, as the parser's note on each does. Nil for a door's part.
	request []trust.ClaimKey
	// paths is what the conditions on aws:PrincipalOrgPaths of the grant's
	// statement say, read once for every grant of the statement.
	paths *aws.PathReading
	// sources are the grant's statement's conditions on aws:SourceAccount
	// and aws:SourceArn, where its issuer is a service whose place turns on
	// them (sourcesRead); nil for any other.
	sources []aws.SourceCondition
	// alone is whether its issuer is a service acting for the account's
	// own resources alone (ring.Facts.ActsForTheAccountAlone), which
	// sources shutting the account read out leave admitting nobody
	// (shutOut).
	alone bool
	// organisation is whether its issuer is a service acting for the AWS
	// Organization the account read is in
	// (ring.Facts.ActsForTheOrganisation), whose callers are placed with
	// that Organization, as its caption says.
	organisation bool
	// through is whether every alternative of a grant of AWS principals is
	// held to a role AWS made for a service in the account that manages
	// that Organization (ring.Facts.OrganisationRole), so that where it is
	// placed with that Organization who gets in is who makes that service
	// act, as its caption then says (captionThrough).
	through bool
	// spares is whether it is a Deny read as sparing AWS principals by
	// their tenancy alone (placed.spares), as its caption says.
	spares bool
	// held is what is said of the Denies that hold who the grant lets in
	// (heldWords), and "" where none does.
	held string
	// platform is the name of its issuer's platform (platformName), which
	// its sentence says where a Deny leaves owners of it.
	platform string
	// account is the account read, which sources are read against, and ""
	// where nobody said, as for a policy read alone.
	account string
}

// Sentence is one sentence of the answer: the text, and its spans.
type Sentence struct {
	Sentence string `json:"sentence"`
	Spans    []Span `json:"spans"`
}

// Row is one ring, or one line beside the rings: where it is, its label,
// its state, the numbers of the grants in it, and its sentence. A ring
// that holds no grant is exact: nothing was placed there, which is itself
// the finding, and an outer grant that might belong nearer carries its own
// unknown. The ring of anyone is the exception: beside a population that
// is not read, a SAML provider's sign-ins, declared or not, or a service's
// callers, nothing read rules out anyone at all, so it is unknown.
type Row struct {
	// Place is a ring, one of the first five values, or a line beside the
	// rings, one of the last two. Values: anyone, platform, outsider, yours,
	// people, saml, service.
	Place string `json:"place"`
	Label string `json:"label"`
	// Values: exact, unknown.
	State        string `json:"state"`
	GrantNumbers []int  `json:"grantNumbers"`
	Sentence     string `json:"sentence"`
	Spans        []Span `json:"spans"`
	// Questions are what a reader may be asked of the row, one owner or
	// provider at a time: whether one the engine cannot place as the
	// user's own is theirs. Only a named outsider's row and the line of
	// SAML sign-ins ask; which one to put is the caller's choice.
	Questions []Question `json:"questions,omitempty"`
	// CitationsHeading and Citations are the vendor's sentences a row's
	// place or its words rest on, quoted as written, and the words over
	// them, which say that the place is the engine's reading of them and no
	// sentence of the vendor's: the reading that places the face of "*" with
	// anyone, and the one that names whom a service on the line of cloud
	// services acts for.
	CitationsHeading string     `json:"citationsHeading,omitempty"`
	Citations        []Citation `json:"citations,omitempty"`
}

// Question is one question a reader may be asked: the declaration that
// answers yes, as --owner takes it and as an owner's declaration carries
// it, so that declaring it names that owner; and the question in words,
// which alone is stripped of what a terminal acts on.
type Question struct {
	Declaration string `json:"declaration"`
	Sentence    string `json:"sentence"`
	Spans       []Span `json:"spans"`
}

// Citation is one vendor sentence, verbatim, and the page it is on.
type Citation struct {
	Quote  string `json:"quote"`
	Source string `json:"source"`
}

// Listing is grants that are in no ring, by number, and why.
type Listing struct {
	GrantNumbers []int  `json:"grantNumbers"`
	Sentence     string `json:"sentence"`
	Spans        []Span `json:"spans"`
}

// Declarations is the declaration as read: the owners it declares, each in
// its one normalised form, sorted and deduplicated; every line refused; and
// every owner declared that no grant which admits is pinned to, since a
// declaration that moved nothing and said nothing would leave its reader
// believing it had.
//
// Recognitions are the owners recognised as the reader's without a
// declaration, whether a grant is pinned to them or not, as Normalised are
// the owners declared. Only a scan's findings recognise one: the account
// the scan read, and a provider that account's IAM Identity Center roles
// trust, so an answer to a pasted policy has none and writes none.
// An owner recognised is never unmatched, declared as well or not: it is
// the reader's whatever the declaration says, and a role pinned to it
// nowhere has nothing to say of it.
type Declarations struct {
	Normalised []string `json:"normalised"`
	// AnsweredNo are the owners the reader answered are not theirs, each
	// as a declaration of it, in the order Normalised sorts in. Absent
	// where they answered none so.
	AnsweredNo   []string         `json:"answeredNo,omitempty"`
	RefusedLines []RefusedLine    `json:"refusedLines"`
	Unmatched    []UnmatchedOwner `json:"unmatched"`
	Recognitions []Recognition    `json:"recognitions,omitempty"`
	// Memberships are the accounts the scan read in an AWS Organization,
	// each with it, in the one answer AWS gave (ring.HeldMember): the
	// account read, then the account that manages its Organization where
	// that is another. A scan placed every grant with them, and declaring
	// the Organization makes them the reader's, so a re-mark, which reads
	// no bundle, places the grants again with them. Written beside the AWS
	// account recognised, and empty where the bundle held none, as for an
	// account read in no Organization, or one whose Organization was
	// refused or not read; absent beside no account recognised, as for a
	// pasted policy, beside which no membership is read.
	Memberships *[]Membership `json:"memberships,omitempty"`
	// Used is whether the role was used, as a scan's findings say it
	// (Inputs.Used), kept here where the answer has no finding to say it:
	// owners declared later may place a way in elsewhere, and the finding
	// a re-mark meets then says it. Absent where a finding says it, where
	// the role's use was not read, and for a pasted policy. A no leaves open
	// what Inputs.Used's does. Values: no, not-known.
	Used string `json:"used,omitempty"`
	// held is the list Memberships points to, and heldIn holds it, the two
	// a scan's bundle holds at most (heldMembers), so that echoing them
	// costs a scan's answer nothing beyond its echo.
	held   []Membership
	heldIn [2]Membership
}

// Recognition is one owner recognised as the reader's, in the form a
// declaration of it takes, and why it is theirs.
type Recognition struct {
	Declaration string `json:"declaration"`
	Sentence    string `json:"sentence"`
}

// Membership is one account a scan read in an AWS Organization, by their
// IDs, as the findings' organization names them.
type Membership struct {
	Account      string `json:"account"`
	Organization string `json:"organization"`
}

// OrgPaths is what the conditions on aws:PrincipalOrgPaths of a statement
// say of the organisation a caller belongs to (aws.PathReading): the
// organisations each condition that requires one runs through, every
// caller belonging to one of each list; the starts of an organisation's
// id a condition leaves open; the organisations a condition names and
// requires none of; and whether a condition on the key was not read, or
// requires no organisation.
type OrgPaths struct {
	Pins      [][]string `json:"pins"`
	Starts    []string   `json:"starts"`
	Names     []string   `json:"names"`
	Unsettled bool       `json:"unsettled"`
}

// RefusedLine is one line of the declaration that declared nothing, by its
// number and as written, with why.
type RefusedLine struct {
	Line int    `json:"line"`
	Text string `json:"text"`
	// Values: not-utf-8, no-namespace, unknown-namespace, claims-not-read,
	// no-owner, a-repository, not-a-github-owner, not-an-aws-id,
	// not-a-saml-provider, not-an-issuer-url, not-a-terraform-organization,
	// answered-both, recognised-as-yours.
	Reason   string `json:"reason"`
	Sentence string `json:"sentence"`
}

// UnmatchedOwner is one owner declared that no grant which admits is pinned
// to, in its normalised form, and what that means for the reader.
type UnmatchedOwner struct {
	Declaration string `json:"declaration"`
	Sentence    string `json:"sentence"`
}

// Bounds is what was not read and can narrow the rings: each with its
// sentence, and one sentence naming them all, which a view that prints the
// rings prints beside them.
type Bounds struct {
	Sentence string  `json:"sentence"`
	Items    []Bound `json:"items"`
}

// Bound is one thing that can narrow the rings and was not read: who gets
// in, and never what they reach once in.
type Bound struct {
	// Bound is which: the organisation's resource control policies, the
	// calling accounts' service control policies, each calling AWS
	// principal's own policies, the account's identity providers, those of
	// the account of each identity pool a grant trusts, the settings of
	// each audience the role accepts from the issuer Issuer
	// names, or, in an Azure answer, the Conditional Access
	// policies for workload identities, which can refuse an application's
	// token requests; in a Google Cloud answer, whether a pool is disabled
	// or deleted, which stops it exchanging tokens, and the deny policies
	// and Principal Access Boundary policies that can keep a pool's
	// principals from a service account. An AWS answer names each only
	// where it can narrow a grant the rings place. Values:
	// resource-control-policies, service-control-policies,
	// caller-permissions, identity-providers, pool-identity-providers,
	// audience-settings, conditional-access, pool-state, provider-state,
	// account-state, deny-policies, principal-access-boundary-policies.
	Bound    string `json:"bound"`
	Issuer   string `json:"issuer,omitempty"`
	Sentence string `json:"sentence"`
}

// Population is where one term of a grant lands, and the owners that pin
// it. Basis is what decided the place.
type Population struct {
	Term int `json:"term"`
	// Values: anyone, platform, outsider, yours, people, saml, service.
	Place string `json:"place"`
	// Values: exact, unknown.
	State string `json:"state"`
	// Values: issuer-not-surveyed, tokens-without-account,
	// account-not-verified, any-issuer, principal-not-modelled, unpinned,
	// unread-constraint, tenancy-not-recorded, open-tenant,
	// membership-not-verified, pinned, controlled-tenant, saml-provider,
	// account-saml-providers, service-principal, any-service,
	// service-intermediary, service-account-workload,
	// service-organisation-workload, callers-not-followed.
	Basis string `json:"basis"`
	// Ground is what binds the service a population lets in to the role's
	// own account, apart from the basis, so that a reader counting by basis
	// counts as before; one rule for every service. trust-condition: the
	// trust binds it to the account read by a condition of its own, the
	// statement's conditions on aws:SourceAccount or aws:SourceArn holding
	// every request to that account, or a Deny on the service or on "*"
	// refusing every request its conditions do not spare, sparing that
	// account alone; on whatever basis the service has otherwise, a Deny
	// moving none. pass-rule: otherwise, for a service a row records the
	// role as passed to, IAM's rule that a role can be passed only to a
	// service of its own account, whatever the statement writes: Lambda,
	// EC2 and ECS tasks, on basis service-account-workload, or on basis
	// service-principal where read with no account under a condition
	// naming one, which may not be the role's own. service-linked:
	// otherwise, for a service the table of linked workloads lists, the
	// role being the service-linked role AWS made for it, whose own pages
	// say it acts through that role for the account's own resources, and
	// which AWS Organizations gives no trusted access; on basis
	// service-account-workload. Absent where none holds, as for a service
	// read alone with no account whose row records no passing, and on
	// every population that is not one service's, the face of "*" among
	// them.
	Ground string  `json:"ground,omitempty"`
	Owners []Owner `json:"owners"`
	// Way is who the population is and how the policy lets it in, in words,
	// with the principal as the statement writes it.
	Way *Way `json:"way,omitempty"`
	// Finding is the rule the population meets, with its inputs, present
	// only when it meets one; a population whose state is not exact never
	// does.
	Finding *Finding `json:"finding,omitempty"`
}

// Owner is one owner a term is pinned to, typed as the classifier typed it:
// its scope, whether it is named by a name or an id, the value, and the
// declaration a user writes to declare it as theirs, empty when it
// cannot be declared. An owner is recyclable when whoever holds its
// value can change: a name, which whoever registers it next holds, and an
// id no vendor sentence calls immutable.
type Owner struct {
	// Label is the words that name the owner, as a sentence that starts
	// with it names it: its declaration, when it has one, and otherwise
	// what it is and its value, as "Repository 456789".
	Label       string `json:"label"`
	Declaration string `json:"declaration,omitempty"`
	// Values: owner, repository, enterprise, account, organisation, tenant,
	// provider.
	Scope string `json:"scope"`
	// Values: name, id.
	Kind  string `json:"kind"`
	Value string `json:"value"`
	Name  string `json:"name,omitempty"`
	// Declared is whether the reader declared the owner as theirs, and
	// nothing more. An owner placed as the reader's is declared,
	// recognised or both, so a reader asking whether an owner is theirs
	// reads declared or recognised: the account a scan read is placed as
	// theirs with declared false until they declare it too.
	Declared bool `json:"declared"`
	// Recognised is whether the owner is recognised as the reader's
	// without a declaration, as the account a scan read is: it is placed as
	// a declared owner is, and kept apart from one, so a reader can tell
	// what they said from what the scan did.
	Recognised bool `json:"recognised,omitempty"`
	Recyclable bool `json:"recyclable"`
	// NotYours is whether the reader said the owner is not theirs, which
	// leaves it theirs by nothing else, not by an Organization declared
	// that may hold it: an owner pinned so is a named outsider, a SAML
	// provider's sign-ins too, not known, since the No says whose the
	// provider is and not whom it signs in. A No about an owner the
	// scan recognises is refused (recognised-as-yours), so no such owner
	// carries it. Absent where they did not say so.
	NotYours bool `json:"notYours,omitempty"`
	// Listed is the vendor that publishes the owner as its own AWS
	// account, where the grant names it by an ARN in the partition the
	// vendor publishes it in; nil for every other owner. It names the owner
	// and moves no ring.
	Listed *Listed `json:"listed,omitempty"`
}

// remarksOf is what the answer remarks of the recyclable owners of a
// platform the rows' populations are pinned to, each once, in the order of
// the rows and then of their owners, which in a ring of the user's own are
// the declared ones. An AWS account, a SAML provider and a per-tenant
// issuer's tenant are not held on a platform, where "another owner" would
// misstate what holds them, and take no remark.
func remarksOf(rows []row) []string {
	var out []string
	seen := map[string]bool{}
	for _, r := range rows {
		for _, o := range r.owners() {
			if !o.Recyclable || !onAPlatform(o.Namespace) || seen[o.name] {
				continue
			}
			seen[o.name] = true
			out = append(out, recyclableWords(o.Owner))
		}
	}
	return out
}

// onAPlatform reports whether owners in n are held on a platform, by a name
// or an id the platform gives them: GitHub's, and those of a shared issuer
// the declaration grammar has no namespace for.
func onAPlatform(n ring.Namespace) bool {
	return n != ring.NamespaceAWS && n != ring.NamespaceSAML && n != ring.NamespaceIssuer
}

// Claim is one row of a term: the claim, what the engine holds for it, the
// same in words, and where the document writes it.
type Claim struct {
	Claim      string     `json:"claim"`
	Constraint Constraint `json:"constraint"`
	// Rendered is the constraint as eval renders it, the admits column.
	Rendered string `json:"rendered"`
	Words    string `json:"words"`
	// Mark is the colour the row earns: exact, unknown or beyond.
	Mark string `json:"mark,omitempty"`
	// Note numbers the caveat on this claim, when there is one.
	Note    int       `json:"note,omitempty"`
	Written []Written `json:"written"`
	// anyValue is set when the claim's set is what one of the token's
	// values must take, as readsAnyValue says, and not the value it is.
	anyValue bool
}

// Written is a place in the document: a line, and the operator the key
// sits under or the Principal member the leaf sits under. In an Azure
// answer, Member is the credential's member that states the claim, as
// issuer, subject, audiences or claimsMatchingExpression.value, each under
// properties. in a Resource Manager resource, and Operator is never
// written. In a Google Cloud answer, Member is the provider's member that
// may state the claim, under the spelling it is written in:
// attributeCondition for any claim, oidc.allowedAudiences and, where no
// audience is listed, name for aud, and aws.accountId for an AWS account;
// and Operator is never written.
type Written struct {
	Line     int    `json:"line"`
	Operator string `json:"operator,omitempty"`
	Member   string `json:"member,omitempty"`
}

// Note is one caveat or anomaly, numbered so that the sentence and the
// table can point at it. Every field the engine's types carry is here.
// Message is prose, the engine's sentence: a character the words name
// (withoutControls) is named in it where it stands, and a value it quotes
// keeps its escapes. Construct and Source are values, the document's text
// and the path to it, as written.
type Note struct {
	Number    int    `json:"number"`
	Kind      string `json:"kind"` // caveat or anomaly
	Anomaly   string `json:"anomaly,omitempty"`
	Claim     string `json:"claim,omitempty"`
	Construct string `json:"construct,omitempty"`
	Message   string `json:"message"`
	Source    string `json:"source"`
	// written is the message as the engine wrote it, before a character
	// was named, which tells a character from its typed name.
	written string
}

// Span is a run of a sentence: its text, the colour or the code face it
// takes, and the note it refers to.
type Span struct {
	Text string `json:"text"`
	Mark string `json:"mark,omitempty"` // exact, beyond, unknown, or code
	Note int    `json:"note,omitempty"`
}

// Admits reads a trust policy and renders the answer as JSON, with no owner
// declared. It is what the WebAssembly engine's admits returns.
func Admits(policy []byte) []byte { return admitsWith(nil, policy, nil, "", nil) }

// AppendAdmits appends to dst the answer Admits renders and returns the
// extended buffer. The WebAssembly engine writes each answer into the
// buffer the one before it used. TinyGo grows a slice to the next power of
// two, so an answer rendered into a new buffer on every call asks the
// collector for a block of that size and for each smaller one it grew
// through, and on the 50-statement policy the collector answered those by
// doubling linear memory once more.
func AppendAdmits(dst, policy []byte) []byte { return admitsWith(dst, policy, nil, "", nil) }

// AdmitsFor reads a trust policy and the owners the user declares as
// theirs, one declaration a line, and renders the answer as JSON. With no
// owners it is Admits, byte for byte.
func AdmitsFor(policy, owners []byte) []byte { return admitsWith(nil, policy, owners, "", nil) }

// admitsWith is the one path the entry points take, kept out of line so
// that the WebAssembly engine carries the reading of a policy once. A
// scan's findings take it too, with the account they read and the owners
// they recognise as the reader's; a policy pasted on its own has neither.
//
//go:noinline
func admitsWith(dst, policy, owners []byte, account string, recognised []ring.Declaration) []byte {
	e := &encoder{b: dst}
	e.answer(admitsRecognising(policy, owners, account, recognised))
	return e.b
}

func admits(policy, owners []byte) Answer { return admitsRecognising(policy, owners, "", nil) }

// admitsRecognising is the answer with the owners declared and those
// recognised as the reader's without a declaration, which the classifier
// places alike and the answer keeps apart, the policy read as a role of
// account ("" where nobody said whose).
func admitsRecognising(policy, owners []byte, account string, recognised []ring.Declaration) Answer {
	a, _ := answerPlaced(policy, owners, account, "", recognised, "")
	return a
}

// answerPlaced is admitsRecognising's answer and the placing it was built
// from, nil when the policy or the owners were not read and nothing was
// placed, the policy read as a role in partition, the one a scan's bundle
// names, or "" where nobody said (readPolicyIn). A scan's findings place
// the same grants again with each owner they ask about, so they take both
// and read the policy once.
//
// rcps is why the organisation's resource control policies do not apply,
// as the bundle records it (Bundle.rcpsDoNotApply), which the answer
// writes. Where it is that AWS made the role for a service, the one fact a
// bundle gives of a role that a trust policy does not carry, the
// classifier is told so too (reading.serviceLinked): the answer then says
// of itself why its service grants were placed as they were.
//
// The bytes may wrap the trust policy or be no trust policy at all
// (given.go): the policy they wrap is answered, with what was taken off,
// and bytes that are no trust policy are answered with what they are and
// no grant, whether a person pasted them or a bundle holds them.
func answerPlaced(given, owners []byte, account, partition string, recognised []ring.Declaration, rcps string) (Answer, *placing) {
	a, p := answerUnfixed(given, owners, account, partition, recognised, rcps, ring.PathNotRead, false, nil)
	a.prove(p)
	return a, p
}

// prove says the fixes of the answer's ways in, each proven on the policy
// it was placed from; an answer that was refused has none.
func (a *Answer) prove(p *placing) {
	if a.Error == "" {
		a.fixes(p.read, p)
	}
}

// answerUnfixed is answerPlaced's answer with no fix said of any way in:
// whom the policy lets in, and all the answer says of it. Proving a fix
// reads its policy again for each way in it closes, which a policy many
// may use pays many times, so what reads no fix asks for this one.
//
// For a role of a scan's bundle (Bundle.unfixed), path is whose path of
// IAM's the role is on (whosePath), inNone whether AWS answered the scan that the account is in no Organization
// (Bundle.inNoOrganisation), which the classifier is told
// (reading.inNoOrganisation), and c the roles of the bundle a grant to an
// AWS principal of the reader's is followed through (inbound.go);
// answerPlaced tells it nobody said, and follows no role.
func answerUnfixed(given, owners []byte, account, partition string, recognised []ring.Declaration, rcps string, path ring.RolePath, inNone bool, c *callers) (Answer, *placing) {
	a := Answer{V: Version, Grants: []Grant{}}
	g := givenAs(given)
	if g.refused != "" {
		a.Error, a.shapeNamed = g.refused, g.named
		return a, nil
	}
	r, err := readPolicyIn(g.policy, partition, nil)
	if err != nil {
		// A policy taken off the bytes given is refused where it was
		// written, and of an AWS shape: no other dialect is suggested.
		a.Error, a.beyondABound, a.shapeNamed = g.notRead(err), beyondABound(err), g.unread != ""
		return a, nil
	}
	declared := ring.ReadDeclarations(string(owners), recognised...)
	if declared.Overrun != nil {
		// A declaration past its bounds is refused whole, as a document past
		// its bounds is: the document was not the fault, so nothing is said
		// about its dialect.
		return Answer{V: Version, Error: overrunWords(*declared.Overrun), Grants: []Grant{}, beyondABound: true}, nil
	}
	a.Unwrapped = g.unwrapped
	a.Document, a.RCPsDoNotApply = r.document(), rcps
	if elsewhere(partition) {
		a.Partition = partition
	}
	if g.whole != nil {
		// Read in place, the policy is as long as the text given and
		// breaks its lines where that does; its digest is of that text,
		// and so is the digest of each edit, with the edit made.
		a.Document.SHA256 = digest(g.whole)
		r.given, r.at = g.whole, [2]int{g.start, g.end}
	}
	r.serviceLinked, r.path, r.inNoOrganisation, r.callers = rcps == rcpsServiceLinked, path, inNone, c
	p := &placing{read: r, declared: declared, account: account, recognised: recognised, placed: r.place(declared, account, recognised...)}
	refusals := deniesOf(r.grants)
	for i := range r.grants {
		grant, err := r.grant(i, &p.placed[i])
		if err != nil {
			return Answer{V: Version, Error: errorf.Sprintf("grant %d: %v", i+1, err), Grants: []Grant{}}, p
		}
		grant.Placement, grant.PlacementState, grant.Populations = p.placed[i].stated(r.grants[i], refusals)
		grant.captionThrough()
		r.ways(i, &p.placed[i], &grant, a.Document)
		a.Grants = append(a.Grants, grant)
	}
	a.rings(p.placed, r.grants, declared)
	return a, p
}

// elsewhere reports whether partition, "" where nobody said, is another of
// AWS's than aws (ring.Facts.Elsewhere).
func elsewhere(partition string) bool { return partition != "" && partition != partitionAWS }

// toldBound reports whether the classifier is told whether the trust
// binds a grant's service to the account read by a condition of its own
// (ring.Facts.Bound): an Allow's grant of a service, any service, in a
// policy read as a role of an account. A grant whose effect was not read
// may be a Deny, whose conditions bind nothing, and so is told nothing.
func toldBound(g trust.Grant, account string) bool {
	return g.Effect == trust.Allow && account != "" && strings.HasPrefix(string(g.Issuer), aws.ServiceIssuerPrefix)
}

// unreadDenies are the issuers of the Deny grants of a policy that are not
// read exactly, "" among them for a face of "*" or a principal the parser
// could not read, which may refuse any issuer's: each may refuse a request
// on a condition the engine does not evaluate, or apply to more than its
// set says.
func unreadDenies(grants []trust.Grant) map[trust.IssuerRef]bool {
	out := map[trust.IssuerRef]bool{}
	for _, d := range grants {
		if d.Effect == trust.Deny && !d.Exact() {
			out[d.Issuer] = true
		}
	}
	return out
}

// underCondition reports whether a statement of the policy that may let in or
// refuse what a grant admits writes a condition, as far as the grants
// show: the grant's own set is not exact, so a condition was left unread,
// or does not admit every token, so one was read; or a Deny of the same
// issuer, or of none, is not read exactly (unreadDenies). A Deny read
// exactly and admitting nobody, as one whose actions do not include the
// grant's, refuses nothing of it, and one read exactly refusing it whole
// leaves nothing to say of a condition.
func underCondition(g trust.Grant, unreadDenies map[trust.IssuerRef]bool) bool {
	return !g.Exact() || !g.Admits.IsTop() || unreadDenies[g.Issuer] || unreadDenies[""]
}

// heldService reports whether a grant's principal is a service a row lists
// that says so of the role's partition (ring.Facts.Held), which the statement's conditions on
// aws:SourceAccount and aws:SourceArn may hold to the account read, as its
// words then say; those conditions are read for its grants, and for those
// of a service acting for the account's own resources alone
// (sourcesRead), alone.
func heldService(issuer trust.IssuerRef, facts ring.Facts) bool {
	name, ok := strings.CutPrefix(string(issuer), aws.ServiceIssuerPrefix)
	if !ok {
		return false
	}
	_, held := facts.Held(name)
	return held
}

// sourcesRead reports whether a grant's principal is a service whose place
// turns on the statement's conditions on aws:SourceAccount and
// aws:SourceArn: one the table of held workloads lists (heldService), or
// one acting for the account's own resources alone, as the classifier
// reads that of the facts it is given (ring.Facts.ActsForTheAccountAlone,
// where facts carries ServiceLinked), so that conditions naming only other
// accounts, or refusing its own where they need aws:SourceAccount present,
// admit none of its requests. Those conditions are read for such a
// service's grants alone.
func sourcesRead(issuer trust.IssuerRef, facts ring.Facts) bool {
	return facts.ActsForTheAccountAlone(issuer) || heldService(issuer, facts)
}

// heldByStatement reports whether the grant's principal is a service the
// table of held workloads lists and its statement's conditions hold it to
// the account read (ring.Facts.HeldByStatement), which its how line and
// its fix then say. ECS tasks placed as acting for the account's own tasks
// by passing alone are placed so all the same, and their fix says what
// Lambda's does.
func (p *placed) heldByStatement() bool {
	return heldService(p.issuer, p.facts) && p.facts.HeldByStatement()
}

// place classifies every grant: the census's facts for its issuer, what
// the parser reads of the statement it came from, whether it modelled the
// grant's principal and who a grant with no issuer admits, the account
// read, which a service's conditions are read against (sourcesRead), the
// Organization the memberships recognised hold it in (ring.HeldIn), which
// a service acting for that Organization is placed with
// (ring.Facts.ActsForTheOrganisation), and the owners declared and
// recognised, which the one classifier places alike. A policy names few
// issuers, so each issuer's facts are read once a call rather than once a
// grant.
func (r *reading) place(declared ring.Declarations, account string, recognised ...ring.Declaration) []placed {
	mine := owning(declared, recognised)
	everyOwner := mine.given()
	r.account = account
	organisation, managedBy := ring.HeldIn(account, recognised), ring.ManagedBy(account, recognised)
	var lookedUp []placed
	out := make([]placed, len(r.grants))
	bounding, unread := map[trust.IssuerRef]bool{}, unreadDenies(r.grants)
	denied := r.denials()
	for i, g := range r.grants {
		issuer := g.Issuer
		at := slices.IndexFunc(lookedUp, func(p placed) bool { return p.issuer == issuer })
		if at < 0 {
			facts, names := registry.Facts(g.Issuer)
			lookedUp = append(lookedUp, placed{issuer: g.Issuer, facts: facts, platform: platformName(g.Issuer, names), mine: mine})
			at = len(lookedUp) - 1
		}
		p := lookedUp[at]
		s := r.doc.Statements[r.statements[i]]
		p.facts.Issuerless = s.IssuerlessPopulation()
		p.facts.PrincipalModelled = s.ModelsPrincipalOf(g)
		p.facts.Paths = &r.paths[r.statements[i]]
		p.facts.Sources, p.facts.Account, p.facts.Bound, p.facts.Besides = nil, "", false, ring.NothingBesides
		p.facts.ServiceLinked, p.facts.Path, p.facts.Partition, p.facts.Organisation, p.facts.ManagedBy, p.facts.InNoOrganisation = r.serviceLinked, r.path, r.partition, organisation, managedBy, r.inNoOrganisation
		if read, told := sourcesRead(g.Issuer, p.facts), toldBound(g, r.account); read || told {
			service := strings.TrimPrefix(string(g.Issuer), aws.ServiceIssuerPrefix)
			sources := aws.SourceAccounts(s.Raw, p.facts.SourceKeys(service))
			if read {
				p.facts.Sources, p.facts.Account, p.facts.Besides = &sources, r.account, besides(r.unread(i), organisation)
			}
			if told {
				refused, seen := bounding[g.Issuer]
				if !seen {
					refused = slices.ContainsFunc(r.doc.Statements, func(d aws.Statement) bool { return d.RefusesBeyond(g.Issuer, r.account) })
					bounding[g.Issuer] = refused
				}
				p.facts.Bound = refused || sources.HoldsTo(r.account)
			}
		}
		p.number, p.grant = i+1, &r.grants[i]
		p.spares = denied.sparing(p.number)
		placedAs := func(g trust.Grant) placed {
			p := p
			p.conditioned = underCondition(g, unread)
			denied.facts(&p.facts, g)
			placement, followed := r.callers.follow(g, ring.Classify(g, p.facts, everyOwner), r.account, r.read.OfAUser(i))
			p.placement, p.refusers = refusing(r.grants, g, placement)
			p.followed = followed
			return p
		}
		p = placedAs(g)
		// a caller the names there are now keep out is read by every other, and
		// so is a user a Deny holds to an owner, whom it may spare by another
		nobody, user, pops := p.placement.Outcome == ring.Nobody, r.read.OfAUser(i), p.placement.Populations
		if g, ok := r.read.ByAnyName(i, nobody || user && slices.ContainsFunc(pops, func(pop ring.Population) bool { return pop.DeniesNarrow })); ok {
			if named := placedAs(g); named.placement.Outcome == ring.Placed && (nobody || !user || len(named.placement.Populations[0].Owners) != len(pops[0].Owners)) {
				p, r.grants[i] = named, g
			}
		}
		p.principal = principalOf(r.lay.statements[r.statements[i]].principalLeaves(r.written[i]))
		out[i] = p
	}
	return out
}

// placed is one grant's placement, with what its sentences name: its
// number, its issuer, the platform that issuer is on, and whose owners it
// was placed with.
type placed struct {
	number    int
	issuer    trust.IssuerRef
	facts     ring.Facts
	platform  string
	placement ring.Placement
	mine      ownership
	principal string // as the statement writes it, which names a listed account's partition
	// conditioned is whether a statement of the policy that may let in or
	// refuse the grant's issuer writes a condition, as far as the grants
	// show (underCondition), which the words of a service resting on passing
	// alone deny.
	conditioned bool
	// grant is the grant placed, which the classifier places again beside
	// other owners to say what declaring them would settle; nil for a
	// placement no grant of a document was classified for.
	grant *trust.Grant
	// refusers are the Denies of the policy that refuse a
	// population of the grant whole, which the rings leave out (refusing),
	// none where they refuse none.
	refusers refusers
	// spares is whether the grant is a Deny read as sparing AWS principals
	// by their account, ARN or Organization alone, whose alternatives the
	// grants of AWS principals beside it are pinned by (ring.Facts.Spared),
	// as its caption says.
	spares bool
	// followed is why each population of the grant placed as the reader's
	// was moved to anyone, not known, as not followed (callers.follow).
	followed []notFollowed
}

// ownership is the owners a grant is placed with as the reader's: those
// they declared, and those recognised as theirs without a declaration,
// which only a scan's findings recognise. The classifier is given both and
// places them alike; the answer says which each owner was. Beside them are
// the reader's Nos, the owners they said are not theirs, which the
// classifier is given too and no reader of what is theirs reads.
type ownership struct {
	declared, recognised, notYours []ring.Declaration
}

// owning is the ownership of the owners declared and recognised, and the
// reader's Nos, as read.
func owning(declared ring.Declarations, recognised []ring.Declaration) ownership {
	return ownership{declared: declared.Owners, recognised: recognised, notYours: declared.NotYours}
}

// all is every owner placed as the reader's.
func (m ownership) all() []ring.Declaration {
	if len(m.recognised) == 0 {
		return m.declared
	}
	return slices.Concat(m.declared, m.recognised)
}

// given is everything the classifier is given: every owner placed as the
// reader's, and their Nos.
func (m ownership) given() []ring.Declaration {
	if len(m.notYours) == 0 {
		return m.all()
	}
	return slices.Concat(m.all(), m.notYours)
}

// marks says of an owner the classifier placed as the reader's whether
// they declared it and whether it is recognised as theirs, by the
// classifier's own rule for naming an owner: one or both. An owner it did
// not place as theirs is neither. An account recognised is not declared by
// an Organization declared that holds it: the reader declared the
// Organization, not the account, which is theirs because the scan read it.
func (m ownership) marks(o ring.Owner, f ring.Facts) (declared, recognised bool) {
	if !o.Declared {
		return false, false
	}
	names := func(d ring.Declaration) bool { return d.Names(o, f) }
	recognised = slices.ContainsFunc(m.recognised, names)
	declared = slices.ContainsFunc(m.declared, func(d ring.Declaration) bool {
		return names(d) && !(recognised && holdsIn(d, o))
	})
	return declared, recognised
}

// holdsIn reports whether d declares an AWS organisation, which names an
// account o only as the organisation a membership holds it in.
func holdsIn(d ring.Declaration, o ring.Owner) bool {
	return d.Namespace == ring.NamespaceAWS && d.Scope == ring.ScopeOrganisation && o.Scope == ring.ScopeAccount
}

// landed is where a grant placed as p lands in the answer's vocabulary,
// each owner marked as declared, recognised, both or neither, and as listed
// by the vendor that publishes it. It names no rule a population meets: the
// rules are of a trust policy's ways in (stated), and none is of a door's.
func (p *placed) landed() ([]string, string, []Population) {
	places, state, populations := placementOf(p.placement)
	for i, pop := range p.placement.Populations {
		for j, o := range pop.Owners {
			populations[i].Owners[j].Declared, populations[i].Owners[j].Recognised = p.mine.marks(o, p.facts)
			populations[i].Owners[j].Listed = p.listed(o)
		}
	}
	return places, state, populations
}

// stated is where grant g, placed as p, lands in the answer's vocabulary,
// each owner marked as declared, recognised, both or neither, and each
// population with the rule it meets, read with its owners so marked and
// beside refusals, the Deny grants of its policy.
func (p *placed) stated(g trust.Grant, refusals []trust.Grant) ([]string, string, []Population) {
	places, state, populations := p.landed()
	for i, pop := range p.placement.Populations {
		populations[i].Finding = findingOf(&wayIn{grant: g, pop: pop, owners: populations[i].Owners, refusals: refusals, spared: p.facts.Spared})
	}
	return places, state, populations
}

// placementOf is a placement in the answer's vocabulary.
func placementOf(p ring.Placement) ([]string, string, []Population) {
	if p.Outcome != ring.Placed {
		return []string{p.Outcome.String()}, "", nil
	}
	places := make([]string, len(p.Places))
	for i, place := range p.Places {
		places[i] = place.String()
	}
	populations := make([]Population, len(p.Populations))
	for i, pop := range p.Populations {
		owners := make([]Owner, len(pop.Owners))
		for j, o := range pop.Owners {
			owners[j] = Owner{Label: withoutControls(ownerLabel(o)), Declaration: o.Declaration(), Scope: o.Scope.String(), Kind: o.Kind.String(), Value: o.Value, Name: o.Name, Declared: o.Declared, Recyclable: o.Recyclable, NotYours: o.NotYours}
		}
		populations[i] = Population{Term: pop.Term, Place: pop.Place.String(), State: pop.State.String(), Basis: pop.Basis.String(), Owners: owners}
		if pop.Ground != ring.GroundNotRead {
			populations[i].Ground = pop.Ground.String()
		}
	}
	return places, p.State.String(), populations
}

// reading is one policy read in full: the document, where its parts are
// written, and its grants with the statement each came from.
type reading struct {
	raw        []byte
	doc        aws.Document
	lay        layout
	grants     []trust.Grant
	written    []aws.Written // the principal each grant was read from
	statements []int         // the statement index of each grant
	// read is the document's one reading, which keeps the conditions each
	// grant did not read: reading them again would spend the document's
	// budget again.
	read aws.Reading
	// given is the text the policy was read in place inside, and at where
	// the policy stands in it (given.go); nil where the policy read is the
	// text given. An edit's digest is of the text given with the edit made.
	given []byte
	at    [2]int
	// paths is, for each statement, what its conditions on
	// aws:PrincipalOrgPaths say, read from its bytes once for every grant
	// of it: a statement naming many principals is as many grants, and
	// read again for each it would cost their number times its length.
	paths []aws.PathReading
	// account is the account read, as place was given it: the AWS account
	// whose role the policy is, where a scan's bundle says so, and ""
	// before place or where nobody said.
	account string
	// partition is the partition the policy was read in (readPolicyIn),
	// which a policy written from it is read in too.
	partition string
	// serviceLinked is whether the policy is the trust of a role AWS made
	// for the one service it admits, as a scan's bundle shows (managedBy),
	// which the classifier is told of every grant (ring.Facts.ServiceLinked);
	// false for a policy read alone, and for one written from it, which is
	// not the trust AWS wrote.
	serviceLinked bool
	// path is whose path of IAM's the role is on, which the classifier is
	// told of every grant (ring.Facts.Path); not read for a policy read
	// alone.
	path ring.RolePath
	// inNoOrganisation is whether AWS answered the scan that read the
	// policy's account that the account is in no AWS Organization, which
	// the classifier is told of every grant
	// (ring.Facts.InNoOrganisation); false for a policy read alone, and
	// for one written from it.
	inNoOrganisation bool
	// callers is the roles of the scan's bundle a grant placed as the
	// reader's is followed through (callers.follow), and nil for a policy
	// read alone; a policy written from it is placed with the same.
	callers *callers
}

func readPolicy(policy []byte) (*reading, error) { return readPolicyIn(policy, "", nil) }

// readPolicyIn is readPolicy, for the trust policy of a role in partition,
// the one a scan's bundle names, or "" where nobody said, which reads it
// in aws (aws.Document.In); and for a policy written from the one prior
// read, where prior is not nil: its value lists written as prior's are
// read once, in prior (aws.Document.ReadAfter).
func readPolicyIn(policy []byte, partition string, prior *aws.Reading) (*reading, error) {
	if len(policy) > MaxDocumentBytes {
		return nil, bounded{errorf.Errorf("the document is longer than %d bytes, the most the engine reads, and AWS accepts a role trust policy of at most 8192 characters", MaxDocumentBytes)}
	}
	if err := nesting(policy, MaxDocumentNesting, "document"); err != nil {
		return nil, bounded{err}
	}
	d, err := aws.ParseTrustPolicy(policy)
	if err != nil {
		return nil, err
	}
	d = d.In(partition)
	lay, err := layoutOf(policy, d)
	if err != nil {
		return nil, err
	}
	var read aws.Reading
	if prior != nil {
		read = d.ReadAfter(*prior, target, vocabulary)
	} else {
		read = d.Read(target, vocabulary)
	}
	r := &reading{raw: policy, doc: d, lay: lay, grants: read.Grants, written: read.Written, read: read, partition: partition}
	for i, g := range r.grants {
		s, ok := statementOf(g, d)
		if !ok {
			return nil, errorf.Errorf("grant %d: its source is not one of the document's statements", i+1)
		}
		r.statements = append(r.statements, s)
	}
	for _, s := range d.Statements {
		r.paths = append(r.paths, aws.OrganisationPaths(s.Raw))
	}
	return r, nil
}

// bounded marks a refusal about how much there is rather than about what
// the bytes are: a document longer or deeper than the engine reads is
// turned away before any reader sees one of them. The two classes read
// alike in the answer — both are a sentence in Error — and the terminal
// rendering has to tell them apart, because the sentence it adds to a
// refusal says which dialects have a reader at all, and that is a question
// a bound refusal never reached.
type bounded struct{ error }

// beyondABound reports whether a refusal is one of the engine's bounds: a
// bounded error, or an error that wraps one. It walks the wrapping as
// errors.As would, since no error a refusal wraps has an As method of its
// own; errors.As, which nothing else in the WebAssembly module calls, made
// the module 335 bytes larger, 101 once compressed with brotli.
func beyondABound(err error) bool {
	switch e := err.(type) {
	case bounded:
		return true
	case interface{ Unwrap() error }:
		return beyondABound(e.Unwrap())
	case interface{ Unwrap() []error }:
		for _, inner := range e.Unwrap() {
			if beyondABound(inner) {
				return true
			}
		}
	}
	return false
}

// statementOf finds the statement a grant came from. The engine sorts its
// grants by what they mean and keeps no index, but a grant's Source is the
// statement's own slice of the parser's copy of the input, so the two are
// matched by identity: same bytes at the same address, which tells two
// statements written identically apart where their bytes could not.
func statementOf(g trust.Grant, d aws.Document) (int, bool) {
	for i, s := range d.Statements {
		if len(g.Source) > 0 && len(g.Source) == len(s.Raw) && &g.Source[0] == &s.Raw[0] {
			return i, true
		}
	}
	return 0, false
}

func (r *reading) document() *Document {
	doc := &Document{
		Bytes:                    len(r.raw),
		Lines:                    lines(r.raw),
		SHA256:                   digest(r.raw),
		Version:                  r.doc.Version,
		Statements:               []Statement{},
		Anomalies:                []Note{},
		membersOutsideTheGrammar: r.lay.membersOutsideTheGrammar,
	}
	for i, s := range r.doc.Statements {
		at := r.lay.statements[i]
		doc.Statements = append(doc.Statements, Statement{
			Index:     i,
			Sid:       s.Sid,
			Offset:    at.start,
			Length:    at.end - at.start,
			FirstLine: r.lay.line(at.start),
			LastLine:  r.lay.line(at.end - 1),
			SHA256:    digest(s.Raw),
		})
	}
	for _, a := range r.doc.Anomalies {
		doc.Anomalies = append(doc.Anomalies, anomalyNote(len(doc.Anomalies)+1, a))
	}
	return doc
}

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// grant is the answer's grant i, which its placement tells whether a token
// the issuer mints satisfies it, and which Denies refuse it whole.
func (r *reading) grant(i int, p *placed) (Grant, error) {
	placement := p.placement
	g := r.grants[i]
	s := r.statements[i]
	at := r.lay.statements[s]
	out := Grant{
		Number:    i + 1,
		Statement: s,
		Sid:       r.doc.Statements[s].Sid,
		Notes:     notesOf(g, s, at),
		OrgPaths:  orgPathsOf(g.Issuer, r.paths[s]),
	}
	out.placedExact = placement.Outcome == ring.Placed && placement.State == ring.StateExact && !pinnedByDenies(placement)
	_, out.request, _ = r.read.Unread(s, r.written[i], g.Issuer)
	out.Unread = r.unread(i)
	if at.principalLine != 0 {
		w := at.issuerWritten(g.Issuer)
		out.IssuerWritten = &w
	}
	if err := out.settle(g, p, func(claim string) []Written { return at.keysFor(claim, g.Issuer) }); err != nil {
		return Grant{}, err
	}
	if sourcesRead(g.Issuer, p.facts) {
		service := strings.TrimPrefix(string(g.Issuer), aws.ServiceIssuerPrefix)
		out.sources, out.account = aws.SourceConditions(r.doc.Statements[s].Raw, p.facts.SourceKeys(service)), r.account
	}
	out.alone = p.facts.ActsForTheAccountAlone(g.Issuer)
	sourceNotes(out.Notes, out.sources, sourceEnding(g.Issuer, p.facts, out.sources, r.account, placement))
	out.Spans = stripped(sentenceOf(g, &out))
	out.Sentence = plain(out.Spans)
	return out, nil
}

// unread is the conditions of its statement grant i does not read, as
// unreadOf writes them; nil where the engine cannot tell which of the
// statement's principals the grant was read from.
func (r *reading) unread(i int) []string {
	if unread, _, found := r.read.Unread(r.statements[i], r.written[i], r.grants[i].Issuer); found {
		return unreadOf(unread)
	}
	return nil
}

// orgPathsOf is what a grant of issuer keeps of the conditions on
// aws:PrincipalOrgPaths of its statement, read as the ring read them: the
// reading, for a grant of AWS principals, the one issuer the ring reads it
// for (ring.Facts.Paths), where the statement writes a condition on the
// key, every one of which the reading says something of; nil for every
// other grant, and where the reading says nothing, which places a grant as
// no reading does.
func orgPathsOf(issuer trust.IssuerRef, r aws.PathReading) *OrgPaths {
	if issuer != aws.AWSPrincipalIssuer || len(r.Pins) == 0 && r.Starts == nil && r.Names == nil && !r.Unsettled {
		return nil
	}
	out := &OrgPaths{Pins: [][]string{}, Starts: append([]string{}, r.Starts...), Names: append([]string{}, r.Names...), Unsettled: r.Unsettled}
	for _, pin := range r.Pins {
		ids := make([]string, 0, len(pin))
		for _, t := range pin {
			ids = append(ids, t.ID)
		}
		out.Pins = append(out.Pins, ids)
	}
	return out
}

// settle says what a grant's own facts settle of it: its issuer and
// effect, its set and what is true of the set, the rows of its terms, its
// caption, and the witness with the words over it. It says them from g,
// from where p places it, which tells whether a token the issuer mints
// satisfies g, whether a service assumes the role through it and which
// Denies refuse it whole, whether its service acts for the Organization
// the account read is in, and what the conditions on aws:PrincipalOrgPaths
// of its statement say, as p was placed by them; from the notes out
// carries, and from written, where the document writes each claim; from
// nothing else, so a re-mark, which has no policy to read, says them again
// from what an answer keeps (settledAgain).
func (out *Grant) settle(g trust.Grant, p *placed, written func(claim string) []Written) error {
	placement := p.placement
	out.deniedBy, out.paths = refusers{}, p.facts.Paths
	if placement.Denied {
		out.deniedBy = p.refusers
	}
	out.Issuer, out.Effect = string(g.Issuer), string(g.Effect)
	out.Exact, out.Empty, out.Top, out.Admits = g.Exact(), g.Admits.IsEmpty(), g.Admits.IsTop(), g.Admits.String()
	out.Beyond = g.Effect == trust.Allow && out.Exact && !out.Empty && g.WithoutAudience().IsTop()
	out.mintsNone, out.byService = placement.MintsNone, assumedByService(g, placement)
	out.organisation = p.facts.ActsForTheOrganisation(g.Issuer)
	out.spares, out.held, out.platform = p.spares, heldWords(p), p.platform
	// A service that assumes the role holds no token, so the table names no
	// subject for it and no token is offered as one the grant admits: a
	// payload of {} under "whoever holds a token like this is admitted" says
	// that anyone with an empty token gets in.
	out.Terms = [][]Claim{}
	out.through = g.Issuer == aws.AWSPrincipalIssuer && !out.Empty
	for _, term := range g.Admits.Terms() {
		out.through = out.through && p.facts.OrganisationRole(term) != nil
		rows, err := rowsOf(term, written, out.Notes, g.Issuer)
		if err != nil {
			return err
		}
		if out.Beyond && !out.byService && !slices.ContainsFunc(rows, func(c Claim) bool { return c.Claim == "sub" }) {
			rows = append(rows, unconstrainedSubject())
		}
		out.Terms = append(out.Terms, rows)
	}
	out.Caption = captionOf(g, out)
	out.Witness, out.WitnessHeading, out.WitnessCaption = "", "", ""
	if out.mintsNone || out.byService || aws.IsSAMLIssuer(g.Issuer) || out.held != "" || placement.Denied && len(p.facts.Spared) > 0 {
		// No token the issuer mints is one the grant admits, so none is
		// offered as one: the text AWS would compare is no token's. A
		// service mints none, and a SAML provider signs assertions. And one
		// the grant's set holds may be one a Deny of the policy refuses.
		return nil
	}
	witness, unset := witnessOf(g, out.Terms)
	if out.Witness = witness; out.Witness != "" {
		out.WitnessHeading = witnessHeading(g.Effect)
		out.WitnessCaption = witnessCaption(g, out, unset)
	}
	return nil
}

// noteEnding is the engine's reading a note on aws:SourceAccount or
// aws:SourceArn ends with, where the grant's placement turns on it
// (sourceEnding), so that no note contradicts the placement. A reading of
// the note's key, as holding the service, takes the place of the parser's
// own consequence, from its first ", so ", and only on a key whose every
// condition pins (pinsKey): a note may name the key alone, so on a key
// beside a condition that pins nothing it may be that condition's, which
// holds nothing. A reading of the whole statement (ofStatement), as
// admitting no request, follows the parser's words whole, on every note
// on either key, whatever any one condition on it says. The zero value
// ends no note.
type noteEnding struct {
	text        string
	ofStatement bool
}

// sourceNotes ends each note sourceNoteEnds says ends so with ending.
// Every other note keeps the parser's words alone.
func sourceNotes(notes []Note, conditions []aws.SourceCondition, ending noteEnding) {
	for i := range notes {
		if !sourceNoteEnds(conditions, notes[i].Claim, ending) {
			continue
		}
		said := notes[i].Message
		if at := strings.Index(said, ", so "); at >= 0 && !ending.ofStatement {
			said = said[:at]
		}
		said += ending.text
		notes[i].Message, notes[i].written = said, said
	}
}

// sourceNoteEnds reports whether a note claiming key ends with ending: on
// either key where it is a reading of the statement, on a key whose every
// condition pins where it is one of the key, and on none where it is the
// zero value.
func sourceNoteEnds(conditions []aws.SourceCondition, key string, ending noteEnding) bool {
	switch {
	case ending.text == "":
		return false
	case ending.ofStatement:
		return key == "aws:sourceaccount" || key == "aws:sourcearn"
	}
	return pinsKey(conditions, key)
}

// pinsKey reports whether the conditions name key, lower-cased, at least
// once, and each condition on it pins accounts.
func pinsKey(conditions []aws.SourceCondition, key string) bool {
	found := false
	for _, c := range conditions {
		if c.Key != key {
			continue
		}
		if c.Pin == nil {
			return false
		}
		found = true
	}
	return found
}

// sourceEnding is how a note on aws:SourceAccount or aws:SourceArn of a
// grant of issuer ends where its placement turns on what the statement's
// conditions on those keys say together (aws.SourceReadingOf): heldNote
// where they hold a held service to the account read and it acts for the
// account's own resources, admitsNoneNote where they admit no request and
// it admits nobody for that (sourcesAdmitNone), shutOutEnding where they
// admit none a service acting for the account's own resources alone
// (ring.Facts.ActsForTheAccountAlone) makes and it admits nobody for that (shutOut); the zero value
// where its placement does not turn on them.
func sourceEnding(issuer trust.IssuerRef, facts ring.Facts, conditions []aws.SourceCondition, account string, placement ring.Placement) noteEnding {
	switch {
	case sourcesAdmitNone(conditions, placement.MintsNone):
		return admitsNoneNote(aws.SourceReadingOf(conditions))
	case shutOut(facts.ActsForTheAccountAlone(issuer), conditions, account, placement.MintsNone):
		return shutOutEnding(strings.TrimPrefix(string(issuer), aws.ServiceIssuerPrefix), aws.SourceReadingOf(conditions), account)
	case heldService(issuer, facts) && aws.SourceReadingOf(conditions).HoldsTo(account) && slices.ContainsFunc(placement.Populations, func(p ring.Population) bool { return p.Basis == ring.ServiceAccountWorkload }):
		return heldNote(strings.TrimPrefix(string(issuer), aws.ServiceIssuerPrefix))
	}
	return noteEnding{}
}

// sourcesAdmitNone reports whether a grant placed with nobody though its
// set admits someone (mintsNone) is so because its statement's conditions
// on aws:SourceAccount and aws:SourceArn admit no request
// (aws.SourceReading.AdmitsNone): the classifier leaves out every
// alternative of such a grant.
func sourcesAdmitNone(conditions []aws.SourceCondition, mintsNone bool) bool {
	return mintsNone && aws.SourceReadingOf(conditions).AdmitsNone()
}

// shutOut reports whether a grant placed with nobody though its set admits
// someone (mintsNone) is so because its service acts for the account's own
// resources alone (alone, ring.Facts.ActsForTheAccountAlone) and its
// statement's conditions on aws:SourceAccount and aws:SourceArn, which
// admit some request, admit none from a resource of the account read
// (aws.SourceReading.ShutsOut): the classifier leaves out every
// alternative of such a grant. Conditions that admit no request at all
// are said so first (sourcesAdmitNone).
func shutOut(alone bool, conditions []aws.SourceCondition, account string, mintsNone bool) bool {
	reading := aws.SourceReadingOf(conditions)
	return mintsNone && alone && !reading.AdmitsNone() && reading.ShutsOut(account)
}

// actingAlone is why a service acting for the account's own resources
// alone (ring.Facts.ActsForTheAccountAlone) makes no request but from one
// of them: IAM lets only this account pass the role to one a row records
// the role as passed to (aws.Passed), and AWS made a linked service's own
// role for it to act for this account alone. A sentence says it around
// the account, before and after it; a note says it whole.
func actingAlone(service string) (before, after, note string) {
	if aws.Passed(service) {
		return ", and only this account, ", ", can pass the role to the service", "only this account can pass the role to the service"
	}
	return ", and AWS made this role for the service to act for this account, ", ", alone", "AWS made this role for the service to act for this account alone"
}

// heldNote is how a note ends on a key holding service to the account's
// own resources: the set shown does not evaluate the condition, and the
// engine reads it apart.
func heldNote(service string) noteEnding {
	return noteEnding{text: ", so the set shown does not evaluate it; the engine reads it apart, as holding " + service + " to this account's own resources"}
}

// admitsNoneNote is how a note on either key of conditions that admit no
// request ends, saying why: absentAndPresentNote where they need a key
// both absent and present, noAccountInCommonNote where they share no
// account. Either is true of every such note, whether its condition pins
// or needs anything or not, since it says what the conditions do
// together.
func admitsNoneNote(r aws.SourceReading) noteEnding {
	if len(r.AbsentAndPresent) > 0 {
		return absentAndPresentNote
	}
	return noAccountInCommonNote
}

// shutOutEnding is how a note on either key of conditions that shut
// service, acting for the account's own resources alone, out of the
// account read (shutOut) ends, saying why: refusedNote where they need
// aws:SourceAccount present and refuse that account in it
// (aws.SourceReading.Refused), shutOutNote where their pins name only
// other accounts. Either is true of every such note, as admitsNoneNote's
// are.
func shutOutEnding(service string, r aws.SourceReading, account string) noteEnding {
	if slices.Contains(r.Refused, account) {
		return refusedNote(service)
	}
	return shutOutNote(service)
}

// shutOutNote and refusedNote are the two endings shutOutEnding gives,
// each saying why service acts for the account alone (actingAlone).
func shutOutNote(service string) noteEnding {
	_, _, why := actingAlone(service)
	return noteEnding{text: "; even so, the statement's conditions on aws:SourceAccount and aws:SourceArn name only accounts other than this one, and " + why + ", so no request satisfies the statement", ofStatement: true}
}

func refusedNote(service string) noteEnding {
	_, _, why := actingAlone(service)
	before, after := refusesThis(service)
	return noteEnding{text: "; even so, the statement's conditions " + before + "aws:SourceAccount" + after + ", and " + why + ", so no request satisfies the statement", ofStatement: true}
}

// refusesThis is what conditions that refuse the account read in
// aws:SourceAccount do, around that key: one refusing it is enough for a
// service whose requests name the role's account in it
// (aws.Workload.NamesAccount); for any other they need it present too.
func refusesThis(service string) (before, after string) {
	if w, _ := aws.HandedWorkloadOf(service); w.NamesAccount {
		return "refuse a request naming this account in ", ""
	}
	return "need ", " present in the request and naming an account other than this one"
}

// noAccountInCommonNote and absentAndPresentNote are the two endings
// admitsNoneNote gives.
var (
	noAccountInCommonNote = noteEnding{text: "; even so, the statement's conditions on aws:SourceAccount and aws:SourceArn name no account in common, so no request satisfies the statement", ofStatement: true}
	absentAndPresentNote  = noteEnding{text: "; even so, one of the statement's conditions on aws:SourceAccount and aws:SourceArn needs its key absent from the request and another needs it present, so no request satisfies the statement", ofStatement: true}
)

// assumedByService reports whether an AWS service assumes the role through
// the grant: one service the policy names, or the face of "*" on
// sts:AssumeRole, which names no issuer and is placed on the line of cloud
// services and nowhere else, or, in a Deny, the face of "*" read exactly,
// which the parser reads so only where it refuses every AWS service and
// nobody else (aws.AWSServices); a Deny's face not read exactly is not
// applied, and refuses nobody. That face is every AWS service; the AWS
// principals who call the action are the other face of "*", a grant of its
// own. A face of "*" placed with anyone, or with a SAML provider's sign-ins
// as well, is not one. It is said from the grant and its placement alone,
// so that a re-mark says it again from what an answer keeps.
func assumedByService(g trust.Grant, placement ring.Placement) bool {
	if strings.HasPrefix(string(g.Issuer), aws.ServiceIssuerPrefix) {
		return true
	}
	if g.Issuer != "" {
		return false
	}
	return placement.Outcome == ring.Placed && slices.Equal(placement.Places, []ring.Place{ring.Service}) ||
		g.Effect == trust.Deny && g.Exact()
}

// rowsOf renders a term in claim order, each claim at the places written
// gives for it. A claim no condition key writes came from the Principal
// element, the only other place a constraint is read from.
func rowsOf(term eval.Term, written func(claim string) []Written, notes []Note, issuer trust.IssuerRef) ([]Claim, error) {
	rows := []Claim{}
	for _, k := range eval.Sorted(maps.Keys(term)) {
		c, err := constraintOf(term[k])
		if err != nil {
			return nil, err
		}
		row := Claim{
			Claim:      string(k),
			Constraint: c,
			Rendered:   term[k].String(),
			Words:      c.words(string(k)),
			Mark:       markOf(c),
			Written:    written(string(k)),
		}
		if c.Kind == kindUnknown {
			row.Note = noteOn(notes, string(k))
		}
		if row.anyValue = c.Kind != kindUnknown && c.Kind != kindAny && readsAnyValue(issuer, k); row.anyValue {
			row.Words = anyValueWords + row.Words
		}
		if len(row.Written) == 0 {
			row.Words += " · from Principal"
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// unconstrainedSubject is the row the answer holds when no claim but the
// audience is named: the subject, the one claim every token carries, is
// admitted whatever it says.
func unconstrainedSubject() Claim {
	return Claim{
		Claim:      "sub",
		Constraint: Constraint{Kind: kindAny},
		Rendered:   "any",
		Words:      "any subject · no condition names it",
		Mark:       "beyond",
		Written:    []Written{},
	}
}

func markOf(c Constraint) string {
	switch c.Kind {
	case kindUnknown:
		return "unknown"
	case kindAny:
		return ""
	}
	return "exact"
}

// notesOf numbers the notes a trust policy's grant carries (ownNotes), then
// the anomaly untestedControls reads in the statement g came from:
// statement, laid out at at.
func notesOf(g trust.Grant, statement int, at statementLayout) []Note {
	notes := ownNotes(g)
	if a, ok := untestedControls(g, statement, at); ok {
		notes = append(notes, anomalyNote(len(notes)+1, a))
	}
	return notes
}

// ownNotes numbers the caveats g carries, in the engine's canonical order,
// then its anomalies in the engine's order.
func ownNotes(g trust.Grant) []Note {
	notes := []Note{}
	for _, c := range g.Admits.Caveats() {
		notes = append(notes, Note{Number: len(notes) + 1, Kind: "caveat", Claim: string(c.Claim), Message: withoutControls(c.Reason), Source: c.Source, written: c.Reason})
	}
	for _, a := range g.Anomalies {
		notes = append(notes, anomalyNote(len(notes)+1, a))
	}
	return notes
}

// noIdentityProviderControl is the anomaly of an Allow whose statement
// tests none of the condition keys AWS requires a trust policy that trusts
// the grant's issuer to test, which AWS calls its identity-provider
// controls.
const noIdentityProviderControl = "no-identity-provider-control"

// untestedControls is the anomaly of an Allow whose statement tests none of
// the keys the census records AWS's identity-provider controls requiring
// for the grant's issuer: IAM refuses to create or update such a trust
// policy, and does not check one that existed before, so the statement is
// one IAM would not save today. A condition key that may be one of the
// keys, by the parser's rules for which key a key names, tests it: a
// letter outside ASCII or a policy variable in a key leaves the statement
// unnoted, since nothing then says it tests none. A Deny admits nobody, so
// what it tests is not noted.
func untestedControls(g trust.Grant, statement int, at statementLayout) (trust.Anomaly, bool) {
	keys, known := registry.AWSRequiredConditionKeys(g.Issuer)
	if !known {
		return trust.Anomaly{}, false
	}
	return controlsAnomaly(g, statement, at, keys)
}

// controlsAnomaly is untestedControls given keys, the keys the census lists
// for the grant's issuer.
func controlsAnomaly(g trust.Grant, statement int, at statementLayout, keys []string) (trust.Anomaly, bool) {
	if g.Effect != trust.Allow {
		return trust.Anomaly{}, false
	}
	for _, k := range at.keys {
		for _, required := range keys {
			if aws.MayName(trust.ClaimKey(k.key), g.Issuer, trust.ClaimKey(required)) {
				return trust.Anomaly{}, false
			}
		}
	}
	return trust.Anomaly{
		Kind:      noIdentityProviderControl,
		Construct: "Condition",
		Message:   controlsWords(g.Issuer, keys),
		Source:    "statement[" + strconv.Itoa(statement) + "].Condition",
	}, true
}

// pagesIssuer is the issuer AWS's two pages controlsWords names were read
// stating the check for: GitHub Actions'. The census records the keys of
// each issuer's check and not the page that states it, so the pages are
// named for this issuer alone, and a census that records the check for
// another issuer gets a note that names no page.
const pagesIssuer trust.IssuerRef = "https://token.actions.githubusercontent.com"

// controlsWords is the note on a statement trusting issuer that tests none
// of keys, the keys the census records AWS's identity-provider controls
// requiring for the issuer. For pagesIssuer it says what AWS's two pages
// on the check state, in the engine's words: its page on creating a role
// for an OIDC provider
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-idp_oidc.html)
// says IAM checks such a trust policy's condition when the policy is
// created or updated and refuses one that fails, and its page on
// identity-provider controls
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_oidc_secure-by-default.html)
// names the keys the check requires one of and says IAM does not evaluate
// trust policies that existed before. A policy that tests none of keys is
// refused on both pages, which the census records as the reason it lists
// every key a page names. For any other issuer it says what the census
// records of the check, and names no page.
func controlsWords(issuer trust.IssuerRef, keys []string) string {
	untested, none := "tests none of "+strings.Join(keys[:len(keys)-1], ", ")+" or "+keys[len(keys)-1], "tests none of them"
	switch len(keys) {
	case 1:
		untested, none = "does not test "+keys[0], "does not test it"
	case 2:
		untested, none = "tests neither "+keys[0]+" nor "+keys[1], "tests neither"
	}
	if issuer != pagesIssuer {
		return "the statement " + untested + "; the census records that IAM refuses to create or update a trust policy that trusts this issuer and " + none + ", and that IAM does not check trust policies that already existed"
	}
	return "the statement " + untested + "; AWS's page on creating a role for an OIDC provider and its page on identity-provider controls each say IAM refuses to create or update a trust policy that trusts this issuer and " + none + ", and the second says IAM does not check trust policies that already existed"
}

// anomalyNote is an anomaly as a note: its message named as prose is, and
// its construct, the document's text, as written.
func anomalyNote(number int, a trust.Anomaly) Note {
	return Note{Number: number, Kind: "anomaly", Anomaly: a.Kind, Claim: string(a.Claim), Construct: a.Construct, Message: withoutControls(a.Message), Source: a.Source, written: a.Message}
}

// noteOn is the number of the first caveat on a claim, or 0.
func noteOn(notes []Note, claim string) int {
	for _, n := range notes {
		if n.Kind == "caveat" && n.Claim == claim {
			return n.Number
		}
	}
	return 0
}

// keysFor lists where the statement writes a condition key for the claim.
// A key names the principal's own claim when the part before a colon may be
// the issuer's host and path under a case folding and the part after it is
// the claim in ASCII case: a key the parser reads as the claim, and one it
// cannot place because a folding it does not know may make it the claim.
// Any other key names its claim by its whole text in ASCII case.
func (s statementLayout) keysFor(claim string, issuer trust.IssuerRef) []Written {
	provider := casefold.Wide(strings.TrimPrefix(string(issuer), "https://"))
	out := []Written{}
	for _, k := range s.keys {
		if fold(k.key) == claim || ownClaim(k.key, provider) == claim {
			out = append(out, Written{Line: k.line, Operator: k.operator})
		}
	}
	return out
}

// claimsNamed lists the claim each condition key of the statement names, by
// the rule keysFor reads: the principal's own claim for a key that is one,
// and the key's whole text in ASCII case for any other.
func (s statementLayout) claimsNamed(issuer trust.IssuerRef) []string {
	provider := casefold.Wide(strings.TrimPrefix(string(issuer), "https://"))
	out := make([]string, 0, len(s.keys))
	for _, k := range s.keys {
		out = append(out, cmp.Or(ownClaim(k.key, provider), fold(k.key)))
	}
	return out
}

// ownClaim is the claim a key names as the principal's own, in ASCII case,
// when the part before a colon is the provider under casefold.Wide.
func ownClaim(key, provider string) string {
	for i := 0; i < len(key); i++ {
		if key[i] == ':' && casefold.Wide(key[:i]) == provider {
			return fold(key[i+1:])
		}
	}
	return ""
}

// fold lower-cases ASCII letters only, as the parser folds a claim name.
func fold(s string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}

// issuerWritten is the leaf under Principal that names the issuer, found
// by its host and path in ASCII case, as the issuer was normalised, or the
// Principal member itself when no leaf does, as for an AWS principal whose
// pseudo-issuer no leaf spells.
func (s statementLayout) issuerWritten(issuer trust.IssuerRef) Written {
	ident := fold(strings.TrimPrefix(string(issuer), "https://"))
	for _, l := range s.leaves {
		if ident != "" && strings.Contains(fold(l.text), ident) {
			member := "Principal"
			if l.member != "" {
				member += "." + l.member
			}
			return Written{Line: l.line, Member: member}
		}
	}
	return Written{Line: s.principalLine, Member: "Principal"}
}

// witnessOf builds the decoded payload of a token the grant admits: the
// simplest instance of the first term that yields one, each value in the
// claim AWS reads its key from, which the engine confirms by reading the
// token back as it reads a pasted one. A witness the engine rejected is
// never returned, and a set widened to everything has none to offer:
// nothing about it was evaluated, so no token is witnessed by it. unset is
// what the witness leaves out so that AWS reads the claims it carries.
func witnessOf(g trust.Grant, terms [][]Claim) (witness string, unset []leftOut) {
	if g.Admits.IsTop() && !g.Exact() {
		return "", nil
	}
	for _, rows := range terms {
		values := map[trust.ClaimKey]string{}
		complete := true
		for _, row := range rows {
			switch row.Constraint.Kind {
			case kindAny, kindUnknown:
				continue
			}
			v, ok := row.Constraint.witness()
			if !ok {
				complete = false
				break
			}
			values[trust.ClaimKey(row.Claim)] = v
		}
		if !complete {
			continue
		}
		if tok, unset, ok := tokenFor(g.Issuer, values); ok && tok.heldBy(g) {
			return payload(g.Issuer, tok.values, tok.lists), unset
		}
	}
	return "", nil
}

// leftOut is a claim a witness leaves out because AWS would read the key
// from it, in place of the claim the witness carries the key's value in.
type leftOut struct{ claim, key string }

// tokenFor is a token in which AWS reads each key's value: the value in the
// claim AWS reads the key from. A key AWS reads from one claim, or from
// another when the token sets none of the first, as aud from azp, or from
// aud, takes the second while it is free, which is how a token of GitHub's
// carries its audience, and the first is left out; where the second holds
// another key's value, the key takes the first. A key whose set is what one
// of the token's values must take, read from a claim the census records the
// issuer's tokens may carry with several values, is carried as a list of its
// one value, as such a token carries it. ok is false when AWS reads a key
// from what is no claim, or when one claim would hold two values.
func tokenFor(issuer trust.IssuerRef, values map[trust.ClaimKey]string) (tok token, unset []leftOut, ok bool) {
	tok = token{values: map[trust.ClaimKey]string{}, null: map[trust.ClaimKey]bool{}, shapes: map[trust.ClaimKey]string{}, lists: map[trust.ClaimKey][]string{}}
	put := func(key trust.ClaimKey, claim, value string) bool {
		held, taken := tok.values[trust.ClaimKey(claim)]
		if _, named := trust.Claim(claim); !named || taken && held != value {
			return false
		}
		if !taken {
			// A claim is read from the token by its name in the token's
			// order, which a witness keeps as a payload does.
			tok.order = append(tok.order, claim)
		}
		tok.values[trust.ClaimKey(claim)] = value
		if readsAnyValue(issuer, key) && registry.CarriesSeveralValues(issuer, claim) {
			tok.shapes[trust.ClaimKey(claim)], tok.lists[trust.ClaimKey(claim)] = "a list", []string{value}
		}
		return true
	}
	type either struct{ key, claim, fallback, value string }
	var eithers []either
	for _, k := range eval.Sorted(maps.Keys(values)) {
		read, documented := registry.AWSConditionKeyClaim(issuer, string(k))
		claim := read.Claim
		switch {
		case !documented:
			claim = string(k)
		case read.Fallback != "":
			eithers = append(eithers, either{string(k), claim, read.Fallback, values[k]})
			continue
		}
		if !put(k, claim, values[k]) {
			return token{}, nil, false
		}
	}
	for _, e := range eithers {
		held, taken := tok.values[trust.ClaimKey(e.fallback)]
		_, preferred := tok.values[trust.ClaimKey(e.claim)]
		target := e.claim
		if !preferred && (!taken || held == e.value) {
			target = e.fallback
		}
		if !put(trust.ClaimKey(e.key), target, e.value) {
			return token{}, nil, false
		}
	}
	for _, e := range eithers {
		if _, set := tok.values[trust.ClaimKey(e.claim)]; !set && !slices.Contains(unset, leftOut{e.claim, e.key}) {
			unset = append(unset, leftOut{e.claim, e.key})
		}
	}
	return tok, unset, true
}

// heldBy reports whether the grant's set holds the token as AWS reads it:
// some term every key of which the token settles and meets.
func (tok token) heldBy(g trust.Grant) bool {
	reads := readsOf(g, tok)
	for _, term := range g.Admits.Terms() {
		if !slices.ContainsFunc(slices.Collect(maps.Keys(term)), func(k trust.ClaimKey) bool { return reads[k].against(term[k]) != meets }) {
			return true
		}
	}
	return false
}

// payload renders a token's claims as a decoded payload: iss first when
// the issuer is a URL, then aud and sub, then the rest in claim order. A
// claim lists holds is rendered as the list of its members.
func payload(issuer trust.IssuerRef, claims map[trust.ClaimKey]string, lists map[trust.ClaimKey][]string) string {
	ordered := map[trust.ClaimKey]string{}
	maps.Copy(ordered, claims)
	if strings.HasPrefix(string(issuer), "https://") {
		ordered["iss"] = string(issuer)
	}
	first := []trust.ClaimKey{"iss", "aud", "sub"}
	keys := make([]trust.ClaimKey, 0, len(ordered))
	for _, k := range first {
		if _, ok := ordered[k]; ok {
			keys = append(keys, k)
		}
	}
	for _, k := range eval.Sorted(maps.Keys(ordered)) {
		if !slices.Contains(first, k) {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return "{}"
	}
	lines := make([]string, len(keys))
	for i, k := range keys {
		value := quote(ordered[k])
		if members, ok := lists[k]; ok {
			quoted := make([]string, len(members))
			for j, m := range members {
				quoted[j] = quote(m)
			}
			value = "[" + strings.Join(quoted, ", ") + "]"
		}
		lines[i] = "  " + quote(string(k)) + ": " + value
	}
	return "{\n" + strings.Join(lines, ",\n") + "\n}"
}

// quote is a JSON string literal without HTML escaping, so that a payload
// reads as the token would, but for a character a reader would not see or
// that reorders the words around it (hiddenInText), or a C1 control
// (escapedInLiteral), which is written as its escape, a pair of escapes
// above U+FFFF: the literal is the same string, and a name cannot turn its
// line around or pass for another.
func quote(s string) string {
	literal := jsonLiteral(s)
	if !strings.ContainsFunc(literal, escapedInLiteral) {
		return literal
	}
	var escaped strings.Builder
	for _, r := range literal {
		if escapedInLiteral(r) {
			writeEscape(&escaped, r)
			continue
		}
		escaped.WriteRune(r)
	}
	return escaped.String()
}

// jsonLiteral is s as the JSON string literal an encoding/json Encoder
// writes with SetEscapeHTML(false), written by hand: the Encoder was the
// WebAssembly engine's one use of encoding/json's writing side, and written
// here the module is 3,659 bytes smaller, 722 once compressed with brotli.
// A quote, a backslash and a control character are escaped, the five that
// have one by their short escape and the rest as \u00XX; U+2028 and U+2029
// by their \u escapes; a byte that is not UTF-8 becomes U+FFFD, written as
// the character; everything else is written as it is.
// TestQuoteIsTheEncodersLiteral holds it to the Encoder for every rune and
// every byte.
func jsonLiteral(s string) string {
	b := make([]byte, 0, len(s)+2)
	b = append(b, '"')
	start := 0
	for i := 0; i < len(s); {
		if c := s[i]; c < utf8.RuneSelf {
			i++
			if c >= 0x20 && c != '"' && c != '\\' {
				continue
			}
			b = append(b, s[start:i-1]...)
			switch c {
			case '"', '\\':
				b = append(b, '\\', c)
			case '\b':
				b = append(b, '\\', 'b')
			case '\f':
				b = append(b, '\\', 'f')
			case '\n':
				b = append(b, '\\', 'n')
			case '\r':
				b = append(b, '\\', 'r')
			case '\t':
				b = append(b, '\\', 't')
			default:
				b = append(b, '\\', 'u', '0', '0', hexDigits[c>>4], hexDigits[c&0xF])
			}
			start = i
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		switch {
		case r == utf8.RuneError && size == 1:
			b = append(b, s[start:i-size]...)
			b = append(b, "\ufffd"...)
		case r == '\u2028' || r == '\u2029':
			b = append(b, s[start:i-size]...)
			b = append(b, '\\', 'u', '2', '0', '2', hexDigits[r&0xF])
		default:
			continue
		}
		start = i
	}
	b = append(b, s[start:]...)
	return string(append(b, '"'))
}

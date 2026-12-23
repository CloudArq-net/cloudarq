//go:build !tinygo

package report

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/parse/azure"
	"github.com/CloudArq-net/cloudarq/internal/ring"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// The answer for Microsoft Entra: who can sign in as one workload identity
// through the federated identity credentials a document holds. It is a
// second reading beside the AWS one, not a branch of it. An Azure credential
// handed to the AWS reading is still read, each of its members as a
// statement that cannot be read, so the dialect is the caller's to say, and
// a guess between the two would read a document as the dialect it is not.
// The WebAssembly engine carries none of this. Its entry points are the AWS
// reading's, and TinyGo, which builds it, builds the package without the
// files that answer Azure: an import of the Azure parser alone, unreached,
// adds the code that initialises the parser's tables to a module whose size
// is held to a budget.
//
// What the two readings share is everything that does not depend on the
// dialect: the owners declared, the census's facts for an issuer, the one
// classifier, the encoder and the answer's types. What depends on it is
// the door's: its words, said once for every door (door.go), and the
// reading of its credentials, here, and the proof of a fix, in azurefix.go.

// AzureAnswerFor reads the federated identity credentials of one workload
// identity, in any shape internal/parse/azure accepts, as Microsoft Graph
// or Azure Resource Manager returns them, and the owners the user declares
// as theirs, one declaration a line, and answers who can sign in as that
// workload identity through them. The answer has the shape AnswerFor's has,
// each statement it locates being one credential, and says its dialect. It
// is total, as AnswerFor is: a document it cannot read is a sentence in
// Error.
func AzureAnswerFor(document, owners []byte) AzureAnswer {
	a, _ := azureAnswerPlaced(document, owners, workloadIdentity, nil)
	return AzureAnswer{Answer: a, Dialect: azureDialect}
}

// azureVersion is the "v" of every Azure answer. Its members are the ones
// an AWS answer writes, but three of them mean something else: a statement
// is a credential, a sid the credential's name, and a proven fix a change
// made in Entra to a door read whole, with no edit. Under the version rule
// (Version) that is a field whose meaning changed, so a reader of version 1
// that meets an Azure answer, Remark among them, says so rather than
// reading it as a trust policy's.
const azureVersion = 2

// azurePlacing is an Azure answer's grants as they were placed: the
// credentials read, the door, the owners declared and recognised, which a
// fix's proof places the door's other credentials again with, and what a
// bundle says of how the door's credentials were listed, nil for a
// document handed alone.
type azurePlacing struct {
	read       credentialsRead
	door       door
	declared   ring.Declarations
	recognised []ring.Declaration
	placed     []placed
	listed     *credentialsListed
}

// azureAnswerPlaced is the answer for the credentials of the door d, with
// the owners declared and those recognised as the reader's without a
// declaration, and the placing it was built from, nil when the document or
// the owners were not read and nothing was placed.
func azureAnswerPlaced(document, owners []byte, d door, recognised []ring.Declaration) (Answer, *azurePlacing) {
	return azureAnswerListed(document, owners, d, recognised, nil)
}

// azureAnswerListed is azureAnswerPlaced for a door's credentials as a
// bundle lists them, listed saying how (azurebundle.go): where they were
// not all read whole, the rings, the headline and the fixes say so.
func azureAnswerListed(document, owners []byte, d door, recognised []ring.Declaration, listed *credentialsListed) (Answer, *azurePlacing) {
	a := Answer{V: azureVersion, Grants: []Grant{}}
	r, err := readCredentials(document, d)
	if err != nil {
		a.Error, a.beyondABound = err.Error(), beyondABound(err)
		return a, nil
	}
	declared := ring.ReadDeclarations(string(owners), recognised...)
	if declared.Overrun != nil {
		return Answer{V: azureVersion, Error: overrunWords(*declared.Overrun), Grants: []Grant{}, beyondABound: true}, nil
	}
	a.Document = r.document()
	p := &azurePlacing{read: r, door: d, declared: declared, recognised: recognised, listed: listed}
	p.placed = placeParts(r.grants, numbered(len(r.grants)), declared, recognised)
	for i := range r.grants {
		grant, err := r.grant(i, p.placed[i].placement, d)
		if err != nil {
			return Answer{V: azureVersion, Error: fmt.Sprintf("grant %d: %v", i+1, err), Grants: []Grant{}}, p
		}
		grant.Placement, grant.PlacementState, grant.Populations = p.placed[i].landed()
		partWays(&p.placed[i], &grant, a.Document.Statements[i], r.lay.credentials[i].writesAConstraint(), d)
		a.Grants = append(a.Grants, grant)
	}
	a.azureFixes(p)
	a.doorRings(p.placed, declared, d, listed)
	return a, p
}

// credentialsRead is one door's credentials read in full: the document, the
// credentials in document order, the one grant each states, and where each
// is written.
type credentialsRead struct {
	raw         []byte
	credentials []azure.Credential
	grants      []trust.Grant
	lay         credentialsLayout
}

// maxCredentials is the most federated identity credentials Microsoft lets
// one door hold: "A maximum of 20 federated identity credentials can be
// added to an application or user-assigned managed identity"
// (https://learn.microsoft.com/en-us/entra/workload-id/workload-identity-federation-considerations,
// whose source in MicrosoftDocs/entra-docs last changed that sentence's
// include in d75a90ea1b07d0d2007cfab256c1ad02653d1e35, read 2026-10-09). A
// document may hold more, and is read all the same: the number bounds only
// what a fix's proof places again (azurefix.go).
const maxCredentials = 20

// readCredentials reads a door's credentials, after the bounds every
// document is held to, and locates each of them in the document.
func readCredentials(document []byte, d door) (credentialsRead, error) {
	if len(document) > MaxDocumentBytes {
		return credentialsRead{}, bounded{fmt.Errorf("the document is longer than %d bytes, the most the engine reads, and Microsoft lets one workload identity hold at most %d federated identity credentials", MaxDocumentBytes, maxCredentials)}
	}
	if err := nesting(document, MaxDocumentNesting, "document"); err != nil {
		return credentialsRead{}, bounded{err}
	}
	credentials, err := azure.ParseFederatedCredentials(document)
	if err != nil {
		return credentialsRead{}, err
	}
	r := credentialsRead{raw: document, credentials: credentials}
	for i, c := range credentials {
		grants := c.Grants(d.target())
		if len(grants) != 1 {
			return credentialsRead{}, fmt.Errorf("credential %d states %d grants, not one", i+1, len(grants))
		}
		r.grants = append(r.grants, grants[0])
	}
	if r.lay, err = locateCredentials(document, r.grants); err != nil {
		return credentialsRead{}, err
	}
	return r, nil
}

// document is the document block of the answer: its bytes, and each
// credential located as a statement is, by its place among the credentials,
// its name, its bytes and its lines. A credential carries no version, and
// the parser states every fact about a credential on the credential's own
// grant, so the document has no version and no anomaly of its own.
func (r credentialsRead) document() *Document {
	doc := &Document{
		Bytes:      len(r.raw),
		Lines:      lines(r.raw),
		SHA256:     digest(r.raw),
		Version:    "",
		Statements: []Statement{},
		Anomalies:  []Note{},
	}
	for i, c := range r.credentials {
		at := r.lay.credentials[i]
		doc.Statements = append(doc.Statements, Statement{
			Index:     i,
			Sid:       c.Name,
			Offset:    at.start,
			Length:    at.end - at.start,
			FirstLine: r.lay.line(at.start),
			LastLine:  r.lay.line(at.end - 1),
			SHA256:    digest(r.raw[at.start:at.end]),
		})
	}
	return doc
}

// grant is the answer's Grant for credential i, the one grant it states,
// with the door's noun in its sentences.
func (r credentialsRead) grant(i int, placement ring.Placement, d door) (Grant, error) {
	var issuer *Written
	if at := r.lay.credentials[i]; len(at.issuer) > 0 {
		w := at.issuer[0].written(r.lay.layout)
		issuer = &w
	}
	return partGrant(r.grants[i], placement, i, r.credentials[i].Name, issuer, func(claim string) []Written { return r.lay.writtenFor(i, claim) }, d)
}

// credentialsLayout is where the things an Azure answer refers to are
// written: each credential's bytes, in the parser's order, and inside each
// the members that state what it admits, with their lines. The parser keeps
// a credential's bytes but not their offset, and no location for a member,
// so the answer reads the document a second time, with the reader the AWS
// layout uses, for positions only: nothing here decides what a credential
// means, and every credential located is checked against the parser's own
// bytes, so a disagreement between the two readings is an error, never a
// wrong quotation.
type credentialsLayout struct {
	layout
	credentials []credentialLayout
}

// credentialLayout is one credential: its bytes, [start, end), and each
// member the parser reads it by, every copy of it in document order.
type credentialLayout struct {
	start, end int
	issuer     []memberAt
	// subject holds the subject members whose value is not null: a null
	// subject constrains nothing, and Graph writes one beside every
	// flexible credential.
	subject   []memberAt
	audiences []memberAt
	// expression holds where each claimsMatchingExpression's text is
	// written, its value member, or the expression member itself when it
	// writes no value.
	expression []memberAt
}

// memberAt is one member as the answer names it: its path from the
// credential's object, under properties. for a Resource Manager resource,
// and the offset its name is written at.
type memberAt struct {
	path  string
	start int
}

// written is the member as a Written: the line its name is on, and its
// path.
func (m memberAt) written(l layout) Written {
	return Written{Line: l.line(m.start), Member: m.path}
}

// writtenFor lists where credential i writes what it holds of a claim: the
// subject and the expression for sub, which either may constrain, the
// audiences for aud, and the expression for any other claim, which only an
// expression names.
func (l credentialsLayout) writtenFor(i int, claim string) []Written {
	c := l.credentials[i]
	var members []memberAt
	switch claim {
	case "sub":
		members = slices.Concat(c.subject, c.expression)
	case "aud":
		members = c.audiences
	default:
		members = c.expression
	}
	out := []Written{}
	for _, m := range members {
		out = append(out, m.written(l.layout))
	}
	return out
}

// writesAConstraint reports whether the credential writes a member that
// states a constraint: a subject that is not null, audiences, or an
// expression.
func (c credentialLayout) writesAConstraint() bool {
	return len(c.subject) > 0 || len(c.audiences) > 0 || len(c.expression) > 0
}

// credentialMembers are the members whose presence, in any ASCII case,
// makes an object a credential, as the parser recognises one.
var credentialMembers = []string{"issuer", "subject", "audiences", "claimsMatchingExpression"}

// locateCredentials finds every credential the parser read, in the parser's
// order, and the members of each. The document is one the parser read, so
// it is one of the shapes the parser takes without ambiguity: a bare list
// of credentials or resources, one of them, or a value member holding a
// list of them or one, which the parser refuses when it may be a page of a
// longer one.
func locateCredentials(raw []byte, grants []trust.Grant) (credentialsLayout, error) {
	root, err := read(raw)
	if err != nil {
		return credentialsLayout{}, fmt.Errorf("locate the credentials: %w", err)
	}
	lay := credentialsLayout{layout: layout{newlines: newlinesIn(raw)}}
	objects, err := credentialObjects(root)
	if err != nil {
		return credentialsLayout{}, err
	}
	if len(objects) != len(grants) {
		return credentialsLayout{}, fmt.Errorf("locate the credentials: the document writes %d and the parser read %d", len(objects), len(grants))
	}
	for i, o := range objects {
		if !bytes.Equal(raw[o.start:o.end], grants[i].Source) {
			return credentialsLayout{}, fmt.Errorf("locate the credentials: credential %d as located differs from the bytes the parser read", i+1)
		}
		lay.credentials = append(lay.credentials, credentialLayoutOf(o, raw))
	}
	return lay, nil
}

// credentialObjects lists the objects the parser read as credentials.
func credentialObjects(root *node) ([]*node, error) {
	if root.kind == kindArray {
		return root.items, nil
	}
	if root.kind != kindObject || holdsCredential(root) {
		return []*node{root}, nil
	}
	for _, m := range root.members {
		if m.name != "value" {
			continue
		}
		switch m.value.kind {
		case kindArray:
			return m.value.items, nil
		case kindObject:
			return []*node{m.value}, nil
		}
	}
	return nil, errors.New("locate the credentials: the document holds neither a credential nor a value member holding them")
}

// holdsCredential reports whether an object is a credential, or a resource
// whose properties object is one, by the members the parser recognises one
// by, in any ASCII case.
func holdsCredential(o *node) bool {
	return credentialBy(o) != nil
}

// credentialBy is the object that states the credential an object holds:
// the object itself when it carries a credential member, or its properties
// object when that does, which is how Resource Manager returns a managed
// identity's; nil when it holds none.
func credentialBy(o *node) *node {
	if o.kind != kindObject {
		return nil
	}
	if slices.ContainsFunc(o.members, isCredentialMember) {
		return o
	}
	for _, m := range o.members {
		if m.name == "properties" && m.value.kind == kindObject && slices.ContainsFunc(m.value.members, isCredentialMember) {
			return m.value
		}
	}
	return nil
}

func isCredentialMember(m member) bool {
	return slices.ContainsFunc(credentialMembers, func(name string) bool { return fold(name) == fold(m.name) })
}

// credentialLayoutOf locates the members of one credential object. A member
// is read by its exact name, as the parser reads it: one that matches only
// in case is a fact the parser reports, and states nothing.
func credentialLayoutOf(o *node, raw []byte) credentialLayout {
	c := credentialLayout{start: o.start, end: o.end}
	holder, prefix := credentialBy(o), ""
	if holder != o {
		prefix = "properties."
	}
	for _, m := range holder.members {
		at := memberAt{path: prefix + m.name, start: m.start}
		switch m.name {
		case "issuer":
			c.issuer = append(c.issuer, at)
		case "subject":
			if !isNull(m.value, raw) {
				c.subject = append(c.subject, at)
			}
		case "audiences":
			c.audiences = append(c.audiences, at)
		case "claimsMatchingExpression":
			if isNull(m.value, raw) {
				continue
			}
			values := slices.DeleteFunc(slices.Clone(m.value.members), func(v member) bool { return v.name != "value" })
			if len(values) == 0 {
				c.expression = append(c.expression, at)
			}
			for _, v := range values {
				c.expression = append(c.expression, memberAt{path: at.path + ".value", start: v.start})
			}
		}
	}
	return c
}

// isNull reports whether a value is JSON null as written.
func isNull(v *node, raw []byte) bool {
	return v.kind == kindScalar && strings.TrimSpace(string(raw[v.start:v.end])) == "null"
}

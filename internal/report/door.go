//go:build !tinygo

package report

import (
	"maps"
	"slices"

	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/registry"
	"github.com/CloudArq-net/cloudarq/internal/ring"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// A door is what an answer read in a dialect other than AWS's is about: the
// thing a document holds the parts of, each part stating one grant, as a
// role's trust policy holds statements. Everything an answer about a door
// says that does not depend on which door it is, the reading of a part's
// grant, its placing, its ways in, the rings and the headline, is said
// once, in this file and in doorwords.go and doorrings.go; what does depend
// on it is the door's words, kept together in one table, so that a door
// added is a row of it and never a copy of the sentences.
//
// The WebAssembly engine carries none of this, as it carries none of the
// Azure answer: its entry points are the AWS reading's.

// door is which door an answer is about. A credential document names
// neither the application nor the managed identity it belongs to: Graph's
// credential object carries no parent, and a Resource Manager resource
// carries its identity only inside its id. So the reader of one such
// document says workloadIdentity, Microsoft's own word: "In Microsoft
// Entra, workload identities are applications, service principals, and
// managed identities."
// (https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-overview,
// MicrosoftDocs/entra-docs at 1e16d862f4448966571e401c44038c5666a16d5e,
// read 2026-10-09). A reader that read the door itself says which it is,
// and an application that is an agentIdentityBlueprint is answered as an
// application is, in the words of a blueprint (azureblueprint.go).
//
// Google Cloud's door read from one document is the workload identity
// pool providers it holds (poolProviders, gcp.go): who can obtain a
// federated token through them, which is not what the token reaches. Its
// doors read from a project's bundle are a service account
// (serviceAccount, gcpdoor.go): who can act as it through workload
// identity federation; and a resource whose allow policy binds a pool's
// principal or anyone (gcpresource.go): who can hold a role on it that
// way, the project, a folder and the organisation saying that the role
// holds on everything in them.
type door int

const (
	workloadIdentity door = iota
	application
	managedIdentity
	agentIdentityBlueprint
	vendorApplication
	poolProviders
	serviceAccount
	resourceDoor
	projectDoor
	folderDoor
	organizationDoor
)

// doorWords are the words an answer says differently of one door from
// another, each named for the place it takes in the shared sentences.
type doorWords struct {
	// noun is what the sentences call the door.
	noun string
	// verb is getting in through the door, said of the door alone, as AWS's
	// sentences say "assume this role".
	verb string
	// through is what the door is got in through, where that is not the
	// parts read: a service account is acted as through workload identity
	// federation, and its parts, the members of its bindings, are not all
	// of what can act as it. Empty, it is the parts read.
	through string
	// part and parts are what the door's document holds, one grant each.
	part, parts string
	// admitter opens the sentence of a part's grant: what admits the
	// identities the grant names.
	admitter string
	// upperBound is the caption under a set that is an upper bound: who may
	// still refuse what the set does not exclude.
	upperBound string
	// unread ends the sentence of the ring of anyone where every grant in
	// it is there because its principal was not modelled. Empty, it says
	// that a part's issuer was not read, which is what leaves a part of an
	// Entra door or of a pool's providers unmodelled.
	unread string
	// kind is the target kind the parser files the door's grants under.
	kind trust.TargetKind
	// accepts and narrows say whose audiences an issuer's tokens are
	// accepted under, and who their settings can narrow, in the bound an
	// issuer that mints tokens to people with no account leaves unread.
	accepts, narrows string
	// bounds are what can narrow the door's rings and was not read, said of
	// every answer about the door, before any an issuer adds; line names
	// them all, and those an issuer adds, in one sentence.
	bounds []doorBound
	line   func(names []string) string
}

// doorBound is one bound a door names in every answer: its id, as Bound
// writes it, its sentence and its name in the line of bounds.
type doorBound struct {
	id, sentence, name string
}

// doors are the words of each door, by door.
var doors = [...]doorWords{
	workloadIdentity: entraWords("workload identity", "workloadIdentity", []doorBound{{
		id:       conditionalAccessBound,
		sentence: "If this workload identity is an application registered in this tenant alone, Conditional Access policies for workload identities can refuse its token requests, such as those from outside known IP ranges, and were not read; they do not cover managed identities.",
		name:     conditionalAccessName,
	}}),
	application: entraWords("application", "application", []doorBound{{
		id:       conditionalAccessBound,
		sentence: "If this application is registered in this tenant alone, Conditional Access policies for workload identities can refuse its token requests, such as those from outside known IP ranges, and were not read.",
		name:     conditionalAccessName,
	}}),
	// Conditional Access does not cover a managed identity (see
	// conditionalAccessBound), so it names no bound of its own.
	managedIdentity: entraWords("managed identity", "userAssignedIdentity", nil),
	// A blueprint inherits from application, so its credentials are
	// filed as an application's and placed exactly as an application's
	// are; only its words, and the bound that can narrow it, are its own.
	agentIdentityBlueprint: entraWords("blueprint", "application", []doorBound{{
		id:       conditionalAccessBound,
		sentence: blueprintConditionalAccessWords,
		name:     blueprintConditionalAccessName,
	}}),
	// A vendor's application is got in through the credentials on its
	// application object in another tenant, which no document read holds,
	// so its answer places one grant of its own (azurevendor.go) and names
	// no bound: the Conditional Access an application's door names does
	// not cover it.
	vendorApplication: {
		noun:    "vendor's application",
		verb:    "sign in as this application",
		through: "the credentials on its application object, in the tenant it is registered in",
		part:    "service principal", parts: "service principals",
		admitter:   "This application",
		upperBound: "The set shown is an upper bound, not the set: a token not excluded here may still be refused by Entra.",
		kind:       "servicePrincipal",
	},
	poolProviders:    poolProvidersWords,
	serviceAccount:   serviceAccountWords,
	resourceDoor:     resourceWords(resourceNoun, ""),
	projectDoor:      resourceWords(containerProject, containerProject),
	folderDoor:       resourceWords(containerFolder, containerFolder),
	organizationDoor: resourceWords(containerOrganization, containerOrganization),
}

// entraWords are the words of a Microsoft Entra workload identity named
// noun, whose grants the parser files under kind: signing in as it, as
// Microsoft's sign-in logs call a service principal's token requests
// ("Service principal sign-ins", on the Conditional Access page cited at
// conditionalAccessBound), through the federated identity credentials read
// and no others. An Entra application may also take a secret or a
// certificate, which no credential document shows, and a single credential
// may be one of several a door holds, so the sentences say who gets in
// through these credentials, never who gets in at all.
func entraWords(noun string, kind trust.TargetKind, bounds []doorBound) doorWords {
	return doorWords{
		noun:       noun,
		verb:       "sign in as this " + noun,
		part:       "credential",
		parts:      "credentials",
		admitter:   "This " + noun,
		upperBound: "The set shown is an upper bound, not the set: a token not excluded here may still be refused by Entra.",
		kind:       kind,
		accepts:    "this " + noun + " accepts",
		narrows:    "who signs in as this " + noun,
		bounds:     bounds,
		line:       boundsWords,
	}
}

// words are the door's words.
func (d door) words() doorWords { return doors[d] }

// readsBindings reports whether the door is one of a Google Cloud
// project's bundle, a service account or a resource, whose answer reads
// the bindings of allow policies rather than one document: the doors
// declared from serviceAccount on.
func (d door) readsBindings() bool { return d >= serviceAccount }

// noun is what the answer's sentences call the door.
func (d door) noun() string { return d.words().noun }

// enter is getting in through the door by the parts read and no others,
// or by what the door says it is got in through.
func (d door) enter() string {
	if w := d.words(); w.through != "" {
		return w.verb + " through " + w.through
	}
	return d.words().verb + " through these " + d.words().parts
}

// target is the TargetRef the parser files a door's grants under.
func (d door) target() trust.TargetRef { return trust.TargetRef{Kind: d.words().kind} }

// numbered is the grant numbers 1 to n, in order.
func numbered(n int) []int {
	out := make([]int, n)
	for i := range out {
		out[i] = i + 1
	}
	return out
}

// placeParts places each grant, numbered as numbers says, with the owners
// declared and recognised: the census's facts for its issuer, read once for
// each issuer, and, since a part names no principal but its issuer, the
// principal modelled exactly when the issuer was read. A grant whose issuer
// was not read is then anyone's, placed because its principal was not
// modelled, and never as a grant that names no issuer is placed for AWS,
// which stands for every issuer AWS's own reading of "*" admits.
func placeParts(grants []trust.Grant, numbers []int, declared ring.Declarations, recognised []ring.Declaration) []placed {
	mine := owning(declared, recognised)
	everyOwner := mine.given()
	var lookedUp []placed
	out := make([]placed, len(grants))
	for i, g := range grants {
		issuer := g.Issuer
		at := slices.IndexFunc(lookedUp, func(p placed) bool { return p.issuer == issuer })
		if at < 0 {
			facts, names := registry.Facts(g.Issuer)
			facts.PrincipalModelled = g.Issuer != ""
			lookedUp = append(lookedUp, placed{issuer: g.Issuer, facts: facts, platform: platformName(g.Issuer, names), mine: mine})
			at = len(lookedUp) - 1
		}
		p := lookedUp[at]
		p.number, p.placement, p.grant = numbers[i], ring.Classify(g, p.facts, everyOwner), &grants[i]
		out[i] = p
	}
	return out
}

// partGrant is the answer's Grant for part i of a door's document, from
// the one grant g it states, which its placement tells whether a token the
// issuer mints satisfies it: name is the part's name, issuer where the part
// writes its issuer, nil when it writes none, and written where it writes
// what it holds of a claim.
func partGrant(g trust.Grant, placement ring.Placement, i int, name string, issuer *Written, written func(claim string) []Written, d door) (Grant, error) {
	out := Grant{
		Number:    i + 1,
		Statement: i,
		Sid:       name,
		Issuer:    string(g.Issuer),
		Effect:    string(g.Effect),
		Exact:     g.Exact(),
		Empty:     g.Admits.IsEmpty(),
		Top:       g.Admits.IsTop(),
		Admits:    g.Admits.String(),
		Terms:     [][]Claim{},
		Notes:     ownNotes(g),
		mintsNone: placement.MintsNone,
	}
	out.placedExact = placement.Outcome == ring.Placed && placement.State == ring.StateExact
	out.Beyond = g.Effect == trust.Allow && out.Exact && !out.Empty && g.WithoutAudience().IsTop()
	out.IssuerWritten = issuer
	for _, term := range g.Admits.Terms() {
		rows := []Claim{}
		for _, k := range slices.Sorted(maps.Keys(term)) {
			c, err := constraintOf(term[k])
			if err != nil {
				return Grant{}, err
			}
			row := Claim{
				Claim:      string(k),
				Constraint: c,
				Rendered:   term[k].String(),
				Words:      c.words(string(k)),
				Mark:       markOf(c),
				Written:    written(string(k)),
			}
			// An Unknown row points to the caveat on its claim, and so does
			// the aud row, which the audiences list decides even beside a
			// clause on aud that was not read: the row is where a reader
			// looks for the sentence about that clause.
			if c.Kind == kindUnknown || k == "aud" {
				row.Note = noteOn(out.Notes, string(k))
			}
			rows = append(rows, row)
		}
		if out.Beyond && !slices.ContainsFunc(rows, func(c Claim) bool { return c.Claim == "sub" }) {
			rows = append(rows, unconstrainedSubjectOf(d))
		}
		out.Terms = append(out.Terms, rows)
	}
	out.Spans = stripped(doorSentence(g, &out, d))
	out.Sentence = plain(out.Spans)
	out.Caption = doorCaption(g, &out, d)
	if out.Witness = doorWitness(g, out.Terms); out.Witness != "" {
		out.WitnessHeading = witnessHeading(g.Effect)
		out.WitnessCaption = doorWitnessCaption(g, &out, d)
	}
	return out, nil
}

// doorWitness is the decoded payload of a token the grant admits, as Entra
// compares one with a credential: each claim the part names is the token's
// claim of that name, so the simplest value each constraint admits is put
// in the claim itself, and iss is the part's issuer. The token is read back
// by the grant's own set, which reads a token the same way, and a token the
// set does not admit is never returned. There is none for a part whose
// issuer was not read, which no token can be shown to come from; none for
// a part that admits AWS principals, as a Google Cloud provider of AWS
// does, whose credential is a request signed with AWS credentials and not
// a token with a payload; and none for a set widened to everything, of
// which nothing was evaluated.
func doorWitness(g trust.Grant, terms [][]Claim) string {
	if g.Issuer == "" || g.Issuer == aws.AWSPrincipalIssuer || g.Admits.IsTop() && !g.Exact() {
		return ""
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
			_, named := trust.Claim(row.Claim)
			if !ok || !named || row.Claim == "iss" {
				complete = false
				break
			}
			values[trust.ClaimKey(row.Claim)] = v
		}
		if !complete {
			continue
		}
		token := maps.Clone(values)
		token["iss"] = string(g.Issuer)
		if g.Admits.Admits(token) {
			return payload(g.Issuer, values, nil)
		}
	}
	return ""
}

// partWays sets the way of every population of a part's grant g, placed as
// p: who from where it lands, as the door's rings say it, and how from the
// part, which names no principal but its issuer, so the Principal a way
// quotes is empty and the issuer is where IssuerWritten says.
// writesAConstraint is whether the part writes a member that states a
// constraint.
func partWays(p *placed, g *Grant, st Statement, writesAConstraint bool, d door) {
	for j := range g.Populations {
		who, questions := p.doorWhoOf(j, d)
		var term []Claim
		if t := g.Populations[j].Term; t >= 0 && t < len(g.Terms) {
			term = g.Terms[t]
		}
		g.Populations[j].Way = &Way{
			Principal: []Leaf{},
			Who:       who,
			How:       sentence(doorHowWords(g, st, term, writesAConstraint, d)),
			Questions: questions,
		}
	}
}

// doorWhoOf is who the grant's population j is, in the words of the row it
// lands in with that population alone in it, and what that row asks of its
// owners, as whoOf is for AWS.
func (p *placed) doorWhoOf(j int, d door) (*Sentence, []Question) {
	pop := p.placement.Populations[j]
	alone := *p
	alone.placement.Populations = []ring.Population{pop}
	r := row{place: pop.Place, state: pop.State, grants: []*placed{&alone}}
	var questions []Question
	for _, q := range r.questions() {
		asked := stripped(questionWords(q))
		questions = append(questions, Question{Declaration: q.Declaration(), Sentence: plain(asked), Spans: asked})
	}
	return sentence(doorRowWords(r, d)), questions
}

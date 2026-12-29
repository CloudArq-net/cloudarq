package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/ring"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// The rings as a consumer reads them: through the JSON, so that a build
// whose answer lacks a field fails here on what a reader would see rather
// than on a missing symbol.
type ringsAnswer struct {
	Error    string `json:"error"`
	Document *struct {
		Statements []Statement `json:"statements"`
	} `json:"document"`
	Headline *struct {
		Sentence string `json:"sentence"`
		Spans    []Span `json:"spans"`
	} `json:"headline"`
	Rings        []Row         `json:"rings"`
	Beside       []Row         `json:"beside"`
	Refused      *Listing      `json:"refused"`
	Nobody       *Listing      `json:"nobody"`
	Declarations *Declarations `json:"declarations"`
	Bounds       *Bounds       `json:"bounds"`
	Remarks      []string      `json:"remarks"`
	Grants       []struct {
		Number         int          `json:"number"`
		Effect         string       `json:"effect"`
		Empty          bool         `json:"empty"`
		Placement      []string     `json:"placement"`
		PlacementState string       `json:"placementState"`
		Populations    []Population `json:"populations"`
		Terms          [][]Claim    `json:"terms"`
		Sentence       string       `json:"sentence"`
		Witness        string       `json:"witness"`
	} `json:"grants"`
}

func ringsOf(t *testing.T, answer []byte) ringsAnswer {
	t.Helper()
	var a ringsAnswer
	if err := json.Unmarshal(answer, &a); err != nil {
		t.Fatalf("the answer is not JSON: %v", err)
	}
	return a
}

const ringsDir = "../../testdata/rings"

// ringsCase is a case of testdata/rings: its document and its declaration.
func ringsCase(t *testing.T, name string) (doc, owners []byte) {
	t.Helper()
	doc, err := os.ReadFile(filepath.Join(ringsDir, name, "aws.json"))
	if err != nil {
		t.Fatal(err)
	}
	owners, err = os.ReadFile(filepath.Join(ringsDir, name, "owners.txt"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	return doc, owners
}

// ringsCases is every case under testdata/rings, by name.
func ringsCases(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(ringsDir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			names = append(names, e.Name())
		}
	}
	if len(names) < 40 {
		t.Fatalf("%d cases under %s; the tests would examine too little", len(names), ringsDir)
	}
	return names
}

var ringOrder = []string{"anyone", "platform", "outsider", "yours", "people"}

// TestTheDefaultDocument: case 01 is the document the README shows, and its
// headline is "Anyone on GitHub can assume this role.": the platform is
// where the accounts are, github.com, not the product that mints the token.
// Its rings are a platform reached exactly and a named outsider, with no
// Unknown; declaring acme moves the pinned statement to the user's own
// pipelines and leaves the prefix where it was, which is what declaring can
// do and what it cannot; and acme spelt in another case declares nobody,
// since GitHub's names compare exactly, and leaves the outsider's place
// unknown, since whether Acme and acme are one owner the census does not
// say.
func TestTheDefaultDocument(t *testing.T) {
	doc, _ := ringsCase(t, "01-branch-pin-and-owner-prefix")
	type want struct {
		grants   map[string][]int
		sentence map[string]string
		declared []string
		// unknown is the ring, and the grant placed in it, that is not
		// exact; "" and 0 where every ring and grant is.
		unknown      string
		unknownGrant int
	}
	for owners, w := range map[string]want{
		"": {
			grants: map[string][]int{"platform": {2}, "outsider": {1}},
			sentence: map[string]string{
				"platform": "Anyone on GitHub can assume this role; no condition confines its tokens to one owner.",
				"outsider": "github:acme can assume this role and is not declared as yours.",
			},
			declared: []string{},
		},
		"github:acme\n": {
			grants: map[string][]int{"platform": {2}, "yours": {1}},
			sentence: map[string]string{
				"yours":    "github:acme, declared as yours, can assume this role.",
				"outsider": "No grant is placed with a named outsider.",
			},
			declared: []string{"github:acme"},
		},
		"github:Acme\n": {
			grants:       map[string][]int{"platform": {2}, "outsider": {1}},
			sentence:     map[string]string{"outsider": "github:acme could assume this role and is not declared as yours."},
			declared:     []string{"github:Acme"},
			unknown:      "outsider",
			unknownGrant: 1,
		},
	} {
		a := ringsOf(t, AdmitsFor(doc, []byte(owners)))
		if a.Headline == nil || a.Headline.Sentence != "Anyone on GitHub can assume this role." {
			t.Errorf("declaring %q: headline %+v", owners, a.Headline)
		}
		if len(a.Rings) != len(ringOrder) || len(a.Beside) != 0 {
			t.Fatalf("declaring %q: %d rings and %d lines", owners, len(a.Rings), len(a.Beside))
		}
		for i, r := range a.Rings {
			state := "exact"
			if r.Place == w.unknown {
				state = "unknown"
			}
			if r.Place != ringOrder[i] || r.State != state || !slices.Equal(r.GrantNumbers, append([]int{}, w.grants[r.Place]...)) {
				t.Errorf("declaring %q: ring %d is %+v", owners, i, r)
			}
			if want, ok := w.sentence[r.Place]; ok && r.Sentence != want {
				t.Errorf("declaring %q: %s says %q, want %q", owners, r.Place, r.Sentence, want)
			}
		}
		if a.Rings[1].Label != "Anyone on GitHub" {
			t.Errorf("declaring %q: the platform ring is labelled %q", owners, a.Rings[1].Label)
		}
		if a.Declarations == nil || !slices.Equal(a.Declarations.Normalised, w.declared) || len(a.Declarations.RefusedLines) != 0 {
			t.Errorf("declaring %q: echoed %+v", owners, a.Declarations)
		}
		for _, g := range a.Grants {
			if g.Number == w.unknownGrant {
				if g.PlacementState != "unknown" {
					t.Errorf("declaring %q: grant %d is %s, want unknown: whether the name declared is the one pinned is not known", owners, g.Number, g.PlacementState)
				}
				continue
			}
			if g.PlacementState != "exact" {
				t.Errorf("declaring %q: grant %d is %s, want exact: the rings carry no other Unknown", owners, g.Number, g.PlacementState)
			}
		}
	}
}

// takesItWhole is what the sentence of an Allow says where a Deny of its policy
// refuses all it admits.
const takesItWhole = "refuses every request this grant admits"

// TestEveryAnswerCarriesTheRings holds the shape of every answer the corpus
// and the rings cases produce, with and without a declaration: the five
// rings in order and no other, each exact or unknown; each grant in exactly
// the rows its placement names, by number and in order; a line only when
// it holds a grant; the refusals and the grants that admit nobody listed
// and in no row; the three bounds; the declaration echoed; and a headline.
// A document that holds no statement, case 52, carries the headline and
// nothing after it: nothing was read to place in a ring, so no ring is
// printed, exact or otherwise.
func TestEveryAnswerCarriesTheRings(t *testing.T) {
	docs := corpus(t)
	declared := map[string][]byte{}
	for _, name := range ringsCases(t) {
		doc, owners := ringsCase(t, name)
		docs[name] = doc
		declared[name] = owners
	}
	examined, lines, listed, unread := 0, 0, 0, 0
	for name, doc := range docs {
		for _, owners := range [][]byte{nil, declared[name], []byte("github:acme\naws:111122223333\ngitlab:x\n")} {
			a := ringsOf(t, AdmitsFor(doc, owners))
			if a.Error != "" {
				if a.Rings != nil || a.Headline != nil || a.Bounds != nil || a.Declarations != nil {
					t.Errorf("%s: an answer that read no document carries rings: %+v", name, a)
				}
				continue
			}
			if len(a.Document.Statements) == 0 {
				unread++
				if a.Headline == nil || a.Rings != nil || a.Beside != nil || a.Refused != nil || a.Nobody != nil || a.Declarations != nil || a.Bounds != nil {
					t.Errorf("%s: an answer that read no statement has headline %+v, rings %+v, lines %+v, refused %+v, nobody %+v, owners %+v, bounds %+v", name, a.Headline, a.Rings, a.Beside, a.Refused, a.Nobody, a.Declarations, a.Bounds)
				}
				continue
			}
			examined++
			if len(a.Rings) != len(ringOrder) || a.Headline == nil || a.Headline.Sentence == "" || a.Declarations == nil {
				t.Fatalf("%s: rings %+v, headline %+v, owners %+v", name, a.Rings, a.Headline, a.Declarations)
			}
			in := map[int][]string{}
			for i, r := range append(append([]Row{}, a.Rings...), a.Beside...) {
				if i < len(ringOrder) && r.Place != ringOrder[i] {
					t.Errorf("%s: ring %d is %q", name, i, r.Place)
				}
				if i >= len(ringOrder) && (len(r.GrantNumbers) == 0 || r.Place != "saml" && r.Place != "service") {
					t.Errorf("%s: a line %+v", name, r)
				}
				if !slices.IsSorted(r.GrantNumbers) || r.Label == "" || r.Sentence == "" || plain(r.Spans) != r.Sentence {
					t.Errorf("%s: row %+v", name, r)
				}
				if r.State != "exact" && r.State != "unknown" {
					t.Errorf("%s: row %s in state %q", name, r.Place, r.State)
				}
				for _, n := range r.GrantNumbers {
					in[n] = append(in[n], r.Place)
				}
			}
			lines += len(a.Beside)
			for _, l := range []struct {
				listing *Listing
				place   string
			}{{a.Refused, "refused"}, {a.Nobody, "nobody"}} {
				if l.listing == nil {
					continue
				}
				listed++
				for _, n := range l.listing.GrantNumbers {
					in[n] = append(in[n], l.place)
				}
			}
			for _, g := range a.Grants {
				if !slices.Equal(in[g.Number], g.Placement) {
					t.Errorf("%s: grant %d is placed %v and listed in %v", name, g.Number, g.Placement, in[g.Number])
				}
				// an Allow a Deny of the policy takes whole admits what its terms say
				// and lets nobody in, and its sentence names the Deny
				taken := g.Effect == "Allow" && !g.Empty && strings.Contains(g.Sentence, takesItWhole)
				if slices.Equal(g.Placement, []string{"nobody"}) && !taken && g.Witness != "" {
					t.Errorf("%s: grant %d admits nobody, and offers a token it admits: %s", name, g.Number, g.Witness)
				}
				switch {
				case g.Effect == "Deny" || g.Empty:
					outcome := map[bool]string{true: "refused", false: "nobody"}[g.Effect == "Deny"]
					if !slices.Equal(g.Placement, []string{outcome}) || g.PlacementState != "" || g.Populations != nil {
						t.Errorf("%s: grant %d, %s and empty %v, is placed %v %q %v", name, g.Number, g.Effect, g.Empty, g.Placement, g.PlacementState, g.Populations)
					}
				case slices.Equal(g.Placement, []string{"nobody"}) && subjectHoldsAWildcard(g.Terms):
					if g.PlacementState != "" || g.Populations != nil {
						t.Errorf("%s: grant %d admits nobody GitHub mints a token to, and is placed %v %q %v", name, g.Number, g.Placement, g.PlacementState, g.Populations)
					}
					if !strings.HasSuffix(g.Sentence, " "+noRepositoryHasIt) {
						t.Errorf("%s: grant %d admits nobody GitHub mints a token to, and its sentence %q does not say why", name, g.Number, g.Sentence)
					}
				case taken:
					if !slices.Equal(g.Placement, []string{"nobody"}) || g.PlacementState != "" || g.Populations != nil {
						t.Errorf("%s: grant %d is refused whole by a Deny, and is placed %v %q %v", name, g.Number, g.Placement, g.PlacementState, g.Populations)
					}
				case len(g.Placement) == 0 || slices.Contains(g.Placement, "refused") || slices.Contains(g.Placement, "nobody") || g.PlacementState == "" || len(g.Populations) == 0:
					t.Errorf("%s: grant %d admits someone and is placed %v %q %v", name, g.Number, g.Placement, g.PlacementState, g.Populations)
				case strings.Contains(g.Sentence, noRepositoryHasIt):
					t.Errorf("%s: grant %d is placed %v, and its sentence %q says no token has its sub", name, g.Number, g.Placement, g.Sentence)
				}
			}
			if a.Bounds == nil || !inBoundsOrder(a.Bounds.Items) || a.Bounds.Sentence == "" {
				t.Errorf("%s: bounds %+v", name, a.Bounds)
			}
		}
	}
	if examined < 100 || lines == 0 || listed == 0 || unread == 0 {
		t.Fatalf("%d answers, %d lines, %d listings and %d answers with no statement examined; the corpus did not reach every part", examined, lines, listed, unread)
	}
	t.Logf("%d answers, %d lines beside the rings, %d listings of grants in no ring, %d answers with no statement", examined, lines, listed, unread)
}

// TestTheHeadlineNeverOmitsALine holds the headline to the populations
// nobody read, over every answer: a line beside the rings that holds a
// grant is named in the headline, "only" is said of nothing but a role
// whose one way in is one subject, which the headline quotes, and the
// sentence for an empty set of rings is said exactly when no ring outside
// the user is reached, no line holds a grant, no row reached is unknown
// and the document holds a statement to have read.
func TestTheHeadlineNeverOmitsALine(t *testing.T) {
	docs := corpus(t)
	for _, name := range ringsCases(t) {
		docs[name], _ = ringsCase(t, name)
	}
	const empty = "Nothing outside your company can assume this role."
	saidEmpty, saidLines, saidOnly := 0, 0, 0
	for name, doc := range docs {
		for _, owners := range [][]byte{nil, []byte("saml:arn:aws:iam::123456789012:saml-provider/VendorSSO\ngithub:acme\n")} {
			answer := AdmitsFor(doc, owners)
			a := ringsOf(t, answer)
			if a.Error != "" {
				continue
			}
			h := a.Headline.Sentence
			if len(strings.Fields(h)) > 14 {
				t.Errorf("%s: the headline is %d words: %q", name, len(strings.Fields(h)), h)
			}
			if strings.Contains(" "+strings.ToLower(h)+" ", " only ") {
				if subject, _, _ := whyNotOnly(answerOf(t, answer)); h != subject {
					t.Errorf("%s: the headline says only: %q", name, h)
				}
				saidOnly++
			}
			// a line is named by its class beside a ring, and by its own
			// population when it is the headline's whole subject
			for _, l := range a.Beside {
				saidLines++
				if class := map[string]string{"saml": "SAML", "service": "cloud service"}[l.Place]; !strings.Contains(h, class) && !strings.HasPrefix(h, l.Spans[0].Text) {
					t.Errorf("%s: the headline %q omits the line %s, %q", name, h, l.Place, l.Sentence)
				}
			}
			outside, unknown := false, false
			for _, r := range a.Rings {
				outside = outside || len(r.GrantNumbers) > 0 && slices.Contains(ringOrder[:3], r.Place)
				unknown = unknown || len(r.GrantNumbers) > 0 && r.State == "unknown"
			}
			if wantEmpty := !outside && len(a.Beside) == 0 && !unknown && len(a.Grants) > 0; (h == empty) != wantEmpty {
				t.Errorf("%s: headline %q; outside %v, lines %d, unknown %v", name, h, outside, len(a.Beside), unknown)
			}
			if h == empty {
				saidEmpty++
			}
		}
	}
	if saidEmpty == 0 || saidLines == 0 || saidOnly == 0 {
		t.Fatalf("the empty-rings sentence was said %d times, lines named %d times and a subject quoted %d times; the rule went unexamined", saidEmpty, saidLines, saidOnly)
	}
}

// TestAGrantSaysNoMoreThanItsRing: a grant's own sentence and the rings
// are printed on one screen, so they must not disagree about who gets in.
// A grant the rings place anywhere but Anyone admits nobody without an
// account, and its sentence must not say it admits anonymous principals:
// AWS requires credentials of whoever calls sts:AssumeRole ("You must
// call this API using active credentials", rings case 10).
func TestAGrantSaysNoMoreThanItsRing(t *testing.T) {
	docs := corpus(t)
	for _, name := range ringsCases(t) {
		docs[name], _ = ringsCase(t, name)
	}
	examined := 0
	for name, doc := range docs {
		a := AnswerOf(doc)
		for _, g := range a.Grants {
			if slices.Contains(g.Placement, "anyone") || g.Empty || g.Effect == "Deny" {
				continue
			}
			examined++
			if strings.Contains(g.Sentence, "anonymous") {
				t.Errorf("%s: grant %d is placed %v and says %q", name, g.Number, g.Placement, g.Sentence)
			}
		}
	}
	if examined < 100 {
		t.Fatalf("%d grants examined; the corpus did not load", examined)
	}
}

// TestAnEmptyRingSaysOnlyWhereGrantsAreNot holds two rules over every
// answer the corpus and the rings cases give. A ring no grant is placed in
// says so and no more: never that a grant admits someone, or that someone
// can assume the role. And the ring of anyone is unknown whenever a grant's
// population is one whose members are not read, a SAML provider's sign-ins
// or a service's callers: who a SAML provider signs in, and who can make a
// service act, is not read, so nothing read rules out people with no
// account anywhere. A provider declared as the user's is one too: the
// declaration says whose it is, not whom it signs in.
func TestAnEmptyRingSaysOnlyWhereGrantsAreNot(t *testing.T) {
	docs := corpus(t)
	declared := map[string][]byte{}
	for _, name := range ringsCases(t) {
		docs[name], declared[name] = ringsCase(t, name)
	}
	// two providers, declared one at a time and together
	twoProviders := []byte(`{"Version":"2012-10-17","Statement":[{"Sid":"TwoProviders","Effect":"Allow","Principal":{"Federated":["arn:aws:iam::123456789012:saml-provider/CorpA","arn:aws:iam::123456789012:saml-provider/CorpB"]},"Action":"sts:AssumeRoleWithSAML","Condition":{"StringEquals":{"SAML:aud":"https://signin.aws.amazon.com/saml"}}}]}`)
	for name, owners := range map[string]string{
		"two providers, one declared":  "saml:arn:aws:iam::123456789012:saml-provider/CorpA\n",
		"two providers, both declared": "saml:arn:aws:iam::123456789012:saml-provider/CorpA\nsaml:arn:aws:iam::123456789012:saml-provider/CorpB\n",
	} {
		docs[name], declared[name] = twoProviders, []byte(owners)
	}
	empty, beside, declaredProviders := 0, 0, 0
	for name, doc := range docs {
		for _, owners := range [][]byte{nil, declared[name]} {
			a := ringsOf(t, AdmitsFor(doc, owners))
			if len(a.Rings) == 0 {
				continue
			}
			for _, r := range a.Rings {
				if len(r.GrantNumbers) > 0 {
					continue
				}
				empty++
				if !strings.HasPrefix(r.Sentence, "No grant ") || strings.Contains(r.Sentence, "admit") || strings.Contains(r.Sentence, "assume") {
					t.Errorf("%s: the empty ring %s says %q", name, r.Place, r.Sentence)
				}
			}
			unread := false
			for _, g := range a.Grants {
				unread = unread || slices.ContainsFunc(g.Populations, func(p Population) bool {
					return slices.Contains([]string{"saml-provider", "account-saml-providers", "service-principal", "any-service", "service-intermediary"}, p.Basis)
				})
			}
			if !unread {
				continue
			}
			beside++
			if slices.ContainsFunc(a.Rings, func(r Row) bool { return r.Place == "people" && len(r.GrantNumbers) > 0 }) {
				declaredProviders++
			}
			if anyone := a.Rings[0]; anyone.Place != "anyone" || anyone.State != "unknown" {
				t.Errorf("%s, declaring %q: beside a population whose members are not read, the ring of anyone is %s %q", name, owners, anyone.State, anyone.Sentence)
			}
		}
	}
	if empty == 0 || beside == 0 || declaredProviders == 0 {
		t.Fatalf("%d empty rings, %d answers with an unread population, %d of them in the ring of your people, examined; all must be positive", empty, beside, declaredProviders)
	}
	t.Logf("%d empty rings, %d answers with an unread population, %d of them in the ring of your people", empty, beside, declaredProviders)
}

// TestAServiceLineLeavesAnyoneUnknown: who can make a service act, or
// receives its session, is not read, and nothing read rules out people with
// no account anywhere, so the ring of anyone is unknown whenever the line of
// cloud services holds a grant, whatever the line's own state. Reading which
// account a service acts for may one day make its line exact; that says
// nothing of who receives the service's session, as a certificate holder
// does from IAM Roles Anywhere. The SAML rule is as it was: a line of
// sign-ins not let in for certain, or the ring of your people, leaves the
// ring unknown. A grant on a platform alone leaves it exact, so the ring's
// state here is the rule's and no default's.
func TestAServiceLineLeavesAnyoneUnknown(t *testing.T) {
	service := trust.IssuerRef(aws.ServiceIssuerPrefix + "rolesanywhere.amazonaws.com")
	const saml = trust.IssuerRef("arn:aws:iam::123456789012:saml-provider/VendorSSO")
	provider := []ring.Owner{{Issuer: saml, Namespace: ring.NamespaceSAML, Scope: ring.ScopeProvider, Value: string(saml)}}
	platform := grantAt(2, aws.AWSPrincipalIssuer, "AWS", ring.Platform, ring.StateExact, nil, ring.Unpinned)
	cases := []struct {
		name   string
		grants []placed
		anyone string
	}{
		{"a service line whose population is exact", []placed{grantAt(1, service, "", ring.Service, ring.StateExact, nil, ring.ServicePrincipal), platform}, "unknown"},
		{"a service line whose population is unknown", []placed{grantAt(1, service, "", ring.Service, ring.StateUnknown, nil, ring.ServicePrincipal), platform}, "unknown"},
		{"a SAML line whose population is unknown", []placed{grantAt(1, saml, "", ring.SAML, ring.StateUnknown, provider, ring.SAMLProvider), platform}, "unknown"},
		{"your people, unknown", []placed{grantAt(1, saml, "", ring.People, ring.StateUnknown, provider, ring.SAMLProvider), platform}, "unknown"},
		{"a platform alone", []placed{platform}, "exact"},
	}
	for _, c := range cases {
		var a Answer
		a.rings(c.grants, nil, ring.Declarations{})
		if anyone := a.Rings[ring.Anyone]; anyone.Place != "anyone" || anyone.State != c.anyone {
			t.Errorf("%s: the ring of anyone is %s %s, want %s", c.name, anyone.Place, anyone.State, c.anyone)
		}
	}
}

// TestADocumentWithNoStatementIsNotClean: a document that holds no
// statement is not a policy IAM holds, so nothing in it can be placed in a
// ring. One that writes a Statement list with nothing in it was read as a
// policy: the headline says who can assume the role is not known, rather
// than the sentence for an empty set of rings, the worst output when it is
// wrong; and no ring is printed, since five empty rings marked exact would
// draw as a role nobody reaches, whatever the headline says, and a
// declaration has nothing to move. One that writes no Statement member at
// all, a truncated paste or no member at all, is not read as a policy
// (given.go): it gets no headline either, only the refusal.
func TestADocumentWithNoStatementIsNotClean(t *testing.T) {
	for _, doc := range []string{`{}`, `{"Version":"2012-10-17","Id":"TruncatedPaste"}`} {
		for _, owners := range []string{"", "github:acme\ngithub:\n"} {
			a := ringsOf(t, AdmitsFor([]byte(doc), []byte(owners)))
			if !strings.Contains(a.Error, "no Statement member, so it is not an IAM trust policy") {
				t.Errorf("%s: error %q", doc, a.Error)
			}
			if a.Headline != nil || a.Rings != nil || a.Beside != nil || a.Refused != nil || a.Nobody != nil || a.Declarations != nil || a.Bounds != nil {
				t.Errorf("%s, declaring %q: headline %+v, rings %+v, lines %+v, refused %+v, nobody %+v, owners %+v, bounds %+v", doc, owners, a.Headline, a.Rings, a.Beside, a.Refused, a.Nobody, a.Declarations, a.Bounds)
			}
		}
	}
	for _, doc := range []string{`{"Statement":[]}`, `{"Version":"2012-10-17","Statement":[]}`} {
		for _, owners := range []string{"", "github:acme\ngithub:\n"} {
			a := ringsOf(t, AdmitsFor([]byte(doc), []byte(owners)))
			if a.Error != "" || a.Headline == nil {
				t.Fatalf("%s: %+v", doc, a)
			}
			if h := a.Headline.Sentence; h != "The document holds no statement, so who can assume this role is not known." {
				t.Errorf("%s: headline %q", doc, h)
			}
			if !slices.ContainsFunc(a.Headline.Spans, func(s Span) bool { return s.Mark == "unknown" }) || slices.ContainsFunc(a.Headline.Spans, func(s Span) bool { return s.Mark == "exact" }) {
				t.Errorf("%s: the headline is marked %+v", doc, a.Headline.Spans)
			}
			if a.Rings != nil || a.Beside != nil || a.Refused != nil || a.Nobody != nil || a.Declarations != nil || a.Bounds != nil {
				t.Errorf("%s, declaring %q: rings %+v, lines %+v, refused %+v, nobody %+v, owners %+v, bounds %+v", doc, owners, a.Rings, a.Beside, a.Refused, a.Nobody, a.Declarations, a.Bounds)
			}
		}
	}
	// a document whose one statement admits nobody holds a statement, and
	// its rings are the finding
	if a := ringsOf(t, Admits([]byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRole"}]}`))); a.Headline.Sentence != "Nothing outside your company can assume this role." {
		t.Errorf("a lone Deny: headline %q", a.Headline.Sentence)
	}
}

// TestTheTokenOfADocumentWithNoStatementIsNotAnswered: the explanation of a
// document whose Statement list holds no statement says what the answer
// says, that it is not known, as its result and its heading, and carries
// no grant, no bounds and no declaration, as the answer carries none. The
// token is still read. The explanation of a document that writes no
// Statement member says what the answer says, that it is not a trust
// policy, and carries no result.
func TestTheTokenOfADocumentWithNoStatementIsNotAnswered(t *testing.T) {
	token := []byte(`{"iss":"https://token.actions.githubusercontent.com","aud":"sts.amazonaws.com","sub":"repo:acme/infra:ref:refs/heads/main"}`)
	for _, doc := range []string{`{}`, `{"Version":"2012-10-17","Id":"TruncatedPaste"}`} {
		for _, owners := range []string{"", "github:acme\ngithub:\n"} {
			var e Explanation
			if err := json.Unmarshal(ExplainFor([]byte(doc), token, []byte(owners)), &e); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(e.Error, "no Statement member, so it is not an IAM trust policy") {
				t.Errorf("%s: error %q", doc, e.Error)
			}
			if e.Result != "" || len(e.Heading) != 0 || len(e.Spans) != 0 || len(e.Grants) != 0 || e.Declarations != nil || e.Bounds != nil {
				t.Errorf("%s, declaring %q: result %q, heading %+v, sentence %+v, %d grants, owners %+v, bounds %+v", doc, owners, e.Result, e.Heading, e.Spans, len(e.Grants), e.Declarations, e.Bounds)
			}
		}
	}
	for _, doc := range []string{`{"Statement":[]}`, `{"Version":"2012-10-17","Statement":[]}`} {
		for _, owners := range []string{"", "github:acme\ngithub:\n"} {
			var e Explanation
			if err := json.Unmarshal(ExplainFor([]byte(doc), token, []byte(owners)), &e); err != nil {
				t.Fatal(err)
			}
			if e.Error != "" || e.Token.Error != "" || e.Token.Claims != 3 {
				t.Fatalf("%s: %+v", doc, e)
			}
			if e.Result != "not known" {
				t.Errorf("%s, declaring %q: result %q", doc, owners, e.Result)
			}
			if h := plain(e.Heading); h != "The document holds no statement, so whether this token is admitted is not known." {
				t.Errorf("%s: heading %q", doc, h)
			}
			if !slices.ContainsFunc(e.Heading, func(s Span) bool { return s.Mark == "unknown" }) || len(e.Spans) != 0 || len(e.Grants) != 0 {
				t.Errorf("%s: heading %+v, sentence %+v, %d grants", doc, e.Heading, e.Spans, len(e.Grants))
			}
			if e.Declarations != nil || e.Bounds != nil {
				t.Errorf("%s, declaring %q: owners %+v, bounds %+v", doc, owners, e.Declarations, e.Bounds)
			}
		}
	}
}

// TestWhatEachRingSays holds the sentence of a row, and the headline, for
// every reason a grant is placed where it is, each on the rings case that
// exhibits it.
func TestWhatEachRingSays(t *testing.T) {
	type row struct{ place, label, state, sentence string }
	cases := []struct {
		name     string
		headline string
		rows     []row
	}{
		{"07-anyone-on-web-identity", "Not ruled out: anyone.", []row{
			{"anyone", "Anyone", "unknown", "Anyone could assume this role: by the engine's reading of AWS's documentation, identity-pool guests may."},
		}},
		{"08-anyone-on-saml-alone", "People any SAML provider in this account signs in can assume this role.", []row{
			{"saml", "SAML sign-ins", "unknown", "People any SAML provider in this account signs in can assume this role."},
			{"anyone", "Anyone", "unknown", anyoneUnreadWords},
		}},
		{"10-anyone-on-assume-role", "Anyone on AWS can assume this role; so can cloud services.", []row{
			{"platform", "Anyone on AWS", "exact", "Anyone on AWS can assume this role; no condition confines callers to one account or organisation."},
			{"service", "Cloud services", "unknown", "Any cloud service can assume this role; which ones, and for whom, is not read."},
		}},
		{"11-cognito-guests", "Not ruled out: anyone.", []row{
			{"anyone", "Anyone", "unknown", "Anyone could assume this role: cognito-identity.amazonaws.com gives tokens to guests and to whoever signs in."},
		}},
		{"12-cognito-authenticated", "Not ruled out: anyone.", []row{
			{"anyone", "Anyone", "unknown", "Anyone could assume this role: cognito-identity.amazonaws.com gives tokens to guests and to whoever signs in."},
		}},
		{"13-google", "Not ruled out: anyone on Google.", []row{
			{"platform", "Anyone on Google", "unknown", "Anyone on Google could assume this role; which claims name an owner is not recorded."},
		}},
		{"15-facebook", "Not ruled out: anyone.", []row{
			{"anyone", "Anyone", "unknown", "Anyone could assume this role: nothing read shows Facebook requires an account."},
		}},
		{"20-saml-provider-of-a-vendor", "People VendorSSO signs in can assume this role.", []row{
			{"saml", "SAML sign-ins", "unknown", "People VendorSSO signs in can assume this role; who they are is set in VendorSSO."},
			{"anyone", "Anyone", "unknown", anyoneUnreadWords},
		}},
		{"21-service-without-source-account", "sns.amazonaws.com can assume this role.", []row{
			{"service", "Cloud services", "unknown", "sns.amazonaws.com can assume this role; who can make it act is not read."},
			{"anyone", "Anyone", "unknown", anyoneUnreadWords},
		}},
		{"25-eks-cluster", "A named outsider can assume this role.", []row{
			{"outsider", "A named outsider", "exact", "issuer:https://oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE can assume this role and is not declared as yours."},
			{"anyone", "Anyone", "exact", "No grant is placed with people who have no account anywhere."},
		}},
		// the Deny refuses every subject the Allow does not admit, and lets
		// no one in, so the subject is still the one way in
		{"27-deny-for-anyone", "Only tokens whose subject begins repo:acme/ can assume this role.", nil},
		{"28-no-assume-action", "Nothing outside your company can assume this role.", nil},
		// nor does a Deny of every owner but the ones it names leave anyone
		// on the platform, where one of every person but one does
		{"91-deny-for-every-owner-but-one", "Not ruled out: the GitHub owners this policy does not refuse.", []row{
			{"platform", "Anyone on GitHub", "unknown", "The GitHub owners this policy does not refuse could assume this role; whether they can is not proven."},
		}},
		{"92-deny-for-every-organization-but-one", "Not ruled out: the HCP Terraform owners this policy does not refuse.", []row{
			{"platform", "Anyone on HCP Terraform", "unknown", "The HCP Terraform owners this policy does not refuse could assume this role; whether they can is not proven."},
		}},
		{"93-deny-for-every-person-but-one", "Anyone on GitHub can assume this role.", []row{
			{"platform", "Anyone on GitHub", "exact", "Anyone on GitHub can assume this role; no condition confines its tokens to one owner."},
		}},
		{"29-unsurveyed-issuer", "Not ruled out: anyone.", []row{
			{"anyone", "Anyone", "unknown", "Anyone could assume this role: whether ci.example.com requires an account was not surveyed."},
		}},
		{"31-unread-subject", "Not ruled out: anyone on GitHub.", []row{
			{"platform", "Anyone on GitHub", "unknown", "Anyone on GitHub could assume this role; one of its conditions was not read."},
		}},
		{"35-saml-provider-declared", "Your people can assume this role; who they are is set in VendorSSO.", []row{
			{"people", "Your people", "unknown", "People VendorSSO signs in can assume this role; who they are is set in VendorSSO."},
			{"anyone", "Anyone", "unknown", anyoneUnreadWords},
		}},
		{"36-entra-tenants", "Anyone on login.microsoftonline.com can assume this role.", []row{
			{"platform", "Anyone on login.microsoftonline.com", "exact", "Anyone on login.microsoftonline.com can assume this role."},
		}},
		{"38-repository-id-subject", "Only tokens whose subject begins repository_id:456789: can assume this role.", []row{
			{"outsider", "A named outsider", "exact", "Repository 456789 can assume this role and cannot be declared."},
		}},
		{"41-union-of-owners", "A named outsider can assume this role.", []row{
			{"outsider", "A named outsider", "exact", "3 named outsiders can assume this role; none is declared as yours."},
		}},
		{"42-principals-not-modelled", "Not ruled out: anyone.", []row{
			{"anyone", "Anyone", "unknown", "Anyone could assume this role: it trusts a principal whose kind is not read."},
		}},
		{"43-spacelift-account", "Not ruled out: anyone on Spacelift.", []row{
			{"platform", "Anyone on Spacelift", "unknown", "Anyone on Spacelift could assume this role; who can join its tenant is not established."},
		}},
		// the platform is where the tenants hold their accounts, as the
		// census names it, not the product that mints the tokens
		{"44-bitbucket-workspace", "Not ruled out: anyone on Bitbucket.", []row{
			{"platform", "Anyone on Bitbucket", "unknown", "Anyone on Bitbucket could assume this role; who can join its tenant is not established."},
		}},
		{"46-look-alike-hosts", "Not ruled out: anyone.", []row{
			{"anyone", "Anyone", "unknown", "Anyone could assume this role: it trusts a principal whose kind is not read."},
			{"yours", "Your pipelines", "exact", "No grant is confined to owners declared as yours."},
		}},
		// a pattern that may confine a repository's tokens to its owner is
		// not read as confining them to nobody
		{"62-repository-pattern-closing-the-owner", "Not ruled out: anyone on GitHub.", []row{
			{"platform", "Anyone on GitHub", "unknown", "Anyone on GitHub could assume this role; one of its conditions was not read."},
		}},
		// a key AWS documents as multivalued, named twice under operators
		// without a set prefix with no one value meeting both, is not read
		// as admitting nobody
		{"63-amr-named-twice-cognito", "Not ruled out: anyone.", []row{
			{"anyone", "Anyone", "unknown", "Anyone could assume this role: cognito-identity.amazonaws.com gives tokens to guests and to whoever signs in."},
		}},
		{"64-amr-named-twice-entra", "Not ruled out: anyone on login.microsoftonline.com.", []row{
			{"platform", "Anyone on login.microsoftonline.com", "unknown", "Anyone on login.microsoftonline.com could assume this role; who can join its tenant is not established."},
		}},
		// a key read from a claim the issuer's tokens may carry with several
		// values, named twice with no one value meeting both, is not read as
		// admitting nobody
		{"65-aud-named-twice-eks", "A named outsider can assume this role.", []row{
			{"outsider", "A named outsider", "exact", "issuer:https://oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE can assume this role and is not declared as yours."},
			{"anyone", "Anyone", "exact", "No grant is placed with people who have no account anywhere."},
		}},
		{"49-assume-actions-beyond-ascii", "A named outsider can assume this role; SAML and cloud services can; others could.", []row{
			{"anyone", "Anyone", "unknown", "Anyone could assume this role: some credentials it trusts may need no account."},
		}},
		// a service the table lists is a door: whom it acts for is named,
		// who they are is not read, and the ring of anyone is unknown
		// beside it, whatever its conditions name
		{"66-roles-anywhere-documented-policy", "rolesanywhere.amazonaws.com can assume this role.", []row{
			{"service", "Cloud services", "unknown", "rolesanywhere.amazonaws.com can assume this role for workloads holding a certificate; who they are is not read."},
			{"anyone", "Anyone", "unknown", anyoneUnreadWords},
		}},
		{"67-iot-credentials-provider", "credentials.iot.amazonaws.com can assume this role.", []row{
			{"service", "Cloud services", "unknown", "credentials.iot.amazonaws.com can assume this role for devices holding a certificate; who they are is not read."},
			{"anyone", "Anyone", "unknown", anyoneUnreadWords},
		}},
		{"68-ssm-hybrid-activation-role", "ssm.amazonaws.com can assume this role.", []row{
			{"service", "Cloud services", "unknown", "ssm.amazonaws.com can assume this role; who can make it act is not read."},
			{"anyone", "Anyone", "unknown", anyoneUnreadWords},
		}},
		{"69-any-service-face-with-source-account", "Not ruled out: anyone on AWS; cloud services can assume it.", []row{
			{"platform", "Anyone on AWS", "unknown", "Anyone on AWS could assume this role; one of its conditions was not read."},
			{"service", "Cloud services", "unknown", "Any cloud service can assume this role; which ones, and for whom, is not read."},
			{"anyone", "Anyone", "unknown", anyoneUnreadWords},
		}},
		{"70-eks-pod-identity-documented-policy", "pods.eks.amazonaws.com can assume this role.", []row{
			{"service", "Cloud services", "unknown", "pods.eks.amazonaws.com can assume this role for pods of EKS clusters; who they are is not read."},
			{"anyone", "Anyone", "unknown", anyoneUnreadWords},
		}},
		{"71-transfer-family-user-role", "transfer.amazonaws.com can assume this role.", []row{
			{"service", "Cloud services", "unknown", "transfer.amazonaws.com can assume this role; who can make it act is not read."},
			{"anyone", "Anyone", "unknown", anyoneUnreadWords},
		}},
		{"72-ec2-and-ssm-in-one-statement", "2 cloud services can assume this role.", []row{
			{"service", "Cloud services", "unknown", "2 cloud services can assume this role; who can make them act is not read."},
			{"anyone", "Anyone", "unknown", anyoneUnreadWords},
		}},
		{"73-five-services-acting-for-identities-outside-iam", "5 cloud services can assume this role.", []row{
			{"service", "Cloud services", "unknown", "5 cloud services can assume this role; who can make them act is not read."},
			{"anyone", "Anyone", "unknown", anyoneUnreadWords},
		}},
		// a service whose row records other uses names none of them on the
		// line, which says who can make it act is not read
		{"74-ssm-maintenance-window-service-role", "ssm.amazonaws.com can assume this role.", []row{
			{"service", "Cloud services", "unknown", "ssm.amazonaws.com can assume this role; who can make it act is not read."},
			{"anyone", "Anyone", "unknown", anyoneUnreadWords},
		}},
		{"75-ssm-automation-service-role", "ssm.amazonaws.com can assume this role.", []row{
			{"service", "Cloud services", "unknown", "ssm.amazonaws.com can assume this role; who can make it act is not read."},
			{"anyone", "Anyone", "unknown", anyoneUnreadWords},
		}},
		// a held service read with no account is a service like any other,
		// its source conditions holding it to no account read
		{"87-ecs-task-role-documented-policy", "ecs-tasks.amazonaws.com can assume this role.", []row{
			{"service", "Cloud services", "unknown", "ecs-tasks.amazonaws.com can assume this role; who can make it act is not read."},
			{"anyone", "Anyone", "unknown", anyoneUnreadWords},
		}},
	}
	for _, c := range cases {
		doc, owners := ringsCase(t, c.name)
		a := ringsOf(t, AdmitsFor(doc, owners))
		if a.Headline == nil || a.Headline.Sentence != c.headline {
			t.Errorf("%s: headline %+v, want %q", c.name, a.Headline, c.headline)
		}
		for _, want := range c.rows {
			i := slices.IndexFunc(append(append([]Row{}, a.Rings...), a.Beside...), func(r Row) bool { return r.Place == want.place })
			if i < 0 {
				t.Errorf("%s: no row %s", c.name, want.place)
				continue
			}
			got := append(append([]Row{}, a.Rings...), a.Beside...)[i]
			if got.Label != want.label || got.State != want.state || got.Sentence != want.sentence {
				t.Errorf("%s, %s:\n got  %q %s %q\n want %q %s %q", c.name, want.place, got.Label, got.State, got.Sentence, want.label, want.state, want.sentence)
			}
		}
	}
	// a ring reached with a SAML line alone beside it, and a statement whose
	// effect could not be read, which may be a Deny: its ring is not
	// established, so the outsider could, not can, assume the role
	beside := ringsOf(t, Admits([]byte(`{"Version":"2012-10-17","Statement":[
{"Effect":"Allow","Principal":{"Federated":"token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:sub":"repo:acme/infra:ref:refs/heads/main"}}},
{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:saml-provider/VendorSSO"},"Action":"sts:AssumeRoleWithSAML"}]}`)))
	if beside.Headline.Sentence != "A named outsider can assume this role; so can SAML sign-ins." {
		t.Errorf("a ring and a SAML line: %q", beside.Headline.Sentence)
	}
	unread := ringsOf(t, Admits([]byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Maybe","Principal":{"Federated":"token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:sub":"repo:acme/infra:ref:refs/heads/main"}}}]}`)))
	if unread.Headline.Sentence != "Not ruled out: a named outsider." || unread.Rings[2].State != "unknown" || unread.Rings[2].Sentence != "github:acme could assume this role and is not declared as yours." {
		t.Errorf("an effect not read: %q, %+v", unread.Headline.Sentence, unread.Rings[2])
	}
	doc, _ := ringsCase(t, "27-deny-for-anyone")
	if a := ringsOf(t, Admits(doc)); a.Refused == nil || a.Refused.Sentence != "Grants 1 and 2 refuse, so they are in no ring; the rings may be wider than what they leave, never narrower." {
		t.Errorf("27: refused %+v", a.Refused)
	}
	doc, _ = ringsCase(t, "28-no-assume-action")
	if a := ringsOf(t, Admits(doc)); a.Nobody == nil || a.Nobody.Sentence != "Grant 1 admits nobody, so it is in no ring." {
		t.Errorf("28: nobody %+v", a.Nobody)
	}
	doc, _ = ringsCase(t, "11-cognito-guests")
	a := ringsOf(t, Admits(doc))
	// who gets an identity pool's tokens is set in each pool, the audience
	// its tokens carry, and never in the issuer they share; and a pool reads
	// OIDC and SAML sign-ins through the identity providers of its own
	// account, which a pool id does not name
	if len(a.Bounds.Items) != 3 || a.Bounds.Items[1].Bound != "pool-identity-providers" ||
		a.Bounds.Items[1].Sentence != "Whether the identity providers of each identity pool's account exist, and which audiences they accept, can narrow who assumes this role, and was not read." ||
		a.Bounds.Items[2].Bound != "audience-settings" || a.Bounds.Items[2].Issuer != "https://cognito-identity.amazonaws.com" ||
		a.Bounds.Items[2].Sentence != "The settings of each audience this role accepts from cognito-identity.amazonaws.com, such as whether it admits guests, can narrow who assumes this role, and were not read." ||
		!strings.HasSuffix(a.Bounds.Sentence, "the organisation's resource control policies, the identity providers of each identity pool's account and the settings of each audience this role accepts from cognito-identity.amazonaws.com.") {
		t.Errorf("11: bounds %+v", a.Bounds)
	}
}

// inBoundsOrder reports whether an AWS answer's bounds open with the
// organisation's resource control policies and follow the order the rings
// name them in: the calling accounts' service control policies and each
// caller's own policies together or not at all, then this account's
// identity providers, then those of each identity pool's account, then the
// settings of each issuer's audiences, once for each issuer.
func inBoundsOrder(items []Bound) bool {
	order := []string{"resource-control-policies", "service-control-policies", "caller-permissions", "identity-providers", "pool-identity-providers"}
	at, issuers := 0, map[string]bool{}
	for i, b := range items {
		if b.Bound == "audience-settings" {
			if issuers[b.Issuer] || b.Issuer == "" {
				return false
			}
			issuers[b.Issuer], at = true, len(order)
			continue
		}
		next := slices.Index(order[min(at, len(order)):], b.Bound)
		if next < 0 || i == 0 && b.Bound != order[0] {
			return false
		}
		at += next + 1
	}
	callers := slices.ContainsFunc(items, func(b Bound) bool { return b.Bound == "caller-permissions" })
	return len(items) > 0 && callers == slices.ContainsFunc(items, func(b Bound) bool { return b.Bound == "service-control-policies" })
}

// policyOf is a trust policy of the statements given, each a JSON object.
func policyOf(statements ...string) []byte {
	return []byte(`{"Version":"2012-10-17","Statement":[` + strings.Join(statements, ",") + `]}`)
}

// onGitHub is a statement trusting GitHub's issuer under the effect given,
// with the conditions given beside the audience.
func onGitHub(sid, effect, conditions string) string {
	return `{"Sid":"` + sid + `","Effect":"` + effect + `","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"}` + conditions + `}}`
}

// TestEachPopulationHasItsOwnVerb: a row that one grant reaches for certain
// does not lend its "can" to a population another grant placed as unknown.
// What is certain can assume the role and what is not could, each named;
// the ring's state is exact, since it is reached for certain; and the
// headline counts what the label counts, from what is certain to all of it.
func TestEachPopulationHasItsOwnVerb(t *testing.T) {
	google := `{"Sid":"Google","Effect":"Allow","Principal":{"Federated":"accounts.google.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"accounts.google.com:aud":"1234.apps.googleusercontent.com","accounts.google.com:sub":"110169484474386276334"}}}`
	awsAnyone := `{"Sid":"AnyAccount","Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}`
	anyOwner := onGitHub("AnyOwner", "Allow", `,"StringLike":{"token.actions.githubusercontent.com:sub":"repo:acme*"}`)
	acme := onGitHub("Acme", "Allow", `,"StringLike":{"token.actions.githubusercontent.com:sub":"repo:acme/*"}`)
	betaMaybe := onGitHub("BetaMaybe", "Permit", `,"StringLike":{"token.actions.githubusercontent.com:sub":"repo:beta/*"}`)
	subjectUnread := onGitHub("SubjectUnread", "Allow", `,"ForAllValues:StringLike":{"token.actions.githubusercontent.com:sub":"repo:acme/*"}`)
	cases := []struct {
		name, owners, headline string
		doc                    []byte
		place, label, sentence string
	}{
		{"a platform for certain beside one unknown", "", "Anyone on 1-2 platforms can assume this role.", policyOf(anyOwner, google),
			"platform", "Anyone on 2 platforms", "Anyone on GitHub can assume this role; anyone on Google could."},
		// the reason no owner confines the first grant is not the second's,
		// whose condition was not read, so the row gives no reason
		{"one platform for certain and unknown, for two reasons", "", "Anyone on GitHub can assume this role.", policyOf(anyOwner, subjectUnread),
			"platform", "Anyone on GitHub", "Anyone on GitHub can assume this role."},
		{"two platforms for certain beside one unknown", "", "Anyone on 2-3 platforms can assume this role; so can cloud services.", policyOf(anyOwner, google, awsAnyone),
			"platform", "Anyone on 3 platforms", "Anyone on AWS or GitHub can assume this role; anyone on Google could."},
		{"an owner for certain beside one whose effect was not read", "", "A named outsider can assume this role.", policyOf(acme, betaMaybe),
			"outsider", "A named outsider", "github:acme can assume this role, and github:beta could; neither is declared as yours."},
		{"the same owners declared", "github:acme\ngithub:beta", "Nothing outside your company can assume this role.", policyOf(acme, betaMaybe),
			"yours", "Your pipelines", "github:acme, declared as yours, can assume this role, and github:beta could."},
	}
	for _, c := range cases {
		a := ringsOf(t, AdmitsFor(c.doc, []byte(c.owners)))
		if a.Headline == nil || a.Headline.Sentence != c.headline {
			t.Errorf("%s: headline %+v, want %q", c.name, a.Headline, c.headline)
		}
		i := slices.Index(ringOrder, c.place)
		if got := a.Rings[i]; got.Label != c.label || got.State != "exact" || got.Sentence != c.sentence {
			t.Errorf("%s:\n got  %q %s %q\n want %q exact %q", c.name, got.Label, got.State, got.Sentence, c.label, c.sentence)
		}
	}
}

// TestOwnersThatCannotBeDeclaredSaySo: a named outsider the declaration
// grammar has no form for, a repository or an enterprise, says so rather
// than reading as one the reader has only to declare, and a sentence
// starting with one starts with a capital; an owner declared as yours that
// a grant also admits beside an outsider is named with it, and the sentence
// of the empty ring of the reader's own is true beside it.
func TestOwnersThatCannotBeDeclaredSaySo(t *testing.T) {
	cases := []struct {
		name, owners string
		doc          []byte
		want         map[string]string
	}{
		{"a repository by name", "github:beta", policyOf(onGitHub("Repository", "Allow", `,"StringLike":{"token.actions.githubusercontent.com:repository":"acme/infra"}`)),
			map[string]string{"outsider": "Repository acme/infra can assume this role and cannot be declared."}},
		// the repository cannot be declared, and its owner can: declared,
		// the grant is the user's, and the sentence says by whom
		{"a repository by name, its owner declared", "github:acme", policyOf(onGitHub("Repository", "Allow", `,"StringLike":{"token.actions.githubusercontent.com:repository":"acme/infra"}`)),
			map[string]string{"yours": "Repository acme/infra, its owner declared, can assume this role."}},
		{"an enterprise", "", policyOf(onGitHub("Enterprise", "Allow", `,"StringLike":{"token.actions.githubusercontent.com:enterprise_id":"4200000"}`)),
			map[string]string{"outsider": "Enterprise 4200000 can assume this role and cannot be declared."}},
		{"an owner and a repository of it", "", policyOf(onGitHub("OwnerAndRepository", "Allow", `,"StringLike":{"token.actions.githubusercontent.com:sub":"repo:acme/infra:*","token.actions.githubusercontent.com:repository_id":"456789"}`)),
			map[string]string{"outsider": "github:acme and repository 456789 can assume this role; the repository cannot be declared."}},
		{"a declared owner beside an outsider in one pin", "github:acme", policyOf(onGitHub("AcmeOrVendor", "Allow", `,"StringLike":{"token.actions.githubusercontent.com:sub":["repo:acme/*","repo:vendor/*"]}`)),
			map[string]string{
				"outsider": "github:acme and github:vendor can assume this role; github:vendor is not declared as yours.",
				"yours":    "No grant is confined to owners declared as yours.",
			}},
	}
	for _, c := range cases {
		a := ringsOf(t, AdmitsFor(c.doc, []byte(c.owners)))
		for place, want := range c.want {
			if got := a.Rings[slices.Index(ringOrder, place)].Sentence; got != want {
				t.Errorf("%s, %s:\n got  %q\n want %q", c.name, place, got, want)
			}
		}
	}
}

// TestARepositoryAmongTheOwnersIsSaidYoursByItsOwner: a repository is the
// user's by its owner, declared, and no declaration names it, so a
// sentence naming a repository beside an owner declared says of each what
// makes it the user's, and one counting more than two counts the owners
// declared, not the repositories and owners it lists.
func TestARepositoryAmongTheOwnersIsSaidYoursByItsOwner(t *testing.T) {
	repository := func(sid, name string) string {
		return onGitHub(sid, "Allow", `,"StringLike":{"token.actions.githubusercontent.com:repository":"`+name+`"}`)
	}
	subject := func(sid, owner string) string {
		return onGitHub(sid, "Allow", `,"StringLike":{"token.actions.githubusercontent.com:sub":"repo:`+owner+`/x:ref:refs/heads/main"}`)
	}
	for _, c := range []struct {
		name, owners string
		doc          []byte
		want         string
	}{
		{"a repository and another owner declared", "github:acme\ngithub:globex", policyOf(subject("Globex", "globex"), repository("Infra", "acme/infra")),
			"Repository acme/infra, its owner declared, and github:globex, declared as yours, can assume this role."},
		{"three repositories of one owner declared", "github:acme", policyOf(repository("Infra", "acme/infra"), repository("Web", "acme/web"), repository("API", "acme/api")),
			"3 repositories of 1 owner declared as yours can assume this role."},
		{"three repositories of two owners declared", "github:acme\ngithub:globex", policyOf(repository("Infra", "acme/infra"), repository("Web", "acme/web"), repository("X", "globex/x")),
			"3 repositories of 2 owners declared as yours can assume this role."},
		{"two repositories of one owner and another owner declared", "github:acme\ngithub:globex", policyOf(subject("Globex", "globex"), repository("Infra", "acme/infra"), repository("Web", "acme/web")),
			"2 owners declared as yours or their repositories can assume this role."},
		{"a repository of one owner and two owners declared", "github:acme\ngithub:globex\ngithub:initech", policyOf(subject("Globex", "globex"), subject("Initech", "initech"), repository("Infra", "acme/infra")),
			"3 owners declared as yours or their repositories can assume this role."},
		// a name and an id declared apart may be one account: what is
		// counted is the declarations, as the most owners there may be,
		// never two owners
		{"an owner by name and an owner by id, which may be one", "github:acme\ngithub:@123456", policyOf(repository("Infra", "acme/infra"), onGitHub("ID", "Allow", `,"StringLike":{"token.actions.githubusercontent.com:repository_owner_id":"123456"}`), subject("Acme", "acme")),
			"Up to 2 owners declared as yours or their repositories can assume this role."},
		// two repositories of one owner declared: its owner, not theirs
		{"two repositories of one owner declared", "github:acme", policyOf(repository("Infra", "acme/infra"), repository("Web", "acme/web")),
			"Repository acme/infra and repository acme/web, its owner declared, can assume this role."},
		{"two repositories of two owners declared", "github:acme\ngithub:globex", policyOf(repository("Infra", "acme/infra"), repository("X", "globex/x")),
			"Repository acme/infra and repository globex/x, their owners declared, can assume this role."},
	} {
		a := ringsOf(t, AdmitsFor(c.doc, []byte(c.owners)))
		if got := a.Rings[slices.Index(ringOrder, "yours")].Sentence; got != c.want {
			t.Errorf("%s:\n got  %q\n want %q", c.name, got, c.want)
		}
	}
}

// TestARepositorysDeclaredOwnerIsMatched: the owner a grant's repository
// pin is placed yours by is matched by the rule that placed it, so the
// echo never says that the declaration that moved the grant matches no
// owner a grant is pinned to.
func TestARepositorysDeclaredOwnerIsMatched(t *testing.T) {
	doc := []byte(policyOf(onGitHub("Repository", "Allow", `,"StringLike":{"token.actions.githubusercontent.com:repository":"acme/infra"}`)))
	var read struct {
		Declarations *Declarations `json:"declarations"`
	}
	if err := json.Unmarshal(AdmitsFor(doc, []byte("github:acme")), &read); err != nil {
		t.Fatal(err)
	}
	if d := read.Declarations; d == nil || len(d.Unmatched) != 0 {
		t.Errorf("github:acme, beside a grant pinned to acme/infra: the echo is %+v, want nothing unmatched", d)
	}
}

// TestNoRowCountsOrNumbersGrants: a grant is the engine's unit, and a reader
// of the rings needs none, so no row or line sentence counts grants
// or names one by number, over every answer the corpus and the rings cases
// give.
func TestNoRowCountsOrNumbersGrants(t *testing.T) {
	docs := corpus(t)
	for _, name := range ringsCases(t) {
		docs[name], _ = ringsCase(t, name)
	}
	counted := regexp.MustCompile(`\bgrants? \d|\d+ grants\b`)
	rows := 0
	for name, doc := range docs {
		a := ringsOf(t, Admits(doc))
		for _, r := range append(append([]Row{}, a.Rings...), a.Beside...) {
			rows++
			if counted.MatchString(r.Sentence) {
				t.Errorf("%s, %s: %q", name, r.Place, r.Sentence)
			}
		}
	}
	if rows < 400 {
		t.Fatalf("%d rows read; the corpus did not load", rows)
	}
}

// asked is a row's questions as a consumer reads them: the declaration each
// would add, and its sentence.
func asked(t *testing.T, answer []byte, place string) [][2]string {
	t.Helper()
	var a struct {
		Rings, Beside []struct {
			Place     string `json:"place"`
			Questions []struct {
				Declaration string `json:"declaration"`
				Sentence    string `json:"sentence"`
				Spans       []Span `json:"spans"`
			} `json:"questions"`
		}
	}
	if err := json.Unmarshal(answer, &a); err != nil {
		t.Fatal(err)
	}
	var out [][2]string
	for _, r := range append(a.Rings, a.Beside...) {
		if r.Place != place {
			continue
		}
		for _, q := range r.Questions {
			if plain(q.Spans) != q.Sentence {
				t.Errorf("the question %q is not its spans %+v", q.Sentence, q.Spans)
			}
			out = append(out, [2]string{q.Declaration, q.Sentence})
		}
	}
	return out
}

// TestTheQuestionIsTheEngines: the one question the answer asks, is this
// owner yours, names an owner the engine computed, so the engine composes
// it, in words.go, with the declaration that answering it adds. It is asked of every owner a named outsider's row names that the
// declaration grammar has a form for and nobody has, and of every SAML
// provider on its line; never of a repository, an enterprise or an owner
// declared.
func TestTheQuestionIsTheEngines(t *testing.T) {
	doc01, _ := ringsCase(t, "01-branch-pin-and-owner-prefix")
	doc20, _ := ringsCase(t, "20-saml-provider-of-a-vendor")
	doc38, _ := ringsCase(t, "38-repository-id-subject")
	doc41, _ := ringsCase(t, "41-union-of-owners")
	union := policyOf(onGitHub("AcmeOrVendor", "Allow", `,"StringLike":{"token.actions.githubusercontent.com:sub":["repo:acme/*","repo:vendor/*"]}`))
	cases := []struct {
		name   string
		answer []byte
		place  string
		want   [][2]string
	}{
		{"the default document", Admits(doc01), "outsider", [][2]string{{"github:acme", "Is github:acme yours?"}}},
		{"the default document, acme declared", AdmitsFor(doc01, []byte("github:acme")), "outsider", nil},
		{"a vendor's SAML provider", Admits(doc20), "saml", [][2]string{{"saml:arn:aws:iam::123456789012:saml-provider/VendorSSO", "Is VendorSSO yours?"}}},
		{"a repository", Admits(doc38), "outsider", nil},
		{"three owners", Admits(doc41), "outsider", [][2]string{{"github:acme", "Is github:acme yours?"}, {"github:beta", "Is github:beta yours?"}, {"github:gamma", "Is github:gamma yours?"}}},
		{"a declared owner beside an outsider", AdmitsFor(union, []byte("github:acme")), "outsider", [][2]string{{"github:vendor", "Is github:vendor yours?"}}},
	}
	for _, c := range cases {
		if got := asked(t, c.answer, c.place); !slices.Equal(got, c.want) {
			t.Errorf("%s: asked %q, want %q", c.name, got, c.want)
		}
	}
}

// TestTheReadingOfAWSIsCited: the face of "*" is placed at Anyone on the
// engine's reading of two AWS sentences, and the answer carries both,
// quoted as AWS wrote them, beside the row whose sentence says it is a
// reading, so that --explain can cite them without composing a word; a row
// that rests on no such reading cites nothing. A line of cloud services
// holding a service the parser's table of intermediaries lists carries that
// service's sentences, which its words rest on.
// The words over the quotes are the answer's too, and say that the reading
// is the engine's: every renderer prints the same heading, and none writes
// one of its own.
func TestTheReadingOfAWSIsCited(t *testing.T) {
	headings := map[string]string{
		"anyone":  "Anyone rests on the engine's reading of what AWS writes:",
		"service": "Cloud services rests on the engine's reading of what AWS writes:",
	}
	cited := func(answer []byte) []string {
		var a struct {
			Rings  []Row `json:"rings"`
			Beside []Row `json:"beside"`
		}
		if err := json.Unmarshal(answer, &a); err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, r := range append(a.Rings, a.Beside...) {
			if len(r.Citations) == 0 {
				if r.CitationsHeading != "" {
					t.Errorf("a row that cites nothing is headed %q", r.CitationsHeading)
				}
				continue
			}
			if r.CitationsHeading != headings[r.Place] || r.Place == "anyone" && !strings.Contains(r.Sentence, "the engine's reading of AWS's documentation") {
				t.Errorf("the %s row's citations are headed %q under the sentence %q; the heading must say the reading is the engine's, and so must the ring of anyone's sentence", r.Place, r.CitationsHeading, r.Sentence)
			}
			for _, c := range r.Citations {
				out = append(out, c.Quote+" · "+c.Source)
			}
		}
		return out
	}
	sentencesOf := func(services ...string) []string {
		var out []string
		for _, service := range services {
			cites := workloadOrIntermediary(t, service)
			for _, c := range cites {
				out = append(out, c.Quote+" · "+c.Source)
			}
		}
		return out
	}
	const principal = "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html"
	faceOfAnyone := []string{
		"You can use a wildcard (*) to specify all principals in the Principal element of a resource-based policy or in condition keys that support principals. · " + principal,
		"An OIDC federated principal can represent an OIDC IDP in your AWS account, or the 4 built in identity providers: Login with Amazon, Google, Facebook, and Amazon Cognito. · " + principal,
	}
	for name, want := range map[string][]string{
		"07-anyone-on-web-identity":           faceOfAnyone,
		"09-anyone-on-every-sts-action":       faceOfAnyone,
		"66-roles-anywhere-documented-policy": sentencesOf("rolesanywhere.amazonaws.com"),
		"72-ec2-and-ssm-in-one-statement":     sentencesOf("ssm.amazonaws.com"),
		// in the order of the line's grants, which is the engine's
		"73-five-services-acting-for-identities-outside-iam": sentencesOf("credentials.iot.amazonaws.com", "pods.eks.amazonaws.com", "rolesanywhere.amazonaws.com", "ssm.amazonaws.com", "transfer.amazonaws.com"),
	} {
		doc, _ := ringsCase(t, name)
		if got := cited(Admits(doc)); !slices.Equal(got, want) {
			t.Errorf("%s cites %q, want %q", name, got, want)
		}
	}
	for _, name := range []string{"11-cognito-guests", "01-branch-pin-and-owner-prefix", "10-anyone-on-assume-role", "21-service-without-source-account"} {
		doc, _ := ringsCase(t, name)
		if got := cited(Admits(doc)); got != nil {
			t.Errorf("%s rests on no reading of AWS's and cites %q", name, got)
		}
	}
}

// TestAServiceOfSeveralUsesKeepsWhoCanMakeItAct: AWS documents Systems
// Manager and Transfer Family assuming roles for more than the one use the
// table names. A maintenance window's tasks and Automation's runbooks run
// with a role Systems Manager assumes, for whoever names it; Transfer Family
// assumes invocation, logging and execution roles for its servers and
// workflows. On AWS's own trust policies for those roles, and for the uses
// the table names, the line says who can make the service act is not read
// and names no one use, and every note says the use it names is one among
// others and that who can make the service act is not read.
func TestAServiceOfSeveralUsesKeepsWhoCanMakeItAct(t *testing.T) {
	const neutral = " can assume this role; who can make it act is not read."
	for _, c := range []struct{ name, service string }{
		{"68-ssm-hybrid-activation-role", "ssm.amazonaws.com"},
		{"74-ssm-maintenance-window-service-role", "ssm.amazonaws.com"},
		{"75-ssm-automation-service-role", "ssm.amazonaws.com"},
		{"71-transfer-family-user-role", "transfer.amazonaws.com"},
	} {
		doc, _ := ringsCase(t, c.name)
		answer := Admits(doc)
		a := ringsOf(t, answer)
		i := slices.IndexFunc(a.Beside, func(r Row) bool { return r.Place == "service" })
		if i < 0 || a.Beside[i].Sentence != c.service+neutral || a.Beside[i].State != "unknown" {
			t.Errorf("%s: the line of cloud services is %+v, want unknown %q", c.name, a.Beside, c.service+neutral)
		}
		var grants struct {
			Grants []Grant `json:"grants"`
		}
		if err := json.Unmarshal(answer, &grants); err != nil {
			t.Fatal(err)
		}
		notes := 0
		for _, g := range grants.Grants {
			for _, n := range g.Notes {
				if n.Anomaly != "service-principal" {
					continue
				}
				notes++
				if !strings.HasPrefix(n.Message, c.service+" can assume a role for ") || !strings.HasSuffix(n.Message, ", among other uses; who can make it act, or receives its session, is not read") {
					t.Errorf("%s: the note says %q", c.name, n.Message)
				}
			}
		}
		if notes == 0 {
			t.Errorf("%s: no grant carries a note on %s", c.name, c.service)
		}
	}
}

// TestTheLineOfCloudServicesSaysForWhom: a line holding one service the
// parser's table of intermediaries lists, whose row records no other use,
// says for whom, and that who they are is not read, and cites the sentences
// of AWS's it rests on under the heading the rings' readings take; a line
// holding one whose row records other uses, several services, or the face
// of "*", keeps words true of every service and cites the sentences of each
// listed service on it, in the order the line names them, its other uses'
// last. A line of services the table does not list cites nothing.
func TestTheLineOfCloudServicesSaysForWhom(t *testing.T) {
	service := func(sid, name string) string {
		return `{"Sid":"` + sid + `","Effect":"Allow","Principal":{"Service":` + name + `},"Action":"sts:AssumeRole"}`
	}
	sentencesOf := func(names ...string) []Citation {
		var out []Citation
		for _, name := range names {
			for _, c := range workloadOrIntermediary(t, name) {
				out = append(out, Citation{Quote: c.Quote, Source: c.Source})
			}
		}
		return out
	}
	const heading = "Cloud services rests on the engine's reading of what AWS writes:"
	cases := []struct {
		name     string
		doc      []byte
		sentence string
		cited    []Citation
	}{
		{"IAM Roles Anywhere", policyOf(service("A", `"rolesanywhere.amazonaws.com"`)), "rolesanywhere.amazonaws.com can assume this role for workloads holding a certificate; who they are is not read.", sentencesOf("rolesanywhere.amazonaws.com")},
		{"the IoT credentials provider", policyOf(service("A", `"credentials.iot.amazonaws.com"`)), "credentials.iot.amazonaws.com can assume this role for devices holding a certificate; who they are is not read.", sentencesOf("credentials.iot.amazonaws.com")},
		{"Systems Manager", policyOf(service("A", `"ssm.amazonaws.com"`)), "ssm.amazonaws.com can assume this role; who can make it act is not read.", sentencesOf("ssm.amazonaws.com")},
		{"EKS Pod Identity", policyOf(service("A", `"pods.eks.amazonaws.com"`)), "pods.eks.amazonaws.com can assume this role for pods of EKS clusters; who they are is not read.", sentencesOf("pods.eks.amazonaws.com")},
		{"Transfer Family", policyOf(service("A", `"transfer.amazonaws.com"`)), "transfer.amazonaws.com can assume this role; who can make it act is not read.", sentencesOf("transfer.amazonaws.com")},
		{"written in another case", policyOf(service("A", `"RolesAnywhere.amazonaws.com"`)), "rolesanywhere.amazonaws.com can assume this role for workloads holding a certificate; who they are is not read.", sentencesOf("rolesanywhere.amazonaws.com")},
		{"one service twice", policyOf(service("A", `"pods.eks.amazonaws.com"`), service("B", `"Pods.EKS.amazonaws.com"`)), "pods.eks.amazonaws.com can assume this role for pods of EKS clusters; who they are is not read.", sentencesOf("pods.eks.amazonaws.com")},
		{"another service beside one", policyOf(service("A", `["ec2.amazonaws.com", "ssm.amazonaws.com"]`)), "2 cloud services can assume this role; who can make them act is not read.", sentencesOf("ssm.amazonaws.com")},
		// the engine orders grants by what they mean, and the line cites
		// its services in the order of its grants
		{"two beside each other", policyOf(service("A", `"transfer.amazonaws.com"`), service("B", `"rolesanywhere.amazonaws.com"`)), "2 cloud services can assume this role; who can make them act is not read.", sentencesOf("rolesanywhere.amazonaws.com", "transfer.amazonaws.com")},
		{"the face of * beside one", policyOf(`{"Sid":"A","Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"}`, service("B", `"pods.eks.amazonaws.com"`)), "Any cloud service can assume this role; which ones, and for whom, is not read.", sentencesOf("pods.eks.amazonaws.com")},
		{"a service the table does not list", policyOf(service("A", `"sns.amazonaws.com"`)), "sns.amazonaws.com can assume this role; who can make it act is not read.", nil},
		// ECS tasks, a held service, let in by a statement writing no
		// condition rest on IAM's rule on passing alone, which the line says
		// and cites, read with no account as in a scan; beside any other
		// service the line keeps the words true of every service and cites
		// ECS's reading with the others'; in another partition's suffix, or
		// as ECS's own principal, it is a service like any other
		{"ECS tasks with no condition", policyOf(service("A", `"ecs-tasks.amazonaws.com"`)), ecsPassedSentence, ecsPassed},
		{"ECS tasks beside a service the table does not list", policyOf(service("A", `["ecs-tasks.amazonaws.com", "sns.amazonaws.com"]`)), "2 cloud services can assume this role; who can make them act is not read.", ecsPassed},
		{"ECS tasks beside Lambda", policyOf(service("A", `["ecs-tasks.amazonaws.com", "lambda.amazonaws.com"]`)), "2 cloud services can assume this role; who can make them act is not read.", append(sentencesOf("lambda.amazonaws.com"), ecsPassed...)},
		{"ECS tasks beside the face of *", policyOf(`{"Sid":"A","Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"}`, service("B", `"ecs-tasks.amazonaws.com"`)), "Any cloud service can assume this role; which ones, and for whom, is not read.", ecsPassed},
		{"ECS tasks in another partition's suffix", policyOf(service("A", `"ecs-tasks.amazonaws.com.cn"`)), "ecs-tasks.amazonaws.com.cn can assume this role; who can make it act is not read.", nil},
		{"ECS's own principal", policyOf(service("A", `"ecs.amazonaws.com"`)), "ecs.amazonaws.com can assume this role; who can make it act is not read.", nil},
	}
	for _, c := range cases {
		a := ringsOf(t, Admits(c.doc))
		i := slices.IndexFunc(a.Beside, func(r Row) bool { return r.Place == "service" })
		if i < 0 {
			t.Errorf("%s: no line of cloud services", c.name)
			continue
		}
		line := a.Beside[i]
		if line.Sentence != c.sentence || line.State != "unknown" {
			t.Errorf("%s: the line is %s %q, want unknown %q", c.name, line.State, line.Sentence, c.sentence)
		}
		wantHeading := heading
		if c.cited == nil {
			wantHeading = ""
		}
		if line.CitationsHeading != wantHeading || !slices.Equal(line.Citations, c.cited) {
			t.Errorf("%s: the line cites under %q\n%q\nwant under %q\n%q", c.name, line.CitationsHeading, line.Citations, wantHeading, c.cited)
		}
		if a.Rings[0].State != "unknown" {
			t.Errorf("%s: beside a line of cloud services the ring of anyone is %s", c.name, a.Rings[0].State)
		}
	}
}

// TestADeclaredOwnerThatRaisesADoubtIsNotSaidToMoveNothing: an owner that no
// grant is pinned to, whose declaration leaves an outsider not known where
// it is exact without it, is said to have been taken, and what it could not
// be compared with: in the JSON, in the text and in the text of a token's
// answer. One that leaves every outsider exact is still said to move
// nothing.
func TestADeclaredOwnerThatRaisesADoubtIsNotSaidToMoveNothing(t *testing.T) {
	const g, a = "token.actions.githubusercontent.com:", "aws:"
	github := func(equals, like string) string {
		return `{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{` +
			`"StringEquals":{"` + g + `aud":"sts.amazonaws.com"` + equals + `},"StringLike":{` + like + `}}}`
	}
	is := func(claim, value string) string { return `,"` + g + claim + `":"` + value + `"` }
	like := func(claim, value string) string { return `"` + g + claim + `":"` + value + `"` }
	account := func(condition string) string {
		return `{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"sts:AssumeRole","Condition":` + condition + `}`
	}
	const (
		nothing  = "no grant that admits is pinned to it, so declaring it moves nothing"
		taken    = "taken, though no grant that admits is pinned to it: "
		unread   = " was not read, so this owner could not be compared with it, and declaring it leaves the named outsider there not known"
		unreads  = " were not read, so this owner could not be compared with them, and declaring it leaves the named outsiders there not known"
		anyOther = `"` + g + `actor":"a*"},"StringNotLike":{"` + g + `sub":"repo:acme/*"`
	)
	// the other owners a case declares, each with its echo: every case's
	// unmatched owners are exactly its first and these
	others := map[string]map[string]string{
		"an owner pinned by its id, the owner declared by a name alone beside its other case and an id": {"github:ACME@555": nothing},
	}
	for _, c := range []struct {
		name, statements, owner, want string
	}{
		{"a sub", github(is("repository_id", "777"), anyOther), "github:@123456", taken + "what grant 1 may ask of sub" + unread},
		// the repository's name raises a doubt of its own, beside the sub's,
		// and it is the one said
		{"a sub, beside a repository's name", github(is("repository", "evil/infra"), anyOther), "github:@123456",
			taken + "grant 1 is pinned to the repository evil/infra, and whether this owner holds it, its name written in another letter case or not at all, is not known"},
		{"a repository pattern, beside a name", github("", like("sub", "repo:evil/*")+","+like("repository", "evil/*")), "github:acme", taken + "what grant 1 may ask of repository" + unread},
		{"a repository pattern, beside a name and id", github("", like("sub", "repo:evil@999/*")+","+like("repository", "*/infra")), "github:acme", taken + "what grant 1 may ask of repository" + unread},
		{"a name and an id declared, beside a name", github("", like("sub", "repo:evil/*")+","+like("repository", "evil/*")), "github:acme@123456", taken + "what grant 1 may ask of repository" + unread},
		{"a name and an id declared, beside a name and id", github("", like("sub", "repo:evil@999/*")+","+like("repository", "evil/*")), "github:acme@123456", taken + "what grant 1 may ask of repository" + unread},
		{"two claims of three grants", github(is("repository", "evil/infra"), anyOther) + "," + github("", like("sub", "repo:evil/*")+","+like("repository", "evil/*")) + "," + github(is("repository", "evil/site"), anyOther), "github:acme",
			taken + "what grants 1 and 2 may ask of sub and what grant 3 may ask of repository" + unreads},
		{"an organisation", account(`{"StringEqualsIgnoreCase":{"` + a + `PrincipalOrgID":"O-A1B2C3D4E5"}}`), "aws:o-a1b2c3d4e5", taken + "what grant 1 may ask of aws:principalorgid" + unread},
		{"a repository whose owner is declared in another case", github(is("repository", "acme/infra"), like("sub", "repo:acme/*")), "github:ACME",
			"no grant that admits is pinned to it; one is pinned to github:acme, and whether names that differ only in letter case name one owner is not known"},
		{"a name declared in another case, with an id", github("", like("sub", "repo:acme/*")), "github:ACME@123456",
			"no grant that admits is pinned to it; one is pinned to github:acme, and whether names that differ only in letter case name one owner is not known"},
		{"a repository alone, whose owner is declared in another case", github(is("repository", "acme/infra"), like("actor", "a*")), "github:ACME",
			taken + "grant 1 is pinned to the repository acme/infra, and whether this owner holds it, its name written in another letter case or not at all, is not known"},
		// a repository's name carries its owner's name and no id, so an
		// owner declared by its id alone is not compared with it
		{"a repository alone, its owner declared by an id alone", github(is("repository", "acme/infra"), like("actor", "a*")), "github:@123456",
			taken + "grant 1 is pinned to the repository acme/infra, and whether this owner holds it, its name written in another letter case or not at all, is not known"},
		// an owner's name carries no id, and a declaration of an id alone
		// no name, so the two are not compared; the name beside the id
		// would compare them
		{"an owner pinned by its name, the owner declared by an id alone", github("", like("sub", "repo:evil/*")), "github:@123456",
			taken + "grant 1 is pinned to the owner named evil, and whether this owner, declared by its id alone, is that one is not known; declaring its name beside its id, as github:<name>@123456, would settle it"},
		// and the mirror: an owner's id beside a name declared alone, which
		// the id beside the name would compare
		{"an owner pinned by its id, the owner declared by a name alone", github(is("repository_owner_id", "999"), like("sub", "repo:*")), "github:acme",
			taken + "grant 1 is pinned to the owner whose id is 999, and whether this owner, declared by its name alone, is that one is not known; declaring its id beside its name, as github:acme@<id>, would settle it"},
		// the id the subject writes is the owner's, and the name before it
		// may be the one declared, in any letter case the census may make
		// one owner's
		{"an owner pinned by its id beside its own name, the owner declared by that name alone", github("", like("sub", "repo:acme@999/*")), "github:acme",
			taken + "grant 1 is pinned to the owner whose id is 999, and whether this owner, declared by its name alone, is that one is not known; declaring its id beside its name, as github:acme@<id>, would settle it"},
		{"an owner pinned by its id beside its name in another case, the owner declared by a name alone", github("", like("sub", "repo:ACME@999/*")), "github:acme",
			taken + "grant 1 is pinned to the owner whose id is 999, and whether this owner, declared by its name alone, is that one is not known; declaring its id beside its name, as github:acme@<id>, would settle it"},
		// another declaration writes an id beside the name in another letter
		// case, which the census does not say is the same owner's, so the
		// name declared alone is still not compared
		{"an owner pinned by its id, the owner declared by a name alone beside its other case and an id", github(is("repository_owner_id", "999"), like("sub", "repo:*")), "github:acme\ngithub:ACME@555",
			taken + "grant 1 is pinned to the owner whose id is 999, and whether this owner, declared by its name alone, is that one is not known; declaring its id beside its name, as github:acme@<id>, would settle it"},
		// a claim not read beside the owner leaves it unknown whichever
		// form is declared, so declaring both is not said to settle it
		{"an owner pinned by its name beside an id not read, the owner declared by an id alone", strings.Replace(github("", like("sub", "repo:evil/*")), `}}}`, `},"NumericEquals":{"`+g+`repository_owner_id":"123456"}}}`, 1), "github:@123456",
			taken + "grant 1 is pinned to the owner named evil, and whether this owner, declared by its id alone, is that one is not known; what grant 1 may ask of repository_owner_id" + unread},
		{"an owner pinned by its id beside a repository not read, the owner declared by a name alone", strings.Replace(github(is("repository_owner_id", "999"), like("sub", "repo:*")), `}}}`, `},"StringEqualsIgnoreCase":{"`+g+`repository":"evil/x"}}}`, 1), "github:acme",
			taken + "grant 1 is pinned to the owner whose id is 999, and whether this owner, declared by its name alone, is that one is not known; what grant 1 may ask of repository" + unread},
		// the two doubts on two grants: declaring the name beside the id
		// settles the grant that pins the owner, and not the claim the
		// other leaves unread, so what it settles is named
		{"an owner pinned by its name on one grant, a claim unread on another, the owner declared by an id alone", github(is("repository_id", "777"), anyOther) + "," + github("", like("sub", "repo:evil/*")), "github:@123456",
			taken + "grant 2 is pinned to the owner named evil, and whether this owner, declared by its id alone, is that one is not known; declaring its name beside its id, as github:<name>@123456, would settle grant 2; what grant 1 may ask of sub" + unread},
		{"an id that is compared and differs", github(is("repository_owner_id", "999"), like("sub", "repo:evil/*")+","+like("repository", "evil/*")), "github:@123456", nothing},
		// the declaration's name leads the repository's, and its id is not
		// the one the grant pins beside it, so the grant is an outsider's
		{"a repository whose owner's id is not the one declared", `{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{` +
			`"StringEquals":{"` + g + `aud":"sts.amazonaws.com"` + is("repository", "acme/infra") + is("repository_owner_id", "999") + `}}}`, "github:acme@123456", nothing},
		{"a claim no value of which holds an id", github(is("repository_id", "777"), like("repository", "evil/*")), "github:@123456", nothing},
		{"an owner of another namespace", github(is("repository", "evil/infra"), anyOther), "aws:111122223333", nothing},
	} {
		doc := []byte(`{"Version":"2012-10-17","Statement":[` + c.statements + `]}`)
		// the owner whose echo is held is the first declared
		first, _, _ := strings.Cut(c.owner, "\n")
		for _, answer := range [][]byte{
			AdmitsFor(doc, []byte(c.owner)),
			ExplainFor(doc, []byte(`{"iss":"https://token.actions.githubusercontent.com","sub":"x"}`), []byte(c.owner)),
		} {
			var read struct {
				Declarations *Declarations `json:"declarations"`
			}
			if err := json.Unmarshal(answer, &read); err != nil {
				t.Fatal(err)
			}
			want := map[string]string{first: c.want}
			for declared, sentence := range others[c.name] {
				want[declared] = sentence
			}
			got := map[string]string{}
			if d := read.Declarations; d != nil {
				for _, u := range d.Unmatched {
					got[u.Declaration] = u.Sentence
				}
			}
			if d := read.Declarations; d == nil || len(d.Unmatched) != len(want) || !maps.Equal(got, want) {
				t.Errorf("%s: the echo is\n%+v\nwant exactly these unmatched,\n%v", c.name, d, want)
			}
		}
		if text := AnswerFor(doc, []byte(c.owner)).Text(Options{}); !strings.Contains(text, "\nowner unmatched  "+first+" · "+c.want+"\n") {
			t.Errorf("%s: the text does not say %q:\n%s", c.name, c.want, text)
		}
	}
}

// TestAnAccountBesideAnOrganizationDeclaredIsNotKnown: a trust policy
// alone never says whether an account is in an AWS Organization, so an
// account pinned beside an Organization declared, and an Organization
// pinned beside an account declared, is a named outsider, not known; and
// the owner declared is echoed with words saying the Organization's
// members were not read: in the JSON, and in the text.
func TestAnAccountBesideAnOrganizationDeclaredIsNotKnown(t *testing.T) {
	const (
		taken   = "taken, though no grant that admits is pinned to it: "
		unread  = ", and the AWS Organization's members were not read, so this owner could not be compared with it, and declaring it leaves the named outsider there not known"
		unreads = ", and the AWS Organizations' members were not read, so this owner could not be compared with them, and declaring it leaves the named outsiders there not known"
	)
	account := func(id string) string {
		return `{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::` + id + `:root"},"Action":"sts:AssumeRole"}`
	}
	org := func(id string) string {
		return `{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:PrincipalOrgID":"` + id + `"}}}`
	}
	for _, c := range []struct {
		name, statements, owner string
		places                  [][]string
		want                    string
	}{
		{"an account beside an Organization declared", account("111122223333"), "aws:o-a1b2c3d4e5",
			[][]string{{"outsider unknown"}}, taken + "grant 1 is pinned to aws:111122223333" + unread},
		{"an Organization beside an account declared", org("o-a1b2c3d4e5"), "aws:111122223333",
			[][]string{{"outsider unknown"}}, taken + "grant 1 is pinned to aws:o-a1b2c3d4e5" + unread},
		{"two Organizations beside an account declared", org("o-a1b2c3d4e5") + "," + org("o-exampleorgid"), "aws:111122223333",
			[][]string{{"outsider unknown"}, {"outsider unknown"}},
			taken + "grant 1 is pinned to aws:o-a1b2c3d4e5 and grant 2 is pinned to aws:o-exampleorgid" + unreads},
	} {
		doc := []byte(`{"Version":"2012-10-17","Statement":[` + c.statements + `]}`)
		a := AnswerFor(doc, []byte(c.owner))
		if got := placesStated(a); !slices.EqualFunc(got, c.places, slices.Equal) {
			t.Errorf("%s: placed %v, want %v", c.name, got, c.places)
		}
		var read struct {
			Declarations *Declarations `json:"declarations"`
		}
		if err := json.Unmarshal(AdmitsFor(doc, []byte(c.owner)), &read); err != nil {
			t.Fatal(err)
		}
		if d := read.Declarations; d == nil || len(d.Unmatched) != 1 || d.Unmatched[0].Declaration != c.owner || d.Unmatched[0].Sentence != c.want {
			t.Errorf("%s: the echo is\n%+v\nwant %s unmatched,\n%s", c.name, d, c.owner, c.want)
		}
		if text := a.Text(Options{}); !strings.Contains(text, "\nowner unmatched  "+c.owner+" · "+c.want+"\n") {
			t.Errorf("%s: the text does not say %q:\n%s", c.name, c.want, text)
		}
	}
}

// TestAPatternThatSettlesNoAccountIsNotKnown: a condition on "*" whose
// value or pattern on aws:PrincipalArn, aws:PrincipalAccount or
// aws:PrincipalOrgID settles no account or organisation leaves anyone on
// AWS not known, with the user's own account declared or not, and is never
// said to let anyone on AWS in. AWS gives an account its twelve digits and
// an organisation its id, so a pattern cut before an ARN's account closes,
// one with a wildcard inside the account or before it, one in a case AWS
// does not write an ARN in, and one on the account or the organisation
// itself, each holds callers to accounts it does not name, which may be
// the user's own, or to none. A pattern that runs through the account's
// closing colon stays a named outsider; declared, it is the user's own
// account, whose principals it lets in and whose callers are not read, so
// anyone is not known. The services "*" names stand beside each, but for a
// condition on the organisation, which no service's request meets.
func TestAPatternThatSettlesNoAccountIsNotKnown(t *testing.T) {
	const notKnown = "Not ruled out: anyone on AWS"
	onStar := func(operator, key, value string) []byte {
		return policyOf(`{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole","Condition":{"` + operator + `":{"` + key + `":"` + value + `"}}}`)
	}
	unsettled := []struct{ operator, key, value string }{
		{"StringLike", "aws:PrincipalArn", "arn:aws:iam::111122223333*"},
		{"StringLike", "aws:PrincipalArn", "arn:aws:iam::11112222333?:*"},
		{"StringLike", "aws:PrincipalArn", "arn:*:iam::111122223333:*"},
		{"StringLike", "aws:PrincipalArn", "ARN:AWS:IAM::111122223333:*"},
		{"StringLike", "aws:PrincipalArn", "arn:aws:iam::111122223333*:role/deploy"},
		{"StringEquals", "aws:PrincipalArn", "ARN:AWS:IAM::111122223333:role/deploy"},
		{"StringLike", "aws:PrincipalAccount", "1111*"},
		{"StringLike", "aws:PrincipalAccount", "11112222333?"},
		{"StringEquals", "aws:PrincipalAccount", "1111*"},
		{"StringLike", "aws:PrincipalOrgID", "o-exampleorgi?"},
		{"StringEquals", "aws:PrincipalOrgID", "o-a1b2*"},
	}
	for _, c := range unsettled {
		want, headline := [][]string{{"service unknown"}, {"platform unknown"}}, notKnown+"; cloud services can assume it."
		if c.key == "aws:PrincipalOrgID" {
			want, headline = want[1:], notKnown+"."
		}
		for _, owner := range []string{"", "aws:111122223333", "aws:o-a1b2c3d4e5"} {
			a := AnswerFor(onStar(c.operator, c.key, c.value), []byte(owner))
			if got := placesStated(a); !slices.EqualFunc(got, want, slices.Equal) {
				t.Errorf("%s %s %q, owners %q: placed %v, want %v", c.operator, c.key, c.value, owner, got, want)
			}
			if a.Headline == nil || a.Headline.Sentence != headline {
				t.Errorf("%s %s %q, owners %q: the headline is %+v, want %q", c.operator, c.key, c.value, owner, a.Headline, headline)
			}
		}
	}
	for _, c := range []struct {
		owner, place string
	}{
		{"", "outsider exact"},
		{"aws:111122223333", "anyone unknown"},
	} {
		a := AnswerFor(onStar("StringLike", "aws:PrincipalArn", "arn:aws:iam::111122223333:*"), []byte(c.owner))
		if got, want := placesStated(a), [][]string{{"service unknown"}, {c.place}}; !slices.EqualFunc(got, want, slices.Equal) {
			t.Errorf("an ARN pattern through the account's colon, owners %q: placed %v, want %v", c.owner, got, want)
		}
	}
}

// TestAProviderNotNamedPlainlyIsNotRuledOut: the headline of a role whose
// condition is on a key that may be of the principal's provider or of
// another, since one of the two names is not a plain host and path. The key
// may name nothing, and then the condition refuses every token, so neither
// "Nothing outside your company" nor "Anyone on GitHub can" is said: anyone
// on GitHub is not ruled out, for the audience as for the subject, for one
// condition as for two that no token meets. No finding, no headline and no
// ring is surer than that. Only a role held to an owner declared as the
// reader's says "Nothing outside your company" still: whichever key it is,
// nobody outside gets in.
func TestAProviderNotNamedPlainlyIsNotRuledOut(t *testing.T) {
	const host = "token.actions.githubusercontent.com"
	const subject = "repo:acme/app:ref:refs/heads/main"
	policy := func(provider, condition string) []byte {
		return policyOf(`{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/` + provider + `"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":` + condition + `}`)
	}
	two := func(key string) string {
		return `{"StringEquals":{"` + key + `":"one"},"StringLike":{"` + key + `":"two*"}}`
	}
	type stated struct{ provider, condition, owners, headline, place string }
	check := func(name string, c stated) {
		t.Helper()
		doc := policy(c.provider, c.condition)
		read := AdmitsFor(doc, []byte(c.owners))
		kept := remarkNow(AdmitsFor(doc, nil), c.owners)
		scanned := findingsOf(t, bundleOf(t, nil, testRole{"deploy", string(doc)}), c.owners).Roles[0].Answer
		for reading, b := range map[string][]byte{"read": read, "marked again": kept, "scanned": scanned} {
			a := answerOf(t, b)
			if a.Headline == nil || a.Headline.Sentence != c.headline {
				t.Errorf("%s, %s: the headline is %+v, want %q", name, reading, a.Headline, c.headline)
			}
			want := [][]string{nil}
			if c.place != "" {
				want = [][]string{{c.place}}
			}
			if got := placesStated(a); !slices.EqualFunc(got, want, slices.Equal) {
				t.Errorf("%s, %s: placed %v, want %v", name, reading, got, want)
			}
			if strings.HasPrefix(c.headline, "Not ruled out") {
				for id, w := range rulesRead(t, b) {
					if w.rule != "-" {
						t.Errorf("%s, %s: the way in %s meets %s, surer than the headline", name, reading, id, w.rule)
					}
				}
			}
		}
	}
	const notRuledOut, platform = "Not ruled out: anyone on GitHub.", "platform unknown"
	for spelling, c := range map[string]struct{ provider, key string }{
		"a slash on the principal":        {host + "/", host},
		"a slash on the key":              {host, host + "/"},
		"two slashes on the key":          {host, host + "//"},
		"a scheme on the principal":       {"https://" + host, host},
		"a slash, the host in other case": {strings.ToUpper(host) + "/", host},
		"a dot on the key":                {host, host + "."},
		"two dots on the key":             {host, host + ".."},
		"a port on the key":               {host, host + ":443"},
		"a port against a slash":          {host + "/", host + ":443"},
		"a path of one dot on the key":    {host, host + "/."},
		"a letter escaped on the key":     {host, "%74" + host[1:]},
		"a slash against a dot":           {host + "/", host + "."},
		"a query on the key":              {host, host + "?q"},
		"a fragment on the key":           {host, host + "#f"},
		"a user's name on the key":        {host, "me@" + host},
		"a password on the key":           {host, "me:pw@" + host},
		"a space on the key":              {host, host + " "},
		"a no-break space on the key":     {host, host + "\u00a0"},
		"an escape escaped on the key":    {host, "%2574" + host[1:]},
		"a scheme on the key":             {host, "https://" + host},
	} {
		for form, condition := range map[string]string{
			"aud alone":              `{"StringEquals":{"` + c.key + `:aud":"sts.amazonaws.com"}}`,
			"aud twice":              two(c.key + ":aud"),
			"aud, an absent key met": `{"StringEqualsIfExists":{"` + c.key + `:aud":"sts.amazonaws.com"}}`,
			"sub alone":              `{"StringEquals":{"` + c.key + `:sub":"` + subject + `"}}`,
			"sub twice":              two(c.key + ":sub"),
			"sub with aud":           `{"StringEquals":{"` + c.key + `:sub":"` + subject + `","` + c.key + `:aud":"sts.amazonaws.com"}}`,
		} {
			check(spelling+", "+form, stated{c.provider, condition, "", notRuledOut, platform})
			check(spelling+", "+form+", acme declared", stated{c.provider, condition, "github:acme", notRuledOut, platform})
		}
	}
	const nobody, anyone = "Nothing outside your company can assume this role.", "Anyone on GitHub can assume this role."
	own := `"` + host + `/:sub":"` + subject + `"`
	for name, c := range map[string]stated{
		// a subject on the provider's own key pins, and an audience beside it
		// on another spelling may still refuse every token
		"the own subject beside aud otherwise":              {host + "/", `{"StringEquals":{` + own + `,"` + host + `:aud":"one"}}`, "", "Not ruled out: a named outsider.", "outsider unknown"},
		"the own subject beside aud otherwise, twice":       {host + "/", `{"StringEquals":{` + own + `,"` + host + `:aud":"one"},"StringLike":{"` + host + `:aud":"two*"}}`, "", "Not ruled out: a named outsider.", "outsider unknown"},
		"the same, its owner declared":                      {host + "/", `{"StringEquals":{` + own + `,"` + host + `:aud":"one"},"StringLike":{"` + host + `:aud":"two*"}}`, "github:acme", nobody, "yours exact"},
		"a subject pattern of the owner declared":           {host, `{"StringLike":{"` + host + `:sub":"repo:acme/*"},"StringEquals":{"` + host + `/:aud":"one"}}`, "github:acme", nobody, "yours exact"},
		"a cluster of the reader's, its audience otherwise": {"oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE", `{"StringEquals":{"oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE.:aud":"one"}}`, "issuer:https://oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE", nobody, "yours exact"},
		"a cluster's audience otherwise, twice":             {"oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE/", two("oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE:aud"), "", "Not ruled out: a named outsider.", "outsider unknown"},
		"an issuer nobody surveyed, twice":                  {"idp.example.com/", two("idp.example.com:aud"), "", "Not ruled out: anyone.", "anyone unknown"},
		"the own audience, twice, a slash on both":          {host + "/", two(host + "/:aud"), "", nobody, ""},
		"the own audience, twice, a slash on neither":       {host, two(host + ":aud"), "", nobody, ""},
		"the own audience twice beside sub otherwise":       {host + "/", `{"StringEquals":{"` + host + `/:aud":"one","` + host + `:sub":"x"},"StringLike":{"` + host + `/:aud":"two*"}}`, "", nobody, ""},
		"the own audience, a slash on both":                 {host + "/", `{"StringEquals":{"` + host + `/:aud":"one"}}`, "", anyone, "platform exact"},
		"the own audience under operators nobody reads":     {host, `{"StringEqualsIgnoreCase":{"` + host + `:aud":"one"},"StringNotEqualsIgnoreCase":{"` + host + `:aud":"one"}}`, "", anyone, "platform exact"},
		"another host's audience, twice":                    {host, two("actions.githubusercontent.com:aud"), "", nobody, ""},
		"another host's audience, twice, beside a slash":    {host + "/", two("actions.githubusercontent.com:aud"), "", nobody, ""},
		"another host's audience, twice, beside a dot":      {host + ".", two("actions.githubusercontent.com:aud"), "", "Not ruled out: anyone.", "anyone unknown"},
		"another host's audience, twice, beside a port":     {host + ":443", two("actions.githubusercontent.com:aud"), "", "Not ruled out: anyone.", "anyone unknown"},
		"an address the request comes from":                 {host, `{"IpAddress":{"aws:SourceIp":"203.0.113.7"}}`, "", notRuledOut, platform},
		"a query on the principal, twice":                   {"idp.example.com/a?q", two("idp.example.com/a:aud"), "", "Not ruled out: anyone.", "anyone unknown"},
		"a fragment on the principal, twice":                {"idp.example.com/a#f", two("idp.example.com/a:aud"), "", "Not ruled out: anyone.", "anyone unknown"},
		"a user's name on the principal, twice":             {"me@idp.example.com", two("idp.example.com:aud"), "", "Not ruled out: anyone.", "anyone unknown"},
		"a no-break space on the principal, twice":          {"idp.example.com/a\u00a0", two("idp.example.com/a:aud"), "", "Not ruled out: anyone.", "anyone unknown"},
		"an escape escaped on the principal, twice":         {"idp.example.com/%2561", two("idp.example.com/a:aud"), "", "Not ruled out: anyone.", "anyone unknown"},
		"a dot after a middle segment, twice":               {"idp.example.com/a./b", two("idp.example.com/a/b:aud"), "", "Not ruled out: anyone.", "anyone unknown"},
		"a dot after a middle segment on the key, twice":    {"idp.example.com/a/b", two("idp.example.com/a./b:aud"), "", "Not ruled out: anyone.", "anyone unknown"},
		// a port on one side alone, with a path and without
		"a port on the principal, twice":               {"idp.example.com:8443", two("idp.example.com:aud"), "", "Not ruled out: anyone.", "anyone unknown"},
		"a port on the key, twice":                     {"idp.example.com", two("idp.example.com:8443:aud"), "", "Not ruled out: anyone.", "anyone unknown"},
		"a port before a path on the principal, twice": {"idp.example.com:8443/a", two("idp.example.com/a:aud"), "", "Not ruled out: anyone.", "anyone unknown"},
		"a port before a path on the key, twice":       {"idp.example.com/a", two("idp.example.com:8443/a:aud"), "", "Not ruled out: anyone.", "anyone unknown"},
		"another port, twice":                          {"idp.example.com:8443", two("idp.example.com:9443:aud"), "", "Not ruled out: anyone.", "anyone unknown"},
		"a path of one dot, twice":                     {"idp.example.com", two("idp.example.com/.:aud"), "", "Not ruled out: anyone.", "anyone unknown"},
		"a segment of one dot, twice":                  {"idp.example.com/a/./b", two("idp.example.com/a/b:aud"), "", "Not ruled out: anyone.", "anyone unknown"},
		"a letter escaped, twice":                      {"idp.example.com/%61", two("idp.example.com/a:aud"), "", "Not ruled out: anyone.", "anyone unknown"},
		"two dots after the host, twice":               {"idp.example.com..", two("idp.example.com:aud"), "", "Not ruled out: anyone.", "anyone unknown"},
		"a dot at the end of the path, twice":          {"idp.example.com/a.", two("idp.example.com/a:aud"), "", "Not ruled out: anyone.", "anyone unknown"},
		// the census knows no provider by a name with a dot, a port or a slash
		// doubled, and one it may be is placed no nearer than one nobody knows
		"GitHub's name with a dot":                 {host + ".", `{"StringEquals":{"` + host + `:aud":"one"}}`, "", "Not ruled out: anyone.", "anyone unknown"},
		"GitHub's name with two slashes":           {host + "//", `{"StringEquals":{"` + host + `:aud":"one"}}`, "", "Not ruled out: anyone.", "anyone unknown"},
		"GitHub's name with two slashes, twice":    {host + "//", two(host + ":aud"), "", "Not ruled out: anyone.", "anyone unknown"},
		"GitHub's name with a dot, twice":          {host + ".", two(host + ":aud"), "", "Not ruled out: anyone.", "anyone unknown"},
		"GitHub's name with a dot, acme declared":  {host + ".", `{"StringEquals":{"` + host + `:aud":"one"}}`, "github:acme", "Not ruled out: anyone.", "anyone unknown"},
		"GitHub's name with a dot and a slash":     {host + "./", two(host + ":aud"), "", "Not ruled out: anyone.", "anyone unknown"},
		"GitHub's name with a dot against a slash": {host + ".", two(host + "/:aud"), "", "Not ruled out: anyone.", "anyone unknown"},
		"GitHub's name with a port":                {host + ":443", two(host + ":aud"), "", "Not ruled out: anyone.", "anyone unknown"},
		"GitHub's name with a path of one dot":     {host + "/.", two(host + ":aud"), "", "Not ruled out: anyone.", "anyone unknown"},
		"GitHub's name with a letter escaped":      {"%74" + host[1:], two(host + ":aud"), "", "Not ruled out: anyone.", "anyone unknown"},
		// the census writes no dot at the end of a host, so what a key of
		// that provider's own may name is not known either
		"the own subject beside aud, a dot on both but one":  {host + ".", `{"StringEquals":{"` + host + `.:sub":"` + subject + `","` + host + `:aud":"one"}}`, "", "Not ruled out: anyone.", "anyone unknown"},
		"the own audience, a dot on both":                    {host + ".", `{"StringEquals":{"` + host + `.:aud":"one"}}`, "", "Not ruled out: anyone.", "anyone unknown"},
		"a slash doubled on a cluster's principal":           {"oidc.eks.us-east-1.amazonaws.com/id//EXAMPLED539D4633E53DE1B71EXAMPLE", `{"StringEquals":{"oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE:aud":"one"}}`, "", "Not ruled out: anyone.", "anyone unknown"},
		"a slash doubled on a cluster's principal, twice":    {"oidc.eks.us-east-1.amazonaws.com/id//EXAMPLED539D4633E53DE1B71EXAMPLE", two("oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE:aud"), "", "Not ruled out: anyone.", "anyone unknown"},
		"a slash doubled on a cluster's key":                 {"oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE", `{"StringEquals":{"oidc.eks.us-east-1.amazonaws.com/id//EXAMPLED539D4633E53DE1B71EXAMPLE:aud":"one"}}`, "", "Not ruled out: a named outsider.", "outsider unknown"},
		"a slash doubled on a cluster's key, twice":          {"oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE", two("oidc.eks.us-east-1.amazonaws.com/id//EXAMPLED539D4633E53DE1B71EXAMPLE:aud"), "", "Not ruled out: a named outsider.", "outsider unknown"},
		"a slash doubled in an enterprise's GitHub, twice":   {host + "//acme", two(host + "/acme:aud"), "", "Not ruled out: anyone.", "anyone unknown"},
		"a slash doubled in a path nobody surveyed, twice":   {"idp.example.com/a//b", two("idp.example.com/a/b:aud"), "", "Not ruled out: anyone.", "anyone unknown"},
		"a slash doubled in the key of the same path, twice": {"idp.example.com/a/b", two("idp.example.com/a//b:aud"), "", "Not ruled out: anyone.", "anyone unknown"},
	} {
		check(name, c)
	}
}

// TestASourceKeyPatternIsNeverExact: a pattern on aws:SourceAccount or
// aws:SourceOrgID, the other two of the four keys AWS calls sensitive, is
// never read as placing anyone exactly: on "*", the request's keys are not
// read and leave anyone on AWS not known; on a service, the line of cloud
// services is never exact.
func TestASourceKeyPatternIsNeverExact(t *testing.T) {
	for _, principal := range []string{`{"AWS":"*"}`, `{"Service":"lambda.amazonaws.com"}`} {
		for _, c := range []struct{ key, value string }{
			{"aws:SourceAccount", "1111*"},
			{"aws:SourceAccount", "11112222333?"},
			{"aws:SourceOrgID", "o-a1b2*"},
		} {
			doc := policyOf(`{"Effect":"Allow","Principal":` + principal + `,"Action":"sts:AssumeRole","Condition":{"StringLike":{"` + c.key + `":"` + c.value + `"}}}`)
			for _, owner := range []string{"", "aws:111122223333"} {
				for _, places := range placesStated(AnswerFor(doc, []byte(owner))) {
					for _, place := range places {
						if strings.HasSuffix(place, " exact") {
							t.Errorf("%s with %s %q, owners %q: placed %s", principal, c.key, c.value, owner, place)
						}
					}
				}
			}
		}
	}
}

// TestAnEchoSaysBothDoubtsAnOwnerRaises holds the echo of an owner
// declared in one form alone, beside a grant that pins an owner in the
// other and leaves a claim unread that may name it, to saying both: which
// owner the grant pins, and which claim was not read. Nothing else in the
// answer says the claim went unread for the owner.
func TestAnEchoSaysBothDoubtsAnOwnerRaises(t *testing.T) {
	const (
		byID   = "taken, though no grant that admits is pinned to it: grant 1 is pinned to the owner named acme, and whether this owner, declared by its id alone, is that one is not known; "
		unread = " was not read, so this owner could not be compared with it, and declaring it leaves the named outsider there not known"
	)
	gcp := func(doc, owners []byte) *Declarations { return GCPAnswerFor(doc, owners).Declarations }
	aws := func(doc, owners []byte) *Declarations { return AnswerFor(doc, owners).Declarations }
	for _, c := range []struct {
		path, owner string
		answer      func(doc, owners []byte) *Declarations
		want        string
	}{
		{"policies/17-operator-block-without-keys.json", "github:@123456", aws, byID + "what grant 1 may ask of repository_owner_id" + unread},
		{"providers/15-disabled.json", "github:@123456", gcp, byID + "what grant 1 may ask of repository_owner_id" + unread},
		{"providers/16-deleted.json", "github:@123456", gcp, byID + "what grant 1 may ask of repository_owner_id" + unread},
		{"rings/81-repository-pattern-beside-the-owners/aws.json", "github:acme", aws,
			"taken, though no grant that admits is pinned to it: grants 1 and 2 are pinned to the owner whose id is 123456 and grants 1 and 2 are pinned to the owner whose id is 654321, and whether this owner, declared by its name alone, is one of them is not known; " +
				"what grant 1 may ask of repository" + unread},
	} {
		doc, err := os.ReadFile(filepath.Join(testdata, c.path))
		if err != nil {
			t.Fatal(err)
		}
		d := c.answer(doc, []byte(c.owner))
		if d == nil || len(d.Unmatched) != 1 || d.Unmatched[0] != (UnmatchedOwner{Declaration: c.owner, Sentence: c.want}) {
			t.Errorf("%s beside %s: the echo is\n%+v\nwant\n%s", c.path, c.owner, d, c.want)
		}
	}
}

// TestTheOwnersAreEchoed: the declaration is echoed normalised, sorted and
// deduplicated; every line refused as written, with the reason's id and its
// words; and every owner declared that no grant which admits is pinned to,
// with why, so that a declaration that moved nothing says so. Past a bound
// the whole declaration is refused as the answer's error, in words about
// owners declared, which is what the reader wrote, and the rendering says nothing of the document's dialect,
// which was not the fault.
func TestTheOwnersAreEchoed(t *testing.T) {
	ownersJSON := func(answer []byte) string {
		var a struct {
			Declarations json.RawMessage `json:"declarations"`
		}
		if err := json.Unmarshal(answer, &a); err != nil {
			t.Fatal(err)
		}
		return string(a.Declarations)
	}
	const nothing = "no grant that admits is pinned to it, so declaring it moves nothing"
	for _, c := range []struct {
		name, owners, want string
	}{
		{"01-branch-pin-and-owner-prefix", "GITHUB:acme\n\ngitlab:acme\naws:111122223333\ngithub:acme\nacme",
			`{"normalised":["aws:111122223333","github:acme"],"refusedLines":[` +
				`{"line":3,"text":"gitlab:acme","reason":"claims-not-read","sentence":"owners on GitLab and Buildkite cannot be declared: their claims are not read"},` +
				`{"line":6,"text":"acme","reason":"no-namespace","sentence":"no namespace: declare an owner as github:acme, aws:111122223333, saml:\u003cprovider ARN\u003e, issuer:\u003cissuer URL\u003e, or terraform:acme for an organization at app.terraform.io"}],` +
				`"unmatched":[{"declaration":"aws:111122223333","sentence":"` + nothing + `"}]}`},
		{"33-declared-in-another-case", "github:Acme",
			`{"normalised":["github:Acme"],"refusedLines":[],"unmatched":[{"declaration":"github:Acme","sentence":"no grant that admits is pinned to it; one is pinned to github:acme, and whether names that differ only in letter case name one owner is not known"}]}`},
		{"38-repository-id-subject", "github:@456789\ngithub:acme/infra",
			`{"normalised":["github:@456789"],"refusedLines":[{"line":2,"text":"github:acme/infra","reason":"a-repository","sentence":"a repository cannot be declared; declaring its owner, as github:acme, moves the grants pinned to that owner or to its repositories by name, and none pinned to a repository by its id"}],` +
				`"unmatched":[{"declaration":"github:@456789","sentence":"` + nothing + `"}]}`},
		{"32-default-with-acme-declared", "github:acme", `{"normalised":["github:acme"],"refusedLines":[],"unmatched":[]}`},
	} {
		doc, _ := ringsCase(t, c.name)
		owners := c.owners
		if got := ownersJSON(AdmitsFor(doc, []byte(owners))); got != c.want {
			t.Errorf("%s declaring %q, the echo\n got  %s\n want %s", c.name, owners, got, c.want)
		}
		token := []byte(`{"iss":"https://token.actions.githubusercontent.com","sub":"x"}`)
		if got := ownersJSON(ExplainFor(doc, token, []byte(owners))); got != c.want {
			t.Errorf("%s declaring %q against a token, the echo\n got  %s\n want %s", c.name, owners, got, c.want)
		}
	}
	// the text prints each owner declared that moved nothing, with why
	doc, _ := ringsCase(t, "33-declared-in-another-case")
	if text := AnswerFor(doc, []byte("github:Acme")).Text(Options{}); !strings.Contains(text, "\nowner unmatched  github:Acme · no grant that admits is pinned to it; one is pinned to github:acme, and whether names that differ only in letter case name one owner is not known\n") {
		t.Errorf("the text does not say github:Acme moved nothing:\n%s", text)
	}
	doc, _ = ringsCase(t, "01-branch-pin-and-owner-prefix")
	line := func(n int) string { return "github:" + strings.Repeat("a", n-len("github:")) }
	// The bounds count lines, blank ones included, and the words count
	// what the bounds count: a blank line declares no owner, so a sentence
	// counting owners would count owners nobody declared.
	for declared, want := range map[string]string{
		strings.Repeat("github:o\n", 65):                           "the owners declared come to 65 lines; the engine reads up to 64",
		strings.Repeat("\n", 65):                                   "the owners declared come to 65 lines; the engine reads up to 64",
		strings.Repeat("\n", 5) + strings.Repeat("github:o\n", 60): "the owners declared come to 65 lines; the engine reads up to 64",
		"github:acme\n" + line(513):                                "line 2 of the owners declared is 513 bytes; the engine reads up to 512 bytes a line",
		"\n\n" + line(600):                                         "line 3 of the owners declared is 600 bytes; the engine reads up to 512 bytes a line",
		strings.Repeat(line(511)+"\n", 33):                         "the owners declared come to 16896 bytes; the engine reads up to 16384",
	} {
		over := AnswerFor(doc, []byte(declared))
		if over.Error != want || over.Document != nil || len(over.Grants) != 0 || over.Rings != nil {
			t.Errorf("%d bytes declared: %q, want %q", len(declared), over.Error, want)
		}
		if text := over.Text(Options{}); text != over.Error+"\n" {
			t.Errorf("%d bytes declared are rendered as %q", len(declared), text)
		}
		if x := ExplanationFor(doc, []byte(`{"sub":"x"}`), []byte(declared)); x.Error != over.Error || x.Text(Options{}) != over.Error+"\n" {
			t.Errorf("%d bytes declared against a token: %+v", len(declared), x)
		}
	}
}

// TestNoOwnersIsAdmits: with no owners, and with a declaration of nothing,
// the owner-taking entry points are the ones that take none, byte for byte,
// new fields included.
func TestNoOwnersIsAdmits(t *testing.T) {
	token := []byte(`{"iss":"https://token.actions.githubusercontent.com","aud":"sts.amazonaws.com","sub":"repo:acme/infra:ref:refs/heads/main"}`)
	compared := 0
	for path, raw := range corpus(t) {
		for _, none := range [][]byte{nil, {}, []byte("\n"), []byte("  \n\t\n")} {
			if !bytes.Equal(AdmitsFor(raw, none), Admits(raw)) || !bytes.Equal(ExplainFor(raw, token, none), Explain(raw, token)) {
				t.Errorf("%s: declaring %q is not declaring nothing", path, none)
			}
			compared++
		}
	}
	t.Logf("%d answers compared", compared)
}

// TestTheExplanationCarriesTheRings: explain takes owners, echoes them, and
// each outcome carries the ring of its grant, as the answer of admits
// places it.
func TestTheExplanationCarriesTheRings(t *testing.T) {
	doc, _ := ringsCase(t, "01-branch-pin-and-owner-prefix")
	token := []byte(`{"iss":"https://token.actions.githubusercontent.com","aud":"sts.amazonaws.com","sub":"repo:acme/infra:ref:refs/heads/main"}`)
	for _, owners := range []string{"", "github:acme\n"} {
		a := AnswerFor(doc, []byte(owners))
		x := ExplanationFor(doc, token, []byte(owners))
		if x.Declarations == nil || !slices.Equal(x.Declarations.Normalised, a.Declarations.Normalised) {
			t.Errorf("declaring %q: the explanation echoes %+v", owners, x.Declarations)
		}
		for i, o := range x.Grants {
			if !slices.Equal(o.Placement, a.Grants[i].Placement) || o.PlacementState != a.Grants[i].PlacementState {
				t.Errorf("declaring %q: outcome %d is placed %v %s, its grant %v %s", owners, i+1, o.Placement, o.PlacementState, a.Grants[i].Placement, a.Grants[i].PlacementState)
			}
		}
		if !strings.Contains(x.Text(Options{}), " · "+strings.Join(a.Grants[0].Placement, " + ")+" · "+a.Grants[0].PlacementState) {
			t.Errorf("declaring %q: the explanation's text does not say where grant 1 lands:\n%s", owners, x.Text(Options{}))
		}
	}
}

// TestTheExplanationPrintsItsBounds: a ring printed as exact is printed
// with the bounds that were not read, in the token view too. An explanation
// names each grant's ring and its state, so it carries the bounds that were
// not read beside them, the same bounds the answer of admits carries for
// the same document, in its JSON and in its text.
func TestTheExplanationPrintsItsBounds(t *testing.T) {
	token := []byte(`{"iss":"https://token.actions.githubusercontent.com","aud":"sts.amazonaws.com","sub":"repo:acme/infra:ref:refs/heads/main"}`)
	examined := 0
	for _, name := range []string{"01-branch-pin-and-owner-prefix", "11-cognito-guests", "10-anyone-on-assume-role"} {
		doc, owners := ringsCase(t, name)
		for _, declared := range [][]byte{nil, owners, []byte("github:acme\n")} {
			a := AnswerFor(doc, declared)
			x := ExplanationFor(doc, token, declared)
			var carried struct {
				Bounds *Bounds `json:"bounds"`
			}
			if err := json.Unmarshal(x.JSON(), &carried); err != nil {
				t.Fatal(err)
			}
			want, _ := json.Marshal(a.Bounds)
			got, _ := json.Marshal(carried.Bounds)
			if carried.Bounds == nil || !bytes.Equal(got, want) {
				t.Errorf("%s declaring %q: the explanation's bounds are %s, the answer's %s", name, declared, got, want)
			}
			text := x.Text(Options{})
			if !strings.Contains(text, a.Bounds.Sentence) {
				t.Errorf("%s declaring %q: the explanation's text names no bounds:\n%s", name, declared, text)
			}
			if i, j := strings.Index(text, a.Bounds.Sentence), strings.Index(text, "grant 1 of"); i > j {
				t.Errorf("%s declaring %q: the bounds come after the grants:\n%s", name, declared, text)
			}
			examined++
		}
	}
	// a token that cannot be read reads no grant, so no ring is printed and
	// no bounds with it
	doc, _ := ringsCase(t, "01-branch-pin-and-owner-prefix")
	if x := ExplanationFor(doc, []byte("not a token"), nil); strings.Contains(string(x.JSON()), `"bounds"`) || strings.Contains(x.Text(Options{}), "can narrow") {
		t.Errorf("an unread token carries bounds: %s", x.JSON())
	}
	t.Logf("%d explanations carry the answer's bounds", examined)
}

// TestTheTextPrintsTheRingsInOrder: the command prints how the bytes were
// read, then the headline, the rings, the lines beside them after a rule,
// the grants in no ring, the bounds line and the owners declared, and only
// then the grants.
func TestTheTextPrintsTheRingsInOrder(t *testing.T) {
	doc := []byte(`{"Version":"2012-10-17","Statement":[
{"Sid":"Pinned","Effect":"Allow","Principal":{"Federated":"token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:sub":"repo:acme/infra:ref:refs/heads/main"}}},
{"Sid":"Vendor","Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:saml-provider/VendorSSO"},"Action":"sts:AssumeRoleWithSAML"},
{"Sid":"Service","Effect":"Allow","Principal":{"Service":"sns.amazonaws.com"},"Action":"sts:AssumeRole"},
{"Sid":"Refusal","Effect":"Deny","Principal":{"Federated":"token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity"}]}`)
	a := AnswerFor(doc, []byte("github:beta\nnope\n"))
	text := a.Text(Options{})
	order := []string{
		"read as an aws trust policy",
		a.Headline.Sentence,
		a.Rings[0].Sentence, a.Rings[1].Sentence, a.Rings[2].Sentence, a.Rings[3].Sentence, a.Rings[4].Sentence,
		"  ──",
		a.Beside[0].Sentence, a.Beside[1].Sentence,
		a.Refused.Sentence,
		a.Bounds.Sentence,
		"owners declared  github:beta",
		"owner 2 refused  nope · " + a.Declarations.RefusedLines[0].Sentence,
		"grant 1 of 4",
	}
	at := 0
	for _, s := range order {
		i := strings.Index(text[at:], s)
		if i < 0 {
			t.Fatalf("%q is not printed after what precedes it:\n%s", s, text)
		}
		at += i + len(s)
	}
	// the Deny refuses the pinned repository's grant whole, so the rings
	// leave it out
	if a.Headline.Sentence != "SAML sign-ins and a cloud service can assume this role." {
		t.Errorf("headline %q", a.Headline.Sentence)
	}
	// every row is one line, its sentence starting where every other row's
	// does, empty rows included, which list no grant
	column := -1
	for _, r := range append(append([]Row{}, a.Rings...), a.Beside...) {
		i := slices.IndexFunc(strings.Split(text, "\n"), func(line string) bool {
			return strings.HasPrefix(line, "  "+r.Label+" ") && strings.HasSuffix(line, r.Sentence)
		})
		if i < 0 {
			t.Fatalf("the row %s is not one line:\n%s", r.Place, text)
		}
		at := strings.Index(strings.Split(text, "\n")[i], r.Sentence)
		if column < 0 {
			column = at
		}
		if at != column {
			t.Errorf("the row %s starts its sentence at %d, the first row at %d:\n%s", r.Place, at, column, text)
		}
	}
}

// TestGrantNumbers: a row lists its grants in the text as numbers after
// grant or grants, and nothing for none.
func TestGrantNumbers(t *testing.T) {
	for want, numbers := range map[string][]int{"": nil, "grant 2": {2}, "grants 1, 3, 10": {1, 3, 10}} {
		if got := grantNumbers(numbers); got != want {
			t.Errorf("grantNumbers(%v) = %q, want %q", numbers, got, want)
		}
	}
}

// TestOneGrantOnBothLines: "*" on sts:AssumeRole and sts:AssumeRoleWithSAML
// is one grant with no issuer whose one term is two populations, every AWS
// service and every SAML provider in the account: it is on both lines, each
// saying only its own population, and the headline names both beside the
// AWS face's ring. A grant at a ring whose other term is pinned is worded
// by the terms at that ring alone. Two grants on one issuer that mints
// tokens to guests name its settings once.
func TestOneGrantOnBothLines(t *testing.T) {
	doc := []byte(`{"Version":"2012-10-17","Statement":[
{"Sid":"Everyone","Effect":"Allow","Principal":"*","Action":["sts:AssumeRole","sts:AssumeRoleWithSAML"]},
{"Sid":"OneOwnerOrAnyone","Effect":"Allow","Principal":{"Federated":"token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":["repo:acme/*","repo:ac*"]}}},
{"Sid":"Guests","Effect":"Allow","Principal":{"Federated":"cognito-identity.amazonaws.com"},"Action":"sts:AssumeRoleWithWebIdentity"},
{"Sid":"MoreGuests","Effect":"Allow","Principal":{"Federated":"cognito-identity.amazonaws.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"cognito-identity.amazonaws.com:aud":"us-east-1:x"}}}]}`)
	a := ringsOf(t, Admits(doc))
	if len(a.Beside) != 2 || a.Beside[0].Sentence != "People any SAML provider in this account signs in can assume this role." || a.Beside[1].Sentence != "Any cloud service can assume this role; which ones, and for whom, is not read." || !slices.Equal(a.Beside[0].GrantNumbers, a.Beside[1].GrantNumbers) {
		t.Errorf("lines %+v", a.Beside)
	}
	if a.Headline.Sentence != "Anyone on 2 platforms can assume this role; SAML and cloud services can; others could." {
		t.Errorf("headline %q", a.Headline.Sentence)
	}
	platform := a.Rings[1]
	if platform.Sentence != "Anyone on AWS or GitHub can assume this role." && platform.Sentence != "Anyone on GitHub or AWS can assume this role." {
		t.Errorf("platform %+v", platform)
	}
	settings := 0
	for _, b := range a.Bounds.Items {
		if b.Bound == "audience-settings" {
			settings++
		}
	}
	if settings != 1 {
		t.Errorf("%d settings bounds for one issuer: %+v", settings, a.Bounds.Items)
	}
	one := ringsOf(t, Admits([]byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":["repo:acme/*","repo:ac*"]}}}]}`)))
	if one.Rings[1].Sentence != "Anyone on GitHub can assume this role; no condition confines its tokens to one owner." || len(one.Rings[2].GrantNumbers) != 0 {
		t.Errorf("a grant with a pinned term and an open one: %+v", one.Rings)
	}
}

// TestABoundOnThePlatformSaysItIsOne: under StringEquals a * or a ? on sub
// is the character, so the grant admits only a token whose subject is that
// text, and where the text names no owner it is placed with the platform as
// an upper bound: an empty owner, a literal that never pins, an owner's name
// a star runs into. Its sentence says the subject is compared as written
// and the place is an upper bound, never that no condition confines its
// tokens to one owner: its own condition admits only the subject it spells.
// The same text under StringLike is a pattern no owner confines, placed for
// certain, and says so.
func TestABoundOnThePlatformSaysItIsOne(t *testing.T) {
	const bound = "Anyone on GitHub could assume this role; the subject it admits is compared as written, and this place is an upper bound."
	for _, c := range []struct{ operator, sub, state, sentence string }{
		{"StringEquals", "repo:ac*", "unknown", bound},
		{"StringEquals", "repo:/*", "unknown", bound},
		{"StringEquals", "job_workflow_ref:octo-org/shared/.github/workflows/deploy.yml@refs/heads/*", "unknown", bound},
		{"StringEquals", "repo_property_env:*", "unknown", bound},
		{"StringLike", "repo:ac*", "exact", "Anyone on GitHub can assume this role; no condition confines its tokens to one owner."},
	} {
		sub, err := json.Marshal(c.sub)
		if err != nil {
			t.Fatal(err)
		}
		a := ringsOf(t, Admits([]byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"`+c.operator+`":{"token.actions.githubusercontent.com:sub":`+string(sub)+`}}}]}`)))
		if len(a.Rings) != len(ringOrder) {
			t.Fatalf("%s %s: %d rings", c.operator, c.sub, len(a.Rings))
		}
		platform := a.Rings[1]
		if platform.State != c.state || platform.Sentence != c.sentence || !slices.Equal(platform.GrantNumbers, []int{1}) {
			t.Errorf("%s %s: the platform ring is %s with %v, saying %q; want %s, %q", c.operator, c.sub, platform.State, platform.GrantNumbers, platform.Sentence, c.state, c.sentence)
		}
	}
}

// TestEveryOwnerIsNamedByTheEngine: every owner a population is pinned to
// carries the words that name it, so that a renderer drawing who a term admits
// never composes an owner's name: the declaration a user writes, for an
// owner that can be declared, and otherwise what it is and its value, as a
// sentence that starts with it names it. A repository known only by its id
// is the owner no other field names in words.
func TestEveryOwnerIsNamedByTheEngine(t *testing.T) {
	type owner struct {
		Declaration string `json:"declaration"`
		Scope       string `json:"scope"`
		Value       string `json:"value"`
		Label       string `json:"label"`
	}
	named, undeclarable := 0, 0
	for _, name := range ringsCases(t) {
		doc, owners := ringsCase(t, name)
		var answer struct {
			Rings  []Row `json:"rings"`
			Grants []struct {
				Populations []struct {
					Owners []owner `json:"owners"`
				} `json:"populations"`
			} `json:"grants"`
		}
		if err := json.Unmarshal(AdmitsFor(doc, owners), &answer); err != nil {
			t.Fatal(err)
		}
		for _, g := range answer.Grants {
			for _, p := range g.Populations {
				for _, o := range p.Owners {
					want := o.Declaration
					if want == "" {
						want = strings.ToUpper(o.Scope[:1]) + o.Scope[1:] + " " + o.Value
						undeclarable++
					}
					if o.Label != want {
						t.Errorf("%s: the owner %+v is labelled %q, want %q", name, o, o.Label, want)
					}
					named++
				}
			}
		}
		if name == "38-repository-id-subject" && !strings.HasPrefix(answer.Rings[2].Sentence, "Repository 456789 ") {
			t.Errorf("38: the outsider's sentence %q does not start with the label the owner carries", answer.Rings[2].Sentence)
		}
	}
	if named < 20 || undeclarable == 0 {
		t.Fatalf("%d owners named, %d of them undeclarable; the labels were held over too few", named, undeclarable)
	}
}

// TestAnOwnerIsRecyclableUnlessTheCensusSaysNot: whether a pinned value can
// pass to someone else is the census's, claim by claim, and a claim whose
// value no vendor sentence settles is recyclable whatever its kind. GitHub
// says a repository's name is released on a rename and its owner's and its
// own ids are immutable; of the enterprise's id it says only that a slug
// change leaves it alone, which is less.
func TestAnOwnerIsRecyclableUnlessTheCensusSaysNot(t *testing.T) {
	pin := func(sid, claim, value string) string {
		return `{"Sid":"` + sid + `","Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com","token.actions.githubusercontent.com:` + claim + `":"` + value + `"}}}`
	}
	var answer struct {
		Grants []struct {
			Sid         string `json:"sid"`
			Populations []struct {
				Owners []struct {
					Scope      string `json:"scope"`
					Kind       string `json:"kind"`
					Value      string `json:"value"`
					Recyclable bool   `json:"recyclable"`
				} `json:"owners"`
			} `json:"populations"`
		} `json:"grants"`
	}
	doc := policyOf(pin("Repository", "repository", "acme/infra"), pin("OwnerID", "repository_owner_id", "123456"), pin("RepositoryID", "repository_id", "456789"), pin("EnterpriseID", "enterprise_id", "123"))
	if err := json.Unmarshal(Admits(doc), &answer); err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"Repository": true, "OwnerID": false, "RepositoryID": false, "EnterpriseID": true}
	seen := 0
	for _, g := range answer.Grants {
		if len(g.Populations) != 1 || len(g.Populations[0].Owners) != 1 {
			t.Errorf("%s: populations %+v, want one owner", g.Sid, g.Populations)
			continue
		}
		if o := g.Populations[0].Owners[0]; o.Recyclable != want[g.Sid] {
			t.Errorf("%s: the %s %s %q is recyclable %v, want %v", g.Sid, o.Scope, o.Kind, o.Value, o.Recyclable, want[g.Sid])
		}
		seen++
	}
	if seen != len(want) {
		t.Fatalf("%d owners read of %d pins; the test held too few", seen, len(want))
	}
}

// TestARecyclableOwnerIsRemarkedOn: an owner a platform holds by a name or
// an id that whoever holds it next could hold is remarked on in a line of
// its own, once, in the order of the rows and then of their owners: a name
// may pass to another owner, and of an id nothing read says it stays with
// one. An owner whose id the census says stays with it, an AWS account, a
// SAML provider and a per-tenant issuer's tenant take no line. The JSON
// lists the lines and the text prints each as a line of its own, before
// what was not read; an answer with none carries no remarks member and
// prints no such line.
func TestARecyclableOwnerIsRemarkedOn(t *testing.T) {
	pin := func(sid, claim, value string) string {
		return `{"Sid":"` + sid + `","Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com","token.actions.githubusercontent.com:` + claim + `":"` + value + `"}}}`
	}
	unremarked := []string{
		pin("OwnerID", "repository_owner_id", "123456"),
		`{"Sid":"Vendor","Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:saml-provider/VendorSSO"},"Action":"sts:AssumeRoleWithSAML","Condition":{"StringEquals":{"SAML:aud":"https://signin.aws.amazon.com/saml"}}}`,
		`{"Sid":"Partner","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"sts:AssumeRole"}`,
		`{"Sid":"Cluster","Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE:aud":"sts.amazonaws.com","oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE:sub":"system:serviceaccount:deploy:ci"}}}`,
	}
	remarked := policyOf(
		pin("OwnerName", "sub", "repo:acme/infra:ref:refs/heads/main"),
		unremarked[0],
		pin("EnterpriseID", "enterprise_id", "123"),
		pin("Repository", "repository", "acme/infra"),
		onGitHub("AcmeAgain", "Allow", `,"StringLike":{"token.actions.githubusercontent.com:sub":"repo:acme/*"}`),
		unremarked[1], unremarked[2], unremarked[3],
		`{"Sid":"Workspace","Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/app.terraform.io"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"app.terraform.io:aud":"aws.workload.identity"},"StringLike":{"app.terraform.io:sub":"organization:acme:project:DefaultProject:workspace:prod:run_phase:*"}}}`,
	)
	const (
		acme       = "github:acme: its name may pass to another owner."
		enterprise = "Enterprise 123: nothing read says its id stays with one owner."
		repository = "Repository acme/infra: its name may pass to another owner."
		workspace  = "terraform:acme: its name may pass to another owner."
	)
	for _, c := range []struct {
		name   string
		doc    []byte
		owners string
		want   []string
	}{
		{"undeclared", remarked, "", []string{workspace, enterprise, repository, acme}},
		// declared, github:acme is in the ring of your pipelines, after the
		// outsiders' ring, and is remarked on there
		{"declared", remarked, "github:acme\n", []string{workspace, enterprise, repository, acme}},
		{"none", policyOf(unremarked...), "", nil},
	} {
		answer := AdmitsFor(c.doc, []byte(c.owners))
		a := ringsOf(t, answer)
		if a.Error != "" || len(a.Rings) == 0 || a.Bounds == nil {
			t.Fatalf("%s: the document was not placed: %q", c.name, a.Error)
		}
		if !slices.Equal(a.Remarks, c.want) {
			t.Errorf("%s: the remarks are %q, want %q", c.name, a.Remarks, c.want)
		}
		var members map[string]json.RawMessage
		if err := json.Unmarshal(answer, &members); err != nil {
			t.Fatal(err)
		}
		if _, ok := members["remarks"]; ok != (len(c.want) > 0) {
			t.Errorf("%s: the answer writes a remarks member %v, want %v", c.name, ok, len(c.want) > 0)
		}
		// an answer kept, with no owners or with these and their remarks,
		// re-marked with these owners is this answer
		for _, kept := range [][]byte{Admits(c.doc), answer} {
			if got := Remark(kept, []byte(c.owners), thisBuild, thisBuild); !bytes.Equal(got, asPlacedAgain(answer)) {
				t.Errorf("%s: re-marked, the answer kept is\n%s\nwant\n%s", c.name, got, answer)
			}
		}
		lines := strings.Split(AnswerFor(c.doc, []byte(c.owners)).Text(Options{}), "\n")
		bounds := slices.Index(lines, a.Bounds.Sentence)
		if bounds < 0 {
			t.Fatalf("%s: the bounds line is not printed:\n%s", c.name, strings.Join(lines, "\n"))
		}
		at := -1
		for _, w := range c.want {
			i := slices.Index(lines, w)
			switch {
			case i < 0:
				t.Errorf("%s: %q is not a line of the text:\n%s", c.name, w, strings.Join(lines, "\n"))
			case i <= at || i > bounds:
				t.Errorf("%s: %q is printed at line %d; it must follow line %d and precede the bounds at %d:\n%s", c.name, w, i, at, bounds, strings.Join(lines, "\n"))
			case slices.Contains(lines[i+1:], w):
				t.Errorf("%s: %q is printed twice", c.name, w)
			}
			at = i
		}
		for _, l := range lines {
			if !slices.Contains(c.want, l) && (strings.HasSuffix(l, ": its name may pass to another owner.") || strings.HasSuffix(l, ": nothing read says its id stays with one owner.")) {
				t.Errorf("%s: %q is printed and is not one of the remarks", c.name, l)
			}
		}
	}
}

// TestAnsweringAQuestionDeclaresItsOwner: a question carries the
// declaration that answering yes writes, and that declaration, declared,
// names the owner the question asked about: it is not echoed as moving
// nothing, and the row no longer asks it. The declaration is the owner's
// own, as the document spells it; only the sentence is stripped of what a
// terminal acts on. A provider named with an escape inside it is the case
// where the two part.
func TestAnsweringAQuestionDeclaresItsOwner(t *testing.T) {
	type answer struct {
		Rings, Beside []struct {
			Place     string `json:"place"`
			Questions []struct {
				Declaration string `json:"declaration"`
			} `json:"questions"`
		}
		Declarations struct {
			Unmatched []struct {
				Declaration string `json:"declaration"`
			} `json:"unmatched"`
		} `json:"declarations"`
	}
	read := func(doc, owners []byte) answer {
		t.Helper()
		var a answer
		if err := json.Unmarshal(AdmitsFor(doc, owners), &a); err != nil {
			t.Fatal(err)
		}
		return a
	}
	docs := map[string][2][]byte{
		"a provider named with an escape": {[]byte("{\"Version\":\"2012-10-17\",\"Statement\":[{\"Sid\":\"S\",\"Effect\":\"Allow\",\"Principal\":{\"Federated\":\"arn:aws:iam::123456789012:saml-provider/Ven\\u001b[2Jdor\"},\"Action\":\"sts:AssumeRoleWithSAML\"}]}"), nil},
	}
	for _, name := range ringsCases(t) {
		doc, owners := ringsCase(t, name)
		docs[name] = [2][]byte{doc, owners}
	}
	asked := 0
	for name, in := range docs {
		doc, owners := in[0], in[1]
		before := read(doc, owners)
		for _, r := range append(before.Rings, before.Beside...) {
			for _, q := range r.Questions {
				asked++
				after := read(doc, append(append(append([]byte{}, owners...), '\n'), q.Declaration...))
				for _, u := range after.Declarations.Unmatched {
					if u.Declaration == q.Declaration {
						t.Errorf("%s: answering yes declares %q, which moves nothing", name, q.Declaration)
					}
				}
				for _, again := range append(after.Rings, after.Beside...) {
					for _, still := range again.Questions {
						if again.Place == r.Place && still.Declaration == q.Declaration {
							t.Errorf("%s: after %q is declared, the %s row still asks about it", name, q.Declaration, r.Place)
						}
					}
				}
			}
		}
	}
	if asked < 10 {
		t.Fatalf("%d questions answered; the corpus asked too few", asked)
	}
}

// noRepositoryHasIt is the sentence that ends what a grant admits when no
// token GitHub mints has a sub the grant admits, because each writes a * or
// a ? where a repository's name goes.
const noRepositoryHasIt = "No token GitHub mints has such a sub: a * or a ? sits in a repository's place, and a repository's name holds only ASCII letters, digits, dots, hyphens and the _ character."

// subjectHoldsAWildcard reports whether every alternative of terms holds sub to
// one exact text that writes a * or a ?: the only grants whose set admits
// someone that the rings may place with nobody, where the census shows no
// token carries that text.
func subjectHoldsAWildcard(terms [][]Claim) bool {
	return len(terms) > 0 && !slices.ContainsFunc(terms, func(term []Claim) bool {
		return !slices.ContainsFunc(term, func(c Claim) bool {
			return c.Claim == "sub" && c.Constraint.Kind == "exact" && strings.ContainsAny(c.Constraint.Value, "*?")
		})
	})
}

// TestEachBoundIsPrintedWhereItCanApply: a bound is named beside the rings
// only where it can narrow a grant they place. The organisation's resource
// control policies apply to every role's assumption. Service control
// policies apply to the principals of the accounts they are attached to,
// and so only to AWS principals; so do the callers' own policies, which in
// another account must also allow the assumption and in any account may
// refuse it. The account's identity providers are what a grant of a SAML
// provider, or of an OIDC provider written as a provider of the account,
// is read through; a grant of Google, Facebook or Login with Amazon,
// written by its name, needs none of them. An identity pool reads OIDC and
// SAML sign-ins through the identity providers of its own account, which
// may be another than the role's, so a pool's grant names those beside the
// settings of each audience, and not this account's for its name alone: a
// pool id names no account, and a bundle's account is the role's, not the
// pool's. A pool written as an OIDC provider's ARN names this account's as
// well, as any OIDC provider written as the account's does, in a document
// alone and in a bundle of the account the ARN names. A principal the
// parser does not model, a
// CanonicalUser or an ARN of another service than IAM or STS, may be an
// AWS principal or be read through a provider of the account, and names
// the bounds of both.
func TestEachBoundIsPrintedWhereItCanApply(t *testing.T) {
	const line = "Each of these can narrow the rings and was not read: "
	role := func(account string) []byte {
		return policyOf(`{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::` + account + `:role/ci"},"Action":"sts:AssumeRole"}`)
	}
	github := func(principal string) []byte {
		return policyOf(`{"Effect":"Allow","Principal":{"Federated":"` + principal + `"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com","token.actions.githubusercontent.com:sub":"repo:acme/infra:ref:refs/heads/main"}}}`)
	}
	const poolStatement = `{"Effect":"Allow","Principal":{"Federated":"cognito-identity.amazonaws.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"cognito-identity.amazonaws.com:aud":"us-east-1:12345678-1234-1234-1234-123456789012"},"ForAnyValue:StringLike":{"cognito-identity.amazonaws.com:amr":"authenticated"}}}`
	pool := policyOf(poolStatement)
	google := policyOf(`{"Effect":"Allow","Principal":{"Federated":"accounts.google.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"accounts.google.com:aud":"1234567890.apps.googleusercontent.com"}}}`)
	for _, c := range []struct {
		name     string
		doc      []byte
		account  string // the bundle's, for a role read from one; empty for a document alone
		ids      []string
		sentence string
	}{
		{"a GitHub provider of the account", github("arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"), "",
			[]string{"resource-control-policies", "identity-providers"},
			line + "the organisation's resource control policies and this account's identity providers."},
		{"an identity pool's signed-in users, read through the identity providers of the pool's account", pool, "",
			[]string{"resource-control-policies", "pool-identity-providers", "audience-settings"},
			line + "the organisation's resource control policies, the identity providers of each identity pool's account and the settings of each audience this role accepts from cognito-identity.amazonaws.com."},
		{"an identity pool, in a bundle whose account is the role's and never shown to be the pool's", pool, "111122223333",
			[]string{"resource-control-policies", "pool-identity-providers", "audience-settings"},
			line + "the organisation's resource control policies, the identity providers of each identity pool's account and the settings of each audience this role accepts from cognito-identity.amazonaws.com."},
		{"an identity pool, its principal spelt in capitals", policyOf(strings.Replace(poolStatement, `"Federated":"cognito-identity.amazonaws.com"`, `"Federated":"Cognito-Identity.AMAZONAWS.com"`, 1)), "",
			[]string{"resource-control-policies", "pool-identity-providers", "audience-settings"},
			line + "the organisation's resource control policies, the identity providers of each identity pool's account and the settings of each audience this role accepts from cognito-identity.amazonaws.com."},
		{"an identity pool written as an OIDC provider of the account", policyOf(strings.Replace(poolStatement, `"Federated":"cognito-identity.amazonaws.com"`, `"Federated":"arn:aws:iam::111122223333:oidc-provider/cognito-identity.amazonaws.com"`, 1)), "",
			[]string{"resource-control-policies", "identity-providers", "pool-identity-providers", "audience-settings"},
			line + "the organisation's resource control policies, this account's identity providers, the identity providers of each identity pool's account and the settings of each audience this role accepts from cognito-identity.amazonaws.com."},
		{"an identity pool written as an OIDC provider of the account, in a bundle of that account", policyOf(strings.Replace(poolStatement, `"Federated":"cognito-identity.amazonaws.com"`, `"Federated":"arn:aws:iam::111122223333:oidc-provider/cognito-identity.amazonaws.com"`, 1)), "111122223333",
			[]string{"resource-control-policies", "identity-providers", "pool-identity-providers", "audience-settings"},
			line + "the organisation's resource control policies, this account's identity providers, the identity providers of each identity pool's account and the settings of each audience this role accepts from cognito-identity.amazonaws.com."},
		{"a SAML provider of the account beside an identity pool",
			policyOf(`{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:saml-provider/VendorSSO"},"Action":"sts:AssumeRoleWithSAML"}`, poolStatement), "",
			[]string{"resource-control-policies", "identity-providers", "pool-identity-providers", "audience-settings"},
			line + "the organisation's resource control policies, this account's identity providers, the identity providers of each identity pool's account and the settings of each audience this role accepts from cognito-identity.amazonaws.com."},
		{"Google, by the name AWS builds it in under", google, "",
			[]string{"resource-control-policies"},
			"This can narrow the rings and was not read: the organisation's resource control policies."},
		{"a role of the bundle's own account", role("111122223333"), "111122223333",
			[]string{"resource-control-policies", "service-control-policies", "caller-permissions"},
			line + "the organisation's resource control policies, the calling accounts' service control policies and each caller's own policies."},
		{"a role of another account than the bundle's", role("444455556666"), "111122223333",
			[]string{"resource-control-policies", "service-control-policies", "caller-permissions"},
			line + "the organisation's resource control policies, the calling accounts' service control policies and each caller's own policies."},
		{"a role of another account, in a document alone", role("444455556666"), "",
			[]string{"resource-control-policies", "service-control-policies", "caller-permissions"},
			line + "the organisation's resource control policies, the calling accounts' service control policies and each caller's own policies."},
		{"a CanonicalUser, which the parser does not model",
			policyOf(`{"Effect":"Allow","Principal":{"CanonicalUser":"79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be"},"Action":"sts:AssumeRole"}`), "",
			[]string{"resource-control-policies", "service-control-policies", "caller-permissions", "identity-providers"},
			line + "the organisation's resource control policies, the calling accounts' service control policies, each caller's own policies and this account's identity providers."},
		{"an ARN of another service than IAM or STS, which the parser does not model",
			policyOf(`{"Effect":"Allow","Principal":{"AWS":"arn:aws:s3:::acme-logs"},"Action":"sts:AssumeRole"}`), "",
			[]string{"resource-control-policies", "service-control-policies", "caller-permissions", "identity-providers"},
			line + "the organisation's resource control policies, the calling accounts' service control policies, each caller's own policies and this account's identity providers."},
	} {
		answer := Admits(c.doc)
		if c.account != "" {
			answer = admitsWith(nil, c.doc, nil, c.account, Bundle{Account: c.account}.recognised())
		}
		a := ringsOf(t, answer)
		if a.Bounds == nil {
			t.Errorf("%s: no bounds", c.name)
			continue
		}
		var ids []string
		for _, b := range a.Bounds.Items {
			ids = append(ids, b.Bound)
		}
		if !slices.Equal(ids, c.ids) || a.Bounds.Sentence != c.sentence {
			t.Errorf("%s: bounds %v, %q; want %v, %q", c.name, ids, a.Bounds.Sentence, c.ids, c.sentence)
		}
	}
}

// TestACallerIsHeldToItsOwnPolicies: the bound of each caller's own
// policies says how they narrow a grant in the role's own account too, not
// only by a Deny: a role named as a principal by its ARN, as one of the
// bundle's account is, is also refused by a permissions boundary or session
// policy that does not allow the assumption, and a grant naming an account,
// as its root, delegates to that account, whose identity-based policies
// must allow the caller as well.
func TestACallerIsHeldToItsOwnPolicies(t *testing.T) {
	const want = "For AWS principals, each caller's own policies can narrow who assumes this role, and were not read: " +
		"a Deny in them refuses it in any account, a permissions boundary or session policy that does not allow it refuses a role named as a principal by its ARN, " +
		"and a caller in another account, or one a grant admits by naming its account, must also be allowed by its own identity-based policies."
	for _, c := range []struct{ name, principal string }{
		{"a role of the bundle's own account", "arn:aws:iam::111122223333:role/ci"},
		{"the bundle's own account, by its root", "arn:aws:iam::111122223333:root"},
	} {
		doc := policyOf(`{"Effect":"Allow","Principal":{"AWS":"` + c.principal + `"},"Action":"sts:AssumeRole"}`)
		a := ringsOf(t, admitsWith(nil, doc, nil, "111122223333", Bundle{Account: "111122223333"}.recognised()))
		if a.Bounds == nil {
			t.Errorf("%s: no bounds", c.name)
			continue
		}
		i := slices.IndexFunc(a.Bounds.Items, func(b Bound) bool { return b.Bound == "caller-permissions" })
		if i < 0 {
			t.Errorf("%s: no caller-permissions in %+v", c.name, a.Bounds.Items)
			continue
		}
		if got := a.Bounds.Items[i].Sentence; got != want {
			t.Errorf("%s: caller-permissions says\n %q\nwant\n %q", c.name, got, want)
		}
	}
}

// workloadOrIntermediary is the sentences the row of a listed service rests
// on, from the table of intermediaries or of workloads, whichever lists it.
func workloadOrIntermediary(t *testing.T, service string) []aws.Citation {
	t.Helper()
	if row, ok := aws.IntermediaryOf(service); ok {
		return row.Citations()
	}
	if row, ok := aws.WorkloadOf(service); ok {
		return row.Citations()
	}
	t.Fatalf("%s is in neither table", service)
	return nil
}

// TestAHeldServiceActsForTheAccountReadOnlyWhereTheTrustHoldsIt: a scan
// reads the account its roles are in, and Config, Bedrock or ECS tasks
// trusted on a condition holding every request to that account is placed
// as acting for its own resources, said so and cited on its own service's
// sentences and IAM's on the key. Held to another account, or read with no
// account, as a policy pasted on its own is, either reads as every service
// does, and cites nothing. ECS tasks, given their role by passing it, are
// placed as acting for the account's own tasks wherever their condition
// may hold a request to it, and read with no account under a condition
// naming one they read as every service does; held to another account
// they admit nobody
// (TestAServicePassedItsRoleAndHeldToAnotherAccountAdmitsNobody).
func TestAHeldServiceActsForTheAccountReadOnlyWhereTheTrustHoldsIt(t *testing.T) {
	const own, other = "111122223333", "444455556666"
	trustOf := func(service, condition string) []byte {
		return policyOf(`{"Sid":"A","Effect":"Allow","Principal":{"Service":"` + service + `"},"Action":"sts:AssumeRole","Condition":{` + condition + `}}`)
	}
	account := func(a string) string { return `"StringEquals":{"aws:SourceAccount":"` + a + `"}` }
	recorder := func(a string) string { return `"ArnLike":{"aws:SourceArn":"arn:aws:config:*:` + a + `:*"}` }
	cited := func(service string) []Citation {
		row, ok := ring.Facts{}.Held(service)
		if !ok {
			t.Fatalf("%s is not a held workload row", service)
		}
		var out []Citation
		for _, c := range row.Citations() {
			out = append(out, Citation{Quote: c.Quote, Source: c.Source})
		}
		return out
	}
	for _, c := range []struct {
		name     string
		doc      []byte
		read     string
		basis    string
		sentence string
		cited    []Citation
		fix      string
	}{
		{"Config held to the account read", trustOf("config.amazonaws.com", account(own)), own, "service-account-workload", "config.amazonaws.com can assume this role for configuration recorders in this account; which ones, and who can make them act, is not read.", cited("config.amazonaws.com"), " by this statement, as its condition on aws:SourceAccount or aws:SourceArn holds it;"},
		{"Config held by its recorder's ARN", trustOf("config.amazonaws.com", recorder(own)), own, "service-account-workload", "config.amazonaws.com can assume this role for configuration recorders in this account; which ones, and who can make them act, is not read.", cited("config.amazonaws.com"), " by this statement, as its condition on aws:SourceAccount or aws:SourceArn holds it;"},
		{"Bedrock held to the account read", trustOf("bedrock.amazonaws.com", account(own)), own, "service-account-workload", "bedrock.amazonaws.com can assume this role for resources in this account; which ones, and who can make them act, is not read.", cited("bedrock.amazonaws.com"), " by this statement, as its condition on aws:SourceAccount or aws:SourceArn holds it;"},
		{"Config held to another account", trustOf("config.amazonaws.com", account(other)), own, "service-principal", "config.amazonaws.com can assume this role; who can make it act is not read.", nil, " to the account read alone, so whether it acts for this account's own resources is not proven."},
		{"Config read with no account", trustOf("config.amazonaws.com", account(own)), "", "service-principal", "config.amazonaws.com can assume this role; who can make it act is not read.", nil, "No account was read with this policy, so whether the statement's condition on aws:SourceAccount or aws:SourceArn holds config.amazonaws.com to this account's own resources is not proven."},
		{"Config held by IfExists", trustOf("config.amazonaws.com", `"StringEqualsIfExists":{"aws:SourceAccount":"`+own+`"}`), own, "service-principal", "config.amazonaws.com can assume this role; who can make it act is not read.", nil, " to the account read alone, so whether it acts for this account's own resources is not proven."},
		// ECS tasks held to the account read by their statement say so as
		// Bedrock does: ECS's page recommends the source keys against the
		// confused deputy. ECS tasks are given their role by passing it,
		// which IAM confines to the role's own account, so where their
		// statement may hold a request to it they act for this account's
		// tasks, and a bare trust's fix is the one Lambda's is and its line
		// says it rests on passing alone, and cites it. Read with no
		// account, a condition naming one may name none but others, so
		// they read as every service does.
		{"ECS tasks held to the account read", trustOf("ecs-tasks.amazonaws.com", account(own)), own, "service-account-workload", "ecs-tasks.amazonaws.com can assume this role for tasks in this account, among other uses; who can make it act is not read.", cited("ecs-tasks.amazonaws.com"), "ecs-tasks.amazonaws.com acts for this account's tasks by this statement, as its condition on aws:SourceAccount or aws:SourceArn holds it, and for the other uses AWS documents; the engine reads neither which ones nor who can make them act, and proves no change to this policy that narrows it."},
		{"ECS tasks read with no account", trustOf("ecs-tasks.amazonaws.com", account(own)), "", "service-principal", "ecs-tasks.amazonaws.com can assume this role; who can make it act is not read.", nil, "No account was read with this policy, so whether the statement's condition on aws:SourceAccount or aws:SourceArn holds ecs-tasks.amazonaws.com to this account's own resources is not proven."},
		{"ECS tasks bare", policyOf(`{"Sid":"A","Effect":"Allow","Principal":{"Service":"ecs-tasks.amazonaws.com"},"Action":"sts:AssumeRole"}`), own, "service-account-workload", ecsPassedSentence, ecsPassed, "ecs-tasks.amazonaws.com acts for this account's tasks given this role, which whoever may pass it (iam:PassRole) chooses, and for the other uses AWS documents; the engine reads neither and proves no change to this policy that narrows it."},
		{"CodeBuild held to the account read", trustOf("codebuild.amazonaws.com", account(own)), own, "service-principal", "codebuild.amazonaws.com can assume this role; who can make it act is not read.", nil, "which the engine reads only for the services it lists as acting for the account named there"},
	} {
		var recognised []ring.Declaration
		if c.read != "" {
			recognised = Bundle{Account: c.read}.recognised()
		}
		answer, _ := answerPlaced(c.doc, nil, c.read, "", recognised, "")
		if len(answer.Grants) != 1 || len(answer.Grants[0].Populations) != 1 || answer.Grants[0].Populations[0].Basis != c.basis {
			t.Errorf("%s: grants %+v, want one population on %s", c.name, answer.Grants, c.basis)
		} else if fix := answer.Grants[0].Populations[0].Way.Fix; fix == nil || !strings.Contains(fix.Sentence, c.fix) {
			t.Errorf("%s: the fix is %+v, want one saying %q", c.name, fix, c.fix)
		}
		// one answer says one thing: where the condition is read as holding
		// the service, its how line, its grant's sentence and its notes say
		// the condition is read, and none says it is not constrained; where
		// it acts for the account's own by passing, its how line says no
		// condition holds it
		held := strings.Contains(c.fix, " by this statement, as its condition on ")
		if c.basis == "service-account-workload" && !held && len(answer.Grants) == 1 && len(answer.Grants[0].Populations) == 1 {
			if how := answer.Grants[0].Populations[0].Way.How.Sentence; strings.Contains(how, "is read as holding it") {
				t.Errorf("%s: the how line says %q", c.name, how)
			}
		}
		if c.basis == "service-account-workload" && held && len(answer.Grants) == 1 && len(answer.Grants[0].Populations) == 1 {
			g := answer.Grants[0]
			if how := g.Populations[0].Way.How.Sentence; !strings.Contains(how, "its condition on aws:SourceAccount or aws:SourceArn is read as holding it to this account's own resources") || strings.Contains(how, "no condition it writes is read as narrowing it") {
				t.Errorf("%s: the how line says %q", c.name, how)
			}
			if strings.Contains(g.Sentence, "not constrained") {
				t.Errorf("%s: the grant says %q", c.name, g.Sentence)
			}
			for _, n := range g.Notes {
				if (n.Claim == "aws:sourceaccount" || n.Claim == "aws:sourcearn") && (strings.Contains(n.Message, "not constrained") || !strings.Contains(n.Message, "this account's own resources")) {
					t.Errorf("%s: note %d says %q", c.name, n.Number, n.Message)
				}
			}
		}
		a := ringsOf(t, admitsWith(nil, c.doc, nil, c.read, recognised))
		i := slices.IndexFunc(a.Beside, func(r Row) bool { return r.Place == "service" })
		if i < 0 {
			t.Errorf("%s: no line of cloud services", c.name)
			continue
		}
		if line := a.Beside[i]; line.Sentence != c.sentence || !slices.Equal(line.Citations, c.cited) {
			t.Errorf("%s: the line says %q citing %q\nwant %q citing %q", c.name, line.Sentence, line.Citations, c.sentence, c.cited)
		}
	}
}

// TestAServiceHeldOnItsOwnPageActsForTheAccountOnlyByAPinRead: Glue,
// SageMaker and VPC Flow Logs read as acting for the account's own
// resources only where a condition the engine reads holds every request to
// the account read, as Config's and Bedrock's do: a pin on aws:SourceAccount
// or on aws:SourceArn with the account written whole. A bare trust, a pin
// under ForAllValues or IfExists alone, a pin naming another account beside
// it, an ARN naming no account, and a second statement letting the service
// in with no condition each read as every service does; but Glue is handed
// its role, so a bare trust of it acts for the account too. CloudTrail is not
// in the table, so even a trust pinned to the account read reads as every
// service does, and so do Redshift and QuickSight with no condition.
func TestAServiceHeldOnItsOwnPageActsForTheAccountOnlyByAPinRead(t *testing.T) {
	const own, other = "111122223333", "444455556666"
	const glue, sagemaker, flowLogs = "glue.amazonaws.com", "sagemaker.amazonaws.com", "vpc-flow-logs.amazonaws.com"
	statement := func(sid, service, condition string) string {
		if condition == "" {
			return `{"Sid":"` + sid + `","Effect":"Allow","Principal":{"Service":"` + service + `"},"Action":"sts:AssumeRole"}`
		}
		return `{"Sid":"` + sid + `","Effect":"Allow","Principal":{"Service":"` + service + `"},"Action":"sts:AssumeRole","Condition":{` + condition + `}}`
	}
	trustOf := func(service, condition string) []byte { return policyOf(statement("A", service, condition)) }
	account := func(a string) string { return `"StringEquals":{"aws:SourceAccount":"` + a + `"}` }
	bare := func(service string) string {
		return service + " can assume this role; who can make it act is not read."
	}
	held := func(service, actsFor string) string {
		return service + " can assume this role for " + actsFor + "; which ones, and who can make them act, is not read."
	}
	cited := func(service string) []Citation {
		row, ok := ring.Facts{}.Held(service)
		if !ok {
			return []Citation{{Quote: service + " is not a held workload row"}}
		}
		var out []Citation
		for _, c := range row.Citations() {
			out = append(out, Citation{Quote: c.Quote, Source: c.Source})
		}
		return out
	}
	handed := handedLine(glue)
	recognised := Bundle{Account: own}.recognised()
	for _, c := range []struct {
		name     string
		doc      []byte
		basis    string
		sentence string
		cited    []Citation
	}{
		{"Glue held to the account read", trustOf(glue, account(own)), "service-account-workload", handed, cited(glue)},
		{"Glue held by its table's ARN", trustOf(glue, `"ArnEquals":{"aws:SourceArn":"arn:aws:glue:us-east-1:`+own+`:table/sales/orders"}`), "service-account-workload", handed, cited(glue)},
		{"Glue bare", trustOf(glue, ""), "service-account-workload", handed, cited(glue)},
		{"Glue held by ForAllValues", trustOf(glue, `"ForAllValues:StringEquals":{"aws:SourceAccount":"`+own+`"}`), "service-principal", bare(glue), nil},
		{"Glue held by IfExists", trustOf(glue, `"StringEqualsIfExists":{"aws:SourceAccount":"`+own+`"}`), "service-account-workload", handed, cited(glue)},
		{"Glue held to the account or another", trustOf(glue, `"StringEquals":{"aws:SourceAccount":["`+own+`","`+other+`"]}`), "service-principal", bare(glue), nil},
		{"Glue held to another account", trustOf(glue, account(other)), "service-principal", bare(glue), nil},
		{"Glue held by an ARN naming no account", trustOf(glue, `"ArnLike":{"aws:SourceArn":"arn:aws:glue:us-east-1::table/*"}`), "service-principal", bare(glue), nil},
		{"SageMaker held to the account read", trustOf(sagemaker, account(own)), "service-account-workload", held(sagemaker, "resources in this account"), cited(sagemaker)},
		{"SageMaker held by its training jobs' ARN", trustOf(sagemaker, `"ArnLike":{"aws:SourceArn":"arn:aws:sagemaker:us-west-2:`+own+`:training-job/*"}`), "service-account-workload", held(sagemaker, "resources in this account"), cited(sagemaker)},
		{"SageMaker bare", trustOf(sagemaker, ""), "service-principal", bare(sagemaker), nil},
		{"VPC Flow Logs held to the account read", trustOf(flowLogs, account(own)), "service-account-workload", held(flowLogs, "flow logs in this account"), cited(flowLogs)},
		{"VPC Flow Logs held by its flow log's ARN", trustOf(flowLogs, account(own)+`,"ArnLike":{"aws:SourceArn":"arn:aws:ec2:us-east-1:`+own+`:vpc-flow-log/*"}`), "service-account-workload", held(flowLogs, "flow logs in this account"), cited(flowLogs)},
		{"VPC Flow Logs bare", trustOf(flowLogs, ""), "service-principal", bare(flowLogs), nil},
		{"CloudTrail held to the account read", trustOf("cloudtrail.amazonaws.com", account(own)), "service-principal", bare("cloudtrail.amazonaws.com"), nil},
		{"Redshift bare", trustOf("redshift.amazonaws.com", ""), "service-principal", bare("redshift.amazonaws.com"), nil},
		{"QuickSight bare", trustOf("quicksight.amazonaws.com", ""), "service-principal", bare("quicksight.amazonaws.com"), nil},
	} {
		answer, _ := answerPlaced(c.doc, nil, own, "", recognised, "")
		if len(answer.Grants) != 1 || len(answer.Grants[0].Populations) != 1 || answer.Grants[0].Populations[0].Basis != c.basis {
			t.Errorf("%s: grants %+v, want one population on %s", c.name, answer.Grants, c.basis)
		}
		a := ringsOf(t, admitsWith(nil, c.doc, nil, own, recognised))
		i := slices.IndexFunc(a.Beside, func(r Row) bool { return r.Place == "service" })
		if i < 0 {
			t.Errorf("%s: no line of cloud services", c.name)
			continue
		}
		if line := a.Beside[i]; line.Sentence != c.sentence || !slices.Equal(line.Citations, c.cited) {
			t.Errorf("%s: the line says %q citing %q\nwant %q citing %q", c.name, line.Sentence, line.Citations, c.sentence, c.cited)
		}
	}
	// a second statement letting SageMaker in with no condition is a way in
	// that no pin holds, so the line says what is true of every service
	two := policyOf(statement("A", sagemaker, account(own)), statement("B", sagemaker, ""))
	answer, _ := answerPlaced(two, nil, own, "", recognised, "")
	var bases []string
	for _, g := range answer.Grants {
		for _, p := range g.Populations {
			bases = append(bases, p.Basis)
		}
	}
	if !slices.Contains(bases, "service-principal") {
		t.Errorf("a pinned and a bare statement for SageMaker are placed on %v, want one on service-principal", bases)
	}
	a := ringsOf(t, admitsWith(nil, two, nil, own, recognised))
	if i := slices.IndexFunc(a.Beside, func(r Row) bool { return r.Place == "service" }); i < 0 || a.Beside[i].Sentence != bare(sagemaker) {
		t.Errorf("a pinned and a bare statement for SageMaker: the lines are %+v, want one saying %q", a.Beside, bare(sagemaker))
	}
}

// admittingNoneEnding is how a note on either key of conditions that name
// no account in common ends, after the parser's words.
const admittingNoneEnding = "; even so, the statement's conditions on aws:SourceAccount and aws:SourceArn name no account in common, so no request satisfies the statement"

// TestAHeldServiceHeldToNoAccountIsAdmittedByNobody: a statement's
// conditions hold together, and a request comes from one resource, in one
// account, so conditions on aws:SourceAccount and aws:SourceArn that name
// no account in common admit no request, and the grant is placed with
// nobody, which its sentence says, naming the accounts each condition
// names. Every note on either key ends saying so, read in a bundle or
// alone: no request satisfies the statement, whatever any one condition on
// a key says. A note keeps the parser's words before it, as the engine
// reads no condition apart from the others here, and a condition that pins
// nothing, as a negated operator, is not read at all; an IfExists beside a
// condition needing its key present pins, and is named. Conditions that
// share the account read alone hold the service to it, whichever others
// each names.
func TestAHeldServiceHeldToNoAccountIsAdmittedByNobody(t *testing.T) {
	const other, third = "444455556666", "777788889999"
	trustOf := func(condition string) string {
		return `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"config.amazonaws.com"},"Action":"sts:AssumeRole","Condition":{` + condition + `}}]}`
	}
	recorder := func(account string) string { return `"arn:aws:config:*:` + account + `:*"` }
	for _, c := range []struct {
		name, document string
		placement      []string
		basis          string
		sentence       string
	}{
		{"the account read, and another's recorder", trustOf(`"StringEquals":{"aws:SourceAccount":"` + bundleAccount + `"},"ArnLike":{"aws:SourceArn":` + recorder(other) + `}`), []string{"nobody"}, "",
			"This statement admits nobody through config.amazonaws.com: aws:SourceAccount names 123456789012 and aws:SourceArn names 444455556666, no account in common, and a request comes from one account's resource."},
		{"the account read or another, and a third's recorder", trustOf(`"StringEquals":{"aws:SourceAccount":["` + bundleAccount + `","` + other + `"]},"ArnLike":{"aws:SourceArn":` + recorder(third) + `}`), []string{"nobody"}, "",
			"This statement admits nobody through config.amazonaws.com: aws:SourceAccount names 123456789012 or 444455556666 and aws:SourceArn names 777788889999, no account in common, and a request comes from one account's resource."},
		{"the account read, another by IfExists, and another's recorder", trustOf(`"StringEquals":{"aws:SourceAccount":"` + bundleAccount + `"},"StringEqualsIfExists":{"aws:SourceAccount":"` + other + `"},"ArnLike":{"aws:SourceArn":` + recorder(other) + `}`), []string{"nobody"}, "",
			"This statement admits nobody through config.amazonaws.com: aws:SourceAccount names 123456789012, aws:SourceAccount names 444455556666 and aws:SourceArn names 444455556666, no account in common, and a request comes from one account's resource."},
		{"the account read, and another's recorder beside a recorder refused", trustOf(`"StringEquals":{"aws:SourceAccount":"` + bundleAccount + `"},"ArnLike":{"aws:SourceArn":` + recorder(other) + `},"StringNotEquals":{"aws:SourceArn":"arn:aws:config:us-east-1:` + other + `:x"}`), []string{"nobody"}, "",
			"This statement admits nobody through config.amazonaws.com: aws:SourceAccount names 123456789012 and aws:SourceArn names 444455556666, no account in common, and a request comes from one account's resource."},
		{"the account read or another, and its recorder or a third's", trustOf(`"StringEquals":{"aws:SourceAccount":["` + bundleAccount + `","` + other + `"]},"ArnLike":{"aws:SourceArn":[` + recorder(bundleAccount) + `,` + recorder(third) + `]}`), []string{"service"}, "service-account-workload", ""},
		{"the account read, and its recorder", trustOf(`"StringEquals":{"aws:SourceAccount":"` + bundleAccount + `"},"ArnLike":{"aws:SourceArn":` + recorder(bundleAccount) + `}`), []string{"service"}, "service-account-workload", ""},
	} {
		a := roleAnswer(t, findingsOf(t, bundleOf(t, nil, testRole{"recorder", c.document}), ""), 0)
		if len(a.Grants) != 1 {
			t.Fatalf("%s: grants %+v, want one", c.name, a.Grants)
		}
		g := a.Grants[0]
		var bases []string
		for _, p := range g.Populations {
			bases = append(bases, p.Basis)
		}
		if !slices.Equal(g.Placement, c.placement) || c.basis != "" && !slices.Equal(bases, []string{c.basis}) || c.basis == "" && len(bases) != 0 {
			t.Errorf("%s: placed %v on %v, want %v on %q", c.name, g.Placement, bases, c.placement, c.basis)
		}
		if c.sentence != "" && (g.Sentence != c.sentence || plain(g.Spans) != g.Sentence) {
			t.Errorf("%s: the grant says\n %q\nwant\n %q", c.name, g.Sentence, c.sentence)
		}
		// read alone, with no account, the conditions admit as they do in a
		// bundle where they share none, and a re-mark reads them alike
		alone := AdmitsFor([]byte(c.document), nil)
		if c.basis == "" && !slices.Equal(answerOf(t, alone).Grants[0].Placement, c.placement) {
			t.Errorf("%s: read alone, placed %v", c.name, answerOf(t, alone).Grants[0].Placement)
		}
		for _, read := range []Grant{g, answerOf(t, alone).Grants[0]} {
			if c.basis != "" {
				break
			}
			said := 0
			for _, n := range read.Notes {
				if n.Claim != "aws:sourceaccount" && n.Claim != "aws:sourcearn" {
					continue
				}
				said++
				if !strings.HasSuffix(n.Message, admittingNoneEnding) || strings.Contains(n.Message, "the engine reads it apart") {
					t.Errorf("%s: note %d, on conditions naming no account in common, says %q", c.name, n.Number, n.Message)
				}
			}
			if said < 2 {
				t.Errorf("%s: %d notes on aws:SourceAccount and aws:SourceArn, want one on each at least: %+v", c.name, said, read.Notes)
			}
		}
		if again := Remark(alone, nil, thisBuild, thisBuild); !bytes.Equal(again, asPlacedAgain(alone)) {
			t.Errorf("%s: read alone, re-marked as\n%s\nwant\n%s", c.name, again, alone)
		}
	}
}

// absentAndPresentEnding is how a note on either key of conditions that
// need one of them both absent and present ends, after the parser's words.
const absentAndPresentEnding = "; even so, one of the statement's conditions on aws:SourceAccount and aws:SourceArn needs its key absent from the request and another needs it present, so no request satisfies the statement"

// TestAHeldServiceWhoseConditionsContradictEachOtherIsAdmittedByNobody: a
// comparison on aws:SourceAccount or aws:SourceArn needs the key present,
// Null "true" on the same key needs it absent, and an IfExists naming
// another account pins it where another condition needs its key present,
// so Config, Bedrock or ECS tasks trusted on such conditions are admitted
// by nobody, which the grant's sentence says, and every note on either key
// ends saying why, read in a bundle or alone; a re-mark reads it alike,
// and declines notes that do not say so. Conditions that need nothing of
// both, a key held absent beside the other held to the account, or an
// IfExists on aws:SourceAccount beside a pin on aws:SourceArn alone, which
// a request without aws:SourceAccount meets, stay held to the account
// read.
func TestAHeldServiceWhoseConditionsContradictEachOtherIsAdmittedByNobody(t *testing.T) {
	const other = "444455556666"
	trustOf := func(service, condition string) string {
		return `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"` + service + `"},"Action":"sts:AssumeRole","Condition":{` + condition + `}}]}`
	}
	config, bedrock, ecs := "config.amazonaws.com", "bedrock.amazonaws.com", "ecs-tasks.amazonaws.com"
	recorder := `"aws:SourceArn":"arn:aws:config:*:` + bundleAccount + `:*"`
	tasks := `"aws:SourceArn":"arn:aws:ecs:us-east-1:` + bundleAccount + `:*"`
	job := `"aws:SourceArn":"arn:aws:bedrock:us-east-1:` + bundleAccount + `:model-customization-job/*"`
	for _, c := range []struct {
		name, document string
		basis          string
		sentence       string
		ending         string
	}{
		{"Config held to the account, and its key absent", trustOf(config, `"StringEquals":{"aws:SourceAccount":"`+bundleAccount+`"},"Null":{"aws:SourceAccount":"true"}`), "",
			"This statement admits nobody through config.amazonaws.com: its conditions need aws:SourceAccount absent from the request and also present in it.", absentAndPresentEnding},
		{"Config held to the account, and its key absent by a boolean", trustOf(config, `"StringEquals":{"aws:SourceAccount":"`+bundleAccount+`"},"Null":{"aws:SourceAccount":true}`), "",
			"This statement admits nobody through config.amazonaws.com: its conditions need aws:SourceAccount absent from the request and also present in it.", absentAndPresentEnding},
		{"Bedrock held to the account's jobs, and their key absent", trustOf(bedrock, `"ArnLike":{`+job+`},"Null":{"aws:SourceArn":"true"}`), "",
			"This statement admits nobody through bedrock.amazonaws.com: its conditions need aws:SourceArn absent from the request and also present in it.", absentAndPresentEnding},
		{"Config held to the account, and to another where present", trustOf(config, `"StringEquals":{"aws:SourceAccount":"`+bundleAccount+`"},"StringEqualsIfExists":{"aws:SourceAccount":"`+other+`"}`), "",
			"This statement admits nobody through config.amazonaws.com: aws:SourceAccount names 123456789012 and aws:SourceAccount names 444455556666, no account in common, and a request comes from one account's resource.", admittingNoneEnding},
		{"Bedrock with its key present, held to the account where present", trustOf(bedrock, `"Null":{"aws:SourceAccount":"false"},"StringEqualsIfExists":{"aws:SourceAccount":"`+bundleAccount+`"}`), "service-account-workload", "", ""},
		{"Bedrock held to the account, and its jobs' key absent", trustOf(bedrock, `"StringEquals":{"aws:SourceAccount":"`+bundleAccount+`"},"Null":{"aws:SourceArn":"true"}`), "service-account-workload", "", ""},
		{"Config held to the account's recorder, and to another where present", trustOf(config, `"ArnLike":{`+recorder+`},"StringEqualsIfExists":{"aws:SourceAccount":"`+other+`"}`), "service-account-workload", "", ""},
		{"ECS tasks held to the account, and its key absent", trustOf(ecs, `"StringEquals":{"aws:SourceAccount":"`+bundleAccount+`"},"Null":{"aws:SourceAccount":"true"}`), "",
			"This statement admits nobody through ecs-tasks.amazonaws.com: its conditions need aws:SourceAccount absent from the request and also present in it.", absentAndPresentEnding},
		{"ECS tasks held to the account's tasks, and to another where present", trustOf(ecs, `"ArnLike":{`+tasks+`},"StringEqualsIfExists":{"aws:SourceAccount":"`+other+`"}`), "service-account-workload", "", ""},
	} {
		f := findingsOf(t, bundleOf(t, nil, testRole{"held", c.document}), "")
		a := roleAnswer(t, f, 0)
		if len(a.Grants) != 1 {
			t.Fatalf("%s: grants %+v, want one", c.name, a.Grants)
		}
		g := a.Grants[0]
		var bases []string
		for _, p := range g.Populations {
			bases = append(bases, p.Basis)
		}
		if c.basis != "" {
			if !slices.Equal(g.Placement, []string{"service"}) || !slices.Equal(bases, []string{c.basis}) {
				t.Errorf("%s: placed %v on %v, want service on %q", c.name, g.Placement, bases, c.basis)
			}
			continue
		}
		if !slices.Equal(g.Placement, []string{"nobody"}) || len(bases) != 0 {
			t.Errorf("%s: placed %v on %v, want nobody", c.name, g.Placement, bases)
		}
		if g.Sentence != c.sentence || plain(g.Spans) != g.Sentence {
			t.Errorf("%s: the grant says\n %q\nwant\n %q", c.name, g.Sentence, c.sentence)
		}
		alone := AdmitsFor([]byte(c.document), nil)
		for _, r := range []struct {
			how  string
			read Grant
		}{{"in a bundle", g}, {"alone", answerOf(t, alone).Grants[0]}} {
			how, read := r.how, r.read
			if !slices.Equal(read.Placement, []string{"nobody"}) {
				t.Errorf("%s, read %s: placed %v", c.name, how, read.Placement)
			}
			said := 0
			for _, n := range read.Notes {
				if n.Claim != "aws:sourceaccount" && n.Claim != "aws:sourcearn" {
					continue
				}
				said++
				if !strings.HasSuffix(n.Message, c.ending) || strings.Contains(n.Message, "the engine reads it apart") {
					t.Errorf("%s, read %s: note %d says %q, want it to end %q", c.name, how, n.Number, n.Message, c.ending)
				}
			}
			if said < 2 {
				t.Errorf("%s, read %s: %d notes on aws:SourceAccount and aws:SourceArn, want two at least: %+v", c.name, how, said, read.Notes)
			}
		}
		if again := Remark(alone, nil, thisBuild, thisBuild); !bytes.Equal(again, asPlacedAgain(alone)) {
			t.Errorf("%s: read alone, re-marked as\n%s\nwant\n%s", c.name, again, alone)
		}
		for _, now := range []string{"", "aws:" + bundleAccount} {
			again := remarkNow(f.Roles[0].Answer, now)
			if _, declined := declinedOf(again); declined || !slices.Equal(answerOf(t, again).Grants[0].Placement, []string{"nobody"}) {
				t.Errorf("%s: kept by the scan, re-marked with %q as\n%s", c.name, now, again)
			}
		}
		bare := grantsEdited(t, alone, func(g map[string]any) {
			for _, n := range g["notes"].([]any) {
				note := n.(map[string]any)
				note["message"] = strings.TrimSuffix(note["message"].(string), c.ending)
			}
		})
		if d, ok := declinedOf(Remark(bare, nil, thisBuild, thisBuild)); !ok || d.Declined != "answer" {
			t.Errorf("%s: notes keeping the parser's words alone, re-marked: not declined as no answer this build writes", c.name)
		}
	}
}

// TestAHeldServiceNotesOnlyTheConditionsThatHoldIt: a note on a condition
// key is said to hold the service to the account's own resources only
// where every condition on that key pins accounts and the conditions
// together hold it to the account read; another key beside it, pinning
// none, keeps the parser's words, and conditions that each name another
// account beside the account read, and share it alone, are each said to
// hold it. And the fix of a held population speaks for its own statement:
// another statement may let the same service in with no condition.
func TestAHeldServiceNotesOnlyTheConditionsThatHoldIt(t *testing.T) {
	const own, other = "111122223333", "444455556666"
	read := ring.ReadDeclarations("aws:" + own).Owners
	doc := policyOf(`{"Sid":"A","Effect":"Allow","Principal":{"Service":"config.amazonaws.com"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:SourceAccount":"` + own + `"},"StringEqualsIfExists":{"aws:SourceArn":"arn:aws:config:us-east-1:` + other + `:*"}}}`)
	answer, _ := answerPlaced(doc, nil, own, "", read, "")
	if len(answer.Grants) != 1 || answer.Grants[0].Populations[0].Basis != "service-account-workload" {
		t.Fatalf("grants %+v, want one held to the account read", answer.Grants)
	}
	for _, n := range answer.Grants[0].Notes {
		switch held := strings.Contains(n.Message, "this account's own resources"); {
		case n.Claim == "aws:sourcearn" && held:
			t.Errorf("note %d says a condition naming another account holds the service: %q", n.Number, n.Message)
		case n.Claim == "aws:sourceaccount" && !held:
			t.Errorf("note %d does not say the condition holding the service is read: %q", n.Number, n.Message)
		}
	}
	together := policyOf(`{"Sid":"A","Effect":"Allow","Principal":{"Service":"config.amazonaws.com"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:SourceAccount":["` + own + `","` + other + `"]},"ArnLike":{"aws:SourceArn":["arn:aws:config:*:` + own + `:*","arn:aws:config:*:777788889999:*"]}}}`)
	answer, _ = answerPlaced(together, nil, own, "", read, "")
	if len(answer.Grants) != 1 || answer.Grants[0].Populations[0].Basis != "service-account-workload" {
		t.Fatalf("grants %+v, want one held to the account read", answer.Grants)
	}
	said := 0
	for _, n := range answer.Grants[0].Notes {
		if n.Claim != "aws:sourceaccount" && n.Claim != "aws:sourcearn" {
			continue
		}
		said++
		if !strings.Contains(n.Message, "this account's own resources") || strings.Contains(n.Message, "not constrained") {
			t.Errorf("note %d, of conditions holding the service together, says %q", n.Number, n.Message)
		}
	}
	if said < 2 {
		t.Errorf("%d notes on aws:SourceAccount and aws:SourceArn, want one on each at least: %+v", said, answer.Grants[0].Notes)
	}
	two := policyOf(`{"Sid":"A","Effect":"Allow","Principal":{"Service":"config.amazonaws.com"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:SourceAccount":"`+own+`"}}}`, `{"Sid":"B","Effect":"Allow","Principal":{"Service":"config.amazonaws.com"},"Action":"sts:AssumeRole"}`)
	answer, _ = answerPlaced(two, nil, own, "", read, "")
	for _, g := range answer.Grants {
		for _, p := range g.Populations {
			if p.Basis == "service-account-workload" && (p.Way.Fix == nil || strings.Contains(p.Way.Fix.Sentence, " alone") || !strings.Contains(p.Way.Fix.Sentence, "this statement")) {
				t.Errorf("grant %d: the fix %+v does not speak for its own statement", g.Number, p.Way.Fix)
			}
		}
	}
}

// TestADenyWithNoConditionTakesOutWhatItRefusesWhole: IAM's "An explicit
// deny in either of these policies overrides the allow"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html),
// for every kind of principal the parser models. A population an Allow
// lets in, beside a Deny of the same policy the parser reads exactly that
// refuses every request of it, is left out of the rings, and an Allow left
// with none is placed with nobody, its sentence naming the Deny: an
// account by its root ARN or its id, a role, a user, a role of an account
// whose root a Deny names, an account beside a Deny on "*", "*" beside
// "*", {"AWS": "*"} beside {"AWS": "*"}, a service, GitHub's tokens and a
// SAML provider's sign-ins, each beside a Deny naming it. A Deny on "*"
// itself through sts:AssumeRole reaches service principals, as AWS's
// example of aws:PrincipalIsAWSService shows by sparing them with a
// condition
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html),
// so it takes out a service and the face of "*" for services, and of a face
// for services and SAML sign-ins alike it takes out the services and keeps
// the sign-ins.
//
// What a Deny is not shown to refuse whole stays placed, an upper bound: a
// Deny naming one role of an account the Allow names whole; one whose
// condition the parser does not evaluate, which says it is not applied, as
// does one naming a service spelled otherwise than the Allow spells it,
// since "Do not try to guess the service principal, because it is
// case-sensitive and the format can vary across AWS services."
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-service.html);
// {"AWS": "*"}, which no page read shows reaching a service principal; one
// on another action, or on "*" through a token's action, which no page read
// shows reaching a token, or through sts:*; one on another service; and a
// Deny of a principal the parser does not model, as a CanonicalUser. A
// Deny on "*" through sts:AssumeRole does not touch tokens presented
// through sts:AssumeRoleWithWebIdentity, so GitHub's tokens beside it stay.
// Each answer is marked again alike, from the answer kept, with the owners
// kept and with one declared since.
func TestADenyWithNoConditionTakesOutWhatItRefusesWhole(t *testing.T) {
	const own = "111122223333"
	const (
		assume = "sts:AssumeRole"
		web    = "sts:AssumeRoleWithWebIdentity"
		saml   = "sts:AssumeRoleWithSAML"
	)
	statement := func(effect string, principal, action any, condition map[string]any) map[string]any {
		s := map[string]any{"Effect": effect, "Principal": principal, "Action": action}
		if condition != nil {
			s["Condition"] = condition
		}
		return s
	}
	allow := func(principal, action any) map[string]any { return statement("Allow", principal, action, nil) }
	deny := func(principal, action any) map[string]any { return statement("Deny", principal, action, nil) }
	const ecs, lambda = "ecs-tasks.amazonaws.com", "lambda.amazonaws.com"
	const ecsUpper = "ECS-TASKS.AMAZONAWS.COM"
	const (
		root  = "arn:aws:iam::444455556666:root"
		role  = "arn:aws:iam::444455556666:role/ci"
		user  = "arn:aws:iam::444455556666:user/bob"
		okta  = "arn:aws:iam::" + own + ":saml-provider/Okta"
		gh    = "arn:aws:iam::" + own + ":oidc-provider/token.actions.githubusercontent.com"
		ghIss = "https://token.actions.githubusercontent.com"
	)
	service := func(name string) map[string]any { return map[string]any{"Service": name} }
	awsOf := func(arn string) map[string]any { return map[string]any{"AWS": arn} }
	federated := func(arn string) map[string]any { return map[string]any{"Federated": arn} }
	sourceAccount := map[string]any{"StringNotEquals": map[string]any{"aws:SourceAccount": own}}
	samlAudience := map[string]any{"StringEquals": map[string]any{"SAML:aud": "https://signin.aws.amazon.com/saml"}}
	acmeRepositories := map[string]any{"StringEquals": map[string]any{"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}, "StringLike": map[string]any{"token.actions.githubusercontent.com:sub": "repo:acme/*"}}
	const canonical = "79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be"
	svc := func(name string) trust.IssuerRef { return aws.ServiceIssuerPrefix + trust.IssuerRef(name) }
	cases := []struct {
		name       string
		statements []any
		// refused maps the issuer of each Allow refused whole to the
		// issuer of the Deny that refuses it, "" for the face of "*" that
		// names none; every other Allow stays placed
		refused map[trust.IssuerRef]trust.IssuerRef
		// line is whether a line of cloud services is left; notApplied
		// whether the Deny says it is not applied
		line, notApplied bool
		headline         string
	}{
		{"a service beside a Deny naming it", []any{allow(service(ecs), assume), deny(service(ecs), assume)}, map[trust.IssuerRef]trust.IssuerRef{svc(ecs): svc(ecs)}, false, false, "Nothing outside your company can assume this role."},
		{"a service beside a Deny on every principal", []any{allow(service(lambda), assume), deny("*", assume)}, map[trust.IssuerRef]trust.IssuerRef{svc(lambda): ""}, false, false, "Nothing outside your company can assume this role."},
		{"a service beside a Deny on every principal, through sts:AssumeRole and sts:TagSession", []any{allow(service(lambda), assume), deny("*", []string{assume, "sts:TagSession"})}, map[trust.IssuerRef]trust.IssuerRef{svc(lambda): ""}, false, false, "Nothing outside your company can assume this role."},
		{"a service spelled in capitals beside a Deny spelling it so", []any{allow(service(ecsUpper), assume), deny(service(ecsUpper), assume)}, map[trust.IssuerRef]trust.IssuerRef{svc(ecs): svc(ecs)}, false, false, "Nothing outside your company can assume this role."},
		{"a service beside a Deny spelling it in capitals", []any{allow(service(ecs), assume), deny(service(ecsUpper), assume)}, nil, true, true, ecs + " can assume this role."},
		{"a service spelled in capitals beside a Deny spelling it in lower case", []any{allow(service(ecsUpper), assume), deny(service(ecs), assume)}, nil, true, true, ecs + " can assume this role."},
		{"a service beside a Deny naming it on a condition not evaluated", []any{allow(service(ecs), assume), statement("Deny", service(ecs), assume, sourceAccount)}, nil, true, true, ecs + " can assume this role."},
		{"a service beside a Deny on every AWS principal", []any{allow(service(ecs), assume), deny(awsOf("*"), assume)}, nil, true, false, ecs + " can assume this role."},
		{"a service beside a Deny naming it on another action", []any{allow(service(ecs), assume), deny(service(ecs), "sts:TagSession")}, nil, true, false, ecs + " can assume this role."},
		{"a service beside a Deny on every principal, through web identities alone", []any{allow(service(ecs), assume), deny("*", web)}, nil, true, false, ecs + " can assume this role."},
		{"a service beside a Deny on every principal, through every action of STS", []any{allow(service(ecs), assume), deny("*", "sts:*")}, nil, true, false, ecs + " can assume this role."},
		{"a service beside a Deny naming another", []any{allow(service(ecs), assume), deny(service(lambda), assume)}, nil, true, false, ecs + " can assume this role."},
		{"an account by its root beside a Deny naming it", []any{allow(awsOf(root), assume), deny(awsOf(root), assume)}, map[trust.IssuerRef]trust.IssuerRef{aws.AWSPrincipalIssuer: aws.AWSPrincipalIssuer}, false, false, "Nothing outside your company can assume this role."},
		{"an account by its id beside a Deny naming it", []any{allow(awsOf("444455556666"), assume), deny(awsOf("444455556666"), assume)}, map[trust.IssuerRef]trust.IssuerRef{aws.AWSPrincipalIssuer: aws.AWSPrincipalIssuer}, false, false, "Nothing outside your company can assume this role."},
		{"a role beside a Deny naming it", []any{allow(awsOf(role), assume), deny(awsOf(role), assume)}, map[trust.IssuerRef]trust.IssuerRef{aws.AWSPrincipalIssuer: aws.AWSPrincipalIssuer}, false, false, "Nothing outside your company can assume this role."},
		{"a user beside a Deny naming it", []any{allow(awsOf(user), assume), deny(awsOf(user), assume)}, map[trust.IssuerRef]trust.IssuerRef{aws.AWSPrincipalIssuer: aws.AWSPrincipalIssuer}, false, false, "Nothing outside your company can assume this role."},
		{"a role beside a Deny naming its account's root", []any{allow(awsOf(role), assume), deny(awsOf(root), assume)}, map[trust.IssuerRef]trust.IssuerRef{aws.AWSPrincipalIssuer: aws.AWSPrincipalIssuer}, false, false, "Nothing outside your company can assume this role."},
		{"an account beside a Deny naming one role of it", []any{allow(awsOf(root), assume), deny(awsOf(role), assume)}, nil, false, false, "A named outsider can assume this role."},
		{"an account beside a Deny on every principal", []any{allow(awsOf(root), assume), deny("*", assume)}, map[trust.IssuerRef]trust.IssuerRef{aws.AWSPrincipalIssuer: aws.AWSPrincipalIssuer}, false, false, "Nothing outside your company can assume this role."},
		{"every principal beside a Deny on every principal", []any{allow("*", assume), deny("*", assume)}, map[trust.IssuerRef]trust.IssuerRef{aws.AWSPrincipalIssuer: aws.AWSPrincipalIssuer, "": ""}, false, false, "Nothing outside your company can assume this role."},
		{"every AWS principal beside a Deny on every AWS principal", []any{allow(awsOf("*"), assume), deny(awsOf("*"), assume)}, map[trust.IssuerRef]trust.IssuerRef{aws.AWSPrincipalIssuer: aws.AWSPrincipalIssuer}, true, false, "Any cloud service can assume this role."},
		{"every principal, through sts:AssumeRole and SAML, beside a Deny on every principal", []any{allow("*", []string{assume, saml}), deny("*", assume)}, map[trust.IssuerRef]trust.IssuerRef{aws.AWSPrincipalIssuer: aws.AWSPrincipalIssuer}, false, false, "People any SAML provider in this account signs in can assume this role."},
		{"GitHub's tokens beside a Deny naming the provider", []any{allow(federated(gh), web), deny(federated(gh), web)}, map[trust.IssuerRef]trust.IssuerRef{ghIss: ghIss}, false, false, "Nothing outside your company can assume this role."},
		{"GitHub's tokens of one owner beside a Deny on every principal", []any{statement("Allow", federated(gh), web, acmeRepositories), deny("*", assume)}, nil, false, false, "Only tokens whose subject begins repo:acme/ can assume this role."},
		{"GitHub's tokens beside a Deny on every principal through web identities", []any{allow(federated(gh), web), deny("*", web)}, nil, false, false, "Anyone on GitHub can assume this role."},
		{"a SAML provider's sign-ins beside a Deny naming it", []any{allow(federated(okta), saml), deny(federated(okta), saml)}, map[trust.IssuerRef]trust.IssuerRef{okta: okta}, false, false, "Nothing outside your company can assume this role."},
		{"a SAML provider's sign-ins beside a Deny naming it on a condition not evaluated", []any{allow(federated(okta), saml), statement("Deny", federated(okta), saml, samlAudience)}, nil, false, true, "People Okta signs in can assume this role."},
		{"a canonical user beside a Deny naming it", []any{allow(map[string]any{"CanonicalUser": canonical}, assume), deny(map[string]any{"CanonicalUser": canonical}, assume)}, nil, false, false, "Not ruled out: anyone."},
	}
	for _, c := range cases {
		doc, err := json.Marshal(map[string]any{"Version": "2012-10-17", "Statement": c.statements})
		if err != nil {
			t.Fatal(err)
		}
		kept := AdmitsFor(doc, nil)
		a := answerOf(t, kept)
		if a.Headline.Sentence != c.headline {
			t.Errorf("%s: headline %q; want %q", c.name, a.Headline.Sentence, c.headline)
		}
		if line := slices.ContainsFunc(a.Beside, func(r Row) bool { return r.Place == "service" }); line != c.line {
			t.Errorf("%s: a line of cloud services %t; want %t", c.name, line, c.line)
		}
		var denied []int
		for _, g := range a.Grants {
			if g.Effect != "Allow" {
				continue
			}
			by, refused := c.refused[trust.IssuerRef(g.Issuer)]
			if !refused {
				if slices.Contains(g.Placement, "nobody") || len(g.Populations) == 0 {
					t.Errorf("%s: grant %d, of %q, placed %v; want it placed", c.name, g.Number, g.Issuer, g.Placement)
				}
				continue
			}
			d := slices.IndexFunc(a.Grants, func(d Grant) bool { return d.Effect == "Deny" && d.Issuer == string(by) })
			if d < 0 {
				t.Fatalf("%s: no Deny of %q among %+v", c.name, by, a.Grants)
			}
			want := "Grant " + strconv.Itoa(a.Grants[d].Number) + " refuses every request this grant admits: an explicit Deny overrides an Allow, so nobody gets in through it."
			if !slices.Equal(g.Placement, []string{"nobody"}) || g.Sentence != want {
				t.Errorf("%s: grant %d, of %q, placed %v, saying %q; want it placed with nobody, saying %q", c.name, g.Number, g.Issuer, g.Placement, g.Sentence, want)
			}
			denied = append(denied, g.Number)
		}
		// the face of "*" for services and SAML sign-ins keeps the sign-ins
		if strings.Contains(c.name, "through sts:AssumeRole and SAML") {
			face := a.Grants[slices.IndexFunc(a.Grants, func(g Grant) bool { return g.Effect == "Allow" && g.Issuer == "" })]
			if !slices.Equal(face.Placement, []string{"saml"}) {
				t.Errorf("%s: the face of \"*\" with no issuer placed %v; want the SAML sign-ins alone", c.name, face.Placement)
			}
		}
		if len(denied) > 0 {
			listed := capitalised(grantsNamed(denied)) + " " + verbFor(len(denied), "is", "are each") + " refused whole by a Deny of this policy, so " + verbFor(len(denied), "it is", "they are") + " in no ring."
			if a.Nobody == nil || !slices.Equal(a.Nobody.GrantNumbers, denied) || a.Nobody.Sentence != listed {
				t.Errorf("%s: nobody %+v; want grants %v listed, saying %q", c.name, a.Nobody, denied, listed)
			}
		}
		if a.Refused == nil {
			t.Fatalf("%s: no Deny listed as refusing", c.name)
		}
		n := len(a.Refused.GrantNumbers)
		listed := capitalised(grantsNamed(a.Refused.GrantNumbers)) + verbFor(n, " refuses, so it is", " refuse, so they are") + " in no ring; the rings may be wider than what " + verbFor(n, "it leaves", "they leave") + ", never narrower."
		if a.Refused.Sentence != listed {
			t.Errorf("%s: the Denies listed as %q; want %q", c.name, a.Refused.Sentence, listed)
		}
		if c.notApplied {
			d := a.Grants[slices.IndexFunc(a.Grants, func(d Grant) bool { return d.Effect == "Deny" })]
			if !slices.ContainsFunc(d.Notes, func(n Note) bool {
				return strings.Contains(n.Message, "could not be fully evaluated, so it is not applied")
			}) {
				t.Errorf("%s: the Deny does not say it is not applied: %+v", c.name, d.Notes)
			}
		}
		if got, want := remarkNow(kept, ""), asPlacedAgain(kept); !bytes.Equal(got, want) {
			at := firstDifference(got, want)
			t.Errorf("%s: marked again with the owners kept\n...%s...\nkept\n...%s...", c.name, around(got, at), around(want, at))
		}
		declared := "aws:" + own
		if got, want := remarkNow(kept, declared), asPlacedAgain(AdmitsFor(doc, []byte(declared))); !bytes.Equal(got, want) {
			at := firstDifference(got, want)
			t.Errorf("%s: marked again with %s\n...%s...\nread with it\n...%s...", c.name, declared, around(got, at), around(want, at))
		}
	}
}

// withoutAccount is a principal's text or, of an OIDC provider's ARN, what
// follows the account.
func withoutAccount(text string) string {
	if _, provider, ok := strings.Cut(text, ":oidc-provider/"); ok {
		return "oidc-provider/" + provider
	}
	return text
}

// TestADenyRefusesOnlyThePrincipalItNamesAsWritten: a Deny takes a
// population of an Allow out of the rings only where it names the Allow's
// principal as IAM compares it, the text written, or a form AWS documents
// as naming that principal or holding it. On AWS's Principal element page
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html),
// "The account ARN and the shortened account ID behave the same way.", the
// ARN written "arn:aws:iam::123456789012:root", and "Using the account ARN
// in the Principal element does not limit permissions to only the root user
// of the account."; on its NotPrincipal page, naming a principal without its
// account "might deny access to the entire account containing the
// principal"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notprincipal.html).
// So an account's id and its root ARN refuse each other, and either refuses
// a role of the account in the partition the ARN names.
//
// Any other Deny the engine's reading files with the Allow, under one
// issuer or one account, though it writes the principal otherwise, is not
// applied, and says so, and the way in stays open as it is beside no Deny:
// an OIDC provider's ARN in another account or partition, with a slash at
// its end or its host in capitals, the bare host, the host with its scheme,
// a built-in provider's name in another case, and an account's root in
// another partition. Each is read both ways round, and each answer is
// marked again alike. Before, every one of them read "Nothing outside your
// company can assume this role.", where v0.8.0 said, of the first, "Anyone
// on GitHub can assume this role."
func TestADenyRefusesOnlyThePrincipalItNamesAsWritten(t *testing.T) {
	const (
		assume = "sts:AssumeRole"
		web    = "sts:AssumeRoleWithWebIdentity"
		gh     = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"
		host   = "token.actions.githubusercontent.com"
		other  = "444455556666"
	)
	type pair struct {
		name, member, allow, deny, action string
		// documented: the Deny names the Allow's principal, or holds it, as
		// AWS documents, and refuses it whole
		documented bool
	}
	pairs := []pair{
		{"a provider's ARN in another account", "Federated", gh, "arn:aws:iam::999988887777:oidc-provider/" + host, web, false},
		{"the provider's bare host", "Federated", gh, host, web, false},
		{"the provider's host with its scheme", "Federated", gh, "https://" + host, web, false},
		{"the provider's ARN in another partition", "Federated", gh, "arn:aws-cn:iam::111122223333:oidc-provider/" + host, web, false},
		{"the provider's ARN with a slash at its end", "Federated", gh, gh + "/", web, false},
		{"the provider's ARN with its host in capitals", "Federated", gh, "arn:aws:iam::111122223333:oidc-provider/TOKEN.ACTIONS.GITHUBUSERCONTENT.COM", web, false},
		{"a built-in provider's name in another case", "Federated", "accounts.google.com", "Accounts.Google.com", web, false},
		{"an account's root in another partition", "AWS", "arn:aws:iam::" + other + ":root", "arn:aws-cn:iam::" + other + ":root", assume, false},
		{"an account's id beside its root in another partition", "AWS", other, "arn:aws-cn:iam::" + other + ":root", assume, false},
		{"a role beside its account's root in another partition", "AWS", "arn:aws:iam::" + other + ":role/ci", "arn:aws-cn:iam::" + other + ":root", assume, false},
		{"a role in another partition beside its account's id", "AWS", "arn:aws-cn:iam::" + other + ":role/ci", other, assume, false},
		{"an account's id beside its root ARN", "AWS", other, "arn:aws:iam::" + other + ":root", assume, true},
		{"a role beside its account's id", "AWS", "arn:aws:iam::" + other + ":role/ci", other, assume, true},
	}
	var cases []pair
	for _, p := range pairs {
		cases = append(cases, p)
		if p.name == "a role beside its account's id" || strings.HasPrefix(p.name, "a role ") {
			continue // a role does not hold an account
		}
		mirror := p
		mirror.name, mirror.allow, mirror.deny = p.name+", the other way round", p.deny, p.allow
		cases = append(cases, mirror)
	}
	policy := func(statements ...map[string]any) []byte {
		doc, err := json.Marshal(map[string]any{"Version": "2012-10-17", "Statement": statements})
		if err != nil {
			t.Fatal(err)
		}
		return doc
	}
	statement := func(effect, member, principal, action string) map[string]any {
		return map[string]any{"Effect": effect, "Principal": map[string]any{member: principal}, "Action": action}
	}
	for _, c := range cases {
		doc := policy(statement("Allow", c.member, c.allow, c.action), statement("Deny", c.member, c.deny, c.action))
		kept := AdmitsFor(doc, nil)
		a := answerOf(t, kept)
		alone := answerOf(t, AdmitsFor(policy(statement("Allow", c.member, c.allow, c.action)), nil))
		allow := a.Grants[slices.IndexFunc(a.Grants, func(g Grant) bool { return g.Effect == "Allow" })]
		deny := a.Grants[slices.IndexFunc(a.Grants, func(g Grant) bool { return g.Effect == "Deny" })]
		notApplied := slices.ContainsFunc(deny.Notes, func(n Note) bool {
			return strings.Contains(n.Message, "could not be fully evaluated, so it is not applied")
		})
		// A provider is named without its ARN, which holds an account's number,
		// and where two names are one, what differs stands before it.
		denied, allowed := withoutAccount(c.deny), withoutAccount(c.allow)
		said := strconv.QuoteToASCII(denied) + " is written otherwise than " + strconv.QuoteToASCII(allowed) + ", which "
		if denied == allowed {
			said = "the " + c.member + " principal " + strconv.QuoteToASCII(denied) + " is written otherwise than the one of that name which statement[0] allows, in what stands before the name, and "
		}
		writtenOtherwise := slices.ContainsFunc(deny.Notes, func(n Note) bool {
			return strings.Contains(n.Message, said) && (c.member != "Federated" || !strings.Contains(n.Message, "111122223333") && !strings.Contains(n.Message, "999988887777"))
		})
		if c.documented {
			want := "Grant " + strconv.Itoa(deny.Number) + " refuses every request this grant admits: an explicit Deny overrides an Allow, so nobody gets in through it."
			if !slices.Equal(allow.Placement, []string{"nobody"}) || allow.Sentence != want || notApplied || writtenOtherwise {
				t.Errorf("%s: Allow %q beside Deny %q placed %v, saying %q, the Deny not applied %t; want it refused whole, saying %q", c.name, c.allow, c.deny, allow.Placement, allow.Sentence, notApplied, want)
			}
		} else {
			if slices.Contains(allow.Placement, "nobody") || len(allow.Populations) == 0 || a.Headline.Sentence != alone.Headline.Sentence {
				t.Errorf("%s: Allow %q beside Deny %q placed %v, headline %q; want it placed as beside no Deny, headline %q", c.name, c.allow, c.deny, allow.Placement, a.Headline.Sentence, alone.Headline.Sentence)
			}
			if !notApplied || !writtenOtherwise || deny.Exact {
				t.Errorf("%s: Deny %q beside Allow %q exact %t, notes %+v; want it not applied, written otherwise than the Allow", c.name, c.deny, c.allow, deny.Exact, deny.Notes)
			}
		}
		if c.allow == gh && c.deny == "arn:aws:iam::999988887777:oidc-provider/"+host && a.Headline.Sentence != "Anyone on GitHub can assume this role." {
			t.Errorf("%s: headline %q; want v0.8.0's, %q", c.name, a.Headline.Sentence, "Anyone on GitHub can assume this role.")
		}
		if got, want := remarkNow(kept, ""), asPlacedAgain(kept); !bytes.Equal(got, want) {
			at := firstDifference(got, want)
			t.Errorf("%s: marked again with the owners kept\n...%s...\nkept\n...%s...", c.name, around(got, at), around(want, at))
		}
		declared := "aws:111122223333"
		if got, want := remarkNow(kept, declared), asPlacedAgain(AdmitsFor(doc, []byte(declared))); !bytes.Equal(got, want) {
			at := firstDifference(got, want)
			t.Errorf("%s: marked again with %s\n...%s...\nread with it\n...%s...", c.name, declared, around(got, at), around(want, at))
		}
	}
}

// TestASAMLDenyIsReadExactlyOnlyOfOneProvider: a Deny of a SAML provider
// that writes no condition refuses every sign-in through it, and its words
// say so, "every sign-in through" the provider's ARN; so it is read
// exactly only of an ARN that names one provider of an account as IAM
// writes it: a partition, no region, the account's 12-digit id, and a
// provider's name, which CreateSAMLProvider takes as `[\w._-]+`
// (https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateSAMLProvider.html).
// A Deny on "saml-provider/*", on "saml-provider/" or on an ARN with a
// region names no one provider, and read exactly it said it refused every
// sign-in through such an ARN, as if through every provider; written in a
// Federated member written twice, which a JSON decoder may keep either copy
// of, it is not known to be deployed. Each is not applied, and says so, and
// the provider's sign-ins stay placed as beside no Deny.
func TestASAMLDenyIsReadExactlyOnlyOfOneProvider(t *testing.T) {
	const okta = "arn:aws:iam::111122223333:saml-provider/Okta"
	allow := `{"Effect": "Allow", "Principal": {"Federated": "` + okta + `"}, "Action": "sts:AssumeRoleWithSAML"}`
	for _, deny := range []string{
		`{"Effect": "Deny", "Principal": {"Federated": "arn:aws:iam::111122223333:saml-provider/*"}, "Action": "sts:AssumeRoleWithSAML"}`,
		`{"Effect": "Deny", "Principal": {"Federated": "arn:aws:iam::111122223333:saml-provider/"}, "Action": "sts:AssumeRoleWithSAML"}`,
		`{"Effect": "Deny", "Principal": {"Federated": "arn:aws:iam:us-east-1:111122223333:saml-provider/Okta"}, "Action": "sts:AssumeRoleWithSAML"}`,
		`{"Effect": "Deny", "Principal": {"Federated": "arn:aws:iam::111122223333:saml-provider/Ok*"}, "Action": "sts:AssumeRoleWithSAML"}`,
		`{"Effect": "Deny", "Principal": {"Federated": "` + okta + `", "Federated": "` + okta + `"}, "Action": "sts:AssumeRoleWithSAML"}`,
	} {
		doc := []byte(`{"Version": "2012-10-17", "Statement": [` + allow + `, ` + deny + `]}`)
		a := answerOf(t, AdmitsFor(doc, nil))
		alone := answerOf(t, AdmitsFor([]byte(`{"Version": "2012-10-17", "Statement": [`+allow+`]}`), nil))
		for _, g := range a.Grants {
			switch g.Effect {
			case "Deny":
				notApplied := slices.ContainsFunc(g.Notes, func(n Note) bool {
					return strings.Contains(n.Message, "could not be fully evaluated, so it is not applied")
				})
				if g.Exact || !notApplied || strings.Contains(g.Sentence, "every sign-in through") {
					t.Errorf("%s: the Deny exact %t, not applied %t, saying %q; want it not applied, and saying so", deny, g.Exact, notApplied, g.Sentence)
				}
			case "Allow":
				if slices.Contains(g.Placement, "nobody") || a.Headline.Sentence != alone.Headline.Sentence {
					t.Errorf("%s: the Allow placed %v, headline %q; want it placed as beside no Deny, %q", deny, g.Placement, a.Headline.Sentence, alone.Headline.Sentence)
				}
			}
		}
	}
}

// TestARemarkBesideADenyPlacesAsTheReadDid: a re-mark has no statement to
// read, so what a Deny refuses whole is said again from the grants the
// answer kept, and a grant is placed again only where the answer kept it
// so. An answer whose Allow a Deny refuses whole, in part or not at all,
// is marked again as the read with the same owners gave it, and with an
// owner declared since as the read with that owner gives it. An answer
// kept with an Allow refused whole whose Deny was cut out of it is
// declined, never placed; one kept with an Allow placed whose populations
// were cut out of it is declined, never placed with nobody.
func TestARemarkBesideADenyPlacesAsTheReadDid(t *testing.T) {
	const (
		own  = "111122223333"
		root = "arn:aws:iam::444455556666:root"
		role = "arn:aws:iam::444455556666:role/ci"
		okta = "arn:aws:iam::" + own + ":saml-provider/Okta"
		gh   = "arn:aws:iam::" + own + ":oidc-provider/token.actions.githubusercontent.com"
	)
	policy := func(statements ...string) []byte {
		return []byte(`{"Version": "2012-10-17", "Statement": [` + strings.Join(statements, ", ") + `]}`)
	}
	refusedWhole := policy(`{"Effect": "Allow", "Principal": {"AWS": "`+root+`"}, "Action": "sts:AssumeRole"}`, `{"Effect": "Deny", "Principal": {"AWS": "`+root+`"}, "Action": "sts:AssumeRole"}`)
	refusedInPart := policy(`{"Effect": "Allow", "Principal": {"AWS": "`+root+`"}, "Action": "sts:AssumeRole"}`, `{"Effect": "Deny", "Principal": {"AWS": "`+role+`"}, "Action": "sts:AssumeRole"}`)
	for _, doc := range [][]byte{
		refusedWhole,
		refusedInPart,
		policy(`{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}`, `{"Effect": "Deny", "Principal": "*", "Action": "sts:AssumeRole"}`),
		policy(`{"Effect": "Allow", "Principal": "*", "Action": ["sts:AssumeRole", "sts:AssumeRoleWithSAML"]}`, `{"Effect": "Deny", "Principal": "*", "Action": "sts:AssumeRole"}`),
		policy(`{"Effect": "Allow", "Principal": {"Federated": "`+okta+`"}, "Action": "sts:AssumeRoleWithSAML"}`, `{"Effect": "Deny", "Principal": {"Federated": "`+okta+`"}, "Action": "sts:AssumeRoleWithSAML"}`),
		policy(`{"Effect": "Allow", "Principal": {"Federated": "`+gh+`"}, "Action": "sts:AssumeRoleWithWebIdentity"}`, `{"Effect": "Deny", "Principal": {"Federated": "`+gh+`"}, "Action": "sts:AssumeRoleWithWebIdentity"}`),
		policy(`{"Effect": "Allow", "Principal": {"Federated": "`+gh+`"}, "Action": "sts:AssumeRoleWithWebIdentity"}`, `{"Effect": "Deny", "Principal": {"Federated": "token.actions.githubusercontent.com"}, "Action": "sts:AssumeRoleWithWebIdentity"}`),
	} {
		kept := AdmitsFor(doc, nil)
		if got, want := remarkNow(kept, ""), asPlacedAgain(kept); !bytes.Equal(got, want) {
			at := firstDifference(got, want)
			t.Errorf("%s: marked again with the owners kept\n...%s...\nkept\n...%s...", doc, around(got, at), around(want, at))
		}
		for _, declared := range []string{"aws:" + own, "aws:444455556666"} {
			if got, want := remarkNow(kept, declared), asPlacedAgain(AdmitsFor(doc, []byte(declared))); !bytes.Equal(got, want) {
				at := firstDifference(got, want)
				t.Errorf("%s: marked again with %s\n...%s...\nread with it\n...%s...", doc, declared, around(got, at), around(want, at))
			}
		}
	}
	// cut is the answer kept for doc, with edit applied to its grants
	cut := func(doc []byte, edit func(grants []any) []any) []byte {
		var a map[string]any
		if err := json.Unmarshal(AdmitsFor(doc, nil), &a); err != nil {
			t.Fatal(err)
		}
		a["grants"] = edit(a["grants"].([]any))
		b, err := json.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	of := func(grants []any, effect string) int {
		return slices.IndexFunc(grants, func(g any) bool { return g.(map[string]any)["effect"] == effect })
	}
	for name, kept := range map[string][]byte{
		"an Allow refused whole, its Deny cut out": cut(refusedWhole, func(grants []any) []any {
			return slices.Delete(grants, of(grants, "Deny"), of(grants, "Deny")+1)
		}),
		"an Allow placed, its populations cut out": cut(refusedInPart, func(grants []any) []any {
			g := grants[of(grants, "Allow")].(map[string]any)
			delete(g, "populations")
			g["placement"] = []any{"nobody"}
			return grants
		}),
	} {
		for _, declared := range []string{"", "aws:" + own} {
			if d, ok := declinedOf(remarkNow(kept, declared)); !ok || d.Declined != "answer" {
				t.Errorf("%s, marked again with %q: %s; want it declined as no answer this build writes", name, declared, remarkNow(kept, declared))
			}
		}
	}
}

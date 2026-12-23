//go:build !tinygo

package report

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"pgregory.net/rapid"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/parse/azure"
	"github.com/CloudArq-net/cloudarq/internal/ring"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// credentialCorpus is every credential document of testdata/credentials,
// by path.
func credentialCorpus(t *testing.T) map[string][]byte {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join("..", "..", "testdata", "credentials", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	docs := map[string][]byte{}
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		docs[p] = raw
	}
	if len(docs) < 29 {
		t.Fatalf("%d credential documents; the corpus did not load", len(docs))
	}
	return docs
}

// heldToTheParser checks an Azure answer against the parser's own reading
// of the same document, credential by credential: the answer states one
// grant for each, in order, whose admitted set is the parser's, term for
// term and claim for claim, as exact as the parser's and no more; every
// credential is located at the bytes the parser read; a witness is a token
// the parser's set admits, from the credential's issuer; a credential whose
// issuer was not read is placed with anyone because its principal was not
// modelled, and nothing is placed by AWS's reading of a principal that
// names no issuer. It returns how many grants it checked.
func heldToTheParser(t interface {
	Helper()
	Fatalf(string, ...any)
}, raw []byte, a Answer) int {
	t.Helper()
	credentials, err := azure.ParseFederatedCredentials(raw)
	if err != nil {
		if a.Error != err.Error() {
			t.Fatalf("the parser refused the document (%v) and the answer says %q", err, a.Error)
		}
		return 0
	}
	if a.Error != "" {
		if strings.Contains(a.Error, "next page") {
			return 0
		}
		t.Fatalf("the parser read the document and the answer refused it: %s", a.Error)
	}
	if len(a.Grants) != len(credentials) || len(a.Document.Statements) != len(credentials) {
		t.Fatalf("%d credentials read, %d grants and %d statements answered", len(credentials), len(a.Grants), len(a.Document.Statements))
	}
	for i, c := range credentials {
		g := c.Grants(trust.TargetRef{Kind: "workloadIdentity"})[0]
		out := a.Grants[i]
		st := a.Document.Statements[i]
		switch {
		case out.Number != i+1 || out.Statement != i || out.Sid != c.Name || st.Sid != c.Name:
			t.Fatalf("grant %d names credential %d (%q), want credential %d (%q)", out.Number, out.Statement, out.Sid, i, c.Name)
		case !bytes.Equal(raw[st.Offset:st.Offset+st.Length], g.Source):
			t.Fatalf("credential %d is located at bytes that are not the ones the parser read", i)
		case out.Issuer != string(g.Issuer) || out.Admits != g.Admits.String():
			t.Fatalf("credential %d: the answer admits %s from %q, the parser %s from %q", i, out.Admits, out.Issuer, g.Admits, g.Issuer)
		case out.Exact != g.Exact() || out.Empty != g.Admits.IsEmpty() || out.Top != g.Admits.IsTop():
			t.Fatalf("credential %d: exact %v, empty %v, top %v, where the parser's set is exact %v, empty %v, top %v", i, out.Exact, out.Empty, out.Top, g.Exact(), g.Admits.IsEmpty(), g.Admits.IsTop())
		}
		terms := g.Admits.Terms()
		if len(out.Terms) != len(terms) {
			t.Fatalf("credential %d: %d terms answered for the parser's %d", i, len(out.Terms), len(terms))
		}
		for k, term := range terms {
			rows := map[trust.ClaimKey]string{}
			for _, row := range out.Terms[k] {
				if row.Claim == "sub" && row.Words == unconstrainedSubjectOf(workloadIdentity).Words {
					if _, named := term["sub"]; named || !out.Beyond {
						t.Fatalf("credential %d: the row of a subject nothing narrows stands beside a term that names sub, or outside a grant beyond any boundary", i)
					}
					continue
				}
				rows[trust.ClaimKey(row.Claim)] = row.Rendered
			}
			want := map[trust.ClaimKey]string{}
			for claim, set := range term {
				want[claim] = set.String()
			}
			if !maps.Equal(rows, want) {
				t.Fatalf("credential %d, term %d: the answer holds %v, the parser %v", i, k, rows, want)
			}
		}
		if out.Witness != "" {
			var claims map[string]string
			if err := json.Unmarshal([]byte(out.Witness), &claims); err != nil {
				t.Fatalf("credential %d: the witness is not a payload: %v", i, err)
			}
			token := map[trust.ClaimKey]string{}
			for k, v := range claims {
				token[trust.ClaimKey(k)] = v
			}
			if claims["iss"] != string(g.Issuer) || g.Issuer == "" || !g.Admits.Admits(token) {
				t.Fatalf("credential %d: the parser's set does not admit the witness %s", i, out.Witness)
			}
		}
		for _, pop := range out.Populations {
			if pop.Basis == ring.AnyIssuer.String() {
				t.Fatalf("credential %d is placed by AWS's reading of a principal that names no issuer", i)
			}
			if g.Issuer == "" && (pop.Place != ring.Anyone.String() || pop.Basis != ring.PrincipalNotModelled.String()) {
				t.Fatalf("credential %d, whose issuer was not read, is placed at %s on %s", i, pop.Place, pop.Basis)
			}
		}
	}
	return len(credentials)
}

// TestAzureAnswersTheCorpusAsTheParserReadsIt: every credential of the
// corpus, answered alone and with owners declared, is the parser's reading
// of it, located where the parser read it, in an answer whose JSON is the
// one encoding/json writes from it, which never names AWS.
func TestAzureAnswersTheCorpusAsTheParserReadsIt(t *testing.T) {
	checked := 0
	for path, raw := range credentialCorpus(t) {
		for _, owners := range [][]byte{nil, []byte("github:acme\n")} {
			a := AzureAnswerFor(raw, owners)
			if a.Error != "" || a.Dialect != azureDialect || a.Document == nil || a.Document.Version != "" || len(a.Document.Anomalies) != 0 {
				t.Fatalf("%s: %+v", path, a)
			}
			checked += heldToTheParser(t, raw, a.Answer)
			encoded := a.JSON()
			want, err := json.Marshal(a)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(encoded, want) {
				t.Errorf("%s: the encoder wrote\n%s\nencoding/json writes\n%s", path, encoded, want)
			}
			// the words, not the schema's member names, which are the
			// same in every dialect
			for _, said := range append(a.strings(), a.Text(Options{})) {
				if m := awsWords.FindString(said); m != "" {
					t.Errorf("%s: an Azure answer says %q in %q", path, m, said)
				}
			}
		}
	}
	t.Logf("%d grants held to the parser's reading", checked)
}

// awsWords are what an Azure answer must never say: the other dialect's
// name, its roles and the policy its fixes edit.
var awsWords = regexp.MustCompile(`AWS|Amazon|assume|\brole\b|trust policy|Principal|statement`)

// TestTheAzureAdmittedSetIsTheParsers is the property the answer rests on:
// over generated documents in every shape the parser reads, holding up to
// four credentials each from documented, undocumented and missing issuers,
// with subjects, expressions and audiences well and badly written, the
// answer's admitted set for each credential is the parser's, never
// narrower, and everything heldToTheParser holds of the corpus holds of it.
func TestTheAzureAdmittedSetIsTheParsers(t *testing.T) {
	grants, refused := 0, 0
	rapid.Check(t, func(t *rapid.T) {
		raw := genCredentialDocument().Draw(t, "document")
		owners := rapid.SampledFrom([]string{"", "github:acme\n", "github:@123\nissuer:https://gitlab.com\n"}).Draw(t, "owners")
		a := AzureAnswerFor(raw, []byte(owners))
		if a.Error != "" {
			refused++
		}
		grants += heldToTheParser(t, raw, a.Answer)
		encoded := a.JSON()
		want, err := json.Marshal(a)
		if err != nil {
			t.Fatalf("encode: %v", err)
		}
		if !bytes.Equal(encoded, want) {
			t.Fatalf("the encoder wrote\n%s\nencoding/json writes\n%s", encoded, want)
		}
		if a.Bounds != nil {
			for _, b := range a.Bounds.Items {
				if b.Bound != conditionalAccessBound && b.Bound != settingsBound {
					t.Fatalf("an Azure answer carries the bound %q", b.Bound)
				}
			}
		}
	})
	if grants == 0 || refused == 0 {
		t.Fatalf("%d grants checked and %d documents refused; the generator reached too little", grants, refused)
	}
	t.Logf("%d grants held to the parser's reading, %d documents refused as the parser refused them", grants, refused)
}

// genCredentialDocument writes a document of one to four credentials in
// one of the shapes the parser reads.
func genCredentialDocument() *rapid.Generator[[]byte] {
	return rapid.Custom(func(t *rapid.T) []byte {
		n := rapid.IntRange(1, 4).Draw(t, "credentials")
		arm := rapid.Bool().Draw(t, "resource manager")
		var objects []string
		for i := range n {
			objects = append(objects, genCredential(t, i, arm))
		}
		shape := rapid.IntRange(0, 4).Draw(t, "shape")
		switch {
		case shape == 0 && n == 1:
			return []byte(objects[0])
		case shape == 1 && n == 1:
			return []byte(`{"value":` + objects[0] + `}`)
		case shape == 2:
			return []byte("[\n" + strings.Join(objects, ",\n") + "\n]")
		case shape == 3:
			// a collection that names a next page is refused, whatever it holds
			return []byte(`{"@odata.nextLink":"https://graph.microsoft.com/beta/next","value":[` + strings.Join(objects, ",") + `]}`)
		}
		return []byte(`{"@odata.context":"x","value":[` + strings.Join(objects, ",\n  ") + "]}")
	})
}

// genCredential writes one credential, as Graph returns it or as a
// Resource Manager resource holding it.
func genCredential(t *rapid.T, i int, arm bool) string {
	var members []string
	member := func(name, value string) { members = append(members, strconv.Quote(name)+": "+value) }
	member("name", strconv.Quote("credential-"+strconv.Itoa(i)))
	switch issuer := rapid.SampledFrom([]string{
		"https://token.actions.githubusercontent.com", "https://gitlab.com", "https://app.terraform.io",
		"https://accounts.google.com", "https://login.microsoftonline.com/72f988bf-86f1-41af-91ab-2d7cd011db47/v2.0",
		"", "absent", "not a url", " https://token.actions.githubusercontent.com",
	}).Draw(t, "issuer"); issuer {
	case "absent":
	default:
		member("issuer", strconv.Quote(issuer))
	}
	switch rapid.IntRange(0, 4).Draw(t, "subject") {
	case 0:
		member("subject", "null")
	case 1:
		member("subject", `""`)
	case 2, 3:
		member("subject", strconv.Quote(rapid.SampledFrom([]string{"repo:acme/infra:ref:refs/heads/main", "repo:other/x:environment:prod", "project_path:acme/web:ref_type:branch:ref:main", "system:serviceaccount:ns:sa"}).Draw(t, "subjectValue")))
	}
	if rapid.IntRange(0, 2).Draw(t, "expression") > 0 {
		var clauses []string
		for range rapid.IntRange(1, 3).Draw(t, "clauses") {
			claim := rapid.SampledFrom([]string{"sub", "repository_id", "repository_owner_id", "job_workflow_ref", "project_id", "environment", "aud", "SUB"}).Draw(t, "claim")
			operator := rapid.SampledFrom([]string{"eq", "matches", "startsWith"}).Draw(t, "operator")
			comparand := rapid.SampledFrom([]string{"repo:acme/*", "repo:acme/infra:ref:refs/heads/main", "123", "*", "project_id:42:*", "it''s"}).Draw(t, "comparand")
			clauses = append(clauses, "claims['"+claim+"'] "+operator+" '"+comparand+"'")
		}
		version := rapid.SampledFrom([]string{"1", "2", `"1"`}).Draw(t, "languageVersion")
		member("claimsMatchingExpression", `{"value": `+strconv.Quote(strings.Join(clauses, " and "))+`, "languageVersion": `+version+`}`)
	}
	switch rapid.IntRange(0, 5).Draw(t, "audiences") {
	case 0:
	case 1:
		member("audiences", "[]")
	case 2:
		member("audiences", `["api://AzureADTokenExchange", "api://other"]`)
	case 3:
		member("audiences", `[""]`)
	default:
		member("audiences", `["api://AzureADTokenExchange"]`)
	}
	if len(members) == 1 {
		// the name alone is no credential; the subject makes it one
		member("subject", `"repo:acme/infra:ref:refs/heads/main"`)
	}
	if !arm {
		return "{" + strings.Join(members, ", ") + "}"
	}
	return `{"id": "/subscriptions/0/resourcegroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/u/federatedIdentityCredentials/c` + strconv.Itoa(i) +
		`", "name": "c` + strconv.Itoa(i) + `", "properties": {` + strings.Join(members[1:], ", ") + `}, "type": "Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials"}`
}

// A credential from the issuer of tokens Entra itself mints, which AWS reads
// aud from azp for, is witnessed by a token in which every key is the claim
// of its own name: Entra compares the credential's claims by name, so the
// audience is aud, and no caption says what AWS reads.
func TestAnAzureWitnessPutsEachKeyInItsOwnClaim(t *testing.T) {
	raw := []byte(`{"name": "managed", "issuer": "https://login.microsoftonline.com/72f988bf-86f1-41af-91ab-2d7cd011db47/v2.0", "subject": "00000000-0000-0000-0000-00000000000a", "audiences": ["api://AzureADTokenExchange"]}`)
	g := AzureAnswerFor(raw, nil).Grants[0]
	want := "{\n" +
		`  "iss": "https://login.microsoftonline.com/72f988bf-86f1-41af-91ab-2d7cd011db47/v2.0",` + "\n" +
		`  "aud": "api://AzureADTokenExchange",` + "\n" +
		`  "sub": "00000000-0000-0000-0000-00000000000a"` + "\n}"
	if g.Witness != want {
		t.Errorf("the witness is\n%s\nwant\n%s", g.Witness, want)
	}
	if g.WitnessCaption != "The decoded payload. A claim not shown is unconstrained by this grant." {
		t.Errorf("the witness caption is %q", g.WitnessCaption)
	}
	// the same credential read as AWS reads the issuer's keys would carry
	// the audience in aud and say why it sets no azp: the AWS witness of a
	// policy holding the same constraints
	policy := []byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/login.microsoftonline.com/72f988bf-86f1-41af-91ab-2d7cd011db47/v2.0"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"login.microsoftonline.com/72f988bf-86f1-41af-91ab-2d7cd011db47/v2.0:aud":"api://AzureADTokenExchange","login.microsoftonline.com/72f988bf-86f1-41af-91ab-2d7cd011db47/v2.0:sub":"00000000-0000-0000-0000-00000000000a"}}}]}`)
	if caption := AnswerOf(policy).Grants[0].WitnessCaption; !strings.Contains(caption, "AWS reads aud from azp") {
		t.Fatalf("the AWS witness no longer reads aud from azp, so this test tells the two readings apart by nothing: %q", caption)
	}
}

// A credential whose issuer was not read has no witness: no token can be
// shown to come from an issuer nobody read, and a payload without iss
// would say iss is unconstrained.
func TestACredentialWithNoIssuerHasNoWitness(t *testing.T) {
	a := AzureAnswerFor([]byte(`{"name": "n", "subject": "repo:acme/infra:ref:refs/heads/main", "audiences": ["api://AzureADTokenExchange"]}`), nil)
	g := a.Grants[0]
	if g.Witness != "" || g.WitnessCaption != "" {
		t.Errorf("a credential with no issuer is witnessed by %q, %q", g.Witness, g.WitnessCaption)
	}
	if !g.Exact || g.Issuer != "" || a.Grants[0].Populations[0].Basis != ring.PrincipalNotModelled.String() {
		t.Fatalf("the case is not what it claims: %+v", g)
	}
	if want := "This workload identity admits any token whose aud is api://AzureADTokenExchange and whose sub is repo:acme/infra:ref:refs/heads/main, from an issuer that was not read."; g.Sentence != want {
		t.Errorf("the sentence is %q, want %q", g.Sentence, want)
	}
}

// The door's noun is the caller's: the words say which workload identity
// is signed in as, the bound of Conditional Access is said of an
// application, conditionally of a door not known, and never of a managed
// identity, which Microsoft says no such policy covers.
func TestTheDoorIsNamedAndBoundAsItIs(t *testing.T) {
	raw := []byte(`{"name": "n", "issuer": "https://token.actions.githubusercontent.com", "subject": "repo:acme/infra:ref:refs/heads/main", "audiences": ["api://AzureADTokenExchange"]}`)
	for d, want := range map[door]struct{ noun, bound string }{
		workloadIdentity: {"this workload identity", "If this workload identity is an application registered in this tenant alone"},
		application:      {"this application", "If this application is registered in this tenant alone"},
		managedIdentity:  {"this managed identity", ""},
	} {
		a, _ := azureAnswerPlaced(raw, nil, d, nil)
		if !strings.Contains(a.Headline.Sentence, "sign in as "+want.noun+" through these credentials") || !strings.HasPrefix(a.Grants[0].Sentence, strings.ToUpper(want.noun[:1])+want.noun[1:]+" admits") {
			t.Errorf("%s: headline %q, sentence %q", want.noun, a.Headline.Sentence, a.Grants[0].Sentence)
		}
		switch {
		case want.bound == "" && a.Bounds != nil:
			t.Errorf("%s carries bounds: %+v", want.noun, a.Bounds)
		case want.bound != "" && (a.Bounds == nil || len(a.Bounds.Items) != 1 || a.Bounds.Items[0].Bound != conditionalAccessBound || !strings.HasPrefix(a.Bounds.Items[0].Sentence, want.bound)):
			t.Errorf("%s: bounds %+v", want.noun, a.Bounds)
		}
	}
}

// A collection that names a next page holds part of a door's credentials,
// and is refused rather than answered from the part: a credential on a page
// it does not hold could let anyone in. A collection that holds none is
// answered, and says that who can sign in is not known from it.
func TestAPageOfCredentialsIsRefusedAndAnEmptyOneIsNotKnown(t *testing.T) {
	one := `{"name":"n","issuer":"https://token.actions.githubusercontent.com","subject":"repo:acme/infra:ref:refs/heads/main","audiences":["api://AzureADTokenExchange"]}`
	for _, raw := range []string{
		`{"value":[` + one + `],"@odata.nextLink":"https://graph.microsoft.com/beta/applications/x/federatedIdentityCredentials?$skiptoken=y"}`,
		`{"value":[` + one + `],"nextLink":"https://management.azure.com/next"}`,
		`{"value":[` + one + `],"odata.nextLink":"https://graph.microsoft.com/beta/next"}`,
		`{"value":[],"value@odata.nextLink":"https://graph.microsoft.com/beta/next"}`,
		`{"NEXTLINK":"x","value":[]}`,
	} {
		a := AzureAnswerFor([]byte(raw), nil)
		if !strings.Contains(a.Error, "names a next page") || len(a.Grants) != 0 || a.Document != nil || a.Dialect != azureDialect {
			t.Errorf("%s: %+v", raw, a)
		}
	}
	if a := AzureAnswerFor([]byte(`{"value":[`+one+`],"nextLink":null}`), nil); a.Error != "" || len(a.Grants) != 1 {
		t.Errorf("a null next page is no next page: %+v", a)
	}
	for _, raw := range []string{`{"value":[]}`, `[]`} {
		a := AzureAnswerFor([]byte(raw), nil)
		if a.Error != "" || len(a.Grants) != 0 || a.Headline == nil || a.Headline.Sentence != "The document holds no credential, so who can sign in as this workload identity is not known." || a.Rings != nil || a.Bounds != nil {
			t.Errorf("%s: %+v", raw, a)
		}
	}
}

// What the engine cannot read is answered as AnswerFor answers it: the
// parser's sentence, or a bound's, in Error, with the dialect said.
func TestWhatAzureCannotReadIsAnswered(t *testing.T) {
	for name, raw := range map[string][]byte{
		"not json":       []byte("{ not a credential"),
		"an aws policy":  []byte(`{"Version":"2012-10-17","Statement":[]}`),
		"too large":      []byte(`{"name":"` + strings.Repeat("a", MaxDocumentBytes) + `"}`),
		"too deep":       []byte(strings.Repeat("[", MaxDocumentNesting+1) + strings.Repeat("]", MaxDocumentNesting+1)),
		"owners overrun": []byte(`{"issuer":"https://token.actions.githubusercontent.com","subject":"s","audiences":["a"]}`),
	} {
		owners := []byte(nil)
		if name == "owners overrun" {
			owners = []byte(strings.Repeat("github:o\n", ring.MaxDeclarationLines+1))
		}
		a := AzureAnswerFor(raw, owners)
		if a.Error == "" || a.Dialect != azureDialect || a.Grants == nil || len(a.Grants) != 0 {
			t.Errorf("%s: %+v", name, a)
		}
		if bound := name == "too large" || name == "too deep" || name == "owners overrun"; a.beyondABound != bound {
			t.Errorf("%s: beyond a bound %v, want %v", name, a.beyondABound, bound)
		}
		if got := a.Text(Options{}); got != withoutControls(a.Error)+"\n" {
			t.Errorf("%s: the refusal renders as %q", name, got)
		}
	}
}

// heldTwice is a document holding two credentials that let the same named
// outsider in, one that lets another in, and one that lets anyone in.
const heldTwice = `{"value": [
  {"name": "acme-main", "issuer": "https://token.actions.githubusercontent.com", "subject": "repo:acme/infra:ref:refs/heads/main", "audiences": ["api://AzureADTokenExchange"]},
  {"name": "acme-dev", "issuer": "https://token.actions.githubusercontent.com", "subject": "repo:acme/infra:ref:refs/heads/dev", "audiences": ["api://AzureADTokenExchange"]},
  {"name": "other", "issuer": "https://token.actions.githubusercontent.com", "subject": "repo:other/x:ref:refs/heads/main", "audiences": ["api://AzureADTokenExchange"]},
  {"name": "cluster", "issuer": "https://oidc.example.com/cluster", "subject": "system:serviceaccount:ns:sa", "audiences": ["api://AzureADTokenExchange"]}
]}`

// answeredWhole is the answer for the credentials of an application whose
// list a bundle read whole, at the version that shows each credential
// whole: the one door the engine proves a deletion on.
func answeredWhole(raw, owners []byte) Answer {
	listed := credentialsListed{status: listRead, readAt: readAtGraphBeta}
	a, _ := azureAnswerListed(raw, owners, application, nil, &listed)
	return a
}

// A fix is proven only by answering the door again without the
// credential: a named outsider another credential also lets in is not shut
// out by deleting one, an outsider only one lets in is, and the headline
// after it is the door's without that credential, with everything else
// where it was.
func TestDeletingACredentialIsProvenByTheDoorWithoutIt(t *testing.T) {
	a := answeredWhole([]byte(heldTwice), nil)
	fixOf := func(grant int) *Fix { return a.Grants[grant-1].Populations[0].Way.Fix }
	for _, grant := range []int{1, 2} {
		f := fixOf(grant)
		if f.Status != fixUnproven || f.Check != checkOwner || f.Sentence != "No fix the engine can prove yet: credential "+strconv.Itoa(3-grant)+" also lets github:acme in by name, so deleting this credential does not shut it out." {
			t.Errorf("grant %d: %+v", grant, f)
		}
	}
	f := fixOf(3)
	if f.Status != fixProven || f.Check != "" || f.Edit != nil {
		t.Fatalf("grant 3: %+v", f)
	}
	if want := `Delete credential 3 ("other"), line 4, from this application. ` + issuedBefore; f.Sentence != want {
		t.Errorf("the fix says %q, want %q", f.Sentence, want)
	}
	if want := "Grant 3 is taken out, and no grant left lets github:other in by name."; f.ShutsOut == nil || f.ShutsOut.Sentence != want {
		t.Errorf("it shuts out %+v, want %q", f.ShutsOut, want)
	}
	if want := "Anyone could sign in as this application through these credentials; so can"; f.After == nil || !strings.HasPrefix(f.After.Sentence, "Anyone could sign in as this application through these credentials") || strings.HasPrefix(f.After.Sentence, want) {
		t.Errorf("the headline after it is %+v", f.After)
	}
	if a.Headline.Sentence != f.After.Sentence {
		t.Errorf("deleting credential 3 changes the headline from %q to %q, though the credential that lets anyone in stays", a.Headline.Sentence, f.After.Sentence)
	}
	if anyone := fixOf(4); anyone.Status != fixUnproven || anyone.Check != checkPrincipal {
		t.Errorf("anyone's fix: %+v", anyone)
	}
	// the outsider's credential alone on a door read whole: nobody signs in
	// through what is left, which is none
	alone := answeredWhole([]byte(`[{"name": "other", "issuer": "https://token.actions.githubusercontent.com", "subject": "repo:other/x:ref:refs/heads/main", "audiences": ["api://AzureADTokenExchange"]}]`), nil)
	if f := alone.Grants[0].Populations[0].Way.Fix; f.Status != fixProven || f.After == nil || f.After.Sentence != "Nobody can sign in as this application through a federated identity credential: Microsoft listed none on it." {
		t.Errorf("alone on a door read whole: %+v, after %+v", f, f.After)
	}
}

// TestWhatAFixLeavesIsWhatTheDoorSaysReadAgain: the headline a proven
// deletion gives for after it is, span for span, the one the door's answer
// opens on when the same credential is taken out of its list and the list
// is read again, over every door of the corpus and a door of several
// issuers, with no owner declared and with one.
func TestWhatAFixLeavesIsWhatTheDoorSaysReadAgain(t *testing.T) {
	documents := map[string]AzureDoor{}
	for name, raw := range azureBundleCases(t) {
		b, err := ReadAzureBundle(raw)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, d := range b.Doors {
			if d.Vendor == nil {
				documents[name+" "+d.ID] = d
			}
		}
	}
	whole := credentialsListed{status: listRead, readAt: readAtGraphBeta}
	var several struct{ Value json.RawMessage }
	if err := json.Unmarshal([]byte(heldTwice), &several); err != nil {
		t.Fatal(err)
	}
	documents["several issuers"] = AzureDoor{Door: doorApplication, Document: several.Value, listed: whole}
	examined, none := 0, 0
	for name, d := range documents {
		var credentials []json.RawMessage
		if err := json.Unmarshal(d.Document, &credentials); err != nil {
			continue // a list refused holds none
		}
		for _, owners := range []string{"", "github:acme\n"} {
			for i, g := range d.Answer([]byte(owners)).Grants {
				for _, pop := range g.Populations {
					f := pop.Way.Fix
					if f == nil || f.Status != fixProven {
						continue
					}
					left, err := json.Marshal(slices.Delete(slices.Clone(credentials), i, i+1))
					if err != nil {
						t.Fatal(err)
					}
					again := d
					again.Document = left
					after := again.Answer([]byte(owners))
					if !reflect.DeepEqual(after.Headline, f.After) {
						t.Errorf("%s, owners %q, credential %d: the fix says %q after it, and the door read again %q", name, owners, i+1, f.After.Sentence, after.Headline.Sentence)
					}
					examined++
					if len(after.Grants) == 0 {
						none++
					}
				}
			}
		}
	}
	if examined < 20 || none == 0 || none == examined {
		t.Errorf("%d proven fixes examined, %d of which leave none", examined, none)
	}
	t.Logf("%d proven fixes examined, %d of which leave none", examined, none)
}

// A document handed alone may be one credential of the several its door
// holds, or a page of a longer list, and another credential of the door
// may let the same owners in; with this one deleted, the engine's own
// answer to what is left is that who can sign in is not known. So no
// deletion is proven from a document alone, whatever its shape and
// whoever is declared, and the credentials of a bundle's door that was not
// read whole prove no more when handed alone than they do in the bundle.
func TestADocumentHandedAloneProvesNoDeletion(t *testing.T) {
	const one = `{"name":"acme-main","issuer":"https://token.actions.githubusercontent.com","subject":"repo:acme/infra:ref:refs/heads/main","audiences":["api://AzureADTokenExchange"]}`
	const notKnown = "No fix the engine can prove yet: this document is not known to hold every credential of this workload identity, so what deleting this one leaves is not known."
	examined := 0
	for _, raw := range []string{one, "[" + one + "]", `{"value":[` + one + `]}`} {
		for _, owners := range []string{"", "github:acme\n"} {
			a := AzureAnswerFor([]byte(raw), []byte(owners))
			if a.Error != "" || len(a.Grants) != 1 || len(a.Grants[0].Populations) != 1 {
				t.Fatalf("%s, owners %q: %+v", raw, owners, a)
			}
			pop := a.Grants[0].Populations[0]
			if pop.Place != ring.Outsider.String() && pop.Place != ring.Yours.String() {
				t.Fatalf("%s, owners %q: the case is not one pinned to an owner: %+v", raw, owners, pop)
			}
			if f := pop.Way.Fix; f.Status != fixUnproven || f.Check != checkGrants || f.Sentence != notKnown || f.ShutsOut != nil || f.After != nil {
				t.Errorf("%s, owners %q: a document handed alone is given the fix %+v", raw, owners, f)
			}
			examined++
		}
	}
	if left := AzureAnswerFor([]byte(`[]`), nil).Headline.Sentence; !strings.HasSuffix(left, "is not known.") {
		t.Fatalf("the document with its one credential deleted reads %q", left)
	}
	stable := testBundle(t, func(b map[string]any) {
		firstIdentity(b)["credentials"].(map[string]any)["read_at"] = readAtARMStable
	})
	b, err := ReadAzureBundle(stable)
	if err != nil {
		t.Fatal(err)
	}
	at := slices.IndexFunc(b.Doors, func(d AzureDoor) bool { return d.ReadAt == readAtARMStable })
	if at < 0 {
		t.Fatal("the bundle holds no door read at the stable version")
	}
	inBundle := b.Doors[at].Answer(nil).Grants[0].Populations[0].Way.Fix
	alone := AzureAnswerFor(b.Doors[at].Document, nil).Grants[0].Populations[0].Way.Fix
	if inBundle.Status != fixUnproven || alone.Status != inBundle.Status || alone.After != nil {
		t.Errorf("a door read at the stable version is given the fix %+v, and its credentials handed alone %+v", inBundle, alone)
	}
	t.Logf("%d documents handed alone examined, and one door of a bundle", examined)
}

// The owners declared place a credential as they place an AWS grant: one
// pinned to github:acme is a named outsider until acme is declared, and
// the reader's own once it is, whatever else is declared beside it; an
// owner declared that pins nothing leaves it where it was.
func TestTheOwnersDeclaredPlaceACredential(t *testing.T) {
	raw := []byte(`{"name": "acme-main", "issuer": "https://token.actions.githubusercontent.com", "subject": "repo:acme/infra:ref:refs/heads/main", "audiences": ["api://AzureADTokenExchange"]}`)
	for _, c := range []struct {
		owners string
		place  ring.Place
	}{
		{"", ring.Outsider},
		{"github:other\n", ring.Outsider},
		{"github:acme\n", ring.Yours},
		{"github:other\ngithub:acme\n", ring.Yours},
	} {
		for _, a := range []Answer{AzureAnswerFor(raw, []byte(c.owners)).Answer, answeredWhole(raw, []byte(c.owners))} {
			if len(a.Grants) != 1 || len(a.Grants[0].Populations) != 1 {
				t.Fatalf("owners %q: %+v", c.owners, a.Grants)
			}
			if got := a.Grants[0].Populations[0].Place; got != c.place.String() || !slices.Equal(a.Grants[0].Placement, []string{c.place.String()}) {
				t.Errorf("owners %q: the credential is placed %s, its grant at %v, want %s", c.owners, got, a.Grants[0].Placement, c.place)
			}
		}
	}
}

// A credential whose terms let in populations pinned to different owners
// is not deleted to shut out one of them: deleting it would shut out the
// other too, which is more than the way in the fix is for.
func TestACredentialLettingInOthersIsNotDeletedForOne(t *testing.T) {
	raw := []byte(`{"name": "both", "issuer": "https://token.actions.githubusercontent.com", "subject": "repo:acme/infra:ref:refs/heads/main", "audiences": ["api://AzureADTokenExchange"],
  "claimsMatchingExpression": {"value": "claims['sub'] matches 'repo:other/*' and claims['repository_owner_id'] eq '99'", "languageVersion": 1}}`)
	a := answeredWhole(raw, nil)
	pops := a.Grants[0].Populations
	if len(pops) != 2 || pops[0].Place != ring.Outsider.String() || pops[1].Place != ring.Outsider.String() {
		t.Fatalf("the case is not two outsiders: %+v", pops)
	}
	for _, pop := range pops {
		if f := pop.Way.Fix; f.Status != fixUnproven || f.Check != checkPrincipal || !strings.Contains(f.Sentence, "also lets in a term placed with other owners, or with none") {
			t.Errorf("term %d: %+v", pop.Term, f)
		}
	}
}

// Nor is one deleted when its terms are pinned to owner sets one of which
// holds the other: deleting it to shut out the term pinned to both owners
// would shut out the term pinned to one of them too, which is another way
// in, though every owner it names is among the first term's.
func TestACredentialWhoseTermsShareAnOwnerIsNotDeletedForOne(t *testing.T) {
	raw := []byte(`{"name": "both", "issuer": "https://token.actions.githubusercontent.com", "subject": "repo:acme/infra:ref:refs/heads/main", "audiences": ["api://AzureADTokenExchange"],
  "claimsMatchingExpression": {"value": "claims['sub'] matches 'repo:acme/*' and claims['repository_owner_id'] eq '123'", "languageVersion": 1}}`)
	pops := answeredWhole(raw, nil).Grants[0].Populations
	if len(pops) != 2 || len(pops[0].Owners) != 2 || len(pops[1].Owners) != 1 || pops[0].Owners[0].Declaration != pops[1].Owners[0].Declaration {
		t.Fatalf("the case is not two terms pinned to owner sets one of which holds the other: %+v", pops)
	}
	for _, pop := range pops {
		if f := pop.Way.Fix; f.Status != fixUnproven || f.Check != checkPrincipal {
			t.Errorf("term %d, pinned to %d owners: %+v", pop.Term, len(pop.Owners), f)
		}
	}
}

// A credential from an issuer that mints tokens to people with no account
// leaves the settings of each audience the door accepts from it unread,
// and the bounds say so once for the issuer, however many credentials
// trust it, beside Conditional Access where it applies and alone for a
// managed identity.
func TestAnIssuerMintingWithoutAnAccountBoundsTheDoor(t *testing.T) {
	const pool = "https://cognito-identity.amazonaws.com"
	raw := []byte(`[{"name": "guests", "issuer": "` + pool + `", "subject": "eu-west-1:1", "audiences": ["api://AzureADTokenExchange"]},
 {"name": "members", "issuer": "` + pool + `", "subject": "eu-west-1:2", "audiences": ["api://AzureADTokenExchange"]}]`)
	for d, want := range map[door][]string{
		workloadIdentity: {conditionalAccessBound, settingsBound},
		application:      {conditionalAccessBound, settingsBound},
		managedIdentity:  {settingsBound},
	} {
		a, _ := azureAnswerPlaced(raw, nil, d, nil)
		if pop := a.Grants[0].Populations[0]; pop.Basis != ring.TokensWithoutAccount.String() {
			t.Fatalf("the case is not an issuer that mints tokens without an account: %+v", pop)
		}
		if a.Bounds == nil {
			t.Fatalf("%s: no bounds", d.noun())
		}
		var got []string
		for _, b := range a.Bounds.Items {
			got = append(got, b.Bound)
			if b.Bound == settingsBound && (b.Issuer != pool || !strings.Contains(b.Sentence, "this "+d.noun()+" accepts from cognito-identity.amazonaws.com")) {
				t.Errorf("%s: %+v", d.noun(), b)
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: bounds %v, want %v", d.noun(), got, want)
		}
	}
}

// A proof is offered for a door Microsoft allows, twenty credentials, and
// not for the credentials past what the engine places again for one
// answer's fixes.
func TestTheProofIsBounded(t *testing.T) {
	var objects []string
	for i := range maxCredentials + 1 {
		objects = append(objects, `{"name":"c`+strconv.Itoa(i)+`","issuer":"https://token.actions.githubusercontent.com","subject":"repo:owner`+strconv.Itoa(i)+`/x:ref:refs/heads/main","audiences":["a"]}`)
	}
	twenty := answeredWhole([]byte("["+strings.Join(objects[:maxCredentials], ",")+"]"), nil)
	for _, g := range twenty.Grants {
		if f := g.Populations[0].Way.Fix; f.Status != fixProven {
			t.Errorf("twenty credentials, grant %d: %+v", g.Number, f)
		}
	}
	more := answeredWhole([]byte("["+strings.Join(objects, ",")+"]"), nil)
	for _, g := range more.Grants {
		f := g.Populations[0].Way.Fix
		past := g.Number*len(more.Grants) > maxProofPlacements
		if past != (f.Status == fixUnproven && f.Check == checkBound) {
			t.Errorf("twenty-one credentials, grant %d: %+v", g.Number, f)
		}
	}
}

// The proof reads every credential again from its own bytes, and offers
// nothing when one reads otherwise there: what deleting a credential leaves
// is then not the door with the others as they are.
func TestAProofOverACredentialThatReadsOtherwiseIsNotOffered(t *testing.T) {
	r, err := readCredentials([]byte(heldTwice), workloadIdentity)
	if err != nil {
		t.Fatal(err)
	}
	if _, differs := r.eachAgain(workloadIdentity); differs != 0 {
		t.Fatalf("credential %d of the document reads otherwise from its own bytes", differs)
	}
	// the second credential's grant, held to the bytes of the first
	r.grants[1].Source = r.grants[0].Source
	again, differs := r.eachAgain(workloadIdentity)
	if differs != 2 || len(again) != len(r.grants) {
		t.Fatalf("differs %d over %d grants", differs, len(again))
	}
	declared := ring.ReadDeclarations("")
	p := &azurePlacing{read: r, door: workloadIdentity, declared: declared, placed: placeParts(r.grants, numbered(len(r.grants)), ring.Declarations{}, nil)}
	f := p.prove(2, p.placed[2].placement.Populations[0], Statement{Index: 2, Sid: "other", FirstLine: 4, LastLine: 4}, again, differs)
	if f.Status != fixUnproven || f.Check != checkGrants {
		t.Errorf("%+v", f)
	}
}

// A credential that reads again as the same admitted set with another
// doubt reads otherwise as well: what a grant leaves in doubt is part of
// what it states, and a proof from a reading whose doubts moved would be a
// proof about another credential.
func TestACredentialReadAgainWithAnotherDoubtReadsOtherwise(t *testing.T) {
	// A claim name in another case reads nothing of the expression, so one
	// such name and two leave the same set, each name its own doubt.
	once := `{"name": "once", "issuer": "https://token.actions.githubusercontent.com", "audiences": ["api://AzureADTokenExchange"], "claimsMatchingExpression": {"value": "claims['SUB'] eq 'repo:acme/infra:ref:refs/heads/main' and claims['repository_id'] eq '1'", "languageVersion": 1}}`
	twice := strings.Replace(once, "claims['repository_id']", "claims['REPOSITORY_ID']", 1)
	r, err := readCredentials([]byte("["+once+"]"), workloadIdentity)
	if err != nil {
		t.Fatal(err)
	}
	c, err := azure.ParseFederatedCredential([]byte(twice))
	if err != nil {
		t.Fatal(err)
	}
	other := c.Grants(workloadIdentity.target())[0]
	if other.Admits.String() != r.grants[0].Admits.String() || len(other.Admits.Caveats()) == len(r.grants[0].Admits.Caveats()) {
		t.Fatalf("the case is not one admitted set read with another doubt: %s with %d caveats, %s with %d", other.Admits, len(other.Admits.Caveats()), r.grants[0].Admits, len(r.grants[0].Admits.Caveats()))
	}
	// the credential's grant, held to the bytes of the other one
	r.grants[0].Source = []byte(twice)
	if _, differs := r.eachAgain(workloadIdentity); differs != 1 {
		t.Errorf("a credential read again with another doubt is said to read alike: differs %d", differs)
	}
}

// The layout checks itself against the parser: a credential located at
// bytes the parser did not read as it is an error, never a wrong quotation.
func TestTheLayoutRefusesBytesThatAreNotTheParsers(t *testing.T) {
	raw := []byte(heldTwice)
	credentials, err := azure.ParseFederatedCredentials(raw)
	if err != nil {
		t.Fatal(err)
	}
	var grants []trust.Grant
	for _, c := range credentials {
		grants = append(grants, c.Grants(workloadIdentity.target())...)
	}
	if _, err := locateCredentials(raw, grants); err != nil {
		t.Fatal(err)
	}
	if _, err := locateCredentials(raw, grants[:3]); err == nil || !strings.Contains(err.Error(), "writes 4 and the parser read 3") {
		t.Errorf("a count that disagrees: %v", err)
	}
	grants[3].Source = grants[2].Source
	if _, err := locateCredentials(raw, grants); err == nil || !strings.Contains(err.Error(), "credential 4 as located differs") {
		t.Errorf("bytes that disagree: %v", err)
	}
}

// Where a credential writes what it holds of each claim: the subject and
// the expression for sub, a null subject being none, the audiences for aud,
// the expression's text for any other claim, and properties. before each
// under a Resource Manager resource.
func TestAClaimIsWrittenWhereTheCredentialWritesIt(t *testing.T) {
	graph := AzureAnswerFor([]byte("{\n \"issuer\": \"https://token.actions.githubusercontent.com\",\n \"subject\": null,\n \"audiences\": [\"a\"],\n \"claimsMatchingExpression\": {\n  \"value\": \"claims['sub'] eq 'repo:acme/x:ref:refs/heads/main' and claims['repository_id'] eq '1'\",\n  \"languageVersion\": 1\n }\n}"), nil)
	resource := AzureAnswerFor([]byte("{\"name\": \"r\",\n \"properties\": {\n  \"issuer\": \"https://token.actions.githubusercontent.com\",\n  \"subject\": \"repo:acme/x:ref:refs/heads/main\",\n  \"audiences\": [\"a\"]\n }\n}"), nil)
	for _, c := range []struct {
		a     AzureAnswer
		claim string
		want  []Written
	}{
		{graph, "sub", []Written{{Line: 6, Member: "claimsMatchingExpression.value"}}},
		{graph, "repository_id", []Written{{Line: 6, Member: "claimsMatchingExpression.value"}}},
		{graph, "aud", []Written{{Line: 4, Member: "audiences"}}},
		{resource, "sub", []Written{{Line: 4, Member: "properties.subject"}}},
		{resource, "aud", []Written{{Line: 5, Member: "properties.audiences"}}},
	} {
		i := slices.IndexFunc(c.a.Grants[0].Terms[0], func(row Claim) bool { return row.Claim == c.claim })
		if i < 0 || !slices.Equal(c.a.Grants[0].Terms[0][i].Written, c.want) {
			t.Errorf("%s: written %+v, want %+v", c.claim, c.a.Grants[0].Terms, c.want)
		}
	}
	if w := resource.Grants[0].IssuerWritten; w == nil || *w != (Written{Line: 3, Member: "properties.issuer"}) {
		t.Errorf("the issuer is written at %+v", w)
	}
}

// TestTheAudRowPointsToTheCaveatOnAud: a clause on aud spelled in another
// case leaves aud as the audiences list says, and the caveat on aud is
// still the row's note, so that a reader of the row finds the sentence.
func TestTheAudRowPointsToTheCaveatOnAud(t *testing.T) {
	a := AzureAnswerFor([]byte(`{"issuer": "https://token.actions.githubusercontent.com", "audiences": ["api://AzureADTokenExchange"], "claimsMatchingExpression": {"value": "claims['sub'] eq 'repo:acme/x:ref:refs/heads/main' and claims['repository_id'] eq '1' and claims['AUD'] eq 'x'", "languageVersion": 1}}`), nil)
	const want = "claims['AUD'] differs from claims['aud'] only in case; Microsoft does not say whether claim names are case-sensitive, so whether Entra refuses the expression, applies the clause as written, reads it as claims['aud'] or drops that clause alone is not documented, and aud is not read"
	rows := a.Grants[0].Terms[0]
	i := slices.IndexFunc(rows, func(row Claim) bool { return row.Claim == "aud" })
	if i < 0 || rows[i].Mark != "exact" || rows[i].Note == 0 {
		t.Fatalf("the aud row %+v points to no caveat; notes %+v", rows, a.Grants[0].Notes)
	}
	n := a.Grants[0].Notes[rows[i].Note-1]
	if n.Number != rows[i].Note || n.Kind != "caveat" || n.Claim != "aud" || n.Message != want {
		t.Errorf("the aud row's note is %+v, want the caveat %q", n, want)
	}
}

// azureOwnWords are the words the rendering composes for an Azure answer
// beside the ones ownWords lists for an AWS answer.
var azureOwnWords = []string{
	"read as entra federated identity credentials",
	"nothing in the credential narrows it",
	"credentials",
	"credential",
	"term",
}

// TestTheAzureRenderingSaysNothingOfItsOwn holds the rendering of every
// Azure answer of the corpus, alone and with owners declared, to the rule
// TestTheRenderingSaysNothingOfItsOwn holds an AWS answer's to: nothing in
// it but the answer's strings and the words the rendering declares.
func TestTheAzureRenderingSaysNothingOfItsOwn(t *testing.T) {
	letters := regexp.MustCompile(`\p{L}+`)
	printed := map[string]bool{}
	examined := 0
	docs := credentialCorpus(t)
	docs["several"] = []byte(heldTwice)
	for path, raw := range docs {
		for _, owners := range [][]byte{nil, []byte("github:acme\ngitlab:x\n")} {
			a := AzureAnswerFor(raw, owners)
			out := a.Text(Options{})
			for _, w := range azureOwnWords {
				printed[w] = printed[w] || strings.Contains(out, w)
			}
			residue := out
			for _, s := range longestFirst(append(append(withTheirControlsNamed(a.strings()), ownWords...), azureOwnWords...)) {
				residue = strings.ReplaceAll(residue, s, " ")
			}
			if left := letters.FindAllString(residue, -1); len(left) > 0 {
				t.Errorf("%s: the rendering says %q, which is neither the answer's nor declared", path, left)
			}
			examined++
		}
	}
	for _, w := range azureOwnWords {
		if !printed[w] {
			t.Errorf("declared here and printed by no rendering: %q", w)
		}
	}
	t.Logf("%d Azure renderings carry no word but the answer's and those declared", examined)
}

// Every term the engine reads of a credential is placed, and every
// population has a way and a fix, as every AWS one does.
func TestEveryAzureWayHasAFix(t *testing.T) {
	ways := 0
	for path, raw := range credentialCorpus(t) {
		for _, g := range AzureAnswerFor(raw, []byte("github:acme\n")).Grants {
			if len(g.Populations) == 0 {
				t.Errorf("%s: grant %d is placed nowhere", path, g.Number)
			}
			for _, pop := range g.Populations {
				if pop.Way == nil || pop.Way.Fix == nil || pop.Way.Who == nil || pop.Way.How == nil || pop.Way.Principal == nil {
					t.Errorf("%s: grant %d, term %d: %+v", path, g.Number, pop.Term, pop.Way)
					continue
				}
				switch pop.Way.Fix.Status {
				case fixProven, fixUnproven, fixWords:
				default:
					t.Errorf("%s: a fix of status %q", path, pop.Way.Fix.Status)
				}
				ways++
			}
		}
	}
	if ways < 29 {
		t.Fatalf("%d ways examined", ways)
	}
}

// The Azure set is read from eval's own rendering, as every answer's is:
// a sanity check that the constraint reader knows every shape the parser
// gives a claim.
func TestEveryAzureConstraintIsOneTheReaderKnows(t *testing.T) {
	for path, raw := range credentialCorpus(t) {
		credentials, err := azure.ParseFederatedCredentials(raw)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		for _, c := range credentials {
			for _, g := range c.Grants(trust.TargetRef{}) {
				for _, term := range g.Admits.Terms() {
					for claim, set := range term {
						if _, err := constraintOf(set); err != nil && !eval.IsUnknown(set) {
							t.Errorf("%s: %s: %v", path, claim, err)
						}
					}
				}
			}
		}
	}
}

// TestADoorThatAdmitsNoTokenGitHubMintsSaysWhy: a door whose sub is a text
// with a star where a repository's name goes is in no ring, since GitHub
// mints no token that carries it, and its sentence says so in the words a
// trust policy's does; the same door naming a repository says nothing of it.
func TestADoorThatAdmitsNoTokenGitHubMintsSaysWhy(t *testing.T) {
	entra := func(subject string) Answer {
		return AzureAnswerFor([]byte(`{"name":"a","issuer":"https://token.actions.githubusercontent.com","subject":"`+subject+`","audiences":["api://AzureADTokenExchange"]}`), nil).Answer
	}
	google := func(subject string) Answer {
		return GCPAnswerFor([]byte(`{"name":"projects/123456789012/locations/global/workloadIdentityPools/ci/providers/github","state":"ACTIVE","attributeMapping":{"google.subject":"assertion.sub"},"attributeCondition":"assertion.sub == '`+subject+`'","oidc":{"issuerUri":"https://token.actions.githubusercontent.com","allowedAudiences":["a"]}}`), nil).Answer
	}
	for name, answer := range map[string]func(string) Answer{"a credential": entra, "a provider": google} {
		star, named := answer("repo:octo-org/*"), answer("repo:octo-org/api:ref:refs/heads/main")
		if star.Error != "" || named.Error != "" || len(star.Grants) != 1 || len(named.Grants) != 1 {
			t.Fatalf("%s: %q, %d grants, and %q, %d", name, star.Error, len(star.Grants), named.Error, len(named.Grants))
		}
		if g := star.Grants[0]; g.PlacementState != "" || len(g.Placement) != 1 || g.Placement[0] != "nobody" || !strings.HasSuffix(g.Sentence, ". "+noRepositoryWords) || plain(g.Spans) != g.Sentence {
			t.Errorf("%s: a star for a repository lands at %v %q and says %q", name, g.Placement, g.PlacementState, g.Sentence)
		}
		if g := named.Grants[0]; len(g.Placement) != 1 || g.Placement[0] != "outsider" || strings.Contains(g.Sentence, noRepositoryWords) {
			t.Errorf("%s: a repository lands at %v and says %q", name, g.Placement, g.Sentence)
		}
	}
}

// TestAnotherPlatformsDocumentIsNotAnAzureCredential: an AWS policy or a
// Google Cloud provider that also writes a credential's members, and a
// credential that writes a member nobody knows, are never answered exactly
// as a credential: the first two are refused in words, and the third's
// answer says which member is not known and is a bound.
func TestAnotherPlatformsDocumentIsNotAnAzureCredential(t *testing.T) {
	const states = `"issuer":"https://token.actions.githubusercontent.com","subject":"repo:acme/infra:ref:refs/heads/main","audiences":["api://AzureADTokenExchange"]`
	for raw, says := range map[string]string{
		`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"}],` + states + `}`: `holds the member "Statement", which is of an AWS trust policy`,
		`{"oidc":{"issuerUri":"https://gitlab.com"},"attributeMapping":{"google.subject":"assertion.sub"},` + states + `}`:   `holds the member "oidc", which is of a Google Cloud workload identity pool provider`,
	} {
		a := AzureAnswerFor([]byte(raw), nil)
		if len(a.Grants) != 0 || a.Document != nil || !strings.Contains(a.Error, says) {
			t.Errorf("%s: answered %+v; want it refused, saying %q", raw, a, says)
		}
	}
	rendered := string(AzureAnswerFor([]byte(`{`+states+`}`), nil).JSON())
	if !strings.Contains(rendered, `"placementState":"exact"`) {
		t.Fatalf("the credential the case starts from is not exact: %s", rendered)
	}
	a := AzureAnswerFor([]byte(`{`+states+`,"subjects":["*"]}`), nil)
	if len(a.Grants) != 1 {
		t.Fatalf("%d grants, error %q", len(a.Grants), a.Error)
	}
	g := a.Grants[0]
	if g.Exact || g.PlacementState != "unknown" || strings.Contains(a.Headline.Sentence, "Nobody") {
		t.Errorf("a credential with a member not known: exact %v, placement %s, headline %q", g.Exact, g.PlacementState, a.Headline.Sentence)
	}
	if g.Sentence != `Who this credential admits is not known: the member "subjects" is none this parser knows of a federated identity credential, so what it does to what it admits is not known.` {
		t.Errorf("a credential with a member not known says %q", g.Sentence)
	}
}

// An issuer a credential writes with a zero-width space in it prints as
// the issuer without it would: each sentence and the grant name it where it
// stands, and the JSON issuer is the issuer the credential wrote.
func TestAnAzureIssuerNamesTheCharacterItHides(t *testing.T) {
	doc := hiddenIn(t, "azure.json", "token.actions.githubusercontent.com", `token.actions.github\u200busercontent.com`)
	a := AzureAnswerFor(doc, nil)
	namesWhereItStands(t, a.Text(Options{}), string(a.JSON()), []string{
		"whether token.actions.github<U+200B>usercontent.com requires an account",
		" · https://token.actions.github<U+200B>usercontent.com · ",
		"admits any token from token.actions.github<U+200B>usercontent.com whose aud",
	}, `"issuer":"https://token.actions.github`+"\u200b"+`usercontent.com"`)
}

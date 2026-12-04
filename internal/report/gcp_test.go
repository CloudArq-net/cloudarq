//go:build !tinygo

package report

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"pgregory.net/rapid"

	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/parse/gcp"
	"github.com/CloudArq-net/cloudarq/internal/ring"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// providerCorpus is every provider document of testdata/providers and the
// Google Cloud document of every case of testdata/grants, by path: the
// documents the parser reads as providers, and the policies beside them,
// which it reads as policies.
func providerCorpus(t *testing.T) map[string][]byte {
	t.Helper()
	docs := map[string][]byte{}
	for _, pattern := range []string{
		filepath.Join("..", "..", "testdata", "providers", "*.json"),
		filepath.Join("..", "..", "testdata", "grants", "*", "gcp.json"),
	} {
		paths, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range paths {
			raw, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			docs[p] = raw
		}
	}
	if len(docs) < 60 {
		t.Fatalf("%d provider documents; the corpus did not load", len(docs))
	}
	return docs
}

// expectedPool is the pool a document's providers name, read here from
// their names without the answer's own reader: "" when one of them names
// none, and false when they name more than one.
func expectedPool(providers []gcp.Provider) (string, bool) {
	pools := map[string]bool{}
	unnamed := false
	for _, p := range providers {
		parts := strings.Split(p.Name, "/")
		if len(parts) != 8 || parts[0] != "projects" || parts[2] != "locations" || parts[4] != "workloadIdentityPools" || parts[6] != "providers" || parts[1] == "" || parts[3] == "" || parts[5] == "" || parts[7] == "" {
			unnamed = true
			continue
		}
		pools[strings.Join(parts[:6], "/")] = true
	}
	switch {
	case len(pools) > 1:
		return "", false
	case unnamed || len(pools) == 0:
		return "", true
	}
	return slices.Collect(maps.Keys(pools))[0], true
}

// heldToTheGCPParser checks a Google Cloud answer against the parser's own
// reading of the same document, provider by provider: a document the
// parser does not read as providers is refused in the parser's words, or,
// when it reads as an allow policy, in the words that say why a policy is
// not answered; a page that names another is refused; providers of two
// pools are refused; otherwise the answer states one grant for each
// provider, in order, whose admitted set is the parser's, term for term,
// as exact as the parser's and no more; every provider is located at the
// bytes the parser read; a witness is a token the parser's set admits,
// from the provider's issuer, and there is none for a provider of AWS; a
// provider whose issuer was not read is placed with anyone because its
// principal was not modelled; no fix is proven; and the pool is the one
// every provider names, or none. It returns how many grants it checked.
func heldToTheGCPParser(t interface {
	Helper()
	Fatalf(string, ...any)
}, raw []byte, a GCPAnswer) int {
	t.Helper()
	if a.V != gcpVersion || a.Dialect != gcpDialect || a.Grants == nil {
		t.Fatalf("an answer of version %d in the dialect %q, grants %v", a.V, a.Dialect, a.Grants)
	}
	page, err := gcp.ParsePage(raw)
	if err != nil {
		if _, policy := gcp.ParseMembers(raw); policy == nil {
			if a.Error != policyAloneWords {
				t.Fatalf("an allow policy is answered %q", a.Error)
			}
		} else if a.Error != err.Error() {
			t.Fatalf("the parser refused the document (%v) and the answer says %q", err, a.Error)
		}
		if a.Document != nil || a.Pool != nil || len(a.Grants) != 0 {
			t.Fatalf("a refused document is answered with a document, a pool or grants: %+v", a)
		}
		return 0
	}
	pool, onePool := expectedPool(page.Providers)
	switch {
	case page.NextPageToken != "":
		if !strings.HasPrefix(a.Error, "the document carries a nextPageToken") {
			t.Fatalf("a page that names another is answered: %q", a.Error)
		}
		return 0
	case !onePool:
		if !strings.HasPrefix(a.Error, "the providers in the document are of ") {
			t.Fatalf("providers of two pools are answered: %q", a.Error)
		}
		return 0
	case a.Error != "":
		t.Fatalf("the parser read the document and the answer refused it: %s", a.Error)
	}
	if len(a.Grants) != len(page.Providers) || len(a.Document.Statements) != len(page.Providers) {
		t.Fatalf("%d providers read, %d grants and %d statements answered", len(page.Providers), len(a.Grants), len(a.Document.Statements))
	}
	switch {
	case len(page.Providers) == 0 && a.Pool != nil:
		t.Fatalf("a document of no provider is said to be of a pool: %+v", a.Pool)
	case len(page.Providers) > 0 && (a.Pool == nil || a.Pool.Name != pool):
		t.Fatalf("the providers name the pool %q and the answer says %+v", pool, a.Pool)
	}
	for i, p := range page.Providers {
		g := p.Grants(trust.TargetRef{Kind: "workloadIdentityPoolProvider", ID: p.Name})[0]
		out := a.Grants[i]
		st := a.Document.Statements[i]
		switch {
		case out.Number != i+1 || out.Statement != i || out.Sid != p.Name || st.Sid != p.Name:
			t.Fatalf("grant %d names provider %d (%q), want provider %d (%q)", out.Number, out.Statement, out.Sid, i, p.Name)
		case !bytes.Equal(raw[st.Offset:st.Offset+st.Length], g.Source):
			t.Fatalf("provider %d is located at bytes that are not the ones the parser read", i)
		case out.Issuer != string(g.Issuer) || out.Admits != g.Admits.String():
			t.Fatalf("provider %d: the answer admits %s from %q, the parser %s from %q", i, out.Admits, out.Issuer, g.Admits, g.Issuer)
		case out.Exact != g.Exact() || out.Empty != g.Admits.IsEmpty() || out.Top != g.Admits.IsTop():
			t.Fatalf("provider %d: exact %v, empty %v, top %v, where the parser's set is exact %v, empty %v, top %v", i, out.Exact, out.Empty, out.Top, g.Exact(), g.Admits.IsEmpty(), g.Admits.IsTop())
		}
		terms := g.Admits.Terms()
		if len(out.Terms) != len(terms) {
			t.Fatalf("provider %d: %d terms answered for the parser's %d", i, len(out.Terms), len(terms))
		}
		for k, term := range terms {
			rows := map[trust.ClaimKey]string{}
			for _, row := range out.Terms[k] {
				if row.Claim == "sub" && row.Words == unconstrainedSubjectOf(poolProviders).Words {
					if _, named := term["sub"]; named || !out.Beyond {
						t.Fatalf("provider %d: the row of a subject nothing narrows stands beside a term that names sub, or outside a grant beyond any boundary", i)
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
				t.Fatalf("provider %d, term %d: the answer holds %v, the parser %v", i, k, rows, want)
			}
		}
		if out.Witness != "" {
			var claims map[string]string
			if err := json.Unmarshal([]byte(out.Witness), &claims); err != nil {
				t.Fatalf("provider %d: the witness is not a payload: %v", i, err)
			}
			token := map[trust.ClaimKey]string{}
			for k, v := range claims {
				token[trust.ClaimKey(k)] = v
			}
			if claims["iss"] != string(g.Issuer) || g.Issuer == "" || g.Issuer == aws.AWSPrincipalIssuer || !g.Admits.Admits(token) {
				t.Fatalf("provider %d: the parser's set does not admit the witness %s", i, out.Witness)
			}
		}
		for _, pop := range out.Populations {
			if pop.Basis == ring.AnyIssuer.String() {
				t.Fatalf("provider %d is placed by AWS's reading of a principal that names no issuer", i)
			}
			if g.Issuer == "" && (pop.Place != ring.Anyone.String() || pop.Basis != ring.PrincipalNotModelled.String()) {
				t.Fatalf("provider %d, whose issuer was not read, is placed at %s on %s", i, pop.Place, pop.Basis)
			}
			if f := pop.Way.Fix; f.Status == fixProven || f.Edit != nil || f.ShutsOut != nil || f.After != nil || !strings.Contains(f.Sentence, noRevocationWords) {
				t.Fatalf("provider %d: a fix of a document of providers says %+v", i, f)
			}
		}
	}
	return len(page.Providers)
}

// TestGCPAnswersTheCorpusAsTheParserReadsIt: every provider document of
// the corpus, answered alone and with owners declared, is the parser's
// reading of it, located where the parser read it, in an answer whose JSON
// is the one encoding/json writes from it, which says nothing of Entra or
// of a role's trust policy; and every allow policy beside them is refused
// in the words that say why.
func TestGCPAnswersTheCorpusAsTheParserReadsIt(t *testing.T) {
	checked, policies := 0, 0
	for path, raw := range providerCorpus(t) {
		for _, owners := range [][]byte{nil, []byte("github:acme\naws:123456789012\n")} {
			a := GCPAnswerFor(raw, owners)
			if a.Error == policyAloneWords {
				policies++
			}
			checked += heldToTheGCPParser(t, raw, a)
			encoded := a.JSON()
			want, err := json.Marshal(a)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(encoded, want) {
				t.Errorf("%s: the encoder wrote\n%s\nencoding/json writes\n%s", path, encoded, want)
			}
			for _, said := range append(a.gcpStrings(), a.Text(Options{})) {
				if m := otherDialectsWords.FindString(said); m != "" {
					t.Errorf("%s: a Google Cloud answer says %q in %q", path, m, said)
				}
			}
		}
	}
	if checked < 40 || policies < 2*14 {
		t.Fatalf("%d grants held to the parser's reading and %d policies refused; the corpus reached too little", checked, policies)
	}
	t.Logf("%d grants held to the parser's reading, %d answers to an allow policy refused in words", checked, policies)
}

// otherDialectsWords are what a Google Cloud answer must never say: the
// other dialects' doors and verbs, their vendors' bounds, and the policy
// an AWS answer's fixes edit. A role is Google's word too, and an ARN
// holds assumed-role, so neither is one of them.
var otherDialectsWords = regexp.MustCompile(`Entra|Microsoft|Conditional Access|sign in as|assume this|this role|trust policy|\bstatement`)

// gcpStrings is every string a Google Cloud answer carries.
func (a GCPAnswer) gcpStrings() []string {
	out := a.strings()
	if a.Pool != nil {
		out = append(append(out, a.Pool.Name, a.Pool.Sentence), spanStrings(a.Pool.Spans)...)
	}
	for _, b := range a.Bindings {
		out = append(out, b.Resource, b.Role, b.WorkloadIdentityPool, b.WorkloadIdentityPoolProvider)
	}
	if a.Outside != nil {
		out = append(append(out, a.Outside.Sentence), spanStrings(a.Outside.Spans)...)
		for _, m := range a.Outside.Members {
			out = append(append(out, m.Kind, m.By), m.Values...)
		}
	}
	for _, g := range a.Grants {
		for _, p := range g.Populations {
			if p.Way != nil && p.Way.Fix != nil && p.Way.Who != nil && p.Way.How != nil {
				out = append(out, p.Way.Fix.Sentence, p.Way.Who.Sentence, p.Way.How.Sentence)
			}
		}
	}
	return out
}

// TestTheGCPAdmittedSetIsTheParsers is the property the answer rests on:
// over generated documents in every shape the parser reads, holding up to
// four providers each from documented, undocumented and missing issuers,
// providers of AWS, SAML and X.509 among them, with conditions and
// audiences well and badly written, named in one pool, in two, by project
// ID or not at all, every page whole or not, the answer's admitted set for
// each provider is the parser's, never narrower, and everything
// heldToTheGCPParser holds of the corpus holds of it.
func TestTheGCPAdmittedSetIsTheParsers(t *testing.T) {
	grants, refused := 0, 0
	rapid.Check(t, func(t *rapid.T) {
		raw := genProviderDocument().Draw(t, "document")
		owners := rapid.SampledFrom([]string{"", "github:acme\n", "aws:123456789012\nissuer:https://gitlab.com\n"}).Draw(t, "owners")
		a := GCPAnswerFor(raw, []byte(owners))
		if a.Error != "" {
			refused++
		}
		grants += heldToTheGCPParser(t, raw, a)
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
				if !slices.Contains([]string{poolStateBound, settingsBound}, b.Bound) {
					t.Fatalf("a Google Cloud answer carries the bound %q", b.Bound)
				}
			}
		}
	})
	if grants == 0 || refused == 0 {
		t.Fatalf("%d grants checked and %d documents refused; the generator reached too little", grants, refused)
	}
	t.Logf("%d grants held to the parser's reading, %d documents refused as they must be", grants, refused)
}

// genProviderDocument writes a document of one to four providers in one of
// the shapes the parser reads, or a page that names another.
func genProviderDocument() *rapid.Generator[[]byte] {
	return rapid.Custom(func(t *rapid.T) []byte {
		n := rapid.IntRange(1, 4).Draw(t, "providers")
		var objects []string
		for i := range n {
			objects = append(objects, genProvider(t, i))
		}
		switch shape := rapid.IntRange(0, 4).Draw(t, "shape"); {
		case shape == 0 && n == 1:
			return []byte(objects[0])
		case shape == 1:
			return []byte("[\n" + strings.Join(objects, ",\n") + "\n]")
		case shape == 2:
			// a page that names another is refused, whatever it holds
			return []byte(`{"workloadIdentityPoolProviders":[` + strings.Join(objects, ",") + `],"nextPageToken":"next"}`)
		case shape == 3:
			return []byte(`{"workload_identity_pool_providers": [` + strings.Join(objects, ",\n  ") + "]}")
		}
		return []byte(`{"workloadIdentityPoolProviders": [` + strings.Join(objects, ",\n  ") + "]}")
	})
}

// genProvider writes one provider: its name, in the pool most providers
// are of or another, by project ID, or none; its kind; its condition; and
// its audiences.
func genProvider(t *rapid.T, i int) string {
	var members []string
	member := func(name, value string) { members = append(members, strconv.Quote(name)+": "+value) }
	id := "p" + strconv.Itoa(i)
	switch rapid.IntRange(0, 6).Draw(t, "name") {
	case 0:
	case 1:
		member("name", strconv.Quote("projects/123456789012/locations/global/workloadIdentityPools/other/providers/"+id))
	case 2:
		member("name", strconv.Quote("projects/acme-prod/locations/global/workloadIdentityPools/github/providers/"+id))
	case 3:
		member("name", strconv.Quote("github/"+id))
	default:
		member("name", strconv.Quote("projects/123456789012/locations/global/workloadIdentityPools/github/providers/"+id))
	}
	if rapid.Bool().Draw(t, "disabled") {
		member("disabled", "true")
	}
	if rapid.IntRange(0, 4).Draw(t, "deleted") == 0 {
		member("state", `"DELETED"`)
	}
	kind := rapid.SampledFrom([]string{"oidc", "oidc", "oidc", "aws", "saml", "x509", "none"}).Draw(t, "kind")
	switch kind {
	case "oidc":
		var oidc []string
		switch issuer := rapid.SampledFrom([]string{
			"https://token.actions.githubusercontent.com", "https://gitlab.com", "https://app.terraform.io",
			"https://accounts.google.com", "https://cognito-identity.amazonaws.com", "", "absent", "not a url",
		}).Draw(t, "issuer"); issuer {
		case "absent":
		default:
			oidc = append(oidc, `"issuerUri": `+strconv.Quote(issuer))
		}
		switch rapid.IntRange(0, 3).Draw(t, "audiences") {
		case 0:
		case 1:
			oidc = append(oidc, `"allowedAudiences": []`)
		case 2:
			oidc = append(oidc, `"allowedAudiences": ["https://iam.googleapis.com/x", "sts"]`)
		default:
			oidc = append(oidc, `"allowed_audiences": [""]`)
		}
		member("oidc", "{"+strings.Join(oidc, ", ")+"}")
		member("attributeMapping", `{"google.subject": "assertion.sub", "attribute.owner": "assertion.repository_owner"}`)
	case "aws":
		member("aws", `{"accountId": `+strconv.Quote(rapid.SampledFrom([]string{"123456789012", "999999999999", ""}).Draw(t, "account"))+`}`)
	case "saml":
		member("saml", `{"idpMetadataXml": "<EntityDescriptor/>"}`)
	case "x509":
		member("x509", `{"trustStore": {}}`)
	}
	if rapid.IntRange(0, 2).Draw(t, "condition") > 0 {
		condition := rapid.SampledFrom([]string{
			"assertion.sub == 'repo:acme/infra:ref:refs/heads/main'",
			"assertion.repository_owner == 'acme'",
			"attribute.owner == 'acme' || assertion.sub.startsWith('repo:acme/')",
			"assertion.arn.startsWith('arn:aws:sts::123456789012:assumed-role/')",
			"assertion.sub.matches('.*')",
			"!(assertion.sub == 'x')",
			"assertion.sub ==",
		}).Draw(t, "conditionValue")
		member("attributeCondition", strconv.Quote(condition))
	}
	if kind == "none" {
		// a condition alone marks a provider that sets no provider_config
		member("attributeCondition", `"true"`)
	}
	return "{" + strings.Join(members, ", ") + "}"
}

// githubProvider is a provider of the pool github with a condition that
// pins one repository's main branch, named id.
func githubProvider(project, pool, id string) string {
	return `{"name": "projects/` + project + `/locations/global/workloadIdentityPools/` + pool + `/providers/` + id + `", "attributeMapping": {"google.subject": "assertion.sub"}, "attributeCondition": "assertion.sub == 'repo:acme/infra:ref:refs/heads/main'", "oidc": {"issuerUri": "https://token.actions.githubusercontent.com", "allowedAudiences": ["https://iam.googleapis.com/x"]}}`
}

// Providers of two pools are refused, every pool named, and are never
// answered as one door: a principal of one pool admits through that
// pool's providers alone. A pool spelt by project number in one name and
// by project ID in another is two pools as written, and refused too, since
// the document does not say they are one.
func TestProvidersOfTwoPoolsAreRefused(t *testing.T) {
	for raw, pools := range map[string]string{
		"[" + githubProvider("123456789012", "github", "a") + "," + githubProvider("123456789012", "gitlab", "b") + "]":                                                    `"projects/123456789012/locations/global/workloadIdentityPools/github" and "projects/123456789012/locations/global/workloadIdentityPools/gitlab"`,
		"[" + githubProvider("123456789012", "github", "a") + "," + githubProvider("acme-prod", "github", "b") + "," + githubProvider("123456789012", "github", "c") + "]": `"projects/123456789012/locations/global/workloadIdentityPools/github" and "projects/acme-prod/locations/global/workloadIdentityPools/github"`,
	} {
		a := GCPAnswerFor([]byte(raw), nil)
		want := "the providers in the document are of 2 workload identity pools, " + pools + ", and the engine answers the providers of one pool at a time; give each pool's providers as a document of its own"
		if a.Error != want || a.beyondABound || a.Document != nil || a.Pool != nil || len(a.Grants) != 0 || a.Dialect != gcpDialect {
			t.Errorf("%s:\n%+v\nwant the error %q", raw, a, want)
		}
		if got := a.Text(Options{}); got != want+"\n" {
			t.Errorf("the refusal renders as %q", got)
		}
	}
}

// A provider that names no pool is not placed in one: the answer names no
// pool and says the providers are not known to be of one, whether every
// other provider names the same pool or none does; providers that all
// name one pool are answered as its providers.
func TestAProviderThatNamesNoPoolLeavesThePoolUnnamed(t *testing.T) {
	unnamed := `{"attributeMapping": {"google.subject": "assertion.sub"}, "attributeCondition": "assertion.sub == 'x'", "oidc": {"issuerUri": "https://token.actions.githubusercontent.com", "allowedAudiences": ["a"]}}`
	for raw, pool := range map[string]string{
		"[" + githubProvider("123456789012", "github", "a") + "," + unnamed + "]": "",
		unnamed: "",
		"[" + githubProvider("123456789012", "github", "a") + "," + githubProvider("123456789012", "github", "b") + "]":     "projects/123456789012/locations/global/workloadIdentityPools/github",
		strings.Replace(githubProvider("123456789012", "github", "a"), "/providers/a", "/providers/", 1):                    "",
		strings.Replace(githubProvider("123456789012", "github", "a"), "workloadIdentityPools", "WorkloadIdentityPools", 1): "",
	} {
		a := GCPAnswerFor([]byte(raw), nil)
		if a.Error != "" || a.Pool == nil || a.Pool.Name != pool {
			t.Errorf("%s: %+v, want the pool %q", raw, a.Pool, pool)
			continue
		}
		lead := "These are providers of the workload identity pool " + pool + ", and any other provider of it is not in this document."
		if pool == "" {
			lead = "These providers do not all name a workload identity pool, so whether they are of one pool, and which, is not known, and any other provider of their pool is not in this document."
		}
		if !strings.HasPrefix(a.Pool.Sentence, lead+" A federated token from them reaches only what allow policies grant ") || !strings.Contains(a.Pool.Sentence, "so what the token reaches is not answered here") {
			t.Errorf("%s: the pool is said as %q", raw, a.Pool.Sentence)
		}
	}
}

// An allow policy handed alone, as getIamPolicy returns it, inside Cloud
// Asset's search results or as a page of them, names who is bound, and
// not who a provider admits, and is refused in words that say so; any
// other document the parser does not read as providers is refused in the
// parser's own words.
func TestAPolicyHandedAloneIsRefusedInWords(t *testing.T) {
	for _, raw := range []string{
		`{"version": 3, "bindings": [{"role": "roles/iam.workloadIdentityUser", "members": ["principalSet://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/*"]}]}`,
		`{"etag": "BwY="}`,
		`{"resource": "//iam.googleapis.com/projects/p/serviceAccounts/a@p.iam.gserviceaccount.com", "policy": {"bindings": []}}`,
		`{"results": []}`,
	} {
		if a := GCPAnswerFor([]byte(raw), nil); a.Error != policyAloneWords || a.beyondABound || a.Document != nil {
			t.Errorf("%s: %+v", raw, a)
		}
	}
	for _, raw := range []string{
		`{"Version": "2012-10-17", "Statement": []}`,
		`{"name": "n", "issuer": "https://token.actions.githubusercontent.com", "subject": "s", "audiences": ["a"]}`,
		`"a string"`,
		`{"workloadIdentityPoolProviders": [{"name": "n"}]}`,
	} {
		_, parsed := gcp.ParsePage([]byte(raw))
		if a := GCPAnswerFor([]byte(raw), nil); parsed == nil || a.Error != parsed.Error() || !strings.HasPrefix(a.Error, "workload identity pool provider: ") {
			t.Errorf("%s: %q, where the parser says %v", raw, a.Error, parsed)
		}
	}
	if !strings.Contains(policyAloneWords, "names who is bound to a role, not who a provider admits") {
		t.Errorf("the refusal does not say why: %q", policyAloneWords)
	}
}

// A page of providers that names a next page holds part of a pool, and is
// refused rather than answered from the part: a provider on a page it does
// not hold could let anyone in. A document that holds no provider is
// answered, and says that who can obtain a token is not known from it.
func TestAPageOfProvidersIsRefusedAndAnEmptyOneIsNotKnown(t *testing.T) {
	one := githubProvider("123456789012", "github", "a")
	for _, raw := range []string{
		`{"workloadIdentityPoolProviders": [` + one + `], "nextPageToken": "next"}`,
		`{"next_page_token": "next"}`,
	} {
		a := GCPAnswerFor([]byte(raw), nil)
		if a.Error != "the document carries a nextPageToken, so it holds part of a list of providers, and the providers on the pages it does not hold could let anyone in; give every page's providers as one list" || len(a.Grants) != 0 || a.Document != nil || a.Pool != nil {
			t.Errorf("%s: %+v", raw, a)
		}
	}
	for _, raw := range []string{`{}`, `[]`, `{"workloadIdentityPoolProviders": []}`, `{"workloadIdentityPoolProviders": null, "nextPageToken": ""}`} {
		a := GCPAnswerFor([]byte(raw), nil)
		if a.Error != "" || len(a.Grants) != 0 || a.Headline == nil || a.Headline.Sentence != "The document holds no provider, so who can obtain a federated token is not known." || a.Rings != nil || a.Bounds != nil || a.Pool != nil {
			t.Errorf("%s: %+v", raw, a)
		}
	}
}

// What the engine cannot read is answered as AnswerFor answers it: the
// parser's sentence, or a bound's, in Error, with the dialect said, and
// rendered as that sentence alone.
func TestWhatGCPCannotReadIsAnswered(t *testing.T) {
	for name, raw := range map[string][]byte{
		"not json":       []byte("{ not a provider"),
		"too large":      []byte(`{"name":"` + strings.Repeat("a", MaxDocumentBytes) + `"}`),
		"too deep":       []byte(strings.Repeat("[", MaxDocumentNesting+1) + strings.Repeat("]", MaxDocumentNesting+1)),
		"owners overrun": []byte(githubProvider("123456789012", "github", "a")),
	} {
		owners := []byte(nil)
		if name == "owners overrun" {
			owners = []byte(strings.Repeat("github:o\n", ring.MaxDeclarationLines+1))
		}
		a := GCPAnswerFor(raw, owners)
		if a.Error == "" || a.Dialect != gcpDialect || a.V != gcpVersion || a.Grants == nil || len(a.Grants) != 0 || a.Pool != nil {
			t.Errorf("%s: %+v", name, a)
		}
		if bound := name != "not json"; a.beyondABound != bound {
			t.Errorf("%s: beyond a bound %v, want %v", name, a.beyondABound, bound)
		}
		if got := a.Text(Options{}); got != withoutControls(a.Error)+"\n" {
			t.Errorf("%s: the refusal renders as %q", name, got)
		}
	}
}

// A provider of AWS is handed a request signed with AWS credentials, not a
// token: its grant admits AWS principals, in the words an AWS answer says
// them in, places the account it names as a named outsider, shows no
// token, and its caption says why.
func TestAProviderOfAWSHasNoToken(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "providers", "19-aws.json"))
	if err != nil {
		t.Fatal(err)
	}
	a := GCPAnswerFor(raw, nil)
	if a.Error != "" || len(a.Grants) != 1 {
		t.Fatalf("%+v", a)
	}
	g := a.Grants[0]
	switch {
	case g.Issuer != string(aws.AWSPrincipalIssuer):
		t.Fatalf("the issuer is %q", g.Issuer)
	case g.Witness != "" || g.WitnessHeading != "" || g.WitnessCaption != "":
		t.Errorf("a provider of AWS shows a token: %q", g.Witness)
	case !strings.HasSuffix(g.Caption, " "+awsPayloadWords):
		t.Errorf("the caption does not say why no token is shown: %q", g.Caption)
	case !strings.HasPrefix(g.Sentence, "This provider admits any AWS principal whose "):
		t.Errorf("the sentence is %q", g.Sentence)
	case len(g.Populations) != 1 || g.Populations[0].Place != ring.Outsider.String() || g.Populations[0].Owners[0].Declaration != "aws:123456789012":
		t.Errorf("placed as %+v", g.Populations)
	case !strings.Contains(g.Populations[0].Way.How.Sentence, " trusts AWS principals, on condition that "):
		t.Errorf("how: %q", g.Populations[0].Way.How.Sentence)
	}
	declared := GCPAnswerFor(raw, []byte("aws:123456789012\n"))
	if pop := declared.Grants[0].Populations[0]; pop.Place != ring.Yours.String() || !pop.Owners[0].Declared {
		t.Errorf("the account declared as yours is placed as %+v", pop)
	}
}

// Every answer with rings names what it did not read that can narrow who
// obtains a token: the pool's state, and, once for each issuer that mints
// tokens to people with no account, the settings of the audiences these
// providers accept from it; never another vendor's bound, and never what
// narrows what a token reaches, which the pool's sentence says instead:
// the allow policies, deny policies and Principal Access Boundary
// policies.
func TestEveryGCPAnswerNamesItsBounds(t *testing.T) {
	const pool = "https://cognito-identity.amazonaws.com"
	guests := `{"name": "projects/1/locations/global/workloadIdentityPools/p/providers/guests", "attributeCondition": "assertion.sub == 'eu-west-1:1'", "oidc": {"issuerUri": "` + pool + `", "allowedAudiences": ["a"]}}`
	members := strings.Replace(strings.Replace(guests, "/guests", "/members", 1), "eu-west-1:1", "eu-west-1:2", 1)
	own := []string{poolStateBound}
	for raw, want := range map[string][]string{
		githubProvider("123456789012", "github", "a"): own,
		"[" + guests + "," + members + "]":            append(slices.Clone(own), settingsBound),
	} {
		a := GCPAnswerFor([]byte(raw), nil)
		if a.Bounds == nil {
			t.Fatalf("%s: no bounds", raw)
		}
		var got []string
		for _, b := range a.Bounds.Items {
			got = append(got, b.Bound)
			if b.Bound == settingsBound && (b.Issuer != pool || !strings.Contains(b.Sentence, "each audience these providers accept from cognito-identity.amazonaws.com") || !strings.Contains(b.Sentence, "can narrow who obtains a federated token through them")) {
				t.Errorf("%+v", b)
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: bounds %v, want %v", raw, got, want)
		}
		if !strings.HasPrefix(a.Bounds.Sentence, "Each of these can narrow who obtains a federated token through these providers, and was not read: whether the pool is disabled or deleted") {
			t.Errorf("the line of bounds is %q", a.Bounds.Sentence)
		}
		if a.Pool == nil || !strings.Contains(a.Pool.Sentence, "reaches only what allow policies grant the pool's principals, by service account impersonation or on resources directly, less what deny policies and Principal Access Boundary policies keep from them; this document holds none of these policies, so what the token reaches is not answered here") {
			t.Errorf("the pool is said as %+v", a.Pool)
		}
	}
}

// The layout checks itself against the parser: a provider located at
// bytes the parser did not read as it is an error, never a wrong
// quotation.
func TestTheGCPLayoutRefusesBytesThatAreNotTheParsers(t *testing.T) {
	raw := []byte("[" + githubProvider("1", "p", "a") + ",\n" + githubProvider("1", "p", "b") + "]")
	providers, err := gcp.ParseProviders(raw)
	if err != nil {
		t.Fatal(err)
	}
	var grants []trust.Grant
	for _, p := range providers {
		grants = append(grants, p.Grants(poolProviders.target())...)
	}
	if _, err := locateProviders(raw, grants); err != nil {
		t.Fatal(err)
	}
	if _, err := locateProviders(raw, grants[:1]); err == nil || !strings.Contains(err.Error(), "writes 2 and the parser read 1") {
		t.Errorf("a count that disagrees: %v", err)
	}
	grants[1].Source = grants[0].Source
	if _, err := locateProviders(raw, grants); err == nil || !strings.Contains(err.Error(), "provider 2 as located differs") {
		t.Errorf("bytes that disagree: %v", err)
	}
}

// Where a provider writes what it holds of each claim: its
// attributeCondition for every claim, in either spelling and not when
// null; its audiences for aud, or, where it lists none, its name, from
// which Google takes the audience; its accountId for the account of a
// provider of AWS; and its issuerUri, or its aws member, for its issuer.
func TestAClaimIsWrittenWhereTheProviderWritesIt(t *testing.T) {
	listed := GCPAnswerFor([]byte("{\n \"name\": \"projects/1/locations/global/workloadIdentityPools/p/providers/a\",\n \"attribute_condition\": \"assertion.sub == 'x'\",\n \"oidc\": {\n  \"issuer_uri\": \"https://token.actions.githubusercontent.com\",\n  \"allowedAudiences\": [\"a\"]\n }\n}"), nil)
	named := GCPAnswerFor([]byte("{\n \"name\": \"projects/1/locations/global/workloadIdentityPools/p/providers/a\",\n \"attributeCondition\": null,\n \"attributeMapping\": {\"google.subject\": \"assertion.sub\"},\n \"oidc\": {\n  \"issuerUri\": \"https://token.actions.githubusercontent.com\"\n }\n}"), nil)
	account := GCPAnswerFor([]byte("{\n \"name\": \"projects/1/locations/global/workloadIdentityPools/p/providers/a\",\n \"aws\": {\n  \"account_id\": \"123456789012\"\n }\n}"), nil)
	for _, c := range []struct {
		a     GCPAnswer
		claim string
		want  []Written
	}{
		{listed, "sub", []Written{{Line: 3, Member: "attribute_condition"}}},
		{listed, "aud", []Written{{Line: 3, Member: "attribute_condition"}, {Line: 6, Member: "oidc.allowedAudiences"}}},
		{named, "aud", []Written{{Line: 2, Member: "name"}}},
		{account, string(awsAccountClaim), []Written{{Line: 4, Member: "aws.account_id"}}},
	} {
		if c.a.Error != "" {
			t.Fatalf("%s", c.a.Error)
		}
		i := slices.IndexFunc(c.a.Grants[0].Terms[0], func(row Claim) bool { return row.Claim == c.claim })
		if i < 0 || !slices.Equal(c.a.Grants[0].Terms[0][i].Written, c.want) {
			t.Errorf("%s: written %+v, want %+v", c.claim, c.a.Grants[0].Terms, c.want)
		}
	}
	for a, want := range map[*GCPAnswer]Written{&listed: {Line: 5, Member: "oidc.issuer_uri"}, &account: {Line: 3, Member: "aws"}} {
		if w := a.Grants[0].IssuerWritten; w == nil || *w != want {
			t.Errorf("the issuer is written at %+v, want %+v", w, want)
		}
	}
}

// A Google Cloud answer is of another version than an AWS answer, so
// Remark declines it rather than re-marking it as a trust policy's.
func TestRemarkDeclinesAGCPAnswer(t *testing.T) {
	a := GCPAnswerFor([]byte(githubProvider("123456789012", "github", "a")), nil)
	got := Remark(a.JSON(), []byte("github:acme\n"), "e", "e")
	if d, declined := declinedOf(got); !declined || d.Declined != "answer" {
		t.Errorf("Remark returned %s", got)
	}
}

// gcpOwnWords are the words the rendering composes for a Google Cloud
// answer beside the ones ownWords lists for an AWS answer.
var gcpOwnWords = []string{
	"read as google workload identity pool providers",
	"nothing in the provider narrows it",
	"providers",
	"provider",
	"term",
}

// TestTheGCPRenderingSaysNothingOfItsOwn holds the rendering of every
// Google Cloud answer of the corpus, alone and with owners declared, to
// the rule TestTheRenderingSaysNothingOfItsOwn holds an AWS answer's to:
// nothing in it but the answer's strings and the words the rendering
// declares.
func TestTheGCPRenderingSaysNothingOfItsOwn(t *testing.T) {
	letters := regexp.MustCompile(`\p{L}+`)
	printed := map[string]bool{}
	examined := 0
	docs := providerCorpus(t)
	docs["two"] = []byte("[" + githubProvider("1", "p", "a") + "," + githubProvider("1", "p", "b") + "]")
	for path, raw := range docs {
		for _, owners := range [][]byte{nil, []byte("github:acme\ngitlab:x\n")} {
			a := GCPAnswerFor(raw, owners)
			out := a.Text(Options{})
			for _, w := range gcpOwnWords {
				printed[w] = printed[w] || strings.Contains(out, w)
			}
			residue := out
			for _, s := range longestFirst(append(append(withTheirControlsNamed(a.gcpStrings()), ownWords...), gcpOwnWords...)) {
				residue = strings.ReplaceAll(residue, s, " ")
			}
			if left := letters.FindAllString(residue, -1); len(left) > 0 {
				t.Errorf("%s: the rendering says %q, which is neither the answer's nor declared", path, left)
			}
			examined++
		}
	}
	for _, w := range gcpOwnWords {
		if !printed[w] {
			t.Errorf("declared here and printed by no rendering: %q", w)
		}
	}
	t.Logf("%d Google Cloud renderings carry no word but the answer's and those declared", examined)
}

// The pool a name names is read by the segments Google prints, each value
// present: any other shape names none, and the fixed text is compared as
// written.
func TestThePoolIsTheNamesOwn(t *testing.T) {
	for name, want := range map[string]string{
		"projects/123/locations/global/workloadIdentityPools/github/providers/github": "projects/123/locations/global/workloadIdentityPools/github",
		"projects/acme/locations/eu/workloadIdentityPools/p%2F/providers/x":           "projects/acme/locations/eu/workloadIdentityPools/p%2F",
		"projects//locations/global/workloadIdentityPools/github/providers/github":    "",
		"projects/123/locations/global/workloadIdentityPools/github/providers/":       "",
		"projects/123/locations/global/workloadIdentityPools/github":                  "",
		"projects/123/locations/global/workloadIdentityPools/github/providers/a/b":    "",
		"Projects/123/locations/global/workloadIdentityPools/github/providers/github": "",
		"projects/123/locations/global/workloadIdentityPools/github/Providers/github": "",
		"": "",
	} {
		got, ok := poolOf(name)
		if got != want || ok != (want != "") {
			t.Errorf("%q names the pool %q (%v), want %q", name, got, ok, want)
		}
	}
}

// gcpContractSamples is every Google Cloud answer the contract tests read,
// as JSON: every document of the provider corpus, alone and with owners
// declared, which includes every allow policy the corpus holds, refused;
// providers of two pools, refused; and providers of an issuer that mints
// tokens to people with no account, whose bounds name its audiences.
func gcpContractSamples(t *testing.T) [][]byte {
	t.Helper()
	var out [][]byte
	for _, raw := range providerCorpus(t) {
		out = append(out, GCPAnswerFor(raw, nil).JSON(), GCPAnswerFor(raw, []byte("github:acme\naws:123456789012\ngitlab:x\n")).JSON())
	}
	guests := `{"name": "projects/1/locations/global/workloadIdentityPools/p/providers/guests", "oidc": {"issuerUri": "https://cognito-identity.amazonaws.com", "allowedAudiences": ["a"]}}`
	out = append(out,
		GCPAnswerFor([]byte("["+githubProvider("1", "p", "a")+","+githubProvider("1", "q", "b")+"]"), nil).JSON(),
		GCPAnswerFor([]byte(guests), nil).JSON(),
	)
	for _, a := range doorAnswers(t) {
		out = append(out, a.JSON())
	}
	return out
}

// The pool's name is the providers' bytes, a control character included,
// as a provider's name is in its statement's sid: a value shortened is a
// wrong value. The sentence that names it, like every sentence, holds no
// control character, and neither does the text.
func TestThePoolIsNamedAsWritten(t *testing.T) {
	raw := []byte(`{"name": "projects/1/locations/global/workloadIdentityPools/p\u009b31m/providers/a", "attributeCondition": "assertion.sub == 'x'", "oidc": {"issuerUri": "https://token.actions.githubusercontent.com", "allowedAudiences": ["a"]}}`)
	a := GCPAnswerFor(raw, nil)
	if a.Error != "" || a.Pool == nil {
		t.Fatalf("%+v", a)
	}
	const want = "projects/1/locations/global/workloadIdentityPools/p\u009b31m"
	if a.Pool.Name != want || a.Grants[0].Sid != want+"/providers/a" {
		t.Errorf("the pool is named %q, the provider %q", a.Pool.Name, a.Grants[0].Sid)
	}
	for _, said := range []string{a.Pool.Sentence, a.Text(Options{})} {
		if strings.ContainsRune(said, 0x9b) {
			t.Errorf("a control character is said in %q", said)
		}
	}
}

// An audience a provider allows with a zero-width space at its end prints
// as the audience without it would: the sentence names it where it stands,
// the quoted value keeps its escape so that a copy of it is the value, and
// the JSON value is the audience the provider wrote.
func TestAGoogleAudienceNamesTheCharacterItHides(t *testing.T) {
	const audience = "https://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/github/providers/github"
	doc := hiddenIn(t, "gcp.json", `"`+audience+`"`, `"`+audience+`\u200b"`)
	a := GCPAnswerFor(doc, nil)
	namesWhereItStands(t, a.Text(Options{}), string(a.JSON()), []string{
		"whose aud is " + audience + "<U+200B> and whose sub",
		`"` + audience + `\u200b"  exactly this audience`,
	}, `"constraint":{"kind":"exact","value":"`+audience+"\u200b"+`"}`)
}

// A name pinned beside a subject's id part that cannot be the id declared
// with that name is not the user's, through Google Cloud's CEL and AWS's
// conditions alike. A sub that goes on into the owner's id after the name,
// as startsWith('repo:beta@654') and StringLike repo:beta@654* do, admits
// only tokens whose owner's id begins as it is written; with beta declared
// by id 123456, no token of that owner meets it, and only a later holder of
// the name could, which the engine does not read: a named outsider,
// unknown, beside GCP's repository_owner == 'beta' as without it. A
// literal * that == reads as itself, repo:beta@654*, admits no token and
// carries no owner's id: it says nothing of the id, and the name pin keeps
// its place, yours, unknown, the literal making the value a bound. A
// literal that closes another id, and a repository_owner_id of another id,
// leave the outsider exact, as they did; an id part the declared id may
// fill leaves the name pin's own place, yours, exact; a name declared
// alone keeps that place too, and an id declared alone stays in doubt. AWS
// documents no repository_owner key, so a condition on it is unread there
// and pins nothing.
func TestANamePinBesideAnIDPartThatCannotBeTheDeclaredIDIsNotYours(t *testing.T) {
	provider := func(condition string) []byte {
		return []byte(`{"name": "projects/123456789012/locations/global/workloadIdentityPools/github/providers/github", "attributeMapping": {"google.subject": "assertion.sub", "attribute.repository_owner": "assertion.repository_owner"}, "attributeCondition": ` + strconv.Quote(condition) + `, "oidc": {"issuerUri": "https://token.actions.githubusercontent.com", "allowedAudiences": ["https://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/github/providers/github"]}}`)
	}
	policy := func(conditions string) []byte {
		return []byte(`{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": ` + conditions + `}]}`)
	}
	gcpGrants := func(doc, owners []byte) []Grant { return GCPAnswerFor(doc, owners).Grants }
	awsGrants := func(doc, owners []byte) []Grant { return AnswerFor(doc, owners).Grants }
	for _, c := range []struct {
		name   string
		answer func(doc, owners []byte) []Grant
		doc    []byte
		owners string
		place  string
		state  string
	}{
		{"startsWith beside repository_owner", gcpGrants, provider("assertion.repository_owner=='beta' && assertion.sub.startsWith('repo:beta@654')"), "github:beta@123456", "outsider", "unknown"},
		{"startsWith alone", gcpGrants, provider("assertion.sub.startsWith('repo:beta@654')"), "github:beta@123456", "outsider", "unknown"},
		{"== of a literal * in the id beside repository_owner", gcpGrants, provider("assertion.repository_owner=='beta' && assertion.sub == 'repo:beta@654*'"), "github:beta@123456", "yours", "unknown"},
		{"== of another id closed beside repository_owner", gcpGrants, provider("assertion.repository_owner=='beta' && assertion.sub == 'repo:beta@654321/infra:ref:refs/heads/main'"), "github:beta@123456", "outsider", "exact"},
		{"repository_owner_id of another id beside repository_owner", gcpGrants, provider("assertion.repository_owner=='beta' && assertion.repository_owner_id == '654321'"), "github:beta@123456", "outsider", "exact"},
		{"startsWith an id part the declared id begins with", gcpGrants, provider("assertion.repository_owner=='beta' && assertion.sub.startsWith('repo:beta@12')"), "github:beta@123456", "yours", "exact"},
		{"startsWith beside repository_owner, the name declared alone", gcpGrants, provider("assertion.repository_owner=='beta' && assertion.sub.startsWith('repo:beta@654')"), "github:beta", "yours", "exact"},
		{"startsWith beside repository_owner, the id declared alone", gcpGrants, provider("assertion.repository_owner=='beta' && assertion.sub.startsWith('repo:beta@654')"), "github:@123456", "outsider", "unknown"},
		{"StringLike", awsGrants, policy(`{"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}, "StringLike": {"token.actions.githubusercontent.com:sub": "repo:beta@654*"}}`), "github:beta@123456", "outsider", "unknown"},
		{"StringLike beside an unread repository_owner", awsGrants, policy(`{"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com", "token.actions.githubusercontent.com:repository_owner": "beta"}, "StringLike": {"token.actions.githubusercontent.com:sub": "repo:beta@654*"}}`), "github:beta@123456", "outsider", "unknown"},
		{"StringLike of an id part the declared id begins with", awsGrants, policy(`{"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}, "StringLike": {"token.actions.githubusercontent.com:sub": "repo:beta@12*"}}`), "github:beta@123456", "yours", "exact"},
		{"StringLike, the name declared alone", awsGrants, policy(`{"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}, "StringLike": {"token.actions.githubusercontent.com:sub": "repo:beta@654*"}}`), "github:beta", "yours", "exact"},
	} {
		grants := c.answer(c.doc, []byte(c.owners))
		if len(grants) != 1 {
			t.Errorf("%s, %s declared: %d grants, want one", c.name, c.owners, len(grants))
		} else if !slices.Equal(grants[0].Placement, []string{c.place}) || grants[0].PlacementState != c.state {
			t.Errorf("%s, %s declared: placed %v, %s, want %s, %s", c.name, c.owners, grants[0].Placement, grants[0].PlacementState, c.place, c.state)
		}
	}
}

// An owner's id a subject writes holds a name pin beside it to the
// declared id wherever the subject writes it, through Google Cloud's CEL,
// AWS's conditions and an Azure credential's subject alike. A subject led
// by repository_owner_id: and going on into an id that cannot be the
// declared one, as startsWith('repository_owner_id:654') is with beta
// declared by id 123456, admits no token of that owner, whatever pins the
// name beside it; nor does one that writes the key after the first, as
// GitHub's custom templates may, repo:beta/infra:repository_owner_id:654321
// or repository_owner:beta:repository_owner_id:654321. That the later key
// is the owner's id is not shown, text within a value before it may spell
// it, so the place is a named outsider, unknown, never yours. An id the
// declared id may fill keeps the name pin's place, yours, exact.
func TestAnOwnerIDWrittenAnywhereInTheSubjectIsNotYoursWhereItCannotBeTheDeclaredID(t *testing.T) {
	provider := func(condition string) []byte {
		return []byte(`{"name": "projects/123456789012/locations/global/workloadIdentityPools/github/providers/github", "attributeMapping": {"google.subject": "assertion.sub", "attribute.repository_owner": "assertion.repository_owner"}, "attributeCondition": ` + strconv.Quote(condition) + `, "oidc": {"issuerUri": "https://token.actions.githubusercontent.com", "allowedAudiences": ["https://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/github/providers/github"]}}`)
	}
	policy := func(conditions string) []byte {
		return []byte(`{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": ` + conditions + `}]}`)
	}
	credential := func(subject string) []byte {
		return []byte(`{"name": "n", "issuer": "https://token.actions.githubusercontent.com", "subject": ` + strconv.Quote(subject) + `, "audiences": ["api://AzureADTokenExchange"]}`)
	}
	gcpGrants := func(doc, owners []byte) []Grant { return GCPAnswerFor(doc, owners).Grants }
	awsGrants := func(doc, owners []byte) []Grant { return AnswerFor(doc, owners).Grants }
	azureGrants := func(doc, owners []byte) []Grant { return AzureAnswerFor(doc, owners).Grants }
	for _, c := range []struct {
		name   string
		answer func(doc, owners []byte) []Grant
		doc    []byte
		owners string
		place  string
		state  string
	}{
		{"startsWith repository_owner_id: beside repository_owner", gcpGrants, provider("assertion.repository_owner=='beta' && assertion.sub.startsWith('repository_owner_id:654')"), "github:beta@123456", "outsider", "unknown"},
		{"and a repository beside it", gcpGrants, provider("assertion.repository_owner=='beta' && assertion.repository=='beta/infra' && assertion.sub.startsWith('repository_owner_id:654')"), "github:beta@123456", "outsider", "unknown"},
		{"startsWith repository_owner_id: of another declared id", gcpGrants, provider("assertion.repository_owner=='beta' && assertion.sub.startsWith('repository_owner_id:12')"), "github:beta@654321", "outsider", "unknown"},
		{"startsWith repository_owner_id: as the declared id begins", gcpGrants, provider("assertion.repository_owner=='beta' && assertion.sub.startsWith('repository_owner_id:123')"), "github:beta@123456", "yours", "exact"},
		{"repository_owner_id.startsWith beside repository_owner", gcpGrants, provider("assertion.repository_owner=='beta' && assertion.repository_owner_id.startsWith('654')"), "github:beta@123456", "outsider", "exact"},
		{"== an owner id after a repository", gcpGrants, provider("assertion.sub == 'repo:beta/infra:repository_owner_id:654321'"), "github:beta@123456", "outsider", "unknown"},
		{"== an owner id after an owner's name", gcpGrants, provider("assertion.sub == 'repository_owner:beta:repository_owner_id:654321'"), "github:beta@123456", "outsider", "unknown"},
		{"startsWith an owner id after a repository", gcpGrants, provider("assertion.sub.startsWith('repo:beta/infra:repository_owner_id:654')"), "github:beta@123456", "outsider", "unknown"},
		{"== the declared id after a repository", gcpGrants, provider("assertion.sub == 'repo:beta/infra:repository_owner_id:123456'"), "github:beta@123456", "yours", "exact"},
		{"StringLike repository_owner_id: beside a repository", awsGrants, policy(`{"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com", "token.actions.githubusercontent.com:repository": "beta/infra"}, "StringLike": {"token.actions.githubusercontent.com:sub": "repository_owner_id:654*"}}`), "github:beta@123456", "outsider", "unknown"},
		{"StringEquals an owner id after a repository", awsGrants, policy(`{"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com", "token.actions.githubusercontent.com:sub": "repo:beta/infra:repository_owner_id:654321"}}`), "github:beta@123456", "outsider", "unknown"},
		{"StringLike an owner id after a repository", awsGrants, policy(`{"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}, "StringLike": {"token.actions.githubusercontent.com:sub": "repo:beta/infra:repository_owner_id:654*"}}`), "github:beta@123456", "outsider", "unknown"},
		{"StringLike an owner id after an owner's name", awsGrants, policy(`{"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}, "StringLike": {"token.actions.githubusercontent.com:sub": "repository_owner:beta:repository_owner_id:654*"}}`), "github:beta@123456", "outsider", "unknown"},
		{"StringLike the declared id after a repository", awsGrants, policy(`{"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}, "StringLike": {"token.actions.githubusercontent.com:sub": "repo:beta/infra:repository_owner_id:123*"}}`), "github:beta@123456", "yours", "exact"},
		{"an Azure subject with an owner id after a repository", azureGrants, credential("repo:beta/infra:repository_owner_id:654321"), "github:beta@123456", "outsider", "unknown"},
		{"an Azure subject with an owner id after an owner's name", azureGrants, credential("repository_owner:beta:repository_owner_id:654321"), "github:beta@123456", "outsider", "unknown"},
		{"an Azure subject with the declared id after a repository", azureGrants, credential("repo:beta/infra:repository_owner_id:123456"), "github:beta@123456", "yours", "exact"},
	} {
		grants := c.answer(c.doc, []byte(c.owners))
		if len(grants) != 1 {
			t.Errorf("%s, %s declared: %d grants, want one", c.name, c.owners, len(grants))
		} else if !slices.Equal(grants[0].Placement, []string{c.place}) || grants[0].PlacementState != c.state {
			t.Errorf("%s, %s declared: placed %v, %s, want %s, %s", c.name, c.owners, grants[0].Placement, grants[0].PlacementState, c.place, c.state)
		}
	}
}

// A name declared alone beside a declaration of the same name with an id
// does not make a name pin yours where the grant reads an owner's id: the
// other declaration says what that owner's id is, so the name alone is
// held to it, as an owner's id pinned beside the name is. With beta
// declared both as github:beta@123456 and as github:beta, a subject that
// goes on into an id the declared one cannot be, repo:beta@654* or
// repo:beta/infra:repository_owner_id:654321, is a named outsider,
// unknown, as with github:beta@123456 alone; repository_owner_id of
// another id beside repository_owner is an outsider, exact; and a
// repository pinned beside a subject that closes another id stays the
// outsider, exact, that the subject alone is: adding a condition moves no
// grant inward. Where nothing is read of the owner's id, or what is read
// may be the declared id, the name pin stays yours, exact.
func TestANameDeclaredAloneIsHeldToTheIDDeclaredBesideTheSameName(t *testing.T) {
	provider := func(condition string) []byte {
		return []byte(`{"name": "projects/123456789012/locations/global/workloadIdentityPools/github/providers/github", "attributeMapping": {"google.subject": "assertion.sub", "attribute.repository_owner": "assertion.repository_owner"}, "attributeCondition": ` + strconv.Quote(condition) + `, "oidc": {"issuerUri": "https://token.actions.githubusercontent.com", "allowedAudiences": ["https://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/github/providers/github"]}}`)
	}
	policy := func(sub string) []byte {
		return []byte(`{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}, "StringLike": {"token.actions.githubusercontent.com:sub": ` + strconv.Quote(sub) + `}}}]}`)
	}
	gcpGrants := func(doc, owners []byte) []Grant { return GCPAnswerFor(doc, owners).Grants }
	awsGrants := func(doc, owners []byte) []Grant { return AnswerFor(doc, owners).Grants }
	const beta, acme = "github:beta@123456\ngithub:beta", "github:acme@123456\ngithub:acme"
	for _, c := range []struct {
		name   string
		answer func(doc, owners []byte) []Grant
		doc    []byte
		owners string
		place  string
		state  string
	}{
		{"StringLike an id part after the name", awsGrants, policy("repo:beta@654*"), beta, "outsider", "unknown"},
		{"StringLike an owner id after a repository", awsGrants, policy("repo:beta/infra:repository_owner_id:654321"), beta, "outsider", "unknown"},
		{"repository_owner_id of another id beside repository_owner", gcpGrants, provider("assertion.repository_owner == 'beta' && assertion.repository_owner_id == '654321'"), beta, "outsider", "exact"},
		{"startsWith repository_owner_id: beside repository_owner", gcpGrants, provider("assertion.repository_owner == 'beta' && assertion.sub.startsWith('repository_owner_id:654')"), beta, "outsider", "unknown"},
		{"endsWith an owner id beside repository_owner", gcpGrants, provider("assertion.repository_owner == 'beta' && assertion.sub.endsWith(':repository_owner_id:654321')"), beta, "outsider", "unknown"},
		{"a repository beside a subject closing another id", gcpGrants, provider("assertion.repository == 'acme/infra' && assertion.sub.startsWith('repo:acme@1/')"), acme, "outsider", "exact"},
		{"a subject closing another id alone", gcpGrants, provider("assertion.sub.startsWith('repo:acme@1/')"), acme, "outsider", "exact"},
		{"repository_owner alone", gcpGrants, provider("assertion.repository_owner == 'beta'"), beta, "yours", "exact"},
		{"StringLike an id part the declared id begins with", awsGrants, policy("repo:beta@123*"), beta, "yours", "exact"},
		{"repository_owner_id of the declared id beside repository_owner", gcpGrants, provider("assertion.repository_owner == 'beta' && assertion.repository_owner_id == '123456'"), beta, "yours", "exact"},
	} {
		grants := c.answer(c.doc, []byte(c.owners))
		if len(grants) != 1 {
			t.Errorf("%s, %q declared: %d grants, want one", c.name, c.owners, len(grants))
		} else if !slices.Equal(grants[0].Placement, []string{c.place}) || grants[0].PlacementState != c.state {
			t.Errorf("%s, %q declared: placed %v, %s, want %s, %s", c.name, c.owners, grants[0].Placement, grants[0].PlacementState, c.place, c.state)
		}
	}
}

// An owner's id a subject writes after a key is read where a ? of a
// pattern may stand for a character of the key or the : that closes it:
// StringLike repo:beta/infra:repository_owner_id?654321 admits the
// subject that writes repository_owner_id:654321, which no token of beta
// declared by id 123456 carries, so it is never yours, exact, and is a
// named outsider, unknown, as the key written out is. One the declared id
// may fill keeps yours, exact.
func TestAnOwnerIDAfterAKeyAQuestionMarkMayWriteIsRead(t *testing.T) {
	policy := func(sub string) []byte {
		return []byte(`{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}, "StringLike": {"token.actions.githubusercontent.com:sub": ` + strconv.Quote(sub) + `}}}]}`)
	}
	for _, c := range []struct {
		sub, place, state string
	}{
		{"repo:beta/infra:repository_owner_id?654321", "outsider", "unknown"},
		{"repo:beta/infra:repository_owner_i?:654321", "outsider", "unknown"},
		{"repo:beta/infra:repository?owner_id:654321", "outsider", "unknown"},
		{"repo:beta/infra:repository_owner_id?654*", "outsider", "unknown"},
		{"repo:beta/infra:repository_owner_id?123456", "yours", "exact"},
		{"repo:beta/infra:repository?owner_id:123*", "yours", "exact"},
	} {
		grants := AnswerFor(policy(c.sub), []byte("github:beta@123456")).Grants
		if len(grants) != 1 {
			t.Errorf("StringLike sub %s: %d grants, want one", c.sub, len(grants))
		} else if !slices.Equal(grants[0].Placement, []string{c.place}) || grants[0].PlacementState != c.state {
			t.Errorf("StringLike sub %s: placed %v, %s, want %s, %s", c.sub, grants[0].Placement, grants[0].PlacementState, c.place, c.state)
		}
	}
}

// A subject that writes the declared id after a later lead and closes it
// with a character the form does not close it with is not that form:
// repo:beta@123456: closes the id with a : where repo:<owner>@<id>/
// closes it with a /, so what follows the name there is not the owner's
// id, and says nothing of it. Beside a repository of beta's, or
// repository_owner == 'beta', with github:beta@123456 declared, the name
// pin keeps its place, yours, exact. So it does where a subject ends with
// repo:beta@654321/, which no subject of the form goes on from with a
// repository's name, and carries no owner's id; one the form closes with
// another id, and goes on from, is still a named outsider, unknown.
func TestAnIDAfterALaterLeadIsReadOnlyWhereTheFormClosesIt(t *testing.T) {
	provider := func(condition string) []byte {
		return []byte(`{"name": "projects/123456789012/locations/global/workloadIdentityPools/github/providers/github", "attributeMapping": {"google.subject": "assertion.sub", "attribute.repository_owner": "assertion.repository_owner"}, "attributeCondition": ` + strconv.Quote(condition) + `, "oidc": {"issuerUri": "https://token.actions.githubusercontent.com", "allowedAudiences": ["https://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/github/providers/github"]}}`)
	}
	for _, c := range []struct {
		condition, place, state string
	}{
		{"assertion.repository == 'beta/infra' && assertion.sub.endsWith('repo:beta@123456:')", "yours", "exact"},
		{"assertion.repository_owner == 'beta' && assertion.sub.startsWith('x:repo:beta@123456:')", "yours", "exact"},
		{"assertion.repository_owner == 'beta' && assertion.sub.endsWith(':repository_owner_id:123456/')", "yours", "exact"},
		{"assertion.repository == 'beta/infra' && assertion.sub.endsWith('repo:beta@654321/')", "yours", "exact"},
		{"assertion.repository_owner == 'beta' && assertion.sub.startsWith('x:repo:beta@654321/')", "outsider", "unknown"},
	} {
		grants := GCPAnswerFor(provider(c.condition), []byte("github:beta@123456")).Grants
		if len(grants) != 1 {
			t.Errorf("%s: %d grants, want one", c.condition, len(grants))
		} else if !slices.Equal(grants[0].Placement, []string{c.place}) || grants[0].PlacementState != c.state {
			t.Errorf("%s: placed %v, %s, want %s, %s", c.condition, grants[0].Placement, grants[0].PlacementState, c.place, c.state)
		}
	}
}

// A name pin is never yours, exact, beside an owner's id that cannot be,
// or is not shown to be, the id declared of the name, through AWS's
// conditions, Google Cloud's CEL, an Azure credential's expression, and
// the explanation of a token alike. A ? of a StringLike subject standing
// for a rune of the lead before an id it closes, repository_owner?id:,
// ?epo: or repo?, hides no id: beside a repository of acme's, with acme
// declared by id 123456, repository_owner?id:654321:* and
// ?epo:acme@654321/* are a named outsider, unknown, as
// repository_owner?id:654* is, and repository_owner_id:654321:* written
// out stays an outsider, exact. A subject listing repo:acme@123456/... and
// repo:acme@654321/... beside the repository admits a token of 654321,
// whom nobody declared: a named outsider, unknown, as the two ids listed
// under repository_owner_id are, and the subject alone the outsider, exact,
// it was; the token of 654321 it admits is explained as that grant's. With
// github:Acme declared alone beside github:acme@123456, and the census not
// saying whether the two are one owner, a pin of Acme beside
// repository_owner_id 999999, or a subject going on into that id, is the
// user's only if they are two: a named outsider, unknown.
func TestANamePinIsNotYoursWhereTheOwnerIDReadMayNotBeTheDeclaredOne(t *testing.T) {
	policy := func(conditions string) []byte {
		return []byte(`{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": ` + conditions + `}]}`)
	}
	beside := func(sub string) []byte {
		return policy(`{"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com", "token.actions.githubusercontent.com:repository": "acme/infra"}, "StringLike": {"token.actions.githubusercontent.com:sub": ` + strconv.Quote(sub) + `}}`)
	}
	const two = `["repo:acme@123456/infra:ref:refs/heads/main", "repo:acme@654321/infra:ref:refs/heads/main"]`
	listed := policy(`{"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com", "token.actions.githubusercontent.com:repository": "acme/infra", "token.actions.githubusercontent.com:sub": ` + two + `}}`)
	provider := func(condition string) []byte {
		return []byte(`{"name": "projects/123456789012/locations/global/workloadIdentityPools/github/providers/github", "attributeMapping": {"google.subject": "assertion.sub", "attribute.repository_owner": "assertion.repository_owner"}, "attributeCondition": ` + strconv.Quote(condition) + `, "oidc": {"issuerUri": "https://token.actions.githubusercontent.com", "allowedAudiences": ["https://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/github/providers/github"]}}`)
	}
	credential := func(expression string) []byte {
		return []byte(`{"name": "n", "issuer": "https://token.actions.githubusercontent.com", "audiences": ["api://AzureADTokenExchange"], "claimsMatchingExpression": {"value": ` + strconv.Quote(expression) + `, "languageVersion": 1}}`)
	}
	token := `{"iss": "https://token.actions.githubusercontent.com", "aud": "sts.amazonaws.com", "sub": "repo:acme@654321/infra:ref:refs/heads/main", "repository": "acme/infra", "repository_owner_id": "654321"}`
	awsGrants := func(doc, owners []byte) []Grant { return AnswerFor(doc, owners).Grants }
	gcpGrants := func(doc, owners []byte) []Grant { return GCPAnswerFor(doc, owners).Grants }
	azureGrants := func(doc, owners []byte) []Grant { return AzureAnswerFor(doc, owners).Grants }
	tokenGrants := func(doc, owners []byte) []Grant {
		var out []Grant
		for _, o := range ExplanationFor(doc, []byte(token), owners).Grants {
			out = append(out, Grant{Placement: o.Placement, PlacementState: o.PlacementState})
		}
		return out
	}
	const acme, both = "github:acme@123456", "github:Acme\ngithub:acme@123456"
	for _, c := range []struct {
		name   string
		answer func(doc, owners []byte) []Grant
		doc    []byte
		owners string
		place  string
		state  string
	}{
		{"StringLike repository_owner?id: closing another id", awsGrants, beside("repository_owner?id:654321:*"), acme, "outsider", "unknown"},
		{"and the name declared alone", awsGrants, beside("repository_owner?id:654321:*"), "github:acme\n" + acme, "outsider", "unknown"},
		{"StringLike ?epo: closing another id", awsGrants, beside("?epo:acme@654321/*"), acme, "outsider", "unknown"},
		{"StringLike repo? closing another id", awsGrants, beside("repo?acme@654321/*"), acme, "outsider", "unknown"},
		{"StringLike repository_owner?id: open in another id", awsGrants, beside("repository_owner?id:654*"), acme, "outsider", "unknown"},
		{"StringLike repository_owner_id: closing another id", awsGrants, beside("repository_owner_id:654321:*"), acme, "outsider", "exact"},
		{"StringLike repository_owner?id: closing the declared id", awsGrants, beside("repository_owner?id:123456:*"), acme, "yours", "exact"},
		{"StringEquals two ids beside a repository", awsGrants, listed, acme, "outsider", "unknown"},
		{"StringEquals two ids alone", awsGrants, policy(`{"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com", "token.actions.githubusercontent.com:sub": ` + two + `}}`), acme, "outsider", "exact"},
		{"StringEquals two owner ids beside a repository", awsGrants, policy(`{"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com", "token.actions.githubusercontent.com:repository": "acme/infra", "token.actions.githubusercontent.com:repository_owner_id": ["123456", "654321"]}}`), acme, "outsider", "unknown"},
		{"the token of the other id", tokenGrants, listed, acme, "outsider", "unknown"},
		{"sub in two ids beside a repository", gcpGrants, provider("assertion.repository == 'acme/infra' && assertion.sub in " + strings.ReplaceAll(two, `"`, "'")), acme, "outsider", "unknown"},
		{"sub of either id beside a repository", gcpGrants, provider("assertion.repository == 'acme/infra' && (assertion.sub == 'repo:acme@123456/infra:ref:refs/heads/main' || assertion.sub == 'repo:acme@654321/infra:ref:refs/heads/main')"), acme, "outsider", "exact"},
		{"StringLike a name in another case beside another owner id", awsGrants, policy(`{"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com", "token.actions.githubusercontent.com:repository_owner_id": "999999"}, "StringLike": {"token.actions.githubusercontent.com:sub": "repo:Acme/*"}}`), both, "outsider", "unknown"},
		{"StringLike a name in another case going on into another id", awsGrants, policy(`{"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}, "StringLike": {"token.actions.githubusercontent.com:sub": "repo:Acme@999*"}}`), both, "outsider", "unknown"},
		{"and with the id declared alone", awsGrants, policy(`{"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com", "token.actions.githubusercontent.com:repository_owner_id": "999999"}, "StringLike": {"token.actions.githubusercontent.com:sub": "repo:Acme/*"}}`), acme, "outsider", "unknown"},
		{"repository_owner in another case beside another owner id", gcpGrants, provider("assertion.repository_owner == 'Acme' && assertion.repository_owner_id == '999999'"), both, "outsider", "unknown"},
		{"a subject of a name in another case beside another owner id", azureGrants, credential("claims['sub'] matches 'repo:Acme/*' and claims['repository_owner_id'] eq '999999'"), both, "outsider", "unknown"},
		{"a subject of a name in another case beside the declared owner id", azureGrants, credential("claims['sub'] matches 'repo:Acme/*' and claims['repository_owner_id'] eq '123456'"), both, "yours", "exact"},
	} {
		grants := c.answer(c.doc, []byte(c.owners))
		if len(grants) != 1 {
			t.Errorf("%s, %q declared: %d grants, want one", c.name, c.owners, len(grants))
		} else if !slices.Equal(grants[0].Placement, []string{c.place}) || grants[0].PlacementState != c.state {
			t.Errorf("%s, %q declared: placed %v, %s, want %s, %s", c.name, c.owners, grants[0].Placement, grants[0].PlacementState, c.place, c.state)
		}
	}
}

// A subject that writes an owner's id where no pin reads it, as a ? in its
// name or delimiter leaves it, holds the name pinned beside it to that id,
// through AWS's conditions and the explanation of a token alike; where
// every id it may carry is declared, by an id declared alone or with
// another name, the grant is placed as the subject written out is: yours,
// exact. Beside a repository of acme's, with github:acme@123456 declared
// and github:@654321 or github:beta@654321 beside it, StringLike
// repo:ac?e@654321/* and repo:acme?654321/* are yours, exact, as
// repo:acme@654321/* is, and a token of 654321 is explained as admitted by
// a grant of yours. With 654321 left undeclared each stays a named
// outsider, unknown; and so do repo?acme@654321/*, ?epo:acme@654321/* and
// repository_owner?id:654321:*, whose ? may leave the subject led by no
// form the census records, which names no owner. Google Cloud's CEL writes no ?, and an Azure
// credential pins no name but by its one clause on the subject, beside
// repository_id or repository_owner_id: a subject that starts with the id
// written out, or the id pinned beside a ?, is yours, exact, as it was.
func TestAnOwnerIDReadThatOnlyDeclaredIDsMayBeHoldsNoNameAway(t *testing.T) {
	beside := func(sub string) []byte {
		return []byte(`{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com", "token.actions.githubusercontent.com:repository": "acme/infra"}, "StringLike": {"token.actions.githubusercontent.com:sub": ` + strconv.Quote(sub) + `}}}]}`)
	}
	provider := func(condition string) []byte {
		return []byte(`{"name": "projects/123456789012/locations/global/workloadIdentityPools/github/providers/github", "attributeMapping": {"google.subject": "assertion.sub", "attribute.repository": "assertion.repository"}, "attributeCondition": ` + strconv.Quote(condition) + `, "oidc": {"issuerUri": "https://token.actions.githubusercontent.com", "allowedAudiences": ["https://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/github/providers/github"]}}`)
	}
	credential := func(expression string) []byte {
		return []byte(`{"name": "n", "issuer": "https://token.actions.githubusercontent.com", "audiences": ["api://AzureADTokenExchange"], "claimsMatchingExpression": {"value": ` + strconv.Quote(expression) + `, "languageVersion": 1}}`)
	}
	token := []byte(`{"iss": "https://token.actions.githubusercontent.com", "aud": "sts.amazonaws.com", "sub": "repo:acme@654321/infra:ref:refs/heads/main", "repository": "acme/infra", "repository_owner_id": "654321"}`)
	awsGrants := func(doc, owners []byte) []Grant { return AnswerFor(doc, owners).Grants }
	gcpGrants := func(doc, owners []byte) []Grant { return GCPAnswerFor(doc, owners).Grants }
	azureGrants := func(doc, owners []byte) []Grant { return AzureAnswerFor(doc, owners).Grants }
	tokenGrants := func(doc, owners []byte) []Grant {
		var out []Grant
		for _, o := range ExplanationFor(doc, token, owners).Grants {
			out = append(out, Grant{Placement: o.Placement, PlacementState: o.PlacementState})
		}
		return out
	}
	const alone, named, undeclared = "github:acme@123456\ngithub:@654321", "github:acme@123456\ngithub:beta@654321", "github:acme@123456"
	for _, c := range []struct {
		name   string
		answer func(doc, owners []byte) []Grant
		doc    []byte
		owners string
		place  string
		state  string
	}{
		{"StringLike written out", awsGrants, beside("repo:acme@654321/*"), alone, "yours", "exact"},
		{"StringLike a ? in the name", awsGrants, beside("repo:ac?e@654321/*"), alone, "yours", "exact"},
		{"StringLike a ? for the lead's :", awsGrants, beside("repo?acme@654321/*"), alone, "outsider", "unknown"},
		{"StringLike a ? for the name's @", awsGrants, beside("repo:acme?654321/*"), alone, "yours", "exact"},
		{"StringLike a ? leading", awsGrants, beside("?epo:acme@654321/*"), alone, "outsider", "unknown"},
		{"StringLike a ? in the key", awsGrants, beside("repository_owner?id:654321:*"), alone, "outsider", "unknown"},
		{"StringLike a ? in the name, the id with another name", awsGrants, beside("repo:ac?e@654321/*"), named, "yours", "exact"},
		{"StringLike a ? in the key, the id with another name", awsGrants, beside("repository_owner?id:654321:*"), named, "outsider", "unknown"},
		{"StringLike a ? in the name, the id undeclared", awsGrants, beside("repo:ac?e@654321/*"), undeclared, "outsider", "unknown"},
		{"the token of the id", tokenGrants, beside("repo:ac?e@654321/*"), alone, "yours", "exact"},
		{"the token of the id, with another name", tokenGrants, beside("repo:ac?e@654321/*"), named, "yours", "exact"},
		{"a ? in the name beside the id pinned", azureGrants, credential("claims['sub'] matches 'repo:ac?e@654321/*' and claims['repository_owner_id'] eq '654321'"), alone, "yours", "exact"},
		{"a subject starting with the id written out", gcpGrants, provider("assertion.repository == 'acme/infra' && assertion.sub.startsWith('repository_owner_id:654321:')"), alone, "yours", "exact"},
	} {
		grants := c.answer(c.doc, []byte(c.owners))
		if len(grants) != 1 {
			t.Errorf("%s, %q declared: %d grants, want one", c.name, c.owners, len(grants))
		} else if !slices.Equal(grants[0].Placement, []string{c.place}) || grants[0].PlacementState != c.state {
			t.Errorf("%s, %q declared: placed %v, %s, want %s, %s", c.name, c.owners, grants[0].Placement, grants[0].PlacementState, c.place, c.state)
		}
	}
}

// A run of ? that stands where two forms' leads part leads both: through
// AWS's conditions, StringLike repository_owner????654321:* beside a
// repository of abc654321's leads repository_owner_id:654321: and
// repository_owner:<three runes>654321:, which admits a token of
// abc654321 whatever its id, and its lead may lead a subject no form the
// census records. With github:@654321 declared, beside github:acme@123456,
// or with github:abc654321@123456 and github:beta@654321, the grant is a
// named outsider, unknown, and a token of abc654321 carrying 999999, whose
// subject is repository_owner:abc654321:repository_id:42, is explained as
// admitted by an outsider's grant, unknown: no declaration holds 999999.
func TestALeadTwoFormsShareHoldsNoNameToTheIDOfOne(t *testing.T) {
	doc := []byte(`{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com", "token.actions.githubusercontent.com:repository": "abc654321/infra"}, "StringLike": {"token.actions.githubusercontent.com:sub": "repository_owner????654321:*"}}}]}`)
	token := []byte(`{"iss": "https://token.actions.githubusercontent.com", "aud": "sts.amazonaws.com", "sub": "repository_owner:abc654321:repository_id:42", "repository": "abc654321/infra", "repository_owner": "abc654321", "repository_owner_id": "999999", "repository_id": "42"}`)
	for _, owners := range []string{"github:@654321", "github:acme@123456\ngithub:@654321", "github:abc654321@123456\ngithub:beta@654321"} {
		grants := AnswerFor(doc, []byte(owners)).Grants
		if len(grants) != 1 {
			t.Fatalf("%q declared: %d grants, want one", owners, len(grants))
		}
		if !slices.Equal(grants[0].Placement, []string{"outsider"}) || grants[0].PlacementState != "unknown" {
			t.Errorf("%q declared: placed %v, %s, want outsider, unknown", owners, grants[0].Placement, grants[0].PlacementState)
		}
		e := ExplanationFor(doc, token, []byte(owners))
		if len(e.Grants) != 1 {
			t.Fatalf("%q declared: the token is explained by %d grants, want one", owners, len(e.Grants))
		}
		if e.Result != "admitted" || !slices.Equal(e.Grants[0].Placement, []string{"outsider"}) || e.Grants[0].PlacementState != "unknown" {
			t.Errorf("%q declared: the token of 999999 is %s by a grant placed %v, %s, want admitted by a named outsider, unknown", owners, e.Result, e.Grants[0].Placement, e.Grants[0].PlacementState)
		}
	}
}

// A ? may stand for the declared id's last digit and the / after it, but a
// subject of repo:<name>@<id>/ goes on after the / with a repository's
// name: through AWS's conditions, StringLike repo:acme@12345??/* and
// repo:acme@1??????/* beside a repository of acme's, infra, with
// github:acme@123456 declared, admit no token of 123456, nor does
// repo:acme@12??????infra:*, whose subjects of 123456 are of a
// repository whose name is a rune and then infra, nor
// repo:acme@123456??????a:ref:refs/heads/main, whose are of infra and
// then a; and each admits a token of acme carrying 1234567, which only a
// later holder of the name could carry. Each is a named outsider,
// unknown, and that token is explained as admitted by an outsider's
// grant, unknown. repo:acme@12????, which ends before a repository's
// name, admits no token and carries no owner's id, and the name pin keeps
// its place, yours, exact; a run of ? as long as the id,
// repo:acme@??????/*, is yours, exact, and admits no token of 1234567.
func TestAnIDNoSubjectOfItsFormGoesOnFromHoldsNoName(t *testing.T) {
	policy := func(sub string) []byte {
		return []byte(`{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com", "token.actions.githubusercontent.com:repository": "acme/infra"}, "StringLike": {"token.actions.githubusercontent.com:sub": "` + sub + `"}}}]}`)
	}
	token := []byte(`{"iss": "https://token.actions.githubusercontent.com", "aud": "sts.amazonaws.com", "sub": "repo:acme@1234567/infra:ref:refs/heads/main", "repository": "acme/infra", "repository_owner": "acme", "repository_owner_id": "1234567"}`)
	owners := []byte("github:acme@123456")
	for _, c := range []struct {
		sub, place, state, result string
	}{
		{"repo:acme@12345??/*", "outsider", "unknown", "admitted"},
		{"repo:acme@1??????/*", "outsider", "unknown", "admitted"},
		{"repo:acme@12????", "yours", "exact", "not admitted"},
		{"repo:acme@12??????infra:*", "outsider", "unknown", "admitted"},
		{"repo:acme@123456??????a:ref:refs/heads/main", "outsider", "unknown", "admitted"},
		{"repo:acme@??????/*", "yours", "exact", "not admitted"},
	} {
		grants := AnswerFor(policy(c.sub), owners).Grants
		if len(grants) != 1 {
			t.Fatalf("%s: %d grants, want one", c.sub, len(grants))
		}
		if !slices.Equal(grants[0].Placement, []string{c.place}) || grants[0].PlacementState != c.state {
			t.Errorf("%s: placed %v, %s, want %s, %s", c.sub, grants[0].Placement, grants[0].PlacementState, c.place, c.state)
		}
		e := ExplanationFor(policy(c.sub), token, owners)
		if e.Result != c.result {
			t.Errorf("%s: the token of 1234567 is %s, want %s", c.sub, e.Result, c.result)
			continue
		}
		if c.result != "admitted" {
			continue
		}
		if len(e.Grants) != 1 {
			t.Fatalf("%s: the token is explained by %d grants, want one", c.sub, len(e.Grants))
		}
		if !slices.Equal(e.Grants[0].Placement, []string{c.place}) || e.Grants[0].PlacementState != c.state {
			t.Errorf("%s: the token of 1234567 is admitted by a grant placed %v, %s, want %s, %s", c.sub, e.Grants[0].Placement, e.Grants[0].PlacementState, c.place, c.state)
		}
	}
}

// Every token an alternative admits is of a repository the pins allow:
// through AWS's conditions, beside the repository acme/infra, and
// repository_owner acme or not, with github:acme@123456 declared, a
// subject of repo:acme@123456/infra:* and repo:acme@??????/app:*, whose
// second value no token of infra carries, or of repo:acme@12345?, which
// ends at the id and admits no token, is yours, exact, and a token of
// 123456 is explained as admitted by a grant of yours, or, where
// repository_owner, which AWS documents no key for, stands beside it, as
// not proven admitted by it. Beside a list,
// acme/infra and acme/app, or a pattern on the repository, acme/infr? or
// acme/infr*, repo:acme@12??????infra:* carries 1234567 of infra and
// never 123456: a named outsider, unknown, and a token of acme carrying
// 1234567, which only a later holder of the name could carry, is explained
// as admitted by an outsider's grant, unknown; so is
// repo:acme@123456??????a:ref:refs/heads/main beside the list.
func TestARepositoryNoSubjectCarriesHoldsNoNameAway(t *testing.T) {
	policy := func(equals, like string) []byte {
		return []byte(`{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"` + equals + `}, "StringLike": {` + like + `}}}]}`)
	}
	const repository, sub = `, "token.actions.githubusercontent.com:repository": `, `"token.actions.githubusercontent.com:sub": `
	token := func(id string) []byte {
		return []byte(`{"iss": "https://token.actions.githubusercontent.com", "aud": "sts.amazonaws.com", "sub": "repo:acme@` + id + `/infra:ref:refs/heads/main", "repository": "acme/infra", "repository_owner": "acme", "repository_owner_id": "` + id + `"}`)
	}
	owners := []byte("github:acme@123456")
	for _, c := range []struct {
		name, equals, like, id, place, state, result string
	}{
		{"another repository after an id of ?", repository + `"acme/infra"`, sub + `["repo:acme@123456/infra:*", "repo:acme@??????/app:*"]`, "123456", "yours", "exact", "admitted"},
		{"another repository, beside repository_owner", repository + `"acme/infra", "token.actions.githubusercontent.com:repository_owner": "acme"`, sub + `["repo:acme@123456/infra:*", "repo:acme@??????/app:*"]`, "123456", "yours", "exact", "not proven"},
		{"a value ending at the id", repository + `"acme/infra"`, sub + `["repo:acme@123456/infra:*", "repo:acme@12345?"]`, "123456", "yours", "exact", "admitted"},
		{"a list", repository + `["acme/infra", "acme/app"]`, sub + `"repo:acme@12??????infra:*"`, "1234567", "outsider", "unknown", "admitted"},
		{"a list, a run for the repository's name", repository + `["acme/infra", "acme/app"]`, sub + `"repo:acme@123456??????a:ref:refs/heads/main"`, "1234567", "outsider", "unknown", "admitted"},
		{"a pattern on the repository", "", `"token.actions.githubusercontent.com:repository": "acme/infr?", ` + sub + `"repo:acme@12??????infra:*"`, "1234567", "outsider", "unknown", "admitted"},
		{"a pattern on the repository open at the end", "", `"token.actions.githubusercontent.com:repository": "acme/infr*", ` + sub + `"repo:acme@12??????infra:*"`, "1234567", "outsider", "unknown", "admitted"},
	} {
		doc := policy(c.equals, c.like)
		grants := AnswerFor(doc, owners).Grants
		if len(grants) != 1 {
			t.Fatalf("%s: %d grants, want one", c.name, len(grants))
		}
		if !slices.Equal(grants[0].Placement, []string{c.place}) || grants[0].PlacementState != c.state {
			t.Errorf("%s: placed %v, %s, want %s, %s", c.name, grants[0].Placement, grants[0].PlacementState, c.place, c.state)
		}
		e := ExplanationFor(doc, token(c.id), owners)
		if e.Result != c.result || len(e.Grants) != 1 {
			t.Fatalf("%s: the token of %s is %s by %d grants, want %s by one", c.name, c.id, e.Result, len(e.Grants), c.result)
		}
		if !slices.Equal(e.Grants[0].Placement, []string{c.place}) || e.Grants[0].PlacementState != c.state {
			t.Errorf("%s: the token of %s is admitted by a grant placed %v, %s, want %s, %s", c.name, c.id, e.Grants[0].Placement, e.Grants[0].PlacementState, c.place, c.state)
		}
	}
}

// Removing a condition on the repository asks a subject of more
// repositories, never fewer, and moves no grant inward: through AWS's
// conditions, with github:acme@123456 declared,
// repo:acme@12??????infra:* beside acme/infra and acme/app, beside
// acme/infra, and beside neither, carries 1234567 of infra and 123456
// only of a rune and infra, a named outsider, unknown, and a token of
// acme/infra carrying 1234567 is explained as admitted by an outsider's
// grant, unknown. repo:acme@12345?/* beside a pattern on the repository,
// acme/*, and repo:acme@12345?/infra:* beside acme/infr?, carry 123450 to
// 123459 of whatever repository they carry any id of: with each declared,
// they are yours, exact, with the pattern and without it, and a token of
// 123456 is explained as admitted by a grant of yours. A list beside
// acme/infra holding an entry no form reads, be.ta/app, leaves every
// repository: repo:acme@1234??????:* carries 1234 of infra, a named
// outsider, unknown, with the list and without it, and a token of
// acme/infra carrying 1234 is explained as admitted by an outsider's
// grant, unknown.
func TestRemovingTheRepositoryMovesNoNameInward(t *testing.T) {
	policy := func(conditions string) []byte {
		return []byte(`{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {` + conditions + `}}]}`)
	}
	const key = `"token.actions.githubusercontent.com:`
	token := func(id string) []byte {
		return []byte(`{"iss": "https://token.actions.githubusercontent.com", "aud": "sts.amazonaws.com", "sub": "repo:acme@` + id + `/infra:ref:refs/heads/main", "repository": "acme/infra", "repository_owner": "acme", "repository_owner_id": "` + id + `"}`)
	}
	ten := "github:acme@123456"
	for d := '0'; d <= '9'; d++ {
		ten += "\ngithub:acme@12345" + string(d)
	}
	for _, c := range []struct {
		name, equals, like, owners, id, place, state string
	}{
		{"a list", key + `repository": ["acme/infra", "acme/app"]`, key + `sub": "repo:acme@12??????infra:*"`, "github:acme@123456", "1234567", "outsider", "unknown"},
		{"one repository", key + `repository": "acme/infra"`, key + `sub": "repo:acme@12??????infra:*"`, "github:acme@123456", "1234567", "outsider", "unknown"},
		{"a pattern open after the owner", "", key + `repository": "acme/*", ` + key + `sub": "repo:acme@12345?/*"`, ten, "123456", "yours", "exact"},
		{"a pattern of one rune", "", key + `repository": "acme/infr?", ` + key + `sub": "repo:acme@12345?/infra:*"`, ten, "123456", "yours", "exact"},
		{"a list holding a name no form reads", key + `repository": ["acme/infra", "be.ta/app"]`, key + `sub": "repo:acme@1234??????:*"`, "github:acme@123456", "1234", "outsider", "unknown"},
	} {
		for _, without := range []bool{false, true} {
			equals, like := "", c.like
			if without {
				like = key + `sub": "` + strings.Split(c.like, key+`sub": "`)[1]
			} else if c.equals != "" {
				equals = ", " + c.equals
			}
			doc := policy(`"StringEquals": {` + key + `aud": "sts.amazonaws.com"` + equals + `}, "StringLike": {` + like + `}`)
			name := c.name
			if without {
				name += ", the repository removed"
			}
			grants := AnswerFor(doc, []byte(c.owners)).Grants
			if len(grants) != 1 {
				t.Fatalf("%s: %d grants, want one", name, len(grants))
			}
			if !slices.Equal(grants[0].Placement, []string{c.place}) || grants[0].PlacementState != c.state {
				t.Errorf("%s: placed %v, %s, want %s, %s", name, grants[0].Placement, grants[0].PlacementState, c.place, c.state)
			}
			e := ExplanationFor(doc, token(c.id), []byte(c.owners))
			if e.Result != "admitted" || len(e.Grants) != 1 {
				t.Fatalf("%s: the token of %s is %s by %d grants, want admitted by one", name, c.id, e.Result, len(e.Grants))
			}
			if !slices.Equal(e.Grants[0].Placement, []string{c.place}) || e.Grants[0].PlacementState != c.state {
				t.Errorf("%s: the token of %s is admitted by a grant placed %v, %s, want %s, %s", name, c.id, e.Grants[0].Placement, e.Grants[0].PlacementState, c.place, c.state)
			}
		}
	}
}

// awsGitHubPolicy is a role trusting GitHub's tokens under conditions.
func awsGitHubPolicy(conditions string) []byte {
	return []byte(`{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {` + conditions + `}}]}`)
}

// gitHubToken is a token of GitHub's for repository, its owner owner of
// id id, with subject sub.
func gitHubToken(sub, repository, owner, id string) []byte {
	return []byte(`{"iss": "https://token.actions.githubusercontent.com", "aud": "sts.amazonaws.com", "sub": "` + sub + `", "repository": "` + repository + `", "repository_owner": "` + owner + `", "repository_owner_id": "` + id + `"}`)
}

// placedAndExplained reports how the one grant of policy is placed with
// owners declared, and checks that token is admitted by that grant, placed
// alike.
func placedAndExplained(t *testing.T, name string, policy, token []byte, owners, place, state string) {
	t.Helper()
	grants := AnswerFor(policy, []byte(owners)).Grants
	if len(grants) != 1 {
		t.Fatalf("%s: %d grants, want one", name, len(grants))
	}
	if !slices.Equal(grants[0].Placement, []string{place}) || grants[0].PlacementState != state {
		t.Errorf("%s: placed %v, %s, want %s, %s", name, grants[0].Placement, grants[0].PlacementState, place, state)
	}
	e := ExplanationFor(policy, token, []byte(owners))
	if e.Result != "admitted" || len(e.Grants) != 1 {
		t.Fatalf("%s: the token is %s by %d grants, want admitted by one", name, e.Result, len(e.Grants))
	}
	if !slices.Equal(e.Grants[0].Placement, []string{place}) || e.Grants[0].PlacementState != state {
		t.Errorf("%s: the token is admitted by a grant placed %v, %s, want %s, %s", name, e.Grants[0].Placement, e.Grants[0].PlacementState, place, state)
	}
}

// A subject holds a name to the declared id only where, in every reading
// of the facts the census does not hold, it may carry that id wherever it
// may carry another. GitHub's census does not say whether names that
// differ in case alone are one owner: through AWS's conditions, with
// github:acme@123456 declared, repo:Acm?@123456/infra:* beside acme/infra
// carries 123456 of infra, but writes a name that is acme only if acme
// may be Acme; were the two owners two, it would hold the name only where
// it carried nothing. It is a named outsider, unknown, and a token whose
// subject it admits is explained as admitted by an outsider's grant,
// unknown. repo:acme@123456????app:* beside acme/app carries 123456789 of
// app, and 123456 only of a repository whose name goes on with an a: a
// named outsider, unknown, as before, and a token of 123456789 is
// explained so. No condition of Google Cloud's reaches either: CEL writes
// no ? for one rune.
func TestAFactTheCensusDoesNotHoldHoldsNoNameThroughAWS(t *testing.T) {
	const key = `"token.actions.githubusercontent.com:`
	for _, c := range []struct {
		name, repository, sub, token, id string
	}{
		{"a ? for the name's last rune", "acme/infra", "repo:Acm?@123456/infra:*", "repo:Acme@123456/infra:ref:refs/heads/main", "123456"},
		{"a run over the / and the repository's name", "acme/app", "repo:acme@123456????app:*", "repo:acme@123456789/app:ref:refs/heads/main", "123456789"},
	} {
		policy := awsGitHubPolicy(`"StringEquals": {` + key + `aud": "sts.amazonaws.com", ` + key + `repository": "` + c.repository + `"}, "StringLike": {` + key + `sub": "` + c.sub + `"}`)
		placedAndExplained(t, c.name, policy, gitHubToken(c.token, c.repository, "acme", c.id), "github:acme@123456", "outsider", "unknown")
	}
}

// A pattern of an intersection says what ids it may carry, not what the
// intersection may, and where one writes an owner's id the holder is in
// doubt, until an intersection is read whole. Through Google Cloud's CEL,
// with github:acme@123456 declared, beside repository_owner == 'acme':
// sub.startsWith('repository_owner_id:99999') and
// sub.contains(':repository_owner_id:123456:') admits a token of
// 99999123 whose subject is
// repository_owner_id:99999123:workflow:deploy:repository_owner_id:123456:x,
// as does the startsWith met with sub.endsWith(':repository_owner_id:123456'),
// sub.contains('repo:acme@123456/'), sub.endsWith(':repository_owner_id:'),
// which carries no id, or sub.contains('repo:beta@1/'), whose name cannot
// be acme: each a named outsider, unknown. So are
// sub.startsWith('repo:acme/infra:repository_owner_id:123456:') and
// sub.endsWith(':ref:refs/heads/main'); sub.contains('repo:acme@123456/')
// and the same endsWith, beside repository == 'acme/infra' too;
// sub.startsWith('repo:acme/') and
// sub.contains(':repository_owner_id:123456:'), with repository_owner and
// without; and sub.startsWith('repository_owner_id:12345') and the
// endsWith. The startsWith alone,
// sub.startsWith('repo:acme/infra:repository_owner_id:123456:'), meets
// nothing and is yours, exact. AWS's conditions meet no two patterns on
// sub: the key written twice under StringLike, in two letter cases,
// leaves sub unread, and ForAnyValue:StringLike or an IfExists is not
// read; so neither a policy nor a token's explanation reaches an
// intersection there.
func TestAnIntersectionWhereAPatternOfItWritesAnIDHoldsNoName(t *testing.T) {
	provider := func(condition string) []byte {
		return []byte(`{"name": "projects/123456789012/locations/global/workloadIdentityPools/github/providers/github", "attributeMapping": {"google.subject": "assertion.sub", "attribute.repository_owner": "assertion.repository_owner"}, "attributeCondition": ` + strconv.Quote(condition) + `, "oidc": {"issuerUri": "https://token.actions.githubusercontent.com", "allowedAudiences": ["https://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/github/providers/github"]}}`)
	}
	const main = " && assertion.sub.endsWith(':ref:refs/heads/main')"
	const head = "assertion.repository_owner == 'acme' && assertion.sub.startsWith('repository_owner_id:99999') && "
	for _, c := range []struct {
		condition, place, state string
	}{
		{head + "assertion.sub.contains(':repository_owner_id:123456:')", "outsider", "unknown"},
		{head + "assertion.sub.endsWith(':repository_owner_id:123456')", "outsider", "unknown"},
		{head + "assertion.sub.contains('repo:acme@123456/')", "outsider", "unknown"},
		{head + "assertion.sub.endsWith(':repository_owner_id:')", "outsider", "unknown"},
		{head + "assertion.sub.contains('repo:beta@1/')", "outsider", "unknown"},
		{"assertion.repository_owner == 'acme' && assertion.sub.startsWith('repo:acme/infra:repository_owner_id:123456:')" + main, "outsider", "unknown"},
		{"assertion.repository_owner == 'acme' && assertion.sub.startsWith('repo:acme/infra:repository_owner_id:123456:')", "yours", "exact"},
		{"assertion.repository_owner == 'acme' && assertion.sub.contains('repo:acme@123456/')" + main, "outsider", "unknown"},
		{"assertion.repository_owner == 'acme' && assertion.repository == 'acme/infra' && assertion.sub.contains('repo:acme@123456/')" + main, "outsider", "unknown"},
		{"assertion.repository_owner == 'acme' && assertion.sub.startsWith('repo:acme/') && assertion.sub.contains(':repository_owner_id:123456:')", "outsider", "unknown"},
		{"assertion.sub.startsWith('repo:acme/') && assertion.sub.contains(':repository_owner_id:123456:')", "outsider", "unknown"},
		{"assertion.repository_owner == 'acme' && assertion.sub.startsWith('repository_owner_id:12345')" + main, "outsider", "unknown"},
	} {
		grants := GCPAnswerFor(provider(c.condition), []byte("github:acme@123456")).Grants
		if len(grants) != 1 {
			t.Fatalf("%s: %d grants, want one", c.condition, len(grants))
		}
		if !slices.Equal(grants[0].Placement, []string{c.place}) || grants[0].PlacementState != c.state {
			t.Errorf("%s: placed %v, %s, want %s, %s", c.condition, grants[0].Placement, grants[0].PlacementState, c.place, c.state)
		}
	}
	p, err := gcp.ParseProvider(provider(head + "assertion.sub.contains(':repository_owner_id:123456:')"))
	if err != nil {
		t.Fatal(err)
	}
	token := map[trust.ClaimKey]string{"aud": "https://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/github/providers/github", "repository_owner": "acme", "repository_owner_id": "99999123", "sub": "repository_owner_id:99999123:workflow:deploy:repository_owner_id:123456:x"}
	if !p.Grants(trust.TargetRef{Kind: "workloadIdentityPoolProvider", ID: p.Name})[0].Admits.Admits(token) {
		t.Errorf("the provider does not admit %v", token)
	}
}

// Beside a pattern on the repository, every token is of a repository it
// allows, and a subject is asked whether it may carry the declared id
// beside those alone. Through AWS's conditions, with github:acme@12345
// declared, the subject repo:acme@12345?I?fra:* beside acme/I* admits only
// tokens of 12345, of a repository I<a rune>fra: yours, exact, and a token
// of acme/Infra is explained as admitted by a grant of yours, exact.
// repo:acme@12345??? beside acme/?? and repository_owner acme admits
// only tokens of 12345, of a repository of two runes: yours, exact,
// though no token is proven admitted there, AWS documenting no key for
// repository_owner.
func TestARepositoryPatternAsksTheDeclaredIDOfTheRepositoriesItAllows(t *testing.T) {
	const key = `"token.actions.githubusercontent.com:`
	policy := awsGitHubPolicy(`"StringEquals": {` + key + `aud": "sts.amazonaws.com"}, "StringLike": {` + key + `repository": "acme/I*", ` + key + `sub": "repo:acme@12345?I?fra:*"}`)
	placedAndExplained(t, "beside acme/I*", policy, gitHubToken("repo:acme@12345/Infra:ref:refs/heads/main", "acme/Infra", "acme", "12345"), "github:acme@12345", "yours", "exact")
	policy = awsGitHubPolicy(`"StringEquals": {` + key + `aud": "sts.amazonaws.com", ` + key + `repository_owner": "acme"}, "StringLike": {` + key + `repository": "acme/??", ` + key + `sub": "repo:acme@12345???"}`)
	grants := AnswerFor(policy, []byte("github:acme@12345")).Grants
	if len(grants) != 1 {
		t.Fatalf("beside repository_owner acme and acme/??: %d grants, want one", len(grants))
	}
	if !slices.Equal(grants[0].Placement, []string{"yours"}) || grants[0].PlacementState != "exact" {
		t.Errorf("beside repository_owner acme and acme/??: placed %v, %s, want yours, exact", grants[0].Placement, grants[0].PlacementState)
	}
}

// A pattern on the repository pins no repository, but every token it
// admits is of a repository it allows, and a subject is asked of those
// alone. Through AWS's conditions, with github:a-b@123456 declared, the
// subject repo:a-b@1234?????/infra2/x or repository_owner_id:123456:*,
// which pins the name a-b, beside a-b/inf??, whose repositories are five
// runes long after the owner: the first carries no owner's id, and the
// second only the declared one; yours, exact, and a token of a-b/infra
// whose subject the second admits is explained as admitted by a grant of
// yours, exact. Without the pattern, the first carries 1234 with a
// repository of four runes: a named outsider, unknown, and the token is
// explained so. Beside repository_owner a-b too the grant is yours, exact,
// though no token is proven admitted there: AWS documents no key for
// repository_owner. Google Cloud's CEL writes no pattern of one rune.
func TestARepositoryPatternAsksTheSubjectOfTheRepositoriesItAllows(t *testing.T) {
	const key = `"token.actions.githubusercontent.com:`
	const sub = key + `sub": ["repo:a-b@1234?????/infra2/x", "repository_owner_id:123456:*"]`
	token := gitHubToken("repository_owner_id:123456:ref:refs/heads/main", "a-b/infra", "a-b", "123456")
	for _, c := range []struct{ name, pattern, place, state string }{
		{"beside a-b/inf??", key + `repository": "a-b/inf??", `, "yours", "exact"},
		{"without the pattern", "", "outsider", "unknown"},
	} {
		policy := awsGitHubPolicy(`"StringEquals": {` + key + `aud": "sts.amazonaws.com"}, "StringLike": {` + c.pattern + sub + `}`)
		placedAndExplained(t, c.name, policy, token, "github:a-b@123456", c.place, c.state)
	}
	policy := awsGitHubPolicy(`"StringEquals": {` + key + `aud": "sts.amazonaws.com", ` + key + `repository_owner": "a-b"}, "StringLike": {` + key + `repository": "a-b/inf??", ` + sub + `}`)
	grants := AnswerFor(policy, []byte("github:a-b@123456")).Grants
	if len(grants) != 1 {
		t.Fatalf("beside repository_owner a-b and a-b/inf??: %d grants, want one", len(grants))
	}
	if !slices.Equal(grants[0].Placement, []string{"yours"}) || grants[0].PlacementState != "exact" {
		t.Errorf("beside repository_owner a-b and a-b/inf??: placed %v, %s, want yours, exact", grants[0].Placement, grants[0].PlacementState)
	}
}

// Removing a clause of Google Cloud's CEL that writes no owner's id asks
// no more of a token, yet may move a grant inward: a gap, inward as the
// condition is removed, since 9ec1469, the intersection's place being the
// outward one. With github:acme@123456 declared, beside
// repository_owner == 'acme' or repository == 'acme/infra',
// sub.startsWith('repository_owner_id:12345') met with
// sub.endsWith(':ref:refs/heads/main') is an intersection in doubt, a
// named outsider, unknown; without the endsWith, the startsWith alone is
// yours, exact.
func TestRemovingAClauseThatWritesNoIDMovesAnIntersectionInward(t *testing.T) {
	provider := func(condition string) []byte {
		return []byte(`{"name": "projects/123456789012/locations/global/workloadIdentityPools/github/providers/github", "attributeMapping": {"google.subject": "assertion.sub", "attribute.repository_owner": "assertion.repository_owner"}, "attributeCondition": ` + strconv.Quote(condition) + `, "oidc": {"issuerUri": "https://token.actions.githubusercontent.com", "allowedAudiences": ["https://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/github/providers/github"]}}`)
	}
	const start = " && assertion.sub.startsWith('repository_owner_id:12345')"
	for _, pin := range []string{"assertion.repository_owner == 'acme'", "assertion.repository == 'acme/infra'"} {
		for _, c := range []struct {
			name, condition, place, state string
		}{
			{"the endsWith met with the startsWith, a gap", pin + start + " && assertion.sub.endsWith(':ref:refs/heads/main')", "outsider", "unknown"},
			{"the endsWith removed, a gap", pin + start, "yours", "exact"},
		} {
			grants := GCPAnswerFor(provider(c.condition), []byte("github:acme@123456")).Grants
			if len(grants) != 1 {
				t.Fatalf("%s: %s: %d grants, want one", c.name, c.condition, len(grants))
			}
			if !slices.Equal(grants[0].Placement, []string{c.place}) || grants[0].PlacementState != c.state {
				t.Errorf("%s: %s: placed %v, %s, want %s, %s", c.name, c.condition, grants[0].Placement, grants[0].PlacementState, c.place, c.state)
			}
		}
	}
}

// Adding a value to the subject's list asks no less of a token, yet may
// move a grant inward: a gap, inward as the list widens, since ef2051d,
// the shorter list's place being the outward one. Through AWS's
// conditions, with github:acme@123456 declared, beside acme/infra,
// repo:acme@1234567/site:* or repo:acme@123456/infra:* is a named
// outsider, unknown, and a token of 123456 is explained so; add
// *@123456/infra:* or repo:?cme@123456/infra:*, which the subject's own
// pin cannot read, and the value of 1234567, which carries nothing beside
// acme/infra, holds the name away no more: yours, exact, and the token is
// explained as admitted by a grant of yours, exact.
func TestAValueAddedToTheSubjectListMovesANameInwardThroughAWS(t *testing.T) {
	const key = `"token.actions.githubusercontent.com:`
	const subject = key + `sub": ["repo:acme@1234567/site:*", "repo:acme@123456/infra:*"`
	token := gitHubToken("repo:acme@123456/infra:ref:refs/heads/main", "acme/infra", "acme", "123456")
	for _, c := range []struct{ name, added, place, state string }{
		{"the two values, a gap", "", "outsider", "unknown"},
		{"*@123456/infra:* added, a gap", `, "*@123456/infra:*"`, "yours", "exact"},
		{"repo:?cme@123456/infra:* added, a gap", `, "repo:?cme@123456/infra:*"`, "yours", "exact"},
	} {
		policy := awsGitHubPolicy(`"StringEquals": {` + key + `aud": "sts.amazonaws.com", ` + key + `repository": "acme/infra"}, "StringLike": {` + subject + c.added + `]}`)
		placedAndExplained(t, c.name, policy, token, "github:acme@123456", c.place, c.state)
	}
}

// Declaring an owner's id beside a name declared alone may move a grant
// outward, against what TestDeclaringOnlyMovesInward means: a gap,
// outward as more is declared, since 1838110, where the subject writes a
// ?-name that is the declared name only in another letter case. Through
// AWS's conditions, beside acme/infra, the subject
// repo:Acm?@123456/infra:* or repo:acme/infra:*, and the same ?-name
// beside repo:acme/site* and repo:acme?123456/infra*, is yours, exact,
// with github:acme declared, and a named outsider, unknown, with
// github:acme@123456 declared beside it; a token whose subject the ?-name
// admits, written Acme though its repository and owner claims say acme (a
// token GitHub would not issue, since it writes the subject's name as the
// repository claim does; the row checks only how the grant that admits it
// is placed), is explained so: the place with the id declared is the
// outward one.
func TestDeclaringAnIDBesideANameDeclaredAloneMovesAQuestionMarkNameOutward(t *testing.T) {
	const key = `"token.actions.githubusercontent.com:`
	token := gitHubToken("repo:Acme@123456/infra:ref:refs/heads/main", "acme/infra", "acme", "123456")
	for _, sub := range []string{
		`["repo:Acm?@123456/infra:*", "repo:acme/infra:*"]`,
		`["repo:Acm?@123456/infra:*", "repo:acme/site*", "repo:acme?123456/infra*"]`,
	} {
		policy := awsGitHubPolicy(`"StringEquals": {` + key + `aud": "sts.amazonaws.com", ` + key + `repository": "acme/infra"}, "StringLike": {` + key + `sub": ` + sub + `}`)
		placedAndExplained(t, sub+", the name declared alone, a gap", policy, token, "github:acme", "yours", "exact")
		placedAndExplained(t, sub+", the name declared with an id beside it, a gap", policy, token, "github:acme\ngithub:acme@123456", "outsider", "unknown")
	}
}

// GitHub writes a repository's name in the subject as in the repository
// claim, letter for letter, but the subject is read beside the repository
// pinned ignoring case: a gap, outward, since ccb076d. Through AWS's
// conditions, with github:Acme@123456 declared, beside Acme/infra.x, the
// subject repository_owner_id:123456:x or repo:Acme@1234???/Infra.x:*
// admits only tokens of 123456, the second value naming a repository that
// differs from the one pinned in case alone; it is read as carrying ids
// of seven digits beside Acme/infra.x, and is a named outsider, unknown,
// as is the same beside the pattern Acme/inf* with INFRA.X; a token of
// 123456 is explained so. With infra.y in place of Infra.x it is yours,
// exact, as it has been since ef2051d: the case alone holds it out.
func TestARepositoryInAnotherCaseIsReadAsCarryingIDsBesideTheOnePinned(t *testing.T) {
	const key = `"token.actions.githubusercontent.com:`
	token := gitHubToken("repository_owner_id:123456:x", "Acme/infra.x", "Acme", "123456")
	for _, c := range []struct{ name, repository, member, place, state string }{
		{"Infra.x beside Acme/infra.x, a gap", `"StringEquals": {` + key + `aud": "sts.amazonaws.com", ` + key + `repository": "Acme/infra.x"}, "StringLike": {`, "Infra.x", "outsider", "unknown"},
		{"INFRA.X beside Acme/inf*, a gap", `"StringEquals": {` + key + `aud": "sts.amazonaws.com"}, "StringLike": {` + key + `repository": "Acme/inf*", `, "INFRA.X", "outsider", "unknown"},
		{"infra.y beside Acme/infra.x", `"StringEquals": {` + key + `aud": "sts.amazonaws.com", ` + key + `repository": "Acme/infra.x"}, "StringLike": {`, "infra.y", "yours", "exact"},
	} {
		policy := awsGitHubPolicy(c.repository + key + `sub": ["repository_owner_id:123456:x", "repo:Acme@1234???/` + c.member + `:*"]}`)
		placedAndExplained(t, c.name, policy, token, "github:Acme@123456", c.place, c.state)
	}
}

// A ? of a pattern on the repository is read as standing for any rune of
// the subject, : and / among them, which no repository's name holds: a
// gap, outward, since ef2051d. Through AWS's conditions, with
// github:acme@12345 declared, repo:acme@12345??a:* beside acme/?? admits
// only tokens of 12345, of a repository of two runes ending in a, yet the
// run 12345? is read as an id beside a repository a: and the grant is a
// named outsider, unknown; so is repo:acme@12345?I?fra:* beside acme/??*,
// whose 12345?I is read as an id; a token of 12345 is explained so.
func TestAQuestionMarkOfARepositoryPatternIsReadAsARuneNoRepositoryHolds(t *testing.T) {
	const key = `"token.actions.githubusercontent.com:`
	for _, c := range []struct{ name, pattern, sub, token, repository string }{
		{"acme/?? beside repo:acme@12345??a:*, a gap", "acme/??", "repo:acme@12345??a:*", "repo:acme@12345/Xa:ref:refs/heads/main", "acme/Xa"},
		{"acme/??* beside repo:acme@12345?I?fra:*, a gap", "acme/??*", "repo:acme@12345?I?fra:*", "repo:acme@12345/Infra:ref:refs/heads/main", "acme/Infra"},
	} {
		policy := awsGitHubPolicy(`"StringEquals": {` + key + `aud": "sts.amazonaws.com"}, "StringLike": {` + key + `repository": "` + c.pattern + `", ` + key + `sub": "` + c.sub + `"}`)
		placedAndExplained(t, c.name, policy, gitHubToken(c.token, c.repository, "acme", "12345"), "github:acme@12345", "outsider", "unknown")
	}
}

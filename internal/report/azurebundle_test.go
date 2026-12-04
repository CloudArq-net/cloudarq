//go:build !tinygo

package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"pgregory.net/rapid"

	"github.com/CloudArq-net/cloudarq/internal/ring"
)

// azureBundleCases is every bundle of testdata/azure-bundles, by case.
func azureBundleCases(t testing.TB) map[string][]byte {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join("..", "..", "testdata", "azure-bundles", "*", "bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][]byte{}
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		cases[filepath.Base(filepath.Dir(p))] = raw
	}
	// Twenty-six cases: one fewer, and every test that walks the corpus
	// would pass over what is left.
	if len(cases) < 26 {
		t.Fatalf("%d Azure bundles; the corpus holds twenty-six, so it did not load", len(cases))
	}
	return cases
}

// The IDs of a test bundle: its tenant, two subscriptions, three
// applications, and an identity's ID in a subscription.
const (
	testTenant = "eeeeeeee-0000-4000-8000-000000000000"
	testSubA   = "51000000-0000-4000-8000-0000000000b1"
	testSubB   = "52000000-0000-4000-8000-0000000000b2"
	testAppA   = "a1000000-0000-4000-8000-0000000000a1"
	testAppB   = "a2000000-0000-4000-8000-0000000000a2"
)

func testIdentity(subscription, name string) string {
	return "/subscriptions/" + subscription + "/resourcegroups/ci/providers/Microsoft.ManagedIdentity/userAssignedIdentities/" + name
}

// graphCredential and armCredential are one credential as Graph and as
// Resource Manager return it, trusting one branch of acme/app on GitHub.
const graphCredential = `{"id":"c1000000-0000-4000-8000-000000000001","name":"github-main","issuer":"https://token.actions.githubusercontent.com","subject":"repo:acme/app:ref:refs/heads/main","description":null,"audiences":["api://AzureADTokenExchange"],"claimsMatchingExpression":null}`

func armCredential(identity, name string) string {
	return `{"id":"` + identity + `/federatedIdentityCredentials/` + name + `","name":"` + name + `","type":"Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials","properties":{"issuer":"https://token.actions.githubusercontent.com","subject":"repo:acme/app:ref:refs/heads/main","audiences":["api://AzureADTokenExchange"]}}`
}

// credentialsOf is a door's credentials as the bundle writes them.
func credentialsOf(status, readAt string, items ...string) map[string]any {
	list := []any{}
	for _, item := range items {
		list = append(list, json.RawMessage(item))
	}
	return map[string]any{"status": status, "read_at": readAt, "items": list}
}

// testBundle is a bundle as cloudarq-collect azure writes one: two
// applications, the first with a credential and the second with none,
// neither of them an agentIdentityBlueprint, both lists of blueprints read
// whole and empty, and one subscription holding one identity with a
// credential; edit changes it before it is written.
func testBundle(t testing.TB, edit func(map[string]any)) []byte {
	t.Helper()
	identity := testIdentity(testSubA, "deployer")
	b := map[string]any{
		"format": "cloudarq.collect/v1", "provider": "azure", "tenant": testTenant,
		"collected_at": "2026-10-09T12:00:00Z", "collector": "cloudarq-collect dev",
		"applications": map[string]any{"status": "read", "items": []any{
			map[string]any{"id": testAppA, "appId": "b1000000-0000-4000-8000-0000000000a1", "displayName": "deploy", "signInAudience": "AzureADMyOrg",
				"credentials": credentialsOf("read", "graph/beta", graphCredential)},
			map[string]any{"id": testAppB, "appId": "b2000000-0000-4000-8000-0000000000a2", "displayName": "billing", "signInAudience": "AzureADMyOrg",
				"credentials": credentialsOf("read", "graph/beta")},
		}},
		"agent_identity_blueprints": map[string]any{"status": "read", "items": []any{}},
		"agent_identities":          map[string]any{"status": "read", "items": []any{}},
		"subscriptions": map[string]any{"status": "read", "items": []any{
			map[string]any{"subscriptionId": testSubA, "tenantId": testTenant, "displayName": "production", "state": "Enabled",
				"identities": map[string]any{"status": "read", "items": []any{
					map[string]any{"id": identity, "name": "deployer", "clientId": "c1000000-0000-4000-8000-0000000000c1",
						"principalId": "d1000000-0000-4000-8000-0000000000d1", "tenantId": testTenant,
						"credentials": credentialsOf("read", "arm/2025-01-31-preview", armCredential(identity, "github-main"))},
				}}},
		}},
		"refused": []any{}, "limits": []any{},
	}
	if edit != nil {
		edit(b)
	}
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// at walks a decoded bundle by member names and list indexes.
func at(v any, path ...any) any {
	for _, step := range path {
		switch s := step.(type) {
		case string:
			v = v.(map[string]any)[s]
		case int:
			v = v.([]any)[s]
		}
	}
	return v
}

// firstApp, secondApp and firstIdentity are the doors of testBundle.
func firstApp(b map[string]any) map[string]any {
	return at(b, "applications", "items", 0).(map[string]any)
}

func secondApp(b map[string]any) map[string]any {
	return at(b, "applications", "items", 1).(map[string]any)
}

func firstSubscription(b map[string]any) map[string]any {
	return at(b, "subscriptions", "items", 0).(map[string]any)
}

func firstIdentity(b map[string]any) map[string]any {
	return at(firstSubscription(b), "identities", "items", 0).(map[string]any)
}

// TestEveryDoorOfTheAzureCorpusIsAnsweredAsTheParserReadsIt: every bundle
// of the corpus is read, every application and identity in it is a door,
// and each door's answer, alone and with an owner declared, is the
// parser's reading of the very bytes the bundle file holds for its
// credentials, in an answer encoding/json writes the same and that never
// speaks AWS's words; the findings carry that answer, the digest of those
// bytes, and every door.
func TestEveryDoorOfTheAzureCorpusIsAnsweredAsTheParserReadsIt(t *testing.T) {
	doors, grants := 0, 0
	for name, raw := range azureBundleCases(t) {
		b, err := ReadAzureBundle(raw)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var written struct {
			Applications  struct{ Items []any } `json:"applications"`
			Subscriptions struct {
				Items []struct {
					Identities struct{ Items []any } `json:"identities"`
				} `json:"items"`
			} `json:"subscriptions"`
			ServicePrincipals struct{ Vendors []any } `json:"service_principals"`
		}
		if err := json.Unmarshal(raw, &written); err != nil {
			t.Fatal(err)
		}
		want := len(written.Applications.Items) + len(written.ServicePrincipals.Vendors)
		for _, s := range written.Subscriptions.Items {
			want += len(s.Identities.Items)
		}
		if len(b.Doors) != want {
			t.Fatalf("%s: %d doors read of the %d the bundle holds", name, len(b.Doors), want)
		}
		for _, owners := range [][]byte{nil, []byte("github:acme\n")} {
			var findings struct {
				Doors []struct {
					ID     string          `json:"id"`
					Digest string          `json:"document_sha256"`
					Answer json.RawMessage `json:"answer"`
				} `json:"doors"`
			}
			if err := json.Unmarshal(AzureFindings(raw, owners, "cloudarq test"), &findings); err != nil {
				t.Fatalf("%s: the findings are not JSON: %v", name, err)
			}
			if len(findings.Doors) != len(b.Doors) {
				t.Fatalf("%s: %d doors in the findings, %d read", name, len(findings.Doors), len(b.Doors))
			}
			for i, d := range b.Doors {
				// a vendor's door reads no credentials, and is held to its
				// bytes by TestAVendorsAnswerIsItsServicePrincipalsBytes
				if d.Door == doorVendor {
					continue
				}
				if len(d.Document) == 0 || d.Document[0] != '[' || !bytes.Contains(raw, d.Document) {
					t.Fatalf("%s: the %s %s is answered from bytes that are not its list as the bundle writes it: %q", name, d.Noun(), d.ID, d.Document)
				}
				a := d.Answer(owners)
				if a.Dialect != azureDialect || a.Error != "" {
					t.Fatalf("%s: the %s %s: %+v", name, d.Noun(), d.ID, a)
				}
				grants += heldToTheParser(t, d.Document, a.Answer)
				encoded := a.JSON()
				marshalled, err := json.Marshal(a)
				if err != nil {
					t.Fatal(err)
				}
				digest := sha256.Sum256(d.Document)
				switch {
				case !bytes.Equal(encoded, marshalled):
					t.Errorf("%s: the encoder wrote\n%s\nencoding/json writes\n%s", name, encoded, marshalled)
				case findings.Doors[i].ID != d.ID || !bytes.Equal(findings.Doors[i].Answer, encoded):
					t.Errorf("%s: door %d of the findings is %s with\n%s\nwhere the door read is %s with\n%s", name, i, findings.Doors[i].ID, findings.Doors[i].Answer, d.ID, encoded)
				case findings.Doors[i].Digest != hex.EncodeToString(digest[:]):
					t.Errorf("%s: the findings give the %s %s the digest %s, not its document's", name, d.Noun(), d.ID, findings.Doors[i].Digest)
				}
				for _, said := range append(a.strings(), a.Text(Options{})) {
					if m := awsWords.FindString(said); m != "" {
						t.Errorf("%s: the answer of the %s %s says %q in %q", name, d.Noun(), d.ID, m, said)
					}
				}
				for _, colour := range []bool{false, true} {
					if text := a.Text(Options{Colour: colour}); strings.Contains(text, "\n\n\n") {
						t.Errorf("%s: the text of the %s %s, coloured %v, has two blank lines in a row:\n%s", name, d.Noun(), d.ID, colour, text)
					}
				}
				doors++
			}
		}
	}
	t.Logf("%d doors answered, %d grants held to the parser's reading", doors, grants)
}

// The findings write the bundle's facts, then each door, in one order of
// members a consumer can rely on, and every door appears, those with no
// credential among them.
func TestTheAzureFindingsWriteEveryMemberInItsPlace(t *testing.T) {
	raw := testBundle(t, func(b map[string]any) {
		b["refused"] = []any{map[string]any{"call": "GET graph.microsoft.com/v1.0/applications", "on": "", "code": "TooManyRequests", "message": "Too many requests."}}
		b["limits"] = []any{"a limit"}
		at(b, "applications").(map[string]any)["status"] = "partial"
		delegationsListed("read", "read", 0)(b)
	})
	f := AzureFindings(raw, nil, "cloudarq test")
	order := func(object json.RawMessage) []string {
		decoder := json.NewDecoder(bytes.NewReader(object))
		var names []string
		depth := 0
		for {
			tok, err := decoder.Token()
			if err != nil {
				return names
			}
			switch v := tok.(type) {
			case json.Delim:
				if v == '{' || v == '[' {
					depth++
				} else {
					depth--
				}
			case string:
				if depth == 1 && decoder.More() {
					names = append(names, v)
					var skip json.RawMessage
					if err := decoder.Decode(&skip); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
	}
	if got, want := order(f), []string{"format", "provider", "tenant", "applications", "subscriptions", "service_principals", "collected_at", "collector", "engine", "bundle_sha256", "doors", "refused", "limits"}; !slices.Equal(got, want) {
		t.Fatalf("the findings write %v, want %v", got, want)
	}
	var findings struct {
		Applications  json.RawMessage `json:"applications"`
		Subscriptions struct {
			Items []json.RawMessage `json:"items"`
		} `json:"subscriptions"`
		Doors   []json.RawMessage `json:"doors"`
		Refused []json.RawMessage `json:"refused"`
	}
	if err := json.Unmarshal(f, &findings); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	for _, c := range []struct {
		object json.RawMessage
		want   []string
	}{
		{findings.Applications, []string{"status"}},
		{findings.Subscriptions.Items[0], []string{"id", "name", "tenantId", "identities"}},
		{findings.Doors[0], []string{"door", "id", "name", "appId", "signInAudience", "credentials", "document_sha256", "reach", "answer"}},
		{findings.Doors[1], []string{"door", "id", "name", "appId", "signInAudience", "credentials", "document_sha256", "reach", "answer"}},
		{findings.Doors[2], []string{"door", "id", "name", "clientId", "principalId", "tenantId", "subscription", "credentials", "document_sha256", "answer"}},
		{findings.Refused[0], []string{"call", "on", "code", "message"}},
	} {
		if got := order(c.object); !slices.Equal(got, c.want) {
			t.Errorf("%s writes %v, want %v", c.object[:min(len(c.object), 80)], got, c.want)
		}
	}
	for _, want := range []string{
		`"provider":"azure","tenant":"` + testTenant + `","applications":{"status":"partial"}`,
		`"subscriptions":{"status":"read","items":[{"id":"` + testSubA + `","name":"production","tenantId":"` + testTenant + `","identities":{"status":"read"}}]}`,
		`"collected_at":"2026-10-09T12:00:00Z","collector":"cloudarq-collect dev","engine":"cloudarq test","bundle_sha256":"` + hex.EncodeToString(digest[:]) + `"`,
		`{"door":"application","id":"` + testAppB + `","name":"billing","appId":"b2000000-0000-4000-8000-0000000000a2","signInAudience":"AzureADMyOrg","credentials":{"status":"read","read_at":"graph/beta"}`,
		`"subscription":"` + testSubA + `","credentials":{"status":"read","read_at":"arm/2025-01-31-preview"}`,
		`"refused":[{"call":"GET graph.microsoft.com/v1.0/applications","on":"","code":"TooManyRequests","message":"Too many requests."}],"limits":["a limit"]}`,
	} {
		if !bytes.Contains(f, []byte(want)) {
			t.Errorf("the findings do not write %s:\n%s", want, f)
		}
	}
	// a bundle that names no collection time or collector is written so
	others := AzureFindings(testBundle(t, func(b map[string]any) { delete(b, "collected_at"); delete(b, "collector") }), nil, "e")
	if !bytes.Contains(others, []byte(`"collected_at":null,"collector":null,"engine":"e"`)) {
		t.Errorf("an absent collection time and collector are not written as null: %s", others[:300])
	}
}

// TestADoorNotReadWholeIsNeverReadAsCleanOrAsNobody is the property the
// findings rest on: over generated bundles, whose doors' credentials were
// read, refused or read in part, at every version the collector reads at,
// with refusals and limits naming them or not, and refusals naming a
// person, a door whose credentials were not all read whole is answered as
// not known, in a headline that says why in the bundle's own words, with
// anyone at all not ruled out, no fix proven, and the person not named; a
// door read whole and holding none is one nobody signs in through; and a
// door read whole with credentials is answered exactly as its credentials
// alone are, but for the door's noun and the fixes a list read whole lets
// the engine try. Every answer is the parser's reading of its credentials,
// never narrower.
func TestADoorNotReadWholeIsNeverReadAsCleanOrAsNobody(t *testing.T) {
	counts := map[string]int{}
	rapid.Check(t, func(t *rapid.T) {
		raw, planted := genAzureBundle(t)
		owners := []byte(rapid.SampledFrom([]string{"", "github:acme\n", "github:@123\nissuer:https://gitlab.com\n"}).Draw(t, "owners"))
		b, err := ReadAzureBundle(raw)
		if err != nil {
			t.Fatalf("a bundle as the collector writes one is refused: %v\n%s", err, raw)
		}
		findings := AzureFindings(raw, owners, "e")
		if !json.Valid(findings) || bytes.Contains(findings, []byte(planted)) {
			t.Fatalf("the findings are not JSON, or name the person a refusal named:\n%s", findings)
		}
		for _, d := range b.Doors {
			a := d.Answer(owners)
			heldToTheParser(t, d.Document, a.Answer)
			if a.Error != "" {
				counts["not read by the engine"]++
				continue
			}
			sentence := a.Headline.Sentence
			if strings.Contains(sentence, planted) {
				t.Fatalf("the headline names the person a refusal named: %s", sentence)
			}
			if !d.listed.incomplete() {
				whole, _ := azureAnswerPlaced(d.Document, owners, d.door(), nil)
				switch {
				case len(a.Grants) == 0:
					if want := "Nobody can sign in as this " + d.Noun() + " through a federated identity credential: Microsoft listed none on it."; sentence != want {
						t.Fatalf("a door read whole that holds no credential reads %q", sentence)
					}
					counts["read whole, none"]++
				case !bytes.Equal(a.JSON(), AzureAnswer{withTheDoorsFixes(t, whole, a.Answer, d.Noun()), azureDialect}.JSON()):
					t.Fatalf("a door read whole is answered otherwise than its credentials alone:\n%s\n%s", a.JSON(), AzureAnswer{whole, azureDialect}.JSON())
				default:
					counts["read whole"]++
				}
				continue
			}
			unknown := slices.ContainsFunc(a.Headline.Spans, func(s Span) bool { return s.Mark == "unknown" })
			switch {
			case !unknown:
				t.Fatalf("the headline of a door not read whole marks nothing unknown: %s", sentence)
			case strings.HasPrefix(sentence, "Nobody") || strings.Contains(sentence, "Nothing outside your company"):
				t.Fatalf("a door not read whole reads as clean: %s", sentence)
			case len(a.Rings) == 0:
				t.Fatalf("a door not read whole writes no rings, as a door read whole with no credential does: %s", sentence)
			case a.Rings[0].Place != "anyone" || a.Rings[0].State != "unknown":
				t.Fatalf("a door not read whole rules out anyone at all: %+v", a.Rings[0])
			}
			for _, g := range a.Grants {
				for _, pop := range g.Populations {
					if pop.Way.Fix.Status == fixProven {
						t.Fatalf("a door not read whole is given a proven fix: %s", pop.Way.Fix.Sentence)
					}
				}
			}
			switch {
			case d.ReadAt == readAtARMStable && d.Status != listRefused && !strings.Contains(sentence, "api-version 2024-11-30 of Azure Resource Manager"):
				t.Fatalf("a door read at the stable version does not say so: %s", sentence)
			case d.Status == listRefused && strings.Contains(sentence, "were read at api-version"):
				t.Fatalf("a door whose credentials were refused is said to have been read: %s", sentence)
			case d.Status != listRead && len(d.listed.refused)+len(d.listed.limits) == 0 && !strings.Contains(sentence, "the bundle does not say why"):
				t.Fatalf("a door not read, of which the bundle says nothing, is said to have a reason: %s", sentence)
			}
			for _, r := range d.listed.refused {
				if !strings.Contains(sentence, "the collector was refused "+quote(r.Call)+" with "+r.Code+", "+quote(r.Message)) {
					t.Fatalf("the headline does not say the door was refused with %s: %s", r.Code, sentence)
				}
			}
			for _, limit := range d.listed.limits {
				if !strings.Contains(sentence, "the collector says "+quote(limit)) {
					t.Fatalf("the headline does not say the collector's limit %q: %s", limit, sentence)
				}
			}
			counts[d.Status+" at "+d.ReadAt]++
			if len(a.Rings) > 0 {
				counts["not read whole, with rings"]++
			}
		}
	})
	for _, kind := range []string{"read whole, none", "read whole", "refused at graph/beta", "partial at graph/beta", "read at arm/2024-11-30", "refused at arm/2025-01-31-preview", "refused at arm/2024-11-30", "partial at arm/2024-11-30", "not read whole, with rings"} {
		if counts[kind] == 0 {
			t.Errorf("no door was %s; the property reached too little: %v", kind, counts)
		}
	}
	t.Logf("doors examined: %v", counts)
}

// withTheDoorsFixes is alone, the answer for a door's credentials handed
// alone, with the fix of each population pinned to owners taken from door,
// the door's answer from a bundle that read its list whole. Alone, every
// such fix is that the document is not known to hold every credential of
// its door: only a list read whole lets the engine try the deletion.
func withTheDoorsFixes(t *rapid.T, alone, door Answer, noun string) Answer {
	notKnown := "No fix the engine can prove yet: this document is not known to hold every credential of this " + noun + ", so what deleting this one leaves is not known."
	for i, g := range alone.Grants {
		for j, pop := range g.Populations {
			if pop.Place != ring.Outsider.String() && pop.Place != ring.Yours.String() {
				continue
			}
			if f := pop.Way.Fix; f.Status != fixUnproven || f.Check != checkGrants || f.Sentence != notKnown {
				t.Fatalf("credentials handed alone are given the fix %+v", f)
			}
			if i < len(door.Grants) && j < len(door.Grants[i].Populations) {
				pop.Way.Fix = door.Grants[i].Populations[j].Way.Fix
			}
		}
	}
	return alone
}

// genAzureBundle writes a bundle as the collector writes one, of up to two
// applications and two subscriptions of up to two identities each, every
// door's credentials read, refused or read in part, at any version the
// collector reads a door of its kind at, refusals and limits naming some
// of them; and the address of the person its refusals name.
func genAzureBundle(t *rapid.T) (raw []byte, planted string) {
	planted = "alice@contoso.com"
	var refused, limits []any
	door := func(id string, identity bool) map[string]any {
		readAt := readAtGraphBeta
		if identity {
			readAt = rapid.SampledFrom([]string{readAtARMPreview, readAtARMStable}).Draw(t, "read_at")
		}
		status := rapid.SampledFrom([]string{listRead, listRefused, listPartial}).Draw(t, "status")
		var items []string
		if status != listRefused {
			for i := range rapid.IntRange(0, 3).Draw(t, "credentials") {
				c := genCredential(t, i, identity)
				if identity {
					c = strings.Replace(c, "/subscriptions/0/resourcegroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/u", id, 1)
				}
				items = append(items, c)
			}
		}
		if status != listRead && rapid.Bool().Draw(t, "refusal") {
			refused = append(refused, map[string]any{"call": "GET a list", "on": id, "code": "Authorization_RequestDenied", "message": "The client '" + planted + "' may not read it."})
		}
		if status == listPartial && rapid.Bool().Draw(t, "limit") {
			limits = append(limits, "GET a list for "+id+" was still paging after 5 pages; the door holds at most 20, so the collector stopped there")
		}
		return map[string]any{"status": status, "read_at": readAt, "items": func() []any {
			out := []any{}
			for _, item := range items {
				out = append(out, json.RawMessage(item))
			}
			return out
		}()}
	}
	apps := []any{}
	for i := range rapid.IntRange(0, 2).Draw(t, "applications") {
		id := []string{testAppA, testAppB}[i]
		apps = append(apps, map[string]any{"id": id, "appId": "b" + id[1:], "displayName": "app " + strconv.Itoa(i), "signInAudience": "AzureADMyOrg", "credentials": door(id, false)})
	}
	subs := []any{}
	for i := range rapid.IntRange(0, 2).Draw(t, "subscriptions") {
		sub := []string{testSubA, testSubB}[i]
		identities := []any{}
		for j := range rapid.IntRange(0, 2).Draw(t, "identities") {
			id := testIdentity(sub, "identity-"+strconv.Itoa(j))
			identities = append(identities, map[string]any{"id": id, "name": "identity-" + strconv.Itoa(j), "clientId": "c", "principalId": "p", "tenantId": testTenant, "credentials": door(id, true)})
		}
		subs = append(subs, map[string]any{"subscriptionId": sub, "tenantId": testTenant, "displayName": "s", "state": "Enabled", "identities": map[string]any{"status": "read", "items": identities}})
	}
	if refused == nil {
		refused = []any{}
	}
	if limits == nil {
		limits = []any{}
	}
	raw, err := json.MarshalIndent(map[string]any{
		"format": "cloudarq.collect/v1", "provider": "azure", "tenant": testTenant, "collected_at": "2026-10-09T12:00:00Z", "collector": "cloudarq-collect dev",
		"applications": map[string]any{"status": "read", "items": apps}, "subscriptions": map[string]any{"status": "read", "items": subs},
		"refused": refused, "limits": limits,
	}, "", "  ")
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	return raw, planted
}

// A refused door and a door read in part say, in their headlines, what
// was not read and why, in the bundle's words; a door read at the stable
// version says where it was read; and a door read whole with no credential
// is one nobody signs in through.
func TestEachDoorNotReadWholeSaysWhy(t *testing.T) {
	cases := azureBundleCases(t)
	for _, c := range []struct {
		bundle, door, headline string
	}{
		{"07-application-refused", testAppB, `Who can sign in as this application through federated identity credentials is not known: its credentials were not read, as the collector was refused GET graph.microsoft.com/beta/applications/{id}/federatedIdentityCredentials with Authorization_RequestDenied, "Insufficient privileges to complete the operation.".`},
		{"06-identity-at-stable", testIdentity(testSubA, "deployer"), "Anyone on GitHub could sign in as this managed identity through these credentials; who else can is not known, since the credentials were read at api-version 2024-11-30 of Azure Resource Manager, which shows no flexible credential's claimsMatchingExpression and is not known to list every flexible credential."},
		{"10-many-doors", "a3000000-0000-4000-8000-0000000000a3", "Nobody can sign in as this application through a federated identity credential: Microsoft listed none on it."},
	} {
		b, err := ReadAzureBundle(cases[c.bundle])
		if err != nil {
			t.Fatal(err)
		}
		at := slices.IndexFunc(b.Doors, func(d AzureDoor) bool { return d.ID == c.door })
		if at < 0 {
			t.Fatalf("%s holds no door %s", c.bundle, c.door)
		}
		if got := b.Doors[at].Answer(nil).Headline.Sentence; got != c.headline {
			t.Errorf("%s, %s:\n got %s\nwant %s", c.bundle, c.door, got, c.headline)
		}
	}
	partial := testBundle(t, func(b map[string]any) {
		firstApp(b)["credentials"] = credentialsOf("partial", "graph/beta", graphCredential)
		b["limits"] = []any{"GET graph.microsoft.com/beta/applications/{id}/federatedIdentityCredentials for " + testAppA + " was still paging after 2 pages; Microsoft allows at most 20 credentials on an application, so the collector stopped there"}
	})
	b, err := ReadAzureBundle(partial)
	if err != nil {
		t.Fatal(err)
	}
	want := `A named outsider can sign in as this application through these credentials; who else can is not known, since not every one of its credentials was read, as the collector says "GET graph.microsoft.com/beta/applications/{id}/federatedIdentityCredentials for ` + testAppA + ` was still paging after 2 pages; Microsoft allows at most 20 credentials on an application, so the collector stopped there".`
	a := b.Doors[0].Answer(nil)
	if got := a.Headline.Sentence; got != want {
		t.Errorf("a door read in part:\n got %s\nwant %s", got, want)
	}
	if fix := a.Grants[0].Populations[0].Way.Fix; fix.Status != fixUnproven || fix.Check != checkGrants || fix.Sentence != "No fix the engine can prove yet: not every credential of this application was read whole, so what deleting this one leaves is not known." {
		t.Errorf("a door read in part is given the fix %+v", fix)
	}
	whole, err := ReadAzureBundle(testBundle(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	if fix := whole.Doors[0].Answer(nil).Grants[0].Populations[0].Way.Fix; fix.Status != fixProven {
		t.Errorf("the same credential on a door read whole is not proven deleted: %+v", fix)
	}
}

// A door whose list was not read whole and held no credential is not one
// Microsoft listed none on: a credential not read could let anyone in. Its
// rings are written as those of a door not read whole that held
// credentials are, anyone at all not ruled out, so that its rings are never
// those of a door read whole; and a door read whole with no credential
// writes none, as a document with no credential does.
func TestADoorNotReadWholeWithNoCredentialRulesOutNoOne(t *testing.T) {
	for _, c := range []struct {
		status, readAt string
		door           func(map[string]any) map[string]any
	}{
		{"refused", readAtGraphBeta, secondApp},
		{"partial", readAtGraphBeta, secondApp},
		{"refused", readAtARMPreview, firstIdentity},
		{"partial", readAtARMPreview, firstIdentity},
		{"refused", readAtARMStable, firstIdentity},
		{"read", readAtARMStable, firstIdentity},
		{"read", readAtGraphBeta, secondApp},
	} {
		raw := testBundle(t, func(b map[string]any) { c.door(b)["credentials"] = credentialsOf(c.status, c.readAt) })
		b, err := ReadAzureBundle(raw)
		if err != nil {
			t.Fatal(err)
		}
		var answered int
		for _, d := range b.Doors {
			if d.Status != c.status || d.ReadAt != c.readAt || !bytes.Equal(d.Document, []byte("[]")) {
				continue
			}
			answered++
			a := d.Answer(nil)
			if !d.listed.incomplete() {
				if len(a.Rings) != 0 || !strings.HasPrefix(a.Headline.Sentence, "Nobody") {
					t.Errorf("%s at %s, read whole with none: %d rings, %q", c.status, c.readAt, len(a.Rings), a.Headline.Sentence)
				}
				continue
			}
			if len(a.Rings) != 5 || a.Rings[0].Place != "anyone" || a.Rings[0].State != "unknown" {
				t.Errorf("%s at %s, with no credential: the rings are %+v", c.status, c.readAt, a.Rings)
				continue
			}
			for _, r := range a.Rings[1:] {
				if r.State != "exact" || len(r.GrantNumbers) != 0 {
					t.Errorf("%s at %s, with no credential: the ring %s is %s with grants %v", c.status, c.readAt, r.Place, r.State, r.GrantNumbers)
				}
			}
			if !strings.HasPrefix(a.Headline.Sentence, "Who can sign in as this "+d.Noun()+" through federated identity credentials is not known: ") {
				t.Errorf("%s at %s, with no credential: the headline is %q", c.status, c.readAt, a.Headline.Sentence)
			}
		}
		if answered != 1 {
			t.Fatalf("%s at %s: %d doors with no credential answered", c.status, c.readAt, answered)
		}
	}
}

// A population placed as the reader's own carries the fix it has as a
// named outsider: on a door read whole, the deletion of its credential is
// proven, shutting out the same owner, whether or not that owner is
// declared.
func TestAPopulationOfYoursIsGivenTheOutsidersFix(t *testing.T) {
	b, err := ReadAzureBundle(testBundle(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	door := b.Doors[0]
	if door.ID != testAppA || door.listed.incomplete() {
		t.Fatalf("the first door is not testBundle's application read whole: %+v", door)
	}
	outsider := door.Answer(nil).Grants[0].Populations[0]
	yours := door.Answer([]byte("github:acme\n")).Grants[0].Populations[0]
	if outsider.Place != ring.Outsider.String() || yours.Place != ring.Yours.String() {
		t.Fatalf("the credential is placed %s alone and %s with acme declared", outsider.Place, yours.Place)
	}
	o, y := outsider.Way.Fix, yours.Way.Fix
	switch {
	case o.Status != fixProven:
		t.Fatalf("the outsider's fix is not proven: %+v", o)
	case y.Status != fixProven || y.Sentence != o.Sentence || y.Edit != nil:
		t.Errorf("the fix of a population of yours is %+v, where the outsider's is %+v", y, o)
	case y.ShutsOut == nil || y.ShutsOut.Sentence != o.ShutsOut.Sentence:
		t.Errorf("the fix of a population of yours shuts out %+v, where the outsider's shuts out %+v", y.ShutsOut, o.ShutsOut)
	}
}

// A limit line is a door's only when it names the door as the collector
// names one, " for <its ID> ": a line that holds the door's ID elsewhere,
// or the ID of another door that begins with it, is not the door's, and
// the door's headline neither quotes it nor takes it for the reason its
// credentials were not all read.
func TestALimitIsQuotedOnlyForTheDoorItNames(t *testing.T) {
	deploy, deployer := testIdentity(testSubA, "deploy"), testIdentity(testSubA, "deployer")
	paging := "GET management.azure.com/subscriptions/{subscriptionId}/resourceGroups/{resourceGroupName}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/{resourceName}/federatedIdentityCredentials for " + deployer + " was still paging after 5 pages, so the collector stopped there"
	twice := "GET management.azure.com/subscriptions/{subscriptionId}/providers/Microsoft.ManagedIdentity/userAssignedIdentities for " + testSubA + " answered the identity " + deploy + " more than once, so one of its answers is kept and the others are not"
	raw := testBundle(t, func(b map[string]any) {
		identity := func(id, name string) map[string]any {
			return map[string]any{"id": id, "name": name, "clientId": "c", "principalId": "p", "tenantId": testTenant,
				"credentials": credentialsOf("partial", readAtARMPreview, armCredential(id, "github-main"))}
		}
		identities := at(firstSubscription(b), "identities").(map[string]any)
		identities["status"], identities["items"] = "partial", []any{identity(deploy, "deploy"), identity(deployer, "deployer")}
		b["limits"] = []any{paging, twice}
	})
	bundle, err := ReadAzureBundle(raw)
	if err != nil {
		t.Fatal(err)
	}
	headlines := map[string]string{}
	for _, d := range bundle.Doors {
		headlines[d.ID] = d.Answer(nil).Headline.Sentence
	}
	if len(headlines) != 4 {
		t.Fatalf("%d doors answered; the bundle holds two applications and two identities", len(headlines))
	}
	switch got := headlines[deploy]; {
	case strings.Contains(got, "the collector says"):
		t.Errorf("the identity %s quotes a limit that does not name it: %s", deploy, got)
	case !strings.Contains(got, "not every one of its credentials was read, and the bundle does not say why"):
		t.Errorf("the identity %s is not said to have no reason in the bundle: %s", deploy, got)
	}
	if got := headlines[deployer]; !strings.Contains(got, "the collector says "+quote(paging)) || strings.Contains(got, quote(twice)) {
		t.Errorf("the identity %s does not quote its own limit alone: %s", deployer, got)
	}
}

// A managed identity whose credentials Resource Manager refused at its
// stable version, after the preview version was not served, was read at no
// version: its headline says they were not read, and why, and never that
// they were read at 2024-11-30, in the answer or in the findings.
func TestARefusedStableDoorIsNotSaidToBeRead(t *testing.T) {
	identity := testIdentity(testSubA, "deployer")
	raw := testBundle(t, func(b map[string]any) {
		firstIdentity(b)["credentials"] = credentialsOf("refused", readAtARMStable)
		b["refused"] = []any{map[string]any{"call": "GET management.azure.com federatedIdentityCredentials", "on": identity, "code": "AuthorizationFailed", "message": "no"}}
	})
	b, err := ReadAzureBundle(raw)
	if err != nil {
		t.Fatal(err)
	}
	at := slices.IndexFunc(b.Doors, func(d AzureDoor) bool { return d.ID == identity })
	if at < 0 || b.Doors[at].Status != listRefused || b.Doors[at].ReadAt != readAtARMStable {
		t.Fatalf("the bundle holds no identity refused at the stable version: %+v", b.Doors)
	}
	headline := b.Doors[at].Answer(nil).Headline
	want := `Who can sign in as this managed identity through federated identity credentials is not known: its credentials were not read, as the collector was refused "GET management.azure.com federatedIdentityCredentials" with AuthorizationFailed, "no".`
	if headline.Sentence != want || !slices.ContainsFunc(headline.Spans, func(s Span) bool { return s.Mark == "unknown" }) {
		t.Errorf("the headline is\n%s\nwant\n%s", headline.Sentence, want)
	}
	if f := AzureFindings(raw, nil, "e"); bytes.Contains(f, []byte("were read at api-version")) {
		t.Errorf("the findings say the refused credentials were read:\n%s", f)
	}
}

// TestAHostileBundleIsRefusedInWords: a bundle that is not one tenant's as
// the collector writes it is refused whole, in words naming what is wrong,
// and its findings are the format and the reason alone; and each refusal
// is for its own reason, since the bundle each starts from is read.
func TestAHostileBundleIsRefusedInWords(t *testing.T) {
	identity := testIdentity(testSubA, "deployer")
	set := func(member string, value any, in func(map[string]any) map[string]any) func(map[string]any) {
		return func(b map[string]any) { in(b)[member] = value }
	}
	drop := func(member string, in func(map[string]any) map[string]any) func(map[string]any) {
		return func(b map[string]any) { delete(in(b), member) }
	}
	root := func(b map[string]any) map[string]any { return b }
	apps := func(b map[string]any) map[string]any { return at(b, "applications").(map[string]any) }
	subs := func(b map[string]any) map[string]any { return at(b, "subscriptions").(map[string]any) }
	identities := func(b map[string]any) map[string]any { return at(firstSubscription(b), "identities").(map[string]any) }
	appCredentials := func(b map[string]any) map[string]any { return firstApp(b)["credentials"].(map[string]any) }
	identityCredentials := func(b map[string]any) map[string]any { return firstIdentity(b)["credentials"].(map[string]any) }
	armItem := func(edit string) func(map[string]any) {
		return func(b map[string]any) { identityCredentials(b)["items"] = []any{json.RawMessage(edit)} }
	}
	cases := []struct {
		name string
		raw  []byte
		edit func(map[string]any)
		says string
	}{
		{name: "past the bound", raw: append(bytes.Repeat([]byte(" "), MaxBundleBytes), "{}"...), says: "this file is larger than 64 MB, the most the engine reads of a bundle"},
		{name: "not JSON", raw: []byte("not json"), says: "this file is not a CloudArq bundle (invalid character 'o' in literal null (expecting 'u')); give the engine the file cloudarq-collect writes"},
		{name: "no format", edit: drop("format", root), says: "this file is not a CloudArq bundle: it names no format; give the engine the file cloudarq-collect writes"},
		{name: "another format", edit: set("format", "cloudarq.collect/v9", root), says: `this bundle's format is "cloudarq.collect/v9", and this engine reads cloudarq.collect/v1; if a newer cloudarq-collect wrote it, read it with a newer engine`},
		{name: "no provider", edit: drop("provider", root), says: "this bundle names no provider, and this engine reads bundles of AWS accounts, Entra tenants and Google Cloud projects"},
		{name: "another provider", edit: set("provider", "oci", root), says: `this bundle is of "oci", and this engine reads bundles of AWS accounts, Entra tenants and Google Cloud projects`},
		{name: "Google Cloud's", edit: set("provider", "gcp", root), says: `this bundle is of "gcp", and this engine reads bundles of AWS accounts, Entra tenants and Google Cloud projects`},
		{name: "AWS's", edit: set("provider", "aws", root), says: `this bundle is of "aws", and this engine reads bundles of AWS accounts, Entra tenants and Google Cloud projects`},
		{name: "a tenant that is no GUID", edit: set("tenant", "contoso.onmicrosoft.com", root), says: `this bundle's tenant "contoso.onmicrosoft.com" is not an Entra tenant ID, which is a GUID`},
		{name: "no applications", edit: drop("applications", root), says: `this bundle's list of applications says "", which is none of read, refused and partial, so this bundle is not as cloudarq-collect wrote it`},
		{name: "an applications status the collector does not write", edit: set("status", "done", apps), says: `this bundle's list of applications says "done", which is none of read, refused and partial`},
		{name: "applications without items", edit: drop("items", apps), says: "this bundle's list of applications holds no list of items, not even an empty one, so what it holds is not known"},
		{name: "applications items null", edit: set("items", nil, apps), says: "this bundle's list of applications holds no list of items"},
		{name: "applications refused and holding some", edit: set("status", "refused", apps), says: "this bundle's list of applications says refused and holds 2, so this bundle is not as cloudarq-collect wrote it"},
		{name: "subscriptions without items", edit: drop("items", subs), says: "this bundle's list of subscriptions holds no list of items"},
		{name: "a subscriptions status the collector does not write", edit: set("status", "READ", subs), says: `this bundle's list of subscriptions says "READ", which is none of read, refused and partial`},
		{name: "identities without a status", edit: drop("status", identities), says: `the list of user-assigned managed identities of subscription "` + testSubA + `" says "", which is none of read, refused and partial`},
		{name: "identities without items", edit: drop("items", identities), says: `the list of user-assigned managed identities of subscription "` + testSubA + `" holds no list of items`},
		{name: "an application ID that is no GUID", edit: set("id", "deploy", firstApp), says: `the application ID "deploy" is not a GUID, and the engine reads a bundle whose every application ID is one`},
		{name: "an application ID longer than a GUID", edit: set("id", testAppA+"0", firstApp), says: `the application ID "` + testAppA + `0" is not a GUID, and the engine reads a bundle whose every application ID is one`},
		{name: "an appId that is no GUID", edit: set("appId", "b1", firstApp), says: `the application "` + testAppA + `" has the appId "b1", which is not a GUID, and the engine reads a bundle whose every appId is one`},
		{name: "the same application twice", edit: set("id", strings.ToUpper(testAppA), secondApp), says: `the application "` + strings.ToUpper(testAppA) + `" appears twice in this bundle`},
		{name: "a subscription ID that is no GUID", edit: set("subscriptionId", "production", firstSubscription), says: `the subscription ID "production" is not a GUID, and the engine reads a bundle whose every subscription ID is one`},
		{name: "the same subscription twice", edit: func(b map[string]any) {
			subs(b)["items"] = append(subs(b)["items"].([]any), map[string]any{"subscriptionId": testSubA, "tenantId": testTenant, "displayName": "again", "identities": map[string]any{"status": "read", "items": []any{}}})
		}, says: `the subscription "` + testSubA + `" appears twice in this bundle`},
		{name: "an identity ID of another provider", edit: set("id", strings.Replace(identity, "Microsoft.ManagedIdentity", "Microsoft.Compute", 1), firstIdentity), says: `is not named by a user-assigned identity's resource ID, /subscriptions/{subscription}/resourceGroups/{group}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/{name}`},
		{name: "an identity ID with a segment too many", edit: set("id", identity+"/x", firstIdentity), says: `is not named by a user-assigned identity's resource ID`},
		{name: "an identity ID climbing out", edit: set("id", strings.Replace(identity, "/resourcegroups/ci/", "/resourcegroups/../", 1), firstIdentity), says: `is not named by a user-assigned identity's resource ID`},
		{name: "an identity in another subscription than its list's", edit: set("id", testIdentity(testSubB, "deployer"), firstIdentity), says: `the managed identity "` + testIdentity(testSubB, "deployer") + `" is listed in subscription ` + testSubA + ` and its ID names subscription "` + testSubB + `", so this bundle is not as cloudarq-collect wrote it`},
		{name: "the same identity twice", edit: func(b map[string]any) {
			again := map[string]any{"id": strings.ToUpper(identity), "name": "again", "credentials": credentialsOf("read", "arm/2025-01-31-preview")}
			identities(b)["items"] = append(identities(b)["items"].([]any), again)
		}, says: `the managed identity "` + strings.ToUpper(identity) + `" appears twice in this bundle`},
		{name: "an ARM credential of another identity", edit: armItem(armCredential(testIdentity(testSubA, "other"), "github-main")), says: `credential 1 of the managed identity "` + identity + `" has the id "` + testIdentity(testSubA, "other") + `/federatedIdentityCredentials/github-main", which is not one of that identity's credentials, so this bundle is not as cloudarq-collect wrote it`},
		{name: "an ARM credential under a credential", edit: armItem(armCredential(identity, "github-main/x")), says: `which is not one of that identity's credentials`},
		{name: "an ARM credential named by nothing", edit: armItem(armCredential(identity, "")), says: `which is not one of that identity's credentials`},
		{name: "an ARM credential with a second id elsewhere", edit: armItem(`{"id":"` + identity + `/federatedIdentityCredentials/a","ID":"/subscriptions/x","properties":{"issuer":"https://gitlab.com","subject":"x"}}`), says: `has the id "/subscriptions/x", which is not one of that identity's credentials`},
		{name: "an ARM credential naming no id", edit: armItem(`{"name":"a","properties":{"issuer":"https://gitlab.com","subject":"x"}}`), says: `credential 1 of the managed identity "` + identity + `" names no id, so whose it is is not known`},
		{name: "an ARM credential whose id is no string", edit: armItem(`{"id":7,"properties":{"issuer":"https://gitlab.com","subject":"x"}}`), says: `credential 1 of the managed identity "` + identity + `" writes an id that is not a string, so whose it is is not known`},
		{name: "an identity's ID with a space", edit: set("id", testIdentity(testSubA, "dep loyer"), firstIdentity), says: `the managed identity "` + testIdentity(testSubA, "dep loyer") + `" is not named by a user-assigned identity's resource ID`},
		{name: "an identity's group with a space", edit: set("id", strings.Replace(identity, "/ci/", "/c i/", 1), firstIdentity), says: `" is not named by a user-assigned identity's resource ID`},
		{name: "an identity's ID with a tab", edit: set("id", identity+"\t", firstIdentity), says: `\t" is not named by a user-assigned identity's resource ID`},
		{name: "an identity's ID with a delete", edit: set("id", identity+"\x7f", firstIdentity), says: `\x7f" is not named by a user-assigned identity's resource ID`},
		{name: "a credential's ID with a space", edit: armItem(armCredential(identity, "github main")), says: `has the id "` + identity + `/federatedIdentityCredentials/github main", which is not one of that identity's credentials`},
		{name: "a credential that is no object", edit: func(b map[string]any) { appCredentials(b)["items"] = []any{json.RawMessage(`"x"`)} }, says: `credential 1 of the application "` + testAppA + `" is not a JSON object, and a credential is one`},
		{name: "an identity's credential that is no object", edit: armItem(`[]`), says: `credential 1 of the managed identity "` + identity + `" is not a JSON object, and a credential is one`},
		{name: "credentials that are no list", edit: set("items", map[string]any{"value": []any{}}, appCredentials), says: `the credentials of the application "` + testAppA + `" are not a list, so this bundle is not as cloudarq-collect wrote it`},
		{name: "credentials without items", edit: drop("items", appCredentials), says: `the credentials of the application "` + testAppA + `" holds no list of items`},
		{name: "credentials items null", edit: set("items", nil, identityCredentials), says: `the credentials of the managed identity "` + identity + `" holds no list of items`},
		{name: "credentials refused and holding one", edit: set("status", "refused", appCredentials), says: `the credentials of the application "` + testAppA + `" says refused and holds 1`},
		{name: "a credentials status the collector does not write", edit: set("status", "ok", appCredentials), says: `the credentials of the application "` + testAppA + `" says "ok", which is none of read, refused and partial`},
		{name: "credentials read nowhere", edit: drop("read_at", appCredentials), says: `the credentials of the application "` + testAppA + `" say they were read at "", which is none of graph/beta, arm/2025-01-31-preview and arm/2024-11-30`},
		{name: "credentials read at Graph v1.0", edit: set("read_at", "graph/v1.0", appCredentials), says: `say they were read at "graph/v1.0", which is none of`},
		{name: "an application's credentials read at ARM", edit: set("read_at", "arm/2024-11-30", appCredentials), says: `the credentials of the application "` + testAppA + `" say they were read at arm/2024-11-30, and the collector reads an application's at graph/beta`},
		{name: "an identity's credentials read at Graph", edit: set("read_at", "graph/beta", identityCredentials), says: `the credentials of the managed identity "` + identity + `" say they were read at graph/beta, and the collector reads a managed identity's at arm/2025-01-31-preview or arm/2024-11-30`},
	}
	for _, c := range cases {
		raw := c.raw
		if raw == nil {
			raw = testBundle(t, c.edit)
		}
		_, err := ReadAzureBundle(raw)
		if err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: refused with %v; want it to say %q", c.name, err, c.says)
			continue
		}
		if strings.ContainsFunc(err.Error(), func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			t.Errorf("%s: the refusal holds a control character: %q", c.name, err)
		}
		var findings map[string]string
		if json.Unmarshal(AzureFindings(raw, nil, "e"), &findings) != nil || len(findings) != 2 || findings["format"] != FindingsFormat || findings["error"] != err.Error() {
			t.Errorf("%s: the findings of a bundle refused are %s", c.name, AzureFindings(raw, nil, "e"))
		}
	}
	// what the refusals start from is read, and so is an ARM credential
	// whose id differs from its identity's in ASCII case alone, as ARM's
	// IDs may
	for _, edit := range []func(map[string]any){nil, armItem(armCredential(strings.ToUpper(identity), "github-main"))} {
		if _, err := ReadAzureBundle(testBundle(t, edit)); err != nil {
			t.Fatalf("the bundle the refusals start from is refused: %v", err)
		}
	}
	t.Logf("%d hostile bundles, each refused for its own reason", len(cases))
}

// TestAListThatNamesANextPageIsNotReadWhole: a list that names a next page,
// as Graph and as Resource Manager name one, holds part of what Microsoft
// holds, whatever its status says, and so may one whose count is not the
// number of its items, or one that carries an annotation the reader does not
// know. The collector follows every next page and writes none of them, so
// such a bundle is refused, whichever list it is in, and no door of it is
// answered: credentials listed read, none of them and a page of them left
// unread are not a door nobody can sign in through.
func TestAListThatNamesANextPageIsNotReadWhole(t *testing.T) {
	bundle := func(edit func(map[string]any)) []byte {
		return testBundle(t, applyEach(
			principalsListed("read", testVendorOf("5a000000-0000-4000-8000-0000000000a1", "5b000000-0000-4000-8000-0000000000b1", nil)),
			func(b map[string]any) {
				s := firstSubscription(b)
				s["registration_definitions"] = map[string]any{"status": "read", "items": []any{}}
				s["registration_assignments"] = map[string]any{"status": "read", "items": []any{}}
				s["resource_groups"] = map[string]any{"status": "read", "items": []any{}}
			}, edit))
	}
	if _, err := ReadAzureBundle(bundle(func(map[string]any) {})); err != nil {
		t.Fatalf("the bundle every case starts from is refused: %v", err)
	}
	lists := []struct {
		path []any
		said string
		held int
	}{
		{[]any{"applications"}, "applications", 2},
		{[]any{"applications", "items", 0, "credentials"}, "applications.items[0].credentials", 1},
		{[]any{"applications", "items", 1, "credentials"}, "applications.items[1].credentials", 0},
		{[]any{"agent_identity_blueprints"}, "agent_identity_blueprints", 0},
		{[]any{"agent_identities"}, "agent_identities", 0},
		{[]any{"service_principals"}, "service_principals", 1},
		{[]any{"service_principals", "vendors", 0, "app_role_assignments"}, "service_principals.vendors[0].app_role_assignments", 1},
		{[]any{"service_principals", "vendors", 0, "oauth2_permission_grants"}, "service_principals.vendors[0].oauth2_permission_grants", 1},
		{[]any{"subscriptions"}, "subscriptions", 1},
		{[]any{"subscriptions", "items", 0, "identities"}, "subscriptions.items[0].identities", 1},
		{[]any{"subscriptions", "items", 0, "identities", "items", 0, "credentials"}, "subscriptions.items[0].identities.items[0].credentials", 1},
		{[]any{"subscriptions", "items", 0, "registration_definitions"}, "subscriptions.items[0].registration_definitions", 0},
		{[]any{"subscriptions", "items", 0, "registration_assignments"}, "subscriptions.items[0].registration_assignments", 0},
		{[]any{"subscriptions", "items", 0, "resource_groups"}, "subscriptions.items[0].resource_groups", 0},
	}
	with := func(path []any, name string, value any) []byte {
		return bundle(func(b map[string]any) { at(b, path...).(map[string]any)[name] = value })
	}
	tried := 0
	refusedAs := func(raw []byte, says string) {
		t.Helper()
		tried++
		b, err := ReadAzureBundle(raw)
		if err == nil || err.Error() != says {
			t.Errorf("refused with %v, %d doors; want %q", err, len(b.Doors), says)
		}
	}
	for _, l := range lists {
		for _, name := range []string{"nextLink", "@odata.nextLink", "@nextLink", "odata.nextLink", "items@odata.nextLink", "NextLink"} {
			refusedAs(with(l.path, name, "https://management.azure.com/next"),
				"the bundle's "+l.said+" names a next page in its member "+strconv.Quote(name)+": it holds part of a list, and what the rest holds is not known, so this bundle is not as cloudarq-collect wrote it")
		}
		for _, count := range []any{l.held + 1, strconv.Itoa(l.held), nil} {
			shown, _ := json.Marshal(count)
			refusedAs(with(l.path, "@odata.count", count),
				"the bundle's "+l.said+` writes "@odata.count" as `+string(shown)+" and holds "+strconv.Itoa(l.held)+": whether it holds the whole list is not known, so this bundle is not as cloudarq-collect wrote it")
		}
		refusedAs(with(l.path, "@odata.deltaLink", "https://graph.microsoft.com/beta/delta"),
			"the bundle's "+l.said+` holds the annotation "@odata.deltaLink", which the engine does not know: whether it holds the whole list is not known, so this bundle is not as cloudarq-collect wrote it`)
		for name, value := range map[string]any{"nextLink": nil, "@odata.nextLink": nil, "@odata.count": l.held, "@odata.context": "https://graph.microsoft.com/beta/$metadata"} {
			refusedAs(with(l.path, name, value),
				"the bundle's "+l.said+" holds the member "+strconv.Quote(name)+", which cloudarq-collect azure does not write, so this bundle is not as cloudarq-collect wrote it; if a newer cloudarq-collect wrote it, upgrade cloudarq and read it again")
		}
	}
	// A next page named outside its list is named all the same.
	for _, o := range []struct {
		path []any
		said string
		name string
	}{
		{nil, "top level", "applications@odata.nextLink"},
		{[]any{"applications", "items", 0}, "applications.items[0]", "credentials@odata.nextLink"},
		{[]any{"service_principals", "vendors", 0}, "service_principals.vendors[0]", "app_role_assignments@odata.nextLink"},
		{[]any{"subscriptions", "items", 0}, "subscriptions.items[0]", "nextLink"},
	} {
		refusedAs(with(o.path, o.name, "https://graph.microsoft.com/beta/next"),
			"the bundle's "+o.said+" names a next page in its member "+strconv.Quote(o.name)+": it holds part of a list, and what the rest holds is not known, so this bundle is not as cloudarq-collect wrote it")
	}
	if tried != len(lists)*14+4 {
		t.Errorf("%d bundles refused of %d", tried, len(lists)*14+4)
	}
}

// writtenAgain is obj as JSON with one member more at its end, name and the
// JSON value, even where obj already holds one of that name.
func writtenAgain(t testing.TB, obj any, name string, value string) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	quoted, err := json.Marshal(name)
	if err != nil {
		t.Fatal(err)
	}
	return json.RawMessage(string(raw[:len(raw)-1]) + "," + string(quoted) + ":" + value + "}")
}

// TestAMemberWrittenTwiceIsRefused: encoding/json takes the last of a
// member written twice, and matches a member's name in any case, so a
// bundle written so reads as whichever was written last: credentials read
// and then written empty are a door nobody can sign in through, and a list
// said partial and then read is read whole. Each object the reader uses,
// at every depth, is refused when it writes one of its members twice, or
// writes one under a name that differs from its own only by case, the
// Unicode letters that fold to an ASCII one among them, in words that name
// the object and the member; and a member the collector writes in no such
// object is refused by its name, with what to do where a newer collector
// wrote it.
func TestAMemberWrittenTwiceIsRefused(t *testing.T) {
	bundle := func(edit func(map[string]any)) []byte {
		return testBundle(t, applyEach(
			blueprintsListed("read", [2]string{"c1000000-0000-4000-8000-0000000000f1", "c2000000-0000-4000-8000-0000000000f2"}),
			agentIdentitiesListed("read", [2]string{"c3000000-0000-4000-8000-0000000000f3", "c2000000-0000-4000-8000-0000000000f2"}),
			principalsListed("read", testVendorOf("5a000000-0000-4000-8000-0000000000a1", "5b000000-0000-4000-8000-0000000000b1", nil)),
			func(b map[string]any) {
				b["refused"] = []any{map[string]any{"call": "GET elsewhere", "on": "", "code": "Forbidden", "message": "no"}}
			}, delegationsListed("read", "read", 1, "7e000000-0000-4000-8000-0000000000e7"), func(b map[string]any) {
				sub := firstSubscription(b)
				sub["managedByTenants"] = []any{map[string]any{"tenantId": "7e000000-0000-4000-8000-0000000000e7"}}
				definition := at(sub, "registration_definitions", "items", 0).(map[string]any)
				definition["authorizations"] = []any{map[string]any{"roleDefinitionId": "r", "delegatedRoleDefinitionIds": []any{}, "principal": 1}}
				definition["eligibleAuthorizations"] = []any{map[string]any{"roleDefinitionId": "r", "principal": 1, "multiFactorAuthProvider": nil, "maximumActivationDuration": nil, "approvers": 0}}
				at(sub, "resource_groups").(map[string]any)["items"] = []any{map[string]any{"id": "g", "registration_assignments": map[string]any{"status": "refused"}}}
				sub["role_definitions"] = []any{map[string]any{"id": "r", "status": "read", "roleName": "Reader"}}
			}, edit))
	}
	if _, err := ReadAzureBundle(bundle(func(map[string]any) {})); err != nil {
		t.Fatalf("the bundle every case starts from is refused: %v", err)
	}
	objects := []struct {
		path    []any
		said    string
		members []string
	}{
		{nil, "top level", []string{"format", "provider", "tenant", "collected_at", "collector", "applications", "agent_identity_blueprints", "agent_identities", "service_principals", "resource_principals", "subscriptions", "refused", "limits"}},
		{[]any{"applications"}, "applications", []string{"status", "items"}},
		{[]any{"applications", "items", 0}, "applications.items[0]", []string{"id", "appId", "displayName", "signInAudience", "credentials"}},
		{[]any{"applications", "items", 0, "credentials"}, "applications.items[0].credentials", []string{"status", "read_at", "items"}},
		{[]any{"agent_identity_blueprints"}, "agent_identity_blueprints", []string{"status", "items"}},
		{[]any{"agent_identity_blueprints", "items", 0}, "agent_identity_blueprints.items[0]", []string{"id", "appId"}},
		{[]any{"agent_identities"}, "agent_identities", []string{"status", "items"}},
		{[]any{"agent_identities", "items", 0}, "agent_identities.items[0]", []string{"id", "agentIdentityBlueprintId"}},
		{[]any{"service_principals"}, "service_principals", []string{"status", "counted", "vendors"}},
		{[]any{"service_principals", "counted"}, "service_principals.counted", []string{"this_tenant", "microsoft", "managed_identity", "legacy", "service_identity", "social_idp"}},
		{[]any{"service_principals", "vendors", 0}, "service_principals.vendors[0]", []string{"id", "appId", "displayName", "appOwnerOrganizationId", "servicePrincipalType", "verifiedPublisher", "app_role_assignments", "oauth2_permission_grants"}},
		{[]any{"service_principals", "vendors", 0, "verifiedPublisher"}, "service_principals.vendors[0].verifiedPublisher", []string{"displayName", "verifiedPublisherId"}},
		{[]any{"service_principals", "vendors", 0, "app_role_assignments"}, "service_principals.vendors[0].app_role_assignments", []string{"status", "items"}},
		{[]any{"service_principals", "vendors", 0, "app_role_assignments", "items", 0}, "service_principals.vendors[0].app_role_assignments.items[0]", []string{"id", "resourceId", "appRoleId"}},
		{[]any{"service_principals", "vendors", 0, "oauth2_permission_grants"}, "service_principals.vendors[0].oauth2_permission_grants", []string{"status", "items"}},
		{[]any{"service_principals", "vendors", 0, "oauth2_permission_grants", "items", 0}, "service_principals.vendors[0].oauth2_permission_grants.items[0]", []string{"consentType", "resourceId", "scope"}},
		{[]any{"resource_principals", 0}, "resource_principals[0]", []string{"id", "status", "appId", "displayName", "appRoles"}},
		{[]any{"resource_principals", 0, "appRoles", 0}, "resource_principals[0].appRoles[0]", []string{"id", "value"}},
		{[]any{"subscriptions"}, "subscriptions", []string{"status", "items"}},
		{[]any{"subscriptions", "items", 0}, "subscriptions.items[0]", []string{"subscriptionId", "tenantId", "displayName", "identities"}},
		{[]any{"subscriptions", "items", 0, "identities"}, "subscriptions.items[0].identities", []string{"status", "items"}},
		{[]any{"subscriptions", "items", 0, "identities", "items", 0}, "subscriptions.items[0].identities.items[0]", []string{"id", "name", "clientId", "principalId", "tenantId", "credentials"}},
		{[]any{"subscriptions", "items", 0, "identities", "items", 0, "credentials"}, "subscriptions.items[0].identities.items[0].credentials", []string{"status", "read_at", "items"}},
		{[]any{"refused", 0}, "refused[0]", []string{"call", "on", "code", "message"}},
		{[]any{"subscriptions", "items", 0, "managedByTenants", 0}, "subscriptions.items[0].managedByTenants[0]", []string{"tenantId"}},
		{[]any{"subscriptions", "items", 0, "registration_definitions", "items", 0}, "subscriptions.items[0].registration_definitions.items[0]", []string{"id", "managedByTenantId", "managedByTenantName", "authorizations", "eligibleAuthorizations"}},
		{[]any{"subscriptions", "items", 0, "registration_definitions", "items", 0, "authorizations", 0}, "subscriptions.items[0].registration_definitions.items[0].authorizations[0]", []string{"roleDefinitionId", "delegatedRoleDefinitionIds", "principal"}},
		{[]any{"subscriptions", "items", 0, "registration_definitions", "items", 0, "eligibleAuthorizations", 0}, "subscriptions.items[0].registration_definitions.items[0].eligibleAuthorizations[0]", []string{"roleDefinitionId", "principal", "multiFactorAuthProvider", "maximumActivationDuration", "approvers"}},
		{[]any{"subscriptions", "items", 0, "registration_assignments", "items", 0}, "subscriptions.items[0].registration_assignments.items[0]", []string{"id", "scope", "registrationDefinitionId"}},
		{[]any{"subscriptions", "items", 0, "resource_groups", "items", 0}, "subscriptions.items[0].resource_groups.items[0]", []string{"id", "registration_assignments"}},
		{[]any{"subscriptions", "items", 0, "resource_groups", "items", 0, "registration_assignments"}, "subscriptions.items[0].resource_groups.items[0].registration_assignments", []string{"status"}},
		{[]any{"subscriptions", "items", 0, "role_definitions", 0}, "subscriptions.items[0].role_definitions[0]", []string{"id", "status", "roleName"}},
	}
	// with is the bundle whose object at path writes name again as value,
	// or, with no value, as the bundle's own value of the member.
	with := func(path []any, member, name, value string) []byte {
		again := func(obj any) json.RawMessage {
			if value == "" {
				own, err := json.Marshal(at(obj, member))
				if err != nil {
					t.Fatal(err)
				}
				value = string(own)
			}
			return writtenAgain(t, obj, name, value)
		}
		if len(path) == 0 {
			var root map[string]any
			if err := json.Unmarshal(bundle(func(map[string]any) {}), &root); err != nil {
				t.Fatal(err)
			}
			return again(root)
		}
		return bundle(func(b map[string]any) {
			parent, last := at(b, path[:len(path)-1]...), path[len(path)-1]
			switch p := parent.(type) {
			case map[string]any:
				p[last.(string)] = again(p[last.(string)])
			case []any:
				p[last.(int)] = again(p[last.(int)])
			}
		})
	}
	refusedAs := func(why string, raw []byte, says string) {
		t.Helper()
		if _, err := ReadAzureBundle(raw); err == nil || err.Error() != says {
			t.Errorf("%s: refused with %v; want %q", why, err, says)
		}
	}
	tried := 0
	for _, o := range objects {
		for _, member := range o.members {
			refusedAs(o.said+" "+member+" twice", with(o.path, member, member, ""),
				"the bundle's "+o.said+" writes the member "+strconv.Quote(member)+" twice, and which of the two is meant is not known, so this bundle is not as cloudarq-collect wrote it")
			tried++
			for _, spelt := range []string{strings.ToUpper(member), strings.Replace(member, "s", "ſ", 1), strings.Replace(member, "k", "K", 1)} {
				if spelt == member {
					continue
				}
				refusedAs(o.said+" "+member+" as "+spelt, with(o.path, member, spelt, ""),
					"the bundle's "+o.said+" holds the member "+strconv.QuoteToASCII(spelt)+", which differs from "+strconv.Quote(member)+" only by case, so this bundle is not as cloudarq-collect wrote it")
				tried++
			}
		}
		for _, stranger := range []string{"x_unknown", "account", "serviceAccounts", "error"} {
			refusedAs(o.said+" "+stranger, with(o.path, "", stranger, "1"),
				"the bundle's "+o.said+" holds the member "+strconv.Quote(stranger)+", which cloudarq-collect azure does not write, so this bundle is not as cloudarq-collect wrote it; if a newer cloudarq-collect wrote it, upgrade cloudarq and read it again")
			tried++
		}
		refusedAs(o.said+" an unknown member twice", with(o.path, "", "x_unknown", `1,"x_unknown":2`),
			"the bundle's "+o.said+` writes the member "x_unknown" twice, and which of the two is meant is not known, so this bundle is not as cloudarq-collect wrote it`)
		tried++
	}

	// the three that read as something else: a second list of applications
	// that is empty, a second list of credentials that is empty, and a
	// partial list read whole by a second status
	for _, c := range []struct {
		why, says string
		raw       []byte
	}{
		{"applications again and empty", `the bundle's top level writes the member "applications" twice`, with(nil, "", "applications", `{"status":"read","items":[]}`)},
		{"credentials again and empty", `the bundle's applications.items[0] writes the member "credentials" twice`, with([]any{"applications", "items", 0}, "", "credentials", `{"status":"read","read_at":"graph/beta","items":[]}`)},
		{"partial and then read", `the bundle's applications holds the member "STATUS", which differs from "status" only by case`, with([]any{"applications"}, "", "STATUS", `"read"`)},
		{"read alone, in another case", `the bundle's applications holds the member "Status", which differs from "status" only by case`,
			bundle(func(b map[string]any) {
				delete(b["applications"].(map[string]any), "status")
				b["applications"].(map[string]any)["Status"] = "read"
			})},
	} {
		if _, err := ReadAzureBundle(c.raw); err == nil || !strings.HasPrefix(err.Error(), c.says) {
			t.Errorf("%s: refused with %v; want it to open %q", c.why, err, c.says)
		}
	}
	t.Logf("%d objects, %d members written again, each refused in its own words", len(objects), tried)
}

// TestAListReadBesideALineThatItWasNotIsRefused: the collector writes a
// refusal or a limit of a list's own call, on its own door, only beside a
// list it says is refused or partial, so a list said read beside one is a
// contradiction: read as it says, a door Microsoft refused whole would be a
// door nobody can sign in through. Every list the bundle holds is refused
// so, for a refusal and for a limit alike; a line on another door or
// another call, a line beside a partial list, and the depth bound's line,
// which is on the service principals' call and leaves their list read, are
// read.
func TestAListReadBesideALineThatItWasNotIsRefused(t *testing.T) {
	const vendor = "5a000000-0000-4000-8000-0000000000a1"
	identity := testIdentity(testSubA, "deployer")
	lines := func(refused []any, limits ...any) func(map[string]any) {
		return func(b map[string]any) {
			b["refused"] = append(b["refused"].([]any), refused...)
			b["limits"] = append(b["limits"].([]any), limits...)
		}
	}
	bundle := func(edits ...func(map[string]any)) []byte {
		return testBundle(t, applyEach(append([]func(map[string]any){
			principalsListed("read", testVendorOf(vendor, "5b000000-0000-4000-8000-0000000000b1", nil)),
		}, edits...)...))
	}
	refusal := func(call, on string) []any {
		return []any{map[string]any{"call": call, "on": on, "code": "Authorization_RequestDenied", "message": "no"}}
	}
	const armIdentities = "GET management.azure.com/subscriptions/{subscriptionId}/providers/Microsoft.ManagedIdentity/userAssignedIdentities"
	const armCredentials = "GET management.azure.com/subscriptions/{subscriptionId}/resourceGroups/{resourceGroupName}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/{resourceName}/federatedIdentityCredentials"
	const appCredentials = "GET graph.microsoft.com/beta/applications/{id}/federatedIdentityCredentials"
	lists := []struct {
		what, call, on string
		list           func(b map[string]any) map[string]any
	}{
		{"this bundle's list of applications", "GET graph.microsoft.com/v1.0/applications", "", func(b map[string]any) map[string]any { return at(b, "applications").(map[string]any) }},
		{"this bundle's list of agentIdentityBlueprint objects", callBlueprints, "", func(b map[string]any) map[string]any { return at(b, "agent_identity_blueprints").(map[string]any) }},
		{"this bundle's list of agentIdentity objects", callAgentIdentities, "", func(b map[string]any) map[string]any { return at(b, "agent_identities").(map[string]any) }},
		{"this bundle's list of service principals", callServicePrincipals, "", func(b map[string]any) map[string]any { return at(b, "service_principals").(map[string]any) }},
		{"this bundle's list of subscriptions", "GET management.azure.com/subscriptions", "", func(b map[string]any) map[string]any { return at(b, "subscriptions").(map[string]any) }},
		{`the list of user-assigned managed identities of subscription "` + testSubA + `"`, armIdentities, testSubA, func(b map[string]any) map[string]any { return at(firstSubscription(b), "identities").(map[string]any) }},
		{`the credentials of the application "` + testAppB + `"`, appCredentials, testAppB, func(b map[string]any) map[string]any { return secondApp(b)["credentials"].(map[string]any) }},
		{`the credentials of the application "` + testAppB + `"`, "GET graph.microsoft.com/beta/applications/{id}/microsoft.graph.agentIdentityBlueprint/federatedIdentityCredentials", testAppB, func(b map[string]any) map[string]any { return secondApp(b)["credentials"].(map[string]any) }},
		{`the credentials of the managed identity "` + identity + `"`, armCredentials, identity, func(b map[string]any) map[string]any { return firstIdentity(b)["credentials"].(map[string]any) }},
		{`the app role assignments of the service principal "` + vendor + `"`, callAppRoleAssignments, vendor, func(b map[string]any) map[string]any {
			return at(b, "service_principals", "vendors", 0, "app_role_assignments").(map[string]any)
		}},
		{`the delegated permission grants of the service principal "` + vendor + `"`, callPermissionGrants, vendor, func(b map[string]any) map[string]any {
			return at(b, "service_principals", "vendors", 0, "oauth2_permission_grants").(map[string]any)
		}},
		{`the app roles of the resource principal "` + testGraph + `"`, callServicePrincipal, testGraph, func(b map[string]any) map[string]any { return at(b, "resource_principals", 0).(map[string]any) }},
	}
	for _, l := range lists {
		limit := l.call + " was still paging after 20 pages, so the collector stopped there"
		if l.on != "" {
			limit = l.call + " for " + l.on + " was still paging after 20 pages, so the collector stopped there"
		}
		for _, c := range []struct {
			line string
			edit func(map[string]any)
			says string
		}{
			{"a refusal", lines(refusal(l.call, l.on)), l.what + " says read, and this bundle's refusals hold one of its own call, " + l.call + ": " + strconv.Quote(strings.Join(strings.Fields(l.call+" "+l.on+" Authorization_RequestDenied"), " ")) + ", so whether it was read is not known; this bundle is not as cloudarq-collect wrote it; if a newer cloudarq-collect wrote it, upgrade cloudarq and read it again"},
			{"a limit", lines(nil, limit), l.what + " says read, and this bundle's limits hold one of its own call, " + l.call + ": " + strconv.Quote(limit) + ", so whether it was read whole is not known; this bundle is not as cloudarq-collect wrote it; if a newer cloudarq-collect wrote it, upgrade cloudarq and read it again"},
		} {
			if _, err := ReadAzureBundle(bundle(c.edit)); err == nil || err.Error() != c.says {
				t.Errorf("%s said read beside %s is refused with %v; want %q", l.what, c.line, err, c.says)
			}
			partial := func(b map[string]any) { l.list(b)["status"] = "partial" }
			if _, err := ReadAzureBundle(bundle(c.edit, partial)); err != nil {
				t.Errorf("%s said partial beside %s is refused: %v", l.what, c.line, err)
			}
		}
		// the same lines on a door, a subscription or a principal the
		// bundle does not hold are no list's here, and neither is a line
		// whose call only begins as this one
		if l.on != "" {
			another := l.on[:len(l.on)-1] + "f"
			other := strings.Replace(limit, l.on, another, 1)
			if _, err := ReadAzureBundle(bundle(lines(refusal(l.call, another), other))); err != nil {
				t.Errorf("%s said read beside lines on another is refused: %v", l.what, err)
			}
		}
		// and a call the engine does not know, on a thing the list is of,
		// may be the list's
		if _, err := ReadAzureBundle(bundle(lines(refusal(l.call+"/x", l.on), strings.Replace(limit, l.call, l.call+"/x", 1)))); (err == nil) != (l.on == "") {
			t.Errorf("%s said read beside lines of another call is read with: %v", l.what, err)
		}
	}
	depth := callServicePrincipals + " answered 2 vendors' service principals, and the collector reads at most 1 in depth, so the app role assignments and delegated permission grants of the 1 from " +
		testVendorB + " on, in the order of their IDs, are not read"
	if _, err := ReadAzureBundle(bundle(lines(nil, depth))); err != nil {
		t.Errorf("a list of service principals said read beside the depth bound's line is refused: %v", err)
	}
	t.Logf("%d lists, each refused beside a refusal and beside a limit of its own", len(lists))
}

// A refusal's message and a limit are read through the strip, wherever the
// findings and the answers say them: a bundle an older collector wrote may
// still name the person who ran it.
func TestAPersonABundleNamesIsNeverSaid(t *testing.T) {
	raw := testBundle(t, func(b map[string]any) {
		secondApp(b)["credentials"] = credentialsOf("refused", "graph/beta")
		b["refused"] = []any{map[string]any{"call": "GET graph.microsoft.com/beta/applications/{id}/federatedIdentityCredentials", "on": testAppB, "code": "Authorization_RequestDenied",
			"message": "The client 'alice@contoso.com' with object id 'd2000000-0000-4000-8000-0000000000d2' does not have authorization."}}
		b["limits"] = []any{"GET x for " + testAppB + " was answered for bob_contoso.com#EXT#@contoso.onmicrosoft.com"}
	})
	b, err := ReadAzureBundle(raw)
	if err != nil {
		t.Fatal(err)
	}
	said := string(AzureFindings(raw, nil, "e"))
	for _, d := range b.Doors {
		said += d.Answer(nil).Text(Options{})
	}
	for _, person := range []string{"alice", "contoso.com", "d2000000-0000-4000-8000-0000000000d2", "bob_"} {
		if strings.Contains(said, person) {
			t.Errorf("the findings or an answer say %q:\n%s", person, said)
		}
	}
	if !strings.Contains(said, "The client (removed) with object id '(removed)' does not have authorization.") {
		t.Errorf("the refusal is not said without the person:\n%s", said)
	}
}

// Remark reads an answer back as a trust policy's and places its grants
// again with AWS's rows and words; it keeps nothing of what an Azure answer
// says of how its door was listed, and would re-mark a door not read whole,
// whose anyone at all is unknown, as one nothing outside the reader's
// company gets into. An Azure answer is of another version, so Remark
// declines every one, alone and as each door of a tenant's findings.
func TestRemarkDeclinesAnAzureAnswer(t *testing.T) {
	owners := []byte("github:acme\n")
	stable := testBundle(t, func(b map[string]any) {
		firstIdentity(b)["credentials"].(map[string]any)["read_at"] = readAtARMStable
	})
	var findings struct {
		Doors []struct {
			Door   string          `json:"door"`
			ID     string          `json:"id"`
			Answer json.RawMessage `json:"answer"`
		} `json:"doors"`
	}
	if err := json.Unmarshal(AzureFindings(stable, owners, "e"), &findings); err != nil {
		t.Fatal(err)
	}
	answers := map[string][]byte{"a document handed alone": AzureAnswerFor([]byte(graphCredential), owners).JSON()}
	for _, d := range findings.Doors {
		answers["the "+d.Door+" "+d.ID] = d.Answer
	}
	if len(answers) != 4 {
		t.Fatalf("%d answers to re-mark; the bundle holds three doors", len(answers))
	}
	for what, answer := range answers {
		if v := answerOf(t, answer).V; v == Version {
			t.Errorf("%s is an answer of version %d, the version Remark re-marks", what, v)
		}
		got := Remark(answer, owners, "e", "e")
		if d, declined := declinedOf(got); !declined || d.Declined != "answer" {
			t.Errorf("Remark re-marked %s:\n%s", what, got)
		}
	}
}

// The same bundle gives the same bytes, and a bundle holding the same doors
// in another order gives the same doors in the same order.
func TestTheSameDoorsGiveTheSameFindings(t *testing.T) {
	raw := testBundle(t, nil)
	if !bytes.Equal(AzureFindings(raw, nil, "e"), AzureFindings(raw, nil, "e")) {
		t.Fatal("one bundle read twice gives two findings")
	}
	reversed := testBundle(t, func(b map[string]any) {
		items := at(b, "applications", "items").([]any)
		slices.Reverse(items)
		other := map[string]any{"subscriptionId": testSubB, "tenantId": testTenant, "displayName": "other", "identities": map[string]any{"status": "read", "items": []any{}}}
		subs := at(b, "subscriptions").(map[string]any)
		subs["items"] = append([]any{other}, subs["items"].([]any)...)
	})
	forward := testBundle(t, func(b map[string]any) {
		other := map[string]any{"subscriptionId": testSubB, "tenantId": testTenant, "displayName": "other", "identities": map[string]any{"status": "read", "items": []any{}}}
		subs := at(b, "subscriptions").(map[string]any)
		subs["items"] = append(subs["items"].([]any), other)
	})
	var a, z struct {
		Subscriptions json.RawMessage `json:"subscriptions"`
		Doors         json.RawMessage `json:"doors"`
	}
	if json.Unmarshal(AzureFindings(reversed, nil, "e"), &a) != nil || json.Unmarshal(AzureFindings(forward, nil, "e"), &z) != nil {
		t.Fatal("the findings are not JSON")
	}
	if !bytes.Equal(a.Doors, z.Doors) || !bytes.Equal(a.Subscriptions, z.Subscriptions) {
		t.Fatalf("the same doors in another order are written otherwise:\n%s\n%s", a.Doors, z.Doors)
	}
}

// A managed identity is said to be elsewhere only when Azure Resource
// Manager places its subscription in another tenant than the bundle's,
// the two tenant IDs compared in any ASCII case, as Microsoft's GUIDs are;
// one whose subscription names no tenant is said to be not known to be the
// bundle's; and an application is never said to be elsewhere.
func TestOnlyAnIdentityOfAnotherTenantIsSaidToBeElsewhere(t *testing.T) {
	for _, c := range []struct{ tenant, says string }{
		{testTenant, ""},
		{strings.ToUpper(testTenant), ""},
		{"ffffffff-0000-4000-8000-000000000000", `This managed identity is in subscription "production" (` + testSubA + `), which Azure Resource Manager says is in tenant "ffffffff-0000-4000-8000-000000000000", not the tenant this bundle was read from.`},
		{"", `This managed identity is in subscription "production" (` + testSubA + `), for which Azure Resource Manager names no tenant, so whether it is in the tenant this bundle was read from is not known.`},
	} {
		b, err := ReadAzureBundle(testBundle(t, func(b map[string]any) { firstSubscription(b)["tenantId"] = c.tenant }))
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range b.Doors {
			want := c.says
			if d.Door != doorManagedIdentity {
				want = ""
			}
			if got := b.Elsewhere(d); got != want {
				t.Errorf("subscription tenant %q, the %s %s: %q, want %q", c.tenant, d.Noun(), d.ID, got, want)
			}
		}
	}
}

// The command hands a bundle to the reader of the provider it names, read
// before anything else of it.
func TestBundleProviderIsTheProviderTheBundleNames(t *testing.T) {
	for raw, want := range map[string]string{
		`{"provider":"aws"}`:                         "aws",
		`{"provider":"AWS"}`:                         "AWS",
		`{"format":"x","provider":"azure"}`:          "azure",
		`{"provider":"gcp","pages":[]}`:              "gcp",
		`{"format":"cloudarq.collect/v1"}`:           "",
		`{"provider":5}`:                             "",
		`not json`:                                   "",
		`[{"provider":"aws"}]`:                       "",
		`{"provider":"aws","account":"123456789012"`: "",
	} {
		if got := BundleProvider([]byte(raw)); got != want {
			t.Errorf("%s: %q, want %q", raw, got, want)
		}
	}
}

// azureValueAt maps where the findings write a value of a closed set to the
// field of azurebundle.go that lists the set.
var azureValueAt = map[string]string{
	".applications.status":                     "AzureBundle.Applications",
	".subscriptions.status":                    "AzureSubscriptions.Status",
	".subscriptions.items[].identities.status": "AzureSubscription.Identities",
	".doors[].door":                            "AzureDoor.Door",
	".doors[].credentials.status":              "AzureDoor.Status",
	".doors[].credentials.read_at":             "AzureDoor.ReadAt",
	".doors[].agent_identities.status":         "AzureAgentIdentities.Status",
	".service_principals.status":               "AzureServicePrincipals.Status",
	".doors[].app_role_assignments.status":     "AzureVendor.AppRoleAssignments",
	".doors[].oauth2_permission_grants.status": "AzureVendor.PermissionGrants",
}

// TestTheAzureFindingsValuesAreWritten: each member of the findings whose
// values are a closed set lists them beside its field, after "Values:";
// the list is the set the reader draws them from; every value the corpus
// and the generated bundles write is on it, and every value on it is
// written by one.
func TestTheAzureFindingsValuesAreWritten(t *testing.T) {
	statuses := []string{listRead, listRefused, listPartial}
	want := map[string][]string{
		"AzureBundle.Applications":       statuses,
		"AzureSubscriptions.Status":      statuses,
		"AzureSubscription.Identities":   statuses,
		"AzureDoor.Status":               statuses,
		"AzureDoor.Door":                 {doorApplication, doorBlueprint, doorManagedIdentity, doorVendor},
		"AzureDoor.ReadAt":               {readAtGraphBeta, readAtARMPreview, readAtARMStable},
		"AzureAgentIdentities.Status":    append(slices.Clone(statuses), listAbsent),
		"AzureServicePrincipals.Status":  append(slices.Clone(statuses), listAbsent),
		"AzureVendor.AppRoleAssignments": statuses,
		"AzureVendor.PermissionGrants":   statuses,
	}
	written := map[string][]string{}
	for _, file := range []string{"azurebundle.go", "azureblueprint.go", "azurevendor.go"} {
		f, err := parser.ParseFile(gotoken.NewFileSet(), file, nil, parser.ParseComments)
		if err != nil {
			t.Fatal(err)
		}
		inspectValues(f, written)
	}
	for field, values := range want {
		if !slices.Equal(slices.Sorted(slices.Values(written[field])), slices.Sorted(slices.Values(values))) {
			t.Errorf("%s writes the values %q; the reader draws them from %q", field, written[field], values)
		}
	}
	for field := range written {
		if _, ok := want[field]; !ok {
			t.Errorf("%s writes values beside it that no test holds to the reader's", field)
		}
	}
	samples := [][]byte{testBundle(t, func(b map[string]any) {
		firstApp(b)["credentials"] = credentialsOf("partial", "graph/beta", graphCredential)
		secondApp(b)["credentials"] = credentialsOf("refused", "graph/beta")
		firstIdentity(b)["credentials"].(map[string]any)["read_at"] = "arm/2024-11-30"
		at(b, "subscriptions").(map[string]any)["status"] = "partial"
		at(firstSubscription(b), "identities").(map[string]any)["status"] = "partial"
	}), testBundle(t, func(b map[string]any) {
		at(b, "applications").(map[string]any)["status"] = "refused"
		at(b, "applications").(map[string]any)["items"] = []any{}
		at(b, "subscriptions").(map[string]any)["status"] = "refused"
		at(b, "subscriptions").(map[string]any)["items"] = []any{}
	}), testBundle(t, func(b map[string]any) {
		at(firstSubscription(b), "identities").(map[string]any)["status"] = "refused"
		at(firstSubscription(b), "identities").(map[string]any)["items"] = []any{}
	}), testBundle(t, func(b map[string]any) {
		// a blueprint whose agentIdentity objects were read in part
		b["agent_identity_blueprints"] = map[string]any{"status": "read", "items": []any{map[string]any{"id": testAppA, "appId": "b1000000-0000-4000-8000-0000000000a1"}}}
		b["agent_identities"] = map[string]any{"status": "partial", "items": []any{}}
	}), testBundle(t, func(b map[string]any) {
		// a blueprint by its type, in a bundle that holds no list of
		// agentIdentity objects
		firstApp(b)["@odata.type"] = "#microsoft.graph.agentIdentityBlueprint"
		delete(b, "agent_identities")
	}), testBundle(t, principalsListed("partial", testVendorOf(testVendor, testVendorApp, func(v map[string]any) {
		// a vendor whose lists were refused and read in part
		v["app_role_assignments"] = map[string]any{"status": "refused", "items": []any{}}
		v["oauth2_permission_grants"].(map[string]any)["status"] = "partial"
	}))), testBundle(t, principalsListed("read", testVendorOf(testVendor, testVendorApp, func(v map[string]any) {
		v["app_role_assignments"].(map[string]any)["status"] = "partial"
		v["oauth2_permission_grants"] = map[string]any{"status": "refused", "items": []any{}}
	}))), testBundle(t, applyEach(principalsListed("refused"), func(b map[string]any) {
		b["service_principals"].(map[string]any)["counted"] = map[string]any{"this_tenant": 0, "microsoft": 0, "managed_identity": 0, "legacy": 0, "service_identity": 0, "social_idp": 0}
	})), testBundle(t, func(b map[string]any) {
		// a bundle that holds no list of service principals
		delete(b, "service_principals")
	})}
	for _, raw := range azureBundleCases(t) {
		samples = append(samples, raw)
	}
	met := map[string]map[string]bool{}
	for _, raw := range samples {
		var v any
		if err := json.Unmarshal(AzureFindings(raw, nil, "e"), &v); err != nil {
			t.Fatal(err)
		}
		valuesAt(v, "", func(path, value string) {
			field, ok := azureValueAt[path]
			if !ok {
				return
			}
			if !slices.Contains(written[field], value) {
				t.Errorf("%s holds %q, which the values written beside %s do not list", path, value, field)
			}
			if met[field] == nil {
				met[field] = map[string]bool{}
			}
			met[field][value] = true
		})
	}
	for field, values := range want {
		for _, v := range values {
			if !met[field][v] {
				t.Errorf("no sample writes %q at %s; its meaning went unexamined", v, field)
			}
		}
	}
}

// inspectValues reads, from one file of the schema's source, the values
// written beside each struct field after "Values:", by type and field.
func inspectValues(f *ast.File, written map[string][]string) {
	ast.Inspect(f, func(n ast.Node) bool {
		spec, ok := n.(*ast.TypeSpec)
		if !ok {
			return true
		}
		fields, ok := spec.Type.(*ast.StructType)
		if !ok {
			return false
		}
		for _, field := range fields.Fields.List {
			_, list, found := strings.Cut(strings.Join(strings.Fields(field.Doc.Text()), " "), "Values: ")
			if !found {
				continue
			}
			list = strings.TrimSuffix(list, ".")
			for _, name := range field.Names {
				written[spec.Name.Name+"."+name.Name] = strings.Split(list, ", ")
			}
		}
		return false
	})
}

// findingsMemberNames are the members the Azure findings write around the
// answers, which a consumer reads by name.
var findingsMemberNames = []string{
	"format", "provider", "tenant", "applications", "subscriptions", "status", "items", "id", "name", "tenantId",
	"identities", "collected_at", "collector", "engine", "bundle_sha256", "doors", "door", "appId", "signInAudience",
	"clientId", "principalId", "subscription", "credentials", "read_at", "document_sha256", "answer", "refused",
	"call", "on", "code", "message", "limits", "agent_identities", "ids", "reach", "service_principals", "counted",
	"this_tenant", "microsoft", "managed_identity", "legacy", "service_identity", "social_idp", "sentences",
	"appOwnerOrganizationId", "servicePrincipalType", "verifiedPublisher", "displayName", "verifiedPublisherId",
	"app_role_assignments", "oauth2_permission_grants",
}

// TestEveryAzureFindingsMemberNameMeansOneThing holds the findings of every
// bundle of the corpus, answers and all, to the rule the answers are held
// to: each member name holds one kind of value wherever it is written. The
// one name allowed two is refused, which the findings of an AWS account
// write too: the list of calls the collector was refused, beside an
// answer's listing of the grants that deny.
func TestEveryAzureFindingsMemberNameMeansOneThing(t *testing.T) {
	seen := map[string][]metAt{}
	for _, raw := range azureBundleCases(t) {
		for _, owners := range [][]byte{nil, []byte("github:acme\n")} {
			var v any
			if err := json.Unmarshal(AzureFindings(raw, owners, "e"), &v); err != nil {
				t.Fatal(err)
			}
			members(v, "", seen)
		}
	}
	allowed := map[string][]string{"refused": {"array of object", "object"}}
	for name, kinds := range sameNameAlready {
		allowed[name] = kinds
	}
	for name, met := range seen {
		var kinds []string
		for _, m := range met {
			if !slices.Contains(kinds, m.kind) {
				kinds = append(kinds, m.kind)
			}
		}
		slices.Sort(kinds)
		if want, ok := allowed[name]; ok {
			if len(kinds) > 1 && !slices.Equal(kinds, want) {
				t.Errorf("%q holds %v; it may hold %v", name, kinds, want)
			}
			continue
		}
		if len(kinds) > 1 {
			t.Errorf("%q means %d things in the findings: %v", name, len(kinds), kinds)
		}
	}
	for _, name := range findingsMemberNames {
		if len(seen[name]) == 0 {
			t.Errorf("no findings of the corpus write %q; its meaning went unexamined", name)
		}
	}
}

// FuzzReadAzureBundle: whatever the bytes, the reader returns rather than
// panics; its findings are JSON, and are the format and the reason alone
// when it refuses; and every door it reads is answered from bytes the file
// holds, a door not read whole never read as clean or as nobody.
func FuzzReadAzureBundle(f *testing.F) {
	for _, raw := range azureBundleCases(f) {
		f.Add(raw)
	}
	f.Add(testBundle(f, func(b map[string]any) {
		firstApp(b)["credentials"] = credentialsOf("partial", "graph/beta", graphCredential)
		b["limits"] = []any{"GET x for " + testAppA + " was still paging"}
	}))
	f.Add([]byte(`{"format":"cloudarq.collect/v1","provider":"azure","tenant":"` + testTenant + `","applications":{"status":"read","items":[]},"subscriptions":{"status":"read","items":[]}}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		b, err := ReadAzureBundle(raw)
		findings := AzureFindings(raw, nil, "e")
		if !json.Valid(findings) {
			t.Fatalf("the findings are not JSON: %s", findings)
		}
		if err != nil {
			var refusal map[string]string
			if json.Unmarshal(findings, &refusal) != nil || len(refusal) != 2 || refusal["error"] != err.Error() {
				t.Fatalf("the findings of a bundle refused are %s", findings)
			}
			return
		}
		for _, d := range b.Doors {
			if !bytes.Contains(raw, d.Document) {
				t.Fatalf("the %s %q is answered from bytes the file does not hold", d.Noun(), d.ID)
			}
			a := d.Answer(nil)
			// a vendor's door is never nobody, and rules out anyone at all
			// only where Graph names the tenant its application is
			// registered in
			if d.Door == doorVendor {
				if a.Error != "" || strings.HasPrefix(a.Headline.Sentence, "Nobody") || a.Rings[0].State != "unknown" && !d.Vendor.placedElsewhere() {
					t.Fatalf("a vendor's door reads %q", a.Headline.Sentence)
				}
				continue
			}
			if a.Error != "" || !d.listed.incomplete() {
				continue
			}
			if !slices.ContainsFunc(a.Headline.Spans, func(s Span) bool { return s.Mark == "unknown" }) || strings.HasPrefix(a.Headline.Sentence, "Nobody") {
				t.Fatalf("a door not read whole reads %q", a.Headline.Sentence)
			}
			if len(a.Rings) > 0 && a.Rings[0].State != "unknown" {
				t.Fatalf("a door not read whole rules out anyone at all: %s", a.Headline.Sentence)
			}
		}
	})
}

// TestManyDoorsAreReadInMemoryOfTheirSize: a bundle of five thousand
// applications, and one of five thousand managed identities, each door
// with a refusal and a limit line of its own, is read in memory that grows
// with the bundle: each door finds its refusals and limits in one look,
// never by reading every line of the bundle again for every door, which
// would grow with the doors times the lines. Each door still finds its own
// lines, and no other's.
func TestManyDoorsAreReadInMemoryOfTheirSize(t *testing.T) {
	const n = 5000
	paging := " was still paging after 20 pages; Microsoft allows at most 20 federated identity credentials on one door, so the collector stopped there"
	for _, c := range []struct {
		name string
		id   func(i int) string
		door func(i int, id string) map[string]any
		call string
		into func(b map[string]any, doors []any)
	}{
		{"applications", func(i int) string { return fmt.Sprintf("a1000000-0000-4000-8000-%012x", i) },
			func(i int, id string) map[string]any {
				return map[string]any{"id": id, "appId": fmt.Sprintf("b1000000-0000-4000-8000-%012x", i), "displayName": "deploy", "signInAudience": "AzureADMyOrg",
					"credentials": credentialsOf("partial", "graph/beta")}
			},
			"GET graph.microsoft.com/beta/applications/{id}/federatedIdentityCredentials",
			func(b map[string]any, doors []any) { b["applications"].(map[string]any)["items"] = doors }},
		{"managed identities", func(i int) string { return testIdentity(testSubA, fmt.Sprintf("n%05d", i)) },
			func(i int, id string) map[string]any {
				return map[string]any{"id": id, "name": fmt.Sprintf("n%05d", i), "clientId": fmt.Sprintf("c1000000-0000-4000-8000-%012x", i),
					"principalId": fmt.Sprintf("d1000000-0000-4000-8000-%012x", i), "tenantId": testTenant, "credentials": credentialsOf("partial", "arm/2025-01-31-preview")}
			},
			"GET management.azure.com/subscriptions/{subscriptionId}/resourceGroups/{resourceGroupName}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/{resourceName}/federatedIdentityCredentials",
			func(b map[string]any, doors []any) {
				firstSubscription(b)["identities"].(map[string]any)["items"] = doors
			}},
	} {
		t.Run(c.name, func(t *testing.T) {
			var doors, refused, limits []any
			for i := range n {
				id := c.id(i)
				doors = append(doors, c.door(i, id))
				refused = append(refused, map[string]any{"call": c.call, "on": id, "code": "Forbidden", "message": "denied on page 2"})
				limits = append(limits, c.call+" for "+id+paging)
			}
			raw := testBundle(t, func(b map[string]any) {
				c.into(b, doors)
				b["refused"], b["limits"] = refused, limits
			})
			runtime.GC()
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			b, err := ReadAzureBundle(raw)
			runtime.ReadMemStats(&after)
			if err != nil {
				t.Fatal(err)
			}
			if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 512<<20 {
				t.Errorf("reading a bundle of %d bytes holding %d doors allocated %d MB", len(raw), n, allocated>>20)
			}
			for _, i := range []int{0, n / 2, n - 1} {
				d := azureDoorOf(t, b, c.id(i))
				if len(d.listed.refused) != 1 || d.listed.refused[0].On != c.id(i) || !slices.Equal(d.listed.limits, []string{c.call + " for " + c.id(i) + paging}) {
					t.Errorf("door %d finds refused %+v and limits %q", i, d.listed.refused, d.listed.limits)
				}
			}
			t.Logf("%d bytes, %d doors read, %d MB allocated", len(raw), n, (after.TotalAlloc-before.TotalAlloc)>>20)
			runtime.KeepAlive(b)
		})
	}
}

// TestWhereEachIdentityIsTakesTimeOfTheBundle: where each managed identity's
// subscription is, asked of every door, takes time that grows as the bundle
// does. Found by reading every subscription for each, four times the
// subscriptions took sixteen times as long.
func TestWhereEachIdentityIsTakesTimeOfTheBundle(t *testing.T) {
	const tenant = "ffffffff-0000-4000-8000-000000000000"
	written := func(n int) AzureBundle {
		subscriptions := make([]any, 0, n)
		for i := range n {
			sub := fmt.Sprintf("51000000-0000-4000-8000-%012x", i)
			subscriptions = append(subscriptions, map[string]any{"subscriptionId": sub, "tenantId": tenant, "displayName": "s",
				"identities": map[string]any{"status": "read", "items": []any{map[string]any{"id": testIdentity(sub, "u"), "name": "u", "clientId": "c", "principalId": "p", "tenantId": testTenant,
					"credentials": map[string]any{"status": "read", "read_at": readAtARMPreview, "items": []any{}}}}}})
		}
		raw, err := json.Marshal(map[string]any{
			"format": "cloudarq.collect/v1", "provider": "azure", "tenant": testTenant, "collected_at": "2026-10-09T12:00:00Z", "collector": "cloudarq-collect dev",
			"applications":  map[string]any{"status": "read", "items": []any{}},
			"subscriptions": map[string]any{"status": "read", "items": subscriptions},
			"refused":       []any{}, "limits": []any{},
		})
		if err != nil {
			t.Fatal(err)
		}
		b, err := ReadAzureBundle(raw)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	fastest := func(n int) time.Duration {
		b := written(n)
		best := time.Hour
		for range 5 {
			said := 0
			start := time.Now()
			for _, d := range b.Doors {
				if strings.Contains(b.Elsewhere(d), "("+d.Subscription+"), which Azure Resource Manager says is in tenant") {
					said++
				}
			}
			best = min(best, time.Since(start))
			if said != n {
				t.Fatalf("%d of %d doors are said to be elsewhere", said, n)
			}
		}
		return best
	}
	one, four := fastest(2000), fastest(8000)
	if four > 9*one {
		t.Errorf("8,000 subscriptions took %s and 2,000 took %s, %.1f times as long", four.Round(time.Microsecond), one.Round(time.Microsecond), float64(four)/float64(one))
	}
	t.Logf("8,000 subscriptions took %s and 2,000 took %s", four.Round(time.Microsecond), one.Round(time.Microsecond))
}

// TestAVendorOfTheBundlesOwnTenantIsRefused: the collector counts a service
// principal whose application is registered in the tenant it reads, and
// never writes it as a vendor's, so a bundle that does is not as it wrote
// it: answered, the tenant would be a named outsider of its own.
func TestAVendorOfTheBundlesOwnTenantIsRefused(t *testing.T) {
	for _, tenant := range []string{testTenant, strings.ToUpper(testTenant)} {
		_, err := ReadAzureBundle(testBundle(t, principalsListed("read", testVendorOf(testVendor, testVendorApp, func(v map[string]any) { v["appOwnerOrganizationId"] = tenant }))))
		want := "the vendor's service principal \"" + testVendor + "\" is of an application registered in this bundle's own tenant"
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("a vendor registered in %s reads with %v, want %q", tenant, err, want)
		}
	}
}

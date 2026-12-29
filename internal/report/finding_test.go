package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"pgregory.net/rapid"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/ring"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// The rules a way in meets, read as a consumer reads them: through the
// JSON, each population's finding by the id of its rule, so that a build
// whose answer lacks the finding fails here on what a reader would see.

// The rule ids, spelt out rather than taken from the engine: an id is
// permanent, and a renamed one must fail here.
const (
	wantNoOwner       = "web-identity/no-owner"
	wantOwnerLeftOpen = "web-identity/owner-left-open"
	wantNoExternalID  = "aws-account/no-external-id"
	wantAnyAccount    = "aws-account/any-account"
	wantAnyRepository = "github/any-repository"
	wantAnyBranch     = "github/any-branch"
	wantBranchPattern = "github/branch-pattern"
)

// wantRules are the rules the engine names, each spelt out above.
var wantRules = []string{wantNoOwner, wantOwnerLeftOpen, wantNoExternalID, wantAnyAccount, wantAnyRepository, wantAnyBranch, wantBranchPattern}

// githubRules are the rules about GitHub's subject.
var githubRules = []string{wantAnyRepository, wantAnyBranch, wantBranchPattern}

// findingsAnswer is the part of an answer the rules are read from.
type findingsAnswer struct {
	Error  string `json:"error"`
	Grants []struct {
		Number      int `json:"number"`
		Populations []struct {
			State   string `json:"state"`
			Finding *struct {
				Rule string `json:"rule"`
			} `json:"finding"`
		} `json:"populations"`
	} `json:"grants"`
}

// populationRead is one population as the rules test reads it: its state,
// and the rule its finding names, "-" when it has no finding.
type populationRead struct{ state, rule string }

// rulesRead is every population of an answer by "grant/population", the
// grant by its number and the population by its index in the grant. A
// finding that names no rule reads as "(empty)", never as no finding.
func rulesRead(t *testing.T, answer []byte) map[string]populationRead {
	t.Helper()
	var a findingsAnswer
	if err := json.Unmarshal(answer, &a); err != nil {
		t.Fatalf("the answer is not JSON: %v\n%s", err, answer)
	}
	if a.Error != "" {
		t.Fatalf("the answer is a refusal: %s", a.Error)
	}
	read := map[string]populationRead{}
	for _, g := range a.Grants {
		for i, p := range g.Populations {
			r := populationRead{state: p.State, rule: "-"}
			if p.Finding != nil {
				r.rule = p.Finding.Rule
				if r.rule == "" {
					r.rule = "(empty)"
				}
			}
			read[strconv.Itoa(g.Number)+"/"+strconv.Itoa(i)] = r
		}
	}
	return read
}

// ringsRules is the rule each case of testdata/rings meets, read with the
// case's own declaration, by "grant/population"; every population not
// listed meets none.
var ringsRules = map[string]map[string]string{
	"01-branch-pin-and-owner-prefix":       {"2/0": wantOwnerLeftOpen},
	"02-owner-name-and-id":                 {"1/0": wantAnyRepository},
	"04-owner-name-legacy-form":            {"1/0": wantAnyRepository},
	"06-owner-id-after-a-wildcard":         {"1/0": wantNoOwner},
	"09-anyone-on-every-sts-action":        {"2/0": wantAnyAccount},
	"10-anyone-on-assume-role":             {"2/0": wantAnyAccount},
	"16-actor-is-not-a-tenant":             {"1/0": wantNoOwner},
	"18-external-id-under-any-aws-account": {"2/0": wantAnyAccount},
	"22-job-workflow-ref-subject":          {"1/0": wantNoOwner},
	"26-question-mark-in-the-owner":        {"1/0": wantOwnerLeftOpen},
	"30-union-with-one-open-member":        {"1/0": wantOwnerLeftOpen},
	"32-default-with-acme-declared":        {"2/0": wantOwnerLeftOpen},
	"33-declared-in-another-case":          {"2/0": wantOwnerLeftOpen},
	"34-aws-account":                       {"1/0": wantNoExternalID},
	"40-principal-arn-patterns":            {"4/0": wantNoExternalID},
	"41-union-of-owners":                   {"1/0": wantAnyRepository},
	"48-enterprise-claim-by-name":          {"1/0": wantNoOwner},
	"61-aws-account-near-miss-declared":    {"1/0": wantNoExternalID},
	"90-aws-account-answered-not-yours":    {"2/0": wantNoExternalID},
	"93-deny-for-every-person-but-one":     {"1/0": wantNoOwner},
	"94-seven-ways-into-one-role":          {"3/0": wantNoExternalID},
}

// ringsCaseCount is how many cases testdata/rings holds: a case added or
// lost changes what the rules were held over, and must be named above.
const ringsCaseCount = 97

// trustOne is a trust policy of one Allow statement: its principal, its
// action and its Condition, as JSON, with no Condition when it is "".
func trustOne(effect, principal, action, condition string) string {
	s := `{"Effect":` + strconv.Quote(effect) + `,"Principal":` + principal + `,"Action":` + strconv.Quote(action)
	if condition != "" {
		s += `,"Condition":` + condition
	}
	return `{"Version":"2012-10-17","Statement":[` + s + `}]}`
}

const (
	vendorRole   = `{"AWS":"arn:aws:iam::444455556666:role/vendor"}`
	vendorRoot   = `{"AWS":"arn:aws:iam::444455556666:root"}`
	anyAWS       = `{"AWS":"*"}`
	githubIssuer = `{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"}`
	githubAud    = `"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"`
)

// ruleFixtures are documents beside the corpus, each with the owners it is
// read with and every population it places: its state and the rule it
// meets, "-" for none. Each is a fact the rules rest on that the corpus
// does not show alone.
var ruleFixtures = []struct {
	name, document, owners string
	want                   map[string]populationRead
}{
	// A role of an account nobody declared, with no condition: the role is
	// named, and nothing it must send is asked of it.
	{"outside-role", trustOne("Allow", vendorRole, "sts:AssumeRole", ""), "",
		map[string]populationRead{"1/0": {"exact", wantNoExternalID}}},
	// StringLike "*" passes whatever external ID the caller sends: it asks
	// for none in particular, alone or beside a value in the same list.
	{"external-id-like-anything", trustOne("Allow", vendorRole, "sts:AssumeRole", `{"StringLike":{"sts:ExternalId":"*"}}`), "",
		map[string]populationRead{"1/0": {"exact", wantNoExternalID}}},
	{"external-id-like-anything-in-a-list", trustOne("Allow", vendorRoot, "sts:AssumeRole", `{"StringLike":{"sts:ExternalId":["vendor-abc","*"]}}`), "",
		map[string]populationRead{"1/0": {"exact", wantNoExternalID}}},
	// A value asked for, as a value, a pattern, or a literal "*", is an
	// external ID the caller must send.
	{"external-id-asked", trustOne("Allow", vendorRole, "sts:AssumeRole", `{"StringEquals":{"sts:ExternalId":"vendor-abc"}}`), "",
		map[string]populationRead{"1/0": {"exact", "-"}}},
	{"external-id-pattern", trustOne("Allow", vendorRole, "sts:AssumeRole", `{"StringLike":{"sts:ExternalId":"vendor-*"}}`), "",
		map[string]populationRead{"1/0": {"exact", "-"}}},
	{"external-id-equals-a-star", trustOne("Allow", vendorRoot, "sts:AssumeRole", `{"StringEquals":{"sts:ExternalId":"*"}}`), "",
		map[string]populationRead{"1/0": {"exact", "-"}}},
	{"external-id-like-anything-beside-a-value", trustOne("Allow", vendorRoot, "sts:AssumeRole", `{"StringLike":{"sts:ExternalId":"*"},"StringEquals":{"sts:ExternalId":"vendor-abc"}}`), "",
		map[string]populationRead{"1/0": {"exact", "-"}}},
	// A condition a caller meets by sending no external ID, or one of its
	// own choosing, asks for none in particular, though the engine does not
	// read it as a set of values: IfExists and ForAllValues pass when the
	// key is absent, and so do the operators that admit every value but
	// the ones they list; Null "true" passes only when it is absent, and
	// Null "false" whenever it holds any value.
	{"external-id-equals-if-exists", trustOne("Allow", vendorRole, "sts:AssumeRole", `{"StringEqualsIfExists":{"sts:ExternalId":"vendor-abc"}}`), "",
		map[string]populationRead{"1/0": {"exact", wantNoExternalID}}},
	{"external-id-like-if-exists", trustOne("Allow", vendorRoot, "sts:AssumeRole", `{"StringLikeIfExists":{"sts:ExternalId":"vendor-*"}}`), "",
		map[string]populationRead{"1/0": {"exact", wantNoExternalID}}},
	{"external-id-for-all-values", trustOne("Allow", vendorRole, "sts:AssumeRole", `{"ForAllValues:StringEquals":{"sts:ExternalId":"vendor-abc"}}`), "",
		map[string]populationRead{"1/0": {"exact", wantNoExternalID}}},
	{"external-id-not-equals", trustOne("Allow", vendorRoot, "sts:AssumeRole", `{"StringNotEquals":{"sts:ExternalId":"vendor-abc"}}`), "",
		map[string]populationRead{"1/0": {"exact", wantNoExternalID}}},
	{"external-id-not-like", trustOne("Allow", vendorRole, "sts:AssumeRole", `{"StringNotLike":{"sts:ExternalId":"vendor-*"}}`), "",
		map[string]populationRead{"1/0": {"exact", wantNoExternalID}}},
	{"external-id-not-equals-ignore-case", trustOne("Allow", vendorRoot, "sts:AssumeRole", `{"StringNotEqualsIgnoreCase":{"sts:ExternalId":"vendor-abc"}}`), "",
		map[string]populationRead{"1/0": {"exact", wantNoExternalID}}},
	{"external-id-null-true", trustOne("Allow", vendorRole, "sts:AssumeRole", `{"Null":{"sts:ExternalId":"true"}}`), "",
		map[string]populationRead{"1/0": {"exact", wantNoExternalID}}},
	{"external-id-null-false", trustOne("Allow", vendorRoot, "sts:AssumeRole", `{"Null":{"sts:ExternalId":"false"}}`), "",
		map[string]populationRead{"1/0": {"exact", wantNoExternalID}}},
	{"external-id-like-anything-beside-not-equals", trustOne("Allow", vendorRoot, "sts:AssumeRole", `{"StringLike":{"sts:ExternalId":"*"},"StringNotEquals":{"sts:ExternalId":"vendor-abc"}}`), "",
		map[string]populationRead{"1/0": {"exact", wantNoExternalID}}},
	// Beside a value asked for, such a condition takes nothing from it.
	{"external-id-if-exists-beside-a-value", trustOne("Allow", vendorRoot, "sts:AssumeRole", `{"StringEqualsIfExists":{"sts:ExternalId":"vendor-abc"},"StringEquals":{"sts:ExternalId":"vendor-abc"}}`), "",
		map[string]populationRead{"1/0": {"exact", "-"}}},
	{"external-id-null-false-beside-a-value", trustOne("Allow", vendorRole, "sts:AssumeRole", `{"Null":{"sts:ExternalId":"false"},"StringEquals":{"sts:ExternalId":"vendor-abc"}}`), "",
		map[string]populationRead{"1/0": {"exact", "-"}}},
	// A condition on the external ID the engine does not read may ask for
	// one, so the population, placed exactly by its account, meets no rule.
	{"external-id-not-read", trustOne("Allow", vendorRoot, "sts:AssumeRole", `{"StringEqualsIgnoreCase":{"sts:ExternalId":"vendor-abc"}}`), "",
		map[string]populationRead{"1/0": {"exact", "-"}}},
	{"external-id-for-any-value", trustOne("Allow", vendorRole, "sts:AssumeRole", `{"ForAnyValue:StringEquals":{"sts:ExternalId":"vendor-abc"}}`), "",
		map[string]populationRead{"1/0": {"exact", "-"}}},
	{"external-id-null-of-neither-polarity", trustOne("Allow", vendorRoot, "sts:AssumeRole", `{"Null":{"sts:ExternalId":"maybe"}}`), "",
		map[string]populationRead{"1/0": {"exact", "-"}}},
	{"external-id-like-anything-beside-one-not-read", trustOne("Allow", vendorRoot, "sts:AssumeRole", `{"StringLike":{"sts:ExternalId":"*"},"StringEqualsIgnoreCase":{"sts:ExternalId":"vendor-abc"}}`), "",
		map[string]populationRead{"1/0": {"exact", "-"}}},
	{"external-id-like-no-value", trustOne("Allow", vendorRoot, "sts:AssumeRole", `{"StringLike":{"sts:ExternalId":[]}}`), "",
		map[string]populationRead{"1/0": {"exact", "-"}}},
	{"external-id-key-beyond-ascii", trustOne("Allow", vendorRoot, "sts:AssumeRole", `{"StringEquals":{"\u017fts:ExternalId":"vendor-abc"}}`), "",
		map[string]populationRead{"1/0": {"exact", "-"}}},
	// The account named by a condition under "*" is named all the same.
	{"account-in-a-condition", trustOne("Allow", anyAWS, "sts:AssumeRole", `{"StringEquals":{"aws:PrincipalAccount":"444455556666"}}`), "",
		map[string]populationRead{"1/0": {"unknown", "-"}, "2/0": {"exact", wantNoExternalID}}},
	// The account declared is the reader's own, and no outsider, so no
	// rule fires; who can assume its role is not read, so the population
	// is not known.
	{"account-declared", trustOne("Allow", vendorRole, "sts:AssumeRole", ""), "aws:444455556666\n",
		map[string]populationRead{"1/0": {"unknown", "-"}}},
	// Every AWS account, read exactly and not: a key of the request the
	// engine does not read may narrow it.
	{"any-account", trustOne("Allow", anyAWS, "sts:AssumeRole", ""), "",
		map[string]populationRead{"1/0": {"unknown", "-"}, "2/0": {"exact", wantAnyAccount}}},
	{"any-account-request-key-not-read", trustOne("Allow", anyAWS, "sts:AssumeRole", `{"IpAddress":{"aws:SourceIp":"203.0.113.0/24"}}`), "",
		map[string]populationRead{"1/0": {"unknown", "-"}, "2/0": {"unknown", "-"}}},
	// An external ID no particular value of which is asked narrows nobody
	// it names, and leaves every AWS account placed exactly, as "?*" does;
	// one asked in a way the engine does not read may still narrow it.
	{"any-account-external-id-like-anything", trustOne("Allow", anyAWS, "sts:AssumeRole", `{"StringLike":{"sts:ExternalId":"*"}}`), "",
		map[string]populationRead{"1/0": {"unknown", "-"}, "2/0": {"exact", wantAnyAccount}}},
	{"any-account-external-id-of-wildcards-alone", trustOne("Allow", anyAWS, "sts:AssumeRole", `{"StringLike":{"sts:ExternalId":"?*"}}`), "",
		map[string]populationRead{"1/0": {"unknown", "-"}, "2/0": {"exact", wantAnyAccount}}},
	{"any-account-external-id-equals-if-exists", trustOne("Allow", anyAWS, "sts:AssumeRole", `{"StringEqualsIfExists":{"sts:ExternalId":"vendor-abc"}}`), "",
		map[string]populationRead{"1/0": {"unknown", "-"}, "2/0": {"exact", wantAnyAccount}}},
	{"any-account-external-id-null-true", trustOne("Allow", anyAWS, "sts:AssumeRole", `{"Null":{"sts:ExternalId":"true"}}`), "",
		map[string]populationRead{"1/0": {"unknown", "-"}, "2/0": {"exact", wantAnyAccount}}},
	{"any-account-external-id-not-read", trustOne("Allow", anyAWS, "sts:AssumeRole", `{"StringEqualsIgnoreCase":{"sts:ExternalId":"vendor-abc"}}`), "",
		map[string]populationRead{"1/0": {"unknown", "-"}, "2/0": {"unknown", "-"}}},
	// GitHub with no subject at all: anyone on GitHub.
	{"github-no-subject", trustOne("Allow", githubIssuer, "sts:AssumeRoleWithWebIdentity", `{"StringEquals":{`+githubAud+`}}`), "",
		map[string]populationRead{"1/0": {"exact", wantNoOwner}}},
	// An effect the engine could not read is placed as possibly Allow, and
	// never exactly.
	{"github-effect-not-read", trustOne("allow", githubIssuer, "sts:AssumeRoleWithWebIdentity", `{"StringEquals":{`+githubAud+`}}`), "",
		map[string]populationRead{"1/0": {"unknown", "-"}}},
	{"outside-account-effect-not-read", trustOne("allow", vendorRoot, "sts:AssumeRole", ""), "",
		map[string]populationRead{"1/0": {"unknown", "-"}}},
	// GitHub, one repository's every branch, and a branch pattern of it:
	// each is placed exactly with the owner it names, and meets its rule.
	{"github-any-branch", githubLike(`"repo:acme/app:ref:refs/heads/*"`), "",
		map[string]populationRead{"1/0": {"exact", wantAnyBranch}}},
	{"github-branch-pattern", githubLike(`"repo:acme/app:ref:refs/heads/release/*"`), "github:acme\n",
		map[string]populationRead{"1/0": {"exact", wantBranchPattern}}},
}

// TestRulesOverRings: over every case of testdata/rings, read with its own
// declaration, and the fixtures above, each rule fires on exactly the
// populations named, and on no population whose state is not exact.
func TestRulesOverRings(t *testing.T) {
	names := ringsCases(t)
	if len(names) != ringsCaseCount {
		t.Fatalf("%d cases under %s; the rules are named for %d", len(names), ringsDir, ringsCaseCount)
	}
	fired := map[string]int{}
	var populations, unknown int
	tally := func(where string, read map[string]populationRead) {
		for key, p := range read {
			populations++
			if p.state != "exact" {
				unknown++
				if p.rule != "-" {
					t.Errorf("%s population %s is %s and meets %s; only an exact population meets a rule", where, key, p.state, p.rule)
				}
			}
			if p.rule != "-" {
				fired[p.rule]++
			}
		}
	}
	for _, name := range names {
		doc, owners := ringsCase(t, name)
		read := rulesRead(t, AdmitsFor(doc, owners))
		tally(name, read)
		want := ringsRules[name]
		for _, key := range slices.Sorted(maps.Keys(read)) {
			rule, ok := want[key]
			if !ok {
				rule = "-"
			}
			if read[key].rule != rule {
				t.Errorf("%s population %s meets %s, want %s", name, key, read[key].rule, rule)
			}
		}
		for key := range want {
			if _, ok := read[key]; !ok {
				t.Errorf("%s has no population %s", name, key)
			}
		}
	}
	for name := range ringsRules {
		if !slices.Contains(names, name) {
			t.Errorf("%s is named for a rule and is no case under %s", name, ringsDir)
		}
	}
	for _, f := range ruleFixtures {
		read := rulesRead(t, AdmitsFor([]byte(f.document), []byte(f.owners)))
		tally(f.name, read)
		if !maps.Equal(read, f.want) {
			t.Errorf("%s: populations %v, want %v", f.name, read, f.want)
		}
	}
	for _, rule := range wantRules {
		if fired[rule] == 0 {
			t.Errorf("%s fired nowhere", rule)
		}
	}
	if extra := slices.DeleteFunc(slices.Collect(maps.Keys(fired)), func(r string) bool {
		return slices.Contains(wantRules, r)
	}); len(extra) > 0 {
		t.Errorf("rules fired that are not among those named: %v", extra)
	}
	if unknown == 0 {
		t.Fatal("no population read was unknown; that no rule fires on one went unexamined")
	}
	if !t.Failed() {
		t.Logf("%d cases and %d fixtures: %d populations, %d not exact; fired %v", len(names), len(ruleFixtures), populations, unknown, fired)
	}
}

// TestRulesFollowWhoIsYours: an outside account becomes the reader's when
// declared, or when a scan recognises it as the account it read, and then
// meets no rule; an answer marked again with the declaration withdrawn
// meets it again, as the answer read afresh does. Who can act as the
// principals of an account of the reader's is not read, so once theirs the
// population is not known, and still meets no rule.
func TestRulesFollowWhoIsYours(t *testing.T) {
	doc := []byte(trustOne("Allow", vendorRoot, "sts:AssumeRole", ""))
	for _, c := range []struct {
		name        string
		answer      []byte
		state, want string
	}{
		{"read with no owner", AdmitsFor(doc, nil), "exact", wantNoExternalID},
		{"read with the account declared", AdmitsFor(doc, []byte("aws:444455556666\n")), "unknown", "-"},
		{"declared, then withdrawn", remarkNow(AdmitsFor(doc, []byte("aws:444455556666\n")), ""), "exact", wantNoExternalID},
		{"read with no owner, then declared", remarkNow(AdmitsFor(doc, nil), "aws:444455556666\n"), "unknown", "-"},
	} {
		if got := rulesRead(t, c.answer)["1/0"]; got.state != c.state || got.rule != c.want {
			t.Errorf("%s: %+v, want %s and %s", c.name, got, c.state, c.want)
		}
	}
	bundle := bundleOf(t, nil, testRole{"own", ownAccountTrust}, testRole{"stranger", strangerTrust})
	want := map[string]populationRead{"own": {"unknown", "-"}, "stranger": {"exact", wantNoExternalID}}
	f := findingsOf(t, bundle, "")
	if len(f.Roles) != len(want) {
		t.Fatalf("%d roles, want %d", len(f.Roles), len(want))
	}
	for _, role := range f.Roles {
		got := rulesRead(t, role.Answer)["1/0"]
		if got.state != want[role.Name].state || got.rule != want[role.Name].rule {
			t.Errorf("the role %s: %+v, want %+v", role.Name, got, want[role.Name])
		}
	}
	if !strings.Contains(string(f.Roles[0].Answer)+string(f.Roles[1].Answer), `"recognised":true`) {
		t.Error("no owner was recognised; the account the scan read went unexamined")
	}
}

// githubSubject is a trust policy of one statement admitting GitHub's
// tokens for the audience AWS asks for, whose subject is like subject.
func githubSubject(subject string) string {
	return trustOne("Allow", githubIssuer, "sts:AssumeRoleWithWebIdentity", `{"StringEquals":{`+githubAud+`},"StringLike":{"token.actions.githubusercontent.com:sub":`+subject+`}}`)
}

// githubLike is githubSubject, its subject given as JSON, made by a JSON
// encoder from the value that JSON decodes to, so that a subject written
// wrong fails here rather than reaching the policy spliced by hand.
func githubLike(subject string) string {
	var v any
	if err := json.Unmarshal([]byte(subject), &v); err != nil {
		panic(fmt.Sprintf("the subject %s is not JSON: %v", subject, err))
	}
	return githubPolicy(githubCondition{"StringEquals": {githubKey + "aud": "sts.amazonaws.com"}, "StringLike": {githubKey + "sub": v}})
}

// githubKey is what every key of GitHub's claims begins with in a
// condition.
const githubKey = "token.actions.githubusercontent.com:"

// githubCondition is a statement's Condition: each operator, and the
// value of each key under it.
type githubCondition map[string]map[string]any

// githubStatement is one Allow statement admitting GitHub's tokens, with
// a Sid where sid is not "".
func githubStatement(sid string, condition githubCondition) map[string]any {
	s := map[string]any{
		"Effect":    "Allow",
		"Principal": map[string]any{"Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},
		"Action":    "sts:AssumeRoleWithWebIdentity",
		"Condition": condition,
	}
	if sid != "" {
		s["Sid"] = sid
	}
	return s
}

// githubPolicy is a trust policy of one statement for each condition,
// written by encoding/json.
func githubPolicy(conditions ...githubCondition) string {
	var statements []any
	for _, c := range conditions {
		statements = append(statements, githubStatement("", c))
	}
	raw, err := json.Marshal(map[string]any{"Version": "2012-10-17", "Statement": statements})
	if err != nil {
		panic(err)
	}
	return string(raw)
}

// TestOwnerLeftOpen: a subject that writes the start of an owner's name and
// leaves the rest to a wildcard, "*" or "?", admits whoever registers a
// name that begins with it, and meets the rule that says so rather than
// the one for a subject that names no owner at all; so does a list of
// patterns each writing a start, the same or another. A subject that
// closes the owner's name pins that owner, and meets neither: it meets the
// rule about every repository of that owner.
func TestOwnerLeftOpen(t *testing.T) {
	for _, c := range []struct {
		subject string
		want    populationRead
	}{
		{`"repo:acme*"`, populationRead{"exact", wantOwnerLeftOpen}},
		{`"repo:acm?/x"`, populationRead{"exact", wantOwnerLeftOpen}},
		{`["repo:acme*","repo:acme/x"]`, populationRead{"exact", wantOwnerLeftOpen}},
		{`"repo:acme/*"`, populationRead{"exact", wantAnyRepository}},
		{`"repo:*"`, populationRead{"exact", wantNoOwner}},
		{`["repo:acme*","repo:*"]`, populationRead{"exact", wantNoOwner}},
		{`"repo:acme*:ref:refs/heads/main"`, populationRead{"exact", wantOwnerLeftOpen}},
		{`["repo:acme*","repo:beta*"]`, populationRead{"exact", wantOwnerLeftOpen}},
		{`["repo:acme*","repo:acmex*"]`, populationRead{"exact", wantOwnerLeftOpen}},
		{`["repo:acme*","repo:beta/x","repo:gamm?/*"]`, populationRead{"exact", wantOwnerLeftOpen}},
	} {
		if got := rulesRead(t, AdmitsFor([]byte(githubSubject(c.subject)), nil))["1/0"]; got != c.want {
			t.Errorf("subject %s: %+v, want %+v", c.subject, got, c.want)
		}
	}
}

// TestExternalIDOfWildcardsAlone: a StringLike pattern on sts:ExternalId
// written of wildcards alone, "?*", "*?" or "??*", matches whatever value
// of some length the caller chooses to send, so it asks for no external ID
// in particular, as "*" does; one such pattern in a list is enough. A
// pattern holding any other character is an external ID the caller must
// know, and asks for one.
func TestExternalIDOfWildcardsAlone(t *testing.T) {
	for _, c := range []struct {
		root      bool
		condition string
		want      string
	}{
		{false, `{"StringLike":{"sts:ExternalId":"?*"}}`, wantNoExternalID},
		{true, `{"StringLike":{"sts:ExternalId":"*?"}}`, wantNoExternalID},
		{false, `{"StringLike":{"sts:ExternalId":"??*"}}`, wantNoExternalID},
		{true, `{"StringLike":{"sts:ExternalId":["vendor-abc","?*"]}}`, wantNoExternalID},
		{false, `{"StringLike":{"sts:ExternalId":"abc*"}}`, "-"},
		{true, `{"StringLike":{"sts:ExternalId":"?abc"}}`, "-"},
		{false, `{"StringLike":{"sts:ExternalId":"?*"},"StringEquals":{"sts:ExternalId":"vendor-abc"}}`, "-"},
	} {
		principal := vendorRole
		if c.root {
			principal = vendorRoot
		}
		got := rulesRead(t, AdmitsFor([]byte(trustOne("Allow", principal, "sts:AssumeRole", c.condition)), nil))["1/0"]
		if got != (populationRead{"exact", c.want}) {
			t.Errorf("%s under %s: %+v, want exact and %s", c.condition, principal, got, c.want)
		}
	}
}

// rulesByOwner is the rule each population of an Allow grant meets, by the
// one owner it is pinned to, "-" when it meets none.
func rulesByOwner(t *testing.T, answer []byte) map[string]string {
	t.Helper()
	var a struct {
		Grants []struct {
			Effect      string `json:"effect"`
			Populations []struct {
				Owners []struct {
					Value string `json:"value"`
				} `json:"owners"`
				Finding *struct {
					Rule string `json:"rule"`
				} `json:"finding"`
			} `json:"populations"`
		} `json:"grants"`
	}
	if err := json.Unmarshal(answer, &a); err != nil {
		t.Fatalf("the answer is not JSON: %v\n%s", err, answer)
	}
	read := map[string]string{}
	for _, g := range a.Grants {
		for _, p := range g.Populations {
			if g.Effect != "Allow" || len(p.Owners) != 1 {
				continue
			}
			read[p.Owners[0].Value] = "-"
			if p.Finding != nil {
				read[p.Owners[0].Value] = p.Finding.Rule
			}
		}
	}
	return read
}

// TestDenyRefusesTheWayIn: a way in that a Deny of the same policy, read
// exactly, provably refuses whole is no way in: the rings leave it out, and
// it meets no rule. A Deny that refuses only part of it, one on another
// action, or one the engine could not read and left unapplied, refuses it
// not provably, and the rule still names it.
func TestDenyRefusesTheWayIn(t *testing.T) {
	const partner = "111122223333"
	fixture := func(name string) string {
		b, err := os.ReadFile("../../testdata/fixes/" + name + "/aws.json")
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	allowAndDeny := func(deny string) string {
		return `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::` + partner + `:root"},"Action":"sts:AssumeRole"},` + deny + `]}`
	}
	for _, c := range []struct {
		name, document, owners string
		want                   map[string]string
	}{
		{"the Deny names the outsider the Allow names", fixture("05-deny-names-the-outsider"), "aws:444455556666\n",
			map[string]string{"444455556666": "-"}},
		{"the Deny names the outsider, nobody declared", fixture("05-deny-names-the-outsider"), "",
			map[string]string{"444455556666": wantNoExternalID}},
		{"the Deny names every AWS principal", allowAndDeny(`{"Effect":"Deny","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}`), "",
			map[string]string{}},
		{"the Deny names one role in the account", allowAndDeny(`{"Effect":"Deny","Principal":{"AWS":"arn:aws:iam::` + partner + `:role/x"},"Action":"sts:AssumeRole"}`), "",
			map[string]string{partner: wantNoExternalID}},
		{"the Deny is on another action", allowAndDeny(`{"Effect":"Deny","Principal":{"AWS":"arn:aws:iam::` + partner + `:root"},"Action":"sts:TagSession"}`), "",
			map[string]string{partner: wantNoExternalID}},
		{"the Deny's condition is not read", allowAndDeny(`{"Effect":"Deny","Principal":{"AWS":"arn:aws:iam::` + partner + `:root"},"Action":"sts:AssumeRole","Condition":{"IpAddress":{"aws:SourceIp":"203.0.113.0/24"}}}`), "",
			map[string]string{partner: wantNoExternalID}},
	} {
		if got := rulesByOwner(t, AdmitsFor([]byte(c.document), []byte(c.owners))); !maps.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
		// Marked again with the same owners, from an answer read with none,
		// the answer says the same.
		if got := rulesByOwner(t, remarkNow(AdmitsFor([]byte(c.document), nil), c.owners)); !maps.Equal(got, c.want) {
			t.Errorf("%s, marked again: %v, want %v", c.name, got, c.want)
		}
	}
}

// TestADenyOnOneOfAmrsValuesRefusesAnAllowOnThem: an identity pool's
// Allow asking that one of amr's values be among its values, beside a
// Deny asking that one be among the Deny's. AWS gives ForAnyValue as "At
// least one condition key value in the request must match one of the
// values in your policy", and "For a Deny statement, Match is Denied": a
// token the Allow admits holds one of the Allow's values in amr, so where
// each is among the Deny's values the Deny denies every such token, and
// the report reads the way in as refused. Where one is not, a token whose
// amr holds only it is admitted, and the way in is not refused. A way in
// refused so is left out of the rings, and the Allow, left with none, is
// placed with nobody.
func TestADenyOnOneOfAmrsValuesRefusesAnAllowOnThem(t *testing.T) {
	const cognito = `{"Federated":"cognito-identity.amazonaws.com"}`
	policy := func(allow, deny string) string {
		statement := func(effect, condition string) string {
			return `{"Effect":"` + effect + `","Principal":` + cognito + `,"Action":"sts:AssumeRoleWithWebIdentity","Condition":` + condition + `}`
		}
		return `{"Version":"2012-10-17","Statement":[` + statement("Allow", `{"StringEquals":{"cognito-identity.amazonaws.com:aud":"us-east-1:12345678-abcd-abcd-abcd-123456789012"},`+allow+`}`) + `,` + statement("Deny", `{`+deny+`}`) + `]}`
	}
	for _, c := range []struct {
		name, allow, deny string
		want              bool
	}{
		{"the same value", `"ForAnyValue:StringEquals":{"cognito-identity.amazonaws.com:amr":"authenticated"}`,
			`"ForAnyValue:StringEquals":{"cognito-identity.amazonaws.com:amr":"authenticated"}`, true},
		{"a value the Deny lists beside another", `"ForAnyValue:StringEquals":{"cognito-identity.amazonaws.com:amr":"authenticated"}`,
			`"ForAnyValue:StringEquals":{"cognito-identity.amazonaws.com:amr":["authenticated","unauthenticated"]}`, true},
		{"a value matched by the Deny's pattern", `"ForAnyValue:StringEquals":{"cognito-identity.amazonaws.com:amr":"authenticated"}`,
			`"ForAnyValue:StringLike":{"cognito-identity.amazonaws.com:amr":"auth*"}`, true},
		{"two values the Deny lists one of", `"ForAnyValue:StringEquals":{"cognito-identity.amazonaws.com:amr":["authenticated","unauthenticated"]}`,
			`"ForAnyValue:StringEquals":{"cognito-identity.amazonaws.com:amr":"authenticated"}`, false},
		{"another value", `"ForAnyValue:StringEquals":{"cognito-identity.amazonaws.com:amr":"authenticated"}`,
			`"ForAnyValue:StringLike":{"cognito-identity.amazonaws.com:amr":"graph.facebook.com"}`, false},
	} {
		r, err := readPolicy([]byte(policy(c.allow, c.deny)))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		refusals := deniesOf(r.grants)
		placed := r.place(ring.Declarations{}, "")
		if len(r.grants) != 2 || r.grants[0].Effect != trust.Allow || len(refusals) != 1 || !refusals[0].Exact() {
			t.Fatalf("%s: %d grants, %d Denies, the first read exactly %t; want an Allow and a Deny read exactly", c.name, len(r.grants), len(refusals), len(refusals) == 1 && refusals[0].Exact())
		}
		if got := placed[0].placement.Denied; got != c.want {
			t.Errorf("%s: the Allow %s beside the Deny %s is placed %v, refused whole %t, want %t", c.name, r.grants[0].Admits, refusals[0].Admits, placed[0].placement, got, c.want)
		}
		for _, pop := range placed[0].placement.Populations {
			if refused(&wayIn{grant: r.grants[0], pop: pop, refusals: refusals}) {
				t.Errorf("%s: the way in of %s, placed beside the Deny %s, is refused", c.name, r.grants[0].Admits, refusals[0].Admits)
			}
		}
	}
}

// denyLists is a policy of an Allow and a Deny of GitHub's tokens, each
// holding one condition: under its operator, the claim, a list of values.
func denyLists(claim, allowOp string, allow []string, denyOp string, deny []string) string {
	condition := func(op string, values []string) string {
		b, err := json.Marshal(map[string]any{op: map[string]any{claim: values}})
		if err != nil {
			panic(err)
		}
		return string(b)
	}
	statement := func(effect, op string, values []string) string {
		return `{"Effect":"` + effect + `","Principal":` + githubIssuer + `,"Action":"sts:AssumeRoleWithWebIdentity","Condition":` + condition(op, values) + `}`
	}
	return `{"Version":"2012-10-17","Statement":[` + statement("Allow", allowOp, allow) + `,` + statement("Deny", denyOp, deny) + `]}`
}

// denyListOf is n values, the ith written by format of i.
func denyListOf(n int, format string) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf(format, i)
	}
	return out
}

// TestADenyIsWeighedInTimeOfItsLists: whether a Deny refuses a way in is
// answered in time and memory of the lists the two write, whatever they
// hold: values, patterns, both, values in any case, values whose case
// AWS does not document. Found by a review: a grant's 41 patterns of the
// subject weighed against a Deny's 41 took six seconds, and 60 against
// 60 twenty-seven, though neither is refused.
func TestADenyIsWeighedInTimeOfItsLists(t *testing.T) {
	// refusedWhole is a way in the Deny refuses whole, which the rings leave
	// out: no way in is read
	const refusedWhole = ""
	const (
		bound  = 500 * time.Millisecond
		memory = 100 << 20
		sub    = "token.actions.githubusercontent.com:sub"
		aud    = "token.actions.githubusercontent.com:aud"
	)
	mixed := func(n int, pattern, value string) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf(value, i)
			if i%2 == 0 {
				out[i] = fmt.Sprintf(pattern, i)
			}
		}
		return out
	}
	for _, c := range []struct {
		name, document, want string
	}{
		{"41 patterns of the subject against 41 of other refs",
			denyLists(sub, "StringLike", denyListOf(41, "repo:acme/r%d*:environment:*"), "StringLike", denyListOf(41, "repo:acme/r%d*:ref:*")), "-"},
		{"60 patterns of the subject against 60 of other refs",
			denyLists(sub, "StringLike", denyListOf(60, "repo:acme/r%d*:environment:*"), "StringLike", denyListOf(60, "repo:acme/r%d*:ref:*")), "-"},
		{"60 patterns leaving the owner open against 60 of other refs",
			denyLists(sub, "StringLike", denyListOf(60, "repo:acme%d*:environment:*"), "StringLike", denyListOf(60, "repo:acme%d*:ref:*")), wantOwnerLeftOpen},
		{"60 patterns against the same 60",
			denyLists(aud, "StringLike", denyListOf(60, "a%d*"), "StringLike", denyListOf(60, "a%d*")), wantNoOwner},
		{"60 values against the same 60",
			denyLists(aud, "StringEquals", denyListOf(60, "a%d"), "StringEquals", denyListOf(60, "a%d")), refusedWhole},
		{"60 values against 59 of them",
			denyLists(aud, "StringEquals", denyListOf(60, "a%d"), "StringEquals", denyListOf(59, "a%d")), wantNoOwner},
		{"60 values against 60 patterns holding each",
			denyLists(aud, "StringEquals", denyListOf(60, "a%dx"), "StringLike", denyListOf(60, "a%d*")), refusedWhole},
		{"60 values and patterns against 60 others",
			denyLists(aud, "StringLike", mixed(60, "a%d*", "b%d"), "StringLike", mixed(60, "a%d*x", "c%d")), wantNoOwner},
		{"60 values in any case against the same 60",
			denyLists(aud, "StringEqualsIgnoreCase", denyListOf(60, "a%d"), "StringEqualsIgnoreCase", denyListOf(60, "a%d")), wantNoOwner},
		{"60 values against the same 60 in any case",
			denyLists(aud, "StringEquals", denyListOf(60, "A%d"), "StringEqualsIgnoreCase", denyListOf(60, "a%d")), wantNoOwner},
		{"60 values whose case is not documented against the same 60",
			denyLists(aud, "StringEquals", denyListOf(60, "é%d"), "StringEqualsIgnoreCase", denyListOf(60, "é%d")), wantNoOwner},
	} {
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		start := time.Now()
		done := make(chan []byte, 1)
		go func() { done <- AdmitsFor([]byte(c.document), nil) }()
		select {
		case <-time.After(bound):
			t.Errorf("%s: %d bytes, no answer in %s", c.name, len(c.document), bound)
			// The work goes on, and would be counted in the time and the
			// memory of every case after it: each case is measured alone,
			// once the one before it has answered.
			select {
			case <-done:
				t.Logf("%s: answered in %s", c.name, time.Since(start).Round(time.Millisecond))
			case <-time.After(time.Minute):
				t.Fatalf("%s: no answer in a minute, so no case after it can be measured alone", c.name)
			}
		case answer := <-done:
			took := time.Since(start)
			runtime.ReadMemStats(&after)
			if allocated := after.TotalAlloc - before.TotalAlloc; allocated > memory {
				t.Errorf("%s: %d bytes allocated %d MB", c.name, len(c.document), allocated>>20)
			}
			want := map[string]populationRead{"1/0": {"exact", c.want}}
			if c.want == refusedWhole {
				want = map[string]populationRead{}
			}
			if got := rulesRead(t, answer); !maps.Equal(got, want) {
				t.Errorf("%s: %v, want %v", c.name, got, want)
			}
			t.Logf("%s: %d bytes in %s", c.name, len(c.document), took.Round(time.Microsecond))
		}
	}
}

// meetWithin is within as it was answered before it was answered member
// by member: the meet of each claim's two sets, built whole, rendered as
// the term's own set. It is the answer within is held to.
func meetWithin(term, deny eval.Term) bool {
	for claim, d := range deny {
		t, constrained := term[claim]
		if !constrained || eval.IsUnknown(t) || eval.IsUnknown(d) || t.Meet(d).String() != t.String() {
			return false
		}
	}
	return true
}

// denyCorpus is every AWS document under testdata, the policy of each
// case of testdata/answers, and the trust policy of each role of each
// bundle of testdata/bundles, by path.
func denyCorpus(t *testing.T) map[string][]byte {
	t.Helper()
	docs := corpus(t)
	for _, pattern := range []string{"rings/*/aws.json", "fixes/*/aws.json"} {
		paths, err := filepath.Glob(filepath.Join(testdata, pattern))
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
	bundles, err := filepath.Glob(filepath.Join(testdata, "bundles", "*", "bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	read, refused := 0, 0
	for _, p := range bundles {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		name := filepath.Base(filepath.Dir(p))
		b, err := ReadBundle(raw)
		switch {
		case err != nil && slices.Contains(bundlesRefusedByDesign, name):
			refused++
			continue
		case err != nil:
			t.Fatalf("bundle %s is refused, and the corpus means it to be read: %v", name, err)
		case slices.Contains(bundlesRefusedByDesign, name):
			t.Fatalf("bundle %s is read, and the corpus means it to be refused", name)
		}
		read++
		for _, role := range b.Roles {
			docs[p+"#"+role.Arn] = role.Document
		}
	}
	if read+refused != len(bundles) || refused != len(bundlesRefusedByDesign) {
		t.Fatalf("%d bundles, %d read and %d refused of the %d the corpus means to be refused", len(bundles), read, refused, len(bundlesRefusedByDesign))
	}
	t.Logf("%d bundles read and %d refused by design", read, refused)
	return docs
}

// bundlesRefusedByDesign are the cases of testdata/bundles that ReadBundle
// refuses, as each one's rationale says it is: a role whose path its own
// ARN contradicts, and an Organization that does not hold together. Every
// other bundle is read, and its roles join denyCorpus.
var bundlesRefusedByDesign = []string{"03-path-not-the-arns", "08-organization-not-holding-together"}

// TestWithinAnswersAsTheMeetOnTheCorpus: within answers every pair of
// terms of the grants of each document of the corpus, a term with
// itself among them, as the meet built whole answers it.
func TestWithinAnswersAsTheMeetOnTheCorpus(t *testing.T) {
	docs := denyCorpus(t)
	read, pairs, refused := 0, 0, 0
	for _, path := range slices.Sorted(maps.Keys(docs)) {
		r, err := readPolicy(docs[path])
		if err != nil {
			continue
		}
		read++
		var terms []eval.Term
		for _, g := range r.grants {
			terms = append(terms, g.Admits.Terms()...)
		}
		for _, term := range terms {
			for _, deny := range terms {
				pairs++
				got, want := within(term, deny), meetWithin(term, deny)
				if got != want {
					t.Errorf("%s: within(%s, %s) is %t, the meet says %t", path, eval.NewAdmittedSet(term), eval.NewAdmittedSet(deny), got, want)
				}
				if want {
					refused++
				}
			}
		}
	}
	if read < 150 || refused == 0 || refused == pairs {
		t.Fatalf("%d documents read, %d pairs of terms, %d within: the corpus examines too little", read, pairs, refused)
	}
	t.Logf("%d documents read, %d pairs of terms, %d within", read, pairs, refused)
}

// drawnSet is a set of one claim's values, drawn from every constructor
// eval offers and, below depth, from Meet and Join of smaller draws, its
// values over few runes, a letter whose case AWS documents no folding
// for among them, so that sets collide.
func drawnSet(t *rapid.T, depth int, label string) eval.StringSet {
	value := rapid.StringOfN(rapid.RuneFrom([]rune("aB*?é")), 0, 3, -1)
	kinds := 6
	if depth > 0 {
		kinds = 8
	}
	switch rapid.IntRange(0, kinds-1).Draw(t, label) {
	case 0:
		return eval.Exact(value.Draw(t, label+" exact"))
	case 1:
		return eval.Glob(value.Draw(t, label+" glob"))
	case 2:
		return eval.IgnoringCase(value.Draw(t, label+" ignoring case"))
	case 3:
		return eval.Any()
	case 4:
		return eval.None()
	case 5:
		return eval.Unknown(rapid.SampledFrom([]string{"r1", "r2"}).Draw(t, label+" reason"))
	case 6:
		return drawnSet(t, depth-1, label+" l").Meet(drawnSet(t, depth-1, label+" r"))
	}
	return drawnSet(t, depth-1, label+" l").Join(drawnSet(t, depth-1, label+" r"))
}

// drawnTerm is a term over two claims, each left out or drawn.
func drawnTerm(t *rapid.T, label string) eval.Term {
	term := eval.Term{}
	for _, claim := range []eval.ClaimKey{"a", "b"} {
		if rapid.Bool().Draw(t, label+" "+string(claim)+" constrained") {
			term[claim] = drawnSet(t, 3, label+" "+string(claim))
		}
	}
	return term
}

// TestWithinAnswersAsTheMeetOnDrawnTerms: within answers as the meet
// built whole for drawn terms, the grant's term drawn alone, or as the
// Deny's own, or narrowed from it, or widened, so that terms within
// others are drawn as often as terms that are not. Those draws leave a
// quarter of Deny terms constraining nothing and rarely reach a union or
// an intersection, so three checks in four draw by shapedTerms instead,
// and the shapes eval.Within's member-by-member path is about must each
// be reached as often as a stated floor.
func TestWithinAnswersAsTheMeetOnDrawnTerms(t *testing.T) {
	var reached claimShapes
	rapid.Check(t, func(t *rapid.T) {
		var deny, term eval.Term
		if rapid.IntRange(0, 3).Draw(t, "shaped") == 0 {
			deny = drawnTerm(t, "deny")
			term = drawnTerm(t, "term")
			switch rapid.IntRange(0, 3).Draw(t, "related") {
			case 1:
				term = maps.Clone(deny)
			case 2, 3:
				for claim, d := range deny {
					x := drawnSet(t, 2, "with "+string(claim))
					if rapid.Bool().Draw(t, "narrowed "+string(claim)) {
						term[claim] = d.Meet(x)
					} else {
						term[claim] = d.Join(x)
					}
				}
			}
		} else {
			deny, term = shapedTerms(t)
		}
		if got, want := within(term, deny), meetWithin(term, deny); got != want {
			t.Fatalf("within(%s, %s) is %t, the meet says %t", eval.NewAdmittedSet(term), eval.NewAdmittedSet(deny), got, want)
		}
		reached.count(term, deny)
	})
	// Over 100 checks, three in four drawn by shapedTerms, ten seeds
	// reached at least 114 member-by-member claims, 35 unions within, 48
	// not, 78 intersections, 17 Unknown meets and 48 intersections beside
	// their own pattern; each floor is under half of that.
	reached.atLeast(t, claimShapes{memberwise: 55, unionWithin: 15, unionNot: 20, intersection: 35, unknownMeet: 7, interBesideOwn: 20})
}

// shapedRunes are the runes of the values shapedSet draws: letters
// matched ignoring case, the Kelvin sign and the long s that AWS may fold
// onto two of them, and é, so that a value meets a value matched ignoring
// case on a folding AWS does not document often.
var shapedRunes = []rune("aks\u212Aſé")

// shapedLeaf is a value, a pattern, or a value matched ignoring case, and
// whether it is a pattern.
func shapedLeaf(t *rapid.T, label string) (eval.StringSet, bool) {
	switch rapid.IntRange(0, 2).Draw(t, label) {
	case 0:
		return eval.Exact(rapid.StringOfN(rapid.RuneFrom(shapedRunes), 1, 2, -1).Draw(t, label+" value")), false
	case 1:
		return shapedPattern(t, label), true
	}
	return shapedAnyCase(t, label), true
}

// shapedAnyCase is a value matched ignoring case over ASCII letters only,
// so that it is never Unknown itself.
func shapedAnyCase(t *rapid.T, label string) eval.StringSet {
	return eval.IgnoringCase(rapid.StringOfN(rapid.RuneFrom([]rune("aksAKS")), 1, 2, -1).Draw(t, label+" any case"))
}

// shapedPattern is a glob over a, k and s holding a metacharacter, so
// that it is a pattern and never everything.
func shapedPattern(t *rapid.T, label string) eval.StringSet {
	letters := rapid.StringOfN(rapid.RuneFrom([]rune("aks")), 1, 2, -1).Draw(t, label+" letters")
	meta := rapid.SampledFrom([]string{"*", "?"}).Draw(t, label+" meta")
	if rapid.Bool().Draw(t, label+" meta first") {
		return eval.Glob(meta + letters)
	}
	return eval.Glob(letters + meta)
}

// shapedIntersection is the meet of two or three patterns, each a glob or
// a value matched ignoring case.
func shapedIntersection(t *rapid.T, label string) eval.StringSet {
	out := eval.Any()
	for i := range rapid.IntRange(2, 3).Draw(t, label+" leaves") {
		l := label + " leaf " + strconv.Itoa(i)
		if rapid.IntRange(0, 2).Draw(t, l) == 0 {
			out = out.Meet(shapedAnyCase(t, l))
		} else {
			out = out.Meet(shapedPattern(t, l))
		}
	}
	return out
}

// shapedSets draws a grant's set s and a Deny's o of one claim so that
// most reach eval.Within's member-by-member path: o a union of two to
// six members, values, patterns, values matched ignoring case and
// intersections; s built from o's own members, so that it is often
// within o, beside members of its own, a pattern beside its intersection
// with another, or a value AWS may fold onto a letter o matches ignoring
// case; and, half the time, s met with o until that changes nothing, so
// that each pattern of s is beside its intersection with each of o's.
func shapedSets(t *rapid.T, label string) (eval.StringSet, eval.StringSet) {
	o := eval.None()
	var members, patterns []eval.StringSet
	for i := range rapid.IntRange(2, 6).Draw(t, label+" o members") {
		l := label + " o member " + strconv.Itoa(i)
		m, pattern := shapedLeaf(t, l)
		if rapid.IntRange(0, 4).Draw(t, l+" intersection") == 0 {
			m, pattern = shapedIntersection(t, l), false
		}
		members = append(members, m)
		if pattern {
			patterns = append(patterns, m)
		}
		o = o.Join(m)
	}
	s := eval.None()
	for i := range rapid.IntRange(1, 6).Draw(t, label+" s members") {
		l := label + " s member " + strconv.Itoa(i)
		switch rapid.IntRange(0, 9).Draw(t, l) {
		case 0, 1, 2, 3:
			s = s.Join(rapid.SampledFrom(members).Draw(t, l+" of o"))
		case 4, 5:
			p := shapedPattern(t, l+" pattern")
			if len(patterns) > 0 && rapid.Bool().Draw(t, l+" pattern of o") {
				p = rapid.SampledFrom(patterns).Draw(t, l+" o pattern")
			}
			s = s.Join(p).Join(p.Meet(shapedPattern(t, l+" with")))
		case 6:
			s = s.Join(shapedIntersection(t, l))
		case 7:
			s = s.Join(eval.Exact(rapid.SampledFrom([]string{"\u212A", "ſ", "é", "\u212Aa", "ſk", "aé"}).Draw(t, l+" folding")))
		default:
			leaf, _ := shapedLeaf(t, l)
			s = s.Join(leaf)
		}
	}
	if rapid.Bool().Draw(t, label+" settled in o") {
		for range 4 {
			m := s.Meet(o)
			if m.String() == s.String() {
				break
			}
			s = m
		}
	}
	return s, o
}

// shapedTerms is a Deny's term and a grant's over two claims: the first
// constrained by both, by sets shapedSets draws; the second left out of
// both, or constrained by the Deny alone, or by both as the first is.
func shapedTerms(t *rapid.T) (eval.Term, eval.Term) {
	deny, term := eval.Term{}, eval.Term{}
	term["a"], deny["a"] = shapedSets(t, "a")
	switch rapid.IntRange(0, 5).Draw(t, "b") {
	case 0:
	case 1:
		_, deny["b"] = shapedSets(t, "b")
	default:
		term["b"], deny["b"] = shapedSets(t, "b")
	}
	return deny, term
}

// claimShapes counts the Deny terms a property of within drew, those
// constraining nothing, and the claims a Deny constrains and the term
// does too whose two sets reach eval.Within's member-by-member path,
// neither empty nor top, by shape: the term's a union within the Deny's
// and one not, the term's an intersection or holding one, a meet that is
// Unknown though neither set is, and the term's a union holding an
// intersection beside one of its own patterns. Shapes are read from the
// rendering, a union's members between " | ", an intersection's between
// " & ", which no value drawn here holds.
type claimShapes struct {
	denies, emptyDenies, claims, memberwise, unionWithin, unionNot, intersection, unknownMeet, interBesideOwn int
}

func (c *claimShapes) count(term, deny eval.Term) {
	c.denies++
	if len(deny) == 0 {
		c.emptyDenies++
	}
	for claim, d := range deny {
		s, ok := term[claim]
		if !ok {
			continue
		}
		c.claims++
		if s.IsEmpty() || d.IsEmpty() || s.IsTop() || d.IsTop() {
			continue
		}
		c.memberwise++
		rendered := s.String()
		if strings.Contains(rendered, " | ") {
			if s.Meet(d).String() == rendered {
				c.unionWithin++
			} else {
				c.unionNot++
			}
		}
		if eval.IsUnknown(s.Meet(d)) {
			c.unknownMeet++
		}
		if strings.Contains(rendered, " & ") {
			c.intersection++
		}
		if heldBesideItsIntersection(rendered) {
			c.interBesideOwn++
		}
	}
}

// heldBesideItsIntersection reports whether a union, as rendered, holds an
// intersection one of whose patterns is another of its members.
func heldBesideItsIntersection(rendered string) bool {
	if !strings.Contains(rendered, " | ") {
		return false
	}
	members := strings.Split(strings.TrimSuffix(strings.TrimPrefix(rendered, "("), ")"), " | ")
	for _, m := range members {
		if !strings.Contains(m, " & ") {
			continue
		}
		for _, p := range strings.Split(strings.TrimSuffix(strings.TrimPrefix(m, "("), ")"), " & ") {
			if slices.Contains(members, p) {
				return true
			}
		}
	}
	return false
}

// atLeast fails unless every shape was reached as often as floor says it
// must be in 100 Deny terms, scaled to the terms drawn, so that a property
// that stops reaching a shape fails rather than passes on nothing.
func (c claimShapes) atLeast(t *testing.T, floor claimShapes) {
	t.Helper()
	need := func(f int) int { return f * c.denies / 100 }
	if c.memberwise < need(floor.memberwise) || c.unionWithin < need(floor.unionWithin) || c.unionNot < need(floor.unionNot) ||
		c.intersection < need(floor.intersection) || c.unknownMeet < need(floor.unknownMeet) || c.interBesideOwn < need(floor.interBesideOwn) {
		t.Fatalf("reached %s; in 100 Deny terms it must reach %s", c, floor)
	}
	t.Logf("reached %s", c)
}

func (c claimShapes) String() string {
	return fmt.Sprintf("%d Deny terms, %d constraining nothing; memberwise=%d of %d claims, unionWithin=%d unionNot=%d intersection=%d unknownMeet=%d interBesideOwn=%d",
		c.denies, c.emptyDenies, c.memberwise, c.claims, c.unionWithin, c.unionNot, c.intersection, c.unknownMeet, c.interBesideOwn)
}

// inputValues are the inputs every finding carries, each always present,
// by name, with the values it takes. ownerLeftOpen, the starts of an
// owner's name a subject writes, is a list of the policy's own text, empty
// where it writes none, and takes no value from a list. An input another
// reading supplies, not made yet, is not-checked or not-read, and present
// all the same: a consumer that missed it would read it as nothing to say.
var inputValues = map[string][]string{
	"noSecret":        {"yes", "no"},
	"ownerLeftOpen":   nil,
	"externalId":      {"required", "absent", "not-applicable", "not-known"},
	"refs":            {"any-branch", "branch-pattern", "not-known", "not-read"},
	"management":      {"yes", "no", "not-known"},
	"registrableName": {"not-checked"},
	"danglingIssuer":  {"not-checked"},
	"reach":           {"not-read"},
	"used":            {"not-read"},
}

// inputsRead is one finding as the inputs test reads it: its rule, and its
// inputs each as the JSON written, so that one left out reads as missing
// and a null as null. present is false when the finding has no inputs.
type inputsRead struct {
	rule    string
	present bool
	inputs  map[string]json.RawMessage
}

// inputsOf is every finding of an answer by "grant/population", as
// rulesRead numbers them.
func inputsOf(t *testing.T, answer []byte) map[string]inputsRead {
	t.Helper()
	var a struct {
		Grants []struct {
			Number      int `json:"number"`
			Populations []struct {
				Finding *struct {
					Rule   string                     `json:"rule"`
					Inputs map[string]json.RawMessage `json:"inputs"`
				} `json:"finding"`
			} `json:"populations"`
		} `json:"grants"`
	}
	if err := json.Unmarshal(answer, &a); err != nil {
		t.Fatalf("the answer is not JSON: %v\n%s", err, answer)
	}
	read := map[string]inputsRead{}
	for _, g := range a.Grants {
		for i, p := range g.Populations {
			if p.Finding != nil {
				read[strconv.Itoa(g.Number)+"/"+strconv.Itoa(i)] = inputsRead{p.Finding.Rule, p.Finding.Inputs != nil, p.Finding.Inputs}
			}
		}
	}
	return read
}

// inputsHold checks one finding's inputs: every input present, none
// beside them, each a value it takes, and each as its rule has it: no
// secret where anyone on the platform gets in and the way in asks for no
// external ID, the start of an owner's name where the rule says one is
// left open, and an external ID only of an AWS principal, asked for by
// none an outside account meets its rule with. A way in that asks for an
// external ID asks the caller to know it, so it is never one with no
// secret.
func inputsHold(t *testing.T, where string, f inputsRead) {
	t.Helper()
	if !f.present {
		t.Errorf("%s: the finding %s has no inputs", where, f.rule)
		return
	}
	value := map[string]string{}
	for name, allowed := range inputValues {
		raw, ok := f.inputs[name]
		if !ok {
			t.Errorf("%s: the finding %s has no input %s", where, f.rule, name)
			continue
		}
		if name == "ownerLeftOpen" {
			continue
		}
		var v string
		if err := json.Unmarshal(raw, &v); err != nil || v == "" {
			t.Errorf("%s: the finding %s has %s %s, not a string with text", where, f.rule, name, raw)
			continue
		}
		value[name] = v
		if allowed != nil && !slices.Contains(allowed, v) {
			t.Errorf("%s: the finding %s has %s %q, none of %v", where, f.rule, name, v, allowed)
		}
	}
	for name := range f.inputs {
		if _, ok := inputValues[name]; !ok {
			t.Errorf("%s: the finding %s has an input %s nobody named", where, f.rule, name)
		}
	}
	github := slices.Contains(githubRules, f.rule)
	webIdentity := f.rule == wantNoOwner || f.rule == wantOwnerLeftOpen || github
	var starts []string
	if raw, ok := f.inputs["ownerLeftOpen"]; ok {
		if err := json.Unmarshal(raw, &starts); err != nil || starts == nil || slices.Contains(starts, "") {
			t.Errorf("%s: the finding %s has ownerLeftOpen %s, not a list of strings with text", where, f.rule, raw)
		}
	}
	if (len(starts) > 0) != (f.rule == wantOwnerLeftOpen) {
		t.Errorf("%s: the finding %s has ownerLeftOpen %s", where, f.rule, f.inputs["ownerLeftOpen"])
	}
	for i, start := range starts {
		for j, other := range starts {
			if i != j && strings.HasPrefix(start, other) || j == i+1 && other <= start {
				t.Errorf("%s: the finding %s has ownerLeftOpen %s, not in byte order, each once, none beginning with another", where, f.rule, f.inputs["ownerLeftOpen"])
			}
		}
	}
	if anyone := (f.rule == wantNoOwner || f.rule == wantOwnerLeftOpen || f.rule == wantAnyAccount) && value["externalId"] != "required"; (value["noSecret"] == "yes") != anyone {
		t.Errorf("%s: the finding %s has noSecret %q and externalId %q", where, f.rule, value["noSecret"], value["externalId"])
	}
	if value["noSecret"] == "yes" && value["externalId"] != "absent" && value["externalId"] != "not-applicable" {
		t.Errorf("%s: the finding %s has noSecret yes and externalId %q", where, f.rule, value["externalId"])
	}
	if (value["externalId"] == "not-applicable") != webIdentity || f.rule == wantNoExternalID && value["externalId"] != "absent" {
		t.Errorf("%s: the finding %s has externalId %q", where, f.rule, value["externalId"])
	}
	// the refs are read of a way in that meets a rule about GitHub's
	// subject, and of no other; one that meets the rule about a
	// repository's every branch, or about a branch pattern, admits those
	// refs
	refs := value["refs"]
	if github == (refs == "not-read") || f.rule == wantAnyBranch && refs != "any-branch" || f.rule == wantBranchPattern && refs != "branch-pattern" {
		t.Errorf("%s: the finding %s has refs %q", where, f.rule, refs)
	}
}

// withRefs is inputs with refs written over it.
func withRefs(inputs map[string]any, refs string) map[string]any {
	inputs["refs"] = refs
	return inputs
}

// inputsWith is the inputs a finding of one policy alone carries, with the
// three the rules read written over them: whether anyone on the platform
// gets in, the starts of an owner's name left open, none for nil, and the
// external ID. Read alone, a policy names no account it is in, so where it
// is is not known.
func inputsWith(noSecret string, ownerLeftOpen []string, externalID string) map[string]any {
	if ownerLeftOpen == nil {
		ownerLeftOpen = []string{}
	}
	return map[string]any{
		"noSecret": noSecret, "ownerLeftOpen": ownerLeftOpen, "externalId": externalID, "refs": "not-read",
		"management": "not-known", "registrableName": "not-checked", "danglingIssuer": "not-checked", "reach": "not-read", "used": "not-read",
	}
}

// TestFindingInputs: every finding carries its inputs, the facts its rule
// rests on and the ones other readings will add, each always present, none
// a judgement, over the corpus, the fixtures beside it and a scan's
// findings; each case below has the inputs named; and where a role is is
// what its bundle says of the AWS Organization, known only of an account
// in one.
func TestFindingInputs(t *testing.T) {
	examined := 0
	hold := func(where string, answer []byte) {
		for key, f := range inputsOf(t, answer) {
			examined++
			inputsHold(t, where+" population "+key, f)
		}
	}
	for _, name := range ringsCases(t) {
		doc, owners := ringsCase(t, name)
		hold(name, AdmitsFor(doc, owners))
	}
	for _, f := range ruleFixtures {
		hold(f.name, AdmitsFor([]byte(f.document), []byte(f.owners)))
	}

	for _, c := range []struct {
		name, document, population string
		want                       map[string]any
	}{
		{"repo:acme*", githubSubject(`"repo:acme*"`), "1/0", inputsWith("yes", []string{"acme"}, "not-applicable")},
		{"repo:acm?/x", githubSubject(`"repo:acm?/x"`), "1/0", inputsWith("yes", []string{"acm"}, "not-applicable")},
		{"repo:acme* and repo:acme/x", githubSubject(`["repo:acme*","repo:acme/x"]`), "1/0", inputsWith("yes", []string{"acme"}, "not-applicable")},
		{"repo:beta* and repo:acme*", githubSubject(`["repo:beta*","repo:acme*"]`), "1/0", inputsWith("yes", []string{"acme", "beta"}, "not-applicable")},
		{"repo:acmex* and repo:acme*", githubSubject(`["repo:acmex*","repo:acme*"]`), "1/0", inputsWith("yes", []string{"acme"}, "not-applicable")},
		{"repo:*", githubSubject(`"repo:*"`), "1/0", inputsWith("yes", nil, "not-applicable")},
		{"no subject", trustOne("Allow", githubIssuer, "sts:AssumeRoleWithWebIdentity", `{"StringEquals":{`+githubAud+`}}`), "1/0", inputsWith("yes", nil, "not-applicable")},
		{"an outside account", trustOne("Allow", vendorRoot, "sts:AssumeRole", ""), "1/0", inputsWith("no", nil, "absent")},
		{"an outside role, external ID like anything", trustOne("Allow", vendorRole, "sts:AssumeRole", `{"StringLike":{"sts:ExternalId":"*"}}`), "1/0", inputsWith("no", nil, "absent")},
		{"an outside role, external ID of wildcards alone", trustOne("Allow", vendorRole, "sts:AssumeRole", `{"StringLike":{"sts:ExternalId":"?*"}}`), "1/0", inputsWith("no", nil, "absent")},
		{"any AWS account", trustOne("Allow", anyAWS, "sts:AssumeRole", ""), "2/0", inputsWith("yes", nil, "absent")},
		{"any AWS account, an external ID asked", trustOne("Allow", anyAWS, "sts:AssumeRole", `{"StringEquals":{"sts:ExternalId":"vendor-abc"}}`), "2/0", inputsWith("no", nil, "required")},
		{"any AWS account, an external ID like a value", trustOne("Allow", anyAWS, "sts:AssumeRole", `{"StringLike":{"sts:ExternalId":"abc*"}}`), "2/0", inputsWith("no", nil, "required")},
		{"any AWS account, an external ID of wildcards alone", trustOne("Allow", anyAWS, "sts:AssumeRole", `{"StringLike":{"sts:ExternalId":"??*"}}`), "2/0", inputsWith("yes", nil, "absent")},
		{"any AWS account, an external ID like anything", trustOne("Allow", anyAWS, "sts:AssumeRole", `{"StringLike":{"sts:ExternalId":"*"}}`), "2/0", inputsWith("yes", nil, "absent")},
		{"any AWS account, an external ID equal if it exists", trustOne("Allow", anyAWS, "sts:AssumeRole", `{"StringEqualsIfExists":{"sts:ExternalId":"vendor-abc"}}`), "2/0", inputsWith("yes", nil, "absent")},
		{"repo:acme/*", githubLike(`"repo:acme/*"`), "1/0", withRefs(inputsWith("no", nil, "not-applicable"), "any-branch")},
		{"repo:acme/*:ref:refs/heads/main", githubLike(`"repo:acme/*:ref:refs/heads/main"`), "1/0", withRefs(inputsWith("no", nil, "not-applicable"), "not-known")},
		{"repo:acme/app:*", githubLike(`"repo:acme/app:*"`), "1/0", withRefs(inputsWith("no", nil, "not-applicable"), "any-branch")},
		{"repo:acme/app:ref:refs/heads/main*", githubLike(`"repo:acme/app:ref:refs/heads/main*"`), "1/0", withRefs(inputsWith("no", nil, "not-applicable"), "branch-pattern")},
	} {
		answer := AdmitsFor([]byte(c.document), nil)
		hold(c.name, answer)
		f, ok := inputsOf(t, answer)[c.population]
		if !ok {
			t.Errorf("%s: no finding on population %s", c.name, c.population)
			continue
		}
		var got map[string]any
		raw, _ := json.Marshal(f.inputs)
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatalf("%s: inputs %s: %v", c.name, raw, err)
		}
		gotJSON, _ := json.Marshal(got)
		if wantJSON, _ := json.Marshal(c.want); !bytes.Equal(gotJSON, wantJSON) {
			t.Errorf("%s: inputs %s, want %s", c.name, gotJSON, wantJSON)
		}
	}

	for _, c := range []struct {
		name       string
		edit       func(map[string]any)
		management string
	}{
		{"an account its Organization's management account manages", organizationMember(management, nil), "no"},
		{"the Organization's management account", organizationMember(bundleAccount, nil), "yes"},
		{"an account in no Organization", statusOnly("not-a-member"), "not-known"},
		{"an Organization AWS refused to describe", statusOnly("refused"), "not-known"},
		{"a bundle that did not read the Organization", nil, "not-known"},
	} {
		bundle := bundleOf(t, c.edit, testRole{"stranger", strangerTrust}, testRole{"deploy", githubSubject(`"repo:*"`)}, testRole{"own", ownAccountTrust})
		f := findingsOf(t, bundle, "")
		if f.Error != "" {
			t.Fatalf("%s: the bundle is refused: %s", c.name, f.Error)
		}
		found := 0
		for _, role := range f.Roles {
			for key, read := range inputsOf(t, role.Answer) {
				found++
				inputsHold(t, c.name+", the role "+role.Name+" population "+key, read)
				if got := string(read.inputs["management"]); got != strconv.Quote(c.management) {
					t.Errorf("%s, the role %s population %s: management %s, want %q", c.name, role.Name, key, got, c.management)
				}
			}
		}
		examined += found
		if found != 2 {
			t.Errorf("%s: %d findings, want one for the stranger and one for deploy", c.name, found)
		}
	}
	if examined == 0 {
		t.Fatal("no finding was examined")
	}
	if !t.Failed() {
		t.Logf("%d findings examined", examined)
	}
}

// TestRemarkKeepsWhereTheRoleIs: owners move nothing of where a role is,
// so an answer a scan's findings kept, marked again with the owners
// declared now, is the answer the findings give with them, each finding
// saying where the role is as the findings said it. An answer that kept no
// finding says where its role is by the memberships the scan read, which
// its echo keeps, as the findings say it: a finding it meets once marked
// again says it, never a guess.
func TestRemarkKeepsWhereTheRoleIs(t *testing.T) {
	for _, c := range []struct {
		name, managedBy, where, withdrawn string
	}{
		{"the Organization's management account", bundleAccount, "yes", "yes"},
		{"an account its Organization's management account manages", management, "no", "no"},
	} {
		bundle := bundleOf(t, organizationMember(c.managedBy, nil), testRole{"stranger", strangerTrust}, testRole{"deploy", githubSubject(`"repo:*"`)})
		kept := findingsOf(t, bundle, "")
		said := 0
		for _, now := range []string{"", "github:acme\n", "aws:444455556666\n"} {
			want := findingsOf(t, bundle, now)
			for i, role := range kept.Roles {
				got := remarkNow(role.Answer, now)
				if !bytes.Equal(got, asPlacedAgain(want.Roles[i].Answer)) {
					t.Errorf("%s, the role %s marked again with %q:\n got %s\nwant %s", c.name, role.Name, now, got, want.Roles[i].Answer)
				}
				for key, f := range inputsOf(t, got) {
					said++
					if m := string(f.inputs["management"]); m != strconv.Quote(c.where) {
						t.Errorf("%s, the role %s marked again with %q, population %s: management %s, want %q", c.name, role.Name, now, key, m, c.where)
					}
				}
			}
		}
		if said == 0 {
			t.Errorf("%s: no finding marked again; where the role is went unexamined", c.name)
		}
		declared := remarkNow(kept.Roles[0].Answer, "aws:444455556666\n")
		if f := inputsOf(t, declared); len(f) != 0 {
			t.Fatalf("%s: the stranger declared still meets %v", c.name, f)
		}
		f, ok := inputsOf(t, remarkNow(declared, ""))["1/0"]
		if !ok || f.rule != wantNoExternalID || string(f.inputs["management"]) != strconv.Quote(c.withdrawn) {
			t.Errorf("%s: declared, then withdrawn from an answer with no finding: %+v, want %s and management %s", c.name, f, wantNoExternalID, c.withdrawn)
		}
	}
}

// TestRemarkDeclinesWhereTheRoleIsNotKept: the findings of one answer are
// of one role, in one place, so an answer whose findings say two places,
// or one that no finding this build writes says, is not an answer this
// build wrote, and is declined, never marked again with a place guessed.
func TestRemarkDeclinesWhereTheRoleIsNotKept(t *testing.T) {
	twoOutsiders := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":["arn:aws:iam::444455556666:root","arn:aws:iam::555566667777:root"]},"Action":"sts:AssumeRole"}]}`
	kept := findingsOf(t, bundleOf(t, organizationMember(management, nil), testRole{"two", twoOutsiders}), "").Roles[0].Answer
	if n := bytes.Count(kept, []byte(`"management":"no"`)); n != 2 {
		t.Fatalf("the answer kept has %d findings saying management no, want 2:\n%s", n, kept)
	}
	if _, declined := declinedOf(remarkNow(kept, "")); declined {
		t.Fatal("the answer kept, unchanged, is declined")
	}
	for _, c := range []struct{ name, answer string }{
		{"two places", strings.Replace(string(kept), `"management":"no"`, `"management":"yes"`, 1)},
		{"a place no finding says", strings.ReplaceAll(string(kept), `"management":"no"`, `"management":"production"`)},
		{"no place", strings.ReplaceAll(string(kept), `"management":"no"`, `"management":""`)},
	} {
		d, declined := declinedOf(remarkNow([]byte(c.answer), ""))
		if !declined || d.Declined != "answer" {
			t.Errorf("%s: %+v, declined %v; want declined as answer", c.name, d, declined)
		}
	}
}

// TestAnyValueIsAGlobOfWildcardsAlone: a StringLike pattern lets the caller
// send a value of their own choosing when it is written of stars and
// question marks alone, which the trimmed form says as nothing left once
// both are trimmed. Every pattern of up to six pieces, each a star, a
// question mark, a letter, a letter of two bytes, a star of three bytes or a
// byte that is not UTF-8, is a value of the caller's choosing exactly when
// that form says so, alone, in a list beside a letter and in an
// intersection with "*".
func TestAnyValueIsAGlobOfWildcardsAlone(t *testing.T) {
	pieces := []string{"*", "?", "a", "\u00e9", "\u2217", "\xff"}
	glob := func(text string) eval.Shape { return eval.Shape{Kind: eval.ShapeGlob, Text: text} }
	examined, chosen := 0, 0
	var each func(pattern string, left int)
	each = func(pattern string, left int) {
		examined++
		want := strings.Trim(pattern, "*?") == ""
		if want {
			chosen++
		}
		for _, s := range []eval.Shape{
			glob(pattern),
			{Kind: eval.ShapeUnion, Members: []eval.Shape{glob("a"), glob(pattern)}},
			{Kind: eval.ShapeIntersection, Members: []eval.Shape{glob("*"), glob(pattern)}},
		} {
			if got := anyValue(s); got != want {
				t.Errorf("anyValue of %+q as %v is %v; written of wildcards alone: %v", pattern, s.Kind, got, want)
			}
		}
		if left > 0 {
			for _, p := range pieces {
				each(pattern+p, left-1)
			}
		}
	}
	each("", 6)
	if chosen != 127 {
		t.Errorf("%d of %d patterns are written of wildcards alone; want 127, the empty one and the stars and question marks up to six", chosen, examined)
	}
}

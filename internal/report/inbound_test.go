package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/ring"
)

// Trust policies a role of the account a bundle reads may hold toward
// another principal: one role of the account, by its ARN; one user; and a
// role of another account.
func trustingARN(arn string) string {
	return `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"` + arn + `"},"Action":"sts:AssumeRole"}]}`
}

func roleARN(name string) string { return "arn:aws:iam::" + bundleAccount + ":role/" + name }

// openGitHubTrust lets in a token of any repository on GitHub.
const openGitHubTrust = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"},"StringLike":{"token.actions.githubusercontent.com:sub":"repo:*"}}}]}`

const nothingOutside = "Nothing outside your company can assume this role."

// answerNamed is the answer the findings give the role called name.
func answerNamed(t *testing.T, f findingsShape, name string) Answer {
	t.Helper()
	for i := range f.Roles {
		if f.Roles[i].Name == name {
			return roleAnswer(t, f, i)
		}
	}
	t.Fatalf("no role %q in the findings", name)
	return Answer{}
}

// whoSaid is every way's who sentence of an answer, joined.
func whoSaid(a Answer) string {
	var out []string
	for _, g := range a.Grants {
		for _, p := range g.Populations {
			if p.Way != nil && p.Way.Who != nil {
				out = append(out, p.Way.Who.Sentence)
			}
		}
	}
	return strings.Join(out, " | ")
}

// saysNothingOutside reports whether an answer opens on the exact "nothing
// outside your company", or its verdict reads so: the claim a hop the read
// did not prove must never leave standing.
func saysNothingOutside(a Answer) bool {
	v := a.Verdict()
	return a.Headline != nil && a.Headline.Sentence == nothingOutside || !v.NotExact && (!v.Reaches || v.Outermost >= ring.Yours)
}

// A role whose trust names another role of the same account, by its ARN,
// lets in whoever can assume that role: where the bundle shows an
// outsider can, the door is not "nothing outside", and its way names the
// role it comes through and who can assume that one.
func TestARoleTrustingARoleAnyoneOnGitHubCanAssumeIsNotNothingOutside(t *testing.T) {
	bundle := bundleOf(t, nil, testRole{"ci", openGitHubTrust}, testRole{"admin", trustingARN(roleARN("ci"))})
	f := findingsOf(t, bundle, "")
	if ci := answerNamed(t, f, "ci"); ci.Headline == nil || ci.Headline.Sentence != "Anyone on GitHub can assume this role." {
		t.Fatalf("ci opens on %+v", ci.Headline)
	}
	admin := answerNamed(t, f, "admin")
	if saysNothingOutside(admin) {
		t.Fatalf("admin trusts role ci, which anyone on GitHub can assume, and reads %q, verdict %+v", admin.Headline.Sentence, admin.Verdict())
	}
	if v := admin.Verdict(); !v.Reaches || v.Outermost != ring.Anyone || !v.NotExact {
		t.Errorf("admin's verdict is %+v, want anyone, not exact", v)
	}
	if !strings.Contains(admin.Headline.Sentence, "role ci") {
		t.Errorf("admin's headline does not name the role it comes through: %q", admin.Headline.Sentence)
	}
	if who := whoSaid(admin); !strings.Contains(who, "role ci") || !strings.Contains(who, "anyone on GitHub can assume") {
		t.Errorf("admin's way does not name role ci and who can assume it: %q", who)
	}
}

// A grant to the account's root lets in every principal of the account
// whose own policies allow it, and who can act as those principals is not
// read: the door is not known, never "nothing outside", whatever else the
// bundle holds.
func TestARoleTrustingTheAccountsRootIsNotKnown(t *testing.T) {
	for _, roles := range [][]testRole{
		{{"ops", ownAccountTrust}},
		{{"ci", openGitHubTrust}, {"ops", ownAccountTrust}},
	} {
		f := findingsOf(t, bundleOf(t, nil, roles...), "")
		ops := answerNamed(t, f, "ops")
		if saysNothingOutside(ops) {
			t.Fatalf("%d roles: ops trusts the account's root and reads %q", len(roles), ops.Headline.Sentence)
		}
		if got := ops.Grants[0].Populations[0]; got.Place != "anyone" || got.State != "unknown" || got.Basis != "callers-not-followed" {
			t.Errorf("%d roles: ops's population is %s/%s/%s, want anyone/unknown/callers-not-followed", len(roles), got.Place, got.State, got.Basis)
		}
	}
}

// A Deny that spares a role of the account spares it whatever name stands
// beside it: one of another account, with a star that is a letter there, says
// nothing of whoever comes in through the role.
func TestARoleADenySparesIsFollowedWhateverNameStandsBesideIt(t *testing.T) {
	for _, spared := range []string{`"` + roleARN("ci") + `"`, `"arn:*:iam::999988887777:role/x","` + roleARN("ci") + `"`} {
		door := string(denyLeaves(
			`{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::`+bundleAccount+`:root"},"Action":"sts:AssumeRole","Condition":{"StringLike":{"aws:PrincipalArn":"`+roleARN("*")+`"}}}`,
			denyAll(`{"StringNotEquals":{"aws:PrincipalArn":[`+spared+`]}}`)))
		f := findingsOf(t, bundleOf(t, nil, testRole{"ci", githubTrust}, testRole{"deploy", door}), "")
		if a := answerNamed(t, f, "deploy"); saysNothingOutside(a) {
			t.Errorf("deploy, which spares %s, reads %q", spared, a.Headline.Sentence)
		}
	}
}

// A principal of an account the reader declares as theirs is one the scan
// did not read, so who can act as it is not known: a role of that account
// may itself let in anyone.
func TestAPrincipalOfAnotherDeclaredAccountIsNotKnown(t *testing.T) {
	for _, principal := range []string{"arn:aws:iam::444455556666:role/deployer", "arn:aws:iam::444455556666:root", "444455556666"} {
		policy := trustingARN(principal)
		f := findingsOf(t, bundleOf(t, nil, testRole{"cross", policy}), "aws:444455556666")
		if a := answerNamed(t, f, "cross"); saysNothingOutside(a) {
			t.Errorf("%s, bundle: reads %q", principal, a.Headline.Sentence)
		}
		if a := answerOf(t, AdmitsFor([]byte(policy), []byte("aws:444455556666"))); saysNothingOutside(a) {
			t.Errorf("%s, policy alone: reads %q", principal, a.Headline.Sentence)
		}
	}
}

// A chain is followed as far as the bundle goes: a role trusting a role
// that trusts one anyone on GitHub can assume names the role it trusts and
// the one the outsider comes in through; a cycle of roles ends, and lets
// in whoever any role on it lets in; a role trusting itself adds no one.
func TestAChainOfRolesIsFollowedThroughCyclesAndEnds(t *testing.T) {
	bundle := bundleOf(t, nil,
		testRole{"deploy", trustingARN(roleARN("build"))},
		testRole{"build", trustingARN(roleARN("ci"))},
		testRole{"ci", openGitHubTrust},
		testRole{"a", trustingARN(roleARN("b"))},
		testRole{"b", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"` + roleARN("a") + `"},"Action":"sts:AssumeRole"},{"Effect":"Allow","Principal":{"AWS":"` + roleARN("ci") + `"},"Action":"sts:AssumeRole"}]}`},
		testRole{"self", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"` + roleARN("self") + `"},"Action":"sts:AssumeRole"},{"Effect":"Allow","Principal":{"AWS":"` + roleARN("ci") + `"},"Action":"sts:AssumeRole"}]}`},
	)
	f := findingsOf(t, bundle, "")
	for _, name := range []string{"deploy", "build", "a", "b", "self"} {
		if a := answerNamed(t, f, name); saysNothingOutside(a) {
			t.Errorf("%s: reads %q", name, a.Headline.Sentence)
		}
	}
	if who := whoSaid(answerNamed(t, f, "deploy")); !strings.Contains(who, "role build") || !strings.Contains(who, "role ci") {
		t.Errorf("deploy's way does not name role build and role ci: %q", who)
	}
	again := Findings(bundle, nil, "cloudarq test")
	if !bytes.Equal(again, Findings(bundle, nil, "cloudarq test")) {
		t.Error("the findings differ between two reads of one bundle")
	}
}

// What the bundle proves the reader's own stays theirs: a user of the
// account, whom no trust policy lets anyone become; a role only such a
// user can assume, followed; a cycle of roles nobody else can assume; and
// a role that trusts nobody but itself.
func TestAHopTheBundleProvesYoursStaysNothingOutside(t *testing.T) {
	user := "arn:aws:iam::" + bundleAccount + ":user/alice"
	bundle := bundleOf(t, nil,
		testRole{"by-user", trustingARN(user)},
		testRole{"inner", trustingARN(user)},
		testRole{"outer", trustingARN(roleARN("inner"))},
		testRole{"p", trustingARN(roleARN("q"))},
		testRole{"q", trustingARN(roleARN("p"))},
		testRole{"alone", trustingARN(roleARN("alone"))},
	)
	f := findingsOf(t, bundle, "")
	for _, name := range []string{"by-user", "inner", "outer", "p", "q", "alone"} {
		if a := answerNamed(t, f, name); a.Headline == nil || a.Headline.Sentence != nothingOutside {
			t.Errorf("%s: reads %+v, want %q", name, a.Headline, nothingOutside)
		}
	}
}

// A role is named in a trust as IAM names it, whose role names differ in
// ASCII letters' case alone or are one role: so a trust naming KIOSK is
// the bundle's kiosk, followed, and stays the reader's own. A name equal
// to a role the bundle lists only under Unicode's case tables, as ÉCHO to
// écho, which IAM would not hold, is no role the bundle lists, so it is
// not followed, and the door is never "nothing outside" on another
// role's word; nor does a toolchain's Unicode version decide it.
func TestARoleNamedInATrustIsMatchedInASCIICaseAlone(t *testing.T) {
	user := "arn:aws:iam::" + bundleAccount + ":user/alice"
	bundle := bundleOf(t, nil,
		testRole{"kiosk", trustingARN(user)},
		testRole{"\u00e9cho", trustingARN(user)},
		testRole{"upper", trustingARN(roleARN("KIOSK"))},
		testRole{"latin", trustingARN(roleARN("\u00c9CHO"))},
	)
	f := findingsOf(t, bundle, "")
	if a := answerNamed(t, f, "upper"); a.Headline == nil || a.Headline.Sentence != nothingOutside {
		t.Errorf("upper trusts role KIOSK, the bundle's kiosk, and reads %+v, want %q", a.Headline, nothingOutside)
	}
	latin := answerNamed(t, f, "latin")
	if latin.Error != "" || latin.Headline == nil {
		t.Fatalf("latin is not answered: %q", latin.Error)
	}
	if saysNothingOutside(latin) {
		t.Fatalf("latin trusts role \u00c9CHO, which the bundle does not list, and reads %q", latin.Headline.Sentence)
	}
	if got := latin.Grants[0].Populations[0]; got.Place != "anyone" || got.State != "unknown" || got.Basis != "callers-not-followed" {
		t.Errorf("latin's population is %s/%s/%s, want anyone/unknown/callers-not-followed", got.Place, got.State, got.Basis)
	}
}

// An answer kept from a scan that followed a hop is re-marked without the
// bundle, which it does not carry: it is never re-marked as "nothing
// outside" on what only the bundle showed.
func TestARemarkWithoutTheBundleNeverSaysAHopIsNothingOutside(t *testing.T) {
	bundle := bundleOf(t, nil, testRole{"ci", openGitHubTrust}, testRole{"admin", trustingARN(roleARN("ci"))}, testRole{"ops", ownAccountTrust})
	f := findingsOf(t, bundle, "")
	for _, name := range []string{"admin", "ops"} {
		var kept []byte
		for _, r := range f.Roles {
			if r.Name == name {
				kept = r.Answer
			}
		}
		for _, now := range []string{"", "github:acme", "aws:444455556666"} {
			got := remarkNow(kept, now)
			if hasDeclined(got) {
				continue
			}
			if a := answerOf(t, got); saysNothingOutside(a) {
				t.Errorf("%s re-marked with %+q reads %q", name, now, a.Headline.Sentence)
			}
		}
	}
}

// whereSaid is what an answer says of where its grants land, as a reader
// sees it: the headline; each ring and line beside them with its state
// and the grants in it; and each population of each grant with its place,
// state and basis. Two answers alike in it place every grant alike.
func whereSaid(a Answer) string {
	var b strings.Builder
	if a.Headline != nil {
		b.WriteString(a.Headline.Sentence)
	}
	for _, r := range a.Rings {
		fmt.Fprintf(&b, " | %s %s %v", r.Place, r.State, r.GrantNumbers)
	}
	for _, g := range a.Grants {
		for _, p := range g.Populations {
			fmt.Fprintf(&b, " | grant %d: %s %s %s", g.Number, p.Place, p.State, p.Basis)
		}
	}
	return b.String()
}

// TestTheCorpusChainOfRolesIsNeverNothingOutside holds corpus case 16, the
// bundle of a role trusting a role anyone on GitHub can assume and one
// trusting the account's root, to its rationale, with no owner declared,
// with the account read declared and with owners it does not pin: admin
// comes in through role ci, ops is not known, and neither is ever
// "nothing outside", nor is the bundle's verdict exact. Each answer the
// scan kept, re-marked with each of those owners, places every grant
// where the scan with those owners does and writes its headline.
func TestTheCorpusChainOfRolesIsNeverNothingOutside(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(testdata, "bundles", "16-roles-trusting-roles", "bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := ReadBundle(raw)
	if err != nil {
		t.Fatal(err)
	}
	ownerLists := []string{"", "aws:111122223333", "github:acme", "aws:444455556666"}
	scans := map[string]findingsShape{}
	for _, owners := range ownerLists {
		f := findingsOf(t, raw, owners)
		scans[owners] = f
		if ci := answerNamed(t, f, "ci"); ci.Headline == nil || ci.Headline.Sentence != "Anyone on GitHub can assume this role." {
			t.Fatalf("owners %q: ci opens on %+v", owners, ci.Headline)
		}
		for _, c := range []struct{ name, headline, who string }{
			{"admin", "Not ruled out: anyone, through role ci.", "Anyone could assume this role: it trusts role ci, which anyone on GitHub can assume."},
			{"ops", "Not ruled out: anyone, through aws:111122223333.", "it trusts the principals of aws:111122223333"},
		} {
			a := answerNamed(t, f, c.name)
			if saysNothingOutside(a) {
				t.Errorf("owners %q: %s reads %q, verdict %+v", owners, c.name, a.Headline.Sentence, a.Verdict())
				continue
			}
			if a.Headline.Sentence != c.headline {
				t.Errorf("owners %q: %s opens on %q, want %q", owners, c.name, a.Headline.Sentence, c.headline)
			}
			if got := a.Grants[0].Populations[0]; got.Place != "anyone" || got.State != "unknown" || got.Basis != "callers-not-followed" {
				t.Errorf("owners %q: %s's population is %s/%s/%s, want anyone/unknown/callers-not-followed", owners, c.name, got.Place, got.State, got.Basis)
			}
			if who := whoSaid(a); !strings.Contains(who, c.who) {
				t.Errorf("owners %q: %s's way says %q, want it to say %q", owners, c.name, who, c.who)
			}
		}
		if v := b.Verdict([]byte(owners)); !v.Reaches || v.Outermost != ring.Anyone || !v.NotExact {
			t.Errorf("owners %q: the bundle's verdict is %+v, want anyone, not exact", owners, v)
		}
	}
	remarked := 0
	for _, upload := range ownerLists {
		for _, r := range scans[upload].Roles {
			for _, now := range ownerLists {
				got := remarkNow(r.Answer, now)
				if _, declined := declinedOf(got); declined {
					t.Errorf("%s kept with %q, re-marked with %q: declined: %s", r.Name, upload, now, got)
					continue
				}
				again, scan := answerOf(t, got), answerNamed(t, scans[now], r.Name)
				if saysNothingOutside(again) && !saysNothingOutside(scan) {
					t.Errorf("%s kept with %q, re-marked with %q, reads %q", r.Name, upload, now, again.Headline.Sentence)
				}
				if w, s := whereSaid(again), whereSaid(scan); w != s {
					t.Errorf("%s kept with %q, re-marked with %q:\n re-mark %s\n scan    %s", r.Name, upload, now, w, s)
				}
				remarked++
			}
		}
	}
	if remarked != len(ownerLists)*len(ownerLists)*3 {
		t.Fatalf("%d re-marks compared; want every one of the three roles kept with each owner list and re-marked with each", remarked)
	}
}

// corpusEstate is a bundle of the account a scan reads holding, as its
// roles, every AWS trust policy of the corpus: each document under
// testdata/policies, testdata/grants, testdata/rings and testdata/fixes,
// each answer case's, and each role of each bundle of testdata/bundles,
// one role each, at "/"; and how many roles it holds.
func corpusEstate(b *testing.B) ([]byte, int) {
	b.Helper()
	var documents []string
	for _, pattern := range []string{"policies/*.json", "grants/*/aws.json", "rings/*/aws.json", "fixes/*/aws.json"} {
		paths, err := filepath.Glob(filepath.Join(testdata, pattern))
		if err != nil {
			b.Fatal(err)
		}
		for _, p := range paths {
			raw, err := os.ReadFile(p)
			if err != nil {
				b.Fatal(err)
			}
			documents = append(documents, string(raw))
		}
	}
	answers, err := filepath.Glob(filepath.Join("testdata", "answers", "*", "aws.json"))
	if err != nil {
		b.Fatal(err)
	}
	bundles, err := filepath.Glob(filepath.Join(testdata, "bundles", "*", "bundle.json"))
	if err != nil {
		b.Fatal(err)
	}
	for _, p := range answers {
		raw, err := os.ReadFile(p)
		if err != nil {
			b.Fatal(err)
		}
		documents = append(documents, string(raw))
	}
	for _, p := range bundles {
		raw, err := os.ReadFile(p)
		if err != nil {
			b.Fatal(err)
		}
		if read, err := ReadBundle(raw); err == nil {
			for _, role := range read.Roles {
				documents = append(documents, string(role.Document))
			}
		}
	}
	var roles []any
	for i, d := range documents {
		name := fmt.Sprintf("role-%d", i)
		roles = append(roles, map[string]any{
			"Path": "/", "RoleName": name, "RoleId": fmt.Sprintf("AROA%d", i), "Arn": roleARN(name),
			"CreateDate": "2024-01-02T03:04:05Z", "AssumeRolePolicyDocument": d,
		})
	}
	raw, err := json.Marshal(map[string]any{
		"format": "cloudarq.collect/v1", "provider": "aws", "account": bundleAccount, "partition": "aws", "alias": "production",
		"collected_at": "2026-10-02T18:00:00Z", "collector": "cloudarq-collect 0.2.0",
		"pages": []any{map[string]any{"Roles": roles, "IsTruncated": false}}, "refused": []any{}, "limits": []any{},
	})
	if err != nil {
		b.Fatal(err)
	}
	return raw, len(roles)
}

// TestFollowingABundlesRolesProvesNoFix: a fix is proven by reading its
// policy again with a principal taken out, and following the roles of a
// bundle keeps none. So following a role many partners may assume
// allocates a fraction of what answering it does, where proving its fixes
// would cost as much again.
func TestFollowingABundlesRolesProvesNoFix(t *testing.T) {
	var partners []string
	for i := range 16 {
		partners = append(partners, fmt.Sprintf("arn:aws:iam::%012d:root", 222233330000+i))
	}
	principals, err := json.Marshal(partners)
	if err != nil {
		t.Fatal(err)
	}
	policy := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":` + string(principals) + `},"Action":"sts:AssumeRole"}]}`
	b := Bundle{Account: bundleAccount, Partition: "aws", Roles: []BundleRole{{Name: "partners", Arn: roleARN("partners"), Document: []byte(policy)}}}
	followed := b.Following(nil)
	proven := 0
	for _, g := range followed.AnswerFor(followed.Roles[0], nil).Grants {
		for _, p := range g.Populations {
			if p.Way.Fix != nil && p.Way.Fix.Status == fixProven {
				proven++
			}
		}
	}
	if proven != len(partners) {
		t.Fatalf("the answer proves %d fixes, not one for each of the %d partners, so this measures nothing", proven, len(partners))
	}
	following := testing.AllocsPerRun(3, func() { b.Following(nil) })
	answering := testing.AllocsPerRun(3, func() { followed.AnswerFor(followed.Roles[0], nil) })
	if following > answering/4 {
		t.Errorf("following the role allocates %.0f times, and answering it %.0f: its fixes are proven to follow it", following, answering)
	}
}

// BenchmarkFindingsOfTheCorpusEstate is the findings of every AWS trust
// policy of the corpus as the roles of one account, with no owner
// declared: the largest estate the corpus holds, each of whose roles
// a scan answers and follows.
func BenchmarkFindingsOfTheCorpusEstate(b *testing.B) {
	estate, roles := corpusEstate(b)
	b.ReportAllocs()
	for b.Loop() {
		Findings(estate, nil, "cloudarq test")
	}
	b.ReportMetric(float64(roles), "roles")
}

// BenchmarkFindingsOfTheLargestCorpusBundle is the findings of the
// bundle case of the corpus that lists the most roles, case 12's eight.
func BenchmarkFindingsOfTheLargestCorpusBundle(b *testing.B) {
	raw, err := os.ReadFile(filepath.Join(testdata, "bundles", "12-aws-service-linked-roles-acting-for-the-account", "bundle.json"))
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		Findings(raw, nil, "cloudarq test")
	}
}

// trustingAll is a trust policy holding every statement of the policies
// given, so the role lets in whoever any of them does.
func trustingAll(t *testing.T, policies ...string) string {
	t.Helper()
	var all []json.RawMessage
	for _, p := range policies {
		var doc struct{ Statement []json.RawMessage }
		if err := json.Unmarshal([]byte(p), &doc); err != nil {
			t.Fatal(err)
		}
		all = append(all, doc.Statement...)
	}
	b, err := json.Marshal(map[string]any{"Version": "2012-10-17", "Statement": all})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// A role someone outside gets into for certain opens on them, whatever
// else its trust leaves not known: a trust in the account's own root beside
// it takes nothing from what was proven, and "not ruled out" alone would
// read as if nothing were.
func TestAProvenWayInOpensTheHeadlineBesideOneNotKnown(t *testing.T) {
	const root, vendor = "arn:aws:iam::" + bundleAccount + ":root", "arn:aws:iam::444455556666:root"
	const service = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}`
	for _, c := range []struct{ name, policy, opens string }{
		{"anyone on GitHub", trustingAll(t, openGitHubTrust, trustingARN(root)), "Anyone on GitHub can assume this role; others are not ruled out."},
		{"a named outsider", trustingAll(t, trustingARN(vendor), trustingARN(root)), "A named outsider can assume this role; others are not ruled out."},
		{"a service too", trustingAll(t, openGitHubTrust, trustingARN(root), service), "Anyone on GitHub can assume this role; a cloud service can; others could."},
		{"nobody proven", trustingAll(t, trustingARN(root)), "Not ruled out: anyone, through aws:" + bundleAccount + "."},
	} {
		a := answerNamed(t, findingsOf(t, bundleOf(t, nil, testRole{"door", c.policy}), ""), "door")
		if a.Headline.Sentence != c.opens {
			t.Errorf("%s opens on %q, want %q", c.name, a.Headline.Sentence, c.opens)
		}
	}
}

// A hop the scan followed to the reader's own stays theirs while the owners
// are the ones it was scanned with. Any change of them may open the role it
// trusts, a Yes too: an id declared says which owner a name is, so a role
// held to that name under another id is no longer theirs. A No does where
// the account was theirs only as a member of the Organization declared. What
// a change opens only the bundle shows, so the hop is not known after one.
// Every answer is held to the scan's own with the owners declared now: where
// the scan finds someone outside, the re-mark never reads as if nobody were.
func TestAHopProvenYoursStaysSoWhileTheOwnersAreTheScans(t *testing.T) {
	const acme = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"},"StringLike":{"token.actions.githubusercontent.com:sub":"repo:acme/*"}}}]}`
	// a vendor's user, theirs only as a member of the Organization
	const vendorInOrganization = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::444455556666:user/v"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-exampleorgid"}}}]}`
	// a repository of the owner whose id is 2, whatever it is called
	const anotherAcme = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com","token.actions.githubusercontent.com:repository_owner_id":"2"},"StringLike":{"token.actions.githubusercontent.com:sub":"repo:acme/*"}}}]}`
	bundle := bundleOf(t, nil,
		testRole{"gid", anotherAcme}, testRole{"gid-door", trustingARN(roleARN("gid"))},
		testRole{"ok", trustingARN("arn:aws:iam::" + bundleAccount + ":user/alice")}, testRole{"hop", trustingARN(roleARN("ok"))},
		testRole{"build", acme}, testRole{"ship", trustingARN(roleARN("build"))},
		testRole{"both", trustingAll(t, openGitHubTrust, trustingARN(roleARN("ok")))},
		testRole{"admin", trustingARN(roleARN("both"))},
		testRole{"vendor", vendorInOrganization}, testRole{"behind", trustingARN(roleARN("vendor"))}, testRole{"further", trustingARN(roleARN("behind"))})
	scan := func(owners string) map[string][]byte {
		out := map[string][]byte{}
		for _, r := range findingsOf(t, bundle, owners).Roles {
			out[r.Name] = r.Answer
		}
		return out
	}
	var sets []string
	for _, github := range []string{"", "github:acme\n", "github:acme\ngithub:acme@1\n", "github:acme\ngithub:Acme@1\n"} {
		for _, organization := range []string{"", "aws:o-exampleorgid\n"} {
			for _, vendor := range []string{"", "aws:444455556666\n", "not:aws:444455556666\n", "not:aws:999988887777\n"} {
				sets = append(sets, github+organization+vendor)
			}
		}
	}
	scans := map[string]map[string][]byte{}
	for _, owners := range sets {
		scans[owners] = scan(owners)
	}
	stays, changed := 0, 0
	for _, then := range sets {
		kept := scans[then]
		for _, now := range sets {
			read := scans[now]
			still := then == now
			for name := range kept {
				got, want := answerOf(t, remarkNow(kept[name], now)), answerOf(t, read[name])
				if saysNothingOutside(got) && !saysNothingOutside(want) {
					t.Errorf("%s kept with %q, re-marked with %q reads %q, and the scan reads %q", name, then, now, got.Headline.Sentence, want.Headline.Sentence)
				}
				if still && saysNothingOutside(answerOf(t, kept[name])) {
					stays++
					if got.Headline.Sentence != nothingOutside {
						t.Errorf("%s kept with %q, re-marked with %q opens on %q", name, then, now, got.Headline.Sentence)
					}
				}
				if !still && name == "ship" {
					changed++
				}
			}
			if got := answerOf(t, remarkNow(kept["both"], now)); still && got.Headline.Sentence != "Anyone on GitHub can assume this role." {
				t.Errorf("both kept with %q, re-marked with %q opens on %q", then, now, got.Headline.Sentence)
			}
		}
	}
	if stays == 0 || changed == 0 {
		t.Fatalf("%d hops stayed theirs and %d met other owners; the rule went unexamined", stays, changed)
	}
}

// A role whose name is not the one its ARN ends in is not one IAM lists: a
// trust naming either would be followed to the wrong role, so the bundle is
// refused.
func TestARoleNamedOtherwiseThanItsARNIsRefused(t *testing.T) {
	bundle := bytes.Replace(bundleOf(t, nil, testRole{"ci", openGitHubTrust}, testRole{"x", trustingARN(roleARN("ci"))}), []byte(`"RoleName":"ci"`), []byte(`"RoleName":"closed"`), 1)
	var f struct{ Error string }
	if err := json.Unmarshal(Findings(bundle, nil, "test"), &f); err != nil || !strings.Contains(f.Error, "ci") {
		t.Errorf("answered with error %q, %v", f.Error, err)
	}
}

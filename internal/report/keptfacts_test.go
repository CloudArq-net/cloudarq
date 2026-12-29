package report

import (
	"bytes"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"

	"pgregory.net/rapid"

	"github.com/CloudArq-net/cloudarq/internal/ring"
)

// A re-mark places a scan's answer again with the facts the scan placed it
// by, which the answer keeps: what the conditions on aws:PrincipalOrgPaths
// of each grant's statement say of a caller's organisation, and the
// memberships the bundle held, the account read and the account that
// manages its Organization, each in that Organization. Placed again
// with any owners, it says what the scan says with them.

// organisationsRead are the ways a bundle reads the Organization of its
// account: a member of one another account manages, the account that
// manages its own, in none, refused it, and not read at all.
var organisationsRead = []struct {
	name string
	edit func(map[string]any)
}{
	{"a member", organizationMember(management, nil)},
	{"the management account", organizationMember(bundleAccount, nil)},
	{"in no Organization", statusOnly("not-a-member")},
	{"its Organization refused", statusOnly("refused")},
	{"its Organization not read", nil},
}

// otherOrg is an Organization the bundles do not read the account in.
const otherOrg = "o-otherorgid1"

// pathsCondition is a Condition holding aws:PrincipalOrgPaths under
// operator to values.
func pathsCondition(operator string, values ...string) string {
	return `{"` + operator + `":{"aws:PrincipalOrgPaths":["` + strings.Join(values, `","`) + `"]}}`
}

// byPaths are roles whose doors the conditions on aws:PrincipalOrgPaths of
// their statements pin, name or leave open: an organisation's root, a unit
// in it and its root exactly, either of two organisations, a start of an
// id, a pin beside a form that pins nothing, and an account trusted beside
// a pin.
var byPaths = []testRole{
	{"paths-organisation", trustOf(statement("", `{"AWS":"*"}`, `"sts:AssumeRole"`, pathsCondition("ForAnyValue:StringLike", orgID+"/*")))},
	{"paths-unit", trustOf(statement("", `{"AWS":"*"}`, `"sts:AssumeRole"`, pathsCondition("ForAnyValue:StringLike", orgID+"/r-ab12/ou-ab12-11111111/*")))},
	{"paths-root", trustOf(statement("", `"*"`, `"sts:AssumeRole"`, pathsCondition("ForAnyValue:StringEquals", orgID+"/r-ab12/")))},
	{"paths-either", trustOf(statement("", `{"AWS":"*"}`, `"sts:AssumeRole"`, pathsCondition("ForAnyValue:StringLike", otherOrg+"/*", orgID+"/*")))},
	{"paths-start", trustOf(statement("", `{"AWS":"*"}`, `"sts:AssumeRole"`, pathsCondition("ForAnyValue:StringLike", "o-example*")))},
	{"paths-beside", trustOf(statement("", `{"AWS":"*"}`, `"sts:AssumeRole"`, `{"ForAnyValue:StringLike":{"aws:PrincipalOrgPaths":"`+orgID+`/*"},"ForAllValues:StringLike":{"aws:PrincipalOrgPaths":"`+otherOrg+`/*"}}`))},
	{"paths-account", trustOf(statement("", `{"AWS":"arn:aws:iam::`+vendor+`:root"}`, `"sts:AssumeRole"`, pathsCondition("ForAnyValue:StringLike", orgID+"/*")))},
}

// byMembers are roles whose doors are placed by the memberships a bundle
// holds: the account that manages the Organization, trusted by its root, a
// role of it, its bare id, its account under "*" and a prefix of its ARNs,
// the last beside another Organization; and every principal of the
// Organization beside an account outside it.
var byMembers = []testRole{
	{"management-root", trustOf(statement("", `{"AWS":"arn:aws:iam::`+management+`:root"}`, `"sts:AssumeRole"`, ""))},
	{"management-role", trustOf(statement("", `{"AWS":"arn:aws:iam::`+management+`:role/x"}`, `"sts:AssumeRole"`, ""))},
	{"management-bare", trustOf(statement("", `{"AWS":"`+management+`"}`, `"sts:AssumeRole"`, ""))},
	{"management-under-anyone", trustOf(statement("", `{"AWS":"*"}`, `"sts:AssumeRole"`, `{"StringEquals":{"aws:PrincipalAccount":"`+management+`"}}`))},
	{"management-arns", trustOf(statement("", `{"AWS":"*"}`, `"sts:AssumeRole"`, `{"StringLike":{"aws:PrincipalArn":"arn:aws:iam::`+management+`:*"}}`))},
	{"management-in-another", trustOf(statement("", `{"AWS":"*"}`, `"sts:AssumeRole"`, `{"StringEquals":{"aws:PrincipalOrgID":"`+otherOrg+`","aws:PrincipalAccount":"`+management+`"}}`))},
	{"organisation-beside-an-account", trustOf(statement("", `{"AWS":["arn:aws:iam::555566667777:root","*"]}`, `"sts:AssumeRole"`, `{"StringEquals":{"aws:PrincipalOrgID":"`+orgID+`"}}`))},
}

// ownersBesideTheOrganisation are owners declared about the Organization,
// the account that manages it, an account outside it, another
// Organization and the account read, yes and No and both, alone and side
// by side, and owners no door here is pinned to.
var ownersBesideTheOrganisation = []string{
	"",
	"aws:" + orgID,
	"not:aws:" + orgID,
	"aws:" + management,
	"not:aws:" + management,
	"aws:" + orgID + "\nnot:aws:" + management,
	"aws:" + orgID + "\nnot:aws:" + vendor,
	"aws:" + orgID + "\nnot:aws:" + otherOrg,
	"aws:" + orgID + "\nnot:aws:" + management + "\naws:" + management,
	"aws:" + orgID + "\nnot:aws:" + orgID + "\nnot:aws:" + management,
	"aws:" + vendor + "\nnot:aws:" + bundleAccount,
	"github:acme",
}

// remarkedAsScanned holds the re-mark of every role of bundle, as the scan
// kept it with the owners kept and in every form it may be kept in, with
// each of the owners now, to the scan's own answer with those owners:
// byte for byte, but for the keys of its findings, which name a role no
// answer names. It returns how many re-marks it compared.
func remarkedAsScanned(t *testing.T, name string, bundle []byte, roles []testRole, kept, now []string) int {
	t.Helper()
	compared := 0
	scans := map[string]findingsShape{}
	scan := func(owners string) findingsShape {
		f, ok := scans[owners]
		if !ok {
			if f = findingsOf(t, bundle, owners); f.Error != "" || len(f.Roles) != len(roles) {
				t.Fatalf("%s, owners %+q: error %q, %d roles", name, owners, f.Error, len(f.Roles))
			}
			scans[owners] = f
		}
		return f
	}
	for _, upload := range kept {
		for _, owners := range now {
			for i, r := range roles {
				want := asPlacedAgain(roleUnkeyed(t, scan(owners).Roles[i].Answer))
				for _, kf := range keptForms {
					got := unkeyed(remarkNow(kf.form(t, scan(upload).Roles[i].Answer), owners))
					if compared++; !bytes.Equal(got, want) {
						t.Errorf("%s, %s kept with %+q %s, re-marked with %+q: not what the scan says\n got %s\nwant %s", name, r.name, upload, kf.name, owners, got, want)
					}
				}
			}
		}
	}
	return compared
}

// drawnBundle is a bundle of one role, "drawn", trusting policy, as
// bundleOf writes one with edit, for a property, which bundleOf's test
// is not.
func drawnBundle(t fataler, edit func(map[string]any), policy string) []byte {
	b := map[string]any{
		"format": "cloudarq.collect/v1", "provider": "aws", "account": bundleAccount, "partition": "aws", "alias": "production",
		"collected_at": "2026-10-02T18:00:00Z", "collector": "cloudarq-collect 0.2.0",
		"pages": []any{map[string]any{"IsTruncated": false, "Roles": []any{map[string]any{
			"Path": "/", "RoleName": "drawn", "RoleId": "AROADRAWN", "Arn": "arn:aws:iam::" + bundleAccount + ":role/drawn",
			"CreateDate": "2024-01-02T03:04:05Z", "AssumeRolePolicyDocument": policy,
		}}}},
		"refused": []any{map[string]any{"call": "iam:ListAccountAliases", "code": "AccessDenied", "message": "not authorized"}},
		"limits":  []any{},
	}
	if edit != nil {
		edit(b)
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatalf("%v", err)
	}
	return raw
}

// TestAReMarkReadsPrincipalOrgPathsAsTheScanDid: a door that the
// conditions on aws:PrincipalOrgPaths of its statement pin to an
// organisation is placed by what the scan read of them, which the answer
// keeps: re-marked with any owners, in a bundle that reads its account in
// any Organization or in none, it is what the scan says with them, never
// declined as an answer this build does not write, and the client's own
// Organization, declared, is theirs, which lets in whoever can act as its
// principals, not read: anyone, not known. A policy read alone is
// re-marked as it is read.
func TestAReMarkReadsPrincipalOrgPathsAsTheScanDid(t *testing.T) {
	compared := 0
	for _, o := range organisationsRead {
		bundle := bundleOf(t, o.edit, byPaths...)
		compared += remarkedAsScanned(t, o.name, bundle, byPaths, []string{"", "aws:" + orgID}, ownersBesideTheOrganisation)
		declared := findingsOf(t, bundle, "aws:"+orgID)
		if _, doors, ok := organisationDoors(t, declared.Roles[0].Answer); !ok || !slices.Equal(doors, []string{"anyone unknown"}) {
			t.Errorf("%s: with the Organization declared, the scan places the door its path pins %q; this test holds the re-mark to anyone, not known", o.name, doors)
		}
	}
	for _, r := range byPaths {
		for _, owners := range ownersBesideTheOrganisation {
			got, want := remarkNow(AdmitsFor([]byte(r.document), nil), owners), asPlacedAgain(AdmitsFor([]byte(r.document), []byte(owners)))
			if compared++; !bytes.Equal(got, want) {
				t.Errorf("%s read alone, re-marked with %+q: not what reading it says\n got %s\nwant %s", r.name, owners, got, want)
			}
		}
	}
	t.Logf("%d re-marks compared", compared)
}

// TestAReMarkHoldsTheMembersTheScanRead: the scan reads the account
// that manages the Organization in it, so declaring the Organization makes
// a door that account is let in through the client's, and so not known,
// since who can act as its principals is not read; and a No about that
// account beside the Organization declared is no answer. The
// answer keeps the memberships the scan read, so a re-mark with any owners
// is what the scan says with them: the management account is never "Not
// ruled out: a named outsider" after the Organization is declared, a door
// no named outsider can pass is never one a named outsider can assume, and
// a door the scan places with a named outsider is never placed as yours.
// So for the roles AWS made for the services acting for the Organization.
func TestAReMarkHoldsTheMembersTheScanRead(t *testing.T) {
	roles := slices.Clone(byMembers)
	for _, s := range actingForTheOrganisation {
		roles = append(roles, linkedRoleAt(s.service, s.role))
	}
	compared := 0
	for _, o := range organisationsRead {
		compared += remarkedAsScanned(t, o.name, bundleOf(t, o.edit, roles...), roles, []string{"", "aws:" + orgID + "\nnot:aws:" + management}, ownersBesideTheOrganisation)
	}
	declared := findingsOf(t, bundleOf(t, organizationMember(management, nil), roles...), "aws:"+orgID)
	if a := roleAnswer(t, declared, 0); a.Headline == nil || a.Headline.Sentence != "Not ruled out: anyone, through aws:111122223333." {
		t.Errorf("with the Organization declared, the scan says of the management account's root %+v; this test holds the re-mark to anyone not ruled out, through that account", a.Headline)
	}
	t.Logf("%d re-marks compared", compared)
}

// TestARemarkIsTheScanOverOrganisationsAndPaths: over drawn trust
// policies whose doors turn on the Organization a bundle reads, by
// aws:PrincipalOrgPaths under every form it is read in or not, by
// aws:PrincipalOrgID and aws:PrincipalAccount, or by the accounts the
// bundle holds in it, in a bundle that reads its account in any
// Organization or in none, the answer the scan kept with drawn owners,
// re-marked with other drawn owners, Nos among them, is what the scan says
// with those: Remark(kept, now) is Findings(now).
func TestARemarkIsTheScanOverOrganisationsAndPaths(t *testing.T) {
	principals := []string{`"*"`, `{"AWS":"*"}`, `{"AWS":"arn:aws:iam::` + management + `:root"}`, `{"AWS":"` + management + `"}`, `{"AWS":"arn:aws:iam::` + vendor + `:root"}`, `{"AWS":"arn:aws:iam::` + bundleAccount + `:root"}`, `{"AWS":["arn:aws:iam::` + vendor + `:root","*"]}`}
	operators := []string{"ForAnyValue:StringLike", "ForAnyValue:StringEquals", "ForAllValues:StringLike", "ForAnyValue:StringLikeIfExists", "StringLike", "ForAnyValue:StringNotLike", "forAnyValue:StringLike"}
	paths := []string{orgID + "/*", orgID + "/r-ab12/", orgID + "/r-ab12/ou-ab12-11111111/*", otherOrg + "/*", "o-example*", "*/r-ab12/*", orgID, "${aws:PrincipalOrgID}/*", "o-exampleorgid/r-ab12/ou-*"}
	others := []string{`"aws:PrincipalOrgID":"` + orgID + `"`, `"aws:PrincipalOrgID":"` + otherOrg + `"`, `"aws:PrincipalAccount":"` + management + `"`, `"aws:PrincipalAccount":"` + vendor + `"`}
	lines := []string{"aws:" + orgID, "not:aws:" + orgID, "aws:" + management, "not:aws:" + management, "aws:" + vendor, "not:aws:" + vendor, "aws:" + otherOrg, "not:aws:" + otherOrg, "not:aws:" + bundleAccount, "github:acme"}
	owners := func(t *rapid.T, label string) string {
		return strings.Join(rapid.SliceOfN(rapid.SampledFrom(lines), 0, 4).Draw(t, label), "\n")
	}
	moved := 0
	rapid.Check(t, func(t *rapid.T) {
		var conditions []string
		for range rapid.IntRange(0, 2).Draw(t, "conditions on the paths") {
			operator := rapid.SampledFrom(operators).Draw(t, "operator")
			values := rapid.SliceOfNDistinct(rapid.SampledFrom(paths), 1, 2, func(s string) string { return s }).Draw(t, "paths")
			conditions = append(conditions, `"`+operator+`":{"aws:PrincipalOrgPaths":["`+strings.Join(values, `","`)+`"]}`)
		}
		slices.Sort(conditions)
		conditions = slices.CompactFunc(conditions, func(a, b string) bool { return a[:strings.Index(a, ":{")] == b[:strings.Index(b, ":{")] })
		if other := rapid.SliceOfNDistinct(rapid.SampledFrom(others), 0, 2, func(s string) string { return s[:strings.Index(s, `":`)] }).Draw(t, "other conditions"); len(other) > 0 {
			conditions = append(conditions, `"StringEquals":{`+strings.Join(other, ",")+`}`)
		}
		condition := ""
		if len(conditions) > 0 {
			condition = "{" + strings.Join(conditions, ",") + "}"
		}
		policy := trustOf(statement("", rapid.SampledFrom(principals).Draw(t, "principal"), `"sts:AssumeRole"`, condition))
		o := rapid.SampledFrom(organisationsRead).Draw(t, "organisation read")
		bundle := drawnBundle(t, o.edit, policy)
		upload, now := owners(t, "owners kept"), owners(t, "owners now")
		kept, scanned := oneRoleFindings(t, bundle, upload).Roles[0].Answer, oneRoleFindings(t, bundle, now).Roles[0].Answer
		want := asPlacedAgain(roleUnkeyed(t, scanned))
		for _, kf := range keptForms {
			if got := unkeyed(remarkNow(kf.form(t, kept), now)); !bytes.Equal(got, want) {
				t.Fatalf("%s, %s kept with %+q %s, re-marked with %+q: not what the scan says\n got %s\nwant %s", o.name, policy, upload, kf.name, now, got, want)
			}
		}
		if !bytes.Equal(roleUnkeyed(t, kept), roleUnkeyed(t, scanned)) {
			moved++
		}
	})
	if moved == 0 {
		t.Fatal("no drawn owners moved an answer, so no re-mark placed anything again")
	}
}

// TestTheHandWritesWhatTheScanReadAsEncodingJSONDoes: the answer is written
// by hand, and TestRenderMatchesEncodingJSON holds the hand to the bytes
// json.Marshal writes from the same Answer over the corpus, no document of
// which writes a condition on aws:PrincipalOrgPaths. This holds the hand
// there for the reading every grant of AWS principals keeps of one, read
// alone and as a role of an account held in an Organization beside the
// account that manages it, the account alone, or none, whose memberships
// the echo keeps.
func TestTheHandWritesWhatTheScanReadAsEncodingJSONDoes(t *testing.T) {
	member, _ := ring.HeldMember(bundleAccount, orgID)
	manager, _ := ring.HeldMember(management, orgID)
	read := Bundle{Account: bundleAccount}.recognised()
	kept := map[string]int{}
	for _, r := range slices.Concat(byPaths, byMembers) {
		for _, recognised := range [][]ring.Declaration{nil, read, append(slices.Clip(read), member), append(slices.Clip(read), member, manager)} {
			account := ""
			if recognised != nil {
				account = bundleAccount
			}
			for _, owners := range []string{"", "aws:" + orgID + "\nnot:aws:" + management} {
				a := admitsRecognising([]byte(r.document), []byte(owners), account, recognised)
				want, err := json.Marshal(a)
				if err != nil {
					t.Fatal(err)
				}
				if got := admitsWith(nil, []byte(r.document), []byte(owners), account, recognised); !bytes.Equal(got, want) {
					t.Fatalf("%s, %d recognised, owners %+q: the hand and encoding/json differ at byte %d\n got %s\nwant %s", r.name, len(recognised), owners, firstDifference(got, want), got, want)
				}
				for _, g := range a.Grants {
					if g.OrgPaths != nil {
						kept["orgPaths"]++
					}
				}
				if a.Declarations != nil && a.Declarations.Memberships != nil {
					kept["memberships "+strconv.Itoa(len(*a.Declarations.Memberships))]++
				}
			}
		}
	}
	for _, k := range []string{"orgPaths", "memberships 0", "memberships 1", "memberships 2"} {
		if kept[k] == 0 {
			t.Errorf("no answer kept %s, so the hand was not held to it", k)
		}
	}
}

// TestARemarkDeclinesWhatTheScanReadKeptOtherwise: the memberships and the
// readings of aws:PrincipalOrgPaths an answer keeps place its grants, so
// an answer that keeps them otherwise than this build writes them is
// declined as an answer this build does not write, never placed by them:
// memberships left out beside the account recognised, or kept beside none;
// another account's first, a second of the account read or in another
// Organization, a third, an ID written otherwise than a declaration reads
// it; one membership where the findings say another account manages the
// Organization; and a reading left out of the grant it placed, kept on a
// grant of another issuer, or one that says nothing, holds a list left
// out, a pin of no organisation, or an id or a start that is not an
// organisation's. An answer whose echo is taken off whole is a policy read
// alone, so the role AWS made for AWS Organizations is placed again with
// no Organization, and declined.
func TestARemarkDeclinesWhatTheScanReadKeptOtherwise(t *testing.T) {
	besideAService := testRole{"paths-beside-a-service", trustOf(
		statement("", `{"AWS":"*"}`, `"sts:AssumeRole"`, pathsCondition("ForAnyValue:StringLike", orgID+"/*")),
		statement("", `{"Service":"lambda.amazonaws.com"}`, `"sts:AssumeRole"`, ""))}
	member := findingsOf(t, bundleOf(t, organizationMember(management, nil), byMembers[0], byPaths[0], linkedRoleAt(actingForTheOrganisation[0].service, actingForTheOrganisation[0].role), besideAService), "")
	edit := func(answer []byte, change func(a map[string]any)) []byte {
		var a map[string]any
		if err := json.Unmarshal(answer, &a); err != nil {
			t.Fatal(err)
		}
		change(a)
		b, err := json.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	echo := func(a map[string]any) map[string]any { return a["declarations"].(map[string]any) }
	memberships := func(pairs ...string) func(a map[string]any) {
		return func(a map[string]any) {
			var m []any
			for i := 0; i < len(pairs); i += 2 {
				m = append(m, map[string]any{"account": pairs[i], "organization": pairs[i+1]})
			}
			echo(a)["memberships"] = m
		}
	}
	paths := func(change func(p map[string]any)) func(a map[string]any) {
		return func(a map[string]any) {
			for _, g := range a["grants"].([]any) {
				if p, ok := g.(map[string]any)["orgPaths"].(map[string]any); ok {
					change(p)
				}
			}
		}
	}
	managed, pinned, organizations, twoIssuers := member.Roles[0].Answer, member.Roles[1].Answer, member.Roles[2].Answer, member.Roles[3].Answer
	if !bytes.Contains(pinned, []byte(`"orgPaths":{"pins":[["`+orgID+`"]]`)) || !bytes.Contains(managed, []byte(`"memberships":[{"account":"`+bundleAccount+`","organization":"`+orgID+`"},{"account":"`+management+`","organization":"`+orgID+`"}]`)) {
		t.Fatalf("the answers kept do not keep what this test edits:\n%s\n%s", managed, pinned)
	}
	for _, c := range []struct {
		name   string
		answer []byte
	}{
		{"memberships left out", edit(managed, func(a map[string]any) { delete(echo(a), "memberships") })},
		{"memberships beside no account", edit(managed, func(a map[string]any) { delete(echo(a), "recognitions") })},
		{"another account's first", edit(managed, memberships(management, orgID, bundleAccount, orgID))},
		{"the account read twice", edit(managed, memberships(bundleAccount, orgID, bundleAccount, orgID))},
		{"a second in another Organization", edit(managed, memberships(bundleAccount, orgID, management, otherOrg))},
		{"a third", edit(managed, memberships(bundleAccount, orgID, management, orgID, vendor, orgID))},
		{"an account as a declaration", edit(managed, memberships("aws:"+bundleAccount, orgID))},
		{"an Organization in capitals", edit(managed, memberships(bundleAccount, strings.ToUpper(orgID)))},
		{"the account read alone, managed by another", edit(managed, memberships(bundleAccount, orgID))},
		{"a reading left out", edit(pinned, func(a map[string]any) {
			for _, g := range a["grants"].([]any) {
				delete(g.(map[string]any), "orgPaths")
			}
		})},
		{"a reading emptied", edit(pinned, paths(func(p map[string]any) { clear(p) }))},
		{"a reading on another issuer", edit(twoIssuers, func(a map[string]any) {
			g := a["grants"].([]any)
			one, other := g[0].(map[string]any), g[1].(map[string]any)
			if one["orgPaths"] == nil {
				one, other = other, one
			}
			if one["orgPaths"] == nil || other["orgPaths"] != nil {
				t.Fatalf("not one of two grants keeps a reading: %v", g)
			}
			other["orgPaths"] = one["orgPaths"]
		})},
		{"a reading that says nothing", edit(pinned, paths(func(p map[string]any) { p["pins"] = []any{} }))},
		{"a list left out", edit(pinned, paths(func(p map[string]any) { p["starts"] = nil }))},
		{"a pin of no organisation", edit(pinned, paths(func(p map[string]any) { p["pins"] = []any{[]any{}} }))},
		{"a pin of one twice", edit(pinned, paths(func(p map[string]any) { p["pins"] = []any{[]any{orgID, orgID}} }))},
		{"an id in capitals", edit(pinned, paths(func(p map[string]any) { p["pins"] = []any{[]any{strings.ToUpper(orgID)}} }))},
		{"a start of no id", edit(pinned, paths(func(p map[string]any) { p["starts"] = []any{"o-"} }))},
		{"a name that is no id", edit(pinned, paths(func(p map[string]any) { p["names"] = []any{"r-ab12"} }))},
		{"the echo taken off", edit(organizations, func(a map[string]any) { delete(a, "declarations") })},
	} {
		if d, declined := declinedOf(remarkNow(c.answer, "aws:"+orgID)); !declined || d.Declined != "answer" {
			t.Errorf("%s: re-marked as %s; want declined as an answer this build does not write", c.name, remarkNow(c.answer, "aws:"+orgID))
		}
	}
	for _, kept := range [][]byte{managed, pinned, organizations, twoIssuers} {
		if _, declined := declinedOf(remarkNow(kept, "aws:"+orgID)); declined {
			t.Fatalf("the answer kept, unchanged, is declined:\n%s", kept)
		}
	}
}

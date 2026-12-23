package report

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// The roles the cases below read: a service-linked role, on the path AWS
// keeps for one and trusting its service alone; a role anybody may make at
// "/" with the same trust; and one on the service's path whose trust admits
// an account beside the service, which the path's claim falls short of.
var (
	serviceLinked   = testRole{"aws-service-role/lambda.amazonaws.com/AWSServiceRoleForLambda", serviceTrust}
	serviceAtRoot   = testRole{"lambda", serviceTrust}
	serviceAndOther = testRole{"aws-service-role/lambda.amazonaws.com/AWSServiceRoleForLambda", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com","AWS":"arn:aws:iam::123456789012:root"},"Action":"sts:AssumeRole"}]}`}
)

// withoutPaths lists every role with no path, as a bundle written before
// the engine read paths does.
func withoutPaths(b map[string]any) {
	for _, page := range b["pages"].([]any) {
		for _, role := range page.(map[string]any)["Roles"].([]any) {
			delete(role.(map[string]any), "Path")
		}
	}
}

// rcpCases are bundles of one role each, by what the bundle records of the
// three facts AWS gives for its resource control policies not applying:
// the role is a service-linked role, it is in its AWS Organization's
// management account, or its account is in no AWS Organization. Each fact
// is held known true, known false and absent; why is what the answer says
// keeps the bound off, empty where the bound stays.
var rcpCases = []struct {
	name string
	edit func(map[string]any)
	role testRole
	why  string
}{
	{"a service-linked role, its Organization not read", nil, serviceLinked, "service-linked-role"},
	{"a service-linked role in a member account", organizationMember(management, nil), serviceLinked, "service-linked-role"},
	{"a service-linked role in the management account", organizationMember(bundleAccount, nil), serviceLinked, "service-linked-role"},
	{"the service's trust at /", nil, serviceAtRoot, ""},
	{"the service's path, its trust admitting an account beside it", nil, serviceAndOther, ""},
	{"the service's path not listed", withoutPaths, serviceLinked, ""},
	{"the management account", organizationMember(bundleAccount, nil), testRole{"deploy", githubTrust}, "management-account"},
	{"the management account, an AWS principal trusted", organizationMember(bundleAccount, nil), testRole{"deploy", ownAccountTrust}, "management-account"},
	{"a member account", organizationMember(management, nil), testRole{"deploy", githubTrust}, ""},
	{"an account in no Organization", statusOnly("not-a-member"), testRole{"deploy", githubTrust}, "not-a-member"},
	{"an account in no Organization, an AWS principal trusted", statusOnly("not-a-member"), testRole{"deploy", managementTrust}, "not-a-member"},
	{"the Organization refused", statusOnly("refused"), testRole{"deploy", githubTrust}, ""},
	{"the Organization not read", nil, testRole{"deploy", githubTrust}, ""},
}

// rcpKept is the role's answer in the findings of its case, with owners.
func rcpKept(t *testing.T, edit func(map[string]any), role testRole, owners string) []byte {
	t.Helper()
	return oneRoleFindings(t, bundleOf(t, edit, role), owners).Roles[0].Answer
}

// rcpsOf is what an answer says keeps the organisation's resource control
// policies off its bounds, read from its JSON: empty where it says nothing.
func rcpsOf(t *testing.T, answer []byte) string {
	t.Helper()
	var v struct {
		Why string `json:"rcpsDoNotApply"`
	}
	if err := json.Unmarshal(answer, &v); err != nil {
		t.Fatal(err)
	}
	return v.Why
}

// awsBoundIDs are an answer's bounds by id, in order.
func awsBoundIDs(a Answer) []string { return boundIDs(GCPAnswer{Answer: a}) }

// TestABundleNamesTheRCPBoundOnlyWhereItCanApply: where a bundle records
// that the organisation's resource control policies do not apply to the
// role, its answer says which fact shows it and names every bound the
// policy read alone names but them, its line naming those alone, and none
// at all where they were the only one; where the bundle records none of
// the facts, or does not say, the answer names every bound the policy read
// alone names. A trust policy read alone shows none of the facts, so its
// answer names them always.
func TestABundleNamesTheRCPBoundOnlyWhereItCanApply(t *testing.T) {
	lifted, kept := 0, 0
	for _, c := range rcpCases {
		raw := rcpKept(t, c.edit, c.role, "")
		a := answerOf(t, raw)
		aloneRaw := AdmitsFor([]byte(c.role.document), nil)
		alone := answerOf(t, aloneRaw)
		if rcpsOf(t, aloneRaw) != "" || len(awsBoundIDs(alone)) == 0 || awsBoundIDs(alone)[0] != rcpBound {
			t.Fatalf("%s: the policy read alone says %q and names %v; it must name the resource control policies first", c.name, rcpsOf(t, aloneRaw), awsBoundIDs(alone))
		}
		want := awsBoundIDs(alone)
		if c.why != "" {
			want = want[1:]
			lifted++
		} else {
			kept++
		}
		if rcpsOf(t, raw) != c.why || !slices.Equal(awsBoundIDs(a), want) {
			t.Errorf("%s: the answer says %q and names %v; want %q and %v", c.name, rcpsOf(t, raw), awsBoundIDs(a), c.why, want)
			continue
		}
		switch {
		case len(want) == 0 && a.Bounds != nil:
			t.Errorf("%s: no bound is left, and the answer carries %+v", c.name, a.Bounds)
		case len(want) > 0 && c.why != "":
			var names []string
			for _, id := range want {
				names = append(names, boundName(id, ""))
			}
			if a.Bounds.Sentence != boundsWords(names) {
				t.Errorf("%s: the line of bounds reads %q; want %q", c.name, a.Bounds.Sentence, boundsWords(names))
			}
		case c.why == "" && a.Bounds.Items[0] != alone.Bounds.Items[0]:
			t.Errorf("%s: the resource control policies' bound is %+v; read alone, %+v", c.name, a.Bounds.Items[0], alone.Bounds.Items[0])
		}
		text := a.Text(Options{})
		if names := bytes.Contains([]byte(text), []byte("resource control policies")); names != (c.why == "") {
			t.Errorf("%s: the text names the resource control policies: %v\n%s", c.name, names, text)
		}
	}
	if lifted == 0 || kept == 0 {
		t.Fatalf("%d cases lift the bound and %d keep it; both must be positive", lifted, kept)
	}
}

// TestARemarkSaysTheRCPBoundAgainFromTheFactKept: a re-mark trusts no
// bounds kept. It names the organisation's resource control policies
// exactly where the fact the answer kept says nothing keeps them off, so a
// kept answer re-marked with other owners is the findings' answer with
// those owners, a bound taken out or put back by hand is said again, and a
// fact this build does not write, or one the answer's own findings
// contradict, declines the answer.
func TestARemarkSaysTheRCPBoundAgainFromTheFactKept(t *testing.T) {
	for _, c := range rcpCases {
		kept := rcpKept(t, c.edit, c.role, "")
		for _, now := range []string{"", "github:acme", "aws:" + bundleAccount, "aws:444455556666"} {
			want := asPlacedAgain(unkeyed(rcpKept(t, c.edit, c.role, now)))
			for _, kf := range keptForms {
				if got := unkeyed(remarkNow(kf.form(t, kept), now)); !bytes.Equal(got, want) {
					t.Errorf("%s, re-marked %s with %q:\n got %s\nwant %s", c.name, kf.name, now, got, want)
				}
			}
		}
		// the bounds kept, taken out and put back, move nothing
		var v map[string]any
		if err := json.Unmarshal(kept, &v); err != nil {
			t.Fatal(err)
		}
		delete(v, "bounds")
		stripped, _ := json.Marshal(v)
		if got := unkeyed(remarkNow(stripped, "")); !bytes.Equal(got, asPlacedAgain(unkeyed(kept))) {
			t.Errorf("%s: the bounds taken out are not said again:\n got %s\nwant %s", c.name, got, kept)
		}
		v["bounds"] = map[string]any{"sentence": "This can narrow the rings and was not read: the organisation's resource control policies.",
			"items": []any{map[string]any{"bound": rcpBound, "sentence": boundWords(rcpBound, "")}}}
		forged, _ := json.Marshal(v)
		if got := unkeyed(remarkNow(forged, "")); !bytes.Equal(got, asPlacedAgain(unkeyed(kept))) {
			t.Errorf("%s: the bounds put in by hand are kept:\n got %s\nwant %s", c.name, got, kept)
		}
	}

	// a fact this build does not write, one the findings contradict, and a
	// service-linked role whose grants are not its service's alone
	member := rcpKept(t, organizationMember(management, nil), testRole{"deploy", managementTrust}, "")
	atManagement := rcpKept(t, organizationMember(bundleAccount, nil), testRole{"deploy", managementTrust}, "")
	none := rcpKept(t, statusOnly("not-a-member"), testRole{"deploy", managementTrust}, "")
	if len(inputsOf(t, member)) == 0 || len(inputsOf(t, atManagement)) == 0 || len(inputsOf(t, none)) == 0 {
		t.Fatal("an answer below keeps no finding, so nothing says where its role is")
	}
	with := func(answer []byte, why string) []byte {
		var v map[string]any
		if err := json.Unmarshal(answer, &v); err != nil {
			t.Fatal(err)
		}
		if why == "" {
			delete(v, "rcpsDoNotApply")
		} else {
			v["rcpsDoNotApply"] = why
		}
		b, _ := json.Marshal(v)
		return b
	}
	for _, c := range []struct {
		name   string
		answer []byte
	}{
		{"a fact no build writes", with(member, "outside-the-organization")},
		{"a fact in another case", with(none, "Not-A-Member")},
		{"the management account, a finding saying it is not", with(member, "management-account")},
		{"no Organization, a finding saying the role is in a member account", with(member, "not-a-member")},
		{"no Organization, a finding saying the role is in the management account", with(atManagement, "not-a-member")},
		{"the management account, a finding saying the Organization is not known", with(none, "management-account")},
		{"no fact, a finding saying the role is in the management account", with(atManagement, "")},
		{"a service-linked role, GitHub's provider trusted", with(rcpKept(t, organizationMember(management, nil), testRole{"deploy", githubTrust}, ""), "service-linked-role")},
		{"a service-linked role, a finding kept", with(rcpKept(t, organizationMember(management, nil), testRole{"deploy", githubSubject(`"repo:*"`)}, ""), "service-linked-role")},
		{"a service-linked role, an account trusted", with(rcpKept(t, organizationMember(management, nil), testRole{"deploy", strangerTrust}, ""), "service-linked-role")},
		{"a service-linked role, any AWS principal trusted", with(rcpKept(t, nil, testRole{"deploy", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}`}, ""), "service-linked-role")},
		{"a service-linked role, two services trusted", with(rcpKept(t, nil, testRole{"deploy", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":["lambda.amazonaws.com","ec2.amazonaws.com"]},"Action":"sts:AssumeRole"}]}`}, ""), "service-linked-role")},
		{"a service-linked role, its service only denied", with(rcpKept(t, nil, testRole{"deploy", `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}`}, ""), "service-linked-role")},
	} {
		if d, ok := declinedOf(remarkNow(c.answer, "")); !ok || d.Declined != "answer" {
			t.Errorf("%s: re-marked, not declined as an answer this build does not write", c.name)
		}
	}
}

// TestABundlesAnswerWithNoBoundsKeepsItsBlocks: an answer whose bounds the
// bundle's facts empty, with no owner declared, still ends the block of
// what is in no ring before its first grant: a line saying a grant refuses
// or admits nobody is never run into the grant's heading.
func TestABundlesAnswerWithNoBoundsKeepsItsBlocks(t *testing.T) {
	refusing := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"},{"Effect":"Deny","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:SourceAccount":"444455556666"}}}]}`
	nobody := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"},{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"s3:GetObject"}]}`
	for _, c := range []struct {
		name, line string
		edit       func(map[string]any)
		role       testRole
	}{
		{"the management account, a grant refusing", "Grant 2 refuses", organizationMember(bundleAccount, nil), testRole{"lambda", refusing}},
		{"a service-linked role, a grant admitting nobody", "Grant 2 admits nobody", nil, testRole{"aws-service-role/lambda.amazonaws.com/AWSServiceRoleForLambda", nobody}},
		{"an account in no Organization, a grant admitting nobody", "Grant 2 admits nobody", statusOnly("not-a-member"), testRole{"lambda", nobody}},
	} {
		raw := rcpKept(t, c.edit, c.role, "")
		if rcpsOf(t, raw) == "" {
			t.Fatalf("%s: the answer keeps the resource control policies' bound, so it says nothing of this", c.name)
		}
		text := answerOf(t, raw).Text(Options{})
		lines := strings.Split(text, "\n")
		said := false
		for i, l := range lines {
			if strings.HasPrefix(l, c.line) {
				said = true
				if i+1 >= len(lines) || lines[i+1] != "" {
					t.Errorf("%s: %q is not followed by a blank line:\n%s", c.name, l, text)
				}
			}
		}
		if !said {
			t.Fatalf("%s: no line begins %q:\n%s", c.name, c.line, text)
		}
	}
}

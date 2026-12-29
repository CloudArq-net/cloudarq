package report

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// stackSets is the service principal of AWS CloudFormation StackSets, and
// stackSetsRole the ARN of the role AWS makes for it in the account that
// manages an AWS Organization, which the execution role StackSets makes in
// each member account trusts.
const (
	stackSets     = "stacksets.cloudformation.amazonaws.com"
	stackSetsRole = "arn:aws:iam::" + management + ":role/aws-service-role/" + stackSets + "/AWSServiceRoleForCloudFormationStackSetsOrgAdmin"
	// another is an account of nobody the bundle knows.
	another = "999988887777"
)

// allowing is a statement letting principals, a JSON value, assume the role
// on condition, "" for none; refusing them is the same written as a Deny.
func allowing(principals, condition string) string {
	return statement("", `{"AWS":`+principals+`}`, `"sts:AssumeRole"`, condition)
}

func denying(principals, condition string) string {
	return strings.Replace(allowing(principals, condition), `"Allow"`, `"Deny"`, 1)
}

func quoted(arns ...string) string {
	b, _ := json.Marshal(arns)
	return string(b)
}

// waysSaid are the populations of an answer in few words, in order: where
// each lands, how surely, on what, and its owners, each with what was said
// of it.
func waysSaid(t *testing.T, answer []byte) []string {
	t.Helper()
	var a Answer
	if err := json.Unmarshal(answer, &a); err != nil {
		t.Fatalf("the answer is not JSON: %v\n%s", err, answer)
	}
	out := []string{}
	for _, g := range a.Grants {
		if len(g.Populations) == 0 {
			out = append(out, strings.Join(g.Placement, " "))
		}
		for _, p := range g.Populations {
			way := p.Place + " " + p.State + " " + p.Basis
			for _, o := range p.Owners {
				way += " " + cmp.Or(o.Declaration, o.Value)
				if o.Declared {
					way += "=yes"
				}
				if o.NotYours {
					way += "=no"
				}
			}
			if p.Finding != nil {
				way += " finding " + p.Finding.Rule
				for _, c := range p.Finding.Callers {
					if c.Value != nil {
						way += " " + *c.Value
					}
				}
			}
			out = append(out, way)
		}
	}
	return out
}

const (
	theirOrg    = "aws:" + orgID
	theirMain   = "aws:" + management
	withO       = "outsider exact service-organisation-workload " + theirOrg
	openToMain  = "outsider exact pinned " + theirMain + "=no finding aws-account/no-external-id " + management
	findingMain = " finding aws-account/no-external-id " + management
)

// TestTheRoleOfStackSetsActsForTheOrganisation: a role of a member account
// trusting, by its exact ARN, the role AWS made for StackSets in the
// account that manages the Organization lets in StackSets, acting for that
// Organization, whichever way the trust holds its callers to that ARN and
// whatever the role is named, and is placed as a service acting for the
// Organization through its own role is: with the Organization, on its
// question alone. What is said of the Organization settles it, and nothing
// said of the managing account does, but that it is not theirs, while the
// Organization is not said to be another's: the door is then that
// account's, by its number. Where the Organization is said not to be theirs
// and the managing account is, who gets in is not known: StackSets acts for
// that account or for a member account registered to manage it, and whether
// any is registered is not read.
func TestTheRoleOfStackSetsActsForTheOrganisation(t *testing.T) {
	arn := `{"StringEquals":{"aws:PrincipalArn":"` + stackSetsRole + `"}}`
	doors := []struct {
		name, document string
		also           []string
	}{
		{"named", trustOf(allowing(quoted(stackSetsRole), "")), nil},
		{"named by an execution role of another name", trustOf(allowing(quoted(stackSetsRole), "")), nil},
		{"the account held to it", trustOf(allowing(quoted("arn:aws:iam::"+management+":root"), arn)), nil},
		{"the account held to it by a pattern with no wildcard", trustOf(allowing(quoted("arn:aws:iam::"+management+":root"), strings.Replace(arn, "StringEquals", "StringLike", 1))), nil},
		{"anyone held to it", trustOf(allowing(`"*"`, arn)), []string{"service unknown any-service"}},
		{"named, on a condition read", trustOf(allowing(quoted(stackSetsRole), `{"StringEquals":{"aws:PrincipalAccount":"`+management+`"}}`)), nil},
		{"named, on the Organization's own condition", trustOf(allowing(quoted(stackSetsRole), `{"StringEquals":{"aws:PrincipalOrgID":"`+orgID+`"}}`)), nil},
	}
	roles := make([]testRole, len(doors))
	for i, d := range doors {
		roles[i] = testRole{fmt.Sprintf("stacksets-exec-%d", i), d.document}
	}
	roles[1].name = "stacksets-exec-custom-0123456789abcdef"
	bundle := bundleOf(t, organizationMember(management, nil), roles...)
	kept := findingsOf(t, bundle, "")
	for _, c := range []struct{ owners, way string }{
		{"", withO + findingMain},
		{theirOrg, "yours exact service-organisation-workload " + theirOrg + "=yes"},
		{"not:" + theirOrg, withO + "=no" + findingMain},
		{theirMain, "outsider unknown service-organisation-workload " + theirOrg},
		{"not:" + theirMain, openToMain},
		{"not:" + theirOrg + "\nnot:" + theirMain, withO + "=no" + findingMain},
		{"not:" + theirOrg + "\n" + theirMain, "outsider unknown service-organisation-workload " + theirOrg + "=no"},
		{theirOrg + "\n" + theirMain, "yours exact service-organisation-workload " + theirOrg + "=yes"},
		{theirOrg + "\nnot:aws:" + another, "yours exact service-organisation-workload " + theirOrg + "=yes"},
	} {
		f := findingsOf(t, bundle, c.owners)
		if f.Error != "" || len(f.Roles) != len(roles) {
			t.Fatalf("owners %q: error %q, %d roles", c.owners, f.Error, len(f.Roles))
		}
		for i, d := range doors {
			want := []string{c.way}
			if c.way == openToMain && strings.Contains(d.document, "PrincipalOrgID") {
				// the account's, as every way in held to both is
				want[0] = strings.Replace(openToMain, "=no", "=no "+theirOrg, 1)
			}
			got := waysSaid(t, f.Roles[i].Answer)
			slices.Sort(got)
			want = append(want, d.also...)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Errorf("owners %q, %s:\n got %q\nwant %q", c.owners, d.name, got, want)
			}
			for _, kf := range keptForms {
				if got, want := unkeyed(remarkNow(kf.form(t, kept.Roles[i].Answer), c.owners)), asPlacedAgain(roleUnkeyed(t, f.Roles[i].Answer)); !bytes.Equal(got, want) {
					t.Errorf("owners %q, %s, kept %s: re-marked otherwise than the scan placed it\n got %s\nwant %s", c.owners, d.name, kf.name, got, want)
				}
			}
		}
	}
}

// TestWhatIsSaidOfTheRoleOfStackSets: the words of the door, whatever was
// answered. The row names StackSets, which the Organization makes assume
// the role; the caption says that it acts for that Organization, and that
// who in it can make it act is not read; no word says that AWS made the role
// read, which it did not; the question asked is the Organization's alone; and
// the fix is the one proven of any way in of the managing account, removing
// it. Once the managing account is said not to be theirs the door is that
// account's as any other's is, and no word speaks of a service.
func TestWhatIsSaidOfTheRoleOfStackSets(t *testing.T) {
	bundle := bundleOf(t, organizationMember(management, nil), testRole{"stacksets-exec-1", trustOf(allowing(quoted(stackSetsRole), ""))})
	for _, c := range []struct {
		owners, headline, row string
		asks                  []string
	}{
		{"", "A named outsider can assume this role.", theirOrg + " can make " + stackSets + " assume this role and is not declared as yours.", []string{theirOrg}},
		{theirOrg, "Nothing outside your company can assume this role.", theirOrg + ", declared as yours, can make " + stackSets + " assume this role.", nil},
		{"not:" + theirOrg, "A named outsider can assume this role.", theirOrg + " can make " + stackSets + " assume this role and is not yours, as you answered.", nil},
		{"not:" + theirMain, "A named outsider can assume this role.", theirMain + " can assume this role and is not yours, as you answered.", nil},
		{theirMain, "Not ruled out: a named outsider.", theirOrg + " could make " + stackSets + " assume this role and is not declared as yours, and the AWS Organization's members were not read.", []string{theirOrg}},
		{"not:" + theirOrg + "\n" + theirMain, "Not ruled out: a named outsider.", theirOrg + " could make " + stackSets + " assume this role and is not yours, as you answered, and the AWS Organization's members were not read.", nil},
	} {
		f := findingsOf(t, bundle, c.owners)
		r, ok := organisationRoleOf(t, f.Roles[0].Answer)
		if !ok {
			t.Fatalf("owners %q: not one grant of one population:\n%s", c.owners, f.Roles[0].Answer)
		}
		if r.headline != c.headline || r.row.Sentence != c.row {
			t.Errorf("owners %q: %q and %q; want %q and %q", c.owners, r.headline, r.row.Sentence, c.headline, c.row)
		}
		var asks []string
		for _, q := range r.row.Questions {
			asks = append(asks, q.Declaration)
		}
		if !slices.Equal(asks, c.asks) {
			t.Errorf("owners %q: asks of %q, want %q", c.owners, asks, c.asks)
		}
		want := "The service acts for this account's AWS Organization, through a role in the account that manages it. Who in the Organization can make it act is not read."
		if c.owners == "not:"+theirMain {
			want = "Who holds those identities now is not computed here: no network request is made."
		}
		if r.caption != want {
			t.Errorf("owners %q: the caption is %q, want %q", c.owners, r.caption, want)
		}
		if bytes.Contains(f.Roles[0].Answer, []byte("which AWS made for it")) || string(f.Roles[0].Managed) != "null" && len(f.Roles[0].Managed) > 0 {
			t.Errorf("owners %q: said to be a role AWS made:\n%s", c.owners, f.Roles[0].Answer)
		}
		fix := r.population.Way.Fix
		if fix == nil || fix.Status != fixProven || fix.Edit == nil || fix.ShutsOut == nil || !strings.Contains(fix.Sentence, theirMain) {
			t.Errorf("owners %q: the fix is %+v, want the proven one, of %s", c.owners, fix, theirMain)
		}
	}
}

// TestOnlyTheExactRoleOfStackSetsActsForTheOrganisation: every other ARN,
// every other way of holding callers to it and every read that does not
// say which account manages the Organization leaves the door as any other.
func TestOnlyTheExactRoleOfStackSetsActsForTheOrganisation(t *testing.T) {
	member := organizationMember(management, nil)
	on := func(operator, value string) string {
		return `{"` + operator + `":{"aws:PrincipalArn":` + value + `}}`
	}
	exact := quoted(stackSetsRole)
	main := quoted("arn:aws:iam::" + management + ":root")
	in := func(account string) string { return strings.Replace(stackSetsRole, management, account, 1) }
	for _, c := range []struct {
		name, document string
		edit           func(map[string]any)
	}{
		{"another account's", trustOf(allowing(quoted(in(another)), "")), member},
		{"the account read manages the Organization", trustOf(allowing(quoted(in(bundleAccount)), "")), organizationMember(bundleAccount, nil)},
		{"in no Organization", trustOf(allowing(exact, "")), statusOnly("not-a-member")},
		{"the Organization refused", trustOf(allowing(exact, "")), statusOnly("refused")},
		{"the Organization not read", trustOf(allowing(exact, "")), nil},
		{"the Organization managed by another account since", trustOf(allowing(exact, "")), organizationMember(another, nil)},
		{"another name on the path", trustOf(allowing(quoted(stackSetsRole+"2"), "")), member},
		{"the path in another letter case", trustOf(allowing(quoted(strings.Replace(stackSetsRole, "aws-service-role", "AWS-Service-Role", 1)), "")), member},
		{"the name in another letter case", trustOf(allowing(quoted(strings.Replace(stackSetsRole, "OrgAdmin", "orgadmin", 1)), "")), member},
		{"the member accounts' service", trustOf(allowing(quoted(strings.Replace(stackSetsRole, "/stacksets.", "/member.org.stacksets.", 1)), "")), member},
		{"a session", trustOf(allowing(quoted("arn:aws:sts::"+management+":assumed-role/AWSServiceRoleForCloudFormationStackSetsOrgAdmin/x"), "")), member},
		{"the id of a role deleted", trustOf(allowing(quoted("AROAEXAMPLEEXAMPLE123"), "")), member},
		{"another partition", trustOf(allowing(quoted(strings.Replace(stackSetsRole, "arn:aws:", "arn:aws-cn:", 1)), "")), member},
		{"a pattern", trustOf(allowing(`"*"`, on("StringLike", quoted(in("*"))))), member},
		{"a pattern of one account", trustOf(allowing(main, on("StringLike", quoted(stackSetsRole+"*")))), member},
		{"in any letter case", trustOf(allowing(main, on("StringEqualsIgnoreCase", exact))), member},
		{"where the key is there", trustOf(allowing(main, on("StringEqualsIfExists", exact))), member},
		{"an ARN operator", trustOf(allowing(main, on("ArnEquals", exact))), member},
		{"every other", trustOf(allowing(main, on("StringNotEquals", exact))), member},
		{"one of two values", trustOf(allowing(main, on("StringEquals", quoted(stackSetsRole, "arn:aws:iam::"+management+":role/Admin")))), member},
		{"held to two accounts", trustOf(allowing(quoted("arn:aws:iam::"+another+":root"), on("StringEquals", exact))), member},
	} {
		for _, owners := range []string{"", theirOrg, "not:" + theirOrg, theirMain, "not:" + theirMain} {
			f := findingsOf(t, bundleOf(t, c.edit, testRole{"stacksets-exec-1", c.document}), owners)
			if f.Error != "" || len(f.Roles) != 1 {
				t.Fatalf("%s: error %q, %d roles", c.name, f.Error, len(f.Roles))
			}
			if a := f.Roles[0].Answer; bytes.Contains(a, []byte("service-organisation-workload")) || bytes.Contains(a, []byte("can make "+stackSets)) {
				t.Errorf("%s, owners %q: placed with the Organization:\n%s", c.name, owners, a)
			}
		}
	}
	for _, owners := range []string{"", theirOrg, "not:" + theirMain} {
		if a := AdmitsFor([]byte(trustOf(allowing(exact, ""))), []byte(owners)); bytes.Contains(a, []byte("service-organisation-workload")) {
			t.Errorf("a policy read alone, owners %q: placed with the Organization:\n%s", owners, a)
		}
	}
}

// TestTheRoleOfStackSetsHidesNoOtherWayIn: beside another way in, the door
// is as open as that one is; and a Deny that refuses the role lets nobody
// in, as one that spares it alone leaves it in.
func TestTheRoleOfStackSetsHidesNoOtherWayIn(t *testing.T) {
	exact := quoted(stackSetsRole)
	yes := "yours exact service-organisation-workload " + theirOrg + "=yes"
	github := statement("", `{"Federated":"arn:aws:iam::`+bundleAccount+`:oidc-provider/token.actions.githubusercontent.com"}`, `"sts:AssumeRoleWithWebIdentity"`, `{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"}}`)
	for _, c := range []struct {
		name, document, headline string
		ways                     []string
	}{
		{"a second role of the account", trustOf(allowing(quoted(stackSetsRole, "arn:aws:iam::"+management+":role/Admin"), "")), "Not ruled out: anyone, through role Admin.",
			[]string{"anyone unknown callers-not-followed " + theirMain + "=yes", yes}},
		{"another account", trustOf(allowing(quoted(stackSetsRole, "arn:aws:iam::"+another+":root"), "")), "Not ruled out: a named outsider.",
			[]string{"outsider unknown pinned aws:" + another, yes}},
		{"GitHub", trustOf(allowing(exact, ""), github), "Anyone on GitHub can assume this role.",
			[]string{"platform exact unpinned finding web-identity/no-owner", yes}},
		{"a Deny of it", trustOf(allowing(exact, ""), denying(exact, "")), "Nothing outside your company can assume this role.", nil},
		{"a condition not read", trustOf(allowing(exact, `{"IpAddress":{"aws:SourceIp":"10.0.0.0/8"}}`)), "Nothing outside your company can assume this role.", []string{yes}},
	} {
		f := findingsOf(t, bundleOf(t, organizationMember(management, nil), testRole{"stacksets-exec-1", c.document}), theirOrg)
		var a Answer
		if err := json.Unmarshal(f.Roles[0].Answer, &a); err != nil || a.Headline == nil {
			t.Fatalf("%s: %v\n%s", c.name, err, f.Roles[0].Answer)
		}
		got := waysSaid(t, f.Roles[0].Answer)
		slices.Sort(got)
		if a.Headline.Sentence != c.headline || c.ways != nil && !slices.Equal(got, c.ways) {
			t.Errorf("%s: %q, %q; want %q, %q", c.name, a.Headline.Sentence, got, c.headline, c.ways)
		}
	}
}

// TestTheRoleOfStackSetsBesideAnotherAccount: one sentence says both who
// can make StackSets assume the role and who can assume it, so it says of
// neither what the other alone can do: the Organization's accounts assume
// nothing here.
func TestTheRoleOfStackSetsBesideAnotherAccount(t *testing.T) {
	two := quoted(stackSetsRole, "arn:aws:iam::"+another+":root")
	bundle := bundleOf(t, organizationMember(management, nil), testRole{"stacksets-exec-1", trustOf(allowing(two, ""))},
		testRole{"stacksets-exec-2", trustOf(allowing(quoted(stackSetsRole), ""), allowing(quoted("arn:aws:iam::"+another+":root"), ""))})
	for _, owners := range []string{"", "not:" + theirOrg, "not:" + theirOrg + "\nnot:aws:" + another} {
		for _, r := range findingsOf(t, bundle, owners).Roles {
			var a Answer
			if err := json.Unmarshal(r.Answer, &a); err != nil {
				t.Fatal(err)
			}
			said := 0
			for _, row := range a.Rings {
				if !strings.Contains(row.Sentence, theirOrg) {
					continue
				}
				said++
				if strings.Contains(row.Sentence, "assume this role") || !strings.Contains(row.Sentence, "get into this role") || !strings.Contains(row.Sentence, "aws:"+another) {
					t.Errorf("owners %q: %q", owners, row.Sentence)
				}
			}
			if said != 1 {
				t.Errorf("owners %q: %d rows name the Organization", owners, said)
			}
		}
	}
}

// TestADenyOfEverybodyButOneBesideTheRoleOfStackSets: a Deny that spares
// some callers alone says nothing more of a door already placed with the
// Organization: refusing everybody but this role it leaves the door as it
// is, and refusing everybody but another it is not said to shut it, nor to
// name who gets in.
func TestADenyOfEverybodyButOneBesideTheRoleOfStackSets(t *testing.T) {
	but := func(key, value string) string {
		return trustOf(allowing(quoted(stackSetsRole), ""), denying(`"*"`, `{"StringNotEquals":{"`+key+`":"`+value+`"}}`))
	}
	plain := trustOf(allowing(quoted(stackSetsRole), ""))
	bundle := bundleOf(t, organizationMember(management, nil), testRole{"plain", plain},
		testRole{"but-this-role", but("aws:PrincipalArn", stackSetsRole)},
		testRole{"but-its-account", but("aws:PrincipalAccount", management)})
	kept := findingsOf(t, bundle, "")
	for _, owners := range []string{"", theirOrg, "not:" + theirOrg, theirMain, "not:" + theirMain, "not:" + theirOrg + "\n" + theirMain} {
		f := findingsOf(t, bundle, owners)
		if f.Error != "" || len(f.Roles) != 3 {
			t.Fatalf("owners %q: error %q, %d roles", owners, f.Error, len(f.Roles))
		}
		want := waysSaid(t, f.Roles[0].Answer)
		for i, r := range f.Roles {
			got := slices.DeleteFunc(waysSaid(t, r.Answer), func(way string) bool { return !strings.Contains(way, " ") })
			if !slices.Equal(got, want) {
				t.Errorf("owners %q, role %s: %q, want %q", owners, r.Name, got, want)
			}
			if got, want := unkeyed(remarkNow(kept.Roles[i].Answer, owners)), asPlacedAgain(roleUnkeyed(t, r.Answer)); !bytes.Equal(got, want) {
				t.Errorf("owners %q, role %s: re-marked otherwise\n got %s\nwant %s", owners, r.Name, got, want)
			}
		}
	}
}

// TestAFixLeavingTheRoleOfStackSetsInIsNotProven: where the managing
// account is let in by its name as well as through the role AWS made there,
// removing one of the two leaves it the other, so neither removal is proven
// to shut it out, and each says which grant still lets it in.
func TestAFixLeavingTheRoleOfStackSetsInIsNotProven(t *testing.T) {
	root := quoted("arn:aws:iam::" + management + ":root")
	bundle := bundleOf(t, organizationMember(management, nil), testRole{"stacksets-exec-1", trustOf(allowing(quoted(stackSetsRole), ""), allowing(root, ""))})
	for _, owners := range []string{"", "not:" + theirOrg, "not:aws:" + another} {
		var a Answer
		if err := json.Unmarshal(findingsOf(t, bundle, owners).Roles[0].Answer, &a); err != nil || len(a.Grants) != 2 {
			t.Fatalf("owners %q: %v, %d grants", owners, err, len(a.Grants))
		}
		for i, g := range a.Grants {
			fix := g.Populations[0].Way.Fix
			if fix == nil || fix.Status == fixProven || !strings.Contains(fix.Sentence, fmt.Sprintf("grant %d also lets %s in by name", 2-i, theirMain)) {
				t.Errorf("owners %q, grant %d: the fix is %+v, want it not proven, for the other grant", owners, i+1, fix)
			}
		}
	}
}

// TestAnAnswerAboutAnotherOrganisationMovesNoDoorOfStackSets: a door whose
// condition names another Organization too is no more that one's for what
// was answered of it: only a No and a Yes about the account that manages
// the Organization, and what is said of the Organization, move it.
func TestAnAnswerAboutAnotherOrganisationMovesNoDoorOfStackSets(t *testing.T) {
	const stranger = "aws:o-another123"
	bundle := bundleOf(t, organizationMember(management, nil), testRole{"stacksets-exec-1", trustOf(allowing(quoted(stackSetsRole), `{"StringEquals":{"aws:PrincipalOrgID":"o-another123"}}`))})
	for _, c := range [][2]string{{"", "not:" + stranger}, {"", stranger}, {"not:" + theirOrg, "not:" + theirOrg + "\n" + stranger}, {"not:" + theirOrg, "not:" + theirOrg + "\nnot:" + stranger}} {
		want, got := waysSaid(t, findingsOf(t, bundle, c[0]).Roles[0].Answer), waysSaid(t, findingsOf(t, bundle, c[1]).Roles[0].Answer)
		if !slices.Equal(got, want) || !strings.HasPrefix(got[0], withO) {
			t.Errorf("owners %q: %q, want %q as with %q", c[1], got, want, c[0])
		}
	}
}

// TestARoleTrustingTheDoorOfStackSetsIsNotFollowed: a role of the account
// read that trusts such a door stays not known whatever was answered of the
// Organization, read afresh or marked again, since who can act through
// StackSets is not read.
func TestARoleTrustingTheDoorOfStackSetsIsNotFollowed(t *testing.T) {
	bundle := bundleOf(t, organizationMember(management, nil),
		testRole{"stacksets-exec-1", trustOf(allowing(quoted(stackSetsRole), ""))},
		testRole{"behind", trustOf(allowing(quoted("arn:aws:iam::"+bundleAccount+":role/stacksets-exec-1"), ""))})
	kept := findingsOf(t, bundle, "")
	want := []string{"anyone unknown callers-not-followed aws:" + bundleAccount}
	for _, owners := range []string{"", theirOrg, "not:" + theirOrg, theirMain, "not:" + theirMain, theirOrg + "\n" + theirMain} {
		read := waysSaid(t, findingsOf(t, bundle, owners).Roles[1].Answer)
		again := waysSaid(t, remarkNow(kept.Roles[1].Answer, owners))
		for i := range read {
			read[i] = strings.TrimSuffix(read[i], "=yes")
		}
		if !slices.Equal(read, want) || !slices.Equal(again, want) {
			t.Errorf("owners %q: read %q, marked again %q; want %q", owners, read, again, want)
		}
	}
}

// TestTheRoleOfStackSetsMarkedAgainInEveryOrder: whatever answers an
// answer was kept with, marking it again with others gives what reading
// the bundle with those gives.
func TestTheRoleOfStackSetsMarkedAgainInEveryOrder(t *testing.T) {
	bundle := bundleOf(t, organizationMember(management, nil),
		testRole{"stacksets-exec-1", trustOf(allowing(quoted(stackSetsRole), ""))},
		testRole{"stacksets-exec-2", trustOf(allowing(`"*"`, `{"StringEquals":{"aws:PrincipalArn":"`+stackSetsRole+`"}}`))})
	said := []string{"", theirOrg, "not:" + theirOrg, theirMain, "not:" + theirMain, "not:" + theirOrg + "\nnot:" + theirMain, theirOrg + "\nnot:" + theirMain, "not:" + theirOrg + "\n" + theirMain, theirOrg + "\n" + theirMain}
	for _, before := range said {
		kept := findingsOf(t, bundle, before)
		for _, after := range said {
			read := findingsOf(t, bundle, after)
			for i := range kept.Roles {
				got, want := unkeyed(remarkNow(kept.Roles[i].Answer, after)), asPlacedAgain(roleUnkeyed(t, read.Roles[i].Answer))
				if !bytes.Equal(got, want) {
					t.Errorf("role %d, kept with %q, marked with %q:\n got %s\nwant %s", i, before, after, got, want)
				}
			}
		}
	}
}

// TestTheRoleOfStackSetsIsReadForOnePartition: AWS's pages on the role were
// read for the partition aws, so in an account of China's or of the US
// government's a door naming it, by either partition's ARN, is the managing
// account's, as any other role of that account. The answer names the
// partition, and keeps it when it is marked again.
func TestTheRoleOfStackSetsIsReadForOnePartition(t *testing.T) {
	for _, partition := range otherPartitions {
		in := inPartition(partition, organizationMember(management, func(o map[string]any) {
			for _, arn := range []string{"arn", "management_account_arn"} {
				o[arn] = strings.Replace(o[arn].(string), "arn:aws:", "arn:"+partition+":", 1)
			}
		}))
		door := trustOf(allowing(quoted(stackSetsRole), ""))
		bundle := bundleOf(t, func(b map[string]any) {
			in(b)
			// the second names the role by the partition aws's ARN
			b["pages"].([]any)[0].(map[string]any)["Roles"].([]any)[1].(map[string]any)["AssumeRolePolicyDocument"] = door
		}, testRole{"stacksets-exec-1", door}, testRole{"stacksets-exec-2", door})
		kept := findingsOf(t, bundle, "").Roles
		for owners, want := range map[string]string{
			"":                 "outsider exact pinned " + theirMain + findingMain,
			theirMain:          "anyone unknown callers-not-followed " + theirMain + "=yes",
			"not:" + theirMain: openToMain,
		} {
			for i, r := range findingsOf(t, bundle, owners).Roles {
				if got := waysSaid(t, r.Answer); len(got) != 1 || got[0] != want {
					t.Errorf("%s, role %d, owners %q: %q, want %q", partition, i, owners, got, want)
				}
				again := remarkNow(kept[i].Answer, owners)
				if want := asPlacedAgain(roleUnkeyed(t, r.Answer)); !bytes.Equal(unkeyed(again), want) {
					t.Errorf("%s, role %d, owners %q: marked again otherwise than a scan places it\n got %s\nwant %s", partition, i, owners, again, want)
				}
				if partitionOf(t, r.Answer) != partition || partitionOf(t, again) != partition {
					t.Errorf("%s, role %d, owners %q: the answer names another partition", partition, i, owners)
				}
			}
		}
	}
}

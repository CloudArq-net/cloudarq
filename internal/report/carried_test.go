package report

import (
	"slices"
	"strings"
	"testing"
)

// carriedByNobody are roles that an AWS service seems to have a way into and
// has none, since a condition needs a key its request never carries, each
// with its headline, before the Organization is the reader's and after, and
// what its answer says of the way that isn't one, "" where none is written.
var carriedByNobody = []struct {
	role             testRole
	before, declared string
	why              string
}{
	{testRole{"organization", trustOf(statement("", `"*"`, `"sts:AssumeRole"`, `{"StringEquals":{"aws:PrincipalOrgID":"`+orgID+`"}}`))},
		"A named outsider can assume this role.", "Not ruled out: anyone, through aws:" + orgID + ".", ""},
	{testRole{"organization-paths", trustOf(statement("", `{"AWS":"*"}`, `"sts:AssumeRole"`, pathsCondition("ForAnyValue:StringLike", orgID+"/*")))},
		"A named outsider can assume this role.", "Not ruled out: anyone, through aws:" + orgID + ".", ""},
	{testRole{"organization-lambda", trustOf(statement("", `{"Service":"lambda.amazonaws.com"}`, `"sts:AssumeRole"`, `{"StringEquals":{"aws:PrincipalOrgID":"`+orgID+`"}}`))},
		"Nothing outside your company can assume this role.", "Nothing outside your company can assume this role.",
		`This statement admits nobody through lambda.amazonaws.com: an AWS service's request never carries "aws:PrincipalOrgID", and the condition on it fails without it, so this statement lets nobody assume the role through this principal.`},
	{testRole{"organization-and-source", trustOf(statement("", `"*"`, `"sts:AssumeRole"`, `{"StringEquals":{"aws:PrincipalOrgID":"`+orgID+`","aws:SourceAccount":"`+bundleAccount+`"}}`))},
		"Nothing outside your company can assume this role.", "Nothing outside your company can assume this role.",
		`This statement admits nobody through an AWS principal: no request meets both the condition on "aws:PrincipalOrgID", a key an AWS service's request never carries, and the one on "aws:SourceAccount", which only an AWS service's request meets, so this statement lets nobody assume the role through this principal.`},
	{testRole{"gateway-of-the-account", trustOf(statement("", `{"Service":"apigateway.amazonaws.com"}`, `"sts:AssumeRole"`, `{"StringEquals":{"aws:SourceAccount":"`+bundleAccount+`"}}`))},
		"Nothing outside your company can assume this role.", "Nothing outside your company can assume this role.",
		`This statement admits nobody through apigateway.amazonaws.com: apigateway.amazonaws.com's request never carries "aws:SourceAccount", and the condition on it fails without it, so this statement lets nobody assume the role through this principal.`},
}

// TestAWayNoServiceHasIsNotWritten: no answer of such a role names a cloud
// service among those let in; the statement that admits nobody says so and
// why; and an answer kept and placed again, the Organization declared, said
// not to be the reader's and taken back, is what a scan reads with the same
// owners, whichever read it was kept from.
func TestAWayNoServiceHasIsNotWritten(t *testing.T) {
	var roles []testRole
	for _, c := range carriedByNobody {
		roles = append(roles, c.role)
	}
	bundle := bundleOf(t, organizationMember(management, nil), roles...)
	plain, declared := findingsOf(t, bundle, ""), findingsOf(t, bundle, "aws:"+orgID)
	for i, c := range carriedByNobody {
		before, after := answerOf(t, plain.Roles[i].Answer), answerOf(t, declared.Roles[i].Answer)
		if before.Headline.Sentence != c.before || after.Headline.Sentence != c.declared {
			t.Errorf("%s: reads %q and, the Organization declared, %q; want %q and %q", c.role.name, before.Headline.Sentence, after.Headline.Sentence, c.before, c.declared)
		}
		for _, a := range []Answer{before, after} {
			if places := slices.Concat(placesStated(a)...); slices.ContainsFunc(places, func(p string) bool { return strings.HasPrefix(p, "service") }) {
				t.Errorf("%s: placed %q; want no cloud service", c.role.name, places)
			}
			if len(a.Grants) != 1 || c.why != "" && a.Grants[0].Sentence != c.why {
				t.Errorf("%s: %d grants, the first saying %q; want one saying %q", c.role.name, len(a.Grants), a.Grants[0].Sentence, c.why)
			}
		}
	}
	owners := []string{"", "aws:" + orgID, "not:aws:" + orgID}
	if compared := remarkedAsScanned(t, "kept and placed again", bundle, roles, owners, owners); compared == 0 {
		t.Error("nothing was compared")
	}
}

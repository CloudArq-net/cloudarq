//go:build !tinygo

package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The IDs of the vendors of a test bundle: two service principals of
// applications registered in another tenant, the resource principal their
// permissions are on, and two of its app roles.
const (
	testVendor       = "5b000000-0000-4000-8000-0000000000f1"
	testVendorB      = "5b000000-0000-4000-8000-0000000000f2"
	testVendorApp    = "6b000000-0000-4000-8000-0000000000f1"
	testVendorAppB   = "6b000000-0000-4000-8000-0000000000f2"
	testVendorTenant = "fb000000-0000-4000-8000-0000000000f1"
	testGraph        = "5e000000-0000-4000-8000-0000000000e1"
	testOther        = "5e000000-0000-4000-8000-0000000000e2"
	testMailRead     = "7a000000-0000-4000-8000-0000000000e1"
	testUserReadAll  = "7a000000-0000-4000-8000-0000000000e2"
)

// testVendorOf is a vendor as cloudarq-collect azure writes one: of the
// Application type, registered in testVendorTenant, with a verified
// publisher, one application permission on testGraph and one delegated
// grant for every user; edit changes it.
func testVendorOf(id, appID string, edit func(map[string]any)) map[string]any {
	v := map[string]any{
		"id": id, "appId": appID, "displayName": "expense sync",
		"appOwnerOrganizationId": testVendorTenant, "servicePrincipalType": "Application",
		"verifiedPublisher": map[string]any{"displayName": "Fabrikam Ltd", "verifiedPublisherId": "1234567"},
		"app_role_assignments": map[string]any{"status": "read", "items": []any{
			map[string]any{"id": "Ab8AAAAAAEAAgAAAAAAAAPE", "resourceId": testGraph, "appRoleId": testMailRead},
		}},
		"oauth2_permission_grants": map[string]any{"status": "read", "items": []any{
			map[string]any{"consentType": "AllPrincipals", "resourceId": testGraph, "scope": "openid User.Read"},
		}},
	}
	if edit != nil {
		edit(v)
	}
	return v
}

// principalsListed sets the bundle's list of service principals, with the
// counts of the kinds that are not a vendor's, and its resource
// principals: testGraph, read, naming Mail.Read and User.Read.All.
func principalsListed(status string, vendors ...map[string]any) func(map[string]any) {
	return func(b map[string]any) {
		list := []any{}
		for _, v := range vendors {
			list = append(list, v)
		}
		b["service_principals"] = map[string]any{
			"status":  status,
			"counted": map[string]any{"this_tenant": 2, "microsoft": 3, "managed_identity": 1, "legacy": 0, "service_identity": 0, "social_idp": 0},
			"vendors": list,
		}
		b["resource_principals"] = []any{map[string]any{
			"id": testGraph, "status": "read", "appId": "00000003-0000-0000-c000-000000000000", "displayName": "Microsoft Graph",
			"appRoles": []any{map[string]any{"id": testMailRead, "value": "Mail.Read"}, map[string]any{"id": testUserReadAll, "value": "User.Read.All"}},
		}}
	}
}

// vendorFindings is what the tests read of the findings: the service
// principals, and every door with what a vendor's carries.
type vendorFindings struct {
	Error             string `json:"error"`
	ServicePrincipals *struct {
		Status    string          `json:"status"`
		Counted   json.RawMessage `json:"counted"`
		Sentences []Sentence      `json:"sentences"`
	} `json:"service_principals"`
	Doors []vendorFound `json:"doors"`
}

type vendorFound struct {
	Door            string     `json:"door"`
	ID              string     `json:"id"`
	AppID           string     `json:"appId"`
	Reach           []Sentence `json:"reach"`
	AgentIdentities *struct {
		Status string   `json:"status"`
		IDs    []string `json:"ids"`
	} `json:"agent_identities"`
	Answer struct {
		Error    string    `json:"error"`
		Headline *Sentence `json:"headline"`
		Rings    []Row     `json:"rings"`
		Grants   []Grant   `json:"grants"`
	} `json:"answer"`
}

func vendorFindingsOf(t *testing.T, raw []byte) vendorFindings {
	t.Helper()
	var f vendorFindings
	if err := json.Unmarshal(AzureFindings(raw, nil, "e"), &f); err != nil {
		t.Fatal(err)
	}
	if f.Error != "" {
		t.Fatalf("the bundle is refused: %s", f.Error)
	}
	return f
}

// vendorIn is the door of the findings whose ID is id, a vendor's.
func vendorIn(t *testing.T, f vendorFindings, id string) vendorFound {
	t.Helper()
	for _, d := range f.Doors {
		if d.ID == id {
			if d.Door != "vendor-application" {
				t.Fatalf("the door %s is a %q, not a vendor's application", id, d.Door)
			}
			return d
		}
	}
	t.Fatalf("the findings hold no door %s, of %d doors", id, len(f.Doors))
	return vendorFound{}
}

// reachSaid is a door's reach, one sentence a line.
func reachSaid(d vendorFound) string {
	var lines []string
	for _, s := range d.Reach {
		lines = append(lines, s.Sentence)
	}
	return strings.Join(lines, "\n")
}

// ringOf is the row of an answer at place.
func ringOf(t *testing.T, rows []Row, place string) Row {
	t.Helper()
	for _, r := range rows {
		if r.Place == place {
			return r
		}
	}
	t.Fatalf("no ring %s in %+v", place, rows)
	return Row{}
}

// TestAVendorIsANamedOutsiderOnlyWhereGraphSaysWhoseApplicationItIs holds
// the one narrowing the vendor's door makes: its way in is placed with the
// tenant its application is registered in, a named outsider, exactly, only
// where Graph says the principal is of the type Application, as Microsoft
// writes it, and names that tenant; a principal of any other type, of a
// type in another case, of none, or of no tenant given, is placed with
// anyone, not known. Neither is ever nobody, and the reader's declaring an
// owner moves neither.
func TestAVendorIsANamedOutsiderOnlyWhereGraphSaysWhoseApplicationItIs(t *testing.T) {
	for _, c := range []struct {
		name     string
		edit     func(map[string]any)
		outsider bool
		why      string
	}{
		{"an application registered in another tenant", nil, true, ""},
		{"an owner in another case", func(v map[string]any) { v["appOwnerOrganizationId"] = strings.ToUpper(testVendorTenant) }, true, ""},
		{"no owner", func(v map[string]any) { v["appOwnerOrganizationId"] = nil }, false, "Microsoft Graph gives no appOwnerOrganizationId for this service principal, so the tenant that holds its credentials is not known"},
		{"the type in lower case", func(v map[string]any) { v["servicePrincipalType"] = "application" }, false, "its servicePrincipalType is application, which is not Application as Microsoft writes it, so where its credentials are is not known"},
		{"the type with a space", func(v map[string]any) { v["servicePrincipalType"] = "Application " }, false, "its servicePrincipalType is \"Application \", which is not Application"},
		{"a type the collector does not know", func(v map[string]any) { v["servicePrincipalType"] = "AgentIdentity" }, false, "its servicePrincipalType is AgentIdentity, which is not Application"},
		{"a managed identity's type", func(v map[string]any) { v["servicePrincipalType"] = "ManagedIdentity" }, false, "its servicePrincipalType is ManagedIdentity, which is not Application"},
		{"no type", func(v map[string]any) { v["servicePrincipalType"] = nil }, false, "Microsoft Graph gives no servicePrincipalType for this service principal, so where its credentials are is not known"},
		{"no type and no owner", func(v map[string]any) { v["servicePrincipalType"] = nil; v["appOwnerOrganizationId"] = nil }, false, "Microsoft Graph gives no servicePrincipalType"},
	} {
		raw := testBundle(t, principalsListed("read", testVendorOf(testVendor, testVendorApp, c.edit)))
		for _, owners := range [][]byte{nil, []byte("github:acme\nissuer:https://login.microsoftonline.com/" + testVendorTenant + "/v2.0\n")} {
			var f vendorFindings
			if err := json.Unmarshal(AzureFindings(raw, owners, "e"), &f); err != nil || f.Error != "" {
				t.Fatalf("%s: %v %s", c.name, err, f.Error)
			}
			d := vendorIn(t, f, testVendor)
			a := d.Answer
			if a.Error != "" || a.Headline == nil || len(a.Rings) != 5 || len(a.Grants) != 1 {
				t.Fatalf("%s: the answer is %+v", c.name, a)
			}
			anyone, outsider, yours := ringOf(t, a.Rings, "anyone"), ringOf(t, a.Rings, "outsider"), ringOf(t, a.Rings, "yours")
			g := a.Grants[0]
			if len(yours.GrantNumbers) > 0 || strings.HasPrefix(a.Headline.Sentence, "Nobody") || strings.HasPrefix(a.Headline.Sentence, "Nothing") {
				t.Errorf("%s: the vendor is the reader's or nobody: %s", c.name, a.Headline.Sentence)
			}
			if c.outsider {
				owner := g.Populations[0].Owners
				if anyone.State != "exact" || len(anyone.GrantNumbers) > 0 || outsider.State != "exact" || !slices.Equal(outsider.GrantNumbers, []int{1}) ||
					!slices.Equal(g.Placement, []string{"outsider"}) || g.PlacementState != "exact" || len(owner) != 1 || owner[0].Scope != "tenant" || owner[0].Declaration != "" ||
					!strings.EqualFold(owner[0].Value, testVendorTenant) || owner[0].Declared {
					t.Errorf("%s: not placed with the tenant, a named outsider: %+v %+v %+v", c.name, anyone, outsider, g.Populations)
				}
				if !strings.Contains(a.Headline.Sentence, "A named outsider, tenant ") || !strings.Contains(a.Headline.Sentence, "who in that tenant holds them is never readable from this one") {
					t.Errorf("%s: the headline reads %q", c.name, a.Headline.Sentence)
				}
				if !strings.Contains(g.Caption, "no read of this tenant reaches them") {
					t.Errorf("%s: the grant's caption reads %q", c.name, g.Caption)
				}
				continue
			}
			// where its credentials are is not known, so they are never said
			// to be out of this tenant's reach: they may be its own
			if strings.Contains(g.Caption, "no read of this tenant reaches") || strings.Contains(g.Sentence, "no read of this tenant reaches") {
				t.Errorf("%s: a vendor whose credentials are not placed says %q %q", c.name, g.Sentence, g.Caption)
			}
			if anyone.State != "unknown" || !slices.Equal(anyone.GrantNumbers, []int{1}) || len(outsider.GrantNumbers) > 0 ||
				!slices.Equal(g.Placement, []string{"anyone"}) || g.PlacementState != "unknown" || len(g.Populations[0].Owners) != 0 {
				t.Errorf("%s: not placed with anyone, not known: %+v %+v", c.name, anyone, g.Populations)
			}
			if !strings.HasPrefix(a.Headline.Sentence, "Anyone could sign in as this application: ") || !strings.Contains(a.Headline.Sentence, c.why) ||
				!slices.ContainsFunc(a.Headline.Spans, func(s Span) bool { return s.Text == "Anyone" && s.Mark == "unknown" }) {
				t.Errorf("%s: the headline reads %q, without %q", c.name, a.Headline.Sentence, c.why)
			}
		}
	}
}

// TestABundleWithoutServicePrincipalsSaysVendorsWereNotRead: a bundle a
// collector wrote before it read service principals holds none, and its
// findings say the vendors were not read, never that there are none: the
// list is absent, nothing is counted, and no vendor's door is invented.
func TestABundleWithoutServicePrincipalsSaysVendorsWereNotRead(t *testing.T) {
	for name, edit := range map[string]func(map[string]any){
		// written as null, the list is refused (TestANullListIsRefusedAsANullApplicationsIs)
		"both left out": func(b map[string]any) { delete(b, "service_principals"); delete(b, "resource_principals") },
	} {
		f := vendorFindingsOf(t, testBundle(t, edit))
		sp := f.ServicePrincipals
		if sp == nil || sp.Status != "absent" || string(sp.Counted) != "null" || len(sp.Sentences) != 1 {
			t.Fatalf("%s: the findings say %+v of the service principals", name, sp)
		}
		const want = "Which applications other organisations registered in this tenant was not read: this bundle holds no list of service principals, so what any of them can do here is not known either."
		if got := sp.Sentences[0].Sentence; got != want || plain(sp.Sentences[0].Spans) != got {
			t.Errorf("%s: the findings say %q", name, got)
		}
		for _, d := range f.Doors {
			if d.Door == "vendor-application" {
				t.Errorf("%s: a vendor's door %s from a bundle that lists none", name, d.ID)
			}
		}
	}
	// The resource principals alone left out name every permission by its
	// ID, and say the bundle does not hold the resource.
	f := vendorFindingsOf(t, testBundle(t, applyEach(principalsListed("read", testVendorOf(testVendor, testVendorApp, nil)), func(b map[string]any) { delete(b, "resource_principals") })))
	if said := reachSaid(vendorIn(t, f, testVendor)); !strings.Contains(said, "on "+testGraph+" (a service principal this bundle does not hold), the app role "+testMailRead+".") {
		t.Errorf("a permission on a resource the bundle does not hold reads:\n%s", said)
	}
}

// TestAServicePrincipalListNotReadWholeSaysTheVendorsAreNotKnownWhole: a
// list Graph refused, or answered in part, says that the vendors are not
// known, or not known whole, in the words of the refusals and limits that
// name its call; a list read whole with no vendor says there is none.
func TestAServicePrincipalListNotReadWholeSaysTheVendorsAreNotKnownWhole(t *testing.T) {
	refused := testBundle(t, applyEach(principalsListed("refused"), refusedList(callServicePrincipals), func(b map[string]any) {
		b["service_principals"].(map[string]any)["counted"] = map[string]any{"this_tenant": 0, "microsoft": 0, "managed_identity": 0, "legacy": 0, "service_identity": 0, "social_idp": 0}
	}))
	f := vendorFindingsOf(t, refused)
	if f.ServicePrincipals.Status != "refused" || len(f.ServicePrincipals.Sentences) != 1 ||
		f.ServicePrincipals.Sentences[0].Sentence != "Which applications other organisations registered in this tenant is not known: Microsoft Graph's list of service principals was refused, as the collector was refused "+
			callServicePrincipals+" with Authorization_RequestDenied, \""+refusalText+"\"." {
		t.Errorf("a refused list reads %+v", f.ServicePrincipals)
	}
	const limit = callServicePrincipals + " was still paging after 9000 pages; Graph gives up to 100 service principals a page, and a tenant's default quota is 300,000 directory objects, so the collector stopped there"
	partial := testBundle(t, applyEach(principalsListed("partial", testVendorOf(testVendor, testVendorApp, nil)), func(b map[string]any) { b["limits"] = []any{limit} }))
	f = vendorFindingsOf(t, partial)
	if got := f.ServicePrincipals.Sentences[0].Sentence; got != "The applications other organisations registered in this tenant are not known whole: Microsoft Graph's list of service principals was not read whole, as the collector says \""+limit+"\"; the 1 vendor's service principal it gave is answered as a door." {
		t.Errorf("a partial list reads %q", got)
	}
	vendorIn(t, f, testVendor)
	f = vendorFindingsOf(t, testBundle(t, principalsListed("read")))
	if got := f.ServicePrincipals.Sentences[0].Sentence; got != "Microsoft Graph's list of service principals was read whole, and none of them is of an application another organisation registered." {
		t.Errorf("a list read whole with no vendor reads %q", got)
	}
	for _, s := range [][]byte{refused, partial} {
		for _, said := range vendorFindingsOf(t, s).ServicePrincipals.Sentences {
			if strings.Contains(said.Sentence, "none of them") {
				t.Errorf("a list not read whole says %q", said.Sentence)
			}
		}
	}
}

// TestAnAgentIdentityOfABlueprintHeldNowhereHereIsNamed: an agentIdentity
// Graph lists whose blueprint's appId, in any ASCII case, is no
// application's, no listed blueprint's and no vendor's of the bundle can be obtained tokens as by
// whoever holds that blueprint's credentials, which no door answers, so it
// is named, in the order of the IDs, and no "none" beside it is exact;
// where the list was not read whole, such identities may exist. A blueprint
// listed that is no door answers nobody either, so its own are named too.
func TestAnAgentIdentityOfABlueprintHeldNowhereHereIsNamed(t *testing.T) {
	const (
		ofNoOne    = "ad000000-0000-4000-8000-0000000000e2"
		ofNoOneToo = "AD000000-0000-4000-8000-0000000000E1"
		ofVendor   = "ad000000-0000-4000-8000-0000000000e3"
		ofApp      = "ad000000-0000-4000-8000-0000000000e4"
		ofListed   = "ad000000-0000-4000-8000-0000000000e5"
		listedApp  = "bc000000-0000-4000-8000-0000000000c5"
	)
	identities := func(status string) func(map[string]any) {
		return applyEach(agentIdentitiesListed(status, [2]string{ofNoOne, otherAppID}, [2]string{ofNoOneToo, strings.ToUpper(otherAppID)},
			[2]string{ofVendor, strings.ToUpper(testVendorApp)}, [2]string{ofApp, testAppIDA}, [2]string{ofListed, listedApp}),
			blueprintsListed("read", [2]string{"bd000000-0000-4000-8000-0000000000c5", listedApp}),
			func(b map[string]any) { firstApp(b)["appId"] = strings.ToUpper(testAppIDA) }) // the application door holds it in another case
	}
	sentencesOf := func(raw []byte) []Sentence { return vendorFindingsOf(t, raw).ServicePrincipals.Sentences }
	said := func(s []Sentence) string {
		var lines []string
		for _, one := range s {
			lines = append(lines, one.Sentence)
		}
		return strings.Join(lines, "\n")
	}
	wanted := func(named ...string) string {
		return "Microsoft Graph lists " + strconv.Itoa(len(named)) + " agentIdentity objects created in this tenant from a blueprint this bundle holds as no application, " +
			"no agentIdentityBlueprint and no vendor's service principal: " + prose(named) + "; each such blueprint was not read here, so who holds its credentials is not known, " +
			"and whoever does can also obtain tokens as each agentIdentity it created: Microsoft says the blueprint holds the credentials it acquires their tokens with, and that they hold none of their own."
	}
	noOneToo, noOne := ofNoOneToo+" (from the blueprint whose appId is "+strings.ToUpper(otherAppID)+")", ofNoOne+" (from the blueprint whose appId is "+otherAppID+")"
	for _, c := range []struct {
		vendors []map[string]any
		want    string
	}{
		{nil, wanted(noOneToo, noOne, ofVendor+" (from the blueprint whose appId is "+strings.ToUpper(testVendorApp)+")")},
		{[]map[string]any{testVendorOf(testVendor, testVendorApp, nil)}, wanted(noOneToo, noOne)},
	} {
		s := sentencesOf(testBundle(t, applyEach(principalsListed("read", c.vendors...), identities("read"))))
		if !strings.Contains(said(s), c.want) {
			t.Errorf("with %d vendors the service principals read\n%s\nwithout\n%s", len(c.vendors), said(s), c.want)
		}
		for _, one := range s {
			for _, span := range one.Spans {
				if span.Mark == "exact" && strings.Contains(span.Text, "none") {
					t.Errorf("an exact %q beside an agentIdentity no door answers", span.Text)
				}
			}
		}
		if strings.Contains(said(s), ofApp) {
			t.Errorf("%s, whose blueprint is a door, is named among those no door answers", ofApp)
		}
		if !strings.Contains(said(s), "which created "+ofListed) {
			t.Errorf("%s, whose blueprint is listed and is no door, is not named as its own:\n%s", ofListed, said(s))
		}
	}
	for _, status := range []string{"partial", "refused", "absent"} {
		edit := identities(status)
		if status == "refused" {
			edit = applyEach(blueprintsListed("read"), agentIdentitiesListed("refused"), refusedList(callAgentIdentities))
		}
		if status == "absent" {
			edit = func(b map[string]any) { delete(b, "agent_identities") }
		}
		s := sentencesOf(testBundle(t, applyEach(principalsListed("read"), edit)))
		last := s[len(s)-1]
		if !strings.HasPrefix(last.Sentence, "Whether any agentIdentity of this tenant was created from a blueprint this bundle holds as no application, no agentIdentityBlueprint and no vendor's service principal was not read: ") ||
			!slices.ContainsFunc(last.Spans, func(span Span) bool { return span.Text == "was not read" && span.Mark == "unknown" }) {
			t.Errorf("a list %s reads\n%s", status, said(s))
		}
		if strings.Contains(said(s), ofNoOne) {
			t.Errorf("a list %s names %s as if it were read whole", status, ofNoOne)
		}
		if exact := s[0].Spans[1]; status == "partial" && exact.Mark == "exact" {
			t.Errorf("a list read in part that holds an agentIdentity no door answers says an exact %q", exact.Text)
		}
	}
	// a list read whole whose every agentIdentity is of a blueprint held here says nothing more
	s := sentencesOf(testBundle(t, principalsListed("read")))
	if strings.Contains(said(s), "agentIdentity") {
		t.Errorf("a list read whole with no such agentIdentity reads\n%s", said(s))
	}
}

// TestABlueprintListedThatIsNoDoorIsNamed: Graph's list of blueprints names
// one the list of applications, refused or read in part, does not hold, so
// no door answers who can sign in as it; it is named as answered by no
// door, with the agentIdentity objects it created here, with none, or as
// not listed where that list was not read whole. Where its application is
// a door, the door answers it and nothing more is said.
func TestABlueprintListedThatIsNoDoorIsNamed(t *testing.T) {
	const (
		first, firstApp   = "bd000000-0000-4000-8000-0000000000c1", "bc000000-0000-4000-8000-0000000000c1"
		second, secondApp = "bd000000-0000-4000-8000-0000000000c2", "bc000000-0000-4000-8000-0000000000c2"
	)
	listed := blueprintsListed("read", [2]string{second, secondApp}, [2]string{first, firstApp})
	created := agentIdentitiesListed("read", [2]string{testAgent2, strings.ToUpper(firstApp)}, [2]string{testAgent1, firstApp})
	refusedApps := func(b map[string]any) {
		b["applications"] = map[string]any{"status": "refused", "items": []any{}}
		refusedList(callApplications)(b)
	}
	partialApps := func(b map[string]any) { b["applications"].(map[string]any)["status"] = "partial" }
	const lead = "Microsoft Graph lists 2 agentIdentityBlueprint objects this bundle holds as no application, so no door here answers who can sign in as them, and who can is not known: " +
		first + " (whose appId is " + firstApp + "), which created "
	const whoever = "; whoever can sign in as one can also obtain tokens as each agentIdentity it created: Microsoft says the blueprint holds the credentials it acquires their tokens with, and that they hold none of their own."
	for name, c := range map[string]struct {
		edit func(map[string]any)
		want string
	}{
		"applications refused": {applyEach(listed, created, refusedApps),
			lead + testAgent1 + " and " + testAgent2 + " in this tenant; " + second + " (whose appId is " + secondApp + "), which created none in this tenant of those Microsoft Graph listed" + whoever},
		"applications partial": {applyEach(listed, created, partialApps),
			lead + testAgent1 + " and " + testAgent2 + " in this tenant; " + second + " (whose appId is " + secondApp + "), which created none in this tenant of those Microsoft Graph listed" + whoever},
		"identities refused": {applyEach(blueprintsListed("read", [2]string{first, firstApp}), agentIdentitiesListed("refused"), refusedList(callAgentIdentities), refusedApps),
			"Microsoft Graph lists 1 agentIdentityBlueprint this bundle holds as no application, so no door here answers who can sign in as it, and who can is not known: " +
				first + " (whose appId is " + firstApp + "), whose agentIdentity objects in this tenant are not listed: " + identitiesWhy + whoever},
	} {
		var said []string
		for _, s := range vendorFindingsOf(t, testBundle(t, c.edit)).ServicePrincipals.Sentences {
			said = append(said, s.Sentence)
		}
		if !slices.Contains(said, c.want) {
			t.Errorf("%s: the findings say\n%s\nwithout\n%s", name, strings.Join(said, "\n"), c.want)
		}
	}
	for _, s := range vendorFindingsOf(t, testBundle(t, blueprintsListed("read", [2]string{strings.ToUpper(testAppA), testAppIDA}))).ServicePrincipals.Sentences {
		if strings.Contains(s.Sentence, "no door") {
			t.Errorf("a blueprint whose application is a door reads %q", s.Sentence)
		}
	}
}

// TestThisTenantsPrincipalsAreDoorsOnlyWhereTheApplicationsWereRead: the
// applications of this tenant's own principals are said to be the bundle's
// application doors only where the list of applications was read whole;
// refused or read in part, they are answered only where that list holds
// them, and that it was not read whole is unknown.
func TestThisTenantsPrincipalsAreDoorsOnlyWhereTheApplicationsWereRead(t *testing.T) {
	for _, c := range []struct {
		status, want, unknown string
	}{
		{"read", "2 of applications registered in this tenant, whose applications are this bundle's application doors, 1 of the type", ""},
		{"partial", "2 of applications registered in this tenant, whose applications are answered as doors only where this bundle's list of applications holds them, and that list was not read whole, 1 of the type", "was not read whole"},
		{"refused", "2 of applications registered in this tenant, whose applications are answered as doors only where this bundle's list of applications holds them, and that list was refused, 1 of the type", "was refused"},
	} {
		raw := testBundle(t, applyEach(principalsListed("read"), func(b map[string]any) {
			apps := b["applications"].(map[string]any)
			apps["status"] = c.status
			if c.status == "refused" {
				apps["items"] = []any{}
				b["refused"] = []any{map[string]any{"call": "GET graph.microsoft.com/v1.0/applications", "on": "", "code": "Authorization_RequestDenied", "message": refusalText}}
			}
		}))
		var kinds Sentence
		for _, s := range vendorFindingsOf(t, raw).ServicePrincipals.Sentences {
			if strings.Contains(s.Sentence, "counted by kind") {
				kinds = s
			}
		}
		if !strings.Contains(kinds.Sentence, c.want) {
			t.Errorf("with the applications %s, the kinds read\n%s\nwithout\n%s", c.status, kinds.Sentence, c.want)
		}
		if c.unknown != "" && !slices.ContainsFunc(kinds.Spans, func(s Span) bool { return s.Text == c.unknown && s.Mark == "unknown" }) {
			t.Errorf("with the applications %s, %q is not marked unknown: %+v", c.status, c.unknown, kinds.Spans)
		}
	}
}

// TestOneAppIdHeldTwiceIsRefused: an application's appId is its alternate
// key, and a vendor's application is registered in another tenant, so no
// two applications, no two vendors, and no vendor and application of one
// bundle hold one appId, in any ASCII case; a bundle where they do is not
// as Microsoft answers, and is refused, as one holding an object ID twice
// is, rather than each door taking every agentIdentity of that appId.
func TestOneAppIdHeldTwiceIsRefused(t *testing.T) {
	const otherVendor = "5b000000-0000-4000-8000-0000000000b2"
	upper := strings.ToUpper(testAppIDA)
	for _, c := range []struct {
		why  string
		edit func(map[string]any)
		want string
	}{
		{"two applications", func(b map[string]any) {
			b["applications"].(map[string]any)["items"].([]any)[1].(map[string]any)["appId"] = upper
		}, `the appId "` + upper + `" is held by both the application "` + testAppA + `" and the application "` + testAppB + `" in this bundle`},
		{"two vendors", principalsListed("read", testVendorOf(testVendor, testVendorApp, nil), testVendorOf(otherVendor, strings.ToUpper(testVendorApp), nil)),
			`the appId "` + strings.ToUpper(testVendorApp) + `" is held by both the service principal "` + testVendor + `" and the service principal "` + otherVendor + `" in this bundle`},
		{"a vendor and an application", principalsListed("read", testVendorOf(testVendor, upper, nil)),
			`the appId "` + upper + `" is held by both the application "` + testAppA + `" and the service principal "` + testVendor + `" in this bundle`},
	} {
		raw := testBundle(t, c.edit)
		_, err := ReadAzureBundle(raw)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s holding one appId: read with %v, want a refusal saying %s", c.why, err, c.want)
		}
		var f vendorFindings
		if json.Unmarshal(AzureFindings(raw, nil, "e"), &f) != nil || !strings.Contains(f.Error, c.want) {
			t.Errorf("%s holding one appId: the findings' error is %q", c.why, f.Error)
		}
	}
	if _, err := ReadAzureBundle(testBundle(t, principalsListed("read", testVendorOf(testVendor, testVendorApp, nil), testVendorOf(otherVendor, otherAppID, nil)))); err != nil {
		t.Errorf("a bundle whose every appId is one door's is refused: %v", err)
	}
}

// TestThePrincipalsCountedAreSaidOnALineEach: Microsoft's own, with
// Microsoft's sentence for why they are not answered one by one, and every
// other kind, each count as the bundle writes it.
func TestThePrincipalsCountedAreSaidOnALineEach(t *testing.T) {
	f := vendorFindingsOf(t, testBundle(t, principalsListed("read", testVendorOf(testVendor, testVendorApp, nil))))
	sp := f.ServicePrincipals
	if sp.Status != "read" || string(sp.Counted) != `{"this_tenant":2,"microsoft":3,"managed_identity":1,"legacy":0,"service_identity":0,"social_idp":0}` || len(sp.Sentences) != 3 {
		t.Fatalf("the findings say %+v", sp)
	}
	for i, want := range []string{
		"Microsoft Graph's list of service principals was read whole, and 1 of them is of an application another organisation registered, or one the engine cannot place, answered as a door.",
		"Of the service principals Microsoft Graph listed, 3 are of applications registered in Microsoft's services tenant and are counted, not answered one by one: Microsoft says " +
			`"Microsoft first-party service principals are owned by the Microsoft Services tenant f8cdef31-a31e-4b4a-93e4-5f571e91255a", so each one's application, and the credentials on it, are Microsoft's; what each can do here, and any credential it holds in this tenant, were not read.`,
		"Of the service principals Microsoft Graph listed, 3 more are counted by kind and not answered as vendors' doors: 2 of applications registered in this tenant, whose applications are this bundle's application doors, " +
			"1 of the type ManagedIdentity, 0 Legacy, 0 ServiceIdentity and 0 SocialIdp; any credential they hold in this tenant was not read.",
	} {
		if got := sp.Sentences[i].Sentence; got != want || plain(sp.Sentences[i].Spans) != got {
			t.Errorf("line %d reads\n%q\nnot\n%q", i+1, got, want)
		}
	}
}

// TestAVendorsApplicationPermissionsAreNamedByValueOrByID: each
// application permission is named by its app role's value, grouped by the
// resource it is on, in the order of the resources' IDs and of the
// values; by its ID, with why, where the resource was refused, not held, or
// names no such role; and the default role is said to be no role.
func TestAVendorsApplicationPermissionsAreNamedByValueOrByID(t *testing.T) {
	const absent = "5e000000-0000-4000-8000-0000000000e3"
	unnamed := "7a000000-0000-4000-8000-0000000000e9"
	raw := testBundle(t, applyEach(principalsListed("read", testVendorOf(testVendor, testVendorApp, func(v map[string]any) {
		v["app_role_assignments"] = map[string]any{"status": "read", "items": []any{
			map[string]any{"id": "a1", "resourceId": testGraph, "appRoleId": testUserReadAll},
			map[string]any{"id": "a2", "resourceId": testGraph, "appRoleId": testMailRead},
			map[string]any{"id": "a3", "resourceId": testGraph, "appRoleId": unnamed},
			map[string]any{"id": "a4", "resourceId": testGraph, "appRoleId": defaultAppRole},
			map[string]any{"id": "a5", "resourceId": testOther, "appRoleId": testMailRead},
			map[string]any{"id": "a6", "resourceId": absent, "appRoleId": testMailRead},
		}}
	})), func(b map[string]any) {
		b["resource_principals"] = append(b["resource_principals"].([]any), map[string]any{"id": testOther, "status": "refused", "appId": nil, "displayName": nil, "appRoles": []any{}})
		b["refused"] = []any{map[string]any{"call": callServicePrincipal, "on": testOther, "code": "Authorization_RequestDenied", "message": refusalText}}
	}))
	said := reachSaid(vendorIn(t, vendorFindingsOf(t, raw), testVendor))
	want := "With no user present, it can act in this tenant with these application permissions: " +
		`on "Microsoft Graph" (` + testGraph + `), Mail.Read, User.Read.All, the app role ` + unnamed + `, which the resource's app roles do not name and the default app role ` + defaultAppRole + `, which Microsoft says signals an assignment without any specific app roles; ` +
		"on " + testOther + " (a service principal that was not read), the app role " + testMailRead + "; " +
		"on " + absent + " (a service principal this bundle does not hold), the app role " + testMailRead + "."
	if !strings.Contains(said, want) {
		t.Errorf("the application permissions read\n%s\nwithout\n%s", said, want)
	}
	// why the resource was not read is said once, among the service principals' sentences
	sentences := vendorFindingsOf(t, raw).ServicePrincipals.Sentences
	why := "The service principal " + testOther + " that permissions are on was not read: Microsoft Graph's read of it was refused, as the collector was refused " +
		callServicePrincipal + " with Authorization_RequestDenied, \"" + refusalText + "\"."
	if last := sentences[len(sentences)-1].Sentence; last != why {
		t.Errorf("the refused resource is said\n%s\nnot\n%s", last, why)
	}
	if n := len(slices.DeleteFunc(slices.Clone(sentences), func(s Sentence) bool { return !strings.HasPrefix(s.Sentence, "The service principal ") })); n != 1 {
		t.Errorf("%d resources are said not read, want the one refused", n)
	}
	// none, read whole
	raw = testBundle(t, principalsListed("read", testVendorOf(testVendor, testVendorApp, func(v map[string]any) {
		v["app_role_assignments"] = map[string]any{"status": "read", "items": []any{}}
	})))
	if said := reachSaid(vendorIn(t, vendorFindingsOf(t, raw), testVendor)); !strings.Contains(said, "With no user present, it holds no application permission in this tenant: Microsoft Graph lists no app role assignment of it.") {
		t.Errorf("no application permission reads\n%s", said)
	}
}

// TestAPerUserCountFromAListNotReadWholeIsAtLeast: the collector counts the
// users of each set of scopes over the grants Graph gave, so where the list
// was not read whole a grant not read may be for further users, and the
// count is said as the least there are; a list read whole keeps its count
// exact.
func TestAPerUserCountFromAListNotReadWholeIsAtLeast(t *testing.T) {
	grants := func(status string) []byte {
		return testBundle(t, principalsListed("read", testVendorOf(testVendor, testVendorApp, func(v map[string]any) {
			v["oauth2_permission_grants"] = map[string]any{"status": status, "items": []any{
				map[string]any{"consentType": "Principal", "resourceId": testGraph, "scope": "Files.Read", "users": 2},
				map[string]any{"consentType": "Principal", "resourceId": testGraph, "scope": "Mail.Read", "users": 1},
			}}
		})))
	}
	door := vendorIn(t, vendorFindingsOf(t, grants("partial")), testVendor)
	said := reachSaid(door)
	if want := `(` + testGraph + `), Files.Read for at least 2 users and Mail.Read for at least 1 user; who made`; !strings.Contains(said, want) {
		t.Errorf("the per-user grants of a list read in part read\n%s\nwithout\n%s", said, want)
	}
	marked := 0
	for _, s := range door.Reach {
		for i, span := range s.Spans {
			if span.Text == "at least" && i > 0 && s.Spans[i-1].Text == " for " {
				if span.Mark != "unknown" {
					t.Errorf("the count's \"at least\" is marked %+q", span.Mark)
				}
				marked++
			}
		}
	}
	if marked != 2 {
		t.Errorf("%d counts are said as at least, want 2", marked)
	}
	said = reachSaid(vendorIn(t, vendorFindingsOf(t, grants("read")), testVendor))
	if want := `(` + testGraph + `), Files.Read for 2 users and Mail.Read for 1 user; who made`; !strings.Contains(said, want) {
		t.Errorf("the per-user grants of a list read whole read\n%s\nwithout\n%s", said, want)
	}
}

// TestAVendorsDelegatedGrantsAreSaidForEveryUserAndUserByUser: grants for
// every user are said as the scopes held for any user who signs in; grants
// to single users as how many users each set of scopes was granted for,
// with who made each not read; and a consentType Microsoft does not
// document as one the engine does not read.
func TestAVendorsDelegatedGrantsAreSaidForEveryUserAndUserByUser(t *testing.T) {
	two, one := 2, 1
	raw := testBundle(t, principalsListed("read", testVendorOf(testVendor, testVendorApp, func(v map[string]any) {
		v["oauth2_permission_grants"] = map[string]any{"status": "read", "items": []any{
			map[string]any{"consentType": "AllPrincipals", "resourceId": testGraph, "scope": "openid profile offline_access User.Read Mail.Read"},
			map[string]any{"consentType": "Principal", "resourceId": testGraph, "scope": "openid Files.Read", "users": two},
			map[string]any{"consentType": "Principal", "resourceId": testGraph, "scope": "Calendars.Read", "users": one},
			map[string]any{"consentType": "Everyone", "resourceId": testGraph, "scope": "Sites.Read.All"},
		}}
	})))
	said := reachSaid(vendorIn(t, vendorFindingsOf(t, raw), testVendor))
	for _, want := range []string{
		`With any user of this tenant signed in to it, it holds these delegated scopes, granted for every user: on "Microsoft Graph" (` + testGraph + `), "openid profile offline_access User.Read Mail.Read".`,
		`It is authorized to impersonate single users with these delegated scopes, one grant per user: on "Microsoft Graph" (` + testGraph + `), Calendars.Read for 1 user and "openid Files.Read" for 2 users; ` +
			`who made each grant is not read: Microsoft says such grants "can be created as a result of a user consenting an application's request to access an API, or created directly".`,
		`Microsoft Graph also lists grants of it of a consentType the engine does not read: on "Microsoft Graph" (` + testGraph + `), "Everyone" with Sites.Read.All.`,
	} {
		if !strings.Contains(said, want) {
			t.Errorf("the delegated grants read\n%s\nwithout\n%s", said, want)
		}
	}
	raw = testBundle(t, principalsListed("read", testVendorOf(testVendor, testVendorApp, func(v map[string]any) {
		v["oauth2_permission_grants"] = map[string]any{"status": "read", "items": []any{}}
	})))
	said = reachSaid(vendorIn(t, vendorFindingsOf(t, raw), testVendor))
	for _, want := range []string{
		"It holds no delegated scope granted for every user: Microsoft Graph lists no grant of it whose consentType is AllPrincipals.",
		"It holds no delegated scope granted user by user: Microsoft Graph lists no grant of it whose consentType is Principal.",
	} {
		if !strings.Contains(said, want) {
			t.Errorf("no grant reads\n%s\nwithout\n%s", said, want)
		}
	}
}

// TestAVendorsListNotReadWholeIsNeverSaidToHoldNothing: a vendor's list
// Graph refused is not known, in the refusal's words; one answered in part
// is said as at least what was read, and that not every one was, with the
// limit's words; neither is ever said to hold no permission or no grant.
func TestAVendorsListNotReadWholeIsNeverSaidToHoldNothing(t *testing.T) {
	const assignmentsCapped = callAppRoleAssignments + " for " + testVendor + " was still paging after 1500 pages; a service principal can hold at most 1,500 app role assignments, so the collector stopped there"
	for _, c := range []struct {
		name string
		edit func(map[string]any)
		says []string
	}{
		{"both refused", func(b map[string]any) {
			b["service_principals"] = map[string]any{"status": "read", "counted": map[string]any{"this_tenant": 0, "microsoft": 0, "managed_identity": 0, "legacy": 0, "service_identity": 0, "social_idp": 0},
				"vendors": []any{testVendorOf(testVendor, testVendorApp, func(v map[string]any) {
					v["app_role_assignments"] = map[string]any{"status": "refused", "items": []any{}}
					v["oauth2_permission_grants"] = map[string]any{"status": "refused", "items": []any{}}
				})}}
			b["refused"] = []any{
				map[string]any{"call": callAppRoleAssignments, "on": testVendor, "code": "Authorization_RequestDenied", "message": refusalText},
				map[string]any{"call": callPermissionGrants, "on": testVendor, "code": "Forbidden", "message": "No."},
			}
		}, []string{
			"Its application permissions are not known: they were not read, as the collector was refused " + callAppRoleAssignments + " with Authorization_RequestDenied, \"" + refusalText + "\".",
			"Its delegated permission grants are not known: they were not read, as the collector was refused " + callPermissionGrants + " with Forbidden, \"No.\".",
		}},
		{"both partial with what was read", func(b map[string]any) {
			principalsListed("read", testVendorOf(testVendor, testVendorApp, func(v map[string]any) {
				v["app_role_assignments"].(map[string]any)["status"] = "partial"
				v["oauth2_permission_grants"].(map[string]any)["status"] = "partial"
			}))(b)
			b["limits"] = []any{assignmentsCapped}
		}, []string{
			`With no user present, it can act in this tenant with at least these application permissions: on "Microsoft Graph" (` + testGraph + `), Mail.Read; not every one was read, as the collector says "` + assignmentsCapped + `".`,
			`With any user of this tenant signed in to it, it holds at least these delegated scopes, granted for every user: on "Microsoft Graph" (` + testGraph + `), "openid User.Read".`,
			"Not every delegated permission grant of it was read: they were not read whole, and the bundle does not say why.",
		}},
	} {
		f := vendorFindingsOf(t, testBundle(t, c.edit))
		said := reachSaid(vendorIn(t, f, testVendor))
		for _, want := range c.says {
			if !strings.Contains(said, want) {
				t.Errorf("%s: the reach reads\n%s\nwithout\n%s", c.name, said, want)
			}
		}
		for _, never := range []string{"no application permission", "no delegated scope", "none"} {
			if strings.Contains(said, never) {
				t.Errorf("%s: a list not read whole says %q:\n%s", c.name, never, said)
			}
		}
		for _, s := range vendorIn(t, f, testVendor).Reach[1:3] {
			if !slices.ContainsFunc(s.Spans, func(span Span) bool { return span.Mark == "unknown" }) {
				t.Errorf("%s: %q marks nothing as not read", c.name, s.Sentence)
			}
		}
	}
}

// TestAVendorPastTheDepthCapIsSaidNotReadInDepth: the vendors whose lists
// the collector did not read at all carry no line of their own; the one
// line that names the first of them is referred to from each of them, from
// it on in the order of their IDs, and quoted on none.
func TestAVendorPastTheDepthCapIsSaidNotReadInDepth(t *testing.T) {
	line := callServicePrincipals + " answered 2 vendors' service principals, and the collector reads at most 1 in depth, so the app role assignments and delegated permission grants of the 1 from " +
		testVendorB + " on, in the order of their IDs, are not read"
	notRead := func(v map[string]any) {
		v["app_role_assignments"] = map[string]any{"status": "partial", "items": []any{}}
		v["oauth2_permission_grants"] = map[string]any{"status": "partial", "items": []any{}}
	}
	raw := testBundle(t, applyEach(principalsListed("read", testVendorOf(testVendor, testVendorApp, nil), testVendorOf(testVendorB, testVendorAppB, notRead)),
		func(b map[string]any) { b["limits"] = []any{line} }))
	f := vendorFindingsOf(t, raw)
	if said := reachSaid(vendorIn(t, f, testVendor)); strings.Contains(said, line) {
		t.Errorf("a vendor read in depth quotes the cap:\n%s", said)
	}
	said := reachSaid(vendorIn(t, f, testVendorB))
	for _, want := range []string{
		"Its application permissions are not known: they were not read whole, as this vendor is past the collector's depth bound, in the line of the findings' limits that names the first vendor past it.",
		"Its delegated permission grants are not known: they were not read whole, as this vendor is past the collector's depth bound, in the line of the findings' limits that names the first vendor past it.",
	} {
		if !strings.Contains(said, want) {
			t.Errorf("the vendor past the cap reads\n%s\nwithout\n%s", said, want)
		}
	}
	if strings.Contains(said, line) {
		t.Errorf("the vendor past the cap quotes the line every vendor past it shares:\n%s", said)
	}
	// a line of its own is quoted beside the reference
	raw = testBundle(t, applyEach(principalsListed("read", testVendorOf(testVendor, testVendorApp, nil), testVendorOf(testVendorB, testVendorAppB, notRead)),
		func(b map[string]any) {
			b["limits"] = []any{line}
			b["refused"] = []any{map[string]any{"call": callPermissionGrants, "on": testVendorB, "code": "Authorization_RequestDenied", "message": refusalText}}
		}))
	want := "Its delegated permission grants are not known: they were not read whole, as the collector was refused " + callPermissionGrants + " with Authorization_RequestDenied, \"" + refusalText +
		"\", and this vendor is past the collector's depth bound, in the line of the findings' limits that names the first vendor past it."
	if said := reachSaid(vendorIn(t, vendorFindingsOf(t, raw), testVendorB)); !strings.Contains(said, want) {
		t.Errorf("the vendor past the cap with a refusal of its own reads\n%s\nwithout\n%s", said, want)
	}
}

// TestANullListIsRefusedAsANullApplicationsIs: a list written null is
// neither absent, which an older collector's bundle is, nor empty, so the
// four newer lists written null are refused as "applications": null is;
// left out, each is still read as not read.
func TestANullListIsRefusedAsANullApplicationsIs(t *testing.T) {
	for _, member := range []string{"agent_identity_blueprints", "agent_identities", "service_principals", "resource_principals"} {
		raw := testBundle(t, applyEach(principalsListed("read"), func(b map[string]any) { b[member] = nil }))
		if _, err := ReadAzureBundle(raw); err == nil || !strings.Contains(err.Error(), "says \"\", which is none of read, refused and partial, so this bundle is not as cloudarq-collect wrote it") {
			t.Errorf("%s: null is read with %v", member, err)
		}
		raw = testBundle(t, applyEach(principalsListed("read"), func(b map[string]any) { delete(b, member) }))
		if _, err := ReadAzureBundle(raw); err != nil {
			t.Errorf("%s: left out, it is refused: %v", member, err)
		}
	}
}

// TestARoleOrScopeOfNothingPrintableIsNamedByItsID: an app role whose
// value is empty or only spaces is named by its ID, as a role with no
// value is, so two of them are never said as nothing, nor as one; a scope
// of only spaces is said as no scope.
func TestARoleOrScopeOfNothingPrintableIsNamedByItsID(t *testing.T) {
	const bare = "7a000000-0000-4000-8000-0000000000e7"
	const blank = "7a000000-0000-4000-8000-0000000000e8"
	raw := testBundle(t, applyEach(principalsListed("read", testVendorOf(testVendor, testVendorApp, func(v map[string]any) {
		v["app_role_assignments"] = map[string]any{"status": "read", "items": []any{
			map[string]any{"id": "a1", "resourceId": testGraph, "appRoleId": bare},
			map[string]any{"id": "a2", "resourceId": testGraph, "appRoleId": blank},
		}}
		v["oauth2_permission_grants"] = map[string]any{"status": "read", "items": []any{
			map[string]any{"consentType": "AllPrincipals", "resourceId": testGraph, "scope": "   "},
		}}
	})), func(b map[string]any) {
		b["resource_principals"].([]any)[0].(map[string]any)["appRoles"] = []any{map[string]any{"id": bare, "value": ""}, map[string]any{"id": blank, "value": "  "}}
	}))
	said := reachSaid(vendorIn(t, vendorFindingsOf(t, raw), testVendor))
	for _, want := range []string{
		`application permissions: on "Microsoft Graph" (` + testGraph + `), the app role ` + bare + `, whose value holds nothing printable and the app role ` + blank + `, whose value holds nothing printable.`,
		`granted for every user: on "Microsoft Graph" (` + testGraph + `), no scope.`,
	} {
		if !strings.Contains(said, want) {
			t.Errorf("the reach reads\n%s\nwithout\n%s", said, want)
		}
	}
}

// TestARoleOrScopeOfAControlIsShownNamed: an app role whose value is one
// control character, and a scope that is one, hold something, as one
// hidden character does: each is quoted, the control written as its
// escape, rather than said as nothing printable or no scope, which would
// leave the character out silently.
func TestARoleOrScopeOfAControlIsShownNamed(t *testing.T) {
	const esc = "7a000000-0000-4000-8000-0000000000e7"
	const csi = "7a000000-0000-4000-8000-0000000000e8"
	raw := testBundle(t, applyEach(principalsListed("read", testVendorOf(testVendor, testVendorApp, func(v map[string]any) {
		v["app_role_assignments"] = map[string]any{"status": "read", "items": []any{
			map[string]any{"id": "a1", "resourceId": testGraph, "appRoleId": esc},
			map[string]any{"id": "a2", "resourceId": testGraph, "appRoleId": csi},
		}}
		v["oauth2_permission_grants"] = map[string]any{"status": "read", "items": []any{
			map[string]any{"consentType": "AllPrincipals", "resourceId": testGraph, "scope": "\u0007"},
		}}
	})), func(b map[string]any) {
		b["resource_principals"].([]any)[0].(map[string]any)["appRoles"] = []any{map[string]any{"id": esc, "value": "\u001b"}, map[string]any{"id": csi, "value": "\u009b"}}
	}))
	said := reachSaid(vendorIn(t, vendorFindingsOf(t, raw), testVendor))
	for _, want := range []string{
		`application permissions: on "Microsoft Graph" (` + testGraph + `), "\u001b" and "\u009b".`,
		`granted for every user: on "Microsoft Graph" (` + testGraph + `), "\u0007".`,
	} {
		if !strings.Contains(said, want) {
			t.Errorf("the reach reads\n%s\nwithout\n%s", said, want)
		}
	}
	if strings.ContainsFunc(said, func(r rune) bool { return r < 0x20 && r != '\n' || r >= 0x7f && r <= 0x9f }) {
		t.Errorf("the reach holds a control as it is:\n%+q", said)
	}
}

// TestAVendorsSharedWhyIsSaidOnce: a why many vendors share, a refused
// resource principal's, the agentIdentity list's, or the collector's depth
// bound's, is said once among the service principals' sentences or the
// findings' refused and limits, and each vendor refers to it, so its words
// are in the findings a fixed number of times however many vendors share
// it.
func TestAVendorsSharedWhyIsSaidOnce(t *testing.T) {
	const marker = "shared-why-marker"
	message := marker + " " + strings.Repeat("m", 20000)
	vendorID := func(i int) string { return fmt.Sprintf("5b000000-0000-4000-8000-%012d", i) }
	vendorApp := func(i int) string { return fmt.Sprintf("6b000000-0000-4000-8000-%012d", i) }
	resourceRefused := func(n int) func(map[string]any) {
		var vendors []map[string]any
		for i := range n {
			vendors = append(vendors, testVendorOf(vendorID(i), vendorApp(i), func(v map[string]any) {
				var grants []any
				for g := range 10 {
					grants = append(grants, map[string]any{"consentType": "Principal", "resourceId": testGraph, "scope": fmt.Sprintf("Scope%d.Read", g), "users": 1})
				}
				v["oauth2_permission_grants"] = map[string]any{"status": "read", "items": grants}
			}))
		}
		return applyEach(principalsListed("read", vendors...), func(b map[string]any) {
			b["resource_principals"] = []any{map[string]any{"id": testGraph, "status": "refused", "appId": nil, "displayName": nil, "appRoles": []any{}}}
			b["refused"] = []any{map[string]any{"call": callServicePrincipal, "on": testGraph, "code": "Authorization_RequestDenied", "message": message}}
		})
	}
	plain := func(n int, edit func(i int, v map[string]any)) []map[string]any {
		var vendors []map[string]any
		for i := range n {
			vendors = append(vendors, testVendorOf(vendorID(i), vendorApp(i), func(v map[string]any) { edit(i, v) }))
		}
		return vendors
	}
	identitiesRefused := applyEach(principalsListed("read", plain(1000, func(int, map[string]any) {})...), agentIdentitiesListed("refused"), func(b map[string]any) {
		b["refused"] = []any{map[string]any{"call": callAgentIdentities, "on": "", "code": "Authorization_RequestDenied", "message": message}}
	})
	pastDepth := applyEach(principalsListed("read", plain(1000, func(i int, v map[string]any) {
		v["app_role_assignments"] = map[string]any{"status": "partial", "items": []any{}}
		v["oauth2_permission_grants"] = map[string]any{"status": "partial", "items": []any{}}
	})...), func(b map[string]any) {
		b["limits"] = []any{depthLead + "1000 vendors' service principals, " + message + depthCap + "0 in depth, so the app role assignments and delegated permission grants of the 1000" +
			depthFrom + vendorID(0) + depthTo}
	})
	for _, c := range []struct {
		shape string
		edit  func(map[string]any)
	}{
		{"100 vendors, 10 grant groups each, on one refused resource", resourceRefused(100)},
		{"1,000 vendors beside a refused agentIdentity list", identitiesRefused},
		{"1,000 vendors past the depth bound", pastDepth},
	} {
		raw := testBundle(t, c.edit)
		findings := AzureFindings(raw, nil, "e")
		// once in the findings' refused or limits, once in a sentence and
		// once in its spans: every door refers to the sentence, the
		// application doors as the vendors do
		if n := strings.Count(string(findings), marker); n > 3 {
			t.Errorf("%s: a bundle of %d bytes gives %d bytes of findings, holding the shared why %d times", c.shape, len(raw), len(findings), n)
		}
		for _, d := range vendorFindingsOf(t, raw).Doors {
			if d.Door == "vendor-application" && strings.Contains(reachSaid(d), marker) {
				t.Errorf("%s: the vendor %s quotes the shared why", c.shape, d.ID)
				break
			}
		}
	}
}

// TestAVendorBlueprintPrincipalOpensTheIdentitiesItCreated: another
// tenant's agentIdentityBlueprint added here, known by its type or by the
// agentIdentity objects listed as created from its appId, opens each of
// those, listed where the list was read whole and said not to be listed
// otherwise; a vendor nothing says is one, where that list was not read
// whole, may be one, and says so.
func TestAVendorBlueprintPrincipalOpensTheIdentitiesItCreated(t *testing.T) {
	typed := testVendorOf(testVendor, testVendorApp, func(v map[string]any) { v["@odata.type"] = "#microsoft.graph.agentIdentityBlueprintPrincipal" })
	for _, c := range []struct {
		name   string
		edit   func(map[string]any)
		status string
		ids    []string
		says   []string
	}{
		{"by its type, two created", applyEach(principalsListed("read", typed), agentIdentitiesListed("read", [2]string{testAgent2, testVendorApp}, [2]string{testAgent1, testVendorApp})), "read",
			[]string{testAgent1, testAgent2}, []string{
				"This service principal is of another tenant's agentIdentityBlueprint, as Microsoft Graph wrote the type agentIdentityBlueprintPrincipal on it and Microsoft Graph lists agentIdentity objects created from its appId, so whoever holds its credentials can also obtain tokens as each agentIdentity it created in this tenant.",
				"The 2 agentIdentity objects it created in this tenant, of those Microsoft Graph listed, are " + testAgent1 + " and " + testAgent2 + ".",
				"agentUser objects are not read.",
			}},
		{"by the identities alone", applyEach(principalsListed("read", testVendorOf(testVendor, testVendorApp, nil)), agentIdentitiesListed("read", [2]string{testAgent1, strings.ToUpper(testVendorApp)})), "read",
			[]string{testAgent1}, []string{"as Microsoft Graph lists agentIdentity objects created from its appId,"}},
		{"by its type, the identities refused", applyEach(principalsListed("read", typed), agentIdentitiesListed("refused"), refusedList(callAgentIdentities)), "refused",
			[]string{}, []string{"The agentIdentity objects it created in this tenant are not listed: the list of agentIdentity objects was not read whole, and the service principals' lines say why, once for every door."}},
		{"not known, the identities not held", applyEach(principalsListed("read", testVendorOf(testVendor, testVendorApp, nil)), func(b map[string]any) { delete(b, "agent_identities") }), "",
			nil, []string{"Whether this service principal is of another tenant's agentIdentityBlueprint that created agentIdentity objects in this tenant was not read: the list of agentIdentity objects was not read whole, and the service principals' lines say why, once for every door; if it is, whoever holds its credentials can also obtain tokens as each."}},
	} {
		d := vendorIn(t, vendorFindingsOf(t, testBundle(t, c.edit)), testVendor)
		said := reachSaid(d)
		for _, want := range c.says {
			if !strings.Contains(said, want) {
				t.Errorf("%s: the reach reads\n%s\nwithout\n%s", c.name, said, want)
			}
		}
		switch {
		case c.ids == nil && d.AgentIdentities != nil:
			t.Errorf("%s: a vendor not known to be a blueprint lists agentIdentity objects: %+v", c.name, d.AgentIdentities)
		case c.ids != nil && (d.AgentIdentities == nil || d.AgentIdentities.Status != c.status || !slices.Equal(d.AgentIdentities.IDs, c.ids)):
			t.Errorf("%s: the agentIdentity objects are %+v, want %s %v", c.name, d.AgentIdentities, c.status, c.ids)
		}
	}
	// a vendor nothing says is one, where the list was read whole, says
	// nothing of it
	d := vendorIn(t, vendorFindingsOf(t, testBundle(t, principalsListed("read", testVendorOf(testVendor, testVendorApp, nil)))), testVendor)
	if said := reachSaid(d); strings.Contains(said, "agentIdentity") || d.AgentIdentities != nil {
		t.Errorf("a vendor known not to have created any says:\n%s", said)
	}
}

// TestAVendorsNameCannotReorderItsLine: a vendor writes its own name, and
// one that turns the line it is printed on around, or breaks it, is said
// with each such character written as its escape, in every sentence of the
// door and in the text.
func TestAVendorsNameCannotReorderItsLine(t *testing.T) {
	raw := testBundle(t, principalsListed("read", testVendorOf(testVendor, testVendorApp, func(v map[string]any) {
		v["displayName"] = "acme \u202etnemyap\u202c\u2066x\u2069"
		v["verifiedPublisher"] = map[string]any{"displayName": "Fab\u200frikam", "verifiedPublisherId": "1234567"}
	})))
	d := vendorIn(t, vendorFindingsOf(t, raw), testVendor)
	got := d.Reach[0].Sentence
	for _, want := range []string{`"acme \u202etnemyap\u202c\u2066x\u2069"`, `"Fab\u200frikam"`} {
		if !strings.Contains(got, want) {
			t.Errorf("the vendor is said as %+q, without %s", got, want)
		}
	}
	if strings.ContainsFunc(reachSaid(d), reorders) {
		t.Errorf("the door says %+q", reachSaid(d))
	}
}

// reorders is whether a character turns the text after it around, or
// breaks the line it is printed on: the bidirectional controls and the two
// separators, written out.
func reorders(r rune) bool {
	return slices.Contains([]rune{
		0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069, 0x200e, 0x200f, 0x061c, 0x2028, 0x2029,
	}, r)
}

// TestWordsNameEveryCharacterThatReordersOrHidesThem: each such character
// is named where it stands in the words of a sentence, as <U+XXXX>, so that
// a name holding one cannot read as another name or turn its line around,
// and is an escape in a quoted string, which stays the same JSON string; a
// C0 or C1 control or DEL is named as they are, and the characters beside
// each range stay. Text that is one such character is printable: it holds
// something, and the words name it. The characters are every one of
// hiddenWritten and every control, through the last plane.
func TestWordsNameEveryCharacterThatReordersOrHidesThem(t *testing.T) {
	named := 0
	for r := rune(0); r <= 0x10ffff; r++ {
		if r >= 0xd800 && r <= 0xdfff {
			continue
		}
		in := "a" + string(r) + "b"
		control := r < 0x20 || (r >= 0x7f && r <= 0x9f)
		want := in
		switch {
		case control || hiddenRune(r):
			want = fmt.Sprintf("a<U+%04X>b", r)
			named++
			if !printable(string(r)) {
				t.Errorf("%U alone is not printable", r)
			}
		}
		if got := withoutControls(in); got != want {
			t.Errorf("%U: withoutControls gives %+q, want %+q", r, got, want)
		}
		quoted := quote(in)
		if strings.ContainsFunc(quoted, hiddenRune) {
			t.Errorf("%U: quote gives %+q", r, quoted)
		}
		var back string
		if err := json.Unmarshal([]byte(quoted), &back); err != nil || back != in {
			t.Errorf("%U: quote gives %+q, which reads as %+q (%v)", r, quoted, back, err)
		}
	}
	if named != 4180+65 {
		t.Errorf("%d characters were named, want %d", named, 4180+65)
	}
}

// TestAVendorsIdentityIsSaidAsGraphGivesIt: the vendor's name and appId,
// the tenant it is registered in or that none is given, and its verified
// publisher, none, or that none was given.
func TestAVendorsIdentityIsSaidAsGraphGivesIt(t *testing.T) {
	lead := `This service principal is of the application "expense sync" (appId ` + testVendorApp + `)`
	for _, c := range []struct {
		name string
		edit func(map[string]any)
		says string
	}{
		{"a verified publisher", nil, lead + ", registered in tenant " + testVendorTenant + `; its verified publisher is "Fabrikam Ltd" (verifiedPublisherId 1234567).`},
		{"none", func(v map[string]any) {
			v["verifiedPublisher"] = map[string]any{"displayName": nil, "verifiedPublisherId": nil}
		}, lead + ", registered in tenant " + testVendorTenant + "; it has no verified publisher: Microsoft Graph names none."},
		{"an empty ID", func(v map[string]any) {
			v["verifiedPublisher"] = map[string]any{"displayName": "x", "verifiedPublisherId": ""}
		}, "; it has no verified publisher: Microsoft Graph names none."},
		{"no name", func(v map[string]any) {
			v["verifiedPublisher"] = map[string]any{"displayName": nil, "verifiedPublisherId": "7"}
		}, "; its verified publisher has the verifiedPublisherId 7, and Microsoft Graph gives no name for it."},
		{"not given", func(v map[string]any) { v["verifiedPublisher"] = nil }, "; whether it has a verified publisher was not given: Microsoft Graph wrote no verifiedPublisher for it."},
		{"no tenant", func(v map[string]any) { v["appOwnerOrganizationId"] = nil }, lead + ", registered in a tenant Microsoft Graph does not name;"},
		{"another type", func(v map[string]any) { v["servicePrincipalType"] = "Legacy" }, lead + ", of the servicePrincipalType Legacy, registered in tenant " + testVendorTenant + ";"},
		{"no type", func(v map[string]any) { v["servicePrincipalType"] = nil }, lead + ", of no servicePrincipalType Microsoft Graph gives, registered in"},
	} {
		d := vendorIn(t, vendorFindingsOf(t, testBundle(t, principalsListed("read", testVendorOf(testVendor, testVendorApp, c.edit)))), testVendor)
		if got := d.Reach[0].Sentence; !strings.Contains(got, c.says) {
			t.Errorf("%s: the vendor is said as\n%q\nwithout\n%q", c.name, got, c.says)
		}
		if last := d.Reach[len(d.Reach)-1].Sentence; !strings.HasPrefix(last, "Not read: the Azure role assignments this service principal holds, the Microsoft Entra directory roles it holds and the groups it is a member of") ||
			!strings.Contains(last, "keyCredentials and passwordCredentials of the service principal itself") {
			t.Errorf("%s: what is not read is said as %q", c.name, last)
		}
	}
}

// TestAVendorDoorNeverProvesAFix: removing a vendor's access is not
// modelled, so its one way in says why no fix is proven.
func TestAVendorDoorNeverProvesAFix(t *testing.T) {
	for _, edit := range []func(map[string]any){nil, func(v map[string]any) { v["appOwnerOrganizationId"] = nil }} {
		d := vendorIn(t, vendorFindingsOf(t, testBundle(t, principalsListed("read", testVendorOf(testVendor, testVendorApp, edit)))), testVendor)
		for _, p := range d.Answer.Grants[0].Populations {
			if p.Way == nil || p.Way.Fix == nil || p.Way.Fix.Status != "unproven" || p.Way.Fix.Check != "principal" || p.Way.Fix.Edit != nil || p.Way.Fix.After != nil ||
				!strings.Contains(p.Way.Fix.Sentence, "which no change in this tenant reaches") {
				t.Errorf("the vendor's way in is given the fix %+v", p.Way)
			}
		}
	}
}

// TestAHostileVendorListIsRefusedInWords: a list of service principals or
// of resource principals amiss, as cloudarq-collect never writes it, is
// refused whole, in words; what a newer collector may add is read past.
func TestAHostileVendorListIsRefusedInWords(t *testing.T) {
	principals := func(b map[string]any) map[string]any { return b["service_principals"].(map[string]any) }
	firstVendor := func(b map[string]any) map[string]any { return principals(b)["vendors"].([]any)[0].(map[string]any) }
	resource := func(b map[string]any) map[string]any { return b["resource_principals"].([]any)[0].(map[string]any) }
	counted := func(b map[string]any) map[string]any { return principals(b)["counted"].(map[string]any) }
	// each case edits a vendor of its own
	edit := func(each func(map[string]any)) func(map[string]any) {
		return applyEach(principalsListed("read", testVendorOf(testVendor, testVendorApp, nil)), each)
	}
	minus, zero := -1, 0
	for _, c := range []struct {
		name string
		edit func(map[string]any)
		says string
	}{
		{"a status the collector does not write", edit(func(b map[string]any) { principals(b)["status"] = "done" }), `this bundle's list of service principals says "done", which is none of read, refused and partial`},
		{"no vendors", edit(func(b map[string]any) { delete(principals(b), "vendors") }), "this bundle's list of service principals holds no list of items"},
		{"refused and holding one", edit(func(b map[string]any) { principals(b)["status"] = "refused" }), "this bundle's list of service principals says refused and holds 1"},
		{"refused and counting", edit(func(b map[string]any) { principals(b)["status"] = "refused"; principals(b)["vendors"] = []any{} }), "this bundle's list of service principals says refused and counts principals"},
		{"no counts", edit(func(b map[string]any) { delete(principals(b), "counted") }), "this bundle's list of service principals holds no counts"},
		{"a count left out", edit(func(b map[string]any) { delete(counted(b), "legacy") }), "this bundle's list of service principals counts no legacy, not even zero"},
		{"a count below zero", edit(func(b map[string]any) { counted(b)["microsoft"] = minus }), "this bundle's list of service principals counts -1 as microsoft"},
		{"a count that is text", edit(func(b map[string]any) { counted(b)["microsoft"] = "3" }), "this file is not a CloudArq bundle"},
		{"a vendor that is no object", edit(func(b map[string]any) { principals(b)["vendors"] = []any{"x"} }), "a vendor's service principal in this bundle is not one"},
		{"an ID that is no GUID", edit(func(b map[string]any) { firstVendor(b)["id"] = "helper" }), `the service principal ID "helper" is not a GUID`},
		{"an appId that is no GUID", edit(func(b map[string]any) { firstVendor(b)["appId"] = "x" }), `the service principal "` + testVendor + `" has the appId "x", which is not a GUID`},
		{"an owner that is no GUID", edit(func(b map[string]any) { firstVendor(b)["appOwnerOrganizationId"] = "contoso" }), `has the appOwnerOrganizationId "contoso", which is neither a GUID nor null`},
		{"an owner that is a number", edit(func(b map[string]any) { firstVendor(b)["appOwnerOrganizationId"] = 7 }), "is not one"},
		{"a type that is a number", edit(func(b map[string]any) { firstVendor(b)["servicePrincipalType"] = 7 }), "is not one"},
		{"a vendor twice", applyEach(principalsListed("read", testVendorOf(testVendor, testVendorApp, nil), testVendorOf(strings.ToUpper(testVendor), testVendorAppB, nil))),
			`the service principal "` + strings.ToUpper(testVendor) + `" appears twice in this bundle`},
		{"no assignments", edit(func(b map[string]any) { delete(firstVendor(b), "app_role_assignments") }), "holds no list of app role assignments"},
		{"no grants", edit(func(b map[string]any) { delete(firstVendor(b), "oauth2_permission_grants") }), "holds no list of delegated permission grants"},
		{"assignments refused holding one", edit(func(b map[string]any) { firstVendor(b)["app_role_assignments"].(map[string]any)["status"] = "refused" }), "the app role assignments of the service principal"},
		{"grants of a status the collector does not write", edit(func(b map[string]any) { firstVendor(b)["oauth2_permission_grants"].(map[string]any)["status"] = "Read" }), `says "Read", which is none of read`},
		{"an assignment without an ID", edit(func(b map[string]any) {
			firstVendor(b)["app_role_assignments"].(map[string]any)["items"] = []any{map[string]any{"resourceId": testGraph, "appRoleId": testMailRead}}
		}), "an app role assignment of the service principal \"" + testVendor + "\" has no ID"},
		{"an assignment's role that is no GUID", edit(func(b map[string]any) {
			firstVendor(b)["app_role_assignments"].(map[string]any)["items"] = []any{map[string]any{"id": "a", "resourceId": testGraph, "appRoleId": "Mail.Read"}}
		}), `names the resource "` + testGraph + `" and the app role "Mail.Read"`},
		{"an assignment twice", edit(func(b map[string]any) {
			a := map[string]any{"id": "a", "resourceId": testGraph, "appRoleId": testMailRead}
			firstVendor(b)["app_role_assignments"].(map[string]any)["items"] = []any{a, a}
		}), `the app role assignment "a" of the service principal "` + testVendor + `" appears twice`},
		{"a grant on a resource that is no GUID", edit(func(b map[string]any) {
			firstVendor(b)["oauth2_permission_grants"].(map[string]any)["items"] = []any{map[string]any{"consentType": "AllPrincipals", "resourceId": "graph", "scope": "x"}}
		}), `names the resource "graph", which is not a GUID`},
		{"a grant for single users counting none", edit(func(b map[string]any) {
			firstVendor(b)["oauth2_permission_grants"].(map[string]any)["items"] = []any{map[string]any{"consentType": "Principal", "resourceId": testGraph, "scope": "x"}}
		}), "for single users on " + testGraph + " count no users"},
		{"a grant for single users counting zero", edit(func(b map[string]any) {
			firstVendor(b)["oauth2_permission_grants"].(map[string]any)["items"] = []any{map[string]any{"consentType": "Principal", "resourceId": testGraph, "scope": "x", "users": zero}}
		}), "count 0 users, and a grant is for one user at least"},
		{"a grant for every user counting users", edit(func(b map[string]any) {
			firstVendor(b)["oauth2_permission_grants"].(map[string]any)["items"] = []any{map[string]any{"consentType": "AllPrincipals", "resourceId": testGraph, "scope": "x", "users": 2}}
		}), `of the consentType "AllPrincipals" count users`},
		{"a grant twice", edit(func(b map[string]any) {
			g := map[string]any{"consentType": "AllPrincipals", "resourceId": testGraph, "scope": "x"}
			firstVendor(b)["oauth2_permission_grants"].(map[string]any)["items"] = []any{g, g}
		}), `on ` + testGraph + ` for the scope "x" appear twice`},
		{"a resource whose ID is no GUID", edit(func(b map[string]any) { resource(b)["id"] = "graph" }), `the resource principal ID "graph" is not a GUID`},
		{"a resource twice", edit(func(b map[string]any) {
			b["resource_principals"] = append(b["resource_principals"].([]any), resource(b))
		}), `the resource principal "` + testGraph + `" appears twice`},
		{"a resource of no status", edit(func(b map[string]any) { delete(resource(b), "status") }), `the app roles of the resource principal "` + testGraph + `" says "", which is none of read`},
		{"a resource without roles", edit(func(b map[string]any) { delete(resource(b), "appRoles") }), "holds no list of items"},
		{"a resource refused holding roles", edit(func(b map[string]any) { resource(b)["status"] = "refused" }), "says refused and holds 2"},
		{"a resource refused holding its appId", edit(func(b map[string]any) { resource(b)["status"] = "refused"; resource(b)["appRoles"] = []any{} }), "says refused and holds its appId or its name"},
		{"a resource read without an appId", edit(func(b map[string]any) { resource(b)["appId"] = nil }), "was read and has no appId that is a GUID"},
		{"a role whose ID is no GUID", edit(func(b map[string]any) { resource(b)["appRoles"] = []any{map[string]any{"id": "x", "value": "y"}} }), `has the ID "x", which is not a GUID`},
		{"a role twice", edit(func(b map[string]any) {
			resource(b)["appRoles"] = []any{map[string]any{"id": testMailRead, "value": "a"}, map[string]any{"id": strings.ToUpper(testMailRead), "value": "b"}}
		}), `the app role "` + strings.ToUpper(testMailRead) + `" of the resource principal`},
		{"resources that are an object", edit(func(b map[string]any) { b["resource_principals"] = map[string]any{} }), "this file is not a CloudArq bundle"},
	} {
		raw := testBundle(t, c.edit)
		_, err := ReadAzureBundle(raw)
		if err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: refused with %v; want it to say %q", c.name, err, c.says)
			continue
		}
		var findings map[string]string
		if json.Unmarshal(AzureFindings(raw, nil, "e"), &findings) != nil || len(findings) != 2 || findings["error"] != err.Error() {
			t.Errorf("%s: the findings of a bundle refused are %s", c.name, AzureFindings(raw, nil, "e"))
		}
	}
	// what a newer collector may add to a vendor is refused by its name, with
	// what to do
	for member, edited := range map[string]func(map[string]any){
		"accountEnabled": func(b map[string]any) { firstVendor(b)["accountEnabled"] = false },
		"principalDisplayName": func(b map[string]any) {
			firstVendor(b)["app_role_assignments"].(map[string]any)["items"].([]any)[0].(map[string]any)["principalDisplayName"] = "x"
		},
	} {
		_, err := ReadAzureBundle(testBundle(t, edit(edited)))
		if err == nil || !strings.Contains(err.Error(), "holds the member "+strconv.Quote(member)+", which cloudarq-collect azure does not write, so this bundle is not as cloudarq-collect wrote it; if a newer cloudarq-collect wrote it, upgrade cloudarq and read it again") {
			t.Errorf("a bundle whose vendor holds %s is read with %v", member, err)
		}
	}
}

// TestVendorDoorsAreWrittenAfterEveryOtherDoorInTheirOwnMembers: a
// vendor's door follows the applications and the managed identities, in
// the order of the vendors' IDs, and writes its own members in one order.
func TestVendorDoorsAreWrittenAfterEveryOtherDoorInTheirOwnMembers(t *testing.T) {
	raw := testBundle(t, principalsListed("read", testVendorOf(testVendorB, testVendorAppB, nil), testVendorOf(testVendor, testVendorApp, nil)))
	f := vendorFindingsOf(t, raw)
	var kinds, ids []string
	for _, d := range f.Doors {
		kinds, ids = append(kinds, d.Door), append(ids, d.ID)
	}
	if want := []string{"application", "application", "managed-identity", "vendor-application", "vendor-application"}; !slices.Equal(kinds, want) || ids[3] != testVendor || ids[4] != testVendorB {
		t.Fatalf("the doors are %v %v", kinds, ids)
	}
	var doors struct {
		Doors []json.RawMessage `json:"doors"`
	}
	if err := json.Unmarshal(AzureFindings(raw, nil, "e"), &doors); err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(bytes.NewReader(doors.Doors[3]))
	var names []string
	depth := 0
	for {
		tok, err := decoder.Token()
		if err != nil {
			break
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
	if want := []string{"door", "id", "name", "appId", "appOwnerOrganizationId", "servicePrincipalType", "verifiedPublisher", "app_role_assignments", "oauth2_permission_grants", "document_sha256", "reach", "answer"}; !slices.Equal(names, want) {
		t.Errorf("a vendor's door writes %v, want %v", names, want)
	}
	for _, want := range []string{
		`{"door":"vendor-application","id":"` + testVendor + `","name":"expense sync","appId":"` + testVendorApp + `","appOwnerOrganizationId":"` + testVendorTenant +
			`","servicePrincipalType":"Application","verifiedPublisher":{"displayName":"Fabrikam Ltd","verifiedPublisherId":"1234567"},"app_role_assignments":{"status":"read"},"oauth2_permission_grants":{"status":"read"},"document_sha256":"`,
		`"service_principals":{"status":"read","counted":{"this_tenant":2,"microsoft":3,"managed_identity":1,"legacy":0,"service_identity":0,"social_idp":0},"sentences":[{"sentence":`,
	} {
		if !bytes.Contains(AzureFindings(raw, nil, "e"), []byte(want)) {
			t.Errorf("the findings do not write %s", want)
		}
	}
	nulls := testBundle(t, principalsListed("read", testVendorOf(testVendor, testVendorApp, func(v map[string]any) {
		v["appOwnerOrganizationId"], v["servicePrincipalType"], v["verifiedPublisher"] = nil, nil, nil
	})))
	if !bytes.Contains(AzureFindings(nulls, nil, "e"), []byte(`"appOwnerOrganizationId":null,"servicePrincipalType":null,"verifiedPublisher":null,`)) {
		t.Errorf("what Graph does not give is not written as null")
	}
}

// TestAVendorsAnswerIsItsServicePrincipalsBytes: the vendor's answer reads
// the vendor as the bundle file writes it, byte for byte, its one grant
// locating the whole of it, and the findings give its digest; the text
// says what was read and every sentence the JSON says, in the same words.
func TestAVendorsAnswerIsItsServicePrincipalsBytes(t *testing.T) {
	for name, raw := range azureBundleCases(t) {
		b, err := ReadAzureBundle(raw)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range b.Doors {
			if d.Door != doorVendor {
				continue
			}
			a := d.Answer(nil)
			if !bytes.Contains(raw, d.Document) || d.Document[0] != '{' || a.Document.Bytes != len(d.Document) || a.Document.SHA256 != digest(d.Document) ||
				len(a.Document.Statements) != 1 || a.Document.Statements[0].Length != len(d.Document) || a.Grants[0].Statement != 0 {
				t.Errorf("%s: the vendor %s is answered from %+v", name, d.ID, a.Document)
			}
			marshalled, err := json.Marshal(a)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(a.JSON(), marshalled) {
				t.Errorf("%s: the encoder wrote\n%s\nencoding/json writes\n%s", name, a.JSON(), marshalled)
			}
			text := d.Text(a, Options{})
			for _, said := range []string{a.Headline.Sentence, a.Grants[0].Sentence, a.Grants[0].Caption, "read from an entra bundle as a vendor's service principal · " + counted(len(d.Document), "byte")} {
				if !strings.Contains(text, said) {
					t.Errorf("%s: the text of %s does not say %q:\n%s", name, d.ID, said, text)
				}
			}
			for _, r := range a.Rings {
				if r.Sentence != plain(r.Spans) || !strings.Contains(text, r.Sentence) {
					t.Errorf("%s: the ring %s of %s is said otherwise in the text", name, r.Place, d.ID)
				}
			}
			coloured := d.Text(a, Options{Colour: true})
			if strings.NewReplacer(sgrExact, "", sgrBeyond, "", sgrUnknown, "", sgrOff, "").Replace(coloured) != text || strings.Contains(text, "\n\n\n") {
				t.Errorf("%s: the coloured text of %s says other words, or two blank lines", name, d.ID)
			}
		}
		said := b.ServicePrincipalsText(Options{})
		for _, s := range b.ServicePrincipals.Sentences {
			if s.Sentence != plain(s.Spans) || !strings.Contains(said, s.Sentence+"\n") {
				t.Errorf("%s: %q is said otherwise in the text:\n%s", name, s.Sentence, said)
			}
		}
	}
}

// TestTheSameVendorsGiveTheSameFindings: vendors and resources in any
// order give the same findings, byte for byte.
func TestTheSameVendorsGiveTheSameFindings(t *testing.T) {
	two := 2
	a := testVendorOf(testVendor, testVendorApp, nil)
	b := testVendorOf(testVendorB, testVendorAppB, func(v map[string]any) {
		v["oauth2_permission_grants"].(map[string]any)["items"] = append(v["oauth2_permission_grants"].(map[string]any)["items"].([]any),
			map[string]any{"consentType": "Principal", "resourceId": testOther, "scope": "Files.Read", "users": two})
	})
	other := map[string]any{"id": testOther, "status": "read", "appId": testAppIDA, "displayName": "files", "appRoles": []any{}}
	first := testBundle(t, applyEach(principalsListed("read", a, b), func(m map[string]any) { m["resource_principals"] = append(m["resource_principals"].([]any), other) }))
	second := testBundle(t, applyEach(principalsListed("read", b, a), func(m map[string]any) {
		m["resource_principals"] = append([]any{other}, m["resource_principals"].([]any)...)
	}))
	strip := func(f []byte) []byte {
		var v map[string]any
		if err := json.Unmarshal(f, &v); err != nil {
			t.Fatal(err)
		}
		delete(v, "bundle_sha256")
		out, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if x, y := strip(AzureFindings(first, nil, "e")), strip(AzureFindings(second, nil, "e")); !bytes.Equal(x, y) {
		t.Errorf("the same vendors in another order give other findings:\n%s\n%s", x, y)
	}
}

// firstResource is the one resource principal of principalsListed.
func firstResource(b map[string]any) map[string]any {
	return at(b, "resource_principals", 0).(map[string]any)
}

// TestAResourcesNameIsSaidInTheSizeOfTheBundle: what is said of the
// vendors grows as the bundle does. A resource's name and its roles'
// values are written once in the bundle and named by every vendor with a
// permission on it, so each is named once in a list and cut where it is
// long; said whole for every grant, the answers would grow with the grants
// times the name. The output is bounded by the bundle's size at two sizes,
// and by its own at half the size.
func TestAResourcesNameIsSaidInTheSizeOfTheBundle(t *testing.T) {
	said := func(n int) (in, out int) {
		long := strings.Repeat("n", 100*n)
		var vendors []map[string]any
		for i := range n {
			vendors = append(vendors, testVendorOf(fmt.Sprintf("5b000000-0000-4000-8000-%012x", i), fmt.Sprintf("6b000000-0000-4000-8000-%012x", i), nil))
		}
		var grants []any
		for i := range n {
			grants = append(grants, map[string]any{"consentType": "AllPrincipals", "resourceId": testGraph, "scope": fmt.Sprintf("scope.%d", i)},
				map[string]any{"consentType": "Principal", "resourceId": testGraph, "scope": fmt.Sprintf("scope.%d", i), "users": 1},
				map[string]any{"consentType": "Other", "resourceId": testGraph, "scope": fmt.Sprintf("scope.%d", i)})
		}
		vendors[0]["oauth2_permission_grants"] = map[string]any{"status": "read", "items": grants}
		raw := testBundle(t, applyEach(principalsListed("read", vendors...), func(b map[string]any) {
			firstResource(b)["displayName"] = long
			at(firstResource(b), "appRoles", 0).(map[string]any)["value"] = long
		}))
		b, err := ReadAzureBundle(raw)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range b.Doors {
			out += len(d.ReachText(Options{}))
		}
		return len(raw), out + len(AzureFindings(raw, nil, "e"))
	}
	halfIn, half := said(400)
	in, out := said(800)
	t.Logf("%d bytes of bundle say %d, and %d say %d", halfIn, half, in, out)
	if half > 20*halfIn || out > 20*in {
		t.Errorf("a bundle of %d bytes says %d, and one of %d says %d, more than 20 times either", halfIn, half, in, out)
	}
	if out*halfIn > 2*half*in {
		t.Errorf("a bundle of %d bytes says %d and one of %d says %d: what is said grows faster than the bundle", halfIn, half, in, out)
	}
}

// TestAnAppRolesValueCutIsToldFromAnother: two roles whose values differ
// only past where they are cut are two permissions, so each is named by its
// ID beside what is kept of its value.
func TestAnAppRolesValueCutIsToldFromAnother(t *testing.T) {
	long := strings.Repeat("r", 1<<10)
	raw := testBundle(t, applyEach(principalsListed("read", testVendorOf(testVendor, testVendorApp, func(v map[string]any) {
		v["app_role_assignments"].(map[string]any)["items"] = []any{
			map[string]any{"id": "Ab8AAAAAAEAAgAAAAAAAAPE", "resourceId": testGraph, "appRoleId": testMailRead},
			map[string]any{"id": "Ab8AAAAAAEAAgAAAAAAAAPF", "resourceId": testGraph, "appRoleId": testUserReadAll},
		}
	})), func(b map[string]any) {
		at(firstResource(b), "appRoles", 0).(map[string]any)["value"] = long + "1"
		at(firstResource(b), "appRoles", 1).(map[string]any)["value"] = long + "2"
		firstResource(b)["displayName"] = long + "3"
	}))
	said := reachSaid(vendorIn(t, vendorFindingsOf(t, raw), testVendor))
	const cut = " (cut at 1,024 bytes, and whole in the bundle)"
	for _, want := range []string{
		"the app role " + testMailRead + `, whose value opens "` + long + `"` + cut,
		"the app role " + testUserReadAll + `, whose value opens "` + long + `"` + cut,
		`on "` + long + `"` + cut + " (" + testGraph + "), ",
	} {
		if !strings.Contains(said, want) {
			t.Errorf("the vendor's permissions read\n%s\nwithout\n%s", said, want)
		}
	}
}

// A bundle of five thousand vendors, each with a line of its own, all with a
// permission on one resource of a long name, is read
// in memory that grows with the bundle: each vendor finds its refusals and
// limits in one look, never by reading every line of the bundle again for
// every principal, which would grow with the vendors times the lines.
func TestManyVendorsAreReadInMemoryOfTheirSize(t *testing.T) {
	const n = 5000
	var vendors []map[string]any
	var limits []any
	for i := range n {
		id := fmt.Sprintf("5b000000-0000-4000-8000-%012x", i)
		vendors = append(vendors, testVendorOf(id, fmt.Sprintf("6b000000-0000-4000-8000-%012x", i), func(v map[string]any) {
			v["app_role_assignments"].(map[string]any)["status"] = "partial"
		}))
		limits = append(limits, callAppRoleAssignments+" for "+id+" was still paging after 1500 pages; a service principal can hold at most 1,500 app role assignments, so the collector stopped there")
	}
	raw := testBundle(t, applyEach(principalsListed("read", vendors...), func(b map[string]any) {
		b["limits"] = limits
		firstResource(b)["displayName"] = strings.Repeat("n", 300<<10)
	}))
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	b, err := ReadAzureBundle(raw)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 512<<20 {
		t.Errorf("reading a bundle of %d bytes holding %d vendors allocated %d MB", len(raw), n, allocated>>20)
	}
	if last := b.Doors[len(b.Doors)-1]; len(last.Vendor.assignmentsListed.limits) != 1 {
		t.Errorf("the last vendor quotes %d lines of its own", len(last.Vendor.assignmentsListed.limits))
	}
	t.Logf("%d bytes, %d vendors read, %d MB allocated", len(raw), n, (after.TotalAlloc-before.TotalAlloc)>>20)
	runtime.KeepAlive(b)
}

// TestAVendorPastTheDepthCapWhoseListsSayReadIsNotKnown: the depth bound's
// line says a vendor from its first on had neither list read, so a list of
// such a vendor that says read, empty or not, holds no "none" and no count
// that is exact: it is not known, as one that says partial is.
func TestAVendorPastTheDepthCapWhoseListsSayReadIsNotKnown(t *testing.T) {
	line := callServicePrincipals + " answered 2 vendors' service principals, and the collector reads at most 1 in depth, so the app role assignments and delegated permission grants of the 1 from " +
		testVendorB + " on, in the order of their IDs, are not read"
	empty := func(v map[string]any) {
		v["app_role_assignments"] = map[string]any{"status": "read", "items": []any{}}
		v["oauth2_permission_grants"] = map[string]any{"status": "read", "items": []any{}}
	}
	for name, edit := range map[string]func(map[string]any){"empty": empty, "held": nil} {
		raw := testBundle(t, applyEach(principalsListed("read", testVendorOf(testVendor, testVendorApp, nil), testVendorOf(testVendorB, testVendorAppB, edit)),
			func(b map[string]any) { b["limits"] = []any{line} }))
		door := vendorIn(t, vendorFindingsOf(t, raw), testVendorB)
		said := reachSaid(door)
		for _, s := range door.Reach[1:] {
			for _, span := range s.Spans {
				if span.Mark == "exact" {
					t.Errorf("%s: a vendor past the cap says an exact %q", name, span.Text)
				}
			}
		}
		want := []string{"Its application permissions are not known: ", "Its delegated permission grants are not known: "}
		if name == "held" {
			want = []string{"it can act in this tenant with at least these application permissions", "it holds at least these delegated scopes", "Not every delegated permission grant of it was read"}
		}
		for _, w := range want {
			if !strings.Contains(said, w) {
				t.Errorf("%s: the vendor past the cap reads\n%s\nwithout %q", name, said, w)
			}
		}
	}
}

// TestAVendorsWordsAreNeverOurs: an app role's value and a scope are the
// resource's and the grant's own words, said bare only where they are one
// plain token and quoted, with every control and direction character
// escaped, wherever they could read as a sentence of ours.
func TestAVendorsWordsAreNeverOurs(t *testing.T) {
	for _, c := range []struct{ words, says string }{
		{"Mail.ReadWrite.All", "Mail.ReadWrite.All"},
		{"https://graph.microsoft.com/.default", "https://graph.microsoft.com/.default"},
		{"openid. Nobody outside your company can act here", `"openid. Nobody outside your company can act here"`},
		{"User.Read Mail.Read", `"User.Read Mail.Read"`},
		{"a\nNobody", `"a\nNobody"`},
		{"a\u202eb", `"a` + `\` + `u202eb"`},
		{"a,b", `"a,b"`},
	} {
		if s := scopeSpan(c.words); s.Text != c.says || s.Mark != "code" {
			t.Errorf("the scope %q is said %q, marked %q", c.words, s.Text, s.Mark)
		}
		r := &resourceRead{status: listRead, roles: map[string]*string{testVendor: &c.words}}
		if s := roleWords(vendorAssignment{appRoleID: testVendor}, r); len(s) != 1 || s[0].Text != c.says {
			t.Errorf("the app role %q is said %+v", c.words, s)
		}
	}
}

// TestAListOfNoVendorsReadInPartSaysItGaveNone: a list of service principals
// read in part that gave no vendor answers none as a door, and its sentence
// says so rather than that each of none is answered.
func TestAListOfNoVendorsReadInPartSaysItGaveNone(t *testing.T) {
	for n, want := range map[int]string{
		0: "; it gave no vendor's service principal, so none is answered as a door here.",
		1: "; the 1 vendor's service principal it gave is answered as a door.",
		2: "; the 2 vendors' service principals it gave are each answered as a door.",
	} {
		vendors := []map[string]any{}
		for i := range n {
			vendors = append(vendors, testVendorOf(fmt.Sprintf("5a000000-0000-4000-8000-00000000000%d", i), fmt.Sprintf("5b000000-0000-4000-8000-00000000000%d", i), nil))
		}
		b, err := ReadAzureBundle(testBundle(t, principalsListed("partial", vendors...)))
		if err != nil {
			t.Fatal(err)
		}
		if said := b.ServicePrincipalsText(Options{}); !strings.Contains(said, want) || strings.Contains(said, "the 0 vendors") {
			t.Errorf("%d vendors: %q; want %q", n, said, want)
		}
	}
}

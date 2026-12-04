package azure

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

// The vendors of the stand's tenant, the tenant they are registered in,
// the app roles of Microsoft Graph's principal they are granted, and the
// object IDs of two people a vendor holds a grant for each of. Every ID is
// visibly made up but Microsoft's services tenant, which places a
// principal as Microsoft's.
const (
	vendor1      = "5b000000-0000-4000-8000-000000000001"
	vendor1App   = "6b000000-0000-4000-8000-000000000001"
	vendor2      = "5b000000-0000-4000-8000-000000000002"
	vendor2App   = "6b000000-0000-4000-8000-000000000002"
	vendorTenant = "fb000000-0000-4000-8000-000000000001"
	mailRead     = "7a000000-0000-4000-8000-000000000001"
	filesRead    = "7a000000-0000-4000-8000-000000000002"
	personOne    = "0c000000-0000-4000-8000-0000000000e1"
	personTwo    = "0c000000-0000-4000-8000-0000000000e2"
)

// graphAssignment is an app role assignment as Graph lists one granted to
// a service principal, the display names beside it.
func graphAssignment(id, principal, resource, role string) string {
	return `{"id":"` + id + `","deletedDateTime":null,"appRoleId":"` + role + `","createdDateTime":"2026-01-02T03:04:05Z",` +
		`"principalDisplayName":"expense sync","principalId":"` + principal + `","principalType":"ServicePrincipal",` +
		`"resourceDisplayName":"Microsoft Graph","resourceId":"` + resource + `"}`
}

// graphGrant is a delegated permission grant as Graph lists one; principal
// "" writes principalId null, as Graph does for consentType AllPrincipals.
func graphGrant(id, client, consentType, principal, resource, scope string) string {
	by := `null`
	if principal != "" {
		by = `"` + principal + `"`
	}
	return `{"id":"` + id + `","clientId":"` + client + `","consentType":"` + consentType + `","principalId":` + by +
		`,"resourceId":"` + resource + `","scope":"` + scope + `"}`
}

// graphResourcePrincipal is a service principal as Graph gets one under the
// collector's $select, each app role whole.
func graphResourcePrincipal(id, appID, name string, roles ...string) string {
	return `{"@odata.context":"https://graph.microsoft.com/v1.0/$metadata#servicePrincipals(id,appId,displayName,appRoles)/$entity",` +
		`"id":"` + id + `","appId":"` + appID + `","displayName":"` + name + `","appRoles":[` + strings.Join(roles, ",") + `]}`
}

func graphAppRole(id, value string) string {
	return `{"allowedMemberTypes":["Application"],"description":"Allows the app to ` + value + ` without a signed-in user.",` +
		`"displayName":"` + value + `","id":"` + id + `","isEnabled":true,"origin":"Application","value":"` + value + `"}`
}

// vendorPrincipals is the list of whole with the two vendors in it, the
// second with no verified publisher.
func vendorPrincipals() []string {
	return []string{
		graphPrincipal(vendor2, vendor2App, "travel desk", "Application", vendorTenant, ""),
		graphPrincipal(ownPrincipal2, "b2000000-0000-4000-8000-000000000002", "billing", "Application", tenant, ""),
		graphPrincipal(graphResource, graphResourceApp, "Microsoft Graph", "Application", microsoftServices, "Microsoft Corporation"),
		graphPrincipal(vendor1, vendor1App, "expense sync", "Application", vendorTenant, "Fabrikam Ltd"),
		graphPrincipal(ownPrincipal1, "b1000000-0000-4000-8000-000000000001", "deploy", "Application", tenant, ""),
		graphPrincipal("5c000000-0000-4000-8000-000000000001", "c1000000-0000-4000-8000-000000000001", "deployer", "ManagedIdentity", "", ""),
	}
}

// withVendors scripts, on top of whole, two vendors: the first holds an
// application permission, Mail.Read, and Files.Read.All both tenant-wide
// and for each of two people; the second holds nothing. Microsoft Graph's
// principal is the resource of both grants.
func withVendors(s *stand) {
	whole(s)
	addVendors(s)
}

// addVendors scripts withVendors' answers over whatever s holds.
func addVendors(s *stand) {
	s.on(principalsURI, ok(graphPage("", vendorPrincipals()...))...)
	s.on(assignmentsURI(vendor1), ok(graphPage("", graphAssignment("Ab8AAAAAAEAAgAAAAAAAAAE", vendor1, graphResource, mailRead)))...)
	s.on(grantsURI(vendor1), ok(graphPage("",
		graphGrant("g-person-two", vendor1, "Principal", personTwo, graphResource, "openid Files.Read"),
		graphGrant("g-all", vendor1, "AllPrincipals", "", graphResource, "openid User.Read"),
		graphGrant("g-person-one", vendor1, "Principal", personOne, graphResource, "openid Files.Read")))...)
	s.on(assignmentsURI(vendor2), ok(graphPage(""))...)
	s.on(grantsURI(vendor2), ok(graphPage(""))...)
	s.on(resourceURI(graphResource), ok(graphResourcePrincipal(graphResource, graphResourceApp, "Microsoft Graph",
		graphAppRole(mailRead, "Mail.Read"), graphAppRole(filesRead, "Files.Read.All")))...)
}

// compact is v as encoding/json writes it, with nothing escaped for HTML,
// as the bundle writes it.
func compact(t *testing.T, v any) string {
	t.Helper()
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(v); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSuffix(out.String(), "\n")
}

// TestAVendorIsKeptWithWhatItWasGranted: a vendor's principal is kept
// whole, with its tenant, its verified publisher or none, its application
// permissions and its delegated grants, the tenant-wide one apart from
// those for each user, which are counted and never named; every other
// principal is counted by its class; the resource the grants are on is
// read once, its app roles by ID and value.
func TestAVendorIsKeptWithWhatItWasGranted(t *testing.T) {
	s := newStand(t)
	withVendors(s)
	bundle := collected(t, s)
	sp := bundle.ServicePrincipals
	if sp.Status != StatusRead || sp.Counted != (Counted{ThisTenant: 2, Microsoft: 1, ManagedIdentity: 1}) {
		t.Fatalf("service principals %s, counted %+v", sp.Status, sp.Counted)
	}
	want := `[{"id":"` + vendor1 + `","appId":"` + vendor1App + `","displayName":"expense sync","appOwnerOrganizationId":"` + vendorTenant +
		`","servicePrincipalType":"Application","verifiedPublisher":{"displayName":"Fabrikam Ltd","verifiedPublisherId":"1234567"},` +
		`"app_role_assignments":{"status":"read","items":[{"id":"Ab8AAAAAAEAAgAAAAAAAAAE","resourceId":"` + graphResource + `","appRoleId":"` + mailRead + `"}]},` +
		`"oauth2_permission_grants":{"status":"read","items":[` +
		`{"consentType":"AllPrincipals","resourceId":"` + graphResource + `","scope":"openid User.Read"},` +
		`{"consentType":"Principal","resourceId":"` + graphResource + `","scope":"openid Files.Read","users":2}]}},` +
		`{"id":"` + vendor2 + `","appId":"` + vendor2App + `","displayName":"travel desk","appOwnerOrganizationId":"` + vendorTenant +
		`","servicePrincipalType":"Application","verifiedPublisher":{"displayName":null,"verifiedPublisherId":null},` +
		`"app_role_assignments":{"status":"read","items":[]},"oauth2_permission_grants":{"status":"read","items":[]}}]`
	if got := compact(t, sp.Vendors); got != want {
		t.Errorf("the vendors are\n%s\nwant\n%s", got, want)
	}
	resources := `[{"id":"` + graphResource + `","status":"read","appId":"` + graphResourceApp + `","displayName":"Microsoft Graph","appRoles":[` +
		`{"id":"` + mailRead + `","value":"Mail.Read"},{"id":"` + filesRead + `","value":"Files.Read.All"}]}]`
	if got := compact(t, bundle.ResourcePrincipals); got != resources {
		t.Errorf("the resource principals are\n%s\nwant\n%s", got, resources)
	}
	if len(bundle.Refused) != 0 || !slices.Equal(bundle.Limits, []string{seenSubscriptions}) {
		t.Errorf("refused %+v, limits %+q", bundle.Refused, bundle.Limits)
	}
	// The managed identities' members include a principalId and a
	// clientId of their own, so the members are looked for in what the
	// bundle holds of vendors and resources, and the people everywhere.
	vendors := compact(t, sp.Vendors) + compact(t, bundle.ResourcePrincipals)
	for _, never := range []string{"principalId", "clientId", "addedDateTime", "principalDisplayName", "resourceDisplayName", "description", "isEnabled", "createdDateTime"} {
		if strings.Contains(vendors, never) {
			t.Errorf("the vendors or resources hold %+q", never)
		}
	}
	text := encoded(t, bundle)
	for _, never := range []string{personOne, personTwo, "g-person", "g-all"} {
		if strings.Contains(text, never) {
			t.Errorf("the bundle holds %+q", never)
		}
	}
}

// TestAVendorsCallsAreTheReadsAndNothingElse: with two vendors, the
// collector asks each vendor's two lists and the one resource they are
// granted on, nothing for any principal it counts, and every call is a GET
// with Graph's token.
func TestAVendorsCallsAreTheReadsAndNothingElse(t *testing.T) {
	s := newStand(t)
	withVendors(s)
	collected(t, s)
	want := []string{
		appsURI, blueprintsURI, agentIdentitiesURI, principalsURI, appCredsURI(app1), appCredsURI(app2),
		assignmentsURI(vendor1), grantsURI(vendor1), assignmentsURI(vendor2), grantsURI(vendor2), resourceURI(graphResource),
		subsURI, identitiesURI(sub1), identityCredsURI(id1, "2025-01-31-preview"), identityCredsURI(id2, "2025-01-31-preview"),
		definitionsURI(sub1), scopeAssignmentsURI("/subscriptions/" + sub1), groupsURI(sub1),
	}
	slices.Sort(want)
	if got := s.uris(); !slices.Equal(got, want) {
		t.Fatalf("the collector asked\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, a := range s.asked {
		if strings.HasPrefix(a.uri, "/v1.0/servicePrincipals") && (a.method != http.MethodGet || a.authorization != "Bearer "+tokenFor(Graph, 1)) {
			t.Errorf("%s %s was asked with %+q", a.method, a.uri, a.authorization)
		}
	}
}

// TestEachPrincipalIsPlacedByItsTypeThenItsTenant: servicePrincipalType
// first, as Microsoft spells it; an application then by the tenant it is
// registered in, in any ASCII case; everything else, a type the collector
// does not know or none, a vendor's.
func TestEachPrincipalIsPlacedByItsTypeThenItsTenant(t *testing.T) {
	text := func(s string) *string { return &s }
	for _, c := range []struct {
		principalType, owner *string
		want                 class
	}{
		{text("Application"), text(tenant), thisTenant},
		{text("Application"), text(strings.ToUpper(tenant)), thisTenant},
		{text("Application"), text(microsoftServices), microsoft},
		{text("Application"), text(strings.ToUpper(microsoftServices)), microsoft},
		{text("Application"), text(vendorTenant), vendor},
		{text("Application"), nil, vendor},
		{text("ManagedIdentity"), nil, managedIdentity},
		{text("ManagedIdentity"), text(vendorTenant), managedIdentity},
		{text("Legacy"), text(vendorTenant), legacy},
		{text("ServiceIdentity"), text(tenant), serviceIdentity},
		{text("SocialIdp"), nil, socialIdp},
		{text("application"), text(tenant), vendor},
		{text("managedIdentity"), nil, vendor},
		{text("AgentIdentityBlueprintPrincipal"), text(vendorTenant), vendor},
		{text(""), text(microsoftServices), vendor},
		{nil, text(tenant), vendor},
		{nil, text(microsoftServices), vendor},
	} {
		if got := classOf(c.principalType, c.owner, tenant); got != c.want {
			t.Errorf("type %v, owner %v: class %d, want %d", deref(c.principalType), deref(c.owner), got, c.want)
		}
	}
}

// TestAPrincipalIsAVendorsUnlessGraphSaysOtherwise: a principal whose
// tenant Graph gives as null or not at all, whose type it gives as no
// string or not at all, or as one the collector does not know, is kept as
// a vendor's and its grants are read; an application's principal of this
// tenant, of Microsoft's and one of each other type are counted, and no
// call is made for any of them.
func TestAPrincipalIsAVendorsUnlessGraphSaysOtherwise(t *testing.T) {
	s := newStand(t)
	whole(s)
	unknown := map[string]string{
		"5b000000-0000-4000-8000-0000000000a1": `{"id":"5b000000-0000-4000-8000-0000000000a1","appId":"6b000000-0000-4000-8000-0000000000a1","displayName":"owner null","appOwnerOrganizationId":null,"servicePrincipalType":"Application"}`,
		"5b000000-0000-4000-8000-0000000000a2": `{"id":"5b000000-0000-4000-8000-0000000000a2","appId":"6b000000-0000-4000-8000-0000000000a2","displayName":"owner absent","servicePrincipalType":"Application"}`,
		"5b000000-0000-4000-8000-0000000000a3": `{"id":"5b000000-0000-4000-8000-0000000000a3","appId":"6b000000-0000-4000-8000-0000000000a3","displayName":"type absent","appOwnerOrganizationId":"` + tenant + `"}`,
		"5b000000-0000-4000-8000-0000000000a4": `{"id":"5b000000-0000-4000-8000-0000000000a4","appId":"6b000000-0000-4000-8000-0000000000a4","displayName":"type unknown","appOwnerOrganizationId":"` + microsoftServices + `","servicePrincipalType":"Robot"}`,
		"5b000000-0000-4000-8000-0000000000a5": `{"id":"5b000000-0000-4000-8000-0000000000a5","appId":"6b000000-0000-4000-8000-0000000000a5","displayName":"type a number","appOwnerOrganizationId":"` + tenant + `","servicePrincipalType":7}`,
	}
	items := []string{
		graphPrincipal(ownPrincipal1, "b1000000-0000-4000-8000-000000000001", "deploy", "Application", tenant, ""),
		graphPrincipal(graphResource, graphResourceApp, "Microsoft Graph", "Application", strings.ToUpper(microsoftServices), "Microsoft Corporation"),
		graphPrincipal("5c000000-0000-4000-8000-000000000001", "c1000000-0000-4000-8000-000000000001", "deployer", "ManagedIdentity", vendorTenant, ""),
		graphPrincipal("5c000000-0000-4000-8000-000000000002", "c1000000-0000-4000-8000-000000000002", "old", "Legacy", "", ""),
		graphPrincipal("5c000000-0000-4000-8000-000000000003", "c1000000-0000-4000-8000-000000000003", "helper", "ServiceIdentity", tenant, ""),
		graphPrincipal("5c000000-0000-4000-8000-000000000004", "c1000000-0000-4000-8000-000000000004", "social", "SocialIdp", "", ""),
	}
	var ids []string
	for id, item := range unknown {
		items = append(items, item)
		ids = append(ids, id)
		s.on(assignmentsURI(id), ok(graphPage(""))...)
		s.on(grantsURI(id), ok(graphPage(""))...)
	}
	slices.Sort(ids)
	s.on(principalsURI, ok(graphPage("", items...))...)
	bundle := collected(t, s)
	sp := bundle.ServicePrincipals
	if sp.Status != StatusRead || sp.Counted != (Counted{ThisTenant: 1, Microsoft: 1, ManagedIdentity: 1, Legacy: 1, ServiceIdentity: 1, SocialIdp: 1}) {
		t.Fatalf("service principals %s, counted %+v", sp.Status, sp.Counted)
	}
	var kept []string
	for _, v := range sp.Vendors {
		kept = append(kept, v.ID)
		if v.AppRoleAssignments.Status != StatusRead || v.PermissionGrants.Status != StatusRead {
			t.Errorf("%s: assignments %s, grants %s", v.DisplayName, v.AppRoleAssignments.Status, v.PermissionGrants.Status)
		}
	}
	if !slices.Equal(kept, ids) {
		t.Fatalf("vendors %q, want %q", kept, ids)
	}
	for _, v := range sp.Vendors[:2] {
		if v.AppOwnerOrganizationID != nil {
			t.Errorf("%s: its tenant reads %q, not null", v.DisplayName, *v.AppOwnerOrganizationID)
		}
	}
	if v := sp.Vendors[2]; v.ServicePrincipalType != nil || deref(v.AppOwnerOrganizationID) != tenant {
		t.Errorf("type absent: %+v", v)
	}
	if v := sp.Vendors[3]; deref(v.ServicePrincipalType) != "Robot" {
		t.Errorf("type unknown: %+v", v)
	}
	if v := sp.Vendors[4]; v.ServicePrincipalType != nil {
		t.Errorf("type a number: %+v", v)
	}
	text := encoded(t, bundle)
	if !strings.Contains(text, `"appOwnerOrganizationId": null`) || !strings.Contains(text, `"servicePrincipalType": null`) || !strings.Contains(text, `"verifiedPublisher": null`) {
		t.Errorf("a member Graph did not give is not written null:\n%s", text)
	}
	for _, uri := range s.uris() {
		for _, counted := range []string{ownPrincipal1, graphResource, "5c000000-"} {
			if strings.HasPrefix(uri, "/v1.0/servicePrincipals/"+counted) {
				t.Errorf("the collector asked %s about a principal it counts", uri)
			}
		}
	}
}

// TestAPrincipalTheEngineWouldRefuseIsNotKeptAndItsListIsPartial: an item
// that is not a principal, one whose ID is not a GUID, a vendor's whose
// appId or tenant is not one, and a principal listed twice are left out
// with a line each rule, the list partial; and inside a vendor's lists,
// and a resource's app roles, the same for what a bundle may not hold.
// TestAnAssignmentIDOver64BytesIsNotKept: an app role assignment's ID
// stands whole in every limit line, and each length kept whole adds a
// lookup at every byte the strip reads, so an ID longer than 64 bytes is
// left out and counted, and the list is partial; the lengths kept whole
// stay few however many Graph answers.
func TestAnAssignmentIDOver64BytesIsNotKept(t *testing.T) {
	s := newStand(t)
	withVendors(s)
	var assignments []string
	for k := 1; k <= 200; k++ {
		assignments = append(assignments, graphAssignment("z"+strings.Repeat("y", k), vendor1, graphResource, mailRead))
	}
	s.on(assignmentsURI(vendor1), ok(graphPage("", assignments...))...)
	bundle := collected(t, s)
	if n := len(keptWhole(&bundle).lengths['z']); n > 64 {
		t.Errorf("%d lengths of texts kept whole open on z, want at most 64", n)
	}
	var vendor Vendor
	for _, v := range bundle.ServicePrincipals.Vendors {
		if v.ID == vendor1 {
			vendor = v
		}
	}
	if vendor.AppRoleAssignments.Status != StatusPartial || len(vendor.AppRoleAssignments.Items) != 63 {
		t.Errorf("the assignments are %s with %d kept, want partial with the 63 of 64 bytes or fewer", vendor.AppRoleAssignments.Status, len(vendor.AppRoleAssignments.Items))
	}
	for _, a := range vendor.AppRoleAssignments.Items {
		if len(a.ID) > 64 {
			t.Errorf("an assignment ID of %d bytes is kept", len(a.ID))
		}
	}
	line := callAppRoleAssignments + " for " + vendor1 + " answered 137 app role assignments whose id is longer than 64 bytes, the most the collector keeps whole in its lines, so they are not kept"
	if !slices.Contains(bundle.Limits, line) {
		t.Errorf("no line says\n%s\nlimits:\n%s", line, strings.Join(bundle.Limits, "\n"))
	}
}

// TestOneAppIdIsKeptOnceAsTheEngineReadsIt: an application's appId is its
// alternate key, and a vendor's application is registered in another
// tenant, so the engine refuses a bundle in which two applications, two
// vendors, or a vendor and an application hold one appId in any ASCII
// case. Graph answering so, the collector keeps the first in the order of
// the object IDs, says why in a line, and marks the list partial.
func TestOneAppIdIsKeptOnceAsTheEngineReadsIt(t *testing.T) {
	const (
		app1AppID = "b1000000-0000-4000-8000-000000000001"
		vendor3   = "5b000000-0000-4000-8000-000000000003"
		vendor4   = "5b000000-0000-4000-8000-000000000004"
	)
	s := newStand(t)
	withVendors(s)
	s.on(appsURI, ok(graphPage("", graphApp(app2, app1AppID, "billing"), graphApp(app1, strings.ToUpper(app1AppID), "deploy")))...)
	s.on(principalsURI, ok(graphPage("", append(vendorPrincipals(),
		graphPrincipal(vendor3, strings.ToUpper(vendor1App), "expense sync again", "Application", vendorTenant, ""),
		graphPrincipal(vendor4, app1AppID, "deploy elsewhere", "Application", vendorTenant, ""))...))...)
	bundle := collected(t, s)
	var apps, vendors []string
	for _, app := range bundle.Applications.Items {
		apps = append(apps, app.ID)
	}
	for _, v := range bundle.ServicePrincipals.Vendors {
		vendors = append(vendors, v.ID)
	}
	if !slices.Equal(apps, []string{app1}) || bundle.Applications.Status != StatusPartial {
		t.Errorf("applications %s %v, want partial [%s]", bundle.Applications.Status, apps, app1)
	}
	if !slices.Equal(vendors, []string{vendor1, vendor2}) || bundle.ServicePrincipals.Status != StatusPartial {
		t.Errorf("vendors %s %v, want partial [%s %s]", bundle.ServicePrincipals.Status, vendors, vendor1, vendor2)
	}
	for _, line := range []string{
		callApplications + " answered more than one application with the appId " + strings.ToUpper(app1AppID) + ", which Microsoft makes an application's alternate key, so the first of them in the order of their object IDs is kept and the others are not",
		callServicePrincipals + " answered more than one vendor's service principal with the appId " + vendor1App + ", which Microsoft makes an application's alternate key, so the first of them in the order of their object IDs is kept and the others are not",
		callServicePrincipals + " answered the service principal " + vendor4 + " of another tenant with the appId " + app1AppID + ", which is an application's of this tenant, so it is not kept",
	} {
		if !slices.Contains(bundle.Limits, line) {
			t.Errorf("no line says\n%s\nlimits:\n%s", line, strings.Join(bundle.Limits, "\n"))
		}
	}
}

func TestAPrincipalTheEngineWouldRefuseIsNotKeptAndItsListIsPartial(t *testing.T) {
	s := newStand(t)
	whole(s)
	s.on(principalsURI, ok(graphPage("",
		graphPrincipal(vendor1, vendor1App, "expense sync", "Application", vendorTenant, ""),
		`"a string"`, `null`, `{"id":"`+vendor2+`","appId":"`+vendor2App+`","displayName":7}`,
		graphPrincipal("5b000000/../../users", vendor2App, "odd", "Application", vendorTenant, ""),
		graphPrincipal(vendor2, "not-an-app-id", "no app id", "Application", vendorTenant, ""),
		graphPrincipal("5b000000-0000-4000-8000-000000000003", "6b000000-0000-4000-8000-000000000003", "odd tenant", "Application", "contoso.example", ""),
		graphPrincipal(ownPrincipal1, "b1000000-0000-4000-8000-000000000001", "deploy", "Application", tenant, ""),
		graphPrincipal(strings.ToUpper(ownPrincipal1), "b1000000-0000-4000-8000-000000000001", "deploy", "Application", tenant, "")))...)
	s.on(assignmentsURI(vendor1), ok(graphPage("",
		graphAssignment("one", vendor1, graphResource, mailRead), `[]`, `{"id":"","resourceId":"`+graphResource+`","appRoleId":"`+mailRead+`"}`,
		graphAssignment("two", vendor1, "Microsoft Graph", mailRead), graphAssignment("three", vendor1, graphResource, "Mail.Read"),
		graphAssignment("one", vendor1, graphResource, filesRead)))...)
	s.on(grantsURI(vendor1), ok(graphPage("",
		graphGrant("a", vendor1, "AllPrincipals", "", graphResource, "User.Read"), `{"consentType":"AllPrincipals","resourceId":"`+graphResource+`"}`,
		graphGrant("b", vendor1, "AllPrincipals", "", "graph", "User.Read")))...)
	s.on(resourceURI(graphResource), ok(graphResourcePrincipal(graphResource, graphResourceApp, "Microsoft Graph",
		graphAppRole(mailRead, "Mail.Read"), `{"id":"Files.Read.All","value":"Files.Read.All"}`, `{"id":"`+filesRead+`","value":7}`,
		graphAppRole(strings.ToUpper(mailRead), "Mail.ReadWrite")))...)
	bundle := collected(t, s)
	sp := bundle.ServicePrincipals
	if sp.Status != StatusPartial || sp.Counted != (Counted{ThisTenant: 1}) || len(sp.Vendors) != 1 || sp.Vendors[0].ID != vendor1 {
		t.Fatalf("service principals %s, counted %+v, vendors %+v", sp.Status, sp.Counted, sp.Vendors)
	}
	v := sp.Vendors[0]
	if v.AppRoleAssignments.Status != StatusPartial || compact(t, v.AppRoleAssignments.Items) != `[{"id":"one","resourceId":"`+graphResource+`","appRoleId":"`+mailRead+`"}]` {
		t.Errorf("assignments %+v", v.AppRoleAssignments)
	}
	if v.PermissionGrants.Status != StatusPartial || compact(t, v.PermissionGrants.Items) != `[{"consentType":"AllPrincipals","resourceId":"`+graphResource+`","scope":"User.Read"}]` {
		t.Errorf("grants %+v", v.PermissionGrants)
	}
	if r := bundle.ResourcePrincipals; len(r) != 1 || r[0].Status != StatusPartial || compact(t, r[0].AppRoles) != `[{"id":"`+strings.ToUpper(mailRead)+`","value":"Mail.ReadWrite"}]` {
		t.Errorf("resources %+v", r)
	}
	want := []string{
		callPermissionGrants + " for " + vendor1 + " answered 1 delegated permission grant that is not an object of a string consentType, resourceId and scope, so it is not kept",
		callPermissionGrants + " for " + vendor1 + " answered 1 delegated permission grant whose resourceId is not a GUID, and the bundle holds one only by a GUID, so it is not kept",
		callAppRoleAssignments + " for " + vendor1 + " answered 2 app role assignments that are not an object of a string id, resourceId and appRoleId, so they are not kept",
		callAppRoleAssignments + " for " + vendor1 + " answered 2 app role assignments whose resourceId or appRoleId is not a GUID, and the bundle holds one only by GUIDs, so they are not kept",
		callAppRoleAssignments + " for " + vendor1 + " answered the app role assignment one more than once, so one of its answers is kept and the others are not",
		callResourcePrincipal + " for " + graphResource + " answered 2 app roles that are not an object of a GUID id and a string or null value, so they are not kept",
		callResourcePrincipal + " for " + graphResource + " answered the app role " + strings.ToUpper(mailRead) + " more than once, so one of its answers is kept and the others are not",
		callServicePrincipals + " answered 3 service principals that are not an object of string id, appId and displayName, so they are neither counted nor kept",
		callServicePrincipals + " answered 2 vendors' service principals whose appId or appOwnerOrganizationId is not a GUID, and the bundle holds one only by GUIDs, so they are not kept",
		callServicePrincipals + " answered 1 service principal whose id is not a GUID, and the bundle holds one only by a GUID, so it is neither counted nor kept",
		callServicePrincipals + " answered the service principal " + strings.ToUpper(ownPrincipal1) + " more than once, so one of its answers is read and the others are not",
		seenSubscriptions,
	}
	slices.Sort(want)
	if !slices.Equal(bundle.Limits, want) {
		t.Errorf("limits\n%s\nwant\n%s", strings.Join(bundle.Limits, "\n"), strings.Join(want, "\n"))
	}
	for _, uri := range s.uris() {
		if strings.Contains(uri, vendor2) || strings.Contains(uri, "users") || strings.Contains(uri, "000000000003") {
			t.Errorf("the collector asked %s about a principal it did not keep", uri)
		}
	}
}

// Each rule that leaves a principal out marks the list partial on its own.
func TestEachPrincipalLeftOutMarksItsListPartialAlone(t *testing.T) {
	for _, c := range []struct{ why, item string }{
		{"not an object", `"a string"`},
		{"an id not a GUID", graphPrincipal("5b000000", vendor2App, "odd", "Application", microsoftServices, "")},
		{"a vendor's appId not a GUID", graphPrincipal(vendor2, "app", "odd", "Application", vendorTenant, "")},
		{"a vendor's tenant not a GUID", graphPrincipal(vendor2, vendor2App, "odd", "Application", "contoso.example", "")},
		{"a principal twice", graphPrincipal(graphResource, graphResourceApp, "Microsoft Graph", "Application", microsoftServices, "")},
	} {
		t.Run(c.why, func(t *testing.T) {
			s := newStand(t)
			whole(s)
			s.on(principalsURI, ok(graphPage("", graphPrincipal(graphResource, graphResourceApp, "Microsoft Graph", "Application", microsoftServices, ""), c.item))...)
			bundle := collected(t, s)
			if bundle.ServicePrincipals.Status != StatusPartial || len(bundle.Limits) != 2 {
				t.Errorf("status %s, limits %+q", bundle.ServicePrincipals.Status, bundle.Limits)
			}
		})
	}
}

// TestEveryPageOfAVendorsListsIsRead: the list of principals, a vendor's
// assignments and its grants are each read to their last page.
func TestEveryPageOfAVendorsListsIsRead(t *testing.T) {
	s := newStand(t)
	withVendors(s)
	principals2 := principalsURI + "&$skiptoken=2"
	assignments2 := assignmentsURI(vendor1) + "?$skiptoken=2"
	grants2 := grantsURI(vendor1) + "?$skiptoken=2"
	all := vendorPrincipals()
	s.on(principalsURI, ok(graphPage(s.base+principals2, all[:3]...))...)
	s.on(principals2, ok(graphPage("", all[3:]...))...)
	s.on(assignmentsURI(vendor1), ok(graphPage(s.base+assignments2, graphAssignment("one", vendor1, graphResource, mailRead)))...)
	s.on(assignments2, ok(graphPage("", graphAssignment("two", vendor1, graphResource, filesRead)))...)
	s.on(grantsURI(vendor1), ok(graphPage(s.base+grants2, graphGrant("a", vendor1, "Principal", personOne, graphResource, "Files.Read")))...)
	s.on(grants2, ok(graphPage("", graphGrant("b", vendor1, "Principal", personTwo, graphResource, "Files.Read")))...)
	bundle := collected(t, s)
	sp := bundle.ServicePrincipals
	if sp.Status != StatusRead || len(sp.Vendors) != 2 || sp.Counted.ThisTenant != 2 {
		t.Fatalf("service principals %+v", sp)
	}
	v := sp.Vendors[0]
	if v.AppRoleAssignments.Status != StatusRead || len(v.AppRoleAssignments.Items) != 2 {
		t.Errorf("assignments %+v", v.AppRoleAssignments)
	}
	if v.PermissionGrants.Status != StatusRead || compact(t, v.PermissionGrants.Items) != `[{"consentType":"Principal","resourceId":"`+graphResource+`","scope":"Files.Read","users":2}]` {
		t.Errorf("grants %+v", v.PermissionGrants)
	}
	for _, uri := range []string{principals2, assignments2, grants2} {
		if s.count(uri) != 1 {
			t.Errorf("%s asked %d times", uri, s.count(uri))
		}
	}
}

// TestEachVendorListStatusIsReached: the list of principals, each
// vendor's two lists and each resource principal are read whole, refused
// before anything, or partial after something, and say which; a refusal
// or a page refused is the one line in refused.
func TestEachVendorListStatusIsReached(t *testing.T) {
	refused := reply{status: 403, body: graphError("Authorization_RequestDenied", "Insufficient privileges to complete the operation.")}
	for _, c := range []struct {
		why    string
		script func(s *stand)
		status func(b Bundle) string
		want   string
	}{
		{"principals refused", func(s *stand) { s.on(principalsURI, refused) }, func(b Bundle) string { return b.ServicePrincipals.Status }, StatusRefused},
		{"principals partial", func(s *stand) {
			s.on(principalsURI, ok(graphPage(s.base+principalsURI+"&$skiptoken=2", vendorPrincipals()...))...)
			s.on(principalsURI+"&$skiptoken=2", refused)
		}, func(b Bundle) string { return b.ServicePrincipals.Status }, StatusPartial},
		{"assignments refused", func(s *stand) { s.on(assignmentsURI(vendor1), refused) },
			func(b Bundle) string { return b.ServicePrincipals.Vendors[0].AppRoleAssignments.Status }, StatusRefused},
		{"assignments partial", func(s *stand) {
			s.on(assignmentsURI(vendor1), ok(graphPage(s.base+assignmentsURI(vendor1)+"?$skiptoken=2", graphAssignment("one", vendor1, graphResource, mailRead)))...)
			s.on(assignmentsURI(vendor1)+"?$skiptoken=2", refused)
		}, func(b Bundle) string { return b.ServicePrincipals.Vendors[0].AppRoleAssignments.Status }, StatusPartial},
		{"grants refused", func(s *stand) { s.on(grantsURI(vendor1), refused) },
			func(b Bundle) string { return b.ServicePrincipals.Vendors[0].PermissionGrants.Status }, StatusRefused},
		{"grants partial", func(s *stand) {
			s.on(grantsURI(vendor1), ok(graphPage(s.base+grantsURI(vendor1)+"?$skiptoken=2", graphGrant("a", vendor1, "AllPrincipals", "", graphResource, "User.Read")))...)
			s.on(grantsURI(vendor1)+"?$skiptoken=2", refused)
		}, func(b Bundle) string { return b.ServicePrincipals.Vendors[0].PermissionGrants.Status }, StatusPartial},
		{"resource refused", func(s *stand) { s.on(resourceURI(graphResource), refused) },
			func(b Bundle) string { return b.ResourcePrincipals[0].Status }, StatusRefused},
	} {
		t.Run(c.why, func(t *testing.T) {
			s := newStand(t)
			withVendors(s)
			c.script(s)
			bundle := collected(t, s)
			if got := c.status(bundle); got != c.want {
				t.Errorf("status %s, want %s", got, c.want)
			}
			if len(bundle.Refused) != 1 || bundle.Refused[0].Code != "Authorization_RequestDenied" || !bundle.Partial() {
				t.Errorf("refused %+v", bundle.Refused)
			}
		})
	}
}

// TestARefusalOfOneVendorsListMarksThatListAlone: Graph refusing one
// vendor's app role assignments leaves its grants, the other vendor's
// lists and the resource read, and names that vendor in the refusal.
func TestARefusalOfOneVendorsListMarksThatListAlone(t *testing.T) {
	s := newStand(t)
	withVendors(s)
	s.on(assignmentsURI(vendor1), reply{status: 403, body: graphError("Authorization_RequestDenied", "Insufficient privileges to complete the operation.")})
	bundle := collected(t, s)
	one, two := bundle.ServicePrincipals.Vendors[0], bundle.ServicePrincipals.Vendors[1]
	if one.AppRoleAssignments.Status != StatusRefused || len(one.AppRoleAssignments.Items) != 0 || one.PermissionGrants.Status != StatusRead || len(one.PermissionGrants.Items) != 2 {
		t.Errorf("the vendor refused reads %+v and %+v", one.AppRoleAssignments, one.PermissionGrants)
	}
	if two.AppRoleAssignments.Status != StatusRead || two.PermissionGrants.Status != StatusRead || bundle.ServicePrincipals.Status != StatusRead {
		t.Errorf("the other vendor reads %+v and %+v", two.AppRoleAssignments, two.PermissionGrants)
	}
	if r := bundle.ResourcePrincipals; len(r) != 1 || r[0].Status != StatusRead {
		t.Errorf("resources %+v", r)
	}
	want := Refused{Call: callAppRoleAssignments, On: vendor1, Code: "Authorization_RequestDenied", Message: "Insufficient privileges to complete the operation."}
	if !slices.Equal(bundle.Refused, []Refused{want}) {
		t.Errorf("refused %+v", bundle.Refused)
	}
}

// TestAGrantForEachUserNamesNoneAndCountsThem: the grants made for each
// user are written once for their resource and scope, with how many users
// they were made for, a principalId counted once as Graph wrote it, so
// that two spellings of one are never taken for one user less than there
// may be, and a grant naming no user counted as one of its own; no
// principalId, and no grant's ID, reaches the bundle.
func TestAGrantForEachUserNamesNoneAndCountsThem(t *testing.T) {
	s := newStand(t)
	withVendors(s)
	s.on(grantsURI(vendor1), ok(graphPage("",
		graphGrant("for-one", vendor1, "Principal", personOne, graphResource, "Files.Read"),
		graphGrant("for-one-again", vendor1, "Principal", strings.ToUpper(personOne), graphResource, "Files.Read"),
		graphGrant("for-two", vendor1, "Principal", personTwo, graphResource, "Files.Read"),
		graphGrant("for-no-one", vendor1, "Principal", "", graphResource, "Files.Read"),
		graphGrant("for-two-more", vendor1, "Principal", personTwo, graphResource, "Files.Read Mail.Read"),
		graphGrant("for-another-kind", vendor1, "Delegated", personOne, graphResource, "Files.Read")))...)
	bundle := collected(t, s)
	want := `[{"consentType":"Delegated","resourceId":"` + graphResource + `","scope":"Files.Read"},` +
		`{"consentType":"Principal","resourceId":"` + graphResource + `","scope":"Files.Read","users":4},` +
		`{"consentType":"Principal","resourceId":"` + graphResource + `","scope":"Files.Read Mail.Read","users":1}]`
	if got := compact(t, bundle.ServicePrincipals.Vendors[0].PermissionGrants.Items); got != want {
		t.Errorf("grants\n%s\nwant\n%s", got, want)
	}
	text := encoded(t, bundle)
	for _, never := range []string{personOne, strings.ToUpper(personOne), personTwo, "for-"} {
		if strings.Contains(text, never) {
			t.Errorf("the bundle holds %+q", never)
		}
	}
	if grants := compact(t, bundle.ServicePrincipals.Vendors); strings.Contains(grants, "principalId") {
		t.Errorf("the vendors hold a principalId: %s", grants)
	}
}

// TestAResourcePrincipalRefusedLeavesItsPermissionsNamedByID: a resource
// Graph refuses is written refused, with no appId, no name and no app
// role, its refusal naming it; the vendor's assignment on it is kept by
// its IDs. A resource Graph answers with another principal is refused in
// the collector's words.
func TestAResourcePrincipalRefusedLeavesItsPermissionsNamedByID(t *testing.T) {
	for _, c := range []struct {
		why    string
		answer reply
		want   Refused
	}{
		{"refused", reply{status: 404, body: graphError("Request_ResourceNotFound", "Resource '"+graphResource+"' does not exist or one of its queried reference-property objects are not present.")},
			Refused{Call: callResourcePrincipal, On: graphResource, Code: "Request_ResourceNotFound", Message: "Resource '" + graphResource + "' does not exist or one of its queried reference-property objects are not present."}},
		{"another principal", reply{status: 200, body: graphResourcePrincipal(ownPrincipal1, graphResourceApp, "deploy")},
			Refused{Call: callResourcePrincipal, On: graphResource, Code: unanswered, Message: "Graph answered without the service principal asked for: a JSON object of its id, a GUID appId and a list of appRoles"}},
		{"no app roles", reply{status: 200, body: `{"id":"` + graphResource + `","appId":"` + graphResourceApp + `","displayName":"Microsoft Graph"}`},
			Refused{Call: callResourcePrincipal, On: graphResource, Code: unanswered, Message: "Graph answered without the service principal asked for: a JSON object of its id, a GUID appId and a list of appRoles"}},
		{"an appId not a GUID", reply{status: 200, body: graphResourcePrincipal(graphResource, "graph", "Microsoft Graph", graphAppRole(mailRead, "Mail.Read"))},
			Refused{Call: callResourcePrincipal, On: graphResource, Code: unanswered, Message: "Graph answered without the service principal asked for: a JSON object of its id, a GUID appId and a list of appRoles"}},
	} {
		t.Run(c.why, func(t *testing.T) {
			s := newStand(t)
			withVendors(s)
			s.on(resourceURI(graphResource), c.answer)
			bundle := collected(t, s)
			if got := compact(t, bundle.ResourcePrincipals); got != `[{"id":"`+graphResource+`","status":"refused","appId":null,"displayName":null,"appRoles":[]}]` {
				t.Errorf("resources %s", got)
			}
			if !slices.Equal(bundle.Refused, []Refused{c.want}) {
				t.Errorf("refused %+v", bundle.Refused)
			}
			if a := bundle.ServicePrincipals.Vendors[0].AppRoleAssignments; a.Status != StatusRead || len(a.Items) != 1 || a.Items[0].AppRoleID != mailRead {
				t.Errorf("assignments %+v", a)
			}
		})
	}
}

// TestNoPersonReachesTheBundleOrTheExplanation: a person planted in every
// channel the vendors' reads give, by name, address, user principal name
// and object ID, in the access token's claims, in members Graph writes
// beside those the collector keeps, in the grants made for them, and in
// Microsoft's refusals, reaches neither the bundle nor --explain.
func TestNoPersonReachesTheBundleOrTheExplanation(t *testing.T) {
	const (
		name  = "Jane Quill"
		upn   = "jane.quill@contoso.com"
		email = "jquill@fabrikam.example"
		oid   = "0c000000-0000-4000-8000-0000000000f1"
	)
	s := newStand(t)
	withVendors(s)
	person := `,"notes":"ask ` + name + ` <` + email + `>","notificationEmailAddresses":["` + upn + `"],"owners":[{"id":"` + oid + `","userPrincipalName":"` + upn + `"}]`
	principals := vendorPrincipals()
	for i, p := range principals {
		principals[i] = strings.TrimSuffix(p, "}") + person + "}"
	}
	principals = append(principals, `{"id":"`+oid+`","appId":"`+oid+`","displayName":"`+name+`","servicePrincipalType":"ManagedIdentity","appOwnerOrganizationId":null}`)
	s.on(principalsURI, ok(graphPage("", principals...))...)
	s.on(assignmentsURI(vendor1), ok(graphPage("", strings.TrimSuffix(graphAssignment("one", vendor1, graphResource, mailRead), "}")+`,"principalDisplayName":"`+name+`"}`))...)
	s.on(grantsURI(vendor1), ok(graphPage("", graphGrant("grant-of-"+upn, vendor1, "Principal", oid, graphResource, "Files.Read")))...)
	s.on(grantsURI(vendor2), reply{status: 403, body: graphError("Authorization_RequestDenied", "The client '"+upn+"' with object id '"+oid+"' may not read grants; ask "+email+".")})
	s.on(resourceURI(graphResource), ok(strings.TrimSuffix(graphResourcePrincipal(graphResource, graphResourceApp, "Microsoft Graph",
		strings.TrimSuffix(graphAppRole(mailRead, "Mail.Read"), "}")+`,"description":"granted by `+name+`"}`), "}")+person+"}")...)
	source := &tokens{give: func(resource Resource, n int) (Token, error) {
		claims := map[string]any{"aud": string(resource), "n": n, "tid": tenant, "oid": oid, "upn": upn, "name": name, "email": email}
		return Token{AccessToken: jwt(claims), Tenant: tenant, ExpiresOn: stamp.Add(time.Hour)}, nil
	}}
	var said bytes.Buffer
	r := reader(s, source, nil)
	r.Explain = &said
	bundle, err := r.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	text := encoded(t, bundle)
	for _, channel := range []string{text, said.String()} {
		for _, planted := range []string{name, "Quill", upn, "jane.quill", email, oid} {
			if strings.Contains(channel, planted) {
				t.Errorf("%+q reached\n%s", planted, channel)
			}
		}
	}
	if bundle.ServicePrincipals.Counted.ManagedIdentity != 2 || len(bundle.Refused) != 1 || !strings.Contains(bundle.Refused[0].Message, "(removed)") {
		t.Errorf("counted %+v, refused %+v", bundle.ServicePrincipals.Counted, bundle.Refused)
	}
}

// shuffledVendors is withVendors with every page's items in another order,
// a third vendor whose assignments Graph refuses, and both vendors' grants
// on two resources.
func shuffledVendors(s *stand, random *rand.Rand) {
	withVendors(s)
	const third, sharepoint = "5b000000-0000-4000-8000-000000000003", "5e000000-0000-4000-8000-000000000002"
	principals := append(vendorPrincipals(), graphPrincipal(third, "6b000000-0000-4000-8000-000000000003", "survey", "Application", "", ""))
	assignments := []string{
		graphAssignment("one", vendor1, graphResource, mailRead), graphAssignment("two", vendor1, graphResource, filesRead),
		graphAssignment("three", vendor1, sharepoint, "7b000000-0000-4000-8000-000000000001"),
	}
	grants := []string{
		graphGrant("a", vendor1, "Principal", personTwo, graphResource, "Files.Read"),
		graphGrant("b", vendor1, "AllPrincipals", "", sharepoint, "AllSites.Read"),
		graphGrant("c", vendor1, "Principal", personOne, graphResource, "Files.Read"),
		graphGrant("d", vendor1, "AllPrincipals", "", graphResource, "User.Read"),
	}
	roles := []string{graphAppRole(mailRead, "Mail.Read"), graphAppRole(filesRead, "Files.Read.All"), graphAppRole("7a000000-0000-4000-8000-000000000003", "User.Read.All")}
	for _, list := range [][]string{principals, assignments, grants, roles} {
		random.Shuffle(len(list), func(i, j int) { list[i], list[j] = list[j], list[i] })
	}
	s.on(principalsURI, ok(graphPage("", principals...))...)
	s.on(assignmentsURI(vendor1), ok(graphPage("", assignments...))...)
	s.on(grantsURI(vendor1), ok(graphPage("", grants...))...)
	s.on(grantsURI(vendor2), ok(graphPage("", graphGrant("e", vendor2, "AllPrincipals", "", sharepoint, "AllSites.Read")))...)
	s.on(assignmentsURI(third), reply{status: 403, body: graphError("Authorization_RequestDenied", "Insufficient privileges to complete the operation.")})
	s.on(grantsURI(third), ok(graphPage(""))...)
	s.on(resourceURI(graphResource), ok(graphResourcePrincipal(graphResource, graphResourceApp, "Microsoft Graph", roles...))...)
	s.on(resourceURI(sharepoint), reply{status: 403, body: graphError("Authorization_RequestDenied", "Insufficient privileges to complete the operation.")})
}

// TestTheSameVendorsInAnyOrderGiveTheSameBytes: the vendors answered in
// any order, their lists and the resources read at once and finishing in
// any order, give one bundle, byte for byte.
func TestTheSameVendorsInAnyOrderGiveTheSameBytes(t *testing.T) {
	var first string
	for seed := range uint64(12) {
		s := newStand(t)
		shuffledVendors(s, rand.New(rand.NewPCG(seed, 1)))
		s.jitter = rand.New(rand.NewPCG(seed, 2))
		text := encoded(t, collected(t, s))
		if seed == 0 {
			first = text
			continue
		}
		if text != first {
			t.Fatalf("seed %d gives other bytes:\n%s\nthan seed 0:\n%s", seed, text, first)
		}
	}
	for _, in := range []string{`"id": "` + vendor1, `"id": "5b000000-0000-4000-8000-000000000003"`, `"status": "refused"`, `"value": "Mail.Read"`, `"users": 2`} {
		if !strings.Contains(first, in) {
			t.Errorf("the bundle holds no %s:\n%s", in, first)
		}
	}
}

// TestEachVendorCallIsExplainedBeforeItIsMade: with one vendor and one
// resource the calls follow one another, so the journal has one order.
func TestEachVendorCallIsExplainedBeforeItIsMade(t *testing.T) {
	s := newStand(t)
	withVendors(s)
	s.on(appsURI, ok(graphPage(""))...)
	s.on(subsURI, reply{status: 403, body: armError("AuthorizationFailed", "The client has no authorization.")})
	s.on(principalsURI, ok(graphPage("", graphPrincipal(vendor1, vendor1App, "expense sync", "Application", vendorTenant, "")))...)
	record := &journal{}
	s.journal = record
	r := reader(s, &tokens{}, nil)
	r.Explain = record
	if _, err := r.Collect(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"said cloudarq-collect: calling " + callServicePrincipals + ": the tenant's service principals: their IDs, names, types, home tenants and verified publishers",
		"asked " + principalsURI,
		"said cloudarq-collect: calling " + callAppRoleAssignments + ": the app role assignments of service principal " + vendor1 + ", the application permissions it holds",
		"asked " + assignmentsURI(vendor1),
		"said cloudarq-collect: calling " + callPermissionGrants + ": the delegated permission grants of service principal " + vendor1,
		"asked " + grantsURI(vendor1),
		"said cloudarq-collect: calling " + callResourcePrincipal + ": the app roles of service principal " + graphResource + ", which a vendor holds a permission on",
		"asked " + resourceURI(graphResource),
	}
	at := slices.Index(record.entries, want[0])
	if at < 0 || at+len(want) > len(record.entries) || !slices.Equal(record.entries[at:at+len(want)], want) {
		t.Fatalf("the journal is\n%s\nwant it to hold\n%s", strings.Join(record.entries, "\n"), strings.Join(want, "\n"))
	}
}

// TestAVendorListThatNeverEndsStopsAtItsCapAndSaysSo: the list of
// principals at 9,000 pages, a vendor's assignments at 1,500 and its
// grants at 9,000, each partial with a line, never silence.
func TestAVendorListThatNeverEndsStopsAtItsCapAndSaysSo(t *testing.T) {
	for _, c := range []struct {
		why, first, uri, call string
		items                 []string
		pages                 int
		status                func(b Bundle) string
	}{
		{"the principals", principalsURI, principalsURI + "&$skiptoken=again", callServicePrincipals, vendorPrincipals(), principalPages,
			func(b Bundle) string { return b.ServicePrincipals.Status }},
		{"a vendor's assignments", assignmentsURI(vendor1), assignmentsURI(vendor1) + "?$skiptoken=again", callAppRoleAssignments + " for " + vendor1, nil, assignmentPages,
			func(b Bundle) string { return b.ServicePrincipals.Vendors[0].AppRoleAssignments.Status }},
		{"a vendor's grants", grantsURI(vendor1), grantsURI(vendor1) + "?$skiptoken=again", callPermissionGrants + " for " + vendor1, nil, grantPages,
			func(b Bundle) string { return b.ServicePrincipals.Vendors[0].PermissionGrants.Status }},
	} {
		t.Run(c.why, func(t *testing.T) {
			s := newStand(t)
			withVendors(s)
			// The first page is the list's own; each after it is empty, as
			// Graph may answer one, and names itself as the next.
			s.on(c.first, ok(graphPage(s.base+c.uri, c.items...))...)
			s.on(c.uri, ok(graphPage(s.base+c.uri))...)
			bundle := collected(t, s)
			if n := 1 + s.count(c.uri); n != c.pages {
				t.Errorf("asked %d pages, want %d", n, c.pages)
			}
			capped := fmt.Sprintf("%s was still paging after %d pages; ", c.call, c.pages)
			if !slices.ContainsFunc(bundle.Limits, func(l string) bool { return strings.HasPrefix(l, capped) }) || len(bundle.Limits) != 2 {
				t.Errorf("limits %+q", bundle.Limits)
			}
			if got := c.status(bundle); got != StatusPartial {
				t.Errorf("the capped list reads %s, not %s", got, StatusPartial)
			}
		})
	}
}

// TestVendorsPastTheCapAreKeptAndSaidNotReadInDepth: of more vendors than
// the collector reads in depth, the first in the order of their IDs are
// read and every other is kept, its lists partial and empty, with one line
// naming how many were not read and the first of them, and no call made
// for any of them.
func TestVendorsPastTheCapAreKeptAndSaidNotReadInDepth(t *testing.T) {
	s := newStand(t)
	whole(s)
	vendorID := func(i int) string { return fmt.Sprintf("5b%06x-0000-4000-8000-000000000000", i) }
	var principals []string
	for i := vendorsInDepth; i >= 0; i-- {
		id := vendorID(i)
		principals = append(principals, graphPrincipal(id, fmt.Sprintf("6b%06x-0000-4000-8000-000000000000", i), "vendor", "Application", vendorTenant, ""))
		if i < vendorsInDepth {
			s.on(assignmentsURI(id), ok(graphPage(""))...)
			s.on(grantsURI(id), ok(graphPage(""))...)
		}
	}
	s.on(principalsURI, ok(graphPage("", principals...))...)
	bundle := collected(t, s)
	vendors := bundle.ServicePrincipals.Vendors
	if len(vendors) != vendorsInDepth+1 || bundle.ServicePrincipals.Status != StatusRead {
		t.Fatalf("%d vendors kept, status %s", len(vendors), bundle.ServicePrincipals.Status)
	}
	last := vendors[vendorsInDepth]
	if last.ID != vendorID(vendorsInDepth) || last.AppRoleAssignments.Status != StatusPartial || len(last.AppRoleAssignments.Items) != 0 ||
		last.PermissionGrants.Status != StatusPartial || len(last.PermissionGrants.Items) != 0 {
		t.Errorf("the vendor past the cap reads %+v", last)
	}
	if v := vendors[vendorsInDepth-1]; v.AppRoleAssignments.Status != StatusRead || v.PermissionGrants.Status != StatusRead {
		t.Errorf("the last vendor read in depth reads %+v", v)
	}
	line := fmt.Sprintf("%s answered %d vendors' service principals, and the collector reads at most %d in depth, so the app role assignments and delegated permission grants of the 1 from %s on, in the order of their IDs, are not read",
		callServicePrincipals, vendorsInDepth+1, vendorsInDepth, last.ID)
	if !slices.Equal(bundle.Limits, []string{line, seenSubscriptions}) || !bundle.Partial() {
		t.Errorf("limits %+q", bundle.Limits)
	}
	if s.count(assignmentsURI(last.ID)) != 0 || s.count(grantsURI(last.ID)) != 0 {
		t.Error("the collector asked about a vendor past the cap")
	}
}

// TestAnotherTenantsBlueprintPrincipalKeepsItsType: an
// agentIdentityBlueprintPrincipal registered in another tenant is a
// vendor's, kept with the @odata.type Graph wrote on it; a type that is no
// string is not kept.
func TestAnotherTenantsBlueprintPrincipalKeepsItsType(t *testing.T) {
	s := newStand(t)
	withVendors(s)
	principals := vendorPrincipals()
	principals[0] = `{"@odata.type":"#microsoft.graph.agentIdentityBlueprintPrincipal",` + strings.TrimPrefix(principals[0], "{")
	principals[3] = `{"@odata.type":7,` + strings.TrimPrefix(principals[3], "{")
	s.on(principalsURI, ok(graphPage("", principals...))...)
	bundle := collected(t, s)
	vendors := bundle.ServicePrincipals.Vendors
	if vendors[1].ID != vendor2 || vendors[1].ODataType != "#microsoft.graph.agentIdentityBlueprintPrincipal" || vendors[0].ODataType != "" {
		t.Errorf("vendors %+v", vendors)
	}
	if text := encoded(t, bundle); strings.Count(text, `"@odata.type"`) != 1 {
		t.Errorf("the bundle writes @odata.type %d times", strings.Count(text, `"@odata.type"`))
	}
}

// TestAThrottledVendorCallWaitsAsMicrosoftAsks: a vendor's list answered
// 429 is asked again after the wait Microsoft gave, as every list is.
func TestAThrottledVendorCallWaitsAsMicrosoftAsks(t *testing.T) {
	s := newStand(t)
	withVendors(s)
	s.on(grantsURI(vendor1), reply{status: 429, header: http.Header{"Retry-After": {"3"}}, body: graphError("TooManyRequests", "Too many requests")},
		reply{status: 200, body: graphPage("", graphGrant("a", vendor1, "AllPrincipals", "", graphResource, "User.Read"))})
	waits := &sleeps{}
	bundle, err := reader(s, &tokens{}, waits).Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if g := bundle.ServicePrincipals.Vendors[0].PermissionGrants; g.Status != StatusRead || len(g.Items) != 1 || !slices.Equal(waits.waits, []time.Duration{3 * time.Second}) {
		t.Errorf("grants %+v, waits %v", g, waits.waits)
	}
}

// Each rule that leaves an item of a vendor's lists, or an app role of a
// resource, out marks its list partial on its own, not only beside
// another rule.
func TestEachItemLeftOutOfAVendorsListsMarksItPartialAlone(t *testing.T) {
	assignment := func(b Bundle) string { return b.ServicePrincipals.Vendors[0].AppRoleAssignments.Status }
	grant := func(b Bundle) string { return b.ServicePrincipals.Vendors[0].PermissionGrants.Status }
	resource := func(b Bundle) string { return b.ResourcePrincipals[0].Status }
	kept := graphAssignment("kept", vendor1, graphResource, mailRead)
	for _, c := range []struct {
		why    string
		uri    string
		answer string
		status func(b Bundle) string
	}{
		{"an assignment not an object", assignmentsURI(vendor1), graphPage("", kept, `7`), assignment},
		{"an assignment with an empty id", assignmentsURI(vendor1), graphPage("", kept, `{"id":"","resourceId":"`+graphResource+`","appRoleId":"`+mailRead+`"}`), assignment},
		{"an assignment on a resource not a GUID", assignmentsURI(vendor1), graphPage("", kept, graphAssignment("other", vendor1, "graph", mailRead)), assignment},
		{"an assignment of a role not a GUID", assignmentsURI(vendor1), graphPage("", kept, graphAssignment("other", vendor1, graphResource, "Mail.Read")), assignment},
		{"an assignment twice", assignmentsURI(vendor1), graphPage("", kept, kept), assignment},
		{"a grant not an object", grantsURI(vendor1), graphPage("", graphGrant("a", vendor1, "AllPrincipals", "", graphResource, "User.Read"), `[]`), grant},
		{"a grant without a scope", grantsURI(vendor1), graphPage("", graphGrant("a", vendor1, "AllPrincipals", "", graphResource, "User.Read"),
			`{"consentType":"AllPrincipals","resourceId":"`+graphResource+`","scope":null}`), grant},
		{"a grant without a consentType", grantsURI(vendor1), graphPage("", graphGrant("a", vendor1, "AllPrincipals", "", graphResource, "User.Read"),
			`{"resourceId":"`+graphResource+`","scope":"User.Read"}`), grant},
		{"a grant on a resource not a GUID", grantsURI(vendor1), graphPage("", graphGrant("a", vendor1, "AllPrincipals", "", graphResource, "User.Read"),
			graphGrant("b", vendor1, "AllPrincipals", "", "graph", "User.Read")), grant},
		{"a role not an object", resourceURI(graphResource), graphResourcePrincipal(graphResource, graphResourceApp, "Microsoft Graph", graphAppRole(mailRead, "Mail.Read"), `"Files.Read.All"`), resource},
		{"a role whose id is not a GUID", resourceURI(graphResource), graphResourcePrincipal(graphResource, graphResourceApp, "Microsoft Graph", graphAppRole(mailRead, "Mail.Read"), graphAppRole("files", "Files.Read.All")), resource},
		{"a role whose value is no string", resourceURI(graphResource), graphResourcePrincipal(graphResource, graphResourceApp, "Microsoft Graph", graphAppRole(mailRead, "Mail.Read"), `{"id":"`+filesRead+`","value":["Files.Read.All"]}`), resource},
		{"a role twice", resourceURI(graphResource), graphResourcePrincipal(graphResource, graphResourceApp, "Microsoft Graph", graphAppRole(mailRead, "Mail.Read"), graphAppRole(mailRead, "Mail.ReadWrite")), resource},
	} {
		t.Run(c.why, func(t *testing.T) {
			s := newStand(t)
			withVendors(s)
			s.on(c.uri, ok(c.answer)...)
			bundle := collected(t, s)
			if got := c.status(bundle); got != StatusPartial || len(bundle.Limits) != 2 {
				t.Errorf("status %s, limits %+q", got, bundle.Limits)
			}
		})
	}
}

// A vendor's tenant Graph wrote as no string at all is no GUID, and the
// vendor is left out with its line, as one whose tenant is a word.
func TestAVendorsTenantThatIsNoStringIsNotKept(t *testing.T) {
	s := newStand(t)
	whole(s)
	s.on(principalsURI, ok(graphPage("", `{"id":"`+vendor1+`","appId":"`+vendor1App+`","displayName":"expense sync","appOwnerOrganizationId":7,"servicePrincipalType":"Application"}`))...)
	bundle := collected(t, s)
	line := callServicePrincipals + " answered 1 vendor's service principal whose appId or appOwnerOrganizationId is not a GUID, and the bundle holds one only by GUIDs, so it is not kept"
	if sp := bundle.ServicePrincipals; sp.Status != StatusPartial || len(sp.Vendors) != 0 || !slices.Equal(bundle.Limits, []string{line, seenSubscriptions}) {
		t.Errorf("service principals %+v, limits %+q", sp, bundle.Limits)
	}
}

// publisherOf keeps a verified publisher Graph wrote as an object of
// strings or nulls, and anything else as not given.
func TestAVerifiedPublisherIsReadOnlyAsGraphWritesOne(t *testing.T) {
	for _, c := range []struct{ raw, want string }{
		{`{"displayName":"Fabrikam Ltd","verifiedPublisherId":"1234567","addedDateTime":"2025-03-01T00:00:00Z"}`, `{"displayName":"Fabrikam Ltd","verifiedPublisherId":"1234567"}`},
		{`{"displayName":null,"verifiedPublisherId":null,"addedDateTime":null}`, `{"displayName":null,"verifiedPublisherId":null}`},
		{`{}`, `{"displayName":null,"verifiedPublisherId":null}`},
		{``, `null`},
		{`null`, `null`},
		{`"Fabrikam Ltd"`, `null`},
		{`{"displayName":7,"verifiedPublisherId":"1234567"}`, `null`},
		{`{"displayName":"Fabrikam Ltd","verifiedPublisherId":1234567}`, `null`},
	} {
		if got := compact(t, publisherOf(json.RawMessage(c.raw))); got != c.want {
			t.Errorf("%s reads %s, want %s", c.raw, got, c.want)
		}
	}
}

// A name the access token gives, here a surname that is also a word of a
// call, is taken out of a limit line everywhere but in the calls and the
// IDs the bundle holds, which stand whole, so the line still names the
// vendor it is about.
func TestASurnameInACallLeavesTheVendorsLinesWhole(t *testing.T) {
	s := newStand(t)
	withVendors(s)
	s.on(grantsURI(vendor1), ok(graphPage("", graphGrant("a", vendor1, "AllPrincipals", "", graphResource, "User.Read"), `"Grant"`))...)
	source := &tokens{give: func(resource Resource, n int) (Token, error) {
		claims := map[string]any{"aud": string(resource), "n": n, "tid": tenant, "name": "Ada Grant", "family_name": "Grant"}
		return Token{AccessToken: jwt(claims), Tenant: tenant, ExpiresOn: stamp.Add(time.Hour)}, nil
	}}
	bundle, err := reader(s, source, nil).Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	line := callPermissionGrants + " for " + vendor1 + " answered 1 delegated permission grant that is not an object of a string consentType, resourceId and scope, so it is not kept"
	if !slices.Contains(bundle.Limits, line) {
		t.Errorf("limits %+q, want one to be %+q", bundle.Limits, line)
	}
}

// A name the access token gives that is also inside an ID the bundle
// holds, a vendor's, a resource principal's or an app role assignment's,
// is taken out of a limit line everywhere but there, so each line still
// names what it is about. The names are lower-case hexadecimal words, as
// a nickname may be, and the IDs hold them.
func TestANameInsideAnIDLeavesTheIDWholeInALimit(t *testing.T) {
	const vendor, resource = "5bead000-0000-4000-8000-000000000001", "5ecafe00-0000-4000-8000-000000000001"
	s := newStand(t)
	whole(s)
	s.on(principalsURI, ok(graphPage("", graphPrincipal(vendor, vendor1App, "expense sync", "Application", vendorTenant, "")))...)
	again := graphAssignment("fadeaway", vendor, resource, mailRead)
	s.on(assignmentsURI(vendor), ok(graphPage("", again, again))...)
	s.on(grantsURI(vendor), ok(graphPage("", graphGrant("a", vendor, "AllPrincipals", "", resource, "User.Read"), `7`))...)
	s.on(resourceURI(resource), ok(graphResourcePrincipal(resource, graphResourceApp, "API", graphAppRole(mailRead, "Mail.Read"), `7`))...)
	source := &tokens{give: func(r Resource, n int) (Token, error) {
		claims := map[string]any{"aud": string(r), "n": n, "tid": tenant, "nickname": []string{"bead", "cafe", "fade"}}
		return Token{AccessToken: jwt(claims), Tenant: tenant, ExpiresOn: stamp.Add(time.Hour)}, nil
	}}
	bundle, err := reader(s, source, nil).Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		callAppRoleAssignments + " for " + vendor + " answered the app role assignment fadeaway more than once, so one of its answers is kept and the others are not",
		callPermissionGrants + " for " + vendor + " answered 1 delegated permission grant that is not an object of a string consentType, resourceId and scope, so it is not kept",
		callResourcePrincipal + " for " + resource + " answered 1 app role that is not an object of a GUID id and a string or null value, so it is not kept",
	} {
		if !slices.Contains(bundle.Limits, line) {
			t.Errorf("limits %+q, want one to be %+q", bundle.Limits, line)
		}
	}
}

package azure

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// The calls that read the tenant's service principals and what the
// vendors among them were granted here, as the bundle names them. Graph's
// pages give Application.Read.All as the least privileged permission for
// listing service principals, for listing one's appRoleAssignments and
// for getting one, and Directory.Read.All for listing one's
// oauth2PermissionGrants (serviceprincipal-list,
// serviceprincipal-list-approleassignments, serviceprincipal-get and
// serviceprincipal-list-oauth2permissiongrants, under
// https://learn.microsoft.com/en-us/graph/api/, view=graph-rest-1.0, read
// 2026-10-10).
const (
	callServicePrincipals  = "GET " + graphHost + "/v1.0/servicePrincipals"
	callAppRoleAssignments = "GET " + graphHost + "/v1.0/servicePrincipals/{id}/appRoleAssignments"
	callPermissionGrants   = "GET " + graphHost + "/v1.0/servicePrincipals/{id}/oauth2PermissionGrants"
	callResourcePrincipal  = "GET " + graphHost + "/v1.0/servicePrincipals/{id}"
)

// The bounds of the reads of service principals. Graph gives at most 100
// service principals a page ("The default and maximum page size is 100
// service principal objects", serviceprincipal-list), and a tenant's
// default quota is 300,000 directory objects, so the list's cap allows
// three times its 3,000 full pages, as the agentIdentity list's does. "A
// user, group, or service principal can have a maximum of 1,500 app role
// assignments"
// (https://learn.microsoft.com/en-us/entra/identity/users/directory-service-limits-restrictions,
// read 2026-10-10), so 1,500 pages hold a principal's even one to a page.
// Graph documents neither a page size nor a most for a principal's
// delegated permission grants, one for each user it was granted for on
// each resource, so their cap is the collector's own, the list of
// principals' own.
//
// No page of Microsoft's bounds how many vendors' principals a tenant
// holds short of its quota, so vendorsInDepth is the collector's own
// bound too: a tenant with more is written partial, and says so, rather
// than reaching the run's bound and written not at all. It costs Graph's
// throttling little: the first pages of a vendor's two lists cost 2 and 1
// resource units, and the smallest budget Graph documents for one
// application in one tenant is 3,500 every 10 seconds
// (https://learn.microsoft.com/en-us/graph/throttling-limits, read
// 2026-10-10), which allows the 30,000 units of 10,000 vendors within 90
// seconds.
const (
	principalPages  = 9000
	assignmentPages = 1500
	grantPages      = 9000
	vendorsInDepth  = 10000
)

// microsoftServices is the tenant Microsoft's first-party applications are
// registered in: "Microsoft first-party service principals are owned by
// the Microsoft Services tenant f8cdef31-a31e-4b4a-93e4-5f571e91255a"
// (https://learn.microsoft.com/en-us/entra/identity/conditional-access/reference-office-365-application-contents,
// read 2026-10-10). A principal of any other tenant Microsoft may register
// applications in is a vendor's here, which keeps it and reads what it was
// granted: the wider error.
const microsoftServices = "f8cdef31-a31e-4b4a-93e4-5f571e91255a"

// class is what the bundle makes of one service principal.
type class int

const (
	vendor class = iota
	thisTenant
	microsoft
	managedIdentity
	legacy
	serviceIdentity
	socialIdp
)

// classOf places a service principal by its servicePrincipalType first, as
// Graph wrote it, nil when it wrote none or no string, and then, for an
// application, by appOwnerOrganizationId, nil when it wrote none or null.
// Microsoft's words for each type
// (https://learn.microsoft.com/en-us/graph/api/resources/serviceprincipal?view=graph-rest-1.0,
// read 2026-10-10):
//
//   - "Application - A service principal that represents an application or
//     service. The appId property identifies the associated app
//     registration, and matches the appId of an application, possibly from
//     a different tenant." Its appOwnerOrganizationId "Contains the tenant ID
//     where the application is registered": this tenant's are the
//     applications whose credentials the bundle reads as doors, and
//     Microsoft Services' are Microsoft's own. Every other is a vendor's,
//     whether Graph gave its tenant or not: "A Microsoft Entra
//     application is defined by its one and only application object, which
//     resides in the Microsoft Entra tenant where the application was
//     registered"
//     (https://learn.microsoft.com/en-us/entra/identity-platform/app-objects-and-service-principals,
//     read 2026-10-10), so its credentials are where no read of this tenant
//     reaches. An agentIdentityBlueprintPrincipal is one of these, "set as
//     Application"
//     (https://learn.microsoft.com/en-us/graph/api/resources/agentidentityblueprintprincipal?view=graph-rest-1.0,
//     read 2026-10-10).
//   - "ManagedIdentity - A service principal that represents a managed
//     identity".
//   - "Legacy - A service principal that represents an app created before
//     app registrations", which "can only be used in the tenant where it was
//     created".
//   - ServiceIdentity, which the page says represents an agentIdentity;
//     the bundle lists those by a call of their own.
//   - "SocialIdp - For internal use."
//
// A type the collector does not know, in any spelling but Microsoft's, is
// a vendor's: it is kept and its grants read, never counted away.
func classOf(principalType, owner *string, tenant string) class {
	if principalType == nil {
		return vendor
	}
	switch *principalType {
	case "ManagedIdentity":
		return managedIdentity
	case "Legacy":
		return legacy
	case "ServiceIdentity":
		return serviceIdentity
	case "SocialIdp":
		return socialIdp
	case "Application":
		switch {
		case owner != nil && equalFoldASCII(*owner, tenant):
			return thisTenant
		case owner != nil && equalFoldASCII(*owner, microsoftServices):
			return microsoft
		}
	}
	return vendor
}

// listedPrincipal is one service principal as the list gave it: its IDs
// and name as strings, the members it is placed and described by as Graph
// wrote them, and its bytes, which order two answers for one ID.
type listedPrincipal struct {
	ID          string          `json:"id"`
	AppID       string          `json:"appId"`
	DisplayName string          `json:"displayName"`
	Owner       json.RawMessage `json:"appOwnerOrganizationId"`
	Type        json.RawMessage `json:"servicePrincipalType"`
	Publisher   json.RawMessage `json:"verifiedPublisher"`
	ODataType   json.RawMessage `json:"@odata.type"`
	raw         json.RawMessage
}

// servicePrincipals lists the tenant's service principals under $select,
// every page, places each with classOf, counts all but the vendors', keeps
// each vendor's, and then reads what each vendor was granted and the
// resource principals it was granted on. The list is not filtered by
// Graph: "The not and ne negation operators are supported only with
// advanced query parameters"
// (https://learn.microsoft.com/en-us/graph/aad-advanced-queries), and no
// page says what ne makes of a principal whose appOwnerOrganizationId is
// null, so a filter could leave a vendor out without a word.
func (c *collection) servicePrincipals(ctx context.Context, bundle *Bundle) {
	got := c.list(ctx, listing{
		call: callServicePrincipals, reads: "the tenant's service principals: their IDs, names, types, home tenants and verified publishers",
		service: "Graph", session: c.graph, next: "@odata.nextLink", pages: principalPages,
		first: c.Graph + "/v1.0/servicePrincipals?$select=id,appId,appOwnerOrganizationId,servicePrincipalType,displayName,verifiedPublisher",
		why:   "Graph gives up to 100 service principals a page, and a tenant's default quota is 300,000 directory objects",
	})
	c.note(bundle, got)
	list := &bundle.ServicePrincipals
	list.Status = got.status
	read := make([]listedPrincipal, 0, len(got.items))
	notObjects, notGUIDs := 0, 0
	for _, raw := range got.items {
		var p listedPrincipal
		if !isObject(raw) || json.Unmarshal(raw, &p) != nil {
			notObjects++
			continue
		}
		// Every principal is counted or kept by its object ID, a GUID, the
		// one form a bundle holds it by, so one without it is neither.
		if !IsGUID(p.ID) {
			notGUIDs++
			continue
		}
		p.raw = raw
		read = append(read, p)
	}
	if notObjects > 0 {
		list.Status = StatusPartial
		bundle.Limits = append(bundle.Limits, fmt.Sprintf("%s answered %s that %s not an object of string id, appId and displayName, %s",
			callServicePrincipals, counted(notObjects, "service principal", "service principals"), isAre(notObjects), neitherCountedNorKept(notObjects)))
	}
	if notGUIDs > 0 {
		list.Status = StatusPartial
		bundle.Limits = append(bundle.Limits, fmt.Sprintf("%s answered %s whose id is not a GUID, and the bundle holds one only by a GUID, %s",
			callServicePrincipals, counted(notGUIDs, "service principal", "service principals"), neitherCountedNorKept(notGUIDs)))
	}
	slices.SortFunc(read, func(a, b listedPrincipal) int {
		return cmp.Or(strings.Compare(a.ID, b.ID), bytes.Compare(a.raw, b.raw))
	})
	read, repeated := once(read, func(p listedPrincipal) string { return p.ID })
	for _, id := range repeated {
		list.Status = StatusPartial
		bundle.Limits = append(bundle.Limits, fmt.Sprintf("%s answered the service principal %s more than once, so one of its answers is read and the others are not", callServicePrincipals, id))
	}

	vendors := []Vendor{}
	malformed := 0
	for _, p := range read {
		// A type that is no string is no type the collector knows.
		principalType, _ := stringOf(p.Type)
		owner, ownerRead := stringOf(p.Owner)
		switch classOf(principalType, owner, bundle.Tenant) {
		case thisTenant:
			list.Counted.ThisTenant++
		case microsoft:
			list.Counted.Microsoft++
		case managedIdentity:
			list.Counted.ManagedIdentity++
		case legacy:
			list.Counted.Legacy++
		case serviceIdentity:
			list.Counted.ServiceIdentity++
		case socialIdp:
			list.Counted.SocialIdp++
		default:
			if !IsGUID(p.AppID) || !ownerRead || owner != nil && !IsGUID(*owner) {
				malformed++
				continue
			}
			tag, _ := stringOf(p.ODataType)
			vendors = append(vendors, Vendor{
				ID: p.ID, AppID: p.AppID, DisplayName: p.DisplayName, AppOwnerOrganizationID: owner,
				ServicePrincipalType: principalType, VerifiedPublisher: publisherOf(p.Publisher), ODataType: deref(tag),
			})
		}
	}
	if malformed > 0 {
		list.Status = StatusPartial
		bundle.Limits = append(bundle.Limits, fmt.Sprintf("%s answered %s whose appId or appOwnerOrganizationId is not a GUID, and the bundle holds one only by GUIDs, %s",
			callServicePrincipals, counted(malformed, "vendor's service principal", "vendors' service principals"), notKept(malformed)))
	}
	vendors = onePerAppID(bundle, vendors)

	inDepth := min(len(vendors), vendorsInDepth)
	granted := make([]vendorGrants, inDepth)
	c.each(inDepth, func(i int) { granted[i] = c.grantsOf(ctx, vendors[i].ID) })
	for i := range vendors {
		if i >= inDepth {
			vendors[i].AppRoleAssignments = AppRoleAssignments{Status: StatusPartial, Items: []AppRoleAssignment{}}
			vendors[i].PermissionGrants = PermissionGrants{Status: StatusPartial, Items: []PermissionGrant{}}
			continue
		}
		vendors[i].AppRoleAssignments, vendors[i].PermissionGrants = granted[i].assignments, granted[i].grants
		c.note(bundle, granted[i].assignmentsListed)
		c.note(bundle, granted[i].grantsListed)
		bundle.Limits = append(bundle.Limits, granted[i].limits...)
	}
	if len(vendors) > inDepth {
		bundle.Limits = append(bundle.Limits, fmt.Sprintf(
			"%s answered %s, and the collector reads at most %d in depth, so the app role assignments and delegated permission grants of the %d from %s on, in the order of their IDs, are not read",
			callServicePrincipals, counted(len(vendors), "vendor's service principal", "vendors' service principals"), vendorsInDepth, len(vendors)-inDepth, vendors[inDepth].ID))
	}
	list.Vendors = vendors
	c.resourcePrincipals(ctx, bundle)
}

// vendorGrants is what reading one vendor's grants gave: its two lists,
// what paging each gave, for its refusal or limit, and the lines naming
// items not kept.
type vendorGrants struct {
	assignments       AppRoleAssignments
	grants            PermissionGrants
	assignmentsListed listed
	grantsListed      listed
	limits            []string
}

// grantsOf reads one vendor's app role assignments and delegated
// permission grants, each list on its own: a refusal of one leaves the
// other read.
func (c *collection) grantsOf(ctx context.Context, id string) vendorGrants {
	var v vendorGrants
	v.assignments, v.assignmentsListed, v.limits = c.appRoleAssignments(ctx, id)
	var limits []string
	v.grants, v.grantsListed, limits = c.permissionGrants(ctx, id)
	v.limits = append(v.limits, limits...)
	return v
}

// maxAssignmentID is the longest app role assignment ID kept. Every kept
// ID stands whole in the limit lines, and the strip looks up each length
// kept whole at every byte it reads, so an answer of IDs of every length
// would make the collector's last pass grow as their lengths times the
// lines. An assignment's ID is not a GUID, and no page Microsoft publishes
// bounds its length; the IDs the corpus holds are 23 bytes.
const maxAssignmentID = 64

// appRoleAssignments lists the app role assignments granted to the vendor
// id, every page, keeping of each its ID, resourceId and appRoleId: who it
// was granted to is the vendor, and the display names Graph writes beside
// them are not kept. A bundle holds an assignment only by a GUID
// resourceId and appRoleId, each assignment's ID once (bundle.go), so any
// other is left out here, with a line, and the list is partial.
func (c *collection) appRoleAssignments(ctx context.Context, id string) (AppRoleAssignments, listed, []string) {
	got := c.list(ctx, listing{
		call: callAppRoleAssignments, on: id, reads: "the app role assignments of service principal " + id + ", the application permissions it holds",
		service: "Graph", session: c.graph, next: "@odata.nextLink", pages: assignmentPages,
		first: c.Graph + "/v1.0/servicePrincipals/" + url.PathEscape(id) + "/appRoleAssignments",
		why:   "a service principal can hold at most 1,500 app role assignments",
	})
	list := AppRoleAssignments{Status: got.status, Items: []AppRoleAssignment{}}
	var limits []string
	notObjects, notGUIDs, tooLong := 0, 0, 0
	for _, raw := range got.items {
		var a struct {
			ID         string `json:"id"`
			ResourceID string `json:"resourceId"`
			AppRoleID  string `json:"appRoleId"`
		}
		if !isObject(raw) || json.Unmarshal(raw, &a) != nil || a.ID == "" {
			notObjects++
			continue
		}
		if !IsGUID(a.ResourceID) || !IsGUID(a.AppRoleID) {
			notGUIDs++
			continue
		}
		if len(a.ID) > maxAssignmentID {
			tooLong++
			continue
		}
		list.Items = append(list.Items, AppRoleAssignment{ID: a.ID, ResourceID: a.ResourceID, AppRoleID: a.AppRoleID})
	}
	if tooLong > 0 {
		list.Status = StatusPartial
		limits = append(limits, fmt.Sprintf("%s for %s answered %s whose id is longer than %d bytes, the most the collector keeps whole in its lines, %s",
			callAppRoleAssignments, id, counted(tooLong, "app role assignment", "app role assignments"), maxAssignmentID, notKept(tooLong)))
	}
	if notObjects > 0 {
		list.Status = StatusPartial
		limits = append(limits, fmt.Sprintf("%s for %s answered %s that %s not an object of a string id, resourceId and appRoleId, %s",
			callAppRoleAssignments, id, counted(notObjects, "app role assignment", "app role assignments"), isAre(notObjects), notKept(notObjects)))
	}
	if notGUIDs > 0 {
		list.Status = StatusPartial
		limits = append(limits, fmt.Sprintf("%s for %s answered %s whose resourceId or appRoleId is not a GUID, and the bundle holds one only by GUIDs, %s",
			callAppRoleAssignments, id, counted(notGUIDs, "app role assignment", "app role assignments"), notKept(notGUIDs)))
	}
	slices.SortFunc(list.Items, func(a, b AppRoleAssignment) int {
		return compareKeys([]string{a.ID, a.ResourceID, a.AppRoleID}, []string{b.ID, b.ResourceID, b.AppRoleID})
	})
	var repeated []string
	list.Items, repeated = once(list.Items, func(a AppRoleAssignment) string { return a.ID })
	for _, assignment := range repeated {
		list.Status = StatusPartial
		limits = append(limits, fmt.Sprintf("%s for %s answered the app role assignment %s more than once, so one of its answers is kept and the others are not", callAppRoleAssignments, id, assignment))
	}
	return list, got, limits
}

// grantGroup is the consentType, resourceId and scope a vendor's grants
// are written once for.
type grantGroup struct{ consentType, resourceID, scope string }

// permissionGrants lists the delegated permission grants of the vendor id,
// every page, and writes them once for each consentType, resourceId and
// scope, counting the users the grants for one user were made for. Each
// principalId is read to tell one user from another and is never kept:
// it names a person. A bundle holds a grant only by a GUID resourceId
// (bundle.go), so any other is left out here, with a line, and the list
// is partial.
func (c *collection) permissionGrants(ctx context.Context, id string) (PermissionGrants, listed, []string) {
	got := c.list(ctx, listing{
		call: callPermissionGrants, on: id, reads: "the delegated permission grants of service principal " + id,
		service: "Graph", session: c.graph, next: "@odata.nextLink", pages: grantPages,
		first: c.Graph + "/v1.0/servicePrincipals/" + url.PathEscape(id) + "/oauth2PermissionGrants",
		why:   "Graph documents neither a page size nor a most for this list, and the collector bounds it",
	})
	list := PermissionGrants{Status: got.status, Items: []PermissionGrant{}}
	var limits []string
	var groups []grantGroup
	users := map[grantGroup]map[string]bool{}
	unnamed := map[grantGroup]int{}
	notObjects, notGUIDs := 0, 0
	for _, raw := range got.items {
		var g struct {
			ConsentType *string         `json:"consentType"`
			ResourceID  *string         `json:"resourceId"`
			Scope       *string         `json:"scope"`
			PrincipalID json.RawMessage `json:"principalId"`
		}
		if !isObject(raw) || json.Unmarshal(raw, &g) != nil || g.ConsentType == nil || g.ResourceID == nil || g.Scope == nil {
			notObjects++
			continue
		}
		if !IsGUID(*g.ResourceID) {
			notGUIDs++
			continue
		}
		group := grantGroup{*g.ConsentType, *g.ResourceID, *g.Scope}
		if _, seen := users[group]; !seen {
			users[group] = map[string]bool{}
			groups = append(groups, group)
		}
		if group.consentType != "Principal" {
			continue
		}
		// A user is one principalId as Graph wrote it, and a grant that
		// names none is a user of its own: taking two for one could say
		// fewer users than there are, and that is the error never made.
		if principal, _ := stringOf(g.PrincipalID); principal != nil && *principal != "" {
			users[group][*principal] = true
		} else {
			unnamed[group]++
		}
	}
	if notObjects > 0 {
		list.Status = StatusPartial
		limits = append(limits, fmt.Sprintf("%s for %s answered %s that %s not an object of a string consentType, resourceId and scope, %s",
			callPermissionGrants, id, counted(notObjects, "delegated permission grant", "delegated permission grants"), isAre(notObjects), notKept(notObjects)))
	}
	if notGUIDs > 0 {
		list.Status = StatusPartial
		limits = append(limits, fmt.Sprintf("%s for %s answered %s whose resourceId is not a GUID, and the bundle holds one only by a GUID, %s",
			callPermissionGrants, id, counted(notGUIDs, "delegated permission grant", "delegated permission grants"), notKept(notGUIDs)))
	}
	slices.SortFunc(groups, func(a, b grantGroup) int {
		return compareKeys([]string{a.resourceID, a.consentType, a.scope}, []string{b.resourceID, b.consentType, b.scope})
	})
	for _, group := range groups {
		grant := PermissionGrant{ConsentType: group.consentType, ResourceID: group.resourceID, Scope: group.scope}
		if group.consentType == "Principal" {
			n := len(users[group]) + unnamed[group]
			grant.Users = &n
		}
		list.Items = append(list.Items, grant)
	}
	return list, got, limits
}

// resourceRead is what reading one resource principal gave: the principal,
// its refusal, and the lines naming app roles not kept.
type resourceRead struct {
	principal ResourcePrincipal
	refused   *Refused
	limits    []string
}

// resourcePrincipals reads every resource principal the vendors' kept
// assignments and grants name, each once, in the order of their IDs, and
// writes them into the bundle. Two IDs one in any ASCII case are one
// principal, read by the first of them in that order.
func (c *collection) resourcePrincipals(ctx context.Context, bundle *Bundle) {
	var ids []string
	for _, v := range bundle.ServicePrincipals.Vendors {
		for _, a := range v.AppRoleAssignments.Items {
			ids = append(ids, a.ResourceID)
		}
		for _, g := range v.PermissionGrants.Items {
			ids = append(ids, g.ResourceID)
		}
	}
	slices.Sort(ids)
	ids, _ = once(ids, func(id string) string { return id })
	read := make([]resourceRead, len(ids))
	c.each(len(ids), func(i int) { read[i] = c.resourcePrincipal(ctx, ids[i]) })
	bundle.ResourcePrincipals = make([]ResourcePrincipal, 0, len(read))
	for _, r := range read {
		bundle.ResourcePrincipals = append(bundle.ResourcePrincipals, r.principal)
		if r.refused != nil {
			bundle.Refused = append(bundle.Refused, *r.refused)
		}
		bundle.Limits = append(bundle.Limits, r.limits...)
	}
}

// resourcePrincipal gets one service principal under $select, keeping its
// IDs, its name and each app role's ID and value. Graph's own example of
// the call selects "id,appId,displayName,appRoles"
// (https://learn.microsoft.com/en-us/graph/api/serviceprincipal-get?view=graph-rest-1.0,
// read 2026-10-10). An answer that is not that principal, by its ID, with
// a GUID appId and a list of app roles, is not one the collector asked
// for, and the principal is refused in the collector's words; an app role
// a bundle may not hold, one whose ID is not a GUID or is given twice, is
// left out, with a line, and the principal is partial.
func (c *collection) resourcePrincipal(ctx context.Context, id string) resourceRead {
	r := resourceRead{principal: ResourcePrincipal{ID: id, Status: StatusRefused, AppRoles: []AppRole{}}}
	c.explain(callResourcePrincipal, "the app roles of service principal "+id+", which a vendor holds a permission on")
	body, fail := c.get(ctx, c.graph, "Graph", c.Graph+"/v1.0/servicePrincipals/"+url.PathEscape(id)+"?$select=id,appId,displayName,appRoles")
	if fail != nil {
		r.refused = &Refused{Call: callResourcePrincipal, On: id, Code: fail.code, Message: fail.message}
		return r
	}
	var answer struct {
		ID          string            `json:"id"`
		AppID       string            `json:"appId"`
		DisplayName *string           `json:"displayName"`
		AppRoles    []json.RawMessage `json:"appRoles"`
	}
	if !isObject(body) || json.Unmarshal(body, &answer) != nil || !equalFoldASCII(answer.ID, id) || !IsGUID(answer.AppID) || answer.AppRoles == nil {
		r.refused = &Refused{Call: callResourcePrincipal, On: id, Code: unanswered,
			Message: "Graph answered without the service principal asked for: a JSON object of its id, a GUID appId and a list of appRoles"}
		return r
	}
	roles := make([]AppRole, 0, len(answer.AppRoles))
	notRoles := 0
	for _, raw := range answer.AppRoles {
		var role struct {
			ID    string          `json:"id"`
			Value json.RawMessage `json:"value"`
		}
		if !isObject(raw) || json.Unmarshal(raw, &role) != nil || !IsGUID(role.ID) {
			notRoles++
			continue
		}
		value, isString := stringOf(role.Value)
		if !isString {
			notRoles++
			continue
		}
		roles = append(roles, AppRole{ID: role.ID, Value: value})
	}
	r.principal.Status = StatusRead
	if notRoles > 0 {
		r.principal.Status = StatusPartial
		r.limits = append(r.limits, fmt.Sprintf("%s for %s answered %s that %s not an object of a GUID id and a string or null value, %s",
			callResourcePrincipal, id, counted(notRoles, "app role", "app roles"), isAre(notRoles), notKept(notRoles)))
	}
	slices.SortFunc(roles, func(a, b AppRole) int { return cmp.Or(strings.Compare(a.ID, b.ID), compareValues(a.Value, b.Value)) })
	roles, repeated := once(roles, func(a AppRole) string { return a.ID })
	for _, role := range repeated {
		r.principal.Status = StatusPartial
		r.limits = append(r.limits, fmt.Sprintf("%s for %s answered the app role %s more than once, so one of its answers is kept and the others are not", callResourcePrincipal, id, role))
	}
	appID := answer.AppID
	r.principal.AppID, r.principal.DisplayName, r.principal.AppRoles = &appID, answer.DisplayName, roles
	return r
}

// stringOf reads a member that may be a string: its value, or nil when it
// is absent or null. read is false when it is anything else.
func stringOf(raw json.RawMessage) (value *string, read bool) {
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil, true
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return nil, false
	}
	return &s, true
}

// publisherOf reads a verifiedPublisher: its name and ID, each a string or
// null, or nil, not given, when Graph wrote no object of those there.
func publisherOf(raw json.RawMessage) *VerifiedPublisher {
	if !isObject(raw) {
		return nil
	}
	var p struct {
		DisplayName         json.RawMessage `json:"displayName"`
		VerifiedPublisherID json.RawMessage `json:"verifiedPublisherId"`
	}
	if json.Unmarshal(raw, &p) != nil {
		return nil
	}
	name, nameRead := stringOf(p.DisplayName)
	id, idRead := stringOf(p.VerifiedPublisherID)
	if !nameRead || !idRead {
		return nil
	}
	return &VerifiedPublisher{DisplayName: name, VerifiedPublisherID: id}
}

// deref is the string p points to, or "" for nil.
func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// compareValues orders two app roles' values, nil first.
func compareValues(a, b *string) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return -1
	case b == nil:
		return 1
	}
	return strings.Compare(*a, *b)
}

// isAre is the verb for n things.
func isAre(n int) string {
	if n == 1 {
		return "is"
	}
	return "are"
}

// neitherCountedNorKept ends a limit line on the n service principals it
// says were neither counted nor kept.
func neitherCountedNorKept(n int) string {
	if n == 1 {
		return "so it is neither counted nor kept"
	}
	return "so they are neither counted nor kept"
}

// onePerAppID is vendors with one per appId, in any ASCII case, and none
// on an appId one of this tenant's applications holds. An application's
// appId is its "Alternate key"
// (https://learn.microsoft.com/en-us/graph/api/resources/application?view=graph-rest-1.0),
// and a vendor's application is registered in another tenant, so neither
// is as Graph answers a tenant; the engine refuses a whole bundle holding
// either (ReadAzureBundle in internal/report/azurebundle.go). The first in
// the order of the object IDs is kept, every other is not, with a line
// saying why, and the list is partial.
func onePerAppID(bundle *Bundle, vendors []Vendor) []Vendor {
	list := &bundle.ServicePrincipals
	vendors, repeated := once(vendors, func(v Vendor) string { return v.AppID })
	for _, appID := range repeated {
		list.Status = StatusPartial
		bundle.Limits = append(bundle.Limits, fmt.Sprintf("%s answered more than one vendor's service principal with the appId %s, which Microsoft makes an application's alternate key, "+
			"so the first of them in the order of their object IDs is kept and the others are not", callServicePrincipals, appID))
	}
	own := map[string]bool{}
	for _, app := range bundle.Applications.Items {
		own[foldASCII(app.AppID)] = true
	}
	kept := make([]Vendor, 0, len(vendors))
	for _, v := range vendors {
		if own[foldASCII(v.AppID)] {
			list.Status = StatusPartial
			bundle.Limits = append(bundle.Limits, fmt.Sprintf("%s answered the service principal %s of another tenant with the appId %s, which is an application's of this tenant, so it is not kept",
				callServicePrincipals, v.ID, v.AppID))
			continue
		}
		kept = append(kept, v)
	}
	return kept
}

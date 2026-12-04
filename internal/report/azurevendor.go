//go:build !tinygo

package report

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/ring"
)

// The applications other organisations registered, as an Entra tenant's
// bundle holds them: each is a door of its own, a vendor's application,
// whose way in is the credentials on its application object, in the tenant
// that registered it, and whose reach is what it was granted in this one.
//
// Where its credentials are is Microsoft's: "A Microsoft Entra application
// is defined by its one and only application object, which resides in the
// Microsoft Entra tenant where the application was registered (known as the
// application's "home" tenant)", and "A multitenant application also has a
// service principal created in each tenant where a user from that tenant
// has consented to its use"
// (https://learn.microsoft.com/en-us/entra/identity-platform/app-objects-and-service-principals,
// read 2026-10-10). So what this tenant holds of such an application is its
// service principal and what it was granted here; who holds its credentials
// is decided in the tenant that registered it, which no read of this one
// reaches. The door places that tenant as a named outsider, as an AWS
// answer places an account a trust policy names: that tenant decides who
// gets in, and who that is is never readable from here. It is placed so
// only when Graph says the principal is of the Application type and names
// the tenant: "appOwnerOrganizationId ... Contains the tenant ID where the
// application is registered. This is applicable only to service principals
// backed by applications"
// (https://learn.microsoft.com/en-us/graph/api/resources/serviceprincipal?view=graph-rest-1.0,
// read 2026-10-10). A principal of another type, of none, or of no tenant
// given is one whose credentials are not known to be on an application
// object in another tenant at all, and anyone could get in through it.
//
// What it was granted is read from its two lists: its app role
// assignments, "An app role assignment where the assigned principal is a
// service principal is an app-only permission grant"
// (https://learn.microsoft.com/en-us/graph/api/resources/approleassignment?view=graph-rest-1.0),
// and application permissions "are used in the app-only access scenario,
// without a signed-in user present"
// (https://learn.microsoft.com/en-us/entra/identity-platform/permissions-consent-overview);
// and its delegated permission grants, whose consentType "AllPrincipals
// indicates authorization to impersonate all users. Principal indicates
// authorization to impersonate a specific user", and which "can be created
// as a result of a user consenting an application's request to access an
// API, or created directly"
// (https://learn.microsoft.com/en-us/graph/api/resources/oauth2permissiongrant?view=graph-rest-1.0),
// each read 2026-10-10. Those are the door's reach: said beside its answer,
// in sentences of their own, as a blueprint's is, they move no one in or
// out of its rings, and a list not read whole is said not to be, never
// read as holding nothing.
//
// The service principals that are not a vendor's are counted, not
// answered one by one, and the findings say how many of each kind Graph
// listed, and whether the vendors are known whole.

// The calls the collector names its reads of service principals by, as
// their refusals and limits name them; internal/collect/azure/vendors.go
// writes them.
const (
	callServicePrincipals  = "GET graph.microsoft.com/v1.0/servicePrincipals"
	callAppRoleAssignments = "GET graph.microsoft.com/v1.0/servicePrincipals/{id}/appRoleAssignments"
	callPermissionGrants   = "GET graph.microsoft.com/v1.0/servicePrincipals/{id}/oauth2PermissionGrants"
	callServicePrincipal   = "GET graph.microsoft.com/v1.0/servicePrincipals/{id}"
)

// The words the collector writes in the one line that says which vendors'
// lists it did not read at all, past the most it reads in depth: the line
// opens on the list's call, names the first vendor not read after
// depthFrom, and ends on depthTo. No line of its own names those vendors.
const (
	depthLead = callServicePrincipals + " answered "
	depthCap  = ", and the collector reads at most "
	depthFrom = " from "
	depthTo   = " on, in the order of their IDs, are not read"
)

// applicationType is the servicePrincipalType of a principal backed by an
// application, compared as written: "Application - A service principal that
// represents an application or service. The appId property identifies the
// associated app registration, and matches the appId of an application,
// possibly from a different tenant" (the servicePrincipal page cited
// above). A type in another case is not one Microsoft writes, and its
// principal is not placed by its tenant.
const applicationType = "Application"

// blueprintPrincipalType is the @odata.type of another tenant's
// agentIdentityBlueprint added to this one: Graph's list of service
// principals "also returns agentIdentityBlueprintPrincipal objects, which
// are identified by the @odata.type property of
// #microsoft.graph.agentIdentityBlueprintPrincipal"
// (https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list?view=graph-rest-1.0,
// read 2026-10-10). It is compared in any ASCII case: a type written in
// another case is read as the blueprint's, which says more of the door,
// never less.
const blueprintPrincipalType = "#microsoft.graph.agentIdentityBlueprintPrincipal"

// defaultAppRole is the app role ID that names no role: "If the resource
// application hasn't declared any app roles, a default app role ID of
// 00000000-0000-0000-0000-000000000000 can be specified to signal that the
// principal is assigned to the resource app without any specific app
// roles" (the appRoleAssignment page cited above, read 2026-10-10).
const defaultAppRole = "00000000-0000-0000-0000-000000000000"

// The consentType values Microsoft documents for a delegated permission
// grant (the oAuth2PermissionGrant page cited above). Any other is kept as
// the bundle writes it, and said to be one the engine does not read.
const (
	consentAll  = "AllPrincipals"
	consentUser = "Principal"
)

// microsoftServicesWords is why the principals of Microsoft's own
// applications are counted, not answered one by one: "Microsoft first-party
// service principals are owned by the Microsoft Services tenant
// f8cdef31-a31e-4b4a-93e4-5f571e91255a"
// (https://learn.microsoft.com/en-us/entra/identity/conditional-access/reference-office-365-application-contents,
// read 2026-10-10), and an application's credentials are on its one
// application object, in the tenant it is registered in, so every one of
// them would be answered alike.
const microsoftServicesWords = `Microsoft first-party service principals are owned by the Microsoft Services tenant f8cdef31-a31e-4b4a-93e4-5f571e91255a`

// AzureServicePrincipals is what the bundle says of the tenant's service
// principals, as the findings write it under "service_principals": whether
// the list was read whole, how many of each kind that is not a vendor's it
// counted, and one sentence a line saying whether the vendors' applications
// are known whole, and what the principals counted are.
type AzureServicePrincipals struct {
	// Status is what the collector says of Graph's list of service
	// principals, or absent when the bundle holds none: "status". Values:
	// read, refused, partial, absent.
	Status string
	// Counted is how many principals of each kind Graph listed and the
	// collector counted rather than kept, as the bundle writes them, nil
	// when it holds no list: "counted", null when nil.
	Counted *AzureCounted
	// Sentences are what the findings say of the list, one a line:
	// "sentences".
	Sentences []Sentence
}

// AzureCounted is the bundle's counts of the principals that are not a
// vendor's, each under the member the bundle writes it under: "this_tenant",
// "microsoft", "managed_identity", "legacy", "service_identity" and
// "social_idp".
type AzureCounted struct {
	ThisTenant, Microsoft, ManagedIdentity, Legacy, ServiceIdentity, SocialIdp int
}

// AzureVendor is what the findings write of a vendor's application beside
// its answer, each field under the member its comment names.
type AzureVendor struct {
	// AppOwnerOrganizationID is the tenant Graph says the application is
	// registered in, nil when it gives none: "appOwnerOrganizationId",
	// null when nil.
	AppOwnerOrganizationID *string
	// ServicePrincipalType is Graph's type of the principal, as written,
	// nil when it gives none: "servicePrincipalType", null when nil.
	ServicePrincipalType *string
	// VerifiedPublisher is the verified publisher Graph names, nil when it
	// gives no object for one: "verifiedPublisher", null when nil.
	VerifiedPublisher *AzureVerifiedPublisher
	// AppRoleAssignments is the status of its list of app role
	// assignments: "app_role_assignments"."status". Values: read, refused,
	// partial.
	AppRoleAssignments string
	// PermissionGrants is the status of its list of delegated permission
	// grants: "oauth2_permission_grants"."status". Values: read, refused,
	// partial.
	PermissionGrants string
	odataType        *string
	assignments      []vendorAssignment
	grants           []vendorGrant
	// assignmentsListed and grantsListed are what the bundle says of how
	// each list was read: its status, and the refusals and limits that name
	// it.
	assignmentsListed, grantsListed vendorListed
}

// AzureVerifiedPublisher is a vendor's verified publisher, as the findings
// write it: "displayName" and "verifiedPublisherId", each null when nil.
type AzureVerifiedPublisher struct {
	DisplayName         *string
	VerifiedPublisherID *string
}

// vendorAssignment is one application permission of a vendor: the resource
// principal it is on and the app role.
type vendorAssignment struct {
	resourceID, appRoleID string
}

// vendorGrant is one delegated permission grant of a vendor, as the bundle
// writes the grants that share a consentType, resource and scope: users is
// how many users they were made for, for the consentType Principal alone.
type vendorGrant struct {
	consentType, resourceID, scope string
	users                          int
}

// vendorListed is what the bundle says of one of a vendor's lists: its
// status, the refusals and limits that name it, and whether the vendor is
// past the collector's depth bound, whose one line the findings' limits
// hold.
type vendorListed struct {
	status    string
	refused   []AzureRefusal
	limits    []string
	pastDepth bool
}

// whole is whether the list was read in full.
func (l vendorListed) whole() bool { return l.status == listRead }

// why is what was not read of the list, lead, and the refusals and limits
// that say why. The depth bound's line names every vendor past it, so it
// is referred to, never quoted on each.
func (l vendorListed) why(lead string) []Span {
	if !l.pastDepth {
		return becauseOf(lead, l.refused, l.limits)
	}
	const past = "this vendor is past the collector's depth bound, in the line of the findings' limits that names the first vendor past it"
	if len(l.refused) == 0 && len(l.limits) == 0 {
		return spans(Span{Text: lead + ", as " + past})
	}
	return append(becauseOf(lead, l.refused, l.limits), Span{Text: ", and " + past})
}

// resourceRead is one resource principal as the bundle holds it: its
// status, its appId and name where it was read, and its app roles by their
// folded IDs, each with its value or nil, and with why it was not read
// whole where it was not.
type resourceRead struct {
	id, status  string
	displayName *string
	roles       map[string]*string
	refused     []AzureRefusal
	limits      []string
}

// collectedPrincipals is the bundle's list of service principals, as this
// reads it: each vendor's own bytes are kept, as the bundle writes them, to
// be its answer's document.
type collectedPrincipals struct {
	Status  string `json:"status"`
	Counted *struct {
		ThisTenant      *int `json:"this_tenant"`
		Microsoft       *int `json:"microsoft"`
		ManagedIdentity *int `json:"managed_identity"`
		Legacy          *int `json:"legacy"`
		ServiceIdentity *int `json:"service_identity"`
		SocialIdp       *int `json:"social_idp"`
	} `json:"counted"`
	Vendors []writtenVendor `json:"vendors"`
}

// writtenVendor is one vendor's bytes as the bundle writes them, which are
// decoded into a collectedVendor once the list they are in is read.
type writtenVendor struct{ json.RawMessage }

// collectedVendor is one vendor as the bundle writes it.
type collectedVendor struct {
	ID                     string  `json:"id"`
	AppID                  string  `json:"appId"`
	DisplayName            string  `json:"displayName"`
	AppOwnerOrganizationID *string `json:"appOwnerOrganizationId"`
	ServicePrincipalType   *string `json:"servicePrincipalType"`
	VerifiedPublisher      *struct {
		DisplayName         *string `json:"displayName"`
		VerifiedPublisherID *string `json:"verifiedPublisherId"`
	} `json:"verifiedPublisher"`
	ODataType          *string `json:"@odata.type"`
	AppRoleAssignments *struct {
		Status string `json:"status"`
		Items  []struct {
			ID         string `json:"id"`
			ResourceID string `json:"resourceId"`
			AppRoleID  string `json:"appRoleId"`
		} `json:"items"`
	} `json:"app_role_assignments"`
	PermissionGrants *struct {
		Status string `json:"status"`
		Items  []struct {
			ConsentType string `json:"consentType"`
			ResourceID  string `json:"resourceId"`
			Scope       string `json:"scope"`
			Users       *int   `json:"users"`
		} `json:"items"`
	} `json:"oauth2_permission_grants"`
}

// collectedResource is one resource principal as the bundle writes it.
type collectedResource struct {
	ID          string  `json:"id"`
	Status      string  `json:"status"`
	AppID       *string `json:"appId"`
	DisplayName *string `json:"displayName"`
	AppRoles    []struct {
		ID    string  `json:"id"`
		Value *string `json:"value"`
	} `json:"appRoles"`
}

// readVendors reads the bundle's service principals and resource
// principals strictly, as its other lists are read: a status the collector
// writes, items present, none held by a list refused, every ID a GUID and
// none twice, and each vendor's grants as the collector groups them. Each
// vendor becomes a door. A bundle that holds no list of service principals,
// as a collector before the one that reads them writes, says nothing of any
// vendor: its list is absent, never empty. One that holds no resource
// principals names every permission by its ID.
func (b *AzureBundle) readVendors(principals *collectedPrincipals, resources []collectedResource, resourcesPresent bool, holders appIDHolders) error {
	b.ServicePrincipals = AzureServicePrincipals{Status: listAbsent}
	byID, err := readResources(resources, resourcesPresent, b.lines)
	if err != nil {
		return err
	}
	list := b.graphListOf(callServicePrincipals, principals != nil)
	if principals == nil {
		b.ServicePrincipals.Sentences = b.principalSentences(list, 0)
		return nil
	}
	if err := listOf("this bundle's list of service principals", principals.Status, principals.Vendors != nil, len(principals.Vendors)); err != nil {
		return err
	}
	if err := b.lines.contradict("this bundle's list of service principals", principals.Status, "", callServicePrincipals); err != nil {
		return err
	}
	counted, err := countedOf(principals)
	if err != nil {
		return err
	}
	list.status = principals.Status
	b.ServicePrincipals.Status, b.ServicePrincipals.Counted = principals.Status, counted
	depth := slices.IndexFunc(list.limits, isDepthCap)
	seen := map[string]bool{}
	vendors := 0
	for _, written := range principals.Vendors {
		raw := written.RawMessage
		var v collectedVendor
		if err := json.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("a vendor's service principal in this bundle is not one (%v), so this bundle is not as cloudarq-collect wrote it", err)
		}
		if err := v.check(b.lines); err != nil {
			return err
		}
		if seen[foldASCII(v.ID)] {
			return fmt.Errorf("the service principal %+q appears twice in this bundle", v.ID)
		}
		seen[foldASCII(v.ID)] = true
		if v.AppOwnerOrganizationID != nil && equalFoldASCII(*v.AppOwnerOrganizationID, b.Tenant) {
			return fmt.Errorf("the vendor's service principal %+q is of an application registered in this bundle's own tenant, which the collector counts and never writes as a vendor's, so this bundle is not as cloudarq-collect wrote it", v.ID)
		}
		if err := holders.hold(v.AppID, fmt.Sprintf("the service principal %+q", v.ID)); err != nil {
			return err
		}
		d := b.vendorDoor(v, raw)
		// The vendors the collector did not read in depth carry no line of
		// their own: the one line that names the first of them says why, of
		// each from it on in the order of their IDs, which the collector
		// sorts them by byte for byte, and each refers to it.
		if depth >= 0 {
			if from, _ := depthCapOf(list.limits[depth]); strings.Compare(v.ID, from) >= 0 {
				for _, l := range []*vendorListed{&d.Vendor.assignmentsListed, &d.Vendor.grantsListed} {
					l.pastDepth = true
					// The line says the list was not read, so one that says
					// it was is held as read in part: what it holds stands,
					// and that it holds no more is not known.
					if l.status == listRead {
						l.status = listPartial
					}
				}
			}
		}
		d.Reach = b.vendorReach(d, byID)
		b.Doors = append(b.Doors, d)
		vendors++
	}
	b.ServicePrincipals.Sentences = append(b.principalSentences(list, vendors), refusedResourceSentences(byID)...)
	return nil
}

// refusedResourceSentences says, once for each resource principal the
// collector was refused, in the order of their IDs, why it was not read;
// every permission on it names it as not read, and refers here.
func refusedResourceSentences(byID map[string]*resourceRead) []Sentence {
	var refused []*resourceRead
	for _, r := range byID {
		if r.status == listRefused {
			refused = append(refused, r)
		}
	}
	slices.SortFunc(refused, func(x, y *resourceRead) int { return strings.Compare(x.id, y.id) })
	out := make([]Sentence, 0, len(refused))
	for _, r := range refused {
		s := append(spans(Span{Text: "The service principal "}, Span{Text: r.id, Mark: "code"}, Span{Text: " that permissions are on "}, Span{Text: "was not read", Mark: "unknown"}, Span{Text: ": "}),
			becauseOf("Microsoft Graph's read of it was refused", r.refused, r.limits)...)
		out = append(out, *sentence(append(s, Span{Text: "."})))
	}
	return out
}

// countedOf reads the bundle's counts of the principals that are not a
// vendor's: every one written, and none below zero.
func countedOf(p *collectedPrincipals) (*AzureCounted, error) {
	c := p.Counted
	if c == nil {
		return nil, fmt.Errorf("this bundle's list of service principals holds no counts, not even zeros, so this bundle is not as cloudarq-collect wrote it")
	}
	out := &AzureCounted{}
	for _, n := range []struct {
		name string
		from *int
		to   *int
	}{
		{"this_tenant", c.ThisTenant, &out.ThisTenant}, {"microsoft", c.Microsoft, &out.Microsoft},
		{"managed_identity", c.ManagedIdentity, &out.ManagedIdentity}, {"legacy", c.Legacy, &out.Legacy},
		{"service_identity", c.ServiceIdentity, &out.ServiceIdentity}, {"social_idp", c.SocialIdp, &out.SocialIdp},
	} {
		switch {
		case n.from == nil:
			return nil, fmt.Errorf("this bundle's list of service principals counts no %s, not even zero, so this bundle is not as cloudarq-collect wrote it", n.name)
		case *n.from < 0:
			return nil, fmt.Errorf("this bundle's list of service principals counts %d as %s, and a count is never below zero", *n.from, n.name)
		}
		*n.to = *n.from
	}
	if p.Status == listRefused && *out != (AzureCounted{}) {
		return nil, fmt.Errorf("this bundle's list of service principals says refused and counts principals, so this bundle is not as cloudarq-collect wrote it")
	}
	return out, nil
}

// check reads one vendor strictly: GUIDs where the collector writes them, a
// tenant that is a GUID or null, and each of its two lists as every list is
// read, its items as the collector keeps them.
func (v collectedVendor) check(lines bundleLines) error {
	switch {
	case !isGUID(v.ID):
		return fmt.Errorf("the service principal ID %+q is not a GUID, and the engine reads a bundle whose every service principal ID is one", v.ID)
	case !isGUID(v.AppID):
		return fmt.Errorf("the service principal %+q has the appId %+q, which is not a GUID, and the engine reads a bundle whose every appId is one", v.ID, v.AppID)
	case v.AppOwnerOrganizationID != nil && !isGUID(*v.AppOwnerOrganizationID):
		return fmt.Errorf("the service principal %+q has the appOwnerOrganizationId %+q, which is neither a GUID nor null, and the engine reads a bundle whose every one is", v.ID, *v.AppOwnerOrganizationID)
	case v.AppRoleAssignments == nil:
		return fmt.Errorf("the service principal %+q holds no list of app role assignments, not even an empty one, so this bundle is not as cloudarq-collect wrote it", v.ID)
	case v.PermissionGrants == nil:
		return fmt.Errorf("the service principal %+q holds no list of delegated permission grants, not even an empty one, so this bundle is not as cloudarq-collect wrote it", v.ID)
	}
	assignments, grants := v.AppRoleAssignments, v.PermissionGrants
	what := fmt.Sprintf("the app role assignments of the service principal %+q", v.ID)
	if err := listOf(what, assignments.Status, assignments.Items != nil, len(assignments.Items)); err != nil {
		return err
	}
	if err := lines.contradict(what, assignments.Status, v.ID, callAppRoleAssignments); err != nil {
		return err
	}
	what = fmt.Sprintf("the delegated permission grants of the service principal %+q", v.ID)
	if err := listOf(what, grants.Status, grants.Items != nil, len(grants.Items)); err != nil {
		return err
	}
	if err := lines.contradict(what, grants.Status, v.ID, callPermissionGrants); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, a := range assignments.Items {
		switch {
		case a.ID == "":
			return fmt.Errorf("an app role assignment of the service principal %+q has no ID, and the engine reads a bundle whose every one has one", v.ID)
		case !isGUID(a.ResourceID) || !isGUID(a.AppRoleID):
			return fmt.Errorf("the app role assignment %+q of the service principal %+q names the resource %+q and the app role %+q, and the engine reads a bundle whose every one names both by a GUID", a.ID, v.ID, a.ResourceID, a.AppRoleID)
		case seen[a.ID]:
			return fmt.Errorf("the app role assignment %+q of the service principal %+q appears twice in this bundle", a.ID, v.ID)
		}
		seen[a.ID] = true
	}
	clear(seen)
	for _, g := range grants.Items {
		key := g.ConsentType + "\x00" + g.ResourceID + "\x00" + g.Scope
		switch {
		case !isGUID(g.ResourceID):
			return fmt.Errorf("a delegated permission grant of the service principal %+q names the resource %+q, which is not a GUID, and the engine reads a bundle whose every one is", v.ID, g.ResourceID)
		case g.ConsentType == consentUser && g.Users == nil:
			return fmt.Errorf("the delegated permission grants of the service principal %+q for single users on %s count no users, so this bundle is not as cloudarq-collect wrote it", v.ID, g.ResourceID)
		case g.ConsentType == consentUser && *g.Users < 1:
			return fmt.Errorf("the delegated permission grants of the service principal %+q for single users on %s count %d users, and a grant is for one user at least", v.ID, g.ResourceID, *g.Users)
		case g.ConsentType != consentUser && g.Users != nil:
			return fmt.Errorf("the delegated permission grants of the service principal %+q of the consentType %+q count users, which the collector counts for the consentType Principal alone", v.ID, g.ConsentType)
		case seen[key]:
			return fmt.Errorf("the delegated permission grants of the service principal %+q of the consentType %+q on %s for the scope %+q appear twice in this bundle", v.ID, g.ConsentType, g.ResourceID, g.Scope)
		}
		seen[key] = true
	}
	return nil
}

// readResources reads the bundle's resource principals strictly, each by
// its folded ID, with the refusals and limits that name it. A bundle that
// holds none names no resource, and every permission on one is named by its
// ID.
func readResources(resources []collectedResource, present bool, lines bundleLines) (map[string]*resourceRead, error) {
	byID := map[string]*resourceRead{}
	if !present {
		return byID, nil
	}
	for _, r := range resources {
		what := fmt.Sprintf("the resource principal %+q", r.ID)
		switch {
		case !isGUID(r.ID):
			return nil, fmt.Errorf("the resource principal ID %+q is not a GUID, and the engine reads a bundle whose every resource principal ID is one", r.ID)
		case byID[foldASCII(r.ID)] != nil:
			return nil, fmt.Errorf("the resource principal %+q appears twice in this bundle", r.ID)
		}
		if err := listOf("the app roles of "+what, r.Status, r.AppRoles != nil, len(r.AppRoles)); err != nil {
			return nil, err
		}
		if err := lines.contradict("the app roles of "+what, r.Status, r.ID, callServicePrincipal); err != nil {
			return nil, err
		}
		switch {
		case r.Status == listRefused && (r.AppID != nil || r.DisplayName != nil):
			return nil, fmt.Errorf("%s says refused and holds its appId or its name, so this bundle is not as cloudarq-collect wrote it", what)
		case r.Status != listRefused && (r.AppID == nil || !isGUID(*r.AppID)):
			return nil, fmt.Errorf("%s was read and has no appId that is a GUID, and the engine reads a bundle whose every one has one", what)
		}
		read := &resourceRead{id: r.ID, status: r.Status, displayName: r.DisplayName, roles: map[string]*string{}}
		for _, role := range r.AppRoles {
			switch {
			case !isGUID(role.ID):
				return nil, fmt.Errorf("an app role of %s has the ID %+q, which is not a GUID, and the engine reads a bundle whose every app role ID is one", what, role.ID)
			case read.hasRole(role.ID):
				return nil, fmt.Errorf("the app role %+q of %s appears twice in this bundle", role.ID, what)
			}
			read.roles[foldASCII(role.ID)] = role.Value
		}
		read.refused, read.limits = lines.on(lineName{callServicePrincipal, foldASCII(r.ID)})
		byID[foldASCII(r.ID)] = read
	}
	return byID, nil
}

// sortedKeys are a map's keys in order, so that what is drawn from them
// does not depend on the order a map is walked in.
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// isDepthCap reports whether a limit is the line that says which vendors'
// lists the collector did not read at all.
func isDepthCap(limit string) bool {
	_, ok := depthCapOf(limit)
	return ok
}

// depthCapOf is the first vendor the depth cap's line names, read from its
// fixed words.
func depthCapOf(limit string) (string, bool) {
	if !strings.HasPrefix(limit, depthLead) || !strings.Contains(limit, depthCap) || !strings.HasSuffix(limit, depthTo) {
		return "", false
	}
	rest := strings.TrimSuffix(limit, depthTo)
	at := strings.LastIndex(rest, depthFrom)
	if at < 0 || !isGUID(rest[at+len(depthFrom):]) {
		return "", false
	}
	return rest[at+len(depthFrom):], true
}

// vendorDoor is the door of one vendor read: its IDs and name, what the
// findings write of it, its two lists with the refusals and limits that
// name each, and the bytes its answer reads.
func (b *AzureBundle) vendorDoor(v collectedVendor, raw []byte) AzureDoor {
	vendor := &AzureVendor{
		AppOwnerOrganizationID: v.AppOwnerOrganizationID, ServicePrincipalType: v.ServicePrincipalType,
		AppRoleAssignments: v.AppRoleAssignments.Status, PermissionGrants: v.PermissionGrants.Status,
		odataType:         v.ODataType,
		assignmentsListed: vendorListed{status: v.AppRoleAssignments.Status},
		grantsListed:      vendorListed{status: v.PermissionGrants.Status},
	}
	if p := v.VerifiedPublisher; p != nil {
		vendor.VerifiedPublisher = &AzureVerifiedPublisher{DisplayName: p.DisplayName, VerifiedPublisherID: p.VerifiedPublisherID}
	}
	for _, a := range v.AppRoleAssignments.Items {
		vendor.assignments = append(vendor.assignments, vendorAssignment{resourceID: a.ResourceID, appRoleID: a.AppRoleID})
	}
	for _, g := range v.PermissionGrants.Items {
		users := 0
		if g.Users != nil {
			users = *g.Users
		}
		vendor.grants = append(vendor.grants, vendorGrant{consentType: g.ConsentType, resourceID: g.ResourceID, scope: g.Scope, users: users})
	}
	vendor.assignmentsListed.refused, vendor.assignmentsListed.limits = b.lines.on(lineName{callAppRoleAssignments, foldASCII(v.ID)})
	vendor.grantsListed.refused, vendor.grantsListed.limits = b.lines.on(lineName{callPermissionGrants, foldASCII(v.ID)})
	d := AzureDoor{Door: doorVendor, ID: v.ID, Name: v.DisplayName, AppID: v.AppID, Document: raw, Vendor: vendor}
	if vendor.blueprintPrincipal(b.agentIdentities, v.AppID) {
		d.AgentIdentities = &AzureAgentIdentities{Status: listAbsent, IDs: []string{}}
		if l := b.agentIdentities; l.present {
			d.AgentIdentities.Status = l.status
		}
		if b.agentIdentities.whole() {
			d.AgentIdentities.IDs = append(d.AgentIdentities.IDs, b.agentIdentities.byBlueprint[foldASCII(v.AppID)]...)
			slices.Sort(d.AgentIdentities.IDs)
		}
	}
	return d
}

// blueprintPrincipal reports whether the bundle says the vendor is another
// tenant's agentIdentityBlueprint added to this one: by the type Graph
// wrote on it, or by an agentIdentity Graph lists as created from its
// appId.
func (v *AzureVendor) blueprintPrincipal(identities agentIdentityList, appID string) bool {
	return v.odataType != nil && equalFoldASCII(*v.odataType, blueprintPrincipalType) || len(identities.byBlueprint[foldASCII(appID)]) > 0
}

// placedElsewhere reports whether the vendor's credentials are known to be
// on an application object in a tenant Graph names: the principal is of
// the Application type, as written, and names the tenant its application
// is registered in. Only then is the door placed with that tenant; every
// other vendor is placed with anyone.
func (v *AzureVendor) placedElsewhere() bool {
	return v.ServicePrincipalType != nil && *v.ServicePrincipalType == applicationType && v.AppOwnerOrganizationID != nil
}

// ---- the answer ----

// vendorAnswer is the vendor door's answer, with the owners declared, one
// a line: who can sign in as its application, from the one way in this
// tenant holds of it, the credentials on its application object, as one
// grant. Its document is the vendor as the bundle writes it, and its grant
// is that service principal's, placed with the tenant its application is
// registered in, or with anyone where that is not read.
func (d AzureDoor) vendorAnswer(owners []byte) AzureAnswer {
	v := d.Vendor
	a := Answer{V: azureVersion, Grants: []Grant{}}
	declared := ring.ReadDeclarations(string(owners))
	if declared.Overrun != nil {
		return AzureAnswer{Answer: Answer{V: azureVersion, Error: overrunWords(*declared.Overrun), Grants: []Grant{}, beyondABound: true}, Dialect: azureDialect}
	}
	raw := d.Document
	lay := layout{newlines: newlinesIn(raw)}
	a.Document = &Document{
		Bytes: len(raw), Lines: lines(raw), SHA256: digest(raw), Version: "", Anomalies: []Note{},
		Statements: []Statement{{Index: 0, Sid: d.AppID, Offset: 0, Length: len(raw), FirstLine: 1, LastLine: lay.line(len(raw) - 1), SHA256: digest(raw)}},
	}
	p := placed{number: 1, placement: v.placement(), mine: ownership{declared: declared.Owners}}
	g := Grant{
		Number: 1, Statement: 0, Sid: d.AppID, Effect: "Allow", Exact: false, Top: true, Admits: "{}",
		Terms: [][]Claim{{}}, Notes: []Note{{Number: 1, Kind: "caveat", Message: withoutControls(plain(v.unreadWords())), Source: v.unreadSource()}},
	}
	g.Spans = stripped(v.grantWords())
	g.Sentence = plain(g.Spans)
	g.Caption = v.captionWords()
	g.Placement, g.PlacementState, g.Populations = p.landed()
	who := sentence(v.whoWords())
	g.Populations[0].Way = &Way{
		Principal: []Leaf{},
		Who:       who,
		How:       sentence(v.howWords(a.Document.Statements[0])),
		Fix: unproven(checkPrincipal, spans(Span{Text: "this way in is through the credentials on this application's application object, in the tenant it is registered in, which no change in this tenant reaches; " +
			"what removing its service principal, or what it was granted here, would leave is not modelled."})),
	}
	a.Grants = append(a.Grants, g)
	for place := ring.Anyone; place <= ring.People; place++ {
		r := rowOf(place, []placed{p})
		row := r.doorAnswer(vendorApplication)
		if len(r.grants) > 0 {
			row.Sentence, row.Spans = who.Sentence, who.Spans
			row.Questions = nil
		}
		a.Rings = append(a.Rings, row)
	}
	a.Headline = sentence(v.headlineWords())
	a.Declarations = declarationsOf(declared, []placed{p})
	// No bound is named: the one an application's door names, Conditional
	// Access for workload identities, does not cover a vendor's: "Microsoft
	// and third-party SaaS applications, including multitenant apps, are not
	// covered by these policies"
	// (https://learn.microsoft.com/en-us/entra/identity/conditional-access/workload-identity,
	// read 2026-10-10).
	return AzureAnswer{Answer: a, Dialect: azureDialect}
}

// placement is where the vendor's one grant lands: with the tenant its
// application is registered in, a named outsider, exactly, where Graph
// says it is an application's and names that tenant, which decides who
// holds the credentials; and with anyone, not known, otherwise.
func (v *AzureVendor) placement() ring.Placement {
	if v.placedElsewhere() {
		// The tenant is named by its ID, which no Microsoft sentence read
		// calls one that is never given to another, so it is recyclable;
		// and the declaration grammar has no form for an Entra tenant, so
		// it cannot be declared, and the row asks nothing.
		owner := ring.Owner{Scope: ring.ScopeTenant, Kind: ring.KindID, Value: *v.AppOwnerOrganizationID, Recyclable: true}
		return ring.Placement{
			Outcome: ring.Placed, Places: []ring.Place{ring.Outsider}, State: ring.StateExact, Owners: []ring.Owner{owner},
			Populations: []ring.Population{{Place: ring.Outsider, State: ring.StateExact, Basis: ring.ControlledTenant, Owners: []ring.Owner{owner}}},
		}
	}
	return ring.Placement{
		Outcome: ring.Placed, Places: []ring.Place{ring.Anyone}, State: ring.StateUnknown,
		Populations: []ring.Population{{Place: ring.Anyone, State: ring.StateUnknown, Basis: ring.PrincipalNotModelled}},
	}
}

// tenantSpan is the tenant the vendor's application is registered in.
func (v *AzureVendor) tenantSpan() Span {
	return Span{Text: "tenant " + *v.AppOwnerOrganizationID, Mark: "exact"}
}

// unreadWords is why who holds the vendor's credentials is not known: the
// tenant that holds them is never read from here, or the principal is not
// known to be an application's of a tenant Graph names.
func (v *AzureVendor) unreadWords() []Span {
	switch {
	case v.placedElsewhere():
		return spans(Span{Text: "the credentials of this application are on its application object in "}, v.tenantSpan(), Span{Text: ", which "}, Span{Text: "no read of this tenant reaches", Mark: "unknown"})
	case v.ServicePrincipalType == nil:
		return spans(Span{Text: "Microsoft Graph gives no "}, Span{Text: "servicePrincipalType", Mark: "code"}, Span{Text: " for this service principal, so "}, Span{Text: "where its credentials are is not known", Mark: "unknown"})
	case *v.ServicePrincipalType != applicationType:
		return spans(Span{Text: "its "}, Span{Text: "servicePrincipalType", Mark: "code"}, Span{Text: " is "}, Span{Text: plainOrQuoted(*v.ServicePrincipalType), Mark: "code"}, Span{Text: ", which is not "},
			Span{Text: applicationType, Mark: "code"}, Span{Text: " as Microsoft writes it, so "}, Span{Text: "where its credentials are is not known", Mark: "unknown"})
	}
	return spans(Span{Text: "Microsoft Graph gives no "}, Span{Text: "appOwnerOrganizationId", Mark: "code"}, Span{Text: " for this service principal, so "}, Span{Text: "the tenant that holds its credentials is not known", Mark: "unknown"})
}

// unreadSource is the member of the vendor's document that leaves its
// credentials unread: the tenant it names, or the type or the tenant it
// does not.
func (v *AzureVendor) unreadSource() string {
	if v.ServicePrincipalType == nil || *v.ServicePrincipalType != applicationType {
		return "servicePrincipalType"
	}
	return "appOwnerOrganizationId"
}

// grantWords is the sentence of the vendor's one grant.
func (v *AzureVendor) grantWords() []Span {
	if v.placedElsewhere() {
		return spans(Span{Text: "This application admits whoever holds the credentials on its application object in "}, v.tenantSpan(), Span{Text: ": "}, Span{Text: "who that is is never readable from this tenant", Mark: "unknown"}, Span{Text: "."})
	}
	return append(append(spans(Span{Text: "Who this application admits is not known", Mark: "unknown"}, Span{Text: ": "}), v.unreadWords()...), Span{Text: "."})
}

// captionWords is the line under the grant's sentence: that who holds the
// credentials is not computed, and why. Only the credentials of an
// application registered in another tenant are out of this tenant's reach;
// those of a principal not placed may be held in this one.
func (v *AzureVendor) captionWords() string {
	if v.placedElsewhere() {
		return "Who holds the credentials of an application is not computed here: no read of this tenant reaches them."
	}
	return "Who holds this service principal's credentials, and where they are, is not computed here."
}

// whoWords is the vendor's population as its row names it.
func (v *AzureVendor) whoWords() []Span {
	if v.placedElsewhere() {
		return spans(capitalisedSpan(v.tenantSpan()), Span{Text: ", where this application is registered, can sign in as it through the credentials on its application object there, and cannot be declared as yours; "},
			Span{Text: "who in that tenant holds them is never readable from this one", Mark: "unknown"}, Span{Text: "."})
	}
	return append(append(spans(Span{Text: "Anyone", Mark: "unknown"}, Span{Text: " could sign in as this application: "}), v.unreadWords()...), Span{Text: "."})
}

// capitalisedSpan is a span that opens a sentence.
func capitalisedSpan(s Span) Span {
	s.Text = capitalised(s.Text)
	return s
}

// howWords is how the vendor's service principal lets its population in:
// what it names, at the lines it is written on.
func (v *AzureVendor) howWords(st Statement) []Span {
	s := spans(Span{Text: "The service principal, " + lineSpan(st.FirstLine, st.LastLine) + ", "})
	if !v.placedElsewhere() {
		return append(append(s, Span{Text: "is not placed by a tenant: "}), append(v.unreadWords(), Span{Text: "."})...)
	}
	return append(s, spans(Span{Text: "names "}, v.tenantSpan(), Span{Text: " in "}, Span{Text: "appOwnerOrganizationId", Mark: "code"}, Span{Text: " and the type "}, Span{Text: applicationType, Mark: "code"},
		Span{Text: " in "}, Span{Text: "servicePrincipalType", Mark: "code"}, Span{Text: ", so its credentials are on the one application object of its application, in that tenant."})...)
}

// headlineWords is the sentence the vendor's answer opens on.
func (v *AzureVendor) headlineWords() []Span {
	if v.placedElsewhere() {
		return spans(Span{Text: "A named outsider", Mark: "exact"}, Span{Text: ", "}, v.tenantSpan(), Span{Text: ", can sign in as this application through the credentials on its application object there; "},
			Span{Text: "who in that tenant holds them is never readable from this one", Mark: "unknown"}, Span{Text: "."})
	}
	return append(append(spans(Span{Text: "Anyone", Mark: "unknown"}, Span{Text: " could sign in as this application: "}), v.unreadWords()...), Span{Text: "."})
}

// ---- the reach ----

// vendorReach is what the vendor can do in this tenant, and what of it was
// not read, one sentence a line: who it is; its application permissions;
// its delegated permission grants, for every user and user by user; what it
// opens as another tenant's agentIdentityBlueprint, where it is one or may
// be; and what of its reach no read here reaches.
func (b *AzureBundle) vendorReach(d AzureDoor, resources map[string]*resourceRead) []Sentence {
	v := d.Vendor
	out := []Sentence{*sentence(d.vendorIdentityWords())}
	out = append(out, *sentence(v.assignmentWords(resources)))
	for _, s := range v.grantSentences(resources) {
		out = append(out, *sentence(s))
	}
	out = append(out, b.vendorBlueprintReach(d)...)
	out = append(out, *sentence(spans(Span{Text: "Not read", Mark: "unknown"},
		Span{Text: ": the Azure role assignments this service principal holds, the Microsoft Entra directory roles it holds and the groups it is a member of, each of which can give it more in this tenant; and the "},
		Span{Text: "keyCredentials", Mark: "code"}, Span{Text: " and "}, Span{Text: "passwordCredentials", Mark: "code"},
		Span{Text: " of the service principal itself, credentials held in this tenant, which are a door of their own and are not answered here."})))
	return out
}

// vendorIdentityWords says whose application the door is: its name and
// appId, the tenant it is registered in, its type where it is not an
// application's, and its verified publisher.
func (d AzureDoor) vendorIdentityWords() []Span {
	v := d.Vendor
	s := spans(Span{Text: "This service principal is of the application " + quote(d.Name) + " ("}, Span{Text: "appId", Mark: "code"}, Span{Text: " "}, Span{Text: d.AppID, Mark: "code"}, Span{Text: ")"})
	switch {
	case v.ServicePrincipalType == nil:
		s = append(s, spans(Span{Text: ", of "}, Span{Text: "no servicePrincipalType Microsoft Graph gives", Mark: "unknown"})...)
	case *v.ServicePrincipalType != applicationType:
		s = append(s, spans(Span{Text: ", of the "}, Span{Text: "servicePrincipalType", Mark: "code"}, Span{Text: " "}, Span{Text: plainOrQuoted(*v.ServicePrincipalType), Mark: "code"})...)
	}
	if v.AppOwnerOrganizationID != nil {
		s = append(s, spans(Span{Text: ", registered in "}, v.tenantSpan())...)
	} else {
		s = append(s, spans(Span{Text: ", registered in "}, Span{Text: "a tenant Microsoft Graph does not name", Mark: "unknown"})...)
	}
	p := v.VerifiedPublisher
	switch {
	case p == nil:
		s = append(s, spans(Span{Text: "; "}, Span{Text: "whether it has a verified publisher was not given", Mark: "unknown"}, Span{Text: ": Microsoft Graph wrote no "}, Span{Text: "verifiedPublisher", Mark: "code"}, Span{Text: " for it"})...)
	case p.VerifiedPublisherID == nil || *p.VerifiedPublisherID == "":
		s = append(s, spans(Span{Text: "; it has "}, Span{Text: "no verified publisher", Mark: "exact"}, Span{Text: ": Microsoft Graph names none"})...)
	case p.DisplayName == nil:
		s = append(s, spans(Span{Text: "; its verified publisher has the "}, Span{Text: "verifiedPublisherId", Mark: "code"}, Span{Text: " "}, Span{Text: plainOrQuoted(*p.VerifiedPublisherID), Mark: "code"}, Span{Text: ", and Microsoft Graph gives no name for it"})...)
	default:
		s = append(s, spans(Span{Text: "; its verified publisher is " + quote(*p.DisplayName) + " ("}, Span{Text: "verifiedPublisherId", Mark: "code"}, Span{Text: " "}, Span{Text: plainOrQuoted(*p.VerifiedPublisherID), Mark: "code"}, Span{Text: ")"})...)
	}
	return append(s, Span{Text: "."})
}

// assignmentWords says the vendor's application permissions, grouped by
// the resource each is on: what it can do with no user present, or that
// the list was not read whole, and why.
func (v *AzureVendor) assignmentWords(resources map[string]*resourceRead) []Span {
	l := v.assignmentsListed
	if l.status == listRefused || l.status == listPartial && len(v.assignments) == 0 {
		lead := "they were not read"
		if l.status == listPartial {
			lead = "they were not read whole"
		}
		return append(append(spans(Span{Text: "Its application permissions are "}, Span{Text: "not known", Mark: "unknown"}, Span{Text: ": "}), l.why(lead)...), Span{Text: "."})
	}
	if len(v.assignments) == 0 {
		return spans(Span{Text: "With no user present, it holds "}, Span{Text: "no application permission", Mark: "exact"}, Span{Text: " in this tenant: Microsoft Graph lists no app role assignment of it."})
	}
	s := spans(Span{Text: "With no user present, it can act in this tenant with these application permissions"})
	if !l.whole() {
		s = spans(Span{Text: "With no user present, it can act in this tenant with "}, Span{Text: "at least", Mark: "unknown"}, Span{Text: " these application permissions"})
	}
	s = append(s, Span{Text: ": "})
	for i, on := range eachResource(v.assignments, func(a vendorAssignment) string { return a.resourceID }) {
		if i > 0 {
			s = append(s, Span{Text: "; "})
		}
		r := resources[foldASCII(on.id)]
		s = append(append(append(s, Span{Text: "on "}), resourcePrincipalWords(on.id, r)...), Span{Text: ", "})
		roles := make([][]Span, len(on.items))
		for i, a := range on.items {
			roles[i] = roleWords(a, r)
		}
		// Two roles are one where their words are one as written, not as
		// printed, which names a hidden character and a control alike.
		slices.SortFunc(roles, func(x, y []Span) int {
			return cmp.Or(strings.Compare(plain(x), plain(y)), strings.Compare(asWritten(x), asWritten(y)))
		})
		roles = slices.CompactFunc(roles, func(x, y []Span) bool { return asWritten(x) == asWritten(y) })
		s = append(s, joined(roles)...)
	}
	if !l.whole() {
		s = append(append(s, Span{Text: "; "}), l.why("not every one was read")...)
	}
	return append(s, Span{Text: "."})
}

// asWritten is a run of spans as text, each character as it is.
func asWritten(s []Span) string {
	var b strings.Builder
	for _, span := range s {
		b.WriteString(span.Text)
	}
	return b.String()
}

// onResource is one resource's ID and what a vendor holds on it.
type onResource[T any] struct {
	id    string
	items []T
}

// eachResource is the items by the resource each is on, its ID in any ASCII
// case, in the order of the IDs, so that a resource is named once for all
// of them: named for each, what is said would grow with the items times the
// resource's name.
func eachResource[T any](items []T, resourceID func(T) string) []onResource[T] {
	at := map[string]int{}
	var out []onResource[T]
	for _, item := range items {
		id := resourceID(item)
		i, ok := at[foldASCII(id)]
		if !ok {
			i = len(out)
			at[foldASCII(id)] = i
			out = append(out, onResource[T]{id: id})
		}
		out[i].id = min(out[i].id, id)
		out[i].items = append(out[i].items, item)
	}
	slices.SortFunc(out, func(x, y onResource[T]) int { return strings.Compare(x.id, y.id) })
	return out
}

// roleWords names one application permission: its app role's value, where
// the resource was read and gives one, and its ID otherwise, with why it is
// not named.
func roleWords(a vendorAssignment, r *resourceRead) []Span {
	id := Span{Text: a.appRoleID, Mark: "code"}
	switch {
	case r == nil || r.status == listRefused:
		return spans(Span{Text: "the app role "}, id)
	case r.roles[foldASCII(a.appRoleID)] != nil && printable(*r.roles[foldASCII(a.appRoleID)]):
		value, cut := cutText(*r.roles[foldASCII(a.appRoleID)])
		if cut {
			// Two values alike as far as they are kept are two roles, so
			// the role is named by its ID too.
			return spans(Span{Text: "the app role "}, id, Span{Text: ", whose value opens " + quote(value) + cutInBundle})
		}
		return spans(Span{Text: plainOrQuoted(value), Mark: "code"})
	case r.roles[foldASCII(a.appRoleID)] != nil:
		// A value of nothing printable would be said as nothing, and two
		// such roles as one: the role is named by its ID instead.
		return spans(Span{Text: "the app role "}, id, Span{Text: ", whose value holds nothing printable"})
	case r.hasRole(a.appRoleID):
		return spans(Span{Text: "the app role "}, id, Span{Text: ", which has no value"})
	case equalFoldASCII(a.appRoleID, defaultAppRole):
		return spans(Span{Text: "the default app role "}, id, Span{Text: ", which Microsoft says signals an assignment "}, Span{Text: "without any specific app roles", Mark: "code"})
	case r.status == listPartial:
		return spans(Span{Text: "the app role "}, id, Span{Text: ", "}, Span{Text: "not among the app roles read", Mark: "unknown"})
	}
	return spans(Span{Text: "the app role "}, id, Span{Text: ", "}, Span{Text: "which the resource's app roles do not name", Mark: "unknown"})
}

// hasRole reports whether the resource's app roles, as read, hold the role.
func (r *resourceRead) hasRole(id string) bool {
	_, ok := r.roles[foldASCII(id)]
	return ok
}

// resourcePrincipalWords names the resource a permission is on: by its name and ID
// where it was read, and by its ID, with why its roles are not named,
// where it was not.
func resourcePrincipalWords(id string, r *resourceRead) []Span {
	switch {
	case r == nil:
		return spans(Span{Text: id, Mark: "code"}, Span{Text: " ("}, Span{Text: "a service principal this bundle does not hold", Mark: "unknown"}, Span{Text: ")"})
	case r.status == listRefused:
		// Why it was not read is said once, among the service principals'
		// sentences, however many permissions name it.
		return spans(Span{Text: id, Mark: "code"}, Span{Text: " ("}, Span{Text: "a service principal that was not read", Mark: "unknown"}, Span{Text: ")"})
	case r.displayName == nil:
		return spans(Span{Text: id, Mark: "code"})
	}
	return spans(Span{Text: nameUpTo(*r.displayName) + " ("}, Span{Text: id, Mark: "code"}, Span{Text: ")"})
}

// joined is a list of phrases said as one: "a", "a and b", "a, b and c".
func joined(items [][]Span) []Span {
	var s []Span
	for i, item := range items {
		switch {
		case i > 0 && i == len(items)-1:
			s = append(s, Span{Text: " and "})
		case i > 0:
			s = append(s, Span{Text: ", "})
		}
		s = append(s, item...)
	}
	return s
}

// grantSentences says the vendor's delegated permission grants: the scopes
// it holds for every user, those it holds user by user, with how many
// users each set of scopes was granted for, and those of a consentType the
// engine does not read; or that the list was not read whole, and why.
func (v *AzureVendor) grantSentences(resources map[string]*resourceRead) [][]Span {
	l := v.grantsListed
	if l.status == listRefused || l.status == listPartial && len(v.grants) == 0 {
		lead := "they were not read"
		if l.status == listPartial {
			lead = "they were not read whole"
		}
		return [][]Span{append(append(spans(Span{Text: "Its delegated permission grants are "}, Span{Text: "not known", Mark: "unknown"}, Span{Text: ": "}), l.why(lead)...), Span{Text: "."})}
	}
	var all, users, other []vendorGrant
	for _, g := range v.grants {
		switch g.consentType {
		case consentAll:
			all = append(all, g)
		case consentUser:
			users = append(users, g)
		default:
			other = append(other, g)
		}
	}
	var out [][]Span
	switch {
	case len(all) > 0:
		lead := spans(Span{Text: "With any user of this tenant signed in to it, it holds these delegated scopes, granted for every user: "})
		if !l.whole() {
			lead = spans(Span{Text: "With any user of this tenant signed in to it, it holds "}, Span{Text: "at least", Mark: "unknown"}, Span{Text: " these delegated scopes, granted for every user: "})
		}
		out = append(out, append(append(lead, vendorGrantsWords(all, resources, false, true)...), Span{Text: "."}))
	case l.whole():
		out = append(out, spans(Span{Text: "It holds "}, Span{Text: "no delegated scope granted for every user", Mark: "exact"}, Span{Text: ": Microsoft Graph lists no grant of it whose "},
			Span{Text: "consentType", Mark: "code"}, Span{Text: " is "}, Span{Text: consentAll, Mark: "code"}, Span{Text: "."}))
	}
	switch {
	case len(users) > 0:
		lead := spans(Span{Text: "It is authorized to impersonate single users with these delegated scopes, one grant per user: "})
		if !l.whole() {
			lead = spans(Span{Text: "It is authorized to impersonate single users with "}, Span{Text: "at least", Mark: "unknown"}, Span{Text: " these delegated scopes, one grant per user: "})
		}
		s := append(lead, vendorGrantsWords(users, resources, true, l.whole())...)
		out = append(out, append(s, spans(Span{Text: "; "}, Span{Text: "who made each grant is not read", Mark: "unknown"},
			Span{Text: ": Microsoft says such grants \"can be created as a result of a user consenting an application's request to access an API, or created directly\"."})...))
	case l.whole():
		out = append(out, spans(Span{Text: "It holds "}, Span{Text: "no delegated scope granted user by user", Mark: "exact"}, Span{Text: ": Microsoft Graph lists no grant of it whose "},
			Span{Text: "consentType", Mark: "code"}, Span{Text: " is "}, Span{Text: consentUser, Mark: "code"}, Span{Text: "."}))
	}
	if len(other) > 0 {
		out = append(out, append(append(spans(Span{Text: "Microsoft Graph also lists grants of it "}, Span{Text: "of a consentType the engine does not read", Mark: "unknown"}, Span{Text: ": "}),
			otherGrantsWords(other, resources)...), Span{Text: "."}))
	}
	if !l.whole() {
		out = append(out, append(append(spans(Span{Text: "Not every delegated permission grant of it was read", Mark: "unknown"}, Span{Text: ": "}), l.why("they were not read whole")...), Span{Text: "."}))
	}
	return out
}

// vendorGrantsWords says grants of one consentType, by the resource each is on,
// in the order of the resources' IDs and then of the scopes: each scope as
// Graph wrote it and, for grants to single users, for how many users. The
// collector counts those users over the grants Graph gave, so where the
// list was not read whole a grant not read may be for further users, and
// the count is the least there are.
func vendorGrantsWords(grants []vendorGrant, resources map[string]*resourceRead, perUser, whole bool) []Span {
	var s []Span
	for i, on := range eachResource(grants, func(g vendorGrant) string { return g.resourceID }) {
		if i > 0 {
			s = append(s, Span{Text: "; "})
		}
		s = append(append(append(s, Span{Text: "on "}), resourcePrincipalWords(on.id, resources[foldASCII(on.id)])...), Span{Text: ", "})
		slices.SortFunc(on.items, func(x, y vendorGrant) int {
			return cmp.Or(strings.Compare(x.scope, y.scope), cmp.Compare(x.users, y.users))
		})
		scopes := make([][]Span, len(on.items))
		for i, g := range on.items {
			scopes[i] = []Span{scopeSpan(g.scope)}
			switch {
			case perUser && whole:
				scopes[i] = append(scopes[i], Span{Text: " for " + counted(g.users, "user")})
			case perUser:
				scopes[i] = append(scopes[i], Span{Text: " for "}, Span{Text: "at least", Mark: "unknown"}, Span{Text: " " + counted(g.users, "user")})
			}
		}
		s = append(s, joined(scopes)...)
	}
	return s
}

// otherGrantsWords says grants of a consentType the engine does not read,
// by the resource each is on, each with its consentType as written.
func otherGrantsWords(grants []vendorGrant, resources map[string]*resourceRead) []Span {
	var s []Span
	for i, on := range eachResource(grants, func(g vendorGrant) string { return g.resourceID }) {
		if i > 0 {
			s = append(s, Span{Text: "; "})
		}
		s = append(append(append(s, Span{Text: "on "}), resourcePrincipalWords(on.id, resources[foldASCII(on.id)])...), Span{Text: ", "})
		slices.SortFunc(on.items, func(x, y vendorGrant) int {
			return cmp.Or(strings.Compare(x.consentType, y.consentType), strings.Compare(x.scope, y.scope))
		})
		scopes := make([][]Span, len(on.items))
		for i, g := range on.items {
			scopes[i] = []Span{{Text: quote(g.consentType) + " with "}, scopeSpan(g.scope)}
		}
		s = append(s, joined(scopes)...)
	}
	return s
}

// printable is whether text holds anything but spaces: a control, like a
// hidden character, is named where it stands, so text of one holds
// something.
func printable(text string) bool { return strings.TrimSpace(withoutControls(text)) != "" }

// scopeSpan is a grant's scope as Graph wrote it, "A space-separated list
// of the claim values for delegated permissions", or that it names none,
// as a scope of nothing printable does.
func scopeSpan(scope string) Span {
	if !printable(scope) {
		return Span{Text: "no scope", Mark: "exact"}
	}
	return Span{Text: plainOrQuoted(scope), Mark: "code"}
}

// plainOrQuoted is another organisation's word as it is written where it is
// one plain token, as the values and scopes Microsoft publishes are, and
// quoted otherwise, so that a sentence in it is never read as ours: a token
// is plain where it is ASCII letters, digits, dots, hyphens, underscores,
// colons and slashes alone.
func plainOrQuoted(word string) string {
	for i := range len(word) {
		if c := word[i]; !inID(c) && c != '.' && c != ':' && c != '/' {
			return quote(word)
		}
	}
	return word
}

// vendorBlueprintReach is what the vendor's credentials also open as
// another tenant's agentIdentityBlueprint: where the bundle says it is
// one, the agentIdentity objects it created here, listed or said not to
// be, and their agentUser accounts; and, where Graph's list of
// agentIdentity objects was not read whole and nothing says it is one,
// that whether it created any here was not read.
func (b *AzureBundle) vendorBlueprintReach(d AzureDoor) []Sentence {
	v := d.Vendor
	if d.AgentIdentities == nil {
		if b.agentIdentities.whole() {
			return nil
		}
		s := spans(Span{Text: "Whether this service principal is of another tenant's "}, Span{Text: "agentIdentityBlueprint", Mark: "code"}, Span{Text: " that created "},
			Span{Text: "agentIdentity", Mark: "code"}, Span{Text: " objects in this tenant "}, Span{Text: "was not read", Mark: "unknown"},
			Span{Text: ": " + identitiesWhy + "; if it is, whoever holds its credentials can also obtain tokens as each."})
		return []Sentence{*sentence(s)}
	}
	var how []string
	if v.odataType != nil && equalFoldASCII(*v.odataType, blueprintPrincipalType) {
		how = append(how, "Microsoft Graph wrote the type agentIdentityBlueprintPrincipal on it")
	}
	if len(b.agentIdentities.byBlueprint[foldASCII(d.AppID)]) > 0 {
		how = append(how, "Microsoft Graph lists agentIdentity objects created from its appId")
	}
	return []Sentence{
		*sentence(spans(Span{Text: "This service principal is of another tenant's "}, Span{Text: "agentIdentityBlueprint", Mark: "code"}, Span{Text: ", as " + prose(how) +
			", so whoever holds its credentials can also obtain tokens as each "}, Span{Text: "agentIdentity", Mark: "code"}, Span{Text: " it created in this tenant."})),
		*sentence(b.createdHereWords(d)),
		*sentence(spans(Span{Text: "Through each "}, Span{Text: "agentIdentity", Mark: "code"}, Span{Text: ", its "}, Span{Text: "agentUser", Mark: "code"},
			Span{Text: " account too, where one was created, since it authenticates only with a token issued to that "}, Span{Text: "agentIdentity", Mark: "code"},
			Span{Text: "; "}, Span{Text: "agentUser objects are not read", Mark: "unknown"}, Span{Text: "."})),
	}
}

// ---- what the findings say of the list ----

// principalSentences is what the findings say of the tenant's service
// principals, and then of every agentIdentity created from a blueprint the
// bundle holds nowhere: those Graph listed, named, where its list was read
// whole, and that some may exist, and why, where it was not, which every
// door that needs that list refers to. Where the bundle holds any such
// agentIdentity, whole list or not, the list's "none" of the applications
// other organisations registered is not exact. Last, where an
// application's door says whether it is an agentIdentityBlueprint was not
// read, why the list of them was not read whole, once for every such door.
func (b *AzureBundle) principalSentences(l graphList, vendors int) []Sentence {
	doorless := b.doorlessBlueprints()
	unheld := b.unheldAgentIdentities(doorless)
	out := b.principalListSentences(l, vendors, len(unheld) > 0)
	if len(doorless) > 0 {
		out = append(out, *sentence(b.doorlessBlueprintWords(doorless)))
	}
	if s := b.unheldAgentIdentitySentence(unheld); s != nil {
		out = append(out, *s)
	}
	if b.blueprintsReferred {
		out = append(out, b.blueprintListSentence())
	}
	return out
}

// doorlessBlueprints is every agentIdentityBlueprint Graph's list names
// that is no door here by its object ID or its appId, in any ASCII case, in
// the order of their IDs byte for byte: the list names a blueprint and
// holds no credential of it, so where its application was not given to the
// bundle nothing answers who can sign in as it.
func (b *AzureBundle) doorlessBlueprints() []blueprintItem {
	held := map[string]bool{}
	for _, d := range b.Doors {
		held[foldASCII(d.ID)], held[foldASCII(d.AppID)] = true, true
	}
	var out []blueprintItem
	for _, item := range b.blueprints.items {
		if !held[foldASCII(item.id)] && !held[foldASCII(item.appID)] {
			out = append(out, item)
		}
	}
	slices.SortFunc(out, func(x, y blueprintItem) int { return strings.Compare(x.id, y.id) })
	return out
}

// doorlessBlueprintWords names the blueprints no door answers, each with
// the agentIdentity objects it created in this tenant, or none, where
// Graph's list of them was read whole, and as not listed otherwise.
func (b *AzureBundle) doorlessBlueprintWords(doorless []blueprintItem) []Span {
	n := len(doorless)
	s := spans(Span{Text: "Microsoft Graph lists " + strconv.Itoa(n) + " "}, Span{Text: "agentIdentityBlueprint", Mark: "code"},
		Span{Text: verbFor(n, "", " objects") + " this bundle holds as no application, so no door here answers who can sign in as " + verbFor(n, "it", "them") + ", and "},
		Span{Text: "who can is not known", Mark: "unknown"}, Span{Text: ": "})
	for i, item := range doorless {
		if i > 0 {
			s = append(s, Span{Text: "; "})
		}
		s = append(s, spans(Span{Text: item.id, Mark: "code"}, Span{Text: " (whose appId is "}, Span{Text: item.appID, Mark: "code"}, Span{Text: "), "})...)
		ids := slices.Sorted(slices.Values(b.agentIdentities.byBlueprint[foldASCII(item.appID)]))
		switch {
		case !b.agentIdentities.whole():
			s = append(s, spans(Span{Text: "whose "}, Span{Text: "agentIdentity", Mark: "code"}, Span{Text: " objects in this tenant are "}, Span{Text: "not listed", Mark: "unknown"}, Span{Text: ": " + identitiesWhy})...)
		case len(ids) == 0:
			s = append(s, spans(Span{Text: "which created "}, Span{Text: "none in this tenant", Mark: "exact"}, Span{Text: " of those Microsoft Graph listed"})...)
		default:
			s = append(s, Span{Text: "which created " + prose(ids) + " in this tenant"})
		}
	}
	return append(s, spans(Span{Text: "; whoever can sign in as one can also obtain tokens as each "}, Span{Text: "agentIdentity", Mark: "code"},
		Span{Text: " it created: Microsoft says the blueprint holds the credentials it acquires their tokens with, and that they hold none of their own."})...)
}

// unheldAgentIdentities is every agentIdentity Graph's list names whose
// blueprint's appId, in any ASCII case, is no door's appId here (an
// application's, a blueprint's or a vendor's; a managed identity's door
// has none) and no doorless blueprint's, which is named with those it
// created, in the order of their IDs byte for byte. Whoever holds that
// blueprint's credentials can obtain tokens as it, and no door of the
// bundle answers who that is.
func (b *AzureBundle) unheldAgentIdentities(doorless []blueprintItem) []agentIdentityItem {
	held := map[string]bool{}
	for _, item := range doorless {
		held[foldASCII(item.appID)] = true
	}
	for _, d := range b.Doors {
		held[foldASCII(d.AppID)] = true
	}
	var out []agentIdentityItem
	for _, item := range b.agentIdentities.items {
		if !held[foldASCII(item.blueprintAppID)] {
			out = append(out, item)
		}
	}
	slices.SortFunc(out, func(x, y agentIdentityItem) int { return strings.Compare(x.id, y.id) })
	return out
}

// unheldAgentIdentitySentence names the agentIdentity objects of a
// blueprint the bundle holds nowhere, where Graph's list of them was read
// whole and names any, or says some may exist, with why, where it was not;
// a list read whole that names none says nothing more. A blueprint holds
// the credentials each agentIdentity it created acquires its tokens with,
// in the words blueprintReach quotes.
func (b *AzureBundle) unheldAgentIdentitySentence(unheld []agentIdentityItem) *Sentence {
	const nowhere = "a blueprint this bundle holds as no application, no agentIdentityBlueprint and no vendor's service principal"
	if !b.agentIdentities.whole() {
		s := spans(Span{Text: "Whether any "}, Span{Text: "agentIdentity", Mark: "code"}, Span{Text: " of this tenant was created from " + nowhere + " "}, Span{Text: "was not read", Mark: "unknown"}, Span{Text: ": "})
		s = append(s, b.agentIdentities.notWholeWords("agentIdentity objects")...)
		return sentence(append(s, spans(Span{Text: "; whoever holds such a blueprint's credentials can also obtain tokens as each "}, Span{Text: "agentIdentity", Mark: "code"}, Span{Text: " it created."})...))
	}
	if len(unheld) == 0 {
		return nil
	}
	named := make([]string, len(unheld))
	for i, item := range unheld {
		named[i] = item.id + " (from the blueprint whose appId is " + item.blueprintAppID + ")"
	}
	return sentence(spans(Span{Text: "Microsoft Graph lists " + verbFor(len(unheld), "1 ", strconv.Itoa(len(unheld))+" ")}, Span{Text: "agentIdentity", Mark: "code"},
		Span{Text: verbFor(len(unheld), "", " objects") + " created in this tenant from " + nowhere + ": " + prose(named) + "; each such blueprint was not read here, so "},
		Span{Text: "who holds its credentials is not known", Mark: "unknown"}, Span{Text: ", and whoever does can also obtain tokens as each "}, Span{Text: "agentIdentity", Mark: "code"},
		Span{Text: " it created: Microsoft says the blueprint holds the credentials it acquires their tokens with, and that they hold none of their own."}))
}

// principalListSentences is what the findings say of the list of service
// principals: whether the vendors' applications are known whole, from the
// list, and, where any was listed, how many principals of Microsoft's own
// applications and of every other kind Graph listed and the collector
// counted. Its "none" is exact only when no agentIdentity the bundle holds
// is of a blueprint held nowhere here, which may be another organisation's.
func (b *AzureBundle) principalListSentences(l graphList, vendors int, unheld bool) []Sentence {
	var out []Sentence
	n := strconv.Itoa(vendors)
	switch {
	case !l.present:
		return append(out, *sentence(spans(Span{Text: "Which applications other organisations registered in this tenant "}, Span{Text: "was not read", Mark: "unknown"},
			Span{Text: ": this bundle holds no list of service principals, so what any of them can do here is not known either."})))
	case l.status == listRefused:
		return append(out, *sentence(append(append(spans(Span{Text: "Which applications other organisations registered in this tenant "}, Span{Text: "is not known", Mark: "unknown"}, Span{Text: ": "}),
			becauseOf("Microsoft Graph's list of service principals was refused", l.refused, l.limits)...), Span{Text: "."})))
	case l.status == listPartial:
		gave := verbFor(vendors, "the 1 vendor's service principal it gave is answered as a door", "the "+n+" vendors' service principals it gave are each answered as a door")
		if vendors == 0 {
			gave = "it gave no vendor's service principal, so none is answered as a door here"
		}
		out = append(out, *sentence(append(append(spans(Span{Text: "The applications other organisations registered in this tenant "}, Span{Text: "are not known whole", Mark: "unknown"}, Span{Text: ": "}),
			becauseOf("Microsoft Graph's list of service principals was not read whole", l.refused, l.limits)...), Span{Text: "; " + gave + "."})))
	case vendors == 0:
		none := Span{Text: "none of them is of an application another organisation registered", Mark: "exact"}
		if unheld {
			none.Mark = ""
		}
		out = append(out, *sentence(spans(Span{Text: "Microsoft Graph's list of service principals was read whole, and "}, none, Span{Text: "."})))
	default:
		out = append(out, *sentence(spans(Span{Text: "Microsoft Graph's list of service principals was read whole, and " + n + " of them " +
			verbFor(vendors, "is of an application another organisation registered, or one the engine cannot place, answered as a door.",
				"are of applications other organisations registered, or ones the engine cannot place, each answered as a door.")})))
	}
	c := b.ServicePrincipals.Counted
	microsoft := spans(Span{Text: "Of the service principals Microsoft Graph listed, none is of an application registered in Microsoft's services tenant."})
	if c.Microsoft > 0 {
		microsoft = spans(Span{Text: "Of the service principals Microsoft Graph listed, " + strconv.Itoa(c.Microsoft) + " " +
			verbFor(c.Microsoft, "is of an application registered in Microsoft's services tenant and is", "are of applications registered in Microsoft's services tenant and are") +
			" counted, not answered one by one: Microsoft says " + quote(microsoftServicesWords) + ", so each one's application, and the credentials on it, are Microsoft's; "},
			Span{Text: "what each can do here, and any credential it holds in this tenant, were not read", Mark: "unknown"}, Span{Text: "."})
	}
	others := c.ThisTenant + c.ManagedIdentity + c.Legacy + c.ServiceIdentity + c.SocialIdp
	if others == 0 {
		return append(out, *sentence(microsoft), *sentence(spans(Span{Text: "Of the service principals Microsoft Graph listed, no other is counted: none is of an application registered in this tenant, and none of the type "},
			Span{Text: "ManagedIdentity", Mark: "code"}, Span{Text: ", "}, Span{Text: "Legacy", Mark: "code"}, Span{Text: ", "}, Span{Text: "ServiceIdentity", Mark: "code"}, Span{Text: " or "}, Span{Text: "SocialIdp", Mark: "code"}, Span{Text: "."})))
	}
	// This tenant's own applications are the bundle's application doors
	// only as far as its list of them was read: one the list did not give
	// is answered nowhere.
	lead := "Of the service principals Microsoft Graph listed, " + strconv.Itoa(others) + " more " + verbFor(others, "is", "are") + " counted by kind and not answered as vendors' doors: " +
		strconv.Itoa(c.ThisTenant) + " of applications registered in this tenant, whose applications are "
	types := strconv.Itoa(c.ManagedIdentity) + " of the type "
	kinds := []Span{{Text: lead + "this bundle's application doors, " + types}}
	if b.Applications != listRead {
		read := "was not read whole"
		if b.Applications == listRefused {
			read = "was refused"
		}
		kinds = []Span{{Text: lead + "answered as doors only where this bundle's list of applications holds them, and that list "}, {Text: read, Mark: "unknown"}, {Text: ", " + types}}
	}
	kinds = append(kinds, Span{Text: "ManagedIdentity", Mark: "code"}, Span{Text: ", " + strconv.Itoa(c.Legacy) + " "}, Span{Text: "Legacy", Mark: "code"},
		Span{Text: ", " + strconv.Itoa(c.ServiceIdentity) + " "}, Span{Text: "ServiceIdentity", Mark: "code"}, Span{Text: " and " + strconv.Itoa(c.SocialIdp) + " "}, Span{Text: "SocialIdp", Mark: "code"},
		Span{Text: "; "}, Span{Text: "any credential they hold in this tenant was not read", Mark: "unknown"}, Span{Text: "."})
	return append(out, *sentence(microsoft), *sentence(kinds))
}

// ServicePrincipalsText is what the command prints of the tenant's service
// principals, after every door: each sentence on a line of its own, in the
// colours its marks earn.
func (b AzureBundle) ServicePrincipalsText(o Options) string {
	t := &text{colour: o.Colour}
	for _, s := range b.ServicePrincipals.Sentences {
		t.line(t.paint(s.Spans))
	}
	return t.String()
}

// servicePrincipals writes what the findings say of the tenant's service
// principals.
func (e *encoder) servicePrincipals(s AzureServicePrincipals) {
	e.key("service_principals")
	saved := e.begin()
	e.str("status", s.Status)
	e.key("counted")
	if c := s.Counted; c == nil {
		e.null()
	} else {
		inner := e.begin()
		e.num("this_tenant", c.ThisTenant)
		e.num("microsoft", c.Microsoft)
		e.num("managed_identity", c.ManagedIdentity)
		e.num("legacy", c.Legacy)
		e.num("service_identity", c.ServiceIdentity)
		e.num("social_idp", c.SocialIdp)
		e.end(inner)
	}
	e.sentences("sentences", s.Sentences)
	e.end(saved)
}

// sentences writes a list of sentences, each its text and its spans.
func (e *encoder) sentences(name string, said []Sentence) {
	e.key(name)
	e.b = append(e.b, '[')
	for i, s := range said {
		e.comma(i)
		inner := e.begin()
		e.str("sentence", s.Sentence)
		e.spans("spans", s.Spans)
		e.end(inner)
	}
	e.b = append(e.b, ']')
}

// vendor writes what the findings say of a vendor's door before its
// document's digest: the tenant, the type and the verified publisher Graph
// gives, and the statuses of its two lists.
func (e *encoder) vendor(v *AzureVendor) {
	e.optional("appOwnerOrganizationId", v.AppOwnerOrganizationID)
	e.optional("servicePrincipalType", v.ServicePrincipalType)
	e.key("verifiedPublisher")
	if p := v.VerifiedPublisher; p == nil {
		e.null()
	} else {
		inner := e.begin()
		e.optional("displayName", p.DisplayName)
		e.optional("verifiedPublisherId", p.VerifiedPublisherID)
		e.end(inner)
	}
	e.status("app_role_assignments", v.AppRoleAssignments)
	e.status("oauth2_permission_grants", v.PermissionGrants)
}

// vendorText is the vendor door's answer as a terminal shows it: what was
// read, the rings, and the one grant, its head, sentence and caption, its
// note, and where the service principal is written.
func (d AzureDoor) vendorText(a AzureAnswer, o Options) string {
	t := &text{colour: o.Colour, dialect: a.Dialect}
	if a.Error != "" {
		t.unreadDocument(a.Error, a.beyondABound)
		return t.String()
	}
	doc := a.Document
	t.line(strings.Join([]string{"read from an entra bundle as a vendor's service principal", counted(doc.Bytes, "byte"), counted(doc.Lines, "line")}, " · "))
	t.line("sha256 ", doc.SHA256)
	t.block()
	t.rings(a.Answer)
	for i := range a.Grants {
		g := &a.Grants[i]
		name := "service principal of appId " + withoutControls(g.Sid)
		t.line(strings.Join(append([]string{"grant " + strconv.Itoa(g.Number) + " of " + strconv.Itoa(len(a.Grants)), name, withoutControls(g.Effect)}, placedAt(g.Placement, g.PlacementState)...), " · "))
		t.line(t.paint(g.Spans))
		t.line(withoutControls(g.Caption))
		t.block()
		t.notes("notes", g.Notes)
		s := doc.Statements[g.Statement]
		t.line(strings.Join([]string{name, "offset " + strconv.Itoa(s.Offset), counted(s.Length, "byte"), lineSpan(s.FirstLine, s.LastLine), "sha256 " + s.SHA256}, " · "))
		t.block()
	}
	rendered := t.String()
	for strings.Contains(rendered, "\n\n\n") {
		rendered = strings.ReplaceAll(rendered, "\n\n\n", "\n\n")
	}
	return rendered
}

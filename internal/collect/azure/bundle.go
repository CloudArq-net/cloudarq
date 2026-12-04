package azure

import (
	"bytes"
	"encoding/json"
	"io"
	"time"
)

// Format names the bundle's shape. It is the AWS collector's envelope, told
// apart by Provider, so that an engine which reads only AWS's bundles refuses
// this one by its provider, in words, rather than misreading it.
const Format = "cloudarq.collect/v1"

// Provider is what an Azure bundle says it is.
const Provider = "azure"

// The statuses of a list the collector read. A list Microsoft answered in
// full is read; one it refused before answering anything is refused; one it
// answered in part, and then refused or the collector capped, is partial. A
// refused or partial list has a line in Refused or Limits naming it, so that
// a reader never takes a list it lacks for a list that is empty.
const (
	StatusRead    = "read"
	StatusRefused = "refused"
	StatusPartial = "partial"
)

// Where a door's credentials were read, which decides what a credential read
// there can show. Graph's beta and ARM's 2025-01-31-preview carry a flexible
// credential's claimsMatchingExpression; ARM's stable 2024-11-30 does not, so
// a flexible credential read there holds no subject and no expression, and
// the engine must say that it read it where the expression is not shown.
const (
	ReadAtGraphBeta  = "graph/beta"
	ReadAtARMPreview = "arm/2025-01-31-preview"
	ReadAtARMStable  = "arm/2024-11-30"
)

// Bundle is what one collection of one Entra tenant wrote: the tenant, the
// applications registered in it with their federated identity credentials,
// which of them Graph lists as agentIdentityBlueprint objects and the
// agentIdentity objects each of those created, the service principals of
// applications other organisations registered and what each may do here,
// the subscriptions ARM lists for the sign-in with their user-assigned
// managed identities and those identities' credentials and with the Azure
// Lighthouse delegations each holds, and everything Microsoft refused or
// the collector capped.
//
// Data Microsoft wrote keeps Microsoft's names (appId, displayName,
// subscriptionId); what the collector says about its own reading is in
// snake case (status, read_at, items, counted, users, and the names of the
// lists it read under a cast or built itself, agent_identity_blueprints,
// agent_identities, service_principals, vendors, app_role_assignments,
// oauth2_permission_grants, resource_principals, registration_definitions,
// registration_assignments, resource_groups and role_definitions, and the
// numbers it gives principals). Lists are never null: a list not read is
// an empty one with a status that says so.
//
// A collector before the one that reads service principals wrote neither
// service_principals nor resource_principals; a bundle without them says
// nothing of any other organisation's application in the tenant, and is
// never one that holds none.
type Bundle struct {
	Format             string              `json:"format"`
	Provider           string              `json:"provider"`
	Tenant             string              `json:"tenant"`
	CollectedAt        time.Time           `json:"collected_at"`
	Collector          string              `json:"collector"`
	Applications       Applications        `json:"applications"`
	Blueprints         Blueprints          `json:"agent_identity_blueprints"`
	AgentIdentities    AgentIdentities     `json:"agent_identities"`
	ServicePrincipals  ServicePrincipals   `json:"service_principals"`
	ResourcePrincipals []ResourcePrincipal `json:"resource_principals"`
	Subscriptions      Subscriptions       `json:"subscriptions"`
	Refused            []Refused           `json:"refused"`
	Limits             []string            `json:"limits"`
}

// Applications is the tenant's application registrations as Graph listed
// them, each with its credentials.
type Applications struct {
	Status string        `json:"status"`
	Items  []Application `json:"items"`
}

// Application is one application registration: the fields Graph returns
// under the collector's $select, and nothing else. Its client secrets and
// certificates are never asked for: a secret is a password, and the engine
// answers who gets in without one.
//
// ODataType is the @odata.type annotation Graph wrote on the application in
// its list, when it wrote one as a string, and is left out otherwise. Graph
// lists agentIdentityBlueprint objects among the applications and says
// they "are identified by the @odata.type property of
// #microsoft.graph.agentIdentityBlueprint"
// (https://learn.microsoft.com/en-us/graph/api/application-list?view=graph-rest-1.0,
// read 2026-10-10). An annotation is not a property $select can name, so
// the collector keeps it when it arrives and never asks for it; whether
// Graph writes it under $select is not settled by any page, and its
// absence says nothing.
type Application struct {
	ID             string      `json:"id"`
	AppID          string      `json:"appId"`
	DisplayName    string      `json:"displayName"`
	SignInAudience string      `json:"signInAudience"`
	ODataType      string      `json:"@odata.type,omitempty"`
	Credentials    Credentials `json:"credentials"`
}

// Blueprints is the tenant's agentIdentityBlueprint objects as Graph's
// list of them answered, which "Doesn't return other types of application
// objects"
// (https://learn.microsoft.com/en-us/graph/api/agentidentityblueprint-list?view=graph-rest-1.0,
// read 2026-10-10). An agentIdentityBlueprint "Inherits from application"
// (https://learn.microsoft.com/en-us/graph/api/resources/agentidentityblueprint?view=graph-rest-1.0),
// so each is also among the applications, whose list keeps its name and
// credentials; this list says which applications they are. Only a list
// read whole says an application missing from it is not one.
type Blueprints struct {
	Status string      `json:"status"`
	Items  []Blueprint `json:"items"`
}

// Blueprint is one agentIdentityBlueprint: its object ID and its appId,
// and nothing else of it.
type Blueprint struct {
	ID    string `json:"id"`
	AppID string `json:"appId"`
}

// AgentIdentities is the tenant's agentIdentity objects as Graph's list of
// them answered, which "Doesn't return other types of service principal
// objects"
// (https://learn.microsoft.com/en-us/graph/api/agentidentity-list?view=graph-rest-1.0,
// read 2026-10-10).
type AgentIdentities struct {
	Status string          `json:"status"`
	Items  []AgentIdentity `json:"items"`
}

// AgentIdentity is one agentIdentity: its object ID and its
// agentIdentityBlueprintId, which Microsoft's page of the type defines as
// the appId of the blueprint that defines its configuration
// (https://learn.microsoft.com/en-us/graph/api/resources/agentidentity?view=graph-rest-1.0,
// read 2026-10-10; the type lists no appId of its own there). Its display
// name is not kept: it is free text, and a person may have written a name
// into it.
type AgentIdentity struct {
	ID          string `json:"id"`
	BlueprintID string `json:"agentIdentityBlueprintId"`
}

// ServicePrincipals is the tenant's service principals as Graph's list of
// them answered (GET /v1.0/servicePrincipals, every page), each sorted into
// one class by classOf (vendors.go): a vendor's principal is kept whole in
// Vendors; every other is counted in Counted, by its class, and not kept.
// Status is the list's: read, refused or partial, as for every list. A
// refused list holds no vendor and counts nothing, and its refusal is in
// Refused with the call "GET graph.microsoft.com/v1.0/servicePrincipals"
// and nothing in "on"; a partial one holds and counts what its pages gave,
// and a vendor it did not give may exist. A principal whose object ID is
// not a GUID is neither kept nor counted, nor is a vendor's whose appId
// or tenant is neither a GUID nor, for the tenant, null; each line in
// Limits saying so opens on that call and marks the list partial.
// Vendors are sorted by ID, each once in any ASCII case.
type ServicePrincipals struct {
	Status  string   `json:"status"`
	Counted Counted  `json:"counted"`
	Vendors []Vendor `json:"vendors"`
}

// Counted is how many principals of each class but a vendor's the list
// gave, each counted once by its object ID: ThisTenant, of the Application
// type and registered in this tenant, whose applications are the
// bundle's own doors; Microsoft, of the Application type and registered in
// Microsoft's services tenant; and ManagedIdentity, Legacy,
// ServiceIdentity and SocialIdp, the other four types Microsoft documents,
// by servicePrincipalType alone, wherever registered.
type Counted struct {
	ThisTenant      int `json:"this_tenant"`
	Microsoft       int `json:"microsoft"`
	ManagedIdentity int `json:"managed_identity"`
	Legacy          int `json:"legacy"`
	ServiceIdentity int `json:"service_identity"`
	SocialIdp       int `json:"social_idp"`
}

// Vendor is the principal in this tenant of an application another
// organisation registered, or one the collector cannot place: of the
// Application type with an appOwnerOrganizationId that is neither this
// tenant nor Microsoft's services tenant, or none, or of a type the
// collector does not know. Its credentials are on the application object
// in the tenant that registered it, which no read of this tenant reaches;
// what this tenant holds is what it was granted here.
//
// ID and AppID are GUIDs. DisplayName is Graph's, as an application's is
// kept, "" where Graph wrote null. AppOwnerOrganizationID is the GUID of
// the tenant the application is registered in, or null where Graph wrote
// none: not given, never this tenant or Microsoft's. ServicePrincipalType
// is Graph's word as it wrote it, "Application" or one the collector does
// not know, or null where it wrote none. VerifiedPublisher is null where
// Graph wrote no object there, which says neither that a publisher is
// verified nor that none is; an object, whose verifiedPublisherId is null
// or empty, says Graph names no verified publisher. ODataType is the
// @odata.type annotation Graph wrote on the principal, when it wrote one
// as a string, and is left out otherwise: the list "also returns
// agentIdentityBlueprintPrincipal objects, which are identified by the
// @odata.type property of #microsoft.graph.agentIdentityBlueprintPrincipal"
// (https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list?view=graph-rest-1.0,
// read 2026-10-10), and such a vendor is another tenant's blueprint, whose
// appId is the agentIdentityBlueprintId of each agentIdentity it created
// here.
//
// AppRoleAssignments and PermissionGrants are what the vendor was granted
// in this tenant, read by the calls
// "GET graph.microsoft.com/v1.0/servicePrincipals/{id}/appRoleAssignments"
// and "GET graph.microsoft.com/v1.0/servicePrincipals/{id}/oauth2PermissionGrants",
// each list with its own status: a refusal or a limit on one marks that
// list alone; its refusal in Refused names the vendor's ID in "on", and
// each of its lines in Limits opens on its call and names the vendor's ID
// after " for ". The collector reads at most vendorsInDepth vendors in
// depth, the first in the order of their IDs; the lists of each vendor
// past them are partial and empty, with no line of their own, and one
// line in Limits says so, written
//
//	GET graph.microsoft.com/v1.0/servicePrincipals answered <n> vendors' service principals, and the collector reads at most 10000 in depth, so the app role assignments and delegated permission grants of the <m> from <ID> on, in the order of their IDs, are not read
//
// where <ID> is the first vendor not read.
type Vendor struct {
	ID                     string             `json:"id"`
	AppID                  string             `json:"appId"`
	DisplayName            string             `json:"displayName"`
	AppOwnerOrganizationID *string            `json:"appOwnerOrganizationId"`
	ServicePrincipalType   *string            `json:"servicePrincipalType"`
	VerifiedPublisher      *VerifiedPublisher `json:"verifiedPublisher"`
	ODataType              string             `json:"@odata.type,omitempty"`
	AppRoleAssignments     AppRoleAssignments `json:"app_role_assignments"`
	PermissionGrants       PermissionGrants   `json:"oauth2_permission_grants"`
}

// VerifiedPublisher is the verified publisher Graph names on a principal:
// "The verified publisher name from the app publisher's Partner Center
// account" and "The ID of the verified publisher from the app publisher's
// Partner Center account"
// (https://learn.microsoft.com/en-us/graph/api/resources/verifiedpublisher?view=graph-rest-1.0,
// read 2026-10-10), each null where Graph wrote no string. When it was
// added is not kept.
type VerifiedPublisher struct {
	DisplayName         *string `json:"displayName"`
	VerifiedPublisherID *string `json:"verifiedPublisherId"`
}

// AppRoleAssignments is a vendor's app role assignments, its application
// permissions in this tenant: "An app role assignment where the assigned
// principal is a service principal is an app-only permission grant"
// (https://learn.microsoft.com/en-us/graph/api/resources/approleassignment?view=graph-rest-1.0,
// read 2026-10-10). Items are sorted by ID, each once.
type AppRoleAssignments struct {
	Status string              `json:"status"`
	Items  []AppRoleAssignment `json:"items"`
}

// AppRoleAssignment is one application permission: the assignment's ID as
// Graph wrote it, which is not a GUID; the resource principal it is on, a
// GUID, whose app roles ResourcePrincipals holds; and the app role, a
// GUID. Microsoft says the role "must be exposed in the appRoles property
// on the resource application's service principal", or is the GUID of
// zeros, for an assignment to the resource "without any specific app
// roles"; the collector checks neither. Who granted it and when are not
// kept, nor any display name.
type AppRoleAssignment struct {
	ID         string `json:"id"`
	ResourceID string `json:"resourceId"`
	AppRoleID  string `json:"appRoleId"`
}

// PermissionGrants is a vendor's delegated permission grants, as Graph
// listed them, written once for each consentType, resourceId and scope:
// what it may do in this tenant with a signed-in user, never without one.
// Items are sorted by resourceId, then consentType, then scope.
type PermissionGrants struct {
	Status string            `json:"status"`
	Items  []PermissionGrant `json:"items"`
}

// PermissionGrant is the delegated permission grants of a vendor that
// share one consentType, resourceId and scope, each as Graph wrote it.
// consentType "AllPrincipals indicates authorization to impersonate all
// users. Principal indicates authorization to impersonate a specific
// user"; scope is "A space-separated list of the claim values for
// delegated permissions"
// (https://learn.microsoft.com/en-us/graph/api/resources/oauth2permissiongrant?view=graph-rest-1.0,
// read 2026-10-10). Any other consentType is kept as written, as one the
// collector does not know.
//
// A grant's principalId is the user it was made for, a person, and is
// never kept, nor the grant's own ID, which the bundle does not need and
// Microsoft does not say is free of that user. Users is written for the
// consentType Principal alone: how many users the grants of this group
// that Graph gave were made for, each principalId once as Graph wrote it,
// and each grant that names none once more, so that it is never fewer
// than the users of those grants. Where the list's status is not read, a
// grant Graph did not give may be for further users, and Users is the
// least there are. Who made a grant is not read: grants "can be created as a
// result of a user consenting an application's request to access an API,
// or created directly", so a grant for one user is never known to be that
// user's own consent.
type PermissionGrant struct {
	ConsentType string `json:"consentType"`
	ResourceID  string `json:"resourceId"`
	Scope       string `json:"scope"`
	Users       *int   `json:"users,omitempty"`
}

// ResourcePrincipal is one service principal a vendor holds an app role
// assignment or a delegated permission grant on, read once however many
// vendors name it, by the call "GET graph.microsoft.com/v1.0/servicePrincipals/{id}"
// under $select, so that each application permission is named by its app
// role's value. Status is read, refused, or partial when an app role it
// gave is not kept, with a line in Limits that opens on that call and
// names its ID after " for "; a refused one's refusal in Refused names its
// ID in "on", and its AppID and DisplayName are null and its AppRoles
// empty, so its permissions are named by ID alone. A read one's AppID is a
// GUID, and its AppRoles are sorted by ID, each once in any ASCII case. ResourcePrincipals
// holds every resourceId a kept assignment or grant names, sorted by ID,
// each once.
type ResourcePrincipal struct {
	ID          string    `json:"id"`
	Status      string    `json:"status"`
	AppID       *string   `json:"appId"`
	DisplayName *string   `json:"displayName"`
	AppRoles    []AppRole `json:"appRoles"`
}

// AppRole is one app role of a resource principal: its ID, a GUID, and
// its value, "the value to include in the roles claim", or null where
// Graph wrote none
// (https://learn.microsoft.com/en-us/graph/api/resources/approle?view=graph-rest-1.0,
// read 2026-10-10). Its names and descriptions are not kept.
type AppRole struct {
	ID    string  `json:"id"`
	Value *string `json:"value"`
}

// Subscriptions is every subscription ARM lists for the sign-in, each with
// its user-assigned managed identities.
type Subscriptions struct {
	Status string         `json:"status"`
	Items  []Subscription `json:"items"`
}

// Subscription is one subscription. TenantID is the tenant ARM says it is in,
// which can differ from the bundle's for a subscription another tenant
// delegated to this one; its identities are read and kept all the same, and
// the engine says whose they are.
//
// ManagedByTenants, RegistrationDefinitions, RegistrationAssignments,
// ResourceGroups and RoleDefinitions are its Azure Lighthouse delegations
// (delegations.go): the tenants ARM's list says manage it, as a cross-check
// only; the registration definitions listed at it; the registration
// assignments found at it and at each of its resource groups; its resource
// groups, counted where the assignments at them were read whole or not
// asked for, and each other one written with the status of the list of
// assignments at it; and the name of each role a definition gives. A
// refusal of the definitions or the resource groups names the
// subscription's ID in "on", one of the assignments names the scope, as
// /subscriptions/{subscriptionId} or a resource group's ID, and one of a
// role names the role definition's path under the subscription; each
// limit line on one of those lists opens on its call and names the same
// after " for ". A collector before the one that reads delegations wrote
// none of these members; a subscription without them says nothing of its
// delegations, and is never one that holds none.
type Subscription struct {
	SubscriptionID          string                  `json:"subscriptionId"`
	TenantID                string                  `json:"tenantId"`
	DisplayName             string                  `json:"displayName"`
	State                   string                  `json:"state"`
	Identities              Identities              `json:"identities"`
	ManagedByTenants        []ManagedByTenant       `json:"managedByTenants"`
	RegistrationDefinitions RegistrationDefinitions `json:"registration_definitions"`
	RegistrationAssignments RegistrationAssignments `json:"registration_assignments"`
	ResourceGroups          ResourceGroups          `json:"resource_groups"`
	RoleDefinitions         []RoleDefinition        `json:"role_definitions"`
}

// Identities is a subscription's user-assigned managed identities.
type Identities struct {
	Status string     `json:"status"`
	Items  []Identity `json:"items"`
}

// Identity is one user-assigned managed identity: its ARM resource ID as ARM
// wrote it, its name, the IDs of the service principal Entra holds for it,
// and its credentials. Its tags and systemData are not kept: systemData
// names the person who created and changed it.
type Identity struct {
	ID          string      `json:"id"`
	Name        string      `json:"name"`
	ClientID    string      `json:"clientId"`
	PrincipalID string      `json:"principalId"`
	TenantID    string      `json:"tenantId"`
	Credentials Credentials `json:"credentials"`
}

// Credentials is one door's federated identity credentials, each object as
// Microsoft returned it: a Graph object byte for byte but for whitespace,
// and an ARM resource with its id, name, type and properties, the
// properties byte for byte but for whitespace and systemData left out. Kept
// as Microsoft's bytes so that the engine reads what Entra holds, duplicate
// members included, and not what a decoder kept of it. Microsoft allows at
// most 20 credentials on one door; the collector keeps whatever it is given.
type Credentials struct {
	Status string            `json:"status"`
	ReadAt string            `json:"read_at"`
	Items  []json.RawMessage `json:"items"`
}

// Refused is one call Microsoft answered with an error, in Microsoft's own
// code and words, but for the person who made the call, whose names read
// (removed). Call is the request's method, host and path template, as
// "GET graph.microsoft.com/beta/applications/{id}/federatedIdentityCredentials";
// On is what it was about: an application's object ID, a service
// principal's object ID, a subscription's ID, an identity's resource ID, a
// scope registration assignments were listed at or a role definition's
// path, and empty for the tenant-wide lists.
type Refused struct {
	Call    string `json:"call"`
	On      string `json:"on"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Partial reports whether anything was refused or capped.
func (b Bundle) Partial() bool {
	return len(b.Refused) > 0 || len(b.Limits) > 0
}

// Doors counts the applications and the identities, the doors whose
// credentials the bundle holds or says it could not read.
func (b Bundle) Doors() (applications, identities int) {
	for _, s := range b.Subscriptions.Items {
		identities += len(s.Identities.Items)
	}
	return len(b.Applications.Items), identities
}

// KnownBlueprints counts the applications the collector knows to be
// agentIdentityBlueprint objects, whose credentials it asked for where a
// blueprint's are: those Graph's list of blueprints names, whole or in
// part, those Graph wrote that type on, and those an agentIdentity Graph
// listed was created from.
func (b Bundle) KnownBlueprints() int {
	listed := listedBlueprints(b.Blueprints, b.AgentIdentities)
	n := 0
	for _, app := range b.Applications.Items {
		if isBlueprint(app, listed) {
			n++
		}
	}
	return n
}

// Encode writes the bundle as indented JSON with a final newline. Field
// order is the structs', the collector sorts every list by its ID before
// this, so the same answers give the same bytes, and nothing is
// HTML-escaped: a credential's "<" or "&" is written as Entra holds it.
func (b Bundle) Encode(w io.Writer) error {
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(b); err != nil {
		return err
	}
	_, err := w.Write(out.Bytes())
	return err
}

// Package azure reads one Entra tenant for the engine: its application
// registrations with their federated identity credentials, which of them
// are agentIdentityBlueprint objects and the agentIdentity objects of the
// tenant with the blueprint each was created from, the service principals
// of applications other organisations registered with the application
// permissions and delegated permission grants each holds here, and the
// user-assigned managed identities of every subscription Azure Resource
// Manager lists for the sign-in with theirs, kept as Microsoft answered
// them.
//
// It only reads, with GET alone, from Microsoft Graph and Azure Resource
// Manager. Every call is named on the explain writer before it is made,
// and every call Microsoft refuses is written into the bundle with
// Microsoft's own code and words, but for the people they name, who become
// (removed). An application's client secrets and certificates are never
// asked for. Nothing is evaluated here: the engine reads the bundle,
// offline.
package azure

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// The public cloud's endpoints, which the Azure CLI's default cloud gives
// tokens for.
const (
	GraphBase = "https://graph.microsoft.com"
	ARMBase   = "https://management.azure.com"
)

// The hosts the bundle names its calls by, whatever base a Reader was
// given, so that a bundle names Microsoft's call and not a test's address.
const (
	graphHost = "graph.microsoft.com"
	armHost   = "management.azure.com"
)

// The calls, as the bundle names them: method, host and path template.
// A blueprint's credentials are read at the path Microsoft documents for an
// agentIdentityBlueprint, "GET
// /applications/{id}/microsoft.graph.agentIdentityBlueprint/federatedIdentityCredentials",
// and an application's at the one it documents for an application
// (https://learn.microsoft.com/en-us/graph/api/federatedidentitycredential-list?view=graph-rest-beta,
// read 2026-10-10).
const (
	callApplications           = "GET " + graphHost + "/v1.0/applications"
	callBlueprints             = "GET " + graphHost + "/v1.0/applications/microsoft.graph.agentIdentityBlueprint"
	callAgentIdentities        = "GET " + graphHost + "/v1.0/servicePrincipals/microsoft.graph.agentIdentity"
	callApplicationCredentials = "GET " + graphHost + "/beta/applications/{id}/federatedIdentityCredentials"
	callBlueprintCredentials   = "GET " + graphHost + "/beta/applications/{id}/microsoft.graph.agentIdentityBlueprint/federatedIdentityCredentials"
	callSubscriptions          = "GET " + armHost + "/subscriptions"
	callIdentities             = "GET " + armHost + "/subscriptions/{subscriptionId}/providers/Microsoft.ManagedIdentity/userAssignedIdentities"
	callIdentityCredentials    = "GET " + armHost + "/subscriptions/{subscriptionId}/resourceGroups/{resourceGroupName}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/{resourceName}/federatedIdentityCredentials"
)

// The API versions ARM is asked at. Subscriptions at the version
// Microsoft's REST reference documents
// (https://learn.microsoft.com/en-us/rest/api/resources/subscriptions/list),
// identities at the reference's default
// (https://learn.microsoft.com/en-us/rest/api/managedidentity/user-assigned-identities/list-by-subscription).
// A user-assigned identity's credentials first at the preview, the first
// version whose schema carries claimsMatchingExpression ("Introduced in
// 2025-01-31-preview", specification/msi/resource-manager/Microsoft.ManagedIdentity/ManagedIdentity/preview/2025-05-31-preview/ManagedIdentity.json
// in Azure/azure-rest-api-specs), and at the stable version, which does
// not, only when ARM says it does not serve the preview.
const (
	subscriptionsVersion = "2022-12-01"
	identitiesVersion    = "2024-11-30"
	previewVersion       = "2025-01-31-preview"
	stableVersion        = "2024-11-30"
)

// The page caps. Graph gives at most 999 applications a page ("The default
// and maximum page sizes are 100 and 999 application objects
// respectively", https://learn.microsoft.com/en-us/graph/api/application-list),
// and a tenant holds 300,000 directory objects by default when it has a
// verified domain, more only through Microsoft Support
// (https://learn.microsoft.com/en-us/entra/identity/users/directory-service-limits-restrictions):
// 301 full pages. Pages can be shorter ("A page of results might contain
// zero or more results", https://learn.microsoft.com/en-us/graph/paging),
// so the cap allows three times that. A door holds at most 20 credentials
// ("A maximum of 20 federated identity credentials can be added to an
// application or user-assigned managed identity",
// https://learn.microsoft.com/en-us/entra/workload-id/workload-identity-federation-considerations),
// so 20 pages hold them even one to a page. Graph gives at most 100
// agentIdentityBlueprint or agentIdentity objects a page ("The default and
// maximum page size is 100", on the pages of both lists,
// https://learn.microsoft.com/en-us/graph/api/agentidentityblueprint-list?view=graph-rest-1.0
// and https://learn.microsoft.com/en-us/graph/api/agentidentity-list?view=graph-rest-1.0,
// read 2026-10-10), so the same quota fills 3,000 full pages, and their cap
// allows three times that too. ARM documents no page size for
// the subscriptions or the identities of one, so their cap is the
// collector's own bound against a list that never ends. Reaching any cap
// is a limit line and a partial list, never silence.
const (
	applicationPages   = 1000
	blueprintPages     = 9000
	agentIdentityPages = 9000
	credentialPages    = 20
	subscriptionPages  = 1000
	identityPages      = 1000
)

// concurrency is how many doors are read at once. Each door's answer goes
// to its own slot, so the bundle never depends on which answered first.
const concurrency = 8

// Reader holds what a collection needs: where its tokens come from, the
// HTTP client and the two endpoints it calls, the clock it stamps the
// bundle with and reads Retry-After's dates by, how it waits, where to name
// each call (nil names nothing), the collector's own name and version, and
// the home directory of whoever runs it, which is taken out of the
// collector's own words (empty replaces nothing).
type Reader struct {
	Tokens    TokenSource
	Client    *http.Client
	Graph     string // GraphBase, unless a test stands in for it
	ARM       string // ARMBase, unless a test stands in for it
	Clock     func() time.Time
	Sleep     func(context.Context, time.Duration) error // nil waits on a timer
	Explain   io.Writer
	Collector string
	Home      string
}

// collection is one run of a Reader.
type collection struct {
	Reader
	client    *http.Client
	clock     func() time.Time
	sleep     func(context.Context, time.Duration) error
	graph     *session
	arm       *session
	people    *people
	explainMu sync.Mutex
}

// Collect reads the tenant the token source's tokens are for. Without a
// token for Graph and one for ARM, both in one tenant whose ID is a GUID,
// there is nothing to write and the error says why; everything after that
// Microsoft refuses is a line in the bundle instead. A context that ends
// before every call is made ends the collection with an error and no
// bundle: which doors were read by then would depend on timing. So does a
// token the source could not renew, or renewed in another tenant: doors are
// read at once, and which of them got past the failure first would depend
// on which goroutine ran first, so the same answers would give other
// bundles.
func (r Reader) Collect(ctx context.Context) (Bundle, error) {
	if r.Tokens == nil || r.Client == nil || r.Clock == nil {
		return Bundle{}, errors.New("a Reader needs a token source, an HTTP client and a clock")
	}
	c := &collection{Reader: r, clock: r.Clock, sleep: r.Sleep, people: &people{}}
	if c.Graph == "" {
		c.Graph = GraphBase
	}
	if c.ARM == "" {
		c.ARM = ARMBase
	}
	if c.sleep == nil {
		c.sleep = sleepFor
	}
	client := *r.Client
	client.CheckRedirect = noRedirects
	c.client = &client
	c.graph = &session{resource: Graph, source: r.Tokens, clock: r.Clock, people: c.people}
	c.arm = &session{resource: ARM, source: r.Tokens, clock: r.Clock, people: c.people}
	for _, s := range []*session{c.graph, c.arm} {
		if err := s.open(ctx); err != nil {
			return Bundle{}, fmt.Errorf("no access token for %s: %w", s.resource.name(), err)
		}
	}
	tenant := c.graph.token.Tenant
	switch {
	case !IsGUID(tenant):
		return Bundle{}, errors.New("the Azure CLI named a tenant that is not a GUID; give the tenant's ID with --tenant")
	case c.arm.token.Tenant != tenant:
		return Bundle{}, errors.New("the Azure CLI gave the tokens for Microsoft Graph and Azure Resource Manager in two tenants")
	}
	for _, s := range []*session{c.graph, c.arm} {
		if issuedElsewhere(s.token.AccessToken, tenant) {
			return Bundle{}, fmt.Errorf("the access token for %s was issued in another tenant than the one the Azure CLI named", s.resource.name())
		}
	}

	bundle := Bundle{
		Format:             Format,
		Provider:           Provider,
		Tenant:             tenant,
		CollectedAt:        r.Clock().UTC(),
		Collector:          r.Collector,
		Applications:       Applications{Items: []Application{}},
		Blueprints:         Blueprints{Items: []Blueprint{}},
		AgentIdentities:    AgentIdentities{Items: []AgentIdentity{}},
		ServicePrincipals:  ServicePrincipals{Vendors: []Vendor{}},
		ResourcePrincipals: []ResourcePrincipal{},
		Subscriptions:      Subscriptions{Items: []Subscription{}},
		Refused:            []Refused{},
		Limits:             []string{},
	}
	c.applications(ctx, &bundle)
	c.blueprints(ctx, &bundle)
	c.agentIdentities(ctx, &bundle)
	unlistedBlueprints(&bundle)
	c.applicationCredentials(ctx, &bundle)
	c.servicePrincipals(ctx, &bundle)
	c.subscriptions(ctx, &bundle)
	if err := ctx.Err(); err != nil {
		return Bundle{}, fmt.Errorf("%w: %w", errStopped, err)
	}
	for _, s := range []*session{c.graph, c.arm} {
		if err := s.renewalFailed(); err != nil {
			return Bundle{}, err
		}
	}
	c.finish(&bundle)
	return bundle, nil
}

// applications lists the tenant's applications under $select, so no owner
// or other person's field arrives, and never their passwordCredentials or
// keyCredentials, keeping the @odata.type Graph wrote on each when it is a
// string.
func (c *collection) applications(ctx context.Context, bundle *Bundle) {
	got := c.list(ctx, listing{
		call: callApplications, reads: "the tenant's application registrations: their IDs, names and sign-in audiences",
		service: "Graph", session: c.graph, next: "@odata.nextLink", pages: applicationPages,
		first: c.Graph + "/v1.0/applications?$select=id,appId,displayName,signInAudience&$top=999",
		why:   "Graph gives up to 999 applications a page, and a tenant's default quota is 300,000 directory objects",
	})
	bundle.Applications.Status = got.status
	c.note(bundle, got)
	notGUIDs := 0
	for _, raw := range got.items {
		var app struct {
			ID             string          `json:"id"`
			AppID          string          `json:"appId"`
			DisplayName    string          `json:"displayName"`
			SignInAudience string          `json:"signInAudience"`
			ODataType      json.RawMessage `json:"@odata.type"`
		}
		if err := json.Unmarshal(raw, &app); err != nil {
			bundle.Applications.Status = StatusPartial
			bundle.Limits = append(bundle.Limits, fmt.Sprintf("%s answered an application that is not an object of string id, appId, displayName and signInAudience, so it is not kept", callApplications))
			continue
		}
		// An annotation that is not a string is not kept: it names no
		// type, and an application without one is not taken for anything
		// it is not.
		var tag string
		if json.Unmarshal(app.ODataType, &tag) != nil {
			tag = ""
		}
		// The engine refuses a whole bundle holding an application whose
		// object ID or appId is not a GUID (ReadAzureBundle in
		// internal/report/azurebundle.go), so such an answer is left out
		// here rather than making the whole bundle unreadable.
		if !IsGUID(app.ID) || !IsGUID(app.AppID) {
			notGUIDs++
			continue
		}
		bundle.Applications.Items = append(bundle.Applications.Items, Application{
			ID: app.ID, AppID: app.AppID, DisplayName: app.DisplayName, SignInAudience: app.SignInAudience, ODataType: tag,
		})
	}
	if notGUIDs > 0 {
		bundle.Applications.Status = StatusPartial
		bundle.Limits = append(bundle.Limits, fmt.Sprintf("%s answered %s whose id or appId is not a GUID, and the engine reads an application only by GUIDs, %s",
			callApplications, counted(notGUIDs, "application", "applications"), notKept(notGUIDs)))
	}
	slices.SortStableFunc(bundle.Applications.Items, func(a, b Application) int {
		return compareKeys([]string{a.ID, a.AppID, a.DisplayName, a.SignInAudience, a.ODataType}, []string{b.ID, b.AppID, b.DisplayName, b.SignInAudience, b.ODataType})
	})
	var repeated []string
	bundle.Applications.Items, repeated = once(bundle.Applications.Items, func(a Application) string { return a.ID })
	for _, id := range repeated {
		bundle.Applications.Status = StatusPartial
		bundle.Limits = append(bundle.Limits, fmt.Sprintf("%s answered the application %s more than once, so one of its answers is kept and the others are not", callApplications, id))
	}
	// An application's appId is "The unique identifier for the application"
	// and an "Alternate key"
	// (https://learn.microsoft.com/en-us/graph/api/resources/application?view=graph-rest-1.0),
	// and the engine refuses a whole bundle in which two doors hold one
	// (ReadAzureBundle in internal/report/azurebundle.go), so only the first
	// in the order of the object IDs is kept.
	bundle.Applications.Items, repeated = once(bundle.Applications.Items, func(a Application) string { return a.AppID })
	for _, appID := range repeated {
		bundle.Applications.Status = StatusPartial
		bundle.Limits = append(bundle.Limits, fmt.Sprintf("%s answered more than one application with the appId %s, which Microsoft makes an application's alternate key, "+
			"so the first of them in the order of their object IDs is kept and the others are not", callApplications, appID))
	}
}

// blueprintType is the @odata.type Graph writes on an agentIdentityBlueprint.
const blueprintType = "#microsoft.graph.agentIdentityBlueprint"

// blueprints lists the tenant's agentIdentityBlueprint objects under
// $select, keeping each one's object ID and appId: Graph's list of them,
// whose least privileged permission is AgentIdentityBlueprint.Read.All
// (https://learn.microsoft.com/en-us/graph/api/agentidentityblueprint-list?view=graph-rest-1.0,
// read 2026-10-10), supports $select, and its default page is its largest.
func (c *collection) blueprints(ctx context.Context, bundle *Bundle) {
	status, pairs := c.pairs(ctx, bundle, listing{
		call: callBlueprints, reads: "the tenant's agentIdentityBlueprint objects: their object IDs and appIds",
		service: "Graph", session: c.graph, next: "@odata.nextLink", pages: blueprintPages,
		first: c.Graph + "/v1.0/applications/microsoft.graph.agentIdentityBlueprint?$select=id,appId",
		why:   "Graph gives up to 100 agentIdentityBlueprint objects a page, and a tenant's default quota is 300,000 directory objects",
	}, "appId", "agentIdentityBlueprint")
	bundle.Blueprints.Status = status
	for _, p := range pairs {
		bundle.Blueprints.Items = append(bundle.Blueprints.Items, Blueprint{ID: p[0], AppID: p[1]})
	}
}

// agentIdentities lists the tenant's agentIdentity objects under $select,
// keeping each one's object ID and the appId of the blueprint it was
// created from: Graph's list of them, whose least privileged permission is
// AgentIdentity.Read.All
// (https://learn.microsoft.com/en-us/graph/api/agentidentity-list?view=graph-rest-1.0,
// read 2026-10-10), supports $select, and its default page is its largest.
func (c *collection) agentIdentities(ctx context.Context, bundle *Bundle) {
	status, pairs := c.pairs(ctx, bundle, listing{
		call: callAgentIdentities, reads: "the tenant's agentIdentity objects: their object IDs and the appId of the blueprint each was created from",
		service: "Graph", session: c.graph, next: "@odata.nextLink", pages: agentIdentityPages,
		first: c.Graph + "/v1.0/servicePrincipals/microsoft.graph.agentIdentity?$select=id,agentIdentityBlueprintId",
		why:   "Graph gives up to 100 agentIdentity objects a page, and a tenant's default quota is 300,000 directory objects",
	}, "agentIdentityBlueprintId", "agentIdentity")
	bundle.AgentIdentities.Status = status
	for _, p := range pairs {
		bundle.AgentIdentities.Items = append(bundle.AgentIdentities.Items, AgentIdentity{ID: p[0], BlueprintID: p[1]})
	}
}

// pairs reads every page of l, a list of Graph's whose items the bundle
// keeps as two GUIDs each, id and the member named other, of a type named
// noun, and gives the list's status and the pairs kept, sorted and each
// object ID once. The engine refuses a whole bundle holding such an item
// whose two IDs are not GUIDs, or one object ID twice in any ASCII case
// (ReadAzureBundle in internal/report/azurebundle.go), so such an item is
// left out here, with a limit line, and the list is partial: a list
// shortened is never read as a whole one.
func (c *collection) pairs(ctx context.Context, bundle *Bundle, l listing, other, noun string) (string, [][2]string) {
	got := c.list(ctx, l)
	c.note(bundle, got)
	status := got.status
	kept := [][2]string{}
	notObjects, notGUIDs := 0, 0
	for _, raw := range got.items {
		var item map[string]json.RawMessage
		var id, second string
		if json.Unmarshal(raw, &item) != nil || item == nil || json.Unmarshal(item["id"], &id) != nil || json.Unmarshal(item[other], &second) != nil {
			notObjects++
			continue
		}
		if !IsGUID(id) || !IsGUID(second) {
			notGUIDs++
			continue
		}
		kept = append(kept, [2]string{id, second})
	}
	if notObjects > 0 {
		status = StatusPartial
		bundle.Limits = append(bundle.Limits, fmt.Sprintf("%s answered %s that is not an object of string id and %s, %s",
			l.call, counted(notObjects, noun, noun+" objects"), other, notKept(notObjects)))
	}
	if notGUIDs > 0 {
		status = StatusPartial
		bundle.Limits = append(bundle.Limits, fmt.Sprintf("%s answered %s whose id or %s is not a GUID, and the engine reads one only by GUIDs, %s",
			l.call, counted(notGUIDs, noun, noun+" objects"), other, notKept(notGUIDs)))
	}
	slices.SortFunc(kept, func(a, b [2]string) int { return compareKeys(a[:], b[:]) })
	var repeated []string
	kept, repeated = once(kept, func(p [2]string) string { return p[0] })
	for _, id := range repeated {
		status = StatusPartial
		bundle.Limits = append(bundle.Limits, fmt.Sprintf("%s answered the %s %s more than once, so one of its answers is kept and the others are not", l.call, noun, id))
	}
	return status, kept
}

// listedBlueprints is every ID that names a blueprint, folded: the object
// ID and the appId of each the list of blueprints names, and the
// agentIdentityBlueprintId of each agentIdentity listed, which is the appId
// of the blueprint it was created from
// (https://learn.microsoft.com/en-us/graph/api/resources/agentidentity?view=graph-rest-1.0).
func listedBlueprints(list Blueprints, identities AgentIdentities) map[string]bool {
	listed := map[string]bool{}
	for _, b := range list.Items {
		listed[foldASCII(b.ID)], listed[foldASCII(b.AppID)] = true, true
	}
	for _, a := range identities.Items {
		listed[foldASCII(a.BlueprintID)] = true
	}
	return listed
}

// isBlueprint is whether the collector knows the application to be an
// agentIdentityBlueprint: Graph wrote that type on it, Graph's list of
// agentIdentityBlueprint objects, whole or in part, names its object ID or
// its appId, or an agentIdentity Graph listed was created from it.
// blueprints holds every ID those lists name a blueprint by, folded.
func isBlueprint(app Application, blueprints map[string]bool) bool {
	return equalFoldASCII(app.ODataType, blueprintType) || blueprints[foldASCII(app.ID)] || blueprints[foldASCII(app.AppID)]
}

// unlistedBlueprints makes the applications partial, with a line naming
// each, where Graph's list of agentIdentityBlueprint objects names one by
// neither its object ID nor its appId among the applications Graph
// listed: Microsoft says the list of applications "also returns
// agentIdentityBlueprint objects"
// (https://learn.microsoft.com/en-us/graph/api/application-list?view=graph-rest-1.0),
// so such a blueprint is an application the list did not give, as one
// created between the two reads is, and its credentials, which open every
// agentIdentity it created, were never asked for. A list of applications
// refused stays refused: its refusal already says why none was read.
func unlistedBlueprints(bundle *Bundle) {
	if bundle.Applications.Status == StatusRefused {
		return
	}
	listed := map[string]bool{}
	for _, app := range bundle.Applications.Items {
		listed[foldASCII(app.ID)], listed[foldASCII(app.AppID)] = true, true
	}
	for _, b := range bundle.Blueprints.Items {
		if listed[foldASCII(b.ID)] || listed[foldASCII(b.AppID)] {
			continue
		}
		bundle.Applications.Status = StatusPartial
		bundle.Limits = append(bundle.Limits, fmt.Sprintf("%s did not list the agentIdentityBlueprint %s, which %s lists among this tenant's agentIdentityBlueprint objects, "+
			"each of which is an application, so its federated identity credentials were not read", callApplications, b.ID, callBlueprints))
	}
}

// applicationCredentials reads each application's credentials: a blueprint's
// at the path Microsoft documents for an agentIdentityBlueprint, and every
// other application's, those not known to be one among them, at the path
// it documents for an application. A refusal on either path is that door's
// refusal, and is never a reason to ask at the other.
func (c *collection) applicationCredentials(ctx context.Context, bundle *Bundle) {
	blueprints := listedBlueprints(bundle.Blueprints, bundle.AgentIdentities)
	read := make([]door, len(bundle.Applications.Items))
	c.each(len(read), func(i int) {
		app := bundle.Applications.Items[i]
		id := app.ID
		l := listing{
			call: callApplicationCredentials, on: id, reads: "the federated identity credentials of application " + id,
			service: "Graph", session: c.graph, next: "@odata.nextLink", pages: credentialPages,
			first: c.Graph + "/beta/applications/" + url.PathEscape(id) + "/federatedIdentityCredentials",
			why:   "Microsoft allows at most 20 credentials on an application",
		}
		if isBlueprint(app, blueprints) {
			l.call, l.reads = callBlueprintCredentials, "the federated identity credentials of agentIdentityBlueprint "+id
			l.first = c.Graph + "/beta/applications/" + url.PathEscape(id) + "/microsoft.graph.agentIdentityBlueprint/federatedIdentityCredentials"
			l.why = "Microsoft allows at most 20 credentials on an application, and an agentIdentityBlueprint inherits from application"
		}
		got := c.list(ctx, l)
		// The engine refuses a whole bundle holding a credential that is
		// not a JSON object (AzureBundle.credentials in
		// internal/report/azurebundle.go), as Graph writes every one.
		items := make([]json.RawMessage, 0, len(got.items))
		var limits []string
		for _, raw := range got.items {
			if !isObject(raw) {
				limits = append(limits, fmt.Sprintf("%s for %s answered a credential that is not a JSON object, so it is not kept", l.call, id))
				got.status = StatusPartial
				continue
			}
			items = append(items, raw)
		}
		read[i] = door{credentials: Credentials{Status: got.status, ReadAt: ReadAtGraphBeta, Items: sortedByID(items)}, listed: got, limits: limits}
	})
	for i := range read {
		bundle.Applications.Items[i].Credentials = read[i].credentials
		c.note(bundle, read[i].listed)
		bundle.Limits = append(bundle.Limits, read[i].limits...)
	}
}

// managingTenants is the IDs of the tenants a subscription's
// managedByTenants names, in their order.
func managingTenants(s Subscription) []string {
	ids := make([]string, len(s.ManagedByTenants))
	for i, t := range s.ManagedByTenants {
		ids[i] = t.TenantID
	}
	return ids
}

// seenSubscriptions is the line every bundle holds whose subscriptions ARM
// answered. It names no door, so the engine ties it to none.
const seenSubscriptions = callSubscriptions + " lists only the subscriptions this sign-in has been granted access to, " +
	"so a subscription of the tenant it holds no role on, and its managed identities, are not in this bundle"

// subscriptions lists the subscriptions ARM answers for the sign-in, then
// each one's user-assigned identities, then each identity's credentials,
// then each one's Azure Lighthouse delegations (delegations.go).
// ARM lists only the subscriptions the sign-in holds an Azure role on, and
// an Entra role is not one: "You can view and manage only the Azure
// subscriptions and management groups to which you have been granted
// access", and "Microsoft Entra role assignments do not grant access to
// Azure resources"
// (https://learn.microsoft.com/en-us/azure/role-based-access-control/elevate-access-global-admin).
// So a list ARM answered, however whole its pages, is partial, with a line
// saying what it cannot hold: a Global Administrator with no Azure role can
// be answered an empty list in a tenant full of subscriptions. A list ARM
// refused is refused, and its refusal says so.
func (c *collection) subscriptions(ctx context.Context, bundle *Bundle) {
	got := c.list(ctx, listing{
		call: callSubscriptions, reads: "the subscriptions ARM lists for this sign-in",
		service: "ARM", session: c.arm, next: "nextLink", pages: subscriptionPages,
		first: c.ARM + "/subscriptions?api-version=" + subscriptionsVersion,
		why:   "ARM documents no page size for this list, and the collector bounds it",
	})
	bundle.Subscriptions.Status = got.status
	c.note(bundle, got)
	if got.status != StatusRefused {
		bundle.Subscriptions.Status = StatusPartial
		bundle.Limits = append(bundle.Limits, seenSubscriptions)
	}
	notGUIDs := 0
	for _, raw := range got.items {
		var sub struct {
			SubscriptionID   string          `json:"subscriptionId"`
			TenantID         string          `json:"tenantId"`
			DisplayName      string          `json:"displayName"`
			State            string          `json:"state"`
			ManagedByTenants json.RawMessage `json:"managedByTenants"`
		}
		if err := json.Unmarshal(raw, &sub); err != nil {
			bundle.Subscriptions.Status = StatusPartial
			bundle.Limits = append(bundle.Limits, fmt.Sprintf("%s answered a subscription that is not an object of string subscriptionId, tenantId, displayName and state, so it is not kept", callSubscriptions))
			continue
		}
		// The engine refuses a whole bundle holding a subscription whose
		// ID is not a GUID (ReadAzureBundle in
		// internal/report/azurebundle.go), and the collector asks for no
		// identities under an ID it has not read as one.
		if !IsGUID(sub.SubscriptionID) {
			notGUIDs++
			continue
		}
		managedBy, malformed := managedByOf(sub.ManagedByTenants)
		if malformed > 0 {
			bundle.Subscriptions.Status = StatusPartial
			bundle.Limits = append(bundle.Limits, fmt.Sprintf("%s answered for the subscription %s managedByTenants holding %s that is not an object of a GUID tenantId, so it is not kept",
				callSubscriptions, sub.SubscriptionID, counted(malformed, "entry", "entries")))
		}
		bundle.Subscriptions.Items = append(bundle.Subscriptions.Items, Subscription{
			SubscriptionID: sub.SubscriptionID, TenantID: sub.TenantID, DisplayName: sub.DisplayName, State: sub.State, ManagedByTenants: managedBy,
			RegistrationDefinitions: RegistrationDefinitions{Items: []RegistrationDefinition{}},
			RegistrationAssignments: RegistrationAssignments{Items: []RegistrationAssignment{}},
			ResourceGroups:          ResourceGroups{Items: []ResourceGroup{}},
			RoleDefinitions:         []RoleDefinition{},
		})
	}
	if notGUIDs > 0 {
		bundle.Subscriptions.Status = StatusPartial
		bundle.Limits = append(bundle.Limits, fmt.Sprintf("%s answered %s whose subscriptionId is not a GUID, and the engine reads a subscription only by a GUID, %s",
			callSubscriptions, counted(notGUIDs, "subscription", "subscriptions"), notKept(notGUIDs)))
	}
	// Sorted on every member kept of a subscription so far, its
	// managing tenants among them, so that of two answers ARM gave of one
	// subscription the one kept is the same in whatever order ARM gave
	// them. managedByOf sorts each one's tenants already.
	slices.SortStableFunc(bundle.Subscriptions.Items, func(a, b Subscription) int {
		return cmp.Or(compareKeys([]string{a.SubscriptionID, a.TenantID, a.DisplayName, a.State}, []string{b.SubscriptionID, b.TenantID, b.DisplayName, b.State}),
			slices.Compare(managingTenants(a), managingTenants(b)))
	})
	var repeated []string
	bundle.Subscriptions.Items, repeated = once(bundle.Subscriptions.Items, func(s Subscription) string { return s.SubscriptionID })
	for _, id := range repeated {
		bundle.Subscriptions.Status = StatusPartial
		bundle.Limits = append(bundle.Limits, fmt.Sprintf("%s answered the subscription %s more than once, so one of its answers is kept and the others are not", callSubscriptions, id))
	}

	identities := make([]identityList, len(bundle.Subscriptions.Items))
	c.each(len(identities), func(i int) { identities[i] = c.identities(ctx, bundle.Subscriptions.Items[i].SubscriptionID) })
	type at struct{ subscription, identity int }
	var all []at
	for i, list := range identities {
		bundle.Subscriptions.Items[i].Identities = list.identities
		c.note(bundle, list.listed)
		bundle.Limits = append(bundle.Limits, list.limits...)
		for j := range list.identities.Items {
			all = append(all, at{i, j})
		}
	}

	read := make([]door, len(all))
	c.each(len(all), func(k int) {
		sub := bundle.Subscriptions.Items[all[k].subscription]
		read[k] = c.identityCredentials(ctx, sub.SubscriptionID, sub.Identities.Items[all[k].identity].ID)
	})
	var unserved []string
	for k, place := range all {
		bundle.Subscriptions.Items[place.subscription].Identities.Items[place.identity].Credentials = read[k].credentials
		c.note(bundle, read[k].listed)
		bundle.Limits = append(bundle.Limits, read[k].limits...)
		if read[k].unserved != "" && !slices.Contains(unserved, read[k].unserved) {
			unserved = append(unserved, read[k].unserved)
		}
	}
	if fellBack := countFellBack(read); fellBack > 0 {
		slices.Sort(unserved)
		bundle.Limits = append(bundle.Limits, fmt.Sprintf(
			"ARM did not serve api-version %s for user-assigned identities' federated credentials (%s), so the credentials of %s were read at %s, which does not show a flexible credential's claimsMatchingExpression",
			previewVersion, strings.Join(unserved, ", "), counted(fellBack, "identity", "identities"), stableVersion))
	}
	c.delegations(ctx, bundle)
}

// identityList is what reading one subscription's identities gave.
type identityList struct {
	identities Identities
	listed     listed
	limits     []string
}

// identities lists one subscription's user-assigned managed identities,
// keeping of each its ID, name and the three IDs of its service principal:
// its tags and systemData, which names the people who created and changed
// it, are not kept.
func (c *collection) identities(ctx context.Context, subscription string) identityList {
	got := c.list(ctx, listing{
		call: callIdentities, on: subscription, reads: "the user-assigned managed identities of subscription " + subscription,
		service: "ARM", session: c.arm, next: "nextLink", pages: identityPages,
		first: c.ARM + "/subscriptions/" + url.PathEscape(subscription) + "/providers/Microsoft.ManagedIdentity/userAssignedIdentities?api-version=" + identitiesVersion,
		why:   "ARM documents no page size for this list, and the collector bounds it",
	})
	list := identityList{identities: Identities{Status: got.status, Items: []Identity{}}, listed: got}
	notIdentities := 0
	for _, raw := range got.items {
		var identity struct {
			ID         string `json:"id"`
			Name       string `json:"name"`
			Properties struct {
				ClientID    string `json:"clientId"`
				PrincipalID string `json:"principalId"`
				TenantID    string `json:"tenantId"`
			} `json:"properties"`
		}
		if err := json.Unmarshal(raw, &identity); err != nil {
			list.identities.Status = StatusPartial
			list.limits = append(list.limits, fmt.Sprintf("%s for %s answered an identity that is not an object of string id and name and string properties clientId, principalId and tenantId, so it is not kept", callIdentities, subscription))
			continue
		}
		// The engine refuses a whole bundle holding an identity whose ID
		// is not a user-assigned identity's resource ID naming the
		// subscription it is listed in (ReadAzureBundle in
		// internal/report/azurebundle.go), and identityPath is the same
		// rule: such an identity is neither asked about nor kept.
		if _, ok := identityPath(subscription, identity.ID); !ok {
			notIdentities++
			continue
		}
		list.identities.Items = append(list.identities.Items, Identity{
			ID: identity.ID, Name: identity.Name, ClientID: identity.Properties.ClientID,
			PrincipalID: identity.Properties.PrincipalID, TenantID: identity.Properties.TenantID,
		})
	}
	if notIdentities > 0 {
		list.identities.Status = StatusPartial
		list.limits = append(list.limits, fmt.Sprintf("%s for %s answered %s whose id is not the resource ID of a user-assigned identity in that subscription, and the engine reads an identity only by one, %s",
			callIdentities, subscription, counted(notIdentities, "identity", "identities"), notKept(notIdentities)))
	}
	slices.SortStableFunc(list.identities.Items, func(a, b Identity) int {
		return compareKeys([]string{a.ID, a.Name, a.ClientID, a.PrincipalID, a.TenantID}, []string{b.ID, b.Name, b.ClientID, b.PrincipalID, b.TenantID})
	})
	var repeated []string
	list.identities.Items, repeated = once(list.identities.Items, func(i Identity) string { return i.ID })
	for _, id := range repeated {
		list.identities.Status = StatusPartial
		list.limits = append(list.limits, fmt.Sprintf("%s for %s answered the identity %s more than once, so one of its answers is kept and the others are not", callIdentities, subscription, id))
	}
	return list
}

// door is what reading one door's credentials gave: its credentials, the
// list's refusal or limit, the lines naming items not kept, and, for an
// identity whose credentials were read at the stable version because ARM
// did not serve the preview, the code ARM refused the preview with.
type door struct {
	credentials Credentials
	listed      listed
	limits      []string
	unserved    string
}

// identityCredentials reads one user-assigned identity's credentials at
// the preview, and again at the stable version when ARM answers that it
// does not serve the preview. A 403 or any other refusal is the answer: it
// says the sign-in may not read the door, not that the version is gone.
// identities keeps only an identity whose ID identityPath takes, and the
// path is taken again here so that no request is built from an ID this
// function has not read as one.
func (c *collection) identityCredentials(ctx context.Context, subscription, id string) door {
	path, ok := identityPath(subscription, id)
	if !ok {
		return notAsked(callIdentityCredentials, id, ReadAtARMPreview,
			"ARM named this identity with an ID that is not a user-assigned identity's resource ID in its subscription, so its credentials were not asked for")
	}
	read := func(version, readAt, reads string) door {
		got := c.list(ctx, listing{
			call: callIdentityCredentials, on: id, reads: reads,
			service: "ARM", session: c.arm, next: "nextLink", pages: credentialPages,
			first: c.ARM + path + "/federatedIdentityCredentials?api-version=" + version,
			why:   "Microsoft allows at most 20 credentials on a user-assigned managed identity",
		})
		items := make([]json.RawMessage, 0, len(got.items))
		var limits []string
		for _, raw := range got.items {
			kept, ok := armResource(raw)
			if !ok {
				limits = append(limits, fmt.Sprintf("%s for %s answered a credential that is not a JSON object, so it is not kept", callIdentityCredentials, id))
				got.status = StatusPartial
				continue
			}
			if !credentialOf(id, kept) {
				limits = append(limits, fmt.Sprintf("%s for %s answered a credential whose id does not name it one of this identity's credentials, so it is not kept", callIdentityCredentials, id))
				got.status = StatusPartial
				continue
			}
			items = append(items, kept)
		}
		return door{credentials: Credentials{Status: got.status, ReadAt: readAt, Items: sortedByID(items)}, listed: got, limits: limits}
	}
	preview := read(previewVersion, ReadAtARMPreview, "the federated identity credentials of managed identity "+id+" at api-version "+previewVersion)
	if refused := preview.listed.refused; preview.credentials.Status != StatusRefused || refused == nil || !versionNotServed(refused.Code) {
		return preview
	}
	stable := read(stableVersion, ReadAtARMStable, "the federated identity credentials of managed identity "+id+" again at api-version "+stableVersion+", since ARM did not serve "+previewVersion)
	// The line on the stable version says the credentials were read there,
	// so it counts an identity only when they were, whole or in part; one
	// ARM refused at the stable version too was read at neither, and its
	// refusal says so.
	if stable.credentials.Status != StatusRefused {
		stable.unserved = preview.listed.refused.Code
	}
	return stable
}

// versionNotServed is whether ARM's code says it does not serve the API
// version asked for. NoRegisteredProviderFound is the code Microsoft
// documents for "API version not supported for the resource type", with the
// message "No registered resource provider found for location {location}
// and API version {api-version} for type {resource-type}"
// (https://learn.microsoft.com/en-us/azure/azure-resource-manager/troubleshooting/error-register-resource-provider).
// InvalidApiVersionParameter is the code ARM answers an api-version it does
// not serve with in Azure's own SDKs: azure-sdk-for-net's
// sdk/resourcemanager/Azure.ResourceManager/tests/Scenario/GenericResourceOperationsTests.cs
// (commit c1b2d462) asks at "1500-10-10" and expects it, and
// azure-powershell's src/Accounts/Accounts/Models/SubscriptionClientProxy.cs
// (commit 72e3acf6) falls back to an older version on it. Any other code is
// a refusal, never a reason to ask at another version.
func versionNotServed(code string) bool {
	return code == "NoRegisteredProviderFound" || code == "InvalidApiVersionParameter"
}

// countFellBack is how many identities were read at the stable version.
func countFellBack(read []door) int {
	n := 0
	for _, d := range read {
		if d.unserved != "" {
			n++
		}
	}
	return n
}

// identityPath is the path to ask an identity's credentials under: its
// resource ID, each segment percent-escaped, when it is
// /subscriptions/{subscription}/resourceGroups/{group}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/{name}
// in the subscription it was listed in, ARM's fixed words in any case and
// no segment empty, "." or "..". Any other ID is not asked about: the
// collector reads only the doors ARM listed, where ARM listed them.
func identityPath(subscription, id string) (string, bool) {
	segments := strings.Split(id, "/")
	fixed := map[int]string{1: "subscriptions", 3: "resourcegroups", 5: "providers", 6: "microsoft.managedidentity", 7: "userassignedidentities"}
	if len(segments) != 9 || segments[0] != "" || !equalFoldASCII(segments[2], subscription) {
		return "", false
	}
	var path strings.Builder
	for i, segment := range segments[1:] {
		if word, ok := fixed[i+1]; ok && !equalFoldASCII(segment, word) {
			return "", false
		}
		if segment == "" || segment == "." || segment == ".." {
			return "", false
		}
		path.WriteString("/" + url.PathEscape(segment))
	}
	return path.String(), true
}

// notAsked is a door the collector did not ask about, its credentials
// refused in the collector's own words.
func notAsked(call, on, readAt, why string) door {
	return door{
		credentials: Credentials{Status: StatusRefused, ReadAt: readAt, Items: []json.RawMessage{}},
		listed:      listed{status: StatusRefused, refused: &Refused{Call: call, On: on, Code: unanswered, Message: why}},
	}
}

// armResource is one ARM credential as the bundle keeps it: its id, name,
// type and properties members, in the order and as many times as ARM wrote
// them, each value byte for byte, and nothing else, so systemData, which
// names the people who created and changed it, is dropped. Member names
// are matched in any ASCII case, as the engine's parser reads them, so a
// member ARM spelt otherwise is kept rather than lost. An item that is not
// a JSON object is not kept, since nothing in it could be told from a
// person's name, and ok says so.
func armResource(raw json.RawMessage) (kept json.RawMessage, ok bool) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if open, err := decoder.Token(); err != nil || open != json.Delim('{') {
		return nil, false
	}
	var out bytes.Buffer
	out.WriteByte('{')
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return nil, false
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, false
		}
		name, isName := key.(string)
		if !isName || !slices.ContainsFunc([]string{"id", "name", "type", "properties"}, func(member string) bool {
			return len(name) == len(member) && azureAtFold(name, 0, member)
		}) {
			continue
		}
		if out.Len() > 1 {
			out.WriteByte(',')
		}
		quoted, err := json.Marshal(name)
		if err != nil {
			return nil, false
		}
		out.Write(quoted)
		out.WriteByte(':')
		out.Write(value)
	}
	out.WriteByte('}')
	return out.Bytes(), true
}

// isObject is whether raw is a JSON object, as every credential Graph lists
// is.
func isObject(raw json.RawMessage) bool {
	open, err := json.NewDecoder(bytes.NewReader(raw)).Token()
	return err == nil && open == json.Delim('{')
}

// credentialOf is whether kept, an ARM credential as armResource keeps it,
// names itself one of identity's credentials in every id member it writes,
// in any ASCII case, as ARM writes a credential's ID: the identity's own
// ID, then /federatedIdentityCredentials/ and a name that is not empty, "."
// or ".." and holds no "/". An item that writes no id is not known to be
// the identity's at all. It is the rule of the engine's credentialOf
// (internal/report/azurebundle.go), which refuses a whole bundle holding a
// credential that breaks it, read the same way: each member's name and
// value as encoding/json's tokens give them.
func credentialOf(identity string, kept json.RawMessage) bool {
	under := identity + "/federatedIdentityCredentials/"
	decoder := json.NewDecoder(bytes.NewReader(kept))
	if open, err := decoder.Token(); err != nil || open != json.Delim('{') {
		return false
	}
	ids := 0
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return false
		}
		if name, _ := key.(string); !equalFoldASCII(name, "id") {
			var skipped json.RawMessage
			if decoder.Decode(&skipped) != nil {
				return false
			}
			continue
		}
		ids++
		value, err := decoder.Token()
		id, isString := value.(string)
		if err != nil || !isString || len(id) < len(under) || !equalFoldASCII(id[:len(under)], under) {
			return false
		}
		if name := id[len(under):]; name == "" || name == "." || name == ".." || strings.Contains(name, "/") {
			return false
		}
	}
	return ids > 0
}

// once is items with only the first of those whose keys are one ID in any
// ASCII case, and the key of each item kept that others shared, in the
// items' order. The engine compares the IDs of a bundle's applications,
// subscriptions and identities so, and refuses a whole bundle that holds
// one twice (ReadAzureBundle in internal/report/azurebundle.go).
func once[T any](items []T, key func(T) string) (kept []T, repeated []string) {
	kept = make([]T, 0, len(items))
	at := map[string]int{}
	named := map[string]bool{}
	for _, item := range items {
		folded := foldASCII(key(item))
		first, seen := at[folded]
		if !seen {
			at[folded] = len(kept)
			kept = append(kept, item)
			continue
		}
		if !named[folded] {
			named[folded] = true
			repeated = append(repeated, key(kept[first]))
		}
	}
	return kept, repeated
}

// notKept ends a limit line on the n items it says were not kept.
func notKept(n int) string {
	if n == 1 {
		return "so it is not kept"
	}
	return "so they are not kept"
}

// sortedByID is items sorted by each one's own id member, then by its
// bytes, so the same credentials in any order give the same list. An item
// without a string id sorts as if its id were empty.
func sortedByID(items []json.RawMessage) []json.RawMessage {
	type keyed struct {
		id  string
		raw json.RawMessage
	}
	keys := make([]keyed, len(items))
	for i, raw := range items {
		var item struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(raw, &item) != nil {
			item.ID = ""
		}
		keys[i] = keyed{item.ID, raw}
	}
	slices.SortStableFunc(keys, func(a, b keyed) int {
		if c := strings.Compare(a.id, b.id); c != 0 {
			return c
		}
		return bytes.Compare(a.raw, b.raw)
	})
	sorted := make([]json.RawMessage, len(keys))
	for i, k := range keys {
		sorted[i] = k.raw
	}
	return sorted
}

// note writes a list's refusal and limit into the bundle.
func (c *collection) note(bundle *Bundle, got listed) {
	if got.refused != nil {
		bundle.Refused = append(bundle.Refused, *got.refused)
	}
	if got.limit != "" {
		bundle.Limits = append(bundle.Limits, got.limit)
	}
}

// finish takes people out of what Microsoft and the collector said, then
// sorts the refusals and the limits, so the bundle reads the same whichever
// call answered first. The passes, in order, on every refusal's message, every
// code Microsoft wrote, and every limit line:
//
//  1. Each exact name the access tokens gave, longest first, with no
//     boundary read: a name glued to other letters still goes, and
//     removing too much keeps nothing. A limit line is the exception in
//     one way only: a call the bundle names and an ID of a door or a
//     subscription it holds stand whole in it, since the engine finds the
//     door a limit is about by " for <its ID> ", and a short name, as a
//     surname can be, cut out of "Microsoft.ManagedIdentity" would leave
//     the door's limit unfound and the door said to be read in part for no
//     reason. Those bytes are already in the bundle as they stand, so
//     keeping them shows nothing new. A refusal's message and code are
//     Microsoft's, and the engine finds its door by the refusal's own
//     member, so their names all go.
//  2. The grammar.
//  3. For words that are the collector's, the home directory becomes "~".
//     Microsoft's words are Microsoft's, and only the passes above read
//     them.
//  4. The grammar again, so the collector's last act is the grammar's and
//     the engine's own strip, reading the bundle, changes nothing written
//     here.
func (c *collection) finish(bundle *Bundle) {
	names := c.people.longestFirst()
	whole := keptWhole(bundle)
	strip := func(text string, ours bool, kept wholeTexts) string {
		text = withoutNames(text, names, kept)
		text = withoutAzurePeople(text)
		if ours {
			text = withoutHome(text, c.Home)
		}
		return withoutAzurePeople(text)
	}
	for i := range bundle.Refused {
		ours := bundle.Refused[i].Code == unanswered
		bundle.Refused[i].Message = strip(bundle.Refused[i].Message, ours, wholeTexts{})
		// Microsoft's code is a word it chose, as its message is, and goes
		// through the same strip. The collector's own code stays whole: a
		// short name cut out of it would leave the refusal no longer known
		// as one the collector wrote, to its own report and to the engine.
		if !ours {
			bundle.Refused[i].Code = strip(bundle.Refused[i].Code, false, wholeTexts{})
		}
	}
	for i := range bundle.Limits {
		bundle.Limits[i] = strip(bundle.Limits[i], true, whole)
	}
	slices.SortFunc(bundle.Refused, func(a, b Refused) int {
		return compareKeys([]string{a.Call, a.On, a.Code, a.Message}, []string{b.Call, b.On, b.Code, b.Message})
	})
	slices.Sort(bundle.Limits)
}

// wholeTexts are texts a name is never taken out of, found by their first
// byte: the lengths of those starting with each byte, longest first, so
// that a line is read once, each byte looked up against the few lengths
// that can start there, however many doors the tenant holds.
type wholeTexts struct {
	texts   map[string]bool
	lengths map[byte][]int
}

// keptWhole is what a limit line keeps whole: every call the bundle names,
// the ID of every door and subscription it holds, the IDs of every
// agentIdentityBlueprint and agentIdentity it lists, the IDs of every
// vendor's principal, of its app role assignments and of every resource
// principal it holds, and the IDs of every registration definition,
// registration assignment and resource group it lists, and the scope of
// each subscription's own registration assignments.
func keptWhole(bundle *Bundle) wholeTexts {
	kept := []string{callApplications, callBlueprints, callAgentIdentities, callApplicationCredentials, callBlueprintCredentials,
		callServicePrincipals, callAppRoleAssignments, callPermissionGrants, callResourcePrincipal, callSubscriptions, callIdentities, callIdentityCredentials,
		callRegistrationDefinitions, callRegistrationAssignments, callResourceGroups, callRoleDefinition}
	for _, app := range bundle.Applications.Items {
		kept = append(kept, app.ID)
	}
	for _, b := range bundle.Blueprints.Items {
		kept = append(kept, b.ID, b.AppID)
	}
	for _, a := range bundle.AgentIdentities.Items {
		kept = append(kept, a.ID, a.BlueprintID)
	}
	for _, v := range bundle.ServicePrincipals.Vendors {
		kept = append(kept, v.ID, v.AppID)
		for _, a := range v.AppRoleAssignments.Items {
			kept = append(kept, a.ID)
		}
	}
	for _, r := range bundle.ResourcePrincipals {
		kept = append(kept, r.ID)
	}
	for _, sub := range bundle.Subscriptions.Items {
		kept = append(kept, sub.SubscriptionID, "/subscriptions/"+sub.SubscriptionID)
		for _, identity := range sub.Identities.Items {
			kept = append(kept, identity.ID)
		}
		for _, d := range sub.RegistrationDefinitions.Items {
			kept = append(kept, d.ID)
		}
		for _, a := range sub.RegistrationAssignments.Items {
			kept = append(kept, a.ID)
		}
		for _, g := range sub.ResourceGroups.Items {
			kept = append(kept, g.ID)
		}
	}
	w := wholeTexts{texts: map[string]bool{}, lengths: map[byte][]int{}}
	for _, text := range kept {
		if text == "" || w.texts[text] {
			continue
		}
		w.texts[text] = true
		if !slices.Contains(w.lengths[text[0]], len(text)) {
			w.lengths[text[0]] = append(w.lengths[text[0]], len(text))
		}
	}
	for first := range w.lengths {
		slices.SortFunc(w.lengths[first], func(a, b int) int { return b - a })
	}
	return w
}

// at is the length of the longest text kept whole that line holds at i, or
// 0 when none starts there.
func (w wholeTexts) at(line string, i int) int {
	for _, n := range w.lengths[line[i]] {
		if i+n <= len(line) && w.texts[line[i:i+n]] {
			return n
		}
	}
	return 0
}

// withoutNames is text with each of names, longest first, written
// "(removed)", but for the texts kept whole, which stand as they are: the
// leftmost one kept whole, and the longest of those starting there, is
// passed over, and the names are taken out of what lies between.
func withoutNames(text string, names []string, kept wholeTexts) string {
	if len(names) == 0 {
		return text
	}
	removed := func(part string) string {
		for _, name := range names {
			part = strings.ReplaceAll(part, name, azureRemoved)
		}
		return part
	}
	var out strings.Builder
	from := 0
	for i := 0; i < len(text); {
		n := kept.at(text, i)
		if n == 0 {
			i++
			continue
		}
		out.WriteString(removed(text[from:i]))
		out.WriteString(text[i : i+n])
		i += n
		from = i
	}
	out.WriteString(removed(text[from:]))
	return out.String()
}

// withoutHome is message with home written "~" wherever it stands, in the
// form Go joins paths in, filepath.Clean's, and as given when that
// differs, the clean form first. Nothing is replaced for an empty home, a
// relative one, or the file system's root, whose every separator would
// become "~". No boundary is read: removing too much keeps nothing.
func withoutHome(message, home string) string {
	if home == "" {
		return message
	}
	clean := filepath.Clean(home)
	if !filepath.IsAbs(clean) || filepath.Dir(clean) == clean {
		return message
	}
	message = strings.ReplaceAll(message, clean, "~")
	if home != clean {
		message = strings.ReplaceAll(message, home, "~")
	}
	return message
}

// each runs read(i) for every i below n, at most concurrency at once, and
// returns when all have.
func (c *collection) each(n int, read func(i int)) {
	slots := make(chan struct{}, concurrency)
	var done sync.WaitGroup
	for i := range n {
		slots <- struct{}{}
		done.Add(1)
		go func() {
			defer done.Done()
			defer func() { <-slots }()
			read(i)
		}()
	}
	done.Wait()
}

// explain names a call on the explain writer before it is made. What it
// reads can hold an ID ARM answered, a resource group's or an identity's,
// and the writer is a terminal's standard error, so the C0 controls, line
// breaks among them, DEL and the C1 controls are dropped from it: an
// escape sequence could retitle or clear the terminal, and a carriage
// return or a line break could draw a line the collector never wrote.
// Each line is single-line text, its newline the format's own. call is
// always one of the collector's templates.
func (c *collection) explain(call, reads string) {
	if c.Explain == nil {
		return
	}
	c.explainMu.Lock()
	defer c.explainMu.Unlock()
	fmt.Fprintf(c.Explain, "cloudarq-collect: calling %s: %s\n", call, withoutControls(reads))
}

// withoutControls is text without the characters a terminal acts on rather
// than shows: the C0 controls, DEL and the C1 controls.
func withoutControls(text string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			return -1
		}
		return r
	}, text)
}

// IsGUID is whether s is a GUID as Microsoft writes one: 8-4-4-4-12
// hexadecimal digits, in either case. It is the form the collector
// requires of a tenant's ID, whether the person gave it or az named it,
// and of every ID it puts in a request's path.
func IsGUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F') {
				return false
			}
		}
	}
	return true
}

// equalFoldASCII is whether a and b are the same bytes but for the case of
// ASCII letters. It folds by hand, not with strings.EqualFold, whose
// Unicode tables are the compiling toolchain's: a host, a path or an ID
// that differs in a letter beyond ASCII is another one on every build.
func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}

// foldASCII is s with its ASCII letters in lower case and every other byte
// as it is, so that two IDs fold alike exactly when equalFoldASCII holds of
// them.
func foldASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// compareKeys orders two rows by their keys in turn.
func compareKeys(a, b []string) int {
	for i := range a {
		if c := strings.Compare(a[i], b[i]); c != 0 {
			return c
		}
	}
	return 0
}

// counted is n and its noun, singular or plural.
func counted(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

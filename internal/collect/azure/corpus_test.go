package azure

import (
	"context"
	"encoding/json"
	"flag"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The corpus of Azure bundles is the collector's own output for scripted
// tenants, one directory each with the rationale that says why the bundle
// is what the collector must write. The engine reads it; this test keeps
// it the collector's.
var update = flag.Bool("update", false, "write the corpus's bundles from this run, then read the rationale beside each and say why the new bundle is right")

const corpus = "../../../testdata/azure-bundles"

// The IDs the corpus's tenants hold, each visibly made up: three
// applications, a fourth that is an agentIdentityBlueprint and its appId,
// two agentIdentity objects, the appId of a blueprint registered in
// another tenant, and two subscriptions.
const (
	corpusApp1         = "a1000000-0000-4000-8000-0000000000a1"
	corpusApp2         = "a2000000-0000-4000-8000-0000000000a2"
	corpusApp3         = "a3000000-0000-4000-8000-0000000000a3"
	corpusBlueprint    = "a4000000-0000-4000-8000-0000000000a4"
	corpusBlueprintApp = "b4000000-0000-4000-8000-0000000000a4"
	corpusAgent1       = "ad000000-0000-4000-8000-0000000000d1"
	corpusAgent2       = "ad000000-0000-4000-8000-0000000000d2"
	corpusVendorApp    = "bf000000-0000-4000-8000-0000000000f9"
	corpusSub1         = "51000000-0000-4000-8000-0000000000b1"
	corpusSub2         = "52000000-0000-4000-8000-0000000000b2"
)

// The service principals of the corpus's tenants: the first application's,
// Microsoft Graph's and two more of Microsoft's, two vendors' registered
// in the vendor tenant, and the vendor tenant's blueprint's, whose appId is
// the one corpusVendorApp names; the two app roles of Microsoft Graph's
// principal the vendors are granted; and the object IDs of the two people
// a vendor holds a grant for each of, which no bundle may hold.
const (
	corpusOwnPrincipal = "50000000-0000-4000-8000-0000000000a1"
	corpusGraph        = "5e000000-0000-4000-8000-0000000000e1"
	corpusGraphApp     = "6e000000-0000-4000-8000-0000000000e1"
	corpusExchange     = "5e000000-0000-4000-8000-0000000000e2"
	corpusPortal       = "5e000000-0000-4000-8000-0000000000e3"
	corpusVendorA      = "5b000000-0000-4000-8000-0000000000f1"
	corpusVendorB      = "5b000000-0000-4000-8000-0000000000f2"
	corpusVendorTenant = "fb000000-0000-4000-8000-0000000000f1"
	corpusBlueprintSP  = "5b000000-0000-4000-8000-0000000000f9"
	corpusMailRead     = "7a000000-0000-4000-8000-0000000000e1"
	corpusUserReadAll  = "7a000000-0000-4000-8000-0000000000e2"
	corpusPersonOne    = "0c000000-0000-4000-8000-0000000000c1"
	corpusPersonTwo    = "0c000000-0000-4000-8000-0000000000c2"
)

// The principals every vendor case lists beside its vendors, the first
// application's own and Microsoft Graph's, the resource each vendor is
// granted on, with its two app roles; and the application every one of
// those cases holds, with its credential.
var (
	corpusOwnPrincipalItem = graphPrincipal(corpusOwnPrincipal, "b1000000-0000-4000-8000-0000000000a1", "deploy", "Application", tenant, "")
	corpusGraphItem        = graphPrincipal(corpusGraph, corpusGraphApp, "Microsoft Graph", "Application", microsoftServices, "Microsoft Corporation")
	corpusGraphResource    = graphResourcePrincipal(corpusGraph, corpusGraphApp, "Microsoft Graph",
		graphAppRole(corpusUserReadAll, "User.Read.All"), graphAppRole(corpusMailRead, "Mail.Read"))
	corpusDeployApp        = graphApp(corpusApp1, "b1000000-0000-4000-8000-0000000000a1", "deploy")
	corpusDeployCredential = ficGraph("c1000000-0000-4000-8000-000000000001", "github-main", github+`,"subject":"repo:acme/app:ref:refs/heads/main","description":null,`+audience+`,"claimsMatchingExpression":null`)
)

var (
	corpusID1 = identityID(corpusSub1, "ci", "deployer")
	corpusID2 = identityID(corpusSub1, "ci", "runner")
	corpusID3 = identityID(corpusSub2, "partner", "reporter")
)

// ficGraph is a federated identity credential as Graph's beta lists one:
// its id and name, then members, written as JSON members.
func ficGraph(id, name, members string) string {
	return `{"id":"` + id + `","name":"` + name + `",` + members + `}`
}

// ficARM is a federated identity credential as ARM lists one under
// identity, systemData and all, its properties written as JSON members.
func ficARM(identity, name, properties string) string {
	return `{"id":"` + identity + `/federatedIdentityCredentials/` + name + `","name":"` + name +
		`","type":"Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials",` +
		`"systemData":{"createdBy":"ops@contoso.com","createdByType":"User","createdAt":"2026-09-01T08:00:00Z"},` +
		`"properties":{` + properties + `}}`
}

const (
	github   = `"issuer":"https://token.actions.githubusercontent.com"`
	audience = `"audiences":["api://AzureADTokenExchange"]`
)

func expression(value string) string {
	return `"claimsMatchingExpression":{"value":"` + value + `","languageVersion":1}`
}

// tenantOf scripts a tenant of the applications in apps, each URI's answer
// beside it, of no agentIdentityBlueprint, no agentIdentity and no service
// principal, each list read whole, and of the subscriptions in subs, each
// holding no delegation and no resource group, the rest given by more,
// which may answer any of those lists otherwise.
func tenantOf(s *stand, apps []string, subs []string, more map[string][]reply) {
	s.on(appsURI, ok(graphPage("", apps...))...)
	s.on(blueprintsURI, ok(graphPage(""))...)
	s.on(agentIdentitiesURI, ok(graphPage(""))...)
	s.on(principalsURI, ok(graphPage(""))...)
	s.on(subsURI, ok(armPage("", subs...))...)
	for _, sub := range subs {
		var listed struct {
			SubscriptionID string `json:"subscriptionId"`
		}
		if err := json.Unmarshal([]byte(sub), &listed); err == nil && IsGUID(listed.SubscriptionID) {
			noDelegations(s, listed.SubscriptionID)
		}
	}
	for uri, replies := range more {
		s.on(uri, replies...)
	}
}

// The two credentials of the corpus's blueprint, as Graph's beta lists
// them: one classic, one flexible.
var (
	blueprintClassic = ficGraph("c4000000-0000-4000-8000-000000000001", "github-travel-production",
		github+`,"subject":"repo:acme/travel:environment:production","description":null,`+audience+`,"claimsMatchingExpression":null`)
	blueprintFlexible = ficGraph("c4000000-0000-4000-8000-000000000002", "github-travel-branches",
		github+`,"subject":null,"description":null,`+audience+`,`+expression("claims['sub'] matches 'repo:acme/travel:ref:refs/heads/*' and claims['repository_id'] eq '456790'"))
	refusedGraphList = reply{status: 403, body: graphError("Authorization_RequestDenied", "Insufficient privileges to complete the operation.")}
)

// corpusPeople is what a case's access tokens say of whoever signed in,
// by case; the tokens of a case it does not name name no one.
var corpusPeople = map[string]map[string]any{
	"14-short-name": {"name": "Rowan Ma", "given_name": "Rowan", "family_name": "Ma"},
}

var corpusCases = []struct {
	name   string
	script func(s *stand)
}{
	{"01-classic-application", func(s *stand) {
		tenantOf(s, []string{graphApp(corpusApp1, "b1000000-0000-4000-8000-0000000000a1", "deploy")}, []string{armSubscription(corpusSub1, tenant, "production")},
			map[string][]reply{
				appCredsURI(corpusApp1): ok(graphPage("",
					ficGraph("c1000000-0000-4000-8000-000000000002", "github-production", github+`,"subject":"repo:acme/app:environment:production","description":null,`+audience+`,"claimsMatchingExpression":null`),
					ficGraph("c1000000-0000-4000-8000-000000000001", "github-main", github+`,"subject":"repo:acme/app:ref:refs/heads/main","description":"deploys from main",`+audience+`,"claimsMatchingExpression":null`))),
				identitiesURI(corpusSub1): ok(armPage("")),
			})
	}},
	{"02-flexible-application", func(s *stand) {
		tenantOf(s, []string{graphApp(corpusApp1, "b1000000-0000-4000-8000-0000000000a1", "deploy")}, []string{armSubscription(corpusSub1, tenant, "production")},
			map[string][]reply{
				appCredsURI(corpusApp1): ok(graphPage("",
					ficGraph("c1000000-0000-4000-8000-000000000001", "github-any-branch", github+`,"subject":null,"description":null,`+audience+`,`+
						expression("claims['sub'] matches 'repo:acme/app:ref:refs/heads/*' and claims['repository_id'] eq '456789'")))),
				identitiesURI(corpusSub1): ok(armPage("")),
			})
	}},
	{"03-subject-and-expression", func(s *stand) {
		tenantOf(s, []string{graphApp(corpusApp1, "b1000000-0000-4000-8000-0000000000a1", "deploy")}, []string{armSubscription(corpusSub1, tenant, "production")},
			map[string][]reply{
				appCredsURI(corpusApp1): ok(graphPage("",
					ficGraph("c1000000-0000-4000-8000-000000000001", "github-both", github+`,"subject":"repo:acme/app:ref:refs/heads/main","description":null,`+audience+`,`+
						expression("claims['sub'] matches 'repo:acme/*' and claims['repository_id'] eq '456789'")))),
				identitiesURI(corpusSub1): ok(armPage("")),
			})
	}},
	{"04-no-issuer", func(s *stand) {
		tenantOf(s, []string{graphApp(corpusApp1, "b1000000-0000-4000-8000-0000000000a1", "deploy")}, []string{armSubscription(corpusSub1, tenant, "production")},
			map[string][]reply{
				appCredsURI(corpusApp1): ok(graphPage("",
					ficGraph("c1000000-0000-4000-8000-000000000001", "github-main-no-issuer", `"subject":"repo:acme/app:ref:refs/heads/main","description":null,`+audience+`,"claimsMatchingExpression":null`))),
				identitiesURI(corpusSub1): ok(armPage("")),
			})
	}},
	{"05-identity-at-preview", func(s *stand) {
		tenantOf(s, nil, []string{armSubscription(corpusSub1, tenant, "production")},
			map[string][]reply{
				identitiesURI(corpusSub1): ok(armPage("", armIdentity(corpusID1, "deployer", "c1000000-0000-4000-8000-0000000000c1", "d1000000-0000-4000-8000-0000000000d1", "ops@contoso.com"))),
				identityCredsURI(corpusID1, "2025-01-31-preview"): ok(armPage("",
					ficARM(corpusID1, "github-tags", github+`,`+audience+`,`+expression("claims['sub'] matches 'repo:acme/infra:ref:refs/tags/v*' and claims['repository_id'] eq '456789'")),
					ficARM(corpusID1, "github-main", github+`,"subject":"repo:acme/infra:ref:refs/heads/main",`+audience))),
			})
	}},
	{"06-identity-at-stable", func(s *stand) {
		tenantOf(s, nil, []string{armSubscription(corpusSub1, tenant, "production")},
			map[string][]reply{
				identitiesURI(corpusSub1): ok(armPage("", armIdentity(corpusID1, "deployer", "c1000000-0000-4000-8000-0000000000c1", "d1000000-0000-4000-8000-0000000000d1", "ops@contoso.com"))),
				identityCredsURI(corpusID1, "2025-01-31-preview"): {{status: 400, body: armError("NoRegisteredProviderFound",
					"No registered resource provider found for location 'eastus' and API version '2025-01-31-preview' for type 'userAssignedIdentities/federatedIdentityCredentials'.")}},
				identityCredsURI(corpusID1, "2024-11-30"): ok(armPage("", ficARM(corpusID1, "github-tags", github+`,`+audience))),
			})
	}},
	{"07-application-refused", func(s *stand) {
		tenantOf(s, []string{graphApp(corpusApp2, "b2000000-0000-4000-8000-0000000000a2", "billing"), graphApp(corpusApp1, "b1000000-0000-4000-8000-0000000000a1", "deploy")},
			[]string{armSubscription(corpusSub1, tenant, "production")},
			map[string][]reply{
				appCredsURI(corpusApp1): ok(graphPage("",
					ficGraph("c1000000-0000-4000-8000-000000000001", "github-main", github+`,"subject":"repo:acme/app:ref:refs/heads/main","description":null,`+audience+`,"claimsMatchingExpression":null`))),
				appCredsURI(corpusApp2):   {{status: 403, body: graphError("Authorization_RequestDenied", "Insufficient privileges to complete the operation.")}},
				identitiesURI(corpusSub1): ok(armPage("")),
			})
	}},
	{"08-subscriptions-refused", func(s *stand) {
		tenantOf(s, []string{graphApp(corpusApp1, "b1000000-0000-4000-8000-0000000000a1", "deploy")}, nil,
			map[string][]reply{
				appCredsURI(corpusApp1): ok(graphPage("",
					ficGraph("c1000000-0000-4000-8000-000000000001", "github-main", github+`,"subject":"repo:acme/app:ref:refs/heads/main","description":null,`+audience+`,"claimsMatchingExpression":null`))),
				subsURI: {{status: 403, body: armError("AuthorizationFailed",
					"The client 'reader@contoso.com' with object id '0c000000-0000-4000-8000-0000000000e1' does not have authorization to perform action 'Microsoft.Resources/subscriptions/read' over scope '/'.")}},
			})
	}},
	{"09-applications-partial", func(s *stand) {
		page2 := "/v1.0/applications?$select=id,appId,displayName,signInAudience&$top=999&$skiptoken=page2"
		tenantOf(s, nil, []string{armSubscription(corpusSub1, tenant, "production")},
			map[string][]reply{
				appsURI: ok(graphPage(s.base+page2, graphApp(corpusApp2, "b2000000-0000-4000-8000-0000000000a2", "billing"), graphApp(corpusApp1, "b1000000-0000-4000-8000-0000000000a1", "deploy"))),
				page2:   {{status: 429, header: http.Header{"Retry-After": {"2"}}, body: graphError("TooManyRequests", "Too many requests.")}},
				appCredsURI(corpusApp1): ok(graphPage("",
					ficGraph("c1000000-0000-4000-8000-000000000001", "github-main", github+`,"subject":"repo:acme/app:ref:refs/heads/main","description":null,`+audience+`,"claimsMatchingExpression":null`))),
				appCredsURI(corpusApp2):   ok(graphPage("")),
				identitiesURI(corpusSub1): ok(armPage("")),
			})
	}},
	{"10-many-doors", func(s *stand) {
		tenantOf(s,
			[]string{graphApp(corpusApp3, "b3000000-0000-4000-8000-0000000000a3", "audit"), graphApp(corpusApp1, "b1000000-0000-4000-8000-0000000000a1", "deploy"),
				graphApp(corpusApp2, "b2000000-0000-4000-8000-0000000000a2", "billing")},
			[]string{armSubscription(corpusSub2, otherTenant, "partner reporting"), armSubscription(corpusSub1, tenant, "production")},
			map[string][]reply{
				appCredsURI(corpusApp1): ok(graphPage("",
					ficGraph("c1000000-0000-4000-8000-000000000001", "github-main", github+`,"subject":"repo:acme/app:ref:refs/heads/main","description":null,`+audience+`,"claimsMatchingExpression":null`))),
				appCredsURI(corpusApp2): ok(graphPage("",
					ficGraph("c2000000-0000-4000-8000-000000000001", "gitlab-billing", `"issuer":"https://gitlab.com","subject":"project_path:acme/billing:ref_type:branch:ref:main","description":null,`+audience+`,"claimsMatchingExpression":null`))),
				appCredsURI(corpusApp3): ok(graphPage("")),
				identitiesURI(corpusSub1): ok(armPage("",
					armIdentity(corpusID2, "runner", "c2000000-0000-4000-8000-0000000000c2", "d2000000-0000-4000-8000-0000000000d2", "ops@contoso.com"),
					armIdentity(corpusID1, "deployer", "c1000000-0000-4000-8000-0000000000c1", "d1000000-0000-4000-8000-0000000000d1", "ops@contoso.com"))),
				identitiesURI(corpusSub2): ok(armPage("",
					armIdentity(corpusID3, "reporter", "c3000000-0000-4000-8000-0000000000c3", "d3000000-0000-4000-8000-0000000000d3", "partner@fabrikam.example"))),
				identityCredsURI(corpusID1, "2025-01-31-preview"): ok(armPage("",
					ficARM(corpusID1, "github-infra", github+`,"subject":"repo:acme/infra:environment:production",`+audience))),
				identityCredsURI(corpusID2, "2025-01-31-preview"): ok(armPage("",
					ficARM(corpusID2, "aks-runner", `"issuer":"https://eastus.oic.prod-aks.azure.com/eeeeeeee-0000-4000-8000-000000000000/f0000000-0000-4000-8000-0000000000f1/","subject":"system:serviceaccount:ci:runner",`+audience))),
				identityCredsURI(corpusID3, "2025-01-31-preview"): ok(armPage("",
					ficARM(corpusID3, "github-reports", github+`,`+audience+`,`+expression("claims['sub'] matches 'repo:fabrikam/reports:*' and claims['repository_owner_id'] eq '654321'")))),
			})
	}},
	{"11-empty-tenant", func(s *stand) {
		tenantOf(s, nil, nil, nil)
	}},
	{"12-github-repository-owner", func(s *stand) {
		tenantOf(s, []string{graphApp(corpusApp1, "b1000000-0000-4000-8000-0000000000a1", "deploy")}, []string{armSubscription(corpusSub1, tenant, "production")},
			map[string][]reply{
				appCredsURI(corpusApp1): ok(graphPage("",
					ficGraph("c1000000-0000-4000-8000-000000000001", "github-acme-org", github+`,"subject":null,"description":"any repository acme owns",`+audience+`,`+
						expression("claims['sub'] matches 'repo:acme/*' and claims['repository_owner_id'] eq '123456'")))),
				identitiesURI(corpusSub1): ok(armPage("")),
			})
	}},
	{"13-doors-not-kept", func(s *stand) {
		visitor := identityID(corpusSub2, "ci", "visitor")
		tenantOf(s,
			[]string{graphApp(corpusApp1, "b1000000-0000-4000-8000-0000000000a1", "deploy"), graphApp("a9000000/../../users", "b9000000-0000-4000-8000-0000000000a9", "odd"),
				graphApp(corpusApp3, "audit", "audit"), graphApp(corpusApp2, "b2000000-0000-4000-8000-0000000000a2", "billing"),
				graphApp(corpusApp2, "b2000000-0000-4000-8000-0000000000a2", "billing, again")},
			[]string{armSubscription(corpusSub1, tenant, "production"), armSubscription("production", tenant, "named by its name")},
			map[string][]reply{
				appCredsURI(corpusApp1): ok(graphPage("", `"github-main"`,
					ficGraph("c1000000-0000-4000-8000-000000000001", "github-main", github+`,"subject":"repo:acme/app:ref:refs/heads/main","description":null,`+audience+`,"claimsMatchingExpression":null`))),
				appCredsURI(corpusApp2): ok(graphPage("")),
				identitiesURI(corpusSub1): ok(armPage("",
					armIdentity(corpusID1, "deployer", "c1000000-0000-4000-8000-0000000000c1", "d1000000-0000-4000-8000-0000000000d1", "ops@contoso.com"),
					armIdentity(visitor, "visitor", "c9000000-0000-4000-8000-0000000000c9", "d9000000-0000-4000-8000-0000000000d9", "ops@contoso.com"),
					armIdentity(corpusID1, "deployer, again", "c1000000-0000-4000-8000-0000000000c1", "d1000000-0000-4000-8000-0000000000d1", "ops@contoso.com"))),
				identityCredsURI(corpusID1, "2025-01-31-preview"): ok(armPage("",
					ficARM(corpusID1, "github-infra", github+`,"subject":"repo:acme/infra:environment:production",`+audience),
					ficARM(corpusID2, "borrowed", github+`,"subject":"repo:acme/infra:environment:production",`+audience))),
			})
	}},
	{"14-short-name", func(s *stand) {
		tenantOf(s, []string{graphApp(corpusApp1, "b1000000-0000-4000-8000-0000000000a1", "deploy")}, []string{armSubscription(corpusSub1, tenant, "production")},
			map[string][]reply{
				appCredsURI(corpusApp1): {{status: 403, body: graphError("Authorization_RequestDenied", "Rowan Ma is not an owner of this application.")}},
				identitiesURI(corpusSub1): ok(armPage("",
					armIdentity(corpusID2, "runner", "c2000000-0000-4000-8000-0000000000c2", "d2000000-0000-4000-8000-0000000000d2", "ops@contoso.com"),
					armIdentity(corpusID1, "deployer", "c1000000-0000-4000-8000-0000000000c1", "d1000000-0000-4000-8000-0000000000d1", "ops@contoso.com"))),
				identityCredsURI(corpusID1, "2025-01-31-preview"): ok(armPage("",
					ficARM(corpusID1, "github-infra", github+`,"subject":"repo:acme/infra:environment:production",`+audience),
					ficARM(corpusID2, "borrowed", github+`,"subject":"repo:acme/infra:environment:production",`+audience))),
				identityCredsURI(corpusID2, "2025-01-31-preview"): ok(armPage("")),
			})
	}},
	{"15-blueprint-and-its-identities", func(s *stand) {
		tenantOf(s, []string{graphApp(corpusApp1, "b1000000-0000-4000-8000-0000000000a1", "deploy"), graphApp(corpusBlueprint, corpusBlueprintApp, "travel helper")},
			[]string{armSubscription(corpusSub1, tenant, "production")},
			map[string][]reply{
				blueprintsURI:      ok(graphPage("", graphBlueprint(corpusBlueprint, corpusBlueprintApp))),
				agentIdentitiesURI: ok(graphPage("", graphAgentIdentity(corpusAgent2, corpusBlueprintApp), graphAgentIdentity(corpusAgent1, corpusBlueprintApp))),
				appCredsURI(corpusApp1): ok(graphPage("",
					ficGraph("c1000000-0000-4000-8000-000000000001", "github-main", github+`,"subject":"repo:acme/app:ref:refs/heads/main","description":null,`+audience+`,"claimsMatchingExpression":null`))),
				blueprintCredsURI(corpusBlueprint): ok(graphPage("", blueprintFlexible, blueprintClassic)),
				identitiesURI(corpusSub1):          ok(armPage("")),
			})
	}},
	{"16-blueprint-list-refused", func(s *stand) {
		tenantOf(s, []string{graphApp(corpusApp1, "b1000000-0000-4000-8000-0000000000a1", "deploy"), graphApp(corpusBlueprint, corpusBlueprintApp, "travel helper")},
			[]string{armSubscription(corpusSub1, tenant, "production")},
			map[string][]reply{
				blueprintsURI:      {refusedGraphList},
				agentIdentitiesURI: ok(graphPage("", graphAgentIdentity(corpusAgent1, corpusBlueprintApp))),
				appCredsURI(corpusApp1): ok(graphPage("",
					ficGraph("c1000000-0000-4000-8000-000000000001", "github-main", github+`,"subject":"repo:acme/app:ref:refs/heads/main","description":null,`+audience+`,"claimsMatchingExpression":null`))),
				blueprintCredsURI(corpusBlueprint): ok(graphPage("", blueprintClassic)),
				identitiesURI(corpusSub1):          ok(armPage("")),
			})
	}},
	{"17-identity-list-refused", func(s *stand) {
		tenantOf(s, []string{graphApp(corpusBlueprint, corpusBlueprintApp, "travel helper")},
			[]string{armSubscription(corpusSub1, tenant, "production")},
			map[string][]reply{
				blueprintsURI:                      ok(graphPage("", graphBlueprint(corpusBlueprint, corpusBlueprintApp))),
				agentIdentitiesURI:                 {refusedGraphList},
				blueprintCredsURI(corpusBlueprint): ok(graphPage("", blueprintClassic)),
				identitiesURI(corpusSub1):          ok(armPage("")),
			})
	}},
	{"18-blueprint-known-by-type", func(s *stand) {
		tenantOf(s, []string{graphApp(corpusApp1, "b1000000-0000-4000-8000-0000000000a1", "deploy"), graphBlueprintApp(corpusBlueprint, corpusBlueprintApp, "travel helper")},
			[]string{armSubscription(corpusSub1, tenant, "production")},
			map[string][]reply{
				blueprintsURI: {refusedGraphList},
				appCredsURI(corpusApp1): ok(graphPage("",
					ficGraph("c1000000-0000-4000-8000-000000000001", "github-main", github+`,"subject":"repo:acme/app:ref:refs/heads/main","description":null,`+audience+`,"claimsMatchingExpression":null`))),
				blueprintCredsURI(corpusBlueprint): ok(graphPage("", blueprintClassic)),
				identitiesURI(corpusSub1):          ok(armPage("")),
			})
	}},
	{"19-another-tenants-blueprint", func(s *stand) {
		tenantOf(s, []string{graphApp(corpusApp1, "b1000000-0000-4000-8000-0000000000a1", "deploy")}, []string{armSubscription(corpusSub1, tenant, "production")},
			map[string][]reply{
				agentIdentitiesURI: ok(graphPage("", graphAgentIdentity(corpusAgent1, corpusVendorApp))),
				appCredsURI(corpusApp1): ok(graphPage("",
					ficGraph("c1000000-0000-4000-8000-000000000001", "github-main", github+`,"subject":"repo:acme/app:ref:refs/heads/main","description":null,`+audience+`,"claimsMatchingExpression":null`))),
				identitiesURI(corpusSub1): ok(armPage("")),
			})
	}},
	{"20-vendor-application-and-tenant-wide-scopes", func(s *stand) {
		tenantOf(s, []string{corpusDeployApp}, []string{armSubscription(corpusSub1, tenant, "production")},
			map[string][]reply{
				principalsURI: ok(graphPage("", corpusGraphItem,
					graphPrincipal(corpusVendorA, "6b000000-0000-4000-8000-0000000000f1", "expense sync", "Application", corpusVendorTenant, "Fabrikam Ltd"), corpusOwnPrincipalItem)),
				assignmentsURI(corpusVendorA): ok(graphPage("", graphAssignment("Ab8AAAAAAEAAgAAAAAAAAPE", corpusVendorA, corpusGraph, corpusMailRead))),
				grantsURI(corpusVendorA): ok(graphPage("",
					graphGrant("Ab8AAAAAAEAAgAAAAAAAAPF", corpusVendorA, "AllPrincipals", "", corpusGraph, "openid profile offline_access User.Read Mail.Read"))),
				resourceURI(corpusGraph):  ok(corpusGraphResource),
				appCredsURI(corpusApp1):   ok(graphPage("", corpusDeployCredential)),
				identitiesURI(corpusSub1): ok(armPage("")),
			})
	}},
	{"21-vendor-per-user-grants", func(s *stand) {
		tenantOf(s, []string{corpusDeployApp}, []string{armSubscription(corpusSub1, tenant, "production")},
			map[string][]reply{
				principalsURI: ok(graphPage("", corpusOwnPrincipalItem, corpusGraphItem,
					graphPrincipal(corpusVendorB, "6b000000-0000-4000-8000-0000000000f2", "travel desk", "Application", corpusVendorTenant, ""))),
				assignmentsURI(corpusVendorB): ok(graphPage("")),
				grantsURI(corpusVendorB): ok(graphPage("",
					graphGrant("Ab8AAAAAAEAAgAAAAAAAAQ1", corpusVendorB, "Principal", corpusPersonTwo, corpusGraph, "openid Files.Read"),
					graphGrant("Ab8AAAAAAEAAgAAAAAAAAQ2", corpusVendorB, "Principal", corpusPersonOne, corpusGraph, "openid Files.Read"))),
				resourceURI(corpusGraph):  ok(corpusGraphResource),
				appCredsURI(corpusApp1):   ok(graphPage("", corpusDeployCredential)),
				identitiesURI(corpusSub1): ok(armPage("")),
			})
	}},
	{"22-verified-publisher-and-none", func(s *stand) {
		tenantOf(s, []string{corpusDeployApp}, []string{armSubscription(corpusSub1, tenant, "production")},
			map[string][]reply{
				principalsURI: ok(graphPage("",
					graphPrincipal(corpusVendorB, "6b000000-0000-4000-8000-0000000000f2", "travel desk", "Application", corpusVendorTenant, ""),
					corpusGraphItem, corpusOwnPrincipalItem,
					graphPrincipal(corpusVendorA, "6b000000-0000-4000-8000-0000000000f1", "expense sync", "Application", corpusVendorTenant, "Fabrikam Ltd"))),
				assignmentsURI(corpusVendorA): ok(graphPage("")),
				grantsURI(corpusVendorA):      ok(graphPage("", graphGrant("Ab8AAAAAAEAAgAAAAAAAAPF", corpusVendorA, "AllPrincipals", "", corpusGraph, "User.Read"))),
				assignmentsURI(corpusVendorB): ok(graphPage("")),
				grantsURI(corpusVendorB):      ok(graphPage("", graphGrant("Ab8AAAAAAEAAgAAAAAAAAQ3", corpusVendorB, "AllPrincipals", "", corpusGraph, "User.Read"))),
				resourceURI(corpusGraph):      ok(corpusGraphResource),
				appCredsURI(corpusApp1):       ok(graphPage("", corpusDeployCredential)),
				identitiesURI(corpusSub1):     ok(armPage("")),
			})
	}},
	{"23-vendor-blueprint-principal", func(s *stand) {
		tenantOf(s, []string{corpusDeployApp}, []string{armSubscription(corpusSub1, tenant, "production")},
			map[string][]reply{
				agentIdentitiesURI: ok(graphPage("", graphAgentIdentity(corpusAgent2, corpusVendorApp), graphAgentIdentity(corpusAgent1, corpusVendorApp))),
				principalsURI: ok(graphPage("", corpusOwnPrincipalItem, corpusGraphItem,
					typed("#microsoft.graph.agentIdentityBlueprintPrincipal",
						graphPrincipal(corpusBlueprintSP, corpusVendorApp, "travel concierge", "Application", corpusVendorTenant, "Fabrikam Ltd")),
					corpusAgentPrincipal(corpusAgent1, "concierge one"), corpusAgentPrincipal(corpusAgent2, "concierge two"))),
				assignmentsURI(corpusBlueprintSP): ok(graphPage("", graphAssignment("Ab8AAAAAAEAAgAAAAAAAAR1", corpusBlueprintSP, corpusGraph, corpusUserReadAll))),
				grantsURI(corpusBlueprintSP):      ok(graphPage("")),
				resourceURI(corpusGraph):          ok(corpusGraphResource),
				appCredsURI(corpusApp1):           ok(graphPage("", corpusDeployCredential)),
				identitiesURI(corpusSub1):         ok(armPage("")),
			})
	}},
	{"24-principals-refused", func(s *stand) {
		tenantOf(s, []string{corpusDeployApp}, []string{armSubscription(corpusSub1, tenant, "production")},
			map[string][]reply{
				principalsURI:             {refusedGraphList},
				appCredsURI(corpusApp1):   ok(graphPage("", corpusDeployCredential)),
				identitiesURI(corpusSub1): ok(armPage("")),
			})
	}},
	{"25-principals-partial-at-cap", func(s *stand) {
		again := principalsURI + "&$skiptoken=again"
		tenantOf(s, []string{corpusDeployApp}, []string{armSubscription(corpusSub1, tenant, "production")},
			map[string][]reply{
				principalsURI: ok(graphPage(s.base+again, corpusOwnPrincipalItem, corpusGraphItem,
					graphPrincipal(corpusVendorA, "6b000000-0000-4000-8000-0000000000f1", "expense sync", "Application", corpusVendorTenant, "Fabrikam Ltd"))),
				again:                         ok(graphPage(s.base + again)),
				assignmentsURI(corpusVendorA): ok(graphPage("", graphAssignment("Ab8AAAAAAEAAgAAAAAAAAPE", corpusVendorA, corpusGraph, corpusMailRead))),
				grantsURI(corpusVendorA):      ok(graphPage("")),
				resourceURI(corpusGraph):      ok(corpusGraphResource),
				appCredsURI(corpusApp1):       ok(graphPage("", corpusDeployCredential)),
				identitiesURI(corpusSub1):     ok(armPage("")),
			})
	}},
	{"26-microsoft-principals-only", func(s *stand) {
		tenantOf(s, []string{corpusDeployApp}, []string{armSubscription(corpusSub1, tenant, "production")},
			map[string][]reply{
				principalsURI: ok(graphPage("",
					graphPrincipal(corpusPortal, "6e000000-0000-4000-8000-0000000000e3", "Azure Portal", "Application", microsoftServices, "Microsoft Corporation"),
					corpusGraphItem,
					graphPrincipal(corpusExchange, "6e000000-0000-4000-8000-0000000000e2", "Office 365 Exchange Online", "Application", microsoftServices, "Microsoft Corporation"))),
				appCredsURI(corpusApp1):   ok(graphPage("", corpusDeployCredential)),
				identitiesURI(corpusSub1): ok(armPage("")),
			})
	}},
	{"27-delegation-at-subscription", func(s *stand) {
		scope := "/subscriptions/" + corpusSub1
		delegationOf(s, armDefinition(corpusSub1, "operations", managingTenant,
			`[`+armAuthorization(principalOne, "Jane Doe", roleReader)+`,`+armAuthorization(principalTwo, "Omar Haddad", roleContrib)+`,`+
				armAuthorization(principalOne, "Jane Doe", roleAccess, roleReader)+`]`,
			`[`+armEligible(principalOne, "Jane Doe", roleContrib, armPolicy("Azure", "PT8H"))+`,`+
				armEligible(principalThree, "Omar Haddad", roleContrib, armPolicy("Azure", "PT1H", [2]string{approverOne, "Approver Lee"}, [2]string{approverTwo, "lee@fabrikam.com"}))+`]`),
			map[string][]reply{
				scopeAssignmentsURI(scope): ok(armPage("", armAssignment(scope, "operations-at-subscription", definitionID(corpusSub1, "operations")))),
			}, "ci")
	}},
	{"28-delegation-at-resource-group", func(s *stand) {
		group := groupID(corpusSub1, "data")
		delegationOf(s, armDefinition(corpusSub1, "data", managingTenant, `[`+armAuthorization(principalTwo, "Omar Haddad", roleContrib)+`]`, `[]`)+","+
			armDefinition(corpusSub1, "idle", managingTenant, `[`+armAuthorization(principalOne, "Jane Doe", roleReader)+`]`, `[]`),
			map[string][]reply{
				scopeAssignmentsURI(group): ok(armPage("", armAssignment(group, "data-at-group", definitionID(corpusSub1, "data")))),
			}, "ci", "data")
	}},
	{"29-assignment-at-both-scopes", func(s *stand) {
		scope, group := "/subscriptions/"+corpusSub1, groupID(corpusSub1, "data")
		assignment := armAssignment(group, "data-at-group", definitionID(corpusSub1, "data"))
		delegationOf(s, armDefinition(corpusSub1, "data", managingTenant, `[`+armAuthorization(principalTwo, "Omar Haddad", roleContrib)+`]`, `[]`),
			map[string][]reply{
				scopeAssignmentsURI(scope): ok(armPage("", assignment)),
				scopeAssignmentsURI(group): ok(armPage("", assignment)),
			}, "data")
	}},
	{"30-delegation-to-own-tenant", func(s *stand) {
		scope := "/subscriptions/" + corpusSub1
		delegationOf(s, armDefinition(corpusSub1, "platform", tenant, `[`+armAuthorization(principalOne, "Jane Doe", roleContrib)+`]`, `[]`),
			map[string][]reply{
				scopeAssignmentsURI(scope): ok(armPage("", armAssignment(scope, "platform-at-subscription", definitionID(corpusSub1, "platform")))),
			})
	}},
	{"31-managed-by-a-tenant-not-read", func(s *stand) {
		scope := "/subscriptions/" + corpusSub1
		managed := strings.Replace(armSubscription(corpusSub1, tenant, "production"), `"managedByTenants":[]`,
			`"managedByTenants":[{"tenantId":"`+corpusOtherManager+`"},{"tenantId":"`+managingTenant+`"}]`, 1)
		delegationOf(s, armDefinition(corpusSub1, "operations", managingTenant, `[`+armAuthorization(principalOne, "Jane Doe", roleReader)+`]`, `[]`),
			map[string][]reply{
				subsURI:                    ok(armPage("", managed)),
				scopeAssignmentsURI(scope): ok(armPage("", armAssignment(scope, "operations-at-subscription", definitionID(corpusSub1, "operations")))),
			})
	}},
	{"32-delegations-refused", func(s *stand) {
		scope, group := "/subscriptions/"+corpusSub1, groupID(corpusSub1, "data")
		denied := reply{status: 403, body: armError("AuthorizationFailed", "The client 'jane@fabrikam.com' with object id '"+principalOne+
			"' does not have authorization to perform action 'Microsoft.ManagedServices/registrationDefinitions/read' over scope '"+scope+"' or the scope is invalid.")}
		delegationOf(s, "", map[string][]reply{
			definitionsURI(corpusSub1): {denied},
			scopeAssignmentsURI(scope): ok(armPage("", armAssignment(scope, "operations-at-subscription", definitionID(corpusSub1, "operations")))),
			scopeAssignmentsURI(group): {{status: 403, body: armError("AuthorizationFailed", "The client 'jane@fabrikam.com' with object id '"+principalOne+
				"' does not have authorization to perform action 'Microsoft.ManagedServices/registrationAssignments/read' over scope '"+group+"' or the scope is invalid.")}},
		}, "data")
	}},
	{"33-vendors-not-placed", func(s *stand) {
		tenantOf(s, []string{corpusDeployApp}, []string{armSubscription(corpusSub1, tenant, "production")},
			map[string][]reply{
				principalsURI: ok(graphPage("", corpusOwnPrincipalItem, corpusGraphItem,
					graphPrincipal(corpusVendorNoTenant, "6b000000-0000-4000-8000-0000000000f3", "ledger bridge", "Application", "", ""),
					graphPrincipal(corpusVendorNewType, "6b000000-0000-4000-8000-0000000000f4", "report relay", "Unlisted", corpusVendorTenant, ""))),
				assignmentsURI(corpusVendorNoTenant): ok(graphPage("", graphAssignment("Ab8AAAAAAEAAgAAAAAAAAS1", corpusVendorNoTenant, corpusGraph, corpusMailRead))),
				grantsURI(corpusVendorNoTenant):      ok(graphPage("")),
				assignmentsURI(corpusVendorNewType):  ok(graphPage("", graphAssignment("Ab8AAAAAAEAAgAAAAAAAAS2", corpusVendorNewType, corpusGraph, corpusUserReadAll))),
				grantsURI(corpusVendorNewType):       ok(graphPage("")),
				resourceURI(corpusGraph):             ok(corpusGraphResource),
				appCredsURI(corpusApp1):              ok(graphPage("", corpusDeployCredential)),
				identitiesURI(corpusSub1):            ok(armPage("")),
			})
	}},
}

// corpusVendorNoTenant and corpusVendorNewType are the vendors of case 33:
// an application's principal whose tenant Graph does not give, and one of
// a servicePrincipalType the collector does not know.
const (
	corpusVendorNoTenant = "5b000000-0000-4000-8000-0000000000f3"
	corpusVendorNewType  = "5b000000-0000-4000-8000-0000000000f4"
)

// corpusOtherManager is a tenant ARM's list of subscriptions says manages
// one, which no registration definition read names.
const corpusOtherManager = "fe000000-0000-4000-8000-0000000000e1"

// delegationOf scripts a tenant of one application read whole and one
// subscription with no identity, whose registration definitions are the
// JSON items in definitions, whose resource groups are groups, each with
// no assignment, and whose every role the definitions name is read; more
// answers any of those lists otherwise.
func delegationOf(s *stand, definitions string, more map[string][]reply, groups ...string) {
	answers := map[string][]reply{
		appCredsURI(corpusApp1):          ok(graphPage("", corpusDeployCredential)),
		identitiesURI(corpusSub1):        ok(armPage("")),
		definitionsURI(corpusSub1):       ok(`{"value":[` + definitions + `]}`),
		roleURI(corpusSub1, roleReader):  ok(armRole(corpusSub1, roleReader, "Reader")),
		roleURI(corpusSub1, roleContrib): ok(armRole(corpusSub1, roleContrib, "Contributor")),
		roleURI(corpusSub1, roleAccess):  ok(armRole(corpusSub1, roleAccess, "User Access Administrator")),
	}
	var listed []string
	for _, group := range groups {
		listed = append(listed, armGroup(corpusSub1, group))
		answers[scopeAssignmentsURI(groupID(corpusSub1, group))] = ok(armPage(""))
	}
	answers[groupsURI(corpusSub1)] = ok(armPage("", listed...))
	for uri, replies := range more {
		answers[uri] = replies
	}
	tenantOf(s, []string{corpusDeployApp}, []string{armSubscription(corpusSub1, tenant, "production")}, answers)
}

// corpusAgentPrincipal is an agentIdentity as the list of service
// principals may answer one: of the type ServiceIdentity, with no appId and
// no tenant of its own, since it is backed by no application.
func corpusAgentPrincipal(id, name string) string {
	return `{"@odata.type":"#microsoft.graph.agentIdentity","id":"` + id + `","appOwnerOrganizationId":null,"displayName":"` + name +
		`","servicePrincipalType":"ServiceIdentity","verifiedPublisher":{"displayName":null,"verifiedPublisherId":null,"addedDateTime":null}}`
}

// typed is item, a JSON object, with Graph's @odata.type annotation first.
func typed(odataType, item string) string {
	return `{"@odata.type":"` + odataType + `",` + strings.TrimPrefix(item, "{")
}

// TestTheAzureCorpusIsTheCollectorsOwnOutput holds every bundle of the
// corpus to what the collector writes for its tenant today, byte for byte,
// and the corpus to its cases: a directory without a case, or a case
// without its directory or its rationale, fails. Under -update it writes
// the bundles instead, and the rationales are to be read again.
func TestTheAzureCorpusIsTheCollectorsOwnOutput(t *testing.T) {
	if len(corpusCases) < 10 {
		t.Fatalf("the corpus holds %d cases; it holds at least 10", len(corpusCases))
	}
	var names []string
	for _, c := range corpusCases {
		names = append(names, c.name)
	}
	entries, err := os.ReadDir(corpus)
	if err != nil {
		t.Fatal(err)
	}
	var dirs []string
	for _, e := range entries {
		dirs = append(dirs, e.Name())
	}
	if !slices.Equal(dirs, names) {
		t.Fatalf("%s holds %q; the cases are %q", corpus, dirs, names)
	}
	compared := 0
	for _, c := range corpusCases {
		s := newStand(t)
		c.script(s)
		source := &tokens{}
		if person, named := corpusPeople[c.name]; named {
			source.give = func(resource Resource, n int) (Token, error) {
				claims := map[string]any{"aud": string(resource), "tid": tenant, "n": n}
				for claim, value := range person {
					claims[claim] = value
				}
				return Token{AccessToken: jwt(claims), Tenant: tenant, ExpiresOn: stamp.Add(time.Hour)}, nil
			}
		}
		r := reader(s, source, nil)
		r.Collector = "cloudarq-collect dev"
		bundle, err := r.Collect(context.Background())
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		text := encoded(t, bundle)
		path := filepath.Join(corpus, c.name, "bundle.json")
		if *update {
			if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
		} else if want, err := os.ReadFile(path); err != nil {
			t.Errorf("%s: %v", c.name, err)
		} else if string(want) != text {
			t.Errorf("%s: the collector now writes\n%s\nand the corpus holds\n%s", c.name, text, want)
		} else {
			compared++
		}
		rationale, err := os.ReadFile(filepath.Join(corpus, c.name, "rationale.md"))
		if err != nil || !strings.Contains(string(rationale), "https://learn.microsoft.com/") {
			t.Errorf("%s: no rationale citing Microsoft's pages (%v)", c.name, err)
		}
		if names := bundleFiles(t, filepath.Join(corpus, c.name)); !slices.Equal(names, []string{"bundle.json", "rationale.md"}) {
			t.Errorf("%s holds %q, not a bundle and its rationale", c.name, names)
		}
	}
	t.Logf("%d of %d bundles compared byte for byte", compared, len(corpusCases))
}

func bundleFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

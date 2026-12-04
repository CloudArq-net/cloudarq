package azure

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// armCall is one call the collector makes of Azure Resource Manager: its
// path, each {name} standing for one segment, and the action of the role
// that lets it be made, with Microsoft's words for that action on its
// "Azure permissions" page
// (https://learn.microsoft.com/en-us/azure/role-based-access-control/permissions/management-and-governance
// and .../permissions/identity, read 2026-10-11). A permission string
// carries no API version ("Permission strings have the following format:
// {Company}.{ProviderName}/{resourceType}/{action}", .../permissions/identity),
// so a row holds whatever version the call is asked at.
type armCall struct{ path, action, says string }

// armCalls are the calls of Resource Manager the collector makes, each at
// the path Microsoft's REST reference gives it, with the reference's {scope}
// written out for each scope the collector asks at
// (https://learn.microsoft.com/en-us/rest/api/ under resources/subscriptions/list,
// managedidentity/user-assigned-identities/list-by-subscription,
// managedidentity/federated-identity-credentials/list,
// managedservices/registration-definitions/list,
// managedservices/registration-assignments/list,
// resources/resource-groups/list and authorization/role-definitions/get,
// read 2026-10-11). Two actions' words say "Get" alone, and a list is a
// GET too: "read | Enables read actions (GET)."
// (https://learn.microsoft.com/en-us/azure/role-based-access-control/role-definitions,
// read 2026-10-11).
var armCalls = []armCall{
	{"/subscriptions", "Microsoft.Resources/subscriptions/read", "Gets the list of subscriptions."},
	{"/subscriptions/{subscriptionId}/providers/Microsoft.ManagedIdentity/userAssignedIdentities",
		"Microsoft.ManagedIdentity/userAssignedIdentities/read", "Gets an existing user assigned identity"},
	{"/subscriptions/{subscriptionId}/resourceGroups/{resourceGroupName}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/{resourceName}/federatedIdentityCredentials",
		"Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/read", "Get or list Federated Identity Credentials"},
	{"/subscriptions/{subscriptionId}/providers/Microsoft.ManagedServices/registrationDefinitions",
		"Microsoft.ManagedServices/registrationDefinitions/read", "Retrieves a list of Managed Services registration definitions."},
	{"/subscriptions/{subscriptionId}/providers/Microsoft.ManagedServices/registrationAssignments",
		"Microsoft.ManagedServices/registrationAssignments/read", "Retrieves a list of Managed Services registration assignments."},
	{"/subscriptions/{subscriptionId}/resourceGroups/{resourceGroupName}/providers/Microsoft.ManagedServices/registrationAssignments",
		"Microsoft.ManagedServices/registrationAssignments/read", "Retrieves a list of Managed Services registration assignments."},
	{"/subscriptions/{subscriptionId}/resourcegroups", "Microsoft.Resources/subscriptions/resourceGroups/read", "Gets or lists resource groups."},
	{"/subscriptions/{subscriptionId}/providers/Microsoft.Authorization/roleDefinitions/{roleDefinitionId}",
		"Microsoft.Authorization/roleDefinitions/read", "Get information about a role definition."},
}

// heldRead is an action the role holds that no call of the collector
// needs, and why it holds it.
type heldRead struct{ action, why string }

// heldForReadsNotMade are the actions the role holds for a read of Resource
// Manager the collector does not make, each with that read, as Microsoft's
// REST reference and specifications write it, and Microsoft's words for the
// action. It is the one place such an action is named: every other action
// of the role is the action of a call the collector makes.
var heldForReadsNotMade = []heldRead{
	{"Microsoft.Authorization/roleAssignments/read",
		"role assignments at a scope, GET /{scope}/providers/Microsoft.Authorization/roleAssignments, whose REST reference names this action " +
			"(https://learn.microsoft.com/en-us/rest/api/authorization/role-assignments/list-for-scope, read 2026-10-11): " +
			"\"Get information about a role assignment.\""},
	{"Microsoft.Management/managementGroups/descendants/read",
		"the root management group's descendants, GET /providers/Microsoft.Management/managementGroups/{groupId}/descendants " +
			"(specification/management/resource-manager/Microsoft.Management/ManagementGroups/stable/2023-04-01/management.json in Azure/azure-rest-api-specs): " +
			"\"Gets all the descendants (Management Groups, Subscriptions) of a Management Group.\""},
	{"Microsoft.ContainerService/managedClusters/read",
		"a subscription's AKS clusters, each with the OIDC issuer a federated identity credential can name, " +
			"GET /subscriptions/{subscriptionId}/providers/Microsoft.ContainerService/managedClusters " +
			"(https://learn.microsoft.com/en-us/rest/api/aks/managed-clusters/list, read 2026-10-11): \"Get a managed cluster\""},
}

// graphCall is one call the collector makes of Microsoft Graph: its path,
// each {name} standing for one segment, the $select it is asked with, empty
// for none, and the least privileged application permission Microsoft's
// page for it names, with the page and its line. The $select is part of the
// call, since a property can need a permission of its own: "To read the
// customSecurityAttributes property: ... In app-only scenarios using
// Microsoft Graph permissions, the app must be granted the
// CustomSecAttributeAssignment.Reade.All application permission."
// (https://learn.microsoft.com/en-us/graph/api/serviceprincipal-get?view=graph-rest-1.0,
// read 2026-10-11, as written).
type graphCall struct{ path, selects, permission, page, says string }

// graphCalls are the calls of Graph the collector makes, each page read
// 2026-10-11.
var graphCalls = []graphCall{
	{"/v1.0/applications", "id,appId,displayName,signInAudience", "Application.Read.All",
		"https://learn.microsoft.com/en-us/graph/api/application-list?view=graph-rest-1.0",
		"Application | Application.Read.All | Application.ReadWrite.OwnedBy, Application.ReadWrite.All, Directory.Read.All"},
	{"/beta/applications/{id}/federatedIdentityCredentials", "", "Application.Read.All",
		"https://learn.microsoft.com/en-us/graph/api/federatedidentitycredential-list?view=graph-rest-beta, Permissions for an application",
		"Application | Application.Read.All | Application.ReadWrite.OwnedBy, Application.ReadWrite.All"},
	{"/beta/applications/{id}/microsoft.graph.agentIdentityBlueprint/federatedIdentityCredentials", "", "AgentIdentityBlueprint.Read.All",
		"https://learn.microsoft.com/en-us/graph/api/federatedidentitycredential-list?view=graph-rest-beta, Permissions for an agentIdentityBlueprint",
		"Application | AgentIdentityBlueprint.Read.All | Application.Read.All, Directory.Read.All"},
	{"/v1.0/applications/microsoft.graph.agentIdentityBlueprint", "id,appId", "AgentIdentityBlueprint.Read.All",
		"https://learn.microsoft.com/en-us/graph/api/agentidentityblueprint-list?view=graph-rest-1.0",
		"Application | AgentIdentityBlueprint.Read.All | AgentIdentityBlueprint.ReadWrite.All"},
	{"/v1.0/servicePrincipals/microsoft.graph.agentIdentity", "id,agentIdentityBlueprintId", "AgentIdentity.Read.All",
		"https://learn.microsoft.com/en-us/graph/api/agentidentity-list?view=graph-rest-1.0",
		"Application | AgentIdentity.Read.All | AgentIdentity.ReadWrite.All"},
	{"/v1.0/servicePrincipals", "id,appId,appOwnerOrganizationId,servicePrincipalType,displayName,verifiedPublisher", "Application.Read.All",
		"https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list?view=graph-rest-1.0",
		"Application | Application.Read.All | Application.ReadWrite.OwnedBy, Application.ReadWrite.All, Directory.Read.All"},
	{"/v1.0/servicePrincipals/{id}/appRoleAssignments", "", "Application.Read.All",
		"https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list-approleassignments?view=graph-rest-1.0",
		"Application | Application.Read.All | Application.ReadWrite.All, Application.ReadWrite.OwnedBy, Directory.Read.All, Directory.ReadWrite.All"},
	{"/v1.0/servicePrincipals/{id}/oauth2PermissionGrants", "", "Directory.Read.All",
		"https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list-oauth2permissiongrants?view=graph-rest-1.0",
		"Application | Directory.Read.All | DelegatedPermissionGrant.ReadWrite.All, Directory.ReadWrite.All"},
	{"/v1.0/servicePrincipals/{id}", "id,appId,displayName,appRoles", "Application.Read.All",
		"https://learn.microsoft.com/en-us/graph/api/serviceprincipal-get?view=graph-rest-1.0",
		"Application | Application.Read.All | Application.ReadWrite.OwnedBy, Application.ReadWrite.All, Directory.Read.All, Directory.ReadWrite.All"},
}

// request is one request a front received: its method, its path as sent,
// and its query.
type request struct {
	method, path string
	query        url.Values
}

// front is a second address of a stand, which answers from the stand's
// script and keeps every request it received. A Reader given one front
// as Graph and another as ARM sends each service's calls to its own, so
// what a front was asked is what the collector asked of that service,
// whatever its path looks like.
type front struct {
	mu     sync.Mutex
	asked  []request
	server *httptest.Server
}

func frontOf(t *testing.T, s *stand) *front {
	f := &front{}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.asked = append(f.asked, request{r.Method, r.URL.EscapedPath(), r.URL.Query()})
		f.mu.Unlock()
		s.ServeHTTP(w, r)
	}))
	t.Cleanup(f.server.Close)
	return f
}

func (f *front) requests() []request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.asked)
}

// everyList scripts a tenant in which the collector makes every call it
// can, each answered: delegated's subscription with its Azure Lighthouse
// delegations at the subscription and at its resource groups and the roles
// they give, withBlueprint's blueprint and agentIdentity objects,
// withVendors' vendors with what each was granted and the resource they
// were granted it on, and an identity whose credentials ARM does not serve
// at the preview, read again at the stable version.
func everyList(s *stand) {
	delegated(s)
	addBlueprint(s)
	addVendors(s)
	s.on(identityCredsURI(id2, previewVersion), reply{status: 400, body: armError("NoRegisteredProviderFound",
		"No registered resource provider found for location 'eastus' and API version '2025-01-31-preview' for type 'userAssignedIdentities/federatedIdentityCredentials'.")})
	s.on(identityCredsURI(id2, stableVersion), ok(armPage(""))...)
}

// askedOfEach collects everyList's tenant, Graph and ARM each at a front of
// its own, and returns what the collector asked of each. A run Microsoft
// refused anything in did not make every call the stand answers, so it
// fails.
func askedOfEach(t *testing.T) (graph, arm []request) {
	t.Helper()
	s := newStand(t)
	everyList(s)
	graphFront, armFront := frontOf(t, s), frontOf(t, s)
	r := reader(s, &tokens{}, nil)
	r.Graph, r.ARM = graphFront.server.URL, armFront.server.URL
	bundle, err := r.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if len(bundle.Refused) != 0 {
		t.Fatalf("the stand answers every list, and the bundle says Microsoft refused %+v", bundle.Refused)
	}
	return graphFront.requests(), armFront.requests()
}

// matches is whether path is template's: as many segments, each {name} of
// the template a segment of the path that is not empty, and every other
// segment the same in any ASCII case, since an identity's credentials are
// asked at the ID ARM answered, in whatever case ARM wrote it. literal
// counts the segments matched as written, so that of two templates a path
// matches, the one that names more of it is its call.
func matches(template, path string) (literal int, ok bool) {
	want, got := strings.Split(template, "/"), strings.Split(path, "/")
	if len(want) != len(got) {
		return 0, false
	}
	for i := range want {
		switch {
		case strings.HasPrefix(want[i], "{") && strings.HasSuffix(want[i], "}"):
			if got[i] == "" {
				return 0, false
			}
		case equalFoldASCII(want[i], got[i]):
			literal++
		default:
			return 0, false
		}
	}
	return literal, true
}

// rowOf is the index of the template of table path is, or -1 and why there
// is none: no template matches it, or two match it as closely.
func rowOf(table string, templates []string, path string) (int, string) {
	row, closest, tied := -1, -1, false
	for i, template := range templates {
		literal, ok := matches(template, path)
		switch {
		case !ok:
		case literal > closest:
			row, closest, tied = i, literal, false
		case literal == closest:
			tied = true
		}
	}
	switch {
	case row < 0:
		return -1, "no row of " + table + " names it"
	case tied:
		return -1, "two rows of " + table + " name it as closely"
	}
	return row, ""
}

func armTemplates() []string {
	templates := make([]string, len(armCalls))
	for i, c := range armCalls {
		templates[i] = c.path
	}
	return templates
}

// calledActions are the actions the calls in asked need, each call matched
// to its row of armCalls; a call no row names needs none that is known.
func calledActions(asked []request) map[string]bool {
	called := map[string]bool{}
	for _, r := range asked {
		if i, _ := rowOf("armCalls", armTemplates(), r.path); i >= 0 {
			called[armCalls[i].action] = true
		}
	}
	return called
}

// TestEveryARMCallIsMadeWithAnActionOfTheRole: every call the collector
// makes of Resource Manager, as the stand received it, is a GET at the path
// of a row of armCalls, whose action the role holds, and every row is a
// call the collector made. A call added without a row fails here, naming
// its path, and so does a call whose action the role does not hold.
func TestEveryARMCallIsMadeWithAnActionOfTheRole(t *testing.T) {
	_, asked := askedOfEach(t)
	if len(asked) == 0 {
		t.Fatal("the collector asked ARM nothing, so no call was held to the role")
	}
	made := make([]int, len(armCalls))
	for _, r := range asked {
		i, why := rowOf("armCalls", armTemplates(), r.path)
		if i < 0 {
			t.Errorf("the collector asked ARM %s %s, and %s, so the action it needs is not known", r.method, r.path, why)
			continue
		}
		made[i]++
		if r.method != http.MethodGet {
			t.Errorf("the collector asked ARM %s %s, and %s, a read, lets a GET alone", r.method, r.path, armCalls[i].action)
		}
		if !slices.Contains(RoleActions, armCalls[i].action) {
			t.Errorf("the collector asked ARM %s %s, which needs %s, and the role does not hold it", r.method, r.path, armCalls[i].action)
		}
	}
	for i, n := range made {
		if n == 0 {
			t.Errorf("the collector made no call at %s against a stand that answers every list: the row names a call it does not make", armCalls[i].path)
		}
	}
	t.Logf("%d calls of ARM, at the %d paths of armCalls", len(asked), len(armCalls))
}

// TestEachActionOfTheRoleIsCalledOrHeldForAReadNamed: every action of the
// role is needed by a call the collector made, or named in
// heldForReadsNotMade with the read it is held for, and not both; and
// heldForReadsNotMade names no action the role does not hold, and none
// without its read. There is no third way for the role to hold an action:
// one added for no reason fails here, and so does a read held for that the
// collector now makes, so that a call never passes as a read it does not
// make.
func TestEachActionOfTheRoleIsCalledOrHeldForAReadNamed(t *testing.T) {
	_, asked := askedOfEach(t)
	called := calledActions(asked)
	if len(called) == 0 {
		t.Fatal("no call of ARM matched a row of armCalls, so no action was seen needed")
	}
	reasons := map[string][]string{}
	for action := range called {
		reasons[action] = append(reasons[action], "a call the collector made needs it")
	}
	for _, h := range heldForReadsNotMade {
		reasons[h.action] = append(reasons[h.action], "heldForReadsNotMade names it")
	}
	held := map[string]bool{}
	for _, action := range RoleActions {
		// "Permission strings are case-insensitive"
		// (https://learn.microsoft.com/en-us/azure/role-based-access-control/custom-roles,
		// read 2026-10-11), so one action in two cases is held twice.
		if held[foldASCII(action)] {
			t.Errorf("the role holds %s twice", action)
		}
		held[foldASCII(action)] = true
		switch why := reasons[action]; len(why) {
		case 0:
			t.Errorf("the role holds %s, which no call the collector made needs and heldForReadsNotMade does not name", action)
		case 1:
		default:
			t.Errorf("%s: %s; one reason is the action's", action, strings.Join(why, ", and "))
		}
	}
	for _, h := range heldForReadsNotMade {
		if !held[foldASCII(h.action)] {
			t.Errorf("heldForReadsNotMade names %s, which the role does not hold", h.action)
		}
		if h.why == "" {
			t.Errorf("heldForReadsNotMade names %s with no read", h.action)
		}
	}
	t.Logf("%d actions of the role: %d needed by a call the collector made, %d held for a read heldForReadsNotMade names",
		len(RoleActions), len(called), len(heldForReadsNotMade))
}

// TestEveryGraphCallIsMadeWithAPermissionOfTheSet: every call the collector
// makes of Graph, as the stand received it, is a GET at the path of a row
// of graphCalls with the row's $select, whose permission is one of
// GraphPermissions or of ConsentGrantPermissions, and every row is a call the
// collector made. A call added without a row fails here, naming its path,
// and so does a $select the row does not hold.
func TestEveryGraphCallIsMadeWithAPermissionOfTheSet(t *testing.T) {
	asked, _ := askedOfEach(t)
	if len(asked) == 0 {
		t.Fatal("the collector asked Graph nothing, so no call was held to the set")
	}
	templates := make([]string, len(graphCalls))
	for i, c := range graphCalls {
		templates[i] = c.path
	}
	made := make([]int, len(graphCalls))
	for _, r := range asked {
		i, why := rowOf("graphCalls", templates, r.path)
		if i < 0 {
			t.Errorf("the collector asked Graph %s %s, and %s, so the permission it needs is not known", r.method, r.path, why)
			continue
		}
		made[i]++
		c := graphCalls[i]
		if r.method != http.MethodGet {
			t.Errorf("the collector asked Graph %s %s, and the row's page is for a GET", r.method, r.path)
		}
		if selects := r.query.Get("$select"); selects != c.selects {
			t.Errorf("the collector asked Graph for %s with $select %+q, and its row is for $select %+q, whose permission the row names", r.path, selects, c.selects)
		}
		if !slices.Contains(GraphPermissions, c.permission) && c.permission != ConsentGrantPermissions.Documented && c.permission != ConsentGrantPermissions.Narrower {
			t.Errorf("the collector asked Graph for %s, which needs %s (%s: %+q), and the set does not hold it", r.path, c.permission, c.page, c.says)
		}
	}
	for i, n := range made {
		if n == 0 {
			t.Errorf("the collector made no call at %s against a stand that answers every list: the row names a call it does not make", graphCalls[i].path)
		}
	}
	t.Logf("%d calls of Graph, at the %d paths of graphCalls", len(asked), len(graphCalls))
}

// roleScope is where the README's role is assignable, and assigned: the
// tenant's root management group, whose ID "is the same value as the
// Microsoft Entra tenant ID"
// (https://learn.microsoft.com/en-us/azure/governance/management-groups/overview,
// read 2026-10-11), written with {tenantId} where that ID goes. "Lower
// levels inherit role permissions from higher levels"
// (https://learn.microsoft.com/en-us/azure/role-based-access-control/scope-overview,
// read 2026-10-11), so assigned there, the role holds on every
// subscription of the tenant. A custom role may name one management group
// and never the root scope "/" ("You can define only one management group
// in AssignableScopes of a custom role." and "You cannot set
// AssignableScopes to the root scope ("/").",
// https://learn.microsoft.com/en-us/azure/role-based-access-control/custom-roles,
// read 2026-10-11). A tenant that would rather not use its root names its
// subscriptions in its place, as the README says.
const roleScope = "/providers/Microsoft.Management/managementGroups/{tenantId}"

// TestTheREADMEsRoleIsTheRole: the README gives the role as JSON a tenant
// pastes into az role definition create, so it is the role here: the same
// actions in the same order, NotActions, DataActions and NotDataActions
// empty, and the root management group its one scope. Azure's CLI takes
// "Name", "Description", "Actions", "NotActions", "DataActions",
// "NotDataActions" and "AssignableScopes" ("To create or update a custom
// role using Azure CLI, you must provide following input.",
// https://learn.microsoft.com/en-us/azure/role-based-access-control/custom-roles,
// read 2026-10-11), and the block holds those members and no other.
func TestTheREADMEsRoleIsTheRole(t *testing.T) {
	readme, err := os.ReadFile(filepath.Join("..", "..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	var blocks [][]byte
	for _, part := range bytes.Split(readme, []byte("```json\n"))[1:] {
		block, _, closed := bytes.Cut(part, []byte("\n```"))
		if closed && bytes.Contains(block, []byte(`"AssignableScopes"`)) {
			blocks = append(blocks, block)
		}
	}
	if len(blocks) != 1 {
		t.Fatalf("README.md holds %d JSON blocks naming AssignableScopes, and gives the role in one", len(blocks))
	}
	var role struct {
		Name, Description                                                  *string
		Actions, NotActions, DataActions, NotDataActions, AssignableScopes *[]string
	}
	decoder := json.NewDecoder(bytes.NewReader(blocks[0]))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&role); err != nil {
		t.Fatalf("README.md's role is not one JSON object of the members Azure's CLI takes: %v", err)
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		t.Fatalf("README.md's role block holds more than one JSON value: %v", err)
	}
	for _, member := range []struct {
		name  string
		value *string
	}{{"Name", role.Name}, {"Description", role.Description}} {
		if member.value == nil || *member.value == "" {
			t.Errorf("README.md's role has no %s", member.name)
		}
	}
	for _, member := range []struct {
		name      string
		value     *[]string
		roleHolds []string
	}{
		{"Actions", role.Actions, RoleActions},
		{"NotActions", role.NotActions, []string{}},
		{"DataActions", role.DataActions, []string{}},
		{"NotDataActions", role.NotDataActions, []string{}},
		{"AssignableScopes", role.AssignableScopes, []string{roleScope}},
	} {
		switch {
		case member.value == nil:
			t.Errorf("README.md's role has no %s, and the role here holds %+q", member.name, member.roleHolds)
		case !slices.Equal(*member.value, member.roleHolds):
			t.Errorf("README.md's role holds %s %+q, and the role here %+q", member.name, *member.value, member.roleHolds)
		}
	}
}

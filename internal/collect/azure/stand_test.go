package azure

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// The tenant the stand answers for. Every ID here is visibly made up.
const (
	tenant      = "eeeeeeee-0000-4000-8000-000000000000"
	otherTenant = "ffffffff-0000-4000-8000-000000000000"
	app1        = "a1000000-0000-4000-8000-000000000001"
	app2        = "a2000000-0000-4000-8000-000000000002"
	app3        = "a3000000-0000-4000-8000-000000000003"
	sub1        = "51000000-0000-4000-8000-000000000001"
	sub2        = "52000000-0000-4000-8000-000000000002"
)

var stamp = time.Date(2026, 10, 9, 12, 0, 0, 0, time.UTC)

// The URIs the collector asks, as the stand sees them.
const (
	appsURI            = "/v1.0/applications?$select=id,appId,displayName,signInAudience&$top=999"
	blueprintsURI      = "/v1.0/applications/microsoft.graph.agentIdentityBlueprint?$select=id,appId"
	agentIdentitiesURI = "/v1.0/servicePrincipals/microsoft.graph.agentIdentity?$select=id,agentIdentityBlueprintId"
	subsURI            = "/subscriptions?api-version=2022-12-01"
	principalsURI      = "/v1.0/servicePrincipals?$select=id,appId,appOwnerOrganizationId,servicePrincipalType,displayName,verifiedPublisher"
)

// assignmentsURI, grantsURI and resourceURI are where a vendor's app role
// assignments and delegated permission grants are asked, and where a
// resource principal is.
func assignmentsURI(id string) string { return "/v1.0/servicePrincipals/" + id + "/appRoleAssignments" }

func grantsURI(id string) string { return "/v1.0/servicePrincipals/" + id + "/oauth2PermissionGrants" }

func resourceURI(id string) string {
	return "/v1.0/servicePrincipals/" + id + "?$select=id,appId,displayName,appRoles"
}

func appCredsURI(id string) string {
	return "/beta/applications/" + id + "/federatedIdentityCredentials"
}

// blueprintCredsURI is where a blueprint's credentials are asked.
func blueprintCredsURI(id string) string {
	return "/beta/applications/" + id + "/microsoft.graph.agentIdentityBlueprint/federatedIdentityCredentials"
}

// definitionsURI, scopeAssignmentsURI, groupsURI and roleURI are where a
// subscription's registration definitions, the registration assignments
// at a scope, a subscription's resource groups and a role's definition
// are asked.
func definitionsURI(sub string) string {
	return "/subscriptions/" + sub + "/providers/Microsoft.ManagedServices/registrationDefinitions?api-version=2022-10-01"
}

func scopeAssignmentsURI(scope string) string {
	return scope + "/providers/Microsoft.ManagedServices/registrationAssignments?api-version=2022-10-01"
}

func groupsURI(sub string) string {
	return "/subscriptions/" + sub + "/resourcegroups?api-version=2021-04-01"
}

func roleURI(sub, role string) string {
	return "/subscriptions/" + sub + "/providers/Microsoft.Authorization/roleDefinitions/" + role + "?api-version=2022-04-01"
}

// noDelegations scripts each subscription as holding no Azure Lighthouse
// delegation and no resource group, each list read whole.
func noDelegations(s *stand, subs ...string) {
	for _, sub := range subs {
		s.on(definitionsURI(sub), ok(armPage(""))...)
		s.on(scopeAssignmentsURI("/subscriptions/"+sub), ok(armPage(""))...)
		s.on(groupsURI(sub), ok(armPage(""))...)
	}
}

func identitiesURI(sub string) string {
	return "/subscriptions/" + sub + "/providers/Microsoft.ManagedIdentity/userAssignedIdentities?api-version=2024-11-30"
}

func identityID(sub, group, name string) string {
	return "/subscriptions/" + sub + "/resourcegroups/" + group + "/providers/Microsoft.ManagedIdentity/userAssignedIdentities/" + name
}

func identityCredsURI(id, version string) string {
	return id + "/federatedIdentityCredentials?api-version=" + version
}

// reply is one scripted answer.
type reply struct {
	status int
	header http.Header
	body   string
}

func ok(body string) []reply { return []reply{{status: 200, body: body}} }

// asked is one request the stand received.
type asked struct{ method, uri, authorization string }

// stand is a stand-in for Microsoft Graph and Azure Resource Manager on one
// host: it answers each request URI from a script, in order, the last
// answer again once the others are spent, and keeps every request. A
// request the script does not name fails the test. With jitter set, each
// answer waits a drawn while first, so the order calls finish in is not
// the order they were made in.
type stand struct {
	t       *testing.T
	base    string
	mu      sync.Mutex
	routes  map[string][]reply
	asked   []asked
	jitter  *rand.Rand
	journal *journal // nil keeps none
	server  *httptest.Server
}

func newStand(t *testing.T) *stand {
	s := &stand{t: t, routes: map[string][]reply{}}
	s.server = httptest.NewServer(s)
	t.Cleanup(s.server.Close)
	s.base = s.server.URL
	return s
}

func (s *stand) on(uri string, replies ...reply) { s.routes[uri] = replies }

func (s *stand) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	uri := r.URL.RequestURI()
	s.mu.Lock()
	s.asked = append(s.asked, asked{r.Method, uri, r.Header.Get("Authorization")})
	if s.journal != nil {
		s.journal.add("asked " + uri)
	}
	replies, scripted := s.routes[uri]
	var answer reply
	if scripted {
		answer = replies[0]
		if len(replies) > 1 {
			s.routes[uri] = replies[1:]
		}
	}
	var wait time.Duration
	if s.jitter != nil {
		wait = time.Duration(s.jitter.IntN(3000)) * time.Microsecond
	}
	s.mu.Unlock()
	if !scripted {
		s.t.Errorf("the collector asked %s %s, which the script does not name", r.Method, uri)
		w.WriteHeader(http.StatusTeapot)
		return
	}
	time.Sleep(wait)
	for name, values := range answer.header {
		w.Header()[name] = values
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(answer.status)
	fmt.Fprint(w, answer.body)
}

// uris is every URI asked, sorted, since calls to doors run at once.
func (s *stand) uris() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var uris []string
	for _, a := range s.asked {
		uris = append(uris, a.uri)
	}
	slices.Sort(uris)
	return uris
}

func (s *stand) count(uri string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, a := range s.asked {
		if a.uri == uri {
			n++
		}
	}
	return n
}

// jwt is an unsigned JSON Web Token carrying claims, as the collector
// reads one: only its payload.
func jwt(claims map[string]any) string {
	payload, err := json.Marshal(claims)
	if err != nil {
		panic(err)
	}
	return "eyJhbGciOiJub25lIn0." + base64.RawURLEncoding.EncodeToString(payload) + ".c2lnbmF0dXJl"
}

// tokenFor is the token the fake source gives for resource on its nth
// asking, carrying which it is in a claim, so the stand can tell them apart.
func tokenFor(resource Resource, n int) string {
	return jwt(map[string]any{"aud": string(resource), "n": n, "tid": tenant})
}

// tokens is a token source that gives a fresh token each time it is asked,
// in tenant, valid for an hour after stamp, unless give says otherwise.
type tokens struct {
	mu    sync.Mutex
	asked map[Resource]int
	give  func(resource Resource, n int) (Token, error)
}

func (f *tokens) Token(_ context.Context, resource Resource) (Token, error) {
	f.mu.Lock()
	if f.asked == nil {
		f.asked = map[Resource]int{}
	}
	f.asked[resource]++
	n := f.asked[resource]
	f.mu.Unlock()
	if f.give != nil {
		return f.give(resource, n)
	}
	return Token{AccessToken: tokenFor(resource, n), Tenant: tenant, ExpiresOn: stamp.Add(time.Hour)}, nil
}

func (f *tokens) times(resource Resource) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.asked[resource]
}

// sleeps records each wait the collector asked for, and waits for none.
type sleeps struct {
	mu    sync.Mutex
	waits []time.Duration
}

func (s *sleeps) sleep(ctx context.Context, d time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.waits = append(s.waits, d)
	return ctx.Err()
}

// reader points a Reader at the stand, with the fake source, the fixed
// clock and the recorded sleep.
func reader(s *stand, source *tokens, waits *sleeps) Reader {
	if waits == nil {
		waits = &sleeps{}
	}
	return Reader{
		Tokens: source, Client: s.server.Client(), Graph: s.base, ARM: s.base,
		Clock: func() time.Time { return stamp }, Sleep: waits.sleep, Collector: "cloudarq-collect test",
	}
}

func collected(t *testing.T, s *stand) Bundle {
	t.Helper()
	bundle, err := reader(s, &tokens{}, nil).Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	return bundle
}

func encoded(t *testing.T, b Bundle) string {
	t.Helper()
	var out bytes.Buffer
	if err := b.Encode(&out); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

// What Microsoft answers, in its own shapes.

func graphPage(next string, items ...string) string {
	page := `{"@odata.context":"https://graph.microsoft.com/v1.0/$metadata#applications","value":[` + strings.Join(items, ",") + `]`
	if next != "" {
		page += `,"@odata.nextLink":"` + next + `"`
	}
	return page + "}"
}

func armPage(next string, items ...string) string {
	page := `{"value":[` + strings.Join(items, ",") + `]`
	if next != "" {
		page += `,"nextLink":"` + next + `"`
	}
	return page + "}"
}

func graphApp(id, appID, name string) string {
	return `{"id":"` + id + `","appId":"` + appID + `","displayName":"` + name + `","signInAudience":"AzureADMyOrg"}`
}

// graphBlueprintApp is an agentIdentityBlueprint as Graph's list of
// applications may answer it: with the @odata.type that names its type.
func graphBlueprintApp(id, appID, name string) string {
	return `{"@odata.type":"#microsoft.graph.agentIdentityBlueprint","id":"` + id + `","appId":"` + appID + `","displayName":"` + name + `","signInAudience":"AzureADMultipleOrgs"}`
}

// graphBlueprint is an agentIdentityBlueprint as Graph's list of them
// answers one under the collector's $select, and the members a $select
// that was not honoured would bring, a person's among them.
func graphBlueprint(id, appID string) string {
	return `{"@odata.type":"#microsoft.graph.agentIdentityBlueprint","id":"` + id + `","appId":"` + appID +
		`","displayName":"Jane Quill's helper","publisherDomain":"contoso.onmicrosoft.com","createdByAppId":"14d82eec-204b-4c2f-b7e8-296a70dab67e"}`
}

// graphAgentIdentity is an agentIdentity as Graph's list of them answers
// one, with a display name a person chose and a sponsor named.
func graphAgentIdentity(id, blueprintAppID string) string {
	return `{"@odata.type":"#microsoft.graph.agentIdentity","id":"` + id + `","agentIdentityBlueprintId":"` + blueprintAppID +
		`","displayName":"Jane Quill's travel desk","servicePrincipalType":"ServiceIdentity","sponsors":[{"id":"0c000000-0000-4000-8000-0000000000e1","userPrincipalName":"jane.quill@contoso.com"}]}`
}

// graphCredential is a federated identity credential as Graph's beta
// returns one, its @odata.id included.
func graphCredential(app, id, name, subject string) string {
	return `{"@odata.id":"https://graph.microsoft.com/v2/` + tenant + `/directoryObjects/$/Microsoft.DirectoryServices.Application('` + app +
		`')/federatedIdentityCredentials/` + id + `","id":"` + id + `","name":"` + name +
		`","issuer":"https://token.actions.githubusercontent.com","subject":"` + subject +
		`","description":null,"audiences":["api://AzureADTokenExchange"]}`
}

// The service principals the stand's tenant holds besides vendors': its
// two applications', and Microsoft Graph's, whose appId here is made up
// like every other ID.
const (
	ownPrincipal1    = "50000000-0000-4000-8000-0000000000a1"
	ownPrincipal2    = "50000000-0000-4000-8000-0000000000a2"
	graphResource    = "5e000000-0000-4000-8000-000000000001"
	graphResourceApp = "6e000000-0000-4000-8000-000000000001"
)

// graphPrincipal is a service principal as Graph's list answers one under
// the collector's $select: owner "" writes appOwnerOrganizationId null,
// and publisher "" a verifiedPublisher of nulls, as Graph writes one for
// an application with none.
func graphPrincipal(id, appID, name, principalType, owner, publisher string) string {
	ownedBy := `null`
	if owner != "" {
		ownedBy = `"` + owner + `"`
	}
	verified := `{"displayName":null,"verifiedPublisherId":null,"addedDateTime":null}`
	if publisher != "" {
		verified = `{"displayName":"` + publisher + `","verifiedPublisherId":"1234567","addedDateTime":"2025-03-01T00:00:00Z"}`
	}
	return `{"id":"` + id + `","appId":"` + appID + `","appOwnerOrganizationId":` + ownedBy + `,"displayName":"` + name +
		`","servicePrincipalType":"` + principalType + `","verifiedPublisher":` + verified + `}`
}

func armSubscription(id, inTenant, name string) string {
	return `{"id":"/subscriptions/` + id + `","authorizationSource":"RoleBased","managedByTenants":[],"subscriptionId":"` + id +
		`","tenantId":"` + inTenant + `","displayName":"` + name + `","state":"Enabled","subscriptionPolicies":{"locationPlacementId":"Public_2014-09-01","quotaId":"PayAsYouGo_2014-09-01","spendingLimit":"Off"}}`
}

// armIdentity is a user-assigned identity as ARM lists it, its systemData
// naming whoever created and changed it.
func armIdentity(id, name, clientID, principalID, by string) string {
	return `{"id":"` + id + `","name":"` + name + `","type":"Microsoft.ManagedIdentity/userAssignedIdentities","location":"eastus","tags":{"owner":"` + by + `"},` +
		`"systemData":{"createdBy":"` + by + `","createdByType":"User","lastModifiedBy":"` + by + `","lastModifiedByType":"User"},` +
		`"properties":{"isolationScope":"None","tenantId":"` + tenant + `","principalId":"` + principalID + `","clientId":"` + clientID + `"}}`
}

// armCredential is a federated identity credential as ARM returns one,
// systemData and all.
func armCredential(identity, name, subject, by string) string {
	return `{"id":"` + identity + `/federatedIdentityCredentials/` + name + `","name":"` + name +
		`","type":"Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials",` +
		`"systemData":{"createdBy":"` + by + `","createdByType":"User"},` +
		`"properties":{"issuer":"https://token.actions.githubusercontent.com","subject":"` + subject + `","audiences":["api://AzureADTokenExchange"]}}`
}

// graphError is an error as Graph answers one, its innerError naming the
// request and the time.
func graphError(code, message string) string {
	return `{"error":{"code":"` + code + `","message":"` + message + `","innerError":{"date":"2026-10-08T07:06:05","request-id":"0b1c2d3e-0000-4000-8000-000000000000","client-request-id":"0b1c2d3e-0000-4000-8000-000000000001"}}}`
}

func armError(code, message string) string {
	return `{"error":{"code":"` + code + `","message":"` + message + `"}}`
}

// The identities of the whole tenant.
var (
	id1 = identityID(sub1, "ci", "deployer")
	id2 = identityID(sub1, "ci", "runner")
)

// whole scripts a tenant read in full: two applications, one with a
// credential, neither of them an agentIdentityBlueprint, no agentIdentity,
// the service principals of the two applications, of Microsoft Graph and
// of a managed identity, none of them a vendor's, and one subscription
// with two identities, one with a credential, and no delegation.
func whole(s *stand) {
	s.on(appsURI, ok(graphPage("", graphApp(app2, "b2000000-0000-4000-8000-000000000002", "billing"), graphApp(app1, "b1000000-0000-4000-8000-000000000001", "deploy")))...)
	s.on(blueprintsURI, ok(graphPage(""))...)
	s.on(agentIdentitiesURI, ok(graphPage(""))...)
	s.on(principalsURI, ok(graphPage("",
		graphPrincipal(ownPrincipal2, "b2000000-0000-4000-8000-000000000002", "billing", "Application", tenant, ""),
		graphPrincipal(graphResource, graphResourceApp, "Microsoft Graph", "Application", microsoftServices, "Microsoft Corporation"),
		graphPrincipal(ownPrincipal1, "b1000000-0000-4000-8000-000000000001", "deploy", "Application", tenant, ""),
		graphPrincipal("5c000000-0000-4000-8000-000000000001", "c1000000-0000-4000-8000-000000000001", "deployer", "ManagedIdentity", "", "")))...)
	s.on(appCredsURI(app1), ok(graphPage("", graphCredential(app1, "c1000000-0000-4000-8000-000000000001", "github-main", "repo:acme/app:ref:refs/heads/main")))...)
	s.on(appCredsURI(app2), ok(graphPage(""))...)
	s.on(subsURI, ok(armPage("", armSubscription(sub1, tenant, "production")))...)
	s.on(identitiesURI(sub1), ok(armPage("",
		armIdentity(id2, "runner", "c2000000-0000-4000-8000-000000000002", "d2000000-0000-4000-8000-000000000002", "ops@contoso.com"),
		armIdentity(id1, "deployer", "c1000000-0000-4000-8000-000000000001", "d1000000-0000-4000-8000-000000000001", "ops@contoso.com")))...)
	s.on(identityCredsURI(id1, "2025-01-31-preview"), ok(armPage("", armCredential(id1, "github-deploy", "repo:acme/infra:environment:prod", "ops@contoso.com")))...)
	s.on(identityCredsURI(id2, "2025-01-31-preview"), ok(armPage(""))...)
	noDelegations(s, sub1)
}

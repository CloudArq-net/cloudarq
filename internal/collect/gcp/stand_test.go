package gcp

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// The project the stand answers for. Every ID here is visibly made up.
const (
	projectID     = "acme-prod"
	projectNumber = "123456789012"
	organization  = "organizations/111111111111"
	folder        = "folders/222222222222"
	poolGitHub    = "projects/" + projectNumber + "/locations/global/workloadIdentityPools/github"
	poolAWS       = "projects/" + projectNumber + "/locations/global/workloadIdentityPools/aws"
	deployEmail   = "deploy@acme-prod.iam.gserviceaccount.com"
	deployID      = "100000000000000000001"
	auditEmail    = "audit@acme-prod.iam.gserviceaccount.com"
	auditID       = "100000000000000000002"
)

var stamp = time.Date(2026, 10, 9, 12, 0, 0, 0, time.UTC)

// The URIs the collector asks, as the stand sees them.
const (
	projectURI       = "/v3/projects/" + projectID
	projectPolicyURI = "/v3/projects/" + projectID + ":getIamPolicy"
	poolsURI         = "/v1/projects/" + projectID + "/locations/global/workloadIdentityPools?pageSize=1000&showDeleted=true"
	accountsURI      = "/v1/projects/" + projectID + "/serviceAccounts?pageSize=100"
	assetsURI        = "/v1/projects/" + projectID + ":searchAllIamPolicies?query=policy%3AworkloadIdentityPools&pageSize=500"
)

func folderURI(name string) string { return "/v3/" + name }
func policyURI(name string) string { return "/v3/" + name + ":getIamPolicy" }
func providersURI(pool string) string {
	return "/v1/" + pool + "/providers?pageSize=100&showDeleted=true"
}
func roleURI(name string) string { return "/v1/" + name }
func accountPolicyURI(email string) string {
	return "/v1/projects/" + projectID + "/serviceAccounts/" + email + ":getIamPolicy?options.requestedPolicyVersion=3"
}

// reply is one scripted answer.
type reply struct {
	status int
	header http.Header
	body   string
}

func ok(body string) []reply { return []reply{{status: 200, body: body}} }

// asked is one request the stand received, with every value it sent as
// X-Goog-User-Project, the project it names as its quota project: none
// when it sent no such header, and an empty one when it sent one empty.
type asked struct {
	method, uri, body, authorization, contentType string
	userProject                                   []string
}

// stand is a stand-in for Resource Manager, IAM and Cloud Asset on one
// host: it answers each request URI from a script, in order, the last
// answer again once the others are spent, or from what the request itself
// sends where the script says so, and keeps every request. A request the
// script does not name fails the test. With jitter set, each answer waits
// a drawn while first, so the order calls finish in is not the order they
// were made in.
type stand struct {
	t       *testing.T
	base    string
	mu      sync.Mutex
	routes  map[string][]reply
	byAsked map[string]func(*http.Request) reply
	asked   []asked
	jitter  *rand.Rand
	server  *httptest.Server
}

func newStand(t *testing.T) *stand {
	s := &stand{t: t, routes: map[string][]reply{}, byAsked: map[string]func(*http.Request) reply{}}
	s.server = httptest.NewServer(s)
	t.Cleanup(s.server.Close)
	s.base = s.server.URL
	return s
}

func (s *stand) on(uri string, replies ...reply) { s.routes[uri] = replies }

// onAsked answers uri from the request itself, as Google answers a call by
// what it sends beside its URI; it takes the place of on's script for uri.
func (s *stand) onAsked(uri string, answer func(*http.Request) reply) { s.byAsked[uri] = answer }

func (s *stand) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	uri := r.URL.RequestURI()
	body, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	s.asked = append(s.asked, asked{r.Method, uri, string(body), r.Header.Get("Authorization"), r.Header.Get("Content-Type"), r.Header.Values("X-Goog-User-Project")})
	replies, scripted := s.routes[uri]
	var answer reply
	if by, ok := s.byAsked[uri]; ok {
		answer, scripted = by(r), true
	} else if scripted {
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

// uris is every URI asked, sorted, since some calls run at once.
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

// tokens is a token source that gives a fresh token each time it is asked,
// token-1, token-2 and so on, unless give says otherwise.
type tokens struct {
	mu    sync.Mutex
	asked int
	give  func(n int) (Token, error)
}

func (f *tokens) Token(context.Context) (Token, error) {
	f.mu.Lock()
	f.asked++
	n := f.asked
	f.mu.Unlock()
	if f.give != nil {
		return f.give(n)
	}
	return NewToken(fmt.Sprintf("token-%d", n)), nil
}

func (f *tokens) times() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.asked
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

// reader points a Reader at the stand for the project, with the fake
// source, the fixed clock and the recorded sleep.
func reader(s *stand, source *tokens, waits *sleeps) Reader {
	if source == nil {
		source = &tokens{}
	}
	if waits == nil {
		waits = &sleeps{}
	}
	return Reader{
		Project: projectID, Tokens: source, Client: s.server.Client(),
		ResourceManager: s.base, IAM: s.base, CloudAsset: s.base,
		Clock: func() time.Time { return stamp }, Sleep: waits.sleep, Collector: "cloudarq-collect test",
	}
}

func collected(t *testing.T, s *stand) Bundle {
	t.Helper()
	bundle, err := reader(s, nil, nil).Collect(context.Background())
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

// What Google answers, in its own shapes.

func googleProject(id, number, parent string) string {
	p := `{"name":"projects/` + number + `","projectId":"` + id + `","state":"ACTIVE","displayName":"Acme production","createTime":"2024-01-02T03:04:05Z","etag":"W/\"abc\""`
	if parent != "" {
		p += `,"parent":"` + parent + `"`
	}
	return p + "}"
}

func googleFolder(name, parent string) string {
	return `{"name":"` + name + `","parent":"` + parent + `","displayName":"engineering","state":"ACTIVE"}`
}

// page is a list page under member, with nextPageToken when next is not
// empty.
func page(member, next string, items ...string) string {
	p := `{"` + member + `":[` + strings.Join(items, ",") + `]`
	if next != "" {
		p += `,"nextPageToken":"` + next + `"`
	}
	return p + "}"
}

func googlePool(name, state string, disabled bool) string {
	p := `{"name":"` + name + `","displayName":"pool","description":"made by ops","state":"` + state + `","mode":"FEDERATION_ONLY"`
	if disabled {
		p += `,"disabled":true`
	}
	return p + "}"
}

// githubProvider is an OIDC provider for GitHub Actions on pool, its
// condition on repository owner, as Google returns one.
func githubProvider(pool, id, condition string) string {
	return `{"name":"` + pool + `/providers/` + id + `","displayName":"GitHub","state":"ACTIVE",` +
		`"attributeMapping":{"google.subject":"assertion.sub","attribute.repository":"assertion.repository","attribute.repository_owner":"assertion.repository_owner"},` +
		`"attributeCondition":"` + condition + `","oidc":{"issuerUri":"https://token.actions.githubusercontent.com"}}`
}

func googleAccount(email, uniqueID, description string) string {
	return `{"name":"projects/` + projectID + `/serviceAccounts/` + email + `","projectId":"` + projectID + `","uniqueId":"` + uniqueID +
		`","email":"` + email + `","displayName":"` + strings.Split(email, "@")[0] + `","etag":"MDEwMjE5MjA=","description":"` + description +
		`","oauth2ClientId":"` + uniqueID + `"}`
}

// googlePolicy is an allow policy of bindings, as getIamPolicy answers one.
func policyOf(bindings ...string) string {
	return `{"version":1,"etag":"BwYRz0m4XsE=","bindings":[` + strings.Join(bindings, ",") + `]}`
}

func binding(role string, members ...string) string {
	return `{"role":"` + role + `","members":["` + strings.Join(members, `","`) + `"]}`
}

func googleRole(name string, permissions ...string) string {
	return `{"name":"` + name + `","title":"a role","description":"its words","includedPermissions":["` + strings.Join(permissions, `","`) + `"],"stage":"GA","etag":"AA=="}`
}

// googleError is an error as Google's APIs answer one: its code, its
// status, its message and an ErrorInfo.
func googleError(code int, status, message, reason, service, permission string) string {
	metadata := `"service":"` + service + `"`
	if permission != "" {
		metadata += `,"permission":"` + permission + `"`
	}
	return fmt.Sprintf(`{"error":{"code":%d,"message":%q,"status":%q,"details":[`+
		`{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":%q,"domain":"googleapis.com","metadata":{%s}},`+
		`{"@type":"type.googleapis.com/google.rpc.LocalizedMessage","locale":"en-US","message":%q}]}}`, code, message, status, reason, metadata, message)
}

const (
	workloadIdentityUser = "roles/iam.workloadIdentityUser"
	poolPrincipal        = "principalSet://iam.googleapis.com/projects/" + projectNumber + "/locations/global/workloadIdentityPools/github/attribute.repository/acme/infra"
)

// whole scripts a project read in full: one folder and the organisation
// above it, one pool with one provider, two service accounts, the deploy
// one opened to the pool through roles/iam.workloadIdentityUser, and Cloud
// Asset answering with nothing.
func whole(s *stand) {
	s.on(projectURI, ok(googleProject(projectID, projectNumber, folder))...)
	s.on(folderURI(folder), ok(googleFolder(folder, organization))...)
	s.on(projectPolicyURI, ok(policyOf(binding("roles/owner", "user:ops@acme.example")))...)
	s.on(policyURI(folder), ok(policyOf(binding("roles/viewer", "group:engineering@acme.example")))...)
	s.on(policyURI(organization), ok(policyOf(binding("roles/browser", "domain:acme.example")))...)
	s.on(poolsURI, ok(page("workloadIdentityPools", "", googlePool(poolGitHub, "ACTIVE", false)))...)
	s.on(providersURI(poolGitHub), ok(page("workloadIdentityPoolProviders", "", githubProvider(poolGitHub, "actions", "assertion.repository_owner == 'acme'")))...)
	s.on(accountsURI, ok(page("accounts", "", googleAccount(auditEmail, auditID, "reads logs"), googleAccount(deployEmail, deployID, "deploys infra")))...)
	s.on(accountPolicyURI(deployEmail), ok(policyOf(binding(workloadIdentityUser, poolPrincipal)))...)
	s.on(accountPolicyURI(auditEmail), ok(`{"etag":"ACAB"}`)...)
	s.on(assetsURI, ok(`{}`)...)
	s.on(roleURI(workloadIdentityUser), ok(googleRole(workloadIdentityUser, "iam.serviceAccounts.get", "iam.serviceAccounts.getAccessToken",
		"iam.serviceAccounts.getOpenIdToken", "iam.serviceAccounts.list"))...)
}

package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestTheCallsAreTheReadsAndNothingElse: a whole read asks each read once,
// with the token, every call a GET but getIamPolicy, a POST whose body is
// Resource Manager's options at version 3, or empty for IAM's.
func TestTheCallsAreTheReadsAndNothingElse(t *testing.T) {
	s := newStand(t)
	whole(s)
	collected(t, s)
	want := []string{
		accountPolicyURI(auditEmail), accountPolicyURI(deployEmail), accountsURI, poolsURI, providersURI(poolGitHub), roleURI(workloadIdentityUser),
		assetsURI, folderURI(folder), policyURI(folder), policyURI(organization), projectURI, projectPolicyURI,
	}
	slices.Sort(want)
	if got := s.uris(); !slices.Equal(got, want) {
		t.Fatalf("asked\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, a := range s.asked {
		post := strings.HasSuffix(a.uri, ":getIamPolicy") || strings.Contains(a.uri, ":getIamPolicy?")
		switch {
		case a.authorization != "Bearer token-1":
			t.Errorf("%s was asked with %+q", a.uri, a.authorization)
		case !post && (a.method != http.MethodGet || a.body != ""):
			t.Errorf("%s was asked %s with %+q", a.uri, a.method, a.body)
		case post && strings.HasPrefix(a.uri, "/v3/") && (a.method != http.MethodPost || a.body != `{"options":{"requestedPolicyVersion":3}}` || a.contentType != "application/json"):
			t.Errorf("%s was asked %s with %+q as %s", a.uri, a.method, a.body, a.contentType)
		case post && strings.HasPrefix(a.uri, "/v1/") && (a.method != http.MethodPost || a.body != ""):
			t.Errorf("%s was asked %s with %+q", a.uri, a.method, a.body)
		}
	}
}

// TestAReadWithNothingRefusedKeepsWhatGoogleWrote: every status is read,
// the project, its ancestors, the pool and its provider, the service
// accounts and the role are as Google answered them but for what the
// bundle never keeps, and the one limit is Cloud Asset's reach, which
// leaves the read partial even so.
func TestAReadWithNothingRefusedKeepsWhatGoogleWrote(t *testing.T) {
	s := newStand(t)
	whole(s)
	b := collected(t, s)
	if len(b.Refused) != 0 || b.Assets.Status != StatusRead || !slices.Equal(b.Limits, []string{assetsReach}) || !b.Partial() {
		t.Fatalf("refused %+v, assets %s, limits %q, partial %v", b.Refused, b.Assets.Status, b.Limits, b.Partial())
	}
	if b.Project != (Project{Status: StatusRead, ID: projectID, Number: projectNumber, Parent: folder}) {
		t.Errorf("project %+v", b.Project)
	}
	if len(b.Ancestors.Items) != 2 || b.Ancestors.Items[0].Name != folder || b.Ancestors.Items[0].Parent != organization ||
		b.Ancestors.Items[1].Name != organization || b.Ancestors.Items[1].Parent != "" {
		t.Errorf("ancestors %+v", b.Ancestors.Items)
	}
	if got := string(b.Ancestors.Items[1].Policy.Policy); got != `{"version":1,"bindings":[{"role":"roles/browser","members":["domain:acme.example"]}]}` {
		t.Errorf("the organisation's policy is %s", got)
	}
	if got := string(b.Policy.Policy); got != `{"version":1,"bindings":[{"role":"roles/owner","members":["user:(removed)"]}]}` {
		t.Errorf("the project's policy is %s", got)
	}
	pool := b.Pools.Items[0]
	if string(pool.Name) != `"`+poolGitHub+`"` || string(pool.State) != `"ACTIVE"` || string(pool.Mode) != `"FEDERATION_ONLY"` || pool.Disabled != nil || pool.ExpireTime != nil {
		t.Errorf("pool %+v", pool)
	}
	google := githubProvider(poolGitHub, "actions", "assertion.repository_owner == 'acme'")
	if got, want := string(pool.Providers.Items[0]), strings.Replace(google, `"displayName":"GitHub"`, `"displayName":"(removed)"`, 1); got != want || want == google {
		t.Errorf("the provider is\n%s\nnot as Google wrote it, its display name written (removed)\n%s", got, want)
	}
	accounts := b.ServiceAccounts.Items
	if len(accounts) != 2 || accounts[0].UniqueID != deployID || accounts[0].Email != deployEmail || accounts[0].DisplayName != "deploy" || accounts[1].UniqueID != auditID {
		t.Errorf("service accounts %+v", accounts)
	}
	if got := string(accounts[1].Policy.Policy); got != `{}` {
		t.Errorf("a policy with no bindings is %s", got)
	}
	if len(b.Roles.Items) != 1 || b.Roles.Items[0].Name != workloadIdentityUser ||
		string(b.Roles.Items[0].IncludedPermissions) != `["iam.serviceAccounts.get","iam.serviceAccounts.getAccessToken","iam.serviceAccounts.getOpenIdToken","iam.serviceAccounts.list"]` {
		t.Errorf("roles %+v", b.Roles.Items)
	}
	text := encoded(t, b)
	for _, never := range []string{"deploys infra", "reads logs", "made by ops", "Acme production", "etag", "BwYRz0m4XsE", "ops@acme.example", "engineering@acme.example"} {
		if strings.Contains(text, never) {
			t.Errorf("the bundle holds %+q", never)
		}
	}
}

// TestARoleBoundToAPoolsPrincipalIsReadAndOneBoundToPeopleIsNot: a role
// bound only to people, service accounts or domains is not asked for; one
// bound to a pool's principal in any spelling the parser reads is, from
// the project, an ancestor, a service account or a search result, each
// name once.
func TestARoleBoundToAPoolsPrincipalIsReadAndOneBoundToPeopleIsNot(t *testing.T) {
	s := newStand(t)
	whole(s)
	respelt := "PRINCIPALSET://iam.googleapis.com/projects/" + projectNumber + "/locations/global/workloadIdentityPools/git%68ub/*"
	s.on(projectPolicyURI, ok(policyOf(binding("roles/owner", "user:ops@acme.example"), binding("projects/acme-prod/roles/deployer", respelt)))...)
	s.on(policyURI(organization), ok(policyOf(binding("organizations/111111111111/roles/tokens", "serviceAccount:x@y.iam.gserviceaccount.com", poolPrincipal)))...)
	s.on(assetsURI, ok(page("results", "", `{"resource":"//storage.googleapis.com/acme-artifacts","policy":`+policyOf(binding("roles/storage.objectViewer", poolPrincipal), binding(workloadIdentityUser, poolPrincipal))+`}`))...)
	s.on(roleURI("projects/acme-prod/roles/deployer"), ok(googleRole("projects/acme-prod/roles/deployer", "iam.serviceAccounts.getAccessToken"))...)
	s.on(roleURI("organizations/111111111111/roles/tokens"), ok(googleRole("organizations/111111111111/roles/tokens", "iam.serviceAccounts.signJwt"))...)
	s.on(roleURI("roles/storage.objectViewer"), ok(googleRole("roles/storage.objectViewer", "storage.objects.get"))...)
	b := collected(t, s)
	var names []string
	for _, r := range b.Roles.Items {
		names = append(names, r.Name)
	}
	want := []string{"organizations/111111111111/roles/tokens", "projects/acme-prod/roles/deployer", workloadIdentityUser, "roles/storage.objectViewer"}
	if !slices.Equal(names, want) || b.Roles.Status != StatusRead {
		t.Errorf("roles %q, %s; want %q", names, b.Roles.Status, want)
	}
	if n := s.count(roleURI(workloadIdentityUser)); n != 1 {
		t.Errorf("roles/iam.workloadIdentityUser was asked %d times", n)
	}
}

// TestARoleBoundToAnyoneOrAKubernetesAccountIsRead: the engine weighs a
// member that names anyone, and a Kubernetes service account in GKE's
// spelling, by its binding's role, as it weighs a pool's principal, so the
// role of a binding that names one is read, from a service account's
// policy and from the project's; a role bound to another service account
// alone, to a deleted Kubernetes service account, or to a member that only
// resembles one of these, is not.
func TestARoleBoundToAnyoneOrAKubernetesAccountIsRead(t *testing.T) {
	s := newStand(t)
	whole(s)
	const kubernetes = "serviceAccount:" + projectID + ".svc.id.goog[ci/builder]"
	s.on(accountPolicyURI(deployEmail), ok(policyOf(binding(workloadIdentityUser, poolPrincipal), binding("roles/iam.serviceAccountUser", "allAuthenticatedUsers")))...)
	s.on(projectPolicyURI, ok(policyOf(binding("roles/browser", "allUsers"), binding("roles/iam.serviceAccountTokenCreator", "principalSet://goog/public:all"),
		binding("roles/iam.serviceAccountOpenIdTokenCreator", kubernetes), binding("roles/editor", "serviceAccount:ci@other-project.iam.gserviceaccount.com"),
		binding("roles/owner", "allusers", "AllUsers", "principalSet://goog/public:ALL", "serviceAccount:acme-prod.svc.id.goog", "deleted:"+kubernetes)))...)
	read := []string{"roles/browser", "roles/iam.serviceAccountOpenIdTokenCreator", "roles/iam.serviceAccountTokenCreator", "roles/iam.serviceAccountUser"}
	for _, role := range read {
		s.on(roleURI(role), ok(googleRole(role, "iam.serviceAccounts.actAs"))...)
	}
	b := collected(t, s)
	var names []string
	for _, r := range b.Roles.Items {
		names = append(names, r.Name)
	}
	if want := append(slices.Clone(read), workloadIdentityUser); !slices.Equal(names, want) || b.Roles.Status != StatusRead {
		t.Errorf("roles %q, %s; want %q, read", names, b.Roles.Status, want)
	}
	for _, role := range append(read, workloadIdentityUser) {
		if n := s.count(roleURI(role)); n != 1 {
			t.Errorf("%s was asked %d times", role, n)
		}
	}
}

// TestTheMembersWeighedByTheirRoleAreTheEnginesParts: doorMember takes a
// pool's principal in any spelling the parser reads, anyone in the three
// spellings the engine compares exactly, and a Kubernetes service account
// in GKE's spelling, of this project or another; a member that only
// resembles one of these, a deleted one, and every other kind, it does
// not.
func TestTheMembersWeighedByTheirRoleAreTheEnginesParts(t *testing.T) {
	for _, member := range []string{"allUsers", "allAuthenticatedUsers", "principalSet://goog/public:all", poolPrincipal,
		"PRINCIPALSET://iam.googleapis.com/projects/" + projectNumber + "/locations/global/workloadIdentityPools/git%68ub/*",
		"serviceAccount:acme-prod.svc.id.goog[ci/builder]", "serviceAccount:other-project.svc.id.goog[ns/ksa]"} {
		if !doorMember(member) {
			t.Errorf("%s is not weighed by its role", member)
		}
	}
	for _, member := range []string{"allusers", "AllUsers", "allAuthenticatedUsers ", "principalSet://goog/public:ALL", "serviceAccount:acme-prod.svc.id.goog",
		"deleted:serviceAccount:acme-prod.svc.id.goog[ci/old]", "serviceAccount:" + deployEmail, "domain:acme.example", "user:(removed)", googleRemoved,
		"principalSet://cloudresourcemanager.googleapis.com/projects/" + projectNumber + "/type/ServiceAccount"} {
		if doorMember(member) {
			t.Errorf("%s is weighed by its role", member)
		}
	}
}

// TestARoleNotReadLeavesTheRolesNotReadWhole: a role whose name is in none
// of roles.get's forms is counted and not asked for; one Google refused, or
// answered without its permissions, is a refusal; and the list says so.
func TestARoleNotReadLeavesTheRolesNotReadWhole(t *testing.T) {
	s := newStand(t)
	whole(s)
	s.on(projectPolicyURI, ok(policyOf(binding("roles/../../users", poolPrincipal), binding("roles/a b", poolPrincipal), binding("roles/c d", "allUsers"),
		binding("roles/custom.gone", poolPrincipal), binding("roles/no.permissions", poolPrincipal)))...)
	s.on(roleURI("roles/custom.gone"), reply{status: 404, body: googleError(404, "NOT_FOUND", "Role roles/custom.gone not found.", "", "iam.googleapis.com", "")})
	s.on(roleURI("roles/no.permissions"), ok(`{"name":"roles/no.permissions","title":"empty"}`)...)
	b := collected(t, s)
	if b.Roles.Status != StatusPartial || len(b.Roles.Items) != 1 {
		t.Errorf("roles %s, %+v", b.Roles.Status, b.Roles.Items)
	}
	wantLimit := "the policies read bind 3 roles named in none of the forms roles/<role>, projects/<project>/roles/<role> and organizations/<number>/roles/<role> " +
		"to a workload identity pool's principal, to anyone or to a Kubernetes service account, so they are not asked for and are not in this bundle"
	if !slices.Contains(b.Limits, wantLimit) {
		t.Errorf("limits %q", b.Limits)
	}
	want := []Refused{
		{Call: callRole, On: "roles/custom.gone", Code: 404, Status: "NOT_FOUND", Domain: "googleapis.com", Service: "iam.googleapis.com"},
		{Call: callRole, On: "roles/no.permissions", Code: 200, Why: "Google answered with what is not this role with its includedPermissions, a list of strings, so its permissions are not known"},
	}
	if !slices.Equal(b.Refused, want) {
		t.Errorf("refused\n%+v\nwant\n%+v", b.Refused, want)
	}
	if !b.Partial() {
		t.Error("a read with roles not read is whole")
	}
	s2 := newStand(t)
	whole(s2)
	s2.on(roleURI(workloadIdentityUser), reply{status: 403, body: googleError(403, "PERMISSION_DENIED", "denied", "IAM_PERMISSION_DENIED", "iam.googleapis.com", "iam.roles.get")})
	if b := collected(t, s2); b.Roles.Status != StatusRefused {
		t.Errorf("every role refused reads %s", b.Roles.Status)
	}
}

// TestEachRefusalKeepsGooglesWordsButItsMessage: status, reason, domain,
// service and permission are kept, each only when it is a word; Google's
// message, and the rest of its details, never.
func TestEachRefusalKeepsGooglesWordsButItsMessage(t *testing.T) {
	s := newStand(t)
	whole(s)
	s.on(accountPolicyURI(deployEmail), reply{status: 403, body: googleError(403, "PERMISSION_DENIED",
		"Permission 'iam.serviceAccounts.getIamPolicy' denied for jane.quill@contoso.example", "IAM_PERMISSION_DENIED", "iam.googleapis.com", "iam.serviceAccounts.getIamPolicy")})
	s.on(assetsURI, reply{status: 403, body: googleError(403, "PERMISSION_DENIED",
		"Cloud Asset API has not been used in project 32555940559 before or it is disabled.", "SERVICE_DISABLED", "cloudasset.googleapis.com", "")})
	s.on(policyURI(folder), reply{status: 403, body: `{"error":{"code":403,"status":"PERMISSION_DENIED\u001b[2J","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"jane@contoso.example","domain":"googleapis.com","metadata":{"permission":"a b"}}]}}`})
	b := collected(t, s)
	want := []Refused{
		{Call: callSearchAllIamPolicies, Code: 403, Status: "PERMISSION_DENIED", Reason: "SERVICE_DISABLED", Domain: "googleapis.com", Service: "cloudasset.googleapis.com"},
		{Call: callFolderPolicy, On: folder, Code: 403, Domain: "googleapis.com", Why: "Google's error JSON named its status in what is not a word"},
		{Call: callServiceAccountPolicy, On: deployID, Code: 403, Status: "PERMISSION_DENIED", Reason: "IAM_PERMISSION_DENIED", Domain: "googleapis.com",
			Service: "iam.googleapis.com", Permission: "iam.serviceAccounts.getIamPolicy"},
	}
	if !slices.Equal(b.Refused, want) {
		t.Errorf("refused\n%+v\nwant\n%+v", b.Refused, want)
	}
	if b.ServiceAccounts.Items[0].Policy.Status != StatusRefused || b.ServiceAccounts.Items[0].Policy.Policy != nil {
		t.Errorf("the refused policy reads %+v", b.ServiceAccounts.Items[0].Policy)
	}
	if b.Assets.Status != StatusRefused || !slices.Contains(b.Limits, assetsNotWhole) || slices.Contains(b.Limits, assetsReach) {
		t.Errorf("Cloud Asset refused reads %s, limits %q", b.Assets.Status, b.Limits)
	}
	text := encoded(t, b)
	for _, never := range []string{"jane", "32555940559", "has not been used", "LocalizedMessage", "en-US", "\x1b"} {
		if strings.Contains(text, never) {
			t.Errorf("the bundle holds %+q", never)
		}
	}
}

// cloudAssetDisabled is Google's answer to Cloud Asset's search when the
// project the search names as its quota project has not enabled Cloud
// Asset's API, in the shape Google answered one on 2026-10-09: its
// message, which the collector never keeps, is the test's own, and the
// project is the stand's.
const cloudAssetDisabled = `{"error":{"code":403,"message":"Cloud Asset API has not been used in project ` + projectNumber + ` before or it is disabled.",` +
	`"status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"SERVICE_DISABLED","domain":"googleapis.com",` +
	`"metadata":{"service":"cloudasset.googleapis.com","containerInfo":"` + projectNumber + `","consumer":"projects/` + projectNumber + `",` +
	`"activationUrl":"https://console.developers.google.com/apis/api/cloudasset.googleapis.com/overview?project=` + projectNumber + `","serviceTitle":"Cloud Asset API"}},` +
	`{"@type":"type.googleapis.com/google.rpc.LocalizedMessage","locale":"en-US","message":"Cloud Asset API has not been used in project ` + projectNumber + ` before or it is disabled."},` +
	`{"@type":"type.googleapis.com/google.rpc.Help","links":[{"description":"Google developers console API activation",` +
	`"url":"https://console.developers.google.com/apis/api/cloudasset.googleapis.com/overview?project=` + projectNumber + `"}]}]}}`

// TestCloudAssetsSearchNamesTheProjectGivenAsItsQuotaProject: every request
// of Cloud Asset's search, every page and every one asked again, names the
// project as it was given, by ID or by number, as its quota project, and
// no other call names one. Google answered a search naming a project whose
// Cloud Asset API is not enabled with SERVICE_DISABLED, and the same search
// naming none with no result, so without it a disabled API would read as
// a search that found nothing.
func TestCloudAssetsSearchNamesTheProjectGivenAsItsQuotaProject(t *testing.T) {
	disabledIn := func(given string) func(*http.Request) reply {
		return func(r *http.Request) reply {
			if r.Header.Get("X-Goog-User-Project") != given {
				return reply{status: http.StatusOK, body: `{}`}
			}
			return reply{status: http.StatusForbidden, body: cloudAssetDisabled}
		}
	}
	refused := []Refused{{Call: callSearchAllIamPolicies, Code: 403, Status: "PERMISSION_DENIED", Reason: "SERVICE_DISABLED", Domain: "googleapis.com", Service: "cloudasset.googleapis.com"}}
	for _, given := range []string{projectID, projectNumber} {
		s := newStand(t)
		whole(s)
		s.on("/v3/projects/"+projectNumber, ok(googleProject(projectID, projectNumber, folder))...)
		s.onAsked(assetsURI, disabledIn(given))
		r := reader(s, nil, nil)
		r.Project = given
		b, err := r.Collect(context.Background())
		if err != nil {
			t.Fatalf("%s: %v", given, err)
		}
		if b.Assets.Status != StatusRefused || len(b.Assets.Items) != 0 || !slices.Equal(b.Refused, refused) ||
			!slices.Contains(b.Limits, assetsNotWhole) || slices.Contains(b.Limits, assetsReach) {
			t.Errorf("given %s, a project whose Cloud Asset API is not enabled reads assets %s with %d items, refused %+v, limits %q",
				given, b.Assets.Status, len(b.Assets.Items), b.Refused, b.Limits)
		}
	}
	s := newStand(t)
	whole(s)
	s.on(assetsURI, reply{status: http.StatusTooManyRequests, body: googleError(429, "RESOURCE_EXHAUSTED", "slow down", "RATE_LIMIT_EXCEEDED", "cloudasset.googleapis.com", "")},
		reply{status: http.StatusOK, body: `{"nextPageToken":"two"}`})
	s.on(assetsURI+"&pageToken=two", ok(`{}`)...)
	if b := collected(t, s); b.Assets.Status != StatusRead {
		t.Fatalf("assets %s, refused %+v", b.Assets.Status, b.Refused)
	}
	searched := 0
	for _, a := range s.asked {
		search := strings.HasPrefix(a.uri, assetsURI)
		if search {
			searched++
		}
		if search && !slices.Equal(a.userProject, []string{projectID}) || !search && a.userProject != nil {
			t.Errorf("%s was asked with X-Goog-User-Project %+q", a.uri, a.userProject)
		}
	}
	if searched != 3 {
		t.Errorf("the search was asked %d times, not twice for its first page and once for its second", searched)
	}
}

// TestTheSearchSaysWhatItDoesNotLookFor: Cloud Asset returns only the
// bindings its query matches, and the collector's query names workload
// identity pools alone, so a binding on a resource to anyone, or to a
// Kubernetes service account in the spelling GKE binds one by, holds no
// word the query looks for. The line on an answered search names each
// such member as not looked for, and the line on a search not answered
// whole says that anyone, not only a pool's principal, may hold a role it
// does not show.
func TestTheSearchSaysWhatItDoesNotLookFor(t *testing.T) {
	answered := newStand(t)
	whole(answered)
	b := collected(t, answered)
	if b.Assets.Status != StatusRead || len(b.Assets.Items) != 0 {
		t.Fatalf("assets %s, %d items", b.Assets.Status, len(b.Assets.Items))
	}
	says := func(limits []string, words ...string) bool {
		return slices.ContainsFunc(limits, func(limit string) bool {
			return strings.HasPrefix(limit, callSearchAllIamPolicies) &&
				!slices.ContainsFunc(words, func(word string) bool { return !strings.Contains(limit, word) })
		})
	}
	unsearched := []string{"allUsers", "allAuthenticatedUsers", "principalSet://goog/public:all", "serviceAccount:PROJECT_ID.svc.id.goog[NAMESPACE/KSA_NAME]"}
	if !says(b.Limits, append(unsearched, "Google returns only the bindings a query matches", "is not looked for")...) {
		t.Errorf("no line on the search names %q as not looked for:\n%s", unsearched, strings.Join(b.Limits, "\n"))
	}
	refused := newStand(t)
	whole(refused)
	refused.on(assetsURI, reply{status: http.StatusForbidden, body: cloudAssetDisabled})
	if b := collected(t, refused); b.Assets.Status != StatusRefused || !says(b.Limits, "was not answered whole", "a workload identity pool's principal, or anyone,") {
		t.Errorf("assets %s; no line on the search says anyone may hold a role it does not show:\n%s", b.Assets.Status, strings.Join(b.Limits, "\n"))
	}
}

// TestAnAnswerThatIsNotGooglesIsNamedByItsStatusAlone: a body that is not
// Google's error JSON, or a 2xx that is not what was asked for, is a
// refusal in the collector's words.
func TestAnAnswerThatIsNotGooglesIsNamedByItsStatusAlone(t *testing.T) {
	s := newStand(t)
	whole(s)
	s.on(poolsURI, reply{status: 502, body: "<html>bad gateway</html>"})
	s.on(accountsURI, ok(`{"accounts":{}}`)...)
	s.on(policyURI(organization), ok(`{"bindings":[{"role":"roles/a","members":["user:a@b.example"],"note":"x"}]}`)...)
	b := collected(t, s)
	want := []Refused{
		{Call: callPools, Code: 502, Why: "Google answered 502 Bad Gateway without its error JSON"},
		{Call: callServiceAccounts, Code: 200, Why: "Google answered with what is not a page: a JSON object holding a list named accounts, or none, and a string nextPageToken, or none"},
		{Call: callOrganizationPolicy, On: organization, Code: 200, Why: "Google answered with what is " + errNotPolicy.Error() + ", so it is not kept"},
	}
	if !slices.Equal(b.Refused, want) {
		t.Errorf("refused\n%+v\nwant\n%+v", b.Refused, want)
	}
	if b.Pools.Status != StatusRefused || b.ServiceAccounts.Status != StatusRefused || b.Ancestors.Items[1].Policy.Status != StatusRefused {
		t.Errorf("statuses: pools %s, accounts %s, organisation's policy %s", b.Pools.Status, b.ServiceAccounts.Status, b.Ancestors.Items[1].Policy.Status)
	}
}

// TestEveryPageIsReadByItsToken: a page is asked for by pageToken alone,
// escaped, and a page with no items that names a next one is not the end.
func TestEveryPageIsReadByItsToken(t *testing.T) {
	s := newStand(t)
	whole(s)
	s.on(accountsURI, ok(page("accounts", "a+b/c", googleAccount(deployEmail, deployID, "")))...)
	s.on(accountsURI+"&pageToken=a%2Bb%2Fc", ok(`{"nextPageToken":"two"}`)...)
	s.on(accountsURI+"&pageToken=two", ok(page("accounts", "", googleAccount(auditEmail, auditID, "")))...)
	b := collected(t, s)
	if b.ServiceAccounts.Status != StatusRead || len(b.ServiceAccounts.Items) != 2 {
		t.Errorf("service accounts %s, %d", b.ServiceAccounts.Status, len(b.ServiceAccounts.Items))
	}
}

// TestAPageRefusedAfterAnotherLeavesTheListPartial and a list that never
// ends stops at its cap, partial, with a line saying so.
func TestAPageRefusedAfterAnotherLeavesTheListPartial(t *testing.T) {
	s := newStand(t)
	whole(s)
	s.on(poolsURI, ok(page("workloadIdentityPools", "2", googlePool(poolGitHub, "ACTIVE", false)))...)
	s.on(poolsURI+"&pageToken=2", reply{status: 500, body: googleError(500, "INTERNAL", "oops", "", "iam.googleapis.com", "")})
	b := collected(t, s)
	if b.Pools.Status != StatusPartial || len(b.Pools.Items) != 1 || len(b.Refused) != 1 || b.Refused[0].Call != callPools {
		t.Errorf("pools %s, %d; refused %+v", b.Pools.Status, len(b.Pools.Items), b.Refused)
	}
}

func TestAListThatNeverEndsStopsAtItsCapAndSaysSo(t *testing.T) {
	s := newStand(t)
	whole(s)
	s.on(assetsURI, ok(`{"results":[],"nextPageToken":"again"}`)...)
	s.on(assetsURI+"&pageToken=again", ok(`{"results":[],"nextPageToken":"again"}`)...)
	b := collected(t, s)
	want := callSearchAllIamPolicies + " was still paging after 1000 pages; Google documents no most results of a search, and the collector bounds the list, so the collector stopped there"
	if b.Assets.Status != StatusPartial || !slices.Contains(b.Limits, want) || !slices.Contains(b.Limits, assetsNotWhole) || !slices.Contains(b.Limits, assetsReach) {
		t.Errorf("assets %s, limits %q", b.Assets.Status, b.Limits)
	}
	if n := s.count(assetsURI + "&pageToken=again"); n != 999 {
		t.Errorf("the next page was asked %d times", n)
	}
}

// TestThrottledCallsWaitAsGoogleAsksAndNoLonger: 429 and 503, and Google's
// statuses for them, are asked again after Retry-After, bounded, or after
// 1, 2 and 4 seconds, three times at most.
func TestThrottledCallsWaitAsGoogleAsksAndNoLonger(t *testing.T) {
	s := newStand(t)
	whole(s)
	exhausted := googleError(429, "RESOURCE_EXHAUSTED", "Quota exceeded", "RATE_LIMIT_EXCEEDED", "iam.googleapis.com", "")
	s.on(poolsURI, reply{status: 429, header: http.Header{"Retry-After": {"7"}}, body: exhausted},
		reply{status: 503, header: http.Header{"Retry-After": {"3600"}}, body: `{}`},
		ok(page("workloadIdentityPools", ""))[0])
	s.on(accountsURI, reply{status: 400, body: googleError(400, "UNAVAILABLE", "try later", "", "iam.googleapis.com", "")},
		reply{status: 429, body: exhausted})
	waits := &sleeps{}
	b, err := reader(s, nil, waits).Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(waits.waits)
	if want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 7 * time.Second, time.Minute}; !slices.Equal(waits.waits, want) {
		t.Errorf("waited %v, want %v", waits.waits, want)
	}
	if b.Pools.Status != StatusRead || b.ServiceAccounts.Status != StatusRefused || s.count(accountsURI) != 4 {
		t.Errorf("pools %s, accounts %s asked %d times", b.Pools.Status, b.ServiceAccounts.Status, s.count(accountsURI))
	}
	if r := b.Refused[0]; r.Call != callServiceAccounts || r.Code != 429 || r.Status != "RESOURCE_EXHAUSTED" || r.Reason != "RATE_LIMIT_EXCEEDED" {
		t.Errorf("the throttle is refused as %+v", r)
	}
}

// TestA401IsAskedAgainWithARenewedToken: Google answers 401 to an expired
// token; the session renews it once, and every call after uses the new one.
func TestA401IsAskedAgainWithARenewedToken(t *testing.T) {
	s := newStand(t)
	whole(s)
	s.on(poolsURI, reply{status: 401, body: googleError(401, "UNAUTHENTICATED", "expired", "ACCESS_TOKEN_EXPIRED", "iam.googleapis.com", "")},
		ok(page("workloadIdentityPools", ""))[0])
	source := &tokens{}
	b, err := reader(s, source, nil).Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if source.times() != 2 || b.Pools.Status != StatusRead || len(b.Refused) != 0 {
		t.Errorf("the token was given %d times; pools %s; refused %+v", source.times(), b.Pools.Status, b.Refused)
	}
	for _, a := range s.asked {
		if a.uri == accountsURI && a.authorization != "Bearer token-2" {
			t.Errorf("a call after the renewal was asked with %s", a.authorization)
		}
	}
}

// TestA401TheSessionCannotCureEndsWithNoBundle: gcloud failing to renew,
// a renewed token Google answers 401 to before anything succeeds with it,
// or more renewals than the bound, end the collection, the same way every
// time: which calls got past the 401 first would depend on scheduling.
func TestA401TheSessionCannotCureEndsWithNoBundle(t *testing.T) {
	unauthorized := reply{status: 401, body: googleError(401, "UNAUTHENTICATED", "expired", "ACCESS_TOKEN_EXPIRED", "iam.googleapis.com", "")}
	for _, c := range []struct {
		name   string
		script func(s *stand)
		source *tokens
		said   string
	}{
		{"gcloud cannot renew", func(s *stand) { s.on(poolsURI, unauthorized) },
			&tokens{give: func(n int) (Token, error) {
				if n > 1 {
					return Token{}, errors.New("gcloud auth print-access-token exited with status 1; sign in with gcloud auth login")
				}
				return NewToken("token-1"), nil
			}},
			"the Google Cloud CLI could not give a new access token: gcloud auth print-access-token exited with status 1; sign in with gcloud auth login"},
		{"a renewed token refused", func(s *stand) { s.on(poolsURI, unauthorized) }, &tokens{},
			"Google answered 401 to a new access token from the Google Cloud CLI before it read anything with it; sign in again with gcloud auth login"},
	} {
		t.Run(c.name, func(t *testing.T) {
			for run := range 10 {
				s := newStand(t)
				whole(s)
				s.jitter = rand.New(rand.NewPCG(uint64(run), 7))
				c.script(s)
				source := &tokens{give: c.source.give}
				_, err := reader(s, source, nil).Collect(context.Background())
				if err == nil || err.Error() != c.said {
					t.Fatalf("run %d: err = %v", run, err)
				}
			}
		})
	}
}

// TestASessionRenewsAtMostItsBound: a token that works and then meets a
// 401 is renewed, up to maxRenewals times; the next 401 ends the session,
// and so does one to a renewed token nothing has succeeded with.
func TestASessionRenewsAtMostItsBound(t *testing.T) {
	source := &tokens{}
	s := &session{source: source}
	if err := s.open(context.Background()); err != nil {
		t.Fatal(err)
	}
	for renewal := 1; renewal <= maxRenewals; renewal++ {
		_, turn, _ := s.current()
		s.answered(turn)
		if _, renewed, again := s.unauthorized(context.Background(), turn); !again || renewed != turn+1 {
			t.Fatalf("renewal %d was not given", renewal)
		}
	}
	_, turn, _ := s.current()
	s.answered(turn)
	if _, _, again := s.unauthorized(context.Background(), turn); again {
		t.Fatal("a renewal past the bound was given")
	}
	if err := s.failure(); err == nil || err.Error() != "Google answered 401 after the access token was renewed 4 times; sign in again with gcloud auth login" {
		t.Errorf("the session failed with %v", err)
	}
	if source.times() != maxRenewals+1 {
		t.Errorf("gcloud was asked %d times", source.times())
	}
	if _, _, again := s.unauthorized(context.Background(), 1); again {
		t.Error("a failed session gave a token")
	}
}

// TestTheProjectIsReadFirstAndAnotherEndsTheRun: projects.get answering for
// another project ends the collection; refused, it leaves the project as
// given, its ancestors refused, and the rest read.
func TestTheProjectIsReadFirstAndAnotherEndsTheRun(t *testing.T) {
	s := newStand(t)
	whole(s)
	s.on(projectURI, ok(googleProject("acme-staging", "999999999999", folder))...)
	if _, err := reader(s, nil, nil).Collect(context.Background()); err == nil ||
		err.Error() != "Resource Manager answered projects.get for acme-prod with another project, acme-staging" {
		t.Errorf("err = %v", err)
	}
	s = newStand(t)
	whole(s)
	s.on(projectURI, reply{status: 403, body: googleError(403, "PERMISSION_DENIED", "denied", "IAM_PERMISSION_DENIED", "cloudresourcemanager.googleapis.com", "resourcemanager.projects.get")})
	b := collected(t, s)
	if b.Project != (Project{Status: StatusRefused, ID: projectID}) || b.Ancestors.Status != StatusRefused || len(b.Ancestors.Items) != 0 {
		t.Errorf("project %+v, ancestors %+v", b.Project, b.Ancestors)
	}
	if b.Policy.Status != StatusRead || b.Pools.Status != StatusRead || !b.Partial() {
		t.Errorf("policy %s, pools %s, partial %v", b.Policy.Status, b.Pools.Status, b.Partial())
	}
	s = newStand(t)
	whole(s)
	s.on(projectURI, ok(`{"name":"projects/x","projectId":"acme-prod"}`)...)
	if b := collected(t, s); b.Project.Status != StatusRefused || b.Refused[0].Code != 200 {
		t.Errorf("a project named otherwise than by number reads %+v, %+v", b.Project, b.Refused)
	}
}

// TestTheAncestorsAreWalkedToTheOrganisation and a folder refused leaves
// what stands above it not read.
func TestAFolderRefusedLeavesWhatIsAboveItNotRead(t *testing.T) {
	s := newStand(t)
	whole(s)
	s.on(folderURI(folder), reply{status: 403, body: googleError(403, "PERMISSION_DENIED", "denied", "IAM_PERMISSION_DENIED", "cloudresourcemanager.googleapis.com", "resourcemanager.folders.get")})
	b := collected(t, s)
	if b.Ancestors.Status != StatusPartial || len(b.Ancestors.Items) != 1 || b.Ancestors.Items[0].Name != folder ||
		b.Ancestors.Items[0].Parent != "" || b.Ancestors.Items[0].Policy.Status != StatusRead {
		t.Errorf("ancestors %+v", b.Ancestors)
	}
	if s.count(policyURI(organization)) != 0 {
		t.Error("the organisation's policy was asked for, though no folder named it")
	}
	s = newStand(t)
	whole(s)
	s.on(folderURI(folder), ok(googleFolder(folder, folder))...)
	b = collected(t, s)
	want := callFolder + " named " + folder + " above itself, so what stands above it is not read"
	if b.Ancestors.Status != StatusPartial || !slices.Contains(b.Limits, want) {
		t.Errorf("a folder its own parent reads %s, limits %q", b.Ancestors.Status, b.Limits)
	}
}

func TestAChainOfFoldersStopsAtTheCollectorsBound(t *testing.T) {
	s := newStand(t)
	whole(s)
	s.on(projectURI, ok(googleProject(projectID, projectNumber, "folders/1000"))...)
	for i := 1000; i < 1000+maxFolders; i++ {
		name := "folders/" + strconv.Itoa(i)
		s.on(folderURI(name), ok(googleFolder(name, "folders/"+strconv.Itoa(i+1)))...)
		s.on(policyURI(name), ok(`{}`)...)
	}
	b := collected(t, s)
	want := callFolder + " named more than 32 folders above the project, the most the collector walks, so what stands above folders/1032 is not read"
	if b.Ancestors.Status != StatusPartial || len(b.Ancestors.Items) != maxFolders || !slices.Contains(b.Limits, want) {
		t.Errorf("ancestors %s, %d; limits %q", b.Ancestors.Status, len(b.Ancestors.Items), b.Limits)
	}
}

// notFound is Google's 404 for a list of providers, in the shape Google
// answered the providers of a deleted pool on 2026-10-09: no details.
const notFound = `{"error":{"code":404,"message":"Requested entity was not found.","status":"NOT_FOUND"}}`

// TestADeletedPoolsProvidersAreRefusedSayingGoogleListsNone: Google answers
// the list of a deleted pool's providers 404, so the refusal says why, and
// the providers stay refused, never read as a pool with none. The why is
// for that answer alone: a pool not deleted answered 404, a deleted pool
// refused otherwise, a 404 that is not Google's error JSON, NOT_FOUND under
// another code, and a 404 after a page that listed a provider keep the
// refusal as Google gave it.
func TestADeletedPoolsProvidersAreRefusedSayingGoogleListsNone(t *testing.T) {
	gone := "projects/" + projectNumber + "/locations/global/workloadIdentityPools/gone"
	cases := []struct {
		name     string
		state    string
		answered reply
		want     Refused
	}{
		{"a deleted pool answered 404", "DELETED", reply{status: http.StatusNotFound, body: notFound},
			Refused{Call: callProviders, On: gone, Code: 404, Status: "NOT_FOUND", Why: deletedPoolProviders}},
		{"a pool not deleted answered 404", "ACTIVE", reply{status: http.StatusNotFound, body: notFound},
			Refused{Call: callProviders, On: gone, Code: 404, Status: "NOT_FOUND"}},
		{"a deleted pool refused otherwise", "DELETED", reply{status: http.StatusForbidden, body: googleError(403, "PERMISSION_DENIED", "denied", "IAM_PERMISSION_DENIED", "iam.googleapis.com", "iam.workloadIdentityPoolProviders.list")},
			Refused{Call: callProviders, On: gone, Code: 403, Status: "PERMISSION_DENIED", Reason: "IAM_PERMISSION_DENIED", Domain: "googleapis.com", Service: "iam.googleapis.com", Permission: "iam.workloadIdentityPoolProviders.list"}},
		{"a deleted pool answered 404 without Google's error JSON", "DELETED", reply{status: http.StatusNotFound, body: "not found"},
			Refused{Call: callProviders, On: gone, Code: 404, Why: "Google answered 404 Not Found without its error JSON"}},
		{"a deleted pool answered NOT_FOUND under another code", "DELETED", reply{status: http.StatusBadRequest, body: strings.Replace(notFound, "404", "400", 1)},
			Refused{Call: callProviders, On: gone, Code: 400, Status: "NOT_FOUND"}},
	}
	for _, c := range cases {
		s := newStand(t)
		whole(s)
		s.on(poolsURI, ok(page("workloadIdentityPools", "", googlePool(poolGitHub, "ACTIVE", false), googlePool(gone, c.state, true)))...)
		s.on(providersURI(gone), c.answered)
		b := collected(t, s)
		pool := b.Pools.Items[1]
		if poolName(pool) != gone || pool.Providers.Status != StatusRefused || len(pool.Providers.Items) != 0 || !slices.Equal(b.Refused, []Refused{c.want}) {
			t.Errorf("%s: providers %s with %d items, refused\n%+v\nwant\n%+v", c.name, pool.Providers.Status, len(pool.Providers.Items), b.Refused, c.want)
		}
	}
	s := newStand(t)
	whole(s)
	s.on(poolsURI, ok(page("workloadIdentityPools", "", googlePool(gone, "DELETED", true)))...)
	s.on(providersURI(gone), ok(page("workloadIdentityPoolProviders", "2", githubProvider(gone, "actions", "true")))...)
	s.on(providersURI(gone)+"&pageToken=2", reply{status: http.StatusNotFound, body: notFound})
	b := collected(t, s)
	want := []Refused{{Call: callProviders, On: gone, Code: 404, Status: "NOT_FOUND"}}
	if providers := b.Pools.Items[0].Providers; providers.Status != StatusPartial || len(providers.Items) != 1 || !slices.Equal(b.Refused, want) {
		t.Errorf("a 404 after a page listed a provider: providers %s with %d items, refused %+v", providers.Status, len(providers.Items), b.Refused)
	}
}

// TestWhatTheEngineCouldNotReadIsNotKept: a pool not of this project, a
// provider not of its pool, a service account named otherwise than its
// email or without a numeric unique ID, and any of them listed twice, are
// left out with a line each, and their list is partial.
func TestWhatTheEngineCouldNotReadIsNotKept(t *testing.T) {
	s := newStand(t)
	whole(s)
	s.on(poolsURI, ok(page("workloadIdentityPools", "",
		googlePool(poolGitHub, "ACTIVE", false), googlePool("projects/other/locations/global/workloadIdentityPools/x", "ACTIVE", false),
		googlePool(poolGitHub, "DELETED", true), `{"name":"`+poolAWS+`","disabled":"yes"}`, `"`+poolAWS+`"`))...)
	s.on(providersURI(poolGitHub), ok(page("workloadIdentityPoolProviders", "",
		githubProvider(poolGitHub, "actions", "true"), githubProvider(poolAWS, "borrowed", "true"), `{"displayName":"no name"}`, `7`))...)
	s.on(accountsURI, ok(page("accounts", "",
		googleAccount(deployEmail, deployID, ""), googleAccount(deployEmail, deployID, "again"), googleAccount(auditEmail, "x1", ""),
		`{"name":"projects/acme-prod/serviceAccounts/other@x.example","email":"`+auditEmail+`","uniqueId":"3"}`))...)
	s.on(accountPolicyURI(auditEmail), ok(`{}`)...)
	b := collected(t, s)
	for _, want := range []string{
		callPools + " answered 3 pools that are not an object holding a pool's name in this project, and a string state, mode and expireTime and a boolean disabled, or none, so they are not kept",
		callPools + " answered the pool " + poolGitHub + " more than once, so one of its answers is kept and the others are not",
		callProviders + " for " + poolGitHub + " answered 3 providers that are not an object whose name is one of this pool's providers, so they are not kept",
		callServiceAccounts + " answered 2 service accounts that are not an object holding a name projects/<project>/serviceAccounts/<its email> and a numeric uniqueId, so they are not kept",
		callServiceAccounts + " answered the service account " + deployID + " more than once, so one of its answers is kept and the others are not",
	} {
		if !slices.Contains(b.Limits, want) {
			t.Errorf("limits\n%s\nlack\n%s", strings.Join(b.Limits, "\n"), want)
		}
	}
	if b.Pools.Status != StatusPartial || b.Pools.Items[0].Providers.Status != StatusPartial || b.ServiceAccounts.Status != StatusPartial {
		t.Errorf("pools %s, providers %s, accounts %s", b.Pools.Status, b.Pools.Items[0].Providers.Status, b.ServiceAccounts.Status)
	}
	if len(b.Pools.Items) != 1 || string(b.Pools.Items[0].State) != `"ACTIVE"` || len(b.Pools.Items[0].Providers.Items) != 1 || len(b.ServiceAccounts.Items) != 1 {
		t.Errorf("kept %d pools, %d providers, %d accounts", len(b.Pools.Items), len(b.Pools.Items[0].Providers.Items), len(b.ServiceAccounts.Items))
	}
}

// TestCloudAssetsResultsAreKeptAsPoliciesAre: each result keeps where its
// policy is set, and its policy is stripped as any; the members written
// (removed) are counted per result.
func TestCloudAssetsResultsAreKeptAsPoliciesAre(t *testing.T) {
	s := newStand(t)
	whole(s)
	s.on(assetsURI, ok(page("results", "",
		`{"resource":"//storage.googleapis.com/z-bucket","assetType":"storage.googleapis.com/Bucket","project":"projects/`+projectNumber+`","policy":`+
			policyOf(binding("roles/storage.admin", poolPrincipal, "user:jane@contoso.example", "group:g@contoso.example"))+`,"explanation":{}}`,
		`{"resource":"//storage.googleapis.com/a-bucket","policy":`+policyOf(binding("roles/storage.admin", poolPrincipal))+`}`,
		`{"resource":"//x","owner":"jane"}`))...)
	s.on(roleURI("roles/storage.admin"), ok(googleRole("roles/storage.admin", "storage.buckets.get"))...)
	b := collected(t, s)
	if b.Assets.Status != StatusPartial || len(b.Assets.Items) != 2 {
		t.Fatalf("assets %s, %d", b.Assets.Status, len(b.Assets.Items))
	}
	if want := `{"resource":"//storage.googleapis.com/a-bucket","policy":{"version":1,"bindings":[{"role":"roles/storage.admin","members":["` + poolPrincipal + `"]}]}}`; string(b.Assets.Items[0]) != want {
		t.Errorf("the first result is\n%s\nwant\n%s", b.Assets.Items[0], want)
	}
	for _, want := range []string{
		callSearchAllIamPolicies + " answered 1 result that is " + errNotResult.Error() + ", so it is not kept",
		assetsNotWhole,
		assetsReach,
	} {
		if !slices.Contains(b.Limits, want) {
			t.Errorf("limits\n%s\nlack\n%s", strings.Join(b.Limits, "\n"), want)
		}
	}
	if want := (Replaced{Policy: "the allow policy in assets.items[1]", Removed: 2}); !slices.Contains(b.People, want) {
		t.Errorf("people %+v lack %+v", b.People, want)
	}
}

// TestNoPersonReachesTheBundleOrTheExplanation plants people in every
// channel the stand controls: members of every kind that names one, an
// audit config's exempted members, a condition's title and description, a
// service account's description, a pool's, a provider's and a project's
// free text, and Google's error messages. Neither the bundle nor the
// explanation names them, and the token appears in neither; the provider
// is kept all the same, under its own name.
func TestNoPersonReachesTheBundleOrTheExplanation(t *testing.T) {
	const person, name = "jane.quill@contoso.example", "Jane Quill"
	s := newStand(t)
	whole(s)
	members := []string{"user:" + person, "deleted:user:" + person + "?uid=1", "group:" + person, "deleted:group:" + person + "?uid=1",
		"principal://iam.googleapis.com/locations/global/workforcePools/staff/subject/" + person,
		"principalSet://iam.googleapis.com/locations/global/workforcePools/staff/group/" + person,
		"deleted:principal://iam.googleapis.com/locations/global/workforcePools/staff/subject/" + person,
		"principal://goog/subject/" + person, "principalSet://goog/group/" + person, "User:" + person, "projectOwner:" + person, poolPrincipal}
	policy := `{"version":3,"etag":"x","bindings":[{"role":"` + workloadIdentityUser + `","members":["` + strings.Join(members, `","`) +
		`"],"condition":{"title":"by ` + name + `","description":"` + person + `","expression":"true"}}],` +
		`"auditConfigs":[{"service":"allServices","auditLogConfigs":[{"logType":"ADMIN_READ","exemptedMembers":["user:` + person + `"]}]}]}`
	s.on(projectPolicyURI, ok(policy)...)
	s.on(policyURI(folder), ok(policy)...)
	s.on(accountPolicyURI(deployEmail), ok(policy)...)
	s.on(accountsURI, ok(page("accounts", "", googleAccount(deployEmail, deployID, "owned by "+name+" "+person)))...)
	s.on(poolsURI, ok(page("workloadIdentityPools", "", `{"name":"`+poolGitHub+`","displayName":"`+name+`","description":"`+person+`"}`))...)
	provider := poolGitHub + "/providers/actions"
	s.on(providersURI(poolGitHub), ok(page("workloadIdentityPoolProviders", "", `{"name":"`+provider+`","displayName":"`+name+`","display_name":"`+name+
		`","description":"made by `+person+`","Description":{"by":"`+person+`"},"DISPLAYNAME":["`+name+`"],"state":"ACTIVE",`+
		`"attributeMapping":{"google.subject":"assertion.sub"},"oidc":{"issuerUri":"https://token.actions.githubusercontent.com"}}`))...)
	s.on(projectURI, ok(`{"name":"projects/`+projectNumber+`","projectId":"`+projectID+`","parent":"`+folder+`","displayName":"`+name+`","labels":{"owner":"`+person+`"}}`)...)
	s.on(policyURI(organization), reply{status: 403, body: googleError(403, "PERMISSION_DENIED", name+" ("+person+") may not read this", "IAM_PERMISSION_DENIED", "cloudresourcemanager.googleapis.com", "resourcemanager.organizations.getIamPolicy")})
	s.on(assetsURI, ok(page("results", "", `{"resource":"//x/y","policy":`+policy+`}`))...)
	var said bytes.Buffer
	r := reader(s, nil, nil)
	r.Explain = &said
	b, err := r.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	text := encoded(t, b)
	for _, never := range []string{person, "jane", "Jane", "Quill", "contoso", "token-1"} {
		for _, output := range []struct{ where, text string }{{"the bundle", text}, {"the explanation", said.String()}} {
			if strings.Contains(output.text, never) {
				t.Errorf("%s holds %+q", output.where, never)
			}
		}
	}
	if !strings.Contains(text, poolPrincipal) {
		t.Error("the pool's principal is not kept")
	}
	if providers := b.Pools.Items[0].Providers; providers.Status != StatusRead || len(providers.Items) != 1 || !strings.HasPrefix(string(providers.Items[0]), `{"name":"`+provider+`",`) {
		t.Errorf("the provider is not kept under its name: %s %s", providers.Status, providers.Items)
	}
	want := []Replaced{
		{Policy: "the allow policy in assets.items[0]", Removed: 11},
		{Policy: "the allow policy of " + folder, Removed: 11},
		{Policy: "the allow policy of projects/acme-prod", Removed: 11},
		{Policy: "the allow policy of service account " + deployID, Removed: 11},
	}
	if !slices.Equal(b.People, want) {
		t.Errorf("people\n%+v\nwant, sorted by policy,\n%+v", b.People, want)
	}
	for _, limit := range b.Limits {
		if strings.Contains(limit, "written (removed)") {
			t.Errorf("a limit counts people: %s", limit)
		}
	}
	if b.Partial() != true {
		t.Error("a read with the organisation's policy refused is whole")
	}
}

// TestAProvidersFreeTextIsTakenOutAndNothingElse: of a provider, the value
// of its display name, in either spelling, and of its description, each in
// any case, loses its text and keeps its kind: a string is written
// (removed), an object {} and a list [], and a number or a null, which
// hold no text, stay. Every other byte stays where Google wrote it, the
// space around each member and an escape in a member's name included, and
// a member of another name, or one inside another member, is not touched.
func TestAProvidersFreeTextIsTakenOutAndNothingElse(t *testing.T) {
	s := newStand(t)
	whole(s)
	name := poolGitHub + "/providers/actions"
	const (
		head = "{\n  \"name\": \""
		tail = ",\n  \"description_\": \"made by ops\",\n  \"state\": \"ACTIVE\",\n" +
			"  \"attributeMapping\": {\"google.subject\": \"assertion.sub\", \"attribute.description\": \"assertion.description\"},\n" +
			"  \"oidc\": {\"issuerUri\": \"https://token.actions.githubusercontent.com\", \"displayName\": \"made by ops\"}\n}"
	)
	google := head + name + "\",\n  \"displayName\" : \"GitHub\",\n  \"display\\u005fname\":\"GitHub\",\n  \"description\":\t\"made by ops\",\n" +
		"  \"Description\": {\"by\": \"ops\"},\n  \"DISPLAYNAME\": [\"ops\"],\n  \"DisplayName\": 7,\n  \"DESCRIPTION\": null" + tail
	want := head + name + "\",\n  \"displayName\" : \"(removed)\",\n  \"display\\u005fname\":\"(removed)\",\n  \"description\":\t\"(removed)\",\n" +
		"  \"Description\": {},\n  \"DISPLAYNAME\": [],\n  \"DisplayName\": 7,\n  \"DESCRIPTION\": null" + tail
	s.on(providersURI(poolGitHub), ok(page("workloadIdentityPoolProviders", "", google))...)
	b := collected(t, s)
	providers := b.Pools.Items[0].Providers
	if providers.Status != StatusRead || len(providers.Items) != 1 {
		t.Fatalf("providers %s, %d kept; refused %+v, limits %q", providers.Status, len(providers.Items), b.Refused, b.Limits)
	}
	if got := string(providers.Items[0]); got != want {
		t.Errorf("the provider is kept as\n%s\nwant\n%s", got, want)
	}
	if !slices.Equal(b.Limits, []string{assetsReach}) || len(b.Refused) != 0 {
		t.Errorf("limits %q, refused %+v", b.Limits, b.Refused)
	}
}

// TestASAMLProvidersMetadataIsTakenOut: a SAML provider's metadata, XML
// its identity provider wrote, whose contacts are people, which the engine
// never reads, is written (removed) in its place, in either spelling and
// any case, and a saml that is no object loses its text whole. Every other
// byte stays, and the provider is a SAML one still.
func TestASAMLProvidersMetadataIsTakenOut(t *testing.T) {
	const (
		head = "{\n  \"name\": \"" + poolGitHub + "/providers/adfs\",\n  \"attributeMapping\": {\"google.subject\": \"assertion.subject\", \"attribute.idpMetadataXml\": \"assertion.x\"},\n"
		xml  = `"<EntityDescriptor><ContactPerson><EmailAddress>jane.quill@contoso.example</EmailAddress></ContactPerson></EntityDescriptor>"`
	)
	for _, c := range []struct{ google, want string }{
		{"  \"saml\" : { \"idpMetadataXml\":\t" + xml + ", \"other\": true }\n}", "  \"saml\" : { \"idpMetadataXml\":\t\"(removed)\", \"other\": true }\n}"},
		{"  \"SAML\": {\"idp_metadata_xml\": " + xml + ", \"IDPMETADATAXML\": [" + xml + "], \"idp\\u004detadataXml\": " + xml + "},\n  \"saml\": null\n}",
			"  \"SAML\": {\"idp_metadata_xml\": \"(removed)\", \"IDPMETADATAXML\": [], \"idp\\u004detadataXml\": \"(removed)\"},\n  \"saml\": null\n}"},
		{"  \"saml\": " + xml + ",\n  \"Saml\": [" + xml + "], \"saml\": 7\n}", "  \"saml\": \"(removed)\",\n  \"Saml\": [], \"saml\": 7\n}"},
	} {
		kept, ok := keptProvider(json.RawMessage(head + c.google))
		if !ok || string(kept) != head+c.want {
			t.Errorf("the provider is kept as\n%s (%v)\nwant\n%s", kept, ok, head+c.want)
		}
	}
	s := newStand(t)
	whole(s)
	s.on(providersURI(poolGitHub), ok(page("workloadIdentityPoolProviders", "", head+"  \"saml\": {\"idpMetadataXml\": "+xml+"}\n}"))...)
	b := collected(t, s)
	if providers := b.Pools.Items[0].Providers; providers.Status != StatusRead || len(providers.Items) != 1 || string(providers.Items[0]) != head+"  \"saml\": {\"idpMetadataXml\": \"(removed)\"}\n}" {
		t.Errorf("the bundle holds the providers %s, %s", providers.Status, providers.Items)
	}
}

// hostsAsked records the scheme and host of each request and answers it
// from the stand.
type hostsAsked struct {
	stand *stand
	mu    sync.Mutex
	asked map[string]bool
}

func (h *hostsAsked) RoundTrip(r *http.Request) (*http.Response, error) {
	h.mu.Lock()
	h.asked[r.URL.Scheme+"://"+r.URL.Host] = true
	h.mu.Unlock()
	answer := httptest.NewRecorder()
	served := r.Clone(r.Context())
	served.RequestURI = r.URL.RequestURI()
	if served.Body == nil {
		served.Body = http.NoBody
	}
	h.stand.ServeHTTP(answer, served)
	return answer.Result(), nil
}

// TestACollectionAsksGooglesHostsAndNoOther: a Reader given no host of its
// own sends its token to the three hosts of Google's APIs, over HTTPS, and
// to no other. The hosts are written out here: one changed in the
// collector is a token sent elsewhere.
func TestACollectionAsksGooglesHostsAndNoOther(t *testing.T) {
	s := newStand(t)
	whole(s)
	hosts := &hostsAsked{stand: s, asked: map[string]bool{}}
	r := reader(s, &tokens{}, &sleeps{})
	r.ResourceManager, r.IAM, r.CloudAsset = "", "", ""
	r.Client = &http.Client{Transport: hosts}
	b, err := r.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Refused) != 0 {
		t.Errorf("refused %+v", b.Refused)
	}
	want := []string{"https://cloudasset.googleapis.com", "https://cloudresourcemanager.googleapis.com", "https://iam.googleapis.com"}
	if got := slices.Sorted(maps.Keys(hosts.asked)); !slices.Equal(got, want) {
		t.Errorf("the collector asked %q, want %q", got, want)
	}
}

// TestAProviderIsKeptOnlyAsOneObject: keptProvider writes what is one JSON
// object and nothing after it, and nothing else, so that what it cannot
// read is never written in part.
func TestAProviderIsKeptOnlyAsOneObject(t *testing.T) {
	for _, raw := range []string{``, `[]`, `"x"`, `{"description":"x"`, `{"description":"x"}{}`, `{"description":"x"}]`, `{"description":}`, `{"description" "x"}`} {
		if kept, ok := keptProvider(json.RawMessage(raw)); ok {
			t.Errorf("%s is kept as %s", raw, kept)
		}
	}
	if kept, ok := keptProvider(json.RawMessage(" {} \n")); !ok || string(kept) != `{}` {
		t.Errorf("an empty object is kept as %s, %v", kept, ok)
	}
}

// TestNoSentenceOfTheCollectorHoldsAnAddress: every refusal and limit the
// collector writes names service accounts by unique ID, so none holds an
// "@", the mark of an address, even where Google's answers are full of
// them.
func TestNoSentenceOfTheCollectorHoldsAnAddress(t *testing.T) {
	s := newStand(t)
	whole(s)
	const third = "c@acme-prod.iam.gserviceaccount.com"
	denied := reply{status: 403, body: googleError(403, "PERMISSION_DENIED", "x@y.example", "IAM_PERMISSION_DENIED", "iam.googleapis.com", "iam.serviceAccounts.getIamPolicy")}
	s.on(accountPolicyURI(deployEmail), denied)
	s.on(accountPolicyURI(auditEmail), ok(`{"owner":"a@b.example"}`)...)
	s.on(accountPolicyURI(third), ok(policyOf(binding("roles/x", "user:a@b.example")))...)
	s.on(accountsURI, ok(page("accounts", "", googleAccount(deployEmail, deployID, ""), googleAccount(auditEmail, auditID, ""),
		googleAccount(third, "100000000000000000003", ""), googleAccount(deployEmail, deployID, "")))...)
	var said bytes.Buffer
	r := reader(s, nil, nil)
	r.Explain = &said
	b, err := r.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	refusals, err := json.Marshal(b.Refused)
	if err != nil {
		t.Fatal(err)
	}
	sentences := append([]string{string(refusals), said.String()}, b.Limits...)
	for _, p := range b.People {
		sentences = append(sentences, p.Policy)
	}
	for _, text := range sentences {
		if strings.Contains(text, "@") {
			t.Errorf("a sentence of the collector holds an address: %s", text)
		}
	}
	if len(b.Limits) < 1 || len(b.People) == 0 || len(b.Refused) != 2 || b.Refused[1].Why == "" {
		t.Errorf("limits %q, people %+v, refused %+v: the test proved little", b.Limits, b.People, b.Refused)
	}
}

// TestExplainNamesEveryCallBeforeItIsMade: each call is named once, before
// the stand sees it, and the names are the bundle's.
func TestExplainNamesEveryCallBeforeItIsMade(t *testing.T) {
	s := newStand(t)
	whole(s)
	var said bytes.Buffer
	r := reader(s, nil, nil)
	r.Explain = &said
	if _, err := r.Collect(context.Background()); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(said.String(), "\n"), "\n")
	if len(lines) != len(s.asked) {
		t.Errorf("%d calls named, %d made:\n%s", len(lines), len(s.asked), said.String())
	}
	for _, call := range []string{callProject, callFolder, callProjectPolicy, callFolderPolicy, callOrganizationPolicy, callPools, callProviders,
		callServiceAccounts, callServiceAccountPolicy, callRole, callSearchAllIamPolicies} {
		if !strings.Contains(said.String(), "cloudarq-collect: calling "+call+": ") {
			t.Errorf("--explain did not name %s", call)
		}
	}
	for _, line := range lines {
		if strings.Contains(line, "getIamPolicy") && !strings.Contains(line, "(a read, which Google defines as a POST") {
			t.Errorf("a getIamPolicy is not said to be a read: %s", line)
		}
	}
}

// TestTheSameAnswersGiveTheSameBytes: answers finishing in any order give
// the same bundle, byte for byte.
func TestTheSameAnswersGiveTheSameBytes(t *testing.T) {
	var first string
	for run := range 20 {
		s := newStand(t)
		whole(s)
		s.on(accountsURI, ok(page("accounts", "", googleAccount(auditEmail, auditID, ""), googleAccount(deployEmail, deployID, ""),
			googleAccount("c@acme-prod.iam.gserviceaccount.com", "100000000000000000003", "")))...)
		s.on(accountPolicyURI("c@acme-prod.iam.gserviceaccount.com"), reply{status: 403, body: googleError(403, "PERMISSION_DENIED", "no", "IAM_PERMISSION_DENIED", "iam.googleapis.com", "x")})
		s.on(accountPolicyURI(deployEmail), reply{status: 500, body: googleError(500, "INTERNAL", "no", "", "iam.googleapis.com", "")})
		s.on(accountPolicyURI(auditEmail), ok(policyOf(binding("projects/acme-prod/roles/b", poolPrincipal), binding("roles/a", poolPrincipal),
			binding("roles/c", poolPrincipal), binding("roles/d", poolPrincipal)))...)
		s.on(roleURI("roles/a"), reply{status: 404, body: googleError(404, "NOT_FOUND", "no", "", "iam.googleapis.com", "")})
		s.on(roleURI("roles/c"), reply{status: 403, body: googleError(403, "PERMISSION_DENIED", "no", "", "iam.googleapis.com", "")})
		s.on(roleURI("roles/d"), reply{status: 403, body: googleError(403, "PERMISSION_DENIED", "no", "", "iam.googleapis.com", "")})
		s.on(roleURI("projects/acme-prod/roles/b"), ok(googleRole("projects/acme-prod/roles/b", "iam.serviceAccounts.getAccessToken"))...)
		s.on(poolsURI, ok(page("workloadIdentityPools", "", googlePool(poolGitHub, "ACTIVE", false), googlePool(poolAWS, "DELETED", true)))...)
		s.on(providersURI(poolAWS), ok(page("workloadIdentityPoolProviders", "", `{"name":"`+poolAWS+`/providers/b","aws":{"accountId":"123456789012"}}`,
			`{"name":"`+poolAWS+`/providers/a","aws":{"accountId":"123456789012"}}`))...)
		s.jitter = rand.New(rand.NewPCG(uint64(run), 11))
		text := encoded(t, collected(t, s))
		if run == 0 {
			first = text
			continue
		}
		if text != first {
			t.Fatalf("run %d wrote other bytes:\n%s\nthan run 0:\n%s", run, text, first)
		}
	}
}

// TestAContextThatEndsLeavesNoBundle: what was read by then would depend
// on timing.
func TestAContextThatEndsLeavesNoBundle(t *testing.T) {
	s := newStand(t)
	whole(s)
	ctx, cancel := context.WithCancel(context.Background())
	waits := &sleeps{}
	s.on(poolsURI, reply{status: 429, body: `{}`})
	r := reader(s, nil, waits)
	r.Sleep = func(context.Context, time.Duration) error { cancel(); return context.Canceled }
	if _, err := r.Collect(ctx); err == nil || !errors.Is(err, errStopped) {
		t.Errorf("err = %v", err)
	}
}

// TestARedirectIsNotFollowed: Google's APIs answer without one, and the
// token would follow it.
func TestARedirectIsNotFollowed(t *testing.T) {
	s := newStand(t)
	whole(s)
	s.on(poolsURI, reply{status: 302, header: http.Header{"Location": {"https://elsewhere.example/steal"}}, body: ""})
	b := collected(t, s)
	if b.Pools.Status != StatusRefused || b.Refused[0].Code != 302 {
		t.Errorf("pools %s, refused %+v", b.Pools.Status, b.Refused)
	}
}

// TestAnAnswerPastItsBoundOrNotUTF8IsNotRead.
func TestAnAnswerPastItsBoundOrNotUTF8IsNotRead(t *testing.T) {
	s := newStand(t)
	whole(s)
	s.on(poolsURI, ok(`{"workloadIdentityPools":[],"x":"`+strings.Repeat("a", maxAnswer)+`"}`)...)
	s.on(accountsURI, ok("{\"accounts\":[],\"x\":\"\xff\"}")...)
	b := collected(t, s)
	want := []Refused{
		{Call: callPools, Code: 200, Why: "Google answered with more than 33554432 bytes, which is not an answer the collector asked for"},
		{Call: callServiceAccounts, Code: 200, Why: "Google answered with what is not UTF-8, which no answer of Google's JSON is"},
	}
	if !slices.Equal(b.Refused, want) {
		t.Errorf("refused\n%+v\nwant\n%+v", b.Refused, want)
	}
}

// TestAReaderWithoutWhatItNeedsReadsNothing.
func TestAReaderWithoutWhatItNeedsReadsNothing(t *testing.T) {
	s := newStand(t)
	for _, change := range []func(*Reader){
		func(r *Reader) { r.Tokens = nil }, func(r *Reader) { r.Client = nil }, func(r *Reader) { r.Clock = nil },
		func(r *Reader) { r.Project = "Acme-Prod" }, func(r *Reader) { r.Project = "acme/../x" }, func(r *Reader) { r.Project = "0123" },
	} {
		r := reader(s, nil, nil)
		change(&r)
		if _, err := r.Collect(context.Background()); err == nil {
			t.Error("a Reader without what it needs collected")
		}
	}
	if len(s.asked) != 0 {
		t.Errorf("asked %v", s.uris())
	}
}

func TestProjectIDsAndNumbersAreGooglesForms(t *testing.T) {
	for _, id := range []string{"acme-prod", "a12345", "abcdefghijklmnopqrstuvwxyz1234"} {
		if !IsProjectID(id) {
			t.Errorf("%s is not read as a project ID", id)
		}
	}
	for _, id := range []string{"acme", "acme-", "1acme-prod", "Acme-prod", "acme_prod", "abcdefghijklmnopqrstuvwxyz12345", "acme.prod", ""} {
		if IsProjectID(id) {
			t.Errorf("%s is read as a project ID", id)
		}
	}
	for _, n := range []string{"1", "123456789012", "100000000000000000001"} {
		if !IsProjectNumber(n) {
			t.Errorf("%s is not read as a number", n)
		}
	}
	for _, n := range []string{"", "0", "012", "12a", "-1", "1000000000000000000000"} {
		if IsProjectNumber(n) {
			t.Errorf("%s is read as a number", n)
		}
	}
}

// TestEveryListStillPagingAtItsCapSaysSoInALineOfItsOwn: the pools, a
// pool's providers and the service accounts, each still naming a next page
// at its cap, are partial, keep what was read, and each has a limit line
// naming that list, as Cloud Asset's search has.
func TestEveryListStillPagingAtItsCapSaysSoInALineOfItsOwn(t *testing.T) {
	s := newStand(t)
	whole(s)
	again := `{"nextPageToken":"again"}`
	s.on(poolsURI, ok(page("workloadIdentityPools", "again", googlePool(poolGitHub, "ACTIVE", false)))...)
	s.on(poolsURI+"&pageToken=again", ok(again)...)
	s.on(providersURI(poolGitHub), ok(page("workloadIdentityPoolProviders", "again", githubProvider(poolGitHub, "actions", "true")))...)
	s.on(providersURI(poolGitHub)+"&pageToken=again", ok(again)...)
	s.on(accountsURI, ok(page("accounts", "again", googleAccount(deployEmail, deployID, "")))...)
	s.on(accountsURI+"&pageToken=again", ok(again)...)
	b := collected(t, s)
	for _, want := range []string{
		callPools + " was still paging after 1000 pages; Google documents no most pools in a project, and the collector bounds the list, so the collector stopped there",
		callProviders + " for " + poolGitHub + " was still paging after 1000 pages; Google documents no most providers in a pool, and the collector bounds the list, so the collector stopped there",
		callServiceAccounts + " was still paging after 1000 pages; a project holds 100 service accounts unless Google raises its quota, and the collector bounds the list, so the collector stopped there",
	} {
		if !slices.Contains(b.Limits, want) {
			t.Errorf("limits\n%s\nlack\n%s", strings.Join(b.Limits, "\n"), want)
		}
	}
	if b.Pools.Status != StatusPartial || len(b.Pools.Items) != 1 || b.Pools.Items[0].Providers.Status != StatusPartial ||
		len(b.Pools.Items[0].Providers.Items) != 1 || b.ServiceAccounts.Status != StatusPartial || len(b.ServiceAccounts.Items) != 1 {
		t.Errorf("pools %s, %d; providers %s; accounts %s, %d", b.Pools.Status, len(b.Pools.Items), b.Pools.Items[0].Providers.Status,
			b.ServiceAccounts.Status, len(b.ServiceAccounts.Items))
	}
}

// TestAPageWritingItsTokenOrItsItemsTwiceIsNotAPage: a page that writes
// nextPageToken twice, the second empty, would end the list early, and one
// that writes its items twice, the second none, would lose them, by
// whichever the reader kept; either is not a page, and its list is
// refused.
func TestAPageWritingItsTokenOrItsItemsTwiceIsNotAPage(t *testing.T) {
	s := newStand(t)
	whole(s)
	s.on(poolsURI, ok(`{"workloadIdentityPools":[`+googlePool(poolGitHub, "ACTIVE", false)+`],"nextPageToken":"two","nextPageToken":""}`)...)
	s.on(accountsURI, ok(`{"accounts":[`+googleAccount(deployEmail, deployID, "")+`],"accounts":[]}`)...)
	b := collected(t, s)
	notAPage := func(items string) string {
		return "Google answered with what is not a page: a JSON object holding a list named " + items + ", or none, and a string nextPageToken, or none"
	}
	want := []Refused{
		{Call: callPools, Code: 200, Why: notAPage("workloadIdentityPools")},
		{Call: callServiceAccounts, Code: 200, Why: notAPage("accounts")},
	}
	if !slices.Equal(b.Refused, want) {
		t.Errorf("refused\n%+v\nwant\n%+v", b.Refused, want)
	}
	if b.Pools.Status != StatusRefused || len(b.Pools.Items) != 0 || b.ServiceAccounts.Status != StatusRefused || len(b.ServiceAccounts.Items) != 0 {
		t.Errorf("pools %s, %d; accounts %s, %d", b.Pools.Status, len(b.Pools.Items), b.ServiceAccounts.Status, len(b.ServiceAccounts.Items))
	}
}

// TestOneItemNotKeptLeavesItsListPartial: a pool not of this project, a
// service account without a numeric unique ID, and a role bound in a form
// roles.get does not read, each the one item its list leaves out, with
// nothing listed twice and nothing refused, leave that list partial.
func TestOneItemNotKeptLeavesItsListPartial(t *testing.T) {
	s := newStand(t)
	whole(s)
	s.on(poolsURI, ok(page("workloadIdentityPools", "", googlePool(poolGitHub, "ACTIVE", false),
		googlePool("projects/acme-staging/locations/global/workloadIdentityPools/github", "ACTIVE", false)))...)
	s.on(accountsURI, ok(page("accounts", "", googleAccount(deployEmail, deployID, ""), googleAccount(auditEmail, "x1", "")))...)
	s.on(accountPolicyURI(deployEmail), ok(policyOf(binding(workloadIdentityUser, poolPrincipal), binding("roles/a b", poolPrincipal)))...)
	b := collected(t, s)
	if len(b.Refused) != 0 {
		t.Fatalf("refused %+v", b.Refused)
	}
	if b.Pools.Status != StatusPartial || len(b.Pools.Items) != 1 {
		t.Errorf("pools %s, %d", b.Pools.Status, len(b.Pools.Items))
	}
	if b.ServiceAccounts.Status != StatusPartial || len(b.ServiceAccounts.Items) != 1 {
		t.Errorf("service accounts %s, %d", b.ServiceAccounts.Status, len(b.ServiceAccounts.Items))
	}
	if b.Roles.Status != StatusPartial || len(b.Roles.Items) != 1 {
		t.Errorf("roles %s, %+v", b.Roles.Status, b.Roles.Items)
	}
}

// TestTheLimitsAreInByteOrder: the limits are sorted, whatever order the
// reads that wrote them ran in: here a pool's line, written before Cloud
// Asset's, sorts after it.
func TestTheLimitsAreInByteOrder(t *testing.T) {
	s := newStand(t)
	whole(s)
	s.on(poolsURI, ok(page("workloadIdentityPools", "", googlePool(poolGitHub, "ACTIVE", false),
		googlePool("projects/acme-staging/locations/global/workloadIdentityPools/github", "ACTIVE", false)))...)
	b := collected(t, s)
	if len(b.Limits) != 2 || !slices.IsSorted(b.Limits) {
		t.Errorf("limits are not two in byte order:\n%s", strings.Join(b.Limits, "\n"))
	}
}

// TestARoleAnsweredUnderAnotherNameIsNotKept: roles.get answering with
// another role than the one asked for does not give the asked role's
// permissions; it is a refusal, and the roles are not read.
func TestARoleAnsweredUnderAnotherNameIsNotKept(t *testing.T) {
	s := newStand(t)
	whole(s)
	s.on(roleURI(workloadIdentityUser), ok(googleRole("roles/viewer", "resourcemanager.projects.get"))...)
	b := collected(t, s)
	want := []Refused{{Call: callRole, On: workloadIdentityUser, Code: 200,
		Why: "Google answered with what is not this role with its includedPermissions, a list of strings, so its permissions are not known"}}
	if !slices.Equal(b.Refused, want) || b.Roles.Status != StatusRefused || len(b.Roles.Items) != 0 {
		t.Errorf("roles %s, %+v; refused %+v", b.Roles.Status, b.Roles.Items, b.Refused)
	}
}

// TestARoleIsReadWhenEitherMembersOfItsBindingNamesAPool: a binding that
// writes its members twice is kept as written, both lists, so its role is
// read when either list names a workload identity pool's principal.
func TestARoleIsReadWhenEitherMembersOfItsBindingNamesAPool(t *testing.T) {
	s := newStand(t)
	whole(s)
	twice := "projects/acme-prod/roles/twice"
	s.on(accountPolicyURI(deployEmail), ok(`{"bindings":[{"role":"`+twice+`","members":["`+poolPrincipal+`"],"members":["serviceAccount:`+auditEmail+`"]}]}`)...)
	s.on(roleURI(twice), ok(googleRole(twice, "iam.serviceAccounts.getAccessToken"))...)
	b := collected(t, s)
	if len(b.Roles.Items) != 1 || b.Roles.Items[0].Name != twice || b.Roles.Status != StatusRead || s.count(roleURI(twice)) != 1 {
		t.Errorf("roles %s, %+v; asked %d times", b.Roles.Status, b.Roles.Items, s.count(roleURI(twice)))
	}
}

// TestARetryAfterDateIsWaitedForAndNoLonger: Retry-After as an HTTP date
// is waited for until then, at most maxWait, and a date already past is
// not waited for at all, never less than nothing.
func TestARetryAfterDateIsWaitedForAndNoLonger(t *testing.T) {
	s := newStand(t)
	whole(s)
	exhausted := googleError(429, "RESOURCE_EXHAUSTED", "Quota exceeded", "RATE_LIMIT_EXCEEDED", "iam.googleapis.com", "")
	at := func(d time.Duration) http.Header {
		return http.Header{"Retry-After": {stamp.Add(d).Format(http.TimeFormat)}}
	}
	s.on(poolsURI, reply{status: 429, header: at(90 * time.Second), body: exhausted}, reply{status: 429, header: at(-time.Hour), body: exhausted},
		reply{status: 429, header: at(5 * time.Second), body: exhausted}, ok(page("workloadIdentityPools", ""))[0])
	waits := &sleeps{}
	b, err := reader(s, nil, waits).Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(waits.waits)
	if want := []time.Duration{0, 5 * time.Second, time.Minute}; !slices.Equal(waits.waits, want) {
		t.Errorf("waited %v, want %v", waits.waits, want)
	}
	if b.Pools.Status != StatusRead {
		t.Errorf("pools %s", b.Pools.Status)
	}
}

// TestARenewedTokenRefusedEndsTheSessionAtOnce: a 401 to the token just
// renewed, before anything succeeded with it, ends the session; gcloud is
// not asked a third time.
func TestARenewedTokenRefusedEndsTheSessionAtOnce(t *testing.T) {
	source := &tokens{}
	s := &session{source: source}
	if err := s.open(context.Background()); err != nil {
		t.Fatal(err)
	}
	_, turn, _ := s.current()
	s.answered(turn)
	_, renewed, again := s.unauthorized(context.Background(), turn)
	if !again {
		t.Fatal("the first renewal was not given")
	}
	if _, _, again := s.unauthorized(context.Background(), renewed); again {
		t.Error("a token was renewed again after Google refused the renewed one before it read anything")
	}
	if err := s.failure(); err == nil || err.Error() != "Google answered 401 to a new access token from the Google Cloud CLI before it read anything with it; sign in again with gcloud auth login" {
		t.Errorf("the session failed with %v", err)
	}
	if source.times() != 2 {
		t.Errorf("gcloud was asked %d times", source.times())
	}
}

// TestAWordPastItsBoundIsNotKept: a reason, domain, service or permission
// in Google's error JSON longer than 128 bytes is not kept, though every
// byte of it would be; one of 128 bytes is.
func TestAWordPastItsBoundIsNotKept(t *testing.T) {
	long, bound := strings.Repeat("R", 129), strings.Repeat("p", 128)
	r := refusalOf(request{call: callPools}, http.StatusForbidden, []byte(googleError(403, "PERMISSION_DENIED", "no", long, "iam.googleapis.com", bound)))
	if r.Reason != "" || r.Permission != bound || r.Status != "PERMISSION_DENIED" {
		t.Errorf("refused %+v", r)
	}
}

// TestAnX509ProvidersTrustStoreIsTakenOut: the certificates of an X.509
// provider's trust store, which the engine never reads, are taken out, and
// the provider is an X.509 one still.
func TestAnX509ProvidersTrustStoreIsTakenOut(t *testing.T) {
	const pem = `"-----BEGIN CERTIFICATE-----"`
	for google, want := range map[string]string{
		`{"x509": {"trustStore": {"trustAnchors": [{"pemCertificate": ` + pem + `}]}, "other": 1}}`: `{"x509": {"trustStore": {}, "other": 1}}`,
		`{"X509": {"trust_store": [` + pem + `]}}`:                                                  `{"X509": {"trust_store": []}}`,
		`{"x509": ` + pem + `}`: `{"x509": "(removed)"}`,
	} {
		if kept, ok := keptProvider(json.RawMessage(google)); !ok || string(kept) != want {
			t.Errorf("the provider is kept as %s (%v), want %s", kept, ok, want)
		}
	}
}

package gcp

import (
	"context"
	"flag"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The corpus of Google Cloud bundles is the collector's own output for
// scripted projects, one directory each with the rationale that says why
// the bundle is what the collector must write. The engine reads it; this
// test keeps it the collector's.
var update = flag.Bool("update", false, "write the corpus's bundles from this run, then read the rationale beside each and say why the new bundle is right")

const corpus = "../../../testdata/gcp-bundles"

// The pools, providers and service accounts the corpus's projects hold,
// each visibly made up.
const (
	corpusGitHubPool = "projects/" + projectNumber + "/locations/global/workloadIdentityPools/github"
	corpusAWSPool    = "projects/" + projectNumber + "/locations/global/workloadIdentityPools/aws"
	corpusDeploy     = "deploy@acme-prod.iam.gserviceaccount.com"
	corpusDeployID   = "110000000000000000001"
	corpusReports    = "reports@acme-prod.iam.gserviceaccount.com"
	corpusReportsID  = "110000000000000000002"
)

// corpusProject scripts the parts of a project every case shares, unless
// the case says otherwise: projects.get naming the organisation as the
// parent, the project's and the organisation's policies holding no binding
// on a pool, no pools, no service accounts, and Cloud Asset answering with
// no result.
func corpusProject(s *stand) {
	s.on(projectURI, ok(googleProject(projectID, projectNumber, organization))...)
	s.on(projectPolicyURI, ok(policyOf(binding("roles/owner", "user:owner@acme.example")))...)
	s.on(policyURI(organization), ok(policyOf(binding("roles/resourcemanager.organizationAdmin", "group:admins@acme.example")))...)
	s.on(poolsURI, ok(`{}`)...)
	s.on(accountsURI, ok(`{}`)...)
	s.on(assetsURI, ok(`{}`)...)
}

// corpusGitHub scripts the GitHub pool with one provider, its condition
// pinning the repository owner, as Google's guide for GitHub writes one.
func corpusGitHub(s *stand, providers ...string) {
	if len(providers) == 0 {
		providers = []string{githubProvider(corpusGitHubPool, "actions", "assertion.repository_owner_id == '123456'")}
	}
	s.on(poolsURI, ok(page("workloadIdentityPools", "", googlePool(corpusGitHubPool, "ACTIVE", false)))...)
	s.on(providersURI(corpusGitHubPool), ok(page("workloadIdentityPoolProviders", "", providers...))...)
}

// corpusDeployAccount scripts the deploy service account, its policy
// holding bindings.
func corpusDeployAccount(s *stand, bindings ...string) {
	s.on(accountsURI, ok(page("accounts", "", googleAccount(corpusDeploy, corpusDeployID, "deploys infrastructure")))...)
	s.on(accountPolicyURI(corpusDeploy), ok(policyOf(bindings...))...)
}

func workloadIdentityUserRole(s *stand) {
	s.on(roleURI(workloadIdentityUser), ok(googleRole(workloadIdentityUser, "iam.serviceAccounts.get", "iam.serviceAccounts.getAccessToken",
		"iam.serviceAccounts.getOpenIdToken", "iam.serviceAccounts.list"))...)
}

var (
	corpusSubject    = "principal://iam.googleapis.com/projects/" + projectNumber + "/locations/global/workloadIdentityPools/github/subject/repo:acme/infra:ref:refs/heads/main"
	corpusWholePool  = "principalSet://iam.googleapis.com/projects/" + projectNumber + "/locations/global/workloadIdentityPools/github/*"
	corpusRepository = "principalSet://iam.googleapis.com/projects/" + projectNumber + "/locations/global/workloadIdentityPools/github/attribute.repository/acme/infra"
	corpusAWSRole    = "principalSet://iam.googleapis.com/projects/" + projectNumber + "/locations/global/workloadIdentityPools/aws/attribute.aws_role/arn:aws:sts::210987654321:assumed-role/deploy"

	corpusTrustDomainPrincipal = "principal://example.global.org-111111111111.system.id.goog/resources/aiplatform/projects/" + projectNumber + "/locations/us-central1/reasoningEngines/release"
)

var corpusCases = []struct {
	name   string
	script func(s *stand)
}{
	{"01-github-subject-to-service-account", func(s *stand) {
		corpusProject(s)
		corpusGitHub(s)
		corpusDeployAccount(s, binding(workloadIdentityUser, corpusSubject))
		workloadIdentityUserRole(s)
	}},
	{"02-whole-pool", func(s *stand) {
		corpusProject(s)
		corpusGitHub(s)
		corpusDeployAccount(s, binding(workloadIdentityUser, corpusWholePool))
		workloadIdentityUserRole(s)
	}},
	{"03-attribute-member", func(s *stand) {
		corpusProject(s)
		corpusGitHub(s)
		corpusDeployAccount(s, binding(workloadIdentityUser, corpusRepository))
		workloadIdentityUserRole(s)
	}},
	{"04-aws-default-mapping", func(s *stand) {
		corpusProject(s)
		s.on(poolsURI, ok(page("workloadIdentityPools", "", googlePool(corpusAWSPool, "ACTIVE", false)))...)
		s.on(providersURI(corpusAWSPool), ok(page("workloadIdentityPoolProviders", "",
			`{"name":"`+corpusAWSPool+`/providers/aws","displayName":"AWS","state":"ACTIVE","aws":{"accountId":"210987654321"}}`))...)
		corpusDeployAccount(s, binding(workloadIdentityUser, corpusAWSRole))
		workloadIdentityUserRole(s)
	}},
	{"05-soft-deleted-provider", func(s *stand) {
		corpusProject(s)
		corpusGitHub(s,
			githubProvider(corpusGitHubPool, "actions", "assertion.repository_owner_id == '123456'"),
			`{"name":"`+corpusGitHubPool+`/providers/old-actions","displayName":"GitHub, before","state":"DELETED","expireTime":"2026-11-08T12:00:00Z",`+
				`"attributeMapping":{"google.subject":"assertion.sub"},"oidc":{"issuerUri":"https://token.actions.githubusercontent.com"}}`)
		corpusDeployAccount(s, binding(workloadIdentityUser, corpusWholePool))
		workloadIdentityUserRole(s)
	}},
	{"06-custom-role", func(s *stand) {
		corpusProject(s)
		corpusGitHub(s)
		corpusDeployAccount(s, binding("projects/acme-prod/roles/tokenMinter", corpusRepository))
		s.on(roleURI("projects/acme-prod/roles/tokenMinter"), ok(googleRole("projects/acme-prod/roles/tokenMinter", "iam.serviceAccounts.getAccessToken"))...)
	}},
	{"07-conditional-binding", func(s *stand) {
		corpusProject(s)
		corpusGitHub(s)
		s.on(accountsURI, ok(page("accounts", "", googleAccount(corpusDeploy, corpusDeployID, "deploys infrastructure")))...)
		s.on(accountPolicyURI(corpusDeploy), ok(`{"version":3,"etag":"BwYRz0m4XsE=","bindings":[{"role":"`+workloadIdentityUser+`","members":["`+corpusWholePool+`"],`+
			`"condition":{"title":"until the migration ends","description":"agreed with the platform team","expression":"request.time < timestamp('2027-01-01T00:00:00Z')"}}]}`)...)
		workloadIdentityUserRole(s)
	}},
	{"08-ancestors-refused", func(s *stand) {
		corpusProject(s)
		s.on(projectURI, ok(googleProject(projectID, projectNumber, folder))...)
		s.on(folderURI(folder), reply{status: 403, body: googleError(403, "PERMISSION_DENIED", "Permission 'resourcemanager.folders.get' denied on resource.",
			"IAM_PERMISSION_DENIED", "cloudresourcemanager.googleapis.com", "resourcemanager.folders.get")})
		s.on(policyURI(folder), reply{status: 403, body: googleError(403, "PERMISSION_DENIED", "The caller does not have permission",
			"IAM_PERMISSION_DENIED", "cloudresourcemanager.googleapis.com", "resourcemanager.folders.getIamPolicy")})
		corpusGitHub(s)
		corpusDeployAccount(s, binding(workloadIdentityUser, corpusRepository))
		workloadIdentityUserRole(s)
	}},
	{"09-cloud-asset-disabled", func(s *stand) {
		corpusProject(s)
		corpusGitHub(s)
		corpusDeployAccount(s, binding(workloadIdentityUser, corpusRepository))
		workloadIdentityUserRole(s)
		// Google refuses the search only when it names the project as its
		// quota project; asked without, it answered with no result.
		s.onAsked(assetsURI, func(r *http.Request) reply {
			if r.Header.Get("X-Goog-User-Project") != projectID {
				return reply{status: http.StatusOK, body: `{}`}
			}
			return reply{status: http.StatusForbidden, body: cloudAssetDisabled}
		})
	}},
	{"10-people-replaced", func(s *stand) {
		corpusProject(s)
		s.on(projectPolicyURI, ok(`{"version":1,"etag":"BwYRz0m4XsE=","bindings":[`+
			binding("roles/owner", "user:owner@acme.example", "deleted:user:former@acme.example?uid=123456789012345678901")+`,`+
			binding("roles/viewer", "group:engineering@acme.example", "domain:acme.example", "serviceAccount:ci@other-project.iam.gserviceaccount.com",
				"principalSet://iam.googleapis.com/locations/global/workforcePools/acme-staff/group/finance@acme.example", "allAuthenticatedUsers")+`,`+
			binding(workloadIdentityUser, "principal://iam.googleapis.com/projects/"+projectNumber+"/locations/global/workloadIdentityPools/saml/subject/alex@example.com", "user:alex@example.com")+
			`],"auditConfigs":[{"service":"allServices","auditLogConfigs":[{"logType":"DATA_READ","exemptedMembers":["user:auditor@acme.example"]}]}]}`)...)
		workloadIdentityUserRole(s)
		s.on(roleURI("roles/viewer"), ok(googleRole("roles/viewer", "iam.roles.get", "iam.serviceAccounts.get", "iam.serviceAccounts.list", "resourcemanager.projects.get"))...)
	}},
	{"11-empty-project", func(s *stand) {
		corpusProject(s)
		s.on(projectURI, ok(googleProject(projectID, projectNumber, ""))...)
		s.on(projectPolicyURI, ok(`{"etag":"ACAB"}`)...)
	}},
	{"12-many-pages", func(s *stand) {
		corpusProject(s)
		s.on(poolsURI, ok(page("workloadIdentityPools", "pools-2", googlePool(corpusGitHubPool, "ACTIVE", false)))...)
		s.on(poolsURI+"&pageToken=pools-2", ok(page("workloadIdentityPools", "", googlePool(corpusAWSPool, "ACTIVE", true)))...)
		s.on(providersURI(corpusGitHubPool), ok(page("workloadIdentityPoolProviders", "providers-2", githubProvider(corpusGitHubPool, "actions", "assertion.repository_owner_id == '123456'")))...)
		s.on(providersURI(corpusGitHubPool)+"&pageToken=providers-2", ok(`{"nextPageToken":"providers-3"}`)...)
		s.on(providersURI(corpusGitHubPool)+"&pageToken=providers-3", ok(page("workloadIdentityPoolProviders", "", githubProvider(corpusGitHubPool, "actions-any", "true")))...)
		s.on(providersURI(corpusAWSPool), ok(`{}`)...)
		s.on(accountsURI, ok(page("accounts", "accounts-2", googleAccount(corpusReports, corpusReportsID, "")))...)
		s.on(accountsURI+"&pageToken=accounts-2", ok(page("accounts", "", googleAccount(corpusDeploy, corpusDeployID, "")))...)
		s.on(accountPolicyURI(corpusDeploy), ok(policyOf(binding(workloadIdentityUser, corpusWholePool)))...)
		s.on(accountPolicyURI(corpusReports), ok(`{"etag":"ACAB"}`)...)
		workloadIdentityUserRole(s)
	}},
	{"13-binding-on-a-resource", func(s *stand) {
		corpusProject(s)
		corpusGitHub(s)
		s.on(assetsURI, ok(page("results", "", `{"resource":"//storage.googleapis.com/acme-artifacts","assetType":"storage.googleapis.com/Bucket",`+
			`"project":"projects/`+projectNumber+`","organization":"`+organization+`","policy":{"bindings":[`+
			binding("roles/storage.objectViewer", corpusRepository, "user:release-manager@acme.example")+`]}}`))...)
		s.on(roleURI("roles/storage.objectViewer"), ok(googleRole("roles/storage.objectViewer", "resourcemanager.projects.get", "storage.managedFolders.get",
			"storage.managedFolders.list", "storage.objects.get", "storage.objects.list"))...)
	}},
	{"14-trust-domain-principal", func(s *stand) {
		corpusProject(s)
		s.on(projectPolicyURI, ok(policyOf(
			binding("roles/owner", "user:owner@acme.example", "projectOwner:acme-prod"),
			binding("roles/storage.objectViewer", corpusTrustDomainPrincipal, "principalSet://example.global.org-111111111111.system.id.goog/*",
				"Principal://example.global.org-111111111111.system.id.goog/resources/aiplatform/projects/"+projectNumber+"/locations/us-central1/reasoningEngines/release")))...)
	}},
}

// TestTheGoogleCloudCorpusIsTheCollectorsOwnOutput holds every bundle of
// the corpus to what the collector writes for its project today, byte for
// byte, and the corpus to its cases: a directory without a case, or a case
// without its directory or its rationale, fails. Under -update it writes
// the bundles instead, and the rationales are to be read again.
func TestTheGoogleCloudCorpusIsTheCollectorsOwnOutput(t *testing.T) {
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
		r := reader(s, nil, nil)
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
		if err != nil || !strings.Contains(string(rationale), "https://docs.cloud.google.com/") {
			t.Errorf("%s: no rationale citing Google's pages (%v)", c.name, err)
		}
		files, err := os.ReadDir(filepath.Join(corpus, c.name))
		if err != nil {
			t.Fatal(err)
		}
		var held []string
		for _, f := range files {
			held = append(held, f.Name())
		}
		if !slices.Equal(held, []string{"bundle.json", "rationale.md"}) {
			t.Errorf("%s holds %q, not a bundle and its rationale", c.name, held)
		}
	}
	t.Logf("%d of %d bundles compared byte for byte", compared, len(corpusCases))
}

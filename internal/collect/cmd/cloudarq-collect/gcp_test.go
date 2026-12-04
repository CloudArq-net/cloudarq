package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// The project the Google Cloud stand answers for, and what the fake gcloud
// prints. Every ID is visibly made up.
const (
	gcpProject       = "acme-prod"
	gcpNumber        = "123456789012"
	gcpOrganization  = "organizations/111111111111"
	gcpPool          = "projects/" + gcpNumber + "/locations/global/workloadIdentityPools/github"
	gcpAccount       = "deploy@acme-prod.iam.gserviceaccount.com"
	gcpAccountID     = "100000000000000000001"
	gcloudToken      = "ya29.planted-token"
	gcloudAccount    = "jane.quill@contoso.example"
	fakeGcloudMode   = "CLOUDARQ_TEST_GCLOUD_MODE"
	fakeGcloudCalled = "CLOUDARQ_TEST_GCLOUD_CALLED" // where the renewal-fails mode notes it gave its token
	collectAt        = "CLOUDARQ_TEST_COLLECT_AT"    // run as the command, calling Google at this address
)

// fakeGcloud answers as gcloud auth print-access-token does in mode, after
// checking it was asked exactly that, and names the planted account on
// standard error whatever the mode, as gcloud's own warnings can.
func fakeGcloud(mode string, args []string) int {
	if !slices.Equal(args, []string{"auth", "print-access-token"}) {
		fmt.Fprintf(os.Stderr, "fake gcloud: asked %q\n", args)
		return 3
	}
	fmt.Fprintln(os.Stderr, "WARNING: you are signed in as "+gcloudAccount+"; your home is "+os.Getenv("HOME"))
	if mode == "renewal-fails" {
		called := os.Getenv(fakeGcloudCalled)
		if _, err := os.Stat(called); err == nil {
			fmt.Fprintln(os.Stderr, "ERROR: (gcloud.auth.print-access-token) Reauthentication failed for "+gcloudAccount)
			return 1
		}
		if err := os.WriteFile(called, nil, 0o600); err != nil {
			return 3
		}
		mode = "answer"
	}
	switch mode {
	case "answer":
		fmt.Println(gcloudToken)
		return 0
	case "refuse":
		fmt.Fprintln(os.Stderr, "ERROR: (gcloud.auth.print-access-token) There was a problem refreshing your current auth tokens for "+gcloudAccount)
		return 1
	}
	return 3
}

// gcpStand stands in for Resource Manager, IAM and Cloud Asset, answering
// each request URI from script and failing the test for any other. It
// keeps each request's URI, token and X-Goog-User-Project values.
type gcpStand struct {
	mu           sync.Mutex
	asked        []string
	tokens       []string
	userProjects [][]string
	script       map[string]func() (int, string)
}

// gcpEnvironment points the command at a stand answering script, and puts
// a fake gcloud in mode first on PATH.
func gcpEnvironment(t *testing.T, mode string, script map[string]func() (int, string)) *gcpStand {
	stand := &gcpStand{script: script}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stand.mu.Lock()
		stand.asked = append(stand.asked, r.URL.RequestURI())
		stand.tokens = append(stand.tokens, r.Header.Get("Authorization"))
		stand.userProjects = append(stand.userProjects, r.Header.Values("X-Goog-User-Project"))
		answer, ok := stand.script[r.URL.RequestURI()]
		stand.mu.Unlock()
		if !ok {
			t.Errorf("the collector asked %s", r.URL.RequestURI())
			w.WriteHeader(http.StatusTeapot)
			return
		}
		status, body := answer()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	}))
	t.Cleanup(server.Close)
	saved := gcpEndpoints
	gcpEndpoints.resourceManager, gcpEndpoints.iam, gcpEndpoints.cloudAsset = server.URL, server.URL, server.URL
	t.Cleanup(func() { gcpEndpoints = saved })

	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	if err := os.Symlink(binary, filepath.Join(bin, "gcloud")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	t.Setenv(fakeGcloudMode, mode)
	return stand
}

func gcpAnswered(body string) func() (int, string) {
	return func() (int, string) { return 200, body }
}

func gcpRefused(code int, status, message, reason, service string) func() (int, string) {
	return func() (int, string) {
		return code, fmt.Sprintf(`{"error":{"code":%d,"message":%q,"status":%q,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":%q,"domain":"googleapis.com","metadata":{"service":%q}}]}}`,
			code, message, status, reason, service)
	}
}

const (
	gcpProjectURI  = "/v3/projects/" + gcpProject
	gcpPolicyURI   = "/v3/projects/" + gcpProject + ":getIamPolicy"
	gcpOrgURI      = "/v3/" + gcpOrganization + ":getIamPolicy"
	gcpPoolsURI    = "/v1/projects/" + gcpProject + "/locations/global/workloadIdentityPools?pageSize=1000&showDeleted=true"
	gcpProvidersU  = "/v1/" + gcpPool + "/providers?pageSize=100&showDeleted=true"
	gcpAccountsURI = "/v1/projects/" + gcpProject + "/serviceAccounts?pageSize=100"
	gcpAccountPol  = "/v1/projects/" + gcpProject + "/serviceAccounts/" + gcpAccount + ":getIamPolicy?options.requestedPolicyVersion=3"
	gcpRoleURI     = "/v1/roles/iam.workloadIdentityUser"
	gcpAssetsURI   = "/v1/projects/" + gcpProject + ":searchAllIamPolicies?query=policy%3AworkloadIdentityPools&pageSize=500"
	gcpPrincipal   = "principalSet://iam.googleapis.com/projects/" + gcpNumber + "/locations/global/workloadIdentityPools/github/attribute.repository/acme/infra"
)

// gcpProjectScript scripts a project read whole: the organisation above
// it, one pool with one provider, one service account opened to the pool,
// a person on the project's policy, and Cloud Asset answering with nothing.
func gcpProjectScript() map[string]func() (int, string) {
	return map[string]func() (int, string){
		gcpProjectURI: gcpAnswered(`{"name":"projects/` + gcpNumber + `","projectId":"` + gcpProject + `","parent":"` + gcpOrganization + `"}`),
		gcpPolicyURI:  gcpAnswered(`{"version":1,"etag":"x","bindings":[{"role":"roles/owner","members":["user:` + gcloudAccount + `"]}]}`),
		gcpOrgURI:     gcpAnswered(`{"version":1,"etag":"y"}`),
		gcpPoolsURI:   gcpAnswered(`{"workloadIdentityPools":[{"name":"` + gcpPool + `","state":"ACTIVE"}]}`),
		gcpProvidersU: gcpAnswered(`{"workloadIdentityPoolProviders":[{"name":"` + gcpPool + `/providers/actions","state":"ACTIVE",` +
			`"attributeMapping":{"google.subject":"assertion.sub"},"attributeCondition":"assertion.repository_owner == 'acme'","oidc":{"issuerUri":"https://token.actions.githubusercontent.com"}}]}`),
		gcpAccountsURI: gcpAnswered(`{"accounts":[{"name":"projects/` + gcpProject + `/serviceAccounts/` + gcpAccount + `","email":"` + gcpAccount +
			`","uniqueId":"` + gcpAccountID + `","displayName":"deploy","description":"made by ` + gcloudAccount + `"}]}`),
		gcpAccountPol: gcpAnswered(`{"version":1,"bindings":[{"role":"roles/iam.workloadIdentityUser","members":["` + gcpPrincipal + `"]}]}`),
		gcpRoleURI:    gcpAnswered(`{"name":"roles/iam.workloadIdentityUser","includedPermissions":["iam.serviceAccounts.getAccessToken"]}`),
		gcpAssetsURI:  gcpAnswered(`{}`),
	}
}

const gcpPartialLine = "cloudarq-collect: the bundle is partial, and says what it lacks; a read with nothing refused needs roles/iam.securityReviewer, which Google says " +
	"\"Provides permissions to list all resources and allow policies on them\", on the project, each folder above it and its organisation; " +
	"resourcemanager.projects.get on the project; and, for Cloud Asset's search, Cloud Asset Viewer (roles/cloudasset.viewer) and Service Usage Consumer " +
	"(roles/serviceusage.serviceUsageConsumer) on the project, with the Cloud Asset Inventory API enabled in it, since the search names it as its quota project; " +
	"folders.get and roles.get read the folders above the project and the roles bound, and every getIamPolicy is a read, which Google defines as a POST\n"

// gcpReachLine is the limit every read Cloud Asset answered holds.
const gcpReachLine = "cloudarq-collect: GET cloudasset.googleapis.com/v1/projects/{project}:searchAllIamPolicies searched the policies set on the project's resources " +
	"for policy:workloadIdentityPools, which was observed to find a workload identity pool's principal:// and principalSet:// members alike, and one whose " +
	"subject holds a percent escape, but not all asset types are searchable, so a workload identity pool's principal bound directly on a resource " +
	"may hold a role this bundle does not show; and Google returns only the bindings a query matches, so a binding on a resource to allUsers, " +
	"allAuthenticatedUsers, principalSet://goog/public:all or a Kubernetes service account written serviceAccount:PROJECT_ID.svc.id.goog[NAMESPACE/KSA_NAME], " +
	"none of which holds the word workloadIdentityPools, is not looked for, and anyone, or such an account, may hold a role there that this bundle does not show\n"

// TestAGoogleCloudReadWritesTheBundleAloneOnStandardOutputAndExits3: a
// project read with nothing refused, people written (removed) and
// counted, still exits 3, since Cloud Asset's answer is not every binding
// on the project's resources.
func TestAGoogleCloudReadWritesTheBundleAloneOnStandardOutputAndExits3(t *testing.T) {
	stand := gcpEnvironment(t, "answer", gcpProjectScript())
	code, out, said := ran(t, "gcp", "--project", gcpProject)
	if code != exitPartial {
		t.Fatalf("exit %d; said:\n%s", code, said)
	}
	var bundle map[string]any
	if err := json.Unmarshal([]byte(out), &bundle); err != nil {
		t.Fatalf("standard output is not one JSON document: %v\n%s", err, out)
	}
	if bundle["provider"] != "gcp" || bundle["format"] != "cloudarq.collect/v1" || bundle["collector"] != "cloudarq-collect dev" {
		t.Fatalf("the bundle is %v", bundle)
	}
	want := "cloudarq-collect: project acme-prod (123456789012): 1 workload identity pool with 1 provider; 1 service account, 1 of their allow policies read; " +
		"1 role read; 1 folder or organisation above it; Cloud Asset answered\n" +
		"cloudarq-collect: 1 member of the allow policy of projects/acme-prod could name a person and is written (removed)\n" + gcpReachLine + gcpPartialLine
	if said != want {
		t.Fatalf("said %+q\nwant %+q", said, want)
	}
	for _, token := range stand.tokens {
		if token != "Bearer "+gcloudToken {
			t.Errorf("a call was asked with %+q", token)
		}
	}
}

// TestAGoogleCloudReadWithCloudAssetDisabledExits3: the expected case, a
// refusal line, the line saying what the bundle then lacks, and the line
// naming what a read with nothing refused needs. Cloud Asset's search, and
// no other call, names the project given as its quota project, which is
// what has Google refuse it where the API is not enabled.
func TestAGoogleCloudReadWithCloudAssetDisabledExits3(t *testing.T) {
	script := gcpProjectScript()
	script[gcpAssetsURI] = gcpRefused(403, "PERMISSION_DENIED", "Cloud Asset API has not been used in project 32555940559 before or it is disabled.", "SERVICE_DISABLED", "cloudasset.googleapis.com")
	stand := gcpEnvironment(t, "answer", script)
	code, out, said := ran(t, "gcp", "--project", gcpProject)
	if code != exitPartial || !json.Valid([]byte(out)) {
		t.Fatalf("exit %d, bundle valid %v; said:\n%s", code, json.Valid([]byte(out)), said)
	}
	want := "cloudarq-collect: project acme-prod (123456789012): 1 workload identity pool with 1 provider; 1 service account, 1 of their allow policies read; " +
		"1 role read; 1 folder or organisation above it; Cloud Asset did not answer\n" +
		"cloudarq-collect: Google refused GET cloudasset.googleapis.com/v1/projects/{project}:searchAllIamPolicies: 403 PERMISSION_DENIED, SERVICE_DISABLED, cloudasset.googleapis.com\n" +
		"cloudarq-collect: 1 member of the allow policy of projects/acme-prod could name a person and is written (removed)\n" +
		"cloudarq-collect: GET cloudasset.googleapis.com/v1/projects/{project}:searchAllIamPolicies was not answered whole, so the allow policies set on the project's resources " +
		"themselves are not all in this bundle, and a workload identity pool's principal, or anyone, bound directly on a resource may hold a role it does not show\n" + gcpPartialLine
	if said != want {
		t.Fatalf("said\n%s\nwant\n%s", said, want)
	}
	if strings.Contains(out+said, "32555940559") || strings.Contains(out+said, "has not been used") {
		t.Error("Google's message reached an output")
	}
	for i, uri := range stand.asked {
		if search := uri == gcpAssetsURI; search && !slices.Equal(stand.userProjects[i], []string{gcpProject}) || !search && stand.userProjects[i] != nil {
			t.Errorf("%s was asked with X-Goog-User-Project %+q", uri, stand.userProjects[i])
		}
	}
}

// TestADeletedPoolsProvidersSayWhyTheyAreNotRead: the refusal of a deleted
// pool's providers, which Google answers 404, says after Google's words
// why, as the bundle does.
func TestADeletedPoolsProvidersSayWhyTheyAreNotRead(t *testing.T) {
	script := gcpProjectScript()
	script[gcpPoolsURI] = gcpAnswered(`{"workloadIdentityPools":[{"name":"` + gcpPool + `","state":"DELETED","disabled":true}]}`)
	script[gcpProvidersU] = func() (int, string) {
		return 404, `{"error":{"code":404,"message":"Requested entity was not found.","status":"NOT_FOUND"}}`
	}
	gcpEnvironment(t, "answer", script)
	code, out, said := ran(t, "gcp", "--project", gcpProject)
	why := "the pool is deleted, and Google lists no providers under a deleted pool, so this pool's providers are not read"
	line := "cloudarq-collect: Google refused GET iam.googleapis.com/v1/projects/{project}/locations/{location}/workloadIdentityPools/{pool}/providers for " + gcpPool +
		": 404 NOT_FOUND; " + why + "\n"
	if code != exitPartial || !strings.Contains(said, line) || !strings.Contains(out, `"why": "`+why+`"`) {
		t.Fatalf("exit %d; said:\n%s\nbundle:\n%s", code, said, out)
	}
}

// TestAGoogleCloudReadNamesAProjectByNumberToo: --project takes the number,
// which projects.get answers with the ID the rest of the calls use.
func TestAGoogleCloudReadNamesAProjectByNumberToo(t *testing.T) {
	script := gcpProjectScript()
	script["/v3/projects/"+gcpNumber] = script[gcpProjectURI]
	delete(script, gcpProjectURI)
	gcpEnvironment(t, "answer", script)
	if code, _, said := ran(t, "gcp", "--project", gcpNumber); code != exitPartial || strings.Contains(said, "Google refused") {
		t.Fatalf("exit %d; said:\n%s", code, said)
	}
}

// TestGcloudThatFailsWritesNoBundleNamesNoOneAndExits1: gcloud's own words
// can name the account and the home, so none of them is printed; the
// collector's sentence says what to do, and Google is never asked.
func TestGcloudThatFailsWritesNoBundleNamesNoOneAndExits1(t *testing.T) {
	stand := gcpEnvironment(t, "refuse", gcpProjectScript())
	home := filepath.Join(t.TempDir(), "janequill")
	t.Setenv("HOME", home)
	code, out, said := ran(t, "gcp", "--project", gcpProject)
	if code != exitFailed || out != "" {
		t.Fatalf("exit %d, stdout %+q", code, out)
	}
	if want := "cloudarq-collect: no access token: gcloud auth print-access-token exited with status 1; sign in with gcloud auth login\n"; said != want {
		t.Errorf("said %+q\nwant %+q", said, want)
	}
	for _, never := range []string{gcloudAccount, home, "janequill", "refreshing"} {
		if strings.Contains(said, never) {
			t.Errorf("%+q reached standard error:\n%s", never, said)
		}
	}
	if len(stand.asked) != 0 {
		t.Errorf("Google was asked %q without a token", stand.asked)
	}
}

func TestGcloudThatIsNotThereWritesNoBundleAndExits1(t *testing.T) {
	gcpEnvironment(t, "answer", gcpProjectScript())
	t.Setenv("PATH", t.TempDir())
	code, out, said := ran(t, "gcp", "--project", gcpProject)
	want := "cloudarq-collect: no access token: the Google Cloud CLI, gcloud, was not found; install it and sign in with gcloud auth login\n"
	if code != exitFailed || out != "" || said != want {
		t.Fatalf("exit %d, stdout %+q, said %+q", code, out, said)
	}
}

func TestAWrongGoogleCloudCommandLineIsAUsageErrorThatReadsNothing(t *testing.T) {
	stand := gcpEnvironment(t, "answer", gcpProjectScript())
	for _, args := range [][]string{{"gcp"}, {"gcp", "extra"}, {"gcp", "--project"}, {"gcp", "--project", "Acme-Prod"}, {"gcp", "--project", "acme/../x"},
		{"gcp", "--project", gcpProject, "--tenant", "x"}, {"gcp", "--project", gcpProject, "more"}} {
		code, out, said := ran(t, args...)
		if code != exitUsage || out != "" || !strings.Contains(said, "usage: cloudarq-collect aws") || !strings.Contains(said, "cloudarq-collect gcp --project PROJECT [--explain]") {
			t.Errorf("%+q: exit %d, stdout %+q, said %+q", args, code, out, said)
		}
	}
	if len(stand.asked) != 0 {
		t.Errorf("a usage error asked %q", stand.asked)
	}
}

// TestExplainNamesTheGoogleCloudCallsAndWhatAReadNeeds: each call is
// named on standard error, after a line saying that every read is
// partial, and why, and one saying what a read with nothing refused
// needs; the bundle is the same as without --explain.
func TestExplainNamesTheGoogleCloudCallsAndWhatAReadNeeds(t *testing.T) {
	gcpEnvironment(t, "answer", gcpProjectScript())
	code, out, said := ran(t, "gcp", "--project", gcpProject, "--explain")
	if code != exitPartial {
		t.Fatalf("exit %d; said:\n%s", code, said)
	}
	opening := "cloudarq-collect: a read of a project is always partial: Cloud Asset's search, the only read of the policies set on the project's resources, " +
		"reaches only the asset types it can search, so every bundle says so in limits, and the collector exits 3 for every bundle it writes; " +
		"its query was observed to find a workload identity pool's principal:// and principalSet:// members alike, and one whose subject holds a percent escape; " +
		"and Google returns only the bindings a query matches, and the query names workload identity pools alone, so a binding on a resource to allUsers, " +
		"allAuthenticatedUsers, principalSet://goog/public:all or a Kubernetes service account written serviceAccount:PROJECT_ID.svc.id.goog[NAMESPACE/KSA_NAME] " +
		"is not looked for\n" +
		"cloudarq-collect: a read with nothing refused needs roles/iam.securityReviewer"
	if !strings.HasPrefix(said, opening) {
		t.Errorf("--explain does not open on why every read is partial and what a read needs:\n%s", said)
	}
	for _, call := range []string{
		"GET cloudresourcemanager.googleapis.com/v3/projects/{project}: ",
		"POST cloudresourcemanager.googleapis.com/v3/projects/{project}:getIamPolicy: the allow policy of projects/acme-prod at version 3 (a read, which Google defines as a POST)",
		"POST cloudresourcemanager.googleapis.com/v3/organizations/{organization}:getIamPolicy: ",
		"GET iam.googleapis.com/v1/projects/{project}/locations/global/workloadIdentityPools: ",
		"GET iam.googleapis.com/v1/projects/{project}/locations/{location}/workloadIdentityPools/{pool}/providers: ",
		"GET iam.googleapis.com/v1/projects/{project}/serviceAccounts: ",
		"POST iam.googleapis.com/v1/projects/{project}/serviceAccounts/{account}:getIamPolicy: the allow policy of service account " + gcpAccountID,
		"GET iam.googleapis.com/v1/roles/{role}: the permissions of roles/iam.workloadIdentityUser",
		"GET cloudasset.googleapis.com/v1/projects/{project}:searchAllIamPolicies: ",
	} {
		if !strings.Contains(said, "cloudarq-collect: calling "+call) {
			t.Errorf("--explain did not name %s:\n%s", call, said)
		}
	}
	_, plain, _ := ran(t, "gcp", "--project", gcpProject)
	var with, without map[string]any
	if json.Unmarshal([]byte(out), &with) != nil || json.Unmarshal([]byte(plain), &without) != nil {
		t.Fatal("a bundle is not JSON")
	}
	delete(with, "collected_at")
	delete(without, "collected_at")
	if a, b := fmt.Sprint(with), fmt.Sprint(without); a != b {
		t.Errorf("--explain changed the bundle:\n%s\n%s", a, b)
	}
}

// TestNoPersonAndNoTokenReachGoogleCloudsOutputs runs the command with the
// planted person in every channel the fakes control: gcloud's standard
// error, Google's refusal messages, policy members of every kind that names
// one, an audit config's exempted members, a condition's title and
// description, and a service account's description. Neither output names
// them, and the access token is in neither.
func TestNoPersonAndNoTokenReachGoogleCloudsOutputs(t *testing.T) {
	const person, name = gcloudAccount, "Jane Quill"
	script := gcpProjectScript()
	members := `"user:` + person + `","group:` + person + `","deleted:user:` + person + `?uid=1","principal://iam.googleapis.com/locations/global/workforcePools/staff/subject/` + person +
		`","principalSet://goog/group/` + person + `","principal://goog/subject/` + person + `","` + gcpPrincipal + `"`
	script[gcpPolicyURI] = gcpAnswered(`{"version":3,"bindings":[{"role":"roles/iam.workloadIdentityUser","members":[` + members +
		`],"condition":{"title":"` + name + `","description":"` + person + `","expression":"true"}}],"auditConfigs":[{"service":"allServices","auditLogConfigs":[{"logType":"DATA_READ","exemptedMembers":["user:` + person + `"]}]}]}`)
	script[gcpOrgURI] = gcpRefused(403, "PERMISSION_DENIED", name+" ("+person+") may not read organizations/111111111111", "IAM_PERMISSION_DENIED", "cloudresourcemanager.googleapis.com")
	script[gcpAssetsURI] = gcpRefused(403, "PERMISSION_DENIED", "denied to "+person, "SERVICE_DISABLED", "cloudasset.googleapis.com")
	gcpEnvironment(t, "answer", script)
	code, out, said := ran(t, "gcp", "--project", gcpProject, "--explain")
	if code != exitPartial {
		t.Fatalf("exit %d; said:\n%s", code, said)
	}
	for _, never := range []string{person, "jane", "Jane", "Quill", "contoso", gcloudToken, "ya29", "signed in"} {
		if strings.Contains(out, never) || strings.Contains(said, never) {
			t.Errorf("%+q reached an output", never)
		}
	}
	for _, line := range []string{
		"cloudarq-collect: 6 members of the allow policy of projects/acme-prod could name people and are written (removed)\n",
		"cloudarq-collect: Google refused POST cloudresourcemanager.googleapis.com/v3/organizations/{organization}:getIamPolicy for organizations/111111111111: 403 PERMISSION_DENIED, IAM_PERMISSION_DENIED, cloudresourcemanager.googleapis.com\n",
	} {
		if !strings.Contains(said, line) {
			t.Errorf("standard error lacks %+q:\n%s", line, said)
		}
	}
	if !strings.Contains(out, gcpPrincipal) {
		t.Error("the pool's principal did not reach the bundle")
	}
}

// TestNothingGcloudPrintsReachesTheProcesssOutputs runs the command as a
// process of its own, with gcloud as its child, and reads the whole of
// both its outputs: what gcloud writes to standard error, which names the
// account it is signed in as, reaches neither, whether gcloud succeeds or
// fails, since gcloud's standard error is the null device and not the
// command's own.
func TestNothingGcloudPrintsReachesTheProcesssOutputs(t *testing.T) {
	for _, c := range []struct {
		mode string
		code int
	}{{"answer", exitPartial}, {"refuse", exitFailed}} {
		gcpEnvironment(t, c.mode, gcpProjectScript())
		binary, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		command := exec.Command(binary, "gcp", "--project", gcpProject)
		command.Env = append(os.Environ(), collectAt+"="+gcpEndpoints.iam)
		var stdout, stderr bytes.Buffer
		command.Stdout, command.Stderr = &stdout, &stderr
		err = command.Run()
		code := 0
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			code = exit.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		if code != c.code {
			t.Fatalf("%s: exit %d; said:\n%s", c.mode, code, stderr.String())
		}
		for _, never := range []string{gcloudAccount, "WARNING", "signed in", "refreshing", gcloudToken} {
			if strings.Contains(stdout.String(), never) || strings.Contains(stderr.String(), never) {
				t.Errorf("%s: %+q reached the process's outputs:\n%s", c.mode, never, stderr.String())
			}
		}
	}
}

// TestGooglesAnswersReachStandardErrorWithoutControlCharacters: what Google
// answers and the collector repeats can reach a terminal, so no line holds
// a character a terminal acts on.
func TestGooglesAnswersReachStandardErrorWithoutControlCharacters(t *testing.T) {
	script := gcpProjectScript()
	script[gcpOrgURI] = func() (int, string) {
		return 403, `{"error":{"code":403,"status":"PERMISSION_DENIED\u001b]0;owned\u0007","message":"no\ncloudarq-collect: read whole","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"X\u009b31m","domain":"googleapis.com"}]}}`
	}
	script[gcpPoolsURI] = gcpAnswered(`{"workloadIdentityPools":[{"name":"` + gcpPool + `\u001b[2J"}]}`)
	gcpEnvironment(t, "answer", script)
	code, out, said := ran(t, "gcp", "--project", gcpProject)
	if code != exitPartial || !json.Valid([]byte(out)) {
		t.Fatalf("exit %d; said:\n%s", code, said)
	}
	for i, r := range strings.TrimSuffix(said, "\n") {
		if (r < 0x20 && r != '\n') || (r >= 0x7f && r <= 0x9f) {
			t.Errorf("standard error holds U+%04X at byte %d:\n%+q", r, i, said)
		}
	}
	if strings.Contains(said, "read whole") {
		t.Errorf("Google's message drew a line:\n%s", said)
	}
}

// TestARenewalGcloudCannotGiveWritesNoBundleAndExits1: Google answers 401
// and gcloud cannot give a new token, so which calls got past the 401 would
// depend on timing. Every run of the same answers ends the same way: no
// bundle, exit 1, the same words.
func TestARenewalGcloudCannotGiveWritesNoBundleAndExits1(t *testing.T) {
	script := gcpProjectScript()
	script[gcpPoolsURI] = gcpRefused(401, "UNAUTHENTICATED", "Request had invalid authentication credentials.", "ACCESS_TOKEN_EXPIRED", "iam.googleapis.com")
	gcpEnvironment(t, "renewal-fails", script)
	want := "cloudarq-collect: the Google Cloud CLI could not give a new access token: gcloud auth print-access-token exited with status 1; sign in with gcloud auth login\n"
	for run := range 10 {
		t.Setenv(fakeGcloudCalled, filepath.Join(t.TempDir(), "called"))
		code, out, said := ran(t, "gcp", "--project", gcpProject)
		if code != exitFailed || out != "" || said != want {
			t.Fatalf("run %d: exit %d, %d bytes on standard output, said %+q", run, code, len(out), said)
		}
	}
}

// gcpBounded sets the Google Cloud collector's bounds for the test.
func gcpBounded(t *testing.T, run, call time.Duration) {
	saved := gcpBounds
	gcpBounds.run, gcpBounds.call = run, call
	t.Cleanup(func() { gcpBounds = saved })
}

// TestACallGoogleNeverAnswersEndsAtTheCallBound: one call that hangs is
// that call refused, in the collector's words, once the per-call bound
// passes, and the rest of the project is read and written.
func TestACallGoogleNeverAnswersEndsAtTheCallBound(t *testing.T) {
	script := gcpProjectScript()
	gcpEnvironment(t, "answer", script)
	script[gcpAccountPol] = gcpHanging(t)
	gcpBounded(t, time.Hour, 200*time.Millisecond)
	start := time.Now()
	code, out, said := ran(t, "gcp", "--project", gcpProject)
	if took := time.Since(start); code != exitPartial || took > 30*time.Second {
		t.Fatalf("exit %d after %s; said:\n%s", code, took, said)
	}
	var bundle struct {
		Refused []struct {
			Call, On, Why string
			Code          int
		} `json:"refused"`
		Pools struct{ Status string } `json:"pools"`
	}
	if err := json.Unmarshal([]byte(out), &bundle); err != nil {
		t.Fatalf("standard output is not the bundle: %v", err)
	}
	if len(bundle.Refused) != 1 || bundle.Refused[0].On != gcpAccountID || bundle.Refused[0].Why != "Google did not answer within the call's bound" || bundle.Refused[0].Code != 0 {
		t.Errorf("the call that hung is refused as %+v", bundle.Refused)
	}
	if bundle.Pools.Status != "read" {
		t.Error("the pools were not read beside the call that hung")
	}
}

// gcpHanging is an answer that never comes while the test runs: it waits
// until the test ends. It is set after gcpEnvironment, so that its release
// runs before the stand closes, which waits for every answer still being
// given.
func gcpHanging(t *testing.T) func() (int, string) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	return func() (int, string) {
		<-release
		return http.StatusServiceUnavailable, ""
	}
}

// TestAGoogleCloudRunPastItsBoundWritesNoBundleAndExits1.
func TestAGoogleCloudRunPastItsBoundWritesNoBundleAndExits1(t *testing.T) {
	script := gcpProjectScript()
	gcpEnvironment(t, "answer", script)
	script[gcpAccountPol] = gcpHanging(t)
	gcpBounded(t, 5*time.Second, time.Hour)
	code, out, said := ran(t, "gcp", "--project", gcpProject)
	if code != exitFailed || out != "" {
		t.Fatalf("exit %d, %d bytes on standard output; said:\n%s", code, len(out), said)
	}
	want := "cloudarq-collect: the collection was stopped before it finished: context deadline exceeded\n" +
		"cloudarq-collect: the collection was stopped after 5s, and no bundle is written\n"
	if said != want {
		t.Errorf("said %+q\nwant %+q", said, want)
	}
}

// TestAGoogleCloudBundleThatCannotBeWrittenExits1.
func TestAGoogleCloudBundleThatCannotBeWrittenExits1(t *testing.T) {
	gcpEnvironment(t, "answer", gcpProjectScript())
	var said bytes.Buffer
	if code := run([]string{"gcp", "--project", gcpProject}, refusing{}, &said); code != exitFailed {
		t.Fatalf("exit %d; said:\n%s", code, said.String())
	}
	if want := "cloudarq-collect: the bundle could not be written: the pipe is closed\n"; said.String() != want {
		t.Errorf("said %+q, want %+q", said.String(), want)
	}
}

// TestAGoogleCloudBundleWithOnlyALimitIsPartialAndExits3: a bundle Google
// refused nothing in, but that leaves a pool out, is still partial.
func TestAGoogleCloudBundleWithOnlyALimitIsPartialAndExits3(t *testing.T) {
	script := gcpProjectScript()
	script[gcpPoolsURI] = gcpAnswered(`{"workloadIdentityPools":[{"name":"` + gcpPool + `"},{"name":"projects/elsewhere/locations/global/workloadIdentityPools/x"}]}`)
	gcpEnvironment(t, "answer", script)
	code, _, said := ran(t, "gcp", "--project", gcpProject)
	if code != exitPartial || !strings.Contains(said, "cloudarq-collect: GET iam.googleapis.com/v1/projects/{project}/locations/global/workloadIdentityPools answered 1 pool that is not") ||
		!strings.HasSuffix(said, gcpPartialLine) {
		t.Fatalf("exit %d; said:\n%s", code, said)
	}
}

// gcpShipped is the endpoints the command is built with, taken before any
// test points it elsewhere.
var gcpShipped = gcpEndpoints

// The command asks Google's three hosts, over HTTPS: they are written out
// here, since one changed is a token sent elsewhere.
func TestTheCommandAsksGooglesHosts(t *testing.T) {
	if gcpShipped.resourceManager != "https://cloudresourcemanager.googleapis.com" || gcpShipped.iam != "https://iam.googleapis.com" || gcpShipped.cloudAsset != "https://cloudasset.googleapis.com" {
		t.Errorf("the command's endpoints are %+v", gcpShipped)
	}
}

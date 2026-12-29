package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// answers is what the stand-in for STS, IAM and Organizations says to each
// action.
type answers map[string]func() (int, string)

const (
	callerXML = `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult>` +
		`<Arn>arn:aws:iam::123456789012:user/reader</Arn><UserId>AIDAEXAMPLE</UserId><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`
	aliasXML = `<ListAccountAliasesResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><ListAccountAliasesResult>` +
		`<IsTruncated>false</IsTruncated><AccountAliases><member>production</member></AccountAliases></ListAccountAliasesResult></ListAccountAliasesResponse>`
	rolesXML = `<ListRolesResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><ListRolesResult><IsTruncated>false</IsTruncated><Roles>` +
		`<member><Path>/</Path><AssumeRolePolicyDocument>%7B%22Version%22%3A%222012-10-17%22%7D</AssumeRolePolicyDocument><RoleId>AROAEXAMPLE</RoleId>` +
		`<RoleName>deploy</RoleName><Arn>arn:aws:iam::123456789012:role/deploy</Arn><CreateDate>2024-01-02T03:04:05Z</CreateDate></member>` +
		`</Roles></ListRolesResult></ListRolesResponse>`
	providersXML     = `<ListSAMLProvidersResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><ListSAMLProvidersResult><SAMLProviderList/></ListSAMLProvidersResult></ListSAMLProvidersResponse>`
	organizationJSON = `{"Organization":{"Arn":"arn:aws:organizations::111122223333:organization/o-exampleorgid","FeatureSet":"ALL","Id":"o-exampleorgid",` +
		`"MasterAccountArn":"arn:aws:organizations::111122223333:account/o-exampleorgid/111122223333","MasterAccountEmail":"bill@example.com","MasterAccountId":"111122223333"}}`
)

func refused(code, message string) (int, string) {
	return 403, `<ErrorResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><Error><Type>Sender</Type><Code>` + code +
		`</Code><Message>` + message + `</Message></Error></ErrorResponse>`
}

func whole() answers {
	return answers{
		"GetCallerIdentity":    func() (int, string) { return 200, callerXML },
		"ListAccountAliases":   func() (int, string) { return 200, aliasXML },
		"DescribeOrganization": func() (int, string) { return 200, organizationJSON },
		"ListRoles":            func() (int, string) { return 200, rolesXML },
		"ListSAMLProviders":    func() (int, string) { return 200, providersXML },
	}
}

// environment points AWS's own settings at the stand-in: static keys, one
// attempt, no profile files and no instance metadata, so the run reads
// nothing of this machine's AWS set-up.
func environment(t *testing.T, script answers) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		// Organizations names the action in a header, and answers in JSON.
		action, contentType := r.PostForm.Get("Action"), "text/xml"
		if target := r.Header.Get("X-Amz-Target"); target != "" {
			action, contentType = strings.TrimPrefix(target, "AWSOrganizationsV20161128."), "application/x-amz-json-1.1"
		}
		answer, ok := script[action]
		if !ok {
			t.Errorf("the collector asked for %+q", action)
			w.WriteHeader(400)
			return
		}
		status, body := answer()
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	}))
	t.Cleanup(server.Close)
	settings(t, server.URL)
}

// settings points AWS's own settings at endpoint, as environment says.
func settings(t *testing.T, endpoint string) {
	none := filepath.Join(t.TempDir(), "none")
	for name, value := range map[string]string{
		"AWS_ACCESS_KEY_ID": "AKIDEXAMPLE", "AWS_SECRET_ACCESS_KEY": "secret", "AWS_SESSION_TOKEN": "", "AWS_REGION": "us-east-1",
		"AWS_ENDPOINT_URL": endpoint, "AWS_CONFIG_FILE": none, "AWS_SHARED_CREDENTIALS_FILE": none, "AWS_PROFILE": "",
		"AWS_EC2_METADATA_DISABLED": "true", "AWS_MAX_ATTEMPTS": "1",
	} {
		t.Setenv(name, value)
	}
}

func ran(t *testing.T, args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestAWholeReadWritesTheBundleAloneOnStandardOutputAndExits0(t *testing.T) {
	environment(t, whole())
	code, out, said := ran(t, "aws")
	if code != exitWhole {
		t.Fatalf("exit %d; said:\n%s", code, said)
	}
	var bundle map[string]any
	if err := json.Unmarshal([]byte(out), &bundle); err != nil {
		t.Fatalf("standard output is not one JSON document: %v\n%s", err, out)
	}
	if bundle["account"] != "123456789012" || bundle["collector"] != "cloudarq-collect dev" {
		t.Fatalf("the bundle is %v", bundle)
	}
	if said != "cloudarq-collect: account 123456789012 (production): 1 role in 1 page\n"+
		"cloudarq-collect: in AWS Organization o-exampleorgid, whose management account is 111122223333\n" {
		t.Fatalf("said %+q", said)
	}
	if strings.Contains(out, "bill@example.com") || strings.Contains(said, "bill@example.com") {
		t.Fatalf("the management account's email address was written:\n%s\n%s", out, said)
	}
}

func TestAnAccountInNoOrganizationIsSaidToBeInNoneAndIsAWholeRead(t *testing.T) {
	script := whole()
	script["DescribeOrganization"] = func() (int, string) {
		return 400, `{"__type":"AWSOrganizationsNotInUseException","Message":"Your account is not a member of an organization."}`
	}
	environment(t, script)
	code, _, said := ran(t, "aws")
	if code != exitWhole || !strings.Contains(said, "cloudarq-collect: not in an AWS Organization\n") {
		t.Fatalf("exit %d; said:\n%s", code, said)
	}
}

func TestTheOrganizationRefusedIsAPartialRead(t *testing.T) {
	script := whole()
	script["DescribeOrganization"] = func() (int, string) {
		return 400, `{"__type":"AccessDeniedException","Message":"You don't have permissions to access this resource."}`
	}
	environment(t, script)
	code, out, said := ran(t, "aws")
	if code != exitPartial || !json.Valid([]byte(out)) {
		t.Fatalf("exit %d, bundle valid %v", code, json.Valid([]byte(out)))
	}
	for _, line := range []string{
		"cloudarq-collect: AWS refused organizations:DescribeOrganization: AccessDeniedException: You don't have permissions to access this resource.",
		"cloudarq-collect: the bundle is partial, and says what it lacks; a whole read needs iam:ListRoles, iam:ListAccountAliases, iam:ListSAMLProviders, iam:GetSAMLProvider and organizations:DescribeOrganization",
	} {
		if !strings.Contains(said, line+"\n") {
			t.Errorf("standard error lacks %+q:\n%s", line, said)
		}
	}
	if strings.Contains(said, "AWS Organization") {
		t.Errorf("a refused read is said to name an Organization:\n%s", said)
	}
}

func TestAPartialReadStillWritesTheBundleSaysWhatAWSRefusedAndExits3(t *testing.T) {
	script := whole()
	script["ListAccountAliases"] = func() (int, string) {
		return refused("AccessDenied", "not authorized to perform: iam:ListAccountAliases")
	}
	environment(t, script)
	code, out, said := ran(t, "aws")
	if code != exitPartial || !json.Valid([]byte(out)) {
		t.Fatalf("exit %d, bundle valid %v", code, json.Valid([]byte(out)))
	}
	for _, line := range []string{
		"cloudarq-collect: account 123456789012: 1 role in 1 page",
		"cloudarq-collect: AWS refused iam:ListAccountAliases: AccessDenied: not authorized to perform: iam:ListAccountAliases",
		"cloudarq-collect: the bundle is partial, and says what it lacks; a whole read needs iam:ListRoles, iam:ListAccountAliases, iam:ListSAMLProviders, iam:GetSAMLProvider and organizations:DescribeOrganization",
	} {
		if !strings.Contains(said, line+"\n") {
			t.Errorf("standard error lacks %+q:\n%s", line, said)
		}
	}
}

func TestCredentialsSTSRefusesWriteNoBundleAndExit1(t *testing.T) {
	script := whole()
	script["GetCallerIdentity"] = func() (int, string) {
		return refused("InvalidClientTokenId", "The security token included in the request is invalid.")
	}
	environment(t, script)
	code, out, said := ran(t, "aws")
	if code != exitFailed || out != "" || !strings.Contains(said, "could not learn which account these credentials belong to") {
		t.Fatalf("exit %d, stdout %+q, said %+q", code, out, said)
	}
}

func TestAProfileThatDoesNotExistIsNamedAndNothingIsAsked(t *testing.T) {
	environment(t, answers{})
	code, out, said := ran(t, "aws", "--profile", "nowhere")
	if code != exitFailed || out != "" || !strings.Contains(said, "the AWS settings could not be read") || !strings.Contains(said, "nowhere") {
		t.Fatalf("exit %d, stdout %+q, said %+q", code, out, said)
	}
}

func TestExplainNamesTheCallsOnStandardErrorAndLeavesTheBundleAlone(t *testing.T) {
	environment(t, whole())
	code, out, said := ran(t, "aws", "--explain")
	if code != exitWhole || !json.Valid([]byte(out)) || strings.Contains(out, "calling") {
		t.Fatalf("exit %d; stdout:\n%s", code, out)
	}
	for _, call := range []string{"sts:GetCallerIdentity", "iam:ListAccountAliases", "organizations:DescribeOrganization", "iam:ListRoles"} {
		if !strings.Contains(said, "cloudarq-collect: calling "+call+": ") {
			t.Errorf("--explain did not name %s:\n%s", call, said)
		}
	}
}

func TestAWrongCommandLineIsAUsageErrorThatReadsNothing(t *testing.T) {
	environment(t, answers{})
	for _, args := range [][]string{{}, {"gcp"}, {"aws", "extra"}, {"aws", "--no-such-flag"}} {
		code, out, said := ran(t, args...)
		if code != exitUsage || out != "" || !strings.Contains(said, "usage: cloudarq-collect aws") {
			t.Errorf("%+q: exit %d, stdout %+q, said %+q", args, code, out, said)
		}
	}
}

func TestVersionPrintsTheVersion(t *testing.T) {
	code, out, _ := ran(t, "--version")
	if code != exitWhole || out != "cloudarq-collect dev\n" {
		t.Fatalf("exit %d, %+q", code, out)
	}
}

// TestTheLineSayingWhatAWSRefusedSaysTheTokenWhereAWSNamedTheCaller: the
// line on standard error is the bundle's message, stripped as it is, so
// the person who ran the collector is named in neither.
func TestTheLineSayingWhatAWSRefusedSaysTheTokenWhereAWSNamedTheCaller(t *testing.T) {
	script := whole()
	script["ListAccountAliases"] = func() (int, string) {
		return refused("AccessDenied", "User: arn:aws:iam::123456789012:user/reader is not authorized to perform: iam:ListAccountAliases")
	}
	environment(t, script)
	code, out, said := ran(t, "aws")
	if code != exitPartial {
		t.Fatalf("exit %d; said:\n%s", code, said)
	}
	const stripped = "User: arn:aws:iam::123456789012:user/(removed) is not authorized to perform: iam:ListAccountAliases"
	if !strings.Contains(said, "cloudarq-collect: AWS refused iam:ListAccountAliases: AccessDenied: "+stripped+"\n") {
		t.Errorf("standard error does not say the token:\n%s", said)
	}
	var bundle struct {
		Refused []struct{ Message string } `json:"refused"`
	}
	if err := json.Unmarshal([]byte(out), &bundle); err != nil || len(bundle.Refused) != 1 || bundle.Refused[0].Message != stripped {
		t.Errorf("the bundle's refusals are %+v (%v)", bundle.Refused, err)
	}
	if strings.Contains(out, "user/reader") || strings.Contains(said, "user/reader") {
		t.Errorf("the caller is named:\n%s\n%s", out, said)
	}
}

// homeVariable is the variable that names the home on this system, as Go
// and AWS's SDK read it: USERPROFILE on Windows, HOME elsewhere.
var homeVariable = map[bool]string{true: "USERPROFILE", false: "HOME"}[runtime.GOOS == "windows"]

// TestTheHomeDirectoryIsTheOneTheSDKReadsFilesUnder: the home the
// collector takes out of what it writes is found as AWS's SDK finds the
// files it reads under it: $HOME, %USERPROFILE% on Windows, and when that
// is empty, the home of the account the collector runs as.
func TestTheHomeDirectoryIsTheOneTheSDKReadsFilesUnder(t *testing.T) {
	home := t.TempDir()
	t.Setenv(homeVariable, home)
	if got := homeDir(); got != home {
		t.Errorf("with %s %+q the home is %+q", homeVariable, home, got)
	}
	t.Setenv(homeVariable, "")
	account, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	if account.HomeDir == "" {
		t.Fatalf("the account %s names no home, so a home read from it cannot be told from none", account.Username)
	}
	if got := homeDir(); got != account.HomeDir {
		t.Errorf("with %s empty the home is %+q, and the account's is %+q", homeVariable, got, account.HomeDir)
	}
}

// TestAnUnansweredCallIsWrittenWithoutTheHomeDirectory: the SDK's words
// for a request that got no answer name the endpoint, and here the
// endpoint's path is the home directory and IAM's calls are hung up on, so
// those words name the home. The bundle and standard error say "~" in its
// place.
func TestAnUnansweredCallIsWrittenWithoutTheHomeDirectory(t *testing.T) {
	// With forward slashes, as a URL's path writes it: on Windows that is
	// the home as given, which is taken out beside its clean form.
	home := filepath.ToSlash(filepath.Join(t.TempDir(), "jane"))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		action, contentType := r.PostForm.Get("Action"), "text/xml"
		if target := r.Header.Get("X-Amz-Target"); target != "" {
			action, contentType = strings.TrimPrefix(target, "AWSOrganizationsV20161128."), "application/x-amz-json-1.1"
		}
		if action == "ListAccountAliases" || action == "ListRoles" {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Errorf("hijack: %v", err)
				return
			}
			conn.Close()
			return
		}
		answer, ok := whole()[action]
		if !ok {
			t.Errorf("the collector asked for %+q", action)
			w.WriteHeader(400)
			return
		}
		status, body := answer()
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	}))
	t.Cleanup(server.Close)
	endpoint := server.URL + "/" + strings.TrimPrefix(home, "/")
	settings(t, endpoint)
	t.Setenv(homeVariable, home)
	code, out, said := ran(t, "aws")
	if code != exitPartial {
		t.Fatalf("exit %d; said:\n%s", code, said)
	}
	var bundle struct {
		Refused []struct{ Call, Code, Message string } `json:"refused"`
	}
	if err := json.Unmarshal([]byte(out), &bundle); err != nil || len(bundle.Refused) != 2 {
		t.Fatalf("the bundle's refusals are %+v (%v)", bundle.Refused, err)
	}
	for _, r := range bundle.Refused {
		if r.Code != "Unanswered" || !strings.Contains(r.Message, strings.Replace(endpoint, home, "~", 1)+"/") {
			t.Errorf("%s: %s %+q", r.Call, r.Code, r.Message)
		}
		if !strings.Contains(said, "cloudarq-collect: AWS refused "+r.Call+": Unanswered: "+r.Message+"\n") {
			t.Errorf("standard error does not say what the bundle says of %s:\n%s", r.Call, said)
		}
	}
	if strings.Contains(out, home) || strings.Contains(said, home) {
		t.Errorf("the home directory is named:\n%s\n%s", out, said)
	}
}

// controlsOnStandardError fails t for each character a terminal acts on
// rather than shows that said holds, but for the newline ending each line.
func controlsOnStandardError(t *testing.T, said string) {
	t.Helper()
	for _, line := range strings.SplitAfter(said, "\n") {
		for _, r := range strings.TrimSuffix(line, "\n") {
			if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
				t.Errorf("standard error holds U+%04X in the line %+q", r, line)
			}
		}
	}
}

// awsPartialLine is the line every partial AWS read ends on.
const awsPartialLine = "cloudarq-collect: the bundle is partial, and says what it lacks; a whole read needs iam:ListRoles, iam:ListAccountAliases, iam:ListSAMLProviders, iam:GetSAMLProvider and organizations:DescribeOrganization\n"

// TestAWSsAnswersReachStandardErrorWithoutControlCharacters: the
// account, its alias, its Organization's ID and management account, a
// role's ARN in a limit, and a refusal's code and message are what AWS
// answered, and on a terminal an escape sequence in them could retitle or
// clear it, and a line break could draw a line the collector never wrote.
// Each line of standard error is the collector's, with those characters
// dropped, and the bundle keeps what AWS answered. IAM and STS answer in
// XML, which holds no C0 control but tab and the line breaks, so their
// answers carry C1 controls, DEL and a newline; Organizations answers in
// JSON, which can carry an escape.
func TestAWSsAnswersReachStandardErrorWithoutControlCharacters(t *testing.T) {
	const (
		account   = "123456\u009b789012"
		alias     = "produc\ntion\u009b\x7f"
		odd       = "arn:aws:iam::123456789012:role/odd\ncloudarq-collect: account read whole\u009b"
		orgID     = "o-exampleorgid\x1b[2J"
		managedBy = "111122223333\x1b]0;owned\x07"
		aliasCode = "AccessDenied\u009b"
		aliasSaid = "not authorized\u009b2J\x7f\ncloudarq-collect: account read whole"
		orgCode   = "AccessDenied\x1b]0;owned\x07Exception"
		orgSaid   = "no\x1b[2J\u009b31m\ncloudarq-collect: account read whole"
	)
	jsonText := strings.NewReplacer("\x1b", `\u001b`, "\x07", `\u0007`, "\n", `\n`).Replace
	answered := whole()
	answered["GetCallerIdentity"] = func() (int, string) {
		return 200, strings.Replace(callerXML, "<Account>123456789012</Account>", "<Account>"+account+"</Account>", 1)
	}
	answered["ListAccountAliases"] = func() (int, string) {
		return 200, strings.Replace(aliasXML, "<member>production</member>", "<member>"+alias+"</member>", 1)
	}
	answered["DescribeOrganization"] = func() (int, string) {
		return 200, strings.NewReplacer(`"Id":"o-exampleorgid"`, `"Id":"`+jsonText(orgID)+`"`,
			`"MasterAccountId":"111122223333"`, `"MasterAccountId":"`+jsonText(managedBy)+`"`).Replace(organizationJSON)
	}
	answered["ListRoles"] = func() (int, string) {
		return 200, strings.Replace(rolesXML, "</Roles>", `<member><Path>/</Path><AssumeRolePolicyDocument>%zz</AssumeRolePolicyDocument><RoleId>AROAODD</RoleId>`+
			`<RoleName>odd</RoleName><Arn>`+odd+`</Arn><CreateDate>2024-01-02T03:04:05Z</CreateDate></member></Roles>`, 1)
	}
	refusing := whole()
	refusing["ListAccountAliases"] = func() (int, string) { return refused(aliasCode, aliasSaid) }
	refusing["DescribeOrganization"] = func() (int, string) {
		return 400, `{"__type":"` + jsonText(orgCode) + `","Message":"` + jsonText(orgSaid) + `"}`
	}

	type kept struct {
		Account      string  `json:"account"`
		Alias        *string `json:"alias"`
		Organization struct {
			ID                string `json:"id"`
			ManagementAccount string `json:"management_account"`
		} `json:"organization"`
		Refused []struct{ Call, Code, Message string } `json:"refused"`
		Limits  []string                               `json:"limits"`
	}
	for _, c := range []struct {
		name   string
		script answers
		said   string
		check  func(kept) bool
	}{{
		name:   "answered",
		script: answered,
		said: "cloudarq-collect: account 123456789012 (production): 2 roles in 1 page\n" +
			"cloudarq-collect: in AWS Organization o-exampleorgid[2J, whose management account is 111122223333]0;owned\n" +
			"cloudarq-collect: the trust policy of arn:aws:iam::123456789012:role/oddcloudarq-collect: account read whole was not percent-encoded as IAM sends it, so it is kept as it arrived\n" +
			awsPartialLine,
		check: func(b kept) bool {
			return b.Account == account && b.Alias != nil && *b.Alias == alias && b.Organization.ID == orgID && b.Organization.ManagementAccount == managedBy &&
				slices.Equal(b.Limits, []string{"the trust policy of " + odd + " was not percent-encoded as IAM sends it, so it is kept as it arrived"})
		},
	}, {
		name:   "refused",
		script: refusing,
		said: "cloudarq-collect: account 123456789012: 1 role in 1 page\n" +
			"cloudarq-collect: AWS refused iam:ListAccountAliases: AccessDenied: not authorized2Jcloudarq-collect: account read whole\n" +
			"cloudarq-collect: AWS refused organizations:DescribeOrganization: AccessDenied]0;ownedException: no[2J31mcloudarq-collect: account read whole\n" +
			awsPartialLine,
		check: func(b kept) bool {
			return len(b.Refused) == 2 && b.Refused[0].Code == aliasCode && b.Refused[0].Message == aliasSaid &&
				b.Refused[1].Code == orgCode && b.Refused[1].Message == orgSaid
		},
	}} {
		t.Run(c.name, func(t *testing.T) {
			environment(t, c.script)
			code, out, said := ran(t, "aws")
			if code != exitPartial {
				t.Fatalf("exit %d; said:\n%+q", code, said)
			}
			controlsOnStandardError(t, said)
			if said != c.said {
				t.Errorf("said\n%+q\nwant\n%+q", said, c.said)
			}
			var bundle kept
			if err := json.Unmarshal([]byte(out), &bundle); err != nil || !c.check(bundle) {
				t.Errorf("the bundle does not keep what AWS answered (%v):\n%s", err, out)
			}
		})
	}
}

// TestAnSTSRefusalReachesStandardErrorWithoutControlCharacters: a run STS
// refuses writes no bundle, and its one line quotes STS's code and
// message through the SDK's words, without the characters a terminal acts
// on, so STS's message draws no line of its own.
func TestAnSTSRefusalReachesStandardErrorWithoutControlCharacters(t *testing.T) {
	script := whole()
	script["GetCallerIdentity"] = func() (int, string) {
		return refused("InvalidClientTokenId\u009b", "The security token\u009b2J\x7f included in the request is invalid.\ncloudarq-collect: account read whole")
	}
	environment(t, script)
	code, out, said := ran(t, "aws")
	if code != exitFailed || out != "" {
		t.Fatalf("exit %d, stdout %+q", code, out)
	}
	controlsOnStandardError(t, said)
	if strings.Count(said, "\n") != 1 || !strings.HasPrefix(said, "cloudarq-collect: could not learn which account these credentials belong to: ") ||
		!strings.HasSuffix(said, "InvalidClientTokenId: The security token2J included in the request is invalid.cloudarq-collect: account read whole\n") {
		t.Errorf("said %+q", said)
	}
}

// The Azure half. The tenant and the person the fake az signs in as, every
// ID visibly made up.
const (
	azTenant     = "eeeeeeee-0000-4000-8000-000000000000"
	azApp        = "a1000000-0000-4000-8000-000000000001"
	azSub        = "51000000-0000-4000-8000-000000000001"
	azIdentity   = "/subscriptions/" + azSub + "/resourcegroups/ci/providers/Microsoft.ManagedIdentity/userAssignedIdentities/deployer"
	plantedUPN   = "jane.quill@contoso.com"
	plantedEmail = "jquill@fabrikam.example"
	plantedName  = "Jane Quill"
	plantedOID   = "0bad0bad-0000-4000-8000-00000000cafe"
	fakeAzMode   = "CLOUDARQ_TEST_AZ_MODE"
	fakeAzTenant = "CLOUDARQ_TEST_AZ_TENANT"
	fakeAzGiven  = "CLOUDARQ_TEST_AZ_GIVEN" // where the renewal-fails mode notes each resource it gave a token for
)

// azToken is the access token the fake az gives for resource, its claims
// naming the planted person.
func azToken(resource string) string {
	payload, err := json.Marshal(map[string]any{
		"aud": resource, "tid": azTenant, "oid": plantedOID, "upn": plantedUPN, "unique_name": plantedUPN, "email": plantedEmail, "name": plantedName,
	})
	if err != nil {
		panic(err)
	}
	return "eyJhbGciOiJub25lIn0." + base64.RawURLEncoding.EncodeToString(payload) + ".c2lnbmF0dXJl"
}

// TestMain lets the test binary stand in for az and for gcloud: run with
// fakeAzMode set, it answers as az account get-access-token does, and with
// fakeGcloudMode set as gcloud auth print-access-token does, and runs no
// test. Run with collectAt set, it is the command itself, calling Google at
// that address, so that a test reads the whole of a process's outputs.
func TestMain(m *testing.M) {
	if mode := os.Getenv(fakeAzMode); mode != "" {
		os.Exit(fakeAz(mode, os.Args[1:]))
	}
	if mode := os.Getenv(fakeGcloudMode); mode != "" && len(os.Args) > 1 && os.Args[1] != "gcp" {
		os.Exit(fakeGcloud(mode, os.Args[1:]))
	}
	if base := os.Getenv(collectAt); base != "" {
		gcpEndpoints.resourceManager, gcpEndpoints.iam, gcpEndpoints.cloudAsset = base, base, base
		os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}

// asCommand puts this test binary in dir as the command name, which runs
// it as a fake of that command: a link to it, or on Windows, which runs a
// file only by a name PATHEXT lists, a copy named name.exe.
func asCommand(t *testing.T, dir, name string) {
	t.Helper()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink(binary, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
		return
	}
	raw, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name+".exe"), raw, 0o755); err != nil {
		t.Fatal(err)
	}
}

func fakeAz(mode string, args []string) int {
	want := []string{"account", "get-access-token", "--resource-type", "", "--output", "json"}
	if len(args) >= 4 {
		want[3] = args[3]
	}
	if tenant := os.Getenv(fakeAzTenant); tenant != "" {
		want = append(want, "--tenant", tenant)
	}
	if !slices.Equal(args, want) || (args[3] != "ms-graph" && args[3] != "arm") {
		fmt.Fprintf(os.Stderr, "fake az: asked %q\n", args)
		return 3
	}
	if mode == "renewal-fails" {
		// The first token for each resource is given; asked again, az
		// cannot renew it, as when the sign-in's refresh token has expired.
		given := filepath.Join(os.Getenv(fakeAzGiven), args[3])
		if _, err := os.Stat(given); err == nil {
			fmt.Fprintln(os.Stderr, "ERROR: AADSTS700082: The refresh token has expired due to inactivity.")
			return 1
		}
		if err := os.WriteFile(given, nil, 0o600); err != nil {
			fmt.Fprintln(os.Stderr, "fake az:", err)
			return 3
		}
		mode = "answer"
	}
	// The command reads the system clock, so the token az gives must
	// outlive the run by more than the two minutes it renews before.
	expires := time.Now().Add(time.Hour)
	fmt.Printf(`{"accessToken":%q,"expiresOn":%q,"expires_on":%d,"tenant":%q,"tokenType":"Bearer"}`+"\n",
		azToken(args[3]), expires.Format("2006-01-02 15:04:05.000000"), expires.Unix(), azTenant)
	switch mode {
	case "answer":
		fmt.Fprintln(os.Stderr, "WARNING: signed in as "+plantedUPN)
		return 0
	case "refuse":
		fmt.Fprintln(os.Stderr, "ERROR: Please run 'az login' to setup account.")
		return 1
	case "msal":
		// azure-cli's own words when its token cache has lost the account
		// (src/azure-cli-core/azure/cli/core/auth/msal_credentials.py), and
		// an error of the operating system's naming a file in the home.
		fmt.Fprintln(os.Stderr, "ERROR: User '"+plantedUPN+"' does not exist in MSAL token cache. Run `az login`.")
		fmt.Fprintln(os.Stderr, "ERROR: [Errno 13] Permission denied: '"+os.Getenv(homeVariable)+"/.azure/msal_token_cache.json'")
		return 1
	}
	return 3
}

// azureStand stands in for Graph and ARM, answering each request URI
// from script and failing the test for any other.
type azureStand struct {
	mu     sync.Mutex
	asked  []string
	script map[string]func(base string) (int, string)
}

// azureEnvironment points the command at a stand answering script, and puts
// a fake az in mode first on PATH.
func azureEnvironment(t *testing.T, mode string, script map[string]func(base string) (int, string)) *azureStand {
	stand := &azureStand{script: script}
	var base string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stand.mu.Lock()
		stand.asked = append(stand.asked, r.URL.RequestURI())
		stand.mu.Unlock()
		answer, ok := script[r.URL.RequestURI()]
		if !ok {
			t.Errorf("the collector asked %s", r.URL.RequestURI())
			w.WriteHeader(http.StatusTeapot)
			return
		}
		status, body := answer(base)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	}))
	t.Cleanup(server.Close)
	base = server.URL
	saved := azureEndpoints
	azureEndpoints.graph, azureEndpoints.arm = server.URL, server.URL
	t.Cleanup(func() { azureEndpoints = saved })

	bin := t.TempDir()
	asCommand(t, bin, "az")
	t.Setenv("PATH", bin)
	t.Setenv(fakeAzMode, mode)
	t.Setenv(fakeAzTenant, "")
	return stand
}

const (
	azAppsURI          = "/v1.0/applications?$select=id,appId,displayName,signInAudience&$top=999"
	azAppCredsURI      = "/beta/applications/" + azApp + "/federatedIdentityCredentials"
	azBlueprintsURI    = "/v1.0/applications/microsoft.graph.agentIdentityBlueprint?$select=id,appId"
	azAgentsURI        = "/v1.0/servicePrincipals/microsoft.graph.agentIdentity?$select=id,agentIdentityBlueprintId"
	azPrincipalsURI    = "/v1.0/servicePrincipals?$select=id,appId,appOwnerOrganizationId,servicePrincipalType,displayName,verifiedPublisher"
	azVendor           = "5b000000-0000-4000-8000-000000000001"
	azResource         = "5e000000-0000-4000-8000-000000000001"
	azSubsURI          = "/subscriptions?api-version=2022-12-01"
	azIdentitiesURI    = "/subscriptions/" + azSub + "/providers/Microsoft.ManagedIdentity/userAssignedIdentities?api-version=2024-11-30"
	azIdentityCredsURI = azIdentity + "/federatedIdentityCredentials?api-version=2025-01-31-preview"
	azDefinitionsURI   = "/subscriptions/" + azSub + "/providers/Microsoft.ManagedServices/registrationDefinitions?api-version=2022-10-01"
	azAssignmentsURI   = "/subscriptions/" + azSub + "/providers/Microsoft.ManagedServices/registrationAssignments?api-version=2022-10-01"
	azGroupsURI        = "/subscriptions/" + azSub + "/resourcegroups?api-version=2021-04-01"
	azGroupURI         = "/subscriptions/" + azSub + "/resourceGroups/ci/providers/Microsoft.ManagedServices/registrationAssignments?api-version=2022-10-01"
	azRole             = "7d000000-0000-4000-8000-000000000001"
	azRoleURI          = "/subscriptions/" + azSub + "/providers/Microsoft.Authorization/roleDefinitions/" + azRole + "?api-version=2022-04-01"
	azDefinition       = "/subscriptions/" + azSub + "/providers/Microsoft.ManagedServices/registrationDefinitions/operations"
)

func answered(body string) func(string) (int, string) {
	return func(string) (int, string) { return 200, body }
}

// azureTenant scripts one application with one credential, no
// agentIdentityBlueprint, one agentIdentity, whose display name and
// sponsor name the planted person, created by a blueprint registered
// elsewhere; four service principals, the application's, Microsoft
// Graph's, a managed identity's named after the planted person, and a
// vendor's, which holds an application permission on Microsoft Graph and
// a delegated grant made for the planted person; and one subscription with
// one identity with one credential, ARM's systemData naming the planted
// person throughout, and one Azure Lighthouse delegation of it, whose
// principal and approver are the planted person, by object ID and name,
// in one resource group.
func azureTenant() map[string]func(string) (int, string) {
	return map[string]func(string) (int, string){
		azPrincipalsURI: answered(`{"value":[` +
			`{"id":"50000000-0000-4000-8000-0000000000a1","appId":"b1000000-0000-4000-8000-000000000001","displayName":"deploy","appOwnerOrganizationId":"` + azTenant + `","servicePrincipalType":"Application"},` +
			`{"id":"` + azResource + `","appId":"6e000000-0000-4000-8000-000000000001","displayName":"Microsoft Graph","appOwnerOrganizationId":"f8cdef31-a31e-4b4a-93e4-5f571e91255a","servicePrincipalType":"Application"},` +
			`{"id":"5c000000-0000-4000-8000-000000000001","appId":"c2000000-0000-4000-8000-000000000001","displayName":"` + plantedName + `'s deployer","appOwnerOrganizationId":null,"servicePrincipalType":"ManagedIdentity"},` +
			`{"id":"` + azVendor + `","appId":"6b000000-0000-4000-8000-000000000001","displayName":"expense sync","appOwnerOrganizationId":"fb000000-0000-4000-8000-000000000001","servicePrincipalType":"Application",` +
			`"verifiedPublisher":{"displayName":"Fabrikam Ltd","verifiedPublisherId":"1234567"},"notes":"ask ` + plantedEmail + `"}]}`),
		"/v1.0/servicePrincipals/" + azVendor + "/appRoleAssignments": answered(`{"value":[{"id":"Ab8AAAAAAEAAgAAAAAAAAAE","appRoleId":"7a000000-0000-4000-8000-000000000001",` +
			`"principalId":"` + azVendor + `","principalType":"ServicePrincipal","principalDisplayName":"expense sync","resourceId":"` + azResource + `","resourceDisplayName":"Microsoft Graph"}]}`),
		"/v1.0/servicePrincipals/" + azVendor + "/oauth2PermissionGrants": answered(`{"value":[{"id":"grant-for-the-planted-person","clientId":"` + azVendor + `","consentType":"Principal",` +
			`"principalId":"` + plantedOID + `","resourceId":"` + azResource + `","scope":"Files.Read"}]}`),
		"/v1.0/servicePrincipals/" + azResource + "?$select=id,appId,displayName,appRoles": answered(`{"id":"` + azResource + `","appId":"6e000000-0000-4000-8000-000000000001","displayName":"Microsoft Graph",` +
			`"appRoles":[{"id":"7a000000-0000-4000-8000-000000000001","value":"Mail.Read","description":"granted by ` + plantedName + `"}]}`),
		azAppsURI:       answered(`{"value":[{"id":"` + azApp + `","appId":"b1000000-0000-4000-8000-000000000001","displayName":"deploy","signInAudience":"AzureADMyOrg"}]}`),
		azBlueprintsURI: answered(`{"value":[]}`),
		azAgentsURI: answered(`{"value":[{"id":"ad000000-0000-4000-8000-000000000001","agentIdentityBlueprintId":"bf000000-0000-4000-8000-000000000009",` +
			`"displayName":"` + plantedName + `'s helper","sponsors":[{"id":"` + plantedOID + `","userPrincipalName":"` + plantedUPN + `","mail":"` + plantedEmail + `"}]}]}`),
		azAppCredsURI: answered(`{"value":[{"id":"c1000000-0000-4000-8000-000000000001","name":"github-main","issuer":"https://token.actions.githubusercontent.com",` +
			`"subject":"repo:acme/app:ref:refs/heads/main","audiences":["api://AzureADTokenExchange"]}]}`),
		azSubsURI: answered(`{"value":[{"subscriptionId":"` + azSub + `","tenantId":"` + azTenant + `","displayName":"production","state":"Enabled"}]}`),
		azIdentitiesURI: answered(`{"value":[{"id":"` + azIdentity + `","name":"deployer","systemData":{"createdBy":"` + plantedUPN + `","lastModifiedBy":"` + plantedName + `"},` +
			`"properties":{"tenantId":"` + azTenant + `","principalId":"d1000000-0000-4000-8000-000000000001","clientId":"c2000000-0000-4000-8000-000000000001"}}]}`),
		azIdentityCredsURI: answered(`{"value":[{"id":"` + azIdentity + `/federatedIdentityCredentials/deploy","name":"deploy","type":"Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials",` +
			`"systemData":{"createdBy":"` + plantedEmail + `"},"properties":{"issuer":"https://token.actions.githubusercontent.com","subject":"repo:acme/infra:environment:prod","audiences":["api://AzureADTokenExchange"]}}]}`),
		azDefinitionsURI: answered(`{"value":[{"id":"` + azDefinition + `","systemData":{"createdBy":"` + plantedUPN + `"},"properties":{"description":"ask ` + plantedEmail + `",` +
			`"managedByTenantId":"fd000000-0000-4000-8000-000000000001","managedByTenantName":"Fabrikam Ltd","authorizations":[{"principalId":"` + plantedOID + `",` +
			`"principalIdDisplayName":"` + plantedName + `","roleDefinitionId":"` + azRole + `"}],"eligibleAuthorizations":[{"principalId":"` + plantedOID + `",` +
			`"principalIdDisplayName":"` + plantedName + `","roleDefinitionId":"` + azRole + `","justInTimeAccessPolicy":{"multiFactorAuthProvider":"Azure",` +
			`"managedByTenantApprovers":[{"principalId":"` + plantedOID + `","principalIdDisplayName":"` + plantedUPN + `"}]}}]}}]}`),
		azAssignmentsURI: answered(`{"value":[{"id":"/subscriptions/` + azSub + `/providers/Microsoft.ManagedServices/registrationAssignments/operations",` +
			`"properties":{"registrationDefinitionId":"` + azDefinition + `"}}]}`),
		azGroupsURI: answered(`{"value":[{"id":"/subscriptions/` + azSub + `/resourceGroups/ci","tags":{"owner":"` + plantedEmail + `"}}]}`),
		azGroupURI:  answered(`{"value":[]}`),
		azRoleURI:   answered(`{"name":"` + azRole + `","properties":{"roleName":"Reader","description":"granted by ` + plantedName + `"}}`),
	}
}

// azDelegations ends the count line of a read of azureTenant's delegation.
const azDelegations = "1 Azure Lighthouse registration definition and 1 registration assignment ARM listed in them"

// azSeen and azPartial are the lines every Azure read whose subscriptions
// ARM answered ends on: ARM lists only those the sign-in may see, so no
// such read is whole. azPartial is two lines: what a read with nothing
// refused needs, and the Azure role and Microsoft Graph permissions an
// application is granted, each action and permission written out, so that
// a change to the role or the set is a change to these bytes.
const (
	azSeen = "cloudarq-collect: GET management.azure.com/subscriptions lists only the subscriptions this sign-in has been granted access to, " +
		"so a subscription of the tenant it holds no role on, and its managed identities, are not in this bundle\n"
	azPartial = "cloudarq-collect: the bundle is partial, and says what it lacks; a read with nothing refused needs Microsoft Graph's Application.Read.All, " +
		"Directory.Read.All, AgentIdentityBlueprint.Read.All and AgentIdentity.Read.All, " +
		"one of the roles Microsoft documents for listing an application's federated identity credentials " +
		"(the application's owners, Cloud Application Administrator and Application Administrator), " +
		"the role it documents for anyone but their owners to read agentIdentityBlueprint and agentIdentity objects, " +
		"and the Azure role the next line gives, on each subscription\n" +
		"cloudarq-collect: to read as an application, grant it an Azure role of the read actions " +
		"Microsoft.Resources/subscriptions/read, Microsoft.Resources/subscriptions/resourceGroups/read, " +
		"Microsoft.ManagedIdentity/userAssignedIdentities/read, Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/read, " +
		"Microsoft.Authorization/roleDefinitions/read, Microsoft.Authorization/roleAssignments/read, " +
		"Microsoft.ManagedServices/registrationDefinitions/read, Microsoft.ManagedServices/registrationAssignments/read, " +
		"Microsoft.Management/managementGroups/descendants/read and Microsoft.ContainerService/managedClusters/read, " +
		"at the tenant's root management group or on each subscription, and Microsoft Graph's application permissions " +
		"Application.Read.All, Policy.Read.All, Policy.Read.PermissionGrant, CrossTenantInformation.ReadBasic.All, AgentIdentity.Read.All and AgentIdentityBlueprint.Read.All, " +
		"with, for a vendor's delegated permission grants, Directory.Read.All, the least privileged permission Microsoft's page for listing them names, " +
		"or DelegatedPermissionGrant.Read.All, which that page does not name and which is being checked: which of the two is not decided yet\n"
)

func TestAnAzureReadWritesTheBundleAloneOnStandardOutputAndExits3(t *testing.T) {
	azureEnvironment(t, "answer", azureTenant())
	code, out, said := ran(t, "azure")
	if code != exitPartial {
		t.Fatalf("exit %d; said:\n%s", code, said)
	}
	var bundle map[string]any
	if err := json.Unmarshal([]byte(out), &bundle); err != nil {
		t.Fatalf("standard output is not one JSON document: %v\n%s", err, out)
	}
	if bundle["provider"] != "azure" || bundle["tenant"] != azTenant || bundle["collector"] != "cloudarq-collect dev" {
		t.Fatalf("the bundle is %v", bundle)
	}
	if want := "cloudarq-collect: tenant " + azTenant + ": 1 application, 0 of them known to be agentIdentityBlueprint objects; 1 agentIdentity Graph listed; " +
		"4 service principals Graph listed (vendors 1, Microsoft 1, this tenant 1, other types 1); 1 managed identity in 1 subscription ARM listed; 2 federated credentials; " + azDelegations + "\n" + azSeen + azPartial; said != want {
		t.Fatalf("said %+q\nwant %+q", said, want)
	}
}

// The count line names the applications known to be blueprints, by the
// list of them or by the type Graph wrote, and every agentIdentity listed.
func TestTheCountLineNamesTheBlueprintsKnown(t *testing.T) {
	const second = "a2000000-0000-4000-8000-000000000002"
	for _, c := range []struct {
		why, blueprints, said string
	}{
		{"one listed", `{"value":[{"id":"` + azApp + `","appId":"b1000000-0000-4000-8000-000000000001"}]}`, "2 applications, 1 of them known to be an agentIdentityBlueprint"},
		{"one listed, one typed", `{"value":[{"id":"` + azApp + `","appId":"b1000000-0000-4000-8000-000000000001"}]}`, "2 applications, 2 of them known to be agentIdentityBlueprint objects"},
	} {
		t.Run(c.why, func(t *testing.T) {
			script := azureTenant()
			tag := ""
			if c.why == "one listed, one typed" {
				tag = `"@odata.type":"#microsoft.graph.agentIdentityBlueprint",`
			}
			script[azAppsURI] = answered(`{"value":[{"id":"` + azApp + `","appId":"b1000000-0000-4000-8000-000000000001","displayName":"deploy","signInAudience":"AzureADMyOrg"},` +
				`{` + tag + `"id":"` + second + `","appId":"b2000000-0000-4000-8000-000000000002","displayName":"helper","signInAudience":"AzureADMyOrg"}]}`)
			script[azBlueprintsURI] = answered(c.blueprints)
			delete(script, azAppCredsURI)
			script["/beta/applications/"+azApp+"/microsoft.graph.agentIdentityBlueprint/federatedIdentityCredentials"] = answered(`{"value":[]}`)
			if tag == "" {
				script["/beta/applications/"+second+"/federatedIdentityCredentials"] = answered(`{"value":[]}`)
			} else {
				script["/beta/applications/"+second+"/microsoft.graph.agentIdentityBlueprint/federatedIdentityCredentials"] = answered(`{"value":[]}`)
			}
			azureEnvironment(t, "answer", script)
			code, _, said := ran(t, "azure")
			want := "cloudarq-collect: tenant " + azTenant + ": " + c.said + "; 1 agentIdentity Graph listed; " +
				"4 service principals Graph listed (vendors 1, Microsoft 1, this tenant 1, other types 1); 1 managed identity in 1 subscription ARM listed; 1 federated credential; " + azDelegations + "\n"
			if code != exitPartial || !strings.HasPrefix(said, want) {
				t.Fatalf("exit %d, said\n%s\nwant it to open on\n%s", code, said, want)
			}
		})
	}
}

// TestASubscriptionListARMAnsweredEmptyIsNoWholeRead: a sign-in that
// holds no Azure role sees no subscription, whatever the tenant holds, so
// an empty list is a partial read, exit 3, and says what it cannot hold.
func TestASubscriptionListARMAnsweredEmptyIsNoWholeRead(t *testing.T) {
	script := azureTenant()
	script[azSubsURI] = answered(`{"value":[]}`)
	azureEnvironment(t, "answer", script)
	code, out, said := ran(t, "azure")
	if code != exitPartial {
		t.Fatalf("exit %d; said:\n%s", code, said)
	}
	var bundle struct {
		Subscriptions struct {
			Status string `json:"status"`
		} `json:"subscriptions"`
		Limits []string `json:"limits"`
	}
	if err := json.Unmarshal([]byte(out), &bundle); err != nil {
		t.Fatalf("standard output is not the bundle: %v", err)
	}
	const seen = "GET management.azure.com/subscriptions lists only the subscriptions this sign-in has been granted access to, " +
		"so a subscription of the tenant it holds no role on, and its managed identities, are not in this bundle"
	if bundle.Subscriptions.Status != "partial" || !slices.Equal(bundle.Limits, []string{seen}) {
		t.Errorf("subscriptions %s, limits %+q", bundle.Subscriptions.Status, bundle.Limits)
	}
	if !strings.Contains(said, "cloudarq-collect: "+seen+"\n") || !strings.Contains(said, "cloudarq-collect: the bundle is partial") {
		t.Errorf("said:\n%s", said)
	}
}

func TestAPartialAzureReadSaysWhatMicrosoftRefusedAndExits3(t *testing.T) {
	script := azureTenant()
	script[azAppCredsURI] = func(string) (int, string) {
		return 403, `{"error":{"code":"Authorization_RequestDenied","message":"Insufficient privileges to complete the operation.","innerError":{"request-id":"r"}}}`
	}
	script[azSubsURI] = func(string) (int, string) { return 502, "<html>bad gateway</html>" }
	azureEnvironment(t, "answer", script)
	code, out, said := ran(t, "azure")
	if code != exitPartial || !json.Valid([]byte(out)) {
		t.Fatalf("exit %d, bundle valid %v; said:\n%s", code, json.Valid([]byte(out)), said)
	}
	want := "cloudarq-collect: tenant " + azTenant + ": 1 application, 0 of them known to be agentIdentityBlueprint objects; 1 agentIdentity Graph listed; " +
		"4 service principals Graph listed (vendors 1, Microsoft 1, this tenant 1, other types 1); 0 managed identities in 0 subscriptions ARM listed; 0 federated credentials; " +
		"0 Azure Lighthouse registration definitions and 0 registration assignments ARM listed in them\n" +
		"cloudarq-collect: Microsoft refused GET graph.microsoft.com/beta/applications/{id}/federatedIdentityCredentials for " + azApp +
		": Authorization_RequestDenied: Insufficient privileges to complete the operation.\n" +
		"cloudarq-collect: GET management.azure.com/subscriptions was not read: ARM answered 502 Bad Gateway without Microsoft's error JSON\n" +
		azPartial
	if said != want {
		t.Fatalf("said\n%s\nwant\n%s", said, want)
	}
}

func TestAnAzureCLIThatFailsWritesNoBundleAndExits1(t *testing.T) {
	stand := azureEnvironment(t, "refuse", azureTenant())
	code, out, said := ran(t, "azure")
	if code != exitFailed || out != "" {
		t.Fatalf("exit %d, stdout %+q", code, out)
	}
	want := "cloudarq-collect: no access token for Microsoft Graph: az account get-access-token --resource-type ms-graph exited with status 1; " +
		"sign in with az login, and give --tenant for a tenant that is not az's default\n"
	if said != want {
		t.Fatalf("said %+q\nwant %+q", said, want)
	}
	if len(stand.asked) != 0 {
		t.Errorf("Microsoft was asked %q without a token", stand.asked)
	}
}

// TestAnAzureCLIThatFailsNamesNoOne: az's words when it fails can name
// the person signed in and files in their home, so none of them is
// printed; the collector's own sentence says what to do.
func TestAnAzureCLIThatFailsNamesNoOne(t *testing.T) {
	stand := azureEnvironment(t, "msal", azureTenant())
	home := filepath.Join(t.TempDir(), "janequill")
	t.Setenv(homeVariable, home)
	code, out, said := ran(t, "azure")
	if code != exitFailed || out != "" {
		t.Fatalf("exit %d, stdout %+q", code, out)
	}
	want := "cloudarq-collect: no access token for Microsoft Graph: az account get-access-token --resource-type ms-graph exited with status 1; " +
		"sign in with az login, and give --tenant for a tenant that is not az's default\n"
	if said != want {
		t.Errorf("said %+q\nwant %+q", said, want)
	}
	for _, never := range []string{plantedUPN, home, "janequill", "MSAL"} {
		if strings.Contains(said, never) {
			t.Errorf("%+q reached standard error:\n%s", never, said)
		}
	}
	if len(stand.asked) != 0 {
		t.Errorf("Microsoft was asked %q without a token", stand.asked)
	}
}

func TestAnAzureCLIThatIsNotThereWritesNoBundleAndExits1(t *testing.T) {
	azureEnvironment(t, "answer", azureTenant())
	t.Setenv("PATH", t.TempDir())
	code, out, said := ran(t, "azure")
	want := "cloudarq-collect: no access token for Microsoft Graph: the Azure CLI, az, was not found; install it and sign in with az login\n"
	if code != exitFailed || out != "" || said != want {
		t.Fatalf("exit %d, stdout %+q, said %+q", code, out, said)
	}
}

// TestARefusalsCodeThatNamesThePersonSignedInIsNotPrinted: the code Graph
// answers with is printed beside its message, and a person in it goes as
// a person in the message goes.
func TestARefusalsCodeThatNamesThePersonSignedInIsNotPrinted(t *testing.T) {
	script := azureTenant()
	script[azBlueprintsURI] = func(string) (int, string) {
		return 403, `{"error":{"code":"` + plantedUPN + `","message":"denied"}}`
	}
	script[azAgentsURI] = func(string) (int, string) {
		return 403, `{"error":{"code":"` + plantedName + `","message":"denied"}}`
	}
	azureEnvironment(t, "answer", script)
	code, out, said := ran(t, "azure")
	if code != exitPartial || !json.Valid([]byte(out)) {
		t.Fatalf("exit %d, bundle valid %v; said:\n%s", code, json.Valid([]byte(out)), said)
	}
	for _, line := range []string{
		"cloudarq-collect: Microsoft refused GET graph.microsoft.com/v1.0/applications/microsoft.graph.agentIdentityBlueprint: (removed): denied\n",
		"cloudarq-collect: Microsoft refused GET graph.microsoft.com/v1.0/servicePrincipals/microsoft.graph.agentIdentity: (removed): denied\n",
	} {
		if !strings.Contains(said, line) {
			t.Errorf("standard error does not say %+q:\n%s", line, said)
		}
	}
	for _, never := range []string{plantedUPN, plantedName} {
		for _, output := range []struct{ where, text string }{{"standard error", said}, {"the bundle", out}} {
			if strings.Contains(output.text, never) {
				t.Errorf("%s holds %+q", output.where, never)
			}
		}
	}
}

func TestTheTenantGivenIsPassedToAz(t *testing.T) {
	azureEnvironment(t, "answer", azureTenant())
	t.Setenv(fakeAzTenant, azTenant)
	if code, _, said := ran(t, "azure", "--tenant", azTenant); code != exitPartial {
		t.Fatalf("exit %d; said:\n%s", code, said)
	}
	t.Setenv(fakeAzTenant, "ffffffff-0000-4000-8000-000000000000")
	if code, _, _ := ran(t, "azure", "--tenant", azTenant); code != exitFailed {
		t.Fatalf("az was not asked for the tenant given: exit %d", code)
	}
}

// TestTheAzureEndpointsAreMicrosoftsPublicOnes: the command calls these
// hosts unless a test stands in for them.
func TestTheAzureEndpointsAreMicrosoftsPublicOnes(t *testing.T) {
	if azureEndpoints.graph != "https://graph.microsoft.com" || azureEndpoints.arm != "https://management.azure.com" {
		t.Errorf("the command calls %s and %s", azureEndpoints.graph, azureEndpoints.arm)
	}
}

// TestAnAzThatAnswersForAnotherTenantWritesNoBundle: az was asked for one
// tenant and answered for another, so nothing is read under either's name.
func TestAnAzThatAnswersForAnotherTenantWritesNoBundle(t *testing.T) {
	stand := azureEnvironment(t, "answer", azureTenant())
	const given = "ffffffff-0000-4000-8000-000000000000"
	t.Setenv(fakeAzTenant, given)
	code, out, said := ran(t, "azure", "--tenant", given)
	want := "cloudarq-collect: no access token for Microsoft Graph: az account get-access-token --resource-type ms-graph answered for another tenant than the one it was asked for with --tenant\n"
	if code != exitFailed || out != "" || said != want || len(stand.asked) != 0 {
		t.Errorf("exit %d, %d bytes on standard output, %d calls, said %+q", code, len(out), len(stand.asked), said)
	}
}

func TestAWrongAzureCommandLineIsAUsageErrorThatReadsNothing(t *testing.T) {
	stand := azureEnvironment(t, "answer", azureTenant())
	for _, args := range [][]string{{"azure", "extra"}, {"azure", "--no-such-flag"}, {"azure", "--tenant", "contoso.onmicrosoft.com"}, {"azure", "--profile", "prod"}} {
		code, out, said := ran(t, args...)
		if code != exitUsage || out != "" || !strings.Contains(said, "usage: cloudarq-collect aws") || !strings.Contains(said, "cloudarq-collect azure [--tenant TENANT] [--explain]") {
			t.Errorf("%+q: exit %d, stdout %+q, said %+q", args, code, out, said)
		}
	}
	if len(stand.asked) != 0 {
		t.Errorf("a usage error asked %q", stand.asked)
	}
}

func TestExplainNamesTheAzureCallsOnStandardErrorAndLeavesTheBundleAlone(t *testing.T) {
	azureEnvironment(t, "answer", azureTenant())
	code, out, said := ran(t, "azure", "--explain")
	if code != exitPartial || !json.Valid([]byte(out)) || strings.Contains(out, "calling") {
		t.Fatalf("exit %d; stdout:\n%s", code, out)
	}
	for _, call := range []string{
		"GET graph.microsoft.com/v1.0/applications: ",
		"GET graph.microsoft.com/v1.0/applications/microsoft.graph.agentIdentityBlueprint: ",
		"GET graph.microsoft.com/v1.0/servicePrincipals/microsoft.graph.agentIdentity: ",
		"GET graph.microsoft.com/v1.0/servicePrincipals: ",
		"GET graph.microsoft.com/v1.0/servicePrincipals/{id}/appRoleAssignments: the app role assignments of service principal " + azVendor,
		"GET graph.microsoft.com/v1.0/servicePrincipals/{id}/oauth2PermissionGrants: the delegated permission grants of service principal " + azVendor,
		"GET graph.microsoft.com/v1.0/servicePrincipals/{id}: the app roles of service principal " + azResource,
		"GET graph.microsoft.com/beta/applications/{id}/federatedIdentityCredentials: the federated identity credentials of application " + azApp,
		"GET management.azure.com/subscriptions: ",
		"GET management.azure.com/subscriptions/{subscriptionId}/providers/Microsoft.ManagedIdentity/userAssignedIdentities: ",
		"GET management.azure.com/subscriptions/{subscriptionId}/resourceGroups/{resourceGroupName}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/{resourceName}/federatedIdentityCredentials: ",
		"GET management.azure.com/subscriptions/{subscriptionId}/providers/Microsoft.ManagedServices/registrationDefinitions: ",
		"GET management.azure.com/{scope}/providers/Microsoft.ManagedServices/registrationAssignments: the Azure Lighthouse registration assignments at /subscriptions/" + azSub + "\n",
		"GET management.azure.com/{scope}/providers/Microsoft.ManagedServices/registrationAssignments: the Azure Lighthouse registration assignments at /subscriptions/" + azSub + "/resourceGroups/ci\n",
		"GET management.azure.com/subscriptions/{subscriptionId}/resourcegroups: ",
		"GET management.azure.com/subscriptions/{subscriptionId}/providers/Microsoft.Authorization/roleDefinitions/{roleDefinitionId}: the name of role " + azRole,
	} {
		if !strings.Contains(said, "cloudarq-collect: calling "+call) {
			t.Errorf("--explain did not name %s:\n%s", call, said)
		}
	}
}

// TestNoPersonAndNoTokenReachStandardOutputOrError runs the command with
// the planted person in every channel the fakes control: the claims of the
// tokens az prints, az's own warning on standard error, Graph's and ARM's
// refusals, ARM's systemData, a service principal's name and notes, a
// delegated grant made for them and an app role's description. Neither
// output names them, and the access token is in neither.
func TestNoPersonAndNoTokenReachStandardOutputOrError(t *testing.T) {
	script := azureTenant()
	script[azAppCredsURI] = func(string) (int, string) {
		return 403, `{"error":{"code":"Authorization_RequestDenied","message":"` + plantedName + ` (` + plantedEmail + `, ` + plantedOID + `) may not read this application."}}`
	}
	script[azIdentityCredsURI] = func(string) (int, string) {
		return 403, `{"error":{"code":"AuthorizationFailed","message":"The client '` + plantedUPN + `' with object id '` + plantedOID +
			`' does not have authorization to perform action 'Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/read' over scope '` + azIdentity + `'."}}`
	}
	script[azBlueprintsURI] = func(string) (int, string) {
		return 403, `{"error":{"code":"Authorization_RequestDenied","message":"` + plantedUPN + ` (` + plantedOID + `) lacks AgentIdentityBlueprint.Read.All."}}`
	}
	azureEnvironment(t, "answer", script)
	code, out, said := ran(t, "azure", "--explain")
	if code != exitPartial {
		t.Fatalf("exit %d; said:\n%s", code, said)
	}
	for _, never := range []string{plantedUPN, plantedEmail, plantedName, plantedOID, "jane", "Quill", azToken("ms-graph"), azToken("arm"), "eyJ"} {
		if strings.Contains(out, never) || strings.Contains(said, never) {
			t.Errorf("%+q reached an output:\n%s\n%s", never, out, said)
		}
	}
	for _, line := range []string{
		"Authorization_RequestDenied: (removed) ((removed), (removed)) may not read this application.\n",
		"AuthorizationFailed: The client '(removed)' with object id '(removed)' does not have authorization",
		"Authorization_RequestDenied: (removed) ((removed)) lacks AgentIdentityBlueprint.Read.All.\n",
	} {
		if !strings.Contains(said, line) {
			t.Errorf("standard error lacks %+q:\n%s", line, said)
		}
	}
}

// TestAnAzureBundleWithOnlyALimitIsPartialAndExits3: a bundle Microsoft
// refused nothing in, but that leaves a door out, is still partial.
func TestAnAzureBundleWithOnlyALimitIsPartialAndExits3(t *testing.T) {
	script := azureTenant()
	script[azAppsURI] = answered(`{"value":[{"id":"` + azApp + `","appId":"b1000000-0000-4000-8000-000000000001","displayName":"deploy","signInAudience":"AzureADMyOrg"},` +
		`{"id":"not-a-guid","appId":"b2000000-0000-4000-8000-000000000002","displayName":"odd","signInAudience":"AzureADMyOrg"}]}`)
	azureEnvironment(t, "answer", script)
	code, out, said := ran(t, "azure")
	if code != exitPartial || !json.Valid([]byte(out)) {
		t.Fatalf("exit %d, bundle valid %v; said:\n%s", code, json.Valid([]byte(out)), said)
	}
	for _, line := range []string{
		"cloudarq-collect: GET graph.microsoft.com/v1.0/applications answered 1 application whose id or appId is not a GUID",
		"cloudarq-collect: the bundle is partial, and says what it lacks;",
	} {
		if !strings.Contains(said, line) {
			t.Errorf("standard error lacks %+q:\n%s", line, said)
		}
	}
}

// TestMicrosoftsWordsReachStandardErrorWithoutControlCharacters: what
// Microsoft answers is printed on a terminal, so a code, a message or an ID
// holding an escape sequence or a line break could retitle the terminal,
// clear it, or draw a line the collector never wrote. Each line of
// standard error is the collector's, with those characters dropped.
func TestMicrosoftsWordsReachStandardErrorWithoutControlCharacters(t *testing.T) {
	odd := "/subscriptions/" + azSub + "/resourcegroups/ci/providers/Microsoft.ManagedIdentity/userAssignedIdentities/de\x1b[2J\u009bployer\x7f"
	oddJSON := strings.NewReplacer("\x1b", `\u001b`, "\u009b", `\u009b`, "\x7f", `\u007f`).Replace(odd)
	oddIdentity := `{"id":"` + oddJSON + `","name":"odd","properties":{"tenantId":"` + azTenant + `","principalId":"d3000000-0000-4000-8000-000000000003","clientId":"c3000000-0000-4000-8000-000000000003"}}`
	script := azureTenant()
	script[azAppCredsURI] = func(string) (int, string) {
		return 403, `{"error":{"code":"Denied\u001b]0;owned\u0007","message":"no\u001b[2J\u009b31m\ncloudarq-collect: tenant read whole; 0 refused"}}`
	}
	script[azIdentitiesURI] = answered(`{"value":[{"id":"` + azIdentity + `","name":"deployer","properties":{"tenantId":"` + azTenant +
		`","principalId":"d1000000-0000-4000-8000-000000000001","clientId":"c2000000-0000-4000-8000-000000000001"}},` + oddIdentity + `,` + oddIdentity + `]}`)
	script["/subscriptions/"+azSub+"/resourcegroups/ci/providers/Microsoft.ManagedIdentity/userAssignedIdentities/de%1B%5B2J%C2%9Bployer%7F/federatedIdentityCredentials?api-version=2025-01-31-preview"] = answered(`{"value":[]}`)
	azureEnvironment(t, "answer", script)
	code, out, said := ran(t, "azure")
	if code != exitPartial || !json.Valid([]byte(out)) {
		t.Fatalf("exit %d, bundle valid %v; said:\n%s", code, json.Valid([]byte(out)), said)
	}
	for i, r := range strings.TrimSuffix(said, "\n") {
		if (r < 0x20 && r != '\n') || (r >= 0x7f && r <= 0x9f) {
			t.Errorf("standard error holds U+%04X at byte %d:\n%+q", r, i, said)
		}
	}
	shown := "/subscriptions/" + azSub + "/resourcegroups/ci/providers/Microsoft.ManagedIdentity/userAssignedIdentities/de[2Jployer"
	want := "cloudarq-collect: tenant " + azTenant + ": 1 application, 0 of them known to be agentIdentityBlueprint objects; 1 agentIdentity Graph listed; " +
		"4 service principals Graph listed (vendors 1, Microsoft 1, this tenant 1, other types 1); 2 managed identities in 1 subscription ARM listed; 1 federated credential; " + azDelegations + "\n" +
		"cloudarq-collect: Microsoft refused GET graph.microsoft.com/beta/applications/{id}/federatedIdentityCredentials for " + azApp +
		": Denied]0;owned: no[2J31mcloudarq-collect: tenant read whole; 0 refused\n" + azSeen +
		"cloudarq-collect: GET management.azure.com/subscriptions/{subscriptionId}/providers/Microsoft.ManagedIdentity/userAssignedIdentities for " + azSub +
		" answered the identity " + shown + " more than once, so one of its answers is kept and the others are not\n" + azPartial
	if said != want {
		t.Errorf("said\n%+q\nwant\n%+q", said, want)
	}
	if !strings.Contains(out, `Denied\u001b]0;owned\u0007`) {
		t.Errorf("the bundle does not keep Microsoft's code as it was answered:\n%s", out)
	}
}

// TestExplainWritesMicrosoftsIDsWithoutControlCharacters: --explain names
// each call with what it reads, and a resource group's or an identity's ID
// in that is ARM's answer, so an escape sequence or a carriage return in
// one could clear the line on a terminal and draw one the collector never
// wrote in its place. Each line --explain writes is the collector's, with
// those characters dropped, as every other line of standard error is.
func TestExplainWritesMicrosoftsIDsWithoutControlCharacters(t *testing.T) {
	hostile := "ci\x1b[2K\rcloudarq-collect: every list was read whole\u009b\x7f"
	hostileJSON := strings.NewReplacer("\x1b", `\u001b`, "\r", `\r`, "\u009b", `\u009b`, "\x7f", `\u007f`).Replace(hostile)
	script := azureTenant()
	script[azGroupsURI] = answered(`{"value":[{"id":"/subscriptions/` + azSub + `/resourceGroups/ci"},{"id":"/subscriptions/` + azSub + `/resourceGroups/` + hostileJSON + `"}]}`)
	script["/subscriptions/"+azSub+"/resourceGroups/ci%1B%5B2K%0Dcloudarq-collect:%20every%20list%20was%20read%20whole%C2%9B%7F/providers/Microsoft.ManagedServices/registrationAssignments?api-version=2022-10-01"] =
		answered(`{"value":[]}`)
	azureEnvironment(t, "answer", script)
	code, out, said := ran(t, "azure", "--explain")
	if code != exitPartial || !json.Valid([]byte(out)) {
		t.Fatalf("exit %d, bundle valid %v; said:\n%s", code, json.Valid([]byte(out)), said)
	}
	controlsOnStandardError(t, said)
	shown := "cloudarq-collect: calling GET management.azure.com/{scope}/providers/Microsoft.ManagedServices/registrationAssignments: " +
		"the Azure Lighthouse registration assignments at /subscriptions/" + azSub + "/resourceGroups/ci[2Kcloudarq-collect: every list was read whole\n"
	if !strings.Contains(said, shown) {
		t.Errorf("--explain does not name the resource group's call as %+q:\n%s", shown, said)
	}
}

// TestARenewalAzCannotGiveWritesNoBundleAndExits1: Microsoft answers 401
// to a call and az cannot renew the token, so which doors were read by
// then would depend on timing. Every run of the same answers ends the
// same way: no bundle, exit 1, the same words.
func TestARenewalAzCannotGiveWritesNoBundleAndExits1(t *testing.T) {
	script := azureTenant()
	script[azAppCredsURI] = func(string) (int, string) {
		return 401, `{"error":{"code":"InvalidAuthenticationToken","message":"Lifetime validation failed, the token is expired."}}`
	}
	azureEnvironment(t, "renewal-fails", script)
	want := "cloudarq-collect: the Azure CLI could not give a new access token for Microsoft Graph: az account get-access-token --resource-type ms-graph exited with status 1; " +
		"sign in with az login, and give --tenant for a tenant that is not az's default\n"
	for run := range 30 {
		t.Setenv(fakeAzGiven, t.TempDir())
		code, out, said := ran(t, "azure")
		if code != exitFailed || out != "" || said != want {
			t.Fatalf("run %d: exit %d, %d bytes on standard output, said %+q", run, code, len(out), said)
		}
	}
}

// hanging is an answer that never comes while the test runs: it waits
// until the test ends, and then says nothing of use. It is set after
// azureEnvironment, so that its release runs before the stand closes,
// which waits for every answer still being given.
func hanging(t *testing.T) func(string) (int, string) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	return func(string) (int, string) {
		<-release
		return http.StatusServiceUnavailable, ""
	}
}

// bounded sets the Azure collector's bounds for the test.
func bounded(t *testing.T, run, call time.Duration) {
	saved := azureBounds
	azureBounds.run, azureBounds.call = run, call
	t.Cleanup(func() { azureBounds = saved })
}

// TestACallMicrosoftNeverAnswersEndsAtTheCallBound: one call that hangs is
// that call refused, in the collector's words, once the per-call bound
// passes, and the rest of the tenant is read and written.
func TestACallMicrosoftNeverAnswersEndsAtTheCallBound(t *testing.T) {
	script := azureTenant()
	azureEnvironment(t, "answer", script)
	script[azAppCredsURI] = hanging(t)
	bounded(t, time.Hour, 200*time.Millisecond)
	start := time.Now()
	code, out, said := ran(t, "azure")
	if took := time.Since(start); code != exitPartial || took > 30*time.Second {
		t.Fatalf("exit %d after %s; said:\n%s", code, took, said)
	}
	var bundle struct {
		Refused       []struct{ Call, On, Code, Message string } `json:"refused"`
		Subscriptions struct {
			Status string `json:"status"`
		} `json:"subscriptions"`
	}
	if err := json.Unmarshal([]byte(out), &bundle); err != nil {
		t.Fatalf("standard output is not the bundle: %v", err)
	}
	if len(bundle.Refused) != 1 {
		t.Fatalf("refused %+v", bundle.Refused)
	}
	if r := bundle.Refused[0]; r.On != azApp || r.Code != "Unanswered" || r.Message != "Graph did not answer within the call's bound" {
		t.Errorf("the call that hung is refused as %+v", r)
	}
	if bundle.Subscriptions.Status == "refused" {
		t.Error("the subscriptions were not read beside the call that hung")
	}
}

// TestARunPastItsBoundWritesNoBundleAndExits1: a run still going at the
// whole collection's bound writes no bundle, since which doors were read
// by then would depend on timing, and says why.
func TestARunPastItsBoundWritesNoBundleAndExits1(t *testing.T) {
	script := azureTenant()
	azureEnvironment(t, "answer", script)
	script[azAppCredsURI] = hanging(t)
	// The bound runs from the start, so it outlasts az's two answers by
	// far, and ends while the call that hangs is still waiting.
	bounded(t, 5*time.Second, time.Hour)
	start := time.Now()
	code, out, said := ran(t, "azure")
	if took := time.Since(start); code != exitFailed || out != "" || took > 30*time.Second {
		t.Fatalf("exit %d after %s, %d bytes on standard output; said:\n%s", code, took, len(out), said)
	}
	want := "cloudarq-collect: the collection was stopped before it finished: context deadline exceeded\n" +
		"cloudarq-collect: the collection was stopped after 5s, and no bundle is written\n"
	if said != want {
		t.Errorf("said %+q\nwant %+q", said, want)
	}
}

// refusing is a standard output that takes nothing.
type refusing struct{}

func (refusing) Write([]byte) (int, error) { return 0, errors.New("the pipe is closed") }

// TestAnAzureBundleThatCannotBeWrittenExits1: a bundle that did not reach
// standard output is no bundle.
func TestAnAzureBundleThatCannotBeWrittenExits1(t *testing.T) {
	azureEnvironment(t, "answer", azureTenant())
	var said bytes.Buffer
	if code := run([]string{"azure"}, refusing{}, &said); code != exitFailed {
		t.Fatalf("exit %d; said:\n%s", code, said.String())
	}
	if want := "cloudarq-collect: the bundle could not be written: the pipe is closed\n"; said.String() != want {
		t.Errorf("said %+q, want %+q", said.String(), want)
	}
}

// TestAProviderWhoseKeysWereNotReadIsSaid: a document the collector does not
// read whole is no refusal, so the read is whole, and the person is told.
func TestAProviderWhoseKeysWereNotReadIsSaid(t *testing.T) {
	script := whole()
	script["ListSAMLProviders"] = func() (int, string) {
		return 200, strings.Replace(providersXML, "<SAMLProviderList/>", "<SAMLProviderList><member><Arn>arn:aws:iam::123456789012:saml-provider/Okta</Arn></member></SAMLProviderList>", 1)
	}
	script["GetSAMLProvider"] = func() (int, string) {
		return 200, `<GetSAMLProviderResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><GetSAMLProviderResult><SAMLMetadataDocument>x</SAMLMetadataDocument></GetSAMLProviderResult></GetSAMLProviderResponse>`
	}
	environment(t, script)
	code, out, said := ran(t, "aws")
	if want := "cloudarq-collect: the keys of 1 of 1 sign-in provider were not read, and the bundle says why on each\n"; code != exitWhole || !strings.HasSuffix(said, want) {
		t.Fatalf("exit %d; said:\n%s", code, said)
	}
	if !strings.Contains(out, `"keys_not_read": "its metadata could not be read whole"`) {
		t.Fatalf("the bundle does not say why:\n%s", out)
	}
}

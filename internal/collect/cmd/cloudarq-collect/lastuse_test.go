package main

import (
	"bytes"
	"encoding/json"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The use of each role, on the command line: --last-use asks
// iam:GetRole of each role listed and writes its RoleLastUsed beside it,
// and runs the service last-accessed job for each and writes its services
// beside it; without it nothing more is asked than before.

const gotRoleXML = `<GetRoleResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><GetRoleResult><Role>` +
	`<Path>/</Path><AssumeRolePolicyDocument>%7B%22Version%22%3A%222012-10-17%22%7D</AssumeRolePolicyDocument><RoleId>AROAEXAMPLE</RoleId>` +
	`<RoleName>deploy</RoleName><Arn>arn:aws:iam::123456789012:role/deploy</Arn><CreateDate>2024-01-02T03:04:05Z</CreateDate>` +
	`<RoleLastUsed><LastUsedDate>2026-09-29T18:00:00Z</LastUsedDate><Region>eu-west-1</Region></RoleLastUsed>` +
	`</Role></GetRoleResult></GetRoleResponse>`

const generatedXML = `<GenerateServiceLastAccessedDetailsResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/">` +
	`<GenerateServiceLastAccessedDetailsResult><JobId>job-deploy</JobId></GenerateServiceLastAccessedDetailsResult>` +
	`</GenerateServiceLastAccessedDetailsResponse>`

const detailsXML = `<GetServiceLastAccessedDetailsResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><GetServiceLastAccessedDetailsResult>` +
	`<JobStatus>COMPLETED</JobStatus><JobType>SERVICE_LEVEL</JobType><JobCreationDate>2026-10-02T18:00:01Z</JobCreationDate>` +
	`<JobCompletionDate>2026-10-02T18:00:09Z</JobCompletionDate><IsTruncated>false</IsTruncated><ServicesLastAccessed>` +
	`<member><ServiceName>Amazon S3</ServiceName><ServiceNamespace>s3</ServiceNamespace><LastAuthenticated>2026-09-29T18:00:00Z</LastAuthenticated>` +
	`<LastAuthenticatedEntity>arn:aws:iam::123456789012:role/deploy</LastAuthenticatedEntity>` +
	`<LastAuthenticatedRegion>eu-west-1</LastAuthenticatedRegion><TotalAuthenticatedEntities>1</TotalAuthenticatedEntities></member>` +
	`</ServicesLastAccessed></GetServiceLastAccessedDetailsResult></GetServiceLastAccessedDetailsResponse>`

// lastUseScript is a whole read whose GetRole and last-accessed job answer.
func lastUseScript() answers {
	script := whole()
	script["GetRole"] = func() (int, string) { return 200, gotRoleXML }
	script["GenerateServiceLastAccessedDetails"] = func() (int, string) { return 200, generatedXML }
	script["GetServiceLastAccessedDetails"] = func() (int, string) { return 200, detailsXML }
	return script
}

// That the account's Regions are not asked for makes no read partial: it is
// no refusal and no limit, since it says nothing of who can get in.
func TestLastUseWritesEachRolesRoleLastUsed(t *testing.T) {
	environment(t, lastUseScript())
	code, out, said := ran(t, "aws", "--last-use")
	if code != exitWhole {
		t.Fatalf("exit %d; said:\n%s", code, said)
	}
	var bundle struct {
		Pages []struct {
			Roles []map[string]any `json:"Roles"`
		} `json:"pages"`
		Regions json.RawMessage   `json:"regions"`
		Refused []json.RawMessage `json:"refused"`
		Limits  []string          `json:"limits"`
	}
	if err := json.Unmarshal([]byte(out), &bundle); err != nil {
		t.Fatalf("standard output is not one JSON document: %v\n%s", err, out)
	}
	if bundle.Regions != nil || len(bundle.Refused) != 0 || len(bundle.Limits) != 0 || strings.Contains(said, "partial") || strings.Contains(said, "not read") || strings.Contains(out, "not_read") {
		t.Fatalf("regions %s, refused %s, limits %+q; said:\n%s", bundle.Regions, bundle.Refused, bundle.Limits, said)
	}
	used, ok := bundle.Pages[0].Roles[0]["RoleLastUsed"].(map[string]any)
	if !ok || used["LastUsedDate"] != "2026-09-29T18:00:00Z" || used["Region"] != "eu-west-1" {
		t.Fatalf("the role's RoleLastUsed is %v:\n%s", bundle.Pages[0].Roles[0]["RoleLastUsed"], out)
	}
	details, ok := bundle.Pages[0].Roles[0]["ServiceLastAccessedDetails"].(map[string]any)
	services, _ := details["ServicesLastAccessed"].([]any)
	if !ok || len(services) != 1 || services[0].(map[string]any)["ServiceNamespace"] != "s3" ||
		services[0].(map[string]any)["LastAuthenticated"] != "2026-09-29T18:00:00Z" {
		t.Fatalf("the role's services are %v:\n%s", bundle.Pages[0].Roles[0]["ServiceLastAccessedDetails"], out)
	}
}

// GetRole refused under --last-use is a partial read, and the line that
// says what a whole read needs names iam:GetRole and the job's two calls
// too.
func TestLastUseRefusedIsAPartialReadThatNamesGetRole(t *testing.T) {
	script := lastUseScript()
	script["GetRole"] = func() (int, string) {
		return refused("AccessDenied", "User: arn:aws:iam::123456789012:user/reader is not authorized to perform: iam:GetRole")
	}
	environment(t, script)
	code, out, said := ran(t, "aws", "--last-use")
	if code != exitPartial {
		t.Fatalf("exit %d; said:\n%s", code, said)
	}
	if strings.Contains(out, "RoleLastUsed") {
		t.Fatalf("a refused GetRole wrote a RoleLastUsed:\n%s", out)
	}
	if !strings.Contains(said, "a whole read needs iam:ListRoles, iam:ListAccountAliases, iam:ListSAMLProviders, iam:GetSAMLProvider, organizations:DescribeOrganization and, with --last-use, iam:GetRole, iam:GenerateServiceLastAccessedDetails and iam:GetServiceLastAccessedDetails\n") {
		t.Fatalf("said:\n%s", said)
	}
}

// Every call of last use refused is a partial read, exit 3, for the refusals
// alone: no limit is written, each role says why both were not read, and
// standard error counts the roles.
func TestEveryLastUseCallRefusedLeavesTheLimitsEmpty(t *testing.T) {
	script := lastUseScript()
	for _, call := range []string{"GetRole", "GenerateServiceLastAccessedDetails"} {
		script[call] = func() (int, string) { return refused("AccessDenied", "not authorized") }
	}
	environment(t, script)
	code, out, said := ran(t, "aws", "--last-use")
	refusals, limits, role := lastUseOf(t, out)
	if code != exitPartial || limits != 0 || refusals != 2 {
		t.Errorf("exit %d, %d refusals, %d limits; said:\n%s", code, refusals, limits, said)
	}
	if role["last_use_not_read"] != "AWS refused iam:GetRole with the code AccessDenied" ||
		role["services_not_read"] != "AWS refused iam:GenerateServiceLastAccessedDetails with the code AccessDenied" {
		t.Errorf("the role says %v and %v", role["last_use_not_read"], role["services_not_read"])
	}
	if !strings.Contains(said, lastUseCounted+servicesCounted+"cloudarq-collect: the bundle is partial") {
		t.Errorf("said:\n%s", said)
	}
}

const (
	lastUseCounted  = "cloudarq-collect: the last use of 1 of 1 role was not read, and the bundle says why on each\n"
	servicesCounted = "cloudarq-collect: which services were used was not read for 1 of 1 role, and the bundle says why on each\n"
)

// lastUseOf is how many refusals and limits a written bundle holds, and its
// first role.
func lastUseOf(t *testing.T, out string) (refusals, limits int, role map[string]any) {
	t.Helper()
	var bundle struct {
		Pages []struct {
			Roles []map[string]any `json:"Roles"`
		} `json:"pages"`
		Refused []any `json:"refused"`
		Limits  []any `json:"limits"`
	}
	if err := json.Unmarshal([]byte(out), &bundle); err != nil {
		t.Fatalf("standard output is not one JSON document: %v\n%s", err, out)
	}
	return len(bundle.Refused), len(bundle.Limits), bundle.Pages[0].Roles[0]
}

// What AWS did not refuse makes no read partial: a role deleted since it was
// listed, or one whose job failed, is said on the role and counted on standard
// error, and the run exits 0.
func TestALastUseNotReadAndNotRefusedIsAWholeRead(t *testing.T) {
	for _, c := range []struct {
		name, call        string
		answer            func() (int, string)
		lastUse, services any
		counted           string
	}{
		{"the role deleted", "GetRole", func() (int, string) {
			_, body := refused("NoSuchEntity", "The role cannot be found.")
			return 404, body
		}, "IAM no longer held this role when iam:GetRole was asked of it", "iam:GetRole did not answer the role listed, so what its last-accessed job answered is not kept", lastUseCounted + servicesCounted},
		{"its job failed", "GetServiceLastAccessedDetails", func() (int, string) {
			return 200, strings.Replace(detailsXML, "COMPLETED", "FAILED", 1)
		}, nil, "its last-accessed job failed, and AWS said no more", servicesCounted},
	} {
		script := lastUseScript()
		script[c.call] = c.answer
		environment(t, script)
		code, out, said := ran(t, "aws", "--last-use")
		refusals, limits, role := lastUseOf(t, out)
		if code != exitWhole || refusals != 0 || limits != 0 || strings.Contains(said, "partial") || !strings.HasSuffix(said, "\n"+c.counted) {
			t.Errorf("%s: exit %d, %d refusals, %d limits; said:\n%s", c.name, code, refusals, limits, said)
		}
		if role["last_use_not_read"] != c.lastUse || role["services_not_read"] != c.services {
			t.Errorf("%s: the role says %v and %v", c.name, role["last_use_not_read"], role["services_not_read"])
		}
	}
}

// A bundle that the lists of services take past what the engine reads is
// written without any of them, each role saying why, and the run says so and
// exits 0. Each role keeps its boundary, and its last use too, but for an old
// one that its list showed not to be the latest.
func TestABundleThatTheServicesMakeTooLargeIsWrittenWithoutThem(t *testing.T) {
	saved := mostBundle
	t.Cleanup(func() { mostBundle = saved })
	script := lastUseScript()
	services := detailsXML[strings.Index(detailsXML, "<member>"):strings.Index(detailsXML, "</ServicesLastAccessed>")]
	// An answer larger than net/http's 4 KB of buffer can be cut here: the SDK
	// closes a request's body once it is answered, and a server this near may
	// answer before the transport has read that body's end. Five services fit.
	var many strings.Builder
	for i := range 5 {
		many.WriteString(strings.ReplaceAll(strings.Replace(services, "<ServiceNamespace>s3<", "<ServiceNamespace>s"+strconv.Itoa(i)+"<", 1), "Amazon S3", "Amazon S"+strconv.Itoa(i)))
	}
	const tooLarge = "the services of every role would have made the bundle larger than the 64 MB cloudarq reads, so it holds none"
	at := func(days int) string { return time.Now().UTC().AddDate(0, 0, -days).Format(time.RFC3339) }
	for _, c := range []struct {
		name, last, service string // when GetRole, and the services, say it was used
		kept                bool
		services            string // why it has none
	}{
		{"the same use", "2026-09-29T18:00:00Z", "2026-09-29T18:00:00Z", true, tooLarge},
		{"a use GetRole did not record", "2020-01-02T03:04:05Z", "2026-09-29T18:00:00Z", false, tooLarge},
		{"a later use than one within the 90 days", at(20), at(10), true, tooLarge + ", and its last-accessed job recorded it used later than iam:GetRole answered"},
	} {
		script["GetRole"] = func() (int, string) {
			return 200, strings.NewReplacer("2026-09-29T18:00:00Z", c.last, `</CreateDate>`, `</CreateDate><PermissionsBoundary><PermissionsBoundaryType>Policy</PermissionsBoundaryType>`+
				`<PermissionsBoundaryArn>arn:aws:iam::aws:policy/ReadOnlyAccess</PermissionsBoundaryArn></PermissionsBoundary>`).Replace(gotRoleXML)
		}
		script["GetServiceLastAccessedDetails"] = func() (int, string) {
			return 200, strings.NewReplacer(services, strings.ReplaceAll(many.String(), "2026-09-29T18:00:00Z", c.service), "2026-10-02T18:00:01Z", at(0), "2026-10-02T18:00:09Z", at(0)).Replace(detailsXML)
		}
		environment(t, script)
		mostBundle = saved
		_, whole, _ := ran(t, "aws", "--last-use")
		_, _, want := lastUseOf(t, whole)
		if want["ServiceLastAccessedDetails"] == nil || want["PermissionsBoundary"] == nil || want["RoleLastUsed"] == nil {
			t.Fatalf("%s: within the bound the role lacks its services, its boundary or its last use: %v", c.name, want)
		}
		mostBundle = len(whole) - 100
		code, out, said := ran(t, "aws", "--last-use")
		if code != exitWhole || out == "" {
			t.Fatalf("%s: exit %d, %d bytes; said:\n%s", c.name, code, len(out), said)
		}
		refusals, limits, role := lastUseOf(t, out)
		if refusals != 0 || limits != 0 || role["ServiceLastAccessedDetails"] != nil || (role["RoleLastUsed"] != nil) != c.kept || (role["last_use_not_read"] == nil) != c.kept || role["AssumeRolePolicyDocument"] == nil ||
			role["services_not_read"] != c.services {
			t.Errorf("%s: %d refusals, %d limits, the role %v", c.name, refusals, limits, role)
		}
		delete(want, "ServiceLastAccessedDetails")
		want["services_not_read"] = c.services
		if !c.kept {
			delete(want, "RoleLastUsed")
			want["last_use_not_read"] = "its last-accessed job, which is not kept, recorded it used later than iam:GetRole answered"
		}
		if !reflect.DeepEqual(role, want) {
			t.Errorf("%s: the role is\n%v\nand beside the one written whole\n%v", c.name, role, want)
		}
		if n := strings.Count(said, "cloudarq-collect: with which services each role was used is not in the bundle, which would have been "); n != 1 || strings.Contains(said, "could not be written") {
			t.Errorf("%s: said %d times:\n%s", c.name, n, said)
		}
		// what is past the bound without them too is refused as before
		mostBundle = 400
		if code, out, said := ran(t, "aws", "--last-use"); code != exitFailed || out != "" || !strings.Contains(said, "cloudarq-collect: the bundle could not be written: it is ") || strings.Contains(said, "is not in the bundle") {
			t.Errorf("%s: past the bound without the services: exit %d, %d bytes; said:\n%s", c.name, code, len(out), said)
		}
	}
}

// So it is of a large account: 1,000 roles that each used
// 450 services, past the 64 MB with them and well within without.
func TestAThousandRolesThatUsedEveryServiceKeepTheirDoors(t *testing.T) {
	bundle := rolesThatUsed(t, 1000, 450)
	var out bytes.Buffer
	if err := bundle.Encode(upToTheMost{&out}); err == nil {
		t.Fatalf("1,000 roles that used 450 services each fit in %d bytes, so this tests nothing", out.Len())
	}
	out.Reset()
	bundle.WithoutServices()
	if err := bundle.Encode(upToTheMost{&out}); err != nil {
		t.Fatal(err)
	}
	for _, role := range bundle.Pages[0].Roles {
		if role.AssumeRolePolicyDocument == nil || role.RoleLastUsed == nil || role.ServiceLastAccessedDetails != nil || role.ServicesNotRead == "" {
			t.Fatalf("role %s without its services: %+v", role.RoleName, role)
		}
	}
	t.Logf("without their services they make %d bytes", out.Len())
}

// collectedAt is when a run says it read, the one thing two runs of one
// account differ in.
var collectedAt = regexp.MustCompile(`"collected_at": "[^"]*"`)

// Where the last uses take the bundle past the bound without the services too,
// what is written is the bundle of a run without --last-use, byte for byte but
// for the time of the read, with one line on standard error and then what that
// run says, and its exit code: whatever became of the calls of last use, and
// whatever was refused beside them.
func TestABundleThatTheLastUsesMakeTooLargeIsTheOneOfARunWithoutThem(t *testing.T) {
	savedMost, savedBounds := mostBundle, awsBounds
	t.Cleanup(func() { mostBundle, awsBounds = savedMost, savedBounds })
	awsBounds.lastUse = 3 * time.Second
	denied := func() (int, string) { return refused("AccessDenied", "not authorized") }
	gone := func() (int, string) {
		_, body := refused("NoSuchEntity", "The role cannot be found.")
		return 404, body
	}
	// each answer is of the role whose turn it is, in the order listed
	names := []string{"deploy", "build", "audit"}
	of := func(name, body string) string {
		return strings.NewReplacer("AROAEXAMPLE", "AROA"+strings.ToUpper(name), "role/deploy", "role/"+name, "<RoleName>deploy", "<RoleName>"+name, "job-deploy", "job-"+name).Replace(body)
	}
	three := func(script answers) {
		member := rolesXML[strings.Index(rolesXML, "<member>"):strings.Index(rolesXML, "</Roles>")]
		listed := ""
		for _, name := range names {
			listed += of(name, member)
		}
		script["ListRoles"] = func() (int, string) { return 200, strings.Replace(rolesXML, member, listed, 1) }
		for call, body := range map[string]string{"GetRole": gotRoleXML, "GenerateServiceLastAccessedDetails": generatedXML, "GetServiceLastAccessedDetails": detailsXML} {
			turn := 0
			script[call] = func() (int, string) {
				turn++
				return 200, of(names[(turn-1)%len(names)], body)
			}
		}
	}
	// from is call answered as before until the nth time, and by answer then
	from := func(script answers, call string, nth int, answer func() (int, string)) {
		before, asked := script[call], 0
		script[call] = func() (int, string) {
			if asked++; asked < nth {
				return before()
			}
			return answer()
		}
	}
	for _, c := range []struct {
		name   string
		script func(answers)
		exit   int
	}{
		{"one role", func(answers) {}, exitWhole},
		{"three roles", three, exitWhole},
		{"every call of last use refused", func(script answers) {
			three(script)
			script["GetRole"], script["GenerateServiceLastAccessedDetails"] = denied, denied
		}, exitWhole},
		{"the reads of the jobs refused", func(script answers) {
			three(script)
			script["GetServiceLastAccessedDetails"] = denied
		}, exitWhole},
		{"the roles gone, from the second on", func(script answers) {
			three(script)
			from(script, "GetRole", 2, gone)
			from(script, "GenerateServiceLastAccessedDetails", 3, gone)
		}, exitWhole},
		{"the time out as the second role is asked of GetRole", func(script answers) {
			three(script)
			from(script, "GetRole", 2, func() (int, string) { return hanging(t)("") })
		}, exitWhole},
		{"the time out as the second job is read", func(script answers) {
			three(script)
			from(script, "GetServiceLastAccessedDetails", 2, func() (int, string) { return hanging(t)("") })
		}, exitWhole},
		{"the alias refused as GetRole is", func(script answers) {
			three(script)
			script["ListAccountAliases"], script["GetRole"] = denied, denied
		}, exitPartial},
		{"a list of roles that is not whole", func(script answers) {
			three(script)
			_, body := script["ListRoles"]()
			script["ListRoles"] = func() (int, string) {
				return 200, strings.Replace(body, "<IsTruncated>false", "<IsTruncated>true", 1)
			}
		}, exitPartial},
	} {
		script := lastUseScript()
		c.script(script)
		environment(t, script)
		mostBundle = savedMost
		wantCode, want, wantSaid := ran(t, "aws")
		if wantCode != c.exit || want == "" || strings.Contains(want, "RoleLastUsed") {
			t.Fatalf("%s: without --last-use: exit %d, want %d; said:\n%s", c.name, wantCode, c.exit, wantSaid)
		}
		mostBundle = len(want) + 100
		code, out, said := ran(t, "aws", "--last-use")
		if code != wantCode {
			t.Errorf("%s: exit %d, want %d; said:\n%s", c.name, code, wantCode, said)
		}
		if collectedAt.ReplaceAllString(out, "") != collectedAt.ReplaceAllString(want, "") {
			t.Errorf("%s: the bundle is\n%s\nand of a run without --last-use\n%s", c.name, out, want)
		}
		line, rest, _ := strings.Cut(said, "\n")
		if !regexp.MustCompile(`^cloudarq-collect: nothing --last-use reads is in the bundle, which would have been \d+ bytes without the services too, and cloudarq reads at most `+strconv.Itoa(mostBundle)+` \(0 MB\)$`).MatchString(line) || rest != wantSaid {
			t.Errorf("%s: said:\n%s\nwant one line and then:\n%s", c.name, said, wantSaid)
		}
	}
}

// A run without --last-use has no services to leave out: past the bound it says
// the size of the bundle it read, and so does one with it where that bundle
// alone is past the bound.
func TestABundleTooLargeByItselfIsRefusedAtItsOwnSize(t *testing.T) {
	saved := mostBundle
	t.Cleanup(func() { mostBundle = saved })
	environment(t, lastUseScript())
	_, whole, _ := ran(t, "aws")
	mostBundle = len(whole) - 100
	for _, args := range [][]string{{"aws"}, {"aws", "--last-use"}} {
		code, out, said := ran(t, args...)
		size := regexp.MustCompile(`^cloudarq-collect: the bundle could not be written: it is (\d+) bytes, and cloudarq reads a bundle of at most \d+ \(0 MB\)\n$`).FindStringSubmatch(said)
		if code != exitFailed || out != "" || size == nil {
			t.Fatalf("%v: exit %d, %d bytes; said:\n%s", args, code, len(out), said)
		}
		// the time of a run is written with up to nine digits more than another's
		if n, err := strconv.Atoi(size[1]); err != nil || n < len(whole)-10 || n > len(whole)+10 {
			t.Errorf("%v: said to be %s bytes, and it is %d", args, size[1], len(whole))
		}
	}
}

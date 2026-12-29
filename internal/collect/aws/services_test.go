package aws

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
)

// Which services each role was used with: with LastUse, the
// collector also starts IAM's service last-accessed job for every role
// listed, reads each job's answer, and keeps it beside its role where GetRole,
// asked once the job was read, answers the role listed. The read role allows
// iam:GenerateServiceLastAccessedDetails on every role and
// iam:GetServiceLastAccessedDetails.

// generatedXML is GenerateServiceLastAccessedDetails's answer naming job.
func generatedXML(job string) (int, string) {
	return 200, `<GenerateServiceLastAccessedDetailsResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><GenerateServiceLastAccessedDetailsResult>` +
		`<JobId>` + job + `</JobId></GenerateServiceLastAccessedDetailsResult>` +
		`<ResponseMetadata><RequestId>r</RequestId></ResponseMetadata></GenerateServiceLastAccessedDetailsResponse>`
}

// detailsXML is GetServiceLastAccessedDetails's answer: the job's status,
// the XML inside its result after the status (the completion date, the
// services, the marker), and whether it is truncated.
func detailsXML(status, inside string, truncated bool) (int, string) {
	t := "false"
	if truncated {
		t = "true"
	}
	return 200, `<GetServiceLastAccessedDetailsResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><GetServiceLastAccessedDetailsResult>` +
		`<JobStatus>` + status + `</JobStatus><JobType>SERVICE_LEVEL</JobType><JobCreationDate>2026-10-02T18:00:01Z</JobCreationDate>` +
		inside + `<IsTruncated>` + t + `</IsTruncated></GetServiceLastAccessedDetailsResult>` +
		`<ResponseMetadata><RequestId>r</RequestId></ResponseMetadata></GetServiceLastAccessedDetailsResponse>`
}

// completedXML is a completed job's page listing services, with a marker for
// the next where it is truncated, as AWS answers one.
func completedXML(truncated bool, marker string, services ...string) (int, string) {
	inside := `<JobCompletionDate>2026-10-02T18:00:09Z</JobCompletionDate><ServicesLastAccessed>` + strings.Join(services, "") + `</ServicesLastAccessed>`
	if truncated && marker != "" {
		inside += `<Marker>` + marker + `</Marker>`
	}
	return detailsXML("COMPLETED", inside, truncated)
}

// serviceXML is one service the job of role a lists, used last at last in
// region (each left out where empty), as AWS lists a service the role's
// policies allow.
func serviceXML(namespace, name, last, region string) string {
	return serviceOfXML("a", namespace, name, last, region)
}

// serviceOfXML is serviceXML for the job of the role named role.
func serviceOfXML(role, namespace, name, last, region string) string {
	s := `<member><ServiceName>` + name + `</ServiceName><ServiceNamespace>` + namespace + `</ServiceNamespace>`
	if last != "" {
		s += `<LastAuthenticated>` + last + `</LastAuthenticated><LastAuthenticatedEntity>arn:aws:iam::` + account + `:role/` + role + `</LastAuthenticatedEntity>`
	}
	if region != "" {
		s += `<LastAuthenticatedRegion>` + region + `</LastAuthenticatedRegion>`
	}
	count := "0"
	if last != "" {
		count = "1"
	}
	return s + `<TotalAuthenticatedEntities>` + count + `</TotalAuthenticatedEntities></member>`
}

// jobPerRole names each role's job job-<role name>, every role's GetRole
// answered with an empty RoleLastUsed.
func jobPerRole(s *stand) {
	s.getRole = func(name string) (int, string) { return gotRoleXML(name, ``) }
	s.generate = func(arn string) (int, string) {
		return generatedXML("job-" + arn[strings.LastIndex(arn, "/")+1:])
	}
}

// waited is a Reader's Wait that waits no time and counts what it was asked.
func waited(r *Reader) *[]time.Duration {
	var asked []time.Duration
	r.Wait = func(_ context.Context, d time.Duration) error {
		asked = append(asked, d)
		return nil
	}
	return &asked
}

func lastUseWaited(t *testing.T, s *stand, explain *bytes.Buffer) (Bundle, []time.Duration) {
	t.Helper()
	r := reader(s, explain)
	r.LastUse = true
	waits := waited(&r)
	bundle, err := r.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	eachReadOrSaysWhy(t, bundle)
	return bundle, *waits
}

func jobsAsked(s *stand) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var asked []string
	for _, form := range s.asked {
		switch form.Get("Action") {
		case "GenerateServiceLastAccessedDetails":
			asked = append(asked, "start "+form.Get("Arn")[strings.LastIndex(form.Get("Arn"), "/")+1:])
		case "GetServiceLastAccessedDetails":
			asked = append(asked, "read "+form.Get("JobId")+form.Get("Marker"))
		}
	}
	return asked
}

func TestEachRolesServicesAreReadFromItsLastAccessedJobAndKeptBesideIt(t *testing.T) {
	s := standing(t)
	threeRoles(s)
	jobPerRole(s)
	s.details = func(job, marker string, n int) (int, string) {
		switch {
		case job == "job-a" && n == 1:
			return detailsXML("IN_PROGRESS", ``, false)
		case job == "job-a":
			return completedXML(false, "",
				serviceXML("s3", "Amazon S3", "2026-09-29T09:30:05+02:00", "eu-west-1"),
				serviceXML("ec2", "Amazon EC2", "", ""))
		case job == "job-b" && marker == "":
			return completedXML(true, "after-sts", serviceOfXML("b", "sts", "AWS Security Token Service", "2026-10-01T00:00:00Z", "us-east-1"))
		case job == "job-b":
			return completedXML(false, "", serviceXML("kms", "AWS Key Management Service", "", ""))
		}
		return completedXML(false, "")
	}
	var explained bytes.Buffer
	bundle, waits := lastUseWaited(t, s, &explained)
	if got := strings.Join(jobsAsked(s), ","); got != "start a,start b,start c,read job-a,read job-a,read job-b,read job-bafter-sts,read job-c" {
		t.Fatalf("the jobs were asked %s", got)
	}
	if len(waits) != 1 || waits[0] != JobPollEvery {
		t.Fatalf("the collector waited %v between reads of a job still running, want once %v", waits, JobPollEvery)
	}
	roles := rolesOf(bundle)
	a, b, c := roles[0].ServiceLastAccessedDetails, roles[1].ServiceLastAccessedDetails, roles[2].ServiceLastAccessedDetails
	if a == nil || a.JobCompletionDate == nil || !a.JobCompletionDate.Equal(time.Date(2026, 10, 2, 18, 0, 9, 0, time.UTC)) || len(a.ServicesLastAccessed) != 2 {
		t.Fatalf("a's services are %+v", a)
	}
	s3, ec2 := a.ServicesLastAccessed[0], a.ServicesLastAccessed[1]
	if s3.ServiceNamespace != "s3" || s3.ServiceName != "Amazon S3" || s3.LastAuthenticated == nil ||
		!s3.LastAuthenticated.Equal(time.Date(2026, 9, 29, 7, 30, 5, 0, time.UTC)) || s3.LastAuthenticated.Location() != time.UTC ||
		sdk.ToString(s3.LastAuthenticatedRegion) != "eu-west-1" {
		t.Errorf("a's first service is %+v", s3)
	}
	// a service the role's policies allow and AWS recorded no use of is kept
	// without a date: listed, not used in the period AWS tracks
	if ec2.ServiceNamespace != "ec2" || ec2.LastAuthenticated != nil || ec2.LastAuthenticatedRegion != nil {
		t.Errorf("a's second service is %+v", ec2)
	}
	if b == nil || len(b.ServicesLastAccessed) != 2 || b.ServicesLastAccessed[0].ServiceNamespace != "sts" || b.ServicesLastAccessed[1].ServiceNamespace != "kms" {
		t.Errorf("b's services, on two pages, are %+v", b)
	}
	// a job that lists no service is kept, its list empty: read, and none
	// listed, which is not a role whose services were not read
	if c == nil || c.ServicesLastAccessed == nil || len(c.ServicesLastAccessed) != 0 {
		t.Errorf("c's services are %+v, want present and empty", c)
	}
	if bundle.Partial() {
		t.Errorf("a whole read reads as partial: refused %+v, limits %+q", bundle.Refused, bundle.Limits)
	}
	var out bytes.Buffer
	if err := bundle.Encode(&out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"ServiceLastAccessedDetails": {
            "JobCompletionDate": "2026-10-02T18:00:09Z",
            "ServicesLastAccessed": [
              {
                "ServiceNamespace": "s3",
                "ServiceName": "Amazon S3",
                "LastAuthenticated": "2026-09-29T07:30:05Z",
                "LastAuthenticatedRegion": "eu-west-1"
              },
              {
                "ServiceNamespace": "ec2",
                "ServiceName": "Amazon EC2"
              }
            ]
          }`, `"ServicesLastAccessed": []`} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the bundle does not write %s:\n%s", want, out.String())
		}
	}
	for i, line := range []string{
		"cloudarq-collect: calling iam:GenerateServiceLastAccessedDetails: which services role 1 of 3 was used with\n",
		"cloudarq-collect: calling iam:GetServiceLastAccessedDetails: the services of role 3 of 3\n",
	} {
		if !strings.Contains(explained.String(), line) {
			t.Errorf("explain line %d %q is not said:\n%s", i, line, explained.String())
		}
	}
}

// GetRole's answer carries the role's permissions boundary, which reach
// reads: it is kept beside the role as GetRole names it, and a
// role GetRole answered without one carries none.
func TestGetRolesPermissionsBoundaryIsKeptBesideTheRole(t *testing.T) {
	s := standing(t)
	threeRoles(s)
	jobPerRole(s)
	s.getRole = func(name string) (int, string) {
		status, body := gotRoleXML(name, ``)
		if name == "a" {
			body = strings.Replace(body, `<RoleLastUsed>`, `<PermissionsBoundary><PermissionsBoundaryType>Policy</PermissionsBoundaryType>`+
				`<PermissionsBoundaryArn>arn:aws:iam::aws:policy/ReadOnlyAccess</PermissionsBoundaryArn></PermissionsBoundary><RoleLastUsed>`, 1)
		}
		return status, body
	}
	s.details = func(string, string, int) (int, string) { return completedXML(false, "") }
	bundle, _ := lastUseWaited(t, s, nil)
	roles := rolesOf(bundle)
	if p := roles[0].PermissionsBoundary; p == nil || p.PermissionsBoundaryType != "Policy" || p.PermissionsBoundaryArn != "arn:aws:iam::aws:policy/ReadOnlyAccess" {
		t.Fatalf("a's boundary is %+v", roles[0].PermissionsBoundary)
	}
	if roles[1].PermissionsBoundary != nil || roles[2].PermissionsBoundary != nil {
		t.Fatalf("a role GetRole answered without a boundary carries %+v, %+v", roles[1].PermissionsBoundary, roles[2].PermissionsBoundary)
	}
	var out bytes.Buffer
	if err := bundle.Encode(&out); err != nil {
		t.Fatal(err)
	}
	if want := `"PermissionsBoundary": {
            "PermissionsBoundaryType": "Policy",
            "PermissionsBoundaryArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"
          }`; !strings.Contains(out.String(), want) || strings.Count(out.String(), "PermissionsBoundary\"") != 1 {
		t.Fatalf("the bundle does not write a's boundary alone:\n%s", out.String())
	}
}

// A role whose job AWS answers as failed says so in AWS's words and carries no
// services, which reads as not read, and the rest are read. AWS refused
// nothing, so the bundle is whole.
func TestAFailedJobIsSaidOnItsRoleWhichCarriesNoServices(t *testing.T) {
	s := standing(t)
	threeRoles(s)
	jobPerRole(s)
	s.details = func(job, _ string, _ int) (int, string) {
		if job == "job-b" {
			return detailsXML("FAILED", `<Error><Message>the job could not be completed</Message><Code>ServiceFailure</Code></Error>`, false)
		}
		return completedXML(false, "")
	}
	bundle, _ := lastUseWaited(t, s, nil)
	roles := rolesOf(bundle)
	if roles[0].ServiceLastAccessedDetails == nil || roles[1].ServiceLastAccessedDetails != nil || roles[2].ServiceLastAccessedDetails == nil {
		t.Fatalf("services kept %+v, %+v, %+v", roles[0].ServiceLastAccessedDetails, roles[1].ServiceLastAccessedDetails, roles[2].ServiceLastAccessedDetails)
	}
	if bundle.Partial() || notReadOf(bundle) != "b's services: its last-accessed job failed with the error code ServiceFailure and the message the job could not be completed" {
		t.Fatalf("refused %+v, not read:\n%s", bundle.Refused, notReadOf(bundle))
	}
}

// A failed job with no Error beside it says that AWS said no more, and one
// with no status says that it had none.
func TestAJobAWSSaysNothingOfSaysSo(t *testing.T) {
	for status, want := range map[string]string{"FAILED": "failed, and AWS said no more", "": "answered a status IAM does not document: none"} {
		s := standing(t)
		jobPerRole(s)
		s.details = func(string, string, int) (int, string) { return detailsXML(status, ``, false) }
		if bundle, _ := lastUseWaited(t, s, nil); bundle.Partial() || notReadOf(bundle) != "deploy's services: its last-accessed job "+want {
			t.Errorf("the status %q: refused %+v, not read:\n%s", status, bundle.Refused, notReadOf(bundle))
		}
	}
}

// What AWS says of a job that failed, or answers as its status, goes on its
// role without the people it names, as a refusal's message does: an ARN's
// person, and the caller's own principal ID outside one. The code, the
// account and the rest of the words stay.
func TestWhatAWSSaysOfAnUnfinishedJobNamesNoPerson(t *testing.T) {
	const job = "b's services: its last-accessed job "
	coded := func(code, message string) func() (int, string) {
		return func() (int, string) {
			return detailsXML("FAILED", `<Error><Message>`+message+`</Message><Code>`+code+`</Code></Error>`, false)
		}
	}
	failure := func(message string) func() (int, string) { return coded("AccessDenied", message) }
	for _, c := range []struct {
		name   string
		answer func() (int, string)
		want   string
	}{
		{"a user's ARN last", failure("not allowed for arn:aws:iam::123456789012:user/alice.smith"),
			"failed with the error code AccessDenied and the message not allowed for arn:aws:iam::123456789012:user/(removed)"},
		{"a session's ARN amid the words", failure("User: arn:aws:sts::123456789012:assumed-role/Audit/alice.smith is not authorized"),
			"failed with the error code AccessDenied and the message User: arn:aws:sts::123456789012:assumed-role/Audit/(removed) is not authorized"},
		{"the caller's principal ID", failure("AROAEXAMPLE:alice.smith is not authorized"),
			"failed with the error code AccessDenied and the message AROAEXAMPLE:(removed) is not authorized"},
		{"a person as the code", coded("arn:aws:iam::123456789012:user/alice.smith", "no"),
			"failed with the error code arn:aws:iam::123456789012:user/(removed) and the message no"},
		{"the caller's principal ID as the code", coded("AROAEXAMPLE:alice.smith", "no"),
			"failed with the error code AROAEXAMPLE:(removed) and the message no"},
		{"a status naming one", func() (int, string) {
			return detailsXML("STOPPED by arn:aws:iam::123456789012:user/alice.smith", ``, false)
		},
			"answered a status IAM does not document: STOPPED by arn:aws:iam::123456789012:user/(removed)"},
	} {
		s := standing(t)
		s.identity = func() (int, string) {
			return identityXML("arn:aws:sts::"+account+":assumed-role/Audit/alice.smith", "AROAEXAMPLE:alice.smith")
		}
		threeRoles(s)
		jobPerRole(s)
		s.details = func(job, _ string, _ int) (int, string) {
			if job == "job-b" {
				return c.answer()
			}
			return completedXML(false, "")
		}
		bundle, _ := lastUseWaited(t, s, nil)
		if bundle.Partial() || notReadOf(bundle) != job+c.want {
			t.Errorf("%s: refused %+v, not read %q, want %q", c.name, bundle.Refused, notReadOf(bundle), job+c.want)
		}
	}
}

// The code of a call AWS refused is written without the people it names, as
// its message is, in refused and on the role alike.
func TestTheCodeOfARefusedCallNamesNoPerson(t *testing.T) {
	refused := func(code string) (int, string) {
		return http.StatusForbidden, `<ErrorResponse><Error><Type>Sender</Type><Code>` + code + `</Code><Message>no</Message></Error></ErrorResponse>`
	}
	for code, want := range map[string]string{
		"arn:aws:iam::123456789012:user/alice.smith": "arn:aws:iam::123456789012:user/(removed)",
		"AROAEXAMPLE:alice.smith":                    "AROAEXAMPLE:(removed)",
		"AccessDenied":                               "AccessDenied",
	} {
		s := standing(t)
		s.identity = func() (int, string) {
			return identityXML("arn:aws:sts::"+account+":assumed-role/Audit/alice.smith", "AROAEXAMPLE:alice.smith")
		}
		threeRoles(s)
		jobPerRole(s)
		s.generate = func(string) (int, string) { return refused(code) }
		bundle, _ := lastUseWaited(t, s, nil)
		if len(bundle.Refused) != 3 || bundle.Refused[0].Call != "iam:GenerateServiceLastAccessedDetails" || bundle.Refused[0].Code != want || bundle.Refused[0].Message != "no" {
			t.Errorf("%s: refused %+v, want the code %s", code, bundle.Refused, want)
		}
		if why := rolesOf(bundle)[0].ServicesNotRead; why != "AWS refused iam:GenerateServiceLastAccessedDetails with the code "+want {
			t.Errorf("%s: the role says %q", code, why)
		}
	}
}

// A role whose job is still running once its part has waited says so and carries
// no services; the collector waits JobPollEvery between reads, and goes on to
// the rest. AWS refused nothing, so the bundle is whole.
func TestAJobStillRunningAfterItsReadsIsSaidOnItsRole(t *testing.T) {
	s := standing(t)
	threeRoles(s)
	jobPerRole(s)
	s.details = func(job, _ string, _ int) (int, string) {
		if job == "job-a" {
			return detailsXML("IN_PROGRESS", ``, false)
		}
		return completedXML(false, "")
	}
	bundle, waits := lastUseWaited(t, s, nil)
	if len(waits) != JobPolls-1 {
		t.Fatalf("the collector waited %d times on a job read %d times", len(waits), JobPolls)
	}
	roles := rolesOf(bundle)
	if roles[0].ServiceLastAccessedDetails != nil || roles[1].ServiceLastAccessedDetails == nil || roles[2].ServiceLastAccessedDetails == nil {
		t.Fatalf("services kept %+v, %+v, %+v", roles[0].ServiceLastAccessedDetails, roles[1].ServiceLastAccessedDetails, roles[2].ServiceLastAccessedDetails)
	}
	if bundle.Partial() || notReadOf(bundle) != "a's services: its last-accessed job was still running after 58s of waiting" {
		t.Fatalf("refused %+v, not read:\n%s", bundle.Refused, notReadOf(bundle))
	}
}

// Jobs that never end are waited for once a part, and not once each: AWS runs
// the jobs of a part at once, so what still runs when the wait is over is read
// once more and given up, and neither the last use of the roles nor the parts
// after them go unread for it.
func TestJobsThatNeverEndAreWaitedForOnceAPart(t *testing.T) {
	const roles = 2*rolesAtOnce + 1
	s := standing(t)
	s.page = func(int, string) (int, string) {
		var listed []string
		for i := range roles {
			listed = append(listed, roleXML("r"+strconv.Itoa(i), githubPolicy))
		}
		return pageXML(false, "", listed...)
	}
	jobPerRole(s)
	s.details = func(job, _ string, _ int) (int, string) {
		if n, _ := strconv.Atoi(strings.TrimPrefix(job, "job-r")); n%rolesAtOnce < 40 {
			return detailsXML("IN_PROGRESS", ``, false)
		}
		return completedXML(false, "")
	}
	bundle, waits := lastUseWaited(t, s, nil)
	if want := 3 * (JobPolls - 1); len(waits) != want {
		t.Errorf("the collector waited %d times for the jobs of three parts, want %d", len(waits), want)
	}
	reads := map[string]int{}
	for _, asked := range jobsAsked(s) {
		if job, read := strings.CutPrefix(asked, "read "); read {
			reads[strings.Fields(job)[0]]++
		}
	}
	for i, role := range rolesOf(bundle) {
		runs := i%rolesAtOnce < 40
		want := 1
		if i%rolesAtOnce == 0 {
			want = JobPolls
		}
		if n := reads["job-r"+strconv.Itoa(i)]; n != want {
			t.Errorf("the job of role %d was read %d times, want %d", i, n, want)
		}
		if role.RoleLastUsed == nil || (role.ServiceLastAccessedDetails == nil) != runs || runs && role.ServicesNotRead != "its last-accessed job was still running after 58s of waiting" {
			t.Errorf("role %d carries the last use %+v and the services %+v, and says %q", i, role.RoleLastUsed, role.ServiceLastAccessedDetails, role.ServicesNotRead)
		}
	}
	if bundle.Partial() {
		t.Errorf("refused %+v", bundle.Refused)
	}
}

// Starting one role's job refused is a line, the role says so too, and the
// jobs of the rest are started and read.
func TestAJobRefusedIsALineAndTheRestAreRead(t *testing.T) {
	s := standing(t)
	threeRoles(s)
	jobPerRole(s)
	s.generate = func(arn string) (int, string) {
		if strings.HasSuffix(arn, "/b") {
			return 403, refusedXML("AccessDenied", "User: reader is not authorized to perform: iam:GenerateServiceLastAccessedDetails")
		}
		return generatedXML("job-" + arn[strings.LastIndex(arn, "/")+1:])
	}
	s.details = func(string, string, int) (int, string) { return completedXML(false, "") }
	bundle, _ := lastUseWaited(t, s, nil)
	if got := strings.Join(jobsAsked(s), ","); got != "start a,start b,start c,read job-a,read job-c" {
		t.Fatalf("the jobs were asked %s", got)
	}
	roles := rolesOf(bundle)
	if roles[0].ServiceLastAccessedDetails == nil || roles[1].ServiceLastAccessedDetails != nil || roles[2].ServiceLastAccessedDetails == nil {
		t.Fatalf("services kept %+v, %+v, %+v", roles[0].ServiceLastAccessedDetails, roles[1].ServiceLastAccessedDetails, roles[2].ServiceLastAccessedDetails)
	}
	if len(bundle.Refused) != 1 || bundle.Refused[0].Call != "iam:GenerateServiceLastAccessedDetails" || bundle.Refused[0].Code != "AccessDenied" {
		t.Fatalf("refused %+v", bundle.Refused)
	}
	if notReadOf(bundle) != "b's services: AWS refused iam:GenerateServiceLastAccessedDetails with the code AccessDenied" {
		t.Fatalf("not read:\n%s", notReadOf(bundle))
	}
}

// Reading one role's job refused is a line, the role says so too, and the
// jobs of the rest are read.
func TestAJobsAnswerRefusedIsALineAndTheRestAreRead(t *testing.T) {
	s := standing(t)
	threeRoles(s)
	jobPerRole(s)
	s.details = func(job, _ string, _ int) (int, string) {
		if job == "job-b" {
			return 400, refusedXML("Throttling", "Rate exceeded")
		}
		return completedXML(false, "")
	}
	bundle, _ := lastUseWaited(t, s, nil)
	roles := rolesOf(bundle)
	if roles[0].ServiceLastAccessedDetails == nil || roles[1].ServiceLastAccessedDetails != nil || roles[2].ServiceLastAccessedDetails == nil {
		t.Fatalf("services kept %+v, %+v, %+v", roles[0].ServiceLastAccessedDetails, roles[1].ServiceLastAccessedDetails, roles[2].ServiceLastAccessedDetails)
	}
	if len(bundle.Refused) != 1 || bundle.Refused[0].Call != "iam:GetServiceLastAccessedDetails" || bundle.Refused[0].Code != "Throttling" {
		t.Fatalf("refused %+v", bundle.Refused)
	}
	if notReadOf(bundle) != "b's services: AWS refused iam:GetServiceLastAccessedDetails with the code Throttling" {
		t.Fatalf("not read:\n%s", notReadOf(bundle))
	}
}

// A role IAM no longer holds when its job is started is passed over and says
// so; the rest are read.
func TestARoleGoneBeforeItsJobIsPassedOver(t *testing.T) {
	s := standing(t)
	threeRoles(s)
	jobPerRole(s)
	s.generate = func(arn string) (int, string) {
		if strings.HasSuffix(arn, "/b") {
			return 404, refusedXML("NoSuchEntity", "The role with name b cannot be found.")
		}
		return generatedXML("job-" + arn[strings.LastIndex(arn, "/")+1:])
	}
	s.details = func(string, string, int) (int, string) { return completedXML(false, "") }
	bundle, _ := lastUseWaited(t, s, nil)
	roles := rolesOf(bundle)
	if roles[0].ServiceLastAccessedDetails == nil || roles[1].ServiceLastAccessedDetails != nil || roles[2].ServiceLastAccessedDetails == nil {
		t.Fatalf("services kept %+v, %+v, %+v", roles[0].ServiceLastAccessedDetails, roles[1].ServiceLastAccessedDetails, roles[2].ServiceLastAccessedDetails)
	}
	if bundle.Partial() || notReadOf(bundle) != "b's services: IAM no longer held this role when its last-accessed job was asked for" {
		t.Fatalf("refused %+v, not read:\n%s", bundle.Refused, notReadOf(bundle))
	}
}

// Without LastUse no job is started and no role carries services or a
// boundary: neither was read.
func TestWithoutLastUseNoJobIsStarted(t *testing.T) {
	s := standing(t)
	bundle := collected(t, s)
	var out bytes.Buffer
	if err := bundle.Encode(&out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "ServiceLastAccessedDetails") || strings.Contains(out.String(), "PermissionsBoundary") || strings.Contains(out.String(), "not_read") {
		t.Fatalf("a read without LastUse writes services, a boundary or why one was not read:\n%s", out.String())
	}
}

// A job that answers COMPLETED with an Error, which IAM does not document,
// is not a whole read: its services are not kept, on whichever page the
// Error is, and the role says what AWS said, without the people it names.
func TestAJobCompletedWithAnErrorIsNotAWholeRead(t *testing.T) {
	const partial = `<Error><Message>some services could not be read</Message><Code>ServiceFailure</Code></Error>`
	const said = "b's services: its last-accessed job completed with the error code ServiceFailure and the message some services could not be read"
	inside := func(err string) string {
		return `<JobCompletionDate>2026-10-02T18:00:09Z</JobCompletionDate><ServicesLastAccessed>` + serviceXML("s3", "Amazon S3", "", "") + `</ServicesLastAccessed>` + err
	}
	for _, c := range []struct {
		name   string
		answer func(marker string) (int, string)
		want   string
	}{
		{"beside the only page", func(string) (int, string) { return detailsXML("COMPLETED", inside(partial), false) }, said},
		{"beside the second page", func(marker string) (int, string) {
			if marker == "" {
				return completedXML(true, "next", serviceXML("ec2", "Amazon EC2", "", ""))
			}
			return detailsXML("COMPLETED", inside(partial), false)
		}, said},
		{"naming a person", func(string) (int, string) {
			return detailsXML("COMPLETED", inside(`<Error><Message>not allowed for arn:aws:iam::123456789012:user/alice.smith</Message><Code>AccessDenied</Code></Error>`), false)
		}, "b's services: its last-accessed job completed with the error code AccessDenied and the message not allowed for arn:aws:iam::123456789012:user/(removed)"},
	} {
		s := standing(t)
		threeRoles(s)
		jobPerRole(s)
		s.details = func(job, marker string, _ int) (int, string) {
			if job == "job-b" {
				return c.answer(marker)
			}
			return completedXML(false, "")
		}
		bundle, _ := lastUseWaited(t, s, nil)
		roles := rolesOf(bundle)
		if roles[0].ServiceLastAccessedDetails == nil || roles[1].ServiceLastAccessedDetails != nil || roles[2].ServiceLastAccessedDetails == nil {
			t.Errorf("%s: services kept %+v, %+v, %+v", c.name, roles[0].ServiceLastAccessedDetails, roles[1].ServiceLastAccessedDetails, roles[2].ServiceLastAccessedDetails)
		}
		if bundle.Partial() || notReadOf(bundle) != c.want {
			t.Errorf("%s: refused %+v, not read:\n%s", c.name, bundle.Refused, notReadOf(bundle))
		}
	}
}

// A completed job whose answer holds what the engine refuses a whole bundle
// for, or lacks what AWS always gives with one, is not a whole read: the
// role carries no services and says why, and the rest of the bundle stands.
func TestAnAnswerAWSNeverGivesOfAJobIsNotAWholeRead(t *testing.T) {
	const day = "2026-09-29T09:30:05Z"
	const completed = `<JobCompletionDate>2026-10-02T18:00:09Z</JobCompletionDate>`
	s3 := serviceOfXML("b", "s3", "Amazon S3", day, "eu-west-1")
	page := func(services ...string) func(string) (int, string) {
		return func(string) (int, string) { return completedXML(false, "", services...) }
	}
	const namespace = "listed a service with no namespace, or one that is not a service's"
	const region = "listed the service ec2 in a Region that is not a Region's name"
	for _, c := range []struct {
		name   string
		answer func(marker string) (int, string)
		want   string
	}{
		{"no namespace", page(s3, strings.Replace(serviceXML("", "Amazon EC2", "", ""), `<ServiceNamespace></ServiceNamespace>`, ``, 1)), namespace},
		{"an empty namespace", page(s3, serviceXML("", "Amazon EC2", "", "")), namespace},
		{"a namespace in capitals", page(s3, serviceXML("EC2", "Amazon EC2", "", "")), namespace},
		{"a namespace longer than any", page(s3, serviceXML(strings.Repeat("e", 65), "Amazon EC2", "", "")), namespace},
		{"no name", page(s3, strings.Replace(serviceXML("ec2", "", "", ""), `<ServiceName></ServiceName>`, ``, 1)), "listed the service ec2 with no name, or one longer than 256 bytes"},
		{"an empty name", page(s3, serviceXML("ec2", "", "", "")), "listed the service ec2 with no name, or one longer than 256 bytes"},
		{"a name longer than any", page(s3, serviceXML("ec2", strings.Repeat("e", 257), "", "")), "listed the service ec2 with no name, or one longer than 256 bytes"},
		{"a service twice", page(s3, s3), "completed with the service s3 listed twice"},
		{"a service on two pages", func(marker string) (int, string) { return completedXML(marker == "", "next", s3) }, "completed with the service s3 listed twice"},
		{"an empty Region", page(s3, strings.Replace(serviceOfXML("b", "ec2", "Amazon EC2", day, "x"), `>x<`, `><`, 1)), region},
		{"a Region in capitals", page(s3, serviceOfXML("b", "ec2", "Amazon EC2", day, "EU-WEST-1")), region},
		{"a Region and no date", page(s3, serviceXML("ec2", "Amazon EC2", "", "eu-west-1")), "completed with a use of the service ec2 and no date"},
		{"no list of services", func(string) (int, string) { return detailsXML("COMPLETED", completed, false) }, "completed without a list of services"},
		{"no date of completion", func(string) (int, string) {
			return detailsXML("COMPLETED", `<ServicesLastAccessed>`+s3+`</ServicesLastAccessed>`, false)
		}, "completed without the date it completed"},
	} {
		s := standing(t)
		threeRoles(s)
		jobPerRole(s)
		s.details = func(job, marker string, _ int) (int, string) {
			if job == "job-b" {
				return c.answer(marker)
			}
			return completedXML(false, "", serviceOfXML(strings.TrimPrefix(job, "job-"), "s3", "Amazon S3", day, "eu-west-1"))
		}
		// used when the job says, so that only the job is not read
		s.getRole = func(name string) (int, string) { return gotRoleXML(name, `<LastUsedDate>`+day+`</LastUsedDate>`) }
		bundle, _ := lastUseWaited(t, s, nil)
		roles := rolesOf(bundle)
		if roles[0].ServiceLastAccessedDetails == nil || roles[1].ServiceLastAccessedDetails != nil || roles[2].ServiceLastAccessedDetails == nil || roles[1].RoleLastUsed == nil {
			t.Errorf("%s: a %+v, b %+v, c %+v", c.name, roles[0].ServiceLastAccessedDetails, roles[1], roles[2].ServiceLastAccessedDetails)
		}
		want := "b's services: its last-accessed job " + c.want
		if bundle.Partial() || notReadOf(bundle) != want {
			t.Errorf("%s: refused %+v, not read %.300q", c.name, bundle.Refused, notReadOf(bundle))
		}
	}
}

// inProcess answers an SDK client from a stand with no connection between
// them. Over the loopback a long answer can reach the client before the
// SDK has done sending the request, whose body it then closes, and the
// connection with it. A run that ended is asked nothing more, and one that ends
// as it is answered has no answer, as over one.
type inProcess struct{ s *stand }

func (p inProcess) Do(r *http.Request) (*http.Response, error) {
	if err := r.Context().Err(); err != nil {
		return nil, err
	}
	answer := httptest.NewRecorder()
	p.s.ServeHTTP(answer, r)
	if err := r.Context().Err(); err != nil {
		return nil, err
	}
	return answer.Result(), nil
}

// The engine reads no more than 2,000 services of a role, and refuses a
// whole bundle that lists more for one: a job that lists as many is kept,
// and one that lists another is not a whole read.
func TestAJobListsNoMoreServicesThanTheEngineReads(t *testing.T) {
	for _, c := range []struct {
		last int
		why  string
	}{
		{1000, ""},
		{1001, "deploy's services: its last-accessed job listed more than 2000 services"},
	} {
		s := standing(t)
		jobPerRole(s)
		s.details = func(_, marker string, _ int) (int, string) {
			letter, n := "s", 1000
			if marker != "" {
				letter, n = "t", c.last
			}
			var services []string
			for i := range n {
				services = append(services, serviceXML(letter+strconv.Itoa(i), "A service", "", ""))
			}
			return completedXML(marker == "", "next", services...)
		}
		r := reader(s, nil)
		r.LastUse = true
		bundle, err := r.Collect(context.Background())
		if err != nil {
			t.Fatalf("Collect: %v", err)
		}
		details := rolesOf(bundle)[0].ServiceLastAccessedDetails
		if bundle.Partial() || notReadOf(bundle) != c.why || (details != nil) != (c.why == "") || details != nil && len(details.ServicesLastAccessed) != 2000 {
			t.Errorf("%d services: refused %+v, not read %q, kept %t", 1000+c.last, bundle.Refused, notReadOf(bundle), details != nil)
		}
	}
}

// Every read of a job is named before it is made, those of a job still
// running and of its answer's later pages among them: as many lines as
// calls.
func TestEveryReadOfAJobIsNamed(t *testing.T) {
	s := standing(t)
	threeRoles(s)
	jobPerRole(s)
	s.details = func(job, marker string, n int) (int, string) {
		switch {
		case job == "job-a":
			return detailsXML("IN_PROGRESS", ``, false)
		case job == "job-b" && marker == "":
			return completedXML(true, "next", serviceXML("s3", "Amazon S3", "", ""))
		}
		return completedXML(false, "")
	}
	var explained bytes.Buffer
	lastUseWaited(t, s, &explained)
	const line = "cloudarq-collect: calling iam:GetServiceLastAccessedDetails: the services of role "
	calls := 0
	for _, asked := range jobsAsked(s) {
		if strings.HasPrefix(asked, "read ") {
			calls++
		}
	}
	if named := strings.Count(explained.String(), line); calls != JobPolls+3 || named != calls {
		t.Fatalf("%d reads of the jobs are named and %d were made", named, calls)
	}
	for _, want := range []string{line + "1 of 3\n", line + "1 of 3, read 2 of it\n", line + "1 of 3, read 30 of it\n", line + "2 of 3\n", line + "2 of 3, read 2 of it\n", line + "3 of 3\n"} {
		if strings.Count(explained.String(), want) != 1 {
			t.Errorf("%q is not said once:\n%s", want, explained.String())
		}
	}
}

// A job that never ends its answer, or whose page says more follow and not
// where, is not a whole read; nor is one started without a name for it, which
// is a refusal of its role's.
func TestAJobWhoseAnswerDoesNotEndIsNotAWholeRead(t *testing.T) {
	for _, c := range []struct{ name, marker, want string }{
		{"a marker each time", "next", "answered more than 10 pages of services"},
		{"no marker", "", "completed with a page truncated and no marker for the next"},
	} {
		s := standing(t)
		jobPerRole(s)
		s.details = func(string, string, int) (int, string) { return completedXML(true, c.marker) }
		bundle, _ := lastUseWaited(t, s, nil)
		if want := "deploy's services: its last-accessed job " + c.want; notReadOf(bundle) != want || bundle.Partial() || rolesOf(bundle)[0].ServiceLastAccessedDetails != nil {
			t.Errorf("%s: refused %+v, not read:\n%s", c.name, bundle.Refused, notReadOf(bundle))
		}
	}
	s := standing(t)
	threeRoles(s)
	jobPerRole(s)
	start := s.generate
	s.generate = func(arn string) (int, string) {
		if strings.HasSuffix(arn, "/b") {
			return generatedXML("")
		}
		return start(arn)
	}
	s.details = func(string, string, int) (int, string) { return completedXML(false, "") }
	bundle, _ := lastUseWaited(t, s, nil)
	if len(bundle.Refused) != 1 || bundle.Refused[0] != (Refused{Call: "iam:GenerateServiceLastAccessedDetails", Code: unanswered, Message: "AWS answered without a job"}) ||
		notReadOf(bundle) != "b's services: iam:GenerateServiceLastAccessedDetails answered without a job" {
		t.Errorf("without a job: refused %+v, not read:\n%s", bundle.Refused, notReadOf(bundle))
	}
}

// A run that ends while a job is waited for ends the reading there, as a
// refusal of the call does; with no Wait of its own a Reader waits on the
// clock, and no longer than the run.
func TestAWaitEndsWithTheRun(t *testing.T) {
	s := standing(t)
	jobPerRole(s)
	s.details = func(string, string, int) (int, string) { return detailsXML("IN_PROGRESS", ``, false) }
	r := reader(s, nil)
	r.LastUse = true
	r.Wait = func(context.Context, time.Duration) error { return context.DeadlineExceeded }
	bundle, err := r.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if len(bundle.Refused) != 1 || bundle.Refused[0] != (Refused{Call: "iam:GetServiceLastAccessedDetails", Code: unanswered, Message: "context deadline exceeded"}) || notReadOf(bundle) != "deploy's services: iam:GetServiceLastAccessedDetails was not answered" || rolesOf(bundle)[0].ServiceLastAccessedDetails != nil {
		t.Errorf("refused %+v, not read:\n%s", bundle.Refused, notReadOf(bundle))
	}
	ended, end := context.WithCancel(context.Background())
	end()
	if err := (Reader{}).wait(ended, time.Hour); err != context.Canceled {
		t.Errorf("a wait of a run that ended gave %v", err)
	}
	if err := (Reader{}).wait(context.Background(), time.Microsecond); err != nil {
		t.Errorf("a wait on the clock gave %v", err)
	}
}

// A job whose answer is not kept can still have recorded a use later than the
// one GetRole answered, or one where GetRole answered none. Kept alone,
// GetRole's would then read as a role unused since: it is not kept either,
// and the role says why. The boundary beside it, another fact, stays. A use
// no later than GetRole's says nothing against it, which stays, as one within
// the 90 days does: a role used then is used whatever was recorded after it.
// So does one that is a few hours behind, unless the 90 days begin in
// between.
func TestAUseAnUnkeptJobRecordedIsNotLost(t *testing.T) {
	const recent, old = "2026-10-01T00:00:00Z", "2025-11-12T08:00:00Z"
	const completed = `<JobCompletionDate>2026-10-02T18:00:09Z</JobCompletionDate>`
	const failure = `<Error><Message>no</Message><Code>ServiceFailure</Code></Error>`
	listed := func(last string) string {
		return completed + `<ServicesLastAccessed>` + serviceOfXML("b", "s3", "Amazon S3", last, "eu-west-1") + serviceOfXML("b", "kms", "AWS Key Management Service", old, "") + `</ServicesLastAccessed>`
	}
	const lost = "its last-accessed job, which is not kept, recorded it used later than iam:GetRole answered"
	for _, c := range []struct {
		name, used string
		answer     func(marker string) (int, string)
		kept       bool
	}{
		{"completed with an Error, none recorded by GetRole", ``, func(string) (int, string) { return detailsXML("COMPLETED", listed(recent)+failure, false) }, false},
		{"completed with an Error, an older use", `<LastUsedDate>` + old + `</LastUsedDate>`, func(string) (int, string) { return detailsXML("COMPLETED", listed(recent)+failure, false) }, false},
		{"completed with an Error, the same use", `<LastUsedDate>` + recent + `</LastUsedDate>`, func(string) (int, string) { return detailsXML("COMPLETED", listed(recent)+failure, false) }, true},
		{"completed with an Error, a later use than one within the 90 days", `<LastUsedDate>2026-09-30T08:00:00Z</LastUsedDate>`, func(string) (int, string) { return detailsXML("COMPLETED", listed(recent)+failure, false) }, true},
		{"completed with an Error, a later use than one 90 days and a second old", `<LastUsedDate>2026-07-04T17:59:59Z</LastUsedDate>`, func(string) (int, string) { return detailsXML("COMPLETED", listed(recent)+failure, false) }, false},
		{"completed with an Error, a use GetRole's record is a few hours behind", `<LastUsedDate>2025-11-12T04:00:00Z</LastUsedDate>`, func(string) (int, string) { return detailsXML("COMPLETED", listed(old)+failure, false) }, true},
		{"completed with an Error, a use it is more than those hours behind", `<LastUsedDate>2025-11-12T03:59:59Z</LastUsedDate>`, func(string) (int, string) { return detailsXML("COMPLETED", listed(old)+failure, false) }, false},
		{"completed with an Error, a few hours behind over the edge of the 90 days", `<LastUsedDate>2026-07-04T10:00:00Z</LastUsedDate>`, func(string) (int, string) {
			return detailsXML("COMPLETED", listed("2026-07-04T13:59:59Z")+failure, false)
		}, false},
		// where the days begin that are counted from a job that ended a day before the read
		{"completed with an Error, a few hours behind over the edge of the earliest 90 days", `<LastUsedDate>2026-07-03T10:00:01Z</LastUsedDate>`, func(string) (int, string) {
			return detailsXML("COMPLETED", listed("2026-07-03T14:00:01Z")+failure, false)
		}, false},
		{"failed, its services beside", ``, func(string) (int, string) { return detailsXML("FAILED", listed(recent)+failure, false) }, false},
		{"a service that is not one, itself the one used", ``, func(string) (int, string) {
			return completedXML(false, "", serviceOfXML("b", "s3", "", recent, "eu-west-1"))
		}, false},
		{"failed, a use of another role beside", ``, func(string) (int, string) {
			return detailsXML("FAILED", completed+`<ServicesLastAccessed>`+serviceOfXML("other", "s3", "Amazon S3", recent, "eu-west-1")+`</ServicesLastAccessed>`+failure, false)
		}, true},
		{"its second page refused", ``, func(marker string) (int, string) {
			if marker == "" {
				return detailsXML("COMPLETED", listed(recent)+`<Marker>next</Marker>`, true)
			}
			return 400, refusedXML("Throttling", "Rate exceeded")
		}, false},
	} {
		s := standing(t)
		threeRoles(s)
		jobPerRole(s)
		s.getRole = func(name string) (int, string) {
			status, body := gotRoleXML(name, c.used)
			return status, strings.Replace(body, `<RoleLastUsed>`, `<PermissionsBoundary><PermissionsBoundaryType>Policy</PermissionsBoundaryType>`+
				`<PermissionsBoundaryArn>arn:aws:iam::aws:policy/ReadOnlyAccess</PermissionsBoundaryArn></PermissionsBoundary><RoleLastUsed>`, 1)
		}
		s.details = func(job, marker string, _ int) (int, string) {
			if job == "job-b" {
				return c.answer(marker)
			}
			return completedXML(false, "")
		}
		bundle, _ := lastUseWaited(t, s, nil)
		b := rolesOf(bundle)[1]
		if b.ServiceLastAccessedDetails != nil || (b.RoleLastUsed != nil) != c.kept || b.PermissionsBoundary == nil || (b.LastUseNotRead == lost) == c.kept {
			t.Errorf("%s: b keeps the use %+v and the boundary %+v; not read:\n%s", c.name, b.RoleLastUsed, b.PermissionsBoundary, notReadOf(bundle))
		}
	}
}

// The report of a role names that role in every use: "For each service, the
// operation returns the date and time of the role's last attempt and the ARN
// of the role"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_last-accessed-view-data.html,
// read on 2026-12-22). A completed job that says otherwise, or whose members
// cannot all be true, is not a whole read: the role carries no services, and
// a reason that its job "completed", which the engine takes for an answer that
// contradicts itself, says why. The last use GetRole answered stays.
func TestAJobsAnswerThatContradictsItselfIsNotAWholeRead(t *testing.T) {
	const day = "2026-09-29T09:30:05Z"
	const made, ended = `<JobCreationDate>2026-10-02T18:00:01Z</JobCreationDate>`, `<JobCompletionDate>2026-10-02T18:00:09Z</JobCompletionDate>`
	s3 := serviceOfXML("b", "s3", "Amazon S3", day, "eu-west-1")
	unused := serviceXML("ec2", "Amazon EC2", "", "")
	with := func(service, old, new string) string {
		changed := strings.Replace(service, old, new, 1)
		if changed == service {
			t.Fatalf("%s holds no %s", service, old)
		}
		return changed
	}
	page := func(services ...string) func(string) (int, string) {
		return func(string) (int, string) { return completedXML(false, "", services...) }
	}
	const another, undated = "completed with a use of the service ec2 by another than this role", "completed with a use of the service ec2 and no date"
	const noCount, oneCount = `<TotalAuthenticatedEntities>0</TotalAuthenticatedEntities>`, `<TotalAuthenticatedEntities>1</TotalAuthenticatedEntities>`
	ec2 := serviceOfXML("b", "ec2", "Amazon EC2", day, "eu-west-1")
	for _, c := range []struct {
		name   string
		answer func(marker string) (int, string)
		want   string
	}{
		{"a use of another role", page(s3, serviceOfXML("other", "ec2", "Amazon EC2", day, "eu-west-1")), another},
		{"a use of a role of its name on another path", page(s3, serviceOfXML("ci/b", "ec2", "Amazon EC2", day, "eu-west-1")), another},
		{"a use of a user of its name", page(s3, with(ec2, ":role/b", ":user/b")), another},
		{"a use of a role of its name in another account", page(s3, with(ec2, account, "444455556666")), another},
		{"a use of another role and no date", page(s3, with(unused, noCount, `<LastAuthenticatedEntity>arn:aws:iam::`+account+`:role/other</LastAuthenticatedEntity>`)), another},
		{"a use of no one named", page(s3, with(ec2, `<LastAuthenticatedEntity>arn:aws:iam::`+account+`:role/b</LastAuthenticatedEntity>`, ``)), "completed with a use of the service ec2 and not whose it was"},
		{"one that used it and no date", page(s3, with(unused, noCount, oneCount)), undated},
		{"the role that used it and no date", page(s3, with(unused, noCount, `<LastAuthenticatedEntity>arn:aws:iam::`+account+`:role/b</LastAuthenticatedEntity>`)), undated},
		{"a use and a count of none", page(s3, with(ec2, oneCount, noCount)), "completed with a use of the service ec2 and a count of none who used it"},
		{"a use before the role was made", page(s3, serviceOfXML("b", "ec2", "Amazon EC2", "2024-01-02T03:04:04Z", "eu-west-1")), "completed with a use of the service ec2 from before the role was made"},
		{"a use after the job ended", page(s3, serviceOfXML("b", "ec2", "Amazon EC2", "2026-10-02T18:00:10Z", "eu-west-1")), "completed with a use of the service ec2 after the job ended"},
		{"an action used and not the service", page(s3, with(unused, noCount, `<TrackedActionsLastAccessed><member><ActionName>RunInstances</ActionName><LastAccessedTime>`+day+`</LastAccessedTime></member></TrackedActionsLastAccessed>`)),
			"completed with a use of an action of the service ec2 later than of the service"},
		{"a marker and no more to come", func(string) (int, string) {
			return detailsXML("COMPLETED", ended+`<ServicesLastAccessed>`+s3+`</ServicesLastAccessed><Marker>next</Marker>`, false)
		}, "completed with a marker for a next page and no more to come"},
		{"ended before it was made", func(string) (int, string) {
			status, body := completedXML(false, "", s3)
			return status, with(body, made, `<JobCreationDate>2026-10-02T18:00:10Z</JobCreationDate>`)
		}, "completed before it was made"},
		{"ended at two times", func(marker string) (int, string) {
			if marker == "" {
				return completedXML(true, "next", s3)
			}
			status, body := completedXML(false, "", unused)
			return status, with(body, ended, `<JobCompletionDate>2026-10-02T18:00:08Z</JobCompletionDate>`)
		}, "completed at two times"},
		// where the engine would refuse the bundle for one service and another
		// contradicts itself, the contradiction is said
		{"a service that is not one before it", page(serviceXML("EC2", "Amazon EC2", "", ""), with(unused, noCount, oneCount)), undated},
		{"of a service that is not one", page(s3, with(serviceXML("EC2", "Amazon EC2", "", ""), noCount, oneCount)), "completed with a use of a service and no date"},
	} {
		s := standing(t)
		threeRoles(s)
		jobPerRole(s)
		s.getRole = func(name string) (int, string) {
			return gotRoleXML(name, `<LastUsedDate>2026-10-02T18:30:00Z</LastUsedDate>`)
		}
		s.details = func(job, marker string, _ int) (int, string) {
			if job == "job-b" {
				return c.answer(marker)
			}
			return completedXML(false, "", unused)
		}
		bundle, _ := lastUseWaited(t, s, nil)
		roles := rolesOf(bundle)
		if roles[0].ServiceLastAccessedDetails == nil || roles[1].ServiceLastAccessedDetails != nil || roles[2].ServiceLastAccessedDetails == nil || roles[1].RoleLastUsed == nil {
			t.Errorf("%s: a's services %+v, b %+v, c's services %+v", c.name, roles[0].ServiceLastAccessedDetails, roles[1], roles[2].ServiceLastAccessedDetails)
		}
		want := "b's services: its last-accessed job " + c.want
		if bundle.Partial() || notReadOf(bundle) != want {
			t.Errorf("%s: refused %+v, not read %.300q, want %q", c.name, bundle.Refused, notReadOf(bundle), want)
		}
	}
}

// What an ordinary job answers is kept, however AWS writes that nothing is
// there: no count or a count of none beside a service never used, a member
// left empty, as AWS's own example leaves them
// (https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetServiceLastAccessedDetails.html,
// read on 2026-12-22), a use with no Region or no count, one in the second
// the role was made, a role on a path, an answer that lists the actions too,
// and an empty marker after the last page.
func TestWhatAnOrdinaryJobAnswersIsKept(t *testing.T) {
	const roleOnAPath = ":role/ci/deploy/b"
	const used = `<LastAuthenticated>2024-01-02T03:04:05Z</LastAuthenticated><LastAuthenticatedEntity>arn:aws:iam::` + account + roleOnAPath + `</LastAuthenticatedEntity>`
	service := func(namespace, inside string) string {
		return `<member><ServiceName>A service</ServiceName><ServiceNamespace>` + namespace + `</ServiceNamespace>` + inside + `</member>`
	}
	s := standing(t)
	onAPath := func(body string) string {
		return strings.Replace(strings.Replace(body, ":role/b<", roleOnAPath+"<", 1), "<Path>/<", "<Path>/ci/deploy/<", 1)
	}
	s.page = func(int, string) (int, string) {
		return pageXML(false, "", strings.Replace(onAPath(roleXML("b", githubPolicy)), "03:04:05Z", "03:04:05.241Z", 1))
	}
	jobPerRole(s)
	s.getRole = func(name string) (int, string) {
		status, body := gotRoleXML(name, ``)
		return status, onAPath(body)
	}
	s.details = func(string, string, int) (int, string) {
		status, body := completedXML(false, "",
			service("a1", ``),
			service("a2", `<TotalAuthenticatedEntities>0</TotalAuthenticatedEntities>`),
			service("a3", `<LastAuthenticatedEntity></LastAuthenticatedEntity><LastAuthenticatedRegion></LastAuthenticatedRegion>`),
			service("a4", used),
			service("a5", used+`<LastAuthenticatedRegion>eu-west-1</LastAuthenticatedRegion><TotalAuthenticatedEntities>1</TotalAuthenticatedEntities>`+
				`<TrackedActionsLastAccessed><member><ActionName>One</ActionName><LastAccessedTime>2024-01-02T03:04:05Z</LastAccessedTime></member><member><ActionName>Two</ActionName></member></TrackedActionsLastAccessed>`),
		)
		return status, strings.Replace(body, `<IsTruncated>`, `<Marker></Marker><IsTruncated>`, 1)
	}
	bundle, _ := lastUseWaited(t, s, nil)
	details := rolesOf(bundle)[0].ServiceLastAccessedDetails
	if details == nil || len(details.ServicesLastAccessed) != 5 || bundle.Partial() {
		t.Fatalf("services %+v, refused %+v, limits %+q", details, bundle.Refused, bundle.Limits)
	}
	for i, service := range details.ServicesLastAccessed {
		if (service.LastAuthenticated != nil) != (i >= 3) || (service.LastAuthenticatedRegion != nil) != (i == 4) {
			t.Errorf("%s is kept as %+v", service.ServiceNamespace, service)
		}
	}
}

// A job not kept can say that the role used a service and not when, which
// GetRole's older use, or none, says nothing of: GetRole's is not kept
// either, and the role says why.
func TestAUseWithNoDateInAFailedJobIsNotLost(t *testing.T) {
	s := standing(t)
	threeRoles(s)
	jobPerRole(s)
	s.details = func(job, _ string, _ int) (int, string) {
		if job != "job-b" {
			return completedXML(false, "")
		}
		return detailsXML("FAILED", `<ServicesLastAccessed>`+strings.Replace(serviceXML("s3", "Amazon S3", "", ""), `>0<`, `>1<`, 1)+
			`</ServicesLastAccessed><Error><Message>no</Message><Code>ServiceFailure</Code></Error>`, false)
	}
	bundle, _ := lastUseWaited(t, s, nil)
	if b := rolesOf(bundle)[1]; b.RoleLastUsed != nil || b.ServiceLastAccessedDetails != nil {
		t.Errorf("b keeps the use %+v and the services %+v", b.RoleLastUsed, b.ServiceLastAccessedDetails)
	}
	if want := "b's last use: its last-accessed job, which is not kept, recorded it used and not when\n" +
		"b's services: its last-accessed job failed with the error code ServiceFailure and the message no"; notReadOf(bundle) != want || bundle.Partial() {
		t.Errorf("refused %+v, not read:\n%s", bundle.Refused, notReadOf(bundle))
	}
}

// Nor is it where the same job dates another use, no later than GetRole's: the
// one with no date may be, whichever is listed first.
func TestAUseWithNoDateBesideADatedOneIsNotLost(t *testing.T) {
	dated := serviceOfXML("b", "s3", "Amazon S3", "2025-11-12T08:00:00Z", "us-east-1")
	undated := strings.Replace(serviceOfXML("b", "ec2", "Amazon EC2", "2025-11-12T08:00:00Z", ""), `<LastAuthenticated>2025-11-12T08:00:00Z</LastAuthenticated>`, ``, 1)
	for name, services := range map[string]string{"the dated one first": dated + undated, "the other first": undated + dated} {
		s := standing(t)
		threeRoles(s)
		jobPerRole(s)
		s.getRole = func(name string) (int, string) { return gotRoleXML(name, usedLast) }
		s.details = func(job, _ string, _ int) (int, string) {
			if job != "job-b" {
				return completedXML(false, "")
			}
			return detailsXML("FAILED", `<ServicesLastAccessed>`+services+`</ServicesLastAccessed><Error><Message>no</Message><Code>ServiceFailure</Code></Error>`, false)
		}
		bundle, _ := lastUseWaited(t, s, nil)
		if b := rolesOf(bundle)[1]; b.RoleLastUsed != nil || b.LastUseNotRead != "its last-accessed job, which is not kept, recorded it used and not when" {
			t.Errorf("%s: b keeps the use %+v, and says %q", name, b.RoleLastUsed, b.LastUseNotRead)
		}
	}
}

// One job named for two roles is the report of one of them at most, and an
// answer that records no use does not say of which: neither's is read.
func TestOneJobNamedForTwoRolesIsNeithers(t *testing.T) {
	s := standing(t)
	threeRoles(s)
	jobPerRole(s)
	s.generate = func(arn string) (int, string) {
		if strings.HasSuffix(arn, "/c") {
			return generatedXML("job-c")
		}
		return generatedXML("job-a")
	}
	s.details = func(string, string, int) (int, string) {
		return completedXML(false, "", serviceXML("s3", "Amazon S3", "", ""))
	}
	bundle, _ := lastUseWaited(t, s, nil)
	roles := rolesOf(bundle)
	if roles[0].ServiceLastAccessedDetails != nil || roles[1].ServiceLastAccessedDetails != nil || roles[2].ServiceLastAccessedDetails == nil {
		t.Errorf("services kept %+v, %+v, %+v", roles[0].ServiceLastAccessedDetails, roles[1].ServiceLastAccessedDetails, roles[2].ServiceLastAccessedDetails)
	}
	const of = "'s services: AWS named its last-accessed job for another role too"
	if notReadOf(bundle) != "a"+of+"\nb"+of || bundle.Partial() {
		t.Errorf("refused %+v, not read:\n%s", bundle.Refused, notReadOf(bundle))
	}
}

// So it is where the first of the two is of an earlier part of the roles,
// whose job was read and kept before the second's was started.
func TestOneJobNamedForRolesOfTwoPartsIsNeithers(t *testing.T) {
	s := standing(t)
	s.page = func(int, string) (int, string) {
		var roles []string
		for i := range rolesAtOnce + 1 {
			roles = append(roles, roleXML("r"+strconv.Itoa(i), githubPolicy))
		}
		return pageXML(false, "", roles...)
	}
	jobPerRole(s)
	start := s.generate
	s.generate = func(arn string) (int, string) { return start(strings.Replace(arn, "/r100", "/r7", 1)) }
	s.details = func(string, string, int) (int, string) { return completedXML(false, "") }
	bundle, _ := lastUseWaited(t, s, nil)
	const of = "'s services: AWS named its last-accessed job for another role too"
	if notReadOf(bundle) != "r7"+of+"\nr100"+of || bundle.Partial() {
		t.Errorf("refused %+v, not read:\n%s", bundle.Refused, notReadOf(bundle))
	}
}

// What the job of an earlier part recorded of its role is not lost with it: a
// use later than GetRole answered leaves the last use not read, and none later
// leaves it as GetRole answered.
func TestAUseOfAJobTakenBackIsNotLost(t *testing.T) {
	for _, c := range []struct {
		name, last string
		kept       bool
	}{
		{"later", "2026-10-01T18:00:00Z", false},
		{"no later", "2025-11-12T08:00:00Z", true},
	} {
		s := standing(t)
		s.page = func(int, string) (int, string) {
			var roles []string
			for i := range rolesAtOnce + 1 {
				roles = append(roles, roleXML("r"+strconv.Itoa(i), githubPolicy))
			}
			return pageXML(false, "", roles...)
		}
		jobPerRole(s)
		s.getRole = func(name string) (int, string) { return gotRoleXML(name, usedLast) }
		start := s.generate
		s.generate = func(arn string) (int, string) { return start(strings.Replace(arn, "/r100", "/r7", 1)) }
		s.details = func(job, _ string, _ int) (int, string) {
			if job == "job-r7" {
				return completedXML(false, "", serviceOfXML("r7", "s3", "Amazon S3", c.last, "us-east-1"))
			}
			return completedXML(false, "")
		}
		bundle, _ := lastUseWaited(t, s, nil)
		if role := rolesOf(bundle)[7]; (role.RoleLastUsed != nil) != c.kept || role.ServiceLastAccessedDetails != nil {
			t.Errorf("%s: role %s carries the last use %+v and the services %+v, and says %q", c.name, role.RoleName, role.RoleLastUsed, role.ServiceLastAccessedDetails, role.LastUseNotRead)
		}
	}
}

// Nor is a use lost that the job of another role recorded, where AWS then names
// that job for the role it is of.
func TestAUseRecordedUnderAnothersJobIsNotLost(t *testing.T) {
	for last, kept := range map[string]bool{"2026-10-01T18:00:00Z": false, "2025-11-12T08:00:00Z": true} {
		s := standing(t)
		s.page = func(int, string) (int, string) {
			var roles []string
			for i := range rolesAtOnce + 1 {
				roles = append(roles, roleXML("r"+strconv.Itoa(i), githubPolicy))
			}
			return pageXML(false, "", roles...)
		}
		jobPerRole(s)
		s.getRole = func(name string) (int, string) { return gotRoleXML(name, usedLast) }
		start := s.generate
		s.generate = func(arn string) (int, string) { return start(strings.Replace(arn, "/r100", "/r7", 1)) }
		s.details = func(job, _ string, _ int) (int, string) {
			if job == "job-r7" {
				return completedXML(false, "", serviceOfXML("r100", "s3", "Amazon S3", last, "us-east-1"))
			}
			return completedXML(false, "")
		}
		bundle, _ := lastUseWaited(t, s, nil)
		if role := rolesOf(bundle)[100]; (role.RoleLastUsed != nil) != kept || role.ServiceLastAccessedDetails != nil {
			t.Errorf("used %s: role %s carries the last use %+v and the services %+v, and says %q", last, role.RoleName, role.RoleLastUsed, role.ServiceLastAccessedDetails, role.LastUseNotRead)
		}
		if role := rolesOf(bundle)[7]; role.RoleLastUsed == nil {
			t.Errorf("role r7 lost its last use to one that is not its: %q", role.LastUseNotRead)
		}
	}
}

// A job's whole answer lists what it listed while it ran, or a later use: one
// that lacks a use of a service it had listed, dated or not, or gives it an
// older date, contradicts what AWS answered before.
func TestAUseAJobListedWhileItRanAndLacksOnceCompletedIsNotAWholeRead(t *testing.T) {
	const old, yesterday, today = "2026-03-16T18:00:00Z", "2026-10-01T18:00:00Z", "2026-10-02T17:00:00Z"
	s3 := func(last string) string { return serviceOfXML("b", "s3", "Amazon S3", last, "") }
	undated := strings.Replace(s3(""), `>0<`, `>1<`, 1)
	for _, c := range []struct {
		name, running, completed string
		kept                     bool
	}{
		{"the service unused", s3(yesterday), s3(""), false},
		{"the service not listed", s3(yesterday), serviceXML("ec2", "Amazon EC2", "", ""), false},
		{"an older use of it", s3(yesterday), s3(old), false},
		{"a use with no date", undated, s3(""), false},
		{"an older use of it, listed in a second read too", s3(yesterday) + "|" + s3(old), s3(old), false},
		{"the same use", s3(yesterday), s3(yesterday), true},
		{"a later use of it", s3(yesterday), s3(today), true},
		{"a date for the use that had none", undated, s3(yesterday), true},
		{"a service unused, and used since", s3(""), s3(today), true},
	} {
		s := standing(t)
		threeRoles(s)
		jobPerRole(s)
		s.getRole = func(name string) (int, string) { return gotRoleXML(name, `<LastUsedDate>`+today+`</LastUsedDate>`) }
		s.details = func(job, _ string, n int) (int, string) {
			// what each read answers while the job runs, one after another
			running := strings.Split(c.running, "|")
			switch {
			case job != "job-b":
				return completedXML(false, "")
			case n <= len(running):
				return detailsXML("IN_PROGRESS", `<ServicesLastAccessed>`+running[n-1]+`</ServicesLastAccessed>`, false)
			}
			return completedXML(false, "", c.completed)
		}
		bundle, _ := lastUseWaited(t, s, nil)
		want := "b's services: its last-accessed job completed without a use it listed while it ran"
		if c.kept {
			want = ""
		}
		if services := rolesOf(bundle)[1].ServiceLastAccessedDetails; (services != nil) != c.kept || !strings.Contains(notReadOf(bundle), want) || c.kept && notReadOf(bundle) != "" || bundle.Partial() {
			t.Errorf("%s: services %+v, refused %+v, not read:\n%s", c.name, services, bundle.Refused, notReadOf(bundle))
		}
	}
}

package aws

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
)

// The use of each role: with LastUse, the collector asks
// iam:GetRole of every role ListRoles listed, once its job was read, and
// keeps its RoleLastUsed beside the role, as GetRole names it. The read
// role allows iam:GetRole on every role (ReadRolesAndTheirPolicies).

// gotRoleXML is GetRole's answer for the role name, its RoleLastUsed
// holding lastUsed, the XML inside it ("" for an empty one).
func gotRoleXML(name, lastUsed string) (int, string) {
	return 200, `<GetRoleResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><GetRoleResult><Role>` +
		`<Path>/</Path><AssumeRolePolicyDocument>` + encoded(githubPolicy) + `</AssumeRolePolicyDocument>` +
		`<MaxSessionDuration>3600</MaxSessionDuration><RoleId>AROA` + strings.ToUpper(name) + `</RoleId><RoleName>` + name + `</RoleName>` +
		`<Arn>arn:aws:iam::` + account + `:role/` + name + `</Arn><CreateDate>2024-01-02T03:04:05Z</CreateDate>` +
		`<RoleLastUsed>` + lastUsed + `</RoleLastUsed></Role></GetRoleResult>` +
		`<ResponseMetadata><RequestId>r</RequestId></ResponseMetadata></GetRoleResponse>`
}

// threeRoles lists a and b on the first page and c on the second.
func threeRoles(s *stand) {
	s.page = func(n int, _ string) (int, string) {
		if n == 1 {
			return pageXML(true, "after-b", roleXML("a", githubPolicy), roleXML("b", githubPolicy))
		}
		return pageXML(false, "", roleXML("c", githubPolicy))
	}
}

func lastUseOf(t *testing.T, s *stand, explain *bytes.Buffer) Bundle {
	t.Helper()
	if s.generate == nil {
		// each role's last-accessed job, which LastUse also starts
		// (services_test.go), completes listing no service
		s.generate = func(arn string) (int, string) { return generatedXML("job-" + arn[strings.LastIndex(arn, "/")+1:]) }
		s.details = func(string, string, int) (int, string) { return completedXML(false, "") }
	}
	r := reader(s, explain)
	r.LastUse = true
	bundle, err := r.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	eachReadOrSaysWhy(t, bundle)
	return bundle
}

// eachReadOrSaysWhy holds a read with LastUse to what every one keeps: each
// role carries its last use or why it was not read, its services or why they
// were not, and never both of a pair; a boundary only where GetRole answered
// the role listed, which a last use not read says or its reason does; the roles
// lacking either are counted; and no limit says anything of it.
func eachReadOrSaysWhy(t *testing.T, b Bundle) {
	t.Helper()
	lastUse, services := 0, 0
	for _, role := range rolesOf(b) {
		if role.RoleLastUsed == nil {
			lastUse++
		}
		if role.ServiceLastAccessedDetails == nil {
			services++
		}
		if (role.RoleLastUsed == nil) != (role.LastUseNotRead != "") || (role.ServiceLastAccessedDetails == nil) != (role.ServicesNotRead != "") ||
			role.PermissionsBoundary != nil && role.RoleLastUsed == nil && !ofTheRoleListed(role.LastUseNotRead) {
			t.Errorf("role %s carries the last use %+v and why it was not read %q, the services %+v and why they were not %q, and the boundary %+v",
				role.RoleName, role.RoleLastUsed, role.LastUseNotRead, role.ServiceLastAccessedDetails, role.ServicesNotRead, role.PermissionsBoundary)
		}
	}
	if a, b := b.NotRead(); a != lastUse || b != services {
		t.Errorf("%d roles' last use and %d roles' services are counted as not read, want %d and %d", a, b, lastUse, services)
	}
	if len(b.Limits) != 0 {
		t.Errorf("the limits say %+q", b.Limits)
	}
}

// ofTheRoleListed reports whether why, the reason of a last use not read, is one
// of a role GetRole answered as listed.
func ofTheRoleListed(why string) bool {
	return strings.Contains(why, "last-accessed job") && strings.Contains(why, "recorded it used ") ||
		why == "iam:GetRole answered no RoleLastUsed" || strings.HasPrefix(why, "iam:GetRole answered a last use ")
}

func rolesOf(b Bundle) []Role {
	var roles []Role
	for _, page := range b.Pages {
		roles = append(roles, page.Roles...)
	}
	return roles
}

func TestEachRolesLastUseIsAskedOfGetRoleAndKeptBesideIt(t *testing.T) {
	s := standing(t)
	threeRoles(s)
	s.getRole = func(name string) (int, string) {
		switch name {
		case "a":
			return gotRoleXML(name, `<LastUsedDate>2026-09-29T09:30:05Z</LastUsedDate><Region>eu-west-1</Region>`)
		case "b":
			return gotRoleXML(name, ``)
		}
		return gotRoleXML(name, `<LastUsedDate>2025-11-12T08:00:00Z</LastUsedDate>`)
	}
	var explained bytes.Buffer
	bundle := lastUseOf(t, s, &explained)
	if got := strings.Join(s.actions(), ","); got != "GetCallerIdentity,ListAccountAliases,DescribeOrganization,ListRoles,ListRoles,ListSAMLProviders,GenerateServiceLastAccessedDetails,GenerateServiceLastAccessedDetails,GenerateServiceLastAccessedDetails,GetServiceLastAccessedDetails,GetServiceLastAccessedDetails,GetServiceLastAccessedDetails,GetRole,GetRole,GetRole" {
		t.Fatalf("the collector asked %s", got)
	}
	var asked []string
	for _, form := range s.asked {
		if form.Get("Action") == "GetRole" {
			asked = append(asked, form.Get("RoleName"))
		}
	}
	if strings.Join(asked, ",") != "a,b,c" {
		t.Fatalf("GetRole was asked of %v, not each role in the order listed", asked)
	}
	roles := rolesOf(bundle)
	a, b, c := roles[0].RoleLastUsed, roles[1].RoleLastUsed, roles[2].RoleLastUsed
	if a == nil || a.LastUsedDate == nil || !a.LastUsedDate.Equal(time.Date(2026, 9, 29, 9, 30, 5, 0, time.UTC)) || sdk.ToString(a.Region) != "eu-west-1" {
		t.Errorf("a's RoleLastUsed is %+v", a)
	}
	// an empty RoleLastUsed is kept, empty: no use in the period AWS tracks,
	// which is not a role whose use was not read
	if b == nil || b.LastUsedDate != nil || b.Region != nil {
		t.Errorf("b's RoleLastUsed is %+v, want empty and present", b)
	}
	if c == nil || c.LastUsedDate == nil || c.Region != nil {
		t.Errorf("c's RoleLastUsed is %+v, want a date and no Region", c)
	}
	if bundle.Partial() {
		t.Errorf("a whole read reads as partial: refused %+v, limits %+q", bundle.Refused, bundle.Limits)
	}
	var out bytes.Buffer
	if err := bundle.Encode(&out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"RoleLastUsed": {
            "LastUsedDate": "2026-09-29T09:30:05Z",
            "Region": "eu-west-1"
          }`, `"RoleLastUsed": {}`, `"LastUsedDate": "2025-11-12T08:00:00Z"`} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the bundle does not write %s:\n%s", want, out.String())
		}
	}
	for i, line := range []string{
		"cloudarq-collect: calling iam:GetRole: when role 1 of 3 was last used\n",
		"cloudarq-collect: calling iam:GetRole: when role 3 of 3 was last used\n",
	} {
		if !strings.Contains(explained.String(), line) {
			t.Errorf("explain line %d %q is not said:\n%s", i, line, explained.String())
		}
	}
}

// Without LastUse nothing is asked of GetRole and no role carries a
// RoleLastUsed member: its use is not read.
func TestWithoutLastUseNoRoleCarriesOne(t *testing.T) {
	s := standing(t)
	bundle := collected(t, s)
	var out bytes.Buffer
	if err := bundle.Encode(&out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "RoleLastUsed") || rolesOf(bundle)[0].RoleLastUsed != nil {
		t.Fatalf("a read without LastUse writes a RoleLastUsed:\n%s", out.String())
	}
}

// A limit that says that the list of roles is not whole says what a reader of
// who can get in must know, so it stands with LastUse as it does without, and
// nothing that LastUse asks adds to it: neither where every call is answered
// nor where GetRole is refused.
func TestAListOfRolesNotWholeIsALimitWithLastUseToo(t *testing.T) {
	want := []string{"iam:ListRoles said that more follows page 1 and gave no marker to ask for it by, so the collector stopped there"}
	for _, c := range []struct {
		name    string
		getRole func(string) (int, string)
		refused int
	}{
		{"answered", func(name string) (int, string) { return gotRoleXML(name, usedLast) }, 0},
		{"refused", func(string) (int, string) { return refusedNaming() }, 2},
	} {
		s := standing(t)
		s.page = func(int, string) (int, string) {
			return pageXML(true, "", roleXML("a", githubPolicy), roleXML("b", githubPolicy))
		}
		jobPerRole(s)
		s.details = func(string, string, int) (int, string) { return completedXML(false, "") }
		s.getRole = c.getRole
		r := reader(s, nil)
		r.LastUse = true
		bundle, err := r.Collect(context.Background())
		if err != nil {
			t.Fatalf("Collect: %v", err)
		}
		if bundle.Roles() != 2 || !slices.Equal(bundle.Limits, want) || len(bundle.Refused) != c.refused || !bundle.Partial() {
			t.Errorf("%s: %d roles, refused %+v, limits %+q, want two, %d refused and %+q", c.name, bundle.Roles(), bundle.Refused, bundle.Limits, c.refused, want)
		}
		if lastUse, services := bundle.NotRead(); lastUse != c.refused || services != c.refused {
			t.Errorf("%s: %d roles' last use and %d roles' services are not read, want %d of each", c.name, lastUse, services, c.refused)
		}
	}
}

// GetRole refused of one role is a line, and the role says so: it carries no
// RoleLastUsed, which reads as not read, never as no use, and no services,
// since nothing says that its job was of the role listed. The rest are read.
func TestGetRoleRefusedIsALineAndTheRestAreRead(t *testing.T) {
	s := standing(t)
	threeRoles(s)
	s.getRole = func(name string) (int, string) {
		if name == "b" {
			return 403, refusedXML("AccessDenied", "User: reader is not authorized to perform: iam:GetRole")
		}
		return gotRoleXML(name, `<LastUsedDate>2026-09-29T09:30:05Z</LastUsedDate><Region>eu-west-1</Region>`)
	}
	bundle := lastUseOf(t, s, nil)
	if got := strings.Join(s.actions(), ","); got != "GetCallerIdentity,ListAccountAliases,DescribeOrganization,ListRoles,ListRoles,ListSAMLProviders,GenerateServiceLastAccessedDetails,GenerateServiceLastAccessedDetails,GenerateServiceLastAccessedDetails,GetServiceLastAccessedDetails,GetServiceLastAccessedDetails,GetServiceLastAccessedDetails,GetRole,GetRole,GetRole" {
		t.Fatalf("the collector asked %s", got)
	}
	roles := rolesOf(bundle)
	if roles[0].RoleLastUsed == nil || roles[1].RoleLastUsed != nil || roles[2].RoleLastUsed == nil {
		t.Fatalf("RoleLastUsed kept %v, %v, %v", roles[0].RoleLastUsed, roles[1].RoleLastUsed, roles[2].RoleLastUsed)
	}
	if len(bundle.Refused) != 1 || bundle.Refused[0].Call != "iam:GetRole" || bundle.Refused[0].Code != "AccessDenied" {
		t.Fatalf("refused %+v", bundle.Refused)
	}
	if roles[0].ServiceLastAccessedDetails == nil || roles[1].ServiceLastAccessedDetails != nil || roles[2].ServiceLastAccessedDetails == nil {
		t.Errorf("services kept %+v, %+v, %+v", roles[0].ServiceLastAccessedDetails, roles[1].ServiceLastAccessedDetails, roles[2].ServiceLastAccessedDetails)
	}
	if notReadOf(bundle) != "b's last use: AWS refused iam:GetRole with the code AccessDenied\n"+jobNotKept("b") {
		t.Fatalf("not read:\n%s", notReadOf(bundle))
	}
}

// A role IAM no longer holds when GetRole is asked, deleted since it was
// listed, is passed over: its use is not read, and its job is not kept, since
// it was asked for by an ARN a role made again under its name would have. The
// rest are read.
func TestARoleGoneBeforeGetRoleIsPassedOver(t *testing.T) {
	s := standing(t)
	threeRoles(s)
	s.getRole = func(name string) (int, string) {
		if name == "b" {
			return 404, refusedXML("NoSuchEntity", "The role with name b cannot be found.")
		}
		return gotRoleXML(name, ``)
	}
	bundle := lastUseOf(t, s, nil)
	roles := rolesOf(bundle)
	if roles[0].RoleLastUsed == nil || roles[1].RoleLastUsed != nil || roles[2].RoleLastUsed == nil {
		t.Fatalf("RoleLastUsed kept %v, %v, %v", roles[0].RoleLastUsed, roles[1].RoleLastUsed, roles[2].RoleLastUsed)
	}
	if notReadOf(bundle) != goneAtGetRole+jobNotKept("b") || roles[1].ServiceLastAccessedDetails != nil || bundle.Partial() {
		t.Fatalf("refused %+v, not read:\n%s", bundle.Refused, notReadOf(bundle))
	}
}

// An answer with no RoleLastUsed at all, which GetRole does not give, says
// nothing of the role's use: the role carries none, which reads as not
// read, and says why; never kept as an empty one, which would read
// as no use recorded. The boundary of the same answer is kept.
func TestAnAnswerWithNoRoleLastUsedIsNotRead(t *testing.T) {
	s := standing(t)
	threeRoles(s)
	s.getRole = func(name string) (int, string) {
		status, body := gotRoleXML(name, ``)
		if name == "c" {
			body = boundedXML(strings.Replace(body, `<RoleLastUsed></RoleLastUsed>`, ``, 1))
		}
		return status, body
	}
	bundle := lastUseOf(t, s, nil)
	roles := rolesOf(bundle)
	if roles[0].RoleLastUsed == nil || roles[1].RoleLastUsed == nil || roles[2].RoleLastUsed != nil {
		t.Fatalf("RoleLastUsed kept %v, %v, %v", roles[0].RoleLastUsed, roles[1].RoleLastUsed, roles[2].RoleLastUsed)
	}
	if notReadOf(bundle) != "c's last use: iam:GetRole answered no RoleLastUsed" || bundle.Partial() {
		t.Fatalf("refused %+v, not read:\n%s", bundle.Refused, notReadOf(bundle))
	}
	if roles[2].PermissionsBoundary == nil {
		t.Error("c lost the boundary the same answer gave")
	}
}

// notReadOf is what the roles of a bundle say was not read of them, one to a
// line in the order listed, a role's last use before its services, for a test
// to hold whole.
func notReadOf(b Bundle) string {
	var lines []string
	for _, role := range rolesOf(b) {
		if role.LastUseNotRead != "" {
			lines = append(lines, role.RoleName+"'s last use: "+role.LastUseNotRead)
		}
		if role.ServicesNotRead != "" {
			lines = append(lines, role.RoleName+"'s services: "+role.ServicesNotRead)
		}
	}
	return strings.Join(lines, "\n")
}

// goneAtGetRole is what b says of its last use where IAM no longer held it.
const goneAtGetRole = "b's last use: IAM no longer held this role when iam:GetRole was asked of it\n"

// jobNotKept is what role says of its services where its job was read and is
// not kept, GetRole having answered no such role, or another.
func jobNotKept(role string) string {
	return role + "'s services: iam:GetRole did not answer the role listed, so what its last-accessed job answered is not kept"
}

// A role deleted and made again under its name while the account is read is
// another role: GetRole's answer for the name is kept beside the role listed
// only where both name one RoleId, and one ARN, path, name and date of
// making with it. Where they do not, neither the last use nor the boundary
// is kept, nor what its job answered, and the role says so.
func TestARoleGetRoleAnswersAsAnotherKeepsNothingOfIt(t *testing.T) {
	const listed, answered = "listed", "answered"
	without := func(member string) string {
		return "b's last use: iam:GetRole answered without the " + member + " this role is listed with"
	}
	unlisted := func(member string) string {
		return "b's last use: it is listed without a " + member + ", so whether iam:GetRole answered the same role is not known"
	}
	const another = "b's last use: iam:GetRole answered another role than the one listed"
	for _, c := range []struct {
		name, in, old, new, want string
	}{
		{"made again during the read", answered,
			`<RoleId>AROAB</RoleId><RoleName>b</RoleName><Arn>arn:aws:iam::123456789012:role/b</Arn><CreateDate>2024-01-02T03:04:05Z</CreateDate>`,
			`<RoleId>AROANEWROLE</RoleId><RoleName>b</RoleName><Arn>arn:aws:iam::123456789012:role/b</Arn><CreateDate>2026-10-02T17:59:00Z</CreateDate>`, another},
		{"another RoleId", answered, `<RoleId>AROAB</RoleId>`, `<RoleId>AROANEWROLE</RoleId>`, another},
		{"the RoleId in another case", answered, `<RoleId>AROAB</RoleId>`, `<RoleId>aroab</RoleId>`, another},
		{"no RoleId answered", answered, `<RoleId>AROAB</RoleId>`, ``, without("RoleId")},
		{"no RoleId listed", listed, `<RoleId>AROAB</RoleId>`, ``, unlisted("RoleId")},
		{"the name in another case", answered, `<RoleName>b</RoleName>`, `<RoleName>B</RoleName>`, without("RoleName")},
		{"another ARN", answered, `:role/b</Arn>`, `:role/ci/b</Arn>`, without("Arn")},
		{"another path", answered, `<Path>/</Path>`, `<Path>/ci/</Path>`, without("Path")},
		{"another date of making", answered, `2024-01-02T03:04:05Z`, `2026-10-02T17:59:00Z`, without("CreateDate")},
		{"no date of making answered", answered, `<CreateDate>2024-01-02T03:04:05Z</CreateDate>`, ``, without("CreateDate")},
		{"no date of making listed", listed, `<CreateDate>2024-01-02T03:04:05Z</CreateDate>`, ``, unlisted("CreateDate")},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := standing(t)
			s.page = func(int, string) (int, string) {
				b := roleXML("b", githubPolicy)
				if c.in == listed {
					b = strings.Replace(b, c.old, c.new, 1)
				}
				return pageXML(false, "", roleXML("a", githubPolicy), b, roleXML("c", githubPolicy))
			}
			jobPerRole(s)
			s.details = func(string, string, int) (int, string) { return completedXML(false, "") }
			s.getRole = func(name string) (int, string) {
				status, body := gotRoleXML(name, ``)
				if name == "b" {
					body = strings.Replace(body, `<RoleLastUsed>`, `<PermissionsBoundary><PermissionsBoundaryType>Policy</PermissionsBoundaryType>`+
						`<PermissionsBoundaryArn>arn:aws:iam::aws:policy/ReadOnlyAccess</PermissionsBoundaryArn></PermissionsBoundary><RoleLastUsed>`, 1)
					if c.in == answered {
						changed := strings.Replace(body, c.old, c.new, 1)
						if changed == body {
							t.Fatalf("GetRole's answer holds no %s", c.old)
						}
						body = changed
					}
				}
				return status, body
			}
			bundle, _ := lastUseWaited(t, s, nil)
			b := rolesOf(bundle)[1]
			if b.RoleLastUsed != nil || b.PermissionsBoundary != nil || b.ServiceLastAccessedDetails != nil {
				t.Errorf("b keeps the use %+v, the boundary %+v and the services %+v of a role it is not known to be", b.RoleLastUsed, b.PermissionsBoundary, b.ServiceLastAccessedDetails)
			}
			if got := strings.Join(jobsAsked(s), ","); got != "start a,start b,start c,read job-a,read job-b,read job-c" {
				t.Errorf("the jobs were asked %s", got)
			}
			if got, want := notReadOf(bundle), c.want+"\n"+jobNotKept("b"); got != want || len(bundle.Refused) != 0 {
				t.Errorf("refused %+v, not read\n%s\nwant\n%s", bundle.Refused, got, want)
			}
			for _, i := range []int{0, 2} {
				if role := rolesOf(bundle)[i]; role.RoleLastUsed == nil || role.ServiceLastAccessedDetails == nil {
					t.Errorf("%s, the same role in both answers, keeps %+v", role.RoleName, role)
				}
			}
		})
	}
}

// AWS writes a date with a fraction of a second or without one: the same
// date of making written both ways is one role's.
func TestADateOfMakingWrittenWithAFractionIsTheSame(t *testing.T) {
	s := standing(t)
	threeRoles(s)
	s.getRole = func(name string) (int, string) {
		status, body := gotRoleXML(name, ``)
		return status, strings.Replace(body, `2024-01-02T03:04:05Z`, `2024-01-02T03:04:05.241Z`, 1)
	}
	bundle := lastUseOf(t, s, nil)
	for _, role := range rolesOf(bundle) {
		if role.RoleLastUsed == nil {
			t.Errorf("%s keeps no last use: %s", role.RoleName, role.LastUseNotRead)
		}
	}
}

// A RoleLastUsed that names a Region that is not one, or a Region with no
// date, is not an answer AWS documents, and the engine refuses a whole
// bundle that holds one: the role's last use is not read, which it says, and
// its services and its boundary still are, since it is the role listed.
func TestALastUseInNoRegionsNameIsNotRead(t *testing.T) {
	const date = `<LastUsedDate>2026-09-29T09:30:05Z</LastUsedDate>`
	const named = "b's last use: iam:GetRole answered a last use in a Region that is not a Region's name"
	const undated = "b's last use: iam:GetRole answered a last use with a Region and no date"
	for _, c := range []struct{ name, used, want string }{
		{"an empty Region", date + `<Region></Region>`, named},
		{"a Region of a space", date + `<Region> </Region>`, named},
		{"a Region in capitals", date + `<Region>EU-WEST-1</Region>`, named},
		{"a word with no number", date + `<Region>global</Region>`, named},
		{"a Region beginning with a digit", date + `<Region>1-west-1</Region>`, named},
		{"a Region longer than any", date + `<Region>eu-` + strings.Repeat("w", 29) + `1</Region>`, named},
		{"a Region with an underscore", date + `<Region>eu_west_1</Region>`, named},
		{"a Region and no date", `<Region>eu-west-1</Region>`, undated},
	} {
		s := standing(t)
		threeRoles(s)
		s.getRole = func(name string) (int, string) {
			if name == "b" {
				status, body := gotRoleXML(name, c.used)
				return status, boundedXML(body)
			}
			return gotRoleXML(name, date+`<Region>eu-west-1</Region>`)
		}
		bundle := lastUseOf(t, s, nil)
		roles := rolesOf(bundle)
		if roles[0].RoleLastUsed == nil || roles[1].RoleLastUsed != nil || roles[2].RoleLastUsed == nil {
			t.Errorf("%s: RoleLastUsed kept %v, %v, %v", c.name, roles[0].RoleLastUsed, roles[1].RoleLastUsed, roles[2].RoleLastUsed)
		}
		if notReadOf(bundle) != c.want || roles[1].ServiceLastAccessedDetails == nil || roles[1].PermissionsBoundary == nil || bundle.Partial() {
			t.Errorf("%s: not read %s, refused %+v, services %+v, boundary %+v", c.name, notReadOf(bundle), bundle.Refused, roles[1].ServiceLastAccessedDetails, roles[1].PermissionsBoundary)
		}
	}
}

// A list of Regions the engine would refuse the whole bundle for is one
// ListRegions never answers: a Region with no name or one that is not a
// Region's, one listed twice, an opt status missing or not one AWS writes,
// or no Region the account may use. None of it is kept, and a line in
// refused says why.
func TestAListOfRegionsAWSNeverAnswersIsNotKept(t *testing.T) {
	east := Region{RegionName: "us-east-1", RegionOptStatus: "ENABLED_BY_DEFAULT"}
	for _, c := range []struct {
		name    string
		regions []Region
		want    string
	}{
		{"an empty name", []Region{east, {RegionName: "", RegionOptStatus: "ENABLED"}}, "AWS answered a Region with no name, or one that is not a Region's"},
		{"a name that is not one", []Region{east, {RegionName: "EU West", RegionOptStatus: "ENABLED"}}, "AWS answered a Region with no name, or one that is not a Region's"},
		{"a Region twice", []Region{east, {RegionName: "us-east-1", RegionOptStatus: "DISABLED"}}, "AWS answered the Region us-east-1 twice"},
		{"no status", []Region{east, {RegionName: "eu-south-2"}}, "AWS answered the Region eu-south-2 with no opt status, or one that is not a word of capitals"},
		{"a status that is not one", []Region{east, {RegionName: "eu-south-2", RegionOptStatus: "enabled"}}, "AWS answered the Region eu-south-2 with no opt status, or one that is not a word of capitals"},
		{"a status longer than any", []Region{east, {RegionName: "eu-south-2", RegionOptStatus: strings.Repeat("E", 65)}}, "AWS answered the Region eu-south-2 with no opt status, or one that is not a word of capitals"},
		{"none the account may use", []Region{{RegionName: "us-east-1", RegionOptStatus: "DISABLED"}}, "AWS answered no Region the account may use"},
	} {
		bundle := regionsRead(t, true, &listing{regions: c.regions}, nil)
		if bundle.Regions != nil || len(bundle.Limits) != 0 || len(bundle.Refused) != 1 || bundle.Refused[0] != (Refused{Call: "account:ListRegions", Code: unanswered, Message: c.want}) {
			t.Errorf("%s: regions %v, refused %+v", c.name, bundle.Regions, bundle.Refused)
		}
	}
	// a status AWS adds later is a word of capitals too, and is kept
	later := []Region{east, {RegionName: "eu-south-2", RegionOptStatus: "PENDING"}}
	if bundle := regionsRead(t, true, &listing{regions: later}, nil); bundle.Regions == nil || len(*bundle.Regions) != 2 || bundle.Partial() {
		t.Errorf("a status AWS adds later: regions %v, refused %+v", bundle.Regions, bundle.Refused)
	}
}

// GetRole answering with no role is a refusal of that role's, whose job is not
// kept.
func TestAnAnswerWithNoRoleIsARefusalOfThatRole(t *testing.T) {
	s := standing(t)
	threeRoles(s)
	s.getRole = func(name string) (int, string) {
		if name != "b" {
			return gotRoleXML(name, ``)
		}
		return 200, `<GetRoleResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><GetRoleResult></GetRoleResult></GetRoleResponse>`
	}
	bundle := lastUseOf(t, s, nil)
	if len(bundle.Refused) != 1 || bundle.Refused[0] != (Refused{Call: "iam:GetRole", Code: unanswered, Message: "AWS answered without a role"}) ||
		notReadOf(bundle) != "b's last use: iam:GetRole answered without a role\n"+jobNotKept("b") {
		t.Errorf("refused %+v, not read:\n%s", bundle.Refused, notReadOf(bundle))
	}
	if got := strings.Join(jobsAsked(s), ","); got != "start a,start b,start c,read job-a,read job-b,read job-c" {
		t.Errorf("the jobs were asked %s", got)
	}
}

// A job is asked for by the role's ARN and its answer names no RoleId, so
// what it answered is kept only where GetRole, asked once the job was read,
// answers the RoleId listed: "The unique ID can provide a unique identifier
// for each IAM user or role you create"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html,
// read on 2026-12-22), so a role that has it at both ends of the job had it
// throughout. A role deleted and made again under its name at any point of
// its job keeps nothing, and so does one deleted. GetRole is asked once of
// each role.
func TestARoleMadeAgainAroundItsJobKeepsNothing(t *testing.T) {
	const day, today = "2026-03-16T18:00:00Z", "2026-10-02T17:59:30Z"
	const another = "b's last use: iam:GetRole answered another role than the one listed\n"
	for _, c := range []struct {
		name string
		// again is the call of role b's job as AWS answers which b is
		// replaced: its start, or a read of it
		again   string
		deleted bool
		used    string // when the role the job is of was last used
		want    string
	}{
		{"made again before its job was started", "start", false, "", another + jobNotKept("b")},
		{"made again while its job ran", "read 1", false, "", another + jobNotKept("b")},
		{"made again once its job was read", "read 2", false, "", another + jobNotKept("b")},
		{"made again before its job was started, and used", "start", false, today, another + jobNotKept("b")},
		{"deleted once its job was read", "read 2", true, "", goneAtGetRole + jobNotKept("b")},
	} {
		s := standing(t)
		threeRoles(s)
		jobPerRole(s)
		replaced := false
		start := s.generate
		s.generate = func(arn string) (int, string) {
			replaced = replaced || c.again == "start" && strings.HasSuffix(arn, "/b")
			return start(arn)
		}
		s.details = func(job, _ string, n int) (int, string) {
			if job != "job-b" {
				return completedXML(false, "")
			}
			replaced = replaced || c.again == "read "+strconv.Itoa(n)
			if n == 1 {
				return detailsXML("IN_PROGRESS", ``, false)
			}
			return completedXML(false, "", serviceOfXML("b", "s3", "Amazon S3", c.used, ""))
		}
		s.getRole = func(name string) (int, string) {
			status, body := gotRoleXML(name, `<LastUsedDate>`+day+`</LastUsedDate>`)
			switch {
			case name != "b" || !replaced:
				return status, body
			case c.deleted:
				return 404, refusedXML("NoSuchEntity", "The role with name b cannot be found.")
			}
			return status, strings.NewReplacer("AROAB", "AROANEWROLE", "2024-01-02", "2026-10-02", `<LastUsedDate>`+day+`</LastUsedDate>`, ``).Replace(body)
		}
		bundle, _ := lastUseWaited(t, s, nil)
		if b := rolesOf(bundle)[1]; b.RoleLastUsed != nil || b.ServiceLastAccessedDetails != nil {
			t.Errorf("%s: b keeps the use %+v and the services %+v", c.name, b.RoleLastUsed, b.ServiceLastAccessedDetails)
		}
		if notReadOf(bundle) != c.want || len(bundle.Refused) != 0 {
			t.Errorf("%s: refused %+v, not read\n%s\nwant\n%s", c.name, bundle.Refused, notReadOf(bundle), c.want)
		}
		if asked := strings.Count(strings.Join(s.actions(), ","), "GetRole"); asked != 3 {
			t.Errorf("%s: GetRole was asked %d times of 3 roles", c.name, asked)
		}
	}
}

// A run that ends amid a large account keeps what it read whole: the roles
// are read a part at a time, each part's jobs and then its GetRole, and each
// role the run did not reach says so of its last use and of its services.
func TestARunThatEndsKeepsTheRolesItRead(t *testing.T) {
	const listed = 250
	s := standing(t)
	s.page = func(int, string) (int, string) {
		var roles []string
		for i := range listed {
			roles = append(roles, roleXML("r"+strconv.Itoa(i), githubPolicy))
		}
		return pageXML(false, "", roles...)
	}
	jobPerRole(s)
	s.details = func(string, string, int) (int, string) { return completedXML(false, "") }
	run, end := context.WithCancel(context.Background())
	defer end()
	calls := 0
	count := func() {
		if calls++; calls == 320 {
			end()
		}
	}
	start, read, get := s.generate, s.details, s.getRole
	s.generate = func(arn string) (int, string) { count(); return start(arn) }
	s.details = func(job, marker string, n int) (int, string) { count(); return read(job, marker, n) }
	s.getRole = func(name string) (int, string) { count(); return get(name) }
	r := reader(s, nil)
	r.LastUse = true
	bundle, err := r.Collect(run)
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	eachReadOrSaysWhy(t, bundle)
	whole, unreached := 0, 0
	for _, role := range rolesOf(bundle) {
		if role.RoleLastUsed != nil && role.ServiceLastAccessedDetails != nil {
			whole++
		}
		if role.RoleLastUsed == nil && role.ServiceLastAccessedDetails != nil {
			t.Errorf("%s keeps services and no answer of GetRole's", role.RoleName)
		}
		if role.LastUseNotRead == "the run ended before iam:GetRole was asked of this role" {
			unreached++
		}
	}
	if whole != 100 {
		t.Errorf("%d roles are read whole in 320 calls, want the first 100", whole)
	}
	if role := rolesOf(bundle)[100]; unreached != 149 || role.LastUseNotRead != "iam:GetRole was not answered" || len(bundle.Refused) != 3 {
		t.Errorf("refused %+v, %d roles say that the run did not reach them, and the one GetRole was asked of last says %q", bundle.Refused, unreached, role.LastUseNotRead)
	}
}

// A role gone when its job was asked for, and still gone when GetRole was,
// says both once: no job of it was read that could be said not to be kept.
func TestARoleGoneBeforeItsJobAndAtGetRoleIsSaidOnceEach(t *testing.T) {
	s := standing(t)
	threeRoles(s)
	jobPerRole(s)
	start := s.generate
	s.generate = func(arn string) (int, string) {
		if strings.HasSuffix(arn, "/b") {
			return 404, refusedXML("NoSuchEntity", "The role with name b cannot be found.")
		}
		return start(arn)
	}
	s.details = func(string, string, int) (int, string) { return completedXML(false, "") }
	s.getRole = func(name string) (int, string) {
		if name == "b" {
			return 404, refusedXML("NoSuchEntity", "The role with name b cannot be found.")
		}
		return gotRoleXML(name, ``)
	}
	bundle, _ := lastUseWaited(t, s, nil)
	if want := goneAtGetRole + "b's services: IAM no longer held this role when its last-accessed job was asked for"; notReadOf(bundle) != want || bundle.Partial() {
		t.Errorf("refused %+v, not read:\n%s", bundle.Refused, notReadOf(bundle))
	}
}

// A call refused of ten roles in a row is asked no more, since what refuses
// them would refuse the rest: every role after the tenth says so itself. One
// AWS answers between begins the count again, so that nine here and nine there
// end nothing.
func TestACallRefusedOfTenRolesInARowIsAskedNoMore(t *testing.T) {
	const listed = 30
	const start, read, get = "GenerateServiceLastAccessedDetails", "GetServiceLastAccessedDetails", "GetRole"
	unasked := func(call string) string {
		return "iam:" + call + " failed for 10 roles in a row before this one, so it was not asked of this role"
	}
	const unkept = ", and nothing a last-accessed job answers is kept without its answer"
	for _, c := range []struct {
		name string
		// refused is whether call is refused of the role at, from 0
		refused func(call string, at int) bool
		asked   string // how many times each call was asked
		// after is how many roles say each reason of a call asked no more: of
		// their last use, and of their services
		after map[string]int
		whole int // the roles that carry a last use and services
	}{
		{"none of its permission", func(call string, _ int) bool { return call == start }, "10 0 30", map[string]int{unasked(start): 20}, 0},
		{"the reads from the sixth on", func(call string, at int) bool { return call == read && at >= 5 }, "30 15 30", map[string]int{unasked(read): 15}, 5},
		{"GetRole from the sixth on", func(call string, at int) bool { return call == get && at >= 5 }, "30 30 15", map[string]int{unasked(get): 15, unasked(get) + unkept: 15}, 5},
		{"the last ten", func(call string, at int) bool { return at >= 20 }, "30 20 30", nil, 20},
		{"GetRole of the last ten", func(call string, at int) bool { return call == get && at >= 20 }, "30 30 30", nil, 20},
		{"the starts from the sixth on, and GetRole from the second", func(call string, at int) bool { return call == start && at >= 5 || call == get && at >= 1 }, "15 5 11",
			map[string]int{unasked(start): 15, unasked(get): 19}, 1},
		{"each call of all but every tenth", func(_ string, at int) bool { return at%10 != 9 }, "30 3 30", nil, 3},
	} {
		s := standing(t)
		s.page = func(int, string) (int, string) {
			var roles []string
			for i := range listed {
				roles = append(roles, roleXML("r"+strconv.Itoa(i), githubPolicy))
			}
			return pageXML(false, "", roles...)
		}
		jobPerRole(s)
		started := s.generate
		at := func(name string) int {
			n, _ := strconv.Atoi(name[strings.LastIndex(name, "r")+1:])
			return n
		}
		s.generate = func(arn string) (int, string) {
			if c.refused(start, at(arn)) {
				return 403, refusedXML("AccessDenied", "no")
			}
			return started(arn)
		}
		s.details = func(job, _ string, _ int) (int, string) {
			if c.refused(read, at(job)) {
				return 403, refusedXML("AccessDenied", "no")
			}
			return completedXML(false, "")
		}
		s.getRole = func(name string) (int, string) {
			if c.refused(get, at(name)) {
				return 403, refusedXML("AccessDenied", "no")
			}
			return gotRoleXML(name, ``)
		}
		bundle, _ := lastUseWaited(t, s, nil)
		calls := map[string]int{}
		for _, action := range s.actions() {
			calls[action]++
		}
		if asked := fmt.Sprint(calls[start], calls[read], calls[get]); asked != c.asked {
			t.Errorf("%s: the calls were asked %s times, want %s", c.name, asked, c.asked)
		}
		after, whole := map[string]int{}, 0
		for _, role := range rolesOf(bundle) {
			for _, why := range []string{role.LastUseNotRead, role.ServicesNotRead} {
				if strings.Contains(why, "in a row") {
					after[why]++
				}
			}
			switch {
			case role.RoleLastUsed != nil && role.ServiceLastAccessedDetails != nil:
				whole++
			case role.ServiceLastAccessedDetails != nil:
				t.Errorf("%s: %s keeps services and no answer of GetRole's", c.name, role.RoleName)
			}
		}
		if !maps.Equal(after, c.after) {
			t.Errorf("%s: the roles after say %v, want %v", c.name, after, c.after)
		}
		if whole != c.whole {
			t.Errorf("%s: %d roles are read whole, want %d", c.name, whole, c.whole)
		}
	}
}

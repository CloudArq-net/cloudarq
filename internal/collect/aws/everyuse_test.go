package aws

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"flag"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
)

// No role reads unused for 90 days where any answer of the run named a use of
// it that may be within them: whichever role's job the answer was of, whatever
// became of that job or of the role's own, dated or not. The bundle is read as
// a customer's is, by the command built from this checkout.

// unused builds the command, and answers how it reads a bundle: what
// unused_90_days says of each role by name, "" for one whose use was not read.
// The bundle is given what no role is said unused without: the Regions of an
// account AWS tracks a role's use in all of, which no collector reads yet, and
// one role more, whose job ended at ended and so shows AWS's own time.
func unused(t *testing.T) func(Bundle, time.Time) map[string]string {
	t.Helper()
	const root = "../../.."
	binary := filepath.Join(t.TempDir(), "cloudarq")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	build := exec.Command("go", "build", "-o", binary, "./cmd/cloudarq")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("the command could not be built: %v\n%s", err, out)
	}
	raw, err := os.ReadFile(root + "/testdata/bundles/17-aws-roles-last-used/bundle.json")
	if err != nil {
		t.Fatal(err)
	}
	var tracked struct {
		Regions *[]Region `json:"regions"`
	}
	if err := json.Unmarshal(raw, &tracked); err != nil || tracked.Regions == nil {
		t.Fatalf("no Regions were read: %v", err)
	}
	return func(bundle Bundle, ended time.Time) map[string]string {
		t.Helper()
		policy := githubPolicy
		bundle.Regions = tracked.Regions
		bundle.Pages = append(slices.Clone(bundle.Pages), Page{Roles: []Role{{
			Path: "/", RoleName: "timekeeper", RoleId: "AROATIMEKEEPER", Arn: "arn:aws:iam::" + account + ":role/timekeeper",
			CreateDate: ended.AddDate(-1, 0, 0), AssumeRolePolicyDocument: &policy,
			ServiceLastAccessedDetails: &ServiceLastAccessedDetails{JobCompletionDate: &ended, ServicesLastAccessed: []ServiceLastAccessed{}},
		}}})
		var in bytes.Buffer
		if err := bundle.Encode(&in); err != nil {
			t.Fatal(err)
		}
		read := exec.Command(binary, "admits", "--bundle", "-", "--json")
		read.Stdin = &in
		out, err := read.Output()
		var f struct {
			Error string `json:"error"`
			Roles []struct {
				Name string `json:"name"`
				Use  struct {
					Unused string `json:"unused_90_days"`
				} `json:"use"`
			} `json:"roles"`
		}
		if err != nil || json.Unmarshal(out, &f) != nil || f.Error != "" || len(f.Roles) != bundle.Roles() {
			t.Fatalf("the bundle was not read (%v): %d roles of %d, %s", err, len(f.Roles), bundle.Roles(), f.Error)
		}
		said := map[string]string{}
		for _, role := range f.Roles {
			said[role.Name] = role.Use.Unused
		}
		return said
	}
}

// boundedXML gives GetRole's answer a permissions boundary.
func boundedXML(body string) string {
	return strings.Replace(body, `</CreateDate>`, `</CreateDate><PermissionsBoundary><PermissionsBoundaryType>Policy</PermissionsBoundaryType>`+
		`<PermissionsBoundaryArn>arn:aws:iam::aws:policy/ReadOnlyAccess</PermissionsBoundaryArn></PermissionsBoundary>`, 1)
}

// manyRoles lists r0 and on, n of them, each last used as GetRole says in
// lastUsed and bounded.
func manyRoles(s *stand, n int, lastUsed string) {
	s.page = func(int, string) (int, string) {
		var roles []string
		for i := range n {
			roles = append(roles, roleXML("r"+strconv.Itoa(i), githubPolicy))
		}
		return pageXML(false, "", roles...)
	}
	jobPerRole(s)
	s.getRole = func(name string) (int, string) {
		status, body := gotRoleXML(name, lastUsed)
		return status, boundedXML(body)
	}
}

func written(at time.Time) string { return at.Format(time.RFC3339) }

// The last role, of a part of its own, was last used 324 days ago by GetRole's
// answer, and another answer names a use of it.
func TestAUseNamedInAnyJobKeepsItsRoleFromReadingUnused(t *testing.T) {
	read := unused(t)
	const ofAnother, ofIts = "another role's last-accessed job recorded it used ", "its last-accessed job, which is not kept, recorded it used "
	const later, undated = "later than iam:GetRole answered", "and not when"
	const failure = `<Error><Message>no</Message><Code>ServiceFailure</Code></Error>`
	const arn = "arn:aws:iam::" + account + ":role/"
	yesterday := written(stamp.AddDate(0, 0, -1))
	use := func(entity, last string) string {
		s := `<member><ServiceName>Amazon S3</ServiceName><ServiceNamespace>s3</ServiceNamespace>`
		if last != "" {
			s += `<LastAuthenticated>` + last + `</LastAuthenticated>`
		}
		if entity != "" {
			s += `<LastAuthenticatedEntity>` + entity + `</LastAuthenticatedEntity>`
		}
		return s + `<TotalAuthenticatedEntities>1</TotalAuthenticatedEntities></member>`
	}
	completed := func(services ...string) func(string, int) (int, string) {
		return func(string, int) (int, string) { return completedXML(false, "", services...) }
	}
	raw := func(status, inside string) func(string, int) (int, string) {
		return func(string, int) (int, string) {
			return detailsXML(status, `<ServicesLastAccessed>`+inside+`</ServicesLastAccessed>`, false)
		}
	}
	unlisted := completed(serviceXML("s3", "Amazon S3", "", ""))
	failed := raw("FAILED", "")
	action := func(entity, last string) string {
		if last != "" {
			last = `<LastAccessedTime>` + last + `</LastAccessedTime>`
		}
		return strings.Replace(serviceXML("s3", "Amazon S3", "", ""), `</member>`, `<TrackedActionsLastAccessed><member><ActionName>GetObject</ActionName><LastAccessedEntity>`+
			entity+`</LastAccessedEntity>`+last+`</member></TrackedActionsLastAccessed></member>`, 1)
	}
	for _, c := range []struct {
		name string
		// seventh and own answer the jobs of r7, of the first part, and of the
		// last role, which is given r7's where own is nil
		seventh, own func(marker string, n int) (int, string)
		why          string // "" where the last use stays
		says         string // whether r100 reads as unused
		never        bool   // whether GetRole recorded no use of it
	}{
		{"one job of both, a dated use", completed(use(arn+"r100", yesterday)), nil, ofAnother + later, "", false},
		{"one job of both, a use with no date", completed(use(arn+"r100", "")), nil, ofAnother + undated, "", false},
		{"its own job lists no use", completed(use(arn+"r100", yesterday)), unlisted, ofAnother + later, "", false},
		{"its own job failed", completed(use(arn+"r100", yesterday)), failed, ofAnother + later, "", false},
		{"its own job lists no use, a use with no date", completed(use(arn+"r100", "")), unlisted, ofAnother + undated, "", false},
		{"its own job failed, a use with no date", completed(use(arn+"r100", "")), failed, ofAnother + undated, "", false},
		{"a session of it", completed(use("arn:aws:sts::"+account+":assumed-role/r100/ci", yesterday)), unlisted, ofAnother + later, "", false},
		{"its name in capitals", completed(use(arn+"R100", yesterday)), unlisted, ofAnother + later, "", false},
		{"its name on a path", completed(use(arn+"ci/r100", yesterday)), unlisted, ofAnother + later, "", false},
		{"an action", completed(action(arn+"r100", yesterday)), unlisted, ofAnother + later, "", false},
		{"an action with no date", completed(action(arn+"r100", "")), unlisted, ofAnother + undated, "", false},
		{"a job that failed", raw("FAILED", use(arn+"r100", yesterday)+failure), unlisted, ofAnother + later, "", false},
		{"a job that never ended", raw("IN_PROGRESS", use(arn+"r100", yesterday)), unlisted, ofAnother + later, "", false},
		{"a status IAM does not document", raw("STOPPED", use(arn+"r100", yesterday)), unlisted, ofAnother + later, "", false},
		{"the last page", func(marker string, _ int) (int, string) {
			if marker == "" {
				return completedXML(true, "next", serviceXML("ec2", "Amazon EC2", "", ""))
			}
			return completedXML(false, "", use(arn+"r100", yesterday))
		}, unlisted, ofAnother + later, "", false},
		{"a use of no one named, in one job of both", completed(use("", yesterday)), nil, ofIts + later, "", false},
		{"a use of no one named and no date, in one job of both", completed(use("", "")), nil, ofIts + undated, "", false},
		{"what names no one, in its own job", unlisted, raw("FAILED", use("r100", yesterday)), ofIts + later, "", false},
		{"a use with no date it listed while its job ran", unlisted, func(_ string, n int) (int, string) {
			if n == 1 {
				return detailsXML("IN_PROGRESS", `<ServicesLastAccessed>`+use(arn+"r100", "")+`</ServicesLastAccessed>`, false)
			}
			return completedXML(false, "", use(arn+"r100", "2025-11-12T08:00:00Z"))
		}, "its last-accessed job recorded it used " + undated, "", false},

		{"no use named", unlisted, unlisted, "", "yes", false},
		{"a use no later", completed(use(arn+"r100", "2025-11-12T08:00:00Z")), unlisted, "", "yes", false},
		{"a use a few hours later, long before", completed(use(arn+"r100", "2025-11-12T12:00:00Z")), unlisted, "", "yes", false},
		{"a use from before it was made", completed(use(arn+"r100", "2024-01-02T03:04:04Z")), unlisted, "", "yes", false},
		{"a use from before it was made, none recorded", completed(use(arn+"r100", "2024-01-02T03:04:04Z")), unlisted, "", "yes", true},
		{"a use from the second it was made, none recorded", completed(use(arn+"r100", "2024-01-02T03:04:05Z")), unlisted, ofAnother + later, "", true},
		{"a use of a user of its name", completed(use("arn:aws:iam::"+account+":user/r100", yesterday)), unlisted, "", "yes", false},
		{"a use of a role of its name in another account", completed(use("arn:aws:iam::444455556666:role/r100", yesterday)), unlisted, "", "yes", false},
		{"a use of a role not listed", completed(use(arn+"other", yesterday)), unlisted, "", "yes", false},
		{"a use of no one named, in another's own job", completed(use("", yesterday)), unlisted, "", "yes", false},
		// a use on record within the days is one, whichever record is behind
		{"a use its own services say too", completed(use(arn+"r100", yesterday)), completed(use(arn+"r100", yesterday)), "", "no", false},
		{"a use with no date, its own services one within the days", completed(use(arn+"r100", "")), completed(use(arn+"r100", yesterday)), "", "no", false},
	} {
		s := standing(t)
		lastUsed := usedLast
		if c.never {
			lastUsed = ``
		}
		manyRoles(s, rolesAtOnce+1, lastUsed)
		start := s.generate
		s.generate = func(arn string) (int, string) {
			if c.own == nil {
				arn = strings.Replace(arn, "/r100", "/r7", 1)
			}
			return start(arn)
		}
		s.details = func(job, marker string, n int) (int, string) {
			switch job {
			case "job-r7":
				return c.seventh(marker, n)
			case "job-r100":
				return c.own(marker, n)
			}
			return completedXML(false, "")
		}
		bundle, _ := lastUseWaited(t, s, nil)
		role := rolesOf(bundle)[100]
		if (role.RoleLastUsed == nil) != (c.why != "") || role.LastUseNotRead != c.why || role.PermissionsBoundary == nil {
			t.Errorf("%s: r100 keeps the use %+v and the boundary %+v, and says %q, want %q", c.name, role.RoleLastUsed, role.PermissionsBoundary, role.LastUseNotRead, c.why)
		}
		if got := read(bundle, stamp)["r100"]; got != c.says {
			t.Errorf("%s: r100 reads as unused %q, want %q", c.name, got, c.says)
		}
		if role := rolesOf(bundle)[8]; role.RoleLastUsed == nil {
			t.Errorf("%s: r8, of which no use is named, says %q", c.name, role.LastUseNotRead)
		}
	}
}

// The end is reached on every way out: a role read in the first part, named by
// the job of a later one, is held against it where the run then stops.
func TestAUseNamedBeforeTheRunStoppedIsHeldAgainstTheRolesRead(t *testing.T) {
	const yesterday = "2026-10-01T18:00:00Z"
	for _, c := range []struct {
		name string
		// stops is what AWS answers of the second part's calls, by their
		// number, and end ends the run
		stops func(s *stand, end func())
	}{
		{"GetRole refused of ten in a row", func(s *stand, _ func()) {
			get := s.getRole
			s.getRole = func(name string) (int, string) {
				if len(name) == len("r100") {
					return refusedNaming()
				}
				return get(name)
			}
		}},
		{"the reads of the jobs refused of ten in a row", func(s *stand, _ func()) {
			read := s.details
			s.details = func(job, marker string, n int) (int, string) {
				if len(job) == len("job-r100") && job != "job-r100" {
					return refusedNaming()
				}
				return read(job, marker, n)
			}
		}},
		{"the time out as a job is read", func(s *stand, end func()) {
			read := s.details
			s.details = func(job, marker string, n int) (int, string) {
				if job == "job-r101" {
					end()
				}
				return read(job, marker, n)
			}
		}},
		{"the time out as GetRole is asked", func(s *stand, end func()) {
			get := s.getRole
			s.getRole = func(name string) (int, string) {
				if name == "r101" {
					end()
				}
				return get(name)
			}
		}},
	} {
		s := standing(t)
		manyRoles(s, 3*rolesAtOnce, usedLast)
		s.details = func(job, _ string, _ int) (int, string) {
			if job == "job-r100" {
				return completedXML(false, "", serviceOfXML("r7", "s3", "Amazon S3", yesterday, "us-east-1"))
			}
			return completedXML(false, "")
		}
		run, end := context.WithCancel(context.Background())
		c.stops(s, end)
		r := reader(s, nil)
		r.LastUse = true
		bundle, err := r.Collect(run)
		end()
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		eachReadOrSaysWhy(t, bundle)
		if role := rolesOf(bundle)[7]; role.RoleLastUsed != nil || role.LastUseNotRead != "another role's last-accessed job recorded it used later than iam:GetRole answered" || role.ServiceLastAccessedDetails == nil {
			t.Errorf("%s: r7 keeps the use %+v, and says %q", c.name, role.RoleLastUsed, role.LastUseNotRead)
		}
		if role := rolesOf(bundle)[8]; role.RoleLastUsed == nil {
			t.Errorf("%s: r8 says %q", c.name, role.LastUseNotRead)
		}
	}
}

// saysLater ends the reason of a role's services where GetRole's date stays
// beside a later use that the role's own job recorded.
const saysLater = "recorded it used later than iam:GetRole answered"

// GetRole's date stays beside a later use its role's own job recorded where the
// role was used within the days all the same, or where the two are within the
// hours AWS's records are behind. Where the job's services are not kept, nothing
// else in the bundle shows that use, so their reason says it, once, whether the
// job was not kept or the bundle was too large for its services.
func TestALastUseBesideALaterOneItsOwnJobRecordedSaysSo(t *testing.T) {
	read := unused(t)
	const ended = `<JobCompletionDate>2026-10-02T18:00:09Z</JobCompletionDate>`
	const failure = `<Error><Message>no</Message><Code>Oops</Code></Error>`
	const toAPerson = `<Error><Message>not for arn:aws:iam::` + account + `:user/alice.smith</Message><Code>Oops</Code></Error>`
	const itFailed = "its last-accessed job failed with the error code Oops and the message no"
	const said, itsJobSaid = ", and " + saysLater, ", and its last-accessed job " + saysLater
	const long = "2025-11-12T08:00:00Z"
	recent, within := written(stamp.AddDate(0, 0, -1)), written(stamp.AddDate(0, 0, -80))
	list := func(uses ...string) string {
		return `<ServicesLastAccessed>` + strings.Join(uses, "") + `</ServicesLastAccessed>`
	}
	of := func(role, last string) string { return serviceOfXML(role, "s3", "Amazon S3", last, "us-east-1") }
	ofNoOne := strings.Replace(of("r100", recent), `<LastAuthenticatedEntity>arn:aws:iam::`+account+`:role/r100</LastAuthenticatedEntity>`, ``, 1)
	raw := func(status, inside string) func(string) (int, string) {
		return func(string) (int, string) { return detailsXML(status, inside, false) }
	}
	for _, c := range []struct {
		name, used string // GetRole's date
		own        func(marker string) (int, string)
		services   string // why the services are not read, "" where they are
		without    string // and what is said of the use where the bundle is written without them
		says       string // whether r100 reads as unused
	}{
		{"failed", within, raw("FAILED", list(of("r100", recent))+failure), itFailed + said, "", "no"},
		{"failed, in words that end in a person's name", within, raw("FAILED", list(of("r100", recent))+toAPerson),
			"its last-accessed job failed with the error code Oops and the message not for arn:aws:iam::" + account + ":user/(removed) and " + saysLater, "", "no"},
		{"failed, by name and of no one named", within, raw("FAILED", list(of("r100", recent), ofNoOne)+failure), itFailed + said, "", "no"},
		{"never ended", within, raw("IN_PROGRESS", list(of("r100", recent))), "its last-accessed job was still running after 58s of waiting" + said, "", "no"},
		{"contradicts itself", within, raw("COMPLETED", ended+list(of("r100", recent), of("r100", recent))), "its last-accessed job completed with the service s3 listed twice" + said, "", "no"},
		{"its second page refused", within, func(marker string) (int, string) {
			if marker == "" {
				return completedXML(true, "next", of("r100", recent))
			}
			return 400, refusedXML("Throttling", "Rate exceeded")
		}, "AWS refused iam:GetServiceLastAccessedDetails with the code Throttling" + itsJobSaid, "", "no"},
		{"failed, a few hours later, long before", long, raw("FAILED", list(of("r100", "2025-11-12T12:00:00Z"))+failure), itFailed + said, "", "yes"},
		{"contradicts itself, a few hours later, long before", long, raw("COMPLETED", ended+list(of("r100", "2025-11-12T12:00:00Z"))+`<Marker>next</Marker>`),
			"its last-accessed job completed with a marker for a next page and no more to come" + said, "", "not-known"},
		{"whole", within, raw("COMPLETED", ended+list(of("r100", recent))), "", itsJobSaid, "no"},
		{"whole, a few hours later, long before", long, raw("COMPLETED", ended+list(of("r100", "2025-11-12T12:00:00Z"))), "", itsJobSaid, "yes"},

		{"failed, the same use", within, raw("FAILED", list(of("r100", within))+failure), itFailed, "", "no"},
		{"failed, an earlier use", within, raw("FAILED", list(of("r100", long))+failure), itFailed, "", "no"},
		{"failed, a use with no date", within, raw("FAILED", list(strings.Replace(serviceXML("s3", "Amazon S3", "", ""), `>0<`, `>1<`, 1))+failure), itFailed, "", "no"},
		{"failed, a use of another role", within, raw("FAILED", list(of("r8", recent))+failure), itFailed, "", "no"},
		{"failed, a use from before the role was made", "2023-11-12T08:00:00Z", raw("FAILED", list(of("r100", "2023-11-12T09:00:00Z"))+failure), itFailed, "", "not-known"},
		{"whole, the same use", within, raw("COMPLETED", ended+list(of("r100", within))), "", "", "no"},
	} {
		s := standing(t)
		manyRoles(s, rolesAtOnce+1, `<LastUsedDate>`+c.used+`</LastUsedDate>`)
		s.details = func(job, marker string, _ int) (int, string) {
			if job == "job-r100" {
				return c.own(marker)
			}
			return completedXML(false, "")
		}
		bundle, _ := lastUseWaited(t, s, nil)
		role := rolesOf(bundle)[100]
		if role.RoleLastUsed == nil || written(*role.RoleLastUsed.LastUsedDate) != c.used || role.LastUseNotRead != "" || role.ServicesNotRead != c.services {
			t.Errorf("%s: r100 keeps the use %+v (%q), and says of its services %q, want %q", c.name, role.RoleLastUsed, role.LastUseNotRead, role.ServicesNotRead, c.services)
		}
		if got := read(bundle, stamp)["r100"]; got != c.says {
			t.Errorf("%s: r100 reads as unused %q, want %q", c.name, got, c.says)
		}
		bundle.WithoutServices()
		want := c.services
		if want == "" {
			want = tooLarge + c.without
		}
		if role := rolesOf(bundle)[100]; role.RoleLastUsed == nil || role.LastUseNotRead != "" || role.ServicesNotRead != want {
			t.Errorf("%s, without services: r100 keeps the use %+v (%q), and says of its services %q, want %q", c.name, role.RoleLastUsed, role.LastUseNotRead, role.ServicesNotRead, want)
		}
	}
}

var drawnAccounts = flag.Int("drawn", 16, "how many accounts TestNoRoleReadsUnusedOverAUseAWSNamed draws")

// drawnUse is one use an answer of a drawn account names.
type drawnUse struct {
	// of is the role it is of by its number, and -1 that of no role listed
	of int
	// asked is whether no one is named, so that it is of each role the job was
	// given for
	asked bool
	at    time.Time // zero where it has no date
	xml   string
	kinds []string // what of the drawing it is, for the count of what was met
}

// drawnAccount is one account and what AWS answers of it, all drawn before the
// collector asks, and what it was then answered.
type drawnAccount struct {
	made []time.Time
	used []time.Time // GetRole's date, zero for none
	got  []string    // what GetRole answers of each
	jobs []int       // the role whose job each role is given, -1 where it is refused
	// pages are the answers of each job, in the order read; the last is given
	// again and again
	pages [][]drawnPage
	ended time.Time
	// cut is the call the run's time ends in, of all of last use, 0 for none
	cut   int
	named [][]drawnUse   // the uses answered of each job
	given []map[int]bool // the roles each job was named for
	asked []int          // the role each job was first named for, which it is read for
	whole map[int]bool   // the roles GetRole answered as listed
}

type drawnPage struct {
	refused bool
	xml     string
	uses    []drawnUse
}

const drawnRole = "arn:aws:iam::" + account + ":role/"

func one[T any](d *rand.Rand, of ...T) T { return of[d.IntN(len(of))] }

// aDate is a date a use may have, before the read: within the 90 days, beside
// where they begin, long before them, and now and then to come.
func aDate(d *rand.Rand) time.Time {
	const day = 24 * time.Hour
	return stamp.Add(-one(d, time.Hour, day, 30*day, 89*day, 90*day-time.Minute, 90*day+time.Hour, 90*day+3*time.Hour, 90*day+5*time.Hour,
		91*day, 93*day, 120*day, 200*day, 324*day, 324*day-3*time.Hour, 399*day, 1100*day, -time.Hour, -40*day))
}

// aUse draws a use for the job of the role asked: whose, in which words, when,
// and where the answer says it. A job given for a second role, shared, names no
// one more often, so that a use of both is met.
func aUse(d *rand.Rand, roles, asked int, shared bool, namespace string) drawnUse {
	u := drawnUse{of: asked}
	entity, whose := "", "its own"
	if d.IntN(3) > 0 {
		u.of, whose = d.IntN(roles), "another's"
	}
	name := "r" + strconv.Itoa(u.of)
	form := one(d, "as listed", "as listed", "as listed", "a session", "capitals", "on a path", "no one", "a user", "another account")
	if shared && d.IntN(2) == 0 {
		form = "no one"
	}
	switch form {
	case "as listed":
		entity = drawnRole + name
	case "a session":
		entity = "arn:aws:sts::" + account + ":assumed-role/" + name + "/ci"
	case "capitals":
		entity = drawnRole + strings.ToUpper(name)
	case "on a path":
		entity = drawnRole + "ci/" + name
	case "no one":
		u.of, u.asked, whose = -1, true, "the job's"
	case "a user":
		u.of, entity, whose = -1, "arn:aws:iam::"+account+":user/"+name, "none listed"
	case "another account":
		u.of, entity, whose = -1, "arn:aws:iam::444455556666:role/"+name, "none listed"
	}
	when := "undated"
	if d.IntN(3) > 0 {
		u.at, when = aDate(d), "dated"
	}
	place := one(d, "a service", "a service", "a service", "an action")
	member := func(tag, inside string) string {
		if inside == "" {
			return ""
		}
		return "<" + tag + ">" + inside + "</" + tag + ">"
	}
	last, region := "", ""
	if when == "dated" {
		last = written(u.at)
	} else if entity == "" && place == "an action" {
		region = "us-east-1" // or it says nothing of a use
	}
	head := member("ServiceName", "A service") + member("ServiceNamespace", namespace)
	if place == "a service" {
		u.xml = member("member", head+member("LastAuthenticated", last)+member("LastAuthenticatedEntity", entity)+member("TotalAuthenticatedEntities", "1"))
	} else {
		u.xml = member("member", head+member("TrackedActionsLastAccessed", member("member", member("ActionName", "Get")+
			member("LastAccessedEntity", entity)+member("LastAccessedTime", last)+member("LastAccessedRegion", region))))
	}
	u.kinds = []string{whose, "named " + form, when, place}
	return u
}

// anAccount draws the roles and AWS's answers.
func anAccount(d *rand.Rand) *drawnAccount {
	n := rolesAtOnce + 1 + d.IntN(rolesAtOnce+20)
	a := &drawnAccount{ended: stamp.Add(one(d, 9*time.Second, -6*time.Hour)), whole: map[int]bool{}}
	if d.IntN(4) == 0 {
		a.cut = 200 + d.IntN(3*n)
	}
	// ten in a row that a call is refused of end its asking
	startsEnd, readsEnd, getsEnd := n, n, n
	switch d.IntN(8) {
	case 0:
		startsEnd = d.IntN(n)
	case 1:
		readsEnd = d.IntN(n)
	case 2:
		getsEnd = d.IntN(n)
	}
	for i := range n {
		made := time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)
		if d.IntN(12) == 0 {
			made = stamp.Add(-20 * 24 * time.Hour)
		}
		got, used := one(d, "none", "used", "used", "used"), time.Time{}
		if got == "used" {
			for used = aDate(d); used.After(stamp.Add(-80*24*time.Hour)) && d.IntN(4) > 0 || used.After(stamp.Add(time.Hour)); {
				used = aDate(d)
			}
		}
		if i >= getsEnd {
			got = "refused"
		} else if d.IntN(15) == 0 {
			got = one(d, "refused", "gone", "another", "no RoleLastUsed", "no Region's name")
		}
		job := i
		switch {
		case i >= startsEnd || d.IntN(40) == 0:
			job = -1
		case d.IntN(5) == 0:
			job = d.IntN(n)
		}
		a.made, a.used, a.got, a.jobs = append(a.made, made), append(a.used, used), append(a.got, got), append(a.jobs, job)
		a.named, a.given, a.asked = append(a.named, nil), append(a.given, map[int]bool{}), append(a.asked, -1)
	}
	for i := range n {
		shared := false
		for role, job := range a.jobs {
			shared = shared || role != i && job == i
		}
		a.pages = append(a.pages, a.answers(d, n, i, shared, i >= readsEnd))
	}
	return a
}

// answers draws the answers of the job of the role asked.
func (a *drawnAccount) answers(d *rand.Rand, roles, asked int, shared, refused bool) []drawnPage {
	if refused {
		return []drawnPage{{refused: true}}
	}
	listed := 0
	page := func(kind, status, before, after string, truncated bool) drawnPage {
		var p drawnPage
		var services strings.Builder
		for range d.IntN(3) {
			listed++
			services.WriteString(serviceXML("s"+strconv.Itoa(listed), "A service", "", ""))
		}
		if d.IntN(4) == 0 || shared && d.IntN(3) == 0 {
			for range 1 + d.IntN(2) {
				listed++
				u := aUse(d, roles, asked, shared, "s"+strconv.Itoa(listed))
				u.kinds = append(u.kinds, "in "+kind)
				services.WriteString(u.xml)
				p.uses = append(p.uses, u)
			}
		} else if d.IntN(4) == 0 {
			// what AWS answers of a role used
			listed++
			u := drawnUse{of: asked, at: aDate(d), kinds: []string{"its own", "in " + kind}}
			u.xml = serviceOfXML("r"+strconv.Itoa(asked), "s"+strconv.Itoa(listed), "A service", written(u.at), "us-east-1")
			services.WriteString(u.xml)
			p.uses = append(p.uses, u)
		}
		_, p.xml = detailsXML(status, before+`<ServicesLastAccessed>`+services.String()+`</ServicesLastAccessed>`+after, truncated)
		p.xml = strings.Replace(p.xml, "2026-10-02T18:00:01Z", written(a.ended.Add(-8*time.Second)), 1)
		return p
	}
	ended := `<JobCompletionDate>` + written(a.ended) + `</JobCompletionDate>`
	const failure = `<Error><Message>no</Message><Code>ServiceFailure</Code></Error>`
	const more = `<Marker>next</Marker>`
	var pages []drawnPage
	for d.IntN(8) == 0 {
		pages = append(pages, page("a job running", "IN_PROGRESS", "", "", false))
	}
	switch kind := d.IntN(40); kind {
	case 0:
		return append(pages, page("a job that never ends", "IN_PROGRESS", "", "", false))
	case 1, 2:
		return append(pages, page("a job that failed", "FAILED", "", failure, false))
	case 3:
		return append(pages, page("a job completed with an error", "COMPLETED", ended, failure, false))
	case 4:
		return append(pages, page("a job of no known status", "STOPPED", "", "", false))
	case 5:
		return append(pages, page("a job completed with no date", "COMPLETED", "", "", false))
	case 6:
		return append(pages, page("a job with a marker and no more", "COMPLETED", ended, more, false))
	case 7:
		return append(pages, drawnPage{refused: true})
	case 8:
		// past the most pages: the last is answered again and again
		for range jobPages {
			pages = append(pages, page("a job of too many pages", "COMPLETED", ended, more, true))
		}
		return pages
	case 9:
		// past the most services
		p := page("a job of too many services", "COMPLETED", ended, "", false)
		var many strings.Builder
		for i := range jobServices {
			many.WriteString(serviceXML("m"+strconv.Itoa(i), "A service", "", ""))
		}
		p.xml = strings.Replace(p.xml, `<ServicesLastAccessed>`, `<ServicesLastAccessed>`+many.String(), 1)
		return append(pages, p)
	case 10, 11, 12:
		pages = append(pages, page("a page before the last", "COMPLETED", ended, more, true))
	}
	return append(pages, page("a job completed", "COMPLETED", ended, "", false))
}

// read runs the collector on the account, each answer kept as it is given.
func (a *drawnAccount) read(t *testing.T) Bundle {
	t.Helper()
	number := func(name string) int {
		i, err := strconv.Atoi(name[strings.LastIndex(name, "r")+1:])
		if err != nil {
			t.Fatal(err)
		}
		return i
	}
	run, end := context.WithCancel(context.Background())
	defer end()
	calls := 0
	// an answer the time ended in reaches no one
	lost := func() bool {
		if calls++; calls == a.cut {
			end()
		}
		return a.cut != 0 && calls >= a.cut
	}
	s := standing(t)
	s.page = func(int, string) (int, string) {
		var roles []string
		for i, made := range a.made {
			roles = append(roles, strings.Replace(roleXML("r"+strconv.Itoa(i), githubPolicy), "2024-01-02T03:04:05Z", written(made), 1))
		}
		return pageXML(false, "", roles...)
	}
	s.generate = func(arn string) (int, string) {
		i := number(arn)
		job := a.jobs[i]
		if lost() || job < 0 {
			return refusedNaming()
		}
		if len(a.given[job]) == 0 {
			a.asked[job] = i
		}
		a.given[job][i] = true
		return generatedXML("job-r" + strconv.Itoa(job))
	}
	s.details = func(name, _ string, n int) (int, string) {
		job := number(name)
		p := a.pages[job][min(n, len(a.pages[job]))-1]
		if lost() || p.refused {
			return refusedNaming()
		}
		a.named[job] = append(a.named[job], p.uses...)
		return 200, p.xml
	}
	s.getRole = func(name string) (int, string) {
		i, last := number(name), ""
		if lost() || a.got[i] == "refused" {
			return refusedNaming()
		}
		if a.got[i] == "gone" {
			return goneRole()
		}
		if !a.used[i].IsZero() {
			last = `<LastUsedDate>` + written(a.used[i]) + `</LastUsedDate>`
		}
		_, body := gotRoleXML(name, last)
		body = boundedXML(strings.Replace(body, "2024-01-02T03:04:05Z", written(a.made[i]), 1))
		switch a.got[i] {
		case "another":
			return 200, strings.Replace(body, `<RoleId>AROA`, `<RoleId>AROANEW`, 1)
		case "no RoleLastUsed":
			body = strings.Replace(body, `<RoleLastUsed>`+last+`</RoleLastUsed>`, ``, 1)
		case "no Region's name":
			body = strings.Replace(body, `</RoleLastUsed>`, `<Region>global</Region></RoleLastUsed>`, 1)
		}
		a.whole[i] = true
		return 200, body
	}
	r := reader(s, nil)
	r.LastUse = true
	waited(&r)
	bundle, err := r.Collect(run)
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	eachReadOrSaysWhy(t, bundle)
	return bundle
}

// usesOf are the uses AWS named of the role i in the whole run.
func (a *drawnAccount) usesOf(i int) []drawnUse {
	var uses []drawnUse
	for job, named := range a.named {
		for _, u := range named {
			if u.of == i || u.asked && a.given[job][i] {
				if u.asked && i != job {
					u.kinds = append(slices.Clone(u.kinds), "the job's of a second role")
				}
				uses = append(uses, u)
			}
		}
	}
	return uses
}

// itsOwn is the latest use the answers of the role i's own job named as its own,
// or of no one, but for one from before it was made; zero for none.
func (a *drawnAccount) itsOwn(i int) time.Time {
	var latest time.Time
	if job := a.jobs[i]; job >= 0 && a.given[job][i] {
		for _, u := range a.named[job] {
			if (u.asked || u.of == i && a.asked[job] == i) && u.at.After(latest) && !u.at.Before(a.made[i]) {
				latest = u.at
			}
		}
	}
	return latest
}

// Of drawn accounts, the rule alone: no role is said unused where an answer
// named a use of it that is not provably before the 90 days, one with no date
// among them; none loses its last use but to a use with no date or one later
// than any its bundle holds, and never one within the days; one that keeps it
// beside a later use of its own job, whose services are not kept, says so, and
// no other does; each GetRole answered as listed keeps its boundary, and says
// so by its last use or by why it has none; and the same bundle written without
// services differs in them, and in a last use where they alone recorded a later
// one, and in nothing else.
func TestNoRoleReadsUnusedOverAUseAWSNamed(t *testing.T) {
	read := unused(t)
	yes, stopped, lost, lostWithoutServices, beside, besideWithoutServices := 0, 0, 0, 0, 0, 0
	met := map[string]int{}
	for seed := range *drawnAccounts {
		a := anAccount(rand.New(rand.NewPCG(uint64(seed), 1)))
		bundle := a.read(t)
		roles := rolesOf(bundle)
		// where the 90 days begin: four hours before the read, or before the
		// end of its jobs where that is earlier
		begin := stamp
		if a.ended.Before(begin) {
			begin = a.ended
		}
		begin = begin.Add(-4*time.Hour).AddDate(0, 0, -90)
		judge := func(which string, said map[string]string) {
			for i, role := range roles {
				if said[role.RoleName] == "yes" {
					yes++
				}
				old := role.RoleLastUsed == nil && a.whole[i] && a.got[i] != "no RoleLastUsed" && a.got[i] != "no Region's name"
				for _, u := range a.usesOf(i) {
					if !u.at.IsZero() && u.at.Before(begin) {
						continue
					}
					if old {
						stopped++
						for _, kind := range u.kinds {
							met[kind]++
						}
					}
					if said[role.RoleName] == "yes" {
						t.Errorf("account %d%s: %s reads unused, and AWS named a use of it on %s (%s)", seed, which, role.RoleName, written(u.at), strings.Join(u.kinds, ", "))
					}
				}
			}
		}
		judge("", read(bundle, a.ended))
		for i, role := range roles {
			if (role.PermissionsBoundary != nil) != a.whole[i] {
				t.Errorf("account %d: %s, which GetRole answered as listed: %t, keeps the boundary %+v", seed, role.RoleName, a.whole[i], role.PermissionsBoundary)
			}
			// which is how a reader tells a role without a boundary from one
			// whose boundary was not read (Role.PermissionsBoundary)
			if answered := role.RoleLastUsed != nil || ofTheRoleListed(role.LastUseNotRead); answered != a.whole[i] {
				t.Errorf("account %d: %s, which GetRole answered as listed: %t, keeps the last use %+v and says %q", seed, role.RoleName, a.whole[i], role.RoleLastUsed, role.LastUseNotRead)
			}
			later := role.RoleLastUsed != nil && role.ServiceLastAccessedDetails == nil && a.itsOwn(i).After(a.used[i])
			if later {
				beside++
			}
			if says := strings.Count(role.ServicesNotRead, saysLater); says > 1 || says == 1 != later {
				t.Errorf("account %d: %s, used %s and by its own job %s, says of its services %q", seed, role.RoleName, written(a.used[i]), written(a.itsOwn(i)), role.ServicesNotRead)
			}
			if !a.whole[i] || role.RoleLastUsed != nil || a.got[i] != "none" && a.got[i] != "used" {
				continue
			}
			lost++
			latest := latestOf(a.used[i], role.ServiceLastAccessedDetails)
			if !latest.Before(stamp.AddDate(0, 0, -90)) {
				t.Errorf("account %d: %s, used %s, lost its last use: %s", seed, role.RoleName, written(latest), role.LastUseNotRead)
			}
			if !slices.ContainsFunc(a.usesOf(i), func(u drawnUse) bool { return u.at.IsZero() || u.at.After(latest) }) {
				t.Errorf("account %d: %s lost its last use, and no answer named a later one: %s", seed, role.RoleName, role.LastUseNotRead)
			}
		}
		bundle.WithoutServices()
		without := rolesOf(bundle)
		for i, role := range roles {
			want := role
			want.ServiceLastAccessedDetails, want.ServicesNotRead = nil, cmp.Or(role.ServicesNotRead, tooLarge)
			later := false
			if role.RoleLastUsed != nil {
				used := sdk.ToTime(role.RoleLastUsed.LastUsedDate)
				latest := latestOf(used, role.ServiceLastAccessedDetails)
				// two records of one use lie up to four hours apart, which
				// says nothing where both are long before the 90 days
				if role.ServiceLastAccessedDetails != nil && latest.After(used) {
					want.ServicesNotRead += ", and its last-accessed job " + saysLater
				}
				later = used.Before(stamp.AddDate(0, 0, -90)) && latest.After(used) &&
					(used.IsZero() || latest.Sub(used) > 4*time.Hour || !latest.Before(stamp.AddDate(0, 0, -92)))
			}
			if later {
				lostWithoutServices++
				want.ServicesNotRead = cmp.Or(role.ServicesNotRead, tooLarge)
				want.RoleLastUsed, want.LastUseNotRead = nil, "its last-accessed job, which is not kept, recorded it used later than iam:GetRole answered"
			}
			if role.ServicesNotRead == "" && want.ServicesNotRead != tooLarge {
				besideWithoutServices++
			}
			if !reflect.DeepEqual(without[i], want) {
				t.Errorf("account %d, without services: %s differs in more: the last use %+v is %+v (%q), the boundary %+v is %+v, the services' reason is %q, want %q", seed, role.RoleName,
					role.RoleLastUsed, without[i].RoleLastUsed, without[i].LastUseNotRead, role.PermissionsBoundary, without[i].PermissionsBoundary, without[i].ServicesNotRead, want.ServicesNotRead)
			}
		}
		roles = without
		judge(", without services", read(bundle, a.ended))
	}
	t.Logf("%d roles read unused, %d uses kept one from it, %d roles lost a last use and %d more without services, %d kept one beside a later one of their own job and %d more without services; met %v",
		yes, stopped, lost, lostWithoutServices, beside, besideWithoutServices, met)
	if *drawnAccounts < 16 {
		return
	}
	if yes < 100 || lost < 100 || lostWithoutServices < 10 || beside < 10 || besideWithoutServices < 1 {
		t.Errorf("%d roles read unused, %d lost a last use and %d without services, %d kept one beside a later one and %d without services, so little was tried",
			yes, lost, lostWithoutServices, beside, besideWithoutServices)
	}
	for _, kind := range []string{"its own", "another's", "the job's", "the job's of a second role", "named as listed", "named a session", "named capitals", "named on a path", "named no one",
		"dated", "undated", "a service", "an action", "in a job running", "in a job that never ends", "in a job that failed", "in a job completed with an error", "in a job of no known status",
		"in a job completed with no date", "in a job with a marker and no more", "in a job of too many pages", "in a job of too many services", "in a page before the last", "in a job completed"} {
		if met[kind] == 0 {
			t.Errorf("no use %s kept a role from reading unused, so it was not tried", kind)
		}
	}
}

// latestOf is the latest of a role's last use, used, and of the services kept
// beside it.
func latestOf(used time.Time, services *ServiceLastAccessedDetails) time.Time {
	if services == nil {
		return used
	}
	for _, s := range services.ServicesLastAccessed {
		if at := sdk.ToTime(s.LastAuthenticated); at.After(used) {
			used = at
		}
	}
	return used
}

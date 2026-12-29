package aws

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// A bundle WithoutLastUse is, byte for byte, the one of a run without LastUse:
// whatever AWS answered of the last uses, the services and the Regions, whatever
// it refused beside them, and whenever the run's time ended.
func TestABundleWithoutLastUseIsTheOneOfARunWithoutIt(t *testing.T) {
	encoded := func(b Bundle) string {
		var out bytes.Buffer
		if err := b.Encode(&out); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	added := map[string]bool{"RoleLastUsed": false, "PermissionsBoundary": false, "ServiceLastAccessedDetails": false, "last_use_not_read": false, "services_not_read": false,
		"regions": false, regionsCall: false, startJob: false, readJob: false, getRole: false}
	for _, c := range []struct {
		name    string
		regions RegionLister
		// answers changes what AWS answers, of an account whose every role is
		// read, and end ends the run
		answers func(s *stand, end func())
	}{
		{"every call answered", &listing{regions: threeRegions}, func(*stand, func()) {}},
		{"the Regions not ones AWS answers", &listing{regions: []Region{{RegionName: "global", RegionOptStatus: "ENABLED"}}}, func(*stand, func()) {}},
		{"each role its own reason", nil, func(s *stand, _ func()) {
			fates := fatesOf(t)
			s.page = func(int, string) (int, string) {
				var roles []string
				for _, f := range fates {
					body := roleXML(f.role, githubPolicy)
					if f.listed != nil {
						body = f.listed(body)
					}
					roles = append(roles, body)
				}
				return pageXML(false, "", roles...)
			}
			start, read, get := s.generate, s.details, s.getRole
			of := func(name string) fate {
				for _, f := range fates {
					if f.role == name {
						return f
					}
				}
				return fate{}
			}
			s.generate = func(arn string) (int, string) {
				if f := of(arn[strings.LastIndex(arn, "/")+1:]); f.start != nil {
					return f.start()
				}
				return start(arn)
			}
			s.details = func(job, marker string, n int) (int, string) {
				if f := of(strings.TrimPrefix(job, "job-")); f.read != nil {
					return f.read(marker, n)
				}
				return read(job, marker, n)
			}
			s.getRole = func(name string) (int, string) {
				f := of(name)
				if f.get != nil {
					return f.get()
				}
				status, body := get(name)
				if f.got != nil {
					body = f.got(strings.Replace(body, `<RoleLastUsed></RoleLastUsed>`, `<RoleLastUsed>`+usedLast+`</RoleLastUsed>`, 1))
				}
				return status, body
			}
		}},
		{"every call refused, and the alias and the organization", nil, func(s *stand, _ func()) {
			s.aliases = func() (int, string) { return refusedNaming() }
			s.organization = func() (int, string) { return refusedJSON("AccessDeniedException", "no") }
			s.generate = func(string) (int, string) { return refusedNaming() }
			s.getRole = func(string) (int, string) { return refusedNaming() }
		}},
		{"the reads of the jobs refused, and a list of roles that is not whole", nil, func(s *stand, _ func()) {
			s.page = func(int, string) (int, string) {
				return pageXML(true, "", strings.Replace(roleXML("a", ""), `<AssumeRolePolicyDocument>`, `<AssumeRolePolicyDocument>%zz`, 1), roleXML("b", githubPolicy))
			}
			s.details = func(string, string, int) (int, string) { return refusedNaming() }
		}},
		{"the time out as the roles are listed", &listing{regions: threeRegions}, func(s *stand, end func()) {
			list := s.page
			s.page = func(n int, marker string) (int, string) {
				if n == 2 {
					end()
				}
				return list(n, marker)
			}
		}},
		{"the time out as a job is started", nil, func(s *stand, end func()) {
			start := s.generate
			s.generate = func(arn string) (int, string) {
				if strings.HasSuffix(arn, "/b") {
					end()
				}
				return start(arn)
			}
		}},
		{"the time out as a job is read", nil, func(s *stand, end func()) {
			read := s.details
			s.details = func(job, marker string, n int) (int, string) {
				if job == "job-b" {
					end()
				}
				return read(job, marker, n)
			}
		}},
		{"the time out as GetRole is asked", nil, func(s *stand, end func()) {
			get := s.getRole
			s.getRole = func(name string) (int, string) {
				if name == "b" {
					end()
				}
				return get(name)
			}
		}},
	} {
		read := func(lastUse bool) Bundle {
			run, end := context.WithCancel(context.Background())
			defer end()
			s := standing(t)
			threeRoles(s)
			jobPerRole(s)
			s.getRole = func(name string) (int, string) {
				status, body := gotRoleXML(name, ``)
				return status, boundedXML(body)
			}
			s.details = func(string, string, int) (int, string) {
				return completedXML(false, "", serviceXML("s3", "Amazon S3", "", ""))
			}
			c.answers(s, end)
			r := reader(s, nil)
			r.LastUse, r.Regions = lastUse, c.regions
			waited(&r)
			bundle, err := r.Collect(run)
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			return bundle
		}
		want, with := read(false), read(true)
		before := encoded(with)
		for member := range added {
			added[member] = added[member] || strings.Contains(before, `"`+member+`"`)
		}
		if before == encoded(want) {
			t.Errorf("%s: LastUse added nothing, so nothing is tried", c.name)
		}
		with.WithoutLastUse()
		if got := encoded(with); got != encoded(want) {
			t.Errorf("%s: the bundle without its last uses is\n%s\nand of a run without LastUse\n%s", c.name, got, encoded(want))
		}
		if with.Partial() != want.Partial() {
			t.Errorf("%s: it is partial: %t, and of a run without LastUse %t", c.name, with.Partial(), want.Partial())
		}
	}
	for member, tried := range added {
		if !tried {
			t.Errorf("no bundle held %s, so taking it out was not tried", member)
		}
	}
}

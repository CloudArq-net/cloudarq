package main

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	collect "github.com/CloudArq-net/cloudarq/internal/collect/aws"
)

// How long an AWS collection may take, and how large a bundle may be.

// A collection with --last-use asks three calls or more of each role, and has
// thirty minutes; one without has ten.
func TestACollectionWithLastUseHasABoundOfItsOwn(t *testing.T) {
	if awsBounds.run != 10*time.Minute || awsBounds.lastUse != 30*time.Minute {
		t.Errorf("the bounds are %v", awsBounds)
	}
	script := whole()
	script["GetCallerIdentity"] = func() (int, string) { return hanging(t)("") }
	for _, c := range []struct {
		run, lastUse time.Duration
		args         []string
	}{
		{200 * time.Millisecond, time.Hour, []string{"aws"}},
		{5 * time.Second, 200 * time.Millisecond, []string{"aws", "--last-use"}},
	} {
		environment(t, script)
		saved := awsBounds
		t.Cleanup(func() { awsBounds = saved })
		awsBounds.run, awsBounds.lastUse = c.run, c.lastUse
		code, out, said := ran(t, c.args...)
		if code != exitFailed || out != "" || !strings.Contains(said, "cloudarq-collect: the collection was stopped after 200ms\n") {
			t.Errorf("%v: exit %d, %d bytes on standard output; said:\n%s", c.args, code, len(out), said)
		}
	}
}

// The engine reads no bundle past 64 MB. One a byte larger than that is not
// written, of any provider: the run says its size and the bound, and exits as
// one that wrote nothing.
func TestABundleLargerThanTheEngineReadsIsNotWritten(t *testing.T) {
	if mostBundle != 64<<20 {
		t.Errorf("the bound is %d bytes, not the engine's 64 MB", mostBundle)
	}
	for _, c := range []struct {
		name string
		set  func(t *testing.T)
		args []string
		exit int
	}{
		{"aws", func(t *testing.T) { environment(t, whole()) }, []string{"aws"}, exitWhole},
		{"azure", func(t *testing.T) { azureEnvironment(t, "answer", azureTenant()) }, []string{"azure"}, exitPartial},
		{"gcp", func(t *testing.T) { gcpEnvironment(t, "answer", gcpProjectScript()) }, []string{"gcp", "--project", gcpProject}, exitPartial},
	} {
		t.Run(c.name, func(t *testing.T) {
			saved := mostBundle
			t.Cleanup(func() { mostBundle = saved })
			c.set(t)
			_, out, _ := ran(t, c.args...)
			// a run's own time has as many digits as another's, but for the
			// zeros its fraction ends with
			mostBundle = len(out) + 10
			if code, again, said := ran(t, c.args...); code != c.exit || again == "" {
				t.Fatalf("a bundle within the bound: exit %d, %d bytes; said:\n%s", code, len(again), said)
			}
			mostBundle = len(out) - 11
			code, again, said := ran(t, c.args...)
			if want := fmt.Sprintf(" bytes, and cloudarq reads a bundle of at most %d (0 MB)\n", mostBundle); code != exitFailed || again != "" ||
				!strings.HasPrefix(said, "cloudarq-collect: the bundle could not be written: it is ") || !strings.HasSuffix(said, want) {
				t.Errorf("a bundle past the bound: exit %d, %d bytes; said:\n%s", code, len(again), said)
			}
		})
	}
	var written bytes.Buffer
	at := make([]byte, mostBundle)
	if n, err := (upToTheMost{&written}).Write(at); n != mostBundle || err != nil {
		t.Errorf("a bundle at the bound: %d written, %v", n, err)
	}
	written.Reset()
	if n, err := (upToTheMost{&written}).Write(append(at, 0)); n != 0 || written.Len() != 0 || err == nil ||
		err.Error() != "it is 67108865 bytes, and cloudarq reads a bundle of at most 67108864 (64 MB)" {
		t.Errorf("a bundle a byte past it: %d written, %v", n, err)
	}
}

// The number of roles the changelog names: 400, each with a trust policy at
// the length IAM allows by default and a use recorded of each of 450
// services, make a bundle the engine reads.
func TestFourHundredRolesThatUsedEveryServiceFitABundle(t *testing.T) {
	const roles, services = 400, 450
	var out bytes.Buffer
	if err := rolesThatUsed(t, roles, services).Encode(upToTheMost{&out}); err != nil {
		t.Fatalf("%d roles that used %d services each: %v", roles, services, err)
	}
	t.Logf("%d roles that used %d services each make %d bytes", roles, services, out.Len())
}

// rolesThatUsed is the bundle of an account of that many roles, each with a
// trust policy at the length IAM allows by default and a use recorded of each
// of that many services.
func rolesThatUsed(t *testing.T, roles, services int) collect.Bundle {
	t.Helper()
	at, region := time.Date(2026, 10, 1, 18, 0, 0, 0, time.UTC), "ap-southeast-1"
	policy := `{"Version":"2012-10-17","Statement":[` + strings.Repeat(`{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"},`, 32)
	policy = policy[:len(policy)-1] + `]}`
	if len(policy) < 1950 || len(policy) > 2048 {
		t.Fatalf("the policy is %d characters", len(policy))
	}
	page := collect.Page{}
	for i := range roles {
		role := collect.Role{Path: "/", RoleName: "role-of-a-large-account-" + strconv.Itoa(i), RoleId: "AROA" + strconv.Itoa(1e15+i), CreateDate: at.AddDate(-1, 0, 0), AssumeRolePolicyDocument: &policy}
		role.Arn = "arn:aws:iam::123456789012:role/" + role.RoleName
		role.RoleLastUsed = &collect.RoleLastUsed{LastUsedDate: &at, Region: &region}
		role.ServiceLastAccessedDetails = &collect.ServiceLastAccessedDetails{JobCompletionDate: &at}
		for k := range services {
			role.ServiceLastAccessedDetails.ServicesLastAccessed = append(role.ServiceLastAccessedDetails.ServicesLastAccessed, collect.ServiceLastAccessed{
				ServiceNamespace: "a-service-" + strconv.Itoa(100+k), ServiceName: "Amazon Service of Some Length " + strconv.Itoa(100+k), LastAuthenticated: &at, LastAuthenticatedRegion: &region,
			})
		}
		page.Roles = append(page.Roles, role)
	}
	return collect.Bundle{Format: collect.Format, Provider: "aws", Account: "123456789012", Partition: "aws", CollectedAt: at, Pages: []collect.Page{page}, Refused: []collect.Refused{}, Limits: []string{}}
}

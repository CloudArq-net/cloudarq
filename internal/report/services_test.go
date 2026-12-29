package report

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
)

// Which services a role was used with: the answer of IAM's
// service last-accessed job, which a bundle carries beside each role the
// collector ran it for. The bundles below were collected at
// 2026-10-02T18:00:00Z (bundleOf).

// jobServices is an edit that gives the bundle's first role a
// ServiceLastAccessedDetails member holding services, as the collector
// writes it (nil services writes the member without its list), and, where
// used is not nil, a RoleLastUsed.
func jobServices(services []any, used map[string]any) func(map[string]any) {
	return func(b map[string]any) {
		lastUsedOf(used, "2024-01-02T03:04:05Z")(b)
		role := b["pages"].([]any)[0].(map[string]any)["Roles"].([]any)[0].(map[string]any)
		details := map[string]any{"JobCompletionDate": "2026-10-02T18:00:09Z"}
		if services != nil {
			details["ServicesLastAccessed"] = services
		}
		role["ServiceLastAccessedDetails"] = details
	}
}

func service(namespace, name, last, region string) map[string]any {
	s := map[string]any{"ServiceNamespace": namespace, "ServiceName": name}
	if last != "" {
		s["LastAuthenticated"] = last
	}
	if region != "" {
		s["LastAuthenticatedRegion"] = region
	}
	return s
}

// servicesShape is a role's "services" as the findings write it.
type servicesShape struct {
	Listed int `json:"listed"`
	Used   []struct {
		Namespace  string  `json:"namespace"`
		Name       string  `json:"name"`
		LastUsed   string  `json:"last_used"`
		Region     *string `json:"region"`
		DaysBefore *int    `json:"days_before_read"`
	} `json:"used"`
	Sentence string `json:"sentence"`
}

// roleServices is the findings' first role's "services" as written, nil
// when it writes none.
func roleServices(t *testing.T, bundle []byte) (*servicesShape, []byte) {
	t.Helper()
	raw := Findings(bundle, nil, "cloudarq test")
	var f struct {
		Error string `json:"error"`
		Roles []struct {
			Services json.RawMessage `json:"services"`
		} `json:"roles"`
	}
	if err := json.Unmarshal(raw, &f); err != nil || f.Error != "" || !ofOneRole(len(f.Roles), raw) {
		t.Fatalf("the findings are not one role's: %v\n%s", err, raw)
	}
	if f.Roles[0].Services == nil {
		return nil, raw
	}
	var s servicesShape
	if err := json.Unmarshal(f.Roles[0].Services, &s); err != nil {
		t.Fatalf("the role's services are not an object: %v\n%s", err, raw)
	}
	return &s, raw
}

// Every service the job lists with a date is written as used, the most
// recent first, with its date in UTC, its Region and the whole days before
// the read; one listed without a date is counted as allowed and not written
// as used.
func TestARolesServicesAreWrittenBesideItsAnswer(t *testing.T) {
	s, raw := roleServices(t, bundleOf(t, inTrackedRegions(jobServices([]any{
		service("sts", "AWS Security Token Service", "2026-08-23T17:00:00Z", "us-east-1"),
		service("ec2", "Amazon EC2", "", ""),
		service("s3", "Amazon S3", "2026-09-29T11:30:05+02:00", "eu-west-1"),
	}, nil)), testRole{"deploy", githubTrust}))
	if s == nil || s.Listed != 3 || len(s.Used) != 2 {
		t.Fatalf("services %+v:\n%s", s, raw)
	}
	s3, sts := s.Used[0], s.Used[1]
	if s3.Namespace != "s3" || s3.Name != "Amazon S3" || s3.LastUsed != "2026-09-29T09:30:05Z" || s3.Region == nil || *s3.Region != "eu-west-1" ||
		s3.DaysBefore == nil || *s3.DaysBefore != 3 {
		t.Errorf("the first service used is %+v", s3)
	}
	if sts.Namespace != "sts" || sts.LastUsed != "2026-08-23T17:00:00Z" || sts.DaysBefore == nil || *sts.DaysBefore != 40 {
		t.Errorf("the second service used is %+v", sts)
	}
	// AWS records an attempt to use a service whether it was allowed or
	// denied, and tracks services for at least 400 days
	for _, want := range []string{"2 of the 3 services", "Amazon S3 (s3), last 3 days before this read", "AWS Security Token Service (sts), last 40 days before this read",
		"allowed or denied", "at least 400 days"} {
		if !strings.Contains(s.Sentence, want) {
			t.Errorf("the sentence %q does not say %q", s.Sentence, want)
		}
	}
}

// A role whose job was not run, or not read, carries no
// ServiceLastAccessedDetails: the findings write no "services" for it,
// never an empty list.
func TestARoleWhoseServicesWereNotReadWritesNone(t *testing.T) {
	s, raw := roleServices(t, bundleOf(t, lastUsedOf(map[string]any{}, "2024-01-02T03:04:05Z"), testRole{"deploy", githubTrust}))
	if s != nil || strings.Contains(string(raw), `"services":`) {
		t.Fatalf("a role whose services were not read writes services:\n%s", raw)
	}
}

// A job that lists services, none with a date, is a role AWS recorded used
// with none of them in the period it tracks; one that lists none is a role
// whose own policies allow none. Neither is a role whose services were not
// read, and the second is not a role that could use no service: the job
// lists only what the role's own policies allow, and AWS says "Access
// allowed by other policy types is not included in your report", among
// them a resource's own policy, which can let the role use a service.
func TestARoleUsedWithNoServiceSaysWhy(t *testing.T) {
	s, raw := roleServices(t, bundleOf(t, inTrackedRegions(jobServices([]any{service("s3", "Amazon S3", "", "")}, nil)), testRole{"deploy", githubTrust}))
	if s == nil || s.Listed != 1 || s.Used == nil || len(s.Used) != 0 || !strings.Contains(s.Sentence, "none of the 1 service its policies allow") ||
		!strings.Contains(s.Sentence, "at least 400 days") {
		t.Errorf("services %+v:\n%s", s, raw)
	}
	s, raw = roleServices(t, bundleOf(t, jobServices([]any{}, nil), testRole{"deploy", githubTrust}))
	if s == nil || s.Listed != 0 || s.Used == nil || len(s.Used) != 0 || !strings.Contains(s.Sentence, "no service this role's own policies allow") ||
		!strings.Contains(s.Sentence, "a resource's own policy") || strings.Contains(s.Sentence, "none it could have been used with") {
		t.Fatalf("services %+v:\n%s", s, raw)
	}
}

// A service AWS recorded the role used with within the 90 days before the
// read keeps the role from being said unused, whatever its RoleLastUsed:
// no record that disagrees is read as no use.
func TestAServiceUsedWithin90DaysKeepsTheRoleFromUnused(t *testing.T) {
	for _, used := range []map[string]any{
		{"LastUsedDate": "2026-05-01T00:00:00Z", "Region": "us-east-1"},
		{},
	} {
		bundle := bundleOf(t, inTrackedRegions(jobServices([]any{service("s3", "Amazon S3", "2026-09-22T18:00:00Z", "us-east-1")}, used)), testRole{"deploy", githubTrust})
		use, findingsUsed, raw := roleUse(t, bundle)
		if use == nil || use.Unused90Days != "no" || !strings.Contains(use.Sentence, "used with a service 10 days before this read") ||
			strings.Contains(use.Sentence, unusedSaid) {
			t.Errorf("%v: use %+v\n%s", used, use, raw)
		}
		if !allAre(findingsUsed, "not-known") {
			t.Errorf("%v: findings' used %v", used, findingsUsed)
		}
	}
	// a service used 90 days to the second before the read was used within
	// the 90 days that end four hours before it
	bundle := bundleOf(t, inTrackedRegions(jobServices([]any{service("s3", "Amazon S3", "2026-07-04T18:00:00Z", "us-east-1")},
		map[string]any{"LastUsedDate": "2026-05-01T00:00:00Z", "Region": "us-east-1"})), testRole{"deploy", githubTrust})
	if use, findingsUsed, raw := roleUse(t, bundle); use == nil || use.Unused90Days != "no" || !allAre(findingsUsed, "not-known") {
		t.Errorf("a service used 90 days before: use %+v, findings' used %v\n%s", use, findingsUsed, raw)
	}
	// a service last used before those 90 days leaves the role unused, as
	// its RoleLastUsed says
	bundle = bundleOf(t, inTrackedRegions(jobServices([]any{service("s3", "Amazon S3", "2026-05-01T00:00:00Z", "us-east-1")},
		map[string]any{"LastUsedDate": "2026-05-01T00:00:00Z", "Region": "us-east-1"})), testRole{"deploy", githubTrust})
	if use, findingsUsed, raw := roleUse(t, bundle); use == nil || use.Unused90Days != "yes" || !allAre(findingsUsed, "no") {
		t.Errorf("a service used 154 days before: use %+v, findings' used %v\n%s", use, findingsUsed, raw)
	}
}

// Where the account may use a Region AWS does not track, or which Regions
// it has enabled was not read, a service with no date is not known to be
// unused, and the sentence says why; where AWS tracks every one, it is a
// service AWS recorded no use of.
func TestWhereARegionIsNotTrackedNoServiceIsSaidUnused(t *testing.T) {
	for _, c := range []struct {
		name   string
		around func(func(map[string]any)) func(map[string]any)
		says   string
	}{
		{"the Regions not read", func(edit func(map[string]any)) func(map[string]any) { return edit }, "Which Regions this account has enabled was not read"},
		{"ca-west-1 enabled", func(edit func(map[string]any)) func(map[string]any) {
			return withRegions(edit, everyRegion(region("ca-west-1", "ENABLED"))...)
		}, "ca-west-1"},
	} {
		s, raw := roleServices(t, bundleOf(t, c.around(jobServices([]any{service("s3", "Amazon S3", "", "")}, nil)), testRole{"deploy", githubTrust}))
		if s == nil || s.Listed != 1 || len(s.Used) != 0 || !strings.Contains(s.Sentence, c.says) || !strings.Contains(s.Sentence, "not known to be unused") {
			t.Errorf("%s: services %+v:\n%s", c.name, s, raw)
		}
	}
}

// A role said unused whose services were not read rests on its RoleLastUsed
// alone, so its sentence says that they were not read, and why, in the words
// the role says it with, or that the bundle does not say: whatever AWS
// refused, since a refusal names no role. The answer stays yes. What AWS said
// of a job names no person, in the sentence or beside it, though a bundle
// left one in.
func TestAnUnusedRoleWhoseServicesWereNotReadSaysSo(t *testing.T) {
	const (
		lead   = " Which services this role was used with was not read, so they do not confirm that it went unused: "
		offer  = " This role's trust can be removed if nothing needs it."
		job    = "its last-accessed job "
		start  = "iam:GenerateServiceLastAccessedDetails"
		noWord = "the bundle does not say why"
	)
	for _, c := range []struct {
		name string
		// role is what the role says, nil where it says nothing, and other
		// what the role listed after it does
		role, other any
		why         string
	}{
		{"the job refused", "AWS refused " + start + " with the code AccessDenied", nil, "AWS refused " + start + " with the code AccessDenied"},
		{"the job failed", job + "failed with the error code ServiceFailure and the message the job could not be completed", nil,
			job + "failed with the error code ServiceFailure and the message the job could not be completed"},
		{"no word", nil, nil, noWord},
		{"an empty word", "", nil, noWord},
		{"another role's job failed", nil, job + "failed, and AWS said no more", noWord},
		{"each its own", job + "was still running after 58s of waiting", job + "failed, and AWS said no more", job + "was still running after 58s of waiting"},
		{"a person at the end of AWS's words", job + "failed with the error code AccessDenied and the message not allowed for arn:aws:iam::123456789012:user/alice.smith", nil,
			job + "failed with the error code AccessDenied and the message not allowed for arn:aws:iam::123456789012:user/(removed)"},
		{"a person amid them, and as the code", job + "failed with the error code arn:aws:iam::123456789012:user/alice.smith and the message User: arn:aws:iam::123456789012:user/alice.smith is not authorized", nil,
			job + "failed with the error code arn:aws:iam::123456789012:user/(removed) and the message User: arn:aws:iam::123456789012:user/(removed) is not authorized"},
		{"a person in a status", job + "answered a status IAM does not document: arn:aws:iam::123456789012:user/alice.smith", nil,
			job + "answered a status IAM does not document: arn:aws:iam::123456789012:user/(removed)"},
		{"a status the collector took a person out of", job + "answered a status IAM does not document: STOPPED by arn:aws:iam::123456789012:user/(removed)", nil,
			job + "answered a status IAM does not document: STOPPED by arn:aws:iam::123456789012:user/(removed)"},
	} {
		for _, used := range []map[string]any{{"LastUsedDate": "2026-05-01T00:00:00Z", "Region": "us-east-1"}, {}} {
			bundle := bundleOf(t, func(b map[string]any) {
				inTrackedRegions(lastUsedOf(used, "2024-01-02T03:04:05Z"))(b)
				b["refused"] = append(b["refused"].([]any), map[string]any{"call": start, "code": "Throttling", "message": "Rate exceeded"})
				for i, why := range []any{c.role, c.other} {
					at(b, "pages", 0, "Roles", i).(map[string]any)["services_not_read"] = why
				}
			}, testRole{"deploy", githubTrust}, testRole{"deploy-2", githubTrust})
			said := saidOfRole(t, bundle, "deploy")
			if said.use == nil || said.use.Unused90Days != "yes" || !strings.HasSuffix(said.use.Sentence, lead+c.why+"."+offer) {
				t.Errorf("%s: use %+v, want yes and the sentence to end\n%s", c.name, said.use, lead+c.why+"."+offer)
			}
			var f struct {
				Roles []map[string]json.RawMessage `json:"roles"`
			}
			raw := Findings(bundle, nil, "cloudarq test")
			if err := json.Unmarshal(raw, &f); err != nil || len(f.Roles) != 3 {
				t.Fatalf("%s: %v\n%s", c.name, err, raw)
			}
			want := []byte(nil)
			if c.role != nil {
				want, _ = json.Marshal(c.why)
			}
			if got := f.Roles[0]["services_not_read"]; string(got) != string(want) || f.Roles[0]["last_use_not_read"] != nil {
				t.Errorf("%s: the role writes %s, want %s", c.name, got, want)
			}
			if strings.Contains(string(raw), "alice") {
				t.Errorf("%s: the findings name a person:\n%s", c.name, raw)
			}
		}
	}
	// services read, or a role not said unused, need no such word
	for name, edit := range map[string]func(map[string]any){
		"services read":          jobServices([]any{service("s3", "Amazon S3", "", "")}, map[string]any{}),
		"used three days before": lastUsedOf(map[string]any{"LastUsedDate": "2026-09-29T09:30:05Z"}, "2024-01-02T03:04:05Z"),
	} {
		if use, _, _ := roleUse(t, bundleOf(t, inTrackedRegions(edit), testRole{"deploy", githubTrust})); use == nil || strings.Contains(use.Sentence, "Which services") {
			t.Errorf("%s: use %+v", name, use)
		}
	}
}

// A role whose last use was not read says why, and nothing more of it: no use
// is written, no removal offered, and its findings' used is not-read, whatever
// its services say. A reason that is not a string, or a member that differs
// from one of the two by case alone, refuses the bundle, as it does for every
// member read.
func TestARoleWhoseLastUseWasNotReadSaysWhy(t *testing.T) {
	const why = "AWS refused iam:GetRole with the code AccessDenied"
	with := func(member string, value any, edit func(map[string]any)) []byte {
		return bundleOf(t, inTrackedRegions(func(b map[string]any) {
			edit(b)
			at(b, "pages", 0, "Roles", 0).(map[string]any)[member] = value
		}), testRole{"deploy", githubTrust})
	}
	for given, want := range map[string]string{
		why: why, "": "the bundle does not say why", "arn:aws:iam::123456789012:user/alice.smith": "arn:aws:iam::123456789012:user/(removed)",
	} {
		for name, edit := range map[string]func(map[string]any){"no services": lastUsedOf(nil, "2024-01-02T03:04:05Z"), "services": jobServices([]any{service("s3", "Amazon S3", "", "")}, nil)} {
			bundle := with("last_use_not_read", given, edit)
			use, used, raw := roleUse(t, bundle)
			written, _ := json.Marshal(want)
			if use != nil || !allAre(used, "not-read") || strings.Contains(string(raw), `"removal":`) || !strings.Contains(string(raw), `"last_use_not_read":`+string(written)) {
				t.Errorf("%q, %s: use %+v, findings' used %v\n%s", given, name, use, used, raw)
			}
		}
	}
	for _, member := range []string{"last_use_not_read", "services_not_read"} {
		for _, value := range []any{true, 1, []any{why}, map[string]any{"why": why}} {
			if f := findingsOf(t, with(member, value, unusedRole), ""); !strings.Contains(f.Error, "is not a CloudArq bundle") || len(f.Roles) != 0 {
				t.Errorf("%s %v: error %q, %d roles", member, value, f.Error, len(f.Roles))
			}
		}
		variant := strings.ToUpper(member[:1]) + member[1:]
		if f := findingsOf(t, with(variant, why, unusedRole), ""); !strings.Contains(f.Error, member) || len(f.Roles) != 0 {
			t.Errorf("%s: error %q, %d roles", variant, f.Error, len(f.Roles))
		}
	}
}

// AWS tracks services for "at least 400 days, or less if your Region began
// tracking this feature within the last 400 days", so the sentence says 400
// days only where every Region the account has enabled was tracked that
// long before the read, by the same margin of 48 hours on the date AWS
// gives (tracked). Otherwise it names each Region with the date its record
// begins; and with no time read, it names no length.
func TestAtLeast400DaysIsSaidOnlyWhereEveryRegionWasTrackedThatLong(t *testing.T) {
	const (
		none     = "AWS recorded this role used with none of the 1 service its policies allow, in the period it tracks"
		whole    = ", at least 400 days before this read"
		late     = ", which began on 2023-08-01 in il-central-1 and at least 400 days before this read in the other Regions this account has enabled now"
		attempts = " AWS records an attempt whether it was allowed or denied."
	)
	israel := everyRegion(region("il-central-1", "ENABLED"))
	unused, used := service("s3", "Amazon S3", "", ""), service("s3", "Amazon S3", "2023-12-22T00:00:00Z", "us-east-1")
	for _, c := range []struct {
		name, collected, partition string
		regions                    []map[string]any
		service                    any
		want                       string
	}{
		{"every Region tracked long before", "2024-01-01T00:00:00Z", "aws", everyRegion(), unused, none + whole + "."},
		{"il-central-1 tracked for 153 days", "2024-01-01T00:00:00Z", "aws", israel, unused, none + late + "."},
		{"the same, with a use", "2024-01-01T00:00:00Z", "aws", israel, used,
			"AWS recorded this role used with 1 of the 1 service its policies allow, in the period it tracks" + late + ": Amazon S3 (s3), last 10 days before this read." + attempts},
		{"a second less than 400 days", "2024-09-05T23:59:59Z", "aws", israel, unused, none + late + "."},
		{"400 days", "2024-09-06T00:00:00Z", "aws", israel, unused, none + whole + "."},
		{"every Region late", "2024-01-01T00:00:00Z", "aws-us-gov", []map[string]any{region("us-gov-west-1", "ENABLED_BY_DEFAULT"), region("us-gov-east-1", "ENABLED_BY_DEFAULT")}, unused,
			none + ", which began on 2023-07-01 in us-gov-east-1 and on 2023-07-01 in us-gov-west-1."},
		{"the read's time not known", "", "aws", everyRegion(), unused, none + "."},
	} {
		s, raw := roleServices(t, bundleOf(t, inPartition(c.partition, withRegions(func(b map[string]any) {
			jobServices([]any{c.service}, nil)(b)
			role := at(b, "pages", 0, "Roles", 0).(map[string]any)
			role["CreateDate"] = "2020-01-02T03:04:05Z"
			if b["collected_at"] = c.collected; c.collected == "" {
				delete(b, "collected_at")
			} else {
				role["ServiceLastAccessedDetails"].(map[string]any)["JobCompletionDate"] = c.collected
			}
		}, c.regions...)), testRole{"deploy", githubTrust}))
		if s == nil || s.Sentence != c.want {
			t.Errorf("%s: services %+v, want the sentence\n%s\n%s", c.name, s, c.want, raw)
		}
	}
}

// Services the bundle does not hold together refuse it in words, as a
// RoleLastUsed that does not: the job never answers them.
func TestServicesThatDoNotHoldTogetherRefuseTheBundle(t *testing.T) {
	many := make([]any, maxServices+1)
	for i := range many {
		many[i] = service("s"+strconv.Itoa(i), "A service", "", "")
	}
	for name, services := range map[string][]any{
		"no list":               nil,
		"more than AWS has":     many,
		"a namespace not one":   {service("Amazon S3", "Amazon S3", "", "")},
		"an empty namespace":    {service("", "Amazon S3", "", "")},
		"no name":               {map[string]any{"ServiceNamespace": "s3"}},
		"a date not one":        {service("s3", "Amazon S3", "yesterday", "")},
		"a date with no offset": {service("s3", "Amazon S3", "2026-09-29T09:30:05", "")},
		"a Region not one":      {service("s3", "Amazon S3", "2026-09-29T09:30:05Z", "EU West")},
		"a Region and no date":  {service("s3", "Amazon S3", "", "eu-west-1")},
		"a namespace twice":     {service("s3", "Amazon S3", "", ""), service("s3", "Amazon S3", "", "")},
	} {
		f := findingsOf(t, bundleOf(t, jobServices(services, nil), testRole{"deploy", githubTrust}), "")
		if f.Error == "" || !strings.Contains(f.Error, "ServiceLastAccessedDetails") || len(f.Roles) != 0 {
			t.Errorf("%s: error %q, %d roles", name, f.Error, len(f.Roles))
		}
	}
	// the date the job ended is held to what a date is, as a service's is:
	// read as no date, it could contradict nothing
	// and a job AWS has not ended carries none
	for _, ended := range []any{"yesterday", "2026-10-02T18:00:09", "", nil} {
		f := findingsOf(t, bundleOf(t, func(b map[string]any) {
			jobServices([]any{}, nil)(b)
			at(b, "pages", 0, "Roles", 0, "ServiceLastAccessedDetails").(map[string]any)["JobCompletionDate"] = ended
		}, testRole{"deploy", githubTrust}), "")
		if !strings.Contains(f.Error, "ServiceLastAccessedDetails") || !strings.Contains(f.Error, "JobCompletionDate") || len(f.Roles) != 0 {
			t.Errorf("a job ended %#v: error %q, %d roles", ended, f.Error, len(f.Roles))
		}
	}
}

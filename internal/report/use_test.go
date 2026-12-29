package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The use of a role: when AWS last recorded it used, as
// iam:GetRole's RoleLastUsed answers, which a bundle carries beside each
// role it asked GetRole of. The bundles below were collected at
// 2026-10-02T18:00:00Z (bundleOf).

// unusedSaid is what a role's sentence says where it went unused for 90
// days, and only there.
const unusedSaid = "not used in the 90 days"

// region is one Region as account:ListRegions answers it.
func region(name, status string) map[string]any {
	return map[string]any{"RegionName": name, "RegionOptStatus": status}
}

// withRegions is an edit that, after edit, gives the bundle the Regions
// its account has, as the collector writes account:ListRegions's answer.
func withRegions(edit func(map[string]any), regions ...map[string]any) func(map[string]any) {
	return func(b map[string]any) {
		if edit != nil {
			edit(b)
		}
		list := []any{}
		for _, r := range regions {
			list = append(list, r)
		}
		b["regions"] = list
		withAWSsTime(b)
	}
}

// timekeeper is a role whose last-accessed job shows AWS's own time, without
// which no role of a bundle is said unused.
const timekeeper = "timekeeper"

// withAWSsTime lists the timekeeper last where the bundle says when it was
// read and holds no job of its own, its job ended at that time.
func withAWSsTime(b map[string]any) {
	var last []any
	for _, page := range b["pages"].([]any) {
		last = page.(map[string]any)["Roles"].([]any)
		for _, role := range last {
			if role.(map[string]any)["ServiceLastAccessedDetails"] != nil {
				return
			}
		}
	}
	read, _ := b["collected_at"].(string)
	if instant(&read) == nil || len(last) == 0 {
		return
	}
	arn := strings.SplitAfter(last[0].(map[string]any)["Arn"].(string), ":role/")[0]
	at(b, "pages", len(b["pages"].([]any))-1).(map[string]any)["Roles"] = append(last, map[string]any{
		"Path": "/", "RoleName": timekeeper, "RoleId": "AROATIMEKEEPER", "Arn": arn + timekeeper, "AssumeRolePolicyDocument": serviceTrust,
		"ServiceLastAccessedDetails": map[string]any{"JobCompletionDate": read, "ServicesLastAccessed": []any{}},
	})
}

// ofOneRole reports whether the names of the roles written are one, but for
// the timekeeper's.
func ofOneRole(names int, raw []byte) bool {
	if bytes.Contains(raw, []byte(`:role/`+timekeeper+`"`)) {
		names--
	}
	return names == 1
}

// alwaysOn are the 17 Regions AWS enables in every account of partition aws
// and no account can disable, and optIn the 17 an account enables for itself,
// six of which AWS does not track a role's use in.
var (
	alwaysOn = []string{"ap-northeast-1", "ap-northeast-2", "ap-northeast-3", "ap-south-1", "ap-southeast-1", "ap-southeast-2", "ca-central-1", "eu-central-1", "eu-north-1",
		"eu-west-1", "eu-west-2", "eu-west-3", "sa-east-1", "us-east-1", "us-east-2", "us-west-1", "us-west-2"}
	optIn = []string{"af-south-1", "ap-east-1", "ap-east-2", "ap-south-2", "ap-southeast-3", "ap-southeast-4", "ap-southeast-5", "ap-southeast-6", "ap-southeast-7",
		"ca-west-1", "eu-central-2", "eu-south-1", "eu-south-2", "il-central-1", "me-central-1", "me-south-1", "mx-central-1"}
)

// alwaysOnAnd is the Regions enabled by default, and more beside them, each
// of more in the place of one of its name; a Region of more with no status
// is left out of the list.
func alwaysOnAnd(more ...map[string]any) []map[string]any {
	var list []map[string]any
	for _, name := range alwaysOn {
		if !slices.ContainsFunc(more, func(r map[string]any) bool { return r["RegionName"] == name }) {
			list = append(list, region(name, "ENABLED_BY_DEFAULT"))
		}
	}
	return append(list, slices.DeleteFunc(slices.Clone(more), func(r map[string]any) bool { return r["RegionOptStatus"] == "" })...)
}

// everyRegion is the whole list account:ListRegions answers an account that
// enabled no Region itself: the 17 enabled by default and 17 disabled, but
// for the Regions of more, each as more gives it.
func everyRegion(more ...map[string]any) []map[string]any {
	list := slices.Clone(more)
	for _, name := range optIn {
		if !slices.ContainsFunc(more, func(r map[string]any) bool { return r["RegionName"] == name }) {
			list = append(list, region(name, "DISABLED"))
		}
	}
	return alwaysOnAnd(list...)
}

// inTrackedRegions is an edit that, after edit, gives the bundle an
// account whose enabled Regions AWS tracks a role's use in: the 17 enabled
// by default, beside 17 the account has not enabled (everyRegion).
func inTrackedRegions(edit func(map[string]any)) func(map[string]any) {
	return withRegions(edit, everyRegion()...)
}

// lastUsedOf is an edit that gives the bundle's first role a RoleLastUsed
// member, as GetRole answers it, and its CreateDate (none when created is
// empty).
func lastUsedOf(used map[string]any, created string) func(map[string]any) {
	return func(b map[string]any) {
		role := b["pages"].([]any)[0].(map[string]any)["Roles"].([]any)[0].(map[string]any)
		if used != nil {
			role["RoleLastUsed"] = used
		}
		if created == "" {
			delete(role, "CreateDate")
		} else {
			role["CreateDate"] = created
		}
	}
}

// useShape is a role's "use" as the findings write it.
type useShape struct {
	Status       string  `json:"status"`
	LastUsed     *string `json:"last_used"`
	Region       *string `json:"region"`
	DaysBefore   *int    `json:"days_before_read"`
	Unused90Days string  `json:"unused_90_days"`
	Sentence     string  `json:"sentence"`
}

// useWritten is the first role's "use" member of the findings raw, nil when
// they write none, and the inputs.used of every finding of its answer.
func useWritten(t *testing.T, raw []byte) (*useShape, []string) {
	t.Helper()
	var f struct {
		Error string `json:"error"`
		Roles []struct {
			Use    json.RawMessage `json:"use"`
			Answer struct {
				Grants []struct {
					Populations []struct {
						Finding *struct {
							Inputs struct {
								Used string `json:"used"`
							} `json:"inputs"`
						} `json:"finding"`
					} `json:"populations"`
				} `json:"grants"`
			} `json:"answer"`
		} `json:"roles"`
	}
	if err := json.Unmarshal(raw, &f); err != nil || f.Error != "" || !ofOneRole(len(f.Roles), raw) {
		t.Fatalf("the findings are not one role's: %v\n%s", err, raw)
	}
	var used []string
	for _, g := range f.Roles[0].Answer.Grants {
		for _, p := range g.Populations {
			if p.Finding != nil {
				used = append(used, p.Finding.Inputs.Used)
			}
		}
	}
	if f.Roles[0].Use == nil {
		return nil, used
	}
	var u useShape
	if err := json.Unmarshal(f.Roles[0].Use, &u); err != nil {
		t.Fatalf("the role's use is not an object: %v\n%s", err, raw)
	}
	return &u, used
}

// roleUse is useWritten of the findings of bundle, whose first role's answer
// holds a finding, and the findings.
func roleUse(t *testing.T, bundle []byte) (*useShape, []string, []byte) {
	t.Helper()
	raw := Findings(bundle, nil, "cloudarq test")
	use, used := useWritten(t, raw)
	if len(used) == 0 {
		t.Fatalf("the role's answer holds no finding:\n%s", raw)
	}
	return use, used, raw
}

func allAre(values []string, want string) bool {
	for _, v := range values {
		if v != want {
			return false
		}
	}
	return true
}

// A bundle that did not ask GetRole of a role carries no RoleLastUsed: the
// role's use is not read, so the findings write no "use" for it and every
// finding's used stays not-read, as every bundle before this was read.
func TestARoleWhoseLastUseWasNotReadWritesNoUse(t *testing.T) {
	use, used, raw := roleUse(t, bundleOf(t, nil, testRole{"deploy", githubTrust}))
	if use != nil || bytes.Contains(raw, []byte(`"use":`)) {
		t.Fatalf("a role whose last use was not read writes a use:\n%s", raw)
	}
	if !allAre(used, "not-read") {
		t.Fatalf("its findings' used are %v, want not-read", used)
	}
}

// A bundle read with the roles' last use and without the account's Regions
// says of a role with no use recorded that whether it went unused is not
// known, and why, and is no more partial for it: its refusals and its limits
// are those of the same bundle read without.
func TestALastUseReadWithoutTheRegionsLeavesTheReadAsWhole(t *testing.T) {
	lacks := func(edit func(map[string]any)) (use *useShape, refused, limits string) {
		use, _, raw := roleUse(t, bundleOf(t, edit, testRole{"deploy", githubTrust}))
		var f struct{ Refused, Limits json.RawMessage }
		if err := json.Unmarshal(raw, &f); err != nil || f.Refused == nil || f.Limits == nil {
			t.Fatalf("%v:\n%s", err, raw)
		}
		return use, string(f.Refused), string(f.Limits)
	}
	_, refused, limits := lacks(nil)
	use, refusedWith, limitsWith := lacks(lastUsedOf(map[string]any{}, "2024-01-02T03:04:05Z"))
	if use == nil || use.Status != "none-recorded" || use.Unused90Days != "not-known" || !strings.Contains(use.Sentence, "Which Regions this account has enabled was not read") {
		t.Fatalf("the role's use is %+v", use)
	}
	if refusedWith != refused || limitsWith != limits {
		t.Fatalf("refused %s and limits %s, and without the last use %s and %s", refusedWith, limitsWith, refused, limits)
	}
}

// The bundles of this table are of an account whose enabled Regions AWS
// tracks a role's use in (inTrackedRegions).
func TestARolesLastUseIsWrittenBesideItsAnswer(t *testing.T) {
	const old = "2024-01-02T03:04:05Z"
	for _, c := range []struct {
		name, created string
		used          map[string]any
		want          useShape
		findingsUsed  string
		says          []string
	}{
		{"used three days before the read", old,
			map[string]any{"LastUsedDate": "2026-09-29T09:30:05Z", "Region": "eu-west-1"},
			useShape{Status: "used", LastUsed: pointerTo("2026-09-29T09:30:05Z"), Region: pointerTo("eu-west-1"), DaysBefore: pointerTo(3), Unused90Days: "no"},
			"not-known", []string{"3 days before this read", "eu-west-1"}},
		// AWS writes the date with its own offset; the findings write it in UTC
		{"an offset is written in UTC", old,
			map[string]any{"LastUsedDate": "2026-10-02T19:30:00+02:00", "Region": "eu-central-1"},
			useShape{Status: "used", LastUsed: pointerTo("2026-10-02T17:30:00Z"), Region: pointerTo("eu-central-1"), DaysBefore: pointerTo(0), Unused90Days: "no"},
			"not-known", []string{"less than a day before this read"}},
		{"used a day and some hours before", old,
			map[string]any{"LastUsedDate": "2026-10-01T17:00:00Z", "Region": "us-east-1"},
			useShape{Status: "used", LastUsed: pointerTo("2026-10-01T17:00:00Z"), Region: pointerTo("us-east-1"), DaysBefore: pointerTo(1), Unused90Days: "no"},
			"not-known", []string{"used 1 day before this read"}},
		{"89 days and some hours is not 90", old,
			map[string]any{"LastUsedDate": "2026-07-05T17:00:00Z", "Region": "us-east-1"},
			useShape{Status: "used", LastUsed: pointerTo("2026-07-05T17:00:00Z"), Region: pointerTo("us-east-1"), DaysBefore: pointerTo(89), Unused90Days: "no"},
			"not-known", []string{"89 days before this read"}},
		// the 90 days claimed end four hours before the read, since AWS
		// says recent activity can take that long to appear: a use 90 days
		// to the second before the read is within them
		{"90 days to the second is within the 90", old,
			map[string]any{"LastUsedDate": "2026-07-04T18:00:00Z", "Region": "us-east-1"},
			useShape{Status: "used", LastUsed: pointerTo("2026-07-04T18:00:00Z"), Region: pointerTo("us-east-1"), DaysBefore: pointerTo(90), Unused90Days: "no"},
			"not-known", []string{"90 days before this read"}},
		{"90 days and four hours to the second is 90", old,
			map[string]any{"LastUsedDate": "2026-07-04T14:00:00Z", "Region": "us-east-1"},
			useShape{Status: "used", LastUsed: pointerTo("2026-07-04T14:00:00Z"), Region: pointerTo("us-east-1"), DaysBefore: pointerTo(90), Unused90Days: "yes"},
			"no", []string{"90 days before this read", unusedSaid, "four hours before this read", "all of which AWS tracks"}},
		// a date with no Region is written without one, never a guess
		{"used with no Region", old,
			map[string]any{"LastUsedDate": "2026-05-01T00:00:00Z"},
			useShape{Status: "used", LastUsed: pointerTo("2026-05-01T00:00:00Z"), DaysBefore: pointerTo(154), Unused90Days: "yes"},
			"no", []string{"154 days before this read", unusedSaid}},
		// an empty RoleLastUsed is no use in the period AWS tracks, up to
		// 400 days, never "never used"
		{"none recorded, made long before", old, map[string]any{},
			useShape{Status: "none-recorded", Unused90Days: "yes"},
			"no", []string{"400 days", unusedSaid, "all of which AWS tracks"}},
		// a role made since the 90 days began is not unused for 90 days, and
		// its findings' used is not known: no use recorded is not no use,
		// since AWS reports activity hours late
		{"none recorded, made 12 days before", "2026-09-20T18:00:00Z", map[string]any{},
			useShape{Status: "none-recorded", Unused90Days: "no"},
			"not-known", []string{"since it was made, 12 days before this read"}},
		{"none recorded, made 90 days before", "2026-07-04T18:00:00Z", map[string]any{},
			useShape{Status: "none-recorded", Unused90Days: "no"},
			"not-known", []string{"since it was made, 90 days before this read"}},
		{"none recorded, made 90 days and four hours before", "2026-07-04T14:00:00Z", map[string]any{},
			useShape{Status: "none-recorded", Unused90Days: "yes"},
			"no", []string{unusedSaid, "four hours before this read"}},
		// with no CreateDate, whether 90 days have passed since it was made
		// is not known
		{"none recorded, made when is not known", "", map[string]any{},
			useShape{Status: "none-recorded", Unused90Days: "not-known"},
			"not-known", []string{"when it was made is not known"}},
	} {
		use, used, raw := roleUse(t, bundleOf(t, inTrackedRegions(lastUsedOf(c.used, c.created)), testRole{"deploy", githubTrust}))
		if use == nil {
			t.Errorf("%s: no use is written:\n%s", c.name, raw)
			continue
		}
		sentence := use.Sentence
		use.Sentence = ""
		if !equalUse(*use, c.want) {
			t.Errorf("%s: use %s, want %s", c.name, useText(*use), useText(c.want))
		}
		for _, s := range c.says {
			if !strings.Contains(sentence, s) {
				t.Errorf("%s: the sentence %q does not say %q", c.name, sentence, s)
			}
		}
		if c.want.Unused90Days != "yes" && strings.Contains(sentence, unusedSaid) {
			t.Errorf("%s: the sentence %q says the role went unused", c.name, sentence)
		}
		if strings.Contains(strings.ToLower(sentence), "never used") {
			t.Errorf("%s: the sentence %q says never used, which AWS's record cannot say", c.name, sentence)
		}
		if !allAre(used, c.findingsUsed) {
			t.Errorf("%s: its findings' used are %v, want %s", c.name, used, c.findingsUsed)
		}
	}
}

// Without the time the bundle was collected, no day is counted and
// nothing is said to be unused: the use is written as AWS answered it.
func TestWithoutTheReadsTimeNoUnusedIsClaimed(t *testing.T) {
	noTime := func(b map[string]any) { delete(b, "collected_at") }
	for _, used := range []map[string]any{{"LastUsedDate": "2020-01-01T00:00:00Z", "Region": "us-east-1"}, {}} {
		edit := func(b map[string]any) { lastUsedOf(used, "2024-01-02T03:04:05Z")(b); noTime(b) }
		use, findingsUsed, raw := roleUse(t, bundleOf(t, inTrackedRegions(edit), testRole{"deploy", githubTrust}))
		if use == nil || use.Unused90Days != "not-known" || use.DaysBefore != nil || strings.Contains(use.Sentence, unusedSaid) {
			t.Errorf("%v with no collected_at: use %+v\n%s", used, use, raw)
		}
		if !allAre(findingsUsed, "not-known") {
			t.Errorf("%v with no collected_at: findings' used %v", used, findingsUsed)
		}
	}
}

// A RoleLastUsed the bundle does not hold together refuses the bundle in
// words, as a role of another account does: GetRole never answers one.
func TestARoleLastUsedThatDoesNotHoldTogetherRefusesTheBundle(t *testing.T) {
	for _, used := range []map[string]any{
		{"LastUsedDate": "yesterday"},
		{"LastUsedDate": "2026-09-29T09:30:05"},
		{"LastUsedDate": "2026-09-29T09:30:05Z", "Region": "EU West"},
		{"LastUsedDate": "2026-09-29T09:30:05Z", "Region": "eu_west-1"},
		{"LastUsedDate": "2026-09-29T09:30:05Z", "Region": ""},
		{"Region": "eu-west-1"},
	} {
		f := findingsOf(t, bundleOf(t, lastUsedOf(used, "2024-01-02T03:04:05Z"), testRole{"deploy", githubTrust}), "")
		if f.Error == "" || !strings.Contains(f.Error, "RoleLastUsed") || len(f.Roles) != 0 {
			t.Errorf("%v: error %q, %d roles", used, f.Error, len(f.Roles))
		}
	}
}

func pointerTo[T any](v T) *T { return &v }

func equalUse(a, b useShape) bool {
	eq := func(x, y *string) bool { return (x == nil) == (y == nil) && (x == nil || *x == *y) }
	eqi := func(x, y *int) bool { return (x == nil) == (y == nil) && (x == nil || *x == *y) }
	return a.Status == b.Status && eq(a.LastUsed, b.LastUsed) && eq(a.Region, b.Region) && eqi(a.DaysBefore, b.DaysBefore) &&
		a.Unused90Days == b.Unused90Days && a.Sentence == b.Sentence
}

func useText(u useShape) string {
	raw, _ := json.Marshal(u)
	return string(raw)
}

// AWS records a role's use only in the Regions it lists, each from the
// date it lists (trackedSince): "If a Region is not listed in the previous
// table, then that Region does not yet provide last accessed information."
// A role used only in another Region leaves no record, so a role is said
// unused only where the bundle lists the Regions its account has enabled,
// as account:ListRegions answers them, and AWS tracked each of them for the
// whole 90 days: a Region enabled, enabled by default, being enabled or
// being disabled is one the role may have been used in. Where the bundle
// does not list them, AWS refused the call, or one of them AWS does not
// track, unused_90_days is not-known, the sentence says why, and the
// findings' used is not-known. A partition is nothing of itself: GovCloud's
// two Regions AWS tracks, and no Region of aws-cn.
func TestUnusedIsSaidOnlyWhereEveryRegionTheAccountEnabledIsTracked(t *testing.T) {
	refused := func(b map[string]any) {
		b["refused"] = append(b["refused"].([]any), map[string]any{"call": "account:ListRegions", "code": "AccessDeniedException", "message": "not authorized"})
	}
	in := func(partition string) func(func(map[string]any)) func(map[string]any) {
		return func(edit func(map[string]any)) func(map[string]any) { return inPartition(partition, edit) }
	}
	inRegions := func(regions ...map[string]any) func(func(map[string]any)) func(map[string]any) {
		return func(edit func(map[string]any)) func(map[string]any) { return withRegions(edit, regions...) }
	}
	then := func(outer, inner func(func(map[string]any)) func(map[string]any)) func(func(map[string]any)) func(map[string]any) {
		return func(edit func(map[string]any)) func(map[string]any) { return outer(inner(edit)) }
	}
	for _, c := range []struct {
		name   string
		around func(func(map[string]any)) func(map[string]any)
		unused string
		says   string
	}{
		{"the Regions not read", func(edit func(map[string]any)) func(map[string]any) { return edit }, "not-known", "Which Regions this account has enabled was not read"},
		{"account:ListRegions refused", func(edit func(map[string]any)) func(map[string]any) {
			return func(b map[string]any) { edit(b); refused(b) }
		}, "not-known", "AWS refused account:ListRegions, which says which Regions this account has enabled, and AWS records"},
		{"ca-west-1 enabled", inRegions(everyRegion(region("ca-west-1", "ENABLED"))...), "not-known", "ca-west-1"},
		{"mx-central-1 being enabled", inRegions(everyRegion(region("mx-central-1", "ENABLING"))...), "not-known", "mx-central-1"},
		{"ap-east-2 being disabled", inRegions(everyRegion(region("ap-east-2", "DISABLING"))...), "not-known", "ap-east-2"},
		{"a Region of AWS's later", inRegions(everyRegion(region("xy-north-9", "ENABLED_BY_DEFAULT"))...), "not-known", "xy-north-9"},
		{"eu-south-2 enabled, which AWS tracks since 2022", inRegions(everyRegion(region("eu-south-2", "ENABLED"))...), "yes", "all of which AWS tracks"},
		{"ca-west-1 disabled", inRegions(everyRegion()...), "yes", "all of which AWS tracks"},
		{"aws-cn", then(in("aws-cn"), inRegions(region("cn-north-1", "ENABLED_BY_DEFAULT"), region("cn-northwest-1", "ENABLED_BY_DEFAULT"))), "not-known", "cn-north-1 and cn-northwest-1"},
		{"GovCloud", then(in("aws-us-gov"), inRegions(region("us-gov-west-1", "ENABLED_BY_DEFAULT"), region("us-gov-east-1", "ENABLED_BY_DEFAULT"))), "yes", "all of which AWS tracks"},
		{"GovCloud not read", in("aws-us-gov"), "not-known", "Which Regions this account has enabled was not read"},
	} {
		in := "us-east-1"
		if strings.HasPrefix(c.name, "GovCloud") {
			in = "us-gov-west-1"
		} else if c.name == "aws-cn" {
			in = "cn-north-1"
		}
		for _, used := range []map[string]any{{"LastUsedDate": "2026-05-01T00:00:00Z", "Region": in}, {}} {
			use, findingsUsed, raw := roleUse(t, bundleOf(t, c.around(lastUsedOf(used, "2024-01-02T03:04:05Z")), testRole{"deploy", githubTrust}))
			if use == nil || use.Unused90Days != c.unused {
				t.Errorf("%s, %v: use %+v, want unused_90_days %s\n%s", c.name, used, use, c.unused, raw)
				continue
			}
			if !strings.Contains(use.Sentence, c.says) || (c.unused == "yes") != strings.Contains(use.Sentence, unusedSaid) {
				t.Errorf("%s, %v: the sentence %q, want it to say %q", c.name, used, use.Sentence, c.says)
			}
			want := map[string]string{"yes": "no", "not-known": "not-known"}[c.unused]
			if !allAre(findingsUsed, want) {
				t.Errorf("%s, %v: findings' used %v, want %s", c.name, used, findingsUsed, want)
			}
		}
	}
}

// AWS began tracking some Regions later than others (trackedSince): a
// Region whose tracking began after the 90 days did is not one AWS tracked
// for them, so a read made within 90 days of il-central-1's first day,
// 2023-08-01, says no role unused in an account that enabled it.
func TestARegionAWSBeganTrackingWithinThe90DaysIsNotTrackedForThem(t *testing.T) {
	early := func(b map[string]any) { b["collected_at"] = "2023-09-01T00:00:00Z" }
	for _, c := range []struct {
		name    string
		regions []map[string]any
		unused  string
	}{
		{"il-central-1 enabled", everyRegion(region("il-central-1", "ENABLED")), "not-known"},
		{"il-central-1 disabled", everyRegion(), "yes"},
	} {
		bundle := bundleOf(t, withRegions(func(b map[string]any) { lastUsedOf(map[string]any{}, "2020-01-02T03:04:05Z")(b); early(b) }, c.regions...), testRole{"deploy", githubTrust})
		use, _, raw := roleUse(t, bundle)
		if use == nil || use.Unused90Days != c.unused || (c.unused == "not-known") != strings.Contains(use.Sentence, "This account has enabled il-central-1,") {
			t.Errorf("%s: use %+v\n%s", c.name, use, raw)
		}
	}
}

// A regions member the collector never writes refuses the bundle in words:
// AWS answers every account at least the Regions it enables by default,
// each once, each with its opt status, and the collector writes the list or
// the refusal of account:ListRegions, never both.
func TestRegionsThatDoNotHoldTogetherRefuseTheBundle(t *testing.T) {
	for name, edit := range map[string]func(map[string]any){
		"no Region":             withRegions(nil),
		"every Region disabled": withRegions(nil, region("ca-west-1", "DISABLED")),
		"a Region not one":      withRegions(nil, region("US East", "ENABLED_BY_DEFAULT")),
		"a Region twice":        withRegions(nil, region("us-east-1", "ENABLED_BY_DEFAULT"), region("us-east-1", "ENABLED_BY_DEFAULT")),
		"no name":               withRegions(nil, map[string]any{"RegionOptStatus": "ENABLED"}),
		"no status":             withRegions(nil, map[string]any{"RegionName": "us-east-1"}),
		"a status not one":      withRegions(nil, region("us-east-1", "enabled")),
		"the list and a refusal": withRegions(func(b map[string]any) {
			b["refused"] = append(b["refused"].([]any), map[string]any{"call": "account:ListRegions", "code": "AccessDeniedException", "message": "not authorized"})
		}, region("us-east-1", "ENABLED_BY_DEFAULT")),
	} {
		f := findingsOf(t, bundleOf(t, edit, testRole{"deploy", githubTrust}), "")
		if f.Error == "" || !strings.Contains(f.Error, "regions") || len(f.Roles) != 0 {
			t.Errorf("%s: error %q, %d roles", name, f.Error, len(f.Roles))
		}
	}
}

// A list of more Regions than AWS can have is none the collector writes, and
// refuses the bundle; every Region of one is held to every use, so a list with
// no end would make a file of a few megabytes take minutes.
func TestMoreRegionsThanAWSCanHaveRefuseTheBundle(t *testing.T) {
	regions := make([]map[string]any, MaxRegions+1)
	for i := range regions {
		regions[i] = region("eu-test-"+strconv.Itoa(i+1), "ENABLED")
	}
	if f := findingsOf(t, bundleOf(t, withRegions(nil, regions...), testRole{"deploy", githubTrust}), ""); f.Error != "this bundle's regions list 101 Regions, and AWS has fewer than 100, so this bundle is not as cloudarq-collect wrote it" || len(f.Roles) != 0 {
		t.Errorf("one more than the most: error %q, %d roles", f.Error, len(f.Roles))
	}
	if f := findingsOf(t, bundleOf(t, withRegions(nil, regions[:MaxRegions]...), testRole{"deploy", githubTrust}), ""); f.Error != "" || len(f.Roles) == 0 {
		t.Errorf("the most: error %q, %d roles", f.Error, len(f.Roles))
	}
}

// inPartition is an edit that, after edit, moves the bundle into
// partition, with its roles' ARNs and the ARNs their trust policies write.
func inPartition(partition string, edit func(map[string]any)) func(map[string]any) {
	return func(b map[string]any) {
		if edit != nil {
			edit(b)
		}
		b["partition"] = partition
		for _, page := range b["pages"].([]any) {
			for _, r := range page.(map[string]any)["Roles"].([]any) {
				role := r.(map[string]any)
				role["Arn"] = strings.Replace(role["Arn"].(string), "arn:aws:", "arn:"+partition+":", 1)
				if document, ok := role["AssumeRolePolicyDocument"].(string); ok {
					role["AssumeRolePolicyDocument"] = strings.ReplaceAll(document, "arn:aws:", "arn:"+partition+":")
				}
			}
		}
	}
}

// githubAndStranger lets in a GitHub workflow and another company's
// account: two ways in, each a finding.
const githubAndStranger = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"},"StringLike":{"token.actions.githubusercontent.com:sub":"repo:acme/*"}}},{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::444455556666:root"},"Action":"sts:AssumeRole"}]}`

// Owners move nothing of whether a role was used, which is the role's, so
// an answer a scan kept, marked again with the owners declared now, is the
// answer the findings give with them, each finding saying used as the
// findings said it: no for a role unused for 90 days, not-known for one
// used, not-read for one whose use was not read.
func TestRemarkKeepsWhetherTheWayInWasUsed(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(map[string]any)
		used string
	}{
		{"unused for 90 days", inTrackedRegions(lastUsedOf(map[string]any{}, "2024-01-02T03:04:05Z")), "no"},
		{"used three days before", lastUsedOf(map[string]any{"LastUsedDate": "2026-09-29T09:30:05Z", "Region": "eu-west-1"}, "2024-01-02T03:04:05Z"), "not-known"},
		{"not read", nil, "not-read"},
	} {
		bundle := bundleOf(t, c.edit, testRole{"deploy", githubAndStranger})
		kept := findingsOf(t, bundle, "")
		said := 0
		for _, now := range []string{"", "github:acme\n", "aws:444455556666\n"} {
			want := findingsOf(t, bundle, now)
			got := remarkNow(kept.Roles[0].Answer, now)
			if !bytes.Equal(got, asPlacedAgain(want.Roles[0].Answer)) {
				t.Errorf("%s, marked again with %q:\n got %s\nwant %s", c.name, now, got, want.Roles[0].Answer)
			}
			for key, f := range inputsOf(t, got) {
				said++
				if u := string(f.inputs["used"]); u != strconv.Quote(c.used) {
					t.Errorf("%s, marked again with %q, population %s: used %s, want %q", c.name, now, key, u, c.used)
				}
			}
		}
		if said == 0 {
			t.Errorf("%s: no finding was marked again", c.name)
		}
	}
}

// findingKeys are a finding's keys as an answer writes them. A finding a
// re-mark meets has none, since an answer does not name its role
// (TestRemarkKeepsTheFindingID).
var findingKeys = regexp.MustCompile(`"id":"[0-9a-f]{64}","pairingKey":"[0-9a-f]{64}",`)

// An answer whose way in was the reader's own keeps no finding, so none
// says whether the role was used. The owners declared later may be others,
// and a finding is met then. It says what the scan read: no for a role
// unused for 90 days, not-known for one used, or one whose Regions were not
// read, and not-read only where the use was not read. So it does after a
// re-mark with the owners of the scan, with others, and after a re-mark of
// a re-mark, and each answer is the one the findings give with the owners
// declared last.
func TestRemarkKeepsTheUseOfARoleWithNoFinding(t *testing.T) {
	const theirs = "aws:444455556666\n"
	owners := []string{"", theirs, "github:acme\n", "github:acme\n" + theirs, "not:" + theirs}
	for _, c := range []struct {
		name string
		edit func(map[string]any)
		used string
	}{
		{"unused for 90 days", unusedRole, "no"},
		{"used three days before", inTrackedRegions(lastUsedOf(map[string]any{"LastUsedDate": "2026-09-29T09:30:05Z", "Region": "eu-west-1"}, "2024-01-02T03:04:05Z")), "not-known"},
		{"no use recorded, and the Regions not read", lastUsedOf(map[string]any{}, "2024-01-02T03:04:05Z"), "not-known"},
		{"not read", nil, "not-read"},
	} {
		for _, document := range []string{strangerTrust, githubAndStranger} {
			bundle := bundleOf(t, c.edit, testRole{"deploy", document})
			read := map[string]json.RawMessage{}
			for _, o := range owners {
				read[o] = findingsOf(t, bundle, o).Roles[0].Answer
			}
			if n := len(inputsOf(t, read[theirs])); document == strangerTrust && n != 0 {
				t.Fatalf("%s: the reader's own account meets %d findings, want none", c.name, n)
			}
			said := 0
			check := func(how string, got []byte, now string) {
				if want := asPlacedAgain(read[now]); !bytes.Equal(findingKeys.ReplaceAll(got, nil), findingKeys.ReplaceAll(want, nil)) {
					t.Errorf("%s, %s:\n got %s\nwant %s", c.name, how, got, want)
				}
				for key, f := range inputsOf(t, got) {
					said++
					if u := string(f.inputs["used"]); u != strconv.Quote(c.used) {
						t.Errorf("%s, %s, population %s: used %s, want %q", c.name, how, key, u, c.used)
					}
				}
			}
			for _, scanned := range owners {
				for _, then := range owners {
					once := remarkNow(read[scanned], then)
					check(fmt.Sprintf("scanned with %+q, marked again with %+q", scanned, then), once, then)
					for _, now := range owners {
						check(fmt.Sprintf("scanned with %+q, marked again with %+q, then with %+q", scanned, then, now), remarkNow(once, now), now)
					}
				}
			}
			if said == 0 {
				t.Errorf("%s: no finding was marked again", c.name)
			}
		}
	}
}

// What the findings say of a role's use, its services and the removal of
// its trust is the role's, and stands beside its answer, which is all a
// re-mark takes and gives. So it must be the same bytes whatever owners are
// declared: what was kept beside an answer is still true beside the answer
// placed again. Of a role whose Regions were not read, nothing becomes known.
func TestOwnersMoveNothingSaidOfARolesUse(t *testing.T) {
	said := func(bundle []byte, owners string) string {
		var f struct {
			Roles []map[string]json.RawMessage `json:"roles"`
		}
		if raw := Findings(bundle, []byte(owners), "cloudarq test"); json.Unmarshal(raw, &f) != nil || !ofOneRole(len(f.Roles), raw) {
			t.Fatalf("the findings are not one role's:\n%s", raw)
		}
		member := func(name string) string {
			if raw, written := f.Roles[0][name]; written {
				return string(raw)
			}
			return "not written"
		}
		return fmt.Sprintf("use %s\nservices %s\nremoval %s", member("use"), member("services"), member("removal"))
	}
	services := []any{service("s3", "Amazon S3", "", "")}
	for _, c := range []struct {
		name string
		edit func(map[string]any)
		want []string
	}{
		{"unused for 90 days", inTrackedRegions(jobServices(services, map[string]any{})), []string{`"unused_90_days":"yes"`, "A use in these 6 Regions may have left no record", `"status":"proven"`, "services {"}},
		{"its services not read", unusedRole, []string{`"unused_90_days":"yes"`, "do not confirm that it went unused", `"status":"proven"`}},
		{"its Regions not read", jobServices(services, map[string]any{}), []string{`"unused_90_days":"not-known"`, "removal not written"}},
	} {
		bundle := bundleOf(t, c.edit, testRole{"deploy", githubAndStranger})
		scan := said(bundle, "")
		for _, want := range c.want {
			if !strings.Contains(scan, want) {
				t.Errorf("%s: the findings do not say %+q:\n%s", c.name, want, scan)
			}
		}
		for _, owners := range []string{"aws:444455556666\n", "github:acme\naws:444455556666\n", "not:aws:444455556666\n"} {
			if got := said(bundle, owners); got != scan {
				t.Errorf("%s, with %+q declared:\n got %s\nwant %s", c.name, owners, got, scan)
			}
		}
	}
}

// The use is kept once: by the findings where there is one, and beside the
// owners where there is none. An answer that keeps it otherwise was not
// kept as a scan wrote it, and is declined.
func TestRemarkDeclinesAUseKeptOtherwise(t *testing.T) {
	bundle := bundleOf(t, unusedRole, testRole{"deploy", strangerTrust})
	const said = `,"used":"no"},"bounds":`
	none := findingsOf(t, bundle, "aws:444455556666\n").Roles[0].Answer
	if bytes.Count(none, []byte(said)) != 1 {
		t.Fatalf("the answer with no finding does not keep that the role was not used:\n%s", none)
	}
	one := findingsOf(t, bundle, "").Roles[0].Answer
	if bytes.Contains(one, []byte(said)) || bytes.Count(one, []byte(`},"bounds":`)) != 1 {
		t.Fatalf("the answer with a finding keeps the use twice:\n%s", one)
	}
	pasted := AdmitsFor([]byte(strangerTrust), nil)
	for name, edited := range map[string][]byte{
		"says yes":                bytes.Replace(none, []byte(said), []byte(`,"used":"yes"},"bounds":`), 1),
		"says not-read":           bytes.Replace(none, []byte(said), []byte(`,"used":"not-read"},"bounds":`), 1),
		"says it beside findings": bytes.Replace(one, []byte(`},"bounds":`), []byte(said), 1),
		"no account was read":     bytes.Replace(AdmitsFor([]byte(strangerTrust), []byte("aws:444455556666\n")), []byte(`},"bounds":`), []byte(said), 1),
	} {
		if bytes.Equal(edited, none) || bytes.Equal(edited, one) || bytes.Equal(edited, pasted) {
			t.Errorf("%s: the edit changed nothing", name)
		}
		if d, ok := declinedOf(remarkNow(edited, "")); !ok || d.Declined != "answer" {
			t.Errorf("%s: re-marked as %s", name, remarkNow(edited, ""))
		}
	}
}

// An answer whose findings disagree on whether the role was used, or say
// what no finding this build writes says, was not kept as a scan wrote it,
// and is declined rather than passed on as true.
func TestRemarkDeclinesAnAnswerWhoseFindingsDisagreeOnUse(t *testing.T) {
	bundle := bundleOf(t, lastUsedOf(map[string]any{"LastUsedDate": "2026-09-29T09:30:05Z", "Region": "eu-west-1"}, "2024-01-02T03:04:05Z"), testRole{"deploy", githubAndStranger})
	kept := findingsOf(t, bundle, "").Roles[0].Answer
	if n := bytes.Count(kept, []byte(`"used":"not-known"`)); n < 2 {
		t.Fatalf("the answer keeps %d findings saying not-known, want two or more:\n%s", n, kept)
	}
	for name, edited := range map[string][]byte{
		"one finding says no":        bytes.Replace(kept, []byte(`"used":"not-known"`), []byte(`"used":"no"`), 1),
		"one finding says not-read":  bytes.Replace(kept, []byte(`"used":"not-known"`), []byte(`"used":"not-read"`), 1),
		"every finding says yes":     bytes.ReplaceAll(kept, []byte(`"used":"not-known"`), []byte(`"used":"yes"`)),
		"every finding says nothing": bytes.ReplaceAll(kept, []byte(`"used":"not-known"`), []byte(`"used":""`)),
	} {
		if d, ok := declinedOf(remarkNow(edited, "")); !ok || d.Declined != "answer" {
			t.Errorf("%s: re-marked as %s", name, remarkNow(edited, ""))
		}
	}
}

// AWS keeps no record of a role's use in a Region it does not track, and
// account:ListRegions says only how each Region stands at the read. One it
// does not track that is disabled now may have been enabled within the 90
// days, so the answer stays yes and its limit is said, each Region by name,
// in the use's sentence and in the removal's, which a reader may act on
// alone. One AWS tracks needs no word, disabled or not, since its
// record is kept. An account that enabled no Region itself has six, and one of
// aws-us-gov none, since AWS tracks both of its Regions.
func TestUnusedNamesTheDisabledRegionsAWSDoesNotTrack(t *testing.T) {
	const (
		unused = "AWS recorded no use of this role in the period it tracks, up to 400 days before this read. " +
			"It was not used in the 90 days that end four hours before this read, the time AWS says a use usually takes to be recorded, in any Region this account has enabled now, all of which AWS tracks."
		read  = " This bundle says it was read on 2026-10-02 at 18:00:00 UTC. AWS records a role's attempts to use a service: one that was assumed and made none may have left no record."
		offer = " This role's trust can be removed if nothing needs it."
	)
	for _, c := range []struct {
		name, partition string
		regions         []map[string]any
		says            string
	}{
		{"aws-us-gov", "aws-us-gov", []map[string]any{region("us-gov-west-1", "ENABLED_BY_DEFAULT"), region("us-gov-east-1", "ENABLED_BY_DEFAULT")}, ""},
		{"six it does not", "aws", everyRegion(),
			" A use in these 6 Regions may have left no record, since AWS does not list them as tracked for all of those 90 days:" +
				" ap-east-2, ap-southeast-5, ap-southeast-6, ap-southeast-7, ca-west-1 and mx-central-1." +
				" They are disabled now, and whether they were enabled then was not read."},
		{"one AWS does not document beside them", "aws", append(everyRegion(), region("xy-north-9", "DISABLED")),
			" A use in these 7 Regions may have left no record, since AWS does not list them as tracked for all of those 90 days:" +
				" ap-east-2, ap-southeast-5, ap-southeast-6, ap-southeast-7, ca-west-1, mx-central-1 and xy-north-9." +
				" They are disabled now, and whether they were enabled then was not read."},
	} {
		bundle := bundleOf(t, inPartition(c.partition, withRegions(jobServices([]any{service("s3", "Amazon S3", "", "")}, map[string]any{}), c.regions...)), testRole{"deploy", githubTrust})
		use, _, _ := roleUse(t, bundle)
		if use == nil || use.Unused90Days != "yes" || use.Sentence != unused+read+c.says+offer {
			t.Errorf("%s: use %+v, want the sentence\n%s", c.name, use, unused+read+c.says+offer)
			continue
		}
		r, documentDigest, _, _ := roleRemoval(t, bundle)
		want := "First save the role's trust policy as it is now. " +
			"AWS recorded no use of the role in the 90 days that end four hours before this read." + read + c.says +
			" If nothing needs the role, replace the whole of its trust policy with the policy given here, which lets no one in." +
			" Proven: with this change nobody can assume the role. That nothing needs it is not proven." +
			" The replacement takes out every grant the role's policy makes now, and stops anyone or anything that still assumes the role from getting in again." +
			` Anyone already in keeps their access until their session ends, which can take hours. The role's "Revoke active sessions" ends those sessions now, by adding the policy AWSRevokeOlderSessions to the role.` +
			" To put the trust back, write the policy you saved as the role's trust policy again, with aws iam update-assume-role-policy; the replacement changes nothing else of the role." +
			" If you revoked sessions, AWSRevokeOlderSessions stays on the role, and denies the sessions opened before that until you remove it." +
			" The trust policy that was read has the SHA-256 " + documentDigest + ", taken of its exact text in this bundle; the same policy laid out another way has another."
		if r == nil || r.Status != "proven" || r.Sentence != want {
			t.Errorf("%s: removal %+v, want the sentence\n%s", c.name, r, want)
		}
	}
}

// The words that name them are of one Region or of more, and none of none.
func TestTheRegionsLeftOpenAreSaidOneOrMore(t *testing.T) {
	for want, names := range map[string][]string{
		"": nil,
		" A use in ca-west-1 may have left no record, since AWS does not list that Region as tracked for all of those 90 days." +
			" The Region is disabled now, and whether it was enabled then was not read.": {"ca-west-1"},
		" A use in these 2 Regions may have left no record, since AWS does not list them as tracked for all of those 90 days: ca-west-1 and mx-central-1." +
			" They are disabled now, and whether they were enabled then was not read.": {"ca-west-1", "mx-central-1"},
	} {
		if got := leftOutWords(names); got != want {
			t.Errorf("%v: %q, want %q", names, got, want)
		}
	}
}

// The disabled Regions AWS does not track are what a yes leaves open, so the
// use's sentence names them beside a yes, those not tracked for all of the
// 90 days and no other, and says nothing of them beside any other answer.
func TestTheDisabledRegionsAWSDoesNotTrackAreNamedBesideAYesAlone(t *testing.T) {
	const left = "may have left no record"
	const six = "ap-east-2, ap-southeast-5, ap-southeast-6, ap-southeast-7, ca-west-1"
	unusedThen := lastUsedOf(map[string]any{}, "2020-01-02T03:04:05Z")
	at := func(collected string) func(map[string]any) {
		return withRegions(func(b map[string]any) { unusedThen(b); b["collected_at"] = collected }, everyRegion()...)
	}
	for _, c := range []struct {
		name, unused, says, not string
		edit                    func(map[string]any)
	}{
		// il-central-1 is tracked since 2023-08-01, within the 90 days
		{"one AWS began to track within the 90 days", "yes", "these 7 Regions " + left, "", at("2023-09-01T00:00:00Z")},
		// the 90 days begin four hours before the read, so il-central-1 is
		// tracked for them from 2023-11-01T04:00:00Z on
		{"a second before its 48 hours", "yes", six + ", il-central-1 and mx-central-1", "", at("2023-11-01T03:59:59Z")},
		{"at its 48 hours", "yes", six + " and mx-central-1", "il-central-1", at("2023-11-01T04:00:00Z")},
		{"used three days before", "no", "", left, inTrackedRegions(lastUsedOf(map[string]any{"LastUsedDate": "2026-09-29T09:30:05Z"}, "2024-01-02T03:04:05Z"))},
		{"a Region enabled that AWS does not track", "not-known", "", left, withRegions(unusedThen, everyRegion(region("ca-west-1", "ENABLED"))...)},
		{"the Regions not read", "not-known", "", left, unusedThen},
		{"a list that lacks us-east-1", "not-known", "", left, withRegions(unusedThen, everyRegion(region("us-east-1", ""))...)},
		{"the read's time not known", "not-known", "", left, inTrackedRegions(func(b map[string]any) { unusedThen(b); delete(b, "collected_at") })},
	} {
		use, _, raw := roleUse(t, bundleOf(t, c.edit, testRole{"deploy", githubTrust}))
		if use == nil || use.Unused90Days != c.unused || !strings.Contains(use.Sentence, c.says) || c.not != "" && strings.Contains(use.Sentence, c.not) {
			t.Errorf("%s: use %+v, want %s and the sentence to say %q\n%s", c.name, use, c.unused, c.says, raw)
		}
	}
}

// The members of a role's use, its services and the removal of its trust
// are a contract: whoever takes the findings refuses a member they do not
// know, so each is written with these names, in this order, and no other.
func TestTheMembersBesideAnAnswerAreTheContracts(t *testing.T) {
	names := func(raw json.RawMessage) string {
		d := json.NewDecoder(bytes.NewReader(raw))
		var out []string
		for depth, key := 0, true; ; {
			token, err := d.Token()
			if err != nil {
				return strings.Join(out, " ")
			}
			switch v := token.(type) {
			case json.Delim:
				if v == '{' || v == '[' {
					depth++
				} else {
					depth--
				}
				key = depth == 1
			default:
				if depth == 1 && key {
					out = append(out, v.(string))
				}
				key = depth == 1 && !key
			}
		}
	}
	services := []any{service("s3", "Amazon S3", "2026-01-02T03:04:05Z", "eu-west-1")}
	used := map[string]any{"LastUsedDate": "2026-01-02T03:04:05Z", "Region": "eu-west-1"}
	const whole, proven = "status last_used region days_before_read unused_90_days sentence", "status sentence spans policy sha256"
	for _, c := range []struct {
		name, role, use, services, removal string
		edit                               func(map[string]any)
	}{
		{"unused, six Regions left open", "deploy", whole, "listed used sentence", proven, inTrackedRegions(jobServices(services, used))},
		{"no use recorded", "deploy", "status unused_90_days sentence", "", proven, unusedRole},
		{"its Regions not read", "deploy", whole, "", "", lastUsedOf(used, "2024-01-02T03:04:05Z")},
		{"a role AWS made", "aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123456789abcdef", whole, "", "status check sentence spans", inTrackedRegions(lastUsedOf(used, "2024-01-02T03:04:05Z"))},
	} {
		var f struct {
			Roles []struct{ Use, Services, Removal json.RawMessage } `json:"roles"`
		}
		raw := Findings(bundleOf(t, c.edit, testRole{c.role, githubTrust}), nil, "cloudarq test")
		if err := json.Unmarshal(raw, &f); err != nil || !ofOneRole(len(f.Roles), raw) {
			t.Fatalf("%s: the findings are not one role's: %v\n%s", c.name, err, raw)
		}
		r := f.Roles[0]
		if u, s, m := names(r.Use), names(r.Services), names(r.Removal); u != c.use || s != c.services || m != c.removal {
			t.Errorf("%s: use [%s], services [%s], removal [%s], want [%s], [%s], [%s]", c.name, u, s, m, c.use, c.services, c.removal)
		}
	}
}

// Whether the role was used stands beside the owners declared only of a role
// whose bundle carries its RoleLastUsed. Every bundle of the corpus, and
// each again with every RoleLastUsed and ServiceLastAccessedDetails taken
// out, as one read without --last-use is, is answered with several owners,
// its own account's roles meeting findings and none: with no RoleLastUsed no
// answer writes the member, and with one, no and not-known alone.
func TestAnAnswerSaysUsedBesideItsOwnersOnlyWhereTheUseWasRead(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join(testdata, "bundles", "*", "bundle.json"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no bundles: %v", err)
	}
	kept := 0
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var b map[string]any
		if err := json.Unmarshal(raw, &b); err != nil {
			t.Fatal(err)
		}
		read := map[string]bool{}
		for _, page := range b["pages"].([]any) {
			for _, r := range page.(map[string]any)["Roles"].([]any) {
				role := r.(map[string]any)
				_, read[role["Arn"].(string)] = role["RoleLastUsed"]
				delete(role, "RoleLastUsed")
				delete(role, "ServiceLastAccessedDetails")
			}
		}
		without, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		for _, owners := range []string{"", "aws:444455556666\naws:111122223333\ngithub:acme\ngithub:acme-corp\n"} {
			for _, bundle := range [][]byte{raw, without} {
				for _, role := range findingsOf(t, bundle, owners).Roles {
					var a struct {
						Declarations *struct {
							Used *string `json:"used"`
						} `json:"declarations"`
					}
					if err := json.Unmarshal(role.Answer, &a); err != nil {
						t.Fatal(err)
					}
					if a.Declarations == nil || a.Declarations.Used == nil {
						continue
					}
					kept++
					if u := *a.Declarations.Used; !read[role.Arn] || bytes.Equal(bundle, without) || u != "no" && u != "not-known" {
						t.Errorf("%s, %s, owners %+q: declarations.used is %+q", path, role.Arn, owners, u)
					}
				}
			}
		}
	}
	if kept == 0 {
		t.Error("no answer of the corpus keeps whether the role was used, so nothing was examined")
	}
}

// AWS enables 17 Regions in every account of partition aws and no account
// can disable one, and lists 17 more for every account to enable, so a list
// that lacks one, that gives one of the first as disabled, or that holds a
// Region of another partition is not the account's whole list:
// nothing says which Regions a role may have been used in, and the use, the
// removal and the services say nothing of last use from it. The bundle is
// still read, and the sentence says what is wrong with the list.
func TestAListOfRegionsThatIsNotWholeSaysNothingOfLastUse(t *testing.T) {
	const (
		lead     = "The list of this account's Regions cannot be relied on: "
		one      = ", a Region AWS enables by default and no account can disable"
		more     = ", Regions AWS enables by default and no account can disable"
		optOne   = ", a Region AWS lists for every account, enabled or not"
		optMore  = ", Regions AWS lists for every account, enabled or not"
		optAll   = "; af-south-1, ap-east-1, ap-east-2 and 14 more are missing" + optMore
		recorded = "AWS recorded no use of this role in the period it tracks, up to 400 days before this read. "
	)
	for _, c := range []struct {
		name    string
		regions []map[string]any
		why     string
	}{
		{"one missing", everyRegion(region("us-west-1", "")), "us-west-1 is missing" + one},
		{"two missing", everyRegion(region("us-west-2", ""), region("eu-north-1", "")), "eu-north-1 and us-west-2 are missing" + more},
		{"three missing", everyRegion(region("us-west-1", ""), region("us-east-2", ""), region("us-east-1", "")), "us-east-1, us-east-2 and us-west-1 are missing" + more},
		{"four missing", everyRegion(region("us-west-2", ""), region("us-west-1", ""), region("us-east-2", ""), region("us-east-1", "")),
			"us-east-1, us-east-2, us-west-1 and 1 more are missing" + more},
		{"us-east-1 alone", []map[string]any{region("us-east-1", "ENABLED_BY_DEFAULT")}, "ap-northeast-1, ap-northeast-2, ap-northeast-3 and 13 more are missing" + more + optAll},
		{"eu-south-2 alone", []map[string]any{region("eu-south-2", "ENABLED")}, "ap-northeast-1, ap-northeast-2, ap-northeast-3 and 14 more are missing" + more +
			"; af-south-1, ap-east-1, ap-east-2 and 13 more are missing" + optMore},
		{"the 17 enabled by default alone", alwaysOnAnd(), strings.TrimPrefix(optAll, "; ")},
		{"one an account enables for itself missing", everyRegion(region("ca-west-1", "")), "ca-west-1 is missing" + optOne},
		{"two missing, AWS tracking both", everyRegion(region("il-central-1", ""), region("af-south-1", "")), "af-south-1 and il-central-1 are missing" + optMore},
		{"one disabled", everyRegion(region("us-east-1", "DISABLED")), "us-east-1 is given as disabled" + one},
		{"two disabled", everyRegion(region("us-east-1", "DISABLED"), region("eu-west-1", "DISABLED")), "eu-west-1 and us-east-1 are given as disabled" + more},
		{"GovCloud's", everyRegion(region("us-gov-west-1", "ENABLED")), "us-gov-west-1 is listed, which is not a Region of this account's partition, aws"},
		{"GovCloud's, disabled", everyRegion(region("us-gov-west-1", "DISABLED")), "us-gov-west-1 is listed, which is not a Region of this account's partition, aws"},
		{"China's", everyRegion(region("cn-north-1", "DISABLED"), region("cn-northwest-1", "DISABLED")), "cn-north-1 and cn-northwest-1 are listed, which are not Regions of this account's partition, aws"},
		{"one enabled and one disabled", everyRegion(region("us-gov-west-1", "ENABLED"), region("cn-north-1", "DISABLED")), "cn-north-1 and us-gov-west-1 are listed, which are not Regions of this account's partition, aws"},
		{"the other partitions'", everyRegion(region("us-iso-east-1", "DISABLED"), region("us-isob-east-1", "DISABLED"), region("eu-isoe-west-1", "DISABLED"), region("us-isof-south-1", "DISABLED"), region("eusc-de-east-1", "DISABLED")),
			"eu-isoe-west-1, eusc-de-east-1, us-iso-east-1 and 2 more are listed, which are not Regions of this account's partition, aws"},
		{"us-gov-west-1 alone", []map[string]any{region("us-gov-west-1", "ENABLED_BY_DEFAULT")},
			"ap-northeast-1, ap-northeast-2, ap-northeast-3 and 14 more are missing" + more + optAll + "; us-gov-west-1 is listed, which is not a Region of this account's partition, aws"},
		{"each at once", everyRegion(region("us-west-1", ""), region("us-east-1", "DISABLED"), region("cn-north-1", "ENABLED")),
			"us-west-1 is missing" + one + "; us-east-1 is given as disabled" + one + "; cn-north-1 is listed, which is not a Region of this account's partition, aws"},
	} {
		bundle := bundleOf(t, withRegions(jobServices([]any{service("s3", "Amazon S3", "", "")}, map[string]any{}), c.regions...), testRole{"deploy", githubTrust})
		use, findingsUsed, raw := roleUse(t, bundle)
		if want := recorded + lead + c.why + ", so whether it went unused for 90 days is not known."; use == nil || use.Unused90Days != "not-known" || use.Sentence != want {
			t.Errorf("%s: use %+v, want the sentence\n%s", c.name, use, want)
		}
		if !allAre(findingsUsed, "not-known") {
			t.Errorf("%s: findings' used %v", c.name, findingsUsed)
		}
		if bytes.Contains(raw, []byte(`"removal":`)) {
			t.Errorf("%s: a removal is written:\n%s", c.name, raw)
		}
		s, _ := roleServices(t, bundle)
		if want := lead + c.why + ", so a service of the 1 service its policies allow with no use recorded is not known to be unused."; s == nil || s.Sentence != want {
			t.Errorf("%s: services %+v, want the sentence\n%s", c.name, s, want)
		}
	}
	// a use AWS recorded within the 90 days is a use, whatever the list
	use, _, _ := roleUse(t, bundleOf(t, withRegions(lastUsedOf(map[string]any{"LastUsedDate": "2026-09-29T09:30:05Z"}, "2024-01-02T03:04:05Z"), region("us-east-1", "ENABLED")), testRole{"deploy", githubTrust}))
	if use == nil || use.Unused90Days != "no" {
		t.Errorf("used three days before, us-east-1 alone listed: use %+v", use)
	}
}

// The limits of a bundle say what may be missing of who can get in, and
// nothing of last use: whatever one says, of a call last use is read with, of
// a role's job or of the Regions, each is written as it stands and no answer
// is another for it. What was not read of a role the role says.
func TestTheLimitsOfABundleSayNothingOfLastUse(t *testing.T) {
	edit := inTrackedRegions(jobServices([]any{service("s3", "Amazon S3", "", "")}, map[string]any{}))
	alone, _, _ := roleUse(t, bundleOf(t, edit, testRole{"deploy", githubTrust}))
	for _, limit := range []string{
		"account:ListRegions stopped after 1 page",
		"iam:GetRole stopped after 1 role",
		"the last-accessed job for role deploy completed without the date it completed",
		"IAM no longer held this role when its last-accessed job was asked for",
	} {
		bundle := bundleOf(t, func(b map[string]any) { edit(b); b["limits"] = []any{limit} }, testRole{"deploy", githubTrust})
		use, _, _ := roleUse(t, bundle)
		r, _, _, _ := roleRemoval(t, bundle)
		if use == nil || use.Unused90Days != "yes" || use.Sentence != alone.Sentence || r == nil || r.Status != "proven" {
			t.Errorf("%s: use %+v, removal %+v", limit, use, r)
		}
		if f := findingsOf(t, bundle, ""); !slices.Equal(f.Limits, []string{limit}) {
			t.Errorf("%s: written as %+q", limit, f.Limits)
		}
	}
}

// A Region of partition aws is named in three parts, the last a number, and
// does not begin cn.
func TestARegionOfPartitionAWSIsToldByItsName(t *testing.T) {
	for name, want := range map[string]bool{
		"us-east-1": true, "xy-north-19": true, "cn-north-1": false, "us-gov-west-1": false, "eusc-de-east-1": false,
		"us-1": false, "us1": false, "us-east-1-2": false, "us--1": false, "us-east-": false, "us-east-a1": false, "us-east-1a2": false,
	} {
		if got := ofPartitionAWS(name); got != want {
			t.Errorf("%s: of partition aws %t, want %t", name, got, want)
		}
	}
}

// AWS gives the date it began tracking a Region, and neither the hour nor
// the time zone, so a Region is tracked for the 90 days only where they
// begin 48 hours or more after its date starts in UTC: il-central-1's is
// 2023-08-01, so a read whose 90 days begin at 2023-08-03T00:00:00Z says a
// role unused, and one a second earlier does not. An hour more or less, or
// no margin, fails one of the two.
func TestARegionIsTrackedFrom48HoursAfterItsDate(t *testing.T) {
	for collected, want := range map[string]string{
		"2023-11-01T04:00:00Z": "yes",
		"2023-11-01T03:59:59Z": "not-known",
	} {
		edit := func(b map[string]any) {
			lastUsedOf(map[string]any{}, "2020-01-02T03:04:05Z")(b)
			b["collected_at"] = collected
		}
		use, _, raw := roleUse(t, bundleOf(t, withRegions(edit, everyRegion(region("il-central-1", "ENABLED"))...), testRole{"deploy", githubTrust}))
		if use == nil || use.Unused90Days != want {
			t.Errorf("read at %s: use %+v, want %s\n%s", collected, use, want, raw)
		}
	}
}

// lastUsedCase is case 17's bundle, one the collector writes, which case 19
// and the tests below edit: its roles are deploy-legacy, partner-reader,
// audit-2013 and batch, in that order.
const lastUsedCase = "../../testdata/bundles/17-aws-roles-last-used/bundle.json"

// roleSaid is what the findings of a bundle of several roles say of one
// beside its answer: its use, its services and the removal of its trust, each
// nil where they write none, and the inputs.used of its findings.
type roleSaid struct {
	use      *useShape
	services *servicesShape
	removal  *removalShape
	used     []string
}

// saidOfRole is what the findings of bundle say of the role name.
func saidOfRole(t *testing.T, bundle []byte, name string) roleSaid {
	t.Helper()
	raw := Findings(bundle, nil, "cloudarq test")
	var f struct {
		Error string `json:"error"`
		Roles []struct {
			Name     string         `json:"name"`
			Use      *useShape      `json:"use"`
			Services *servicesShape `json:"services"`
			Removal  *removalShape  `json:"removal"`
			Answer   struct {
				Grants []struct {
					Populations []struct {
						Finding *struct {
							Inputs struct {
								Used string `json:"used"`
							} `json:"inputs"`
						} `json:"finding"`
					} `json:"populations"`
				} `json:"grants"`
			} `json:"answer"`
		} `json:"roles"`
	}
	if err := json.Unmarshal(raw, &f); err != nil || f.Error != "" {
		t.Fatalf("the bundle is refused: %v, %s", err, f.Error)
	}
	for _, role := range f.Roles {
		if role.Name != name {
			continue
		}
		said := roleSaid{use: role.Use, services: role.Services, removal: role.Removal}
		for _, g := range role.Answer.Grants {
			for _, p := range g.Populations {
				if p.Finding != nil {
					said.used = append(said.used, p.Finding.Inputs.Used)
				}
			}
		}
		return said
	}
	t.Fatalf("the findings hold no role %s:\n%s", name, raw)
	return roleSaid{}
}

// isNotKnown fails the test unless the findings say of a role that whether it
// went unused is not known, with the reason why, and offer no removal.
func isNotKnown(t *testing.T, name string, said roleSaid, why string) {
	t.Helper()
	if said.use == nil {
		t.Errorf("%s: no use is written", name)
		return
	}
	if said.use.Unused90Days != "not-known" || said.removal != nil || !allAre(said.used, "not-known") {
		t.Errorf("%s: unused_90_days %s, a removal written %t, findings' used %v, want not-known and none: %s", name, said.use.Unused90Days, said.removal != nil, said.used, said.use.Sentence)
		return
	}
	if !strings.Contains(said.use.Sentence, why) || strings.Contains(said.use.Sentence, unusedSaid) {
		t.Errorf("%s: the sentence\n%s\nwant it to say\n%s", name, said.use.Sentence, why)
	}
}

// Two facts of one bundle that cannot both be true make whether a role went
// unused not known, and never yes. These are read from case 17's bundle, in
// which deploy-legacy is unused, with that role or the bundle's list of
// Regions or time changed and nothing else.
func TestTwoFactsThatCannotBothBeTrueAreNeverAnUnusedRole(t *testing.T) {
	old := map[string]any{"LastUsedDate": "2026-03-01T00:00:00Z", "Region": "eu-west-1"}
	for _, c := range []struct {
		name string
		edit func(b, role map[string]any)
		why  string
	}{
		{"a use in a Region the list lacks, the list cut to its first 17", func(b, role map[string]any) {
			b["regions"] = b["regions"].([]any)[:17]
			role["RoleLastUsed"] = map[string]any{"LastUsedDate": "2026-03-01T00:00:00Z", "Region": "ca-west-1"}
		}, "ca-west-1"},
		{"the list cut to its first 17, no use recorded", func(b, _ map[string]any) { b["regions"] = b["regions"].([]any)[:17] },
			"af-south-1, ap-east-1, ap-east-2 and 14 more are missing, Regions AWS lists for every account, enabled or not"},
		{"the list cut to its first 17, a use in one of them", func(b, role map[string]any) {
			b["regions"] = b["regions"].([]any)[:17]
			role["RoleLastUsed"] = old
		}, "The list of this account's Regions cannot be relied on: "},
		{"made 10 days before the read, and used before that", func(_, role map[string]any) {
			role["CreateDate"], role["RoleLastUsed"] = "2026-12-11T12:00:00Z", old
		}, "AWS recorded this role used on 2026-03-01 at 00:00:00 UTC, before it was made, on 2026-12-11 at 12:00:00 UTC, which cannot both be true"},
		{"made long before the read, and used before that", func(_, role map[string]any) {
			role["CreateDate"], role["RoleLastUsed"] = "2026-03-01T00:00:01Z", old
		}, "before it was made"},
		{"a clock set ahead", func(b, role map[string]any) {
			b["collected_at"] = "2027-03-31T12:00:00Z"
			role["RoleLastUsed"] = map[string]any{"LastUsedDate": "2026-12-20T00:00:00Z", "Region": "eu-west-1"}
		}, "This bundle says it was read on 2027-03-31 at 12:00:00 UTC, and AWS ended the last-accessed job of role deploy-legacy on 2026-12-21 at 12:00:09 UTC, more than a day before, which cannot both be true"},
	} {
		bundle := fixtureWith(t, lastUsedCase, func(b map[string]any) { c.edit(b, at(b, "pages", 0, "Roles", 0).(map[string]any)) })
		isNotKnown(t, c.name, saidOfRole(t, bundle, "deploy-legacy"), c.why)
	}
	// the bundle as it stands, by which each edit is told
	said := saidOfRole(t, fixtureWith(t, lastUsedCase, func(map[string]any) {}), "deploy-legacy")
	if said.use == nil || said.use.Unused90Days != "yes" || said.removal == nil || said.removal.Status != "proven" {
		t.Errorf("unedited: use %+v, removal %+v, want yes and proven", said.use, said.removal)
	}
}

// A reader may act on the removal alone, so whatever the use says after "It
// was not used", of what was not read or may have left no record and of when
// the bundle says it was read, the removal says in the same words, and
// before it says what to replace. Each doubt a yes can stand beside is one
// case here, and one with none.
func TestTheRemovalSaysEveryDoubtOfTheUse(t *testing.T) {
	const (
		regions  = "A use in these 6 Regions may have left no record"
		services = "Which services this role was used with was not read, so they do not confirm that it went unused: "
		attempts = " AWS records a role's attempts to use a service: one that was assumed and made none may have left no record."
		job      = "its last-accessed job "
		offer    = " This role's trust can be removed if nothing needs it."
		// what follows unusedSaid in the use's sentence and is no doubt of it
		unusedWhere = " that end four hours before this read, the time AWS says a use usually takes to be recorded, in any Region this account has enabled now, all of which AWS tracks."
	)
	without := func(why any) func(b, role map[string]any) {
		return func(_, role map[string]any) {
			delete(role, "ServiceLastAccessedDetails")
			role["services_not_read"] = why
		}
	}
	for _, c := range []struct {
		name string
		edit func(b, role map[string]any)
		says []string
	}{
		{"as it stands", func(b, role map[string]any) {}, []string{regions}},
		{"its job failed", without(job + "failed with the error code ServiceFailure and the message internal error"), []string{regions, services + job + "failed with the error code ServiceFailure and the message internal error."}},
		{"its job never ended", without(job + "was still running after 58s of waiting"), []string{regions, services + job + "was still running after 58s of waiting."}},
		{"the bundle does not say why", without(nil), []string{regions, services + "the bundle does not say why."}},
		{"a call of the job refused", func(b, role map[string]any) {
			without("AWS refused iam:GenerateServiceLastAccessedDetails with the code AccessDenied")(b, role)
			b["refused"] = []any{map[string]any{"call": "iam:GenerateServiceLastAccessedDetails", "code": "AccessDenied", "message": "no"}}
		}, []string{regions, services}},
	} {
		said := saidOfRole(t, fixtureWith(t, lastUsedCase, func(b map[string]any) { c.edit(b, at(b, "pages", 0, "Roles", 0).(map[string]any)) }), "deploy-legacy")
		if said.use == nil || said.use.Unused90Days != "yes" || said.removal == nil || said.removal.Status != "proven" {
			t.Errorf("%s: use %+v, removal %+v, want yes and proven", c.name, said.use, said.removal)
			continue
		}
		_, doubts, found := strings.Cut(said.use.Sentence, unusedSaid+unusedWhere)
		doubts, offered := strings.CutSuffix(doubts, offer)
		if !found || !offered || doubts == "" {
			t.Errorf("%s: the use's sentence is not in the parts read here:\n%s", c.name, said.use.Sentence)
			continue
		}
		before, _, _ := strings.Cut(said.removal.Sentence, " If nothing needs the role, ")
		if !strings.HasSuffix(before, " before this read."+doubts) {
			t.Errorf("%s: the removal says\n%s\nand the use leaves open\n%s", c.name, before, doubts)
		}
		for _, want := range append(c.says, " This bundle says it was read on ", attempts) {
			if !strings.Contains(before, want) {
				t.Errorf("%s: the removal does not say %q:\n%s", c.name, want, before)
			}
		}
	}
}

// A role made since the 90 days began is not one unused for them, whatever
// AWS recorded of it.
func TestARoleMadeWithinThe90DaysIsNeverUnusedForThem(t *testing.T) {
	const day = 24 * time.Hour
	read := time.Date(2026, 10, 2, 18, 0, 0, 0, time.UTC)
	stamp := func(before time.Duration) string { return read.Add(-before).Format(time.RFC3339) }
	yes := 0
	for _, made := range []time.Duration{-2 * day, -time.Hour, 0, time.Hour, 10 * day, 89 * day, 90 * day, 90*day + 4*time.Hour - time.Second, 90*day + 4*time.Hour, 200 * day, 1000 * day} {
		for _, used := range []time.Duration{-2 * day, -time.Hour, 0, 3 * day, 90 * day, 90*day + 4*time.Hour, 200 * day, 399 * day, 0 - 1} {
			for _, service := range []time.Duration{-2 * day, -time.Hour, 0, 3 * day, 90 * day, 90*day + 4*time.Hour, 200 * day, 399 * day, 0 - 1} {
				last, listed := map[string]any{}, []any{map[string]any{"ServiceNamespace": "s3", "ServiceName": "Amazon S3"}}
				if used != -1 {
					last = map[string]any{"LastUsedDate": stamp(used), "Region": "us-east-1"}
				}
				if service != -1 {
					listed[0].(map[string]any)["LastAuthenticated"] = stamp(service)
				}
				use, _, _ := roleUse(t, bundleOf(t, inTrackedRegions(func(b map[string]any) {
					jobServices(listed, last)(b)
					at(b, "pages", 0, "Roles", 0).(map[string]any)["CreateDate"] = stamp(made)
				}), testRole{"deploy", githubTrust}))
				if use == nil {
					t.Fatal("no use is written")
				}
				if use.Unused90Days != "yes" {
					continue
				}
				yes++
				within := func(d time.Duration) bool { return d != -1 && d < 90*day+4*time.Hour }
				if within(made) || within(used) || within(service) || used != -1 && used > made || service != -1 && service > made {
					t.Fatalf("made %v before the read, used %v before, with a service %v before: said unused\n%s", made, used, service, use.Sentence)
				}
			}
		}
	}
	if yes == 0 {
		t.Error("no role was said unused, so nothing was examined")
	}
}

// The Regions of aws-us-gov and aws-cn are two each, and a list of theirs is
// held to their names; what Regions any other partition has is not known. A
// list that names another partition's Region, or lacks one of its own, is not
// whole.
func TestAListOfAnotherPartitionsRegionsIsHeldToItsNames(t *testing.T) {
	const (
		west, east = "us-gov-west-1", "us-gov-east-1"
		gov, cn    = "aws-us-gov", "aws-cn"
		on         = "ENABLED_BY_DEFAULT"
	)
	for _, c := range []struct {
		partition string
		regions   []map[string]any
		why       string
	}{
		{gov, []map[string]any{region(west, on), region(east, on)}, ""},
		{gov, []map[string]any{region(west, on)}, "us-gov-east-1 is missing, a Region every account of partition aws-us-gov has"},
		{gov, []map[string]any{region(west, on), region(east, "DISABLED")}, "us-gov-east-1 is given as disabled, a Region every account of partition aws-us-gov has"},
		{gov, []map[string]any{region("us-east-1", on)}, "us-gov-east-1 and us-gov-west-1 are missing, Regions every account of partition aws-us-gov has; us-east-1 is listed, which is not a Region of this account's partition, aws-us-gov"},
		{gov, []map[string]any{region(west, on), region(east, on), region("us-gov-north-1", "DISABLED")}, "us-gov-north-1 is listed, which is not a Region of this account's partition, aws-us-gov"},
		{cn, []map[string]any{region("us-east-1", on)}, "cn-north-1 and cn-northwest-1 are missing, Regions every account of partition aws-cn has; us-east-1 is listed, which is not a Region of this account's partition, aws-cn"},
		{cn, []map[string]any{region("cn-north-1", on)}, "cn-northwest-1 is missing, a Region every account of partition aws-cn has"},
		{"aws-eusc", []map[string]any{region("us-east-1", on)}, "which Regions partition aws-eusc has is not known"},
		{"aws-iso", everyRegion(), "which Regions partition aws-iso has is not known"},
	} {
		in := map[string]string{gov: west, cn: "cn-north-1"}[c.partition]
		if in == "" {
			in = "eusc-de-east-1"
		}
		for _, used := range []map[string]any{{"LastUsedDate": "2026-05-01T00:00:00Z", "Region": in}, {}} {
			said := saidOfRole(t, bundleOf(t, inPartition(c.partition, withRegions(lastUsedOf(used, "2024-01-02T03:04:05Z"), c.regions...)), testRole{"deploy", githubTrust}), "deploy")
			name := fmt.Sprintf("%s, %v", c.partition, c.regions)
			if c.why != "" {
				isNotKnown(t, name, said, c.why)
			} else if said.use == nil || said.use.Unused90Days != "yes" {
				t.Errorf("%s: use %+v, want yes", name, said.use)
			}
		}
	}
}

// Each pair of facts that cannot both be true, and each that looks so and is
// not, of one role read at 2026-10-02T18:00:00Z and made at 2024-01-02 unless
// it says otherwise. A pair on the time of the read leaves no day counted
// from it, in the use or in the services.
func TestThePairsOfFactsThatCannotBothBeTrue(t *testing.T) {
	s3 := func(last, region string) []any { return []any{service("s3", "Amazon S3", last, region)} }
	used := func(last, region string) map[string]any {
		u := map[string]any{"LastUsedDate": last}
		if region != "" {
			u["Region"] = region
		}
		return u
	}
	made := func(created string, edit func(map[string]any)) func(map[string]any) {
		return func(b map[string]any) {
			edit(b)
			at(b, "pages", 0, "Roles", 0).(map[string]any)["CreateDate"] = created
		}
	}
	ended := func(at_ string, edit func(map[string]any)) func(map[string]any) {
		return func(b map[string]any) {
			edit(b)
			at(b, "pages", 0, "Roles", 0, "ServiceLastAccessedDetails").(map[string]any)["JobCompletionDate"] = at_
		}
	}
	// saying gives the role, or one listed after it, a reason
	saying := func(role int, member, why string, edit func(map[string]any)) func(map[string]any) {
		return func(b map[string]any) {
			edit(b)
			at(b, "pages", 0, "Roles", role).(map[string]any)[member] = why
		}
	}
	const lastUse, services = "last_use_not_read", "services_not_read"
	const failed = " with the error code ServiceFailure and the message no"
	const (
		both  = ", which cannot both be true"
		read  = "This bundle says it was read on 2026-10-02 at 18:00:00 UTC, and AWS "
		ghost = "The collector says that it did not read "
	)
	for _, c := range []struct {
		name, unused string
		says         string
		noDays       bool
		edit         func(map[string]any)
	}{
		// the time of the read
		{"a job ended a day and a second before the read", "not-known", read + "ended the last-accessed job of role deploy on 2026-10-01 at 17:59:59 UTC, more than a day before" + both, true,
			ended("2026-10-01T17:59:59Z", jobServices(s3("2026-01-02T00:00:00Z", "us-east-1"), used("2026-01-02T00:00:00Z", "us-east-1")))},
		{"a job ended a day before the read", "yes", unusedSaid, false, ended("2026-10-01T18:00:00Z", jobServices(s3("", ""), map[string]any{}))},
		{"a job ended a day after the read", "yes", unusedSaid, false, ended("2026-10-03T18:00:00Z", jobServices(s3("", ""), map[string]any{}))},
		{"a job ended a day and a second after the read", "not-known", read + "ended the last-accessed job of role deploy on 2026-10-03 at 18:00:01 UTC, more than a day after" + both, true,
			ended("2026-10-03T18:00:01Z", jobServices(s3("", ""), map[string]any{}))},
		{"a job ended centuries after the read", "not-known", "on 2400-01-01 at 00:00:00 UTC, more than a day after" + both, true, ended("2400-01-01T00:00:00Z", jobServices(s3("", ""), map[string]any{}))},
		{"a job ended before the read, and a use three days before", "not-known", "more than a day before", true,
			ended("2026-09-30T18:00:00Z", jobServices(s3("", ""), used("2026-09-29T18:00:00Z", "us-east-1")))},
		{"a use more than a day after the read", "not-known", read + "last recorded role deploy used on 2026-10-03 at 18:00:01 UTC, more than a day after" + both, true, lastUsedOf(used("2026-10-03T18:00:01Z", "us-east-1"), "2024-01-02T03:04:05Z")},
		{"a use an hour after the read", "no", "AWS last recorded this role used after this read began, in us-east-1", false, lastUsedOf(used("2026-10-02T19:00:00Z", "us-east-1"), "2024-01-02T03:04:05Z")},
		{"a service used more than a day after the read", "not-known", read + "recorded role deploy used with Amazon S3 (s3) on 2026-10-04 at 00:00:00 UTC, more than a day after" + both, true, jobServices(s3("2026-10-04T00:00:00Z", "us-east-1"), map[string]any{})},
		{"a service used an hour after the read", "no", "used with a service after this read began, so", false, jobServices(s3("2026-10-02T19:00:00Z", "us-east-1"), map[string]any{})},
		{"a role made more than a day after the read", "not-known", read + "made role deploy on 2026-10-04 at 00:00:00 UTC, more than a day after" + both, false, lastUsedOf(map[string]any{}, "2026-10-04T00:00:00Z")},
		{"a role made an hour after the read", "no", "since it was made, after this read began.", false, lastUsedOf(map[string]any{}, "2026-10-02T19:00:00Z")},
		{"a use 500 days before the read, which a job of the same day confirms", "yes", unusedSaid, false, jobServices(s3("", ""), used("2025-05-20T18:00:00Z", "us-east-1"))},

		// when the role was made
		{"a use a second before the role was made", "not-known", "AWS recorded this role used on 2026-01-02 at 00:00:00 UTC, before it was made, on 2026-01-02 at 00:00:01 UTC" + both, false,
			lastUsedOf(used("2026-01-02T00:00:00Z", "us-east-1"), "2026-01-02T00:00:01Z")},
		{"a use as the role was made", "yes", unusedSaid, false, lastUsedOf(used("2026-01-02T00:00:00Z", "us-east-1"), "2026-01-02T00:00:00Z")},
		{"a service used before the role was made, and another three days before the read", "not-known", "AWS recorded this role used with AWS Security Token Service (sts) on 2026-01-02 at 00:00:00 UTC, before it was made, on 2026-02-01 at 00:00:00 UTC" + both, false,
			made("2026-02-01T00:00:00Z", jobServices([]any{service("s3", "Amazon S3", "2026-09-29T18:00:00Z", "us-east-1"), service("sts", "AWS Security Token Service", "2026-01-02T00:00:00Z", "us-east-1")}, used("2026-09-29T18:00:00Z", "us-east-1")))},
		{"a job ended before the role was made", "not-known", "AWS ended this role's last-accessed job on 2026-10-02 at 18:00:09 UTC, before it was made, on 2026-10-02 at 18:00:10 UTC" + both, false,
			made("2026-10-02T18:00:10Z", jobServices(s3("", ""), map[string]any{}))},
		{"used long before, and made when is not known", "not-known", "When it was made is not known, so whether it went unused for 90 days is not known.", false, lastUsedOf(used("2026-01-02T00:00:00Z", "us-east-1"), "")},
		{"used long before, and made at no date", "not-known", "When it was made is not known", false, lastUsedOf(used("2026-01-02T00:00:00Z", "us-east-1"), "yesterday")},

		// the role's last use, and its services'
		{"a service used four hours and a second after the last use", "not-known",
			"AWS last recorded this role used on 2026-01-02 at 00:00:00 UTC, and recorded it used with Amazon S3 (s3) on 2026-01-02 at 04:00:01 UTC, later by more than the four hours AWS says a use usually takes to be recorded" + both, false,
			jobServices(s3("2026-01-02T04:00:01Z", "us-east-1"), used("2026-01-02T00:00:00Z", "us-east-1"))},
		{"a service used four hours after the last use", "yes", unusedSaid, false, jobServices(s3("2026-01-02T04:00:00Z", "us-east-1"), used("2026-01-02T00:00:00Z", "us-east-1"))},
		{"no use recorded, and a service used 234 days before", "not-known",
			"AWS recorded no use of this role in the 400 days before this read, and recorded it used with Amazon S3 (s3) on 2026-02-10 at 18:00:00 UTC, within them" + both, false, jobServices(s3("2026-02-10T18:00:00Z", "us-east-1"), map[string]any{})},
		{"no use recorded, and a service used 400 days before", "yes", unusedSaid, false, jobServices(s3("2025-08-28T18:00:00Z", "us-east-1"), map[string]any{})},
		{"no use recorded, and a service used 10 days before", "no", "used with a service 10 days before this read", false, jobServices(s3("2026-09-22T18:00:00Z", "us-east-1"), map[string]any{})},
		{"a use beside no service with a date", "yes", unusedSaid, false, jobServices(s3("", ""), used("2026-01-02T00:00:00Z", "us-east-1"))},
		{"a use beside no service at all", "yes", unusedSaid, false, jobServices([]any{}, used("2026-01-02T00:00:00Z", "us-east-1"))},

		// where a use was recorded
		{"a use in a Region of another partition", "not-known", "AWS recorded this role used in us-gov-west-1 on 2026-01-02 at 00:00:00 UTC, and us-gov-west-1 is not a Region of this account's partition, aws" + both, false,
			lastUsedOf(used("2026-01-02T00:00:00Z", "us-gov-west-1"), "2024-01-02T03:04:05Z")},
		{"a use in a Region disabled now that AWS does not track", "not-known", "AWS recorded this role used in ca-west-1 on 2026-01-02 at 00:00:00 UTC, and does not list that Region as tracking a role's use then" + both, false,
			lastUsedOf(used("2026-01-02T00:00:00Z", "ca-west-1"), "2024-01-02T03:04:05Z")},
		{"a service used in one", "not-known", "AWS recorded this role used with Amazon S3 (s3) in mx-central-1 on 2026-01-02 at 00:00:00 UTC, and does not list that Region", false,
			jobServices(s3("2026-01-02T00:00:00Z", "mx-central-1"), used("2026-01-02T00:00:00Z", "us-east-1"))},
		{"a use three days before in one", "no", "3 days before this read, in ca-west-1", false, lastUsedOf(used("2026-09-29T18:00:00Z", "ca-west-1"), "2024-01-02T03:04:05Z")},
		{"a use in a Region disabled now that AWS tracks", "yes", unusedSaid, false, lastUsedOf(used("2026-01-02T00:00:00Z", "eu-south-1"), "2024-01-02T03:04:05Z")},
		{"a use in no Region", "yes", unusedSaid, false, lastUsedOf(used("2026-01-02T00:00:00Z", ""), "2024-01-02T03:04:05Z")},

		// what the collector says it did not read
		{"no use recorded, and its last use said not read", "not-known", ghost + "this role's last use, and this bundle carries one" + both, false,
			saying(0, lastUse, "iam:GetRole answered no RoleLastUsed", lastUsedOf(map[string]any{}, "2024-01-02T03:04:05Z"))},
		{"a use, and another role answered", "not-known", ghost + "this role's last use", false,
			saying(0, lastUse, "iam:GetRole answered another role than the one listed", lastUsedOf(used("2026-01-02T00:00:00Z", "us-east-1"), "2024-01-02T03:04:05Z"))},
		{"a use three days before, and said not read", "not-known", ghost + "this role's last use", false,
			saying(0, lastUse, "iam:GetRole answered another role than the one listed", lastUsedOf(used("2026-09-29T18:00:00Z", "us-east-1"), "2024-01-02T03:04:05Z"))},
		{"its last use said not read for no reason", "not-known", ghost + "this role's last use", false, saying(0, lastUse, "", lastUsedOf(map[string]any{}, "2024-01-02T03:04:05Z"))},
		{"another role's last use said not read", "yes", unusedSaid, false,
			saying(1, lastUse, "IAM no longer held this role when iam:GetRole was asked of it", lastUsedOf(map[string]any{}, "2024-01-02T03:04:05Z"))},
		{"its services, and its job said to have failed", "not-known", ghost + "which services this role was used with, and this bundle carries them" + both, false,
			saying(0, services, "its last-accessed job failed"+failed, jobServices(s3("", ""), map[string]any{}))},
		{"its services, said not read for no reason", "not-known", ghost + "which services this role was used with", false, saying(0, services, "", jobServices(s3("", ""), map[string]any{}))},
		{"a job completed with an Error", "not-known", "This role's last-accessed job completed" + failed + both, false,
			saying(0, services, "its last-accessed job completed"+failed, lastUsedOf(map[string]any{}, "2024-01-02T03:04:05Z"))},
		{"a job completed at no time, and a use long before", "not-known", "This role's last-accessed job completed without the date it completed" + both, false,
			saying(0, services, "its last-accessed job completed without the date it completed", lastUsedOf(used("2026-01-02T00:00:00Z", "us-east-1"), "2024-01-02T03:04:05Z"))},
		{"a job completed with an Error, and a use three days before", "no", "3 days before this read", false,
			saying(0, services, "its last-accessed job completed"+failed, lastUsedOf(used("2026-09-29T18:00:00Z", "us-east-1"), "2024-01-02T03:04:05Z"))},
		{"a job that failed, and says so", "yes", "do not confirm that it went unused: its last-accessed job failed" + failed + ".", false,
			saying(0, services, "its last-accessed job failed"+failed, lastUsedOf(map[string]any{}, "2024-01-02T03:04:05Z"))},
		{"another role's job completed with an Error", "yes", unusedSaid, false,
			saying(1, services, "its last-accessed job completed"+failed, lastUsedOf(map[string]any{}, "2024-01-02T03:04:05Z"))},
		{"its services, and the role said to be gone", "not-known", ghost + "which services this role was used with", false,
			saying(0, services, "IAM no longer held this role when its last-accessed job was asked for", jobServices(s3("", ""), map[string]any{}))},
		{"its services, and the job said to be refused", "not-known", ghost + "which services this role was used with", false,
			saying(0, services, "AWS refused iam:GetServiceLastAccessedDetails with the code Throttling", jobServices(s3("", ""), map[string]any{}))},
	} {
		said := saidOfRole(t, bundleOf(t, inTrackedRegions(c.edit), testRole{"deploy", githubTrust}, testRole{"deploy-2", githubTrust}), "deploy")
		if c.unused == "not-known" {
			isNotKnown(t, c.name, said, c.says)
		} else if said.use == nil || said.use.Unused90Days != c.unused || !strings.Contains(said.use.Sentence, c.says) {
			t.Errorf("%s: use %+v, want %s and the sentence to say %q", c.name, said.use, c.unused, c.says)
		}
		if said.use == nil || !c.noDays {
			continue
		}
		if said.use.DaysBefore != nil || said.use.Status == "used" && strings.Contains(said.use.Sentence, "before this read") {
			t.Errorf("%s: days are counted from a read made when is not known: %+v", c.name, said.use)
		}
		if s := said.services; s != nil && (strings.Contains(s.Sentence, "before this read") || len(s.Used) > 0 && s.Used[0].DaysBefore != nil) {
			t.Errorf("%s: a service's days are counted from a read made when is not known: %+v", c.name, s)
		}
	}
}

// The time of the read and the list of Regions are the bundle's, so a fact of
// one role that contradicts either leaves no role of the bundle said unused;
// a fact that contradicts another of the same role leaves the others' answers
// as they are.
func TestAFactOfOneRoleCanUndoWhatIsSaidOfAnother(t *testing.T) {
	bundle := func(edit func(role map[string]any)) []byte {
		return fixtureWith(t, lastUsedCase, func(b map[string]any) { edit(at(b, "pages", 0, "Roles", 1).(map[string]any)) })
	}
	for _, c := range []struct {
		name string
		edit func(role map[string]any)
		why  string
	}{
		{"another role's job ended long before the read", func(role map[string]any) {
			role["ServiceLastAccessedDetails"].(map[string]any)["JobCompletionDate"] = "2026-09-21T12:00:09Z"
		}, "AWS ended the last-accessed job of role partner-reader on 2026-09-21 at 12:00:09 UTC, more than a day before"},
		{"another role made after the read", func(role map[string]any) { role["CreateDate"] = "2027-01-01T00:00:00Z" }, "made role partner-reader on 2027-01-01"},
		{"another role used in a Region the list lacks", func(role map[string]any) {
			role["RoleLastUsed"] = map[string]any{"LastUsedDate": "2026-12-18T09:30:00Z", "Region": "xy-north-1"}
		}, "The list of this account's Regions cannot be relied on: xy-north-1 is missing, a Region AWS recorded a use in"},
		{"another role used with services in Regions the list lacks", func(role map[string]any) {
			for i, name := range []string{"xy-north-2", "xy-north-1"} {
				role["ServiceLastAccessedDetails"].(map[string]any)["ServicesLastAccessed"].([]any)[i] = service("s"+strconv.Itoa(i), "A service", "2026-12-18T09:30:00Z", name)
			}
		}, "xy-north-1 and xy-north-2 are missing, Regions AWS recorded a use in"},
	} {
		isNotKnown(t, c.name, saidOfRole(t, bundle(c.edit), "deploy-legacy"), c.why)
	}
	// a Region the list lacks that AWS documents and recorded a use in is
	// named once, for the first
	for name, why := range map[string]string{
		"eu-west-1":    "The list of this account's Regions cannot be relied on: eu-west-1 is missing, a Region AWS enables by default and no account can disable, so whether",
		"eu-central-2": "The list of this account's Regions cannot be relied on: eu-central-2 is missing, a Region AWS lists for every account, enabled or not, so whether",
	} {
		isNotKnown(t, name, saidOfRole(t, fixtureWith(t, lastUsedCase, func(b map[string]any) {
			at(b, "pages", 0, "Roles", 1).(map[string]any)["RoleLastUsed"] = map[string]any{"LastUsedDate": "2026-12-18T09:30:00Z", "Region": name}
			b["regions"] = slices.DeleteFunc(b["regions"].([]any), func(r any) bool { return r.(map[string]any)["RegionName"] == name })
		}), "deploy-legacy"), why)
	}
	made := func(role map[string]any) { role["CreateDate"] = "2026-12-19T00:00:00Z" }
	isNotKnown(t, "used before it was made", saidOfRole(t, bundle(made), "partner-reader"), "before it was made")
	if said := saidOfRole(t, bundle(made), "deploy-legacy"); said.use == nil || said.use.Unused90Days != "yes" {
		t.Errorf("another role used before it was made: use %+v, want yes", said.use)
	}
}

// Two entries of a bundle that cannot both be of the account, a count the
// collector gives of what it did not read beside a bundle that lacks fewer,
// and a date that is none, each from case 17's bundle, whose deploy-legacy is
// unused as it stands.
func TestABundleThatContradictsItsListOfRolesSaysNoneOfThemUnused(t *testing.T) {
	const (
		both    = ", which cannot both be true"
		oneID   = "This bundle lists this role under no unique ID, or under another role's, and IAM gives each role its own" + both
		oneName = "This bundle lists another role under this role's name, and IAM gives no two roles of an account one name, whatever its case" + both
	)
	roles := func(b map[string]any) []any { return at(b, "pages", 0, "Roles").([]any) }
	// again lists a role named name once more, on the path /ci/, made the day
	// before the read
	again := func(name string) func(b map[string]any) {
		return func(b map[string]any) {
			page := at(b, "pages", 0).(map[string]any)
			page["Roles"] = append(roles(b), map[string]any{
				"Path": "/ci/", "RoleName": name, "RoleId": "AROAEXAMPLEOTHER", "Arn": "arn:aws:iam::123456789012:role/ci/" + name,
				"CreateDate": "2026-12-20T00:00:00Z", "AssumeRolePolicyDocument": githubTrust, "RoleLastUsed": map[string]any{},
			})
		}
	}
	// without batch, the one role whose last use and services case 17 lacks
	refusing := func(calls ...string) func(b map[string]any) {
		return func(b map[string]any) {
			at(b, "pages", 0).(map[string]any)["Roles"] = roles(b)[:3]
			for _, call := range calls {
				b["refused"] = append(b["refused"].([]any), map[string]any{"call": call, "code": "Throttling", "message": "Rate exceeded"})
			}
		}
	}
	unserved := func(b map[string]any) { delete(roles(b)[2].(map[string]any), "ServiceLastAccessedDetails") }
	for _, c := range []struct {
		name, why string
		edit      func(b map[string]any)
	}{
		{"another role under its ID", oneID, func(b map[string]any) {
			roles(b)[1].(map[string]any)["RoleId"] = roles(b)[0].(map[string]any)["RoleId"]
		}},
		{"no ID listed for it", oneID, func(b map[string]any) { delete(roles(b)[0].(map[string]any), "RoleId") }},
		{"an empty ID listed for it", oneID, func(b map[string]any) { roles(b)[0].(map[string]any)["RoleId"] = "" }},
		{"no ID listed for two others", "", func(b map[string]any) {
			delete(roles(b)[1].(map[string]any), "RoleId")
			delete(roles(b)[2].(map[string]any), "RoleId")
		}},
		{"another role under its name", oneName, again("deploy-legacy")},
		{"another role under its name in another case", oneName, again("Deploy-LEGACY")},
		{"another role under another name", "", again("deploy-legacy-2")},
		{"GetRole refused, and a last use of every role", "The collector says that it did not read the last use of at least 1 of the roles, and this bundle lacks that of 0" + both, refusing("iam:GetRole")},
		{"the jobs refused, and services of every role", "The collector says that it did not read which services at least 1 of the roles were used with, and this bundle lacks those of 0" + both, refusing("iam:GenerateServiceLastAccessedDetails")},
		{"both calls of a job refused, and services of all but one", "which services at least 2 of the roles were used with, and this bundle lacks those of 1" + both, func(b map[string]any) {
			refusing("iam:GenerateServiceLastAccessedDetails", "iam:GetServiceLastAccessedDetails")(b)
			unserved(b)
		}},
		{"one call of a job refused, and services of all but one", "", func(b map[string]any) { refusing("iam:GetServiceLastAccessedDetails")(b); unserved(b) }},
		{"made at the zero time, as a role listed with no date is written", "when it was made is not known", func(b map[string]any) {
			roles(b)[0].(map[string]any)["CreateDate"] = "0001-01-01T00:00:00Z"
		}},
	} {
		said := saidOfRole(t, fixtureWith(t, lastUsedCase, c.edit), "deploy-legacy")
		if c.why != "" {
			isNotKnown(t, c.name, said, c.why)
		} else if said.use == nil || said.use.Unused90Days != "yes" {
			t.Errorf("%s: use %+v, want yes", c.name, said.use)
		}
	}
}

// The bundle's time can be the clock of the machine the collector ran on, and
// a job AWS ended before it shows that clock ahead of AWS's: the days are then
// counted from the earliest such end, for every role, so that no use AWS's
// time puts within the 90 days is said to be older.
func TestTheDaysAreCountedFromAWSsTimeWhereTheBundlesIsAhead(t *testing.T) {
	const ahead = " AWS ended a last-accessed job of this read on 2026-10-01 at 19:00:00 UTC, before the time this bundle says it was read, so days are counted from then."
	// the clock puts the 90 days' start at 2026-07-04 14:00, and AWS's time
	// at 2026-07-03 15:00
	within, before := "2026-07-04T02:00:00Z", "2026-07-03T15:00:00Z"
	details := func(ended string, services ...any) map[string]any {
		return map[string]any{"JobCompletionDate": ended, "ServicesLastAccessed": append([]any{}, services...)}
	}
	for _, c := range []struct {
		name, ended, otherEnded string
		role                    map[string]any
		unused, says            string
		days                    int
	}{
		{"used within the 90 days by AWS's time", "2026-10-01T19:00:00Z", "2026-10-02T18:00:09Z", map[string]any{"RoleLastUsed": map[string]any{"LastUsedDate": within}}, "no", "used 89 days before this read", 89},
		{"by the time of another role's job", "2026-10-02T18:00:09Z", "2026-10-01T19:00:00Z", map[string]any{"RoleLastUsed": map[string]any{"LastUsedDate": within}}, "no", "used 89 days before this read", 89},
		{"by jobs that ended after the read began", "2026-10-02T18:00:09Z", "2026-10-02T18:00:19Z", map[string]any{"RoleLastUsed": map[string]any{"LastUsedDate": within}}, "yes", " This bundle says it was read on 2026-10-02 at 18:00:00 UTC. ", 90},
		{"used before the 90 days by AWS's time", "2026-10-01T19:00:00Z", "2026-10-02T18:00:09Z", map[string]any{"RoleLastUsed": map[string]any{"LastUsedDate": before}}, "yes", " This bundle says it was read on 2026-10-02 at 18:00:00 UTC." + ahead, 90},
		{"used with a service within them", "2026-10-01T19:00:00Z", "2026-10-02T18:00:09Z",
			map[string]any{"RoleLastUsed": map[string]any{}, "ServiceLastAccessedDetails": details("2026-10-01T19:00:00Z", service("s3", "Amazon S3", within, ""))}, "no", "used with a service 89 days before this read", -1},
		{"made within them", "2026-10-01T19:00:00Z", "2026-10-02T18:00:09Z", map[string]any{"RoleLastUsed": map[string]any{}, "CreateDate": within}, "no", "since it was made, 89 days before this read", -1},
		{"used after the job ended, and before the clock's time", "2026-10-01T19:00:00Z", "2026-10-02T18:00:09Z", map[string]any{"RoleLastUsed": map[string]any{"LastUsedDate": "2026-10-02T10:00:00Z"}}, "no", "used after this read began", 0},
	} {
		said := saidOfRole(t, bundleOf(t, inTrackedRegions(func(b map[string]any) {
			for p, ended := range []string{c.ended, c.otherEnded} {
				r := at(b, "pages", 0, "Roles", p).(map[string]any)
				r["CreateDate"], r["ServiceLastAccessedDetails"] = "2024-01-02T03:04:05Z", details(ended)
				if p == 0 {
					for member, value := range c.role {
						r[member] = value
					}
				}
			}
		}), testRole{"deploy", githubTrust}, testRole{"other", githubTrust}), "deploy")
		if said.use == nil || said.use.Unused90Days != c.unused || !strings.Contains(said.use.Sentence, c.says) {
			t.Errorf("%s: use %+v, want %s and the sentence to say %q", c.name, said.use, c.unused, c.says)
			continue
		}
		// every sentence that counts days says from when
		counts := c.ended != "2026-10-02T18:00:09Z" || c.otherEnded != "2026-10-02T18:00:19Z"
		if strings.Contains(said.use.Sentence, ahead) != counts || said.services != nil && len(said.services.Used) > 0 && !strings.HasSuffix(said.services.Sentence, ahead) {
			t.Errorf("%s: whether each sentence says from when it counts, want %t: %+v, services %+v", c.name, counts, said.use, said.services)
		}
		if days := said.use.DaysBefore; c.days >= 0 && (days == nil || *days != c.days) {
			t.Errorf("%s: days %v, want %d", c.name, days, c.days)
		}
		if s := said.services; s != nil && len(s.Used) > 0 && (s.Used[0].DaysBefore == nil || *s.Used[0].DaysBefore != 89) {
			t.Errorf("%s: its service's days %v, want 89", c.name, s.Used[0].DaysBefore)
		}
	}
}

// A bundle no last-accessed job of which ended shows no time to be AWS's: it
// says when it was read, and not whose clock said so. One ahead of AWS's
// makes a role used 65 days before look unused for 90, so no role is said
// unused, nor its trust offered for removal, and the sentence says why. An
// answer of no stays: behind AWS's, a clock can make a use before the 90
// days look to be within them, which the sentence says it may.
func TestWithNoJobThatShowsAWSsTimeNoRoleIsSaidUnused(t *testing.T) {
	const (
		clock   = " No last-accessed job in this bundle shows AWS's own time, so days are counted from the time this bundle says it was read, which may be wrong."
		unknown = ". Whether it went unused for 90 days is not known." + clock
	)
	last := func(date string) map[string]any { return map[string]any{"LastUsedDate": date, "Region": "us-east-1"} }
	for _, c := range []struct {
		name, made, unused, ends string
		used                     map[string]any
	}{
		{"used 65 days before AWS's time, 30 days behind the clock's", "2024-01-02T03:04:05Z", "not-known", "AWS last recorded this role used 95 days before this read, in us-east-1" + unknown, last("2026-06-29T12:00:00Z")},
		{"no use recorded", "2024-01-02T03:04:05Z", "not-known", "up to 400 days before this read" + unknown, map[string]any{}},
		{"used 400 days and a day before", "2024-01-02T03:04:05Z", "not-known", "401 days before this read, in us-east-1" + unknown, last("2025-08-27T18:00:00Z")},
		{"used a second before those", "2024-01-02T03:04:05Z", "not-known", "last recorded role deploy used on 2025-08-27 at 17:59:59 UTC, longer before than the 400 days AWS reports a role's last use for, which cannot both be true, " +
			"so when this read was made is not known, and whether the role went unused for 90 days is not known.", last("2025-08-27T17:59:59Z")},
		{"used three days before", "2024-01-02T03:04:05Z", "no", "3 days before this read, in us-east-1." + clock, last("2026-09-29T09:30:05Z")},
		{"made ten days before", "2026-09-22T18:00:00Z", "no", "since it was made, 10 days before this read." + clock, map[string]any{}},
	} {
		bundle := bundleOf(t, func(b map[string]any) {
			inTrackedRegions(lastUsedOf(c.used, c.made))(b)
			at(b, "pages", 0).(map[string]any)["Roles"] = at(b, "pages", 0, "Roles").([]any)[:1]
		}, testRole{"deploy", githubTrust})
		said := saidOfRole(t, bundle, "deploy")
		if said.use == nil || said.use.Unused90Days != c.unused || said.removal != nil || !allAre(said.used, "not-known") || !strings.HasSuffix(said.use.Sentence, c.ends) {
			t.Errorf("%s: use %+v, removal %+v, findings' used %v, want %s and the sentence to end\n%s", c.name, said.use, said.removal, said.used, c.unused, c.ends)
		}
	}
}

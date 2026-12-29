package report

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// Every reason the collector can give for a role's last use, or its services,
// not being read, as it writes them (internal/collect/aws/reasons_test.go), is
// the reason the findings give for that role and for no other. No role whose
// last use was not read is said used or unused; one whose job contradicts
// itself is never said unused, and its sentence names what cannot be true and
// nothing its job said beside; one whose services alone were not read says so,
// and why, beside any yes; and no limit says anything of it.
func TestEveryReasonTheCollectorWritesIsSaidOfItsRoleAlone(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/last-use/not-read.json")
	if err != nil {
		t.Fatal(err)
	}
	var runs []struct {
		Name   string         `json:"name"`
		Bundle map[string]any `json:"bundle"`
	}
	if err := json.Unmarshal(raw, &runs); err != nil || len(runs) != 9 {
		t.Fatalf("%d runs, %v", len(runs), err)
	}
	reasons, contradicted, open, used := map[string]bool{}, 0, 0, 0
	for _, run := range runs {
		withRegions(nil, everyRegion()...)(run.Bundle)
		bundle, err := json.Marshal(run.Bundle)
		if err != nil {
			t.Fatal(err)
		}
		written := Findings(bundle, nil, "cloudarq test")
		var f struct {
			Limits []string                     `json:"limits"`
			Error  string                       `json:"error"`
			Roles  []map[string]json.RawMessage `json:"roles"`
		}
		if err := json.Unmarshal(written, &f); err != nil || f.Error != "" {
			t.Fatalf("%s: %v %s", run.Name, err, f.Error)
		}
		if len(f.Limits) != 0 || bytes.Contains(written, []byte("alice")) {
			t.Errorf("%s: limits %q, or a person named", run.Name, f.Limits)
		}
		text := func(role map[string]json.RawMessage, member string) string {
			var s string
			if role[member] != nil {
				if err := json.Unmarshal(role[member], &s); err != nil {
					t.Fatalf("%s: %s is %s", run.Name, member, role[member])
				}
			}
			return s
		}
		for i, one := range at(run.Bundle, "pages", 0, "Roles").([]any) {
			role, name := one.(map[string]any), one.(map[string]any)["RoleName"].(string)
			if name == timekeeper {
				continue
			}
			lastUse, _ := role["last_use_not_read"].(string)
			services, _ := role["services_not_read"].(string)
			reasons[lastUse], reasons[services] = true, true
			said := f.Roles[i]
			if got := text(said, "last_use_not_read"); got != lastUse {
				t.Errorf("%s: role %s says of its last use %q, want %q", run.Name, name, got, lastUse)
			}
			if got := text(said, "services_not_read"); got != services {
				t.Errorf("%s: role %s says of its services %q, want %q", run.Name, name, got, services)
			}
			if (said["use"] == nil) != (lastUse != "") || (said["services"] == nil) != (services != "") {
				t.Errorf("%s: role %s says both what was read and that it was not, or neither: use %s, services %s", run.Name, name, said["use"], said["services"])
				continue
			}
			var use struct {
				Unused   string `json:"unused_90_days"`
				Sentence string `json:"sentence"`
			}
			if said["use"] == nil {
				if used := string(said["answer"]); said["removal"] != nil || strings.Contains(used, `"used":"no"`) || strings.Contains(used, `"used":"not-known"`) {
					t.Errorf("%s: role %s, whose last use was not read, says of it more than that: removal %s, answer %s", run.Name, name, said["removal"], used)
				}
				continue
			}
			if err := json.Unmarshal(said["use"], &use); err != nil {
				t.Fatal(err)
			}
			switch became, contradicts := strings.CutPrefix(services, "its last-accessed job completed "); {
			case services == "":
				if use.Unused != "yes" || strings.Contains(use.Sentence, "Which services") {
					t.Errorf("%s: role %s, read whole: %+v", run.Name, name, use)
				}
			case strings.HasPrefix(name, "used-both"):
				used++
				if use.Unused != "no" || said["removal"] != nil || !strings.HasSuffix(services, "recorded it used later than iam:GetRole answered") {
					t.Errorf("%s: role %s, whose services say %q: %+v, removal %s", run.Name, name, services, use, said["removal"])
				}
			case contradicts:
				contradicted++
				became = strings.TrimSuffix(strings.TrimSuffix(became, " and recorded it used later than iam:GetRole answered"), ",")
				if use.Unused != "not-known" || said["removal"] != nil || !strings.Contains(use.Sentence, "This role's last-accessed job completed "+became+", which cannot both be true") {
					t.Errorf("%s: role %s, whose job completed %s: %+v, removal %s", run.Name, name, became, use, said["removal"])
				}
			default:
				open++
				if !strings.Contains(use.Sentence, "Which services this role was used with was not read, so they do not confirm that it went unused: "+services+".") {
					t.Errorf("%s: role %s, whose services say %q: %+v", run.Name, name, services, use)
				}
				if gone := strings.HasPrefix(services, "IAM no longer held this role"); gone != (said["removal"] == nil) {
					t.Errorf("%s: role %s says %q and carries the removal %s", run.Name, name, services, said["removal"])
				}
			}
		}
	}
	if len(reasons) < 50 || contradicted < 15 || open < 15 || used != 2 {
		t.Errorf("%d reasons were read, %d of a job that contradicts itself, %d beside a last use and %d beside one within the 90 days, so the file is not the one the collector writes", len(reasons), contradicted, open, used)
	}
}

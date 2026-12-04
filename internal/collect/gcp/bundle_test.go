package gcp

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// wholeBundle is a bundle every status of which is read, with one of
// everything that has a status of its own.
func wholeBundle() Bundle {
	read := Policy{Status: StatusRead, Policy: json.RawMessage(`{"bindings":[]}`)}
	return Bundle{
		Format: Format, Provider: Provider,
		Project:     Project{Status: StatusRead, ID: "acme-prod", Number: "123456789012", Parent: "organizations/111"},
		CollectedAt: time.Date(2026, 10, 9, 12, 0, 0, 0, time.UTC), Collector: "cloudarq-collect test",
		Ancestors: Ancestors{Status: StatusRead, Items: []Ancestor{{Name: "organizations/111", Policy: read}}},
		Policy:    read,
		Pools: Pools{Status: StatusRead, Items: []Pool{{Name: json.RawMessage(`"projects/123456789012/locations/global/workloadIdentityPools/github"`),
			Providers: Providers{Status: StatusRead, Items: []json.RawMessage{}}}}},
		ServiceAccounts: ServiceAccounts{Status: StatusRead, Items: []ServiceAccount{{Name: "projects/acme-prod/serviceAccounts/deploy@acme-prod.iam.gserviceaccount.com",
			Email: "deploy@acme-prod.iam.gserviceaccount.com", UniqueID: "100000000000000000001", Policy: read}}},
		Roles:   Roles{Status: StatusRead, Items: []Role{}},
		Assets:  Assets{Status: StatusRead, Items: []json.RawMessage{}},
		Refused: []Refused{},
		Limits:  []string{},
		People:  []Replaced{{Policy: "the allow policy of projects/acme-prod", Removed: 1}},
	}
}

// TestAReadIsWholeOnlyWhenEveryStatusIsRead: each status the bundle holds,
// set to anything but read, makes the read partial, and so does a refusal
// and every line in limits, whatever it says; members written (removed),
// which are counted in people and not in limits, do not.
func TestAReadIsWholeOnlyWhenEveryStatusIsRead(t *testing.T) {
	if wholeBundle().Partial() {
		t.Fatal("a bundle whose every status is read, with members written (removed) and no limit, is partial")
	}
	for name, spoil := range map[string]func(*Bundle){
		"project":                  func(b *Bundle) { b.Project.Status = StatusRefused },
		"ancestors":                func(b *Bundle) { b.Ancestors.Status = StatusPartial },
		"an ancestor's policy":     func(b *Bundle) { b.Ancestors.Items[0].Policy.Status = StatusRefused },
		"the project's policy":     func(b *Bundle) { b.Policy.Status = StatusRefused },
		"pools":                    func(b *Bundle) { b.Pools.Status = StatusPartial },
		"a pool's providers":       func(b *Bundle) { b.Pools.Items[0].Providers.Status = StatusRefused },
		"service accounts":         func(b *Bundle) { b.ServiceAccounts.Status = StatusRefused },
		"a service account policy": func(b *Bundle) { b.ServiceAccounts.Items[0].Policy.Status = StatusRefused },
		"roles":                    func(b *Bundle) { b.Roles.Status = StatusPartial },
		"assets":                   func(b *Bundle) { b.Assets.Status = StatusRefused },
		"a refusal": func(b *Bundle) {
			b.Refused = append(b.Refused, Refused{Call: "GET iam.googleapis.com/v1/roles/{role}", On: "roles/owner", Code: 403})
		},
		"a limit whose status is read": func(b *Bundle) { b.Limits = append(b.Limits, assetsReach) },
		"a limit counting people": func(b *Bundle) {
			b.Limits = append(b.Limits, "1 member of the allow policy of projects/acme-prod could name a person and is written (removed)")
		},
	} {
		b := wholeBundle()
		spoil(&b)
		if !b.Partial() {
			t.Errorf("%s not read whole leaves the read whole", name)
		}
	}
}

// TestEncodeWritesListsAndPoliciesAsTheyStand: lists are never null, a
// policy not read is null, nothing is HTML-escaped, and the bundle ends
// with one line break.
func TestEncodeWritesListsAndPoliciesAsTheyStand(t *testing.T) {
	b := wholeBundle()
	b.Policy = Policy{Status: StatusRefused}
	b.Ancestors.Items[0].Policy.Policy = json.RawMessage(`{"bindings":[{"role":"roles/viewer","condition":{"expression":"a < b && c > d"}}]}`)
	var out bytes.Buffer
	if err := b.Encode(&out); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"\"policy\": {\n    \"status\": \"refused\",\n    \"policy\": null\n  },",
		`"expression": "a < b && c > d"`,
		`"items": []`,
		`"refused": []`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the bundle lacks %+q:\n%s", want, text)
		}
	}
	if !strings.HasSuffix(text, "}\n") || strings.HasSuffix(text, "\n\n") {
		t.Errorf("the bundle does not end with one line break: %+q", text[len(text)-5:])
	}
	if strings.Count(text, "null") != 1 {
		t.Errorf("a list or a member other than the policy not read is null:\n%s", text)
	}
	var again bytes.Buffer
	if err := b.Encode(&again); err != nil || again.String() != text {
		t.Errorf("the same bundle encodes to other bytes (%v)", err)
	}
}

// TestAPoolKeepsWhatGoogleWroteAndOmitsWhatItDidNot: a member Google did
// not write is absent, never written empty or false.
func TestAPoolKeepsWhatGoogleWroteAndOmitsWhatItDidNot(t *testing.T) {
	pool := Pool{Name: json.RawMessage(`"projects/1/locations/global/workloadIdentityPools/p"`), Disabled: json.RawMessage(`true`),
		Providers: Providers{Status: StatusRead, Items: []json.RawMessage{}}}
	text, err := json.Marshal(pool)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"name":"projects/1/locations/global/workloadIdentityPools/p","disabled":true,"providers":{"status":"read","items":[]}}`; string(text) != want {
		t.Errorf("a pool reads\n%s\nwant\n%s", text, want)
	}
}

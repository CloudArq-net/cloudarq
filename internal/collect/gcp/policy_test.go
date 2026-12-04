package gcp

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

const (
	poolMember   = "principalSet://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/github/*"
	escapedPool  = `"principal://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/github/subject/repo:acme/infra:ref:refs/heads/main"`
	plantedUser  = "jane.quill@contoso.example"
	plantedGroup = "quill-family@contoso.example"
)

// googlePolicy is an allow policy as getIamPolicy answers one at version
// 3, people in every member that can hold one: a binding's members, an
// exempted member of an audit config, and a condition's title and
// description.
const googlePolicy = `{
  "version": 3,
  "etag": "BwYRz0m4XsE=",
  "bindings": [
    {
      "role": "roles/iam.workloadIdentityUser",
      "members": [
        "user:` + plantedUser + `",
        "` + poolMember + `",
        ` + escapedPool + `,
        "user:` + plantedUser + `",
        "serviceAccount:deploy@acme-prod.iam.gserviceaccount.com"
      ],
      "condition": {
        "title": "set by ` + plantedUser + `",
        "description": "asked for by Jane Quill",
        "expression": "request.time < timestamp('2027-01-01T00:00:00Z') && 1 < 2"
      }
    },
    {
      "role": "roles/viewer",
      "members": ["group:` + plantedGroup + `", "domain:contoso.example", "allUsers"]
    }
  ],
  "auditConfigs": [
    {"service": "allServices", "auditLogConfigs": [{"logType": "DATA_READ", "exemptedMembers": ["user:` + plantedUser + `"]}]}
  ]
}`

// TestAPolicyKeepsEveryByteTheEngineReadsAndNoPerson: version, roles,
// members in their order, duplicates included, and a condition's expression
// stand as Google wrote them, escapes and all; every person is gone, and
// the count says how many members were written (removed).
func TestAPolicyKeepsEveryByteTheEngineReadsAndNoPerson(t *testing.T) {
	kept, removed, err := keptPolicy([]byte(googlePolicy))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"version":3,"bindings":[{"role":"roles/iam.workloadIdentityUser","members":["user:(removed)","` + poolMember + `",` + escapedPool +
		`,"user:(removed)","serviceAccount:deploy@acme-prod.iam.gserviceaccount.com"],"condition":{"expression":"request.time < timestamp('2027-01-01T00:00:00Z') && 1 < 2"}},` +
		`{"role":"roles/viewer","members":["group:(removed)","domain:contoso.example","allUsers"]}]}`
	if string(kept) != want {
		t.Errorf("kept\n%s\nwant\n%s", kept, want)
	}
	if removed != 3 {
		t.Errorf("%d members counted as written (removed), want 3", removed)
	}
	for _, never := range []string{plantedUser, plantedGroup, "Jane", "Quill", "etag", "auditConfigs", "exemptedMembers", "title", "description"} {
		if bytes.Contains(kept, []byte(never)) {
			t.Errorf("the policy kept holds %+q", never)
		}
	}
}

// TestAMemberWrittenTwiceIsKeptTwice: the walk never decodes a policy into
// a map, so a member Google wrote twice reaches the engine twice, and the
// engine, not the collector, says what it makes of it.
func TestAMemberWrittenTwiceIsKeptTwice(t *testing.T) {
	policy := `{"bindings":[{"role":"roles/a","members":["user:x@y.example"]}],"bindings":[{"role":"roles/b","role":"roles/c","members":["` + poolMember + `"]}]}`
	kept, removed, err := keptPolicy([]byte(policy))
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"bindings":[{"role":"roles/a","members":["user:(removed)"]}],"bindings":[{"role":"roles/b","role":"roles/c","members":["` + poolMember + `"]}]}`; string(kept) != want || removed != 1 {
		t.Errorf("kept %s, %d removed", kept, removed)
	}
}

// TestAPolicyInAnotherShapeIsNotKept: a member Google does not document, a
// documented one in another case or spelling, or of another type, could
// hold people where the walk does not look or bindings where the engine
// would not, so the policy is not kept at all.
func TestAPolicyInAnotherShapeIsNotKept(t *testing.T) {
	for _, policy := range []string{
		`[]`,
		`"policy"`,
		`{"Bindings":[]}`,
		`{"audit_configs":[]}`,
		`{"bindings":[],"owner":"jane"}`,
		`{"bindings":{}}`,
		`{"bindings":[[]]}`,
		`{"bindings":[{"role":"roles/a","members":[{"user":"jane"}]}]}`,
		`{"bindings":[{"role":"roles/a","members":[7]}]}`,
		`{"bindings":[{"role":"roles/a","members":["user:a@b.example"],"note":"jane"}]}`,
		`{"bindings":[{"role":{"name":"roles/a"}}]}`,
		`{"bindings":[{"role":"roles/a","condition":{"expression":"true","author":"jane"}}]}`,
		`{"bindings":[{"role":"roles/a","condition":"true"}]}`,
		`{"bindings":[{"role":"roles/a","condition":{"expression":7}}]}`,
		`{"version":"3"}`,
		`{"bindings":[]} {}`,
		`{"bindings":[]`,
	} {
		if kept, _, err := keptPolicy([]byte(policy)); err == nil {
			t.Errorf("%s was kept as %s", policy, kept)
		}
	}
	for _, policy := range []string{`{}`, `{"etag":"BwY="}`, `{"version":1,"bindings":null}`, `{"bindings":[{"role":null,"members":null,"condition":null}]}`} {
		if _, _, err := keptPolicy([]byte(policy)); err != nil {
			t.Errorf("%s was not kept: %v", policy, err)
		}
	}
}

// TestASearchResultKeepsItsPlaceAndItsPolicyAsAnyPolicy: a result of Cloud
// Asset's search keeps what names the resource, and its policy is kept as
// every policy is; its explanation is not kept.
func TestASearchResultKeepsItsPlaceAndItsPolicyAsAnyPolicy(t *testing.T) {
	result := `{"resource":"//storage.googleapis.com/acme-artifacts","assetType":"storage.googleapis.com/Bucket","project":"projects/123456789012",` +
		`"folders":["folders/222"],"organization":"organizations/111","explanation":{"matchedPermissions":{}},` +
		`"policy":{"bindings":[{"role":"roles/storage.objectViewer","members":["` + poolMember + `","user:` + plantedUser + `"]}],"etag":"BwY="}}`
	kept, removed, err := keptResult([]byte(result))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"resource":"//storage.googleapis.com/acme-artifacts","assetType":"storage.googleapis.com/Bucket","project":"projects/123456789012",` +
		`"folders":["folders/222"],"organization":"organizations/111",` +
		`"policy":{"bindings":[{"role":"roles/storage.objectViewer","members":["` + poolMember + `","user:(removed)"]}]}}`
	if string(kept) != want || removed != 1 {
		t.Errorf("kept\n%s\nwant\n%s\n%d removed", kept, want, removed)
	}
	for _, odd := range []string{`{"resource":"r","owner":"jane"}`, `{"resource":7}`, `{"folders":[7]}`, `{"policy":{"Bindings":[]}}`, `{"Policy":{}}`} {
		if kept, _, err := keptResult([]byte(odd)); err == nil {
			t.Errorf("%s was kept as %s", odd, kept)
		}
	}
}

// TestAPolicyKeptIsOneTheEngineReadsTheSame: what keptPolicy writes is
// valid JSON, and kept again is itself.
func TestAPolicyKeptIsOneTheEngineReadsTheSame(t *testing.T) {
	kept, _, err := keptPolicy([]byte(googlePolicy))
	if err != nil || !json.Valid(kept) {
		t.Fatalf("kept %s (%v)", kept, err)
	}
	again, removed, err := keptPolicy(kept)
	if err != nil || !bytes.Equal(again, kept) || removed != 0 {
		t.Errorf("kept again reads %s, %d removed (%v)", again, removed, err)
	}
	if !strings.Contains(string(kept), escapedPool) {
		t.Error("an escaped pool member is not kept as Google wrote it")
	}
}

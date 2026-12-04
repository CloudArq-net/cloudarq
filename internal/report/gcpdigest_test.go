//go:build !tinygo

package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// doorDigests are the door_sha256 of every door of a bundle's findings, by
// the door's kind and its unique ID or name, each checked to be a hex
// sha256 and the last member of its door.
func doorDigests(t *testing.T, raw []byte) map[string]string {
	t.Helper()
	findings := GCPFindings(raw, []byte("github:acme\n"), "e")
	var f struct {
		BundleSHA256 string `json:"bundle_sha256"`
		Doors        []json.RawMessage
	}
	if err := json.Unmarshal(findings, &f); err != nil {
		t.Fatalf("%v\n%s", err, findings)
	}
	if f.BundleSHA256 == "" {
		t.Fatalf("the findings are refused:\n%s", findings)
	}
	hex := regexp.MustCompile(`^[0-9a-f]{64}$`)
	out := map[string]string{}
	for i, raw := range f.Doors {
		var d struct {
			Door, UniqueID, Name string
			Digest               *string `json:"door_sha256"`
		}
		if err := json.Unmarshal(raw, &d); err != nil {
			t.Fatal(err)
		}
		if d.Digest == nil {
			t.Errorf("door %d writes no door_sha256: %.200s", i, raw)
			continue
		}
		if !hex.MatchString(*d.Digest) {
			t.Errorf("door %d's door_sha256 is %q, which is not a hex sha256", i, *d.Digest)
		}
		if keys := memberNames(t, raw); keys[len(keys)-1] != "door_sha256" {
			t.Errorf("door %d's members are %v, and door_sha256 is the last", i, keys)
		}
		out[d.Door+" "+d.UniqueID+d.Name] = *d.Digest
	}
	return out
}

// memberNames are the names of an object's members, in its order.
func memberNames(t *testing.T, raw []byte) []string {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if _, err := decoder.Token(); err != nil {
		t.Fatal(err)
	}
	var out []string
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, key.(string))
		var skip json.RawMessage
		if err := decoder.Decode(&skip); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

// reversed is v with every list's items in the other order, at every
// depth.
func reversed(v any) any {
	switch x := v.(type) {
	case map[string]any:
		for k, item := range x {
			x[k] = reversed(item)
		}
	case []any:
		slices.Reverse(x)
		for i, item := range x {
			x[i] = reversed(item)
		}
	}
	return v
}

// writtenOtherwise writes v as JSON with every object's members in the
// other order of their names, a tab and a newline between tokens, and
// every slash in a string escaped, which the same document spelt
// otherwise is.
func writtenOtherwise(t *testing.T, b *bytes.Buffer, v any) {
	t.Helper()
	switch x := v.(type) {
	case map[string]any:
		names := slices.Sorted(func(yield func(string) bool) {
			for k := range x {
				if !yield(k) {
					return
				}
			}
		})
		slices.Reverse(names)
		b.WriteString("{\n\t")
		for i, k := range names {
			if i > 0 {
				b.WriteString(" ,\n\t")
			}
			name, _ := json.Marshal(k)
			b.Write(name)
			b.WriteString(" :\t")
			writtenOtherwise(t, b, x[k])
		}
		b.WriteString("\n}")
	case []any:
		b.WriteString("[ ")
		for i, item := range x {
			if i > 0 {
				b.WriteString("\t,\n")
			}
			writtenOtherwise(t, b, item)
		}
		b.WriteString(" ]")
	case string:
		s, err := json.Marshal(x)
		if err != nil {
			t.Fatal(err)
		}
		b.WriteString(strings.ReplaceAll(string(s), "/", `\/`))
	default:
		s, err := json.Marshal(x)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(s)
	}
}

// A door's digest is of its facts, not of how the bundle writes them: two
// reads of a project, at another time, with every list in the other order,
// bindings, members, providers, pools, folders and the organisation,
// roles and their permissions, every object's members in the other order,
// other whitespace and other escapes, give every door of every case of the
// corpus the digest it had, while bundle_sha256 moves.
func TestADoorsDigestIsOfItsFactsNotTheirOrder(t *testing.T) {
	doors := 0
	for name, raw := range gcpCorpus(t) {
		var b map[string]any
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		if err := decoder.Decode(&b); err != nil {
			t.Fatal(err)
		}
		reversed(b)
		b["collected_at"] = "2026-11-25T09:30:00Z"
		var other bytes.Buffer
		writtenOtherwise(t, &other, b)
		if bytes.Equal(bundleDigestOf(t, raw), bundleDigestOf(t, other.Bytes())) {
			t.Fatalf("%s: the bundle written otherwise has the bundle_sha256 it had", name)
		}
		was, now := doorDigests(t, raw), doorDigests(t, other.Bytes())
		if len(was) != len(now) {
			t.Errorf("%s: %d doors, and %d written otherwise", name, len(was), len(now))
		}
		for door, digest := range was {
			if now[door] != digest {
				t.Errorf("%s: %s's digest is %s, and %s written otherwise", name, door, digest, now[door])
			}
		}
		doors += len(was)
	}
	if doors < 10 {
		t.Errorf("%d doors over the corpus; the digest was held over too few", doors)
	}
}

// bundleDigestOf is the bundle_sha256 of a bundle's findings.
func bundleDigestOf(t *testing.T, raw []byte) []byte {
	t.Helper()
	var f struct {
		BundleSHA256 string `json:"bundle_sha256"`
	}
	if err := json.Unmarshal(GCPFindings(raw, nil, "e"), &f); err != nil || f.BundleSHA256 == "" {
		t.Fatalf("the findings are refused: %v", err)
	}
	return []byte(f.BundleSHA256)
}

// One fact changed moves the digest of the door that rests on it: a
// member added to a binding, a person among them, whom the collector
// writes as the person already there is written; a binding's role
// changed; its condition set, and changed; a provider's attribute
// condition changed; a member of the organisation's binding added; a
// role's permissions changed; and the account disabled.
func TestOneChangedFactMovesADoorsDigest(t *testing.T) {
	const account = "service-account 110000000000000000001"
	accountBinding := func(b map[string]any) map[string]any {
		return at(b, "serviceAccounts", "items", 0, "policy", "policy", "bindings", 0).(map[string]any)
	}
	conditioned := func(expression string) func(map[string]any) {
		return func(b map[string]any) {
			accountBinding(b)["condition"] = map[string]any{"title": "until", "expression": expression}
		}
	}
	base := doorDigests(t, gcpTestBundle(t, nil))[account]
	if base == "" {
		t.Fatalf("the test bundle has no door %s", account)
	}
	for _, c := range []struct {
		fact          string
		before, after func(map[string]any)
	}{
		{"a member added", nil, func(b map[string]any) {
			binding := accountBinding(b)
			binding["members"] = append(binding["members"].([]any), "principal://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/github/subject/repo:acme/infra:ref:refs/heads/dev")
		}},
		{"a person added beside a person", nil, func(b map[string]any) {
			binding := at(b, "policy", "policy", "bindings", 0).(map[string]any)
			binding["members"] = append(binding["members"].([]any), "user:(removed)")
		}},
		{"a role changed", nil, func(b map[string]any) { accountBinding(b)["role"] = "roles/iam.serviceAccountTokenCreator" }},
		{"a condition set", nil, conditioned("request.time < timestamp('2030-01-01T00:00:00Z')")},
		{"a condition changed", conditioned("request.time < timestamp('2030-01-01T00:00:00Z')"), conditioned("request.time < timestamp('2031-01-01T00:00:00Z')")},
		{"a provider's attribute condition changed", nil, func(b map[string]any) {
			at(b, "pools", "items", 0, "providers", "items", 0).(map[string]any)["attributeCondition"] = "assertion.repository_owner_id == '654321'"
		}},
		{"a member of the organisation's binding added", nil, func(b map[string]any) {
			binding := at(b, "ancestors", "items", 0, "policy", "policy", "bindings", 0).(map[string]any)
			binding["members"] = append(binding["members"].([]any), "group:(removed)")
		}},
		{"a role's permissions changed", nil, func(b map[string]any) {
			role := at(b, "roles", "items", 0).(map[string]any)
			role["includedPermissions"] = append(role["includedPermissions"].([]any), "iam.serviceAccounts.signJwt")
		}},
		{"the account disabled", nil, func(b map[string]any) {
			at(b, "serviceAccounts", "items", 0).(map[string]any)["disabled"] = true
		}},
	} {
		was := base
		if c.before != nil {
			was = doorDigests(t, gcpTestBundle(t, c.before))[account]
		}
		if now := doorDigests(t, gcpTestBundle(t, c.after))[account]; now == "" || now == was {
			t.Errorf("%s: the digest is %q, and was %q", c.fact, now, was)
		}
	}
}

// A door's digest is of the project's facts, not of the read: a refusal,
// or a limit, written beside a policy whose status says read leaves every
// door's digest as it was, though the answer then says the policy was not
// read whole. The project is a door already, so the refusal makes no door
// of it. That two such bundles give one digest is decided here, so
// that counting what the collector was refused or capped is a change of
// this test, not a drift.
func TestADoorsDigestLeavesOutRefusalsAndLimits(t *testing.T) {
	const account = "service-account 110000000000000000001"
	findings := func(raw []byte) []byte { return GCPFindings(raw, []byte("github:acme\n"), "e") }
	base := projectRemoval(t)
	for _, c := range []struct {
		what string
		edit func(map[string]any)
	}{
		{"a refusal of the project's policy", func(b map[string]any) {
			b["refused"] = []any{map[string]any{
				"call": callProjectPolicy, "on": "", "code": json.Number("403"), "status": "PERMISSION_DENIED",
				"reason": "IAM_PERMISSION_DENIED", "domain": "googleapis.com", "service": "cloudresourcemanager.googleapis.com",
				"permission": "resourcemanager.projects.getIamPolicy", "why": "denied",
			}}
		}},
		{"a limit of the project's policy", func(b map[string]any) {
			b["limits"] = append(b["limits"].([]any), callProjectPolicy+" read the project's policy, and capped it")
		}},
	} {
		edited := editedBundle(t, base, c.edit)
		was, now := doorDigests(t, base), doorDigests(t, edited)
		if was[account] == "" || len(was) != len(now) {
			t.Fatalf("%s: %d doors, and %d, and %s among them: %v", c.what, len(was), len(now), account, was)
		}
		for door, digest := range was {
			if now[door] != digest {
				t.Errorf("%s: %s's digest is %s, and was %s", c.what, door, now[door], digest)
			}
		}
		if bytes.Equal(doorAnswerOf(t, findings(base), account), doorAnswerOf(t, findings(edited), account)) {
			t.Errorf("%s: the answer is the same, so the test holds nothing", c.what)
		}
	}
}

// An equal digest is never an equal answer: two reads of the corpus's
// first case, one with a refusal of the read of the binding's role beside
// a list of roles read, give the account one door_sha256, and two answers,
// the one that lets nothing in from outside and the one that is not
// known. Nothing may reuse an answer by its digest alone.
func TestOneDigestTwoAnswers(t *testing.T) {
	const account = "service-account 110000000000000000001"
	findings := func(raw []byte) []byte { return GCPFindings(raw, []byte("github:acme\n"), "e") }
	base := gcpTestBundle(t, nil)
	refused := gcpTestBundle(t, func(b map[string]any) {
		if status := at(b, "roles", "status"); status != "read" {
			t.Fatalf("the list of roles is %v, and the test refuses a role beside a list read", status)
		}
		b["refused"] = []any{map[string]any{
			"call": callRole, "on": "roles/iam.workloadIdentityUser", "code": json.Number("403"), "status": "PERMISSION_DENIED",
			"reason": "IAM_PERMISSION_DENIED", "domain": "googleapis.com", "service": "iam.googleapis.com",
			"permission": "iam.roles.get", "why": "denied",
		}}
	})
	was, now := doorDigests(t, base)[account], doorDigests(t, refused)[account]
	if was == "" || was != now {
		t.Errorf("the digest is %q with the role's read refused, and %q without", now, was)
	}
	type answered struct {
		Answer struct{ Headline struct{ Sentence string } }
	}
	headline := func(raw []byte) string {
		var a answered
		if err := json.Unmarshal(doorAnswerOf(t, findings(raw), account), &a); err != nil {
			t.Fatal(err)
		}
		return a.Answer.Headline.Sentence
	}
	if h := headline(base); !strings.HasPrefix(h, "Nothing outside") {
		t.Errorf("read whole, the answer is %q, and lets nothing in from outside", h)
	}
	if h := headline(refused); !strings.Contains(h, "not known") {
		t.Errorf("with the role's read refused, the answer is %q, and is not known", h)
	}
}

// doorAnswerOf is the door of a bundle's findings, without its digest.
func doorAnswerOf(t *testing.T, findings []byte, door string) []byte {
	t.Helper()
	var f struct{ Doors []map[string]any }
	if err := json.Unmarshal(findings, &f); err != nil {
		t.Fatal(err)
	}
	for _, d := range f.Doors {
		uniqueID, _ := d["uniqueId"].(string)
		name, _ := d["name"].(string)
		if d["door"].(string)+" "+uniqueID+name == door {
			delete(d, "door_sha256")
			out, err := json.Marshal(d)
			if err != nil {
				t.Fatal(err)
			}
			return out
		}
	}
	t.Fatalf("no door %s", door)
	return nil
}

// projectRemoval is the bundle of the command's case project-removal: two
// service accounts and the project, whose own policy binds a pool's
// principals, all three doors.
func projectRemoval(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "cmd", "cloudarq", "testdata", "gcp-bundles-inputs", "project-removal.json"))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// editedBundle is a bundle decoded, edited and written again.
func editedBundle(t *testing.T, raw []byte, edit func(map[string]any)) []byte {
	t.Helper()
	var b map[string]any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&b); err != nil {
		t.Fatal(err)
	}
	edit(b)
	out, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// A door's digest leaves out the bundle's other doors: a third service
// account, with no binding of its own, leaves every other door's digest
// as it was, though it moves every door's answer from touching three doors
// to four. How many doors a removal touches is a fact of the fix's words,
// and the answer is read again each time anyway.
func TestADoorsDigestLeavesOutTheOtherDoors(t *testing.T) {
	raw := projectRemoval(t)
	more := editedBundle(t, raw, func(b map[string]any) {
		accounts := at(b, "serviceAccounts").(map[string]any)
		accounts["items"] = append(accounts["items"].([]any), map[string]any{
			"name":        "projects/acme-prod/serviceAccounts/extra@acme-prod.iam.gserviceaccount.com",
			"email":       "extra@acme-prod.iam.gserviceaccount.com",
			"uniqueId":    "110000000000000000003",
			"disabled":    false,
			"displayName": "extra",
			"policy":      map[string]any{"status": "read", "policy": map[string]any{"version": json.Number("1"), "bindings": []any{}}},
		})
	})
	findings := func(raw []byte) []byte { return GCPFindings(raw, nil, "e") }
	if !bytes.Contains(findings(raw), []byte("touches 3 doors")) || !bytes.Contains(findings(more), []byte("touches 4 doors")) {
		t.Fatalf("the answers do not count the doors a removal touches as the test reads them:\n%s", findings(more))
	}
	was, now := doorDigests(t, raw), doorDigests(t, more)
	if len(was) != 3 || len(now) != 4 {
		t.Fatalf("%d doors, and %d with the third account", len(was), len(now))
	}
	for door, digest := range was {
		if now[door] != digest {
			t.Errorf("%s's digest is %s with a third account, and %s without", door, now[door], digest)
		}
	}
}

// accountDigest is the digest of the one service account's door of a
// bundle.
func accountDigest(t *testing.T, raw []byte) string {
	t.Helper()
	var out []string
	for door, digest := range doorDigests(t, raw) {
		if strings.HasPrefix(door, doorServiceAccount+" ") {
			out = append(out, digest)
		}
	}
	if len(out) != 1 {
		t.Fatalf("%d service accounts' doors, and the test reads one", len(out))
	}
	return out[0]
}

// A service account's displayName is not in its door's digest: renaming
// an account changes nobody's way in. Its disabled, uniqueId, email and
// name are, each changed moving the digest: the email with the name that
// ends in it, as the bundle must write them, and the name alone by the
// project it is written under.
func TestADisplayNameIsNotInADoorsDigest(t *testing.T) {
	account := func(members map[string]any) func(map[string]any) {
		return func(b map[string]any) {
			for name, v := range members {
				at(b, "serviceAccounts", "items", 0).(map[string]any)[name] = v
			}
		}
	}
	base := accountDigest(t, gcpTestBundle(t, nil))
	if now := accountDigest(t, gcpTestBundle(t, account(map[string]any{"displayName": "deploy, renamed"}))); now != base {
		t.Errorf("the account renamed: the digest is %s, and was %s", now, base)
	}
	for _, c := range []struct {
		what    string
		members map[string]any
	}{
		{"disabled", map[string]any{"disabled": true}},
		{"uniqueId", map[string]any{"uniqueId": "110000000000000000009"}},
		{"email", map[string]any{
			"email": "deploy2@acme-prod.iam.gserviceaccount.com",
			"name":  "projects/acme-prod/serviceAccounts/deploy2@acme-prod.iam.gserviceaccount.com",
		}},
		{"name", map[string]any{"name": "projects/123456789012/serviceAccounts/deploy@acme-prod.iam.gserviceaccount.com"}},
	} {
		if now := accountDigest(t, gcpTestBundle(t, account(c.members))); now == base {
			t.Errorf("the account's %s changed: the digest is %s, as it was", c.what, now)
		}
	}
}

// A status that changes moves a door's digest, since what was not read is
// not there to digest: the account's own policy read, then refused, gives
// another digest, so whoever compares two digests compares the statuses
// beside them first.
func TestAPolicysStatusMovesADoorsDigest(t *testing.T) {
	base := accountDigest(t, gcpTestBundle(t, nil))
	refused := accountDigest(t, gcpTestBundle(t, func(b map[string]any) {
		policy := at(b, "serviceAccounts", "items", 0, "policy").(map[string]any)
		if policy["status"] != "read" {
			t.Fatalf("the account's policy is %v, and the test refuses a policy read", policy["status"])
		}
		policy["status"], policy["policy"] = "refused", nil
	}))
	if refused == base {
		t.Errorf("the account's policy refused: the digest is %s, as it was read", refused)
	}
}

// Two spellings of one fact give one digest where the answer reads them
// alike: a number written 1, 1.0 or 1e0; a condition written null or not
// at all; a binding with no members, which binds nobody; and a policy's
// version, etag and audit configuration, which no answer reads.
func TestSpellingsOfOneFactGiveOneDigest(t *testing.T) {
	const account = "service-account 110000000000000000001"
	own := func(b map[string]any) map[string]any {
		return at(b, "serviceAccounts", "items", 0, "policy", "policy").(map[string]any)
	}
	set := func(name string, v any) func(map[string]any) {
		return func(b map[string]any) { own(b)[name] = v }
	}
	// A member of a policy the parser does not know is left out of the
	// digest, as no answer reads it; one of a binding is kept, so the
	// spellings of a number are weighed there.
	binding := func(b map[string]any) map[string]any {
		return at(b, "serviceAccounts", "items", 0, "policy", "policy", "bindings", 0).(map[string]any)
	}
	digestOf := func(edit func(map[string]any)) string { return doorDigests(t, gcpTestBundle(t, edit))[account] }
	base := digestOf(nil)
	for _, c := range []struct {
		what  string
		edits []func(map[string]any)
	}{
		{"the version written 1, 1.0 and 1e0", []func(map[string]any){set("version", json.Number("1.0")), set("version", json.Number("1e0"))}},
		{"another number written 2, 2.0 and 20e-1", []func(map[string]any){
			func(b map[string]any) { binding(b)["x"] = json.Number("2") },
			func(b map[string]any) { binding(b)["x"] = json.Number("2.0") },
			func(b map[string]any) { binding(b)["x"] = json.Number("20e-1") },
		}},
		{"a condition written null", []func(map[string]any){func(b map[string]any) {
			at(b, "serviceAccounts", "items", 0, "policy", "policy", "bindings", 0).(map[string]any)["condition"] = nil
		}}},
		{"a binding with no members", []func(map[string]any){func(b map[string]any) {
			own(b)["bindings"] = append(own(b)["bindings"].([]any), map[string]any{"role": "roles/viewer", "members": []any{}})
		}}},
		{"audit configs written empty", []func(map[string]any){set("auditConfigs", []any{})}},
		{"an etag", []func(map[string]any){set("etag", "BwXhqQ1Yx2c=")}},
		{"no version", []func(map[string]any){func(b map[string]any) { delete(own(b), "version") }}},
	} {
		want := base
		for i, edit := range c.edits {
			got := digestOf(edit)
			if i == 0 && c.what == "another number written 2, 2.0 and 20e-1" {
				want = got
			}
			if got == "" || got != want {
				t.Errorf("%s: spelling %d gives the digest %q, and the first %q", c.what, i+1, got, want)
			}
		}
	}
}

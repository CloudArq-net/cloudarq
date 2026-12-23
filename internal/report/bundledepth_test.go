package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// nestedIn writes into base, right after the text after, a member named
// member whose value is levels arrays one inside the next, and gives the
// bundle and the byte its first array opens at. With shallow, the value is
// one empty array written in as many bytes, so the two bundles differ only
// in how deep they nest.
func nestedIn(t *testing.T, base []byte, after, member string, levels int, shallow bool) ([]byte, int) {
	t.Helper()
	if bytes.Count(base, []byte(after)) != 1 {
		t.Fatalf("the bundle does not write %q once", after)
	}
	at := bytes.Index(base, []byte(after)) + len(after)
	value := strings.Repeat("[", levels) + strings.Repeat("]", levels)
	if shallow {
		value = "[" + strings.Repeat(" ", 2*levels-2) + "]"
	}
	written := `"` + member + `": `
	nested := slices.Concat(base[:at], []byte(written+value+", "), base[at:])
	return nested, at + len(written)
}

// withoutDigests is findings read back with every digest left out: two
// bundles that differ in a byte differ in their digests and nowhere else
// the bytes alone decide.
func withoutDigests(t *testing.T, findings []byte) any {
	t.Helper()
	var v any
	if err := json.Unmarshal(findings, &v); err != nil {
		t.Fatalf("%.300s does not read back: %v", findings, err)
	}
	var drop func(any)
	drop = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			for k, member := range v {
				if k == "sha256" || strings.HasSuffix(k, "_sha256") {
					delete(v, k)
					continue
				}
				drop(member)
			}
		case []any:
			for _, item := range v {
				drop(item)
			}
		}
	}
	drop(v)
	return v
}

// TestBundleDepthRefusedBeforeReading holds every bundle reader to one
// bound, refused in one sentence before the bundle is read: native read a
// bundle up to the decoder's 10,000 levels while the WebAssembly build
// trapped at about 1,325, so the two disagreed. Each case nests a bundle
// deeper where its provider's schema leaves a value unread. At 500 levels
// the bundle is read whole: its findings are those of the same bundle with
// that value one empty array in as many bytes, digests aside, and the AWS
// bundle's fixed policy is the one the bundle gives as the corpus holds it.
// At 501 and 2,000 levels every reader, the findings and the fixed policy
// refuse it, the depth, the bound and the byte named.
func TestBundleDepthRefusedBeforeReading(t *testing.T) {
	const bound = 500 // MaxBundleNesting, written out so the test builds on the code before it
	awsBase := corpusBundle(t, "../../testdata/bundles/04-member-account/bundle.json")
	fixed := fixedOfPartner(t, awsBase)
	for _, c := range []struct {
		provider string
		// base is the bundle nested deeper, a file of the corpus where
		// its provider has one.
		base []byte
		// after is the text the member is written after, in an object
		// holder levels deep that the reader does not read a member of
		// that name in.
		after, member string
		holder        int
		read          func([]byte) error
		findings      func([]byte) []byte
		fixed         func([]byte) []byte // nil where the provider has no fixed policy
		// refused is the refusal of the bundle at the bound, "" where it
		// is read.
		refused string
	}{
		{
			// a role as ListRoles writes it, of which the reader reads the
			// path, name, ARN and trust policy alone
			provider: "aws", base: awsBase,
			after: `"RoleName": "partner-audit",`, member: "deep", holder: 5,
			read:     func(raw []byte) error { _, err := ReadBundle(raw); return err },
			findings: func(raw []byte) []byte { return AppendFindings(nil, raw, nil, "test") },
			fixed:    fixed,
		},
		{
			// a federated credential's systemData, a member Resource
			// Manager writes beside what the credential admits, which the
			// parser does not read
			provider: "azure", base: corpusBundle(t, "../../testdata/azure-bundles/01-classic-application/bundle.json"),
			after: `"id": "c1000000-0000-4000-8000-000000000001",`, member: "systemData", holder: 7,
			read:     func(raw []byte) error { _, err := ReadAzureBundle(raw); return err },
			findings: func(raw []byte) []byte { return AppendAzureFindings(nil, raw, nil, "test") },
		},
		{
			// the project's IAM policy, of which the parser reads the
			// members Google documents for a policy and passes over any
			// other
			provider: "gcp", base: corpusBundle(t, "../../testdata/gcp-bundles/01-github-subject-to-service-account/bundle.json"),
			after: "\"policy\": {\n    \"status\": \"read\",\n    \"policy\": {", member: "deep", holder: 3,
			read:     func(raw []byte) error { _, err := ReadGCPBundle(raw); return err },
			findings: func(raw []byte) []byte { return AppendGCPFindings(nil, raw, nil, "test") },
		},
		{
			// a bundle of a provider the engine reads none of, of which
			// the format and the provider alone are read; the corpus
			// holds none
			provider: "unread", base: []byte(`{"format": "` + BundleFormat + `", "provider": "oci"}`),
			after: "{", member: "deep", holder: 1,
			read: UnreadBundle, findings: UnreadFindings,
			refused: `this bundle is of "oci", and this engine reads bundles of AWS accounts, Entra tenants and Google Cloud projects`,
		},
	} {
		deep, _ := nestedIn(t, c.base, c.after, c.member, bound-c.holder, false)
		shallow, _ := nestedIn(t, c.base, c.after, c.member, bound-c.holder, true)
		switch err := c.read(deep); {
		case c.refused == "" && err != nil:
			t.Errorf("%s, %d levels, the bound itself, is not read: %v", c.provider, bound, err)
		case c.refused != "" && (err == nil || err.Error() != c.refused):
			t.Errorf("%s, %d levels, the bound itself:\n got %v\nwant %s", c.provider, bound, err, c.refused)
		}
		if got, want := c.findings(deep), c.findings(shallow); !reflect.DeepEqual(withoutDigests(t, got), withoutDigests(t, want)) {
			t.Errorf("%s, %d levels: the findings are not those of the bundle nested shallow:\n got %.600s\nwant %.600s", c.provider, bound, got, want)
		}
		if c.fixed != nil {
			want := c.fixed(c.base)
			if f := fixedRead(t, want); f.Policy == nil || f.Error != "" {
				t.Fatalf("%s: the corpus bundle gives no fixed policy: %s", c.provider, want)
			}
			if got := c.fixed(deep); !bytes.Equal(got, want) {
				t.Errorf("%s, %d levels: the fixed policy is\n %s\nwant %s", c.provider, bound, got, want)
			}
		}
		for _, depth := range []int{bound + 1, 2000} {
			raw, opens := nestedIn(t, c.base, c.after, c.member, depth-c.holder, false)
			want := fmt.Sprintf("the bundle is nested %d levels deep; the engine reads up to %d levels, and level %d opens at byte %d", depth, bound, bound+1, opens+bound-c.holder)
			if err := c.read(raw); err == nil || err.Error() != want {
				t.Errorf("%s, %d levels:\n got %v\nwant %s", c.provider, depth, err, want)
			}
			var findings map[string]any
			if err := json.Unmarshal(c.findings(raw), &findings); err != nil || len(findings) != 2 || findings["format"] != FindingsFormat || findings["error"] != want {
				t.Errorf("%s, %d levels: the findings are %.300s", c.provider, depth, c.findings(raw))
			}
			if c.fixed != nil {
				if f := fixedRead(t, c.fixed(raw)); f.Policy != nil || f.Error != want {
					t.Errorf("%s, %d levels: the fixed policy is %+v, want the refusal %s", c.provider, depth, f, want)
				}
			}
		}
	}
}

// fixedOfPartner is the fixed policy of a bundle's role partner-audit with
// the principal removed that the role's answer in bundle, as the corpus
// holds it, proves an edit for: the account outside the Organization.
func fixedOfPartner(t *testing.T, bundle []byte) func([]byte) []byte {
	t.Helper()
	const partner = "arn:aws:iam::123456789012:role/partner-audit"
	b, err := ReadBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	role := slices.IndexFunc(b.Roles, func(r BundleRole) bool { return r.Arn == partner })
	if role < 0 {
		t.Fatalf("the bundle holds no role %s", partner)
	}
	fix := fixOf(t, b.AnswerFor(b.Roles[role], nil), "arn:aws:iam::444455556666:root")
	return func(raw []byte) []byte {
		return AppendFixed(nil, raw, nil, partner, fix.Edit.Leaf.Start, fix.Edit.Leaf.End)
	}
}

// corpusBundle is a bundle of the corpus.
func corpusBundle(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// fixedRead is what AppendFixed renders, read back.
func fixedRead(t *testing.T, b []byte) fixedOf {
	t.Helper()
	var f fixedOf
	if err := json.Unmarshal(b, &f); err != nil || f.V != Version {
		t.Fatalf("%s does not read as what AppendFixed renders: %v", b, err)
	}
	return f
}

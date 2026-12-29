package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"maps"
	"math/bits"
	"math/rand/v2"
	"os"
	"reflect"
	"regexp"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/jsonread/jsonreadtest"
)

// The members a collector newer than this engine may write, which no reader
// here knows: each is tried at every level a test below names, and none of
// them may be read as a fact.
var unknownMembers = []struct {
	name  string
	value any
}{
	{"x_unknown", "1"},
	// GetRole's permissions boundary, which nothing reads yet; its last use,
	// RoleLastUsed, the reader reads (use.go)
	{"PermissionsBoundary", map[string]any{"PermissionsBoundaryType": "Policy", "PermissionsBoundaryArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}},
	{"tags", []any{map[string]any{"Key": "owner", "Value": "github:acme"}}},
}

// fixtureWith is the bundle at file, decoded, edited and written again, so
// that a case and the bundle it is weighed against differ by the edit alone.
func fixtureWith(t *testing.T, file string, edit func(map[string]any)) []byte {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var b map[string]any
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	edit(b)
	out, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// withoutDigest is findings with the digest of the bundle they are of
// written as one word, the one fact of a bundle a member added must change.
func withoutDigest(findings, bundle []byte) string {
	digest := sha256.Sum256(bundle)
	return strings.ReplaceAll(string(findings), hex.EncodeToString(digest[:]), "(digest)")
}

// An AWS bundle's reader reads the members it names and no other (its
// collected type): a member a newer collector writes, at the top level, in
// the Organization, in a page of roles, in a role or in a refusal, is not
// read, and the findings are byte for byte those of the bundle without it,
// but for the digest of the file.
func TestAnAWSBundlesUnknownMemberIsNotRead(t *testing.T) {
	roles := []testRole{{"deploy", githubTrust}, {"team/ci", githubTrust}, {"aws-service-role/x.amazonaws.com/AWSServiceRoleForX", githubTrust}}
	base := func(edit func(map[string]any)) []byte {
		return bundleOf(t, func(b map[string]any) {
			organizationMember(management, nil)(b)
			edit(b)
		}, roles...)
	}
	const owners = "github:acme\naws:" + management
	without := base(func(map[string]any) {})
	want := withoutDigest(Findings(without, []byte(owners), "cloudarq test"), without)
	if strings.Contains(want, `"error"`) {
		t.Fatalf("the bundle every case starts from is refused: %s", want)
	}
	levels := []struct {
		said string
		in   func(map[string]any) map[string]any
	}{
		{"the top level", func(b map[string]any) map[string]any { return b }},
		{"the organization", func(b map[string]any) map[string]any { return at(b, "organization").(map[string]any) }},
		{"a page", func(b map[string]any) map[string]any { return at(b, "pages", 0).(map[string]any) }},
		{"a role", func(b map[string]any) map[string]any { return at(b, "pages", 0, "Roles", 1).(map[string]any) }},
		{"a refusal", func(b map[string]any) map[string]any { return at(b, "refused", 0).(map[string]any) }},
	}
	for _, l := range levels {
		for _, m := range unknownMembers {
			with := base(func(b map[string]any) { l.in(b)[m.name] = m.value })
			if _, err := ReadBundle(with); err != nil {
				t.Errorf("%s holding %s: refused with %v", l.said, m.name, err)
				continue
			}
			if got := withoutDigest(Findings(with, []byte(owners), "cloudarq test"), with); got != want {
				t.Errorf("%s holding %s: the findings are not those of the bundle without it:\n%s\nwant\n%s", l.said, m.name, got, want)
			}
		}
	}
}

// A member that differs from one the AWS reader names only by case is no
// member the collector writes, and the decoder would read it as the one it
// folds to, a role's name, its trust policy or the account it is of: so
// the bundle is refused, and the refusal names the member, as the Entra
// reader's does.
func TestAnAWSMemberDifferingOnlyByCaseIsRefusedByName(t *testing.T) {
	roles := []testRole{{"deploy", githubTrust}, {"ci", githubTrust}}
	cases := []struct {
		said, member, of string
		edit             func(map[string]any)
	}{
		{"top level", "Account", "account", func(b map[string]any) { b["Account"] = "999999999999" }},
		{"top level", "PROVIDER", "provider", func(b map[string]any) { b["PROVIDER"] = "aws" }},
		{"organization", "Status", "status", func(b map[string]any) { at(b, "organization").(map[string]any)["Status"] = "not-a-member" }},
		{"pages[0]", "roles", "Roles", func(b map[string]any) { at(b, "pages", 0).(map[string]any)["roles"] = []any{} }},
		{"pages[0].Roles[1]", "roleName", "RoleName", func(b map[string]any) { at(b, "pages", 0, "Roles", 1).(map[string]any)["roleName"] = "admin" }},
		{"pages[0].Roles[0]", "assumeRolePolicyDocument", "AssumeRolePolicyDocument", func(b map[string]any) {
			at(b, "pages", 0, "Roles", 0).(map[string]any)["assumeRolePolicyDocument"] = `{"Version":"2012-10-17","Statement":[]}`
		}},
		{"pages[0].Roles[0]", "Aſsumerolepolicydocument", "AssumeRolePolicyDocument", func(b map[string]any) {
			at(b, "pages", 0, "Roles", 0).(map[string]any)["Aſsumerolepolicydocument"] = `{"Version":"2012-10-17","Statement":[]}`
		}},
		{"pages[0].Roles[1]", "PATH", "Path", func(b map[string]any) { at(b, "pages", 0, "Roles", 1).(map[string]any)["PATH"] = "/" }},
		{"refused[0]", "Call", "call", func(b map[string]any) {
			at(b, "refused", 0).(map[string]any)["Call"] = "organizations:DescribeOrganization"
		}},
	}
	for _, c := range cases {
		raw := bundleOf(t, func(b map[string]any) {
			organizationMember(management, nil)(b)
			c.edit(b)
		}, roles...)
		want := "the bundle's " + c.said + " holds the member " + strconv.QuoteToASCII(c.member) + ", which differs from " + strconv.Quote(c.of) + " only by case, so this bundle is not as cloudarq-collect wrote it"
		if b, err := ReadBundle(raw); err == nil || err.Error() != want {
			t.Errorf("%s holding %s: read %d roles, refused with %v; want %q", c.said, c.member, len(b.Roles), err, want)
		}
	}
}

// The Google Cloud reader refuses an object holding a member the collector
// does not write there (bundleReader.object), at every level the reader
// reads itself, and its refusal names the member and where it is.
func TestAGoogleCloudBundlesUnknownMemberIsRefusedByName(t *testing.T) {
	const file = "../../testdata/gcp-bundles/01-github-subject-to-service-account/bundle.json"
	if _, err := ReadGCPBundle(fixtureWith(t, file, func(map[string]any) {})); err != nil {
		t.Fatalf("the bundle every case starts from is refused: %v", err)
	}
	levels := []struct {
		said string
		path []any
	}{
		{"top level", nil},
		{"project", []any{"project"}},
		{"policy", []any{"policy"}},
		{"ancestors", []any{"ancestors"}},
		{"ancestors.items[0]", []any{"ancestors", "items", 0}},
		{"pools", []any{"pools"}},
		{"pools.items[0]", []any{"pools", "items", 0}},
		{"pools.items[0].providers", []any{"pools", "items", 0, "providers"}},
		{"serviceAccounts", []any{"serviceAccounts"}},
		{"serviceAccounts.items[0]", []any{"serviceAccounts", "items", 0}},
		{"serviceAccounts.items[0].policy", []any{"serviceAccounts", "items", 0, "policy"}},
		{"roles", []any{"roles"}},
		{"assets", []any{"assets"}},
	}
	for _, l := range levels {
		for _, m := range unknownMembers {
			raw := fixtureWith(t, file, func(b map[string]any) { at(b, l.path...).(map[string]any)[m.name] = m.value })
			want := "the bundle's " + l.said + " holds the member " + strconv.Quote(m.name) + ", which cloudarq-collect gcp does not write, so this bundle is not as cloudarq-collect wrote it"
			b, err := ReadGCPBundle(raw)
			if err == nil || err.Error() != want {
				t.Errorf("%s holding %s: read %d doors, refused with %v; want %q", l.said, m.name, len(b.Doors), err, want)
			}
			if f := string(GCPFindings(raw, nil, "cloudarq test")); !strings.Contains(f, `\"`+m.name+`\"`) || strings.Contains(f, `"doors"`) {
				t.Errorf("%s holding %s: the findings answer a door or do not name the member: %s", l.said, m.name, f)
			}
		}
	}
}

// Within a provider, which the Google Cloud reader hands to the parser, a
// member the parser does not know is not read and not refused: the bundle
// is read, and the answer of the door resting on it names the member in a
// caveat, as ReadGCPBundle's comment and the parser say.
func TestAGoogleCloudProvidersUnknownMemberIsNamedInTheAnswer(t *testing.T) {
	const file = "../../testdata/gcp-bundles/01-github-subject-to-service-account/bundle.json"
	for _, l := range []struct {
		said, named string
		path        []any
	}{
		{"a provider", `the provider writes the member \"x_unknown\"`, []any{"pools", "items", 0, "providers", "items", 0}},
		{"a provider's oidc", `the provider writes the member \"oidc.x_unknown\"`, []any{"pools", "items", 0, "providers", "items", 0, "oidc"}},
	} {
		raw := fixtureWith(t, file, func(b map[string]any) { at(b, l.path...).(map[string]any)["x_unknown"] = "1" })
		if _, err := ReadGCPBundle(raw); err != nil {
			t.Errorf("%s holding x_unknown: refused with %v", l.said, err)
			continue
		}
		if f := string(GCPFindings(raw, nil, "cloudarq test")); !strings.Contains(f, l.named) {
			t.Errorf("%s holding x_unknown: no answer says %s: %s", l.said, l.named, f)
		}
	}
}

// Within an IAM policy, an ancestor's, the project's or a service
// account's, a member the parser does not know is not read: the findings
// are byte for byte those of the bundle without it, but for what cites the
// file itself, its digest, its size and where in it a statement starts.
// The member is written on a line the policy already has, so that every
// line a finding cites is the same.
func TestAGoogleCloudPolicysUnknownMemberIsNotRead(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/gcp-bundles/01-github-subject-to-service-account/bundle.json")
	if err != nil {
		t.Fatal(err)
	}
	cites := regexp.MustCompile(`"(bytes|offset)":[0-9]+`)
	answer := func(bundle []byte) string {
		return cites.ReplaceAllString(withoutDigest(GCPFindings(bundle, nil, "cloudarq test"), bundle), `"$1":(cited)`)
	}
	want := answer(raw)
	const version = `"version": 1,`
	if n := bytes.Count(raw, []byte(version)); n != 3 {
		t.Fatalf("the bundle writes %d policy versions; the cases below are of its 3 policies", n)
	}
	for policy := range 3 {
		for _, m := range unknownMembers {
			written, err := json.Marshal(m.value)
			if err != nil {
				t.Fatal(err)
			}
			at := 0
			for range policy {
				at += bytes.Index(raw[at:], []byte(version)) + len(version)
			}
			at += bytes.Index(raw[at:], []byte(version))
			with := slices.Concat(raw[:at], []byte(strconv.Quote(m.name)+": "+string(written)+", "), raw[at:])
			if _, err := ReadGCPBundle(with); err != nil {
				t.Errorf("policy %d holding %s: refused with %v", policy+1, m.name, err)
				continue
			}
			if got := answer(with); got != want {
				t.Errorf("policy %d holding %s: the findings are not those of the bundle without it:\n%s\nwant\n%s", policy+1, m.name, got, want)
			}
		}
	}
}

// The Entra reader refuses an object holding a member the collector does not
// write there (onlyWritten), naming it and saying a newer collector may have
// written it; within a credential, the parser's document, a member it does
// not know is named in the answer as one whose effect is not known
// (parse/azure UnknownMember), and the bundle is read.
func TestAnEntraBundlesUnknownMemberIsRefusedOrNamed(t *testing.T) {
	const file = "../../testdata/azure-bundles/01-classic-application/bundle.json"
	if _, err := ReadAzureBundle(fixtureWith(t, file, func(map[string]any) {})); err != nil {
		t.Fatalf("the bundle every case starts from is refused: %v", err)
	}
	for _, l := range []struct {
		said string
		path []any
	}{
		{"top level", nil},
		{"applications", []any{"applications"}},
		{"applications.items[0]", []any{"applications", "items", 0}},
		{"applications.items[0].credentials", []any{"applications", "items", 0, "credentials"}},
		{"subscriptions", []any{"subscriptions"}},
	} {
		for _, m := range unknownMembers {
			raw := fixtureWith(t, file, func(b map[string]any) { at(b, l.path...).(map[string]any)[m.name] = m.value })
			want := "the bundle's " + l.said + " holds the member " + strconv.Quote(m.name) + ", which cloudarq-collect azure does not write, so this bundle is not as cloudarq-collect wrote it; if a newer cloudarq-collect wrote it, upgrade cloudarq and read it again"
			if b, err := ReadAzureBundle(raw); err == nil || err.Error() != want {
				t.Errorf("%s holding %s: read %d doors, refused with %v; want %q", l.said, m.name, len(b.Doors), err, want)
			}
		}
	}
	raw := fixtureWith(t, file, func(b map[string]any) {
		at(b, "applications", "items", 0, "credentials", "items", 0).(map[string]any)["x_unknown"] = "1"
	})
	if _, err := ReadAzureBundle(raw); err != nil {
		t.Fatalf("a credential holding x_unknown: refused with %v", err)
	}
	if f := string(AzureFindings(raw, nil, "cloudarq test")); !strings.Contains(f, `the member \"x_unknown\" is none this parser knows`) {
		t.Errorf("a credential holding x_unknown: no answer names the member: %s", f)
	}
}

// The case-fold refusal must never reach a bundle cloudarq-collect aws
// writes: every bundle under testdata/bundles passes the walk, and each is
// read but the two whose rationale says the bundle is refused for what it
// says, a path its ARN contradicts and an Organization that does not hold
// together, which are refused for that and not for a member's case.
func TestNoAWSFixtureIsRefusedForAMembersCase(t *testing.T) {
	refused := map[string]bool{"03-path-not-the-arns": true, "08-organization-not-holding-together": true}
	dirs, err := os.ReadDir("../../testdata/bundles")
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range dirs {
		raw, err := os.ReadFile("../../testdata/bundles/" + dir.Name() + "/bundle.json")
		if err != nil {
			t.Fatal(err)
		}
		if err := folded(raw); err != nil {
			t.Errorf("%s: the walk refuses it: %v", dir.Name(), err)
		}
		_, err = ReadBundle(raw)
		switch {
		case err != nil && strings.Contains(err.Error(), "only by case"):
			t.Errorf("%s: refused for a member's case: %v", dir.Name(), err)
		case refused[dir.Name()] && err == nil:
			t.Errorf("%s: read, and its rationale says it is refused", dir.Name())
		case !refused[dir.Name()] && err != nil:
			t.Errorf("%s: refused with %v", dir.Name(), err)
		}
	}
	if len(dirs) < 13 {
		t.Fatalf("read %d bundles under testdata/bundles; want the 13 it holds", len(dirs))
	}
}

// Nor may it reach any member the collector's own output type writes. The
// collector is a module of its own, which the engine does not import, so
// its type is read from its source: every JSON member of each of its
// structs is written at its level of one bundle, and the bundle is read.
func TestEveryMemberTheAWSCollectorWritesIsReadWithoutRefusal(t *testing.T) {
	const source = "../collect/aws/bundle.go"
	file, err := parser.ParseFile(gotoken.NewFileSet(), source, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	written := map[string][]string{}
	ast.Inspect(file, func(n ast.Node) bool {
		spec, ok := n.(*ast.TypeSpec)
		if !ok {
			return true
		}
		if s, ok := spec.Type.(*ast.StructType); ok {
			for _, f := range s.Fields.List {
				if f.Tag == nil {
					continue
				}
				tag, err := strconv.Unquote(f.Tag.Value)
				if err != nil {
					t.Fatal(err)
				}
				if name, _, _ := strings.Cut(reflect.StructTag(tag).Get("json"), ","); name != "" && name != "-" {
					written[spec.Name.Name] = append(written[spec.Name.Name], name)
				}
			}
		}
		return false
	})
	marker, description := "next", "deploys"
	raw := bundleOf(t, func(b map[string]any) {
		organizationMember(management, nil)(b)
		// what account:ListRegions answers, with --last-use
		withRegions(nil, everyRegion()...)(b)
		// a sign-in provider whose keys were read, and one whose were not
		b["saml_providers"] = []any{oktaProvider("other_keys", []any{"signature:" + keyOf("2")}), map[string]any{"Arn": oktaARN + "2", "keys_not_read": "iam:GetSAMLProvider was not answered"}}
		page := at(b, "pages", 0).(map[string]any)
		page["Marker"] = marker
		role := at(page, "Roles", 0).(map[string]any)
		role["Description"], role["MaxSessionDuration"] = description, 3600
		// what GetRole and the last-accessed job answer, with --last-use
		role["RoleLastUsed"] = map[string]any{"LastUsedDate": "2026-09-29T09:30:05Z", "Region": "eu-west-1"}
		role["PermissionsBoundary"] = map[string]any{"PermissionsBoundaryType": "Policy", "PermissionsBoundaryArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}
		role["ServiceLastAccessedDetails"] = map[string]any{"JobCompletionDate": "2026-10-02T18:00:09Z", "ServicesLastAccessed": []any{
			map[string]any{"ServiceNamespace": "s3", "ServiceName": "Amazon S3", "LastAuthenticated": "2026-09-29T09:30:05Z", "LastAuthenticatedRegion": "eu-west-1"},
		}}
		// and why either was not read, which a collector writes in its place
		role["last_use_not_read"], role["services_not_read"] = "iam:GetRole was not answered", "its last-accessed job failed, and AWS said no more"
	}, testRole{"deploy", githubTrust}, testRole{"team/ci", githubTrust})
	var b map[string]any
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	provider := maps.Clone(at(b, "saml_providers", 0).(map[string]any))
	maps.Copy(provider, at(b, "saml_providers", 1).(map[string]any))
	levels := map[string]map[string]any{
		"SAMLProvider": provider,
		"Bundle":       b, "Organization": at(b, "organization").(map[string]any), "Page": at(b, "pages", 0).(map[string]any),
		"Role": at(b, "pages", 0, "Roles", 0).(map[string]any), "Refused": at(b, "refused", 0).(map[string]any),
		"RoleLastUsed":               at(b, "pages", 0, "Roles", 0, "RoleLastUsed").(map[string]any),
		"PermissionsBoundary":        at(b, "pages", 0, "Roles", 0, "PermissionsBoundary").(map[string]any),
		"ServiceLastAccessedDetails": at(b, "pages", 0, "Roles", 0, "ServiceLastAccessedDetails").(map[string]any),
		"ServiceLastAccessed":        at(b, "pages", 0, "Roles", 0, "ServiceLastAccessedDetails", "ServicesLastAccessed", 0).(map[string]any),
		"Region":                     at(b, "regions", 0).(map[string]any),
	}
	for typ, names := range written {
		level, ok := levels[typ]
		if !ok {
			t.Errorf("%s writes the type %s, which no level here holds", source, typ)
			continue
		}
		for _, name := range names {
			if _, ok := level[name]; !ok {
				t.Errorf("the bundle does not write %s's member %q, which the collector writes", typ, name)
			}
		}
	}
	if len(written) != len(levels) {
		t.Errorf("%s writes %d types, %v; want the %d levels here", source, len(written), written, len(levels))
	}
	if err := folded(raw); err != nil {
		t.Errorf("the walk refuses the collector's members: %v", err)
	}
	if _, err := ReadBundle(raw); err != nil {
		t.Errorf("refused with %v", err)
	}
}

// A case variant written after the member it folds to is the one the
// decoder reads, so the bundle's format, provider, account or partition
// would be the variant's: the walk comes before they are weighed, and the
// refusal names the member, not the variant's value as the bundle's.
func TestAnAWSCaseVariantIsRefusedBeforeWhatItWouldSayIsWeighed(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/bundles/01-aws-service-linked-roles/bundle.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ member, of, written, after string }{
		{"Format", "format", `null`, `"format": "cloudarq.collect/v1",`},
		{"Provider", "provider", `"azure"`, `"provider": "aws",`},
		{"Account", "account", `"bad"`, `"account": "123456789012",`},
		{"PARTITION", "partition", `"aws:x"`, `"partition": "aws",`},
	} {
		if bytes.Count(raw, []byte(c.after)) != 1 {
			t.Fatalf("the bundle does not write %s once", c.after)
		}
		with := bytes.Replace(raw, []byte(c.after), []byte(c.after+" "+strconv.Quote(c.member)+": "+c.written+","), 1)
		want := "the bundle's top level holds the member " + strconv.Quote(c.member) + ", which differs from " + strconv.Quote(c.of) + " only by case, so this bundle is not as cloudarq-collect wrote it"
		if _, err := ReadBundle(with); err == nil || err.Error() != want {
			t.Errorf("%s after %s: refused with %v; want %q", c.member, c.of, err, want)
		}
	}
}

// The walk folds as the decoder does, and no wider: ß and ẞ, ﬆ and ﬅ, İ
// and ı fold, under Unicode's simple folding, to no ASCII letter, so the
// decoder reads a member so spelt as none it knows, and the walk passes it
// as it passes any member it does not know.
func TestTheAWSCaseWalkFoldsAsTheDecoderDoes(t *testing.T) {
	for _, c := range []struct {
		said, member, of string
		level            func(map[string]any) map[string]any
	}{
		{"pages[0].Roles[0]", "AßumeRolePolicyDocument", "AssumeRolePolicyDocument", func(b map[string]any) map[string]any { return at(b, "pages", 0, "Roles", 0).(map[string]any) }},
		{"refused[0]", "meßage", "message", func(b map[string]any) map[string]any { return at(b, "refused", 0).(map[string]any) }},
		{"refused[0]", "meẞage", "message", func(b map[string]any) map[string]any { return at(b, "refused", 0).(map[string]any) }},
		{"organization", "ﬆatus", "status", func(b map[string]any) map[string]any { return at(b, "organization").(map[string]any) }},
		{"organization", "ﬅatus", "status", func(b map[string]any) map[string]any { return at(b, "organization").(map[string]any) }},
		{"top level", "lİmits", "limits", func(b map[string]any) map[string]any { return b }},
		{"top level", "partıtion", "partition", func(b map[string]any) map[string]any { return b }},
	} {
		raw := bundleOf(t, func(b map[string]any) {
			organizationMember(management, nil)(b)
			c.level(b)[c.member] = "x"
		}, testRole{"deploy", githubTrust})
		var decoded collected
		if err := json.Unmarshal(raw, &decoded); err != nil {
			t.Fatal(err)
		}
		if decoded.Partition != "aws" || decoded.Organization.Status != orgMember || len(decoded.Limits) != 0 || decoded.Refused[0].Message != "not authorized" ||
			*(*decoded.Pages[0].Roles)[0].AssumeRolePolicyDocument != githubTrust {
			t.Errorf("%s: the decoder reads %s as %s, which it does not fold to", c.said, c.member, c.of)
		}
		if _, err := ReadBundle(raw); err != nil {
			t.Errorf("%s holding %s, which the decoder does not read: refused with %v", c.said, c.member, err)
		}
	}
}

// Every field of what the AWS reader decodes, at every depth, carries a
// plain JSON name in ASCII, no option, no "-", and none is untagged or
// embedded, so that the name the walk knows a member by is the name the
// decoder reads it by, and one casefold.SimpleFoldsTo folds as the decoder
// does: a change there fails here before it lets a variant be read.
func TestEveryFieldTheAWSReaderDecodesHasAPlainName(t *testing.T) {
	var plain func(t reflect.Type, path string)
	plain = func(typ reflect.Type, path string) {
		for typ.Kind() == reflect.Pointer || typ.Kind() == reflect.Slice {
			typ = typ.Elem()
		}
		if typ.Kind() != reflect.Struct {
			return
		}
		for i := range typ.NumField() {
			f := typ.Field(i)
			name, written := f.Tag.Lookup("json")
			switch {
			case f.Anonymous:
				t.Errorf("%s embeds %s", path, f.Type)
			case !written || name == "" || name == "-" || strings.Contains(name, ","):
				t.Errorf("%s.%s has the JSON name %q, written %v, which is not a plain name", path, f.Name, name, written)
			case slices.ContainsFunc([]byte(name), func(b byte) bool { return b >= utf8.RuneSelf }):
				t.Errorf("%s.%s has the JSON name %+q, not in ASCII, which casefold.SimpleFoldsTo does not fold", path, f.Name, name)
			}
			plain(f.Type, path+"."+name)
		}
	}
	plain(reflect.TypeFor[collected](), "collected")
}

// The walk knows a field by the name the decoder reads it by: its tag cut
// at the first comma, and none for a field tagged "-", which the decoder
// never reads. A variant of a name written with options is refused.
func TestTheAWSCaseWalkKnowsAFieldByItsJSONName(t *testing.T) {
	type tagged struct {
		Alias   *string `json:"alias,omitempty"`
		Skipped string  `json:"-"`
	}
	typ := reflect.TypeFor[tagged]()
	want := `the bundle's top level holds the member "ALIAS", which differs from "alias" only by case, so this bundle is not as cloudarq-collect wrote it`
	if err := foldedAs([]byte(`{"alias":"a","ALIAS":"b"}`), typ); err == nil || err.Error() != want {
		t.Errorf("a variant of a name written with options: refused with %v; want %q", err, want)
	}
	if err := foldedAs([]byte(`{"Skipped":"a","-":"b"}`), typ); err != nil {
		t.Errorf("members the decoder never reads: refused with %v", err)
	}
}

// The decoder reads a name spelt with the Kelvin sign as one spelt with k,
// as it reads the long s as s, and the walk folds it so too: the member is
// refused and named as it decodes, written as an escape or as the rune.
func TestTheAWSCaseWalkFoldsTheKelvinSignAsTheDecoderDoes(t *testing.T) {
	type kind struct {
		Kind string `json:"kind"`
	}
	want := `the bundle's top level holds the member "\u212aind", which differs from "kind" only by case, so this bundle is not as cloudarq-collect wrote it`
	for _, raw := range []string{`{"\u212Aind":"b"}`, "{\"\u212Aind\":\"b\"}"} {
		var decoded kind
		if err := json.Unmarshal([]byte(raw), &decoded); err != nil || decoded.Kind != "b" {
			t.Fatalf("%s: the decoder reads the kind %q, %v; want it read as kind", raw, decoded.Kind, err)
		}
		if err := foldedAs([]byte(raw), reflect.TypeFor[kind]()); err == nil || err.Error() != want {
			t.Errorf("%s: refused with %v; want %q", raw, err, want)
		}
	}
}

// A member written twice in one object is merged by the decoder, the first
// read where the second does not write over it, so a walk that saw only one
// of the two would let the other be read unrefused: the walk sees every
// member in order and refuses one written twice, naming it.
func TestAnAWSMemberWrittenTwiceIsRefusedByName(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/bundles/04-member-account/bundle.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReadBundle(raw); err != nil {
		t.Fatalf("the bundle every case starts from is refused: %v", err)
	}
	twice := func(member, of string) string {
		return "the bundle's " + of + " holds the member " + strconv.Quote(member) + " twice, and which of the two is meant is not known, so this bundle is not as cloudarq-collect wrote it"
	}
	for _, c := range []struct {
		said, want string
		edits      [][2]string
	}{
		{"an organization before the organization", twice("organization", "top level"), [][2]string{
			{`  "organization": {`, `  "organization": {"Feature_Set": "EVIL"},` + "\n" + `  "organization": {`},
			{`"feature_set": "ALL"`, `"other": "ALL"`},
		}},
		{"a role's name twice", twice("RoleName", "pages[0].Roles[0]"), [][2]string{
			{`"RoleName": "OrganizationAccountAccessRole",`, `"RoleName": "admin", "RoleName": "OrganizationAccountAccessRole",`},
		}},
		{"pages twice", twice("pages", "top level"), [][2]string{
			{`  "pages": [`, `  "pages": [],` + "\n" + `  "pages": [`},
		}},
		{"the account twice", twice("account", "top level"), [][2]string{
			{`"account": "123456789012",`, `"account": "123456789012", "account": "123456789012",`},
		}},
	} {
		with := raw
		for _, e := range c.edits {
			if bytes.Count(with, []byte(e[0])) != 1 {
				t.Fatalf("%s: the bundle does not write %s once", c.said, e[0])
			}
			with = bytes.Replace(with, []byte(e[0]), []byte(e[1]), 1)
		}
		if b, err := ReadBundle(with); err == nil || err.Error() != c.want {
			t.Errorf("%s: read the feature set %q, refused with %v; want %q", c.said, b.Organization.FeatureSet, err, c.want)
		}
	}
}

// The case walk costs a bounded multiple of the bundle it walks, however
// large a member it does not read: it looks only at the objects the reader
// reads, and never into the value of a member it does not know. A bundle of
// 2 MB, nearly all one unknown list of a million numbers, may cost the walk
// at most four times its size.
func TestTheAWSCaseWalkCostsABoundedMultipleOfTheBundle(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/bundles/01-aws-service-linked-roles/bundle.json")
	if err != nil {
		t.Fatal(err)
	}
	const items = 1 << 20
	unknown := append([]byte(`{"x_unknown":[0`), bytes.Repeat([]byte(",0"), items-1)...)
	raw = slices.Concat(unknown, []byte("],"), raw[bytes.IndexByte(raw, '{')+1:])
	if _, err := ReadBundle(raw); err != nil {
		t.Fatalf("the bundle every case starts from is refused: %v", err)
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	err = folded(raw)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatalf("the walk refuses it: %v", err)
	}
	cost, bound := after.TotalAlloc-before.TotalAlloc, 4*uint64(len(raw))
	t.Logf("the walk of %d bytes allocated %d bytes", len(raw), cost)
	if cost > bound {
		t.Errorf("the walk of %d bytes allocated %d bytes, more than %d, four times the bundle", len(raw), cost, bound)
	}
}

// So does a bundle of many small members: a few MB of unknown members at
// the top level, the same inside a role, or of empty roles, each costs the
// walk at most four times the bundle.
func TestTheAWSCaseWalkCostsABoundedMultipleOfManyMembers(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/bundles/01-aws-service-linked-roles/bundle.json")
	if err != nil {
		t.Fatal(err)
	}
	members := func(n int) []byte {
		var b []byte
		for i := range n {
			b = append(strconv.AppendQuote(b, strconv.Itoa(i)), ":0,"...)
		}
		return b
	}
	roles := bytes.Index(raw, []byte(`"Roles": [`)) + len(`"Roles": [`)
	role := roles + bytes.IndexByte(raw[roles:], '{') + 1
	for _, c := range []struct {
		said   string
		bundle []byte
	}{
		{"members at the top level", slices.Concat([]byte("{"), members(250_000), raw[bytes.IndexByte(raw, '{')+1:])},
		{"members in a role", slices.Concat(raw[:role], members(250_000), raw[role:])},
		{"empty roles", slices.Concat(raw[:roles], bytes.Repeat([]byte("{},"), 700_000), raw[roles:])},
	} {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		start := time.Now()
		err := folded(c.bundle)
		took := time.Since(start)
		runtime.ReadMemStats(&after)
		if err != nil {
			t.Errorf("%s: the walk refuses it: %v", c.said, err)
			continue
		}
		cost, bound := after.TotalAlloc-before.TotalAlloc, 4*uint64(len(c.bundle))
		t.Logf("%s: the walk of %d bytes allocated %d bytes in %v", c.said, len(c.bundle), cost, took)
		if cost > bound {
			t.Errorf("%s: the walk of %d bytes allocated %d bytes, more than %d, four times the bundle", c.said, len(c.bundle), cost, bound)
		}
	}
}

// The walk refuses JSON it cannot step through rather than loop on it, so
// that it is safe without the decoder before it.
func TestTheAWSCaseWalkRefusesWhatItCannotStepThrough(t *testing.T) {
	for _, raw := range []string{`{"pages":[:]}`, `{"pages":[{"Roles":[:]}]}`} {
		done := make(chan error, 1)
		go func() { done <- folded([]byte(raw)) }()
		select {
		case err := <-done:
			if err == nil {
				t.Errorf("%s: not refused", raw)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the walk has not returned in five seconds", raw)
		}
	}
}

// A bound holds for every name, not only ASCII ones, though a name with an
// escape or a byte past ASCII costs more: encoding/json decodes it once,
// into a string, and the walk copies it to look at it. A few MB of members
// named with a long s, with an escape, with distinct runes of two bytes, or
// with a byte that is not UTF-8 cost the walk 2.6, 2.9, 3.1 and 4.3 times
// the bundle; each is held to what it was measured to cost, rounded up to
// the next whole multiple of the bundle: 3, 3, 4 and 5 times. Where jsonread
// reads as encoding/json itself, whose decoder makes a token of every name
// and number, they cost 14.0, 12.1, 19.1 and 21.2 times, held the same way.
func TestTheAWSCaseWalkCostsABoundedMultipleOfAnyNames(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/bundles/01-aws-service-linked-roles/bundle.json")
	if err != nil {
		t.Fatal(err)
	}
	members := func(n int, name func(int) []byte) []byte {
		var b []byte
		for i := range n {
			b = append(append(append(b, '"'), name(i)...), `":0,`...)
		}
		return b
	}
	twoBytes := func(i int) []byte {
		const runes = 0x800 - 0x80
		return utf8.AppendRune(utf8.AppendRune(nil, rune(0x80+i%runes)), rune(0x80+i/runes%runes))
	}
	for _, c := range []struct {
		said  string
		name  func(int) []byte
		times uint64
		older uint64
	}{
		{"a long s", func(i int) []byte { return strconv.AppendInt([]byte("ſ"), int64(i), 10) }, 3, 15},
		{"an escape", func(i int) []byte { return strconv.AppendInt([]byte(`\u00e9`), int64(i), 10) }, 3, 13},
		{"distinct runes of two bytes", twoBytes, 4, 20},
		{"a byte that is not UTF-8", func(i int) []byte { return strconv.AppendInt([]byte{0x80}, int64(i), 10) }, 5, 22},
	} {
		if !jsonreadtest.OverJSONText {
			c.times = c.older
		}
		bundle := slices.Concat([]byte("{"), members(250_000, c.name), raw[bytes.IndexByte(raw, '{')+1:])
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		err := folded(bundle)
		runtime.ReadMemStats(&after)
		if err != nil {
			t.Errorf("%s: the walk refuses it: %v", c.said, err)
			continue
		}
		cost, bound := after.TotalAlloc-before.TotalAlloc, c.times*uint64(len(bundle))
		t.Logf("%s: the walk of %d bytes allocated %d bytes, %.1f times the bundle", c.said, len(bundle), cost, float64(cost)/float64(len(bundle)))
		if cost > bound {
			t.Errorf("%s: the walk of %d bytes allocated %d bytes, more than %d, %d times the bundle", c.said, len(bundle), cost, bound, c.times)
		}
	}
}

// A long name costs the walk what one decoding of it costs, however often
// the walk goes through its object: encoding/json decodes it once, a byte
// that is not UTF-8 read as the three of U+FFFD, into a string the walk
// neither keeps nor copies, since it is too long to be a name it knows; a
// name written twice is decoded each time it is written, found written
// twice as it is written, and decoded once more to be spelt, escaped, in
// the refusal. A million bytes that are not UTF-8 at the top level, in one
// name or two different, cost the walk 14.4 and 14.6 times the bundle, one
// of half a million written twice 36.5 times; of é, 1.0 times for one of
// half a million and 10.7 times for one of a quarter million written twice;
// of escaped é, 1.3 and 5.1 times. Each is held to what it was measured to
// cost, rounded up to the next whole multiple of the bundle: 15, 15, 37, 2,
// 11, 2 and 6 times.
func TestTheAWSCaseWalkCostsABoundedMultipleOfLongNames(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/bundles/01-aws-service-linked-roles/bundle.json")
	if err != nil {
		t.Fatal(err)
	}
	notUTF8 := func(n int) []byte { return bytes.Repeat([]byte{0x80}, n) }
	escaped := func(n int) []byte { return bytes.Repeat([]byte(`\`+"u00e9"), n) }
	runes := func(n int) []byte { return bytes.Repeat([]byte("é"), n) }
	for _, c := range []struct {
		said  string
		names [][]byte
		twice bool
		times uint64
	}{
		{"one name of 1,000,000 bytes not UTF-8", [][]byte{notUTF8(1_000_000)}, false, 15},
		{"two names of 500,000 bytes not UTF-8", [][]byte{append(notUTF8(499_999), 'a'), append(notUTF8(499_999), 'b')}, false, 15},
		{"a name of 500,000 bytes not UTF-8 written twice", [][]byte{notUTF8(500_000), notUTF8(500_000)}, true, 37},
		{"one name of 500,000 é", [][]byte{runes(500_000)}, false, 2},
		{"a name of 250,000 é written twice", [][]byte{runes(250_000), runes(250_000)}, true, 11},
		{"one name of 500,000 escaped é", [][]byte{escaped(500_000)}, false, 2},
		{"a name of 250,000 escaped é written twice", [][]byte{escaped(250_000), escaped(250_000)}, true, 6},
	} {
		var members []byte
		for _, name := range c.names {
			members = append(append(append(members, '"'), name...), `":0,`...)
		}
		bundle := slices.Concat([]byte("{"), members, raw[bytes.IndexByte(raw, '{')+1:])
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		err := folded(bundle)
		runtime.ReadMemStats(&after)
		if refused := err != nil && strings.Contains(err.Error(), " twice, "); refused != c.twice || err != nil && !refused {
			t.Errorf("%s: the walk answers %.80v", c.said, err)
			continue
		}
		cost, bound := after.TotalAlloc-before.TotalAlloc, c.times*uint64(len(bundle))
		t.Logf("%s: the walk of %d bytes allocated %d bytes, %.1f times the bundle", c.said, len(bundle), cost, float64(cost)/float64(len(bundle)))
		if cost > bound {
			t.Errorf("%s: the walk of %d bytes allocated %d bytes, more than %d, %d times the bundle", c.said, len(bundle), cost, bound, c.times)
		}
	}
}

// The walk holds of an object no more than a hash of each member's name
// while it goes through it, never the name, so what it keeps does not grow
// with what a name decodes to. A million short names, each with a byte that
// is not UTF-8 and so decoded, at the top level: the heap at its highest,
// sampled each millisecond with the collector run each time the heap grows
// by a tenth, stood above where it stood before the walk by 1.0 to 1.2
// times the bundle at 154ca87, which held one hash of each name, and by 4.3
// to 4.6 times at 433f498, which held each name decoded, and by 0.9 to 1.0
// times, once 1.5 on a loaded machine, where it holds a hash and a place.
// It is held to twice the bundle: 154ca87's highest and 0.8 of the bundle
// over it for the noise of sampling.
func TestTheAWSCaseWalkHoldsAHashOfEachNameNotTheName(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/bundles/01-aws-service-linked-roles/bundle.json")
	if err != nil {
		t.Fatal(err)
	}
	var members []byte
	for i := range 1_000_000 {
		members = append(strconv.AppendInt(append(members, '"', 0x80), int64(i), 10), `":0,`...)
	}
	bundle := slices.Concat([]byte("{"), members, raw[bytes.IndexByte(raw, '{')+1:])
	defer debug.SetGCPercent(debug.SetGCPercent(10))
	var m runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m)
	baseline, peak := m.HeapAlloc, m.HeapAlloc
	result := make(chan error, 1)
	go func() { result <- folded(bundle) }()
	for walking := true; walking; {
		select {
		case err = <-result:
			walking = false
		case <-time.After(time.Millisecond):
		}
		runtime.ReadMemStats(&m)
		peak = max(peak, m.HeapAlloc)
	}
	if err != nil {
		t.Fatalf("the walk refuses it: %v", err)
	}
	grew, bound := peak-baseline, 2*uint64(len(bundle))
	t.Logf("the walk of %d bytes raised the heap at its highest by %d bytes, %.2f times the bundle", len(bundle), grew, float64(grew)/float64(len(bundle)))
	if grew > bound {
		t.Errorf("the walk of %d bytes raised the heap at its highest by %d bytes, more than %d, twice the bundle", len(bundle), grew, bound)
	}
}

// The walk reads a name as encoding/json does: escapes, surrogate pairs, a
// surrogate alone and a byte that is not UTF-8.
func TestTheAWSCaseWalkDecodesANameAsTheDecoderDoes(t *testing.T) {
	for _, written := range []string{`"plain"`, `"RoleName"`, `"😀"`, `"\ud83dx"`, `"\ud83dA"`, `"\ude00"`, "\"\x80\xff\"", "\"\xed\xa0\x80\"",
		`"\"\\\/\b\f\n\r\t"`, `"ééſ"`, `"😀"`} {
		var want string
		if err := json.Unmarshal([]byte(written), &want); err != nil {
			t.Fatalf("%s: %v", written, err)
		}
		got, err := decode([]byte(written))
		if err != nil || string(got) != want {
			t.Errorf("%s: decoded %q, %v; encoding/json reads %q", written, got, err, want)
		}
	}
}

// The walk refuses a list or an object left open, and members or items
// with no comma between them, so that what it steps through is what the
// decoder reads.
func TestTheAWSCaseWalkRefusesWhatIsNotClosedOrNotSeparated(t *testing.T) {
	for _, raw := range []string{`{"x":[[[`, `{"a":1 "b":2}`, `{"pages":[{} {}]}`, `{"pages":[{},]}`, `{"pages":[{}`} {
		if err := folded([]byte(raw)); err == nil {
			t.Errorf("%s: not refused", raw)
		}
	}
}

// TestAMemberWrittenTwiceIsTheFirstNameReadAgain: writtenOnceEach refuses
// an object by the first member, in the order written, whose name as the
// decoder reads it an earlier member's was, and refuses none where no name
// is read twice. It sorts the keys of members whose hashes meet by their
// place, which no two keys share, so every sort that orders by place gives
// one order: slices.SortFunc's and eval.Sort's agree on every set of keys
// here. The objects are every one of up to three members and 3,000 drawn
// of up to 40, each also with its names read twice dropped, of names
// written plainly, escaped, past ASCII and not UTF-8; their keys are of
// the hash the walk takes, of one hash for every name, and of a hash of
// the name's length, so that hashes meet often and for names not alike.
func TestAMemberWrittenTwiceIsTheFirstNameReadAgain(t *testing.T) {
	written := []string{`"a"`, `"\u0061"`, `"b"`, `"\u0062"`, `"ab"`, `"a\u0062"`, `"é"`, `"\u00e9"`, "\"\x80\"", `"\ufffd"`}
	for i := range 30 {
		written = append(written, strconv.Quote("k"+strconv.Itoa(i)))
	}
	names := make([]string, len(written))
	for i, w := range written {
		if err := json.Unmarshal([]byte(w), &names[i]); err != nil {
			t.Fatalf("%s: %v", w, err)
		}
	}
	hashes := []func(string) uint64{
		nameHash[string],
		func(string) uint64 { return 0 },
		func(name string) uint64 { return uint64(len(name)) },
	}
	examined, refused := 0, 0
	check := func(members []int) {
		var raw []byte
		want, seen := "", map[string]bool{}
		for i, m := range members {
			if i > 0 {
				raw = append(raw, ',')
			}
			raw = append(append(raw, written[m]...), ":0"...)
			if want == "" && seen[names[m]] {
				want = twice(names[m]).Error()
			}
			seen[names[m]] = true
		}
		raw = slices.Concat([]byte("{"), raw, []byte("}"))
		n, place := len(members), bits.Len(uint(len(members)))
		byPlace := func(a, b int) int { return a&(1<<place-1) - b&(1<<place-1) }
		for _, hash := range hashes {
			var keys []int
			if n > 1 {
				for i, m := range members {
					keys = append(keys, int(hash(names[m])<<place|uint64(i)))
				}
			}
			unstable, stable := slices.Clone(keys), slices.Clone(keys)
			slices.SortFunc(unstable, byPlace)
			eval.Sort(stable, byPlace)
			if !slices.Equal(unstable, stable) {
				t.Errorf("%s: slices.SortFunc orders the keys by place %x, eval.Sort %x", raw, unstable, stable)
			}
			got := ""
			if err := writtenOnceEach(raw, keys, place); err != nil {
				got = err.Error()
			}
			if got != want {
				t.Errorf("%s: refused with %q; want %q", raw, got, want)
			}
			examined++
			if got != "" {
				refused++
			}
		}
	}
	var every func(members []int)
	every = func(members []int) {
		check(members)
		if len(members) < 3 {
			for m := range 10 {
				every(append(slices.Clone(members), m))
			}
		}
	}
	every(nil)
	draw := rand.New(rand.NewPCG(1, 2))
	for range 3000 {
		members := make([]int, 4+draw.IntN(37))
		for i := range members {
			members[i] = draw.IntN(len(written))
		}
		check(members)
		seen := map[string]bool{}
		check(slices.DeleteFunc(members, func(m int) bool {
			again := seen[names[m]]
			seen[names[m]] = true
			return again
		}))
	}
	if refused == 0 || refused == examined {
		t.Errorf("%d of %d objects and keys refused", refused, examined)
	}
	t.Logf("%d objects and keys examined, %d refused", examined, refused)
}

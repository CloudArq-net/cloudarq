package report

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
)

// Removing a role's trust: where AWS recorded a role unused for the 90
// days that end four hours before the read, its findings offer to replace
// its trust policy with one that lets no one in (aws.LetNoOneIn), proven as
// a fix is, apart from the fixes of its ways in. The bundles below were
// collected at 2026-10-02T18:00:00Z (bundleOf).

// removalShape is a role's "removal" as the findings write it.
type removalShape struct {
	Status   string `json:"status"`
	Check    string `json:"check"`
	Sentence string `json:"sentence"`
	Spans    []Span `json:"spans"`
	Policy   string `json:"policy"`
	SHA256   string `json:"sha256"`
	After    *struct {
		Sentence string `json:"sentence"`
	} `json:"after"`
}

// roleRemoval is the findings' first role's "removal" as written, nil when
// it writes none, the role's document digest, and the fixes of every way of
// its answer, in order, as written.
func roleRemoval(t *testing.T, bundle []byte) (*removalShape, string, []json.RawMessage, []byte) {
	t.Helper()
	raw := Findings(bundle, nil, "cloudarq test")
	var f struct {
		Error string `json:"error"`
		Roles []struct {
			DocumentSHA256 string          `json:"document_sha256"`
			Removal        json.RawMessage `json:"removal"`
			Answer         struct {
				Grants []struct {
					Populations []struct {
						Way *struct {
							Fix json.RawMessage `json:"fix"`
						} `json:"way"`
					} `json:"populations"`
				} `json:"grants"`
			} `json:"answer"`
		} `json:"roles"`
	}
	if err := json.Unmarshal(raw, &f); err != nil || f.Error != "" || !ofOneRole(len(f.Roles), raw) {
		t.Fatalf("the findings are not one role's: %v\n%s", err, raw)
	}
	role := f.Roles[0]
	var fixes []json.RawMessage
	for _, g := range role.Answer.Grants {
		for _, p := range g.Populations {
			if p.Way != nil {
				fixes = append(fixes, p.Way.Fix)
			}
		}
	}
	if role.Removal == nil {
		return nil, role.DocumentSHA256, fixes, raw
	}
	var r removalShape
	if err := json.Unmarshal(role.Removal, &r); err != nil {
		t.Fatalf("the role's removal is not an object: %v\n%s", err, raw)
	}
	return &r, role.DocumentSHA256, fixes, raw
}

// unusedRole is an edit that gives the bundle's first role no use AWS
// recorded, made in 2024, in an account whose Regions AWS tracks: a role
// unused for the 90 days.
var unusedRole = inTrackedRegions(lastUsedOf(map[string]any{}, "2024-01-02T03:04:05Z"))

// A role unused for 90 days is offered its trust removed: the policy that
// replaces its own, whole, as aws.LetNoOneIn writes it, and its digest;
// what that stops, and how to put the trust back. The fixes of its ways in
// are the ones a role used last week has, byte for byte: the offer is
// beside them, not one of them.
func TestARoleUnusedFor90DaysIsOfferedItsTrustRemoved(t *testing.T) {
	r, documentDigest, fixes, raw := roleRemoval(t, bundleOf(t, unusedRole, testRole{"deploy", githubAndStranger}))
	if r == nil {
		t.Fatalf("a role unused for 90 days is offered no removal:\n%s", raw)
	}
	replacement, err := aws.LetNoOneIn([]byte(githubAndStranger))
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != "proven" || r.Check != "" || r.Policy != string(replacement) || r.SHA256 != digest(replacement) {
		t.Errorf("the removal is %+v, want proven with the policy\n%s", r, replacement)
	}
	saved, reason, replaced := strings.Index(r.Sentence, "First save the role's trust policy as it is now."), strings.Index(r.Sentence, "may have left no record"), strings.Index(r.Sentence, "replace the whole of its trust policy")
	if saved != 0 || reason < saved || replaced < reason {
		t.Errorf("the sentence %q does not have the policy saved, and the Regions left open named, before it is replaced", r.Sentence)
	}
	for _, want := range []string{"lets no one in", "90 days that end four hours before this read", "stops", "Revoke active sessions", "To put the trust back", documentDigest} {
		if !strings.Contains(r.Sentence, want) {
			t.Errorf("the sentence %q does not say %q", r.Sentence, want)
		}
	}
	if spoken := spansText(r.Spans); spoken != r.Sentence {
		t.Errorf("the spans say %q and the sentence %q", spoken, r.Sentence)
	}
	var code []string
	for _, s := range r.Spans {
		if s.Mark == "code" {
			code = append(code, s.Text)
		}
	}
	if want := []string{"AWSRevokeOlderSessions", "aws iam update-assume-role-policy", "AWSRevokeOlderSessions", documentDigest}; !slices.Equal(code, want) {
		t.Errorf("the sentence marks %q as code, want %q", code, want)
	}
	// the headline the replacement opens on is the rings' own, "Nothing
	// outside your company can assume this role.", which is less than the
	// offer proves, so the offer says it in its own words and carries none
	if r.After != nil {
		t.Errorf("the removal carries the headline %q", r.After.Sentence)
	}
	_, _, usedFixes, _ := roleRemoval(t, bundleOf(t, inTrackedRegions(lastUsedOf(map[string]any{"LastUsedDate": "2026-09-29T09:30:05Z", "Region": "eu-west-1"}, "2024-01-02T03:04:05Z")),
		testRole{"deploy", githubAndStranger}))
	if len(fixes) == 0 || len(fixes) != len(usedFixes) {
		t.Fatalf("%d fixes unused and %d used", len(fixes), len(usedFixes))
	}
	for i := range fixes {
		if !bytes.Equal(fixes[i], usedFixes[i]) {
			t.Errorf("way %d's fix moved with the removal:\n%s\n%s", i+1, fixes[i], usedFixes[i])
		}
	}
}

// Only a role unused for 90 days is offered it: not one used within them,
// one whose account's Regions were not read, or one whose use was not read.
func TestOnlyARoleUnusedFor90DaysIsOfferedItsTrustRemoved(t *testing.T) {
	for name, edit := range map[string]func(map[string]any){
		"used three days before": inTrackedRegions(lastUsedOf(map[string]any{"LastUsedDate": "2026-09-29T09:30:05Z", "Region": "eu-west-1"}, "2024-01-02T03:04:05Z")),
		"the Regions not read":   lastUsedOf(map[string]any{}, "2024-01-02T03:04:05Z"),
		"its use not read":       inTrackedRegions(nil),
	} {
		if r, _, _, raw := roleRemoval(t, bundleOf(t, edit, testRole{"deploy", githubTrust})); r != nil || bytes.Contains(raw, []byte(`"removal":`)) {
			t.Errorf("%s: offered %+v", name, r)
		}
	}
}

// Where the engine cannot prove the replacement, nothing is offered, and
// the removal says why: a Version IAM refuses, which the policy that would
// replace it keeps; a trust policy the engine does not read; and a role AWS
// manages, whose trust nobody in the account can edit.
func TestARemovalTheEngineCannotProveIsNotOffered(t *testing.T) {
	for _, c := range []struct {
		name, role, document, check, says string
	}{
		{"a Version IAM refuses", "deploy", strings.Replace(githubTrust, `"2012-10-17"`, `"2013-10-17"`, 1), "parse", "2013-10-17"},
		{"a policy not read", "deploy", `{"Statement":`, "parse", "not read"},
		{"a role AWS manages", "aws-service-role/support.amazonaws.com/AWSServiceRoleForSupport", serviceLinkedTrust("support.amazonaws.com"), "managed", "support.amazonaws.com"},
	} {
		r, _, _, raw := roleRemoval(t, bundleOf(t, unusedRole, testRole{c.role, c.document}))
		if use, _ := useWritten(t, raw); use == nil || strings.Contains(use.Sentence, "trust can be removed") {
			t.Errorf("%s: no removal is offered, and the use is %+v", c.name, use)
		}
		if r == nil || r.Status != "unproven" || r.Check != c.check || r.Policy != "" || r.SHA256 != "" || r.After != nil ||
			!strings.HasPrefix(r.Sentence, "No removal of this role's trust the engine can prove: ") || !strings.Contains(r.Sentence, c.says) {
			t.Errorf("%s: removal %+v\n%s", c.name, r, raw)
		}
	}
}

// A role whose trust policy already lets no one in is offered no removal:
// the removal's own policy, applied to the role and read again, or any
// other that makes no grant but a Deny. Its use still says it went unused,
// and no longer that its trust can be removed. A policy the engine does not
// read whole is not one of them, though what it reads lets no one in: the
// removal of the rest is offered as before, or says why it is not.
func TestARoleThatLetsNoOneInIsOfferedNoRemoval(t *testing.T) {
	first, _, _, raw := roleRemoval(t, bundleOf(t, unusedRole, testRole{"deploy", githubAndStranger}))
	if first == nil || first.Status != "proven" {
		t.Fatalf("the role is offered no removal to apply:\n%s", raw)
	}
	const deny = `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":{"AWS":"arn:aws:iam::444455556666:root"},"Action":"sts:AssumeRole"}]}`
	for name, document := range map[string]string{
		"the removal's own policy": first.Policy,
		"another Deny alone":       deny,
	} {
		r, _, _, raw := roleRemoval(t, bundleOf(t, unusedRole, testRole{"deploy", document}))
		if r != nil || bytes.Contains(raw, []byte(`"removal":`)) {
			t.Errorf("%s: offered %+v", name, r)
		}
		use, _ := useWritten(t, raw)
		if use == nil || use.Unused90Days != "yes" || strings.Contains(use.Sentence, "trust can be removed") {
			t.Errorf("%s: use %+v", name, use)
		}
	}
	for _, c := range []struct{ name, document, status string }{
		{"an Effect not read", strings.Replace(deny, `"Deny"`, `"deny"`, 1), "proven"},
		{"a member not read", strings.Replace(deny, `"Statement"`, `"Statments":[],"Statement"`, 1), "proven"},
		{"a statement not read", strings.Replace(deny, `"Statement":[`, `"Statement":[7,`, 1), "proven"},
		{"Statement twice", strings.Replace(deny, `"Statement":[`, `"Statement":[],"Statement":[`, 1), "proven"},
		{"no Statement", `{"Version":"2012-10-17"}`, "unproven"},
		{"an empty Statement", `{"Version":"2012-10-17","Statement":[]}`, "proven"},
		{"a Version IAM refuses", strings.Replace(deny, `"2012-10-17"`, `"2013-10-17"`, 1), "unproven"},
		{"an Allow that lets no one assume it", strings.Replace(strings.Replace(deny, `"Deny"`, `"Allow"`, 1), "sts:AssumeRole", "sts:TagSession", 1), "proven"},
		{"an Allow that lists no principal", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":[]},"Action":"sts:AssumeRole"}]}`, "proven"},
		{"not JSON", `{"Statement":`, "unproven"},
	} {
		r, _, _, raw := roleRemoval(t, bundleOf(t, unusedRole, testRole{"deploy", c.document}))
		if r == nil || r.Status != c.status {
			t.Errorf("%s: removal %+v, want %s\n%s", c.name, r, c.status, raw)
		}
	}
}

// IAM keeps two paths for the roles AWS makes, /aws-service-role/ and
// /aws-reserved/, and nobody in the account can edit the trust of a role
// there, so no removal is offered of one, whatever its trust says and
// whether the bundle writes its path or its ARN alone holds it. A role of
// the same name on another path is the account's own.
func TestARoleOnAPathIAMKeepsForAWSIsOfferedNoRemoval(t *testing.T) {
	const (
		lead     = "No removal of this role's trust the engine can prove: "
		center   = lead + "IAM Identity Center made this role for a permission set, and it cannot be edited in IAM. Change who has the permission set in IAM Identity Center."
		name     = "AWSReservedSSO_Admin_0123456789abcdef"
		twoTrust = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":["autoscaling.amazonaws.com","ec2.amazonaws.com"]},"Action":"sts:AssumeRole"}]}`
	)
	kept := func(path string) string {
		return lead + "this role is on the path " + path + ", which IAM keeps for the roles AWS makes, so nobody in this account can edit its trust policy."
	}
	federated := samlTrust(`{"Federated":"` + identityCenterProvider + `"}`)
	for _, c := range []struct{ name, role, document, want string }{
		{"Identity Center's, with a Region", "aws-reserved/sso.amazonaws.com/eu-west-1/" + name, federated, center},
		{"Identity Center's, with no Region", "aws-reserved/sso.amazonaws.com/" + name, federated, center},
		{"another of AWS's own", "aws-reserved/other.amazonaws.com/Other", serviceTrust, kept("/aws-reserved/")},
		{"a service's, whose trust names a second one", "aws-service-role/autoscaling.amazonaws.com/AWSServiceRoleForAutoScaling", twoTrust, kept("/aws-service-role/")},
		{"the account's own, of such a name", "team/" + name, federated, ""},
		{"on a path that only begins alike", "aws-reserved-not/sso.amazonaws.com/" + name, federated, ""},
	} {
		for _, written := range []bool{true, false} {
			r, _, _, raw := roleRemoval(t, bundleOf(t, func(b map[string]any) {
				unusedRole(b)
				if !written {
					delete(at(b, "pages", 0, "Roles", 0).(map[string]any), "Path")
				}
			}, testRole{c.role, c.document}))
			use, _ := useWritten(t, raw)
			if use == nil || use.Unused90Days != "yes" || strings.Contains(use.Sentence, "trust can be removed") != (c.want == "") {
				t.Errorf("%s, its path written %t: use %+v", c.name, written, use)
			}
			switch {
			case r == nil:
				t.Errorf("%s, its path written %t: no removal is written", c.name, written)
			case c.want == "" && r.Status != "proven":
				t.Errorf("%s, its path written %t: removal %+v, want proven", c.name, written, r)
			case c.want != "" && (r.Status != "unproven" || r.Check != "managed" || r.Policy != "" || r.Sentence != c.want):
				t.Errorf("%s, its path written %t: removal %+v, want unproven\n%s", c.name, written, r, c.want)
			}
		}
	}
}

// A role IAM no longer held when its last-accessed job was asked for is
// gone: its trust cannot be removed, so none is offered, and its use says
// that it is gone. Another role's being gone says nothing of it.
func TestARoleGoneSinceItWasListedIsOfferedNoRemoval(t *testing.T) {
	const gone = "IAM no longer held this role when its last-accessed job was asked for"
	for i, name := range []string{"deploy", "deploy-2"} {
		said := saidOfRole(t, bundleOf(t, func(b map[string]any) {
			unusedRole(b)
			at(b, "pages", 0, "Roles", i).(map[string]any)["services_not_read"] = gone
		}, testRole{"deploy", githubTrust}, testRole{"deploy-2", githubTrust}), "deploy")
		if said.use == nil || said.use.Unused90Days != "yes" || strings.HasSuffix(said.use.Sentence, ": "+gone+".") != (i == 0) || strings.Contains(said.use.Sentence, gone) != (i == 0) {
			t.Errorf("%s is gone: use %+v", name, said.use)
		}
		if r := said.removal; (r == nil) != (i == 0) || r != nil && r.Status != "proven" {
			t.Errorf("%s is gone: removal %+v", name, r)
		}
	}
}

// AWS shows a principal of a trust policy by its unique ID once it is
// deleted, and says that the ID must then be replaced in the policy, so
// the way back says that the saved policy may not be taken as it is.
func TestTheWayBackSaysWhereThePolicyNamesADeletedPrincipal(t *testing.T) {
	const says = " The policy names a principal by its unique ID, as AWS shows one that was deleted, so IAM may refuse the saved policy until that ID is replaced or taken out."
	for principal, want := range map[string]bool{
		"AROAEXAMPLEDELETED123": true, "AIDAEXAMPLEDELETED123": true,
		"444455556666": false, "arn:aws:iam::444455556666:role/AROAEXAMPLEDELETED123": false, "*": false, "arolla": false, "AROAexampledeleted": false,
	} {
		r, _, _, raw := roleRemoval(t, bundleOf(t, unusedRole, testRole{"deploy", strings.Replace(strangerTrust, "arn:aws:iam::444455556666:root", principal, 1)}))
		if r == nil || r.Status != "proven" || strings.Contains(r.Sentence, says) != want {
			t.Errorf("%s: removal %+v, want the caution %t\n%s", principal, r, want, raw)
		}
	}
}

// The replacement is offered only once it is read again and every check
// holds, each refusing it for its own reason: it does not read, it has a
// fault the role's policy does not, it lets someone in, or it makes a grant
// that is not a Deny, though that one lets no one in.
func TestAReplacementIsReadAgainBeforeItIsOffered(t *testing.T) {
	noOne := strings.Replace(strangerTrust, "sts:AssumeRole", "sts:TagSession", 1)
	good, err := aws.LetNoOneIn([]byte(strangerTrust))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ name, policy, replacement, check string }{
		{"the engine's own", strangerTrust, string(good), ""},
		{"not JSON", strangerTrust, `{"Statement":`, "parse"},
		{"a new fault", strangerTrust, strings.Replace(string(good), `"Statement"`, `"Statments": [], "Statement"`, 1), "parse"},
		{"the role's own policy, which lets one in", strangerTrust, strangerTrust, "owner"},
		{"the role's own Allow, which lets no one in", noOne, noOne, "grants"},
	} {
		b, err := ReadBundle(bundleOf(t, unusedRole, testRole{"deploy", c.policy}))
		if err != nil {
			t.Fatal(err)
		}
		_, p := b.answered(b.Roles[0], nil)
		r := replacedBy([]byte(c.replacement), p, digest([]byte(c.policy)), "")
		if want := c.check == ""; (r.Status == "proven") != want || (r.Policy == c.replacement) != want || (r.SHA256 == digest([]byte(c.replacement))) != want || r.Check != c.check {
			t.Errorf("%s: %+v, want the check %q", c.name, r, c.check)
		}
	}
}

func spansText(spans []Span) string {
	var b strings.Builder
	for _, s := range spans {
		b.WriteString(s.Text)
	}
	return b.String()
}

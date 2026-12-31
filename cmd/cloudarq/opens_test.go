package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/report"
)

// opensCase is one row of the check's table of cases, and the plan that holds
// it: what the command says of each door it names, what it must say beside
// it, and the code it exits with. A plan is Terraform's own but where
// testdata/opens/rationale.md says it was written by hand.
type opensCase struct {
	row   string
	plan  string
	flags []string
	exit  int
	// doors are the doors named, "<answer> <address>", in the order printed.
	doors []string
	says  []string
	never []string
}

const (
	anyoneOnGitHub = "Anyone on GitHub can assume this role; no condition confines its tokens to one owner."
	acmeOnGitHub   = "github:acme can assume this role and is not declared as yours."
	lastLine       = "This reads who gets in, not what a role may do once somebody is in."
)

var opensCases = []opensCase{
	{row: "1", plan: "01-one-environment-to-the-whole-repository", exit: 3, doors: []string{"opens aws_iam_role.deploy"},
		says: []string{"This change opens 1 door.", acmeOnGitHub, "whose sub matches repo:acme/app:*.", `"sub": "repo:acme/app:ref:refs/heads/`}},
	{row: "2", plan: "02-the-whole-repository-to-one-environment", says: []string{"This change opens no new door.", "1 role compared."}},
	{row: "3", plan: "03-the-same-meaning-in-other-text", says: []string{"This change opens no new door.", "5 roles compared."}},
	{row: "4", plan: "04-the-subject-is-taken-out", exit: 3, doors: []string{"opens aws_iam_role.deploy"}, says: []string{anyoneOnGitHub}},
	{row: "5", plan: "05-the-slash-is-lost", exit: 3, doors: []string{"opens aws_iam_role.deploy"},
		says: []string{anyoneOnGitHub, `"sub": "repo:acme-another/`}, never: []string{`"sub": "repo:acme/`, "repo:acme/*"}},
	{row: "6", plan: "06-a-claim-may-be-missing", exit: 3, doors: []string{"opens aws_iam_role.every", "opens aws_iam_role.ifexists"},
		says: []string{"It carries no environment", "It carries no aws:PrincipalOrgID"}, never: []string{`"environment"`, `"aws:PrincipalOrgID"`}},
	{row: "6, a subject no token lacks", plan: "06-the-subject-is-never-missing", exit: 4, doors: []string{"can't-tell aws_iam_role.deploy"}},
	{row: "7", plan: "07-a-deny-is-taken-out", exit: 3, doors: []string{"opens aws_iam_role.deploy"}, says: []string{`"sub": "repo:acme/app:pull_request"`}},
	{row: "7, no caller found", plan: "07-a-deny-not-read-is-taken-out", exit: 4, doors: []string{"can't-tell aws_iam_role.deploy"},
		says: []string{"What it trusts changes. Nobody new was found who gets in, but it can't be ruled out."}, never: []string{"whole account"}},
	{row: "8", plan: "08-a-deny-or-a-condition-is-added", says: []string{"This change opens no new door.", "2 roles compared."}},
	{row: "9", plan: "09-more-of-an-account-or-another-one", exit: 3, doors: []string{"opens aws_iam_role.another", "opens aws_iam_role.whole"},
		says: []string{"aws:777788889999 can assume this role and is not declared as yours.", "aws:444455556666 can assume this role and is not declared as yours."}},
	{row: "10", plan: "10-opens-for-one-narrows-for-another", exit: 3, doors: []string{"opens aws_iam_role.deploy"},
		says: []string{acmeOnGitHub, "A caller that no longer gets in:", `"aws:PrincipalAccount": "444455556666"`}},
	{row: "11", plan: "11-new-roles", exit: 3, doors: []string{"opens aws_iam_role.account", "opens aws_iam_role.anyone", "opens aws_iam_role.repository"},
		says: []string{"This change opens 3 doors.", "Anyone on AWS can assume this role; no condition confines callers to one account or organisation."}},
	{row: "12", plan: "12-a-new-role-for-a-service", doors: []string{"passes aws_iam_role.function"},
		says: []string{"Nothing new fails this check. Who newly gets in is named below.", "lambda.amazonaws.com can assume this role for functions in this account, among other uses; who can make it act is not read."}},
	{row: "12, any customer's service", plan: "12-a-service-any-customer-can-use", doors: []string{"passes aws_iam_role.notify", "passes aws_iam_role.trail"},
		says: []string{"Nothing new fails this check. Who newly gets in is named below.", "sns.amazonaws.com can assume this role; who can make it act is not read."}},
	{row: "13", plan: "13-a-role-is-deleted", says: []string{"This change opens no new door.", "1 role compared."}},
	{row: "14", plan: "14-replaced", exit: 3, doors: []string{"opens aws_iam_role.first", "passes aws_iam_role.second"}, says: []string{"2 roles compared."}},
	{row: "15", plan: "15-forgotten", doors: []string{"passes aws_iam_role.deploy"}, says: []string{"This change opens no new door.", "Terraform forgets it and doesn't delete it: it stays as it is."}},
	{row: "16, moved", plan: "16-moved", exit: 3, doors: []string{"opens aws_iam_role.wider"}, says: []string{"2 roles compared."}, never: []string{"aws_iam_role.kept"}},
	{row: "16, imported", plan: "16-imported", exit: 3, doors: []string{"opens aws_iam_role.wider"}, never: []string{"aws_iam_role.kept"}},
	{row: "17", plan: "17-known-only-after-apply", exit: 4, doors: []string{"can't-tell aws_iam_openid_connect_provider.github", "can't-tell aws_iam_role.deploy"},
		says: []string{"known only after apply", "It waits for aws_iam_openid_connect_provider.github."}},
	{row: "18", plan: "18-the-policy-now-cannot-be-read", exit: 4, doors: []string{"can't-tell aws_iam_role.deploy"}, says: []string{"What the role trusts now can't be read", acmeOnGitHub}},
	{row: "19", plan: "19-no-policy-aws-would-take", exit: 4,
		doors: []string{"can't-tell aws_iam_role.effect", "can't-tell aws_iam_role.empty", "can't-tell aws_iam_role.noprincipal"},
		says:  []string{"Its new trust policy can't be read here, or AWS wouldn't accept it."}},
	{row: "20", plan: "20-a-condition-not-read-the-same-in-both", says: []string{"This change opens no new door."}},
	{row: "21", plan: "21-a-condition-not-read-and-another-change", exit: 3, doors: []string{"opens aws_iam_role.beside", "can't-tell aws_iam_role.under"},
		says: []string{"aws:444455556666 can assume this role and is not declared as yours."}},
	{row: "21, only under it", plan: "21-only-under-a-condition-not-read", exit: 4, doors: []string{"can't-tell aws_iam_role.deploy"}},
	{row: "22", plan: "22-sensitive", exit: 3, doors: []string{"can't-tell aws_iam_role.broken", "opens aws_iam_role.wider"},
		says: []string{"sensitive"}, never: []string{"quietowner"}},
	{row: "23", plan: "23-a-new-identity-provider", exit: 4, doors: []string{"can't-tell aws_iam_openid_connect_provider.github"},
		says: []string{"No new door was found, but not everything in this plan could be checked.\n", "A new identity provider. Roles outside this plan may trust it already.", "0 roles in this plan."}},
	{row: "23, whatever counts", plan: "23-a-new-identity-provider", flags: []string{"--fail-on", "anyone"}, exit: 4, doors: []string{"can't-tell aws_iam_openid_connect_provider.github"}},
	{row: "24", plan: "24-an-identity-provider-is-changed", exit: 4,
		doors: []string{"can't-tell aws_iam_openid_connect_provider.address", "can't-tell aws_iam_openid_connect_provider.audience", "can't-tell aws_iam_saml_provider.document"},
		says:  []string{"Roles outside this plan may trust it."}},
	{row: "25", plan: "25-types-not-compared-yet", exit: 4,
		doors: []string{"can't-tell awscc_iam_role.control", "can't-tell azuread_application_federated_identity_credential.ci", "can't-tell google_iam_workload_identity_pool_provider.ci"},
		says:  []string{"awscc_iam_role is not compared yet."}},
	{row: "26", plan: "26-types-not-compared-unchanged", says: []string{"This change opens no new door.", "0 roles in this plan.", "3 resources"}, never: []string{"awscc", "azuread", "google"}},
	{row: "27", plan: "27-permissions-tags-and-a-boundary", says: []string{"This change opens no new door.", "1 role compared."}, never: []string{"aws_iam_role"}},
	{row: "28", plan: "28-errored", exit: 4, doors: []string{"can't-tell the plan"}, says: []string{"errored"}},
	{row: "28, and a door opens", plan: "28-errored-and-a-door-opens", exit: 3, doors: []string{"can't-tell the plan", "opens aws_iam_role.deploy"}},
	{row: "28, not complete", plan: "28-not-complete", exit: 4, doors: []string{"can't-tell the plan"}, says: []string{"not complete"}},
	{row: "29", plan: "29-ten-roles", exit: 3, doors: []string{"can't-tell aws_iam_role.hidden", "opens aws_iam_role.opens"}, says: []string{"10 roles compared."}},
	{row: "30", plan: "30-every-instance-is-a-door", exit: 3, doors: []string{"opens aws_iam_role.counted[1]", `opens module.ci.aws_iam_role.door["blue"]`}, says: []string{"4 roles compared."}},
	{row: "31", plan: "31-no-role", says: []string{"This change opens no new door.", "0 roles in this plan.", "3 resources"}},
	{row: "35", plan: "35-a-whole-account-becomes-one-role", exit: 4, doors: []string{"can't-tell aws_iam_role.own", "can't-tell aws_iam_role.person"},
		says: []string{"No new door was found, but not everything in this plan could be checked.", "3 roles compared.", "It trusted a whole account and now trusts less of it. A role or user of the role's own account that is named by itself gets in without a permission of its own; through the whole account it needs one. Whether this one had it isn't in the plan."}, never: []string{"444455556666"}},
	{row: "36", plan: "36-an-identity-provider-is-deleted", doors: []string{"passes aws_iam_openid_connect_provider.github"}, says: []string{"This change opens no new door.", "deleted"}},
	{row: "36, it gets another name", plan: "36-an-identity-provider-gets-another-name", exit: 4, doors: []string{"can't-tell aws_iam_saml_provider.document"},
		says: []string{"A new identity provider. Roles outside this plan may trust it already."}},
	{row: "37", plan: "37-only-the-thumbprints-change", exit: 4, doors: []string{"can't-tell aws_iam_openid_connect_provider.github"}, says: []string{"Only the thumbprints of this identity provider change."}},
	{row: "38", plan: "38-a-replaced-role-gets-another-name", exit: 3, doors: []string{"passes aws_iam_role.same", "opens aws_iam_role.wider"},
		says: []string{"It is replaced, and its name changes from same to same-2.", "It is replaced, and its name changes from wider to wider-2."}},
	{row: "39", plan: "39-the-roles-own-account-comes-in", exit: 3, doors: []string{"opens aws_iam_role.deploy"},
		says: []string{"aws:111122223333 can assume this role and is not declared as yours.", "This is the role's own account: --owner aws:111122223333 marks it as yours."}},
	{row: "39, declared", plan: "39-the-roles-own-account-comes-in", flags: []string{"--owner", "aws:111122223333"}, exit: 3, doors: []string{"opens aws_iam_role.deploy"}, never: []string{"marks it as yours"}},
	{row: "40", plan: "40-open-before-and-after", doors: []string{"still-open aws_iam_role.narrower", "still-open aws_iam_role.sid", "still-open aws_iam_role.unchanged"},
		says:  []string{"This change opens no new door. 3 roles were open before it and stay open.\n", anyoneOnGitHub, "6 roles compared."},
		never: []string{"Anyone on AWS", "aws_iam_role.company", "aws_iam_role.other", "aws_iam_role.unread", "more"}},
	{row: "40, and another door opens", plan: "40-open-before-and-another-door-opens", exit: 3, doors: []string{"opens aws_iam_role.wider", "still-open aws_iam_role.deploy"},
		says: []string{"This change opens 1 door. 1 role was open before it and stays open.\n"}, never: []string{"aws_iam_role.gone"}},
	{row: "40, more than ten", plan: "40-more-than-ten", doors: []string{"still-open aws_iam_role.r00", "still-open aws_iam_role.r01", "still-open aws_iam_role.r02", "still-open aws_iam_role.r03", "still-open aws_iam_role.r04",
		"still-open aws_iam_role.r05", "still-open aws_iam_role.r06", "still-open aws_iam_role.r07", "still-open aws_iam_role.r08", "still-open aws_iam_role.r09"},
		says: []string{"This change opens no new door. 22 roles were open before it and stay open.\n", "\n\nand 12 more\n\n"}},
	{row: "40, whatever counts", plan: "40-open-before-and-another-door-opens", flags: []string{"--fail-on", "anyone"}, doors: []string{"passes aws_iam_role.wider", "still-open aws_iam_role.deploy"},
		says: []string{"Nothing new fails this check. Who newly gets in is named below. 1 role was open before it and stays open.\n"}},
	{row: "41", plan: "41-a-provider-is-made-that-roles-trust-already", exit: 4,
		doors: []string{"can't-tell aws_iam_openid_connect_provider.github", "can't-tell aws_iam_role.anyone", "can't-tell aws_iam_role.narrowed", "can't-tell aws_iam_role.signin", "can't-tell aws_iam_role.unchanged", "can't-tell aws_iam_saml_provider.people"},
		says: []string{"No new door was found, but not everything in this plan could be checked.\n", "A new identity provider. A role in this plan trusts it, and roles outside it may too.",
			"It trusts aws_iam_openid_connect_provider.github, which this plan makes. If that provider isn't there now, making it opens this role to whoever its policy lets in.",
			"It trusts aws_iam_saml_provider.people, which this plan makes."},
		never: []string{"may trust it already", "still open", "stays open", "aws_iam_role.elsewhere", "aws_iam_role.othersignin"}},
	{row: "41, a new role with its new provider", plan: "41-a-new-role-with-its-new-provider", exit: 3, doors: []string{"can't-tell aws_iam_openid_connect_provider.github", "opens aws_iam_role.deploy"},
		says: []string{"A role in this plan trusts it, and roles outside it may too."}, never: []string{"which this plan makes"}},
	{row: "41, a provider no role here trusts", plan: "41-a-new-provider-no-role-here-trusts", exit: 4, doors: []string{"can't-tell aws_iam_openid_connect_provider.gitlab"},
		says: []string{"No new door was found, but not everything in this plan could be checked.\n", "Roles outside this plan may trust it already."}, never: []string{"aws_iam_role"}},
	{row: "41, a provider gets another name", plan: "41-a-saml-provider-gets-the-name-a-role-trusts", exit: 4, doors: []string{"can't-tell aws_iam_role.signin", "can't-tell aws_iam_saml_provider.people"},
		says: []string{"A role in this plan trusts it, and roles outside it may too.", "It trusts aws_iam_saml_provider.people, which this plan makes."}, never: []string{"othersignin"}},
	{row: "41, an address known only after apply", plan: "41-the-address-is-known-only-after-apply", exit: 4, doors: []string{"can't-tell aws_iam_openid_connect_provider.later"},
		says: []string{"A new identity provider. The plan doesn't say its address, so which roles trust it isn't known."}, never: []string{"aws_iam_role"}},
	{row: "who counts: your own repository", plan: "01-one-environment-to-the-whole-repository", flags: []string{"--owner", "github:acme"}, exit: 3, doors: []string{"opens aws_iam_role.deploy"}},
	{row: "who counts: your own repository, to outsiders alone", plan: "01-one-environment-to-the-whole-repository", flags: []string{"--owner", "github:acme", "--fail-on", "outsider"},
		doors: []string{"passes aws_iam_role.deploy"}, says: []string{"Nothing new fails this check. Who newly gets in is named below.", "A caller that gets in now:"}},
	{row: "who counts: a stranger, to outsiders alone", plan: "05-the-slash-is-lost", flags: []string{"--owner", "github:acme", "--fail-on", "outsider"}, exit: 3, doors: []string{"opens aws_iam_role.deploy"},
		says: []string{"This change opens 1 door to an outsider or beyond."}},
	{row: "who counts: nobody new, to a platform", plan: "02-the-whole-repository-to-one-environment", flags: []string{"--fail-on", "platform"}, says: []string{"This change opens no new door to a whole platform or beyond."}},
	{row: "who counts: not known, to anyone", plan: "17-known-only-after-apply", flags: []string{"--fail-on", "anyone"}, exit: 4, doors: []string{"can't-tell aws_iam_openid_connect_provider.github", "can't-tell aws_iam_role.deploy"},
		says: []string{"No new door to anyone at all was found, but not everything in this plan could be checked."}},
	{row: "42", plan: "42-a-deny-spares-a-role-beside-another-name", exit: 4, doors: []string{"can't-tell aws_iam_role.publish"},
		says: []string{"What it trusts changes. Nobody new was found who gets in, but it can't be ruled out."}, never: []string{"This change opens no new door."}},
}

func planPath(name string) string { return filepath.Join("testdata", "opens", name, "plan.json") }

func TestOpens(t *testing.T) {
	for _, c := range opensCases {
		t.Run(c.row, func(t *testing.T) {
			r := invocation{args: append([]string{"opens", planPath(c.plan)}, c.flags...)}.run(t)
			if r.code != c.exit {
				t.Errorf("exits %d, want %d\n%s%s", r.code, c.exit, r.stdout, r.stderr)
			}
			doors := doorsOf(r.stdout)
			var named []string
			for _, d := range doors {
				named = append(named, d.answer+" "+d.address)
			}
			if !slices.Equal(named, c.doors) {
				t.Errorf("names %q\nwant  %q\n%s%s", named, c.doors, r.stdout, r.stderr)
			}
			for _, s := range append(c.says, lastLine) {
				if !strings.Contains(r.stdout, s) {
					t.Errorf("doesn't say %q\n%s", s, r.stdout)
				}
			}
			for _, s := range c.never {
				if strings.Contains(r.stdout+r.stderr, s) {
					t.Errorf("says %q\n%s%s", s, r.stdout, r.stderr)
				}
			}
			before, after := policiesOf(t, planPath(c.plan))
			for _, d := range doors {
				gets := d.callers("A caller that gets in now:")
				if d.answer == "opens" && len(gets) == 0 && c.row != "22" {
					t.Errorf("%s opens and no caller is printed\n%s", d.address, r.stdout)
				}
				for _, caller := range gets {
					want := []string{"admitted"}
					if strings.Contains(d.text, "It carries no ") { // admits says of such a condition that it isn't read
						want = append(want, "not proven")
					}
					holds(t, d.address+" after", after[d.address], caller, want...)
					holds(t, d.address+" before", before[d.address], caller, append(want[1:], "not admitted", "refused")...)
				}
				for _, caller := range d.callers("A caller that no longer gets in:") {
					holds(t, d.address+" before", before[d.address], caller, "admitted")
					holds(t, d.address+" after", after[d.address], caller, "not admitted", "refused")
				}
			}
		})
	}
}

// holds is what admits --token answers of a caller the command printed.
func holds(t *testing.T, which, policy, caller string, want ...string) {
	t.Helper()
	if policy == "" { // no role yet, so nobody gets in
		return
	}
	x := report.ExplanationFor([]byte(policy), []byte(caller), nil)
	if x.Error != "" || !slices.Contains(want, x.Result) {
		t.Errorf("%s: %s %s, want one of %q for\n%s", which, x.Result, x.Error, want, caller)
	}
}

// door is one door as the command prints it: a line that starts with the
// answer and the address, and the lines under it, each set in.
type door struct{ answer, address, text string }

func doorsOf(out string) (doors []door) {
	in := false
	for line := range strings.Lines(out) {
		line = strings.TrimSuffix(line, "\n")
		found := false
		for _, answer := range []string{"opens", "can't tell", "passes", "still open"} {
			if address, ok := strings.CutPrefix(line, answer+"  "); ok {
				doors, found = append(doors, door{strings.ReplaceAll(answer, " ", "-"), strings.TrimSpace(address), ""}), true
			}
		}
		if in = found || in && strings.HasPrefix(line, "  "); in && !found {
			doors[len(doors)-1].text += line + "\n"
		}
	}
	return doors
}

// callers are the callers printed under a heading of a door's.
func (d door) callers(heading string) (out []string) {
	for i, part := range strings.Split(d.text, heading) {
		if i == 0 {
			continue
		}
		var caller json.RawMessage
		if json.NewDecoder(strings.NewReader(part)).Decode(&caller) == nil {
			out = append(out, string(caller))
		}
	}
	return out
}

// policiesOf are the trust policies a plan holds of each role, now and after.
func policiesOf(t *testing.T, path string) (before, after map[string]string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	type values struct {
		Policy string `json:"assume_role_policy"`
	}
	var plan struct {
		Changes []struct {
			Address string
			Change  struct{ Before, After values }
		} `json:"resource_changes"`
	}
	if err := json.Unmarshal(raw, &plan); err != nil {
		t.Fatal(err)
	}
	before, after = map[string]string{}, map[string]string{}
	for _, c := range plan.Changes {
		before[c.Address], after[c.Address] = c.Change.Before.Policy, c.Change.After.Policy
	}
	return before, after
}

// Row 32: what isn't a plan is not read, and one line says what to run.
func TestOpensReadsNothingButAPlan(t *testing.T) {
	for name, raw := range map[string]string{
		"a state file":            `{"version":4,"terraform_version":"1.15.5","serial":1,"lineage":"x","outputs":{},"resources":[]}`,
		"a state as show -json":   `{"format_version":"1.0","terraform_version":"1.15.5","values":{"root_module":{}}}`,
		"a plan file, not shown":  "PK\x03\x04\x14\x00\x08\x00tfplan",
		"HCL":                     "resource \"aws_iam_role\" \"deploy\" {\n  name = \"deploy\"\n}\n",
		"an empty file":           "",
		"a trust policy":          `{"Version":"2012-10-17","Statement":[]}`,
		"JSON of another kind":    `[1, 2]`,
		"a major version unknown": `{"format_version":"2.0","resource_changes":[]}`,
		"a file over the limit":   `{"format_version":"1.2","resource_changes":[]}` + strings.Repeat(" ", report.MaxBundleBytes),
	} {
		t.Run(name, func(t *testing.T) {
			r := invocation{args: []string{"opens", "-"}, stdin: raw}.run(t)
			if r.code != exitUnread || r.stdout != "" {
				t.Errorf("exits %d and prints %q, want %d and nothing", r.code, r.stdout, exitUnread)
			}
			if strings.Count(r.stderr, "\n") != 1 || !strings.Contains(r.stderr, "terraform show -json <plan>") {
				t.Errorf("says %q, want one line that names terraform show -json <plan>", r.stderr)
			}
		})
	}
	r := invocation{args: []string{"opens", filepath.Join("testdata", "opens", "no-such-file")}}.run(t)
	if r.code != exitUnread || r.stdout != "" || strings.Count(r.stderr, "\n") != 1 {
		t.Errorf("a file that isn't there: exits %d, prints %q and %q", r.code, r.stdout, r.stderr)
	}
}

func TestOpensRefusesAWrongCall(t *testing.T) {
	plan := planPath("01-one-environment-to-the-whole-repository")
	for _, args := range [][]string{
		{}, {plan, plan}, {"--no-such-flag", plan}, {plan, "--owner", "acme"}, {plan, "--fail-on", "nobody"},
		{plan, "--fail-on", "yours", "--fail-on", "outsider"}, {plan, "--owners", "no-such-file"},
	} {
		r := invocation{args: append([]string{"opens"}, args...)}.run(t)
		if r.code != exitUsage || r.stdout != "" || r.stderr == "" {
			t.Errorf("%q: exits %d, prints %q and %q; want %d, nothing and a reason", args, r.code, r.stdout, r.stderr, exitUsage)
		}
	}
}

// Row 33: the same plan is the same bytes, whatever order it lists its
// changes in and wherever the file stands.
func TestOpensSaysTheSameTwice(t *testing.T) {
	path := planPath("29-ten-roles")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	first := invocation{args: []string{"opens", path}}.run(t)
	if first.code != exitThreshold {
		t.Fatalf("exits %d\n%s", first.code, first.stderr)
	}
	if strings.Contains(first.stdout, "testdata") {
		t.Errorf("names the file\n%s", first.stdout)
	}
	var plan map[string]any
	if err := json.Unmarshal(raw, &plan); err != nil {
		t.Fatal(err)
	}
	slices.Reverse(plan["resource_changes"].([]any))
	plan["timestamp"] = "2031-01-01T00:00:00Z"
	turned, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	if second := (invocation{args: []string{"opens", "-"}, stdin: string(turned)}).run(t); second.stdout != first.stdout {
		t.Errorf("the same changes in another order:\n%s\nand first\n%s", second.stdout, first.stdout)
	}
}

// Row 22: an error says nothing of a sensitive value either.
func TestOpensNamesNoSensitiveValueItCannotRead(t *testing.T) {
	raw, err := os.ReadFile(planPath("22-sensitive"))
	if err != nil {
		t.Fatal(err)
	}
	for _, policy := range []string{`{quietowner`, `{\"Statement\":[{\"Effect\":\"quietowner\",\"quietowner\":1}]}`, `quietowner`} {
		broken := bytes.ReplaceAll(raw, []byte(`{\"Statement\"`), []byte(policy+`{\"Statement\"`))
		r := invocation{args: []string{"opens", "-"}, stdin: string(broken)}.run(t)
		if r.code != 4 || strings.Contains(r.stdout+r.stderr, "quietowner") {
			t.Errorf("exits %d\n%s%s", r.code, r.stdout, r.stderr)
		}
	}
}

// The help says what each code means in the words of the first line.
func TestOpensHelpSaysTheCodes(t *testing.T) {
	r := invocation{args: []string{"opens", "--help"}}.run(t)
	for _, want := range []string{
		"  0  the change opens no new door, proven for every role in the plan\n",
		"  3  the change opens a door\n",
		"  4  no new door was found, but something in the plan couldn't be checked\n",
	} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("the help lacks %q\n%s", want, r.stderr)
		}
	}
}

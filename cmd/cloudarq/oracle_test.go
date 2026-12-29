package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// oracleRun is the run internal/oracle's own tests score: a corpus, the
// calls written from it, replies written by hand and their score, as
// testdata/oracle/run.rationale.md says. No reply in it came from AWS.
const oracleRun = "../../testdata/oracle/run/"

func oracled(args ...string) result {
	var stdout, stderr bytes.Buffer
	code := runOracle(args, &stdout, &stderr)
	return result{code: code, stdout: stdout.String(), stderr: stderr.String()}
}

func contentOf(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// holding is a new directory of files by name.
func holding(t *testing.T, files map[string]string) string {
	t.Helper()
	at := t.TempDir()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(at, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return at
}

// TestOracleWriteSaysTheCostAndWritesTheCalls: the count and the cost are
// the first line, the file is the one internal/oracle's tests hold, and
// only its owner may read it.
func TestOracleWriteSaysTheCostAndWritesTheCalls(t *testing.T) {
	out := filepath.Join(t.TempDir(), "calls.json")
	got := oracled("write", oracleRun+"policies", "--out", out)
	if got.code != 0 || got.stderr != "" {
		t.Fatalf("exit %d, %s", got.code, got.stderr)
	}
	const cost = "22 calls to IAM Access Analyzer, about $0.044 if each is made once, at $0.002 a call (https://aws.amazon.com/iam/access-analyzer/pricing/, read 21 Dec 2026)\n10 policies: 6 asked about, 4 not\n"
	if !strings.HasPrefix(got.stdout, cost) || !strings.HasSuffix(got.stdout, "which holds the policies as given\n") {
		t.Errorf("printed\n%s", got.stdout)
	}
	if contentOf(t, out) != contentOf(t, oracleRun+"calls.json") {
		t.Error("the file written is not testdata/oracle/run/calls.json")
	}
	info, err := os.Stat(out)
	if err != nil || info.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Errorf("the file may be read by others: %v, %v", info.Mode(), err)
	}
}

// TestOracleWriteStopsBeforeMoreCallsThanItWasTold: a file past the most
// calls is not written, the count and the cost are said all the same, and
// the number that allows it is named; at the most it is written.
func TestOracleWriteStopsBeforeMoreCallsThanItWasTold(t *testing.T) {
	out := filepath.Join(t.TempDir(), "calls.json")
	got := oracled("write", "--max-calls", "21", "--out", out, oracleRun+"policies")
	if got.code != 2 || !strings.HasPrefix(got.stdout, "22 calls ") || got.stderr != "cloudarq oracle write: that is more than 21 calls, so no file is written; --max-calls 22 allows it\n" {
		t.Errorf("exit %d\n%s%s", got.code, got.stdout, got.stderr)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Errorf("a file was written: %v", err)
	}
	if got := oracled("write", "--max-calls", "22", "--out", out, oracleRun+"policies"); got.code != 0 {
		t.Errorf("at the most: exit %d, %s", got.code, got.stderr)
	}
	many := map[string]string{}
	for i := 0; i < 146; i++ {
		many[strings.Repeat("a", i+1)+".json"] = contentOf(t, oracleRun+"policies/03-service.json")
	}
	if got := oracled("write", holding(t, many), "--out", out+"2"); got.code != 2 || !strings.HasPrefix(got.stdout, "302 calls ") {
		t.Errorf("302 calls with nothing said of the most: exit %d\n%s", got.code, got.stderr)
	}
}

// TestOracleWriteWritesOverNothing: a file that exists is left as it is.
func TestOracleWriteWritesOverNothing(t *testing.T) {
	at := holding(t, map[string]string{"policy.json": contentOf(t, oracleRun+"policies/03-service.json")})
	path := filepath.Join(at, "policy.json")
	before := contentOf(t, path)
	got := oracled("write", at, "--out", path)
	if got.code != 1 || !strings.HasPrefix(got.stderr, "cloudarq oracle write: ") || strings.Contains(got.stdout, "written to") {
		t.Errorf("exit %d\n%s%s", got.code, got.stdout, got.stderr)
	}
	if contentOf(t, path) != before {
		t.Error("the file that was there was written over")
	}
}

// TestOracleWriteSaysWhatItDidNotRead: an entry that is no *.json file is
// counted and said, a directory with no policy to ask about writes no
// file, and one that cannot be read, or holds a file that cannot, is exit
// code 1.
func TestOracleWriteSaysWhatItDidNotRead(t *testing.T) {
	at := holding(t, map[string]string{"a.json": `{"Version":`, "rationale.md": "why"})
	if err := os.Mkdir(filepath.Join(at, "more.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(at, "calls.json")
	got := oracled("write", at, "--out", out)
	const said = "cloudarq oracle write: 2 of the directory's entries are not files named *.json, and were not read\ncloudarq oracle write: there is no policy to ask AWS about, so no file is written\n"
	if got.code != 3 || got.stderr != said || !strings.Contains(got.stdout, "1 policies: 0 asked about, 1 not\n") {
		t.Errorf("exit %d\n%s%s", got.code, got.stdout, got.stderr)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Errorf("a file was written: %v", err)
	}
	if got := oracled("write", filepath.Join(at, "none"), "--out", out); got.code != 1 || got.stdout != "" {
		t.Errorf("no such directory: exit %d\n%s", got.code, got.stdout)
	}
	if err := os.Symlink(filepath.Join(at, "none"), filepath.Join(at, "b.json")); err != nil {
		t.Skipf("no symbolic link to be made here: %v", err)
	}
	if got := oracled("write", at, "--out", out); got.code != 1 || got.stdout != "" {
		t.Errorf("a file that cannot be read: exit %d\n%s", got.code, got.stdout)
	}
}

// passes is a replies file that answers each call of a calls file PASS, or
// as it must be answered where its answer is certain.
func passes(t *testing.T, calls string) string {
	t.Helper()
	var file struct {
		Calls []struct{ ID, Right string }
	}
	if err := json.Unmarshal([]byte(contentOf(t, calls)), &file); err != nil {
		t.Fatal(err)
	}
	var replies strings.Builder
	for _, c := range file.Calls {
		if c.Right == "" {
			c.Right = "PASS"
		}
		replies.WriteString(`{"id":"` + c.ID + `","reply":{"result":"` + c.Right + `"}}` + "\n")
	}
	return replies.String()
}

// TestOracleComparesNoStatementItDidNotReadWhole: a member the engine does
// not read, beside an action that assumes no role, may be the statement's
// action list, so the policy is not asked about and never counts as agreed,
// in an Allow and in a Deny. The one policy of the directory with no such
// member is asked about, and is all that a run of PASSes compares; with it
// gone, no file is written.
func TestOracleComparesNoStatementItDidNotReadWhole(t *testing.T) {
	const plain = "plain.json"
	policies := map[string]string{}
	add := func(name, effect, member string) {
		policies[name] = `{"Version":"2012-10-17","Statement":[{"Effect":"` + effect + `","Principal":{"AWS":"111122223333"},"Action":"sts:TagSession"` + member + `}]}`
	}
	for i, member := range []string{
		`"action":"sts:AssumeRole"`, `"ACTION":"sts:AssumeRole"`, `"Actions":"sts:AssumeRole"`,
		`"notAction":"s3:*"`, `"\u0061ction":"sts:AssumeRole"`, `"Resource":"*"`, `"Extra":true`,
	} {
		add("allow-"+strconv.Itoa(i)+".json", "Allow", ","+member)
		add("deny-"+strconv.Itoa(i)+".json", "Deny", ","+member)
	}
	add(plain, "Allow", "")
	at, calls := holding(t, policies), filepath.Join(t.TempDir(), "calls.json")
	const reason = "  14: the engine did not read a part of the policy, so its answer is not to the whole of it, and none of it is compared\n    \"allow-0.json\"\n"
	wrote := oracled("write", at, "--out", calls)
	if wrote.code != 0 || !strings.Contains(wrote.stdout, "\n15 policies: 1 asked about, 14 not\n"+reason) {
		t.Fatalf("write: exit %d\n%s%s", wrote.code, wrote.stdout, wrote.stderr)
	}
	replies := filepath.Join(holding(t, map[string]string{"replies.jsonl": passes(t, calls)}), "replies.jsonl")
	got := oracled("score", calls, replies)
	if got.code != 0 || !strings.HasPrefix(got.stdout, "15 answers of the engine: 1 compared, 14 not\n") || !strings.Contains(got.stdout, "\nnot compared: 14 (never a pass)\n"+reason) {
		t.Errorf("score, every reply a PASS: exit %d\n%s%s", got.code, got.stdout, got.stderr)
	}
	if err := os.Remove(filepath.Join(at, plain)); err != nil {
		t.Fatal(err)
	}
	if got := oracled("write", at, "--out", calls+"2"); got.code != 3 || !strings.Contains(got.stdout, "\n14 policies: 0 asked about, 14 not\n") {
		t.Errorf("write, with nothing to ask about: exit %d\n%s%s", got.code, got.stdout, got.stderr)
	}
}

// TestOracleComparesNoPolicyItDidNotReadWhole: a policy with any part the
// engine did not read is not asked about and counts as not compared, though
// the statement that holds the part lets nobody assume the role; and beside
// them the policies read whole are asked about, and are all that a run
// whose every reply is right compares.
func TestOracleComparesNoPolicyItDidNotReadWhole(t *testing.T) {
	const (
		account = `"Principal":{"AWS":"111122223333"}`
		sound   = `{"Effect":"Allow","Principal":{"AWS":"444455556666"},"Action":"sts:AssumeRole"}`
		github  = `"Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"}`
		unread  = `"Condition":{"stringequals":{"sts:ExternalId":"x"}}`
	)
	policies := map[string]string{
		"deny.json":    sound + `,{"Effect":"Deny",` + account + `,"Action":"sts:TagSession",` + unread + `}`,
		"kind.json":    `{"Effect":"Allow","Principal":{"AWS":"111122223333","aws":"*"},"Action":"sts:TagSession",` + unread + `}`,
		"tags.json":    sound + `,{"Effect":"Allow",` + account + `,"Action":"sts:TagSession","Condition":{"StringLike":{"aws:RequestTag/team":"*"}}}`,
		"twice.json":   `{"Effect":"Allow",` + account + `,"Principal":{"AWS":"444455556666"},"Action":"sts:TagSession"}`,
		"whole-1.json": `{"Effect":"Allow",` + account + `,"Action":"sts:TagSession"}`,
		"whole-2.json": `{"Effect":"Allow",` + account + `,"Action":["sts:AssumeRole","sts:TagSession"]}`,
		"whole-3.json": `{"Effect":"Allow",` + github + `,"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"},"StringLike":{"token.actions.githubusercontent.com:sub":"repo:acme/app:*"}}}`,
		"whole-4.json": `{"Effect":"Allow",` + account + `,"Action":"sts:AssumeRole","Condition":{"StringEquals":{"sts:ExternalId":"x"}}}`,
	}
	for name, statements := range policies {
		policies[name] = `{"Version":"2012-10-17","Statement":[` + statements + `]}`
	}
	calls := filepath.Join(t.TempDir(), "calls.json")
	const names = "  4: the engine did not read a part of the policy, so its answer is not to the whole of it, and none of it is compared\n    \"deny.json\"\n    \"kind.json\"\n    \"tags.json\"\n    \"twice.json\"\n"
	wrote := oracled("write", holding(t, policies), "--out", calls)
	if wrote.code != 0 || !strings.Contains(wrote.stdout, "\n8 policies: 4 asked about, 4 not\n"+names) {
		t.Errorf("write: exit %d\n%s%s", wrote.code, wrote.stdout, wrote.stderr)
	}
	replies := filepath.Join(holding(t, map[string]string{"replies.jsonl": passes(t, calls)}), "replies.jsonl")
	got := oracled("score", calls, replies)
	if got.code != 0 || !strings.HasPrefix(got.stdout, "8 answers of the engine: 4 compared, 4 not\n") || !strings.Contains(got.stdout, "\nnot compared: 4 (never a pass)\n"+names) {
		t.Errorf("score, every reply right: exit %d\n%s%s", got.code, got.stdout, got.stderr)
	}
}

// TestOracleScorePrintsTheCountsAndFailsOnAnUnsafeOne: the run under
// testdata holds an unsafe answer, so its score is exit code 3; the same
// calls answered PASS, but for the controls that must FAIL, are 0; and the
// same with no reply compare nothing, which is 3.
func TestOracleScorePrintsTheCountsAndFailsOnAnUnsafeOne(t *testing.T) {
	got := oracled("score", oracleRun+"calls.json", oracleRun+"replies.jsonl")
	if got.code != 3 || got.stderr != "" || got.stdout != contentOf(t, oracleRun+"score.txt") {
		t.Errorf("exit %d\n%s%s", got.code, got.stdout, got.stderr)
	}
	at := holding(t, map[string]string{"replies.jsonl": passes(t, oracleRun+"calls.json"), "none.jsonl": ""})
	if got := oracled("score", oracleRun+"calls.json", filepath.Join(at, "replies.jsonl")); got.code != 0 || !strings.Contains(got.stdout, "\nunsafe: 0 ") {
		t.Errorf("every reply a PASS: exit %d\n%s%s", got.code, got.stdout, got.stderr)
	}
	if got := oracled("score", oracleRun+"calls.json", filepath.Join(at, "none.jsonl")); got.code != 3 || !strings.Contains(got.stdout, "This run proves nothing") {
		t.Errorf("no reply: exit %d\n%s%s", got.code, got.stdout, got.stderr)
	}
}

// TestOracleScoreSaysWhichFileItDidNotRead: calls or replies that are not
// there, and calls that are not a calls file, are exit code 1 with nothing
// scored.
func TestOracleScoreSaysWhichFileItDidNotRead(t *testing.T) {
	const calls, replies = oracleRun + "calls.json", oracleRun + "replies.jsonl"
	for _, args := range [][]string{{"none", replies}, {calls, "none"}, {replies, replies}, {calls, calls}} {
		if got := oracled("score", args[0], args[1]); got.code != 1 || got.stdout != "" || !strings.HasPrefix(got.stderr, "cloudarq oracle score: ") {
			t.Errorf("%v: exit %d\n%s%s", args, got.code, got.stdout, got.stderr)
		}
	}
}

// TestAnOracleCommandLineNotUnderstoodIsTwo: exit code 2, the reason where
// there is one to give, and the usage, which names each exit code.
func TestAnOracleCommandLineNotUnderstoodIsTwo(t *testing.T) {
	cases := []struct {
		reason string
		args   []string
	}{
		{"cloudarq oracle: the first word is write or score.\n", nil},
		{"cloudarq oracle: the first word is write or score.\n", []string{"ask"}},
		{"cloudarq oracle write: one directory of policies, and the file to write with --out.\n", []string{"write", "--out", "calls.json"}},
		{"cloudarq oracle write: one directory of policies, and the file to write with --out.\n", []string{"write", oracleRun + "policies"}},
		{"cloudarq oracle score: the calls file, and then the file of replies.\n", []string{"score", oracleRun + "calls.json"}},
		{"flag provided but not defined: -json\n", []string{"score", "--json"}},
		{"", []string{"write", "-h"}},
		{"", []string{"score", "--help"}},
	}
	for _, c := range cases {
		got := oracled(c.args...)
		if got.code != 2 || got.stdout != "" || !strings.HasPrefix(got.stderr, c.reason+"usage: cloudarq oracle write ") {
			t.Errorf("%v: exit %d\n%s%s", c.args, got.code, got.stdout, got.stderr)
		}
	}
	usage := oracled("write", "-h").stderr
	for _, code := range []string{"\n  0  ", "\n  1  ", "\n  2  ", "\n  3  "} {
		if !strings.Contains(usage, code) {
			t.Errorf("the usage does not say exit code%s", code)
		}
	}
	const counted = `
A policy whose two calls AWS both answers FAIL counts once, as unsafe.
A policy the engine did not read whole is not compared at all, even where
the part not read lets nobody in, as a condition it does not read on a
statement that grants sts:TagSession alone.
`
	if !strings.Contains(usage, counted) {
		t.Errorf("the usage does not say how a policy that fails both ways is counted, or one not read whole:\n%s", usage)
	}
	if !strings.Contains(usage, "\nMake the calls in an AWS account of your own that is kept for testing,\nnever in a customer's.\n") {
		t.Errorf("the usage does not say in whose account the calls are made:\n%s", usage)
	}
}

// TestOracleIsReachedFromTheCommand: oracle is one of cloudarq's own
// commands, and what it is given and how it ends are not changed on the way.
func TestOracleIsReachedFromTheCommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	args := []string{"score", oracleRun + "calls.json", oracleRun + "replies.jsonl"}
	code := run(append([]string{"oracle"}, args...), strings.NewReader(""), &stdout, &stderr, false)
	got, want := result{code: code, stdout: stdout.String(), stderr: stderr.String()}, oracled(args...)
	if got != want || want.stdout != contentOf(t, oracleRun+"score.txt") {
		t.Errorf("cloudarq oracle score gave %+v, and the subcommand by itself %+v", got, want)
	}

	stderr.Reset()
	run(nil, strings.NewReader(""), &stdout, &stderr, false)
	for _, line := range []string{
		"cloudarq oracle write <directory> --out <file> [--max-calls <n>]\n",
		"cloudarq oracle score <calls> <replies>\n",
	} {
		if !strings.Contains(stderr.String(), line) {
			t.Errorf("the command's usage does not name %q", line)
		}
	}
}

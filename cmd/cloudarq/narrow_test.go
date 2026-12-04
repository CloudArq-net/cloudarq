package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/CloudArq-net/cloudarq/internal/report"
)

// ownRepository lets in every run of acme/app, on any ref, with or without
// an environment.
const ownRepository = `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "Deploy",
      "Effect": "Allow",
      "Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"},
        "StringLike": {"token.actions.githubusercontent.com:sub": "repo:acme/app:*"}
      }
    }
  ]
}`

// ownRepositoryAt writes ownRepository to a file of its own.
func ownRepositoryAt(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "own.json")
	if err := os.WriteFile(path, []byte(ownRepository), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// With --narrow, the answer is the one asked without it, then the
// narrowing of each population named, in the lines the report gives:
// what to add and where, what it shuts out, the headline after it and the
// digest of the policy it leaves. --json writes the report's answer with
// the narrowing on the population's fix.
func TestNarrowSaysTheNarrowingAfterTheAnswer(t *testing.T) {
	path := ownRepositoryAt(t)
	want, err := report.AnswerNarrowing([]byte(ownRepository), []byte("github:acme"), []report.Narrowing{{Grant: 1, Population: 1, Claim: "environment", Value: "prod"}})
	if err != nil {
		t.Fatal(err)
	}
	plain := ask(t, "--owner", "github:acme", path)
	for _, flag := range []string{"1=environment:prod", "1.1=environment:prod"} {
		got := ask(t, "--owner", "github:acme", "--narrow", flag, path)
		if got.code != 0 || got.stderr != "" {
			t.Fatalf("--narrow %s: exit %d, %s", flag, got.code, got.stderr)
		}
		lines := want.NarrowingLines()
		if len(lines) < 5 || !strings.HasPrefix(lines[2], "    narrow  In statement 1") {
			t.Fatalf("the report's narrowing lines are %q", lines)
		}
		if wantOut := plain.stdout + "\n" + strings.Join(lines, "\n") + "\n"; got.stdout != wantOut {
			t.Errorf("--narrow %s writes\n%s\nwant\n%s", flag, got.stdout, wantOut)
		}
		asJSON := ask(t, "--owner", "github:acme", "--narrow", flag, "--json", path)
		if asJSON.code != 0 || asJSON.stdout != string(want.JSON())+"\n" {
			t.Errorf("--narrow %s --json: exit %d, writes\n%s", flag, asJSON.code, asJSON.stdout)
		}
	}
}

// A narrowing the engine does not prove is said in the same place, with
// the check that refused it, and the command answered: exit 0.
func TestNarrowSaysARefusedNarrowing(t *testing.T) {
	got := ask(t, "--owner", "github:acme", "--narrow", "1=workflow:deploy", ownRepositoryAt(t))
	if got.code != 0 || !strings.Contains(got.stdout, "    narrow  A condition on workflow naming deploy") || !strings.Contains(got.stdout, "the engine does not prove it") {
		t.Errorf("exit %d, writes\n%s\n%s", got.code, got.stdout, got.stderr)
	}
}

// --narrow takes a population and a claim and value, as
// <grant>[.<population>]=<claim>:<value>, the value whatever follows the
// first colon. Anything else, a population the answer does not have, one
// named twice, and --narrow beside --bundle, --token or another dialect,
// is a command line not understood: exit code 2, the reason on standard
// error, and no answer.
func TestNarrowRefusesWhatItDoesNotTake(t *testing.T) {
	path := ownRepositoryAt(t)
	for _, c := range []struct {
		name string
		args []string
		says string
	}{
		{"no value", []string{"--narrow", "1=environment", path}, "<grant>[.<population>]=<claim>:<value>"},
		{"no claim", []string{"--narrow", "1=:prod", path}, "<grant>[.<population>]=<claim>:<value>"},
		{"an empty value", []string{"--narrow", "1=environment:", path}, "<grant>[.<population>]=<claim>:<value>"},
		{"no population", []string{"--narrow", "=environment:prod", path}, "<grant>[.<population>]=<claim>:<value>"},
		{"a population not a number", []string{"--narrow", "one=environment:prod", path}, "<grant>[.<population>]=<claim>:<value>"},
		{"a population of three parts", []string{"--narrow", "1.1.1=environment:prod", path}, "<grant>[.<population>]=<claim>:<value>"},
		{"a sign", []string{"--narrow", "+1=environment:prod", path}, "<grant>[.<population>]=<claim>:<value>"},
		{"a population of 0 written", []string{"--narrow", "1.0=environment:prod", path}, "<grant>[.<population>]=<claim>:<value>"},
		{"a grant with a leading zero", []string{"--narrow", "01=environment:prod", path}, "<grant>[.<population>]=<claim>:<value>"},
		{"a population with a leading zero", []string{"--narrow", "1.01=environment:prod", path}, "<grant>[.<population>]=<claim>:<value>"},
		{"a line break", []string{"--narrow", "1=environment:prod\nx", path}, "one line"},
		{"a grant the answer does not have", []string{"--narrow", "2=environment:prod", path}, "grant 2 is not one of the answer's"},
		{"one population twice", []string{"--narrow", "1=environment:prod", "--narrow", "1.1=ref:refs/heads/main", path}, "named twice"},
		{"beside --bundle", []string{"--narrow", "1=environment:prod", "--bundle", path}, "--narrow"},
		{"beside --token", []string{"--narrow", "1=environment:prod", "--token", `{"sub":"x"}`, path}, "--narrow"},
		{"beside another dialect", []string{"--narrow", "1=environment:prod", "--dialect", "azure", path}, "--narrow"},
		{"a repository twice", []string{"--narrow", "1=repository:acme/app,repository:acme/web", path}, "1=repository:acme/app,environment:prod"},
		{"a repository and nothing after it", []string{"--narrow", "1=repository:acme/app,", path}, "commas included"},
		{"an empty repository", []string{"--narrow", "1=repository:,environment:prod", path}, "commas included"},
		{"a repository and a claim with no value", []string{"--narrow", "1=repository:acme/app,environment", path}, "commas included"},
	} {
		got := ask(t, append([]string{"--owner", "github:acme"}, c.args...)...)
		if got.code != 2 || got.stdout != "" || !strings.Contains(got.stderr, c.says) {
			t.Errorf("%s: exit %d, stdout %q, stderr %q; want exit 2, no answer, and a reason that says %q", c.name, got.code, got.stdout, got.stderr, c.says)
		}
	}
}

// Several narrowings are each proven alone, on the policy as it is now,
// and the usage says so where it says --narrow.
func TestNarrowUsageSaysEachIsProvenAlone(t *testing.T) {
	usage := strings.Join(strings.Fields(invocation{args: nil}.run(t).stderr), " ")
	if !strings.Contains(usage, "each is proven alone, on the policy as it is now: make one, then ask again for the next") {
		t.Errorf("the usage does not say each narrowing is proven alone:\n%s", usage)
	}
}

// A value may hold a colon, as a ref's own words do not but a value may;
// it is everything after the first colon.
func TestNarrowTakesTheValueAfterTheFirstColon(t *testing.T) {
	got := ask(t, "--owner", "github:acme", "--narrow", "1=environment:prod:eu", "--json", ownRepositoryAt(t))
	if got.code != 0 || !strings.Contains(got.stdout, `"conditions":[{"key":"token.actions.githubusercontent.com:environment","value":"prod:eu"}]`) {
		t.Errorf("exit %d, writes\n%s\n%s", got.code, got.stdout, got.stderr)
	}
}

// A document the engine does not read is answered as it is without
// --narrow, exit 1, since no population of it is there to narrow.
func TestNarrowOnADocumentNotReadAnswersAsWithoutIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "broken.json")
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	with, without := ask(t, "--narrow", "1=environment:prod", path), ask(t, path)
	if with.code != 1 || with.code != without.code || with.stdout != without.stdout || with.stderr != without.stderr {
		t.Errorf("with --narrow: exit %d, %q, %q; without: exit %d, %q, %q", with.code, with.stdout, with.stderr, without.code, without.stdout, without.stderr)
	}
}

// A narrowing of a way in that lets in any repository of the owner names
// the repository first, as repository:<owner>/<repository>, then a comma,
// then an environment or a ref: the engine reads them as one narrowing.
// A repository's name holds no comma, so the first comma ends it, and the
// value after the claim is whole, commas included. A repository is read
// only first: named after a claim, it is part of that claim's value.
func TestNarrowReadsARepositoryBeforeAClaimAndTheValueWhole(t *testing.T) {
	anyRepository := strings.Replace(ownRepository, `"repo:acme/app:*"`, `"repo:acme/*"`, 1)
	path := filepath.Join(t.TempDir(), "role.json")
	if err := os.WriteFile(path, []byte(anyRepository), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		flag   string
		policy string
		at     string
		n      report.Narrowing
		writes string
	}{
		{"1=repository:acme/app,environment:prod", anyRepository, path, report.Narrowing{Grant: 1, Claim: "environment", Value: "prod", Repository: "acme/app"},
			`"conditions":[{"key":"token.actions.githubusercontent.com:environment","value":"prod"},{"key":"token.actions.githubusercontent.com:repository","value":"acme/app"}]`},
		{"1=environment:eu,prod", ownRepository, ownRepositoryAt(t), report.Narrowing{Grant: 1, Claim: "environment", Value: "eu,prod"},
			`"conditions":[{"key":"token.actions.githubusercontent.com:environment","value":"eu,prod"}]`},
		{"1=repository:acme/app,environment:eu,prod", anyRepository, path, report.Narrowing{Grant: 1, Claim: "environment", Value: "eu,prod", Repository: "acme/app"},
			`"conditions":[{"key":"token.actions.githubusercontent.com:environment","value":"eu,prod"},{"key":"token.actions.githubusercontent.com:repository","value":"acme/app"}]`},
		{"1=environment:prod,repository:acme/app", anyRepository, path, report.Narrowing{Grant: 1, Claim: "environment", Value: "prod,repository:acme/app"},
			`"value":"prod,repository:acme/app"`},
	} {
		want, err := report.AnswerNarrowing([]byte(c.policy), []byte("github:acme"), []report.Narrowing{c.n})
		if err != nil {
			t.Fatal(err)
		}
		got := ask(t, "--owner", "github:acme", "--narrow", c.flag, "--json", c.at)
		if got.code != 0 || got.stdout != string(want.JSON())+"\n" || !strings.Contains(got.stdout, c.writes) {
			t.Errorf("--narrow %s: exit %d, writes\n%s\n%s", c.flag, got.code, got.stdout, got.stderr)
		}
	}
}

// A narrowing's value holding a byte that is not UTF-8 is printed as
// U+FFFD, not as the byte: 0x9B alone is a control sequence introducer to
// some terminals, and no policy carries it but an argument does.
func TestNarrowWritesNoByteThatIsNotUTF8(t *testing.T) {
	got := ask(t, "--owner", "github:acme", "--narrow", "1=ref:\x9b31m", ownRepositoryAt(t))
	for name, out := range map[string]string{"stdout": got.stdout, "stderr": got.stderr} {
		if strings.Contains(out, "\x9b") || !utf8.ValidString(out) {
			t.Errorf("exit %d, %s holds a byte not UTF-8:\n%q", got.code, name, out)
		}
	}
}

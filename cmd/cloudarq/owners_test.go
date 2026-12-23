package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/CloudArq-net/cloudarq/internal/report"
	"github.com/CloudArq-net/cloudarq/internal/ring"
)

// ownersFile writes owners to a file of its own and gives its path.
func ownersFile(t *testing.T, owners string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "owners.txt")
	if err := os.WriteFile(path, []byte(owners), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestOwnersFileDeclaresWhatOwnerDoes: --owners reads the owners from a
// file, one a line, and the answer is the one --owner gives for the same
// owners, byte for byte, in text and in JSON, for a trust policy, a token
// and a bundle: a blank line, or one of spaces and tabs alone, declares
// nothing and is not refused, and a line may end in a carriage return.
// Given beside --owner, or more than once, every owner of each is
// declared, as each --owner is beside another.
func TestOwnersFileDeclaresWhatOwnerDoes(t *testing.T) {
	policy, _ := ringsCase(t, "01-branch-pin-and-owner-prefix")
	file := ownersFile(t, "github:acme\n\n  \t\naws:111122223333\r\n")
	other := ownersFile(t, "aws:444455556666\n")
	token := `{"iss":"https://token.actions.githubusercontent.com","aud":"sts.amazonaws.com","sub":"repo:acme/infra:ref:refs/heads/main"}`
	bundle, _ := bundleCase(t, "05-management-account-declared")
	for _, c := range []struct{ fromFile, fromFlags []string }{
		{[]string{"--owners", file, policy}, []string{"--owner", "github:acme", "--owner", "aws:111122223333", policy}},
		{[]string{"--json", "--owners", file, policy}, []string{"--json", "--owner", "github:acme", "--owner", "aws:111122223333", policy}},
		{[]string{"--json", policy, "--owners=" + file}, []string{"--json", policy, "--owner=github:acme", "--owner=aws:111122223333"}},
		{[]string{"--json", "--owners", file, "--token", token, policy}, []string{"--json", "--owner", "github:acme", "--owner", "aws:111122223333", "--token", token, policy}},
		{[]string{"--json", "--bundle", bundle, "--owners", file}, []string{"--json", "--bundle", bundle, "--owner", "github:acme", "--owner", "aws:111122223333"}},
		{[]string{"--bundle", bundle, "--owners", file}, []string{"--bundle", bundle, "--owner", "github:acme", "--owner", "aws:111122223333"}},
		{[]string{"--json", "--owner", "aws:444455556666", "--owners", file, policy}, []string{"--json", "--owner", "aws:444455556666", "--owner", "github:acme", "--owner", "aws:111122223333", policy}},
		{[]string{"--json", "--owners", file, "--owners", other, policy}, []string{"--json", "--owner", "github:acme", "--owner", "aws:111122223333", "--owner", "aws:444455556666", policy}},
	} {
		got, want := ask(t, c.fromFile...), ask(t, c.fromFlags...)
		if want.code != 0 || want.stdout == "" {
			t.Fatalf("%v: exit %d, stderr %q", c.fromFlags, want.code, want.stderr)
		}
		if got != want {
			t.Errorf("%v: exit %d, stderr %q\n%s\nwhere %v gives exit %d\n%s", c.fromFile, got.code, got.stderr, got.stdout, c.fromFlags, want.code, want.stdout)
		}
	}
	if got := ask(t, "--json", "--owners", file, policy); !strings.Contains(got.stdout, `"normalised":["aws:111122223333","github:acme"]`) {
		t.Errorf("the owners of the file are not echoed:\n%s", got.stdout)
	}
	if got := ask(t, "--json", "--owners", ownersFile(t, ""), policy); got != ask(t, "--json", policy) {
		t.Errorf("an empty file declared something: exit %d, stderr %q\n%s", got.code, got.stderr, got.stdout)
	}
}

// TestOwnersFileReadsAnInheritedDescriptor: a path such as /dev/fd/3 reads
// a descriptor the command inherited, a pipe here, so that a caller can
// hand the owners over without writing them on the command line, where
// any other process of the machine may read them.
func TestOwnersFileReadsAnInheritedDescriptor(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows passes a process no descriptor beyond the standard three, and has no /dev/fd")
	}
	policy, _ := ringsCase(t, "01-branch-pin-and-owner-prefix")
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err := w.WriteString("github:acme\naws:111122223333\n"); err != nil {
		t.Fatal(err)
	}
	w.Close()
	cmd := exec.Command(binary, "admits", "--json", "--owners", "/dev/fd/3", policy)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME")}
	cmd.ExtraFiles = []*os.File{r}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("--owners /dev/fd/3: %v, stderr %q", err, stderr.String())
	}
	want := ask(t, "--json", "--owner", "github:acme", "--owner", "aws:111122223333", policy)
	if stdout.String() != want.stdout || stderr.Len() != 0 {
		t.Errorf("--owners /dev/fd/3 answered\n%s\nstderr %q\nwhere --owner answers\n%s", stdout.String(), stderr.String(), want.stdout)
	}
}

// TestAnOwnersFileNotReadIsAnInvalidFlagValue: a file --owners cannot read,
// one that is missing or a directory, is a command line this command does
// not take: exit 2, the flag package's line naming the path and why it was
// not read, the usage once, and no answer.
func TestAnOwnersFileNotReadIsAnInvalidFlagValue(t *testing.T) {
	policy, _ := ringsCase(t, "01-branch-pin-and-owner-prefix")
	for _, path := range []string{filepath.Join(t.TempDir(), "missing.txt"), t.TempDir()} {
		for _, args := range [][]string{{"--owners", path, policy}, {"--json", "--owner", "github:acme", "--owners", path, policy}} {
			got := ask(t, args...)
			line, _, _ := strings.Cut(got.stderr, "\n")
			prefix := "invalid value " + strconv.QuoteToASCII(path) + " for flag -owners: "
			if got.code != 2 || got.stdout != "" || !strings.HasPrefix(line, prefix) || len(line) == len(prefix) || strings.Count(got.stderr, "usage: cloudarq admits") != 1 {
				t.Errorf("%q: exit %d, stdout %q, stderr %q; want exit 2, %q and why, and the usage", args, got.code, got.stdout, got.stderr, prefix)
			}
		}
	}
}

// TestARefusedLineOfAnOwnersFileIsRefusedAsAnOwnerIs: each line of an
// --owners file is held to what --owner takes, by the same rule and in
// the same words: a line --owner would refuse is an invalid value of
// --owners, exit 2, naming the file and the line's number, never the line,
// then the reason --owner gives, the usage once, and no answer.
//
// The reason --owner gives is read from the command, which echoes the
// value it was given. Windows hands a command its arguments as UTF-16,
// which carries any line not UTF-8 that is WTF-8, as an unpaired surrogate
// is, but not a byte that begins no character, as 0xff: Go writes U+FFFD
// in its place, and the command is given another owner than the line
// holds. There alone, where the echo says the bytes did not arrive, the
// line is held to the reason ownerRefused gives, the rule --owner holds
// every value to, and which every owner the command line carries is held
// to here too, so the words are --owner's on every system.
func TestARefusedLineOfAnOwnersFileIsRefusedAsAnOwnerIs(t *testing.T) {
	policy, _ := ringsCase(t, "01-branch-pin-and-owner-prefix")
	for _, owner := range []string{"gitlab:acme", "bogus", "github:acme/infra", "aws:12", "github:ac\xffme", "github:ac\xed\xa0\x80me", "github:acm\u00e9", "github:acme\rgithub:evil"} {
		byFlag := ask(t, "--owner", owner, policy)
		flagLine, _, _ := strings.Cut(byFlag.stderr, "\n")
		echoed, why, found := strings.Cut(flagLine, " for flag -owner: ")
		if byFlag.code != 2 || !found || why == "" {
			t.Fatalf("--owner %q: exit %d, stderr %q; the case wants an owner --owner refuses", owner, byFlag.code, byFlag.stderr)
		}
		switch carried := echoed == "invalid value "+strconv.QuoteToASCII(owner); {
		case carried && why != ownerRefused(owner):
			t.Fatalf("--owner %q gives %q, where the rule it holds an owner to gives %q", owner, why, ownerRefused(owner))
		case !carried && (runtime.GOOS != "windows" || utf8.ValidString(owner)):
			t.Fatalf("--owner %q echoed %q; the command line did not carry the owner", owner, flagLine)
		case !carried:
			why = ownerRefused(owner)
		}
		file := ownersFile(t, "github:acme\n\n"+owner+"\naws:111122223333\n")
		for _, args := range [][]string{{"--owners", file, policy}, {"--json", "--owner", "github:acme", "--owners", file, policy}} {
			got := ask(t, args...)
			line, _, _ := strings.Cut(got.stderr, "\n")
			prefix := "invalid value " + strconv.QuoteToASCII(file) + " for flag -owners: line 3: "
			if got.code != 2 || got.stdout != "" || line != prefix+why || strings.Count(got.stderr, "usage: cloudarq admits") != 1 {
				t.Errorf("%q holding %q: exit %d, stdout %q, stderr %q; want exit 2, %q and the reason --owner gives, %q, and the usage", args, owner, got.code, got.stdout, got.stderr, prefix, why)
			}
		}
	}
}

// TestAnOwnerRefusedBesideTheOthersIsRefusedAsAnOwnerIs: an owner the
// engine refuses only beside the other owners, as a yes and a no about one
// owner, or beside what a bundle recognises, as a no about the account the
// bundle was read from, is refused as an owner it does not read is: exit
// 2, the flag that gave its first line refused and why, a file by its path
// and the line's number, the usage once, and no answer, in text or in
// JSON; so is a no about the account that manages the bundle's
// Organization beside that Organization declared. A no about another
// account of the bundle, alone, is answered.
func TestAnOwnerRefusedBesideTheOthersIsRefusedAsAnOwnerIs(t *testing.T) {
	policy, _ := ringsCase(t, "01-branch-pin-and-owner-prefix")
	bundle, _ := bundleCase(t, "04-member-account")
	both := ownersFile(t, "github:acme\naws:111122223333\nnot:aws:111122223333\n")
	for _, c := range []struct {
		args   []string
		prefix string
	}{
		{[]string{"--owner", "aws:111122223333", "--owner", "not:aws:111122223333", policy}, `invalid value "aws:111122223333" for flag -owner: another line may be about the same owner`},
		{[]string{"--owners", both, policy}, "invalid value " + strconv.QuoteToASCII(both) + " for flag -owners: line 2: another line may be about the same owner"},
		{[]string{"--owner", "not:aws:123456789012", "--bundle", bundle}, `invalid value "not:aws:123456789012" for flag -owner: this is the account the scan read`},
		{[]string{"--owner", "aws:o-exampleorgid", "--owner", "not:aws:111122223333", "--bundle", bundle}, `invalid value "aws:o-exampleorgid" for flag -owner: one line declares the Organization o-exampleorgid as yours, with every account in it, and another says the account 111122223333 is not yours`},
	} {
		for _, args := range [][]string{c.args, append([]string{"--json"}, c.args...)} {
			got := ask(t, args...)
			if line, _, _ := strings.Cut(got.stderr, "\n"); got.code != 2 || got.stdout != "" || !strings.HasPrefix(line, c.prefix) || strings.Count(got.stderr, "usage: cloudarq admits") != 1 {
				t.Errorf("%q: exit %d, stdout %q, stderr %q; want exit 2, no answer, %q and the usage", args, got.code, got.stdout, got.stderr, c.prefix)
			}
		}
	}
	if got := ask(t, "--json", "--owner", "not:aws:111122223333", "--bundle", bundle); got.code != 0 || got.stdout == "" {
		t.Errorf("a no about the management account of bundle 04: exit %d, stderr %q; want it answered", got.code, got.stderr)
	}
}

// TestAnOwnersFileIsNeverEchoed: whatever a file given to --owners holds,
// the command prints none of a line it refuses: a refused line is named by
// its number, and a file past a bound by what the bound counts. A file
// given by mistake, as a .env, holds secrets on lines no owner is written
// on, and none of them reaches standard error or the answer, in text or in
// JSON, for a trust policy, a token or a bundle.
func TestAnOwnersFileIsNeverEchoed(t *testing.T) {
	policy, _ := ringsCase(t, "01-branch-pin-and-owner-prefix")
	bundle, _ := bundleCase(t, "05-management-account-declared")
	token := `{"iss":"https://token.actions.githubusercontent.com","aud":"sts.amazonaws.com","sub":"repo:acme/infra:ref:refs/heads/main"}`
	// canary is written only of the characters an owner's name holds, so
	// that it is an owner's name where a line declares one, and a file past
	// a bound holds it on a line the engine would take.
	const canary = "s3cretValue-0f_aToken"
	for _, c := range []struct {
		name, file string
		code       int
	}{
		{"a line of no namespace", "github:acme\nAPI_TOKEN=" + canary + "\n", 2},
		{"a line of no namespace owners are declared in", "DATABASE_URL=postgres://app:" + canary + "@db/app\n", 2},
		{"a line declaring a repository", "github:acme/" + canary + "\n", 2},
		{"a line not UTF-8", "github:\xff" + canary + "\n", 2},
		{"a line refused before another", "bogus\nKEY=" + canary + "\n", 2},
		{"a line past its bound", "github:" + canary + strings.Repeat("a", ring.MaxDeclarationLineBytes) + "\n", 1},
		{"more lines than the engine reads", strings.Repeat("github:o\n", ring.MaxDeclarationLines) + "github:" + canary + "\n", 1},
		{"more bytes than the engine reads", "KEY=" + canary + "\n" + strings.Repeat("github:o\n", ring.MaxDeclarationBytes/9+1), 1},
	} {
		file := ownersFile(t, c.file)
		for _, args := range [][]string{
			{"--owners", file, policy},
			{"--json", "--owners", file, policy},
			{"--json", "--owners", file, "--token", token, policy},
			{"--json", "--bundle", bundle, "--owners", file},
		} {
			got := ask(t, args...)
			if got.code != c.code || got.stderr == "" || strings.Contains(got.stdout+got.stderr, canary) {
				t.Errorf("%s, %q: exit %d, stdout %q, stderr %q; want exit %d and nothing of the file", c.name, args, got.code, got.stdout, got.stderr, c.code)
			}
		}
	}
}

// TestOwnersFilePastABoundIsRefusedWhole: a file past a bound the engine
// reads owners within is refused as owners given as --owner past it are,
// as the answer's error, exit 1: a line past the bound of a line, more
// lines than the engine reads, and more bytes, read one byte past the
// bound and no further. The line the read cut short is not held to what
// --owner takes, since it is not the line the file holds: the whole file
// is refused.
func TestOwnersFilePastABoundIsRefusedWhole(t *testing.T) {
	policy, _ := ringsCase(t, "01-branch-pin-and-owner-prefix")
	raw, err := os.ReadFile(policy)
	if err != nil {
		t.Fatal(err)
	}
	long := "github:" + strings.Repeat("a", ring.MaxDeclarationLineBytes)
	lines := strings.Repeat("github:o\n", ring.MaxDeclarationLines+1)
	// lines of 9 bytes: the read stops one byte past the bound, inside the
	// line after the last it holds whole, which it cuts to "githu"
	bytesPast := strings.Repeat("github:o\n", ring.MaxDeclarationBytes/9+1)
	read := bytesPast[:ring.MaxDeclarationBytes+1]
	if !strings.HasSuffix(read, "\ngithu") {
		t.Fatalf("the read ends in %q, not in a line cut short", read[len(read)-10:])
	}
	for _, c := range []struct{ name, file, declared string }{
		{"a line past its bound", "github:acme\n" + long + "\n", "github:acme\n" + long},
		{"more lines than the engine reads", lines, lines},
		{"more bytes than the engine reads", bytesPast, read},
	} {
		want := report.AnswerFor(raw, []byte(c.declared)).Error
		if want == "" {
			t.Fatalf("%s: the engine reads %q", c.name, c.declared[:40])
		}
		got := ask(t, "--owners", ownersFile(t, c.file), policy)
		if got.code != 1 || strings.TrimSpace(got.stderr) != want || got.stdout != want+"\n" {
			t.Errorf("%s: exit %d, stdout %q, stderr %q; want exit 1 and %q", c.name, got.code, got.stdout, got.stderr, want)
		}
	}
}

// TestExplainNamesTheOwnersFile: --explain says, before it answers, that the
// command reads the owners file beside the document and no other file, and
// names the owners given as --owner as it did.
func TestExplainNamesTheOwnersFile(t *testing.T) {
	policy, _ := ringsCase(t, "01-branch-pin-and-owner-prefix")
	file := ownersFile(t, "github:acme\n")
	raw, err := os.ReadFile(policy)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		in   invocation
		want []string
	}{
		{invocation{args: []string{"admits", "--explain", "--owners", file, policy}}, []string{
			"  reads " + policy + " and the owners declared as yours in " + file + ", and no other file",
		}},
		{invocation{args: []string{"admits", "--explain", "--owner", "aws:111122223333", "--owners", file, "-"}, stdin: string(raw)}, []string{
			"  reads the document from standard input and the owners declared as yours in " + file + ", and no other file",
			`  reads the owner "aws:111122223333" from --owner, as yours`,
		}},
	} {
		got := c.in.run(t)
		said := strings.Split(got.stderr, "\n")
		if got.code != 0 || len(said) < 1+len(c.want) || said[0] != "cloudarq admits, before it answers:" {
			t.Fatalf("%v: exit %d\n%s", c.in.args, got.code, got.stderr)
		}
		for i, want := range c.want {
			if said[1+i] != want {
				t.Errorf("%v: --explain says\n%s\nwhere line %d is\n%s", c.in.args, got.stderr, 2+i, want)
			}
		}
		if strings.Contains(got.stderr, `"github:acme" from --owner`) {
			t.Errorf("%v: --explain says an owner of the file came from --owner:\n%s", c.in.args, got.stderr)
		}
	}
}

// TestTheUsageOffersOwnersFile: the usage gives --owners, a file of owners
// one a line, and says a file it cannot read exits 2.
func TestTheUsageOffersOwnersFile(t *testing.T) {
	usage := strings.Join(strings.Fields(invocation{args: nil}.run(t).stderr), " ")
	for _, want := range []string{"--owners <f>", "one a line", "an --owners file it cannot read"} {
		if !strings.Contains(usage, want) {
			t.Errorf("the usage does not say %q:\n%s", want, usage)
		}
	}
}

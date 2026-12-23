package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// hiding is what a file name or a flag can carry that a terminal acts on
// or a reader does not see: ESC, CR, BEL, the 8-bit control sequence
// introducer, DEL and the right-to-left override.
const hiding = "\x1b\r\a\u009b\x7f\u202e"

// hidingNamed is hiding as the words name it where it stands, in text the
// command prints unquoted, as a sentence of the answer names a control or
// a hidden character.
const hidingNamed = "<U+001B><U+000D><U+0007><U+009B><U+007F><U+202E>"

// hidingQuoted is hiding as a quoted name writes it, in ASCII, as the
// answer writes a part's name.
const hidingQuoted = `\x1b\r\a\u009b\x7f\u202e`

// hidingOnDisk is what of hiding a file name on this system can hold, and
// hidingOnDiskNamed is it as the words name it. Windows refuses a C0 control
// in a file name, so there it is DEL, the 8-bit control sequence introducer
// and the right-to-left override.
var hidingOnDisk, hidingOnDiskNamed = func() (string, string) {
	if runtime.GOOS == "windows" {
		return "\u009b\x7f\u202e", "<U+009B><U+007F><U+202E>"
	}
	return hiding, hidingNamed
}()

// notOpened is the reason this system gives for not opening path, a name
// no file has, in its own words.
func notOpened(t *testing.T, path string) string {
	t.Helper()
	f, err := os.Open(path)
	if err == nil {
		f.Close()
		t.Fatalf("%+q was opened; it should name no file", path)
	}
	var pathErr *fs.PathError
	if !errors.As(err, &pathErr) {
		t.Fatalf("opening %+q: %v, not a path error", path, err)
	}
	return pathErr.Err.Error()
}

// rawOnATerminal is the first character of s a terminal would act on or a
// reader would not see, written as it is: a C0 control but the newline that
// ends a line, DEL, a C1 control, or one of the hidden characters these
// tests give the command. It is "" when there is none.
func rawOnATerminal(s string) string {
	for _, r := range s {
		if r < 0x20 && r != '\n' || r >= 0x7f && r <= 0x9f || r == 0x202e || r == 0x3164 {
			return string(r)
		}
	}
	return ""
}

// firstLine is the first line a stream holds.
func firstLine(s string) string {
	first, _, _ := strings.Cut(s, "\n")
	return first
}

// A file name the command could not open is named in the reason as the
// words name a control where it stands, for a document and a bundle alike,
// and a plain name is written as it always was.
func TestAFileNameNamesWhatItHides(t *testing.T) {
	dir := t.TempDir()
	for _, c := range []struct{ name, named string }{
		{"bad" + hiding + "name.json", "bad" + hidingNamed + "name.json"},
		{"filler\u3164.json", "filler<U+3164>.json"},
		{"plain.json", "plain.json"},
	} {
		path, named := filepath.Join(dir, c.name), filepath.Join(dir, c.named)
		want := "cloudarq admits: open " + named + ": " + notOpened(t, path) + "\n"
		for _, args := range [][]string{{path}, {"--bundle", path}} {
			got := ask(t, args...)
			if got.code != exitUnread || got.stderr != want {
				t.Errorf("%+q: exit %d, stderr %+q, want %+q", args, got.code, got.stderr, want)
			}
			if raw := rawOnATerminal(got.stdout + got.stderr); raw != "" {
				t.Errorf("%+q: wrote %+q as it is", args, raw)
			}
		}
	}
}

// --explain says which file it reads before it answers, and names in it
// what the file's name hides, for a document and a bundle alike.
func TestExplainNamesWhatAFileNameHides(t *testing.T) {
	dir := t.TempDir()
	for _, c := range []struct{ name, named string }{
		{"bad" + hidingOnDisk + "name.json", "bad" + hidingOnDiskNamed + "name.json"},
		{"plain.json", "plain.json"},
	} {
		path := filepath.Join(dir, c.name)
		if err := os.WriteFile(path, []byte(ownRepository), 0o600); err != nil {
			t.Fatal(err)
		}
		want := "  reads " + filepath.Join(dir, c.named) + ", and no other file\n"
		for _, args := range [][]string{{"--explain", path}, {"--explain", "--bundle", path}} {
			got := ask(t, args...)
			if !strings.Contains(got.stderr, want) {
				t.Errorf("%+q: --explain does not say %+q:\n%+q", args, want, got.stderr)
			}
			if raw := rawOnATerminal(got.stdout + got.stderr); raw != "" {
				t.Errorf("%+q: wrote %+q as it is", args, raw)
			}
		}
	}
}

// A flag the command does not define, or one it cannot read as a flag, is
// named in the flag package's words with what it hides named where it
// stands, and the usage follows it once; a plain one is written as it
// always was.
func TestAnUnknownFlagNamesWhatItHides(t *testing.T) {
	for _, c := range []struct {
		arg, says string
	}{
		{"--own" + hiding + "er", "flag provided but not defined: -own" + hidingNamed + "er"},
		{"-x" + hiding, "flag provided but not defined: -x" + hidingNamed},
		{"--fill\u3164er", "flag provided but not defined: -fill<U+3164>er"},
		{"---" + hiding, "bad flag syntax: ---" + hidingNamed},
		{"--nonesuch", "flag provided but not defined: -nonesuch"},
		{"---x", "bad flag syntax: ---x"},
	} {
		got := ask(t, c.arg, "x", "policy.json")
		if got.code != exitUsage || got.stdout != "" || firstLine(got.stderr) != c.says || strings.Count(got.stderr, "usage: cloudarq admits") != 1 {
			t.Errorf("%+q: exit %d, stdout %+q, stderr %+q, want first %+q", c.arg, got.code, got.stdout, got.stderr, c.says)
		}
		if raw := rawOnATerminal(got.stdout + got.stderr); raw != "" {
			t.Errorf("%+q: wrote %+q as it is", c.arg, raw)
		}
	}
}

// A value the command echoes back quoted, a subcommand it does not know or
// a flag's value it refuses, writes what it hides as a quoted name does, in
// ASCII, and a plain one as it always was.
func TestAnEchoedValueQuotesWhatItHides(t *testing.T) {
	for _, c := range []struct {
		args []string
		says string
	}{
		{[]string{"sc" + hiding + "an"}, `cloudarq: "sc` + hidingQuoted + `an" is not a command.`},
		{[]string{"scan"}, `cloudarq: "scan" is not a command.`},
		{[]string{"admits", "--owner", "github:ac" + hiding + "me", "p.json"}, `invalid value "github:ac` + hidingQuoted + `me" for flag -owner: an owner is one line; give each owner its own --owner or its own line of --owners`},
		{[]string{"admits", "--dialect", "az" + hiding + "ure", "p.json"}, `invalid value "az` + hidingQuoted + `ure" for flag -dialect: the dialects read are aws, azure and gcp`},
		{[]string{"admits", "--narrow", "1=environment:pr" + hiding + "od", "p.json"}, `invalid value "1=environment:pr` + hidingQuoted + `od" for flag -narrow: a narrowing is one line; give each its own --narrow`},
		{[]string{"admits", "--json=tr" + hiding + "ue", "p.json"}, `invalid boolean value "tr` + hidingQuoted + `ue" for -json: parse error`},
		{[]string{"admits", "--json=yes", "p.json"}, `invalid boolean value "yes" for -json: parse error`},
	} {
		got := invocation{args: c.args}.run(t)
		if got.code != exitUsage || got.stdout != "" || firstLine(got.stderr) != c.says {
			t.Errorf("%+q: exit %d, stdout %+q, stderr %+q, want first %+q", c.args, got.code, got.stdout, got.stderr, c.says)
		}
		if raw := rawOnATerminal(got.stdout + got.stderr); raw != "" {
			t.Errorf("%+q: wrote %+q as it is", c.args, raw)
		}
	}
}

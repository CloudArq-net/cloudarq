package arch

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestTheCoverGateCountsEveryStatement runs make cover, as the Makefile
// writes it, on a module of its own: one package, internal/p, of 4,003
// statements, one of them a return only a negative argument reaches.
//
//   - Its test never passes one, so one statement never runs. go test
//     rounds the figure it prints to one decimal and says 100.0%, so the
//     gate must read the profile itself: it fails, naming the block that
//     never ran and the one statement of 4,003 left uncovered.
//   - Its test passes one too, so every statement runs: the gate passes.
//   - Its test fails: the gate fails, saying the coverage was not measured.
func TestTheCoverGateCountsEveryStatement(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("make cover runs where make and bash do: Linux and macOS")
	}
	const increments = 4000 // with the if, its return and the last return: 4,003 statements
	var src strings.Builder
	src.WriteString("package p\n\n// Add adds increments to n; below zero it gives zero.\nfunc Add(n int) int {\n\tif n < 0 {\n\t\treturn 0\n\t}\n")
	for range increments {
		src.WriteString("\tn++\n")
	}
	src.WriteString("\treturn n\n}\n")
	dir, run := coverModule(t, map[string]string{"internal/p/p.go": src.String()})
	test := func(body string) {
		write(t, filepath.Join(dir, "internal/p/p_test.go"), "package p\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) {\n"+body+"}\n")
	}
	cover := func() (string, error) { return run("make", "-s", "cover", "PURE_PKGS=p") }

	test(fmt.Sprintf("\tif Add(1) != %d {\n\t\tt.Fatal(\"Add(1)\")\n\t}\n", 1+increments))
	if out, err := run("go", "test", "./internal/p/", "-count=1", "-covermode=atomic", "-coverprofile=p.out"); err != nil {
		t.Fatalf("go test on the fixture: %v\n%s", err, out)
	}
	profile, err := os.ReadFile(filepath.Join(dir, "p.out"))
	if err != nil {
		t.Fatal(err)
	}
	var never []string
	for _, line := range strings.Split(strings.TrimSpace(string(profile)), "\n")[1:] {
		if f := strings.Fields(line); len(f) == 3 && f[2] == "0" {
			never = append(never, f[0])
		}
	}
	if len(never) != 1 {
		t.Fatalf("the fixture leaves %d blocks never run, not one:\n%s", len(never), profile)
	}
	if out, err := run("go", "tool", "cover", "-func=p.out"); err != nil || !strings.Contains(out, "100.0%") {
		t.Fatalf("go tool cover does not round the fixture's figure to 100.0%%, so it holds the gate to nothing the figure hides (%v):\n%s", err, out)
	}
	out, err := cover()
	if err == nil {
		t.Errorf("make cover passed internal/p with one of its 4,003 statements never run:\n%s", out)
	}
	for _, want := range []string{never[0], "FAIL: internal/p must be at 100% statement coverage: 1 of 4003 statements never ran"} {
		if !strings.Contains(out, want) {
			t.Errorf("make cover does not say %q:\n%s", want, out)
		}
	}

	test(fmt.Sprintf("\tif Add(1) != %d || Add(-1) != 0 {\n\t\tt.Fatal(\"Add\")\n\t}\n", 1+increments))
	if out, err := cover(); err != nil || !strings.Contains(out, "internal/p: all 4003 statements covered") {
		t.Errorf("make cover did not pass internal/p with every statement run (%v):\n%s", err, out)
	}

	test("\tt.Fatal(\"fails\")\n")
	if out, err := cover(); err == nil || !strings.Contains(out, "FAIL: internal/p did not build or a test failed, so its coverage was not measured") {
		t.Errorf("make cover did not refuse internal/p with a failing test as not measured (%v):\n%s", err, out)
	}
}

// coverModule writes a module of its own holding the Makefile as it is and
// the files given, and returns its directory and a function running a
// command in it.
func coverModule(t *testing.T, files map[string]string) (string, func(name string, args ...string) (string, error)) {
	t.Helper()
	makefile, err := os.ReadFile("../../Makefile")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write(t, filepath.Join(dir, "Makefile"), string(makefile))
	write(t, filepath.Join(dir, "go.mod"), "module example.com/cover\n\ngo 1.22\n\ntoolchain "+runtime.Version()+"\n")
	for name, content := range files {
		write(t, filepath.Join(dir, name), content)
	}
	env := []string{"GOWORK=off", "GOTOOLCHAIN=local", "GOPROXY=off", "GOFLAGS="}
	for _, kv := range os.Environ() {
		// A make running this test passes its own flags down; this make
		// takes none of them.
		if name, _, _ := strings.Cut(kv, "="); name != "MAKEFLAGS" && name != "MFLAGS" && name != "MAKELEVEL" {
			env = append(env, kv)
		}
	}
	return dir, func(name string, args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Dir = dir
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
}

// TestTheCoverGateReadsEveryBlockGoWrites runs make cover on packages whose
// profiles hold the blocks go test writes that a count of statements
// alone would mishandle.
//
//   - A function with an empty body, never called, is a block of no
//     statements that never ran: it holds nothing uncovered, so the gate
//     says nothing of it and passes.
//   - A file whose name holds a space has that space in its profile
//     lines: the gate names its block and fails it as uncovered, not as
//     unreadable.
func TestTheCoverGateReadsEveryBlockGoWrites(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("make cover runs where make and bash do: Linux and macOS")
	}
	_, run := coverModule(t, map[string]string{
		"internal/e/e.go":       "package e\n\n// Empty does nothing.\nfunc Empty() {}\n\n// One gives one.\nfunc One() int {\n\treturn 1\n}\n",
		"internal/e/e_test.go":  "package e\n\nimport \"testing\"\n\nfunc TestOne(t *testing.T) {\n\tif One() != 1 {\n\t\tt.Fatal(\"One\")\n\t}\n}\n",
		"internal/s/my file.go": "package s\n\n// Sign says whether n is below zero.\nfunc Sign(n int) bool {\n\tif n < 0 {\n\t\treturn true\n\t}\n\treturn false\n}\n",
		"internal/s/s_test.go":  "package s\n\nimport \"testing\"\n\nfunc TestSign(t *testing.T) {\n\tif Sign(1) {\n\t\tt.Fatal(\"Sign\")\n\t}\n}\n",
	})

	if out, err := run("go", "test", "./internal/e/", "-count=1", "-covermode=atomic", "-coverprofile=e.out"); err != nil {
		t.Fatalf("go test on the empty-function fixture: %v\n%s", err, out)
	}
	if out, err := run("grep", "-c", " 0 0$", "e.out"); err != nil || strings.TrimSpace(out) != "1" {
		t.Fatalf("the fixture does not write one block of no statements that never ran (%v):\n%s", err, out)
	}
	out, err := run("make", "-s", "cover", "PURE_PKGS=e")
	if err != nil || !strings.Contains(out, "internal/e: all 1 statements covered") {
		t.Errorf("make cover did not pass internal/e, whose only block never run holds no statement (%v):\n%s", err, out)
	}
	if strings.Contains(out, "never ran (0 statements)") {
		t.Errorf("make cover names a block of no statements as never run:\n%s", out)
	}

	out, err = run("make", "-s", "cover", "PURE_PKGS=s")
	if err == nil {
		t.Errorf("make cover passed internal/s with a statement in my file.go never run:\n%s", out)
	}
	for _, want := range []string{"internal/s: example.com/cover/internal/s/my file.go:", "FAIL: internal/s must be at 100% statement coverage: 1 of 3 statements never ran"} {
		if !strings.Contains(out, want) {
			t.Errorf("make cover does not say %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "could not be read") {
		t.Errorf("make cover could not read a profile whose file name holds a space:\n%s", out)
	}
}

// TestTheCoverGateReadsOnlyAProfileItUnderstands runs make cover with a go
// that writes the profile given instead of measuring one. A profile the
// gate cannot read fails it, and one it can is counted by block, once
// however many lines name it, a block that ran on any of them having run.
func TestTheCoverGateReadsOnlyAProfileItUnderstands(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("make cover runs where make and bash do: Linux and macOS")
	}
	dir, run := coverModule(t, map[string]string{
		"fakego": "#!/bin/sh\nfor arg; do case \"$arg\" in -coverprofile=*) cp profile.in \"${arg#-coverprofile=}\" ;; esac; done\n",
	})
	if err := os.Chmod(filepath.Join(dir, "fakego"), 0o755); err != nil {
		t.Fatal(err)
	}
	const (
		a = "example.com/cover/internal/p/a.go:3.10,5.2"
		b = "example.com/cover/internal/p/b.go:7.10,9.2"
		c = "example.com/cover/internal/p/c.go:11.10,13.2"
	)
	const unreadable = "FAIL: internal/p: the coverage profile could not be read"
	for _, tc := range []struct {
		name, profile, want string
		passes              bool
	}{
		{"no mode line", a + " 2 1\n", unreadable, false},
		{"a doubled mode line", "mode: atomic\nmode: atomic\n" + a + " 2 1\n", unreadable, false},
		{"a blank line", "mode: atomic\n" + a + " 2 1\n\n" + b + " 1 1\n", unreadable, false},
		{"a negative count", "mode: atomic\n" + a + " 2 -1\n", unreadable, false},
		{"a missing count", "mode: atomic\n" + a + " 2\n", unreadable, false},
		{"an extra field", "mode: atomic\n" + a + " 2 1 1\n", unreadable, false},
		{"carriage returns", "mode: atomic\r\n" + a + " 2 1\r\n", unreadable, false},
		{"a mode go test does not write", "mode: bogus\n" + a + " 2 1\n", unreadable, false},
		{"a mode the recipe does not ask for", "mode: set\n" + a + " 2 1\n", unreadable, false},
		{"a mode line with more after it", "mode: atomic extra\n" + a + " 2 1\n", unreadable, false},
		{"no block", "mode: atomic\n", "FAIL: internal/p has no statements, so its coverage measures nothing", false},
		{"a block repeated, run on one line", "mode: atomic\n" + a + " 2 0\n" + a + " 2 3\n", "internal/p: all 2 statements covered", true},
		{"a block repeated, run on none", "mode: atomic\n" + a + " 2 0\n" + a + " 2 0\n" + b + " 1 1\n", "FAIL: internal/p must be at 100% statement coverage: 2 of 3 statements never ran", false},
		{"two blocks never run, of different sizes", "mode: atomic\n" + a + " 2 0\n" + b + " 3 0\n" + c + " 4 1\n", "FAIL: internal/p must be at 100% statement coverage: 5 of 9 statements never ran", false},
		{"a file name with spaces", "mode: atomic\nexample.com/cover/internal/p/my big file.go:3.10,5.2 2 1\n", "internal/p: all 2 statements covered", true},
	} {
		write(t, filepath.Join(dir, "profile.in"), tc.profile)
		out, err := run("make", "-s", "cover", "PURE_PKGS=p", "GO=./fakego")
		if (err == nil) != tc.passes || !strings.Contains(out, tc.want) {
			t.Errorf("%s: make cover returned %v and did not say %q:\n%s", tc.name, err, tc.want, out)
		}
	}
}

// TestTheCoverGateRefusesToExamineNothing runs make cover with no package to
// examine: a gate that examined nothing is no gate, so it fails, saying so.
func TestTheCoverGateRefusesToExamineNothing(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("make cover runs where make and bash do: Linux and macOS")
	}
	_, run := coverModule(t, nil)
	for _, pkgs := range []string{"PURE_PKGS=", "PURE_PKGS= "} {
		out, err := run("make", "-s", "cover", pkgs)
		if err == nil || !strings.Contains(out, "FAIL: PURE_PKGS names no package, so make cover examined nothing") {
			t.Errorf("make cover %q did not fail saying it examined nothing (%v):\n%s", pkgs, err, out)
		}
	}
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

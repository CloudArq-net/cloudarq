package arch

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestMakeRunsTheGoThatGoModNames: every target of the Makefile runs the Go
// of go.mod's toolchain line. The go command itself takes that line for the
// least version it may be, so a newer Go installed would run in its place,
// and what one version counts, builds or passes is not what another does.
// The Makefile is run beside a go.mod written for the purpose, with a
// stand-in for go that prints the version it is told to be.
func TestMakeRunsTheGoThatGoModNames(t *testing.T) {
	makefile, err := os.ReadFile(filepath.Join(moduleRoot(t), "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	run := func(t *testing.T, gomod string, env ...string) (string, error) {
		t.Helper()
		dir := t.TempDir()
		for name, file := range map[string]struct {
			text string
			mode os.FileMode
		}{
			"Makefile": {string(makefile), 0o644},
			"go.mod":   {gomod, 0o644},
			"go":       {"#!/bin/sh\necho \"runs $GOTOOLCHAIN\"\n", 0o755},
		} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(file.text), file.mode); err != nil {
				t.Fatal(err)
			}
		}
		// make hands the path to a shell, which on Windows too takes a backslash for an escape
		make := exec.CommandContext(t.Context(), "make", "-s", "vet", "GO="+filepath.ToSlash(filepath.Join(dir, "go")))
		make.Dir = dir
		make.Env = append(os.Environ(), env...)
		out, err := make.CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}

	const gomod = "module example.com/m\n\ngo 1.24.13\n\ntoolchain go1.27.1\n"
	for _, set := range []string{"", "auto", "local", "go1.27.5"} {
		t.Run("GOTOOLCHAIN="+set, func(t *testing.T) {
			out, err := run(t, gomod, "GOTOOLCHAIN="+set)
			if err != nil || out != "runs go1.27.1" {
				t.Errorf("make vet: %v, %q, want go1.27.1", err, out)
			}
		})
	}
	t.Run("a go.mod that names none is refused", func(t *testing.T) {
		out, err := run(t, "module example.com/m\n\ngo 1.24.13\n")
		if err == nil || !strings.Contains(out, "go.mod has no toolchain line") {
			t.Errorf("make vet: %v, %q, want a refusal that names the line", err, out)
		}
	})
}

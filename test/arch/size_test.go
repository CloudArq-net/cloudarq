package arch

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// TestMakeCheckHoldsTheBrowserEngineToItsBudget: make check asks for the
// size of the WebAssembly engine beside every check of Go, and make size fails on a module one byte
// over the budget, on a tool that is missing and on a size that was not
// measured. TinyGo, wasm-opt and brotli are stand-ins here, brotli's writing
// as many bytes as the case says, so what is tested is the holding and not
// the engine's own size, which make size measures.
func TestMakeCheckHoldsTheBrowserEngineToItsBudget(t *testing.T) {
	root := moduleRoot(t)
	makefile, err := os.ReadFile(filepath.Join(root, "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	check := regexp.MustCompile(`(?m)^check: (.*)$`).FindSubmatch(makefile)
	if check == nil || string(check[1]) != "check-go size" {
		t.Errorf("make check asks for %q, want check-go and size", check)
	}

	engine, err := os.ReadFile(filepath.Join(root, "web", "engine", "module.sh"))
	if err != nil {
		t.Fatal(err)
	}
	written := regexp.MustCompile(`(?m)^budget_brotli=([0-9]+)$`).FindSubmatch(engine)
	if written == nil {
		t.Fatal("web/engine/module.sh writes no budget_brotli")
	}
	budget, err := strconv.Atoi(string(written[1]))
	if err != nil {
		t.Fatal(err)
	}

	// make size runs the script apart from this test, so go test sees that the
	// script changed, and does not answer from its cache, only if it is read here.
	if _, err := os.ReadFile(filepath.Join(root, "web", "engine", "size.sh")); err != nil {
		t.Fatal(err)
	}

	// The last argument after -o is the file each tool writes.
	const writes = "#!/bin/bash\nwhile [ $# -gt 0 ]; do [ \"$1\" = -o ] && out=$2; shift; done\necho module > \"$out\"\n"
	run := func(t *testing.T, bytes int, without string) (string, error) {
		t.Helper()
		dir := t.TempDir()
		for name, text := range map[string]string{
			"tinygo":   writes,
			"wasm-opt": writes,
			"brotli":   fmt.Sprintf("#!/bin/bash\nprintf '%%*s' %d ''\n", bytes),
		} {
			if name == without {
				// found first and not to be run, as a tool that is broken is
				text = "#!/bin/bash\nexit 127\n"
			}
			if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		size := exec.CommandContext(t.Context(), "make", "-s", "size")
		size.Dir = root
		size.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
		out, err := size.CombinedOutput()
		return string(out), err
	}

	t.Run("at the budget it passes", func(t *testing.T) {
		out, err := run(t, budget, "")
		if want := fmt.Sprintf("size: %d bytes brotli is within the budget of %d", budget, budget); err != nil || !strings.Contains(out, want) {
			t.Errorf("make size: %v, %q, want %q", err, out, want)
		}
	})
	t.Run("one byte over it fails", func(t *testing.T) {
		out, err := run(t, budget+1, "")
		if want := fmt.Sprintf("FAIL: %d bytes brotli exceeds the budget of %d", budget+1, budget); err == nil || !strings.Contains(out, want) {
			t.Errorf("make size: %v, %q, want a failure that says %q", err, out, want)
		}
	})
	t.Run("a size not measured fails", func(t *testing.T) {
		if out, err := run(t, 0, ""); err == nil || !strings.Contains(out, "was not measured") {
			t.Errorf("make size: %v, %q, want a failure that says the size was not measured", err, out)
		}
	})
	for _, tool := range []string{"tinygo", "wasm-opt", "brotli"} {
		t.Run("without "+tool+" it fails", func(t *testing.T) {
			if out, err := run(t, budget, tool); err == nil || strings.Contains(out, "within the budget") {
				t.Errorf("make size: %v, %q, want a failure", err, out)
			}
		})
	}
}

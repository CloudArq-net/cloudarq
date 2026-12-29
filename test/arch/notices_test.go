package arch

import (
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// TestTheNoticesNameEveryModuleOfTheCollector holds the list of modules in
// THIRD_PARTY_NOTICES to what the collector's binary is built of, on every
// system a release has one for: every module but the collector's own, at its
// version, and none that is not in it.
func TestTheNoticesNameEveryModuleOfTheCollector(t *testing.T) {
	root := moduleRoot(t)
	built := map[string]bool{}
	for _, system := range []string{"linux", "darwin", "windows"} {
		list := exec.Command("go", "list", "-deps", "-f", "{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}}{{end}}{{end}}", "./cmd/cloudarq-collect")
		list.Dir = filepath.Join(root, "internal", "collect")
		list.Env = append(os.Environ(), "GOOS="+system, "GOARCH=amd64", "CGO_ENABLED=0")
		out, err := list.Output()
		if err != nil {
			t.Fatalf("go list for %s: %v", system, err)
		}
		found := 0
		for line := range strings.Lines(string(out)) {
			if line = strings.TrimSpace(line); line != "" {
				built[line] = true
				found++
			}
		}
		if found == 0 {
			t.Fatalf("go list for %s named no module, so this test proved nothing", system)
		}
	}
	notices, err := os.ReadFile(filepath.Join(root, "THIRD_PARTY_NOTICES"))
	if err != nil {
		t.Fatal(err)
	}
	named := modulesNamed(t, string(notices))
	for _, module := range slices.Sorted(maps.Keys(built)) {
		if !named[module] {
			t.Errorf("%s is in the collector's binary and THIRD_PARTY_NOTICES does not name it", module)
		}
	}
	for _, module := range slices.Sorted(maps.Keys(named)) {
		if !built[module] {
			t.Errorf("THIRD_PARTY_NOTICES names %s, which is not in the collector's binary", module)
		}
	}
	t.Logf("%d modules in the collector's binary, %d named", len(built), len(named))
}

// modulesNamed is the list the notices give of the collector's modules, each
// with its version. A module of the SDK is named there by its path within it.
func modulesNamed(t *testing.T, notices string) map[string]bool {
	t.Helper()
	const first, last = "each module's go.sum hash is pinned there:", "Their NOTICE files read:"
	_, list, begins := strings.Cut(notices, first)
	list, _, ends := strings.Cut(list, last)
	if !begins || !ends {
		t.Fatalf("THIRD_PARTY_NOTICES has no list between %q and %q", first, last)
	}
	named := map[string]bool{}
	for _, module := range regexp.MustCompile(`(\S+)\s+(v[0-9]\S*[0-9])`).FindAllStringSubmatch(list, -1) {
		path := module[1]
		if !strings.HasPrefix(path, "github.com/") {
			path = "github.com/aws/aws-sdk-go-v2/" + path
		}
		if named[path+" "+module[2]] {
			t.Errorf("THIRD_PARTY_NOTICES names %s twice", path)
		}
		named[path+" "+module[2]] = true
	}
	return named
}

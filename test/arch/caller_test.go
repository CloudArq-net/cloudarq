package arch

import (
	"bytes"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"slices"
	"strings"
	"testing"
)

// callerCopy is one place a strip that takes people out of what a bundle
// holds lives, with the package it is compiled in: out of a refusal's
// message for AWS and Azure, and out of an allow policy's members for
// Google Cloud.
type callerCopy struct{ path, pkg string }

// callerStrips are the strips, each kept twice: the engine's copy, which
// reads bundles already written, and the collector's, which writes them.
// The engine's module may not import the collector's, and the collector
// could import the engine only by a published version, so each file is
// kept twice. strip is the function each copy must declare.
var callerStrips = []struct {
	provider, strip string
	copies          [2]callerCopy
}{
	{"AWS", "withoutPeople", [2]callerCopy{
		{"../../internal/report/caller.go", "report"},
		{"../../internal/collect/aws/caller.go", "aws"},
	}},
	{"Azure", "withoutAzurePeople", [2]callerCopy{
		{"../../internal/report/azurecaller.go", "report"},
		{"../../internal/collect/azure/caller.go", "azure"},
	}},
	{"Google Cloud", "withoutGooglePeople", [2]callerCopy{
		{"../../internal/report/gcpmembers.go", "report"},
		{"../../internal/collect/gcp/members.go", "gcp"},
	}},
}

// TestEachStripIsOneFileKeptTwice holds each strip's copies to one text.
// Below the package clause they are the same bytes. Above it, neither
// carries a build constraint that could leave it out of a build. And each
// compiles alone, as a package of its one file, so neither reads a name
// another file of its package declares: the same text cannot mean two
// things in its two packages.
func TestEachStripIsOneFileKeptTwice(t *testing.T) {
	for _, strip := range callerStrips {
		var bodies [][]byte
		for _, c := range strip.copies {
			bodies = append(bodies, stripBody(t, c, strip.strip))
		}
		engine, collector := strip.copies[0].path, strip.copies[1].path
		if !bytes.Equal(bodies[0], bodies[1]) {
			engineLines, collectorLines := strings.Split(string(bodies[0]), "\n"), strings.Split(string(bodies[1]), "\n")
			line := 0
			for line < min(len(engineLines), len(collectorLines)) && engineLines[line] == collectorLines[line] {
				line++
			}
			t.Errorf("the %s copies differ at line %d below their package clauses:\n%s: %+q\n%s: %+q", strip.provider, line+1,
				engine, lineAt(engineLines, line), collector, lineAt(collectorLines, line))
			continue
		}
		t.Logf("%s strip: %s and %s are the same %d bytes below their package clauses", strip.provider, engine, collector, len(bodies[0]))
	}
}

// stripBody reads one copy, checks it as TestEachStripIsOneFileKeptTwice
// says, and returns what stands below its package clause.
func stripBody(t *testing.T, c callerCopy, strip string) []byte {
	t.Helper()
	raw, err := os.ReadFile(c.path)
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, c.path, raw, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	if file.Name.Name != c.pkg {
		t.Fatalf("%s is in package %s, not %s", c.path, file.Name.Name, c.pkg)
	}
	for _, line := range strings.Split(string(raw[:fset.Position(file.Package).Offset]), "\n") {
		if strings.HasPrefix(line, "//go:build") || strings.HasPrefix(line, "// +build") {
			t.Errorf("%s: %s could leave this copy out of a build", c.path, line)
		}
	}
	if !slices.ContainsFunc(file.Decls, func(d ast.Decl) bool {
		f, ok := d.(*ast.FuncDecl)
		return ok && f.Recv == nil && f.Name.Name == strip
	}) {
		t.Errorf("%s declares no function %s", c.path, strip)
	}
	config := types.Config{Importer: importer.ForCompiler(fset, "source", nil)}
	if _, err := config.Check(c.pkg, fset, []*ast.File{file}, nil); err != nil {
		t.Errorf("%s does not compile alone: %v", c.path, err)
	}
	clause := fset.Position(file.Name.End()).Offset
	newline := bytes.IndexByte(raw[clause:], '\n')
	if newline < 0 {
		t.Fatalf("%s holds nothing below its package clause", c.path)
	}
	return raw[clause+newline+1:]
}

func lineAt(lines []string, i int) string {
	if i < len(lines) {
		return lines[i]
	}
	return "(the file has ended)"
}

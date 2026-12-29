package arch

import (
	"encoding/json"
	"go/ast"
	"go/constant"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// errorfPath is the package the browser engine's own packages word their
// errors with, in fmt's place.
const errorfPath = modulePrefix + "internal/errorf"

// modulePackage is a package of the browser engine as go list gives it.
type modulePackage struct {
	ImportPath, Dir  string
	GoFiles, Imports []string
	Standard         bool
}

// tinygoTags are the tags TinyGo builds the module under, as tinygo info
// gives them for web/wasm/target.json with -scheduler=none.
const tinygoTags = "tinygo.wasm,tinygo,purego,osusergo,math_big_pure_go,gc.precise,scheduler.none,serial.none,tinygo.unicore"

// browserPackages are the packages the WebAssembly engine is built from,
// under the tags TinyGo builds it with, and with cgo on, as TinyGo has it.
func browserPackages(t *testing.T, flags ...string) []modulePackage {
	t.Helper()
	args := append([]string{"list", "-deps", "-tags", tinygoTags, "-json=ImportPath,Dir,GoFiles,Imports,Standard"}, flags...)
	cmd := exec.Command("go", append(args, "./web/wasm")...)
	cmd.Dir = "../.."
	cmd.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm", "CGO_ENABLED=1")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list the browser engine: %v", err)
	}
	return decodePackages(t, out)
}

// decodePackages reads what go list -json wrote.
func decodePackages(t *testing.T, out []byte) []modulePackage {
	t.Helper()
	var listed []modulePackage
	for dec := json.NewDecoder(strings.NewReader(string(out))); dec.More(); {
		var p modulePackage
		if err := dec.Decode(&p); err != nil {
			t.Fatal(err)
		}
		listed = append(listed, p)
	}
	return listed
}

// importsFmt are the packages of listed that import fmt, but the standard
// library's own and those named in except.
func importsFmt(listed []modulePackage, except ...string) []string {
	var out []string
	for _, p := range listed {
		if !p.Standard && slices.Contains(p.Imports, "fmt") && !slices.Contains(except, p.ImportPath) {
			out = append(out, p.ImportPath)
		}
	}
	return out
}

// TestTheBrowserEngineLinksNoFmt: no package of the engine's own that its
// WebAssembly module is built from imports fmt. One call of it brings back
// all of it, which prints by reflection and writes and reads floats: about
// 23,000 bytes compressed. encoding/json and encoding/hex import it for calls
// the engine does not make, which the linker drops, and so does the census's
// tenancy package, whose errors only compiling its own data can meet, before
// it is released.
func TestTheBrowserEngineLinksNoFmt(t *testing.T) {
	const tenancy = "github.com/CloudArq-net/issuers/tenancy"
	listed := browserPackages(t)
	if !slices.ContainsFunc(listed, func(p modulePackage) bool { return p.ImportPath == errorfPath }) ||
		!slices.ContainsFunc(listed, func(p modulePackage) bool { return p.ImportPath == modulePrefix+"internal/report" }) {
		t.Fatalf("the browser engine's %d packages hold neither internal/report nor internal/errorf, so nothing was examined", len(listed))
	}
	for _, path := range importsFmt(listed, tenancy) {
		t.Errorf("%s imports fmt, which the WebAssembly engine then carries whole; word its errors with internal/errorf", path)
	}

	planted := append(slices.Clone(listed), modulePackage{ImportPath: modulePrefix + "internal/planted", Imports: []string{"fmt"}})
	if got := importsFmt(planted, tenancy); !slices.Contains(got, modulePrefix+"internal/planted") {
		t.Errorf("a package importing fmt was planted and not found: %q", got)
	}
}

// TestTheBrowserEngineIsReadUnderItsOwnTags: a file that TinyGo compiles into
// the WebAssembly engine, and no other build does, is read too. One is planted
// in internal/report for each tag, and each imports fmt.
func TestTheBrowserEngineIsReadUnderItsOwnTags(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, tag := range []string{"tinygo", "tinygo.wasm", "purego", "osusergo", "math_big_pure_go", "gc.precise", "scheduler.none", "serial.none", "tinygo.unicore", "cgo", "js", "wasm"} {
		dir := t.TempDir()
		planted, overlay := filepath.Join(dir, "planted.go"), filepath.Join(dir, "overlay.json")
		replace, err := json.Marshal(map[string]map[string]string{"Replace": {filepath.Join(root, "internal", "report", "planted.go"): planted}})
		if err != nil {
			t.Fatal(err)
		}
		source := "//go:build " + tag + "\n\npackage report\n\nimport _ \"fmt\"\n"
		for name, text := range map[string]string{planted: source, overlay: string(replace)} {
			if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if got := importsFmt(browserPackages(t, "-overlay", overlay)); !slices.Contains(got, modulePrefix+"internal/report") {
			t.Errorf("a file built under %s alone, importing fmt, was planted in internal/report and not read", tag)
		}
	}
}

// TestTheTokenizerLinksNoFmt: internal/jsonread gives jsontext its options in
// one place and never asks a jsontext.Token for its text. A second place is
// where the linker no longer sees which options are given, and keeps the call
// that takes any of them; and a Token's text may be a float's. Either brings fmt,
// or the tables that write a float, back into the WebAssembly engine, with
// no import to show it.
func TestTheTokenizerLinksNoFmt(t *testing.T) {
	uses := func(files []string, src any) (options, texts int) {
		_, _, info := typeChecked(t, "jsonread", files, src)
		for _, o := range info.Uses {
			f, ok := o.(*types.Func)
			switch {
			case !ok:
			case f.FullName() == "encoding/json.DefaultOptionsV1":
				options++
			case strings.HasPrefix(f.FullName(), "(encoding/json/jsontext.Token).") && f.Name() != "Kind" && f.Name() != "Bool":
				texts++
			}
		}
		return options, texts
	}
	var files []string
	for _, p := range browserPackages(t) {
		if p.ImportPath == modulePrefix+"internal/jsonread" {
			for _, f := range p.GoFiles {
				files = append(files, filepath.Join(p.Dir, f))
			}
		}
	}
	if slices.ContainsFunc(files, func(f string) bool { return filepath.Base(f) == "older.go" }) {
		return // jsontext is not built, and encoding/json itself reads
	}
	if options, texts := uses(files, nil); options != 1 || texts != 0 {
		t.Errorf("internal/jsonread gives jsontext its options in %d places, not 1, and takes a token's text in %d, not 0", options, texts)
	}
	const plant = `package jsonread

import (
	"encoding/json"
	"encoding/json/jsontext"
	"strings"
)

var a = jsontext.NewDecoder(strings.NewReader("1"), json.DefaultOptionsV1())
var b = jsontext.NewDecoder(strings.NewReader("1"), json.DefaultOptionsV1())
var tok, _ = a.ReadToken()
var _, _ = tok.Kind(), tok.String()
`
	if options, texts := uses([]string{"planted.go"}, plant); options != 2 || texts != 1 {
		t.Errorf("two places and one token's text were planted, and %d and %d found", options, texts)
	}
}

// TestEveryCallOfErrorfIsOneItKnows: every call of internal/errorf, in the
// WebAssembly engine and in the command line, writes a constant format whose
// verbs it knows, with a value of the kind each takes, and as many values as
// verbs. errorf panics on any other, and go vet passes one: %q of a string, or
// %d of an int64, is right for fmt.
func TestEveryCallOfErrorfIsOneItKnows(t *testing.T) {
	cmd := exec.Command("go", "list", "-json=ImportPath,Dir,GoFiles,Imports", "./...")
	cmd.Dir = "../.."
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list the command line: %v", err)
	}
	for build, packages := range map[string][]modulePackage{"the WebAssembly engine": browserPackages(t), "the command line": decodePackages(t, out)} {
		seen := 0
		for _, p := range packages {
			if !slices.Contains(p.Imports, errorfPath) {
				continue
			}
			var files []string
			for _, f := range p.GoFiles {
				files = append(files, filepath.Join(p.Dir, f))
			}
			calls, wrong := errorfCalls(t, p.ImportPath, files, nil)
			seen += calls
			for _, w := range wrong {
				t.Error(w)
			}
		}
		if seen < 80 {
			t.Errorf("%d calls of internal/errorf were read in %s, fewer than it holds", seen, build)
		}
	}

	const plant = `package planted

import (
	"io"

	"` + errorfPath + `"
)

type named string

var format = "%s"

var _ = errorf.Errorf("%s %+q %d %v %w %%", "a", "b", 1, io.EOF, io.EOF)
var _ = errorf.Sprintf("a" + "%s", "b")

var _ = errorf.Errorf("%q", "a")
var _ = errorf.Errorf("%+d", 1)
var _ = errorf.Errorf("%x", 1)
var _ = errorf.Errorf("%d", "a")
var _ = errorf.Errorf("%d", int64(1))
var _ = errorf.Errorf("%s", named("a"))
var _ = errorf.Errorf("%s", io.EOF)
var _ = errorf.Errorf("%v", "a")
var _ = errorf.Errorf("%w", nil)
var _ = errorf.Errorf("%s")
var _ = errorf.Errorf("a", "b")
var _ = errorf.Sprintf("100%")
var _ = errorf.Errorf("%+%%q", "a")
var _ = errorf.Errorf(format, "a")
var _ = errorf.Errorf("%s", []any{"a"}...)
var _ = errorf.Errorf
`
	const right, planted = 2, 16
	calls, wrong := errorfCalls(t, "planted", []string{"planted.go"}, plant)
	if calls != right+planted || len(wrong) != planted {
		t.Errorf("of %d uses of errorf, %d of them wrong, %d were read and %d found wrong: %q", right+planted, planted, calls, len(wrong), wrong)
	}
}

// errorfCalls type-checks a package and reads its uses of internal/errorf: how
// many there are, and what is wrong with each that it would panic on, or whose
// format or values cannot be read here. src is the text of the one file named,
// or nil to read each file named.
func errorfCalls(t *testing.T, path string, files []string, src any) (calls int, wrong []string) {
	t.Helper()
	position, parsed, info := typeChecked(t, path, files, src)
	called := map[*ast.Ident]bool{}
	for _, f := range parsed {
		// A call stands before the name it calls.
		ast.Inspect(f, func(n ast.Node) bool {
			what, at := "", token.NoPos
			switch n := n.(type) {
			case *ast.CallExpr:
				name, ok := n.Fun.(*ast.SelectorExpr)
				if !ok || !ofErrorf(info.Uses[name.Sel]) {
					return true
				}
				called[name.Sel] = true
				format := info.Types[n.Args[0]].Value
				switch {
				case format == nil:
					what = "its format is not constant"
				case n.Ellipsis.IsValid():
					what = "its values are a list, which is not read"
				default:
					what = heldToFormat(info, constant.StringVal(format), n.Args[1:])
				}
				at = n.Pos()
			case *ast.Ident:
				if called[n] || !ofErrorf(info.Uses[n]) {
					return true
				}
				what, at = "it is not called, so what it is given is not read", n.Pos()
			default:
				return true
			}
			calls++
			if what != "" {
				wrong = append(wrong, position(at)+": "+what)
			}
			return true
		})
	}
	return calls, wrong
}

func ofErrorf(o types.Object) bool {
	return o != nil && o.Pkg() != nil && o.Pkg().Path() == errorfPath
}

// heldToFormat is what is wrong with a format and its values: a verb errorf does
// not know, a value of another kind than its verb takes, or not as many values
// as verbs. It is empty where nothing is.
func heldToFormat(info *types.Info, format string, values []ast.Expr) string {
	anError := types.Universe.Lookup("error").Type()
	n := 0
	for rest := strings.ReplaceAll(format, "%%", "\x00"); ; n++ {
		_, after, found := strings.Cut(rest, "%")
		if !found {
			break
		}
		var takes types.Type
		switch {
		case strings.HasPrefix(after, "+q"):
			takes, rest = types.Typ[types.String], after[2:]
		case strings.HasPrefix(after, "s"):
			takes, rest = types.Typ[types.String], after[1:]
		case strings.HasPrefix(after, "d"):
			takes, rest = types.Typ[types.Int], after[1:]
		case strings.HasPrefix(after, "v"), strings.HasPrefix(after, "w"):
			takes, rest = anError, after[1:]
		default:
			return "it holds a verb errorf does not know"
		}
		if n >= len(values) {
			continue
		}
		got := info.Types[values[n]].Type
		if got == types.Typ[types.UntypedNil] || !types.Identical(types.Default(got), takes) && !(takes == anError && types.AssignableTo(got, takes)) {
			return "it gives a " + got.String() + " to a verb that takes a " + takes.String()
		}
	}
	if n != len(values) {
		return "its verbs and its values are not as many"
	}
	return ""
}

// typeChecked reads a package and what each name in it is, and gives the
// words a place in it is said in. src is the text of the one file named, or
// nil to read each file named.
func typeChecked(t *testing.T, path string, files []string, src any) (position func(token.Pos) string, parsed []*ast.File, info *types.Info) {
	t.Helper()
	fset := token.NewFileSet()
	for _, name := range files {
		f, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		parsed = append(parsed, f)
	}
	info = &types.Info{Types: map[ast.Expr]types.TypeAndValue{}, Uses: map[*ast.Ident]types.Object{}}
	config := types.Config{Importer: importer.ForCompiler(fset, "source", nil)}
	if _, err := config.Check(path, fset, parsed, info); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return func(at token.Pos) string { return fset.Position(at).String() }, parsed, info
}

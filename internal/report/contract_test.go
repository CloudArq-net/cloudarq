package report

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/ring"
)

// The answer's members are read by their names, and a consumer reading one
// member by its name must not meet the same name meaning something else a
// level down: a count of lines beside a list of rows, a list of grants
// beside a list of their numbers, an echo of the owners declared beside the
// owners a grant is pinned to. These tests hold every name the answer and
// the explanation write to one meaning, over every document the corpus
// holds, read with owners declared and refused and with tokens.

// sameNameAlready are the names that carried two kinds of value before the
// rings, which the version rule keeps as they are: a token's count of
// claims beside an outcome's list of them, a claim's constraint beside the
// rendered constraint that excludes a token, and a grant's witness token
// beside whether a token is an outcome's witness. They are the only names
// allowed two kinds, and only these two.
var sameNameAlready = map[string][]string{
	"claims":     {"array of object", "number"},
	"constraint": {"object", "string"},
	"witness":    {"bool", "string"},
}

// contractSamples is every answer and explanation the contract tests read,
// as JSON: each case of testdata/rings with its own declaration, then with
// lines the engine refuses added to it, and explained for a token, and
// read with no owner and re-marked with its own declaration; every
// document of the grants and policy corpora; a document and a token that
// cannot be read; a declaration past its bound; the answers a scan's
// findings keep for roles trusting the account the scan read, which it
// recognises, alone and beside an owner declared, and for roles whose use
// was read and whose answer has no finding; each case of
// testdata/answers with its own declaration; and every credential of
// testdata/credentials answered as Azure's, alone and with owners declared,
// as a managed identity's, whose bounds are others, and as an
// application's a bundle read whole, the one door whose fixes are proven.
func contractSamples(t *testing.T) [][]byte {
	t.Helper()
	token := []byte(`{"iss":"https://token.actions.githubusercontent.com","aud":"sts.amazonaws.com","sub":"repo:acme/infra:ref:refs/heads/main","repository_owner_id":"123456"}`)
	var out [][]byte
	add := func(doc, owners []byte) {
		out = append(out, AdmitsFor(doc, owners), ExplainFor(doc, token, owners))
	}
	for _, name := range ringsCases(t) {
		doc, owners := ringsCase(t, name)
		add(doc, owners)
		add(doc, append(append([]byte{}, owners...), "gitlab:x\nnope\ngithub:acme/infra\n"...))
		again := remarkNow(Admits(doc), string(owners))
		if _, declined := declinedOf(again); !declined {
			out = append(out, again)
		}
	}
	var paths []string
	for _, pattern := range []string{"../../testdata/grants/*/aws.json", "../../testdata/policies/*.json", "testdata/escapes.json", "../../testdata/given/*"} {
		found, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		paths = append(paths, found...)
	}
	for _, p := range paths {
		doc, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		add(doc, nil)
	}
	for _, name := range answerCases(t) {
		add(answerCase(t, name))
	}
	out = append(out, narrowingSamples(t)...)
	doc, _ := ringsCase(t, "01-branch-pin-and-owner-prefix")
	out = append(out,
		Admits([]byte("not a document")),
		Explain(doc, []byte("not a token")),
		AdmitsFor(doc, []byte(strings.Repeat("github:o\n", ring.MaxDeclarationLines+1))),
	)
	// and the answers to a No, one taken beside an Organization declared
	// and one refused beside a yes on the same owner
	out = append(out,
		AdmitsFor([]byte(strangerTrust), []byte("aws:"+orgID+"\nnot:aws:444455556666")),
		AdmitsFor([]byte(strangerTrust), []byte("aws:444455556666\nnot:aws:444455556666")),
	)
	// and the readings of aws:PrincipalOrgPaths a grant keeps, which no
	// document under testdata writes a condition on: pins, a start left
	// open, and an organisation named beside a pin
	for _, r := range byPaths {
		out = append(out, AdmitsFor([]byte(r.document), nil))
	}
	bundle := bundleOf(t, nil, testRole{"admin", ownAccountTrust}, testRole{"both", ownAndManaging})
	for _, owners := range []string{"", "aws:" + management} {
		for i := range findingsOf(t, bundle, owners).Roles {
			out = append(out, findingsOf(t, bundle, owners).Roles[i].Answer)
		}
	}
	// and the answers with no finding that keep whether the role was used
	for _, edit := range []func(map[string]any){unusedRole, lastUsedOf(map[string]any{}, "2024-01-02T03:04:05Z")} {
		out = append(out, findingsOf(t, bundleOf(t, edit, testRole{"deploy", strangerTrust}), "aws:444455556666").Roles[0].Answer)
	}
	// and the answers that say why the resource control policies do not
	// apply, each way a bundle records it
	for _, c := range rcpCases {
		out = append(out, rcpKept(t, c.edit, c.role, ""))
	}
	// and the answer that names the partition its role is in
	out = append(out, findingsOf(t, bundleOf(t, inPartition("aws-cn", nil), testRole{"admin", ownAccountTrust}), "").Roles[0].Answer)
	credentials, err := filepath.Glob("../../testdata/credentials/*.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range credentials {
		doc, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		managed, _ := azureAnswerPlaced(doc, nil, managedIdentity, nil)
		out = append(out, AzureAnswerFor(doc, nil).JSON(), AzureAnswerFor(doc, []byte("github:acme\ngitlab:x\n")).JSON(), AzureAnswer{managed, azureDialect}.JSON(),
			AzureAnswer{answeredWhole(doc, []byte("github:acme\n")), azureDialect}.JSON())
	}
	if len(out) < 200 {
		t.Fatalf("%d answers and explanations; the contract would be held over too few", len(out))
	}
	return out
}

// metAt is where one name was met: the path to it and the kind of value
// it held there.
type metAt struct{ path, kind string }

// members walks a decoded JSON value and records every object member it
// holds, by name, with the kind of value each held: an object, a string, a
// number, a bool, or an array by the kind of its elements. A null, or an
// array holding nothing but empty arrays, says nothing of the kind, and is
// not recorded.
func members(v any, path string, into map[string][]metAt) {
	switch v := v.(type) {
	case map[string]any:
		for name, value := range v {
			at := path + "." + name
			if kind := kindOf(value); kind != "" {
				into[name] = append(into[name], metAt{at, kind})
			}
			members(value, at, into)
		}
	case []any:
		for _, e := range v {
			members(e, path+"[]", into)
		}
	}
}

func kindOf(v any) string {
	switch v := v.(type) {
	case map[string]any:
		return "object"
	case string:
		return "string"
	case float64:
		return "number"
	case bool:
		return "bool"
	case []any:
		for _, e := range v {
			if kind := kindOf(e); kind != "" {
				return "array of " + kind
			}
		}
	}
	return ""
}

// qualified walks a decoded JSON value and reports every member named
// <something>State whose object holds no member named <something>: a
// member that qualifies another is named for the member it qualifies, as
// the state beside a place is its state.
func qualified(v any, path string, report func(path string)) {
	switch v := v.(type) {
	case map[string]any:
		for name, value := range v {
			if of, ok := strings.CutSuffix(name, "State"); ok {
				if _, beside := v[of]; !beside {
					report(path + "." + name)
				}
			}
			qualified(value, path+"."+name, report)
		}
	case []any:
		for _, e := range v {
			qualified(e, path+"[]", report)
		}
	}
}

// TestEveryMemberNameMeansOneThing: across every answer and explanation,
// each member name holds one kind of value wherever it is written, except
// the two names that already held two before the rings; and a member named
// for a state sits beside the member whose state it is.
func TestEveryMemberNameMeansOneThing(t *testing.T) {
	seen := map[string][]metAt{}
	unqualified := map[string]bool{}
	all := append(contractSamples(t), gcpContractSamples(t)...)
	samples := len(all)
	for _, sample := range all {
		var v any
		if err := json.Unmarshal(sample, &v); err != nil {
			t.Fatalf("not JSON: %v\n%s", err, sample)
		}
		members(v, "", seen)
		qualified(v, "", func(path string) { unqualified[path] = true })
	}
	for _, path := range slices.Sorted(maps.Keys(unqualified)) {
		t.Errorf("%s names a state and sits beside no member it is the state of", path)
	}
	for name, met := range seen {
		byKind := map[string][]string{}
		for _, m := range met {
			if !slices.Contains(byKind[m.kind], m.path) {
				byKind[m.kind] = append(byKind[m.kind], m.path)
			}
		}
		kinds := make([]string, 0, len(byKind))
		for k := range byKind {
			kinds = append(kinds, k)
		}
		sort.Strings(kinds)
		if allowed, ok := sameNameAlready[name]; ok {
			if !slices.Equal(kinds, allowed) {
				t.Errorf("%q holds %v; before the rings it held %v, and the version rule keeps it so", name, kinds, allowed)
			}
			continue
		}
		if len(kinds) > 1 {
			var where []string
			for _, k := range kinds {
				where = append(where, k+" at "+strings.Join(byKind[k], ", "))
			}
			t.Errorf("%q means %d things: %s", name, len(kinds), strings.Join(where, "; "))
		}
	}
	// every name the answer's types declare was met, so that no member
	// passed by being absent from every sample
	declared := map[string]bool{}
	for _, v := range []any{Answer{}, Explanation{}, AzureAnswer{}, GCPAnswer{}} {
		tagNames(reflect.TypeOf(v), declared, map[reflect.Type]bool{})
	}
	for name := range declared {
		if len(seen[name]) == 0 {
			t.Errorf("no sample writes %q; its meaning went unexamined", name)
		}
	}
	if !t.Failed() {
		t.Logf("%d member names declared, each met and each meaning one thing across %d answers and explanations", len(declared), samples)
	}
}

// TestEveryObjectNameIsOneType: within the answer, and within the
// explanation, a name that holds an object holds one kind of object
// wherever it is written, so that a consumer reading the members of one
// reads the same members everywhere: who a population is, as words, is
// never also who it is as a typed kind and value. The corpus test above
// holds the kind of value a name holds; this one holds which object, by
// the type that writes it.
func TestEveryObjectNameIsOneType(t *testing.T) {
	for _, root := range []any{Answer{}, Explanation{}} {
		objects := map[string]map[string]bool{}
		objectTypes(reflect.TypeOf(root), objects, map[reflect.Type]bool{})
		for _, name := range slices.Sorted(maps.Keys(objects)) {
			if types := slices.Sorted(maps.Keys(objects[name])); len(types) > 1 {
				t.Errorf("in the %T, %q holds %d kinds of object: %s", root, name, len(types), strings.Join(types, ", "))
			}
		}
		if len(objects) == 0 {
			t.Fatalf("the %T holds no object; the check examined nothing", root)
		}
		t.Logf("the %T: %d names hold an object, each one kind of object", root, len(objects))
	}
}

// objectTypes records, for every exported field of t and of the types it
// holds whose value is an object or a list of objects, its JSON name and
// the type of that object.
func objectTypes(t reflect.Type, into map[string]map[string]bool, done map[reflect.Type]bool) {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct || done[t] {
		return
	}
	done[t] = true
	for i := range t.NumField() {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		held := f.Type
		for held.Kind() == reflect.Pointer || held.Kind() == reflect.Slice {
			held = held.Elem()
		}
		if name, _, _ := strings.Cut(f.Tag.Get("json"), ","); name != "" && name != "-" && held.Kind() == reflect.Struct {
			if into[name] == nil {
				into[name] = map[string]bool{}
			}
			into[name][held.String()] = true
		}
		objectTypes(f.Type, into, done)
	}
}

// tagNames collects the JSON names of every exported field of t and of the
// types it holds.
func tagNames(t reflect.Type, into map[string]bool, done map[reflect.Type]bool) {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct || done[t] {
		return
	}
	done[t] = true
	for i := range t.NumField() {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name != "" && name != "-" {
			into[name] = true
		}
		tagNames(f.Type, into, done)
	}
}

// enumerated is every member whose values are a closed set, by the type
// and the JSON name the schema writes it under, with the set the engine
// draws its values from. A consumer reads a value it does not know as
// Unknown, which it can only do with the set it knows written down, so
// each is written beside its field after "Values:", and held here to the
// tables in internal/ring and the constants in this package.
func enumerated() map[string][]string {
	places := names(func(i int) string { return ring.Place(i).String() }, "place")
	states := names(func(i int) string { return ring.State(i).String() }, "state")
	outcomes := names(func(i int) string { return ring.Outcome(i).String() }, "outcome")
	// a placed grant's placement is its places; the other outcomes are
	// their own placement, and "placed" itself is never written
	placement := append(slices.Clone(places), slices.DeleteFunc(outcomes, func(o string) bool { return o == ring.Placed.String() })...)
	// the zero scope names no tenant and pins nothing, and the zero reason
	// is a line that declared an owner: neither is written by an owner or
	// by a refused line
	scopes := slices.DeleteFunc(names(func(i int) string { return ring.Scope(i).String() }, "scope"), func(s string) bool { return s == ring.ScopeNone.String() })
	reasons := slices.DeleteFunc(names(func(i int) string { return ring.Reason(i).String() }, "reason"), func(r string) bool { return r == ring.NoReason.String() })
	return map[string][]string{
		"Row.place":              places,
		"Row.state":              states,
		"Grant.placement":        placement,
		"Grant.placementState":   states,
		"Outcome.placement":      placement,
		"Outcome.placementState": states,
		"Population.place":       places,
		"Population.state":       states,
		"Population.basis":       names(func(i int) string { return ring.Basis(i).String() }, "basis"),
		"Owner.scope":            scopes,
		"Owner.kind":             names(func(i int) string { return ring.Kind(i).String() }, "kind"),
		"RefusedLine.reason":     reasons,
		"Bound.bound":            {rcpBound, scpBound, callersBound, providersBound, poolProvidersBound, settingsBound, conditionalAccessBound, poolStateBound, providerStateBound, accountStateBound, denyPoliciesBound, accessBoundaryBound},
		"Answer.rcpsDoNotApply":  {rcpsServiceLinked, rcpsManagement, orgNone},
		"AzureAnswer.dialect":    {azureDialect},
		"GCPAnswer.dialect":      {gcpDialect},
		"GCPOutsideMembers.kind": slices.Clone(outsideKinds),
		"GCPOutsideMembers.by":   {byOpeningRole, byUnreadRole, byAttachingRole, byChangingRole, byCondition, byDeletedMember},
		"Explanation.result":     {refusedResult, admittedResult, notProvenResult, notAdmittedResult, notKnownResult},
		// a finding's rule, its inputs, and the kinds it names its callers
		// by: a closed set each, as a consumer keys on them
		"Finding.rule":           {RuleOwnerLeftOpen, RuleNoOwner, RuleNoExternalID, RuleAnyAccount, wantAnyRepository, wantAnyBranch, wantBranchPattern},
		"Caller.kind":            {"platform", "aws-account", "github-owner", "github-repository"},
		"Inputs.noSecret":        {inputYes, inputNo},
		"Inputs.externalId":      {externalIDRequired, externalIDAbsent, inputNotApplicable, inputNotKnown},
		"Inputs.refs":            {"any-branch", "branch-pattern", inputNotKnown, inputNotRead},
		"Inputs.management":      {inputYes, inputNo, inputNotKnown},
		"Inputs.registrableName": {inputNotChecked},
		"Inputs.danglingIssuer":  {inputNotChecked},
		"Inputs.reach":           {inputNotRead},
		"Inputs.used":            {inputNo, inputNotKnown, inputNotRead},
		"Declarations.used":      {inputNo, inputNotKnown},
	}
}

// names reads a ring name table through the values' String: every value
// from zero until the first the table does not hold, which the package
// renders as the kind and its number.
func names(of func(int) string, kind string) []string {
	var out []string
	for i := 0; ; i++ {
		s := of(i)
		if s == kind+"("+strconv.Itoa(i)+")" {
			return out
		}
		out = append(out, s)
	}
}

// writtenValues reads, from the schema's own source, the values written
// beside each field after "Values:", by type and JSON name.
func writtenValues(t *testing.T) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	fset := gotoken.NewFileSet()
	for _, file := range []string{"answer.go", "explain.go", "finding.go", "gcp.go"} {
		f, err := parser.ParseFile(fset, file, nil, parser.ParseComments)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			spec, ok := n.(*ast.TypeSpec)
			if !ok {
				return true
			}
			fields, ok := spec.Type.(*ast.StructType)
			if !ok {
				return false
			}
			for _, field := range fields.Fields.List {
				_, list, found := strings.Cut(strings.Join(strings.Fields(field.Doc.Text()), " "), "Values: ")
				if !found || field.Tag == nil {
					continue
				}
				list, _, _ = strings.Cut(list, ".")
				tag, _ := strconv.Unquote(field.Tag.Value)
				name, _, _ := strings.Cut(reflect.StructTag(tag).Get("json"), ",")
				out[spec.Name.Name+"."+name] = strings.Split(list, ", ")
			}
			return false
		})
	}
	return out
}

// valueAt maps where the corpus writes an enumerated value to the field
// that declares it.
var valueAt = map[string]string{
	".rings[].place":                         "Row.place",
	".beside[].place":                        "Row.place",
	".rings[].state":                         "Row.state",
	".beside[].state":                        "Row.state",
	".grants[].placement[]":                  "Grant.placement",
	".grants[].placementState":               "Grant.placementState",
	".grants[].populations[].place":          "Population.place",
	".grants[].populations[].state":          "Population.state",
	".grants[].populations[].basis":          "Population.basis",
	".grants[].populations[].owners[].scope": "Owner.scope",
	".grants[].populations[].owners[].kind":  "Owner.kind",
	".declarations.refusedLines[].reason":    "RefusedLine.reason",
	".declarations.used":                     "Declarations.used",
	".bounds.items[].bound":                  "Bound.bound",
	".rcpsDoNotApply":                        "Answer.rcpsDoNotApply",
	".dialect":                               "AzureAnswer.dialect",
	".outside.members[].kind":                "GCPOutsideMembers.kind",
	".outside.members[].by":                  "GCPOutsideMembers.by",
	".result":                                "Explanation.result",

	".grants[].populations[].finding.rule":                   "Finding.rule",
	".grants[].populations[].finding.callers[].kind":         "Caller.kind",
	".grants[].populations[].finding.inputs.noSecret":        "Inputs.noSecret",
	".grants[].populations[].finding.inputs.externalId":      "Inputs.externalId",
	".grants[].populations[].finding.inputs.refs":            "Inputs.refs",
	".grants[].populations[].finding.inputs.management":      "Inputs.management",
	".grants[].populations[].finding.inputs.registrableName": "Inputs.registrableName",
	".grants[].populations[].finding.inputs.danglingIssuer":  "Inputs.danglingIssuer",
	".grants[].populations[].finding.inputs.reach":           "Inputs.reach",
	".grants[].populations[].finding.inputs.used":            "Inputs.used",
}

// valuesAt walks a decoded JSON value and calls at with every string it
// holds and the path to it.
func valuesAt(v any, path string, at func(path, value string)) {
	switch v := v.(type) {
	case map[string]any:
		for name, value := range v {
			valuesAt(value, path+"."+name, at)
		}
	case []any:
		for _, e := range v {
			valuesAt(e, path+"[]", at)
		}
	case string:
		at(path, v)
	}
}

// TestTheValueSetsAreWritten: each enumerated member lists its values
// beside its field, the list is the set the engine draws them from, and
// every value the corpus writes there is on it.
func TestTheValueSetsAreWritten(t *testing.T) {
	want, written := enumerated(), writtenValues(t)
	for field, values := range want {
		got, ok := written[field]
		switch {
		case !ok:
			t.Errorf("%s writes no values beside it; want %q", field, values)
		case !slices.Equal(slices.Sorted(slices.Values(got)), slices.Sorted(slices.Values(values))):
			t.Errorf("%s writes the values %q; the engine draws them from %q", field, got, values)
		}
	}
	for field := range written {
		if _, ok := want[field]; !ok {
			t.Errorf("%s writes values beside it that no test holds to the engine's", field)
		}
	}
	met, unlisted := map[string]int{}, map[string]bool{}
	gcpSamples := gcpContractSamples(t)
	all := append(contractSamples(t), gcpSamples...)
	for i, sample := range all {
		var v any
		if err := json.Unmarshal(sample, &v); err != nil {
			t.Fatal(err)
		}
		// an explanation's grants are outcomes, at the same paths; a Google
		// Cloud answer's dialect is a GCPAnswer's, at the path an Azure
		// answer's is at
		_, explanation := v.(map[string]any)["token"]
		gcpAnswer := i >= len(all)-len(gcpSamples)
		valuesAt(v, "", func(path, value string) {
			field, ok := valueAt[path]
			if !ok {
				return
			}
			if rest, grant := strings.CutPrefix(field, "Grant."); grant && explanation {
				field = "Outcome." + rest
			}
			if field == "AzureAnswer.dialect" && gcpAnswer {
				field = "GCPAnswer.dialect"
			}
			met[field]++
			if !slices.Contains(written[field], value) {
				unlisted[path+" holds "+strconv.Quote(value)+", which the values written beside "+field+" do not list"] = true
			}
		})
	}
	for _, e := range slices.Sorted(maps.Keys(unlisted)) {
		t.Error(e)
	}
	for field := range want {
		if met[field] == 0 {
			t.Errorf("no sample writes %s; its values went unexamined", field)
		}
	}
}

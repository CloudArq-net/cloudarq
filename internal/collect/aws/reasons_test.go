package aws

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Every reason the collector gives a role for its last use, or its services,
// not being read stands in one file, written by this package and read by the
// engine (internal/report/notread_test.go), so that neither says one that the
// other does not know.
var update = flag.Bool("update", false, "write testdata/last-use/not-read.json from this run, then read the rationale beside it and say why the new reasons are right")

const notReadFile = "../../../testdata/last-use/not-read.json"

// The calls last use is read with, as IAM names them.
const (
	askedOfRole  = "iam:GetRole"
	askedToStart = "iam:GenerateServiceLastAccessedDetails"
	askedToRead  = "iam:GetServiceLastAccessedDetails"
)

// fate is what AWS answers for one role of an account: each member nil where
// the call answers as it does for a role AWS says nothing odd of, whose job
// lists s3, unused, and which was last used on usedLast.
type fate struct {
	role string
	// listed and got change what ListRoles, and GetRole, answer of it.
	listed, got func(body string) string
	start, get  func() (int, string)
	read        func(marker string, n int) (int, string)
}

const usedLast = `<LastUsedDate>2025-11-12T08:00:00Z</LastUsedDate><Region>us-east-1</Region>`

// refusedNaming is a refusal in words that name a person.
func refusedNaming() (int, string) {
	return http.StatusForbidden, refusedXML("AccessDenied", "User: arn:aws:iam::"+account+":user/alice.smith is not authorized")
}

func goneRole() (int, string) {
	return http.StatusNotFound, refusedXML("NoSuchEntity", "The role cannot be found.")
}

// swapped is a change of an answer that must hold old.
func swapped(t *testing.T, old, new string) func(string) string {
	return func(body string) string {
		changed := strings.Replace(body, old, new, 1)
		if changed == body {
			t.Fatalf("%s holds no %s", body, old)
		}
		return changed
	}
}

// fatesOf are the fates of one account's roles that each meet one of the
// reasons, but for those of a call that is asked no more.
func fatesOf(t *testing.T) []fate {
	const day = "2026-09-29T09:30:05Z"
	const ended = `<JobCompletionDate>2026-10-02T18:00:09Z</JobCompletionDate>`
	const failure = `<Error><Message>not allowed for arn:aws:iam::123456789012:user/alice.smith</Message><Code>ServiceFailure</Code></Error>`
	unused := serviceXML("ec2", "Amazon EC2", "", "")
	of := func(role, last string) string { return serviceOfXML(role, "s3", "Amazon S3", last, "us-east-1") }
	page := func(services ...string) func(string, int) (int, string) {
		return func(string, int) (int, string) { return completedXML(false, "", services...) }
	}
	raw := func(status, inside string) func(string, int) (int, string) {
		return func(string, int) (int, string) { return detailsXML(status, inside, false) }
	}
	list := func(services ...string) string {
		return `<ServicesLastAccessed>` + strings.Join(services, "") + `</ServicesLastAccessed>`
	}
	get := func(old, new string) func(string) string { return swapped(t, old, new) }
	another := func() (int, string) { return generatedXML("job-of-two") }
	many := make([]string, jobPageSize)
	return []fate{
		{role: "whole"},
		// a name another begins with, and ends with a comma as a sentence may
		{role: "whole,"},
		{role: "gone", get: goneRole},
		{role: "refused", get: refusedNaming},
		{role: "nothing", get: func() (int, string) {
			return 200, `<GetRoleResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><GetRoleResult></GetRoleResult></GetRoleResponse>`
		}},
		{role: "again", got: get(`<RoleId>AROAAGAIN</RoleId>`, `<RoleId>AROANEWROLE</RoleId>`)},
		{role: "moved", got: get(`:role/moved<`, `:role/ci/moved<`)},
		{role: "no-id", listed: get(`<RoleId>AROANO-ID</RoleId>`, ``)},
		{role: "no-last-use", got: get(`<RoleLastUsed>`+usedLast+`</RoleLastUsed>`, ``)},
		{role: "no-region", got: get(`<Region>us-east-1</Region>`, `<Region>global</Region>`)},
		{role: "no-date", got: get(`<LastUsedDate>2025-11-12T08:00:00Z</LastUsedDate>`, ``)},
		{role: "used-later", read: raw("FAILED", list(of("used-later", day))+failure)},
		// one used within the 90 days all the same, which its job says later, in
		// words that end in a person's name and in ones that do not
		{role: "used-both", got: get("2025-11-12T08:00:00Z", "2026-07-14T18:00:00Z"), read: raw("FAILED", list(of("used-both", day))+failure)},
		{role: "used-both-refused", got: get("2025-11-12T08:00:00Z", "2026-07-14T18:00:00Z"), read: func(marker string, _ int) (int, string) {
			if marker == "" {
				return completedXML(true, "next", of("used-both-refused", day))
			}
			return refusedNaming()
		}},
		// and two used long before them, as its job says a few hours later
		{role: "hours-later", read: raw("FAILED", list(of("hours-later", "2025-11-12T11:00:00Z")))},
		{role: "hours-later-marker", read: raw("COMPLETED", ended+list(of("hours-later-marker", "2025-11-12T11:00:00Z"))+`<Marker>next</Marker>`)},
		{role: "hours-later-error", read: raw("COMPLETED", ended+list(of("hours-later-error", "2025-11-12T11:00:00Z"))+failure)},
		{role: "used-undated", read: raw("FAILED", list(strings.Replace(unused, ">0<", ">1<", 1))+failure)},
		{role: "gone-before", start: goneRole},
		{role: "gone-throughout", start: goneRole, get: goneRole},
		{role: "not-started", start: refusedNaming},
		{role: "no-job", start: func() (int, string) { return generatedXML("") }},
		{role: "two-a", start: another},
		{role: "two-b", start: another},
		{role: "not-answered", read: func(string, int) (int, string) { return refusedNaming() }},
		{role: "failed", read: raw("FAILED", failure)},
		{role: "failed-silent", read: raw("FAILED", ``)},
		{role: "status", read: raw("STOPPED by arn:aws:iam::123456789012:user/alice.smith", ``)},
		{role: "no-status", read: raw("", ``)},
		{role: "with-error", read: raw("COMPLETED", ended+list(unused)+failure)},
		{role: "no-end", read: raw("COMPLETED", list(unused))},
		{role: "no-list", read: raw("COMPLETED", ended)},
		{role: "lost-use", read: func(_ string, n int) (int, string) {
			if n == 1 {
				return detailsXML("IN_PROGRESS", list(of("lost-use", "2025-11-01T00:00:00Z")), false)
			}
			return completedXML(false, "", unused)
		}},
		{role: "before-made", read: raw("COMPLETED", strings.Replace(ended, "18:00:09", "17:00:00", 1)+list(unused))},
		{role: "two-times", read: func(marker string, _ int) (int, string) {
			if marker == "" {
				return completedXML(true, "next", unused)
			}
			return detailsXML("COMPLETED", strings.Replace(ended, "18:00:09", "18:00:08", 1)+list(), false)
		}},
		{role: "no-marker", read: func(string, int) (int, string) { return completedXML(true, "") }},
		{role: "marker", read: raw("COMPLETED", ended+list(unused)+`<Marker>next</Marker>`)},
		{role: "twice", read: page(unused, unused)},
		{role: "another", read: page(of("other", "2025-11-01T00:00:00Z"))},
		{role: "older", read: page(of("older", "2023-01-02T00:00:00Z"))},
		{role: "undated", read: page(strings.Replace(serviceXML("EC2", "Amazon EC2", "", ""), ">0<", ">1<", 1))},
		{role: "action", read: page(strings.Replace(unused, `<TotalAuthenticatedEntities>0</TotalAuthenticatedEntities>`,
			`<TrackedActionsLastAccessed><member><ActionName>RunInstances</ActionName><LastAccessedTime>2025-11-01T00:00:00Z</LastAccessedTime></member></TrackedActionsLastAccessed>`, 1))},
		{role: "nobody", read: page(strings.Replace(of("nobody", "2025-11-01T00:00:00Z"), `<LastAuthenticatedEntity>arn:aws:iam::`+account+`:role/nobody</LastAuthenticatedEntity>`, ``, 1))},
		{role: "none-counted", read: page(strings.Replace(of("none-counted", "2025-11-01T00:00:00Z"), ">1<", ">0<", 1))},
		{role: "after-the-end", read: page(of("after-the-end", "2026-10-02T18:00:10Z"))},
		{role: "no-namespace", read: page(serviceXML("", "Amazon EC2", "", ""))},
		{role: "no-name", read: page(serviceXML("ec2", "", "", ""))},
		{role: "service-region", read: page(serviceOfXML("service-region", "ec2", "Amazon EC2", "2025-11-01T00:00:00Z", "EU-WEST-1"))},
		{role: "many", read: func(marker string, n int) (int, string) {
			for i := range many {
				many[i] = serviceXML("s"+strconv.Itoa(n*jobPageSize+i), "A service", "", "")
			}
			return completedXML(true, "next"+marker, many...)
		}},
		{role: "pages", read: func(marker string, _ int) (int, string) { return completedXML(true, "next"+marker) }},
		// one whose use another's job names, and that one
		{role: "named"},
		{role: "naming", read: raw("FAILED", list(of("named", day))+failure)},
		{role: "undated-early", read: func(_ string, n int) (int, string) {
			if n == 1 {
				return detailsXML("IN_PROGRESS", list(strings.Replace(unused, ">0<", ">1<", 1)), false)
			}
			return completedXML(false, "", serviceOfXML("undated-early", "ec2", "Amazon EC2", "2025-11-12T08:00:00Z", "us-east-1"))
		}},
		// the last, since it takes every wait the part has
		{role: "running", read: raw("IN_PROGRESS", ``)},
	}
}

// sameFate is n roles, each r and its number, every one from the from'th on
// answered as f is.
func sameFate(n, from int, f fate) []fate {
	fates := make([]fate, n)
	for i := range fates {
		if i >= from {
			fates[i] = f
		}
		fates[i].role = "r" + strconv.Itoa(i)
	}
	return fates
}

// ran reads the last use of an account whose roles meet fates, in a run that
// ends as the calls of the action ends has been asked the endsAt'th time,
// where it names one.
func ran(t *testing.T, fates []fate, ends string, endsAt int) Bundle {
	t.Helper()
	s := standing(t)
	of := func(name string) fate {
		return fates[slices.IndexFunc(fates, func(f fate) bool { return f.role == name })]
	}
	s.page = func(int, string) (int, string) {
		var roles []string
		for _, f := range fates {
			body := roleXML(f.role, githubPolicy)
			if f.listed != nil {
				body = f.listed(body)
			}
			roles = append(roles, body)
		}
		return pageXML(false, "", roles...)
	}
	run, end := context.WithCancel(context.Background())
	t.Cleanup(end)
	calls := map[string]int{}
	count := func(call string) {
		if calls[call]++; call == ends && calls[call] == endsAt {
			end()
		}
	}
	s.generate = func(arn string) (int, string) {
		count(askedToStart)
		name := arn[strings.LastIndex(arn, "/")+1:]
		if start := of(name).start; start != nil {
			return start()
		}
		return generatedXML("job-" + name)
	}
	s.details = func(job, marker string, n int) (int, string) {
		count(askedToRead)
		if read := of(strings.TrimPrefix(job, "job-")).read; read != nil {
			return read(marker, n)
		}
		return completedXML(false, "", serviceXML("s3", "Amazon S3", "", ""))
	}
	s.getRole = func(name string) (int, string) {
		count(askedOfRole)
		f := of(name)
		if f.get != nil {
			return f.get()
		}
		status, body := gotRoleXML(name, usedLast)
		if f.got != nil {
			body = f.got(body)
		}
		return status, body
	}
	r := reader(s, nil)
	r.LastUse = true
	waited(&r)
	bundle, err := r.Collect(run)
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	eachReadOrSaysWhy(t, bundle)
	return bundle
}

// withoutServicesRun is the run whose bundle is written WithoutServices.
const withoutServicesRun = "the services left out of a bundle too large"

// toldRun is one run of the file the engine reads.
type toldRun struct {
	Name   string          `json:"name"`
	Bundle json.RawMessage `json:"bundle"`
}

// The file holds every reason: an account whose roles each meet one, one for
// each call refused of ten roles in a row, and one for each call the run's
// time ended in.
func TestTheFileOfReasonsIsWhatTheCollectorWrites(t *testing.T) {
	denied := func(string, int) (int, string) { return refusedNaming() }
	var runs []toldRun
	var said []string
	for _, c := range []struct {
		name    string
		fates   []fate
		ends    string
		endsAt  int
		refused string // the calls refused, and how many times each
	}{
		{"each role its own reason", fatesOf(t), "", 0, askedToStart + " 2, " + askedToRead + " 2, " + askedOfRole + " 2"},
		{"starting a job refused of ten in a row", sameFate(13, 1, fate{start: refusedNaming}), "", 0, askedToStart + " 10"},
		{"reading a job refused of ten in a row", sameFate(13, 1, fate{read: denied}), "", 0, askedToRead + " 10"},
		{"GetRole refused of ten in a row", sameFate(13, 1, fate{get: refusedNaming}), "", 0, askedOfRole + " 10"},
		{"every call refused", sameFate(13, 0, fate{start: refusedNaming, get: refusedNaming}), "", 0, askedToStart + " 10, " + askedOfRole + " 10"},
		{"the time ended as a job was started", sameFate(4, 4, fate{}), askedToStart, 2, askedToStart + " 1, " + askedToRead + " 1, " + askedOfRole + " 1"},
		{"the time ended as a job was read", sameFate(4, 4, fate{}), askedToRead, 2, askedToRead + " 1, " + askedOfRole + " 1"},
		{"the time ended as GetRole was asked", sameFate(4, 4, fate{}), askedOfRole, 2, askedOfRole + " 1"},
		{withoutServicesRun, sameFate(2, 1, fate{read: func(string, int) (int, string) {
			return completedXML(false, "", serviceOfXML("r1", "s3", "Amazon S3", "2025-11-12T11:00:00Z", "us-east-1"))
		}}), "", 0, ""},
	} {
		bundle := ran(t, c.fates, c.ends, c.endsAt)
		if c.name == withoutServicesRun {
			bundle.WithoutServices()
			eachReadOrSaysWhy(t, bundle)
		}
		var refused []string
		for _, call := range []string{askedToStart, askedToRead, askedOfRole} {
			n := 0
			for _, line := range bundle.Refused {
				if line.Call == call {
					n++
				}
			}
			if n > 0 {
				refused = append(refused, call+" "+strconv.Itoa(n))
			}
		}
		if got := strings.Join(refused, ", "); got != c.refused {
			t.Errorf("%s: refused %s, want %s", c.name, got, c.refused)
		}
		var out bytes.Buffer
		if err := bundle.Encode(&out); err != nil {
			t.Fatal(err)
		}
		runs = append(runs, toldRun{c.name, out.Bytes()})
		said = append(said, notReadOf(bundle))
	}
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", " ")
	if err := encoder.Encode(runs); err != nil {
		t.Fatal(err)
	}
	if *update {
		if err := os.WriteFile(notReadFile, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if written, err := os.ReadFile(notReadFile); err != nil || !bytes.Equal(written, out.Bytes()) {
		t.Errorf("%s is not what the collector writes (%v): %d bytes, and it writes %d; read the change, then run this test with -update", notReadFile, err, len(written), out.Len())
	}
	all := strings.Join(said, "\n")
	if strings.Contains(all, "alice") {
		t.Errorf("a reason names a person:\n%s", all)
	}
	for _, words := range wordsOfReasons(t, 40, "lastuse.go", "services.go") {
		if !strings.Contains(all, words) {
			t.Errorf("no role of the file says %q, which the collector can write", words)
		}
	}
}

// wordsOfReasons are the words the collector writes a reason with in sources,
// atLeast pieces of them: each string of two words or more, cut where a value
// goes into it, but for what --explain says, a refusal's message and what is
// said of the Regions, which are no role's.
func wordsOfReasons(t *testing.T, atLeast int, sources ...string) []string {
	var words []string
	for _, source := range sources {
		file, err := parser.ParseFile(token.NewFileSet(), source, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.ImportSpec:
				return false
			case *ast.FuncDecl:
				return n.Name.Name != "regionsAsAnswered"
			case *ast.CallExpr:
				called, ok := n.Fun.(*ast.SelectorExpr)
				if ok && called.Sel.Name == "jobAnswer" {
					return false
				}
				return !ok || called.Sel.Name != "explain"
			case *ast.KeyValueExpr:
				key, ok := n.Key.(*ast.Ident)
				return !ok || key.Name != "Message"
			case *ast.AssignStmt:
				to, ok := n.Lhs[0].(*ast.SelectorExpr)
				return !ok || len(n.Lhs) > 1 || to.Sel.Name != "Message"
			case *ast.BasicLit:
				if n.Kind != token.STRING {
					return true
				}
				text, err := strconv.Unquote(n.Value)
				if err != nil {
					t.Fatal(err)
				}
				for _, part := range regexp.MustCompile(`%[+a-z]+`).Split(text, -1) {
					if strings.Contains(strings.TrimSpace(part), " ") {
						words = append(words, part)
					}
				}
			}
			return true
		})
	}
	if len(words) < atLeast {
		t.Fatalf("%d pieces of reasons were found in the source, so it was not read as it is written: %q", len(words), words)
	}
	return words
}

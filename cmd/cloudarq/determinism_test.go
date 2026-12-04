package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestDeterminismOfTheCommand runs the command in fresh processes and
// compares bytes. Fresh processes are the half that matters: Go randomises
// map iteration per process, so an unsorted range in the rendering can be
// stable within one binary run and different in the next, which is how a
// bug of this class survives an in-process loop. The rendering's own
// in-process loop is TestDeterminismOfTheText, in internal/report; `make
// determinism` runs both, and every other TestDeterminism, in twenty fresh
// processes.
func TestDeterminismOfTheCommand(t *testing.T) {
	runs := 0
	// the ways --explain prints once the command has answered, counted so
	// that a run in which no grant said who and how fails rather than agrees
	ways := 0
	for path := range corpus(t) {
		for _, args := range [][]string{{path}, {"--json", path}, {"--explain", path}} {
			first := ask(t, args...)
			ways += strings.Count(first.stderr, "\n    how  ")
			for i := 0; i < 2; i++ {
				again := ask(t, args...)
				if again.stdout != first.stdout || again.stderr != first.stderr || again.code != first.code {
					t.Fatalf("%v: run %d differs", args, i+2)
				}
				runs++
			}
		}
	}
	// every rings case with the owners it declares, whose echo, rings and
	// owners must come out in one order in every process
	for _, name := range ringsCaseNames(t) {
		path, owners := ringsCase(t, name)
		args := append(append([]string{"--json"}, owners...), path)
		first := ask(t, args...)
		for i := 0; i < 2; i++ {
			if again := ask(t, args...); again.stdout != first.stdout || again.code != first.code {
				t.Fatalf("%v: run %d differs", args, i+2)
			}
			runs++
		}
	}
	// every bundle case, as text and as findings: the roles come out in the
	// bundle's order, and what is said beside each in one form, in every
	// process
	for _, name := range bundleCaseNames(t) {
		path, owners := bundleCase(t, name)
		for _, args := range [][]string{append(append([]string{}, owners...), "--bundle", path), append(append([]string{"--json"}, owners...), "--bundle", path), append(append([]string{"--explain"}, owners...), "--bundle", path)} {
			first := ask(t, args...)
			ways += strings.Count(first.stderr, "\n    how  ")
			for i := 0; i < 2; i++ {
				if again := ask(t, args...); again.stdout != first.stdout || again.stderr != first.stderr || again.code != first.code {
					t.Fatalf("%v: run %d differs", args, i+2)
				}
				runs++
			}
		}
	}
	// every Entra tenant's bundle, alone and with the owners its declared
	// run names, as text, as findings and with --explain: the doors come
	// out in the order of their IDs, and what is said of each in one form,
	// in every process
	for _, run := range azureBundleRuns(t) {
		for _, args := range [][]string{append(append([]string{}, run.owners...), "--bundle", run.path), append(append([]string{"--json"}, run.owners...), "--bundle", run.path), append(append([]string{"--explain"}, run.owners...), "--bundle", run.path)} {
			first := ask(t, args...)
			ways += strings.Count(first.stderr, "\n    how  ")
			for i := 0; i < 2; i++ {
				if again := ask(t, args...); again.stdout != first.stdout || again.stderr != first.stderr || again.code != first.code {
					t.Fatalf("%v: run %d differs", args, i+2)
				}
				runs++
			}
		}
	}
	// every Google Cloud project's bundle, alone and with the owners its
	// declared run names, as text, as findings and with --explain: the
	// service accounts come out in the order of their unique IDs, and the
	// parts, grants, rings and members outside federation of each in one
	// order, in every process
	for _, run := range gcpBundleRuns(t) {
		for _, args := range [][]string{append(append([]string{}, run.owners...), "--bundle", run.path), append(append([]string{"--json"}, run.owners...), "--bundle", run.path), append(append([]string{"--explain"}, run.owners...), "--bundle", run.path)} {
			first := ask(t, args...)
			ways += strings.Count(first.stderr, "\n    how  ")
			for i := 0; i < 2; i++ {
				if again := ask(t, args...); again.stdout != first.stdout || again.stderr != first.stderr || again.code != first.code {
					t.Fatalf("%v: run %d differs", args, i+2)
				}
				runs++
			}
		}
	}
	// every credential read with --dialect azure, as text, as JSON and with
	// --explain: the rings, the ways and the fixes of an Azure answer come
	// out in one order in every process
	var credentials [][]byte
	for _, name := range credentialCases(t) {
		path := filepath.Join(testdata, "credentials", name+".json")
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		credentials = append(credentials, bytes.TrimSpace(raw))
		for _, args := range [][]string{{"--dialect", "azure", path}, {"--dialect", "azure", "--json", path}, {"--dialect", "azure", "--explain", path}} {
			first := ask(t, args...)
			ways += strings.Count(first.stderr, "\n    how  ")
			for i := 0; i < 2; i++ {
				if again := ask(t, args...); again.stdout != first.stdout || again.stderr != first.stderr || again.code != first.code {
					t.Fatalf("%v: run %d differs", args, i+2)
				}
				runs++
			}
		}
	}
	// every document read with --dialect gcp, as text, as JSON and with
	// --explain, refused ones included: the rings, the pool, the ways and
	// the fixes of a Google Cloud answer come out in one order in every
	// process
	for _, c := range gcpCases(t) {
		for _, args := range [][]string{{"--dialect", "gcp", c.path}, {"--dialect", "gcp", "--json", c.path}, {"--dialect", "gcp", "--explain", c.path}} {
			first := ask(t, args...)
			ways += strings.Count(first.stderr, "\n    how  ")
			for i := 0; i < 2; i++ {
				if again := ask(t, args...); again.stdout != first.stdout || again.stderr != first.stderr || again.code != first.code {
					t.Fatalf("%v: run %d differs", args, i+2)
				}
				runs++
			}
		}
	}
	// one document with many grants, many notes and several terms, through
	// the twenty fresh processes the determinism gate asks for; and every
	// credential above as one application's, in a bundle that read its list
	// whole, whose fixes the engine tries by placing the others again,
	// which a document handed alone never has it do
	tenant := filepath.Join(t.TempDir(), "tenant.json")
	bundle := `{"format":"cloudarq.collect/v1","provider":"azure","tenant":"eeeeeeee-0000-4000-8000-000000000000",` + "\n" +
		`"applications":{"status":"read","items":[{"id":"a1000000-0000-4000-8000-0000000000a1","appId":"b1000000-0000-4000-8000-0000000000a1","displayName":"door","signInAudience":"AzureADMyOrg",` + "\n" +
		`"credentials":{"status":"read","read_at":"graph/beta","items":[` + "\n" + string(bytes.Join(credentials, []byte(",\n"))) + "\n" + `]}}]},` + "\n" +
		`"subscriptions":{"status":"read","items":[]},"refused":[],"limits":[]}` + "\n"
	if err := os.WriteFile(tenant, []byte(bundle), 0o600); err != nil {
		t.Fatal(err)
	}
	placedAgain := 0
	for _, args := range [][]string{{filepath.Join(testdata, "policies", "11-principal-shapes.json")}, {"--explain", "--bundle", tenant}} {
		first := ask(t, args...)
		if first.code != 0 {
			t.Fatalf("%v: exit %d, %s", args, first.code, first.stderr)
		}
		placedAgain += strings.Count(first.stderr, ", so deleting this credential does not shut ")
		for i := 0; i < 20; i++ {
			if again := ask(t, args...); again.stdout != first.stdout || again.stderr != first.stderr {
				t.Fatalf("%v: process %d rendered differently", args, i+1)
			}
			runs++
		}
	}
	if ways == 0 {
		t.Fatal("no run with --explain said how a population is let in; the ways were compared over none")
	}
	if placedAgain == 0 {
		t.Fatal("no fix of the bundle's door placed the other credentials again; the proofs were compared over none")
	}
	t.Logf("%d fresh processes agreed byte for byte, %d ways among them, %d fixes refused after placing the other credentials again", runs, ways, placedAgain)
}

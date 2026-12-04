//go:build !tinygo

package report

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// The cost of a reading is held here by a count of the statements it runs,
// which no other work of the machine can move, and never by a clock. The
// test binary is built again with every statement counted, those of the
// parser, of this package and of the standard library's searches and sorts
// among them, and each test that counts runs itself in it, at one size of
// its input and at four times it. A copy of a long text is one statement
// however long it is, so the bytes the reading allocates are counted too.

// countedPackages are the packages whose statements are counted.
const countedPackages = "github.com/CloudArq-net/cloudarq/internal/report,github.com/CloudArq-net/cloudarq/internal/parse/gcp,bytes,maps,slices,strings"

// countedSize and countedPrepares tell a test run in the counted binary the
// size to run at, and whether it prepares its input and stops there.
const (
	countedSize     = "CLOUDARQ_COUNTED_SIZE"
	countedPrepares = "CLOUDARQ_COUNTED_PREPARES"
)

// countedLimit is the most times as many statements an input four times as
// long may take to read. A cost as the input's length takes 4, one that
// sorts it a little more, and one as its square tends to 16. bytesLimit is
// the same of the bytes the reading allocates, and wider: a list grown by
// appending takes about three times its length while it is short and five
// while it is long, so a reading that keeps a list and no square of one
// takes up to 4 times 5/3 as many.
const (
	countedLimit = 5
	bytesLimit   = 8
)

// countedBinary builds the package's tests with every statement counted.
func countedBinary(t *testing.T) string {
	t.Helper()
	if os.Getenv(countedSize) != "" {
		return ""
	}
	binary := filepath.Join(t.TempDir(), "counted.test")
	if out, err := exec.Command("go", "test", "-c", "-covermode=count", "-coverpkg="+countedPackages, "-o", binary, ".").CombinedOutput(); err != nil {
		t.Fatalf("build the counted tests: %v\n%s", err, out)
	}
	return binary
}

// holdsCounted runs the test it is called in, in the counted binary, at
// size small and at four times it, and holds the second to countedLimit
// times the statements of the first, and to bytesLimit times the bytes it
// allocates, what preparing the input took left out of both. prepare makes an input of a size and is the reading of it.
func holdsCounted(t *testing.T, binary string, small int, prepare func(n int) func()) {
	t.Helper()
	if size := os.Getenv(countedSize); size != "" {
		n, err := strconv.Atoi(size)
		if err != nil {
			t.Fatal(err)
		}
		read := prepare(n)
		if os.Getenv(countedPrepares) == "" {
			read()
		}
		return
	}
	const times = 4
	few, many := countOf(t, binary, small), countOf(t, binary, times*small)
	t.Logf("%d statements at %d, %d at %d: %.2f times as many", few, small, many, times*small, float64(many)/float64(few))
	if few < small {
		t.Fatalf("%d statements read an input of %d: the reading was not counted", few, small)
	}
	if float64(many) > countedLimit*float64(few) {
		t.Errorf("an input %d times as long took %.2f times as many statements to read", times, float64(many)/float64(few))
	}
	fewBytes, manyBytes := allocated(prepare(small)), allocated(prepare(times*small))
	t.Logf("%d bytes at %d, %d at %d: %.2f times as many", fewBytes, small, manyBytes, times*small, float64(manyBytes)/float64(fewBytes))
	if float64(manyBytes) > bytesLimit*float64(fewBytes) {
		t.Errorf("an input %d times as long took %.2f times as many bytes to read", times, float64(manyBytes)/float64(fewBytes))
	}
}

// allocated is how many bytes a reading allocates.
func allocated(read func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	read()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// countOf is how many statements reading an input of size n runs.
func countOf(t *testing.T, binary string, n int) int {
	t.Helper()
	return statementsOf(t, binary, n, false) - statementsOf(t, binary, n, true)
}

// statementsOf runs the test in the counted binary and sums the statements
// its profile says were run.
func statementsOf(t *testing.T, binary string, n int, prepares bool) int {
	t.Helper()
	profile := filepath.Join(t.TempDir(), "profile")
	var levels []string
	for _, level := range strings.Split(t.Name(), "/") {
		levels = append(levels, "^"+regexp.QuoteMeta(level)+"$")
	}
	run := exec.Command(binary, "-test.run="+strings.Join(levels, "/"), "-test.v", "-test.coverprofile="+profile)
	run.Env = append(os.Environ(), countedSize+"="+strconv.Itoa(n))
	if prepares {
		run.Env = append(run.Env, countedPrepares+"=1")
	}
	out, err := run.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "--- PASS: "+t.Name()+" ") {
		t.Fatalf("the counted run at %d: %v\n%s", n, err, out)
	}
	raw, err := os.ReadFile(profile)
	if err != nil {
		t.Fatal(err)
	}
	total, err := statementsRun(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	return total
}

// statementsRun sums, over the blocks of a profile in count mode, the
// statements of each by the times it was run.
func statementsRun(profile string) (int, error) {
	head, blocks, _ := strings.Cut(profile, "\n")
	if head != "mode: count" {
		return 0, fmt.Errorf("the profile opens with %q", head)
	}
	total := 0
	for block := range strings.Lines(blocks) {
		fields := strings.Fields(block)
		if len(fields) != 3 {
			return 0, fmt.Errorf("the profile's block %q", block)
		}
		statements, err := strconv.Atoi(fields[1])
		run, err2 := strconv.Atoi(fields[2])
		if err := errors.Join(err, err2); err != nil {
			return 0, fmt.Errorf("the profile's block %q: %w", block, err)
		}
		total += statements * run
	}
	return total, nil
}

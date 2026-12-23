package gcp

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The person the fake gcloud is signed in as, and the token it prints.
const (
	plantedAccount = "jane.quill@contoso.example"
	plantedToken   = "ya29.a0-planted-token_for.tests"
)

// fakeGcloudMode set runs the test binary as gcloud auth
// print-access-token in that mode, checking it was asked exactly that, and
// runs no test.
const fakeGcloudMode = "CLOUDARQ_TEST_GCLOUD_MODE"

// fakeGcloudHeld names the file the fake gcloud writes the process id of
// the process it leaves holding its output to, so that the test ends that
// process rather than leave it running past the test: Windows keeps a
// program that is running from being deleted.
const fakeGcloudHeld = "CLOUDARQ_TEST_GCLOUD_HELD"

func TestMain(m *testing.M) {
	if mode := os.Getenv(fakeGcloudMode); mode != "" {
		os.Exit(fakeGcloud(mode, os.Args[1:]))
	}
	os.Exit(m.Run())
}

// fakeGcloud answers as gcloud does in mode, after checking args, and
// names the planted account on standard error whatever the mode, as
// gcloud's warnings can.
func fakeGcloud(mode string, args []string) int {
	if !slices.Equal(args, []string{"auth", "print-access-token"}) {
		fmt.Fprintf(os.Stderr, "fake gcloud: asked %q\n", args)
		return 3
	}
	fmt.Fprintln(os.Stderr, "WARNING: signed in as "+plantedAccount)
	switch mode {
	case "answer":
		fmt.Println(plantedToken)
		return 0
	case "answer-crlf":
		fmt.Print(plantedToken + "\r\n")
		return 0
	case "refuse":
		fmt.Fprintln(os.Stderr, "ERROR: (gcloud.auth.print-access-token) There was a problem refreshing your current auth tokens for "+plantedAccount)
		return 1
	case "no-line-break":
		fmt.Print(plantedToken)
		return 0
	case "two-lines":
		fmt.Println(plantedToken)
		fmt.Println(plantedAccount)
		return 0
	case "space":
		fmt.Println(plantedToken + " " + plantedAccount)
		return 0
	case "empty":
		fmt.Println()
		return 0
	case "long":
		fmt.Println(plantedToken)
		os.Stdout.Write(bytes.Repeat([]byte("x"), 2*gcloudStdoutLimit))
		return 0
	case "holds-output", "holds-output-unfinished":
		// A process gcloud started holds its standard output open past it.
		held := exec.Command(os.Args[0], args...)
		held.Env = append(os.Environ(), fakeGcloudMode+"=sleep")
		held.Stdout = os.Stdout
		if err := held.Start(); err != nil {
			return 4
		}
		if path := os.Getenv(fakeGcloudHeld); path != "" {
			if err := os.WriteFile(path, []byte(strconv.Itoa(held.Process.Pid)), 0o600); err != nil {
				return 4
			}
		}
		fmt.Println(plantedToken)
		if mode == "holds-output-unfinished" {
			time.Sleep(heldOpen)
		}
		return 0
	case "sleep":
		time.Sleep(heldOpen)
		return 0
	case "endless":
		fmt.Println(plantedToken)
		blanks := bytes.Repeat([]byte(" "), 16<<10)
		for {
			if _, err := os.Stdout.Write(blanks); err != nil {
				return 1
			}
		}
	}
	fmt.Fprintln(os.Stderr, "fake gcloud: no mode "+mode)
	return 3
}

// TestGcloudsTokenIsReadAndNeverPrinted runs a real process as gcloud: its
// standard output is read for the token, with either line break, and a
// token printed by mistake does not print it.
func TestGcloudsTokenIsReadAndNeverPrinted(t *testing.T) {
	for _, mode := range []string{"answer", "answer-crlf"} {
		t.Setenv(fakeGcloudMode, mode)
		token, err := GoogleCloudCLI{Program: os.Args[0]}.Token(context.Background())
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		if token.value != plantedToken {
			t.Errorf("%s: read %d bytes, not the token", mode, len(token.value))
		}
		for _, printed := range []string{fmt.Sprint(token), fmt.Sprintf("%+v", token), fmt.Sprintf("%#v", token), fmt.Sprintf("%v", []Token{token})} {
			if strings.Contains(printed, plantedToken) {
				t.Errorf("a token printed by mistake prints its access token: %s", printed)
			}
		}
	}
}

// TestGcloudThatFailsIsNamedInTheCollectorsWords: whatever gcloud printed,
// the error is the collector's sentence alone, holding neither the token
// nor the account gcloud's words name.
func TestGcloudThatFailsIsNamedInTheCollectorsWords(t *testing.T) {
	const notTheAnswer = "gcloud auth print-access-token printed what is not the answer it prints: "
	for _, c := range []struct{ mode, said string }{
		{"refuse", "gcloud auth print-access-token exited with status 1; sign in with gcloud auth login"},
		{"no-line-break", notTheAnswer + "it does not end its line; nothing it printed is kept"},
		{"two-lines", notTheAnswer + "it holds characters an Authorization header cannot carry, or more than one line; nothing it printed is kept"},
		{"space", notTheAnswer + "it holds characters an Authorization header cannot carry, or more than one line; nothing it printed is kept"},
		{"empty", notTheAnswer + "it holds no access token; nothing it printed is kept"},
		{"long", "gcloud auth print-access-token printed more than 65536 bytes, which is not the answer it prints"},
		{"endless", "gcloud auth print-access-token printed more than 65536 bytes, which is not the answer it prints"},
	} {
		t.Run(c.mode, func(t *testing.T) {
			t.Setenv(fakeGcloudMode, c.mode)
			// A gcloud that prints without end is stopped by the bound, not
			// by this minute: reaching it is a bound that did not hold.
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			_, err := GoogleCloudCLI{Program: os.Args[0]}.Token(ctx)
			if err == nil || err.Error() != c.said {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

// heldOpen is how long the fake gcloud's own process holds its output.
const heldOpen = 20 * time.Second

// TestAProcessGcloudLeavesDoesNotHoldTheCollector: a process gcloud started
// that holds its standard output open past it, or past the collection's
// bound, is not waited for, and what gcloud printed is no answer.
func TestAProcessGcloudLeavesDoesNotHoldTheCollector(t *testing.T) {
	for _, c := range []struct {
		mode  string
		bound time.Duration
		said  string
	}{
		{"holds-output", time.Minute, "gcloud auth print-access-token exited and left its output held open, so what it printed was not read whole"},
		{"holds-output-unfinished", time.Second, "gcloud auth print-access-token did not finish: context deadline exceeded"},
	} {
		t.Run(c.mode, func(t *testing.T) {
			t.Setenv(fakeGcloudMode, c.mode)
			held := filepath.Join(t.TempDir(), "held")
			t.Setenv(fakeGcloudHeld, held)
			t.Cleanup(func() { endHeld(t, held) })
			ctx, cancel := context.WithTimeout(context.Background(), c.bound)
			defer cancel()
			start := time.Now()
			_, err := GoogleCloudCLI{Program: os.Args[0]}.Token(ctx)
			if took := time.Since(start); took > heldOpen/2 {
				t.Errorf("the collector waited %v for a process gcloud left", took.Round(time.Second))
			}
			if err == nil || err.Error() != c.said {
				t.Errorf("err = %v", err)
			}
		})
	}
}

// endHeld ends the process whose id the fake gcloud wrote to path, and
// waits for it where the system lets a process other than its parent wait.
func endHeld(t *testing.T, path string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Errorf("the fake gcloud named no process it left: %v", err)
		return
	}
	pid, err := strconv.Atoi(string(raw))
	if err != nil {
		t.Errorf("the fake gcloud named the process %q", raw)
		return
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return
	}
	_ = p.Kill()
	_, _ = p.Wait()
}

func TestGcloudThatIsNotThereIsNamed(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	_, err := GoogleCloudCLI{}.Token(context.Background())
	if err == nil || err.Error() != "the Google Cloud CLI, gcloud, was not found; install it and sign in with gcloud auth login" {
		t.Fatalf("err = %v", err)
	}
}

func TestGcloudsAnswerIsReadStrictly(t *testing.T) {
	for _, c := range []struct{ answer, why string }{
		{"ya29.x\n", ""},
		{"ya29.x\r\n", ""},
		{"ya29.x", "it does not end its line"},
		{"\n", "it holds no access token"},
		{"\r\n", "it holds no access token"},
		{"ya29.x\n\n", "it holds characters an Authorization header cannot carry, or more than one line"},
		{"ya29.x\rX-Other: 1\n", "it holds characters an Authorization header cannot carry, or more than one line"},
		{"ya29.\x00x\n", "it holds characters an Authorization header cannot carry, or more than one line"},
		{"ya29.é\n", "it holds characters an Authorization header cannot carry, or more than one line"},
	} {
		if token, why := readGcloudToken([]byte(c.answer)); why != c.why || (why == "" && token.value != "ya29.x") {
			t.Errorf("%+q: %+q, want %+q", c.answer, why, c.why)
		}
	}
}

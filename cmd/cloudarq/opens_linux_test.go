package main

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
)

// Row 34: with no network and no credentials the answer is the same. The
// program runs in a network of its own with nothing in it, and with nothing in
// its environment.
func TestOpensNeedsNoNetworkAndNoCredentials(t *testing.T) {
	plan := planPath("29-ten-roles")
	want := invocation{args: []string{"opens", plan}}.run(t)
	alone := exec.Command(binary, "opens", plan)
	alone.Env = []string{}
	alone.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET}
	out, err := alone.Output()
	if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EINVAL) {
		t.Log("this machine gives a test no network of its own; the program runs with an empty environment alone")
		alone = exec.Command(binary, "opens", plan)
		alone.Env = []string{}
		out, err = alone.Output()
	}
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	if got := alone.ProcessState.ExitCode(); got != want.code || string(out) != want.stdout || want.code != exitThreshold {
		t.Errorf("exits %d with\n%s\nwant %d with\n%s", got, out, want.code, want.stdout)
	}
}

// And on every system the program links nothing that opens a connection.
func TestTheProgramLinksNoNetwork(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".").Output()
	if err != nil {
		t.Fatal(err)
	}
	for dep := range strings.Lines(string(out)) {
		if dep = strings.TrimSpace(dep); dep == "net" || strings.HasPrefix(dep, "net/") && dep != "net/url" && dep != "net/netip" {
			t.Errorf("the program links %s", dep)
		}
	}
}

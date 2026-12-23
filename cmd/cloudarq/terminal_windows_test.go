//go:build windows

package main

import (
	"os"
	"testing"
)

// The null device is a character device on Windows as a console is, and
// it draws no colour, so an answer sent to it is no terminal's: colour
// codes are written only to a console that draws them.
func TestTheNullDeviceIsNoTerminal(t *testing.T) {
	f, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if terminal(f) {
		t.Errorf("%s counts as a terminal, so the answer written to it would carry colour codes", os.DevNull)
	}
}

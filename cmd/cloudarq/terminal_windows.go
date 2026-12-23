//go:build windows

package main

import (
	"os"
	"syscall"
)

// enableVirtualTerminalProcessing is the console mode under which a Windows
// console draws colour codes rather than printing them as ←[34m.
const enableVirtualTerminalProcessing = 0x0004

var setConsoleMode = syscall.NewLazyDLL("kernel32.dll").NewProc("SetConsoleMode")

// drawsColour reports whether a character device the answer goes to is a
// console that draws colour codes, turning that on where the console has
// it off, as Windows 10's classic console does. A character device that is
// no console, as NUL, and a console that cannot draw colour, get none.
func drawsColour(f *os.File) bool {
	h := syscall.Handle(f.Fd())
	var mode uint32
	if err := syscall.GetConsoleMode(h, &mode); err != nil {
		return false
	}
	if mode&enableVirtualTerminalProcessing != 0 {
		return true
	}
	ok, _, _ := setConsoleMode.Call(uintptr(h), uintptr(mode|enableVirtualTerminalProcessing))
	return ok != 0
}

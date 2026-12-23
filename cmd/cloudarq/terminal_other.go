//go:build !windows

package main

import "os"

// drawsColour reports whether a character device the answer goes to draws
// colour codes. Outside Windows a terminal does.
func drawsColour(*os.File) bool { return true }

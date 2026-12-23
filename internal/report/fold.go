package report

// foldASCII lower-cases the ASCII letters of s byte by byte, leaving every
// other byte as it is, so that two IDs fold alike exactly when ARM would
// read them as one: its IDs are compared without regard to ASCII case, and
// a byte beyond ASCII, valid or not, is its own. IAM's role names are
// matched the same way (inbound.go). It sits in a file of its own, built
// with the tinygo tag too, since the WebAssembly engine follows a
// bundle's roles and reads no Azure bundle.
func foldASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

package jsonread

// AfterSpace is raw from its first byte that is not JSON's whitespace. It is
// bytes.TrimLeft written out, since that and its kin in bytes and strings are
// about 4,200 compressed bytes of the browser's engine.
func AfterSpace(raw []byte) []byte {
	for len(raw) > 0 && (raw[0] == ' ' || raw[0] == '\t' || raw[0] == '\r' || raw[0] == '\n') {
		raw = raw[1:]
	}
	return raw
}

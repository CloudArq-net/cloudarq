// Package replace replaces strings in a text as the standard library's
// strings.Replacer does.
package replace

import "strings"

// All is s with the first string of each pair replaced by its second: in one
// pass from the left, and where several match, by the first pair that does. It is
// strings.NewReplacer(...).Replace(s), written out because the library's carries
// four ways of doing it into the WebAssembly engine, about 8,000 bytes of its
// budget as it ships, and one small loop answers the same.
func All(s string, pairs ...[2]string) string {
	var out []byte
	hadEmpty := false // an empty string was replaced here, and is not again
	for i := 0; i <= len(s); {
		at := -1
		for j, p := range pairs {
			if strings.HasPrefix(s[i:], p[0]) && !(hadEmpty && p[0] == "") {
				at = j
				break
			}
		}
		if at >= 0 {
			out = append(out, pairs[at][1]...)
			i += len(pairs[at][0])
			hadEmpty = pairs[at][0] == ""
			continue
		}
		if i < len(s) {
			out = append(out, s[i])
		}
		i++
		hadEmpty = false
	}
	return string(out)
}

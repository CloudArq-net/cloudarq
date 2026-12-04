package report

// This file is kept twice, as internal/report/azurecaller.go for the engine
// and internal/collect/azure/caller.go for the collector, the same bytes
// below the package clause: the collector takes people out of what
// Microsoft refused before it writes a bundle, and the engine does the same
// to every bundle it reads. Both copies are held to
// testdata/callers/azure-cases.json, case for case, and the grammar below
// is the one testdata/callers/azure-rationale.md sets out.
//
// It reads bytes alone, with no regular expression and no Unicode table, so
// that every build of it, native or WebAssembly, on any toolchain, gives the
// same text for the same message. Its names begin with azure because the
// engine's package also holds the strip for AWS's refusals.

// withoutAzurePeople is a refusal's message from Microsoft Graph or Azure
// Resource Manager without the people it names. Two rules run, in order:
//
//  1. Addresses. The message is read as runs: a run is the longest stretch
//     of bytes holding no separator, and the separators are the bytes up to
//     and including the space, DEL, and " ( ) , ; < > [ ] { }. A run that
//     holds an "@", a "%40", or "#EXT#" in any case is an email address, a
//     user principal name or a guest's, whole or percent-encoded, and the
//     whole run becomes azureRemoved. The apostrophe and every byte of a
//     character beyond ASCII are inside runs, so an address quoted as ARM
//     quotes one goes with its quotes, and an apostrophe in a name cannot
//     cut it in two.
//  2. Quoted names. After every "client '" and every "object id '", in any
//     case, the bytes up to the next apostrophe, or to the end when none
//     follows, become azureRemoved: ARM names the caller of a call it
//     refuses as "The client '<name>' with object id '<object id>'", and
//     the name can be an application's ID or anything else that is not an
//     address. A phrase that stands inside another's name ends with the
//     apostrophe that closes that name, so the names never overlap, and
//     each is removed.
//
// The token azureRemoved holds no apostrophe, none of the phrases and none
// of the marks of rule 1, and begins and ends with a separator, so no run,
// phrase or name can be made across it: a message stripped twice reads as
// it does stripped once. Anything else is left byte for byte. Removing too
// much is the safer error: a run holding an "@" that names no one goes all
// the same.
func withoutAzurePeople(message string) string {
	return azureQuotedNames(azureAddresses(message))
}

// azureRemoved stands where a person was, the token the AWS strip writes
// too. Its parentheses are separators, so the run it leaves between them
// holds none of rule 1's marks and never joins a run beside it.
const azureRemoved = "(removed)"

// azureAddresses is rule 1: message with every run that holds an address
// replaced by azureRemoved.
func azureAddresses(message string) string {
	var out []byte
	copied := 0 // message[:copied] is in out
	for start := 0; start < len(message); {
		if azureSeparator(message[start]) {
			start++
			continue
		}
		end := start
		for end < len(message) && !azureSeparator(message[end]) {
			end++
		}
		if azureAddress(message[start:end]) {
			if out == nil {
				out = make([]byte, 0, len(message))
			}
			out = append(out, message[copied:start]...)
			out = append(out, azureRemoved...)
			copied = end
		}
		start = end
	}
	if out == nil {
		return message
	}
	return string(append(out, message[copied:]...))
}

// azureSeparator is whether b ends a run: a space or a control character,
// DEL, or one of the marks that close or set off a word in Microsoft's
// messages and in what Go writes of a call that failed.
func azureSeparator(b byte) bool {
	switch b {
	case 0x7f, '"', '(', ')', ',', ';', '<', '>', '[', ']', '{', '}':
		return true
	}
	return b <= 0x20
}

// azureAddress is whether run holds an "@", the "%40" that percent-encodes
// one, or a guest's "#EXT#" in any case.
func azureAddress(run string) bool {
	for i := 0; i < len(run); i++ {
		if run[i] == '@' || azureAtFold(run, i, "%40") || azureAtFold(run, i, "#ext#") {
			return true
		}
	}
	return false
}

// azureQuotedNames is rule 2: message with the name after each "client '"
// and "object id '" replaced by azureRemoved, up to the apostrophe that
// closes it or the end of the message. Every byte is read for a phrase,
// those inside a name included.
func azureQuotedNames(message string) string {
	var out []byte
	copied := 0 // message[:copied] is in out
	for at := 0; at < len(message); at++ {
		opened := azureNameOpens(message, at)
		if opened < 0 {
			continue
		}
		closed := opened
		for closed < len(message) && message[closed] != '\'' {
			closed++
		}
		if out == nil {
			out = make([]byte, 0, len(message)+len(azureRemoved))
		}
		out = append(out, message[copied:opened]...)
		out = append(out, azureRemoved...)
		copied = closed
	}
	if out == nil {
		return message
	}
	return string(append(out, message[copied:]...))
}

// azureNameOpens is where a name starts when one of rule 2's phrases starts
// at message[at]: just after the phrase's apostrophe. It is -1 when none
// does.
func azureNameOpens(message string, at int) int {
	for _, phrase := range [...]string{"client '", "object id '"} {
		if azureAtFold(message, at, phrase) {
			return at + len(phrase)
		}
	}
	return -1
}

// azureAtFold is whether text holds lower at offset at, its ASCII letters
// in either case; lower is written in lower case.
func azureAtFold(text string, at int, lower string) bool {
	if len(text)-at < len(lower) {
		return false
	}
	for i := 0; i < len(lower); i++ {
		c := text[at+i]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lower[i] {
			return false
		}
	}
	return true
}

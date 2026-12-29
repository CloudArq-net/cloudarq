package aws

import (
	"cmp"
	"slices"
	"strings"
	"unicode/utf8"
)

// Caller is who a run's calls are made by, as far as it is known. What a call
// came back with can name them in more ways than an ARN has: a file under
// their home, the machine they sit at, the profile they chose. All of it is
// kept out of what a run says, and the more is given here the more is found.
type Caller struct {
	// Account, UserID and ARN are what STS answers GetCallerIdentity with.
	Account, UserID, ARN string
	Home                 string   // their home directory
	Machine              string   // the name of the machine the calls are made from
	Names                []string // what else they go by: at that machine, or as an AWS profile
}

// withoutPerson is the words of an error without the person who made the call,
// or anyone else they name. They are read as Reader.withoutTheCaller reads a
// bundle's, and then for what stands in no ARN and no form that one knows. The
// grammar is last again, for the reason it is there.
func (c Caller) withoutPerson(said Refused) string {
	message := Reader{Home: c.Home}.withoutTheCaller(said, c.UserID)
	return withoutPeople(cutOut(message, c.inWords))
}

// withoutPersonAsked is a sentence of the collector's own without a person. It
// quotes what was asked for, so a name in it is a role's or a secret's even
// where the caller goes by the same: only an ARN, an id or a folder that is a
// person's is taken out.
func (c Caller) withoutPersonAsked(sentence string) string {
	return withoutPeople(cutOut(sentence, func(text string) []cut { return c.inForms(text).cuts }))
}

// withoutPersonInCode is an error's code, which is one word of AWS's. One that
// is not, or that is the caller's name, came from somebody else, and is read as
// words are.
func (c Caller) withoutPersonInCode(code string) string {
	word := span(code, 0, func(b byte) bool { return isAlnum(b) || b == '.' || b == '_' }) == len(code)
	if word && !slices.Contains(c.names(), inSmall(code)) {
		return code
	}
	return c.withoutPerson(Refused{Message: code})
}

// cut is a stretch of a text to be taken out, and what is left in its place.
type cut struct {
	from, to int
	leaves   string
}

// cutOut is said without what find finds in it, as it is written and as it
// reads once decoded: a name can be found in one and not in the other, since
// what looks like an escape can be a folder of Windows'. Of two cuts that
// overlap one is made, and what is wholly inside another goes with it.
func cutOut(said string, find func(string) []cut) string {
	cuts := find(said)
	text, from := decoded(said)
	if text != said {
		for _, c := range find(text) {
			cuts = append(cuts, cut{from[c.from], from[c.to], c.leaves})
		}
	}
	slices.SortStableFunc(cuts, func(a, b cut) int { return cmp.Or(a.from-b.from, b.to-a.to) })
	var out strings.Builder
	done := 0 // said[:done] is in out
	for i := 0; i < len(cuts); {
		c := cuts[i]
		for i++; i < len(cuts) && cuts[i].from < c.to; i++ {
			if cuts[i].to > c.to {
				c.to, c.leaves = cuts[i].to, removed
			}
		}
		out.WriteString(said[done:c.from])
		out.WriteString(c.leaves)
		done = c.to
	}
	out.WriteString(said[done:])
	return out.String()
}

// decoded is a text with its escapes read, "%2F" however often it was encoded,
// "\u002f" and "\x2f", and where in the text each byte of that begins, with
// the text's end last.
func decoded(said string) (string, []int) {
	var text []byte
	var from []int
	for at := 0; at < len(said); {
		start, read := at, []byte{said[at]}
		at++
		hexAfter := func(skip, digits int) bool {
			value, is := hexadecimal(said, start+skip, digits)
			if is {
				read, at = utf8.AppendRune(nil, rune(value)), start+skip+digits
				if digits == 2 {
					read = []byte{byte(value)}
				}
			}
			return is
		}
		switch {
		case said[start] == '%' && hexAfter(1, 2):
			for read[0] == '%' {
				value, is := hexadecimal(said, at, 2)
				if !is {
					break
				}
				read, at = []byte{byte(value)}, at+2
			}
		case strings.HasPrefix(said[start:], `\u`):
			hexAfter(2, 4)
		case strings.HasPrefix(said[start:], `\x`):
			hexAfter(2, 2)
		}
		for _, b := range read {
			text, from = append(text, b), append(from, start)
		}
	}
	return string(text), append(from, len(said))
}

// hexadecimal is the number these many digits from at write.
func hexadecimal(text string, at, digits int) (int, bool) {
	if at+digits > len(text) {
		return 0, false
	}
	value := 0
	for _, b := range []byte(text[at : at+digits]) {
		digit := strings.IndexByte("0123456789abcdef", lower(b))
		if digit < 0 {
			return 0, false
		}
		value = value<<4 | digit
	}
	return value, true
}

// wording is a text being searched, and what is to be cut from it.
type wording struct {
	text, small string // small is the text in small letters, byte for byte
	// kept is whether a byte is of what was refused or of what it was refused
	// on, an action's name or the ARN of something that is no person. Nothing
	// but a person's ARN is cut there.
	kept []bool
	cuts []cut
}

func (w *wording) cut(from, to int, leaves string) {
	if from < to {
		w.cuts = append(w.cuts, cut{from, to, leaves})
	}
}

func (w *wording) keep(from, to int) {
	for at := from; at < to; at++ {
		w.kept[at] = true
	}
}

// each calls do with every place in the text where a word in small letters
// begins and what is kept does not.
func (w *wording) each(word string, do func(at int)) {
	for from := 0; ; {
		found := strings.Index(w.small[from:], word)
		if found < 0 {
			return
		}
		at := from + found
		if !w.kept[at] {
			do(at)
		}
		from = at + 1
	}
}

// begins is whether a word can begin at a place: no letter or digit is before
// it, but for the letter of an escape, "\n".
func (w *wording) begins(at int) bool {
	return at == 0 || !isAlnum(w.text[at-1]) ||
		at > 1 && w.text[at-2] == '\\' && strings.IndexByte("nrt", w.text[at-1]) >= 0
}

// inForms finds a person by the form of what names them: an ARN, a session's
// id, a file of theirs.
func (c Caller) inForms(text string) *wording {
	w := &wording{text: text, small: inSmall(text), kept: make([]bool, len(text)+1)}
	w.arns()
	w.actions()
	w.sessions()
	w.home(c.Home)
	w.folders()
	return w
}

// inWords finds what inForms does, and a person by their name or by the word
// before it, "User: ".
func (c Caller) inWords(text string) []cut {
	w := c.inForms(text)
	for _, name := range c.names() {
		w.each(name, func(at int) {
			// A short name is a part of ordinary words, and a long one is taken
			// out of whatever it is a part of: too much is the safer error.
			end := at + len(name)
			if len(name) >= 5 || w.begins(at) && (end == len(text) || !isAlnum(text[end])) {
				w.cut(at, end, removed)
			}
		})
	}
	w.addresses()
	w.labels()
	return w.cuts
}

// names is what the caller goes by, in small letters: the name of the session,
// or of the user, the last folder of their home, the machine's name, and the
// rest; of one that is an address, or has a tag or a domain, the name in it too.
func (c Caller) names() []string {
	_, session, _ := strings.Cut(c.UserID, ":")
	all := append([]string{session, lastOf(c.Home), c.Machine}, c.Names...)
	if name := firstName(c.ARN); name >= 0 {
		all = append(all, lastOf(c.ARN[name:]))
	}
	machine, _, _ := strings.Cut(c.Machine, ".")
	all = append(all, machine)
	for _, name := range slices.Clone(all) {
		local, _, _ := strings.Cut(name, "@")
		plain, _, _ := strings.Cut(local, "+")
		all = append(all, local, plain, lastOf(name))
	}
	for i, name := range all {
		all[i] = inSmall(name)
	}
	slices.Sort(all)
	return slices.DeleteFunc(slices.Compact(all), func(name string) bool { return len(name) < 2 || slices.Contains(nobody, name) })
}

// nobody are names that are no person's and no machine's.
var nobody = []string{"root", "default", "localhost", "removed"}

// lastOf is what follows the last slash of a path, of either kind, that has
// something after it.
func lastOf(path string) string {
	path = strings.TrimRight(path, `/\`)
	return path[strings.LastIndexAny(path, `/\`)+1:]
}

// arns cuts a person out of each ARN, as the grammar of ARNs has it, and keeps
// the ARNs of everything else.
func (w *wording) arns() {
	for start, end := nextARNs(w.text, 0); start < len(w.text); start, end = nextARNs(w.text, end) {
		if name := firstName(w.text[start:end]); name >= 0 {
			w.cut(start+name, end, removed)
		}
		for at := start; at < end; at = arnAt(w.text, at+1) {
			if !w.kept[at] && ofAResource(w.text[at:end]) {
				w.keep(at, at+span(w.text[:end], at, func(b byte) bool { return strings.IndexByte("\"'`\\<>(){},;|", b) < 0 }))
			}
		}
	}
}

// ofAResource is whether an ARN is of something that is no person: of any
// service of AWS's but STS, whose ARNs are sessions', and of IAM a role's or a
// policy's.
func ofAResource(arn string) bool {
	fields := strings.SplitN(arn, ":", 6)
	if len(fields) < 6 || !strings.HasPrefix(fields[1], "aws") {
		return false
	}
	switch service := fields[2]; service {
	case "", "sts":
		return false
	case "iam":
		return strings.HasPrefix(fields[5], "role/") || strings.HasPrefix(fields[5], "policy/")
	default:
		return span(service, 0, func(b byte) bool { return isAlnum(b) || b == '-' }) == len(service)
	}
}

// services are those a run calls, as its actions name them.
var services = []string{"iam", "sts", "sso", "organizations", "s3", "kms", "secretsmanager"}

// actions keeps the name of each action, "iam:GetRole".
func (w *wording) actions() {
	for _, service := range services {
		w.each(service+":", func(at int) {
			name := at + len(service) + 1
			if w.begins(at) && name < len(w.text) && w.text[name] >= 'A' && w.text[name] <= 'Z' {
				w.keep(at, name+span(w.text, name, func(b byte) bool { return isAlnum(b) || b == '*' }))
			}
		})
	}
}

// sessions cuts the name out of the id of a role's session, whoever's it is:
// "AROAIDPPEZS35WEXAMPLE:AssumedRoleSessionName", whose name is written in
// letters, digits and any of "_+=,.@-".
// https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html
// https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html
func (w *wording) sessions() {
	w.each("aro", func(at int) {
		if id := at + uniqueID(w.text[at:]); id > at && w.begins(at) && w.text[id:min(id+1, len(w.text))] == ":" {
			w.cut(id+1, id+1+span(w.text, id+1, inName), removed)
		}
	})
}

// uniqueID is how long the id of a role or a user is that a text begins with,
// and 0 when it begins with none.
func uniqueID(text string) int {
	long := span(text, 0, func(b byte) bool { return isAlnum(b) && b == upper(b) })
	if long < 12 || text[0] != 'A' {
		return 0
	}
	return long
}

// home cuts the caller's home, whichever slashes it is written with and in
// whichever letters, since on Windows and macOS those do not count, and leaves
// "~" for it. The root of a file system is nobody's home.
func (w *wording) home(home string) {
	folders := strings.FieldsFunc(inSmall(home), isSlash)
	rooted := home != "" && isSlash(rune(home[0]))
	if len(folders) == 0 || !rooted && (len(folders) == 1 || !strings.HasSuffix(folders[0], ":")) {
		return
	}
	w.each(folders[0], func(at int) {
		end := at + len(folders[0])
		for _, folder := range folders[1:] {
			slashes := span(w.text, end, slash)
			if end += slashes; slashes == 0 || !strings.HasPrefix(w.small[end:], folder) {
				return
			}
			end += len(folder)
		}
		if !rooted {
			w.cut(at, end, "~")
		} else if at > 0 && slash(w.text[at-1]) {
			w.cut(at-1, end, "~")
		}
	})
}

// folders cuts the name of whoever a folder is, where a system keeps people's:
// in "/home" on Linux, "/Users" on macOS and "C:\Users" on Windows. It
// can have a space in it, so it goes on to the next slash, to what no name of a
// folder has on Windows, or to what is kept.
func (w *wording) folders() {
	for _, of := range []string{"home", "homes", "users", "documents and settings"} {
		w.each(of, func(at int) {
			slashes := span(w.text, at+len(of), slash)
			if at == 0 || !slash(w.text[at-1]) || slashes == 0 {
				return
			}
			from := at + len(of) + slashes
			to := from
			for to < len(w.text) && !w.kept[to] && !slash(w.text[to]) && w.text[to] >= ' ' && strings.IndexByte(`:;"<>|`, w.text[to]) < 0 {
				to++
			}
			w.cut(from, from+len(strings.TrimRight(w.text[from:to], " ")), removed)
		})
	}
}

// addresses cuts each e-mail address, and all that a URL has before the "@" of
// its host: "http://jo@proxy.example.com".
func (w *wording) addresses() {
	asked := -1 // where the last "@" of a URL's user is
	w.each("@", func(at int) {
		if at <= asked {
			return
		}
		if scheme := strings.LastIndex(w.text[max(0, at-512):at], "://"); scheme >= 0 {
			from := max(0, at-512) + scheme + 3
			end := from + span(w.text, from, func(b byte) bool { return b > ' ' && strings.IndexByte("/?#\"'<>\\", b) < 0 })
			if at < end {
				asked = from + strings.LastIndexByte(w.text[from:end], '@')
				w.cut(from, asked, removed)
				return
			}
		}
		from, to := at, at+1+span(w.text, at+1, func(b byte) bool { return isAlnum(b) || b == '.' || b == '-' })
		for from > 0 && w.text[from-1] != '@' && inName(w.text[from-1]) && !w.kept[from-1] {
			from--
		}
		if from < at && to > at+1 {
			w.cut(from, to-len(w.text[at+1:to])+len(strings.TrimRight(w.text[at+1:to], ".")), removed)
		}
	})
}

// What comes before a name, and before the ids AWS gives to one request, which
// tell in its records who made it.
var (
	beforeNames = []string{"user", "username", "user name", "userid", "principal", "principalid", "session name", "sessionname", "profile", "hostname"}
	beforeIDs   = []string{"requestid", "request id", "request-id", "request_id", "hostid", "host id", "id-2"}
)

// labels cuts what stands after such a word and a colon, an equals sign, a
// quote or the end of a tag.
func (w *wording) labels() {
	const refusal = " is not authorized"
	value := func(label string, at int) int {
		from := at + len(label)
		to := from + span(w.text, from, func(b byte) bool { return strings.IndexByte(" \t\\\"':=>", b) >= 0 })
		if !w.begins(at) || !strings.ContainsAny(w.text[from:to], `"':=>`) || strings.HasPrefix(w.text[to:], removed) {
			return len(w.text)
		}
		return to
	}
	word := func(from int) int {
		// As much as is searched of a text that has no end to its words.
		text := w.text[:min(from+1024, len(w.text))]
		return from + span(text, from, func(b byte) bool { return b > ' ' && strings.IndexByte(",;)&\"'<>\\", b) < 0 })
	}
	for _, label := range beforeIDs {
		w.each(label, func(at int) {
			from := value(label, at)
			w.cut(from, word(from), removed)
		})
	}
	for _, label := range beforeNames {
		w.each(label, func(at int) {
			from := value(label, at)
			to := word(from)
			if whole := strings.Index(w.text[from:min(from+200, len(w.text))], refusal); whole >= 0 {
				to = from + whole
			}
			// An ARN and an id have been read, and a number is an account.
			name := w.small[from:to]
			if name != "anonymous" && !strings.Contains(name, "arn:") && strings.ContainsAny(name, "abcdefghijklmnopqrstuvwxyz") && uniqueID(w.text[from:to]) == 0 {
				w.cut(from, to, removed)
			}
		})
	}
}

// span is how many bytes from a place on are such ones.
func span(text string, from int, such func(byte) bool) int {
	to := from
	for to < len(text) && such(text[to]) {
		to++
	}
	return to - from
}

func slash(b byte) bool   { return b == '/' || b == '\\' }
func isSlash(r rune) bool { return r == '/' || r == '\\' }

// inName is whether a session's name can have the character.
func inName(b byte) bool { return isAlnum(b) || strings.IndexByte("_+=,.@-", b) >= 0 }

func isAlnum(b byte) bool { return lower(b) >= 'a' && lower(b) <= 'z' || b >= '0' && b <= '9' }

// inSmall is a text in small letters, those of ASCII, byte for byte.
func inSmall(text string) string {
	small := []byte(text)
	for i, b := range small {
		small[i] = lower(b)
	}
	return string(small)
}

func lower(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + 'a' - 'A'
	}
	return b
}

func upper(b byte) byte {
	if b >= 'a' && b <= 'z' {
		return b - 'a' + 'A'
	}
	return b
}

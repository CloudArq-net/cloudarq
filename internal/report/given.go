package report

import (
	"bytes"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/CloudArq-net/cloudarq/internal/jsonread"
	"github.com/CloudArq-net/cloudarq/internal/parse/casefold"
)

// What a person pastes first is often not a trust policy: the output of
// aws iam get-role, which holds the policy under
// Role.AssumeRolePolicyDocument; a policy URL-encoded, as IAM's API
// returns it; a permissions policy; the bundle cloudarq-collect wrote;
// Terraform or a CloudFormation template. Read as a trust policy, each
// member the IAM grammar does not define becomes a statement that admits
// everyone, declared, which is right for a policy with a misspelled
// member and wrong for a document that is no policy at all: the loudest
// headline the engine has, about a role that may admit one AWS service.
//
// So before any byte is read as a policy, the bytes given are recognised:
// a known wrapper around one trust policy is taken off and the answer
// says what was taken off; a document that is not a trust policy, holds
// several, or writes more than one member a policy would be read from, is
// named, with what to paste instead, and no grant is read from it. A JSON
// object that writes a Statement is a policy, whatever else it writes, and
// is read as one, as before, unless every statement of it is a permissions
// policy's (permitsAlone). One that writes none is no policy, since
// IAM's grammar requires it, so no member it writes is read as a
// statement; a Statement list with nothing in it is still read, and its
// answer says the policy holds no statement. What a wrapper holds where
// the policy is written is that role's trust policy, whatever its
// statements say, and is held to the other rules here. It is never
// unwrapped again: a get-role written inside a get-role is no policy.

// pasteGetRole is the one command every refusal here ends on: its output
// is read whole, its policy unwrapped.
const pasteGetRole = "Paste the output of aws iam get-role --role-name <name> instead."

// given is what the bytes handed to the engine turned out to be.
type given struct {
	// policy is the trust policy to read: the bytes given, or the policy
	// unwrapped from them. Nil when refused says why none is read.
	policy []byte
	// unwrapped says what was taken off the bytes given to reach the
	// policy, "" when the bytes given were the policy.
	unwrapped string
	// unread is said before the reader's words of a policy taken off the
	// bytes given that the reader refuses: where it was written, which
	// its offsets are counted in. "" when nothing was taken off.
	unread string
	// refused says what the bytes given are and what to paste instead,
	// "" when a policy is read.
	refused string
	// whole is the text the policy's offsets and lines are counted in,
	// when that is the text given: a policy written as an object inside
	// it is read in place, every byte around it a space and every line
	// break kept, so a statement is located where the reader sees it.
	// start and end are where the policy stands in it.
	whole      []byte
	start, end int
	// named is true when refused names what the bytes are, rather than
	// only that they are not a policy: a reader told the bytes are
	// Terraform is not also told to try another dialect.
	named bool
}

// givenAs is what the bytes given are, once the engine's bounds have had
// their say: bytes too long or too deep are refused for that before any
// reader sees them.
func givenAs(policy []byte) given {
	if len(policy) > MaxDocumentBytes || nesting(policy, MaxDocumentNesting, "document") != nil {
		return given{policy: policy}
	}
	return recognise(policy)
}

// recognise is what the bytes given are, as far as their shape says.
// Bytes it does not recognise are given to the policy reader unchanged,
// whose refusal says what in them it could not read.
func recognise(raw []byte) given {
	text := bytes.TrimSpace(raw)
	switch {
	case len(text) == 0:
		return given{policy: raw}
	case text[0] == '{':
		return recogniseObject(raw)
	case hasPrefixFold(text, "%7B"):
		decoded, at, ok := percentDecoded(text)
		if !ok {
			lead := len(raw) - len(bytes.TrimLeftFunc(raw, unicode.IsSpace))
			return shapeNamed("This begins as a URL-encoded policy does, with %7B, but is not URL-encoded throughout: " + notEncoded(text, at, lead+at) + ". It is not decoded, and none of it is read. Paste the policy as JSON, or the output of aws iam get-role --role-name <name>.")
		}
		g := recogniseObject(decoded)
		switch {
		case g.refused != "":
			return g
		case g.unwrapped != "":
			g.unwrapped = urlDecoded + " " + g.unwrapped
			g.unread = urlDecoded + " " + g.unread
		default:
			g.unwrapped = urlDecoded + " " + linesDecoded
			g.unread = g.unwrapped
		}
		return g
	case text[0] == '[' || text[0] == '"':
		return given{policy: raw}
	}
	return recogniseText(string(text))
}

// urlDecoded is said of a policy the engine URL-decoded before reading.
const urlDecoded = "The document was URL-encoded, as IAM's API returns a policy, and was decoded before it was read."

// linesDecoded is said where the policy's lines are not the given text's.
const linesDecoded = "Its lines are counted in the decoded policy."

// recogniseObject recognises a JSON object by its top-level members. One
// that is not an object, or not JSON, goes to the policy reader as it is,
// whose refusal says where in it the JSON stops.
func recogniseObject(raw []byte) given {
	if more := after(raw, "This"); more != "" {
		return shapeNamed(more)
	}
	top, ok := topOf(raw)
	if !ok {
		return given{policy: raw}
	}
	if top.has("Statement") {
		if permitsAlone(top) {
			// bytes the policy reader refuses are refused in its words
			if _, err := readPolicy(raw); err == nil {
				return shapeNamed("This is " + permissionsWords)
			}
		}
		return given{policy: raw}
	}
	// A trust policy is answered from one place it is written, so where
	// the output of aws iam get-role or list-roles writes its one member
	// twice, under one spelling or two, or beside another that holds a
	// policy, which of them is meant is not known: answering one would
	// answer for less than was given.
	if said, n := top.holding(); n > 1 {
		return shapeNamed("This writes " + said + ", each of which can hold a trust policy, so which one is meant is not known, and none is read. " + pasteGetRole)
	}
	switch {
	case top.has("Role"):
		return unwrapRole(raw, top)
	case top.has("Roles"):
		return unwrapRoles(raw, top)
	case top.has("PolicyVersion"):
		return permissionsPolicy("aws iam get-policy-version")
	case top.has("PolicyDocument") && top.has("RoleName"):
		return permissionsPolicy("aws iam get-role-policy")
	case top.has("Policy") && isString(top.value("Policy")):
		return shapeNamed(resourcePolicy)
	case top.has("Policy"):
		return permissionsPolicy("aws iam get-policy")
	case top.has("format") && top.has("provider"):
		return shapeNamed("This is a bundle cloudarq-collect wrote: every role of an account, not one trust policy. Read it whole with cloudarq admits --bundle <file>, or paste the output of aws iam get-role --role-name <name> for one role.")
	case top.has("AWSTemplateFormatVersion"), top.has("Resources"):
		return shapeNamed(cloudFormation)
	case top.has("terraform_version"), top.has("format_version"):
		return shapeNamed(terraform)
	}
	// Bytes the policy reader refuses, a character AWS refuses or a byte
	// that is not UTF-8, are refused in its words, which say where.
	if _, err := readPolicy(raw); err != nil {
		return given{policy: raw}
	}
	return given{refused: noStatement("This JSON", top)}
}

// noStatement refuses an object that writes no Statement member, which
// IAM's grammar requires of a policy, saying what it writes instead;
// subject names the object.
func noStatement(subject string, top topMembers) string {
	written := "its top-level members are " + top.listed()
	if len(top) == 0 {
		written = "it writes no member at all"
	}
	return subject + " has no Statement member, so it is not an IAM trust policy; " + written + ". " + pasteGetRole
}

// isString is whether v is a JSON string.
func isString(v json.RawMessage) bool { return len(v) > 0 && v[0] == '"' }

// after says what follows the JSON value raw begins with, as the sentence
// that refuses it, whose subject names raw, or "" when nothing but JSON's
// white space does. A trust policy is one JSON object, and the policy
// reader refuses whatever follows it in its own words, which say nothing
// of what was given; and a wrapper recognised by its first value alone
// would be answered without whatever follows, a second role among it.
func after(raw []byte, subject string) string {
	d := jsonread.NewDecoder(raw)
	var first json.RawMessage
	if d.Decode(&first) != nil {
		return ""
	}
	rest := jsonread.AfterSpace(raw[d.InputOffset():])
	if len(rest) == 0 {
		return ""
	}
	var second json.RawMessage
	if jsonread.NewDecoder(rest).Decode(&second) == nil {
		return subject + " is more than one JSON value, one after another. A trust policy is one JSON object alone, so none of them is read. Paste one policy by itself, or the output of aws iam get-role --role-name <name>."
	}
	return subject + " is a JSON object with more text after it. A trust policy is one JSON object alone, so none of it is read. Paste the policy by itself, or the output of aws iam get-role --role-name <name>."
}

// recogniseText names the text formats a trust policy is written in
// besides JSON, by markers alone: nothing here reads HCL or YAML.
func recogniseText(text string) given {
	switch {
	case strings.Contains(text, "AWSTemplateFormatVersion"), strings.Contains(text, "AWS::IAM::Role"), strings.Contains(text, "AssumeRolePolicyDocument:"):
		return shapeNamed(cloudFormation)
	case strings.Contains(text, "assume_role_policy"), strings.Contains(text, "jsonencode("), strings.Contains(text, `resource "aws_`), strings.Contains(text, `data "aws_`):
		return shapeNamed(terraform)
	case looksLikeYAML(text):
		return shapeNamed("This looks like YAML, and a trust policy is read as JSON. Paste the policy as JSON, or the output of aws iam get-role --role-name <name>.")
	}
	return given{policy: []byte(text)}
}

// The words for a template and for Terraform: which tool wrote the text,
// that it is not read, and the one line that gives the policy deployed.
const (
	cloudFormation = "This is a CloudFormation template, which is not read here. Copy out the role's AssumeRolePolicyDocument as JSON, or paste the output of aws iam get-role --role-name <name>."
	terraform      = "This is Terraform, which is not read here. Paste the output of aws iam get-role --role-name <name> for the role it made, or the policy assume_role_policy encodes, as JSON."
)

// shapeNamed refuses bytes whose shape says what they are.
func shapeNamed(why string) given { return given{refused: why, named: true} }

// resourcePolicy names {"Policy": "<a policy, as text>"}, the shape aws
// s3api get-bucket-policy, aws kms get-key-policy and aws lambda
// get-policy print: the policy of a resource, which says who can use it.
// aws iam get-policy prints its Policy as an object of facts about a
// managed policy, and no document at all.
const resourcePolicy = "This is the shape aws s3api get-bucket-policy, aws kms get-key-policy and aws lambda get-policy print: a resource policy, written as text in its Policy member. It says who can use a bucket, a key or a function, not who can assume a role. " + pasteGetRole

// permissionsPolicy refuses the output of a command that returns a
// policy saying what a role can do, which is not who can assume it.
func permissionsPolicy(command string) given {
	return shapeNamed("This is the output of " + command + ": " + permissionsWords)
}

// permissionsWords name a permissions policy, and say what to paste instead.
const permissionsWords = "a permissions policy. It says what the role can do, not who can get in. " + pasteGetRole

// permitsAlone is whether a policy, by its top-level members, is a
// permissions policy and no role's trust policy: it holds a statement, and
// every one names a resource and writes no member but those IAM's grammar
// gives a statement that names no principal. IAM refuses a trust policy
// that names a resource or no principal, so no role has this one. A
// statement that writes any other member, a principal misspelled among
// them, may be meant for a trust policy, and the policy is read as one.
func permitsAlone(top topMembers) bool {
	for _, m := range top {
		if m.name != "Version" && m.name != "Id" && m.name != "Statement" {
			return false
		}
	}
	written := top.member("Statement")
	statements, listed := elementsAt(written.value, written.at)
	if !listed {
		statements = []topMember{written}
	}
	for _, s := range statements {
		statement, ok := topOf(s.value)
		if !ok || !statement.has("Resource") && !statement.has("NotResource") {
			return false
		}
		for _, m := range statement {
			switch m.name {
			case "Sid", "Effect", "Action", "NotAction", "Resource", "NotResource", "Condition":
			default:
				return false
			}
		}
	}
	return len(statements) > 0
}

// unwrapRole reads the output of aws iam get-role.
func unwrapRole(raw []byte, top topMembers) given {
	r := top.member("Role")
	role, ok := topAt(r.value, r.at)
	if said, n := role.holdingPolicy(); n > 1 {
		return shapeNamed("This is a role from aws iam get-role, but it writes " + said + policyNotKnown)
	}
	if !ok || !role.has("AssumeRolePolicyDocument") {
		return shapeNamed("This is a role from aws iam get-role, but it holds no AssumeRolePolicyDocument to read. " + pasteGetRole)
	}
	return unwrapped(raw, role.member("AssumeRolePolicyDocument"), "Role.AssumeRolePolicyDocument", "aws iam get-role")
}

// unwrapRoles reads the output of aws iam list-roles: one role's policy
// is read; several roles are named, since an answer is of one policy.
func unwrapRoles(raw []byte, top topMembers) given {
	listed := top.member("Roles")
	roles, ok := elementsAt(listed.value, listed.at)
	if !ok {
		return shapeNamed("This looks like the output of aws iam list-roles, but its Roles is not a list of roles. " + pasteGetRole)
	}
	switch len(roles) {
	case 0:
		return shapeNamed("This is the output of aws iam list-roles with no roles in it, so there is no trust policy to read. " + pasteGetRole)
	case 1:
		role, ok := topAt(roles[0].value, roles[0].at)
		if said, n := role.holdingPolicy(); n > 1 {
			return shapeNamed("This is the output of aws iam list-roles, but its one role writes " + said + policyNotKnown)
		}
		if !ok || !role.has("AssumeRolePolicyDocument") {
			return shapeNamed("This is the output of aws iam list-roles, but its one role holds no AssumeRolePolicyDocument to read. " + pasteGetRole)
		}
		return unwrapped(raw, role.member("AssumeRolePolicyDocument"), "Roles[0].AssumeRolePolicyDocument"+listedRoleName(role), "aws iam list-roles")
	}
	names := make([]string, 0, len(roles))
	for _, r := range roles {
		if role, ok := topOf(r.value); ok {
			if n := nameOf(role); n != "" {
				names = append(names, strconv.QuoteToASCII(n))
			}
		}
	}
	said := ""
	if len(names) > 0 {
		const most = 10
		if len(names) > most {
			names = append(names[:most], "and "+strconv.Itoa(len(names)-most)+" more")
		}
		said = ": " + strings.Join(names, ", ")
	}
	return shapeNamed("This is the output of aws iam list-roles, with " + strconv.Itoa(len(roles)) + " roles" + said + ". One trust policy is answered at a time. " + pasteGetRole + " To answer every role, read the account with cloudarq-collect and cloudarq admits --bundle.")
}

// policyNotKnown ends the refusal of a role that writes its trust policy
// more than once: which copy is the role's is not known.
const policyNotKnown = ", so which is the role's trust policy is not known, and none is read. " + pasteGetRole

// unwrapped is the policy written as m, the member named member of the
// output of command, which the AWS CLI prints as an object and IAM's API
// as a URL-encoded string, said with what was taken off. What is written
// there is held to the rules the bytes given are (held) and is never
// unwrapped again: the output of a command written where a policy is, is
// not a policy.
func unwrapped(whole []byte, m topMember, member, command string) given {
	at := member + ", in the output of " + command + ","
	read := given{
		unwrapped: "The trust policy was read from " + member + " in the output of " + command + ".",
		unread:    at + " is not read.",
	}
	v := m.value
	if len(v) > 0 && v[0] == '{' {
		read.policy, read.whole, read.start, read.end = inPlace(whole, m.at, m.at+len(v)), whole, m.at, m.at+len(v)
		return held(v, at, read)
	}
	var s string
	if jsonread.Unmarshal(v, &s) == nil {
		text := []byte(strings.TrimSpace(s))
		if hasPrefixFold(text, "%7B") {
			if decoded, _, ok := percentDecoded(text); ok {
				read.policy = decoded
				read.unwrapped += " " + urlDecoded + " " + linesDecoded
				read.unread += " " + urlDecoded + " " + linesDecoded
				return held(decoded, at, read)
			}
		}
		if len(text) > 0 && text[0] == '{' {
			const asString = "It was written as a string, and its lines are counted in that string."
			read.policy = text
			read.unwrapped += " " + asString
			read.unread += " " + asString
			return held(text, at, read)
		}
	}
	return shapeNamed(at + " is neither a JSON object nor one URL-encoded, so it is not a trust policy, and none of it is read. " + pasteGetRole)
}

// held is read, a policy taken off a wrapper, where doc, the policy as
// written there, is one by the rules the bytes given are recognised by:
// one JSON value, an object that writes a Statement member. Where it is
// not, it is refused, and the refusal says where it is written, at. A
// document past the engine's bounds, or one the policy reader refuses, is
// left to the reader, whose words say why, as recogniseObject leaves it.
func held(doc []byte, at string, read given) given {
	if nesting(doc, MaxDocumentNesting, "document") != nil {
		return read
	}
	if more := after(doc, at); more != "" {
		return shapeNamed(more)
	}
	top, ok := topOf(doc)
	if !ok || top.has("Statement") {
		return read
	}
	if _, err := readPolicy(read.policy); err != nil {
		return read
	}
	return shapeNamed(noStatement(at, top))
}

// notRead is why the policy taken off the bytes given is not read: the
// reader's words, after where the policy was written, which they count
// offsets in; the reader's words alone where nothing was taken off.
func (g given) notRead(err error) string {
	if g.unread == "" {
		return err.Error()
	}
	return g.unread + " " + err.Error()
}

// inPlace is whole with every byte outside [start, end) a space, but
// for line breaks, which are kept: the policy written there, read where
// it stands.
func inPlace(whole []byte, start, end int) []byte {
	out := make([]byte, len(whole))
	for i, c := range whole {
		switch {
		case start <= i && i < end, c == '\n', c == '\r':
			out[i] = c
		default:
			out[i] = ' '
		}
	}
	return out
}

// listedRoleName is ", role <name>" for a role that writes its name.
func listedRoleName(role topMembers) string {
	if n := nameOf(role); n != "" {
		return " (role " + strconv.QuoteToASCII(n) + ")"
	}
	return ""
}

// nameOf is a role's RoleName, "" when it writes none as a string.
func nameOf(role topMembers) string {
	var n string
	if jsonread.Unmarshal(role.value("RoleName"), &n) != nil {
		return ""
	}
	return n
}

// topMembers are a JSON object's top-level members in the order written,
// each with its value's bytes and where they start in the bytes given.
type topMembers []topMember

type topMember struct {
	name  string
	value json.RawMessage
	at    int
}

// membersOf reads raw as one JSON object, or reports that it is not one.
func topOf(raw []byte) (topMembers, bool) { return topAt(raw, 0) }

// topAt is topOf for an object that starts at byte base of the bytes
// given, so that each member says where its value starts in those.
func topAt(raw []byte, base int) (topMembers, bool) {
	d := jsonread.NewDecoder(raw)
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil, false
	}
	var out topMembers
	for d.More() {
		t, err := d.Token()
		if err != nil {
			return nil, false
		}
		name, _ := t.(string)
		var v json.RawMessage
		if d.Decode(&v) != nil {
			return nil, false
		}
		out = append(out, topMember{name, v, base + int(d.InputOffset()) - len(v)})
	}
	if t, err := d.Token(); err != nil || t != json.Delim('}') {
		return nil, false
	}
	if len(jsonread.AfterSpace(raw[d.InputOffset():])) != 0 {
		return nil, false
	}
	return out, true
}

// has is whether a member of that exact name is written.
func (m topMembers) has(name string) bool { return m.count(name) > 0 }

// count is how many times a member of that exact name is written.
func (m topMembers) count(name string) int {
	n := 0
	for _, x := range m {
		if x.name == name {
			n++
		}
	}
	return n
}

// holding says which of the members a trust policy is read from, Role,
// Roles and AssumeRolePolicyDocument, are written and how often, as
// "Role" twice, "Role" and "role", or "Role" and
// "AssumeRolePolicyDocument", and how many times they are written in all.
func (m topMembers) holding() (string, int) {
	return m.spelt("Role", "Roles", "AssumeRolePolicyDocument")
}

// holdingPolicy is holding for a role, whose trust policy is read from its
// AssumeRolePolicyDocument alone.
func (m topMembers) holdingPolicy() (string, int) { return m.spelt("AssumeRolePolicyDocument") }

// spelt says how the members whose names may be one of names are written:
// each spelling quoted, by the name it may be and then in the order first
// written, with how often where more than once; and how many there are in
// all. Names are compared as casefold.Wide folds them, wider than any one
// reader of JSON folds a member's name, so every spelling some reader may
// take for the name is counted, and two of them are a member written twice.
func (m topMembers) spelt(names ...string) (string, int) {
	var said []string
	total := 0
	for _, name := range names {
		wide := casefold.Wide(name)
		var spellings []string
		var times []int
		for _, x := range m {
			if casefold.Wide(x.name) != wide {
				continue
			}
			if k := slices.Index(spellings, x.name); k >= 0 {
				times[k]++
				continue
			}
			spellings, times = append(spellings, x.name), append(times, 1)
		}
		for k, s := range spellings {
			one := strconv.QuoteToASCII(s)
			if times[k] > 1 {
				one += " " + timesWritten(times[k])
			}
			said, total = append(said, one), total+times[k]
		}
	}
	if len(said) > 1 {
		return strings.Join(said[:len(said)-1], ", ") + " and " + said[len(said)-1], total
	}
	return strings.Join(said, ""), total
}

// timesWritten is how many times a member is written, n > 1 of them.
func timesWritten(n int) string {
	if n == 2 {
		return "twice"
	}
	return strconv.Itoa(n) + " times"
}

// value is the value of the one member of that name; a member written
// more than once has no value here, since which copy AWS kept is not
// known.
func (m topMembers) value(name string) json.RawMessage { return m.member(name).value }

// member is the one member of that name, with no value when there is
// none or more than one.
func (m topMembers) member(name string) topMember {
	var found topMember
	n := 0
	for _, x := range m {
		if x.name == name {
			found, n = x, n+1
		}
	}
	if n != 1 {
		return topMember{}
	}
	return found
}

// elementsAt is a JSON array's elements, each with where it starts in the
// bytes given, or reports that raw is not an array.
func elementsAt(raw []byte, base int) ([]topMember, bool) {
	d := jsonread.NewDecoder(raw)
	if t, err := d.Token(); err != nil || t != json.Delim('[') {
		return nil, false
	}
	var out []topMember
	for d.More() {
		var v json.RawMessage
		if d.Decode(&v) != nil {
			return nil, false
		}
		out = append(out, topMember{value: v, at: base + int(d.InputOffset()) - len(v)})
	}
	return out, true
}

// listed is the members' names, quoted, the first ten of them.
func (m topMembers) listed() string {
	const most = 10
	names := make([]string, 0, min(len(m), most)+1)
	for i, x := range m {
		if i == most {
			names = append(names, "and "+strconv.Itoa(len(m)-most)+" more")
			break
		}
		names = append(names, strconv.QuoteToASCII(x.name))
	}
	return strings.Join(names, ", ")
}

// percentDecoded decodes text URL-encoded as IAM's API encodes a policy,
// to RFC 3986: every byte but a letter, a digit, -, ., _ and ~ written as
// a %XX escape. Text that writes as it is a byte the encoding escapes, a
// quote, a brace, a colon, a space or a +, is not that text, whatever
// its escapes are: decoded, it would be read as a policy no encoder
// wrote, and a + is a plus sign to one encoder and a space to another.
// at is where in text the first byte that is not so stands: one written
// as it is, or a % that starts no escape.
func percentDecoded(text []byte) (decoded []byte, at int, ok bool) {
	out := make([]byte, 0, len(text))
	for i := 0; i < len(text); i++ {
		if text[i] != '%' {
			if !unreserved(text[i]) {
				return nil, i, false
			}
			out = append(out, text[i])
			continue
		}
		if i+2 >= len(text) {
			return nil, i, false
		}
		hi, ok1 := hexValue(text[i+1])
		lo, ok2 := hexValue(text[i+2])
		if !ok1 || !ok2 {
			return nil, i, false
		}
		out = append(out, hi<<4|lo)
		i += 2
	}
	return out, 0, true
}

// unreserved is whether RFC 3986 writes c as it is: a letter, a digit, -,
// ., _ or ~.
func unreserved(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte("-._~", c) >= 0
}

// notEncoded says what is at byte i of text, which stands at byte at of
// the bytes given, where URL encoding writes an escape: a byte written as
// it is, or a % that starts no escape.
func notEncoded(text []byte, i, at int) string {
	where := " at byte " + strconv.Itoa(at)
	if text[i] == '%' {
		return "the %" + where + " starts no escape"
	}
	written := strconv.QuoteToASCII(string(text[i : i+1]))
	if r, size := utf8.DecodeRune(text[i:]); r != utf8.RuneError || size > 1 {
		written = strconv.QuoteRuneToASCII(r)
	}
	return "the " + written + where + " is written as it is, where URL encoding writes an escape"
}

func hexValue(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// hasPrefixFold is bytes.HasPrefix with ASCII letters folded.
func hasPrefixFold(b []byte, prefix string) bool {
	if len(b) < len(prefix) {
		return false
	}
	for i := range len(prefix) {
		if lowerASCII(b[i]) != lowerASCII(prefix[i]) {
			return false
		}
	}
	return true
}

// looksLikeYAML is whether the first line that is not blank and not a
// comment opens a YAML document or writes a mapping key.
func looksLikeYAML(text string) bool {
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if trimmed == "---" {
			return true
		}
		key, rest, found := strings.Cut(trimmed, ":")
		if !found || key == "" || (rest != "" && rest[0] != ' ' && rest[0] != '\t') {
			return false
		}
		for _, c := range key {
			if !(c == '_' || c == '-' || c == '.' || '0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z') {
				return false
			}
		}
		return true
	}
	return false
}

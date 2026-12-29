package oracle

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// answer is what a call's reply says: PASS or FAIL, or "" and why it says
// neither.
type answer struct{ result, why string }

// refusals are the errors AWS documents for the call, and those of the
// errors common to every call that a person making many of them may meet.
// Score names the one a refusal's text holds and repeats nothing else of
// the text, which is the AWS CLI's and may hold anything.
// https://docs.aws.amazon.com/access-analyzer/latest/APIReference/API_CheckNoNewAccess.html
// https://docs.aws.amazon.com/access-analyzer/latest/APIReference/CommonErrors.html
var refusals = []string{
	"AccessDeniedException",
	"ExpiredTokenException",
	"InternalServerException",
	"InvalidParameterException",
	"RequestEntityTooLargeException",
	"ThrottlingException",
	"UnprocessableEntityException",
	"UnrecognizedClientException",
	"ValidationException",
}

// readReplies is the answer to each call, in the calls' order, from a file
// of one reply a line. A call no line answers is answered with nothing. A
// line that is not one JSON object with the id of a call, or that writes a
// member twice, one that answers a call not in the list and a second answer
// to one call are refused, since the file is then not the replies to these
// calls.
func readReplies(raw []byte, calls []call) ([]answer, error) {
	at := make(map[string]int, len(calls))
	answers := make([]answer, len(calls))
	for i, c := range calls {
		at[c.ID] = i
		answers[i].why = whyNoReply
	}
	answered := map[string]int{}
	for i, line := range bytes.Split(raw, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		reply, ok := members(line)
		id, named := text(reply["id"])
		if !ok || !named {
			return nil, fmt.Errorf("line %d of the replies is not one JSON object that names each member once, with the id of a call", i+1)
		}
		call, ok := at[id]
		if !ok {
			return nil, fmt.Errorf("line %d of the replies answers a call the calls file does not hold", i+1)
		}
		if first := answered[id]; first != 0 {
			return nil, fmt.Errorf("lines %d and %d of the replies answer the same call", first, i+1)
		}
		answered[id] = i + 1
		answers[call] = answerIn(reply)
	}
	return answers, nil
}

// answerIn is what one line says of its call. The line is the call's id and its
// reply or error, and one that holds anything else, a reply beside an error
// too, says nothing. Of AWS's reply, result alone is read: message and reasons
// are words about it (words). A result that is not one of the two "Valid
// Values: PASS | FAIL" says nothing; and neither does a result with something
// else beside it, a second result or any member the documentation of the call
// does not name, as an error's __type is, since what then came back is not the
// reply it describes.
func answerIn(line map[string]json.RawMessage) answer {
	if len(line) > 2 {
		return answer{why: whyMore}
	}
	if refusal, refused := line["error"]; refused {
		said, _ := text(refusal)
		for _, name := range refusals {
			if strings.Contains(said, name) {
				return answer{why: whyRefused + ": " + name}
			}
		}
		return answer{why: whyRefused}
	}
	of, alone := members(line["reply"])
	written, holds := of["result"]
	result, _ := text(written)
	for name, value := range of {
		alone = alone && (name == "result" || words(name, value))
	}
	switch {
	case holds && !alone:
		return answer{why: whyBeside}
	case result == pass || result == fail:
		return answer{result: result}
	}
	return answer{why: whyUnreadable}
}

// words reports whether a member of a reply is one of the two that AWS
// documents beside its result, in the shape it documents: message, "Type:
// String", or reasons, "Type: Array of ReasonSummary objects"
// (https://docs.aws.amazon.com/access-analyzer/latest/APIReference/API_CheckNoNewAccess.html).
// What they say is not read. A reason may stand beside a PASS as beside a
// FAIL: it is "the reasoning why a check for access passed or failed"
// (https://docs.aws.amazon.com/access-analyzer/latest/APIReference/API_ReasonSummary.html).
func words(name string, value json.RawMessage) bool {
	switch name {
	case "message":
		_, is := text(value)
		return is
	case "reasons":
		var listed []json.RawMessage
		return json.Unmarshal(value, &listed) == nil && listed != nil &&
			!slices.ContainsFunc(listed, func(reason json.RawMessage) bool { return !bytes.HasPrefix(reason, []byte("{")) })
	}
	return false
}

// members is the members of a JSON object, by their names exactly, or none
// and false for anything else. Of an object that writes a name twice, of
// which a decoder would keep one without a word, it is the first of each
// name and false.
func members(raw []byte) (map[string]json.RawMessage, bool) {
	if !json.Valid(raw) {
		return nil, false
	}
	// raw is valid JSON, so no token of it fails to be read, and a token
	// where a member's name belongs is a string.
	d := json.NewDecoder(bytes.NewReader(raw))
	if open, _ := d.Token(); open != json.Delim('{') {
		return nil, false
	}
	out, once := map[string]json.RawMessage{}, true
	for d.More() {
		token, _ := d.Token()
		name, _ := token.(string)
		var value json.RawMessage
		_ = d.Decode(&value)
		if _, twice := out[name]; twice {
			once = false
			continue
		}
		out[name] = value
	}
	return out, once
}

// text is a JSON string's value, or false for any other JSON.
func text(raw json.RawMessage) (string, bool) {
	var s *string
	if json.Unmarshal(raw, &s) != nil || s == nil {
		return "", false
	}
	return *s, true
}

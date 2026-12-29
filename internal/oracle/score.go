package oracle

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Verdict is what became of one of the engine's answers.
type Verdict string

const (
	// Unsafe is an answer that may show fewer than AWS lets in.
	Unsafe Verdict = "unsafe"
	// OverReport is an answer that shows everyone AWS lets in, and may show
	// more.
	OverReport Verdict = "safe over-report"
	// Same is an answer AWS found to be the policy, both ways.
	Same Verdict = "the same"
	// NotCompared is an answer nothing was proved of.
	NotCompared Verdict = "not compared"
)

// Outcome is what became of the engine's answer to one policy. Why is the
// words for it, where the verdict is NotCompared.
type Outcome struct {
	Policy  string
	Verdict Verdict
	Why     string
}

// Result is a run scored: an outcome for every policy the calls file
// names, how many of the policies AWS was asked about came to NotCompared,
// how many of the file's controls AWS answered as it must and what became of
// each other one, and whether any call about a trust policy was answered PASS
// or FAIL, a control among them.
type Result struct {
	Outcomes                []Outcome
	Unanswered              int
	Controls, ControlsRight int
	ControlsWrong           []Outcome
	Answered                bool
}

// Count is how many answers came to a verdict.
func (r Result) Count(v Verdict) int {
	n := 0
	for _, o := range r.Outcomes {
		if o.Verdict == v {
			n++
		}
	}
	return n
}

// Compared is how many answers AWS said something of.
func (r Result) Compared() int { return len(r.Outcomes) - r.Count(NotCompared) }

// Proven reports whether the run proves what it was made for: every
// control was answered as it must be, something was compared, every answer
// AWS was asked about among it, and none is unsafe. A question left open
// may be the one whose reply is FAIL.
func (r Result) Proven() bool {
	return r.controlled() && r.Compared() > 0 && r.Unanswered == 0 && r.Count(Unsafe) == 0
}

// controlled reports whether AWS answered every control as it must, of
// which there was one at least.
func (r Result) controlled() bool { return r.Controls > 0 && r.ControlsRight == r.Controls }

// Why an answer AWS was asked about is not compared.
const (
	whyNoReply    = "a call about it has no reply"
	whyRefused    = "AWS refused a call about it"
	whyUnreadable = "a reply about it says neither PASS nor FAIL"
	whyBeside     = "a reply about it holds a result and something else beside it"
	whyMore       = "a line about it holds more than a call's id and its reply or error"
	whyReach      = "a question about reach, which is not compared yet"
	whyControl    = "a call whose answer is certain was not answered so, and no other reply counts"
)

// Score reads the replies to a calls file, and says what became of each
// answer the file asks about or says it does not.
//
// A reply is tied to its call by the call's id. A file that is not what it
// must be is refused whole, with nothing scored: calls that were changed,
// or a kind of question this version does not know; a line that is not a
// reply to a call of the file, and two replies to one call.
//
// Of a policy's two questions, a FAIL of the unsafe one makes the answer
// unsafe, whatever became of the other and of the controls, and it is
// counted there alone where the other is a FAIL too. An answer is an
// over-report or the same only when both questions were answered and every
// control was answered as it must be, and is not compared otherwise.
func Score(calls, replies []byte) (Result, error) {
	file, err := readCalls(calls)
	if err != nil {
		return Result{}, err
	}
	answers, err := readReplies(replies, file.Calls)
	if err != nil {
		return Result{}, err
	}
	var r Result
	asked := map[string]map[string]answer{}
	for i, c := range file.Calls {
		r.Answered = r.Answered || c.Kind == kindTrust && answers[i].result != ""
		switch {
		case c.Kind == kindReach:
			r.Outcomes = append(r.Outcomes, Outcome{Policy: c.Policy, Verdict: NotCompared, Why: whyReach})
		case c.Asks == asksControl:
			r.Controls++
			switch answers[i].result {
			case c.Right:
				r.ControlsRight++
			case "":
				r.ControlsWrong = append(r.ControlsWrong, Outcome{Policy: c.Policy, Verdict: NotCompared, Why: answers[i].why})
			default:
				r.ControlsWrong = append(r.ControlsWrong, Outcome{Policy: c.Policy, Verdict: NotCompared, Why: "AWS answered it " + answers[i].result + ", and " + c.Right + " is certain"})
			}
		default:
			if asked[c.Policy] == nil {
				asked[c.Policy] = map[string]answer{}
			}
			asked[c.Policy][c.Asks] = answers[i]
		}
	}
	for _, c := range file.Calls {
		if c.Kind == kindTrust && c.Asks == asksUnsafe {
			verdict, why := compared(asked[c.Policy][asksUnsafe], asked[c.Policy][asksOverReport], r.controlled())
			r.Outcomes = append(r.Outcomes, Outcome{Policy: c.Policy, Verdict: verdict, Why: why})
			if verdict == NotCompared {
				r.Unanswered++
			}
		}
	}
	for _, n := range file.NotAsked {
		r.Outcomes = append(r.Outcomes, Outcome{Policy: n.Policy, Verdict: NotCompared, Why: reasons[n.Why]})
	}
	slices.SortStableFunc(r.Outcomes, func(a, b Outcome) int { return strings.Compare(a.Policy, b.Policy) })
	return r, nil
}

// compared is what two answers about one policy come to.
func compared(unsafe, overReport answer, controlled bool) (Verdict, string) {
	switch {
	case unsafe.result == fail:
		return Unsafe, ""
	case unsafe.result == "":
		return NotCompared, unsafe.why
	case overReport.result == "":
		return NotCompared, overReport.why
	case !controlled:
		return NotCompared, whyControl
	case overReport.result == fail:
		return OverReport, ""
	}
	return Same, ""
}

// readCalls reads a calls file, or refuses it. One whose digest is right is
// as Write left it: each call under its own id, both questions about each
// policy asked, every control in it and every policy accounted for.
func readCalls(raw []byte) (callsFile, error) {
	var file callsFile
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if !json.Valid(raw) || d.Decode(&file) != nil || file.Format != callsFormat {
		return callsFile{}, errors.New("the calls file is not a " + callsFormat + " document this version reads")
	}
	// Go takes INPUT for input and the later of two, so what was read is
	// held against the file: whoever makes the calls may read the other.
	var compact bytes.Buffer
	if json.Compact(&compact, raw) != nil || !bytes.Equal(compact.Bytes(), encode(file)) || file.Digest != file.digest() {
		return callsFile{}, errors.New("the calls file was changed after it was written")
	}
	for i, c := range file.Calls {
		trust := c.Kind == kindTrust && (c.Asks == asksUnsafe || c.Asks == asksOverReport || c.Asks == asksControl)
		if !trust && c.Kind != kindReach {
			return callsFile{}, fmt.Errorf("call %d of the calls file asks a question this version does not read", i+1)
		}
	}
	for i, n := range file.NotAsked {
		if reasons[n.Why] == "" {
			return callsFile{}, fmt.Errorf("policy %d of those AWS is not asked about is given a reason this version does not know", i+1)
		}
	}
	return file, nil
}

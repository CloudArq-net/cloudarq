package oracle

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// notWhose ends the last line of every score of replies AWS gave, so that
// its counts are not read as AWS agreeing whose the identities are.
const notWhose = " AWS was asked only which identities each policy lets in, not whose they are.\n"

// sealed is a calls file's bytes, its digest made for what it holds.
func sealed(file callsFile) []byte {
	file.Digest = file.digest()
	return encode(file)
}

func scored(t *testing.T, calls, replies []byte) Result {
	t.Helper()
	r, err := Score(calls, replies)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// rightly answers a control as it must be and every other call as reply
// does.
func rightly(reply func(call) string) func(call) string {
	return func(c call) string {
		if c.Asks == asksControl {
			return c.Right
		}
		return reply(c)
	}
}

// TestAReasonerThatAgreesProvesTheRun: the model of these tests, asked
// every call of the run the engine wrote, finds each answer the same as
// its policy, both ways, the statements this package adds included; and
// the run proves it.
func TestAReasonerThatAgreesProvesTheRun(t *testing.T) {
	calls, file := written(t, directory(t, testdata+"oracle/run/policies")...)
	r := scored(t, calls.File, repliesTo(t, file.Calls, func(c call) string { return modelled(t, c) }))
	if r.Count(Same) != calls.Asked || calls.Asked < 5 || !r.Proven() {
		t.Errorf("%d of %d answers are the same, proven %t:\n%s", r.Count(Same), calls.Asked, r.Proven(), r.Text())
	}
	if text := r.Text(); !strings.HasSuffix(text, "\nThis run passes: AWS found nobody that any of the 6 answers compared leaves out; 4 more were not compared."+notWhose) {
		t.Errorf("the score does not end with what the run proves:\n%s", text)
	}
}

// TestAWrongAnswerIsCountedOnTheRightSide: an answer that shows fewer than
// the policy lets in is unsafe, one that shows more is an over-report, and
// one that does both is unsafe. The model answers the calls, so a question
// asked with its policies the wrong way round would count each on the
// other side.
func TestAWrongAnswerIsCountedOnTheRightSide(t *testing.T) {
	const betaOnly = `{"Effect":"Allow",` + provider + `"repo:beta/*"}},"Action":"sts:AssumeRoleWithWebIdentity"}`
	cases := []struct {
		name, answer string
		want         Verdict
	}{
		{"the policy itself", document(anyRepository), Same},
		{"one repository, not every one", document(oneRepository), Unsafe},
		{"nobody", document(nobody), Unsafe},
		{"another owner's too", document(anyRepository, betaOnly), OverReport},
		{"another owner's instead", document(betaOnly), Unsafe},
	}
	for _, c := range cases {
		calls := append(controls(), questions("p", c.answer, document(anyRepository))...)
		r := scored(t, sealed(callsFile{Format: callsFormat, Calls: calls}), repliesTo(t, calls, func(c call) string { return modelled(t, c) }))
		if len(r.Outcomes) != 1 || r.Outcomes[0].Verdict != c.want {
			t.Errorf("%s: %+v, not %s", c.name, r.Outcomes, c.want)
		}
		if r.Proven() != (c.want != Unsafe) {
			t.Errorf("%s: proven is %t", c.name, r.Proven())
		}
	}
}

// TestNoReplyButTwoPassesIsTheSame: every pair of replies a policy's two
// calls can get, with the controls answered as they must be and not. A FAIL
// of the unsafe question is unsafe beside anything. The same takes two
// PASSes, and an over-report a PASS and a FAIL, with every control right;
// everything else is not compared, with a reason.
func TestNoReplyButTwoPassesIsTheSame(t *testing.T) {
	calls, file := written(t, trusts(1)...)
	replies := []string{pass, fail, "", "refused", `{"message":"PASS"}`}
	for _, unsafe := range replies {
		for _, over := range replies {
			for _, controlled := range []bool{true, false} {
				r := scored(t, calls.File, repliesTo(t, file.Calls, func(c call) string {
					switch {
					case c.Asks == asksUnsafe:
						return unsafe
					case c.Asks == asksOverReport:
						return over
					case !controlled && c.ID == file.Calls[2].ID:
						return ""
					}
					return c.Right
				}))
				want := NotCompared
				switch {
				case unsafe == fail:
					want = Unsafe
				case unsafe == pass && over == pass && controlled:
					want = Same
				case unsafe == pass && over == fail && controlled:
					want = OverReport
				}
				if len(r.Outcomes) != 1 {
					t.Fatalf("one policy came to %d outcomes", len(r.Outcomes))
				}
				got := r.Outcomes[0]
				if got.Verdict != want || (got.Why != "") != (want == NotCompared) {
					t.Errorf("unsafe %q, over-report %q, controls right %t: %+v, not %s", unsafe, over, controlled, got, want)
				}
				if proven := want == Same || want == OverReport; r.Proven() != proven {
					t.Errorf("unsafe %q, over-report %q, controls right %t: proven is %t", unsafe, over, controlled, r.Proven())
				}
			}
		}
	}
}

// TestNoRunWithAFailOrAGapPassesForIt: over runs of several policies and
// any replies, an answer is the same only with two PASSes; one with a FAIL
// of its unsafe question is always listed as unsafe by name; the counts add
// up to every policy; and the run is proven only with every control right,
// both questions about every policy answered PASS or FAIL, and nothing
// unsafe: a FAIL that was lost, refused or cut short must not read as a run
// with nothing to find.
func TestNoRunWithAFailOrAGapPassesForIt(t *testing.T) {
	calls, file := written(t, append(trusts(4), Policy{"unread.json", []byte("{")})...)
	rapid.Check(t, func(rt *rapid.T) {
		said := map[string]string{}
		by := map[string]map[string]string{}
		controlled := true
		for _, c := range file.Calls {
			reply := rapid.SampledFrom([]string{pass, pass, pass, fail, "", "refused", `[]`, `{"result":"pass"}`}).Draw(rt, "reply")
			if c.Asks == asksControl {
				if rapid.IntRange(0, 9).Draw(rt, "right") > 0 {
					reply = c.Right
				}
				controlled = controlled && reply == c.Right
			} else {
				if by[c.Policy] == nil {
					by[c.Policy] = map[string]string{}
				}
				by[c.Policy][c.Asks] = reply
			}
			said[c.ID] = reply
		}
		r, err := Score(calls.File, repliesTo(t, file.Calls, func(c call) string { return said[c.ID] }))
		if err != nil {
			rt.Fatal(err)
		}
		answered := true
		for _, replies := range by {
			for _, reply := range replies {
				answered = answered && (reply == pass || reply == fail)
			}
		}
		unsafe := 0
		for _, o := range r.Outcomes {
			replies := by[o.Policy]
			if (o.Verdict == Unsafe) != (replies[asksUnsafe] == fail) {
				rt.Fatalf("%s: %v came to %s", o.Policy, replies, o.Verdict)
			}
			if o.Verdict == Unsafe {
				unsafe++
				if !strings.Contains(r.Text(), "  \""+o.Policy+"\"\n") {
					rt.Fatalf("%s is unsafe and not listed", o.Policy)
				}
			}
			if o.Verdict == Same && (replies[asksUnsafe] != pass || replies[asksOverReport] != pass || !controlled) {
				rt.Fatalf("%s: %v came to %s", o.Policy, replies, o.Verdict)
			}
		}
		if len(r.Outcomes) != 5 || r.Count(Unsafe)+r.Count(OverReport)+r.Count(Same)+r.Count(NotCompared) != 5 {
			rt.Fatalf("5 policies came to %+v", r.Outcomes)
		}
		if want := controlled && unsafe == 0 && answered; r.Proven() != want {
			rt.Fatalf("proven is %t:\n%s", r.Proven(), r.Text())
		}
	})
}

// TestARunThatComparedNothingFails: with no reply at all, and with every
// control right and no policy answered, the run says that it proves nothing
// and is not proven. So does a file with no control in it. With no reply
// that is PASS or FAIL, nothing shows that AWS was asked, and nothing is
// said of what it was asked.
func TestARunThatComparedNothingFails(t *testing.T) {
	calls, file := written(t, trusts(2)...)
	none := scored(t, calls.File, nil)
	if text := none.Text(); none.Proven() || !strings.Contains(text, "2 answers of the engine: 0 compared, 2 not\n") || !strings.HasSuffix(text, "This run proves nothing: AWS did not answer every call whose answer is certain as it must.\n") {
		t.Errorf("no reply: proven %t\n%s", none.Proven(), text)
	}
	refused := scored(t, calls.File, repliesTo(t, file.Calls, func(call) string { return "refused" }))
	if text := refused.Text(); refused.Proven() || strings.Contains(text, "AWS was asked") {
		t.Errorf("every call refused: proven %t\n%s", refused.Proven(), text)
	}
	silent := scored(t, calls.File, repliesTo(t, file.Calls, rightly(func(call) string { return "refused" })))
	if text := silent.Text(); silent.Proven() || !strings.Contains(text, "  2: AWS refused a call about it: ThrottlingException\n    \"000.json\"\n    \"001.json\"\n") || !strings.HasSuffix(text, "This run compared nothing, so it proves nothing."+notWhose) {
		t.Errorf("every policy refused: proven %t\n%s", silent.Proven(), text)
	}
	uncontrolled := questions("p", document(anyRepository), document(anyRepository))
	r := scored(t, sealed(callsFile{Format: callsFormat, Calls: uncontrolled}), repliesTo(t, uncontrolled, func(call) string { return pass }))
	if r.Proven() || !slices.Equal(r.Outcomes, []Outcome{{"p", NotCompared, whyControl}}) {
		t.Errorf("no control: proven %t, %+v", r.Proven(), r.Outcomes)
	}
}

// TestARunWithAQuestionLeftOpenIsNotFinished: of two policies one is the
// same and the other has one reply that is missing, refused or unreadable.
// That reply may be the FAIL the run is made to find, so the run is not
// proven and says what is left; a policy AWS was never asked about leaves
// nothing open.
func TestARunWithAQuestionLeftOpenIsNotFinished(t *testing.T) {
	calls, file := written(t, append(trusts(2), Policy{"unread.json", []byte("{")})...)
	for _, open := range []string{asksUnsafe, asksOverReport} {
		for _, said := range []string{"", "refused", `{}`} {
			r := scored(t, calls.File, repliesTo(t, file.Calls, rightly(func(c call) string {
				if c.Policy == "001.json" && c.Asks == open {
					return said
				}
				return pass
			})))
			if r.Proven() || r.Compared() != 1 || !strings.HasSuffix(r.Text(), "\nThis run is not finished: AWS has not answered both questions about 1 of the policies it was asked about."+notWhose) {
				t.Errorf("%s answered %q: proven %t\n%s", open, said, r.Proven(), r.Text())
			}
		}
	}
	whole := scored(t, calls.File, repliesTo(t, file.Calls, rightly(func(call) string { return pass })))
	if !whole.Proven() {
		t.Errorf("every question answered: not proven\n%s", whole.Text())
	}
}

// TestAMemberNotReadIsNeverScoredAsAgreed: a statement holding a member the
// engine does not read may do what that member says, whatever its own
// Action names, so the answer to it is not exact: AWS is not asked about
// the policy, and with every reply a PASS it is still counted as not
// compared, with the reason. The same statement with no such member is
// asked about, and its answer is nobody. A page of AWS's lists "Invalid
// policy element: The policy element {{element}} is not valid." as an error
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-reference-policy-checks.html),
// and none says that the call made here refuses such a policy.
func TestAMemberNotReadIsNeverScoredAsAgreed(t *testing.T) {
	const partner = `{"Effect":"Allow","Principal":{"AWS":"111122223333"},"Action":"sts:AssumeRole"}`
	passed := func(calls Calls, file callsFile) Result {
		return scored(t, calls.File, repliesTo(t, file.Calls, rightly(func(call) string { return pass })))
	}
	for _, effect := range []string{"Allow", "Deny"} {
		stated := func(more string) string {
			return `{"Effect":"` + effect + `","Principal":{"AWS":"111122223333"},"Action":"sts:TagSession"` + more + `}`
		}
		for _, member := range []string{
			`"action":"sts:AssumeRole"`, `"ACTION":"sts:AssumeRole"`, `"Actions":"sts:AssumeRole"`,
			`"notAction":"s3:*"`, `"\u0061ction":"sts:AssumeRole"`, `"Resource":"*"`, `"Extra":true`,
		} {
			for _, c := range []struct{ beside, policy string }{
				{"alone", document(stated("," + member))},
				{"beside a partner", document(partner, stated(","+member))},
			} {
				calls, file := written(t, Policy{"p.json", []byte(c.policy)})
				if asked := len(about(t, file, "p.json")); asked != 0 || calls.Asked != 0 || len(file.NotAsked) != 1 || reasons[file.NotAsked[0].Why] != partNotRead {
					t.Errorf("%s holding %s, %s: %d calls ask about it, and those not asked about are %+v", effect, member, c.beside, asked, file.NotAsked)
				}
				r := passed(calls, file)
				if text := r.Text(); r.Proven() || !strings.HasPrefix(text, "1 answers of the engine: 0 compared, 1 not\n") {
					t.Errorf("%s holding %s, %s, every reply a PASS: proven %t\n%s", effect, member, c.beside, r.Proven(), text)
				}
			}
		}
		calls, file := written(t, Policy{"p.json", []byte(document(stated("")))})
		if got := about(t, file, "p.json"); len(got) != 2 || got[asksOverReport].New != document(nobody) {
			t.Errorf("%s of sts:TagSession alone: asked %+v, not whether it is nobody", effect, got)
		}
		if r := passed(calls, file); !r.Proven() || r.Count(Same) != 1 {
			t.Errorf("%s of sts:TagSession alone, every reply a PASS: %+v, proven %t", effect, r.Outcomes, r.Proven())
		}
	}
}

// questions is the two calls about one policy and an answer to it.
func questions(name, answer, policy string) []call {
	return []call{
		asking(call{Kind: kindTrust, Asks: asksUnsafe, Policy: name}, answer, policy),
		asking(call{Kind: kindTrust, Asks: asksOverReport, Policy: name}, policy, answer),
	}
}

// TestAReplyThatSaysNeitherIsNotARead: what one line may say of a call, and
// what is read of it. result alone decides, in AWS's own two words, and
// only in a reply that holds the members AWS documents and no other, each of
// the shape it documents: one with an error, an error's __type or a second
// result beside its result is no result, nor is a PASS with a reason beside
// it, and the reason says that and not that it holds none.
func TestAReplyThatSaysNeitherIsNotARead(t *testing.T) {
	const (
		beside = "a reply about it holds a result and something else beside it"
		more   = "a line about it holds more than a call's id and its reply or error"
	)
	cases := []struct {
		line string
		want answer
	}{
		{`"reply":{"result":"PASS"}`, answer{result: pass}},
		{`"reply":{"result":"FAIL","reasons":[]}`, answer{result: fail}},
		{`"reply":{"result":"PASS","message":"m","reasons":[]}`, answer{result: pass}},
		{`"reply":{"result":"FAIL","message":"","reasons":[{"description":"New access in the statement with index: 0.","statementIndex":0}]}`, answer{result: fail}},
		{`"reply":{"result":"PASS","reasons":[{"description":"No new access in the statement with index: 0.","statementIndex":0}]}`, answer{result: pass}},
		{`"reply":{"result":"PASS","reasons":[{},{}]}`, answer{result: pass}},
		{`"reply":{"result":"PASS","reasons":[null]}`, answer{why: beside}},
		{`"reply":{"result":"FAIL","reasons":[null]}`, answer{why: beside}},
		{`"reply":{"result":"FAIL","reasons":[7]}`, answer{why: beside}},
		{`"reply":{"result":"FAIL","reasons":["PASS"]}`, answer{why: beside}},
		{`"reply":{"result":"FAIL","reasons":[[]]}`, answer{why: beside}},
		{`"reply":{"result":"FAIL","reasons":[{},7]}`, answer{why: beside}},
		{`"reply":{"result":"PASS","reasons":{"result":"FAIL"}}`, answer{why: beside}},
		{`"reply":{"result":"FAIL","reasons":{}}`, answer{why: beside}},
		{`"reply":{"result":"PASS","reasons":null}`, answer{why: beside}},
		{`"reply":{"result":"PASS","reasons":"none"}`, answer{why: beside}},
		{`"reply":{"result":"PASS","message":{"result":"FAIL"}}`, answer{why: beside}},
		{`"reply":{"result":"PASS","message":null}`, answer{why: beside}},
		{`"reply":{"result":"FAIL","message":7}`, answer{why: beside}},
		{`"reply":{"message":7}`, answer{why: whyUnreadable}},
		{`"reply":{"result":"PASS","__type":"ThrottlingException"}`, answer{why: beside}},
		{`"reply":{"result":"FAIL","message":"m","reasons":[],"__type":"x"}`, answer{why: beside}},
		{`"reply":{"result":"PASS","Error":{"Code":"x"}}`, answer{why: beside}},
		{`"reply":{"result":"PASS","code":"x"}`, answer{why: beside}},
		{`"reply":{"result":"PASS","another":{"a":[1]}}`, answer{why: beside}},
		{`"reply":{"result":"Pass"}`, answer{why: whyUnreadable}},
		{`"reply":{"Result":"PASS"}`, answer{why: whyUnreadable}},
		{`"reply":{"result":["PASS"]}`, answer{why: whyUnreadable}},
		{`"reply":{"result":null}`, answer{why: whyUnreadable}},
		{`"reply":{"result":"FAIL","result":"PASS"}`, answer{why: beside}},
		{`"reply":{}`, answer{why: whyUnreadable}},
		{`"reply":"PASS"`, answer{why: whyUnreadable}},
		{`"reply":null`, answer{why: whyUnreadable}},
		{`"result":"PASS"`, answer{why: whyUnreadable}},
		{`"reply":{"result":"PASS"},"error":"x"`, answer{why: more}},
		{`"reply":{"result":"FAIL"},"error":"x"`, answer{why: more}},
		{`"reply":{"result":"FAIL"},"error":null`, answer{why: more}},
		{`"reply":{"__type":"x","__type":"y","result":"FAIL"}`, answer{why: beside}},
		{`"reply":{"__type":"ThrottlingException","message":"m"}`, answer{why: whyUnreadable}},
		{`"reply":{},"error":"x"`, answer{why: more}},
		{`"error":"ThrottlingException","note":"x"`, answer{why: more}},
		{`"result":"PASS","note":"x"`, answer{why: more}},
		{`"note":"x"`, answer{why: whyUnreadable}},
		{`"error":"An error occurred (ValidationException) when calling"`, answer{why: whyRefused + ": ValidationException"}},
		{`"error":"the network is down"`, answer{why: whyRefused}},
		{`"error":{"Code":"x"}`, answer{why: whyRefused}},
	}
	calls := questions("p", document(anyRepository), document(anyRepository))
	for _, c := range cases {
		got, err := readReplies([]byte("\n{\"id\":\""+calls[1].ID+"\","+c.line+"}\r\n \n"), calls)
		if err != nil || got[1] != c.want || got[0] != (answer{why: whyNoReply}) {
			t.Errorf("%s: %+v, %v; want %+v for the second call and no reply for the first", c.line, got, err, c.want)
		}
	}
}

// TestALineThatHoldsMoreThanAReplySaysNothing: a line is a call's id and its
// reply or error. With any other name on it, one that says nothing against
// the reply too, the line is no answer: whichever line it is, a control's or
// a policy's, the run is not proven, though every reply in the file is right.
func TestALineThatHoldsMoreThanAReplySaysNothing(t *testing.T) {
	calls, file := written(t, trusts(2)...)
	replies := repliesTo(t, file.Calls, rightly(func(call) string { return pass }))
	if !scored(t, calls.File, replies).Proven() {
		t.Fatal("the run is not proven with every reply right")
	}
	lines := bytes.Split(bytes.TrimSpace(replies), []byte("\n"))
	for _, beside := range []string{
		`"__type":"AccessDeniedException"`,
		`"result":"FAIL"`,
		`"Reply":{"result":"FAIL"}`,
		`"Error":"AccessDenied"`,
		`"note":"the first run"`,
	} {
		for i, c := range file.Calls {
			with := slices.Clone(lines)
			with[i] = append(bytes.TrimSuffix(slices.Clone(lines[i]), []byte("}")), ","+beside+"}"...)
			if scored(t, calls.File, bytes.Join(with, []byte("\n"))).Proven() {
				t.Errorf("%s beside the reply to a call of kind %s: the run is proven", beside, c.Asks)
			}
		}
	}
}

// TestTheScoreSaysWhichControlWasNotAnswered: a call whose answer is certain
// and that was not answered so proves the whole run nothing, so the score
// names it beside what became of it, as it does a policy.
func TestTheScoreSaysWhichControlWasNotAnswered(t *testing.T) {
	calls, file := written(t, trusts(1)...)
	good := bytes.Split(bytes.TrimSpace(repliesTo(t, file.Calls, rightly(func(call) string { return pass }))), []byte("\n"))
	at := slices.IndexFunc(file.Calls, func(c call) bool { return c.Asks == asksControl && c.Right == fail })
	name := "    " + strconv.QuoteToASCII(file.Calls[at].Policy) + "\n"
	for _, c := range []struct{ name, line, why string }{
		{"a name beside its reply", `,"note":"x"}`, whyMore},
		{"the other answer", "PASS", "AWS answered it PASS, and FAIL is certain"},
		{"no reply", "", whyNoReply},
	} {
		lines := slices.Clone(good)
		switch c.line {
		case "":
			lines = slices.Delete(lines, at, at+1)
		case "PASS":
			lines[at] = []byte(`{"id":"` + file.Calls[at].ID + `","reply":{"result":"PASS"}}`)
		default:
			lines[at] = append(bytes.TrimSuffix(slices.Clone(lines[at]), []byte("}")), c.line...)
		}
		r := scored(t, calls.File, bytes.Join(lines, []byte("\n")))
		want := fmt.Sprintf("\ncalls whose answer is certain: %d of %d answered so\n  1: %s\n%sThis run proves nothing", r.Controls-1, r.Controls, c.why, name)
		if text := r.Text(); r.Proven() || !strings.Contains(text, want) {
			t.Errorf("%s: proven %t, and the score does not say %q:\n%s", c.name, r.Proven(), want, text)
		}
	}
}

// TestALineThatIsNoReplyRefusesTheFile: a line that names no call, names
// one the calls file does not hold, or answers a call answered already says
// that the two files are not one run's, and nothing is scored. No refusal
// repeats the line.
func TestALineThatIsNoReplyRefusesTheFile(t *testing.T) {
	calls, file := written(t, trusts(1)...)
	good := string(repliesTo(t, file.Calls[:1], func(call) string { return pass }))
	cases := []struct{ name, replies, want string }{
		{"cut short", good + `{"id":"` + file.Calls[1].ID + `","rep`, "line 2 of the replies is not one JSON object that names each member once, with the id of a call"},
		{"no id", `{"reply":{"result":"PASS"}}`, "line 1 of the replies is not one JSON object that names each member once, with the id of a call"},
		{"an id that is no string", `{"id":7,"reply":{"result":"PASS"}}`, "line 1 of the replies is not one JSON object that names each member once, with the id of a call"},
		{"two ids", `{"id":"a","id":"b","reply":{"result":"PASS"}}`, "line 1 of the replies is not one JSON object that names each member once, with the id of a call"},
		{"a reply written twice", `{"id":"` + file.Calls[0].ID + `","reply":{"result":"PASS"},"reply":{"result":"FAIL"}}`, "line 1 of the replies is not one JSON object that names each member once, with the id of a call"},
		{"a list", good + "[]", "line 2 of the replies is not one JSON object that names each member once, with the id of a call"},
		{"another file's call", good + `{"id":"marker","reply":{"result":"PASS"}}`, "line 2 of the replies answers a call the calls file does not hold"},
		{"one call twice", good + "\n" + good, "lines 1 and 3 of the replies answer the same call"},
	}
	for _, c := range cases {
		r, err := Score(calls.File, []byte(c.replies))
		if err == nil || err.Error() != c.want || r.Outcomes != nil {
			t.Errorf("%s: %v and %d outcomes, not %q and none", c.name, err, len(r.Outcomes), c.want)
		}
	}
}

// TestACallsFileThatIsNotWholeIsRefused: a file that was changed after it
// was written is not scored, whatever was changed: a call edited, added or
// taken out, both calls about a policy together, a control, or a policy
// AWS is not asked about. A policy taken out would leave a score that says
// nothing of it. So is a file that asks what this version does not know.
func TestACallsFileThatIsNotWholeIsRefused(t *testing.T) {
	_, whole := written(t, append(trusts(2), Policy{"unread.json", []byte("{")})...)
	edited := func(change func(*callsFile)) callsFile {
		file := whole
		file.Calls, file.NotAsked = slices.Clone(whole.Calls), slices.Clone(whole.NotAsked)
		change(&file)
		return file
	}
	// Go reads INPUT and input as one member and keeps the later; jq, which
	// hands AWS the question, reads input alone.
	twoInputs := func(first, second string) []byte {
		held := encode(whole.Calls[10].Input)
		file := encode(whole)
		at := bytes.Index(file, append([]byte(`"input":`), held...))
		if at < 0 {
			t.Fatal("the file does not hold the call this test edits")
		}
		return slices.Concat(file[:at], []byte(first+`:{"policyType":"RESOURCE_POLICY"},`+second+`:`), file[at+len(`"input":`):])
	}
	const (
		unread   = "the calls file is not a cloudarq.oracle.calls/v1 document this version reads"
		changed  = "the calls file was changed after it was written"
		question = "call 11 of the calls file asks a question this version does not read"
	)
	cases := []struct {
		name string
		raw  []byte
		want string
	}{
		{"nothing", nil, unread},
		{"another document", []byte(`{"calls":[]}`), unread},
		{"another version", sealed(edited(func(f *callsFile) { f.Format = "cloudarq.oracle.calls/v2" })), unread},
		{"a member not known", []byte(`{"format":"cloudarq.oracle.calls/v1","more":1}`), unread},
		{"two documents", append(encode(whole), "{}"...), unread},
		{"no digest", encode(edited(func(f *callsFile) { f.Digest = "" })), changed},
		{"an input edited", encode(edited(func(f *callsFile) { f.Calls[10].Input = json.RawMessage(`{}`) })), changed},
		{"a control's answer edited", encode(edited(func(f *callsFile) { f.Calls[0].Right = fail })), changed},
		{"a control taken out", encode(edited(func(f *callsFile) { f.Calls = f.Calls[1:] })), changed},
		{"a call twice", encode(edited(func(f *callsFile) { f.Calls = append(f.Calls, f.Calls[10]) })), changed},
		{"one question taken out", encode(edited(func(f *callsFile) { f.Calls = f.Calls[:13] })), changed},
		{"both questions about a policy taken out", encode(edited(func(f *callsFile) { f.Calls = f.Calls[:12] })), changed},
		{"a policy not asked about taken out", encode(edited(func(f *callsFile) { f.NotAsked = nil })), changed},
		{"an input edited, with the one written kept beside it", twoInputs(`"input"`, `"INPUT"`), changed},
		{"an input given twice", twoInputs(`"input"`, `"input"`), changed},
		{"a kind not known", sealed(edited(func(f *callsFile) { f.Calls[10].Kind = "door" })), question},
		{"a question not known", sealed(edited(func(f *callsFile) { f.Calls[10].Asks = "both" })), question},
		{"a reason not known", sealed(edited(func(f *callsFile) { f.NotAsked[0].Why = "x" })), "policy 1 of those AWS is not asked about is given a reason this version does not know"},
	}
	for _, c := range cases {
		r, err := Score(c.raw, nil)
		if err == nil || err.Error() != c.want || r.Outcomes != nil {
			t.Errorf("%s: %v and %d outcomes, not %q and none", c.name, err, len(r.Outcomes), c.want)
		}
	}
	if _, err := Score(encode(whole), nil); err != nil {
		t.Errorf("the whole file, laid out on one line: %v", err)
	}
}

// TestAQuestionAboutReachIsReadAndNotCompared: the format holds a question
// about reach today, as a call of its own kind, operation and request. It
// is counted as not compared whatever AWS replied, beside trust policies
// scored as ever, one of the same name among them; and changed after it was
// written, it is refused as any other call is.
func TestAQuestionAboutReachIsReadAndNotCompared(t *testing.T) {
	_, file := written(t, trusts(1)...)
	reach := call{Kind: kindReach, Asks: "s3:GetObject", Policy: "000.json", Operation: "iam:SimulateCustomPolicy",
		Input: json.RawMessage(`{"PolicyInputList":["{}"],"ActionNames":["s3:GetObject"]}`)}
	reach.ID = reach.digest()
	file.Calls = append(file.Calls, reach)
	r := scored(t, sealed(file), repliesTo(t, file.Calls, rightly(func(call) string { return pass })))
	want := []Outcome{{"000.json", NotCompared, whyReach}, {"000.json", Same, ""}}
	if !slices.Equal(r.Outcomes, want) || !r.Proven() {
		t.Errorf("%+v, proven %t; want %+v", r.Outcomes, r.Proven(), want)
	}
	alone := scored(t, sealed(callsFile{Format: callsFormat, Calls: append(controls(), reach)}), repliesTo(t, append(controls(), reach), rightly(func(call) string { return pass })))
	if alone.Proven() || alone.Compared() != 0 {
		t.Errorf("a run of reach alone: %d compared, proven %t", alone.Compared(), alone.Proven())
	}
	file.Calls[len(file.Calls)-1].Operation = "iam:SimulatePrincipalPolicy"
	if _, err := Score(encode(file), nil); err == nil {
		t.Error("a question about reach changed after it was written is scored")
	}
}

// TestNothingPrintedRepeatsAPolicy: the calls file holds the policies, as
// it must. The summary, the score and the refusals hold none of what a
// policy or a reply says: the marker stands in each of a policy's values
// and in every word of a reply.
func TestNothingPrintedRepeatsAPolicy(t *testing.T) {
	const marker = "marker"
	policies := []Policy{
		{"asked.json", []byte(document(`{"Sid":"marker","Effect":"Allow",` + github + `,"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:sub":"marker"}}}`))},
		{"inexact.json", []byte(document(`{"Sid":"marker","Effect":"Allow","Principal":{"AWS":"marker"},"Action":"sts:AssumeRole"}`))},
		{"unread.json", []byte(`{"marker":`)},
		{"organization.json", []byte(document(`{"Effect":"Allow","Principal":{"AWS":"111122223333"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:PrincipalOrgID":"marker"}}}`))},
	}
	calls, file := written(t, policies...)
	if !strings.Contains(string(calls.File), marker) || len(file.NotAsked) != 3 {
		t.Fatalf("the file does not hold the policy it asks about, or asks about more: %+v", file.NotAsked)
	}
	printed := calls.Summary()
	for _, line := range []string{`"reply":{"result":"marker"}`, `"error":"marker"`, `"reply":{"result":"FAIL","message":"marker"}`} {
		for _, c := range file.Calls {
			r, err := Score(calls.File, []byte(`{"id":"`+c.ID+`",`+line+`}`))
			if err != nil {
				t.Fatal(err)
			}
			printed += r.Text()
		}
	}
	for _, replies := range []string{"marker", `{"id":"marker"}`} {
		_, err := Score(calls.File, []byte(replies))
		printed += err.Error()
	}
	_, err := Score([]byte(`{"marker":"marker"}`), nil)
	if printed += err.Error(); strings.Contains(printed, marker) {
		t.Errorf("a policy's or a reply's words are repeated:\n%s", printed)
	}
}

// run is which reply each call of testdata/oracle/run got: the unsafe
// question's and the over-report question's.
var run = map[string][2]string{
	"01-provider.json":                   {pass, pass},
	"02-account.json":                    {pass, fail},
	"03-service.json":                    {fail, ""},
	"04-role.json":                       {pass, "refused"},
	"05-provider-less-a-repository.json": {"", pass},
	"06-nobody.json":                     {pass, pass},
}

// TestTheRunIsScoredAsItsRationaleSays: the run under testdata, its calls
// written from its policies, its replies put together from the ones written
// by hand, and its score, byte for byte. testdata/oracle/run.rationale.md
// says why each policy is counted where it is.
func TestTheRunIsScoredAsItsRationaleSays(t *testing.T) {
	const at = testdata + "oracle/run/"
	calls, file := written(t, directory(t, at+"policies")...)
	replies := repliesTo(t, file.Calls, rightly(func(c call) string {
		if c.Asks == asksUnsafe {
			return run[c.Policy][0]
		}
		return run[c.Policy][1]
	}))
	r := scored(t, calls.File, replies)
	if r.Proven() {
		t.Error("a run with an unsafe answer is proven")
	}
	for name, got := range map[string][]byte{"calls.json": calls.File, "replies.jsonl": replies, "score.txt": []byte(r.Text())} {
		if *update {
			if err := os.WriteFile(at+name, got, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(at + name)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(want) {
			t.Errorf("%s is not the file under testdata; got\n%s", name, got)
		}
	}
}

package oracle

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// A call to a custom policy check costs $0.002: "$0.0020*1000 API calls =
// $2 per month" (pricePage, read on priceRead). The page's own table of
// prices is by Region and its examples name none, so whether every Region
// costs the same is not known, nor whether a call AWS refuses is charged.
const (
	thousandthsACall = 2
	pricePage        = "https://aws.amazon.com/iam/access-analyzer/pricing/"
	priceRead        = "21 Dec 2026"
)

// Cost is what the calls cost, in dollars, each made once.
func (c Calls) Cost() string { return dollars(c.Count * thousandthsACall) }

// dollars is a number of thousandths of a dollar, to the cent where that
// is all of it.
func dollars(thousandths int) string {
	return strings.TrimSuffix(fmt.Sprintf("$%d.%03d", thousandths/1000, thousandths%1000), "0")
}

// Summary is what a person reads before any call is made: how many calls
// the file holds and what they cost, and then which policies AWS is not
// asked about and why.
func (c Calls) Summary() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d calls to IAM Access Analyzer, about %s if each is made once, at %s a call (%s, read %s)\n", c.Count, c.Cost(), dollars(thousandthsACall), pricePage, priceRead)
	fmt.Fprintf(&b, "%d policies: %d asked about, %d not\n", c.Policies, c.Asked, len(c.notAsked))
	var left []Outcome
	for _, n := range c.notAsked {
		left = append(left, Outcome{Policy: n.Policy, Why: reasons[n.Why]})
	}
	byReason(&b, left)
	return b.String()
}

// Text is the score as a person reads it: the three counts, with the name
// of every policy in each, whether AWS answered as it must where the answer
// is certain, with each call it did not answer so and why, and last what the
// run proves and, where a reply shows that AWS was asked, what it was not
// asked. It holds names, counts and this package's own words, and nothing of a
// policy or of AWS's replies.
func (r Result) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d answers of the engine: %d compared, %d not\n", len(r.Outcomes), r.Compared(), r.Count(NotCompared))
	for _, counted := range []struct {
		verdict Verdict
		means   string
	}{
		{Unsafe, "AWS found access the engine's answer does not show, or could not rule it out"},
		{OverReport, "the engine's answer shows access AWS did not find, or could not settle"},
	} {
		fmt.Fprintf(&b, "%s: %d (%s)\n", counted.verdict, r.Count(counted.verdict), counted.means)
		for _, o := range r.Outcomes {
			if o.Verdict == counted.verdict {
				fmt.Fprintf(&b, "  %s\n", strconv.QuoteToASCII(o.Policy))
			}
		}
	}
	fmt.Fprintf(&b, "%s: %d (never a pass)\n", NotCompared, r.Count(NotCompared))
	byReason(&b, slices.DeleteFunc(slices.Clone(r.Outcomes), func(o Outcome) bool { return o.Verdict != NotCompared }))
	fmt.Fprintf(&b, "calls whose answer is certain: %d of %d answered so\n", r.ControlsRight, r.Controls)
	byReason(&b, r.ControlsWrong)
	switch {
	case !r.controlled():
		b.WriteString("This run proves nothing: AWS did not answer every call whose answer is certain as it must.")
	case r.Compared() == 0:
		b.WriteString("This run compared nothing, so it proves nothing.")
	case r.Count(Unsafe) > 0:
		fmt.Fprintf(&b, "This run fails: %d of the %d answers compared may show fewer than AWS lets in.", r.Count(Unsafe), r.Compared())
	case r.Unanswered > 0:
		fmt.Fprintf(&b, "This run is not finished: AWS has not answered both questions about %d of the policies it was asked about.", r.Unanswered)
	default:
		fmt.Fprintf(&b, "This run passes: AWS found nobody that any of the %d answers compared leaves out; %d more were not compared.", r.Compared(), r.Count(NotCompared))
	}
	if r.Answered {
		b.WriteString(" AWS was asked only which identities each policy lets in, not whose they are.")
	}
	b.WriteByte('\n')
	return b.String()
}

// byReason writes, for each reason in order, how many policies it holds
// and their names.
func byReason(b *strings.Builder, outcomes []Outcome) {
	var whys []string
	for _, o := range outcomes {
		whys = append(whys, o.Why)
	}
	slices.Sort(whys)
	for _, why := range slices.Compact(whys) {
		var names []string
		for _, o := range outcomes {
			if o.Why == why {
				names = append(names, "    "+strconv.QuoteToASCII(o.Policy)+"\n")
			}
		}
		fmt.Fprintf(b, "  %d: %s\n%s", len(names), why, strings.Join(names, ""))
	}
}

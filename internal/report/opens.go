//go:build !tinygo

package report

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	plans "github.com/CloudArq-net/cloudarq/internal/parse/terraform"
	"github.com/CloudArq-net/cloudarq/internal/ring"
)

// PlanCheck is what a Terraform plan does to who gets in, for the command to
// print and to exit by: each role's trust now held against what it will be
// (compareTrust). A reader reviewing the change reads the first line and
// the first door; the rest is what each answer rests on.
type PlanCheck struct {
	// Opens is whether a door opens that counts, and CannotTell whether of
	// something in the plan it can't be told.
	Opens, CannotTell bool

	headline string
	doors    []planDoor
	more     int // the doors that stay open past maxStill
	footer   []string
}

// planDoor is one door the check names, and what it says of it.
type planDoor struct {
	answer, address string
	lines           []string
}

// The answers a door is named with. A door that opens nothing is counted and
// not named; one that passes and is worth a look all the same is named.
const (
	doorOpens      = "opens"
	doorCannotTell = "can't tell"
	doorPasses     = "passes"
	// doorStill names a role again, whatever else is said of it: the change
	// doesn't open it, and it is no less open for that.
	doorStill = "still open"
)

const (
	getsInNow  = "A caller that gets in now:"
	getsInLess = "A caller that no longer gets in:"
	itsHidden  = "Terraform marks this policy as sensitive, so who gets in is not printed."
	// asksNone is why it can't be told of a whole account that becomes one
	// role or user of it (asWhole).
	asksNone = "It trusted a whole account and now trusts less of it. A role or user of the role's own account that is named by itself gets in without a permission of its own; through the whole account it needs one. Whether this one had it isn't in the plan."
	// maxWays bounds the ways in printed of one door.
	maxWays = 10
	// maxStill bounds the doors named that were open before and stay open.
	maxStill = 10
)

// CheckPlan checks the plan's changes. owners are the owners declared, one a
// line, as AnswerFor takes them, and at the ring whose new ways in count: it
// and every ring beyond. It returns an error for owners past their bounds
// alone.
func CheckPlan(changes plans.Changes, owners []byte, at ring.Place) (PlanCheck, error) {
	if over := ring.ReadDeclarations(string(owners)).Overrun; over != nil {
		return PlanCheck{}, errors.New(overrunWords(*over))
	}
	var out PlanCheck
	opened, compared, passing := 0, 0, false
	name := func(answer, address string, lines ...string) {
		out.CannotTell = out.CannotTell || answer == doorCannotTell
		out.doors = append(out.doors, planDoor{answer, address, lines})
	}
	if changes.Errored {
		name(doorCannotTell, "the plan", "Terraform errored while it made this plan, so it doesn't hold every change.")
	} else if changes.Incomplete {
		name(doorCannotTell, "the plan", "Terraform says that this plan is not complete, as a plan with -target is, so it doesn't hold every change.")
	}
	for _, r := range changes.Others {
		name(doorCannotTell, r.Address, r.Type+" is not compared yet.")
	}
	var still []planDoor
	trusted := map[string]bool{} // the providers the plan makes that a role in it trusts, by address
	for _, r := range changes.Roles {
		answer, lines, open, read := checkRole(r, owners, at, changes.Providers, trusted)
		if len(open) > 0 {
			still = append(still, planDoor{doorStill, r.Address, open})
		}
		if read {
			compared++
		}
		if answer == doorOpens {
			opened++
		}
		passing = passing || answer == doorPasses && !r.Forgotten
		if r.Was != "" {
			if answer == "" {
				answer = doorPasses
			}
			lines = append(lines, "It is replaced, and its name changes from "+r.Was+" to "+r.Becomes+".")
		}
		if answer != "" {
			name(answer, r.Address, lines...)
		}
	}
	for _, p := range changes.Providers {
		unsaid := "The plan doesn't say its " + p.MakesUnread + ", so which roles trust it isn't known."
		switch {
		case p.New && p.MakesUnread != "":
			name(doorCannotTell, p.Address, "A new identity provider. "+unsaid)
		case p.Deleted:
			name(doorPasses, p.Address, "This identity provider is deleted. That lets nobody in.")
		case p.MakesUnread != "":
			name(doorCannotTell, p.Address, unsaid)
		// AWS keeps a role's policy when the provider it trusts is deleted, so a
		// role may trust one that isn't there yet, or not under this name.
		case (p.New || p.Renamed) && trusted[p.Address]:
			name(doorCannotTell, p.Address, "A new identity provider. A role in this plan trusts it, and roles outside it may too.")
		case p.New || p.Renamed:
			name(doorCannotTell, p.Address, "A new identity provider. Roles outside this plan may trust it already.")
		case p.Thumbprints:
			name(doorCannotTell, p.Address, "Only the thumbprints of this identity provider change. Roles outside this plan may trust it.")
		default:
			name(doorCannotTell, p.Address, "What this identity provider vouches for changes. Roles outside this plan may trust it.")
		}
	}
	slices.SortStableFunc(out.doors, func(a, b planDoor) int {
		if first := func(d planDoor) bool { return d.address == "the plan" }; first(a) != first(b) {
			if first(a) {
				return -1
			}
			return 1
		}
		return strings.Compare(a.address, b.address)
	})
	out.Opens = opened > 0
	out.headline = planHeadline(opened, out.CannotTell, passing, at)
	switch n := len(still); {
	case n == 1:
		out.headline += " 1 role was open before it and stays open."
	case n > 1:
		out.headline += fmt.Sprintf(" %d roles were open before it and stay open.", n)
	}
	// Roles come by address, so these do, after what the change does.
	named := min(len(still), maxStill)
	out.doors, out.more = append(out.doors, still[:named]...), len(still)-named
	out.footer = []string{
		rolesWords(compared, len(changes.Roles)) + " " + counted(changes.Resources, "resource") + " looked at.",
		"This reads who gets in, not what a role may do once somebody is in.",
	}
	return out, nil
}

// planHeadline is the first line. passing is whether somebody newly gets in
// whom at doesn't count.
func planHeadline(opened int, cannotTell, passing bool, at ring.Place) string {
	to := map[ring.Place]string{
		ring.Anyone:   " to anyone at all",
		ring.Platform: " to a whole platform or beyond",
		ring.Outsider: " to an outsider or beyond",
	}[at]
	switch {
	case opened > 0:
		return "This change opens " + counted(opened, "door") + to + "."
	case cannotTell:
		return "No new door" + to + " was found, but not everything in this plan could be checked."
	case passing:
		return "Nothing new fails this check. Who newly gets in is named below."
	}
	return "This change opens no new door" + to + "."
}

func rolesWords(compared, all int) string {
	switch {
	case all == 0:
		return "0 roles in this plan."
	case compared < all:
		return fmt.Sprintf("%d of %s compared.", compared, counted(all, "role"))
	}
	return counted(all, "role") + " compared."
}

// checkRole is what the check says of one role once each provider the plan
// makes is there: a role may trust one by now, and let nobody in by it until
// then. The providers it trusts are marked in trusted. open says who gets in
// before the change and after it, where that is anyone or a platform.
func checkRole(r plans.RoleChange, owners []byte, at ring.Place, providers []plans.ProviderChange, trusted map[string]bool) (answer string, lines, open []string, read bool) {
	c, answer, lines, read := comparedRole(r, owners, at, providers)
	for _, s := range c.still {
		if !c.to.trustsOneOf(s.grant, providers) && !slices.Contains(open, s.who) {
			open = append(open, s.who)
		}
	}
	if len(open) > 0 && (r.Before.Sensitive || r.After.Sensitive) {
		open = []string{itsHidden}
	}
	for _, p := range providers {
		trusts, counts := false, false
		if p.Makes == "" {
			continue
		}
		if c.to != nil {
			for i, g := range c.to.read.grants {
				if c.to.trusts(i, p.Makes) {
					trusts = true
					for term := range g.Admits.Terms() {
						counts = counts || c.to.wayAt(i, term, at).counts
					}
				}
			}
		} else if read && strings.Contains(foldASCII(r.After.Policy), foldASCII(p.Makes)) {
			// It stays as AWS holds it, and isn't read here.
			answer, lines = doorCannotTell, append(lines, "Its trust policy can't be read here, and it names "+p.Address+", which this plan makes.")
		}
		trusted[p.Address] = trusted[p.Address] || trusts
		if !trusts || r.Before.None || answer == doorOpens {
			continue // a role that isn't there yet was compared with nobody
		}
		lines = append(lines, "It trusts "+p.Address+", which this plan makes. If that provider isn't there now, making it opens this role to whoever its policy lets in.")
		if counts {
			answer = doorCannotTell
		} else if answer == "" {
			answer = doorPasses
		}
	}
	return answer, lines, open, read
}

// comparedRole is what the check says of one role by its policy alone, ""
// where it opens nothing and there is nothing to name, and whether its two
// sides were read.
func comparedRole(r plans.RoleChange, owners []byte, at ring.Place, providers []plans.ProviderChange) (c comparison, answer string, lines []string, read bool) {
	if r.After.None {
		return c, "", nil, true
	}
	if r.After.Unread != "" && !r.Forgotten {
		lines := []string{r.After.Unread}
		if len(r.After.WaitsFor) > 0 {
			lines = append(lines, "It waits for "+namesInOne(r.After.WaitsFor)+".")
		}
		return c, doorCannotTell, lines, false
	}
	var before []byte
	if !r.Before.None {
		before = []byte(r.Before.Policy)
	}
	hidden := r.Before.Sensitive || r.After.Sensitive
	c = compareTrust(before, []byte(r.After.Policy), owners, r.Account, at)
	switch {
	case r.Forgotten:
		return c, doorPasses, []string{"Terraform forgets it and doesn't delete it: it stays as it is."}, true
	case c.unread == afterUnread:
		return c, doorCannotTell, []string{"Its new trust policy can't be read here, or AWS wouldn't accept it."}, false
	case c.unread == beforeUnread || !r.Before.None && r.Before.Unread != "":
		lines := []string{"What the role trusts now can't be read, so who is new isn't known. After the change:"}
		return c, doorCannotTell, append(lines, waysWords(c.ways, hidden)...), false
	}
	var found, maybe, others []newWay
	unsure, alone := false, true
	for _, w := range c.ways {
		switch {
		case w.caller != nil && w.maybe:
			maybe = append(maybe, w)
		case w.caller != nil && w.counts:
			found = append(found, w)
		case w.counts:
			unsure, alone = true, alone && w.alone
		default:
			others = append(others, w)
		}
	}
	switch {
	case len(found) > 0:
		lines = waysWords(slices.Concat(found, maybe, others), hidden)
		if before != nil && !hidden {
			if less := compareTrust([]byte(r.After.Policy), before, owners, r.Account, at); less.unread == bothRead {
				for _, w := range less.ways {
					if w.caller != nil && !less.to.trustsOneOf(w.grant, providers) {
						lines = append(append(lines, getsInLess), callerLines(*w.caller)...)
						break
					}
				}
			}
		}
		return c, doorOpens, lines, true
	case len(maybe) > 0:
		return c, doorCannotTell, waysWords(append(maybe, others...), hidden), true
	case unsure && alone:
		return c, doorCannotTell, append([]string{asksNone}, waysWords(others, hidden)...), true
	case unsure:
		return c, doorCannotTell, append([]string{"What it trusts changes. Nobody new was found who gets in, but it can't be ruled out."}, waysWords(others, hidden)...), true
	case len(others) > 0:
		return c, doorPasses, waysWords(others, hidden), true
	}
	return c, "", nil, true
}

// waysWords says who comes in by each way, in admits' own sentences, and a
// caller where there is one. Of a policy marked as sensitive it says nothing
// but that.
func waysWords(ways []newWay, hidden bool) []string {
	if len(ways) == 0 {
		return nil
	}
	if hidden {
		return []string{itsHidden}
	}
	var out []string
	for i, w := range ways {
		if i == maxWays {
			return append(out, fmt.Sprintf("And %s more.", counted(len(ways)-i, "way in")))
		}
		if w.who != "" && !slices.Contains(out, w.who) {
			out = append(out, w.who)
		}
		if !w.service && !slices.Contains(out, w.set) {
			out = append(out, w.set)
		}
		if w.own != "" {
			out = append(out, "This is the role's own account: --owner aws:"+w.own+" marks it as yours.")
		}
		if w.caller != nil {
			out = append(append(out, getsInNow), callerLines(*w.caller)...)
		}
	}
	return out
}

func callerLines(c newcomer) []string {
	var out []string
	for line := range strings.Lines(c.token) {
		out = append(out, "  "+strings.TrimSuffix(line, "\n"))
	}
	for _, lacked := range c.lacks {
		out = append(out, "It carries no "+lacked+", and the condition on it lets that pass.")
	}
	return out
}

func namesInOne(names []string) string {
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

// Text is the check as the command prints it. Two runs over one plan print
// the same bytes: it names no file, no machine and no time.
func (c PlanCheck) Text() string {
	var b strings.Builder
	line := func(indent, text string) { b.WriteString(indent + withoutControls(text) + "\n") }
	line("", c.headline)
	for _, d := range c.doors {
		b.WriteString("\n")
		line("", d.answer+"  "+d.address)
		for _, l := range d.lines {
			line("  ", l)
		}
	}
	b.WriteString("\n")
	if c.more > 0 {
		b.WriteString(fmt.Sprintf("and %d more\n\n", c.more))
	}
	for _, l := range c.footer {
		line("", l)
	}
	return b.String()
}

package ring

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// madeCaller is a caller of AWS as the tenancy claims tell it: its account,
// the organisation the account is in, "" where it is in none, and its role.
type madeCaller struct{ account, organisation, role string }

func (m madeCaller) claims() map[trust.ClaimKey]string {
	out := map[trust.ClaimKey]string{
		"aws:principalaccount": m.account,
		"aws:principalarn":     "arn:aws:iam::" + m.account + ":role/" + m.role,
	}
	if m.organisation != "" {
		out["aws:principalorgid"] = m.organisation
	}
	return out
}

// letIn is whether an Allow under term takes the caller and none of the
// Denies refuses it, worked out from its claims and nothing the classifier
// reads.
func (m madeCaller) letIn(term eval.Term, denies []Spared) bool {
	claims := m.claims()
	for claim, set := range term {
		if v, carried := claims[claim]; !carried || !set.Contains(v) {
			return false
		}
	}
	return !slices.ContainsFunc(denies, func(d Spared) bool {
		return !slices.ContainsFunc(d.Alternatives, func(s aws.Spare) bool {
			v, carried := claims[s.Claim]
			return carried && s.Values.Contains(v)
		})
	})
}

// TestOnlyWhoGetsInIsNamed: beside the Denies that spare AWS principals, an
// answer names an account or an organisation only where being of it lets a
// caller in: some caller gets in that, of any other account in its
// organisation, or in any other organisation, would not. So an account a
// Deny spares beside the organisation the Allow asks for is not named, nor
// an organisation the Allow does not ask for, nor an account that one of
// two Denies refuses. Every caller that gets in is of an owner named, and
// where none gets in the alternative is one the Denies leave nobody of. Over
// Allows of any AWS principal, of accounts, of roles and of organisations,
// and both beside each other, and one Deny or two that spare by them, each
// held to every made caller. An account is what names a role of it, so
// beside a Deny that spares by roles an organisation all of whose callers
// are of an account named may go unsaid, and two Denies that spare two roles
// of one account leave that account named. Beside an Allow by a pattern of
// accounts, which settles none, an account a Deny spares by another claim may
// be named though the pattern refuses it: it is never the other way, that
// one it lets in is not. Whether the role's account is a known member of the
// organisation moves no name.
func TestOnlyWhoGetsInIsNamed(t *testing.T) {
	const one, two, three = "444455556666", "111122223333", "999988887777"
	const org, other = "o-a1b2c3d4e5", "o-exampleorgid"
	var callers []madeCaller
	for _, account := range []string{one, two, three, "444455550000", "123456789012"} {
		for _, organisation := range []string{org, other, "o-f6g7h8i9j0", ""} {
			for _, role := range []string{"a", "b", "c"} {
				callers = append(callers, madeCaller{account, organisation, role})
			}
		}
	}
	exact := func(values ...string) eval.StringSet {
		set := eval.Exact(values[0])
		for _, v := range values[1:] {
			set = either(set, eval.Exact(v))
		}
		return set
	}
	arn := func(account, role string) string { return "arn:aws:iam::" + account + ":role/" + role }
	accounts := []eval.Term{
		{}, {"aws:principalaccount": exact(one)}, {"aws:principalaccount": exact(one, two)},
		{"aws:principalarn": exact(arn(one, "a"))}, {"aws:principalarn": exact(arn(one, "a"), arn(two, "a"))},
		{"aws:principalaccount": like("4444*")}, {"aws:principalarn": like("arn:aws:iam::4444*:role/a")}, {"aws:principalarn": like("arn:aws:iam::????5555*")},
	}
	organisations := []eval.StringSet{nil, exact(org), exact(org, other)}
	spares := [][]aws.Spare{
		nil,
		{{Claim: "aws:principalaccount", Values: exact(one)}},
		{{Claim: "aws:principalaccount", Values: exact(three)}},
		{{Claim: "aws:principalaccount", Values: exact(one, three)}},
		{{Claim: "aws:principalarn", Values: exact(arn(one, "b"))}},
		{{Claim: "aws:principalarn", Values: exact(arn(one, "b"), arn(two, "a"))}},
		{{Claim: "aws:principalarn", Values: like(arn(one, "*"))}},
	}
	spared := [][]aws.Spare{}
	for _, by := range spares {
		for _, set := range organisations {
			alternatives := slices.Clone(by)
			if set != nil {
				alternatives = append(alternatives, aws.Spare{Claim: "aws:principalorgid", Values: set})
			}
			if alternatives != nil {
				spared = append(spared, alternatives)
			}
		}
	}
	byRole := func(alternatives []aws.Spare) bool {
		return slices.ContainsFunc(alternatives, func(s aws.Spare) bool { return s.Claim == "aws:principalarn" })
	}
	// an Allow by a pattern over accounts names none of its own, so whom it
	// holds out of what a Deny spares is not read
	byPattern := func(allow eval.Term) bool {
		for _, set := range allow {
			if eval.ShapeOf(set).Kind == eval.ShapeGlob {
				return true
			}
		}
		return false
	}
	member, ok := HeldMember(one, org)
	if !ok {
		t.Fatal("the membership is not read")
	}
	ran, wrong, nobody := 0, 0, 0
	check := func(allow eval.Term, denies ...Spared) {
		var in []madeCaller
		for _, m := range callers {
			if m.letIn(allow, denies) {
				in = append(in, m)
			}
		}
		// needed are the owners being of which lets a caller in
		var needed []string
		for _, m := range in {
			for _, o := range [][2]string{{m.account, ""}, {"", m.organisation}} {
				moved := m
				if o[0] != "" {
					moved.account = "123456789012"
				} else {
					moved.organisation = ""
				}
				name := o[0] + o[1]
				if name != "" && !moved.letIn(allow, denies) && !slices.Contains(needed, name) {
					needed = append(needed, name)
				}
			}
		}
		slices.Sort(needed)
		for _, declared := range [][]Declaration{nil, {member}} {
			ran++
			p := Classify(grantOf(aws.AWSPrincipalIssuer, allow), Facts{PrincipalModelled: true, Spared: denies}, declared)
			pop := p.Populations[0]
			var named []string
			for _, o := range pop.Owners {
				named = append(named, o.Value)
			}
			slices.Sort(named)
			if pop.SparesNone {
				nobody++
				named = nil
			}
			// nobody that gets in is left out of the names, whatever they are
			hidden := slices.ContainsFunc(in, func(m madeCaller) bool {
				return !slices.Contains(named, m.account) && !slices.Contains(named, m.organisation)
			})
			untrue := pop.SparesNone != (len(in) == 0) && !byPattern(allow)
			switch roles := len(slices.DeleteFunc(slices.Clone(denies), func(d Spared) bool { return !byRole(d.Alternatives) })); {
			case byPattern(allow):
			case roles == 0:
				untrue = untrue || !slices.Equal(named, needed)
			case roles < 2:
				untrue = untrue || slices.ContainsFunc(named, func(n string) bool { return !slices.Contains(needed, n) })
			default:
				untrue = false
			}
			if hidden || untrue {
				if wrong++; wrong <= 12 {
					var said []string
					for _, d := range denies {
						said = append(said, fmt.Sprint(d.Alternatives))
					}
					t.Errorf("Allow %v beside Denies sparing %s, %d memberships: names %+q, sparing none %v; want %+q, %v", allow, strings.Join(said, " and "), len(declared), named, pop.SparesNone, needed, len(in) == 0)
				}
			}
		}
	}
	for _, a := range accounts {
		for _, o := range organisations {
			allow := eval.Term{}
			for claim, set := range a {
				allow[claim] = set
			}
			if o != nil {
				allow["aws:principalorgid"] = o
			}
			for i, first := range spared {
				check(allow, Spared{Number: 2, Alternatives: first})
				for _, second := range spared[i:] {
					check(allow, Spared{Number: 2, Alternatives: first}, Spared{Number: 3, Alternatives: second})
				}
			}
		}
	}
	if wrong > 0 || nobody == 0 {
		t.Errorf("%d of %d readings are wrong, %d leave nobody", wrong, ran, nobody)
	}
	t.Logf("%d readings, %d leave nobody", ran, nobody)
}

// TestADenyMakesNoNameMoreCertain: a Deny never makes an answer more certain
// than the Allow alone makes it. Where a condition of the Allow was not
// read, or a value of one settles no account, an owner only a Deny's spared
// values name is not let in for certain, since that condition may refuse it;
// nor is it where the Allow holds its callers to owners and names it by none,
// since which accounts an organisation holds is not read; one the Allow
// alone proves keeps what it has, and beside an Allow read whole that holds
// nobody every owner named is certain. Where the Allow alone is in doubt for
// an owner declared as the reader's, so is what the Denies leave of it.
func TestADenyMakesNoNameMoreCertain(t *testing.T) {
	const one, two, three = "444455556666", "111122223333", "999988887777"
	const org, other = "o-a1b2c3d4e5", "o-exampleorgid"
	const account, arn, organisation trust.ClaimKey = "aws:principalaccount", "aws:principalarn", "aws:principalorgid"
	role := func(id string) eval.StringSet { return eval.Exact("arn:aws:iam::" + id + ":role/a") }
	two3 := either(eval.Exact(two), eval.Exact(three))
	allows := []struct {
		term eval.Term
		open bool // a value of it settles no account
	}{
		{eval.Term{}, false}, {eval.Term{account: eval.Exact(one)}, false}, {eval.Term{account: either(eval.Exact(one), two3)}, false},
		{eval.Term{arn: role(one)}, false}, {eval.Term{organisation: eval.Exact(org)}, false},
		{eval.Term{account: like("4444*")}, true}, {eval.Term{arn: like("*:role/a")}, true},
		{eval.Term{account: like("4444*"), organisation: eval.Exact(org)}, true},
	}
	spares := [][]aws.Spare{
		{{Claim: account, Values: eval.Exact(one)}}, {{Claim: account, Values: either(eval.Exact(one), eval.Exact(two))}},
		{{Claim: arn, Values: role(one)}}, {{Claim: organisation, Values: eval.Exact(org)}},
		{{Claim: account, Values: eval.Exact(one)}, {Claim: organisation, Values: either(eval.Exact(org), eval.Exact(other))}},
	}
	certain := func(pop Population) (sure, all []string) {
		for _, o := range pop.Owners {
			all = append(all, o.Value)
			if pop.State == StateExact && !o.Unproven {
				sure = append(sure, o.Value)
			}
		}
		return sure, all
	}
	could, can := 0, 0
	for _, a := range allows {
		for _, unread := range []trust.ClaimKey{"", "aws:multifactorauthpresent", account, arn} {
			g := grantOf(aws.AWSPrincipalIssuer, a.term)
			if unread != "" {
				g.Admits = g.Admits.WithCaveat(eval.Caveat{Claim: unread, Reason: "not read", Source: "test"})
			}
			for _, declared := range [][]Declaration{nil, declare(t, "aws:"+one)} {
				alone := Classify(g, Facts{PrincipalModelled: true}, declared).Populations[0]
				proven, _ := certain(alone)
				for i, first := range spares {
					for _, second := range spares[i:] {
						denies := []Spared{{Number: 2, Alternatives: first}, {Number: 3, Alternatives: second}}
						pop := Classify(g, Facts{PrincipalModelled: true, Spared: denies}, declared).Populations[0]
						if pop.SparesNone {
							continue
						}
						sure, all := certain(pop)
						for _, name := range all {
							want := !a.open && unread == "" && len(a.term) == 0 || slices.Contains(proven, name)
							if want {
								can++
							} else {
								could++
							}
							if got := slices.Contains(sure, name); got != want && (got || declared == nil) {
								t.Errorf("Allow %v, %+q not read, %d declared, beside Denies sparing %v and %v: %s is certain %v, want %v; the Allow alone is %s", a.term, unread, len(declared), first, second, name, got, want, alone)
							}
						}
					}
				}
			}
		}
	}
	if could == 0 || can == 0 {
		t.Errorf("%d names that could and %d that can: want some of each", could, can)
	}
	t.Logf("%d names that could, %d that can", could, can)
}

// TestAnAccountOnlyADenySparesMovesNoAllowOfTheReaders: an Allow held to an
// owner declared as the reader's stays theirs, not known, where an account
// answered not theirs is one only a Deny spares: nothing read says that one
// is let in. One the Allow itself names is let in, and is a named outsider's
// for certain.
func TestAnAccountOnlyADenySparesMovesNoAllowOfTheReaders(t *testing.T) {
	const one, two, three = "444455556666", "111122223333", "999988887777"
	const org = "o-a1b2c3d4e5"
	const account, organisation trust.ClaimKey = "aws:principalaccount", "aws:principalorgid"
	both := either(eval.Exact(one), eval.Exact(three))
	for _, c := range []struct {
		name        string
		allow       eval.Term
		spares      eval.StringSet
		place       Place
		state       State
		notInDenies bool // the account answered is the Allow's own
	}{
		{"the organisation", eval.Term{organisation: eval.Exact(org)}, eval.Exact(one), Yours, StateUnknown, false},
		{"the organisation, beside another account", eval.Term{organisation: eval.Exact(org)}, both, Yours, StateUnknown, false},
		{"the account answered and the organisation", eval.Term{organisation: eval.Exact(org), account: eval.Exact(one)}, eval.Exact(one), Outsider, StateExact, true},
		{"any AWS principal", eval.Term{}, eval.Exact(one), Outsider, StateExact, true},
	} {
		facts := Facts{PrincipalModelled: true, Spared: []Spared{{Number: 2, Alternatives: []aws.Spare{{Claim: account, Values: c.spares}}}}}
		pop := Classify(grantOf(aws.AWSPrincipalIssuer, c.allow), facts, said(t, "aws:"+org+"\nnot:aws:"+one)).Populations[0]
		if pop.Place != c.place || pop.State != c.state {
			t.Errorf("%s: %s, want %s %s", c.name, pop, c.place, c.state)
		}
		for _, o := range pop.Owners {
			if o.Value == one && (!o.NotYours || o.Unproven == c.notInDenies) {
				t.Errorf("%s: %s, not proven %v, want %v", c.name, o, o.Unproven, !c.notInDenies)
			}
		}
	}
}

// TestWhichDeniesRefuseAnAlternativeWhole: an alternative the Denies leave
// nobody of names those that refuse it: each that alone, beside the
// alternative's own constraints, leaves nobody, or, where none does, those
// that do it together, each of which refuses some of its callers. One whose
// value settles no owner is never one of them. Over Allows of any AWS
// principal, of accounts, of organisations, of both and of a role, and each
// three of a set of Denies, each answer held to what the classifier says of
// the Denies named alone.
func TestWhichDeniesRefuseAnAlternativeWhole(t *testing.T) {
	const one, two, three = "444455556666", "111122223333", "999988887777"
	const org, other = "o-a1b2c3d4e5", "o-exampleorgid"
	const account, arn, organisation trust.ClaimKey = "aws:principalaccount", "aws:principalarn", "aws:principalorgid"
	role := func(id string) eval.StringSet { return eval.Exact("arn:aws:iam::" + id + ":role/a") }
	accounts, organisations := either(eval.Exact(one), eval.Exact(two)), either(eval.Exact(org), eval.Exact(other))
	allows := []eval.Term{
		{}, {account: eval.Exact(one)}, {account: accounts}, {organisation: eval.Exact(org)}, {organisation: organisations},
		{account: accounts, organisation: organisations}, {arn: role(one)},
	}
	pattern := []aws.Spare{{Claim: account, Values: like("4*")}}
	spares := [][]aws.Spare{
		{{Claim: account, Values: eval.Exact(one)}}, {{Claim: account, Values: eval.Exact(two)}}, {{Claim: account, Values: accounts}},
		{{Claim: arn, Values: role(three)}}, {{Claim: arn, Values: role(one)}},
		{{Claim: organisation, Values: eval.Exact(org)}}, {{Claim: organisation, Values: eval.Exact(other)}},
		{{Claim: account, Values: eval.Exact(one)}, {Claim: organisation, Values: eval.Exact(other)}},
		pattern,
	}
	alone, together := 0, 0
	for _, allow := range allows {
		nobody := func(denies ...Spared) (Population, bool) {
			pop := Classify(grantOf(aws.AWSPrincipalIssuer, allow), Facts{PrincipalModelled: true, Spared: denies}, nil).Populations[0]
			return pop, pop.SparesNone
		}
		for i := range spares {
			for j := i; j < len(spares); j++ {
				for k := j; k < len(spares); k++ {
					denies := []Spared{{Number: 2, Alternatives: spares[i]}, {Number: 3, Alternatives: spares[j]}, {Number: 4, Alternatives: spares[k]}}
					pop, refused := nobody(denies...)
					var each, named []Spared
					for _, d := range denies {
						if _, refuses := nobody(d); refuses {
							each = append(each, d)
						}
						if slices.Contains(pop.RefusedBy, d.Number) {
							named = append(named, d)
						}
					}
					says := fmt.Sprintf("Allow %v beside Denies sparing %v, %v and %v: refused by %v, together %v", allow, spares[i], spares[j], spares[k], pop.RefusedBy, pop.Together)
					switch {
					case !refused:
						if pop.RefusedBy != nil || pop.Together {
							t.Errorf("%s, though somebody gets in", says)
						}
					case each != nil:
						alone++
						if pop.Together || len(named) != len(each) || len(pop.RefusedBy) != len(each) || !slices.EqualFunc(named, each, func(a, b Spared) bool { return a.Number == b.Number }) {
							t.Errorf("%s, want by each of %v", says, each)
						}
					default:
						together++
						_, without := nobody(named...)
						if !pop.Together || len(named) < 2 || !without || slices.ContainsFunc(named, func(d Spared) bool { return slices.Equal(d.Alternatives, pattern) }) {
							t.Errorf("%s, want several that do it", says)
						}
					}
				}
			}
		}
	}
	if alone == 0 || together == 0 {
		t.Errorf("%d refused by one alone, %d by several: want some of each", alone, together)
	}
	t.Logf("%d refused by one alone, %d by several", alone, together)
}

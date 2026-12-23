package report

import (
	"bytes"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
)

// TestTheDeniesListedSayOnlyWhatWasApplied holds the words said of a
// policy's Denies to what the rings did with each: named by number are the
// ones the rings hold AWS principals to, and of all of them only that the
// rings may be wider than what they leave. So a Deny on a tag, one sparing
// by a pattern that names no account, one refusing an account by name and
// one refusing everybody are never said to be applied as another is; and an
// answer marked again says the same.
func TestTheDeniesListedSayOnlyWhatWasApplied(t *testing.T) {
	const (
		four  = "444455556666"
		one   = "111122223333"
		wider = " in no ring; the rings may be wider than what "
		holds = ", never narrower, and hold AWS principals to the accounts and organisations "
	)
	unless := func(key, values string) string {
		return denyAll(`{"StringNotEquals":{"` + key + `":` + values + `}}`)
	}
	like := denyAll(`{"StringNotLike":{"aws:PrincipalAccount":"4444*"}}`)
	named := `{"Effect":"Deny","Principal":{"AWS":"` + one + `"},"Action":"sts:AssumeRole"}`
	everybody := `{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRole"}`
	account := unless("aws:PrincipalAccount", `"`+four+`"`)
	for _, c := range []struct {
		name string
		doc  []byte
		want string
	}{
		{"one that spares an account", denyLeaves(anyAWSPrincipal, account),
			"Grants 2 and 4 refuse, so they are" + wider + "they leave" + holds + "grant 4 spares."},
		{"beside one on a tag", denyLeaves(anyAWSPrincipal, account, unless("aws:PrincipalTag/team", `"x"`)),
			"Grants 2, 3, 5 and 6 refuse, so they are" + wider + "they leave" + holds + "grant 5 spares."},
		{"after one on a tag", denyLeaves(anyAWSPrincipal, unless("aws:PrincipalTag/team", `"x"`), account),
			"Grants 2, 3, 5 and 6 refuse, so they are" + wider + "they leave" + holds + "grant 5 spares."},
		{"beside one that spares by a pattern", denyLeaves(anyAWSPrincipal, account, like),
			"Grants 2, 3, 5 and 6 refuse, so they are" + wider + "they leave" + holds + "grant 5 spares."},
		{"one that spares by a pattern", denyLeaves(anyAWSPrincipal, like),
			"Grants 2 and 4 refuse, so they are" + wider + "they leave, never narrower."},
		{"one that spares by an account or a pattern", denyLeaves(anyAWSPrincipal, denyAll(`{"StringNotEquals":{"aws:PrincipalAccount":"`+four+`"},"StringNotLike":{"aws:PrincipalArn":"arn:aws:iam::*:role/deploy"}}`)),
			"Grants 2 and 4 refuse, so they are" + wider + "they leave, never narrower."},
		{"beside one that refuses an account it spares", denyLeaves(anyAWSPrincipal, unless("aws:PrincipalAccount", `["`+four+`","`+one+`"]`), named),
			"Grants 2, 4 and 5 refuse, so they are" + wider + "they leave" + holds + "grant 5 spares."},
		{"two that spare", denyLeaves(anyAWSPrincipal, account, unless("aws:PrincipalOrgID", `"o-exampleorgid"`)),
			"Grants 2, 3, 5 and 6 refuse, so they are" + wider + "they leave" + holds + "grants 5 and 6 spare."},
		{"one role of the account the Allow names", denyLeaves(allowOf(`"arn:aws:iam::`+four+`:role/a"`), unless("aws:PrincipalArn", `"arn:aws:iam::`+four+`:role/b"`)),
			"Grants 1 and 3 refuse, so they are" + wider + "they leave" + holds + "grant 3 spares."},
		{"one that refuses everybody", denyLeaves(anyAWSPrincipal, everybody),
			"Grants 2 and 4 refuse, so they are" + wider + "they leave, never narrower."},
		{"one that refuses an account", denyLeaves(anyAWSPrincipal, named),
			"Grant 3 refuses, so it is" + wider + "it leaves, never narrower."},
		{"no AWS principal let in", denyLeaves(`{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}`, account),
			"Grants 1 and 3 refuse, so they are" + wider + "they leave, never narrower."},
	} {
		kept := AdmitsFor(c.doc, nil)
		a := answerOf(t, kept)
		if a.Refused == nil {
			t.Fatalf("%s: no Deny is listed", c.name)
		}
		if a.Refused.Sentence != c.want {
			t.Errorf("%s:\n got %+q\nwant %+q", c.name, a.Refused.Sentence, c.want)
		}
		var spans strings.Builder
		for _, s := range a.Refused.Spans {
			spans.WriteString(s.Text)
		}
		if spans.String() != a.Refused.Sentence {
			t.Errorf("%s: the spans say %+q, the sentence %+q", c.name, spans.String(), a.Refused.Sentence)
		}
		for _, declared := range []string{"", "aws:" + four} {
			if got, want := remarkNow(kept, declared), asPlacedAgain(AdmitsFor(c.doc, []byte(declared))); !bytes.Equal(got, want) {
				at := firstDifference(got, want)
				t.Errorf("%s: marked again with %+q\n...%s...\nread with it\n...%s...", c.name, declared, around(got, at), around(want, at))
			}
		}
	}
}

// A grant the Denies of its policy leave nobody of names the ones that
// refuse it: those that refuse every request of it by themselves, or, where
// none does, those that do it together. One whose pattern may
// spare a caller the grant lets in, and names no account, is never named, nor
// one that spares everybody the grant lets in.
// An answer marked again names the same.
func TestOnlyADenyThatRefusesIsSaidToRefuse(t *testing.T) {
	const org, second = "o-a1b2c3d4e5", "o-f6g7h8i9j0"
	const (
		says = " every request this grant admits: an explicit Deny overrides an Allow, so nobody gets in through it."
		lone = " is refused whole by a Deny of this policy, so it is in no ring."
		both = " is refused whole by Denies of this policy, so it is in no ring."
	)
	ofOne := allowOf(`"` + one + `"`)
	accounts := func(a ...string) string { return sparesOnly(a, nil, nil) }
	organisation := func(id string) string { return sparesOnly(nil, nil, []string{id}) }
	under := func(key, values string) string {
		return allowUnder(`{"StringEquals":{"` + key + `":[` + values + `]}}`)
	}
	like := denyAll(`{"StringNotLike":{"aws:PrincipalAccount":"4*"}}`)
	for _, c := range []struct {
		name     string
		policy   []byte
		by, list string
	}{
		{"an account beside a pattern that matches it", denyLeaves(ofOne, accounts(two), like), "Grant 4 refuses", lone},
		{"the pattern first", denyLeaves(ofOne, like, accounts(two)), "Grant 4 refuses", lone},
		{"beside one that spares it", denyLeaves(ofOne, accounts(two), accounts(one, three)), "Grant 4 refuses", lone},
		{"two that refuse it each", denyLeaves(ofOne, accounts(two), accounts(one), sparesOnly(nil, []string{"arn:aws:iam::" + three + ":role/x"}, nil)), "Grants 5 and 7 refuse", lone},
		{"two accounts of any", denyLeaves(anyAWSPrincipal, accounts(one), accounts(two)), "Grants 5 and 6 together refuse", both},
		{"beside a pattern that matches one", denyLeaves(anyAWSPrincipal, accounts(one), like, accounts(two)), "Grants 6 and 7 together refuse", both},
		{"two organisations beside an account", denyLeaves(ofOne, organisation(org), organisation(second)), "Grants 4 and 5 together refuse", both},
		{"two accounts beside an organisation", denyLeaves(under("aws:PrincipalOrgID", `"`+org+`"`), accounts(one), accounts(two)), "Grants 5 and 6 together refuse", both},
		{"beside one that spares both the Allow asks for", denyLeaves(under("aws:PrincipalAccount", `"`+one+`","`+two+`"`), accounts(one), accounts(one, two, three), accounts(two)), "Grants 6 and 8 together refuse", both},
	} {
		kept := AdmitsFor(c.policy, nil)
		a := answerOf(t, kept)
		for _, g := range a.Grants {
			// the grants are in an order of their own, so the pattern's is
			// told by the condition it says is not read
			if strings.Contains(strings.Join(g.Unread, " "), "stringnotlike") && slices.ContainsFunc(a.Grants, func(of Grant) bool {
				return strings.Contains(of.Sentence, " every request") && strings.Contains(of.Sentence, " "+strconv.Itoa(g.Number)+" ")
			}) {
				t.Errorf("%s: grant %d, whose pattern names no account, is said to refuse", c.name, g.Number)
			}
			if g.Issuer == string(aws.AWSPrincipalIssuer) && g.Effect == "Allow" && g.Sentence != c.by+says {
				t.Errorf("%s:\n got %q\nwant %q", c.name, g.Sentence, c.by+says)
			}
		}
		if a.Nobody == nil || !strings.HasSuffix(a.Nobody.Sentence, c.list) {
			t.Errorf("%s: nobody is %+v, want one saying %q", c.name, a.Nobody, c.list)
		}
		if got, want := remarkNow(kept, ""), asPlacedAgain(kept); !bytes.Equal(got, want) {
			at := firstDifference(got, want)
			t.Errorf("%s: marked again\n...%s...\nread\n...%s...", c.name, around(got, at), around(want, at))
		}
	}
	// without the Deny that refuses it, the account beside the pattern gets in
	leavesNamed(t, answerOf(t, AdmitsFor(denyLeaves(ofOne, like), nil)), "aws:"+one)
}

// An answer does not say of one Deny both that it holds the callers to those
// it spares and that it is not applied, or that whom it spares is not read:
// it is not subtracted, and whom it spares, as by a pattern over the
// account, is not one account or organisation. A Deny the rings read nothing
// of is not applied, as before.
func TestADenyThatSparesByAPatternIsSaidOneWay(t *testing.T) {
	const why = "This statement admits nobody through an AWS principal: this Deny statement could not be fully evaluated, so it is not "
	for _, c := range []struct{ name, deny, denied, who string }{
		{"a pattern that names no account", denyAll(`{"StringNotLike":{"aws:PrincipalAccount":"4444*"}}`), why + "subtracted; the admitted set is an upper bound.",
			"Anyone on AWS could assume this role; a Deny of this policy may refuse every caller but a few, and whom it spares is not read as one account or organisation."},
		{"a tag", denyAll(`{"StringNotEquals":{"aws:PrincipalTag/team":"x"}}`), why + "applied; the admitted set is an upper bound.",
			"Anyone on AWS could assume this role; a Deny of this policy may refuse every caller but a few, and whom it spares is not read as one account or organisation."},
	} {
		kept := AdmitsFor(denyLeaves(anyAWSPrincipal, c.deny), nil)
		denied, who := "", ""
		for _, g := range answerOf(t, kept).Grants {
			if g.Issuer != string(aws.AWSPrincipalIssuer) {
				continue
			}
			if g.Effect == "Deny" {
				denied = g.Sentence
				continue
			}
			who = g.Populations[0].Way.Who.Sentence
		}
		if denied != c.denied || who != c.who {
			t.Errorf("%s:\n got %q\n and %q\nwant %q\n and %q", c.name, denied, who, c.denied, c.who)
		}
		if got, want := remarkNow(kept, ""), asPlacedAgain(kept); !bytes.Equal(got, want) {
			t.Errorf("%s: marked again it is another answer", c.name)
		}
	}
}

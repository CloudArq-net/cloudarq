package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/ring"
)

// nearly are Denies beside an Allow of any AWS principal, and whether the
// door is open to anyone on AWS for certain: it is where every Deny not
// read exactly is known to leave nearly every caller, and where one may
// refuse nearly every caller it is not known.
var nearly = []struct {
	name   string
	denies []string
	anyone bool
}{
	{"a call without TLS", []string{denyAll(`{"Bool":{"aws:SecureTransport":"false"}}`)}, true},
	{"a call without TLS, its value without quotes", []string{denyAll(`{"Bool":{"aws:SecureTransport":false}}`)}, true},
	{"a call without TLS, or one that does not say", []string{denyAll(`{"BoolIfExists":{"aws:SecureTransport":"false"}}`)}, true},
	{"one value of a tag", []string{denyAll(`{"StringEquals":{"aws:PrincipalTag/team":"x"}}`)}, true},
	{"values of a tag, in any casing", []string{denyAll(`{"StringEqualsIgnoreCase":{"aws:PrincipalTag/team":["x","y"]}}`)}, true},
	{"no account", []string{denyAll(`{"StringNotLike":{"aws:PrincipalAccount":"*"}}`)}, true},
	{"no account, by its length", []string{denyAll(`{"StringNotLike":{"aws:PrincipalAccount":"????????????"}}`)}, true},
	{"no account, or another organisation", []string{denyAll(`{"StringNotLike":{"aws:PrincipalAccount":"*"},"StringNotEquals":{"aws:PrincipalOrgID":"o-a1b2c3d4e5"}}`)}, true},
	{"a call without TLS and without MFA", []string{denyAll(`{"Bool":{"aws:SecureTransport":"false"},"BoolIfExists":{"aws:MultiFactorAuthPresent":"false"}}`)}, true},
	{"a call without TLS from every account but one", []string{denyAll(`{"Bool":{"aws:SecureTransport":"false"},"StringNotEquals":{"aws:PrincipalAccount":"` + one + `"}}`)}, true},
	{"a call without TLS, a tag and an account, one Deny each", []string{denyAll(`{"Bool":{"aws:SecureTransport":"false"}}`), denyAll(`{"StringEquals":{"aws:PrincipalTag/team":"x"}}`), denyAll(`{"StringEquals":{"aws:PrincipalAccount":"` + two + `"}}`)}, true},
	{"one account's ARNs, field by field", []string{denyAll(`{"ArnLike":{"aws:PrincipalArn":"arn:aws:iam::` + one + `:*"}}`)}, true},
	{"one account's ARNs in any partition, field by field", []string{denyAll(`{"ArnLike":{"aws:PrincipalArn":"arn:*:iam::` + one + `:role/*"}}`)}, true},
	{"roles of two accounts, as ARNs", []string{denyAll(`{"ArnEquals":{"aws:PrincipalArn":["arn:aws:iam::` + one + `:role/a","arn:aws:iam::` + two + `:role/a"]}}`)}, true},
	{"one account, in any casing", []string{denyAll(`{"StringEqualsIgnoreCase":{"aws:PrincipalAccount":"` + one + `"}}`)}, true},
	{"one organisation, in any casing", []string{denyAll(`{"StringEqualsIgnoreCase":{"aws:PrincipalOrgID":"o-a1b2c3d4e5"}}`)}, true},

	{"every account's ARNs, field by field", []string{denyAll(`{"ArnLike":{"aws:PrincipalArn":"arn:aws:iam::*:*"}}`)}, false},
	{"one account's ARNs and every account's, field by field", []string{denyAll(`{"ArnLike":{"aws:PrincipalArn":["arn:aws:iam::` + one + `:*","arn:aws:iam::*:role/*"]}}`)}, false},
	{"accounts by a pattern, field by field", []string{denyAll(`{"ArnLike":{"aws:PrincipalArn":"arn:aws:iam::9*:*"}}`)}, false},
	{"every ARN but one account's, field by field", []string{denyAll(`{"ArnNotLike":{"aws:PrincipalArn":"arn:aws:iam::*:role/x"}}`)}, false},
	{"no ARN at all, field by field", []string{denyAll(`{"ArnLike":{"aws:PrincipalArn":[]}}`)}, false},
	{"an ARN of one account under every value of a set", []string{denyAll(`{"ForAllValues:ArnLike":{"aws:PrincipalArn":"arn:aws:iam::` + one + `:*"}}`)}, false},
	{"an ARN of one account or no ARN", []string{denyAll(`{"ArnLikeIfExists":{"aws:PrincipalArn":"arn:aws:iam::` + one + `:*"}}`)}, false},
	{"the ARN of what called, field by field", []string{denyAll(`{"ArnLike":{"aws:SourceArn":"arn:aws:iam::` + one + `:*"}}`)}, false},
	{"a call over TLS", []string{denyAll(`{"Bool":{"aws:SecureTransport":"true"}}`)}, false},
	{"a call over TLS or not", []string{denyAll(`{"Bool":{"aws:SecureTransport":["false","true"]}}`)}, false},
	{"TLS under every value of a set", []string{denyAll(`{"ForAllValues:Bool":{"aws:SecureTransport":"false"}}`)}, false},
	{"whether TLS is said", []string{denyAll(`{"Null":{"aws:SecureTransport":"false"}}`)}, false},
	{"a call no AWS service makes", []string{denyAll(`{"Bool":{"aws:PrincipalIsAWSService":"false"}}`)}, false},
	{"a call without MFA", []string{denyAll(`{"Bool":{"aws:MultiFactorAuthPresent":"false"}}`)}, false},
	{"a call after a date", []string{denyAll(`{"DateGreaterThan":{"aws:CurrentTime":"2020-01-01T00:00:00Z"}}`)}, false},
	{"a tag or no tag", []string{denyAll(`{"StringEqualsIfExists":{"aws:PrincipalTag/team":"x"}}`)}, false},
	{"no tag", []string{denyAll(`{"Null":{"aws:PrincipalTag/team":"true"}}`)}, false},
	{"every tag but one value", []string{denyAll(`{"StringNotEquals":{"aws:PrincipalTag/team":"x"}}`)}, false},
	{"a tag under every value of a set", []string{denyAll(`{"ForAllValues:StringEquals":{"aws:PrincipalTag/team":"x"}}`)}, false},
	{"a tag under any value of a set", []string{denyAll(`{"ForAnyValue:StringEquals":{"aws:PrincipalTag/team":"x"}}`)}, false},
	{"a tag by a pattern", []string{denyAll(`{"StringLike":{"aws:PrincipalTag/team":"*"}}`)}, false},
	{"a tag of a wildcard", []string{denyAll(`{"StringEquals":{"aws:PrincipalTag/team":["x","*"]}}`)}, false},
	{"a tag equal to a policy variable", []string{denyAll(`{"StringEquals":{"aws:PrincipalTag/team":"${aws:PrincipalTag/team}"}}`)}, false},
	{"a tag of no value", []string{denyAll(`{"StringEquals":{"aws:PrincipalTag/team":[]}}`)}, false},
	{"a tag that is empty", []string{denyAll(`{"StringEquals":{"aws:PrincipalTag/team":""}}`)}, false},
	{"a tag of the session asked for", []string{denyAll(`{"StringEquals":{"aws:RequestTag/team":"x"}}`)}, false},
	{"one value of a tag beside callers without it", []string{denyAll(`{"StringEquals":{"aws:PrincipalTag/team":"x"}}`), denyAll(`{"Null":{"aws:PrincipalTag/team":"true"}}`)}, false},
	{"one value of a tag beside every other", []string{denyAll(`{"StringEquals":{"aws:PrincipalTag/team":"x"}}`), denyAll(`{"StringNotEquals":{"aws:PrincipalTag/team":"x"}}`)}, false},
	{"a call without TLS beside every account", []string{denyAll(`{"Bool":{"aws:SecureTransport":"false"}}`), denyAll(`{"StringLike":{"aws:PrincipalAccount":"*"}}`)}, false},
	{"accounts but a tenth", []string{denyAll(`{"StringNotLike":{"aws:PrincipalAccount":"1*"}}`)}, false},
	{"accounts but nine tenths", []string{denyAll(`{"StringNotLike":{"aws:PrincipalAccount":["0*","1*","2*","3*","4*","5*","6*","7*","8*"]}}`)}, false},
	{"the key written twice", []string{denyAll(`{"Bool":{"aws:SecureTransport":"false","aws:SecureTransport":"true"}}`)}, false},
	{"the operator written twice", []string{denyAll(`{"Bool":{"aws:SecureTransport":"false"},"Bool":{"aws:PrincipalIsAWSService":"false"}}`)}, false},
	{"the Condition written twice", []string{`{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRole","Condition":{"Bool":{"aws:SecureTransport":"false"}},"Condition":{"Bool":{"aws:SecureTransport":"true"}}}`}, false},
	{"a member not modelled", []string{`{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRole","Deny":"x","Condition":{"Bool":{"aws:SecureTransport":"false"}}}`}, false},
	{"a NotPrincipal", []string{`{"Effect":"Deny","NotPrincipal":{"AWS":"arn:aws:iam::` + one + `:root"},"Action":"sts:AssumeRole","Condition":{"Bool":{"aws:SecureTransport":"false"}}}`}, false},
	{"a NotAction", []string{`{"Effect":"Deny","Principal":"*","NotAction":"sts:TagSession","Condition":{"Bool":{"aws:SecureTransport":"false"}}}`}, false},
}

// denyFrom is a Deny of the calls whose address is in one of blocks.
func denyFrom(blocks ...string) string {
	return denyAll(`{"IpAddress":{"aws:SourceIp":["` + strings.Join(blocks, `","`) + `"]}}`)
}

// addressesOf is n addresses of 10.0.0.0/8, each with suffix after it.
func addressesOf(n int, suffix string) (out []string) {
	for i := range n {
		out = append(out, fmt.Sprintf("10.0.%d.%d%s", i/256, i%256, suffix))
	}
	return out
}

// reservedEighths are the sixteen /8 blocks whose first number is 240 or
// more, one sixteenth of IPv4, which is reserved and routed nowhere, so that a
// test may write whole /8 blocks without writing anybody's.
func reservedEighths() (out []string) {
	for first := 240; first < 256; first++ {
		out = append(out, fmt.Sprintf("%d.0.0.0/8", first))
	}
	return out
}

// fromAddresses are Denies by the caller's address, as nearly writes them: a
// caller picks the address it calls from, so what a Deny of a few of them
// leaves is anyone, and what one of most of them leaves is not known.
var fromAddresses = []struct {
	name   string
	denies []string
	anyone bool
}{
	{"one address, with its prefix", []string{denyFrom("203.0.113.7/32")}, true},
	{"one address, without a prefix", []string{denyFrom("203.0.113.7")}, true},
	{"a block of 256 addresses", []string{denyFrom("203.0.113.0/24")}, true},
	{"a block written by an address inside it", []string{denyFrom("203.0.113.7/24")}, true},
	{"a thousand addresses", []string{denyFrom(addressesOf(1000, "/32")...)}, true},
	{"a block of IPv6", []string{denyFrom("2001:db8:1234:5678::/64")}, true},
	{"one address of IPv6, in capitals and without a prefix", []string{denyFrom("2001:DB8::1")}, true},
	{"a block of IPv6 as wide as is read", []string{denyFrom("2000::/8")}, true},
	{"a block of each", []string{denyFrom("203.0.113.0/24", "2001:db8::/32")}, true},
	{"one sixteenth of IPv4, a block of eight bits each", []string{denyFrom(reservedEighths()...)}, true},
	{"an address, or a call that carries none", []string{denyAll(`{"IpAddressIfExists":{"aws:SourceIp":"203.0.113.7/32"}}`)}, true},
	{"an address and a call without MFA", []string{denyAll(`{"IpAddress":{"aws:SourceIp":"203.0.113.7/32"},"Bool":{"aws:MultiFactorAuthPresent":"false"}}`)}, true},
	{"an address, on the AWS face of * alone", []string{`{"Effect":"Deny","Principal":{"AWS":"*"},"Action":"sts:AssumeRole","Condition":{"IpAddress":{"aws:SourceIp":"203.0.113.7/32"}}}`}, true},
	{"an address, a call without TLS and a tag, one Deny each", []string{denyFrom("203.0.113.7/32"), denyAll(`{"Bool":{"aws:SecureTransport":"false"}}`), denyAll(`{"StringEquals":{"aws:PrincipalTag/team":"x"}}`)}, true},
	{"one sixteenth of IPv4, one Deny each half", []string{denyFrom(reservedEighths()[:8]...), denyFrom(reservedEighths()[8:]...)}, true},
	{"an address, and every address on one account", []string{denyFrom("203.0.113.7/32"), `{"Effect":"Deny","Principal":{"AWS":"arn:aws:iam::` + two + `:root"},"Action":"sts:AssumeRole","Condition":{"IpAddress":{"aws:SourceIp":"0.0.0.0/0"}}}`}, true},
	{"one sixteenth of IPv4, and a block more on one account", []string{denyFrom(reservedEighths()...), `{"Effect":"Deny","Principal":{"AWS":"arn:aws:iam::` + two + `:root"},"Action":"sts:AssumeRole","Condition":{"IpAddress":{"aws:SourceIp":"10.0.0.0/8"}}}`}, true},
	{"every address without TLS", []string{denyAll(`{"IpAddress":{"aws:SourceIp":"0.0.0.0/0"},"Bool":{"aws:SecureTransport":"false"}}`)}, true},

	{"every address", []string{denyFrom("0.0.0.0/0")}, false},
	{"every address, in two halves", []string{denyFrom("0.0.0.0/1", "192.0.2.0/1")}, false},
	{"every address, one Deny each half", []string{denyFrom("0.0.0.0/1"), denyFrom("192.0.2.0/1")}, false},
	{"a block of seven bits", []string{denyFrom("10.0.0.0/7")}, false},
	{"an address and every address", []string{denyFrom("203.0.113.7/32", "0.0.0.0/0")}, false},
	{"seventeen blocks of eight bits", []string{denyFrom(append(reservedEighths(), "10.0.0.0/8")...)}, false},
	{"one sixteenth of IPv4 and one address", []string{denyFrom(append(reservedEighths(), "203.0.113.7/32")...)}, false},
	{"seventeen blocks of eight bits, over two Denies", []string{denyFrom(reservedEighths()...), denyFrom("10.0.0.0/8")}, false},
	{"every address of IPv6", []string{denyFrom("::/0")}, false},
	{"all of IPv6 that is routed", []string{denyFrom("2000::/3")}, false},
	{"IPv4 as IPv6 writes it", []string{denyFrom("::ffff:0:0/96")}, false},
	{"IPv4 as IPv6 writes it, by an address inside a wide block", []string{denyFrom("2001:db8::/2")}, false},
	{"an address with a wildcard", []string{denyFrom("203.0.113.*")}, false},
	{"a policy variable", []string{denyFrom("${aws:SourceIp}")}, false},
	{"a prefix longer than an address", []string{denyFrom("203.0.113.7/33")}, false},
	{"a prefix of no number", []string{denyFrom("203.0.113.7/")}, false},
	{"letters", []string{denyFrom("office")}, false},
	{"an address with a zone", []string{denyFrom("fe80::1%eth0")}, false},
	{"an address beside letters", []string{denyFrom("203.0.113.7/32", "office")}, false},
	{"no address at all", []string{denyAll(`{"IpAddress":{"aws:SourceIp":[]}}`)}, false},
	{"every address but a block", []string{denyAll(`{"NotIpAddress":{"aws:SourceIp":"203.0.113.0/24"}}`)}, false},
	{"a block and every address but it", []string{denyFrom("203.0.113.0/24"), denyAll(`{"NotIpAddress":{"aws:SourceIp":"203.0.113.0/24"}}`)}, false},
	{"an address under every value of a set", []string{denyAll(`{"ForAllValues:IpAddress":{"aws:SourceIp":"203.0.113.7/32"}}`)}, false},
	{"an address under any value of a set", []string{denyAll(`{"ForAnyValue:IpAddress":{"aws:SourceIp":"203.0.113.7/32"}}`)}, false},
	{"an address inside a VPC", []string{denyAll(`{"IpAddress":{"aws:VpcSourceIp":"10.0.0.0/24"}}`)}, false},
	{"an address by a string", []string{denyAll(`{"StringEquals":{"aws:SourceIp":"203.0.113.7/32"}}`)}, false},
	{"a call before a date", []string{denyAll(`{"DateLessThan":{"aws:CurrentTime":"2020-01-01T00:00:00Z"}}`)}, false},
	{"a call over TLS, or one that does not say", []string{denyAll(`{"BoolIfExists":{"aws:SecureTransport":"true"}}`)}, false},
	{"an address beside every account", []string{denyFrom("203.0.113.7/32"), denyAll(`{"StringLike":{"aws:PrincipalAccount":"*"}}`)}, false},
	{"an address, under a NotPrincipal", []string{`{"Effect":"Deny","NotPrincipal":{"AWS":"arn:aws:iam::` + one + `:root"},"Action":"sts:AssumeRole","Condition":{"IpAddress":{"aws:SourceIp":"203.0.113.7/32"}}}`}, false},
	{"an address, under a NotAction", []string{`{"Effect":"Deny","Principal":"*","NotAction":"sts:TagSession","Condition":{"IpAddress":{"aws:SourceIp":"203.0.113.7/32"}}}`}, false},
	{"an address, the key written twice", []string{denyAll(`{"IpAddress":{"aws:SourceIp":"203.0.113.7/32","aws:SourceIp":"0.0.0.0/0"}}`)}, false},
}

// An Allow of one block beside a Deny of the same block lets nobody in: its
// own condition is not read, so who gets in stays not known.
func TestADenyOfTheAddressesTheAllowAsksForIsNotKnown(t *testing.T) {
	const block = `{"IpAddress":{"aws:SourceIp":"203.0.113.0/24"}}`
	a := admits(denyLeaves(allowUnder(block), denyAll(block)), nil)
	neverAnyoneOnAWS(t, a)
	leavesNotKnown(t, a)
}

// A Deny leaves the headline and the finding of a door open to anyone on
// AWS unless it may refuse nearly every caller, and an answer kept says so
// again when marked. The finding is the one the Allow has with no Deny
// beside it, by its id.
func TestADenyThatLeavesNearlyEveryoneLeavesTheHeadlineAndTheFinding(t *testing.T) {
	alone := oneRoleFindings(t, oneRoleBundle(t, denyLeaves(anyAWSPrincipal), "111122223333", "", ""), "")
	var open Answer
	if err := json.Unmarshal(alone.Roles[0].Answer, &open); err != nil {
		t.Fatal(err)
	}
	unrefused, _ := awsPopulations(open)
	for _, c := range slices.Concat(nearly, fromAddresses) {
		policy := denyLeaves(append([]string{anyAWSPrincipal}, c.denies...)...)
		f := oneRoleFindings(t, oneRoleBundle(t, policy, "111122223333", "", ""), "")
		var a Answer
		if err := json.Unmarshal(f.Roles[0].Answer, &a); err != nil {
			t.Fatal(err)
		}
		headline := a.Headline != nil && strings.HasPrefix(a.Headline.Sentence, "Anyone on AWS can assume this role")
		pops, _ := awsPopulations(a)
		placed := len(pops) == 1 && pops[0].Place == ring.Platform.String() && pops[0].State == ring.StateExact.String()
		finding := len(pops) == 1 && pops[0].Finding != nil && pops[0].Finding.Rule == RuleAnyAccount
		if headline != c.anyone || finding != c.anyone || placed != c.anyone {
			t.Errorf("beside a Deny of %s: the headline is %+v, the finding of anyone with an account is there %v, and they are placed for certain %v, want each %v", c.name, a.Headline, finding, placed, c.anyone)
		}
		if finding && pops[0].Finding.ID != unrefused[0].Finding.ID {
			t.Errorf("beside a Deny of %s the finding's id is %s, want %s, its id with no Deny", c.name, pops[0].Finding.ID, unrefused[0].Finding.ID)
		}
		if read := admits(policy, nil); read.Headline == nil || strings.HasPrefix(read.Headline.Sentence, "Anyone on AWS can assume this role") != c.anyone {
			t.Errorf("beside a Deny of %s, the policy read alone: the headline is %+v, want it for certain: %v", c.name, read.Headline, c.anyone)
		}
		if got, want := remarkNow(AdmitsFor(policy, nil), "aws:"+one), asPlacedAgain(AdmitsFor(policy, []byte("aws:"+one))); !bytes.Equal(got, want) {
			at := firstDifference(got, want)
			t.Errorf("beside a Deny of %s, marked again:\n...%s...\nAdmitsFor\n...%s...", c.name, around(got, at), around(want, at))
		}
	}
}

// A tag the Allow asks for is not read, so a Deny of its one value leaves
// who gets in not known, never anyone on AWS.
func TestADenyOfTheTagTheAllowAsksForIsNotKnown(t *testing.T) {
	const tag = `{"StringEquals":{"aws:PrincipalTag/team":"x"}}`
	a := admits(denyLeaves(allowUnder(tag), denyAll(tag)), nil)
	neverAnyoneOnAWS(t, a)
	leavesNotKnown(t, a)
}

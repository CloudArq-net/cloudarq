package aws

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
)

func TestAKeySharedThroughRAMHasBothItsPolicies(t *testing.T) {
	s := everyResource()
	s.keyPolicy = func(name string) (*string, error) {
		return sdk.String(map[string]string{"default": keyText, "AWS_RAM": sharedText}[name]), nil
	}
	got := s.key()
	layerReadAs(t, got.Policy, "default="+keyText+"\nAWS_RAM="+sharedText)
	lines(t, got.Refused, got.Limits, 0)
}

// Not found is said of a policy the key does not have and of a key that is
// not there: the default policy, which every key has, tells which.
func TestAKeysPolicyIsReadOnlyWithBothAnswers(t *testing.T) {
	gone := &kmstypes.NotFoundException{Message: sdk.String("Key is not found")}
	for name, c := range map[string]struct {
		shared, own error
		says        string
		refused     string
	}{
		"no such key":                      {gone, gone, `"default"`, "NotFoundException"},
		"the shared one refused":           {errDenied, nil, `"AWS_RAM"`, "AccessDenied"},
		"the default one refused":          {gone, errDenied, `"default"`, "AccessDenied"},
		"the default refused, shared read": {nil, errDenied, `"default"`, "AccessDenied"},
		"another not-found error":          {coded("NotFound"), nil, `"AWS_RAM"`, "NotFound"},
	} {
		t.Run(name, func(t *testing.T) {
			s := everyResource()
			s.keyPolicy = func(policy string) (*string, error) {
				if policy == "default" {
					return sdk.String(keyText), c.own
				}
				return sdk.String(sharedText), c.shared
			}
			got := s.key()
			layerLost(t, got.Policy, "kms:GetKeyPolicy", c.says, c.refused)
			lines(t, got.Refused, got.Limits, 0, "kms:GetKeyPolicy="+c.refused)
			if got.Grants.State() != LayerRead || got.ManagedByAWS != FactNo {
				t.Errorf("the policy's refusal lost another part: %+v", got)
			}
		})
	}
	for _, missing := range []string{"default", "AWS_RAM"} {
		s := everyResource()
		s.keyPolicy = func(policy string) (*string, error) {
			if policy == missing {
				return nil, nil
			}
			return sdk.String(keyText), nil
		}
		got := s.key()
		layerLost(t, got.Policy, missing, "AWS answered without the document")
		lines(t, got.Refused, got.Limits, 0, "kms:GetKeyPolicy="+unanswered)
	}
}

// AWS gives a key's policy to the key's account alone, and its grants and its
// manager to others too.
func TestAKeyOfAnotherAccountIsNotAskedForItsPolicy(t *testing.T) {
	s := everyResource()
	other := strings.Replace(keyARNRead, account, otherAccount, 1)
	got := keyRead(s.reader(nil), other)
	layerLost(t, got.Policy, otherAccount, account)
	if got.Grants.State() != LayerRead || got.ManagedByAWS != FactNo {
		t.Errorf("grants %v, managed by AWS %v", got.Grants.State(), got.ManagedByAWS)
	}
	lines(t, got.Refused, got.Limits, 1)
	if want := []string{"ListGrants " + other + " eu-west-1 100", "DescribeKey " + other + " eu-west-1"}; !slices.Equal(s.asked, append(want, want...)) {
		t.Errorf("asked %q, want %q twice", s.asked, want)
	}
}

func TestARefusalOnTheSecondPageOfGrantsLeavesNoGrantRead(t *testing.T) {
	s := everyResource()
	s.grants = func(n int, marker string) (*kms.ListGrantsOutput, error) {
		if marker != "" {
			return nil, errDenied
		}
		out := grantsListed(grantEntry("g1"))
		out.Truncated, out.NextMarker = true, sdk.String("m2")
		return out, nil
	}
	got := s.key()
	grantsLost(t, got.Grants, "kms:ListGrants", "page 2", "was refused: AccessDenied")
	lines(t, got.Refused, got.Limits, 0, "kms:ListGrants=AccessDenied")
	layerReadAs(t, got.Policy, "default="+keyText)
}

func TestARefusalOfTheSecondReadingLeavesNoGrantRead(t *testing.T) {
	s := everyResource()
	s.grants = func(n int, marker string) (*kms.ListGrantsOutput, error) {
		if n > 2 {
			return nil, errDenied
		}
		out := grantsListed(grantEntry("g" + strconv.Itoa(n)))
		if marker == "" {
			out.Truncated, out.NextMarker = true, sdk.String("m2")
		}
		return out, nil
	}
	got := s.key()
	grantsLost(t, got.Grants, "page 1", "was refused: AccessDenied")
	lines(t, got.Refused, got.Limits, 0, "kms:ListGrants=AccessDenied")
}

func TestEveryPageOfGrantsIsReadAndAListThatChangedIsNot(t *testing.T) {
	paged := func(last ...string) *scriptedResources {
		s := everyResource()
		readings := 0
		s.grants = func(_ int, marker string) (*kms.ListGrantsOutput, error) {
			if marker == "" {
				out := grantsListed(grantEntry("g1"))
				out.Truncated, out.NextMarker = true, sdk.String("m2")
				return out, nil
			}
			if marker != "m2" {
				t.Errorf("a page was asked for by the marker %+q", marker)
			}
			readings++
			return grantsListed(grantEntry(last[readings-1])), nil
		}
		return s
	}
	got := paged("g2", "g2", "g2", "g2").key()
	var ids []string
	for _, g := range got.Grants.Grants() {
		ids = append(ids, g.ID())
	}
	if !slices.Equal(ids, []string{"g1", "g2"}) {
		t.Errorf("the grants are %q, state %v, %s", ids, got.Grants.State(), got.Grants.Reason())
	}
	grantsLost(t, paged("g2", "g3").key().Grants, "changed while its pages were read")
	grantsLost(t, paged("g2", "g2", "g2", "g3").key().Grants, "changed while its pages were read")
	grantsLost(t, paged("g2", "g2", "g3", "g3").key().Grants, "the grants on the key", "changed while the policies were read")
}

// "When Truncated is true, this element is present": an answer that gives a
// marker has more to give, whatever it says of itself.
// https://docs.aws.amazon.com/kms/latest/APIReference/API_ListGrants.html
func TestAListOfGrantsEndsOnlyWithNeitherAMarkerNorTruncated(t *testing.T) {
	s := everyResource()
	s.grants = func(_ int, marker string) (*kms.ListGrantsOutput, error) {
		if marker != "" {
			return nil, errDenied
		}
		out := grantsListed(grantEntry("g1"))
		out.NextMarker = sdk.String("m2")
		return out, nil
	}
	grantsLost(t, s.key().Grants, "page 2", "was refused: AccessDenied")

	s.grants = func(int, string) (*kms.ListGrantsOutput, error) {
		out := grantsListed(grantEntry("g1"))
		out.Truncated = true
		return out, nil
	}
	grantsLost(t, s.key().Grants, "without a marker, and said that more follows")
}

// Two readings are compared by what is kept of a grant, and by nothing else
// AWS says of it.
func TestAChangeInWhatIsNotKeptOfAGrantDoesNotLoseTheList(t *testing.T) {
	s := everyResource()
	s.grants = func(n int, marker string) (*kms.ListGrantsOutput, error) {
		if marker != "" {
			return grantsListed(), nil
		}
		entry := grantEntry("g1")
		entry.Name = sdk.String(strings.Repeat("n", n))
		out := grantsListed(entry)
		out.Truncated, out.NextMarker = true, sdk.String("m2")
		return out, nil
	}
	if got := s.key().Grants; got.State() != LayerRead || len(got.Grants()) != 1 {
		t.Errorf("state %v, %s", got.State(), got.Reason())
	}
}

// One grant is constrained both times, and by something else the second time.
func TestAGrantWhoseConstraintChangedLosesTheList(t *testing.T) {
	first := kmstypes.GrantConstraints{
		EncryptionContextEquals: map[string]string{"Project": "orders"}, EncryptionContextSubset: map[string]string{"Project": "orders"}, SourceArn: sdk.String(secretRead),
	}
	for name, c := range map[string]struct {
		change func(*kmstypes.GrantConstraints)
		want   LayerState
	}{
		"nothing": {func(*kmstypes.GrantConstraints) {}, LayerRead},
		"the whole context": {func(c *kmstypes.GrantConstraints) {
			c.EncryptionContextEquals = map[string]string{"Project": "billing"}
		}, LayerNotRead},
		"a part of the context": {func(c *kmstypes.GrantConstraints) {
			c.EncryptionContextSubset = map[string]string{"Project": "billing"}
		}, LayerNotRead},
		"one kind of context for the other": {func(c *kmstypes.GrantConstraints) { c.EncryptionContextSubset = nil }, LayerNotRead},
		"the source":                        {func(c *kmstypes.GrantConstraints) { c.SourceArn = nil }, LayerNotRead},
	} {
		t.Run(name, func(t *testing.T) {
			second := first
			c.change(&second)
			s := everyResource()
			s.grants = func(n int, _ string) (*kms.ListGrantsOutput, error) {
				entry := grantEntry("g1")
				entry.Constraints = map[int]*kmstypes.GrantConstraints{1: &first, 2: &second}[n]
				return grantsListed(entry), nil
			}
			got := s.key()
			if got.Grants.State() != c.want {
				t.Errorf("state %v, want %v: %s", got.Grants.State(), c.want, got.Grants.Reason())
			}
			layerReadAs(t, got.Policy, "default="+keyText)
			if c.want == LayerNotRead {
				grantsLost(t, got.Grants, "the grants on the key", "changed while the policies were read")
			}
		})
	}
}

// AWS gives what a grant allows as a list, and does not say that it keeps one
// order.
func TestAGrantWhoseOperationsComeInAnotherOrderIsTheSame(t *testing.T) {
	s := everyResource()
	s.grants = func(n int, _ string) (*kms.ListGrantsOutput, error) {
		entry := grantEntry("g1")
		if n > 1 {
			slices.Reverse(entry.Operations)
		}
		return grantsListed(entry), nil
	}
	if got := s.key().Grants; got.State() != LayerRead {
		t.Errorf("state %v, %s", got.State(), got.Reason())
	}
}

func TestNoGrantAndNoListOfGrantsAreTwoAnswers(t *testing.T) {
	s := everyResource()
	s.grants = func(int, string) (*kms.ListGrantsOutput, error) { return grantsListed(), nil }
	got := s.key()
	if got.Grants.State() != LayerNone || got.Grants.Reason() != "" || got.Grants.Grants() != nil {
		t.Errorf("state %v, reason %+q", got.Grants.State(), got.Grants.Reason())
	}
	lines(t, got.Refused, got.Limits, 0)
	s.grants = func(int, string) (*kms.ListGrantsOutput, error) { return &kms.ListGrantsOutput{}, nil }
	got = s.key()
	grantsLost(t, got.Grants, "AWS answered without a list")
	lines(t, got.Refused, got.Limits, 0, "kms:ListGrants="+unanswered)
	grantsLost(t, GrantList{}, "nothing was said of it")
}

func TestAGrantIsKeptWithWhoHoldsItAndWhetherItIsConstrained(t *testing.T) {
	service, both, constrained, unnamed := grantEntry("service"), grantEntry("both"), grantEntry("constrained"), grantEntry("unnamed")
	empty := grantEntry("empty")
	empty.GranteeServicePrincipal = sdk.String("")
	service.GranteePrincipal, service.GranteeServicePrincipal = nil, sdk.String("acm.amazonaws.com")
	both.GranteeServicePrincipal = sdk.String("rds.amazonaws.com")
	constrained.Constraints = &kmstypes.GrantConstraints{EncryptionContextSubset: map[string]string{"Project": "orders"}}
	// What a constraint this client does not know reads as.
	unnamed.Constraints = &kmstypes.GrantConstraints{}
	s := everyResource()
	s.grants = func(int, string) (*kms.ListGrantsOutput, error) {
		return grantsListed(service, both, constrained, unnamed, empty), nil
	}
	role := "arn:aws:iam::" + account + ":role/reader"
	want := []string{
		"service acm.amazonaws.com false", "both rds.amazonaws.com false",
		"constrained " + role + " true", "unnamed " + role + " true", "empty " + role + " false",
	}
	var got []string
	for _, g := range s.key().Grants.Grants() {
		got = append(got, fmt.Sprint(g.ID(), " ", g.Grantee(), " ", g.Constrained()))
		if does := g.Operations(); !slices.Equal(does, []string{"Decrypt", "DescribeKey"}) {
			t.Errorf("%s allows %q", g.ID(), does)
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestAGrantIsKeptWhateverBecomesOfTheAnswer(t *testing.T) {
	s, entry := everyResource(), grantEntry("g1")
	s.grants = func(int, string) (*kms.ListGrantsOutput, error) { return grantsListed(entry), nil }
	got := s.key().Grants
	was := *entry.GranteePrincipal
	*entry.GranteePrincipal = "changed"
	if holder := got.Grants()[0].Grantee(); holder != was {
		t.Errorf("the grantee is %q, and was read as %q", holder, was)
	}
}

// A grantee left out of one reading and empty in the next is no change of the
// list: neither names anybody.
func TestAGranteeLeftOutAndAnEmptyOneAreTheSame(t *testing.T) {
	s := everyResource()
	s.grants = func(n int, marker string) (*kms.ListGrantsOutput, error) {
		if marker != "" {
			return grantsListed(), nil
		}
		entry := grantEntry("g1")
		entry.GranteePrincipal = nil
		if n > 1 {
			entry.GranteePrincipal = sdk.String("")
		}
		out := grantsListed(entry)
		out.Truncated, out.NextMarker = true, sdk.String("m2")
		return out, nil
	}
	grantsLost(t, s.key().Grants, "AWS answered without the id, the grantee")
}

func TestAGrantWithoutWhatItSaysLeavesNoGrantRead(t *testing.T) {
	for name, without := range map[string]func(*kmstypes.GrantListEntry){
		"its id":         func(g *kmstypes.GrantListEntry) { g.GrantId = nil },
		"its grantee":    func(g *kmstypes.GrantListEntry) { g.GranteePrincipal = nil },
		"its operations": func(g *kmstypes.GrantListEntry) { g.Operations = nil },
	} {
		t.Run(name, func(t *testing.T) {
			s, broken := everyResource(), grantEntry("g2")
			without(&broken)
			s.grants = func(int, string) (*kms.ListGrantsOutput, error) { return grantsListed(grantEntry("g1"), broken), nil }
			got := s.key()
			grantsLost(t, got.Grants, "kms:ListGrants", "AWS answered without")
			lines(t, got.Refused, got.Limits, 0, "kms:ListGrants="+unanswered)
		})
	}
}

func TestWhoManagesAKeyIsWhatAWSSaysAndNotGuessed(t *testing.T) {
	for name, c := range map[string]struct {
		key     *kmstypes.KeyMetadata
		err     error
		want    Fact
		refused []string
	}{
		"AWS":           {key: &kmstypes.KeyMetadata{KeyManager: "AWS"}, want: FactYes},
		"the customer":  {key: &kmstypes.KeyMetadata{KeyManager: "CUSTOMER"}, want: FactNo},
		"refused":       {err: errDenied, refused: []string{"kms:DescribeKey=AccessDenied"}},
		"no key":        {refused: []string{"kms:DescribeKey=" + unanswered}},
		"no manager":    {key: &kmstypes.KeyMetadata{}, refused: []string{"kms:DescribeKey=" + unanswered}},
		"a new manager": {key: &kmstypes.KeyMetadata{KeyManager: "OTHER"}, refused: []string{"kms:DescribeKey=" + unanswered}},
	} {
		t.Run(name, func(t *testing.T) {
			s := everyResource()
			s.manager = func() (*kmstypes.KeyMetadata, error) { return c.key, c.err }
			got := s.key()
			if got.ManagedByAWS != c.want {
				t.Errorf("managed by AWS is %v, want %v", got.ManagedByAWS, c.want)
			}
			lines(t, got.Refused, got.Limits, 0, c.refused...)
			layerReadAs(t, got.Policy, "default="+keyText)
		})
	}
}

// DescribeKey makes a key of an alias that AWS set aside and that has none
// yet, so an alias is never asked about.
func TestAKeyOrASecretThatIsNotNamedByItsARNIsNotAskedFor(t *testing.T) {
	for _, arn := range []string{
		"", "1234abcd-12ab-34cd-56ef-1234567890ab", "alias/aws/s3",
		"arn:aws:kms:eu-west-1:" + account + ":alias/aws/s3",
		"arn:aws:kms::" + account + ":key/1", "arn:aws:kms:eu-west-1::key/1", "arn:aws:kms:eu-west-1:" + account + ":key/",
		"arn:aws:kms:eu-west-1:" + account + ":key/alias/aws/s3", "arn:aws:kms:eu-west-1:" + account + ":key/1:alias",
		"arn::kms:eu-west-1:" + account + ":key/1", "x:aws:kms:eu-west-1:" + account + ":key/1", secretRead,
	} {
		s := everyResource()
		got := keyRead(s.reader(nil), arn)
		layerLost(t, got.Policy, "was not asked about")
		grantsLost(t, got.Grants, "was not asked about")
		lines(t, got.Refused, got.Limits, 1)
		if got.ManagedByAWS != FactNotKnown || len(s.asked) != 0 {
			t.Errorf("%q: managed by AWS %v, asked %q", arn, got.ManagedByAWS, s.asked)
		}
	}
	for _, arn := range []string{"orders", "arn:aws:secretsmanager:eu-west-1:" + account + ":secret" + ":", keyARNRead} {
		s := everyResource()
		got := secretFacts(s.reader(nil), arn)
		layerLost(t, got.Policy, "was not asked about")
		lines(t, got.Refused, got.Limits, 1)
		if len(s.asked) != 0 {
			t.Errorf("%q: asked %q", arn, s.asked)
		}
	}
}

func TestASecretHasNoPolicyOnlyWhereAWSAnsweredForThatSecret(t *testing.T) {
	const call = "secretsmanager:GetResourcePolicy"
	answer := func(arn, policy *string) func() (*secretsmanager.GetResourcePolicyOutput, error) {
		return func() (*secretsmanager.GetResourcePolicyOutput, error) {
			return &secretsmanager.GetResourcePolicyOutput{ARN: arn, ResourcePolicy: policy}, nil
		}
	}
	s := everyResource()
	s.secretPolicy = answer(sdk.String(secretRead), nil)
	got := s.secret()
	layerIsNone(t, got.Policy)
	lines(t, got.Refused, got.Limits, 0)

	for name, answered := range map[string]func() (*secretsmanager.GetResourcePolicyOutput, error){
		"an empty answer":  answer(nil, nil),
		"another secret":   answer(sdk.String(secretRead+"-d4e5f6"), sdk.String(secretText)),
		"an empty policy":  answer(sdk.String(secretRead), sdk.String("")),
		"a policy, no ARN": answer(nil, sdk.String(secretText)),
	} {
		t.Run(name, func(t *testing.T) {
			s := everyResource()
			s.secretPolicy = answered
			got := s.secret()
			layerLost(t, got.Policy, call, "AWS answered without")
			lines(t, got.Refused, got.Limits, 0, call+"="+unanswered)
		})
	}
	for _, code := range []string{"AccessDeniedException", "ResourceNotFoundException", "InvalidRequestException"} {
		s := everyResource()
		s.secretPolicy = func() (*secretsmanager.GetResourcePolicyOutput, error) { return nil, coded(code) }
		got := s.secret()
		layerLost(t, got.Policy, call, "was refused: "+code)
		lines(t, got.Refused, got.Limits, 0, call+"="+code)
	}
}

// A long list comes in one order or in two, and its two readings are compared
// before whoever waits has given up.
func TestTheGrantsOfTwoReadingsAreComparedInAnyOrder(t *testing.T) {
	const pages = 500 // "Each customer managed key can have up to 50,000 grants"
	s := everyResource()
	s.grants = func(n int, marker string) (*kms.ListGrantsOutput, error) {
		page, _ := strconv.Atoi(marker)
		out := grantsListed()
		for i := range maxGrants {
			id := page*maxGrants + i
			if n > pages {
				id = pages*maxGrants - 1 - id
			}
			out.Grants = append(out.Grants, grantEntry(strconv.Itoa(id)))
		}
		if page < pages-1 {
			out.Truncated, out.NextMarker = true, sdk.String(strconv.Itoa(page+1))
		}
		return out, nil
	}
	done := make(chan GrantList, 1)
	go func() { done <- s.key().Grants }()
	select {
	case got := <-done:
		if n := len(got.Grants()); n != pages*maxGrants {
			t.Errorf("%d grants, state %v: %s", n, got.State(), got.Reason())
		}
	case <-time.After(30 * time.Second):
		t.Fatal("50,000 grants were still being compared after 30 s")
	}
}

func TestAListOfGrantsWithNoEndIsStopped(t *testing.T) {
	s := everyResource()
	s.grants = func(int, string) (*kms.ListGrantsOutput, error) {
		out := grantsListed(grantEntry("g1"))
		out.Truncated, out.NextMarker = true, sdk.String("again")
		return out, nil
	}
	grantsLost(t, s.key().Grants, "still had more to give after 1000 pages")
}

func TestTwoReadingsOfGrantsAreTheSameOnlyWithTheSameGrants(t *testing.T) {
	a, b := Grant{id: "a", grantee: sdk.String("one")}, Grant{id: "b", grantee: sdk.String("one")}
	other, does := Grant{id: "a", grantee: sdk.String("two")}, Grant{id: "a", grantee: sdk.String("one"), operations: []string{"Decrypt"}}
	constrained := Grant{id: "a", grantee: sdk.String("one"), constrained: true}
	for _, c := range []struct {
		one, other []Grant
		want       bool
	}{
		{nil, []Grant{}, true}, {[]Grant{a, b}, []Grant{b, a}, true}, {[]Grant{a, a, b}, []Grant{a, b}, true},
		{[]Grant{a, b}, []Grant{a}, false}, {[]Grant{a}, []Grant{a, b}, false}, {[]Grant{a}, []Grant{b}, false},
		{[]Grant{a}, []Grant{other}, false}, {[]Grant{a}, []Grant{does}, false}, {[]Grant{a, other}, []Grant{a}, false},
		{[]Grant{a}, []Grant{constrained}, false}, {[]Grant{a}, []Grant{{id: "a", grantee: sdk.String("one")}}, true},
	} {
		if got := sameGrants(c.one, c.other); got != c.want {
			t.Errorf("%d grants and %d are the same: %v, want %v", len(c.one), len(c.other), got, c.want)
		}
	}
}

// Two long readings of a list in one order are compared in one pass; every
// item against every other takes most of a minute.
func TestTwoLongReadingsOfAListAreComparedInOnePass(t *testing.T) {
	const many = 10_000
	one := make([]Grant, many)
	for i := range one {
		one[i] = Grant{id: strconv.Itoa(i), grantee: sdk.String("role/reader"), operations: []string{"Decrypt"}}
	}
	done := make(chan bool, 1)
	go func() { done <- sameItems(one, slices.Clone(one)) }()
	select {
	case same := <-done:
		if !same {
			t.Error("a list is not the same as itself")
		}
	case <-time.After(10 * time.Second):
		t.Error("10,000 grants were still being compared after 10 s")
	}
}

func TestTwoReadingsAreTheSameInAnyOrderAndOnlyWithTheSameItems(t *testing.T) {
	for _, c := range []struct {
		one, other string
		want       bool
	}{
		{"", "", true}, {"abc", "abc", true}, {"abc", "cab", true}, {"abc", "cba", true},
		{"abc", "ab", false}, {"ab", "abc", false}, {"abc", "abd", false}, {"a", "", false},
		{"aab", "ab", true}, {"ba", "aab", true},
	} {
		if got := sameItems([]byte(c.one), []byte(c.other)); got != c.want {
			t.Errorf("%q and %q are the same: %v, want %v", c.one, c.other, got, c.want)
		}
	}
}

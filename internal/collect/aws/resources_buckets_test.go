package aws

import (
	"context"
	"slices"
	"strings"
	"testing"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go-v2/service/s3control"
	controltypes "github.com/aws/aws-sdk-go-v2/service/s3control/types"
)

func TestOnlyNoSuchBucketPolicyMeansABucketWithoutOne(t *testing.T) {
	s := everyResource()
	s.bucketPolicy = func() (*string, error) { return nil, coded("NoSuchBucketPolicy") }
	got := s.bucket()
	layerIsNone(t, got.Policy)
	lines(t, got.Refused, got.Limits, 0)
	for _, code := range []string{"AccessDenied", "NoSuchBucket", "NotFound", "PermanentRedirect", "AuthorizationHeaderMalformed", "MethodNotAllowed"} {
		s.bucketPolicy = func() (*string, error) { return nil, coded(code) }
		got := s.bucket()
		layerLost(t, got.Policy, "s3:GetBucketPolicy", `"orders"`, "was refused: "+code)
		lines(t, got.Refused, got.Limits, 0, "s3:GetBucketPolicy="+code)
		if got.OwnerEnforced != FactYes || got.RestrictsPublicBuckets != FactNo {
			t.Errorf("%s of the policy lost another part: %+v", code, got)
		}
	}
}

// A bucket with no ownership controls is one the enforced setting was never
// applied to, or was taken off: never an enforced one.
func TestObjectOwnershipIsEnforcedOnlyWhereAWSSaysSo(t *testing.T) {
	const call = "s3:GetBucketOwnershipControls="
	for name, c := range map[string]struct {
		controls *s3types.OwnershipControls
		err      error
		want     Fact
		refused  []string
	}{
		"enforced":           {controls: ownedAs("BucketOwnerEnforced"), want: FactYes},
		"preferred":          {controls: ownedAs("BucketOwnerPreferred"), want: FactNo},
		"object writer":      {controls: ownedAs("ObjectWriter"), want: FactNo},
		"none set":           {err: coded("OwnershipControlsNotFoundError"), want: FactNo},
		"refused":            {err: coded("AccessDenied"), refused: []string{call + "AccessDenied"}},
		"no bucket":          {err: coded("NoSuchBucket"), refused: []string{call + "NoSuchBucket"}},
		"not found, no code": {err: coded("NotFound"), refused: []string{call + "NotFound"}},
		"an empty answer":    {refused: []string{call + unanswered}},
		"no rule":            {controls: ownedAs(), refused: []string{call + unanswered}},
		"two rules":          {controls: ownedAs("BucketOwnerEnforced", "ObjectWriter"), refused: []string{call + unanswered}},
		"a new setting":      {controls: ownedAs("SomethingNew"), refused: []string{call + unanswered}},
	} {
		t.Run(name, func(t *testing.T) {
			s := everyResource()
			s.ownership = func() (*s3types.OwnershipControls, error) { return c.controls, c.err }
			got := s.bucket()
			if got.OwnerEnforced != c.want {
				t.Errorf("enforced is %v, want %v", got.OwnerEnforced, c.want)
			}
			limits := 0
			if c.want == FactNo {
				limits = 1 // the lists that count then
			}
			lines(t, got.Refused, got.Limits, limits, c.refused...)
			layerReadAs(t, got.Policy, "bucket policy="+bucketText)
		})
	}
}

// One level that restricts is enough, and that none does takes every level.
func TestPublicBucketsAreRestrictedByEitherLevelAndFreeOnlyByBoth(t *testing.T) {
	type level struct {
		name string
		on   *bool
		err  error
		is   Fact
	}
	levels := []level{
		{name: "on", on: sdk.Bool(true), is: FactYes},
		{name: "off", on: sdk.Bool(false), is: FactNo},
		{name: "none set", err: coded("NoSuchPublicAccessBlockConfiguration"), is: FactNo},
		{name: "refused", err: coded("AccessDenied")},
		{name: "not found, no code", err: coded("NotFound")},
		{name: "a setting left out"},
	}
	for _, bucket := range levels {
		for _, holder := range levels {
			t.Run("bucket "+bucket.name+", account "+holder.name, func(t *testing.T) {
				s := everyResource()
				s.bucketBlock = func() (*s3types.PublicAccessBlockConfiguration, error) {
					return &s3types.PublicAccessBlockConfiguration{
						RestrictPublicBuckets: bucket.on,
						BlockPublicAcls:       sdk.Bool(true), BlockPublicPolicy: sdk.Bool(true), IgnorePublicAcls: sdk.Bool(true),
					}, bucket.err
				}
				s.accountBlock = func(int) (*controltypes.PublicAccessBlockConfiguration, error) {
					return accountBlockIs(holder.on), holder.err
				}
				want := FactNotKnown
				switch { // the bucket's other parts are read, so it is there
				case bucket.is == FactYes || holder.is == FactYes:
					want = FactYes
				case bucket.is == FactNo && holder.is == FactNo:
					want = FactNo
				}
				got := s.bucket()
				if got.RestrictsPublicBuckets != want {
					t.Errorf("restricted is %v, want %v", got.RestrictsPublicBuckets, want)
				}
				if want == FactNotKnown && len(got.Refused) == 0 {
					t.Error("nothing says why it is not known")
				}
			})
		}
	}
}

// The account's setting is of the account's buckets, so it counts for a bucket
// that S3 has shown to be one, by any one answer about what the bucket has.
func TestTheAccountsBlockCountsOnlyForABucketThatWasFound(t *testing.T) {
	const unset = "" // a call answered
	type answers struct{ policy, ownership, block string }
	all := func(code string) answers { return answers{code, code, code} }
	for name, c := range map[string]struct {
		first answers
		then  *answers // from the second half on
		want  Fact
	}{
		"no such bucket":           {first: all("NoSuchBucket")},
		"another's":                {first: all("AccessDenied")},
		"found, with no code":      {first: all("NotFound")},
		"in another region":        {first: all("PermanentRedirect")},
		"not the owner's identity": {first: all("MethodNotAllowed")},
		"S3 failed":                {first: all("InternalError")},
		"slowed down":              {first: all("SlowDown")},
		"the policy was read":      {first: answers{unset, "AccessDenied", "AccessDenied"}, want: FactYes},
		"it has no policy":         {first: answers{"NoSuchBucketPolicy", "AccessDenied", "AccessDenied"}, want: FactYes},
		"its ownership was read":   {first: answers{"AccessDenied", unset, "AccessDenied"}, want: FactYes},
		"no ownership is set":      {first: answers{"AccessDenied", "OwnershipControlsNotFoundError", "AccessDenied"}, want: FactYes},
		"its block was read":       {first: answers{"AccessDenied", "AccessDenied", unset}, want: FactYes},
		"no block is set":          {first: answers{"AccessDenied", "AccessDenied", "NoSuchPublicAccessBlockConfiguration"}, want: FactYes},
		"deleted between the two":  {first: all(unset), then: &answers{"NoSuchBucket", "NoSuchBucket", "NoSuchBucket"}},
		"refused after the first":  {first: all(unset), then: &answers{"AccessDenied", unset, "AccessDenied"}, want: FactYes},
	} {
		t.Run(name, func(t *testing.T) {
			s, now := everyResource(), c.first
			as := func(code string) error {
				if code == unset {
					return nil
				}
				return coded(code)
			}
			s.bucketPolicy = func() (*string, error) { return sdk.String(bucketText), as(now.policy) }
			s.ownership = func() (*s3types.OwnershipControls, error) {
				return ownedAs("BucketOwnerEnforced"), as(now.ownership)
			}
			s.bucketBlock = func() (*s3types.PublicAccessBlockConfiguration, error) {
				return &s3types.PublicAccessBlockConfiguration{RestrictPublicBuckets: sdk.Bool(false)}, as(now.block)
			}
			s.accountBlock = func(int) (*controltypes.PublicAccessBlockConfiguration, error) {
				if c.then != nil {
					now = *c.then // the account is asked last
				}
				return accountBlockIs(sdk.Bool(true)), nil
			}
			got := s.bucket()
			if got.RestrictsPublicBuckets != c.want {
				t.Errorf("restricted is %v, want %v", got.RestrictsPublicBuckets, c.want)
			}
			if c.want == FactNotKnown && len(got.Refused) != 3 {
				t.Errorf("refused %+v", got.Refused)
			}
		})
	}
}

// What was left out of a body that is no policy, of S3's or of anything on the
// way to it, shows no bucket.
func TestAPageInPlaceOfAPolicyFindsNoBucket(t *testing.T) {
	s := everyResource()
	s.bucketPolicy = func() (*string, error) { return sdk.String("<html></html>"), nil }
	s.ownership = func() (*s3types.OwnershipControls, error) { return nil, nil }
	s.bucketBlock = func() (*s3types.PublicAccessBlockConfiguration, error) { return nil, nil }
	s.accountBlock = func(int) (*controltypes.PublicAccessBlockConfiguration, error) {
		return accountBlockIs(sdk.Bool(true)), nil
	}
	if got := s.bucket(); got.RestrictsPublicBuckets != FactNotKnown {
		t.Errorf("restricted is %v", got.RestrictsPublicBuckets)
	}
}

// What a run does not ask for is said where it can decide who gets in.
func TestWhatIsNotAskedForOfABucketIsSaidWhereItCounts(t *testing.T) {
	const lists, points = "the access control lists of the bucket \"orders\" and of its objects were not asked for", "the policy of the bucket \"orders\" speaks of access points, whose own policies were not asked for"
	through := func(key string) string {
		return `{"Statement":{"Effect":"Allow","Principal":"*","Action":"*","Resource":"*","Condition":{"StringEquals":{"` + key + `":"` + account + `"}}}}`
	}
	for name, c := range map[string]struct {
		owned  string // "" for none set
		err    error  // of the policy and the ownership
		policy string
		want   []string
	}{
		"the owner enforced":       {owned: "BucketOwnerEnforced", policy: bucketText},
		"the owner preferred":      {owned: "BucketOwnerPreferred", policy: bucketText, want: []string{lists}},
		"whoever writes an object": {owned: "ObjectWriter", policy: bucketText, want: []string{lists}},
		"no ownership set":         {policy: bucketText, want: []string{lists}},
		"nothing read":             {err: errDenied},
		"by an access point":       {owned: "BucketOwnerEnforced", policy: through("s3:DataAccessPointAccount"), want: []string{points}},
		"in small letters":         {owned: "BucketOwnerEnforced", policy: through("s3:dataaccesspointarn"), want: []string{points}},
		"with a letter escaped":    {owned: "BucketOwnerEnforced", policy: through(`s3:\u0041ccessPointNetworkOrigin`), want: []string{points}},
		"both":                     {owned: "ObjectWriter", policy: through("s3:DataAccessPointAccount"), want: []string{lists, points}},
	} {
		t.Run(name, func(t *testing.T) {
			s := everyResource()
			s.bucketPolicy = func() (*string, error) { return &c.policy, c.err }
			s.ownership = func() (*s3types.OwnershipControls, error) {
				if c.err == nil && c.owned == "" {
					return nil, coded("OwnershipControlsNotFoundError")
				}
				return ownedAs(s3types.ObjectOwnership(c.owned)), c.err
			}
			got := s.bucket()
			if len(got.Limits) != len(c.want) {
				t.Fatalf("limits %+q, want %+q", got.Limits, c.want)
			}
			for i, limit := range got.Limits {
				if !strings.HasPrefix(limit, c.want[i]) {
					t.Errorf("limit %+q, want %+q", limit, c.want[i])
				}
			}
		})
	}
}

func TestABlockWithNoConfigurationInItIsNotAnAnswer(t *testing.T) {
	s := everyResource()
	s.bucketBlock = func() (*s3types.PublicAccessBlockConfiguration, error) { return nil, nil }
	got := s.bucket()
	if got.RestrictsPublicBuckets != FactNotKnown {
		t.Errorf("restricted is %v", got.RestrictsPublicBuckets)
	}
	lines(t, got.Refused, got.Limits, 0, "s3:GetPublicAccessBlock="+unanswered)
}

func TestTheAccountsBlockIsNotReadWhereNothingReadsIt(t *testing.T) {
	// A nil client held as accountCalls is not nil itself.
	for _, blocks := range []accountCalls{nil, (*s3control.Client)(nil)} {
		s := everyResource()
		got := bucketRead(NewPolicyReader(nil, nil, s, blocks, s, s, Caller{Account: account}, nil), ordersBucket)
		if got.RestrictsPublicBuckets != FactNotKnown {
			t.Errorf("restricted is %v though the account was not asked", got.RestrictsPublicBuckets)
		}
		lines(t, got.Refused, got.Limits, 1)
		if said := strings.Join(got.Limits, "\n"); !strings.Contains(said, account) || !strings.Contains(said, "s3:GetAccountPublicAccessBlock") {
			t.Errorf("the limit is %+q", said)
		}
		s.bucketBlock = func() (*s3types.PublicAccessBlockConfiguration, error) {
			return &s3types.PublicAccessBlockConfiguration{RestrictPublicBuckets: sdk.Bool(true)}, nil
		}
		got = bucketRead(NewPolicyReader(nil, nil, s, blocks, s, s, Caller{Account: account}, nil), ordersBucket)
		if got.RestrictsPublicBuckets != FactYes {
			t.Errorf("restricted is %v though the bucket's own setting is on", got.RestrictsPublicBuckets)
		}
		lines(t, got.Refused, got.Limits, 0)
	}
}

// Each half of a run asks for itself, so a setting that changed after the first
// is not confirmed by what the first kept.
func TestTheAccountsBlockIsReadOnceInEachHalfForAllItsBuckets(t *testing.T) {
	four := []Bucket{ordersBucket, ordersBucket, ordersBucket, ordersBucket}
	for name, c := range map[string]struct {
		answers []*bool // nil for a refusal
		want    []Fact
	}{
		"the same both times":               {[]*bool{sdk.Bool(false), sdk.Bool(false)}, []Fact{FactNo, FactNo, FactNo, FactNo}},
		"on both times":                     {[]*bool{sdk.Bool(true), sdk.Bool(true)}, []Fact{FactYes, FactYes, FactYes, FactYes}},
		"switched on":                       {[]*bool{sdk.Bool(false), sdk.Bool(true)}, make([]Fact, 4)},
		"switched off":                      {[]*bool{sdk.Bool(true), sdk.Bool(false)}, make([]Fact, 4)},
		"refused, and asked for once again": {[]*bool{nil, sdk.Bool(false), sdk.Bool(false)}, []Fact{FactNotKnown, FactNo, FactNo, FactNo}},
	} {
		t.Run(name, func(t *testing.T) {
			s := everyResource()
			s.accountBlock = func(n int) (*controltypes.PublicAccessBlockConfiguration, error) {
				if n > len(c.answers) || c.answers[n-1] == nil {
					return nil, errDenied
				}
				return accountBlockIs(c.answers[n-1]), nil
			}
			var got []Fact
			for _, b := range s.reader(nil).Read(context.Background(), nil, nil, four, nil, nil).Buckets {
				got = append(got, b.RestrictsPublicBuckets)
				if (b.RestrictsPublicBuckets == FactNotKnown) != (len(b.Refused)+len(b.Limits) == 1) {
					t.Errorf("restricted is %v, refused %v, limits %q", b.RestrictsPublicBuckets, b.Refused, b.Limits)
				}
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("restricted is %v, want %v", got, c.want)
			}
			if n := s.ask("the account's GetPublicAccessBlock", "") - 1; n != len(c.answers) {
				t.Errorf("the account was asked %d times, want %d", n, len(c.answers))
			}
		})
	}
}

// notAccounts are not the id of any account.
var notAccounts = []string{"", " ", "abc", "12345678901", "1234567890123", "12345678901x", "123456789012-x", "\u0661\u0662\u0663\u0664\u0665\u0666", " " + account[1:]}

func TestABucketIsNotAskedForWithoutTheIDOfItsOwner(t *testing.T) {
	for _, id := range notAccounts {
		s := everyResource()
		got := bucketRead(s.reader(nil), Bucket{Name: "orders", Account: id, Region: "eu-west-1"})
		layerLost(t, got.Policy, "was not asked about")
		lines(t, got.Refused, got.Limits, 1)
		if len(s.asked) != 0 {
			t.Errorf("%q: asked %q", id, s.asked)
		}
	}
}

// AWS says of one ending only "we recommend that you don't use it for bucket
// or access point names", so a bucket may have it, and is not said to be none.
func TestABucketWithAReservedEndingIsNotSaidToBeNone(t *testing.T) {
	got := bucketRead(everyResource().reader(nil), Bucket{Name: "logs--op-s3", Account: account, Region: "us-west-2"})
	layerLost(t, got.Policy, "was not asked about", "its name has an ending that AWS gives to something else")
	if strings.Contains(got.Policy.Reason(), "not the name of") {
		t.Errorf("the reason is %+q", got.Policy.Reason())
	}
}

func TestABucketThatIsNotNamedAsOneIsNotAskedFor(t *testing.T) {
	for name, b := range map[string]Bucket{
		"no name":                {Account: account, Region: "eu-west-1"},
		"no account":             {Name: "orders", Region: "eu-west-1"},
		"no region":              {Name: "orders", Account: account},
		"an access point's ARN":  {Name: "arn:aws:s3:eu-west-1:" + account + ":accesspoint/a", Account: account, Region: "eu-west-1"},
		"an object":              {Name: "orders/2026", Account: account, Region: "eu-west-1"},
		"an access point":        {Name: "a-b-s3alias", Account: account, Region: "eu-west-1"},
		"an Object Lambda":       {Name: "a--ol-s3", Account: account, Region: "eu-west-1"},
		"a multi-Region point":   {Name: "a.mrap", Account: account, Region: "eu-west-1"},
		"a directory bucket":     {Name: "a--euw1-az1--x-s3", Account: account, Region: "eu-west-1"},
		"a table bucket's store": {Name: "a--table-s3", Account: account, Region: "eu-west-1"},
		"a directory's point":    {Name: "a--usw2-az1--xa-s3", Account: account, Region: "us-west-2"},
		"an Outpost's point":     {Name: "a-o01ac5d28a6a232904e8xz5w8ijx1qzlbp3i3kuse10--op-s3", Account: account, Region: "us-west-2"},
		"another store's point":  {Name: "a-b-ext-s3alias", Account: account, Region: "eu-west-1"},
	} {
		t.Run(name, func(t *testing.T) {
			s := everyResource()
			got := bucketRead(s.reader(nil), b)
			layerLost(t, got.Policy, "was not asked about")
			if got.OwnerEnforced != FactNotKnown || got.RestrictsPublicBuckets != FactNotKnown || len(s.asked) != 0 {
				t.Errorf("enforced %v, restricted %v, asked %q", got.OwnerEnforced, got.RestrictsPublicBuckets, s.asked)
			}
			lines(t, got.Refused, got.Limits, 1)
		})
	}
}

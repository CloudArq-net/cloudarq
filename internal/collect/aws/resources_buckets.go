package aws

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
)

// What S3 answers of a bucket that has no policy, no Object Ownership and no
// Block Public Access of its own. A status with no body has none of these
// codes, and is a refusal. The first is on
// https://docs.aws.amazon.com/AmazonS3/latest/API/API_Error.html: "The
// specified bucket does not have a bucket policy". The third is on the page
// of the account's call, API_control_GetPublicAccessBlock.html, and not on
// the bucket's. The second is on neither: it is the code S3 sends, read from
// programs that handle it, and an answer with any other is not read.
const (
	noBucketPolicy = "NoSuchBucketPolicy"
	noOwnership    = "OwnershipControlsNotFoundError"
	noAccessBlock  = "NoSuchPublicAccessBlockConfiguration"
)

// bucketParts is a bucket as a run holds it. RestrictPublicBuckets is kept for
// the bucket and for its account apart: the answer made of both can be the
// same twice while it moved from one to the other, and was off in between.
type bucketParts struct {
	policy        PolicyLayer
	enforced      factRead
	own, accounts factRead
}

// bucket reads a bucket's policy, its Object Ownership and whether it
// restricts public buckets. Each call says whose the bucket is, and S3
// refuses it when "the account ID that you provide does not match the actual
// owner of the bucket"
// (https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketPolicy.html).
func (r *resourceReading) bucket(ctx context.Context, b Bucket) bucketParts {
	if failed := b.unnamed(); failed != nil {
		return bucketParts{policy: layerOf(nil, failed)}
	}
	var out bucketParts
	out.policy = layerOf(r.bucketPolicy(ctx, b))
	out.enforced = factOf(r.ownerEnforced(ctx, b))
	out.own = factOf(r.bucketRestricts(ctx, b))
	if out.own.is != FactYes { // which is enough
		out.accounts = factOf(r.accountRestricts(ctx, b.Account))
	}
	return out
}

// bucketAgain is what is left of a bucket when each part that was read is asked
// for again.
func (r *resourceReading) bucketAgain(ctx context.Context, b Bucket, p bucketParts) bucketParts {
	of := fmt.Sprintf("of the bucket %+q", b.Name)
	p.policy = p.policy.askedAgain("the policy "+of, func() ([]PolicyDocument, *unread) { return r.bucketPolicy(ctx, b) })
	p.enforced = p.enforced.confirmed("the Object Ownership "+of, func() (Fact, *unread) { return r.ownerEnforced(ctx, b) })
	p.own = p.own.confirmed("the Block Public Access "+of, func() (Fact, *unread) { return r.bucketRestricts(ctx, b) })
	p.accounts = p.accounts.confirmed(fmt.Sprintf("the Block Public Access of the account %+q", b.Account),
		func() (Fact, *unread) { return r.accountRestricts(ctx, b.Account) })
	return p
}

// facts is the bucket as a run gives it. "Amazon S3 applies the most
// restrictive combination of the access point, bucket, and account settings",
// and "Account-level settings automatically inherit organization-level
// policies when present". A setting on at one level is on; only every level
// read as off is off. An access point's own setting bears on requests made
// through it alone.
// https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html
//
// The account's setting bears on its own buckets, so it says nothing of one
// that was not found to be.
func (p bucketParts) facts(naming *callNaming, name string) BucketFacts {
	out := BucketFacts{Policy: p.policy, OwnerEnforced: p.enforced.is}
	switch {
	case p.own.is == FactYes || p.accounts.is == FactYes && p.found():
		out.RestrictsPublicBuckets = FactYes
	case p.own.is == FactNo && p.accounts.is == FactNo:
		out.RestrictsPublicBuckets = FactNo
	}
	out.Refused, out.Limits = naming.linesFor(append([]*unread{p.policy.why, p.enforced.why, p.own.why, p.accounts.why}, p.unasked(name)...)...)
	return out
}

// found is whether S3 showed that the bucket is there and is the account's.
// Each call names the owner, and with another "the request fails with the HTTP
// status code 403 Forbidden", so an answer that says what the bucket has shows
// both, and so does one that says it has no policy, no Object Ownership or no
// Block Public Access. Any other error shows neither: NoSuchBucket is "The
// specified bucket does not exist", AccessDenied is also what another's bucket
// answers, and AWS does not say of the rest, a redirect, MethodNotAllowed or
// one of S3's own, what was looked at before them.
// https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketPolicy.html
// https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketOwnershipControls.html
// https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetPublicAccessBlock.html
// https://docs.aws.amazon.com/AmazonS3/latest/API/API_Error.html
func (p bucketParts) found() bool {
	return p.policy.state != LayerNotRead || p.enforced.is != FactNotKnown || p.own.is != FactNotKnown
}

// unasked is what else decides who gets to a bucket and no call of a run asks
// for, where what was read leaves it a part to play.
//
// Access control lists have none only under the bucket owner enforced setting,
// where "ACLs no longer affect access permissions to your bucket"
// (https://docs.aws.amazon.com/AmazonS3/latest/userguide/about-object-ownership.html).
//
// Through an access point "both the access point and the underlying bucket"
// must permit a request, and attaching one does not change the bucket's own
// permissions
// (https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-points-policies.html),
// so an access point's policy opens nothing that the bucket's does not. Where
// the bucket's allows by the access point a request comes through, by
// s3:DataAccessPointAccount and its like, whether it is allowed is the other's
// to say.
func (p bucketParts) unasked(name string) []*unread {
	var out []*unread
	if p.enforced.is == FactNo {
		out = append(out, unreadLimit(fmt.Sprintf(
			"the access control lists of the bucket %+q and of its objects were not asked for, and they count, since its owner is not enforced: they can let in others than its policy does", name)))
	}
	for _, policy := range p.policy.policies {
		// Decoded, since a letter can be written as an escape. It is JSON.
		var said any
		_ = json.Unmarshal([]byte(policy.Text()), &said)
		if strings.Contains(inSmall(fmt.Sprint(said)), "accesspoint") {
			out = append(out, unreadLimit(fmt.Sprintf(
				"the policy of the bucket %+q speaks of access points, whose own policies were not asked for: a request through one is allowed only where that one's policy allows it too", name)))
		}
	}
	return out
}

// unnamed is why a bucket cannot be asked about, or nil. The calls take an
// access point's ARN or alias in place of a name and answer for something
// else, and a directory bucket has other permissions, so what is not a
// general purpose bucket's name is not asked: those hold no colon or slash,
// and "must not end with" the first five of these. That page leaves out the
// last two: an access point of a directory bucket is named "followed by
// --xa-s3", and of S3 on Outposts "The --op-s3 suffix is reserved for access
// point aliases, we recommend that you don't use it for bucket or access point
// names". A bucket may have that one all the same, and is not read then, so the
// reason says no more than what the ending is. The one other ending the first
// page reserves, -an, is a general purpose bucket's, and the beginnings it
// reserves name nothing else.
// https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucketnamingrules.html
// https://docs.aws.amazon.com/AmazonS3/latest/API/API_control_CreateAccessPoint.html
// https://docs.aws.amazon.com/AmazonS3/latest/s3-outposts/s3-outposts-access-points-alias.html
//
// The account must be one, since S3 checks the owner by it.
func (b Bucket) unnamed() *unread {
	what := fmt.Sprintf("the bucket %+q", b.Name)
	switch {
	case b.Name == "" || b.Account == "" || b.Region == "":
		return notAskedAbout(what, "its name, its account and its region are not all given")
	case !isAccountID(b.Account):
		return notAskedAbout(what, "its account is not given by an id of twelve digits")
	case strings.ContainsAny(b.Name, ":/"):
		return notAskedAbout(what, "that is not the name of a general purpose bucket")
	}
	for _, reserved := range []string{"-s3alias", "--ol-s3", ".mrap", "--x-s3", "--table-s3", "--xa-s3", "--op-s3"} {
		if strings.HasSuffix(b.Name, reserved) {
			return notAskedAbout(what, "its name has an ending that AWS gives to something else")
		}
	}
	return nil
}

func (b Bucket) inRegion(o *s3.Options) { o.Region = b.Region }

func (r *resourceReader) bucketPolicy(ctx context.Context, b Bucket) ([]PolicyDocument, *unread) {
	const call = "s3:GetBucketPolicy"
	of := fmt.Sprintf("the policy of the bucket %+q", b.Name)
	answer, failed := makeCall(ctx, r.naming, call, of, func(ctx context.Context) (*s3.GetBucketPolicyOutput, error) {
		return r.buckets.GetBucketPolicy(ctx, &s3.GetBucketPolicyInput{Bucket: &b.Name, ExpectedBucketOwner: &b.Account}, b.inRegion)
	})
	switch {
	case failed.code() == noBucketPolicy:
		return nil, nil
	case failed != nil:
		return nil, failed
	}
	// S3 gives a bucket's one policy no name.
	policy, failed := plainDocument(call, of, "bucket policy", answer.Policy)
	return []PolicyDocument{policy}, failed
}

// ownerEnforced is whether the bucket has the bucket owner enforced setting.
// One with no setting does not: it "was created before the
// BucketOwnerEnforced ownership setting was introduced and you've never
// explicitly applied this value", or the setting was deleted
// (https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketOwnershipControls.html),
// after which "the Object Ownership setting becomes Object writer"
// (https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-with-s3-policy-actions.html).
func (r *resourceReader) ownerEnforced(ctx context.Context, b Bucket) (Fact, *unread) {
	const call = "s3:GetBucketOwnershipControls"
	of := fmt.Sprintf("the Object Ownership of the bucket %+q", b.Name)
	answer, failed := makeCall(ctx, r.naming, call, of, func(ctx context.Context) (*s3.GetBucketOwnershipControlsOutput, error) {
		return r.buckets.GetBucketOwnershipControls(ctx, &s3.GetBucketOwnershipControlsInput{Bucket: &b.Name, ExpectedBucketOwner: &b.Account}, b.inRegion)
	})
	switch {
	case failed.code() == noOwnership:
		return FactNo, nil
	case failed != nil:
		return FactNotKnown, failed
	}
	if controls := answer.OwnershipControls; controls != nil && len(controls.Rules) == 1 {
		switch controls.Rules[0].ObjectOwnership {
		case s3types.ObjectOwnershipBucketOwnerEnforced:
			return FactYes, nil
		case s3types.ObjectOwnershipBucketOwnerPreferred, s3types.ObjectOwnershipObjectWriter:
			return FactNo, nil
		}
	}
	return FactNotKnown, answeredWithout(call, of, "one Object Ownership setting that is known here")
}

// bucketRestricts is whether RestrictPublicBuckets is on in the bucket's own
// configuration, "the bucket-level configuration only"
// (https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetPublicAccessBlock.html).
func (r *resourceReader) bucketRestricts(ctx context.Context, b Bucket) (Fact, *unread) {
	const call = "s3:GetPublicAccessBlock"
	of := fmt.Sprintf("the Block Public Access of the bucket %+q, under s3:GetBucketPublicAccessBlock", b.Name)
	answer, failed := makeCall(ctx, r.naming, call, of, func(ctx context.Context) (*s3.GetPublicAccessBlockOutput, error) {
		return r.buckets.GetPublicAccessBlock(ctx, &s3.GetPublicAccessBlockInput{Bucket: &b.Name, ExpectedBucketOwner: &b.Account}, b.inRegion)
	})
	if failed != nil || answer.PublicAccessBlockConfiguration == nil {
		return restricts(call, of, nil, failed)
	}
	return restricts(call, of, answer.PublicAccessBlockConfiguration.RestrictPublicBuckets, nil)
}

// restricts is one level's RestrictPublicBuckets. A level with no
// configuration has none of the settings on. A configuration that leaves this
// one out says neither: AWS's pages have every setting "Required: No" and
// give no value for one that is missing.
// https://docs.aws.amazon.com/AmazonS3/latest/API/API_PublicAccessBlockConfiguration.html
func restricts(call, of string, on *bool, failed *unread) (Fact, *unread) {
	switch {
	case failed.code() == noAccessBlock:
		return FactNo, nil
	case failed != nil:
		return FactNotKnown, failed
	case on == nil:
		return FactNotKnown, answeredWithout(call, of, "RestrictPublicBuckets")
	case *on:
		return FactYes, nil
	}
	return FactNo, nil
}

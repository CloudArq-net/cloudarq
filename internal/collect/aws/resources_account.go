package aws

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/service/s3control"
)

// accountCalls is the one call S3 Control is asked, under the permission
// s3:GetAccountPublicAccessBlock.
type accountCalls interface {
	GetPublicAccessBlock(context.Context, *s3control.GetPublicAccessBlockInput, ...func(*s3control.Options)) (*s3control.GetPublicAccessBlockOutput, error)
}

var _ accountCalls = (*s3control.Client)(nil)

// isAccountID is whether this is an account's id, "A 12-digit number".
// https://docs.aws.amazon.com/accounts/latest/reference/manage-acct-identifiers.html
func isAccountID(id string) bool { return len(id) == 12 && strings.Trim(id, "0123456789") == "" }

// accountRestricts is whether RestrictPublicBuckets is on for a whole account,
// asked once in a reading for all its buckets. The answer is "the effective
// account-level configuration, which may inherit from organization-level
// policies", so the Organization's level is in it
// (https://docs.aws.amazon.com/AmazonS3/latest/API/API_control_GetPublicAccessBlock.html).
//
// The client asks in the region it was made for, and one region's answer is
// taken for all: "When you apply block public access settings to an account,
// the settings apply to all AWS Regions globally. The settings might not take
// effect in all Regions immediately or simultaneously, but they eventually
// propagate to all Regions." So just after a change a bucket's own region may
// not have what was read.
// https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html
func (r *resourceReading) accountRestricts(ctx context.Context, account string) (Fact, *unread) {
	return r.accounts.get(account, func() (Fact, *unread) {
		const call = "s3control:GetPublicAccessBlock"
		of := fmt.Sprintf("the Block Public Access of the account %+q, under s3:GetAccountPublicAccessBlock", account)
		if r.blocks == nil {
			return FactNotKnown, unreadLimit(call + ", for " + of + ", was not called: nothing was given to call it with")
		}
		answer, failed := makeCall(ctx, r.naming, call, of, func(ctx context.Context) (*s3control.GetPublicAccessBlockOutput, error) {
			return r.blocks.GetPublicAccessBlock(ctx, &s3control.GetPublicAccessBlockInput{AccountId: &account})
		})
		if failed != nil || answer.PublicAccessBlockConfiguration == nil {
			return restricts(call, of, nil, failed)
		}
		return restricts(call, of, answer.PublicAccessBlockConfiguration.RestrictPublicBuckets, nil)
	})
}

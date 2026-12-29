package aws

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
)

// keyParts is a KMS key as a run holds it.
type keyParts struct {
	policy  PolicyLayer
	grants  GrantList
	manager factRead
}

// key reads a KMS key's policies, its grants and who manages it. arn is the
// key's own ARN and never an alias's: DescribeKey, asked about "a predefined
// AWS alias with no key ID", makes the key. A key's id has no slash and no
// colon in it, so an alias written after "key/" is not taken for one.
// https://docs.aws.amazon.com/kms/latest/APIReference/API_DescribeKey.html
func (r *resourceReader) key(ctx context.Context, arn string) keyParts {
	region, account, is := regionalARN(arn, "kms", "key/")
	if !is || strings.Count(arn, "/") > 1 || strings.Count(arn, ":") > 5 {
		failed := notAskedAbout(fmt.Sprintf("the KMS key %+q", arn), "that is not a key's ARN")
		return keyParts{policy: layerOf(nil, failed), grants: grantsOf(nil, failed)}
	}
	inRegion := func(o *kms.Options) { o.Region = region }
	var out keyParts
	out.policy = layerOf(r.keyPolicies(ctx, arn, account, inRegion))
	out.grants = grantsOf(r.grants(ctx, arn, inRegion))
	out.manager = factOf(r.managedByAWS(ctx, arn, inRegion))
	return out
}

// keyAgain is what is left of a key when each part that was read is asked for
// again. Of an ARN that is not a key's nothing was.
func (r *resourceReader) keyAgain(ctx context.Context, arn string, p keyParts) keyParts {
	region, account, _ := regionalARN(arn, "kms", "key/")
	inRegion := func(o *kms.Options) { o.Region = region }
	of := fmt.Sprintf("the key %+q", arn)
	p.policy = p.policy.askedAgain("the policies of "+of, func() ([]PolicyDocument, *unread) { return r.keyPolicies(ctx, arn, account, inRegion) })
	p.grants = p.grants.confirmed("the grants on "+of, func() ([]Grant, *unread) { return r.grants(ctx, arn, inRegion) })
	p.manager = p.manager.confirmed("who manages "+of, func() (Fact, *unread) { return r.managedByAWS(ctx, arn, inRegion) })
	return p
}

// facts is the key as a run gives it.
func (p keyParts) facts(naming *callNaming) KeyFacts {
	out := KeyFacts{Policy: p.policy, Grants: p.grants, ManagedByAWS: p.manager.is}
	out.Refused, out.Limits = naming.linesFor(p.policy.why, p.grants.why, p.manager.why)
	return out
}

// noSuchKeyOrPolicy is KMS's code for a key, and for a policy of a key, that
// is not there.
var noSuchKeyOrPolicy = (*kmstypes.NotFoundException)(nil).ErrorCode()

// keyPolicies reads both policies a key can have. "Valid values are default
// and AWS_RAM", and "If the KMS key doesn't have an AWS_RAM key policy, the
// request fails with a NotFoundException"
// (https://docs.aws.amazon.com/kms/latest/APIReference/API_GetKeyPolicy.html).
// A key that is not there fails with the same, so AWS_RAM is asked for
// first: the default policy, which every key has, read after it says that
// the key was there to be asked. The answer has "The name of the key policy",
// on the same page, and one with another, or with none, is not taken for the
// policy asked for.
func (r *resourceReader) keyPolicies(ctx context.Context, arn, account string, inRegion func(*kms.Options)) ([]PolicyDocument, *unread) {
	const call = "kms:GetKeyPolicy"
	if account != r.caller {
		return nil, unreadLimit(fmt.Sprintf("%s was not called for the key %+q: it answers only the key's own account, and the credentials are of %+q", call, arn, r.caller))
	}
	named := func(name string) (PolicyDocument, *unread) {
		of := fmt.Sprintf("the policy %+q of the key %+q", name, arn)
		answer, failed := makeCall(ctx, r.naming, call, of, func(ctx context.Context) (*kms.GetKeyPolicyOutput, error) {
			return r.keys.GetKeyPolicy(ctx, &kms.GetKeyPolicyInput{KeyId: &arn, PolicyName: &name}, inRegion)
		})
		if failed != nil {
			return PolicyDocument{}, failed
		}
		policy, failed := plainDocument(call, of, name, answer.Policy)
		if failed == nil && sdk.ToString(answer.PolicyName) != name {
			return PolicyDocument{}, answeredWithout(call, of, "the name of that policy")
		}
		return policy, failed
	}
	shared, notShared := named("AWS_RAM")
	if notShared != nil && notShared.code() != noSuchKeyOrPolicy {
		return nil, notShared
	}
	own, failed := named("default")
	switch {
	case failed != nil:
		return nil, failed
	case notShared != nil:
		return []PolicyDocument{own}, nil
	}
	return []PolicyDocument{own, shared}, nil
}

// maxGrants is the most grants ListGrants returns in one answer.
const maxGrants = 100

// maxGrantPages bounds the paging of a key's grants. "Each customer managed
// key can have up to 50,000 grants", 500 pages of maxGrants, but the quota is
// adjustable and a page "might return fewer", so there is room for twice that.
// https://docs.aws.amazon.com/kms/latest/developerguide/resource-limits.html
// https://docs.aws.amazon.com/kms/latest/APIReference/API_ListGrants.html
const maxGrantPages = 1000

// grants reads every grant on the key. A list that comes in pages is read
// twice, for the reason everyPage gives, so the grants of a key that gains or
// loses one meanwhile are not read. The two readings are compared here and not
// by everyPage, which on a key's thousands of grants in another order takes
// minutes.
func (r *resourceReader) grants(ctx context.Context, arn string, inRegion func(*kms.Options)) ([]Grant, *unread) {
	const call = "kms:ListGrants"
	of := fmt.Sprintf("the grants on the key %+q", arn)
	others := false
	read := func(ctx context.Context, marker *string) (listPage[Grant], error) {
		answer, err := r.keys.ListGrants(ctx, &kms.ListGrantsInput{KeyId: &arn, Marker: marker, Limit: sdk.Int32(maxGrants)}, inRegion)
		if err != nil {
			return listPage[Grant]{}, err
		}
		var kept []Grant
		if answer.Grants != nil {
			kept = make([]Grant, 0, len(answer.Grants))
		}
		for _, entry := range answer.Grants {
			others = others || !isKey(sdk.ToString(entry.KeyId), arn)
			kept = append(kept, grantOf(entry))
		}
		return markedPage(kept, answer.Truncated, answer.NextMarker), nil
	}
	grants, pages, failed := readPages(ctx, maxGrantPages, r.naming, call, of, read)
	if failed != nil {
		return nil, failed
	}
	if pages > 1 {
		again, _, failed := readPages(ctx, maxGrantPages, r.naming, call, of, read)
		if failed != nil {
			return nil, failed
		}
		if !sameGrants(grants, again) {
			return nil, unreadLimit(call + ", for " + of + ": the list changed while its pages were read")
		}
	}
	if others {
		return nil, answeredWithout(call, of, "that key on each grant it lists")
	}
	if slices.ContainsFunc(grants, func(g Grant) bool { return g.id == "" || g.Grantee() == "" || len(g.operations) == 0 }) {
		return nil, answeredWithout(call, of, "the id, the grantee and the operations of a grant it lists")
	}
	return grants, nil
}

// isKey is whether this is what AWS calls the key with this ARN: "The unique
// identifier for the KMS key to which the grant applies", which is its ARN in
// AWS's example, and its id by those words.
// https://docs.aws.amazon.com/kms/latest/APIReference/API_GrantListEntry.html
// https://docs.aws.amazon.com/kms/latest/APIReference/API_ListGrants.html
func isKey(id, arn string) bool {
	_, bare, _ := strings.Cut(arn, ":key/")
	return id == arn || id == bare
}

// sameGrants is whether two readings hold the same grants, by what is kept of
// one, in any order and however often each is listed. It sorts them by id,
// since a key can have 50,000.
func sameGrants(one, other []Grant) bool {
	same := func(a, b Grant) bool { return reflect.DeepEqual(a, b) }
	byID := func(grants []Grant) []Grant {
		sorted := slices.SortedStableFunc(slices.Values(grants), func(a, b Grant) int { return strings.Compare(a.id, b.id) })
		return slices.CompactFunc(sorted, same)
	}
	return slices.EqualFunc(byID(one), byID(other), same)
}

// grantOf is what is kept of a grant. One made for a service principal has
// it "instead of GranteePrincipal"
// (https://docs.aws.amazon.com/kms/latest/developerguide/grant-view.html).
// Constraints that are there and empty are one of a kind this client does
// not know: a grant with none has no such element, as in the example on
// ListGrants' own page. One such for another is a change that is not seen.
// AWS does not say that the operations keep one order, so they are given one.
func grantOf(entry kmstypes.GrantListEntry) Grant {
	grantee := sdk.ToString(entry.GranteeServicePrincipal)
	if grantee == "" {
		grantee = sdk.ToString(entry.GranteePrincipal)
	}
	constraints, _ := json.Marshal(entry.Constraints) // text and maps of text, which always marshal
	grant := Grant{
		id: sdk.ToString(entry.GrantId), grantee: &grantee,
		constrained: entry.Constraints != nil, constraints: sha256.Sum256(constraints),
	}
	for _, operation := range entry.Operations {
		grant.operations = append(grant.operations, string(operation))
	}
	slices.Sort(grant.operations)
	return grant
}

// managedByAWS is whether AWS manages the key: "For AWS managed keys, the
// value of the KeyManager field of the DescribeKey response is AWS". The
// example of its answer has the key's ARN.
// https://docs.aws.amazon.com/kms/latest/developerguide/concepts.html
// https://docs.aws.amazon.com/kms/latest/APIReference/API_DescribeKey.html
func (r *resourceReader) managedByAWS(ctx context.Context, arn string, inRegion func(*kms.Options)) (Fact, *unread) {
	const call = "kms:DescribeKey"
	of := fmt.Sprintf("who manages the key %+q", arn)
	answer, failed := makeCall(ctx, r.naming, call, of, func(ctx context.Context) (*kms.DescribeKeyOutput, error) {
		return r.keys.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: &arn}, inRegion)
	})
	if failed != nil {
		return FactNotKnown, failed
	}
	if answer.KeyMetadata != nil {
		if sdk.ToString(answer.KeyMetadata.Arn) != arn {
			return FactNotKnown, answeredWithout(call, of, "the ARN of that key")
		}
		switch answer.KeyMetadata.KeyManager {
		case kmstypes.KeyManagerTypeAws:
			return FactYes, nil
		case kmstypes.KeyManagerTypeCustomer:
			return FactNo, nil
		}
	}
	return FactNotKnown, answeredWithout(call, of, "a manager that is AWS or the customer")
}

// secret reads the policy of the secret with this ARN, its six last
// characters included.
func (r *resourceReader) secret(ctx context.Context, arn string) PolicyLayer {
	region, _, is := regionalARN(arn, "secretsmanager", "secret:")
	if !is {
		return layerOf(nil, notAskedAbout(fmt.Sprintf("the secret %+q", arn), "that is not a secret's ARN"))
	}
	return layerOf(r.secretPolicy(ctx, arn, region))
}

// secretAgain is what is left of a secret's policy when it is asked for again.
func (r *resourceReader) secretAgain(ctx context.Context, arn string, policy PolicyLayer) PolicyLayer {
	region, _, _ := regionalARN(arn, "secretsmanager", "secret:")
	return policy.askedAgain(fmt.Sprintf("the policy of the secret %+q", arn),
		func() ([]PolicyDocument, *unread) { return r.secretPolicy(ctx, arn, region) })
}

// secretPolicy reads a secret's one policy, which GetResourcePolicy calls
// "default". "A resource-based policy is optional"
// (https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_PutResourcePolicy.html),
// and GetResourcePolicy has an error only for a policy of another name that
// is not there, so an answer without one is of a secret that has none. It
// must name the secret: an answer with no body names nothing, and one to a
// partial ARN is another secret's, since "Secrets Manager can find your
// secret from part of an ARN".
// https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_GetResourcePolicy.html
// https://docs.aws.amazon.com/secretsmanager/latest/userguide/troubleshoot.html
func (r *resourceReader) secretPolicy(ctx context.Context, arn, region string) ([]PolicyDocument, *unread) {
	const call = "secretsmanager:GetResourcePolicy"
	of := fmt.Sprintf("the policy of the secret %+q", arn)
	answer, failed := makeCall(ctx, r.naming, call, of, func(ctx context.Context) (*secretsmanager.GetResourcePolicyOutput, error) {
		return r.secrets.GetResourcePolicy(ctx, &secretsmanager.GetResourcePolicyInput{SecretId: &arn}, func(o *secretsmanager.Options) { o.Region = region })
	})
	switch {
	case failed != nil:
		return nil, failed
	case sdk.ToString(answer.ARN) != arn:
		return nil, answeredWithout(call, of, "the ARN of that secret")
	case answer.ResourcePolicy == nil:
		return nil, nil
	}
	policy, failed := plainDocument(call, of, "default", answer.ResourcePolicy)
	return []PolicyDocument{policy}, failed
}

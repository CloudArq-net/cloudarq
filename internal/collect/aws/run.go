package aws

import (
	"context"
	"io"

	"github.com/aws/aws-sdk-go-v2/service/organizations"
	"github.com/aws/aws-sdk-go-v2/service/s3control"
)

// PolicyReader reads the policies that decide what an account's roles may do:
// the roles' own, the guardrails of the accounts those roles are in or ask
// something of, and what the buckets, KMS keys and secrets they ask for have
// themselves. All its calls to Organizations keep one pace, which another
// reader knows nothing of: use one reader at a time for an Organization.
type PolicyReader struct {
	roles     roleReader
	accounts  guardrailReader
	resources resourceReader
}

// NewPolicyReader reads through the clients of IAM, Organizations, S3, S3
// Control, KMS and Secrets Manager, each with credentials of the caller's
// account. Buckets, keys and secrets are asked about in their own regions,
// whatever region those clients were made for. Without the client of
// Organizations no guardrail is read, and without that of S3 Control no
// account's Block Public Access, and each says so. No line and no reason that a
// run gives names the caller. It names each call on explain before it is made,
// unless explain is nil.
func NewPolicyReader(roles rolePolicyCalls, guardrails guardrailCalls, buckets bucketCalls, blocks accountCalls, keys keyCalls, secrets secretCalls, caller Caller, explain io.Writer) *PolicyReader {
	// A nil client held as one of these interfaces is not nil itself.
	if client, is := guardrails.(*organizations.Client); is && client == nil {
		guardrails = nil
	}
	if client, is := blocks.(*s3control.Client); is && client == nil {
		blocks = nil
	}
	naming := &callNaming{to: explain, caller: caller, within: callBound}
	return &PolicyReader{
		roles:     roleReader{calls: roles, naming: naming},
		accounts:  guardrailReader{calls: guardrails, caller: caller.Account, naming: naming, pace: callPace{clock: wallClock{}}},
		resources: resourceReader{buckets: buckets, blocks: blocks, keys: keys, secrets: secrets, caller: caller.Account, naming: naming},
	}
}

// PolicyReading is what one run read, each list in the order it was asked for.
type PolicyReading struct {
	Roles    []RolePolicies
	Accounts []AccountGuardrails
	Buckets  []BucketFacts
	Keys     []KeyFacts
	Secrets  []SecretFacts
}

// Read is one run: it reads the policies of each role, known by the RoleName
// and the RoleId that ListRoles gave, the guardrails of each account, and the
// buckets, and the KMS keys and the secrets by their ARNs. Name everything of
// a run in one call, since what two calls read did not hold together. A role
// that needs no guardrail is read with no account named for it.
func (r *PolicyReader) Read(ctx context.Context, roles []Role, accounts []string, buckets []Bucket, keys, secrets []string) PolicyReading {
	ofRoles := &rolesRun{reader: &r.roles, asked: roles}
	ofAccounts := &accountsRun{reader: &r.accounts, asked: accounts}
	ofResources := &resourcesRun{reader: &r.resources, buckets: buckets, keys: keys, secrets: secrets}
	readThenConfirm(ctx, ofRoles, ofAccounts, ofResources)
	out := PolicyReading{Roles: ofRoles.read, Accounts: ofAccounts.read}
	out.Buckets, out.Keys, out.Secrets = ofResources.facts()
	return out
}

// twoReadings is one kind of thing a run reads.
type twoReadings interface {
	// readAll reads everything of the kind for the first time.
	readAll(context.Context)
	// confirmAll asks AWS again for all that decides each answer readAll
	// gave, and makes what is not the same, or cannot be read again, not read.
	confirmAll(context.Context)
}

// readThenConfirm is what makes the layers of a run hold together. AWS gives
// no reading of them all at one moment, and a Deny that moves meanwhile, from
// one layer, role, account or resource to another, can be in none of the
// answers though it held all the time. So a run reads everything, then
// confirms everything that decides an answer, and what is not the same both
// times is not read.
//
// Call the end of the whole first reading T. Everything is read once before T
// and once after it, and what is the same both times was so at T. So all that
// a run calls read held at that one moment, and a Deny that held at every
// moment is in the layer it was in at T. That is true only while no kind is
// confirmed before every kind was read, and no second reading is answered
// from what the first one kept, but for what AWS says never changes.
//
// It still cannot see a change that was made and undone between the two
// readings of a thing, nor one that AWS does not show yet: a change to IAM, to
// Organizations or to Secrets Manager takes "time to become visible from all
// possible endpoints", and AWS does not say how much. S3's "Bucket
// configurations have an eventual consistency model", and so has KMS.
// https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot.html
// https://docs.aws.amazon.com/organizations/latest/userguide/orgs_troubleshoot.html
// https://docs.aws.amazon.com/secretsmanager/latest/userguide/troubleshoot.html
// https://docs.aws.amazon.com/AmazonS3/latest/userguide/Welcome.html
// https://docs.aws.amazon.com/kms/latest/developerguide/accessing-kms.html
func readThenConfirm(ctx context.Context, kinds ...twoReadings) {
	for _, kind := range kinds {
		kind.readAll(ctx)
	}
	for _, kind := range kinds {
		kind.confirmAll(ctx)
	}
}

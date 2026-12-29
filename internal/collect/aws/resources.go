package aws

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
)

// Fact is what is known of a setting that is either so or not. The zero
// value is FactNotKnown, which is neither: a setting nobody read is not one
// that is off.
type Fact int

const (
	FactNotKnown Fact = iota
	FactYes
	FactNo
)

// factRead is one fact as a run holds it: known, or not known and why. One
// that was not asked for is neither.
type factRead struct {
	is  Fact
	why *unread
}

func factOf(is Fact, failed *unread) factRead { return factRead{is, failed} }

// confirmed is what is left of a fact when AWS is asked for it again, as a
// layer's is. One that is not known is not asked for. of is what it is a fact
// of, for the reason.
func (f factRead) confirmed(of string, again func() (Fact, *unread)) factRead {
	if f.is == FactNotKnown {
		return f
	}
	switch is, failed := again(); {
	case failed != nil:
		return factRead{why: failed}
	case is != f.is:
		return factRead{why: changedMeanwhile(of)}
	}
	return f
}

// changedMeanwhile is why something of a resource that two readings did not
// give the same is not read.
func changedMeanwhile(of string) *unread {
	return unreadLimit(of + " changed while the policies were read")
}

// askedAgain is what is left of a resource's policies when AWS is asked for
// them again. A layer that was not read is not asked for.
func (l PolicyLayer) askedAgain(of string, again func() ([]PolicyDocument, *unread)) PolicyLayer {
	if l.state == LayerNotRead {
		return l
	}
	return l.confirmed(layerOf(again()), of)
}

// Bucket is a general purpose bucket, the account that owns it and the region
// it is in, all three given by whoever asks.
type Bucket struct{ Name, Account, Region string }

// BucketFacts is what was read of one bucket. Refused and Limits are the
// lines a bundle says it with, as a role's are: every part of a resource that
// was not read has one in one of the two.
type BucketFacts struct {
	Policy PolicyLayer
	// OwnerEnforced is whether its Object Ownership is the bucket owner
	// enforced setting, under which its access control lists count for
	// nothing and its owner owns every object in it.
	OwnerEnforced Fact
	// RestrictsPublicBuckets is whether RestrictPublicBuckets of S3's Block
	// Public Access bears on the bucket: yes when it is on at any level that
	// was read, and no only when it was read at every level and is on at none.
	RestrictsPublicBuckets Fact
	Refused                []Refused
	Limits                 []string
}

// Grant is one grant on a KMS key, and holds nothing of it but this. It has no
// exported field, so an encoder that does not ask its methods finds nothing.
type Grant struct {
	id string
	// grantee is behind a pointer for the reason a PolicyDocument's text is.
	grantee     *string
	operations  []string
	constrained bool
	// constraints is a digest of what the grant is constrained by, for a
	// second reading to be held to. The words are a customer's and are not kept.
	constraints [sha256.Size]byte
}

// ID is the grant's id.
func (g Grant) ID() string { return g.id }

// Grantee is who holds the grant, as KMS gives it: a principal's ARN, or
// an AWS service principal, which "might correspond to several different
// grantee principals, such as an IAM user, IAM role, or AWS account".
// https://docs.aws.amazon.com/kms/latest/APIReference/API_ListGrants.html
func (g Grant) Grantee() string { return sdk.ToString(g.grantee) }

// Operations is what the grant allows, as KMS names it, "Decrypt", by name.
func (g Grant) Operations() []string { return slices.Clone(g.operations) }

// Constrained is whether the grant has any constraint at all.
func (g Grant) Constrained() bool { return g.constrained }

var errGrantsNotWritten = errors.New("a grant is read to be evaluated and has no written form")

// Format prints the grant's id, whatever the verb, and never who holds it:
// an ARN can name a person.
func (g Grant) Format(f fmt.State, _ rune) { fmt.Fprintf(f, "grant %+q", g.id) }

// MarshalText refuses, to encoding/json and encoding/xml, which would write a
// grant with nothing in it. encoding/gob and encoding/asn1 refuse one
// themselves, since none of its fields is exported.
func (g Grant) MarshalText() ([]byte, error) { return nil, errGrantsNotWritten }

// GrantList is the grants on a key: read whole, read and empty, or not
// read. The zero value was not read. Compare two by what their methods give:
// reflect.DeepEqual finds no list that was read equal to any, itself included.
type GrantList struct {
	state LayerState
	why   *unread // as a layer's
	// grants is a func because fmt prints one as an address whatever the
	// verb. For %s and %q it prints what a pointer to a slice points to.
	grants func() []Grant
}

// grantsOf is a list of these grants, or one that was not read.
func grantsOf(grants []Grant, failed *unread) GrantList {
	switch {
	case failed != nil:
		return GrantList{why: failed}
	case len(grants) == 0:
		return GrantList{state: LayerNone}
	}
	return GrantList{state: LayerRead, grants: func() []Grant { return grants }}
}

// confirmed is what is left of the grants when AWS is asked for them again, as
// a layer's is.
func (l GrantList) confirmed(of string, again func() ([]Grant, *unread)) GrantList {
	if l.state == LayerNotRead {
		return l
	}
	switch grants, failed := again(); {
	case failed != nil:
		return GrantList{why: failed}
	case !sameGrants(l.Grants(), grants):
		return GrantList{why: changedMeanwhile(of)}
	}
	return l
}

// State is what is known of the grants.
func (l GrantList) State() LayerState { return l.state }

// Reason is why the grants were not read, and "" for a list that was. Like
// a layer's, it has none of AWS's words.
func (l GrantList) Reason() string { return reasonUnread(l.state == LayerNotRead, l.why) }

// Grants is every grant of a list that was read, and nil for any other.
func (l GrantList) Grants() []Grant {
	if l.grants == nil {
		return nil
	}
	return slices.Clone(l.grants())
}

// Format prints the grants as each prints itself, or that there are none, or
// why they were not read.
func (l GrantList) Format(f fmt.State, _ rune) {
	switch l.state {
	case LayerRead:
		fmt.Fprintf(f, "grants %v", l.grants())
	case LayerNone:
		fmt.Fprint(f, "no grants")
	default:
		fmt.Fprint(f, "grants not read: ", l.Reason())
	}
}

// MarshalText refuses: an empty list and one that was not read would both
// be written the same.
func (l GrantList) MarshalText() ([]byte, error) { return nil, errGrantsNotWritten }

// KeyFacts is what was read of one KMS key, with its lines as a bucket's.
type KeyFacts struct {
	// Policy is the key's policies, by the names KMS gives them: "default",
	// and "AWS_RAM" for a key shared through AWS RAM. "AWS KMS evaluates both
	// key policies together", so the layer is read only with both answers.
	// https://docs.aws.amazon.com/kms/latest/developerguide/determining-access-key-policy.html
	Policy PolicyLayer
	Grants GrantList
	// ManagedByAWS is whether the key's manager is AWS and not the customer.
	ManagedByAWS Fact
	Refused      []Refused
	Limits       []string
}

// SecretFacts is what was read of one secret, with its lines as a bucket's.
type SecretFacts struct {
	Policy  PolicyLayer
	Refused []Refused
	Limits  []string
}

// bucketCalls are the calls a bucket is read with. The permissions they ask
// are s3:GetBucketPolicy, s3:GetBucketOwnershipControls and, for the last,
// s3:GetBucketPublicAccessBlock.
// https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketPolicy.html
// https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketOwnershipControls.html
// https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetPublicAccessBlock.html
type bucketCalls interface {
	GetBucketPolicy(context.Context, *s3.GetBucketPolicyInput, ...func(*s3.Options)) (*s3.GetBucketPolicyOutput, error)
	GetBucketOwnershipControls(context.Context, *s3.GetBucketOwnershipControlsInput, ...func(*s3.Options)) (*s3.GetBucketOwnershipControlsOutput, error)
	GetPublicAccessBlock(context.Context, *s3.GetPublicAccessBlockInput, ...func(*s3.Options)) (*s3.GetPublicAccessBlockOutput, error)
}

// keyCalls are the calls a KMS key is read with, each under the permission
// of its own name. All three answer for a key AWS manages: its owner has
// permission to "view their key policies", DescribeKey runs "on a customer
// managed key or an AWS managed key", and ListGrants' page leaves out none.
// For a key of another account GetKeyPolicy's page says "Cross-account use:
// No", and the other two say yes.
// https://docs.aws.amazon.com/kms/latest/developerguide/concepts.html
// https://docs.aws.amazon.com/kms/latest/APIReference/API_GetKeyPolicy.html
// https://docs.aws.amazon.com/kms/latest/APIReference/API_ListGrants.html
// https://docs.aws.amazon.com/kms/latest/APIReference/API_DescribeKey.html
type keyCalls interface {
	GetKeyPolicy(context.Context, *kms.GetKeyPolicyInput, ...func(*kms.Options)) (*kms.GetKeyPolicyOutput, error)
	ListGrants(context.Context, *kms.ListGrantsInput, ...func(*kms.Options)) (*kms.ListGrantsOutput, error)
	DescribeKey(context.Context, *kms.DescribeKeyInput, ...func(*kms.Options)) (*kms.DescribeKeyOutput, error)
}

// secretCalls is the one call a secret is read with, under the permission of
// its own name.
// https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_GetResourcePolicy.html
type secretCalls interface {
	GetResourcePolicy(context.Context, *secretsmanager.GetResourcePolicyInput, ...func(*secretsmanager.Options)) (*secretsmanager.GetResourcePolicyOutput, error)
}

var (
	_ bucketCalls = (*s3.Client)(nil)
	_ keyCalls    = (*kms.Client)(nil)
	_ secretCalls = (*secretsmanager.Client)(nil)
)

// resourceReader reads buckets, KMS keys and secrets, each in its own region
// whatever region a client was made for. No part of one that was refused says
// anything of another part.
type resourceReader struct {
	buckets bucketCalls
	blocks  accountCalls // nil for a caller without them
	keys    keyCalls
	secrets secretCalls
	caller  string
	naming  *callNaming
}

// resourceReading is one reading of a run's resources, with each account's
// Block Public Access once however many buckets it bears on.
type resourceReading struct {
	*resourceReader
	accounts readOnce[string, Fact]
}

// resourcesRun is the buckets, the keys and the secrets of a run, for
// readThenConfirm.
type resourcesRun struct {
	reader        *resourceReader
	buckets       []Bucket
	keys, secrets []string

	ofBuckets []bucketParts
	ofKeys    []keyParts
	ofSecrets []PolicyLayer
}

func (r *resourcesRun) readAll(ctx context.Context) {
	first := resourceReading{resourceReader: r.reader}
	for _, asked := range r.buckets {
		r.ofBuckets = append(r.ofBuckets, first.bucket(ctx, asked))
	}
	for _, asked := range r.keys {
		r.ofKeys = append(r.ofKeys, first.key(ctx, asked))
	}
	for _, asked := range r.secrets {
		r.ofSecrets = append(r.ofSecrets, first.secret(ctx, asked))
	}
}

func (r *resourcesRun) confirmAll(ctx context.Context) {
	second := resourceReading{resourceReader: r.reader}
	for i, asked := range r.buckets {
		r.ofBuckets[i] = second.bucketAgain(ctx, asked, r.ofBuckets[i])
	}
	for i, asked := range r.keys {
		r.ofKeys[i] = second.keyAgain(ctx, asked, r.ofKeys[i])
	}
	for i, asked := range r.secrets {
		r.ofSecrets[i] = second.secretAgain(ctx, asked, r.ofSecrets[i])
	}
}

// facts is the resources as a run gives them, each kind in the order it was
// asked for.
func (r *resourcesRun) facts() (buckets []BucketFacts, keys []KeyFacts, secrets []SecretFacts) {
	for i, read := range r.ofBuckets {
		buckets = append(buckets, read.facts(r.reader.naming, r.buckets[i].Name))
	}
	for _, read := range r.ofKeys {
		keys = append(keys, read.facts(r.reader.naming))
	}
	for _, policy := range r.ofSecrets {
		facts := SecretFacts{Policy: policy}
		facts.Refused, facts.Limits = r.reader.naming.linesFor(policy.why)
		secrets = append(secrets, facts)
	}
	return buckets, keys, secrets
}

// notAskedAbout is a resource that was not named well enough to ask about.
func notAskedAbout(what, why string) *unread {
	return unreadLimit(what + " was not asked about: " + why)
}

// plainDocument is a policy that comes as the JSON text itself. S3 sends a
// bucket's as the whole body, so anything else that came in its place, or a
// body cut short, would be taken for one: what is not JSON, or is not an
// object with a statement in it, was not read. Every other policy, once it is
// that text, is held to the same. "This element is required"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_statement.html),
// and an empty list of them is no policy either: "A JSON policy must include a
// statement"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-reference-policy-checks.html),
// which is written in braces, alone or in a list
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_grammar.html).
// Those pages do not say whether the case of the element's name counts, so any
// is taken, and what is in a statement, or beside it, is for the engine to
// judge.
func plainDocument(call, of, name string, text *string) (PolicyDocument, *unread) {
	switch {
	case sdk.ToString(text) == "":
		return PolicyDocument{}, answeredWithout(call, of, "the document")
	case !utf8.ValidString(*text) || !json.Valid([]byte(*text)):
		return PolicyDocument{}, unreadLimit(call + " gave " + of + " in a form that is not JSON text")
	}
	var policy struct{ Statement json.RawMessage }
	if err := json.Unmarshal([]byte(*text), &policy); err != nil || !holdsStatement(policy.Statement) {
		return PolicyDocument{}, unreadLimit(call + " gave " + of + " in a form that is not a policy")
	}
	return PolicyDocument{name: name, text: sdk.String(*text)}, nil
}

// holdsStatement is whether an element, which is JSON or not there, is a
// statement or a list with one in it.
func holdsStatement(element json.RawMessage) bool {
	list := []json.RawMessage{element}
	if bytes.HasPrefix(element, []byte("[")) {
		_ = json.Unmarshal(element, &list) // a list that is JSON is always one of these
	}
	return slices.ContainsFunc(list, func(item json.RawMessage) bool { return bytes.HasPrefix(item, []byte("{")) })
}

// regionalARN is the region and the account of an ARN of the service whose
// resource begins with kind and goes on, or not one.
func regionalARN(arn, service, kind string) (region, account string, is bool) {
	fields := strings.SplitN(arn, ":", 6)
	if len(fields) != 6 || fields[0] != "arn" || slices.Contains(fields, "") || fields[2] != service {
		return "", "", false
	}
	name, is := strings.CutPrefix(fields[5], kind)
	return fields[3], fields[4], is && name != ""
}

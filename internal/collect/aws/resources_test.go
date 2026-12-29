package aws

import (
	"bytes"
	"context"
	"encoding/asn1"
	"encoding/gob"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go-v2/service/s3control"
	controltypes "github.com/aws/aws-sdk-go-v2/service/s3control/types"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/smithy-go"
)

const (
	otherAccount = "111122223333"
	keyARNRead   = "arn:aws:kms:eu-west-1:" + account + ":key/1234abcd-12ab-34cd-56ef-1234567890ab"
	secretRead   = "arn:aws:secretsmanager:ap-south-1:" + account + ":secret:orders-a1b2c3"
	bucketText   = `{"Statement":[{"Sid":"KeepOutBucket","Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"*"}]}`
	keyText      = `{"Statement":[{"Sid":"KeepOutKey","Effect":"Allow","Principal":{"AWS":"*"},"Action":"kms:*","Resource":"*"}]}`
	sharedText   = `{"Statement":[{"Sid":"KeepOutShared","Effect":"Allow","Principal":{"AWS":"111122223333"},"Action":"kms:Decrypt","Resource":"*"}]}`
	secretText   = `{"Statement":[{"Sid":"KeepOutSecret","Effect":"Allow","Principal":{"AWS":"111122223333"},"Action":"secretsmanager:GetSecretValue","Resource":"*"}]}`
)

var ordersBucket = Bucket{Name: "orders", Account: account, Region: "eu-central-1"}

// coded is AWS refusing a call with a code.
func coded(code string) error { return &smithy.GenericAPIError{Code: code, Message: "said by AWS"} }

// scriptedResources answers every call resources are read with from a
// script, and keeps what each was asked of, in which region and, of a bucket,
// for which owner.
type scriptedResources struct {
	mu           sync.Mutex
	asked        []string
	bucketPolicy func() (*string, error)
	ownership    func() (*s3types.OwnershipControls, error)
	bucketBlock  func() (*s3types.PublicAccessBlockConfiguration, error)
	accountBlock func(n int) (*controltypes.PublicAccessBlockConfiguration, error)
	keyPolicy    func(name string) (*string, error)
	grants       func(n int, marker string) (*kms.ListGrantsOutput, error)
	manager      func() (*kmstypes.KeyMetadata, error)
	secretPolicy func() (*secretsmanager.GetResourcePolicyOutput, error)
}

func (s *scriptedResources) ask(call, of string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.asked = append(s.asked, call+" "+of)
	n := 0
	for _, a := range s.asked {
		if strings.HasPrefix(a, call+" ") {
			n++
		}
	}
	return n
}

// regionOf is the region the options of one call send it to, from a client
// made for another.
func regionOf[O any](of func(*O) *string, options []func(*O)) string {
	var o O
	*of(&o) = "the client's own"
	for _, set := range options {
		set(&o)
	}
	return *of(&o)
}

func s3Region(options []func(*s3.Options)) string {
	return regionOf(func(o *s3.Options) *string { return &o.Region }, options)
}

func kmsRegion(options []func(*kms.Options)) string {
	return regionOf(func(o *kms.Options) *string { return &o.Region }, options)
}

func (s *scriptedResources) GetBucketPolicy(_ context.Context, in *s3.GetBucketPolicyInput, options ...func(*s3.Options)) (*s3.GetBucketPolicyOutput, error) {
	s.ask("GetBucketPolicy", *in.Bucket+" "+s3Region(options)+" "+sdk.ToString(in.ExpectedBucketOwner))
	policy, err := s.bucketPolicy()
	return &s3.GetBucketPolicyOutput{Policy: policy}, err
}

func (s *scriptedResources) GetBucketOwnershipControls(_ context.Context, in *s3.GetBucketOwnershipControlsInput, options ...func(*s3.Options)) (*s3.GetBucketOwnershipControlsOutput, error) {
	s.ask("GetBucketOwnershipControls", *in.Bucket+" "+s3Region(options)+" "+sdk.ToString(in.ExpectedBucketOwner))
	controls, err := s.ownership()
	return &s3.GetBucketOwnershipControlsOutput{OwnershipControls: controls}, err
}

func (s *scriptedResources) GetPublicAccessBlock(_ context.Context, in *s3.GetPublicAccessBlockInput, options ...func(*s3.Options)) (*s3.GetPublicAccessBlockOutput, error) {
	s.ask("GetPublicAccessBlock", *in.Bucket+" "+s3Region(options)+" "+sdk.ToString(in.ExpectedBucketOwner))
	block, err := s.bucketBlock()
	return &s3.GetPublicAccessBlockOutput{PublicAccessBlockConfiguration: block}, err
}

// scriptedAccounts is the script as S3 Control, whose call has the name of
// one of S3's.
type scriptedAccounts struct{ *scriptedResources }

func (s scriptedAccounts) GetPublicAccessBlock(_ context.Context, in *s3control.GetPublicAccessBlockInput, _ ...func(*s3control.Options)) (*s3control.GetPublicAccessBlockOutput, error) {
	block, err := s.accountBlock(s.ask("the account's GetPublicAccessBlock", sdk.ToString(in.AccountId)))
	return &s3control.GetPublicAccessBlockOutput{PublicAccessBlockConfiguration: block}, err
}

func (s *scriptedResources) GetKeyPolicy(_ context.Context, in *kms.GetKeyPolicyInput, options ...func(*kms.Options)) (*kms.GetKeyPolicyOutput, error) {
	s.ask("GetKeyPolicy", *in.KeyId+" "+kmsRegion(options)+" "+sdk.ToString(in.PolicyName))
	policy, err := s.keyPolicy(sdk.ToString(in.PolicyName))
	return &kms.GetKeyPolicyOutput{Policy: policy, PolicyName: in.PolicyName}, err
}

func (s *scriptedResources) ListGrants(_ context.Context, in *kms.ListGrantsInput, options ...func(*kms.Options)) (*kms.ListGrantsOutput, error) {
	out, err := s.grants(s.ask("ListGrants", fmt.Sprintf("%s %s %d", *in.KeyId, kmsRegion(options), sdk.ToInt32(in.Limit))), sdk.ToString(in.Marker))
	if out != nil {
		for i := range out.Grants {
			out.Grants[i].KeyId = in.KeyId
		}
	}
	return out, err
}

func (s *scriptedResources) DescribeKey(_ context.Context, in *kms.DescribeKeyInput, options ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
	s.ask("DescribeKey", *in.KeyId+" "+kmsRegion(options))
	key, err := s.manager()
	if key != nil {
		key.Arn = in.KeyId
	}
	return &kms.DescribeKeyOutput{KeyMetadata: key}, err
}

func (s *scriptedResources) GetResourcePolicy(_ context.Context, in *secretsmanager.GetResourcePolicyInput, options ...func(*secretsmanager.Options)) (*secretsmanager.GetResourcePolicyOutput, error) {
	s.ask("GetResourcePolicy", *in.SecretId+" "+regionOf(func(o *secretsmanager.Options) *string { return &o.Region }, options))
	return s.secretPolicy()
}

func accountBlockIs(on *bool) *controltypes.PublicAccessBlockConfiguration {
	return &controltypes.PublicAccessBlockConfiguration{RestrictPublicBuckets: on}
}

func ownedAs(settings ...s3types.ObjectOwnership) *s3types.OwnershipControls {
	out := &s3types.OwnershipControls{Rules: []s3types.OwnershipControlsRule{}}
	for _, setting := range settings {
		out.Rules = append(out.Rules, s3types.OwnershipControlsRule{ObjectOwnership: setting})
	}
	return out
}

func grantEntry(id string) kmstypes.GrantListEntry {
	return kmstypes.GrantListEntry{
		GrantId:          sdk.String(id),
		GranteePrincipal: sdk.String("arn:aws:iam::" + account + ":role/reader"),
		Operations:       []kmstypes.GrantOperation{"Decrypt", "DescribeKey"},
		Name:             sdk.String("a name nobody asked for"),
	}
}

// grantsListed is the last page of a list of grants.
func grantsListed(entries ...kmstypes.GrantListEntry) *kms.ListGrantsOutput {
	return &kms.ListGrantsOutput{Grants: append([]kmstypes.GrantListEntry{}, entries...)}
}

// everyResource is a bucket, a key and a secret, each part of them there and
// every call answered. The key is not shared through AWS RAM.
func everyResource() *scriptedResources {
	return &scriptedResources{
		bucketPolicy: func() (*string, error) { return sdk.String(bucketText), nil },
		ownership: func() (*s3types.OwnershipControls, error) {
			return ownedAs(s3types.ObjectOwnershipBucketOwnerEnforced), nil
		},
		bucketBlock: func() (*s3types.PublicAccessBlockConfiguration, error) {
			return &s3types.PublicAccessBlockConfiguration{RestrictPublicBuckets: sdk.Bool(false)}, nil
		},
		accountBlock: func(int) (*controltypes.PublicAccessBlockConfiguration, error) {
			return accountBlockIs(sdk.Bool(false)), nil
		},
		keyPolicy: func(name string) (*string, error) {
			if name == "default" {
				return sdk.String(keyText), nil
			}
			return nil, &kmstypes.NotFoundException{Message: sdk.String("No such policy exists")}
		},
		grants: func(int, string) (*kms.ListGrantsOutput, error) { return grantsListed(grantEntry("g1")), nil },
		manager: func() (*kmstypes.KeyMetadata, error) {
			return &kmstypes.KeyMetadata{KeyManager: kmstypes.KeyManagerTypeCustomer}, nil
		},
		secretPolicy: func() (*secretsmanager.GetResourcePolicyOutput, error) {
			return &secretsmanager.GetResourcePolicyOutput{ARN: sdk.String(secretRead), ResourcePolicy: sdk.String(secretText)}, nil
		},
	}
}

// reader reads through the script, the account's Block Public Access too.
func (s *scriptedResources) reader(explain io.Writer) *PolicyReader {
	return NewPolicyReader(nil, nil, s, scriptedAccounts{s}, s, s, Caller{Account: account}, explain)
}

// by is the same for a caller of whom more is known.
func (s *scriptedResources) by(caller Caller) *PolicyReader {
	return NewPolicyReader(nil, nil, s, scriptedAccounts{s}, s, s, caller, nil)
}

func (s *scriptedResources) bucket() BucketFacts { return bucketRead(s.reader(nil), ordersBucket) }
func (s *scriptedResources) key() KeyFacts       { return keyRead(s.reader(nil), keyARNRead) }
func (s *scriptedResources) secret() SecretFacts { return secretFacts(s.reader(nil), secretRead) }

// everything is a bucket, a key and a secret, read in one run.
func everything(r *PolicyReader) PolicyReading {
	return r.Read(context.Background(), nil, nil, []Bucket{ordersBucket}, []string{keyARNRead}, []string{secretRead})
}

// bucketRead, keyRead and secretFacts are each a run of one resource.
func bucketRead(r *PolicyReader, b Bucket) BucketFacts {
	return r.Read(context.Background(), nil, nil, []Bucket{b}, nil, nil).Buckets[0]
}

func keyRead(r *PolicyReader, arn string) KeyFacts {
	return r.Read(context.Background(), nil, nil, nil, []string{arn}, nil).Keys[0]
}

func secretFacts(r *PolicyReader, arn string) SecretFacts {
	return r.Read(context.Background(), nil, nil, nil, nil, []string{arn}).Secrets[0]
}

// lines holds what a read says it lacks to these calls refused, each as
// call=code, and to this many limits.
func lines(t *testing.T, had []Refused, limits []string, wantLimits int, refused ...string) {
	t.Helper()
	var calls []string
	for _, r := range had {
		calls = append(calls, r.Call+"="+r.Code)
	}
	if !slices.Equal(calls, refused) || len(limits) != wantLimits {
		t.Errorf("refused %q and limits %q, want %q and %d", calls, limits, refused, wantLimits)
	}
}

// eachLacks holds a bucket, a key and a secret to no call refused and this
// many limits each.
func eachLacks(t *testing.T, bucket BucketFacts, key KeyFacts, secret SecretFacts, limits int) {
	t.Helper()
	lines(t, bucket.Refused, bucket.Limits, limits)
	lines(t, key.Refused, key.Limits, limits)
	lines(t, secret.Refused, secret.Limits, limits)
}

func layerIsNone(t *testing.T, layer PolicyLayer) {
	t.Helper()
	if layer.State() != LayerNone || layer.Reason() != "" || layer.Policies() != nil {
		t.Errorf("state %v, reason %+q, want a layer that was read and holds nothing", layer.State(), layer.Reason())
	}
}

func grantsLost(t *testing.T, grants GrantList, says ...string) {
	t.Helper()
	if grants.State() != LayerNotRead || grants.Grants() != nil {
		t.Errorf("state %v with the grants %v, not a list that was not read", grants.State(), grants.Grants())
	}
	for _, words := range says {
		if !strings.Contains(grants.Reason(), words) {
			t.Errorf("the reason is %+q and does not say %+q", grants.Reason(), words)
		}
	}
}

func TestABucketAKeyAndASecretAreReadWhole(t *testing.T) {
	s := everyResource()
	bucket := s.bucket()
	layerReadAs(t, bucket.Policy, "bucket policy="+bucketText)
	if bucket.OwnerEnforced != FactYes || bucket.RestrictsPublicBuckets != FactNo {
		t.Errorf("enforced %v, restricted %v", bucket.OwnerEnforced, bucket.RestrictsPublicBuckets)
	}
	lines(t, bucket.Refused, bucket.Limits, 0)

	key := s.key()
	layerReadAs(t, key.Policy, "default="+keyText)
	want := []Grant{grantOf(grantEntry("g1"))}
	if key.Grants.State() != LayerRead || key.Grants.Reason() != "" || !reflect.DeepEqual(key.Grants.Grants(), want) || want[0].Grantee() != "arn:aws:iam::"+account+":role/reader" || key.ManagedByAWS != FactNo {
		t.Errorf("grants %v %+v, managed by AWS %v", key.Grants.State(), key.Grants.Grants(), key.ManagedByAWS)
	}
	lines(t, key.Refused, key.Limits, 0)

	secret := s.secret()
	layerReadAs(t, secret.Policy, "default="+secretText)
	lines(t, secret.Refused, secret.Limits, 0)
}

// A bucket is asked for as its owner's, so another account's bucket under
// the name is AWS's refusal and not an answer.
func TestEachCallGoesToTheRegionOfItsResource(t *testing.T) {
	s := everyResource()
	everything(s.reader(nil))
	bucket, key := "orders eu-central-1 "+account, keyARNRead+" eu-west-1"
	want := []string{
		"GetBucketPolicy " + bucket, "GetBucketOwnershipControls " + bucket, "GetPublicAccessBlock " + bucket,
		"the account's GetPublicAccessBlock " + account,
		"GetKeyPolicy " + key + " AWS_RAM", "GetKeyPolicy " + key + " default", "ListGrants " + key + " 100", "DescribeKey " + key,
		"GetResourcePolicy " + secretRead + " ap-south-1",
	}
	want = append(want, want...) // everything once, and then everything again
	if !slices.Equal(s.asked, want) {
		t.Errorf("asked\n%s\nwant\n%s", strings.Join(s.asked, "\n"), strings.Join(want, "\n"))
	}
}

func TestADocumentThatIsNotJSONTextIsNotReadAndNotQuoted(t *testing.T) {
	for name, text := range map[string]string{
		"bytes that are not text": `{"Sid":"` + keptOut + "\xff\"}",
		"a document cut short":    bucketText[:len(bucketText)-1],
		"another kind of page":    "<html>" + keptOut + "</html>",
	} {
		t.Run(name, func(t *testing.T) {
			bucket, key, secret := everyDocumentIs(text)
			layerLost(t, bucket.Policy, "s3:GetBucketPolicy", "not JSON text")
			layerLost(t, key.Policy, "kms:GetKeyPolicy", "not JSON text")
			layerLost(t, secret.Policy, "secretsmanager:GetResourcePolicy", "not JSON text")
			eachLacks(t, bucket, key, secret, 1)
			if said := fmt.Sprintf("%+v %+v %+v", bucket, key, secret); strings.Contains(said, keptOut) {
				t.Errorf("the document is quoted: %s", said)
			}
		})
	}
}

// noPolicies are JSON, and hold no statement: "A JSON policy must include a
// statement"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-reference-policy-checks.html),
// and one is written in braces
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_grammar.html).
var noPolicies = map[string]string{
	"null":                      `null`,
	"a string":                  `"` + keptOut + `"`,
	"a number":                  `1`,
	"an empty list":             `[]`,
	"a policy in a list":        `[` + bucketText + `]`,
	"an object with nothing":    `{}`,
	"a message":                 `{"message":"` + keptOut + `"}`,
	"a policy inside a message": `{"message":` + bucketText + `}`,
	"a list of no statement":    `{"Version":"2012-10-17","Id":"` + keptOut + `","Statement":[]}`,
	"a statement that is null":  `{"Statement":null}`,
	"a statement that is text":  `{"Statement":"` + keptOut + `"}`,
	"a list of no object":       `{"Statement":[null,"` + keptOut + `",[]]}`,
}

func TestJSONThatIsNotAPolicyIsNotReadAndNotQuoted(t *testing.T) {
	for name, text := range noPolicies {
		t.Run(name, func(t *testing.T) {
			bucket, key, secret := everyDocumentIs(text)
			for _, layer := range []PolicyLayer{bucket.Policy, key.Policy, secret.Policy} {
				layerLost(t, layer, "in a form that is not a policy")
			}
			eachLacks(t, bucket, key, secret, 1)
			if said := fmt.Sprintf("%+v %+v %+v", bucket, key, secret); strings.Contains(said, keptOut) {
				t.Errorf("the document is quoted: %s", said)
			}
		})
	}
}

// What the engine can read, and what it refuses for a reason of its own, is
// all handed to it as it came.
func TestAPolicyIsReadHoweverItIsSpelled(t *testing.T) {
	for _, text := range []string{
		`{"Version":"2012-10-17","Id":"a","Statement":[{}]}`,
		`{"Statement":{"Effect":"Deny","Principal":"*","Action":"*","Resource":"*"}}`,
		" \r\n{ \"Statement\" : [ {} ] }\n",
		`{"statement":[{}]}`, `{"STATEMENT":[{}]}`, `{"\u0053tatement":[{}]}`,
		`{"Statement":[1,{}]}`, `{"Statement":[{}],"Statement":[{}]}`, `{"Other":1,"Statement":[{}]}`,
	} {
		bucket, key, secret := everyDocumentIs(text)
		layerReadAs(t, bucket.Policy, "bucket policy="+text)
		layerReadAs(t, key.Policy, "default="+text+"\nAWS_RAM="+text)
		layerReadAs(t, secret.Policy, "default="+text)
	}
}

// everyDocumentIs is a bucket, a key and a secret, each answered with this
// text for every policy.
func everyDocumentIs(text string) (BucketFacts, KeyFacts, SecretFacts) {
	s := everyResource()
	s.bucketPolicy = func() (*string, error) { return &text, nil }
	s.keyPolicy = func(string) (*string, error) { return &text, nil }
	s.secretPolicy = func() (*secretsmanager.GetResourcePolicyOutput, error) {
		return &secretsmanager.GetResourcePolicyOutput{ARN: sdk.String(secretRead), ResourcePolicy: &text}, nil
	}
	return s.bucket(), s.key(), s.secret()
}

// What reads an object, a secret's value or a ciphertext is on none of these
// interfaces, and the readers hold AWS's clients by nothing else.
func TestTheResourceReaderCanMakeTheseCallsAndNoOther(t *testing.T) {
	held := reflect.TypeFor[resourceReader]()
	want := map[string][]string{
		"buckets": {"GetBucketOwnershipControls", "GetBucketPolicy", "GetPublicAccessBlock"},
		"keys":    {"DescribeKey", "GetKeyPolicy", "ListGrants"},
		"secrets": {"GetResourcePolicy"},
		// S3 Control can change an account's settings, make access points and
		// run jobs.
		"blocks": {"GetPublicAccessBlock"},
	}
	found := 0
	for i := range held.NumField() {
		field := held.Field(i)
		if field.Type.Kind() != reflect.Interface {
			if strings.Contains(field.Type.String(), "Client") {
				t.Errorf("the field %s holds a client whole", field.Name)
			}
			continue
		}
		var calls []string
		for m := range field.Type.NumMethod() {
			calls = append(calls, field.Type.Method(m).Name)
		}
		if !slices.Equal(calls, want[field.Name]) {
			t.Errorf("%s may call %q, want %q", field.Name, calls, want[field.Name])
		}
		found++
	}
	if found != len(want) {
		t.Errorf("%d interfaces are held, want %d", found, len(want))
	}
}

func TestEveryCallForAResourceIsNamedBeforeItIsMadeAndNoDocumentIs(t *testing.T) {
	var explained bytes.Buffer
	s := everyResource()
	before := func(call string) {
		if said := strings.Split(strings.TrimSpace(explained.String()), "\n"); !strings.HasPrefix(said[len(said)-1], "cloudarq-collect: calling "+call+": ") {
			t.Errorf("%s was made after %+q", call, said[len(said)-1])
		}
	}
	was := everyResource()
	s.bucketPolicy = func() (*string, error) { before("s3:GetBucketPolicy"); return was.bucketPolicy() }
	s.ownership = func() (*s3types.OwnershipControls, error) {
		before("s3:GetBucketOwnershipControls")
		return was.ownership()
	}
	s.bucketBlock = func() (*s3types.PublicAccessBlockConfiguration, error) {
		before("s3:GetPublicAccessBlock")
		return was.bucketBlock()
	}
	s.accountBlock = func(n int) (*controltypes.PublicAccessBlockConfiguration, error) {
		before("s3control:GetPublicAccessBlock")
		return was.accountBlock(n)
	}
	s.keyPolicy = func(name string) (*string, error) { before("kms:GetKeyPolicy"); return was.keyPolicy(name) }
	s.grants = func(n int, m string) (*kms.ListGrantsOutput, error) {
		before("kms:ListGrants")
		return was.grants(n, m)
	}
	s.manager = func() (*kmstypes.KeyMetadata, error) { before("kms:DescribeKey"); return was.manager() }
	s.secretPolicy = func() (*secretsmanager.GetResourcePolicyOutput, error) {
		before("secretsmanager:GetResourcePolicy")
		return was.secretPolicy()
	}
	everything(s.reader(&explained))
	if n := strings.Count(explained.String(), "\n"); n != 18 || len(s.asked) != 18 {
		t.Errorf("%d calls and %d lines, want 18 of each:\n%s", len(s.asked), n, explained.String())
	}
	if strings.Contains(explained.String(), keptOut) {
		t.Errorf("a document is explained:\n%s", explained.String())
	}
}

func TestWhatWasReadOfAResourceHasNoWrittenFormAndPrintsNoDocument(t *testing.T) {
	s := everyResource()
	bucket, key, secret := s.bucket(), s.key(), s.secret()
	for _, v := range []any{bucket, key, secret, &bucket, GrantList{}, key.Grants} {
		if said := fmt.Sprintf("%v %+v %#v %s", v, v, v, v); strings.Contains(said, keptOut) {
			t.Errorf("a %T prints a document: %s", v, said)
		}
		out, err := json.Marshal(v)
		if !errors.Is(err, errNoWrittenForm) && !errors.Is(err, errGrantsNotWritten) {
			t.Errorf("a %T was written as %s, error %v", v, out, err)
		}
	}
}

// TestWhatWasReadHasNoWrittenForm: an encoder that wrote one of these would
// keep a policy or a person, or write what was not read as what is empty.
func TestWhatWasReadHasNoWrittenForm(t *testing.T) {
	text := `{"Statement":"` + keptOut + `"}`
	document := PolicyDocument{name: "p", text: &text}
	grant := Grant{id: "g1", grantee: sdk.String(keptOut), operations: []string{"Decrypt"}}
	held := map[string]any{
		"a grant":                      grant,
		"grants not read":              GrantList{},
		"no grants":                    GrantList{state: LayerNone},
		"grants":                       GrantList{state: LayerRead, grants: func() []Grant { return []Grant{grant} }},
		"a policy":                     document,
		"a layer not read":             PolicyLayer{},
		"an empty layer":               PolicyLayer{state: LayerNone},
		"a layer":                      PolicyLayer{state: LayerRead, policies: []PolicyDocument{document}},
		"guardrails not read":          GuardrailPath{},
		"guardrails that are not used": GuardrailPath{state: GuardrailsOff},
		"a bucket":                     BucketFacts{Policy: PolicyLayer{state: LayerRead, policies: []PolicyDocument{document}}},
		"a key":                        KeyFacts{Grants: GrantList{state: LayerRead, grants: func() []Grant { return []Grant{grant} }}},
		"a secret":                     SecretFacts{},
		"a role":                       RolePolicies{},
		"an account":                   AccountGuardrails{},
	}
	asGob := func(v any) ([]byte, error) {
		var b bytes.Buffer
		err := gob.NewEncoder(&b).Encode(v)
		return b.Bytes(), err
	}
	// Two types embedded side by side hide each other's methods, so an encoder
	// asks neither and writes what it can reach, which is nothing.
	type besideALayer struct {
		Grant
		PolicyLayer
	}
	type besideAList struct {
		Grant
		GrantList
	}
	embedded := map[string]any{
		"a grant beside a layer": besideALayer{Grant: grant},
		"a grant beside a list":  besideAList{Grant: grant},
	}
	for encoder, write := range map[string]func(any) ([]byte, error){"JSON": json.Marshal, "XML": xml.Marshal, "gob": asGob, "ASN.1": asn1.Marshal} {
		for name, v := range held {
			if out, err := write(v); err == nil || strings.Contains(err.Error(), keptOut) {
				t.Errorf("%s is written in %s as %q, error %v", name, encoder, out, err)
			}
		}
		for name, v := range embedded {
			if out, err := write(v); strings.Contains(string(out)+fmt.Sprint(err), keptOut) {
				t.Errorf("%s is written in %s as %q, error %v", name, encoder, out, err)
			}
		}
	}
}

// A grant names a person, and what it holds is put on a page one part at a
// time, never by printing it.
func TestAGrantPrintsItsIDAndHasNoWrittenForm(t *testing.T) {
	grant := Grant{id: "g1", grantee: sdk.String("arn:aws:iam::" + account + ":user/" + keptOut), operations: []string{keptOut}, constrained: true}
	key := KeyFacts{Grants: GrantList{state: LayerRead, grants: func() []Grant { return []Grant{grant} }}}
	verbs := []string{"%v", "%+v", "%#v", "%s", "%q", "%d", "%x"}
	for name, v := range map[string]any{
		"a value": grant, "a pointer": &grant, "in a slice": []Grant{grant}, "pointers in a slice": []*Grant{&grant},
		"in a map": map[string]Grant{"a": grant}, "in a field": struct{ Held Grant }{grant}, "in a list in a field": struct{ Held []Grant }{[]Grant{grant}},
		"in a list of grants": key.Grants, "in a key": key, "in a pointer to a key": &key,
	} {
		for _, verb := range verbs {
			if said := fmt.Sprintf(verb, v); strings.Contains(said, keptOut) || strings.Contains(said, fmt.Sprintf("%x", keptOut)) || !strings.Contains(said, `grant "g1"`) {
				t.Errorf("%s, %s prints as %s", name, verb, said)
			}
		}
		if out, err := json.Marshal(v); err == nil || strings.Contains(err.Error(), keptOut) {
			t.Errorf("%s is written as %s, error %v", name, out, err)
		}
	}
	for name, write := range map[string]func(any) ([]byte, error){"JSON": json.Marshal, "XML": xml.Marshal} {
		if out, err := write(grant); !errors.Is(err, errGrantsNotWritten) {
			t.Errorf("a grant is written in %s as %s, error %v", name, out, err)
		}
	}
	// fmt asks nothing of what is in an unexported field, and prints a grant's
	// operations there.
	kept := grant
	kept.operations = []string{"Decrypt"}
	for name, v := range map[string]any{
		"a key": struct{ facts KeyFacts }{key}, "a pointer to a key": struct{ facts *KeyFacts }{&key}, "a list": struct{ list GrantList }{key.Grants},
		"a grant": struct{ grant Grant }{kept}, "a pointer to a grant": struct{ grant *Grant }{&kept}, "a slice": struct{ grants []Grant }{[]Grant{kept}},
	} {
		for _, verb := range verbs {
			if said := fmt.Sprintf(verb, v); strings.Contains(said, keptOut) || strings.Contains(said, fmt.Sprintf("%x", keptOut)) {
				t.Errorf("%s in an unexported field, %s prints as %s", name, verb, said)
			}
		}
	}
}

func TestAListOfGrantsPrintsWhetherItWasRead(t *testing.T) {
	for want, list := range map[string]GrantList{
		"grants not read: nothing was said of it": {},
		"grants not read: a reason":               {why: unreadLimit("a reason")},
		"no grants":                               {state: LayerNone},
		`grants [grant "g1" grant "\u0261"]`:      {state: LayerRead, grants: func() []Grant { return []Grant{{id: "g1"}, {id: "\u0261"}} }},
	} {
		if said := fmt.Sprintf("%+v", list); said != want {
			t.Errorf("printed as %s, want %s", said, want)
		}
	}
}

func TestWhoeverTakesTheGrantsCannotChangeTheList(t *testing.T) {
	grants := everyResource().key().Grants
	taken := grants.Grants()
	taken[0].Operations()[0], taken[0] = "Sign", Grant{}
	if again := grants.Grants(); again[0].ID() != "g1" || again[0].Operations()[0] != "Decrypt" {
		t.Errorf("the list changed: %v, %q", again, again[0].Operations())
	}
}

// A resource's policy is what was checked, whatever becomes of the answer it
// came in.
func TestAResourcesPolicyIsKeptWhateverBecomesOfTheAnswer(t *testing.T) {
	const was = `{"Statement":[{}]}`
	answer := was
	got, failed := plainDocument("s3:GetBucketPolicy", "the bucket", "bucket policy", &answer)
	if failed != nil {
		t.Fatal(failed.reason)
	}
	if answer = "changed"; got.Text() != was {
		t.Error("the policy held changed with the answer it came in")
	}
}

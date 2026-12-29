package aws

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
)

// wired is a server standing in for the three services. Each call is answered
// by the name of what it asks: an S3 subresource, or the operation of the
// others, and "GetKeyPolicy default" with the policy's name.
type wired struct {
	server  *httptest.Server
	answers map[string]wireAnswer
	sent    []string // to which host, and signed for which region and service
}

type wireAnswer struct {
	status int
	body   string
}

func s3Error(code string) string {
	return `<?xml version="1.0" encoding="UTF-8"?><Error><Code>` + code + `</Code><Message>said by S3</Message></Error>`
}

// wire answers everything whole, but for what a test then changes.
func wire(t *testing.T) *wired {
	w := &wired{answers: map[string]wireAnswer{
		"policy":                {200, bucketText},
		"ownershipControls":     {200, `<OwnershipControls xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Rule><ObjectOwnership>BucketOwnerEnforced</ObjectOwnership></Rule></OwnershipControls>`},
		"publicAccessBlock":     {200, `<PublicAccessBlockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><BlockPublicAcls>true</BlockPublicAcls><RestrictPublicBuckets>true</RestrictPublicBuckets></PublicAccessBlockConfiguration>`},
		"GetKeyPolicy default":  {200, fmt.Sprintf(`{"Policy":%q,"PolicyName":"default"}`, keyText)},
		"GetKeyPolicy AWS_RAM":  {400, `{"__type":"NotFoundException","message":"No such policy exists"}`},
		"ListGrants":            {200, `{"Grants":[{"KeyId":"` + keyARNRead + `","GrantId":"g1","GranteePrincipal":"arn:aws:iam::123456789012:role/reader","Operations":["Decrypt"],"Name":""}],"Truncated":false}`},
		"ListGrants after page": {200, `{"Grants":[],"Truncated":false}`},
		"DescribeKey":           {200, `{"KeyMetadata":{"Arn":"` + keyARNRead + `","KeyId":"1234abcd-12ab-34cd-56ef-1234567890ab","KeyManager":"AWS"}}`},
		"GetResourcePolicy":     {200, fmt.Sprintf(`{"ARN":%q,"Name":"orders","ResourcePolicy":%q}`, secretRead, secretText)},
	}}
	w.server = httptest.NewServer(http.HandlerFunc(func(to http.ResponseWriter, r *http.Request) {
		asked := strings.TrimSuffix(r.URL.RawQuery, "=")
		if target := r.Header.Get("X-Amz-Target"); target != "" {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
			}
			_, asked, _ = strings.Cut(target, ".")
			switch {
			case strings.Contains(string(body), `"PolicyName":"AWS_RAM"`):
				asked += " AWS_RAM"
			case strings.Contains(string(body), `"PolicyName":"default"`):
				asked += " default"
			case strings.Contains(string(body), `"Marker":"page"`):
				asked += " after page"
			}
			to.Header().Set("Content-Type", "application/x-amz-json-1.1")
		}
		answer, known := w.answers[asked]
		if !known {
			t.Errorf("asked for %+q", asked)
		}
		to.WriteHeader(answer.status)
		fmt.Fprint(to, answer.body)
	}))
	t.Cleanup(w.server.Close)
	return w
}

// Do sends a request meant for AWS to the server, and keeps where it was
// going.
func (w *wired) Do(r *http.Request) (*http.Response, error) {
	scope := strings.Split(r.Header.Get("Authorization"), "/")
	w.sent = append(w.sent, r.URL.Host+" "+strings.Join(scope[2:4], " "))
	at, err := url.Parse(w.server.URL)
	if err != nil {
		return nil, err
	}
	r.URL.Scheme, r.URL.Host = at.Scheme, at.Host
	return http.DefaultTransport.RoundTrip(r)
}

// reader is AWS's own clients, made for a region none of the resources is in,
// with blocks for S3 Control's.
func (w *wired) reader(blocks accountCalls) *PolicyReader {
	as := credentials.NewStaticCredentialsProvider("test", "test", "")
	return NewPolicyReader(nil, nil,
		s3.New(s3.Options{Region: "us-east-1", HTTPClient: w, Credentials: as, RetryMaxAttempts: 1}), blocks,
		kms.New(kms.Options{Region: "us-east-1", HTTPClient: w, Credentials: as, RetryMaxAttempts: 1}),
		secretsmanager.New(secretsmanager.Options{Region: "us-east-1", HTTPClient: w, Credentials: as, RetryMaxAttempts: 1}),
		Caller{Account: account}, nil)
}

func (w *wired) bucket() BucketFacts { return bucketRead(w.reader(nil), ordersBucket) }
func (w *wired) key() KeyFacts       { return keyRead(w.reader(nil), keyARNRead) }
func (w *wired) secret() SecretFacts { return secretFacts(w.reader(nil), secretRead) }

func TestResourcesReadTheSameFromTheWireAndFromTheirOwnRegions(t *testing.T) {
	w := wire(t)
	got := everything(w.reader(nil))
	bucket, key, secret := got.Buckets[0], got.Keys[0], got.Secrets[0]
	layerReadAs(t, bucket.Policy, "bucket policy="+bucketText)
	layerReadAs(t, key.Policy, "default="+keyText)
	layerReadAs(t, secret.Policy, "default="+secretText)
	if bucket.OwnerEnforced != FactYes || bucket.RestrictsPublicBuckets != FactYes || key.ManagedByAWS != FactYes {
		t.Errorf("enforced %v, restricted %v, managed by AWS %v", bucket.OwnerEnforced, bucket.RestrictsPublicBuckets, key.ManagedByAWS)
	}
	if grants := key.Grants.Grants(); len(grants) != 1 || grants[0].ID() != "g1" || grants[0].Constrained() {
		t.Errorf("grants %+v, %s", grants, key.Grants.Reason())
	}
	eachLacks(t, bucket, key, secret, 0)
	bucketAt, keyAt := "orders.s3.eu-central-1.amazonaws.com eu-central-1 s3", "kms.eu-west-1.amazonaws.com eu-west-1 kms"
	want := []string{bucketAt, bucketAt, bucketAt, keyAt, keyAt, keyAt, keyAt, "secretsmanager.ap-south-1.amazonaws.com ap-south-1 secretsmanager"}
	want = append(want, want...)
	if !slices.Equal(w.sent, want) {
		t.Errorf("sent to\n%s\nwant\n%s", strings.Join(w.sent, "\n"), strings.Join(want, "\n"))
	}
}

// The client follows S3's redirects, and one that never comes to an end is
// followed for a few requests. The server stops sending it on after 60, for a
// client that would not.
func TestACallThatIsSentOnForEverIsStopped(t *testing.T) {
	var sent atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if sent.Add(1) > 60 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Location", r.URL.String())
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	client := s3.New(s3.Options{
		Region: "us-east-1", BaseEndpoint: sdk.String(server.URL), UsePathStyle: true, HTTPClient: awshttp.NewBuildableClient(),
		Credentials: credentials.NewStaticCredentialsProvider("test", "test", ""),
	})
	reader := NewPolicyReader(nil, nil, client, nil, nil, nil, Caller{Account: account}, nil)
	_, failed := reader.resources.bucketPolicy(context.Background(), ordersBucket)
	if n := sent.Load(); n > 21 {
		t.Errorf("%d requests were sent", n)
	}
	if want := "the call was still being sent on after 20 requests, so the collector stopped it there"; failed == nil || failed.refused.Code != unanswered || failed.refused.Message != want {
		t.Errorf("the call came back with %+v", failed)
	}
}

// A redirect that ends is followed, as before.
func TestACallThatIsSentOnOnceIsAnswered(t *testing.T) {
	var sent atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if sent.Add(1) == 1 {
			w.Header().Set("Location", r.URL.String())
			w.WriteHeader(http.StatusTemporaryRedirect)
			return
		}
		fmt.Fprint(w, bucketText)
	}))
	defer server.Close()
	client := s3.New(s3.Options{
		Region: "us-east-1", BaseEndpoint: sdk.String(server.URL), UsePathStyle: true, HTTPClient: awshttp.NewBuildableClient(),
		Credentials: credentials.NewStaticCredentialsProvider("test", "test", ""),
	})
	reader := NewPolicyReader(nil, nil, client, nil, nil, nil, Caller{Account: account}, nil)
	if policies, failed := reader.resources.bucketPolicy(context.Background(), ordersBucket); failed != nil || len(policies) != 1 {
		t.Errorf("%d policies after %d requests, and %+v", len(policies), sent.Load(), failed)
	}
}

// S3 has nothing but a code in a body to tell "there is none" from "no": a
// status alone, which is what an answer with no body has, says neither.
func TestS3SaysThereIsNoneOnlyByItsCode(t *testing.T) {
	const policy, ownership, block = "s3:GetBucketPolicy=", "s3:GetBucketOwnershipControls=", "s3:GetPublicAccessBlock="
	all := func(code string) []string { return []string{policy + code, ownership + code, block + code} }
	for name, c := range map[string]struct {
		answers map[string]wireAnswer // by subresource, and "" for every one
		none    bool
		refused []string
	}{
		"each one's own code": {none: true, answers: map[string]wireAnswer{
			"policy": {404, s3Error("NoSuchBucketPolicy")}, "ownershipControls": {404, s3Error("OwnershipControlsNotFoundError")},
			"publicAccessBlock": {404, s3Error("NoSuchPublicAccessBlockConfiguration")},
		}},
		"404 with no body":            {answers: map[string]wireAnswer{"": {404, ""}}, refused: all("NotFound")},
		"no such bucket":              {answers: map[string]wireAnswer{"": {404, s3Error("NoSuchBucket")}}, refused: all("NoSuchBucket")},
		"403 with no body":            {answers: map[string]wireAnswer{"": {403, ""}}, refused: all("Forbidden")},
		"301 with no body":            {answers: map[string]wireAnswer{"": {301, ""}}, refused: all("MovedPermanently")},
		"another region's bucket":     {answers: map[string]wireAnswer{"": {301, s3Error("PermanentRedirect")}}, refused: all("PermanentRedirect")},
		"signed for another region":   {answers: map[string]wireAnswer{"": {400, s3Error("AuthorizationHeaderMalformed")}}, refused: all("AuthorizationHeaderMalformed")},
		"another account's policy":    {answers: map[string]wireAnswer{"": {405, s3Error("MethodNotAllowed")}}, refused: all("MethodNotAllowed")},
		"200 with no body":            {answers: map[string]wireAnswer{"": {200, ""}}, refused: all(unanswered)},
		"an error that is not XML":    {answers: map[string]wireAnswer{"": {404, "&;"}}, refused: all(unanswered)},
		"settings that are not XML":   {answers: map[string]wireAnswer{"": {200, "<A>&" + keptOut + ";"}, "policy": {404, ""}}, refused: []string{policy + "NotFound", ownership + unanswered, block + unanswered}},
		"a code meant for another":    {answers: map[string]wireAnswer{"": {404, s3Error("NoSuchLifecycleConfiguration")}}, refused: all("NoSuchLifecycleConfiguration")},
		"settings with nothing in it": {answers: map[string]wireAnswer{"policy": {404, s3Error("NoSuchBucketPolicy")}, "ownershipControls": {200, "<OwnershipControls/>"}, "publicAccessBlock": {200, "<PublicAccessBlockConfiguration/>"}}, refused: []string{ownership + unanswered, block + unanswered}},
	} {
		t.Run(name, func(t *testing.T) {
			w := wire(t)
			for _, call := range []string{"policy", "ownershipControls", "publicAccessBlock"} {
				answer, own := c.answers[call]
				if !own {
					answer = c.answers[""]
				}
				w.answers[call] = answer
			}
			got := bucketRead(w.reader(scriptedAccounts{everyResource()}), ordersBucket)
			limits := 0
			if c.none {
				limits = 1 // the access control lists, which count then
			}
			lines(t, got.Refused, got.Limits, limits, c.refused...)
			if c.none {
				layerIsNone(t, got.Policy)
				if got.OwnerEnforced != FactNo || got.RestrictsPublicBuckets != FactNo {
					t.Errorf("enforced %v, restricted %v", got.OwnerEnforced, got.RestrictsPublicBuckets)
				}
				return
			}
			if got.Policy.State() == LayerNone && len(c.refused) == 3 {
				t.Error("the policy is said to be none")
			}
			if got.OwnerEnforced != FactNotKnown || got.RestrictsPublicBuckets != FactNotKnown {
				t.Errorf("enforced %v, restricted %v, want neither known", got.OwnerEnforced, got.RestrictsPublicBuckets)
			}
			if said := fmt.Sprintf("%+v", got); strings.Contains(said, keptOut) {
				t.Errorf("the answer is quoted: %s", said)
			}
		})
	}
}

// S3 gives a policy as the whole body, so a 200 with something else in it,
// or with the body cut off, comes from AWS's client as a policy.
func TestABodyThatIsNotAPolicyIsNotABucketsPolicy(t *testing.T) {
	for _, body := range []string{s3Error("InternalError"), bucketText[:40]} {
		w := wire(t)
		w.answers["policy"] = wireAnswer{200, body}
		layerLost(t, w.bucket().Policy, "s3:GetBucketPolicy", "not JSON text")
	}
}

func TestJSONFromTheWireThatIsNotAPolicyIsNotRead(t *testing.T) {
	const message = `{"message":"Forbidden"}`
	w := wire(t)
	w.answers["policy"] = wireAnswer{200, message}
	w.answers["GetKeyPolicy default"] = wireAnswer{200, fmt.Sprintf(`{"Policy":%q,"PolicyName":"default"}`, message)}
	w.answers["GetResourcePolicy"] = wireAnswer{200, fmt.Sprintf(`{"ARN":%q,"Name":"orders","ResourcePolicy":%q}`, secretRead, message)}
	for _, layer := range []PolicyLayer{w.bucket().Policy, w.key().Policy, w.secret().Policy} {
		layerLost(t, layer, "in a form that is not a policy")
	}
}

// What an answer holds reaches its decoder's error by more ways than one
// type of error, so none of the decoder's words are kept.
func TestNoWordOfAnAnswerThatCouldNotBeReadIsKept(t *testing.T) {
	const unread = "what came in answer could not be read; it is not quoted, since it can hold a policy"
	for name, answer := range map[string]wireAnswer{
		"an unknown encoding":           {400, `<?xml version="1.0" encoding="` + keptOut + `"?><Error/>`},
		"an unknown encoding, answered": {200, `<?xml version="1.0" encoding="` + keptOut + `"?><A/>`},
		"an unknown version":            {400, `<?xml version="` + keptOut + `"?><Error/>`},
		"an element left open":          {400, `<` + keptOut + `>`},
		"JSON for XML":                  {400, `{"` + keptOut + `":1}`},
	} {
		t.Run(name, func(t *testing.T) {
			w := wire(t)
			for call := range w.answers {
				w.answers[call] = answer
			}
			w.answers["policy"] = wireAnswer{400, answer.body}
			bucket, key, secret := w.bucket(), w.key(), w.secret()
			for _, refused := range slices.Concat(bucket.Refused, key.Refused, secret.Refused) {
				if refused.Code == unanswered && refused.Message != unread {
					t.Errorf("%s says %+q", refused.Call, refused.Message)
				}
			}
			if said := fmt.Sprintf("%+v %+v %+v", bucket, key, secret); strings.Contains(said, keptOut) {
				t.Errorf("the answer is quoted: %s", said)
			}
		})
	}
}

// A call that no server answered carries a response with no status in AWS's
// client, and its words are the network's.
func TestACallThatNeverReachedAWSSaysWhy(t *testing.T) {
	client := s3.New(s3.Options{
		Region: "us-east-1", RetryMaxAttempts: 1, Credentials: credentials.NewStaticCredentialsProvider("test", "test", ""),
		HTTPClient: doer(func(*http.Request) (*http.Response, error) {
			return nil, &net.OpError{Op: "dial", Err: errors.New("no route to host")}
		}),
	})
	got := bucketRead(NewPolicyReader(nil, nil, client, nil, nil, nil, Caller{Account: account}, nil), ordersBucket)
	if len(got.Refused) != 3 || got.Refused[0].Code != unanswered || !strings.Contains(got.Refused[0].Message, "no route to host") {
		t.Errorf("refused %+v", got.Refused)
	}
}

// S3 also redirects with 307, which AWS's client follows. The request it
// sends on to another host has no signature, and S3 refuses one without.
func TestARedirectToAnotherHostIsARefusal(t *testing.T) {
	signed := false
	elsewhere := httptest.NewServer(http.HandlerFunc(func(to http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			signed = true
			to.WriteHeader(404)
			fmt.Fprint(to, s3Error("NoSuchBucketPolicy"))
			return
		}
		to.WriteHeader(403)
		fmt.Fprint(to, s3Error("AccessDenied"))
	}))
	defer elsewhere.Close()
	first := httptest.NewServer(http.HandlerFunc(func(to http.ResponseWriter, r *http.Request) {
		http.Redirect(to, r, strings.Replace(elsewhere.URL, "127.0.0.1", "localhost", 1)+r.URL.RequestURI(), http.StatusTemporaryRedirect)
	}))
	defer first.Close()
	client := s3.New(s3.Options{
		Region: "us-east-1", BaseEndpoint: sdk.String(first.URL), UsePathStyle: true, RetryMaxAttempts: 1,
		HTTPClient: awshttp.NewBuildableClient(), Credentials: credentials.NewStaticCredentialsProvider("test", "test", ""),
	})
	got := bucketRead(NewPolicyReader(nil, nil, client, nil, nil, nil, Caller{Account: account}, nil), ordersBucket)
	layerLost(t, got.Policy, "was refused: AccessDenied")
	if signed || got.OwnerEnforced != FactNotKnown || got.RestrictsPublicBuckets != FactNotKnown {
		t.Errorf("signed %v, enforced %v, restricted %v", signed, got.OwnerEnforced, got.RestrictsPublicBuckets)
	}
}

func TestAKeysAnswersFromTheWireThatHoldNothingAreNotReadAsNone(t *testing.T) {
	const policy, list, describe = "kms:GetKeyPolicy=" + unanswered, "kms:ListGrants=" + unanswered, "kms:DescribeKey=" + unanswered
	for name, body := range map[string]string{"no body": "", "an empty object": "{}"} {
		t.Run(name, func(t *testing.T) {
			w := wire(t)
			for _, call := range []string{"GetKeyPolicy default", "ListGrants", "DescribeKey"} {
				w.answers[call] = wireAnswer{200, body}
			}
			got := w.key()
			layerLost(t, got.Policy, "without the document")
			grantsLost(t, got.Grants, "without a list")
			lines(t, got.Refused, got.Limits, 0, policy, list, describe)
			if got.ManagedByAWS != FactNotKnown {
				t.Errorf("managed by AWS is %v", got.ManagedByAWS)
			}
		})
	}
	w := wire(t)
	w.answers["ListGrants"] = wireAnswer{200, `{"Grants":[],"Truncated":false}`}
	if got := w.key(); got.Grants.State() != LayerNone {
		t.Errorf("an empty list is in state %v: %s", got.Grants.State(), got.Grants.Reason())
	}
}

func TestGrantsFromTheWireAreEveryPageOrNone(t *testing.T) {
	w := wire(t)
	first := `{"Grants":[{"KeyId":"` + keyARNRead + `","GrantId":"g1","GranteePrincipal":"arn:aws:iam::123456789012:role/reader","Operations":["Decrypt"],"Constraints":{"SomethingNew":"KeepOut"}}],"NextMarker":"page","Truncated":true}`
	w.answers["ListGrants"] = wireAnswer{200, first}
	if got := w.key().Grants.Grants(); len(got) != 1 || !got[0].Constrained() {
		t.Errorf("a constraint the client does not know is read as none: %+v", got)
	}
	w.answers["ListGrants after page"] = wireAnswer{400, `{"__type":"AccessDeniedException","message":"not authorized"}`}
	got := w.key()
	grantsLost(t, got.Grants, "page 2", "was refused: AccessDeniedException")
	lines(t, got.Refused, got.Limits, 0, "kms:ListGrants=AccessDeniedException")
}

func TestASecretsAnswerFromTheWireIsNoneOnlyWithTheSecretsARN(t *testing.T) {
	named := fmt.Sprintf(`{"ARN":%q,"Name":"orders"`, secretRead)
	for name, c := range map[string]struct {
		body string
		want LayerState
	}{
		"no policy":          {named + `}`, LayerNone},
		"no body":            {"", LayerNotRead},
		"an empty object":    {"{}", LayerNotRead},
		"a policy of null":   {named + `,"ResourcePolicy":null}`, LayerNone},
		"what is not JSON":   {keptOut, LayerNotRead},
		"a policy cut short": {named + `,"ResourcePolicy":"KeepOut`, LayerNotRead},
	} {
		t.Run(name, func(t *testing.T) {
			w := wire(t)
			w.answers["GetResourcePolicy"] = wireAnswer{200, c.body}
			got := w.secret()
			if got.Policy.State() != c.want {
				t.Errorf("state %v, want %v: %s", got.Policy.State(), c.want, got.Policy.Reason())
			}
			if said := fmt.Sprintf("%+v", got); strings.Contains(said, keptOut) {
				t.Errorf("the answer is quoted: %s", said)
			}
		})
	}
}

// The metadata service that gives a machine its credentials is not the
// service that was called: its answer holds no policy, and says what to mend.
func TestCredentialsThatCouldNotBeFetchedAreTheReason(t *testing.T) {
	metadata := httptest.NewServer(http.NotFoundHandler())
	defer metadata.Close()
	for name, value := range map[string]string{
		"AWS_EC2_METADATA_SERVICE_ENDPOINT": metadata.URL, "AWS_EC2_METADATA_DISABLED": "false",
		"AWS_CONFIG_FILE": "/dev/null", "AWS_SHARED_CREDENTIALS_FILE": "/dev/null",
		"AWS_PROFILE": "", "AWS_ACCESS_KEY_ID": "", "AWS_SECRET_ACCESS_KEY": "", "AWS_WEB_IDENTITY_TOKEN_FILE": "",
		"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "", "AWS_CONTAINER_CREDENTIALS_FULL_URI": "",
	} {
		t.Setenv(name, value)
	}
	from, err := config.LoadDefaultConfig(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	w := wire(t)
	client := s3.New(s3.Options{Region: "us-east-1", RetryMaxAttempts: 1, Credentials: from.Credentials, HTTPClient: w})
	got := bucketRead(NewPolicyReader(nil, nil, client, nil, nil, nil, Caller{Account: account}, nil), ordersBucket)
	if len(got.Refused) != 3 || got.Refused[0].Code != unanswered || !strings.Contains(got.Refused[0].Message, "no EC2 IMDS role found") || len(w.sent) != 0 {
		t.Errorf("sent %q, refused %+v", w.sent, got.Refused)
	}
}

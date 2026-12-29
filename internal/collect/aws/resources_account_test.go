package aws

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3control"
)

// accountWire is AWS's own S3 Control client against one answer, and what it
// sent.
func accountWire(t *testing.T, status int, body string) (accountCalls, *[]string) {
	sent := &[]string{}
	server := httptest.NewServer(http.HandlerFunc(func(to http.ResponseWriter, _ *http.Request) {
		to.WriteHeader(status)
		_, _ = io.WriteString(to, body)
	}))
	t.Cleanup(server.Close)
	at, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	client := s3control.New(s3control.Options{Region: "eu-west-1", RetryMaxAttempts: 1,
		Credentials: credentials.NewStaticCredentialsProvider("test", "test", ""),
		HTTPClient: doer(func(r *http.Request) (*http.Response, error) {
			*sent = append(*sent, r.Method+" "+r.URL.Host+r.URL.Path+" of "+r.Header.Get("X-Amz-Account-Id"))
			r.URL.Scheme, r.URL.Host = at.Scheme, at.Host
			return http.DefaultTransport.RoundTrip(r)
		})})
	return client, sent
}

type doer func(*http.Request) (*http.Response, error)

func (d doer) Do(r *http.Request) (*http.Response, error) { return d(r) }

func accountBlock(restrict string) string {
	return `<?xml version="1.0" encoding="UTF-8"?><PublicAccessBlockConfiguration xmlns="http://awss3control.amazonaws.com/doc/2018-08-20/"><BlockPublicAcls>true</BlockPublicAcls>` + restrict + `</PublicAccessBlockConfiguration>`
}

// Every state of the account's own setting, for a bucket whose own is off.
func TestTheAccountsBlockPublicAccessFromTheWire(t *testing.T) {
	for name, c := range map[string]struct {
		status int
		body   string
		want   Fact
		says   string
		sent   int // an answer that was not read is not asked for again
	}{
		"on":                 {200, accountBlock("<RestrictPublicBuckets>true</RestrictPublicBuckets>"), FactYes, "", 2},
		"off":                {200, accountBlock("<RestrictPublicBuckets>false</RestrictPublicBuckets>"), FactNo, "", 2},
		"left out":           {200, accountBlock(""), FactNotKnown, "answered without RestrictPublicBuckets", 1},
		"an empty body":      {200, "", FactNotKnown, "RestrictPublicBuckets", 1},
		"nothing configured": {404, `<ErrorResponse><Error><Code>NoSuchPublicAccessBlockConfiguration</Code><Message>m</Message></Error></ErrorResponse>`, FactNo, "", 2},
		"refused":            {403, `<ErrorResponse><Error><Code>AccessDenied</Code><Message>m</Message></Error></ErrorResponse>`, FactNotKnown, "AccessDenied", 1},
		"another encoding":   {400, `<?xml version="1.0" encoding="unavailable"?><Error/>`, FactNotKnown, "could not be read", 1},
		"a page":             {503, "<html><body>Service &unavailable;", FactNotKnown, "s3control:GetPublicAccessBlock", 1},
	} {
		t.Run(name, func(t *testing.T) {
			w := wire(t)
			w.answers["publicAccessBlock"] = wireAnswer{200, accountBlock("<RestrictPublicBuckets>false</RestrictPublicBuckets>")}
			blocks, sent := accountWire(t, c.status, c.body)
			got := bucketRead(w.reader(blocks), ordersBucket)
			if got.RestrictsPublicBuckets != c.want {
				t.Errorf("restricts public buckets: %v, want %v; %+v %q", got.RestrictsPublicBuckets, c.want, got.Refused, got.Limits)
			}
			said := ""
			for _, refused := range got.Refused {
				said += refused.Call + " " + refused.Code + " " + refused.Message + "\n"
			}
			if (said == "") != (c.says == "") || !strings.Contains(said, c.says) || strings.Contains(said, "unavailable") {
				t.Errorf("the lines say %+q, want %+q in them and nothing of a page", said, c.says)
			}
			if want := "GET " + account + ".s3-control.eu-west-1.amazonaws.com/v20180820/configuration/publicAccessBlock of " + account; len(*sent) != c.sent || slices.ContainsFunc(*sent, func(to string) bool { return to != want }) {
				t.Errorf("sent %q, want %q %d times", *sent, want, c.sent)
			}
		})
	}
}

// The account's id is a part of the host's name the call goes to.
func TestAnAccountThatIsNotTwelveDigitsIsNotAskedFor(t *testing.T) {
	for _, id := range notAccounts {
		blocks, sent := accountWire(t, 200, accountBlock("<RestrictPublicBuckets>false</RestrictPublicBuckets>"))
		got := bucketRead(wire(t).reader(blocks), Bucket{Name: "orders", Account: id, Region: "eu-west-1"})
		if got.RestrictsPublicBuckets != FactNotKnown || len(*sent) != 0 {
			t.Errorf("%q: %v, sent %q", id, got.RestrictsPublicBuckets, *sent)
		}
	}
}

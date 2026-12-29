package aws

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// dated is the stand answering GetCallerIdentity as AWS does, with its own
// hour in the Date header, the nth answer with the nth of dates and the last
// with every one after; "" sends no header.
type dated struct {
	inProcess
	dates []string
	asked int
}

func (d *dated) Do(r *http.Request) (*http.Response, error) {
	answer, err := d.inProcess.Do(r)
	if err != nil {
		return nil, err
	}
	if date := d.dates[min(d.asked, len(d.dates)-1)]; date != "" {
		answer.Header.Set("Date", date)
	}
	d.asked++
	return answer, nil
}

// Two files of one account are put in order by the hour each carries, so a
// file from a computer whose clock is wrong would count as older than one
// made before it, or as newer than one made after. The hour is therefore
// AWS's, and the computer's only where AWS gave none that can be read.
func TestTheFileCarriesTheHourOfAWSAndNotTheComputers(t *testing.T) {
	const hour = "Sat, 26 Dec 2026 21:07:42 GMT"
	right := time.Date(2026, 12, 26, 21, 7, 42, 0, time.UTC)
	for _, c := range []struct {
		what     string
		computer time.Time
		date     string
		want     time.Time
	}{
		{"a clock five hours slow", right.Add(-5 * time.Hour), hour, right},
		{"a clock 23 hours fast", right.Add(23 * time.Hour), hour, right},
		{"a clock that is right, in a zone of its own", right.In(time.FixedZone("", 2*60*60)), hour, right},
		{"an answer with no hour", stamp, "", stamp},
		{"an answer with no hour, to a computer in a zone of its own", right.In(time.FixedZone("", 2*60*60)), "", right},
		{"an answer whose hour cannot be read", stamp, "yesterday evening", stamp},
	} {
		t.Run(c.what, func(t *testing.T) {
			s := standing(t)
			r := reader(s, nil)
			r.Clock = func() time.Time { return c.computer }
			r.STS = sts.New(r.STS.Options(), func(o *sts.Options) { o.HTTPClient = &dated{inProcess: inProcess{s}, dates: []string{c.date}} })
			bundle, err := r.Collect(context.Background())
			if err != nil {
				t.Fatalf("Collect: %v", err)
			}
			if bundle.CollectedAt != c.want.UTC() {
				t.Fatalf("the file carries %v, and the hour is %v", bundle.CollectedAt, c.want.UTC())
			}
			if bundle.Partial() || bundle.Roles() != 1 {
				t.Fatalf("a whole read of one role reads as partial %v with %d roles", bundle.Partial(), bundle.Roles())
			}
		})
	}
}

// AWS refuses a request signed with an hour too far from its own, and the
// SDK signs it again with AWS's: the file carries the hour of the answer
// that named the account.
func TestTheHourIsThatOfTheAnswerAWSGaveOnceTheRequestWasSignedAgain(t *testing.T) {
	s := standing(t)
	answered, asks := s.identity, 0
	s.identity = func() (int, string) {
		if asks++; asks == 1 {
			return 403, refusedXML("SignatureDoesNotMatch", "Signature expired: 20261226T160740Z is now earlier than 20261226T205240Z (20261226T210740Z - 15 min.)")
		}
		return answered()
	}
	r := reader(s, nil)
	r.STS = sts.New(r.STS.Options(), func(o *sts.Options) {
		o.HTTPClient = &dated{inProcess: inProcess{s}, dates: []string{"Sat, 26 Dec 2026 21:07:40 GMT", "Sat, 26 Dec 2026 21:07:42 GMT"}}
		o.RetryMaxAttempts = 2
		o.Retryer = retry.NewStandard(func(o *retry.StandardOptions) {
			o.Backoff = retry.BackoffDelayerFunc(func(int, error) (time.Duration, error) { return 0, nil })
		})
	})
	bundle, err := r.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if want := time.Date(2026, 12, 26, 21, 7, 42, 0, time.UTC); asks != 2 || bundle.CollectedAt != want {
		t.Fatalf("asked %d times, the file carries %v, and the hour is %v", asks, bundle.CollectedAt, want)
	}
}

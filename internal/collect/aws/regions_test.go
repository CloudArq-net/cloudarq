package aws

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/aws/smithy-go"
)

// The Regions the account has: with LastUse, the collector asks
// account:ListRegions, through Reader.Regions, and keeps every Region it
// answers with its opt status, so a reader says a role unused only where
// AWS tracks each Region the account may use it in.

// listing is a RegionLister that answers regions, or err, and counts the
// times it was asked.
type listing struct {
	regions []Region
	err     error
	asked   int
}

func (l *listing) ListRegions(context.Context) ([]Region, error) {
	l.asked++
	return slices.Clone(l.regions), l.err
}

// regionsRead collects the stand's account with LastUse as given and the
// lister given as Reader.Regions, each role's GetRole and job answering as
// lastUseOf has them.
func regionsRead(t *testing.T, lastUse bool, lister RegionLister, explain *bytes.Buffer) Bundle {
	t.Helper()
	s := standing(t)
	s.getRole = func(name string) (int, string) { return gotRoleXML(name, ``) }
	s.generate = func(arn string) (int, string) { return generatedXML("job-" + arn[strings.LastIndex(arn, "/")+1:]) }
	s.details = func(string, string, int) (int, string) { return completedXML(false, "") }
	r := reader(s, explain)
	r.LastUse, r.Regions = lastUse, lister
	bundle, err := r.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	return bundle
}

var threeRegions = []Region{
	{RegionName: "us-east-1", RegionOptStatus: "ENABLED_BY_DEFAULT"},
	{RegionName: "ca-west-1", RegionOptStatus: "DISABLED"},
	{RegionName: "eu-south-2", RegionOptStatus: "ENABLED"},
}

// With LastUse, account:ListRegions is named and asked once, and every
// Region it answers is kept as "regions", as AWS names its members, in the
// order AWS answered them, disabled ones among them.
func TestWithLastUseTheAccountsRegionsAreAskedAndKept(t *testing.T) {
	lister := &listing{regions: threeRegions}
	var explained bytes.Buffer
	bundle := regionsRead(t, true, lister, &explained)
	if lister.asked != 1 || bundle.Regions == nil || !slices.Equal(*bundle.Regions, threeRegions) {
		t.Fatalf("asked %d times, kept %v", lister.asked, bundle.Regions)
	}
	if !strings.Contains(explained.String(), "cloudarq-collect: calling account:ListRegions: ") {
		t.Errorf("the call is not named:\n%s", explained.String())
	}
	var out bytes.Buffer
	if err := bundle.Encode(&out); err != nil {
		t.Fatal(err)
	}
	var written struct {
		Regions []map[string]any `json:"regions"`
	}
	if err := json.Unmarshal(out.Bytes(), &written); err != nil || len(written.Regions) != 3 ||
		written.Regions[1]["RegionName"] != "ca-west-1" || written.Regions[1]["RegionOptStatus"] != "DISABLED" || len(written.Regions[1]) != 2 {
		t.Fatalf("the bundle writes the Regions as %v (%v):\n%s", written.Regions, err, out.String())
	}
	if bundle.Partial() {
		t.Errorf("a read of the Regions made the bundle partial: %v %v", bundle.Refused, bundle.Limits)
	}
}

// A refused ListRegions is a line in refused, in AWS's code and words, and
// the bundle carries no regions: a reader takes that for Regions not read,
// never an account with none. So is an answer with no Region, which AWS
// never gives: every account has the Regions AWS enables by default.
func TestARefusedListRegionsIsALineAndNoRegionIsKept(t *testing.T) {
	for _, c := range []struct {
		name       string
		lister     *listing
		code, says string
	}{
		{"refused", &listing{err: &smithy.GenericAPIError{Code: "AccessDeniedException", Message: "User: arn:aws:iam::123456789012:user/reader is not authorized to perform: account:ListRegions"}},
			"AccessDeniedException", "is not authorized to perform: account:ListRegions"},
		{"never answered", &listing{err: errors.New("connection reset")}, unanswered, "connection reset"},
		{"no Region", &listing{regions: []Region{}}, unanswered, "AWS answered without a Region"},
	} {
		bundle := regionsRead(t, true, c.lister, nil)
		at := slices.IndexFunc(bundle.Refused, func(r Refused) bool { return r.Call == "account:ListRegions" })
		if bundle.Regions != nil || at < 0 || bundle.Refused[at].Code != c.code || !strings.Contains(bundle.Refused[at].Message, c.says) {
			t.Errorf("%s: regions %v, refused %+v", c.name, bundle.Regions, bundle.Refused)
			continue
		}
		var out bytes.Buffer
		if err := bundle.Encode(&out); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out.String(), `"regions"`) {
			t.Errorf("%s: the bundle writes regions:\n%s", c.name, out.String())
		}
	}
	// the person who made the call is taken out of AWS's words, as from
	// every refusal
	bundle := regionsRead(t, true, &listing{err: &smithy.GenericAPIError{Code: "AccessDeniedException", Message: "User: arn:aws:iam::123456789012:user/reader is not authorized"}}, nil)
	for _, r := range bundle.Refused {
		if strings.Contains(r.Message, "user/reader") {
			t.Errorf("the refusal names the caller: %+v", r)
		}
	}
}

// Without LastUse, or with no lister, nothing is asked and the bundle
// carries no regions.
func TestWithoutLastUseOrAListerNoRegionIsAsked(t *testing.T) {
	lister := &listing{regions: threeRegions}
	if bundle := regionsRead(t, false, lister, nil); lister.asked != 0 || bundle.Regions != nil {
		t.Errorf("without LastUse: asked %d times, kept %v", lister.asked, bundle.Regions)
	}
	var explained bytes.Buffer
	if bundle := regionsRead(t, true, nil, &explained); bundle.Regions != nil || strings.Contains(explained.String(), "ListRegions") {
		t.Errorf("with no lister: kept %v, named:\n%s", bundle.Regions, explained.String())
	}
}

// AWS answers no more Regions than it has. A list of more is none of its, which
// the engine would refuse the whole bundle for: it is a line, and no Region is
// kept.
func TestMoreRegionsThanAWSCanHaveAreNotKept(t *testing.T) {
	regions := make([]Region, mostRegions+1)
	for i := range regions {
		regions[i] = Region{RegionName: "eu-test-" + strconv.Itoa(i+1), RegionOptStatus: "ENABLED"}
	}
	bundle := regionsRead(t, true, &listing{regions: regions}, nil)
	if bundle.Regions != nil || len(bundle.Refused) != 1 || bundle.Refused[0] != (Refused{Call: regionsCall, Code: unanswered, Message: "AWS answered 101 Regions, more than it can have"}) {
		t.Errorf("one more than the most: refused %+v, regions kept %t", bundle.Refused, bundle.Regions != nil)
	}
	if bundle := regionsRead(t, true, &listing{regions: regions[:mostRegions]}, nil); bundle.Partial() || bundle.Regions == nil || len(*bundle.Regions) != mostRegions {
		t.Errorf("the most: refused %+v, regions kept %t", bundle.Refused, bundle.Regions != nil)
	}
}

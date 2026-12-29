package aws

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestAServiceIsHandedItsRoleOnlyWhereItsPagesWereReadForWhoElseCanUseIt:
// that a role is passed to a service proves whose resources it acts for,
// and nothing about who sets it going. So each Handed row was read for two
// things more, whether another account can make the service act and whether
// people who sign in to it or strangers can, and
// testdata/aws-services/handed.json holds the answer, the sentences and the
// day. Somebody outside may set going what the account set up, as a caller
// of a public API does; a service of which somebody outside chooses what
// runs with the role, as CodeBuild building a stranger's pull request, is
// not Handed, and is the only kind read and left out. A row says of other
// accounts what the readings do: that one can set it going, or that none
// can. A name a list of
// AWS's does not hold is a reading as well, on a list known by a name it
// does hold.
// scripts/aws-services/check.py holds each to AWS's page as it stands.
func TestAServiceIsHandedItsRoleOnlyWhereItsPagesWereReadForWhoElseCanUseIt(t *testing.T) {
	type side struct {
		Reach    string
		Readings []struct{ Quote, Absent, Source, Read string }
	}
	var read struct {
		Lists    map[string]string
		Services []struct {
			Service                           string
			OtherAccounts, PeopleAndStrangers side
		}
	}
	doc, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "aws-services", "handed.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(doc, &read); err != nil {
		t.Fatal(err)
	}
	const chooses = "chooses what runs"
	reaches := []string{"nobody", "not said", "sets going", "the account's own people", chooses}
	var may, left, others []string
	for _, s := range read.Services {
		for name, side := range map[string]side{"other accounts": s.OtherAccounts, "people and strangers": s.PeopleAndStrangers} {
			if !slices.Contains(reaches, side.Reach) || len(side.Readings) == 0 {
				t.Errorf("%s, %s: reach %q on %d readings, want one of %q on at least one", s.Service, name, side.Reach, len(side.Readings), reaches)
			}
			for _, r := range side.Readings {
				if (r.Quote == "") == (r.Absent == "") || !strings.HasPrefix(r.Source, "https://docs.aws.amazon.com/") || !strings.HasSuffix(r.Source, ".html") {
					t.Errorf("%s, %s: %+v is not one sentence of a page of AWS's, or one name a list of its does not hold", s.Service, name, r)
				}
				if r.Absent != "" && read.Lists[r.Source] == "" {
					t.Errorf("%s, %s: %q is not on %s, a list known by no name it holds", s.Service, name, r.Absent, r.Source)
				}
				if _, err := time.Parse(time.DateOnly, r.Read); err != nil {
					t.Errorf("%s, %s: read on no day: %v", s.Service, name, err)
				}
			}
		}
		if s.OtherAccounts.Reach == chooses || s.PeopleAndStrangers.Reach == chooses {
			left = append(left, s.Service)
		} else {
			may = append(may, s.Service)
			if s.OtherAccounts.Reach == "sets going" {
				others = append(others, s.Service)
			} else if s.OtherAccounts.Reach != "nobody" {
				t.Errorf("%s: whether another account can make it act is %q, and its row says that one can or that none can", s.Service, s.OtherAccounts.Reach)
			}
		}
	}
	var handed, open []string
	for _, w := range HandedWorkloads() {
		if w.OthersSetItGoing {
			open = append(open, w.Service)
		}
		if !w.Handed || !w.MainAlone {
			t.Errorf("%s: handed %v, read for the partition aws alone %v; want both", w.Service, w.Handed, w.MainAlone)
		}
		handed = append(handed, w.Service)
	}
	slices.Sort(open)
	if !slices.Equal(open, others) || len(open) == 0 {
		t.Errorf("set going by other accounts: %q, read as such, in order: %q", open, others)
	}
	slices.Sort(handed)
	if !slices.Equal(handed, may) || len(handed) == 0 {
		t.Errorf("handed their role: %q\nread for who else can use it, in order: %q", handed, may)
	}
	if !slices.Equal(left, []string{"codebuild.amazonaws.com"}) {
		t.Errorf("read and left out: %q, want CodeBuild", left)
	}
}

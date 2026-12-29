package report

import (
	"slices"
	"strings"
	"testing"
)

// TestTheCaptionOfAWSsOwnRoleSaysWhyWhomItActsForIsNotKnown: of a role AWS
// made for a service that acts through it for the AWS Organization its
// account is in, the findings say that AWS refused to say which that is, or
// that the file does not, where it is so; and of AWS Config's and
// GuardDuty's, whose accounts outside the Organization the account may let
// in, that they may make the service act too, whatever was read of the
// Organization. Of any other service nothing more is said, and neither is
// it in another partition than aws, where AWS's pages were not read.
func TestTheCaptionOfAWSsOwnRoleSaysWhyWhomItActsForIsNotKnown(t *testing.T) {
	const (
		first      = "Who gets in through it is whoever can make "
		anyones    = " act. That may be someone this account lets call it, or, if this account's AWS Organization gives the service trusted access, the Organization's management account or a delegated administrator."
		refused    = " AWS refused to tell this scan which AWS Organization the account is in, if any, so whom the service acts for through this role is not known."
		unsaid     = " This scan does not say which AWS Organization the account is in, if any, so whom the service acts for through this role is not known."
		recorder   = " An account outside the Organization may too, where this account authorized it to collect what AWS Config records."
		invitation = " An account outside the Organization may too, where this account accepted its invitation."
		last       = " The engine does not read who yet."
	)
	member := organizationMember(management, nil)
	refusing, none := statusOnly("refused"), statusOnly("not-a-member")
	for _, c := range []struct {
		name, service, partition string
		account                  func(map[string]any)
		why                      string
	}{
		{"CloudTrail's, the Organization refused", "cloudtrail.amazonaws.com", "aws", refusing, refused},
		{"CloudTrail's, the Organization not read", "cloudtrail.amazonaws.com", "aws", nil, unsaid},
		{"Organizations' own, the Organization refused", "organizations.amazonaws.com", "aws", refusing, refused},
		{"Organizations' own, in no Organization", "organizations.amazonaws.com", "aws", none, ""},
		{"Config's, in an Organization", "config.amazonaws.com", "aws", member, recorder},
		{"Config's, the Organization refused", "config.amazonaws.com", "aws", refusing, recorder},
		{"Config's, in no Organization", "config.amazonaws.com", "aws", none, recorder},
		{"GuardDuty's, in an Organization", "guardduty.amazonaws.com", "aws", member, invitation},
		{"another service's, the Organization refused", "access-analyzer.amazonaws.com", "aws", refusing, ""},
		{"CloudTrail's in China, the Organization refused", "cloudtrail.amazonaws.com", "aws-cn", refusing, ""},
		{"Config's for the US government", "config.amazonaws.com", "aws-us-gov", refusing, ""},
	} {
		f := findingsOf(t, bundleOf(t, inPartition(c.partition, c.account), linkedRoleAt(c.service, "AWSServiceRole")), "")
		if f.Error != "" || len(f.Roles) != 1 {
			t.Fatalf("%s: error %q, %d roles", c.name, f.Error, len(f.Roles))
		}
		if got, want := managedIn(t, f.Roles[0].Managed).Caption, first+c.service+anyones+c.why+last; got != want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, want)
		}
	}
}

// TestAPolicyReadAloneSaysThatItDoesNotTellWhoMadeTheRole: EC2 assumes the
// roles an account passes it for its instances and one AWS made for it by
// the same trust, and the policy alone does not tell which the role is; so
// the door says it, asks for nothing, says it again when an answer kept is
// placed again, and in a scan, which reads the role's path, says it
// nowhere. A service whose two kinds of role act for the same, as
// EventBridge's do, or that has one kind alone, says nothing of it.
func TestAPolicyReadAloneSaysThatItDoesNotTellWhoMadeTheRole(t *testing.T) {
	const says = "; for whom, and who can make it act, a policy alone does not say."
	for service, turnsOnIt := range map[string]bool{
		"ec2.amazonaws.com": true, "events.amazonaws.com": false, "batch.amazonaws.com": false,
		"states.amazonaws.com": false, "config.amazonaws.com": false, "codebuild.amazonaws.com": false,
	} {
		alone := Admits(handing("", service))
		for _, a := range [][]byte{alone, remarkNow(alone, ""), remarkNow(alone, "aws:"+orgID)} {
			sentence := placedRow(answerRead(t, a), "service").Sentence
			if strings.HasSuffix(sentence, says) != turnsOnIt {
				t.Errorf("%s: %q, want it said that a policy read alone does not say who made the role: %v", service, sentence, turnsOnIt)
			}
		}
		roles := []testRole{{"made-here", string(handing("", service))}, linkedRoleAt(service, "AWSServiceRole")}
		for _, r := range findingsOf(t, bundleOf(t, nil, roles...), "").Roles {
			if strings.Contains(string(r.Answer), says) {
				t.Errorf("%s: a scan that read the role's path says that it was not read:\n%s", service, r.Answer)
			}
		}
	}
	if q := answerRead(t, Admits(handing("", "ec2.amazonaws.com"))); slices.ContainsFunc(q.Beside, func(r Row) bool { return len(r.Questions) > 0 }) {
		t.Errorf("the door asks for something nobody can answer: %+v", q.Beside)
	}
}

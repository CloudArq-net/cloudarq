package report

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/CloudArq-net/cloudarq/internal/ring"
)

// A Deny by a pattern refuses the accounts, or the names, it matches, and
// every other caller of any account still gets in through an Allow of any
// AWS principal: that door is open to anyone on AWS, and the headline and
// the finding say so. Denies whose patterns leave one account, or nobody,
// leave no such door, whatever they are written of.
func TestADenyByAPatternLeavesTheHeadlineAndTheFinding(t *testing.T) {
	account := func(patterns string) string {
		return denyAll(`{"StringLike":{"aws:PrincipalAccount":` + patterns + `}}`)
	}
	arn := func(patterns string) string { return denyAll(`{"StringLike":{"aws:PrincipalArn":` + patterns + `}}`) }
	for _, c := range []struct {
		name   string
		denies []string
		anyone bool
	}{
		{"a tenth of the accounts", []string{account(`"9*"`)}, true},
		{"one account, by what its ARNs begin with", []string{arn(`"arn:aws:iam::` + three + `*"`)}, true},
		{"accounts by how their ids end", []string{account(`"*7"`)}, true},
		{"nine tenths of the accounts, one Deny each", []string{account(`"0*"`), account(`"1*"`), account(`"2*"`), account(`"3*"`), account(`"5*"`), account(`"6*"`), account(`"7*"`), account(`"8*"`), account(`"9*"`)}, true},
		{"names that begin with a letter, and every user", []string{arn(`["arn:aws:iam::*:role/a*","arn:aws:iam::*:user/*"]`)}, true},
		{"every account but one", []string{account(everyAccountBut(one, "", ""))}, false},
		{"every ARN but one account's", []string{arn(everyAccountBut(one, "arn:*:iam::", ":*"))}, false},
		{"every account, a tenth at a time", []string{account(`["0*","1*","2*","3*","4*","5*","6*","7*","8*","9*"]`)}, false},
		{"every role and every user", []string{arn(`["*:role/*","*:user/*"]`)}, false},
	} {
		policy := denyLeaves(append([]string{anyAWSPrincipal}, c.denies...)...)
		f := oneRoleFindings(t, oneRoleBundle(t, policy, "111122223333", "", ""), "")
		var a Answer
		if err := json.Unmarshal(f.Roles[0].Answer, &a); err != nil {
			t.Fatal(err)
		}
		headline := a.Headline != nil && strings.HasPrefix(a.Headline.Sentence, "Anyone on AWS can assume this role")
		pops, _ := awsPopulations(a)
		placed := len(pops) == 1 && pops[0].Place == ring.Platform.String() && pops[0].State == ring.StateExact.String()
		finding := len(pops) == 1 && pops[0].Finding != nil && pops[0].Finding.Rule == RuleAnyAccount
		if headline != c.anyone || finding != c.anyone || placed != c.anyone {
			t.Errorf("beside a Deny of %s: the headline is %+v, the finding of anyone with an account is there %v, and they are placed for certain %v, want each %v", c.name, a.Headline, finding, placed, c.anyone)
		}
	}
}

// A policy as long as AWS takes, 8,192 characters, half of it Allows of any
// AWS principal and half a Deny whose patterns refuse every one of them, is
// answered in time: whom the Deny leaves is asked of each Allow again.
func TestADenyOfManyPatternsBesideManyAllowsIsAnsweredInTime(t *testing.T) {
	const bound = 10 * time.Second
	var allows, patterns []string
	for i := 0; len(strings.Join(allows, ",")) < 4096; i++ {
		allows = append(allows, allowUnder(`{"StringEquals":{"sts:ExternalId":"`+strconv.Itoa(1000+i)+`"}}`))
	}
	for i := 0; len(strings.Join(patterns, ",")) < 3800; i++ {
		patterns = append(patterns, `"*`+strconv.FormatInt(int64(1000+i), 36)+`?"`)
	}
	policy := denyLeaves(append(allows, denyAll(`{"StringLike":{"aws:PrincipalArn":[`+strings.Join(append(patterns, `"a*"`), ",")+`]}}`))...)
	start := time.Now()
	a := admits(policy, nil)
	if took := time.Since(start); took > bound {
		t.Errorf("%d Allows beside %d patterns, %d characters, took %s, more than %s", len(allows), len(patterns), len(policy), took.Round(time.Millisecond), bound)
	} else {
		t.Logf("%d Allows beside %d patterns, %d characters: %s", len(allows), len(patterns), len(policy), took.Round(time.Millisecond))
	}
	leavesNotKnown(t, a)
}

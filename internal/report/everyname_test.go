package report

import (
	"strings"
	"testing"
)

const (
	ofUsers = "arn:aws:iam::444455556666:user/"
	namedX  = ofUsers + "x"
	namedY  = ofUsers + "y"
)

// arnCondition is one condition on aws:PrincipalArn, as a member of a
// Condition block.
func arnCondition(operator string, values ...string) string {
	return `"` + operator + `":{"aws:PrincipalArn":["` + strings.Join(values, `","`) + `"]}`
}

// allowX is an Allow of user x under conditions, each a member of its block.
func allowX(conditions ...string) string {
	return `{"Effect":"Allow","Principal":{"AWS":"` + namedX + `"},"Action":"sts:AssumeRole"` + underAll(conditions) + `}`
}

// denyUnder is a Deny of a principal under conditions.
func denyUnder(principal string, conditions ...string) string {
	return `{"Effect":"Deny","Principal":` + principal + `,"Action":"sts:AssumeRole"` + underAll(conditions) + `}`
}

// underAll is the Condition member that holds operators, and none where
// there are none: a Deny under an empty one is not applied.
func underAll(operators []string) string {
	if len(operators) == 0 {
		return ""
	}
	return `,"Condition":{` + strings.Join(operators, ",") + `}`
}

// Whether some name a user may have meets every condition read on
// aws:PrincipalArn: the Allow's own conditions together, the Denies that reach
// the user by a name, and those that spare one. A name is a path and a user name
// AWS takes, of the account and partition of the ARN written. Each Deny is
// judged by itself, and a pattern refuses another where it holds it symbol by
// symbol: where Denies leave no name only between them, or a pattern is of no
// user for its length, the user is not known to be kept out, which is less than
// could be said and nothing wrong.
func TestAUserIsReadByEveryNameItMayHave(t *testing.T) {
	const everyone = `"*"`
	for _, c := range []struct {
		name       string
		statements []string
		want       string
	}{
		{"no condition", []string{allowX()}, "can"},
		{"its own name", []string{allowX(arnCondition("StringEquals", namedX, namedY))}, "can"},
		{"another name", []string{allowX(arnCondition("StringEquals", namedY))}, "could"},
		{"another name by a path", []string{allowX(arnCondition("StringEquals", ofUsers+"team/y"))}, "could"},
		{"names by a pattern", []string{allowX(arnCondition("StringLike", ofUsers+"a*"))}, "could"},
		{"a pattern no user ends, which is not proven", []string{allowX(arnCondition("StringLike", ofUsers+"*/"))}, "could"},
		{"a pattern over the kind", []string{allowX(arnCondition("StringLike", "arn:aws:iam::444455556666:????/y"))}, "could"},
		{"a pattern over the account and partition", []string{allowX(arnCondition("StringLike", "arn:*:iam::*6666:u*/y"))}, "could"},
		{"a role", []string{allowX(arnCondition("StringEquals", "arn:aws:iam::444455556666:role/x"))}, "nobody"},
		{"roles", []string{allowX(arnCondition("StringLike", "arn:aws:iam::444455556666:role/*"))}, "nobody"},
		{"a pattern shorter than any user's ARN, which is not proven", []string{allowX(arnCondition("StringLike", "arn:aws:iam::4?"))}, "could"},
		{"users of another account", []string{allowX(arnCondition("StringLike", "arn:aws:iam::111122223333:user/*"))}, "nobody"},
		{"users of another partition", []string{allowX(arnCondition("StringLike", "arn:aws-cn:iam::444455556666:user/*"))}, "nobody"},
		{"the root of the account", []string{allowX(arnCondition("StringEquals", "arn:aws:iam::444455556666:root"))}, "nobody"},
		{"a name IAM does not take", []string{allowX(arnCondition("StringEquals", ofUsers+"a*b"))}, "nobody"},
		{"a name of a letter outside ASCII, which is not proven", []string{allowX(arnCondition("StringEquals", ofUsers+"é"))}, "could"},
		{"roles by a pattern a path of a user may meet", []string{allowX(arnCondition("StringLike", "arn:*:iam::*:role/*"))}, "could"},
		{"a path of a character no name holds", []string{allowX(arnCondition("StringEquals", ofUsers+"a!b/y"))}, "could"},
		{"two patterns one name meets", []string{allowX(arnCondition("StringLike", ofUsers+"a*"), arnCondition("ArnLike", ofUsers+"*"), `"StringLikeIfExists":{"aws:PrincipalArn":"*"}`)}, "could"},
		{"two patterns no one name meets", []string{allowX(arnCondition("StringLike", ofUsers+"a*"), arnCondition("StringEquals", ofUsers+"b"))}, "nobody"},
		{"two patterns no one name begins as", []string{allowX(arnCondition("StringLike", ofUsers+"a*")), denyUnder(everyone, arnCondition("StringNotLike", ofUsers+"b*"))}, "nobody"},
		{"a pattern of two wildcards a Deny refuses whole", []string{allowX(arnCondition("StringLike", ofUsers+"a*b*")), denyUnder(everyone, arnCondition("StringLike", ofUsers+"*"))}, "nobody"},
		{"a pattern of two wildcards a Deny of the first refuses whole", []string{allowX(arnCondition("StringLike", ofUsers+"a*b*")), denyUnder(everyone, arnCondition("StringLike", ofUsers+"a*"))}, "nobody"},
		{"a pattern a Deny refuses in part", []string{allowX(arnCondition("StringLike", ofUsers+"a*")), denyUnder(everyone, arnCondition("StringLike", ofUsers+"a*b*"))}, "could"},
		{"a pattern a Deny writes as a value", []string{allowX(arnCondition("StringLike", ofUsers+"a*")), denyUnder(everyone, arnCondition("StringEquals", ofUsers+"a*"))}, "could"},
		{"a pattern a Deny refuses whole", []string{allowX(arnCondition("StringLike", ofUsers+"a*b")), denyUnder(everyone, arnCondition("StringLike", ofUsers+"a*"))}, "nobody"},
		{"a pattern a Deny refuses in part", []string{allowX(arnCondition("StringLike", ofUsers+"a?")), denyUnder(everyone, arnCondition("StringLike", ofUsers+"ab*"))}, "could"},
		{"a pattern and a name that meets it", []string{allowX(arnCondition("StringLike", ofUsers+"a*"), arnCondition("StringEquals", ofUsers+"ab"))}, "could"},
		{"a condition not read beside another name", []string{allowX(arnCondition("StringEquals", namedY), `"StringEqualsIfExists":{"aws:PrincipalArn":"`+namedX+`"}`)}, "could"},
		{"another name, on another action", []string{strings.Replace(allowX(arnCondition("StringEquals", namedY)), "sts:AssumeRole", "sts:TagSession", 1)}, "nobody"},
		{"another name, of another account", []string{allowX(arnCondition("StringEquals", namedY), `"StringLike":{"aws:PrincipalAccount":"1111*"}`)}, "nobody"},

		{"a Deny of the name", []string{allowX(), denyUnder(everyone, arnCondition("StringEquals", namedX))}, "could"},
		{"a Deny of another", []string{allowX(), denyUnder(everyone, arnCondition("StringEquals", namedY))}, "can"},
		{"Denies of every name between them, which is not proven", []string{allowX(), denyUnder(everyone, arnCondition("StringLike", ofUsers+"?")), denyUnder(everyone, arnCondition("StringLike", ofUsers+"??*"))}, "could"},
		{"Denies of every name but some", []string{allowX(), denyUnder(everyone, arnCondition("StringLike", ofUsers+"?")), denyUnder(everyone, arnCondition("StringLike", ofUsers+"???*"))}, "could"},
		{"Denies of every name but the long ones", []string{allowX(), denyUnder(everyone, arnCondition("StringLike", ofUsers+"?", ofUsers+"??", ofUsers+"???", ofUsers+"????"))}, "could"},
		{"a pattern and Denies of its names but the long ones", []string{allowX(arnCondition("StringLike", ofUsers+"a*")), denyUnder(everyone, arnCondition("StringLike", ofUsers+"a", ofUsers+"a?"))}, "could"},
		{"a pattern and Denies of its every name between them, which is not proven", []string{allowX(arnCondition("StringLike", ofUsers+"a*")), denyUnder(everyone, arnCondition("StringLike", ofUsers+"a", ofUsers+"a?")), denyUnder(everyone, arnCondition("StringLike", ofUsers+"a??*"))}, "could"},
		{"a Deny of every name but that of the account's callers in another", []string{allowX(arnCondition("StringEquals", namedY)), denyUnder(everyone, `"StringEquals":{"aws:PrincipalAccount":"111122223333"}`)}, "could"},
		{"a Deny of a character no name holds", []string{allowX(), denyUnder(everyone, arnCondition("StringLike", namedX, ofUsers+`\u0000*`))}, "could"},
		{"a Deny of every ARN of the account", []string{allowX(), denyUnder(everyone, arnCondition("StringLike", "arn:aws:iam::444455556666:*"))}, "nobody"},
		{"a Deny of the name under two conditions", []string{allowX(), denyUnder(everyone, arnCondition("StringEquals", namedX), arnCondition("StringLike", ofUsers+"*"))}, "could"},
		{"a Deny of the name and a tag", []string{allowX(), denyUnder(everyone, arnCondition("StringEquals", namedX), `"StringLike":{"aws:PrincipalTag/team":"a"}`)}, "can"},
		{"a Deny of the name in its account", []string{allowX(), denyUnder(everyone, `"StringEquals":{"aws:PrincipalArn":"`+namedX+`","aws:PrincipalAccount":"444455556666"}`)}, "could"},
		{"a Deny of the name in another account", []string{allowX(), denyUnder(everyone, `"StringEquals":{"aws:PrincipalArn":"`+namedX+`","aws:PrincipalAccount":"111122223333"}`)}, "can"},
		{"a Deny that also asks what is not read", []string{allowX(), denyUnder(everyone, arnCondition("StringEquals", namedX), arnCondition("ArnLike", namedX))}, "can"},
		{"another name, which a Deny refuses", []string{allowX(arnCondition("StringEquals", namedY)), denyUnder(everyone, arnCondition("StringEquals", namedY))}, "nobody"},
		{"another name, in an account a Deny refuses", []string{allowX(arnCondition("StringEquals", namedY)), denyUnder(everyone, `"StringEquals":{"aws:PrincipalAccount":"444455556666"}`)}, "nobody"},
		{"a Deny of the user, whatever its name", []string{allowX(arnCondition("StringEquals", namedY)), denyUnder(`{"AWS":"` + namedX + `"}`)}, "nobody"},
		{"a Deny of another user by its name now", []string{allowX(arnCondition("StringEquals", namedY)), denyUnder(`{"AWS":"` + namedY + `"}`)}, "could"},
		{"a Deny of a service", []string{allowX(), denyUnder(`{"Service":"ec2.amazonaws.com"}`)}, "can"},

		{"a Deny of all but another name", []string{allowX(), denyUnder(everyone, arnCondition("StringNotEquals", namedY))}, "could"},
		{"a Deny of all but its name", []string{allowX(), denyUnder(everyone, arnCondition("StringNotEquals", namedX, namedY))}, "can"},
		{"a Deny of all but a role", []string{allowX(), denyUnder(everyone, arnCondition("StringNotEquals", "arn:aws:iam::444455556666:role/x"))}, "nobody"},
		{"a Deny of all but another name or an organisation", []string{allowX(), denyUnder(everyone, `"StringNotEquals":{"aws:PrincipalArn":"`+namedY+`","aws:PrincipalOrgID":"o-a1b2c3d4e5"}`)}, "could"},
		{"its own name, beside a Deny of all but another", []string{allowX(arnCondition("StringEquals", namedX)), denyUnder(everyone, arnCondition("StringNotEquals", namedY))}, "nobody"},
		{"names that begin as its own, beside a Deny of all but another", []string{allowX(arnCondition("StringLike", namedX+"*")), denyUnder(everyone, arnCondition("StringNotEquals", namedY))}, "nobody"},
		{"names by a pattern of every user, beside a Deny of all but a role", []string{allowX(arnCondition("StringLike", "arn:*")), denyUnder(everyone, arnCondition("StringNotEquals", "arn:aws:iam::444455556666:role/x"))}, "nobody"},
		{"its own name, beside a Deny of all but another or an organisation", []string{allowX(arnCondition("StringEquals", namedX)), denyUnder(everyone, `"StringNotEquals":{"aws:PrincipalArn":"`+namedY+`","aws:PrincipalOrgID":"o-a1b2c3d4e5"}`)}, "can"},
		{"a Deny of all but another name or its account", []string{allowX(), denyUnder(everyone, `"StringNotEquals":{"aws:PrincipalArn":"`+namedY+`","aws:PrincipalAccount":"444455556666"}`)}, "can"},
		{"a Deny of all but another name or another account", []string{allowX(), denyUnder(everyone, `"StringNotEquals":{"aws:PrincipalArn":"`+namedY+`","aws:PrincipalAccount":"111122223333"}`)}, "could"},
		{"names by a pattern, of which a Deny spares some", []string{allowX(arnCondition("StringLike", ofUsers+"a*")), denyUnder(everyone, arnCondition("StringNotLike", ofUsers+"*b"))}, "could"},
		{"another name, beside a Deny that spares its account", []string{allowX(arnCondition("StringEquals", namedY)), denyUnder(everyone, `"StringNotEquals":{"aws:PrincipalAccount":"444455556666"}`)}, "could"},
		{"a Deny of all but another account", []string{allowX(), denyUnder(everyone, `"StringNotEquals":{"aws:PrincipalAccount":"111122223333"}`)}, "nobody"},
		{"a Deny of the user under another name", []string{allowX(), denyUnder(`{"AWS":"`+namedX+`"}`, arnCondition("StringEquals", namedY))}, "can"},
		{"a Deny of the user under a role's name", []string{allowX(), denyUnder(`{"AWS":"`+namedX+`"}`, arnCondition("StringLike", "arn:aws:iam::444455556666:role/r"))}, "can"},
		{"another name, which a Deny does not spare", []string{allowX(arnCondition("StringEquals", namedY)), denyUnder(everyone, arnCondition("StringNotEquals", namedX))}, "nobody"},
	} {
		got := "nobody"
		if placed, sure := letIn(t, denyLeaves(c.statements...)); sure {
			got = "can"
		} else if placed {
			got = "could"
		}
		if got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

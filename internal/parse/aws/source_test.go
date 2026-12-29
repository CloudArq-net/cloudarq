package aws

import (
	"slices"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// sourceCondition is a condition on key under operator, the values written
// as a JSON list.
func sourceCondition(operator, key string, values ...string) string {
	quoted := make([]string, len(values))
	for i, v := range values {
		quoted[i] = `"` + v + `"`
	}
	return `"` + operator + `":{"` + key + `":[` + strings.Join(quoted, ",") + `]}`
}

// config is a service of which nothing read says what it sends in either
// key.
const config = "config.amazonaws.com"

func serviceStatement(condition string) []byte {
	return []byte(`{"Effect":"Allow","Principal":{"Service":"config.amazonaws.com"},"Action":"sts:AssumeRole","Condition":{` + condition + `}}`)
}

// TestSourceAccountsPinTheAccountTheyName: AWS, on the global condition
// keys page, read 13 December 2026, of aws:SourceAccount: "This key is
// included in the request context only when the call to your resource is
// being made directly by an AWS service principal on behalf of a resource
// for which the configuration triggered the service-to-service request.";
// "The calling service passes the account ID of the original resource to
// the called service."; "Value type – Single-valued". And of aws:SourceArn:
// "When the source's ARN includes the account ID, it is not necessary to
// use aws:SourceAccount with aws:SourceArn." So a condition that fails
// where the key is absent, and whose every value names an account whole,
// pins the request to a resource of one of those accounts. Anything else
// pins nothing: a negated or IfExists operator holds where the key is
// absent, a wildcard or a policy variable in the account may name any, and
// a string operator's * before the account may run across the ARN's
// fields.
func TestSourceAccountsPinTheAccountTheyName(t *testing.T) {
	const own, other = "111122223333", "444455556666"
	for _, c := range []struct {
		name      string
		condition string
		pins      [][]string
	}{
		{"one account", sourceCondition("StringEquals", "aws:SourceAccount", own), [][]string{{own}}},
		{"the key in another case", sourceCondition("StringEquals", "AWS:SourceAccount", own), [][]string{{own}}},
		{"two accounts", sourceCondition("StringEquals", "aws:SourceAccount", own, other), [][]string{{own, other}}},
		{"StringLike with no wildcard", sourceCondition("StringLike", "aws:SourceAccount", own), [][]string{{own}}},
		{"StringLike with a wildcard", sourceCondition("StringLike", "aws:SourceAccount", "1111*"), nil},
		{"IfExists", sourceCondition("StringEqualsIfExists", "aws:SourceAccount", own), nil},
		{"negated", sourceCondition("StringNotEquals", "aws:SourceAccount", other), nil},
		{"a set operator", sourceCondition("ForAllValues:StringEquals", "aws:SourceAccount", own), nil},
		{"not an account id", sourceCondition("StringEquals", "aws:SourceAccount", "11112222333"), nil},
		{"a policy variable", sourceCondition("StringEquals", "aws:SourceAccount", "${aws:PrincipalAccount}"), nil},
		{"Config's recorder ARN", sourceCondition("ArnLike", "aws:SourceArn", "arn:aws:config:us-east-1:"+own+":*"), [][]string{{own}}},
		{"ArnEquals", sourceCondition("ArnEquals", "aws:SourceArn", "arn:aws:bedrock:us-east-1:"+own+":model-customization-job/x"), [][]string{{own}}},
		{"ArnLike with a * region", sourceCondition("ArnLike", "aws:SourceArn", "arn:aws:config:*:"+own+":*"), [][]string{{own}}},
		{"StringLike with a * before the account", sourceCondition("StringLike", "aws:SourceArn", "arn:aws:config:*:"+own+":*"), nil},
		{"StringLike with the account written whole", sourceCondition("StringLike", "aws:SourceArn", "arn:aws:config:us-east-1:"+own+":*"), [][]string{{own}}},
		{"ArnLike with a * account", sourceCondition("ArnLike", "aws:SourceArn", "arn:aws:config:us-east-1:*:*"), nil},
		{"ArnLike with an account part written", sourceCondition("ArnLike", "aws:SourceArn", "arn:aws:config:us-east-1:1111222233?3:*"), nil},
		{"an ARN with no account field", sourceCondition("ArnLike", "aws:SourceArn", "arn:aws:config"), nil},
		{"ArnNotLike", sourceCondition("ArnNotLike", "aws:SourceArn", "arn:aws:config:*:"+other+":*"), nil},
		{"another key", sourceCondition("StringEquals", "aws:PrincipalAccount", own), nil},
		{"one value pins, another does not", sourceCondition("StringEquals", "aws:SourceAccount", own, "*"), nil},
		{"both keys", sourceCondition("StringEquals", "aws:SourceAccount", own) + "," + sourceCondition("ArnLike", "aws:SourceArn", "arn:aws:config:*:"+own+":*"), [][]string{{own}, {own}}},
	} {
		got := SourceAccounts(serviceStatement(c.condition), SourceKeysNotKnown)
		if !slices.EqualFunc(got.Pins, c.pins, slices.Equal) {
			t.Errorf("%s: pins %v, want %v", c.name, got.Pins, c.pins)
		}
	}
}

// TestSourceAccountsHoldToOneAccount: a reading holds requests to an
// account only where its conditions share that account and no other,
// since the conditions of a statement all hold together.
func TestSourceAccountsHoldToOneAccount(t *testing.T) {
	const own, other = "111122223333", "444455556666"
	for _, c := range []struct {
		name      string
		condition string
		holds     bool
	}{
		{"the account", sourceCondition("StringEquals", "aws:SourceAccount", own), true},
		{"another account", sourceCondition("StringEquals", "aws:SourceAccount", other), false},
		{"the account or another", sourceCondition("StringEquals", "aws:SourceAccount", own, other), false},
		{"the account or another, and the account's ARN", sourceCondition("StringEquals", "aws:SourceAccount", own, other) + "," + sourceCondition("ArnLike", "aws:SourceArn", "arn:aws:config:*:"+own+":*"), true},
		{"nothing pinned", sourceCondition("StringEqualsIfExists", "aws:SourceAccount", own), false},
		{"the account, and another's ARN", sourceCondition("StringEquals", "aws:SourceAccount", own) + "," + sourceCondition("ArnLike", "aws:SourceArn", "arn:aws:config:*:"+other+":*"), false},
		{"the account or another, and the account's ARN or a third's", sourceCondition("StringEquals", "aws:SourceAccount", own, other) + "," + sourceCondition("ArnLike", "aws:SourceArn", "arn:aws:config:*:"+own+":*", "arn:aws:config:*:777788889999:*"), true},
	} {
		if got := SourceAccounts(serviceStatement(c.condition), SourceKeysNotKnown).HoldsTo(own); got != c.holds {
			t.Errorf("%s: holds %v, want %v", c.name, got, c.holds)
		}
	}
	if SourceAccounts(serviceStatement(sourceCondition("StringEquals", "aws:SourceAccount", own)), SourceKeysNotKnown).HoldsTo("") {
		t.Error("a reading holds requests to no account read")
	}
}

// TestSourceAccountsShutOutAnAccountTheyDoNotName: a reading shuts out an
// account where some condition pins and the accounts the pins share, one
// of which every request it admits comes from, are not that account: a
// service acting for a resource of that account alone makes no request it
// admits. Pins naming the account among others, or sharing it, do not shut
// it out; a reading that pins nothing, or is read with no account, shuts
// out none. Pins sharing no account shut out every account, as they admit
// no request.
func TestSourceAccountsShutOutAnAccountTheyDoNotName(t *testing.T) {
	const own, other, third = "111122223333", "444455556666", "777788889999"
	for _, c := range []struct {
		name      string
		condition string
		shut      bool
	}{
		{"another account", sourceCondition("StringEquals", "aws:SourceAccount", other), true},
		{"another account or a third", sourceCondition("StringEquals", "aws:SourceAccount", other, third), true},
		{"another account, and its ARN", sourceCondition("StringEquals", "aws:SourceAccount", other) + "," + sourceCondition("ArnLike", "aws:SourceArn", "arn:aws:ecs:us-west-2:"+other+":*"), true},
		{"the account, and another's ARN", sourceCondition("StringEquals", "aws:SourceAccount", own) + "," + sourceCondition("ArnLike", "aws:SourceArn", "arn:aws:ecs:*:"+other+":*"), true},
		{"the account", sourceCondition("StringEquals", "aws:SourceAccount", own), false},
		{"the account or another", sourceCondition("StringEquals", "aws:SourceAccount", other, own), false},
		{"the account or another, and the account's ARN or a third's", sourceCondition("StringEquals", "aws:SourceAccount", own, other) + "," + sourceCondition("ArnLike", "aws:SourceArn", "arn:aws:ecs:*:"+own+":*", "arn:aws:ecs:*:"+third+":*"), false},
		{"another account by IfExists alone", sourceCondition("StringEqualsIfExists", "aws:SourceAccount", other), false},
		{"sparing another account", sourceCondition("StringNotEquals", "aws:SourceAccount", other), false},
	} {
		r := SourceAccounts(serviceStatement(c.condition), SourceKeysNotKnown)
		if got := r.ShutsOut(own); got != c.shut {
			t.Errorf("%s: shuts out %v, want %v", c.name, got, c.shut)
		}
		if r.ShutsOut("") {
			t.Errorf("%s: shuts out an account nobody read", c.name)
		}
	}
	if (SourceReading{}).ShutsOut(own) {
		t.Error("a reading of no condition shuts out the account")
	}
}

// TestSourceAccountsShutOutTheAccountTheyRefuseWherePresent: AWS, on the
// condition operators page, read 19 December 2026: "If the policy
// condition requires that the key is not matched, such as StringNotLike or
// ArnNotLike, and the right key is not present, the condition is true."
// So a condition on aws:SourceAccount under StringNotEquals,
// StringNotEqualsIgnoreCase or StringNotLike, with IfExists or without,
// naming the account read refuses a request from a resource of that
// account only where the request carries the key, which the global
// condition keys page does not say every service sends: "This key is
// included in the request context only when the call to your resource is
// being made directly by an AWS service principal on behalf of a resource
// for which the configuration triggered the service-to-service request."
// Where another condition of the statement needs the key present, Null
// "false" or a comparison without IfExists, every request carries it, with
// the account of the resource it comes from ("The calling service passes
// the account ID of the original resource to the called service."), and
// the account is shut out, whatever else the negated condition names: "If
// a single negated matching condition operator includes multiple values
// for a context key, those values are evaluated using a logical NOR."
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-logic-multiple-context-keys-or-values.html,
// read 19 December 2026). Nothing else shuts it out: the refusal alone,
// or beside a key needed present only where it exists, or beside the
// other key needed present; beside a comparison that names the account
// but needs nothing of whether the key is present, under ForAllValues,
// which holds where the key is absent, or under IfExists; beside an ARN
// of the account needed on aws:SourceArn alone; another account refused; a pattern; a value
// that is not an account; an ARN operator on the account's key; a negated
// condition on aws:SourceArn, whose value the same page says carries the
// account only "When the source's ARN includes the account ID"; a set
// operator; an operator not written as AWS writes it; and a key written
// twice.
func TestSourceAccountsShutOutTheAccountTheyRefuseWherePresent(t *testing.T) {
	const own, other = "111122223333", "444455556666"
	present := sourceCondition("Null", "aws:SourceAccount", "false")
	for _, c := range []struct {
		name      string
		condition string
		shut      bool
	}{
		{"the account refused, the key present", present + "," + sourceCondition("StringNotEquals", "aws:SourceAccount", own), true},
		{"the account refused where present, the key present", present + "," + sourceCondition("StringNotEqualsIfExists", "aws:SourceAccount", own), true},
		{"ignoring case", present + "," + sourceCondition("StringNotEqualsIgnoreCase", "aws:SourceAccount", own), true},
		{"ignoring case where present", present + "," + sourceCondition("StringNotEqualsIgnoreCaseIfExists", "aws:SourceAccount", own), true},
		{"StringNotLike", present + "," + sourceCondition("StringNotLike", "aws:SourceAccount", own), true},
		{"StringNotLike where present", present + "," + sourceCondition("StringNotLikeIfExists", "aws:SourceAccount", own), true},
		{"the account refused beside another", present + "," + sourceCondition("StringNotEquals", "aws:SourceAccount", other, own), true},
		{"the account refused beside a pattern", present + "," + sourceCondition("StringNotLike", "aws:SourceAccount", "4444*", own), true},
		{"needed present by any value", sourceCondition("StringLike", "aws:SourceAccount", "*") + "," + sourceCondition("StringNotEquals", "aws:SourceAccount", own), true},
		{"needed present by the account itself", sourceCondition("StringEquals", "aws:SourceAccount", own) + "," + sourceCondition("StringNotEqualsIfExists", "aws:SourceAccount", own), true},
		{"the key in another case", sourceCondition("Null", "AWS:SourceAccount", "false") + "," + sourceCondition("StringNotEquals", "aws:sourceaccount", own), true},
		{"the account refused alone", sourceCondition("StringNotEquals", "aws:SourceAccount", own), false},
		{"the account refused where present alone", sourceCondition("StringNotEqualsIfExists", "aws:SourceAccount", own), false},
		{"the key absent", sourceCondition("Null", "aws:SourceAccount", "true") + "," + sourceCondition("StringNotEquals", "aws:SourceAccount", own), false},
		{"needed present only where it exists", sourceCondition("StringLikeIfExists", "aws:SourceAccount", "*") + "," + sourceCondition("StringNotEquals", "aws:SourceAccount", own), false},
		{"the other key present", sourceCondition("Null", "aws:SourceArn", "false") + "," + sourceCondition("StringNotEquals", "aws:SourceAccount", own), false},
		{"beside ForAllValues naming the account", sourceCondition("ForAllValues:StringEquals", "aws:SourceAccount", own) + "," + sourceCondition("StringNotEquals", "aws:SourceAccount", own), false},
		{"beside the account named where present", sourceCondition("StringEqualsIfExists", "aws:SourceAccount", own) + "," + sourceCondition("StringNotEquals", "aws:SourceAccount", own), false},
		{"beside an ARN of the account alone", sourceCondition("ArnLike", "aws:SourceArn", "arn:aws:lambda:*:"+own+":function:*") + "," + sourceCondition("StringNotEquals", "aws:SourceAccount", own), false},
		{"another account refused", present + "," + sourceCondition("StringNotEquals", "aws:SourceAccount", other), false},
		{"a pattern the account matches", present + "," + sourceCondition("StringNotLike", "aws:SourceAccount", "1111*"), false},
		{"not an account id", present + "," + sourceCondition("StringNotEquals", "aws:SourceAccount", "11112222333"), false},
		{"an ARN operator on the account's key", present + "," + sourceCondition("ArnNotEquals", "aws:SourceAccount", own), false},
		{"every ARN of the account refused", sourceCondition("Null", "aws:SourceArn", "false") + "," + sourceCondition("ArnNotLike", "aws:SourceArn", "arn:*:*:*:"+own+":*"), false},
		{"a set operator", present + "," + sourceCondition("ForAnyValue:StringNotEquals", "aws:SourceAccount", own), false},
		{"not as AWS writes it", present + "," + sourceCondition("stringNotEquals", "aws:SourceAccount", own), false},
		{"the key written twice", present + `,"StringNotEquals":{"aws:SourceAccount":"` + own + `","aws:SourceAccount":"` + own + `"}`, false},
	} {
		r := SourceAccounts(serviceStatement(c.condition), SourceKeysNotKnown)
		if got := r.ShutsOut(own); got != c.shut {
			t.Errorf("%s: shuts out %v, want %v", c.name, got, c.shut)
		}
		if r.ShutsOut("") || r.AdmitsNone() {
			t.Errorf("%s: shuts out an account nobody read %v, admits none %v; want neither", c.name, r.ShutsOut(""), r.AdmitsNone())
		}
	}
	// refusing the account read, the conditions name no other account, and
	// shut out none but it
	if r := SourceAccounts(serviceStatement(present+","+sourceCondition("StringNotEquals", "aws:SourceAccount", own)), SourceKeysNotKnown); r.ShutsOut(other) {
		t.Errorf("refusing %s alone, the conditions shut out %s", own, other)
	}
	// an answer keeps a condition unread with its operator lower-cased, as
	// SourceConditionOf reads it, and reads the refusal alike
	kept := ReadTogether([]SourceCondition{SourceConditionOf("null", sourceAccountKey, []string{"false"}), SourceConditionOf("stringnotequalsifexists", sourceAccountKey, []string{own})}, SourceKeysNotKnown)
	if !SourceReadingOf(kept).ShutsOut(own) {
		t.Errorf("the conditions kept %+v do not shut out the account they refuse", kept)
	}
}

// TestSourceAccountsSharingNoAccountAdmitNone: the conditions of a
// statement hold together, and aws:SourceAccount is single-valued, the
// account of the one resource a request comes from, so pins that share no
// account admit no request. A reading that pins nothing admits any.
func TestSourceAccountsSharingNoAccountAdmitNone(t *testing.T) {
	const own, other = "111122223333", "444455556666"
	for _, c := range []struct {
		name      string
		condition string
		none      bool
	}{
		{"the account, and another's ARN", sourceCondition("StringEquals", "aws:SourceAccount", own) + "," + sourceCondition("ArnLike", "aws:SourceArn", "arn:aws:config:*:"+other+":*"), true},
		{"the account, and another by a second operator", sourceCondition("StringEquals", "aws:SourceAccount", own) + "," + sourceCondition("StringLike", "aws:SourceAccount", other), true},
		{"the account or another, and another's ARN", sourceCondition("StringEquals", "aws:SourceAccount", own, other) + "," + sourceCondition("ArnLike", "aws:SourceArn", "arn:aws:config:*:"+other+":*"), false},
		{"one account", sourceCondition("StringEquals", "aws:SourceAccount", other), false},
		{"nothing pinned", sourceCondition("StringEqualsIfExists", "aws:SourceAccount", own) + "," + sourceCondition("ArnNotLike", "aws:SourceArn", "arn:aws:config:*:"+own+":*"), false},
	} {
		if got := SourceAccounts(serviceStatement(c.condition), SourceKeysNotKnown).AdmitsNone(); got != c.none {
			t.Errorf("%s: admits none %v, want %v", c.name, got, c.none)
		}
	}
}

// TestSourceAccountsHoldingAKeyAbsentAndPresentAdmitNone: AWS, on the
// condition operators page, read 19 December 2026: "If the key that you
// specify in a policy condition is not present in the request context, the
// values do not match and the condition is false."; of Null: "use either
// true (the key doesn't exist — it is null) or false (the key exists and
// its value is not null)". So StringEquals, StringLike, ArnEquals or
// ArnLike on a key needs it present, whatever value it names, and Null
// "true" on the same key needs it absent: the conditions of a statement
// hold together, and no request meets both. Null reads its value as its
// note does, a JSON boolean as its text and a list of one as its element.
// A key held absent beside the other key held present, an IfExists, Null
// of neither value and Null not written as AWS writes it need nothing of
// both.
func TestSourceAccountsHoldingAKeyAbsentAndPresentAdmitNone(t *testing.T) {
	const own = "111122223333"
	recorder := "arn:aws:config:*:" + own + ":*"
	for _, c := range []struct {
		name        string
		condition   string
		none, holds bool
	}{
		{"the account, and the key absent", sourceCondition("StringEquals", "aws:SourceAccount", own) + "," + sourceCondition("Null", "aws:SourceAccount", "true"), true, false},
		{"the account's recorder, and its key absent", sourceCondition("ArnLike", "aws:SourceArn", recorder) + "," + sourceCondition("Null", "aws:SourceArn", "true"), true, false},
		{"any value, and the key absent", sourceCondition("StringLike", "aws:SourceAccount", "*") + "," + sourceCondition("Null", "AWS:SourceAccount", "true"), true, false},
		{"the account, and the key absent written alone", sourceCondition("StringEquals", "aws:SourceAccount", own) + `,"Null":{"aws:SourceAccount":"true"}`, true, false},
		{"the account, and the key absent by a boolean", sourceCondition("StringEquals", "aws:SourceAccount", own) + `,"Null":{"aws:SourceAccount":true}`, true, false},
		{"the account, and the other key absent", sourceCondition("StringEquals", "aws:SourceAccount", own) + "," + sourceCondition("Null", "aws:SourceArn", "true"), false, true},
		{"the account where present, and the key absent", sourceCondition("StringEqualsIfExists", "aws:SourceAccount", own) + "," + sourceCondition("Null", "aws:SourceAccount", "true"), false, false},
		{"the account, and Null of neither value", sourceCondition("StringEquals", "aws:SourceAccount", own) + "," + sourceCondition("Null", "aws:SourceAccount", "true", "false"), false, true},
		{"the account, and Null not as AWS writes it", sourceCondition("StringEquals", "aws:SourceAccount", own) + "," + sourceCondition("null", "aws:SourceAccount", "true"), false, true},
		{"the account, and the key present", sourceCondition("StringEquals", "aws:SourceAccount", own) + "," + sourceCondition("Null", "aws:SourceAccount", "false"), false, true},
	} {
		got := SourceAccounts(serviceStatement(c.condition), SourceKeysNotKnown)
		if got.AdmitsNone() != c.none || got.HoldsTo(own) != c.holds {
			t.Errorf("%s: admits none %v and holds %v, want %v and %v", c.name, got.AdmitsNone(), got.HoldsTo(own), c.none, c.holds)
		}
	}
}

// TestSourceAccountsIfExistsPinsWhereTheKeyIsPresent: AWS, on the
// condition operators page, read 19 December 2026, of IfExists: "If the
// condition key is present in the context of the request, process the key
// as specified in the policy. If the key is not present, evaluate the
// condition element as true." So an IfExists naming accounts pins them
// where another condition of the statement needs its key present: a
// comparison under StringEquals, StringLike, ArnEquals or ArnLike, or Null
// "false". Beside a condition needing the other key alone it pins nothing:
// the global condition keys page, read the same day, says of each key only
// that it "is included in the request context only when" a service acts
// for a resource, and its own example for aws:SourceAccount applies a
// control "only on requests by service principals ... that have the
// aws:SourceAccount key present", "so that service integrations that don't
// require the use of this key ... aren't impacted". No sentence read says
// a request carrying aws:SourceArn carries aws:SourceAccount too.
func TestSourceAccountsIfExistsPinsWhereTheKeyIsPresent(t *testing.T) {
	const own, other = "111122223333", "444455556666"
	recorder := func(account string) string { return "arn:aws:config:*:" + account + ":*" }
	for _, c := range []struct {
		name        string
		condition   string
		none, holds bool
	}{
		{"the account, and another where present", sourceCondition("StringEquals", "aws:SourceAccount", own) + "," + sourceCondition("StringEqualsIfExists", "aws:SourceAccount", other), true, false},
		{"the account's recorder, and another's where present", sourceCondition("ArnLike", "aws:SourceArn", recorder(own)) + "," + sourceCondition("ArnLikeIfExists", "aws:SourceArn", recorder(other)), true, false},
		{"the account, and the account where present", sourceCondition("StringEquals", "aws:SourceAccount", own) + "," + sourceCondition("StringEqualsIfExists", "aws:SourceAccount", own), false, true},
		{"any value, and the account where present", sourceCondition("StringLike", "aws:SourceAccount", "*") + "," + sourceCondition("StringLikeIfExists", "aws:SourceAccount", own), false, true},
		{"the key present, and the account where present", sourceCondition("Null", "aws:SourceAccount", "false") + "," + sourceCondition("StringEqualsIfExists", "aws:SourceAccount", own), false, true},
		{"the key present, and the account's recorder where present", sourceCondition("Null", "aws:SourceArn", "false") + "," + sourceCondition("ArnEqualsIfExists", "aws:SourceArn", "arn:aws:config:us-east-1:"+own+":x"), false, true},
		{"the account's recorder, and another where present", sourceCondition("ArnLike", "aws:SourceArn", recorder(own)) + "," + sourceCondition("StringEqualsIfExists", "aws:SourceAccount", other), false, true},
		{"the account's recorder where present, and the account", sourceCondition("ArnLikeIfExists", "aws:SourceArn", recorder(other)) + "," + sourceCondition("StringEquals", "aws:SourceAccount", own), false, true},
		{"another where present", sourceCondition("StringEqualsIfExists", "aws:SourceAccount", other), false, false},
		{"the account, and another where present not as AWS writes it", sourceCondition("StringEquals", "aws:SourceAccount", own) + "," + sourceCondition("stringEqualsIfExists", "aws:SourceAccount", other), false, true},
	} {
		got := SourceAccounts(serviceStatement(c.condition), SourceKeysNotKnown)
		if got.AdmitsNone() != c.none || got.HoldsTo(own) != c.holds {
			t.Errorf("%s: admits none %v and holds %v, want %v and %v", c.name, got.AdmitsNone(), got.HoldsTo(own), c.none, c.holds)
		}
	}
}

// TestSourceAccountsReadNothingUnread: a statement the parser does not
// read whole, or a key written twice, pins nothing.
func TestSourceAccountsReadNothingUnread(t *testing.T) {
	// the control: the same statement written once, whole, pins, so the
	// cases below pin nothing for being unread, not because nothing is
	const whole = `{"Effect":"Allow","Principal":{"Service":"config.amazonaws.com"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:SourceAccount":"111122223333"}}}`
	if got := SourceAccounts([]byte(whole), SourceKeysNotKnown); len(got.Pins) != 1 {
		t.Fatalf("the control pins %v, want one", got.Pins)
	}
	for _, s := range []string{
		`not json`,
		`{"Effect":"Allow","Principal":{"Service":"config.amazonaws.com"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:SourceAccount":"111122223333","aws:SourceAccount":"444455556666"}}}`,
		`{"Effect":"Allow","Principal":{"Service":"config.amazonaws.com"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:SourceAccount":111122223333}}}`,
	} {
		if got := SourceAccounts([]byte(s), SourceKeysNotKnown); len(got.Pins) != 0 {
			t.Errorf("%s: pins %v, want none", s, got.Pins)
		}
	}
}

// TestSourceConditionsSayEachCondition: every condition on either key is
// listed, with what it names and what it pins, nil for one that names or
// pins nothing; and SourcePin, which reads a condition kept lower-cased,
// pins nothing on another key.
func TestSourceConditionsSayEachCondition(t *testing.T) {
	const own, other = "111122223333", "444455556666"
	got := SourceConditions(serviceStatement(sourceCondition("StringEquals", "aws:SourceAccount", own)+","+sourceCondition("StringEqualsIfExists", "aws:SourceArn", "arn:aws:config:us-east-1:"+other+":*")), SourceKeysNotKnown)
	want := []SourceCondition{{Key: "aws:sourceaccount", Names: []string{own}, Pin: []string{own}}, {Key: "aws:sourcearn", Names: []string{other}}}
	if !slices.EqualFunc(got, want, func(a, b SourceCondition) bool {
		return a.Key == b.Key && slices.Equal(a.Names, b.Names) && slices.Equal(a.Pin, b.Pin)
	}) {
		t.Errorf("conditions %+v, want %+v", got, want)
	}
	for _, s := range []string{"not json", `{"Effect":"Allow","Principal":{"Service":"config.amazonaws.com"},"Action":"sts:AssumeRole","Condition":"aws:SourceAccount"}`} {
		if SourceConditions([]byte(s), SourceKeysNotKnown) != nil {
			t.Errorf("%s: a statement not read whole lists conditions", s)
		}
	}
	for _, c := range []struct{ operator, key string }{{"arnlike", "aws:sourceaccount"}, {"stringequalsifexists", "aws:sourcearn"}} {
		if pin := SourcePin(c.operator, c.key, []string{"arn:aws:config:us-east-1:" + own + ":*"}); pin != nil {
			t.Errorf("%s on %s pins %v", c.operator, c.key, pin)
		}
	}
	if pin := SourcePin("stringequals", "aws:principalaccount", []string{own}); pin != nil {
		t.Errorf("another key pins %v", pin)
	}
	if pin := SourcePin("stringequals", "aws:sourceaccount", []string{own}); !slices.Equal(pin, []string{own}) {
		t.Errorf("a kept condition pins %v, want %v", pin, []string{own})
	}
}

// TestADenyRefusesBeyondTheAccountItSparesAlone: a Deny read whole that
// names the service, or "*" itself, through sts:AssumeRole, and whose every
// condition is on aws:SourceAccount or aws:SourceArn under a negated
// operator sparing the account alone, refuses every request of the service
// that is not for a resource of that account, with IfExists or without. A
// Deny sparing another account too, refusing on another key as well,
// needing the key present, through another action, on {"AWS": "*"}, on
// another service, an Allow, or a Deny read against no account, does not.
func TestADenyRefusesBeyondTheAccountItSparesAlone(t *testing.T) {
	const own, other = "111122223333", "444455556666"
	const ecs = trust.IssuerRef(ServiceIssuerPrefix + "ecs-tasks.amazonaws.com")
	statement := func(effect, principal, action, conditions string) Statement {
		d, err := ParseTrustPolicy([]byte(`{"Version":"2012-10-17","Statement":[{"Effect":"` + effect + `","Principal":` + principal + `,"Action":` + action + `,"Condition":{` + conditions + `}}]}`))
		if err != nil || len(d.Statements) != 1 {
			t.Fatalf("the policy is not read: %v", err)
		}
		return d.Statements[0]
	}
	spares := `"StringNotEquals":{"aws:SourceAccount":"` + own + `"}`
	for _, c := range []struct {
		name                         string
		effect, principal, action, w string
		account                      string
		want                         bool
	}{
		{"on * itself", "Deny", `"*"`, `"sts:AssumeRole"`, spares, own, true},
		{"naming the service", "Deny", `{"Service":"ecs-tasks.amazonaws.com"}`, `"sts:AssumeRole"`, spares, own, true},
		{"naming it among others", "Deny", `{"Service":["lambda.amazonaws.com","ECS-Tasks.amazonaws.com"]}`, `["sts:TagSession","sts:AssumeRole"]`, spares, own, true},
		{"through every action of STS", "Deny", `"*"`, `"sts:*"`, spares, own, true},
		{"by IfExists", "Deny", `"*"`, `"sts:AssumeRole"`, `"StringNotEqualsIfExists":{"aws:SourceAccount":"` + own + `"}`, own, true},
		{"by the source ARN", "Deny", `"*"`, `"sts:AssumeRole"`, `"ArnNotLike":{"aws:SourceArn":"arn:aws:ecs:*:` + own + `:*"}`, own, true},
		{"by both keys", "Deny", `"*"`, `"sts:AssumeRole"`, spares + `,"ArnNotEquals":{"aws:SourceArn":"arn:aws:ecs:us-east-1:` + own + `:task/a"}`, own, true},
		{"sparing another account", "Deny", `"*"`, `"sts:AssumeRole"`, spares, other, false},
		{"sparing the account and another", "Deny", `"*"`, `"sts:AssumeRole"`, `"StringNotEquals":{"aws:SourceAccount":["` + own + `","` + other + `"]}`, own, false},
		{"sparing a pattern", "Deny", `"*"`, `"sts:AssumeRole"`, `"StringNotLike":{"aws:SourceAccount":"1111*"}`, own, false},
		{"refusing on another key too", "Deny", `"*"`, `"sts:AssumeRole"`, spares + `,"StringEquals":{"aws:PrincipalTag/team":"a"}`, own, false},
		{"needing the key present", "Deny", `"*"`, `"sts:AssumeRole"`, spares + `,"Null":{"aws:SourceAccount":"false"}`, own, false},
		{"under an operator in another case", "Deny", `"*"`, `"sts:AssumeRole"`, `"stringnotequals":{"aws:SourceAccount":"` + own + `"}`, own, false},
		{"under a comparison, not its negation", "Deny", `"*"`, `"sts:AssumeRole"`, `"StringEquals":{"aws:SourceAccount":"` + own + `"}`, own, false},
		{"with no condition", "Deny", `"*"`, `"sts:AssumeRole"`, ``, own, false},
		{"through another action", "Deny", `"*"`, `"sts:TagSession"`, spares, own, false},
		{"on {\"AWS\":\"*\"}", "Deny", `{"AWS":"*"}`, `"sts:AssumeRole"`, spares, own, false},
		{"on another service", "Deny", `{"Service":"lambda.amazonaws.com"}`, `"sts:AssumeRole"`, spares, own, false},
		{"an Allow", "Allow", `"*"`, `"sts:AssumeRole"`, spares, own, false},
		{"read against no account", "Deny", `"*"`, `"sts:AssumeRole"`, spares, "", false},
	} {
		if got := statement(c.effect, c.principal, c.action, c.w).RefusesBeyond(ecs, c.account); got != c.want {
			t.Errorf("a Deny %s: refuses beyond the account %v, want %v", c.name, got, c.want)
		}
	}
	for _, c := range []struct {
		operator string
		values   []string
		want     []string
	}{
		{"stringnotequals", []string{own}, []string{own}},
		{"stringnotlikeifexists", []string{own, own}, []string{own}},
		{"arnnotlike", []string{"arn:aws:ecs:*:" + own + ":*"}, nil},
		{"stringequals", []string{own}, nil},
		{"stringnotequalsignorecase", []string{own}, nil},
		{"stringnotequals", nil, nil},
	} {
		if got := SparedAccounts(c.operator, sourceAccountKey, c.values); !slices.Equal(got, c.want) {
			t.Errorf("%s %q on aws:SourceAccount spares %q, want %q", c.operator, c.values, got, c.want)
		}
	}
}

// sourceKeysOf is what is known of how the requests of service carry the
// two keys in the partition aws, as a caller passes it on
// (ring.Facts.SourceKeys).
func sourceKeysOf(service string) SourceKeys {
	switch w, _ := HandedWorkloadOf(service); {
	case w.NamesAccount:
		return SourceKeysNameTheAccount
	case NeverSends(service, ""):
		return SourceKeysNeverSent
	}
	return SourceKeysNotKnown
}

// TestSourceAccountsReadWhatTheServiceSends: a condition on either key says
// of a request what the service puts in the key. Step Functions' page shows
// it naming the role's own account in both, so of its requests an IfExists
// pins, and a refusal refuses, with nothing else needing the key present.
// API Gateway sends neither, so nothing of them is read. Of any other
// service the reading is the one every other test here holds.
func TestSourceAccountsReadWhatTheServiceSends(t *testing.T) {
	const own, other = "111122223333", "444455556666"
	const states, gateway = "states.amazonaws.com", "apigateway.amazonaws.com"
	for _, c := range []struct {
		name, condition, service string
		holds, shuts, only       bool
	}{
		{"the account where present", sourceCondition("StringEqualsIfExists", "aws:SourceAccount", own), config, false, false, true},
		{"the account where present", sourceCondition("StringEqualsIfExists", "aws:SourceAccount", own), states, true, false, true},
		{"the account where present", sourceCondition("StringEqualsIfExists", "aws:SourceAccount", own), "States.amazonaws.com", true, false, true},
		{"the account where present", sourceCondition("StringEqualsIfExists", "aws:SourceAccount", own), gateway, false, false, true},
		{"another's resource where present", sourceCondition("ArnLikeIfExists", "aws:SourceArn", "arn:aws:states:*:"+other+":*"), config, false, false, false},
		{"another's resource where present", sourceCondition("ArnLikeIfExists", "aws:SourceArn", "arn:aws:states:*:"+other+":*"), states, false, true, false},
		{"another's resource where present", sourceCondition("ArnLikeIfExists", "aws:SourceArn", "arn:aws:states:*:"+other+":*"), gateway, false, false, true},
		{"the account refused", sourceCondition("StringNotEquals", "aws:SourceAccount", own), config, false, false, false},
		{"the account refused", sourceCondition("StringNotEquals", "aws:SourceAccount", own), states, false, true, false},
		{"another refused", sourceCondition("StringNotEquals", "aws:SourceAccount", other), states, false, false, false},
		{"the account or another", sourceCondition("StringEquals", "aws:SourceAccount", own, other), states, false, false, false},
		{"no account whole", sourceCondition("StringLike", "aws:SourceAccount", "1111*"), states, false, false, false},
		{"no condition", "", config, false, false, true},
	} {
		r := SourceAccounts(serviceStatement(c.condition), sourceKeysOf(c.service))
		if r.HoldsTo(own) != c.holds || r.ShutsOut(own) != c.shuts || r.NamesOnly(own) != c.only {
			t.Errorf("%s, %s: holds %v, shuts out %v, names the account alone %v; want %v, %v, %v", c.service, c.name, r.HoldsTo(own), r.ShutsOut(own), r.NamesOnly(own), c.holds, c.shuts, c.only)
		}
	}
	if (SourceReading{Named: [][]string{nil}}).NamesOnly("") {
		t.Error("with no account read, a condition names the account alone")
	}
	for service, sends := range map[string]bool{config: true, states: true, gateway: false, "APIGateway.amazonaws.com": false} {
		if NeverSends(service, "") == sends {
			t.Errorf("NeverSends(%q) is %v", service, sends)
		}
	}
}

// TestSourceOrganisationsAreHeldByAWholeID: a condition on aws:SourceOrgID
// holds every request to a resource of the Organizations it names only
// where it fails with the key absent and each value is an Organization's id
// whole. AWS sends the key only for a resource "owned by an account which
// is a member of an organization", so an IfExists lets every other in.
func TestSourceOrganisationsAreHeldByAWholeID(t *testing.T) {
	const one, two = "o-exampleorgid", "o-zzzzzzzzzz"
	for _, c := range []struct {
		operator     string
		values, held []string
	}{
		{"stringequals", []string{one}, []string{one}},
		{"stringlike", []string{one, two}, []string{one, two}},
		{"stringlike", []string{one, "o-zz*"}, nil},
		{"stringlike", []string{"*"}, nil},
		{"stringequals", []string{"111122223333"}, nil},
		{"stringequalsifexists", []string{one}, nil},
		{"stringnotequals", []string{one}, nil},
		{"foranyvalue:stringequals", []string{one}, nil},
		{"stringequals", nil, nil},
	} {
		if got := SourceOrganisations(c.operator, c.values); !slices.Equal(got, c.held) {
			t.Errorf("%s %q holds to %q, want %q", c.operator, c.values, got, c.held)
		}
	}
}

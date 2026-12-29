package aws

import (
	"slices"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// SourceReading is what a statement's conditions on aws:SourceAccount and
// aws:SourceArn say of the account whose resource a service acts for.
type SourceReading struct {
	// Pins holds, for each condition that requires one, the accounts its
	// values name: every request the statement admits comes from a
	// resource of one of each.
	Pins [][]string
	// AbsentAndPresent holds each key, lower-cased, that one condition
	// needs absent from the request and another needs present in it, in
	// the order the statement writes them: no request meets both.
	AbsentAndPresent []string
	// Refused holds the accounts a condition on aws:SourceAccount refuses
	// wherever the key is present (SourceCondition.Refuses), where another
	// condition of the statement needs the key present, in the order the
	// statement writes them, each once: no request it admits comes from a
	// resource of one.
	Refused []string
	// Named holds, for each condition the statement writes on either key,
	// read or not, the accounts it names (SourceCondition.Names), nil for
	// one that names none.
	Named [][]string
}

// sourceAccountKey and sourceArnKey are the keys as this parser files a
// condition key, lower-cased.
const (
	sourceAccountKey = "aws:sourceaccount"
	sourceArnKey     = "aws:sourcearn"
)

// SourceAccounts reads the conditions on aws:SourceAccount and
// aws:SourceArn in a statement, its bytes as a grant's Source carries them.
// AWS, on the global condition keys page
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html),
// read 13 December 2026, of aws:SourceAccount: "This key is included in
// the request context only when the call to your resource is being made
// directly by an AWS service principal on behalf of a resource for which
// the configuration triggered the service-to-service request."; "The
// calling service passes the account ID of the original resource to the
// called service."; "Value type – Single-valued". Of aws:SourceArn: "When
// the source's ARN includes the account ID, it is not necessary to use
// aws:SourceAccount with aws:SourceArn."
//
// So only operators that compare the one value whole are read for what
// they pin: StringEquals and StringLike on aws:SourceAccount, and
// ArnEquals, ArnLike, StringEquals and StringLike on aws:SourceArn. A
// condition pins the accounts its values name where every value names one
// whole: twelve digits, with no wildcard or policy variable, in the
// account's field of an ARN. ArnLike matches each of an ARN's fields
// apart, so a wildcard in an earlier field leaves the account's field as
// written; a string operator's wildcard may run across fields, so under
// one, a wildcard or a policy variable before the account pins nothing.
// A negated operator and a set operator hold where the key is absent, or
// say nothing of the one value, and pin nothing. A negated operator on
// aws:SourceAccount refuses the accounts its values name whole
// (refusedAccounts), which matters only where another condition needs the
// key present (SourceReading.ShutsOut). One on aws:SourceArn refuses
// nothing read: the key carries the account only "When the source's ARN
// includes the account ID", and no sentence read says what ARN a service
// sends.
//
// AWS, on the condition operators page
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html),
// read 19 December 2026: "If the key that you specify in a policy
// condition is not present in the request context, the values do not
// match and the condition is false."; of IfExists: "If the condition key
// is present in the context of the request, process the key as specified
// in the policy. If the key is not present, evaluate the condition element
// as true."; of Null: "use either true (the key doesn't exist — it is
// null) or false (the key exists and its value is not null)". So each of
// the four operators needs its key present, whatever its values, and so
// does Null "false"; Null "true" needs it absent; and an IfExists pins
// only where another condition of the statement needs its key present
// (ReadTogether). Nothing read says a request carrying one key carries the
// other, so a key needed present says nothing of the other's presence.
//
// What a condition does turns on service too, the one whose requests it is
// read of: one that never sends the keys, or one that always sends its
// role's own account in them (ReadTogether).
//
// A statement the parser does not read whole, and a key written twice,
// pin nothing and need nothing. Pins only narrow: the conditions of a
// statement hold together, so a condition left unread beside a pin leaves
// no request outside it.
func SourceAccounts(statement []byte, sent SourceKeys) SourceReading {
	return SourceReadingOf(SourceConditions(statement, sent))
}

// SourceReadingOf is what conditions of one statement on aws:SourceAccount
// and aws:SourceArn, as ReadTogether gives them, say together: the pins of
// those that pin, the keys one needs absent and another present, the
// accounts each refusal refuses, and those each condition names.
func SourceReadingOf(conditions []SourceCondition) SourceReading {
	var out SourceReading
	for _, c := range conditions {
		out.Named = append(out.Named, c.Names)
		if c.Pin != nil {
			out.Pins = append(out.Pins, c.Pin)
		}
		if c.presence == absent && neededPresent(conditions, c.Key) && !slices.Contains(out.AbsentAndPresent, c.Key) {
			out.AbsentAndPresent = append(out.AbsentAndPresent, c.Key)
		}
		for _, account := range c.Refuses {
			if !slices.Contains(out.Refused, account) {
				out.Refused = append(out.Refused, account)
			}
		}
	}
	return out
}

// SourceCondition is one condition of a statement on aws:SourceAccount or
// aws:SourceArn: its key, lower-cased; the accounts its values name, nil
// where it is no comparison or a value names none whole; those it pins,
// the same ones where every request must carry the key, and else nil; the
// accounts it refuses wherever its key is present, nil where it refuses
// none; and whether it needs the key present in the request, or absent
// from it.
type SourceCondition struct {
	Key      string
	Names    []string
	Pin      []string
	Refuses  []string
	presence presence
}

// presence is what a condition needs of whether its key is in the
// request: nothing, the key present, or the key absent.
type presence uint8

const (
	presentOrAbsent presence = iota
	present
	absent
)

// SourceConditions are the statement's conditions on aws:SourceAccount and
// aws:SourceArn, each with what it names, pins, refuses and needs as
// SourceAccounts reads it of requests that carry the two as sent says, in
// the order the statement writes them; of a statement not read whole, each
// with nothing but its key. Null reads its value as the parser's note on it
// does: a JSON boolean as its text.
func SourceConditions(statement []byte, sent SourceKeys) []SourceCondition {
	root, err := parseTree(statement)
	if err != nil {
		return nil
	}
	s := parseStatement(root, "statement")
	var out []SourceCondition
	for _, c := range s.Conditions.constraints {
		key := fold(c.key)
		if key != sourceAccountKey && key != sourceArnKey {
			continue
		}
		read := SourceCondition{Key: key}
		texts, bad, _ := leaves(c.value)
		if c.operator == "Null" {
			texts, bad = valuesWritten(c.value), nil
		}
		if len(s.findings.widenings) == 0 && c.repeated.message == "" && bad == nil && ReadsSourceOperator(c.operator) {
			read = SourceConditionOf(fold(c.operator), key, texts)
		}
		out = append(out, read)
	}
	return ReadTogether(out, sent)
}

// SourceConditionOf is one condition on key under operator, both
// lower-cased, with values as written, read alone: what it pins and
// refuses where its key is present, and what it needs of whether the key
// is. A reader that holds a condition only lower-cased and its values once
// each, as text, as an answer keeps one unread, reads it with this, and so
// takes an operator written in another case, a value written as a number,
// a Null whose one value was written twice, an operator block written
// twice, a key written twice under one operator, and every condition of a
// statement not read whole, such as one writing NotAction, as the
// statement's own reading does not: such a reading pins, refuses or needs
// where the statement's did not, never the other way. An answer keeps
// each such condition as it keeps the one SourceConditions reads, so the
// reader cannot tell the two apart, and a re-mark that places the grant
// otherwise for it declines an answer this build wrote.
func SourceConditionOf(operator, key string, values []string) SourceCondition {
	c := SourceCondition{Key: key}
	base, ifExists := strings.CutSuffix(operator, "ifexists")
	switch {
	case operator == "null" && slices.Equal(values, []string{"true"}):
		c.presence = absent
	case operator == "null" && slices.Equal(values, []string{"false"}):
		c.presence = present
	case slices.Contains(comparisons, base) && len(values) > 0:
		c.Names = SourcePin(base, key, values)
		c.Pin = c.Names
		if !ifExists {
			c.presence = present
		}
	case slices.Contains(refusals, base) && key == sourceAccountKey:
		c.Refuses = refusedAccounts(values)
	}
	return c
}

// refusals are the negated operators, lower-cased, under which a condition
// on aws:SourceAccount refuses the accounts its values name
// (refusedAccounts): the negations of StringEquals and StringLike, and
// StringNotEqualsIgnoreCase, since an account ID is digits alone.
var refusals = []string{"stringnotequals", "stringnotequalsignorecase", "stringnotlike"}

// refusedAccounts are the values of a negated condition on
// aws:SourceAccount that name an account whole, twelve digits with no
// wildcard, each once in the order written; nil where none does. AWS, on
// the condition operators page, read 19 December 2026: "If the policy
// condition requires that the key is not matched, such as StringNotLike or
// ArnNotLike, and the right key is not present, the condition is true.";
// and of several values
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-logic-multiple-context-keys-or-values.html,
// read 19 December 2026): "If a single negated matching condition operator
// includes multiple values for a context key, those values are evaluated
// using a logical NOR." So a request that carries the key naming one of
// them fails the condition, whatever its other values; one without the key
// meets it, IfExists or not, and the condition needs nothing of whether
// the key is present. A value with a wildcard or a policy variable may
// refuse more, and is not read: what it refuses is not settled here.
func refusedAccounts(values []string) []string {
	var out []string
	for _, v := range values {
		if isAccountID(v) && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

// SourceKeys is what is known of how a service's requests carry
// aws:SourceAccount and aws:SourceArn (ring.Facts.SourceKeys).
type SourceKeys uint8

const (
	// SourceKeysNotKnown: a request may carry them or not.
	SourceKeysNotKnown SourceKeys = iota
	// SourceKeysNameTheAccount: each request names the role's own account
	// in them (Workload.NamesAccount).
	SourceKeysNameTheAccount
	// SourceKeysNeverSent: no request carries either (NeverSends).
	SourceKeysNeverSent
)

// ReadTogether is conditions of one statement, each read alone
// (SourceConditionOf), as they read together of a service's requests, which
// carry the two keys as sent says: an IfExists pins, and a refusal refuses,
// only where the key is present, since each holds where it is absent
// (ShutsOut): where another condition needs it so, or where the requests
// name the role's account in it. A comparison without IfExists needs its
// key present itself, and so pins. A service that never sends either key is
// let in by every condition that holds where its key is absent, and by no
// other, which admits nobody (neverMetBy); so none of them says anything of
// its requests.
func ReadTogether(conditions []SourceCondition, sent SourceKeys) []SourceCondition {
	if sent == SourceKeysNeverSent {
		return nil
	}
	out := slices.Clone(conditions)
	for i, c := range out {
		if sent != SourceKeysNameTheAccount && !neededPresent(conditions, c.Key) {
			out[i].Pin, out[i].Refuses = nil, nil
		}
	}
	return out
}

// neededPresent reports whether a condition needs key present.
func neededPresent(conditions []SourceCondition, key string) bool {
	return slices.ContainsFunc(conditions, func(c SourceCondition) bool { return c.Key == key && c.presence == present })
}

// comparisons are the operators that compare the one value of either key,
// lower-cased, as SourcePin takes them.
var comparisons = []string{"stringequals", "stringlike", "arnequals", "arnlike"}

// sourceOperators are the operators a condition on either key is read
// under, as AWS writes them: the four comparisons and the three refusals,
// each with IfExists and without, and Null.
var sourceOperators = []string{"StringEquals", "StringLike", "ArnEquals", "ArnLike", "StringEqualsIfExists", "StringLikeIfExists", "ArnEqualsIfExists", "ArnLikeIfExists", "StringNotEquals", "StringNotEqualsIgnoreCase", "StringNotLike", "StringNotEqualsIfExists", "StringNotEqualsIgnoreCaseIfExists", "StringNotLikeIfExists", "Null"}

// ReadsSourceOperator reports whether SourceConditions reads a condition
// on either key under operator as the statement writes it: one of AWS's
// fifteen, in AWS's case. One written in another case pins, refuses and
// needs nothing.
func ReadsSourceOperator(operator string) bool {
	return slices.Contains(sourceOperators, operator)
}

// SourcePin is the accounts a condition under operator on key names, both
// lower-cased, with values as written: every value must name an account
// whole, or the condition pins none and SourcePin is nil.
func SourcePin(operator, key string, values []string) []string {
	var pin []string
	for _, text := range values {
		account, ok := sourceAccountOf(key, operator, text)
		if !ok {
			return nil
		}
		if !slices.Contains(pin, account) {
			pin = append(pin, account)
		}
	}
	return pin
}

// sourceAccountOf is the account one value of a condition on key under
// operator, lower-cased, names whole, if it names one.
func sourceAccountOf(key, operator, value string) (string, bool) {
	if key == sourceAccountKey {
		if operator != "stringequals" && operator != "stringlike" {
			return "", false
		}
		return value, isAccountID(value)
	}
	if key != sourceArnKey {
		return "", false
	}
	switch operator {
	case "arnequals", "arnlike", "stringequals", "stringlike":
	default:
		return "", false
	}
	fields := strings.SplitN(value, ":", 6)
	if len(fields) < 6 {
		return "", false
	}
	if operator != "arnlike" && operator != "arnequals" {
		if before := strings.Join(fields[:4], ":"); strings.ContainsAny(before, "*?") || strings.Contains(before, "${") {
			return "", false
		}
	}
	return fields[4], isAccountID(fields[4])
}

// HoldsTo reports whether the reading holds every request to a resource of
// account alone: some request satisfies it, and its pins share that
// account and no other.
func (r SourceReading) HoldsTo(account string) bool {
	shared, pinned := r.shared()
	return !r.AdmitsNone() && pinned && account != "" && slices.Equal(shared, []string{account})
}

// NamesOnly reports whether every condition the reading is of names account
// and no other, as where there is none: nothing then says that a service
// passed the role acts for anybody else.
func (r SourceReading) NamesOnly(account string) bool {
	return !slices.ContainsFunc(r.Named, func(named []string) bool { return account == "" || !slices.Equal(named, []string{account}) })
}

// ShutsOut reports whether the reading admits no request from a resource
// of account: account is known, and either some condition pins and the
// accounts its pins share, one of which every request it admits comes
// from, are not it, or the reading refuses it (Refused). A service given
// the role by passing it acts for a resource of the role's own account
// alone, since IAM writes "You can only use the PassRole permission to
// pass an IAM role to a service that shares the same AWS account."
// (passRole); the calling service sends that resource's account ("The
// calling service passes the account ID of the original resource to the
// called service.", on the global condition keys page), as ECS's page on
// the task role writes of the trust it recommends against the confused
// deputy: "specify the AWS account number that you use when launching
// tasks" (https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html);
// and a pin needs its key present. So where the pins name only other
// accounts, such a service makes no request the reading admits.
//
// A refusal holds where the key is absent, and the same page says the key
// "is included in the request context only when the call to your resource
// is being made directly by an AWS service principal on behalf of a
// resource for which the configuration triggered the service-to-service
// request.", its own example guarding a control with Null "so that service
// integrations that don't require the use of this key and calls by your
// principals aren't impacted". No sentence read says Lambda, EC2 or ECS
// sends the key when it assumes the role, so a refusal of the account
// shuts it out only where another condition needs the key present: then
// every request carries the key, naming the account, and fails it. A
// service whose own page shows it sending the key is shut out by the
// refusal alone (ReadTogether).
func (r SourceReading) ShutsOut(account string) bool {
	shared, pinned := r.shared()
	return account != "" && (pinned && !slices.Contains(shared, account) || slices.Contains(r.Refused, account))
}

// AdmitsNone reports whether no request satisfies the reading: it needs a
// key both absent and present, or its pins share no account, and a
// request comes from one resource, of one account.
func (r SourceReading) AdmitsNone() bool {
	shared, pinned := r.shared()
	return len(r.AbsentAndPresent) > 0 || pinned && len(shared) == 0
}

// shared is the accounts every pin names, since the conditions of a
// statement hold together; pinned is false where no condition pins, and a
// request may come from a resource of any account.
func (r SourceReading) shared() (accounts []string, pinned bool) {
	if len(r.Pins) == 0 {
		return nil, false
	}
	accounts = slices.Clone(r.Pins[0])
	for _, pin := range r.Pins[1:] {
		accounts = slices.DeleteFunc(accounts, func(a string) bool { return !slices.Contains(pin, a) })
	}
	return accounts, true
}

// negatedSourceOperators are the operators a Deny's condition on either key
// is read under as sparing accounts (SparedAccounts), as AWS writes them:
// each of the four comparisons negated, with IfExists and without.
var negatedSourceOperators = []string{"StringNotEquals", "StringNotLike", "ArnNotEquals", "ArnNotLike", "StringNotEqualsIfExists", "StringNotLikeIfExists", "ArnNotEqualsIfExists", "ArnNotLikeIfExists"}

// SparedAccounts is the accounts a negated condition on key under
// operator, both lower-cased, with values as written, spares: the accounts
// its values name, read as SourcePin reads the comparison it negates.
// Every value must name one whole, or it spares none provably, and so does
// an operator that negates none of the four comparisons; SparedAccounts is
// then nil. IfExists changes nothing a Deny refuses: AWS, on the condition
// operators page
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html),
// read 19 December 2026: "If the policy condition requires that the key is
// not matched, such as StringNotLike or ArnNotLike, and the right key is
// not present, the condition is true."; and "If you are using an "Effect":
// "Deny" element with a negated condition operator like
// StringNotEqualsIfExists, the request is still denied even if the
// condition key is not present." So a Deny under such a condition refuses
// every request that does not carry the key naming an account it spares.
func SparedAccounts(operator, key string, values []string) []string {
	base, _ := strings.CutSuffix(operator, "ifexists")
	negated, ok := strings.CutPrefix(base, "stringnot")
	if ok {
		negated = "string" + negated
	} else if negated, ok = strings.CutPrefix(base, "arnnot"); ok {
		negated = "arn" + negated
	}
	if !ok || !slices.Contains(comparisons, negated) || len(values) == 0 {
		return nil
	}
	return SourcePin(negated, key, values)
}

// sourceOrgKey is aws:SourceOrgID as this parser files a condition key,
// lower-cased.
const sourceOrgKey = "aws:sourceorgid"

// SourceOrganisations is the AWS Organizations a condition on
// aws:SourceOrgID under operator, lower-cased, with values as written,
// holds every request to a resource of one of: under StringEquals or
// StringLike, where every value is an Organization's id whole; nil for any
// other. AWS, on the global condition keys page, read 27 December 2026:
// "The calling service passes the organization ID of the original resource
// to the called service.", which is in the request only where the
// resource's account "is a member of an organization". So an IfExists
// leaves in every account that is in none, and holds a request to nothing.
func SourceOrganisations(operator string, values []string) []string {
	if operator != "stringequals" && operator != "stringlike" || slices.ContainsFunc(values, func(v string) bool { return !isOrganisationID(v) }) {
		return nil
	}
	return values
}

// RefusesBeyond reports whether the statement, a Deny, refuses every
// request the service issuer names makes through sts:AssumeRole that is
// not for a resource of account: the statement is read whole; it names the
// service, or is "*" itself, which "You can use a wildcard (*) to specify
// all principals" says reaches every principal
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html,
// read 19 December 2026); its actions cover sts:AssumeRole; and it writes
// a condition, every one on aws:SourceAccount or aws:SourceArn, written
// once, under a negated operator as AWS writes it, sparing account alone
// (SparedAccounts). The conditions of a statement hold together, so a
// condition on any other key, or one sparing another account as well, or
// a Null needing the key present, leaves a request beyond the account the
// Deny does not refuse. {"AWS": "*"} is read as "*" elsewhere, but the
// same page says the two are equivalent "For anonymous users", and no page
// read says it reaches a service principal, so it refuses none here.
func (s Statement) RefusesBeyond(issuer trust.IssuerRef, account string) bool {
	if s.Effect != trust.Deny || !isAccountID(account) || len(s.findings.widenings) > 0 || s.Actions.unknown || !s.Actions.covers(assumeRole) || len(s.Conditions.constraints) == 0 {
		return false
	}
	if !slices.ContainsFunc(s.Principals.list, func(p principal) bool {
		return len(p.findings.widenings) == 0 && (p.kind == principalAnyone && p.member == "" || p.kind == principalService && p.issuer == issuer)
	}) {
		return false
	}
	for _, c := range s.Conditions.constraints {
		key := fold(c.key)
		texts, bad, _ := leaves(c.value)
		if key != sourceAccountKey && key != sourceArnKey || c.repeated.message != "" || bad != nil || !slices.Contains(negatedSourceOperators, c.operator) || !slices.Equal(SparedAccounts(fold(c.operator), key, texts), []string{account}) {
			return false
		}
	}
	return true
}

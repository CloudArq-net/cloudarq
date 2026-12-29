package report

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// What a service handed its role puts in aws:SourceAccount and
// aws:SourceArn when it assumes the role, as far as its own pages say: the
// role's own account, neither key, or nothing that was read.
var (
	namesItsAccount = []string{"batch.amazonaws.com", "monitoring.rds.amazonaws.com", "scheduler.amazonaws.com", "states.amazonaws.com"}
	namesNoAccount  = []string{"apigateway.amazonaws.com"}
	namesNotRead    = []string{"batchoperations.s3.amazonaws.com", "events.amazonaws.com", "glue.amazonaws.com", "s3.amazonaws.com"}
)

// whose is how a population of a handed service reads: where it is placed, on
// what, and what its how line says of whose resources the service acts for;
// the zero value is nobody.
type whose struct{ place, basis, ground, says string }

// The ways a door of a handed service reads.
var (
	nobodyGetsIn    = whose{}
	byPassing       = whose{"service", "service-account-workload", "pass-rule", ", with no condition"}
	besideCondition = whose{"service", "service-account-workload", "pass-rule", ", and no condition it writes is read as narrowing it"}
	byItsCondition  = whose{"service", "service-account-workload", "trust-condition", ", and its condition on aws:SourceAccount or aws:SourceArn is read as holding it to this account's own resources; no other condition it writes is read as narrowing it"}
	theOrganisation = whose{"outsider", "service-organisation-workload", "pass-rule", ", and its condition on aws:SourceOrgID is read as holding it to this account's AWS Organization; no other condition it writes is read as narrowing it"}
)

// notKnownWhose is a door whose how line says why it is not known whose
// resources the service acts for.
func notKnownWhose(why string) whose {
	return whose{"service", "service-principal", "pass-rule", ", and " + why + "; whose resources it then acts for is not known"}
}

// ways are the populations of a door whose first reads so: beside a service
// held to the Organization stands the same service handed its role, since the
// condition says nothing of who makes it act.
func (w whose) ways() []whose {
	switch w {
	case nobodyGetsIn:
		return nil
	case theOrganisation:
		return []whose{w, {byPassing.place, byPassing.basis, byPassing.ground, w.says}}
	}
	return []whose{w}
}

// whoseOf is how each population of the answer to a role trusting one service
// reads.
func whoseOf(t *testing.T, answer []byte) []whose {
	t.Helper()
	var a Answer
	if err := json.Unmarshal(answer, &a); err != nil || a.Error != "" || len(a.Grants) != 1 {
		t.Fatalf("not an answer of one grant: %v\n%s", err, answer)
	}
	var out []whose
	for _, p := range a.Grants[0].Populations {
		_, says, _ := strings.Cut(p.Way.How.Sentence, " names this service")
		out = append(out, whose{p.Place, p.Basis, p.Ground, strings.TrimSuffix(strings.TrimSuffix(says, "."), ", so the set shown is an upper bound")})
	}
	return out
}

// TestWhoseResourcesAHandedServiceActsFor: IAM lets only the role's own
// account pass a role to a service, so a service handed its role acts for
// that account, unless a condition of the trust says it may act for
// somebody else. What such a condition does turns on what the service puts
// in the key. One whose own page shows it naming the role's account is let
// in by a condition naming that account and shut out by one naming only
// another; one that sends neither key is let in by neither; and of one
// whose page says nothing, a condition naming another account leaves it
// not known whom it acts for, and the door names that account. A condition
// on aws:SourceOrgID naming the Organization the account is in leaves the
// service acting for that Organization, whatever stands beside it, unless
// it is known to act for the account; and one naming another Organization,
// or on a key the engine does not read, leaves it not known, and the door
// says which. Placed again from
// the answer kept, with an answer about the Organization or with none, a
// door reads as a scan with that answer reads it.
func TestWhoseResourcesAHandedServiceActsFor(t *testing.T) {
	const own, other, another = bundleAccount, "444455556666", "o-zzzzzzzzzz"
	account := func(operator string, a ...string) string {
		names, _ := json.Marshal(a)
		return `"` + operator + `":{"aws:SourceAccount":` + string(names) + `}`
	}
	arn := func(operator, account string) string {
		return `"` + operator + `":{"aws:SourceArn":"arn:aws:states:eu-west-1:` + account + `:*"}`
	}
	organisation := func(operator string, ids ...string) string {
		names, _ := json.Marshal(ids)
		return `"` + operator + `":{"aws:SourceOrgID":` + string(names) + `}`
	}
	const externalID = `"StringLike":{"sts:ExternalId":"x"}`
	names := func(said string) whose { return notKnownWhose("aws:SourceAccount names " + said) }
	unread := func(key string) whose { return notKnownWhose("its condition on " + key + " is not read") }
	refuses := notKnownWhose("aws:SourceAccount refuses " + own)
	eitherOrganisation := notKnownWhose("aws:SourceOrgID names " + orgID + " or " + another)
	anotherAndID := notKnownWhose("aws:SourceOrgID names " + another + " and its condition on sts:ExternalId is not read")
	twoKeys := notKnownWhose("its conditions on aws:RequestedRegion and sts:ExternalId are not read")
	for _, c := range []struct {
		name, condition           string
		itsAccount, none, notRead whose
	}{
		{"no condition", "", byPassing, byPassing, byPassing},
		{"its own account", account("StringEquals", own), byItsCondition, nobodyGetsIn, byItsCondition},
		{"another account", account("StringEquals", other), nobodyGetsIn, nobodyGetsIn, names(other)},
		{"another account's resource", arn("ArnLike", other), nobodyGetsIn, nobodyGetsIn, notKnownWhose("aws:SourceArn names " + other)},
		{"its own account or another", account("StringEquals", own, other), besideCondition, nobodyGetsIn, names(own + " or " + other)},
		{"its own account, if the key is there", account("StringEqualsIfExists", own), byItsCondition, besideCondition, besideCondition},
		{"another account, if the key is there", account("StringEqualsIfExists", other), nobodyGetsIn, besideCondition, names(other)},
		{"any account but its own", account("StringNotEquals", own), nobodyGetsIn, besideCondition, refuses},
		{"any account but its own, the key there", account("StringNotEquals", own) + `,"Null":{"aws:SourceAccount":"false"}`, nobodyGetsIn, nobodyGetsIn, refuses},
		{"no account whole", account("StringLike", "4444*"), besideCondition, nobodyGetsIn, unread("aws:SourceAccount")},
		{"the Organization", organisation("StringEquals", orgID), besideCondition, theOrganisation, theOrganisation},
		{"the Organization, twice", organisation("StringEquals", orgID) + `,` + organisation("StringLike", orgID), besideCondition, theOrganisation, theOrganisation},
		{"the Organization and its own account", organisation("StringLike", orgID) + `,` + account("StringEquals", own), byItsCondition, nobodyGetsIn, byItsCondition},
		{"the Organization and another account", organisation("StringLike", orgID) + `,` + account("StringEquals", other), nobodyGetsIn, nobodyGetsIn, theOrganisation},
		{"the Organization and an external ID", organisation("StringEquals", orgID) + `,` + externalID, besideCondition, theOrganisation, theOrganisation},
		{"the Organization and its own account, if the key is there", organisation("StringLike", orgID) + `,` + account("StringEqualsIfExists", own), byItsCondition, theOrganisation, theOrganisation},
		{"another Organization", organisation("StringEquals", another), notKnownWhose("aws:SourceOrgID names " + another), notKnownWhose("aws:SourceOrgID names " + another), notKnownWhose("aws:SourceOrgID names " + another)},
		{"the Organization or another", organisation("StringEquals", orgID, another), eitherOrganisation, eitherOrganisation, eitherOrganisation},
		{"the Organization, if the key is there", organisation("StringEqualsIfExists", orgID), unread("aws:SourceOrgID"), unread("aws:SourceOrgID"), unread("aws:SourceOrgID")},
		{"another Organization and an external ID", organisation("StringEquals", another) + `,` + externalID, anotherAndID, anotherAndID, anotherAndID},
		{"a part of the Organization", `"ForAnyValue:StringLike":{"aws:SourceOrgPaths":"` + orgID + `/r-ab12/*"}`, unread("aws:SourceOrgPaths"), unread("aws:SourceOrgPaths"), unread("aws:SourceOrgPaths")},
		{"an external ID", externalID, unread("sts:ExternalId"), unread("sts:ExternalId"), unread("sts:ExternalId")},
		{"an external ID and a Region", `"StringLike":{"sts:ExternalId":"x","aws:RequestedRegion":"eu-*"}`, twoKeys, twoKeys, twoKeys},
		{"an external ID and its own account", externalID + `,` + account("StringEquals", own), byItsCondition, nobodyGetsIn, byItsCondition},
		{"an external ID and another account", externalID + `,` + account("StringEquals", other), nobodyGetsIn, nobodyGetsIn, names(other + " and its condition on sts:ExternalId is not read")},
	} {
		for want, services := range map[*whose][]string{&c.itsAccount: namesItsAccount, &c.none: namesNoAccount, &c.notRead: namesNotRead} {
			for _, service := range services {
				bundle := bundleOf(t, organizationMember(management, nil), testRole{"r", string(handing(c.condition, service))})
				kept := findingsOf(t, bundle, "").Roles[0].Answer
				if got := whoseOf(t, kept); !slices.Equal(got, want.ways()) {
					t.Errorf("%s, %s:\n got %+v\nwant %+v", service, c.name, got, want.ways())
				}
				for _, owners := range []string{"", "aws:" + orgID, "not:aws:" + orgID, "aws:" + other} {
					scanned := asPlacedAgain(roleUnkeyed(t, findingsOf(t, bundle, owners).Roles[0].Answer))
					if again := unkeyed(remarkNow(kept, owners)); !bytes.Equal(again, scanned) {
						t.Errorf("%s, %s, owners %q: placed again otherwise than a scan places it\n got %s\nwant %s", service, c.name, owners, again, scanned)
					}
				}
			}
		}
	}
}

// TestAHandedServiceNamesAnOrganisationNobodyRead: a condition naming an
// Organization holds a service to the account's own only where a scan read
// which one that is. In an account AWS answered is in none, in one whose
// Organization it refused to describe, and in a policy read alone, the door
// is not known and names the Organization the condition names; and read
// alone, a condition naming an account names that one, since nobody said
// which account is the role's.
func TestAHandedServiceNamesAnOrganisationNobodyRead(t *testing.T) {
	const condition = `"StringEquals":{"aws:SourceOrgID":"` + orgID + `"}`
	want := notKnownWhose("aws:SourceOrgID names " + orgID)
	for _, service := range slices.Concat(namesItsAccount, namesNoAccount, namesNotRead) {
		for _, status := range []string{"not-a-member", "refused"} {
			bundle := bundleOf(t, statusOnly(status), testRole{"r", string(handing(condition, service))})
			if got := whoseOf(t, findingsOf(t, bundle, "").Roles[0].Answer); !slices.Equal(got, want.ways()) {
				t.Errorf("%s, the Organization %s:\n got %+v\nwant %+v", service, status, got, want)
			}
		}
		if got := whoseOf(t, Admits(handing(condition, service))); !slices.Equal(got, want.ways()) {
			t.Errorf("%s, read alone:\n got %+v\nwant %+v", service, got, want)
		}
	}
	for _, service := range slices.Concat(namesItsAccount, namesNotRead, []string{"lambda.amazonaws.com", "config.amazonaws.com"}) {
		want := notKnownWhose("aws:SourceAccount names 444455556666")
		if service == "config.amazonaws.com" {
			want.ground = ""
		}
		if got := whoseOf(t, Admits(handing(`"StringEquals":{"aws:SourceAccount":"444455556666"}`, service))); !slices.Equal(got, want.ways()) {
			t.Errorf("%s held to an account, read alone:\n got %+v\nwant %+v", service, got, want)
		}
	}
}

// TestTheDoorOfAServiceHeldToTheOrganisation: the row of a service handed
// its role and held to the account's Organization says that the
// Organization can make the service assume the role, asks once whether it
// is the reader's, and rests on the service's own sentences and IAM's on
// aws:SourceOrgID; its fix names the key that would hold it to the account
// instead, and never says that AWS made the role. The condition says whose
// resource the service acts for, not who makes it act, whom EventBridge's
// pages let in from any account: so whatever is said of the Organization,
// the service stands beside it as one held to nobody does, its row saying
// that who makes it act is not read, and the door is never known to let in
// nobody outside. Where a second statement lets the service in on no
// condition, no line of the answer, a way's own among them, says that other
// accounts have no way to make it act.
func TestTheDoorOfAServiceHeldToTheOrganisation(t *testing.T) {
	const org = "aws:" + orgID
	for service, cited := range map[string]string{
		"batchoperations.s3.amazonaws.com": "The same entity that creates the job must also have the iam:PassRole permission",
		"glue.amazonaws.com":               "allow you to pass a role to AWS Glue.",
		"events.amazonaws.com":             "The calling service passes the organization ID of the original resource to the called service.",
	} {
		letsIn := func(condition string) string {
			return `{"Effect":"Allow","Principal":{"Service":"` + service + `"},"Action":"sts:AssumeRole"` + condition + `}`
		}
		bundle := bundleOf(t, organizationMember(management, nil),
			testRole{"held", string(handing(`"StringEquals":{"aws:SourceOrgID":"`+orgID+`"}`, service))}, testRole{"open", string(handing("", service))},
			testRole{"twice", string(policyOf(letsIn(`,"Condition":{"StringEquals":{"aws:SourceOrgID":"`+orgID+`"}}`), letsIn("")))})
		for _, c := range []struct{ owners, headline, row string }{
			{"", "A named outsider can assume this role; so can a cloud service.", org + " can make " + service + " assume this role and is not declared as yours."},
			{org, service + " can assume this role.", org + ", declared as yours, can make " + service + " assume this role."},
			{"not:" + org, "A named outsider can assume this role; so can a cloud service.", org + " can make " + service + " assume this role and is not yours, as you answered."},
		} {
			roles := findingsOf(t, bundle, c.owners).Roles
			held, open := answerRead(t, roles[0].Answer), answerRead(t, roles[1].Answer)
			if len(held.Grants) != 1 || len(held.Grants[0].Populations) != 2 {
				t.Fatalf("%s, owners %q: not one grant of the Organization and the service\n%s", service, c.owners, roles[0].Answer)
			}
			theirs, its := placedRow(held, held.Grants[0].Populations[0].Place), placedRow(held, "service")
			if held.Headline.Sentence != c.headline || theirs.Sentence != c.row {
				t.Errorf("%s, owners %q: %q, %q; want %q, %q", service, c.owners, held.Headline.Sentence, theirs.Sentence, c.headline, c.row)
			}
			if twice := answerRead(t, roles[2].Answer); len(twice.Grants) != 2 || strings.Contains(string(roles[2].Answer), "no way") {
				t.Errorf("%s, owners %q: %d statements beside the Organization, one saying that no other account can make it act\n%s", service, c.owners, len(twice.Grants), roles[2].Answer)
			}
			want := handedLine(service)
			if got := placedRow(open, "service"); got.Sentence != want {
				t.Errorf("%s, owners %q: with no condition %q, want %q", service, c.owners, got.Sentence, want)
			}
			if its.Sentence != want || its.State != "unknown" {
				t.Errorf("%s, owners %q: beside the Organization %s, %q; want unknown, %q", service, c.owners, its.State, its.Sentence, want)
			}
			if asked := slices.ContainsFunc(theirs.Questions, func(q Question) bool { return q.Declaration == org }); asked != (c.owners == "") {
				t.Errorf("%s, owners %q: the row asks %+v", service, c.owners, theirs.Questions)
			}
			for _, said := range []string{cited, "You can only use the PassRole permission", "The calling service passes the organization ID of the original resource to the called service."} {
				if !slices.ContainsFunc(theirs.Citations, func(c Citation) bool { return strings.Contains(c.Quote, said) }) {
					t.Errorf("%s, owners %q: the row does not rest on %q: %+v", service, c.owners, said, theirs.Citations)
				}
			}
			fix := service + " acts for the AWS Organization this account is in by this statement, as its condition on aws:SourceOrgID holds it; where the service sends aws:SourceAccount, a condition on it naming this account keeps the service acting for this account's own resources, and the engine does not prove that change yet."
			if got := held.Grants[0].Populations[0].Way.Fix; got == nil || got.Sentence != fix || got.Status == fixProven {
				t.Errorf("%s, owners %q: fix %+v, want the words %q and nothing proven", service, c.owners, got, fix)
			}
			if bytes.Contains(roles[0].Answer, []byte("which AWS made for it")) {
				t.Errorf("%s, owners %q: the answer says that AWS made a role the account made:\n%s", service, c.owners, roles[0].Answer)
			}
		}
	}
}

// TestAFixKeepsTheServiceHeldToTheOrganisation: where a statement lets in
// another account beside a service it holds to the reader's Organization,
// the fix proven to shut the account out says the headline that holds after
// it, which names the service still, and never that nothing outside gets in.
func TestAFixKeepsTheServiceHeldToTheOrganisation(t *testing.T) {
	const both = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"events.amazonaws.com","AWS":"arn:aws:iam::444455556666:root"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:SourceOrgID":"` + orgID + `"}}}]}`
	a := answerRead(t, findingsOf(t, bundleOf(t, organizationMember(management, nil), testRole{"r", both}), "aws:"+orgID).Roles[0].Answer)
	proven := 0
	for _, g := range a.Grants {
		for _, p := range g.Populations {
			if p.Way == nil || p.Way.Fix == nil || p.Way.Fix.Status != fixProven {
				continue
			}
			proven++
			if got := p.Way.Fix.After; got == nil || got.Sentence != "events.amazonaws.com can assume this role." {
				t.Errorf("%q is proven to leave %+v", p.Way.Fix.Sentence, got)
			}
		}
	}
	if proven == 0 {
		t.Fatalf("no fix is proven: %+v", a.Grants)
	}
}

// answerRead is an answer read back.
func answerRead(t *testing.T, answer []byte) Answer {
	t.Helper()
	var a Answer
	if err := json.Unmarshal(answer, &a); err != nil || a.Error != "" || a.Headline == nil {
		t.Fatalf("not an answer: %v\n%s", err, answer)
	}
	return a
}

// placedRow is the answer's row of a place.
func placedRow(a Answer, place string) Row {
	for _, r := range slices.Concat(a.Rings, a.Beside) {
		if r.Place == place {
			return r
		}
	}
	return Row{}
}

// TestADoorNobodyComesThroughSaysWhichAccountItsServiceNames: the sentence
// of a grant that lets nobody in, because its service names the role's own
// account and the trust asks for another or refuses that one, says both.
// API Gateway's says that it never sends the key; and where API Gateway is
// let in beside a condition the engine does not read, its fix offers no
// condition on a key it never sends.
func TestADoorNobodyComesThroughSaysWhichAccountItsServiceNames(t *testing.T) {
	const own, other = bundleAccount, "444455556666"
	for _, c := range []struct{ name, service, condition, says string }{
		{"another account", "states.amazonaws.com", `"StringEquals":{"aws:SourceAccount":"` + other + `"}`,
			"This statement admits nobody through states.amazonaws.com: aws:SourceAccount names " + other + ", and only this account, " + own + ", can pass the role to the service, so a request comes from a resource of this account alone."},
		{"another account, if the key is there", "states.amazonaws.com", `"StringEqualsIfExists":{"aws:SourceAccount":"` + other + `"}`,
			"This statement admits nobody through states.amazonaws.com: aws:SourceAccount names " + other + ", and only this account, " + own + ", can pass the role to the service, so a request comes from a resource of this account alone."},
		{"any account but its own", "states.amazonaws.com", `"StringNotEquals":{"aws:SourceAccount":"` + own + `"}`,
			"This statement admits nobody through states.amazonaws.com: its conditions refuse a request naming this account in aws:SourceAccount, and only this account, " + own + ", can pass the role to the service, so a request comes from a resource of this account alone."},
		{"any account but its own, the key there", "lambda.amazonaws.com", `"StringNotEquals":{"aws:SourceAccount":"` + own + `"},"Null":{"aws:SourceAccount":"false"}`,
			"This statement admits nobody through lambda.amazonaws.com: its conditions need aws:SourceAccount present in the request and naming an account other than this one, and only this account, " + own + ", can pass the role to the service, so a request comes from a resource of this account alone."},
		{"its own account, a key never sent", "apigateway.amazonaws.com", `"StringEquals":{"aws:SourceAccount":"` + own + `"}`,
			`This statement admits nobody through apigateway.amazonaws.com: apigateway.amazonaws.com's request never carries "aws:SourceAccount", and the condition on it fails without it, so this statement lets nobody assume the role through this principal.`},
	} {
		var a Answer
		if err := json.Unmarshal(findingsOf(t, bundleOf(t, organizationMember(management, nil), testRole{"r", string(handing(c.condition, c.service))}), "").Roles[0].Answer, &a); err != nil {
			t.Fatal(err)
		}
		if len(a.Grants) != 1 || len(a.Grants[0].Populations) != 0 || a.Grants[0].Sentence != c.says {
			t.Errorf("%s, %s: %q\nwant nobody, and %q", c.service, c.name, a.Grants[0].Sentence, c.says)
		}
	}
	var a Answer
	if err := json.Unmarshal(Admits(handing(`"StringLike":{"sts:ExternalId":"x"}`, "apigateway.amazonaws.com")), &a); err != nil {
		t.Fatal(err)
	}
	const fix = "apigateway.amazonaws.com sends neither aws:SourceAccount nor aws:SourceArn, so a condition on either cannot hold it to this account's own resources; the engine proves no change to this policy that does."
	if got := a.Grants[0].Populations[0].Way.Fix; got == nil || got.Sentence != fix {
		t.Errorf("API Gateway beside a condition not read: fix %+v, want %q", got, fix)
	}
}

// TestAKeyNeverSentSaysNothingOfWhoseResourcesAServiceActsFor: beside a
// condition that is not read, API Gateway's says what that one names, and
// nothing of one on aws:SourceAccount that every request of its meets.
func TestAKeyNeverSentSaysNothingOfWhoseResourcesAServiceActsFor(t *testing.T) {
	condition := `"StringNotEquals":{"aws:SourceAccount":"` + bundleAccount + `"},"StringEquals":{"aws:SourceOrgID":"o-zzzzzzzzzz"}`
	var a Answer
	if err := json.Unmarshal(findingsOf(t, bundleOf(t, organizationMember(management, nil), testRole{"r", string(handing(condition, "apigateway.amazonaws.com"))}), "").Roles[0].Answer, &a); err != nil {
		t.Fatal(err)
	}
	const how = "Statement 1 (\"A\"), line 1, names this service, and aws:SourceOrgID names o-zzzzzzzzzz; whose resources it then acts for is not known, so the set shown is an upper bound."
	if got := a.Grants[0].Populations[0].Way.How.Sentence; got != how {
		t.Errorf("%q, want %q", got, how)
	}
}

// TestAServicePassedItsRoleKeepsItsAnswerBesideAConditionNotRead: Lambda,
// EC2 and ECS tasks act for the account's own resources whatever else their
// trust writes, as before: no condition on another key moves them.
func TestAServicePassedItsRoleKeepsItsAnswerBesideAConditionNotRead(t *testing.T) {
	for _, service := range []string{"lambda.amazonaws.com", "ec2.amazonaws.com", "ecs-tasks.amazonaws.com"} {
		for _, condition := range []string{`"StringEquals":{"aws:SourceOrgID":"o-zzzzzzzzzz"}`, `"StringEquals":{"aws:SourceOrgID":"` + orgID + `"}`, `"StringLike":{"sts:ExternalId":"x"}`} {
			bundle := bundleOf(t, organizationMember(management, nil), testRole{"r", string(handing(condition, service))})
			if got := whoseOf(t, findingsOf(t, bundle, "").Roles[0].Answer); !slices.Equal(got, besideCondition.ways()) {
				t.Errorf("%s under %s: %+v, want %+v", service, condition, got, besideCondition)
			}
		}
	}
}

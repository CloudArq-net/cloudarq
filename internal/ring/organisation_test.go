package ring

import (
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// TestAServiceActingForTheOrganisationIsPinnedToIt: a service the table of
// organisation workloads lists, where the role is the service-linked role
// AWS made for it (Facts.ServiceLinked) in an account read in an AWS
// Organization (Facts.Organisation), is made to act through it by someone
// in that Organization, so it is placed with the Organization as a grant
// pinned to it by aws:PrincipalOrgID is: with a named outsider, exactly,
// while nobody said; the user's once they declare it; another company's
// once they answer that it is not theirs. With the account read declared,
// as a scan recognises it, the Organization is asked as any pinned one is:
// a membership holding another account in it, as a scan's bundle holds
// the management account, shows it holds more than the user's, and with
// none, whether it does is the members', not read.
func TestAServiceActingForTheOrganisationIsPinnedToIt(t *testing.T) {
	const own, management, org = "111122223333", "444455556666", "o-exampleorgid"
	members := []Declaration{heldMember(t, own, org), heldMember(t, management, org)}
	in := Facts{PrincipalModelled: true, Account: own, ServiceLinked: true, Organisation: org}
	for _, c := range []struct {
		name, service, owners string
		members               []Declaration
		place                 Place
		state                 State
		declared, notYours    bool
	}{
		{"Trusted Advisor's own role, asked", "trustedadvisor.amazonaws.com", "", members, Outsider, StateExact, false, false},
		{"IAM Identity Center's own role in capitals", "SSO.amazonaws.com", "", nil, Outsider, StateExact, false, false},
		{"IAM Identity Center's own role, the Organization declared", "sso.amazonaws.com", "aws:" + org, members, Yours, StateExact, true, false},
		{"Organizations' own role, the Organization answered not", "organizations.amazonaws.com", "not:aws:" + org, members, Outsider, StateExact, false, true},
		{"CloudTrail's own role, asked", "cloudtrail.amazonaws.com", "", members, Outsider, StateExact, false, false},
		{"StackSets' own role in a member, the Organization declared", "member.org.stacksets.cloudformation.amazonaws.com", "aws:" + org, members, Yours, StateExact, true, false},
		{"Trusted Advisor's own role, the account declared", "trustedadvisor.amazonaws.com", "aws:" + own, members, Outsider, StateExact, false, false},
		{"Trusted Advisor's own role, the account declared, no member beside it", "trustedadvisor.amazonaws.com", "aws:" + own, members[:1], Outsider, StateUnknown, false, false},
	} {
		read := ReadDeclarations(c.owners, c.members...)
		if read.Overrun != nil || len(read.Refused) != 0 {
			t.Fatalf("%s: %q refused: %+v", c.name, c.owners, read.Refused)
		}
		p := Classify(grantOf(trust.IssuerRef(aws.ServiceIssuerPrefix+c.service), eval.Term{}), in, slices.Concat(read.Owners, c.members, read.NotYours))
		if len(p.Populations) != 1 {
			t.Fatalf("%s: %+v, want one population", c.name, p.Populations)
		}
		pop := p.Populations[0]
		if pop.Place != c.place || pop.State != c.state || pop.Basis != ServiceOrganisationWorkload || pop.Ground != GroundNotRead {
			t.Errorf("%s: %s, %v, on %v, ground %v; want %v, %v, on %v", c.name, pop.Place, pop.State, pop.Basis, pop.Ground, c.place, c.state, ServiceOrganisationWorkload)
		}
		want := Owner{Issuer: trust.IssuerRef(aws.ServiceIssuerPrefix + c.service), Namespace: NamespaceAWS, Scope: ScopeOrganisation, Kind: KindID, Value: org, Declared: c.declared, NotYours: c.notYours}
		if len(pop.Owners) != 1 || pop.Owners[0] != want {
			t.Errorf("%s: owners %+v, want %+v", c.name, pop.Owners, want)
		}
	}
	if ServiceOrganisationWorkload.String() != "service-organisation-workload" {
		t.Errorf("the basis of a service acting for the Organization is written %q", ServiceOrganisationWorkload.String())
	}
}

// TestAServiceActingBeyondTheOrganisationIsNotPinnedToIt: the same rule
// places nothing else. GuardDuty and Config, whose own roles act for
// accounts outside the Organization too, and a service no row lists, are
// services like any other in the same account; EKS, whose own role manages
// the account's clusters while its Dashboard acts for the Organization
// through a role of its own, acts for the account; a role the account made
// trusting a listed service is no role AWS made; and a listed service's
// own role in an account nobody said is in one, or under another
// partition's suffix, is a service like any other.
func TestAServiceActingBeyondTheOrganisationIsNotPinnedToIt(t *testing.T) {
	const own, org = "111122223333", "o-exampleorgid"
	in := Facts{PrincipalModelled: true, Account: own, ServiceLinked: true, Organisation: org}
	for _, c := range []struct {
		name, service string
		facts         Facts
		basis         Basis
	}{
		{"GuardDuty's own role", "guardduty.amazonaws.com", in, ServicePrincipal},
		{"Config's own role", "config.amazonaws.com", in, ServicePrincipal},
		{"EKS's own role", "eks.amazonaws.com", in, ServiceAccountWorkload},
		{"EventBridge's own role", "events.amazonaws.com", in, ServiceAccountWorkload},
		{"IAM Identity Center's own role in no Organization", "sso.amazonaws.com", Facts{PrincipalModelled: true, Account: own, ServiceLinked: true, InNoOrganisation: true}, ServicePrincipal},
		{"a role the account made trusting CloudTrail", "cloudtrail.amazonaws.com", Facts{PrincipalModelled: true, Account: own, Organisation: org}, ServicePrincipal},
		{"IAM Access Analyzer's own role", "access-analyzer.amazonaws.com", in, ServicePrincipal},
		{"ECS's own role", "ecs.amazonaws.com", in, ServiceAccountWorkload},
		{"a role the account made trusting Trusted Advisor", "trustedadvisor.amazonaws.com", Facts{PrincipalModelled: true, Account: own, Organisation: org}, ServicePrincipal},
		{"Trusted Advisor's own role in no Organization", "trustedadvisor.amazonaws.com", Facts{PrincipalModelled: true, Account: own, ServiceLinked: true}, ServicePrincipal},
		{"Trusted Advisor under another partition's suffix", "trustedadvisor.amazonaws.com.cn", in, ServicePrincipal},
	} {
		p := Classify(grantOf(trust.IssuerRef(aws.ServiceIssuerPrefix+c.service), eval.Term{}), c.facts, declare(t, "aws:"+org))
		if len(p.Populations) != 1 || p.Populations[0].Place != Service || p.Populations[0].State != StateUnknown || p.Populations[0].Basis != c.basis || len(p.Populations[0].Owners) != 0 {
			t.Errorf("%s: %+v, want one unknown service on %v, pinned to nobody", c.name, p.Populations, c.basis)
		}
	}
}

// TestOnlyTheOrganisationWorkloadsArePinnedToTheOrganisation: for any
// service principal, a listed one in any letter case, another of AWS's
// services or any other name, and whatever is said of the role and the
// account, a service is placed with the Organization exactly where the
// table of organisation workloads lists it, the role is the one AWS made
// for it, and the account read is in an Organization, or where the account
// handed it the role, a condition holds it to that Organization, and its
// requests are not known to name the role's account; in another partition
// than aws, only by a row not read for aws alone; then with that
// Organization alone, exactly where nobody said anything of it. GuardDuty,
// Config and EKS never are.
func TestOnlyTheOrganisationWorkloadsArePinnedToTheOrganisation(t *testing.T) {
	var named []string
	for _, w := range slices.Concat(aws.OrganisationWorkloads(), aws.LinkedWorkloads(), aws.Workloads(), aws.HeldWorkloads(), aws.HandedWorkloads()) {
		named = append(named, w.Service)
	}
	for _, i := range aws.Intermediaries() {
		named = append(named, i.Service)
	}
	never := []string{"guardduty.amazonaws.com", "config.amazonaws.com", "eks.amazonaws.com"}
	named = append(named, "events.amazonaws.com", "cloudtrail.amazonaws.com", "access-analyzer.amazonaws.com")
	named = append(named, never...)
	rapid.Check(t, func(t *rapid.T) {
		service := rapid.OneOf(
			rapid.SampledFrom(named),
			rapid.StringMatching(`[a-z0-9-]{1,12}\.amazonaws\.com(\.cn)?`),
		).Draw(t, "service")
		if rapid.Bool().Draw(t, "upper") {
			service = strings.ToUpper(service)
		}
		facts := Facts{
			PrincipalModelled: true,
			Account:           rapid.SampledFrom([]string{"", "111122223333"}).Draw(t, "account"),
			ServiceLinked:     rapid.Bool().Draw(t, "service-linked"),
			Organisation:      rapid.SampledFrom([]string{"", "o-exampleorgid", "o-a1b2c3d4e5"}).Draw(t, "organisation"),
			Besides:           rapid.SampledFrom([]Besides{NothingBesides, OwnOrganisation, BesidesNotRead}).Draw(t, "besides"),
			Partition:         rapid.SampledFrom([]string{"", "aws", "aws-cn", "aws-us-gov"}).Draw(t, "partition"),
		}
		if rapid.Bool().Draw(t, "a condition names the account") {
			facts.Sources = &aws.SourceReading{Pins: [][]string{{"111122223333"}}, Named: [][]string{{"111122223333"}}}
		}
		owners := rapid.SampledFrom([]string{"", "aws:o-exampleorgid", "not:aws:o-exampleorgid", "aws:111122223333"}).Draw(t, "owners")
		read := ReadDeclarations(owners)
		p := Classify(grantOf(trust.IssuerRef(aws.ServiceIssuerPrefix+service), eval.Term{}), facts, slices.Concat(read.Owners, read.NotYours))
		row, listed := aws.OrganisationWorkloadOf(service)
		listed = listed && !(facts.Elsewhere() && row.MainAlone)
		row, _ = aws.HandedWorkloadOf(service)
		held := facts.Sources != nil && facts.Account != ""
		want := facts.Organisation != "" && (facts.ServiceLinked && listed || !facts.ServiceLinked && row.Handed && !facts.Elsewhere() && !row.NamesAccount && facts.Besides == OwnOrganisation && !held)
		if want && slices.Contains(never, strings.ToLower(service)) {
			t.Fatalf("%s is listed as acting for the Organization", service)
		}
		// a condition says whose resources the service acts for and not who
		// makes it act, so it is placed as a service beside
		ways := 1
		if want && !facts.ServiceLinked {
			ways = 2
		}
		if len(p.Populations) != ways {
			t.Fatalf("%s, %+v: %d populations, want %d", service, facts, len(p.Populations), ways)
		}
		pop := p.Populations[0]
		if beside := p.Populations[ways-1]; ways == 2 && (beside.Place != Service || beside.State != StateUnknown || beside.Basis != ServiceAccountWorkload || beside.Ground != PassRule || len(beside.Owners) != 0) {
			t.Fatalf("%s, %+v, owners %q: beside its Organization, placed %+v; want as a service handed its role", service, facts, owners, beside)
		}
		if got := pop.Basis == ServiceOrganisationWorkload; got != want {
			t.Fatalf("%s, %+v, owners %q: placed on %v, %v; placed with the Organization %v, want %v", service, facts, owners, pop.Basis, pop.Place, got, want)
		}
		if !want {
			if pop.Place != Service || len(pop.Owners) != 0 {
				t.Fatalf("%s, %+v: placed %v with %+v", service, facts, pop.Place, pop.Owners)
			}
			return
		}
		if pop.Place != Outsider && pop.Place != Yours || len(pop.Owners) != 1 || pop.Owners[0].Scope != ScopeOrganisation || pop.Owners[0].Value != facts.Organisation || owners == "" && pop.State != StateExact {
			t.Fatalf("%s, %+v, owners %q: placed %v, %v, with %+v; want with %s alone, and exactly where nobody said", service, facts, owners, pop.Place, pop.State, pop.Owners, facts.Organisation)
		}
	})
}

// TestAServiceHeldToTheOrganisationStandsBesideIt: a condition on
// aws:SourceOrgID says whose resource a service handed its role acts for,
// and not who makes it act, whom EventBridge lets be another account. So
// the service is placed with the Organization the condition names and as a
// service beside it, and no answer about the Organization takes the second
// away. The role AWS made for a service is placed with the Organization
// alone, since whoever makes that service act is in it.
func TestAServiceHeldToTheOrganisationStandsBesideIt(t *testing.T) {
	const org = "o-exampleorgid"
	held := Facts{PrincipalModelled: true, Account: "111122223333", Organisation: org, Besides: OwnOrganisation}
	linked := Facts{PrincipalModelled: true, Account: "111122223333", Organisation: org, ServiceLinked: true}
	for _, c := range []struct {
		service string
		facts   Facts
		beside  bool
	}{
		{"events.amazonaws.com", held, true},
		{"glue.amazonaws.com", held, true},
		{"apigateway.amazonaws.com", held, true},
		{"cloudtrail.amazonaws.com", linked, false},
	} {
		for owners, place := range map[string]Place{"": Outsider, "aws:" + org: Yours, "not:aws:" + org: Outsider} {
			read := ReadDeclarations(owners)
			got := Classify(grantOf(trust.IssuerRef(aws.ServiceIssuerPrefix+c.service), eval.Term{}), c.facts, slices.Concat(read.Owners, read.NotYours)).Populations
			if len(got) == 0 || got[0].Place != place || got[0].Basis != ServiceOrganisationWorkload || len(got[0].Owners) != 1 || got[0].Owners[0].Value != org {
				t.Errorf("%s, owners %q: %+v; want %s first, %v", c.service, owners, got, org, place)
				continue
			}
			var beside []Population
			if c.beside {
				beside = []Population{{Place: Service, Basis: ServiceAccountWorkload, Ground: PassRule}}
			}
			if !slices.EqualFunc(got[1:], beside, func(a, b Population) bool {
				return a.Place == b.Place && a.State == StateUnknown && a.Basis == b.Basis && a.Ground == b.Ground && len(a.Owners) == 0
			}) {
				t.Errorf("%s, owners %q: beside its Organization %+v; want %+v", c.service, owners, got[1:], beside)
			}
		}
	}
}

// TestAStandaloneWorkloadInNoOrganisationActsForTheAccount: a service the
// table of standalone workloads lists, Trusted Advisor, where the role is the
// service-linked role AWS made for it (Facts.ServiceLinked) in an account AWS
// answered is in no Organization (Facts.InNoOrganisation), acts through it
// for the account alone: placed as a linked workload's service is, on
// service-account-workload and ground service-linked, never exactly. For any
// service principal and whatever is said of the role, the account and its
// Organization, it is so exactly where the service is listed, the role is
// AWS's, AWS answered the account is in no Organization and no Organization
// is read with it; and the account's being in none moves no other service's
// place.
func TestAStandaloneWorkloadInNoOrganisationActsForTheAccount(t *testing.T) {
	var named []string
	for _, w := range slices.Concat(aws.StandaloneWorkloads(), aws.OrganisationWorkloads(), aws.LinkedWorkloads(), aws.Workloads(), aws.HeldWorkloads(), aws.HandedWorkloads()) {
		named = append(named, w.Service)
	}
	for _, i := range aws.Intermediaries() {
		named = append(named, i.Service)
	}
	named = append(named, "guardduty.amazonaws.com", "config.amazonaws.com", "eks.amazonaws.com", "events.amazonaws.com", "trustedadvisor.amazonaws.com.cn")
	rapid.Check(t, func(t *rapid.T) {
		service := rapid.OneOf(
			rapid.SampledFrom(named),
			rapid.StringMatching(`[a-z0-9-]{1,12}\.amazonaws\.com(\.cn)?`),
		).Draw(t, "service")
		if rapid.Bool().Draw(t, "upper") {
			service = strings.ToUpper(service)
		}
		facts := Facts{
			PrincipalModelled: true,
			Account:           rapid.SampledFrom([]string{"", "111122223333"}).Draw(t, "account"),
			ServiceLinked:     rapid.Bool().Draw(t, "service-linked"),
			Organisation:      rapid.SampledFrom([]string{"", "o-exampleorgid"}).Draw(t, "organisation"),
			InNoOrganisation:  rapid.Bool().Draw(t, "in-none"),
		}
		owners := rapid.SampledFrom([]string{"", "aws:o-exampleorgid", "not:aws:o-exampleorgid", "aws:111122223333"}).Draw(t, "owners")
		read := ReadDeclarations(owners)
		declared := slices.Concat(read.Owners, read.NotYours)
		grant := grantOf(trust.IssuerRef(aws.ServiceIssuerPrefix+service), eval.Term{})
		p := Classify(grant, facts, declared)
		if len(p.Populations) != 1 {
			t.Fatalf("%s, %+v: %d populations", service, facts, len(p.Populations))
		}
		pop := p.Populations[0]
		_, listed := aws.StandaloneWorkloadOf(service)
		if !listed {
			without := facts
			without.InNoOrganisation = !facts.InNoOrganisation
			if q := Classify(grant, without, declared); len(q.Populations) != 1 || q.Populations[0].Place != pop.Place || q.Populations[0].State != pop.State || q.Populations[0].Basis != pop.Basis || q.Populations[0].Ground != pop.Ground {
				t.Fatalf("%s, %+v: the account's being in no Organization moved %+v to %+v", service, facts, pop, q.Populations)
			}
			return
		}
		want := facts.ServiceLinked && facts.InNoOrganisation && facts.Organisation == ""
		got := pop.Basis == ServiceAccountWorkload && pop.Ground == ServiceLinked
		if got != want {
			t.Fatalf("%s, %+v, owners %q: placed %v, %v, on %v, ground %v; acting for the account %v, want %v", service, facts, owners, pop.Place, pop.State, pop.Basis, pop.Ground, got, want)
		}
		if want && (pop.Place != Service || pop.State != StateUnknown || len(pop.Owners) != 0) {
			t.Fatalf("%s, %+v: placed %v, %v, with %+v; want an unknown service pinned to nobody", service, facts, pop.Place, pop.State, pop.Owners)
		}
	})
}

// TestEachStandaloneWorkloadInNoOrganisationActsForTheAccount: each service
// the table of standalone workloads lists, through the service-linked role
// AWS made for it in an account AWS answered is in no Organization, is placed
// as acting for the account alone, an unknown service on
// service-account-workload and ground service-linked, pinned to nobody; with
// the role not AWS's, the account not answered in none, or an Organization
// read with it, it is not. The property above draws these by chance, at some
// seeds never; this says each of them every run.
func TestEachStandaloneWorkloadInNoOrganisationActsForTheAccount(t *testing.T) {
	alone := Facts{PrincipalModelled: true, Account: "111122223333", ServiceLinked: true, InNoOrganisation: true}
	notLinked, notInNone, inOne := alone, alone, alone
	notLinked.ServiceLinked = false
	notInNone.InNoOrganisation = false
	inOne.Organisation = "o-exampleorgid"
	if len(aws.StandaloneWorkloads()) == 0 {
		t.Fatal("the table of standalone workloads lists no service")
	}
	for _, w := range aws.StandaloneWorkloads() {
		grant := grantOf(trust.IssuerRef(aws.ServiceIssuerPrefix+w.Service), eval.Term{})
		for _, c := range []struct {
			name  string
			facts Facts
			want  bool
		}{
			{"in no Organization", alone, true},
			{"the role not AWS's", notLinked, false},
			{"not answered in none", notInNone, false},
			{"an Organization read", inOne, false},
		} {
			p := Classify(grant, c.facts, nil)
			if len(p.Populations) != 1 {
				t.Fatalf("%s, %s: %d populations", w.Service, c.name, len(p.Populations))
			}
			pop := p.Populations[0]
			got := pop.Basis == ServiceAccountWorkload && pop.Ground == ServiceLinked
			if got != c.want || c.facts.ActsForTheAccountAlone(grant.Issuer) != c.want {
				t.Errorf("%s, %s: placed on %v, ground %v; acting for the account %v, want %v", w.Service, c.name, pop.Basis, pop.Ground, got, c.want)
			}
			if c.want && (pop.Place != Service || pop.State != StateUnknown || len(pop.Owners) != 0) {
				t.Errorf("%s, %s: placed %v, %v, with %+v; want an unknown service pinned to nobody", w.Service, c.name, pop.Place, pop.State, pop.Owners)
			}
		}
	}
}

// TestOnlyTheRoleOfTheManagingAccountActsForTheOrganisation: for any ARN
// and any reading of the account's Organization, an AWS principal held to
// one ARN is placed with the Organization exactly where the ARN is that of
// a role the table of organisation roles lists, in the account that manages
// it, and no other owner is ever placed beside the Organization there; and
// where the managing account is said not to be the user's, exactly where
// the Organization is said so too.
func TestOnlyTheRoleOfTheManagingAccountActsForTheOrganisation(t *testing.T) {
	const own, management, org, other = "111122223333", "444455556666", "o-exampleorgid", "999988887777"
	arnOf := func(r aws.Workload, account string) string {
		return "arn:aws:iam::" + account + ":role/aws-service-role/" + r.Service + "/" + r.Role
	}
	rapid.Check(t, func(t *rapid.T) {
		r := rapid.SampledFrom(aws.OrganisationRoles()).Draw(t, "role")
		account := rapid.SampledFrom([]string{own, management, other}).Draw(t, "account")
		arn := arnOf(r, account)
		switch rapid.IntRange(0, 4).Draw(t, "edit") {
		case 0:
			at := rapid.IntRange(0, len(arn)-1).Draw(t, "at")
			arn = arn[:at] + arn[at+1:]
		case 1:
			at := rapid.IntRange(0, len(arn)-1).Draw(t, "at")
			arn = arn[:at] + strings.ToUpper(arn[at:at+1]) + arn[at+1:]
		}
		facts := Facts{
			PrincipalModelled: true,
			Organisation:      rapid.SampledFrom([]string{"", org}).Draw(t, "organisation"),
			ManagedBy:         rapid.SampledFrom([]string{"", management, other}).Draw(t, "managed by"),
		}
		if facts.Organisation == "" {
			facts.ManagedBy = ""
		}
		owners := rapid.SampledFrom([]string{"", "aws:" + org, "not:aws:" + org, "aws:" + management, "not:aws:" + management, "not:aws:" + org + "\nnot:aws:" + management}).Draw(t, "owners")
		term := eval.Term{aws.PrincipalARNClaim: eval.Exact(arn)}
		if rapid.Bool().Draw(t, "account named") {
			term["aws:principalaccount"] = eval.Exact(account)
		}
		read := ReadDeclarations(owners)
		p := Classify(grantOf(aws.AWSPrincipalIssuer, term), facts, slices.Concat(read.Owners, read.NotYours))
		want := facts.ManagedBy != "" && arn == arnOf(r, facts.ManagedBy) &&
			!(facts.ManagedBy == management && owners == "not:aws:"+management)
		if len(p.Populations) != 1 {
			t.Fatalf("%s, %+v, owners %q: %d populations", arn, facts, owners, len(p.Populations))
		}
		pop := p.Populations[0]
		if got := pop.Basis == ServiceOrganisationWorkload; got != want {
			t.Fatalf("%s, %+v, owners %q: placed %v on %v; placed with the Organization %v, want %v", arn, facts, owners, pop.Place, pop.Basis, got, want)
		}
		if want && (len(pop.Owners) != 1 || pop.Owners[0].Value != org || pop.Owners[0].Scope != ScopeOrganisation || pop.Place == Yours != (owners == "aws:"+org)) {
			t.Fatalf("%s, %+v, owners %q: placed %v, owners %+v", arn, facts, owners, pop.Place, pop.Owners)
		}
	})
}

// TestTheAccountThatManagesAnOrganisation: the account that manages the
// Organization the account read is in is the other one the memberships hold
// in it, and "" where none is, as in the managing account itself, or where
// several are.
func TestTheAccountThatManagesAnOrganisation(t *testing.T) {
	const own, management, org = "111122223333", "444455556666", "o-exampleorgid"
	member := func(account, organisation string) Declaration { return heldMember(t, account, organisation) }
	for _, c := range []struct {
		name string
		held []Declaration
		want string
	}{
		{"a member account", []Declaration{member(own, org), member(management, org)}, management},
		{"the managing account", []Declaration{member(own, org)}, ""},
		{"nothing read", nil, ""},
		{"another Organization's", []Declaration{member(own, org), member(management, "o-another123")}, ""},
		{"the account read held in none", []Declaration{member(management, org)}, ""},
		{"several others", []Declaration{member(own, org), member(management, org), member("999988887777", org)}, ""},
	} {
		if got := ManagedBy(own, c.held); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// TestTheRoleOfAnOrganisationIsPlacedByBothAnswers: what is said of the
// Organization and of the account that manages it, each pair in turn: the
// door is the Organization's, but the account's where that one alone is
// said not to be theirs, and not known where the Organization is not theirs
// and the account is. In a partition the row was not read for it is the
// account's, whatever is said.
func TestTheRoleOfAnOrganisationIsPlacedByBothAnswers(t *testing.T) {
	const org, management = "o-exampleorgid", "111122223333"
	role := aws.OrganisationRoles()[0]
	arn := "arn:aws:iam::" + management + ":role/aws-service-role/" + role.Service + "/" + role.Role
	grant := grantOf(aws.AWSPrincipalIssuer, eval.Term{aws.PrincipalARNClaim: eval.Exact(arn)})
	facts := Facts{PrincipalModelled: true, Account: "123456789012", Organisation: org, ManagedBy: management}
	for _, c := range []struct {
		owners string
		place  Place
		state  State
		basis  Basis
	}{
		{"", Outsider, StateExact, ServiceOrganisationWorkload},
		{"aws:" + org, Yours, StateExact, ServiceOrganisationWorkload},
		{"not:aws:" + org, Outsider, StateExact, ServiceOrganisationWorkload},
		{"aws:" + management, Outsider, StateUnknown, ServiceOrganisationWorkload},
		{"not:aws:" + management, Outsider, StateExact, Pinned},
		{"not:aws:" + org + "\naws:" + management, Outsider, StateUnknown, ServiceOrganisationWorkload},
		{"not:aws:" + org + "\nnot:aws:" + management, Outsider, StateExact, ServiceOrganisationWorkload},
	} {
		read := ReadDeclarations(c.owners)
		owners := slices.Concat(read.Owners, read.NotYours)
		got := Classify(grant, facts, owners).Populations
		if len(got) != 1 || got[0].Place != c.place || got[0].State != c.state || got[0].Basis != c.basis {
			t.Errorf("owners %q: %+v; want %v, %v, %v", c.owners, got, c.place, c.state, c.basis)
		}
		elsewhere := facts
		elsewhere.Partition = "aws-cn"
		if got := Classify(grant, elsewhere, owners).Populations; len(got) != 1 || got[0].Basis == ServiceOrganisationWorkload || got[0].Through != nil {
			t.Errorf("owners %q, in another partition: %+v; want the account's", c.owners, got)
		}
	}
}

// TestAServiceIsHandedNoRoleItsRowWasNotReadFor: a row read for the
// partition aws alone says nothing of a role in China's or the US
// government's, so there a service handed its role is one no row lists.
func TestAServiceIsHandedNoRoleItsRowWasNotReadFor(t *testing.T) {
	const service = "states.amazonaws.com"
	facts := Facts{PrincipalModelled: true, Account: "111122223333", Path: AccountsPath}
	grant := grantOf(trust.IssuerRef(aws.ServiceIssuerPrefix+service), eval.Term{})
	for partition, want := range map[string]Population{
		"":           {Place: Service, Basis: ServiceAccountWorkload, Ground: PassRule},
		"aws":        {Place: Service, Basis: ServiceAccountWorkload, Ground: PassRule},
		"aws-cn":     {Place: Service, Basis: ServicePrincipal, Ground: GroundNotRead},
		"aws-us-gov": {Place: Service, Basis: ServicePrincipal, Ground: GroundNotRead},
	} {
		facts.Partition = partition
		got := Classify(grant, facts, nil).Populations
		if len(got) != 1 || got[0].Place != want.Place || got[0].Basis != want.Basis || got[0].Ground != want.Ground {
			t.Errorf("in partition %q: %+v; want %v on %v by %v", partition, got, want.Place, want.Basis, want.Ground)
		}
	}
}

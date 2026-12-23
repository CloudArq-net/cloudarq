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
// accounts outside the Organization too, EKS, whose own role manages the
// account's clusters while its Dashboard acts for the Organization through
// a role of its own, and a service no row lists, are services like any
// other in the same account; a role the account made
// trusting a listed service is no role AWS made; and a listed service's
// own role in an account read in no Organization, or under another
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
		{"EKS's own role", "eks.amazonaws.com", in, ServicePrincipal},
		{"EventBridge's own role", "events.amazonaws.com", in, ServicePrincipal},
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
// for it, and the account read is in an Organization; then with that
// Organization alone, exactly where nobody said anything of it. GuardDuty,
// Config and EKS never are.
func TestOnlyTheOrganisationWorkloadsArePinnedToTheOrganisation(t *testing.T) {
	var named []string
	for _, w := range slices.Concat(aws.OrganisationWorkloads(), aws.LinkedWorkloads(), aws.Workloads(), aws.HeldWorkloads()) {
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
		}
		owners := rapid.SampledFrom([]string{"", "aws:o-exampleorgid", "not:aws:o-exampleorgid", "aws:111122223333"}).Draw(t, "owners")
		read := ReadDeclarations(owners)
		p := Classify(grantOf(trust.IssuerRef(aws.ServiceIssuerPrefix+service), eval.Term{}), facts, slices.Concat(read.Owners, read.NotYours))
		_, listed := aws.OrganisationWorkloadOf(service)
		want := listed && facts.ServiceLinked && facts.Organisation != ""
		if want && slices.Contains(never, strings.ToLower(service)) {
			t.Fatalf("%s is listed as acting for the Organization", service)
		}
		if len(p.Populations) != 1 {
			t.Fatalf("%s, %+v: %d populations", service, facts, len(p.Populations))
		}
		pop := p.Populations[0]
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
	for _, w := range slices.Concat(aws.StandaloneWorkloads(), aws.OrganisationWorkloads(), aws.LinkedWorkloads(), aws.Workloads(), aws.HeldWorkloads()) {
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

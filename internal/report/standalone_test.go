package report

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// The words Trusted Advisor's own role is answered with in an account a
// scan reads in no AWS Organization: whom the service acts
// for, its line beside the rings, its fix and the caption of the role.
const (
	standaloneService = "trustedadvisor.amazonaws.com"
	standaloneRole    = "AWSServiceRoleForTrustedAdvisor"
	standaloneLine    = "trustedadvisor.amazonaws.com can assume this role, which AWS made for it, for checks of this account; who can make it act is not read."
	standaloneFix     = "trustedadvisor.amazonaws.com acts for checks of this account through this role, which AWS made for it; only the service can change its trust policy, and the engine proves no change to it."
	standaloneCaption = "Who gets in through it is trustedadvisor.amazonaws.com, acting for checks of this account. " +
		"AWS answered that this account is in no AWS Organization, so no management account or delegated administrator makes it act across accounts. The engine does not read who makes it act."
)

// standaloneOwnCitations are sentences the line must rest on before IAM's
// and Organizations' (linkedCitations): AWS's answer that the account is in
// no Organization, and the two Trusted Advisor features that act across
// accounts each needing one.
var standaloneOwnCitations = []Citation{
	{Quote: "Your account isn't a member of an organization.", Source: "https://docs.aws.amazon.com/organizations/latest/APIReference/API_DescribeOrganization.html"},
	{Quote: "Your accounts must be members of an AWS Organizations.", Source: "https://docs.aws.amazon.com/awssupport/latest/user/organizational-view.html"},
	{Quote: "Your account must be part of an organization that has enabled all features in AWS Organizations.", Source: "https://docs.aws.amazon.com/awssupport/latest/user/trusted-advisor-priority.html"},
}

// TestTrustedAdvisorsOwnRoleInNoOrganisationActsForTheAccount: in an
// account a scan reads in no AWS Organization, AWS's answer to
// DescribeOrganization, the service-linked role AWS made for Trusted
// Advisor lets in Trusted Advisor acting for the account's own checks.
// Each way its pages give it to act across accounts, organizational view
// and Trusted Advisor Priority, needs the account in an Organization, and
// the separate payer its page names is the management account of one. So
// its grant is placed as a linked service's is: the account's own
// resources' service, on ground service-linked, never exactly, since who in
// the account makes it act is not read. Its line names whom it acts for and
// rests on AWS's answer and those sentences, then IAM's and Organizations';
// its fix says nothing is the account's to change; the role's caption says
// no management account or delegated administrator makes it act. With
// owners or without, it is so.
func TestTrustedAdvisorsOwnRoleInNoOrganisationActsForTheAccount(t *testing.T) {
	bundle := bundleOf(t, statusOnly("not-a-member"), linkedRoleAt(standaloneService, standaloneRole))
	for _, owners := range []string{"", "aws:111122223333\ngithub:acme", "not:aws:111122223333"} {
		f := findingsOf(t, bundle, owners)
		if f.Error != "" || len(f.Roles) != 1 {
			t.Fatalf("owners %+q: error %q, %d roles", owners, f.Error, len(f.Roles))
		}
		role := f.Roles[0]
		var a Answer
		if err := json.Unmarshal(role.Answer, &a); err != nil {
			t.Fatal(err)
		}
		if len(a.Grants) != 1 || len(a.Grants[0].Populations) != 1 {
			t.Fatalf("owners %+q: %d grants\n%s", owners, len(a.Grants), role.Answer)
		}
		p := a.Grants[0].Populations[0]
		if p.Place != "service" || p.State != "unknown" || p.Basis != "service-account-workload" || p.Ground != "service-linked" || len(p.Owners) != 0 {
			t.Errorf("owners %+q: placed %s, %s, on %s, ground %q, owners %+v; want service, unknown, on service-account-workload, ground service-linked, pinned to nobody", owners, p.Place, p.State, p.Basis, p.Ground, p.Owners)
		}
		if p.Way == nil || p.Way.Fix == nil || p.Way.Fix.Sentence != standaloneFix || p.Way.Fix.Status == fixProven {
			t.Errorf("owners %+q: fix %+v, want the words %q and nothing proven", owners, p.Way, standaloneFix)
		}
		if a.RCPsDoNotApply != rcpsServiceLinked {
			t.Errorf("owners %+q: rcpsDoNotApply %q, want %q", owners, a.RCPsDoNotApply, rcpsServiceLinked)
		}
		if len(a.Beside) != 1 || a.Beside[0].Place != "service" {
			t.Fatalf("owners %+q: beside the rings %+v", owners, a.Beside)
		}
		line := a.Beside[0]
		if line.Sentence != standaloneLine {
			t.Errorf("owners %+q: the line says %q, want %q", owners, line.Sentence, standaloneLine)
		}
		own := len(line.Citations) - len(linkedCitations)
		if own < 1 || !slices.Equal(line.Citations[own:], linkedCitations) {
			t.Errorf("owners %+q: the line rests on %+v; want its own sentences, then IAM's and Organizations'", owners, line.Citations)
		} else {
			for _, c := range standaloneOwnCitations {
				if !slices.Contains(line.Citations[:own], c) {
					t.Errorf("owners %+q: the line does not rest on %q (%s)", owners, c.Quote, c.Source)
				}
			}
		}
		want := managedShape{
			By: "aws", Service: standaloneService,
			Sentence: "AWS made this role for " + standaloneService + " and manages it: the service wrote its trust policy and permissions, and nobody in this account can edit them.",
			Caption:  standaloneCaption,
		}
		if got := managedIn(t, role.Managed); got == nil || *got != want {
			t.Errorf("owners %+q: managed %+v, want %+v", owners, got, want)
		}
		if len(f.Suggested) != 0 {
			t.Errorf("owners %+q: asks %+v of an account in no Organization", owners, f.Suggested)
		}
	}
}

// TestTrustedAdvisorElsewhereInNoOrganisationIsAService: what places
// Trusted Advisor as acting for the account is AWS's answer that the
// account is in no Organization together with the role being the one AWS
// made for it. In the same account, its name trusted by a role the account
// made, at "/" or on another service's path, or by a role on its own path
// whose trust admits an account beside it, is answered as the trust policy
// alone is; and the own roles of AWS Organizations and IAM Identity Center
// stay services like any other, nothing read of them saying whom they act
// for outside an Organization.
func TestTrustedAdvisorElsewhereInNoOrganisationIsAService(t *testing.T) {
	beside := statements(`{"Effect":"Allow","Principal":{"Service":"trustedadvisor.amazonaws.com"},"Action":"sts:AssumeRole"}`, allowAnAccount)
	roles := []testRole{
		{"trusted-advisor-reader", serviceLinkedTrust(standaloneService)},
		{"aws-service-role/ecs.amazonaws.com/" + standaloneRole, serviceLinkedTrust(standaloneService)},
		{"aws-service-role/trustedadvisor.amazonaws.com/AnAccountBesideTheService", beside},
		linkedRoleAt("organizations.amazonaws.com", "AWSServiceRoleForOrganizations"),
		linkedRoleAt("sso.amazonaws.com", "AWSServiceRoleForSSO"),
	}
	bundle := bundleOf(t, statusOnly("not-a-member"), roles...)
	for _, owners := range []string{"", "aws:111122223333\ngithub:acme"} {
		f := findingsOf(t, bundle, owners)
		if f.Error != "" || len(f.Roles) != len(roles) {
			t.Fatalf("owners %+q: error %q, %d roles", owners, f.Error, len(f.Roles))
		}
		for i, r := range roles {
			answer := f.Roles[i].Answer
			if bytes.Contains(answer, []byte(`"ground":"service-linked"`)) || bytes.Contains(answer, []byte("service-account-workload")) || bytes.Contains(answer, []byte("which AWS made for it")) {
				t.Errorf("owners %+q, %s: placed as acting for the account:\n%s", owners, r.name, answer)
			}
			if m := managedIn(t, f.Roles[i].Managed); m != nil && strings.Contains(m.Caption, "no AWS Organization") {
				t.Errorf("owners %+q, %s: the caption says the account is in no Organization: %q", owners, r.name, m.Caption)
			}
		}
	}
}

// TestRemarkPlacesTrustedAdvisorsOwnRoleInNoOrganisationAgain: the answer
// a scan kept of Trusted Advisor's own role in an account in no
// Organization is re-marked with any owners as the scan placed it, ground,
// basis and words, and not declined. The same answer saying nothing of AWS
// making the role is no answer this build writes, and is declined.
func TestRemarkPlacesTrustedAdvisorsOwnRoleInNoOrganisationAgain(t *testing.T) {
	kept := findingsOf(t, bundleOf(t, statusOnly("not-a-member"), linkedRoleAt(standaloneService, standaloneRole)), "").Roles[0].Answer
	const ground, basis = `"ground":"service-linked"`, `"basis":"service-account-workload"`
	if !bytes.Contains(kept, []byte(ground)) || !bytes.Contains(kept, []byte(basis)) || !bytes.Contains(kept, []byte(standaloneLine)) {
		t.Fatalf("the answer kept is not placed as Trusted Advisor acting for the account:\n%s", kept)
	}
	for _, owners := range []string{"", "aws:111122223333\ngithub:acme", "not:aws:111122223333"} {
		got := remarkNow(kept, owners)
		if _, declined := declinedOf(got); declined {
			t.Errorf("owners %+q: the answer this build wrote is declined:\n%s", owners, got)
			continue
		}
		if !bytes.Contains(got, []byte(ground)) || !bytes.Contains(got, []byte(basis)) || !bytes.Contains(got, []byte(standaloneLine)) {
			t.Errorf("owners %+q: re-marked otherwise than the scan placed it:\n%s", owners, got)
		}
	}
	unsaid := bytes.Replace(kept, []byte(`,"rcpsDoNotApply":"service-linked-role"`), nil, 1)
	if bytes.Equal(unsaid, kept) {
		t.Fatalf("the answer kept says nothing of AWS making the role:\n%s", kept)
	}
	if d, ok := declinedOf(remarkNow(unsaid, "")); !ok || d.Declined != "answer" {
		t.Error("an answer placed as Trusted Advisor's own role that does not say AWS made it is not declined")
	}
}

// TestAServicesOwnRoleInNoOrganisationActsForTheAccount: every service
// the table of standalone workloads lists, by the role AWS made for it in
// an account AWS answered is in no Organization, acts for the account, and
// its line, its fix and its role's caption say of what. The same role in
// an account whose Organization AWS refused to describe is a service like
// any other; its caption then says who may make it act. Placed again from
// the answer kept, each reads the same.
func TestAServicesOwnRoleInNoOrganisationActsForTheAccount(t *testing.T) {
	for _, c := range []struct{ service, role, actsFor, own string }{
		{"cloudtrail.amazonaws.com", "AWSServiceRoleForCloudTrail", "trails in this account", "this account's trails"},
		{"context.cloudtrail.amazonaws.com", "AWSServiceRoleForCloudTrailEventContext", "event data stores in this account", "this account's event data stores"},
		{"member.org.stacksets.cloudformation.amazonaws.com", "AWSServiceRoleForCloudFormationStackSetsOrgMember", "stacks in this account", "this account's stacks"},
		{"resource-explorer-2.amazonaws.com", "AWSServiceRoleForResourceExplorer", "searches of this account", "searches of this account"},
		{"servicequotas.amazonaws.com", "AWSServiceRoleForServiceQuotas", "quotas in this account", "this account's quotas"},
		{"stacksets.cloudformation.amazonaws.com", "AWSServiceRoleForCloudFormationStackSetsOrgAdmin", "stacks in this account", "this account's stacks"},
		{standaloneService, standaloneRole, "checks of this account", "checks of this account"},
	} {
		role := findingsOf(t, bundleOf(t, statusOnly("not-a-member"), linkedRoleAt(c.service, c.role)), "").Roles[0]
		for _, answer := range [][]byte{role.Answer, remarkNow(role.Answer, "aws:"+orgID)} {
			var a Answer
			if err := json.Unmarshal(answer, &a); err != nil || len(a.Grants) != 1 || len(a.Grants[0].Populations) != 1 || len(a.Beside) != 1 {
				t.Fatalf("%s: not an answer of one service: %v\n%s", c.service, err, answer)
			}
			p := a.Grants[0].Populations[0]
			if p.Place != "service" || p.Basis != "service-account-workload" || p.Ground != "service-linked" {
				t.Errorf("%s: placed %s on %s, ground %q; want the account's own service", c.service, p.Place, p.Basis, p.Ground)
			}
			if want := c.service + " can assume this role, which AWS made for it, for " + c.actsFor + "; who can make it act is not read."; a.Beside[0].Sentence != want {
				t.Errorf("%s: the line says %q, want %q", c.service, a.Beside[0].Sentence, want)
			}
			if want := c.service + " acts for " + c.own + " through this role, which AWS made for it; only the service can change its trust policy, and the engine proves no change to it."; p.Way.Fix.Sentence != want {
				t.Errorf("%s: the fix says %q, want %q", c.service, p.Way.Fix.Sentence, want)
			}
		}
		if m, want := managedIn(t, role.Managed), "acting for "+c.actsFor+". AWS answered that this account is in no AWS Organization"; m == nil || !strings.Contains(m.Caption, want) {
			t.Errorf("%s: the role's caption %+v does not say %q", c.service, m, want)
		}
		refused := findingsOf(t, bundleOf(t, statusOnly("refused"), linkedRoleAt(c.service, c.role)), "").Roles[0]
		if got, ok := organisationRoleOf(t, refused.Answer); !ok || got.population.Basis != "service-principal" || strings.Contains(managedIn(t, refused.Managed).Caption, "no AWS Organization") {
			t.Errorf("%s, the Organization refused: placed %+v, caption %+v; want a service like any other", c.service, got.population, managedIn(t, refused.Managed))
		}
	}
}

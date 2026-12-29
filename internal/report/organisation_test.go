package report

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
)

// actingForTheOrganisation are the services whose own pages say what they
// use their service-linked role for, and which act through it for the AWS
// Organization the account is in: AWS Organizations, which makes the role
// in every member account, and IAM Identity Center, Trusted Advisor,
// CloudTrail, CloudFormation's StackSets, Resource Explorer and Service
// Quotas, rows of Organizations' table of the services an Organization can
// give trusted access (the first three read 2026-12-19, the others
// 2026-12-27). Each with its role's name.
var actingForTheOrganisation = []struct{ service, role string }{
	{"organizations.amazonaws.com", "AWSServiceRoleForOrganizations"},
	{"sso.amazonaws.com", "AWSServiceRoleForSSO"},
	{"trustedadvisor.amazonaws.com", "AWSServiceRoleForTrustedAdvisor"},
	{"cloudtrail.amazonaws.com", "AWSServiceRoleForCloudTrail"},
	{"context.cloudtrail.amazonaws.com", "AWSServiceRoleForCloudTrailEventContext"},
	{"member.org.stacksets.cloudformation.amazonaws.com", "AWSServiceRoleForCloudFormationStackSetsOrgMember"},
	{"stacksets.cloudformation.amazonaws.com", "AWSServiceRoleForCloudFormationStackSetsOrgAdmin"},
	{"resource-explorer-2.amazonaws.com", "AWSServiceRoleForResourceExplorer"},
	{"servicequotas.amazonaws.com", "AWSServiceRoleForServiceQuotas"},
}

// organisationCitations are the sentences the row of a service acting for
// the Organization rests on after the service's own: IAM's two on
// service-linked roles, Organizations' on trusted access, and its page on
// registering a delegated administrator.
var organisationCitations = append(slices.Clip(linkedCitations), Citation{
	Quote:  "These services enable you to register one or more member accounts as administrators that can manage all of the organization's accounts used in the service.",
	Source: "https://docs.aws.amazon.com/organizations/latest/userguide/orgs_integrate_delegated_admin.html",
})

// organisationRole is what a test reads of the answer to one role: its
// headline, its one population, the row of the rings holding it, and its
// grant's caption.
type organisationRole struct {
	headline   string
	population Population
	row        Row
	caption    string
}

func organisationRoleOf(t *testing.T, answer []byte) (organisationRole, bool) {
	t.Helper()
	var a Answer
	if err := json.Unmarshal(answer, &a); err != nil {
		t.Fatalf("the answer is not JSON: %v\n%s", err, answer)
	}
	if a.Headline == nil || len(a.Grants) != 1 || len(a.Grants[0].Populations) != 1 {
		return organisationRole{}, false
	}
	out := organisationRole{headline: a.Headline.Sentence, population: a.Grants[0].Populations[0], caption: a.Grants[0].Caption}
	for _, r := range slices.Concat(a.Rings, a.Beside) {
		if slices.Contains(r.GrantNumbers, 1) {
			out.row = r
		}
	}
	return out, true
}

// TestAnOrganisationServicesOwnRoleIsPlacedWithTheOrganisation: in an
// account a scan reads in an AWS Organization, the service-linked role AWS
// made for a service acting through it for that Organization lets in
// whoever makes the service act, who is in the Organization: the account,
// its management account, or a member account registered as the service's
// delegated administrator. So its grant is placed with the Organization,
// exactly, as one pinned to it by aws:PrincipalOrgID is: with a named
// outsider and asked about while nobody said, the user's once they declare
// it, and another company's once they answer that it is not theirs. Its
// row says the Organization can make the service assume the role and rests
// on the service's sentences, IAM's, and Organizations' on trusted access
// and delegated administrators; the role's caption and the grant's say
// whoever makes it act is in the Organization; its fix says nothing is the
// account's to change. The answer keeps the memberships the scan read, so
// re-marked with an answer about the Organization or with none, the answer
// a scan kept with none is the scan's with that answer: with none, a named
// outsider, exactly, as the scan places it.
func TestAnOrganisationServicesOwnRoleIsPlacedWithTheOrganisation(t *testing.T) {
	var roles []testRole
	for _, s := range actingForTheOrganisation {
		roles = append(roles, linkedRoleAt(s.service, s.role))
	}
	bundle := bundleOf(t, organizationMember(management, nil), roles...)
	org := "aws:" + orgID
	kept := findingsOf(t, bundle, "")
	if kept.Error != "" || len(kept.Roles) != len(roles) {
		t.Fatalf("error %q, %d roles", kept.Error, len(kept.Roles))
	}
	for _, c := range []struct {
		owners, headline, place, row string
		declared, notYours           bool
	}{
		{"", "A named outsider can assume this role.", "outsider", org + " can make %s assume this role and is not declared as yours.", false, false},
		{org, "Nothing outside your company can assume this role.", "yours", org + ", declared as yours, can make %s assume this role.", true, false},
		{"not:" + org, "A named outsider can assume this role.", "outsider", org + " can make %s assume this role and is not yours, as you answered.", false, true},
	} {
		f := findingsOf(t, bundle, c.owners)
		if f.Error != "" || len(f.Roles) != len(roles) {
			t.Fatalf("owners %+q: error %q, %d roles", c.owners, f.Error, len(f.Roles))
		}
		for i, s := range actingForTheOrganisation {
			role := f.Roles[i]
			for _, kf := range keptForms {
				got := unkeyed(remarkNow(kf.form(t, kept.Roles[i].Answer), c.owners))
				if want := asPlacedAgain(roleUnkeyed(t, role.Answer)); !bytes.Equal(got, want) {
					t.Errorf("owners %+q, %s, kept %s: re-marked otherwise than the scan placed it\n got %s\nwant %s", c.owners, s.service, kf.name, got, want)
				}
			}
			r, ok := organisationRoleOf(t, role.Answer)
			if !ok {
				t.Errorf("owners %+q, %s: the answer is not one grant of one population:\n%s", c.owners, s.service, role.Answer)
				continue
			}
			if r.headline != c.headline {
				t.Errorf("owners %+q, %s: the headline is %q, want %q", c.owners, s.service, r.headline, c.headline)
			}
			p := r.population
			if p.Place != c.place || p.State != "exact" || p.Basis != "service-organisation-workload" || len(p.Owners) != 1 || p.Owners[0].Declaration != org || p.Owners[0].Scope != "organisation" || p.Owners[0].Declared != c.declared || p.Owners[0].NotYours != c.notYours {
				t.Errorf("owners %+q, %s: placed %s, %s, on %s, owners %+v; want %s, exact, on service-organisation-workload, pinned to %s", c.owners, s.service, p.Place, p.State, p.Basis, p.Owners, c.place, org)
			}
			wantFix := s.service + " acts through this role, which AWS made for it, for the AWS Organization this account is in; only the service can change its trust policy, and the engine proves no change to it."
			if p.Way == nil || p.Way.Fix == nil || p.Way.Fix.Sentence != wantFix || p.Way.Fix.Status == fixProven {
				t.Errorf("owners %+q, %s: fix %+v, want the words %q and nothing proven", c.owners, s.service, p.Way, wantFix)
			}
			if want := strings.Replace(c.row, "%s", s.service, 1); r.row.Place != c.place || r.row.Sentence != want {
				t.Errorf("owners %+q, %s: the row %s says %q, want %s saying %q", c.owners, s.service, r.row.Place, r.row.Sentence, c.place, want)
			}
			asked := slices.ContainsFunc(r.row.Questions, func(q Question) bool { return q.Declaration == org })
			if asked != (c.owners == "") {
				t.Errorf("owners %+q, %s: the row asks %+v", c.owners, s.service, r.row.Questions)
			}
			own := len(r.row.Citations) - len(organisationCitations)
			if own < 1 || !slices.Equal(r.row.Citations[own:], organisationCitations) || slices.ContainsFunc(r.row.Citations[:own], func(c Citation) bool { return strings.HasPrefix(c.Source, "https://docs.aws.amazon.com/IAM/") }) {
				t.Errorf("owners %+q, %s: the row rests on %+v; want the service's own sentences, then IAM's and Organizations'", c.owners, s.service, r.row.Citations)
			}
			const grantCaption = "The service acts for this account's AWS Organization, through this role, which AWS made for it. Who in the Organization can make it act is not read."
			if r.caption != grantCaption {
				t.Errorf("owners %+q, %s: the grant's caption is %q, want %q", c.owners, s.service, r.caption, grantCaption)
			}
			want := managedShape{
				By: "aws", Service: s.service,
				Sentence: "AWS made this role for " + s.service + " and manages it: the service wrote its trust policy and permissions, and nobody in this account can edit them.",
				Caption:  "Who gets in through it is whoever can make " + s.service + " act, and that is someone in this account's AWS Organization, " + org + ": someone this account lets call it, the Organization's management account, or a member account registered as the service's delegated administrator. The engine does not read who among them.",
			}
			if got := managedIn(t, role.Managed); got == nil || *got != want {
				t.Errorf("owners %+q, %s: managed %+v, want %+v", c.owners, s.service, got, want)
			}
		}
	}
}

// TestAServiceActingBeyondTheOrganisationStaysAService: in the same
// account, read in an AWS Organization, what places a service with the
// Organization is that the service acts for it alone through the role AWS
// made for it, and that the table of organisation workloads lists it.
// GuardDuty and Config work with Organizations too, but each lets an
// account outside it make the service act for this one, GuardDuty by its
// invitation and Config by an aggregator's authorization; IAM Access
// Analyzer is a row of Organizations' table with trusted access that the
// engine's does not list; OpenSearch Service and EC2 Fleet, a name of its
// own beside EC2's, are rows of neither; a role this account made trusting IAM
// Identity Center is not AWS's own; and Trusted Advisor's name on another
// service's path is not its role. Each is a service like any other:
// placed beside the rings, not known, pinned to nobody, whatever is said
// of the Organization.
func TestAServiceActingBeyondTheOrganisationStaysAService(t *testing.T) {
	roles := []testRole{
		linkedRoleAt("guardduty.amazonaws.com", "AWSServiceRoleForAmazonGuardDuty"),
		linkedRoleAt("config.amazonaws.com", "AWSServiceRoleForConfig"),
		linkedRoleAt("access-analyzer.amazonaws.com", "AWSServiceRoleForAccessAnalyzer"),
		linkedRoleAt("opensearchservice.amazonaws.com", "AWSServiceRoleForAmazonOpenSearchService"),
		linkedRoleAt("ec2fleet.amazonaws.com", "AWSServiceRoleForEC2Fleet"),
		{"sso-automation", serviceLinkedTrust("sso.amazonaws.com")},
		{"aws-service-role/ecs.amazonaws.com/AWSServiceRoleForTrustedAdvisor", serviceLinkedTrust("trustedadvisor.amazonaws.com")},
	}
	bundle := bundleOf(t, organizationMember(management, nil), roles...)
	for _, owners := range []string{"", "aws:" + orgID, "not:aws:" + orgID} {
		f := findingsOf(t, bundle, owners)
		if f.Error != "" || len(f.Roles) != len(roles) {
			t.Fatalf("owners %+q: error %q, %d roles", owners, f.Error, len(f.Roles))
		}
		for i, r := range roles {
			answer := f.Roles[i].Answer
			got, ok := organisationRoleOf(t, answer)
			if p := got.population; !ok || p.Place != "service" || p.State != "unknown" || p.Basis != "service-principal" || len(p.Owners) != 0 {
				t.Errorf("owners %+q, %s: placed %+v; want one unknown service on service-principal, pinned to nobody", owners, r.name, got.population)
			}
			if bytes.Contains(answer, []byte("service-organisation-workload")) || bytes.Contains(answer, []byte("assume this role, which AWS made for it")) {
				t.Errorf("owners %+q, %s: placed as a service acting for the Organization:\n%s", owners, r.name, answer)
			}
			if m := managedIn(t, f.Roles[i].Managed); m != nil && strings.Contains(m.Caption, orgID) {
				t.Errorf("owners %+q, %s: the caption names the Organization: %q", owners, r.name, m.Caption)
			}
		}
	}
}

// TestAnOrganisationServicesOwnRoleOutsideAnOrganisationIsAService: the
// same roles in an account a scan reads in no AWS Organization, or
// whose Organization AWS refused to describe or the collector did not read,
// hold the account a member of none: whoever makes the service act is not
// read, so each is a service like any other, as in a trust policy read
// alone. The exception is one whose every way to act across accounts needs
// an Organization (aws.StandaloneWorkloadOf), in an account AWS answered
// is in none: it acts for the account
// (TestAServicesOwnRoleInNoOrganisationActsForTheAccount).
func TestAnOrganisationServicesOwnRoleOutsideAnOrganisationIsAService(t *testing.T) {
	var roles []testRole
	for _, s := range actingForTheOrganisation {
		roles = append(roles, linkedRoleAt(s.service, s.role))
	}
	for _, c := range []struct {
		name string
		edit func(map[string]any)
	}{
		{"in no Organization", statusOnly("not-a-member")},
		{"refused", statusOnly("refused")},
		{"not read", nil},
	} {
		f := findingsOf(t, bundleOf(t, c.edit, roles...), "")
		if f.Error != "" || len(f.Roles) != len(roles) {
			t.Fatalf("%s: error %q, %d roles", c.name, f.Error, len(f.Roles))
		}
		for i, r := range roles {
			if _, alone := aws.StandaloneWorkloadOf(actingForTheOrganisation[i].service); alone && c.name == "in no Organization" {
				continue
			}
			got, ok := organisationRoleOf(t, f.Roles[i].Answer)
			if p := got.population; !ok || p.Place != "service" || p.State != "unknown" || p.Basis != "service-principal" || len(p.Owners) != 0 {
				t.Errorf("%s, %s: placed %+v; want one unknown service on service-principal, pinned to nobody", c.name, r.name, got.population)
			}
		}
	}
}

// TestADenyRefusesAServiceActingForTheOrganisation: a Deny of "*" on
// sts:AssumeRole, read exactly, refuses every AWS service, and so the
// service a role AWS made for it admits, wherever its callers are placed.
// Beside such a Deny, the role of a service acting for the Organization the
// account is in lets nobody in through its Allow, whatever is said of the
// Organization, as the same role in an account in no Organization lets
// nobody in: the Allow has no population, no row holds it, and the answer
// kept is re-marked as the scan places it.
func TestADenyRefusesAServiceActingForTheOrganisation(t *testing.T) {
	const denyEveryone = `{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRole"}`
	var roles []testRole
	for _, s := range actingForTheOrganisation {
		allow := `{"Effect":"Allow","Principal":{"Service":"` + s.service + `"},"Action":"sts:AssumeRole"}`
		roles = append(roles, testRole{"aws-service-role/" + s.service + "/" + s.role, statements(allow, denyEveryone)})
	}
	bundle := bundleOf(t, organizationMember(management, nil), roles...)
	kept := findingsOf(t, bundle, "")
	if kept.Error != "" || len(kept.Roles) != len(roles) {
		t.Fatalf("error %q, %d roles", kept.Error, len(kept.Roles))
	}
	for _, owners := range []string{"", "aws:" + orgID, "not:aws:" + orgID} {
		f := findingsOf(t, bundle, owners)
		if f.Error != "" || len(f.Roles) != len(roles) {
			t.Fatalf("owners %+q: error %q, %d roles", owners, f.Error, len(f.Roles))
		}
		for i, s := range actingForTheOrganisation {
			answer := f.Roles[i].Answer
			var a Answer
			if err := json.Unmarshal(answer, &a); err != nil {
				t.Fatalf("owners %+q, %s: the answer is not JSON: %v\n%s", owners, s.service, err, answer)
			}
			var allows []Grant
			for _, g := range a.Grants {
				if g.Effect == "Allow" {
					allows = append(allows, g)
				}
			}
			if a.Headline == nil || a.Headline.Sentence != "Nothing outside your company can assume this role." || len(allows) != 1 || len(allows[0].Populations) != 0 {
				t.Errorf("owners %+q, %s: the Deny refuses less than the service's Allow admits:\n%s", owners, s.service, answer)
				continue
			}
			for _, r := range slices.Concat(a.Rings, a.Beside) {
				if slices.Contains(r.GrantNumbers, allows[0].Number) {
					t.Errorf("owners %+q, %s: the row %s holds the Allow the Deny refuses: %q", owners, s.service, r.Place, r.Sentence)
				}
			}
			if bytes.Contains(answer, []byte("service-organisation-workload")) {
				t.Errorf("owners %+q, %s: placed with the Organization beside a Deny refusing it:\n%s", owners, s.service, answer)
			}
			for _, kf := range keptForms {
				got := unkeyed(remarkNow(kf.form(t, kept.Roles[i].Answer), owners))
				if want := asPlacedAgain(roleUnkeyed(t, answer)); !bytes.Equal(got, want) {
					t.Errorf("owners %+q, %s, kept %s: re-marked otherwise than the scan placed it\n got %s\nwant %s", owners, s.service, kf.name, got, want)
				}
			}
		}
	}
}

// organisationDoors is what a test reads of an answer's doors placed with
// the Organization: its headline, and the place and state of each
// population pinned to orgID; ok is false for anything but an answer
// holding one at least.
func organisationDoors(t *testing.T, answer []byte) (headline string, doors []string, ok bool) {
	t.Helper()
	var a Answer
	if json.Unmarshal(answer, &a) != nil || a.Headline == nil {
		return "", nil, false
	}
	for _, g := range a.Grants {
		for _, p := range g.Populations {
			if slices.ContainsFunc(p.Owners, func(o Owner) bool { return o.Declaration == "aws:"+orgID }) {
				doors = append(doors, p.Place+" "+p.State)
			}
		}
	}
	return a.Headline.Sentence, doors, len(doors) > 0
}

// remarkedOtherwise says how the re-mark of an answer a scan kept differs
// from scanned, the scan's own answer with the owners it was re-marked
// with: "" where it is that answer, placed again, but for the keys of its
// findings, which name a role no answer names.
func remarkedOtherwise(t *testing.T, again, scanned []byte) string {
	t.Helper()
	if got, want := unkeyed(again), asPlacedAgain(roleUnkeyed(t, scanned)); !bytes.Equal(got, want) {
		return "re-marked otherwise than the scan says\n got " + string(got) + "\nwant " + string(want)
	}
	return ""
}

// TestAReMarkPlacesTheOwnRolesBesideANoAboutAnAccountAsTheScanDoes: a scan reads its
// account a member of an AWS Organization, and reads the Organization's
// management account too. Declaring the Organization, which is yours with
// every account in it, and saying an AWS account is not yours disagree
// where AWS read that account in that Organization, so beside a No about
// the management account the scan refuses both lines and places the own
// roles of AWS Organizations, IAM Identity Center and Trusted Advisor with
// a named outsider; beside a No about another account it reads both, and
// they are yours. The answer keeps the memberships the scan read, so a
// re-mark tells the one No from the other as the scan does: given either
// pair, the answer the scan kept with no owners is re-marked as the scan
// places the role, never as yours where the scan says a named outsider;
// so is a role no door of which is with the Organization, whose echo says
// which lines the scan refused.
func TestAReMarkPlacesTheOwnRolesBesideANoAboutAnAccountAsTheScanDoes(t *testing.T) {
	var roles []testRole
	for _, s := range actingForTheOrganisation {
		roles = append(roles, linkedRoleAt(s.service, s.role))
	}
	bundle := bundleOf(t, organizationMember(management, nil), append(slices.Clip(roles), testRole{"vendor", strangerTrust})...)
	kept := findingsOf(t, bundle, "")
	if kept.Error != "" || len(kept.Roles) != len(roles)+1 {
		t.Fatalf("error %q, %d roles", kept.Error, len(kept.Roles))
	}
	for _, c := range []struct{ no, place string }{{management, "outsider exact"}, {vendor, "yours exact"}} {
		owners := "aws:" + orgID + "\nnot:aws:" + c.no
		f := findingsOf(t, bundle, owners)
		if f.Error != "" || len(f.Roles) != len(roles)+1 {
			t.Fatalf("owners %+q: error %q, %d roles", owners, f.Error, len(f.Roles))
		}
		for i, r := range append(slices.Clip(roles), testRole{"vendor", strangerTrust}) {
			if _, doors, ok := organisationDoors(t, f.Roles[i].Answer); i < len(roles) && (!ok || slices.ContainsFunc(doors, func(d string) bool { return d != c.place })) {
				t.Fatalf("owners %+q, %s: the scan places the role %q; this test holds the re-mark beside %q", owners, r.name, doors, c.place)
			}
			for _, kf := range keptForms {
				if why := remarkedOtherwise(t, remarkNow(kf.form(t, kept.Roles[i].Answer), owners), f.Roles[i].Answer); why != "" {
					t.Errorf("owners %+q, %s, kept %s: %s", owners, r.name, kf.name, why)
				}
			}
		}
	}
}

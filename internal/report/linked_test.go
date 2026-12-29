package report

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/ring"
)

// linkedServices are the services whose own pages say what they use their
// service-linked role for, a resource of the account or the account
// itself, and which AWS Organizations' table of the services it works
// with lists none of (both read 2026-12-19): each with its role's name and
// whom AWS writes it acts for.
var linkedServices = []struct{ service, role, actsFor string }{
	{"autoscaling.amazonaws.com", "AWSServiceRoleForAutoScaling", "Auto Scaling groups in this account"},
	{"batch.amazonaws.com", "AWSServiceRoleForBatch", "resources in this account"},
	{"ecs.amazonaws.com", "AWSServiceRoleForECS", "clusters in this account"},
	{"eks.amazonaws.com", "AWSServiceRoleForAmazonEKS", "clusters in this account"},
	{"elasticache.amazonaws.com", "AWSServiceRoleForElastiCache", "clusters in this account"},
	{"elasticfilesystem.amazonaws.com", "AWSServiceRoleForAmazonElasticFileSystem", "file systems in this account"},
	{"elasticloadbalancing.amazonaws.com", "AWSServiceRoleForElasticLoadBalancing", "load balancers in this account"},
	{"events.amazonaws.com", "AWSServiceRoleForCloudWatchEvents", "alarm actions in this account"},
	{"kafka.amazonaws.com", "AWSServiceRoleForKafka", "clusters, network interfaces and VPC endpoints in this account"},
	{"lambda.amazonaws.com", "AWSServiceRoleForLambda", "managed instances in this account"},
	{"ops.apigateway.amazonaws.com", "AWSServiceRoleForAPIGateway", "APIs, custom domain names and VPC links in this account"},
	{"rds.amazonaws.com", "AWSServiceRoleForRDS", "DB instances in this account"},
	{"rolesanywhere.amazonaws.com", "AWSServiceRoleForRolesAnywhere", "metrics and private certificate authorities of this account"},
	{"support.amazonaws.com", "AWSServiceRoleForSupport", "support of this account"},
}

// organizationServices are services that act across an AWS Organization's
// accounts: AWS Organizations itself, which has no row in its table of the
// services that work with it and makes its own role in every member
// account; and Trusted Advisor, Config, GuardDuty, IAM Identity Center,
// CloudTrail and CloudFormation's StackSets, rows of that table an
// Organization can give trusted access, so its management account or a
// delegated administrator may make each act through the service-linked
// roles it makes in them. Their own roles stay services like any other in
// an account whose Organization was not read.
var organizationServices = []string{"organizations.amazonaws.com", "trustedadvisor.amazonaws.com", "config.amazonaws.com", "guardduty.amazonaws.com", "sso.amazonaws.com", "cloudtrail.amazonaws.com", "member.org.stacksets.cloudformation.amazonaws.com"}

// linkedCitations are the sentences every linked service's line rests on
// after its own: IAM's two on service-linked roles, then Organizations'
// on trusted access.
var linkedCitations = []Citation{
	{Quote: "The linked service defines the permissions of its service-linked roles, and unless defined otherwise, only that service can assume the roles.", Source: "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create-service-linked-role.html"},
	{Quote: "An IAM administrator can view, but not edit the permissions for service-linked roles.", Source: "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create-service-linked-role.html"},
	{Quote: "You can enable a compatible AWS service to perform operations across all of the AWS accounts in your organization.", Source: "https://docs.aws.amazon.com/organizations/latest/userguide/orgs_integrate_services_list.html"},
}

// linkedRoleAt is a service's own role at the path IAM lists it, with the
// trust AWS writes for it.
func linkedRoleAt(service, role string) testRole {
	return testRole{"aws-service-role/" + service + "/" + role, serviceLinkedTrust(service)}
}

// asAWSsOwn is the answer a trust policy gives as the trust of a role a
// scan's bundle lists on AWS's path for the service it admits alone, with
// the account the bundle was read from recognised: as a role AWS made,
// which the resource control policies do not reach.
func asAWSsOwn(policy, owners []byte) []byte {
	return listedOn(ring.AWSsPath, policy, owners, bundleRead.Account, rcpsServiceLinked)
}

// listedOn is the answer a trust policy gives as the trust of a role a
// scan's bundle lists on a path, with the account the bundle was read from
// recognised.
func listedOn(path ring.RolePath, policy, owners []byte, account, rcps string) []byte {
	a, p := answerUnfixed(policy, owners, account, "", Bundle{Account: account}.recognised(), rcps, path, false, nil)
	a.prove(p)
	e := &encoder{}
	e.answer(a)
	return e.b
}

// linkedCaption is what the findings say of a linked service's own role
// under its name, after the sentence that AWS made it.
func linkedCaption(service, actsFor string) string {
	reach := "AWS Organizations gives the service no trusted access, so no management account or delegated administrator makes it act across accounts through trusted access."
	if service == "eks.amazonaws.com" {
		reach = "AWS Organizations can give the service trusted access for its dashboard, which acts through another role, so no management account or delegated administrator makes it act through this one."
	}
	return "Who gets in through it is " + service + ", acting for " + actsFor + ". " + reach + " The engine does not read who makes it act."
}

// accountsOwnWords is "clusters in this account" as "this account's
// clusters", and anything else as written.
func accountsOwnWords(actsFor string) string {
	if r, ok := strings.CutSuffix(actsFor, " in this account"); ok {
		return "this account's " + r
	}
	return actsFor
}

// TestALinkedServicesOwnRoleActsForTheAccountsOwnResources: the
// service-linked role AWS made for a service whose own pages say it acts
// through it for the account's own resources, and which Organizations
// gives no trusted access, lets in that service acting for them: placed
// as the account's own resources' service, on ground service-linked, and
// never exactly, since who in the account makes it act is not read. Its
// line names the role as AWS's and whom the service acts for, resting on
// the service's sentences, IAM's and Organizations'; its fix says nothing
// is the account's to change; and what the findings say of the role names
// the same. With owners or without, it is so.
func TestALinkedServicesOwnRoleActsForTheAccountsOwnResources(t *testing.T) {
	var roles []testRole
	for _, s := range linkedServices {
		roles = append(roles, linkedRoleAt(s.service, s.role))
	}
	bundle := bundleOf(t, nil, roles...)
	for _, owners := range []string{"", "aws:111122223333\ngithub:acme"} {
		f := findingsOf(t, bundle, owners)
		if f.Error != "" || len(f.Roles) != len(linkedServices) {
			t.Fatalf("owners %+q: error %q, %d roles", owners, f.Error, len(f.Roles))
		}
		for i, s := range linkedServices {
			role := f.Roles[i]
			if got, want := roleUnkeyed(t, role.Answer), asAWSsOwn([]byte(serviceLinkedTrust(s.service)), []byte(owners)); !bytes.Equal(got, want) {
				t.Errorf("owners %+q, %s: the answer is not its trust policy's as AWS's own role's\n got %s\nwant %s", owners, s.service, got, want)
			}
			var a Answer
			if err := json.Unmarshal(role.Answer, &a); err != nil {
				t.Fatal(err)
			}
			if len(a.Grants) != 1 || len(a.Grants[0].Populations) != 1 {
				t.Fatalf("owners %+q, %s: %d grants", owners, s.service, len(a.Grants))
			}
			p := a.Grants[0].Populations[0]
			if p.Place != "service" || p.State != "unknown" || p.Basis != "service-account-workload" || p.Ground != "service-linked" {
				t.Errorf("owners %+q, %s: placed %s, %s, on %s, ground %q; want service, unknown, on service-account-workload, ground service-linked", owners, s.service, p.Place, p.State, p.Basis, p.Ground)
			}
			wantFix := s.service + " acts for " + accountsOwnWords(s.actsFor) + " through this role, which AWS made for it; only the service can change its trust policy, and the engine proves no change to it."
			if p.Way == nil || p.Way.Fix == nil || p.Way.Fix.Sentence != wantFix || p.Way.Fix.Status == fixProven {
				t.Errorf("owners %+q, %s: fix %+v, want the words %q and nothing proven", owners, s.service, p.Way, wantFix)
			}
			if len(a.Beside) != 1 || a.Beside[0].Place != "service" {
				t.Fatalf("owners %+q, %s: beside the rings %+v", owners, s.service, a.Beside)
			}
			line := a.Beside[0]
			if want := s.service + " can assume this role, which AWS made for it, for " + s.actsFor + "; who can make it act is not read."; line.Sentence != want {
				t.Errorf("owners %+q, %s: the line says %q, want %q", owners, s.service, line.Sentence, want)
			}
			own := len(line.Citations) - len(linkedCitations)
			if own < 1 || !slices.Equal(line.Citations[own:], linkedCitations) || slices.ContainsFunc(line.Citations[:own], func(c Citation) bool { return strings.HasPrefix(c.Source, "https://docs.aws.amazon.com/IAM/") }) {
				t.Errorf("owners %+q, %s: the line rests on %+v; want the service's own sentences, then IAM's and Organizations'", owners, s.service, line.Citations)
			}
			want := managedShape{
				By: "aws", Service: s.service,
				Sentence: "AWS made this role for " + s.service + " and manages it: the service wrote its trust policy and permissions, and nobody in this account can edit them.",
				Caption:  linkedCaption(s.service, s.actsFor),
			}
			if got := managedIn(t, role.Managed); got == nil || *got != want {
				t.Errorf("owners %+q, %s: managed %+v, want %+v", owners, s.service, got, want)
			}
		}
	}
}

// TestALinkedServiceElsewhereIsPlacedAsBefore: what places a linked
// service as acting for the account's own resources is that the role is
// the one AWS made for it. The same service trusted by a role the account
// made, at "/" or at the path a console gives a service role, by a role on
// AWS's path whose trust admits an account beside it, or by one on another
// service's path, and the own role of a service acting across an
// Organization's accounts, are each answered as before: as the trust policy alone
// is, with the account read recognised, a role AWS made saying only that
// the resource control policies do not apply to it.
func TestALinkedServiceElsewhereIsPlacedAsBefore(t *testing.T) {
	ecs := serviceLinkedTrust("ecs.amazonaws.com")
	beside := statements(`{"Effect":"Allow","Principal":{"Service":"ecs.amazonaws.com"},"Action":"sts:AssumeRole"}`, allowAnAccount)
	roles := []testRole{
		{"ecs-service-role", ecs},
		{"service-role/elb-service-role", serviceLinkedTrust("elasticloadbalancing.amazonaws.com")},
		{"aws-service-role/ecs.amazonaws.com/AnAccountBesideTheService", beside},
		{"aws-service-role/ecs.amazonaws.com/AnotherServicesTrust", serviceLinkedTrust("rds.amazonaws.com")},
	}
	for _, s := range organizationServices {
		roles = append(roles, linkedRoleAt(s, "AWSServiceRoleFor"+strings.ToUpper(s[:1])+strings.Split(s, ".")[0][1:]))
	}
	bundle := bundleOf(t, nil, roles...)
	for _, owners := range []string{"", "aws:111122223333\ngithub:acme"} {
		f := findingsOf(t, bundle, owners)
		if f.Error != "" || len(f.Roles) != len(roles) {
			t.Fatalf("owners %+q: error %q, %d roles", owners, f.Error, len(f.Roles))
		}
		for i, r := range roles {
			role := f.Roles[i]
			want := listedOn(whosePath("arn:aws:iam::"+bundleRead.Account+":role/"+r.name), []byte(r.document), []byte(owners), bundleRead.Account, "")
			if string(role.Managed) != "null" {
				want = rcpsLifted(want, rcpsServiceLinked)
			}
			if got := roleUnkeyed(t, role.Answer); !bytes.Equal(got, want) {
				t.Errorf("owners %+q, %s: the answer moved\n got %s\nwant %s", owners, r.name, got, want)
			}
			if bytes.Contains(role.Answer, []byte(`"ground":"service-linked"`)) || bytes.Contains(role.Answer, []byte("which AWS made for it")) {
				t.Errorf("owners %+q, %s: placed as a linked service's own role:\n%s", owners, r.name, role.Answer)
			}
		}
	}
}

// TestRemarkPlacesALinkedServicesOwnRoleAgain: the answer a scan kept of a
// linked service's own role says the role is AWS's (rcpsDoNotApply), and
// re-marked with any owners it is placed again as the scan placed it,
// ground and words; the same answer saying nothing of AWS making the role
// is no answer this build writes, and is declined.
func TestRemarkPlacesALinkedServicesOwnRoleAgain(t *testing.T) {
	bundle := bundleOf(t, nil, linkedRoleAt("ecs.amazonaws.com", "AWSServiceRoleForECS"))
	kept := findingsOf(t, bundle, "").Roles[0].Answer
	const ground, line = `"ground":"service-linked"`, "ecs.amazonaws.com can assume this role, which AWS made for it, for clusters in this account; who can make it act is not read."
	if !bytes.Contains(kept, []byte(ground)) || !bytes.Contains(kept, []byte(line)) {
		t.Fatalf("the answer kept is not placed as ECS's own role:\n%s", kept)
	}
	for _, owners := range []string{"", "aws:111122223333\ngithub:acme"} {
		got := remarkNow(kept, owners)
		if _, declined := declinedOf(got); declined {
			t.Errorf("owners %+q: the answer this build wrote is declined:\n%s", owners, got)
			continue
		}
		if !bytes.Contains(got, []byte(ground)) || !bytes.Contains(got, []byte(line)) || !bytes.Contains(got, []byte(`"basis":"service-account-workload"`)) {
			t.Errorf("owners %+q: re-marked otherwise than the scan placed it:\n%s", owners, got)
		}
	}
	unsaid := bytes.Replace(kept, []byte(`,"rcpsDoNotApply":"service-linked-role"`), nil, 1)
	if bytes.Equal(unsaid, kept) {
		t.Fatalf("the answer kept says nothing of AWS making the role:\n%s", kept)
	}
	if d, ok := declinedOf(remarkNow(unsaid, "")); !ok || d.Declined != "answer" {
		t.Error("an answer placed as ECS's own role that does not say AWS made it is not declined")
	}
}

// TestALinkedServicesOwnRoleShutOutOfTheAccountAdmitsNobody: a linked
// service acts through the service-linked role AWS made for it for the
// account's own resources alone, so a request it makes carries this
// account in aws:SourceAccount. AWS writes such a role's trust with no
// condition, but a bundle is a file: one whose linked role's trust names
// only another account in aws:SourceAccount, or needs the key present and
// refuses this account in it, admits nobody, read as a passed role's
// conditions are. In a scan its grant is placed with nobody, its sentence
// says what the conditions name and why no request from this account's
// resources satisfies them, every note on either key ends so, and no line
// of cloud services holds it; re-marked, it is placed with nobody again
// and not declined. The same role with no condition still lets in the
// service acting for the account's own resources, in a scan and re-marked.
func TestALinkedServicesOwnRoleShutOutOfTheAccountAdmitsNobody(t *testing.T) {
	const other = "444455556666"
	trust := func(service, conditions string) string {
		return statements(`{"Effect":"Allow","Principal":{"Service":"` + service + `"},"Action":"sts:AssumeRole","Condition":{` + conditions + `}}`)
	}
	const alone = "AWS made this role for the service to act for this account alone, so no request satisfies the statement"
	cases := []struct {
		service, role, document, sentence, note string
	}{
		{
			"ecs.amazonaws.com", "AWSServiceRoleForECS",
			trust("ecs.amazonaws.com", `"StringEquals":{"aws:SourceAccount":"`+other+`"}`),
			"This statement admits nobody through ecs.amazonaws.com: ",
			"; even so, the statement's conditions on aws:SourceAccount and aws:SourceArn name only accounts other than this one, and " + alone,
		},
		{
			"rds.amazonaws.com", "AWSServiceRoleForRDS",
			trust("rds.amazonaws.com", `"Null":{"aws:SourceAccount":"false"},"StringNotEquals":{"aws:SourceAccount":"`+bundleAccount+`"}`),
			"This statement admits nobody through rds.amazonaws.com: its conditions need aws:SourceAccount present in the request and naming an account other than this one",
			"; even so, the statement's conditions need aws:SourceAccount present in the request and naming an account other than this one, and " + alone,
		},
	}
	const ending = ", and AWS made this role for the service to act for this account, " + bundleAccount + ", alone, so a request comes from a resource of this account alone."
	var roles []testRole
	for _, c := range cases {
		roles = append(roles, testRole{"aws-service-role/" + c.service + "/" + c.role, c.document})
	}
	roles = append(roles, linkedRoleAt("elasticloadbalancing.amazonaws.com", "AWSServiceRoleForElasticLoadBalancing"))
	f := findingsOf(t, bundleOf(t, nil, roles...), "")
	if f.Error != "" || len(f.Roles) != len(roles) {
		t.Fatalf("error %q, %d roles", f.Error, len(f.Roles))
	}
	for i, c := range cases {
		kept := f.Roles[i].Answer
		for _, read := range []struct {
			how    string
			answer []byte
		}{{"in a scan", kept}, {"re-marked", remarkNow(kept, "")}} {
			if d, declined := declinedOf(read.answer); declined {
				t.Errorf("%s, %s: the answer this build wrote is declined: %+v", c.service, read.how, d)
				continue
			}
			var a Answer
			if err := json.Unmarshal(read.answer, &a); err != nil || len(a.Grants) != 1 {
				t.Fatalf("%s, %s: the answer is not one grant: %v\n%s", c.service, read.how, err, read.answer)
			}
			g := a.Grants[0]
			if !slices.Equal(g.Placement, []string{"nobody"}) || g.Populations != nil {
				t.Errorf("%s, %s: placed %v, %+v; want nobody", c.service, read.how, g.Placement, g.Populations)
			}
			if !strings.HasPrefix(g.Sentence, c.sentence) || !strings.HasSuffix(g.Sentence, ending) {
				t.Errorf("%s, %s: the sentence is %q\nwant it to begin %q and end %q", c.service, read.how, g.Sentence, c.sentence, ending)
			}
			ended := 0
			for _, n := range g.Notes {
				if n.Claim != "aws:sourceaccount" && n.Claim != "aws:sourcearn" {
					continue
				}
				if ended++; !strings.HasSuffix(n.Message, c.note) {
					t.Errorf("%s, %s: note %d reads %q, want it to end %q", c.service, read.how, n.Number, n.Message, c.note)
				}
			}
			if ended == 0 {
				t.Errorf("%s, %s: no note on either key", c.service, read.how)
			}
			if beside := ringsOf(t, read.answer).Beside; slices.ContainsFunc(beside, func(r Row) bool { return r.Place == "service" }) {
				t.Errorf("%s, %s: a line of cloud services holds a grant that admits nobody: %+v", c.service, read.how, beside)
			}
		}
	}
	kept := f.Roles[len(cases)].Answer
	for _, read := range []struct {
		how    string
		answer []byte
	}{{"in a scan", kept}, {"re-marked", remarkNow(kept, "")}} {
		a := ringsOf(t, read.answer)
		if len(a.Grants) != 1 || len(a.Grants[0].Populations) != 1 {
			t.Fatalf("elasticloadbalancing.amazonaws.com, %s: grants %+v", read.how, a.Grants)
		}
		if p := a.Grants[0].Populations[0]; p.Basis != "service-account-workload" || p.Ground != "service-linked" {
			t.Errorf("elasticloadbalancing.amazonaws.com, %s: on %s, ground %q; want service-account-workload, ground service-linked", read.how, p.Basis, p.Ground)
		}
	}
}

package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// The partitions of AWS the engine's rows on services were not read for:
// China's and the US government's.
var otherPartitions = []string{"aws-cn", "aws-us-gov"}

// placeOf is where an answer's populations are, on what and by which
// ground, "nobody" where it has none.
func placeOf(t *testing.T, answer []byte) string {
	t.Helper()
	var a Answer
	if err := json.Unmarshal(answer, &a); err != nil || a.Error != "" {
		t.Fatalf("not an answer: %v\n%s", err, answer)
	}
	var out []string
	for _, g := range a.Grants {
		for _, p := range g.Populations {
			out = append(out, strings.TrimSuffix(p.Place+" "+p.Basis+" "+p.Ground, " "))
		}
	}
	if out == nil {
		return "nobody"
	}
	return strings.Join(out, ", ")
}

// partitionOf is the partition an answer says its role is in, "" where it
// says none.
func partitionOf(t *testing.T, answer []byte) string {
	t.Helper()
	var a struct{ Partition string }
	if err := json.Unmarshal(answer, &a); err != nil {
		t.Fatal(err)
	}
	return a.Partition
}

const (
	anyService = "service service-principal"
	forAccount = "service service-account-workload"
)

// TestTheRowsReadForOnePartitionSayNothingInAnother: AWS's pages on whom a
// service handed its role acts for, and on the roles it makes for the
// services added since, were read for the partition aws. In China's and the
// US government's such a role reads as one of a service no row lists: which
// is not known, never shut to everybody outside by a condition whose key
// the service was read to send in the partition aws alone. A row that
// stands for every partition says there what it says in aws, Glue's older
// one among them. The answer names the partition where it is not aws, so
// that an answer kept is placed again as the scan placed it, whatever is
// said of the owners.
func TestTheRowsReadForOnePartitionSayNothingInAnother(t *testing.T) {
	const other = "444455556666"
	account := func(a string) string { return `"StringEquals":{"aws:SourceAccount":"` + a + `"}` }
	type door struct{ name, service, condition, aws, elsewhere string }
	var doors []door
	for _, s := range slices.Concat(namesItsAccount, namesNotRead) {
		held := anyService + " trust-condition"
		if s == "glue.amazonaws.com" {
			held = forAccount + " trust-condition"
		}
		doors = append(doors,
			door{"with no condition", s, "", forAccount + " pass-rule", anyService},
			door{"held to its account", s, account(bundleAccount), forAccount + " trust-condition", held},
			door{"held to the Organization", s, `"StringEquals":{"aws:SourceOrgID":"` + orgID + `"}`, "outsider service-organisation-workload pass-rule, " + forAccount + " pass-rule", anyService})
	}
	for _, s := range namesItsAccount {
		for i := range doors {
			if d := &doors[i]; d.service == s && d.name == "held to the Organization" {
				d.aws = forAccount + " pass-rule"
			}
		}
		doors = append(doors, door{"held to another account", s, account(other), "nobody", anyService})
	}
	doors = append(doors,
		door{"with no condition", "apigateway.amazonaws.com", "", forAccount + " pass-rule", anyService},
		door{"with no condition", "lambda.amazonaws.com", "", forAccount + " pass-rule", forAccount + " pass-rule"},
		door{"with no condition", "codebuild.amazonaws.com", "", anyService, anyService})
	var roles []testRole
	for i, d := range doors {
		roles = append(roles, testRole{fmt.Sprintf("r%d", i), string(handing(d.condition, d.service))})
	}
	organisation := "outsider service-organisation-workload"
	for service, elsewhere := range map[string]string{
		"cloudtrail.amazonaws.com": anyService, "context.cloudtrail.amazonaws.com": anyService, "member.org.stacksets.cloudformation.amazonaws.com": anyService,
		"resource-explorer-2.amazonaws.com": anyService, "servicequotas.amazonaws.com": anyService, "stacksets.cloudformation.amazonaws.com": anyService,
		"organizations.amazonaws.com": organisation, "sso.amazonaws.com": organisation, "trustedadvisor.amazonaws.com": organisation,
		"batch.amazonaws.com": anyService, "eks.amazonaws.com": anyService, "events.amazonaws.com": anyService, "lambda.amazonaws.com": anyService, "rolesanywhere.amazonaws.com": "service service-intermediary",
		"autoscaling.amazonaws.com": forAccount + " service-linked", "support.amazonaws.com": forAccount + " service-linked",
	} {
		in := forAccount + " service-linked"
		if _, ok := map[string]bool{"batch.amazonaws.com": true, "eks.amazonaws.com": true, "events.amazonaws.com": true, "lambda.amazonaws.com": true, "rolesanywhere.amazonaws.com": true, "autoscaling.amazonaws.com": true, "support.amazonaws.com": true}[service]; !ok {
			in = organisation
		}
		doors = append(doors, door{"AWS's own role", service, "", in, elsewhere})
		roles = append(roles, linkedRoleAt(service, fmt.Sprintf("AWSServiceRole%d", len(roles))))
	}
	for _, partition := range slices.Concat([]string{"aws"}, otherPartitions) {
		in := bundleOf(t, inPartition(partition, organizationMember(management, func(o map[string]any) {
			for _, arn := range []string{"arn", "management_account_arn"} {
				o[arn] = strings.Replace(o[arn].(string), "arn:aws:", "arn:"+partition+":", 1)
			}
		})), roles...)
		kept := findingsOf(t, in, "").Roles
		if len(kept) != len(doors) {
			t.Fatalf("%s: %d roles, want %d", partition, len(kept), len(doors))
		}
		for i, d := range doors {
			want, says := d.aws, ""
			if partition != "aws" {
				want, says = d.elsewhere, partition
			}
			if got := placeOf(t, kept[i].Answer); got != want {
				t.Errorf("%s, %s, %s: %s, want %s", partition, d.service, d.name, got, want)
			}
			if got := partitionOf(t, kept[i].Answer); got != says {
				t.Errorf("%s, %s, %s: the answer names the partition %q, want %q", partition, d.service, d.name, got, says)
			}
			if m := managedIn(t, kept[i].Managed); m != nil && d.name == "AWS's own role" && want != organisation && strings.Contains(m.Caption, orgID) {
				t.Errorf("%s, %s: the caption names the Organization, and no row says that the service acts for it: %q", partition, d.service, m.Caption)
			}
		}
		for _, owners := range []string{"aws:" + orgID, "not:aws:" + orgID, "aws:" + other} {
			scanned := findingsOf(t, in, owners).Roles
			for i, d := range doors {
				want := asPlacedAgain(roleUnkeyed(t, scanned[i].Answer))
				if again := unkeyed(remarkNow(kept[i].Answer, owners)); !bytes.Equal(again, want) {
					t.Errorf("%s, %s, %s, owners %q: placed again otherwise than a scan places it\n got %s\nwant %s", partition, d.service, d.name, owners, again, want)
				}
			}
		}
	}
}

// TestADoorInAnotherPartitionIsNotSaidToBeShut: held to another account, a
// Step Functions role lets nobody in in the partition aws, where the
// service's page shows its requests naming the role's own account. In the
// US government's and China's nobody read that, so the answer says that the
// service can assume the role, and never that nothing outside can.
func TestADoorInAnotherPartitionIsNotSaidToBeShut(t *testing.T) {
	door := testRole{"r", string(handing(`"StringEquals":{"aws:SourceAccount":"444455556666"}`, "states.amazonaws.com"))}
	for partition, want := range map[string]string{
		"aws":        "Nothing outside your company can assume this role.",
		"aws-cn":     "states.amazonaws.com can assume this role.",
		"aws-us-gov": "states.amazonaws.com can assume this role.",
	} {
		if got := answerRead(t, findingsOf(t, bundleOf(t, inPartition(partition, nil), door), "").Roles[0].Answer).Headline.Sentence; got != want {
			t.Errorf("%s: %q, want %q", partition, got, want)
		}
	}
}

// TestAPIGatewayIsShutOnlyWhereAWSSaysWhatItNeverSends: AWS writes that API
// Gateway sends neither aws:SourceAccount nor aws:SourceArn on its pages for
// aws, for China and for its European partition, so a role in one of these
// that needs either lets nobody in through it. What AWS writes for the US
// government does not say so, and no page of its isolated partitions was
// read: there the answer is that of any service nothing is known of, also
// when it is placed again.
func TestAPIGatewayIsShutOnlyWhereAWSSaysWhatItNeverSends(t *testing.T) {
	const gateway, shut = "apigateway.amazonaws.com", "Nothing outside your company can assume this role."
	const account, arn = `"StringEquals":{"aws:SourceAccount":"` + bundleAccount + `"}`, `"ArnLike":{"aws:SourceArn":"arn:*:execute-api:*:` + bundleAccount + `:*"}`
	conditions := []string{account, arn, account + "," + arn, account + `,"StringLike":{"sts:ExternalId":"x"}`}
	var roles []testRole
	for i, c := range conditions {
		roles = append(roles, testRole{fmt.Sprintf("r%d", i), string(handing(c, gateway))})
	}
	for partition, says := range map[string]bool{
		"aws": true, "aws-cn": true, "aws-eusc": true,
		"aws-us-gov": false, "aws-iso": false, "aws-iso-b": false, "aws-iso-e": false, "aws-iso-f": false,
	} {
		in := bundleOf(t, inPartition(partition, nil), roles...)
		kept, scanned := findingsOf(t, in, "").Roles, findingsOf(t, in, "aws:444455556666").Roles
		for i, c := range conditions {
			headline, place := shut, "nobody"
			if !says {
				headline, place = gateway+" can assume this role.", anyService+" trust-condition"
			}
			a := answerRead(t, kept[i].Answer)
			if got := a.Headline.Sentence; got != headline {
				t.Errorf("%s, %s: %q, want %q", partition, c, got, headline)
			}
			if got := placeOf(t, kept[i].Answer); got != place {
				t.Errorf("%s, %s: placed %s, want %s", partition, c, got, place)
			}
			if !says && (len(a.Beside) != 1 || a.Beside[0].Sentence != gateway+" can assume this role; who can make it act is not read.") {
				t.Errorf("%s, %s: beside the rings %+v", partition, c, a.Beside)
			}
			if said := strings.Contains(string(kept[i].Answer), "never carries") || strings.Contains(string(kept[i].Answer), "sends neither"); said != says {
				t.Errorf("%s, %s: the answer says what API Gateway never sends: %t, want %t", partition, c, said, says)
			}
			if got, want := unkeyed(remarkNow(kept[i].Answer, "aws:444455556666")), asPlacedAgain(roleUnkeyed(t, scanned[i].Answer)); !bytes.Equal(got, want) {
				t.Errorf("%s, %s: placed again otherwise than a scan places it\n got %s\nwant %s", partition, c, got, want)
			}
		}
	}
	for _, c := range conditions {
		if got := admits(handing(c, gateway), nil).Headline.Sentence; got != shut {
			t.Errorf("a policy read alone, %s: %q, want %q", c, got, shut)
		}
	}
}

// TestAProviderIsRecognisedByAPolicyReadInItsPartition: the trust of a role
// Identity Center made recognises the provider it names only where nobody
// else gets in by it, and whether API Gateway does turns on the partition as
// everywhere else: in the US government's the provider is not recognised, so
// a role that trusts it is not said to be the reader's own people's.
func TestAProviderIsRecognisedByAPolicyReadInItsPartition(t *testing.T) {
	signIn := `{"Effect":"Allow","Principal":{"Federated":"` + identityCenterProvider + `"},"Action":["sts:AssumeRoleWithSAML","sts:TagSession"],"Condition":{"StringEquals":{"SAML:aud":"https://signin.aws.amazon.com/saml"}}}`
	gateway := `{"Effect":"Allow","Principal":{"Service":"apigateway.amazonaws.com"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:SourceAccount":"` + bundleAccount + `"}}}`
	document := func(statements string) string { return `{"Version":"2012-10-17","Statement":[` + statements + `]}` }
	for partition, place := range map[string]string{"aws": "people", "aws-cn": "people", "aws-us-gov": "saml", "aws-iso": "saml"} {
		f := findingsOf(t, bundleOf(t, inPartition(partition, nil),
			testRole{"aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123456789abcdef", document(signIn + "," + gateway)},
			testRole{"break-glass", document(signIn)}), "")
		if got := placeOf(t, f.Roles[1].Answer); got != place+" saml-provider" {
			t.Errorf("%s: the role that trusts the provider alone is placed %q, want %q", partition, got, place+" saml-provider")
		}
	}
}

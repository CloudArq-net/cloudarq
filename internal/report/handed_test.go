package report

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/ring"
)

// handedServices are the services a role is handed to and whose table row
// says no more than that, each with the sentence of its own service's page
// that says so.
var handedServices = []struct{ service, quote, page string }{
	{"apigateway.amazonaws.com", "your policies must be updated to allow you to pass a role to API Gateway.", "https://docs.aws.amazon.com/apigateway/latest/developerguide/security_iam_troubleshoot.html"},
	{"batch.amazonaws.com", "your policies must be updated to allow you to pass a role to AWS Batch.", "https://docs.aws.amazon.com/batch/latest/userguide/security_iam_troubleshoot.html"},
	{"batchoperations.s3.amazonaws.com", "The same entity that creates the job must also have the iam:PassRole permission", "https://docs.aws.amazon.com/AmazonS3/latest/userguide/batch-ops-iam-role-policies.html"},
	{"events.amazonaws.com", "EventBridge requires this permission to pass an invocation role to EventBridge to invoke the target of a rule.", "https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-use-identity-based.html"},
	{"glue.amazonaws.com", "your policies must be updated to allow you to pass a role to AWS Glue.", "https://docs.aws.amazon.com/glue/latest/dg/security_iam_troubleshoot.html"},
	{"monitoring.rds.amazonaws.com", "The user that enables Enhanced Monitoring must be granted the PassRole permission.", "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_Monitoring.OS.Enabling.html"},
	{"s3.amazonaws.com", "your policies must be updated to allow you to pass a role to Amazon S3.", "https://docs.aws.amazon.com/AmazonS3/latest/userguide/security_iam_troubleshoot.html"},
	{"scheduler.amazonaws.com", "your policies must be updated to allow you to pass a role to EventBridge Scheduler.", "https://docs.aws.amazon.com/scheduler/latest/UserGuide/security_iam_troubleshoot.html"},
	{"states.amazonaws.com", "your policies must be updated to allow you to pass a role to Step Functions.", "https://docs.aws.amazon.com/step-functions/latest/dg/security_iam_troubleshoot.html"},
}

// handing is a policy of one statement letting services in, under a
// condition where one is given.
func handing(condition string, services ...string) []byte {
	names, _ := json.Marshal(services)
	s := `{"Sid":"A","Effect":"Allow","Principal":{"Service":` + string(names) + `},"Action":"sts:AssumeRole"`
	if condition != "" {
		s += `,"Condition":{` + condition + `}`
	}
	return policyOf(s + `}`)
}

// TestAServiceHandedItsRoleActsForTheAccount: a service whose own page
// says that a role is passed to it is let in for resources of the role's
// own account, because IAM lets only that account pass it. A condition of
// the trust holding it to the account is its ground where there is one.
// Read with no account, a condition naming one leaves it not known whom
// the service acts for. API Gateway's requests carry neither key, so a
// condition that needs one lets nobody in, the account read's own too.
// What every other condition does is
// TestWhoseResourcesAHandedServiceActsFor's.
func TestAServiceHandedItsRoleActsForTheAccount(t *testing.T) {
	const own, other = "123456789012", "111122223333"
	type want struct{ basis, ground string }
	passed, held, notKnown := want{"service-account-workload", "pass-rule"}, want{"service-account-workload", "trust-condition"}, want{"service-principal", "pass-rule"}
	accounts := func(operator string, a ...string) string {
		names, _ := json.Marshal(a)
		return `"` + operator + `":{"aws:SourceAccount":` + string(names) + `}`
	}
	for _, s := range handedServices {
		for _, c := range []struct {
			name, condition, read string
			want                  []want
		}{
			{"with no condition, read alone", "", "", []want{passed}},
			{"with no condition, in a scan", "", own, []want{passed}},
			{"held to the account read", accounts("StringEquals", own), own, []want{held}},
			{"held to the account read by its resource", `"ArnLike":{"aws:SourceArn":"arn:aws:states:eu-west-1:` + own + `:*"}`, own, []want{held}},
			{"held to an account, read alone", accounts("StringEquals", own), "", []want{notKnown}},
			{"held to two accounts at once", accounts("StringEquals", own) + `,` + accounts("StringLike", other), own, nil},
		} {
			var recognised []ring.Declaration
			if c.read != "" {
				recognised = Bundle{Account: c.read}.recognised()
			}
			if s.service == "apigateway.amazonaws.com" && strings.Contains(c.condition, `"aws:SourceA`) {
				c.want = nil
			}
			var got []want
			for _, p := range populationsOf(t, admitsWith(nil, handing(c.condition, s.service), nil, c.read, recognised)) {
				basis, _ := p["basis"].(string)
				ground, _ := groundOf(p)
				got = append(got, want{basis, ground})
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("%s %s: populations on %+v, want %+v", s.service, c.name, got, c.want)
			}
		}
	}
}

// handedLine is what the line of a service handed its role says after its
// name: that it acts for the account's own resources, and who can make it
// act, as far as AWS's pages say. Of four they say that somebody outside
// the account can set it going: a caller of a public API API Gateway's
// role, another account's event EventBridge's, an integration another
// account makes into the account's catalog AWS Glue's, and an object another
// account writes Amazon S3's. Of every other, that no other account can,
// which is said where the service's requests name the role's account: a
// statement may still hold S3 Batch Operations, whose requests AWS shows no
// such thing of, to the account's Organization, and the answer then says
// that the Organization can make it act.
func handedLine(service string) string {
	switch service {
	case "apigateway.amazonaws.com", "events.amazonaws.com", "glue.amazonaws.com", "s3.amazonaws.com":
		return service + " can assume this role, for this account's own resources. Who can make it act is not read, and it could be somebody outside this account."
	case "batchoperations.s3.amazonaws.com":
		return service + " can assume this role for resources in this account; who can make it act, in this account or outside it, is not read."
	}
	return service + " can assume this role, for this account's own resources. AWS gives other accounts no way to make it act directly. Who in this account can is not read."
}

// TestTheLineOfAHandedServiceSaysWhoIsNotRead: the line of a service
// handed its role names whom it acts for, and what is not read of who can
// make it act (handedLine). No
// sentence of the answer says that the account alone gets in. The line
// cites the service's own sentence on passing the role, and IAM's that
// confines passing to the account.
func TestTheLineOfAHandedServiceSaysWhoIsNotRead(t *testing.T) {
	const own = "123456789012"
	for _, s := range handedServices {
		for _, condition := range []string{"", `"StringEquals":{"aws:SourceAccount":"` + own + `"}`} {
			if s.service == "apigateway.amazonaws.com" && condition != "" {
				continue // nobody gets in: API Gateway sends no such key
			}
			answer, _ := answerPlaced(handing(condition, s.service), nil, own, "", Bundle{Account: own}.recognised(), "")
			line := answer.Beside[slices.IndexFunc(answer.Beside, func(r Row) bool { return r.Place == "service" })]
			if want := handedLine(s.service); line.Sentence != want || line.State != "unknown" {
				t.Errorf("%s under %q: the line is %s %q, want unknown %q", s.service, condition, line.State, line.Sentence, want)
			}
			if !slices.ContainsFunc(line.Citations, func(c Citation) bool {
				return c.Source == s.page && strings.Contains(c.Quote, s.quote)
			}) || !slices.ContainsFunc(line.Citations, func(c Citation) bool {
				return strings.HasPrefix(c.Quote, "You can only use the PassRole permission to pass an IAM role to a service that shares the same AWS account")
			}) {
				t.Errorf("%s under %q: the line cites %q, want its own page's sentence on passing the role and IAM's on the account", s.service, condition, line.Citations)
			}
			for _, said := range []string{line.Sentence, answer.Headline.Sentence, answer.Grants[0].Sentence, answer.Grants[0].Populations[0].Way.Fix.Sentence} {
				for _, word := range []string{"alone", "only", "locked"} {
					if slices.Contains(strings.FieldsFunc(strings.ToLower(said), func(r rune) bool { return r < 'a' || r > 'z' }), word) {
						t.Errorf("%s under %q: %q says %q of a door whose callers were not read", s.service, condition, said, word)
					}
				}
			}
		}
	}
}

// TestAServiceNotReadIsNotHandedItsRole: a service of which AWS writes
// that somebody outside the account gets the role's access, or chooses what
// runs with it, is no handed service: CodeBuild builds a stranger's pull
// request with it, and everyone in a chat channel acts through Chatbot's.
// Neither is one whose page was not read, a name in no table, another
// partition's suffix, or a region AWS does not have. Beside one of them a
// service handed its role is still its account's, and the line keeps the
// words true of both.
func TestAServiceNotReadIsNotHandedItsRole(t *testing.T) {
	const own = "123456789012"
	for _, service := range []string{"codebuild.amazonaws.com", "chatbot.amazonaws.com", "backup.amazonaws.com", "cloudtrail.amazonaws.com", "notaservice.amazonaws.com", "states.nowhere-9.amazonaws.com", "states.amazonaws.com.cn"} {
		answer, _ := answerPlaced(handing("", "states.amazonaws.com", service), nil, own, "", Bundle{Account: own}.recognised(), "")
		got := map[string]string{}
		for _, g := range answer.Grants {
			got[strings.TrimPrefix(g.Issuer, "aws:service:")] = g.Populations[0].Basis
		}
		if got["states.amazonaws.com"] != "service-account-workload" || got[service] != "service-principal" {
			t.Errorf("Step Functions beside %s: %v, want the first the account's and the second a service like any other", service, got)
		}
		if line := answer.Beside[len(answer.Beside)-1]; line.Sentence != "2 cloud services can assume this role; who can make them act is not read." {
			t.Errorf("Step Functions beside %s: the line reads %q", service, line.Sentence)
		}
	}
}

// TestARoleOnAWSsPathIsNotHandedToItsService: a role on the path IAM keeps
// for the roles AWS makes was passed to nobody, so no rule on passing
// places its service, whatever its trust admits: EC2's and Step
// Functions' are services like any other there, and so are both beside one
// another. The same trust on a path of the account's own is handed its
// role. An answer kept of such a role is placed again as the scan placed it.
func TestARoleOnAWSsPathIsNotHandedToItsService(t *testing.T) {
	for _, c := range []struct {
		name, role string
		trust      []byte
		want       string
	}{
		{"EC2 on AWS's path", "aws-service-role/ec2.amazonaws.com/Own", handing("", "ec2.amazonaws.com"), "service-principal"},
		{"Step Functions on AWS's path", "aws-service-role/states.amazonaws.com/Own", handing("", "states.amazonaws.com"), "service-principal"},
		{"two services on AWS's path", "aws-service-role/ec2.amazonaws.com/Own", handing("", "ec2.amazonaws.com", "states.amazonaws.com"), "service-principal"},
		{"EC2 on a path of the account's own", "service-role/instances", handing("", "ec2.amazonaws.com"), "service-account-workload"},
		{"Step Functions on no path", "machines", handing("", "states.amazonaws.com"), "service-account-workload"},
	} {
		kept := findingsOf(t, bundleOf(t, nil, testRole{c.role, string(c.trust)}), "").Roles[0].Answer
		for _, answer := range [][]byte{kept, remarkNow(kept, ""), remarkNow(kept, "github:acme")} {
			if _, declined := declinedOf(answer); declined {
				t.Errorf("%s: the answer this build wrote is declined:\n%s", c.name, answer)
				continue
			}
			for _, p := range populationsOf(t, answer) {
				if p["basis"] != c.want {
					t.Errorf("%s: a service is placed on %v, want %s", c.name, p["basis"], c.want)
				}
			}
		}
	}
}

// TestAServiceHandedItsRoleHidesNobodyBesideIt: each service of a trust
// policy is placed by its own row, and what stands beside a service handed
// its role keeps its own answer: a service of which nothing of the kind was
// read, whether or not a condition holds it to the account read, another
// company's account, every service, and a Deny. A service named by Region
// is not read as the one without it, so a Deny of one name takes nothing
// from another.
func TestAServiceHandedItsRoleHidesNobodyBesideIt(t *testing.T) {
	const own, other = bundleAccount, "111122223333"
	const states, handedIt, notRead = "aws:service:states.amazonaws.com", "service service-account-workload", "service service-principal"
	deny := func(service string) string {
		return `{"Effect":"Deny","Principal":{"Service":"` + service + `"},"Action":"sts:AssumeRole"}`
	}
	allow := func(principal string) string {
		return `{"Effect":"Allow","Principal":` + principal + `,"Action":"sts:AssumeRole"}`
	}
	for _, c := range []struct {
		name   string
		policy []byte
		want   []string
	}{
		{"Lambda in the same statement", handing("", "lambda.amazonaws.com", "states.amazonaws.com"),
			[]string{"aws:service:lambda.amazonaws.com " + handedIt, states + " " + handedIt}},
		{"Chatbot beside EC2", handing("", "ec2.amazonaws.com", "chatbot.amazonaws.com"),
			[]string{"aws:service:chatbot.amazonaws.com " + notRead, "aws:service:ec2.amazonaws.com " + handedIt}},
		{"Chatbot held to the account read", handing(`"StringEquals":{"aws:SourceAccount":"`+own+`"}`, "chatbot.amazonaws.com"),
			[]string{"aws:service:chatbot.amazonaws.com " + notRead}},
		{"another company's account beside it", policyOf(allow(`{"Service":"states.amazonaws.com"}`), allow(`{"AWS":"arn:aws:iam::`+other+`:root"}`)),
			[]string{states + " " + handedIt, "aws:sts outsider pinned"}},
		{"every service", policyOf(allow(`{"Service":"*"}`)), []string{" anyone principal-not-modelled"}},
		{"every service beside it", policyOf(allow(`{"Service":"states.amazonaws.com"}`), allow(`{"Service":"*"}`)),
			[]string{" anyone principal-not-modelled", states + " " + handedIt}},
		{"refused by a Deny", policyOf(allow(`{"Service":"states.amazonaws.com"}`), deny("states.amazonaws.com")), nil},
		{"named in two Regions", handing("", "states.eu-west-1.amazonaws.com", "states.us-east-1.amazonaws.com"),
			[]string{"aws:service:states.eu-west-1.amazonaws.com " + notRead, "aws:service:states.us-east-1.amazonaws.com " + notRead}},
		{"named in two Regions and refused in one", policyOf(allow(`{"Service":["states.eu-west-1.amazonaws.com","states.us-east-1.amazonaws.com"]}`), deny("states.us-east-1.amazonaws.com")),
			[]string{"aws:service:states.eu-west-1.amazonaws.com " + notRead}},
		{"refused by the name of one Region", policyOf(allow(`{"Service":"states.amazonaws.com"}`), deny("states.us-east-1.amazonaws.com")),
			[]string{states + " " + handedIt}},
	} {
		var answer Answer
		if err := json.Unmarshal(findingsOf(t, bundleOf(t, nil, testRole{"machines", string(c.policy)}), "").Roles[0].Answer, &answer); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, g := range answer.Grants {
			for _, p := range g.Populations {
				got = append(got, g.Issuer+" "+string(p.Place)+" "+p.Basis)
			}
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: placed %q, want %q", c.name, got, c.want)
		}
	}
}

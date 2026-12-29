package report

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/ring"
)

// ecsPassed are the sentences of AWS's the line of ECS tasks rests on where
// the statement letting them in writes no condition: ECS's own on the task
// role, IAM's on what aws:SourceAccount holds, the three on the role being
// passed to ECS, ECS's and IAM's that only a principal allowed to pass it
// can, and IAM's that confines a passed role to its own account last, and
// then ECS's on the task execution role, its other use.
var ecsPassed = []Citation{
	{Quote: "The IAM task role must have a trust policy that specifies the ecs-tasks.amazonaws.com service.", Source: "https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html"},
	{Quote: "The permissions granted in the IAM role are vended to containers running in the task.", Source: "https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html"},
	{Quote: "Replace the Region identifier and specify the AWS account number that you use when launching tasks.", Source: "https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html"},
	{Quote: "When creating your task IAM role, we recommend that you use the aws:SourceAccount or aws:SourceArn condition keys in the trust relationship policy associated with the role to scope the permissions further to prevent the confused deputy security issue.", Source: "https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html"},
	{Quote: "This key is included in the request context only when the call to your resource is being made directly by an AWS service principal on behalf of a resource for which the configuration triggered the service-to-service request.", Source: "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html"},
	{Quote: "The calling service passes the account ID of the original resource to the called service.", Source: "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html"},
	{Quote: "If you receive an error that you're not authorized to perform the iam:PassRole action, your policies must be updated to allow you to pass a role to Amazon ECS.", Source: "https://docs.aws.amazon.com/AmazonECS/latest/developerguide/security_iam_troubleshoot.html"},
	{Quote: "To pass a role (and its permissions) to an AWS service, a user must have permissions to pass the role to the service.", Source: "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html"},
	{Quote: "You can only use the PassRole permission to pass an IAM role to a service that shares the same AWS account.", Source: "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html"},
	{Quote: "The task execution role grants the Amazon ECS container and Fargate agents permission to make AWS API calls on your behalf.", Source: "https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task_execution_IAM_role.html"},
	{Quote: "These permissions are made available to the agent running on your instance by Amazon ECS periodically sending it the role's temporary credentials, but they aren't directly accessible by the containers in the task.", Source: "https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task_execution_IAM_role.html"},
}

// ecsPassedSentence is the line of ECS tasks let in by a statement that
// writes no condition.
const ecsPassedSentence = "ecs-tasks.amazonaws.com can assume this role for tasks in this account, among other uses. AWS's rule lets only this account pass the role to ECS, and this trust sets no condition of its own to back it. Who can start or trigger such a task, and on whose hosts it runs, is not read."

// populationsOf reads every population of an answer as a consumer reads
// it, member by member, so that a member the answer leaves out is told
// from one it writes empty.
func populationsOf(t *testing.T, answer []byte) []map[string]any {
	t.Helper()
	var a struct {
		Error  string `json:"error"`
		Grants []struct {
			Populations []map[string]any `json:"populations"`
		} `json:"grants"`
	}
	if err := json.Unmarshal(answer, &a); err != nil {
		t.Fatalf("the answer is not JSON: %v", err)
	}
	if a.Error != "" {
		t.Fatalf("the answer is an error: %s", a.Error)
	}
	var out []map[string]any
	for _, g := range a.Grants {
		out = append(out, g.Populations...)
	}
	return out
}

// groundOf is a population's ground as the answer writes it, and false
// where the answer leaves it out.
func groundOf(p map[string]any) (string, bool) {
	g, ok := p["ground"]
	if !ok {
		return "", false
	}
	s, _ := g.(string)
	return s, true
}

// besideDeny is a policy of the statement given and a Deny on principal
// through action under the conditions given.
func besideDeny(statement, principal, action, conditions string) []byte {
	return policyOf(statement, `{"Sid":"D","Effect":"Deny","Principal":`+principal+`,"Action":`+action+`,"Condition":{`+conditions+`}}`)
}

// TestAServiceKeepsWhatBindsItToTheAccount: what binds a service to the
// role's own account is one rule, whatever the service. Where the trust
// binds it to the account read by a condition of its own, the ground is
// trust-condition: the statement's own conditions on aws:SourceAccount and
// aws:SourceArn hold every request to the account, or a Deny that names
// the service, or "*" itself, through sts:AssumeRole refuses every request
// they do not spare, sparing that account alone. Otherwise a service whose
// row records that its role is passed to it, Lambda, EC2 and ECS tasks, is
// bound by IAM's rule that a role can be passed only to a service of its
// own account, whatever its statement writes: pass-rule. Otherwise nothing
// read binds it and the population has no ground: Config and Bedrock with
// no condition, a service the tables do not list, one in another
// partition's suffix, ECS's own principal, the face of "*", and every
// service read alone with no account. A service resting on passing acts
// for the account's own resources, on whichever ground: Lambda's
// functions, EC2's instances and ECS tasks are placed alike; held to
// another account by its statement it admits nobody
// (TestAServicePassedItsRoleAndHeldToAnotherAccountAdmitsNobody), and read
// alone under a condition naming an account, which may not be the role's
// own, it is a service like any other, resting on passing still. A Deny moves
// no other service's basis. A Deny that spares another account too, refuses on
// another key as well, needs the key present, acts through sts:TagSession alone,
// names another service, or names {"AWS":"*"}, which no page read says reaches
// a service principal, binds nothing, and nor does any Deny read alone.
func TestAServiceKeepsWhatBindsItToTheAccount(t *testing.T) {
	const own, other = "111122223333", "444455556666"
	trustOf := func(service, condition string) []byte {
		s := `{"Sid":"A","Effect":"Allow","Principal":{"Service":"` + service + `"},"Action":"sts:AssumeRole"`
		if condition != "" {
			s += `,"Condition":{` + condition + `}`
		}
		return policyOf(s + `}`)
	}
	account := func(a string) string { return `"StringEquals":{"aws:SourceAccount":"` + a + `"}` }
	type want struct{ basis, ground string }
	// ECS tasks are given their role by passing it, as Lambda's functions
	// are, so they act for the account's own tasks on
	// whatever ground binds them
	passed, held, none := want{"service-account-workload", "pass-rule"}, want{"service-account-workload", "trust-condition"}, want{"service-principal", ""}
	workload, bound := passed, want{"service-principal", "trust-condition"}
	const ecs = `{"Sid":"A","Effect":"Allow","Principal":{"Service":"ecs-tasks.amazonaws.com"},"Action":"sts:AssumeRole"}`
	const assume = `"sts:AssumeRole"`
	spares := func(a string) string { return `"StringNotEquals":{"aws:SourceAccount":"` + a + `"}` }
	for _, c := range []struct {
		name string
		doc  []byte
		read string
		want []want
	}{
		{"Lambda", trustOf("lambda.amazonaws.com", ""), "", []want{workload}},
		{"Lambda held to another account", trustOf("lambda.amazonaws.com", account(other)), own, nil},
		{"Lambda held to the account, read alone", trustOf("lambda.amazonaws.com", account(own)), "", []want{{"service-principal", "pass-rule"}}},
		{"Lambda held to the account read", trustOf("lambda.amazonaws.com", account(own)), own, []want{{"service-account-workload", "trust-condition"}}},
		// AWS makes a role of its own with the trust of one passed to EC2,
		// and here nobody said on whose path this one is
		{"EC2, its role's path not read", trustOf("ec2.amazonaws.com", ""), own, []want{none}},
		{"Step Functions, handed its role", trustOf("states.amazonaws.com", ""), own, []want{passed}},
		{"ECS tasks with no condition, read alone", trustOf("ecs-tasks.amazonaws.com", ""), "", []want{passed}},
		{"ECS tasks with no condition, in a scan", trustOf("ecs-tasks.amazonaws.com", ""), own, []want{passed}},
		{"ECS tasks written in capitals", trustOf("ECS-Tasks.amazonaws.com", ""), own, []want{passed}},
		{"ECS tasks under an empty condition", policyOf(`{"Sid":"A","Effect":"Allow","Principal":{"Service":"ecs-tasks.amazonaws.com"},"Action":"sts:AssumeRole","Condition":{}}`), own, []want{passed}},
		{"ECS tasks held to the account read", trustOf("ecs-tasks.amazonaws.com", account(own)), own, []want{held}},
		{"Config held to the account read", trustOf("config.amazonaws.com", account(own)), own, []want{held}},
		{"ECS tasks held to another account", trustOf("ecs-tasks.amazonaws.com", account(other)), own, nil},
		{"ECS tasks held to the account, read alone", trustOf("ecs-tasks.amazonaws.com", account(own)), "", []want{{"service-principal", "pass-rule"}}},
		{"ECS tasks held by IfExists alone", trustOf("ecs-tasks.amazonaws.com", `"StringEqualsIfExists":{"aws:SourceAccount":"`+own+`"}`), own, []want{passed}},
		{"ECS tasks under a condition on another key", trustOf("ecs-tasks.amazonaws.com", `"StringEquals":{"aws:SourceOrgID":"o-a1b2c3d4e5"}`), own, []want{passed}},
		{"ECS tasks under a condition the parser cannot read", trustOf("ecs-tasks.amazonaws.com", `"StringEquals":"`+own+`"`), own, []want{passed}},
		{"Config with no condition", trustOf("config.amazonaws.com", ""), own, []want{none}},
		{"Config held to another account", trustOf("config.amazonaws.com", account(other)), own, []want{none}},
		{"Bedrock with no condition", trustOf("bedrock.amazonaws.com", ""), own, []want{none}},
		{"a service the tables do not list", trustOf("sns.amazonaws.com", ""), own, []want{none}},
		{"a service the tables do not list, held to the account read", trustOf("sns.amazonaws.com", account(own)), own, []want{bound}},
		{"a service the tables do not list, held to the account, read alone", trustOf("sns.amazonaws.com", account(own)), "", []want{none}},
		{"ECS tasks in another partition's suffix", trustOf("ecs-tasks.amazonaws.com.cn", ""), own, []want{none}},
		{"ECS's own principal", trustOf("ecs.amazonaws.com", ""), own, []want{none}},
		// a Deny that refuses every request beyond the account read binds
		// the service by its condition, whatever the service, and moves no
		// basis: ECS tasks act for the account's own tasks by passing
		// already
		{"ECS tasks beside a Deny on * sparing the account read alone", besideDeny(ecs, `"*"`, assume, spares(own)), own, []want{held}},
		{"ECS tasks beside a Deny naming them, sparing the account read alone", besideDeny(ecs, `{"Service":"ecs-tasks.amazonaws.com"}`, assume, spares(own)), own, []want{held}},
		{"ECS tasks beside a Deny sparing the account read by IfExists", besideDeny(ecs, `"*"`, assume, `"StringNotEqualsIfExists":{"aws:SourceAccount":"`+own+`"}`), own, []want{held}},
		{"ECS tasks beside a Deny sparing the account read by the source ARN", besideDeny(ecs, `"*"`, assume, `"ArnNotLike":{"aws:SourceArn":"arn:aws:ecs:*:`+own+`:*"}`), own, []want{held}},
		{"ECS tasks beside a Deny through every action", besideDeny(ecs, `"*"`, `"*"`, spares(own)), own, []want{held}},
		{"Config beside a Deny on * sparing the account read alone", besideDeny(`{"Sid":"A","Effect":"Allow","Principal":{"Service":"config.amazonaws.com"},"Action":"sts:AssumeRole"}`, `"*"`, assume, spares(own)), own, []want{bound}},
		{"Lambda beside a Deny on * sparing the account read alone", besideDeny(`{"Sid":"A","Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}`, `"*"`, assume, spares(own)), own, []want{{"service-account-workload", "trust-condition"}}},
		{"a service the tables do not list beside a Deny on * sparing the account read alone", besideDeny(`{"Sid":"A","Effect":"Allow","Principal":{"Service":"sns.amazonaws.com"},"Action":"sts:AssumeRole"}`, `"*"`, assume, spares(own)), own, []want{bound}},
		{"ECS tasks beside a Deny sparing another account", besideDeny(ecs, `"*"`, assume, spares(other)), own, []want{passed}},
		{"ECS tasks beside a Deny sparing the account read and another", besideDeny(ecs, `"*"`, assume, `"StringNotEquals":{"aws:SourceAccount":["`+own+`","`+other+`"]}`), own, []want{passed}},
		{"ECS tasks beside a Deny refusing on another key too", besideDeny(ecs, `"*"`, assume, spares(own)+`,"StringEquals":{"aws:PrincipalTag/team":"a"}`), own, []want{passed}},
		{"ECS tasks beside a Deny needing the key present", besideDeny(ecs, `"*"`, assume, spares(own)+`,"Null":{"aws:SourceAccount":"false"}`), own, []want{passed}},
		{"ECS tasks beside a Deny through sts:TagSession alone", besideDeny(ecs, `{"Service":"ecs-tasks.amazonaws.com"}`, `"sts:TagSession"`, spares(own)), own, []want{passed}},
		{"ECS tasks beside a Deny on {\"AWS\":\"*\"}", besideDeny(ecs, `{"AWS":"*"}`, assume, spares(own)), own, []want{passed}},
		{"ECS tasks beside a Deny naming another service", besideDeny(ecs, `{"Service":"lambda.amazonaws.com"}`, assume, spares(own)), own, []want{passed}},
		{"ECS tasks beside a Deny sparing the account, read alone", besideDeny(ecs, `"*"`, assume, spares(own)), "", []want{passed}},
		// each grant is bound by its own statement, whatever the others
		// write
		{"ECS tasks beside a service the tables do not list", policyOf(`{"Sid":"A","Effect":"Allow","Principal":{"Service":["ecs-tasks.amazonaws.com","sns.amazonaws.com"]},"Action":"sts:AssumeRole"}`), own, []want{passed, none}},
		{"ECS tasks with no condition beside ECS tasks held", policyOf(`{"Sid":"A","Effect":"Allow","Principal":{"Service":"ecs-tasks.amazonaws.com"},"Action":"sts:AssumeRole"}`, `{"Sid":"B","Effect":"Allow","Principal":{"Service":"ecs-tasks.amazonaws.com"},"Action":"sts:AssumeRole","Condition":{`+account(own)+`}}`), own, []want{passed, held}},
	} {
		var recognised []ring.Declaration
		if c.read != "" {
			recognised = Bundle{Account: c.read}.recognised()
		}
		var got []want
		for _, p := range populationsOf(t, admitsWith(nil, c.doc, nil, c.read, recognised)) {
			basis, _ := p["basis"].(string)
			ground, written := groundOf(p)
			if written && ground == "" {
				ground = "(written empty)"
			}
			got = append(got, want{basis, ground})
		}
		slices.SortFunc(got, func(a, b want) int { return strings.Compare(a.ground+a.basis, b.ground+b.basis) })
		expected := slices.Clone(c.want)
		slices.SortFunc(expected, func(a, b want) int { return strings.Compare(a.ground+a.basis, b.ground+b.basis) })
		if !slices.Equal(got, expected) {
			t.Errorf("%s: populations on %+v, want %+v", c.name, got, expected)
		}
	}
	// the face of "*" admits every service and the account's SAML
	// providers, and none of them is bound by anything read
	for _, p := range populationsOf(t, admitsWith(nil, policyOf(`{"Sid":"A","Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"}`), nil, own, Bundle{Account: own}.recognised())) {
		if ground, written := groundOf(p); written {
			t.Errorf("the face of *: a population on %v has ground %q", p["basis"], ground)
		}
	}
}

// TestTheLineOfECSTasksWithNoConditionSaysItRestsOnPassing: ECS tasks let
// in by a statement that writes no condition, where no Deny that may reach
// them writes one either, can assume the role for the account's own
// tasks, among other uses, because AWS lets only the role's own account
// pass it to ECS; the line says so, that the trust sets no condition of
// its own to back it, and what is not read, read alone or in a scan, and
// cites what it rests on: among them, that only a principal allowed to
// pass the role can. Wherever the trust's own condition does not hold
// them, the fix says what Lambda's says, that they act for the account's
// tasks given the role by whoever may pass it, since IAM's rule on passing
// places them so where the statement does not shut them out; where it
// holds them, the fix and the how line say the condition does. The words
// are decided apart from the ground: ECS tasks under a condition of their
// statement's, or beside a Deny on them
// or on "*" that writes one and does not bind them, rest on passing and
// keep the words true of every service, since the trust does write a
// condition; so does a second statement holding ECS by its condition
// beside one writing none. Beside a Deny that binds them to the account
// read, the line is the one of ECS tasks held by a condition, citing what
// that rests on. A Deny that cannot reach them, through sts:TagSession
// alone, changes nothing.
func TestTheLineOfECSTasksWithNoConditionSaysItRestsOnPassing(t *testing.T) {
	const own = "111122223333"
	const fix = "ecs-tasks.amazonaws.com acts for this account's tasks given this role, which whoever may pass it (iam:PassRole) chooses, and for the other uses AWS documents; the engine reads neither and proves no change to this policy that narrows it."
	const heldFixSentence = "ecs-tasks.amazonaws.com acts for this account's tasks by this statement, as its condition on aws:SourceAccount or aws:SourceArn holds it, and for the other uses AWS documents; the engine reads neither which ones nor who can make them act, and proves no change to this policy that narrows it."
	const heldHowWords = "is read as holding it to this account's own resources"
	const anyService = "ecs-tasks.amazonaws.com can assume this role; who can make it act is not read."
	bare := `{"Sid":"A","Effect":"Allow","Principal":{"Service":"ecs-tasks.amazonaws.com"},"Action":"sts:AssumeRole"}`
	heldBy := `{"Sid":"B","Effect":"Allow","Principal":{"Service":"ecs-tasks.amazonaws.com"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:SourceAccount":"` + own + `"}}}`
	orgOnly := `{"Sid":"A","Effect":"Allow","Principal":{"Service":"ecs-tasks.amazonaws.com"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:SourceOrgID":"o-a1b2c3d4e5"}}}`
	spares := `"StringNotEquals":{"aws:SourceAccount":"` + own + `"}`
	const ecsHeldSentence = "ecs-tasks.amazonaws.com can assume this role for tasks in this account, among other uses; who can make it act is not read."
	// held by a condition, the line cites the row's own sentences and its
	// other use, and none on passing
	ecsHeld := slices.Concat(ecsPassed[:6], ecsPassed[9:])
	for _, c := range []struct {
		name     string
		doc      []byte
		read     string
		sentence string
		cited    []Citation
		// heldGrant is the number of the grant its statement's condition
		// holds to the account read, 0 for none
		heldGrant int
	}{
		{"read alone", policyOf(bare), "", ecsPassedSentence, ecsPassed, 0},
		{"in a scan", policyOf(bare), own, ecsPassedSentence, ecsPassed, 0},
		{"twice, in two statements writing none", policyOf(bare, strings.Replace(bare, `"Sid":"A"`, `"Sid":"B"`, 1)), own, ecsPassedSentence, ecsPassed, 0},
		{"under a condition on another key", policyOf(orgOnly), own, anyService, nil, 0},
		{"beside a statement holding it by its condition", policyOf(bare, heldBy), own, anyService, nil, 2},
		{"beside a Deny on * sparing the account read alone", besideDeny(bare, `"*"`, `"sts:AssumeRole"`, spares), own, ecsHeldSentence, ecsHeld, 0},
		{"beside a Deny naming it, sparing the account read alone", besideDeny(bare, `{"Service":"ecs-tasks.amazonaws.com"}`, `"sts:AssumeRole"`, spares), own, ecsHeldSentence, ecsHeld, 0},
		{"beside a Deny on * sparing the account, read alone", besideDeny(bare, `"*"`, `"sts:AssumeRole"`, spares), "", anyService, nil, 0},
		{"beside a Deny on * sparing another account", besideDeny(bare, `"*"`, `"sts:AssumeRole"`, strings.Replace(spares, own, "444455556666", 1)), own, anyService, nil, 0},
		{"beside a Deny on {\"AWS\":\"*\"} sparing the account read", besideDeny(bare, `{"AWS":"*"}`, `"sts:AssumeRole"`, spares), own, anyService, nil, 0},
		{"beside a Deny on * refusing on another key", besideDeny(bare, `"*"`, `"sts:AssumeRole"`, `"StringNotEquals":{"aws:PrincipalTag/team":"a"}`), own, anyService, nil, 0},
		{"beside a Deny that cannot reach it", besideDeny(bare, `{"Service":"ecs-tasks.amazonaws.com"}`, `"sts:TagSession"`, spares), own, ecsPassedSentence, ecsPassed, 0},
	} {
		var recognised []ring.Declaration
		if c.read != "" {
			recognised = Bundle{Account: c.read}.recognised()
		}
		answer := admitsWith(nil, c.doc, nil, c.read, recognised)
		a := ringsOf(t, answer)
		i := slices.IndexFunc(a.Beside, func(r Row) bool { return r.Place == "service" })
		if i < 0 {
			t.Errorf("%s: no line of cloud services", c.name)
			continue
		}
		line := a.Beside[i]
		if line.Sentence != c.sentence || line.State != "unknown" || !slices.Equal(line.Citations, c.cited) {
			t.Errorf("%s: the line is %s %q citing %q\nwant unknown %q citing %q", c.name, line.State, line.Sentence, line.Citations, c.sentence, c.cited)
		}
		if c.cited != nil && line.CitationsHeading != "Cloud services rests on the engine's reading of what AWS writes:" {
			t.Errorf("%s: the line cites under %q", c.name, line.CitationsHeading)
		}
		// every grant acts for the account's own tasks: one its statement's
		// condition holds says so, and every other rests on passing, as
		// Lambda's does, whatever the line says
		for _, g := range a.Grants {
			if g.Effect != "Allow" {
				continue
			}
			want, how := fix, false
			if g.Number == c.heldGrant {
				want, how = heldFixSentence, true
			}
			for _, p := range g.Populations {
				if p.Basis != "service-account-workload" || p.Way == nil || p.Way.Fix == nil || p.Way.Fix.Sentence != want || p.Way.How == nil || strings.Contains(p.Way.How.Sentence, heldHowWords) != how {
					t.Errorf("%s: grant %d on %s, way %+v\nwant the fix %q, held in its how line %v", c.name, g.Number, p.Basis, p.Way, want, how)
				}
			}
		}
		if a.Rings[0].State != "unknown" {
			t.Errorf("%s: beside the line of cloud services the ring of anyone is %s", c.name, a.Rings[0].State)
		}
	}
}

// TestAServicePassedItsRoleAndHeldToAnotherAccountAdmitsNobody: IAM lets
// only the role's own account pass it to Lambda or ECS ("You can only
// use the PassRole permission to pass an IAM role to a service that shares
// the same AWS account."), so the service assumes it for a resource of
// that account alone, which it sends as aws:SourceAccount ("The calling
// service passes the account ID of the original resource to the called
// service."; ECS's page tells the trust to "specify the AWS account number
// that you use when launching tasks"). A statement whose conditions on
// aws:SourceAccount and aws:SourceArn name only other accounts is
// satisfied by no request, and its grant admits nobody: its sentence names
// what each condition names and the rule, every note on either key says
// so, and no line of cloud services holds it, as for conditions that share
// no account. A re-mark places it with nobody again, and an answer whose
// condition kept was edited to name the account read is declined. Read
// alone, with no account, the account named may be the role's own, so the
// grant is placed, and not as acting for the account's own resources: its
// basis is service-principal, on ground pass-rule still, its fix says
// whether the condition holds the service to the account's own resources
// is not proven, and the line keeps the words true of every service,
// citing nothing.
func TestAServicePassedItsRoleAndHeldToAnotherAccountAdmitsNobody(t *testing.T) {
	const own, other = "123456789012", "111122223333"
	const shutOut = "; even so, the statement's conditions on aws:SourceAccount and aws:SourceArn name only accounts other than this one, and only this account can pass the role to the service, so no request satisfies the statement"
	trust := func(service, conditions string) []byte {
		return policyOf(`{"Sid":"A","Effect":"Allow","Principal":{"Service":"` + service + `"},"Action":"sts:AssumeRole","Condition":{` + conditions + `}}`)
	}
	both := `"ArnLike":{"aws:SourceArn":"arn:aws:ecs:us-west-2:` + other + `:*"},"StringEquals":{"aws:SourceAccount":"` + other + `"}`
	one := `"StringEquals":{"aws:SourceAccount":"` + other + `"}`
	for _, c := range []struct {
		service, conditions, sentence string
	}{
		{"ecs-tasks.amazonaws.com", both, "This statement admits nobody through ecs-tasks.amazonaws.com: aws:SourceArn names " + other + " and aws:SourceAccount names " + other + ", and only this account, " + own + ", can pass the role to the service, so a request comes from a resource of this account alone."},
		{"ecs-tasks.amazonaws.com", one, "This statement admits nobody through ecs-tasks.amazonaws.com: aws:SourceAccount names " + other + ", and only this account, " + own + ", can pass the role to the service, so a request comes from a resource of this account alone."},
		{"lambda.amazonaws.com", one, "This statement admits nobody through lambda.amazonaws.com: aws:SourceAccount names " + other + ", and only this account, " + own + ", can pass the role to the service, so a request comes from a resource of this account alone."},
		{"lambda.amazonaws.com", `"StringEquals":{"aws:SourceAccount":["` + other + `","444455556666"]}`, "This statement admits nobody through lambda.amazonaws.com: aws:SourceAccount names " + other + " or 444455556666, and only this account, " + own + ", can pass the role to the service, so a request comes from a resource of this account alone."},
	} {
		name := c.service + " under " + c.conditions
		kept := admitsWith(nil, trust(c.service, c.conditions), nil, own, Bundle{Account: own}.recognised())
		var a Answer
		if err := json.Unmarshal(kept, &a); err != nil || len(a.Grants) != 1 {
			t.Fatalf("%s: the answer is not one grant: %v\n%s", name, err, kept)
		}
		g := a.Grants[0]
		if !slices.Equal(g.Placement, []string{"nobody"}) || g.Populations != nil || g.Sentence != c.sentence {
			t.Errorf("%s: placed %v, %+v, saying %q\nwant nobody saying %q", name, g.Placement, g.Populations, g.Sentence, c.sentence)
		}
		ended := 0
		for _, n := range g.Notes {
			if n.Claim != "aws:sourceaccount" && n.Claim != "aws:sourcearn" {
				continue
			}
			if ended++; !strings.HasSuffix(n.Message, shutOut) {
				t.Errorf("%s: note %d reads %q, want it to end %q", name, n.Number, n.Message, shutOut)
			}
		}
		if ended == 0 {
			t.Errorf("%s: no note on either key", name)
		}
		if slices.ContainsFunc(ringsOf(t, kept).Beside, func(r Row) bool { return r.Place == "service" }) {
			t.Errorf("%s: a line of cloud services holds a grant that admits nobody", name)
		}
		again := remarkNow(kept, "")
		if d, declined := declinedOf(again); declined {
			t.Errorf("%s: the answer this build wrote is declined: %+v", name, d)
		} else if gs := ringsOf(t, again).Grants; len(gs) != 1 || !slices.Equal(gs[0].Placement, []string{"nobody"}) {
			t.Errorf("%s: re-marked as %+v, want nobody", name, gs)
		}
		edited := bytes.ReplaceAll(kept, []byte(`aws:sourceaccount [\"`+other+`\"`), []byte(`aws:sourceaccount [\"`+own+`\"`))
		if bytes.Equal(edited, kept) {
			t.Errorf("%s: the condition kept was not edited", name)
		} else if d, ok := declinedOf(remarkNow(edited, "")); !ok || d.Declined != "answer" {
			t.Errorf("%s: kept holding it to the account read, the answer is not declined", name)
		}
		alone := ringsOf(t, Admits(trust(c.service, c.conditions)))
		fix := "No account was read with this policy, so whether the statement's condition on aws:SourceAccount or aws:SourceArn holds " + c.service + " to this account's own resources is not proven."
		if len(alone.Grants) != 1 || len(alone.Grants[0].Populations) != 1 {
			t.Errorf("%s, read alone: grants %+v, want one population", name, alone.Grants)
			continue
		}
		p := alone.Grants[0].Populations[0]
		if p.Basis != "service-principal" || p.Ground != "pass-rule" || p.Way == nil || p.Way.Fix == nil || p.Way.Fix.Sentence != fix {
			t.Errorf("%s, read alone: on %s, ground %q, way %+v\nwant service-principal on pass-rule, fixed %q", name, p.Basis, p.Ground, p.Way, fix)
		}
		i := slices.IndexFunc(alone.Beside, func(r Row) bool { return r.Place == "service" })
		if want := c.service + " can assume this role; who can make it act is not read."; i < 0 || alone.Beside[i].Sentence != want || alone.Beside[i].Citations != nil {
			t.Errorf("%s, read alone: the line is %+v, want %q citing nothing", name, alone.Beside, want)
		}
	}
}

// TestAServicePassedItsRoleAndRefusingTheAccountWhereItIsSentAdmitsNobody:
// Lambda, EC2 and ECS tasks assume a role passed to them for a resource of
// the role's own account alone, and a request that carries
// aws:SourceAccount carries that resource's account. A statement that
// needs the key present, by Null "false" or a comparison without IfExists,
// and refuses the account read in it, by StringNotEquals,
// StringNotEqualsIgnoreCase or StringNotLike, with IfExists or without, is
// satisfied by no request, and its grant admits nobody: its sentence says
// what the conditions need and the rule, every note on either key says
// so, and no line of cloud services holds it. A re-mark places it with
// nobody again, and an answer whose condition kept was edited to refuse
// another account is declined. Read alone, with no account, the account
// refused may be another, and the grant is placed as before. A negated
// condition holds where its key is absent ("If the policy condition
// requires that the key is not matched, such as StringNotLike or
// ArnNotLike, and the right key is not present, the condition is true."),
// and no sentence read says these services send the key, so beside nothing
// needing it, refusing another account, needing the other key, refusing an
// ARN, which carries the account only "When the source's ARN includes the
// account ID", or refusing a pattern, the grant is placed as before, in a
// scan or re-marked; so it is beside a comparison naming the account that
// needs nothing of whether the key is present, under ForAllValues, which
// holds where the key is absent, or under IfExists, and beside an ARN of
// the account needed on aws:SourceArn alone; and so is Config's, which no
// row records the role as passed to.
func TestAServicePassedItsRoleAndRefusingTheAccountWhereItIsSentAdmitsNobody(t *testing.T) {
	const own, other = "123456789012", "111122223333"
	const refusedNote = "; even so, the statement's conditions need aws:SourceAccount present in the request and naming an account other than this one, and only this account can pass the role to the service, so no request satisfies the statement"
	trust := func(service, conditions string) []byte {
		return policyOf(`{"Sid":"A","Effect":"Allow","Principal":{"Service":"` + service + `"},"Action":"sts:AssumeRole","Condition":{` + conditions + `}}`)
	}
	inScan := func(doc []byte) []byte { return admitsWith(nil, doc, nil, own, Bundle{Account: own}.recognised()) }
	const present = `"Null":{"aws:SourceAccount":"false"},`
	sentence := func(service string) string {
		return "This statement admits nobody through " + service + ": its conditions need aws:SourceAccount present in the request and naming an account other than this one, and only this account, " + own + ", can pass the role to the service, so a request comes from a resource of this account alone."
	}
	const workload, principal = "service-account-workload", "service-principal"
	for _, c := range []struct{ service, conditions, alone string }{
		{"lambda.amazonaws.com", present + `"StringNotEquals":{"aws:SourceAccount":"` + own + `"}`, workload},
		{"ecs-tasks.amazonaws.com", `"StringLike":{"aws:SourceAccount":"*"},"StringNotEqualsIfExists":{"aws:SourceAccount":"` + own + `"}`, workload},
		{"ecs-tasks.amazonaws.com", present + `"StringNotLike":{"aws:SourceAccount":["` + other + `","` + own + `"]}`, workload},
		// read alone, the ARN's account is not known to be the role's own
		{"lambda.amazonaws.com", present + `"StringNotEqualsIgnoreCase":{"aws:SourceAccount":"` + own + `"},"ArnLike":{"aws:SourceArn":"arn:aws:lambda:*:` + own + `:function:*"}`, principal},
	} {
		name := c.service + " under " + c.conditions
		kept := inScan(trust(c.service, c.conditions))
		var a Answer
		if err := json.Unmarshal(kept, &a); err != nil || len(a.Grants) != 1 {
			t.Fatalf("%s: the answer is not one grant: %v\n%s", name, err, kept)
		}
		g := a.Grants[0]
		if !slices.Equal(g.Placement, []string{"nobody"}) || g.Populations != nil || g.Sentence != sentence(c.service) {
			t.Errorf("%s: placed %v, %+v, saying %q\nwant nobody saying %q", name, g.Placement, g.Populations, g.Sentence, sentence(c.service))
		}
		ended := 0
		for _, n := range g.Notes {
			if n.Claim != "aws:sourceaccount" && n.Claim != "aws:sourcearn" {
				continue
			}
			if ended++; !strings.HasSuffix(n.Message, refusedNote) {
				t.Errorf("%s: note %d reads %q, want it to end %q", name, n.Number, n.Message, refusedNote)
			}
		}
		if ended == 0 {
			t.Errorf("%s: no note on either key", name)
		}
		if slices.ContainsFunc(ringsOf(t, kept).Beside, func(r Row) bool { return r.Place == "service" }) {
			t.Errorf("%s: a line of cloud services holds a grant that admits nobody", name)
		}
		again := remarkNow(kept, "")
		if d, declined := declinedOf(again); declined {
			t.Errorf("%s: the answer this build wrote is declined: %+v", name, d)
		} else if gs := ringsOf(t, again).Grants; len(gs) != 1 || !slices.Equal(gs[0].Placement, []string{"nobody"}) {
			t.Errorf("%s: re-marked as %+v, want nobody", name, gs)
		}
		edited := bytes.ReplaceAll(kept, []byte(`\"`+own+`\"]`), []byte(`\"777788889999\"]`))
		if bytes.Equal(edited, kept) {
			t.Errorf("%s: the condition kept was not edited", name)
		} else if d, ok := declinedOf(remarkNow(edited, "")); !ok || d.Declined != "answer" {
			t.Errorf("%s: kept refusing another account, the answer is not declined", name)
		}
		alone := ringsOf(t, Admits(trust(c.service, c.conditions)))
		if len(alone.Grants) != 1 || len(alone.Grants[0].Populations) != 1 || alone.Grants[0].Populations[0].Basis != c.alone || alone.Grants[0].Populations[0].Ground != "pass-rule" {
			t.Errorf("%s, read alone: grants %+v, want one population on %s, ground pass-rule", name, alone.Grants, c.alone)
		}
	}
	for _, c := range []struct{ name, service, conditions, basis string }{
		{"refusing the account read, nothing needing the key", "lambda.amazonaws.com", `"StringNotEquals":{"aws:SourceAccount":"` + own + `"}`, workload},
		{"refusing it where present, nothing needing the key", "ecs-tasks.amazonaws.com", `"StringNotEqualsIfExists":{"aws:SourceAccount":"` + own + `"}`, workload},
		{"refusing another account", "lambda.amazonaws.com", present + `"StringNotEquals":{"aws:SourceAccount":"` + other + `"}`, workload},
		{"needing the other key", "ecs-tasks.amazonaws.com", `"Null":{"aws:SourceArn":"false"},"StringNotEquals":{"aws:SourceAccount":"` + own + `"}`, workload},
		{"refusing every ARN of the account read", "ecs-tasks.amazonaws.com", `"Null":{"aws:SourceArn":"false"},"ArnNotLike":{"aws:SourceArn":"arn:*:*:*:` + own + `:*"}`, workload},
		{"refusing a pattern", "lambda.amazonaws.com", present + `"StringNotLike":{"aws:SourceAccount":"1234*"}`, workload},
		{"refusing it beside ForAllValues naming it", "lambda.amazonaws.com", `"ForAllValues:StringEquals":{"aws:SourceAccount":"` + own + `"},"StringNotEquals":{"aws:SourceAccount":"` + own + `"}`, workload},
		{"refusing it beside naming it where present", "ecs-tasks.amazonaws.com", `"StringEqualsIfExists":{"aws:SourceAccount":"` + own + `"},"StringNotEquals":{"aws:SourceAccount":"` + own + `"}`, workload},
		{"refusing it beside an ARN of it alone", "lambda.amazonaws.com", `"ArnLike":{"aws:SourceArn":"arn:aws:lambda:*:` + own + `:function:*"},"StringNotEquals":{"aws:SourceAccount":"` + own + `"}`, workload},
		{"Config, refusing the account read", "config.amazonaws.com", present + `"StringNotEquals":{"aws:SourceAccount":"` + own + `"}`, principal},
	} {
		kept := inScan(trust(c.service, c.conditions))
		for _, got := range [][]byte{kept, remarkNow(kept, "")} {
			if d, declined := declinedOf(got); declined {
				t.Errorf("%s: the answer this build wrote is declined: %+v", c.name, d)
				continue
			}
			gs := ringsOf(t, got).Grants
			if len(gs) != 1 || len(gs[0].Populations) != 1 || gs[0].Populations[0].Basis != c.basis || strings.HasPrefix(gs[0].Sentence, "This statement admits nobody") {
				t.Errorf("%s: grants %+v, want one population on %s", c.name, gs, c.basis)
			}
		}
	}
}

// TestARemarkDeclinesARefusalTheScanDidNotRead: an answer keeps a
// condition unread lower-cased, as text and once, so a re-mark reads a
// refusal of the account, and its key needed present, where the scan read
// a condition on either key as refusing or needing nothing: an operator
// written in another case than AWS's, a value written as a number, Null
// written ["false","false"], an operator block written twice, a key
// written twice under one operator, and a statement written with
// NotAction. The scan placed each grant as acting for the account's own
// resources, the re-mark places it with nobody, and so declines the
// answer though this build wrote it; each written refusing another
// account instead is re-marked as the scan placed it, so the decline turns
// on the refusal alone. The same conditions as AWS writes them, read
// whole, admit nobody in the scan and re-mark to nobody.
func TestARemarkDeclinesARefusalTheScanDidNotRead(t *testing.T) {
	const own, other = "123456789012", "111122223333"
	refusal := `"StringNotEquals":{"aws:SourceAccount":"` + own + `"}`
	const present = `"Null":{"aws:SourceAccount":"false"},`
	statement := func(action, conditions string) []byte {
		return policyOf(`{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},` + action + `,"Condition":{` + conditions + `}}`)
	}
	const assume = `"Action":"sts:AssumeRole"`
	inScan := func(doc []byte) []byte { return admitsWith(nil, doc, nil, own, Bundle{Account: own}.recognised()) }
	clean := inScan(statement(assume, present+refusal))
	if gs := ringsOf(t, clean).Grants; len(gs) != 1 || !slices.Equal(gs[0].Placement, []string{"nobody"}) {
		t.Fatalf("the refusal as AWS writes it, read whole: grants %+v, want nobody", gs)
	}
	if d, declined := declinedOf(remarkNow(clean, "")); declined {
		t.Errorf("the refusal as AWS writes it: the answer this build wrote is declined: %+v", d)
	} else if gs := ringsOf(t, remarkNow(clean, "")).Grants; len(gs) != 1 || !slices.Equal(gs[0].Placement, []string{"nobody"}) {
		t.Errorf("the refusal as AWS writes it: re-marked as %+v, want nobody", gs)
	}
	for _, c := range []struct{ name, action, conditions string }{
		{"the operator in another case", assume, present + `"stringNotEquals":{"aws:SourceAccount":"` + own + `"}`},
		{"Null in another case", assume, `"null":{"aws:SourceAccount":"false"},` + refusal},
		{"the account written as a number", assume, present + `"StringNotEquals":{"aws:SourceAccount":` + own + `}`},
		{"Null written twice", assume, `"Null":{"aws:SourceAccount":["false","false"]},` + refusal},
		{"the operator block written twice", assume, present + refusal + "," + refusal},
		{"the key written twice under one operator", assume, present + `"StringNotEquals":{"aws:SourceAccount":"` + own + `","aws:SourceAccount":"` + own + `"}`},
		{"a statement written with NotAction", `"NotAction":"sts:TagSession"`, present + refusal},
	} {
		kept := inScan(statement(c.action, c.conditions))
		gs := ringsOf(t, kept).Grants
		if len(gs) != 1 || len(gs[0].Populations) != 1 || gs[0].Populations[0].Basis != "service-account-workload" {
			t.Errorf("%s: the scan placed %+v, want one population acting for the account's own resources", c.name, gs)
			continue
		}
		if d, ok := declinedOf(remarkNow(kept, "")); !ok || d.Declined != "answer" {
			t.Errorf("%s: re-marked without declining the answer, %+v", c.name, d)
		}
		another := inScan(statement(c.action, strings.ReplaceAll(c.conditions, own, other)))
		if d, declined := declinedOf(remarkNow(another, "")); declined {
			t.Errorf("%s, refusing another account: the answer this build wrote is declined: %+v", c.name, d)
		} else if gs := ringsOf(t, remarkNow(another, "")).Grants; len(gs) != 1 || len(gs[0].Populations) != 1 || gs[0].Populations[0].Basis != "service-account-workload" {
			t.Errorf("%s, refusing another account: re-marked as %+v, want one population acting for the account's own resources", c.name, gs)
		}
	}
}

// TestRemarkKeepsTheGroundItPlacesAgain: a re-mark places every grant
// again by the one classifier, so an answer kept with a ground is
// re-marked with the same ground, and one whose ground was edited, taken
// out or written in, is no answer this build writes, and is declined. A
// Deny's conditions are kept only where they were not read, so a ground a
// Deny binds is kept where the answer keeps a Deny that may bind it, and an
// answer claiming one beside no such Deny is declined.
func TestRemarkKeepsTheGroundItPlacesAgain(t *testing.T) {
	const own = "111122223333"
	const bare = `{"Sid":"A","Effect":"Allow","Principal":{"Service":"ecs-tasks.amazonaws.com"},"Action":"sts:AssumeRole"}`
	inScan := func(doc []byte) []byte { return admitsWith(nil, doc, nil, own, Bundle{Account: own}.recognised()) }
	ecs := Admits(policyOf(bare))
	lambda := Admits(policyOf(`{"Sid":"A","Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}`))
	sns := Admits(policyOf(`{"Sid":"A","Effect":"Allow","Principal":{"Service":"sns.amazonaws.com"},"Action":"sts:AssumeRole"}`))
	ecsInScan := inScan(policyOf(bare))
	denied := inScan(besideDeny(bare, `"*"`, `"sts:AssumeRole"`, `"StringNotEquals":{"aws:SourceAccount":"`+own+`"}`))
	deniedElsewhere := inScan(besideDeny(bare, `"*"`, `"sts:AssumeRole"`, `"StringNotEquals":{"aws:SourceAccount":"444455556666"}`))
	const passed, bound, basis = `,"ground":"pass-rule"`, `,"ground":"trust-condition"`, `"basis":"service-principal"`
	for _, c := range []struct {
		name, ground string
		kept         []byte
	}{
		{"ECS tasks with no condition", passed, ecs},
		{"Lambda", passed, lambda},
		{"ECS tasks beside a Deny sparing the account read", bound, denied},
		{"ECS tasks beside a Deny sparing another account", passed, deniedElsewhere},
	} {
		if !bytes.Contains(c.kept, []byte(c.ground)) {
			t.Errorf("%s: the answer kept writes no ground %s:\n%s", c.name, c.ground, c.kept)
			continue
		}
		got := remarkNow(c.kept, "")
		if _, declined := declinedOf(got); declined {
			t.Errorf("%s: the answer this build wrote is declined", c.name)
			continue
		}
		if !bytes.Contains(got, []byte(c.ground)) {
			t.Errorf("%s: re-marked without its ground:\n%s", c.name, got)
		}
	}
	for _, c := range []struct {
		name       string
		kept, from []byte
	}{
		{"ECS tasks, its ground edited", bytes.ReplaceAll(ecs, []byte(passed), []byte(bound)), ecs},
		{"ECS tasks, its ground taken out", bytes.ReplaceAll(ecs, []byte(passed), nil), ecs},
		{"Lambda, its ground taken out", bytes.ReplaceAll(lambda, []byte(passed), nil), lambda},
		{"a service the tables do not list, a ground written in", bytes.ReplaceAll(sns, []byte(basis), []byte(basis+passed)), sns},
		{"ECS tasks in a scan, bound by no Deny kept", bytes.ReplaceAll(ecsInScan, []byte(passed), []byte(bound)), ecsInScan},
		{"ECS tasks beside a Deny sparing another account, bound", bytes.ReplaceAll(deniedElsewhere, []byte(passed), []byte(bound)), deniedElsewhere},
	} {
		if bytes.Equal(c.kept, c.from) {
			t.Errorf("%s: nothing was edited", c.name)
			continue
		}
		if d, ok := declinedOf(remarkNow(c.kept, "")); !ok || d.Declined != "answer" {
			t.Errorf("%s: not declined as no answer this build writes", c.name)
		}
	}
}

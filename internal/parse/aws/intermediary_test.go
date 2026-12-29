package aws

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/eval"
)

// readOn is the form of the date a sentence was read.
var readOn = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

// TestTheIntermediariesAreData holds the table to what its rows are for:
// each names one service, in the lower case its issuer is folded to, says
// who it acts for in both lengths, and rests on at least one sentence of
// AWS's, quoted from AWS's documentation with the date it was read, with
// nothing in it a terminal acts on, and so does each sentence on the other
// uses AWS documents for it. The five services the table lists are each
// there once. Transfer Family acts with the session, so its row does not
// say it passes it on.
func TestTheIntermediariesAreData(t *testing.T) {
	table := Intermediaries()
	if len(table) != len(intermediaries) {
		t.Fatalf("Intermediaries gives %d rows of a table of %d", len(table), len(intermediaries))
	}
	var services []string
	for _, row := range table {
		if row.Service == "" || row.Service != fold(row.Service) || !namesAHost(row.Service) {
			t.Errorf("%q: a service principal is written in ASCII lower case, as its issuer is folded", row.Service)
		}
		if slices.Contains(services, row.Service) {
			t.Errorf("%s: listed twice", row.Service)
		}
		services = append(services, row.Service)
		if row.ActsFor == "" || row.ActsForInFull == "" {
			t.Errorf("%s: says for whom it acts in %q and %q; both are needed", row.Service, row.ActsFor, row.ActsForInFull)
		}
		// none of the sentences the table quotes confines a service to
		// callers outside AWS: where AWS writes of workloads outside AWS, it
		// says where a service is meant to be used, not who can use it
		if strings.Contains(row.ActsFor+" "+row.ActsForInFull, "outside AWS") {
			t.Errorf("%s: says it acts for %q, %q; AWS limits no service in the table to callers outside AWS", row.Service, row.ActsFor, row.ActsForInFull)
		}
		if len(row.Sentences) == 0 {
			t.Errorf("%s: rests on no sentence of AWS's", row.Service)
		}
		for _, c := range row.Citations() {
			if c.Quote == "" || !strings.HasPrefix(c.Source, "https://docs.aws.amazon.com/") || !readOn.MatchString(c.Read) {
				t.Errorf("%s: the sentence %q on %q, read %q, is not a quote from AWS's documentation with the date it was read", row.Service, c.Quote, c.Source, c.Read)
			}
			if strings.ContainsFunc(c.Quote+c.Source, func(r rune) bool { return r < 0x20 || r >= 0x7f && r <= 0x9f }) {
				t.Errorf("%s: the sentence %q holds a control character", row.Service, c.Quote)
			}
		}
	}
	for _, want := range []string{"rolesanywhere.amazonaws.com", "credentials.iot.amazonaws.com", "ssm.amazonaws.com", "pods.eks.amazonaws.com", "transfer.amazonaws.com"} {
		if !slices.Contains(services, want) {
			t.Errorf("%s is not in the table", want)
		}
	}
	// the Pod Identity Agent also runs on EKS Hybrid Nodes, on premises, so
	// the row's words name no place and it quotes nothing that confines
	// the pods to Amazon EC2
	if eks, ok := IntermediaryOf("pods.eks.amazonaws.com"); ok {
		for _, c := range eks.Citations() {
			if strings.Contains(c.Quote, "EC2") {
				t.Errorf("pods.eks.amazonaws.com rests on %q, which AWS's pages on EKS Hybrid Nodes contradict", c.Quote)
			}
		}
	} else {
		t.Error("pods.eks.amazonaws.com is not in the table")
	}
	if transfer, ok := IntermediaryOf("transfer.amazonaws.com"); !ok || strings.Contains(transfer.ActsForInFull, "pass") {
		t.Errorf("Transfer Family acts with the session, and its row says %q", transfer.ActsForInFull)
	}
	// AWS documents Systems Manager assuming roles for maintenance windows
	// and Automation, and Transfer Family for its servers' invocation and
	// logging and its workflows, beside the use each row names
	for _, service := range []string{"ssm.amazonaws.com", "transfer.amazonaws.com"} {
		if row, ok := IntermediaryOf(service); !ok || !row.HasOtherUses() {
			t.Errorf("%s: AWS documents it assuming roles for other uses, and its row records none", service)
		}
	}
	if len(services) < 5 {
		t.Fatalf("%d services in the table; the rules above held over too little", len(services))
	}
}

// TestAnIntermediaryIsFoundInAnyCase: a service principal is a DNS name, so
// the table is read under the folding its issuer takes; a spelling no row
// holds, a partition's suffix or a region among them, finds none.
func TestAnIntermediaryIsFoundInAnyCase(t *testing.T) {
	for _, c := range []struct {
		service string
		found   bool
	}{
		{"rolesanywhere.amazonaws.com", true},
		{"RolesAnywhere.amazonaws.com", true},
		{"TRANSFER.AMAZONAWS.COM", true},
		{"rolesanywhere.amazonaws.com.cn", false},
		{"ssm.us-east-1.amazonaws.com", false},
		{"sns.amazonaws.com", false},
		{"", false},
	} {
		row, ok := IntermediaryOf(c.service)
		if ok != c.found || ok && row.Service != fold(c.service) {
			t.Errorf("%q: found %q, %v; want %v", c.service, row.Service, ok, c.found)
		}
	}
}

// TestTheWorkloadsAreData holds the table of workload services to what its
// rows are for: each names one service in lower case, says which of the
// account's resources it acts for, rests on AWS's sentences quoted with
// the date read, the one confining passing a role to the account last,
// and is no intermediary, so that one service is read one way.
func TestTheWorkloadsAreData(t *testing.T) {
	table := Workloads()
	if len(table) != len(workloads) {
		t.Fatalf("Workloads gives %d rows of a table of %d", len(table), len(workloads))
	}
	var services []string
	for _, row := range table {
		if row.Service == "" || row.Service != fold(row.Service) || !namesAHost(row.Service) {
			t.Errorf("%q: a service principal is written in ASCII lower case, as its issuer is folded", row.Service)
		}
		if slices.Contains(services, row.Service) {
			t.Errorf("%s: listed twice", row.Service)
		}
		services = append(services, row.Service)
		if _, ok := IntermediaryOf(row.Service); ok {
			t.Errorf("%s: is in both tables", row.Service)
		}
		if !strings.HasSuffix(row.ActsFor, " in this account") {
			t.Errorf("%s: acts for %q; a workload row names the account's own resources", row.Service, row.ActsFor)
		}
		if !slices.Contains(row.Sentences, passRole) || len(row.Sentences) < 2 {
			t.Errorf("%s: rests on %d sentences, and needs the service's own and IAM's on passing a role", row.Service, len(row.Sentences))
		}
		if len(row.Sentences) > 0 && row.Sentences[len(row.Sentences)-1] != passRole {
			t.Errorf("%s: IAM's sentence on passing a role is not the last it rests on", row.Service)
		}
		for _, c := range row.Sentences {
			if c.Quote == "" || !strings.HasPrefix(c.Source, "https://docs.aws.amazon.com/") || !readOn.MatchString(c.Read) {
				t.Errorf("%s: the sentence %q on %q, read %q, is not a quote from AWS's documentation with the date it was read", row.Service, c.Quote, c.Source, c.Read)
			}
			if strings.ContainsFunc(c.Quote+c.Source, func(r rune) bool { return r < 0x20 || r >= 0x7f && r <= 0x9f }) {
				t.Errorf("%s: the sentence %q holds a control character", row.Service, c.Quote)
			}
		}
	}
	if !slices.Contains(services, "lambda.amazonaws.com") {
		t.Error("lambda.amazonaws.com is not in the table")
	}
	// AWS documents Lambda assuming, with the same trust, a capacity
	// provider's operator role and the service-linked role it made, which
	// nobody passes to a function
	if lambda, ok := WorkloadOf("lambda.amazonaws.com"); !ok || !lambda.HasOtherUses() || len(lambda.Citations()) != len(lambda.Sentences)+len(lambda.OtherUses) {
		t.Error("lambda.amazonaws.com: AWS documents it assuming roles for other uses, and its row records none")
	}
	// EC2 rests on IAM's sentence that only EC2 instances can assume a role
	// whose trust names it, and on IAM's that the role is passed to them;
	// no page read documents another use of a role trusting EC2, so the row
	// records none
	if ec2, ok := WorkloadOf("ec2.amazonaws.com"); !ok || ec2.HasOtherUses() || !slices.ContainsFunc(ec2.Sentences, func(c Citation) bool {
		return c.Quote == "In the role's trust policy, the administrator specifies that only Amazon EC2 instances can assume the role."
	}) || !slices.ContainsFunc(ec2.Sentences, func(c Citation) bool {
		return c != passRole && strings.Contains(c.Quote, "PassRole") && strings.Contains(c.Quote, "Amazon EC2")
	}) {
		t.Error("ec2.amazonaws.com is not in the table resting on IAM's sentences that only EC2 instances assume the role and that the role is passed to them")
	}
	// events, cloudtrail, bedrock, config and ECS tasks have no sentence
	// saying they act only for this account's own rules, trails, models,
	// recorders or tasks, so none is a row
	for _, s := range []string{"events.amazonaws.com", "cloudtrail.amazonaws.com", "bedrock.amazonaws.com", "config.amazonaws.com", "ecs-tasks.amazonaws.com"} {
		if slices.Contains(services, s) {
			t.Errorf("%s is a workload row, and no sentence says it acts only for this account's own resources", s)
		}
	}
	// the service's own page must say the role is given by passing it, or
	// IAM's sentence on passed roles does not reach the resource
	if lambda, ok := WorkloadOf("lambda.amazonaws.com"); !ok || !slices.ContainsFunc(lambda.Sentences, func(c Citation) bool {
		return c != passRole && strings.Contains(c.Quote, "PassRole") && strings.HasPrefix(c.Source, "https://docs.aws.amazon.com/lambda/")
	}) {
		t.Error("lambda.amazonaws.com rests on no sentence of Lambda's own that its role is given by passing it")
	}
}

// TestAWorkloadIsFoundInAnyCase: the workload table is read under the same
// folding as the intermediaries; a spelling no row holds finds none.
func TestAWorkloadIsFoundInAnyCase(t *testing.T) {
	for _, c := range []struct {
		service string
		found   bool
	}{
		{"lambda.amazonaws.com", true},
		{"Lambda.amazonaws.com", true},
		{"ecs-tasks.amazonaws.com", false},
		{"ECS-Tasks.amazonaws.com", false},
		{"ecs-tasks.amazonaws.com.cn", false},
		{"ecs.amazonaws.com", false},
		{"lambda.amazonaws.com.cn", false},
		{"ec2.amazonaws.com", true},
		{"EC2.amazonaws.com", true},
		{"ec2.amazonaws.com.cn", false},
		{"edgelambda.amazonaws.com", false},
		{"rolesanywhere.amazonaws.com", false},
		{"", false},
	} {
		row, ok := WorkloadOf(c.service)
		if ok != c.found || ok && row.Service != fold(c.service) {
			t.Errorf("%q: found %q, %v; want %v", c.service, row.Service, ok, c.found)
		}
	}
}

// TestTheHeldWorkloadsAreCited: Config, Bedrock and ECS tasks act for the
// account's own resources only where the trust holds them to it, so each
// is a row of the held table, never of the workloads, and rests on its
// own service's sentence on aws:SourceAccount and on IAM's that the key
// holds the account of the resource the service acts for. ECS's row also
// rests on ECS's sentence that the trust names the account launching the
// tasks, and records the task execution role, which ECS itself uses and
// the task's containers do not, as another use.
func TestTheHeldWorkloadsAreCited(t *testing.T) {
	const iam = "The calling service passes the account ID of the original resource to the called service."
	for _, s := range []struct{ service, page string }{
		{"config.amazonaws.com", "https://docs.aws.amazon.com/config/latest/developerguide/iamrole-permissions.html"},
		{"bedrock.amazonaws.com", "https://docs.aws.amazon.com/bedrock/latest/userguide/model-customization-iam-role.html"},
		{"ecs-tasks.amazonaws.com", "https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html"},
	} {
		row, ok := HeldWorkloadOf(s.service)
		if !ok {
			t.Errorf("%s is not a held workload row", s.service)
			continue
		}
		if _, ok := WorkloadOf(s.service); ok {
			t.Errorf("%s is a workload row, and it acts for this account only where the trust holds it", s.service)
		}
		if !slices.ContainsFunc(row.Sentences, func(c Citation) bool {
			return c.Source == s.page && strings.Contains(c.Quote, "SourceAccount")
		}) {
			t.Errorf("%s rests on no sentence of its own page on aws:SourceAccount", s.service)
		}
		if !slices.ContainsFunc(row.Sentences, func(c Citation) bool { return c.Quote == iam }) {
			t.Errorf("%s does not rest on IAM's sentence on what aws:SourceAccount holds", s.service)
		}
		if up, ok := HeldWorkloadOf(strings.ToUpper(s.service[:1]) + s.service[1:]); !ok || up.Service != s.service {
			t.Errorf("%s is not found in another case", s.service)
		}
	}
	const ecsPage = "https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html"
	if ecs, ok := HeldWorkloadOf("ecs-tasks.amazonaws.com"); !ok || ecs.ActsFor != "tasks in this account" || !slices.ContainsFunc(ecs.Sentences, func(c Citation) bool {
		return c.Source == ecsPage && strings.Contains(c.Quote, "confused deputy")
	}) || !slices.ContainsFunc(ecs.Sentences, func(c Citation) bool {
		return c.Source == ecsPage && strings.Contains(c.Quote, "account number that you use when launching tasks")
	}) || !slices.ContainsFunc(ecs.OtherUses, func(c Citation) bool {
		return strings.Contains(c.Quote, "task execution role") && strings.HasPrefix(c.Source, "https://docs.aws.amazon.com/AmazonECS/")
	}) {
		t.Error("ecs-tasks.amazonaws.com is not a held row for tasks in this account resting on ECS's sentences on the confused deputy and the account launching the tasks, with the task execution role as another use")
	}
	for _, s := range []string{"codebuild.amazonaws.com", "cloudtrail.amazonaws.com", "lambda.amazonaws.com", "config.amazonaws.com.cn", "ecs-tasks.amazonaws.com.cn", "ecs.amazonaws.com"} {
		if _, ok := HeldWorkloadOf(s); ok {
			t.Errorf("%s is a held workload row", s)
		}
	}
}

// TestAHeldRowRecordsPassingOnlyWhereAWSWritesIt: ECS's row records that a
// role is passed to ECS, resting on ECS's own sentence that a role is
// passed to it, IAM's that only a user allowed to pass a role can, and
// IAM's that confines a passed role to its own account, that one last,
// each a quote with the date it was read; and the words its
// line takes. Config and Bedrock record none: no sentence read says either
// is given its role by passing it. A row of the workloads records none
// apart, its sentences on passing being among its own. A reading resting
// on passing alone cites the row's own sentences, then those on passing,
// then its other uses.
func TestAHeldRowRecordsPassingOnlyWhereAWSWritesIt(t *testing.T) {
	ecs, ok := HeldWorkloadOf("ecs-tasks.amazonaws.com")
	if !ok || ecs.Passing == nil {
		t.Fatal("ecs-tasks.amazonaws.com records no passing")
	}
	p := ecs.Passing
	if p.To != "ECS" || p.Unread != "Who can start or trigger such a task, and on whose hosts it runs, is not read." {
		t.Errorf("ECS's passing is said as %q and %q", p.To, p.Unread)
	}
	if len(p.Sentences) != 3 || p.Sentences[len(p.Sentences)-1] != passRole || !strings.HasPrefix(p.Sentences[0].Source, "https://docs.aws.amazon.com/AmazonECS/") || !strings.Contains(p.Sentences[0].Quote, "pass a role to Amazon ECS") || p.Sentences[1].Source != passRole.Source || !strings.Contains(p.Sentences[1].Quote, "a user must have permissions to pass the role") {
		t.Errorf("ECS's passing rests on %q, want ECS's sentence that a role is passed to it, then IAM's that only a user allowed to may pass one, then IAM's on passing a role", p.Sentences)
	}
	for _, c := range p.Sentences {
		if c.Quote == "" || !strings.HasPrefix(c.Source, "https://docs.aws.amazon.com/") || !readOn.MatchString(c.Read) {
			t.Errorf("the sentence %q on %q, read %q, is not a quote from AWS's documentation with the date it was read", c.Quote, c.Source, c.Read)
		}
	}
	want := append(append(slices.Clone(ecs.Sentences), p.Sentences...), ecs.OtherUses...)
	if got := ecs.PassedCitations(); !slices.Equal(got, want) {
		t.Errorf("ECS's reading on passing cites %q, want %q", got, want)
	}
	for _, s := range []string{"config.amazonaws.com", "bedrock.amazonaws.com"} {
		if w, ok := HeldWorkloadOf(s); !ok || w.Passing != nil || w.PassedCitations() != nil {
			t.Errorf("%s records passing, and no sentence read says its role is passed to it", s)
		}
	}
	for _, w := range Workloads() {
		if w.Passing != nil {
			t.Errorf("%s records passing apart from its own sentences", w.Service)
		}
	}
}

// TestARoleIsPassedToTheServicesWhoseRowsSaySo: Passed finds a service as
// the tables find a row, in any ASCII case: every row of the workloads,
// Lambda and EC2, whose sentences on passing are among its own, and a row
// of the held workloads that records passing, ECS tasks, or is Handed. A
// held row that is neither, Config, Bedrock, SageMaker and VPC Flow Logs, an
// intermediary, ECS's own principal, a service no table lists, another
// partition's suffix and a name that is no service are passed nothing.
func TestARoleIsPassedToTheServicesWhoseRowsSaySo(t *testing.T) {
	for _, service := range []string{"lambda.amazonaws.com", "ec2.amazonaws.com", "ecs-tasks.amazonaws.com", "Lambda.amazonaws.com", "ECS-Tasks.AmazonAWS.com"} {
		if !Passed(service) {
			t.Errorf("%s: no row records the role passed to it", service)
		}
	}
	for _, w := range Workloads() {
		if !Passed(w.Service) {
			t.Errorf("%s: a row of the workloads is not passed its role", w.Service)
		}
	}
	for _, w := range HandedWorkloads() {
		if !Passed(w.Service) {
			t.Errorf("%s: a handed service is not passed its role", w.Service)
		}
	}
	for _, w := range HeldWorkloads() {
		_, handed := HandedWorkloadOf(w.Service)
		if records := w.Passing != nil || handed; Passed(w.Service) != records {
			t.Errorf("%s: passed %v, though its row records passing %v", w.Service, Passed(w.Service), records)
		}
	}
	for _, service := range []string{"config.amazonaws.com", "bedrock.amazonaws.com", "codebuild.amazonaws.com", "sagemaker.amazonaws.com", "vpc-flow-logs.amazonaws.com", "rolesanywhere.amazonaws.com", "ecs.amazonaws.com", "sns.amazonaws.com", "ecs-tasks.amazonaws.com.cn", "lambda.amazonaws.com.cn", ""} {
		if Passed(service) {
			t.Errorf("%q: passed a role no row says is passed to it", service)
		}
	}
}

// TestTheServicesHeldOnTheirOwnPagesAreCited: Glue, SageMaker and VPC Flow
// Logs act for the account's own resources only where the trust holds them
// to it, so each is a row of the held table, never of the workloads. Each
// rests on a sentence of its own service's page on aws:SourceAccount or
// aws:SourceArn in the trust of a role the service assumes, and on IAM's
// that the key holds the account of the resource the service acts for;
// none records another use, since no sentence read names one. CloudTrail
// is not a row: its page on the confused deputy recommends the keys in
// resource policies, and its page on the role it assumes to deliver to
// CloudWatch Logs gives a trust with neither. Redshift and QuickSight are
// not rows: no sentence of theirs was read.
func TestTheServicesHeldOnTheirOwnPagesAreCited(t *testing.T) {
	const iam = "The calling service passes the account ID of the original resource to the called service."
	for _, s := range []struct{ service, actsFor, page string }{
		{"glue.amazonaws.com", "resources in this account", "https://docs.aws.amazon.com/glue/latest/dg/data-quality-authorization.html"},
		{"sagemaker.amazonaws.com", "resources in this account", "https://docs.aws.amazon.com/sagemaker/latest/dg/security-confused-deputy-prevention.html"},
		{"vpc-flow-logs.amazonaws.com", "flow logs in this account", "https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-iam-role.html"},
	} {
		row, ok := HeldWorkloadOf(s.service)
		if !ok {
			t.Errorf("%s is not a held workload row", s.service)
			continue
		}
		if _, ok := WorkloadOf(s.service); ok {
			t.Errorf("%s is a workload row, and it acts for this account only where the trust holds it", s.service)
		}
		if row.ActsFor != s.actsFor || row.HasOtherUses() || row.AWSMadeAmongOtherUses {
			t.Errorf("%s acts for %q, with other uses %v; want %q and none", s.service, row.ActsFor, row.OtherUses, s.actsFor)
		}
		if !slices.ContainsFunc(row.Sentences, func(c Citation) bool {
			return c.Source == s.page && (strings.Contains(c.Quote, "aws:SourceAccount") || strings.Contains(c.Quote, "aws:SourceArn"))
		}) {
			t.Errorf("%s rests on no sentence of %s on aws:SourceAccount or aws:SourceArn", s.service, s.page)
		}
		if !slices.ContainsFunc(row.Sentences, func(c Citation) bool { return c.Quote == iam }) {
			t.Errorf("%s does not rest on IAM's sentence on what aws:SourceAccount holds", s.service)
		}
		for _, c := range row.Sentences {
			if c.Quote == "" || !strings.HasPrefix(c.Source, "https://docs.aws.amazon.com/") || c.Read == "" {
				t.Errorf("%s rests on %+v, not a sentence of AWS's with its page and the day it was read", s.service, c)
			}
		}
		if up, ok := HeldWorkloadOf(strings.ToUpper(s.service)); !ok || up.Service != s.service {
			t.Errorf("%s is not found in another case", s.service)
		}
		if _, ok := HeldWorkloadOf(s.service + ".cn"); ok {
			t.Errorf("%s is found in another partition's suffix", s.service)
		}
	}
	for _, s := range []string{"cloudtrail.amazonaws.com", "redshift.amazonaws.com", "quicksight.amazonaws.com"} {
		if _, ok := HeldWorkloadOf(s); ok {
			t.Errorf("%s is a held workload row, and no sentence of its own page read tells its trust to name the account", s)
		}
	}
}

// TestEC2sRoleIsToldByItsPathFirst: AWS makes a role of its own for EC2
// with the trust of one passed to it, which serves the Organization, so a
// role of EC2's read without its path is not taken as passed, in any ASCII
// case of the service's name. Lambda's own role and AWS Batch's serve the
// account their other roles do, and a service no table lists has none.
func TestEC2sRoleIsToldByItsPathFirst(t *testing.T) {
	for service, first := range map[string]bool{"ec2.amazonaws.com": true, "EC2.AmazonAWS.com": true, "lambda.amazonaws.com": false, "batch.amazonaws.com": false, "ecs-tasks.amazonaws.com": false, "ec2fleet.amazonaws.com": false, "": false} {
		if PathFirst(service) != first {
			t.Errorf("%q: told by its path first: %v, want %v", service, !first, first)
		}
	}
}

// TestTheTextsHoldTheirTables: every line of a table written as a text is
// one of the four rowsIn reads, since the engine takes a line that is none
// of them for a sentence: a service and what it acts for, which only the
// services acting for an Organization leave out; under it a page of AWS's
// documentation with a sentence, or with the name of a service in the one
// text whose services are passed their role, where an equals sign before
// the page says that it shows the service naming the role's account; or a
// star and a sentence. A service whose row was read for the partition aws
// alone has that before it. No line is empty, no service comes twice, and each
// has a sentence of its own.
func TestTheTextsHoldTheirTables(t *testing.T) {
	service := regexp.MustCompile(`^(?:aws:)?([a-z0-9.-]+):( [A-Za-z].*[a-z])?$`)
	sentence := regexp.MustCompile(`^[A-Za-z0-9_-]+(/[A-Za-z0-9_.-]+)+ (\S.*)$`)
	for name, c := range map[string]struct {
		text      string
		of        []Workload
		services  int
		named, no bool
	}{
		"handed":       {handedText, handedWorkloads(), 9, true, false},
		"linked":       {linkedText, linkedWorkloads(), 14, false, false},
		"organisation": {organisationText, organisationWorkloads(), 9, false, true},
		"standalone":   {standaloneText, standaloneWorkloads(), 7, false, false},
	} {
		lines := strings.Split(c.text, "\n")
		if lines[0] != "" || lines[len(lines)-1] != "" {
			t.Errorf("%s: the text does not begin and end with a new line", name)
		}
		var seen []string
		own := 0
		for _, line := range lines[1 : len(lines)-1] {
			if c.named && own > 0 {
				line = strings.TrimPrefix(line, "= ")
			}
			if m := service.FindStringSubmatch(line); m != nil {
				if len(seen) > 0 && own == 0 || slices.Contains(seen, m[1]) || (m[2] == "") != c.no {
					t.Errorf("%s: %q follows a service with no sentence, comes twice, or says whom it acts for where the table does not", name, line)
				}
				seen, own = append(seen, m[1]), 0
			} else if m := sentence.FindStringSubmatch(line); m != nil && len(seen) > 0 {
				own++
				if ends := strings.HasSuffix(m[2], ".") || strings.HasSuffix(m[2], ":"); !ends && !c.named {
					t.Errorf("%s: %q is no sentence", name, line)
				}
			} else if words, ok := strings.CutPrefix(line, "* "); !ok || !strings.HasSuffix(words, ".") || own == 0 {
				t.Errorf("%s: %q is no line of a table", name, line)
			}
		}
		if len(seen) != c.services || len(c.of) != c.services || own == 0 {
			t.Errorf("%s: %d services in the text and %d rows, want %d", name, len(seen), len(c.of), c.services)
		}
	}
}

// TestTheHeldWorkloadsAreData: HeldWorkloads gives the held table whole,
// in its order, as a copy a caller may change without changing the table;
// each row names one service in lower case, once, in neither the workload
// table nor the intermediaries, and is the row HeldWorkloadOf finds for it.
func TestTheHeldWorkloadsAreData(t *testing.T) {
	table := HeldWorkloads()
	if !slices.EqualFunc(table, heldWorkloads, func(a, b Workload) bool { return a.Service == b.Service }) {
		t.Fatalf("HeldWorkloads gives %d rows, not the held table's %d in its order", len(table), len(heldWorkloads))
	}
	var services []string
	for _, row := range table {
		if row.Service == "" || row.Service != fold(row.Service) || !namesAHost(row.Service) {
			t.Errorf("%q: a service principal is written in ASCII lower case, as its issuer is folded", row.Service)
		}
		if row.Handed || row.MainAlone {
			t.Errorf("%s: handed %v, read for the partition aws alone %v; a held row says neither", row.Service, row.Handed, row.MainAlone)
		}
		if slices.Contains(services, row.Service) {
			t.Errorf("%s: listed twice", row.Service)
		}
		services = append(services, row.Service)
		if _, ok := WorkloadOf(row.Service); ok {
			t.Errorf("%s: is both a workload and a held row", row.Service)
		}
		if _, ok := IntermediaryOf(row.Service); ok {
			t.Errorf("%s: is both an intermediary and a held row", row.Service)
		}
		if found, ok := HeldWorkloadOf(row.Service); !ok || found.Service != row.Service || found.ActsFor != row.ActsFor {
			t.Errorf("%s: HeldWorkloadOf finds %+v, %v", row.Service, found, ok)
		}
	}
	table[0].Service = "changed.amazonaws.com"
	if HeldWorkloads()[0].Service == table[0].Service || heldWorkloads[0].Service == table[0].Service {
		t.Error("changing the rows HeldWorkloads gave changed the held table")
	}
}

// TestAWorkloadNoteSaysItsOtherUses: the note on a workload service names
// its other uses where its row records any, and says which resources it
// acts for alone where it records none.
func TestAWorkloadNoteSaysItsOtherUses(t *testing.T) {
	if got, want := serviceNote("lambda.amazonaws.com"), "lambda.amazonaws.com can assume a role for functions in this account, among other uses; who can make it act, or receives its session, is not read"; got != want {
		t.Errorf("note %q, want %q", got, want)
	}
	saved := workloads
	t.Cleanup(func() { workloads = saved })
	workloads = []Workload{{Service: "only.amazonaws.com", ActsFor: "things in this account", Sentences: []Citation{passRole}}}
	if got, want := serviceNote("only.amazonaws.com"), "only.amazonaws.com can assume a role for things in this account; which ones, and who can make them act, is not read"; got != want {
		t.Errorf("note %q, want %q", got, want)
	}
}

// heldOrHanded is the row of the held table or of the handed one for a
// service.
func heldOrHanded(service string) (Workload, bool) {
	if w, ok := HandedWorkloadOf(service); ok {
		return w, true
	}
	return HeldWorkloadOf(service)
}

// TestTheRowsReadForThePartitionAWSAlone: the rows of the tables of linked,
// organisation and standalone workloads that say so are those whose
// service's pages were read when the table came to say it; the others stand
// for every partition as they did.
func TestTheRowsReadForThePartitionAWSAlone(t *testing.T) {
	organisation := []string{"cloudtrail.amazonaws.com", "context.cloudtrail.amazonaws.com", "member.org.stacksets.cloudformation.amazonaws.com", "resource-explorer-2.amazonaws.com", "servicequotas.amazonaws.com", "stacksets.cloudformation.amazonaws.com"}
	for name, c := range map[string]struct {
		table []Workload
		want  []string
	}{
		"linked":       {LinkedWorkloads(), []string{"batch.amazonaws.com", "eks.amazonaws.com", "events.amazonaws.com", "lambda.amazonaws.com", "rolesanywhere.amazonaws.com"}},
		"organisation": {OrganisationWorkloads(), organisation},
		"standalone":   {StandaloneWorkloads(), organisation},
	} {
		var alone []string
		for _, w := range c.table {
			if w.MainAlone {
				alone = append(alone, w.Service)
			}
		}
		slices.Sort(alone)
		if !slices.Equal(alone, c.want) {
			t.Errorf("%s rows read for the partition aws alone: %q, want %q", name, alone, c.want)
		}
	}
}

// TestTheHandedWorkloadsAreData: HandedWorkloads gives the handed table
// whole, in its order, as a copy; each row names one service in lower case,
// once, in no other table but the held one for Glue, whose older row stands
// where the handed one does not (ring.Facts.Held).
func TestTheHandedWorkloadsAreData(t *testing.T) {
	table := HandedWorkloads()
	if !slices.EqualFunc(table, handedWorkloads(), func(a, b Workload) bool { return a.Service == b.Service }) || len(table) == 0 {
		t.Fatalf("HandedWorkloads gives %d rows, not the handed table's %d in its order", len(table), len(handedWorkloads()))
	}
	var services, held []string
	for _, row := range table {
		if row.Service == "" || row.Service != fold(row.Service) || !namesAHost(row.Service) || slices.Contains(services, row.Service) {
			t.Errorf("%q: listed twice, or not a service principal in ASCII lower case", row.Service)
		}
		services = append(services, row.Service)
		_, workload := WorkloadOf(row.Service)
		if _, intermediary := IntermediaryOf(row.Service); workload || intermediary {
			t.Errorf("%s: is a handed row, and a workload %v or an intermediary %v", row.Service, workload, intermediary)
		}
		if _, ok := HeldWorkloadOf(row.Service); ok {
			held = append(held, row.Service)
		}
		if found, ok := HandedWorkloadOf(strings.ToUpper(row.Service)); !ok || found.Service != row.Service || found.ActsFor != row.ActsFor {
			t.Errorf("%s: HandedWorkloadOf finds %+v, %v", row.Service, found, ok)
		}
	}
	if !slices.Equal(held, []string{"glue.amazonaws.com"}) {
		t.Errorf("rows of the held table too: %q, want Glue's alone", held)
	}
	if _, ok := HandedWorkloadOf("glue.amazonaws.com.cn"); ok {
		t.Error("a handed row is found under another partition's suffix")
	}
	table[0].Service = "changed.amazonaws.com"
	if HandedWorkloads()[0].Service == table[0].Service {
		t.Error("changing the rows HandedWorkloads gave changed the handed table")
	}
}

// TestTheServicesAnAccountOutsideTheOrganisationMayUse: each rests on AWS's
// sentence with its page and the day it was read, and is no row of the
// organisation, standalone or linked workloads.
func TestTheServicesAnAccountOutsideTheOrganisationMayUse(t *testing.T) {
	var services []string
	for _, w := range outsideWays {
		services = append(services, w.Service)
		if found, ok := OutsideWayOf(strings.ToUpper(w.Service)); !ok || found != w {
			t.Errorf("%s: OutsideWayOf finds %+v, %v", w.Service, found, ok)
		}
		if !strings.HasPrefix(w.Where, "where this account ") || w.Sentence.Quote == "" || !strings.HasPrefix(w.Sentence.Source, "https://docs.aws.amazon.com/") || !readOn.MatchString(w.Sentence.Read) {
			t.Errorf("%s: %+v is not a step the account takes, resting on a sentence of AWS's with its page and day", w.Service, w)
		}
		_, organisation := OrganisationWorkloadOf(w.Service)
		_, standalone := StandaloneWorkloadOf(w.Service)
		if _, linked := LinkedWorkloadOf(w.Service); organisation || standalone || linked {
			t.Errorf("%s: a row says it acts for the Organization or the account alone, and an account outside may use it", w.Service)
		}
	}
	if !slices.Equal(services, []string{"config.amazonaws.com", "guardduty.amazonaws.com"}) {
		t.Errorf("%q, want AWS Config and GuardDuty", services)
	}
	if w, ok := OutsideWayOf("macie.amazonaws.com"); ok {
		t.Errorf("a service with no row has one: %+v", w)
	}
}

// TestTheLinkedWorkloadsAreData: a linked workload row is a service AWS
// makes a service-linked role for, which its own pages say it uses for a
// resource of the account, or the account itself, and which AWS
// Organizations' table of the services that work with it has no row for,
// or one that does not reach that role.
// Each row rests on its service's own sentences, then IAM's two on
// service-linked roles, then Organizations' sentence on trusted access,
// each quoted with its page and the day it was read; a service in another
// table too is one whose role the account may make as well; and none of its
// rows is AWS Organizations itself or a service whose own role trusted
// access reaches, by that table, read on 2026-12-19.
func TestTheLinkedWorkloadsAreData(t *testing.T) {
	table := LinkedWorkloads()
	if !slices.EqualFunc(table, linkedWorkloads(), func(a, b Workload) bool { return a.Service == b.Service }) || len(table) == 0 {
		t.Fatalf("LinkedWorkloads gives %d rows, not the linked table's %d in its order", len(table), len(linkedWorkloads()))
	}
	shared := append(slices.Clone(serviceLinkedIAM), trustedAccess)
	var services, twice []string
	for _, row := range table {
		if row.Service == "" || row.Service != fold(row.Service) || !namesAHost(row.Service) {
			t.Errorf("%q: a service principal is written in ASCII lower case, as its issuer is folded", row.Service)
		}
		if slices.Contains(services, row.Service) {
			t.Errorf("%s: listed twice", row.Service)
		}
		services = append(services, row.Service)
		_, workload := WorkloadOf(row.Service)
		_, held := heldOrHanded(row.Service)
		if _, intermediary := IntermediaryOf(row.Service); workload || held || intermediary {
			twice = append(twice, row.Service)
		}
		if says := row.TrustedAccess != ""; says != (row.Service == "eks.amazonaws.com") {
			t.Errorf("%s: says what trusted access reaches: %v; EKS's row alone does, whose service Organizations' table lists with it", row.Service, says)
		}
		if found, ok := LinkedWorkloadOf(row.Service); !ok || found.Service != row.Service || found.ActsFor != row.ActsFor {
			t.Errorf("%s: LinkedWorkloadOf finds %+v, %v", row.Service, found, ok)
		}
		if !strings.HasSuffix(row.ActsFor, " in this account") && !strings.HasSuffix(row.ActsFor, " of this account") {
			t.Errorf("%s: acts for %q; a linked row names the account's own resources, or the account", row.Service, row.ActsFor)
		}
		if row.HasOtherUses() || row.Passing != nil || row.AWSMadeAmongOtherUses {
			t.Errorf("%s: a linked row records one use, its service-linked role, and no passing", row.Service)
		}
		own := len(row.Sentences) - len(shared)
		if own < 1 || !slices.Equal(row.Sentences[own:], shared) {
			t.Errorf("%s: rests on %d sentences, and needs its service's own, then IAM's on service-linked roles and Organizations' on trusted access last", row.Service, len(row.Sentences))
			continue
		}
		for _, c := range row.Sentences {
			if c.Quote == "" || !strings.HasPrefix(c.Source, "https://docs.aws.amazon.com/") || !readOn.MatchString(c.Read) {
				t.Errorf("%s: the sentence %q on %q, read %q, is not a quote from AWS's documentation with the date it was read", row.Service, c.Quote, c.Source, c.Read)
			}
			if strings.ContainsFunc(c.Quote+c.Source, func(r rune) bool { return r < 0x20 || r >= 0x7f && r <= 0x9f }) {
				t.Errorf("%s: the sentence %q holds a control character", row.Service, c.Quote)
			}
		}
		for _, c := range row.Sentences[:own] {
			if strings.HasPrefix(c.Source, "https://docs.aws.amazon.com/IAM/") || strings.HasPrefix(c.Source, "https://docs.aws.amazon.com/organizations/") {
				t.Errorf("%s: %q is not on the service's own pages", row.Service, c.Source)
			}
		}
	}
	// a row of another table for the same service is of a role the account
	// made, which its path tells from the one AWS made
	if want := []string{"batch.amazonaws.com", "events.amazonaws.com", "lambda.amazonaws.com", "rolesanywhere.amazonaws.com"}; !slices.Equal(twice, want) {
		t.Errorf("%v are rows of another table too, want %v", twice, want)
	}
	// AWS Organizations itself, whose own role every member account holds
	// for its organization; and services Organizations' table lists, as
	// read on 2026-12-19, with trusted access that reaches their own role
	for _, s := range []string{"organizations.amazonaws.com", "trustedadvisor.amazonaws.com", "config.amazonaws.com", "guardduty.amazonaws.com", "sso.amazonaws.com", "cloudtrail.amazonaws.com", "member.org.stacksets.cloudformation.amazonaws.com"} {
		if slices.Contains(services, s) {
			t.Errorf("%s is a linked row, and it is AWS Organizations or a service its table lists", s)
		}
	}
	table[0].Service = "changed.amazonaws.com"
	if LinkedWorkloads()[0].Service == table[0].Service || linkedWorkloads()[0].Service == table[0].Service {
		t.Error("changing the rows LinkedWorkloads gave changed the linked table")
	}
}

// TestALinkedWorkloadIsFoundInAnyCase: the linked table is read under the
// same folding as the others; another partition's suffix, and a service
// whose task role is a row of another table, find none.
func TestALinkedWorkloadIsFoundInAnyCase(t *testing.T) {
	for _, c := range []struct {
		service string
		found   bool
	}{
		{"ecs.amazonaws.com", true},
		{"ECS.amazonaws.com", true},
		{"ecs.amazonaws.com.cn", false},
		{"ecs-tasks.amazonaws.com", false},
		{"support.amazonaws.com", true},
		{"Ops.ApiGateway.amazonaws.com", true},
		{"apigateway.amazonaws.com", false},
		{"lambda.amazonaws.com", true},
		{"organizations.amazonaws.com", false},
		{"", false},
	} {
		row, ok := LinkedWorkloadOf(c.service)
		if ok != c.found || ok && row.Service != fold(c.service) {
			t.Errorf("%q: found %q, %v; want %v", c.service, row.Service, ok, c.found)
		}
	}
}

// TestTheOrganisationWorkloadsAreData: the table of services acting for
// the Organization is data, found under the same folding as the others,
// each service in no other table, and each row resting on its service's
// own sentences, then IAM's on service-linked roles, then Organizations'
// on trusted access and on delegated administrators. GuardDuty and Config,
// which act for accounts outside the Organization too, and EKS, whose own
// role manages the account's clusters while its Dashboard acts for the
// Organization through a role of its own, are no row of it.
func TestTheOrganisationWorkloadsAreData(t *testing.T) {
	table := OrganisationWorkloads()
	if !slices.EqualFunc(table, organisationWorkloads(), func(a, b Workload) bool { return a.Service == b.Service }) || len(table) == 0 {
		t.Fatalf("OrganisationWorkloads gives %d rows, not the organisation table's %d in its order", len(table), len(organisationWorkloads()))
	}
	shared := slices.Concat(serviceLinkedIAM, []Citation{trustedAccess, delegatedAdministrator})
	var services []string
	for _, row := range table {
		if row.Service == "" || row.Service != fold(row.Service) || !namesAHost(row.Service) {
			t.Errorf("%q: a service principal is written in ASCII lower case, as its issuer is folded", row.Service)
		}
		if slices.Contains(services, row.Service) {
			t.Errorf("%s: listed twice", row.Service)
		}
		services = append(services, row.Service)
		for table, of := range map[string]func(string) (Workload, bool){"workload": WorkloadOf, "held": heldOrHanded, "linked": LinkedWorkloadOf} {
			if _, ok := of(row.Service); ok {
				t.Errorf("%s: is both a %s row and an organisation row", row.Service, table)
			}
		}
		if _, ok := IntermediaryOf(row.Service); ok {
			t.Errorf("%s: is both an intermediary and an organisation row", row.Service)
		}
		for _, spelt := range []string{row.Service, strings.ToUpper(row.Service)} {
			if found, ok := OrganisationWorkloadOf(spelt); !ok || found.Service != row.Service {
				t.Errorf("%q: OrganisationWorkloadOf finds %+v, %v", spelt, found, ok)
			}
		}
		if _, ok := OrganisationWorkloadOf(row.Service + ".cn"); ok {
			t.Errorf("%s: found under another partition's suffix", row.Service)
		}
		if row.ActsFor != "" || row.HasOtherUses() || row.Passing != nil || row.AWSMadeAmongOtherUses {
			t.Errorf("%s: an organisation row records one use, its service-linked role, for the Organization, and no passing", row.Service)
		}
		own := len(row.Sentences) - len(shared)
		if own < 1 || !slices.Equal(row.Sentences[own:], shared) {
			t.Errorf("%s: rests on %d sentences, and needs its service's own, then IAM's on service-linked roles and Organizations' on trusted access and delegated administrators last", row.Service, len(row.Sentences))
			continue
		}
		for _, c := range row.Sentences {
			if c.Quote == "" || !strings.HasPrefix(c.Source, "https://docs.aws.amazon.com/") || !readOn.MatchString(c.Read) {
				t.Errorf("%s: the sentence %q on %q, read %q, is not a quote from AWS's documentation with the date it was read", row.Service, c.Quote, c.Source, c.Read)
			}
			if strings.ContainsFunc(c.Quote+c.Source, func(r rune) bool { return r < 0x20 || r >= 0x7f && r <= 0x9f }) {
				t.Errorf("%s: the sentence %q holds a control character", row.Service, c.Quote)
			}
		}
		if strings.HasPrefix(row.Sentences[0].Source, "https://docs.aws.amazon.com/IAM/") {
			t.Errorf("%s: %q is not on the service's own pages", row.Service, row.Sentences[0].Source)
		}
	}
	for _, s := range []string{"guardduty.amazonaws.com", "config.amazonaws.com", "eks.amazonaws.com", "events.amazonaws.com", "access-analyzer.amazonaws.com", "ecs.amazonaws.com", ""} {
		if _, ok := OrganisationWorkloadOf(s); ok || slices.Contains(services, s) {
			t.Errorf("%q is an organisation row", s)
		}
	}
	table[0].Service = "changed.amazonaws.com"
	if OrganisationWorkloads()[0].Service == table[0].Service || organisationWorkloads()[0].Service == table[0].Service {
		t.Error("changing the rows OrganisationWorkloads gave changed the organisation table")
	}
}

// TestTheOrganisationRolesAreData: the table of roles AWS makes in the
// account that manages an Organization is data: each service once, in ASCII
// lower case, its role's name as AWS writes one, and each row resting on
// quotes from AWS's documentation with the date they were read, one of
// which writes the role's name. A row is found by the exact ARN alone.
func TestTheOrganisationRolesAreData(t *testing.T) {
	table := OrganisationRoles()
	if len(table) == 0 {
		t.Fatal("the table holds no role")
	}
	const management = "444455556666"
	var services []string
	for _, row := range table {
		if row.Service != fold(row.Service) || !namesAHost(row.Service) || slices.Contains(services, row.Service) {
			t.Errorf("%q: a service principal is written once, in ASCII lower case", row.Service)
		}
		services = append(services, row.Service)
		if !strings.HasPrefix(row.Role, "AWSServiceRoleFor") || !slices.ContainsFunc(row.Sentences, func(c Citation) bool { return strings.Contains(c.Quote, row.Role) }) {
			t.Errorf("%s: no sentence names the role %q", row.Service, row.Role)
		}
		for _, c := range row.Sentences {
			if c.Quote == "" || !strings.HasPrefix(c.Source, "https://docs.aws.amazon.com/") || !readOn.MatchString(c.Read) {
				t.Errorf("%s: the sentence %q on %q, read %q, is not a quote from AWS's documentation with the date it was read", row.Service, c.Quote, c.Source, c.Read)
			}
		}
		if !row.MainAlone {
			t.Errorf("%s: read for more than the partition aws", row.Service)
		}
		arn := "arn:aws:iam::" + management + ":role/aws-service-role/" + row.Service + "/" + row.Role
		for _, c := range []struct {
			term       eval.Term
			management string
			want       bool
		}{
			{eval.Term{arnClaim: eval.Exact(arn)}, management, true},
			{eval.Term{arnClaim: eval.Exact(arn), accountClaim: eval.Exact(management)}, management, true},
			{eval.Term{arnClaim: eval.Exact(arn), accountClaim: eval.Exact("999988887777")}, management, false},
			{eval.Term{arnClaim: eval.Exact(arn)}, "999988887777", false},
			{eval.Term{arnClaim: eval.Exact(arn)}, "", false},
			{eval.Term{arnClaim: eval.Exact(arn + "2")}, management, false},
			{eval.Term{arnClaim: eval.Glob(arn + "*")}, management, false},
			{eval.Term{arnClaim: eval.Union([]eval.StringSet{eval.Exact(arn), eval.Exact(arn + "2")})}, management, false},
			{eval.Term{accountClaim: eval.Exact(management)}, management, false},
		} {
			if found := OrganisationRoleOf(c.term, c.management); (found != nil) != c.want || c.want && found.Service != row.Service {
				t.Errorf("%v in %q: found %+v; want one %v", c.term, c.management, found, c.want)
			}
		}
	}
}

// TestTheStandaloneWorkloadsAreData: the table of services acting for the
// account alone where AWS answered it is in no Organization lists only
// services the table of organisation workloads lists, under the rules every
// table keeps: one row a service, in ASCII lower case, found in any case
// and under no other partition's suffix; a few words of whom it acts for;
// and its own sentences, among them AWS's answer that the account is in
// none, before IAM's two on service-linked roles and Organizations' on
// trusted access, each a quote from AWS's documentation with the date it
// was read. ServiceLinkedWorkloadOf finds a linked row first, then a
// standalone one, the two sharing no service.
func TestTheStandaloneWorkloadsAreData(t *testing.T) {
	table := StandaloneWorkloads()
	if !slices.EqualFunc(table, standaloneWorkloads(), func(a, b Workload) bool { return a.Service == b.Service }) || len(table) == 0 {
		t.Fatalf("StandaloneWorkloads gives %d rows, not the standalone table's %d in its order", len(table), len(standaloneWorkloads()))
	}
	shared := slices.Concat(serviceLinkedIAM, []Citation{trustedAccess})
	var services []string
	for _, row := range table {
		if row.Service == "" || row.Service != fold(row.Service) || !namesAHost(row.Service) {
			t.Errorf("%q: a service principal is written in ASCII lower case, as its issuer is folded", row.Service)
		}
		if slices.Contains(services, row.Service) {
			t.Errorf("%s: listed twice", row.Service)
		}
		services = append(services, row.Service)
		if _, ok := OrganisationWorkloadOf(row.Service); !ok {
			t.Errorf("%s: a standalone row is a service that acts for the Organization the account is in", row.Service)
		}
		for table, of := range map[string]func(string) (Workload, bool){"workload": WorkloadOf, "held": heldOrHanded, "linked": LinkedWorkloadOf} {
			if _, ok := of(row.Service); ok {
				t.Errorf("%s: is both a %s row and a standalone row", row.Service, table)
			}
		}
		for _, spelt := range []string{row.Service, strings.ToUpper(row.Service)} {
			if found, ok := StandaloneWorkloadOf(spelt); !ok || found.Service != row.Service || found.ActsFor != row.ActsFor {
				t.Errorf("%q: StandaloneWorkloadOf finds %+v, %v", spelt, found, ok)
			}
			if found, ok := ServiceLinkedWorkloadOf(spelt); !ok || found.Service != row.Service || found.ActsFor != row.ActsFor {
				t.Errorf("%q: ServiceLinkedWorkloadOf finds %+v, %v", spelt, found, ok)
			}
		}
		if _, ok := StandaloneWorkloadOf(row.Service + ".cn"); ok {
			t.Errorf("%s: found under another partition's suffix", row.Service)
		}
		if row.ActsFor == "" || row.HasOtherUses() || row.Passing != nil || row.AWSMadeAmongOtherUses {
			t.Errorf("%s: a standalone row records whom its service acts for and one use, its service-linked role, and no passing", row.Service)
		}
		own := len(row.Sentences) - len(shared)
		if own < 2 || !slices.Equal(row.Sentences[own:], shared) || !slices.Contains(row.Sentences[:own], notInAnOrganization) {
			t.Errorf("%s: rests on %d sentences, and needs its service's own and AWS's answer that the account is in no Organization, then IAM's on service-linked roles and Organizations' on trusted access last", row.Service, len(row.Sentences))
			continue
		}
		for _, c := range row.Sentences {
			if c.Quote == "" || !strings.HasPrefix(c.Source, "https://docs.aws.amazon.com/") || !readOn.MatchString(c.Read) {
				t.Errorf("%s: the sentence %q on %q, read %q, is not a quote from AWS's documentation with the date it was read", row.Service, c.Quote, c.Source, c.Read)
			}
			if strings.ContainsFunc(c.Quote+c.Source, func(r rune) bool { return r < 0x20 || r >= 0x7f && r <= 0x9f }) {
				t.Errorf("%s: the sentence %q holds a control character", row.Service, c.Quote)
			}
		}
		if strings.HasPrefix(row.Sentences[0].Source, "https://docs.aws.amazon.com/IAM/") {
			t.Errorf("%s: %q is not on the service's own pages", row.Service, row.Sentences[0].Source)
		}
	}
	for _, row := range LinkedWorkloads() {
		if found, ok := ServiceLinkedWorkloadOf(row.Service); !ok || found.Service != row.Service || found.ActsFor != row.ActsFor {
			t.Errorf("%s: ServiceLinkedWorkloadOf finds %+v, %v, not its linked row", row.Service, found, ok)
		}
	}
	if _, ok := ServiceLinkedWorkloadOf("sso.amazonaws.com"); ok {
		t.Error("IAM Identity Center has a row whose words a service acting for the account alone is said in")
	}
	table[0].Service = "changed.amazonaws.com"
	if StandaloneWorkloads()[0].Service == table[0].Service || standaloneWorkloads()[0].Service == table[0].Service {
		t.Error("changing the rows StandaloneWorkloads gave changed the standalone table")
	}
}

// TestAHandedServiceHeldToItsOrganisationRestsOnTheKeyToo: the row a
// handed service stands on where aws:SourceOrgID holds it to an AWS
// Organization is its own row with IAM's sentences on that key after it;
// asking for it leaves the table's row as it was, and no service that is
// not handed its role has one.
func TestAHandedServiceHeldToItsOrganisationRestsOnTheKeyToo(t *testing.T) {
	for _, row := range handedWorkloads() {
		w, ok := HeldToOrganisation(strings.ToUpper(row.Service))
		if !ok || w.Service != row.Service || !slices.Equal(w.Sentences, slices.Concat(row.Sentences, sourceOrganisationIAM)) {
			t.Errorf("%s: %+v, %v; want its row and then %+v", row.Service, w, ok, sourceOrganisationIAM)
		}
		if again, _ := HandedWorkloadOf(row.Service); !slices.Equal(again.Sentences, row.Sentences) {
			t.Errorf("%s: its row changed to %+v", row.Service, again.Sentences)
		}
	}
	for _, service := range []string{"config.amazonaws.com", "lambda.amazonaws.com", "cloudtrail.amazonaws.com", ""} {
		if w, ok := HeldToOrganisation(service); ok {
			t.Errorf("%q is held to an Organization by the row %+v", service, w)
		}
	}
}

// TestTheServicesWhosePagesShowThemNamingTheAccount: the services whose
// requests are read as naming the role's own account are the four whose
// pages show it, each a handed one whose row holds the sentence.
func TestTheServicesWhosePagesShowThemNamingTheAccount(t *testing.T) {
	var named []string
	for _, w := range HandedWorkloads() {
		if !w.NamesAccount {
			continue
		}
		named = append(named, w.Service)
		if !w.Handed || !slices.ContainsFunc(w.Sentences, func(c Citation) bool {
			return strings.Contains(c.Quote, "aws:SourceArn and aws:SourceAccount") && !strings.HasPrefix(c.Source, "https://docs.aws.amazon.com/IAM/")
		}) {
			t.Errorf("%s: handed %v, and no sentence of its own names both keys: %+v", w.Service, w.Handed, w.Sentences)
		}
	}
	slices.Sort(named)
	if want := []string{"batch.amazonaws.com", "monitoring.rds.amazonaws.com", "scheduler.amazonaws.com", "states.amazonaws.com"}; !slices.Equal(named, want) {
		t.Errorf("%q are read as naming the role's account, want %q", named, want)
	}
}

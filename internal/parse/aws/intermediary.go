package aws

import (
	"slices"
	"strings"
	"sync"

	"github.com/CloudArq-net/cloudarq/internal/eval"
)

// Intermediary is an AWS service that AWS documents as assuming a role for
// identities outside IAM and passing them its session, or acting with the
// session for them. Who those identities are is set in a resource of the
// service's own, a trust anchor, a role alias, an activation, an
// association or a user, which a trust policy does not carry: a role such
// a service can assume is a door, and the policy names only the door.
//
// A service this table does not list is not thereby AWS's own. Nobody
// surveyed it, so what is said of it is what is true of every service:
// who can make it act, or receives its session, is not read.
type Intermediary struct {
	// Service is the service principal, ASCII lower case.
	Service string
	// ActsFor is who the service assumes a role for, in the few words a row
	// of the rings has room for after "for".
	ActsFor string
	// ActsForInFull is who it assumes a role for and what it does with the
	// session, as a grant's note says it after "can assume a role for": can,
	// since whether the service's resource names a role is not in the
	// policy. Each clause is written from Sentences and claims no more.
	ActsForInFull string
	// Sentences are AWS's own, which the reading rests on.
	Sentences []Citation
	// OtherUses are AWS's sentences on the service assuming roles for other
	// purposes too, for whoever names a role to it. Where there are any,
	// whom ActsFor names is one use among others, so no sentence may name
	// it alone, and who can make the service act stays what is not read.
	OtherUses []Citation
}

// HasOtherUses reports whether the row records AWS's sentences on the
// service assuming roles for more than the use it names.
func (i Intermediary) HasOtherUses() bool { return len(i.OtherUses) > 0 }

// Citations are every sentence of AWS's the row rests on: those for the use
// it names, then those for its other uses.
func (i Intermediary) Citations() []Citation {
	return append(slices.Clone(i.Sentences), i.OtherUses...)
}

// Citation is one sentence AWS wrote, verbatim, the page it is on, and the
// date it was read.
type Citation struct {
	Quote  string
	Source string
	Read   string
}

// intermediaries is the table, one row per service, the sentences of each in
// the order its reading follows them. The sentences reach the reader as
// the answer's citations, so a sentence that needs a noun the answer never
// prints is not chosen where AWS says the same in another. It is a Go
// literal, as the parser's other grammar facts are, so that nothing is
// decoded, and nothing can fail to load, inside the WebAssembly engine. No
// row says where its service's callers run: none of the sentences quoted
// confines them to a place, and EKS Pod Identity serves pods on EKS Hybrid
// Nodes, on premises, as well as on Amazon EC2. Transfer Family acts with
// the session and hands it to no one, so its row never says it passes the
// session on.
var intermediaries = []Intermediary{
	{
		Service:       "rolesanywhere.amazonaws.com",
		ActsFor:       "workloads holding a certificate",
		ActsForInFull: "workloads that hold a certificate a trust anchor in the account accepts, and pass them its session",
		Sentences: []Citation{
			{Quote: "To use IAM Roles Anywhere, your workloads must use X.509 certificates issued by your certificate authority (CA).", Source: "https://docs.aws.amazon.com/rolesanywhere/latest/userguide/introduction.html", Read: "2026-09-27"},
			{Quote: "Certificates issued by any trust anchor in the account can be used to assume any target role in that same account, unless you specify conditions in the role's trust policy.", Source: "https://docs.aws.amazon.com/rolesanywhere/latest/userguide/introduction.html", Read: "2026-09-27"},
			{Quote: "Temporary credentials for IAM roles are issued to IAM Roles Anywhere clients via the API method CreateSession.", Source: "https://docs.aws.amazon.com/rolesanywhere/latest/userguide/trust-model.html", Read: "2026-09-27"},
			{Quote: "After validating the signature, IAM Roles Anywhere checks that the certificate was issued by a certificate authority configured as a trust anchor in the account using algorithms defined by public key infrastructure X.509 (PKIX) standards.", Source: "https://docs.aws.amazon.com/rolesanywhere/latest/userguide/trust-model.html", Read: "2026-09-27"},
		},
	},
	{
		Service:       "credentials.iot.amazonaws.com",
		ActsFor:       "devices holding a certificate",
		ActsForInFull: "devices that present an X.509 certificate AWS IoT accepts, and pass them its session",
		Sentences: []Citation{
			{Quote: "AWS IoT Core has a credentials provider that allows you to use the built-in X.509 certificate as the unique device identity to authenticate AWS requests.", Source: "https://docs.aws.amazon.com/iot/latest/developerguide/authorizing-direct-aws.html", Read: "2026-09-27"},
			{Quote: "Configure the IAM role that the credentials provider assumes on behalf of your device.", Source: "https://docs.aws.amazon.com/iot/latest/developerguide/authorizing-direct-aws.html", Read: "2026-09-27"},
			{Quote: "The requested service invokes IAM to validate the signature and authorize the request against access policies attached to the IAM role that you created for the credentials provider.", Source: "https://docs.aws.amazon.com/iot/latest/developerguide/authorizing-direct-aws.html", Read: "2026-09-27"},
		},
	},
	{
		Service:       "ssm.amazonaws.com",
		ActsFor:       "hybrid-activated machines",
		ActsForInFull: "machines registered by a hybrid activation, and pass them its session",
		Sentences: []Citation{
			{Quote: "Non-EC2 (Amazon Elastic Compute Cloud) machines in a hybrid and multicloud environment require an AWS Identity and Access Management (IAM) service role to communicate with the AWS Systems Manager service.", Source: "https://docs.aws.amazon.com/systems-manager/latest/userguide/hybrid-multicloud-service-role.html", Read: "2026-09-27"},
			{Quote: `On a non-EC2 machine, SSM Agent normally gets the needed permissions from the shared credentials file, located at /root/.aws/credentials (Linux and macOS) or %USERPROFILE%\.aws\credentials (Windows Server).`, Source: "https://docs.aws.amazon.com/systems-manager/latest/userguide/ssm-agent-technical-details.html", Read: "2026-09-27"},
			{Quote: "The needed permissions are added to this file during the hybrid activation process.", Source: "https://docs.aws.amazon.com/systems-manager/latest/userguide/ssm-agent-technical-details.html", Read: "2026-09-27"},
			{Quote: "Systems Manager supports on-premises servers, edge devices, and virtual machines running in other cloud environments, including Microsoft Azure.", Source: "https://docs.aws.amazon.com/systems-manager/latest/userguide/systems-manager-hybrid-multicloud.html", Read: "2026-09-27"},
		},
		OtherUses: []Citation{
			{Quote: "When you register a task with a maintenance window, you specify a service role to run the actual task operations. This is the role that the service assumes when it runs tasks on your behalf.", Source: "https://docs.aws.amazon.com/systems-manager/latest/userguide/configuring-maintenance-window-permissions-console.html", Read: "2026-12-27"},
			{Quote: "Using this role, or the Amazon Resource Name (ARN) of an AWS Identity and Access Management (IAM) role, in runbooks allows Automation to perform actions in your environment, such as launch new instances and perform actions on your behalf.", Source: "https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-setup-iam.html", Read: "2026-09-27"},
		},
	},
	{
		Service:       "pods.eks.amazonaws.com",
		ActsFor:       "pods of EKS clusters",
		ActsForInFull: "the pods of an EKS cluster in the account whose service account is associated with it, and pass them its session",
		Sentences: []Citation{
			{Quote: "EKS Pod Identity uses AssumeRole to assume the IAM role before passing the temporary credentials to your pods.", Source: "https://docs.aws.amazon.com/eks/latest/userguide/pod-id-role.html", Read: "2026-09-27"},
			{Quote: "Each EKS Pod Identity association maps a role to a service account in a namespace in the specified cluster.", Source: "https://docs.aws.amazon.com/eks/latest/userguide/pod-identities.html", Read: "2026-09-27"},
			{Quote: "If you have the same application in multiple clusters, you can make identical associations in each cluster without modifying the trust policy of the role.", Source: "https://docs.aws.amazon.com/eks/latest/userguide/pod-identities.html", Read: "2026-09-27"},
			{Quote: "Each Kubernetes service account in a cluster can be associated with one IAM role from the same AWS account as the cluster.", Source: "https://docs.aws.amazon.com/eks/latest/userguide/pod-identities.html", Read: "2026-09-27"},
		},
	},
	{
		Service:       "transfer.amazonaws.com",
		ActsFor:       "Transfer Family users",
		ActsForInFull: "the users of a Transfer Family server, and act with its session for them",
		Sentences: []Citation{
			{Quote: "User role – Allows service-managed users to access the necessary Transfer Family resources. AWS Transfer Family assumes this role in the context of a Transfer Family user ARN.", Source: "https://docs.aws.amazon.com/transfer/latest/userguide/requirements-roles.html", Read: "2026-09-27"},
			{Quote: "When your user sends an authentication request to your server by using a client, your server first confirms that the user has access to the associated SSH private key.", Source: "https://docs.aws.amazon.com/transfer/latest/userguide/create-user.html", Read: "2026-09-27"},
		},
		OtherUses: []Citation{
			{Quote: "Invocation role – For use with Amazon API Gateway as the server's custom identity provider. Transfer Family assumes this role in the context of a Transfer Family server ARN.", Source: "https://docs.aws.amazon.com/transfer/latest/userguide/requirements-roles.html", Read: "2026-09-27"},
			{Quote: "Logging role – Used to log entries into Amazon CloudWatch. Transfer Family uses this role to log success and failure details along with information about file transfers. Transfer Family assumes this role in the context of a Transfer Family server ARN.", Source: "https://docs.aws.amazon.com/transfer/latest/userguide/requirements-roles.html", Read: "2026-09-27"},
			{Quote: "Execution role – Allows a Transfer Family user to call and launch workflows. Transfer Family assumes this role in the context of a Transfer Family workflow ARN.", Source: "https://docs.aws.amazon.com/transfer/latest/userguide/requirements-roles.html", Read: "2026-09-27"},
		},
	},
}

// Intermediaries is the whole table, in its order, for whoever composes
// words from its rows and must hold every row's to the room a sentence has.
func Intermediaries() []Intermediary { return slices.Clone(intermediaries) }

// IntermediaryOf is the row of the service a Service principal names, found
// the way the principal's issuer is: ASCII lower case, since a service
// principal is a DNS name. A spelling no row holds, another partition's
// suffix among them, finds none, and the service reads with the words true
// of every service.
func IntermediaryOf(service string) (Intermediary, bool) {
	service = fold(service)
	for _, i := range intermediaries {
		if i.Service == service {
			return i, true
		}
	}
	return Intermediary{}, false
}

// Workload is an AWS service that AWS documents as assuming a role for a
// resource of the account's own, a Lambda function or an EC2 instance,
// which is given the role by whoever in the account passes it. AWS confines
// passing a role to a service of the role's own account, so a function or
// an instance that receives the session is one of this account's: which
// ones, and who in the account can pass the role or change their code, is
// not read. Where AWS documents the service assuming roles of the same
// trust for other uses too, whom ActsFor names is one use among others, as
// with an intermediary. A row of the held workloads is held to the
// account by its trust's conditions instead, and a row of the linked
// workloads by the role being its service-linked role (linkedWorkloads).
type Workload struct {
	// Service is the service principal, ASCII lower case.
	Service string
	// ActsFor is the account's resources the service assumes a role for,
	// in the few words a row of the rings has room for after "for"; "" on
	// a row of the organisation workloads, whose service acts for the AWS
	// Organization the account is in.
	ActsFor string
	// Role is, on a row of the organisation roles, the name of the role
	// AWS makes; "" on every other row.
	Role string
	// Sentences are AWS's own, which the reading rests on, the one that
	// confines passing a role to the account last.
	Sentences []Citation
	// OtherUses are AWS's sentences on the service assuming roles of the
	// same trust for other purposes, which no sentence above says are
	// passed to the resource ActsFor names.
	OtherUses []Citation
	// AWSMadeAmongOtherUses is whether one of those other uses is a role
	// AWS made for the service, a service-linked role, as a sentence
	// among OtherUses says.
	AWSMadeAmongOtherUses bool
	// Passing is, on a row of the held workloads, what AWS writes of the
	// role being given to the service by passing it, which binds the
	// service to the role's own account whatever the statement letting it
	// in writes (Passed); nil on every other row. A row of the workloads
	// rests on passing too, and its sentences on passing are among
	// Sentences.
	Passing *Passing
	// Handed is whether the row, one of the held workloads, records that
	// the role is passed to the service and no more, so that a condition
	// of the trust can say it acts for somebody else than the role's
	// account.
	Handed bool
	// NamesAccount is whether the page of a Handed row's service shows its
	// requests naming the role's own account in aws:SourceAccount and
	// aws:SourceArn: a condition on either is then met by that account
	// alone. Of any other such service nothing read says whose account they
	// carry, so a condition naming another leaves it not known whom the
	// service acts for, and shuts nobody out.
	NamesAccount bool
	// OthersSetItGoing is whether AWS's pages say that somebody of another
	// account can make a Handed row's service act on what the account set
	// up, as a caller of a public API does; false where they say that no
	// other account can.
	OthersSetItGoing bool
	// PathFirst is whether AWS also makes a role of its own for the
	// service, with the same trust, that serves more than the account it is
	// in. Which of the two a trust is of shows in the role's path alone, so
	// one whose path was not read is not taken as passed.
	PathFirst bool
	// MainAlone is whether the row was read for the partition aws alone, so
	// that in China and for the US government its service is one no row
	// lists (ring.Facts.Elsewhere).
	MainAlone bool
	// TrustedAccess is, on a row of the linked workloads whose service an
	// Organization can give trusted access, what that reaches, as a
	// sentence; "" where it gives the service none.
	TrustedAccess string
}

// Passing is what a row of the held workloads records of its service being
// given the role by passing it.
type Passing struct {
	// To names the service the role is passed to, in the few words a
	// sentence has room for after "pass the role to".
	To string
	// Unread is the sentence that says what the reading leaves unread of
	// who makes the service act for the account's resources, and where.
	Unread string
	// Sentences are AWS's own, that a role is passed to the service and
	// that a role can be passed only to a service of its own account, that
	// one last.
	Sentences []Citation
}

// PassedCitations are every sentence of AWS's a reading of the row resting
// on passing alone, with nothing the trust writes to back it, rests on:
// the row's own, those on passing, then those for its other uses. A row
// that records no passing has none.
func (w Workload) PassedCitations() []Citation {
	if w.Passing == nil {
		return nil
	}
	return append(append(slices.Clone(w.Sentences), w.Passing.Sentences...), w.OtherUses...)
}

// HasOtherUses reports whether the row records AWS's sentences on the
// service assuming roles for more than the use it names.
func (w Workload) HasOtherUses() bool { return len(w.OtherUses) > 0 }

// Citations are every sentence of AWS's the row rests on: those for the use
// it names, then those for its other uses.
func (w Workload) Citations() []Citation {
	return append(slices.Clone(w.Sentences), w.OtherUses...)
}

// passRole is IAM's sentence that confines passing a role to a service of
// the role's own account, on which every workload row rests.
var passRole = Citation{Quote: "You can only use the PassRole permission to pass an IAM role to a service that shares the same AWS account.", Source: "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html", Read: "2026-12-13"}

// workloads is the table of services that assume a role for the account's
// own resources, one row per service. A service is listed only where AWS
// writes that it assumes the role for the resource, that the role must
// trust it, and, in the service's own pages, that the role is given to the
// resource by passing it, so that IAM's sentence confining a passed role
// to its own account reaches the resource. ECS tasks are not listed: ECS's
// page on the task role recommends aws:SourceAccount or aws:SourceArn in
// the role's trust against the confused deputy, as Bedrock's does, so ECS
// is a row of heldWorkloads, whose words say where that condition holds
// it; its row records the role passed to ECS, so it is placed by passing
// as these rows are (Passed). EC2's row rests on IAM's page on roles for
// EC2 instances, which says both that only EC2 instances assume a role
// whose trust names the service and that the role is passed to an
// instance. Bedrock and Config are not listed: they act for the account's
// own resources only where the trust holds aws:SourceAccount or
// aws:SourceArn naming the account, so they are rows of heldWorkloads. So is
// a service of which the pages say that the role is passed to it and no
// more (Handed). CloudTrail is not listed: no sentence says whose trails it
// acts for.
var workloads = []Workload{
	{
		Service: "lambda.amazonaws.com",
		ActsFor: "functions in this account",
		Sentences: []Citation{
			{Quote: "Lambda automatically assumes your execution role when you invoke your function.", Source: "https://docs.aws.amazon.com/lambda/latest/dg/lambda-intro-execution-role.html", Read: "2026-12-13"},
			{Quote: "In order for Lambda to properly assume your execution role, the role's trust policy must specify the Lambda service principal (lambda.amazonaws.com) as a trusted service.", Source: "https://docs.aws.amazon.com/lambda/latest/dg/lambda-intro-execution-role.html", Read: "2026-12-13"},
			{Quote: "PassRole is used when you assign an execution role to a function.", Source: "https://docs.aws.amazon.com/lambda/latest/dg/permissions-user-function.html", Read: "2026-12-13"},
			passRole,
		},
		OtherUses: []Citation{
			{Quote: "Lambda assumes the operator role when performing these management operations, similar to how Lambda assumes an execution role when your Lambda Event Function runs.", Source: "https://docs.aws.amazon.com/lambda/latest/dg/lambda-managed-instances-operator-role.html", Read: "2026-12-13"},
			{Quote: "Lambda uses the service-linked role named AWSServiceRoleForLambda.", Source: "https://docs.aws.amazon.com/lambda/latest/dg/using-service-linked-roles.html", Read: "2026-12-13"},
			{Quote: "The service-linked role trusts the following services to assume the role: lambda.amazonaws.com", Source: "https://docs.aws.amazon.com/lambda/latest/dg/using-service-linked-roles.html", Read: "2026-12-13"},
		},
		AWSMadeAmongOtherUses: true,
	},
	{
		Service: "ec2.amazonaws.com",
		ActsFor: "instances in this account",
		Sentences: []Citation{
			{Quote: "In the role's trust policy, the administrator specifies that only Amazon EC2 instances can assume the role.", Source: "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_switch-role-ec2.html", Read: "2026-12-13"},
			{Quote: "The instance profile contains the role and can provide the role's temporary credentials to an application that runs on the instance.", Source: "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_switch-role-ec2.html", Read: "2026-12-13"},
			{Quote: "To restrict which roles a user can pass to an Amazon EC2 instance, you create a policy that allows the PassRole action.", Source: "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_switch-role-ec2.html", Read: "2026-12-13"},
			passRole,
		},
		// AWSServiceRoleForDeclarativePoliciesEC2Report, which AWS makes in
		// an Organization's accounts for its report on them
		PathFirst: true,
	},
}

// Workloads is the whole table of workload services, in its order.
func Workloads() []Workload { return slices.Clone(workloads) }

// WorkloadOf is the row of the service a Service principal names, found
// as IntermediaryOf finds one: ASCII lower case, and another partition's
// suffix finds none.
func WorkloadOf(service string) (Workload, bool) {
	service = fold(service)
	for _, w := range workloads {
		if w.Service == service {
			return w, true
		}
	}
	return Workload{}, false
}

// sourceAccountIAM are IAM's sentences on what aws:SourceAccount holds,
// on which every held workload row rests.
var sourceAccountIAM = []Citation{
	{Quote: "This key is included in the request context only when the call to your resource is being made directly by an AWS service principal on behalf of a resource for which the configuration triggered the service-to-service request.", Source: "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html", Read: "2026-12-13"},
	{Quote: "The calling service passes the account ID of the original resource to the called service.", Source: "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html", Read: "2026-12-13"},
}

// heldWorkloads is the table of services whose own pages tell the role's
// trust to hold them to the account by aws:SourceAccount or aws:SourceArn,
// as aws.SourceAccounts reads them: each acts for the account's own
// resources where the trust holds every request to it so, and a row that
// records no passing assumes a role for a resource of whichever account a
// request comes from otherwise. A service is listed only where its own
// pages say it assumes the role and tell the role's trust to name the
// account by one of those keys. Such a row is never one of the workloads:
// without the condition, the words of the row say nothing of whose
// resource the service acts for. A service not listed, nor among the handed
// ones (handedText), is never held, whatever its trust's conditions say.
// CloudTrail is not listed:
// its page on the confused deputy recommends the keys in resource
// policies, and its page on the role it assumes to deliver to CloudWatch
// Logs gives that role a trust with neither key and no sentence on them.
// Bedrock's row names no kind of resource: its sentence is on model
// customization jobs, and Bedrock assumes roles for other resources too.
// Glue's and SageMaker's rows name none either, for the same reason:
// Glue's sentence is on its data quality roles, SageMaker's on its
// training jobs, and each assumes roles for other resources too. VPC Flow
// Logs' row names flow logs: its page says the source account is the
// flow log's owner.
// ECS's row rests on its page on the task role, which says the role must
// trust ecs-tasks.amazonaws.com, that its permissions are vended to the
// task's containers, that its trust names the account that launches the
// tasks, and recommends aws:SourceAccount or aws:SourceArn against the
// confused deputy; its other use is the task execution role, which ECS
// itself uses and the task's containers do not. ECS also writes that a role
// is passed to it, and the Service Authorization Reference's table for ECS
// lists iam:PassRole, with iam:PassedToService ecs-tasks.amazonaws.com,
// beside the actions that register a task definition and run a task, and
// IAM writes that only a user allowed to pass a role can pass it; so ECS
// tasks are bound to the account's own tasks by IAM's rule on passing
// whatever their statement writes (Passed), and act for them by it, as
// Lambda's functions do, unless the statement's conditions name only
// other accounts, or need aws:SourceAccount present and refuse the
// account's own in it, which then admit none of their requests
// (SourceReading.ShutsOut). Config's, Bedrock's, SageMaker's and VPC Flow
// Logs' rows record no passing: their pages were not read for it, nor for
// who besides the account can use them. Glue's records none either, for its
// row among the handed ones does, which stands first where it was read
// (ring.Facts.Held).
var heldWorkloads = []Workload{
	{
		Service: "config.amazonaws.com",
		ActsFor: "configuration recorders in this account",
		Sentences: append([]Citation{
			{Quote: "AWS Config assumes the role that you assign to it to write to your S3 bucket, publish to your SNS topic, and make Describe or List API requests to get configuration details for your AWS resources.", Source: "https://docs.aws.amazon.com/config/latest/developerguide/iamrole-permissions.html", Read: "2026-12-13"},
			{Quote: "You can use the AWS:SourceAccount condition in the IAM Role Trust relationship above to restrict the Config service principal to only interact with the AWS IAM Role when performing operations on behalf of specific accounts.", Source: "https://docs.aws.amazon.com/config/latest/developerguide/iamrole-permissions.html", Read: "2026-12-13"},
			{Quote: "When using the AWS Config service principal, the AWS:SourceArn property will always be set to arn:aws:config:sourceRegion:sourceAccountID:* where sourceRegion is the region of the customer managed configuration recorder and sourceAccountID is the ID of the account containing the customer managed configuration recorder.", Source: "https://docs.aws.amazon.com/config/latest/developerguide/iamrole-permissions.html", Read: "2026-12-13"},
		}, sourceAccountIAM...),
	},
	{
		Service: "bedrock.amazonaws.com",
		ActsFor: "resources in this account",
		Sentences: append([]Citation{
			{Quote: "You can optionally restrict the scope of the permission for cross-service confused deputy prevention by using one or more global condition context keys with the Condition field.", Source: "https://docs.aws.amazon.com/bedrock/latest/userguide/model-customization-iam-role.html", Read: "2026-12-13"},
			{Quote: "Set the aws:SourceAccount value to your account ID.", Source: "https://docs.aws.amazon.com/bedrock/latest/userguide/model-customization-iam-role.html", Read: "2026-12-13"},
		}, sourceAccountIAM...),
	},
	{
		Service: "ecs-tasks.amazonaws.com",
		ActsFor: "tasks in this account",
		Sentences: append([]Citation{
			{Quote: "The IAM task role must have a trust policy that specifies the ecs-tasks.amazonaws.com service.", Source: "https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html", Read: "2026-12-15"},
			{Quote: "The permissions granted in the IAM role are vended to containers running in the task.", Source: "https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html", Read: "2026-12-15"},
			{Quote: "Replace the Region identifier and specify the AWS account number that you use when launching tasks.", Source: "https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html", Read: "2026-12-15"},
			{Quote: "When creating your task IAM role, we recommend that you use the aws:SourceAccount or aws:SourceArn condition keys in the trust relationship policy associated with the role to scope the permissions further to prevent the confused deputy security issue.", Source: "https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html", Read: "2026-12-15"},
		}, sourceAccountIAM...),
		OtherUses: []Citation{
			{Quote: "The task execution role grants the Amazon ECS container and Fargate agents permission to make AWS API calls on your behalf.", Source: "https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task_execution_IAM_role.html", Read: "2026-12-15"},
			{Quote: "These permissions are made available to the agent running on your instance by Amazon ECS periodically sending it the role's temporary credentials, but they aren't directly accessible by the containers in the task.", Source: "https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task_execution_IAM_role.html", Read: "2026-12-15"},
		},
		Passing: &Passing{
			To:     "ECS",
			Unread: "Who can start or trigger such a task, and on whose hosts it runs, is not read.",
			Sentences: []Citation{
				{Quote: "If you receive an error that you're not authorized to perform the iam:PassRole action, your policies must be updated to allow you to pass a role to Amazon ECS.", Source: "https://docs.aws.amazon.com/AmazonECS/latest/developerguide/security_iam_troubleshoot.html", Read: "2026-12-19"},
				{Quote: "To pass a role (and its permissions) to an AWS service, a user must have permissions to pass the role to the service.", Source: "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html", Read: "2026-12-19"},
				passRole,
			},
		},
	},
	{
		Service: "glue.amazonaws.com",
		ActsFor: "resources in this account",
		Sentences: append([]Citation{
			{Quote: "AWS Glue sets aws:SourceArn to your catalog's ARN or a table's ARN, and aws:SourceAccount to your account ID.", Source: "https://docs.aws.amazon.com/glue/latest/dg/data-quality-authorization.html", Read: "2026-12-19"},
		}, sourceAccountIAM...),
	},
	{
		Service: "sagemaker.amazonaws.com",
		ActsFor: "resources in this account",
		Sentences: append([]Citation{
			{Quote: "The following example shows how you can use the aws:SourceArn global condition key to prevent the cross-service confused deputy problem for SageMaker training jobs created by account number 123456789012 in the us-west-2 Region.", Source: "https://docs.aws.amazon.com/sagemaker/latest/dg/security-confused-deputy-prevention.html", Read: "2026-12-19"},
		}, sourceAccountIAM...),
	},
	{
		Service: "vpc-flow-logs.amazonaws.com",
		ActsFor: "flow logs in this account",
		Sentences: append([]Citation{
			{Quote: "We recommend that you use the aws:SourceAccount and aws:SourceArn condition keys to protect yourself against the confused deputy problem.", Source: "https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-iam-role.html", Read: "2026-12-19"},
			{Quote: "The source account is the owner of the flow log and the source ARN is the flow log ARN.", Source: "https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-iam-role.html", Read: "2026-12-19"},
		}, sourceAccountIAM...),
	},
}

// handedText is the table, as rowsIn reads one, of the services whose own
// pages say that a role is passed to them, and of which no more was read
// (Workload.Handed), but for the few whose page shows their requests naming
// the role's own account (Workload.NamesAccount): each acts for the
// account's own resources also where the trust writes no condition on
// aws:SourceAccount or aws:SourceArn, since IAM lets only the role's own
// account pass it. A service is listed only where its pages were read for
// who besides the account can use it: another account it shares with, and
// people who sign in to it. Where one of them can get the role's access,
// or choose what runs with it, it is not listed: CodeBuild, for one, can
// build a pull request anybody opens. A row's sentence on passing names no
// kind of resource, and Glue's has one on what its data quality runs send,
// and none on its other uses.
const handedText = `
aws:apigateway: resources in this account
apigateway/latest/developerguide/security_iam_troubleshoot API Gateway
aws:batch: resources in this account
batch/latest/userguide/security_iam_troubleshoot AWS Batch
= batch/latest/userguide/cross-service-confused-deputy-prevention The following examples shows how you can use the aws:SourceArn and aws:SourceAccount global condition context keys in AWS Batch to prevent the confused deputy problem.
aws:batchoperations.s3: resources in this account
AmazonS3/latest/userguide/batch-ops-iam-role-policies The same entity that creates the job must also have the iam:PassRole permission to pass the AWS Identity and Access Management (IAM) role that's specified for the job to Batch Operations.
aws:events: resources in this account
eventbridge/latest/userguide/eb-use-identity-based EventBridge requires this permission to pass an invocation role to EventBridge to invoke the target of a rule.
aws:glue: resources in this account
glue/latest/dg/security_iam_troubleshoot AWS Glue
glue/latest/dg/data-quality-authorization AWS Glue sets aws:SourceArn to your catalog's ARN or a table's ARN, and aws:SourceAccount to your account ID.
aws:monitoring.rds: resources in this account
AmazonRDS/latest/UserGuide/USER_Monitoring.OS.Enabling The user that enables Enhanced Monitoring must be granted the PassRole permission.
= AmazonRDS/latest/UserGuide/USER_Monitoring.OS.Enabling The following example uses the aws:SourceArn and aws:SourceAccount global condition context keys in a trust policy to prevent the confused deputy problem.
aws:s3: resources in this account
AmazonS3/latest/userguide/security_iam_troubleshoot Amazon S3
aws:scheduler: resources in this account
scheduler/latest/UserGuide/security_iam_troubleshoot EventBridge Scheduler
= scheduler/latest/UserGuide/cross-service-confused-deputy-prevention The following example shows how you can use the aws:SourceArn and aws:SourceAccount global condition context keys in your execution role trust policy to prevent the confused deputy problem:
aws:states: resources in this account
step-functions/latest/dg/security_iam_troubleshoot Step Functions
= step-functions/latest/dg/procedure-create-iam-role Here's an example of a trusted policy that shows how you can use aws:SourceArn and aws:SourceAccount with Step Functions to prevent the confused deputy issue.
`

// passedTo is the sentence AWS's guides write of a service on their page of
// what to do where IAM refuses, up to the name the guide calls it by.
const passedTo = "If you receive an error that you're not authorized to perform the iam:PassRole action, your policies must be updated to allow you to pass a role to "

// setGoingByOthers are the services of handedText that somebody of another
// account can make act. testdata/aws-services/handed.json holds what AWS's
// pages say of each on it.
var setGoingByOthers = []string{"apigateway.amazonaws.com", "events.amazonaws.com", "glue.amazonaws.com", "s3.amazonaws.com"}

// handedWorkloads are the rows handedText holds, in its order.
var handedWorkloads = sync.OnceValue(func() []Workload {
	rows := rowsIn(handedText, append([]Citation{passRole}, sourceAccountIAM...))
	for i := range rows {
		rows[i].Handed = true
		rows[i].OthersSetItGoing = slices.Contains(setGoingByOthers, rows[i].Service)
	}
	return rows
})

// rowsIn reads the rows of a table written as a text: a line of a service,
// a colon and what it acts for, and below it a line for each sentence of
// AWS's own the row rests on, a page of its documentation and the sentence,
// or the name the sentence passedTo begins ends with, which has no full stop;
// after an equals sign too where the page shows the service naming the role's
// account (Workload.NamesAccount); and, after a star, what trusted access
// reaches (Workload.TrustedAccess). A service written with aws: before it
// is one whose row was read for that partition alone (Workload.MainAlone).
// Every row rests on the shared sentences too, after its own. Every sentence
// was on its page on 2026-12-27, when scripts/aws-services/check.py read
// them all.
//
// A text and not Go's rows, since AWS has some 150 services a role is passed
// to and the browser's module holds each table whole: a row of Go took about
// 170 bytes of the module compressed, 40 of them its words. A table is read
// once, at its first use, and nothing in it can fail to load:
// TestTheTextsHoldTheirTables holds each line to one of the four.
func rowsIn(text string, shared []Citation) []Workload {
	var rows []Workload
	for line := range strings.Lines(text[1:]) {
		first, words, _ := strings.Cut(strings.TrimSuffix(line, "\n"), " ")
		if name, ok := strings.CutSuffix(first, ":"); ok {
			name, mainAlone := strings.CutPrefix(name, "aws:")
			rows = append(rows, Workload{Service: name + ".amazonaws.com", ActsFor: words, MainAlone: mainAlone})
			continue
		}
		row := &rows[len(rows)-1]
		switch first {
		case "*":
			row.TrustedAccess = words
			continue
		case "=":
			row.NamesAccount = true
			first, words, _ = strings.Cut(words, " ")
		}
		if !strings.HasSuffix(words, ".") && !strings.HasSuffix(words, ":") {
			words = passedTo + words + "."
		}
		row.Sentences = append(row.Sentences, Citation{Quote: words, Source: "https://docs.aws.amazon.com/" + first + ".html", Read: "2026-12-27"})
	}
	for i := range rows {
		rows[i].Sentences = append(rows[i].Sentences, shared...)
	}
	return rows
}

// sourceOrganisationIAM are IAM's sentences on what aws:SourceOrgID holds,
// on which a handed service rests, beside its row's, where a condition on
// that key holds it to an AWS Organization.
var sourceOrganisationIAM = []Citation{
	{Quote: "This key is included in the request context only when the call to your resource is being made directly by an AWS service principal on behalf of a resource owned by an account which is a member of an organization.", Source: "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html", Read: "2026-12-27"},
	{Quote: "The calling service passes the organization ID of the original resource to the called service.", Source: "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html", Read: "2026-12-27"},
}

// HeldToOrganisation is the row of a handed service, found as WorkloadOf
// finds one, as it stands where a condition on aws:SourceOrgID holds the
// service to an AWS Organization: with IAM's sentences on that key last.
func HeldToOrganisation(service string) (Workload, bool) {
	w, ok := rowOf(handedWorkloads(), service)
	w.Sentences = slices.Concat(w.Sentences, sourceOrganisationIAM)
	return w, ok
}

// HeldWorkloads is the whole table of held workload services, in its order.
func HeldWorkloads() []Workload { return slices.Clone(heldWorkloads) }

// HandedWorkloads is the whole table of the services a role is handed to,
// in its order.
func HandedWorkloads() []Workload { return slices.Clone(handedWorkloads()) }

// HandedWorkloadOf is the row of the handed service a Service principal
// names, found as WorkloadOf finds one.
func HandedWorkloadOf(service string) (Workload, bool) { return rowOf(handedWorkloads(), service) }

// HeldWorkloadOf is the row of the service a Service principal names, found
// as WorkloadOf finds one.
func HeldWorkloadOf(service string) (Workload, bool) {
	service = fold(service)
	for _, w := range heldWorkloads {
		if w.Service == service {
			return w, true
		}
	}
	return Workload{}, false
}

// Passed reports whether a row of the tables records that the role is given
// to service by passing it, found as WorkloadOf finds a row: every row of
// the workloads, whose sentences on passing are among its own, a row of the
// held workloads that records Passing, and a handed one. IAM's rule that
// "You can only use the PassRole permission to pass an IAM role to a
// service that shares the same AWS account." (passRole) then binds the
// service to the role's own account, whatever the statement letting it in
// writes.
func Passed(service string) bool {
	if _, ok := WorkloadOf(service); ok {
		return true
	}
	_, handed := HandedWorkloadOf(service)
	w, _ := HeldWorkloadOf(service)
	return handed || w.Passing != nil
}

// PathFirst reports whether the row of the workloads for service says that
// a role on AWS's own path has the trust of one passed to it
// (Workload.PathFirst).
func PathFirst(service string) bool {
	w, _ := WorkloadOf(service)
	return w.PathFirst
}

// serviceLinkedIAM are IAM's sentences on a role AWS made for one of its
// services, on which every linked workload row rests: the service alone
// assumes it, as far as its trust says, which the engine reads too, and
// nobody in the account can edit what the service wrote.
var serviceLinkedIAM = []Citation{
	{Quote: "The linked service defines the permissions of its service-linked roles, and unless defined otherwise, only that service can assume the roles.", Source: "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create-service-linked-role.html", Read: "2026-12-19"},
	{Quote: "An IAM administrator can view, but not edit the permissions for service-linked roles.", Source: "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create-service-linked-role.html", Read: "2026-12-19"},
}

// trustedAccess is the sentence of AWS Organizations' page on the services
// it works with that says what trusted access gives a service. Its table
// lists each service that works with an Organization and whether it
// supports trusted access, through which the service acts across the
// Organization's accounts, for its management account or a delegated
// administrator, by the service-linked roles it makes in them. Every
// linked workload row rests on it last, the table having no row for the
// row's service; and every organisation workload row, beside what its
// service's row there says trusted access lets it do, or, for AWS
// Organizations itself, which has no row, what it provisions its own role
// in every member account for.
var trustedAccess = Citation{Quote: "You can enable a compatible AWS service to perform operations across all of the AWS accounts in your organization.", Source: "https://docs.aws.amazon.com/organizations/latest/userguide/orgs_integrate_services_list.html", Read: "2026-12-19"}

// linkedText is the table, as rowsIn reads one, of services that act
// through their service-linked role for the account's own resources alone,
// one row per service. A service-linked role is AWS's own: IAM keeps its
// path for AWS and lets nobody in the account edit its trust, and the
// engine holds the path to a trust admitting the service alone. Who makes
// such a role's service act is not a trust policy's, and is not the
// account's alone for every service: one an Organization gives trusted
// access acts in every account of it for the management account or a
// delegated administrator, which a reseller or a managed service provider
// may run ("When you enable access, the trusted service can create an IAM
// role called a service-linked role in every account in your organization
// whenever that role is needed.",
// https://docs.aws.amazon.com/organizations/latest/userguide/orgs_integrate_services.html,
// read 2026-12-19). CloudFormation's StackSets are one such: "After trusted
// access is activated, when you create a StackSet with service-managed
// permissions, CloudFormation creates both the necessary service-linked
// role and a service role named stacksets-exec-* in the target (member)
// accounts."
// (https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/stacksets-orgs-activate-trusted-access.html,
// read 2026-12-19). So the rule is not every service-linked role. A service
// is listed only where its own pages say what it uses its service-linked
// role for, a resource of the account or the account itself; no
// Organization makes it act across accounts through that role, since the
// table trustedAccess heads (read 2026-12-19) has no row for it, has one
// without trusted access, as EventBridge's, or one whose access reaches
// another role, as EKS's (TrustedAccess); and it is not AWS Organizations
// itself. EventBridge's row there is on sending events between accounts,
// and EKS's is its dashboard's. A row of another table for the same service
// is of a role the account made: Lambda's functions, Batch and EventBridge
// are passed theirs, and IAM Roles Anywhere hands its session to whoever
// holds a certificate. A service not listed keeps the words true of every
// service, and these for their reasons: Trusted Advisor, IAM Identity
// Center, CloudTrail, CloudFormation's StackSets in a member account and
// AWS Organizations itself, which act through their own roles for the
// Organization the account is in (organisationWorkloads); and AWS Config
// and GuardDuty, each a row of that table with trusted access.
const linkedText = `
autoscaling: Auto Scaling groups in this account
autoscaling/ec2/userguide/autoscaling-service-linked-role Amazon EC2 Auto Scaling uses service-linked roles for the permissions that it requires to call other AWS services on your behalf.
autoscaling/ec2/userguide/autoscaling-service-linked-role This role is automatically assigned to your Auto Scaling groups unless you specify a different service-linked role.
aws:batch: resources in this account
batch/latest/userguide/using-service-linked-roles-batch-general AWS Batch uses the service-linked role named AWSServiceRoleForBatch – Allows AWS Batch to create and manage AWS resources on your behalf.
ecs: clusters in this account
AmazonECS/latest/developerguide/using-service-linked-roles-for-clusters Amazon ECS uses the service-linked role named AWSServiceRoleForECS – Role to allow Amazon ECS to manage your cluster.
aws:eks: clusters in this account
eks/latest/userguide/using-service-linked-roles-eks The role allows Amazon EKS to manage clusters in your account.
eks/latest/userguide/cluster-dashboard-orgs When you enable trusted access through the EKS console, the system automatically creates the AWSServiceRoleForAmazonEKSDashboard service-linked role.
* AWS Organizations can give the service trusted access for its dashboard, which acts through another role, so no management account or delegated administrator makes it act through this one.
elasticache: clusters in this account
AmazonElastiCache/latest/dg/using-service-linked-roles They include all the permissions that the service requires to call AWS services on behalf of your clusters.
AmazonElastiCache/latest/dg/using-service-linked-roles Only Amazon ElastiCache can assume these roles, and only these roles can use the predefined permissions policy.
elasticfilesystem: file systems in this account
efs/latest/ug/using-service-linked-roles Amazon EFS uses the service-linked role named AWSServiceRoleForAmazonElasticFileSystem to allow Amazon EFS to call and manage AWS resources on behalf of your EFS file systems.
elasticloadbalancing: load balancers in this account
elasticloadbalancing/latest/userguide/elb-service-linked-roles Elastic Load Balancing uses the service-linked role named AWSServiceRoleForElasticLoadBalancing to call other AWS services on your behalf.
elasticloadbalancing/latest/userguide/elb-service-linked-roles Elastic Load Balancing creates this role for you when you create a load balancer, when you create a Gateway Load Balancer target group, or when you create a Network Load Balancer target group that uses QUIC connection ID encryption.
aws:events: alarm actions in this account
AmazonCloudWatch/latest/monitoring/using-service-linked-roles CloudWatch uses this service-linked role to perform Amazon EC2 alarm actions.
kafka: clusters, network interfaces and VPC endpoints in this account
msk/latest/developerguide/slr-permissions Amazon MSK uses this role to access your resources and perform operations such as:
msk/latest/developerguide/slr-permissions create and manage network interfaces in the customer account that make cluster brokers accessible to clients in the customer VPC.
msk/latest/developerguide/slr-permissions manage VPC endpoints in the customer account that make cluster brokers accessible to clients in the customer VPC using AWS PrivateLink.
msk/latest/developerguide/aws-access-mult-vpc Multi-VPC private connectivity for Amazon MSK is a connectivity option that enables you to connect Apache Kafka clients that are hosted in different Virtual Private Clouds (VPCs) and AWS accounts to a MSK cluster.
aws:lambda: managed instances in this account
lambda/latest/dg/using-service-linked-roles Lambda uses the service-linked role named AWSServiceRoleForLambda.
aws-managed-policy/latest/reference/AWSLambdaServiceRolePolicy Allows Lambda to describe and terminate managed instances from EC2 on your behalf.
ops.apigateway: APIs, custom domain names and VPC links in this account
apigateway/latest/developerguide/using-service-linked-roles API Gateway uses the service-linked role named AWSServiceRoleForAPIGateway – Allows API Gateway to access Elastic Load Balancing, Amazon Data Firehose, and other service resources on your behalf.
apigateway/latest/developerguide/using-service-linked-roles Navigate to the API, custom domain name, or VPC link that uses the service-linked role.
rds: DB instances in this account
AmazonRDS/latest/UserGuide/UsingWithRDS.IAM.ServiceLinkedRoles Amazon RDS uses the service-linked role named AWSServiceRoleForRDS to allow Amazon RDS to call AWS services on behalf of your DB instances.
aws:rolesanywhere: metrics and private certificate authorities of this account
rolesanywhere/latest/userguide/using-service-linked-roles IAM Roles Anywhere uses the service-linked role named AWSServiceRoleForRolesAnywhere which allows IAM Roles Anywhere to publish CloudWatch metrics and check the configuration of AWS Private CA in your account.
support: support of this account
awssupport/latest/user/using-service-linked-roles-sup Only Support tools can assume this role, which exists within your AWS account.
awssupport/latest/user/using-service-linked-roles-sup This policy allows Support to provide billing, administrative, and technical support for your account.
`

// linkedWorkloads are the rows linkedText holds, each resting, after its
// service's own sentences, on those of linkedSentences.
var linkedWorkloads = sync.OnceValue(func() []Workload { return rowsIn(linkedText, linkedSentences(nil)) })

// linkedSentences are own, the sentences of a service acting through its
// service-linked role for the account, then IAM's on such roles, then
// Organizations' on trusted access.
func linkedSentences(own []Citation) []Citation {
	return slices.Concat(own, serviceLinkedIAM, []Citation{trustedAccess})
}

// LinkedWorkloads is the whole table of linked workload services, in its
// order.
func LinkedWorkloads() []Workload { return slices.Clone(linkedWorkloads()) }

// LinkedWorkloadOf is the row of the service a Service principal names,
// found as WorkloadOf finds one.
func LinkedWorkloadOf(service string) (Workload, bool) {
	return rowOf(linkedWorkloads(), service)
}

// delegatedAdministrator is the sentence of AWS Organizations' page on
// delegated administrators that says who, beside its management account,
// a service the Organization gives trusted access acts across its
// accounts for: a member account of the Organization, registered as the
// service's administrator.
var delegatedAdministrator = Citation{Quote: "These services enable you to register one or more member accounts as administrators that can manage all of the organization's accounts used in the service.", Source: "https://docs.aws.amazon.com/organizations/latest/userguide/orgs_integrate_delegated_admin.html", Read: "2026-12-19"}

// organisationText is the table, as rowsIn reads one, of services that act
// through their service-linked role for the AWS Organization the role's
// account is in, one row per service. Whoever makes such a service act
// through its role is in that Organization: the account itself, which is a
// member, and, across the Organization's accounts, its management account,
// which alone gives a service trusted access, or a member account
// registered as the service's delegated administrator. A service is listed
// only where its own pages say what it uses its service-linked role for;
// AWS Organizations' table of the services that work with it lists it with
// trusted access, as its row's sentence there says, or it is AWS
// Organizations itself, which provisions its role in every member account
// for the Organization; and nothing read of the service lets an account
// outside the Organization make it act. AWS Config and GuardDuty are rows
// of that table with trusted access and are not listed: each lets an
// account outside the Organization act for this one (outsideWays). Nor is EKS, a row of that table with trusted access:
// the row is its dashboard's, which acts through a role of another service
// principal, and nothing read lets the Organization make EKS act through
// its own (linkedWorkloads). A role on IAM's path for one of these services
// in an account read in no Organization, or where nobody said which, is a
// service like any other, but for a service the table of standalone
// workloads lists, which acts for the account alone where AWS answered that
// it is in none (standaloneText). Trusted Advisor's role in a member
// account serves the account that pays for it, which in an Organization is
// its management account: "This account has the role of a payer account and
// is responsible for paying all charges accrued by the accounts in its
// organization."
// (https://docs.aws.amazon.com/organizations/latest/userguide/orgs_getting-started_concepts.html,
// read 2026-12-19).
const organisationText = `
aws:cloudtrail:
awscloudtrail/latest/userguide/using-service-linked-roles-create-slr-for-org-trails This service linked role is used for supporting organization trails and organization event data stores.
organizations/latest/userguide/services-that-can-integrate-cloudtrail AWS CloudTrail requires trusted access with AWS Organizations to work with organization trails and organization event data stores.
aws:context.cloudtrail:
awscloudtrail/latest/userguide/using-service-linked-roles-create-slr-for-context-management This service linked role is used for managing CloudTrail Event Context and EventBridge rules.
awscloudtrail/latest/userguide/cloudtrail-lake-organizations You can create an organization event data store by using either the management account or the delegated administrator account.
aws:member.org.stacksets.cloudformation:
AWSCloudFormation/latest/UserGuide/stacksets-orgs-activate-trusted-access With trusted access activated, the management account and delegated administrator accounts can create and manage service-managed StackSets for their organization.
AWSCloudFormation/latest/UserGuide/stacksets-orgs-delegated-admin To be registered as a delegated administrator for your organization, your member account must be in the organization.
organizations:
organizations/latest/userguide/orgs_integrate_services To make all of this possible, when you create an account in an organization or you accept an invitation to join your existing account to an organization, AWS Organizations provisions the member account with a service-linked role named AWSServiceRoleForOrganizations.
organizations/latest/userguide/orgs_integrate_services The role has permissions that allow AWS Organizations to create service-linked roles for other AWS services.
aws:resource-explorer-2:
resource-explorer/latest/userguide/security_iam_service-linked-roles This role grants permissions to the Resource Explorer service to view resources and AWS CloudTrail events in your AWS account on your behalf and to index those resources to support searching.
resource-explorer/latest/userguide/manage-service-multi-account Resource Explorer supports only 1 delegated administrator who performs similar actions to the management account.
aws:servicequotas:
organizations/latest/userguide/services-that-can-integrate-servicequotas The following service-linked role is automatically created in your organization's management account when you enable trusted access.
servicequotas/latest/userguide/organization-templates You can only use quota request templates with AWS accounts that are members of an organization managed by AWS Organizations.
sso:
singlesignon/latest/userguide/using-service-linked-roles IAM Identity Center uses the service-linked role named AWSServiceRoleForSSO to grant IAM Identity Center permissions to manage AWS resources, including IAM roles, policies, and SAML IdP on your behalf.
organizations/latest/userguide/orgs_integrate_services_list Users can sign in to the AWS access portal with their corporate credentials and access resources in their assigned management account or member accounts.
aws:stacksets.cloudformation:
AWSCloudFormation/latest/UserGuide/stacksets-orgs-activate-trusted-access This action allows CloudFormation to create a service-linked role in the management account.
AWSCloudFormation/latest/UserGuide/stacksets-orgs-delegated-admin To be registered as a delegated administrator for your organization, your member account must be in the organization.
trustedadvisor:
awssupport/latest/user/using-service-linked-roles-ta Trusted Advisor uses this role to check your usage across AWS and to provide recommendations to improve your AWS environment.
awssupport/latest/user/using-service-linked-roles-ta Also, if you disable Trusted Advisor for a member account, then the separate payer account is also affected, which means you won't receive Trusted Advisor checks that identify ways to save costs.
organizations/latest/userguide/orgs_integrate_services_list Run Trusted Advisor checks for all of the AWS accounts in your organization.
`

// OutsideWay is an AWS service that lets an account outside the AWS
// Organization act for the account its service-linked role is in, by a step
// the account takes: Where says which, and Sentence is AWS's on it. So the
// table of organisation workloads does not list the service.
type OutsideWay struct {
	Service  string
	Where    string
	Sentence Citation
}

// outsideWays is the table of such services, one row a service.
var outsideWays = []OutsideWay{
	{"config.amazonaws.com", "where this account authorized it to collect what AWS Config records", Citation{Quote: "A source account can be an individual account or an organization in AWS Organizations.", Source: "https://docs.aws.amazon.com/config/latest/developerguide/aggregate-data.html", Read: "2026-12-19"}},
	{"guardduty.amazonaws.com", "where this account accepted its invitation", Citation{Quote: "To manage accounts outside of your organization, you can use the legacy invitation method.", Source: "https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_invitations.html", Read: "2026-12-19"}},
}

// OutsideWayOf is the row of the service a Service principal names, found
// as WorkloadOf finds one.
func OutsideWayOf(service string) (OutsideWay, bool) {
	service = fold(service)
	i := slices.IndexFunc(outsideWays, func(w OutsideWay) bool { return w.Service == service })
	if i < 0 {
		return OutsideWay{}, false
	}
	return outsideWays[i], true
}

// organisationWorkloads are the rows organisationText holds, each resting,
// after its service's own sentences, on IAM's on service-linked roles, then
// Organizations' on trusted access and on delegated administrators.
var organisationWorkloads = sync.OnceValue(func() []Workload {
	return rowsIn(organisationText, append(linkedSentences(nil), delegatedAdministrator))
})

// OrganisationWorkloads is the whole table of organisation workload
// services, in its order.
func OrganisationWorkloads() []Workload { return slices.Clone(organisationWorkloads()) }

// OrganisationWorkloadOf is the row of the service a Service principal
// names, found as WorkloadOf finds one.
func OrganisationWorkloadOf(service string) (Workload, bool) {
	return rowOf(organisationWorkloads(), service)
}

// organisationRoles is the table of services that act in the member
// accounts of an AWS Organization through one role AWS makes in the account
// that manages it, named as Role says, which a role of each member account
// trusts by its ARN. IAM keeps the path /aws-service-role/ for the roles
// AWS makes, so the ARN names AWS's own and no other. Whoever makes the
// service act through it is in the Organization: its management account, or
// a member account registered as the service's delegated administrator.
var organisationRoles = sync.OnceValue(func() []Workload {
	rows := rowsIn(organisationRoleText, append(linkedSentences(nil), delegatedAdministrator))
	for i := range rows {
		rows[i].Role, rows[i].ActsFor = rows[i].ActsFor, ""
	}
	return rows
})

// organisationRoleText is that table, as rowsIn reads one, with the name of
// the role AWS makes where another table says what a service acts for.
const organisationRoleText = `
aws:stacksets.cloudformation: AWSServiceRoleForCloudFormationStackSetsOrgAdmin
AWSCloudFormation/latest/UserGuide/stacksets-orgs-activate-trusted-access The management account uses the AWSServiceRoleForCloudFormationStackSetsOrgAdmin service-linked role.
AWSCloudFormation/latest/UserGuide/stacksets-orgs-activate-trusted-access With trusted access activated, the management account and delegated administrator accounts can create and manage service-managed StackSets for their organization.
AWSCloudFormation/latest/UserGuide/stacksets-orgs-delegated-admin To be registered as a delegated administrator for your organization, your member account must be in the organization.
`

// OrganisationRoles is the whole table of organisation roles, in its order.
func OrganisationRoles() []Workload { return slices.Clone(organisationRoles()) }

// OrganisationRoleOf is the row whose role, in the account management,
// which manages the Organization, a term of AWS principals holds every
// caller to: by aws:PrincipalArn alone, exactly its ARN, under no other
// account; nil where there is none, or management is "".
func OrganisationRoleOf(term eval.Term, management string) *Workload {
	arn, account := eval.ShapeOf(term[arnClaim]), eval.ShapeOf(term[accountClaim])
	if management == "" || arn.Kind != eval.ShapeExact || term[accountClaim] != nil && account.Text != management {
		return nil
	}
	for _, w := range organisationRoles() {
		if arn.Text == "arn:aws:iam::"+management+":role/aws-service-role/"+w.Service+"/"+w.Role {
			return &w
		}
	}
	return nil
}

// rowOf is the row of table whose service a Service principal names, found
// as WorkloadOf finds one.
func rowOf(table []Workload, service string) (Workload, bool) {
	service = fold(service)
	for _, w := range table {
		if w.Service == service {
			return w, true
		}
	}
	return Workload{}, false
}

// notInAnOrganization is AWS Organizations' answer to an account in no
// Organization asking which one it is in, the error a scan's collector
// records as not-a-member: the account's own word, through AWS, that no
// Organization holds it.
var notInAnOrganization = Citation{Quote: "Your account isn't a member of an organization.", Source: "https://docs.aws.amazon.com/organizations/latest/APIReference/API_DescribeOrganization.html", Read: "2026-12-20"}

// standaloneText is the table, as rowsIn reads one, of the services the
// table of organisation workloads lists that act through their
// service-linked role for the account alone where AWS answered that the
// account is in no Organization (notInAnOrganization), one row per service.
// A service is listed only where its own pages say what it uses its role
// for, and every way they give it to act across accounts needs the account
// in an Organization, as its row's sentences say: so in an account in none,
// whoever makes it act through its role does so for that account, as a
// linked workload's service does (linkedText). Trusted Advisor's role in a
// member account serves "the separate payer account", which is the
// management account of an Organization; and its two features that act
// across accounts, organizational view and Trusted Advisor Priority, each
// need one. Resource Explorer's views are shared with other accounts "with
// only AWS accounts in its own organization"
// (https://docs.aws.amazon.com/ram/latest/userguide/shareable.html, read
// 2026-12-27), through AWS RAM and not through this role. AWS
// Organizations' own role is for the Organization alone, and IAM Identity
// Center may have an instance in an account in none, which nothing read
// says whom it serves: both stay services like any other there. An account
// whose Organization was refused or not read is no account in none, and
// every row's service is a service like any other there too.
const standaloneText = `
aws:cloudtrail: trails in this account
awscloudtrail/latest/userguide/using-service-linked-roles-create-slr-for-org-trails This service linked role is used for supporting organization trails and organization event data stores.
awscloudtrail/latest/userguide/creating-trail-organization You must sign in with the management account or a delegated administrator account associated with an organization to create an organization trail.
aws:context.cloudtrail: event data stores in this account
awscloudtrail/latest/userguide/using-service-linked-roles-create-slr-for-context-management This service linked role is used for managing CloudTrail Event Context and EventBridge rules.
awscloudtrail/latest/userguide/cloudtrail-lake-organizations You can create an organization event data store by using either the management account or the delegated administrator account.
aws:member.org.stacksets.cloudformation: stacks in this account
AWSCloudFormation/latest/UserGuide/stacksets-orgs-activate-trusted-access With trusted access activated, the management account and delegated administrator accounts can create and manage service-managed StackSets for their organization.
AWSCloudFormation/latest/UserGuide/stacksets-orgs-delegated-admin To be registered as a delegated administrator for your organization, your member account must be in the organization.
aws:resource-explorer-2: searches of this account
resource-explorer/latest/userguide/security_iam_service-linked-roles This role grants permissions to the Resource Explorer service to view resources and AWS CloudTrail events in your AWS account on your behalf and to index those resources to support searching.
resource-explorer/latest/userguide/manage-service-multi-account With multi-account search, you can search for resources across accounts with active indexes in your AWS Organizations or organizational unit (OU).
aws:servicequotas: quotas in this account
organizations/latest/userguide/services-that-can-integrate-servicequotas The following service-linked role is automatically created in your organization's management account when you enable trusted access.
servicequotas/latest/userguide/organization-templates You can only use quota request templates with AWS accounts that are members of an organization managed by AWS Organizations.
aws:stacksets.cloudformation: stacks in this account
AWSCloudFormation/latest/UserGuide/stacksets-orgs-activate-trusted-access This action allows CloudFormation to create a service-linked role in the management account.
AWSCloudFormation/latest/UserGuide/stacksets-orgs-activate-trusted-access With only consolidated billing features enabled, you can't create a StackSet with service-managed permissions.
trustedadvisor: checks of this account
awssupport/latest/user/using-service-linked-roles-ta Trusted Advisor uses this role to check your usage across AWS and to provide recommendations to improve your AWS environment.
awssupport/latest/user/organizational-view Your accounts must be members of an AWS Organizations.
awssupport/latest/user/trusted-advisor-priority Your account must be part of an organization that has enabled all features in AWS Organizations.
awsaccountbilling/latest/aboutv2/consolidated-billing Every organization in AWS Organizations has a management account that pays the charges of all the member accounts.
`

// standaloneWorkloads are the rows standaloneText holds, each resting, after
// its service's own sentences, on AWS's answer that the account is in no
// Organization, then on those of linkedSentences.
var standaloneWorkloads = sync.OnceValue(func() []Workload {
	return rowsIn(standaloneText, linkedSentences([]Citation{notInAnOrganization}))
})

// StandaloneWorkloads is the whole table of standalone workload services,
// in its order.
func StandaloneWorkloads() []Workload { return slices.Clone(standaloneWorkloads()) }

// StandaloneWorkloadOf is the row of the service a Service principal
// names, found as WorkloadOf finds one.
func StandaloneWorkloadOf(service string) (Workload, bool) {
	return rowOf(standaloneWorkloads(), service)
}

// ServiceLinkedWorkloadOf is the row whose words a service acting through
// its own role for the account alone is said in: its linked workload row,
// or, for a service placed so only in an account AWS answered is in no
// Organization, its standalone row. The two tables share no service.
func ServiceLinkedWorkloadOf(service string) (Workload, bool) {
	if w, ok := LinkedWorkloadOf(service); ok {
		return w, true
	}
	return StandaloneWorkloadOf(service)
}

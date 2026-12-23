package aws

import "slices"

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
			{Quote: "When you register a task with a maintenance window, you specify a service role to run the actual task operations. This is the role that the service assumes when it runs tasks on your behalf.", Source: "https://docs.aws.amazon.com/systems-manager/latest/userguide/sysman-maintenance-perm-console.html", Read: "2026-09-27"},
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
// aws:SourceArn naming the account, so they are rows of heldWorkloads.
// EventBridge and CloudTrail are not listed: no sentence says whose rules
// or trails they act for.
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
// resource the service acts for. A service not listed is never
// held, whatever its trust's conditions say. EventBridge is not listed: no
// sentence read says whose rules it acts for. CloudTrail is not listed:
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
// (SourceReading.ShutsOut). No sentence read says Config, Bedrock, Glue,
// SageMaker or VPC Flow Logs is given its role by passing it, so their
// rows record no passing.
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

// HeldWorkloads is the whole table of held workload services, in its order.
func HeldWorkloads() []Workload { return slices.Clone(heldWorkloads) }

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
// the workloads, whose sentences on passing are among its own, and a row of
// the held workloads that records Passing. IAM's rule that "You can only
// use the PassRole permission to pass an IAM role to a service that shares
// the same AWS account." (passRole) then binds the service to the role's
// own account, whatever the statement letting it in writes.
func Passed(service string) bool {
	if _, ok := WorkloadOf(service); ok {
		return true
	}
	w, ok := HeldWorkloadOf(service)
	return ok && w.Passing != nil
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

// linkedWorkloads is the table of services that act through their
// service-linked role for the account's own resources alone, one row per
// service. A service-linked role is AWS's own: IAM keeps its path for AWS
// and lets nobody in the account edit its trust, and the engine holds the
// path to a trust admitting the service alone. Who makes such a role's
// service act is not a trust policy's, and is not the account's alone for
// every service: one an Organization gives trusted access acts in every
// account of it for the management account or a delegated administrator,
// which a reseller or a managed service provider may run ("When you enable
// access, the trusted service can create an IAM role called a
// service-linked role in every account in your organization whenever that
// role is needed.",
// https://docs.aws.amazon.com/organizations/latest/userguide/orgs_integrate_services.html,
// read 2026-12-19). CloudFormation's StackSets are one such: "After trusted
// access is activated, when you create a StackSet with service-managed
// permissions, CloudFormation creates both the necessary service-linked
// role and a service role named stacksets-exec-* in the target (member)
// accounts."
// (https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/stacksets-orgs-activate-trusted-access.html,
// read 2026-12-19). So the rule is not every service-linked role. A
// service is listed only where its own pages say what it uses its
// service-linked role for, a resource of the account or the account
// itself; the table trustedAccess heads has no row for it, with trusted
// access or without (read 2026-12-19), so no Organization gives it trusted
// access to act across accounts; and it is not AWS Organizations itself. A
// service not listed keeps the words true of every service, and these for
// their reasons: Trusted Advisor, IAM Identity Center and AWS
// Organizations itself, which act through their own roles for the
// Organization the account is in (organisationWorkloads); AWS Config,
// GuardDuty, EKS and CloudTrail, each a row of that table with trusted
// access; and EventBridge, a row without it, for "You can enable sharing
// of all Amazon EventBridge events, formerly Amazon CloudWatch Events,
// across all accounts in your organization."
var linkedWorkloads = []Workload{
	{
		Service: "autoscaling.amazonaws.com",
		ActsFor: "Auto Scaling groups in this account",
		Sentences: linkedSentences([]Citation{
			{Quote: "Amazon EC2 Auto Scaling uses service-linked roles for the permissions that it requires to call other AWS services on your behalf.", Source: "https://docs.aws.amazon.com/autoscaling/ec2/userguide/autoscaling-service-linked-role.html", Read: "2026-12-19"},
			{Quote: "This role is automatically assigned to your Auto Scaling groups unless you specify a different service-linked role.", Source: "https://docs.aws.amazon.com/autoscaling/ec2/userguide/autoscaling-service-linked-role.html", Read: "2026-12-19"},
		}),
	},
	{
		Service: "ecs.amazonaws.com",
		ActsFor: "clusters in this account",
		Sentences: linkedSentences([]Citation{
			{Quote: "Amazon ECS uses the service-linked role named AWSServiceRoleForECS – Role to allow Amazon ECS to manage your cluster.", Source: "https://docs.aws.amazon.com/AmazonECS/latest/developerguide/using-service-linked-roles-for-clusters.html", Read: "2026-12-19"},
		}),
	},
	{
		Service: "elasticache.amazonaws.com",
		ActsFor: "clusters in this account",
		Sentences: linkedSentences([]Citation{
			{Quote: "They include all the permissions that the service requires to call AWS services on behalf of your clusters.", Source: "https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/using-service-linked-roles.html", Read: "2026-12-19"},
			{Quote: "Only Amazon ElastiCache can assume these roles, and only these roles can use the predefined permissions policy.", Source: "https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/using-service-linked-roles.html", Read: "2026-12-19"},
		}),
	},
	{
		Service: "elasticfilesystem.amazonaws.com",
		ActsFor: "file systems in this account",
		Sentences: linkedSentences([]Citation{
			{Quote: "Amazon EFS uses the service-linked role named AWSServiceRoleForAmazonElasticFileSystem to allow Amazon EFS to call and manage AWS resources on behalf of your EFS file systems.", Source: "https://docs.aws.amazon.com/efs/latest/ug/using-service-linked-roles.html", Read: "2026-12-19"},
		}),
	},
	{
		Service: "elasticloadbalancing.amazonaws.com",
		ActsFor: "load balancers in this account",
		Sentences: linkedSentences([]Citation{
			{Quote: "Elastic Load Balancing uses the service-linked role named AWSServiceRoleForElasticLoadBalancing to call other AWS services on your behalf.", Source: "https://docs.aws.amazon.com/elasticloadbalancing/latest/userguide/elb-service-linked-roles.html", Read: "2026-12-19"},
			{Quote: "Elastic Load Balancing creates this role for you when you create a load balancer, when you create a Gateway Load Balancer target group, or when you create a Network Load Balancer target group that uses QUIC connection ID encryption.", Source: "https://docs.aws.amazon.com/elasticloadbalancing/latest/userguide/elb-service-linked-roles.html", Read: "2026-12-19"},
		}),
	},
	{
		Service: "kafka.amazonaws.com",
		ActsFor: "clusters, network interfaces and VPC endpoints in this account",
		Sentences: linkedSentences([]Citation{
			{Quote: "Amazon MSK uses this role to access your resources and perform operations such as:", Source: "https://docs.aws.amazon.com/msk/latest/developerguide/slr-permissions.html", Read: "2026-12-19"},
			{Quote: "create and manage network interfaces in the customer account that make cluster brokers accessible to clients in the customer VPC.", Source: "https://docs.aws.amazon.com/msk/latest/developerguide/slr-permissions.html", Read: "2026-12-19"},
			{Quote: "manage VPC endpoints in the customer account that make cluster brokers accessible to clients in the customer VPC using AWS PrivateLink.", Source: "https://docs.aws.amazon.com/msk/latest/developerguide/slr-permissions.html", Read: "2026-12-19"},
			{Quote: "Multi-VPC private connectivity for Amazon MSK is a connectivity option that enables you to connect Apache Kafka clients that are hosted in different Virtual Private Clouds (VPCs) and AWS accounts to a MSK cluster.", Source: "https://docs.aws.amazon.com/msk/latest/developerguide/aws-access-mult-vpc.html", Read: "2026-12-19"},
		}),
	},
	{
		Service: "ops.apigateway.amazonaws.com",
		ActsFor: "APIs, custom domain names and VPC links in this account",
		Sentences: linkedSentences([]Citation{
			{Quote: "API Gateway uses the service-linked role named AWSServiceRoleForAPIGateway – Allows API Gateway to access Elastic Load Balancing, Amazon Data Firehose, and other service resources on your behalf.", Source: "https://docs.aws.amazon.com/apigateway/latest/developerguide/using-service-linked-roles.html", Read: "2026-12-19"},
			{Quote: "Navigate to the API, custom domain name, or VPC link that uses the service-linked role.", Source: "https://docs.aws.amazon.com/apigateway/latest/developerguide/using-service-linked-roles.html", Read: "2026-12-19"},
		}),
	},
	{
		Service: "rds.amazonaws.com",
		ActsFor: "DB instances in this account",
		Sentences: linkedSentences([]Citation{
			{Quote: "Amazon RDS uses the service-linked role named AWSServiceRoleForRDS to allow Amazon RDS to call AWS services on behalf of your DB instances.", Source: "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.IAM.ServiceLinkedRoles.html", Read: "2026-12-19"},
		}),
	},
	{
		Service: "support.amazonaws.com",
		ActsFor: "support of this account",
		Sentences: linkedSentences([]Citation{
			{Quote: "Only Support tools can assume this role, which exists within your AWS account.", Source: "https://docs.aws.amazon.com/awssupport/latest/user/using-service-linked-roles-sup.html", Read: "2026-12-19"},
			{Quote: "This policy allows Support to provide billing, administrative, and technical support for your account.", Source: "https://docs.aws.amazon.com/awssupport/latest/user/using-service-linked-roles-sup.html", Read: "2026-12-19"},
		}),
	},
}

// linkedSentences are a linked workload row's sentences: the service's
// own, then IAM's on service-linked roles, then Organizations' on trusted
// access.
func linkedSentences(own []Citation) []Citation {
	return slices.Concat(own, serviceLinkedIAM, []Citation{trustedAccess})
}

// LinkedWorkloads is the whole table of linked workload services, in its
// order.
func LinkedWorkloads() []Workload { return slices.Clone(linkedWorkloads) }

// LinkedWorkloadOf is the row of the service a Service principal names,
// found as WorkloadOf finds one.
func LinkedWorkloadOf(service string) (Workload, bool) {
	return rowOf(linkedWorkloads, service)
}

// delegatedAdministrator is the sentence of AWS Organizations' page on
// delegated administrators that says who, beside its management account,
// a service the Organization gives trusted access acts across its
// accounts for: a member account of the Organization, registered as the
// service's administrator.
var delegatedAdministrator = Citation{Quote: "These services enable you to register one or more member accounts as administrators that can manage all of the organization's accounts used in the service.", Source: "https://docs.aws.amazon.com/organizations/latest/userguide/orgs_integrate_delegated_admin.html", Read: "2026-12-19"}

// organisationWorkloads is the table of services that act through their
// service-linked role for the AWS Organization the role's account is in,
// one row per service. Whoever makes such a service act through its role
// is in that Organization: the account itself, which is a member, and,
// across the Organization's accounts, its management account, which alone
// gives a service trusted access, or a member account registered as the
// service's delegated administrator. A service is listed only where its
// own pages say what it uses its service-linked role for; AWS
// Organizations' table of the services that work with it lists it with
// trusted access, as its row's sentence there says, or it is AWS
// Organizations itself, which provisions its role in every member account
// for the Organization; and nothing read of the service lets an account
// outside the Organization make it act. AWS Config and GuardDuty are rows
// of that table with trusted access and are not listed: each lets an
// account outside the Organization act for this one, GuardDuty by "To
// manage accounts outside of your organization, you can use the legacy
// invitation method."
// (https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_invitations.html,
// read 2026-12-19), and AWS Config by an aggregator this account
// authorizes, "A source account can be an individual account or an
// organization in AWS Organizations."
// (https://docs.aws.amazon.com/config/latest/developerguide/aggregate-data.html,
// read 2026-12-19). Nor is EKS, a row of that table with trusted access:
// its row is the EKS Dashboard, "The Amazon EKS Dashboard provides
// aggregated visibility and management of Kubernetes clusters across the
// AWS Cloud.", which acts through a role of another service principal,
// "When you enable trusted access through the EKS console, the system
// automatically creates the AWSServiceRoleForAmazonEKSDashboard
// service-linked role."
// (https://docs.aws.amazon.com/eks/latest/userguide/cluster-dashboard-orgs.html,
// read 2026-12-19), and EKS's own role is for the account's clusters,
// "The role allows Amazon EKS to manage clusters in your account."
// (https://docs.aws.amazon.com/eks/latest/userguide/using-service-linked-roles-eks.html,
// read 2026-12-19): nothing read lets the Organization make EKS act
// through it. A role on IAM's path for one of these services in an
// account read in no Organization, or where nobody said which, is a
// service like any other, but for a service the table of standalone
// workloads lists, which acts for the account alone where AWS answered
// that it is in none (standaloneWorkloads).
var organisationWorkloads = []Workload{
	{
		Service: "organizations.amazonaws.com",
		Sentences: organisationSentences([]Citation{
			{Quote: "To make all of this possible, when you create an account in an organization or you accept an invitation to join your existing account to an organization, AWS Organizations provisions the member account with a service-linked role named AWSServiceRoleForOrganizations.", Source: "https://docs.aws.amazon.com/organizations/latest/userguide/orgs_integrate_services.html", Read: "2026-12-19"},
			{Quote: "The role has permissions that allow AWS Organizations to create service-linked roles for other AWS services.", Source: "https://docs.aws.amazon.com/organizations/latest/userguide/orgs_integrate_services.html", Read: "2026-12-19"},
		}),
	},
	{
		Service: "sso.amazonaws.com",
		Sentences: organisationSentences([]Citation{
			{Quote: "IAM Identity Center uses the service-linked role named AWSServiceRoleForSSO to grant IAM Identity Center permissions to manage AWS resources, including IAM roles, policies, and SAML IdP on your behalf.", Source: "https://docs.aws.amazon.com/singlesignon/latest/userguide/using-service-linked-roles.html", Read: "2026-12-19"},
			{Quote: "Users can sign in to the AWS access portal with their corporate credentials and access resources in their assigned management account or member accounts.", Source: "https://docs.aws.amazon.com/organizations/latest/userguide/orgs_integrate_services_list.html", Read: "2026-12-19"},
		}),
	},
	{
		// The role in a member account serves the account that pays for
		// it, which in an Organization is its management account: "This
		// account has the role of a payer account and is responsible for
		// paying all charges accrued by the accounts in its organization."
		// (https://docs.aws.amazon.com/organizations/latest/userguide/orgs_getting-started_concepts.html,
		// read 2026-12-19).
		Service: "trustedadvisor.amazonaws.com",
		Sentences: organisationSentences([]Citation{
			{Quote: "Trusted Advisor uses this role to check your usage across AWS and to provide recommendations to improve your AWS environment.", Source: "https://docs.aws.amazon.com/awssupport/latest/user/using-service-linked-roles-ta.html", Read: "2026-12-19"},
			{Quote: "Also, if you disable Trusted Advisor for a member account, then the separate payer account is also affected, which means you won't receive Trusted Advisor checks that identify ways to save costs.", Source: "https://docs.aws.amazon.com/awssupport/latest/user/using-service-linked-roles-ta.html", Read: "2026-12-19"},
			{Quote: "Run Trusted Advisor checks for all of the AWS accounts in your organization.", Source: "https://docs.aws.amazon.com/organizations/latest/userguide/orgs_integrate_services_list.html", Read: "2026-12-19"},
		}),
	},
}

// organisationSentences are an organisation workload row's sentences: the
// service's own, then IAM's on service-linked roles, then Organizations'
// on trusted access and on delegated administrators.
func organisationSentences(own []Citation) []Citation {
	return slices.Concat(own, serviceLinkedIAM, []Citation{trustedAccess, delegatedAdministrator})
}

// OrganisationWorkloads is the whole table of organisation workload
// services, in its order.
func OrganisationWorkloads() []Workload { return slices.Clone(organisationWorkloads) }

// OrganisationWorkloadOf is the row of the service a Service principal
// names, found as WorkloadOf finds one.
func OrganisationWorkloadOf(service string) (Workload, bool) {
	return rowOf(organisationWorkloads, service)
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

// standaloneWorkloads is the table of services the table of organisation
// workloads lists that act through their service-linked role for the
// account alone where AWS answered that the account is in no
// Organization (notInAnOrganization), one row per service. A service is
// listed only where its own pages say what it uses its role for, and every
// way they give it to act across accounts needs the account in an
// Organization: so in an account in none, whoever makes it act through
// its role does so for that account, as a linked workload's service does
// (linkedWorkloads). Trusted Advisor is the one such: its role in a member
// account serves "the separate payer account", which is the management
// account of an Organization, "Every organization in AWS Organizations has
// a management account that pays the charges of all the member accounts."
// (https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/consolidated-billing.html,
// read 2026-12-20); and its two features that act across accounts,
// organizational view and Trusted Advisor Priority, each need one. AWS
// Organizations' own role is for the Organization alone, and IAM Identity
// Center may have an instance in an account in none, which nothing read
// says whom it serves: both stay services like any other there. An account
// whose Organization was refused or not read is no account in none, and
// every row's service is a service like any other there too.
var standaloneWorkloads = []Workload{
	{
		Service: "trustedadvisor.amazonaws.com",
		ActsFor: "checks of this account",
		Sentences: standaloneSentences([]Citation{
			{Quote: "Trusted Advisor uses this role to check your usage across AWS and to provide recommendations to improve your AWS environment.", Source: "https://docs.aws.amazon.com/awssupport/latest/user/using-service-linked-roles-ta.html", Read: "2026-12-20"},
			notInAnOrganization,
			{Quote: "Your accounts must be members of an AWS Organizations.", Source: "https://docs.aws.amazon.com/awssupport/latest/user/organizational-view.html", Read: "2026-12-20"},
			{Quote: "Your account must be part of an organization that has enabled all features in AWS Organizations.", Source: "https://docs.aws.amazon.com/awssupport/latest/user/trusted-advisor-priority.html", Read: "2026-12-20"},
			{Quote: "Every organization in AWS Organizations has a management account that pays the charges of all the member accounts.", Source: "https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/consolidated-billing.html", Read: "2026-12-20"},
		}),
	},
}

// standaloneSentences are a standalone workload row's sentences: the
// service's own, AWS's answer that the account is in no Organization and
// what the service's cross-account features need, then IAM's on
// service-linked roles and Organizations' on trusted access, as a linked
// workload row's.
func standaloneSentences(own []Citation) []Citation { return linkedSentences(own) }

// StandaloneWorkloads is the whole table of standalone workload services,
// in its order.
func StandaloneWorkloads() []Workload { return slices.Clone(standaloneWorkloads) }

// StandaloneWorkloadOf is the row of the service a Service principal
// names, found as WorkloadOf finds one.
func StandaloneWorkloadOf(service string) (Workload, bool) {
	return rowOf(standaloneWorkloads, service)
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

# 12 — AWS's own roles of services that act for the account alone: `service-account-workload`

Eight service-linked roles, each at the path IAM lists it at and with the trust its service's page
says it carries, in the form of case 01's three, which a test account held: the service, and
nothing else, may assume it. Each service's own pages say what it uses the
role for, a resource of the account, and AWS Organizations' table of the services it works with
names none of them.

| Role | Service | Acts for |
|---|---|---|
| `AWSServiceRoleForAutoScaling` | `autoscaling.amazonaws.com` | Auto Scaling groups in this account |
| `AWSServiceRoleForECS` | `ecs.amazonaws.com` | clusters in this account |
| `AWSServiceRoleForElastiCache` | `elasticache.amazonaws.com` | clusters in this account |
| `AWSServiceRoleForAmazonElasticFileSystem` | `elasticfilesystem.amazonaws.com` | file systems in this account |
| `AWSServiceRoleForElasticLoadBalancing` | `elasticloadbalancing.amazonaws.com` | load balancers in this account |
| `AWSServiceRoleForKafka` | `kafka.amazonaws.com` | clusters, network interfaces and VPC endpoints in this account |
| `AWSServiceRoleForAPIGateway` | `ops.apigateway.amazonaws.com` | APIs, custom domain names and VPC links in this account |
| `AWSServiceRoleForRDS` | `rds.amazonaws.com` | DB instances in this account |

**Expected.**
- Each role's `managed` names AWS and the service, with the sentence *"AWS made this role for
  <service> and manages it: …"* and the caption *"Who gets in through it is <service>, acting for
  <whom>. AWS Organizations gives the service no trusted access, so no management account or
  delegated administrator makes it act across accounts through trusted access. The engine does not
  read who makes it act."*
- Each answer has one grant, placed `service`, **unknown**, on basis `service-account-workload` and
  ground `service-linked`. The line of cloud services reads *"<service> can assume this role, which
  AWS made for it, for <whom>; who can make it act is not read."*, resting on the service's own
  sentences, then IAM's two on service-linked roles, then Organizations' on trusted access. The fix
  says the service acts for the account's own resources through the role, that only the service can
  change its trust policy, and that the engine proves no change to it. `"rcpsDoNotApply":
  "service-linked-role"`, as in case 01.

**Why AWS's, and nobody else's to edit.** As case 01: IAM refuses `CreateRole` at the path to
anyone but AWS, and

> "The linked service defines the permissions of its service-linked roles, and unless defined
> otherwise, only that service can assume the roles." … "An IAM administrator can view, but not
> edit the permissions for service-linked roles." —
> https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create-service-linked-role.html · read 2026-12-19

The engine holds the path to the trust the role carries, which admits the service alone (case 02
holds the claims that fall short).

**Why the account's own resources.** Each service says what it uses the role for:

> "Amazon ECS uses the service-linked role named AWSServiceRoleForECS – Role to allow Amazon ECS to
> manage your cluster." —
> https://docs.aws.amazon.com/AmazonECS/latest/developerguide/using-service-linked-roles-for-clusters.html · read 2026-12-19
> "This role is automatically assigned to your Auto Scaling groups unless you specify a different
> service-linked role." —
> https://docs.aws.amazon.com/autoscaling/ec2/userguide/autoscaling-service-linked-role.html · read 2026-12-19
> "Amazon RDS uses the service-linked role named AWSServiceRoleForRDS to allow Amazon RDS to call AWS
> services on behalf of your DB instances." —
> https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.IAM.ServiceLinkedRoles.html · read 2026-12-19

and so on for each, every sentence in the row of `internal/parse/aws`'s table of linked workloads.

**Why not every service-linked role.** A service an Organization gives trusted access acts in its
member accounts for the management account or a delegated administrator, through the
service-linked roles it makes in them:

> "When you enable access, the trusted service can create an IAM role called a service-linked role
> in every account in your organization whenever that role is needed." —
> https://docs.aws.amazon.com/organizations/latest/userguide/orgs_integrate_services.html · read 2026-12-19
> "After trusted access is activated, when you create a StackSet with service-managed permissions,
> CloudFormation creates both the necessary service-linked role and a service role named
> stacksets-exec-* in the target (member) accounts." —
> https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/stacksets-orgs-activate-trusted-access.html · read 2026-12-19

That account may be a reseller's or a managed service provider's, so no such role is placed here:
those whose services say that accounts of the Organization alone make them act are placed with it
(case 14), and the others stay where case 01 leaves them. The services here are listed because the table that begins *"You can enable a
compatible AWS service to perform operations across all of the AWS accounts in your organization."*
(https://docs.aws.amazon.com/organizations/latest/userguide/orgs_integrate_services_list.html, read
2026-12-19) has no row for any of them. A service the engine's table does not list keeps the words
true of every service.

**Why still unknown.** Who can make the service act is not in a trust policy: in the account it is
set in identity policies the engine does not read, as for Lambda's functions.

The account `123456789012`, the role IDs and the dates are placeholders in AWS's own example form.

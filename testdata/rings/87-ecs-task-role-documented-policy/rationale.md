# 87 — AWS's own trust policy for an ECS task role

The trust policy the Amazon ECS developer guide prints for a task role, as written with its example
values: the service principal `ecs-tasks.amazonaws.com`, `aws:SourceArn` under `ArnLike` on every
ECS resource of account 111122223333 in one Region, and `aws:SourceAccount` under `StringEquals`
naming the same account.

**Expected.** The one grant → **cloud services**, unknown, basis `service-principal`, ground
`pass-rule`. The line says `ecs-tasks.amazonaws.com` can assume this role and that who can make it
act is not read, and cites nothing. The note says it is an AWS service principal and that who can
make it act, or receives its session, is not read. The fix says no account was read with this
policy, so whether the condition on `aws:SourceAccount` or `aws:SourceArn` holds the service to this
account's own resources is not proven. The ring of anyone holds no grant and is **unknown** beside
the line.

**Why.** ECS is a row of the held table, as Bedrock and Config are: ECS's own page tells the trust to
name the account that launches the tasks, and recommends the two source keys against the confused
deputy. ECS's row also records that a role is passed to ECS, IAM writes that only a user allowed to
pass a role can, and IAM's rule that a role can be passed only to a service of its own account binds
it whatever the statement writes, so the population's ground is `pass-rule`: ECS assumes the role
for the tasks of the role's own account alone. A condition naming only another account then admits
none of its requests, and a case of the rings is read with no account, so whether 111122223333 is
the role's own account is not known: the grant may let in this account's tasks or nobody. The engine
does not say which, so the line keeps the words true of every service, and the words do not say the
trust sets no condition of its own, since it writes two. Read in a scan of account 111122223333, the
same policy would read as acting for tasks in this account, among other uses: the task execution
role trusts the same service in ECS's own example, and ECS writes that its permissions "aren't
directly accessible by the containers in the task". Read in a scan of any other account, it would
admit nobody.

> "The IAM task role must have a trust policy that specifies the ecs-tasks.amazonaws.com service." — https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html · read 2026-12-15
> "Replace the Region identifier and specify the AWS account number that you use when launching tasks." — https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html · read 2026-12-15
> "When creating your task IAM role, we recommend that you use the aws:SourceAccount or aws:SourceArn condition keys in the trust relationship policy associated with the role to scope the permissions further to prevent the confused deputy security issue." — https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html · read 2026-12-15
> "The task execution role grants the Amazon ECS container and Fargate agents permission to make AWS API calls on your behalf." — https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task_execution_IAM_role.html · read 2026-12-15
> "These permissions are made available to the agent running on your instance by Amazon ECS periodically sending it the role's temporary credentials, but they aren't directly accessible by the containers in the task." — https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task_execution_IAM_role.html · read 2026-12-15
> "To pass a role (and its permissions) to an AWS service, a user must have permissions to pass the role to the service." — https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html · read 2026-12-19
> "You can only use the PassRole permission to pass an IAM role to a service that shares the same AWS account." — https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html · read 2026-12-19

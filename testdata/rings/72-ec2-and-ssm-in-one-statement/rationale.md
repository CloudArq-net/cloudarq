# 72 — EC2 and Systems Manager in one statement

A trap: one statement trusts two services the engine reads differently. `ssm.amazonaws.com` is in
its table of services that assume a role for identities outside IAM; `ec2.amazonaws.com` is in its
table of services that assume a role for the account's own resources.

**Expected.** Two grants, both → **cloud services**, unknown: `ec2.amazonaws.com` with basis
`service-account-workload`, `ssm.amazonaws.com` with basis `service-intermediary`. The line says two
cloud services can assume the role and who can make them act is not read, which is true of both. It
cites Systems Manager's sentences first, those on its other uses last, then EC2's four. Each grant
admits its service, acting for whoever can make it act. EC2's note says it can assume the role for
instances in this account, and that which ones, and who can make them act, is not read; Systems
Manager's names whom it acts for as one use among others. EC2's fix says it acts for this account's
instances given the role, which whoever may pass it chooses, that who that is is not read, and that
no change to the policy is proven to narrow it. The ring of anyone holds no grant and is **unknown**
beside the line.

**Why.** Each service in a Principal is its own grant, and the words of each are its own. IAM writes
that only EC2 instances can assume a role whose trust names EC2, that the instance profile gives the
role's credentials to an application on the instance, and that the role is given to an instance by
passing it; and that a role can be passed only to a service of the role's own account. So the
instances are this account's, and which ones, and who may pass the role to them, is not in the
policy. Reading Systems Manager as EC2 would hide the hybrid-activated machines it can pass its
session to, and its other uses.

> "A service principal is an identifier for a service." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html · read 2026-09-27
> "Non-EC2 (Amazon Elastic Compute Cloud) machines in a hybrid and multicloud environment require an AWS Identity and Access Management (IAM) service role to communicate with the AWS Systems Manager service." — https://docs.aws.amazon.com/systems-manager/latest/userguide/hybrid-multicloud-service-role.html · read 2026-09-27
> "In the role's trust policy, the administrator specifies that only Amazon EC2 instances can assume the role." — https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_switch-role-ec2.html · read 2026-12-13
> "The instance profile contains the role and can provide the role's temporary credentials to an application that runs on the instance." — https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_switch-role-ec2.html · read 2026-12-13
> "To restrict which roles a user can pass to an Amazon EC2 instance, you create a policy that allows the PassRole action." — https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_switch-role-ec2.html · read 2026-12-13
> "You can only use the PassRole permission to pass an IAM role to a service that shares the same AWS account." — https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html · read 2026-12-13

# 21 — Roles trusting the role AWS made for StackSets in the managing account

A bundle from an account in an AWS Organization it does not manage, the Organization and its
management account as case 04 holds them: `o-exampleorgid`, managed by `111122223333`. Three roles,
nothing declared:

| Role | Trusts |
|---|---|
| `stacksets-exec-0123456789abcdef0123456789abcdef` | AWS's own role for StackSets, in `111122223333` |
| `stacksets-and-another-account` | the same role, and the account `999988887777` |
| `stacksets-role-of-another-account` | the role of that name in `999988887777` |

StackSets makes the first kind in every member account of an Organization that uses it. The ARN it
trusts stands under `/aws-service-role/`, which IAM keeps for the roles AWS makes, so nobody can make
another role at it.

**Expected.**
- `stacksets-exec-…` reads *"A named outsider can assume this role."* Its one grant is placed
  `outsider`, **exactly**, on basis `service-organisation-workload`, pinned to `aws:o-exampleorgid`,
  neither declared nor recognised. The row reads *"aws:o-exampleorgid can make
  stacksets.cloudformation.amazonaws.com assume this role and is not declared as yours."*, and asks
  once, of the Organization. Declaring it makes the role *"Nothing outside your company can assume
  this role."* The finding, and the fix, are those of the account the ARN names.
- `stacksets-and-another-account` reads the same headline. Its row says of both *"can get into this
  role"*: the Organization's accounts make StackSets assume it, and `999988887777` assumes it.
- `stacksets-role-of-another-account` is placed as any role of an account not known: pinned to
  `aws:999988887777`. That account does not manage the Organization this one is in.

**Why the Organization.** Who can make StackSets act through that role is the management account, or
a member account registered as its delegated administrator:

> "The management account uses the AWSServiceRoleForCloudFormationStackSetsOrgAdmin service-linked
> role." —
> https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/stacksets-orgs-activate-trusted-access.html · read 2026-12-27
> "With trusted access activated, the management account and delegated administrator accounts can
> create and manage service-managed StackSets for their organization." —
> https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/stacksets-orgs-activate-trusted-access.html · read 2026-12-27
> "To be registered as a delegated administrator for your organization, your member account must be
> in the organization." —
> https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/stacksets-orgs-delegated-admin.html · read 2026-12-27

Which accounts are registered is not in the bundle. So where `aws:o-exampleorgid` is said not to be
yours and `aws:111122223333` is, who gets in is **not known**. Where `aws:111122223333` alone is said
not to be yours, the role is open to that account, by its number.

The accounts, the role IDs and the dates are placeholders in AWS's own example form.

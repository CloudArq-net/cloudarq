# 15 — Trusted Advisor's own role in an account in no AWS Organization: `service-account-workload`

A bundle `cloudarq-collect` writes from an account AWS Organizations says is in no organization, as
case 06 holds it: `organization` is `{"status": "not-a-member"}`. Four roles, none declared:

| Role | Path | Trusts |
|---|---|---|
| `AWSServiceRoleForTrustedAdvisor` | `/aws-service-role/trustedadvisor.amazonaws.com/` | `trustedadvisor.amazonaws.com` |
| `AWSServiceRoleForSupport` | `/aws-service-role/support.amazonaws.com/` | `support.amazonaws.com` |
| `AWSServiceRoleForSSO` | `/aws-service-role/sso.amazonaws.com/` | `sso.amazonaws.com` |
| `trusted-advisor-reader` | `/` | `trustedadvisor.amazonaws.com` |

Each trust admits its service and nothing else, in the form of case 01's three.

**Expected.**
- `AWSServiceRoleForTrustedAdvisor` reads as case 12's roles and case 01's Support role do: one
  grant, placed `service`, **unknown**, on basis `service-account-workload` and ground
  `service-linked`. Its line of cloud services reads *"trustedadvisor.amazonaws.com can assume this
  role, which AWS made for it, for checks of this account; who can make it act is not read."*,
  resting on Trusted Advisor's own sentence on its role, AWS's answer that the account is in no
  organization, the prerequisites of the two Trusted Advisor features that act across accounts,
  and the billing page's sentence on who pays for a member account; then IAM's two on
  service-linked roles, then Organizations' on trusted access. The managed caption says *"Who gets
  in through it is trustedadvisor.amazonaws.com, acting for checks of this account. AWS answered
  that this account is in no AWS Organization, so no management account or delegated
  administrator makes it act across accounts. The engine does not read who makes it act."* The fix
  says the service acts for checks of this account through the role, that only the service can
  change its trust policy, and that the engine proves no change to it. Nothing is asked.
  `"rcpsDoNotApply": "service-linked-role"`, as in case 01.
- `AWSServiceRoleForSupport` reads as in case 01, an account's Organization changing nothing of it.
- `AWSServiceRoleForSSO` stays a service like any other, `service`, **unknown**, on basis
  `service-principal`: nothing read says whom IAM Identity Center's own role acts for in an account
  in no Organization.
- `trusted-advisor-reader` is a role this account made: Trusted Advisor's name in its trust is not
  AWS's role for it, and it is placed as every service is, `service`, **unknown**.

The command exits 0 and says nothing on standard error.

**Why the account.** In an account read in an Organization, Trusted Advisor's role is placed with
the Organization (case 14): its page ties it to the payer, and organizational view and Trusted
Advisor Priority act across the Organization's accounts. AWS answered this account's
DescribeOrganization with the error that says it is in none:

> "Your account isn't a member of an organization." —
> https://docs.aws.amazon.com/organizations/latest/APIReference/API_DescribeOrganization.html · read 2026-12-20

Each way Trusted Advisor's pages give it to act across accounts needs one:

> "Your accounts must be members of an AWS Organizations." —
> https://docs.aws.amazon.com/awssupport/latest/user/organizational-view.html · read 2026-12-20
> "Your account must be part of an organization that has enabled all features in AWS
> Organizations." —
> https://docs.aws.amazon.com/awssupport/latest/user/trusted-advisor-priority.html · read 2026-12-20

and the separate payer the role's page names for a member account is the management account of an
Organization:

> "Every organization in AWS Organizations has a management account that pays the charges of all
> the member accounts." —
> https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/consolidated-billing.html · read 2026-12-20

What is left is what the role's page says it is for:

> "Trusted Advisor uses this role to check your usage across AWS and to provide recommendations to
> improve your AWS environment." —
> https://docs.aws.amazon.com/awssupport/latest/user/using-service-linked-roles-ta.html · read 2026-12-20

**Why only when AWS said so.** An Organization the collector was refused (case 07) or did not read
(case 09) is no answer that the account is in none, and the account may be a member whose
management account pays for it; there the role stays a service like any other. A re-mark reads the
account's being in no Organization back from the population it kept, as it reads the Organization
of case 14.

The account, the role IDs and the dates are placeholders in AWS's own example form.

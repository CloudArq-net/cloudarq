# 14 — AWS's own roles of services that act for the Organization: `service-organisation-workload`

A bundle from an account in an AWS Organization it does not manage, the Organization and its
management account as case 04 holds them: `o-exampleorgid`, managed by `111122223333`. Seven roles,
none declared:

| Role | Path | Trusts |
|---|---|---|
| `AWSServiceRoleForAmazonEKS` | `/aws-service-role/eks.amazonaws.com/` | `eks.amazonaws.com` |
| `AWSServiceRoleForOrganizations` | `/aws-service-role/organizations.amazonaws.com/` | `organizations.amazonaws.com` |
| `AWSServiceRoleForSSO` | `/aws-service-role/sso.amazonaws.com/` | `sso.amazonaws.com` |
| `AWSServiceRoleForTrustedAdvisor` | `/aws-service-role/trustedadvisor.amazonaws.com/` | `trustedadvisor.amazonaws.com` |
| `AWSServiceRoleForAmazonGuardDuty` | `/aws-service-role/guardduty.amazonaws.com/` | `guardduty.amazonaws.com` |
| `AWSServiceRoleForConfig` | `/aws-service-role/config.amazonaws.com/` | `config.amazonaws.com` |
| `sso-automation` | `/` | `sso.amazonaws.com` |

Each trust admits its service and nothing else, in the form of case 01's three.

**Expected.**
- `AWSServiceRoleForOrganizations`, `AWSServiceRoleForSSO` and `AWSServiceRoleForTrustedAdvisor`
  read *"A named outsider can assume this role."* Each has one grant, placed `outsider`,
  **exactly**, on basis `service-organisation-workload`, pinned to the Organization
  `aws:o-exampleorgid`, its owner marked neither declared nor recognised. The row reads
  *"aws:o-exampleorgid can make <service> assume this role and is not declared as yours."*, resting
  on the service's own sentences, then IAM's two on service-linked roles, then Organizations' on
  trusted access and on delegated administrators. Its `would_move` asks *"Is every account in this
  AWS Organization yours?"* and says *"If aws:o-exampleorgid is yours, this role reads: Nothing
  outside your company can assume this role."* The managed caption says that whoever makes the
  service act is someone in `aws:o-exampleorgid`, and that the engine does not read who among them;
  the grant's caption says so of the grant. The fix says the service acts for the Organization
  through the role, that only the service can change its trust policy, and that the engine proves
  no change to it. `"rcpsDoNotApply": "service-linked-role"`, as in case 01.
- `AWSServiceRoleForAmazonGuardDuty` and `AWSServiceRoleForConfig` read *"<service> can assume this
  role."*, placed `service`, **unknown**, on basis `service-principal`, with the caption true of
  every service AWS made a role for.
- `AWSServiceRoleForAmazonEKS` reads *"eks.amazonaws.com can assume this role."*, placed `service`,
  **unknown**, on basis `service-account-workload` and ground `service-linked`, as case 12's roles
  are. Its caption says that the service acts for clusters in this account, and that the trusted
  access AWS Organizations can give it is for its dashboard, which acts through another role.
- `sso-automation` is a role this account made: IAM Identity Center's name in its trust is not
  AWS's role for it, and it is placed as every service is, `service`, **unknown**.

**Why the Organization.** Each of the three services' own page says what it uses its role for.
AWS Organizations provisions its own role in every member account, and lists the other two as
services it can give trusted access, acting across every account of the Organization:

> "When you enable access, the trusted service can create an IAM role called a service-linked role
> in every account in your organization whenever that role is needed." —
> https://docs.aws.amazon.com/organizations/latest/userguide/orgs_integrate_services.html · read 2026-12-19
> "These services enable you to register one or more member accounts as administrators that can
> manage all of the organization's accounts used in the service." —
> https://docs.aws.amazon.com/organizations/latest/userguide/orgs_integrate_delegated_admin.html · read 2026-12-19
> "Run Trusted Advisor checks for all of the AWS accounts in your organization." —
> https://docs.aws.amazon.com/organizations/latest/userguide/orgs_integrate_services_list.html · read 2026-12-19

Trusted Advisor's role in a member account serves the account that pays for it, which in an
Organization is its management account:

> "Also, if you disable Trusted Advisor for a member account, then the separate payer account is
> also affected, which means you won't receive Trusted Advisor checks that identify ways to save
> costs." —
> https://docs.aws.amazon.com/awssupport/latest/user/using-service-linked-roles-ta.html · read 2026-12-19
> "This account has the role of a payer account and is responsible for paying all charges accrued by
> the accounts in its organization." —
> https://docs.aws.amazon.com/organizations/latest/userguide/orgs_getting-started_concepts.html · read 2026-12-19

Whoever makes such a service act through its role in a member account is this account, the
Organization's management account, or a member account registered as the service's delegated
administrator: all of them accounts of `o-exampleorgid`. So the grant is placed as a grant pinned to
the Organization by `aws:PrincipalOrgID` is (case 04's `organization-reader`): exactly, with the
Organization, and asked. Declaring `aws:o-exampleorgid` moves each to *"Your AWS accounts"*; saying
it is not yours keeps each with a named outsider, as you answered. Every sentence is in the row of
`internal/parse/aws`'s table of organisation workloads.

**Why not GuardDuty or Config.** Each also works with AWS Organizations, and each lets an account
outside the Organization make it act for this one:

> "To manage accounts outside of your organization, you can use the legacy invitation method." —
> https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_invitations.html · read 2026-12-19
> "A source account can be an individual account or an organization in AWS Organizations." —
> https://docs.aws.amazon.com/config/latest/developerguide/aggregate-data.html · read 2026-12-19

so their roles stay where case 01 leaves them.

**Why not EKS.** EKS's row of AWS Organizations' table is its Dashboard, which acts through a role
of another service principal, and EKS's own role is for the account's clusters:

> "The Amazon EKS Dashboard provides aggregated visibility and management of Kubernetes clusters
> across the AWS Cloud." —
> https://docs.aws.amazon.com/organizations/latest/userguide/orgs_integrate_services_list.html · read 2026-12-19
> "When you enable trusted access through the EKS console, the system automatically creates the
> AWSServiceRoleForAmazonEKSDashboard service-linked role." —
> https://docs.aws.amazon.com/eks/latest/userguide/cluster-dashboard-orgs.html · read 2026-12-19
> "The role allows Amazon EKS to manage clusters in your account." —
> https://docs.aws.amazon.com/eks/latest/userguide/using-service-linked-roles-eks.html · read 2026-12-19

So its own role acts for this account's clusters, whatever the Organization gives the service, and
it is placed as case 12's are.

**Why only in an Organization.** The bundle holds the account a member of `o-exampleorgid` (case
04). A bundle of an account in no Organization, or whose Organization was not read, holds no
membership (cases 07 and 09), and the three roles in it are placed as every service is: `service`,
**unknown**.

**Why still asked.** An Organization may hold accounts of other companies, as case 04 says, and its
management account may be a reseller's: so it is yours only once you say so.

The account `123456789012`, the role IDs and the dates are placeholders in AWS's own example form.

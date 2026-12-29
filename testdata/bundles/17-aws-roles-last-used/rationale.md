# 17 — when each role was last used, in an account whose Regions AWS tracks

A bundle `cloudarq-collect aws --last-use` writes from an account in no AWS Organization, with the
Regions `account:ListRegions` answers kept as `regions`: the 17 AWS enables by default, which no
account can disable, and the 17 others AWS lists, which the account has not enabled, `DISABLED`. It
was collected at 2026-12-21T12:00:00Z. Four roles at `/`, each made 2024-01-02:

| Role | Trusts | `RoleLastUsed` | Last-accessed job |
|---|---|---|---|
| `deploy-legacy` | GitHub's `repo:acme/*` | empty | `s3`, no date |
| `partner-reader` | `arn:aws:iam::444455556666:root` | 2026-12-18T09:30:00Z, `eu-west-1` | `s3` on that date, `sts` no date |
| `audit-2013` | `arn:aws:iam::444455556666:root`, `"Version": "2013-10-17"` | empty | `s3`, no date |
| `batch` | GitHub's `repo:acme/*` | none | none |

`batch` carries no `RoleLastUsed`, and says why itself, in the collector's `last_use_not_read`: it was
deleted since it was listed. Its `services_not_read` says that what its job answered is not kept.

**Expected.**
- `deploy-legacy`: `use` is `none-recorded` with `unused_90_days` `yes`, and every finding's `used`
  is `no`. AWS recorded no use of it in the period it tracks, it was made long before the 90 days
  that end four hours before the read, its job records no service used, and each of the 17 Regions
  the account may use now is in AWS's table from 2018 or before.
  - What is not known: six of the 17 disabled Regions are not in that table, `ap-east-2`,
    `ap-southeast-5`, `ap-southeast-6`, `ap-southeast-7`, `ca-west-1` and `mx-central-1`.
    `account:ListRegions` says how a Region stands at the read and nothing of before. If one of the
    six was enabled in the 90 days and the role was used there, AWS kept no record of it. The answer stays `yes`, and that limit is written, each of the six by name, in the use's
    sentence and in the removal's. The other eleven are in the table, so a use there would be on
    record, and they are not named.
  - Its `removal` is `proven`: its whole trust policy replaced with the policy `aws.LetNoOneIn`
    writes for a `2012-10-17` policy, digest `7fdb6ace…`, read again and letting no one in. The
    sentence has the reader save the role's policy first, since the findings do not carry it and a
    digest brings nothing back. It then says why the removal is offered and what that leaves open,
    what the replacement stops, that a session already open lasts until it ends, that revoking the
    sessions adds a policy to the role, how to put the saved policy back, and the digest of the
    policy read, `document_sha256` `0030166d…`, which is of its exact text.
- `partner-reader`: `use` says it was used 3 days before the read, in `eu-west-1`;
  `unused_90_days` is `no` and every finding's `used` is `not-known`, since which way in was used
  needs CloudTrail, which is not read. `services` lists `s3`, of the two its policies allow. No
  `removal`.
- `audit-2013`: unused as `deploy-legacy` is, with the same six Regions named, but its `removal`
  is `unproven`, check `parse`: the policy that would replace it keeps the Version as written, and
  IAM refuses `2013-10-17`. Its use does not say that its trust can be removed.
- `batch`: no `use`, no `services`, no `removal`; every finding's `used` is `not-read`. Its
  `last_use_not_read` and `services_not_read` are the bundle's.

The command exits 0 and says nothing of `batch` on standard error: the bundle's `limits` are empty, since
a role whose last use was not read hides no way in.

**Why.** AWS records a role's use only in the Regions it lists:

> "If a Region is not listed in the previous table, then that Region does not yet provide last
> accessed information." —
> https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_last-accessed.html · read 2026-12-21

The list of Regions can be the account's whole one, since it holds each Region of AWS's two tables,
the 17 default ones and the 17 opt-in ones, and `account:ListRegions` answers those not enabled too:

> "Default Regions are enabled automatically and cannot be disabled, while opt-in Regions must be
> manually enabled before you can use them" —
> https://docs.aws.amazon.com/accounts/latest/reference/manage-acct-regions.html · read 2026-12-22

> "Lists all the Regions for a given account and their respective opt-in statuses." —
> https://docs.aws.amazon.com/accounts/latest/APIReference/API_ListRegions.html · read 2026-12-22

And it can take hours to record a use:

> "Recent activity usually appears within four hours." —
> https://docs.aws.amazon.com/IAM/latest/APIReference/API_GenerateServiceLastAccessedDetails.html · read 2026-12-22

Ending the open sessions changes the role itself, so putting the trust back does not undo it:

> "IAM then attaches a policy named AWSRevokeOlderSessions to the role." —
> https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html · read 2026-12-22

The account, the role IDs and the dates are placeholders in AWS's own example form.

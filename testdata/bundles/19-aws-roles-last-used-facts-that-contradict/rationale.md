# 19 — roles whose own facts cannot both be true

Case 17's account, Regions and time of the read, 2026-12-21T12:00:00Z, with four other roles at `/`,
each trusting GitHub's `repo:acme/*`, and each with a last-accessed job that lists `s3`:

| Role | Made | `RoleLastUsed` | `s3` last used |
|---|---|---|---|
| `deploy-legacy` | 2024-01-02 | empty | no date |
| `deploy-remade` | 2026-12-11 | 2026-03-01, `eu-west-1` | 2026-03-01, `eu-west-1` |
| `batch-export` | 2024-01-02 | 2026-03-01, `eu-west-1` | 2026-07-01, `eu-west-1` |
| `nightly-copy` | 2024-01-02 | empty | 2026-05-01, `eu-west-1` |

No date of a use is within the 90 days, so each date read alone would say a role unused.

**Expected.** Only `deploy-legacy` has `unused_90_days` `yes`, a `removal`, and findings whose `used` is
`no`. The other three have `not-known`, no `removal`, and findings whose `used` is `not-known`. One of
two facts of each is wrong, nothing in the bundle says which, and the sentence names both:
- `deploy-remade` was used before it was made. The use may be of an earlier role of that name, and
  then nothing is known of this one, which is 10 days old.
- `batch-export` was used with `s3` four months after AWS says it was last used at all. A use
  usually appears within four hours, so a delay is no likely reason.
- `nightly-copy` was used with `s3` 234 days before the read, and AWS recorded no use of it in the 400.

A contradiction within one role says nothing of another, so `deploy-legacy` keeps its answer. One that
touches the time of the read or the list of Regions, which every role's answer rests on, would leave
no role said unused.

The command exits 0 and says nothing on standard error.

**Why.** To be told that a role in use can be removed is the worst this can say, so where two facts
disagree neither is taken. How far AWS's own records may differ is AWS's:

> "Recent activity usually appears within four hours." —
> https://docs.aws.amazon.com/IAM/latest/APIReference/API_GenerateServiceLastAccessedDetails.html · read 2026-12-22

> "Activity is only reported for the trailing 400 days." —
> https://docs.aws.amazon.com/IAM/latest/APIReference/API_RoleLastUsed.html · read 2026-12-22

The account, the role IDs and the dates are placeholders in AWS's own example form.

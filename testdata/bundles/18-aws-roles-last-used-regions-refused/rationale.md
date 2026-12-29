# 18 — when each role was last used, with the account's Regions refused

Case 17's bundle with `account:ListRegions` refused: no `regions`, and a line in `refused` for
the call, in AWS's code and words with the caller taken out.

**Expected.**
- `deploy-legacy` and `audit-2013`: `use` is `none-recorded` with `unused_90_days` `not-known`, and
  every finding's `used` is `not-known`. The sentence says AWS refused `account:ListRegions`, which
  says which Regions the account has enabled, and that AWS records a role's use only in the Regions
  it lists, so whether the role went unused for 90 days is not known. Their `services` say a
  service with no use recorded is not known to be unused, for the same reason. No `removal`.
- `partner-reader`: as in case 17, `unused_90_days` `no` and `used` `not-known`: a use recorded 3
  days before the read is a use, whichever Regions the account has.
- `batch`: as in case 17.

The command exits 0 and names the refusal on standard error.

**Why.** Without the Regions the account may use, no record can say a role went unused: a role
used only in a Region AWS does not track, such as `ca-west-1`, leaves none.

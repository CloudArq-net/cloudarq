# 78 — a subject matched ignoring case

The grant pins `aud` to `sts.amazonaws.com` and matches `sub` against
`repo:acme/infra:ref:refs/heads/main` under `StringEqualsIgnoreCase`.

**Expected.** `DeployFromMainInAnyCase` → **outsider**, unknown: the owner `acme`, pinned by name,
recyclable, never exact.

**Why.** `StringEqualsIgnoreCase` is exact matching that ignores case, so the grant admits that
subject in every ASCII letter casing and no other: `repo:ACME/Infra:ref:refs/heads/main` passes,
`repo:acme/web:ref:refs/heads/main` does not. Read in lower case, the subject names the owner
`acme`, so every token the grant admits names `acme` in some casing. Whether two names that differ
only in letter case are one owner on GitHub is not settled by any sentence the census holds, so
`ACME` may be another owner, one the grant admits and does not name. The place is the outsider
`acme`'s, and unknown; declaring `github:acme` does not make it yours while that stays unsettled.
A subject holding a letter outside ASCII that has case variants of its own is read as possibly
matching, that letter standing for any run of characters, since AWS documents no folding for it:
the read may be wider than AWS's, never narrower.

> "Exact matching, ignoring case" — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html (`StringEqualsIgnoreCase`) · read 2026-11-23

# 84 — an owner's name beside an owner id the parser cannot read

The subject names the owner `acme`, and `repository_owner_id` is constrained under
`ForAllValues:StringEquals`, while the declaration is `github:acme@123456`.

**Expected.** `AcmeBesideAnOwnerIDNotRead` → **outsider**, unknown: the owner `acme`, pinned by
name, recyclable, not declared.

**Why.** `repository_owner_id` is single-valued, and a set operator on a single-valued key does not
restrict what it looks like it restricts: the parser leaves the constraint unread. What it admits
of the owner's id is then not known, so the grant may admit tokens of an owner whose id is not
`123456` and who is called `acme` now, as an owner may be once the name is released and claimed
again. The subject's name does not say which owner holds it, so the grant is not placed yours; nor
is the outsider known, since every token it admits may be of the owner declared.

> "Do not use condition set operators ForAllValues or ForAnyValue with single-valued context keys." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-single-vs-multi-valued-context-keys.html · read 2026-09-23
> "If your policy statement has multiple condition operators, the condition operators are evaluated using a logical `AND`." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-logic-multiple-context-keys-or-values.html · read 2026-11-23
> "Syntax: `repo:ORG-NAME/REPO-NAME:ref:refs/heads/BRANCH-NAME`" — https://docs.github.com/en/actions/reference/security/oidc · read 2026-09-23
> "After changing your organization's name, your old organization name becomes available for someone else to claim." — https://docs.github.com/en/organizations/managing-organization-settings/renaming-an-organization · read 2026-09-23

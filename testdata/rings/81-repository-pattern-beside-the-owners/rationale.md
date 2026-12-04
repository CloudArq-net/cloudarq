# 81 — a pattern on the repository beside the owners it may hold out

Two owner ids pinned exactly, the first declared as yours (`github:@123456`), once beside a
`StringLike` pattern on the repository's name and once alone.

**Expected.**
- `OwnerIDsBesideARepositoryPattern` → **outsider**, unknown: the owner `654321`, by id, not
  recyclable, not declared, beside the declared `123456`.
- `OwnerIDsReadWhole` → **outsider**, exact: the same owners.

**Why.** The condition operators of a statement are evaluated using a logical AND, and the values
of one key using a logical OR, so the first statement admits a token only if its owner's id is one
of the two and its repository's name matches `octo-org/*`. AWS's GitHub tab lists
`repository_owner_id` and `repository` (census v0.2.0). The engine reads the ids exactly, and does
not read a pattern on a repository's name for an owner: the census records the claim as naming a
repository, not how its value is composed. That pattern may hold out `654321` and leave the
statement to `123456`, which is yours, so the outsider rests on an owner nobody read it to admit,
and it is unknown. The second statement holds nothing the engine did not read: `654321` can
assume the role, and its outsider stays exact.

> "If your policy statement has multiple condition operators, the condition operators are evaluated using a logical `AND`." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-logic-multiple-context-keys-or-values.html · read 2026-11-23
> "If a single condition operator includes multiple values for a context key, those values are evaluated using a logical `OR`." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-logic-multiple-context-keys-or-values.html · read 2026-11-23
> "Case-sensitive matching. The values can include multi-character match wildcards (*) and single-character match wildcards (?) anywhere in the string." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html (`StringLike`) · read 2026-09-23
> "AWS STS condition key IdP JWT claim Available in session actor actor No actor_id actor_id No job_workflow_ref job_workflow_ref No repository repository No repository_id repository_id No repository_owner_id repository_owner_id No workflow workflow No ref ref No environment environment No enterprise_id enterprise_id No" — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html · read 2026-09-24 (recorded in the census, `aws_condition_keys`)

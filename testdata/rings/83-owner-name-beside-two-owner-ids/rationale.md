# 83 — an owner's name beside two owner ids, one of them declared

The subject names the owner `acme`, and `repository_owner_id` holds `123456` or `999999`, while
the declaration is `github:acme@123456`.

**Expected.** `AcmeBesideTwoOwnerIDs` → **outsider**, unknown: the owner `acme`, pinned by name,
recyclable, not declared; the owner `123456`, by id, declared; and the owner `999999`, by id, not
declared.

**Why.** The condition operators are evaluated using a logical AND, and the values of one key using
a logical OR, so a token is admitted if its subject leads with `repo:acme/infra:` and its owner's
id is either. A token whose owner's id is `123456` is of the owner declared; one whose owner's id
is `999999` is of another owner, who may be called `acme` once the name is released and claimed
again. The subject's name does not say which holds it, and the policy admits both, so the grant is
not yours; nor is the outsider known, since every token it admits may be of the owner declared.

> "If your policy statement has multiple condition operators, the condition operators are evaluated using a logical `AND`." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-logic-multiple-context-keys-or-values.html · read 2026-11-23
> "If a single condition operator includes multiple values for a context key, those values are evaluated using a logical `OR`." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-logic-multiple-context-keys-or-values.html · read 2026-11-23
> "Syntax: `repo:ORG-NAME/REPO-NAME:ref:refs/heads/BRANCH-NAME`" — https://docs.github.com/en/actions/reference/security/oidc · read 2026-09-23
> "After changing your organization's name, your old organization name becomes available for someone else to claim." — https://docs.github.com/en/organizations/managing-organization-settings/renaming-an-organization · read 2026-09-23
> "AWS STS condition key IdP JWT claim Available in session actor actor No actor_id actor_id No job_workflow_ref job_workflow_ref No repository repository No repository_id repository_id No repository_owner_id repository_owner_id No workflow workflow No ref ref No environment environment No enterprise_id enterprise_id No" — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html · read 2026-09-24 (recorded in the census, `aws_condition_keys`)

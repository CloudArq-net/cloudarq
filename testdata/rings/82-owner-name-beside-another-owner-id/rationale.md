# 82 — an owner's name beside another owner's id

The subject names the owner `acme`, and `repository_owner_id` holds the id `999999`, while the
declaration is `github:acme@123456`: the owner named `acme` whose id is `123456`.

**Expected.** `AcmeBesideAnotherOwnersID` → **outsider**, exact: the owner `acme`, pinned by name,
recyclable, not declared, and the owner `999999`, by id, not declared.

**Why.** The condition operators of a statement are evaluated using a logical AND, so a token is
admitted only if its subject leads with `repo:acme/infra:` and its owner's id is `999999`. A token
names one repository, whose owner has one id, so every token admitted is of the owner whose id is
`999999`, whatever it is called. The declaration says the owner of yours is `123456`: an owner
whose id is `999999` is not that one, though it is called `acme` now, as an owner may be once a
name is released and claimed again. Matching the subject's name alone would place the grant yours;
the id beside it shows the holder to be someone else, and nothing the engine did not read stands
between, so the outsider is exact.

> "If your policy statement has multiple condition operators, the condition operators are evaluated using a logical `AND`." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-logic-multiple-context-keys-or-values.html · read 2026-11-23
> "Syntax: `repo:ORG-NAME/REPO-NAME:ref:refs/heads/BRANCH-NAME`" — https://docs.github.com/en/actions/reference/security/oidc · read 2026-09-23
> "In your cloud provider's OIDC configuration, configure the `sub` condition to require a `repository_owner_id` claim that matches the required value." — https://docs.github.com/en/actions/reference/security/oidc · read 2026-09-23
> "After changing your organization's name, your old organization name becomes available for someone else to claim." — https://docs.github.com/en/organizations/managing-organization-settings/renaming-an-organization · read 2026-09-23
> "AWS STS condition key IdP JWT claim Available in session actor actor No actor_id actor_id No job_workflow_ref job_workflow_ref No repository repository No repository_id repository_id No repository_owner_id repository_owner_id No workflow workflow No ref ref No environment environment No enterprise_id enterprise_id No" — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html · read 2026-09-24 (recorded in the census, `aws_condition_keys`)

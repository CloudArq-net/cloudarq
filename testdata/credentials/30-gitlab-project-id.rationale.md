# 30 — a GitLab expression pinned to the project id

Hand-written fixture, 2026-10-09.

## Document

`subject: null` and a `claimsMatchingExpression` under the GitLab issuer:
`claims['sub'] matches 'project_path:acme/web:ref_type:branch:ref:*'` and
`claims['project_id'] eq '57382910'`.

## Expected

`{aud="api://AzureADTokenExchange", project_id="57382910", sub=like:"project_path:acme/web:ref_type:branch:ref:*"}`,
exact, no anomalies.

## Why

Microsoft now lists `project_id` for GitLab: "Claim `sub` supports operators
`eq` and `matches`." and "Claim `project_id` supports operator `eq`." Both
clauses are inside the documented language, so each is read as written and
met in one Term.

Microsoft states GitLab's rule on two pages that differ, and an expression is
read as written only when it meets both. The flexible credential page: "When
you use mutable subjects with GitLab, your flexible federated identity
credential expression must match the `sub` and `project_id` claims." The
mutable subjects page: "For GitLab, a flexible federated identity credential
must match the `sub` claim and one or more of the following additional
claims", `project_id`, `namespace_id` and `user_id`, and "These additional
claims are required regardless of whether `sub` starts with `project_path` or
`project_id`." A clause on `project_id` meets both, whatever the subject, so
this credential needs no decision about whether its subject is mutable.

The subject here is the mutable one: Microsoft says "By default, GitLab builds
the `sub` claim from the project path, which is name-based and mutable", and
Microsoft's own GitLab example is this shape, a `project_path` subject beside
`claims['project_id'] eq '57382910'`. The `project_id` clause is what pins the
credential to one project after a rename: GitLab says "`project_id` is
globally unique and remains the same for the lifetime of the project."

Before Microsoft listed it, a clause on `project_id` was an undocumented claim
and read as Unknown, which was wider than this and safe; the reading is now
exact because the page says so.

## Sources

- https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-flexible-federated-identity-credentials (ms.date 2026-09-18, read 2026-10-09), "Issuer URLs, supported claims, and operators by platform", GitLab tab
- https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-federated-credential-mutable-subjects (ms.date 2026-07-28, read 2026-10-09), "GitLab: add required immutable claims to a flexible federated identity credential"
- https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-set-up-flexible-federated-identity-credential (ms.date 2026-09-18, read 2026-10-09), "More examples of Flexible Federated identity credentials", GitLab tab
- https://docs.gitlab.com/ci/secrets/id_token_authentication/ (read 2026-10-09), "Use ID token claims in cloud trust policies"

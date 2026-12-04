# 32 — a GitLab expression on the immutable subject alone

Hand-written fixture, 2026-10-09, after Microsoft's own example.

## Document

`subject: null` and a `claimsMatchingExpression` under the GitLab issuer of one
clause: `claims['sub'] matches 'project_id:57382910:*'`.

## Expected

`{aud="api://AzureADTokenExchange", sub=?("required claim missing")}`,
inexact, with one `unmodelled-construct` anomaly on `sub`, Construct
`missing required claim`, whose sentence names the group `project_id,
namespace_id or user_id`, and a caveat carrying it.

## Why

This is the expression Microsoft's mutable subjects page shows first for
GitLab, and the two pages that state GitLab's rule disagree about it.

The flexible credential page requires `project_id` only "When you use mutable
subjects with GitLab", and this subject is not mutable by Microsoft's own
account: GitLab "lets a project present a subject that leads with the
immutable `project_id` instead of `project_path`", and every subject the
pattern admits begins `project_id:`. So that page's rule is waived.

The mutable subjects page, a few paragraphs after the example, says: "For
GitLab, a flexible federated identity credential must match the `sub` claim
and one or more of the following additional claims", `project_id`,
`namespace_id` and `user_id`, and "These additional claims are required
regardless of whether `sub` starts with `project_path` or `project_id`." The
expression names none of them.

Which rule Entra enforces is not stated, and reading the pattern as written
would be narrower than Entra if it enforces the second and applies nothing of
an expression outside it. So the expression is read under both, and nothing
it says survives.

What the case guards: the waiver for an immutable subject lifts only the rule
that depends on the subject. A reader that took "the subject is immutable" to
mean "the expression is complete" would read this exactly.

## Sources

- https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-flexible-federated-identity-credentials (ms.date 2026-09-18, read 2026-10-09), "Issuer URLs, supported claims, and operators by platform", GitLab tab
- https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-federated-credential-mutable-subjects (ms.date 2026-07-28, read 2026-10-09), "GitLab: use an immutable subject" and "GitLab: add required immutable claims to a flexible federated identity credential"

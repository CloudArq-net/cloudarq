# 31 — a GitLab expression on a mutable subject with no project id

Hand-written fixture, 2026-10-09.

## Document

`subject: null` and a `claimsMatchingExpression` under the GitLab issuer:
`claims['sub'] matches 'project_path:acme/web:*'` and
`claims['namespace_id'] eq '72'`.

## Expected

`{aud="api://AzureADTokenExchange", sub=?("required claim missing")}`,
inexact, with two `unmodelled-construct` anomalies, each a caveat:

- on `namespace_id`, Construct `claims['namespace_id']`: Microsoft names the
  claim in a GitLab rule but does not list it among the issuer's supported
  claims and operators;
- on `sub`, Construct `missing required claim`: the expression names no clause
  on `project_id` and does not confine `sub` to subjects that begin with
  `"project_id:"`.

## Why

The expression meets one of Microsoft's two GitLab rules and not the other.
The mutable subjects page asks for `sub` and "one or more of the following
additional claims", `project_id`, `namespace_id` and `user_id`, and
`namespace_id` is one of them. The flexible credential page asks for more:
"When you use mutable subjects with GitLab, your flexible federated identity
credential expression must match the `sub` and `project_id` claims." This
subject is the mutable one; Microsoft: "Because a group or project path can be
renamed, transferred, or reclaimed, a subject that leads with `project_path`
is exposed to subject recycling."

Which rule Entra enforces is not stated. Under the flexible credential page's
rule this expression is outside the documented language, and whether Entra
refuses it, applies it as written or applies nothing of it is not stated; only
the last reading is wider than the clauses, so nothing they say survives and
`sub` carries the Unknown, as for a GitHub expression with no immutable claim
(case 23). Reading the two clauses as written would be narrower than Entra
under that reading.

The `namespace_id` clause has its own fact. The flexible credential page lists
`sub` and `project_id` for GitLab and nothing else, so whether Entra evaluates
a clause on `namespace_id` is not documented, though the other page names the
claim in its rule; the sentence says both rather than that Microsoft never
mentions it.

## Sources

- https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-flexible-federated-identity-credentials (ms.date 2026-09-18, read 2026-10-09), "Issuer URLs, supported claims, and operators by platform", GitLab tab
- https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-federated-credential-mutable-subjects (ms.date 2026-07-28, read 2026-10-09), "GitLab: use an immutable subject" and "GitLab: add required immutable claims to a flexible federated identity credential"

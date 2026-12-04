# 12 — claim names that differ from the documented ones only by case

Hand-written fixture, 2026-09-13.

## Document

`claims['SUB'] eq '…' and claims['REPOSITORY_ID'] eq '456789'`.

## Expected

`{aud="api://AzureADTokenExchange", sub=?("required claim missing")}`,
inexact, with a `claim-folded` anomaly and a caveat for each of the two
names, on the documented claim it folds to (`sub` for `claims['SUB']`,
`repository_id` for `claims['REPOSITORY_ID']`), and an
`unmodelled-construct` anomaly and caveat on `sub` for each of the two
required groups the expression does not name as documented.

## Why

Microsoft's tables spell the claims `sub`, `job_workflow_ref`,
`repository_id` and `repository_owner_id`, and say nothing about the case of
`<claimName>`. A clause counts as documented only when its name is spelled
exactly as the issuer's list spells it. For any other name Entra may refuse
the expression, apply the clause as written, read it as the claim it folds
to, or drop that clause alone, so the folded claim is Unknown and the clause
meets none of the issuer's rules. Counted that way, the expression names
neither `sub` nor `repository_id` or `repository_owner_id`, which Microsoft
says it must; whether Entra refuses such an expression, applies it as
written or applies nothing of it is not documented, and applied as nothing it
admits every token from the issuer, a repository other than `acme/infra`
included. So nothing the expression says is held and `sub` is Unknown. A
name that Unicode case folding makes a documented one, a long s for an s, is
read the same way.

## Sources

- https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-flexible-federated-identity-credentials (ms.date 2026-08-14)

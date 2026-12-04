# 06 — neither subject nor claimsMatchingExpression

Hand-written fixture, 2026-09-13.

## Document

`subject: null`, no `claimsMatchingExpression`: what a flexible credential
looks like when read through Graph v1.0, or through Resource Manager at a
stable api-version.

## Expected

`{aud="api://AzureADTokenExchange", sub=?("no subject constraint")}`,
inexact, with a caveat on `sub` and an anomaly `no-subject-constraint`.

## Why

Graph documents `subject` as "Nullable. Defaults to `null` if not set" and
`claimsMatchingExpression` the same, so a document with neither is
well-formed. But the v1.0 endpoint omits `claimsMatchingExpression`
altogether, and so does Resource Manager, which holds a user-assigned
managed identity's credentials, at every stable api-version: Microsoft's API
specification defines the member at `2025-01-31-preview` and
`2025-05-31-preview` and at none of `2018-11-30`, `2023-01-31` and
`2024-11-30`. So this shape is also exactly what a flexible credential looks
like when read from the wrong endpoint or at the wrong version. The
constraint may exist unseen. An unconstrained subject would report a
credential that admits every token from the issuer, which is the widest
possible finding, made on evidence that does not support it; Unknown with
the reason stated is the honest set.

## Sources

- https://learn.microsoft.com/en-us/graph/api/resources/federatedidentitycredential?view=graph-rest-beta
- https://github.com/Azure/azure-rest-api-specs, `specification/msi/resource-manager/Microsoft.ManagedIdentity/ManagedIdentity/{stable,preview}/<version>/ManagedIdentity.json` at commit 09685799a1c25766ba250f5cd6051659be8a4e50, read 2026-10-09: `claimsMatchingExpression` appears 3 times in `preview/2025-01-31-preview`, 2 times in `preview/2025-05-31-preview`, and 0 times in `stable/2018-11-30`, `stable/2023-01-31` and `stable/2024-11-30`

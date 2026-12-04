# 33 — a managed identity's flexible credential, as Resource Manager's preview returns it

Microsoft's own sample response for *Federated Identity Credentials - Get* at
api-version `2025-01-31-preview`, from Microsoft's published API
specification, copied verbatim, 2026-10-09.

## Document

An Azure Resource Manager resource: `id`, `name`, `type`, and a `properties`
object holding `issuer`, `audiences` and a `claimsMatchingExpression` in place
of `subject`. It is the shape a user-assigned managed identity's flexible
credential has, which no stable api-version returns: the member is defined at
`2025-01-31-preview` and `2025-05-31-preview` and at none of the stable
versions (case 06).

## Expected

Issuer `https://oidc.prod-aks.azure.com/TenantGUID/IssuerGUID`; admits
`{aud="api://AzureADTokenExchange", sub=?("unparseable expression")}`,
inexact, with one `unmodelled-construct` anomaly on `sub`, Construct
`unparseable clause`, whose sentence quotes the clause, and a caveat carrying
it. `Name` is the resource's `name`, `ID` the resource's `id`, and `Source`
the resource's own bytes.

## Why

Microsoft's flexible credential page now says "Flexible federated identity
credentials are supported for applications and user-assigned managed
identities", and writes a managed identity's through Resource Manager at
`api-version=2025-01-31-preview`. The parser reads `claimsMatchingExpression`
under `properties` as it reads the other members there (case 28); this case
shows the member arriving that way rather than assuming it.

The sample's expression is outside the documented grammar. Microsoft's
language table says the comparand "must be contained within single quotes",
and `system:serviceaccount:ns:*` is not, so the clause is not read, and an
expression with a clause outside the grammar is read for nothing: `sub` is
Unknown. Its issuer, an AKS cluster's, is not one of the three Microsoft
documents expressions for either ("GitHub, GitLab, and Terraform Cloud"),
which alone would leave `sub` Unknown; the grammar is judged first, so the
sentence names the clause.

The document is Microsoft's rather than hand-written so that the corpus holds
what Microsoft says Resource Manager returns, quirks included, not what a
reader of the specification expected it to.

## Sources

- https://github.com/Azure/azure-rest-api-specs, `specification/msi/resource-manager/Microsoft.ManagedIdentity/ManagedIdentity/preview/2025-01-31-preview/examples/FlexibleFederatedIdentityCredentialGet.json`, the body of the 200 response, read at commit 09685799a1c25766ba250f5cd6051659be8a4e50 (last changed there in commit 37886acc4980d7ac8753fafe90619cae296eb477); MIT License, Copyright (c) 2017 Microsoft
- https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-flexible-federated-identity-credentials (ms.date 2026-09-18, read 2026-10-09): "Supported identity resources", the language structure table, and the user-assigned managed identity request

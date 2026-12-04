# 28 — a user-assigned managed identity's credential, as Resource Manager returns it

Microsoft's own sample response for *Federated Identity Credentials - Get*
(REST API version 2023-01-31), copied verbatim, 2026-09-13.

## Document

An Azure Resource Manager resource: `id`, `name`, `type`, and a `properties`
object holding `issuer`, `subject` and `audiences`.

## Expected

Issuer `https://oidc.prod-aks.azure.com/TenantGUID/IssuerGUID`; admits
`{aud="api://AzureADTokenExchange", sub="system:serviceaccount:ns:svcaccount"}`
exactly; no anomaly; `Name` is the resource's `name`, `ID` the resource's
`id`, and `Source` the resource's own bytes.

## Why

A user-assigned managed identity's credentials are not Graph objects: they
are Resource Manager resources under
`Microsoft.ManagedIdentity/userAssignedIdentities/{name}/federatedIdentityCredentials`,
and the REST reference defines the credential's members as
`properties.audiences`, `properties.issuer` and `properties.subject`. The
list endpoint wraps them in the same `value` collection Graph uses. The
parser reads the credential where the API put it, so that a collector hands
over the response body as received and a credential pinned to one Kubernetes
service account is reported as exactly that, never as a document with no
issuer, no subject and no audience, which is what reading the envelope as
the credential produced.

The issuer's path keeps its case: `NormaliseIssuer` lower-cases the host
alone, because a per-tenant issuer's path is part of its identity.

This credential is classic because it sets `subject`, not because a managed
identity cannot hold any other kind. Microsoft's flexible credential page
once said the support "exists only for federated identity credentials
configured on application objects currently" (ms.date 2026-08-14); it now
says "Flexible federated identity credentials are supported for applications
and user-assigned managed identities" (ms.date 2026-09-18), written through
Resource Manager at `api-version=2025-01-31-preview`. That version returns
the expression under `properties` (case 33). This sample's version,
`2023-01-31`, has no `claimsMatchingExpression` member, so a flexible
credential read at it arrives with no subject and no expression, which the
parser reports as an unknown subject constraint (case 06).

## Sources

- https://learn.microsoft.com/en-us/rest/api/managedidentity/federated-identity-credentials/get?view=rest-managedidentity-2023-01-31 (updated 2025-09-16): the sample response and the *FederatedIdentityCredential* definition table
- https://learn.microsoft.com/en-us/rest/api/managedidentity/federated-identity-credentials/list?view=rest-managedidentity-2023-01-31: the `value` collection with `nextLink`
- https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-flexible-federated-identity-credentials (ms.date 2026-09-18, read 2026-10-09), "Supported identity resources" and the user-assigned managed identity request; the earlier sentence is in the page's revision of ms.date 2026-08-14, MicrosoftDocs/entra-docs commit 66ae3e69eb6e45d921fa5c0c537b7be2ea195ed2

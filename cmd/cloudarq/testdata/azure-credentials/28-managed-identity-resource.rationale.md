# 28 — a managed identity's resource, answered

**The document.** `testdata/credentials/28-managed-identity-resource.json`, Microsoft's sample. Its own
rationale says what the parser reads under `properties`.

**What the answer adds.** Every member is written under `properties.`, as the answer's `written` and
`issuerWritten` say. The sample's issuer, `https://oidc.prod-aks.azure.com/TenantGUID/IssuerGUID`, holds
placeholders where an AKS issuer holds a tenant and a cluster, so the census does not match it, and the
grant lands with anyone, unknown, because whether that issuer requires an account was not surveyed.
The answer is for "this workload identity": a single document does not say it is a managed identity's,
so the Conditional Access bound is said conditionally, as for any document.

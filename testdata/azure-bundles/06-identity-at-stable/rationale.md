# 06 · A managed identity read at ARM's stable version

The tenant is `eeeeeeee-0000-4000-8000-000000000000`, and every ID, name and repository in the case is
made up. The bundle is the collector's own output: `go test ./azure/ -run TestTheAzureCorpus -update`
in `internal/collect` writes it from the scripted answers in `internal/collect/azure/corpus_test.go`,
and the same test fails when the collector would now write anything else. Microsoft's pages were
read on 2026-10-09.

**What it holds.** One user-assigned managed identity whose credentials ARM would not serve at
`2025-01-31-preview`, answering `NoRegisteredProviderFound`. The collector read them again at
`2024-11-30`: one credential, `github-tags`, with an issuer and an audience and neither a `subject`
nor an expression. `read_at` is `arm/2024-11-30`, and one limit line says the preview was not served
and the stable version does not show a flexible credential's `claimsMatchingExpression`. The bundle
is partial for that line, and for the one every bundle holds whose subscriptions ARM answered (case
11); nothing was refused.

**Why the collector wrote it so.** A credential read at the stable version cannot show an expression
whatever Entra holds, so a missing `subject` there is not a credential that admits no one. The
collector names where it read (`read_at`) and why (the limit), so the engine reads this door as not
shown, never as closed. It falls back only on the codes ARM gives for a version it does not serve;
a refusal of any other kind, a 403 above all, is a refusal and is never asked again elsewhere.

**Microsoft's behaviour it relies on.**
- `NoRegisteredProviderFound` is the code for "API version not supported for the resource type",
  with the message "No registered resource provider found for location {location} and API version
  {api-version} for type {resource-type}" [RP].
- The stable 2024-11-30 schema has no `claimsMatchingExpression` [ARMFIC].
- Microsoft says the Azure CLI, Azure PowerShell and Terraform "see an error" reading a flexible
  credential configured through Graph or the portal [FLEX]. It does not say whether ARM's stable
  version answers such a credential with an error or without its expression; this case holds the
  second. Were ARM to answer the first, the door would be refused, as case 07's application is.

**The lists of blueprints.** Graph's list of agentIdentityBlueprint objects and its list of
agentIdentity objects each answered one empty page, so both are `read` with `"items": []`, and
every application here is known not to be a blueprint: the first list "Doesn't return other types
of application objects", so one read whole that does not name an application says it is not one
[BPLIST] [AILIST]. Those two pages were read on 2026-10-10.

**The service principals.** Graph's list of service principals [SPLIST] answered one empty page,
so `service_principals` is `read`, counts none and holds no vendor, and `resource_principals` is
empty. The case scripts no principal so that it shows its doors alone; cases 20 to 26 hold
principals. That page was read on 2026-10-10.

**The delegations.** Each subscription holds its Azure Lighthouse members: `managedByTenants`, here
naming no tenant, and the lists of registration definitions at the subscription, of registration
assignments at it, and of its resource groups, each `read` with no items, so no role is named and no
resource group's assignments were asked about. A subscription holds a definition for each delegation
of it or of any of its resource groups [LHARCH]; cases 27 to 32 hold delegations. That page was read on
2026-10-10.

## Sources

- [RP] https://learn.microsoft.com/en-us/azure/azure-resource-manager/troubleshooting/error-register-resource-provider
- [ARMFIC] https://learn.microsoft.com/en-us/rest/api/managedidentity/federated-identity-credentials/list
- [FLEX] https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-flexible-federated-identity-credentials
- [BPLIST] https://learn.microsoft.com/en-us/graph/api/agentidentityblueprint-list?view=graph-rest-1.0
- [AILIST] https://learn.microsoft.com/en-us/graph/api/agentidentity-list?view=graph-rest-1.0
- [SPLIST] https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list?view=graph-rest-1.0
- [LHARCH] https://learn.microsoft.com/en-us/azure/lighthouse/concepts/architecture

# 05 · A managed identity read at ARM's preview

The tenant is `eeeeeeee-0000-4000-8000-000000000000`, and every ID, name and repository in the case is
made up. The bundle is the collector's own output: `go test ./azure/ -run TestTheAzureCorpus -update`
in `internal/collect` writes it from the scripted answers in `internal/collect/azure/corpus_test.go`,
and the same test fails when the collector would now write anything else. Microsoft's pages were
read on 2026-10-09.

**What it holds.** No applications. One subscription with one user-assigned managed identity,
`deployer`, whose two credentials were read at `2025-01-31-preview`: one flexible, with
`claimsMatchingExpression` in its `properties`, and one classic, with a `subject`. Every door was read
whole. The subscriptions list is `partial`, with the line every bundle holds whose subscriptions ARM
answered: ARM lists only the subscriptions the sign-in has been granted access to (case 11).

**Why the collector wrote it so.**
- The identity keeps its ARM resource ID, its name and the three IDs ARM gives under `properties`,
  `clientId`, `principalId` and `tenantId`. Its `tags` and `systemData`, which ARM sent and which
  name the person who created it, are not kept [UAMI].
- Each credential keeps `id`, `name`, `type` and `properties`, the properties byte for byte; the
  `systemData` ARM sent beside them is dropped. The two are sorted by their own `id`.
- `read_at` is `arm/2025-01-31-preview`: the collector asks ARM for an identity's credentials at
  the first version whose schema carries `claimsMatchingExpression` [SPEC].

**Microsoft's behaviour it relies on.**
- The 2025-01-31-preview schema defines `claimsMatchingExpression`, "Introduced in
  2025-01-31-preview" [SPEC], and Microsoft's own example creates a flexible credential on a
  user-assigned managed identity at `?api-version=2025-01-31-preview` [FLEX].
- "For a user-assigned managed identity, Azure Resource Manager accepts and returns the properties
  through the `Microsoft.ManagedIdentity` federated identity credential resource" [FLEX].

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

- [UAMI] https://learn.microsoft.com/en-us/rest/api/managedidentity/user-assigned-identities/list-by-subscription
- [SPEC] https://github.com/Azure/azure-rest-api-specs/blob/37886acc4980d7ac8753fafe90619cae296eb477/specification/msi/resource-manager/Microsoft.ManagedIdentity/ManagedIdentity/preview/2025-01-31-preview/ManagedIdentity.json
- [FLEX] https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-flexible-federated-identity-credentials
- [BPLIST] https://learn.microsoft.com/en-us/graph/api/agentidentityblueprint-list?view=graph-rest-1.0
- [AILIST] https://learn.microsoft.com/en-us/graph/api/agentidentity-list?view=graph-rest-1.0
- [SPLIST] https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list?view=graph-rest-1.0
- [LHARCH] https://learn.microsoft.com/en-us/azure/lighthouse/concepts/architecture

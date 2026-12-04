# 10 · Many doors across two subscriptions

The tenant is `eeeeeeee-0000-4000-8000-000000000000`, and every ID, name and repository in the case is
made up. The bundle is the collector's own output: `go test ./azure/ -run TestTheAzureCorpus -update`
in `internal/collect` writes it from the scripted answers in `internal/collect/azure/corpus_test.go`,
and the same test fails when the collector would now write anything else. Microsoft's pages were
read on 2026-10-09.

**What it holds.** Three applications: `deploy` with a GitHub credential, `billing` with a GitLab
one, `audit` with none. Two subscriptions: `production`, in the bundle's tenant, with two identities,
`deployer` (a GitHub credential) and `runner` (an AKS cluster's issuer and a Kubernetes service
account's subject); and `partner reporting`, whose `tenantId` is another tenant,
`ffffffff-0000-4000-8000-000000000000`, with one identity, `reporter`, holding a flexible GitHub
credential pinned to `repository_owner_id`. Every door was read
whole. The subscriptions list is `partial`, with the line every bundle holds whose subscriptions ARM
answered: ARM lists only the subscriptions the sign-in has been granted access to (case 11).

**Why the collector wrote it so.**
- Every list is sorted by ID, applications, subscriptions, identities and credentials alike, so the
  order Graph and ARM answered in, and the order the doors' calls finished in, never reach the
  bundle.
- A subscription whose `tenantId` differs from the bundle's is kept, with its identities, and
  `tenantId` says whose it is; the engine says so, and does not take its doors for the tenant's own.
- The identities' `systemData` and `tags`, which name the people who made them, are not kept.

**Microsoft's behaviour it relies on.**
- A subscription carries its own `tenantId`, "The subscription tenant ID", and `managedByTenants`,
  "An array containing the tenants managing the subscription" [SUBS].
- ARM lists a subscription's user-assigned identities with `properties.clientId`, `principalId`
  and `tenantId` [UAMI].
- For GitHub, a flexible credential "must match the `sub` claim and one or both of the following
  immutable claims", `repository_id` and `repository_owner_id` [FLEX].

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

- [SUBS] https://learn.microsoft.com/en-us/rest/api/resources/subscriptions/list
- [UAMI] https://learn.microsoft.com/en-us/rest/api/managedidentity/user-assigned-identities/list-by-subscription
- [FLEX] https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-flexible-federated-identity-credentials
- [BPLIST] https://learn.microsoft.com/en-us/graph/api/agentidentityblueprint-list?view=graph-rest-1.0
- [AILIST] https://learn.microsoft.com/en-us/graph/api/agentidentity-list?view=graph-rest-1.0
- [SPLIST] https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list?view=graph-rest-1.0
- [LHARCH] https://learn.microsoft.com/en-us/azure/lighthouse/concepts/architecture

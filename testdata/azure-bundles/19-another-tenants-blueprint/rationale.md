# 19 · An agentIdentity created by another tenant's blueprint

The tenant is `eeeeeeee-0000-4000-8000-000000000000`, and every ID, name and repository in the case is
made up. The bundle is the collector's own output: `go test ./azure/ -run TestTheAzureCorpus -update`
in `internal/collect` writes it from the scripted answers in `internal/collect/azure/corpus_test.go`,
and the same test fails when the collector would now write anything else. Microsoft's pages were
read on 2026-10-10.

**What it holds.** One application, `deploy`, and Graph's list of agentIdentityBlueprint objects,
read whole, names none. Graph listed one agentIdentity, whose `agentIdentityBlueprintId` is
`bf000000-0000-4000-8000-0000000000f9`, the appId of no application in this tenant: a multitenant
blueprint registered in another tenant and added to this one. Both lists are `read`.

**Why the collector wrote it so.**
- The agentIdentity is kept as Graph listed it, its blueprint's appId and all, though no door of
  this bundle is that blueprint: the blueprint's credentials are on its application object, which
  is in the tenant it was registered in, and no read of this tenant reaches them.
- `deploy`, which the list read whole does not name, is not a blueprint, and its credentials are
  asked where an application's are [FICS].

**Microsoft's behaviour it relies on.**
- Microsoft's page of agentIdentity objects in Entra says that blueprints can be configured as
  multitenant: "A multitenant blueprint can be published and added to other tenants, where it
  creates tenant-local" ones of the type [IDENTITIES, line 53].
- "A Microsoft Entra application is defined by its one and only application object, which resides
  in the Microsoft Entra tenant where the application was registered (known as the application's
  'home' tenant)" [OBJECTS], and an agentIdentityBlueprint "Inherits from application" [BPTYPE].
- The agentIdentity type's `agentIdentityBlueprintId` is the appId of the blueprint that defines
  its configuration [AITYPE].

**The service principals.** Graph's list of service principals [SPLIST] answered one empty page,
so `service_principals` is `read`, counts none and holds no vendor, and `resource_principals` is
empty. The case scripts no principal so that it shows its doors alone; cases 20 to 26 hold
principals, and the principal of the blueprint this case's agentIdentity names is in case 23.
That page was read on 2026-10-10.

**The delegations.** Each subscription holds its Azure Lighthouse members: `managedByTenants`, here
naming no tenant, and the lists of registration definitions at the subscription, of registration
assignments at it, and of its resource groups, each `read` with no items, so no role is named and no
resource group's assignments were asked about. A subscription holds a definition for each delegation
of it or of any of its resource groups [LHARCH]; cases 27 to 32 hold delegations. That page was read on
2026-10-10.

## Sources

- [BPLIST] https://learn.microsoft.com/en-us/graph/api/agentidentityblueprint-list?view=graph-rest-1.0
- [AILIST] https://learn.microsoft.com/en-us/graph/api/agentidentity-list?view=graph-rest-1.0
- [AITYPE] https://learn.microsoft.com/en-us/graph/api/resources/agentidentity?view=graph-rest-1.0
- [APPS] https://learn.microsoft.com/en-us/graph/api/application-list?view=graph-rest-1.0
- [FICS] https://learn.microsoft.com/en-us/graph/api/federatedidentitycredential-list?view=graph-rest-beta
- [BPTYPE] https://learn.microsoft.com/en-us/graph/api/resources/agentidentityblueprint?view=graph-rest-1.0
- [IDENTITIES] https://learn.microsoft.com/en-us/entra/agent-id/agent-identities, its source in
  MicrosoftDocs/entra-docs at `081ee7b2638a2302e4c7a3a0ae18dd2bd5ae75ad`
- [OBJECTS] https://learn.microsoft.com/en-us/entra/identity-platform/app-objects-and-service-principals
- [SPLIST] https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list?view=graph-rest-1.0
- [LHARCH] https://learn.microsoft.com/en-us/azure/lighthouse/concepts/architecture

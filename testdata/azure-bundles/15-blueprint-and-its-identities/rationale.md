# 15 · An agentIdentityBlueprint, its two credentials and its two agentIdentity objects

The tenant is `eeeeeeee-0000-4000-8000-000000000000`, and every ID, name and repository in the case is
made up. The bundle is the collector's own output: `go test ./azure/ -run TestTheAzureCorpus -update`
in `internal/collect` writes it from the scripted answers in `internal/collect/azure/corpus_test.go`,
and the same test fails when the collector would now write anything else. Microsoft's pages were
read on 2026-10-10.

**What it holds.** Two applications. Graph's list of agentIdentityBlueprint objects names one of
them, `travel helper` (`a4000000-0000-4000-8000-0000000000a4`, appId
`b4000000-0000-4000-8000-0000000000a4`), and Graph's list of agentIdentity objects names two, each
with that appId as its `agentIdentityBlueprintId`. The blueprint's two credentials were read at the
path Microsoft documents for an agentIdentityBlueprint: one classic, a subject on GitHub's issuer,
and one flexible, a `claimsMatchingExpression` on a branch pattern and a repository ID. `deploy`,
which the list read whole does not name, had its credential read at an application's path. Both
lists are `read`.

**Why the collector wrote it so.**
- An item of the blueprints' list keeps `id` and `appId` and nothing else, and an item of the
  agentIdentity list `id` and `agentIdentityBlueprintId` and nothing else: the display names, the
  sponsors and whatever else Graph answers beside them are not kept, since a display name is free
  text and a sponsor is a person [AILIST].
- The blueprint's credentials are asked at
  `/beta/applications/{id}/microsoft.graph.agentIdentityBlueprint/federatedIdentityCredentials`,
  the path Microsoft gives for an agentIdentityBlueprint, and an application's at
  `/beta/applications/{id}/federatedIdentityCredentials` [FICS]. Both are read at Graph's beta, so
  both say `graph/beta`, and a flexible credential's expression is shown on either.
- Each list is sorted by ID, so the order Graph answered in never reaches the bundle.

**Microsoft's behaviour it relies on.**
- "Get a list of the agentIdentityBlueprint objects and their properties. Doesn't return other
  types of application objects." Its page supports `$select` and says "The default and maximum page
  size is 100" [BPLIST].
- "Retrieve a list of agentIdentity objects. Doesn't return other types of service principal
  objects.", with `$select` and the same page size [AILIST].
- The agentIdentity type's `agentIdentityBlueprintId` is the appId of the blueprint that defines
  its configuration, and the type lists no appId of its own [AITYPE].
- For an agentIdentityBlueprint, "GET
  /applications/{id}/microsoft.graph.agentIdentityBlueprint/federatedIdentityCredentials" [FICS].
- Whether Entra accepts a flexible credential on a blueprint, no page read says. The collector keeps
  what Graph answers, and this case holds one so that the engine is shown reading it as it reads an
  application's.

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

- [BPLIST] https://learn.microsoft.com/en-us/graph/api/agentidentityblueprint-list?view=graph-rest-1.0
- [AILIST] https://learn.microsoft.com/en-us/graph/api/agentidentity-list?view=graph-rest-1.0
- [AITYPE] https://learn.microsoft.com/en-us/graph/api/resources/agentidentity?view=graph-rest-1.0
- [APPS] https://learn.microsoft.com/en-us/graph/api/application-list?view=graph-rest-1.0
- [FICS] https://learn.microsoft.com/en-us/graph/api/federatedidentitycredential-list?view=graph-rest-beta
- [SPLIST] https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list?view=graph-rest-1.0
- [LHARCH] https://learn.microsoft.com/en-us/azure/lighthouse/concepts/architecture

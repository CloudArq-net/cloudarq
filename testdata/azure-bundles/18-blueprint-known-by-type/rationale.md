# 18 · An agentIdentityBlueprint known by its @odata.type alone

The tenant is `eeeeeeee-0000-4000-8000-000000000000`, and every ID, name and repository in the case is
made up. The bundle is the collector's own output: `go test ./azure/ -run TestTheAzureCorpus -update`
in `internal/collect` writes it from the scripted answers in `internal/collect/azure/corpus_test.go`,
and the same test fails when the collector would now write anything else. Microsoft's pages were
read on 2026-10-10.

**What it holds.** Two applications. Graph wrote `"@odata.type": "#microsoft.graph.agentIdentityBlueprint"`
on `travel helper` in its list of applications, and nothing on `deploy`; its `signInAudience` is
`AzureADMultipleOrgs`. Graph refused its list of agentIdentityBlueprint objects with 403, so that
list is `refused`. Graph's list of agentIdentity objects, read whole, names none, so nothing but
the type says what `travel helper` is. `travel helper`'s credential was read at the path Microsoft
documents for an agentIdentityBlueprint; `deploy`'s at an application's.

**Why the collector wrote it so.**
- An application's `@odata.type` is kept when Graph writes one as a string, and left out when it
  writes none. It is an annotation, not a property `$select` can name, so the collector never asks
  for it.
- An application is known to be a blueprint when either the list of blueprints names it or its
  `@odata.type` says so: here the type says so, and its credentials are asked where a blueprint's
  are [FICS].
- `deploy` is not known to be a blueprint, since the list that would say it is not one was refused,
  so its credentials are asked where an application's are.

**Microsoft's behaviour it relies on.**
- "This API also returns agentIdentityBlueprint objects, which are identified by the @odata.type
  property of #microsoft.graph.agentIdentityBlueprint" [APPS]. Whether the annotation survives the
  collector's `$select` no page says; this case is the bundle the collector writes when it does.
- An agentIdentityBlueprint "Inherits from application" [BPTYPE], and an application's
  `signInAudience` of `AzureADMultipleOrgs` is a multitenant one [APPTYPE].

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
- [BPTYPE] https://learn.microsoft.com/en-us/graph/api/resources/agentidentityblueprint?view=graph-rest-1.0
- [APPTYPE] https://learn.microsoft.com/en-us/graph/api/resources/application?view=graph-rest-1.0
- [SPLIST] https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list?view=graph-rest-1.0
- [LHARCH] https://learn.microsoft.com/en-us/azure/lighthouse/concepts/architecture

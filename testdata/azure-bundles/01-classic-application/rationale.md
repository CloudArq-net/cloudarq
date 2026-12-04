# 01 · Classic credentials on an application

The tenant is `eeeeeeee-0000-4000-8000-000000000000`, and every ID, name and repository in the case is
made up. The bundle is the collector's own output: `go test ./azure/ -run TestTheAzureCorpus -update`
in `internal/collect` writes it from the scripted answers in `internal/collect/azure/corpus_test.go`,
and the same test fails when the collector would now write anything else. Microsoft's pages were
read on 2026-10-09.

**What it holds.** One application, `deploy`, with two classic federated identity credentials: a
GitHub `subject` for the `main` branch and one for the `production` environment. One subscription,
holding no user-assigned identities. Nothing refused, nothing capped, and every door read whole.
The subscriptions list is `partial`, with the line every bundle holds whose subscriptions ARM
answered: ARM lists only the subscriptions the sign-in has been granted access to (case 11).

**Why the collector wrote it so.**
- The application is the four members the collector asks Graph for with `$select`, `id`, `appId`,
  `displayName` and `signInAudience`, and its credentials: its secrets and certificates are never
  asked for, and no owner arrives [APPS].
- Each credential is kept as Graph's beta wrote it, `"claimsMatchingExpression": null` and
  `"description": null` included, and the two are sorted by their own `id`, so the order Graph gave
  them in does not reach the bundle.
- `read_at` is `graph/beta`: the collector lists credentials at Graph's beta, the version whose
  resource carries `claimsMatchingExpression` [FIC].
- An empty identity list is `"items": []` with status `read`: ARM answered, and listed none.

**Microsoft's behaviour it relies on.**
- Graph lists an application's federated identity credentials at
  `GET /applications/{id}/federatedIdentityCredentials`, as a collection under `value` [FICS].
- `claimsMatchingExpression` is "Nullable. Defaults to `null` if not set" [FIC].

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

- [APPS] https://learn.microsoft.com/en-us/graph/api/application-list?view=graph-rest-1.0
- [FICS] https://learn.microsoft.com/en-us/graph/api/federatedidentitycredential-list?view=graph-rest-beta
- [FIC] https://learn.microsoft.com/en-us/graph/api/resources/federatedidentitycredential?view=graph-rest-beta
- [BPLIST] https://learn.microsoft.com/en-us/graph/api/agentidentityblueprint-list?view=graph-rest-1.0
- [AILIST] https://learn.microsoft.com/en-us/graph/api/agentidentity-list?view=graph-rest-1.0
- [SPLIST] https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list?view=graph-rest-1.0
- [LHARCH] https://learn.microsoft.com/en-us/azure/lighthouse/concepts/architecture

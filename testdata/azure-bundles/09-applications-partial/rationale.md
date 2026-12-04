# 09 · A partial applications list

The tenant is `eeeeeeee-0000-4000-8000-000000000000`, and every ID, name and repository in the case is
made up. The bundle is the collector's own output: `go test ./azure/ -run TestTheAzureCorpus -update`
in `internal/collect` writes it from the scripted answers in `internal/collect/azure/corpus_test.go`,
and the same test fails when the collector would now write anything else. Microsoft's pages were
read on 2026-10-09.

**What it holds.** Graph's first page of applications listed two, `deploy` and `billing`, and
linked a second. The second page was throttled with 429 and `Retry-After: 2`; the collector waited
and asked again three times, and Graph throttled each, so it refused the page with
`TooManyRequests`. The applications list is status `partial`, the two applications read are kept
with their credentials, and one refusal line names the list.

**Why the collector wrote it so.**
- A list answered in part and then refused is `partial`, never `read`: applications on the pages
  not read are not in the bundle, and the engine must not take the tenant to have only these.
- The collector waits as Microsoft asks, at most 60 seconds a time, and asks again at most three
  times; then the throttle is the answer.
- The two applications are sorted by ID; Graph gave them in the other order.

**Microsoft's behaviour it relies on.**
- "To read all results, you must continue to call Microsoft Graph with the `@odata.nextLink`
  property … until the `@odata.nextLink` property is no longer returned", using "the entire URL"
  [PAGING].
- On 429, "Wait the number of seconds specified in the `Retry-After` header" [THROTTLE].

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

- [PAGING] https://learn.microsoft.com/en-us/graph/paging
- [THROTTLE] https://learn.microsoft.com/en-us/graph/throttling
- [BPLIST] https://learn.microsoft.com/en-us/graph/api/agentidentityblueprint-list?view=graph-rest-1.0
- [AILIST] https://learn.microsoft.com/en-us/graph/api/agentidentity-list?view=graph-rest-1.0
- [SPLIST] https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list?view=graph-rest-1.0
- [LHARCH] https://learn.microsoft.com/en-us/azure/lighthouse/concepts/architecture

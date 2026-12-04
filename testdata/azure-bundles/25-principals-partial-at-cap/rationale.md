# 25 · Graph's list of service principals still paging at the collector's cap

The tenant is `eeeeeeee-0000-4000-8000-000000000000`, and every ID, name and repository in the case is
made up but Microsoft's services tenant, `f8cdef31-a31e-4b4a-93e4-5f571e91255a`, which places a
principal as Microsoft's. The bundle is the collector's own output: `go test ./azure/ -run
TestTheAzureCorpus -update` in `internal/collect` writes it from the scripted answers in
`internal/collect/azure/corpus_test.go`, and the same test fails when the collector would now write
anything else. Microsoft's pages were read on 2026-10-10.

**Its doors.** One application, `deploy`, with one credential read whole, and one subscription with
no user-assigned identity, as in case 01. Graph's lists of agentIdentityBlueprint and agentIdentity
objects each answered one empty page.

**What it holds.** Graph's first page of service principals gave three, `deploy`'s own, Microsoft
Graph's and the vendor `expense sync`, and linked a next page. That page held no principal and
linked itself as the next, and so did every page after it. After 9,000 pages the collector stopped:
`service_principals` is `partial`, with one line in `limits` saying so and why. The vendor on the
first page was read in depth: one app role assignment on Microsoft Graph's principal, of
`Mail.Read`, and no delegated grant.

**Why the collector wrote it so.**
- A list capped is `partial`, never `read`: principals on the pages not read, vendors among them,
  are not in the bundle, and the engine must not take the tenant to hold only these.
- The cap is 9,000 pages: Graph gives at most 100 service principals a page [SPLIST], a tenant's
  default quota is 300,000 directory objects [LIMITS], so 3,000 full pages hold them, and pages can
  hold fewer [PAGING], so the cap allows three times that.
- What a vendor already listed was granted is read whatever happens to the list after it.

**Microsoft's behaviour it relies on.**
- "The default and maximum page size is 100 service principal objects." [SPLIST]
- "A page of results might contain zero or more results.", and every page is read by "the entire
  URL in the @odata.nextLink property" [PAGING].
- The quota is restored after a tenant's first two days "to the standard default: 50,000 objects for
  tenants without a verified domain, or 300,000 objects for tenants with a verified domain" [LIMITS].

**The delegations.** Each subscription holds its Azure Lighthouse members: `managedByTenants`, here
naming no tenant, and the lists of registration definitions at the subscription, of registration
assignments at it, and of its resource groups, each `read` with no items, so no role is named and no
resource group's assignments were asked about. A subscription holds a definition for each delegation
of it or of any of its resource groups [LHARCH]; cases 27 to 32 hold delegations. That page was read on
2026-10-10.

## Sources

- [SPLIST] https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list?view=graph-rest-1.0
- [PAGING] https://learn.microsoft.com/en-us/graph/paging
- [LIMITS] https://learn.microsoft.com/en-us/entra/identity/users/directory-service-limits-restrictions
- [SPTYPE] https://learn.microsoft.com/en-us/graph/api/resources/serviceprincipal?view=graph-rest-1.0
- [ARA] https://learn.microsoft.com/en-us/graph/api/resources/approleassignment?view=graph-rest-1.0
- [SPGET] https://learn.microsoft.com/en-us/graph/api/serviceprincipal-get?view=graph-rest-1.0
- [LHARCH] https://learn.microsoft.com/en-us/azure/lighthouse/concepts/architecture

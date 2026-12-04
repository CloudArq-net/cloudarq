# 26 · Microsoft's own service principals only

The tenant is `eeeeeeee-0000-4000-8000-000000000000`, and every ID, name and repository in the case is
made up but Microsoft's services tenant, `f8cdef31-a31e-4b4a-93e4-5f571e91255a`, which places a
principal as Microsoft's. The bundle is the collector's own output: `go test ./azure/ -run
TestTheAzureCorpus -update` in `internal/collect` writes it from the scripted answers in
`internal/collect/azure/corpus_test.go`, and the same test fails when the collector would now write
anything else. Microsoft's pages were read on 2026-10-10.

**Its doors.** One application, `deploy`, with one credential read whole, and one subscription with
no user-assigned identity, as in case 01. Graph's lists of agentIdentityBlueprint and agentIdentity
objects each answered one empty page.

**What it holds.** Graph's list of service principals gave three, `Azure Portal`, `Microsoft Graph`
and `Office 365 Exchange Online`, each of the type `Application` and registered in Microsoft's
services tenant. All three are counted in `microsoft`, none is kept, and no call was made under any
of their IDs: the stand fails a call its script does not name, and the script names none. There is
no vendor, and `resource_principals` is empty.

**Why the collector wrote it so.**
- Each principal is placed by its `servicePrincipalType` first and, for an application's, then by its
  `appOwnerOrganizationId`: this tenant's ID counts it in `this_tenant`, Microsoft's services tenant
  in `microsoft`, and any other tenant, or none given, keeps it in `vendors` [SPTYPE] [FIRSTPARTY].
  Graph's list is read whole, every page, and never filtered: a `$filter` with `ne` "is only
  supported in advanced queries" [ADVQ], and no page says what it makes of a principal whose
  `appOwnerOrganizationId` is null, so a filter could leave a vendor out without a word.
- A vendor keeps `id`, `appId`, `displayName`, `appOwnerOrganizationId`, `servicePrincipalType` and,
  of `verifiedPublisher`, `displayName` and `verifiedPublisherId`; whatever else Graph answers is not
  kept. Its two lists are read under its own ID, each with its own status.
- Only Microsoft's services tenant places a principal as Microsoft's. A principal of Microsoft's
  registered in any other tenant would be kept as a vendor's and its grants read, the wider error:
  no page read says Microsoft registers its applications in that tenant alone.

**Microsoft's behaviour it relies on.**
- "Application - A service principal that represents an application or service. The appId
  property identifies the associated app registration, and matches the appId of an application,
  possibly from a different tenant." `appOwnerOrganizationId` "Contains the tenant ID where the
  application is registered." [SPTYPE]
- "Microsoft first-party service principals are owned by the Microsoft Services tenant
  f8cdef31-a31e-4b4a-93e4-5f571e91255a." [FIRSTPARTY]
- "A Microsoft Entra application is defined by its one and only application object, which resides
  in the Microsoft Entra tenant where the application was registered", so a vendor's credentials are
  in its own tenant, which no read of this one reaches [OBJECTS].
- "Filter on this tenant ID to list the Microsoft apps in your tenant." [FIRSTPARTY]

**The delegations.** Each subscription holds its Azure Lighthouse members: `managedByTenants`, here
naming no tenant, and the lists of registration definitions at the subscription, of registration
assignments at it, and of its resource groups, each `read` with no items, so no role is named and no
resource group's assignments were asked about. A subscription holds a definition for each delegation
of it or of any of its resource groups [LHARCH]; cases 27 to 32 hold delegations. That page was read on
2026-10-10.

## Sources

- [SPLIST] https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list?view=graph-rest-1.0
- [SPTYPE] https://learn.microsoft.com/en-us/graph/api/resources/serviceprincipal?view=graph-rest-1.0
- [FIRSTPARTY] https://learn.microsoft.com/en-us/entra/identity/conditional-access/reference-office-365-application-contents
- [OBJECTS] https://learn.microsoft.com/en-us/entra/identity-platform/app-objects-and-service-principals
- [ADVQ] https://learn.microsoft.com/en-us/graph/aad-advanced-queries
- [LHARCH] https://learn.microsoft.com/en-us/azure/lighthouse/concepts/architecture

# 22 · Two vendors, one with a verified publisher and one with none

The tenant is `eeeeeeee-0000-4000-8000-000000000000`, and every ID, name and repository in the case is
made up but Microsoft's services tenant, `f8cdef31-a31e-4b4a-93e4-5f571e91255a`, which places a
principal as Microsoft's. The bundle is the collector's own output: `go test ./azure/ -run
TestTheAzureCorpus -update` in `internal/collect` writes it from the scripted answers in
`internal/collect/azure/corpus_test.go`, and the same test fails when the collector would now write
anything else. Microsoft's pages were read on 2026-10-10.

**Its doors.** One application, `deploy`, with one credential read whole, and one subscription with
no user-assigned identity, as in case 01. Graph's lists of agentIdentityBlueprint and agentIdentity
objects each answered one empty page.

**What it holds.** Graph's list of service principals gave four: `travel desk`,
Microsoft Graph's, `deploy`'s own and `expense sync`. The two vendors are registered in tenant
`fb000000-0000-4000-8000-0000000000f1`. Graph named `Fabrikam Ltd`, with the ID `1234567`, as
`expense sync`'s verified publisher, and wrote `travel desk`'s `verifiedPublisher` with every member
null. Each vendor holds one delegated permission grant on Microsoft Graph's principal,
`AllPrincipals`, scope `User.Read`, and no app role assignment. The vendors are written in the order
of their IDs.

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
- `verifiedPublisher` is kept as two members, each a string or null: an object whose
  `verifiedPublisherId` is null says Graph names no verified publisher, and `verifiedPublisher: null`,
  which no vendor here has, would say Graph gave none at all, neither verified nor not. When the
  publisher was added is not kept.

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
- A service principal's `verifiedPublisher` "Specifies the verified publisher of the application
  that's linked to this service principal." [SPTYPE] Its `displayName` is "The verified publisher name
  from the app publisher's Partner Center account", and its `verifiedPublisherId` "The ID of the
  verified publisher from the app publisher's Partner Center account" [PUBLISHER].

**The delegations.** Each subscription holds its Azure Lighthouse members: `managedByTenants`, here
naming no tenant, and the lists of registration definitions at the subscription, of registration
assignments at it, and of its resource groups, each `read` with no items, so no role is named and no
resource group's assignments were asked about. A subscription holds a definition for each delegation
of it or of any of its resource groups [LHARCH]; cases 27 to 32 hold delegations. That page was read on
2026-10-10.

## Sources

- [SPLIST] https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list?view=graph-rest-1.0
- [SPTYPE] https://learn.microsoft.com/en-us/graph/api/resources/serviceprincipal?view=graph-rest-1.0
- [PUBLISHER] https://learn.microsoft.com/en-us/graph/api/resources/verifiedpublisher?view=graph-rest-1.0
- [GRANT] https://learn.microsoft.com/en-us/graph/api/resources/oauth2permissiongrant?view=graph-rest-1.0
- [SPGET] https://learn.microsoft.com/en-us/graph/api/serviceprincipal-get?view=graph-rest-1.0
- [FIRSTPARTY] https://learn.microsoft.com/en-us/entra/identity/conditional-access/reference-office-365-application-contents
- [OBJECTS] https://learn.microsoft.com/en-us/entra/identity-platform/app-objects-and-service-principals
- [ADVQ] https://learn.microsoft.com/en-us/graph/aad-advanced-queries
- [LHARCH] https://learn.microsoft.com/en-us/azure/lighthouse/concepts/architecture

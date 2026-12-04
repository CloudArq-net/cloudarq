# 33 · Two vendors no tenant places: one with no tenant, one of a type not known

The tenant is `eeeeeeee-0000-4000-8000-000000000000`, and every ID, name and repository in the case is
made up but Microsoft's services tenant, `f8cdef31-a31e-4b4a-93e4-5f571e91255a`, which places a
principal as Microsoft's, and the type `Unlisted`, which is no type Microsoft names. The bundle is
the collector's own output: `go test ./azure/ -run TestTheAzureCorpus -update` in `internal/collect`
writes it from the scripted answers in `internal/collect/azure/corpus_test.go`, and the same test
fails when the collector would now write anything else. Microsoft's pages were read on 2026-10-11.

**Its doors.** One application, `deploy`, with one credential read whole, and one subscription with
no user-assigned identity, as in case 01. Graph's lists of agentIdentityBlueprint and agentIdentity
objects each answered one empty page.

**What it holds.** Graph's list of service principals gave four: `deploy`'s own, Microsoft Graph's,
`ledger bridge` and `report relay`. Graph wrote `ledger bridge`'s `servicePrincipalType` as
`Application` and its `appOwnerOrganizationId` as null. It wrote `report relay`'s
`servicePrincipalType` as `Unlisted`, none of the types Microsoft's page names, and its
`appOwnerOrganizationId` as `fb000000-0000-4000-8000-0000000000f1`. Neither has a verified publisher.
Each holds one app role assignment on Microsoft Graph's principal, `Mail.Read` and `User.Read.All`,
and no delegated permission grant, and Microsoft Graph's principal was read with both app roles.

**Why the collector wrote it so.**
- A principal of the type `Application` is placed by its `appOwnerOrganizationId`: this tenant's is
  counted in `this_tenant`, Microsoft's services tenant's in `microsoft`, and any other is kept in
  `vendors` [SPTYPE] [FIRSTPARTY]. One whose tenant Graph does not give is kept there too: it is not
  known to be this tenant's or Microsoft's, and counting it as either would leave what it holds here
  unanswered.
- Microsoft's page names the types `Application`, `ManagedIdentity`, `Legacy`, `ServiceIdentity` and
  `SocialIdp`, and says the property "is set by Microsoft Entra ID internally" [SPTYPE]. A principal of
  a type it does not name, or of one spelt otherwise, is kept as a vendor's and its grants are read: it
  is never counted as a kind it may not be.
- `appOwnerOrganizationId` and `servicePrincipalType` are kept as Graph wrote them, null as null, so
  the engine places each principal from what Graph said, and from nothing the collector inferred.

**Microsoft's behaviour it relies on.**
- `appOwnerOrganizationId` "Contains the tenant ID where the application is registered. This is
  applicable only to service principals backed by applications." [SPTYPE]
- "Application - A service principal that represents an application or service. The appId property
  identifies the associated app registration, and matches the appId of an application, possibly from
  a different tenant." [SPTYPE]
- "Microsoft first-party service principals are owned by the Microsoft Services tenant
  f8cdef31-a31e-4b4a-93e4-5f571e91255a." [FIRSTPARTY]
- "A Microsoft Entra application is defined by its one and only application object, which resides
  in the Microsoft Entra tenant where the application was registered" [OBJECTS], so the credentials
  that let anyone act as either vendor are on an application object no read of this tenant reaches.
- "Application permissions, also known as app roles, are used in the app-only access scenario,
  without a signed-in user present." [PERMS]

**The delegations.** Each subscription holds its Azure Lighthouse members: `managedByTenants`, here
naming no tenant, and the lists of registration definitions at the subscription, of registration
assignments at it, and of its resource groups, each `read` with no items, so no role is named and no
resource group's assignments were asked about. A subscription holds a definition for each delegation
of it or of any of its resource groups [LHARCH]; cases 27 to 32 hold delegations. That page was read on
2026-10-11.

## Sources

- [SPLIST] https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list?view=graph-rest-1.0
- [SPTYPE] https://learn.microsoft.com/en-us/graph/api/resources/serviceprincipal?view=graph-rest-1.0
- [FIRSTPARTY] https://learn.microsoft.com/en-us/entra/identity/conditional-access/reference-office-365-application-contents
- [OBJECTS] https://learn.microsoft.com/en-us/entra/identity-platform/app-objects-and-service-principals
- [PERMS] https://learn.microsoft.com/en-us/entra/identity-platform/permissions-consent-overview
- [LHARCH] https://learn.microsoft.com/en-us/azure/lighthouse/concepts/architecture

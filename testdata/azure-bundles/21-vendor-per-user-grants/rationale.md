# 21 · A vendor holding delegated grants for two users, and nothing else

The tenant is `eeeeeeee-0000-4000-8000-000000000000`, and every ID, name and repository in the case is
made up but Microsoft's services tenant, `f8cdef31-a31e-4b4a-93e4-5f571e91255a`, which places a
principal as Microsoft's. The bundle is the collector's own output: `go test ./azure/ -run
TestTheAzureCorpus -update` in `internal/collect` writes it from the scripted answers in
`internal/collect/azure/corpus_test.go`, and the same test fails when the collector would now write
anything else. Microsoft's pages were read on 2026-10-10.

**Its doors.** One application, `deploy`, with one credential read whole, and one subscription with
no user-assigned identity, as in case 01. Graph's lists of agentIdentityBlueprint and agentIdentity
objects each answered one empty page.

**What it holds.** Graph's list of service principals gave `deploy`'s own, Microsoft Graph's, and
`travel desk` (`5b000000-0000-4000-8000-0000000000f2`), registered in tenant
`fb000000-0000-4000-8000-0000000000f1`, whose `verifiedPublisher` Graph wrote with every member
null. `travel desk` holds no app role assignment, and two delegated permission grants on Microsoft
Graph's principal, each of consentType `Principal` and scope `openid Files.Read`, one for each of
two users (`0c000000-0000-4000-8000-0000000000c1` and `…c2` in the scripted answers). The bundle
writes them once, with `"users": 2`. Neither user's ID, nor either grant's ID, is in any byte of the
bundle.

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
- The grants of one vendor that share a `consentType`, `resourceId` and `scope` are written once.
  For `Principal`, `users` counts the users they were made for, each user once by `principalId`, and
  each grant naming none once more, so a count is never lower than the users there are.
- A `principalId` is a person's object ID, and is read only to tell one user from another; it is
  never kept, and neither is a grant's ID, which the bundle does not need and Microsoft does not say
  is free of that user [GRANT].
- Who made each grant is not read, and the bundle never says the users made them: a grant "can be
  created as a result of a user consenting an application's request to access an API, or created
  directly" [GRANT].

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
- `consentType`: "Principal indicates authorization to impersonate a specific user." `principalId`:
  "The id of the user on behalf of whom the client is authorized to access the resource, when
  consentType is Principal." `scope`: "A space-separated list of the claim values for delegated
  permissions that should be included in access tokens for the resource application" [GRANT].
- The least privileged permission for listing a service principal's delegated permission grants is
  `Directory.Read.All` [GRANTLIST].

**The delegations.** Each subscription holds its Azure Lighthouse members: `managedByTenants`, here
naming no tenant, and the lists of registration definitions at the subscription, of registration
assignments at it, and of its resource groups, each `read` with no items, so no role is named and no
resource group's assignments were asked about. A subscription holds a definition for each delegation
of it or of any of its resource groups [LHARCH]; cases 27 to 32 hold delegations. That page was read on
2026-10-10.

## Sources

- [SPLIST] https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list?view=graph-rest-1.0
- [SPTYPE] https://learn.microsoft.com/en-us/graph/api/resources/serviceprincipal?view=graph-rest-1.0
- [GRANTLIST] https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list-oauth2permissiongrants?view=graph-rest-1.0
- [GRANT] https://learn.microsoft.com/en-us/graph/api/resources/oauth2permissiongrant?view=graph-rest-1.0
- [SPGET] https://learn.microsoft.com/en-us/graph/api/serviceprincipal-get?view=graph-rest-1.0
- [APPROLE] https://learn.microsoft.com/en-us/graph/api/resources/approle?view=graph-rest-1.0
- [FIRSTPARTY] https://learn.microsoft.com/en-us/entra/identity/conditional-access/reference-office-365-application-contents
- [OBJECTS] https://learn.microsoft.com/en-us/entra/identity-platform/app-objects-and-service-principals
- [ADVQ] https://learn.microsoft.com/en-us/graph/aad-advanced-queries
- [LHARCH] https://learn.microsoft.com/en-us/azure/lighthouse/concepts/architecture

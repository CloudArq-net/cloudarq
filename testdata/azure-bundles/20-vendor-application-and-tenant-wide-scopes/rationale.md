# 20 · A vendor's application permission and its tenant-wide delegated scopes

The tenant is `eeeeeeee-0000-4000-8000-000000000000`, and every ID, name and repository in the case is
made up but Microsoft's services tenant, `f8cdef31-a31e-4b4a-93e4-5f571e91255a`, which places a
principal as Microsoft's. The bundle is the collector's own output: `go test ./azure/ -run
TestTheAzureCorpus -update` in `internal/collect` writes it from the scripted answers in
`internal/collect/azure/corpus_test.go`, and the same test fails when the collector would now write
anything else. Microsoft's pages were read on 2026-10-10.

**Its doors.** One application, `deploy`, with one credential read whole, and one subscription with
no user-assigned identity, as in case 01. Graph's lists of agentIdentityBlueprint and agentIdentity
objects each answered one empty page.

**What it holds.** Graph's list of service principals gave three: `deploy`'s own, registered in this
tenant; Microsoft Graph's (`5e000000-0000-4000-8000-0000000000e1`), registered in Microsoft's services
tenant; and `expense sync` (`5b000000-0000-4000-8000-0000000000f1`), registered in tenant
`fb000000-0000-4000-8000-0000000000f1`, whose verified publisher is `Fabrikam Ltd`. The first two
are counted and the third is kept as a vendor. It holds one app role assignment on Microsoft
Graph's principal, of the app role `7a000000-0000-4000-8000-0000000000e1`, and one delegated
permission grant on the same principal, `AllPrincipals`, with the scope `openid profile
offline_access User.Read Mail.Read`. Microsoft Graph's principal was read once, and its app roles
are kept by ID and value: `7a000000-…e1` is `Mail.Read`, `7a000000-…e2` is `User.Read.All`. Every
list is `read`.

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
- An app role assignment keeps `id`, `resourceId` and `appRoleId`: who it was granted to is the
  vendor, and the display names Graph writes beside them are not kept [ARA].
- A grant keeps `consentType`, `resourceId` and `scope`; its `id`, its `clientId`, which is the
  vendor, and its `principalId`, null for `AllPrincipals`, are not kept [GRANT].
- Each resource a kept assignment or grant names is read once, under `$select=id,appId,displayName,appRoles`,
  as Microsoft's own example of the call selects [SPGET], and keeps each app role's `id` and
  `value` [APPROLE], so the engine can name the permission `Mail.Read` rather than by its ID.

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
- "An app role assignment where the assigned principal is a service principal is an app-only
  permission grant." [ARA] "Application permissions, also known as app roles, are used in the app-only
  access scenario, without a signed-in user present. The application is able to access any data that
  the permission is associated with." [PERMS]
- `consentType`: "AllPrincipals indicates authorization to impersonate all users." [GRANT] Delegated
  permissions "allow the application to act on a user's behalf. The application isn't able to access
  anything the signed in user couldn't access." [PERMS]
- An app role's `value` "Specifies the value to include in the roles claim in ID tokens and access
  tokens authenticating an assigned user or service principal." [APPROLE]
- The least privileged permission for listing service principals, for listing one's app role
  assignments and for getting one is `Application.Read.All`, and for listing one's delegated
  permission grants `Directory.Read.All` [SPLIST] [ARALIST] [SPGET] [GRANTLIST].

**The delegations.** Each subscription holds its Azure Lighthouse members: `managedByTenants`, here
naming no tenant, and the lists of registration definitions at the subscription, of registration
assignments at it, and of its resource groups, each `read` with no items, so no role is named and no
resource group's assignments were asked about. A subscription holds a definition for each delegation
of it or of any of its resource groups [LHARCH]; cases 27 to 32 hold delegations. That page was read on
2026-10-10.

## Sources

- [SPLIST] https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list?view=graph-rest-1.0
- [SPTYPE] https://learn.microsoft.com/en-us/graph/api/resources/serviceprincipal?view=graph-rest-1.0
- [ARALIST] https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list-approleassignments?view=graph-rest-1.0
- [ARA] https://learn.microsoft.com/en-us/graph/api/resources/approleassignment?view=graph-rest-1.0
- [GRANTLIST] https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list-oauth2permissiongrants?view=graph-rest-1.0
- [GRANT] https://learn.microsoft.com/en-us/graph/api/resources/oauth2permissiongrant?view=graph-rest-1.0
- [SPGET] https://learn.microsoft.com/en-us/graph/api/serviceprincipal-get?view=graph-rest-1.0
- [APPROLE] https://learn.microsoft.com/en-us/graph/api/resources/approle?view=graph-rest-1.0
- [FIRSTPARTY] https://learn.microsoft.com/en-us/entra/identity/conditional-access/reference-office-365-application-contents
- [OBJECTS] https://learn.microsoft.com/en-us/entra/identity-platform/app-objects-and-service-principals
- [PERMS] https://learn.microsoft.com/en-us/entra/identity-platform/permissions-consent-overview
- [ADVQ] https://learn.microsoft.com/en-us/graph/aad-advanced-queries
- [LHARCH] https://learn.microsoft.com/en-us/azure/lighthouse/concepts/architecture

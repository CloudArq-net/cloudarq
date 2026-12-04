# 23 · Another tenant's agentIdentityBlueprintPrincipal and two agentIdentity objects it created here

The tenant is `eeeeeeee-0000-4000-8000-000000000000`, and every ID, name and repository in the case is
made up but Microsoft's services tenant, `f8cdef31-a31e-4b4a-93e4-5f571e91255a`, which places a
principal as Microsoft's. The bundle is the collector's own output: `go test ./azure/ -run
TestTheAzureCorpus -update` in `internal/collect` writes it from the scripted answers in
`internal/collect/azure/corpus_test.go`, and the same test fails when the collector would now write
anything else. Microsoft's pages were read on 2026-10-10.

**Its doors.** One application, `deploy`, with one credential read whole, and one subscription with
no user-assigned identity, as in case 01. Graph's lists of agentIdentityBlueprint and agentIdentity
objects each answered one empty page, but for the agentIdentity list, which named two.

**What it holds.** Graph's list of agentIdentity objects named two (`ad000000-…d1` and `…d2`), each
with `bf000000-0000-4000-8000-0000000000f9` as its `agentIdentityBlueprintId`, the appId of a
blueprint no application of this tenant holds, as in case 19. Graph's list of service principals
gave `deploy`'s own, Microsoft Graph's, the same two agentIdentity objects as principals of the type
`ServiceIdentity`, and `travel concierge` (`5b000000-0000-4000-8000-0000000000f9`), whose appId is
that blueprint's, registered in tenant `fb000000-0000-4000-8000-0000000000f1`, with `@odata.type`
`#microsoft.graph.agentIdentityBlueprintPrincipal`. `travel concierge` holds one app role
assignment on Microsoft Graph's principal, of `User.Read.All`. The two agentIdentity principals are
counted in `service_identity`; `travel concierge` is kept as a vendor with its `@odata.type`.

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
- The `@odata.type` Graph wrote on a principal is kept when it is a string, after
  `verifiedPublisher`, and left out otherwise. It is how Graph says the vendor is another tenant's
  blueprint, and the vendor's `appId` is what each agentIdentity's `agentIdentityBlueprintId` names,
  so the engine can tie the two.
- A principal of the type `ServiceIdentity` is counted, not kept: the agentIdentity objects are
  listed by their own call, which this bundle holds.
- Whether Graph's list of service principals returns agentIdentity objects no page read says; the
  case shows them returned, and counted, and a list without them counts none.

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
- The list of service principals "also returns agentIdentityBlueprintPrincipal objects, which are
  identified by the @odata.type property of #microsoft.graph.agentIdentityBlueprintPrincipal"
  [SPLIST]. The type's page says that such a principal "Inherits from servicePrincipal", that its
  `servicePrincipalType` is `Application`, and that its `appOwnerOrganizationId` is the tenant its
  blueprint is registered in [BPP].
- `ServiceIdentity` is the type Microsoft documents for an agentIdentity's principal [SPTYPE].
- The agentIdentity type's `agentIdentityBlueprintId` is the appId of the blueprint that defines its
  configuration [AITYPE].

**The delegations.** Each subscription holds its Azure Lighthouse members: `managedByTenants`, here
naming no tenant, and the lists of registration definitions at the subscription, of registration
assignments at it, and of its resource groups, each `read` with no items, so no role is named and no
resource group's assignments were asked about. A subscription holds a definition for each delegation
of it or of any of its resource groups [LHARCH]; cases 27 to 32 hold delegations. That page was read on
2026-10-10.

## Sources

- [SPLIST] https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list?view=graph-rest-1.0
- [SPTYPE] https://learn.microsoft.com/en-us/graph/api/resources/serviceprincipal?view=graph-rest-1.0
- [BPP] https://learn.microsoft.com/en-us/graph/api/resources/agentidentityblueprintprincipal?view=graph-rest-1.0
- [AILIST] https://learn.microsoft.com/en-us/graph/api/agentidentity-list?view=graph-rest-1.0
- [AITYPE] https://learn.microsoft.com/en-us/graph/api/resources/agentidentity?view=graph-rest-1.0
- [ARA] https://learn.microsoft.com/en-us/graph/api/resources/approleassignment?view=graph-rest-1.0
- [SPGET] https://learn.microsoft.com/en-us/graph/api/serviceprincipal-get?view=graph-rest-1.0
- [FIRSTPARTY] https://learn.microsoft.com/en-us/entra/identity/conditional-access/reference-office-365-application-contents
- [OBJECTS] https://learn.microsoft.com/en-us/entra/identity-platform/app-objects-and-service-principals
- [ADVQ] https://learn.microsoft.com/en-us/graph/aad-advanced-queries
- [LHARCH] https://learn.microsoft.com/en-us/azure/lighthouse/concepts/architecture

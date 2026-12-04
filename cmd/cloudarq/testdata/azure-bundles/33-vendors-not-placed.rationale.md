# 33 · Two vendors no tenant places, answered

**The bundle.** `testdata/azure-bundles/33-vendors-not-placed/bundle.json`: `ledger bridge`, of the
type `Application` with no `appOwnerOrganizationId`, and `report relay`, of the type `Unlisted`,
which Microsoft does not name, registered in tenant `fb000000-…f1`; each holds one application
permission on Microsoft Graph's principal.

**What the answer adds.** Each vendor's door places its one way in, the credentials on its
application object, with anyone, as not known, never with a named outsider. A vendor's door names
the tenant that decides who holds those credentials only where Graph wrote the type `Application`,
as Microsoft writes it, and the tenant the application is registered in: Microsoft says
`appOwnerOrganizationId` "Contains the tenant ID where the application is registered", and that an
application is defined by "its one and only application object, which resides in the Microsoft
Entra tenant where the application was registered" (learn.microsoft.com,
graph/api/resources/serviceprincipal and entra/identity-platform/app-objects-and-service-principals,
read 2026-10-11).
`ledger bridge` names no tenant, so the tenant holding its credentials is not known; `report relay`
is of a type the page does not name, so where its credentials are is not known, whatever tenant
Graph wrote beside it. Placing either with a tenant would admit fewer than may get in. Each says
why in its headline, its anyone ring and a caveat on the member Graph left out or wrote otherwise,
and no fix is proven.

Each door's reach says what it can do here as a vendor's does: with no user present, the
application permission `Mail.Read` for `ledger bridge` and `User.Read.All` for `report relay` on
"Microsoft Graph", since application permissions "are used in the app-only access scenario, without
a signed-in user present" (entra/identity-platform/permissions-consent-overview); no delegated
scope; and what of it is not read. After every door, the list of service principals is said to be
read whole, its two vendors each answered as a door.

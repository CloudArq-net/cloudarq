# 23 · Another tenant's agentIdentityBlueprint, through its principal here, answered

**The bundle.** `testdata/azure-bundles/23-vendor-blueprint-principal/bundle.json`: `travel
concierge`, of the type `#microsoft.graph.agentIdentityBlueprintPrincipal`, registered in tenant
`fb000000-…f1`, holding `User.Read.All` on Microsoft Graph; Graph's list of agentIdentity objects,
read whole, names two created from its appId.

**What the answer adds.** The vendor's door places its one way in, the credentials on its
application object, with the tenant its application is registered in, a named outsider, exactly:
Microsoft says an application is defined by "its one and only application object, which resides in
the Microsoft Entra tenant where the application was registered" (learn.microsoft.com,
entra/identity-platform/app-objects-and-service-principals, read 2026-10-10), so that tenant decides
who holds them, and who that is is never readable from this one. The tenant cannot be declared,
since the declaration grammar has no form for an Entra tenant, and no fix is proven. No bound is
named: Conditional Access for workload identities does not cover "Microsoft and third-party SaaS
applications, including multitenant apps" (entra/identity/conditional-access/workload-identity).

Its reach adds what its credentials also open: it is of another tenant's agentIdentityBlueprint, by
the type Graph wrote and by the agentIdentity objects listed from its appId, so whoever holds its
credentials can also obtain tokens as each of the two, listed by ID, and through each its agentUser
account, which is not read. This is the reach case 19 leaves unsaid: there the list of service
principals names no vendor, so no door is that blueprint's.

# 21 · A vendor holding scopes granted user by user, answered

**The bundle.** `testdata/azure-bundles/21-vendor-per-user-grants/bundle.json`: `travel desk`,
registered in tenant `fb000000-…f1`, whose verified publisher Graph names none, holding one group of
grants of the consentType `Principal`, made for two users.

**What the answer adds.** The vendor's door places its one way in, the credentials on its
application object, with the tenant its application is registered in, a named outsider, exactly:
Microsoft says an application is defined by "its one and only application object, which resides in
the Microsoft Entra tenant where the application was registered" (learn.microsoft.com,
entra/identity-platform/app-objects-and-service-principals, read 2026-10-10), so that tenant decides
who holds them, and who that is is never readable from this one. The tenant cannot be declared,
since the declaration grammar has no form for an Entra tenant, and no fix is proven. No bound is
named: Conditional Access for workload identities does not cover "Microsoft and third-party SaaS
applications, including multitenant apps" (entra/identity/conditional-access/workload-identity).

Its reach says it holds no application permission and no scope for every user, and that it is
authorized to impersonate single users with `openid Files.Read` on "Microsoft Graph" for 2 users,
one grant per user. Who the users are is never read, and who made each grant is not either:
Microsoft says such grants "can be created as a result of a user consenting an application's request
to access an API, or created directly", so a grant for one user is never said to be that user's own
consent.

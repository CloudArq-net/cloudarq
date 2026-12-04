# 20 · A vendor's application permission and its tenant-wide scopes, answered

**The bundle.** `testdata/azure-bundles/20-vendor-application-and-tenant-wide-scopes/bundle.json`:
`expense sync`, registered in tenant `fb000000-0000-4000-8000-0000000000f1` with the verified
publisher `Fabrikam Ltd`, holding one app role assignment on Microsoft Graph's principal and one
grant for every user.

**What the answer adds.** The vendor's door places its one way in, the credentials on its
application object, with the tenant its application is registered in, a named outsider, exactly:
Microsoft says an application is defined by "its one and only application object, which resides in
the Microsoft Entra tenant where the application was registered" (learn.microsoft.com,
entra/identity-platform/app-objects-and-service-principals, read 2026-10-10), so that tenant decides
who holds them, and who that is is never readable from this one. The tenant cannot be declared,
since the declaration grammar has no form for an Entra tenant, and no fix is proven. No bound is
named: Conditional Access for workload identities does not cover "Microsoft and third-party SaaS
applications, including multitenant apps" (entra/identity/conditional-access/workload-identity).

Its reach is said above its answer: with no user present it can act with the application permission
`Mail.Read` on "Microsoft Graph", named by the value of the app role the resource principal lists,
since application permissions "are used in the app-only access scenario, without a signed-in user
present" (entra/identity-platform/permissions-consent-overview); with any user signed in, it holds
`openid profile offline_access User.Read Mail.Read` for every user, as `AllPrincipals` "indicates
authorization to impersonate all users" (graph/api/resources/oauth2permissiongrant); and no grant to
single users. A last line says what of it is not read: its Azure role assignments, its directory
roles, its groups, and the credentials its service principal itself holds in this tenant.

After every door, three lines: the list of service principals was read whole and one vendor is a
door; one principal of Microsoft's services tenant is counted, with Microsoft's sentence that
"Microsoft first-party service principals are owned by the Microsoft Services tenant"
(entra/identity/conditional-access/reference-office-365-application-contents); and `deploy`'s own
principal is counted with the other kinds.

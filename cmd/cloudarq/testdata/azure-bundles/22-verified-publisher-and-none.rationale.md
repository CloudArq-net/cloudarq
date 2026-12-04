# 22 · Two vendors, with a verified publisher and with none, answered

**The bundle.** `testdata/azure-bundles/22-verified-publisher-and-none/bundle.json`: `expense sync`,
whose verified publisher is `Fabrikam Ltd` (`1234567`), and `travel desk`, whose `verifiedPublisher`
Graph wrote with no ID, both registered in tenant `fb000000-…f1`.

**What the answer adds.** The vendor's door places its one way in, the credentials on its
application object, with the tenant its application is registered in, a named outsider, exactly:
Microsoft says an application is defined by "its one and only application object, which resides in
the Microsoft Entra tenant where the application was registered" (learn.microsoft.com,
entra/identity-platform/app-objects-and-service-principals, read 2026-10-10), so that tenant decides
who holds them, and who that is is never readable from this one. The tenant cannot be declared,
since the declaration grammar has no form for an Entra tenant, and no fix is proven. No bound is
named: Conditional Access for workload identities does not cover "Microsoft and third-party SaaS
applications, including multitenant apps" (entra/identity/conditional-access/workload-identity).

Each door's first line of reach says its verified publisher as Graph gives it: the first by name and
ID, the second as having none, since Graph names none. A vendor for which Graph wrote no
`verifiedPublisher` at all would say instead that whether it has one was not given, never that it
has none. The two doors sort by their IDs after the application's.

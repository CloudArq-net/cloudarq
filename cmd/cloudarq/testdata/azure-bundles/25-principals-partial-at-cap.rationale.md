# 25 · Graph's list of service principals capped, answered

**The bundle.** `testdata/azure-bundles/25-principals-partial-at-cap/bundle.json`: The collector
stopped paging the list of service principals at 9000 pages, with a limit line; the pages read gave
one vendor, `expense sync`, read in depth.

**What the answer adds.** The vendor's door places its one way in, the credentials on its
application object, with the tenant its application is registered in, a named outsider, exactly:
Microsoft says an application is defined by "its one and only application object, which resides in
the Microsoft Entra tenant where the application was registered" (learn.microsoft.com,
entra/identity-platform/app-objects-and-service-principals, read 2026-10-10), so that tenant decides
who holds them, and who that is is never readable from this one. The tenant cannot be declared,
since the declaration grammar has no form for an Entra tenant, and no fix is proven. No bound is
named: Conditional Access for workload identities does not cover "Microsoft and third-party SaaS
applications, including multitenant apps" (entra/identity/conditional-access/workload-identity).

The line after the doors says the applications other organisations registered are not known whole,
quoting the limit, and that the one vendor the pages gave is answered as a door: a vendor the pages
after the cap held may exist. The counts are said as of the principals Graph listed, never as the
tenant's.

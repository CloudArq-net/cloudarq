# 11 · A tenant with no doors listed

The tenant is `eeeeeeee-0000-4000-8000-000000000000`, and every ID, name and repository in the case is
made up. The bundle is the collector's own output: `go test ./azure/ -run TestTheAzureCorpus -update`
in `internal/collect` writes it from the scripted answers in `internal/collect/azure/corpus_test.go`,
and the same test fails when the collector would now write anything else. Microsoft's pages were
read on 2026-10-09.

**What it holds.** Graph listed no applications, and ARM listed no subscriptions. The applications
list is status `read` with `"items": []`. The subscriptions list is status `partial` with
`"items": []`, and one line in `limits` says that ARM lists only the subscriptions this sign-in has
been granted access to, so a subscription of the tenant it holds no role on, and its managed
identities, are not in the bundle. Nothing was refused. This is not a tenant known to have no
doors: it is a tenant with no application, read whole, and no subscription this sign-in may see.

**Why the collector wrote it so.**
- Every list is written, never `null`, and a list Graph answered empty says `read`.
- Microsoft says a sign-in can view only the subscriptions it has been granted access to, and
  that a role in Entra grants no access to Azure resources [ELEVATE], so a Global Administrator
  with no Azure role can be answered an empty list in a tenant full of subscriptions. A list ARM
  answered is therefore never written as `read`, and the line saying what it cannot hold makes the
  bundle partial, so the collector exits 3. Case 08, whose subscriptions ARM refused, says so in
  its refusal instead.
- Four answers were asked for, the two lists of blueprints among them, and no door call followed.

**Microsoft's behaviour it relies on.**
- "A page of results might contain zero or more results" [PAGING].
- Both lists return their items under `value` [APPS] [SUBS].
- "You can view and manage only the Azure subscriptions and management groups to which you have
  been granted access", and "Microsoft Entra role assignments do not grant access to Azure
  resources" [ELEVATE].

**The lists of blueprints.** Graph's list of agentIdentityBlueprint objects and its list of
agentIdentity objects each answered one empty page, so both are `read` with `"items": []`, and
every application here is known not to be a blueprint: the first list "Doesn't return other types
of application objects", so one read whole that does not name an application says it is not one
[BPLIST] [AILIST]. Those two pages were read on 2026-10-10.

**The service principals.** Graph's list of service principals [SPLIST] answered one empty page,
so `service_principals` is `read`, counts none and holds no vendor, and `resource_principals` is
empty. The case scripts no principal so that it shows its doors alone; cases 20 to 26 hold
principals. That page was read on 2026-10-10.

## Sources

- [PAGING] https://learn.microsoft.com/en-us/graph/paging
- [APPS] https://learn.microsoft.com/en-us/graph/api/application-list?view=graph-rest-1.0
- [SUBS] https://learn.microsoft.com/en-us/rest/api/resources/subscriptions/list
- [ELEVATE] https://learn.microsoft.com/en-us/azure/role-based-access-control/elevate-access-global-admin
- [BPLIST] https://learn.microsoft.com/en-us/graph/api/agentidentityblueprint-list?view=graph-rest-1.0
- [AILIST] https://learn.microsoft.com/en-us/graph/api/agentidentity-list?view=graph-rest-1.0
- [SPLIST] https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list?view=graph-rest-1.0

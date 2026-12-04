# 07 · An application whose credentials Graph refused

The tenant is `eeeeeeee-0000-4000-8000-000000000000`, and every ID, name and repository in the case is
made up. The bundle is the collector's own output: `go test ./azure/ -run TestTheAzureCorpus -update`
in `internal/collect` writes it from the scripted answers in `internal/collect/azure/corpus_test.go`,
and the same test fails when the collector would now write anything else. Microsoft's pages were
read on 2026-10-09.

**What it holds.** Two applications. Graph listed both, and read `deploy`'s one credential; it
refused `billing`'s with 403 `Authorization_RequestDenied`. `billing`'s credentials are status
`refused` with no items, and one refusal line names the call and, in `on`, `billing`'s object ID.
The applications list itself is `read`.

**Why the collector wrote it so.**
- A refusal of one door refuses that door alone: the other application and the tenant's lists
  stand.
- A refused door is `refused`, never an empty list read: the engine must not take a door it could
  not see into for a door with no credentials.
- The refusal keeps Graph's `code` and `message` and nothing else of the body; Graph's
  `innerError`, which holds a request ID and a date, is dropped [ERRORS]. The code and message are
  made up in the shape Microsoft documents.

**Microsoft's behaviour it relies on.**
- Errors are "a JSON error response object" with `code` and `message`; 403 is "Access is denied to
  the requested resource" [ERRORS].
- Listing an application's federated credentials is documented for "A non-admin member user with
  default user permissions - for applications they own", "Application Developer - for
  applications they own", "Cloud Application Administrator" and "Application Administrator" [FICS].
  A sign-in that can list the applications may still be refused their credentials.

**The lists of blueprints.** Graph's list of agentIdentityBlueprint objects and its list of
agentIdentity objects each answered one empty page, so both are `read` with `"items": []`, and
every application here is known not to be a blueprint: the first list "Doesn't return other types
of application objects", so one read whole that does not name an application says it is not one
[BPLIST] [AILIST]. Those two pages were read on 2026-10-10.

**The service principals.** Graph's list of service principals [SPLIST] answered one empty page,
so `service_principals` is `read`, counts none and holds no vendor, and `resource_principals` is
empty. The case scripts no principal so that it shows its doors alone; cases 20 to 26 hold
principals. That page was read on 2026-10-10.

**The delegations.** Each subscription holds its Azure Lighthouse members: `managedByTenants`, here
naming no tenant, and the lists of registration definitions at the subscription, of registration
assignments at it, and of its resource groups, each `read` with no items, so no role is named and no
resource group's assignments were asked about. A subscription holds a definition for each delegation
of it or of any of its resource groups [LHARCH]; cases 27 to 32 hold delegations. That page was read on
2026-10-10.

## Sources

- [ERRORS] https://learn.microsoft.com/en-us/graph/errors
- [FICS] https://learn.microsoft.com/en-us/graph/api/federatedidentitycredential-list?view=graph-rest-beta
- [BPLIST] https://learn.microsoft.com/en-us/graph/api/agentidentityblueprint-list?view=graph-rest-1.0
- [AILIST] https://learn.microsoft.com/en-us/graph/api/agentidentity-list?view=graph-rest-1.0
- [SPLIST] https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list?view=graph-rest-1.0
- [LHARCH] https://learn.microsoft.com/en-us/azure/lighthouse/concepts/architecture

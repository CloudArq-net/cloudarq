# 12 · A GitHub credential pinned to its owner

The tenant is `eeeeeeee-0000-4000-8000-000000000000`, and every ID, name and repository in the case is
made up. The bundle is the collector's own output: `go test ./azure/ -run TestTheAzureCorpus -update`
in `internal/collect` writes it from the scripted answers in `internal/collect/azure/corpus_test.go`,
and the same test fails when the collector would now write anything else. Microsoft's pages were
read on 2026-10-09.

**What it holds.** One application whose one credential is flexible: `claims['sub'] matches
'repo:acme/*' and claims['repository_owner_id'] eq '123456'`, admitting any repository the owner
`123456` holds, and a description saying so. Every door was read
whole. The subscriptions list is `partial`, with the line every bundle holds whose subscriptions ARM
answered: ARM lists only the subscriptions the sign-in has been granted access to (case 11).

**Why the collector wrote it so.** As in case 02, the credential is kept as Graph's beta returned it.
The owner's ID is the only bound on which repositories are admitted: the engine reads the clause
on `repository_owner_id` from these bytes, so nothing of the expression is rewritten.

**Microsoft's behaviour it relies on.**
- `repository_owner_id` "identifies the repository owner", supports `eq`, and is one of the two
  immutable claims a GitHub expression must match beside `sub` [FLEX].
- Microsoft's own example: `claims['sub'] matches 'repo:contoso/contoso-repo-*:ref:refs/heads/????'
  and claims['repository_owner_id'] eq '123456'` [FLEX].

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

- [FLEX] https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-flexible-federated-identity-credentials
- [BPLIST] https://learn.microsoft.com/en-us/graph/api/agentidentityblueprint-list?view=graph-rest-1.0
- [AILIST] https://learn.microsoft.com/en-us/graph/api/agentidentity-list?view=graph-rest-1.0
- [SPLIST] https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list?view=graph-rest-1.0
- [LHARCH] https://learn.microsoft.com/en-us/azure/lighthouse/concepts/architecture

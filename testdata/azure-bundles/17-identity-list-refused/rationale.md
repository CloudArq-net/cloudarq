# 17 · Graph's list of agentIdentity objects refused

The tenant is `eeeeeeee-0000-4000-8000-000000000000`, and every ID, name and repository in the case is
made up. The bundle is the collector's own output: `go test ./azure/ -run TestTheAzureCorpus -update`
in `internal/collect` writes it from the scripted answers in `internal/collect/azure/corpus_test.go`,
and the same test fails when the collector would now write anything else. Microsoft's pages were
read on 2026-10-10.

**What it holds.** One application, `travel helper`, which Graph's list of agentIdentityBlueprint
objects names. Graph refused its list of agentIdentity objects with 403
`Authorization_RequestDenied`, so that list is `refused` with no items, and one refusal names the
call. The blueprint's one credential was read at the path Microsoft documents for an
agentIdentityBlueprint.

**Why the collector wrote it so.**
- A list refused is `refused`, never an empty list read: which agentIdentity objects the blueprint
  created is not known, and the bundle never says it created none.
- The blueprint's own credentials are read all the same: the refusal of one list refuses that list
  alone.

**Microsoft's behaviour it relies on.**
- The list's least privileged permission is `AgentIdentity.Read.All`, and its higher privileged
  one `AgentIdentity.ReadWrite.All` [AILIST].
- For an agentIdentityBlueprint, "GET
  /applications/{id}/microsoft.graph.agentIdentityBlueprint/federatedIdentityCredentials" [FICS].
- Errors are "a JSON error response object" with `code` and `message` [ERRORS].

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

- [BPLIST] https://learn.microsoft.com/en-us/graph/api/agentidentityblueprint-list?view=graph-rest-1.0
- [AILIST] https://learn.microsoft.com/en-us/graph/api/agentidentity-list?view=graph-rest-1.0
- [AITYPE] https://learn.microsoft.com/en-us/graph/api/resources/agentidentity?view=graph-rest-1.0
- [APPS] https://learn.microsoft.com/en-us/graph/api/application-list?view=graph-rest-1.0
- [FICS] https://learn.microsoft.com/en-us/graph/api/federatedidentitycredential-list?view=graph-rest-beta
- [ERRORS] https://learn.microsoft.com/en-us/graph/errors
- [SPLIST] https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list?view=graph-rest-1.0
- [LHARCH] https://learn.microsoft.com/en-us/azure/lighthouse/concepts/architecture

# 24 · Graph's list of service principals refused

The tenant is `eeeeeeee-0000-4000-8000-000000000000`, and every ID, name and repository in the case is
made up but Microsoft's services tenant, `f8cdef31-a31e-4b4a-93e4-5f571e91255a`, which places a
principal as Microsoft's. The bundle is the collector's own output: `go test ./azure/ -run
TestTheAzureCorpus -update` in `internal/collect` writes it from the scripted answers in
`internal/collect/azure/corpus_test.go`, and the same test fails when the collector would now write
anything else. Microsoft's pages were read on 2026-10-10.

**Its doors.** One application, `deploy`, with one credential read whole, and one subscription with
no user-assigned identity, as in case 01. Graph's lists of agentIdentityBlueprint and agentIdentity
objects each answered one empty page.

**What it holds.** Graph refused its list of service principals with 403
`Authorization_RequestDenied`. `service_principals` is `refused`, counts nothing and holds no
vendor; `resource_principals` is empty, since no vendor named a resource; and one refusal names the
call, with nothing in `on`. No call was made under any principal's ID.

**Why the collector wrote it so.**
- A list refused before anything was answered is `refused`, never an empty list read: which other
  organisations' applications hold permissions in this tenant is not known, not none.
- The counts of a refused list are zero because nothing was read, and the status says so.
- The refusal keeps Microsoft's code and message alone [ERRORS].

**Microsoft's behaviour it relies on.**
- The least privileged permission for listing service principals is `Application.Read.All` [SPLIST];
  a sign-in that holds none of the permissions the page names may be refused.
- Errors are "a JSON error response object" with `code` and `message` [ERRORS].

**The delegations.** Each subscription holds its Azure Lighthouse members: `managedByTenants`, here
naming no tenant, and the lists of registration definitions at the subscription, of registration
assignments at it, and of its resource groups, each `read` with no items, so no role is named and no
resource group's assignments were asked about. A subscription holds a definition for each delegation
of it or of any of its resource groups [LHARCH]; cases 27 to 32 hold delegations. That page was read on
2026-10-10.

## Sources

- [SPLIST] https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list?view=graph-rest-1.0
- [ERRORS] https://learn.microsoft.com/en-us/graph/errors
- [LHARCH] https://learn.microsoft.com/en-us/azure/lighthouse/concepts/architecture

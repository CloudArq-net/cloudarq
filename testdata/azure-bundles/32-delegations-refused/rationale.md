# 32 · Delegation lists refused

The tenant is `eeeeeeee-0000-4000-8000-000000000000`, and every ID, name and tenant in the case is made
up. The bundle is the collector's own output: `go test ./azure/ -run TestTheAzureCorpus -update` in
`internal/collect` writes it from the scripted answers in `internal/collect/azure/corpus_test.go`, and
the same test fails when the collector would now write anything else. Microsoft's pages were read on
2026-10-10.

**Its doors.** One application, `deploy`, with one credential read whole, and one subscription with no
user-assigned identity, as in case 26.

**What it holds.** ARM refused the list of registration definitions at the subscription with 403
`AuthorizationFailed`, so `registration_definitions` is `refused` with no items, and no role was
asked about. The list of assignments at the subscription gave one assignment, of a definition the
bundle does not hold. ARM refused the list of assignments at the resource group `data`, whose
`registration_assignments` status is `refused`: it is the one item of `resource_groups`, which writes
only a group whose assignments were not read whole, and counts none in `read_whole`. Each refusal
names its scope in `on`: the subscription's ID for the definitions, the resource group's ID for its
assignments.

**Why the collector wrote it so.**
- Each list has its own status, so a refusal of one never reads as another's emptiness: the bundle
  says the definitions were not read, never that the subscription holds none. So the resource
  group's assignments were asked for: only a list of definitions read whole and holding none says
  that no resource group of the subscription is delegated [ARCH].
- ARM's message named the caller as `The client '<identifier>' with object id '<identifier>'`; the
  bundle holds `The client (removed) with object id '(removed)'`, by the grammar in
  `testdata/callers/azure-rationale.md`. The action, the scope and the code stay.

**Microsoft's behaviour it relies on.**
- Reading them needs `Microsoft.ManagedServices/registrationDefinitions/read` and
  `Microsoft.ManagedServices/registrationAssignments/read` [OPS], actions Reader's `*/read` holds
  [READER].
- ARM's AuthorizationFailed message: "The client '<identifier>' with object id '<identifier>' does
  not have authorization to perform action … over scope …" [RP]. The actions and scopes here are made
  up in that form.

## Sources

- [OPS] https://learn.microsoft.com/en-us/azure/role-based-access-control/permissions/management-and-governance
- [READER] https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/general#reader
- [RP] https://learn.microsoft.com/en-us/azure/azure-resource-manager/troubleshooting/error-register-resource-provider
- [ASSIGNLIST] https://learn.microsoft.com/en-us/rest/api/managedservices/registration-assignments/list?view=rest-managedservices-2022-10-01
- [ARCH] https://learn.microsoft.com/en-us/azure/lighthouse/concepts/architecture

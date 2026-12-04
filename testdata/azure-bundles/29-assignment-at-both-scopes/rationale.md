# 29 · One assignment answered at two scopes

The tenant is `eeeeeeee-0000-4000-8000-000000000000`, and every ID, name and tenant in the case is made
up. The bundle is the collector's own output: `go test ./azure/ -run TestTheAzureCorpus -update` in
`internal/collect` writes it from the scripted answers in `internal/collect/azure/corpus_test.go`, and
the same test fails when the collector would now write anything else. Microsoft's pages were read on
2026-10-10.

**Its doors.** One application, `deploy`, with one credential read whole, and one subscription with no
user-assigned identity, as in case 26.

**What it holds.** One registration definition, `data`, giving Contributor to one principal of the
tenant `fd000000-0000-4000-8000-0000000000d1`. The same assignment of it, whose ID is under the
resource group `data`, was answered by the list at the subscription and by the list at that resource
group. The bundle holds it once, every list `read`, and no limit line names it; `resource_groups`
counts the resource group in `read_whole`.

**Why the collector wrote it so.**
- Whether a list at a subscription holds the assignments of its resource groups is not settled by
  any page [ASSIGNLIST], so the collector is written for either answer. One assignment is one
  resource, named by one ID, so two answers of it are one assignment. A repeated ID within one list
  is still a limit line, as for every other list.
- Had the two answers assigned two different definitions, keeping either would lose the other, so
  that would be a limit line and a `partial` list of assignments; here they agree.

**Microsoft's behaviour it relies on.**
- "A registration assignment is created in each delegated scope, so it will either be at the
  subscription group level or the resource group level, depending on what was onboarded." [ARCH]
- The list of assignments takes a `scope`, "The scope of the resource" [ASSIGNLIST].

## Sources

- [ARCH] https://learn.microsoft.com/en-us/azure/lighthouse/concepts/architecture
- [ASSIGNLIST] https://learn.microsoft.com/en-us/rest/api/managedservices/registration-assignments/list?view=rest-managedservices-2022-10-01

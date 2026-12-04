# 31 · A managing tenant no definition read names

The tenant is `eeeeeeee-0000-4000-8000-000000000000`, and every ID, name and tenant in the case is made
up. The bundle is the collector's own output: `go test ./azure/ -run TestTheAzureCorpus -update` in
`internal/collect` writes it from the scripted answers in `internal/collect/azure/corpus_test.go`, and
the same test fails when the collector would now write anything else. Microsoft's pages were read on
2026-10-10.

**Its doors.** One application, `deploy`, with one credential read whole, and one subscription with no
user-assigned identity and no resource group.

**What it holds.** ARM's list of subscriptions says the subscription is managed by two tenants,
`fd000000-0000-4000-8000-0000000000d1` and `fe000000-0000-4000-8000-0000000000e1`. Its one
registration definition, `operations`, assigned at the subscription, names only the first.

**Why the collector wrote it so.** `managedByTenants` is kept, each tenant once and sorted, as a
cross-check of the delegations read, never as their census: no page read says whether it names a
tenant whose delegation is at a resource group alone. A tenant it names that no definition read names
is a delegation the bundle does not hold, which is the engine's to say.

**Microsoft's behaviour it relies on.**
- `managedByTenants`: "An array containing the tenants managing the subscription." [SUBS]
- "A registration definition is created at the subscription level for each delegated subscription,
  or in each subscription that contains a delegated resource group." [ARCH]

## Sources

- [SUBS] https://learn.microsoft.com/en-us/rest/api/resources/subscriptions/list
- [ARCH] https://learn.microsoft.com/en-us/azure/lighthouse/concepts/architecture

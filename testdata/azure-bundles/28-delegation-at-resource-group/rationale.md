# 28 · A delegation at a resource group, and a definition assigned nowhere

The tenant is `eeeeeeee-0000-4000-8000-000000000000`, and every ID, name and tenant in the case is made
up. The bundle is the collector's own output: `go test ./azure/ -run TestTheAzureCorpus -update` in
`internal/collect` writes it from the scripted answers in `internal/collect/azure/corpus_test.go`, and
the same test fails when the collector would now write anything else. Microsoft's pages were read on
2026-10-10.

**Its doors.** One application, `deploy`, with one credential read whole, and one subscription with no
user-assigned identity, as in case 26.

**What it holds.** Two registration definitions at the subscription, both managed by the tenant
`fd000000-0000-4000-8000-0000000000d1`: `data`, giving Contributor to one principal, and `idle`,
giving Reader to one. The list of assignments at the subscription answered none. Of the two resource
groups, `ci` answered none and `data` answered one assignment of `data`, kept with the resource group
as its scope. Both lists were read whole, so `resource_groups` counts two in `read_whole` and lists
no item: the assignment found at `data` already names it. No list gave an assignment of `idle`.

**Why the collector wrote it so.**
- The assignment of `data` was found only at its resource group's scope. Whether a list at the
  subscription would hold it, no page says [ASSIGNLIST]; Microsoft's own Azure CLI asks a resource
  group's assignments at that resource group's scope [CLI]. So the collector asks at each resource group,
  and this case is the one it exists for.
- A definition no list assigns is kept, beside the statuses of every list that could have assigned
  it, all read here. Whether that means it assigns nothing is the engine's to say from those statuses,
  never the collector's.
- The scope of an assignment is read from its ID, since version 2022-10-01 gives an assignment no
  scope member, and is checked against the scope its list was read at.

**Microsoft's behaviour it relies on.**
- "A registration assignment is created in each delegated scope, so it will either be at the
  subscription group level or the resource group level, depending on what was onboarded." [ARCH]
- "A registration definition is created at the subscription level for each delegated subscription,
  or in each subscription that contains a delegated resource group." [ARCH]
- A subscription's resource groups are listed at `/subscriptions/{subscriptionId}/resourcegroups`
  [RGLIST], at most 980 of them in one subscription [LIMITS].

## Sources

- [ARCH] https://learn.microsoft.com/en-us/azure/lighthouse/concepts/architecture
- [ASSIGNLIST] https://learn.microsoft.com/en-us/rest/api/managedservices/registration-assignments/list?view=rest-managedservices-2022-10-01
- [RGLIST] https://learn.microsoft.com/en-us/rest/api/resources/resource-groups/list?view=rest-resources-2021-04-01
- [LIMITS] https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/azure-subscription-service-limits
- [CLI] https://github.com/Azure/azure-cli/blob/azure-cli-2.90.0/src/azure-cli/azure/cli/command_modules/managedservices/custom.py

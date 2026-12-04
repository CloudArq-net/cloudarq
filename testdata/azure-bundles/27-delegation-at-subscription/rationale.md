# 27 · An Azure Lighthouse delegation at a subscription

The tenant is `eeeeeeee-0000-4000-8000-000000000000`, and every ID, name and tenant in the case is made
up. The bundle is the collector's own output: `go test ./azure/ -run TestTheAzureCorpus -update` in
`internal/collect` writes it from the scripted answers in `internal/collect/azure/corpus_test.go`, and
the same test fails when the collector would now write anything else. Microsoft's pages were read on
2026-10-10.

**Its doors.** One application, `deploy`, with one credential read whole, and one subscription with no
user-assigned identity, as in case 26.

**What it holds.** ARM's list of registration definitions at the subscription gave one, `operations`,
managed by the tenant `fd000000-0000-4000-8000-0000000000d1`, named `Fabrikam Ltd`. It gives three
roles to two principals and makes a third principal eligible: principal 1 holds Reader, and User
Access Administrator with Reader as the one role it may assign; principal 2 holds Contributor;
principal 1 may activate Contributor with no approver, and principal 3 may activate it with two, each
with Azure's MFA and a maximum of PT8H and PT1H. The list of assignments at the subscription gave one
assignment of `operations`. The subscription's one resource group, `ci`, answered an empty list of
assignments, so `resource_groups` counts it in `read_whole` and lists no item. Each of the three
roles was read at the subscription, and its `roleName` kept.

**Why the collector wrote it so.**
- A definition's principals are users, groups or service principals of the managing tenant [ROLES],
  and nothing in the definition says which, so any `principalId` may be a person's object ID. The
  collector numbers the definition's distinct `principalId` values 1 to k in their sorted order and
  keeps only the number. No `principalId`, `principalIdDisplayName`, approver, `description`,
  `registrationDefinitionName` or `systemData` is kept: the script plants a person's name or address
  in each, and none is in the bundle.
- An eligible authorization keeps its `multiFactorAuthProvider`, its `maximumActivationDuration` and
  how many approvers it names, as facts. With none, its principal "can activate the eligible role
  whenever they choose" [ELIGIBLE].
- `managedByTenantName` is an organisation's name, and is kept as an application's `displayName` is.
- Assignments are read at the subscription and at each resource group: no page says whether the list
  at a subscription holds those of its resource groups [ASSIGNLIST].
- A resource group whose assignments were read whole is counted, not written: it says nothing an
  assignment found at it would not, and a tenant's resource groups, up to 980 in each subscription
  [LIMITS], would otherwise fill the bundle. Only a group whose list was refused or partial is
  written, with that list's status, as in case 32.

**Microsoft's behaviour it relies on.**
- "A registration definition is created at the subscription level for each delegated subscription,
  or in each subscription that contains a delegated resource group." "A registration assignment is
  created in each delegated scope, so it will either be at the subscription group level or the
  resource group level, depending on what was onboarded." [ARCH]
- "Each authorization includes a principalId (a Microsoft Entra user, group, or service principal in
  the managing tenant) combined with a built-in role that defines the specific permissions granted
  for the delegated resources." [ROLES]
- "If you don't include any approvers, the user can activate the eligible role whenever they
  choose." [ELIGIBLE]
- Customers "can't see role assignments for users from the service provider tenant who have access
  through Azure Lighthouse" [VIEW], so the subscription's role assignments would never show these.

## Sources

- [ARCH] https://learn.microsoft.com/en-us/azure/lighthouse/concepts/architecture
- [ROLES] https://learn.microsoft.com/en-us/azure/lighthouse/concepts/tenants-users-roles
- [ELIGIBLE] https://learn.microsoft.com/en-us/azure/lighthouse/how-to/create-eligible-authorizations
- [VIEW] https://learn.microsoft.com/en-us/azure/lighthouse/how-to/view-manage-service-providers
- [DEFLIST] https://learn.microsoft.com/en-us/rest/api/managedservices/registration-definitions/list?view=rest-managedservices-2022-10-01
- [ASSIGNLIST] https://learn.microsoft.com/en-us/rest/api/managedservices/registration-assignments/list?view=rest-managedservices-2022-10-01
- [ROLEGET] https://learn.microsoft.com/en-us/rest/api/authorization/role-definitions/get?view=rest-authorization-2022-04-01
- [LIMITS] https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/azure-subscription-service-limits

# 30 · A delegation managed by the tenant itself

The tenant is `eeeeeeee-0000-4000-8000-000000000000`, and every ID, name and tenant in the case is made
up. The bundle is the collector's own output: `go test ./azure/ -run TestTheAzureCorpus -update` in
`internal/collect` writes it from the scripted answers in `internal/collect/azure/corpus_test.go`, and
the same test fails when the collector would now write anything else. Microsoft's pages were read on
2026-10-10.

**Its doors.** One application, `deploy`, with one credential read whole, and one subscription with no
user-assigned identity, as in case 26.

**What it holds.** One registration definition, `platform`, whose `managedByTenantId` is the bundle's
own tenant, giving Contributor to one principal, and one assignment of it at the subscription.

**Why the collector wrote it so.** The collector keeps a definition as ARM wrote it, whoever manages
it: whether its principals are this tenant's own or an outsider's is the engine's to say, from
`managedByTenantId` and the bundle's `tenant`.

**Microsoft's behaviour it relies on.**
- "Each authorization includes a principalId (a Microsoft Entra user, group, or service principal in
  the managing tenant)" [ROLES], so the managing tenant is the one its principals belong to.
- A definition's `managedByTenantId` is "The identifier of the managedBy tenant" [DEFLIST].

## Sources

- [ROLES] https://learn.microsoft.com/en-us/azure/lighthouse/concepts/tenants-users-roles
- [DEFLIST] https://learn.microsoft.com/en-us/rest/api/managedservices/registration-definitions/list?view=rest-managedservices-2022-10-01

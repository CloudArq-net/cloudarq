# 08 · The subscriptions list refused

The tenant is `eeeeeeee-0000-4000-8000-000000000000`, and every ID, name and repository in the case is
made up. The bundle is the collector's own output: `go test ./azure/ -run TestTheAzureCorpus -update`
in `internal/collect` writes it from the scripted answers in `internal/collect/azure/corpus_test.go`,
and the same test fails when the collector would now write anything else. Microsoft's pages were
read on 2026-10-09.

**What it holds.** One application read whole. ARM refused the subscriptions list with 403
`AuthorizationFailed`, so `subscriptions` is status `refused` with no items, and the refusal line's
`on` is empty, as it is for a tenant-wide list.

**Why the collector wrote it so.**
- With no subscriptions listed, no identity was asked about: the bundle says the list was refused,
  never that the tenant has no subscriptions.
- ARM's message named the caller as `The client '<identifier>' with object id '<identifier>'` [RP].
  The bundle holds it as `The client (removed) with object id '(removed)'`: the address goes with
  its quotes, by the grammar in `testdata/callers/azure-rationale.md`, and so does the object ID
  after `object id '`. The action, the scope and the code stay.

**Microsoft's behaviour it relies on.**
- ARM's AuthorizationFailed message: "The client '<identifier>' with object id '<identifier>' does
  not have authorization to perform action … over scope …" [RP]. The action and scope here are
  made up in that form.
- Errors from ARM's subscriptions list are a `CloudError` holding `error` with `code` and `message`
  [SUBS].

**The lists of blueprints.** Graph's list of agentIdentityBlueprint objects and its list of
agentIdentity objects each answered one empty page, so both are `read` with `"items": []`, and
every application here is known not to be a blueprint: the first list "Doesn't return other types
of application objects", so one read whole that does not name an application says it is not one
[BPLIST] [AILIST]. Those two pages were read on 2026-10-10.

**The service principals.** Graph's list of service principals [SPLIST] answered one empty page,
so `service_principals` is `read`, counts none and holds no vendor, and `resource_principals` is
empty. The case scripts no principal so that it shows its doors alone; cases 20 to 26 hold
principals. That page was read on 2026-10-10.

## Sources

- [RP] https://learn.microsoft.com/en-us/azure/azure-resource-manager/troubleshooting/error-register-resource-provider
- [SUBS] https://learn.microsoft.com/en-us/rest/api/resources/subscriptions/list
- [BPLIST] https://learn.microsoft.com/en-us/graph/api/agentidentityblueprint-list?view=graph-rest-1.0
- [AILIST] https://learn.microsoft.com/en-us/graph/api/agentidentity-list?view=graph-rest-1.0
- [SPLIST] https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list?view=graph-rest-1.0

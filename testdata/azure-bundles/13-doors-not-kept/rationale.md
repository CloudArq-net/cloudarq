# 13 · Doors and credentials not kept

The tenant is `eeeeeeee-0000-4000-8000-000000000000`, and every ID, name and repository in the case is
made up. The bundle is the collector's own output: `go test ./azure/ -run TestTheAzureCorpus -update`
in `internal/collect` writes it from the scripted answers in `internal/collect/azure/corpus_test.go`,
and the same test fails when the collector would now write anything else.

**What it holds.** Graph listed five applications: `deploy` and `billing` as Entra writes them; `odd`,
whose `id` is `a9000000/../../users`; `audit`, whose `appId` is `audit`; and `billing` a second time.
`deploy`'s credentials were a GitHub credential and a bare JSON string. ARM listed two subscriptions:
`production`, and one whose `subscriptionId` is `production`. `production` listed three identities:
`deployer`; `visitor`, whose resource ID names subscription `52000000-0000-4000-8000-0000000000b2`;
and `deployer` a second time. `deployer`'s credentials were a GitHub credential and one whose `id`
names it a credential of another identity, `runner`.

**Why the collector wrote it so.**
- The engine reads an application only by an `id` and an `appId` that are GUIDs, a subscription only
  by a `subscriptionId` that is one, and an identity only by the resource ID of a user-assigned
  identity in the subscription it was listed in. It refuses a whole bundle that holds anything
  else, and one that holds any of them twice. So the collector does not keep such a door, asks
  nothing about it, and writes one line in `limits` saying what it was answered and why it is not
  kept.
- The engine refuses a whole bundle holding a credential that is not a JSON object, or an identity's
  credential whose `id` does not name it one of that identity's own. So the collector does not keep
  such a credential, and writes one line naming the door it was listed on.
- Every list that lost something is `partial`, never `read`: the applications, the subscriptions,
  `production`'s identities, and `deploy`'s and `deployer`'s credentials. A reader never takes a
  shortened list for a whole one.
- No line quotes an ID that is not a GUID or a resource ID kept elsewhere in the bundle: such an ID
  can hold anything, so the line counts what was left out instead of naming it.

**Microsoft's behaviour it relies on.** None of these answers is one Graph or ARM is known to give.
The case holds what the collector writes if one ever does, so that the bundle stays one the engine
reads. The shapes of the lists are the ones Microsoft documents for applications [APPS], subscriptions
[SUBS] and a subscription's user-assigned identities [UAMI].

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

- [APPS] https://learn.microsoft.com/en-us/graph/api/application-list
- [SUBS] https://learn.microsoft.com/en-us/rest/api/resources/subscriptions/list
- [UAMI] https://learn.microsoft.com/en-us/rest/api/managedidentity/user-assigned-identities/list-by-subscription
- [BPLIST] https://learn.microsoft.com/en-us/graph/api/agentidentityblueprint-list?view=graph-rest-1.0
- [AILIST] https://learn.microsoft.com/en-us/graph/api/agentidentity-list?view=graph-rest-1.0
- [SPLIST] https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list?view=graph-rest-1.0
- [LHARCH] https://learn.microsoft.com/en-us/azure/lighthouse/concepts/architecture

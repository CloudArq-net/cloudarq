# 14 · A person with a short name

The tenant is `eeeeeeee-0000-4000-8000-000000000000`, and every ID, name and repository in the case is
made up, the person signed in among them. The bundle is the collector's own output:
`go test ./azure/ -run TestTheAzureCorpus -update` in `internal/collect` writes it from the scripted
answers in `internal/collect/azure/corpus_test.go`, and the same test fails when the collector would
now write anything else. Microsoft's pages were read on 2026-10-09.

**What it holds.** The access tokens name the person signed in as `Rowan Ma`, given name `Rowan`,
family name `Ma`. Graph listed one application, `deploy`, and refused its credentials with
`Authorization_RequestDenied`, in words naming that person. ARM listed one subscription,
`production`, with two identities, `deployer` and `runner`. `deployer`'s credentials were a GitHub
credential and one whose `id` names it a credential of `runner`; `runner` holds none.

**Why the collector wrote it so.**
- Every name the tokens give is taken out of what Microsoft said, however short and wherever it
  stands, so the refusal reads `(removed) is not an owner of this application.`
- A limit line keeps whole the calls the bundle names and the IDs of the doors and subscriptions it
  holds. The engine finds the door a limit is about by ` for <its ID> `, and a family name as short
  as `Ma` taken out of `Microsoft.ManagedIdentity` would leave `deployer`'s limit naming no door the
  bundle holds. Those bytes stand in the bundle's lists already, so keeping them shows nothing new.
- `deployer`'s credential naming `runner` is not kept, with a line naming `deployer`, as in case 13.

**Microsoft's behaviour it relies on.**
- An access token can carry `name`, and a v1.0 token `given_name` and `family_name`, which
  "Provides the last name, surname, or family name of the user as defined on the user object"
  [CLAIMS].
- ARM lists "all the federated identity credentials under the specified user assigned identity",
  each `id` the identity's resource ID followed by `/federatedIdentityCredentials/` and the
  credential's name, as Microsoft's sample answer writes it [FIC].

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

- [CLAIMS] https://learn.microsoft.com/en-us/entra/identity-platform/access-token-claims-reference
- [FIC] https://learn.microsoft.com/en-us/rest/api/managedidentity/federated-identity-credentials/list
- [BPLIST] https://learn.microsoft.com/en-us/graph/api/agentidentityblueprint-list?view=graph-rest-1.0
- [AILIST] https://learn.microsoft.com/en-us/graph/api/agentidentity-list?view=graph-rest-1.0
- [SPLIST] https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list?view=graph-rest-1.0
- [LHARCH] https://learn.microsoft.com/en-us/azure/lighthouse/concepts/architecture

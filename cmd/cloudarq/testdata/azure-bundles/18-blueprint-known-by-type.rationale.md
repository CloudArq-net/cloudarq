# 18 · An agentIdentityBlueprint known by its @odata.type alone, answered

**The bundle.** `testdata/azure-bundles/18-blueprint-known-by-type/bundle.json`: `deploy`, with no
type written, and `travel helper`, on which Graph wrote `#microsoft.graph.agentIdentityBlueprint`,
with the `signInAudience` `AzureADMultipleOrgs`; the list of blueprints refused; the list of
agentIdentity objects read whole and empty.

**What the answer adds.** `travel helper` is a blueprint, as Graph wrote that type on it: an
application is one when the list of blueprints, its type or an agentIdentity listed says so. Its
reach says it created no agentIdentity in this tenant, of those Graph listed, and, since its
`signInAudience` is not `AzureADMyOrg`, says that it may
have been added to other tenants and created agentIdentity objects there, which its credentials may
open too and which are never readable from this tenant. `deploy` is not known to be a blueprint or
not, since the list was refused, and says so in a line of its own above its answer, which refers to
the service principals' last line for why: that line quotes the refusal once, for every door.

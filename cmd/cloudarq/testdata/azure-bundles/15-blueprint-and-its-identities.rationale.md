# 15 · An agentIdentityBlueprint and the agentIdentity objects it created, answered

**The bundle.** `testdata/azure-bundles/15-blueprint-and-its-identities/bundle.json`: `deploy`, an
application, and `travel helper`, which Graph's list of agentIdentityBlueprint objects names, with a
classic and a flexible credential; both lists read whole; two agentIdentity objects created from it.

**What the answer adds.** `travel helper` is a door of the kind `agent-identity-blueprint`. Who can
sign in as it through its credentials is answered exactly as an application's is, from the same
credentials by the same rules, in the words of a blueprint: `github:acme` and repository `456790`,
a named outsider. Above the answer, its reach: that it is a blueprint, as Graph's list of them
names it and Graph lists agentIdentity objects created from it;
that whoever can sign in as it can also obtain tokens as each agentIdentity it created, since the
blueprint holds the credentials those objects' tokens are acquired with and they hold none of
their own; the two agentIdentity objects it created in this tenant, by ID, since the list was read
whole; and that each one's agentUser account is opened too, where one was created, and that
agentUser objects are not read. Its `signInAudience` is `AzureADMyOrg`, so no line speaks of other
tenants. Its bound is the Conditional Access policies that target a blueprint, which Microsoft's
pages name for one, in place of the policies for workload identities an application's door names.
`deploy`, which the list read whole does not name, is answered as it always was, with no reach.

**With `github:acme` declared** (`.declared`), both of the blueprint's credentials let the owner
in by name, so deleting either leaves the other, and no deletion is proven.

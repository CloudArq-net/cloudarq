# 17 · Graph's list of agentIdentity objects refused, answered

**The bundle.** `testdata/azure-bundles/17-identity-list-refused/bundle.json`: one
agentIdentityBlueprint, `travel helper`, which the list of them names; Graph refused its list of
agentIdentity objects with `Authorization_RequestDenied`.

**What the answer adds.** The blueprint's door is answered as an application's, in a blueprint's
words. Its reach says the agentIdentity objects it created in this tenant are not listed: it never
says it created none. Its `agent_identities` in the findings is `refused`, with no IDs. Why the
list was not read whole is said once, in the service principals' last line, in the refusal's own
words, and the reach refers to it: that line says that whether any agentIdentity of the tenant was
created from a blueprint the bundle holds nowhere, as another organisation's can be, was not read,
and why.

**With `github:acme` declared** (`.declared`), its one credential lets in that owner and no one
else, and the engine proves deleting it as it proves an application's: "Delete credential 1
("github-travel-production"), lines 2-12, from this blueprint.", with the sentence every proven
fix ends on, that tokens and sessions issued before the change keep working until they expire. No
page Microsoft publishes says what deleting a blueprint's credential does to the agentIdentity
objects it created, so the fix says nothing of them.

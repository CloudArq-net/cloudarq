# 19 · An agentIdentity created by another tenant's blueprint, answered

**The bundle.** `testdata/azure-bundles/19-another-tenants-blueprint/bundle.json`: `deploy`, which
the list of blueprints, read whole, does not name; one agentIdentity whose
`agentIdentityBlueprintId` is the appId of no application in this tenant.

**What the answer adds.** Nothing beyond what it said before the lists were read: `deploy` is known
not to be a blueprint and is answered as it always was. The agentIdentity is opened by its
blueprint's credentials, which are on an application object in the tenant that blueprint was
registered in, so no door of this bundle is that blueprint, and the engine attributes the
agentIdentity to none of its doors. The list of service principals, read whole, names no vendor
here, so no door is that blueprint's principal either; case 23 holds one, and its door says what
its credentials open. The service principals' lines say what no door can: they name the
agentIdentity, with its blueprint's appId, say that blueprint was not read here, so who holds its
credentials is not known, and that whoever does can also obtain tokens as it, since the blueprint
holds the credentials its agentIdentity objects acquire their tokens with. Beside it, the list's
"none of them is of an application another organisation registered" is said but not marked exact:
a blueprint held nowhere in this bundle may be another organisation's, as this one is.

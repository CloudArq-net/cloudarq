# 06 · A managed identity read at Resource Manager's stable version, answered

**The bundle.** `testdata/azure-bundles/06-identity-at-stable/bundle.json`. Its own rationale says
why the collector read the identity's credentials at `2024-11-30`: Resource Manager did not serve
the preview.

**What the answer adds.** The one credential has an issuer and an audience and neither a subject
nor an expression, so the parser reads `sub` as not evaluated, and the grant lands at anyone on
GitHub, unknown. The door was read at a version that shows no flexible credential's
`claimsMatchingExpression`, so the answer does not stop there: anyone at all is not ruled out, and
the headline says who else can sign in is not known, naming the version. No fix on the door is
proven, and a managed identity carries no Conditional Access bound, since those policies do not
cover managed identities. The collector's limit line goes to standard error.

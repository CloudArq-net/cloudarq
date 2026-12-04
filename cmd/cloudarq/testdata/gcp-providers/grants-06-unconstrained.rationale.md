# grants-06 — GitHub Actions with no condition, answered

**The document.** `testdata/grants/06-unconstrained/gcp.json`, read with `--dialect gcp`: one GitHub
Actions provider with an audience and no `attributeCondition`. Its case's rationale says what the
parser reads: `aud` exact, nothing else constrained. This one says what the answer adds.

**What the golden pins.**

- The document line says how the bytes were read, `read as google workload identity pool providers`,
  and counts providers where an AWS answer counts statements. The provider is located as a statement
  is: `provider[0]`, its name, its offset, its lines and the digest of its bytes.
- The rings. No claim but the audience is constrained, so the grant is beyond any boundary and lands
  on the platform: anyone on GitHub can obtain a federated token through these providers, exact.
  Google's own page says a multi-tenant issuer such as GitHub requires an `attributeCondition` "to
  prevent token spoofing"; this provider has none.
- The bounds line names what was not read: whether the pool is disabled or deleted, which narrows who
  obtains a token, and the allow, deny and Principal Access Boundary policies, which narrow what it
  reaches. No other vendor's bound is said.
- The pool. The provider's name puts it in `projects/123456789012/locations/global/workloadIdentityPools/github`,
  and the sentence says that any other provider of that pool is not in this document, that a token
  reaches only what allow policies grant, which the document does not hold, and that a principal set
  naming the whole pool would admit whoever any provider of it admits.
- With `--explain`, the fix is named in words: an `attributeCondition` naming an owner by
  `assertion.sub`, `assertion.repository_owner` or `assertion.repository_owner_id`, the claims the
  census records as naming GitHub's owners, read by their own names as a condition reads a token.
  Disabling or soft-deleting the provider is said to be no revocation.

**Why this is the right answer.** The set is the parser's, exact, and everything said beyond it reads
only what the provider states: the rings from its issuer and audience, the pool from its name.

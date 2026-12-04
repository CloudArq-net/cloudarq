# 16 — a soft-deleted provider, answered

**The document.** `testdata/providers/16-deleted.json`, read with `--dialect gcp`: a provider whose
`state` is `DELETED`. Its own rationale says what the parser reads: the set its condition admits,
declared an upper bound, since Google says a soft-deleted provider can be restored for about thirty
days.

**What the golden pins.**

- The grant keeps its set, pinned to `github:acme`, with the caveat that it is an upper bound and the
  caption saying that a credential not excluded may still be refused by Google. A deleted provider is
  never read as admitting nobody.
- With `--explain`, the fix is named in words: an `attributeCondition` that admits none of the
  population, and soft-deleting or disabling the provider is said to be no revocation, since Google
  says of a disabled provider that "existing tokens still grant access" and a soft-deleted one can be
  restored.

**Why this is the right answer.** A state one update reverses is not a proof that the provider admits
nobody, and the engine reads none of what a token exchanged before the deletion still reaches.

# 22 — the list response, answered

**The document.** `testdata/providers/22-list.json`, read with `--dialect gcp`: the page
`providers.list` returns, holding two providers of the pool `github` and no `nextPageToken`.

**What the golden pins.**

- Two grants, one per provider, in document order, each located inside the list at its own bytes.
- The rings take the outermost place of each: the GitHub provider pins `acme/infra`'s main branch,
  `github:acme` as a named outsider; the GitLab.com provider is placed with anyone, unknown, since
  the census records no fact that GitLab.com's tokens need an account. The headline says the
  outermost: anyone could obtain a federated token through these providers.
- Both names put the providers in one pool, which the pool sentence names.

**Why this is the right answer.** Who can obtain a token through a set of providers is the union of
what each admits, and the answer is that union, placed provider by provider.

# 33 — the default document with `github:Acme` declared

A trap: an owner declared in another letter case than the one pinned.

**Expected.**
- `DeployFromMain` → **outsider**, unknown: the owner `acme`, not declared. `Acme` may be `acme`'s
  own name or another owner's, and nothing read says which.
- `PreviewFromAcmeRepositories` → **platform**, exact.

**Why.** Names compare exactly unless the census records a vendor sentence that GitHub's names are
unique regardless of case, and no GitHub page read says so either way: the census leaves the rule
unverified. The REST reference's sentence below describes a path parameter the API resolves, not the
namespace. Comparing exactly never marks `acme` declared, which keeps the grant outward; and since
whether `Acme` and `acme` are one owner is not known, the place is not exact either.

> "The organization name. The name is not case sensitive." — https://docs.github.com/en/rest/actions/oidc · read 2026-11-23

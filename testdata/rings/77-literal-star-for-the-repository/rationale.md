# 77 — a star for the repository, under StringEquals

A trap: `repo:octo-org/*` written under `StringEquals` where `StringLike` was meant. It reads like
every repository of `octo-org`, and it is one subject spelled with a star.

**Expected.** `StarForTheRepositoryUnderStringEquals` → **nobody**, exact. The grant carries the
note `wildcard-is-literal` on `sub`.

**Why.** `StringEquals` is exact matching, so the `*` is the character, not a wildcard, and the
grant admits only a token whose `sub` is the text `repo:octo-org/*`. That text fits the form GitHub
prints, `repo:` and the owner's name, a `/`, then the repository's: the `*` stands where the
repository's name does. A repository's name holds only ASCII letters, digits, `.`, `-` and `_`, so
no repository's name is `*`, no token GitHub mints carries that subject, and the grant admits
nobody. The note says why the grant is not every repository of `octo-org`: a token matches only if
its subject is that exact text. Written under `StringLike`, the same text is a pattern, and is
placed with `octo-org`.

> "Exact matching, case sensitive" — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html (`StringEquals`) · read 2026-11-23
> "Previous format example: `repo:octo-org/octo-repo:ref:refs/heads/main`" — https://docs.github.com/en/actions/reference/security/oidc · read 2026-11-23
> "The repository name must not exceed 100 characters, and can only contain ASCII letters, digits, and the characters `.`, `-`, and `_`." — https://docs.github.com/en/repositories/creating-and-managing-repositories/creating-a-new-repository · read 2026-11-23

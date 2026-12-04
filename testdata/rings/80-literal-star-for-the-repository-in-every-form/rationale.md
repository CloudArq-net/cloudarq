# 80 — a star for the repository, under StringEquals, in every form

Case 77's trap in three more spellings, each under `StringEquals`: the star before a ref, the star
in the immutable form, and the star beside a second value in one list.

**Expected.** `StarForTheRepositoryBeforeTheRef` → **nobody**, exact.
`StarForTheRepositoryInTheImmutableForm` → **nobody**, exact. `StarForTheRepositoryBesideARepository`
→ **outsider**, exact: the owner `octo-org`, pinned by name, recyclable, read from its second value
alone.

**Why.** `StringEquals` is exact matching, so each `*` is the character, and each value admits only
a token whose `sub` is that text. In both `repo:` forms the repository's name follows the owner's
`/`: after `octo-org/` in the previous form, and after `octo-org@123456/` in the immutable one. A
repository's name holds only ASCII letters, digits, `.`, `-` and `_`, so no repository's name holds
the `*`, and no token GitHub mints carries `repo:octo-org/*:ref:refs/heads/main` or
`repo:octo-org@123456/*`: those grants admit nobody. A list under `StringEquals` admits a token
matching any one of its values, so the third grant admits what its second value does,
`repo:octo-org/api:ref:refs/heads/main`, which names the owner `octo-org` exactly.

> "Exact matching, case sensitive" — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html (`StringEquals`) · read 2026-11-23
> "Previous format example: `repo:octo-org/octo-repo:ref:refs/heads/main`" — https://docs.github.com/en/actions/reference/security/oidc · read 2026-11-23
> "Immutable format example: `repo:octo-org@123456/octo-repo@456789:ref:refs/heads/main`" — https://docs.github.com/en/actions/reference/security/oidc · read 2026-11-23
> "The repository name must not exceed 100 characters, and can only contain ASCII letters, digits, and the characters `.`, `-`, and `_`." — https://docs.github.com/en/repositories/creating-and-managing-repositories/creating-a-new-repository · read 2026-11-23
> "`@` cannot appear in GitHub usernames or repository names" — https://docs.github.com/en/actions/reference/security/oidc · read 2026-11-23

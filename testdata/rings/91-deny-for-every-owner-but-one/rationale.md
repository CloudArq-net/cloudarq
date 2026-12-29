# 91 — an Allow of any repository beside a Deny of every owner but one

A trap: the Allow names nobody, and the Deny beside it refuses everybody but `acme`.

**Expected.** `AnyRepository` → **platform**, not known: the GitHub owners this policy does not refuse could
get in, and the answer never says that anyone on GitHub can assume the role: that statement alone allows
them. `DenyEveryOtherOwner` refuses, in no ring.

**Why.** The Allow asks for the audience alone, which every repository's token can carry. The Deny is on the
same provider and the same action, its one condition is a negated comparison of `sub`, and its one value
runs past the owner's name to the slash that ends it. A token of any other owner has a `sub` the pattern
does not match, and one with no `sub` is refused too, so no token but `acme`'s gets in. Who is left is not
read as one owner, so the place is not known rather than a named outsider. The rings place the Allow by its
own conditions, and the answer by what the Deny leaves of it. In any doubt of the Deny, as a second
condition or a pattern an owner's name runs past, the answer stays anyone on GitHub.

> "An explicit deny in either of these policies overrides the allow." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html · read 2026-12-24
> "If the policy condition requires that the key is not matched, such as StringNotLike or ArnNotLike, and the right key is not present, the condition is true." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html · read 2026-12-24
> "Syntax: `repo:ORG-NAME/REPO-NAME:ref:refs/heads/BRANCH-NAME`" — https://docs.github.com/en/actions/reference/security/oidc · read 2026-09-23

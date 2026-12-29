# 93 — an Allow of any repository beside a Deny of every person but one

A trap: the Deny has case 91's shape, and leaves anyone on GitHub all the same.

**Expected.** `AnyRepository` → **platform** (anyone on GitHub), exact. `DenyEveryOtherPerson` refuses, in no
ring.

**Why.** `actor_id` names who started the run and not whose repository the token is for, as case 16 says.
Anyone who owns a repository can hold a token whose actor is that person, since a re-run keeps the original
actor, so the Deny leaves tokens of every owner.

> "An explicit deny in either of these policies overrides the allow." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html · read 2026-12-24
> "The ID of personal account that initiated the workflow run." — https://docs.github.com/en/actions/reference/security/oidc (`actor_id`) · read 2026-09-23
> "Any workflow re-runs will use the privileges of `github.actor`, even if the actor initiating the re-run (`github.triggering_actor`) has different privileges." — https://docs.github.com/en/actions/reference/workflows-and-actions/contexts · read 2026-09-23

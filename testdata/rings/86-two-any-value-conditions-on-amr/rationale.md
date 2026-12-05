# 86 — two ForAnyValue conditions on one identity pool's amr

A trap: each condition may be met by a different value of `amr`, and no one value meets both.

**Expected.** `SignedInThroughFacebook` → **anyone**, unknown, with `amr` not evaluated.

**Why.** A token that signed in through Facebook carries `authenticated` and `graph.facebook.com` in
`amr`: one value meets the first condition and the other the second. Read as one claim's set, the
two would ask a single value to be both and admit nobody, so neither is read and the grant's set is
an upper bound on `amr`. The pool's providers decide who signs in, and a pool's providers can be
public ones, so the place stays anyone, unknown.

> "ForAnyValue:StringEquals [...] At least one condition key value in the request must match one of the values in your policy." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html · read 2026-11-23
> "If the user is authenticated, the key contains the value `authenticated` and the name of the login provider used in the call" — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html (`cognito-identity.amazonaws.com:amr`) · read 2026-11-23

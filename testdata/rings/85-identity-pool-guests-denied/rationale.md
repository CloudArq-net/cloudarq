# 85 — an identity pool's role with its guests denied

A trap: a Deny on `amr` shuts the guests out, and the signed-in identities are still whoever the pool's
providers let sign in.

**Expected.** `IdentityPool` → **anyone**, unknown. `NoGuests` refuses, in no ring.

**Why.** The Deny is read: AWS gives `ForAnyValue:StringLike` as at least one of the request's values
matching one of the policy's, and the census records `amr` as holding several values, so the Deny
refuses every token one of whose `amr` values is `unauthenticated`, and a token without `amr` is not
denied. A guest's `amr` holds only `unauthenticated`, so guests are refused. What is left is the
signed-in identities, and a pool's providers can be public ones, so the Allow stays at anyone,
unknown: the rings subtract a Deny only from a population it refuses whole, which this one is not,
and the pool's providers are not read from the policy.

> "ForAnyValue:StringLike [...] At least one condition key value in the request must match one of the values in your policy." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html · read 2026-11-23
> "When using ForAnyValue with a Deny effect, if the context key is not present in the request, the policy evaluates as No match." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-single-vs-multi-valued-context-keys.html · read 2026-11-23
> "If the user is unauthenticated, the key contains only `unauthenticated`." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html (`cognito-identity.amazonaws.com:amr`) · read 2026-09-23

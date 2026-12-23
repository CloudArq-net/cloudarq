# 34 — a Deny whose Condition is an empty object refuses

Hand-written fixture, 2026-12-22.

## Document

`TheVendorsAccount` allows account `444455556666` to assume the role.
`DenyUnderAnEmptyCondition` denies the same account the same action with
`"Condition": {}`. `AllowUnderAnEmptyCondition` allows the role `ci` of
account `111122223333` with `"Condition": {}`.

## Expected

Three grants for AWS principals, each exact and none with an anomaly.

- `TheVendorsAccount`: the Deny takes the whole of it, so nobody gets in
  through it and account `444455556666` is in no ring.
- `DenyUnderAnEmptyCondition`: refuses
  `{aws:principalaccount="444455556666"}`, as a Deny with no condition does.
- `AllowUnderAnEmptyCondition`:
  `{aws:principalaccount="111122223333", aws:principalarn="arn:aws:iam::111122223333:role/ci"}`,
  so the one named outsider is account `111122223333`.

## Why

AWS's page of the checks IAM Access Analyzer makes of a policy says two
things of an empty Condition, and they do not agree for a Deny:

> "Empty object condition: This condition block is empty and it does not affect the policy. Specify conditions." — https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-reference-policy-checks.html · read 2026-12-22

> "The Condition element structure requires that you use a condition operator and a key-value pair. When you provide an empty object in a statement's condition element, the statement has no effect on the policy." — https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-reference-policy-checks.html · read 2026-12-22

By the first the condition does nothing and the Deny refuses; by the second
the whole Deny does nothing. So AWS was asked, with a role whose trust policy
allows a caller and denies the same caller under `"Condition": {}`. IAM kept
the policy as written and refused the caller, every time it was tried. The
same caller was let in with no Deny and under a Deny whose condition does
not match, and was refused by a Deny with no condition.

The Deny is therefore applied. Reading it as one that does nothing, as the
second sentence alone would have it, names an account that does not get in.

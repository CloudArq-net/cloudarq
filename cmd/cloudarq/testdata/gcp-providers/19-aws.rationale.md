# 19 — a provider of AWS, answered

**The document.** `testdata/providers/19-aws.json`, read with `--dialect gcp`: a provider of the AWS
account `123456789012`, with Google's default mapping and a condition on `assertion.arn`. Its own
rationale says what the parser reads: `aws:principalaccount` exact on the account and `arn` a prefix.

**What the golden pins.**

- The grant's issuer is `aws:sts`, the AWS parser's issuer for AWS principals, so the sentence says
  the provider admits "any AWS principal" whose account and ARN match, in the words an AWS answer uses
  of AWS principals, and never "any token from aws:sts".
- The ring. The account is exact, so the grant is pinned to `aws:123456789012`, a named outsider
  until it is declared; declared with `--owner aws:123456789012`, it is yours.
- No token is shown. Google takes an AWS caller's credentials as a GetCallerIdentity request signed
  with Signature Version 4, which has no payload of claims to decode, and the caption says so after
  the caption every exact grant carries.
- The evidence line puts the issuer at the provider's `aws` member, and `aws:principalaccount` is
  written at `aws.accountId` and at the condition.

**Why this is the right answer.** A decoded JWT payload for this provider would show something no
caller of it ever sends; leaving the witness out and saying why is the true answer.

# 31 — a key a role session may hold several values of is not read as one

Hand-written fixture, 2026-12-22.

## Document

Four Allows and a Deny, each on a role of account `111122223333` through
`sts:AssumeRole`, and each with a condition key of a sign-in provider the
role's session may have come from. `TwoConditionsNoOneValueMeets` asks
Amazon Cognito's `amr` to be `authenticated` under `StringEquals` and to
match `graph*` under `StringLike`. `AProviderNobodySurveyed` pins the `aud`
of `idp.example.com`. `AKeyOfOneValue` pins GitHub's `sub`.
`AKeyNoSessionCarries` pins GitLab.com's `namespace_id`. `DenyOnTheSameKey`
refuses the first role's sessions whose `amr` is `unauthenticated`.

## Expected

Read with the condition keys the census records, as the command reads it.

- `TwoConditionsNoOneValueMeets`: the role
  `arn:aws:iam::111122223333:role/deploy` is admitted, inexact, with
  `cognito-identity.amazonaws.com:amr=?("multivalued key")` and one anomaly
  for each condition. The first says
  `StringEquals on cognito-identity.amazonaws.com:amr has no set prefix, and AWS documents the condition key "cognito-identity.amazonaws.com:amr" as multivalued, which a policy tests with condition set operators; what an operator without one does on such a key AWS does not document, so the claim is not constrained`.
- `AProviderNobodySurveyed`: the role `role/reader` is admitted, inexact,
  with `idp.example.com:aud=?("key of a session")` and an anomaly saying
  `StringEquals on idp.example.com:aud has no set prefix, and the condition key "idp.example.com:aud" may hold several values in the session of a caller who signed in through that provider, since this parser knows of no sentence that it holds one; what an operator without a set prefix does on several AWS does not document, so the claim is not constrained`.
- `AKeyOfOneValue`: exact, with
  `token.actions.githubusercontent.com:sub="repo:acme/infra:ref:refs/heads/main"`.
- `AKeyNoSessionCarries`: exact, with `gitlab.com:namespace_id="12345"`,
  which no session holds.
- `DenyOnTheSameKey`: not applied, inexact, with the Deny-not-applied
  anomaly.

## Why

The caller of `sts:AssumeRole` may be the session of a role it assumed by
signing in through a provider, and such a session carries some of the
provider's condition keys. AWS's page of condition keys has a column for
which:

> "Some OIDC federation condition keys can be used in the role session to authorize resource access. If the value is Yes in the Available in session column, you can use these condition keys in policies to define what users are allowed to access in other AWS services. When a claim is not available in session, the OIDC condition context key can only be used in a role trust policy for the initial AssumeRoleWithWebIdentity authentication." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html · read 2026-12-22

On the Amazon Cognito tab that column is Yes for `amr`, `aud` and `sub` and
No for `oaud`; on the Default tab, Yes for `amr`, `aud` and `sub` and No for
`email` and `oaud`; on the GitLab.com tab, No for every key, `namespace_id`
among them. Of `amr` the Amazon Cognito tab says:

> "The key is multivalued, meaning that you test it in a policy using condition set operators." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html (Amazon Cognito tab) · read 2026-12-22

> "If the user is authenticated, the key contains the value authenticated and the name of the login provider used in the call" — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html (Amazon Cognito tab) · read 2026-12-22

So a session may hold `authenticated` and `graph.facebook.com`, each
meeting one of the first statement's conditions, though no one value meets
both. Met in one value the two read as nobody, exactly, where no page says
nobody gets in. What an operator without a set prefix does on such a key is
not said; the page on these keys says only that one is needed:

> "Multivalued context keys require a condition set operator." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-single-vs-multi-valued-context-keys.html · read 2026-12-22

One condition alone is not exact either, for the same reason, and neither
is the Deny: read exactly, it would refuse on a comparison AWS does not
document.

A provider the census has no record of is read by the Default tab, "Use
this mapping if your IdP is not listed in the tab options.", whose `aud` is
in the session, and a token may hold several audiences:

> "In the general case, the "aud" value is an array of case-sensitive strings, each containing a StringOrURI value." — https://www.rfc-editor.org/rfc/rfc7519#section-4.1.3 · read 2026-12-22

A subject is one string in every token, so `sub` is read as it was,
whoever the provider is:

> "The "sub" value is a case-sensitive string containing a StringOrURI value." — https://www.rfc-editor.org/rfc/rfc7519#section-4.1.2 · read 2026-12-22

The quotes are the pages' text with their markup and line breaks removed.

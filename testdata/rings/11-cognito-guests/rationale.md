# 11 — an Amazon Cognito identity pool's guest role

A trap: an identity pool pinned by its id in `aud`, whose guests need no account anywhere.

**Expected.** `IdentityPoolGuests` → **anyone**, unknown.

**Why.** An identity pool issues credentials to guests, who need no account anywhere: a credential
exists, and nobody needs one to get it. Census v0.2.0 records the pool's `anonymous_tokens` as `yes`. The
pool id in `aud` pins the pool, never who can get into it. The condition on `amr` is read: AWS gives
`ForAnyValue:StringLike` as at least one of the request's values matching one of the policy's, and
census v0.3.0 records AWS's `amr` key as multivalued, so the grant admits a token one of whose `amr`
values is `unauthenticated`, exactly. The place would be exact were that value known to mark a
guest, but the census has no sentence on what an `amr` value means, so it stays unknown. The
condition on `aud` is read: the census records the keys AWS documents for an identity pool's tokens,
`aud` read from the token's `aud` (census v0.2.0).

> "Amazon Cognito identity pools guest access (unauthenticated identities) provides a unique identifier and AWS credentials for users who do not authenticate with an identity provider." — https://docs.aws.amazon.com/cognito/latest/developerguide/identity-pools.html · read 2026-09-23
> "This is a public API. You do not need any credentials to call this API." — https://docs.aws.amazon.com/cognitoidentity/latest/APIReference/API_GetId.html · read 2026-09-23
> "Remember that unauthenticated identities are assumed by users who do not log in to your app." — https://docs.aws.amazon.com/cognito/latest/developerguide/iam-roles.html · read 2026-09-23
> "If the user is unauthenticated, the key contains only `unauthenticated`." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html (`cognito-identity.amazonaws.com:amr`) · read 2026-09-23
> "ForAnyValue:StringLike [...] At least one condition key value in the request must match one of the values in your policy." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html · read 2026-11-23
> "An OIDC federated principal can represent an OIDC IDP in your AWS account, or the 4 built in identity providers: Login with Amazon, Google, Facebook, and Amazon Cognito." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html · read 2026-09-23

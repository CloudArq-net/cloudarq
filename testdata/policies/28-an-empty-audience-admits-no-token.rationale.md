# 28 — an empty audience admits no token, and the grant says why

Hand-written fixture, 2026-12-11.

## Document

Two GitHub statements, each with `sub` under `StringLike` to
`repo:acme/app:*`. `EmptyAudienceAlone` pins `aud` to `""` under
`StringEquals`; `EmptyAudienceBesideAClientID` pins it to
`["", "sts.amazonaws.com"]`.

## Expected

`EmptyAudienceAlone`: one grant admitting nobody, exact. It carries an
`empty-audience` anomaly on `aud` whose Construct is `StringEquals` and
whose sentence is
`the value "" on aud matches no token AWS accepts: a token's audience must match a client ID of the role's OpenID Connect provider, and AWS gives a client ID as 1 to 255 characters long, so the value matches nothing`.

`EmptyAudienceBesideAClientID`: `{aud="sts.amazonaws.com", sub=like:"repo:acme/app:*"}`,
exact, with the same anomaly: the `""` is left out, and said to be.

## Why

AWS checks a web identity token's audience against the client IDs of the
role's IAM OpenID Connect provider, and its API reference gives each
client ID a length of at least one character, so no token AWS accepts
names `""` as its audience.

> "There is no defined format for a client ID. The CreateOpenIDConnectProviderRequest operation accepts client IDs up to 255 characters long. Type: Array of strings Length Constraints: Minimum length of 1. Maximum length of 255." — https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateOpenIDConnectProvider.html · read 2026-12-11

The quote is the page's text with its markup removed. The reading rests
on this documented length, and on the condition key's `aud` being the very
value AWS checks against those client IDs, with an `azp` claim in the token
and without. AWS gives both in one table, whose rows read, for "ID token",
"Claim matched against client IDs" and "aud condition key":

> "No azp claim (single aud value) aud aud", "azp claim present azp azp" — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html · read 2026-12-29

CreateOpenIDConnectProvider also makes a provider with no client ID at
all. Tried on AWS on 2026-12-25 with GitHub's tokens, such a
provider let none of them in, and a provider holding `sts.amazonaws.com`
let in the token for that audience and refused the one with GitHub's
default audience. No token with an empty audience was tried: GitHub
gives its default audience when asked for one.

Built-in providers without an IAM client ID list (Google, Facebook,
Amazon) keep `""` as a value: no AWS page read rules it out there. An
identity pool's `aud` is its pool ID, which Cognito's GetId reference
gives as "Minimum length of 1. Maximum length of 55. Pattern:
[\w-]+:[0-9a-f-]+" (https://docs.aws.amazon.com/cognitoidentity/latest/APIReference/API_GetId.html · read 2026-12-11),
so `""` is left out there too.

AWS's own check of two policies does not know this. Asked on 2026-12-29
whether the engine's answer shows everyone this policy lets in, IAM Access
Analyzer's CheckNoNewAccess answered FAIL, "New access in the statement with
sid: EmptyAudienceAlone": it compares what the two texts say, and neither
says how short a client ID may be. So `cloudarq oracle` does not ask about
an answer that rests on it, and says why.

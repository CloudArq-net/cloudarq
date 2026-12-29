# 32 — a key that may be of the principal's provider or of another is not known

Hand-written fixture, 2026-12-22.

## Document

Six statements. The first three trust a provider registered with a slash at
the end of its name, the fourth one whose host ends in a dot, the fifth one
whose name has neither, and the last one whose name has a port.

- `TwoConditionsNoTokenMeetsOnAKeyWithoutTheSlash` trusts
  `arn:aws:iam::111122223333:oidc-provider/idp.example.com/` and writes two
  conditions on `idp.example.com:aud`, without the slash, that no one value
  meets: it equals `one`, and it is like `two*`.
- `TwoConditionsNoTokenMeetsOnTheProvidersOwnKey` writes two such conditions
  for `token.actions.githubusercontent.com/`, on the provider's own key,
  slash included.
- `GitHubsAudienceOnAKeyWithoutTheSlash` trusts the same provider and pins
  `token.actions.githubusercontent.com:aud`, without the slash.
- `TwoConditionsNoTokenMeetsOnAKeyWithoutTheDot` trusts
  `token.actions.githubusercontent.com.`, its host ending in a dot, and
  writes two conditions on `token.actions.githubusercontent.com:aud`,
  without the dot, that no one value meets.
- `TwoConditionsNoTokenMeetsOnAKeyThatDoublesASlash` trusts
  `idp.example.com/one/two` and writes two such conditions on
  `idp.example.com/one//two:aud`.
- `TwoConditionsNoTokenMeetsOnAKeyWithoutThePort` trusts
  `idp.example.com:8443` and writes two such conditions on
  `idp.example.com:aud`, without the port.

## Expected

- `TwoConditionsNoTokenMeetsOnAKeyWithoutTheSlash`: everything, declared,
  with a caveat on `idp.example.com:aud` and an `unmodelled-construct`
  anomaly naming the key, whose sentence is
  `the provider named in the condition key "idp.example.com:aud" and the principal's, "oidc-provider/idp.example.com/", are not written alike, and no AWS page read says whether a key written otherwise than a provider's name names it, so whether the key is of the principal's provider is not known and the claim is not constrained`.
  Placed with anyone, not known.
- `TwoConditionsNoTokenMeetsOnTheProvidersOwnKey`: nobody, exact when the
  vocabulary knows the issuer's claims. The key is the provider's own, and
  no token meets both conditions.
- `GitHubsAudienceOnAKeyWithoutTheSlash`: everything, declared, with the
  same caveat on `token.actions.githubusercontent.com:aud`. Placed with
  anyone on GitHub, not known: the key may name nothing, and the condition
  then refuses every token, so that anyone on GitHub can is not said.
- `TwoConditionsNoTokenMeetsOnAKeyWithoutTheDot`: everything, declared, with
  the same caveat, the sentence naming the principal with its dot. Placed
  with anyone, not known: the census knows no provider by a name that ends in
  a dot, and that this one is GitHub's no page says, so it is placed no
  nearer than a provider nobody surveyed.
- `TwoConditionsNoTokenMeetsOnAKeyThatDoublesASlash`: everything, declared,
  with the same caveat on `idp.example.com/one//two:aud`. Placed with
  anyone, not known.
- `TwoConditionsNoTokenMeetsOnAKeyWithoutThePort`: the same, the caveat on
  `idp.example.com:aud`.

## Why

> "The value is not normalized: letter case and any trailing slash are kept exactly as they appear in the provider URL." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html, on iam:RequestIdentityProviderIssuers · read 2026-12-22

> "Define condition keys using the name of the OIDC provider (token.actions.githubusercontent.com) followed by a claim (:aud)" — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html · read 2026-12-22

So a provider registered with a slash has keys that carry it, and a key
without it is not written as the name is. Nor is a key without the dot
the name's host ends in, or one that doubles a slash the name writes once:
the page says of the value only that it is not normalized, and speaks of
neither. A port and a query are no more settled:

> "The URL should not contain a port number." — https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateOpenIDConnectProvider.html · read 2026-12-22

> "Per the OIDC standard, path components are allowed but query parameters are not." — the same page · read 2026-12-22

"Should" rules none out, and what a name that breaks either rule does in a
condition key is not said. No page read says what AWS does with any such key:
whether it names a claim of the principal's provider all the same, or one of
another provider, which no request through this one carries, or nothing. In
the first reading a condition on it holds the claim, and in the others it is
met or not whatever the claim is. Neither is taken here: the claim is left
open, and the answer says the key is not known.

Before 2026-12-22 the second was taken for certain. That was wrong where it
showed: a token the third statement may admit was "Not admitted", and the
third statement alone read "Anyone on GitHub can assume this role.", though
its condition may refuse every token. A role of the first statement alone, or
of any of the last three, read "Nothing outside your company can assume this
role." For `aud`, a claim of one value, that much is so in both readings: no
one value meets both conditions, and a key that names nothing meets neither.
It is not so for a claim that may hold several values, and the answer does
not tell the two apart here.

One rule holds them all, and it names the plain spelling, not the odd ones. A
provider is named plainly by a host of letters, digits and hyphens between
single dots, one at least, the last label beginning with a letter, with no
port, and a path, if any, whose segments are of letters, digits and `-`, `.`,
`_` and `~`, none empty and none ending in a dot. A condition key names one
plainly where a single colon follows such a name, and then a claim written as
such a path is, whose first character after any digits is a letter, `-`, `_`
or `~`: so not `443`, which may be a port, nor `a+b`, nor a claim with a colon
of its own.

One slash at the end is set aside from each of the two names first, since AWS
itself writes of names that end in one, as the first quote says. Then the key
is another provider's, for certain, only where both are plain and differ, the
case of the key's letters aside: `idp.example.org:aud` beside a principal
`idp.example.com/`, and not `oidc-provider/idp.example.org:aud`, whose first
part is no host. Where they differ and one of them is not plain, or they
differ by that slash alone, whose the key is is not known, however far apart
the two are: a key of `idp.example.org` beside a principal
`idp.example.com:8443` is left open too. A key in the form of AWS's own, as
`aws:SourceIp`, is no provider's. Where what follows the first colon may be a
part of the provider's name, as in `idp.example.com:8443:aud` or
`idp.example.com:443`, the sentence says that where that name ends cannot be
told.

The rule only leaves a key open. It places no provider: a principal is looked
up by the name it writes, so one the census does not know by that name is
anyone's.

Letter case is not such a difference: "Context key names are not
case-sensitive"
(https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition.html,
read 2026-12-22).

The quotes are the pages' text with its markup removed.

## Sources

- https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html (fetched 2026-12-22)
- https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition.html (fetched 2026-12-22)
- https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateOpenIDConnectProvider.html (fetched 2026-12-22)

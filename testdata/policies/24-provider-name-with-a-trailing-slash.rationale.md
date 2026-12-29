# 24 — a condition key starts with the provider's name as registered, trailing slash included

Hand-written fixture, 2026-09-13.

## Document

Two statements for the provider ARN
`arn:aws:iam::123456789012:oidc-provider/acme.eu.auth0.com/`, registered
with a trailing slash the way an Auth0 tenant's issuer URL ends.
`ProviderRegisteredWithATrailingSlash` pins `acme.eu.auth0.com/:aud`.
`KeyWithoutTheSlashNamesAnotherProvider` pins `acme.eu.auth0.com:aud`, the
same host with no slash.

## Expected

Two grants, both on issuer `https://acme.eu.auth0.com`, the registry key,
which has no trailing slash.

- `ProviderRegisteredWithATrailingSlash`: `{aud="AbCdEf0123456789"}`, exact
  when the vocabulary knows the issuer's claims; a token with that `aud` is
  admitted. Without the vocabulary the claim is Unknown, declared, with the
  vocabulary anomaly naming the key `acme.eu.auth0.com/:aud`.
- `KeyWithoutTheSlashNamesAnotherProvider`: everything, declared, with a
  caveat on `acme.eu.auth0.com:aud` and an `unmodelled-construct` anomaly
  naming the key, whose sentence names the key and the provider and says
  that the two providers' names are not written alike, that no AWS page read
  says whether a key written otherwise than a provider's name names it, and
  that whether the key is of the principal's provider is not known. The rings place it with anyone, not known.

The second statement said something else until 2026-12-22:
`{acme.eu.auth0.com:aud="AbCdEf0123456789"}`, exact, the key read as
another provider's, one registered without the slash, that no token of this
one carries. Its Sid still says so, and is kept as it was written.

## Why

The IAM condition keys page: "Define condition keys using the name of the
OIDC provider (token.actions.githubusercontent.com) followed by a claim
(:aud): token.actions.githubusercontent.com:aud." The name of the provider
is what the ARN carries after `oidc-provider/`, as registered. A provider
created from the URL `https://acme.eu.auth0.com/` keeps the slash in its
name, and its keys are `acme.eu.auth0.com/:aud`; that shape is deployed in
Mozilla's public CloudFormation for their Auth0 tenant, where the principal
is `:oidc-provider/auth.mozilla.auth0.com/` and the keys
`auth.mozilla.auth0.com/:aud` and `auth.mozilla.auth0.com/:amr`.

Deriving the prefix a provider's keys start with from
`trust.NormaliseIssuer`, which drops a trailing slash because the registry
keys issuers without one, would give a prefix that never matches the key
AWS populates: the key would be read as another provider's, and the grant
would put an exact constraint on a claim no token carries and admit
nobody, with no anomaly, a silent under-approximation on a production
shape. The issuer is
still the registry key; the prefix is the provider name as written in the
principal, ASCII case-folded like every key comparison here.

Whether a key that leaves the slash out is of this provider or of another is
not written on any page read.
AWS says the slash is part of the name:

> "The value is not normalized: letter case and any trailing slash are kept exactly as they appear in the provider URL." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html, on iam:RequestIdentityProviderIssuers · read 2026-12-22

That a name keeps its slash does not say that AWS reads a key without it as
another provider's. Read so, the statement was certain of what no page
says: two conditions on that key that no value meets were "Nothing outside
your company", exactly. Case 32 holds that document.

## Sources

- https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html (fetched 2026-09-13, and again 2026-12-22)
- https://github.com/mozilla/security/blob/master/operations/cloudformation-templates/infosec-prod_oidc_federated_roles.yaml (fetched 2026-09-13)
- internal/trust/normalise.go, `NormaliseIssuer`

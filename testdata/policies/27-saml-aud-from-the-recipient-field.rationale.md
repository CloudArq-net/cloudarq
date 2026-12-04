# 27 — SAML:aud is read from the assertion's Recipient field

Hand-written fixture, 2026-11-23.

## Document

`SignInThroughTheCompanyProvider` trusts the SAML provider
`arn:aws:iam::123456789012:saml-provider/AcmeSSO` through
`sts:AssumeRoleWithSAML`, with `SAML:aud` pinned to
`https://signin.aws.amazon.com/saml`.

## Expected

One grant on the SAML provider, whose identities this parser does not
model, so the set is every identity, declared. The condition on
`SAML:aud` is Unknown, with a caveat on `saml:aud` and an
`unmodelled-construct` anomaly naming the key, whose sentence is
`the condition key "SAML:aud" is filled from the SAML assertion: AWS says "The value for this key comes from the SAML Recipient field in the assertion, not the Audience field.", and this parser does not read SAML assertions, so the claim is not constrained`.

Only the sentence is this case's: what the grant admits is the same as
before it.

## Why

The key is not a fact about the request beside the identity, as the
condition keys of an AWS service are: AWS fills it from the assertion the
caller presents, and from the assertion's Recipient field rather than its
Audience.

> "Except for saml:doc, all the values are derived from the SAML assertion." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html · read 2026-11-23

> "saml:aud Works with string operators. An endpoint URL to which SAML assertions are presented. The value for this key comes from the SAML Recipient field in the assertion, not the Audience field." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html · read 2026-11-23

The quotes are the page's text with its markup removed.

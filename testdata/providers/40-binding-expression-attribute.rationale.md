# 40 — a binding on an attribute mapped by an expression

Hand-written fixture, 2026-09-13, bound against provider 19, the AWS
provider with Google's default mapping.

## Document

`principalSet://…/workloadIdentityPools/aws/attribute.aws_role/arn:aws:sts::123456789012:assumed-role/deploy`.

## Expected

Bind returns true and `{arn=(like:"arn:aws:sts::123456789012:assumed-role/*" & like:"arn:aws:sts::123456789012:assumed-role/deploy/*"), aws:principalaccount="123456789012"}`,
exact: the provider's own set met with every session of the role `deploy`, with a
`default-mapping` anomaly on `arn` that says how the value was read and why the default applies.

## Why

Google's default AWS mapping makes `attribute.aws_role` the ternary
"assertion.arn.contains('assumed-role') ? assertion.arn.extract('{account_arn}assumed-role/')
+ 'assumed-role/' + assertion.arn.extract('assumed-role/{role_name}/') :
assertion.arn", so a binding on `attribute.aws_role` is the common
real-world binding for an AWS provider, not an edge. Provider 19 maps
nothing of its own, so the default applies. Google defines `extract`: with
a suffix alone, "The characters before the first occurrence of the suffix";
with a prefix and a suffix, "The characters between the first occurrence
of the prefix and the first subsequent occurrence of the suffix", and an
empty string when either is missing. An ARN holding `assumed-role` maps to
the text before its first `assumed-role/`, then `assumed-role/`, then the
text up to the next slash, so the value
`arn:aws:sts::123456789012:assumed-role/deploy` is given to exactly the
ARNs `arn:aws:sts::123456789012:assumed-role/deploy/` followed by a session
name, which the pattern `like:"…assumed-role/deploy/*"` states. Google's
sentence agrees: the mapping "sets attribute.aws_role to the assumed role
ARN (without the session name) if a role is assumed". A parser that keyed
the member's value on the mapping text would build a Term on a claim no
credential carries, which admits nobody; this one reads the expression
backwards instead, for this expression alone.

## Sources

- https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.locations.workloadIdentityPools.providers (attributeMapping: the default AWS mapping)
- https://docs.cloud.google.com/iam/docs/workload-identity-federation (what the default mapping sets)
- https://docs.cloud.google.com/iam/docs/conditions-attribute-reference (extract)
- https://cloud.google.com/iam/docs/principal-identifiers

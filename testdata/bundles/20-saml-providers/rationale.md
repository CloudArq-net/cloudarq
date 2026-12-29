# 20 — the account's SAML sign-in providers, and the keys they sign with

Three providers and one role trusting each. Okta's metadata holds two keys, as it does while a
certificate is being renewed, and one sign-in address; Entra's holds one key, another
that signs the document itself, and addresses of more than one host, so no `sign_in_host`; `iam:GetSAMLProvider` was refused for Ping. The keys are
SHA-256 digests of invented text.

**Expected.**
- The findings hold `saml_providers`, the three in the bundle's order: each with its `arn`, and Okta's
  and Entra's `entity_id` and `keys`, Okta's `sign_in_host` and Entra's `other_keys`; Ping's `keys_not_read` in the
  collector's words.
- `engineers`, `finance` and `old-staff`: the answer each would have without `saml_providers`: a way in
  through a sign-in provider whose owner the bundle does not say. Keys say which providers are one, never
  whose they are.

The command exits 0 and names the refusal on standard error.

**Why.** A company sets up its one Okta in each of its accounts. AWS gives each its own ARN, and its
name, its entity ID and its address are text that whoever made the provider chose; only the private half
of a key cannot be copied. A reader that holds the findings of several accounts can tell by the keys,
and by where each stands, that two providers are one.

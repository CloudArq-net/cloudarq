# A service account read whole

**What the bundle holds.** The project `acme-prod` under one organisation, every list and policy
`read`, one pool, `github`, whose one provider admits GitHub Actions tokens of the repository owner
`123456`. The service account `deploy` binds `roles/iam.workloadIdentityUser`, whose permissions
the bundle read, to two members of that pool: the subject of one branch of `acme/infra`, and the
repository `acme/web` by its attribute. Neither the project's nor the organisation's policy binds
anything, nothing was refused, and the one limit is Cloud Asset's, which no service account's
answer rests on.

**Why the engine answers so.** Every thing the door rests on was read whole, so its answer is the
two members met with the provider, each an exact set, and the headline names who gets in with no
"not known". The run with `--owner github:acme` shows the declaration moving the subject's grant
into the reader's pipelines: the subject's form leads with the owner's name, and the
repository's member pins only the owner's ID, which the declaration does not name.

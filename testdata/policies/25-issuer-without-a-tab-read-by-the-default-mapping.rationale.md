# 25 — an issuer AWS lists no tab for is read by the Default mapping

Hand-written fixture, 2026-11-23.

## Document

`HCPTerraformWorkspace` trusts the OIDC provider `app.terraform.io`
through `sts:AssumeRoleWithWebIdentity`, with `app.terraform.io:aud`
pinned to `aws.workload.identity` under `StringEquals` and
`app.terraform.io:sub` matched against
`organization:acme:project:Default Project:workspace:prod:run_phase:*`
under `StringLike`.

## Expected

Read with the condition keys the census records, as the command reads
it: one grant on `https://app.terraform.io`, exact, admitting
`aud="aws.workload.identity"` and
`sub=like:"organization:acme:project:Default Project:workspace:prod:run_phase:*"`,
with no claim Unknown. AWS reads the key `sub` from the claim `sub`, and
the key `aud` from the claim `azp`, or from `aud` when the token sets no
`azp`.

## Why

AWS's page of condition keys has a tab for each of the providers it
names and none for HCP Terraform; it says to read every other provider by
its Default tab, whose table maps the key `sub` to the claim `sub` and
the key `aud` to the claim `azp`, with a note for a token that sets no
`azp`.

> "Use this mapping if your IdP is not listed in the tab options." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html (Default tab) · read 2026-11-23

> "If no value is set for azp, the aud condition key maps to the aud claim." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html (Default tab) · read 2026-11-23

HashiCorp's description of the token's claims names no `azp`, and the
claims the grant names are among those it describes:

> "Intended audience for the JWT. For example, aws.workload.identity for AWS. This can be customized." — https://developer.hashicorp.com/terraform/cloud-docs/dynamic-provider-credentials/workload-identity-tokens (`aud`) · read 2026-11-23

> "Fully qualified path to a workspace, followed by the run phase. For example: organization:my-organization-name:project:Default Project:workspace:my-workspace-name:run_phase:apply" — https://developer.hashicorp.com/terraform/cloud-docs/dynamic-provider-credentials/workload-identity-tokens (`sub`) · read 2026-11-23

The quotes are the pages' text with their markup removed. Who the
organization `acme` admits is the classifier's to say, in
testdata/rings case 79.

# 79 — an HCP Terraform workspace, its organization in the subject

HCP Terraform has no tab of its own on AWS's page of condition keys. The grant pins `aud` to
`aws.workload.identity` and matches `sub` against `organization:acme:project:Default
Project:workspace:prod:run_phase:*`.

**Expected.** `HCPTerraformWorkspace` → **outsider**, exact: the organization `acme`, pinned by
name, recyclable.

**Why.** AWS reads an issuer it does not list by its Default mapping, where the key `sub` is the
token's `sub`, and `aud` is the token's `azp`, or its `aud` when no `azp` is set. So both
conditions constrain the token's claims. HashiCorp spells a workspace run's subject with
`organization:`, the organization's name, then `:`; an organization's name holds no `:`, so the
literal text before the `*` closes the owner, and every token the grant admits is a run of the
organization `acme`. A token is minted for a run an organization performs, and an organization is
created or joined by HCP Terraform accounts, so no token reaches the grant without one. The name is
recyclable: HashiCorp says organization names can be changed.

> "Use this mapping if your IdP is not listed in the tab options." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html (Default tab) · read 2026-11-23
> "If no value is set for azp, the aud condition key maps to the aud claim." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html (Default tab) · read 2026-11-23
> "Fully qualified path to a workspace, followed by the run phase. For example: organization:my-organization-name:project:Default Project:workspace:my-workspace-name:run_phase:apply" — https://developer.hashicorp.com/terraform/cloud-docs/dynamic-provider-credentials/workload-identity-tokens (`sub`) · read 2026-11-23
> "Human-readable name of the HCP Terraform organization performing the run. Note that organization names can be changed." — https://developer.hashicorp.com/terraform/cloud-docs/dynamic-provider-credentials/workload-identity-tokens (`terraform_organization_name`) · read 2026-11-23
> "Organization names can include numbers, letters, underscores (_), and hyphens (-)." — https://developer.hashicorp.com/terraform/cloud-docs/users-teams-organizations/organizations · read 2026-11-23
> "After you create an account, you do not belong to any organizations. To begin using HCP Terraform, you can either create an organization or ask an organization owner to send you an invitation email to join their organization." — https://developer.hashicorp.com/terraform/cloud-docs/users-teams-organizations/users · read 2026-11-23

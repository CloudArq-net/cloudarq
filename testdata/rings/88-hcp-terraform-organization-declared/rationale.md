# 88 — an HCP Terraform workspace, its organization declared as `terraform:acme`

Case 79's document, with its one question, *is acme yours?*, answered yes.

**Expected.** `HCPTerraformWorkspace` → **yours**, exact: the organization `acme`, pinned by name,
recyclable, declared.

**Why.** The grant admits only runs of the organization `acme`, as case 79 says. The census
records that the organizations at https://app.terraform.io, the issuer the principal names, are
declared by name under `terraform`: the token names the organization performing the run, an
organization is created or joined by accounts there, and its name is unique there. HCP Europe's
organizations are apart from them, at https://app.eu.terraform.io, so an `acme` there would be
another owner. So `terraform:acme` names the owner the subject pins, the same
namespace, scope and kind, spelled alike, and the grant moves from a named outsider to yours.
The name stays recyclable: HashiCorp says organization names can be changed.

> "Human-readable name of the HCP Terraform organization performing the run. Note that organization names can be changed." — https://developer.hashicorp.com/terraform/cloud-docs/dynamic-provider-credentials/workload-identity-tokens (`terraform_organization_name`) · read 2026-12-15
> "After you create an account, you do not belong to any organizations. To begin using HCP Terraform, you can either create an organization or ask an organization owner to send you an invitation email to join their organization." — https://developer.hashicorp.com/terraform/cloud-docs/users-teams-organizations/users · read 2026-12-15
> "Enter a unique Organization name" — https://developer.hashicorp.com/terraform/cloud-docs/users-teams-organizations/organizations (Create an organization) · read 2026-12-15
> "If your URL includes portal.cloud.eu.hashicorp or app.eu.terraform.io, then you are in an HCP Europe organization." — https://developer.hashicorp.com/terraform/cloud-docs/europe · read 2026-12-16
> "In HCP Europe, your account, organization, projects, and workspaces are separate from your HCP Terraform resources in other regions." — https://developer.hashicorp.com/terraform/cloud-docs/europe · read 2026-12-16
> "Fully qualified path to a workspace, followed by the run phase. For example: organization:my-organization-name:project:Default Project:workspace:my-workspace-name:run_phase:apply" — https://developer.hashicorp.com/terraform/cloud-docs/dynamic-provider-credentials/workload-identity-tokens (`sub`) · read 2026-11-23

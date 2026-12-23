# 89 — an HCP Terraform workspace, its organization declared as `terraform:Acme`

Case 88's trap: the organization declared in another letter case than the one the subject pins.

**Expected.** `HCPTerraformWorkspace` → **outsider**, unknown: the organization `acme`, not
declared. `Acme` may be `acme`'s own name or another organization's, and nothing read says which.

**Why.** Names compare exactly unless the census records a vendor sentence that an issuer's names
are unique regardless of case. HashiCorp's page that creates an organization asks for a unique
name and names the characters it may hold, and says nothing of letter case, so the census leaves
the rule unverified. Comparing exactly never marks `acme` declared, which keeps the grant outward;
and since whether `Acme` and `acme` are one organization is not known, the place is not exact
either.

> "Enter a unique Organization name" — https://developer.hashicorp.com/terraform/cloud-docs/users-teams-organizations/organizations (Create an organization) · read 2026-12-15
> "Organization names can include numbers, letters, underscores (_), and hyphens (-)." — https://developer.hashicorp.com/terraform/cloud-docs/users-teams-organizations/organizations · read 2026-12-15
> "Human-readable name of the HCP Terraform organization performing the run. Note that organization names can be changed." — https://developer.hashicorp.com/terraform/cloud-docs/dynamic-provider-credentials/workload-identity-tokens (`terraform_organization_name`) · read 2026-12-15

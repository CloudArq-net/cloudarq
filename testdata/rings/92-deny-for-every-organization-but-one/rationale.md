# 92 — an Allow of any HCP Terraform workspace beside a Deny of every organization but one

Case 91's shape on HCP Terraform, whose `sub` names the organization first.

**Expected.** `AnyWorkspace` → **platform**, not known: the HCP Terraform owners this policy does not refuse
could get in, and the answer never says that anyone on HCP Terraform can assume the role: that statement alone
allows them. `DenyEveryOtherOrganization` refuses, in no ring.

**Why.** The Allow asks for the audience alone. The Deny refuses every run whose `sub` does not begin with
`organization:acme:`, and its value runs past the organization's name to the colon that ends it, so no run
of another organization gets in.

> "An explicit deny in either of these policies overrides the allow." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html · read 2026-12-24
> "If the policy condition requires that the key is not matched, such as StringNotLike or ArnNotLike, and the right key is not present, the condition is true." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html · read 2026-12-24
> "Fully qualified path to a workspace, followed by the run phase. For example: organization:my-organization-name:project:Default Project:workspace:my-workspace-name:run_phase:apply" — https://developer.hashicorp.com/terraform/cloud-docs/dynamic-provider-credentials/workload-identity-tokens (`sub`) · read 2026-11-23

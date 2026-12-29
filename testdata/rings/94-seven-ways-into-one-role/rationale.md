# 94 — one role with seven ways in

Every other case holds one or two ways in. This role holds seven, of seven kinds, and each is
answered as it is alone: a way that is not known takes nothing from one that is, and a way that is
known says nothing of one that is not.

**Expected.** Four ways name who gets in.
- GitHub Actions → **outsider**, exact: the owner `acme`, on the branch `main` of `acme/app`.
- HCP Terraform → **outsider**, exact: the organization `acme`, in the workspace `prod` of the
  project `web`.
- another AWS account → **outsider**, exact: the role `reader` of 111122223333.
- an Amazon EKS cluster → **outsider**, exact: the service account `orders` in the namespace `shop`.

Three ways do not.
- GitLab.com → **anyone**, unknown.
- Amazon S3 → **cloud services**, unknown: nothing in the statement says for whom S3 acts.
- the SAML provider `Okta` → **SAML sign-ins**, unknown: the provider is named, its people are not.

**Why.** Each way rests on the sentences of the case that holds it alone: 01 for a branch on GitHub,
79 for HCP Terraform, 34 for an AWS account, 25 for EKS, 24 for GitLab.com, 21 for a service with no
source account and 20 for a SAML provider. Among those sentences:

> "Syntax: `repo:ORG-NAME/REPO-NAME:ref:refs/heads/BRANCH-NAME`" — https://docs.github.com/en/actions/reference/security/oidc · read 2026-09-23
> "Fully qualified path to a workspace, followed by the run phase. For example: organization:my-organization-name:project:Default Project:workspace:my-workspace-name:run_phase:apply" — https://developer.hashicorp.com/terraform/cloud-docs/dynamic-provider-credentials/workload-identity-tokens (`sub`) · read 2026-11-23
> "A 12-digit number, such as 012345678901, that uniquely identifies an AWS account." — https://docs.aws.amazon.com/accounts/latest/reference/manage-acct-identifiers.html · read 2026-09-23
> "A service account is a type of non-human account that, in Kubernetes, provides a distinct identity in a Kubernetes cluster." — https://kubernetes.io/docs/concepts/security/service-accounts/ · read 2026-09-23
> "Accepts an array starting with project_path or project_id." — https://docs.gitlab.com/api/projects/ (`ci_id_token_sub_claim_components`) · read 2026-09-23
> "SAML IDPs used in a role trust policy must be in the same account that the role is in." — https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_saml.html · read 2026-09-23

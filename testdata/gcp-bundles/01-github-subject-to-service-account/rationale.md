# A GitHub repository's branch opened to a service account

**What the bundle shows.** One workload identity pool, `github`, with one OIDC provider for GitHub
Actions whose condition pins the repository owner's ID. The service account `deploy` has an allow
policy granting `roles/iam.workloadIdentityUser` to one principal of the pool: the subject
`repo:acme/infra:ref:refs/heads/main`. The role is read, and its permissions include
`iam.serviceAccounts.getAccessToken`. Every list and policy is `read`, Cloud Asset answered with no
result, and nothing was refused.

**Why.** Google documents the single identity of a pool as
`principal://iam.googleapis.com/projects/PROJECT_NUMBER/locations/global/workloadIdentityPools/POOL_ID/subject/SUBJECT_ATTRIBUTE_VALUE`
[https://docs.cloud.google.com/iam/docs/principal-identifiers], and the impersonation role as "Impersonate service accounts from federated workloads" with
`iam.serviceAccounts.getAccessToken` among its permissions [https://docs.cloud.google.com/iam/docs/roles-permissions/iam]. The bundle keeps the member
byte for byte, since it is what the engine reads, and the provider byte for byte but for whitespace
and its display name, so that the engine reads the condition Google holds. The display name is free
text, "A display name for the provider"
[https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.locations.workloadIdentityPools.providers],
which the engine never reads, and is written `(removed)` in its place. The role is read because a
binding's role is judged by its permissions, never by its name.

Every case reads the same project, `acme-prod`, number `123456789012`, under the organisation
`organizations/111111111111`. The project's and the organisation's allow policies each hold one person,
written `user:(removed)` and `group:(removed)` and counted in `people`, policy by policy, never in
`limits`: they leave the read whole, since every member is still where Google wrote it.

Cloud Asset answered, so `limits` holds the line saying what its search cannot reach: Google says
"Not all asset types are searchable" [https://docs.cloud.google.com/asset-inventory/docs/searching-iam-policies],
so a pool's principal bound directly on a resource may be missing, the read is partial, and the
collector exits 3. The line says too what the query `policy:workloadIdentityPools` was observed to
find: a pool's `principal://` and `principalSet://` members alike, and one whose subject holds a
percent escape. And it names what the query does not look for: Google returns only the bindings
that match a query [https://docs.cloud.google.com/asset-inventory/docs/reference/rest/v1/TopLevel/searchAllIamPolicies],
and a binding to `allUsers`, `allAuthenticatedUsers`, `principalSet://goog/public:all` or a Kubernetes
service account written `serviceAccount:PROJECT_ID.svc.id.goog[NAMESPACE/KSA_NAME]` holds no word
`workloadIdentityPools`, so anyone, or such an account, bound directly on a resource may hold a role
the bundle does not show.

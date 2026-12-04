# An AWS provider under Google's default mapping

**What the bundle shows.** A pool `aws` with one AWS provider for account `210987654321`, written with
no `attributeMapping` at all, and the deploy service account's policy granting
`roles/iam.workloadIdentityUser` to the principal set of `attribute.aws_role` equal to
`arn:aws:sts::210987654321:assumed-role/deploy`.

**Why.** "For AWS providers, if no attribute mapping is defined, the following default mapping
applies", which sets `google.subject` to `assertion.arn` and `attribute.aws_role` to the assumed
role's ARN without its session name [https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.locations.workloadIdentityPools.providers]. A mapping Google did not write is left absent, never
written as empty, so the engine reads the provider as Google holds it and can apply that default
itself [https://docs.cloud.google.com/iam/docs/workload-identity-federation-with-other-clouds].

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

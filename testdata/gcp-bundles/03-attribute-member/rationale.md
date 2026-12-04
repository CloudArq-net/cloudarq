# An attribute of the pool's identities opened to a service account

**What the bundle shows.** The deploy service account's policy grants
`roles/iam.workloadIdentityUser` to
`principalSet://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/github/attribute.repository/acme/infra`,
and the provider maps `attribute.repository` from `assertion.repository`.

**Why.** Google documents `principalSet://…/attribute.ATTRIBUTE_NAME/ATTRIBUTE_VALUE` as "All
identities in a workload identity pool with a certain attribute" [https://docs.cloud.google.com/iam/docs/principal-identifiers]. Which tokens carry that
attribute is decided by the provider's `attributeMapping`, which the bundle keeps as Google wrote it,
so the engine can follow the attribute back to the claim it is mapped from.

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

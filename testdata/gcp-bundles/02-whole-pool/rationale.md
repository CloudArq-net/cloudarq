# Every identity of a pool opened to a service account

**What the bundle shows.** The same pool and provider as case 01, but the deploy service account's
policy grants `roles/iam.workloadIdentityUser` to
`principalSet://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/github/*`.

**Why.** Google documents `principalSet://…/workloadIdentityPools/POOL_ID/*` as "All identities in a
workload identity pool" [https://docs.cloud.google.com/iam/docs/principal-identifiers]. Such a member admits whatever every provider of the pool admits, so
the bundle carries every provider of the pool, every page of them, soft-deleted ones included: the
list was asked with `showDeleted=true` [https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.locations.workloadIdentityPools.providers/list], and its status is `read`.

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

# A soft-deleted provider beside an active one

**What the bundle shows.** The `github` pool holds two providers: `actions`, `ACTIVE`, and
`old-actions`, `DELETED`, with its `expireTime`, no condition at all, and a mapping of the subject
alone. The deploy service account is opened to the whole pool.

**Why.** "Soft-deleted providers are permanently deleted after approximately 30 days. You can
restore a soft-deleted provider using providers.undelete" [https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.locations.workloadIdentityPools.providers], and the list shows deleted
providers only when asked: "If `showDeleted` is set to `true`, then deleted providers are also
listed" [https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.locations.workloadIdentityPools.providers/list]. The collector always asks, so a provider one call can bring back, which then
admits every GitHub token under a whole-pool binding, is in the bundle with its state, never silently
absent.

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

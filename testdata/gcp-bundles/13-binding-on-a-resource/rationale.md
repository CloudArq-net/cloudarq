# A pool's principal bound on a bucket

**What the bundle shows.** No service account is opened to the pool, but Cloud Asset's search found
one policy set on the bucket `//storage.googleapis.com/acme-artifacts`, granting
`roles/storage.objectViewer` to the pool's `attribute.repository` set and to one person. The result
keeps where the policy is set, its resource, asset type, project and organisation, and its policy as
every policy is kept: the person written `user:(removed)` and counted in `people` by the result's
place, `assets.items[0]`. The role is read with its permissions.

**Why.** Google recommends granting a pool's principals access "directly to a Google Cloud resource"
[https://docs.cloud.google.com/iam/docs/workload-identity-federation], and such a binding sits on the resource itself, where no service account's, project's or
folder's policy shows it. Cloud Asset's search lists them: its query `policy:workloadIdentityPools`
is compared with each binding's principals, and its results "only contain the bindings that match
your query" [https://docs.cloud.google.com/asset-inventory/docs/reference/rest/v1/TopLevel/searchAllIamPolicies]. Every principal of a workload identity pool holds the word
`workloadIdentityPools` in its identifier [https://docs.cloud.google.com/iam/docs/principal-identifiers].

Every case reads the same project, `acme-prod`, number `123456789012`, under the organisation
`organizations/111111111111`. The project's and the organisation's allow policies each hold one person,
written `user:(removed)` and `group:(removed)` and counted in `people`, policy by policy, never in
`limits`: they leave the read whole, since every member is still where Google wrote it.

`cloudarq admits --bundle` answers one door here, the bucket: the bundle holds no service account,
and neither the project's policy nor the organisation's binds a pool's principal or anyone, while
the bucket's binds the pool's `attribute.repository` set. That member is met with the `github`
provider and placed with a named outsider, and the bucket's door is never read whole, since the
search's results hold only the bindings that matched the query.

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

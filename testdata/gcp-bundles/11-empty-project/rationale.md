# A project with nothing to open

**What the bundle shows.** The project has no parent, so its ancestors are `read` and empty. Its
allow policy is `{}`: Google answered an etag alone, which is not kept. There are no pools and no
service accounts, no role is bound to a pool's principal, and Cloud Asset answered with no result.
Every status is `read`, and nothing was refused: a project with nothing in it.

**Why.** Google's JSON leaves out a list with no items, so a page holding neither items nor a
`nextPageToken` is an empty list read whole: "If the end of the collection has been reached, the
next_page_token field must be empty" [https://google.aip.dev/158]. An empty list is written `[]` with its status
`read`, never confused with one not read, which would be `refused`. A policy with no bindings is
written `{}`, never `null`, which is a policy not read.
Asking for the project's pools with `showDeleted=true` lists every pool, "If `showDeleted` is set to
`true`, then deleted pools are also listed"
[https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.locations.workloadIdentityPools/list],
so an empty answer is no pool at all, not even one soft-deleted and restorable.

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

# Every page of every list

**What the bundle shows.** The pools came on two pages, the second holding the disabled `aws` pool,
written with `"disabled": true`. The `github` pool's providers came on three pages, the second holding
no provider and naming a third. The service accounts came on two pages. Every list is `read`, with
every item of every page, sorted by name or unique ID. The deploy service account is opened to the
whole `github` pool; the `reports` account's policy has no bindings.

**Why.** "The API may return fewer results than the number requested (including zero results), even
if not at the end of the collection", and only an empty `next_page_token` ends one [https://google.aip.dev/158]. So a
page with no items that names a next page is followed, by its `pageToken` alone, on the host the
first page was asked of. A whole-pool binding admits what every provider of the pool admits, so a
provider on a later page left unread would narrow the answer; the pool's `disabled`, which stops
even tokens already issued [https://docs.cloud.google.com/iam/docs/workload-identity-federation], is kept as Google wrote it.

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

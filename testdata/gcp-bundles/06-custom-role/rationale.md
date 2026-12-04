# A custom role that carries the permission to mint a token

**What the bundle shows.** The deploy service account's policy grants
`projects/acme-prod/roles/tokenMinter`, a custom role, to the pool's `attribute.repository` set, and
the role is read with its one permission, `iam.serviceAccounts.getAccessToken`.

**Why.** Who can act as a service account depends on the permissions a binding grants, not on the
role's name: `roles/iam.workloadIdentityUser` and `roles/iam.serviceAccountTokenCreator` both carry
`iam.serviceAccounts.getAccessToken` [https://docs.cloud.google.com/iam/docs/roles-permissions/iam], and so can a custom role. The collector reads the
permissions of every role bound to a member that can be a pool's principal, a project's custom role
at `projects/<project>/roles/<role>`, so that a binding through a role with an unfamiliar name is not
read as harmless.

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

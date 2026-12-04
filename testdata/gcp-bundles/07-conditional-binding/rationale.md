# A binding with a condition, read at version 3

**What the bundle shows.** The deploy service account's policy is at `version` 3, and its one binding
grants `roles/iam.workloadIdentityUser` to the whole pool under the condition
`request.time < timestamp('2027-01-01T00:00:00Z')`. The condition's title and description, which
Google answered, are not in the bundle; its expression is, as Google wrote it.

**Why.** "Requests for policies with any conditional role bindings must specify version 3" [https://docs.cloud.google.com/iam/docs/reference/rest/v1/GetPolicyOptions];
asked otherwise, "IAM appends the string _withcond_ to the role name … The condition itself is not
present" [https://docs.cloud.google.com/iam/docs/allow-policies]. So every policy is asked for at version 3. The engine reads a condition's
expression and nothing else of it; a title and a description are free text, which can name people,
and are left out.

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

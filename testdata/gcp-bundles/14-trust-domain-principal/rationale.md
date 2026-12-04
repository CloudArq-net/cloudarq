# A trust domain's principal kept, and members that name no one but are not

**What the bundle shows.** The project's policy grants `roles/storage.objectViewer` to a trust
domain's principal,
`principal://example.global.org-111111111111.system.id.goog/resources/aiplatform/projects/123456789012/locations/us-central1/reasoningEngines/release`,
kept byte for byte, beside two members written `(removed)` whole: the set of every principal of
that trust domain, `principalSet://example.global.org-111111111111.system.id.goog/*`, and the same
principal with its scheme spelt `Principal://`. Its `roles/owner` binding holds a Google account,
written `user:(removed)`, and the convenience member `projectOwner:acme-prod`, written `(removed)`.
`people` counts the four members of the project's policy written so. No role is read, since none
of these members is a workload identity pool's.

**Why.** Google writes a trust domain's principal as
`principal://TRUST_DOMAIN/resources/SERVICE/RESOURCE_PATH`
[https://docs.cloud.google.com/iam/docs/principal-identifiers]: a workload, not a person, so it is
kept, as a service account is. It is kept only in the spelling Google's example bears out, its
scheme exact, its trust domain ending `.system.id.goog`, and its path free of addresses and
escapes; any other spelling may be a form nobody has documented, and is written `(removed)`. The
trust domain's set and `projectOwner:` name no person either, but the case table cites no grammar
for them, and a member is kept only in a grammar it cites; removing too much is the safer error.
`testdata/callers/gcp-cases.json` holds each form and its near misses.

The organisation's allow policy holds one person, written `group:(removed)` and counted in `people`.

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

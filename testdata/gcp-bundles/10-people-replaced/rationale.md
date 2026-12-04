# People in the project's policy, and a pool's subject that is an address

**What the bundle shows.** The project's policy holds, in its order:

- `user:` and `deleted:user:` members, written `user:(removed)` and `deleted:user:(removed)`;
- a `group:` member, written `group:(removed)`;
- a workforce identity pool's group, written `principalSet://iam.googleapis.com/locations/global/workforcePools/(removed)`;
- `domain:acme.example`, `serviceAccount:ci@other-project.iam.gserviceaccount.com` and
  `allAuthenticatedUsers`, kept;
- a workload identity pool's subject that is an address,
  `principal://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/saml/subject/alex@example.com`,
  kept byte for byte, beside `user:alex@example.com`, written `user:(removed)`.

The audit config, whose `exemptedMembers` named a person, is not in the bundle, nor is the policy's
`etag`. `people` counts the five members written `(removed)`. Two roles are read, each for a
member the engine weighs by its role's permissions: `roles/iam.workloadIdentityUser`, bound to the
pool's subject, and `roles/viewer`, bound to `allAuthenticatedUsers` among others. `roles/owner`,
bound to people alone, is not asked for.

**Why.** An allow policy carries people's addresses wherever it names a Google account, a group or a
workforce identity pool's principal [https://docs.cloud.google.com/iam/docs/principal-identifiers], and an audit config's `exemptedMembers` are people too
[https://docs.cloud.google.com/iam/docs/reference/rest/v1/Policy]. Each such member keeps its kind and loses its value, in its place, so every member's
position stays true. A service account and a domain are kept: they name a workload and an
organisation, and one outside the project is what an answer about who can act as a service account
must say. A workload identity pool's principal is the engine's input and is kept whatever its value,
since a value written `(removed)` would be read as admitting fewer identities than the member does.
`testdata/callers/gcp-cases.json` holds every class.

The organisation's policy holds one person, written `group:(removed)` and counted in `people`.

`cloudarq admits --bundle` answers one door here, the project: the bundle holds no service account,
and the project's own policy binds `allAuthenticatedUsers` and a pool's principal, which the
organisation's does not. `allAuthenticatedUsers` is placed with anyone and said to hold its role
outside workload identity federation, since Google says it "Does not include identities that come
from external identity providers (IdPs) through identity federation"
[https://docs.cloud.google.com/iam/docs/reference/rest/v1/Policy]; the subject of the pool `saml`,
which the bundle does not hold, is read as admitting everything, so who else can hold a role on the
project is not known; the members that can stand for a service account, the domain, the groups and
the service account, are named there too, since who can act as such an account is not followed.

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

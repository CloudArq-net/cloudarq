# The folder above the project refused

**What the bundle shows.** The project's parent is `folders/222222222222`. Resource Manager refused
both `folders.get` and the folder's `getIamPolicy` with `PERMISSION_DENIED`, naming the permissions
`resourcemanager.folders.get` and `resourcemanager.folders.getIamPolicy`. The ancestors are
`partial`: the folder is listed with no parent, its policy `refused` and `null`, and nothing above it
is known. Both refusals are in `refused`, with Google's status, reason, service and permission and
never its message.

**Why.** An allow policy set on a folder or an organisation applies to everything under it: the
effective policy "is the union of … The allow policy set on the resource … The allow policies set on
all of resource's ancestry resource levels in the hierarchy" [https://docs.cloud.google.com/iam/docs/allow-policies]. A binding on the folder, or
on the organisation the collector could not reach, can open the deploy service account as surely as
its own policy, so the bundle says those policies were not read rather than leaving them out. Google
answers a resource the caller may not read with `PERMISSION_DENIED` "regardless of whether or not it
exists" [https://google.aip.dev/193], so a refusal says nothing of what the folder holds. The read is partial, and the
collector exits 3.

The project's own policy holds one person, written `user:(removed)` and counted in `people`.

`cloudarq admits --bundle` answers two doors here. The deploy service account's own binding lets the
pool's `attribute.repository` set act as it, and who else can is not known, since the folder's policy
and what stands above the folder were not read. The folder is a door of its own: its allow policy,
which Google refused, may bind a pool's principal or anyone to any role on the folder and everything
in it, so who can hold a role there is not known, and its door says so rather than being left out.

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

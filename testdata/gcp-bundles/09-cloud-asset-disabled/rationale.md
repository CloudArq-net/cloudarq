# Cloud Asset's API not enabled

**What the bundle shows.** Everything of case 03, but Cloud Asset's `searchAllIamPolicies` answered
403 with the reason `SERVICE_DISABLED` for the service `cloudasset.googleapis.com`. The assets are
`refused`, the refusal keeps that reason and never Google's message, which names a project number,
and a line in `limits` says that the policies set on the project's resources themselves are not all
in the bundle.

**Why.** Only Cloud Asset's search lists the bindings set on a project's resources, a bucket or a
secret, and it answers only where its API is enabled: "Enable the Cloud Asset Inventory API in the
project you're running Cloud Asset Inventory commands from" [https://docs.cloud.google.com/asset-inventory/docs/searching-iam-policies]. The collector
names the project as the search's quota project, `X-Goog-User-Project`, "A caller-specified
project for quota and billing purposes" [https://docs.cloud.google.com/apis/docs/system-parameters],
so the search is run from the project it reads, and Google refuses it there with `SERVICE_DISABLED`;
asked without one, the same search was answered with no result, and the bundle would have said
`read` with nothing found. A read-only collector cannot enable the API, so this is the expected
case for most projects, and the bundle says what it lacks: a workload identity pool's principal,
or anyone, bound directly on a resource may hold a role the bundle does not show. The service accounts' and
the hierarchy's policies are read without Cloud Asset, so the search's refusal leaves no door the
engine answers for partial; each is still not read whole, since the organisation's policy binds a
group, which can stand for a service account whose own callers the engine does not follow. The
read as a whole is partial, and the collector exits 3.

Every case reads the same project, `acme-prod`, number `123456789012`, under the organisation
`organizations/111111111111`. The project's and the organisation's allow policies each hold one person,
written `user:(removed)` and `group:(removed)` and counted in `people`, policy by policy, never in
`limits`: they leave the read whole, since every member is still where Google wrote it.

# A provider named by the project's ID

**What the bundle holds.** The door read whole, with one change: the pool and its provider are named
by the project's ID, `projects/acme-prod/locations/global/workloadIdentityPools/github` and
`…/providers/actions`, as a request body or a hand-written bundle may name them, while Resource
Manager answered for the project, `read`, with its ID `acme-prod` and its number `123456789012`.
The provider lists no `allowedAudiences`, and the account's two members name the pool by the
number, as Google tells a binding to.

**Why the engine answers so.** Google names a provider by its project's number: with no allowed
audience, "the OIDC token audience must be equal to the full canonical resource name of the
WorkloadIdentityPoolProvider, with or without the HTTPS prefix", and its examples spell it
`projects/<project-number>/…`
[https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.locations.workloadIdentityPools.providers];
and "use your project number, not your project ID"
[https://docs.cloud.google.com/iam/docs/workload-identity-federation]. The bundle's project says
which number the ID `acme-prod` is, so the engine places the provider as
`projects/123456789012/…/providers/actions`, says so in a note on each grant, derives its two
audiences from that name, citing the provider's name and the project's number where the bundle
writes them, and reads both members as naming its pool. Each grant is exact, as in
the door read whole; read alone, the same provider would leave `aud` unconstrained and each
member's pool in doubt.

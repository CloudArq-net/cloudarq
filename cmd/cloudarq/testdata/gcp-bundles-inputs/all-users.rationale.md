# allUsers on a service account

**What the bundle holds.** The service account binds `roles/iam.workloadIdentityUser`, read, to
three members: `allUsers`, the service account `ci` of another project, and the domain
`example.com`.

**Why the engine answers so.** `allUsers` names anyone, and is placed with anyone, never exactly:
whether every such identity can act as the account through workload identity federation is not
read. The service account and the domain are no workload identity pool's principals, so they are
counted outside federation, by kind, each named by its value, since neither names a person; the
rings place neither.

# A role whose permissions were not read

**What the bundle holds.** The service account binds `roles/iam.serviceAccountTokenCreator` to the
repository `acme/infra` of the `github` pool. The collector asked for that role's permissions and
Google refused, `403 PERMISSION_DENIED` for `iam.roles.get`, so the bundle's roles are `refused`
and hold none.

**Why the engine answers so.** A binding opens a service account by its role's permissions, never
by the role's name, and these were not read. The engine reads the binding as opening the account,
so the grant is there with a note naming the role and saying it is read so, its set an upper bound.
The role may let the member in or not, so where the grant lands is not certain: it is placed with a
named outsider as unknown, and the ring and the headline say the outsider could act as the account.
Since the door rests on that role, the headline says who else can is not known, quoting Google's
refusal.

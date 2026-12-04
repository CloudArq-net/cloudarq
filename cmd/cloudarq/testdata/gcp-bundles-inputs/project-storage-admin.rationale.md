# A pool's repository holding a role on the project

**What the bundle holds.** The `door-read-whole` bundle, with the project's policy binding
`roles/storage.admin` to the repository `acme/web` of the `github` pool, beside one person written
`user:(removed)` with `roles/owner`. The bundle read `roles/storage.admin`'s permissions, a list
cut short for this bundle that holds no permission letting a member act as a service account.

**Why the engine answers so.** A pool's principal bound on the project holds its role there with
no service account between, as Google recommends, naming impersonation the alternative, so the
project is a door of its own, whatever the role. Its words say the role holds on everything in the project, since
Google says a role granted on a container gives "access to both the container resource and the
resources in that container". The service account `deploy` does not take the binding: its door
opens by permissions, and none of `roles/storage.admin`'s acts as an account. The project's door
rests on the project's policy and the organisation's, both read, and on the pool, read whole, so
removing the member is proven: it lets in its owners alone, the owner `github:@123456` and the
repository, no member left lets them in, and of the bundle's doors only the project's takes the
member, which the fix says. The person is counted
outside workload identity federation, never named. `deploy`'s two members both let
`github:@123456` in, so removing either is refused, naming the other.

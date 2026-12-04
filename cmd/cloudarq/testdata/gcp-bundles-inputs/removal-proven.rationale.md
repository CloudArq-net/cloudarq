# A service account read whole whose member's removal is proven

**What the bundle holds.** The `door-read-whole` bundle, with the service account `deploy`
binding `roles/iam.workloadIdentityUser` to one member, the repository `acme/web` of the `github`
pool, whose one provider pins the repository owner's ID `123456`. Nothing above binds a pool's
principal.

**Why the engine answers so.** Every policy the account's door rests on, its own, the project's
and the organisation's, and the pool's one provider were read whole, so the engine answers the
door again without the member: no member is left, so nothing lets `github:@123456` and the
repository in, and every grant left, of which there is none, lands where it did. The removal is
proven, naming the member, its binding's role and the account's own policy, and the headline after
it is that nothing outside your company can act as the account through workload identity
federation.

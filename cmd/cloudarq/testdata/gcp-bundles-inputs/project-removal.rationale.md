# A project's binding that lets a repository act as every service account

**What the bundle holds.** The `door-read-whole` bundle with two service accounts, `deploy` and
`reports`, neither binding anything, and the project's policy binding
`roles/iam.workloadIdentityUser` to the repository `acme/infra` of the `github` pool.

**Why the engine answers so.** A role granted on the project holds on everything in it, so the
member is a part of both accounts' doors, whose role opens them, and of the project's own door. Each
is read whole, so removing the member from the project's binding is proven on each, and its
sentence says that the policy applies to everything in the project and that the same change
touches three doors of this bundle.

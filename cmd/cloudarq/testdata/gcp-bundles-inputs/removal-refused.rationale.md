# One member bound twice on a service account

**What the bundle holds.** The `door-read-whole` bundle, with the service account `deploy` binding
the repository `acme/web` of the `github` pool twice, once to `roles/iam.workloadIdentityUser` and
once to `roles/iam.serviceAccountTokenCreator`, whose permissions the bundle read.

**Why the engine answers so.** The door is read whole, but removing the member from either binding
leaves the other, which still lets `github:@123456` and the repository in by name, so neither
removal is proven, and each fix names the grant that still lets them in.

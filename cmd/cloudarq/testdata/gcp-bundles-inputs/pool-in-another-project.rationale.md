# A pool of another project

**What the bundle holds.** The service account binds `roles/iam.workloadIdentityUser` to every
identity of the pool `shared` of project `999999999999`, which is not the project read. Its own
pool, `github`, is read whole.

**Why the engine answers so.** Google lets a pool of one project be bound on a service account of
another, and a collection of one project does not read another's pools. The member's pool's
providers were not read, so who it admits is not stated, and the grant admits everything, with the
reason, as the Terraform reader reads a member of a pool it holds no provider of. It is placed with
anyone, the headline says the pool's providers were not read, and the pool's state, which is not
read either, is named among the bounds: a disabled or deleted pool exchanges no token, and the
engine reads no narrowing from a state.

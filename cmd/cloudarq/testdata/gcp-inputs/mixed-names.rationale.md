# one provider named, one not

Hand-written input, 2026-10-09, for `cloudarq admits --dialect gcp`.

## Document

A bare list of two GitHub Actions providers. The first carries the name the API returns, in the
pool `projects/123456789012/locations/global/workloadIdentityPools/github`. The second carries no
`name`, as a request body to `providers.create` does not, and pins the repository owner `acme`.

## Expected

Both providers answered, one grant each: the first pinned to the branch `main` of `acme/infra`, the
second to the owner `acme`, both placed with `github:acme` as a named outsider. The answer names no
pool: `pool.name` is empty, and its sentence says the providers do not all name a workload identity
pool, so whether they are of one pool, and which, is not known.

## Why

The engine never guesses a provider's pool. The second provider may be of the first one's pool or
of any other, and the document does not say which, so the answer neither puts it in the first's
pool nor refuses a document that may be one pool's providers. Who can obtain a federated token
through these two providers is the union of their grants whichever pool each is of, so the rings
stand; only the sentence about the pool is weaker.

## Sources

- https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.locations.workloadIdentityPools.providers

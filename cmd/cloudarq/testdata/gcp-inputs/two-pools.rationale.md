# two pools, refused

Hand-written input, 2026-10-09, for `cloudarq admits --dialect gcp`.

## Document

The page `providers.list` returns, `{"workloadIdentityPoolProviders": [...]}`, with no
`nextPageToken`, holding two providers whose names put them in two pools of one project:
`workloadIdentityPools/github` and `workloadIdentityPools/gitlab`. No list method returns this: its
parent is one pool. It is what a reader gets by joining the lists of two pools.

## Expected

Refused, exit code 1, in words naming both pools and saying that the engine answers the providers
of one pool at a time. No grant, no ring and no pool are written.

## Why

A principal of a pool, `principal://…/workloadIdentityPools/POOL_ID/subject/…` or
`principalSet://…/workloadIdentityPools/POOL_ID/*`, is admitted through the providers of that pool
alone, so the union of two pools' providers is the set of no door: answered as one, a principal
set naming either whole pool would read as admitting what the other pool's providers admit. The
refusal says which pools the document holds so that each can be handed over on its own.

## Sources

- https://docs.cloud.google.com/iam/docs/principal-identifiers
- https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.locations.workloadIdentityPools.providers/list

# 07 · An application whose credentials Graph refused, answered

**The bundle.** `testdata/azure-bundles/07-application-refused/bundle.json`: `deploy` read whole,
`billing`'s credentials refused with `Authorization_RequestDenied`.

**What the answer adds.** `deploy` is answered as its credential alone is: `github:acme`, a named
outsider. `billing` holds no credential the bundle could read, and is never answered as a door
nobody gets in through: its headline says who can sign in is not known, that its credentials were
not read, and why, in the refusal the bundle names it in, call, code and message. Its rings are
written as any door not read whole writes them: anyone at all is unknown, since a credential not
read could let anyone in, and no ring holds a grant. A door read whole that holds no credential
writes no rings, so the two are never alike in their rings. Graph's refusal is an answer about the
door, not a document the engine could not read, so the command exits 0 and says the refusal on
standard error.

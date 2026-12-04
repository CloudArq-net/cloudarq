# A role renamed _withcond_

**What the bundle holds.** The service account's policy was answered at version 1 and binds two
roles: `roles/iam.workloadIdentityUser` to one subject of the `github` pool, and
`roles/iam.workloadIdentityUser_withcond_2b17cc25d2cd9e2c54d8` to the whole pool. Asked for the
second role, Google answered `404 NOT_FOUND`, so the roles are `partial`.

**Why the engine answers so.** Google writes `_withcond_` and a hash after a role's name for a
binding whose condition a version 1 read leaves out: "The condition itself is not present". The
engine reads such a binding as opening the account unconditionally, its set an upper bound, with two
notes, each said once: the parser's, that the condition is not read and the grant is read as if the
binding applied unconditionally, pointing at the role in the policy; and the door's, that the role's
permissions were not read, so it is read as letting the member act as the account. The condition
may hold for no request, so the second grant is placed with a named outsider as unknown. The first
binding's grant is exact and placed as certain, so the ring of named outsiders says the outsider can
act as the account, and the headline says who else can is not known, naming the role.

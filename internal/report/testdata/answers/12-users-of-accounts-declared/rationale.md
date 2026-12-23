# 12 — users of three accounts, two declared

One statement trusts an IAM user in each of three accounts; `aws:111122223333` and
`aws:999988887777` are declared.

**Expected.** The grants of the two accounts declared → **yours**, exact; the grant of
`aws:444455556666` → **a named outsider**, exact. The ring of yours names both accounts declared,
and the headline is "A named outsider can assume this role."

**Why.** A user is followed no further: no trust policy lets anyone become an IAM user, so the
owner the user's account is declared as places it. A grant to an account's root, or to a role, is
different: whoever can act as the account's principals, or can assume the role, may be someone
outside, and the engine reads neither, so such a grant to an account of the reader's is not known.
This case keeps an account of the reader's in the ring of yours, so that, read with the
third account recognised as the one a scan read, the ring counts three owners declared or
recognised, which the recognition property must see in the corpus.

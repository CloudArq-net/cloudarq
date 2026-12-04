# 06 — no subject constraint, answered

**The document.** `testdata/credentials/06-no-subject-constraint.json`. Its own rationale says why the
parser reads `sub` as not evaluated: a Graph v1.0 read and a stable Resource Manager read drop the
expression.

**What the answer adds.** GitHub is shared by every owner, and nothing read pins one, so the grant lands
at anyone on GitHub, unknown, "one of its conditions was not read". The fix names the change in words,
a constraint on `sub` naming an owner of the reader's, and proves nothing.

The witness carries `iss` and `aud` and leaves `sub` out, and its caption says `sub` was not evaluated:
it is never called unconstrained.

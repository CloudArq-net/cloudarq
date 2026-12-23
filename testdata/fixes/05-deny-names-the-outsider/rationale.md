# 05 — a Deny names the outsider

`Accounts` allows the partner `111122223333` and the declared `444455556666`; `NotThePartner`
denies the partner. `aws:444455556666` is declared as yours.

**Expected.** Grant 1, the partner's, is refused whole by grant 3, `NotThePartner`: it is placed
with nobody, is in no ring, offers no way in and has no fix. The declared account's population
keeps its proven fix, which removes `444455556666` from statement 1's list; statement 2 is never
edited, and the edit leaves it byte for byte. The Deny's grant is refused and in no ring, and has
no fix. The policy opens on "Not ruled out: anyone, through aws:444455556666.": the declared
account is trusted through its principals, and who can act as them is not read.

**Why.** "An explicit deny in either of these policies overrides the allow."
(https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html).
`NotThePartner` names the partner's account with no condition, and every request grant 1 admits
is one it refuses, so nobody gets in through grant 1, and there is no way in to shut. A principal
is removed only from an Allow: removing one from a Deny lets more in.

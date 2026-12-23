# 16 — a role trusting a role anyone on GitHub can assume, and one trusting the account's root

A bundle `cloudarq-collect` writes from an account in no AWS Organization: `organization` is
`{"status": "not-a-member"}`, as in case 06. Three roles at `/`, none declared:

| Role | Trusts |
|---|---|
| `ci` | the account's own GitHub provider, `token.actions.githubusercontent.com`, with `aud` `sts.amazonaws.com` and `sub` like `repo:*` |
| `admin` | `arn:aws:iam::111122223333:role/ci`, a role of the account read that this bundle lists |
| `ops` | `arn:aws:iam::111122223333:root`, the account read |

**Expected.**
- `ci` reads *"Anyone on GitHub can assume this role."*: its one grant is placed with anyone on
  GitHub, exactly, on basis `unpinned`.
- `admin` reads *"Not ruled out: anyone, through role ci."* Its grant names a role of the account
  the scan read, which the classifier, reading one grant, would place as yours. The engine follows
  it through the roles the bundle lists: `ci` lets in anyone on GitHub, so whoever holds a session
  of `ci` may assume `admin`. The grant is placed with anyone, not known, on basis
  `callers-not-followed`, keeping its owner, `aws:111122223333`, recognised as the account the scan
  read; the ring's sentence is *"Anyone could assume this role: it trusts role ci, which anyone on
  GitHub can assume."*
- `ops` reads *"Not ruled out: anyone, through aws:111122223333."*, as `break-glass` does in cases
  04 and 06: its grant lets in every principal of the account whose own policies allow it, and the
  engine reads neither those policies nor who can act as each principal, `ci` among them. It is
  placed with anyone, not known, on basis `callers-not-followed`; the ring's sentence is *"Anyone
  could assume this role: it trusts the principals of aws:111122223333, recognised: the account
  this scan read; who can act as them is not followed."*
- Every answer re-marked with the owners it was kept with, or with others, keeps each grant where
  the scan placed it and the headline the scan wrote. A re-mark carries no other role's trust, so
  `admin`'s ring then says that who can assume role `ci` is not followed, where the scan says who
  can; it never says "Nothing outside your company".
- The command exits 0 and says nothing on standard error.

**Why.** Before the engine followed a grant to a role of the account read, `admin` and `ops` both
read *"Nothing outside your company can assume this role."*, exactly, beside `ci` reading *"Anyone
on GitHub can assume this role."* in the same answer: a door said closed on what was not read. A
trust that names a role lets in whoever can become that role, so the role's own trust is read
before the door is placed; where the engine cannot read who can act as a principal, as of the
account's root, the door is not known, never nothing outside.

The account is AWS's own example account; the role IDs and the dates are placeholders.

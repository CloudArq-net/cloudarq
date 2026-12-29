# A run, from policies to score

`run/policies` is a small corpus written here, one role trust policy a file. `run/calls.json` is
what `cloudarq oracle write` makes of it, `run/replies.jsonl` is one reply a call, and `run/score.txt`
is what `cloudarq oracle score` makes of the two.

**The replies are not AWS's.** Each is one of the three in `replies/`, written by hand, chosen so
that every count of the score has a policy in it. They say nothing about whether AWS agrees with the
engine on these policies. `replies.jsonl` is put together by the test that reads it, from the table
in that test, because a reply names its call by a digest of the call.

| Policy | Unsafe question | Over-report question | Counted |
|---|---|---|---|
| `01-provider` | PASS | PASS | compared, the same |
| `02-account` | PASS | FAIL | safe over-report |
| `03-service` | FAIL | no reply | unsafe: a missing second reply does not hide it |
| `04-role` | PASS | refused | not compared |
| `05-provider-less-a-repository` | no reply | PASS | not compared |
| `06-nobody` | PASS | PASS | compared, the same |
| `07-organization` | not asked | not asked | not compared: AWS says that the check "can't compare new access based on condition key values for the aws:PrincipalOrgId and aws:PrincipalAccount condition keys" (https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-checks-validating-policies.html) |
| `08-operator-not-read` | not asked | not asked | not compared: the engine does not read `ArnLike`, so a part of the policy was not read |
| `09-cut-short` | not asked | not asked | not compared: it is not JSON |
| `10-account-less-a-user` | not asked | not asked | not compared: asked in December 2026 whether an account let in whole is new access beside the same account less one of its users, AWS's check answered PASS, so it did not count that Deny |

What to read in `calls.json`: the ten controls come first, each with the answer it must get.
`01-provider` and `06-nobody` grant `sts:TagSession`, so the engine's answer, on the existing side of
their unsafe question alone, ends with the statement `OtherActions`; of the other calls, only controls hold it.
`06-nobody` lets nobody assume the role, so its answer is the statements `Everyone` and
`EveryoneRefused`: a Deny alone is a policy the check refuses.
`02-account` names the account in `Principal`, and so does its answer.

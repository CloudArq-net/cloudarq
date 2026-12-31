# The plans the check's cases are held by

Each directory is one case, named by its number in the check's table of cases, and holds the
output of `terraform show -json` for one plan. `opens_test.go` says what the command answers
of each.

**Made by Terraform.** Terraform 1.15.5 with the AWS provider 6.0.0, `terraform plan
-refresh=false` over a state written by hand, which is what the roles are now, and a
configuration, which is what they will be. No account was read and no credential used: the
provider is told to skip each call it makes before a plan. The accounts, the owners and the
Organization are made up.

**Written by hand,** from a plan of Terraform's:

- `03`: the provider sees that some of these policies mean the same and keeps the text it had,
  so the other text is put in `after` and the action is `update`.
- `16-imported`: an import reads the account, so `importing` is added to two changes.
- `42`: the plan of `09` for one role, with another policy before and after.
- `25` and `26`: the changes of `awscc_iam_role`, of azuread and of google, whose providers ask
  for a sign-in, to the documented format.

What is not a plan (case 32) is written in the test itself.

**The cases that need a word:**

- `06`: a condition with `IfExists`, or under `ForAllValues:`, passes when the request carries
  no such key, which AWS documents. A token of a job with no environment, and a caller whose
  account is in no Organization, are such requests. `06-the-subject-is-never-missing` asks the
  same of `sub`, which every token carries, so nobody new is shown to get in and the answer is
  that it can't tell.
- `07-a-deny-not-read-is-taken-out`: the Deny asks when the call comes, which is not
  read, so nobody is known to have been refused by it.
- `21`: the same condition, unread, in both. In `beside` an account is let in by a statement of
  its own. In `under` the wider subject hangs on the condition.
- `22`: the owner's name is marked as sensitive, and is `quietowner` so that a test can look
  for it.
- `28`: an errored plan is saved by Terraform too; a plan with `-target` says it isn't complete.
- `35`: the account of `another` is not the role's own, where a role needs a permission of its
  own whether the policy names it or its whole account. In `own` and `person` it is.
- `23`: AWS keeps a role's policy when its provider is deleted, so a role outside the plan may trust the
  new one already. The plan doesn't show it, so the answer is that it can't tell.
- `36-an-identity-provider-gets-another-name`: the same document, and a provider that wasn't there under that
  name: as `23`.
- `40`: in `unchanged`, `sid` and `narrower` anyone on GitHub gets in before and after. `company` lets one
  owner in by name, `unread` hangs on a condition that isn't read, and `other` is closed by the change: none
  of the three is named.
- `41`: the roles trust the provider by its address or its name, written out, so what they trust is known
  before it is made. AWS keeps such a role when its provider is deleted, and lets nobody in by it until a
  provider of that address is there again. A plan over two accounts may make the provider in the one the
  role isn't in, so the answer is that it can't tell.
- `42`: the Deny refuses everybody but the roles it lists. The change adds a role of the account to a name of
  another account, whose `*` is a letter under `StringNotEquals`, so that role may newly get in. No
  caller is made up for it, so the answer is that it can't tell.

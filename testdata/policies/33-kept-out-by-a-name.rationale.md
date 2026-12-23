# 33 — a name an account can give away keeps nobody out for certain

Hand-written fixture, 2026-12-22.

## Document

Six statements on `sts:AssumeRole`, all of account 444455556666.

- `TheUserADenyNames` allows `user/deploy`, and `DenyOneName` refuses every
  principal whose `aws:PrincipalArn` is `user/deploy`.
- `AskedForByAnotherName` allows `user/build` where `aws:PrincipalArn` is
  `user/team/build`.
- `AskedForAsARole` allows `user/release` where `aws:PrincipalArn` is like
  `role/*`.
- `TheAccountsRoleOfAName` allows the account where `aws:PrincipalArn` is
  `role/ci`, and `DenyOneRole` refuses the Principal `role/ci`.

## Expected

- `TheUserADenyNames`, `AskedForByAnotherName` and `TheAccountsRoleOfAName`:
  the account and an ARN, inexact: `user/deploy`, the `user/team/build` its
  condition asks for, and `role/ci`. Each has a caveat and an
  `unmodelled-construct` anomaly on `aws:principalarn`, whose sentence is
  `kept out only by the names its account's users and roles have now: a Principal element names one by its id, a condition on aws:PrincipalArn by its name, which the account can change or give to another, so whether anyone gets in is not known`.
  The Denies are not ones that refuse the first and the third.
- `AskedForAsARole`: nobody, exactly. No name makes a user a role.
- `DenyOneName` and `DenyOneRole`: the ARNs written, exactly.

The role is one a named outsider could assume, not one it can, nor one nobody
outside can.

## Why

A Principal that names a role or a user is kept as its id. A condition compares
a name. So a Deny of the role that is `role/ci` today does not refuse the role
made under that name tomorrow, which the account's Allow asks for by its name.

> "If your Principal element in a role trust policy contains an ARN that points to a specific IAM role, then that ARN transforms to the role's unique principal ID when you save the policy." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html · read 2026-12-22

> "Because AWS does not convert condition key ARNs to IDs, permissions granted to the role ARN persist if you delete the role and then create a new role with the same name." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html · read 2026-12-22

AWS was asked so of a role of the account: this Allow beside this Deny refused
the role before it was deleted, and let in the one made again under its name.

A user keeps its id under a new name, and what a condition compares after the
rename decides both of its statements. No page read says it of a user, and AWS
was not asked, so neither is claimed.

> "Any resource or role policies that refer to the user as a principal (the user is being granted access) are automatically updated to use the new name or path." — https://docs.aws.amazon.com/IAM/latest/UserGuide/id_users_rename.html · read 2026-12-22

> "New path for the IAM user. Include this parameter only if you're changing the user's path." — https://docs.aws.amazon.com/IAM/latest/APIReference/API_UpdateUser.html · read 2026-12-22

A user can take any name of its account's users, and a role let in by its
Principal none but its own.

> "you can't edit the name of the role after it is created" — https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-user.html · read 2026-12-22

The quotes are the pages' text with its markup removed.

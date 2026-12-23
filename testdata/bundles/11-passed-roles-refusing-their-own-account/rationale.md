# 11 — roles passed to a service whose trust refuses the account read

A bundle read from `123456789012`, no `organization` member, six roles at `/service-role/`, each
trusting one service a role is passed to, Lambda, ECS tasks or EC2, under conditions that refuse an
account in `aws:SourceAccount`:

| Role | Service | Conditions |
|---|---|---|
| `function-refusing-its-account` | `lambda.amazonaws.com` | `Null` `aws:SourceAccount` `"false"`; `StringNotEquals` `aws:SourceAccount` `123456789012` |
| `task-refusing-its-account-where-sent` | `ecs-tasks.amazonaws.com` | `StringLike` `aws:SourceAccount` `*`; `StringNotEqualsIfExists` `aws:SourceAccount` `123456789012` |
| `instance-refusing-its-account-among-others` | `ec2.amazonaws.com` | `Null` `aws:SourceAccount` `"false"`; `StringNotLike` `aws:SourceAccount` `111122223333`, `123456789012` |
| `function-refusing-its-account-if-sent` | `lambda.amazonaws.com` | `StringNotEquals` `aws:SourceAccount` `123456789012` |
| `function-refusing-another-account` | `lambda.amazonaws.com` | `Null` `aws:SourceAccount` `"false"`; `StringNotEquals` `aws:SourceAccount` `111122223333` |
| `task-refusing-its-account-arns` | `ecs-tasks.amazonaws.com` | `Null` `aws:SourceArn` `"false"`; `ArnNotLike` `aws:SourceArn` `arn:*:*:*:123456789012:*` |

**Expected.**
- The first three read *"Nothing outside your company can assume this role."*: each grant admits
  nobody and is in no ring, and no line of cloud services holds it. Each sentence reads *"This
  statement admits nobody through lambda.amazonaws.com: its conditions need aws:SourceAccount
  present in the request and naming an account other than this one, and only this account,
  123456789012, can pass the role to the service, so a request comes from a resource of this
  account alone."*, with its own service, and every note on `aws:SourceAccount` ends *"even so, the
  statement's conditions need aws:SourceAccount present in the request and naming an account other
  than this one, and only this account can pass the role to the service, so no request satisfies
  the statement"*.
- The last three read as they did before: the service can assume the role, on the line of cloud
  services, Lambda's for functions in this account, ECS tasks' in the words true of every service,
  each on ground `pass-rule`, and every note keeps the parser's words alone.

**Why.** IAM lets only the role's own account pass it to a service:

> "You can only use the PassRole permission to pass an IAM role to a service that shares the same
> AWS account." —
> https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html · read 2026-12-19

So Lambda, ECS and EC2 assume these roles for a resource of `123456789012` alone, and where a request
carries `aws:SourceAccount`, it carries that account:

> "The calling service passes the account ID of the original resource to the called service." —
> https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html · read 2026-12-19

A negated condition holds where its key is absent, and AWS does not say every service sends the key:

> "If the policy condition requires that the key is not matched, such as StringNotLike or
> ArnNotLike, and the right key is not present, the condition is true." —
> https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html · read 2026-12-19

> "This key is included in the request context only when the call to your resource is being made
> directly by an AWS service principal on behalf of a resource for which the configuration
> triggered the service-to-service request." —
> https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html · read 2026-12-19

The first three need the key present, by `Null` `"false"` or by `StringLike`, which fails where the
key is absent whatever value it names; so every request carries it naming `123456789012`, and the
refusal fails it. A refusal naming several accounts fails a request naming any one of them:

> "If a single negated matching condition operator includes multiple values for a context key,
> those values are evaluated using a logical NOR." —
> https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-logic-multiple-context-keys-or-values.html · read 2026-12-19

`function-refusing-its-account-if-sent` needs nothing of the key, so a request without it meets the
statement. `function-refusing-another-account` admits a request naming `123456789012`.
`task-refusing-its-account-arns` refuses an ARN, and the source's ARN carries the account only
*"When the source's ARN includes the account ID"* (the condition keys page, on `aws:SourceArn`), so
whether every request it admits names another account is not read. Each of those three may let the
service in, so it is placed as before: saying it admits nobody would hide a way in.

The accounts `123456789012` and `111122223333`, the role IDs and the dates are placeholders in AWS's
own example form.

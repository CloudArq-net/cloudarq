# 93 — API Gateway held to the account by `aws:SourceAccount`

A trap: the condition AWS recommends for a service's role, at the one service whose page says that it
never sends the key. The role looks guarded, and API Gateway cannot use it.

**Expected.** `GatewayOfThisAccount` → **nobody**, and the grant says why.

**Why.** A condition on a key that is missing is false, whatever value it names, the account's own
included.

> "API Gateway doesn't provide the aws:SourceArn or aws:SourceAccount condition keys when it assumes an IAM role that you create in order to deliver logs to CloudWatch, call an integration, or invoke a Lambda authorizer." — https://docs.aws.amazon.com/apigateway/latest/developerguide/cross-service-confused-deputy-prevention.html · read 2026-12-27
> "If the key that you specify in a policy condition is not present in the request context, the values do not match and the condition is false." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html · read 2026-12-27

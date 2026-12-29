# 91 — a service held to an organisation

A trap: AWS Lambda, trusted on condition that the caller is in one organisation. The policy looks
as if it let the organisation's functions in, and nothing can use the role.

**Expected.** `LambdaOfTheOrganisation` → **nobody**, and the grant says why.

**Why.** A service calls for itself, and belongs to no organisation, so its request carries no
`aws:PrincipalOrgID`. A condition on a key that is missing is false, whatever value it names.

> "This key is included in the request context only if the principal is a member of an organization." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html (`aws:PrincipalOrgID`) · read 2026-12-27
> "If the key that you specify in a policy condition is not present in the request context, the values do not match and the condition is false." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html · read 2026-12-27
> "This includes any AWS services that interact with your internal resources, such as AWS CloudTrail sending log data to your Amazon S3 buckets." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html (`aws:PrincipalOrgID`, of whom a policy that allows one organisation keeps out) · read 2026-12-27

# 19 — `"*"` with `aws:PrincipalOrgID`

A trap: `"*"` narrowed by `aws:PrincipalOrgID`, which names every principal and lets in one
organisation's alone, no AWS service among them.

**Expected.** The AWS face (`aws:sts`) → **outsider**, exact: the organisation `o-a1b2c3d4e5`. It is
the statement's one grant.

**Why.** The organisation id is pinned exactly and names one organisation in AWS Organizations, so
every AWS principal admitted belongs to it. `"*"` is every AWS service too, and a service belongs to
no organisation: its request carries no `aws:PrincipalOrgID`, and the condition is false without it.
Of a policy that allows one organisation by this key, AWS says that it keeps the services out.

> "Use this key to compare the identifier of the organization in AWS Organizations to which the requesting principal belongs with the identifier specified in the policy." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html (`aws:PrincipalOrgID`) · read 2026-09-23
> "This key is included in the request context only if the principal is a member of an organization." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html · read 2026-09-23
> "This includes any AWS services that interact with your internal resources, such as AWS CloudTrail sending log data to your Amazon S3 buckets." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html · read 2026-12-27
> "If the key that you specify in a policy condition is not present in the request context, the values do not match and the condition is false." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html · read 2026-12-27

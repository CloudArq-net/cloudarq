# 92 — an organisation and a source account in one statement

A trap: `"*"` on two conditions that no caller meets together.

**Expected.** `OneOrganisationAndOneSourceAccount` → **nobody**, and the grant says why. There is one
grant: no service meets the first condition, so none is written for them.

**Why.** Every condition of a statement must hold. A service's request carries no
`aws:PrincipalOrgID`, and nobody else's carries `aws:SourceAccount`. Each condition is false where
its key is missing.

> "This key is included in the request context only if the principal is a member of an organization." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html (`aws:PrincipalOrgID`) · read 2026-12-27
> "This key is included in the request context only when the call to your resource is being made directly by an AWS service principal on behalf of a resource for which the configuration triggered the service-to-service request." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html (`aws:SourceAccount`) · read 2026-12-27
> "If the key that you specify in a policy condition is not present in the request context, the values do not match and the condition is false." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html · read 2026-12-27

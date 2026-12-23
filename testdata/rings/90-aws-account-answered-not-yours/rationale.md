# 90 — another AWS account, answered not yours, beside the Organization declared

Two other accounts trusted, the user's Organization declared as `aws:o-a1b2c3d4e5`; the question
*is aws:999988887777 yours?* answered no, as `not:aws:999988887777`, and the other account's left
unanswered.

**Expected.** `VendorAccount` → **outsider**, exact: the account `999988887777`, by id, not
declared, answered not yours. `UnansweredAccount` → **outsider**, unknown: the account
`111122223333`, by id, not declared.

**Why.** An account's root ARN names every principal of that account, as case 34 says. A trust
policy alone never says whether an account is in an organization, so an account trusted beside an
Organization declared may be one of its members, and the place of one nobody answered about is not
known: the Organization's members were not read. The user's answer is about the account itself,
and it is the ground: an explicit answer about an account beats what is inferred of it from the
Organization, which may hold other companies' accounts, as a reseller's does. Here nothing AWS
gave puts the account in the Organization declared, and a vendor's account may be in the
vendor's own, since a member account belongs to one organization at a time. Every principal the
grant admits is, as the user answered, another company's, so the grant is with a named outsider,
exactly.

> "Use this key to compare the account to which the requesting principal belongs with the account identifier that you specify in the policy." — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html (`aws:PrincipalAccount`) · read 2026-09-23
> "A 12-digit number, such as 012345678901, that uniquely identifies an AWS account." — https://docs.aws.amazon.com/accounts/latest/reference/manage-acct-identifiers.html · read 2026-09-23
> "A member account can belong to only one organization at a time." — https://docs.aws.amazon.com/organizations/latest/userguide/orgs_getting-started_concepts.html · read 2026-11-26

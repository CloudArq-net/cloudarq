# The three readings of an AWS role under Google's default mapping

**What the bundle holds.** The corpus's AWS case, `04-aws-default-mapping`, with two changes. The
provider of AWS writes its attribute mapping, and writes exactly Google's default, as the provider's
reference page prints it with its string pieces joined, three spaces before each `+` included. The
service account binds `roles/iam.workloadIdentityUser` to three members of the pool on
`attribute.aws_role`: the assumed role `arn:aws:sts::210987654321:assumed-role/deploy`, the IAM
user `arn:aws:iam::210987654321:user/ci`, and the session
`arn:aws:sts::210987654321:assumed-role/deploy/i-0abc`.

**Why the engine answers so.** Google's default mapping gives `attribute.aws_role` "the assumed role
ARN (without the session name) if a role is assumed, or to the caller's ARN otherwise"
[https://docs.cloud.google.com/iam/docs/workload-identity-federation], by `extract`, which Google
defines by the first occurrence of a prefix and the first subsequent occurrence of a suffix
[https://docs.cloud.google.com/iam/docs/conditions-attribute-reference]. A mapping written exactly
as the default is read as the default, and the note says so. Read backwards, the assumed role's ARN
is given to every session of that role, and its grant admits the ARNs that begin
`arn:aws:sts::210987654321:assumed-role/deploy/`, exact; the IAM user's ARN holds no
`assumed-role`, so it is given to that ARN alone, exact. The session's ARN is neither form the
engine reads, since a role's name holds no slash, so its grant leaves `arn` unconstrained with the
doubt stated, an upper bound, and is never read as admitting nobody.

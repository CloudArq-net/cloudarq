# What the collector says of a role whose last use it did not read

`not-read.json` is written by the collector's own test, which plays IAM's answers to it, and is read by the
engine's, so that the two agree without either importing the other. Each entry is one run of the collector
asked for last use: its name, and the bundle it wrote.

- The first holds one role for each answer IAM can give instead of a role's last use or its last-accessed
  job: a role deleted, another made under its name, a job that failed, never ended or contradicts itself,
  or a use of the role that another role's job names, or that its own names later than the last use it keeps.
- The second to the eighth are runs in which AWS refused calls, ten in a row of one or every call, or whose
  time ended in one of the calls.
- The ninth is written as a bundle that its services make too large is: without them.

**Expected.** Each role's `last_use_not_read` and `services_not_read` are what the findings say of that role
and of no other; a sentence that a job contradicts itself leaves out that it recorded a later use, which is
no part of that. None of the bundles has a line in `limits`, and no role is said unused beside a job that
contradicts itself.

To write it again: `cd internal/collect && go test ./aws -run TestTheFileOfReasons -update`.

The account, the role IDs and the dates are placeholders in AWS's own example form.

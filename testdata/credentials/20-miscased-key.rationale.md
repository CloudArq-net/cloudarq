# 20 — a member that differs from Graph's spelling only by case

Hand-written fixture, 2026-09-13.

## Document

`"Subject": "…main"` where Graph spells the member `subject`.

## Expected

`{}`, every token of the issuer, inexact: with a caveat on the whole set and
an `unknown-member` anomaly that name `Subject`, a `miscased-key` anomaly
whose Construct is the member as written, and, with no subject read, a caveat
on `sub` and a `no-subject-constraint` anomaly.

## Why

Graph's JSON representation spells every member exactly, and JSON member
names are compared as strings, so `Subject` is not `subject`. Go's
`encoding/json` would match the two case-insensitively and read the value as
the subject, which is an acceptance Graph itself would not perform. The
member is recorded and not read as the subject; it is then a member this
parser does not know, and what one does to what a credential admits is not
known, so nothing the other members say is given as what it admits. With no
subject and no expression the credential also has the shape of case 06.

## Sources

- https://learn.microsoft.com/en-us/graph/api/resources/federatedidentitycredential?view=graph-rest-beta (JSON representation)
- https://www.rfc-editor.org/rfc/rfc8259#section-4

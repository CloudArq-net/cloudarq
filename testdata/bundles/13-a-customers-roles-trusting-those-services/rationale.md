# 13 — a customer's roles trusting those services: placed as every service is

Three roles an account's own people could make, each trusting a service whose own service-linked
role case 12 places as acting for the account's resources, and none on AWS's path for it.

| Role | Path | Trust |
|---|---|---|
| `ecs-service-role` | `/` | `ecs.amazonaws.com` |
| `elb-service-role` | `/service-role/` | `elasticloadbalancing.amazonaws.com` |
| `support-access` | `/` | `support.amazonaws.com` |

**Expected.** Each `managed` is `null`, and nothing is printed under its name. Each answer is the
one `AdmitsFor` gives its trust policy alone, with the account read recognised: one grant, placed
`service`, **unknown**, on basis `service-principal` and with no ground; the line *"<service> can
assume this role; who can make it act is not read."*; and the bound of the organisation's resource
control policies, which reach a role the account made.

**Why.** What places those services as acting for the account's own resources is that the role is
the one AWS made for the service, and nothing else does. Anybody who may call `CreateRole` can make a
role at these paths, and its trust is theirs to edit, so the service it trusts may be made to act for
whatever that trust lets it:

> "An IAM administrator can create, modify, and delete a service role from within IAM." —
> https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create-service-linked-role.html · read 2026-12-19

No row of the engine's tables of workloads or held workloads lists `ecs.amazonaws.com`,
`elasticloadbalancing.amazonaws.com` or `support.amazonaws.com`, so who can make the service act
through such a role is not read, as for every service no table lists.

The account `123456789012`, the role IDs and the dates are placeholders in AWS's own example form.

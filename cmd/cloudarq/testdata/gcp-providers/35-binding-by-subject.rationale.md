# 35 — an allow policy handed to --dialect gcp, refused

**The document.** `testdata/providers/35-binding-by-subject.json`: an allow policy, as `getIamPolicy`
returns it, binding one pool principal to `roles/iam.workloadIdentityUser`. Every policy of the
corpus is refused the same way: 35 to 40, 46, 47 and 49 to 54.

**What the golden pins.** Exit code 1, the sentence on standard error once, and the same sentence as
the answer: the document is an IAM allow policy, alone or in Cloud Asset's search results, and an
allow policy names who is bound to a role, not who a provider admits. The JSON is `v` 2 with the
error, no grant and `"dialect": "gcp"`.

**Why this is the right answer.** Which identities a pool principal stands for is what the pool's
providers say, and a policy holds none of them. Answering the policy alone would have to read every
binding as admitting anyone or as admitting nobody, and neither is what Google decides; the refusal
says which documents answer the question instead.

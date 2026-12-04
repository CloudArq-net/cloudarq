# 01 — classic subject, answered

**The document.** `testdata/credentials/01-classic-subject.json`, read with `--dialect azure`. Its own
rationale says what the parser reads: one exact subject and one exact audience. This one says what the
answer adds to that.

**What the golden pins.**

- The document line says how the bytes were read, `read as entra federated identity credentials`, and
  counts credentials where an AWS answer counts statements. Each credential is located as a statement
  is: `credential[0]`, its name, its offset, its lines and the digest of its bytes.
- The rings. `repo:acme/infra:…` names the owner `acme` in the form the census records for GitHub's
  subjects, so the grant is pinned to `github:acme`, a named outsider until it is declared. Every
  sentence says who can sign in "through these credentials": a document holds the credentials read and
  no others, and an application may also take a secret or a certificate, which no credential shows.
- One bound, Conditional Access for workload identities, said conditionally: the document does not say
  whether the workload identity is an application, and Microsoft says those policies do not cover a
  managed identity. AWS's bounds are not said.
- The witness: `iss`, `aud` and `sub`, each in the claim of its own name, since Entra checks the
  credential's values "against the `issuer` and `subject` claims provided in the external token". No
  caption says what AWS reads.
- With `--explain`, the fix is not proven. The document is handed alone, so it is not known to hold
  every credential of its door, and another credential of the door may let `github:acme` in as well;
  with this one deleted, what is left is a document the engine answers as not known. A deletion is
  proven only on a door of a bundle that read every one of its credentials whole.

**Why this is the right answer.** The set is the parser's, exact, and every word added is about the
rings, the witness, the bound and the fix, each of which reads only what the credential states.

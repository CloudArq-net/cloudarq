# 10 — missing issuer, answered

**The document.** `testdata/credentials/10-missing-issuer.json`. Its own rationale says the parser keeps
the grant, with an empty issuer and the anomaly saying so.

**What the answer adds.** A credential trusts no principal but its issuer, so an issuer that was not
read is a principal not modelled: the grant lands with anyone, unknown, "a credential's issuer was not
read". It is never placed as AWS places a statement that names no issuer, whose place and citations are
AWS's reading of `"*"`.

The sentence names no issuer and ends "from an issuer that was not read". There is no witness: no token
can be shown to come from an issuer nobody read, and a payload without `iss` would say `iss` is
unconstrained. The fix is not proven: the engine proves deleting a credential only where it shuts out
named owners and no one else.

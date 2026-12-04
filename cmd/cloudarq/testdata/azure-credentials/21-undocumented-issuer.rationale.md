# 21 — an issuer Microsoft documents no expression for, answered

**The document.** `testdata/credentials/21-undocumented-issuer.json`. Its own rationale says why the
parser reads `sub` as not evaluated for `https://accounts.google.com`.

**What the answer adds.** The census names Google's platform and records that its tokens need an
account, and records no claim that names an owner, so the grant lands at anyone on Google, unknown,
"which claims name an owner is not recorded". The fix says no constraint the engine can name would pin
it, and proves nothing.

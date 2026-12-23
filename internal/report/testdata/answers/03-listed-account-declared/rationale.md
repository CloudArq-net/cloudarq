# 03 — an account Datadog publishes, declared as yours

Case 01's policy, with `aws:464622532012` declared.

**Expected.** Grant 1 → **anyone**, not known, on the basis `callers-not-followed`: the account is
declared, and the grant lets in every principal of it, its root. The owner carries `listed` as in
case 01, and the sentence names the account by what makes it the reader's and by the vendor: "Anyone
could assume this role: it trusts the principals of aws:464622532012, declared as yours, which
Datadog publishes as its own; who can act as them is not followed." The headline is "Not ruled out:
anyone, through aws:464622532012, which Datadog publishes as its own."

**Why.** A declaration places the account as the reader's, and the list places nothing. But the
grant is to the account's root, which any principal of the account its own policies allow can use,
and who can act as those principals (a role of it an outsider can assume, say) is not read: never
"nothing outside" on what was not read. The sentence keeps the vendor beside the declaration,
so a reader who declared a vendor's account by mistake sees whose it is. The answer carries the fix
an outsider's grant would have, so a re-mark with other owners says what reading afresh would;
`--explain` does not print it, since the account is the reader's, and it never tells them to shut
out their own.

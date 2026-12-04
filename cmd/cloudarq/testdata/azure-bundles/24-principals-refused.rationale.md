# 24 · Graph's list of service principals refused, answered

**The bundle.** `testdata/azure-bundles/24-principals-refused/bundle.json`: Graph refused its list
of service principals with `Authorization_RequestDenied`, so the bundle holds no vendor and counts
nothing.

**What the answer adds.** No vendor's door is answered, and one line after the doors says which
applications other organisations registered in this tenant is not known, quoting the refusal. It is
never said that there is none, and nothing is counted, so neither Microsoft's principals nor any
other kind is said. The findings write `service_principals` with the status `refused` and that one
sentence.

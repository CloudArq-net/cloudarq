# 09 · A partial list of applications, answered

**The bundle.** `testdata/azure-bundles/09-applications-partial/bundle.json`: Graph's first page of
applications was read and its second refused, so the list is `partial`.

**What the answer adds.** Each application on the page read is a door read whole, answered as its
credentials are: `deploy` lets `github:acme` in, and `billing`, whose credentials Graph listed and
which holds none, is one nobody signs in as through a federated credential. The applications not
listed are in no answer; the findings say the list is `partial`, and the refusal goes to standard
error, so the tenant is never taken to hold only these two.

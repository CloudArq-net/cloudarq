# A bucket Cloud Asset's search gave no type for

**What the bundle holds.** The `search-result-door` bundle, with no `assetType` on the search's
result for the bucket `//storage.googleapis.com/acme-artifacts`; the result for the project keeps
its own.

**Why the engine answers so.** A result's `assetType` names the resource's type and nothing the
door rests on, so a result without one is still read, and the bucket is still a door, answered as
in `search-result-door`. The findings leave its `kind` out rather than write it empty, since an
empty kind is no kind Google gave, and the text names the door "a resource whose type Cloud Asset
did not give" where the kind would be, before its full name.

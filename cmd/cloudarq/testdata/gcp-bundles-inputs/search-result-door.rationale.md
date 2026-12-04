# A bucket Cloud Asset's search alone found, and a result for the project

**What the bundle holds.** The `door-read-whole` bundle, with the project's policy binding
`roles/viewer` to the whole `github` pool, and two results of Cloud Asset's search: one for the
project, named by its number, `//cloudresourcemanager.googleapis.com/projects/123456789012`,
holding that same binding; and one for the bucket `//storage.googleapis.com/acme-artifacts`,
binding `roles/storage.objectViewer` to the repository `acme/infra` of the pool.

**Why the engine answers so.** The bucket's policy is known from the search alone, and Google says
its results "will only contain the bindings that match your query", so the bucket's door is never
read whole: its headline says who else can is not known, and why, and no removal on it is proven.
Its door takes the project's and the organisation's bindings too, since they apply to everything
in the project. The project's result names a resource getIamPolicy read, so it is no second door:
its binding is the one the project's policy writes, one member of the project's door, which is
read whole by the policy getIamPolicy read and proves removing it, a change that touches the
project's door and the bucket's. The findings say once, under `assets`, what the search holds, and
the text says it once, after the doors.

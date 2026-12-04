# A binding on a folder above the project

**What the bundle holds.** The project is in the folder `folders/333333333333`, under the
organisation. The folder's policy binds `roles/iam.workloadIdentityUser` to every identity of the
`github` pool whose `repository_owner` attribute is `acme`; the service account's own policy and
the project's bind nothing.

**Why the engine answers so.** Google says "granting a principal a role on a container resource
gives the principal access to both the container resource and the resources in that container", so
the folder's binding is on the service account too. The grant names the folder as the resource
whose policy holds it, and the door is read whole, since the folder's and the organisation's
policies were both read.

The folder's own policy binds a pool's principal, so the folder is a door too: whoever the member
lets in holds `roles/iam.workloadIdentityUser` on the folder and on everything in it. Its door rests
on the folder's policy and on the organisation's above it, both read, and removing the member from
the folder's binding is proven on both doors, the change touching the two of them.

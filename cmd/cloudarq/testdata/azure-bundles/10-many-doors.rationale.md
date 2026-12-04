# 10 · Many doors, answered

**The bundle.** `testdata/azure-bundles/10-many-doors/bundle.json`: three applications and three
managed identities across two subscriptions, each door read whole, in a subscriptions list that
holds only those the sign-in may see.

**What the answer adds.**
- `audit` holds no credential and was read whole, so nobody signs in as it through one.
- `billing` trusts GitLab.com, which the census does not record as requiring an account, so its
  grant lands with anyone, unknown.
- `runner` trusts `https://eastus.oic.prod-aks.azure.com/<tenant>/<cluster>/`, an AKS cluster's
  issuer in the form the census describes, `https://<region>.oic.prod-aks.azure.com/<tenant_id>/<cluster_uuid>/`.
  The census records, as a chain of quoted links, that the cluster's owner decides who obtains its
  tokens (`testdata/rings/45-aks-cluster`), so the grant lands with a named outsider, exact: the
  cluster, written `issuer:` and its issuer URL, and not declared as yours.
- `reporter` is in subscription `partner reporting`, which Resource Manager places in tenant
  `ffffffff-0000-4000-8000-000000000000`. The text says so under its name; its answer is its
  credential's, and nothing of it is taken for the bundle's tenant.

Run again with `--owner github:acme`, the doors pinned to `acme` move to your pipelines, and each
door whose credentials let others in says declaring it moves nothing of its own.

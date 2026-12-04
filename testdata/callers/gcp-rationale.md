# Members of Google Cloud allow policies — the case table

`gcp-cases.json` holds members of an allow policy's bindings, as Google's principal identifiers
spell them and some forged, each with the exact text a bundle writes for it: the member itself
when it can name no person or is one the engine reads, and otherwise the member with its value
written `(removed)`. The file is plain JSON and nothing in it depends on Go, so an
implementation of the classes below in any language can be held to it, case for case. Its
members are `id`, `class`, `member`, `want` and `source`, where `source` is the Google page the
form comes from, the parser's own corpus document that holds it, or `synthetic`.

Every address and ID in it is made up or is Google's own example: `example.com`, `altostrat.com`,
`my-project` and `123456789012` are the examples Google's principal identifiers page uses [PI],
read on 2026-10-09.

## Why members, and not the whole policy

An allow policy is mostly people: `user:` and `group:` members carry their addresses, and a
workforce identity pool's principals are an organisation's people by design. The collector
cannot leave the policy out, because its bindings are what open a service account to a workload
identity pool. So it keeps the policy and writes each member that can name a person with its
value taken out, in its place: a member's position in its binding is how the engine names it,
and replacing rather than deleting keeps every position true. A line in the bundle's `limits`
counts the members written so, policy by policy.

## The classes every `want` follows

They are tried in this order, and the first that holds decides.

- **A. A workload identity pool's principal under any reading: kept byte for byte.** This is the
  engine's input. The test is the one the engine's Google Cloud parser applies before it takes a
  member apart into a pool (`parseMember`, in `internal/parse/gcp/binding.go`): the scheme is
  `principal` or `principalSet`, exactly or in another ASCII case, and never by a percent
  escape; after `://` come the host and at least six segments, of which the host and the
  segments `projects`, `locations` and `workloadIdentityPools` are Google's text exactly, in
  another ASCII case, or holding a `%`; and the project, the location and the pool are not
  empty. The parser reads a member spelt otherwise than Google prints it as the principal it
  resembles, with the doubt stated, so the strip keeps every such member whole too: the
  parser's own miscased and escaped documents, `testdata/providers` 49, 50, 53 and 54, are cases
  here. A value inside such a member is kept even when it is an address
  (`pool-subject-an-address`): the engine reads it, and a value written `(removed)` would be read
  as the string `(removed)`, which admits fewer identities than the member does.
- **B. Sets that name no one: kept.** `allUsers`, `allAuthenticatedUsers`,
  `principalSet://goog/public:all`, and the `ServiceAccount` and `ServiceAgent` sets of a project, a
  folder or an organisation, `principalSet://cloudresourcemanager.googleapis.com/<projects|folders|organizations>/<number>/type/<ServiceAccount|ServiceAgent>`
  [PI]. The number must be digits; another resource or type is class F.
- **C. Service accounts, domains and a trust domain's principals: kept.** `serviceAccount:`,
  `deleted:serviceAccount:` and `domain:` members, whatever follows, and a trust domain's
  principal, `principal://TRUST_DOMAIN/resources/SERVICE/RESOURCE_PATH` [PI]. A service account
  and a trust domain's principal are workloads and a domain an organisation, and one outside the
  project is what an answer about who can act as a service account must be able to say. A trust
  domain's principal is kept only in the narrowest spelling Google's one example bears out, a
  trust domain such as `example.global.org-123456789012.system.id.goog` whose first label stands
  for the example's own: the scheme `principal://` exactly; a trust domain of labels of lowercase
  letters, digits and `-`, none empty, ending `.system.id.goog`; then `resources`; a service of
  lowercase letters and digits; and a resource path of segments of letters, digits, `.`, `_` and
  `-`, none empty. So no address, percent escape or `:` is ever kept inside one. Each part has a
  near miss in the table that stays class F: the scheme miscased
  (`trust-domain-principal-miscased`), a capital in the trust domain
  (`trust-domain-principal-domain-miscased`), another domain
  (`trust-domain-principal-other-domain`), another segment than `resources`
  (`trust-domain-principal-not-resources`), a capital in the service
  (`trust-domain-principal-service-miscased`), an address in the path
  (`trust-domain-principal-an-address`), a percent escape (`trust-domain-principal-escaped`) and
  an empty segment (`trust-domain-principal-empty-segment`).
- **E. Kinds that name people: the kind kept, the value written `(removed)`.** The kind is
  everything up to the value, written as Google spells it, and the value is replaced whole,
  domain included:

  | Kind | Written |
  |---|---|
  | `user:`, `deleted:user:` | `user:(removed)`, `deleted:user:(removed)` |
  | `group:`, `deleted:group:` | `group:(removed)`, `deleted:group:(removed)` |
  | a workforce identity pool's principal or set, `principal://iam.googleapis.com/locations/global/workforcePools/…` and `principalSet://…` | the text up to `workforcePools/`, then `(removed)` |
  | `deleted:principal://…`, `deleted:principalSet://…` | `deleted:principal://(removed)`, `deleted:principalSet://(removed)` |
  | the deny policies' `principal://goog/subject/…` and `principalSet://goog/group/…` | the text up to the address, then `(removed)` |

  A kind must be spelt exactly: `User:alex@example.com` is no kind Google documents, and is class
  F. A member already written so is written the same again.
- **F. Anything else: `(removed)`, whole.** A member no class names may name anyone, and removing
  too much is the safer error. A form is kept only in a grammar this table cites from Google's
  page, so this includes forms that name no person but whose grammar the table does not cite:
  the set of every principal of a trust domain, `principalSet://…/*`, a Cloud Identity account's
  set, and the convenience members `projectOwner:`, `projectEditor:` and `projectViewer:`, which
  name a project's role holders by their role. It includes too every spelling of a trust domain's
  principal but class C's, and every text that resembles a pool's principal but fails class A's
  test: a percent escape in the scheme, a space before it, a missing or empty segment, another
  host.

## What the classes guarantee, and what the tests hold

- **Nothing becomes a pool's principal.** What classes E and F write is never read as a workload
  identity pool's principal by class A's test, so the strip can never add a binding the policy
  does not hold. The test holds every `want` of classes E and F to that.
- **Written twice reads as written once.** Every `want`, written again, is itself.
- **Class A is the parser's.** A member is of class A exactly when the parser gives it a pool. The
  table's classes were checked against the parser's own function, case for case, and against
  three million generated members.

## Sources

- [PI] Google Cloud, *Principal identifiers*, https://docs.cloud.google.com/iam/docs/principal-identifiers
  (read 2026-10-09; last modified 2026-10-07): the allow policies' table, with the deleted forms
  and a trust domain's principal, and the deny policies' `principal://goog/subject/`,
  `principalSet://goog/group/` and `deleted:principalSet://goog/group/`.
- The parser's corpus: `testdata/providers/35` to `38`, `40`, `47`, `49`, `50`, `52`, `53` and `54`,
  each a policy whose member the engine reads.
